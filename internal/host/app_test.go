//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	wire "github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	"go.lumeweb.com/hearth/core"
)

type localEvidence struct {
	did      syntax.DID
	document []byte
}

func (s localEvidence) FetchDocument(context.Context, syntax.DID) ([]byte, error) {
	return bytes.Clone(s.document), nil
}
func (s localEvidence) ResolveHandle(context.Context, syntax.Handle) (syntax.DID, error) {
	return s.did, nil
}
func testConfig(t *testing.T, dir string) Config {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := Config{DID: "did:web:alice.example.com", ServiceDID: "did:web:pds.example.com", Handle: "alice.example.com", Endpoint: "https://pds.example.com", DataDir: dir, Key: key, Password: "owner-only-test-password"}
	doc := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://alice.example.com"}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: c.Endpoint}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	c.Identity = localEvidence{did: c.DID, document: raw}
	return c
}
func request(t *testing.T, method, url, token, body string) (int, []byte) {
	t.Helper()
	r, e := http.NewRequest(method, url, strings.NewReader(body))
	if e != nil {
		t.Fatal(e)
	}
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	res, e := http.DefaultClient.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = res.Body.Close() }()
	data, e := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if e != nil {
		t.Fatal(e)
	}
	return res.StatusCode, data
}
func TestRunRestartPreservesAcceptedHeadSessionAndSubscription(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := c.verify(ctx); err != nil {
		t.Fatalf("isolated identity evidence invalid: %v", err)
	}
	if app, err := Open(ctx, c); !errors.Is(err, core.ErrNotFound) {
		if app != nil {
			_ = app.Close()
		}
		t.Fatalf("unprovisioned startup: %v", err)
	}
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if err := Provision(ctx, c, "3jqfcqzm3fo2k"); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("duplicate provisioning: %v", err)
	}
	launch := func() (*Application, string, context.CancelFunc, <-chan error) {
		app, e := Open(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		serveCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- app.Run(serveCtx, listener) }()
		return app, "http://" + listener.Addr().String(), cancel, done
	}
	app, base, stop, finished := launch()
	code, raw := request(t, http.MethodPost, base+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if e := json.Unmarshal(raw, &session); e != nil {
		t.Fatal(e)
	}
	if code != 200 || session.AccessJWT == "" {
		t.Fatalf("first session status %d", code)
	}
	code, raw = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.createRecord", session.AccessJWT, `{"repo":"did:web:alice.example.com","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"persisted","createdAt":"2026-01-01T00:00:00Z"}}`)
	var created struct{ URI, CID string }
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	if code != 200 || created.CID == "" {
		t.Fatalf("created status %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.identity.resolveHandle?handle=alice.example.com", "", "")
	if code != 200 || !bytes.Contains(raw, []byte(`"did":"did:web:alice.example.com"`)) {
		t.Fatalf("mounted handle lookup: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.repo.describeRepo?repo=alice.example.com", "", "")
	var description struct {
		DID             string         `json:"did"`
		HandleIsCorrect bool           `json:"handleIsCorrect"`
		Collections     []string       `json:"collections"`
		DIDDoc          map[string]any `json:"didDoc"`
	}
	if e := json.Unmarshal(raw, &description); e != nil {
		t.Fatal(e)
	}
	if code != 200 || description.DID != "did:web:alice.example.com" || !description.HandleIsCorrect || len(description.Collections) != 1 || description.Collections[0] != "app.bsky.feed.post" || description.DIDDoc["id"] != description.DID {
		t.Fatalf("mounted repo description: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.listRepos", "", "")
	var listed struct {
		Repos []struct {
			DID, Head, Rev string
			Active         bool
		} `json:"repos"`
	}
	if e := json.Unmarshal(raw, &listed); e != nil {
		t.Fatal(e)
	}
	if code != 200 || len(listed.Repos) != 1 || listed.Repos[0].DID != description.DID || !listed.Repos[0].Active || listed.Repos[0].Head == "" {
		t.Fatalf("mounted repository census: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getRepoStatus?did=did:web:alice.example.com", "", "")
	var repoStatus struct {
		DID    string `json:"did"`
		Active bool   `json:"active"`
		Rev    string `json:"rev"`
	}
	if e := json.Unmarshal(raw, &repoStatus); e != nil {
		t.Fatal(e)
	}
	if code != 200 || !repoStatus.Active || repoStatus.Rev != listed.Repos[0].Rev {
		t.Fatalf("mounted repository status: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.server.describeServer", "", "")
	if code != 200 || !bytes.Contains(raw, []byte(`"availableUserDomains":[]`)) {
		t.Fatalf("mounted server description: %d", code)
	}
	cursor := int64(1)
	wireCtx, cancelWire := context.WithTimeout(ctx, 5*time.Second)
	conn, buffer, _, err := wire.Dial(wireCtx, "ws"+strings.TrimPrefix(base, "http")+"/xrpc/com.atproto.sync.subscribeRepos?cursor=1")
	if err != nil {
		t.Fatal(err)
	}
	if err = conn.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var input io.Reader = conn
	if buffer != nil {
		input = buffer
	}
	frame, kind, err := wsutil.ReadServerData(struct {
		io.Reader
		io.Writer
	}{input, conn})
	if err != nil || kind != wire.OpBinary || len(frame) < 20 {
		t.Fatalf("first network event cursor %d kind=%v err=%v", cursor, kind, err)
	}
	_ = conn.Close()
	cancelWire()
	stop()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("first process did not shut down")
	}
	if response, e := http.Get(base + "/xrpc/com.atproto.server.getSession"); e == nil {
		_ = response.Body.Close()
		t.Fatal("closed process still accepting requests")
	}
	_ = app
	_, base, stop, finished = launch()
	code, _ = request(t, http.MethodGet, base+"/xrpc/com.atproto.server.getSession", session.AccessJWT, "")
	if code != 200 {
		t.Fatalf("reopened legacy session: %d", code)
	}
	path := strings.TrimPrefix(created.URI, "at://did:web:alice.example.com/")
	key := strings.TrimPrefix(path, "app.bsky.feed.post/")
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.repo.getRecord?repo=did:web:alice.example.com&collection=app.bsky.feed.post&rkey="+key, "", "")
	if code != 200 || !bytes.Contains(raw, []byte(created.CID)) {
		t.Fatalf("reopened accepted record status %d", code)
	}
	wireCtx, cancelWire = context.WithTimeout(ctx, 5*time.Second)
	conn, buffer, _, err = wire.Dial(wireCtx, "ws"+strings.TrimPrefix(base, "http")+"/xrpc/com.atproto.sync.subscribeRepos?cursor=1")
	if err != nil {
		t.Fatal(err)
	}
	input = conn
	if buffer != nil {
		input = buffer
	}
	if err = conn.SetReadDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reopenedFrame, kind, err := wsutil.ReadServerData(struct {
		io.Reader
		io.Writer
	}{input, conn})
	if err != nil || kind != wire.OpBinary || !bytes.Equal(frame, reopenedFrame) {
		t.Fatalf("reopened WebSocket cursor: kind=%v err=%v", kind, err)
	}
	_ = conn.Close()
	cancelWire()
	stop()
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("reopened process did not shut down")
	}
}
