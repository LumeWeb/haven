//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Both hosts use synthetic published documents; this exercises the handoff
// protocol without contacting a directory or touching any live identity.
func TestTwoHostExistingDIDMigrationHandoff(t *testing.T) {
	ctx := context.Background()
	source := testConfig(t, t.TempDir())
	source.MigrationDestination = "did:web:destination-service.example.com"
	if e := Provision(ctx, source, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	old, e := Open(ctx, source)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = old.Close() }()
	wire := func(handler http.Handler, method, path, token, media string, body []byte) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if media != "" {
			r.Header.Set("Content-Type", media)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	ownerBody, _ := json.Marshal(map[string]string{"identifier": source.Handle.String(), "password": source.Password})
	login := wire(old.Handler(), http.MethodPost, "/xrpc/com.atproto.server.createSession", "", "application/json", ownerBody)
	var oldSession struct {
		AccessJWT string `json:"accessJwt"`
	}
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &oldSession) != nil || oldSession.AccessJWT == "" {
		t.Fatalf("source owner login: %d %s", login.Code, login.Body)
	}
	recordBody, _ := json.Marshal(map[string]any{"repo": source.DID.String(), "collection": "app.bsky.feed.post", "rkey": "3jqfcqzm3fo2k", "record": map[string]string{"$type": "app.bsky.feed.post", "text": "handoff", "createdAt": "2026-01-01T00:00:00Z"}})
	post := wire(old.Handler(), http.MethodPost, "/xrpc/com.atproto.repo.createRecord", oldSession.AccessJWT, "application/json", recordBody)
	if post.Code != http.StatusOK {
		t.Fatalf("source record: %d %s", post.Code, post.Body)
	}
	exported := wire(old.Handler(), http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+url.QueryEscape(source.DID.String()), "", "", nil)
	if exported.Code != http.StatusOK || len(exported.Body.Bytes()) == 0 {
		t.Fatalf("source CAR export: %d %s", exported.Code, exported.Body)
	}
	oldCommit, _, e := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(exported.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	oldPub, e := source.Key.PublicKey()
	if e != nil || oldCommit.VerifySignature(oldPub) != nil {
		t.Fatalf("source CAR signature: %v", e)
	}
	proofResponse := wire(old.Handler(), http.MethodGet, "/xrpc/com.atproto.server.getServiceAuth?aud="+url.QueryEscape(source.MigrationDestination)+"&lxm=com.atproto.server.createAccount", oldSession.AccessJWT, "", nil)
	var proof struct {
		Token string `json:"token"`
	}
	if proofResponse.Code != http.StatusOK || json.Unmarshal(proofResponse.Body.Bytes(), &proof) != nil || proof.Token == "" {
		t.Fatalf("source service proof: %d %s", proofResponse.Code, proofResponse.Body)
	}
	destination := source
	destination.DataDir = t.TempDir()
	destination.ServiceDID = syntax.DID(source.MigrationDestination)
	destination.Endpoint = "https://destination-pds.example.com"
	destination.MigrationDestination = ""
	destination.Password = "new-owner-private-password"
	destination.Key, e = atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(destination.DataDir, 0700); e != nil {
		t.Fatal(e)
	}
	admission, e := OpenAdmission(ctx, destination, source.Endpoint)
	if e != nil {
		t.Fatal(e)
	}
	newBody, _ := json.Marshal(map[string]string{"did": destination.DID.String(), "handle": destination.Handle.String(), "password": destination.Password})
	created := wire(admission.Handler(), http.MethodPost, "/xrpc/com.atproto.server.createAccount", proof.Token, "application/json", newBody)
	var newSession struct {
		AccessJWT string `json:"accessJwt"`
	}
	if created.Code != http.StatusOK || json.Unmarshal(created.Body.Bytes(), &newSession) != nil || newSession.AccessJWT == "" {
		t.Fatalf("existing-DID account admission: %d %s", created.Code, created.Body)
	}
	if e = admission.Close(); e != nil {
		t.Fatal(e)
	}
	prepared, e := OpenPrepared(ctx, destination)
	if e != nil {
		t.Fatal(e)
	}
	imported := wire(prepared.Handler(), http.MethodPost, "/xrpc/com.atproto.repo.importRepo", newSession.AccessJWT, "application/vnd.ipld.car", exported.Body.Bytes())
	id := imported.Header().Get("X-Import-ID")
	if imported.Code != http.StatusOK || id == "" {
		t.Fatalf("prepared source CAR import: %d %s", imported.Code, imported.Body)
	}
	if e = prepared.Close(); e != nil {
		t.Fatal(e)
	}
	deactivated := wire(old.Handler(), http.MethodPost, "/xrpc/com.atproto.server.deactivateAccount", oldSession.AccessJWT, "application/json", []byte(`{}`))
	if deactivated.Code != http.StatusOK {
		t.Fatalf("source deactivation: %d %s", deactivated.Code, deactivated.Body)
	}
	pub, e := destination.Key.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	doc := identity.DIDDocument{DID: destination.DID, AlsoKnownAs: []string{"at://" + destination.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: destination.DID.String() + "#atproto", Controller: destination.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}, Service: []identity.DocService{{ID: destination.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: destination.Endpoint}}}
	published, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	destination.Identity = localEvidence{did: destination.DID, document: published}
	if e = ActivatePrepared(ctx, destination, id); e != nil {
		t.Fatalf("destination publication and activation: %v", e)
	}
	active, e := Open(ctx, destination)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = active.Close() }()
	view := wire(active.Handler(), http.MethodGet, "/xrpc/com.atproto.repo.getRecord?repo="+url.QueryEscape(destination.DID.String())+"&collection=app.bsky.feed.post&rkey=3jqfcqzm3fo2k", "", "", nil)
	if view.Code != http.StatusOK || !bytes.Contains(view.Body.Bytes(), []byte("handoff")) {
		t.Fatalf("activated imported record: %d %s", view.Code, view.Body)
	}
	newCAR := wire(active.Handler(), http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+url.QueryEscape(destination.DID.String()), "", "", nil)
	newCommit, _, e := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(newCAR.Body.Bytes()))
	if e != nil {
		t.Fatal(e)
	}
	if newCAR.Code != http.StatusOK || newCommit.VerifySignature(pub) != nil || newCommit.Data != oldCommit.Data || bytes.Equal(newCommit.Sig, oldCommit.Sig) {
		t.Fatalf("destination signed CAR does not preserve source tree: %d", newCAR.Code)
	}
	frames, e := active.log.ReadAfter(ctx, 0, 10)
	if e != nil || len(frames) < 3 {
		t.Fatalf("accepted import and account frames: %d %v", len(frames), e)
	}
}
