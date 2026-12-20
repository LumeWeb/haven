//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
)

func TestApplyWritesAtomicSignedJourney(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	server := httptest.NewServer(app.Handler())
	defer server.Close()
	base := server.URL
	code, raw := request(t, http.MethodPost, base+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var auth struct {
		Token string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &auth); err != nil {
		t.Fatal(err)
	}
	if code != 200 || auth.Token == "" {
		t.Fatalf("login: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getHead?did=did:web:alice.example.com", "", "")
	var before struct {
		Root string `json:"root"`
	}
	if err = json.Unmarshal(raw, &before); err != nil {
		t.Fatal(err)
	}
	if code != 200 || before.Root == "" {
		t.Fatalf("genesis head: %d", code)
	}
	body := `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.actor.profile","rkey":"self","value":{"$type":"app.bsky.actor.profile","displayName":"Alice"}},{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2k","value":{"$type":"app.bsky.feed.post","text":"first","createdAt":"2026-01-01T00:00:00Z"}},{"$type":"com.atproto.repo.applyWrites#update","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2k","value":{"$type":"app.bsky.feed.post","text":"final","createdAt":"2026-01-01T00:00:00Z"}}]}`
	code, raw = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, body)
	if code != 200 {
		t.Fatalf("batch route status: %d", code)
	}
	var result struct {
		Commit  struct{ CID, Rev string }
		Results []struct {
			Type             string `json:"$type"`
			URI, CID         string
			ValidationStatus string `json:"validationStatus"`
		}
	}
	if err = json.Unmarshal(raw, &result); err != nil {
		t.Fatal(err)
	}
	if code != 200 || len(result.Results) != 3 || result.Commit.CID == "" || result.Commit.CID == before.Root || result.Results[1].URI != result.Results[2].URI || result.Results[0].ValidationStatus != "valid" || result.Results[1].ValidationStatus != "valid" || result.Results[2].ValidationStatus != "valid" {
		t.Fatalf("ordered batch response status=%d length=%d", code, len(result.Results))
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.repo.getRecord?repo=alice.example.com&collection=app.bsky.feed.post&rkey=3jqfcqzm3fo2k", "", "")
	if code != 200 || !bytes.Contains(raw, []byte(`"text":"final"`)) {
		t.Fatalf("net batch record: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getRepo?did=did:web:alice.example.com", "", "")
	commit, _, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := c.Key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if code != 200 || commit.VerifySignature(pub) != nil {
		t.Fatalf("batch signed CAR: %d", code)
	}
	invalid := `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2m","value":{"$type":"app.bsky.feed.post","text":"orphan","createdAt":"2026-01-01T00:00:00Z"}},{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2n"}]}`
	code, _ = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, invalid)
	if code == 200 {
		t.Fatal("partially accepted invalid batch")
	}
	code, _ = request(t, http.MethodGet, base+"/xrpc/com.atproto.repo.getRecord?repo=did:web:alice.example.com&collection=app.bsky.feed.post&rkey=3jqfcqzm3fo2m", "", "")
	if code == 200 {
		t.Fatal("record escaped failed batch")
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getHead?did=did:web:alice.example.com", "", "")
	var after struct {
		Root string `json:"root"`
	}
	if err = json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if code != 200 || after.Root != result.Commit.CID {
		t.Fatalf("failed batch changed head: %d", code)
	}
	stale := `{"repo":"did:web:alice.example.com","swapCommit":"` + before.Root + `","writes":[]}`
	code, _ = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, stale)
	if code != 400 {
		t.Fatalf("stale head guard: %d", code)
	}
	for _, invalid := range []string{
		`{"repo":"did:web:alice.example.com","writes":null}`,
		`{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2p","value":null}]}`,
		`{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2k","value":{}}]}`,
		`{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#update","collection":"app.bsky.feed.post","value":{"$type":"app.bsky.feed.post"}}]}`,
		`{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#unknown","collection":"app.bsky.feed.post"}]}`,
		`{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","value":{"$type":"app.bsky.feed.post"},"extra":1}]}`,
	} {
		code, _ = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, invalid)
		if code != 400 {
			t.Errorf("invalid batch accepted: %d", code)
		}
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getHead?did=did:web:alice.example.com", "", "")
	if code != 200 || !bytes.Contains(raw, []byte(result.Commit.CID)) {
		t.Fatal("invalid wire batch changed accepted head")
	}
	createAuto := `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","value":{"$type":"app.bsky.feed.post","text":"automatic-one","createdAt":"2026-01-01T00:00:00Z"}},{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","value":{"$type":"app.bsky.feed.post","text":"automatic-two","createdAt":"2026-01-01T00:00:00Z"}}]}`
	code, raw = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, createAuto)
	var automatic struct {
		Commit  struct{ Rev string }
		Results []struct{ URI, CID string }
	}
	if err = json.Unmarshal(raw, &automatic); err != nil {
		t.Fatal(err)
	}
	if code != 200 || len(automatic.Results) != 2 || automatic.Results[0].URI == automatic.Results[1].URI || automatic.Results[0].CID == automatic.Results[1].CID {
		t.Fatalf("automatic keys: %d", code)
	}
	for _, item := range automatic.Results {
		prefix := "at://did:web:alice.example.com/app.bsky.feed.post/"
		if !strings.HasPrefix(item.URI, prefix) {
			t.Fatal("generated URI absent")
		}
		key := strings.TrimPrefix(item.URI, prefix)
		if automatic.Commit.Rev <= key {
			t.Fatal("revision did not advance past generated record key")
		}
	}
	code, raw = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.feed.post","value":{"$type":"app.bsky.feed.post","text":"automatic-next","createdAt":"2026-01-01T00:00:00Z"}}]}`)
	var next struct{ Results []struct{ URI string } }
	if err = json.Unmarshal(raw, &next); err != nil {
		t.Fatal(err)
	}
	if code != 200 || len(next.Results) != 1 || next.Results[0].URI == automatic.Results[0].URI || next.Results[0].URI == automatic.Results[1].URI {
		t.Fatalf("generated key collision: %d", code)
	}
	code, raw = request(t, http.MethodGet, base+"/xrpc/com.atproto.sync.getHead?did=did:web:alice.example.com", "", "")
	var headBeforeEmpty struct {
		Root string `json:"root"`
	}
	if err = json.Unmarshal(raw, &headBeforeEmpty); err != nil {
		t.Fatal(err)
	}
	if code != 200 {
		t.Fatalf("pre-empty head: %d", code)
	}
	code, raw = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, `{"repo":"did:web:alice.example.com","writes":[]}`)
	var emptyResult struct {
		Commit  struct{ CID string }
		Results []json.RawMessage
	}
	if err = json.Unmarshal(raw, &emptyResult); err != nil {
		t.Fatal(err)
	}
	if code != 200 || emptyResult.Commit.CID == headBeforeEmpty.Root || emptyResult.Results == nil || len(emptyResult.Results) != 0 {
		t.Fatalf("empty batch failed to advance once: %d", code)
	}
	many := make([]string, 201)
	for i := range many {
		many[i] = `{"$type":"com.atproto.repo.applyWrites#delete","collection":"app.bsky.feed.post","rkey":"3jqfcqzm3fo2k"}`
	}
	code, _ = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.applyWrites", auth.Token, `{"repo":"did:web:alice.example.com","writes":[`+strings.Join(many, ",")+`]}`)
	if code != 400 {
		t.Fatalf("oversized batch accepted: %d", code)
	}
	if err = app.drain(ctx); err != nil {
		t.Fatal(err)
	}
	progress, err := app.log.Range(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if progress.HighWater != 5 {
		t.Fatalf("batches generated wrong event count: %d", progress.HighWater)
	}
}
