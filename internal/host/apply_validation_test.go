//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestApplyWritesValidationStatusAndExplicitOverride(t *testing.T) {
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
	code, raw := request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		Token string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &session); err != nil {
		t.Fatal(err)
	}
	if code != 200 || session.Token == "" {
		t.Fatalf("login: %d", code)
	}
	call := func(body string) (int, []byte) {
		return request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.repo.applyWrites", session.Token, body)
	}
	unknown := `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"example.other.note","rkey":"one","value":{"$type":"example.other.note","text":"hello"}}]}`
	code, raw = call(unknown)
	if code != 200 || !bytes.Contains(raw, []byte(`"validationStatus":"unknown"`)) {
		t.Fatalf("default unknown schema status: %d %s", code, raw)
	}
	required := `{"repo":"did:web:alice.example.com","validate":true,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"example.other.note","rkey":"two","value":{"$type":"example.other.note","text":"new"}}]}`
	code, _ = call(required)
	if code != 400 {
		t.Fatalf("required unknown schema accepted: %d", code)
	}
	invalidKnown := `{"repo":"did:web:alice.example.com","writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.actor.profile","rkey":"self","value":{"$type":"app.bsky.actor.profile","displayName":5}}]}`
	code, _ = call(invalidKnown)
	if code != 400 {
		t.Fatalf("invalid known schema accepted by default: %d", code)
	}
	disabled := `{"repo":"did:web:alice.example.com","validate":false,"writes":[{"$type":"com.atproto.repo.applyWrites#create","collection":"app.bsky.actor.profile","rkey":"self","value":{"$type":"app.bsky.actor.profile","displayName":5}}]}`
	code, raw = call(disabled)
	if code != 200 || bytes.Contains(raw, []byte(`"validationStatus"`)) {
		t.Fatalf("disabled validation status: %d %s", code, raw)
	}
	code, _ = call(`{"repo":"did:web:alice.example.com","validate":null,"writes":[]}`)
	if code != 400 {
		t.Fatalf("null validation accepted: %d", code)
	}
}
