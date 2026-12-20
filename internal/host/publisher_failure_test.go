//go:build cgo

package host

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestPublisherFailureStopsProcessWithAcceptedIntentRecoverable(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	// Inject a lost sink *after* startup. Actor acceptance must outlive it.
	if err = app.log.Close(); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	base := "http://" + listener.Addr().String()
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	finished := make(chan error, 1)
	go func() { finished <- app.Run(serveCtx, listener) }()
	status, raw := request(t, http.MethodPost, base+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &session); err != nil {
		t.Fatal(err)
	}
	if status != 200 || session.AccessJWT == "" {
		t.Fatalf("login status %d", status)
	}
	status, _ = request(t, http.MethodPost, base+"/xrpc/com.atproto.repo.createRecord", session.AccessJWT, `{"repo":"did:web:alice.example.com","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"retained","createdAt":"2026-01-01T00:00:00Z"}}`)
	if status != 200 {
		t.Fatalf("accepted record status %d", status)
	}
	select {
	case err = <-finished:
		if err == nil {
			t.Fatal("publisher failure was silently ignored")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("failed publisher kept listener running")
	}
	fresh, err := Open(ctx, c)
	if err != nil {
		t.Fatalf("unpublished accepted intent lost: %v", err)
	}
	if err = fresh.Close(); err != nil {
		t.Fatal(err)
	}
}
