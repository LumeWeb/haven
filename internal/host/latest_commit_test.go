//go:build cgo

package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLegacyLatestCommitMatchesSelectedSignedHead(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if e := Provision(ctx, c, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = app.Close() }()
	r := httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.sync.getLatestCommit?did="+c.DID.String(), nil)
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, r)
	var payload struct{ CID, Rev string }
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &payload) != nil {
		t.Fatalf("legacy latest commit: %d %s", w.Code, w.Body)
	}
	state, e := app.actor.Current(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if payload.CID != state.Head.Commit.String() || payload.Rev != state.Head.Rev.String() {
		t.Fatalf("wrong signed head: %+v", payload)
	}
}
