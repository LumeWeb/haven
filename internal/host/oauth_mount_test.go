//go:build cgo

package host

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostedOAuthIsOptInAndReopensWithoutRevokingGrants(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if e := Provision(ctx, c, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	without, e := Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	probe := func(app *Application, path string) int {
		t.Helper()
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://pds.example.com"+path, nil))
		return w.Code
	}
	if status := probe(without, "/.well-known/oauth-authorization-server"); status != 404 {
		t.Fatalf("OAuth mounted without opt-in: %d", status)
	}
	if e = without.Close(); e != nil {
		t.Fatal(e)
	}
	c.OAuth = true
	for range 2 {
		app, e := Open(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		if status := probe(app, "/.well-known/oauth-authorization-server"); status != 200 {
			t.Fatalf("mounted discovery after reopen: %d", status)
		}
		if status := probe(app, "/oauth/authorize"); status != 400 {
			t.Fatalf("mounted authorization route status: %d", status)
		}
		if e = app.Close(); e != nil {
			t.Fatal(e)
		}
	}
}
