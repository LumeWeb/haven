//go:build cgo

package host

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type appViewFixture func(*http.Request) (*http.Response, error)

func (f appViewFixture) Do(r *http.Request) (*http.Response, error) { return f(r) }
func TestMountedAppViewProxyUsesCurrentLegacyGrantAndReservedRoutes(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	calls := 0
	c.AppViewDID = "did:web:appview.example.com"
	c.AppViewURL = "https://appview.example.com"
	c.AppViewClient = appViewFixture(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.String() != "https://appview.example.com/xrpc/app.bsky.feed.getTimeline?limit=2" || r.Header.Get("Atproto-Accept-Labelers") != "did:plc:labeler" || r.Header.Get("Accept-Language") != "en-US" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ey") || r.Header.Get("Cookie") != "" {
			t.Fatalf("unexpected forwarding: %+v", r)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Atproto-Repo-Rev": []string{"3jqfcqzm3fo2j"}}, Body: io.NopCloser(strings.NewReader(`{"feed":[]}`))}, nil
	})
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(app.Handler())
	code, raw := request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &session); err != nil {
		t.Fatal(err)
	}
	if code != 200 || session.AccessJWT == "" {
		t.Fatalf("login: %d", code)
	}
	path := "/xrpc/app.bsky.feed.getTimeline?limit=2"
	call := func(method, token, proxy string) (int, string, string) {
		t.Helper()
		req, e := http.NewRequest(method, server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if proxy != "" {
			req.Header.Set("Atproto-Proxy", proxy)
		}
		req.Header.Set("Atproto-Accept-Labelers", "did:plc:labeler")
		req.Header.Set("Accept-Language", "en-US")
		req.Header.Set("Cookie", "private-cookie")
		resp, e := http.DefaultClient.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = resp.Body.Close() }()
		body, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		return resp.StatusCode, string(body), resp.Header.Get("Atproto-Repo-Rev")
	}
	code, _, _ = call(http.MethodGet, "", "")
	if code != 401 || calls != 0 {
		t.Fatalf("unauthenticated request proxied: %d", code)
	}
	code, _, _ = call(http.MethodPost, session.AccessJWT, "")
	if code != 405 || calls != 0 {
		t.Fatalf("POST proxied: %d", code)
	}
	code, _, _ = call(http.MethodGet, session.AccessJWT, "did:web:wrong.example.com#bsky_appview")
	if code != 403 || calls != 0 {
		t.Fatalf("wrong proxy audience: %d", code)
	}
	code, body, revision := call(http.MethodGet, session.AccessJWT, c.AppViewDID.String()+"#bsky_appview")
	if code != 200 || body != `{"feed":[]}` || revision != "3jqfcqzm3fo2j" || calls != 1 {
		t.Fatalf("GET proxy: %d %q %q calls=%d", code, body, revision, calls)
	}
	code, _ = request(t, http.MethodGet, server.URL+"/xrpc/app.bsky.actor.getPreferences", session.AccessJWT, "")
	if code != 200 || calls != 1 {
		t.Fatalf("reserved local preference proxied: %d", code)
	}
	code, _ = request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.deactivateAccount", session.AccessJWT, `{}`)
	if code != 200 {
		t.Fatalf("deactivate: %d", code)
	}
	code, _, _ = call(http.MethodGet, session.AccessJWT, "")
	if code != 403 || calls != 1 {
		t.Fatalf("inactive actor proxy: %d", code)
	}
	server.Close()
	if err = app.Close(); err != nil {
		t.Fatal(err)
	}
	c.AppViewClient = nil
	c.AppViewURL = ""
	c.AppViewDID = ""
	app, err = Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	server = httptest.NewServer(app.Handler())
	defer server.Close()
	code, _ = request(t, http.MethodGet, server.URL+path, session.AccessJWT, "")
	if code != 404 {
		t.Fatalf("disabled AppView capability forwarded: %d", code)
	}
}
