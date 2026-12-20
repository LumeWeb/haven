//go:build cgo

package integration_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	sessionhttp "go.lumeweb.com/hearth/transport/http"
)

func TestLegacySessionHTTPAcrossIndependentActorAndCredentialReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	binding := legacyauth.Binding{Actor: testDID, Service: testServiceDID, RepoPublicKey: pub.DIDKey()}
	open := func(first bool) (*sqlite.Authority, *httptest.Server) {
		fixture := openTestRepository(t, ctx, dir, key)
		if first {
			initializeTestRepository(t, ctx, fixture.repo)
		}
		store, e := sqlite.NewCredentialStore(fixture.state, binding)
		if e != nil {
			t.Fatal(e)
		}
		auth, e := legacyauth.New(legacyauth.Config{Binding: binding, Handle: testHandle, Store: store})
		if e != nil {
			t.Fatal(e)
		}
		// Initialize verifies retained credentials on reopen; Reset intentionally
		// revokes all sessions and must not be used for an ordinary restart.
		if e = auth.Initialize(ctx, testPassword); e != nil {
			t.Fatal(e)
		}
		h, e := sessionhttp.NewSessionHandler(binding.Actor, testHandle, auth, fixture.state)
		if e != nil {
			t.Fatal(e)
		}
		return fixture.state, httptest.NewServer(h)
	}
	actor, server := open(true)
	request, e := http.NewRequest(http.MethodPost, server.URL+endpointCreateSession, strings.NewReader(loginBody(testPassword)))
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set(testContentType, testJSON)
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	var issued struct {
		AccessJWT, RefreshJWT string
		Active                bool
	}
	if e = json.NewDecoder(response.Body).Decode(&issued); e != nil {
		t.Fatal(e)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || issued.AccessJWT == "" || issued.RefreshJWT == "" || !issued.Active {
		t.Fatalf("first login status %d", response.StatusCode)
	}
	server.Close()
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	actor, server = open(false)
	defer func() { _ = actor.Close() }()
	defer server.Close()
	request, e = http.NewRequest(http.MethodGet, server.URL+endpointGetSession, nil)
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set(testAuthorization, testBearer+issued.AccessJWT)
	response, e = http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	var existing struct {
		Active bool
		DID    string
	}
	if e = json.NewDecoder(response.Body).Decode(&existing); e != nil {
		t.Fatal(e)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || !existing.Active || existing.DID != binding.Actor.String() {
		t.Fatalf("reopened session status %d active=%v", response.StatusCode, existing.Active)
	}
	if err = actor.Transition(ctx, core.AccountActive, core.AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	request, e = http.NewRequest(http.MethodGet, server.URL+endpointGetSession, nil)
	if e != nil {
		t.Fatal(e)
	}
	request.Header.Set(testAuthorization, testBearer+issued.AccessJWT)
	response, e = http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	if e = json.NewDecoder(response.Body).Decode(&existing); e != nil {
		t.Fatal(e)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || existing.Active {
		t.Fatalf("deactivation not reflected: %d active=%v", response.StatusCode, existing.Active)
	}
}
