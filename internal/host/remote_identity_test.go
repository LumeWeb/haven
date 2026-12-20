//go:build cgo

package host

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestRemoteIdentityPublicOnlyDialAndOrigins(t *testing.T) {
	for _, address := range []string{"127.0.0.1:443", "10.0.0.1:443", "192.0.2.1:443", "[::1]:443", "[2001:db8::1]:443"} {
		if err := checkPublicDial("tcp4", address); err == nil {
			t.Errorf("accepted private or reserved %s", address)
		}
	}
	if err := checkPublicDial("tcp4", "8.8.8.8:443"); err != nil {
		t.Fatal(err)
	}
	if err := checkPublicDial("tcp6", "[2606:4700:4700::1111]:443"); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"http://plc.directory", "https://localhost", "https://127.0.0.1", "https://plc.directory/other", "https://alice:secret@plc.directory", "https://plc.directory#fragment"} {
		if _, err := NewRemoteIdentity(origin); err == nil {
			t.Errorf("accepted unsafe origin %s", origin)
		}
	}
	identity, err := NewRemoteIdentity("https://plc.directory")
	if err != nil {
		t.Fatal(err)
	}
	if identity.client.Transport.(*http.Transport).Proxy != nil {
		t.Fatal("identity fetch trusts environment proxy")
	}
	appViewClient := newPublicHTTPClient(8 * time.Second)
	transport := appViewClient.Transport.(*http.Transport)
	if transport.Proxy != nil || transport.TLSClientConfig == nil || transport.TLSClientConfig.InsecureSkipVerify || appViewClient.Timeout != 8*time.Second {
		t.Fatal("AppView outbound client bypasses verified public TLS policy")
	}
}
func TestAppViewProductionClientRefusesPrivateHTTPSDial(t *testing.T) {
	calls := 0
	private := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls++ }))
	defer private.Close()
	request, err := http.NewRequest(http.MethodGet, private.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := newPublicHTTPClient(2 * time.Second).Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if !errors.Is(err, core.ErrDenied) || calls != 0 {
		t.Fatalf("production AppView transport reached a private address: %v calls=%d", err, calls)
	}
}
func TestRemoteIdentityDIDWebAndPLCTargets(t *testing.T) {
	identity, err := NewRemoteIdentity("https://plc.directory")
	if err != nil {
		t.Fatal(err)
	}
	var target string
	identity.client = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		target = r.URL.String()
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"id":"test"}`)), Header: make(http.Header), Request: r}, nil
	})}
	for _, tc := range []struct {
		did string
		url string
	}{{"did:web:alice.example.com", "https://alice.example.com/.well-known/did.json"}, {"did:web:alice.example.com:user:alice", "https://alice.example.com/user/alice/did.json"}, {"did:plc:ewvi7nxzyoun6zhxrhs64oiz", "https://plc.directory/did:plc:ewvi7nxzyoun6zhxrhs64oiz"}} {
		if _, err := identity.FetchDocument(context.Background(), syntax.DID(tc.did)); err != nil {
			t.Fatalf("%s: %v", tc.did, err)
		}
		if target != tc.url {
			t.Errorf("%s fetched %s", tc.did, target)
		}
	}
	for _, did := range []string{"did:web:alice.example.com:%2e%2e", "did:web:localhost"} {
		if _, err := identity.FetchDocument(context.Background(), syntax.DID(did)); err == nil {
			t.Errorf("accepted unsafe DID %s", did)
		}
	}
}
