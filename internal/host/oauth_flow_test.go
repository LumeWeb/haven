//go:build cgo

package host

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type hostedClientDocuments map[string][]byte

func (d hostedClientDocuments) Fetch(_ context.Context, target string) ([]byte, error) {
	if b, ok := d[target]; ok {
		return b, nil
	}
	return nil, fmt.Errorf("unexpected client metadata %q", target)
}
func oauthDigestBytes(b []byte) string {
	h := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(h[:])
}
func oauthTestProof(t *testing.T, key *ecdsa.PrivateKey, nonce, jti, method, target, token string) string {
	t.Helper()
	enc := func(v any) string {
		b, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	coord := func(v []byte) string {
		out := make([]byte, 32)
		copy(out[32-len(v):], v)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	head := enc(map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": map[string]string{"kty": "EC", "crv": "P-256", "x": coord(key.X.Bytes()), "y": coord(key.Y.Bytes())}})
	claims := map[string]any{"htm": method, "htu": target, "jti": jti, "iat": time.Now().Unix(), "nonce": nonce}
	if token != "" {
		claims["ath"] = oauthDigestBytes([]byte(token))
	}
	unsigned := head + "." + enc(claims)
	digest := sha256.Sum256([]byte(unsigned))
	r, s, e := ecdsa.Sign(rand.Reader, key, digest[:])
	if e != nil {
		t.Fatal(e)
	}
	signature := make([]byte, 64)
	copy(signature[32-len(r.Bytes()):32], r.Bytes())
	copy(signature[64-len(s.Bytes()):], s.Bytes())
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}
func TestHostedOAuthOwnerConsentTokenResourceAndReopen(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	c.OAuth = true
	clientID := "https://client.example.com/metadata"
	c.OAuthDocuments = hostedClientDocuments{clientID: []byte(`{"client_id":"` + clientID + `","token_endpoint_auth_method":"none","dpop_bound_access_tokens":true,"scope":"atproto transition:generic","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"redirect_uris":["https://client.example.com/callback"]}`)}
	if e := Provision(ctx, c, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if app != nil {
			_ = app.Close()
		}
	}()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	call := func(method, path string, form url.Values, body string, headers map[string]string, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		payload := body
		if form != nil {
			payload = form.Encode()
		}
		r := httptest.NewRequest(method, c.Endpoint+path, strings.NewReader(payload))
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}
	form := url.Values{"client_id": {clientID}, "response_type": {"code"}, "scope": {"atproto transition:generic"}, "redirect_uri": {"https://client.example.com/callback"}, "state": {"opaque"}, "code_challenge_method": {"S256"}, "code_challenge": {oauthDigestBytes([]byte(strings.Repeat("v", 43)))}}
	par := call("POST", "/oauth/par", form, "", nil, nil)
	if par.Code != 400 || par.Header().Get("DPoP-Nonce") == "" {
		t.Fatalf("PAR nonce challenge missing: %d %s", par.Code, par.Body.String())
	}
	parProof := oauthTestProof(t, key, par.Header().Get("DPoP-Nonce"), "par-host", "POST", c.Endpoint+"/oauth/par", "")
	par = call("POST", "/oauth/par", form, "", map[string]string{"DPoP": parProof}, nil)
	var pushed struct {
		RequestURI string `json:"request_uri"`
	}
	if par.Code != 201 || json.Unmarshal(par.Body.Bytes(), &pushed) != nil || pushed.RequestURI == "" {
		t.Fatalf("PAR rejected: %d %s", par.Code, par.Body.String())
	}
	page := call("GET", "/oauth/authorize?"+url.Values{"client_id": {clientID}, "request_uri": {pushed.RequestURI}}.Encode(), nil, "", nil, nil)
	cookies := page.Result().Cookies()
	csrf := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(page.Body.String())
	if page.Code != 200 || len(cookies) != 1 || len(csrf) != 2 || !cookies[0].Secure {
		t.Fatalf("owner browser unavailable: %d %s", page.Code, page.Body.String())
	}
	owner := url.Values{"client_id": {clientID}, "request_uri": {pushed.RequestURI}, "csrf": {csrf[1]}, "action": {"login"}, "username": {c.Handle.String()}, "password": {c.Password}}
	login := call("POST", "/oauth/authorize", owner, "", map[string]string{"Origin": c.Endpoint}, cookies[0])
	if login.Code != 200 {
		t.Fatalf("owner login denied: %d %s", login.Code, login.Body.String())
	}
	consent := url.Values{"client_id": {clientID}, "request_uri": {pushed.RequestURI}, "csrf": {csrf[1]}, "action": {"approve"}, "generic": {"yes"}}
	approved := call("POST", "/oauth/authorize", consent, "", map[string]string{"Origin": c.Endpoint}, cookies[0])
	location, e := url.Parse(approved.Header().Get("Location"))
	if e != nil || approved.Code != 303 || location.Query().Get("code") == "" {
		t.Fatalf("owner consent failed: %d %s", approved.Code, approved.Header().Get("Location"))
	}
	code := location.Query().Get("code")
	redeem := url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {strings.Repeat("v", 43)}, "redirect_uri": {"https://client.example.com/callback"}}
	tokenProof := oauthTestProof(t, key, par.Header().Get("DPoP-Nonce"), "token-host", "POST", c.Endpoint+"/oauth/token", "")
	issued := call("POST", "/oauth/token", redeem, "", map[string]string{"DPoP": tokenProof}, nil)
	var tokens map[string]any
	if issued.Code != 200 || json.Unmarshal(issued.Body.Bytes(), &tokens) != nil || tokens["scope"] != "atproto transition:generic" {
		t.Fatalf("token exchange failed: %d %s", issued.Code, issued.Body.String())
	}
	access, ok := tokens["access_token"].(string)
	if !ok || access == "" {
		t.Fatal("missing access token")
	}
	legacy := call("POST", "/xrpc/com.atproto.server.createSession", nil, `{"identifier":"alice.example.com","password":"owner-only-test-password"}`, nil, nil)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if legacy.Code != 200 || json.Unmarshal(legacy.Body.Bytes(), &session) != nil || session.AccessJWT == "" {
		t.Fatalf("legacy session lost with OAuth enabled: %d %s", legacy.Code, legacy.Body.String())
	}
	payload := `{"repo":"did:web:alice.example.com","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"oauth persisted","createdAt":"2026-01-01T00:00:00Z"}}`
	writePath := "/xrpc/com.atproto.repo.createRecord"
	if withLegacy := call("POST", writePath, nil, payload, map[string]string{"Authorization": "Bearer " + session.AccessJWT}, nil); withLegacy.Code != 200 {
		t.Fatalf("OAuth mounting broke legacy Bearer write: %d %s", withLegacy.Code, withLegacy.Body.String())
	}
	if downgraded := call("POST", writePath, nil, payload, map[string]string{"Authorization": "Bearer " + session.AccessJWT, "DPoP": "invalid"}, nil); downgraded.Code != 401 {
		t.Fatalf("malformed DPoP fell back to legacy Bearer: %d", downgraded.Code)
	}
	challenge := call("POST", writePath, nil, payload, nil, nil)
	nonce := challenge.Header().Get("DPoP-Nonce")
	if challenge.Code != 401 || nonce == "" {
		t.Fatalf("resource nonce challenge failed: %d %s", challenge.Code, challenge.Body.String())
	}
	proof := oauthTestProof(t, key, nonce, "resource-host", "POST", c.Endpoint+writePath, access)
	created := call("POST", writePath, nil, payload, map[string]string{"Authorization": "DPoP " + access, "DPoP": proof}, nil)
	if created.Code != 200 || created.Header().Get("DPoP-Nonce") == "" {
		t.Fatalf("resource write denied: %d %s", created.Code, created.Body.String())
	}
	if replay := call("POST", writePath, nil, payload, map[string]string{"Authorization": "DPoP " + access, "DPoP": proof}, nil); replay.Code != 401 {
		t.Fatalf("replayed resource proof accepted: %d", replay.Code)
	}
	restricted := `{"repo":"did:web:alice.example.com","collection":"chat.bsky.convo","record":{"$type":"chat.bsky.convo","text":"not a permitted generic record"}}`
	restrictedProof := oauthTestProof(t, key, created.Header().Get("DPoP-Nonce"), "restricted-collection", "POST", c.Endpoint+writePath, access)
	if denied := call("POST", writePath, nil, restricted, map[string]string{"Authorization": "DPoP " + access, "DPoP": restrictedProof}, nil); denied.Code != 403 {
		t.Fatalf("OAuth grant escaped excluded collection: %d %s", denied.Code, denied.Body.String())
	}
	if ownerOnly := call("POST", "/xrpc/com.atproto.server.deactivateAccount", nil, `{}`, map[string]string{"Authorization": "DPoP " + access}, nil); ownerOnly.Code != 401 {
		t.Fatalf("OAuth grant reached owner lifecycle: %d", ownerOnly.Code)
	}
	if e = app.Close(); e != nil {
		t.Fatal(e)
	}
	app = nil
	app, e = Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	fresh := oauthTestProof(t, key, created.Header().Get("DPoP-Nonce"), "resource-reopen", "POST", c.Endpoint+writePath, access)
	after := call("POST", writePath, nil, payload, map[string]string{"Authorization": "DPoP " + access, "DPoP": fresh}, nil)
	if after.Code != 200 {
		t.Fatalf("OAuth access lost after physical reopen: %d %s", after.Code, after.Body.String())
	}
	refresh, ok := tokens["refresh_token"].(string)
	if !ok || refresh == "" {
		t.Fatal("missing refresh token")
	}
	refreshForm := url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {refresh}}
	refreshProof := oauthTestProof(t, key, issued.Header().Get("DPoP-Nonce"), "refresh-reopen", "POST", c.Endpoint+"/oauth/token", "")
	rotated := call("POST", "/oauth/token", refreshForm, "", map[string]string{"DPoP": refreshProof}, nil)
	var next map[string]any
	if rotated.Code != 200 || json.Unmarshal(rotated.Body.Bytes(), &next) != nil {
		t.Fatalf("reopened refresh denied: %d %s", rotated.Code, rotated.Body.String())
	}
	newAccess, ok := next["access_token"].(string)
	if !ok || newAccess == access {
		t.Fatalf("refresh did not rotate access token: %v", next)
	}
	fresh = oauthTestProof(t, key, after.Header().Get("DPoP-Nonce"), "old-access-revoked", "POST", c.Endpoint+writePath, access)
	if rejected := call("POST", writePath, nil, payload, map[string]string{"Authorization": "DPoP " + access, "DPoP": fresh}, nil); rejected.Code != 401 {
		t.Fatalf("refresh retained old access: %d", rejected.Code)
	}
	if e = app.Close(); e != nil {
		t.Fatal(e)
	}
	app = nil
	c.OAuthReset = true
	app, e = Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	fresh = oauthTestProof(t, key, after.Header().Get("DPoP-Nonce"), "reset-revoked", "POST", c.Endpoint+writePath, newAccess)
	if rejected := call("POST", writePath, nil, payload, map[string]string{"Authorization": "DPoP " + newAccess, "DPoP": fresh}, nil); rejected.Code != 401 {
		t.Fatalf("explicit reset retained access: %d", rejected.Code)
	}
}
