//go:build cgo

package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/auth"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/legacyauth"
)

type serviceAuthDirectory struct{ who *identity.Identity }

func (d serviceAuthDirectory) LookupHandle(context.Context, syntax.Handle) (*identity.Identity, error) {
	return d.who, nil
}
func (d serviceAuthDirectory) LookupDID(context.Context, syntax.DID) (*identity.Identity, error) {
	return d.who, nil
}
func (d serviceAuthDirectory) Lookup(context.Context, syntax.AtIdentifier) (*identity.Identity, error) {
	return d.who, nil
}
func (d serviceAuthDirectory) Purge(context.Context, syntax.AtIdentifier) error { return nil }
func TestOutboundMigrationServiceAuthRequiresOwnerOrPrivilegedAppPassword(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	c.MigrationDestination = "did:web:new-pds.example.com#atproto_pds"
	if e := Provision(ctx, c, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = app.Close() }()
	engine, _, e := credentialEngine(c, app.actor)
	if e != nil {
		t.Fatal(e)
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		t.Fatal(e)
	}
	owner, e := engine.LoginOwner(ctx, c.Handle.String(), c.Password)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := c.Key.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	endpoint := "/xrpc/com.atproto.server.getServiceAuth?aud=" + url.QueryEscape(c.MigrationDestination) + "&lxm=com.atproto.server.createAccount"
	call := func(token, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}
	recommended := call(owner.AccessJWT, "/xrpc/com.atproto.identity.getRecommendedDidCredentials")
	if recommended.Code != http.StatusOK || !strings.Contains(recommended.Body.String(), pub.DIDKey()) {
		t.Fatalf("active recommendation: %d %s", recommended.Code, recommended.Body)
	}
	if w := call("", "/xrpc/com.atproto.identity.getRecommendedDidCredentials"); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous recommendation: %d", w.Code)
	}
	reserve := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", strings.NewReader(`{}`))
	reserve.Header.Set("Content-Type", "application/json")
	rw := httptest.NewRecorder()
	app.Handler().ServeHTTP(rw, reserve)
	if rw.Code != http.StatusOK || !strings.Contains(rw.Body.String(), pub.DIDKey()) {
		t.Fatalf("active reservation: %d %s", rw.Code, rw.Body)
	}
	w := call(owner.AccessJWT, endpoint)
	if w.Code != http.StatusOK {
		t.Fatalf("owner token denied: %d %s", w.Code, w.Body)
	}
	var proof struct {
		Token string `json:"token"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &proof); e != nil || proof.Token == "" {
		t.Fatalf("outbound proof: %v %s", e, w.Body)
	}
	doc := identity.DIDDocument{DID: c.DID, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}}
	parsed := identity.ParseIdentity(&doc)
	method := syntax.NSID("com.atproto.server.createAccount")
	verifier := auth.ServiceAuthValidator{Audience: c.MigrationDestination, Dir: serviceAuthDirectory{who: &parsed}}
	if did, e := verifier.Validate(ctx, proof.Token, &method); e != nil || did != c.DID {
		t.Fatalf("independent verifier rejected source token: %s %v", did, e)
	}
	exp := time.Now().Unix() + 120
	w = call(owner.AccessJWT, endpoint+"&exp="+strconv.FormatInt(exp, 10))
	if w.Code != http.StatusOK {
		t.Fatalf("bounded requested expiry: %d %s", w.Code, w.Body)
	}
	if e = json.Unmarshal(w.Body.Bytes(), &proof); e != nil {
		t.Fatal(e)
	}
	parts := strings.Split(proof.Token, ".")
	if len(parts) != 3 {
		t.Fatal("invalid service JWT")
	}
	claims, e := base64.RawURLEncoding.DecodeString(parts[1])
	if e != nil {
		t.Fatal(e)
	}
	var dates struct {
		Expires int64 `json:"exp"`
	}
	if e = json.Unmarshal(claims, &dates); e != nil || dates.Expires != exp {
		t.Fatalf("requested expiry changed: %d vs %d %v", dates.Expires, exp, e)
	}
	if w = call(owner.AccessJWT, endpoint+"&exp="+strconv.FormatInt(time.Now().Unix()+7200, 10)); w.Code == http.StatusOK {
		t.Fatal("two-hour service token issued")
	}
	if w = call(owner.AccessJWT, "/xrpc/com.atproto.server.getServiceAuth?aud=did:web:attacker.example.com&lxm=com.atproto.server.createAccount"); w.Code == http.StatusOK {
		t.Fatal("unconfigured destination obtained source proof")
	}
	for _, aud := range []string{"did:web:new-pds.example.com#other", "did:web:new-pds.example.com#", "did:web:new-pds.example.com#atproto_pds#extra"} {
		if w = call(owner.AccessJWT, "/xrpc/com.atproto.server.getServiceAuth?aud="+url.QueryEscape(aud)+"&lxm=com.atproto.server.createAccount"); w.Code == http.StatusOK {
			t.Fatalf("unconfigured or malformed fragment accepted: %q", aud)
		}
	}
	if w = call(owner.AccessJWT, "/xrpc/com.atproto.server.getServiceAuth?aud="+url.QueryEscape(c.MigrationDestination)+"&lxm=com.atproto.repo.importRepo"); w.Code == http.StatusOK {
		t.Fatal("unconfigured method obtained source proof")
	}
	if w = call("", endpoint); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous source proof: %d", w.Code)
	}
	access, e := engine.Verify(ctx, owner.AccessJWT, legacyauth.AccessUse)
	if e != nil {
		t.Fatal(e)
	}
	secret, e := engine.CreateApp(ctx, access.Reference, "migration-proxy", false)
	if e != nil {
		t.Fatal(e)
	}
	appPassword, e := engine.Login(ctx, c.Handle.String(), secret.Password)
	if e != nil {
		t.Fatal(e)
	}
	if w = call(appPassword.AccessJWT, endpoint); w.Code != http.StatusForbidden {
		t.Fatalf("app password obtained source proof: %d", w.Code)
	}
	privileged, e := engine.CreateApp(ctx, access.Reference, "migration-privileged", true)
	if e != nil {
		t.Fatal(e)
	}
	privilegedPassword, e := engine.Login(ctx, c.Handle.String(), privileged.Password)
	if e != nil {
		t.Fatal(e)
	}
	w = call(privilegedPassword.AccessJWT, endpoint)
	if w.Code != http.StatusOK {
		t.Fatalf("privileged app password denied source proof: %d %s", w.Code, w.Body)
	}
	var privilegedProof struct {
		Token string `json:"token"`
	}
	if e = json.Unmarshal(w.Body.Bytes(), &privilegedProof); e != nil || privilegedProof.Token == "" {
		t.Fatalf("privileged app proof: %v %s", e, w.Body)
	}
}
