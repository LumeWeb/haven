//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

func TestPrepareImportRequiresPublishedSourceAndBoundServiceProof(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	publishedDestination := c.Identity
	sourceKey, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	pub, e := sourceKey.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	sourceEndpoint := "https://old-pds.example.com"
	doc := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://" + c.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: sourceEndpoint}}}
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	c.Identity = localEvidence{did: c.DID, document: raw}
	method := syntax.NSID("com.atproto.server.createAccount")
	proof, e := core.SignServiceAuth(ctx, repoSigner{sourceKey}, c.DID, c.ServiceDID, method, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	wrong, e := core.SignServiceAuth(ctx, repoSigner{sourceKey}, c.DID, "did:web:other.example.com", method, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareImport(ctx, c, sourceEndpoint, wrong, "3jqfcqzm3fo2j"); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("wrong audience provisioned actor: %v", e)
	}
	if _, e = os.Stat(filepath.Join(c.DataDir, "actor.sqlite")); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("rejected proof wrote actor database: %v", e)
	}
	if e = PrepareImport(ctx, c, sourceEndpoint, proof, "3jqfcqzm3fo2j"); e != nil {
		t.Fatalf("source-bound preparation: %v", e)
	}
	actor, e := sqlite.Open(ctx, filepath.Join(c.DataDir, "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	phase, e := actor.Status(ctx)
	if e != nil || phase != core.AccountPrepared {
		t.Fatalf("wrong prepared phase: %s %v", phase, e)
	}
	stored, e := actor.PreparedSource(ctx)
	if e != nil || stored.SourceKey != pub.DIDKey() || stored.SourceEndpoint != sourceEndpoint || stored.DestinationKey == stored.SourceKey || stored.ProofID == "" {
		t.Fatalf("missing independent source evidence: %+v %v", stored, e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	if e = PrepareImport(ctx, c, sourceEndpoint, proof, "3jqfcqzm3fo2j"); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("admission proof replay: %v", e)
	}
	c.Identity = publishedDestination
	app, e := Open(ctx, c)
	if app != nil {
		_ = app.Close()
	}
	if !errors.Is(e, core.ErrDenied) {
		t.Fatalf("prepared source unexpectedly served as active destination: %v", e)
	}
}
func TestPreparedPLCSubmitRouteRefusesBeforeSignedImport(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("private PLC rotation-key loader is Linux-only")
	}
	ctx := t.Context()
	c := testConfig(t, t.TempDir())
	c.DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	source, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	pub, e := source.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	sourceEndpoint := "https://old-pds.example.com"
	doc := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://" + c.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: sourceEndpoint}}}
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	c.Identity = localEvidence{did: c.DID, document: raw}
	proof, e := core.SignServiceAuth(ctx, repoSigner{source}, c.DID, c.ServiceDID, "com.atproto.server.createAccount", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareImport(ctx, c, sourceEndpoint, proof, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	actor, e := sqlite.Open(ctx, filepath.Join(c.DataDir, "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	engine, _, e := credentialEngine(c, actor)
	if e != nil {
		t.Fatal(e)
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		t.Fatal(e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	rotation, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	privateDir, e := os.MkdirTemp(home, "haven-prepared-plc-*")
	if e != nil {
		t.Skipf("no private owned home for PLC key test: %v", e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(privateDir) })
	c.PLCRotationKeyFile = filepath.Join(privateDir, "rotation.key")
	if e = os.WriteFile(c.PLCRotationKeyFile, []byte(hex.EncodeToString(rotation.Bytes())), 0600); e != nil {
		t.Fatal(e)
	}
	c.PLCSubmit = true
	c.PLCOrigin = "https://plc.example.com"
	c.PLCClient = &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Fatal("unaccepted import contacted PLC")
		return nil, nil
	})}
	originalIdentity := c.Identity
	destinationKey, e := c.Key.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	published := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://" + c.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: destinationKey.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: c.Endpoint}}}
	destinationDoc, e := json.Marshal(published)
	if e != nil {
		t.Fatal(e)
	}
	c.Identity = localEvidence{did: c.DID, document: destinationDoc}
	if opened, check := OpenPrepared(ctx, c); opened != nil || !errors.Is(check, core.ErrDenied) {
		if opened != nil {
			_ = opened.Close()
		}
		t.Fatalf("unimported prepared actor reopened after destination publication: %v", check)
	}
	c.Identity = originalIdentity
	app, e := OpenPrepared(ctx, c)
	if e != nil {
		t.Fatalf("prepared-only PLC submission unavailable: %v", e)
	}
	defer func() { _ = app.Close() }()
	loginBody, _ := json.Marshal(map[string]string{"identifier": c.Handle.String(), "password": c.Password})
	login := httptest.NewRecorder()
	loginRequest := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", bytes.NewReader(loginBody))
	loginRequest.Header.Set("Content-Type", "application/json")
	app.Handler().ServeHTTP(login, loginRequest)
	var token struct {
		AccessJWT string `json:"accessJwt"`
	}
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &token) != nil || token.AccessJWT == "" {
		t.Fatalf("prepared owner login %d %s", login.Code, login.Body)
	}
	submit := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.identity.submitPlcOperation", bytes.NewReader([]byte(`{"operation":{}}`)))
	submit.Header.Set("Content-Type", "application/json")
	submit.Header.Set("Authorization", "Bearer "+token.AccessJWT)
	response := httptest.NewRecorder()
	app.Handler().ServeHTTP(response, submit)
	if response.Code != http.StatusForbidden {
		t.Fatalf("unimported actor submitted PLC: %d %s", response.Code, response.Body)
	}
}

func TestPublishedDestinationCannotOpenPreparedActorBeforeActivation(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	dir, e := c.directory()
	if e != nil {
		t.Fatal(e)
	}
	actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	repo, e := newRepository(ctx, c, actor, dir, true)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = repo.InitializePrepared(ctx, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	engine, _, e := credentialEngine(c, actor)
	if e != nil {
		t.Fatal(e)
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		t.Fatal(e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if app != nil {
		_ = app.Close()
	}
	if !errors.Is(e, core.ErrDenied) {
		t.Fatalf("prepared actor served despite published destination: %v", e)
	}
}
