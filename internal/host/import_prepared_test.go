//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.lumeweb.com/haven/internal/storage/memory"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	cbg "github.com/whyrusleeping/cbor-gen"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

func TestPreparedOfflineImportRequiresPinnedCurrentSourceAndOwner(t *testing.T) {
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
	publishedSource := localEvidence{did: c.DID, document: raw}
	c.Identity = publishedSource
	proof, e := core.SignServiceAuth(ctx, repoSigner{sourceKey}, c.DID, c.ServiceDID, "com.atproto.server.createAccount", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = PrepareImport(ctx, c, sourceEndpoint, proof, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	stageNetwork, e := OpenPrepared(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	publicListener, e := net.Listen("tcp", "0.0.0.0:0")
	if e != nil {
		t.Fatal(e)
	}
	if e = stageNetwork.Run(ctx, publicListener); !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("prepared host bound public listener: %v", e)
	}
	_ = publicListener.Close()
	stageNetwork, e = OpenPrepared(ctx, c)
	if e != nil {
		t.Fatalf("public refusal damaged prepared state: %v", e)
	}
	loopback, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	serveCtx, cancel := context.WithCancel(ctx)
	served := make(chan error, 1)
	go func() { served <- stageNetwork.Run(serveCtx, loopback) }()
	rsp, e := (&http.Client{Timeout: time.Second}).Get("http://" + loopback.Addr().String() + "/xrpc/com.atproto.sync.getRepo")
	if e != nil {
		cancel()
		t.Fatal(e)
	}
	_ = rsp.Body.Close()
	if rsp.StatusCode != http.StatusNotFound {
		cancel()
		t.Fatalf("prepared listener exposed repository: %d", rsp.StatusCode)
	}
	cancel()
	if e = <-served; e != nil {
		t.Fatalf("prepared shutdown: %v", e)
	}
	source, e := core.NewRepository(c.DID, memory.NewBlocks(), memory.NewAuthority(), repoSigner{sourceKey})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = source.Initialize(ctx, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	if _, e = source.Apply(ctx, core.Mutation{ID: "old-post", Rev: "3jqfcqzm3fo2k", Writes: []core.Write{{Action: core.CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: []byte(`{"$type":"app.bsky.feed.post","text":"transfer"}`)}}}); e != nil {
		t.Fatal(e)
	}
	payload, e := source.Export(ctx)
	if e != nil {
		t.Fatal(e)
	}
	c.Identity = publishedDestination
	if _, e = ImportPrepared(ctx, c, "import-owned", bytes.NewReader(payload), int64(len(payload))); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("cutover before import accepted unknown source: %v", e)
	}
	actor, e := sqlite.Open(ctx, filepath.Join(c.DataDir, "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = actor.AcceptedImport(ctx, "import-owned"); !errors.Is(e, core.ErrNotFound) {
		t.Fatalf("failed import installed receipt: %v", e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	c.Identity = publishedSource
	wrongOwner := c
	wrongOwner.Password = "wrong-owner-password"
	if _, e = ImportPrepared(ctx, wrongOwner, "import-owned", bytes.NewReader(payload), int64(len(payload))); e == nil {
		t.Fatal("unowned import accepted")
	}
	accepted, e := ImportPrepared(ctx, c, "import-owned", bytes.NewReader(payload), int64(len(payload)))
	if e != nil {
		t.Fatalf("pinned import refused: %v", e)
	}
	if accepted.SourceKey != pub.DIDKey() {
		t.Fatal("source proof key changed")
	}
	staging, e := OpenPrepared(ctx, c)
	if e != nil {
		t.Fatalf("prepared host refused source identity: %v", e)
	}
	recordProbe := httptest.NewRecorder()
	staging.Handler().ServeHTTP(recordProbe, httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.sync.getRepo?did="+c.DID.String(), nil))
	if recordProbe.Code != http.StatusNotFound {
		t.Fatalf("prepared actor exposed public repository: %d", recordProbe.Code)
	}
	importRequest := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.importRepo", bytes.NewReader(payload))
		r.Header.Set("Content-Type", "application/vnd.ipld.car")
		r.Header.Set("X-Import-ID", "import-owned")
		if auth != "" {
			r.Header.Set("Authorization", "Bearer "+auth)
		}
		w := httptest.NewRecorder()
		staging.Handler().ServeHTTP(w, r)
		return w
	}
	if w := importRequest(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated HTTP import: %d %s", w.Code, w.Body)
	}
	login := httptest.NewRecorder()
	staging.Handler().ServeHTTP(login, httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", strings.NewReader(`{"identifier":"`+c.Handle.String()+`","password":"`+c.Password+`"}`)).WithContext(ctx))
	if login.Code == http.StatusOK {
		t.Fatal("session admitted without JSON content type")
	}
	loginRequest := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", strings.NewReader(`{"identifier":"`+c.Handle.String()+`","password":"`+c.Password+`"}`))
	loginRequest.Header.Set("Content-Type", "application/json")
	login = httptest.NewRecorder()
	staging.Handler().ServeHTTP(login, loginRequest)
	var session struct {
		AccessJWT string `json:"accessJwt"`
		Active    bool   `json:"active"`
	}
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &session) != nil || session.AccessJWT == "" || session.Active {
		t.Fatalf("prepared owner login: %d %s", login.Code, login.Body)
	}
	engine, _, e := credentialEngine(c, staging.actor)
	if e != nil {
		t.Fatal(e)
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		t.Fatal(e)
	}
	access, e := engine.Verify(ctx, session.AccessJWT, legacyauth.AccessUse)
	if e != nil {
		t.Fatal(e)
	}
	appPassword, e := engine.CreateApp(ctx, access.Reference, "migration-app", false)
	if e != nil {
		t.Fatal(e)
	}
	appPair, e := engine.Login(ctx, c.Handle.String(), appPassword.Password)
	if e != nil {
		t.Fatal(e)
	}
	reserved := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.reserveSigningKey", strings.NewReader(`{"did":"`+c.DID.String()+`"}`))
	reserved.Header.Set("Content-Type", "application/json")
	reservedResponse := httptest.NewRecorder()
	staging.Handler().ServeHTTP(reservedResponse, reserved)
	var keyResult struct {
		SigningKey string `json:"signingKey"`
	}
	destPublic, e := c.Key.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	if reservedResponse.Code != http.StatusOK || json.Unmarshal(reservedResponse.Body.Bytes(), &keyResult) != nil || keyResult.SigningKey != destPublic.DIDKey() {
		t.Fatalf("reserved signing key: %d %s", reservedResponse.Code, reservedResponse.Body)
	}
	recommend := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.identity.getRecommendedDidCredentials", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		staging.Handler().ServeHTTP(w, r)
		return w
	}
	if w := recommend(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated recommendation: %d", w.Code)
	}
	if w := recommend(appPair.AccessJWT); w.Code != http.StatusForbidden {
		t.Fatalf("app-password recommendation: %d", w.Code)
	}
	if w := recommend(session.AccessJWT); w.Code != http.StatusOK || !bytes.Contains(w.Body.Bytes(), []byte(destPublic.DIDKey())) {
		t.Fatalf("owner recommendation: %d %s", w.Code, w.Body)
	}
	if w := importRequest(appPair.AccessJWT); w.Code != http.StatusForbidden {
		t.Fatalf("app-password imported repository: %d %s", w.Code, w.Body)
	}
	if w := importRequest(session.AccessJWT); w.Code != http.StatusOK {
		t.Fatalf("HTTP import receipt recovery: %d %s", w.Code, w.Body)
	}
	if e = staging.Close(); e != nil {
		t.Fatal(e)
	}
	if e = ActivatePrepared(ctx, c, "import-owned"); e == nil {
		t.Fatal("activated without destination publication")
	}
	c.Identity = publishedDestination
	if stage, e := OpenPrepared(ctx, c); e == nil {
		_ = stage.Close()
		t.Fatal("prepared-only host opened after published cutover")
	}
	retry, e := ImportPrepared(ctx, c, "import-owned", bytes.NewReader(payload), int64(len(payload)))
	if e != nil || retry.Token != accepted.Token {
		t.Fatalf("cutover retry did not recover original receipt: %+v %v", retry, e)
	}
	if e = ActivatePrepared(ctx, wrongOwner, "import-owned"); e == nil {
		t.Fatal("non-owner activated imported actor")
	}
	if e = ActivatePrepared(ctx, c, "import-owned"); e != nil {
		t.Fatalf("published destination not activated: %v", e)
	}
	actor, e = sqlite.Open(ctx, filepath.Join(c.DataDir, "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	phase, e := actor.Status(ctx)
	if e != nil || phase != core.AccountActive {
		t.Fatalf("activation phase: %s %v", phase, e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if e != nil {
		t.Fatalf("activated host failed to open: %v", e)
	}
	frames, e := app.log.ReadAfter(ctx, 0, 10)
	if e != nil || len(frames) != 3 {
		t.Fatalf("import and activation publication: %d %v", len(frames), e)
	}
	for i, kind := range []string{"#commit", "#sync", "#account"} {
		reader := bytes.NewReader(frames[i].Bytes)
		var header, body cbg.Deferred
		if e = header.UnmarshalCBOR(reader); e != nil {
			t.Fatal(e)
		}
		if e = body.UnmarshalCBOR(reader); e != nil || reader.Len() != 0 || !bytes.Contains(header.Raw, []byte(kind)) {
			t.Fatalf("published event %d was not %s: %v", i, kind, e)
		}
	}
	if e = app.Close(); e != nil {
		t.Fatal(e)
	}
	app, e = Open(ctx, c)
	if e != nil {
		t.Fatalf("physical event-log reopen failed: %v", e)
	}
	if e = app.Close(); e != nil {
		t.Fatal(e)
	}
	if e = ActivatePrepared(ctx, c, "import-owned"); e != nil {
		t.Fatalf("activation exact retry failed: %v", e)
	}
	postActivation, e := ImportPrepared(ctx, c, "import-owned", bytes.NewReader(payload), int64(len(payload)))
	if e != nil || postActivation.Token != accepted.Token {
		t.Fatalf("post-activation recovery lost receipt: %+v %v", postActivation, e)
	}
	if _, e = ImportPrepared(ctx, c, "new-import", bytes.NewReader(payload), int64(len(payload))); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("active actor permitted second import: %v", e)
	}
}
