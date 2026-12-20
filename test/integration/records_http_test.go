//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	preferences "go.lumeweb.com/hearth/preferences"

	"go.lumeweb.com/haven/internal/catalog"
	"go.lumeweb.com/haven/internal/storage/filestore"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	pdshttp "go.lumeweb.com/hearth/transport/http"
)

func TestMountedSessionAndSignedRecordXRPCCreateUpdateDelete(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	actor := openTestAuthority(t, ctx, filepath.Join(dir, testActorDB))
	defer func() { _ = actor.Close() }()
	blocks := openTestBlocks(t, dir)
	schemas, err := catalog.Social()
	if err != nil {
		t.Fatal(err)
	}
	objects, err := filestore.OpenBlobs(filepath.Join(dir, "blobs"), syntax.DID(testDID))
	if err != nil {
		t.Fatal(err)
	}
	registry, err := sqlite.NewBlobRegistry(actor, testDID)
	if err != nil {
		t.Fatal(err)
	}
	repo, err := core.NewBlobRepository(testDID, blocks, actor, signingKey{key}, schemas, objects, registry)
	if err != nil {
		t.Fatal(err)
	}
	initializeTestRepository(t, ctx, repo)
	binding := legacyauth.Binding{Actor: testDID, Service: testServiceDID, RepoPublicKey: pub.DIDKey()}
	store, err := sqlite.NewCredentialStore(actor, binding)
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := legacyauth.New(legacyauth.Config{Binding: binding, Handle: testHandle, Store: store})
	if err != nil {
		t.Fatal(err)
	}
	if err = credentials.Initialize(ctx, testPassword); err != nil {
		t.Fatal(err)
	}
	// This local fixture supplies publication evidence by construction; a
	// shipped host must fetch and verify current DID/handle evidence first.
	policy, err := legacyauth.NewPolicy(credentials, actor, func(context.Context, syntax.DID) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	records, err := core.NewRecordService(repo, policy)
	if err != nil {
		t.Fatal(err)
	}
	blobs, err := core.NewBlobs(binding.Actor, repo, policy)
	if err != nil {
		t.Fatal(err)
	}
	preferenceState, err := sqlite.NewPreferenceStore(actor, binding.Actor)
	if err != nil {
		t.Fatal(err)
	}
	preferenceService, err := preferences.NewPreferences(binding.Actor, preferenceState, policy)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := pdshttp.NewSessionHandler(binding.Actor, testHandle, credentials, actor)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := pdshttp.NewRecordHandler(binding.Actor, testHandle, records, sessions.AuthenticateResource)
	if err != nil {
		t.Fatal(err)
	}
	syncHandler, err := pdshttp.NewSyncHandler(binding.Actor, records)
	if err != nil {
		t.Fatal(err)
	}
	blobHandler, err := pdshttp.NewBlobHandler(binding.Actor, blobs, sessions.AuthenticateResource)
	if err != nil {
		t.Fatal(err)
	}
	appPasswords, err := pdshttp.NewAppPasswordHandler(sessions)
	if err != nil {
		t.Fatal(err)
	}
	preferencesHandler, err := pdshttp.NewPreferencesHandler(preferenceService, sessions.AuthenticateResource)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle, err := core.NewLifecycleService(repo, policy)
	if err != nil {
		t.Fatal(err)
	}
	lifecycleHandler, err := pdshttp.NewLifecycleHandler(lifecycle, sessions.Authenticate)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, endpoint := range []string{endpointCreateSession, endpointGetSession} {
		mux.Handle(endpoint, sessions)
	}
	for _, endpoint := range []string{endpointCreateAppPassword, endpointListAppPasswords, endpointRevokeAppPassword} {
		mux.Handle(endpoint, appPasswords)
	}
	for _, endpoint := range []string{endpointDeactivateAccount, endpointActivateAccount} {
		mux.Handle(endpoint, lifecycleHandler)
	}
	for _, endpoint := range []string{endpointCreateRecord, endpointPutRecord, endpointDeleteRecord, endpointGetRecord, endpointListRecords} {
		mux.Handle(endpoint, handler)
	}
	for _, endpoint := range []string{endpointGetRepo, endpointSyncGetRecord, endpointGetBlocks, endpointGetHead} {
		mux.Handle(endpoint, syncHandler)
	}
	mux.Handle(endpointUploadBlob, blobHandler)
	mux.Handle(endpointGetBlob, blobHandler)
	mux.Handle(endpointListBlobs, blobHandler)
	mux.Handle(endpointListMissingBlobs, blobHandler)
	mux.Handle(endpointGetPreferences, preferencesHandler)
	mux.Handle(endpointPutPreferences, preferencesHandler)
	server := httptest.NewServer(mux)
	defer server.Close()
	call := func(method, path, token, body string) (int, []byte) {
		t.Helper()
		request, e := http.NewRequest(method, server.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if body != "" {
			request.Header.Set(testContentType, testJSON)
		}
		if token != "" {
			request.Header.Set(testAuthorization, testBearer+token)
		}
		response, e := http.DefaultClient.Do(request)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = response.Body.Close() }()
		var buffer bytes.Buffer
		if _, e = buffer.ReadFrom(response.Body); e != nil {
			t.Fatal(e)
		}
		return response.StatusCode, buffer.Bytes()
	}
	code, raw := call(http.MethodPost, endpointCreateSession, "", loginBody(testPassword))
	var login struct {
		AccessJWT string `json:"accessJwt"`
	}
	if e := json.Unmarshal(raw, &login); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || login.AccessJWT == "" {
		t.Fatalf("login status %d", code)
	}
	beforePreferences, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, raw = call(http.MethodPost, endpointCreateAppPassword, login.AccessJWT, fmt.Sprintf(`{"name":%q}`, testAppPassword))
	var appPassword struct{ Password, Name string }
	if e := json.Unmarshal(raw, &appPassword); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || appPassword.Password == "" || appPassword.Name != testAppPassword {
		t.Fatalf("app creation status %d", code)
	}
	code, raw = call(http.MethodGet, endpointListAppPasswords, login.AccessJWT, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte(testAppPassword)) || bytes.Contains(raw, []byte(appPassword.Password)) {
		t.Fatalf("app list leaked secret: %d", code)
	}
	appRequest, e := json.Marshal(map[string]string{"identifier": testHandle, "password": appPassword.Password})
	if e != nil {
		t.Fatal(e)
	}
	code, raw = call(http.MethodPost, endpointCreateSession, "", string(appRequest))
	var appTokens struct {
		AccessJWT string `json:"accessJwt"`
	}
	if e = json.Unmarshal(raw, &appTokens); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || appTokens.AccessJWT == "" {
		t.Fatalf("app session status %d", code)
	}
	code, _ = call(http.MethodGet, endpointGetPreferences, appTokens.AccessJWT, "")
	if code != http.StatusForbidden {
		t.Fatalf("app password gained private preferences: %d", code)
	}
	code, raw = call(http.MethodGet, endpointGetPreferences, login.AccessJWT, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte(`"preferences":[]`)) {
		t.Fatalf("empty owner preferences status %d", code)
	}
	code, _ = call(http.MethodPost, endpointPutPreferences, login.AccessJWT, fmt.Sprintf(`{"preferences":[{"$type":%q,"enabled":false}]}`, testAdultContentPref))
	if code != http.StatusOK {
		t.Fatalf("private preference replace: %d", code)
	}
	code, raw = call(http.MethodGet, endpointGetPreferences, login.AccessJWT, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte("adultContentPref")) {
		t.Fatalf("private preference read: %d", code)
	}
	afterPreferences, err := repo.Head(ctx)
	if err != nil || afterPreferences != beforePreferences {
		t.Fatalf("preference operation changed signed head: %v", err)
	}
	code, _ = call(http.MethodPost, endpointRevokeAppPassword, login.AccessJWT, fmt.Sprintf(`{"name":%q}`, testAppPassword))
	if code != http.StatusOK {
		t.Fatalf("app revoke: %d", code)
	}
	code, _ = call(http.MethodGet, endpointGetSession, appTokens.AccessJWT, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("revoked app session still valid: %d", code)
	}
	png := testPNG(t)
	upload, e := http.NewRequest(http.MethodPost, server.URL+endpointUploadBlob, bytes.NewReader(png))
	if e != nil {
		t.Fatal(e)
	}
	upload.Header.Set(testAuthorization, testBearer+login.AccessJWT)
	upload.Header.Set(testContentType, testPNGMIME)
	response, e := http.DefaultClient.Do(upload)
	if e != nil {
		t.Fatal(e)
	}
	var uploaded struct {
		Blob json.RawMessage `json:"blob"`
	}
	if e = json.NewDecoder(response.Body).Decode(&uploaded); e != nil {
		t.Fatal(e)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || len(uploaded.Blob) == 0 {
		t.Fatalf("blob upload status %d", response.StatusCode)
	}
	var descriptor struct {
		Ref struct {
			Link string `json:"$link"`
		} `json:"ref"`
		Mime string `json:"mimeType"`
	}
	if e = json.Unmarshal(uploaded.Blob, &descriptor); e != nil {
		t.Fatal(e)
	}
	if descriptor.Ref.Link == "" || descriptor.Mime != testPNGMIME {
		t.Fatalf("unexpected blob descriptor MIME %q", descriptor.Mime)
	}
	blobURL := endpointGetBlob + didQueryParam("cid", descriptor.Ref.Link)
	code, _ = call(http.MethodGet, blobURL, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("unattached blob exposed: %d", code)
	}
	profile := fmt.Sprintf(`{"repo":%q,"collection":%q,"rkey":%q,"record":{"$type":%q,"displayName":"Alice","avatar":%s}}`,
		testDID, testProfileCollection, testProfileRKey, testProfileCollection, string(uploaded.Blob))
	code, _ = call(http.MethodPost, endpointPutRecord, login.AccessJWT, profile)
	if code != http.StatusOK {
		t.Fatalf("blob profile attachment status %d", code)
	}
	code, served := call(http.MethodGet, blobURL, "", "")
	if code != http.StatusOK || !bytes.Equal(served, png) {
		t.Fatalf("attached blob status %d, intact=%v", code, bytes.Equal(served, png))
	}
	code, blobListRaw := call(http.MethodGet, endpointListBlobs+didQuery(), "", "")
	if code != http.StatusOK || !bytes.Contains(blobListRaw, []byte(descriptor.Ref.Link)) {
		t.Fatalf("attached blob not in public current inventory: %d %s", code, blobListRaw)
	}
	code, blobListRaw = call(http.MethodGet, endpointListMissingBlobs, "", "")
	if code != http.StatusUnauthorized {
		t.Fatalf("anonymous missing inventory exposed: %d %s", code, blobListRaw)
	}
	code, blobListRaw = call(http.MethodGet, endpointListMissingBlobs, login.AccessJWT, "")
	if code != http.StatusOK || !bytes.Contains(blobListRaw, []byte(`"blobs":[]`)) {
		t.Fatalf("owner missing inventory failed: %d %s", code, blobListRaw)
	}
	code, _ = call(http.MethodPost, endpointDeleteRecord, login.AccessJWT, deleteRecordBody(testProfileCollection, testProfileRKey))
	if code != http.StatusOK {
		t.Fatalf("profile deletion status %d", code)
	}
	code, _ = call(http.MethodGet, blobURL, "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("last reference removed but blob visible: %d", code)
	}
	code, blobListRaw = call(http.MethodGet, endpointListBlobs+didQuery(), "", "")
	if code != http.StatusOK || bytes.Contains(blobListRaw, []byte(descriptor.Ref.Link)) {
		t.Fatalf("orphan blob remained in public inventory: %d %s", code, blobListRaw)
	}
	genesis, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	create := createPostBody("hello")
	code, _ = call(http.MethodPost, endpointCreateRecord, testInvalidToken, create)
	if code != http.StatusUnauthorized {
		t.Fatalf("anonymous create: %d", code)
	}
	code, raw = call(http.MethodPost, endpointCreateRecord, login.AccessJWT, create)
	var created struct {
		URI, CID string
		Commit   struct{ CID, Rev string }
	}
	if e := json.Unmarshal(raw, &created); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || !strings.HasPrefix(created.URI, "at://"+testDID+"/"+testPostCollection+"/") || created.CID == "" {
		t.Fatalf("create status %d", code)
	}
	code, carBytes := call(http.MethodGet, endpointGetRepo+didQuery(), "", "")
	if code != http.StatusOK {
		t.Fatalf("getRepo status %d", code)
	}
	commit, _, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(carBytes))
	if err != nil {
		t.Fatal(err)
	}
	if err = commit.VerifySignature(pub); err != nil {
		t.Fatalf("HTTP CAR signature: %v", err)
	}
	code, _ = call(http.MethodGet, endpointGetRepo+didQueryParam("since", created.Commit.Rev), "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("historical since silently accepted: %d", code)
	}
	code, carBytes = call(http.MethodGet, endpointGetBlocks+didQueryParam("cids", created.CID), "", "")
	if code != http.StatusOK || len(carBytes) < 20 {
		t.Fatalf("current block CAR: %d length=%d", code, len(carBytes))
	}
	path := strings.TrimPrefix(created.URI, "at://"+testDID+"/")
	rkey := strings.TrimPrefix(path, testPostCollection+"/")
	q := repoRecordQuery(testPostCollection, rkey)
	code, raw = call(http.MethodGet, endpointGetRecord+q, "", "")
	var fetched struct {
		CID   string
		Value struct{ Text string }
	}
	if e := json.Unmarshal(raw, &fetched); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || fetched.CID != created.CID || fetched.Value.Text != "hello" {
		t.Fatalf("read status %d", code)
	}
	code, raw = call(http.MethodGet, endpointListRecords+repoCollectionQuery(testPostCollection), "", "")
	var listed struct{ Records []json.RawMessage }
	if e := json.Unmarshal(raw, &listed); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || len(listed.Records) != 1 {
		t.Fatalf("list status %d records=%d", code, len(listed.Records))
	}
	update := putPostBody(rkey, "edited", fmt.Sprintf(`"swapCommit":%q`, genesis.Commit.String()))
	code, _ = call(http.MethodPost, endpointPutRecord, login.AccessJWT, update)
	if code != http.StatusBadRequest {
		t.Fatalf("stale guard: %d", code)
	}
	update = putPostBody(rkey, "edited", `"validate":true`)
	code, raw = call(http.MethodPost, endpointPutRecord, login.AccessJWT, update)
	var updated struct{ CID string }
	if e := json.Unmarshal(raw, &updated); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || updated.CID == created.CID {
		t.Fatalf("put status %d", code)
	}
	invalid := fmt.Sprintf(`{"repo":%q,"collection":%q,"rkey":%q,"record":{"$type":%q,"text":"okay","text":"evil"},"validate":false}`,
		testDID, testPostCollection, rkey, testPostCollection)
	code, _ = call(http.MethodPost, endpointPutRecord, login.AccessJWT, invalid)
	if code != http.StatusBadRequest {
		t.Fatalf("duplicate record key with schema disabled: %d", code)
	}
	remove := deleteRecordBody(testPostCollection, rkey)
	code, _ = call(http.MethodPost, endpointDeleteRecord, login.AccessJWT, remove)
	if code != http.StatusOK {
		t.Fatalf("delete status %d", code)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	code, raw = call(http.MethodPost, endpointDeleteRecord, login.AccessJWT, remove)
	if code != http.StatusOK || string(bytes.TrimSpace(raw)) != "{}" {
		t.Fatalf("idempotent delete status %d", code)
	}
	unchanged, err := repo.Head(ctx)
	if err != nil || unchanged != head {
		t.Fatalf("no-op changed head: %v", err)
	}
	code, _ = call(http.MethodGet, endpointGetRecord+q, "", "")
	if code != http.StatusNotFound {
		t.Fatalf("deleted record visible: %d", code)
	}
	code, _ = call(http.MethodGet, endpointGetBlocks+didQueryParam("cids", created.CID), "", "")
	if code != http.StatusBadRequest {
		t.Fatalf("historical block exposed: %d", code)
	}
	code, proof := call(http.MethodGet, endpointSyncGetRecord+syncRecordQuery(testPostCollection, rkey), "", "")
	if code != http.StatusOK || len(proof) < 20 {
		t.Fatalf("signed absence proof: %d size=%d", code, len(proof))
	}
	code, raw = call(http.MethodGet, endpointGetHead+didQuery(), "", "")
	var selected struct {
		Root string `json:"root"`
	}
	if e := json.Unmarshal(raw, &selected); e != nil {
		t.Fatal(e)
	}
	if code != http.StatusOK || selected.Root != head.Commit.String() {
		t.Fatalf("sync head status %d root=%s", code, selected.Root)
	}
	code, _ = call(http.MethodPost, endpointDeactivateAccount, login.AccessJWT, `{}`)
	if code != http.StatusOK {
		t.Fatalf("deactivation endpoint status %d", code)
	}
	code, _ = call(http.MethodPost, endpointDeactivateAccount, login.AccessJWT, `{}`)
	if code != http.StatusOK {
		t.Fatalf("duplicate deactivation status %d", code)
	}
	code, raw = call(http.MethodGet, endpointGetSession, login.AccessJWT, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte(`"active":false`)) {
		t.Fatalf("inactive session status %d", code)
	}
	code, _ = call(http.MethodGet, endpointListRecords+repoCollectionQuery(testPostCollection), "", "")
	if code != http.StatusForbidden {
		t.Fatalf("inactive public listing: %d", code)
	}
	code, _ = call(http.MethodGet, endpointListBlobs+didQuery(), "", "")
	if code != http.StatusForbidden {
		t.Fatalf("inactive public blob inventory: %d", code)
	}
	code, _ = call(http.MethodGet, endpointListMissingBlobs, login.AccessJWT, "")
	if code != http.StatusOK {
		t.Fatalf("inactive owner recovery inventory: %d", code)
	}
	code, _ = call(http.MethodPost, endpointCreateRecord, login.AccessJWT, create)
	if code != http.StatusForbidden {
		t.Fatalf("inactive accepted write: %d", code)
	}
	code, _ = call(http.MethodPost, endpointActivateAccount, testInvalidToken, "")
	if code != http.StatusUnauthorized {
		t.Fatalf("unverified activation: %d", code)
	}
	code, _ = call(http.MethodPost, endpointActivateAccount, login.AccessJWT, "")
	if code != http.StatusOK {
		t.Fatalf("reactivation endpoint status %d", code)
	}
	code, _ = call(http.MethodGet, endpointListRecords+repoCollectionQuery(testPostCollection), "", "")
	if code != http.StatusOK {
		t.Fatalf("reactivated public listing: %d", code)
	}
}
