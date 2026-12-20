//go:build cgo

package integration_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"path/filepath"
	"testing"

	"go.lumeweb.com/haven/internal/storage/filestore"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
)

// testPassword is generated per test run: no credential-shaped literal lives
// in the source, and every fixture within the process shares the same value.
var testPassword = randomFixturePassword()

func randomFixturePassword() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return hex.EncodeToString(buf)
}

const (
	testDID               = "did:example:alice"
	testForeignDID        = "did:example:bob"
	testServiceDID        = "did:web:pds.example"
	testHandle            = "alice.example.com"
	testInvalidToken      = "invalid-token"
	testAppPassword       = "phone"
	testOwnerProof        = "owner"
	testGenesisRev        = "3jqfcqzm3fo2j"
	testPostRev           = "3jqfcqzm3fo2k"
	testSecondRev         = "3jqfcqzm3fo2l"
	testPostCollection    = "app.bsky.feed.post"
	testProfileCollection = "app.bsky.actor.profile"
	testProfileRKey       = "self"
	testAdultContentPref  = "app.bsky.actor.defs#adultContentPref"
	testPostPath          = testPostCollection + "/" + testPostRev
	testSecondPostPath    = testPostCollection + "/" + testSecondRev
	testReceipt           = "test-receipt"
	testReceiptA          = "receipt-a"
	testReceiptOther      = "receipt-other"
	testBlocksDir         = "blocks"
	testActorDB           = "actor.sqlite"
	testEventsDB          = "events.sqlite"
	testCreatedAt         = "2026-01-01T00:00:00Z"
	testJSON              = "application/json"
	testPNGMIME           = "image/png"
	testContentType       = "Content-Type"
	testAuthorization     = "Authorization"
	testBearer            = "Bearer "
	testPNGBase64         = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO1F9WQAAAAASUVORK5CYII="
)

const (
	xrpcServerPrefix = "/xrpc/com.atproto.server."
	xrpcRepoPrefix   = "/xrpc/com.atproto.repo."
	xrpcSyncPrefix   = "/xrpc/com.atproto.sync."
	xrpcActorPrefix  = "/xrpc/app.bsky.actor."

	endpointCreateSession     = xrpcServerPrefix + "createSession"
	endpointGetSession        = xrpcServerPrefix + "getSession"
	endpointCreateAppPassword = xrpcServerPrefix + "createAppPassword"
	endpointListAppPasswords  = xrpcServerPrefix + "listAppPasswords"
	endpointRevokeAppPassword = xrpcServerPrefix + "revokeAppPassword"
	endpointDeactivateAccount = xrpcServerPrefix + "deactivateAccount"
	endpointActivateAccount   = xrpcServerPrefix + "activateAccount"
	endpointCreateRecord      = xrpcRepoPrefix + "createRecord"
	endpointPutRecord         = xrpcRepoPrefix + "putRecord"
	endpointDeleteRecord      = xrpcRepoPrefix + "deleteRecord"
	endpointGetRecord         = xrpcRepoPrefix + "getRecord"
	endpointListRecords       = xrpcRepoPrefix + "listRecords"
	endpointUploadBlob        = xrpcRepoPrefix + "uploadBlob"
	endpointListMissingBlobs  = xrpcRepoPrefix + "listMissingBlobs"
	endpointGetRepo           = xrpcSyncPrefix + "getRepo"
	endpointGetBlob           = xrpcSyncPrefix + "getBlob"
	endpointSyncGetRecord     = xrpcSyncPrefix + "getRecord"
	endpointGetBlocks         = xrpcSyncPrefix + "getBlocks"
	endpointGetHead           = xrpcSyncPrefix + "getHead"
	endpointListBlobs         = xrpcSyncPrefix + "listBlobs"
	endpointGetPreferences    = xrpcActorPrefix + "getPreferences"
	endpointPutPreferences    = xrpcActorPrefix + "putPreferences"
)

type signingKey struct{ atcrypto.PrivateKey }

func (k signingKey) PublicKey(context.Context) (atcrypto.PublicKey, error) {
	return k.PrivateKey.PublicKey()
}

func (k signingKey) Sign(_ context.Context, b []byte) ([]byte, error) {
	return k.HashAndSign(b)
}

type testRepository struct {
	blocks *filestore.Blocks
	state  *sqlite.Authority
	repo   *core.Repository
	path   string
}

func testKey(t *testing.T) *atcrypto.PrivateKeyK256 {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func openTestBlocks(t *testing.T, root string) *filestore.Blocks {
	t.Helper()
	blocks, err := filestore.Open(filepath.Join(root, testBlocksDir))
	if err != nil {
		t.Fatal(err)
	}
	return blocks
}

func openTestAuthority(t *testing.T, ctx context.Context, path string) *sqlite.Authority {
	t.Helper()
	state, err := sqlite.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func newTestRepository(t *testing.T, ctx context.Context, blocks *filestore.Blocks, state core.Authority, key *atcrypto.PrivateKeyK256) *core.Repository {
	t.Helper()
	repo, err := core.NewRepository(testDID, blocks, state, signingKey{key})
	if err != nil {
		t.Fatal(err)
	}
	return repo
}

func openTestRepository(t *testing.T, ctx context.Context, root string, key *atcrypto.PrivateKeyK256) testRepository {
	t.Helper()
	path := filepath.Join(root, testActorDB)
	blocks := openTestBlocks(t, root)
	state := openTestAuthority(t, ctx, path)
	return testRepository{blocks: blocks, state: state, repo: newTestRepository(t, ctx, blocks, state, key), path: path}
}

func initializeTestRepository(t *testing.T, ctx context.Context, repo *core.Repository) core.Snapshot {
	t.Helper()
	snapshot, err := repo.Initialize(ctx, testGenesisRev)
	if err != nil {
		t.Fatal(err)
	}
	return snapshot
}

func postRecord(text string) []byte {
	return []byte(fmt.Sprintf(`{"$type":%q,"text":%q}`, testPostCollection, text))
}

func loginBody(password string) string {
	return fmt.Sprintf(`{"identifier":%q,"password":%q}`, testHandle, password)
}

func createPostBody(text string) string {
	return fmt.Sprintf(`{"repo":%q,"collection":%q,"record":{"$type":%q,"text":%q,"createdAt":%q}}`,
		testDID, testPostCollection, testPostCollection, text, testCreatedAt)
}

func putPostBody(rkey, text, extra string) string {
	body := fmt.Sprintf(`{"repo":%q,"collection":%q,"rkey":%q,"record":{"$type":%q,"text":%q,"createdAt":%q}`,
		testDID, testPostCollection, rkey, testPostCollection, text, testCreatedAt)
	if extra != "" {
		body += "," + extra
	}
	return body + "}"
}

func deleteRecordBody(collection, rkey string) string {
	return fmt.Sprintf(`{"repo":%q,"collection":%q,"rkey":%q}`, testDID, collection, rkey)
}

func encodeQuery(values url.Values) string {
	return "?" + values.Encode()
}

func repoRecordQuery(collection, rkey string) string {
	return encodeQuery(url.Values{"repo": {testDID}, "collection": {collection}, "rkey": {rkey}})
}

func syncRecordQuery(collection, rkey string) string {
	return encodeQuery(url.Values{"did": {testDID}, "collection": {collection}, "rkey": {rkey}})
}

func repoCollectionQuery(collection string) string {
	return encodeQuery(url.Values{"repo": {testDID}, "collection": {collection}})
}

func didQuery() string {
	return encodeQuery(url.Values{"did": {testDID}})
}

func didQueryParam(name, value string) string {
	return encodeQuery(url.Values{"did": {testDID}, name: {value}})
}

func testPNG(t *testing.T) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(testPNGBase64)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
