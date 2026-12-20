//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/repo"
)

func TestOfficialPDSMigration(t *testing.T) {
	client := newE2EClient(t)
	stopMigration(t)

	handle := "mig" + randomLabel(t) + ".test"
	password := "migration-" + randomLabel(t)
	sourceDID, sourceAccess := client.createOfficialAccount(t, handle, password)
	sourceURI, sourceCID := client.createPostAt(t, client.absolute(e2ePDSHost, ""), sourceAccess, sourceDID, "source post before migration")

	sourceHead := client.officialHead(t, sourceDID)
	sourceCAR := client.officialCAR(t, sourceAccess, sourceDID)
	verifySourceCAR(t, client, sourceDID, sourceCAR, sourceHead)
	writeEvidence(t, "migration-car-signature.json", map[string]any{"did": sourceDID, "head": sourceHead, "carBytes": len(sourceCAR), "signatureVerified": true})

	fixture := newMigrationFixture(t, sourceDID, handle, password)
	writeEvidence(t, "migration-source.json", map[string]any{
		"did": sourceDID, "handle": handle, "head": sourceHead,
		"uri": sourceURI, "cid": sourceCID, "carBytes": len(sourceCAR),
	})

	startMigration(t, "admission")
	proof := client.serviceAuth(t, sourceAccess)
	admissionBody, err := json.Marshal(map[string]string{"did": sourceDID, "handle": handle, "password": password})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := client.request(t, http.MethodPost, client.absolute(e2eMigHost, "/xrpc/com.atproto.server.createAccount"), proof, admissionBody, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("admission createAccount: status=%d body=%s", code, raw)
	}
	var admitted struct {
		AccessJWT string `json:"accessJwt"`
		DID       string `json:"did"`
		Active    bool   `json:"active"`
	}
	if err = json.Unmarshal(raw, &admitted); err != nil || admitted.AccessJWT == "" || admitted.DID != sourceDID || admitted.Active {
		t.Fatalf("admission response: %s %v", raw, err)
	}

	startMigration(t, "prepared")
	preparedBase := client.absolute(e2eMigHost, "")
	preparedAccess, _ := client.loginAt(t, preparedBase, handle, password)
	importID := "migration-" + randomLabel(t)
	code, raw, headers := client.requestHeaders(t, http.MethodPost, client.absolute(e2eMigHost, "/xrpc/com.atproto.repo.importRepo"), preparedAccess, sourceCAR, "application/vnd.ipld.car", map[string]string{"X-Import-ID": importID})
	if code != http.StatusOK {
		t.Fatalf("importRepo: status=%d body=%s", code, raw)
	}
	if got := headers.Get("X-Import-ID"); got != importID {
		t.Fatalf("import id = %q, want %q", got, importID)
	}

	restartMigration(t, "prepared")
	preparedAccess, _ = client.loginAt(t, preparedBase, handle, password)
	code, raw, headers = client.requestHeaders(t, http.MethodPost, client.absolute(e2eMigHost, "/xrpc/com.atproto.repo.importRepo"), preparedAccess, sourceCAR, "application/vnd.ipld.car", map[string]string{"X-Import-ID": importID})
	if code != http.StatusOK || headers.Get("X-Import-ID") != importID {
		t.Fatalf("prepared retry after restart: status=%d body=%s", code, raw)
	}
	writeEvidence(t, "migration-prepared-restart.json", map[string]any{"importID": importID, "retry": code})

	before, beforeCode := runMigration(t, "activate", importID)
	writeEvidence(t, "migration-activation-before-publication.log", trimOutput(before))
	if beforeCode == 0 {
		t.Fatal("activation succeeded before destination publication")
	}

	clearMail(t)
	client.requestPLCToken(t, sourceAccess)
	token := waitMailToken(t, strings.Split(handle, ".")[0]+"@e2e.internal")
	sourceOperation := client.plcLastOperation(t, sourceDID)
	rotationKeys := append(stringsFrom(sourceOperation["rotationKeys"].([]any)), fixture.rotationKey)
	operation := client.signPLCOperation(t, sourceAccess, token, handle, fixture.repoKey, rotationKeys, "https://"+e2eMigHost)
	writeEvidence(t, "migration-plc-operation.json", json.RawMessage(operation))
	client.submitPLCOperation(t, preparedAccess, operation)
	assertDestinationDocument(t, client, sourceDID, handle, fixture.repoKey, fixture.rotationKey)
	stopMigration(t)

	after, code := runMigration(t, "activate", importID)
	writeEvidence(t, "migration-activation-after-publication.log", trimOutput(after))
	if code != 0 {
		t.Fatalf("activation after publication failed: %s", after)
	}

	startMigration(t, "serve")
	activeBase := client.absolute(e2eMigHost, "")
	activeAccess, _ := client.loginAt(t, activeBase, handle, password)
	headBefore := headAt(t, client, activeBase, sourceDID)
	restartMigration(t, "serve")
	code, raw = client.request(t, http.MethodGet, activeBase+"/xrpc/com.atproto.server.getSession", activeAccess, nil, "")
	if code != http.StatusOK {
		t.Fatalf("active session after restart: status=%d body=%s", code, raw)
	}
	headAfter := headAt(t, client, activeBase, sourceDID)
	if headAfter != headBefore {
		t.Fatalf("active head changed across restart: before=%s after=%s", headBefore, headAfter)
	}
	writeEvidence(t, "migration-active-restart.json", map[string]any{"headBefore": headBefore, "headAfter": headAfter, "session": code})
	record := client.getJSONURL(t, activeBase+"/xrpc/com.atproto.repo.getRecord?repo="+sourceDID+"&collection="+e2ePostType+"&rkey="+strings.Split(sourceURI, "/")[4])
	if record["uri"] != sourceURI {
		t.Fatalf("migrated record uri = %v, want %s", record["uri"], sourceURI)
	}
	describe := client.getJSONURL(t, client.absolute(e2eMigHost, "/xrpc/com.atproto.repo.describeRepo?repo="+sourceDID))
	if describe["did"] != sourceDID {
		t.Fatalf("describeRepo did = %v", describe["did"])
	}
	if activeAccess == "" {
		t.Fatal("active session missing")
	}

	client.officialDeactivate(t, sourceAccess)
	code, raw = client.request(t, http.MethodPost, client.absolute(e2ePDSHost, "/xrpc/com.atproto.server.createSession"), "", mustJSON(t, map[string]string{"identifier": handle, "password": password}), e2eJSON)
	var sourceSession struct {
		Active bool `json:"active"`
	}
	if code != http.StatusOK || json.Unmarshal(raw, &sourceSession) != nil || sourceSession.Active {
		t.Fatalf("source still active after deactivation: status=%d body=%s", code, raw)
	}
	writeEvidence(t, "migration-complete.json", map[string]any{
		"did": sourceDID, "handle": handle, "head": sourceHead,
		"importID": importID, "activationBeforeFailed": beforeCode != 0,
		"sourceActive": sourceSession.Active,
	})
}

func verifySourceCAR(t *testing.T, client *e2eClient, did string, carBytes []byte, head string) {
	t.Helper()
	document := client.plcDocument(t, did)
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	var parsed identity.DIDDocument
	if err = json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse source document: %v", err)
	}
	parsedIdentity := identity.ParseIdentity(&parsed)
	publicKey, err := parsedIdentity.PublicKey()
	if err != nil {
		t.Fatalf("source public key: %v", err)
	}
	commit, commitID, err := repo.LoadCommitFromCAR(context.Background(), bytes.NewReader(carBytes))
	if err != nil {
		t.Fatalf("load source CAR: %v", err)
	}
	if err = commit.VerifyStructure(); err != nil {
		t.Fatalf("source commit structure: %v", err)
	}
	if err = commit.VerifySignature(publicKey); err != nil {
		t.Fatalf("source commit signature: %v", err)
	}
	if commitID.String() != head || commit.Rev == "" {
		t.Fatalf("source CAR head = %s, latest commit = %s", commitID, head)
	}
}

func assertDestinationDocument(t *testing.T, client *e2eClient, did, handle, repoKey, rotationKey string) {
	t.Helper()
	document := client.plcDocument(t, did)
	if document["id"] != did {
		t.Fatalf("destination id = %v", document["id"])
	}
	knownAs := stringsFrom(document["alsoKnownAs"].([]any))
	if !containsString(knownAs, "at://"+handle) {
		t.Fatalf("destination alsoKnownAs = %v", knownAs)
	}
	operation := client.plcLastOperation(t, did)
	keys := stringsFrom(operation["rotationKeys"].([]any))
	if !containsString(keys, rotationKey) {
		t.Fatalf("destination rotationKeys = %v", keys)
	}
	methods := document["verificationMethod"].([]any)
	found := false
	for _, method := range methods {
		entry, _ := method.(map[string]any)
		if entry["id"] == did+"#atproto" && entry["publicKeyMultibase"] == strings.TrimPrefix(repoKey, "did:key:") {
			found = true
		}
	}
	if !found {
		t.Fatalf("destination verification methods = %v", methods)
	}
	services := document["service"].([]any)
	found = false
	for _, service := range services {
		entry, _ := service.(map[string]any)
		if entry["id"] == "#atproto_pds" && entry["serviceEndpoint"] == "https://"+e2eMigHost {
			found = true
		}
	}
	if !found {
		t.Fatalf("destination services = %v", services)
	}
}

func restartMigration(t *testing.T, mode string) {
	t.Helper()
	out, code := compose(t, nil, "restart", "migration")
	if code != 0 {
		t.Fatalf("restart migration: %s", out)
	}
	client := newE2EClient(t)
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		target := "https://" + e2eMigHost + ":28444/"
		if mode == "serve" {
			target += "xrpc/com.atproto.server.describeServer"
		}
		status, _, err := client.probeGet(target)
		if err != nil {
			time.Sleep(250 * time.Millisecond)
			continue
		}
		if mode == "serve" && status == http.StatusOK {
			return
		}
		if mode != "serve" && status != http.StatusBadGateway && status != http.StatusServiceUnavailable && status != http.StatusGatewayTimeout {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("migration did not become ready after restart")
}

func headAt(t *testing.T, client *e2eClient, baseURL, did string) string {
	t.Helper()
	body := client.getJSONURL(t, baseURL+"/xrpc/com.atproto.sync.getHead"+query(url.Values{"did": {did}}))
	root, _ := body["root"].(string)
	if root == "" {
		t.Fatalf("getHead returned no root: %v", body)
	}
	return root
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
