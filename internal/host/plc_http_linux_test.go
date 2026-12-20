//go:build linux && cgo

package host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	cbor "github.com/ipfs/go-ipld-cbor"
)

func TestMountedPLCOwnerApprovalAndExactPublishStayIsolated(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	c.DID = "did:plc:ewvi7nxzyoun6zhxrhs64oiz"
	repoPub, err := c.Key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	doc := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://alice.example.com"}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: repoPub.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: c.Endpoint}}}
	document, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	c.Identity = localEvidence{did: c.DID, document: document}
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotationPub, err := rotation.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	privateDir := trustedPLCTestDir(t)
	c.PLCRotationKeyFile = filepath.Join(privateDir, "rotation.key")
	if err = os.WriteFile(c.PLCRotationKeyFile, []byte(hex.EncodeToString(rotation.Bytes())), 0600); err != nil {
		t.Fatal(err)
	}
	c.PLCOperator = true
	c.PLCSubmit = true
	c.PLCOrigin = "https://plc.example.com"
	console := &plcFakeConsole{}
	c.PLCConsole = console
	prior := map[string]any{"type": "plc_operation", "rotationKeys": []string{rotationPub.DIDKey()}, "alsoKnownAs": []string{"at://alice.example.com"}, "verificationMethods": map[string]any{"atproto": repoPub.DIDKey()}, "services": map[string]any{"atproto_pds": map[string]any{"type": "AtprotoPersonalDataServer", "endpoint": "https://old-pds.example.com"}}, "prev": nil}
	unsigned, err := cbor.DumpObject(prior)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := rotation.HashAndSign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	prior["sig"] = base64.RawURLEncoding.EncodeToString(sig)
	old, err := json.Marshal(prior)
	if err != nil {
		t.Fatal(err)
	}
	oldID, err := plc.PLCOperationCID(old)
	if err != nil {
		t.Fatal(err)
	}
	audit, err := json.Marshal([]map[string]any{{"did": c.DID.String(), "cid": oldID.String(), "operation": json.RawMessage(old), "nullified": false, "createdAt": "2025-01-02T03:04:05Z"}})
	if err != nil {
		t.Fatal(err)
	}
	current := old
	getCalls, postCalls, auditCalls := 0, 0, 0
	c.PLCClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		var body []byte
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/last"):
			getCalls++
			body = bytes.Clone(current)
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/log/audit"):
			auditCalls++
			body = audit
		case r.Method == http.MethodPost && r.URL.Path == "/"+c.DID.String():
			postCalls++
			sent, readErr := io.ReadAll(r.Body)
			if readErr != nil {
				t.Fatal(readErr)
			}
			body = sent
			if r.URL.Scheme != "https" || r.URL.Host != "plc.example.com" || r.Header.Get("Authorization") != "" {
				t.Fatal("unsafe PLC publisher request")
			}
			current = bytes.Clone(body)
			body = []byte(`{}`)
		default:
			t.Fatalf("unexpected PLC request: %s %s", r.Method, r.URL)
			return nil, nil
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if err = Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	if getCalls != 0 || postCalls != 0 {
		t.Fatal("startup secretly fetched or published PLC")
	}
	server := httptest.NewServer(app.Handler())
	defer server.Close()
	loginCode, loginRaw := request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(loginRaw, &session); err != nil || loginCode != 200 || session.AccessJWT == "" {
		t.Fatalf("login %d %s %v", loginCode, loginRaw, err)
	}
	recommendCode, recommendRaw := request(t, http.MethodGet, server.URL+"/xrpc/com.atproto.identity.getRecommendedDidCredentials", session.AccessJWT, "")
	var recommendation struct {
		RotationKeys []string `json:"rotationKeys"`
	}
	if e := json.Unmarshal(recommendRaw, &recommendation); e != nil || recommendCode != http.StatusOK || len(recommendation.RotationKeys) != 1 || recommendation.RotationKeys[0] != rotationPub.DIDKey() || getCalls == 0 || postCalls != 0 {
		t.Fatalf("PLC recommendation: %d %s %v", recommendCode, recommendRaw, e)
	}
	requestURL := server.URL + "/xrpc/com.atproto.identity.requestPlcOperationSignature"
	code, _ := request(t, http.MethodPost, requestURL, "", "")
	if code != 401 || len(console.frames) != 0 {
		t.Fatalf("anonymous issuance: %d", code)
	}
	code, _ = request(t, http.MethodPost, requestURL, session.AccessJWT, "")
	if code != 200 || len(console.frames) != 1 || console.issued == "" {
		t.Fatalf("owner issuance: %d frames=%d", code, len(console.frames))
	}
	patch := `{"token":"` + console.issued + `","services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://pds.example.com"}}}`
	code, signedRaw := request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.identity.signPlcOperation", session.AccessJWT, patch)
	var signed struct {
		Operation json.RawMessage `json:"operation"`
	}
	if err = json.Unmarshal(signedRaw, &signed); err != nil || code != 200 || console.answers != 1 || bytes.Contains(signedRaw, []byte(console.issued)) {
		t.Fatalf("owner sign: %d %s %v", code, signedRaw, err)
	}
	id, err := plc.PLCOperationCID(signed.Operation)
	if err != nil || !id.Defined() {
		t.Fatalf("invalid signed PLC candidate: %v", err)
	}
	code, appRaw := request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.createAppPassword", session.AccessJWT, `{"name":"phone"}`)
	var appSecret struct {
		Password string `json:"password"`
	}
	if err = json.Unmarshal(appRaw, &appSecret); err != nil || code != 200 || appSecret.Password == "" {
		t.Fatalf("app password setup %d %v", code, err)
	}
	credentials, err := json.Marshal(map[string]string{"identifier": "alice.example.com", "password": appSecret.Password})
	if err != nil {
		t.Fatal(err)
	}
	code, appRaw = request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.server.createSession", "", string(credentials))
	var appSession struct {
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(appRaw, &appSession); err != nil || code != 200 || appSession.AccessJWT == "" {
		t.Fatalf("app session setup %d %v", code, err)
	}
	code, _ = request(t, http.MethodPost, requestURL, appSession.AccessJWT, "")
	if code != 403 || len(console.frames) != 2 {
		t.Fatalf("app password issued PLC confirmation: %d", code)
	}
	code, _ = request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.identity.submitPlcOperation", appSession.AccessJWT, `{"operation":`+string(signed.Operation)+`}`)
	if code != 403 || postCalls != 0 {
		t.Fatalf("app password submitted PLC operation: %d", code)
	}
	code, _ = request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.identity.submitPlcOperation", session.AccessJWT, `{"operation":`+string(signed.Operation)+`}`)
	if code != 200 || postCalls != 1 {
		t.Fatalf("PLC publish not acknowledged by exact current observation: %d sends=%d", code, postCalls)
	}
	code, _ = request(t, http.MethodPost, server.URL+"/xrpc/com.atproto.identity.submitPlcOperation", session.AccessJWT, `{"operation":`+string(signed.Operation)+`}`)
	if code != 200 || postCalls != 1 || auditCalls != 1 {
		t.Fatalf("PLC retry republished or lacked authenticated predecessor: %d sends=%d audit=%d", code, postCalls, auditCalls)
	}
	if getCalls < 4 {
		t.Fatalf("missing authenticated current rereads: %d", getCalls)
	}
	if err = app.Close(); err != nil || !console.closed {
		t.Fatalf("PLC console not closed at host shutdown: %v", err)
	}
}
