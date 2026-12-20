//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

const (
	e2eJSON     = "application/json"
	e2ePDSHost  = "pds.e2e.internal"
	e2ePLCHost  = "plc.e2e.internal"
	e2eMigHost  = "migration.haven-e2e.org"
	e2eSvcDID   = "did:web:haven.e2e.internal"
	e2eMailURL  = "http://127.0.0.1:10880"
	e2ePNGMIME  = "image/png"
	e2ePNG      = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO1F9WQAAAAASUVORK5CYII="
	e2ePostType = "app.bsky.feed.post"
	e2ePrefType = "app.bsky.actor.defs#adultContentPref"
	e2eProfile  = "app.bsky.actor.profile"
)

func envOr(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

type e2eClient struct {
	http    *http.Client
	tls     *tls.Config
	address string
	baseURL string
}

func newE2EClient(t *testing.T) *e2eClient {
	t.Helper()
	caBytes, err := os.ReadFile(envOr("E2E_CA", "test/e2e/certs/root.crt"))
	if err != nil {
		t.Fatalf("read CA: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caBytes) {
		t.Fatal("parse CA")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	address := envOr("E2E_ADDR", "127.0.0.1:28443")
	migrationAddress := envOr("E2E_MIG_ADDR", "127.0.0.1:28444")
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &e2eClient{
		http: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				Proxy: nil,
				DialContext: func(ctx context.Context, _, target string) (net.Conn, error) {
					host, _, err := net.SplitHostPort(target)
					if err != nil {
						return nil, err
					}
					if host == e2eMigHost {
						return dialer.DialContext(ctx, "tcp", migrationAddress)
					}
					return dialer.DialContext(ctx, "tcp", address)
				},
				TLSClientConfig: tlsConfig,
			},
		},
		tls:     tlsConfig,
		address: address,
		baseURL: envOr("E2E_BASE_URL", "https://haven.e2e.internal:28443"),
	}
}

func (c *e2eClient) probeGet(rawURL string) (int, []byte, error) {
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := c.http.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	return response.StatusCode, raw, err
}

func (c *e2eClient) request(t *testing.T, method, rawURL, token string, body []byte, contentType string) (int, []byte) {
	t.Helper()
	code, raw, _ := c.requestHeaders(t, method, rawURL, token, body, contentType, nil)
	return code, raw
}

func (c *e2eClient) requestHeaders(t *testing.T, method, rawURL, token string, body []byte, contentType string, headers map[string]string) (int, []byte, http.Header) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), method, rawURL, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := c.http.Do(request)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer func() { _ = response.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, raw, response.Header
}

func (c *e2eClient) absolute(host, path string) string {
	port := "28443"
	if host == e2eMigHost {
		port = "28444"
	}
	return "https://" + host + ":" + port + path
}

func (c *e2eClient) getJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	return c.getJSONURL(t, c.baseURL+path)
}

func (c *e2eClient) getJSONURL(t *testing.T, rawURL string) map[string]any {
	t.Helper()
	code, raw := c.request(t, http.MethodGet, rawURL, "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("GET %s: status=%d body=%s", rawURL, code, raw)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("GET %s: decode: %v body=%s", rawURL, err, raw)
	}
	return decoded
}

func (c *e2eClient) login(t *testing.T, password string) (string, map[string]any) {
	t.Helper()
	return c.loginAt(t, c.baseURL, envOr("E2E_HANDLE", "alice.e2e.test"), password)
}

func (c *e2eClient) loginAt(t *testing.T, baseURL, identifier, password string) (string, map[string]any) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"identifier": identifier,
		"password":   password,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, baseURL+"/xrpc/com.atproto.server.createSession", "", body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("login: status=%d body=%s", code, raw)
	}
	var decoded map[string]any
	if err = json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("login decode: %v", err)
	}
	access, _ := decoded["accessJwt"].(string)
	if access == "" {
		t.Fatalf("login returned no accessJwt: %s", raw)
	}
	return access, decoded
}

func (c *e2eClient) createPost(t *testing.T, token, text string) (string, string) {
	t.Helper()
	return c.createPostAt(t, c.baseURL, token, envOr("E2E_DID", "did:plc:ewvi7nxzyoun6zhxrhs64oiz"), text)
}

func (c *e2eClient) createPostAt(t *testing.T, baseURL, token, repo, text string) (string, string) {
	t.Helper()
	record := map[string]any{
		"$type":     e2ePostType,
		"text":      text,
		"createdAt": time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(map[string]any{
		"repo":       repo,
		"collection": e2ePostType,
		"record":     record,
		"validate":   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, baseURL+"/xrpc/com.atproto.repo.createRecord", token, body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("createRecord: status=%d body=%s", code, raw)
	}
	var created struct {
		URI string `json:"uri"`
		CID string `json:"cid"`
	}
	if err = json.Unmarshal(raw, &created); err != nil || created.URI == "" || created.CID == "" {
		t.Fatalf("createRecord response: %s %v", raw, err)
	}
	return created.URI, created.CID
}

func (c *e2eClient) appPassword(t *testing.T, token, name string) string {
	t.Helper()
	body, err := json.Marshal(map[string]string{"name": name})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, c.baseURL+"/xrpc/com.atproto.server.createAppPassword", token, body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("createAppPassword: status=%d body=%s", code, raw)
	}
	var created struct {
		Password string `json:"password"`
	}
	if err = json.Unmarshal(raw, &created); err != nil || created.Password == "" {
		t.Fatalf("createAppPassword response: %s %v", raw, err)
	}
	return created.Password
}

func (c *e2eClient) uploadPNG(t *testing.T, token string) ([]byte, string) {
	t.Helper()
	rawPNG, err := base64.StdEncoding.DecodeString(e2ePNG)
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, c.baseURL+"/xrpc/com.atproto.repo.uploadBlob", token, rawPNG, e2ePNGMIME)
	if code != http.StatusOK {
		t.Fatalf("uploadBlob: status=%d body=%s", code, raw)
	}
	var uploaded struct {
		Blob json.RawMessage `json:"blob"`
	}
	if err = json.Unmarshal(raw, &uploaded); err != nil || len(uploaded.Blob) == 0 {
		t.Fatalf("uploadBlob response: %s %v", raw, err)
	}
	var descriptor struct {
		Ref struct {
			Link string `json:"$link"`
		} `json:"ref"`
		Mime string `json:"mimeType"`
	}
	if err = json.Unmarshal(uploaded.Blob, &descriptor); err != nil || descriptor.Ref.Link == "" || descriptor.Mime != e2ePNGMIME {
		t.Fatalf("blob descriptor: %s %v", uploaded.Blob, err)
	}
	return uploaded.Blob, descriptor.Ref.Link
}

func query(values url.Values) string {
	return "?" + values.Encode()
}

func (c *e2eClient) createOfficialAccount(t *testing.T, handle, password string) (string, string) {
	t.Helper()
	body, err := json.Marshal(map[string]string{
		"handle":   handle,
		"email":    strings.Split(handle, ".")[0] + "@e2e.internal",
		"password": password,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, c.absolute(e2ePDSHost, "/xrpc/com.atproto.server.createAccount"), "", body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("official createAccount: status=%d body=%s", code, raw)
	}
	var created struct {
		DID       string `json:"did"`
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &created); err != nil || created.DID == "" || created.AccessJWT == "" {
		t.Fatalf("official createAccount response: %s %v", raw, err)
	}
	return created.DID, created.AccessJWT
}

func (c *e2eClient) serviceAuth(t *testing.T, access string) string {
	t.Helper()
	values := url.Values{"aud": {e2eSvcDID}, "lxm": {"com.atproto.server.createAccount"}}
	code, raw := c.request(t, http.MethodGet, c.absolute(e2ePDSHost, "/xrpc/com.atproto.server.getServiceAuth"+query(values)), access, nil, "")
	if code != http.StatusOK {
		t.Fatalf("getServiceAuth: status=%d body=%s", code, raw)
	}
	var token struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &token); err != nil || token.Token == "" {
		t.Fatalf("getServiceAuth response: %s %v", raw, err)
	}
	return token.Token
}

func (c *e2eClient) officialCAR(t *testing.T, access, did string) []byte {
	t.Helper()
	values := url.Values{"did": {did}}
	code, raw := c.request(t, http.MethodGet, c.absolute(e2ePDSHost, "/xrpc/com.atproto.sync.getRepo"+query(values)), access, nil, "")
	if code != http.StatusOK {
		t.Fatalf("getRepo: status=%d body=%s", code, raw)
	}
	return raw
}

func (c *e2eClient) officialHead(t *testing.T, did string) string {
	t.Helper()
	values := url.Values{"did": {did}}
	code, raw := c.request(t, http.MethodGet, c.absolute(e2ePDSHost, "/xrpc/com.atproto.sync.getLatestCommit"+query(values)), "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("getLatestCommit: status=%d body=%s", code, raw)
	}
	var head struct {
		CID string `json:"cid"`
	}
	if err := json.Unmarshal(raw, &head); err != nil || head.CID == "" {
		t.Fatalf("getLatestCommit response: %s %v", raw, err)
	}
	return head.CID
}

func (c *e2eClient) plcDocument(t *testing.T, did string) map[string]any {
	t.Helper()
	return c.plcJSON(t, "/"+url.PathEscape(did), "plc document")
}

func (c *e2eClient) plcLastOperation(t *testing.T, did string) map[string]any {
	t.Helper()
	return c.plcJSON(t, "/"+url.PathEscape(did)+"/log/last", "plc last operation")
}

func (c *e2eClient) plcJSON(t *testing.T, path, label string) map[string]any {
	t.Helper()
	code, raw := c.request(t, http.MethodGet, c.absolute(e2ePLCHost, path), "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("%s: status=%d body=%s", label, code, raw)
	}
	var document map[string]any
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatalf("%s: %v body=%s", label, err, raw)
	}
	return document
}

func (c *e2eClient) officialDeactivate(t *testing.T, access string) {
	t.Helper()
	code, raw := c.request(t, http.MethodPost, c.absolute(e2ePDSHost, "/xrpc/com.atproto.server.deactivateAccount"), access, []byte(`{}`), e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("deactivateAccount: status=%d body=%s", code, raw)
	}
}

func (c *e2eClient) requestPLCToken(t *testing.T, access string) {
	t.Helper()
	code, raw := c.request(t, http.MethodPost, c.absolute(e2ePDSHost, "/xrpc/com.atproto.identity.requestPlcOperationSignature"), access, nil, "")
	if code != http.StatusOK {
		t.Fatalf("requestPlcOperationSignature: status=%d body=%s", code, raw)
	}
}

func (c *e2eClient) signPLCOperation(t *testing.T, access, token, handle, repoKey string, rotationKeys []string, endpoint string) json.RawMessage {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"token":               token,
		"rotationKeys":        rotationKeys,
		"alsoKnownAs":         []string{"at://" + handle},
		"verificationMethods": map[string]string{"atproto": repoKey},
		"services":            map[string]any{"atproto_pds": map[string]string{"type": "AtprotoPersonalDataServer", "endpoint": endpoint}},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, c.absolute(e2ePDSHost, "/xrpc/com.atproto.identity.signPlcOperation"), access, body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("signPlcOperation: status=%d body=%s", code, raw)
	}
	var signed struct {
		Operation json.RawMessage `json:"operation"`
	}
	if err = json.Unmarshal(raw, &signed); err != nil || len(signed.Operation) == 0 {
		t.Fatalf("signPlcOperation response: %s %v", raw, err)
	}
	return signed.Operation
}

func (c *e2eClient) submitPLCOperation(t *testing.T, access string, operation json.RawMessage) {
	t.Helper()
	body, err := json.Marshal(map[string]json.RawMessage{"operation": operation})
	if err != nil {
		t.Fatal(err)
	}
	code, raw := c.request(t, http.MethodPost, c.absolute(e2eMigHost, "/xrpc/com.atproto.identity.submitPlcOperation"), access, body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("submitPlcOperation: status=%d body=%s", code, raw)
	}
}

func clearMail(t *testing.T) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodDelete, e2eMailURL+"/email/all", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("clear mail: %v", err)
	}
	_ = response.Body.Close()
}

var plcConfirmation = regexp.MustCompile(`[A-Z0-9]{5}-[A-Z0-9]{5}`)

func waitMailToken(t *testing.T, address string) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		response, err := http.Get(e2eMailURL + "/email")
		if err == nil {
			var messages []struct {
				Subject string `json:"subject"`
				Text    string `json:"text"`
				To      []struct {
					Address string `json:"address"`
				} `json:"to"`
			}
			if json.NewDecoder(response.Body).Decode(&messages) == nil {
				_ = response.Body.Close()
				for _, message := range messages {
					if message.Subject != "PLC Update Operation Requested" {
						continue
					}
					to := false
					for _, recipient := range message.To {
						to = to || recipient.Address == address
					}
					if !to {
						continue
					}
					if token := plcConfirmation.FindString(message.Text); token != "" {
						return token
					}
				}
			} else {
				_ = response.Body.Close()
			}
		} else if response != nil {
			_ = response.Body.Close()
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("PLC confirmation mail for %s not found", address)
	return ""
}

func compose(t *testing.T, extraEnv []string, args ...string) (string, int) {
	t.Helper()
	dir := os.Getenv("E2E_COMPOSE_DIR")
	file := os.Getenv("E2E_COMPOSE_FILE")
	if dir == "" || file == "" {
		t.Fatal("E2E_COMPOSE_DIR and E2E_COMPOSE_FILE are required")
	}
	all := []string{"compose", "--project-directory", dir, "-f", file, "--env-file", filepath.Join(dir, ".env"), "--profile", "migration"}
	all = append(all, args...)
	command := exec.Command("docker", all...)
	command.Env = append(os.Environ(), extraEnv...)
	out, err := command.CombinedOutput()
	code := 0
	if err != nil {
		exit, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("docker compose %v: %v", args, err)
		}
		code = exit.ExitCode()
	}
	return string(out), code
}

func startMigration(t *testing.T, mode string) {
	t.Helper()
	out, code := compose(t, []string{"HAVEN_E2E_MODE=" + mode}, "up", "-d", "--build", "--force-recreate", "--wait", "migration")
	if code != 0 {
		logs, _ := compose(t, nil, "--profile", "migration", "logs", "--no-color", "migration")
		writeEvidence(t, "migration-start-"+mode+".log", trimOutput(logs))
		t.Fatalf("start migration mode %s: %s\nmigration container logs:\n%s", mode, out, trimOutput(logs))
	}
}

func runMigration(t *testing.T, mode, importID string) (string, int) {
	t.Helper()
	args := []string{"run", "--rm", "--no-deps", "-e", "HAVEN_E2E_MODE=" + mode, "-e", "E2E_NO_CADDY=1"}
	if importID != "" {
		args = append(args, "-e", "HAVEN_E2E_IMPORT_ID="+importID)
	}
	args = append(args, "migration")
	return compose(t, nil, args...)
}

func stopMigration(t *testing.T) {
	t.Helper()
	_, _ = compose(t, nil, "rm", "-sf", "migration")
}

func writeEvidence(t *testing.T, name string, value any) {
	t.Helper()
	dir := envOr("E2E_EVIDENCE_DIR", filepath.Join("test", "e2e", "artifacts"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("evidence dir: %v", err)
	}
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, name), append(raw, "\n"...), 0o600); err != nil {
		t.Fatalf("evidence %s: %v", name, err)
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func stringsFrom(values []any) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if text, ok := value.(string); ok {
			out = append(out, text)
		}
	}
	return out
}

func trimOutput(out string) string {
	out = strings.TrimSpace(out)
	if len(out) > 4000 {
		return out[len(out)-4000:]
	}
	return out
}

type migrationFixture struct {
	repoKey     string
	rotationKey string
}

func newMigrationFixture(t *testing.T, did, handle, password string) migrationFixture {
	t.Helper()
	dir := os.Getenv("E2E_COMPOSE_DIR")
	if dir == "" {
		t.Fatal("E2E_COMPOSE_DIR is required")
	}
	runtime := filepath.Join(dir, "runtime")
	if err := os.RemoveAll(runtime); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(runtime, "data")
	if err := os.MkdirAll(data, 0o700); err != nil {
		t.Fatal(err)
	}
	repoKey := mustKey(t)
	rotationKey := mustKey(t)
	writeSecret(t, filepath.Join(runtime, "repo.key"), repoKey)
	writeSecret(t, filepath.Join(runtime, "rotation.key"), rotationKey)
	repoPublic, err := repoKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rotationPublic, err := rotationKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	config := map[string]any{
		"did":                did,
		"handle":             handle,
		"serviceDID":         e2eSvcDID,
		"endpoint":           "https://" + e2eMigHost,
		"dataDir":            "/runtime/data",
		"keyFile":            "/runtime/repo.key",
		"password":           password,
		"sourceEndpoint":     "https://" + e2ePDSHost,
		"plcOrigin":          "https://" + e2ePLCHost,
		"plcRotationKeyFile": "/runtime/rotation.key",
		"plcSubmit":          true,
		"caFile":             "/certs/root.crt",
	}
	raw, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(runtime, "config.json"), append(raw, "\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	writeEvidence(t, "migration-fixture.json", map[string]any{
		"did": did, "handle": handle, "endpoint": "https://" + e2eMigHost,
		"repoKey": repoPublic.DIDKey(), "rotationKey": rotationPublic.DIDKey(),
	})
	return migrationFixture{repoKey: repoPublic.DIDKey(), rotationKey: rotationPublic.DIDKey()}
}

func mustKey(t *testing.T) *atcrypto.PrivateKeyK256 {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func writeSecret(t *testing.T, path string, key *atcrypto.PrivateKeyK256) {
	t.Helper()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(key.Bytes())), 0o600); err != nil {
		t.Fatal(err)
	}
}

func randomLabel(t *testing.T) string {
	t.Helper()
	raw := make([]byte, 4)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(raw)
}
