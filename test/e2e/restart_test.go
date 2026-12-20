//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestContainerRestartPreservesSessionHeadAndEvents(t *testing.T) {
	client := newE2EClient(t)
	owner, _ := client.login(t, envOr("E2E_PASSWORD", ""))
	did := envOr("E2E_DID", "did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	text := fmt.Sprintf("haven e2e restart %d", time.Now().UnixNano())
	uri, _ := client.createPost(t, owner, text)
	parts := strings.Split(uri, "/")
	rkey := parts[len(parts)-1]
	path := e2ePostType + "/" + rkey
	defer func() {
		body, _ := json.Marshal(map[string]string{"repo": did, "collection": e2ePostType, "rkey": rkey})
		_, _ = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.repo.deleteRecord", owner, body, e2eJSON)
	}()

	headBefore := head(t, client, did)
	client.waitForCommit(t, path)
	restartHaven(t, client)

	code, raw := client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.server.getSession", owner, nil, "")
	if code != http.StatusOK {
		t.Fatalf("session after restart: status=%d body=%s", code, raw)
	}
	headAfter := head(t, client, did)
	if headAfter != headBefore {
		t.Fatalf("signed head changed across restart: before=%s after=%s", headBefore, headAfter)
	}
	client.waitForCommit(t, path)
}

func head(t *testing.T, client *e2eClient, did string) string {
	t.Helper()
	rawURL := client.baseURL + "/xrpc/com.atproto.sync.getHead" + query(url.Values{"did": {did}})
	body := client.getJSONURL(t, rawURL)
	root, _ := body["root"].(string)
	if root == "" {
		t.Fatalf("getHead returned no root: %v", body)
	}
	return root
}

func restartHaven(t *testing.T, client *e2eClient) {
	t.Helper()
	dir := envOr("E2E_COMPOSE_DIR", "test/e2e")
	file := envOr("E2E_COMPOSE_FILE", filepath.Join(dir, "compose.yaml"))
	project := envOr("E2E_PROJECT", "haven-e2e")
	command := exec.Command("docker", "compose", "--project-name", project, "--project-directory", dir, "-f", file, "restart", "haven")
	command.Env = os.Environ()
	if out, err := command.CombinedOutput(); err != nil {
		t.Fatalf("docker compose restart haven: %v\n%s", err, out)
	}

	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		code, body, err := client.probeGet(client.baseURL + "/xrpc/com.atproto.server.describeServer")
		if err == nil && code == http.StatusOK && bytes.Contains(body, []byte(`"did"`)) {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("haven did not become ready after restart")
}
