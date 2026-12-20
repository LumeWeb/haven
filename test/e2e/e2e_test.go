//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"
)

func TestHavenDescribeServer(t *testing.T) {
	client := newE2EClient(t)
	body := client.getJSON(t, "/xrpc/com.atproto.server.describeServer")
	if body["did"] != envOr("E2E_SERVICE_DID", "did:web:haven.e2e.internal") {
		t.Fatalf("describeServer did=%v", body["did"])
	}
	code, raw := client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.server.describeServer", "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("describeServer status=%d body=%s", code, raw)
	}
}

func TestOfficialPDSHealth(t *testing.T) {
	client := newE2EClient(t)
	code, raw := client.request(t, http.MethodGet, "https://pds.e2e.internal:28443/xrpc/_health", "", nil, "")
	if code != http.StatusOK || strings.TrimSpace(string(raw)) != "OK" {
		t.Fatalf("official PDS health: status=%d body=%s", code, raw)
	}
}

func TestPLCHealth(t *testing.T) {
	client := newE2EClient(t)
	code, raw := client.request(t, http.MethodGet, "https://plc.e2e.internal:28443/_health", "", nil, "")
	if code != http.StatusOK || strings.TrimSpace(string(raw)) != "OK" {
		t.Fatalf("PLC health: status=%d body=%s", code, raw)
	}
}
