//go:build e2e

package e2e

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestRecordAndBlobJourney(t *testing.T) {
	client := newE2EClient(t)
	owner, _ := client.login(t, envOr("E2E_PASSWORD", ""))
	did := envOr("E2E_DID", "did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	text := fmt.Sprintf("haven e2e %d", time.Now().UnixNano())

	uri, cid := client.createPost(t, owner, text)
	parts := strings.Split(uri, "/")
	rkey := parts[len(parts)-1]
	if rkey == "" {
		t.Fatalf("created uri has no rkey: %s", uri)
	}
	defer func() {
		body, _ := json.Marshal(map[string]string{
			"repo":       did,
			"collection": e2ePostType,
			"rkey":       rkey,
		})
		_, _ = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.repo.deleteRecord", owner, body, e2eJSON)
	}()

	recordQuery := query(url.Values{
		"repo":       {did},
		"collection": {e2ePostType},
		"rkey":       {rkey},
	})
	code, raw := client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.repo.getRecord"+recordQuery, "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("getRecord: status=%d body=%s", code, raw)
	}
	var fetched struct {
		CID   string `json:"cid"`
		Value struct {
			Text string `json:"text"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &fetched); err != nil || fetched.CID != cid || fetched.Value.Text != text {
		t.Fatalf("getRecord body=%s err=%v", raw, err)
	}

	listQuery := query(url.Values{"repo": {did}, "collection": {e2ePostType}})
	code, raw = client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.repo.listRecords"+listQuery, "", nil, "")
	if code != http.StatusOK {
		t.Fatalf("listRecords: status=%d body=%s", code, raw)
	}
	if !bytes.Contains(raw, []byte(cid)) {
		t.Fatalf("listRecords did not include %s: %s", cid, raw)
	}

	blob, blobCID := client.uploadPNG(t, owner)
	profile := map[string]any{
		"$type":       e2eProfile,
		"displayName": "Haven E2E",
		"avatar":      json.RawMessage(blob),
	}
	putBody, err := json.Marshal(map[string]any{
		"repo":       did,
		"collection": e2eProfile,
		"rkey":       "self",
		"record":     profile,
		"validate":   true,
	})
	if err != nil {
		t.Fatal(err)
	}
	code, raw = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.repo.putRecord", owner, putBody, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("put profile: status=%d body=%s", code, raw)
	}
	defer func() {
		body, _ := json.Marshal(map[string]string{"repo": did, "collection": e2eProfile, "rkey": "self"})
		_, _ = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.repo.deleteRecord", owner, body, e2eJSON)
	}()

	blobQuery := query(url.Values{"did": {did}, "cid": {blobCID}})
	code, served := client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.sync.getBlob"+blobQuery, "", nil, "")
	if code != http.StatusOK || !bytes.Equal(served, mustPNG(t)) {
		t.Fatalf("getBlob: status=%d bytes=%d", code, len(served))
	}

	deleteBody, err := json.Marshal(map[string]string{"repo": did, "collection": e2ePostType, "rkey": rkey})
	if err != nil {
		t.Fatal(err)
	}
	code, raw = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.repo.deleteRecord", owner, deleteBody, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("deleteRecord: status=%d body=%s", code, raw)
	}
	code, raw = client.request(t, http.MethodGet, client.baseURL+"/xrpc/com.atproto.repo.getRecord"+recordQuery, "", nil, "")
	if code != http.StatusNotFound {
		t.Fatalf("deleted record visible: status=%d body=%s", code, raw)
	}
}

func mustPNG(t *testing.T) []byte {
	t.Helper()
	data, err := base64.StdEncoding.DecodeString(e2ePNG)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
