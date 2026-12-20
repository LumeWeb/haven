//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestPreferencesAndAppPasswordDenial(t *testing.T) {
	client := newE2EClient(t)
	owner, _ := client.login(t, envOr("E2E_PASSWORD", ""))

	code, raw := client.request(t, http.MethodGet, client.baseURL+"/xrpc/app.bsky.actor.getPreferences", owner, nil, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte(`"preferences"`)) {
		t.Fatalf("get owner preferences: status=%d body=%s", code, raw)
	}

	preferences := map[string]any{
		"preferences": []map[string]any{{
			"$type":   e2ePrefType,
			"enabled": false,
		}},
	}
	body, err := json.Marshal(preferences)
	if err != nil {
		t.Fatal(err)
	}
	code, raw = client.request(t, http.MethodPost, client.baseURL+"/xrpc/app.bsky.actor.putPreferences", owner, body, e2eJSON)
	if code != http.StatusOK {
		t.Fatalf("put preferences: status=%d body=%s", code, raw)
	}
	code, raw = client.request(t, http.MethodGet, client.baseURL+"/xrpc/app.bsky.actor.getPreferences", owner, nil, "")
	if code != http.StatusOK || !bytes.Contains(raw, []byte("adultContentPref")) {
		t.Fatalf("get updated preferences: status=%d body=%s", code, raw)
	}

	name := fmt.Sprintf("e2e-%d", time.Now().UnixNano())
	appPassword := client.appPassword(t, owner, name)
	appToken, _ := client.login(t, appPassword)
	defer func() {
		body, _ := json.Marshal(map[string]string{"name": name})
		_, _ = client.request(t, http.MethodPost, client.baseURL+"/xrpc/com.atproto.server.revokeAppPassword", owner, body, e2eJSON)
	}()

	code, raw = client.request(t, http.MethodGet, client.baseURL+"/xrpc/app.bsky.actor.getPreferences", appToken, nil, "")
	if code != http.StatusForbidden {
		t.Fatalf("app password read private preferences: status=%d body=%s", code, raw)
	}
}
