//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	wire "github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	cbg "github.com/whyrusleeping/cbor-gen"
)

func TestSubscriptionReplaysCreatedRecord(t *testing.T) {
	client := newE2EClient(t)
	owner, _ := client.login(t, envOr("E2E_PASSWORD", ""))
	text := "haven e2e subscription " + time.Now().UTC().Format(time.RFC3339Nano)
	uri, _ := client.createPost(t, owner, text)
	parts := strings.Split(uri, "/")
	path := e2ePostType + "/" + parts[len(parts)-1]
	defer func() {
		body := []byte(`{"repo":"` + envOr("E2E_DID", "did:plc:ewvi7nxzyoun6zhxrhs64oiz") + `","collection":"` + e2ePostType + `","rkey":"` + parts[len(parts)-1] + `"}`)
		_, _ = client.request(t, "POST", client.baseURL+"/xrpc/com.atproto.repo.deleteRecord", owner, body, e2eJSON)
	}()

	client.waitForCommit(t, path)
}

func (c *e2eClient) waitForCommit(t *testing.T, path string) {
	t.Helper()
	dialer := wire.Dialer{
		Timeout:   5 * time.Second,
		TLSConfig: c.tls,
		NetDial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp", c.address)
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	connection, buffer, _, err := dialer.Dial(ctx, "wss://haven.e2e.internal:28443/xrpc/com.atproto.sync.subscribeRepos?cursor=0")
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}
	defer func() { _ = connection.Close() }()
	if err = connection.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	input := io.Reader(connection)
	if buffer != nil {
		input = buffer
	}
	reader := struct {
		io.Reader
		io.Writer
	}{input, connection}
	for range 200 {
		payload, kind, err := wsutil.ReadServerData(reader)
		if err != nil {
			t.Fatalf("read event: %v", err)
		}
		if kind != wire.OpBinary {
			continue
		}
		var header, body cbg.Deferred
		frame := bytes.NewReader(payload)
		if header.UnmarshalCBOR(frame) != nil || body.UnmarshalCBOR(frame) != nil || frame.Len() != 0 {
			continue
		}
		if !bytes.Contains(header.Raw, []byte("#commit")) {
			continue
		}
		var commit comatproto.SyncSubscribeRepos_Commit
		if commit.UnmarshalCBOR(bytes.NewReader(body.Raw)) != nil {
			continue
		}
		for _, op := range commit.Ops {
			if op != nil && op.Path == path {
				return
			}
		}
	}
	t.Fatalf("subscription did not replay %s", path)
}
