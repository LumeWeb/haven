//go:build cgo

package host

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// TestExternalAcceptance is opt-in: a separate local fixture must provide two
// newly issued PLC DIDs and a real AppView. It never creates live identities.
func TestExternalAcceptance(t *testing.T) {
	root := os.Getenv("HEARTH_ACCEPTANCE_DIR")
	if root == "" {
		t.Skip("isolated external AppView fixture not configured")
	}
	configBytes, err := os.ReadFile(filepath.Join(root, "actors.json"))
	if err != nil || len(configBytes) > 64<<10 {
		t.Fatalf("read private fixture: %v", err)
	}
	var input struct {
		PLC           string `json:"plc"`
		BskyDID       string `json:"bskyDid"`
		ServiceDID    string `json:"serviceDid"`
		AppViewURL    string `json:"appViewURL"`
		AllowedOrigin string `json:"allowedOrigin"`
		Ports         []int  `json:"ports"`
		Actors        []struct {
			DID        string `json:"did"`
			Handle     string `json:"handle"`
			Endpoint   string `json:"endpoint"`
			PrivateKey string `json:"privateKey"`
			Password   string `json:"password"`
		} `json:"actors"`
	}
	if err = json.Unmarshal(configBytes, &input); err != nil || len(input.Actors) != 2 || len(input.Ports) != 2 ||
		!strings.HasPrefix(input.AppViewURL, "https://") || !strings.HasPrefix(input.AllowedOrigin, "https://") || input.ServiceDID == "" ||
		input.Ports[0] < 1024 || input.Ports[0] > 65535 || input.Ports[1] < 1024 || input.Ports[1] > 65535 || input.Ports[0] == input.Ports[1] {
		t.Fatalf("invalid isolated acceptance fixture: %v", err)
	}
	for _, actor := range input.Actors {
		if !strings.HasSuffix(actor.Handle, ".test") {
			t.Fatal("isolated acceptance refuses non-test account handles")
		}
	}
	if err := clearAcceptanceSignals(root); err != nil {
		t.Fatal(err)
	}
	known := make(map[syntax.Handle]syntax.DID, 2)
	for _, actor := range input.Actors {
		known[syntax.Handle(actor.Handle)] = syntax.DID(actor.DID)
	}
	identity := &acceptancePLCIdentity{base: input.PLC, handles: known, client: &http.Client{Timeout: 5 * time.Second}}
	ctx := context.Background()
	configs := make([]Config, 2)
	ports := input.Ports
	cancels := make([]context.CancelFunc, 2)
	done := make([]chan error, 2)
	start := func(index int) (context.CancelFunc, chan error, error) {
		app, err := Open(ctx, configs[index])
		if err != nil {
			return nil, nil, err
		}
		listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", ports[index]))
		if err != nil {
			_ = app.Close()
			return nil, nil, err
		}
		serveCtx, cancel := context.WithCancel(ctx)
		finished := make(chan error, 1)
		go func() { finished <- app.Run(serveCtx, listener) }()
		return cancel, finished, nil
	}
	for i, actor := range input.Actors {
		raw, err := hex.DecodeString(actor.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		key, err := atcrypto.ParsePrivateBytesK256(raw)
		if err != nil {
			t.Fatal(err)
		}
		configs[i] = Config{DID: syntax.DID(actor.DID), Handle: syntax.Handle(actor.Handle), Endpoint: actor.Endpoint,
			ServiceDID: syntax.DID(input.ServiceDID), DataDir: filepath.Join(root, fmt.Sprintf("actor-%d", i+1)), Key: key, Password: actor.Password,
			Identity: identity, AppViewDID: syntax.DID(input.BskyDID), AppViewURL: input.AppViewURL,
			// The fixture is a tailnet address. Its transport still verifies the
			// ordinary TLS certificate; production public-address policy is
			// tested separately and deliberately not claimed here.
			AppViewClient:  &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 8 * time.Second},
			AllowedOrigins: []string{input.AllowedOrigin},
		}
		if _, e := os.Stat(filepath.Join(configs[i].DataDir, "actor.sqlite")); errors.Is(e, os.ErrNotExist) {
			if err = Provision(ctx, configs[i], syntax.TID("3jqfcqzm3fo2j")); err != nil {
				t.Fatalf("provision actor %d: %v", i, err)
			}
		} else if e != nil {
			t.Fatal(e)
		}
		cancels[i], done[i], err = start(i)
		if err != nil {
			t.Fatalf("open actor %d: %v", i, err)
		}
	}
	defer func() {
		for i := range cancels {
			if cancels[i] != nil {
				cancels[i]()
				if done[i] != nil {
					if err := <-done[i]; err != nil {
						t.Errorf("host shutdown: %v", err)
					}
				}
			}
		}
	}()
	hosts := struct {
		Hosts []struct {
			Port int    `json:"port"`
			DID  string `json:"did"`
		} `json:"hosts"`
	}{Hosts: make([]struct {
		Port int    `json:"port"`
		DID  string `json:"did"`
	}, 2)}
	for i := range hosts.Hosts {
		hosts.Hosts[i].Port = ports[i]
		hosts.Hosts[i].DID = input.Actors[i].DID
	}
	body, _ := json.Marshal(hosts)
	if err = os.WriteFile(filepath.Join(root, "hosts.json"), body, 0600); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Minute)
	restarted := false
	for time.Now().Before(deadline) {
		if _, err = os.Stat(filepath.Join(root, "finish.request")); err == nil {
			return
		}
		if !restarted {
			if _, err = os.Stat(filepath.Join(root, "restart.request")); err == nil {
				cancels[0]()
				if err = <-done[0]; err != nil {
					t.Fatalf("restart stop: %v", err)
				}
				cancels[0], done[0], err = start(0)
				if err != nil {
					t.Fatalf("restart reopen: %v", err)
				}
				restarted = true
				if err = os.WriteFile(filepath.Join(root, "restart.done"), []byte("reopened\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("SDK journey did not finish before deadline")
}

// Each run starts with fresh request and response markers; otherwise a leftover
// finish.request can turn a new acceptance run into an immediate false pass.
func clearAcceptanceSignals(root string) error {
	for _, name := range []string{"hosts.json", "restart.request", "restart.done", "finish.request"} {
		if err := os.Remove(filepath.Join(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func TestAcceptanceSignals(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"hosts.json", "restart.request", "restart.done", "finish.request"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("stale"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := clearAcceptanceSignals(root); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hosts.json", "restart.request", "restart.done", "finish.request"} {
		if _, err := os.Stat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale %s survived: %v", name, err)
		}
	}
}

type acceptancePLCIdentity struct {
	base    string
	handles map[syntax.Handle]syntax.DID
	client  *http.Client
}

func (i *acceptancePLCIdentity) FetchDocument(ctx context.Context, did syntax.DID) ([]byte, error) {
	if i == nil || i.client == nil {
		return nil, core.ErrInvalid
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(i.base, "/")+"/"+did.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := i.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return nil, core.ErrNotFound
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 256<<10+1))
	if err != nil {
		return nil, err
	}
	if len(body) > 256<<10 {
		return nil, core.ErrTooLarge
	}
	return body, nil
}
func (i *acceptancePLCIdentity) ResolveHandle(ctx context.Context, h syntax.Handle) (syntax.DID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if did, ok := i.handles[h]; ok {
		return did, nil
	}
	return "", errors.New("fixture handle not found")
}
