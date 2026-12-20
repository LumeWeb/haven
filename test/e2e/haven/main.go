//go:build e2e

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"go.lumeweb.com/haven/internal/host"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type application interface {
	Run(context.Context, net.Listener) error
	Close() error
}

type fixtureIdentity struct {
	did      syntax.DID
	handle   syntax.Handle
	document []byte
}

func (i fixtureIdentity) FetchDocument(ctx context.Context, did syntax.DID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if did != i.did {
		return nil, fmt.Errorf("fixture did %s not found", did)
	}
	out := make([]byte, len(i.document))
	copy(out, i.document)
	return out, nil
}

func (i fixtureIdentity) ResolveHandle(ctx context.Context, handle syntax.Handle) (syntax.DID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if handle != i.handle {
		return "", fmt.Errorf("fixture handle %s not found", handle)
	}
	return i.did, nil
}

type plcIdentity struct {
	client *http.Client
	origin string
	did    syntax.DID
	handle syntax.Handle
}

func (i plcIdentity) FetchDocument(ctx context.Context, did syntax.DID) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if did != i.did {
		return nil, fmt.Errorf("plc did %s not found", did)
	}
	target := strings.TrimRight(i.origin, "/") + "/" + url.PathEscape(did.String())
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	response, err := i.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("plc %s: status %d", target, response.StatusCode)
	}
	return io.ReadAll(io.LimitReader(response.Body, 32<<10))
}

func (i plcIdentity) ResolveHandle(ctx context.Context, handle syntax.Handle) (syntax.DID, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if handle != i.handle {
		return "", fmt.Errorf("plc handle %s not found", handle)
	}
	return i.did, nil
}

type fixtureConfig struct {
	DID                string `json:"did"`
	Handle             string `json:"handle"`
	ServiceDID         string `json:"serviceDID"`
	Endpoint           string `json:"endpoint"`
	DataDir            string `json:"dataDir"`
	KeyFile            string `json:"keyFile"`
	Password           string `json:"password"`
	SourceEndpoint     string `json:"sourceEndpoint"`
	PLCOrigin          string `json:"plcOrigin"`
	PLCRotationKeyFile string `json:"plcRotationKeyFile"`
	PLCSubmit          bool   `json:"plcSubmit"`
	CAFile             string `json:"caFile"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "haven e2e host: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	if path := os.Getenv("HAVEN_E2E_CONFIG"); path != "" {
		return runFixture(path)
	}
	return runStatic()
}

func runStatic() error {
	did, err := syntax.ParseDID(env("HAVEN_E2E_DID"))
	if err != nil {
		return err
	}
	handle, err := syntax.ParseHandle(env("HAVEN_E2E_HANDLE"))
	if err != nil {
		return err
	}
	serviceDID, err := syntax.ParseDID(env("HAVEN_E2E_SERVICE_DID"))
	if err != nil {
		return err
	}
	key, err := loadKey(env("HAVEN_E2E_KEY"))
	if err != nil {
		return err
	}
	source, err := newIdentity(did, handle, env("HAVEN_E2E_ENDPOINT"), key)
	if err != nil {
		return err
	}
	config := host.Config{
		DID:        did,
		ServiceDID: serviceDID,
		Handle:     handle,
		Endpoint:   env("HAVEN_E2E_ENDPOINT"),
		DataDir:    env("HAVEN_E2E_DATA_DIR"),
		Key:        key,
		Password:   env("HAVEN_E2E_PASSWORD"),
		Identity:   source,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if _, err = os.Stat(filepath.Join(config.DataDir, "actor.sqlite")); errors.Is(err, os.ErrNotExist) {
		if err = host.Provision(ctx, config, syntax.TID("3jqfcqzm3fo2j")); err != nil {
			return fmt.Errorf("provision: %w", err)
		}
	} else if err != nil {
		return err
	}
	app, err := host.Open(ctx, config)
	if err != nil {
		return fmt.Errorf("open: %w", err)
	}
	return serve(ctx, app)
}

func runFixture(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture fixtureConfig
	if err = json.Unmarshal(raw, &fixture); err != nil {
		return err
	}
	did, err := syntax.ParseDID(fixture.DID)
	if err != nil {
		return err
	}
	handle, err := syntax.ParseHandle(fixture.Handle)
	if err != nil {
		return err
	}
	serviceDID, err := syntax.ParseDID(fixture.ServiceDID)
	if err != nil {
		return err
	}
	key, err := loadKeyFile(fixture.KeyFile)
	if err != nil {
		return err
	}
	client, err := tlsClient(fixture.CAFile)
	if err != nil {
		return err
	}
	source := plcIdentity{client: client, origin: fixture.PLCOrigin, did: did, handle: handle}
	config := host.Config{
		DID:        did,
		ServiceDID: serviceDID,
		Handle:     handle,
		Endpoint:   fixture.Endpoint,
		DataDir:    fixture.DataDir,
		Key:        key,
		Password:   fixture.Password,
		Identity:   source,
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	switch os.Getenv("HAVEN_E2E_MODE") {
	case "admission":
		app, err := host.OpenAdmission(ctx, config, fixture.SourceEndpoint)
		if err != nil {
			return fmt.Errorf("open admission: %w", err)
		}
		return serve(ctx, app)
	case "prepared":
		config.PLCSubmit = fixture.PLCSubmit
		config.PLCOrigin = fixture.PLCOrigin
		config.PLCRotationKeyFile = fixture.PLCRotationKeyFile
		config.PLCClient = client
		app, err := host.OpenPrepared(ctx, config)
		if err != nil {
			return fmt.Errorf("open prepared: %w", err)
		}
		return serve(ctx, app)
	case "activate":
		if err = host.ActivatePrepared(ctx, config, env("HAVEN_E2E_IMPORT_ID")); err != nil {
			return fmt.Errorf("activate: %w", err)
		}
		return nil
	case "serve":
		app, err := host.Open(ctx, config)
		if err != nil {
			return fmt.Errorf("open: %w", err)
		}
		return serve(ctx, app)
	default:
		return fmt.Errorf("unknown HAVEN_E2E_MODE %q", os.Getenv("HAVEN_E2E_MODE"))
	}
}

func serve(ctx context.Context, app application) error {
	listener, err := net.Listen("tcp", "127.0.0.1:3000")
	if err != nil {
		_ = app.Close()
		return err
	}
	if err = app.Run(ctx, listener); err != nil && ctx.Err() == nil {
		return fmt.Errorf("run: %w", err)
	}
	return nil
}

func loadKey(rawHex string) (atcrypto.PrivateKey, error) {
	raw, err := hex.DecodeString(rawHex)
	if err != nil {
		return nil, err
	}
	return atcrypto.ParsePrivateBytesK256(raw)
}

func loadKeyFile(path string) (atcrypto.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return loadKey(strings.TrimSpace(string(raw)))
}

func tlsClient(caFile string) (*http.Client, error) {
	raw, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("parse CA")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		},
	}, nil
}

func newIdentity(did syntax.DID, handle syntax.Handle, endpoint string, key atcrypto.PrivateKey) (host.IdentitySource, error) {
	publicKey, err := key.PublicKey()
	if err != nil {
		return nil, err
	}
	document, err := json.Marshal(identity.DIDDocument{
		DID:         did,
		AlsoKnownAs: []string{"at://" + handle.String()},
		VerificationMethod: []identity.DocVerificationMethod{{
			ID:                 "#atproto",
			Type:               "Multikey",
			Controller:         did.String(),
			PublicKeyMultibase: publicKey.Multibase(),
		}},
		Service: []identity.DocService{{
			ID:              "#atproto_pds",
			Type:            "AtprotoPersonalDataServer",
			ServiceEndpoint: endpoint,
		}},
	})
	if err != nil {
		return nil, err
	}
	return fixtureIdentity{did: did, handle: handle, document: document}, nil
}

func env(name string) string {
	value := os.Getenv(name)
	if value == "" {
		fmt.Fprintf(os.Stderr, "missing %s\n", name)
		os.Exit(2)
	}
	return value
}
