//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/base64"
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

	plc "go.lumeweb.com/hearth/plc"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	cbor "github.com/ipfs/go-ipld-cbor"
	"go.lumeweb.com/hearth/core"
)

type migrationManifest struct {
	PLCOrigin             string `json:"plcOrigin"`
	DID                   string `json:"did"`
	Handle                string `json:"handle"`
	SourceEndpoint        string `json:"sourceEndpoint"`
	DestinationEndpoint   string `json:"destinationEndpoint"`
	SourceServiceDID      string `json:"sourceServiceDID"`
	DestinationServiceDID string `json:"destinationServiceDID"`
	ThirdServiceDID       string `json:"thirdServiceDID"`
	ThirdEndpoint         string `json:"thirdEndpoint"`
	ThirdKey              string `json:"thirdKey"`
	ThirdRotation         string `json:"thirdRotation"`
	ThirdPassword         string `json:"thirdPassword"`
	SourceKey             string `json:"sourceKey"`
	SourceRotation        string `json:"sourceRotation"`
	DestinationKey        string `json:"destinationKey"`
	DestinationRotation   string `json:"destinationRotation"`
	SourcePassword        string `json:"sourcePassword"`
	DestinationPassword   string `json:"destinationPassword"`
}

// The fixture's console exposes a one-time token only into the private test
// directory. Production PLC confirmation still requires its own private TTY.
type migrationFixtureConsole struct{ root, tokenFile string }

func (c migrationFixtureConsole) Exchange(_ context.Context, frame string, challenge func() (string, error)) (string, error) {
	if challenge != nil {
		code, err := challenge()
		if err != nil {
			return "", err
		}
		return "approve " + code, nil
	}
	const prefix = "Token (private): "
	pos := strings.Index(frame, prefix)
	if pos < 0 {
		return "", core.ErrInvalid
	}
	token := strings.Fields(frame[pos+len(prefix):])
	if len(token) != 1 {
		return "", core.ErrInvalid
	}
	return "", os.WriteFile(filepath.Join(c.root, c.tokenFile), []byte(token[0]), 0600)
}
func (migrationFixtureConsole) Close() error { return nil }

func migrationWait(ctx context.Context, root, marker string) error {
	for {
		if _, err := os.Stat(filepath.Join(root, marker)); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func migrationSignal(root, marker string) error {
	return os.WriteFile(filepath.Join(root, marker), []byte("ready\n"), 0600)
}
func migrationStart(ctx context.Context, port int, app interface {
	Run(context.Context, net.Listener) error
	Close() error
}) (context.CancelFunc, <-chan error, error) {
	listener, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		_ = app.Close()
		return nil, nil, err
	}
	serveCtx, cancel := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() { done <- app.Run(serveCtx, listener) }()
	return cancel, done, nil
}
func migrationStop(cancel context.CancelFunc, done <-chan error) error {
	if cancel == nil {
		return nil
	}
	cancel()
	return <-done
}
func migrationKey(raw string) (atcrypto.PrivateKey, error) {
	decoded, err := hex.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	return atcrypto.ParsePrivateBytesK256(decoded)
}
func migrationCAR(ctx context.Context, t *testing.T, client *http.Client, endpoint string, did syntax.DID, pub atcrypto.PublicKey) (*indigorepo.Commit, int) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/xrpc/com.atproto.sync.getRepo?did="+did.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	wire, err := io.ReadAll(io.LimitReader(response.Body, 16<<20))
	if err != nil || response.StatusCode != http.StatusOK || len(wire) == 16<<20 {
		t.Fatalf("export signed CAR: status=%d bytes=%d err=%v", response.StatusCode, len(wire), err)
	}
	commit, _, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(wire))
	if err != nil || commit.VerifyStructure() != nil || commit.DID != did.String() || commit.VerifySignature(pub) != nil {
		t.Fatalf("independent signed CAR verification failed: %v", err)
	}
	return commit, len(wire)
}

// TestExternalPLCMigration is opt-in: the installed SDK controls a fresh DID
// through a separate @did-plc/server and certificate-verified HTTPS proxy.
// Signals are fixtures, not a general public migration or a live cutover.
func TestExternalPLCMigration(t *testing.T) {
	root := os.Getenv("HEARTH_MIGRATION_DIR")
	if root == "" {
		t.Skip("disposable operational PLC migration fixture not configured")
	}
	manifestBytes, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil || len(manifestBytes) > 64<<10 {
		t.Fatalf("private migration manifest: %v", err)
	}
	var input migrationManifest
	outward := os.Getenv("HEARTH_MIGRATION_OUTWARD") == "yes"
	if err = json.Unmarshal(manifestBytes, &input); err != nil || !strings.HasSuffix(input.Handle, ".test") || !strings.HasPrefix(input.DID, "did:plc:") || len(input.DID) != 32 || !strings.HasPrefix(input.PLCOrigin, "https://") || !strings.HasPrefix(input.SourceEndpoint, "https://") || !strings.HasPrefix(input.DestinationEndpoint, "https://") || input.SourceEndpoint == input.DestinationEndpoint || input.SourceServiceDID == input.DestinationServiceDID {
		t.Fatalf("invalid disposable migration fixture: %v", err)
	}
	if outward && (input.ThirdServiceDID == "" || input.ThirdServiceDID == input.DestinationServiceDID || !strings.HasPrefix(input.ThirdEndpoint, "https://") || input.ThirdEndpoint == input.DestinationEndpoint || input.ThirdKey == "" || input.ThirdRotation == "" || input.ThirdPassword == "") {
		t.Fatal("missing isolated outward-migration fixture")
	}
	for _, name := range []string{"source.ready", "admission.request", "admission.ready", "admitted.request", "prepared.ready", "prepared.restart.request", "prepared.restarted", "activate.request", "active.ready", "finish.request", "source-plc-token", "destination-plc-token", "third.admission.request", "third.admission.ready", "third.admitted.request", "third.prepared.ready", "third.restart.request", "third.restarted", "third.activate.request", "third.active.ready"} {
		if err = os.Remove(filepath.Join(root, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	ctx, cancelAll := context.WithTimeout(context.Background(), 24*time.Minute)
	defer cancelAll()
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 7 * time.Second}
	did := syntax.DID(input.DID)
	identity := &acceptancePLCIdentity{base: input.PLCOrigin, handles: map[syntax.Handle]syntax.DID{syntax.Handle(input.Handle): did}, client: client}
	sourceKey, err := migrationKey(input.SourceKey)
	if err != nil {
		t.Fatal(err)
	}
	destinationKey, err := migrationKey(input.DestinationKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range []struct{ name, secret string }{{"source-rotation.key", input.SourceRotation}, {"destination-rotation.key", input.DestinationRotation}, {"third-rotation.key", input.ThirdRotation}} {
		if _, err = migrationKey(item.secret); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, item.name), []byte(item.secret), 0600); err != nil {
			t.Fatal(err)
		}
	}
	source := Config{DID: did, Handle: syntax.Handle(input.Handle), ServiceDID: syntax.DID(input.SourceServiceDID), Endpoint: input.SourceEndpoint, DataDir: filepath.Join(root, "source"), Key: sourceKey, Password: input.SourcePassword, Identity: identity, MigrationDestination: input.DestinationServiceDID, PLCOperator: true, PLCOrigin: input.PLCOrigin, PLCRotationKeyFile: filepath.Join(root, "source-rotation.key"), PLCConsole: migrationFixtureConsole{root, "source-plc-token"}, PLCClient: client}
	dest := Config{DID: did, Handle: syntax.Handle(input.Handle), ServiceDID: syntax.DID(input.DestinationServiceDID), Endpoint: input.DestinationEndpoint, DataDir: filepath.Join(root, "destination"), Key: destinationKey, Password: input.DestinationPassword, Identity: identity}
	if err = Provision(ctx, source, syntax.NewTIDNow(0)); err != nil {
		t.Fatalf("provision published source: %v", err)
	}
	app, err := Open(ctx, source)
	if err != nil {
		t.Fatalf("open source: %v", err)
	}
	sourceCancel, sourceDone, err := migrationStart(ctx, 39911, app)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if stopErr := migrationStop(sourceCancel, sourceDone); stopErr != nil {
			t.Errorf("source shutdown: %v", stopErr)
		}
	}()
	if err = migrationSignal(root, "source.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "admission.request"); err != nil {
		t.Fatal(err)
	}
	sourcePub, err := sourceKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	original, sourceCARSize := migrationCAR(ctx, t, client, source.Endpoint, did, sourcePub)
	admission, err := OpenAdmission(ctx, dest, source.Endpoint)
	if err != nil {
		t.Fatalf("source-authorized admission: %v", err)
	}
	destCancel, destDone, err := migrationStart(ctx, 39912, admission)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if destCancel != nil {
			if stopErr := migrationStop(destCancel, destDone); stopErr != nil {
				t.Errorf("destination shutdown: %v", stopErr)
			}
		}
	}()
	if err = migrationSignal(root, "admission.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "admitted.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(destCancel, destDone); err != nil {
		t.Fatal(err)
	}
	destCancel, destDone = nil, nil
	dest.PLCSubmit = true
	dest.PLCRotationKeyFile = filepath.Join(root, "destination-rotation.key")
	dest.PLCOrigin = input.PLCOrigin
	dest.PLCClient = client
	prepared, err := OpenPrepared(ctx, dest)
	if err != nil {
		t.Fatalf("open private prepared submission: %v", err)
	}
	destCancel, destDone, err = migrationStart(ctx, 39912, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = migrationSignal(root, "prepared.ready"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "prepared.restart.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(destCancel, destDone); err != nil {
		t.Fatal(err)
	}
	destCancel, destDone = nil, nil
	actor, err := sqlite.Open(ctx, filepath.Join(dest.DataDir, "actor.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	phase, err := actor.Status(ctx)
	if err != nil || phase != core.AccountPrepared {
		t.Fatalf("publication prematurely activated actor: %s %v", phase, err)
	}
	accepted, err := actor.AcceptedImport(ctx, "fixture-import-1")
	if err != nil || accepted.Validate() != nil || accepted.SourceKey != sourcePub.DIDKey() {
		t.Fatalf("accepted signed source receipt missing: %v", err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	prepared, err = OpenPrepared(ctx, dest)
	if err != nil {
		t.Fatalf("prepared reopen after publication: %v", err)
	}
	destCancel, destDone, err = migrationStart(ctx, 39912, prepared)
	if err != nil {
		t.Fatal(err)
	}
	if err = migrationSignal(root, "prepared.restarted"); err != nil {
		t.Fatal(err)
	}
	if err = migrationWait(ctx, root, "activate.request"); err != nil {
		t.Fatal(err)
	}
	if err = migrationStop(destCancel, destDone); err != nil {
		t.Fatal(err)
	}
	destCancel, destDone = nil, nil
	if err = ActivatePrepared(ctx, dest, "fixture-import-1"); err != nil {
		t.Fatalf("published destination activation: %v", err)
	}
	// Normal active hosting must not carry prepared-only PLC submission flags.
	dest.PLCSubmit = false
	dest.PLCOrigin = ""
	dest.PLCRotationKeyFile = ""
	dest.PLCClient = nil
	if outward {
		dest.MigrationDestination = input.ThirdServiceDID
		dest.PLCOperator = true
		dest.PLCOrigin = input.PLCOrigin
		dest.PLCRotationKeyFile = filepath.Join(root, "destination-rotation.key")
		dest.PLCClient = client
		dest.PLCConsole = migrationFixtureConsole{root, "destination-plc-token"}
	}
	active, err := Open(ctx, dest)
	if err != nil {
		t.Fatalf("open activated destination: %v", err)
	}
	destCancel, destDone, err = migrationStart(ctx, 39912, active)
	if err != nil {
		t.Fatal(err)
	}
	destPub, err := destinationKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	destination, destCARSize := migrationCAR(ctx, t, client, dest.Endpoint, did, destPub)
	if destination.Data != original.Data || destination.Rev == original.Rev || bytes.Equal(destination.Sig, original.Sig) {
		t.Fatal("import lost source tree or reused source signature")
	}
	evidence, err := json.Marshal(map[string]any{"sourceCARBytes": sourceCARSize, "destinationCARBytes": destCARSize, "signedSourceCAR": true, "signedDestinationCAR": true, "sourceData": original.Data.String(), "destinationData": destination.Data.String(), "sourceRevision": original.Rev, "destinationRevision": destination.Rev, "preparedReopenedAfterPublication": true})
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "go-evidence.json"), evidence, 0600); err != nil {
		t.Fatal(err)
	}
	if err = migrationSignal(root, "active.ready"); err != nil {
		t.Fatal(err)
	}
	if outward {
		migrationOutward(ctx, t, root, input, client, identity, active, dest, destination, destPub)
		return
	}
	if err = migrationWait(ctx, root, "finish.request"); err != nil {
		t.Fatal(err)
	}
	afterWrite, _ := migrationCAR(ctx, t, client, dest.Endpoint, did, destPub)
	if afterWrite.Data == destination.Data || afterWrite.Rev == destination.Rev {
		t.Fatal("post-cutover SDK write did not change verified signed CAR")
	}
	sourcePhase, err := app.actor.Status(ctx)
	if err != nil || sourcePhase != core.AccountDeactivated {
		t.Fatalf("source actor remained active after SDK deactivation: %s %v", sourcePhase, err)
	}
	verifyPLCMigrationAuthority(ctx, t, client, input.PLCOrigin, did, input.SourceRotation, dest.Endpoint, 2)
}

// Check the independently running PLC server, not just the PDS response: a
// single source-rotation-signed op and one genesis must remain after retry.
func verifyPLCMigrationAuthority(ctx context.Context, t *testing.T, client *http.Client, origin string, did syntax.DID, sourceRotation, endpoint string, expected int) {
	t.Helper()
	get := func(path string) []byte {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/"+did.String()+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(res.Body, 32769))
		if err != nil || len(body) > 32768 || res.StatusCode != http.StatusOK {
			t.Fatalf("PLC authority reread status=%d bytes=%d err=%v", res.StatusCode, len(body), err)
		}
		return body
	}
	last := get("/log/last")
	currentCID, err := plc.PLCOperationCID(last)
	if err != nil {
		t.Fatal(err)
	}
	var audit []struct {
		CID       string          `json:"cid"`
		Operation json.RawMessage `json:"operation"`
	}
	if err = json.Unmarshal(get("/log/audit"), &audit); err != nil || len(audit) != expected || audit[expected-1].CID != currentCID.String() {
		t.Fatalf("unexpected PLC accepted-publication count/cid: %d %v", len(audit), err)
	}
	var operation map[string]any
	if err = json.Unmarshal(last, &operation); err != nil || operation["prev"] != audit[expected-2].CID {
		t.Fatal("accepted PLC operation has wrong predecessor", err)
	}
	sigText, ok := operation["sig"].(string)
	if !ok {
		t.Fatal("published operation missing signature")
	}
	delete(operation, "sig")
	unsigned, err := cbor.DumpObject(operation)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := base64.RawURLEncoding.DecodeString(sigText)
	if err != nil {
		t.Fatal(err)
	}
	key, err := migrationKey(sourceRotation)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil || pub.HashAndVerify(unsigned, signature) != nil {
		t.Fatalf("published PLC op not independently signed by source rotation: %v", err)
	}
	services, ok := operation["services"].(map[string]any)
	if !ok {
		t.Fatal("accepted PLC operation missing services")
	}
	pds, ok := services["atproto_pds"].(map[string]any)
	if !ok || pds["endpoint"] != endpoint {
		t.Fatal("PLC accepted unexpected destination endpoint")
	}
}
