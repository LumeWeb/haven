//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	wire "github.com/gobwas/ws"
)

// Child-only mode is a disposable process fixture, never a shipped identity
// bypass. The production command must fetch DID and DNS evidence itself.
func TestHostSubprocessChild(t *testing.T) {
	if os.Getenv("HAVEN_TEST_CHILD") != "1" {
		return
	}
	dir := os.Getenv("HAVEN_TEST_DIR")
	keyText, err := os.ReadFile(filepath.Join(dir, "fixture-key"))
	if err != nil {
		t.Fatal(err)
	}
	bytesKey, err := hex.DecodeString(strings.TrimSpace(string(keyText)))
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.ParsePrivateBytesK256(bytesKey)
	if err != nil {
		t.Fatal(err)
	}
	document, err := os.ReadFile(filepath.Join(dir, "fixture-document"))
	if err != nil {
		t.Fatal(err)
	}
	password, err := os.ReadFile(filepath.Join(dir, "fixture-password"))
	if err != nil {
		t.Fatal(err)
	}
	c := Config{DID: "did:web:alice.example.com", ServiceDID: "did:web:pds.example.com", Handle: "alice.example.com", Endpoint: "https://pds.example.com", DataDir: dir, Key: key, Password: string(password), Identity: localEvidence{did: "did:web:alice.example.com", document: document}}
	app, err := Open(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	file := os.NewFile(3, "inherited-loopback-listener")
	listener, err := net.FileListener(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	_, _ = fmt.Fprintln(os.Stdout, "READY")
	if err = app.Run(ctx, listener); err != nil {
		t.Fatal(err)
	}
}
func TestFreshProcessRestartPreservesSignedRepoAndLegacySession(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	exportable, ok := c.Key.(atcrypto.PrivateKeyExportable)
	if !ok {
		t.Fatal("test key is not exportable")
	}
	files := map[string][]byte{"fixture-key": []byte(hex.EncodeToString(exportable.Bytes())), "fixture-document": c.Identity.(localEvidence).document, "fixture-password": []byte(c.Password)}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(c.DataDir, name), content, 0600); err != nil {
			t.Fatal(err)
		}
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	type running struct {
		process *exec.Cmd
		address string
		stderr  *bytes.Buffer
	}
	launch := func() running {
		listener, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		address := "http://" + listener.Addr().String()
		file, e := listener.(*net.TCPListener).File()
		if e != nil {
			t.Fatal(e)
		}
		child := exec.Command(executable, "-test.run=^TestHostSubprocessChild$")
		child.ExtraFiles = []*os.File{file}
		child.Env = append(os.Environ(), "HAVEN_TEST_CHILD=1", "HAVEN_TEST_DIR="+c.DataDir)
		stdout, e := child.StdoutPipe()
		if e != nil {
			t.Fatal(e)
		}
		stderr := new(bytes.Buffer)
		child.Stderr = stderr
		if e = child.Start(); e != nil {
			t.Fatal(e)
		}
		_ = file.Close()
		_ = listener.Close()
		ready := make(chan error, 1)
		go func() {
			buffer := make([]byte, 1)
			var line strings.Builder
			for {
				n, e := stdout.Read(buffer)
				if n > 0 {
					if buffer[0] == '\n' {
						if line.String() == "READY" {
							ready <- nil
							return
						}
						line.Reset()
					} else {
						line.WriteByte(buffer[0])
					}
				}
				if e != nil {
					ready <- e
					return
				}
			}
		}()
		select {
		case e = <-ready:
			if e != nil {
				_ = child.Process.Kill()
				_ = child.Wait()
				t.Fatalf("child startup: %v stderr=%s", e, stderr.String())
			}
		case <-time.After(5 * time.Second):
			_ = child.Process.Kill()
			_ = child.Wait()
			t.Fatal("child did not become ready")
		}
		return running{child, address, stderr}
	}
	stop := func(child running) {
		if e := child.process.Process.Signal(syscall.SIGTERM); e != nil {
			t.Fatal(e)
		}
		finished := make(chan error, 1)
		go func() { finished <- child.process.Wait() }()
		select {
		case e := <-finished:
			if e != nil {
				t.Fatalf("child exit: %v stderr=%s", e, child.stderr.String())
			}
		case <-time.After(6 * time.Second):
			_ = child.process.Process.Kill()
			<-finished
			t.Fatal("child shutdown timed out")
		}
	}
	first := launch()
	code, raw := request(t, http.MethodPost, first.address+"/xrpc/com.atproto.server.createSession", "", `{"identifier":"alice.example.com","password":"owner-only-test-password"}`)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if err = json.Unmarshal(raw, &session); err != nil {
		t.Fatal(err)
	}
	if code != 200 || session.AccessJWT == "" {
		t.Fatalf("fresh process login: %d", code)
	}
	code, raw = request(t, http.MethodPost, first.address+"/xrpc/com.atproto.repo.createRecord", session.AccessJWT, `{"repo":"did:web:alice.example.com","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post","text":"process","createdAt":"2026-01-01T00:00:00Z"}}`)
	var created struct{ URI, CID string }
	if err = json.Unmarshal(raw, &created); err != nil {
		t.Fatal(err)
	}
	if code != 200 || created.CID == "" {
		t.Fatalf("fresh process write: %d", code)
	}
	stop(first)
	second := launch()
	code, _ = request(t, http.MethodGet, second.address+"/xrpc/com.atproto.server.getSession", session.AccessJWT, "")
	if code != 200 {
		t.Fatalf("reopened process session: %d", code)
	}
	rkey := strings.TrimPrefix(created.URI, "at://did:web:alice.example.com/app.bsky.feed.post/")
	code, raw = request(t, http.MethodGet, second.address+"/xrpc/com.atproto.repo.getRecord?repo=did:web:alice.example.com&collection=app.bsky.feed.post&rkey="+rkey, "", "")
	if code != 200 || !bytes.Contains(raw, []byte(created.CID)) {
		t.Fatalf("reopened process record: %d", code)
	}
	code, raw = request(t, http.MethodGet, second.address+"/xrpc/com.atproto.sync.getRepo?did=did:web:alice.example.com", "", "")
	commit, _, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := c.Key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if code != 200 || commit.VerifySignature(pub) != nil {
		t.Fatalf("reopened process signed CAR: %d", code)
	}
	// Cursor 2 is current, so this connection is idle when SIGTERM arrives.
	wireCtx, cancelWire := context.WithTimeout(ctx, 5*time.Second)
	connection, _, _, err := wire.Dial(wireCtx, "ws"+strings.TrimPrefix(second.address, "http")+"/xrpc/com.atproto.sync.subscribeRepos?cursor=2")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	defer cancelWire()
	stop(second)
	if err = connection.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	var one [1]byte
	if _, err = connection.Read(one[:]); err == nil {
		t.Fatal("idle WebSocket survived process shutdown")
	}
}
