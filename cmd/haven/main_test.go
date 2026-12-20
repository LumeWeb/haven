//go:build cgo

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateFileRejectsLinkAndWorldReadableSecret(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret")
	if err := os.WriteFile(secret, []byte("test-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	data, err := privateFile(secret, 32)
	if err != nil || !bytes.Equal(data, []byte("test-secret")) {
		t.Fatalf("private file rejected: %v", err)
	}
	link := filepath.Join(dir, "link")
	if err = os.Symlink(secret, link); err != nil {
		t.Fatal(err)
	}
	if _, err = privateFile(link, 32); err == nil {
		t.Fatal("symlink accepted")
	}
	if err = os.Chmod(secret, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = privateFile(secret, 32); err == nil {
		t.Fatal("world-readable secret accepted")
	}
	if _, err = privateFile(dir, 32); err == nil {
		t.Fatal("directory accepted")
	}
}
func TestOAuthResetRequiresExplicitServeOptIn(t *testing.T) {
	if err := run([]string{"serve", "-oauth-reset"}); err == nil || !strings.Contains(err.Error(), "oauth-reset requires serve") {
		t.Fatalf("unintentional reset accepted: %v", err)
	}
}
func TestPrepareImportRequiresPrivateSourceProofFile(t *testing.T) {
	if e := run([]string{"prepare-import", "-source-endpoint", "https://old.example.com"}); e == nil || !strings.Contains(e.Error(), "source-auth-file") {
		t.Fatalf("unprotected source admission: %v", e)
	}
}
func TestImportRepoRequiresPrivateCARAndStableID(t *testing.T) {
	if e := run([]string{"import-repo", "-import-id", "owned"}); e == nil || !strings.Contains(e.Error(), "source-car-file") {
		t.Fatalf("unbounded CAR import accepted: %v", e)
	}
}
func TestActivateImportRequiresStableID(t *testing.T) {
	if e := run([]string{"activate-import"}); e == nil || !strings.Contains(e.Error(), "import-id") {
		t.Fatalf("activation without selected import accepted: %v", e)
	}
}
func TestServeAdmissionRequiresPinnedSource(t *testing.T) {
	if e := run([]string{"serve-admission"}); e == nil || !strings.Contains(e.Error(), "source-endpoint") {
		t.Fatalf("source-free admission accepted: %v", e)
	}
}
func TestServeImportAllowsOnlyPreparedPLCSubmission(t *testing.T) {
	allowed := []string{"serve-import", "-plc-submit", "-plc-rotation-key-file", "/unused/rotation.key", "-plc-directory", "https://plc.example.com"}
	if err := run(allowed); err == nil || !strings.Contains(strings.ToLower(err.Error()), "did") {
		t.Fatalf("prepared PLC flags rejected before DID validation: %v", err)
	}
	if err := run([]string{"serve-import", "-plc-operator"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "plc-operator") {
		t.Fatalf("prepared host allowed unrelated PLC operator flag: %v", err)
	}
}
func TestHexK256RequiresCanonicalEncoding(t *testing.T) {
	for _, raw := range []string{"bad", "FF", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"} {
		if _, err := loadHexK256([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
