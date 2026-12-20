//go:build linux && cgo

package host

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
)

func trustedPLCTestDir(t *testing.T) string {
	t.Helper()
	base, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	path, err := os.MkdirTemp(base, "haven-plc-rotation-*")
	if err != nil {
		t.Skipf("no private owned home for key test: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(path) })
	return path
}
func TestRotationKeyRequiresDistinctAnchoredPrivateCustody(t *testing.T) {
	repo, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	repoPub, err := repo.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	dir := trustedPLCTestDir(t)
	path := filepath.Join(dir, "rotation.key")
	if err = os.WriteFile(path, []byte(hex.EncodeToString(rotation.Bytes())+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPLCRotationKey(path, repoPub)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := loaded.PLCPublicKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	rotationPub, err := rotation.PublicKey()
	if err != nil || pub != rotationPub.DIDKey() {
		t.Fatalf("wrong independent key: %s %v", pub, err)
	}
	message := []byte("bounded PLC operation")
	signature, err := loaded.SignPLCBytes(context.Background(), message)
	if err != nil || rotationPub.HashAndVerify(message, signature) != nil {
		t.Fatal("loaded key cannot sign verifiable PLC operation")
	}
	if _, err = LoadPLCRotationKey(path, rotationPub); err != core.ErrDenied {
		t.Fatalf("reused repository signing key accepted: %v", err)
	}
	if err = os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadPLCRotationKey(path, repoPub); err == nil {
		t.Fatal("world-readable rotation file accepted")
	}
	if err = os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(path, filepath.Join(dir, "redirect")); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadPLCRotationKey(filepath.Join(dir, "redirect"), repoPub); err == nil {
		t.Fatal("symlink key accepted")
	}
	if _, err = LoadPLCRotationKey(path, repoPub); err != nil {
		t.Fatalf("private key failed after negative checks: %v", err)
	}
}
func TestRotationKeyRejectsRenameDuringRead(t *testing.T) {
	repo, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := repo.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	dir := trustedPLCTestDir(t)
	path := filepath.Join(dir, "rotation.key")
	if err = os.WriteFile(path, []byte(hex.EncodeToString(key.Bytes())), 0600); err != nil {
		t.Fatal(err)
	}
	_, err = loadRotationKeyChecked(path, pub, func(int) {
		if e := os.Rename(path, path+".moved"); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, []byte(hex.EncodeToString(key.Bytes())), 0600); e != nil {
			t.Fatal(e)
		}
	})
	if err != core.ErrDenied {
		t.Fatalf("renamed key accepted after read: %v", err)
	}
}
