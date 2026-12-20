package filestore

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func TestPersistedCIDAndCorruptionDetection(t *testing.T) {
	ctx := context.Background()
	root := filepath.Join(t.TempDir(), "objects")
	b, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	data := []byte("one immutable block")
	id, e := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum(data)
	if e != nil {
		t.Fatal(e)
	}
	if e = b.Put(ctx, id, []byte("wrong hash")); !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("mismatched content accepted: %v", e)
	}
	if e = b.Put(ctx, id, data); e != nil {
		t.Fatal(e)
	}
	if e = b.Put(ctx, id, data); e != nil {
		t.Fatal(e)
	}
	again, e := Open(root)
	if e != nil {
		t.Fatal(e)
	}
	got, e := again.Get(ctx, id)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatalf("bytes after new handle: %v", e)
	}
	got[0] ^= 0xff
	other, e := again.Get(ctx, id)
	if e != nil || !bytes.Equal(other, data) {
		t.Fatalf("borrowed bytes leaked: %v", e)
	}
	if e = os.WriteFile(filepath.Join(root, id.String()), []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	_, e = again.Get(ctx, id)
	if !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("tampered block returned: %v", e)
	}
	if e = again.Put(ctx, id, data); !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("tampered block silently replaced: %v", e)
	}
}
func TestRejectSymlinkDirectory(t *testing.T) {
	root := t.TempDir()
	if e := os.Symlink(root, filepath.Join(root, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := Open(filepath.Join(root, "alias")); !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("symlink accepted: %v", e)
	}
}
