package filestore

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func TestBlobDeleteRemovesOnlyRequestedActorObject(t *testing.T) {
	ctx := context.Background()
	did := syntax.DID("did:example:alice")
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	blobs, err := OpenBlobs(dir, did)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("\x89PNG\r\n\x1a\ndelete")
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum(data)
	if err != nil {
		t.Fatal(err)
	}
	if err = blobs.Put(ctx, did, id, data); err != nil {
		t.Fatal(err)
	}
	if err = blobs.Delete(ctx, "did:example:bob", id); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("foreign delete: %v", err)
	}
	if err = blobs.Delete(ctx, did, id); err != nil {
		t.Fatal(err)
	}
	if _, err = blobs.Get(ctx, did, id); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("deleted bytes retained: %v", err)
	}
	if err = blobs.Delete(ctx, did, id); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("second delete: %v", err)
	}
}
