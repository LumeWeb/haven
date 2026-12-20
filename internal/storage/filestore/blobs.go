package filestore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

// Blobs is an actor-bound immutable local-file adapter. The hashed actor
// directory prevents one actor's object names from being confused with another.
// This still assumes a private trusted local filesystem, not Sia or hostile
// out-of-band directory mutation.
type Blobs struct {
	did syntax.DID
	dir string
}

var (
	_ core.BlobObjects = (*Blobs)(nil)
	_ core.BlobDeleter = (*Blobs)(nil)
)

func OpenBlobs(dir string, did syntax.DID) (*Blobs, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, core.ErrInvalid
	}
	base, err := Open(dir)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(did.String()))
	actor, err := Open(filepath.Join(base.dir, hex.EncodeToString(digest[:])))
	if err != nil {
		return nil, err
	}
	return &Blobs{did: did, dir: actor.dir}, nil
}
func validBlob(c cid.Cid) bool {
	if !c.Defined() {
		return false
	}
	p := c.Prefix()
	return p.Version == 1 && p.Codec == cid.Raw && p.MhType == multihash.SHA2_256 && p.MhLength == 32
}
func (b *Blobs) Put(ctx context.Context, did syntax.DID, id cid.Cid, data []byte) error {
	if b == nil || did != b.did {
		return core.ErrConflict
	}
	return immutablePut(ctx, b.dir, id, data, core.MaxBlobUploadBytes, validBlob)
}
func (b *Blobs) Get(ctx context.Context, did syntax.DID, id cid.Cid) ([]byte, error) {
	if b == nil || did != b.did {
		return nil, core.ErrConflict
	}
	return immutableGet(ctx, b.dir, id, core.MaxBlobUploadBytes, validBlob)
}

// Delete removes one immutable actor-scoped blob. It is the byte side of
// Hearth's BlobDeleter capability; registration metadata is removed separately.
func (b *Blobs) Delete(ctx context.Context, did syntax.DID, id cid.Cid) error {
	if b == nil || did != b.did {
		return core.ErrConflict
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validBlob(id) {
		return core.ErrInvalid
	}
	path := filepath.Join(b.dir, id.String())
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return core.ErrNotFound
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return core.ErrInvalid
	}
	if err = os.Remove(path); err != nil {
		return err
	}
	return ctx.Err()
}
