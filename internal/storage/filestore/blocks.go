// Package filestore is a private, local test adapter for immutable repo blocks.
// It is not a Sia adapter or a general-purpose untrusted directory server.
package filestore

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

const maxBlock = 1 << 20

type Blocks struct{ dir string }

func Open(dir string) (*Blocks, error) {
	if dir == "" {
		return nil, core.ErrInvalid
	}
	if e := os.MkdirAll(dir, 0700); e != nil {
		return nil, e
	}
	info, e := os.Lstat(dir)
	if e != nil {
		return nil, e
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, core.ErrInvalid
	}
	abs, e := filepath.Abs(dir)
	if e != nil {
		return nil, e
	}
	return &Blocks{dir: abs}, nil
}
func valid(c cid.Cid) bool {
	if !c.Defined() {
		return false
	}
	p := c.Prefix()
	return p.Version == 1 && p.Codec == cid.DagCBOR && p.MhType == multihash.SHA2_256 && p.MhLength == 32
}
func (b *Blocks) Get(ctx context.Context, c cid.Cid) ([]byte, error) {
	if b == nil {
		return nil, core.ErrInvalid
	}
	return immutableGet(ctx, b.dir, c, maxBlock, valid)
}
func immutableGet(ctx context.Context, dir string, c cid.Cid, max int, validCID func(cid.Cid) bool) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if !validCID(c) {
		return nil, core.ErrInvalid
	}
	path := filepath.Join(dir, c.String())
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, core.ErrNotFound
	}
	if e != nil {
		return nil, e
	}
	if !info.Mode().IsRegular() || info.Size() > int64(max) || info.Mode().Perm()&0077 != 0 {
		return nil, core.ErrInvalid
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	data, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	e = errors.Join(e, f.Close())
	if e != nil {
		return nil, e
	}
	if len(data) > max {
		return nil, core.ErrInvalid
	}
	actual, e := c.Prefix().Sum(data)
	if e != nil || !actual.Equals(c) {
		return nil, core.ErrInvalid
	}
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	return data, nil
}
func (b *Blocks) Put(ctx context.Context, c cid.Cid, data []byte) error {
	if b == nil {
		return core.ErrInvalid
	}
	return immutablePut(ctx, b.dir, c, data, maxBlock, valid)
}
func immutablePut(ctx context.Context, dir string, c cid.Cid, data []byte, max int, validCID func(cid.Cid) bool) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !validCID(c) || len(data) > max {
		return core.ErrInvalid
	}
	actual, e := c.Prefix().Sum(data)
	if e != nil || !actual.Equals(c) {
		return core.ErrInvalid
	}
	if existing, e := immutableGet(ctx, dir, c, max, validCID); e == nil {
		return ifDifferent(existing, data)
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	temp, e := os.CreateTemp(dir, ".content-")
	if e != nil {
		return e
	}
	defer func() { _ = os.Remove(temp.Name()) }()
	if e = temp.Chmod(0600); e != nil {
		_ = temp.Close()
		return e
	}
	_, e = temp.Write(data)
	if e == nil {
		e = temp.Sync()
	}
	e = errors.Join(e, temp.Close())
	if e != nil {
		return e
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	// Link creates the final name only if absent. A competing Put may win, but
	// neither writer can replace content already acknowledged under this CID.
	e = os.Link(temp.Name(), filepath.Join(dir, c.String()))
	if errors.Is(e, os.ErrExist) {
		existing, err := immutableGet(ctx, dir, c, max, validCID)
		if err != nil {
			return err
		}
		return ifDifferent(existing, data)
	}
	if e != nil {
		return e
	}
	directory, e := os.Open(dir)
	if e != nil {
		return e
	}
	e = errors.Join(directory.Sync(), directory.Close())
	if e != nil {
		return e
	}
	return ctx.Err()
}
func ifDifferent(a, b []byte) error {
	if !bytes.Equal(a, b) {
		return core.ErrConflict
	}
	return nil
}
