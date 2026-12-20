//go:build linux && cgo

package host

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/plc"
	"golang.org/x/sys/unix"
)

// RotationKey holds independently loaded PLC rotation custody. It never falls
// back to, generates, reloads or persists the repository signing key.
type RotationKey struct {
	key    *atcrypto.PrivateKeyK256
	public string
}

func (k *RotationKey) PLCPublicKey(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if k == nil || k.key == nil {
		return "", plc.ErrUnsupported
	}
	return k.public, ctx.Err()
}
func (k *RotationKey) SignPLCBytes(ctx context.Context, content []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if k == nil || k.key == nil {
		return nil, plc.ErrUnsupported
	}
	if len(content) == 0 || len(content) > 32768 {
		return nil, core.ErrInvalid
	}
	signature, err := k.key.HashAndSign(content)
	if canceled := ctx.Err(); canceled != nil {
		clear(signature)
		return nil, canceled
	}
	if err != nil {
		clear(signature)
		return nil, core.ErrInvalid
	}
	return signature, nil
}
func LoadPLCRotationKey(path string, repoPublic atcrypto.PublicKey) (*RotationKey, error) {
	return loadRotationKeyChecked(path, repoPublic, nil)
}

// A per-call callback is only a test barrier to prove rename detection.
func loadRotationKeyChecked(path string, repoPublic atcrypto.PublicKey, afterRead func(int)) (*RotationKey, error) {
	if repoPublic == nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsRune(path, 0) {
		return nil, core.ErrInvalid
	}
	parts := strings.Split(path[1:], "/")
	parent, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, core.ErrDenied
	}
	defer func() { _ = unix.Close(parent) }()
	euid := uint32(os.Geteuid())
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || !trustedPLCDir(&st, euid) {
		return nil, core.ErrDenied
	}
	for _, part := range parts[:len(parts)-1] {
		next, e := unix.Openat(parent, part, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, core.ErrDenied
		}
		if unix.Fstat(next, &st) != nil || !trustedPLCDir(&st, euid) {
			_ = unix.Close(next)
			return nil, core.ErrDenied
		}
		_ = unix.Close(parent)
		parent = next
	}
	name := parts[len(parts)-1]
	fd, err := unix.Openat(parent, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, core.ErrDenied
	}
	file := os.NewFile(uintptr(fd), "PLC rotation key")
	if file == nil {
		_ = unix.Close(fd)
		return nil, core.ErrDenied
	}
	defer func() { _ = file.Close() }()
	var before, after, named unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !privatePLCFile(&before, euid) {
		return nil, core.ErrDenied
	}
	var raw [66]byte
	defer clear(raw[:]) // best effort; Go does not guarantee heap zeroization
	n, readErr := io.ReadFull(file, raw[:])
	if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
		return nil, core.ErrDenied
	}
	if afterRead != nil {
		afterRead(fd)
	}
	if unix.Fstat(fd, &after) != nil || !samePLCFile(&before, &after) || unix.Fstatat(parent, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !samePLCFile(&before, &named) {
		return nil, core.ErrDenied
	}
	valid := n == 64 || (n == 65 && raw[64] == '\n')
	if !valid {
		return nil, core.ErrInvalid
	}
	var scalar [32]byte
	defer clear(scalar[:])
	if _, err = hex.Decode(scalar[:], raw[:64]); err != nil || hex.EncodeToString(scalar[:]) != string(raw[:64]) {
		return nil, core.ErrInvalid
	}
	key, err := atcrypto.ParsePrivateBytesK256(scalar[:])
	if err != nil {
		return nil, core.ErrInvalid
	}
	exported := key.Bytes()
	equal := bytes.Equal(exported, scalar[:])
	clear(exported)
	if !equal {
		return nil, core.ErrInvalid
	}
	public, err := key.PublicKey()
	if err != nil {
		return nil, core.ErrInvalid
	}
	if public.DIDKey() == repoPublic.DIDKey() {
		return nil, core.ErrDenied
	}
	return &RotationKey{key: key, public: public.DIDKey()}, nil
}
func trustedPLCDir(st *unix.Stat_t, euid uint32) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFDIR && (st.Uid == euid || st.Uid == 0) && st.Mode&0022 == 0
}
func privatePLCFile(st *unix.Stat_t, euid uint32) bool {
	return st.Mode == unix.S_IFREG|0600 && st.Uid == euid && st.Nlink == 1
}
func samePLCFile(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Uid == b.Uid && a.Gid == b.Gid && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
