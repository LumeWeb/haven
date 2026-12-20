//go:build cgo

package host

import (
	"context"
	"slices"

	plc "go.lumeweb.com/hearth/plc"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// recommendationPLC reads authenticated current directory evidence only on an
// owner request. It never submits or signs a PLC operation.
type recommendationPLC struct {
	config Config
	actor  *sqlite.Authority
}

func (r recommendationPLC) RecommendRotationKeys(ctx context.Context, _ core.Principal, did syntax.DID, signingKey string) ([]string, error) {
	if r.actor == nil || did != r.config.DID {
		return nil, core.ErrDenied
	}
	before, e := r.actor.Current(ctx)
	if e != nil {
		return nil, e
	}
	if before.DID != did {
		return nil, core.ErrDenied
	}
	pub, e := r.config.Key.PublicKey()
	if e != nil {
		return nil, e
	}
	if pub.DIDKey() != signingKey {
		return nil, core.ErrConflict
	}
	rotation, e := LoadPLCRotationKey(r.config.PLCRotationKeyFile, pub)
	if e != nil {
		return nil, e
	}
	directory, e := NewPLCDirectory(did, r.config.PLCOrigin, r.config.PLCClient)
	if e != nil {
		return nil, e
	}
	current, e := directory.CurrentPLC(ctx, did)
	if e != nil {
		return nil, e
	}
	id, e := plc.PLCOperationCID(current.Operation)
	if e != nil {
		return nil, e
	}
	if current.DID != did || !id.Equals(current.CID) {
		return nil, core.ErrInvalid
	}
	keys, e := plc.PLCRotationKeys(current.Operation)
	if e != nil {
		return nil, e
	}
	own, e := rotation.PLCPublicKey(ctx)
	if e != nil {
		return nil, e
	}
	if !slices.Contains(keys, own) {
		if len(keys) >= 5 {
			return nil, core.ErrTooLarge
		}
		keys = append(keys, own)
	}
	after, e := r.actor.Current(ctx)
	if e != nil {
		return nil, e
	}
	if after.Head != before.Head || after.DID != before.DID {
		return nil, core.ErrConflict
	}
	pub, e = r.config.Key.PublicKey()
	if e != nil {
		return nil, e
	}
	if pub.DIDKey() != signingKey {
		return nil, core.ErrConflict
	}
	return keys, ctx.Err()
}
