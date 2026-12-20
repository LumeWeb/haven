//go:build cgo

package host

import (
	"context"
	"path/filepath"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

type preparedActivationPolicy struct {
	c         Config
	engine    *legacyauth.Authority
	reference legacyauth.Reference
}

func (p preparedActivationPolicy) AuthorizeOwner(ctx context.Context, principal core.Principal, did syntax.DID) error {
	if principal.Subject != p.c.DID || did != p.c.DID || principal.Proof != string(p.reference) {
		return core.ErrDenied
	}
	return p.engine.AuthorizeReference(ctx, p.reference, legacyauth.NeedOwnerSession)
}
func (p preparedActivationPolicy) VerifyPublishedIdentity(ctx context.Context, did syntax.DID) error {
	if did != p.c.DID {
		return core.ErrDenied
	}
	return p.c.verify(ctx)
}

// ActivatePrepared is a separately guarded offline cutover step. It requires
// current destination DID, handle and endpoint publication, a local owner
// credential, signed imported source continuity and the actor's pinned source
// admission. It cannot submit PLC operations or rewrite a public DID.
func ActivatePrepared(ctx context.Context, c Config, importID string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if importID == "" || len(importID) > 256 {
		return core.ErrInvalid
	}
	if e := c.verify(ctx); e != nil {
		return e
	}
	dir, e := c.directory()
	if e != nil {
		return e
	}
	actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if e != nil {
		return e
	}
	defer func() { _ = actor.Close() }()
	pin, e := actor.PreparedSource(ctx)
	if e != nil {
		return e
	}
	pub, e := c.Key.PublicKey()
	if e != nil {
		return e
	}
	if pin.Actor != c.DID || pin.Handle != c.Handle || pin.DestinationKey != pub.DIDKey() || pin.SourceKey == pin.DestinationKey {
		return core.ErrDenied
	}
	repo, e := newRepository(ctx, c, actor, dir, false)
	if e != nil {
		return e
	}
	engine, store, e := credentialEngine(c, actor)
	if e != nil {
		return e
	}
	credentials, e := store.Load(ctx)
	if e != nil {
		return e
	}
	if credentials.IsAbsent() {
		return core.ErrDenied
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		return e
	}
	reference, cleanup, e := operatorSession(ctx, c, engine)
	if e != nil {
		return e
	}
	defer cleanup()
	service, e := core.NewImportActivationService(repo, preparedActivationPolicy{c, engine, reference})
	if e != nil {
		return e
	}
	return service.Activate(ctx, core.Principal{Subject: c.DID, Proof: string(reference)}, importID)
}
