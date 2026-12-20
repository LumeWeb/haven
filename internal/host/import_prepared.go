//go:build cgo

package host

import (
	"bytes"
	"context"
	"io"
	"path/filepath"
	"time"

	hostidentity "go.lumeweb.com/hearth/hostidentity"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

// operatorSession makes one budgeted owner-password check per local command.
// The live reference is renewed by Hearth at each acceptance boundary. No JWT
// is returned to a caller, and normal completion revokes the temporary session.
func operatorSession(ctx context.Context, c Config, engine *legacyauth.Authority) (legacyauth.Reference, func(), error) {
	pair, e := engine.LoginOwner(ctx, c.Handle.String(), c.Password)
	if e != nil {
		return "", nil, e
	}
	cleanup := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = engine.RevokeSession(closeCtx, pair.RefreshJWT)
	}
	access, e := engine.Verify(ctx, pair.AccessJWT, legacyauth.AccessUse)
	if e != nil {
		cleanup()
		return "", nil, e
	}
	return access.Reference, cleanup, nil
}

type preparedImportOwner struct {
	engine    *legacyauth.Authority
	did       syntax.DID
	reference legacyauth.Reference
}

func (p preparedImportOwner) AuthorizeImport(ctx context.Context, principal core.Principal, did syntax.DID) error {
	if did != p.did || principal.Subject != did || principal.Proof == "" || p.reference != "" && principal.Proof != string(p.reference) {
		return core.ErrDenied
	}
	return p.engine.AuthorizeReference(ctx, legacyauth.Reference(principal.Proof), legacyauth.NeedOwnerSession)
}

func (p preparedImportOwner) AuthorizeOwner(ctx context.Context, principal core.Principal, did syntax.DID) error {
	return p.AuthorizeImport(ctx, principal, did)
}

type preparedImportKey struct {
	config   Config
	source   sqlite.PreparedSourceEvidence
	actor    *sqlite.Authority
	importID string
}

func (p preparedImportKey) SourceKey(ctx context.Context, principal core.Principal, did syntax.DID, head core.Head, signed []byte) (atcrypto.PublicKey, error) {
	if did != p.source.Actor || principal.Subject != did {
		return nil, core.ErrDenied
	}
	observed, key, e := sourceObservation(ctx, p.config, p.source.SourceEndpoint)
	if e == nil && observed.SourceKey == p.source.SourceKey && observed.DocumentHash == p.source.DocumentHash && observed.DestinationKey == p.source.DestinationKey && observed.Handle == p.source.Handle {
		return key, nil
	}
	// Once current published control moves to the destination, only an exact
	// already-accepted import can recover using the pinned historical source key.
	pub, e := p.config.Key.PublicKey()
	if e != nil {
		return nil, e
	}
	claim := hostidentity.HostedIdentity{DID: did, Handle: p.source.Handle, Endpoint: p.config.Endpoint, RepoPublicKey: pub.DIDKey()}
	if e = verifyEvidence(ctx, claim, p.config.Identity); e != nil {
		return nil, core.ErrDenied
	}
	prior, e := p.actor.AcceptedImport(ctx, p.importID)
	if e != nil || prior.Source != head || prior.SourceKey != p.source.SourceKey || !bytes.Equal(prior.SourceCommit, signed) {
		return nil, core.ErrDenied
	}
	return atcrypto.ParsePublicDIDKey(p.source.SourceKey)
}

// ImportPrepared is a bounded offline operator entrypoint. It does not expose
// prepared actor state on a public listener, publish the DID, or activate it.
// Fresh attempts require the still-published source identity; exact accepted
// retries can recover after a verified destination publication.
func ImportPrepared(ctx context.Context, c Config, id string, car io.Reader, length int64) (core.ImportReceipt, error) {
	if e := ctx.Err(); e != nil {
		return core.ImportReceipt{}, e
	}
	if id == "" || len(id) > 256 || car == nil || length == 0 || length < -1 || c.Key == nil || c.Identity == nil {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	dir, e := c.directory()
	if e != nil {
		return core.ImportReceipt{}, e
	}
	actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if e != nil {
		return core.ImportReceipt{}, e
	}
	defer func() { _ = actor.Close() }()
	phase, e := actor.Status(ctx)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if phase != core.AccountPrepared {
		if phase != core.AccountActive {
			return core.ImportReceipt{}, core.ErrDenied
		}
		if _, e = actor.AcceptedImport(ctx, id); e != nil {
			return core.ImportReceipt{}, core.ErrDenied
		}
	}
	pin, e := actor.PreparedSource(ctx)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	dest, e := c.Key.PublicKey()
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if pin.Actor != c.DID || pin.Handle != c.Handle || pin.DestinationKey != dest.DIDKey() {
		return core.ImportReceipt{}, core.ErrDenied
	}
	repo, e := newRepository(ctx, c, actor, dir, false)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	engine, store, e := credentialEngine(c, actor)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	stored, e := store.Load(ctx)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if stored.IsAbsent() {
		return core.ImportReceipt{}, core.ErrDenied
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		return core.ImportReceipt{}, e
	}
	reference, cleanup, e := operatorSession(ctx, c, engine)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	defer cleanup()
	importer, e := core.NewImportService(repo, preparedImportOwner{engine, c.DID, reference}, preparedImportKey{c, pin, actor, id})
	if e != nil {
		return core.ImportReceipt{}, e
	}
	return importer.Import(ctx, core.Principal{Subject: c.DID, Proof: string(reference)}, core.ImportInput{ID: id, ExpectedHead: pin.PreparedHead, ContentLength: length, CAR: car})
}
