//go:build cgo

package host

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	hostidentity "go.lumeweb.com/hearth/hostidentity"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// sourceObservation checks the fixed published SOURCE key, handle and endpoint.
// It never substitutes a caller-supplied document for an independent fetch.
func sourceObservation(ctx context.Context, c Config, sourceEndpoint string) (sqlite.PreparedSourceEvidence, atcrypto.PublicKey, error) {
	if c.Identity == nil || c.Key == nil {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrInvalid
	}
	if _, e := publicOrigin(sourceEndpoint); e != nil || sourceEndpoint == c.Endpoint {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrInvalid
	}
	raw, e := c.Identity.FetchDocument(ctx, c.DID)
	if e != nil {
		return sqlite.PreparedSourceEvidence{}, nil, e
	}
	if len(raw) == 0 || len(raw) > 32<<10 {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrInvalid
	}
	var doc identity.DIDDocument
	if e = json.Unmarshal(raw, &doc); e != nil || doc.DID != c.DID {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrInvalid
	}
	parsed := identity.ParseIdentity(&doc)
	pub, e := parsed.PublicKey()
	if e != nil {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrInvalid
	}
	claim := hostidentity.HostedIdentity{DID: c.DID, Handle: c.Handle, Endpoint: sourceEndpoint, RepoPublicKey: pub.DIDKey()}
	if e = hostidentity.VerifyHostedIdentity(ctx, claim, raw, c.Identity); e != nil {
		return sqlite.PreparedSourceEvidence{}, nil, e
	}
	dest, e := c.Key.PublicKey()
	if e != nil {
		return sqlite.PreparedSourceEvidence{}, nil, e
	}
	if dest.DIDKey() == pub.DIDKey() {
		return sqlite.PreparedSourceEvidence{}, nil, core.ErrDenied
	}
	return sqlite.PreparedSourceEvidence{Actor: c.DID, Handle: c.Handle, SourceEndpoint: sourceEndpoint, SourceKey: pub.DIDKey(), DestinationKey: dest.DIDKey(), DocumentHash: sha256.Sum256(raw)}, pub, nil
}

// PrepareImport is an explicit local-only operation. It verifies a current
// published source document and a short-lived service-auth admission proof
// BEFORE writing any local actor state. It cannot publish the new identity or
// activate an actor; the normal server refuses prepared actors altogether.
func PrepareImport(ctx context.Context, c Config, sourceEndpoint, serviceProof string, rev syntax.TID) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if c.DataDir == "" || c.Key == nil || c.Identity == nil || len(c.Password) < 8 || len(c.Password) > 72 || c.ServiceDID == c.DID || c.OAuth || c.OAuthReset || c.PLCOperator || c.PLCSubmit || c.PLCRotationKeyFile != "" || c.PLCOrigin != "" || c.AppViewDID != "" || c.AppViewURL != "" {
		return core.ErrInvalid
	}
	if _, e := syntax.ParseDID(c.DID.String()); e != nil {
		return core.ErrInvalid
	}
	if _, e := syntax.ParseDID(c.ServiceDID.String()); e != nil {
		return core.ErrInvalid
	}
	h, e := syntax.ParseHandle(c.Handle.String())
	if e != nil || h.Normalize() != c.Handle || !h.AllowedTLD() {
		return core.ErrInvalid
	}
	if _, e = publicOrigin(c.Endpoint); e != nil {
		return core.ErrInvalid
	}
	if _, e = syntax.ParseTID(rev.String()); e != nil {
		return core.ErrInvalid
	}
	if _, ok := c.Key.(*atcrypto.PrivateKeyK256); !ok {
		return core.ErrInvalid
	}
	observation, pub, e := sourceObservation(ctx, c, sourceEndpoint)
	if e != nil {
		return e
	}
	method := syntax.NSID("com.atproto.server.createAccount")
	proof, e := core.VerifyServiceAuth(ctx, serviceProof, pub, c.DID, c.ServiceDID, method, time.Now())
	if e != nil {
		return e
	}
	observation.ProofID = proof.ID
	observation.ProofHash = proof.Hash
	dir, e := c.directory()
	if e != nil {
		return e
	}
	actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if e != nil {
		return e
	}
	defer func() { _ = actor.Close() }()
	if _, e = actor.Current(ctx); e == nil {
		return core.ErrConflict
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	repo, e := newRepository(ctx, c, actor, dir, false)
	if e != nil {
		return e
	}
	engine, store, e := credentialEngine(c, actor)
	if e != nil {
		return e
	}
	prior, e := store.Load(ctx)
	if e != nil {
		return e
	}
	if !prior.IsAbsent() {
		return core.ErrConflict
	}
	genesis, e := repo.InitializePrepared(ctx, rev)
	if e != nil {
		return e
	}
	observation.PreparedHead = genesis.Head.Commit
	if e = actor.StorePreparedSource(ctx, observation); e != nil {
		return e
	}
	return engine.Initialize(ctx, c.Password)
}
