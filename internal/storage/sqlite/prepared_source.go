//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

// PreparedSourceEvidence is locally pinned admission context, not a new source
// signing key authority. The host must independently fetch the source document
// and verify the short-lived signed service proof before storing this tuple.
type PreparedSourceEvidence struct {
	Actor          syntax.DID
	Handle         syntax.Handle
	SourceEndpoint string
	SourceKey      string
	DestinationKey string
	PreparedHead   cid.Cid
	ProofID        string
	ProofHash      [32]byte
	DocumentHash   [32]byte
}

func (v PreparedSourceEvidence) valid() bool {
	if _, e := syntax.ParseDID(v.Actor.String()); e != nil {
		return false
	}
	h, e := syntax.ParseHandle(v.Handle.String())
	if e != nil || h.Normalize() != v.Handle {
		return false
	}
	old, e := atcrypto.ParsePublicDIDKey(v.SourceKey)
	if e != nil || old.DIDKey() != v.SourceKey {
		return false
	}
	newKey, e := atcrypto.ParsePublicDIDKey(v.DestinationKey)
	if e != nil || newKey.DIDKey() != v.DestinationKey || v.SourceKey == v.DestinationKey {
		return false
	}
	return v.SourceEndpoint != "" && v.PreparedHead.Defined() && v.ProofID != "" && v.ProofHash != [32]byte{} && v.DocumentHash != [32]byte{}
}
func decodePreparedSource(raw []byte) (PreparedSourceEvidence, error) {
	if len(raw) == 0 || len(raw) > 8192 {
		return PreparedSourceEvidence{}, core.ErrInvalid
	}
	var v PreparedSourceEvidence
	if json.Unmarshal(raw, &v) != nil || !v.valid() {
		return PreparedSourceEvidence{}, core.ErrInvalid
	}
	encoded, e := json.Marshal(v)
	if e != nil || !bytes.Equal(encoded, raw) {
		return PreparedSourceEvidence{}, core.ErrInvalid
	}
	return v, nil
}

// StorePreparedSource is deliberately non-idempotent: a JWT cannot re-admit
// even the same local actor. A crash after prepared genesis but before storing
// this context leaves an inert actor requiring explicit operator recovery.
func (a *Authority) StorePreparedSource(ctx context.Context, v PreparedSourceEvidence) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !v.valid() {
		return core.ErrInvalid
	}
	encoded, e := json.Marshal(v)
	if e != nil || len(encoded) > 8192 {
		return core.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return sql.ErrConnDone
	}
	tx, e := a.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	var did, phase, head string
	if e = tx.QueryRowContext(ctx, `SELECT did,phase,commit_cid FROM actor WHERE id=1`).Scan(&did, &phase, &head); e != nil {
		return e
	}
	if did != v.Actor.String() || phase != string(core.AccountPrepared) || head != v.PreparedHead.String() {
		return core.ErrDenied
	}
	var existing int
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM prepared_source`).Scan(&existing); e != nil {
		return e
	}
	if existing != 0 {
		return core.ErrConflict
	}
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM import_receipts`).Scan(&existing); e != nil {
		return e
	}
	if existing != 0 {
		return core.ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO prepared_source(id,data) VALUES(1,?)`, encoded); e != nil {
		return e
	}
	return tx.Commit()
}
func (a *Authority) PreparedSource(ctx context.Context) (PreparedSourceEvidence, error) {
	if e := ctx.Err(); e != nil {
		return PreparedSourceEvidence{}, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return PreparedSourceEvidence{}, sql.ErrConnDone
	}
	var raw []byte
	e := a.db.QueryRowContext(ctx, `SELECT data FROM prepared_source WHERE id=1`).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return PreparedSourceEvidence{}, core.ErrNotFound
	}
	if e != nil {
		return PreparedSourceEvidence{}, e
	}
	return decodePreparedSource(raw)
}
