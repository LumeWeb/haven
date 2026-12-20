//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

// BlobRegistry retains actor-scoped immutable upload metadata. It does not
// expose temporary uploads or participate in signed repository acceptance.
type BlobRegistry struct {
	actor *Authority
	did   syntax.DID
}

var (
	_ core.BlobRegistry     = (*BlobRegistry)(nil)
	_ core.BlobLister       = (*BlobRegistry)(nil)
	_ core.BlobUsage        = (*BlobRegistry)(nil)
	_ core.BlobUnregisterer = (*BlobRegistry)(nil)
	_ core.BlobUploadedAt   = (*BlobRegistry)(nil)
	_ core.BlobGeneration   = (*BlobRegistry)(nil)
)

func NewBlobRegistry(actor *Authority, did syntax.DID) (*BlobRegistry, error) {
	if actor == nil {
		return nil, core.ErrInvalid
	}
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, core.ErrInvalid
	}
	return &BlobRegistry{actor: actor, did: did}, nil
}
func hostedDID(ctx context.Context, tx *sql.Tx) (syntax.DID, error) {
	var raw string
	err := tx.QueryRowContext(ctx, `SELECT did FROM actor WHERE id=1`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", core.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	did, err := syntax.ParseDID(raw)
	if err != nil {
		return "", core.ErrInvalid
	}
	return did, nil
}
func validateStoredBlobs(ctx context.Context, tx *sql.Tx) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM blob_registrations`).Scan(&count); err != nil {
		return err
	}
	if count > 100000 {
		return core.ErrInvalid
	}
	if count == 0 {
		return nil
	}
	did, err := hostedDID(ctx, tx)
	if err != nil {
		return err
	}
	rows, err := tx.QueryContext(ctx, `SELECT did,cid,size,mime FROM blob_registrations`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var owner, rawCID, media string
		var size int64
		if err = rows.Scan(&owner, &rawCID, &size, &media); err != nil {
			return err
		}
		id, e := cid.Decode(rawCID)
		if e != nil || owner != did.String() || id.String() != rawCID || (core.BlobRef{CID: id, Size: size, MIMEType: media}).Validate() != nil {
			return core.ErrInvalid
		}
	}
	return rows.Err()
}
func (s *BlobRegistry) bound(ctx context.Context, tx *sql.Tx, did syntax.DID) error {
	if did != s.did {
		return core.ErrConflict
	}
	hosted, err := hostedDID(ctx, tx)
	if err != nil {
		return err
	}
	if hosted != did {
		return core.ErrConflict
	}
	return nil
}
func registered(ctx context.Context, tx *sql.Tx, did syntax.DID, id cid.Cid) (core.BlobRef, error) {
	var size int64
	var media string
	err := tx.QueryRowContext(ctx, `SELECT size,mime FROM blob_registrations WHERE did=? AND cid=?`, did.String(), id.String()).Scan(&size, &media)
	if errors.Is(err, sql.ErrNoRows) {
		return core.BlobRef{}, core.ErrNotFound
	}
	if err != nil {
		return core.BlobRef{}, err
	}
	ref := core.BlobRef{CID: id, Size: size, MIMEType: media}
	if ref.Validate() != nil {
		return core.BlobRef{}, core.ErrInvalid
	}
	return ref, nil
}
func bumpBlobGeneration(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, `UPDATE actor SET blob_generation=blob_generation+1 WHERE id=1`)
	return err
}

func (s *BlobRegistry) BlobGeneration(ctx context.Context, did syntax.DID) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.actor == nil {
		return "", core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return "", sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return "", err
	}
	var generation int64
	if err = tx.QueryRowContext(ctx, `SELECT blob_generation FROM actor WHERE id=1`).Scan(&generation); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", core.ErrNotFound
		}
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return strconv.FormatInt(generation, 10), nil
}

func (s *BlobRegistry) Register(ctx context.Context, did syntax.DID, ref core.BlobRef) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.actor == nil || ref.Validate() != nil {
		return core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return err
	}
	old, err := registered(ctx, tx, did, ref.CID)
	if err == nil {
		if old != ref {
			return core.ErrConflict
		}
		// Pre-upgrade rows have no upload age. Stamp a legacy zero so durable
		// GC grace becomes available without waiting for a new content CID.
		if _, err = tx.ExecContext(ctx, `UPDATE blob_registrations SET uploaded_at=? WHERE did=? AND cid=? AND uploaded_at=0`, time.Now().Unix(), did.String(), ref.CID.String()); err != nil {
			return err
		}
		if err = bumpBlobGeneration(ctx, tx); err != nil {
			return err
		}
		return tx.Commit()
	}
	if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO blob_registrations(did,cid,size,mime,uploaded_at) VALUES(?,?,?,?,?)`, did.String(), ref.CID.String(), ref.Size, ref.MIMEType, time.Now().Unix()); err != nil {
		return err
	}
	if err = bumpBlobGeneration(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *BlobRegistry) Lookup(ctx context.Context, did syntax.DID, id cid.Cid) (core.BlobRef, error) {
	if err := ctx.Err(); err != nil {
		return core.BlobRef{}, err
	}
	if s == nil || s.actor == nil || !id.Defined() {
		return core.BlobRef{}, core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return core.BlobRef{}, sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return core.BlobRef{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return core.BlobRef{}, err
	}
	ref, err := registered(ctx, tx, did, id)
	if err != nil {
		return core.BlobRef{}, err
	}
	if err = tx.Commit(); err != nil {
		return core.BlobRef{}, err
	}
	return ref, nil
}

// List returns all durable registrations for the hosted actor. The caller uses
// it to compare retained uploads with the current signed blob associations.
func (s *BlobRegistry) List(ctx context.Context, did syntax.DID) ([]core.BlobRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.actor == nil {
		return nil, core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return nil, sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT cid,size,mime FROM blob_registrations WHERE did=? ORDER BY cid`, did.String())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var refs []core.BlobRef
	for rows.Next() {
		var raw, media string
		var size int64
		if err = rows.Scan(&raw, &size, &media); err != nil {
			return nil, err
		}
		id, e := cid.Decode(raw)
		if e != nil {
			return nil, core.ErrInvalid
		}
		ref := core.BlobRef{CID: id, Size: size, MIMEType: media}
		if ref.Validate() != nil {
			return nil, core.ErrInvalid
		}
		refs = append(refs, ref)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return refs, ctx.Err()
}

func (s *BlobRegistry) Usage(ctx context.Context, did syntax.DID) (int64, int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, 0, err
	}
	if s == nil || s.actor == nil {
		return 0, 0, core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return 0, 0, sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return 0, 0, err
	}
	var count, bytes int64
	if err = tx.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(size),0) FROM blob_registrations WHERE did=?`, did.String()).Scan(&count, &bytes); err != nil {
		return 0, 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, 0, err
	}
	return count, bytes, ctx.Err()
}

func (s *BlobRegistry) Unregister(ctx context.Context, did syntax.DID, id cid.Cid) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.actor == nil || !id.Defined() {
		return core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM blob_registrations WHERE did=? AND cid=?`, did.String(), id.String())
	if err != nil {
		return err
	}
	removed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if removed == 0 {
		return core.ErrNotFound
	}
	if err = bumpBlobGeneration(ctx, tx); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *BlobRegistry) UploadedAt(ctx context.Context, did syntax.DID, id cid.Cid) (time.Time, error) {
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	if s == nil || s.actor == nil || !id.Defined() {
		return time.Time{}, core.ErrInvalid
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return time.Time{}, sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return time.Time{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if err = s.bound(ctx, tx, did); err != nil {
		return time.Time{}, err
	}
	var unix int64
	if err = tx.QueryRowContext(ctx, `SELECT uploaded_at FROM blob_registrations WHERE did=? AND cid=?`, did.String(), id.String()).Scan(&unix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return time.Time{}, core.ErrNotFound
		}
		return time.Time{}, err
	}
	if err = tx.Commit(); err != nil {
		return time.Time{}, err
	}
	if unix <= 0 {
		return time.Time{}, nil
	}
	return time.Unix(unix, 0), nil
}
