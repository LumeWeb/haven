//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	"go.lumeweb.com/hearth/core"
)

var _ core.ImportAcceptor = (*Authority)(nil)

func decodeImportReceipt(id string, raw []byte) (core.ImportReceipt, error) {
	if id == "" || len(raw) == 0 || len(raw) > 16<<20 {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	var r core.ImportReceipt
	if e := json.Unmarshal(raw, &r); e != nil || r.Token.ID != id || r.Validate() != nil {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canonical) {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	return r.Clone(), nil
}
func (a *Authority) AcceptedImport(ctx context.Context, id string) (core.ImportReceipt, error) {
	if e := ctx.Err(); e != nil {
		return core.ImportReceipt{}, e
	}
	if id == "" || len(id) > 256 {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.ImportReceipt{}, sql.ErrConnDone
	}
	var raw []byte
	e := a.db.QueryRowContext(ctx, `SELECT data FROM import_receipts WHERE id=?`, id).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ImportReceipt{}, core.ErrNotFound
	}
	if e != nil {
		return core.ImportReceipt{}, e
	}
	return decodeImportReceipt(id, raw)
}

// CommitImport serializes with ordinary Accept and account Transition on this
// same SQLite handle. No immutable block bytes or remote publication are part
// of this SQL transaction: the Hearth service already staged verified bytes.
func (a *Authority) CommitImport(ctx context.Context, candidate core.PreparedImport) (core.ImportReceipt, error) {
	if e := ctx.Err(); e != nil {
		return core.ImportReceipt{}, e
	}
	if !candidate.Valid() {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	want := candidate.Receipt()
	if e := want.Validate(); e != nil {
		return core.ImportReceipt{}, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.ImportReceipt{}, sql.ErrConnDone
	}
	tx, e := a.db.BeginTx(ctx, nil)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	defer func() { _ = tx.Rollback() }()
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT data FROM import_receipts WHERE id=?`, want.Token.ID).Scan(&raw)
	if e == nil {
		prior, e := decodeImportReceipt(want.Token.ID, raw)
		if e != nil {
			return core.ImportReceipt{}, e
		}
		if prior.Token != want.Token || prior.Source != want.Source || prior.SourceKey != want.SourceKey || prior.WireHash != want.WireHash {
			return core.ImportReceipt{}, core.ErrConflict
		}
		if e = tx.Commit(); e != nil {
			return core.ImportReceipt{}, e
		}
		return prior, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return core.ImportReceipt{}, e
	}
	var existing int
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM import_receipts`).Scan(&existing); e != nil {
		return core.ImportReceipt{}, e
	}
	if existing != 0 {
		return core.ImportReceipt{}, core.ErrConflict
	}
	var collision int
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM receipts WHERE id=?`, want.Token.ID).Scan(&collision); e != nil {
		return core.ImportReceipt{}, e
	}
	if collision != 0 {
		return core.ImportReceipt{}, core.ErrConflict
	}
	before, e := current(ctx, tx)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	var phase string
	if e = tx.QueryRowContext(ctx, `SELECT phase FROM actor WHERE id=1`).Scan(&phase); e != nil {
		return core.ImportReceipt{}, e
	}
	if phase != string(core.AccountPrepared) {
		return core.ImportReceipt{}, core.ErrDenied
	}
	var admissionRaw []byte
	e = tx.QueryRowContext(ctx, `SELECT data FROM prepared_source WHERE id=1`).Scan(&admissionRaw)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ImportReceipt{}, core.ErrDenied
	}
	if e != nil {
		return core.ImportReceipt{}, e
	}
	admitted, e := decodePreparedSource(admissionRaw)
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if admitted.Actor != before.DID || admitted.SourceKey != want.SourceKey || admitted.DestinationKey != candidate.DestinationKey() || !admitted.PreparedHead.Equals(before.Head.Commit) {
		return core.ImportReceipt{}, core.ErrDenied
	}
	if e = core.ValidateImportAcceptance(before, candidate); e != nil {
		return core.ImportReceipt{}, fmt.Errorf("validate import acceptance: %w", e)
	}
	next := candidate.Snapshot()
	nextDigest := core.RecordSetDigest(next.Records)
	result, e := tx.ExecContext(ctx, `UPDATE actor SET commit_cid=?,data_cid=?,rev=?,record_count=?,record_digest=? WHERE id=1 AND did=? AND commit_cid=? AND phase='prepared'`, next.Head.Commit.String(), next.Head.Data.String(), next.Head.Rev.String(), int64(len(next.Records)), nextDigest[:], next.DID.String(), before.Head.Commit.String())
	if e != nil {
		return core.ImportReceipt{}, e
	}
	count, e := result.RowsAffected()
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if count != 1 {
		return core.ImportReceipt{}, core.ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `DELETE FROM records`); e != nil {
		return core.ImportReceipt{}, e
	}
	paths := make([]string, 0, len(next.Records))
	for path := range next.Records {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		if _, e = tx.ExecContext(ctx, `INSERT INTO records(path,cid) VALUES(?,?)`, path, next.Records[path].String()); e != nil {
			return core.ImportReceipt{}, e
		}
	}
	event, e := encodeOutboxEvent(core.QueuedIntent{DID: next.DID, Sequence: 1, OperationID: want.Token.ID, Intent: candidate.Intent()})
	if e != nil {
		return core.ImportReceipt{}, e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO intents(op_id,event) VALUES(?,?)`, want.Token.ID, event); e != nil {
		return core.ImportReceipt{}, e
	}
	stored, e := json.Marshal(want)
	if e != nil || len(stored) > 16<<20 {
		return core.ImportReceipt{}, core.ErrInvalid
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO import_receipts(id,data) VALUES(?,?)`, want.Token.ID, stored); e != nil {
		return core.ImportReceipt{}, e
	}
	if e = tx.Commit(); e != nil {
		return core.ImportReceipt{}, e
	}
	a.recordCount, a.recordDigest = int64(len(next.Records)), nextDigest
	return want.Clone(), nil
}
