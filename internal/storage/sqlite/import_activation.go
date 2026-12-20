//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"

	"go.lumeweb.com/hearth/core"
)

var _ core.ImportActivationAuthority = (*Authority)(nil)

// ActivateImported is the only prepared->active transition. It atomically
// checks pinned admission, accepted source receipt and destination head, then
// installs the phase and account intent. Remote publication was independently
// checked by Hearth immediately before calling this local actor transaction.
func (a *Authority) ActivateImported(ctx context.Context, p core.PreparedActivation) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !p.Valid() {
		return core.ErrInvalid
	}
	want := p.Receipt()
	if e := want.Validate(); e != nil {
		return e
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
	current, e := current(ctx, tx)
	if e != nil {
		return e
	}
	var phase string
	if e = tx.QueryRowContext(ctx, `SELECT phase FROM actor WHERE id=1`).Scan(&phase); e != nil {
		return e
	}
	if e = core.ValidateImportActivation(current, core.AccountPhase(phase), p); e != nil {
		return e
	}
	var raw []byte
	e = tx.QueryRowContext(ctx, `SELECT data FROM prepared_source WHERE id=1`).Scan(&raw)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ErrDenied
	}
	if e != nil {
		return e
	}
	pin, e := decodePreparedSource(raw)
	if e != nil {
		return e
	}
	if pin.Actor != current.DID || pin.DestinationKey != p.DestinationKey() || pin.SourceKey != want.SourceKey || pin.PreparedHead.Equals(want.Snapshot.Head.Commit) {
		return core.ErrDenied
	}
	var original []byte
	e = tx.QueryRowContext(ctx, `SELECT data FROM import_receipts WHERE id=?`, want.Token.ID).Scan(&original)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ErrDenied
	}
	if e != nil {
		return e
	}
	stored, e := decodeImportReceipt(want.Token.ID, original)
	if e != nil {
		return e
	}
	if stored.Token != want.Token || stored.Source != want.Source || stored.SourceKey != want.SourceKey || stored.WireHash != want.WireHash || stored.Snapshot.Head != want.Snapshot.Head || !bytes.Equal(stored.SourceCommit, want.SourceCommit) {
		return core.ErrConflict
	}
	operationID := p.OperationID()
	var acceptedPhase string
	e = tx.QueryRowContext(ctx, `SELECT phase FROM account_receipts WHERE id=?`, operationID).Scan(&acceptedPhase)
	if e == nil {
		if acceptedPhase != string(core.AccountActive) || phase != string(core.AccountActive) {
			return core.ErrConflict
		}
		return tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if phase != string(core.AccountPrepared) {
		return core.ErrDenied
	}
	result, e := tx.ExecContext(ctx, `UPDATE actor SET phase='active' WHERE id=1 AND did=? AND commit_cid=? AND phase='prepared'`, current.DID.String(), current.Head.Commit.String())
	if e != nil {
		return e
	}
	count, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if count != 1 {
		return core.ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO account_receipts(id,phase) VALUES(?,?)`, operationID, string(core.AccountActive)); e != nil {
		return e
	}
	payload, e := accountTransitionEvent(core.AccountActive)
	if e != nil {
		return e
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO intents(op_id,event) VALUES(?,?)`, operationID, payload); e != nil {
		return e
	}
	return tx.Commit()
}
