//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// AuthorizePreparedSubmission checks the sole durable import receipt and its
// original source admission pin in the same actor-state read transaction.
// This is local eligibility, not evidence of external PLC publication.
func (a *Authority) AuthorizePreparedSubmission(ctx context.Context, did syntax.DID, head core.Head) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return sql.ErrConnDone
	}
	tx, err := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var phase string
	if err = tx.QueryRowContext(ctx, `SELECT phase FROM actor WHERE id=1`).Scan(&phase); err != nil {
		return err
	}
	if phase != string(core.AccountPrepared) {
		return core.ErrDenied
	}
	state, err := current(ctx, tx)
	if err != nil {
		return err
	}
	if state.DID != did || state.Head != head || !head.Commit.Defined() {
		return core.ErrDenied
	}
	var admitted []byte
	if err = tx.QueryRowContext(ctx, `SELECT data FROM prepared_source WHERE id=1`).Scan(&admitted); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.ErrDenied
		}
		return err
	}
	pin, err := decodePreparedSource(admitted)
	if err != nil {
		return err
	}
	var id string
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT id,data FROM import_receipts LIMIT 1`).Scan(&id, &raw); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return core.ErrDenied
		}
		return err
	}
	receipt, err := decodeImportReceipt(id, raw)
	if err != nil {
		return err
	}
	if pin.Actor != did || pin.SourceKey != receipt.SourceKey || pin.SourceKey == pin.DestinationKey || pin.PreparedHead.Equals(head.Commit) || receipt.Snapshot.DID != did || receipt.Snapshot.Head != head {
		return core.ErrDenied
	}
	return ctx.Err()
}
