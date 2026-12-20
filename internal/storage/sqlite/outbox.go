//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// Next returns the oldest unacknowledged accepted intent. It is a separate
// consumer capability over the same authority, not another source of head state.
func (a *Authority) Next(ctx context.Context) (core.QueuedIntent, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.QueuedIntent{}, false, sql.ErrConnDone
	}
	var rawDID string
	if e := a.db.QueryRowContext(ctx, `SELECT did FROM actor WHERE id=1`).Scan(&rawDID); e != nil {
		if errors.Is(e, sql.ErrNoRows) {
			return core.QueuedIntent{}, false, core.ErrNotFound
		}
		return core.QueuedIntent{}, false, e
	}
	did, e := syntax.ParseDID(rawDID)
	if e != nil {
		return core.QueuedIntent{}, false, core.ErrInvalid
	}
	var seq int64
	var operationID string
	var raw []byte
	e = a.db.QueryRowContext(ctx, `SELECT seq,op_id,event FROM intents WHERE receipt='' ORDER BY seq LIMIT 1`).Scan(&seq, &operationID, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return core.QueuedIntent{}, false, nil
	}
	if e != nil {
		return core.QueuedIntent{}, false, e
	}
	event := core.QueuedIntent{DID: did, Sequence: seq, OperationID: operationID}
	if e = json.Unmarshal(raw, &event.Intent); e != nil {
		return core.QueuedIntent{}, false, core.ErrInvalid
	}
	if !event.Intent.Commit.Defined() {
		var envelope struct {
			Account *core.AccountIntent `json:"account"`
		}
		if e = json.Unmarshal(raw, &envelope); e != nil {
			return core.QueuedIntent{}, false, core.ErrInvalid
		}
		event.Account = envelope.Account
	}
	encoded, e := encodeOutboxEvent(event)
	if e != nil || !bytes.Equal(raw, encoded) {
		return core.QueuedIntent{}, false, core.ErrInvalid
	}
	return event, true, ctx.Err()
}
func encodeOutboxEvent(event core.QueuedIntent) ([]byte, error) {
	if !event.ValidKind() {
		return nil, core.ErrInvalid
	}
	if event.Account != nil {
		return json.Marshal(struct {
			Account *core.AccountIntent `json:"account"`
		}{event.Account})
	}
	return json.Marshal(event.Intent)
}

// Acknowledge is idempotent for the same receipt and strictly ordered for
// pending events. It never changes head/index state. An error from Commit
// can still mean the acknowledgement persisted; inspect Next before retry.
func (a *Authority) Acknowledge(ctx context.Context, event core.QueuedIntent, receipt string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if event.Sequence < 1 || receipt == "" || len(receipt) > 256 || !event.ValidKind() {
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
	var did string
	if e = tx.QueryRowContext(ctx, `SELECT did FROM actor WHERE id=1`).Scan(&did); e != nil {
		return e
	}
	if did != event.DID.String() {
		return core.ErrConflict
	}
	var raw []byte
	var stored, operationID string
	e = tx.QueryRowContext(ctx, `SELECT op_id,event,receipt FROM intents WHERE seq=?`, event.Sequence).Scan(&operationID, &raw, &stored)
	if errors.Is(e, sql.ErrNoRows) {
		return core.ErrConflict
	}
	if e != nil {
		return e
	}
	encoded, e := encodeOutboxEvent(event)
	if e != nil || event.OperationID != operationID || !bytes.Equal(raw, encoded) {
		return core.ErrConflict
	}
	if stored != "" {
		if stored != receipt {
			return core.ErrConflict
		}
		return tx.Commit()
	}
	var earlier int
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM intents WHERE seq<? AND receipt=''`, event.Sequence).Scan(&earlier); e != nil {
		return e
	}
	if earlier != 0 {
		return core.ErrConflict
	}
	result, e := tx.ExecContext(ctx, `UPDATE intents SET receipt=? WHERE seq=? AND receipt=''`, receipt, event.Sequence)
	if e != nil {
		return e
	}
	affected, e := result.RowsAffected()
	if e != nil {
		return e
	}
	if affected != 1 {
		return core.ErrConflict
	}
	return tx.Commit()
}

var _ core.Outbox = (*Authority)(nil)
