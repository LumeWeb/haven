//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"go.lumeweb.com/hearth/core"
)

// Accepted reads the original actor snapshot saved in the acceptance
// transaction. It does not read a newer current head or event-log receipt.
func (a *Authority) Accepted(ctx context.Context, id string) (core.Receipt, error) {
	if e := ctx.Err(); e != nil {
		return core.Receipt{}, e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.Receipt{}, sql.ErrConnDone
	}
	var hash, raw []byte
	e := a.db.QueryRowContext(ctx, `SELECT hash,snapshot FROM receipts WHERE id=?`, id).Scan(&hash, &raw)
	if errors.Is(e, sql.ErrNoRows) {
		return core.Receipt{}, core.ErrNotFound
	}
	if e != nil {
		return core.Receipt{}, e
	}
	if len(hash) != 32 {
		return core.Receipt{}, core.ErrInvalid
	}
	value := core.Receipt{Token: core.RequestToken{ID: id}}
	copy(value.Token.Hash[:], hash)
	if e = json.Unmarshal(raw, &value.Snapshot); e != nil || value.Snapshot.DID == "" || !value.Snapshot.Head.Commit.Defined() {
		return core.Receipt{}, core.ErrInvalid
	}
	return value, ctx.Err()
}

var _ core.Authority = (*Authority)(nil)
