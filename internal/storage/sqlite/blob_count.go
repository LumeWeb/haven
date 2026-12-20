//go:build cgo

package sqlite

import (
	"context"
	"database/sql"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// ImportedBlobCount includes owner-registered uploads that have not yet been
// referenced by a record, matching the account recovery inventory contract.
func (a *Authority) ImportedBlobCount(ctx context.Context, did syntax.DID) (int64, error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	if _, e := syntax.ParseDID(did.String()); e != nil {
		return 0, core.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return 0, sql.ErrConnDone
	}
	var actor string
	if e := a.db.QueryRowContext(ctx, `SELECT did FROM actor WHERE id=1`).Scan(&actor); e != nil {
		return 0, e
	}
	if actor != did.String() {
		return 0, core.ErrDenied
	}
	var count int64
	e := a.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM blob_registrations WHERE did=?`, did.String()).Scan(&count)
	return count, e
}
