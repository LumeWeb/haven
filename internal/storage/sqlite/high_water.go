//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
)

// AcceptedHighWater is the actor authority's last accepted intent sequence.
// A host compares it to its separately durable event log after draining the
// outbox; an acknowledged event missing from that log must stop startup.
func (a *Authority) AcceptedHighWater(ctx context.Context) (int64, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return 0, sql.ErrConnDone
	}
	var seq int64
	err := a.db.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM intents`).Scan(&seq)
	return seq, err
}
