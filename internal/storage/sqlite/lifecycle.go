//go:build cgo

package sqlite

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"

	"go.lumeweb.com/hearth/core"
)

var _ core.ActorLifecycle = (*Authority)(nil)

func accountTransitionEvent(to core.AccountPhase) ([]byte, error) {
	return json.Marshal(struct {
		Account *core.AccountIntent `json:"account"`
	}{&core.AccountIntent{Phase: to}})
}

func (a *Authority) Status(ctx context.Context) (core.AccountPhase, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return "", sql.ErrConnDone
	}
	var phase string
	err := a.db.QueryRowContext(ctx, `SELECT phase FROM actor WHERE id=1`).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) {
		return "", core.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if phase != string(core.AccountActive) && phase != string(core.AccountDeactivated) && phase != string(core.AccountPrepared) {
		return "", core.ErrInvalid
	}
	return core.AccountPhase(phase), nil
}

// Transition changes the same actor row used by repository acceptance. A host
// must authorize the caller and verify published identity before reactivation.
func (a *Authority) Transition(ctx context.Context, from, to core.AccountPhase) error {
	if from != core.AccountActive && from != core.AccountDeactivated {
		return core.ErrInvalid
	}
	if to != core.AccountActive && to != core.AccountDeactivated {
		return core.ErrInvalid
	}
	if from == to {
		return core.ErrInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	var entropy [16]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return err
	}
	operationID := "acct:" + hex.EncodeToString(entropy[:])
	payload, err := accountTransitionEvent(to)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return sql.ErrConnDone
	}
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.ExecContext(ctx, `UPDATE actor SET phase=? WHERE id=1 AND phase=?`, string(to), string(from))
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return core.ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO account_receipts(id,phase) VALUES(?,?)`, operationID, string(to)); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO intents(op_id,event) VALUES(?,?)`, operationID, payload); err != nil {
		return err
	}
	return tx.Commit()
}

// AcceptedAccount verifies an immutable account-event receipt without relying
// on current status, which may already have changed again before publication.
func (a *Authority) AcceptedAccount(ctx context.Context, operationID string) (core.AccountPhase, error) {
	if operationID == "" {
		return "", core.ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return "", sql.ErrConnDone
	}
	var phase string
	err := a.db.QueryRowContext(ctx, `SELECT phase FROM account_receipts WHERE id=?`, operationID).Scan(&phase)
	if errors.Is(err, sql.ErrNoRows) {
		return "", core.ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if phase != string(core.AccountActive) && phase != string(core.AccountDeactivated) {
		return "", core.ErrInvalid
	}
	return core.AccountPhase(phase), nil
}
