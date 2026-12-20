//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"

	la "go.lumeweb.com/hearth/legacyauth"
)

// CredentialStore is a separate credential-state capability over the owned
// SQLite handle. Its CAS changes neither actor heads nor event receipts.
// The host, not Hearth, chooses whether this adapter is present.
type CredentialStore struct {
	actor   *Authority
	binding la.Binding
}

var _ la.StateStore = (*CredentialStore)(nil)

func NewCredentialStore(actor *Authority, binding la.Binding) (*CredentialStore, error) {
	if actor == nil {
		return nil, la.ErrCorrupt
	}
	if err := (la.Snapshot{}).ValidateBinding(binding); err != nil {
		return nil, err
	}
	return &CredentialStore{actor: actor, binding: binding}, nil
}

func credentialRow(ctx context.Context, tx *sql.Tx) (la.Snapshot, error) {
	var length int64
	var kind string
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(data AS BLOB)),typeof(data) FROM credentials WHERE id=1`).Scan(&length, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return la.Snapshot{}, nil
	}
	if err != nil {
		return la.Snapshot{}, err
	}
	if kind != "blob" || length < 1 || length > la.MaxSnapshotBytes {
		return la.Snapshot{}, la.ErrCorrupt
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT data FROM credentials WHERE id=1`).Scan(&raw); err != nil {
		return la.Snapshot{}, err
	}
	return la.DecodeSnapshot(raw)
}
func (s *CredentialStore) Load(ctx context.Context) (la.Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return la.Snapshot{}, err
	}
	s.actor.mu.Lock()
	defer s.actor.mu.Unlock()
	if s.actor.db == nil {
		return la.Snapshot{}, sql.ErrConnDone
	}
	tx, err := s.actor.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return la.Snapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()
	value, err := credentialRow(ctx, tx)
	if err != nil {
		return la.Snapshot{}, err
	}
	if err = value.ValidateBinding(s.binding); err != nil {
		return la.Snapshot{}, err
	}
	if err = tx.Commit(); err != nil {
		return la.Snapshot{}, err
	}
	return value, nil
}
func (s *CredentialStore) CompareAndSwap(ctx context.Context, old, next la.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := la.ValidateReplacement(s.binding, old, next); err != nil {
		return err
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
	current, err := credentialRow(ctx, tx)
	if err != nil {
		return err
	}
	if err = current.ValidateBinding(s.binding); err != nil {
		return err
	}
	if current != old {
		return la.ErrConflict
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO credentials(id,data) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, next.Bytes()); err != nil {
		return err
	}
	return tx.Commit()
}
