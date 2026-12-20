//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	preferences "go.lumeweb.com/hearth/preferences"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// PreferenceStore uses a separate private table on the actor-owned handle.
// The Hearth service enforces live authorization; this adapter also binds
// physical rows to the configured actor and never touches signed repo state.
type PreferenceStore struct {
	actor *Authority
	did   syntax.DID
}

var _ preferences.PreferenceState = (*PreferenceStore)(nil)

func NewPreferenceStore(actor *Authority, did syntax.DID) (*PreferenceStore, error) {
	if actor == nil {
		return nil, core.ErrInvalid
	}
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, core.ErrInvalid
	}
	return &PreferenceStore{actor: actor, did: did}, nil
}
func prefRow(ctx context.Context, tx *sql.Tx) (syntax.DID, []json.RawMessage, bool, error) {
	var rawDID, kind string
	var length int64
	err := tx.QueryRowContext(ctx, `SELECT did,length(CAST(data AS BLOB)),typeof(data) FROM preferences WHERE id=1`).Scan(&rawDID, &length, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	did, err := syntax.ParseDID(rawDID)
	if err != nil || kind != "blob" || length < 2 || length > preferences.MaxPreferenceBytes {
		return "", nil, false, core.ErrInvalid
	}
	var data []byte
	if err = tx.QueryRowContext(ctx, `SELECT data FROM preferences WHERE id=1`).Scan(&data); err != nil {
		return "", nil, false, err
	}
	var prefs []json.RawMessage
	if err = json.Unmarshal(data, &prefs); err != nil {
		return "", nil, false, core.ErrInvalid
	}
	if err = preferences.ValidatePreferences(prefs); err != nil {
		return "", nil, false, err
	}
	return did, prefs, true, nil
}
func readPreferences(ctx context.Context, tx *sql.Tx, did syntax.DID) ([]json.RawMessage, error) {
	var hosted string
	err := tx.QueryRowContext(ctx, `SELECT did FROM actor WHERE id=1`).Scan(&hosted)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, core.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if hosted != did.String() {
		return nil, core.ErrConflict
	}
	stored, values, found, err := prefRow(ctx, tx)
	if err != nil {
		return nil, err
	}
	if !found {
		return []json.RawMessage{}, nil
	}
	if stored != did {
		return nil, core.ErrConflict
	}
	return values, nil
}
func validateStoredPreferences(ctx context.Context, tx *sql.Tx) error {
	stored, _, found, err := prefRow(ctx, tx)
	if err != nil || !found {
		return err
	}
	_, err = readPreferences(ctx, tx, stored)
	return err
}
func (s *PreferenceStore) Load(ctx context.Context, did syntax.DID) ([]json.RawMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if did != s.did {
		return nil, core.ErrConflict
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
	prefs, err := readPreferences(ctx, tx, did)
	if err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return prefs, nil
}
func (s *PreferenceStore) Replace(ctx context.Context, did syntax.DID, prefs []json.RawMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if did != s.did {
		return core.ErrConflict
	}
	if err := preferences.ValidatePreferences(prefs); err != nil {
		return err
	}
	data, err := json.Marshal(prefs)
	if err != nil || len(data) > preferences.MaxPreferenceBytes {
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
	if _, err = readPreferences(ctx, tx, did); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `INSERT INTO preferences(id,did,data) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET did=excluded.did,data=excluded.data`, did.String(), data); err != nil {
		return err
	}
	return tx.Commit()
}
