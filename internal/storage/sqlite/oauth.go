//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/oauth"
)

const oauthAppID = 0x484f4155 // HOAU, distinct from actor and event authorities.

// OAuthStore is an inode-locked, actor/issuer-bound OAuth state authority.
// It lives in its own file; its CAS changes neither actor state, credentials
// nor the event log. A successful CAS is durable before return.
type OAuthStore struct {
	mu     sync.Mutex
	db     *sql.DB
	owner  *os.File
	actor  syntax.DID
	issuer string
}

var _ oauth.StateStore = (*OAuthStore)(nil)

func OpenOAuthStore(ctx context.Context, path string, actor syntax.DID, issuer string) (_ *OAuthStore, err error) {
	if err = (oauth.Snapshot{}).ValidateBinding(actor, issuer); err != nil {
		return nil, err
	}
	db, owner, info, err := openOwnedSQLite(ctx, path)
	if err != nil {
		return nil, err
	}
	s := &OAuthStore{db: db, owner: owner, actor: actor, issuer: issuer}
	defer func() {
		if err != nil {
			_ = s.Close()
		}
	}()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var app, version int
	if err = tx.QueryRowContext(ctx, `PRAGMA application_id`).Scan(&app); err != nil {
		return nil, err
	}
	if err = tx.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil {
		return nil, err
	}
	if info.Size() == 0 && app == 0 && version == 0 {
		for _, stmt := range []string{
			`CREATE TABLE oauth_meta(id INTEGER PRIMARY KEY CHECK(id=1),actor TEXT NOT NULL,issuer TEXT NOT NULL)`,
			`CREATE TABLE oauth_state(id INTEGER PRIMARY KEY CHECK(id=1),data BLOB NOT NULL)`,
			`INSERT INTO oauth_meta(id,actor,issuer) VALUES(1,?,?)`,
			`PRAGMA application_id=1213153621`,
			`PRAGMA user_version=1`,
		} {
			if stmt == `INSERT INTO oauth_meta(id,actor,issuer) VALUES(1,?,?)` {
				_, err = tx.ExecContext(ctx, stmt, actor.String(), issuer)
			} else {
				_, err = tx.ExecContext(ctx, stmt)
			}
			if err != nil {
				return nil, err
			}
		}
	} else if app != oauthAppID || version != 1 {
		return nil, oauth.ErrCorrupt
	}
	var savedActor, savedIssuer string
	if err = tx.QueryRowContext(ctx, `SELECT actor,issuer FROM oauth_meta WHERE id=1`).Scan(&savedActor, &savedIssuer); err != nil {
		return nil, oauth.ErrCorrupt
	}
	if savedActor != actor.String() || savedIssuer != issuer {
		return nil, oauth.ErrCorrupt
	}
	var count int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM oauth_meta`).Scan(&count); err != nil || count != 1 {
		return nil, oauth.ErrCorrupt
	}
	if _, err = oauthRow(ctx, tx); err != nil {
		return nil, err
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	var journal string
	if err = db.QueryRowContext(ctx, `PRAGMA journal_mode=DELETE`).Scan(&journal); err != nil {
		return nil, err
	}
	if journal != "delete" {
		return nil, oauth.ErrCorrupt
	}
	return s, nil
}
func oauthRow(ctx context.Context, tx *sql.Tx) (oauth.Snapshot, error) {
	var length int64
	var kind string
	err := tx.QueryRowContext(ctx, `SELECT length(CAST(data AS BLOB)),typeof(data) FROM oauth_state WHERE id=1`).Scan(&length, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return oauth.Snapshot{}, nil
	}
	if err != nil {
		return oauth.Snapshot{}, err
	}
	if kind != "blob" || length < 1 || length > oauth.MaxSnapshotBytes {
		return oauth.Snapshot{}, oauth.ErrCorrupt
	}
	var raw []byte
	if err = tx.QueryRowContext(ctx, `SELECT data FROM oauth_state WHERE id=1`).Scan(&raw); err != nil {
		return oauth.Snapshot{}, err
	}
	return oauth.DecodeSnapshot(raw)
}
func (s *OAuthStore) Load(ctx context.Context) (oauth.Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return oauth.Snapshot{}, e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return oauth.Snapshot{}, sql.ErrConnDone
	}
	tx, e := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return oauth.Snapshot{}, e
	}
	defer func() { _ = tx.Rollback() }()
	v, e := oauthRow(ctx, tx)
	if e != nil {
		return oauth.Snapshot{}, e
	}
	if e = v.ValidateBinding(s.actor, s.issuer); e != nil {
		return oauth.Snapshot{}, e
	}
	if e = tx.Commit(); e != nil {
		return oauth.Snapshot{}, e
	}
	return v, nil
}
func (s *OAuthStore) CompareAndSwap(ctx context.Context, old, next oauth.Snapshot) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := oauth.ValidateReplacement(s.actor, s.issuer, old, next); e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return sql.ErrConnDone
	}
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return e
	}
	defer func() { _ = tx.Rollback() }()
	current, e := oauthRow(ctx, tx)
	if e != nil {
		return e
	}
	if e = current.ValidateBinding(s.actor, s.issuer); e != nil {
		return e
	}
	if current != old {
		return oauth.ErrConflict
	}
	if _, e = tx.ExecContext(ctx, `INSERT INTO oauth_state(id,data) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET data=excluded.data`, next.Bytes()); e != nil {
		return e
	}
	return tx.Commit()
}
func (s *OAuthStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var result error
	if s.db != nil {
		result = errors.Join(result, s.db.Close())
		s.db = nil
	}
	if s.owner != nil {
		result = errors.Join(result, s.owner.Close())
		s.owner = nil
	}
	return result
}
