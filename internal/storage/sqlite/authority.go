//go:build cgo

// Package sqlite holds the accepted actor head, record index and event intent
// in one transaction. It stores no immutable repository block or blob bytes.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	_ "github.com/mattn/go-sqlite3"
	"go.lumeweb.com/hearth/core"
)

const appID = 0x48454152 // HEAR; never claim compatibility with the earlier PDS database.

type Authority struct {
	mu           sync.Mutex
	db           *sql.DB
	owner        *os.File
	recordCount  int64
	recordDigest [32]byte
}

func Open(ctx context.Context, path string) (_ *Authority, err error) {
	db, owner, info, err := openOwnedSQLite(ctx, path)
	if err != nil {
		return nil, err
	}
	a := &Authority{db: db, owner: owner}
	defer func() {
		if err != nil {
			_ = a.Close()
		}
	}()
	tx, e := a.db.BeginTx(ctx, nil)
	if e != nil {
		return nil, e
	}
	defer func() { _ = tx.Rollback() }()
	var app, version int
	if e = tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app); e != nil {
		return nil, e
	}
	if e = tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); e != nil {
		return nil, e
	}
	if info.Size() == 0 && app == 0 && version == 0 {
		for _, statement := range []string{
			`CREATE TABLE actor (id INTEGER PRIMARY KEY CHECK(id=1), did TEXT NOT NULL, commit_cid TEXT NOT NULL, data_cid TEXT NOT NULL, rev TEXT NOT NULL, phase TEXT NOT NULL CHECK(phase IN ('active','deactivated','prepared')), record_count INTEGER NOT NULL DEFAULT 0, record_digest BLOB NOT NULL DEFAULT x'', blob_generation INTEGER NOT NULL DEFAULT 0)`,
			`CREATE TABLE records (path TEXT PRIMARY KEY, cid TEXT NOT NULL)`,
			`CREATE TABLE intents (seq INTEGER PRIMARY KEY AUTOINCREMENT, op_id TEXT NOT NULL UNIQUE, event BLOB NOT NULL, receipt TEXT NOT NULL DEFAULT '')`,
			`CREATE TABLE receipts (id TEXT PRIMARY KEY, hash BLOB NOT NULL, snapshot BLOB NOT NULL)`,
			`CREATE TABLE account_receipts (id TEXT PRIMARY KEY, phase TEXT NOT NULL CHECK(phase IN ('active','deactivated')))`,
			`CREATE TABLE import_receipts (id TEXT PRIMARY KEY, data BLOB NOT NULL)`,
			`CREATE TABLE prepared_source (id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL)`,
			`CREATE TABLE credentials (id INTEGER PRIMARY KEY CHECK(id=1), data BLOB NOT NULL)`,
			`CREATE TABLE preferences (id INTEGER PRIMARY KEY CHECK(id=1), did TEXT NOT NULL, data BLOB NOT NULL)`,
			`CREATE TABLE blob_registrations (did TEXT NOT NULL, cid TEXT NOT NULL, size INTEGER NOT NULL CHECK(size>=0), mime TEXT NOT NULL, uploaded_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(did,cid))`,
			`PRAGMA application_id=1212498258`, `PRAGMA user_version=16`,
		} {
			if _, e = tx.ExecContext(ctx, statement); e != nil {
				return nil, e
			}
		}
	} else if app != appID {
		return nil, core.ErrInvalid
	} else if version != 16 {
		if version == 13 {
			if _, e = tx.ExecContext(ctx, `ALTER TABLE blob_registrations ADD COLUMN uploaded_at INTEGER NOT NULL DEFAULT 0`); e != nil {
				return nil, e
			}
			version = 14
		}
		if version == 14 {
			if _, e = tx.ExecContext(ctx, `ALTER TABLE actor ADD COLUMN record_count INTEGER NOT NULL DEFAULT 0`); e != nil {
				return nil, e
			}
			if _, e = tx.ExecContext(ctx, `ALTER TABLE actor ADD COLUMN record_digest BLOB NOT NULL DEFAULT x''`); e != nil {
				return nil, e
			}
			count, digest, summaryErr := recordSummary(ctx, tx)
			if summaryErr != nil {
				return nil, summaryErr
			}
			if _, e = tx.ExecContext(ctx, `UPDATE actor SET record_count=?,record_digest=? WHERE id=1`, count, digest[:]); e != nil {
				return nil, e
			}
			if _, e = tx.ExecContext(ctx, `PRAGMA user_version=15`); e != nil {
				return nil, e
			}
			version = 15
		}
		if version != 15 {
			return nil, core.ErrInvalid
		}
	}
	if version == 15 {
		if _, e = tx.ExecContext(ctx, `ALTER TABLE actor ADD COLUMN blob_generation INTEGER NOT NULL DEFAULT 0`); e != nil {
			return nil, e
		}
		if _, e = tx.ExecContext(ctx, `PRAGMA user_version=16`); e != nil {
			return nil, e
		}
	}
	for _, query := range []string{`SELECT id,did,commit_cid,data_cid,rev,phase FROM actor LIMIT 0`, `SELECT path,cid FROM records LIMIT 0`, `SELECT seq,op_id,event,receipt FROM intents LIMIT 0`, `SELECT id,hash,snapshot FROM receipts LIMIT 0`, `SELECT id,phase FROM account_receipts LIMIT 0`, `SELECT id,data FROM import_receipts LIMIT 0`, `SELECT id,data FROM prepared_source LIMIT 0`, `SELECT id,data FROM credentials LIMIT 0`, `SELECT id,did,data FROM preferences LIMIT 0`, `SELECT did,cid,size,mime,uploaded_at FROM blob_registrations LIMIT 0`} {
		rows, e := tx.QueryContext(ctx, query)
		if e != nil {
			return nil, e
		}
		if e = rows.Close(); e != nil {
			return nil, e
		}
	}
	if _, e = credentialRow(ctx, tx); e != nil {
		return nil, e
	}
	if e = validateStoredPreferences(ctx, tx); e != nil {
		return nil, e
	}
	if e = validateStoredBlobs(ctx, tx); e != nil {
		return nil, e
	}
	if e = a.loadRecordSummary(ctx, tx); e != nil {
		return nil, e
	}
	if e = tx.Commit(); e != nil {
		return nil, e
	}
	// Change journal mode only after identifying this database as ours.
	var journal string
	if e = a.db.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&journal); e != nil {
		return nil, e
	}
	if journal != "delete" {
		return nil, core.ErrInvalid
	}
	return a, nil
}

func recordSummary(ctx context.Context, tx *sql.Tx) (int64, [32]byte, error) {
	rows, err := tx.QueryContext(ctx, `SELECT path,cid FROM records`)
	if err != nil {
		return 0, [32]byte{}, err
	}
	defer func() { _ = rows.Close() }()
	var count int64
	var digest [32]byte
	for rows.Next() {
		var path, raw string
		if err = rows.Scan(&path, &raw); err != nil {
			return 0, [32]byte{}, err
		}
		id, err := parseCID(raw)
		if err != nil {
			return 0, [32]byte{}, err
		}
		one := core.RecordDigest(path, id)
		for i := range digest {
			digest[i] ^= one[i]
		}
		count++
	}
	if err = rows.Err(); err != nil {
		return 0, [32]byte{}, err
	}
	return count, digest, nil
}

func (a *Authority) loadRecordSummary(ctx context.Context, tx *sql.Tx) error {
	var count int64
	var digest []byte
	err := tx.QueryRowContext(ctx, `SELECT record_count,record_digest FROM actor WHERE id=1`).Scan(&count, &digest)
	if errors.Is(err, sql.ErrNoRows) {
		a.recordCount, a.recordDigest = 0, [32]byte{}
		return nil
	}
	if err != nil {
		return err
	}
	if len(digest) != 0 && len(digest) != 32 {
		return core.ErrInvalid
	}
	var out [32]byte
	copy(out[:], digest)
	a.recordCount, a.recordDigest = count, out
	return nil
}

func (a *Authority) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var err error
	if a.db != nil {
		err = a.db.Close()
		a.db = nil
	}
	if a.owner != nil {
		err = errors.Join(err, a.owner.Close())
		a.owner = nil
	}
	return err
}
func parseCID(s string) (cid.Cid, error) {
	v, e := cid.Decode(s)
	if e != nil || !v.Defined() || v.String() != s {
		return cid.Undef, core.ErrInvalid
	}
	return v, nil
}
func currentHead(ctx context.Context, tx *sql.Tx) (core.Snapshot, error) {
	var did, commit, data, rev string
	e := tx.QueryRowContext(ctx, `SELECT did,commit_cid,data_cid,rev FROM actor WHERE id=1`).Scan(&did, &commit, &data, &rev)
	if errors.Is(e, sql.ErrNoRows) {
		return core.Snapshot{}, core.ErrNotFound
	}
	if e != nil {
		return core.Snapshot{}, e
	}
	id, e := syntax.ParseDID(did)
	if e != nil {
		return core.Snapshot{}, core.ErrInvalid
	}
	c, e := parseCID(commit)
	if e != nil {
		return core.Snapshot{}, e
	}
	d, e := parseCID(data)
	if e != nil {
		return core.Snapshot{}, e
	}
	r, e := syntax.ParseTID(rev)
	if e != nil {
		return core.Snapshot{}, core.ErrInvalid
	}
	return core.Snapshot{DID: id, Head: core.Head{Commit: c, Data: d, Rev: r}}, nil
}

func current(ctx context.Context, tx *sql.Tx) (core.Snapshot, error) {
	s, e := currentHead(ctx, tx)
	if e != nil {
		return core.Snapshot{}, e
	}
	s.Records = make(map[string]cid.Cid)
	rows, e := tx.QueryContext(ctx, `SELECT path,cid FROM records`)
	if e != nil {
		return core.Snapshot{}, e
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var path, raw string
		if e = rows.Scan(&path, &raw); e != nil {
			return core.Snapshot{}, e
		}
		v, e := parseCID(raw)
		if e != nil {
			return core.Snapshot{}, e
		}
		s.Records[path] = v
	}
	return s, rows.Err()
}
func (a *Authority) AcceptDelta(ctx context.Context, expected cid.Cid, next core.Snapshot, intent core.Intent, token core.RequestToken) error {
	return a.Accept(ctx, expected, next, intent, token)
}

func (a *Authority) RecordCount(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return 0, sql.ErrConnDone
	}
	return int(a.recordCount), nil
}

func (a *Authority) Current(ctx context.Context) (core.Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.Snapshot{}, sql.ErrConnDone
	}
	tx, e := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return core.Snapshot{}, e
	}
	defer func() { _ = tx.Rollback() }()
	s, e := current(ctx, tx)
	if e != nil {
		return core.Snapshot{}, e
	}
	if e = tx.Commit(); e != nil {
		return core.Snapshot{}, e
	}
	return s, nil
}

// CurrentHead answers a warm public head read without materialising the
// record map. Hearth's optional HeadAuthority path uses it for blob reads.
func (a *Authority) CurrentHead(ctx context.Context) (core.Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.db == nil {
		return core.Snapshot{}, sql.ErrConnDone
	}
	tx, e := a.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if e != nil {
		return core.Snapshot{}, e
	}
	defer func() { _ = tx.Rollback() }()
	s, e := currentHead(ctx, tx)
	if e != nil {
		return core.Snapshot{}, e
	}
	if e = tx.Commit(); e != nil {
		return core.Snapshot{}, e
	}
	return s, nil
}

func (a *Authority) Accept(ctx context.Context, prev cid.Cid, next core.Snapshot, intent core.Intent, token core.RequestToken) error {
	return a.accept(ctx, prev, next, intent, token, core.AccountActive)
}
func (a *Authority) AcceptPrepared(ctx context.Context, next core.Snapshot, intent core.Intent, token core.RequestToken) error {
	return a.accept(ctx, cid.Undef, next, intent, token, core.AccountPrepared)
}

func acceptanceBaseline(a *Authority, ctx context.Context, tx *sql.Tx, operations []core.RecordChange) (core.DeltaBaseline, error) {
	records := make(map[string]cid.Cid, len(operations))
	for _, op := range operations {
		var raw string
		err := tx.QueryRowContext(ctx, `SELECT cid FROM records WHERE path=?`, op.Path).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return core.DeltaBaseline{}, err
		}
		id, err := parseCID(raw)
		if err != nil {
			return core.DeltaBaseline{}, err
		}
		records[op.Path] = id
	}
	return core.DeltaBaseline{Records: records, Count: int(a.recordCount), Digest: a.recordDigest, HasDigest: true}, nil
}

func (a *Authority) accept(ctx context.Context, prev cid.Cid, next core.Snapshot, intent core.Intent, token core.RequestToken, initialPhase core.AccountPhase) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := core.ValidateToken(token); e != nil {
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
	var collision int
	if e = tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM intents WHERE op_id=?`, token.ID).Scan(&collision); e != nil {
		return e
	}
	if collision != 0 {
		return core.ErrConflict
	}
	before, e := currentHead(ctx, tx)
	var old *core.Snapshot
	if e == nil {
		old = &before
	} else if !errors.Is(e, core.ErrNotFound) {
		return e
	}
	// next is produced by Hearth from this intent's operations. Load only the
	// previous values for touched paths plus the total count, so validation
	// stays independent of repository size without trusting an absent baseline.
	baseline, e := acceptanceBaseline(a, ctx, tx, intent.Operations)
	if e != nil {
		return e
	}
	if e = core.ValidateAcceptanceDeltaWithBaseline(old, prev, next, intent, baseline); e != nil {
		return e
	}
	if old != nil {
		var phase string
		if e = tx.QueryRowContext(ctx, `SELECT phase FROM actor WHERE id=1`).Scan(&phase); e != nil {
			return e
		}
		if phase != string(core.AccountActive) {
			return core.ErrDenied
		}
	}
	newCount, newDigest := int64(0), [32]byte{}
	if old != nil {
		newCount, newDigest = int64(baseline.Count), baseline.Digest
		for _, op := range intent.Operations {
			if op.Before.Defined() {
				one := core.RecordDigest(op.Path, op.Before)
				for i := range newDigest {
					newDigest[i] ^= one[i]
				}
				newCount--
			}
			if op.After.Defined() {
				one := core.RecordDigest(op.Path, op.After)
				for i := range newDigest {
					newDigest[i] ^= one[i]
				}
				newCount++
			}
		}
	}
	if old == nil {
		_, e = tx.ExecContext(ctx, `INSERT INTO actor(id,did,commit_cid,data_cid,rev,phase,record_count,record_digest) VALUES(1,?,?,?,?,?,?,?)`, next.DID.String(), next.Head.Commit.String(), next.Head.Data.String(), next.Head.Rev.String(), string(initialPhase), newCount, newDigest[:])
		if e != nil {
			return e
		}
	} else {
		result, e := tx.ExecContext(ctx, `UPDATE actor SET commit_cid=?,data_cid=?,rev=?,record_count=?,record_digest=? WHERE id=1 AND commit_cid=? AND phase='active'`, next.Head.Commit.String(), next.Head.Data.String(), next.Head.Rev.String(), newCount, newDigest[:], prev.String())
		if e != nil {
			return e
		}
		n, e := result.RowsAffected()
		if e != nil {
			return e
		}
		if n != 1 {
			return core.ErrConflict
		}
		for _, op := range intent.Operations {
			if op.After.Defined() {
				_, e = tx.ExecContext(ctx, `INSERT INTO records(path,cid) VALUES(?,?) ON CONFLICT(path) DO UPDATE SET cid=excluded.cid`, op.Path, op.After.String())
			} else {
				_, e = tx.ExecContext(ctx, `DELETE FROM records WHERE path=?`, op.Path)
			}
			if e != nil {
				return e
			}
		}
	}
	payload, e := json.Marshal(intent)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO intents(op_id,event) VALUES(?,?)`, token.ID, payload)
	if e != nil {
		return e
	}
	snapshot, e := json.Marshal(next)
	if e != nil {
		return e
	}
	_, e = tx.ExecContext(ctx, `INSERT INTO receipts(id,hash,snapshot) VALUES(?,?,?)`, token.ID, token.Hash[:], snapshot)
	if e != nil {
		return e
	}
	if e = tx.Commit(); e != nil {
		return e
	}
	a.recordCount, a.recordDigest = newCount, newDigest
	return nil
}
