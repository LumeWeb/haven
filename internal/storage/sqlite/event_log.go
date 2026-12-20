//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	stream "go.lumeweb.com/hearth/stream"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

const eventAppID = 0x48455654 // HEVT, independent from actor authority.

type EventLog struct {
	mu      sync.Mutex
	db      *sql.DB
	owner   *os.File
	encoder core.EventFrameEncoder
}

var _ core.EventSink = (*EventLog)(nil)

type EventFrame = stream.StreamFrame

var _ stream.EventReplay = (*EventLog)(nil)

func (l *EventLog) Range(ctx context.Context) (stream.EventRange, error) {
	if err := ctx.Err(); err != nil {
		return stream.EventRange{}, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return stream.EventRange{}, sql.ErrConnDone
	}
	var highWater int64
	if err := l.db.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM events`).Scan(&highWater); err != nil {
		return stream.EventRange{}, err
	}
	return stream.EventRange{Floor: 0, HighWater: highWater}, ctx.Err()
}

func OpenEventLog(ctx context.Context, path string, encoder core.EventFrameEncoder) (_ *EventLog, err error) {
	if encoder == nil {
		return nil, core.ErrInvalid
	}
	db, owner, info, err := openOwnedSQLite(ctx, path)
	if err != nil {
		return nil, err
	}
	log := &EventLog{db: db, owner: owner, encoder: encoder}
	defer func() {
		if err != nil {
			_ = log.Close()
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
			`CREATE TABLE events(seq INTEGER PRIMARY KEY, did TEXT NOT NULL, event_id TEXT NOT NULL UNIQUE, op_id TEXT NOT NULL UNIQUE, intent_hash BLOB NOT NULL, frame BLOB NOT NULL, receipt TEXT NOT NULL)`,
			`PRAGMA application_id=1212503636`, `PRAGMA user_version=2`,
		} {
			if _, err = tx.ExecContext(ctx, stmt); err != nil {
				return nil, err
			}
		}
	} else if app != eventAppID || version != 2 {
		return nil, core.ErrInvalid
	}
	rows, err := tx.QueryContext(ctx, `SELECT seq,did,event_id,op_id,intent_hash,frame,receipt FROM events ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	var previous int64
	for rows.Next() {
		var seq int64
		var did, rawCID, operation, receipt string
		var hash, frame []byte
		if err = rows.Scan(&seq, &did, &rawCID, &operation, &hash, &frame, &receipt); err != nil {
			break
		}
		if strings.HasPrefix(rawCID, "account:") {
			if rawCID != "account:"+operation || !strings.HasPrefix(operation, "acct:") {
				err = core.ErrInvalid
				break
			}
		} else {
			id, e := cid.Decode(rawCID)
			if e != nil || !id.Defined() || id.String() != rawCID {
				err = core.ErrInvalid
				break
			}
		}
		if _, e := syntax.ParseDID(did); e != nil || seq != previous+1 || operation == "" || len(operation) > 256 || len(hash) != 32 || len(frame) == 0 || len(frame) > 5_000_000 || receipt != frameReceipt(frame) {
			err = core.ErrInvalid
			break
		}
		previous = seq
	}
	if err == nil {
		err = rows.Err()
	}
	_ = rows.Close()
	if err != nil {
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
		return nil, core.ErrInvalid
	}
	return log, nil
}
func frameReceipt(frame []byte) string {
	digest := sha256.Sum256(frame)
	return hex.EncodeToString(digest[:])
}
func intentHash(event core.QueuedIntent) ([]byte, error) {
	data, err := encodeOutboxEvent(event)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}
func (l *EventLog) Append(ctx context.Context, event core.QueuedIntent) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if event.Sequence < 1 || event.Sequence > 9007199254740991 || event.OperationID == "" || len(event.OperationID) > 256 || !event.ValidKind() {
		return "", core.ErrInvalid
	}
	if _, err := syntax.ParseDID(event.DID.String()); err != nil {
		return "", core.ErrInvalid
	}
	hash, err := intentHash(event)
	eventID := event.Intent.Commit.String()
	if event.Account != nil {
		eventID = "account:" + event.OperationID
	}
	if err != nil {
		return "", err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return "", sql.ErrConnDone
	}
	tx, err := l.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var did, storedID, operation, receipt string
	var storedHash []byte
	err = tx.QueryRowContext(ctx, `SELECT did,event_id,op_id,intent_hash,receipt FROM events WHERE seq=? OR event_id=? OR op_id=?`, event.Sequence, eventID, event.OperationID).Scan(&did, &storedID, &operation, &storedHash, &receipt)
	if err == nil {
		if did != event.DID.String() || storedID != eventID || operation != event.OperationID || !bytes.Equal(hash, storedHash) {
			return "", core.ErrConflict
		}
		return receipt, tx.Commit()
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	var latest int64
	if err = tx.QueryRowContext(ctx, `SELECT coalesce(max(seq),0) FROM events`).Scan(&latest); err != nil {
		return "", err
	}
	if event.Sequence != latest+1 {
		return "", core.ErrConflict
	}
	frame, err := l.encoder.Encode(ctx, event, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if len(frame) == 0 || len(frame)+14 > 5_000_000 {
		return "", core.ErrInvalid
	}
	receipt = frameReceipt(frame)
	if _, err = tx.ExecContext(ctx, `INSERT INTO events(seq,did,event_id,op_id,intent_hash,frame,receipt) VALUES(?,?,?,?,?,?,?)`, event.Sequence, event.DID.String(), eventID, event.OperationID, hash, frame, receipt); err != nil {
		return "", err
	}
	if err = tx.Commit(); err != nil {
		return "", err
	}
	return receipt, nil
}
func (l *EventLog) ReadAfter(ctx context.Context, cursor int64, limit int) ([]EventFrame, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if cursor < 0 || cursor > 9007199254740991 || limit < 1 || limit > 100 {
		return nil, core.ErrInvalid
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.db == nil {
		return nil, sql.ErrConnDone
	}
	rows, err := l.db.QueryContext(ctx, `SELECT seq,frame,receipt FROM events WHERE seq>? ORDER BY seq LIMIT ?`, cursor, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := make([]EventFrame, 0, limit)
	size := 0
	for rows.Next() {
		var frame EventFrame
		var receipt string
		if err = rows.Scan(&frame.Sequence, &frame.Bytes, &receipt); err != nil {
			return nil, err
		}
		if len(frame.Bytes) == 0 || len(frame.Bytes) > 5_000_000 || frameReceipt(frame.Bytes) != receipt {
			return nil, core.ErrInvalid
		}
		if size+len(frame.Bytes) > 8<<20 {
			break
		}
		size += len(frame.Bytes)
		out = append(out, frame)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return out, ctx.Err()
}
func (l *EventLog) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	var err error
	if l.db != nil {
		err = l.db.Close()
		l.db = nil
	}
	if l.owner != nil {
		err = errors.Join(err, l.owner.Close())
		l.owner = nil
	}
	return err
}
