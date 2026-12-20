//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestForeignDatabaseIsRejectedWithoutChangingJournalMode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "foreign.sqlite")
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	for _, statement := range []string{`CREATE TABLE foreign_data (value TEXT)`, `INSERT INTO foreign_data VALUES('owned')`, `PRAGMA application_id=9876`, `PRAGMA user_version=42`} {
		if _, e = db.Exec(statement); e != nil {
			t.Fatal(e)
		}
	}
	var mode string
	if e = db.QueryRow(`PRAGMA journal_mode=WAL`).Scan(&mode); e != nil || mode != "wal" {
		t.Fatalf("failed to set WAL: %s %v", mode, e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	opened, e := Open(context.Background(), path)
	if e == nil {
		_ = opened.Close()
		t.Fatal("foreign database accepted")
	}
	if !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("unexpected error: %v", e)
	}
	db, e = sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = db.Close() }()
	if e = db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); e != nil || mode != "wal" {
		t.Fatalf("foreign journal changed: %s %v", mode, e)
	}
	var value string
	if e = db.QueryRow(`SELECT value FROM foreign_data`).Scan(&value); e != nil || value != "owned" {
		t.Fatalf("foreign data changed: %s %v", value, e)
	}
}
