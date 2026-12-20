//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func TestOlderExperimentalFormatIsRejectedWithoutMigration(t *testing.T) {
	for _, version := range []int{1, 10, 11, 12} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "old.sqlite")
			opened, e := Open(context.Background(), path)
			if e != nil {
				t.Fatal(e)
			}
			if e = opened.Close(); e != nil {
				t.Fatal(e)
			}
			db, e := sql.Open("sqlite3", path)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = db.Exec(fmt.Sprintf(`PRAGMA user_version=%d`, version)); e != nil {
				t.Fatal(e)
			}
			if e = db.Close(); e != nil {
				t.Fatal(e)
			}
			attempted, e := Open(context.Background(), path)
			if e == nil {
				_ = attempted.Close()
				t.Fatal("older format accepted")
			}
			if !errors.Is(e, core.ErrInvalid) {
				t.Fatalf("wrong refusal: %v", e)
			}
			db, e = sql.Open("sqlite3", path)
			if e != nil {
				t.Fatal(e)
			}
			defer func() { _ = db.Close() }()
			var storedVersion int
			if e = db.QueryRow(`PRAGMA user_version`).Scan(&storedVersion); e != nil || storedVersion != version {
				t.Fatalf("old format changed during rejection: %d %v", storedVersion, e)
			}
		})
	}
}

func TestOpenMigratesVersion14RecordSummary(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "migrate.sqlite")
	actor, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	first, root := testCID(t, "m-first"), testCID(t, "m-root")
	did := syntax.DID("did:example:alice")
	if e = actor.Accept(ctx, cid.Undef, core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}, core.Intent{Commit: first}, core.RequestToken{ID: "m-genesis"}); e != nil {
		t.Fatal(e)
	}
	second, nextRoot := testCID(t, "m-second"), testCID(t, "m-next-root")
	record := testCID(t, "m-record")
	pathKey := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := core.Snapshot{DID: did, Head: core.Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{pathKey: record}}
	intent := core.Intent{Commit: second, Previous: first, Since: "3jqfcqzm3fo2j", PrevData: root, Operations: []core.RecordChange{{Path: pathKey, After: record}}}
	if e = actor.Accept(ctx, first, next, intent, core.RequestToken{ID: "m-write"}); e != nil {
		t.Fatal(e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	for _, statement := range []string{`ALTER TABLE actor DROP COLUMN record_count`, `ALTER TABLE actor DROP COLUMN record_digest`, `ALTER TABLE actor DROP COLUMN blob_generation`, `PRAGMA user_version=14`} {
		if _, e = db.Exec(statement); e != nil {
			t.Fatal(e)
		}
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	actor, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = actor.Close() }()
	actor.mu.Lock()
	count := actor.recordCount
	actor.mu.Unlock()
	if count != 1 {
		t.Fatalf("migrated record count = %d", count)
	}
}

func TestOpenMigratesVersion15BlobGeneration(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "migrate15.sqlite")
	actor, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite3", path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`ALTER TABLE actor DROP COLUMN blob_generation`); e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(`PRAGMA user_version=15`); e != nil {
		t.Fatal(e)
	}
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	actor, e = Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = actor.Close() }()
	var version int
	if e = actor.db.QueryRow(`PRAGMA user_version`).Scan(&version); e != nil || version != 16 {
		t.Fatalf("version after migration = %d, %v", version, e)
	}
	var generation int64
	if e = actor.db.QueryRow(`SELECT blob_generation FROM actor WHERE id=1`).Scan(&generation); e != nil && !errors.Is(e, sql.ErrNoRows) {
		t.Fatal(e)
	}
}
