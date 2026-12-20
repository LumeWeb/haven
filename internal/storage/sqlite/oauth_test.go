//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/oauth"
)

func TestOAuthStorePhysicalReopenAndSeparateAuthority(t *testing.T) {
	ctx := context.Background()
	actor := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	issuer := "https://pds.example.com"
	path := filepath.Join(t.TempDir(), "oauth.sqlite")
	store, err := OpenOAuthStore(ctx, path, actor, issuer)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return time.Unix(1000, 0) }
	a, err := oauth.New(oauth.Config{Actor: actor, Issuer: issuer, Store: store, Clock: clock, ReplayCapacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	as, err := a.Nonce(ctx, oauth.AuthorizationServer)
	if err != nil || as == "" {
		t.Fatalf("nonce %v", err)
	}
	rs, err := a.Nonce(ctx, oauth.ResourceServer)
	if err != nil || rs == "" || rs == as {
		t.Fatalf("role separation %v", err)
	}
	old, err := store.Load(ctx)
	if err != nil || old.IsAbsent() {
		t.Fatalf("authority not durable %v", err)
	}
	if _, err = OpenOAuthStore(ctx, path, actor, issuer); err == nil {
		t.Fatal("opened authority twice without inode ownership")
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); !errors.Is(err, sql.ErrConnDone) {
		t.Fatalf("used closed store: %v", err)
	}
	store, err = OpenOAuthStore(ctx, path, actor, issuer)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	b, err := oauth.New(oauth.Config{Actor: actor, Issuer: issuer, Store: store, Clock: clock, ReplayCapacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := b.Nonce(ctx, oauth.AuthorizationServer)
	if err != nil || reopened != as {
		t.Fatalf("nonce lost on physical reopen %q %v", reopened, err)
	}
	current, err := store.Load(ctx)
	if err != nil || !bytes.Equal(current.Bytes(), old.Bytes()) {
		t.Fatalf("state changed on startup: %v", err)
	}
	if err = b.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	reset, err := b.Nonce(ctx, oauth.AuthorizationServer)
	if err != nil || reset == as {
		t.Fatalf("reset did not revoke earlier nonce: %v", err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenOAuthStore(ctx, path, actor, "https://other.example.com"); !errors.Is(err, oauth.ErrCorrupt) {
		t.Fatalf("wrong issuer opened state: %v", err)
	}
	if _, err = OpenOAuthStore(ctx, path, "did:plc:other", "https://pds.example.com"); !errors.Is(err, oauth.ErrCorrupt) {
		t.Fatalf("wrong actor opened state: %v", err)
	}
}
func TestOAuthStoreCorruptionAndForeignSchemaFailClosed(t *testing.T) {
	ctx := context.Background()
	actor := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	path := filepath.Join(t.TempDir(), "oauth.sqlite")
	store, err := OpenOAuthStore(ctx, path, actor, "https://pds.example.com")
	if err != nil {
		t.Fatal(err)
	}
	p, err := oauth.New(oauth.Config{Actor: actor, Issuer: "https://pds.example.com", Store: store, ReplayCapacity: 16})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Nonce(ctx, oauth.AuthorizationServer); err != nil {
		t.Fatal(err)
	}
	if _, err = store.db.ExecContext(ctx, `UPDATE oauth_state SET data=CAST(data AS TEXT) WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); !errors.Is(err, oauth.ErrCorrupt) {
		t.Fatalf("wrong SQL type accepted: %v", err)
	}
	if err = store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = OpenOAuthStore(ctx, path, actor, "https://pds.example.com"); !errors.Is(err, oauth.ErrCorrupt) {
		t.Fatalf("corrupt state reopened: %v", err)
	}
}
