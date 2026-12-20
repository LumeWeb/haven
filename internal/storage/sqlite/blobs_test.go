//go:build cgo

package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func TestBoundBlobRegistrationRejectsForeignActorAndCorruptReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	actor, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID("did:example:alice")
	commit, root := testCID(t, "blob-commit"), testCID(t, "blob-root")
	if err = actor.Accept(ctx, cid.Undef, core.Snapshot{DID: did, Head: core.Head{Commit: commit, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}, core.Intent{Commit: commit}, core.RequestToken{ID: "init"}); err != nil {
		t.Fatal(err)
	}
	registry, err := NewBlobRegistry(actor, did)
	if err != nil {
		t.Fatal(err)
	}
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("blob"))
	if err != nil {
		t.Fatal(err)
	}
	ref := core.BlobRef{CID: id, Size: 4, MIMEType: "image/png"}
	if err = registry.Register(ctx, did, ref); err != nil {
		t.Fatal(err)
	}
	if err = registry.Register(ctx, did, ref); err != nil {
		t.Fatalf("same metadata not idempotent: %v", err)
	}
	if _, err = actor.db.ExecContext(ctx, `UPDATE blob_registrations SET uploaded_at=0 WHERE did=? AND cid=?`, did.String(), id.String()); err != nil {
		t.Fatal(err)
	}
	if err = registry.Register(ctx, did, ref); err != nil {
		t.Fatalf("re-register legacy row: %v", err)
	}
	if at, err := registry.UploadedAt(ctx, did, id); err != nil || at.IsZero() {
		t.Fatalf("re-register did not stamp legacy upload age: %v %v", at, err)
	}
	if err = registry.Register(ctx, did, core.BlobRef{CID: id, Size: 5, MIMEType: "image/png"}); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("conflict overwrote metadata: %v", err)
	}
	if _, err = registry.Lookup(ctx, "did:example:bob", id); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("foreign actor can look up private registration: %v", err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	actor, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	registry, err = NewBlobRegistry(actor, did)
	if err != nil {
		t.Fatal(err)
	}
	got, err := registry.Lookup(ctx, did, id)
	if err != nil || got != ref {
		t.Fatalf("registration after reopen: %+v %v", got, err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`UPDATE blob_registrations SET mime='bad' WHERE cid=?`, id.String())
	if err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	actor, err = Open(ctx, path)
	if err == nil {
		_ = actor.Close()
		t.Fatal("corrupt registration accepted on reopen")
	}
	if !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("corrupt row refusal: %v", err)
	}
}

func TestBlobRegistryListUsageAndUnregister(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	actor, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = actor.Close() }()
	did := syntax.DID("did:example:alice")
	commit, root := testCID(t, "usage-commit"), testCID(t, "usage-root")
	if err = actor.Accept(ctx, cid.Undef, core.Snapshot{DID: did, Head: core.Head{Commit: commit, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}, core.Intent{Commit: commit}, core.RequestToken{ID: "usage-init"}); err != nil {
		t.Fatal(err)
	}
	registry, err := NewBlobRegistry(actor, did)
	if err != nil {
		t.Fatal(err)
	}
	first, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("first-blob"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("second-blob"))
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []core.BlobRef{{CID: first, Size: 10, MIMEType: "image/png"}, {CID: second, Size: 20, MIMEType: "image/jpeg"}} {
		if err = registry.Register(ctx, did, ref); err != nil {
			t.Fatal(err)
		}
	}
	refs, err := registry.List(ctx, did)
	if err != nil || len(refs) != 2 {
		t.Fatalf("list: %+v %v", refs, err)
	}
	seen := map[string]core.BlobRef{}
	for _, ref := range refs {
		seen[ref.CID.String()] = ref
	}
	if seen[first.String()].Size != 10 || seen[second.String()].Size != 20 {
		t.Fatalf("list content: %+v", refs)
	}
	at, err := registry.UploadedAt(ctx, did, first)
	if err != nil || at.IsZero() || time.Since(at) > time.Minute {
		t.Fatalf("uploaded at: %v %v", at, err)
	}
	count, bytes, err := registry.Usage(ctx, did)
	if err != nil || count != 2 || bytes != 30 {
		t.Fatalf("usage: count=%d bytes=%d err=%v", count, bytes, err)
	}
	if err = registry.Unregister(ctx, did, first); err != nil {
		t.Fatal(err)
	}
	if _, err = registry.Lookup(ctx, did, first); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unregister retained registration: %v", err)
	}
	count, bytes, err = registry.Usage(ctx, did)
	if err != nil || count != 1 || bytes != 20 {
		t.Fatalf("usage after unregister: count=%d bytes=%d err=%v", count, bytes, err)
	}
}
