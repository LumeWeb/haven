//go:build cgo

package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func testCID(t *testing.T, value string) cid.Cid {
	t.Helper()
	c, e := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum([]byte(value))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func TestStaleAcceptanceDoesNotAdvanceHeadOrAppendIntent(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	first := testCID(t, "first")
	root := testCID(t, "root")
	did := syntax.DID("did:example:alice")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}
	if e = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "genesis"}); e != nil {
		t.Fatal(e)
	}
	newer := testCID(t, "next")
	next := core.Snapshot{DID: did, Head: core.Head{Commit: newer, Data: root, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{"app.bsky.feed.post/3jqfcqzm3fo2k": root}}
	event := core.Intent{Commit: newer, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", After: root}}}
	if e = s.Accept(ctx, first, next, event, core.RequestToken{ID: "write"}); e != nil {
		t.Fatal(e)
	}
	if e = s.Accept(ctx, first, next, event, core.RequestToken{ID: "stale"}); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("stale acceptance: %v", e)
	}
	if _, e = s.Accepted(ctx, "stale"); !errors.Is(e, core.ErrNotFound) {
		t.Fatalf("stale acceptance stored a receipt: %v", e)
	}
	original, e := s.Accepted(ctx, "write")
	if e != nil || original.Snapshot.Head != next.Head {
		t.Fatalf("accepted receipt missing: %+v %v", original, e)
	}
	actual, e := s.Current(ctx)
	if e != nil || actual.Head != next.Head {
		t.Fatalf("unexpected head: %v", e)
	}
	firstEvent, found, e := s.Next(ctx)
	if e != nil || !found || firstEvent.Intent.Commit != first {
		t.Fatalf("initial event missing: %v", e)
	}
	if e = s.Acknowledge(ctx, firstEvent, "first-receipt"); e != nil {
		t.Fatal(e)
	}
	secondEvent, found, e := s.Next(ctx)
	if e != nil || !found || secondEvent.Intent.Commit != newer {
		t.Fatalf("second event missing: %v", e)
	}
	if e = s.Acknowledge(ctx, secondEvent, "second-receipt"); e != nil {
		t.Fatal(e)
	}
	_, found, e = s.Next(ctx)
	if e != nil || found {
		t.Fatalf("stale acceptance appended an event: %v", e)
	}
}
func TestSameFileHasSingleOwner(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	first, e := Open(ctx, path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = first.Close() }()
	second, e := Open(ctx, path)
	if e == nil {
		_ = second.Close()
		t.Fatal("concurrent authority owner accepted")
	}
}

func TestAcceptanceRejectsSnapshotWithUnreportedRecord(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	first, root, second, nextRoot := testCID(t, "u-first"), testCID(t, "u-root"), testCID(t, "u-second"), testCID(t, "u-next-root")
	did := syntax.DID("did:example:alice")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	if e = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "unreported-genesis"}); e != nil {
		t.Fatal(e)
	}
	a, b := testCID(t, "u-a"), testCID(t, "u-b")
	next := core.Snapshot{DID: did, Head: core.Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{
		"app.bsky.feed.post/3jqfcqzm3fo2k": a,
		"app.bsky.feed.post/3jqfcqzm3fo2l": b,
	}}
	intent := core.Intent{Commit: second, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", After: a}}}
	if e = s.Accept(ctx, first, next, intent, core.RequestToken{ID: "unreported-write"}); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("unreported record accepted: %v", e)
	}
}

func TestAcceptanceRejectsFabricatedBefore(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	first, root, second, nextRoot, third, thirdRoot := testCID(t, "f-first"), testCID(t, "f-root"), testCID(t, "f-second"), testCID(t, "f-next-root"), testCID(t, "f-third"), testCID(t, "f-third-root")
	did := syntax.DID("did:example:alice")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	if e = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "fabricated-genesis"}); e != nil {
		t.Fatal(e)
	}
	actual := testCID(t, "f-actual")
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := core.Snapshot{DID: did, Head: core.Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: actual}}
	intent := core.Intent{Commit: second, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: path, After: actual}}}
	if e = s.Accept(ctx, first, next, intent, core.RequestToken{ID: "fabricated-create"}); e != nil {
		t.Fatal(e)
	}
	claimed := testCID(t, "f-claimed")
	deleted := core.Snapshot{DID: did, Head: core.Head{Commit: third, Data: thirdRoot, Rev: "3jqfcqzm3fo2l"}, Records: map[string]cid.Cid{}}
	remove := core.Intent{Commit: third, Previous: second, Since: next.Head.Rev, PrevData: nextRoot, Operations: []core.RecordChange{{Path: path, Before: claimed}}}
	if e = s.Accept(ctx, second, deleted, remove, core.RequestToken{ID: "fabricated-delete"}); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("fabricated Before accepted: %v", e)
	}
}

func TestAcceptanceRejectsCountPreservingUntouchedSwap(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	first, root, second, nextRoot := testCID(t, "d-first"), testCID(t, "d-root"), testCID(t, "d-second"), testCID(t, "d-next-root")
	did := syntax.DID("did:example:alice")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	if e = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "digest-genesis"}); e != nil {
		t.Fatal(e)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	oldCID := testCID(t, "d-old")
	create := core.Snapshot{DID: did, Head: core.Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: oldCID}}
	createIntent := core.Intent{Commit: second, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: path, After: oldCID}}}
	if e = s.Accept(ctx, first, create, createIntent, core.RequestToken{ID: "digest-create"}); e != nil {
		t.Fatal(e)
	}
	third, thirdRoot := testCID(t, "d-third"), testCID(t, "d-third-root")
	newCID := testCID(t, "d-new")
	swapped := core.Snapshot{DID: did, Head: core.Head{Commit: third, Data: thirdRoot, Rev: "3jqfcqzm3fo2l"}, Records: map[string]cid.Cid{path: newCID}}
	noOps := core.Intent{Commit: third, Previous: second, Since: create.Head.Rev, PrevData: nextRoot}
	if e = s.Accept(ctx, second, swapped, noOps, core.RequestToken{ID: "digest-swap"}); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("count-preserving untouched swap accepted: %v", e)
	}
}
