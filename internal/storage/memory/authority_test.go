package memory

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func acceptanceCID(t *testing.T, data string) cid.Cid {
	t.Helper()
	value, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestAuthorityKeepsAcceptedEventWhenCallerReusesOperations(t *testing.T) {
	ctx := context.Background()
	a := NewAuthority()
	first, root := acceptanceCID(t, "first"), acceptanceCID(t, "root")
	initial := core.Snapshot{DID: "did:example:alice", Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	if err := a.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "genesis"}); err != nil {
		t.Fatal(err)
	}
	second := acceptanceCID(t, "second")
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := core.Snapshot{DID: initial.DID, Head: core.Head{Commit: second, Data: root, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: root}}
	ops := []core.RecordChange{{Path: path, After: root}}
	intent := core.Intent{Commit: second, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: ops}
	if err := a.Accept(ctx, first, next, intent, core.RequestToken{ID: "write"}); err != nil {
		t.Fatal(err)
	}
	ops[0].Path = "app.bsky.feed.post/other"
	if a.events[1].Operations[0].Path != path {
		t.Fatal("caller mutation changed already accepted event")
	}
}

func TestAuthorityRejectsUnrelatedIndexRewriteWithoutChangingAcceptedState(t *testing.T) {
	ctx := context.Background()
	a := NewAuthority()
	first, root := acceptanceCID(t, "first"), acceptanceCID(t, "root")
	did := syntax.DID("did:example:alice")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}
	if err := a.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "genesis"}); err != nil {
		t.Fatal(err)
	}
	second := acceptanceCID(t, "second")
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := core.Snapshot{DID: did, Head: core.Head{Commit: second, Data: root, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: root}}
	if err := a.Accept(ctx, first, next, core.Intent{Commit: second, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: path, After: root}}}, core.RequestToken{ID: "write"}); err != nil {
		t.Fatal(err)
	}
	third := acceptanceCID(t, "third")
	changed := core.Snapshot{DID: did, Head: core.Head{Commit: third, Data: root, Rev: "3jqfcqzm3fo2l"}, Records: map[string]cid.Cid{path: third, "app.bsky.feed.post/3jqfcqzm3fo2l": root}}
	err := a.Accept(ctx, second, changed, core.Intent{Commit: third, Previous: second, Since: next.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2l", After: root}}}, core.RequestToken{ID: "bad"})
	if !errors.Is(err, core.ErrConflict) {
		t.Fatalf("unrelated index rewrite accepted: %v", err)
	}
	current, err := a.Current(ctx)
	if err != nil || current.Head.Commit != second || current.Records[path] != root || len(current.Records) != 1 || len(a.events) != 2 {
		t.Fatalf("rejected change visible: state=%+v events=%d err=%v", current, len(a.events), err)
	}
}
