//go:build cgo

package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func TestCannotAcknowledgeSuccessorBeforeOldestIntent(t *testing.T) {
	ctx := context.Background()
	s, e := Open(ctx, filepath.Join(t.TempDir(), "actor.sqlite"))
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = s.Close() }()
	did := syntax.DID("did:example:alice")
	first := testCID(t, "first")
	root := testCID(t, "root")
	nextCID := testCID(t, "next")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}
	if e = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "genesis"}); e != nil {
		t.Fatal(e)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := core.Snapshot{DID: did, Head: core.Head{Commit: nextCID, Data: root, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: root}}
	event := core.Intent{Commit: nextCID, Previous: first, Since: initial.Head.Rev, PrevData: root, Operations: []core.RecordChange{{Path: path, After: root}}}
	if e = s.Accept(ctx, first, next, event, core.RequestToken{ID: "write"}); e != nil {
		t.Fatal(e)
	}
	successor := core.QueuedIntent{DID: did, Sequence: 2, OperationID: "write", Intent: event}
	if e = s.Acknowledge(ctx, successor, "receipt-next"); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("skipped first intent: %v", e)
	}
	oldest, found, e := s.Next(ctx)
	if e != nil || !found || oldest.Sequence != 1 || oldest.Intent.Commit != first || oldest.OperationID != "genesis" {
		t.Fatalf("oldest not retained with operation receipt: %+v %v", oldest, e)
	}
	wrong := oldest
	wrong.OperationID = "unrelated-operation"
	if e = s.Acknowledge(ctx, wrong, "receipt-wrong"); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("wrong operation acknowledged: %v", e)
	}
	if e = s.Acknowledge(ctx, oldest, "receipt-first"); e != nil {
		t.Fatal(e)
	}
	if e = s.Acknowledge(ctx, oldest, "receipt-first"); e != nil {
		t.Fatalf("same receipt retry: %v", e)
	}
	if e = s.Acknowledge(ctx, oldest, "changed"); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("changed receipt retry: %v", e)
	}
	current, found, e := s.Next(ctx)
	if e != nil || !found || current.Sequence != 2 {
		t.Fatalf("next event: %+v %v", current, e)
	}
	head, e := s.Current(ctx)
	if e != nil || head.Head != next.Head {
		t.Fatalf("ack mutated head: %v", e)
	}
}
