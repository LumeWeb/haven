//go:build cgo

package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func TestActorLifecycleAtomicWithAcceptedRepoAcrossPhysicalReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	s, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Status(ctx); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("unprovisioned actor status: %v", err)
	}
	first := testCID(t, "genesis")
	data := testCID(t, "data")
	initial := core.Snapshot{DID: "did:example:alice", Head: core.Head{Commit: first, Data: data, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}
	if err = s.Accept(ctx, cid.Undef, initial, core.Intent{Commit: first}, core.RequestToken{ID: "genesis"}); err != nil {
		t.Fatal(err)
	}
	if phase, e := s.Status(ctx); e != nil || phase != core.AccountActive {
		t.Fatalf("initial phase %v: %v", phase, e)
	}
	if err = s.Transition(ctx, core.AccountActive, core.AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	if err = s.Transition(ctx, core.AccountActive, core.AccountDeactivated); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("duplicate transition: %v", err)
	}
	next := initial
	next.Head = core.Head{Commit: testCID(t, "second"), Data: data, Rev: "3jqfcqzm3fo2k"}
	intent := core.Intent{Commit: next.Head.Commit, Previous: first, Since: initial.Head.Rev, PrevData: data}
	if err = s.Accept(ctx, first, next, intent, core.RequestToken{ID: "after-deactivate"}); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("inactive accepted write: %v", err)
	}
	if _, err = s.Accepted(ctx, "after-deactivate"); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("inactive wrote receipt: %v", err)
	}
	if err = s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if phase, e := s.Status(ctx); e != nil || phase != core.AccountDeactivated {
		t.Fatalf("reopened phase %v: %v", phase, e)
	}
	if err = s.Transition(ctx, core.AccountDeactivated, core.AccountActive); err != nil {
		t.Fatal(err)
	}
	if err = s.Accept(ctx, first, next, intent, core.RequestToken{ID: "after-reactivate"}); err != nil {
		t.Fatal(err)
	}
	actual, err := s.Current(ctx)
	if err != nil || actual.Head != next.Head {
		t.Fatalf("reactivated head: %+v %v", actual.Head, err)
	}
}
