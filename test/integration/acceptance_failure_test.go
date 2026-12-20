//go:build cgo

package integration_test

import (
	"context"
	"errors"
	"testing"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

type rejectAcceptance struct{ *sqlite.Authority }

func (rejectAcceptance) Accept(context.Context, cid.Cid, core.Snapshot, core.Intent, core.RequestToken) error {
	return core.ErrConflict
}
func (rejectAcceptance) AcceptDelta(context.Context, cid.Cid, core.Snapshot, core.Intent, core.RequestToken) error {
	return core.ErrConflict
}
func TestFailedActorAcceptanceLeavesOnlyUnreachableImmutableBytes(t *testing.T) {
	ctx := context.Background()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, t.TempDir(), key)
	before := initializeTestRepository(t, ctx, fixture.repo)
	denied := newTestRepository(t, ctx, fixture.blocks, rejectAcceptance{fixture.state}, key)
	_, err := denied.Create(ctx, testPostCollection, testPostRev, postRecord("not accepted"), testPostRev)
	if !errors.Is(err, core.ErrConflict) {
		t.Fatalf("expected acceptance failure after block writes: %v", err)
	}
	if err = fixture.state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestAuthority(t, ctx, fixture.path)
	defer func() { _ = reopened.Close() }()
	repo := newTestRepository(t, ctx, fixture.blocks, reopened, key)
	head, err := repo.Head(ctx)
	if err != nil || head != before.Head {
		t.Fatalf("unaccepted head visible after reopen: %v", err)
	}
	only, found, err := reopened.Next(ctx)
	if err != nil || !found || only.Intent.Commit != before.Head.Commit {
		t.Fatalf("accepted initial intent missing: %v", err)
	}
	if err = reopened.Acknowledge(ctx, only, testReceipt); err != nil {
		t.Fatal(err)
	}
	_, found, err = reopened.Next(ctx)
	if err != nil || found {
		t.Fatalf("unaccepted intent visible after reopen: %v", err)
	}
}
