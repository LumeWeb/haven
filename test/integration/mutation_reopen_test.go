//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/repo"
	"go.lumeweb.com/hearth/core"
)

func TestBatchUpdateDeleteReopenKeepsOneIndexedHeadAndIntent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, dir, key)
	initializeTestRepository(t, ctx, fixture.repo)
	firstPath, secondPath := testPostPath, testSecondPostPath
	firstInput := core.Mutation{ID: "create-two", Rev: testPostRev, Writes: []core.Write{
		{Action: core.CreateRecord, Path: firstPath, Record: postRecord("first")},
		{Action: core.CreateRecord, Path: secondPath, Record: postRecord("second")},
	}}
	first, err := fixture.repo.Apply(ctx, firstInput)
	if err != nil {
		t.Fatal(err)
	}
	final, err := fixture.repo.Apply(ctx, core.Mutation{ID: "replace-remove", Rev: testSecondRev, SwapCommit: first.Snapshot.Head.Commit, Writes: []core.Write{
		{Action: core.UpdateRecord, Path: firstPath, Record: postRecord("updated")},
		{Action: core.DeleteRecord, Path: secondPath},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err = fixture.state.Close(); err != nil {
		t.Fatal(err)
	}
	reopened := openTestRepository(t, ctx, dir, key)
	defer func() { _ = reopened.state.Close() }()
	p := reopened.repo
	state, err := reopened.state.Current(ctx)
	if err != nil || state.Head != final.Snapshot.Head || len(state.Records) != 1 || state.Records[firstPath] != final.Snapshot.Records[firstPath] {
		t.Fatalf("accepted index on reopen: %+v %v", state, err)
	}
	original, err := p.Apply(ctx, firstInput)
	if err != nil || original.Snapshot.Head != first.Snapshot.Head || len(original.Snapshot.Records) != 2 {
		t.Fatalf("original batch receipt after newer head and reopen: %+v %v", original, err)
	}
	conflict := firstInput
	conflict.Writes = []core.Write{{Action: core.CreateRecord, Path: firstPath, Record: postRecord("different")}}
	if _, err = p.Apply(ctx, conflict); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("changed request with accepted ID: %v", err)
	}
	for range 2 {
		entry, found, err := reopened.state.Next(ctx)
		if err != nil || !found {
			t.Fatalf("pending earlier event: %v", err)
		}
		if err = reopened.state.Acknowledge(ctx, entry, "earlier"); err != nil {
			t.Fatal(err)
		}
	}
	event, found, err := reopened.state.Next(ctx)
	if err != nil || !found || event.Intent.Previous != first.Snapshot.Head.Commit || event.Intent.Commit != state.Head.Commit || len(event.Intent.Operations) != 2 || event.Intent.Operations[0].Path != firstPath || event.Intent.Operations[1].Path != secondPath || event.Intent.Operations[1].After.Defined() {
		t.Fatalf("batch intent on reopen: %+v %v", event, err)
	}
	archive, err := p.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commit, parsed, err := repo.LoadRepoFromCAR(ctx, bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if err = commit.VerifySignature(pub); err != nil {
		t.Fatal(err)
	}
	if v, err := parsed.GetRecordCID(ctx, testPostCollection, testPostRev); err != nil || v == nil || *v != state.Records[firstPath] {
		t.Fatalf("updated record: %v", err)
	}
	if v, err := parsed.GetRecordCID(ctx, testPostCollection, testSecondRev); !errors.Is(err, repo.ErrNotFound) || v != nil {
		t.Fatalf("deleted record still signed: %v %v", v, err)
	}
}
