//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/repo"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func TestPhysicalReopenPreservesSignedRepoAndEventIntent(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, dir, key)
	initial := initializeTestRepository(t, ctx, fixture.repo)
	accepted, err := fixture.repo.Create(ctx, testPostCollection, testPostRev, postRecord("owned data"), testPostRev)
	if err != nil {
		t.Fatal(err)
	}
	if accepted.Head.Commit == initial.Head.Commit {
		t.Fatal("head did not advance")
	}
	firstEvent, found, err := fixture.state.Next(ctx)
	if err != nil || !found || firstEvent.Intent.Commit != initial.Head.Commit {
		t.Fatalf("initial intent not accepted with head: %v", err)
	}
	if err = fixture.state.Close(); err != nil {
		t.Fatal(err)
	}
	// Recreate independent handles from physical paths; neither Go object survives.
	reopened := openTestRepository(t, ctx, dir, key)
	defer func() { _ = reopened.state.Close() }()
	p := reopened.repo
	head, err := p.Head(ctx)
	if err != nil || head != accepted.Head {
		t.Fatalf("head after physical reopen: %v", err)
	}
	firstEvent, found, err = reopened.state.Next(ctx)
	if err != nil || !found || firstEvent.Intent.Commit != initial.Head.Commit {
		t.Fatalf("initial event after reopen: %v", err)
	}
	if err = reopened.state.Acknowledge(ctx, firstEvent, testReceipt); err != nil {
		t.Fatal(err)
	}
	secondEvent, found, err := reopened.state.Next(ctx)
	if err != nil || !found || secondEvent.Intent.Commit != head.Commit || secondEvent.Sequence <= firstEvent.Sequence {
		t.Fatalf("record event after reopen: %v", err)
	}
	car, err := p.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commit, parsed, err := repo.LoadRepoFromCAR(ctx, bytes.NewReader(car))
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
	selected, err := p.GetRecord(ctx, testPostPath)
	if err != nil || selected.CID != accepted.Records[selected.Path] || !bytes.Contains(selected.JSON, []byte(`"owned data"`)) {
		t.Fatalf("reopened selected read: %+v %v", selected, err)
	}
	if _, err = p.GetBlocks(ctx, []cid.Cid{selected.CID, head.Commit}); err != nil {
		t.Fatalf("reopened selected blocks: %v", err)
	}
	record, err := parsed.GetRecordCID(ctx, testPostCollection, testPostRev)
	if err != nil || record == nil || *record != accepted.Records[testPostPath] {
		t.Fatalf("reopened CAR record: %v", err)
	}
	// An invalid actor binding must not expose the existing stored head or export.
	foreign, err := core.NewRepository(testForeignDID, reopened.blocks, reopened.state, signingKey{key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = foreign.Export(ctx); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("foreign export: %v", err)
	}
}

func TestClosedAuthorityRefusesAcceptanceWithoutChangingDisk(t *testing.T) {
	ctx := context.Background()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, t.TempDir(), key)
	before := initializeTestRepository(t, ctx, fixture.repo)
	if err := fixture.state.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := fixture.repo.Create(ctx, testPostCollection, testPostRev, postRecord("orphan is not an accepted record"), testPostRev)
	if err == nil {
		t.Fatal("closed authority accepted write")
	}
	reopened := openTestAuthority(t, ctx, fixture.path)
	defer func() { _ = reopened.Close() }()
	snapshot, err := reopened.Current(ctx)
	if err != nil || snapshot.Head != before.Head || len(snapshot.Records) != 0 {
		t.Fatalf("closed authority changed disk: %v", err)
	}
	only, found, err := reopened.Next(ctx)
	if err != nil || !found || only.Intent.Commit != before.Head.Commit {
		t.Fatalf("initial event missing: %v", err)
	}
	if err = reopened.Acknowledge(ctx, only, testReceipt); err != nil {
		t.Fatal(err)
	}
	_, found, err = reopened.Next(ctx)
	if err != nil || found {
		t.Fatalf("closed authority wrote another intent: %v", err)
	}
}
