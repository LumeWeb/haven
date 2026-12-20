//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"testing"

	"go.lumeweb.com/haven/internal/storage/filestore"
	"go.lumeweb.com/haven/internal/storage/memory"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

type importSigner struct{ key atcrypto.PrivateKey }

func (s importSigner) PublicKey(context.Context) (atcrypto.PublicKey, error) {
	return s.key.PublicKey()
}
func (s importSigner) Sign(_ context.Context, b []byte) ([]byte, error) { return s.key.HashAndSign(b) }

type staticImportOwner struct{}

func (staticImportOwner) AuthorizeImport(_ context.Context, p core.Principal, d syntax.DID) error {
	if p.Subject != d || p.Proof != "owner" {
		return core.ErrDenied
	}
	return nil
}

type staticImportKey struct{ key atcrypto.PublicKey }

func (s staticImportKey) SourceKey(context.Context, core.Principal, syntax.DID, core.Head, []byte) (atcrypto.PublicKey, error) {
	return s.key, nil
}
func TestImportAcceptanceReopensAsOneInactiveActorTransaction(t *testing.T) {
	ctx := context.Background()
	actorDID := syntax.DID("did:example:alice")
	oldKey, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	newKey, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	source, e := core.NewRepository(actorDID, memory.NewBlocks(), memory.NewAuthority(), importSigner{oldKey})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = source.Initialize(ctx, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	if _, e = source.Apply(ctx, core.Mutation{ID: "source-post", Rev: "3jqfcqzm3fo2k", Writes: []core.Write{{Action: core.CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: []byte(`{"$type":"app.bsky.feed.post","text":"retained"}`)}}}); e != nil {
		t.Fatal(e)
	}
	carBytes, e := source.Export(ctx)
	if e != nil {
		t.Fatal(e)
	}
	pub, e := oldKey.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	actorPath := filepath.Join(dir, "actor.sqlite")
	blocksPath := filepath.Join(dir, "blocks")
	actor, e := Open(ctx, actorPath)
	if e != nil {
		t.Fatal(e)
	}
	blocks, e := filestore.Open(blocksPath)
	if e != nil {
		t.Fatal(e)
	}
	dest, e := core.NewRepository(actorDID, blocks, actor, importSigner{newKey})
	if e != nil {
		t.Fatal(e)
	}
	genesis, e := dest.InitializePrepared(ctx, "3jqfcqzm3fo2j")
	if e != nil {
		t.Fatal(e)
	}
	service, e := core.NewImportService(dest, staticImportOwner{}, staticImportKey{pub})
	if e != nil {
		t.Fatal(e)
	}
	input := core.ImportInput{ID: "import-once", ExpectedHead: genesis.Head.Commit, ContentLength: int64(len(carBytes)), CAR: bytes.NewReader(carBytes)}
	principal := core.Principal{Subject: actorDID, Proof: "owner"}
	if _, e = service.Import(ctx, principal, input); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("unadmitted import accepted: %v", e)
	}
	newPub, e := newKey.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	pin := PreparedSourceEvidence{Actor: actorDID, Handle: "alice.example.com", SourceEndpoint: "https://old.example.com", SourceKey: pub.DIDKey(), DestinationKey: newPub.DIDKey(), PreparedHead: genesis.Head.Commit, ProofID: "fixture-source-auth", ProofHash: sha256.Sum256([]byte("synthetic proof")), DocumentHash: sha256.Sum256([]byte("synthetic document"))}
	if e = actor.StorePreparedSource(ctx, pin); e != nil {
		t.Fatal(e)
	}
	if e = actor.AuthorizePreparedSubmission(ctx, actorDID, genesis.Head); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("prepared genesis without import may submit PLC: %v", e)
	}
	input.CAR = bytes.NewReader(carBytes)
	accepted, e := service.Import(ctx, principal, input)
	if e != nil {
		t.Fatalf("inactive import refused: %v", e)
	}
	if accepted.SourceKey != pub.DIDKey() || accepted.Validate() != nil {
		t.Fatalf("source key provenance absent from receipt: %+v", accepted)
	}
	if e = actor.AuthorizePreparedSubmission(ctx, actorDID, accepted.Snapshot.Head); e != nil {
		t.Fatalf("signed accepted import not eligible: %v", e)
	}
	if e = actor.AuthorizePreparedSubmission(ctx, "did:example:foreign", accepted.Snapshot.Head); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("foreign actor eligible: %v", e)
	}
	if e = actor.AuthorizePreparedSubmission(ctx, actorDID, genesis.Head); !errors.Is(e, core.ErrDenied) {
		t.Fatalf("stale head eligible: %v", e)
	}
	forged := accepted.Clone()
	forged.SourceKey = newPub.DIDKey()
	if forged.Validate() == nil {
		t.Fatal("destination key substituted for stored source provenance")
	}
	if accepted.Snapshot.Head.Data != accepted.Source.Data || accepted.Snapshot.Head.Commit == accepted.Source.Commit {
		t.Fatalf("source commit improperly installed: %+v", accepted)
	}
	if e = actor.Close(); e != nil {
		t.Fatal(e)
	}
	actor, e = Open(ctx, actorPath)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = actor.Close() }()
	blocks, e = filestore.Open(blocksPath)
	if e != nil {
		t.Fatal(e)
	}
	dest, e = core.NewRepository(actorDID, blocks, actor, importSigner{newKey})
	if e != nil {
		t.Fatal(e)
	}
	view, e := dest.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2k")
	if e != nil || view.Path == "" {
		t.Fatalf("reopened imported record missing: %+v %v", view, e)
	}
	phase, e := actor.Status(ctx)
	if e != nil || phase != core.AccountPrepared {
		t.Fatalf("import activated actor: %s %v", phase, e)
	}
	found, e := actor.AcceptedImport(ctx, "import-once")
	if e != nil || found.Source != accepted.Source || found.Token != accepted.Token {
		t.Fatalf("reopened import receipt diverged: %+v %v", found, e)
	}
	if e = actor.AuthorizePreparedSubmission(ctx, actorDID, accepted.Snapshot.Head); e != nil {
		t.Fatalf("reopened accepted import ineligible: %v", e)
	}
	service, e = core.NewImportService(dest, staticImportOwner{}, staticImportKey{pub})
	if e != nil {
		t.Fatal(e)
	}
	input.CAR = bytes.NewReader(carBytes)
	replay, e := service.Import(ctx, principal, input)
	if e != nil || replay.Snapshot.Head != accepted.Snapshot.Head {
		t.Fatalf("reopened exact retry diverged: %+v %v", replay, e)
	}
	input.ID = "stale-import"
	input.CAR = bytes.NewReader(carBytes)
	if _, e = service.Import(ctx, principal, input); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("stale import changed actor: %v", e)
	}
	if e = actor.Transition(ctx, core.AccountPrepared, core.AccountActive); !errors.Is(e, core.ErrInvalid) {
		t.Fatalf("generic transition activated prepared actor: %v", e)
	}
	input.ID = "second-import"
	input.ExpectedHead = accepted.Snapshot.Head.Commit
	input.CAR = bytes.NewReader(carBytes)
	if _, e = service.Import(ctx, principal, input); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("second destructive import accepted: %v", e)
	}
	if _, e = actor.AcceptedImport(ctx, "second-import"); !errors.Is(e, core.ErrNotFound) {
		t.Fatalf("denied import left receipt: %v", e)
	}
	input.ID = "import-once"
	input.ExpectedHead = genesis.Head.Commit
	input.CAR = bytes.NewReader(carBytes)
	if replay, e = service.Import(ctx, principal, input); e != nil || replay.Token != accepted.Token {
		t.Fatalf("activated exact receipt no longer recoverable: %+v %v", replay, e)
	}
	nextRev := syntax.NewTIDFromInteger(accepted.Snapshot.Head.Rev.Integer() + 1)
	if _, e = dest.Apply(ctx, core.Mutation{ID: "import-once", Rev: nextRev}); !errors.Is(e, core.ErrConflict) {
		t.Fatalf("normal write reused import receipt id: %v", e)
	}
}
