//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"

	"go.lumeweb.com/haven/internal/storage/filestore"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

type blobSchema struct{}

func (blobSchema) ValidateRecord(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error {
	return nil
}

type blobPolicy struct{}

func (blobPolicy) AuthorizeBlobUpload(_ context.Context, p core.Principal, did syntax.DID, _ string) error {
	if p.Subject != did || p.Proof != testOwnerProof {
		return core.ErrDenied
	}
	return nil
}
func (blobPolicy) AuthorizeBlobRead(context.Context, syntax.DID) error { return nil }

func TestBlobAssociationSurvivesPhysicalReopenWithoutPublishingTemporaryUploads(t *testing.T) {
	ctx := context.Background()
	did := syntax.DID(testDID)
	dir := t.TempDir()
	key := testKey(t)
	open := func() (*core.Repository, *core.Blobs, *sqlite.Authority) {
		blocks := openTestBlocks(t, dir)
		objects, e := filestore.OpenBlobs(filepath.Join(dir, "blobs"), did)
		if e != nil {
			t.Fatal(e)
		}
		actor := openTestAuthority(t, ctx, filepath.Join(dir, testActorDB))
		registry, e := sqlite.NewBlobRegistry(actor, did)
		if e != nil {
			t.Fatal(e)
		}
		repo, e := core.NewBlobRepository(did, blocks, actor, signingKey{key}, blobSchema{}, objects, registry)
		if e != nil {
			t.Fatal(e)
		}
		service, e := core.NewBlobs(did, repo, blobPolicy{})
		if e != nil {
			t.Fatal(e)
		}
		return repo, service, actor
	}
	repo, blobs, actor := open()
	initializeTestRepository(t, ctx, repo)
	png := testPNG(t)
	ref, err := blobs.Upload(ctx, core.Principal{Subject: did, Proof: testOwnerProof}, testPNGMIME, bytes.NewReader(png))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = blobs.Get(ctx, ref.CID); !errors.Is(err, core.ErrBlobUnavailable) {
		t.Fatalf("staged bytes public: %v", err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	repo, blobs, actor = open()
	firstReopen := actor
	defer func() { _ = firstReopen.Close() }()
	if _, err = blobs.Get(ctx, ref.CID); !errors.Is(err, core.ErrBlobUnavailable) {
		t.Fatalf("unreferenced bytes after reopen public: %v", err)
	}
	body := fmt.Sprintf(`{"$type":%q,"embed":{"$type":"blob","ref":{"$link":%q},"mimeType":%q,"size":%d}}`, testPostCollection, ref.CID.String(), ref.MIMEType, ref.Size)
	_, err = repo.Apply(ctx, core.Mutation{ID: "linked", Rev: testPostRev, Writes: []core.Write{{Action: core.CreateRecord, Path: testPostPath, Record: []byte(body)}}})
	if err != nil {
		t.Fatal(err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	repo, blobs, actor = open()
	secondReopen := actor
	defer func() { _ = secondReopen.Close() }()
	result, err := blobs.Get(ctx, ref.CID)
	if err != nil || result.Ref != ref || !bytes.Equal(result.Bytes, png) {
		t.Fatalf("associated blob after reopen: %+v %v", result, err)
	}
	page, err := blobs.List(ctx, core.Principal{}, false, 10, "")
	if err != nil || len(page.Items) != 1 || page.Items[0].CID != ref.CID {
		t.Fatalf("reopened blob inventory: %+v %v", page, err)
	}
	if _, err = repo.Apply(ctx, core.Mutation{ID: "unlinked", Rev: testSecondRev, Writes: []core.Write{{Action: core.DeleteRecord, Path: testPostPath}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = blobs.Get(ctx, ref.CID); !errors.Is(err, core.ErrBlobUnavailable) {
		t.Fatalf("deleted reference still public: %v", err)
	}
}
