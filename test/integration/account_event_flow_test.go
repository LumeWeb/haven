//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	comatproto "github.com/bluesky-social/indigo/api/atproto"
	cbg "github.com/whyrusleeping/cbor-gen"
	"go.lumeweb.com/hearth/core"
)

func TestAccountTransitionsPublishOrderedFramesAfterStatusChangesAndReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	open := func() (*sqlite.Authority, *sqlite.EventLog) {
		fixture := openTestRepository(t, ctx, dir, key)
		encoder, e := core.NewEventEncoder(fixture.repo)
		if e != nil {
			t.Fatal(e)
		}
		log, e := sqlite.OpenEventLog(ctx, filepath.Join(dir, testEventsDB), encoder)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = fixture.state.Status(ctx); e == core.ErrNotFound {
			initializeTestRepository(t, ctx, fixture.repo)
		} else if e != nil {
			t.Fatal(e)
		}
		return fixture.state, log
	}
	actor, log := open()
	if err := actor.Transition(ctx, core.AccountActive, core.AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	if err := actor.Transition(ctx, core.AccountDeactivated, core.AccountActive); err != nil {
		t.Fatal(err)
	}
	publisher, err := core.NewPublisher(actor, log)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		published, e := publisher.PublishOne(ctx)
		if e != nil || !published.Published {
			t.Fatalf("publish %d: %+v %v", i, published, e)
		}
	}
	frames, err := log.ReadAfter(ctx, 0, 100)
	if err != nil || len(frames) != 3 {
		t.Fatalf("frames: %d %v", len(frames), err)
	}
	for i, want := range []bool{false, true} {
		reader := bytes.NewReader(frames[i+1].Bytes)
		var header, body cbg.Deferred
		if err = header.UnmarshalCBOR(reader); err != nil {
			t.Fatal(err)
		}
		if err = body.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || !bytes.Contains(header.Raw, []byte("#account")) {
			t.Fatalf("account header %d: %v", i, err)
		}
		var value comatproto.SyncSubscribeRepos_Account
		if err = value.UnmarshalCBOR(bytes.NewReader(body.Raw)); err != nil || value.Seq != int64(i+2) || value.Active != want || value.Did != testDID {
			t.Fatalf("account frame %d: %+v %v", i, value, err)
		}
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	actor, log = open()
	defer func() { _ = actor.Close() }()
	defer func() { _ = log.Close() }()
	phase, err := actor.Status(ctx)
	if err != nil || phase != core.AccountActive {
		t.Fatalf("reopened phase: %v %v", phase, err)
	}
	replayed, err := log.ReadAfter(ctx, 1, 100)
	if err != nil || len(replayed) != 2 || !bytes.Equal(replayed[0].Bytes, frames[1].Bytes) {
		t.Fatalf("reopened account cursor: %d %v", len(replayed), err)
	}
}
