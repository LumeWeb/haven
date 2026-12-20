//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

type fixtureFrameEncoder struct{ calls int }

func (e *fixtureFrameEncoder) Encode(_ context.Context, event core.QueuedIntent, _ time.Time) ([]byte, error) {
	e.calls++
	return []byte(event.Intent.Commit.String() + "/frame"), nil
}

func TestDurableEventLogIdempotentAppendAndCursorReopen(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "events.sqlite")
	encoder := &fixtureFrameEncoder{}
	log, err := OpenEventLog(ctx, path, encoder)
	if err != nil {
		t.Fatal(err)
	}
	one := core.QueuedIntent{DID: syntax.DID("did:example:alice"), Sequence: 1, OperationID: "genesis", Intent: core.Intent{Commit: testCID(t, "event-one")}}
	first, err := log.Append(ctx, one)
	if err != nil || first == "" || encoder.calls != 1 {
		t.Fatalf("append: %s %v calls=%d", first, err, encoder.calls)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	log, err = OpenEventLog(ctx, path, encoder)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	again, err := log.Append(ctx, one)
	if err != nil || again != first || encoder.calls != 1 {
		t.Fatalf("lost acknowledgement did not reuse durable event: %s %v calls=%d", again, err, encoder.calls)
	}
	altered := one
	altered.OperationID = "other-operation"
	if _, err = log.Append(ctx, altered); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("changed operation reused receipt: %v", err)
	}
	two := core.QueuedIntent{DID: one.DID, Sequence: 2, OperationID: "next", Intent: core.Intent{Commit: testCID(t, "event-two")}}
	if _, err = log.Append(ctx, two); err != nil {
		t.Fatal(err)
	}
	page, err := log.ReadAfter(ctx, 0, 1)
	if err != nil || len(page) != 1 || page[0].Sequence != 1 || !bytes.Contains(page[0].Bytes, []byte("/frame")) {
		t.Fatalf("first page: %+v %v", page, err)
	}
	page[0].Bytes[0] = '!'
	replay, err := log.ReadAfter(ctx, 1, 10)
	if err != nil || len(replay) != 1 || replay[0].Sequence != 2 {
		t.Fatalf("cursor replay: %+v %v", replay, err)
	}
	firstAgain, err := log.ReadAfter(ctx, 0, 10)
	if err != nil || len(firstAgain) != 2 || firstAgain[0].Bytes[0] == '!' {
		t.Fatalf("replay aliased bytes: %+v %v", firstAgain, err)
	}
	if _, err = log.ReadAfter(ctx, -1, 10); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("negative cursor accepted: %v", err)
	}
}
