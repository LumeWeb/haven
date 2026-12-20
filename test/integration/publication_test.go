//go:build cgo

package integration_test

import (
	"context"
	"errors"
	"testing"

	"go.lumeweb.com/hearth/core"
)

type retryableSink struct {
	receipts map[string]string
	appends  int
}

func (s *retryableSink) Append(_ context.Context, v core.QueuedIntent) (string, error) {
	s.appends++
	if s.receipts == nil {
		s.receipts = map[string]string{}
	}
	id := v.DID.String() + "/" + v.Intent.Commit.String()
	if found := s.receipts[id]; found != "" {
		return found, nil
	}
	s.receipts[id] = testReceiptA
	return testReceiptA, nil
}

type lostAck struct {
	core.Outbox
	once bool
}

func (a *lostAck) Acknowledge(ctx context.Context, v core.QueuedIntent, r string) error {
	if !a.once {
		a.once = true
		return errors.New("lost ack before commit")
	}
	return a.Outbox.Acknowledge(ctx, v, r)
}
func TestAcceptedOutboxReplaysOnceAfterReopenAndAcknowledgesIndependently(t *testing.T) {
	ctx := context.Background()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, t.TempDir(), key)
	first := initializeTestRepository(t, ctx, fixture.repo)
	second, err := fixture.repo.Create(ctx, testPostCollection, testPostRev, postRecord("outbox"), testPostRev)
	if err != nil {
		t.Fatal(err)
	}
	sink := &retryableSink{}
	unstable := &lostAck{Outbox: fixture.state}
	pub, err := core.NewPublisher(unstable, sink)
	if err != nil {
		t.Fatal(err)
	}
	result, err := pub.PublishOne(ctx)
	if err == nil || result.Published || sink.appends != 1 {
		t.Fatalf("lost first ack: %+v %v", result, err)
	}
	if err = fixture.state.Close(); err != nil {
		t.Fatal(err)
	}
	state := openTestAuthority(t, ctx, fixture.path)
	defer func() { _ = state.Close() }()
	pub, err = core.NewPublisher(state, sink)
	if err != nil {
		t.Fatal(err)
	}
	result, err = pub.PublishOne(ctx)
	if err != nil || !result.Published || sink.appends != 2 {
		t.Fatalf("replayed first: %+v %v", result, err)
	}
	next, found, err := state.Next(ctx)
	if err != nil || !found || next.Intent.Commit != second.Head.Commit || next.Sequence != 2 {
		t.Fatalf("outbox did not advance: %+v %v", next, err)
	}
	result, err = pub.PublishOne(ctx)
	if err != nil || !result.Published || sink.appends != 3 {
		t.Fatalf("published second: %+v %v", result, err)
	}
	_, found, err = state.Next(ctx)
	if err != nil || found {
		t.Fatalf("acknowledged event still pending: %v", err)
	}
	if err = state.Acknowledge(ctx, next, testReceiptA); err != nil {
		t.Fatalf("identical ack retry: %v", err)
	}
	if err = state.Acknowledge(ctx, next, testReceiptOther); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("changed ack accepted: %v", err)
	}
	repo := newTestRepository(t, ctx, fixture.blocks, state, key)
	head, err := repo.Head(ctx)
	if err != nil || head != second.Head || first.Head.Commit == head.Commit {
		t.Fatalf("publication changed repo head: %v", err)
	}
}
