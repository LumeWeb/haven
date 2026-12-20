//go:build cgo

package integration_test

import (
	"context"
	"errors"
	"testing"

	"go.lumeweb.com/hearth/core"
)

type committedAckLostReply struct {
	core.Outbox
	first bool
}

func (a *committedAckLostReply) Acknowledge(ctx context.Context, v core.QueuedIntent, r string) error {
	e := a.Outbox.Acknowledge(ctx, v, r)
	if e != nil {
		return e
	}
	if !a.first {
		a.first = true
		return errors.New("reply lost after commit")
	}
	return nil
}
func TestLostReplyAfterAckDoesNotRepublishAlreadyAcknowledgedIntent(t *testing.T) {
	ctx := context.Background()
	key := testKey(t)
	fixture := openTestRepository(t, ctx, t.TempDir(), key)
	defer func() { _ = fixture.state.Close() }()
	initializeTestRepository(t, ctx, fixture.repo)
	second, err := fixture.repo.Create(ctx, testPostCollection, testPostRev, postRecord("second"), testPostRev)
	if err != nil {
		t.Fatal(err)
	}
	sink := &retryableSink{}
	pub, err := core.NewPublisher(&committedAckLostReply{Outbox: fixture.state}, sink)
	if err != nil {
		t.Fatal(err)
	}
	result, err := pub.PublishOne(ctx)
	if err == nil || result.Published || sink.appends != 1 {
		t.Fatalf("ambiguous reply: %+v %v", result, err)
	}
	next, found, err := fixture.state.Next(ctx)
	if err != nil || !found || next.Intent.Commit != second.Head.Commit {
		t.Fatalf("ack did not advance queue: %+v %v", next, err)
	}
	result, err = pub.PublishOne(ctx)
	if err != nil || !result.Published || sink.appends != 2 {
		t.Fatalf("successor not selected: %+v %v", result, err)
	}
}
