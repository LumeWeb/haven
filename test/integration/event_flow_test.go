//go:build cgo

package integration_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	stream "go.lumeweb.com/hearth/stream"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/repo"
	wire "github.com/gobwas/ws"
	"github.com/gobwas/ws/wsutil"
	cbg "github.com/whyrusleeping/cbor-gen"
	"go.lumeweb.com/hearth/core"
	streamwebsocket "go.lumeweb.com/hearth/transport/websocket"
)

type openStreamPolicy struct{}

func (openStreamPolicy) AuthorizeSubscribe(context.Context, core.Principal) error { return nil }

func TestDurableAcceptedEventFramesReplayAcrossIndependentReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	key := testKey(t)
	open := func() (*core.Repository, *sqlite.Authority, *sqlite.EventLog) {
		fixture := openTestRepository(t, ctx, dir, key)
		encoder, e := core.NewEventEncoder(fixture.repo)
		if e != nil {
			t.Fatal(e)
		}
		log, e := sqlite.OpenEventLog(ctx, filepath.Join(dir, testEventsDB), encoder)
		if e != nil {
			t.Fatal(e)
		}
		return fixture.repo, fixture.state, log
	}
	r, actor, log := open()
	initializeTestRepository(t, ctx, r)
	result, err := r.Apply(ctx, core.Mutation{ID: "post", Rev: testPostRev, Writes: []core.Write{{Action: core.CreateRecord, Path: testPostPath, Record: postRecord("indexed")}}})
	if err != nil {
		t.Fatal(err)
	}
	queued, found, err := actor.Next(ctx)
	if err != nil || !found || queued.OperationID != "genesis:"+testGenesisRev {
		t.Fatalf("genesis outbox: %+v %v", queued, err)
	}
	prior, err := log.Append(ctx, queued)
	if err != nil || prior == "" {
		t.Fatalf("simulated lost append reply: %s %v", prior, err)
	}
	publisher, err := core.NewPublisher(actor, log)
	if err != nil {
		t.Fatal(err)
	}
	published, err := publisher.PublishOne(ctx)
	if err != nil || !published.Published || published.Receipt != prior {
		t.Fatalf("idempotent replay/ack: %+v %v", published, err)
	}
	published, err = publisher.PublishOne(ctx)
	if err != nil || !published.Published {
		t.Fatalf("post publish: %+v %v", published, err)
	}
	frames, err := log.ReadAfter(ctx, 0, 100)
	if err != nil || len(frames) != 2 || frames[0].Sequence != 1 || frames[1].Sequence != 2 {
		t.Fatalf("ordered frame log: %+v %v", frames, err)
	}
	reader := bytes.NewReader(frames[1].Bytes)
	var header, body cbg.Deferred
	if err = header.UnmarshalCBOR(reader); err != nil {
		t.Fatal(err)
	}
	if err = body.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || !bytes.Contains(header.Raw, []byte("#commit")) {
		t.Fatalf("malformed frame: %v remaining=%d", err, reader.Len())
	}
	var message comatproto.SyncSubscribeRepos_Commit
	if err = message.UnmarshalCBOR(bytes.NewReader(body.Raw)); err != nil {
		t.Fatal(err)
	}
	if message.Seq != 2 || message.Commit.String() != result.Snapshot.Head.Commit.String() || len(message.Ops) != 1 {
		t.Fatalf("wrong event: %+v", message)
	}
	commit, parsed, err := repo.LoadRepoFromCAR(ctx, bytes.NewReader(message.Blocks))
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
	value, err := parsed.GetRecordCID(ctx, testPostCollection, testPostRev)
	if err != nil || value == nil || *value != result.Results[0].CID {
		t.Fatalf("independent indexed event CAR: %v %v", value, err)
	}
	if err = log.Close(); err != nil {
		t.Fatal(err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	r, actor, log = open()
	defer func() { _ = actor.Close() }()
	defer func() { _ = log.Close() }()
	latest, err := r.GetHead(ctx)
	if err != nil || latest != result.Snapshot.Head {
		t.Fatalf("reopened signed head: %+v %v", latest, err)
	}
	publisher, err = core.NewPublisher(actor, log)
	if err != nil {
		t.Fatal(err)
	}
	published, err = publisher.PublishOne(ctx)
	if err != nil || published.Published {
		t.Fatalf("drained queue published duplicate: %+v %v", published, err)
	}
	replay, err := log.ReadAfter(ctx, 1, 10)
	if err != nil || len(replay) != 1 || !bytes.Equal(replay[0].Bytes, frames[1].Bytes) {
		t.Fatalf("durable cursor replay: %+v %v", replay, err)
	}
	subscriber, err := stream.NewSubscriber(log, openStreamPolicy{}, stream.PollingEventWaiter{Interval: time.Millisecond}, 50)
	if err != nil {
		t.Fatal(err)
	}
	cursor := int64(1)
	subscription, err := subscriber.Open(ctx, core.Principal{}, &cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = subscription.Close() }()
	replayed, err := subscription.Next()
	if err != nil || replayed.Sequence != 2 || !bytes.Equal(replayed.Bytes, frames[1].Bytes) {
		t.Fatalf("subscription over reopened log: %+v %v", replayed, err)
	}
	transport, err := stream.NewEventTransport(subscriber, time.Second, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	websocketHandler, err := streamwebsocket.NewHandler(transport, func(*http.Request) (core.Principal, error) { return core.Principal{}, nil }, func(r *http.Request) bool { return r.Header.Get("Origin") == "" })
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(websocketHandler)
	defer server.Close()
	webctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	connection, buffer, _, err := wire.Dial(webctx, "ws"+strings.TrimPrefix(server.URL, "http")+"/?cursor=1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	if err = connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var input io.Reader = connection
	if buffer != nil {
		input = buffer
	}
	payload, kind, err := wsutil.ReadServerData(struct {
		io.Reader
		io.Writer
	}{input, connection})
	if err != nil || kind != wire.OpBinary || !bytes.Equal(payload, frames[1].Bytes) {
		t.Fatalf("reopened durable event over WebSocket: kind=%v err=%v", kind, err)
	}
	if err = wsutil.WriteClientMessage(connection, wire.OpClose, wire.NewCloseFrameBody(wire.StatusNormalClosure, "")); err != nil {
		t.Fatal(err)
	}
}
