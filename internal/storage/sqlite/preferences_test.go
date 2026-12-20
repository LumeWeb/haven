//go:build cgo

package sqlite

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func TestPrivatePreferencesReopenAndDoNotChangeSignedHead(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	actor, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID("did:example:alice")
	commit, root := testCID(t, "accepted-commit"), testCID(t, "accepted-root")
	initial := core.Snapshot{DID: did, Head: core.Head{Commit: commit, Data: root, Rev: "3jqfcqzm3fo2j"}, Records: map[string]cid.Cid{}}
	if err = actor.Accept(ctx, cid.Undef, initial, core.Intent{Commit: commit}, core.RequestToken{ID: "genesis"}); err != nil {
		t.Fatal(err)
	}
	prefs, err := NewPreferenceStore(actor, did)
	if err != nil {
		t.Fatal(err)
	}
	input := []json.RawMessage{json.RawMessage(`{"$type":"app.bsky.actor.defs#adultContentPref","enabled":true,"unknown":[2,1]}`)}
	if err = prefs.Replace(ctx, did, input); err != nil {
		t.Fatal(err)
	}
	input[0][0] = '!'
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	actor, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = actor.Close() }()
	prefs, err = NewPreferenceStore(actor, did)
	if err != nil {
		t.Fatal(err)
	}
	got, err := prefs.Load(ctx, did)
	if err != nil || len(got) != 1 || !bytes.Contains(got[0], []byte(`"unknown":[2,1]`)) {
		t.Fatalf("private preferences not retained: %q %v", got, err)
	}
	got[0][0] = '!'
	again, err := prefs.Load(ctx, did)
	if err != nil || !json.Valid(again[0]) {
		t.Fatalf("read aliased private bytes: %q %v", again, err)
	}
	if _, err = prefs.Load(ctx, "did:example:bob"); !errors.Is(err, core.ErrConflict) {
		t.Fatalf("foreign actor read preferences: %v", err)
	}
	if err = prefs.Replace(ctx, did, nil); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("nil replacement accepted: %v", err)
	}
	s, err := actor.Current(ctx)
	if err != nil || s.Head != initial.Head || len(s.Records) != 0 {
		t.Fatalf("private preferences changed actor state: %+v %v", s, err)
	}
}
