package catalog

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

func TestEmbeddedSocialProfileValidatesSupportedRecordsAndRejectsUnknown(t *testing.T) {
	v, err := Social()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, test := range []struct {
		collection syntax.NSID
		key        syntax.RecordKey
		record     map[string]any
	}{
		{"app.bsky.feed.post", "3jqfcqzm3fo2k", map[string]any{"$type": "app.bsky.feed.post", "text": "hello", "createdAt": "2026-01-01T00:00:00Z"}},
		{"app.bsky.actor.profile", "self", map[string]any{"$type": "app.bsky.actor.profile", "displayName": "Alice"}},
		{"app.bsky.graph.follow", "3jqfcqzm3fo2k", map[string]any{"$type": "app.bsky.graph.follow", "subject": "did:plc:example", "createdAt": "2026-01-01T00:00:00Z"}},
	} {
		if err = v.ValidateRecord(ctx, test.collection, test.key, test.record); err != nil {
			t.Fatalf("%s: %v", test.collection, err)
		}
	}
	if err = v.ValidateRecord(ctx, "app.bsky.feed.post", "not-a-tid", map[string]any{"$type": "app.bsky.feed.post", "text": "hello", "createdAt": "2026-01-01T00:00:00Z"}); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("invalid TID: %v", err)
	}
	if err = v.ValidateRecord(ctx, "app.bsky.unsupported.unknown", "3jqfcqzm3fo2k", map[string]any{"$type": "app.bsky.unsupported.unknown"}); !errors.Is(err, core.ErrSchemaUnknown) {
		t.Fatalf("unknown schema: %v", err)
	}
}
