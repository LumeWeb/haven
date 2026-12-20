//go:build cgo

package host

import (
	"context"
	"net/http"
	"testing"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestPLCPublisherRefusesInvalidPublicationBeforeOutboundHTTP(t *testing.T) {
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	calls := 0
	client := &http.Client{Transport: roundTrip(func(*http.Request) (*http.Response, error) { calls++; return nil, nil })}
	publisher, err := NewPLCPublisher(did, "https://plc.example.com", client)
	if err != nil {
		t.Fatal(err)
	}
	if err = publisher.PublishPLC(context.Background(), plc.PLCPublication{}); err == nil || calls != 0 {
		t.Fatalf("unbound publication reached directory: %v calls=%d", err, calls)
	}
	for _, origin := range []string{"http://plc.example.com", "https://127.0.0.1", "https://plc.test", "https://plc.example.com/other"} {
		if _, err = NewPLCPublisher(did, origin, client); err == nil {
			t.Errorf("unsafe publisher origin accepted: %s", origin)
		}
	}
}
