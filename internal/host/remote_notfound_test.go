//go:build cgo

package host

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestPublicIdentityFetchDistinguishesNotFoundFromUpstreamFailure(t *testing.T) {
	r, err := NewRemoteIdentity("https://plc.directory")
	if err != nil {
		t.Fatal(err)
	}
	status := 404
	r.client = &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("missing")), Request: req}, nil
	})}
	if _, err = r.fetch(context.Background(), "https://plc.directory/a", 1024); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("404 not distinguished: %v", err)
	}
	status = 503
	if _, err = r.fetch(context.Background(), "https://plc.directory/a", 1024); errors.Is(err, core.ErrNotFound) || err == nil {
		t.Fatalf("upstream outage treated as no handle: %v", err)
	}
}
