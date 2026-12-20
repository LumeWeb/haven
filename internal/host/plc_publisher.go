//go:build cgo

package host

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// PLCPublisher sends only to its operator-fixed directory. Its HTTP success
// is not publication success: Hearth must reread authenticated current state.
type PLCPublisher struct {
	did    syntax.DID
	target string
	client *http.Client
	slots  chan struct{}
}

func NewPLCPublisher(did syntax.DID, origin string, client *http.Client) (*PLCPublisher, error) {
	target, err := plcTarget(did, origin)
	if err != nil {
		return nil, err
	}
	if client == nil {
		client = newPublicHTTPClient(5 * time.Second)
	}
	return &PLCPublisher{did, target, client, make(chan struct{}, 4)}, nil
}
func (p *PLCPublisher) PublishPLC(ctx context.Context, publication plc.PLCPublication) error {
	if p == nil || publication.DID() != p.did {
		return core.ErrDenied
	}
	operation := publication.Operation()
	if len(operation) == 0 || len(operation) > 32768 || !validPLCCID(publication.CID()) {
		return core.ErrInvalid
	}
	id, err := plc.PLCOperationCID(operation)
	if err != nil {
		return err
	}
	if !id.Equals(publication.CID()) {
		return core.ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	select {
	case p.slots <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.slots }()
	if err = ctx.Err(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.target, bytes.NewReader(operation))
	if err != nil {
		return core.ErrInvalid
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := p.client.Do(req)
	if resp != nil && resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if resp == nil || resp.Body == nil {
		return core.ErrInvalid
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1025))
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if len(body) > 1024 {
		return core.ErrTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return core.ErrDenied
	}
	return nil
}
