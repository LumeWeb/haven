// Package memory provides disposable, non-durable adapters for exercising
// Hearth's independent immutable-content and accepted-state interfaces.
package memory

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

type Blocks struct {
	mu     sync.RWMutex
	values map[string][]byte
}

func NewBlocks() *Blocks { return &Blocks{values: map[string][]byte{}} }
func (b *Blocks) Put(ctx context.Context, c cid.Cid, data []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if !c.Defined() {
		return core.ErrInvalid
	}
	actual, e := c.Prefix().Sum(data)
	if e != nil || !actual.Equals(c) {
		return core.ErrInvalid
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.values == nil {
		return fmt.Errorf("blocks closed")
	}
	if prev, ok := b.values[c.String()]; ok && !bytes.Equal(prev, data) {
		return core.ErrConflict
	}
	b.values[c.String()] = bytes.Clone(data)
	return nil
}
func (b *Blocks) Get(ctx context.Context, c cid.Cid) ([]byte, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	data, ok := b.values[c.String()]
	if !ok {
		return nil, core.ErrNotFound
	}
	return bytes.Clone(data), nil
}

type Authority struct {
	mu       sync.RWMutex
	current  core.Snapshot
	exists   bool
	events   []core.Intent
	receipts map[string]core.Receipt
}

func NewAuthority() *Authority { return &Authority{} }
func clone(s core.Snapshot) core.Snapshot {
	out := s
	out.Records = make(map[string]cid.Cid, len(s.Records))
	for k, c := range s.Records {
		out.Records[k] = c
	}
	return out
}
func (a *Authority) Current(ctx context.Context) (core.Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return core.Snapshot{}, e
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.exists {
		return core.Snapshot{}, core.ErrNotFound
	}
	return clone(a.current), nil
}
func (a *Authority) RecordCount(ctx context.Context) (int, error) {
	if e := ctx.Err(); e != nil {
		return 0, e
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.exists {
		return 0, core.ErrNotFound
	}
	return len(a.current.Records), nil
}
func (a *Authority) CurrentHead(ctx context.Context) (core.Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return core.Snapshot{}, e
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if !a.exists {
		return core.Snapshot{}, core.ErrNotFound
	}
	return core.Snapshot{DID: a.current.DID, Head: a.current.Head}, nil
}

func (a *Authority) Accepted(ctx context.Context, id string) (core.Receipt, error) {
	if e := ctx.Err(); e != nil {
		return core.Receipt{}, e
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	value, ok := a.receipts[id]
	if !ok {
		return core.Receipt{}, core.ErrNotFound
	}
	value.Snapshot = clone(value.Snapshot)
	return value, nil
}
func (a *Authority) AcceptDelta(ctx context.Context, expected cid.Cid, next core.Snapshot, intent core.Intent, token core.RequestToken) error {
	return a.Accept(ctx, expected, next, intent, token)
}

func (a *Authority) Accept(ctx context.Context, expected cid.Cid, next core.Snapshot, intent core.Intent, token core.RequestToken) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if e := core.ValidateToken(token); e != nil {
		return e
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var before *core.Snapshot
	if a.exists {
		before = &a.current
	}
	if next.Delta {
		if e := core.ValidateAcceptanceDelta(before, expected, next, intent); e != nil {
			return e
		}
	} else if e := core.ValidateAcceptance(before, expected, next, intent); e != nil {
		return e
	}
	stored := next
	if next.Delta {
		stored = clone(a.current)
		stored.Head = next.Head
		for _, change := range intent.Operations {
			if change.After.Defined() {
				stored.Records[change.Path] = change.After
			} else {
				delete(stored.Records, change.Path)
			}
		}
		stored.Delta = false
	} else {
		stored = clone(next)
	}
	if _, exists := a.receipts[token.ID]; exists {
		return core.ErrConflict
	}
	if a.receipts == nil {
		a.receipts = make(map[string]core.Receipt)
	}
	a.current = stored
	a.events = append(a.events, intent.Clone())
	a.receipts[token.ID] = core.Receipt{Token: token, Snapshot: clone(stored)}
	a.exists = true
	return nil
}
