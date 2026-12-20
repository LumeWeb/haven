//go:build cgo

package host

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// PLCConsole is independent operator custody. Exchange writes its frame before
// invoking challenge; nil challenge means issuance only. It must honor context
// cancellation and restore the terminal before returning.
type PLCConsole interface {
	Exchange(context.Context, string, func() (string, error)) (string, error)
	Close() error
}
type plcIssuance struct {
	digest     [32]byte
	principal  core.Principal
	did        syntax.DID
	head       core.Head
	expires    time.Time
	generation uint64
}
type operatorPLCConfirmation struct {
	mu           sync.Mutex
	did          syntax.DID
	console      PLCConsole
	now          func() time.Time
	random       io.Reader
	lifetime     context.Context
	cancel       context.CancelFunc
	closed, busy bool
	slot         *plcIssuance
	next         time.Time
	generation   uint64
	once         sync.Once
	closeErr     error
}

var plcTerminalExchange atomic.Bool

func newOperatorPLCConfirmation(did syntax.DID, console PLCConsole, now func() time.Time, random io.Reader) (*operatorPLCConfirmation, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || did.Method() != "plc" || console == nil || now == nil {
		return nil, core.ErrInvalid
	}
	if random == nil {
		random = rand.Reader
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &operatorPLCConfirmation{did: did, console: console, now: now, random: random, lifetime: ctx, cancel: cancel}, nil
}
func (o *operatorPLCConfirmation) binding(p core.Principal, state core.Snapshot) bool {
	return p.Subject == o.did && p.Proof != "" && state.DID == o.did && state.Head.Commit.Defined()
}
func (o *operatorPLCConfirmation) begin() error {
	if !o.mu.TryLock() {
		return core.ErrConflict
	}
	defer o.mu.Unlock()
	if o.closed || o.busy || !plcTerminalExchange.CompareAndSwap(false, true) {
		return core.ErrConflict
	}
	o.busy = true
	return nil
}
func (o *operatorPLCConfirmation) end() {
	o.mu.Lock()
	o.busy = false
	o.mu.Unlock()
	plcTerminalExchange.Store(false)
}
func (o *operatorPLCConfirmation) exchange(parent context.Context, limit time.Duration, frame string, challenge func() (string, error)) (string, error) {
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()
	stop := context.AfterFunc(o.lifetime, cancel)
	defer stop()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	answer, err := o.console.Exchange(ctx, frame, challenge)
	if canceled := ctx.Err(); canceled != nil {
		return "", canceled
	}
	if err != nil {
		return "", core.ErrDenied
	}
	return answer, nil
}
func (o *operatorPLCConfirmation) RequestPLCConfirmation(ctx context.Context, p core.Principal, state core.Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if o == nil || !o.binding(p, state) {
		return core.ErrDenied
	}
	if err := o.begin(); err != nil {
		return err
	}
	defer o.end()
	now := o.now()
	o.mu.Lock()
	if o.slot != nil && !now.Before(o.slot.expires) {
		o.slot = nil
	}
	if o.slot != nil || now.Before(o.next) || o.generation == math.MaxUint64 {
		o.mu.Unlock()
		return core.ErrConflict
	}
	o.next = now.Add(30 * time.Second)
	o.generation++
	generation := o.generation
	o.mu.Unlock()
	var entropy [32]byte
	if _, err := io.ReadFull(o.random, entropy[:]); err != nil {
		return core.ErrDenied
	}
	token := base64.RawURLEncoding.EncodeToString(entropy[:])
	clear(entropy[:])
	digest := sha256.Sum256([]byte(token))
	if _, err := o.exchange(ctx, 10*time.Second, "PLC issuance ONLY; this token does not approve an operation.\nToken (private): "+token+"\n", nil); err != nil {
		return err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed || ctx.Err() != nil {
		return core.ErrDenied
	}
	o.slot = &plcIssuance{digest, p, state.DID, state.Head, now.Add(15 * time.Minute), generation}
	return nil
}
func operatorPLCFrame(did syntax.DID, c plc.PLCCandidate) (string, error) {
	raw, signing := c.Operation(), c.SigningBytes()
	if c.DID() != did || !c.Prev().Defined() || !c.CID().Defined() || len(raw) == 0 || len(raw) > 32768 || len(signing) == 0 || len(signing) > 32768 || !json.Valid(raw) {
		return "", core.ErrInvalid
	}
	id, err := c.CID().Prefix().Sum(signing)
	if err != nil || !id.Equals(c.CID()) {
		return "", core.ErrInvalid
	}
	var op struct {
		Type                string                     `json:"type"`
		Prev                string                     `json:"prev"`
		RotationKeys        []string                   `json:"rotationKeys"`
		AlsoKnownAs         []string                   `json:"alsoKnownAs"`
		VerificationMethods map[string]string          `json:"verificationMethods"`
		Services            map[string]json.RawMessage `json:"services"`
	}
	if json.Unmarshal(raw, &op) != nil || op.Type != "plc_operation" || op.Prev != c.Prev().String() || len(op.RotationKeys) == 0 || len(op.VerificationMethods) == 0 || len(op.Services) == 0 {
		return "", core.ErrInvalid
	}
	quote := strconv.QuoteToASCII
	fields := func(v any) string { data, _ := json.Marshal(v); return quote(string(data)) }
	frame := "PLC EXACT CANDIDATE REVIEW -- no publication is performed here.\nAll fields are ASCII-escaped JSON strings, not terminal commands.\nDID: " + quote(did.String()) + "\nPrev: " + quote(c.Prev().String()) + "\nUnsigned candidate CID (not signed publication CID): " + quote(c.CID().String()) + "\nRotation authority: " + fields(op.RotationKeys) + "\nVerification methods: " + fields(op.VerificationMethods) + "\nAKA: " + fields(op.AlsoKnownAs) + "\nServices: " + fields(op.Services) + "\nFull token-free operation: " + quote(string(raw)) + "\n"
	if len(frame) > 16*32768 {
		return "", core.ErrInvalid
	}
	return frame, nil
}
func (o *operatorPLCConfirmation) ConsumePLCConfirmation(ctx context.Context, p core.Principal, state core.Snapshot, token string, candidate plc.PLCCandidate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if o == nil || !o.binding(p, state) || len(token) != 43 {
		return core.ErrDenied
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != token {
		return core.ErrDenied
	}
	if err = o.begin(); err != nil {
		return err
	}
	defer o.end()
	digest := sha256.Sum256([]byte(token))
	now := o.now()
	o.mu.Lock()
	slot := o.slot
	if slot == nil {
		o.mu.Unlock()
		return core.ErrDenied
	}
	if !now.Before(slot.expires) || slot.did != state.DID || slot.head != state.Head {
		o.slot = nil
		o.mu.Unlock()
		return core.ErrDenied
	}
	if slot.principal != p || slot.generation != o.generation || subtle.ConstantTimeCompare(slot.digest[:], digest[:]) != 1 {
		o.mu.Unlock()
		return core.ErrDenied
	}
	o.slot = nil // burn before candidate formatting or terminal effects
	o.mu.Unlock()
	frame, err := operatorPLCFrame(o.did, candidate)
	if err != nil {
		return err
	}
	var expected string
	answer, err := o.exchange(ctx, 60*time.Second, frame, func() (string, error) {
		var entropy [10]byte
		if _, e := io.ReadFull(o.random, entropy[:]); e != nil {
			return "", e
		}
		code := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(entropy[:])
		clear(entropy[:])
		expected = "approve " + code
		return code, nil
	})
	if err != nil {
		return err
	}
	if expected == "" || answer != expected {
		return core.ErrDenied
	}
	return nil
}
func (o *operatorPLCConfirmation) Close() error {
	if o == nil {
		return nil
	}
	o.once.Do(func() {
		o.mu.Lock()
		o.closed = true
		o.slot = nil
		o.cancel()
		o.mu.Unlock()
		o.closeErr = o.console.Close()
	})
	return o.closeErr
}
