//go:build cgo

package host

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"

	"go.lumeweb.com/hearth/core"
)

type plcFakeConsole struct {
	frames  []string
	issued  string
	answers int
	closed  bool
}

func (c *plcFakeConsole) Exchange(_ context.Context, frame string, challenge func() (string, error)) (string, error) {
	c.frames = append(c.frames, frame)
	if challenge == nil {
		prefix := "Token (private): "
		pos := strings.Index(frame, prefix)
		if pos < 0 {
			return "", errors.New("private token not delivered")
		}
		c.issued = strings.Fields(frame[pos+len(prefix):])[0]
		return "", nil
	}
	code, err := challenge()
	if err != nil {
		return "", err
	}
	c.answers++
	return "approve " + code, nil
}
func (c *plcFakeConsole) Close() error { c.closed = true; return nil }
func TestOperatorPLCConfirmationIssuesPrivateSingleUseCandidateGrant(t *testing.T) {
	did, _, id, _ := plcHostFixture(t)
	console := &plcFakeConsole{}
	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	confirmation, err := newOperatorPLCConfirmation(did, console, func() time.Time { return now }, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = confirmation.Close() }()
	owner := core.Principal{Subject: did, Proof: "live-owner"}
	state := core.Snapshot{DID: did, Head: core.Head{Commit: id}}
	if err = confirmation.RequestPLCConfirmation(context.Background(), owner, state); err != nil || len(console.frames) != 1 {
		t.Fatalf("private issue failed: %v", err)
	}
	secret, err := base64.RawURLEncoding.DecodeString(console.issued)
	if err != nil || len(secret) != 32 {
		t.Fatal("secret not random-token shaped")
	}
	if err = confirmation.RequestPLCConfirmation(context.Background(), owner, state); err == nil {
		t.Fatal("confirmation overwritten without waiting")
	}
	if err = confirmation.ConsumePLCConfirmation(context.Background(), owner, state, "wrong-token", plc.PLCCandidate{}); err == nil {
		t.Fatal("wrong token accepted")
	}
	if err = confirmation.ConsumePLCConfirmation(context.Background(), core.Principal{Subject: did, Proof: "other-grant"}, state, console.issued, plc.PLCCandidate{}); err == nil {
		t.Fatal("other session consumed issued token")
	}
	if err = confirmation.ConsumePLCConfirmation(context.Background(), owner, state, console.issued, plc.PLCCandidate{}); err == nil {
		t.Fatal("zero candidate accepted")
	}
	if err = confirmation.ConsumePLCConfirmation(context.Background(), owner, state, console.issued, plc.PLCCandidate{}); err == nil {
		t.Fatal("burned code reused")
	}
	if len(console.frames) != 1 || console.answers != 0 {
		t.Fatal("unvalidated candidate reached operator console")
	}
	if err = confirmation.Close(); err != nil || !console.closed {
		t.Fatalf("console not closed: %v", err)
	}
	if err = confirmation.RequestPLCConfirmation(context.Background(), owner, state); err == nil {
		t.Fatal("closed confirmation reissued")
	}
}

type plcInMemoryCurrent struct{ value plc.PLCCurrent }

func (c plcInMemoryCurrent) CurrentPLC(context.Context, syntax.DID) (plc.PLCCurrent, error) {
	return c.value, nil
}

type plcOwnedRotation struct{ key *atcrypto.PrivateKeyK256 }

func (r plcOwnedRotation) PLCPublicKey(context.Context) (string, error) {
	pub, err := r.key.PublicKey()
	if err != nil {
		return "", err
	}
	return pub.DIDKey(), nil
}
func (r plcOwnedRotation) SignPLCBytes(_ context.Context, data []byte) ([]byte, error) {
	return r.key.HashAndSign(data)
}
func TestOperatorPLCConfirmationApprovesExactSignedCandidateOnly(t *testing.T) {
	did, raw, id, rotation := plcHostFixture(t)
	console := &plcFakeConsole{}
	confirm, err := newOperatorPLCConfirmation(did, console, time.Now, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = confirm.Close() }()
	actor := plcNetworkActor{snapshot: core.Snapshot{DID: did, Head: core.Head{Commit: id, Data: id, Rev: "3jqfcqzm3fo2j"}}}
	current := plcInMemoryCurrent{value: plc.PLCCurrent{DID: did, CID: id, Operation: raw}}
	service, err := plc.NewPLCService(did, actor, current, plcOwnedRotation{rotation}, plcNetworkOwner{}, confirm)
	if err != nil {
		t.Fatal(err)
	}
	owner := core.Principal{Subject: did, Proof: "owner"}
	if err = service.RequestPLCSignature(t.Context(), owner); err != nil {
		t.Fatal(err)
	}
	patch := json.RawMessage(`{"token":"` + console.issued + `","services":{"atproto_pds":{"type":"AtprotoPersonalDataServer","endpoint":"https://new-pds.example.com"}}}`)
	signed, err := service.SignPLC(t.Context(), owner, patch)
	if err != nil || console.answers != 1 || len(console.frames) != 2 || strings.Contains(console.frames[1], console.issued) || !strings.Contains(console.frames[1], "new-pds.example.com") {
		t.Fatalf("exact candidate not independently approved: %v frames=%d approvals=%d", err, len(console.frames), console.answers)
	}
	if _, err = plc.PLCOperationCID(signed); err != nil {
		t.Fatalf("approved output not signed PLC: %v", err)
	}
	if _, err = service.SignPLC(t.Context(), owner, patch); err == nil || console.answers != 1 {
		t.Fatal("consumed operator code reused")
	}
}
