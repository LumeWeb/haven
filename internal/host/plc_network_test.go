//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	"go.lumeweb.com/hearth/core"
)

type plcNetworkActor struct{ snapshot core.Snapshot }

func (a plcNetworkActor) Current(context.Context) (core.Snapshot, error) { return a.snapshot, nil }
func (plcNetworkActor) Status(context.Context) (core.AccountPhase, error) {
	return core.AccountActive, nil
}

type plcNetworkKey struct {
	did  syntax.DID
	key  string
	head core.Head
}

func (r plcNetworkKey) VerifiedSigningKey(context.Context) (syntax.DID, string, core.Head, error) {
	return r.did, r.key, r.head, nil
}

type plcNetworkOwner struct{}

func (plcNetworkOwner) AuthorizeOwner(_ context.Context, p core.Principal, did syntax.DID) error {
	if p.Subject != did || p.Proof != "owner" {
		return core.ErrDenied
	}
	return nil
}
func TestPLCPublisherAndDirectoryComposeWithExactHearthSubmission(t *testing.T) {
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	repository, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotationPub, err := rotation.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	repoPub, err := repository.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	base := map[string]any{"type": "plc_operation", "rotationKeys": []string{rotationPub.DIDKey()}, "alsoKnownAs": []string{"at://alice.example.com"}, "verificationMethods": map[string]any{"atproto": repoPub.DIDKey()}, "services": map[string]any{"atproto_pds": map[string]any{"type": "AtprotoPersonalDataServer", "endpoint": "https://old-pds.example.com"}}, "prev": nil}
	sign := func(op map[string]any) (json.RawMessage, cid.Cid) {
		t.Helper()
		unsigned, err := cbor.DumpObject(op)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := rotation.HashAndSign(unsigned)
		if err != nil {
			t.Fatal(err)
		}
		copyOp := map[string]any{}
		for key, value := range op {
			copyOp[key] = value
		}
		copyOp["sig"] = base64.RawURLEncoding.EncodeToString(sig)
		raw, err := json.Marshal(copyOp)
		if err != nil {
			t.Fatal(err)
		}
		id, err := plc.PLCOperationCID(raw)
		if err != nil {
			t.Fatal(err)
		}
		return raw, id
	}
	old, oldID := sign(base)
	base["prev"] = oldID.String()
	base["services"] = map[string]any{"atproto_pds": map[string]any{"type": "AtprotoPersonalDataServer", "endpoint": "https://new-pds.example.com"}}
	candidate, wantID := sign(base)
	audit, err := json.Marshal([]map[string]any{{"did": did.String(), "cid": oldID.String(), "operation": json.RawMessage(old), "nullified": false, "createdAt": "2025-01-02T03:04:05Z"}})
	if err != nil {
		t.Fatal(err)
	}
	current := old
	posts, audits := 0, 0
	client := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		var body []byte
		switch {
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/log/last"):
			body = bytes.Clone(current)
		case req.Method == http.MethodGet && strings.HasSuffix(req.URL.Path, "/log/audit"):
			audits++
			body = audit
		case req.Method == http.MethodPost && req.URL.Path == "/"+did.String():
			posts++
			sent, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			if string(sent) != string(candidate) || req.Header.Get("Content-Type") != "application/json" || req.Header.Get("Authorization") != "" {
				t.Fatalf("unexpected PLC wire request: %s", sent)
			}
			current = bytes.Clone(sent)
			body = []byte(`{}`)
		default:
			t.Fatalf("unexpected directory route %s %s", req.Method, req.URL)
			return nil, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	directory, err := NewPLCDirectory(did, "https://plc.example.com", client)
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := NewPLCPublisher(did, "https://plc.example.com", client)
	if err != nil {
		t.Fatal(err)
	}
	head := core.Head{Commit: oldID, Data: oldID, Rev: "3jqfcqzm3fo2j"}
	actor := plcNetworkActor{snapshot: core.Snapshot{DID: did, Head: head}}
	guard := plcNetworkKey{did: did, key: repoPub.DIDKey(), head: head}
	svc, err := plc.NewPLCSubmitService(plc.PLCSubmitTarget{DID: did, Handle: "alice.example.com", Endpoint: "https://new-pds.example.com", RotationKeys: []string{rotationPub.DIDKey()}}, actor, guard, directory, publisher, plcNetworkOwner{})
	if err != nil {
		t.Fatal(err)
	}
	owner := core.Principal{Subject: did, Proof: "owner"}
	seen, err := svc.SubmitPLC(t.Context(), owner, candidate)
	if err != nil || !seen.CID.Equals(wantID) || posts != 1 {
		t.Fatalf("directory submission %+v %v posts=%d", seen, err, posts)
	}
	seen, err = svc.SubmitPLC(t.Context(), owner, candidate)
	if err != nil || !seen.CID.Equals(wantID) || posts != 1 || audits != 1 {
		t.Fatalf("exact retry not reconciled: %+v %v posts=%d audits=%d", seen, err, posts, audits)
	}
}
