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
	"time"

	plc "go.lumeweb.com/hearth/plc"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
)

func plcHostFixture(t *testing.T) (syntax.DID, json.RawMessage, cid.Cid, *atcrypto.PrivateKeyK256) {
	t.Helper()
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	unsigned := map[string]any{"type": "plc_operation", "rotationKeys": []string{pub.DIDKey()}, "alsoKnownAs": []string{"at://alice.example.com"}, "verificationMethods": map[string]any{"atproto": pub.DIDKey()}, "services": map[string]any{"atproto_pds": map[string]any{"type": "AtprotoPersonalDataServer", "endpoint": "https://pds.example.com"}}, "prev": nil}
	content, err := cbor.DumpObject(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := key.HashAndSign(content)
	if err != nil {
		t.Fatal(err)
	}
	unsigned["sig"] = base64.RawURLEncoding.EncodeToString(sig)
	wire, err := json.Marshal(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	id, err := plc.PLCOperationCID(wire)
	if err != nil {
		t.Fatal(err)
	}
	return did, wire, id, key
}
func TestPLCDirectoryAuthenticatesBoundedCurrentAndPrevious(t *testing.T) {
	did, raw, id, _ := plcHostFixture(t)
	entry := map[string]any{"did": did.String(), "cid": id.String(), "operation": json.RawMessage(raw), "nullified": false, "createdAt": "2025-01-02T03:04:05Z"}
	audit, err := json.Marshal([]any{entry})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	client := &http.Client{Transport: roundTrip(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != "GET" || req.Header.Get("Authorization") != "" || req.URL.Host != "plc.example.com" {
			t.Fatalf("unsafe directory request: %s", req.URL)
		}
		body := raw
		if strings.HasSuffix(req.URL.Path, "/log/audit") {
			body = audit
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Header: make(http.Header)}, nil
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	directory, err := NewPLCDirectory(did, "https://plc.example.com", client)
	if err != nil {
		t.Fatal(err)
	}
	current, err := directory.CurrentPLC(context.Background(), did)
	if err != nil || current.DID != did || !current.CID.Equals(id) || string(current.Operation) != string(raw) {
		t.Fatalf("current evidence %+v %v", current, err)
	}
	previous, err := directory.PreviousPLC(context.Background(), did, id)
	if err != nil || !previous.CID.Equals(id) || calls != 2 {
		t.Fatalf("previous evidence %+v %v calls=%d", previous, err, calls)
	}
	previous.Operation[0] = 'x'
	if bytes.Equal(previous.Operation, raw) {
		t.Fatal("previous evidence shares request buffer")
	}
	audit = []byte(`[{"did":"` + did.String() + `","cid":"` + id.String() + `","operation":` + string(raw) + `,"nullified":false,"createdAt":"2025-01-02T03:04:05Z","did":"` + did.String() + `"}]`)
	if _, err = directory.PreviousPLC(context.Background(), did, id); err == nil {
		t.Fatal("duplicate audit key accepted")
	}
	audit, err = json.Marshal([]any{map[string]any{"did": did.String(), "cid": id.String(), "operation": json.RawMessage(raw), "nullified": true, "createdAt": time.Now().UTC().Format(time.RFC3339)}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = directory.PreviousPLC(context.Background(), did, id); err == nil {
		t.Fatal("nullified predecessor accepted")
	}
	if _, err = directory.CurrentPLC(context.Background(), "did:plc:wrong"); err == nil {
		t.Fatal("foreign DID read")
	}
	if _, err = NewPLCDirectory(did, "http://plc.example.com", client); err == nil {
		t.Fatal("insecure directory accepted")
	}
}
