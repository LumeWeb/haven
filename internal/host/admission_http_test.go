//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"go.lumeweb.com/hearth/core"
)

func TestSourceAuthorizedAccountAdmissionStaysPrepared(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	source, e := atcrypto.GeneratePrivateKeyK256()
	if e != nil {
		t.Fatal(e)
	}
	pub, e := source.PublicKey()
	if e != nil {
		t.Fatal(e)
	}
	endpoint := "https://old-pds.example.com"
	doc := identity.DIDDocument{DID: c.DID, AlsoKnownAs: []string{"at://" + c.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: c.DID.String() + "#atproto", Controller: c.DID.String(), Type: "Multikey", PublicKeyMultibase: pub.Multibase()}}, Service: []identity.DocService{{ID: c.DID.String() + "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: endpoint}}}
	raw, e := json.Marshal(doc)
	if e != nil {
		t.Fatal(e)
	}
	c.Identity = localEvidence{did: c.DID, document: raw}
	proof, e := core.SignServiceAuth(ctx, repoSigner{source}, c.DID, c.ServiceDID, "com.atproto.server.createAccount", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	admission, e := OpenAdmission(ctx, c, endpoint)
	if e != nil {
		t.Fatal(e)
	}
	request := func(token, password string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"did": c.DID.String(), "handle": c.Handle.String(), "password": password})
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createAccount", bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		admission.Handler().ServeHTTP(w, r)
		return w
	}
	if w := request("", c.Password); w.Code != http.StatusUnauthorized {
		t.Fatalf("missing source proof: %d %s", w.Code, w.Body)
	}
	if w := request(proof, "different-password"); w.Code == http.StatusOK {
		t.Fatal("mismatched password admitted")
	}
	if w := request("not-a-signed-token", c.Password); w.Code == http.StatusOK {
		t.Fatal("unsigned source admitted actor")
	}
	if _, e = os.Stat(filepath.Join(c.DataDir, "actor.sqlite")); !os.IsNotExist(e) {
		t.Fatalf("denied admission created actor: %v", e)
	}
	w := request(proof, c.Password)
	if w.Code != http.StatusOK {
		t.Fatalf("authorized createAccount: %d %s", w.Code, w.Body)
	}
	var session struct {
		AccessJWT, RefreshJWT, Handle, DID string
		Active                             *bool
	}
	if e = json.Unmarshal(w.Body.Bytes(), &session); e != nil || session.AccessJWT == "" || session.RefreshJWT == "" || session.DID != c.DID.String() || session.Active == nil || *session.Active {
		t.Fatalf("admission session fields: did=%q handle=%q access=%t refresh=%t active=%v err=%v", session.DID, session.Handle, session.AccessJWT != "", session.RefreshJWT != "", session.Active, e)
	}
	if e = admission.Close(); e != nil {
		t.Fatal(e)
	}
	prepared, e := OpenPrepared(ctx, c)
	if e != nil {
		t.Fatalf("prepared account cannot reopen after admission: %v", e)
	}
	if e = prepared.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = Open(ctx, c); e == nil {
		t.Fatal("normal host served unpublished imported actor")
	}
}
