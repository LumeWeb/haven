//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAccountStatusUsesOwnedCurrentInventoryEvenWhenInactive(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	evidence := c.Identity.(localEvidence)
	c.Identity = &evidence
	if e := Provision(ctx, c, "3jqfcqzm3fo2j"); e != nil {
		t.Fatal(e)
	}
	app, e := Open(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = app.Close() }()
	login := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", strings.NewReader(`{"identifier":"`+c.Handle.String()+`","password":"`+c.Password+`"}`))
	login.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, login)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.AccessJWT == "" {
		t.Fatalf("owner login: %d %s", w.Code, w.Body)
	}
	upload := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", strings.NewReader("private orphan upload"))
	upload.Header.Set("Content-Type", "text/plain")
	upload.Header.Set("Authorization", "Bearer "+session.AccessJWT)
	up := httptest.NewRecorder()
	app.Handler().ServeHTTP(up, upload)
	if up.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", up.Code, up.Body)
	}
	status := func(token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/xrpc/com.atproto.server.checkAccountStatus", nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		app.Handler().ServeHTTP(w, r)
		return w
	}
	png, e := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO1F9WQAAAAASUVORK5CYII=")
	if e != nil {
		t.Fatal(e)
	}
	image := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", bytes.NewReader(png))
	image.Header.Set("Content-Type", "image/png")
	image.Header.Set("Authorization", "Bearer "+session.AccessJWT)
	im := httptest.NewRecorder()
	app.Handler().ServeHTTP(im, image)
	if im.Code != http.StatusOK {
		t.Fatalf("image upload: %d %s", im.Code, im.Body)
	}
	var blob struct {
		Blob json.RawMessage `json:"blob"`
	}
	if e = json.Unmarshal(im.Body.Bytes(), &blob); e != nil {
		t.Fatal(e)
	}
	profile := `{"repo":"` + c.DID.String() + `","collection":"app.bsky.actor.profile","rkey":"self","record":{"$type":"app.bsky.actor.profile","displayName":"Alice","avatar":` + string(blob.Blob) + `}}`
	put := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.putRecord", strings.NewReader(profile))
	put.Header.Set("Content-Type", "application/json")
	put.Header.Set("Authorization", "Bearer "+session.AccessJWT)
	pw := httptest.NewRecorder()
	app.Handler().ServeHTTP(pw, put)
	if pw.Code != http.StatusOK {
		t.Fatalf("profile: %d %s", pw.Code, pw.Body)
	}
	if w := status(""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous inventory: %d", w.Code)
	}
	w = status(session.AccessJWT)
	if w.Code != http.StatusOK {
		t.Fatalf("owner inventory: %d %s", w.Code, w.Body)
	}
	var counts struct {
		Activated, ValidDID                                      bool
		RepoCommit, RepoRev                                      string
		RepoBlocks, IndexedRecords, ExpectedBlobs, ImportedBlobs int64
	}
	if e = json.Unmarshal(w.Body.Bytes(), &counts); e != nil || !counts.Activated || !counts.ValidDID || counts.RepoCommit == "" || counts.RepoBlocks < 2 || counts.IndexedRecords != 1 || counts.ExpectedBlobs != 1 || counts.ImportedBlobs != 2 {
		t.Fatalf("incorrect accepted inventory: %+v %v", counts, e)
	}
	original := bytes.Clone(evidence.document)
	evidence.document = bytes.Replace(original, []byte(`"at://alice.example.com"`), []byte(`"at://other.example.com"`), 1)
	w = status(session.AccessJWT)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &counts) != nil || counts.ValidDID {
		t.Fatalf("stale published handle should not validate: %d %s", w.Code, w.Body)
	}
	evidence.document = original
	deactivate := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.deactivateAccount", strings.NewReader(`{}`))
	deactivate.Header.Set("Authorization", "Bearer "+session.AccessJWT)
	deactivate.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	app.Handler().ServeHTTP(w, deactivate)
	if w.Code != http.StatusOK {
		t.Fatalf("deactivation: %d %s", w.Code, w.Body)
	}
	w = status(session.AccessJWT)
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &counts) != nil || counts.Activated {
		t.Fatalf("inactive owner inventory: %d %s", w.Code, w.Body)
	}
}
