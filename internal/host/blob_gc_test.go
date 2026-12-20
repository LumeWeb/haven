//go:build cgo

package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestHostCollectsOrphansAndEnforcesQuota(t *testing.T) {
	ctx := context.Background()
	c := testConfig(t, t.TempDir())
	evidence := c.Identity.(localEvidence)
	c.Identity = &evidence
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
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
	upload := func(body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", bytes.NewReader([]byte(body)))
		r.Header.Set("Content-Type", "image/png")
		r.Header.Set("Authorization", "Bearer "+session.AccessJWT)
		out := httptest.NewRecorder()
		app.Handler().ServeHTTP(out, r)
		return out
	}
	if err = app.blobs.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	if out := upload("orphan"); out.Code != http.StatusOK {
		t.Fatalf("orphan upload: %d %s", out.Code, out.Body)
	}
	if removed, e := app.blobs.CollectSystem(ctx); e != nil || removed != 1 {
		t.Fatalf("startup-style collect removed=%d err=%v", removed, e)
	}
	if err = app.blobs.SetQuota(core.BlobQuota{MaxBlobs: 1, MaxBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if out := upload("first"); out.Code != http.StatusOK {
		t.Fatalf("first quota upload: %d %s", out.Code, out.Body)
	}
	if out := upload("second"); out.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("quota upload status=%d body=%s", out.Code, out.Body)
	}
	if out := upload("first"); out.Code != http.StatusOK {
		t.Fatalf("duplicate upload status=%d body=%s", out.Code, out.Body)
	}
}

func TestStartupCollectKeepsRecentOrphanAcrossReopen(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	c := testConfig(t, dir)
	evidence := c.Identity.(localEvidence)
	c.Identity = &evidence
	if err := Provision(ctx, c, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	app, err := Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.server.createSession", strings.NewReader(`{"identifier":"`+c.Handle.String()+`","password":"`+c.Password+`"}`))
	login.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	app.Handler().ServeHTTP(w, login)
	var session struct {
		AccessJWT string `json:"accessJwt"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || session.AccessJWT == "" {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	upload := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.uploadBlob", strings.NewReader("restart orphan"))
	upload.Header.Set("Content-Type", "image/png")
	upload.Header.Set("Authorization", "Bearer "+session.AccessJWT)
	out := httptest.NewRecorder()
	app.Handler().ServeHTTP(out, upload)
	if out.Code != http.StatusOK {
		t.Fatalf("upload: %d %s", out.Code, out.Body)
	}
	if err = app.Close(); err != nil {
		t.Fatal(err)
	}
	app, err = Open(ctx, c)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = app.Close() }()
	if removed, err := app.blobs.CollectSystem(ctx); err != nil || removed != 0 {
		t.Fatalf("startup grace lost: removed=%d err=%v", removed, err)
	}
	if err = app.blobs.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	if removed, err := app.blobs.CollectSystem(ctx); err != nil || removed != 1 {
		t.Fatalf("expired restart orphan not collected: removed=%d err=%v", removed, err)
	}
}
