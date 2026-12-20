//go:build cgo

package sqlite

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
	la "go.lumeweb.com/hearth/legacyauth"
)

func TestCredentialsReopenWithoutChangingRepositoryAuthority(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "actor.sqlite")
	actor, err := Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	binding := la.Binding{Actor: "did:example:alice", Service: "did:example:pds", RepoPublicKey: pub.DIDKey()}
	store, err := NewCredentialStore(actor, binding)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := la.New(la.Config{Binding: binding, Store: store, Handle: "alice.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err = engine.Initialize(ctx, "owned-password-only"); err != nil {
		t.Fatal(err)
	}
	pair, err := engine.Login(ctx, "alice.test", "owned-password-only")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = engine.Verify(ctx, pair.AccessJWT, la.AccessUse); err != nil {
		t.Fatal(err)
	}
	if _, err = actor.Current(ctx); !errors.Is(err, core.ErrNotFound) {
		t.Fatalf("credentials changed actor repository: %v", err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	actor, err = Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = actor.Close() }()
	store, err = NewCredentialStore(actor, binding)
	if err != nil {
		t.Fatal(err)
	}
	engine, err = la.New(la.Config{Binding: binding, Store: store, Handle: "alice.test"})
	if err != nil {
		t.Fatal(err)
	}
	if err = engine.Initialize(ctx, "owned-password-only"); err != nil {
		t.Fatal(err)
	}
	if proof, err := engine.Verify(ctx, pair.AccessJWT, la.AccessUse); err != nil || proof.Class != la.Owner {
		t.Fatalf("session lost after physical reopen: %+v %v", proof, err)
	}
	if err = actor.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = store.Load(ctx); err == nil {
		t.Fatal("credential store used a closed authority")
	}
}
