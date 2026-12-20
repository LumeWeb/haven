//go:build cgo

package host

import (
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	"go.lumeweb.com/hearth/oauth"
)

// Default document retrieval shares Haven's public-address-only, verified-TLS,
// no-proxy, no-redirect transport with hosted identity checks.
type oauthDocuments struct{ remote *RemoteIdentity }

func (d oauthDocuments) Fetch(ctx context.Context, target string) ([]byte, error) {
	return d.remote.fetch(ctx, target, 32768)
}
func openOAuth(ctx context.Context, c Config, dir string, actor *sqlite.Authority, credentials *legacyauth.Authority) (*oauth.Server, *sqlite.OAuthStore, error) {
	store, err := sqlite.OpenOAuthStore(ctx, filepath.Join(dir, "oauth.sqlite"), c.DID, c.Endpoint)
	if err != nil {
		return nil, nil, err
	}
	documents := c.OAuthDocuments
	if documents == nil {
		documents = oauthDocuments{remote: &RemoteIdentity{client: newPublicHTTPClient(8 * time.Second)}}
	}
	s, err := oauth.NewServer(oauth.ServerConfig{
		Proof:     oauth.Config{Actor: c.DID, Issuer: c.Endpoint, Store: store, ReplayCapacity: 4096},
		Documents: documents,
		Handle:    c.Handle.String(),
		Authenticate: func(ctx context.Context, id, password string) (syntax.DID, error) {
			phase, e := actor.Status(ctx)
			if e != nil {
				return "", e
			}
			if phase != core.AccountActive {
				return "", oauth.ErrInvalidToken
			}
			if e = credentials.CheckOwner(ctx, id, password); e != nil {
				return "", e
			}
			phase, e = actor.Status(ctx)
			if e != nil {
				return "", e
			}
			if phase != core.AccountActive {
				return "", oauth.ErrInvalidToken
			}
			return c.DID, nil
		},
	})
	if err != nil {
		_ = store.Close()
		return nil, nil, err
	}
	return s, store, nil
}

// oauthResourceAuth selects DPoP when a request claims OAuth, with no fallback
// to legacy Bearer if the DPoP proof is absent or malformed.
func oauthResourceAuth(server *oauth.Server, legacy func(http.ResponseWriter, *http.Request) (core.Principal, error)) func(http.ResponseWriter, *http.Request) (core.Principal, error) {
	resource := oauth.ResourceAuthorizer{Server: server}
	return func(w http.ResponseWriter, r *http.Request) (core.Principal, error) {
		auth := r.Header.Values("Authorization")
		if len(auth) == 0 || len(r.Header.Values("DPoP")) != 0 || strings.HasPrefix(strings.ToLower(strings.TrimSpace(auth[0])), "dpop") {
			return resource.Authenticate(w, r, true)
		}
		return legacy(w, r)
	}
}
