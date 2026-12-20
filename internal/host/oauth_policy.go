//go:build cgo

package host

import (
	"context"
	"strings"

	appview "go.lumeweb.com/hearth/appview"
	preferences "go.lumeweb.com/hearth/preferences"

	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	"go.lumeweb.com/hearth/oauth"
)

// Only these public resource services accept both legacy sessions and OAuth.
// Lifecycle, app-password and PLC endpoints retain owner-only legacy policy.
type hostedResourcePolicy interface {
	core.RecordPolicy
	core.BlobPolicy
	preferences.PreferenceAuthorizer
	appview.AppViewAuthorizer
}
type hybridPolicy struct {
	*legacyauth.Policy
	actor *sqlite.Authority
	oauth oauth.Policy
}

func (p *hybridPolicy) oauthGrant(ctx context.Context, principal core.Principal, actor syntax.DID) error {
	phase, e := p.actor.Status(ctx)
	if e != nil {
		return e
	}
	if phase != core.AccountActive {
		return core.ErrDenied
	}
	if e = p.oauth.AuthorizePrivate(ctx, principal, actor); e != nil {
		return e
	}
	phase, e = p.actor.Status(ctx)
	if e != nil {
		return e
	}
	if phase != core.AccountActive {
		return core.ErrDenied
	}
	return nil
}
func isOAuthPrincipal(p core.Principal) bool { return strings.HasPrefix(p.Proof, "oauth1.") }
func (p *hybridPolicy) AuthorizeWrite(ctx context.Context, principal core.Principal, actor syntax.DID) error {
	if isOAuthPrincipal(principal) {
		return p.oauthGrant(ctx, principal, actor)
	}
	return p.Policy.AuthorizeWrite(ctx, principal, actor)
}
func (p *hybridPolicy) AuthorizeMutation(ctx context.Context, principal core.Principal, actor syntax.DID, writes []core.Write) error {
	if !isOAuthPrincipal(principal) {
		return nil
	} // AuthorizeWrite already checked legacy authority.
	if e := p.oauthGrant(ctx, principal, actor); e != nil {
		return e
	}
	return p.oauth.AuthorizeMutation(ctx, principal, actor, writes)
}
func (p *hybridPolicy) AuthorizeBlobUpload(ctx context.Context, principal core.Principal, actor syntax.DID, mime string) error {
	if isOAuthPrincipal(principal) {
		return p.oauthGrant(ctx, principal, actor)
	}
	return p.Policy.AuthorizeBlobUpload(ctx, principal, actor, mime)
}
func (p *hybridPolicy) AuthorizePreferences(ctx context.Context, principal core.Principal, actor syntax.DID) error {
	if isOAuthPrincipal(principal) {
		return p.oauthGrant(ctx, principal, actor)
	}
	return p.Policy.AuthorizePreferences(ctx, principal, actor)
}
