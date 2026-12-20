//go:build cgo

package host

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"go.lumeweb.com/haven/internal/logging"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	pdshttp "go.lumeweb.com/hearth/transport/http"
	"go.uber.org/zap"
)

// OpenAdmission exposes only one source-authorized, existing-DID createAccount
// route. It does not create an actor until a request passes source proof and
// the private operator-selected owner password check. It cannot serve data.
func OpenAdmission(ctx context.Context, c Config, sourceEndpoint string) (_ *PreparedApplication, err error) {
	logger := logging.OrNop(c.Logger)
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if c.OAuth || c.OAuthReset || c.PLCOperator || c.PLCSubmit || c.PLCRotationKeyFile != "" || c.PLCOrigin != "" || c.AppViewDID != "" || c.AppViewURL != "" || c.ServiceDID == c.DID || c.Password == "" {
		return nil, core.ErrInvalid
	}
	if _, e := publicOrigin(c.Endpoint); e != nil {
		return nil, e
	}
	if _, e := originPolicy(c); e != nil {
		return nil, e
	}
	if _, _, e := sourceObservation(ctx, c, sourceEndpoint); e != nil {
		return nil, e
	}
	dir, e := c.directory()
	if e != nil {
		return nil, e
	}
	if _, e = os.Lstat(filepath.Join(dir, "actor.sqlite")); e == nil {
		return nil, core.ErrConflict
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	var admission sync.Mutex
	admit := func(ctx context.Context, in pdshttp.AccountAdmissionInput, proof string) (legacyauth.TokenPair, error) {
		if in.DID != c.DID.String() || in.Handle != c.Handle.String() || len(in.Password) < 8 || len(in.Password) > 72 {
			return legacyauth.TokenPair{}, core.ErrDenied
		}
		have, want := sha256.Sum256([]byte(in.Password)), sha256.Sum256([]byte(c.Password))
		if subtle.ConstantTimeCompare(have[:], want[:]) != 1 {
			return legacyauth.TokenPair{}, core.ErrDenied
		}
		admission.Lock()
		defer admission.Unlock()
		if e := PrepareImport(ctx, c, sourceEndpoint, proof, syntax.NewTIDNow(0)); e != nil {
			return legacyauth.TokenPair{}, e
		}
		actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
		if e != nil {
			return legacyauth.TokenPair{}, e
		}
		defer func() { _ = actor.Close() }()
		engine, _, e := credentialEngine(c, actor)
		if e != nil {
			return legacyauth.TokenPair{}, e
		}
		if e = engine.Initialize(ctx, c.Password); e != nil {
			return legacyauth.TokenPair{}, e
		}
		return engine.LoginOwner(ctx, c.Handle.String(), in.Password)
	}
	h, e := pdshttp.NewAdmissionHandler(admit)
	if e != nil {
		return nil, e
	}
	mux := http.NewServeMux()
	mux.Handle("/xrpc/com.atproto.server.createAccount", h)
	logger.Info("admission host opened", zap.String("did", c.DID.String()))
	return &PreparedApplication{logger: logger, routes: mux}, nil
}
