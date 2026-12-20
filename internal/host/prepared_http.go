//go:build cgo

package host

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path/filepath"
	"sync"
	"time"

	migrationidentity "go.lumeweb.com/hearth/migrationidentity"
	plc "go.lumeweb.com/hearth/plc"

	"go.lumeweb.com/haven/internal/logging"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"go.lumeweb.com/hearth/core"
	pdshttp "go.lumeweb.com/hearth/transport/http"
	"go.uber.org/zap"
)

// PreparedApplication deliberately lacks publication, sync, blob and record
// routes. Before destination publication, it offers owner sessions and import,
// plus the fixed signing key and owner-only DID recommendation needed for handoff.
type PreparedApplication struct {
	actor     *sqlite.Authority
	logger    *zap.Logger
	routes    http.Handler
	mu        sync.Mutex
	active    sync.WaitGroup
	closing   bool
	closeOnce sync.Once
	closeErr  error
}

func OpenPrepared(ctx context.Context, c Config) (_ *PreparedApplication, err error) {
	logger := logging.OrNop(c.Logger)
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if c.OAuth || c.OAuthReset || c.PLCOperator || c.AppViewDID != "" || c.AppViewURL != "" || c.Identity == nil || c.Key == nil || !c.PLCSubmit && (c.PLCRotationKeyFile != "" || c.PLCOrigin != "" || c.PLCClient != nil) {
		return nil, core.ErrInvalid
	}
	if c.PLCSubmit && (c.DID.Method() != "plc" || c.PLCRotationKeyFile == "" || c.PLCOrigin == "" || c.ServiceDID == c.DID) {
		return nil, core.ErrInvalid
	}
	if _, e := publicOrigin(c.Endpoint); e != nil {
		return nil, e
	}
	if _, e := originPolicy(c); e != nil {
		return nil, e
	}
	dir, e := c.directory()
	if e != nil {
		return nil, e
	}
	actor, e := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if e != nil {
		return nil, e
	}
	defer func() {
		if err != nil {
			_ = actor.Close()
		}
	}()
	phase, e := actor.Status(ctx)
	if e != nil {
		return nil, e
	}
	if phase != core.AccountPrepared {
		return nil, core.ErrDenied
	}
	pin, e := actor.PreparedSource(ctx)
	if e != nil {
		return nil, e
	}
	pub, e := c.Key.PublicKey()
	if e != nil {
		return nil, e
	}
	if pin.Actor != c.DID || pin.Handle != c.Handle || pin.DestinationKey != pub.DIDKey() {
		return nil, core.ErrDenied
	}
	observed, _, e := sourceObservation(ctx, c, pin.SourceEndpoint)
	if e == nil {
		if observed.SourceKey != pin.SourceKey || observed.DocumentHash != pin.DocumentHash {
			return nil, core.ErrDenied
		}
	} else {
		// A directory update may succeed just before the prepared process
		// restarts. Recovery still requires the accepted import and fresh
		// published destination evidence; a missing source alone is not enough.
		if !c.PLCSubmit {
			return nil, e
		}
		state, currentErr := actor.Current(ctx)
		if currentErr != nil {
			return nil, currentErr
		}
		if currentErr = actor.AuthorizePreparedSubmission(ctx, c.DID, state.Head); currentErr != nil {
			return nil, currentErr
		}
		if currentErr = c.verify(ctx); currentErr != nil {
			return nil, currentErr
		}
	}
	repo, e := newRepository(ctx, c, actor, dir, true)
	if e != nil {
		return nil, e
	}
	engine, store, e := credentialEngine(c, actor)
	if e != nil {
		return nil, e
	}
	stored, e := store.Load(ctx)
	if e != nil {
		return nil, e
	}
	if stored.IsAbsent() {
		return nil, core.ErrDenied
	}
	if e = engine.Initialize(ctx, c.Password); e != nil {
		return nil, e
	}
	sessions, e := pdshttp.NewSessionHandler(c.DID, c.Handle.String(), engine, actor)
	if e != nil {
		return nil, e
	}
	importer := func(ctx context.Context, p core.Principal, input core.ImportInput) (core.ImportReceipt, error) {
		service, e := core.NewImportService(repo, preparedImportOwner{engine: engine, did: c.DID}, preparedImportKey{c, pin, actor, input.ID})
		if e != nil {
			return core.ImportReceipt{}, e
		}
		return service.Import(ctx, p, input)
	}
	importHandler, e := pdshttp.NewImportHandler(importer, sessions.Authenticate, pin.PreparedHead)
	if e != nil {
		return nil, e
	}
	var rotation migrationidentity.MigrationRotationRecommender
	if c.PLCSubmit {
		rotation = recommendationPLC{config: c, actor: actor}
	}
	identityService, e := migrationidentity.NewMigrationIdentityService(c.DID, c.Handle, c.Endpoint, repoSigner{c.Key}, preparedImportOwner{engine: engine, did: c.DID}, rotation)
	if e != nil {
		return nil, e
	}
	identityHandler, e := pdshttp.NewMigrationIdentityHandler(identityService, sessions.Authenticate)
	if e != nil {
		return nil, e
	}
	var plcHandler *pdshttp.PLCHandler
	if c.PLCSubmit {
		rotation, e := LoadPLCRotationKey(c.PLCRotationKeyFile, pub)
		if e != nil {
			return nil, e
		}
		rotationKey, e := rotation.PLCPublicKey(ctx)
		if e != nil {
			return nil, e
		}
		directory, e := NewPLCDirectory(c.DID, c.PLCOrigin, c.PLCClient)
		if e != nil {
			return nil, e
		}
		publisher, e := NewPLCPublisher(c.DID, c.PLCOrigin, c.PLCClient)
		if e != nil {
			return nil, e
		}
		target := plc.PLCSubmitTarget{DID: c.DID, Handle: c.Handle, Endpoint: c.Endpoint, RotationKeys: []string{rotationKey}}
		service, e := plc.NewPreparedPLCSubmitService(target, actor, repo, directory, publisher, preparedImportOwner{engine: engine, did: c.DID}, actor)
		if e != nil {
			return nil, e
		}
		plcHandler, e = pdshttp.NewPLCHandler(c.DID, nil, service, sessions.Authenticate)
		if e != nil {
			return nil, e
		}
	}
	mux := http.NewServeMux()
	for _, name := range []string{"createSession", "getSession", "refreshSession", "deleteSession"} {
		mux.Handle("/xrpc/com.atproto.server."+name, sessions)
	}
	mux.Handle("/xrpc/com.atproto.repo.importRepo", importHandler)
	mux.Handle("/xrpc/com.atproto.server.reserveSigningKey", identityHandler)
	mux.Handle("/xrpc/com.atproto.identity.getRecommendedDidCredentials", identityHandler)
	if plcHandler != nil {
		mux.Handle("/xrpc/com.atproto.identity.submitPlcOperation", plcHandler)
	}
	logger.Info("prepared host opened", zap.String("did", c.DID.String()))
	return &PreparedApplication{actor: actor, logger: logger, routes: mux}, nil
}
func (a *PreparedApplication) Handler() http.Handler {
	var logger *zap.Logger
	if a != nil {
		logger = a.logger
	}
	return logging.HTTP(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil || a.routes == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		a.mu.Lock()
		if a.closing {
			a.mu.Unlock()
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		a.active.Add(1)
		a.mu.Unlock()
		defer a.active.Done()
		a.routes.ServeHTTP(w, r)
	}))
}
func (a *PreparedApplication) Close() error {
	if a == nil {
		return nil
	}
	logger := logging.OrNop(a.logger)
	a.closeOnce.Do(func() {
		logger.Debug("closing prepared host")
		a.mu.Lock()
		a.closing = true
		a.mu.Unlock()
		done := make(chan struct{})
		go func() { a.active.Wait(); close(done) }()
		select {
		case <-done:
			if a.actor != nil {
				a.closeErr = a.actor.Close()
			}
		case <-time.After(80 * time.Second):
			a.closeErr = fmt.Errorf("active prepared HTTP handlers did not drain; storage retained: %w", core.ErrConflict)
		}
		if a.closeErr != nil {
			logger.Error("prepared host closed with errors", zap.Error(a.closeErr))
		} else {
			logger.Info("prepared host closed")
		}
	})
	return a.closeErr
}

// Run never binds a public interface or activates/publishes the actor.
func (a *PreparedApplication) Run(ctx context.Context, listener net.Listener) error {
	if a == nil || listener == nil || a.routes == nil {
		return core.ErrInvalid
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		return errors.Join(core.ErrInvalid, a.Close())
	}
	if e := ctx.Err(); e != nil {
		return errors.Join(e, a.Close())
	}
	server := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	finished := make(chan struct{})
	shutdownDone := make(chan error, 1)
	go func() {
		select {
		case <-ctx.Done():
		case <-finished:
		}
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdownDone <- server.Shutdown(shutdown)
	}()
	e := server.Serve(listener)
	close(finished)
	shutdownErr := <-shutdownDone
	if shutdownErr != nil {
		_ = server.Close()
	}
	if errors.Is(e, http.ErrServerClosed) {
		e = nil
	}
	return errors.Join(e, shutdownErr, a.Close())
}
