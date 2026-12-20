//go:build cgo

// Package host composes one verified identity and Haven's concrete resources
// with Hearth's reusable protocol services. Open never provisions an actor.
package host

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	appview "go.lumeweb.com/hearth/appview"
	hostidentity "go.lumeweb.com/hearth/hostidentity"
	migrationidentity "go.lumeweb.com/hearth/migrationidentity"
	preferences "go.lumeweb.com/hearth/preferences"
	stream "go.lumeweb.com/hearth/stream"

	"go.lumeweb.com/haven/internal/catalog"
	"go.lumeweb.com/haven/internal/logging"
	"go.lumeweb.com/haven/internal/storage/filestore"
	"go.lumeweb.com/haven/internal/storage/sqlite"
	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	"go.lumeweb.com/hearth/oauth"
	pdshttp "go.lumeweb.com/hearth/transport/http"
	streamwebsocket "go.lumeweb.com/hearth/transport/websocket"
	"go.uber.org/zap"
)

type IdentitySource interface {
	FetchDocument(context.Context, syntax.DID) ([]byte, error)
	ResolveHandle(context.Context, syntax.Handle) (syntax.DID, error)
}

// Config contains no listener or global state. IdentitySource must fetch
// current independently published evidence over verified public HTTPS/DNS in
// the shipped command; tests may use isolated in-memory evidence.
type Config struct {
	DID                  syntax.DID
	ServiceDID           syntax.DID
	MigrationDestination string
	Handle               syntax.Handle
	Endpoint             string
	DataDir              string
	Key                  atcrypto.PrivateKey
	Password             string
	Identity             IdentitySource
	AllowedOrigins       []string
	AppViewDID           syntax.DID
	AppViewURL           string
	AppViewClient        appview.AppViewClient // nil selects Haven's public-only verified HTTPS transport
	OAuth                bool
	OAuthReset           bool                  // explicit offline revocation after a restored credential backup
	OAuthDocuments       oauth.DocumentFetcher // nil uses Haven's public-only verified HTTPS client
	PLCOperator          bool
	PLCSubmit            bool
	PLCRotationKeyFile   string
	PLCOrigin            string
	PLCConsole           PLCConsole   // nil requires a private foreground controlling terminal
	PLCClient            *http.Client // nil uses public-only verified HTTPS; fixture-only override
	Logger               *zap.Logger  // nil uses a no-op logger
}

func (c Config) verify(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if c.Key == nil || c.Identity == nil || c.DataDir == "" || len(c.Password) < 8 || len(c.Password) > 72 {
		return core.ErrInvalid
	}
	if _, err := syntax.ParseDID(c.ServiceDID.String()); err != nil {
		return core.ErrInvalid
	}
	if c.MigrationDestination != "" {
		if !core.ValidServiceAudience(c.MigrationDestination) || c.MigrationDestination == c.DID.String() || c.MigrationDestination == c.ServiceDID.String() {
			return core.ErrInvalid
		}
	}
	if c.AppViewDID == "" && c.AppViewURL != "" || c.AppViewDID != "" && c.AppViewURL == "" || c.AppViewClient != nil && c.AppViewDID == "" || !c.OAuth && (c.OAuthReset || c.OAuthDocuments != nil) {
		return core.ErrInvalid
	}
	plcEnabled := c.PLCOperator || c.PLCSubmit
	if plcEnabled {
		if c.DID.Method() != "plc" || c.PLCRotationKeyFile == "" || c.PLCOrigin == "" || c.ServiceDID == c.DID || c.PLCConsole != nil && !c.PLCOperator {
			return core.ErrInvalid
		}
		if _, err := plcTarget(c.DID, c.PLCOrigin); err != nil {
			return err
		}
	} else if c.PLCRotationKeyFile != "" || c.PLCOrigin != "" || c.PLCConsole != nil || c.PLCClient != nil {
		return core.ErrInvalid
	}
	pub, err := c.Key.PublicKey()
	if err != nil {
		return err
	}
	return verifyEvidence(ctx, hostidentity.HostedIdentity{DID: c.DID, Handle: c.Handle, Endpoint: c.Endpoint, RepoPublicKey: pub.DIDKey()}, c.Identity)
}
func verifyEvidence(ctx context.Context, claim hostidentity.HostedIdentity, source IdentitySource) error {
	raw, err := source.FetchDocument(ctx, claim.DID)
	if err != nil {
		return err
	}
	return hostidentity.VerifyHostedIdentity(ctx, claim, raw, source)
}
func (c Config) directory() (string, error) {
	if c.DataDir == "" {
		return "", core.ErrInvalid
	}
	abs, err := filepath.Abs(c.DataDir)
	if err != nil {
		return "", err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return "", err
	}
	info, err := os.Lstat(abs)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return "", core.ErrInvalid
	}
	return abs, nil
}

type statusIdentityFunc func(context.Context, syntax.DID) (bool, error)

func (f statusIdentityFunc) ValidHostedIdentity(ctx context.Context, did syntax.DID) (bool, error) {
	return f(ctx, did)
}

type repoSigner struct{ key atcrypto.PrivateKey }

func (s repoSigner) PublicKey(ctx context.Context) (atcrypto.PublicKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.key.PublicKey()
}
func (s repoSigner) Sign(ctx context.Context, data []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return s.key.HashAndSign(data)
}
func newRepository(ctx context.Context, c Config, actor *sqlite.Authority, dir string, prime bool) (*core.Repository, error) {
	blocks, err := filestore.Open(filepath.Join(dir, "blocks"))
	if err != nil {
		return nil, err
	}
	objects, err := filestore.OpenBlobs(filepath.Join(dir, "blobs"), c.DID)
	if err != nil {
		return nil, err
	}
	registry, err := sqlite.NewBlobRegistry(actor, c.DID)
	if err != nil {
		return nil, err
	}
	schemas, err := catalog.Social()
	if err != nil {
		return nil, err
	}
	repo, err := core.NewBlobRepository(c.DID, blocks, actor, repoSigner{c.Key}, schemas, objects, registry)
	if err != nil {
		return nil, err
	}
	// Repository construction is constant-time. Serving paths opt into Prime
	// before the host starts serving so the first request does not pay a full
	// index scan; one-shot import paths skip it.
	if prime {
		if err = repo.Prime(ctx); err != nil && !errors.Is(err, core.ErrNotFound) {
			return nil, err
		}
	}
	return repo, nil
}
func credentialEngine(c Config, actor *sqlite.Authority) (*legacyauth.Authority, *sqlite.CredentialStore, error) {
	pub, err := c.Key.PublicKey()
	if err != nil {
		return nil, nil, err
	}
	binding := legacyauth.Binding{Actor: c.DID, Service: c.ServiceDID, RepoPublicKey: pub.DIDKey()}
	store, err := sqlite.NewCredentialStore(actor, binding)
	if err != nil {
		return nil, nil, err
	}
	engine, err := legacyauth.New(legacyauth.Config{Binding: binding, Handle: c.Handle.String(), Store: store})
	return engine, store, err
}

// Provision is explicit and one-shot. An actor accepted before credential
// initialization is NOT a cross-store atomic operation; failure leaves an
// incomplete actor requiring operator reconciliation rather than auto-reset.
func Provision(ctx context.Context, c Config, rev syntax.TID) error {
	if err := c.verify(ctx); err != nil {
		return err
	}
	if _, err := syntax.ParseTID(rev.String()); err != nil {
		return core.ErrInvalid
	}
	dir, err := c.directory()
	if err != nil {
		return err
	}
	actor, err := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if err != nil {
		return err
	}
	defer func() { _ = actor.Close() }()
	if _, err = actor.Current(ctx); err == nil {
		return core.ErrConflict
	} else if !errors.Is(err, core.ErrNotFound) {
		return err
	}
	repo, err := newRepository(ctx, c, actor, dir, true)
	if err != nil {
		return err
	}
	engine, store, err := credentialEngine(c, actor)
	if err != nil {
		return err
	}
	prior, err := store.Load(ctx)
	if err != nil {
		return err
	}
	if !prior.IsAbsent() {
		return core.ErrConflict
	}
	if _, err = repo.Initialize(ctx, rev); err != nil {
		return err
	}
	return engine.Initialize(ctx, c.Password)
}

type Application struct {
	actor      *sqlite.Authority
	logger     *zap.Logger
	log        *sqlite.EventLog
	oauthStore *sqlite.OAuthStore
	publisher  *core.Publisher
	websocket  *streamwebsocket.Handler
	plc        *operatorPLCConfirmation
	blobs      *core.Blobs
	routes     http.Handler
	unhealthy  atomic.Bool
	admission  sync.Mutex
	closing    bool
	active     sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
}

// Open checks current published identity, retained signed head, existing
// credentials, ordered event replay and exact accepted-event high water before
// making any HTTP route available. It never silently provisions or resets.
func Open(ctx context.Context, c Config) (_ *Application, err error) {
	logger := logging.OrNop(c.Logger)
	origin, err := originPolicy(c)
	if err != nil {
		return nil, err
	}
	if err = c.verify(ctx); err != nil {
		return nil, err
	}
	dir, err := c.directory()
	if err != nil {
		return nil, err
	}
	actor, err := sqlite.Open(ctx, filepath.Join(dir, "actor.sqlite"))
	if err != nil {
		return nil, err
	}
	var eventLog *sqlite.EventLog
	var oauthStore *sqlite.OAuthStore
	defer func() {
		if err != nil {
			if eventLog != nil {
				_ = eventLog.Close()
			}
			if oauthStore != nil {
				_ = oauthStore.Close()
			}
			_ = actor.Close()
		}
	}()
	phase, err := actor.Status(ctx)
	if err != nil {
		return nil, err
	}
	if phase == core.AccountPrepared {
		return nil, core.ErrDenied
	}
	repo, err := newRepository(ctx, c, actor, dir, true)
	if err != nil {
		return nil, err
	}
	if _, err = repo.GetHead(ctx); err != nil {
		return nil, err
	}
	engine, store, err := credentialEngine(c, actor)
	if err != nil {
		return nil, err
	}
	prior, err := store.Load(ctx)
	if err != nil {
		return nil, err
	}
	if prior.IsAbsent() {
		return nil, core.ErrInvalid
	}
	if err = engine.Initialize(ctx, c.Password); err != nil {
		return nil, err
	}
	publicKey, err := c.Key.PublicKey()
	if err != nil {
		return nil, err
	}
	claim := hostidentity.HostedIdentity{DID: c.DID, Handle: c.Handle, Endpoint: c.Endpoint, RepoPublicKey: publicKey.DIDKey()}
	source := c.Identity
	policy, err := legacyauth.NewPolicy(engine, actor, func(ctx context.Context, did syntax.DID) error {
		if did != claim.DID {
			return core.ErrDenied
		}
		return verifyEvidence(ctx, claim, source)
	})
	if err != nil {
		return nil, err
	}
	var oauthServer *oauth.Server
	if c.OAuth {
		oauthServer, oauthStore, err = openOAuth(ctx, c, dir, actor, engine)
		if err != nil {
			return nil, err
		}
	}
	var resourcePolicy hostedResourcePolicy = policy
	if oauthServer != nil {
		resourcePolicy = &hybridPolicy{Policy: policy, actor: actor, oauth: oauth.Policy{Server: oauthServer}}
	}
	records, err := core.NewRecordService(repo, resourcePolicy)
	if err != nil {
		return nil, err
	}
	blobs, err := core.NewBlobs(c.DID, repo, resourcePolicy)
	if err != nil {
		return nil, err
	}
	prefState, err := sqlite.NewPreferenceStore(actor, c.DID)
	if err != nil {
		return nil, err
	}
	prefs, err := preferences.NewPreferences(c.DID, prefState, resourcePolicy)
	if err != nil {
		return nil, err
	}
	lifecycle, err := core.NewLifecycleService(repo, policy)
	if err != nil {
		return nil, err
	}
	inventory, e := core.NewAccountStatusService(repo, blobs, actor, statusIdentityFunc(func(ctx context.Context, did syntax.DID) (bool, error) {
		if did != claim.DID {
			return false, core.ErrDenied
		}
		e := verifyEvidence(ctx, claim, source)
		if e == nil {
			return true, nil
		}
		if errors.Is(e, core.ErrDenied) || errors.Is(e, core.ErrInvalid) || errors.Is(e, core.ErrNotFound) {
			return false, nil
		}
		return false, e
	}), policy)
	if e != nil {
		return nil, e
	}
	sessions, err := pdshttp.NewSessionHandler(c.DID, c.Handle.String(), engine, actor)
	if err != nil {
		return nil, err
	}
	statusHandler, e := pdshttp.NewAccountStatusHandler(inventory, sessions.Authenticate)
	if e != nil {
		return nil, e
	}
	var migrationIdentity *pdshttp.MigrationIdentityHandler
	if c.MigrationDestination != "" || c.PLCOperator || c.PLCSubmit {
		var rotation migrationidentity.MigrationRotationRecommender
		if c.PLCOperator || c.PLCSubmit {
			rotation = recommendationPLC{config: c, actor: actor}
		}
		identityService, e := migrationidentity.NewMigrationIdentityService(c.DID, c.Handle, c.Endpoint, repoSigner{c.Key}, policy, rotation)
		if e != nil {
			return nil, e
		}
		migrationIdentity, e = pdshttp.NewMigrationIdentityHandler(identityService, sessions.Authenticate)
		if e != nil {
			return nil, e
		}
	}
	var outbound *pdshttp.ServiceAuthHandler
	if c.MigrationDestination != "" {
		issuer, e := core.NewMigrationServiceAuth(repo, c.MigrationDestination, policy)
		if e != nil {
			return nil, e
		}
		outbound, e = pdshttp.NewServiceAuthHandler(issuer, sessions.Authenticate)
		if e != nil {
			return nil, e
		}
	}
	plcHandler, plcConfirm, err := preparePLCHost(ctx, c, repo, actor, policy, sessions.Authenticate, publicKey)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && plcConfirm != nil {
			_ = plcConfirm.Close()
		}
	}()
	resourceAuth := pdshttp.ResourceAuthenticator(sessions.AuthenticateResource)
	if oauthServer != nil {
		resourceAuth = oauthResourceAuth(oauthServer, sessions.AuthenticateResource)
	}
	recordHandler, err := pdshttp.NewRecordHandler(c.DID, c.Handle.String(), records, resourceAuth)
	if err != nil {
		return nil, err
	}
	syncHandler, err := pdshttp.NewSyncHandler(c.DID, records)
	if err != nil {
		return nil, err
	}
	blobHandler, err := pdshttp.NewBlobHandler(c.DID, blobs, resourceAuth)
	if err != nil {
		return nil, err
	}
	prefHandler, err := pdshttp.NewPreferencesHandler(prefs, resourceAuth)
	if err != nil {
		return nil, err
	}
	appHandler, err := pdshttp.NewAppPasswordHandler(sessions)
	if err != nil {
		return nil, err
	}
	lifeHandler, err := pdshttp.NewLifecycleHandler(lifecycle, sessions.Authenticate)
	if err != nil {
		return nil, err
	}
	discovery, err := pdshttp.NewDiscoveryHandler(claim, c.ServiceDID, records, actor, source)
	if err != nil {
		return nil, err
	}
	var forward *pdshttp.AppViewHandler
	if c.AppViewDID != "" {
		client := c.AppViewClient
		if client == nil {
			client = newPublicHTTPClient(8 * time.Second)
		}
		proxy, e := appview.NewAppViewService(c.DID, c.AppViewDID, c.AppViewURL, repoSigner{c.Key}, resourcePolicy, client)
		if e != nil {
			return nil, e
		}
		forward, e = pdshttp.NewAppViewHandler(proxy, resourceAuth)
		if e != nil {
			return nil, e
		}
	}
	encoder, err := core.NewEventEncoder(repo)
	if err != nil {
		return nil, err
	}
	eventLog, err = sqlite.OpenEventLog(ctx, filepath.Join(dir, "events.sqlite"), encoder)
	if err != nil {
		return nil, err
	}
	publisher, err := core.NewPublisher(actor, eventLog)
	if err != nil {
		return nil, err
	}
	app := &Application{actor: actor, logger: logger, log: eventLog, oauthStore: oauthStore, publisher: publisher, plc: plcConfirm, blobs: blobs}
	// Orphaned uploads that survived a crash are collected before serving.
	if _, e = app.blobs.CollectSystem(ctx); e != nil {
		logger.Warn("orphan blob collection failed", zap.Error(e))
	}
	if err = app.drain(ctx); err != nil {
		return nil, err
	}
	accepted, err := actor.AcceptedHighWater(ctx)
	if err != nil {
		return nil, err
	}
	observed, err := eventLog.Range(ctx)
	if err != nil {
		return nil, err
	}
	if accepted != observed.HighWater {
		return nil, fmt.Errorf("accepted event log high water differs: %w", core.ErrConflict)
	}
	subscriber, err := stream.NewSubscriber(eventLog, policy, stream.PollingEventWaiter{Interval: 100 * time.Millisecond}, 50)
	if err != nil {
		return nil, err
	}
	transport, err := stream.NewEventTransport(subscriber, 5*time.Second, time.Second)
	if err != nil {
		return nil, err
	}
	websocket, err := streamwebsocket.NewHandlerWithLogger(logger, transport, func(r *http.Request) (core.Principal, error) {
		p := core.Principal{}
		return p, policy.AuthorizeSubscribe(r.Context(), p)
	}, origin)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil && websocket != nil {
			_ = websocket.Close(ctx)
		}
	}()
	mux := http.NewServeMux()
	for _, name := range []string{"createSession", "getSession", "refreshSession", "deleteSession"} {
		mux.Handle("/xrpc/com.atproto.server."+name, sessions)
	}
	if outbound != nil {
		mux.Handle("/xrpc/com.atproto.server.getServiceAuth", outbound)
	}
	if migrationIdentity != nil {
		mux.Handle("/xrpc/com.atproto.server.reserveSigningKey", migrationIdentity)
		mux.Handle("/xrpc/com.atproto.identity.getRecommendedDidCredentials", migrationIdentity)
	}
	for _, name := range []string{"createAppPassword", "listAppPasswords", "revokeAppPassword"} {
		mux.Handle("/xrpc/com.atproto.server."+name, appHandler)
	}
	for _, name := range []string{"activateAccount", "deactivateAccount"} {
		mux.Handle("/xrpc/com.atproto.server."+name, lifeHandler)
	}
	mux.Handle("/xrpc/com.atproto.server.checkAccountStatus", statusHandler)
	for _, name := range []string{"createRecord", "putRecord", "deleteRecord", "applyWrites", "getRecord", "listRecords"} {
		mux.Handle("/xrpc/com.atproto.repo."+name, recordHandler)
	}
	for _, name := range []string{"getRepo", "getRecord", "getBlocks", "getHead", "getLatestCommit"} {
		mux.Handle("/xrpc/com.atproto.sync."+name, syncHandler)
	}
	mux.Handle("/xrpc/com.atproto.repo.uploadBlob", blobHandler)
	mux.Handle("/xrpc/com.atproto.sync.getBlob", blobHandler)
	mux.Handle("/xrpc/com.atproto.sync.listBlobs", blobHandler)
	mux.Handle("/xrpc/com.atproto.repo.listMissingBlobs", blobHandler)
	mux.Handle("/xrpc/app.bsky.actor.getPreferences", prefHandler)
	mux.Handle("/xrpc/app.bsky.actor.putPreferences", prefHandler)
	if forward != nil {
		mux.Handle("/xrpc/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/xrpc/app.bsky.") {
				forward.ServeHTTP(w, r)
			} else {
				http.NotFound(w, r)
			}
		}))
	}
	if plcHandler != nil {
		for _, name := range []string{"requestPlcOperationSignature", "signPlcOperation", "submitPlcOperation"} {
			mux.Handle("/xrpc/com.atproto.identity."+name, plcHandler)
		}
	}
	mux.Handle("/xrpc/com.atproto.sync.subscribeRepos", websocket)
	for _, name := range []string{"/xrpc/com.atproto.identity.resolveHandle", "/xrpc/com.atproto.repo.describeRepo", "/xrpc/com.atproto.sync.listRepos", "/xrpc/com.atproto.sync.getRepoStatus", "/xrpc/com.atproto.server.describeServer"} {
		mux.Handle(name, discovery)
	}
	if oauthServer != nil {
		for _, path := range []string{"/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource", "/oauth/authorize", "/oauth/par", "/oauth/token", "/oauth/revoke", "/oauth/sessions"} {
			mux.Handle(path, oauthServer)
		}
	}
	if c.OAuthReset {
		if err = oauthServer.Reset(ctx); err != nil {
			return nil, err
		}
	}
	app.websocket = websocket
	app.routes = mux
	logger.Info("host opened", zap.String("did", c.DID.String()))
	return app, nil
}
func originPolicy(c Config) (func(*http.Request) bool, error) {
	allowed := make(map[string]bool, len(c.AllowedOrigins)+1)
	allowed[c.Endpoint] = true
	for _, raw := range c.AllowedOrigins {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != raw {
			return nil, core.ErrInvalid
		}
		allowed[raw] = true
	}
	return func(r *http.Request) bool {
		origin := r.Header.Values("Origin")
		return len(origin) == 0 || len(origin) == 1 && allowed[origin[0]]
	}, nil
}
func (a *Application) Handler() http.Handler {
	var logger *zap.Logger
	if a != nil {
		logger = a.logger
	}
	return logging.HTTP(logger, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if a == nil {
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		a.admission.Lock()
		if a.closing || a.unhealthy.Load() {
			a.admission.Unlock()
			http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			return
		}
		a.active.Add(1)
		a.admission.Unlock()
		defer a.active.Done()
		a.routes.ServeHTTP(w, r)
	}))
}
func (a *Application) drain(ctx context.Context) error {
	for range 10000 {
		result, err := a.publisher.PublishOne(ctx)
		if err != nil {
			return err
		}
		if !result.Published {
			return nil
		}
	}
	return fmt.Errorf("publication backlog exceeds startup bound: %w", core.ErrTooLarge)
}
func (a *Application) Close() error {
	if a == nil {
		return nil
	}
	logger := logging.OrNop(a.logger)
	a.closeOnce.Do(func() {
		logger.Debug("closing host")
		a.admission.Lock()
		a.closing = true
		a.unhealthy.Store(true)
		a.admission.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
		defer cancel()
		websocketErr := a.websocket.Close(ctx)
		var plcErr error
		if a.plc != nil {
			plcErr = a.plc.Close()
		} // cancel operator I/O before waiting for its handler
		drained := make(chan struct{})
		go func() { a.active.Wait(); close(drained) }()
		select {
		case <-drained:
			var oauthErr error
			if a.oauthStore != nil {
				oauthErr = a.oauthStore.Close()
			}
			a.closeErr = errors.Join(websocketErr, plcErr, oauthErr, a.log.Close(), a.actor.Close())
		case <-ctx.Done():
			a.closeErr = errors.Join(websocketErr, plcErr, fmt.Errorf("active HTTP handlers did not drain; storage retained until process exit: %w", ctx.Err()))
		}
		if a.closeErr != nil {
			logger.Error("host closed with errors", zap.Error(a.closeErr))
		} else {
			logger.Info("host closed")
		}
	})
	return a.closeErr
}
