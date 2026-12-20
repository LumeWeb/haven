# Haven integration boundary

Haven imports Hearth's signed-repository engine, schema policy, blob visibility, legacy credentials, lifecycle, event publisher and subscriber, and mountable HTTP/WebSocket handlers. It does not independently implement their mutation or authorization rules.

The host supplies one configured DID, handle, service DID, externally fetched identity evidence, a signing key, durable stores, origin policy, and a loopback listener. The CLI is provisional.

## Mutation and discovery

- Record CRUD and ordered `applyWrites` use Hearth's single policy-checked mutation path. A failed batch cannot install a partial actor head.
- Public `resolveHandle`, `describeRepo`, `listRepos`, `getRepoStatus`, and `describeServer` routes use Hearth's bounded discovery adapter.
- Current referenced `listBlobs` is public only while the actor is active. Owner-only `listMissingBlobs` remains available to a deactivated actor for recovery.
- `describeRepo` embeds the actual fetched document and reports a verified handle mismatch without inventing ownership.

## Storage

- Immutable blocks and raw blobs live in separate private filesystem trees.
- SQLite owns the single actor's head, index, and accepted event intent. Credential and preference tables are logically separate authorities on the same owned actor database handle.
- An independent SQLite event-log file stores published frames.
- Optional OAuth proof, replay, and grant state belongs to its own actor/issuer-bound SQLite file, outside the legacy credential and actor transactions.
- Actor acceptance is atomic within its SQLite transaction. It is not atomic with file writes, credentials, or event-log publication.
- Files must be durable before actor acknowledgement. Idempotent publication and receipts allow retries after lost replies.
- The host checks event-log continuity and actor accepted high water at startup. It refuses an acknowledged log rollback. It does not silently recreate missing credentials or reset sessions.
- Actor and event-log databases with an older schema, including earlier scratch formats and the reference PDS database, are rejected without automatic migration.

No cross-store atomicity is claimed.

## Prepared migration

- The same actor authority atomically initializes an unpublished prepared actor. It can accept a prepared-only, Hearth-validated source CAR, destination-signed head, import receipt, and `#sync` intent in one SQL transaction.
- The transaction checks both pinned source and destination keys and the prepared head.
- An existing source host can opt into owner-only, fixed-destination `getServiceAuth` with `serve -migration-destination`. Its JWT is independently verified against the published source key.
- `serve-admission` mounts a source-signed `createAccount` route for an existing DID and checks the request password against the private operator password.
- `serve-import` mounts owner sessions, `importRepo`, fixed-key reservation, and an owner-only DID credential recommendation behind a loopback listener.
- With explicit `-plc-submit` and separate rotation-key custody, a prepared host also mounts prepared-only PLC submission. It is guarded by the pinned source and an accepted signed import.
- `import-repo` offers a bounded private-file alternative.
- Activation requires an accepted import and independently fetched destination publication. It atomically stores an `#account` intent with the active phase.
- Synthetic-document tests reopen the signed actor and event log after activation. An external fixture exercised two private PLC handoffs over verified HTTPS, including CAR signatures and physical prepared-host reopen. Neither is a live-account migration.

## Provisioning and startup

- `host.Provision` initializes a new signed actor and then its credential authority, only after independent identity proof. It cannot combine those steps atomically. Interruption requires an explicit operator reconciliation procedure.
- `host.Open` never provisions. It verifies the published DID document, handle mapping, repository key, endpoint, current signed head, credential binding and password, and event state before serving.
- The production identity client uses public-address-only direct HTTPS, normal certificate validation, no proxy or redirects, and bounded responses. Isolated tests inject synthetic evidence instead.
- A publication error prevents HTTP routes from claiming health.
- Haven refuses non-loopback plain HTTP listeners. The operator owns the TLS front end, public routing, and backups.
- The separately configured service DID is a trust input, not independently published by this command.

## Logging

- Haven owns the process logger and builds it with zap from `HAVEN_LOG_LEVEL` and `HAVEN_LOG_FORMAT`.
- Haven passes the configured logger into Hearth's WebSocket handler through `NewHandlerWithLogger`. Hearth has no package-level logger or global logging state.
- Request records omit query strings, headers, bodies, passwords, tokens, and keys.
- Publisher and blob-collection failures are logged before routes become unavailable.

## Events

- Hearth's WebSocket adapter tracks live hijacked sessions so shutdown cancels idle subscribers before storage closes.
- The host drains outstanding intents after stopping admission.
- `go test ./internal/host` covers same-process physical reopen and an actual child-process restart: authenticated create and read, preserved legacy session, equal binary subscription frame after reopen, independently verified signed CAR, and rejection of a lost acknowledged log.
- Those loopback tests are not installed-SDK, real AppView, or browser UI evidence.

## AppView

- The optional AppView GET proxy signs one-minute method-bound service JWTs through Hearth's injected signer.
- It uses Haven's no-proxy, no-redirect, public-address-only verified HTTPS client.
- Local preference routes retain precedence over the catch-all AppView prefix.
- Injected-client unit tests prove routing and live session restrictions.
- An external SDK and AppView run proved real indexer delivery and proxy reads with certificate-verified tailnet transport. It did not exercise the production public-address dialer.

## PLC

- Haven optionally mounts owner-only PLC request and sign routes for an already published `did:plc`.
- A prepared host mounts only the submit route after explicit opt-in. An accepted signed import is required before any publication.
- A separately loaded rotation key, bounded directory reader, independent one-use terminal confirmation, and exact-current publisher compose Hearth's services.
- Local tests cover authenticated HTTP sign, submit, and retry with synthetic identity and a PLC directory, app-password denial, anchored key loading, and a fresh-process private PTY challenge with terminal restoration.
- An external run established publication and retry against a fresh private `@did-plc/server` with verified HTTPS. It did not establish public-directory publication, recovery, or operator deployment.

## OAuth

- `serve -oauth` mounts Hearth's strict OAuth discovery, PAR, browser owner consent, token and revocation, and DPoP resource authorizer.
- The owner password uses the same durable login-attempt budget as legacy auth. App passwords cannot approve consent.
- OAuth can write generic social records and access private preferences and GET-only AppView forwarding.
- OAuth cannot reach owner-only lifecycle, app-password, or PLC routes. It also cannot reach excluded `chat.`, `com.atproto.server.`, `com.atproto.identity.`, or `com.atproto.admin.` collections.
- Scoped authorization is renewed before each mutation, including accepted-receipt retries. Actor phase is checked too. OAuth and actor stores are not presented as one transaction.
- The production client-document fetcher uses verified public-only HTTPS.
- Host tests cover owner login, explicit broad consent, token redemption, replay rejection, scoped denial, a DPoP write after physical reopen, refresh, and explicit reset with synthetic documents and identity. These do not replace installed-client or trusted-TLS browser tests.
- Reset requires explicit `serve -oauth -oauth-reset` after restoring an older OAuth backup. Never use it on an ordinary restart.
- A trusted front end must preserve the configured public Host for OAuth routes.

## Evidence and limits

[Acceptance evidence](acceptance.md) records the external runs that exercised installed-SDK logins, AppView indexing, trusted-TLS browser controls, and two private PLC handoffs.

Public DNS handle proof, live PLC publication or recovery, installed-client OAuth, the official Bluesky UI, production public-address AppView transport, operational rollout, and live cutover remain unverified. New-DID account creation and a deployed public AppView are outside the supported single-actor profile.

Neither Haven nor Hearth integrates Sia yet. No live cutover or automatic old-database migration is authorized. See Hearth's [repository](https://github.com/LumeWeb/hearth) for its current capability list and evidence limits.
