# Haven

Haven is a single-user host composed from [Hearth](https://github.com/LumeWeb/hearth). It owns the listener, signing-key custody, separately persisted actor and event authorities, and local file-backed immutable blocks and blobs. Hearth owns the signed-repository and HTTP/WebSocket protocol rules. Sia is deferred; Hearth does not require SQL or Sia.

Haven is not a production PDS. Do not substitute it for a live PDS.

## Commands

| Command | Purpose |
|---|---|
| `init` | Provision one active actor. |
| `prepare-import` | Stage an unpublished actor from published source evidence. |
| `serve-admission` | Serve source-authorized `createAccount` for an existing DID. |
| `import-repo` | Import one bounded private CAR. |
| `serve-import` | Serve owner-only import HTTP on loopback. |
| `activate-import` | Activate an accepted import after destination publication. |
| `serve` | Serve an active actor. |

`init` and `serve` require an independently published actor DID document, a matching destination K256 signing key, a matching DNS TXT or HTTPS handle proof, and a configured service DID. The public PDS endpoint must be HTTPS.

`serve` listens only on loopback. A separately managed trusted-TLS reverse proxy must expose it. The commands do not deploy TLS, create or recover a DID, operate a public AppView, or perform a migration cutover. Prepared actors cannot use ordinary `serve`.

The CLI is provisional.

## First run

This example uses an already published, disposable identity. It is not a request to create one.

```sh
GOTOOLCHAIN=local GOPROXY=off go run ./cmd/haven init \
  -data-dir /private/haven -did did:plc:YOUR_OWN_DID \
  -service-did did:web:pds.example.org -handle your-owned-handle.example.org \
  -endpoint https://pds.example.org \
  -key-file /private/owner-key -password-file /private/owner-password

GOTOOLCHAIN=local GOPROXY=off go run ./cmd/haven serve \
  -data-dir /private/haven -did did:plc:YOUR_OWN_DID \
  -service-did did:web:pds.example.org -handle your-owned-handle.example.org \
  -endpoint https://pds.example.org \
  -key-file /private/owner-key -password-file /private/owner-password \
  -listen 127.0.0.1:3000
```

## Migration path

1. Prepare. `prepare-import` verifies the still-published source DID key, handle, and fixed source HTTPS endpoint. It also verifies a fresh source-signed, destination-service-bound `createAccount` service JWT from `-source-auth-file`. It requires a distinct destination K256 signing key and creates an inert actor.
2. Admit. `serve-admission -source-endpoint URL` exposes only `createAccount` for that existing DID. The incoming request must carry the source service JWT, and its password must match the private operator password file. The command returns an inactive owner session. It cannot create a new DID.
3. Import. `import-repo -source-car-file FILE -import-id ID` accepts one private CAR against the pinned source. Reuse the ID on retries. `serve-import` offers the same import over loopback with an owner Bearer session and the standard `importRepo` request. Without `X-Import-ID`, it derives a stable ID from the first 16 bytes of the CAR SHA-256 digest and returns it in `X-Import-ID`. Import does not make a prepared actor public.
4. Activate. After an operator independently publishes the destination DID key, handle, and HTTPS endpoint, `activate-import -import-id ID` checks that publication and the accepted import before changing the actor phase. Only then does ordinary `serve` open the actor and publish its queued events.

An interrupted preparation can leave inert state that requires explicit operator reconciliation. Only explicit `serve-import -plc-submit` can submit a PLC operation from a prepared host, and only after an accepted import and fresh owner authorization. None of these commands moves existing live data by itself.

## PLC and service tokens

- `serve -plc-operator` enables owner-only signing on a published `did:plc` identity.
- `-plc-submit` enables exact directory submission on a published host. A prepared `serve-import` host can use it only after an accepted source-signed CAR.
- Both options require `-plc-rotation-key-file` with a distinct private rotation key.
- Operator signing requires a private foreground controlling terminal. Do not enable PLC effects against a live identity as an experiment.
- `serve -migration-destination did:...` enables owner-only `getServiceAuth` for `com.atproto.server.createAccount` at that fixed destination. The token is bound to the currently published source key and lasts 60 seconds by default. An explicit `exp` can request at most one hour. App passwords cannot obtain it.
- Migration-enabled and PLC-operator hosts expose their fixed public signing key and an owner-only DID credential recommendation. Opt-in PLC recommendations fetch current directory rotation keys and include the separately guarded operator key. A recommendation does not publish a change.

`serve-import` exposes legacy sessions, `importRepo`, the configured public signing key, and the owner-only DID credential recommendation. It does not expose the prepared repository, blobs, general discovery, or subscription.

## AppView forwarding

`-appview-did` and `-appview-url` enable GET-only authenticated `app.bsky.*` forwarding. Each request uses a method- and audience-bound one-minute service JWT. The outbound client requires verified public HTTPS and never forwards caller credentials.

Configuration alone is not AppView delivery evidence. External acceptance demonstrated real indexing with a TLS-verifying fixture client. See [acceptance evidence](docs/acceptance.md).

## OAuth

`serve -oauth` mounts Hearth's authorization-server, browser owner-consent, and DPoP resource flows. `-oauth-reset` requires `serve -oauth` and revokes all OAuth grants and proof state before opening the listener. Normal operation never resets OAuth on restart.

A trusted front end must preserve the configured public Host for OAuth routes.

## Files and permissions

- The repository key file contains a 32-byte lowercase hex K256 secret or its private multibase encoding.
- The PLC rotation key file must contain exactly 64 lowercase hex characters, with an optional final newline.
- Key and rotation-key files must be regular, single-link files owned by the running user. The password file has the same ownership and mode rules and may end with one newline.
- The rotation key must not have writable or symlinked ancestors. It cannot reside beneath `/tmp` or any group-writable or other-writable ancestor.
- The data directory must be private, mode `0700`.
- Never place secrets in shell arguments, the source tree, or test fixtures. None of these commands creates a DID or generates a key.

## Data and startup

- The actor SQLite database records the unpublished prepared phase, source admission pin, inactive import receipt/index/event acceptance, persisted record count and digest, and blob generation.
- The event log lives in a separate SQLite database.
- OAuth, when enabled, owns a separate actor/issuer-bound `oauth.sqlite` outside the legacy credential and actor transaction.
- Earlier scratch formats and the reference PDS database are rejected without automatic migration.

Initialization is not a cross-store transaction. If it stops between signed genesis and credential setup, startup refuses the incomplete actor instead of guessing a repair. Back up the private directory as a consistent set. Do not roll back its event log separately from actor state.

At startup, Haven does the following:

- Verifies the published identity, signed current head, and credential binding.
- Idempotently drains accepted event intents.
- Compares actor accepted high water with the durable event log. A missing acknowledged log blocks startup.

A restored older OAuth snapshot may resurrect an old grant. Use explicit `-oauth-reset` before exposing that restore, not as a routine restart flag.

Owner-only `checkAccountStatus` measures current signed repository blocks and records, current referenced blobs, and independently registered uploads. Its DID flag checks fresh published evidence. It is not a cross-store transaction.

Background publisher errors make routes unavailable.

Shutdown stops HTTP admission, cancels hijacked WebSockets and operator exchanges, waits for admitted handlers before closing storage, and attempts a bounded drain. If handlers cannot drain, storage is retained until process exit rather than closed underneath them. No cross-store atomicity is claimed.

## Logging

Haven writes structured zap records to stderr. `HAVEN_LOG_LEVEL` accepts
`debug`, `info`, `warn`, `error`, `dpanic`, `panic`, or `fatal`. `HAVEN_LOG_FORMAT`
accepts `console` or `json`. The defaults are `info` and `console`.

Each HTTP request records the method, path without its query string, status,
response bytes, and duration. Host open, close, publisher failure, blob
collection failure, shutdown, and denied WebSocket subscriptions are also
logged. Passwords, tokens, keys, headers, bodies, and query strings are not
logged. Command status messages remain on stdout.

## Tests and evidence

Offline host tests cover:

- Authenticated record writes, surviving sessions, and identical binary event replay.
- Process restart through a fresh OS child, signed CAR verification after restart, and refusal of a rolled-back log.
- Prepared import and published-destination activation with synthetic identity evidence.
- Opt-in PLC signing and publication with a synthetic directory and controlled PTY.
- An OAuth PAR, owner login, explicit consent, token, DPoP XRPC write, physical reopen, refresh, and reset journey.

OAuth document fixtures and loopback requests are isolated. The production metadata client uses public-address-only verified HTTPS with no proxy or redirects. These offline tests do not establish live publication or operational rollout.

The Docker harness runs the core journeys and a full official-PDS migration against generated TLS. See [Docker e2e](docs/e2e.md).

[Acceptance evidence](docs/acceptance.md) records the external runs:

- Installed legacy SDKs and real AppView indexing.
- Trusted-TLS rendered controls.
- Two private PLC handoffs with signed CAR checks and physical reopen, all with disposable local identity.

Public DNS handle proof, live PLC publication or recovery, installed-client OAuth, the official Bluesky UI, production public-address AppView transport, operational rollout, and live cutover remain unverified.

New-DID account creation and a deployed public AppView are outside the supported single-actor profile. Neither Haven nor Hearth integrates Sia yet. No automatic old-database migration is authorized.

## Module status

Haven consumes Hearth as the published `go.lumeweb.com/hearth` module. `go.lumeweb.com/haven` remains a provisional module identifier, and its canonical path requires operator confirmation. Hearth has no semantic-version tags yet, so the dependency is pinned to a `develop` pseudo-version.

See the [integration boundary](docs/integration.md), [Docker e2e](docs/e2e.md), and [acceptance evidence](docs/acceptance.md).
