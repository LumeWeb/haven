# Docker e2e harness

`test/e2e` runs Haven against a real Bluesky PDS, a local PLC directory, Postgres, a mail sink, and a generated TLS edge. It covers the core active-host journeys and a full source-to-destination migration.

## What it proves

Phase 1 covers:

- `describeServer` through TLS.
- Legacy owner login.
- Record create, get, list, and delete.
- Blob upload and read.
- Preferences.
- App-password denial for private preferences.
- `subscribeRepos` replay.
- CLI help and unknown-command handling.
- Container restart with the same session, signed head, and event log.

Phase 2 covers:

- Account creation on the official PDS.
- Source service-auth admission into a prepared Haven actor.
- CAR import with an explicit import ID.
- Activation refused before destination publication.
- PLC submission from the prepared host.
- Activation accepted after destination publication.
- Migrated record read on the active host.
- Prepared and active restart recovery.
- Independent CAR commit signature verification.
- Source PDS deactivation after cutover.

AppView indexing and browser/Playwright lanes are deferred.

## Topology

| Service | Role | Reachability |
|---|---|---|
| `postgres` | PLC database | Internal only |
| `plc` | Pinned `did-method-plc` server | TLS through the Haven edge |
| `pds` | Official `ghcr.io/bluesky-social/pds` | TLS through the Haven edge |
| `maildev` | PDS mail sink | Local API on port 10880 |
| `haven` | Phase 1 test host and shared TLS edge | Host port 28443 |
| `migration` | Admission, prepared, activate, and active test host | Host port 28444 |

The Haven test host listens on loopback inside its container. Caddy runs in the same container and terminates TLS. The migration host follows the same rule with its own Caddy instance. Both edges trust the generated root CA.

The migration service is not part of `make e2e-up`. The migration test starts it with the Compose `migration` profile.

## Prerequisites

- Docker Engine with Compose v2 or later.
- Go 1.26.12, or a toolchain that can fetch it.
- `openssl` for certificate generation.
- Free host ports 28443, 28444, 10880, and 127.0.0.1:3001.

The first build pulls pinned images and builds the PLC server, which takes several minutes.

## Run

```sh
make e2e-up
make e2e-test
make e2e-down
```

Useful variants:

```sh
make e2e-logs
make e2e-clean
make e2e-check
```

`make e2e-test` writes its console transcript and JSON evidence under `test/e2e/artifacts`. Override `E2E_EVIDENCE_DIR` to keep evidence elsewhere.

`make e2e-check` fails if Git tracks an environment file, key, certificate, database, log, or generated runtime directory under `test/e2e`.

## Generated state

`test/e2e/scripts/prepare.sh` creates ignored files on first run:

- `.env` with random Postgres, PDS, PLC, and Haven secrets.
- `certs/root.crt`, `certs/root.key`, `certs/server.crt`, and `certs/server.key`.
- `runtime/` with the migration config, repository key, rotation key, and actor data.

The certificate SANs are `haven.e2e.internal`, `pds.e2e.internal`, `plc.e2e.internal`, and `migration.haven-e2e.org`. The migration hostname uses a public TLD because Hearth's PLC submit target rejects reserved endpoint domains.

Do not commit these files. `make e2e-down` removes containers and volumes. `make e2e-clean` also removes the generated files.

## Pinned inputs

`test/e2e/versions.env` pins:

- The official PDS image by digest.
- Caddy, Postgres, Go, and Maildev images by digest.
- The `did-method-plc` source by commit.

There are no floating `latest` tags.

## Security boundaries

- Haven keeps its production identity checks: private addresses, `localhost`, `.test` origins, untrusted certificates, proxies, and redirects are still rejected.
- Generated certificates are trusted. No client disables certificate verification.
- `NODE_EXTRA_CA_CERTS` is set only for the PDS container.
- The Docker socket is not mounted into Haven, PDS, PLC, or Postgres.
- Secrets are generated at runtime and live only in ignored files.
- The official PDS is local and disposable. Do not point the harness at a live PDS.

## Isolation and limits

- Tests run against one Compose project named `haven-e2e`.
- `make e2e-test` assumes `make e2e-up` has already succeeded.
- The migration test creates fresh random accounts and removes local migration data at the start.
- PDS accounts from earlier runs remain in the PDS volume until `make e2e-down`.
- The harness records protocol behavior. It does not change Haven behavior to make a test pass.
