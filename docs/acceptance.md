# Acceptance evidence

Haven's normal Go suite uses synthetic identities and loopback servers. This note records the two external disposable runs that went beyond that. Private fixtures, credentials, logs, and generated identities are not part of this repository.

## Installed SDK and AppView

Two fresh `did:plc` identities with `.test` handles ran against a private PLC fixture and a real `@atproto/bsky` AppView. The installed `@atproto/api` SDK verified owner logins, profile and post writes, signed CAR exports against the published PLC repository keys, AppView indexing, like and follow with reversals, avatar upload, and byte-identical blob retrieval through a verified HTTPS reverse proxy. A small browser fixture exercised two owner sessions, indexed profile and avatar reads, like and follow controls, a post created in the browser, and a 375px layout after a physical reopen.

## Installed SDK migration and PLC

One fresh `did:plc` identity moved from a source host to a prepared destination and then to a third host. The installed SDK drove source writes, source-signed service tokens, existing-DID account creation, CAR imports, PLC recommendation and signing, source deactivation, directory submission, retry after reopen, activation, and reads and writes after each move. A private `@did-plc/server` accepted genesis and one publication per move. Go verified source and destination CAR signatures, the retained tree under a new signed revision, and the accepted PLC operation chain.

## Limits

Neither run establishes public DNS handle proof, public PLC publication or recovery, installed-client OAuth, the official Bluesky UI, production public-address AppView transport, operational rollout, or a live cutover. The external tests remain opt-in: `TestExternalAcceptance` and `TestExternalPLCMigration` require private fixture directories and are skipped by ordinary `go test`. The normal suite does not require Node, a public PLC, or an AppView.
