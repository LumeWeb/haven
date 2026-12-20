# Local social lexicons

`schemas/` contains 22 selected normative `app.bsky.*` and `com.atproto.*` JSON lexicons from the local `atproto` checkout at `760fb12a080c87cdfd0dae42ae833bad8bc20886` (dual MIT/Apache-2.0; license texts alongside this file). Their bytes match the SHA-256 digests in the upstream preservation fixture. Haven embeds these files, so record admission does not fetch schemas or depend on either checkout at runtime.

This is the previously exercised profile/post/like/follow and associated embedding closure, not an assertion of every Bluesky lexicon or a complete protocol conformance suite. Operators must update and test the catalog deliberately rather than treating an unknown schema as validated.
