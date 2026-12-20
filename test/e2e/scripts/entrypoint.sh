#!/bin/sh
set -eu

if [ "${E2E_NO_CADDY:-0}" != "1" ]; then
	caddy run --config "${E2E_CADDY_CONFIG:-/etc/caddy/Caddyfile}" --adapter caddyfile &
fi
exec /usr/local/bin/haven-e2e
