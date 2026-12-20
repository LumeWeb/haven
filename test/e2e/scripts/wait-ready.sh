#!/bin/sh
set -eu

dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
url=${E2E_BASE_URL:-https://haven.e2e.internal:28443}
ca=${E2E_CA:-$dir/certs/root.crt}
addr=${E2E_ADDR:-127.0.0.1:28443}
host=${addr%:*}
port=${addr##*:}

for _ in $(seq 1 60); do
	if curl --resolve "haven.e2e.internal:$port:$host" --cacert "$ca" \
		-fsS "$url/xrpc/com.atproto.server.describeServer" >/dev/null; then
		exit 0
	fi
	sleep 2
done

echo "Haven did not become ready at $url" >&2
exit 1
