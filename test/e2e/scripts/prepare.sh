#!/bin/sh
set -eu

dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
umask 077

. "$dir/versions.env"

if [ -f "$dir/.env" ]; then
	. "$dir/.env"
fi

rand_hex() {
	openssl rand -hex "$1"
}

make_certs() {
	certs="$dir/certs"
	mkdir -p "$certs"

	openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
		-keyout "$certs/root.key" \
		-out "$certs/root.crt" \
		-subj "/CN=Haven E2E Root CA" \
		-addext "basicConstraints=critical,CA:TRUE" \
		-addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1

	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 \
		-out "$certs/server.key" >/dev/null 2>&1
	openssl req -new -sha256 \
		-key "$certs/server.key" \
		-out "$certs/server.csr" \
		-subj "/CN=haven.e2e.internal" >/dev/null 2>&1

	san="DNS:haven.e2e.internal,DNS:pds.e2e.internal,DNS:plc.e2e.internal,DNS:migration.haven-e2e.org"
	case "${E2E_LAN_HOST:-}" in
	"" | lan.invalid) ;;
	*[!0-9.]*) san="$san,DNS:$E2E_LAN_HOST" ;;
	*) san="$san,IP:$E2E_LAN_HOST" ;;
	esac
	cat >"$certs/server.ext" <<EOF
basicConstraints=CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=$san
EOF

	openssl x509 -req -sha256 -days 825 \
		-in "$certs/server.csr" \
		-CA "$certs/root.crt" \
		-CAkey "$certs/root.key" \
		-CAcreateserial \
		-out "$certs/server.crt" \
		-extfile "$certs/server.ext" >/dev/null 2>&1

	rm -f "$certs/server.csr" "$certs/server.ext"
	chmod 600 "$certs/root.key" "$certs/server.key"
}

if [ ! -f "$dir/.env" ]; then
	postgres_password=$(rand_hex 16)
	cat >"$dir/.env" <<EOF
COMPOSE_PROJECT_NAME=haven-e2e
POSTGRES_USER=plc
POSTGRES_DB=plc
POSTGRES_PASSWORD=$postgres_password
PLC_ADMIN_SECRET=$(rand_hex 32)
PLC_ORIGIN=https://plc.e2e.internal
PDS_IMAGE=$PDS_IMAGE
PDS_HOSTNAME=pds.e2e.internal
PDS_SERVICE_DID=did:web:pds.e2e.internal
PDS_JWT_SECRET=$(rand_hex 32)
PDS_DPOP_SECRET=$(rand_hex 32)
PDS_ADMIN_PASSWORD=$(rand_hex 16)
PDS_PLC_ROTATION_KEY=$(rand_hex 32)
HAVEN_DID=did:plc:ewvi7nxzyoun6zhxrhs64oiz
HAVEN_HANDLE=alice.e2e.test
HAVEN_SERVICE_DID=did:web:haven.e2e.internal
HAVEN_ENDPOINT=https://haven.e2e.internal
HAVEN_KEY=$(rand_hex 32)
HAVEN_PASSWORD=$(rand_hex 16)
E2E_LAN_HOST=${E2E_LAN_HOST:-lan.invalid}
PLC_COMMIT=$PLC_COMMIT
CADDY_IMAGE=$CADDY_IMAGE
POSTGRES_IMAGE=$POSTGRES_IMAGE
GO_IMAGE=$GO_IMAGE
MAILDEV_IMAGE=$MAILDEV_IMAGE
EOF
	chmod 600 "$dir/.env"
fi

# The migration container runs as this uid so the prepared host's key-file
# ownership checks match the bind-mounted runtime directory.
if ! grep -q '^E2E_UID=' "$dir/.env"; then
	printf 'E2E_UID=%s\n' "$(id -u)" >>"$dir/.env"
	printf 'E2E_GID=%s\n' "$(id -g)" >>"$dir/.env"
fi

if [ ! -f "$dir/certs/root.crt" ] || [ ! -f "$dir/certs/server.crt" ] || [ ! -f "$dir/certs/server.key" ]; then
	make_certs
fi
