#!/bin/bash
# Starts the offline stand-ins for Google on a private Docker network that
# has no route out: a mock of Google's APIs (TLS, a test CA) and a
# mitmproxy that answers oauth2.googleapis.com/token. Usage:
#   WORK=/tmp/aitp-agy-e2e ./setup.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-${TMPDIR:-/tmp}/aitp-agy-e2e}
NET=aitp-agy-e2e
mkdir -p "$WORK/certs" "$WORK/mitm" "$WORK/logs"
chmod 700 "$WORK"

# Two throwaway test CAs: CA1 signs mitmproxy's certificates (the token
# endpoint), CA2 the mock's. Both exist only in $WORK.
cd "$WORK/certs"
if [ ! -f ca1.pem ]; then
  for ca in ca1 ca2; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 -keyout $ca.key -out $ca.pem \
      -subj "/CN=aitp agy offline e2e $ca" -addext basicConstraints=critical,CA:TRUE \
      -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null
  done
  hosts="oauth2.googleapis.com www.googleapis.com play.googleapis.com daily-cloudcode-pa.googleapis.com cloudcode-pa.googleapis.com aicode.googleapis.com businessaicode.googleapis.com lh3.googleusercontent.com antigravity-unleash.goog storage.googleapis.com"
  san=$(printf 'DNS:%s,' $hosts); san=${san%,}
  printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$san" > leaf.ext
  openssl req -newkey rsa:2048 -nodes -keyout leaf.key -out leaf.csr -subj "/CN=www.googleapis.com" 2>/dev/null
  openssl x509 -req -in leaf.csr -CA ca2.pem -CAkey ca2.key -CAcreateserial -days 30 -extfile leaf.ext -out leaf.pem 2>/dev/null
  cat ca1.pem ca2.pem > bundle.pem
  cat ca1.key ca1.pem > "$WORK/mitm/mitmproxy-ca.pem"
  cp ca1.pem "$WORK/mitm/mitmproxy-ca-cert.pem"
fi

docker rm -f aitp-agy-e2e-mock aitp-agy-e2e-mitm >/dev/null 2>&1 || true
if docker network inspect $NET >/dev/null 2>&1; then
  INTERNAL=$(docker network inspect $NET --format '{{.Internal}}' 2>/dev/null || echo "false")
  if [ "$INTERNAL" != "true" ]; then
    echo "refusing to use existing Docker network $NET: Internal=$INTERNAL (expected true)" >&2
    exit 2
  fi
else
  docker network create --internal $NET >/dev/null
fi
aliases=""
for host in oauth2.googleapis.com www.googleapis.com play.googleapis.com daily-cloudcode-pa.googleapis.com cloudcode-pa.googleapis.com \
  aicode.googleapis.com businessaicode.googleapis.com lh3.googleusercontent.com antigravity-unleash.goog storage.googleapis.com; do
  aliases="$aliases --network-alias $host"
done
docker run -d --name aitp-agy-e2e-mock --network $NET $aliases \
  -v "$WORK/certs:/certs:ro" -v "$WORK/logs:/logs" -v "$HERE:/s:ro" --user "$(id -u):$(id -g)" \
  python:3.11-slim python -u /s/mock_google.py >/dev/null
docker run -d --name aitp-agy-e2e-mitm --network $NET \
  -v "$WORK/mitm:/mconf" -v "$WORK/logs:/logs" -v "$HERE:/s:ro" --user "$(id -u):$(id -g)" -e HOME=/tmp \
  --entrypoint mitmdump "${MITMPROXY_IMAGE:-mitmproxy/mitmproxy:12.3.2}" \
  --set confdir=/mconf --set upstream_cert=false --set connection_strategy=lazy --set http2=true \
  --allow-hosts '^oauth2\.googleapis\.com' -s /s/token_endpoint.py -q >/dev/null
sleep 2
docker ps --filter name=aitp-agy-e2e- --format '{{.Names}} {{.Status}}'
echo "work directory: $WORK"
