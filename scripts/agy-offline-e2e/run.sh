#!/bin/bash
# Runs one scenario in a fresh container: an empty HOME, the real agy and the
# AITP program under test, only the private network (see setup.sh).
# Usage: WORK=/tmp/aitp-agy-e2e ./run.sh [--mode broker|gateway] <dir with the
#        linux agy program `antigravity`> <linux aitp program> [scenario]
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=${WORK:-${TMPDIR:-/tmp}/aitp-agy-e2e}
case "$WORK" in /?*) ;; *) echo "WORK must be an absolute directory" >&2; exit 2 ;; esac
[ "$WORK" != / ] || { echo "WORK must not be /" >&2; exit 2; }
MODE=broker
if [ "${1:-}" = "--mode" ]; then
  MODE="${2:?missing value for --mode}"
  shift 2
fi
case "$MODE" in
  broker) DEFAULT_SCENARIO=full.sh; RUNNER_IMAGE=ubuntu:24.04 ;;
  gateway) DEFAULT_SCENARIO=gateway.sh; RUNNER_IMAGE=python:3.11-slim ;;
  *) echo "unknown --mode: $MODE (expected broker or gateway)" >&2; exit 2 ;;
esac
AGY_DIR=$(cd "$1" && pwd)
AITP_BIN=$2
SCENARIO=${3:-$DEFAULT_SCENARIO}
[ -x "$AGY_DIR/antigravity" ] || { echo "no $AGY_DIR/antigravity" >&2; exit 2; }
[ -f "$WORK/certs/bundle.pem" ] || { echo "run setup.sh first" >&2; exit 2; }
# Verify the Docker network is strictly --internal before running (`B15`).
INTERNAL=$(docker network inspect aitp-agy-e2e --format '{{.Internal}}' 2>/dev/null || echo "false")
if [ "$INTERNAL" != "true" ]; then
  echo "refusing to run: Docker network aitp-agy-e2e is not internal (Internal=$INTERNAL)" >&2
  exit 2
fi
mkdir -p "$WORK/bin"; cp "$AITP_BIN" "$WORK/bin/aitp"; chmod 755 "$WORK/bin/aitp"
HOME_DIR="$WORK/home-${SCENARIO%.sh}"; rm -rf "$HOME_DIR"; mkdir -p "$HOME_DIR"
# The scenario writes only into a HOME that carries this marker.
: > "$HOME_DIR/.aitp-agy-offline-e2e-home"
: > "$WORK/logs/token-endpoint.log"
# The test CAs are the container's whole trust store; agy never updates
# itself; the only proxy is the mitmproxy (the token endpoint only).
docker run --rm --network aitp-agy-e2e \
  -v "$AGY_DIR:/opt/agy:ro" -v "$WORK/bin:/opt/aitp:ro" -v "$HOME_DIR:/home/u" \
  -v "$WORK/certs/bundle.pem:/etc/ssl/certs/ca-certificates.crt:ro" -v "$HERE:/s:ro" \
  -v "$WORK/logs:/logs" \
  -e AITP_AGY_OFFLINE_E2E=container -e HOME=/home/u -e USER=u -e TERM=dumb -e SHELL=/bin/bash -e AGY_CLI_DISABLE_AUTO_UPDATE=1 \
  -e HTTPS_PROXY=http://aitp-agy-e2e-mitm:8080 -e HTTP_PROXY=http://aitp-agy-e2e-mitm:8080 \
  -e PATH=/home/u/.local/bin:/usr/local/bin:/usr/bin:/bin -e AITP_INSTALL_DIR=/home/u/.local/bin \
  -w /home/u --user "$(id -u):$(id -g)" "$RUNNER_IMAGE" bash "/s/$SCENARIO"
