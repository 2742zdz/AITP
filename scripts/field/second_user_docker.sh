#!/usr/bin/env bash
# Field gate 1 on Linux without touching the host's accounts: a disposable
# container (no network) with two fresh ordinary users runs second_user.sh
# as root with --owner, so both users are real OS accounts of that container.
#
# Usage: scripts/field/second_user_docker.sh --aitp PATH --image IMAGE
# IMAGE: any glibc Linux image with bash, python3, curl and runuser
# (util-linux), compatible with the binary (for a release build: Ubuntu
# 22.04 or newer with python3 and curl installed).
set -euo pipefail
AITP= IMAGE=
while [ $# -gt 0 ]; do
  case "$1" in
    --aitp) AITP=$2; shift 2 ;;
    --image) IMAGE=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$AITP" ] && [ -n "$IMAGE" ] || { echo "usage: $0 --aitp PATH --image IMAGE" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
AITP=$(cd "$(dirname "$AITP")" && pwd)/$(basename "$AITP")
exec docker run --rm --network none \
  -v "$REPO:/kit:ro" -v "$AITP:/opt/aitp-under-test:ro" "$IMAGE" \
  bash -c 'set -e
    useradd -m -s /bin/bash field-owner
    useradd -m -s /bin/bash field-other
    cat /etc/os-release | sed -n "s/^PRETTY_NAME=//p"
    /kit/scripts/field/second_user.sh --aitp /opt/aitp-under-test --owner field-owner --other field-other'
