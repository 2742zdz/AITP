#!/usr/bin/env bash
# Field gate 4: upgrade round trip old 0.1.x -> new -> old (key changed by the
# old program) -> new, following README "Going back to 0.1.x" step by step.
#
# Linux and macOS. Everything happens in a new temporary directory: HOME,
# AITP_HOME, CLAUDE_CONFIG_DIR, CODEX_HOME, TMPDIR and XDG_* point into it,
# proxy variables are removed and AITP_UPSTREAM_PROXY=direct. The installed
# program is "$HOME/.local/bin/aitp" of that directory, always called by
# absolute path; PATH holds no aitp (checked) and, on Linux, starts with a
# systemctl that always fails, so aitp runs its own background proxy and
# never installs a user service. On macOS the proxy runs in the foreground
# (AITP_SKIP_START=1, started by this script): launchd is never touched, so
# README step 2 (`aitp --environment claude stop`) is replaced there by
# stopping that process (reported as such).
#
# Gateway: scripts/e2e/mock_gateway.py on loopback with synthetic keys.
#
# Checked after every step: a request through the proxy reaches the Gateway
# with that step's key; CA (path + sha256) and listen port unchanged; the
# Codex files (init-codex at the start) unchanged; the provider store
# (providers.json, with a manual provider added after the first upgrade)
# unchanged by the old program and still complete after the second upgrade.
#
# Usage:
#   scripts/field/rollback_drill.sh --new PATH --old PATH --old-release-dir DIR --old-version X.Y.Z \
#     [--claude PATH] [--foreground] [--keep]
# --old-version: the release the old program must belong to (its signed
# manifest must name it; checked before the old program runs at all).
# --foreground: the macOS proxy mode on Linux too (to rehearse it).
# --claude: README step 5 also starts Claude Code again (`claude -p`), on the
# old program (s3) and after the installer-path upgrade (s4b); without it a
# request through the proxy stands in for it (reported).
# Every aitp / Claude Code call has a timeout (TMO seconds, default 180;
# exit 124 = timed out, counted as a failure).
# --old-release-dir: the old release's assets with aitp-manifest.json and
# aitp-manifest.json.minisig (README step 3 checks the program against them).
# Exit status: 0 every check passed; 1 a check failed; 2 setup error; 3
# cleanup failed.
set -u -o pipefail
unset EXTRA_ENV RUN_EXEC   # never taken from the caller's environment

NEW= OLD= OLD_VERSION= RELEASE_DIR= KEEP=0 FORCE_FG=0 CLAUDE=
while [ $# -gt 0 ]; do
  case "$1" in
    --new) NEW=$2; shift 2 ;;
    --old) OLD=$2; shift 2 ;;
    --old-release-dir) RELEASE_DIR=$2; shift 2 ;;
    --old-version) OLD_VERSION=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    --foreground) FORCE_FG=1; shift ;;
    --claude) CLAUDE=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$NEW" ] && [ -n "$OLD" ] && [ -n "$RELEASE_DIR" ] && [ -n "$OLD_VERSION" ] || {
  echo "usage: $0 --new PATH --old PATH --old-release-dir DIR --old-version X.Y.Z [--claude PATH] [--foreground] [--keep]" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
NEW=$(cd "$(dirname "$NEW")" && pwd)/$(basename "$NEW")
OLD=$(cd "$(dirname "$OLD")" && pwd)/$(basename "$OLD")
RELEASE_DIR=$(cd "$RELEASE_DIR" && pwd)
case "$(uname -s)" in
  Linux) OS=linux MODE=background ;;
  Darwin) OS=macos MODE=foreground ;;
  *) echo "Linux or macOS only (Windows: rollback_drill.ps1)" >&2; exit 2 ;;
esac
[ "$FORCE_FG" = 1 ] && MODE=foreground
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); echo "[PASS] $*"; }
fail() { FAIL=$((FAIL + 1)); echo "[FAIL] $*"; }
info() { echo "[INFO] $*"; }
check() { # check "<description>" <command...>
  local what=$1; shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}
sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -c1-64; else shasum -a 256 "$1" | cut -c1-64; fi; }
short_hash() { printf %s "$1" | { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; } | cut -c1-12; }

W= GW_PID= FG_PID= CLEANUP_FAILED=0
cleanup() {
  set +e
  trap '' INT TERM
  stop_fg
  if [ "$OS" = linux ] && [ -n "$W" ] && [ -x "$W/home/.local/bin/aitp" ]; then
    run_env "$W/home/.local/bin/aitp" --environment claude stop >/dev/null 2>&1
    run_env "$W/home/.local/bin/aitp" --environment codex stop >/dev/null 2>&1
  fi
  if [ -n "$GW_PID" ]; then kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null; fi
  if [ "$OS" = linux ] && [ -n "$W" ]; then
    # Only processes whose environment has exactly this run's AITP_HOME.
    for p in /proc/[0-9]*; do
      if [ -O "$p" ] && { tr '\0' '\n' < "$p/environ"; } 2>/dev/null | grep -Fqx "AITP_HOME=$W/home/.aitp"; then
        echo "cleanup: killing leftover ${p#/proc/}: $({ tr '\0' ' ' < "$p/cmdline"; } 2>/dev/null | cut -c1-60)"; kill -9 "${p#/proc/}" 2>/dev/null
      fi
    done
    sleep 0.5
    for p in /proc/[0-9]*; do
      if [ -O "$p" ] && { tr '\0' '\n' < "$p/environ"; } 2>/dev/null | grep -Fqx "AITP_HOME=$W/home/.aitp"; then
        echo "CLEANUP FAILED: ${p#/proc/} still runs"; CLEANUP_FAILED=1
      fi
    done
  fi
  case "$W" in
    */aitp-field-rollback.*)
      if [ "$KEEP" = 1 ]; then echo "kept: $W"; else rm -rf -- "$W" || CLEANUP_FAILED=1; fi ;;
  esac
}
trap 'exit 130' INT TERM
trap cleanup EXIT

W=$(mktemp -d "${TMPDIR:-/tmp}/aitp-field-rollback.XXXXXX") || exit 2
chmod 700 "$W"
H=$W/home
mkdir -p "$H/.local/bin" "$W/tmp" "$W/shim" "$W/work" "$W/evidence"
INSTALLED=$H/.local/bin/aitp

# The one environment every aitp call gets (as scripts/e2e sanitized_env).
# RUN_EXEC=1 replaces the calling (background) subshell, so $! is the process.
run_env() {
  set -- env -i PATH="$W/shim:/usr/bin:/bin:/usr/sbin:/sbin" HOME="$H" USER="${USER:-field}" \
    LOGNAME="${LOGNAME:-field}" LANG=C.UTF-8 TMPDIR="$W/tmp" XDG_CONFIG_HOME="$H/.config" \
    XDG_DATA_HOME="$H/.local/share" XDG_CACHE_HOME="$H/.cache" XDG_STATE_HOME="$H/.local/state" \
    AITP_HOME="$H/.aitp" CLAUDE_CONFIG_DIR="$H/.claude" CODEX_HOME="$H/.codex" AITP_UPSTREAM_PROXY=direct \
    ${EXTRA_ENV:-} "$@"
  if [ "${RUN_EXEC:-0}" = 1 ]; then exec "$@"; fi
  python3 -I -B -c "$TIMEOUT_PY" "${TMO:-180}" "$@"
}
# A timeout wrapper that also exists on macOS (no coreutils `timeout`).
TIMEOUT_PY='
import subprocess, sys
try:
    sys.exit(subprocess.run(sys.argv[2:], timeout=float(sys.argv[1])).returncode)
except subprocess.TimeoutExpired:
    print("TIMEOUT after %s s" % sys.argv[1], file=sys.stderr)
    sys.exit(124)
'
# 0 only when nothing listens (connection refused); 1 when it accepts; 2 otherwise.
refused() {
  python3 -I -B -c '
import socket, sys
h, p = sys.argv[1].rsplit(":", 1)
try:
    socket.create_connection((h, int(p)), 2).close()
except ConnectionRefusedError:
    sys.exit(0)
except OSError:
    sys.exit(2)
sys.exit(1)' "$1"
}
if [ "$OS" = linux ]; then
  printf '#!/bin/sh\necho FIELD-SHIM >&2\nexit 1\n' > "$W/shim/systemctl"
  chmod 700 "$W/shim/systemctl"
  probe=$(run_env systemctl --probe 2>&1); rc=$?
  [ "$rc" = 1 ] && [ "$probe" = FIELD-SHIM ] || { echo "STOP: the systemctl shim does not run (noexec $TMPDIR?)"; exit 2; }
fi
if run_env sh -c 'command -v aitp' >/dev/null 2>&1; then
  echo "STOP: an aitp is on the sanitized PATH: $(run_env sh -c 'command -v aitp')"; exit 2
fi

# ---------------------------------------------------------------- Gateway
rand() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }
KA="sk-field-A-$(rand)" KA2="sk-field-A2-$(rand)" KC="sk-field-C-$(rand)" KM="sk-field-M-$(rand)"
GW_LOG=$W/gateway.jsonl
RUN_EXEC=1 run_env python3 -I -B "$REPO/scripts/e2e/mock_gateway.py" --id A --log "$GW_LOG" --health \
  --accept-key "$KA" --accept-key "$KA2" --accept-key "$KC" --accept-key "$KM" > "$W/gateway.out" 2>&1 &
GW_PID=$!
GW_PORT=
for _ in $(seq 100); do
  GW_PORT=$(sed -n 's/^READY port=//p' "$W/gateway.out"); [ -n "$GW_PORT" ] && break; sleep 0.1
done
[ -n "$GW_PORT" ] || { echo "STOP: gateway did not start"; cat "$W/gateway.out"; exit 2; }
GW="http://127.0.0.1:$GW_PORT"

# ---------------------------------------------------------------- helpers
json_get() { # json_get FILE python-expression-on-d
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null
}
listen() { json_get "$H/.aitp/config.json" 'd["listen"]'; }
ca_path() { json_get "$H/.aitp/config.json" 'd["ca_cert_path"]'; }
token() { json_get "$H/.claude/settings.json" 'd["env"]["CLAUDE_CODE_OAUTH_TOKEN"]'; }
listening() { python3 -I -c 'import socket,sys; h,p=sys.argv[1].rsplit(":",1); socket.create_connection((h,int(p)),1).close()' "$1" 2>/dev/null; }
wait_listening() { for _ in $(seq 150); do listening "$1" && return 0; sleep 0.1; done; return 1; }
codex_digest() { # sha256 of every file under CODEX_HOME (path + content); empty when there is none
  [ -n "$(find "$H/.codex" -type f ! -name '*.log' ! -name '*.lock' 2>/dev/null | head -n 1)" ] || return 0
  (cd "$H/.codex" 2>/dev/null && find . -type f ! -name '*.log' ! -name '*.lock' | LC_ALL=C sort | while read -r f; do
    printf '%s %s\n' "$f" "$(sha "$f")"; done) | { if command -v sha256sum >/dev/null; then sha256sum; else shasum -a 256; fi; } | cut -c1-16
}
providers_ids() { # "id:name" of every provider; field-keep with a digest of its whole entry
  python3 -I -B "$REPO/scripts/field/probe.py" store-ids --store "$H/.aitp/providers.json" --whole field-keep 2>/dev/null
}
codex_route() { # digest of the Codex route AITP keeps in config.json (providers.codex)
  python3 -I -B -c 'import json,sys,hashlib; d=json.load(open(sys.argv[1])); c=(d.get("providers") or {}).get("codex"); print(hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest()[:16] if c else "")' "$H/.aitp/config.json" 2>/dev/null
}
active_key_tail() { # last four characters shown for the active provider
  run_env "$INSTALLED" provider list --json 2>/dev/null | python3 -I -B -c 'import json,sys; print(",".join(p["key"] for p in json.load(sys.stdin)["providers"] if p["active"]))' 2>/dev/null
}
install_program() { # install_program SRC: replace the installed program, verified
  cp "$1" "$INSTALLED.tmp" && chmod 755 "$INSTALLED.tmp" && mv -f "$INSTALLED.tmp" "$INSTALLED" \
    && cmp -s "$1" "$INSTALLED" || { echo "STOP: could not install $1 as $INSTALLED"; exit 2; }
}
claude_turn() { # claude_turn LABEL KEY: README step 5 "start Claude Code again"
  [ -n "$CLAUDE" ] || { info "$1: no --claude: the request through the proxy stands in for starting Claude Code"; return; }
  local before after got
  before=$(wc -l < "$GW_LOG")
  TMO=300 run_env env DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1 "$CLAUDE" -p "Reply with ok." > "$W/evidence/$1-claude.out" 2>&1
  local rc=$?
  got=$(tail -n +"$((before + 1))" "$GW_LOG" | python3 -I -B -c '
import json,sys
hs={(json.loads(l)["headers"].get("authorization") or "").split("sha256=")[-1].rstrip(")") for l in sys.stdin if "\"/v1/messages\"" in l and "\"request\"" in l}
print(",".join(sorted(hs)))')
  if [ "$rc" = 0 ] && [ "$got" = "$(short_hash "$2")" ]; then
    pass "$1: Claude Code started again is answered through the proxy with this step's key"
  else
    fail "$1: Claude Code started again (exit $rc, Gateway saw keys [${got}], expected $(short_hash "$2"))"
  fi
}
# One streaming /v1/messages through the proxy with the token Claude Code
# would send now; passes when the Gateway logged it with key $1.
request_with() {
  local key=$1 label=$2 tag code got
  tag="field-$label-$(rand | cut -c1-6)"
  code=$(curl -q -sS -m 60 --noproxy '' -x "http://$(listen)" --cacert "$(ca_path)" -o "$W/evidence/$label.body" -w '%{http_code}' \
    -H "authorization: Bearer $(token)" -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' \
    -H "x-e2e-tag: $tag" --data '{"model":"claude-field","max_tokens":16,"stream":true,"messages":[{"role":"user","content":"field"}]}' \
    https://api.anthropic.com/v1/messages 2>"$W/evidence/$label.curl.err" || true)
  got=$(python3 -I -c '
import json,sys
for line in open(sys.argv[1]):
    r=json.loads(line)
    if r.get("event")=="request" and r.get("tag")==sys.argv[2]:
        a=r["headers"].get("authorization") or ""
        print(a.split("sha256=",1)[1].rstrip(")") if "sha256=" in a else "no-bearer"); break' "$GW_LOG" "$tag" 2>/dev/null)
  if [ "$code" = 200 ] && [ "$got" = "$(short_hash "$key")" ] && grep -q message_stop "$W/evidence/$label.body"; then
    pass "$label: request through the proxy reaches the Gateway with this step's key (HTTP $code)"
  else
    fail "$label: request through the proxy reaches the Gateway with this step's key (HTTP $code, gateway saw ${got:-nothing}, expected $(short_hash "$key"))"
  fi
}
start_fg() { # macOS: the proxy in the foreground mode (no launchd)
  RUN_EXEC=1 run_env "$INSTALLED" > "$W/proxy-fg.log" 2>&1 &
  FG_PID=$!
  wait_listening "$(listen)" || fail "foreground proxy listens on $(listen)"
}
stop_fg() { # SIGTERM, then SIGKILL after 10 s; a survivor is a failure
  [ -n "$FG_PID" ] || return 0
  kill "$FG_PID" 2>/dev/null
  for _ in $(seq 100); do kill -0 "$FG_PID" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$FG_PID" 2>/dev/null; then kill -9 "$FG_PID" 2>/dev/null; sleep 0.5; fi
  kill -0 "$FG_PID" 2>/dev/null && { fail "foreground proxy $FG_PID did not stop"; CLEANUP_FAILED=1; }
  wait "$FG_PID" 2>/dev/null; FG_PID=
}
init_installed() { # init_installed KEY [VAR=value...]  (as the installer and README step 4 run it)
  local key=$1; shift
  local skip=; [ "$MODE" = foreground ] && skip=AITP_SKIP_START=1
  EXTRA_ENV="$skip $*" run_env "$INSTALLED" --environment claude init --base-url "$GW" --api-key "$key" \
    > "$W/evidence/init-$STEP.out" 2>&1
}
record() { # record LABEL: listen, CA, Codex digest, provider store
  eval "LISTEN_$1=\$(listen)"; eval "CA_$1=\$(ca_path)"
  eval "CASHA_$1=\$(sha \"\$(ca_path)\")"; eval "CODEXF_$1=\$(codex_digest)"; eval "CODEXR_$1=\$(codex_route)"
  if [ -f "$H/.aitp/providers.json" ]; then eval "STORE_$1=\$(sha \"$H/.aitp/providers.json\")"; else eval "STORE_$1=none"; fi
  info "$1: listen=$(listen) ca=$(ca_path) ca_sha=$(sha "$(ca_path)" | cut -c1-16) codex=$(codex_digest) codex_route=$(codex_route) providers.json=$(eval echo \$STORE_$1 | cut -c1-16) providers=[$(providers_ids)]"
}
same_as_first() { # CA path + digest, listen port, Codex files and route
  local l c s xf xr
  eval "l=\$LISTEN_$1 c=\$CA_$1 s=\$CASHA_$1 xf=\$CODEXF_$1 xr=\$CODEXR_$1"
  check "$1: CA path and sha256 unchanged since step 1" [ "$c" = "$CA_s1" -a "$s" = "$CASHA_s1" -a -n "$s" ]
  check "$1: listen port unchanged since step 1 ($LISTEN_s1 -> $l)" [ "$l" = "$LISTEN_s1" ]
  check "$1: Codex files and route captured and unchanged since step 1" \
    [ -n "$CODEXF_s1" -a -n "$CODEXR_s1" -a "$xf" = "$CODEXF_s1" -a "$xr" = "$CODEXR_s1" ]
}

# doctor must exit 0 (the mock Gateway answers GET /health, as doctor expects).
doctor_check() { # doctor_check LABEL
  local out="$W/evidence/doctor-$(printf %s "$1" | tr -c "A-Za-z0-9" "_").out" rc
  run_env "$INSTALLED" --environment claude doctor claude > "$out" 2>&1; rc=$?
  if [ "$rc" = 0 ]; then
    pass "$1: \`aitp --environment claude doctor claude\` exits 0"
  else
    fail "$1: \`aitp --environment claude doctor claude\` (exit $rc)"
    grep -E '^(FAIL|WARN)' "$out" | sed 's/^/        /'
  fi
}

echo "workspace: $W ($OS, proxy mode $MODE)"
[ "$(sha "$NEW")" != "$(sha "$OLD")" ] || { echo "STOP: new and old are the same file"; exit 2; }
# The old program is verified before it runs at all (not even --version):
# its SHA-256 is in the release's manifest, the manifest names
# --old-version and its signature verifies with the release key.
verify_old() {
  local asset want named
  asset=$(basename "$OLD")
  want=$(python3 -I -B -c 'import json,sys; print(json.load(open(sys.argv[1]))["assets"][sys.argv[2]]["sha256"])' "$RELEASE_DIR/aitp-manifest.json" "$asset" 2>/dev/null)
  named=$(json_get "$RELEASE_DIR/aitp-manifest.json" 'd["version"]')
  [ -n "$want" ] && [ "$(sha "$OLD")" = "$want" ] && [ "$named" = "$OLD_VERSION" ] || return 1
  if command -v minisign >/dev/null; then
    minisign -V -P RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A \
      -m "$RELEASE_DIR/aitp-manifest.json" -x "$RELEASE_DIR/aitp-manifest.json.minisig" > "$W/evidence/minisign.out" 2>&1
  else
    python3 -I -B "$REPO/scripts/release_manifest.py" verify --manifest "$RELEASE_DIR/aitp-manifest.json" \
      --dist "$RELEASE_DIR" --version "$OLD_VERSION" > "$W/evidence/manifest-verify.out" 2>&1
  fi
}
verify_old || { echo "STOP: $OLD is not the signed release $OLD_VERSION of $RELEASE_DIR"; exit 2; }
echo "old release $OLD_VERSION: SHA-256, manifest version and signature verified"
echo "new: $NEW ($(run_env "$NEW" --version 2>&1)) sha256=$(sha "$NEW" | cut -c1-16)"
echo "old: $OLD ($(run_env "$OLD" --version 2>&1)) sha256=$(sha "$OLD" | cut -c1-16)"

# ------------------------------------------------- step 1: old 0.1.x installed
STEP=s1
install_program "$OLD"
init_installed "$KA"; rc=$?
check "s1 (old): init exit 0" [ "$rc" = 0 ]
EXTRA_ENV="$([ "$MODE" = foreground ] && echo AITP_SKIP_START=1)" run_env "$INSTALLED" init-codex --base-url "$GW" --api-key "$KC" \
  > "$W/evidence/init-codex.out" 2>&1
check "s1 (old): init-codex exit 0 (Codex config to carry through)" [ $? = 0 ]
[ "$MODE" = foreground ] && start_fg
[ "$MODE" = background ] && { wait_listening "$(listen)" || fail "s1: background proxy listens"; }
request_with "$KA" s1-old
check "s1: Codex is configured (config.toml present, AITP keeps a Codex route)" \
  [ -s "$H/.codex/config.toml" -a -n "$(codex_route)" -a -n "$(codex_digest)" ]
record s1

# ------------------------------------------- step 2: upgrade (as setup.sh does)
STEP=s2
stop_fg
cp "$INSTALLED" "$H/.local/bin/aitp-previous"
check "s2: the previous program is kept as aitp-previous" cmp -s "$OLD" "$H/.local/bin/aitp-previous"
install_program "$NEW"
init_installed "$KA" AITP_BINARY_UPDATED=1; rc=$?
check "s2 (new): init exit 0" [ "$rc" = 0 ]
[ "$MODE" = foreground ] && start_fg
[ "$MODE" = background ] && { wait_listening "$(listen)" || fail "s2: proxy listens"; }
tok=$(token)
check "s2 (new): settings.json holds the local secret" [ "${tok#aitp-local-}" != "$tok" ]
request_with "$KA" s2-new
run_env "$INSTALLED" provider add --name field-keep --base-url "$GW" --api-key "$KM" > "$W/evidence/provider-add.out" 2>&1
check "s2 (new): a manual provider field-keep is added (the catalogue to carry through)" [ $? = 0 ]
run_env "$INSTALLED" provider list > "$W/evidence/s2-provider-list.out" 2>&1
check "s2 (new): \`aitp provider list\` exits 0" [ $? = 0 ]
IDS_s2=$(providers_ids)
check "s2 (new): providers.json lists the one-click provider and field-keep" \
  sh -c 'case "$1" in *field-keep:?*) [ "$(echo "$1" | wc -w)" -ge 2 ] ;; *) false ;; esac' _ "$IDS_s2"
record s2
same_as_first s2

# ------------------------------- step 3: back to 0.1.x (README steps 1 to 5)
STEP=s3
info "README step 1: no Claude Code session is open in this drill"
if [ "$MODE" = background ]; then
  run_env "$INSTALLED" --environment claude stop > "$W/evidence/s3-stop.out" 2>&1; rc=$?
  check "README step 2: \`aitp --environment claude stop\` with the new program exits 0" [ "$rc" = 0 ]
  check "README step 2: the proxy no longer listens (connection refused)" refused "$(listen)"
else
  stop_fg
  info "README step 2 (foreground proxy): replaced by stopping the foreground proxy; no service manager is used"
fi
if verify_old; then
  pass "README step 3: $(basename "$OLD") matches the SHA-256 in its release's aitp-manifest.json and the manifest signature verifies ($(command -v minisign >/dev/null && echo minisign || echo scripts/release_manifest.py verify))"
else
  echo "STOP: README step 3: $OLD no longer matches its signed release manifest"; exit 2
fi
install_program "$OLD"
check "README step 3: the installed program is now the old release" cmp -s "$OLD" "$INSTALLED"
init_installed "$KA2"; rc=$?
check "README step 4: \`<install dir>/aitp --environment claude init\` (old program, new key) exits 0" [ "$rc" = 0 ]
[ "$MODE" = foreground ] && start_fg
[ "$MODE" = background ] && { wait_listening "$(listen)" || fail "s3: proxy listens after the old init"; }
grep -q 'left running' "$W/evidence/init-s3.out" && fail "README step 4: old init left a running proxy alone ('left running')"
doctor_check "README step 5 (old program)"
claude_turn "README step 5 (old program)" "$KA2"
check "s3 (old): settings.json holds the new key again (no local secret)" [ "$(token)" = "$KA2" ]
request_with "$KA2" s3-old-newkey
record s3
same_as_first s3
check "s3 (old): providers.json byte-identical to step 2 (the old program leaves it alone)" [ "$STORE_s3" = "$STORE_s2" ]

# ------------------------------------------------------ step 4: upgrade again
# 4a: the new program starts on the old program's config (no init): the key
# changed under 0.1.x must be imported (README "Going back", last paragraph).
STEP=s4a
if [ "$MODE" = background ]; then
  run_env "$INSTALLED" --environment claude stop > "$W/evidence/s4a-stop.out" 2>&1; rc=$?
  if [ "$rc" = 0 ] && refused "$(listen)"; then pass "s4a: the old program's proxy stops (exit 0, connection refused)"
  else fail "s4a: the old program's proxy stops (stop exit $rc; still listening or unknown)"; fi
else
  stop_fg
fi
install_program "$NEW"
if [ "$MODE" = background ]; then
  run_env "$INSTALLED" --environment claude start > "$W/evidence/s4a-start.out" 2>&1
  check "s4a (new, no init): \`aitp --environment claude start\` exits 0" [ $? = 0 ]
  wait_listening "$(listen)" || fail "s4a: proxy listens"
else
  start_fg
fi
for _ in $(seq 50); do [ "$(token | cut -c1-11)" = aitp-local- ] && break; sleep 0.2; done
check "s4a (new, no init): settings.json holds a local secret again" [ "$(token | cut -c1-11)" = aitp-local- ]
check "s4a (new, no init): the active provider carries the key changed under 0.1.x (****${KA2: -4})" \
  [ "$(active_key_tail)" = "****${KA2: -4}" ]
request_with "$KA2" s4a-new-start
IDS_s4a=$(providers_ids)
check "s4a: provider catalogue intact (same ids and names as step 2; field-keep entry content-equivalent)" [ "$IDS_s4a" = "$IDS_s2" ]
record s4a
same_as_first s4a
# 4b: the installer path (init with the same key, AITP_BINARY_UPDATED=1).
STEP=s4b
stop_fg
init_installed "$KA2" AITP_BINARY_UPDATED=1; rc=$?
check "s4b (new): init exit 0" [ "$rc" = 0 ]
[ "$MODE" = foreground ] && start_fg
[ "$MODE" = background ] && { wait_listening "$(listen)" || fail "s4b: proxy listens"; }
request_with "$KA2" s4b-new-init
IDS_s4b=$(providers_ids)
check "s4b: provider catalogue intact (same ids and names as step 2; field-keep entry content-equivalent)" [ "$IDS_s4b" = "$IDS_s2" ]
record s4b
same_as_first s4b
doctor_check "s4b (new)"
claude_turn "s4b (new)" "$KA2"

# Leaked keys: no synthetic key may appear in any init/doctor/list output.
for k in "$KA" "$KA2" "$KC" "$KM"; do
  if grep -rqF -- "$k" "$W/evidence"; then fail "a key appears in command output: $(grep -rlF -- "$k" "$W/evidence" | head -3)"; fi
done
echo
echo "summary: PASS=$PASS FAIL=$FAIL"
[ "$FAIL" = 0 ] && [ "$PASS" -gt 0 ]; status=$?
cleanup; trap - EXIT
[ "$CLEANUP_FAILED" = 1 ] && exit 3
exit $status
