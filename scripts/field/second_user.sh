#!/usr/bin/env bash
# Field gate 1 (Linux, macOS): another ordinary local user can neither read
# the stored credentials nor use the proxy or the provider store.
#
# Two parts:
# * owner side (always): every file of AITP / Claude Code / Codex that holds
#   a credential has no group or other permission bits; the proxy refuses a
#   request without the local secret (no credential, a wrong secret, the
#   secret as x-api-key) with 401 and forwards nothing; the proxy's state
#   endpoint answers only with the token derived from the CA key (204
#   without it) and carries no credential.
# * other user (with --other): the same files are unreadable for that user,
#   it cannot write into AITP's directory, `aitp provider list` / `aitp
#   profile use` with the owner's AITP_HOME fail and change nothing, and its
#   requests through the proxy are refused.
#
# Runs either as the owner (the other user is reached with `sudo -n -u`;
# needs passwordless sudo to that account) or as root with --owner (both
# users are reached with `runuser`; for a disposable container, see
# second_user_docker.sh). Never creates or deletes accounts. Everything else
# lives in a new temporary directory: HOME, AITP_HOME, CLAUDE_CONFIG_DIR,
# CODEX_HOME and TMPDIR point into it, proxy variables are removed and the
# proxy runs in the foreground (AITP_SKIP_START=1): no service is installed.
# The throwaway HOME is made world-readable (0755) on purpose, so only
# AITP's own file modes can protect anything.
#
# Usage: second_user.sh --aitp PATH [--other USER] [--owner USER] [--keep]
# Exit status: 0 every check passed and the cleanup succeeded; 1 a check
# failed; 2 setup error (STOP); 3 checks passed but the cleanup failed.
set -u -o pipefail

AITP= OTHER= OWNER= KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --aitp) AITP=$2; shift 2 ;;
    --other) OTHER=$2; shift 2 ;;
    --owner) OWNER=$2; shift 2 ;;
    --keep) KEEP=1; shift ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[ -n "$AITP" ] || { echo "usage: $0 --aitp PATH [--other USER] [--owner USER] [--keep]" >&2; exit 2; }
REPO=$(cd "$(dirname "$0")/../.." && pwd)
AITP=$(cd "$(dirname "$AITP")" && pwd)/$(basename "$AITP")

if [ -n "$OWNER" ]; then
  [ "$(id -u)" = 0 ] || { echo "--owner needs root (runuser)" >&2; exit 2; }
  [ "$(id -u "$OWNER" 2>/dev/null || echo 0)" != 0 ] || { echo "--owner must be an existing ordinary account" >&2; exit 2; }
  as_owner() { runuser -u "$OWNER" -- "$@"; }
  as_other() { runuser -u "$OTHER" -- "$@"; }
else
  [ "$(id -u)" != 0 ] || { echo "run as the owner (an ordinary user), or as root with --owner" >&2; exit 2; }
  OWNER=$(id -un)
  as_owner() { "$@"; }
  as_other() { sudo -n -u "$OTHER" -- "$@"; }
fi
if [ -n "$OTHER" ]; then
  id "$OTHER" >/dev/null 2>&1 || { echo "STOP: no account $OTHER (this script never creates one)" >&2; exit 2; }
  [ "$(id -u "$OTHER")" != "$(id -u "$OWNER")" ] && [ "$(id -u "$OTHER")" != 0 ] || { echo "STOP: --other must be another ordinary account" >&2; exit 2; }
  as_other true || { echo "STOP: cannot run commands as $OTHER (sudo -n / runuser)" >&2; exit 2; }
fi

PASS=0 FAIL=0
pass() { PASS=$((PASS + 1)); echo "[PASS] $*"; }
fail() { FAIL=$((FAIL + 1)); echo "[FAIL] $*"; }
info() { echo "[INFO] $*"; }
skip() { echo "[SKIP] $*"; }

W= GW_PID= PROXY_PID= OH= CLEANUP_FAILED=0
stop_pid() { # SIGTERM, SIGKILL after 5 s; confirm the process is gone
  [ -n "$1" ] || return 0
  as_owner kill "$1" 2>/dev/null
  for _ in $(seq 50); do as_owner kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done
  as_owner kill -9 "$1" 2>/dev/null; sleep 0.5
  if as_owner kill -0 "$1" 2>/dev/null; then echo "CLEANUP FAILED: pid $1 still runs"; CLEANUP_FAILED=1; fi
}
cleanup() {
  set +e
  trap '' INT TERM
  case "$OH" in /tmp/aitp-field-other.*) as_other rm -rf -- "$OH"; [ -e "$OH" ] && { echo "CLEANUP FAILED: $OH remains"; CLEANUP_FAILED=1; } ;; esac
  stop_pid "$PROXY_PID"; stop_pid "$GW_PID"; PROXY_PID= GW_PID=
  case "$W" in
    */aitp-field-2user.*)
      if [ "$KEEP" = 1 ]; then echo "kept: $W"; else
        as_owner rm -rf -- "$W"; [ -e "$W" ] && { echo "CLEANUP FAILED: $W remains"; CLEANUP_FAILED=1; }
      fi ;;
  esac
}
trap 'exit 130' INT TERM
trap cleanup EXIT

W=$(as_owner mktemp -d "/tmp/aitp-field-2user.XXXXXX") || exit 2
as_owner chmod 711 "$W"             # others may traverse, not list
H=$W/home
as_owner mkdir -m 755 "$H"          # a world-readable home on purpose
as_owner mkdir -m 700 "$W/tmp" "$W/work" "$W/evidence"
as_owner mkdir -m 755 "$W/bin"
as_owner cp "$AITP" "$W/bin/aitp"
as_owner chmod 755 "$W/bin/aitp"
BIN=$W/bin/aitp
envv() { # the environment of an aitp call by user $1 with HOME $2
  echo env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin HOME="$2" LANG=C.UTF-8 TMPDIR="$3" \
    AITP_HOME="$H/.aitp" CLAUDE_CONFIG_DIR="$H/.claude" CODEX_HOME="$H/.codex" \
    AITP_UPSTREAM_PROXY=direct AITP_SKIP_START=1
}
owner_run() { as_owner $(envv owner "$H" "$W/tmp") "$@"; }
if owner_run sh -c 'command -v aitp' >/dev/null 2>&1; then echo "STOP: an aitp is on the sanitized PATH" >&2; exit 2; fi

rand() { od -An -N12 -tx1 /dev/urandom | tr -d ' \n'; }
KA="sk-field-A-$(rand)" KB="sk-field-B-$(rand)"
GW_LOG=$W/gateway.jsonl
as_owner sh -c 'exec "$@" > "$0" 2>&1 & echo $!' "$W/gateway.out" \
  $(envv owner "$H" "$W/tmp") python3 -I -B "$REPO/scripts/e2e/mock_gateway.py" --id A --log "$GW_LOG" \
  --accept-key "$KA" --accept-key "$KB" > "$W/gw.pid.tmp" 2>/dev/null || true
GW_PID=$(cat "$W/gw.pid.tmp" 2>/dev/null)
GW_PORT=
for _ in $(seq 100); do
  GW_PORT=$(sed -n 's/^READY port=//p' "$W/gateway.out" 2>/dev/null); [ -n "$GW_PORT" ] && break; sleep 0.1
done
[ -n "$GW_PORT" ] || { echo "STOP: gateway did not start"; exit 2; }
GW="http://127.0.0.1:$GW_PORT"
gw_count() { [ -r "$GW_LOG" ] && awk '/"event": "request"/ {n++} END {print n+0}' "$GW_LOG" || echo unreadable; }
same_count() { case "$1$2" in *[!0-9]*|'') return 1 ;; esac; [ "$1" = "$2" ]; }

echo "workspace: $W  owner: $OWNER  other: ${OTHER:-(none: owner side only)}  $(uname -sr)"
echo "aitp: $(owner_run "$BIN" --version 2>&1)"
owner_run "$BIN" init --base-url "$GW" --api-key "$KA" --brief > "$W/evidence/init.out" 2>&1 \
  || { echo "STOP: aitp init failed"; cat "$W/evidence/init.out"; exit 2; }
printf '%s\n' "$KB" | owner_run "$BIN" provider add --name field-second --base-url "$GW" --api-key-stdin \
  > "$W/evidence/provider-add.out" 2>&1 || { echo "STOP: provider add failed"; cat "$W/evidence/provider-add.out"; exit 2; }
PROXY_PID=$(as_owner sh -c 'exec "$@" > "$0" 2>&1 & echo $!' "$W/proxy.log" $(envv owner "$H" "$W/tmp") "$BIN")
json_get() { as_owner python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$1" "$2" 2>/dev/null; }
LISTEN=$(json_get "$H/.aitp/config.json" 'd["listen"]')
CA=$(json_get "$H/.aitp/config.json" 'd["ca_cert_path"]')
SECRET=$(json_get "$H/.claude/settings.json" 'd["env"]["CLAUDE_CODE_OAUTH_TOKEN"]')
for _ in $(seq 100); do curl -q -s -m 2 -o /dev/null --noproxy '' -x "http://$LISTEN" -k https://api.anthropic.com/ 2>/dev/null && break; sleep 0.1; done
# "<active profile name>@<store revision>" as the owner sees it.
active() { owner_run "$BIN" profile list --json 2>/dev/null | python3 -I -c '
import json,sys
d=json.load(sys.stdin)
print(",".join(p["name"] for p in d["profiles"] if p["active"]) + "@" + str(d["revision"]))' 2>/dev/null; }
ACTIVE0=$(active)
case "$ACTIVE0" in ?*@[0-9]*) ;; *) echo "STOP: cannot read the active profile ($ACTIVE0)"; exit 2 ;; esac
case "$SECRET" in aitp-local-*) ;; *) echo "STOP: settings.json does not hold a local secret (is this build older than provider profiles?)"; exit 2 ;; esac

# curl through the proxy as user $1 (owner|other) with extra header args.
proxy_code() {
  local who=$1; shift
  local runner=as_owner; [ "$who" = other ] && runner=as_other
  $runner env -i PATH=/usr/bin:/bin curl -q -sS -m 30 -k -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" \
    -H 'anthropic-version: 2023-06-01' -H 'content-type: application/json' "$@" \
    --data '{"model":"claude-field","max_tokens":8,"messages":[{"role":"user","content":"field"}]}' \
    https://api.anthropic.com/v1/messages 2>/dev/null
  local rc=$?
  [ "$rc" = 0 ] || printf '(curl exit %s)' "$rc"   # never a bare code when curl failed
}

# ------------------------------------------------------------- control
code=$(as_owner env -i PATH=/usr/bin:/bin curl -q -sS -m 30 -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" \
  --cacert "$CA" -H "authorization: Bearer $SECRET" -H 'anthropic-version: 2023-06-01' https://api.anthropic.com/v1/models)
rc=$?
[ "$rc" = 0 ] && [ "$code" = 200 ] || { echo "STOP control: the owner got '$code' (curl exit $rc) through the proxy, expected 200"; exit 2; }
pass "control: the owner, with the local secret, gets 200 through the proxy and the Gateway"

# ------------------------------------------------------------- owner side
# The files that must hold a credential, and every file that does (by
# content: a provider key, the local secret, or a private key).
REQUIRED="$H/.aitp/config.json $H/.aitp/providers.json $H/.claude/settings.json $H/.claude/aitp-ca.key"
for f in $REQUIRED; do as_owner test -f "$f" || { echo "STOP: expected file missing: $f"; exit 2; }; done
CRED_FILES=$(as_owner python3 -I -B - "$H" "$KA" "$KB" "$SECRET" <<'PY'
import os, sys
home, *secrets = sys.argv[1:]
for root in (".aitp", ".claude", ".codex"):
    for directory, _, names in os.walk(os.path.join(home, root)):
        for name in names:
            path = os.path.join(directory, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            data = open(path, "rb").read()
            if any(s.encode() in data for s in secrets) or b"PRIVATE KEY" in data:
                print(path)
PY
) || { echo "STOP: the credential scan failed"; exit 2; }
for f in $REQUIRED; do
  case " $(echo $CRED_FILES) " in *" $f "*) ;; *) fail "owner: ${f#$H/} holds no credential (unexpected)" ;; esac
done
for f in $CRED_FILES; do
  mode=$(as_owner stat -c '%a' "$f" 2>/dev/null || as_owner stat -f '%Lp' "$f")
  case "$mode" in
    600|400) pass "owner: ${f#$H/} has mode $mode" ;;
    *) fail "owner: ${f#$H/} holds a credential and has mode $mode" ;;
  esac
done
for d in "$H/.aitp" "$H/.claude"; do
  mode=$(as_owner stat -c '%a' "$d" 2>/dev/null || as_owner stat -f '%Lp' "$d")
  case "$mode" in
    700) pass "owner: ${d#$H/} has mode 700 (aitp created it)" ;;
    *) fail "owner: ${d#$H/} has mode $mode; aitp creates its directories 700" ;;
  esac
done
before=$(gw_count)
for label in "no credential|" "a wrong local secret|authorization: Bearer aitp-local-wrong" \
             "the local secret as x-api-key|x-api-key: $SECRET" "a wrong x-api-key|x-api-key: sk-field-wrong"; do
  name=${label%%|*} header=${label#*|}
  if [ -n "$header" ]; then code=$(proxy_code owner -H "$header"); else code=$(proxy_code owner); fi
  case "$code" in
    401) pass "owner: a request with $name is refused by the proxy ($code)" ;;
    *) fail "owner: a request with $name got '$code', expected 401" ;;
  esac
done
after=$(gw_count)
same_count "$before" "$after" && pass "owner: none of the refused requests reached the Gateway ($before -> $after)" \
  || fail "owner: refused requests reached the Gateway ($before -> $after)"
STATE_PATH="/.well-known/aitp-local-proxy/state"
# Without the token (all another local user can send): the 204 fallback.
anon_code=$(as_owner env -i PATH=/usr/bin:/bin curl -q -sS -m 30 -k -o /dev/null -w '%{http_code}' \
  --noproxy '' -x "http://$LISTEN" "https://api.anthropic.com$STATE_PATH" 2>/dev/null)
[ "$anon_code" = 204 ] && pass "owner: the state endpoint without the token gets the 204 fallback" \
  || fail "owner: the state endpoint without the token answered '$anon_code', expected 204"
# The token: SHA-256 of the path, a newline and the CA key (owner-only).
STATE_TOKEN=$(as_owner python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.argv[2].encode() + b"\n" + open(sys.argv[1], "rb").read()).hexdigest())' \
  "$(json_get "$H/.aitp/config.json" 'd["ca_key_path"]')" "$STATE_PATH")
state_code=$(as_owner env -i PATH=/usr/bin:/bin curl -q -sS -m 30 -k -o "$W/evidence/state.json" -w '%{http_code}' \
  -H "x-local-proxy-state-token: $STATE_TOKEN" \
  --noproxy '' -x "http://$LISTEN" "https://api.anthropic.com$STATE_PATH" 2>/dev/null); rc=$?
state=$(as_owner cat "$W/evidence/state.json" 2>/dev/null)
[ "$rc" = 0 ] && [ "$state_code" = 200 ] || { fail "owner: the state endpoint with the token answered '$state_code' (curl exit $rc), expected 200"; state=; }
leak=0; for s in "$KA" "$KB" "$SECRET"; do case "$state" in *"$s"*) leak=1 ;; esac; done
fields=$(printf %s "$state" | python3 -I -B -c 'import json,sys; d=json.load(sys.stdin); assert "applied" in d; print(sorted(d), "applied:", sorted(d["applied"] or {}))' 2>/dev/null)
[ "$leak" = 0 ] && [ -n "$fields" ] && pass "owner: the state endpoint with the token answers its JSON and carries no credential" \
  || fail "owner: the state endpoint: credential found=$leak, valid JSON=$([ -n "$fields" ] && echo yes || echo no)"
info "state endpoint fields: ${fields:-(none)}"

# ------------------------------------------------------------- other user
if [ -z "$OTHER" ]; then
  skip "other user: no --other given (needs a second OS account; see docs/field-acceptance.md gate 1)"
else
  OH=$(as_other mktemp -d /tmp/aitp-field-other.XXXXXX)
  # Same HOME and AITP variables as the owner, so aitp resolves the owner's
  # store exactly; only TMPDIR is the other user's.
  other_run() { as_other $(envv other "$H" "$OH") "$@"; }
  # Positive control: the other user can run the program and reach the
  # files' directory at all, so the refusals below come from permissions.
  other_run "$W/bin/aitp" --version >/dev/null 2>&1 && pass "other: control: can run the program under test" \
    || { echo "STOP: $OTHER cannot run $W/bin/aitp (the probes below would prove nothing)"; exit 2; }
  for f in $(printf '%s\n' $CRED_FILES "$H/.aitp/providers.json" "$H/.aitp/config.json" "$H/.claude/settings.json" | sort -u); do
    rc=0; as_other test -r "$f" || rc=$?
    case $rc in
      0) fail "other: can read ${f#$H/}" ;;
      1) pass "other: cannot read ${f#$H/}" ;;
      *) fail "other: probe for ${f#$H/} failed (exit $rc)" ;;
    esac
  done
  for d in .aitp .claude; do
    if as_other ls "$H/$d" >/dev/null 2>&1; then fail "other: can list $d (aitp creates it 0700)"; else pass "other: cannot list $d"; fi
  done
  if as_other sh -c ': > "$1/.aitp/field-probe"' _ "$H" 2>/dev/null; then
    fail "other: can create a file in .aitp"; as_owner rm -f "$H/.aitp/field-probe"
  else pass "other: cannot create files in .aitp"; fi
  if as_other sh -c ': >> "$1/.aitp/providers.json"' _ "$H" 2>/dev/null; then fail "other: can open providers.json for writing"
  else pass "other: cannot open providers.json for writing"; fi
  # Expected refusal reasons: aitp refuses the other user's directory, or
  # the OS denies access. Any other failure proves nothing.
  REFUSED='owned by another user|[Pp]ermission denied'
  out=$(other_run "$W/bin/aitp" provider list 2>&1); rc=$?
  leaked=no; for s in "$KA" "$KB"; do case "$out" in *"${s: -4}"*) leaked=yes ;; esac; done
  reason=no; printf '%s' "$out" | grep -Eq "$REFUSED" && reason=yes
  [ "$rc" != 0 ] && [ "$leaked" = no ] && [ "$reason" = yes ] && pass "other: \`aitp provider list\` with the owner's AITP_HOME is refused (exit $rc) and shows no key" \
    || fail "other: \`aitp provider list\` with the owner's AITP_HOME: exit $rc, refusal reason: $reason, key tail shown: $leaked"
  echo "        ${out##*$'\n'}"
  out=$(other_run "$W/bin/aitp" profile use field-second 2>&1); rc=$?
  for s in "$KA" "$KB"; do case "$out" in *"${s: -4}"*) rc="$rc+keytail" ;; esac; done
  printf '%s' "$out" | grep -Eq "$REFUSED" || rc="$rc+noreason"
  [ "$rc" != 0 ] && [ "${rc%+*}" = "$rc" ] && [ "$(active)" = "$ACTIVE0" ] && pass "other: \`aitp profile use\` with the owner's AITP_HOME fails (exit $rc); the active profile is unchanged" \
    || fail "other: \`aitp profile use\`: exit $rc, active $ACTIVE0 -> $(active)"
  echo "        ${out##*$'\n'}"
  before=$(gw_count)
  for label in "no credential|" "a wrong local secret|authorization: Bearer aitp-local-wrong"; do
    name=${label%%|*} header=${label#*|}
    if [ -n "$header" ]; then code=$(proxy_code other -H "$header"); else code=$(proxy_code other); fi
    case "$code" in
      401) pass "other: a request with $name is refused by the proxy ($code)" ;;
      *) fail "other: a request with $name got '$code', expected 401" ;;
    esac
  done
  after=$(gw_count)
  same_count "$before" "$after" && pass "other: nothing reached the Gateway ($before -> $after)" \
    || fail "other: requests reached the Gateway ($before -> $after)"
  as_other rm -rf -- "$OH"; OH=
fi
skip "aitp ui (one-time code, management API): not in this build; re-run after the ui PR merges"

[ "$FAIL" = 0 ] && [ "$PASS" -gt 0 ]; status=$?
cleanup; trap - EXIT
echo
echo "summary: PASS=$PASS FAIL=$FAIL CLEANUP_FAILED=$CLEANUP_FAILED"
[ "$status" = 0 ] && [ "$CLEANUP_FAILED" = 1 ] && exit 3
exit $status
