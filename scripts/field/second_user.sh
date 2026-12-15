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
# * `aitp ui` (gate 1d): the owner starts it with opener shims first on PATH
#   (they only record the launch file's path; no browser). The launch
#   directory and file are owner-only; without a session the page's API
#   refuses reads, writes and a guessed code (owner and other user alike).
#   The other user can neither list nor read the launch file, and its own
#   `aitp ui` with the owner's HOME either fails or serves a page that shows
#   none of the owner's data, names the owner without offering a command,
#   and refuses writes with a definite 409 ("未写入"). Then the owner's code still
#   logs in (it was not consumed), the launch file is gone, and the code
#   cannot be used twice; providers.json and the active profile never
#   changed.
#
# Runs either as the owner (the other user is reached with `sudo -n -u`;
# needs passwordless sudo to that account) or as root with --owner (both
# users are reached with `runuser`, or `sudo -n -u` where there is no
# runuser, as on macOS; for a disposable container, see
# second_user_docker.sh; for a Mac, macos_run_as_root.sh). Never creates or deletes accounts. Everything else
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
  if command -v runuser >/dev/null 2>&1; then
    as_owner() { runuser -u "$OWNER" -- "$@"; }
    as_other() { runuser -u "$OTHER" -- "$@"; }
  else # macOS has no runuser; root's sudo asks for no password
    as_owner() { sudo -n -u "$OWNER" -- "$@"; }
    as_other() { sudo -n -u "$OTHER" -- "$@"; }
  fi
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

W= GW_PID= PROXY_PID= UI_PID= OUI_PID= OH= CLEANUP_FAILED=0
stop_pid() { # SIGTERM, SIGKILL after 5 s; confirm the process is gone
  [ -n "$1" ] || return 0
  as_owner kill "$1" 2>/dev/null
  for _ in $(seq 50); do as_owner kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done
  as_owner kill -9 "$1" 2>/dev/null; sleep 0.5
  if as_owner kill -0 "$1" 2>/dev/null; then echo "CLEANUP FAILED: pid $1 still runs"; CLEANUP_FAILED=1; fi
}
stop_other_ui() { # the other user's `aitp ui`: its PTY wrapper and the child it records
  [ -n "$OUI_PID" ] || return 0
  local child p; child=$(as_other cat "$OH/ui.out.pid" 2>/dev/null)
  as_other kill "$OUI_PID" 2>/dev/null
  for _ in $(seq 50); do as_other kill -0 "$OUI_PID" 2>/dev/null || break; sleep 0.1; done
  as_other kill -9 "$OUI_PID" 2>/dev/null
  case "$child" in ''|*[!0-9]*) ;; *) as_other kill -9 "$child" 2>/dev/null ;; esac
  sleep 0.5
  for p in $OUI_PID $child; do
    case "$p" in *[!0-9]*) continue ;; esac
    if as_other kill -0 "$p" 2>/dev/null; then echo "CLEANUP FAILED: pid $p (other user's aitp ui) still runs"; CLEANUP_FAILED=1; return 1; fi
  done
  OUI_PID=
}
cleanup() {
  set +e
  trap '' INT TERM
  stop_other_ui
  case "$OH" in /tmp/aitp-field-other.*) as_other rm -rf -- "$OH"; [ -e "$OH" ] && { echo "CLEANUP FAILED: $OH remains"; CLEANUP_FAILED=1; } ;; esac
  stop_pid "$UI_PID"; stop_pid "$PROXY_PID"; stop_pid "$GW_PID"; UI_PID= PROXY_PID= GW_PID=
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
# ------------------------------------------------------------- aitp ui (gate 1d)
# `aitp ui` as the owner, with opener shims first on PATH that only record
# the launch file's path (no browser). The launch file (a meta refresh to
# the page with the one-time code) stays until the code is exchanged, so
# the other user probes it, the page's API and `aitp ui` while the code is
# still valid; the owner then exchanges it (it was not consumed).
UI_PY='
import base64, hashlib, hmac, http.client, json, os, sys
port, code, action = int(sys.argv[1]), sys.argv[2], sys.argv[3]
origin = "http://127.0.0.1:%d" % port
def b64(raw): return base64.urlsafe_b64encode(raw).decode().rstrip("=")
def api(method, path, body=None, session=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers, data = {}, None
    if body is not None:
        data = json.dumps(body).encode()
        headers.update({"Origin": origin, "Content-Type": "application/json"})
    if session:
        headers["X-AITP-Session"] = session
    conn.request(method, path, body=data, headers=headers)
    response = conn.getresponse(); raw = response.read(); conn.close()
    try: return response.status, json.loads(raw or b"null")
    except ValueError: return response.status, None
out = {}
nonce = b64(os.urandom(32))
out["hello"], hello = api("POST", "/api/hello", {"nonce": nonce})
if out["hello"] == 200:
    if code == "guess":  # a well-formed code that is not the one issued
        code = base64.b32encode(os.urandom(10)).decode()
    proof = b64(hmac.new(code.replace("-", "").upper().encode(),
                         ("aitp-ui-code\n%s\n%s" % (hello["challenge"], nonce)).encode(), hashlib.sha256).digest())
    out["session"], data = api("POST", "/api/session", {"nonce": nonce, "challenge": hello["challenge"], "proof": proof})
    if out["session"] != 200:
        out["error"] = (data or {}).get("error")
    if out["session"] == 200 and action in ("snapshot", "write"):
        out["snapshot"], snap = api("GET", "/api/snapshot", session=data["session"])
        out["mode"] = (snap or {}).get("mode")
        out["profiles"] = len((snap or {}).get("profiles") or [])
        if action == "write":  # the snapshot as shown, then a write
            out["body"] = snap
    if out["session"] == 200 and action == "write":
        baseline = (out.get("body") or {}).get("baseline")  # as the page would send it
        # None in repair mode: "absent" is a well-formed baseline, so the
        # write passes the body checks and reaches the store checks.
        out["baseline"] = "from snapshot" if isinstance(baseline, str) else "absent (none in snapshot)"
        out["write"], out["write_body"] = api("POST", "/api/profiles/%s/use" % sys.argv[4],
            {"baseline": baseline if isinstance(baseline, str) else "absent"}, session=data["session"])
print(json.dumps(out, sort_keys=True))
'
# argv under a pseudo-terminal (so `aitp ui` prints its code as to a
# user), its output appended to the file $2 as it comes, killed after $1
# seconds (exit 124); the last line of the file is `[exit N]`.
PTY_PY='
import os, pty, select, signal, sys, time
limit, log, argv = float(sys.argv[1]), open(sys.argv[2], "ab", 0), sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
open(sys.argv[2] + ".pid", "w").write("%d\n" % pid)
def stop(*_):
    os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); sys.exit(143)
signal.signal(signal.SIGTERM, stop)
status, deadline = None, time.monotonic() + limit
def drain(wait):
    try:
        while select.select([fd], [], [], wait)[0]:
            chunk = os.read(fd, 4096)
            if not chunk: return
            log.write(chunk)
    except OSError: pass
while status is None:
    drain(0.2)
    done, raw = os.waitpid(pid, os.WNOHANG)
    if done:
        status = os.waitstatus_to_exitcode(raw)
    elif time.monotonic() > deadline:
        os.kill(pid, signal.SIGKILL); os.waitpid(pid, 0); status = 124
drain(0.2)
log.write(b"\n[exit %d]\n" % status)
'
CODE_RE='[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}'
file_mode() { as_owner stat -c '%a' "$1" 2>/dev/null || as_owner stat -f '%Lp' "$1"; }
store_hash() { as_owner python3 -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$H/.aitp/providers.json" 2>/dev/null; }
UISHIM=$W/uishim
as_owner mkdir -m 755 "$UISHIM"
for opener in xdg-open open; do
  printf '#!/bin/sh\nprintf "%%s\\n" "$1" >> "$AITP_FIELD_OPENED"\n' | as_owner tee "$UISHIM/$opener" >/dev/null
  as_owner chmod 755 "$UISHIM/$opener"
done
UI_PATH="$UISHIM:/usr/bin:/bin:/usr/sbin:/sbin"
opener=$(owner_run PATH="$UI_PATH" sh -c 'command -v xdg-open; command -v open' 2>/dev/null)
[ "$opener" = "$UISHIM/xdg-open
$UISHIM/open" ] || { echo "STOP: the opener shims are not what PATH resolves ($opener)"; exit 2; }
UI_PID=$(as_owner sh -c 'exec "$@" > "$0" 2>&1 < /dev/null & echo $!' "$W/ui.log" $(envv owner "$H" "$W/tmp") \
  PATH="$UI_PATH" AITP_FIELD_OPENED="$W/evidence/opened.log" "$BIN" ui)
UI_PORT= LAUNCH=
for _ in $(seq 150); do
  UI_PORT=$(as_owner sed -n '1s#^http://127\.0\.0\.1:\([0-9][0-9]*\)/$#\1#p' "$W/ui.log" 2>/dev/null)
  LAUNCH=$(as_owner tail -n 1 "$W/evidence/opened.log" 2>/dev/null)
  [ -n "$UI_PORT" ] && [ -n "$LAUNCH" ] && break; sleep 0.1
done
if [ -z "$UI_PORT" ] || [ -z "$LAUNCH" ]; then
  fail "ui: \`aitp ui\` did not print its address and open a launch file within 15 s: $(as_owner head -c 300 "$W/ui.log" 2>/dev/null)"
else
  LDIR=$(dirname "$LAUNCH")
  REAL_AITP=$(as_owner python3 -I -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$H/.aitp")
  CODE=$(as_owner sed -n 's/.*#k=\([A-Z2-7-]*\)".*/\1/p' "$LAUNCH" 2>/dev/null)
  info "ui: listening on 127.0.0.1:$UI_PORT; launch file ${LAUNCH#$REAL_AITP/} in the state directory"
  case "$LDIR/" in "$REAL_AITP"/*) ;; *) fail "ui: the launch file is not inside the state directory: $LAUNCH" ;; esac
  printf '%s' "$CODE" | grep -Eqx "$CODE_RE" || fail "ui: no one-time code in the launch file"
  ldm=$(file_mode "$LDIR") lfm=$(file_mode "$LAUNCH")
  [ "$ldm" = 700 ] && pass "ui: the launch directory has mode 700" || fail "ui: the launch directory has mode $ldm"
  case "$lfm" in 600|400) pass "ui: the launch file has mode $lfm" ;; *) fail "ui: the launch file has mode $lfm" ;; esac
  ui_code() { # ui_code owner|other METHOD PATH [curl args]: the HTTP status
    local runner=as_owner; [ "$1" = other ] && runner=as_other
    local method=$2 path=$3; shift 3
    $runner env -i PATH=/usr/bin:/bin curl -q -sS -m 10 -o /dev/null -w '%{http_code}' --noproxy '*' \
      -X "$method" "$@" "http://127.0.0.1:$UI_PORT$path" 2>/dev/null
    local rc=$?; [ "$rc" = 0 ] || printf '(curl exit %s)' "$rc"
  }
  json_post() { printf '%s\n' -H "Origin: http://127.0.0.1:$UI_PORT" -H 'Content-Type: application/json' --data "$1"; }
  PROFILE_ID=$(owner_run "$BIN" profile list --json 2>/dev/null | python3 -I -c 'import json,sys; print([p["id"] for p in json.load(sys.stdin)["profiles"] if p["name"]=="field-second"][0])' 2>/dev/null)
  case "$PROFILE_ID" in c_*) ;; *) echo "STOP: cannot read the id of profile field-second"; exit 2 ;; esac
  HASH0=$(store_hash)
  # Probes any local process can make (owner and other alike): no session.
  ui_probes() { # ui_probes owner|other
    local who=$1 code body
    code=$(ui_code "$who" GET /); info "ui ($who): GET / (the static page) -> $code"
    code=$(ui_code "$who" GET /api/snapshot)
    [ "$code" = 401 ] && pass "ui ($who): GET /api/snapshot without a session is refused ($code)" \
      || fail "ui ($who): GET /api/snapshot without a session got '$code', expected 401"
    code=$(ui_code "$who" GET /api/snapshot -H 'X-AITP-Session: field-guess')
    [ "$code" = 401 ] && pass "ui ($who): GET /api/snapshot with a guessed session is refused ($code)" \
      || fail "ui ($who): GET /api/snapshot with a guessed session got '$code', expected 401"
    body="{\"baseline\":\"absent\"}"
    code=$(IFS='
'; ui_code "$who" POST "/api/profiles/$PROFILE_ID/use" $(json_post "$body"))
    [ "$code" = 401 ] && pass "ui ($who): a write (profile use) without a session is refused ($code)" \
      || fail "ui ($who): a write without a session got '$code', expected 401"
    code=$(IFS='
'; ui_code "$who" POST "/api/profiles/$PROFILE_ID/use" -H 'X-AITP-Session: field-guess' $(json_post "$body"))
    [ "$code" = 401 ] && pass "ui ($who): a write (profile use) with a guessed session is refused ($code)" \
      || fail "ui ($who): a write with a guessed session got '$code', expected 401"
    local runner=as_owner; [ "$who" = other ] && runner=as_other
    out=$($runner env -i PATH=/usr/bin:/bin python3 -I -B -c "$UI_PY" "$UI_PORT" guess session 2>&1)
    case "$out" in *'"error": "code_refused"'*'"session": 401'*) pass "ui ($who): login with a guessed code is refused ($out)" ;;
      *) fail "ui ($who): login with a guessed code: $out" ;; esac
  }
  ui_probes owner
  if [ -z "$OTHER" ]; then
    skip "ui (other user): no --other given (needs a second OS account)"
  else
    OH=$(as_other mktemp -d /tmp/aitp-field-other.XXXXXX) && [ -n "$OH" ] || { echo "STOP: mktemp as $OTHER failed"; exit 2; }
    if as_other ls "$LDIR" >/dev/null 2>&1; then fail "ui (other): can list the launch directory"; else pass "ui (other): cannot list the launch directory"; fi
    if as_other cat "$LAUNCH" >/dev/null 2>&1; then fail "ui (other): can read the launch file"; else pass "ui (other): cannot read the launch file"; fi
    ui_probes other
    # `aitp ui` of the other user is its own process with the other user's
    # permissions: it must either fail, or serve a page that shows none of
    # the owner's data and refuses every write, with its own code.
    before=$(as_owner ls -A "$H/.aitp" 2>/dev/null | tr '\n' ' ')
    OUI_PID=$(as_other sh -c 'exec "$@" > /dev/null 2>&1 < /dev/null & echo $!' _ $(envv other "$H" "$OH") \
      PATH="$UI_PATH" AITP_FIELD_OPENED="$OH/opened.log" python3 -I -B -c "$PTY_PY" 30 "$OH/ui.out" "$W/bin/aitp" ui)
    ocode= oport= oexit=
    for _ in $(seq 150); do
      text=$(as_other cat "$OH/ui.out" 2>/dev/null | tr -d '\r')
      oexit=$(printf '%s\n' "$text" | sed -n 's/^\[exit \([0-9]*\)\]$/\1/p')
      ocode=$(printf '%s\n' "$text" | grep -Eo "$CODE_RE" | head -n 1)
      oport=$(printf '%s\n' "$text" | sed -n 's#.*http://127\.0\.0\.1:\([0-9][0-9]*\)/.*#\1#p' | head -n 1)
      [ -n "$oexit" ] || { [ -n "$ocode" ] && [ -n "$oport" ]; } && break; sleep 0.1
    done
    echo "        $(printf '%s\n' "$text" | grep -v '^$' | grep -v '^\[exit' | tail -n 1 | sed -E "s/$CODE_RE/<code>/g")"
    opened=no; as_other test -s "$OH/opened.log" && opened=yes
    if [ -n "$oexit" ] && [ -z "$ocode" ]; then
      [ "$oexit" != 0 ] && [ "$oexit" != 124 ] && [ "$opened" = no ] && pass "other: \`aitp ui\` with the owner's HOME and AITP_HOME fails (exit $oexit) and prints no code" \
        || fail "other: \`aitp ui\` with the owner's HOME: exit $oexit, opener called: $opened"
    elif [ -n "$ocode" ] && [ -n "$oport" ]; then
      info "other: \`aitp ui\` with the owner's HOME starts its own page (port $oport, its own code, running as $OTHER)"
      dump=$(as_other env -i PATH=/usr/bin:/bin python3 -I -B -c "$UI_PY" "$oport" "$ocode" write "$PROFILE_ID" 2>&1)
      mode=$(printf '%s' "$dump" | python3 -I -c 'import json,sys; d=json.load(sys.stdin); ok=d.get("hello")==200 and d.get("session")==200 and d.get("snapshot")==200; print((d.get("mode") if ok else "unreadable"), sorted((d.get("body") or {}).keys()))' 2>/dev/null)
      leak=no; for s in "$KA" "$KB" "$SECRET" "${KA: -4}" "${KB: -4}" field-second "127.0.0.1:$GW_PORT"; do case "$dump" in *"$s"*) leak=yes ;; esac; done
      case "$mode" in "repair "*) [ "$leak" = no ] && pass "other: its page shows none of the owner's data (mode ${mode%% *}; no key, key tail, provider name or Gateway address)" \
             || fail "other: its page shows the owner's data (mode ${mode%% *})" ;;
        *) fail "other: its page is not a readable repair-mode page (mode: ${mode:-unreadable}): $(printf '%s' "$dump" | head -c 300)" ;; esac
      info "other: its page's snapshot fields: ${mode#* }"
      # The repair hint says whose data it is (the owner's uid, and its
      # account name where the other user's system resolves it) and offers
      # no command: never a chown to the other user.
      owner_uid=$(id -u "$OWNER")
      owner_name=$(as_other id -un "$owner_uid" 2>/dev/null || true)
      hint=$(printf '%s' "$dump" | python3 -I -c '
import json,sys
d=json.load(sys.stdin); r=(d.get("body") or {}).get("repair") or {}; m=r.get("message") or ""
ok = r.get("code") == "foreign_owner" and r.get("command") is None and r.get("manual") is None and ("uid " + sys.argv[1]) in m and sys.argv[2] in m and "chown" not in json.dumps(d)
print("named" if ok else "NOT", json.dumps(r, ensure_ascii=False)[:300])' "$owner_uid" "$owner_name" 2>/dev/null)
      case "$hint" in named*) pass "other: its page's hint names the owner and has no command (${hint#* })" ;;
        *) fail "other: its page's hint: ${hint:-unreadable}" ;; esac
      text=$(as_other cat "$OH/ui.out" 2>/dev/null | tr -d '\r')  # the notice follows the code
      case "$text" in *chown*) fail "other: \`aitp ui\` printed a chown hint" ;;
        *"${owner_name:+${owner_name}（}uid ${owner_uid}"*) pass "other: \`aitp ui\` names the owner (${owner_name:-name not resolved}, uid $owner_uid) in the terminal and prints no chown" ;;
        *) fail "other: \`aitp ui\` did not name the owner (${owner_name:-name not resolved}, uid $owner_uid) in the terminal" ;; esac
      # Refused by the eligibility check, definitely: 409 `repair`,
      # "未写入" (nothing written), never 500 "unknown".
      wrote=$(printf '%s' "$dump" | python3 -I -c '
import json,sys
d=json.load(sys.stdin); b=d.get("write_body") or {}
refused = d.get("session") == 200 and d.get("write") == 409 and b.get("error") == "repair" and str(b.get("message")).startswith("未写入：")
print("refused" if refused else "NOT", d.get("write"), d.get("baseline"), json.dumps(b, ensure_ascii=False)[:200])' 2>/dev/null)
      case "$wrote" in refused*) pass "other: a write (profile use) through its page is refused, not written (HTTP ${wrote#* })" ;;
        *) fail "other: a write through its page: ${wrote:-unreadable}" ;; esac
      [ "$opened" = no ] || fail "other: \`aitp ui\` opened a launch file with the owner's HOME"
    else
      fail "other: \`aitp ui\` with the owner's HOME: neither an exit nor an address and code within 15 s"
    fi
    stop_other_ui
    after=$(as_owner ls -A "$H/.aitp" 2>/dev/null | tr '\n' ' ')
    [ "$before" = "$after" ] && pass "other: nothing was created in the owner's .aitp" || fail "other: .aitp entries changed: [$before] -> [$after]"
    as_other rm -rf -- "$OH"
    if as_other test -e "$OH"; then echo "CLEANUP FAILED: $OH remains"; CLEANUP_FAILED=1; else OH=; fi
  fi
  [ "$(store_hash)" = "$HASH0" ] && pass "ui: providers.json unchanged by the probes" || fail "ui: providers.json changed during the probes"
  [ "$(active)" = "$ACTIVE0" ] && pass "ui: the active profile and revision are unchanged ($ACTIVE0)" || fail "ui: active $ACTIVE0 -> $(active)"
  # The owner: the code still works (not consumed), the page reads the store,
  # and the launch file is gone after the exchange.
  out=$(as_owner env -i PATH=/usr/bin:/bin python3 -I -B -c "$UI_PY" "$UI_PORT" "$CODE" snapshot 2>&1)
  case "$out" in *'"mode": "ok"'*'"session": 200'*'"snapshot": 200'*) pass "ui (owner): the one-time code still logs in and the page reads the store ($out)" ;;
    *) fail "ui (owner): login with the issued code: $out" ;; esac
  for _ in $(seq 30); do as_owner test -e "$LAUNCH" || break; sleep 0.1; done
  if as_owner test -e "$LAUNCH" || as_owner test -e "$LDIR"; then fail "ui (owner): the launch file remains after the exchange"
  else pass "ui (owner): the launch file and its directory are gone after the exchange"; fi
  out=$(as_owner env -i PATH=/usr/bin:/bin python3 -I -B -c "$UI_PY" "$UI_PORT" "$CODE" session 2>&1)
  case "$out" in *'"error": "code_gone"'*'"session": 401'*) pass "ui (owner): the same code is refused a second time ($out)" ;;
    *) fail "ui (owner): the code used twice: $out" ;; esac
fi
stop_pid "$UI_PID"; UI_PID=

[ "$FAIL" = 0 ] && [ "$PASS" -gt 0 ]; status=$?
cleanup; trap - EXIT
echo
echo "summary: PASS=$PASS FAIL=$FAIL CLEANUP_FAILED=$CLEANUP_FAILED"
[ "$status" = 0 ] && [ "$CLEANUP_FAILED" = 1 ] && exit 3
exit $status
