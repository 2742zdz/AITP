#!/bin/bash
# Offline Gateway Mode E2E scenario (run inside runner container via run.sh --mode gateway).
# Covers:
#   - direct unshimmed agy positive control against mock_google oauth2
#   - init-antigravity + real agy 1.5.32 (login --status, models, usage, -p "hi" SSE)
#   - status, doctor antigravity, shim subcommand refusal
#   - real bidirectional Gateway -> Broker (`agy login --no-browser --replace`)
#     -> Gateway (`init-antigravity --replace`) transitions (`B13`)
#   - full decoded-body/header/path/query + HOME/tmp/logs canary audit repeated
#     across phases and after uninstall (`B14`)
set -euo pipefail
if [ "${AITP_AGY_OFFLINE_E2E:-}" != container ] || [ "${HOME:-}" != /home/u ] \
  || [ ! -f /home/u/.aitp-agy-offline-e2e-home ] || [ ! -x /opt/aitp/aitp ]; then
  echo "gateway.sh runs only through run.sh --mode gateway; nothing was changed" >&2
  exit 2
fi

log(){ echo; echo "=== $*"; }
rc(){ "$@" && RC=0 || RC=$?; }
FAILED=0
check(){
  set +o pipefail
  if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi
  set -o pipefail
}
RC=0

GW_CANARY="sk-e2e-gw-canary-$(date +%s)-0123456789abcdef"
GW_URL="http://127.0.0.1:18080"
GW_LOG="/logs/mock-gateway.log"
MOCK_GOOGLE_LOG="/logs/mock-google.log"
TOKEN_LOG="/logs/token-endpoint.log"
: > "$GW_LOG"
: > "$MOCK_GOOGLE_LOG"
: > "$TOKEN_LOG"

mkdir -p ~/.local/bin && cp /opt/aitp/aitp ~/.local/bin/aitp && ln -sf /opt/agy/antigravity ~/.local/bin/agy
A=~/.local/bin/aitp
T=~/.gemini/antigravity-cli/antigravity-oauth-token-unified
NATIVE='{"token":{"access_token":"ya29.native-canary","token_type":"Bearer","refresh_token":"1//0gNATIVEUSERTOKEN","expiry":"2026-12-30T00:00:00Z"},"auth_method":"consumer","unified":true}'

audit_canaries(){
  local label="$1"
  local allow_gw_file="${2:-yes}"
  local require_gw_reqs="${3:-0}"
  rc python3 - "$label" "$GW_LOG" "$GW_CANARY" "$HOME" "$allow_gw_file" "$require_gw_reqs" <<'PY'
import json, os, pathlib, sys
label, gw_log, canary, home_str, allow_gw_file, min_reqs_str = sys.argv[1:7]
home = pathlib.Path(home_str)
min_reqs = int(min_reqs_str)
canary_b = canary.encode("utf-8")

# 1. Verify mock-gateway structured log events (GET + POST).
events = [json.loads(line) for line in open(gw_log, encoding="utf-8") if line.strip()]
reqs = [e for e in events if e.get("method") == "POST"]
if len(reqs) < min_reqs:
    raise AssertionError(f"{label}: expected >= {min_reqs} GW POST requests, got {len(reqs)}")
for e in reqs:
    assert e.get("decode_ok") is True, f"{label}: undecodable body: {e}"
    assert e.get("auth_exact_gw_canary") is True, f"{label}: bad auth: {e}"
    assert e.get("has_local_placeholder") is False, f"{label}: placeholder leaked: {e}"
    assert e.get("gw_key_in_body") is False, f"{label}: gw key in body: {e}"
    assert e.get("non_auth_headers_gw_leak") is False, f"{label}: gw key in non-auth header: {e}"
    assert e.get("path_or_query_gw_leak") is False, f"{label}: gw key in path/query: {e}"
    assert e.get("has_encoded_colon") is False, f"{label}: encoded colon: {e}"
for e in events:
    if e.get("method") == "GET":
        assert e.get("non_auth_headers_gw_leak") is False, f"{label}: gw key in GET header: {e}"
        assert e.get("path_or_query_gw_leak") is False, f"{label}: gw key in GET path/query: {e}"
        assert e.get("has_local_placeholder") is False, f"{label}: placeholder in GET: {e}"

# 2. Scan $HOME, /tmp, and /logs using os.walk(onerror=...) so inaccessible
# directories explicitly fail the audit (`B14`).
allowed = (home / ".aitp" / "agy-gateway.json").resolve() if allow_gw_file == "yes" else None
leaks = []
unreadable = []
def on_walk_err(err):
    unreadable.append(f"walk: {err}")
for root in (home, pathlib.Path("/tmp"), pathlib.Path("/logs")):
    if not root.exists():
        unreadable.append(str(root))
        continue
    for dirpath, _dirnames, filenames in os.walk(root, onerror=on_walk_err, followlinks=False):
        for name in filenames:
            p = pathlib.Path(dirpath) / name
            if p.is_symlink():
                continue
            if allowed is not None and p.resolve() == allowed:
                continue
            try:
                data = p.read_bytes()
            except OSError as err:
                unreadable.append(f"{p}: {err}")
                continue
            if canary_b in data:
                leaks.append(str(p))

if unreadable:
    raise AssertionError(f"{label}: unreadable audit targets: {unreadable}")
if leaks:
    raise AssertionError(f"{label}: GW_CANARY leaked into: {leaks}")
print(f"ok   canary audit [{label}] ({len(reqs)} GW POST requests, 0 leaks, 0 unreadable)")
PY
  check "GW_CANARY audit [$label] passed" '[ $RC -eq 0 ]'
}

# Helper for Broker OAuth login (same code-exchange technique as full.sh).
broker_login_replace(){
  local code="$1"
  local status
  set +e
  printf '%s\n1\n' "$code" | timeout 90 $A agy login --no-browser --replace 2>&1 | grep -v '^  https://accounts'
  status=${PIPESTATUS[1]}
  set -e
  return "$status"
}

# Start loopback mock gateway inside this runner container.
AITP_E2E_GW_CANARY="$GW_CANARY" MOCK_GW_LOG="$GW_LOG" python3 -u /s/mock_gateway.py &
GW_PID=$!
trap 'kill "$GW_PID" >/dev/null 2>&1 || true; wait "$GW_PID" >/dev/null 2>&1 || true' EXIT
health_ok(){
  env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy -u ALL_PROXY -u all_proxy \
    python3 -c 'import sys,urllib.request; r=urllib.request.urlopen(sys.argv[1],timeout=2); sys.exit(0 if r.status==200 else 1)' "$GW_URL/health" >/dev/null 2>&1
}
for _ in $(seq 1 30); do
  if health_ok; then break; fi
  sleep 0.1
done
check "mock gateway health ready" 'health_ok'

# Positive direct control: unshimmed agy hits mock_google oauth2.googleapis.com.
log "direct unshimmed agy positive control (proves mock_google captures oauth2)"
mkdir -p ~/.gemini/antigravity-cli
printf '%s' "$NATIVE" > "$T"
: > "$T-session"
: > "$MOCK_GOOGLE_LOG"
rc env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u https_proxy -u http_proxy -u all_proxy timeout 15 /opt/agy/antigravity login --status >/tmp/direct.out 2>&1
check "direct unshimmed agy captured by mock_google oauth2" 'grep -q "oauth2.googleapis.com" "$MOCK_GOOGLE_LOG"'
rm -f "$T" "$T-session"
: > "$MOCK_GOOGLE_LOG"
: > "$GW_LOG"

log "Phase 1: init-antigravity (Gateway mode, direct upstream-proxy to loopback mock gateway)"
printf "alias ll='ls -l'" > ~/.bashrc
printf 'umask 022\n' > ~/.profile; chmod 640 ~/.profile
bashrc_before=$(md5sum < ~/.bashrc)
rc $A init-antigravity --base-url "$GW_URL" --api-key "$GW_CANARY" >/tmp/init-agy.out 2>&1
check "init-antigravity succeeds" '[ $RC -eq 0 ]'
cat /tmp/init-agy.out | head -n 30
rc $A upstream-proxy direct >/tmp/upstream.out 2>&1
check "upstream-proxy direct succeeds" '[ $RC -eq 0 ]'
check "agy shim resolves in login shell" '[ "$(bash -lc "command -v agy")" = "$HOME/.aitp/shims/agy" ]'
check "token file holds Gateway placeholder" 'grep -q -- "-agy-gw-rt-" "$T" && grep -q -- "-agy-gw-at-" "$T"'
check "session marker written" '[ -f "$T-session" ] && [ ! -s "$T-session" ]'

log "real agy 1.5.32 commands in Gateway mode"
rc bash -lc 'timeout 20 agy login --status' >/tmp/status.out 2>&1
check "agy login --status succeeds" '[ $RC -eq 0 ]'
rc bash -lc 'timeout 20 agy models' >/tmp/models.out 2>&1
check "agy models succeeds" '[ $RC -eq 0 ] && grep -q "gemini-4-neon-high" /tmp/models.out'
rc bash -lc 'timeout 20 agy usage' >/tmp/usage.out 2>&1
check "agy usage succeeds" '[ $RC -eq 0 ] && grep -q "Gemini" /tmp/usage.out'
rc bash -lc 'timeout 20 agy -p "hi"' >/tmp/prompt.out 2>&1
check "agy -p \"hi\" succeeds with mock gateway SSE" '[ $RC -eq 0 ] && grep -q "Hello from offline mock gateway!" /tmp/prompt.out'

log "status and doctor antigravity"
rc $A agy status >/tmp/agy-status.out 2>&1
check "aitp agy status succeeds and hides GW_CANARY" '[ $RC -eq 0 ] && grep -q "agy mode: gateway" /tmp/agy-status.out'
rc $A doctor antigravity >/tmp/doctor-agy.out 2>&1
check "aitp doctor antigravity succeeds" '[ $RC -eq 0 ] && grep -q "Antigravity mode: gateway" /tmp/doctor-agy.out && ! grep -q "Claude Code" /tmp/doctor-agy.out'
[ $RC -eq 0 ] || cat /tmp/doctor-agy.out

log "managed subcommand refusal through shim"
rc bash -lc 'agy login' >/tmp/shim-login.out 2>&1
check "shim refuses agy login" '[ $RC -ne 0 ]'
rc bash -lc 'agy logout' >/tmp/shim-logout.out 2>&1
check "shim refuses agy logout" '[ $RC -ne 0 ]'

check "zero managed mock_google hits during Gateway phase" '[ ! -s "$MOCK_GOOGLE_LOG" ]'
audit_canaries "phase1-gateway" "yes" "5"

log "Phase 2: real Gateway -> Broker transition (agy login --no-browser --replace)"
: > "$TOKEN_LOG"
: > "$MOCK_GOOGLE_LOG"
: > "$GW_LOG"
rc $A upstream-proxy http://aitp-agy-e2e-mitm:8080 >/tmp/upstream-mitm.out 2>&1
check "upstream-proxy switch to mitmproxy succeeds" '[ $RC -eq 0 ]'
rc broker_login_replace 4/0AVGzR1mockcode-broker-0123456789abcdef >/tmp/broker-login.out 2>&1
check "agy login --no-browser --replace succeeds" '[ $RC -eq 0 ]'
[ $RC -eq 0 ] || cat /tmp/broker-login.out
check "listener switched to authoritative broker" 'python3 -c "import json; d=json.load(open(\"/home/u/.aitp/agy-listener.json\")); assert d[\"mode\"]==\"broker\""'
check "gateway credentials retired (active is null)" 'python3 -c "import json; d=json.load(open(\"/home/u/.aitp/agy-gateway.json\")); assert d[\"active\"] is None and d.get(\"pending\") is None"'
check "token file holds active Broker placeholder (not Gateway)" 'python3 -c "import json,os; creds=json.load(open(\"/home/u/.aitp/agy-credentials.json\")); tok=json.load(open(\"/home/u/.gemini/antigravity-cli/antigravity-oauth-token-unified\")); assert creds[\"state\"]==\"active\"; rt=tok[\"token\"][\"refresh_token\"]; assert rt==creds[\"active\"][\"placeholder\"]; assert not rt.startswith(\"aitp-agy-gw-\"); assert os.path.isfile(\"/home/u/.gemini/antigravity-cli/antigravity-oauth-token-unified-session\") and os.path.getsize(\"/home/u/.gemini/antigravity-cli/antigravity-oauth-token-unified-session\")==0"'
check "token endpoint recorded authorization_code exchange" 'grep -q "grant=authorization_code" "$TOKEN_LOG"'
audit_canaries "phase2-broker" "yes" "0"

log "Phase 3: real Broker -> Gateway transition (init-antigravity --replace)"
: > "$MOCK_GOOGLE_LOG"
: > "$GW_LOG"
rc $A init-antigravity --base-url "$GW_URL" --api-key "$GW_CANARY" --replace >/tmp/init-agy-back.out 2>&1
check "init-antigravity --replace over Broker succeeds" '[ $RC -eq 0 ]'
[ $RC -eq 0 ] || cat /tmp/init-agy-back.out
rc $A upstream-proxy direct >/tmp/upstream-direct2.out 2>&1
check "upstream-proxy switched back to direct" '[ $RC -eq 0 ]'
check "residual Broker credentials forgotten" 'python3 -c "import json; d=json.load(open(\"/home/u/.aitp/agy-credentials.json\")); assert d[\"active\"] is None and d.get(\"pending\") is None and d[\"state\"]==\"pending\""'
check "listener switched back to gateway" 'python3 -c "import json; d=json.load(open(\"/home/u/.aitp/agy-listener.json\")); assert d[\"mode\"]==\"gateway\""'
check "token file holds Gateway placeholder again" 'grep -q -- "-agy-gw-rt-" "$T" && grep -q -- "-agy-gw-at-" "$T"'
rc bash -lc 'timeout 20 agy -p "hi"' >/tmp/prompt2.out 2>&1
check "agy -p \"hi\" succeeds again after Broker -> Gateway" '[ $RC -eq 0 ] && grep -q "Hello from offline mock gateway!" /tmp/prompt2.out'
check "zero managed mock_google hits after Broker -> Gateway" '[ ! -s "$MOCK_GOOGLE_LOG" ]'
audit_canaries "phase3-gateway-again" "yes" "1"

log "Phase 4: agy logout and uninstall --yes"
rc $A agy logout >/tmp/logout.out 2>&1
check "aitp agy logout succeeds" '[ $RC -eq 0 ]'
check "placeholder token and -session removed" '[ ! -e "$T" ] && [ ! -e "$T-session" ]'
check "gateway credentials retired (not deleted)" '[ -f ~/.aitp/agy-gateway.json ] && ! grep -qF "$GW_CANARY" ~/.aitp/agy-gateway.json'
audit_canaries "phase4-after-logout" "no" "0"

rc $A init-antigravity --base-url "$GW_URL" --api-key "$GW_CANARY" >/tmp/init-agy2.out 2>&1
check "re-init-antigravity succeeds" '[ $RC -eq 0 ]'
rc $A uninstall --yes >/tmp/uninstall.out 2>&1
check "aitp uninstall --yes succeeds" '[ $RC -eq 0 ]'
check "AITP home removed" '[ ! -e ~/.aitp ]'
check "agy token and session removed by uninstall" '[ ! -e "$T" ] && [ ! -e "$T-session" ]'
check ".bashrc byte for byte restored" '[ "$bashrc_before" = "$(md5sum < ~/.bashrc)" ]'
check "official agy kept" '[ -L ~/.local/bin/agy ]'
audit_canaries "phase4-after-uninstall" "no" "0"

echo; [ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAILED
