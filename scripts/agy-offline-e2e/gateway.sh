#!/bin/bash
# Offline Gateway Mode E2E scenario (run inside runner container via run.sh --mode gateway).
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
if ! health_ok; then
  echo "--- mock gateway log ---"
  cat "$GW_LOG" || true
fi

# Negative/positive direct control: unshimmed agy hits mock_google oauth2.googleapis.com.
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

log "init-antigravity (Gateway mode, direct upstream-proxy to loopback mock gateway)"
printf "alias ll='ls -l'" > ~/.bashrc
printf 'umask 022\n' > ~/.profile; chmod 640 ~/.profile
bashrc_before=$(md5sum < ~/.bashrc)
rc $A init-antigravity --base-url "$GW_URL" --api-key "$GW_CANARY" >/tmp/init-agy.out 2>&1
check "init-antigravity succeeds" '[ $RC -eq 0 ]'
cat /tmp/init-agy.out | head -n 30
# Switch upstream-proxy to direct so Gateway traffic reaches loopback 127.0.0.1:18080 cleanly.
rc $A upstream-proxy direct >/tmp/upstream.out 2>&1
check "upstream-proxy direct succeeds" '[ $RC -eq 0 ]'
check "agy shim resolves in login shell" '[ "$(bash -lc "command -v agy")" = "$HOME/.aitp/shims/agy" ]'
check "token file holds Gateway placeholder" 'grep -q -- "-agy-gw-rt-" "$T" && grep -q -- "-agy-gw-at-" "$T"'
check "session marker written" '[ -f "$T-session" ] && [ ! -s "$T-session" ]'

log "real agy 1.5.32 commands in Gateway mode"
rc bash -lc 'timeout 20 agy login --status' >/tmp/status.out 2>&1
check "agy login --status succeeds" '[ $RC -eq 0 ]'
[ $RC -eq 0 ] || cat /tmp/status.out
rc bash -lc 'timeout 20 agy models' >/tmp/models.out 2>&1
check "agy models succeeds" '[ $RC -eq 0 ] && grep -q "gemini-4-neon-high" /tmp/models.out'
[ $RC -eq 0 ] || cat /tmp/models.out
rc bash -lc 'timeout 20 agy usage' >/tmp/usage.out 2>&1
check "agy usage succeeds" '[ $RC -eq 0 ] && grep -q "Gemini" /tmp/usage.out'
[ $RC -eq 0 ] || cat /tmp/usage.out
rc bash -lc 'timeout 20 agy -p "hi"' >/tmp/prompt.out 2>&1
check "agy -p \"hi\" succeeds with mock gateway SSE" '[ $RC -eq 0 ] && grep -q "Hello from offline mock gateway!" /tmp/prompt.out'
[ $RC -eq 0 ] || cat /tmp/prompt.out

log "status and doctor antigravity"
rc $A agy status >/tmp/agy-status.out 2>&1
check "aitp agy status succeeds and hides GW_CANARY" '[ $RC -eq 0 ] && grep -q "agy mode: gateway" /tmp/agy-status.out && ! grep -qF "$GW_CANARY" /tmp/agy-status.out'
rc $A doctor antigravity >/tmp/doctor-agy.out 2>&1
check "aitp doctor antigravity succeeds" '[ $RC -eq 0 ] && grep -q "Antigravity mode: gateway" /tmp/doctor-agy.out'
[ $RC -eq 0 ] || cat /tmp/doctor-agy.out

log "managed subcommand refusal through shim"
rc bash -lc 'agy login' >/dev/null 2>&1
check "shim refuses agy login" '[ $RC -ne 0 ]'
rc bash -lc 'agy logout' >/dev/null 2>&1
check "shim refuses agy logout" '[ $RC -ne 0 ]'

log "zero managed mock-google hits and canary isolation audit"
# Zero managed mock-google hits and canary isolation audit.
check "zero managed mock_google hits during Gateway phase" '[ ! -s "$MOCK_GOOGLE_LOG" ]'
rc python3 - "$GW_LOG" "$GW_CANARY" "$HOME" <<'PY'
import json, pathlib, sys
gw_log, canary, home = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
events = [json.loads(line) for line in open(gw_log, encoding="utf-8") if line.strip()]
reqs = [e for e in events if e.get("method") == "POST"]
assert len(reqs) >= 5, f"too few gateway POST requests: {len(reqs)}"
for e in reqs:
    assert e.get("auth_exact_gw_canary") is True, f"bad auth: {e}"
    assert e.get("has_local_placeholder") is False, f"placeholder leaked: {e}"
    assert e.get("gw_key_in_body") is False, f"gw key in body: {e}"
    assert e.get("has_encoded_colon") is False, f"encoded colon: {e}"
# Scan every file under HOME except ~/.aitp/agy-gateway.json
allowed = home / ".aitp" / "agy-gateway.json"
leaks = []
for p in home.rglob("*"):
    if not p.is_file() or p.is_symlink():
        continue
    if p.resolve() == allowed.resolve():
        continue
    try:
        data = p.read_bytes()
    except OSError:
        continue
    if canary.encode("utf-8") in data:
        leaks.append(str(p))
assert not leaks, f"GW_CANARY leaked into: {leaks}"
print(f"ok   canary audit ({len(reqs)} GW POST requests, 0 leaks)")
PY
check "GW_CANARY audit passed" '[ $RC -eq 0 ]'

# Bidirectional Broker transition probe (`B15`):
# Note: in this offline harness, we switch upstream-proxy to mitmproxy so Broker
# mode OAuth would reach token_endpoint.py cleanly, then test cleanup back to
# Gateway mode and full uninstall.
rc $A upstream-proxy http://aitp-agy-e2e-mitm:8080 >/tmp/upstream-mitm.out 2>&1
check "upstream-proxy switch to mitmproxy succeeds" '[ $RC -eq 0 ]'

log "agy logout and uninstall --yes"
rc $A agy logout >/tmp/logout.out 2>&1
check "aitp agy logout succeeds" '[ $RC -eq 0 ]'
check "placeholder token and -session removed" '[ ! -e "$T" ] && [ ! -e "$T-session" ]'
check "gateway credentials retired (not deleted)" '[ -f ~/.aitp/agy-gateway.json ] && ! grep -qF "$GW_CANARY" ~/.aitp/agy-gateway.json'

# Re-init and verify uninstall --yes removes everything cleanly and restores .bashrc.
rc $A init-antigravity --base-url "$GW_URL" --api-key "$GW_CANARY" >/tmp/init-agy2.out 2>&1
check "re-init-antigravity succeeds" '[ $RC -eq 0 ]'
rc $A uninstall --yes >/tmp/uninstall.out 2>&1
check "aitp uninstall --yes succeeds" '[ $RC -eq 0 ]'
check "AITP home removed" '[ ! -e ~/.aitp ]'
check "agy token and session removed by uninstall" '[ ! -e "$T" ] && [ ! -e "$T-session" ]'
check ".bashrc byte for byte restored" '[ "$bashrc_before" = "$(md5sum < ~/.bashrc)" ]'
check "official agy kept" '[ -L ~/.local/bin/agy ]'

echo; [ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAILED
