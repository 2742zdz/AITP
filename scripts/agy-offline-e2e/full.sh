#!/bin/bash
# The full scenario, run inside the container of run.sh (HOME is empty).
# Prints a transcript and one `ok`/`FAIL` line per check; exits 1 if any
# check failed. Codes are long on purpose: AITP's secret scan refuses an
# answer that repeats a very short code.
set -euo pipefail
# Only inside the container of run.sh, in its throwaway HOME: anywhere else
# this stops before writing anything.
if [ "${AITP_AGY_OFFLINE_E2E:-}" != container ] || [ "${HOME:-}" != /home/u ] \
  || [ ! -f /home/u/.aitp-agy-offline-e2e-home ] || [ ! -x /opt/aitp/aitp ]; then
  echo "full.sh runs only through run.sh (in its container); nothing was changed" >&2
  exit 2
fi
log(){ echo; echo "=== $*"; }
# Runs a command, keeping its exit status in RC (never stops the script).
rc(){ "$@" && RC=0 || RC=$?; }
FAILED=0
# A check may end in `| grep -q` (which may cut the writer off): no pipefail.
check(){
  set +o pipefail
  if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi
  set -o pipefail
}
RC=0
mkdir -p ~/.local/bin && cp /opt/aitp/aitp ~/.local/bin/aitp && ln -s /opt/agy/antigravity ~/.local/bin/agy
A=~/.local/bin/aitp
T=~/.gemini/antigravity-cli/antigravity-oauth-token-unified
NATIVE='{"token":{"access_token":"a","token_type":"Bearer","refresh_token":"1//0gNATIVEUSERTOKEN","expiry":"2026-01-01T00:00:00Z"},"auth_method":"consumer","unified":true}'
# Only what the checks need: field names and whether agy holds AITP's
# placeholder (never a value).
show_token(){
  if [ -f $T ]; then
    echo "token file fields: $(grep -o '"[a-z_]*":' $T | tr -d '":' | tr '\n' ' ')"
    if grep -q '"refresh_token":"aitp-agy-' $T; then echo "refresh token: AITP placeholder"; else echo "refresh token: not AITP's"; fi
  else echo "token file: absent"; fi
  if [ -e $T-session ]; then echo "session: present"; else echo "session: absent"; fi
}
expire(){ sed -i 's/"expiry":"[^"]*"/"expiry":"2020-01-01T00:00:00Z"/' $T; }
# Returns the exit status of `aitp agy login` (not of the filter).
login(){
  local status
  set +e
  printf '%s\n1\n' "$1" | timeout 90 $A agy login --no-browser "${@:2}" 2>&1 | grep -v '^  https://accounts'
  status=${PIPESTATUS[1]}
  set -e
  return "$status"
}
# A .bashrc without a final newline must come back byte for byte.
printf "alias ll='ls -l'" > ~/.bashrc; bashrc_before=$(md5sum < ~/.bashrc)
printf 'umask 022\n' > ~/.profile; chmod 640 ~/.profile

log "agy version"; bash -lc "agy --version" 2>&1 | tail -1 || true
log init; rc $A init --base-url http://127.0.0.1:9 --api-key TEST_ONLY_E2E_KEY >/dev/null 2>&1
check "init" '[ $RC -eq 0 ]'

log "agy's own sign-in: login refused without --replace"
mkdir -p ~/.gemini/antigravity-cli; echo "$NATIVE" > $T
rc login 4/0AVGzR1mockcode-refused-0123456789abcdef; check "login refused over a native sign-in" '[ $RC -ne 0 ]'
check "native sign-in kept" 'grep -q NATIVEUSERTOKEN $T'

log "login --replace"
rc login 4/0AVGzR1mockcode-first-0123456789abcdef --replace; check "login --replace" '[ $RC -eq 0 ]'
show_token
check "agy holds AITP's placeholder" 'grep -q "\"refresh_token\":\"aitp-agy-" $T'
check "session marker written" '[ -f $T-session ]'
rc_before=$(md5sum ~/.bashrc ~/.profile)

log "login again: shell files unchanged"
rc login 4/0AVGzR1mockcode-second-0123456789abcdef; check "second login" '[ $RC -eq 0 ]'
check "shell files unchanged" '[ "$rc_before" = "$(md5sum ~/.bashrc ~/.profile)" ]'

log "a new login shell runs the entry"
check "agy resolves to the entry" '[ "$(bash -lc "command -v agy")" = "$HOME/.aitp/shims/agy" ]'

log "expired access token: the refresh goes through AITP"
expire; rc bash -lc 'timeout 60 agy -p hi' > /tmp/agy1.out 2>&1; tail -2 /tmp/agy1.out | cut -c1-200
check "refresh answered by AITP" 'grep -aq "agy: token grant=refresh_token status=200" ~/.aitp/service.log'
check "telemetry refused" 'grep -aq "agy: refused reason=telemetry" ~/.aitp/service.log'

log "service stopped: the entry starts it"
$A stop >/dev/null || true; expire; rc bash -lc 'timeout 60 agy -p hi' >/dev/null 2>&1
check "service running again" '$A agy status | grep -q "(ready)"'
log status; $A agy status || true
check "status shows the agy version" '$A agy status | grep -q "official agy: .*(version [0-9]"'
check "status shows the last refresh" '$A agy status | grep -q "^last refresh: .*refresh succeeded"'

log "the entry keeps sign-in to aitp"
rc bash -lc 'agy login' >/dev/null 2>&1; check "entry refuses agy login" '[ $RC -ne 0 ]'
rc bash -lc 'agy logout' >/dev/null 2>&1; check "entry refuses agy logout" '[ $RC -ne 0 ]'

log "logout removes only AITP's placeholder"
rc $A agy logout; check "placeholder and marker removed" '[ ! -e $T ] && [ ! -e $T-session ]'
echo "$NATIVE" > $T; : > $T-session
rc $A agy logout; check "a native sign-in is kept" 'grep -q NATIVEUSERTOKEN $T && [ -e $T-session ]'

log "login again, edit the .profile block by hand, uninstall"
rc login 4/0AVGzR1mockcode-third-0123456789abcdef --replace >/dev/null
sed -i 's/export PATH ;;/export PATH; : mine ;;/' ~/.profile
rc $A uninstall --yes > /tmp/uninstall.out 2>&1; check "uninstall" '[ $RC -eq 0 ]'
grep -E "^(DONE|  ! manual|uninstall summary).*(agy|shims|summary|\.bashrc|\.profile)" /tmp/uninstall.out | cut -c1-160 || true
check "AITP home removed" '[ ! -e ~/.aitp ]'
check "agy's token file removed" '[ ! -e $T ] && [ ! -e $T-session ]'
check ".bashrc byte for byte as before" '[ "$bashrc_before" = "$(md5sum < ~/.bashrc)" ]'
check "hand-edited .profile block kept" 'grep -q ": mine" ~/.profile'
check "the official agy kept" '[ -L ~/.local/bin/agy ]'

echo; [ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAILED
