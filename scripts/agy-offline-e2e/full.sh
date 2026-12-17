#!/bin/bash
# The full scenario, run inside the container of run.sh (HOME is empty).
# Prints a transcript and one `ok`/`FAIL` line per check; exits 1 if any
# check failed. Codes are long on purpose: AITP's secret scan refuses an
# answer that repeats a very short code.
set -u
log(){ echo; echo "=== $*"; }
FAILED=0
check(){ if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi; }
mkdir -p ~/.local/bin && cp /opt/aitp/aitp ~/.local/bin/aitp && ln -s /opt/agy/antigravity ~/.local/bin/agy
A=~/.local/bin/aitp
T=~/.gemini/antigravity-cli/antigravity-oauth-token-unified
NATIVE='{"token":{"access_token":"a","token_type":"Bearer","refresh_token":"1//0gNATIVEUSERTOKEN","expiry":"2026-01-01T00:00:00Z"},"auth_method":"consumer","unified":true}'
show_token(){ if [ -f $T ]; then sed -e 's/"access_token":"[^"]*"/"access_token":"<a>"/' -e 's/,"id_token_email.*//' $T; echo; else echo "token file: absent"; fi; [ -e $T-session ] && echo "session: present" || echo "session: absent"; }
expire(){ sed -i 's/"expiry":"[^"]*"/"expiry":"2020-01-01T00:00:00Z"/' $T; }
login(){ printf '%s\n1\n' "$1" | timeout 90 $A agy login --no-browser "${@:2}" 2>&1 | grep -v '^  https://accounts'; return "${PIPESTATUS[1]}"; }
# A .bashrc without a final newline must come back byte for byte.
printf "alias ll='ls -l'" > ~/.bashrc; bashrc_before=$(md5sum < ~/.bashrc)
printf 'umask 022\n' > ~/.profile; chmod 640 ~/.profile

log "agy version"; bash -lc "agy --version" 2>&1 | tail -1
log init; $A init --base-url http://127.0.0.1:9 --api-key TEST_ONLY_E2E_KEY >/dev/null 2>&1
check "init" '[ $? -eq 0 ]'

log "agy's own sign-in: login refused without --replace"
mkdir -p ~/.gemini/antigravity-cli; echo "$NATIVE" > $T
login 4/0AVGzR1mockcode-refused-0123456789abcdef; check "login refused over a native sign-in" '[ $? -ne 0 ]'
check "native sign-in kept" 'grep -q NATIVEUSERTOKEN $T'

log "login --replace"
login 4/0AVGzR1mockcode-first-0123456789abcdef --replace; check "login --replace" '[ $? -eq 0 ]'
show_token
check "agy holds AITP's placeholder" 'grep -q "\"refresh_token\":\"aitp-agy-" $T'
check "session marker written" '[ -f $T-session ]'
rc_before=$(md5sum ~/.bashrc ~/.profile)

log "login again: shell files unchanged"
login 4/0AVGzR1mockcode-second-0123456789abcdef; check "second login" '[ $? -eq 0 ]'
check "shell files unchanged" '[ "$rc_before" = "$(md5sum ~/.bashrc ~/.profile)" ]'

log "a new login shell runs the entry"
check "agy resolves to the entry" '[ "$(bash -lc "command -v agy")" = "$HOME/.aitp/shims/agy" ]'

log "expired access token: the refresh goes through AITP"
expire; bash -lc 'timeout 60 agy -p hi' > /tmp/agy1.out 2>&1; tail -2 /tmp/agy1.out | cut -c1-200
check "refresh answered by AITP" 'grep -aq "agy: token grant=refresh_token status=200" ~/.aitp/service.log'
check "telemetry refused" 'grep -aq "agy: refused reason=telemetry" ~/.aitp/service.log'

log "service stopped: the entry starts it"
$A stop >/dev/null; expire; bash -lc 'timeout 60 agy -p hi' >/dev/null 2>&1
check "service running again" '$A agy status | grep -q "(ready)"'
log status; $A agy status
check "status shows the agy version" '$A agy status | grep -q "official agy: .*(version [0-9]"'
check "status shows the last refresh" '$A agy status | grep -q "^last refresh: .*refresh succeeded"'

log "the entry keeps sign-in to aitp"
bash -lc 'agy login' >/dev/null 2>&1; check "entry refuses agy login" '[ $? -ne 0 ]'
bash -lc 'agy logout' >/dev/null 2>&1; check "entry refuses agy logout" '[ $? -ne 0 ]'

log "logout removes only AITP's placeholder"
$A agy logout; check "placeholder and marker removed" '[ ! -e $T ] && [ ! -e $T-session ]'
echo "$NATIVE" > $T; : > $T-session
$A agy logout; check "a native sign-in is kept" 'grep -q NATIVEUSERTOKEN $T && [ -e $T-session ]'

log "login again, edit the .profile block by hand, uninstall"
login 4/0AVGzR1mockcode-third-0123456789abcdef --replace >/dev/null
sed -i 's/export PATH ;;/export PATH; : mine ;;/' ~/.profile
$A uninstall --yes > /tmp/uninstall.out 2>&1; check "uninstall" '[ $? -eq 0 ]'
grep -E "^(DONE|  ! manual|uninstall summary).*(agy|shims|summary|\.bashrc|\.profile)" /tmp/uninstall.out | cut -c1-160
check "AITP home removed" '[ ! -e ~/.aitp ]'
check "agy's token file removed" '[ ! -e $T ] && [ ! -e $T-session ]'
check ".bashrc byte for byte as before" '[ "$bashrc_before" = "$(md5sum < ~/.bashrc)" ]'
check "hand-edited .profile block kept" 'grep -q ": mine" ~/.profile'
check "the official agy kept" '[ -L ~/.local/bin/agy ]'

echo; [ $FAILED -eq 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAILED
