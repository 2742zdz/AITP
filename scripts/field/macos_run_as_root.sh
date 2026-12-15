#!/bin/bash
# Gate 1b/1d (second account) and the Safari WebDriver switch on a Mac,
# with ONE password prompt: the owner types
#
#   sudo bash <dir>/run_as_root.sh
#
# in Terminal.app, where <dir> is a throwaway directory owned by the owner
# that holds this script (as run_as_root.sh), the program under test
# (aitp-macos-aarch64), its expected SHA-256 (aitp.sha256) and the kit
# (kit/scripts/field, kit/scripts/e2e). As root, it
#
#  1. runs `safaridriver --enable` (Safari's "Allow remote automation" for
#     WebDriver; the Safari test itself runs later as the owner);
#  2. creates a temporary standard account aitpfield<4 hex> with a random
#     password kept only in <dir>/state (0600, removed at the end);
#  3. runs second_user.sh --owner <owner> --other <temp>: every owner step
#     as the owner, every other-user step as the temporary account (both
#     through `sudo -n -u`, which root may use without a password);
#  4. always (trap) deletes the account with `sysadminctl -deleteUser` and
#     checks that the account record and /Users/<temp> are gone;
#  5. appends everything to <dir>/results.log (owned by the owner) and
#     prints one SUMMARY line.
#
# It changes nothing else: second_user.sh works in its own /tmp/aitp-field-*
# directories and removes them. Re-running is safe: an account left by an
# interrupted run (named in <dir>/state/user) is deleted first.
# Exit status: 0 all passed and the account is gone; 1 a check failed;
# 2 setup error; 3 the account could not be removed (see the log).
set -u -o pipefail
umask 077
DIR=$(cd "$(dirname "$0")" && pwd -P)
LOG=$DIR/results.log
STATE=$DIR/state
[ "$(id -u)" = 0 ] || { echo "run it as: sudo bash $DIR/run_as_root.sh"; exit 2; }
OWNER=${SUDO_USER:-}
[ -n "$OWNER" ] && [ "$OWNER" != root ] || { echo "STOP: start it with sudo from the owner's account"; exit 2; }
[ "$(stat -f %Su "$DIR")" = "$OWNER" ] || { echo "STOP: $DIR does not belong to $OWNER"; exit 2; }
case "$DIR" in /Users/"$OWNER"/aitp-field-mac) ;; *) echo "STOP: unexpected directory $DIR"; exit 2 ;; esac

touch "$LOG" && chown "$OWNER" "$LOG" && chmod 644 "$LOG"
exec > >(tee -a "$LOG") 2>&1
echo "=== $(date -u +%Y-%m-%dT%H:%M:%SZ) run_as_root.sh, owner $OWNER, $(sw_vers -productName) $(sw_vers -productVersion) $(uname -m)"

TEMP_USER= USER_GONE=unknown SAFARI_RC=- GATE_RC=- GATE_SUMMARY=-
valid_name() { case "$1" in aitpfield[0-9a-f][0-9a-f][0-9a-f][0-9a-f]) [ ${#1} = 13 ] ;; *) return 1 ;; esac; }
user_exists() { dscl . -read "/Users/$1" UniqueID >/dev/null 2>&1; }
delete_user() { # delete_user NAME: 0 when the record and the home are gone
  local name=$1 home=/Users/$1
  valid_name "$name" || return 1
  if user_exists "$name"; then
    echo "deleting the temporary account $name"
    sysadminctl -deleteUser "$name" 2>&1 | sed 's/^/  sysadminctl: /'
  fi
  if [ -e "$home" ] && ! user_exists "$name"; then
    echo "removing the leftover home $home"
    rm -rf -- "$home"
  fi
  if user_exists "$name" || [ -e "$home" ]; then
    echo "ACCOUNT NOT REMOVED: $name (record: $(user_exists "$name" && echo present || echo gone), home: $([ -e "$home" ] && echo present || echo gone))"
    return 1
  fi
  echo "account $name: record gone (dscl), $home gone"
}
finish() {
  local rc=$?
  trap '' INT TERM HUP
  set +e
  if [ -n "$TEMP_USER" ]; then
    if delete_user "$TEMP_USER"; then USER_GONE=yes; rm -f "$STATE/user"; else USER_GONE=NO; rc=3; fi
  fi
  rm -f "$STATE/pw"
  rmdir "$STATE" 2>/dev/null
  [ "$rc" = 0 ] && { [ "$GATE_RC" = 0 ] || rc=1; }
  echo "SUMMARY: safaridriver --enable exit $SAFARI_RC; gate 1b/1d second_user.sh exit $GATE_RC ($GATE_SUMMARY); temporary account ${TEMP_USER:-none} deleted: $USER_GONE; exit $rc"
  chown "$OWNER" "$LOG"
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

# A previous run that was interrupted: its account first.
mkdir -p "$STATE" && chmod 700 "$STATE"
if [ -f "$STATE/user" ]; then
  old=$(cat "$STATE/user")
  echo "an earlier run left state for account '$old'"
  delete_user "$old" || { echo "STOP: could not remove $old"; exit 3; }
  rm -f "$STATE/user"
fi

AITP=$DIR/aitp-macos-aarch64
want=$(cat "$DIR/aitp.sha256" 2>/dev/null)
got=$(shasum -a 256 "$AITP" 2>/dev/null | cut -d' ' -f1)
[ -n "$want" ] && [ "$got" = "$want" ] || { echo "STOP: $AITP sha256 $got, expected $want"; exit 2; }
echo "aitp: $AITP sha256 $got ($(sudo -n -u "$OWNER" "$AITP" --version 2>&1))"

echo "--- safaridriver --enable"
/usr/bin/safaridriver --enable; SAFARI_RC=$?
echo "safaridriver --enable exit $SAFARI_RC"

echo "--- temporary standard account"
TEMP_USER=aitpfield$(od -An -N2 -tx1 /dev/urandom | tr -d ' \n')
valid_name "$TEMP_USER" && ! user_exists "$TEMP_USER" || { echo "STOP: bad or existing name $TEMP_USER"; TEMP_USER=; exit 2; }
printf '%s\n' "$TEMP_USER" > "$STATE/user"
(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 24) > "$STATE/pw"
chmod 600 "$STATE/pw"
[ "$(wc -c < "$STATE/pw" | tr -d ' ')" = 24 ] || { echo "STOP: no password generated"; exit 2; }
sysadminctl -addUser "$TEMP_USER" -fullName "AITP field temporary" -password "$(cat "$STATE/pw")" 2>&1 | sed 's/^/  sysadminctl: /'
user_exists "$TEMP_USER" || { echo "STOP: the account was not created"; exit 2; }
if dseditgroup -o checkmember -m "$TEMP_USER" admin 2>/dev/null | grep -q '^yes'; then
  echo "STOP: $TEMP_USER is an administrator"; exit 2
fi
echo "created $TEMP_USER (uid $(id -u "$TEMP_USER"), not in admin, home $(dscl . -read "/Users/$TEMP_USER" NFSHomeDirectory | cut -d' ' -f2))"

echo "--- gate 1b/1d: second_user.sh --owner $OWNER --other $TEMP_USER"
cd / || exit 2
bash "$DIR/kit/scripts/field/second_user.sh" --aitp "$AITP" --owner "$OWNER" --other "$TEMP_USER" > "$STATE/gate.out" 2>&1
GATE_RC=$?
cat "$STATE/gate.out"
GATE_SUMMARY=$(LC_ALL=C sed -n 's/^summary: //p' "$STATE/gate.out" | tail -n 1)
GATE_SUMMARY=${GATE_SUMMARY:-no summary line}
rm -f "$STATE/gate.out"
echo "second_user.sh exit $GATE_RC"
