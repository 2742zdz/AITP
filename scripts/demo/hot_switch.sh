#!/usr/bin/env bash
# Hot-switch demo: Claude Code keeps running while `aitp profile use B`
# moves it from provider A to provider B. A's answer that is streaming at
# that moment finishes from A; the next prompt is answered by B.
#
# Everything runs in a throwaway profile (temporary HOME, AITP_HOME,
# CLAUDE_CONFIG_DIR, CODEX_HOME) with two fake providers on loopback and fake
# keys. No service is installed: the proxy runs in the foreground mode of
# scripts/e2e (AITP_SKIP_START=1, started by this script), and on Linux a
# `systemctl` shim that always fails comes first on PATH. The temporary
# directory and every process started here are removed on exit. AITP,
# Claude Code, the providers and a private tmux server start from an empty
# environment (env -i) with an allowlist.
#
# Usage: scripts/demo/hot_switch.sh [--aitp PATH] [--claude PATH]
#                                   [--record FILE.cast] [--headless]
#                                   [--size COLSxROWS]
# See scripts/demo/README.md.

set -euo pipefail
umask 077

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
REPO=$(cd "$HERE/../.." && pwd -P)

AITP_BIN=
CLAUDE_BIN=
RECORD=
HEADLESS=0
SIZE=140x36
A_LINE_DELAY=1.15 # seconds between A's 8 paragraphs: about 8 s

die() { echo "hot_switch: $*" >&2; exit 2; }

usage() {
	sed -n '2,/^$/{s/^# \{0,1\}//;p;}' "${BASH_SOURCE[0]}"
	cat <<'EOF'
Options:
  --aitp PATH        aitp binary (default: target/release/aitp, built with cargo when missing)
  --claude PATH      Claude Code (default: `claude` on PATH)
  --record FILE      record the split view with asciinema into FILE (a new .cast file)
  --headless         do not attach a terminal; print both panes at the end
  --size COLSxROWS   size of the split view (default 140x36)
EOF
}

while [ $# -gt 0 ]; do
	case $1 in
	--aitp) AITP_BIN=${2:?--aitp needs a path}; shift 2 ;;
	--claude) CLAUDE_BIN=${2:?--claude needs a path}; shift 2 ;;
	--record) RECORD=${2:?--record needs a file}; shift 2 ;;
	--headless) HEADLESS=1; shift ;;
	--size) SIZE=${2:?--size needs COLSxROWS}; shift 2 ;;
	-h | --help) usage; exit 0 ;;
	*) usage >&2; exit 2 ;;
	esac
done

case $SIZE in
[0-9]*x[0-9]*) COLS=${SIZE%x*} ROWS=${SIZE#*x} ;;
*) die "--size must look like 140x36" ;;
esac
[ "$COLS" -ge 100 ] && [ "$ROWS" -ge 24 ] || die "--size: at least 100x24"

abspath() { (cd "$(dirname "$1")" && printf '%s/%s\n' "$(pwd -P)" "$(basename "$1")"); }

for tool in tmux python3; do
	command -v "$tool" >/dev/null || die "$tool is required"
done
PYTHON=$(command -v python3)
TMUX_BIN=$(command -v tmux)
realpath_of() { "$PYTHON" -I -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$1"; }

# A UTF-8 locale, for the driver (it types Chinese text character by
# character) and for every process of the demo.
DEMO_LOCALE=
for candidate in "${LC_ALL:-}" "${LC_CTYPE:-}" "${LANG:-}" C.UTF-8 en_US.UTF-8; do
	[ -n "$candidate" ] || continue
	case $(env -i LC_ALL="$candidate" locale charmap 2>/dev/null || true) in
	UTF-8 | utf8) DEMO_LOCALE=$candidate; break ;;
	esac
done
[ -n "$DEMO_LOCALE" ] || die "needs a UTF-8 locale (tried LC_ALL, LC_CTYPE, LANG, C.UTF-8, en_US.UTF-8)"
export LC_ALL=$DEMO_LOCALE

[ "$HEADLESS" = 1 ] && [ -n "$RECORD" ] && die "--record and --headless exclude each other"
if [ -n "$RECORD" ]; then
	command -v asciinema >/dev/null || die "--record needs asciinema (pip install --user asciinema)"
	[ ! -e "$RECORD" ] || die "--record: $RECORD already exists"
	RECORD=$(abspath "$RECORD")
fi
if [ "$HEADLESS" = 0 ] && [ -z "$RECORD" ] && ! [ -t 0 ] && ! [ -t 1 ]; then
	HEADLESS=1 # nothing to attach to
fi

if [ -z "$CLAUDE_BIN" ]; then
	CLAUDE_BIN=$(command -v claude || true)
	[ -n "$CLAUDE_BIN" ] || die "Claude Code not found: install it or pass --claude PATH"
fi
[ -x "$CLAUDE_BIN" ] || die "not executable: $CLAUDE_BIN"
CLAUDE_BIN=$(realpath_of "$CLAUDE_BIN")

# A Claude Code entry that is a `#!/usr/bin/env node` script (npm install)
# needs node on the isolated PATH.
EXTRA_PATH=
if [ "$(head -c 2 "$CLAUDE_BIN")" = '#!' ]; then
	case $(head -n 1 "$CLAUDE_BIN") in
	*node*)
		NODE_BIN=$(command -v node || true)
		[ -n "$NODE_BIN" ] || die "$CLAUDE_BIN is a node script, but node is not on PATH"
		EXTRA_PATH=$(dirname "$(abspath "$NODE_BIN")")
		;;
	esac
fi

if [ -z "$AITP_BIN" ]; then
	AITP_BIN=$REPO/target/release/aitp
	if [ ! -x "$AITP_BIN" ]; then
		command -v cargo >/dev/null || die "no $AITP_BIN and no cargo: build aitp or pass --aitp PATH"
		echo "building aitp (cargo build --locked --release --bin aitp)..."
		(cd "$REPO" && cargo build --locked --release --bin aitp)
	fi
fi
[ -x "$AITP_BIN" ] || die "not executable: $AITP_BIN"
AITP_BIN=$(abspath "$AITP_BIN")

# ------------------------------------------------------------ workspace

W=$(mktemp -d "${TMPDIR:-/tmp}/aitp-demo.XXXXXX")
W=$(cd "$W" && pwd -P)
SOCK_PATH=$W/tmux.sock # a private tmux server; the default socket is never used
OWN_PIDS=()            # direct children of this shell ...
OWN_STARTS=()          # ... and their start times (ps lstart)
CLEANED=0

proc_start() { ps -o lstart= -p "$1" 2>/dev/null || true; }
# Still the child this shell started: parent is this shell and the start
# time is unchanged (so not a reused pid). An exited child that bash has
# not reaped yet also matches, and signalling it is harmless.
owned() { # index
	local pid=${OWN_PIDS[$1]}
	[ "$(ps -o ppid= -p "$pid" 2>/dev/null | tr -d ' ')" = "$$" ] &&
		[ "$(proc_start "$pid")" = "${OWN_STARTS[$1]}" ]
}
running_owned() { # index: owned and not a zombie
	owned "$1" && case $(ps -o stat= -p "${OWN_PIDS[$1]}" 2>/dev/null) in Z*) false ;; *) true ;; esac
}
track() { # pid
	OWN_PIDS+=("$1")
	OWN_STARTS+=("$(proc_start "$1")")
}
# Linux: processes still running with this throwaway AITP_HOME (report only).
leftovers() {
	[ -r /proc/self/environ ] || return 0
	local env_file pid
	for env_file in /proc/[0-9]*/environ; do
		pid=${env_file#/proc/}
		pid=${pid%/environ}
		if { tr '\0' '\n' <"$env_file"; } 2>/dev/null | grep -qxF "AITP_HOME=$W/home/.aitp"; then
			echo "$pid"
		fi
	done
}

cleanup() {
	local status=$?
	[ "$CLEANED" = 1 ] && return
	CLEANED=1
	set +e
	trap '' INT TERM
	# The private tmux server (and with it Claude Code in its pane).
	[ -S "$SOCK_PATH" ] && env -i "$TMUX_BIN" -S "$SOCK_PATH" kill-server >/dev/null 2>&1
	local i n=${#OWN_PIDS[@]} _
	for ((i = 0; i < n; i++)); do owned "$i" && kill "${OWN_PIDS[$i]}" 2>/dev/null; done
	for _ in $(seq 25); do
		local alive=0
		for ((i = 0; i < n; i++)); do running_owned "$i" && alive=1; done
		[ "$alive" = 0 ] && break
		sleep 0.2
	done
	# SIGKILL only for a child that is confirmed ours right now.
	for ((i = 0; i < n; i++)); do running_owned "$i" && kill -9 "${OWN_PIDS[$i]}" 2>/dev/null; done
	for ((i = 0; i < n; i++)); do wait "${OWN_PIDS[$i]}" 2>/dev/null; done
	local left=
	for _ in $(seq 25); do
		left=$(leftovers)
		[ -z "$left" ] && break
		sleep 0.2
	done
	if [ -n "$left" ]; then
		echo "hot_switch: CLEANUP FAILED, still running with this AITP_HOME:" $left >&2
		[ "$status" = 0 ] && status=3
	fi
	case $W in
	*/aitp-demo.*) rm -rf -- "$W" ;;
	esac
	if [ -e "$W" ]; then
		echo "hot_switch: CLEANUP FAILED, could not remove $W" >&2
		[ "$status" = 0 ] && status=3
	fi
	exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -p "$W/home" "$W/tmp" "$W/bin" "$W/shim" "$W/demo"
printf '#!/bin/sh\necho "demo: service managers are disabled" >&2\nexit 1\n' >"$W/shim/systemctl"
chmod 700 "$W/shim/systemctl"
ln -s "$AITP_BIN" "$W/bin/aitp"
ln -s "$CLAUDE_BIN" "$W/bin/claude"

# The one environment of AITP, Claude Code, the providers and the tmux
# server (and so both panes): built from nothing (env -i), an allowlist like
# sanitized_env() in scripts/e2e/run_acceptance.py. Nothing of the calling
# shell (proxies, ANTHROPIC_*, CLAUDE_CODE_*, AWS_*, AITP_*) gets in.
CLEAN_PATH=$W/bin:$W/shim${EXTRA_PATH:+:$EXTRA_PATH}:/usr/bin:/bin:/usr/sbin:/sbin
CLEAN_ENV=(
	HOME="$W/home" TMPDIR="$W/tmp" PATH="$CLEAN_PATH"
	USER="$(id -un)" LOGNAME="$(id -un)" SHELL="$(command -v bash)"
	TERM=xterm-256color LANG="$DEMO_LOCALE" LC_ALL="$DEMO_LOCALE"
	AITP_HOME="$W/home/.aitp" CLAUDE_CONFIG_DIR="$W/home/.claude" CODEX_HOME="$W/home/.codex"
	XDG_CONFIG_HOME="$W/home/.config" XDG_DATA_HOME="$W/home/.local/share"
	XDG_CACHE_HOME="$W/home/.cache" XDG_STATE_HOME="$W/home/.local/state"
	AITP_SKIP_START=1 AITP_UPSTREAM_PROXY=direct
	DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1
	PS1='$ '
)
run_clean() { (cd "$W/demo" && exec env -i "${CLEAN_ENV[@]}" "$@"); }
# In the background: the subshell execs env, env execs the command, so $!
# is the process itself.
bg_clean() {
	(cd "$W/demo" && exec env -i "${CLEAN_ENV[@]}" "$@") &
	track $!
}

if [ "$(uname -s)" = Linux ] && [ "$(run_clean sh -c 'command -v systemctl')" != "$W/shim/systemctl" ]; then
	die "the systemctl shim is not effective (noexec $TMPDIR?): set TMPDIR to an exec-capable directory"
fi
AITP_VERSION=$(run_clean aitp --version 2>&1) || die "aitp does not start in the isolated environment: $AITP_VERSION"
CLAUDE_VERSION=$(run_clean claude --version 2>&1) ||
	die "Claude Code does not start in the isolated environment (PATH=$CLEAN_PATH): $CLAUDE_VERSION"

# ------------------------------------------------------------ providers

fake_key() { printf 'sk-demo-%s-%s' "$1" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"; }
KEY_A=$(fake_key a)
KEY_B=$(fake_key b)

PROMPT_1=用几句话介绍一下你自己
PROMPT_2=现在是谁在回答？
A_FIRST='【来自服务商 A】' # A's first piece
A_LAST='（A 的回答到此结束）'
B_LAST=还是刚才那个会话
SAY_A='你好，这一轮由服务商 A 回答。\n\n这段回答被故意放慢，大约 8 秒才能说完，\n\n方便你在它说完之前切换服务商。\n\n切换不会打断正在输出的回答：\n\n这一条仍然由 A 说完，\n\n下一条消息才发给新的服务商。\n\n'"$A_LAST"
SAY_B='你好，这一轮由服务商 B 回答。\n\nClaude Code 没有重启，'"$B_LAST"'。'

start_gateway() { # id key say delay
	bg_clean "$PYTHON" -I -B "$HERE/demo_gateway.py" --id "$1" --accept-key "$2" --say "$3" \
		--chunk-delay "$4" --log "$W/provider-$1.jsonl" >"$W/provider-$1.out" 2>&1
}
gateway_port() {
	local port= _
	for _ in $(seq 100); do
		port=$(sed -n 's/^READY port=//p' "$W/provider-$1.out")
		[ -n "$port" ] && break
		sleep 0.1
	done
	[ -n "$port" ] || die "provider $1 did not start: $(cat "$W/provider-$1.out")"
	echo "$port"
}
start_gateway A "$KEY_A" "$SAY_A" "$A_LINE_DELAY"
start_gateway B "$KEY_B" "$SAY_B" 0
PORT_A=$(gateway_port A)
PORT_B=$(gateway_port B)

# Facts from a provider's log: q PROVIDER WHAT [TEXT]
#   turns                 Claude Code turns (streaming /v1/messages with tools)
#   turns_for TEXT        turns whose last user message contains TEXT
#   done_for TEXT         of those, how many this provider streamed to the end
#   turn_ends / cut       turn responses that ended (completed or not) / cut short
#   not_key_ok            requests whose credentials were not exactly the expected one
#   unknown               requests for an unknown path (404), with the paths
q() {
	"$PYTHON" -I - "$W/provider-$1.jsonl" "$2" "${3:-}" <<'EOF'
import json, sys
path, what, text = sys.argv[1:4]
try:
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
except FileNotFoundError:
    rows = []
req = [r for r in rows if r["event"] == "request"]
turns = [r for r in req if r.get("turn")]
ends = {r["id"]: r for r in rows if r["event"] == "response_end"}
matching = [r for r in turns if text and text in (r.get("last_user") or "")]
unknown = [r for r in req if r.get("status") == 404]
print({
    "turns": lambda: len(turns),
    "turns_for": lambda: len(matching),
    "done_for": lambda: sum(1 for r in matching if r.get("key_ok") is True and ends.get(r["id"], {}).get("completed") is True),
    "turn_ends": lambda: sum(1 for r in turns if r["id"] in ends),
    "cut": lambda: sum(1 for r in turns if ends.get(r["id"], {}).get("completed") is False),
    "not_key_ok": lambda: sum(1 for r in req if r.get("key_ok") is not True),
    "unknown": lambda: f"{len(unknown)} {sorted({r['method'] + ' ' + r['path'] for r in unknown})}",
}[what]())
EOF
}

# ------------------------------------------------------------ aitp

echo "aitp: $AITP_VERSION   Claude Code: $(echo "$CLAUDE_VERSION" | head -n 1)"
run_clean aitp init --base-url "http://127.0.0.1:$PORT_A" --api-key "$KEY_A" --brief >"$W/init.log" 2>&1 ||
	die "aitp init failed: $(cat "$W/init.log")"
run_clean aitp profile list >"$W/profile-list.log" 2>&1 ||
	die "this aitp has no provider profiles (needs 0.2.0): $(head -n 3 "$W/profile-list.log")"

# Claude Code: trust the demo folder (no first-run dialog in the recording).
"$PYTHON" -I - "$W/home/.claude/.claude.json" "$W/demo" <<'EOF'
import json, sys
path, folder = sys.argv[1], sys.argv[2]
try:
    state = json.load(open(path, encoding="utf-8"))
except FileNotFoundError:
    state = {}
state.setdefault("hasCompletedOnboarding", True)
project = state.setdefault("projects", {}).setdefault(folder, {})
project.update(hasTrustDialogAccepted=True, hasCompletedProjectOnboarding=True)
with open(path, "w", encoding="utf-8") as handle:
    json.dump(state, handle, indent=2)
EOF

# The proxy in the foreground mode (no service): started here, stopped on exit.
bg_clean aitp >"$W/proxy.log" 2>&1
for _ in $(seq 100); do
	grep -q 'listening on' "$W/proxy.log" && break
	sleep 0.1
done
grep -q 'listening on' "$W/proxy.log" || die "the proxy did not start: $(cat "$W/proxy.log")"

# ------------------------------------------------------------ split view

cat >"$W/tmux.conf" <<'EOF'
set -g default-terminal "screen-256color"
set -g default-shell /bin/sh
set -g escape-time 0
set -g focus-events on
set -g mouse off
set -g status-style "bg=colour236,fg=colour252"
set -g status-left " AITP 演示：对话进行中切换服务商，Claude Code 不重启 "
set -g status-left-length 80
set -g status-right ""
set -g window-status-format ""
set -g window-status-current-format ""
set -g pane-border-status top
set -g pane-border-format "#{?#{==:#{pane_index},0}, Claude Code（第一个终端） , 第二个终端：aitp 命令 }"
EOF
# The private tmux server starts from the clean environment; its panes inherit it.
tmx() { env -i "${CLEAN_ENV[@]}" "$TMUX_BIN" -S "$SOCK_PATH" -f "$W/tmux.conf" "$@"; }

RIGHT_COLS=$((COLS * 42 / 100))
PANE_SHELL="exec bash --noprofile --norc -i"
LEFT=$(tmx new-session -d -P -F '#{pane_id}' -s demo -x "$COLS" -y "$ROWS" -c "$W/demo" "$PANE_SHELL")
RIGHT=$(tmx split-window -h -P -F '#{pane_id}' -t "$LEFT" -l "$RIGHT_COLS" -c "$W/demo" "$PANE_SHELL")

type_in() { # pane text: typed like a person, then Enter
	local pane=$1 text=$2 i
	for ((i = 0; i < ${#text}; i++)); do
		tmx send-keys -t "$pane" -l -- "${text:i:1}"
		sleep 0.025
	done
	sleep 0.3
	tmx send-keys -t "$pane" Enter
}
wait_until() { # timeout_s description command...
	local timeout=$1 what=$2 deadline
	shift 2
	deadline=$((SECONDS + timeout))
	until "$@"; do
		[ "$SECONDS" -lt "$deadline" ] || { echo "timeout ($timeout s): $what" >&2; return 1; }
		sleep 0.2
	done
}
pane_has() { tmx capture-pane -p -J -t "$1" | grep -qF -- "$2"; }
has_clients() { [ -n "$(tmx list-clients 2>/dev/null)" ]; }
at_least() { [ "$(q "$1" "$2" "${4:-}")" -ge "$3" ]; } # PROVIDER WHAT N [TEXT]
# Identity of the process in the left pane: pid, start time, command name.
left_identity() {
	local pid
	pid=$(tmx display -p -t "$LEFT" '#{pane_pid}' 2>/dev/null) || return 0
	printf '%s|%s|%s' "$pid" "$(proc_start "$pid")" "$(ps -o comm= -p "$pid" 2>/dev/null)"
}

RESULTS=()
check() { # 1|0 text
	if [ "$1" = 1 ]; then RESULTS+=("PASS  $2"); else RESULTS+=("FAIL  $2"); fi
}
ok() { "$@" && echo 1 || echo 0; }

drive() {
	if [ "$HEADLESS" = 0 ]; then
		wait_until 15 "a terminal attached" has_clients || return 1
		sleep 1
	fi
	wait_until 10 "left shell prompt" pane_has "$LEFT" '$' || return 1
	wait_until 10 "right shell prompt" pane_has "$RIGHT" '$' || return 1
	type_in "$RIGHT" "# 已用 aitp init 接入服务商 A，再加一个服务商 B："
	type_in "$RIGHT" "aitp provider add --name B --base-url http://127.0.0.1:$PORT_B --api-key $KEY_B"
	wait_until 20 "provider add" pane_has "$RIGHT" "saved provider B" || return 1

	# The pane's shell becomes Claude Code (exec): the pane's pid is Claude Code.
	type_in "$LEFT" "exec claude"
	wait_until 30 "Claude Code started" pane_has "$LEFT" "Claude Code v" || return 1
	sleep 2
	local id_before
	id_before=$(left_identity)

	type_in "$LEFT" "$PROMPT_1"
	# A's first piece must be on screen (a proxy that buffers the whole
	# response shows it only at the end, after A finished: that fails below).
	wait_until 30 "A's first line shown" pane_has "$LEFT" "$A_FIRST" || return 1
	local t_shown=$SECONDS
	sleep 1.5
	type_in "$RIGHT" "aitp profile use B"
	wait_until 20 "profile use B" pane_has "$RIGHT" "已切换到 B" || return 1
	# At the moment the switch is confirmed, A must still be streaming.
	local a_ended tail_shown
	a_ended=$(q A turn_ends)
	tail_shown=$(ok pane_has "$LEFT" "$A_LAST")
	echo "switch confirmed $((SECONDS - t_shown)) s after A's first line was shown"
	check "$([ "$a_ended" = 0 ] && [ "$tail_shown" = 0 ] && echo 1 || echo 0)" \
		"switched while A's answer was still streaming (A turns ended: $a_ended, A's last line shown: $tail_shown)"

	local a_shown=0 b_shown=0
	wait_until 30 "A's last line shown" pane_has "$LEFT" "$A_LAST" && a_shown=1
	check "$a_shown" "Claude Code shows A's answer up to its last line"
	[ "$a_shown" = 1 ] || return 1
	sleep 1.5
	type_in "$LEFT" "$PROMPT_2"
	wait_until 30 "B answers the second prompt" at_least B done_for 1 "$PROMPT_2" || true
	wait_until 10 "B's last line shown" pane_has "$LEFT" "$B_LAST" && b_shown=1
	sleep 1
	type_in "$RIGHT" "# A 完整说完了；下一条由 B 回答，Claude Code 没重启"
	sleep 4

	local id_after
	id_after=$(left_identity)
	check "$([ "$(q A done_for "$PROMPT_1")" = 1 ] && [ "$(q A cut)" = 0 ] && echo 1 || echo 0)" \
		"A streamed its answer to the first prompt to the end (done: $(q A done_for "$PROMPT_1"), cut: $(q A cut))"
	check "$([ "$(q A turns)" = 1 ] && [ "$(q A turns_for "$PROMPT_2")" = 0 ] && echo 1 || echo 0)" \
		"no later Claude Code turn reached A (A turns: $(q A turns))"
	check "$(ok at_least B done_for 1 "$PROMPT_2")" \
		"B answered the request carrying the second prompt, with B's key, to the end (done: $(q B done_for "$PROMPT_2"))"
	check "$([ "$(q A not_key_ok)" = 0 ] && [ "$(q B not_key_ok)" = 0 ] && echo 1 || echo 0)" \
		"every request had exactly the expected credential (A bad: $(q A not_key_ok), B bad: $(q B not_key_ok))"
	case ${id_before##*|} in bash | sh | "") id_before= ;; esac
	check "$([ -n "$id_before" ] && [ "$id_before" = "$id_after" ] && echo 1 || echo 0)" \
		"the same Claude Code process throughout (pid|start|name: ${id_before:-?} -> ${id_after:-?})"
	check "$b_shown" "Claude Code shows B's answer to the second prompt up to its last line"
	RESULTS+=("INFO  unknown paths: A $(q A unknown); B $(q B unknown)")

	if [ "$HEADLESS" = 1 ]; then
		echo "----- Claude Code pane -----"
		tmx capture-pane -p -t "$LEFT"
		echo "----- aitp pane -----"
		tmx capture-pane -p -t "$RIGHT"
	fi
	case " ${RESULTS[*]}" in *"FAIL  "*) return 1 ;; esac
	return 0
}

# The driver in its own subshell. Whatever ends it (a failed step, an error,
# a signal), its EXIT trap closes the split view, so an attached terminal or
# the recording ends too.
run_driver() (
	trap 'tmx kill-session -t demo >/dev/null 2>&1' EXIT
	trap 'exit 143' TERM
	status=0
	drive || status=$?
	printf '%s\n' "${RESULTS[@]+"${RESULTS[@]}"}"
	[ "$status" = 0 ] || echo "demo FAILED (see the lines above)"
	exit "$status"
)

if [ "$HEADLESS" = 1 ]; then
	run_driver && STATUS=0 || STATUS=1
else
	run_driver >"$W/drive.log" 2>&1 &
	DRIVER=$!
	track "$DRIVER"
	# The attaching client: a clean environment too (terminal, locale, HOME).
	attach_cmd() { # TERM
		printf 'env -i TERM=%q LANG=%q LC_ALL=%q HOME=%q PATH=/usr/bin:/bin %q -S %q attach -t demo' \
			"$1" "$DEMO_LOCALE" "$DEMO_LOCALE" "$W/home" "$TMUX_BIN" "$SOCK_PATH"
	}
	RECORDER=0
	if [ -n "$RECORD" ]; then
		ASCIINEMA_CONFIG_HOME="$W/home/.config/asciinema" TERM=xterm-256color asciinema rec -q -i 1.5 --cols "$COLS" --rows "$ROWS" \
			-t "AITP: switch providers mid-session" -c "$(attach_cmd xterm-256color)" "$RECORD" || RECORDER=$?
	else
		sh -c "$(attach_cmd "${TERM:-xterm-256color}")" || true # detaching (prefix d) leaves the demo running to its end
	fi
	wait "$DRIVER" && STATUS=0 || STATUS=1
	cat "$W/drive.log"
	if [ -n "$RECORD" ]; then
		if [ "$RECORDER" = 0 ] && [ -s "$RECORD" ]; then
			# End on the last frame of the demo, not on tmux's "[exited]"
			# screen: drop everything from the client leaving the alternate
			# screen on, and hold the last frame for 3 s.
			"$PYTHON" -I - "$RECORD" <<'PY'
import json, sys
path = sys.argv[1]
with open(path, encoding="utf-8") as handle:
    header, *lines = handle.read().splitlines()
events = [json.loads(line) for line in lines]
for i, (_, kind, data) in enumerate(events):
    if kind == "o" and "\x1b[?1049l" in data:
        events = events[:i]
        break
if events:
    events.append([round(events[-1][0] + 3, 6), "o", ""])
with open(path, "w", encoding="utf-8") as handle:
    handle.write(header + "\n")
    for event in events:
        handle.write(json.dumps(event, ensure_ascii=False) + "\n")
PY
			echo "recorded: $RECORD"
		else
			echo "recording FAILED (asciinema exit $RECORDER)"
			STATUS=1
		fi
	fi
fi
exit "$STATUS"
