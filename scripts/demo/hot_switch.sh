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
# directory and every process started here are removed on exit.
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

# UTF-8 for the driver (typing Chinese text character by character).
case $(locale charmap 2>/dev/null || true) in
UTF-8 | utf8) ;;
*) export LC_ALL=C.UTF-8 ;;
esac
case $(locale charmap 2>/dev/null || true) in
UTF-8 | utf8) ;;
*) die "needs a UTF-8 locale (tried C.UTF-8); set LC_ALL to one" ;;
esac

for tool in tmux python3; do
	command -v "$tool" >/dev/null || die "$tool is required"
done
PYTHON=$(command -v python3)
TMUX_BIN=$(command -v tmux)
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
CLAUDE_BIN=$(abspath "$CLAUDE_BIN")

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
SOCK=aitp-demo-$$
SOCK_PATH=
PIDS=()
CLEANED=0

cleanup() {
	local status=$?
	[ "$CLEANED" = 1 ] && return
	CLEANED=1
	set +e
	trap '' INT TERM
	env -u TMUX "${TMUX_BIN:-tmux}" -L "$SOCK" kill-server >/dev/null 2>&1
	# tmux may leave its socket file behind.
	case $SOCK_PATH in */"$SOCK") [ -S "$SOCK_PATH" ] && rm -f -- "$SOCK_PATH" ;; esac
	for pid in "${PIDS[@]+"${PIDS[@]}"}"; do kill "$pid" 2>/dev/null; done
	for _ in 1 2 3 4 5 6 7 8 9 10; do
		local alive=0
		for pid in "${PIDS[@]+"${PIDS[@]}"}"; do kill -0 "$pid" 2>/dev/null && alive=1; done
		[ "$alive" = 0 ] && break
		sleep 0.3
	done
	for pid in "${PIDS[@]+"${PIDS[@]}"}"; do kill -9 "$pid" 2>/dev/null; done
	# Linux: anything else still running with this throwaway HOME.
	if [ -r /proc/self/environ ]; then
		local env_file pid
		for env_file in /proc/[0-9]*/environ; do
			pid=${env_file#/proc/}
			pid=${pid%/environ}
			[ "$pid" = $$ ] && continue
			if { tr '\0' '\n' <"$env_file"; } 2>/dev/null | grep -qxF "AITP_HOME=$W/home/.aitp"; then
				kill -9 "$pid" 2>/dev/null
			fi
		done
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

# The one environment of every process below (also both tmux panes).
{
	printf 'export HOME=%q TMPDIR=%q\n' "$W/home" "$W/tmp"
	printf 'export AITP_HOME=%q CLAUDE_CONFIG_DIR=%q CODEX_HOME=%q\n' \
		"$W/home/.aitp" "$W/home/.claude" "$W/home/.codex"
	printf 'export XDG_CONFIG_HOME=%q XDG_DATA_HOME=%q XDG_CACHE_HOME=%q XDG_STATE_HOME=%q\n' \
		"$W/home/.config" "$W/home/.local/share" "$W/home/.cache" "$W/home/.local/state"
	printf 'export PATH=%q\n' "$W/bin:$W/shim:/usr/bin:/bin:/usr/sbin:/sbin"
	echo 'export AITP_SKIP_START=1 AITP_UPSTREAM_PROXY=direct DISABLE_AUTOUPDATER=1 DISABLE_TELEMETRY=1'
	echo 'unset http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY'
	echo 'unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL CLAUDE_CODE_OAUTH_TOKEN'
	echo "export PS1='\$ '"
} >"$W/env.sh"

in_profile() { (. "$W/env.sh" && cd "$W/demo" && "$@"); }
# Same, in the background: the subshell execs the command, so $! is the
# process itself (killed and waited for on exit).
bg_in_profile() {
	(. "$W/env.sh" && cd "$W/demo" && exec "$@") &
	PIDS+=($!)
}

if [ "$(uname -s)" = Linux ] && [ "$(in_profile sh -c 'command -v systemctl')" != "$W/shim/systemctl" ]; then
	die "the systemctl shim is not effective (noexec $TMPDIR?): set TMPDIR to an exec-capable directory"
fi

# ------------------------------------------------------------ providers

fake_key() { printf 'sk-demo-%s-%s' "$1" "$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"; }
KEY_A=$(fake_key a)
KEY_B=$(fake_key b)

SAY_A='你好，这一轮由服务商 A 回答。\n\n这段回答被故意放慢，大约 8 秒才能说完，\n\n方便你在它说完之前切换服务商。\n\n切换不会打断正在输出的回答：\n\n这一条仍然由 A 说完，\n\n下一条消息才发给新的服务商。\n\n（A 的回答到此结束）'
SAY_B='你好，这一轮由服务商 B 回答。\n\nClaude Code 没有重启，还是刚才那个会话。'

start_gateway() { # id key say delay
	bg_in_profile "$PYTHON" -I -B "$HERE/demo_gateway.py" --id "$1" --accept-key "$2" --say "$3" \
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

# Count log lines of a provider: q PROVIDER requests|turns|bad_key|turn_ends_complete|first_chunks
q() {
	"$PYTHON" -I - "$W/provider-$1.jsonl" "$2" <<'EOF'
import json, sys
path, what = sys.argv[1], sys.argv[2]
try:
    rows = [json.loads(line) for line in open(path, encoding="utf-8")]
except FileNotFoundError:
    rows = []
req = [r for r in rows if r["event"] == "request"]
ends = [r for r in rows if r["event"] == "response_end" and r.get("turn")]
print({
    "requests": len(req),
    "turns": sum(1 for r in req if r.get("turn")),
    "bad_key": sum(1 for r in req if r.get("key_ok") is False),
    "turn_ends_complete": sum(1 for r in ends if r["completed"]),
    "turn_ends_cut": sum(1 for r in ends if not r["completed"]),
    "first_chunks": sum(1 for r in rows if r["event"] == "first_chunk"),
}[what])
EOF
}

# ------------------------------------------------------------ aitp

echo "aitp: $(in_profile aitp --version)   Claude Code: $(in_profile claude --version 2>/dev/null | head -n 1)"
in_profile aitp init --base-url "http://127.0.0.1:$PORT_A" --api-key "$KEY_A" --brief >"$W/init.log" 2>&1 ||
	die "aitp init failed: $(cat "$W/init.log")"
in_profile aitp profile list >"$W/profile-list.log" 2>&1 ||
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
bg_in_profile aitp >"$W/proxy.log" 2>&1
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
# The tmux server gets the throwaway HOME too (its panes source env.sh).
tmx() { env -u TMUX HOME="$W/home" SHELL=/bin/sh "$TMUX_BIN" -L "$SOCK" -f "$W/tmux.conf" "$@"; }

RIGHT_COLS=$((COLS * 42 / 100))
PANE_SHELL=". $(printf %q "$W/env.sh") && exec bash --noprofile --norc -i"
LEFT=$(tmx new-session -d -P -F '#{pane_id}' -s demo -x "$COLS" -y "$ROWS" -c "$W/demo" "$PANE_SHELL")
RIGHT=$(tmx split-window -h -P -F '#{pane_id}' -t "$LEFT" -l "$RIGHT_COLS" -c "$W/demo" "$PANE_SHELL")
SOCK_PATH=$(tmx display -p '#{socket_path}')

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
count_at_least() { [ "$(q "$1" "$2")" -ge "$3" ]; }

RESULTS=()
check() { # ok? text
	if [ "$1" = 1 ]; then RESULTS+=("PASS  $2"); else RESULTS+=("FAIL  $2"); fi
}

drive() {
	if [ "$HEADLESS" = 0 ]; then
		wait_until 15 "a terminal attached" sh -c "[ -n \"\$(env -u TMUX tmux -L $SOCK list-clients 2>/dev/null)\" ]" || return 1
		sleep 1
	fi
	wait_until 10 "left shell prompt" pane_has "$LEFT" '$' || return 1
	wait_until 10 "right shell prompt" pane_has "$RIGHT" '$' || return 1
	type_in "$RIGHT" "# 已用 aitp init 接入服务商 A，再加一个服务商 B："
	type_in "$RIGHT" "aitp provider add --name B --base-url http://127.0.0.1:$PORT_B --api-key $KEY_B"
	wait_until 20 "provider add" pane_has "$RIGHT" "saved provider B" || return 1

	type_in "$LEFT" "claude"
	wait_until 30 "Claude Code started" pane_has "$LEFT" "Claude Code v" || return 1
	sleep 2
	CLAUDE_PID=$(pgrep -P "$(tmx display -p -t "$LEFT" '#{pane_pid}')" | head -n 1 || true)

	type_in "$LEFT" "用几句话介绍一下你自己"
	wait_until 30 "A streams the first turn" count_at_least A first_chunks 1 || return 1
	local t_stream=$SECONDS
	sleep 2.5
	type_in "$RIGHT" "aitp profile use B"
	wait_until 20 "profile use B" pane_has "$RIGHT" "已切换到 B" || return 1
	echo "switch confirmed $((SECONDS - t_stream)) s after A's first line"
	# Precondition: the switch landed while A was still streaming.
	local a_done_at_switch a_complete a_cut
	a_complete=$(q A turn_ends_complete)
	a_cut=$(q A turn_ends_cut)
	a_done_at_switch=$((a_complete + a_cut))
	check "$([ "$a_done_at_switch" = 0 ] && echo 1 || echo 0)" \
		"switched while A's answer was still streaming (A turn ends at switch: $a_done_at_switch)"

	wait_until 30 "A finishes its turn" count_at_least A turn_ends_complete 1 || true
	local a_shown=0 b_shown=0 b_before
	wait_until 10 "A's last line shown" pane_has "$LEFT" "A 的回答到此结束" && a_shown=1
	check "$a_shown" "Claude Code shows A's answer up to its last line"
	[ "$a_shown" = 1 ] || return 1
	sleep 1.5
	b_before=$(q B turn_ends_complete)
	type_in "$LEFT" "现在是谁在回答？"
	wait_until 30 "B answers" count_at_least B turn_ends_complete $((b_before + 1)) || true
	wait_until 10 "B's last line shown" pane_has "$LEFT" "还是刚才那个会话" && b_shown=1
	sleep 1
	type_in "$RIGHT" "# A 完整说完了；下一条由 B 回答，Claude Code 没重启"
	sleep 4

	local claude_pid_end
	claude_pid_end=$(pgrep -P "$(tmx display -p -t "$LEFT" '#{pane_pid}')" | head -n 1 || true)
	check "$([ "$(q A turn_ends_complete)" = 1 ] && [ "$(q A turn_ends_cut)" = 0 ] && echo 1 || echo 0)" \
		"A's streaming answer completed (complete: $(q A turn_ends_complete), cut: $(q A turn_ends_cut))"
	check "$([ "$(q A turns)" = 1 ] && echo 1 || echo 0)" \
		"no Claude Code turn reached A after the switch (A turns: $(q A turns))"
	check "$([ "$(q B turn_ends_complete)" -gt "$b_before" ] && [ "$(q B bad_key)" = 0 ] && echo 1 || echo 0)" \
		"the next prompt was answered by B with B's key (B turns: $(q B turns), wrong key: $(q B bad_key))"
	check "$([ "$(q A bad_key)" = 0 ] && echo 1 || echo 0)" "A only ever saw A's key"
	check "$([ -n "${CLAUDE_PID:-}" ] && [ "$CLAUDE_PID" = "$claude_pid_end" ] && echo 1 || echo 0)" \
		"the same Claude Code process throughout (pid ${CLAUDE_PID:-?} -> ${claude_pid_end:-?})"
	check "$b_shown" "Claude Code shows B's answer to the next prompt up to its last line"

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
	PIDS+=("$DRIVER")
	ATTACH="env -u TMUX $(printf %q "$TMUX_BIN") -L $SOCK attach -t demo"
	RECORDER=0
	if [ -n "$RECORD" ]; then
		ASCIINEMA_CONFIG_HOME="$W/home/.config/asciinema" TERM=xterm-256color asciinema rec -q -i 1.5 --cols "$COLS" --rows "$ROWS" \
			-t "AITP: switch providers mid-session" -c "$ATTACH" "$RECORD" || RECORDER=$?
	else
		$ATTACH || true # detaching (prefix d) leaves the demo running to its end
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
