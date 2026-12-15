# End-to-end acceptance harness (two mock Gateways)

Runs a built `aitp` binary as Claude Code's local proxy against two fake
Anthropic Gateways (A and B) and checks the release acceptance items for
provider switching: baseline routing, switching while a response is still
streaming, and the old → new → old → new rollback drill. Python 3 standard
library only. Not wired into CI yet. The release candidate's checks on real
machines (real Gateway, second OS user, documented rollback) build on it:
[docs/field-acceptance.md](../../docs/field-acceptance.md).

| File | What it does |
| --- | --- |
| `mock_gateway.py` | One fake Gateway: `POST /v1/messages` (SSE with a delay between chunks, or JSON), `POST /v1/messages/count_tokens`, `GET /v1/models`, `GET /health` with `--health`, 401 for keys it does not accept. Logs every request as JSONL (method, path, selected headers with credentials reduced to prefix + length + short sha256, body sha256, Gateway id) and a `response_end` line per response (chunks sent, completed or peer gone). |
| `run_acceptance.py` | Starts gateways A and B, makes a throwaway profile, runs `aitp init`, starts the proxy, drives requests and prints `PASS/FAIL/XFAIL/XPASS/SKIP/INFO` with evidence. Scenario 6 (background mode) puts the default environment (A) and a project environment (B) into the one background service, stops the project environment while both stream and checks the default stream finishes. |
| `legacy_differential.py` | Runs one command sequence with two builds (`--baseline`, `--candidate`) in old-layout roots (no `services.json`) and compares exit codes and normalized output; only lines pointing at `aitp migrate` may be added. |

## Run

```bash
# Build: `cargo build --locked --release --bin aitp` with the toolchain pinned in
# rust-toolchain.toml. Without a local C toolchain, build in any container with
# build-essential and that toolchain, e.g. the official Rust image:
docker run --rm -v "$PWD":/src -e CARGO_TARGET_DIR=/src/target \
  -w /src rust:1.97.0-bookworm cargo build --locked --release --bin aitp

python3 -I scripts/e2e/run_acceptance.py \
  --aitp target/release/aitp \
  --old-aitp /path/to/aitp-0.1.6 \
  --claude ~/.local/bin/claude
```

Options: `--scenarios 1,2,3,5,6`, `--switch reinit|profile-use|ui|all`,
`--allow-same-version` (scenario 3 with an unreleased build that still
answers the old release's `--version`; the files must still differ),
`--mode background|foreground`, `--strict`, `--keep`, `--evidence-dir NEW_DIR`,
`--tmp-root DIR` (exec-capable; the harness refuses a `noexec` mount).
An old binary for the drill: `agh release download v0.1.6 -R 2742zdz/AITP -p aitp-linux-x86_64`.

Exit status: 0 when no check FAILed and cleanup was verified; 1 when a check
FAILed or none ran (with `--strict` also for an XFAIL); 2 for bad arguments
or an unsafe environment (shim not effective, existing `--evidence-dir`,
`aitp --version` failing); 3 when cleanup failed; 4 when everything else
passed but the platform cannot verify cleanup (macOS, Windows); 130 when
interrupted. `XFAIL` marks a requirement the current
release is known to miss (switching by re-running `init`), and only when this
run reproduced exactly that known failure (for example: the stream was cut
and Gateway A saw the peer go away; B received A's key and answered 401;
Claude Code's turn 1: the cut, plus Claude's own result showing the retry
answered by B in background mode or `ECONNREFUSED` in foreground mode; a
timeout or another error is FAIL);
any other failure of the same check is `FAIL`. A precondition (a stream from
A is really in flight: first chunk logged, at least 2 deltas received, not
finished) must PASS before the harness switches. `profile-use` is SKIP only
when aitp answers `Unknown command: profile` (an exit 1 asking for `aitp init`
first, before any provider is saved, counts as supported); any other error is
`FAIL`. With provider profiles the baseline expects the local secret
(`aitp-local-…`) in settings.json and a 401 (nothing forwarded) for a request
without a credential. `profile-use` is a hot switch (the running proxy, also the
harness's foreground proxy, applies it): its in-flight stream and the Claude
Code turn streaming during the switch must finish from A. `reinit` without a
Codex route changes the default route, which still restarts the proxy, so
its cut stream stays a known gap (XFAIL).
Use `--strict` as the release gate once `aitp profile use` exists. `XPASS`
means a known gap now passes: update the expectation.

## Isolation

- Every subprocess (aitp, the mock Gateways, Claude Code, `--version`
  probes) gets one sanitized environment: `HOME`, `USERPROFILE`, `APPDATA`,
  `LOCALAPPDATA`, `TMPDIR`/`TEMP`/`TMP`, `XDG_*`, `AITP_HOME=$HOME/.aitp`,
  `CLAUDE_CONFIG_DIR=$HOME/.claude` and `CODEX_HOME=$HOME/.codex` all point
  into one `mkdtemp` directory (mode 0700; `--tmp-root` chooses where). Proxy
  variables are removed and `AITP_UPSTREAM_PROXY=direct`, so the system proxy
  (macOS/Windows `system` mode) is not read. This is the default layout of a
  real user (`config.json` in `~/.aitp`, CA in `~/.claude`); the real
  directories are never touched.
- Linux: `PATH` starts with a shim directory whose `systemctl` always fails.
  Before aitp runs, the harness checks that `systemctl` resolves to the shim
  and that executing it prints the shim's marker; on a `noexec` temp mount
  (the shim would be skipped and the real `systemctl` reached) it aborts
  with exit status 2. aitp then never installs or touches a user unit (it
  only probes `systemctl --version`, listed as INFO).
- macOS: aitp calls `/bin/launchctl` by absolute path, so no shim can stop
  it. The protection there is foreground mode (the only mode allowed off
  Linux): `AITP_SKIP_START=1` and the harness never runs `aitp
  start/stop/restart`, so nothing is bootstrapped. `init` may still run
  read-only `launchctl print` queries against the user's GUI domain.
- Windows: foreground mode as on macOS; not tested yet.
- Gateways listen on free loopback ports and refuse a non-loopback `--host`.
- Proxy modes:
  - `background` (default, Linux only): `aitp init` starts and restarts its
    own managed background process (`__run-background-proxy`, pid file in
    `$AITP_HOME`), exactly what a user without `systemd --user` gets. A
    service restart on a systemd host has the same effect on open
    connections.
  - `foreground`: `AITP_SKIP_START=1`, and the harness runs `aitp` (no
    arguments = foreground proxy) itself.
- The driver tunnels to `api.anthropic.com:443` through the proxy (HTTP
  CONNECT) and trusts only the AITP CA from the profile.
- Cleanup runs on success, failure, Ctrl-C and SIGTERM (signals are held
  while a process is being spawned and registered, and ignored during
  cleanup). Every spawned process runs in its own process group. A leader is
  never reaped before its group has been killed (an unreaped leader keeps
  the group id reserved), so `killpg` cannot hit a recycled id.
- Background proxy (Linux): `aitp stop` runs with the binary that ran last;
  whatever it does (error, timeout), the harness then kills only processes
  whose identity it can confirm: pid, start time, executable and exactly
  `AITP_HOME=<this workspace>` (the proxies pinned after each `init`, plus
  any live process with that exact `AITP_HOME`, e.g. one that detached
  before its pid file existed), signalled through a pidfd. Without
  `pidfd_open` nothing is killed and the cleanup counts as failed.
- Before the workspace is removed, Linux scans `/proc` for any live process
  whose `HOME` or `AITP_HOME` lies in the workspace. A leftover, an
  unconfirmed kill or a directory that cannot be removed prints
  `CLEANUP FAILED` and makes the exit status 3.
- Platform limits (fail closed): macOS stops each group while the leader is
  unreaped (zombie detection via `waitid` or `ps`) but cannot find processes
  that left their group; Windows stops each process tree with `taskkill /T
  /F` but cannot see descendants whose parent already exited. There the run
  prints `CLEANUP UNVERIFIED` and exits 4 even when everything passed: check
  by hand that nothing uses the workspace.
- `--evidence-dir` must be a new path; it is created with mode 0700 and
  every file in it is created exclusively (no existing file or symlink is
  followed). Snapshots record symlinks as links and never follow them; a
  file is read only if its real path is inside the workspace and the opened
  file has the device and inode `lstat` saw. The CA digest of each rollback
  step is read the same way (a CA configured outside the workspace is not
  read and fails the check).
- The running proxy's binary is verified through `/proc/<pid>/exe` (Linux).
  Elsewhere the launch path is no evidence of what serves the port and the
  proxy does not report its version, so that rollback check is INFO.
- Synthetic keys (`sk-e2e-A-<uuid>`) are generated per run; logs and output
  show only length and a short hash (never characters of the key) and paths
  without query strings. The Claude driver's transcript contains only mock
  answers and is deleted with the workspace.

## Scenarios

1. **Baseline**: settings.json points Claude Code at the proxy with A's key;
   streaming and non-streaming `/v1/messages`, `count_tokens` and `/v1/models`
   reach A with A's key and byte-identical bodies (sha256 at both ends; the
   body has odd spacing and non-ASCII text); a request without Authorization
   gets the configured key. With `--claude`, one real `claude -p` turn is
   answered by A.
2. **Switch while streaming** (acceptance item 1): a session starts (its proxy
   address and token are captured from settings.json), a 12-chunk stream on A
   starts at 400 ms per chunk, after a few chunks `switch()` points Claude Code
   at B, then: the stream must finish from A; the proxy address must be
   unchanged; the session's next request must go to B and be accepted by B;
   a new session must be answered by B. Strategies:
   - `reinit`: `aitp init --base-url B --api-key kB` (the only way today).
     In background mode `init` restarts the proxy; in foreground mode the
     harness restarts it after `init`. Its known gaps are XFAIL.
   - `profile-use`: `aitp provider add --name e2e-b …` + `aitp profile use
     e2e-b`, applied by the running proxy without a restart (also the
     harness's foreground proxy); `profile use` must exit 0 with `已切换到
     e2e-b`. SKIP while `aitp profile list` is an unknown command. All its
     checks are hard requirements (the in-flight stream and Claude Code's
     turn 1 must finish from A).
   - `ui`: before A's stream starts, `aitp provider add --name e2e-b …` and
     an `aitp ui` session as the page makes one: `aitp ui` runs with the
     opener shims (`xdg-open`/`open` first on PATH only record the launch
     file's path), the harness reads the code from that file and exchanges
     it with the page's `Origin` the way the page does (a hello for a
     short-lived challenge, then an HMAC of it keyed by the code; the code
     itself is never sent). The switch during the stream is then
     `/api/snapshot` (baseline) + `POST /api/profiles/<id>/use`, which must
     answer `disk=committed`, `proxy=applied`, and A must still be
     streaming when it returns. The `aitp ui` process is stopped right
     after. Same hard requirements as `profile-use`.
   With `--claude`, the same with a real Claude Code stream-json session (turn
   1 streams slowly from A during the switch, turn 2 is sent afterwards).
3. **Rollback drill** (acceptance item 3, needs `--old-aitp`): init with old
   (key A) → new (key A) → old (new key A2) → new (A2), setting
   `AITP_BINARY_UPDATED=1` when the binary changes, as `setup.sh` does. After
   each step: a request must reach A with that step's key, the running proxy
   must be the binary that ran init, the CA and listen port must not change.
   Each step's file snapshot (mode, size, sha256, redacted JSON) is written to
   the evidence directory and the file changes between steps are listed.
   `store_hooks()` is the place for assertions on the future provider
   catalogue and Codex config.
5. **Upgrade with a running session** (`upgrade_with_running_session_follows_switch`,
   needs `--old-aitp` and `--claude`): a Claude Code stream-json session
   starts on the old binary (turn 1 answered by A with A's key), the new
   binary re-runs `init` with the same URL and key (`AITP_BINARY_UPDATED=1`,
   as `setup.sh` does) while the session keeps running: settings.json must
   hold the local secret and turn 2 is answered by A with A's key (the
   secret, or the old key through its legacy grant). Then `aitp provider
   add` + `aitp profile use e2e-b`, and two more turns of the same session:
   - turn 3, sent right after the switch: Claude Code 2.1.326 re-reads
     settings.json from a file watcher a moment after it changes (under 3 s
     observed), not at its next request, so this turn may still carry the
     old key. It must then reach only A, with A's key (its legacy grant);
     with the secret it reaches B with B's key; nothing else;
   - turn 4, sent at least `UPGRADE_SETTLE_S` (3 s) after the upgrade: must
     be answered by B with B's key, and nothing more reaches A.

## Local-user isolation (acceptance item 2, manual)

Not automated: it needs a second real OS account. Run it on a throwaway
Linux test machine (never a shared host) as a user with sudo, from the
repository root, with the binary under test at `./aitp`. Every step prints
its own verdict; keep the whole output.

```bash
set -euo pipefail
OTHER=e2e-other CREATED=0 W= GW_PID= PROXY_PID=   # never trust inherited values
cleanup() {
  set +e
  [ -n "$PROXY_PID" ] && kill "$PROXY_PID"           # only processes started below
  [ -n "$GW_PID" ] && kill "$GW_PID"
  case "$W" in /*/aitp-e2e-manual.*) rm -rf -- "$W" ;; esac
  [ "$CREATED" = 1 ] && sudo userdel -r "$OTHER"     # only the account made below
}
trap cleanup EXIT
if id "$OTHER" >/dev/null 2>&1; then echo "STOP: account $OTHER already exists"; exit 1; fi
sudo useradd -m "$OTHER"; CREATED=1
sudo -u "$OTHER" true                                 # probe: sudo to that user works
W=$(mktemp -d "${TMPDIR:-/tmp}/aitp-e2e-manual.XXXXXX")
[ -d "$W" ] || { echo "STOP: mktemp failed"; exit 1; }
chmod 711 "$W"                                        # the other user may traverse, not list
mkdir -m 700 "$W/home" "$W/tmp"
KEY="sk-e2e-manual-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export HOME="$W/home" TMPDIR="$W/tmp" AITP_HOME="$W/home/.aitp" \
  CLAUDE_CONFIG_DIR="$W/home/.claude" CODEX_HOME="$W/home/.codex" \
  AITP_SKIP_START=1 AITP_UPSTREAM_PROXY=direct
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

# Gateway A (stays up for the whole test) and the proxy in the foreground.
python3 -I scripts/e2e/mock_gateway.py --id A --log "$W/gw.jsonl" --accept-key "$KEY" > "$W/gw.out" &
GW_PID=$!
GW_PORT=
for _ in $(seq 50); do
  GW_PORT=$(sed -n 's/^READY port=//p' "$W/gw.out"); [ -n "$GW_PORT" ] && break; sleep 0.1
done
[ -n "$GW_PORT" ] || { echo "STOP: gateway did not start"; exit 1; }
./aitp init --base-url "http://127.0.0.1:$GW_PORT" --api-key "$KEY" --brief
./aitp > "$W/proxy.log" 2>&1 &
PROXY_PID=$!
LISTEN=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["listen"])' "$AITP_HOME/config.json")
CA="$CLAUDE_CONFIG_DIR/aitp-ca.crt"
gw_count() { awk '/"event": "request"/ {n++} END {print n+0}' "$W/gw.jsonl"; }
sleep 1

# 1. Control: as this user, proxy and upstream work (otherwise nothing below proves anything).
code=$(curl -sS -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" --cacert "$CA" \
  -H "authorization: Bearer $KEY" https://api.anthropic.com/v1/models || true)
[ "$code" = 200 ] || { echo "STOP control: owner got '$code', expected 200"; exit 1; }
echo "PASS control: owner gets 200 via proxy and Gateway"

# 2. Files: each must exist, and the other user must not be able to read it.
for f in "$AITP_HOME/config.json" "$CLAUDE_CONFIG_DIR/settings.json" \
         "$CLAUDE_CONFIG_DIR/aitp-ca.key" "$CLAUDE_CONFIG_DIR/.claude.json"; do
  [ -f "$f" ] || { echo "STOP: expected file missing: $f"; exit 1; }
  rc=0; sudo -u "$OTHER" test -r "$f" || rc=$?
  case $rc in
    0) echo "FAIL readable by $OTHER: $f" ;;
    1) echo "PASS not readable by $OTHER: $f" ;;
    *) echo "STOP: probe for $f failed (exit $rc)"; exit 1 ;;
  esac
done

# 3. Proxy: the other user, without the CA (-k, so TLS cannot be the reason)
#    and without a key. Only an explicit refusal by the proxy (401/403/407)
#    with an unchanged Gateway request count passes; 200 (forwarded with the
#    stored key), 000 (connection failure) or anything else fails.
before=$(gw_count)
code=$(sudo -u "$OTHER" curl -sS -k -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" \
  https://api.anthropic.com/v1/models || true)
after=$(gw_count)
echo "other user: HTTP '$code', Gateway requests $before -> $after"
case "$code" in
  401|403|407) [ "$after" = "$before" ] && echo "PASS refused by the proxy, nothing reached the Gateway" \
               || echo "FAIL refused, but the Gateway received a request" ;;
  *) echo "FAIL not refused by the proxy (0.1.7 forwards with the stored key: 200)" ;;
esac
# 0.2.0 adds: `aitp ui` one-time code and the management API must refuse the other user.
```

Record the OS version, the account names and every line printed. With
0.1.7, step 3 forwards: the loopback listener accepts any local user and
adds the stored key when the client sends none; the plan's inbound local key
check is what closes that.

## Findings with aitp 0.1.7 (origin/main a67c572)

- `aitp init` with a new Gateway restarts the background proxy: a response
  streaming at that moment is cut (the client gets an incomplete chunked body,
  Gateway A sees a broken pipe after a few chunks).
- The main entry forwards the client's own `Authorization` unchanged
  (`CredentialPolicy::Preserve`). A session that started with A's key keeps
  sending it, so after the switch B receives A's key (401 here).
- Claude Code 2.1.326 picks up settings.json changes inside a running
  session: after the cut it retries, the first retry reaches B with A's key
  (401), the next carries B's key, and turn 2 goes to B with B's key. Turn 1
  then shows B's answer, not A's (A's partial output is discarded).
- In foreground mode (`AITP_SKIP_START=1` and a proxy not run by the
  service manager) `init` finds the port busy and picks a new one, so the
  old proxy keeps serving A on the old port. Claude Code follows the new
  settings.json to the new port for turn 2, but its turn 1 retries go to
  the old port: once the harness stops the old proxy they end with
  `ECONNREFUSED`, after anywhere from under 2 to about 4 minutes of
  backoff.
