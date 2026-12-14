# End-to-end acceptance harness (two mock Gateways)

Runs a built `aitp` binary as Claude Code's local proxy against two fake
Anthropic Gateways (A and B) and checks the release acceptance items for
provider switching: baseline routing, switching while a response is still
streaming, and the old → new → old → new rollback drill. Python 3 standard
library only. Not wired into CI yet.

| File | What it does |
| --- | --- |
| `mock_gateway.py` | One fake Gateway: `POST /v1/messages` (SSE with a delay between chunks, or JSON), `POST /v1/messages/count_tokens`, `GET /v1/models`, 401 for keys it does not accept. Logs every request as JSONL (method, path, selected headers with credentials reduced to prefix + length + short sha256, body sha256, Gateway id) and a `response_end` line per response (chunks sent, completed or peer gone). |
| `run_acceptance.py` | Starts gateways A and B, makes a throwaway profile, runs `aitp init`, starts the proxy, drives requests and prints `PASS/FAIL/XFAIL/XPASS/SKIP/INFO` with evidence. |

## Run

```bash
# Build (no C compiler on the dev host: build in docker, see the aitp-release skill)
docker run --rm -v "$PWD":/src -v /workspace/extra/cache/rust/aitp-e2e-target:/target \
  -v $HOME/.cargo:/cargo -v $HOME/.rustup:/rustup -e CARGO_HOME=/cargo -e RUSTUP_HOME=/rustup \
  -e PATH=/cargo/bin:/usr/bin:/bin -e CARGO_TARGET_DIR=/target -w /src saiai-client-build:22.04 \
  cargo build --locked --release --bin aitp

python3 -I scripts/e2e/run_acceptance.py \
  --aitp /workspace/extra/cache/rust/aitp-e2e-target/release/aitp \
  --old-aitp /path/to/aitp-0.1.6 \
  --claude ~/.local/bin/claude
```

Options: `--scenarios 1,2,3`, `--switch reinit|profile-use|all`,
`--mode background|foreground`, `--strict`, `--keep`, `--evidence-dir NEW_DIR`,
`--tmp-root DIR` (exec-capable; the harness refuses a `noexec` mount).
An old binary for the drill: `agh release download v0.1.6 -R 2742zdz/AITP -p aitp-linux-x86_64`.

Exit status: 0 when no check FAILed; 1 when a check FAILed or none ran (with
`--strict` also for an XFAIL); 2 for bad arguments or an unsafe environment
(shim not effective, existing `--evidence-dir`); 3 when cleanup could not be
confirmed; 130 when interrupted. `XFAIL` marks a requirement the current
release is known to miss (switching by re-running `init`), and only when this
run reproduced exactly that known failure (for example: the stream was cut
and Gateway A saw the peer go away; B received A's key and answered 401);
any other failure of the same check is `FAIL`. A precondition (a stream from
A is really in flight: first chunk logged, at least 2 deltas received, not
finished) must PASS before the harness switches. `profile-use` is SKIP only
when aitp answers `Unknown command: profile`; any other error is `FAIL`.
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
  cleanup). Every spawned process runs in its own process group; the whole
  group is stopped and Linux confirms it is empty. In background mode `aitp
  stop` runs with the binary that ran last; a background proxy that survives
  is killed only if it is the process pinned right after `init` (pid, start
  time, executable and exactly `AITP_HOME=<this workspace>` all match; signal
  sent through a pidfd). Anything that cannot be confirmed, or a directory
  that cannot be removed, prints `CLEANUP FAILED` and makes the exit status
  3.
- `--evidence-dir` must be a new path; it is created with mode 0700 and
  every file in it is created exclusively (no existing file or symlink is
  followed). Snapshots record symlinks as links and never follow them.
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
     e2e-b` (the CLI shape planned for the profiles PR; adjust `switch()` when
     it lands). SKIP while `aitp profile list` is an unknown command. All its
     checks are hard requirements.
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

## Local-user isolation (acceptance item 2, manual)

Not automated: it needs a second real OS account. Run it on a throwaway
Linux test machine (never a shared host) as a user with sudo, from the
repository root, with the binary under test at `./aitp`. Every step prints
its own verdict; keep the whole output.

```bash
set -u
OTHER=e2e-other CREATED=0
if id "$OTHER" >/dev/null 2>&1; then
  echo "STOP: account $OTHER already exists; pick an unused name"; exit 1
fi
sudo useradd -m "$OTHER" && CREATED=1 || { echo "STOP: useradd failed"; exit 1; }
W=$(mktemp -d) && chmod 711 "$W"          # the other user may traverse, not list
mkdir -m 700 "$W/home" "$W/tmp"
KEY="sk-e2e-manual-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
export HOME="$W/home" TMPDIR="$W/tmp" AITP_HOME="$W/home/.aitp" \
  CLAUDE_CONFIG_DIR="$W/home/.claude" CODEX_HOME="$W/home/.codex" \
  AITP_SKIP_START=1 AITP_UPSTREAM_PROXY=direct
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
cleanup() {
  [ -n "${PROXY_PID:-}" ] && kill "$PROXY_PID" 2>/dev/null
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null
  rm -rf "$W"
  [ "$CREATED" = 1 ] && sudo userdel -r "$OTHER"     # only the account made above
}
trap cleanup EXIT

# Gateway A (stays up for the whole test) and the proxy in the foreground.
python3 -I scripts/e2e/mock_gateway.py --id A --log "$W/gw.jsonl" --accept-key "$KEY" > "$W/gw.out" &
GW_PID=$!; GW_PORT=
for _ in $(seq 50); do GW_PORT=$(sed -n 's/^READY port=//p' "$W/gw.out"); [ -n "$GW_PORT" ] && break; sleep 0.1; done
[ -n "$GW_PORT" ] || { echo "STOP: gateway did not start"; exit 1; }
./aitp init --base-url "http://127.0.0.1:$GW_PORT" --api-key "$KEY" --brief
./aitp > "$W/proxy.log" 2>&1 & PROXY_PID=$!; sleep 1
LISTEN=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["listen"])' "$AITP_HOME/config.json")
CA="$CLAUDE_CONFIG_DIR/aitp-ca.crt"
gw_count() { awk '/"event": "request"/ {n++} END {print n+0}' "$W/gw.jsonl"; }

# 1. Control: as this user, proxy and upstream work (otherwise nothing below proves anything).
code=$(curl -sS -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" --cacert "$CA" \
  -H "authorization: Bearer $KEY" https://api.anthropic.com/v1/models)
[ "$code" = 200 ] && echo "PASS control: owner gets 200 via proxy" || { echo "STOP control: $code"; exit 1; }

# 2. Files: the other user can read none of them (checked one by one).
for f in "$AITP_HOME/config.json" "$CLAUDE_CONFIG_DIR/settings.json" \
         "$CLAUDE_CONFIG_DIR/aitp-ca.key" "$CLAUDE_CONFIG_DIR/.claude.json"; do
  if sudo -u "$OTHER" test -r "$f"; then echo "FAIL readable by $OTHER: $f"; else echo "PASS not readable: $f"; fi
done

# 3. Proxy: the other user, without the CA and without a key. TLS is skipped
#    (-k) so a refusal can only come from the proxy; the Gateway log tells
#    whether the request was forwarded with the stored key.
before=$(gw_count)
code=$(sudo -u "$OTHER" curl -sS -k -o /dev/null -w '%{http_code}' --noproxy '' -x "http://$LISTEN" \
  https://api.anthropic.com/v1/models)
after=$(gw_count)
echo "other user: HTTP $code, Gateway requests $before -> $after"
if [ "$after" != "$before" ]; then
  echo "FAIL forwarded with the stored key (expected for 0.1.7; must be refused once inbound auth lands)"
else
  echo "PASS refused at the proxy (HTTP $code), nothing reached the Gateway"
fi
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
