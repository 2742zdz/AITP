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
`--mode background|foreground`, `--strict`, `--keep`, `--evidence-dir DIR`.
An old binary for the drill: `agh release download v0.1.6 -R 2742zdz/AITP -p aitp-linux-x86_64`.

Exit status is 1 if any check is `FAIL`. `XFAIL` marks a requirement the
current release is known to miss (switching by re-running `init`); it does not
fail the run unless `--strict` is given. Use `--strict` as the release gate
once `aitp profile use` exists. `XPASS` means a known gap now passes: update
the expectation.

## Isolation

- Everything lives under one `mkdtemp` directory (mode 0700): `HOME`,
  `AITP_HOME=$HOME/.aitp`, `CLAUDE_CONFIG_DIR=$HOME/.claude` (the default
  layout of a real user, so `config.json` sits in `~/.aitp` and the CA in
  `~/.claude`). The real `~/.claude`, `~/.aitp`, `~/.codex` are never touched.
- `PATH` starts with a shim directory whose `systemctl` and `launchctl` always
  fail, so `aitp` never installs a systemd unit or LaunchAgent. Calls are
  listed as INFO (`aitp` only probes `systemctl --version`).
- Proxy variables (`http_proxy`, `HTTPS_PROXY`, …) are removed; Gateways
  listen on free loopback ports.
- Proxy modes:
  - `background` (default on Linux): `aitp init` starts and restarts its own
    managed background process (`__run-background-proxy`, pid file in
    `$AITP_HOME`), exactly what a user without `systemd --user` gets. A
    service restart on a systemd host has the same effect on open
    connections.
  - `foreground` (required on macOS/Windows): `AITP_SKIP_START=1`, and the
    harness runs `aitp` (no arguments = foreground proxy) itself.
- The driver tunnels to `api.anthropic.com:443` through the proxy (HTTP
  CONNECT) and trusts only the AITP CA from the profile.
- Cleanup runs on success, failure, Ctrl-C and SIGTERM: `aitp stop` (with the
  binary that ran last), then SIGKILL of the pid in `$AITP_HOME/aitp.pid` only
  if that process's environment names this workspace, gateways and Claude Code
  are terminated, the directory is removed (`--keep` keeps it).
- Synthetic keys (`sk-e2e-A-<uuid>`) are generated per run; output shows
  only prefix, length and a short hash. The Claude driver's transcript
  (`claude-session.jsonl`) contains only mock answers but is deleted with
  the workspace.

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

Not automated: it needs a second real OS account. On a Linux test machine
(never on a shared host):

```bash
sudo useradd -m e2e-other            # throwaway account
# As the first user, keep the profile from a run:
python3 -I scripts/e2e/run_acceptance.py --aitp ./aitp --scenarios 1 --keep
W=/tmp/aitp-e2e-XXXX/baseline/home   # printed "kept:" path + /baseline/home
chmod 711 /tmp/aitp-e2e-XXXX /tmp/aitp-e2e-XXXX/baseline "$W"   # traverse only
# Start the proxy again for that profile (it was stopped at exit):
HOME=$W AITP_HOME=$W/.aitp CLAUDE_CONFIG_DIR=$W/.claude AITP_SKIP_START=1 ./aitp &
# As the other user, each of these must fail:
sudo -u e2e-other cat "$W/.aitp/config.json" "$W/.claude/settings.json" "$W/.claude/aitp-ca.key"
sudo -u e2e-other curl -sS -x "http://$(jq -r .listen "$W/.aitp/config.json" 2>/dev/null || echo 127.0.0.1:PORT)" \
  https://api.anthropic.com/v1/models   # TLS fails without the CA; with --insecure it must be refused once inbound auth lands
# 0.2.0 adds: `aitp ui` one-time code and the management API must refuse the other user.
sudo userdel -r e2e-other
```

Record the user names, OS version and every command's result. Today the loopback
listener accepts any local user that can reach it (requests are forwarded
with the configured key when the client sends none); the plan's inbound local
key check is what closes that.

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
  settings.json to the new port; turn 1 in that case ends with
  `ECONNREFUSED` once the harness stops the old proxy.
