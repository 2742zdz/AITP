# 0.2.1 compatibility harness (single-service migration)

Builds real 0.2.1 layouts with the **published 0.2.1 program** and lets the
program under test act on them, in disposable Docker containers. It is the
Linux half of the "0.2.1 compatibility matrix" of the single-service design
(rev 6.1 §9, 13 items); macOS and Windows items run on real machines with
the steps at the end. What 0.2.1 leaves on disk and runs is documented in
[docs/legacy-0.2.1-shapes.md](../../docs/legacy-0.2.1-shapes.md).

| File | What it does |
| --- | --- |
| `harness.py` | Host side: downloads the published 0.2.1 files (sha256-pinned), builds the image, starts one container per run, copies the evidence out, removes the container. Runs only `docker` on the host. |
| `inside.py` | Container side (root): creates the user `legacyuser`, a fake `claude`, the mock Gateway (`scripts/e2e/mock_gateway.py`), the environments, runs one scenario, writes evidence. Refuses to run outside a container started by `harness.py`. |
| `Dockerfile` | Ubuntu 24.04 with systemd, a user manager (logind linger), python3, curl. |

## Safety

- Every `aitp init/start/stop/restart/uninstall` runs inside the container,
  as `legacyuser`, with `env -i` and that user's own `HOME`. Containers have
  no network (`--network none`; `run --online` gives them Docker's default
  network, only for the pinned one-liner's download); the Gateway is a local mock that accepts
  only the harness's three fake keys.
- Container names start with `aitp-legacy-` and carry the label
  `io.github.2742zdz.aitp.legacy-harness=1`; `harness.py clean` removes only
  those. A run removes its container at the end (`--keep` keeps it).
- Mode `systemd` runs a **privileged** container (systemd as PID 1 needs its
  own writable cgroup tree). It touches nothing outside the container, but
  use it on a CI runner or a throwaway VM rather than a shared host.

## Run

```bash
# 1. The program under test (any Linux x86_64 build of this branch), e.g.
cargo build --locked --release --features migrate-test-hooks --bin aitp        # or the container build in scripts/e2e/README.md
# 2. Published 0.2.1 program, manifest and setup.sh (default: ~/.cache/aitp-legacy/v0.2.1)
python3 tests/legacy/harness.py fetch
# 3. The image (tag = hash of the Dockerfile)
python3 tests/legacy/harness.py image
# 4. One scenario per run, in a new container
python3 tests/legacy/harness.py list
python3 tests/legacy/harness.py run --scenario baseline --mode plain \
  --candidate target/release/aitp --evidence-dir /tmp/legacy-evidence-1
```

Containers have no network unless `run --online` is given: then the pinned
0.2.1 one-liner downloads from
`https://github.com/2742zdz/AITP/releases/download/v0.2.1` itself instead of
a loopback copy of the same (sha256-pinned) files.

Modes: `systemd` (systemd is PID 1, `legacyuser` has a user manager through
linger, so 0.2.1 writes and enables units) and `plain` (no service manager:
0.2.1 falls back to the detached `__run-background-proxy` worker with
`aitp.pid`). `systemd` fails fast with exit 2 and an explanation where the
host cannot run systemd in a container (Docker inside a container, threaded
cgroups); CI (`.github/workflows/legacy-harness.yml`, GitHub's Ubuntu 24.04
runner) runs both modes.

Exit status of `run`: 0 every check passed; 1 a check failed; 2 bad
arguments / container did not start; 3 the container could not be removed;
5 the scenario is pending or does not run in that mode.

Output: one `[PASS]/[FAIL]/[INFO]` line per check and a `SUMMARY` line.
Evidence (`--evidence-dir`, must not exist):

| File | Content |
| --- | --- |
| `NN-<label>.json` | snapshot: every `aitp` process of the user (pid, start ticks, argv, `/proc/<pid>/exe` incl. ` (deleted)`, **sha256 of the running image**, `AITP_HOME`/product variables), listening sockets with their owner pid, systemd units (`LoadState`, `ActiveState`, `UnitFileState`, `MainPID`, `ExecStart`, `Environment`, `NeedDaemonReload`), unit files with sha256 and text, `default.target.wants`, every `aitp.pid`, `services.json` / `services.state.json` / `migrate-intent.json` / `service.pid` when present, sha256 of the protected product files (`settings.json`, `.claude.json`, Codex `config.toml`, `auth.json`, `.env`), tree of `~/.aitp` with modes |
| `commands.jsonl` | every command run as the user: argv, selector variables, exit status, time, stdout/stderr (keys and local secrets redacted) |
| `gateway.jsonl` | mock Gateway requests (key digests only) |
| `summary.json` | all checks |

## Scenarios

| Scenario | Matrix (rev 6.1 §9) | State |
| --- | --- | --- |
| `baseline` | - (rev 5 #6, rev 6 §2) | **implemented**: 0.2.1 default + isolated Claude + isolated Codex environments, services verified (listener owned by the service, `aitp status`, a request forwarded with that environment's key, running image = 0.2.1); candidate installed by rename (update-style) -> candidate `status` and `aitp claude` leave every service, unit, pid file and product file unchanged and write no registry; candidate `restart` -> old layout served by the candidate image; reboot (systemd: enabled units come back; plain: nothing runs until the launcher starts its environment) |
| `legacy-oneliner` | 6 (second half) | **implemented**: published 0.2.1 `setup.sh` with `--download-base` (local copy of the release files) installs exactly 0.2.1, configures and starts; over a program that reports a newer version it keeps that program and exits 0 |
| `migrate-probe` | 10 (plain), steps 1-4 | **implemented**: 0.2.1 default + isolated Claude + isolated Codex; candidate's hidden `__migrate-probe` (`src/service_migration`): `discover` finds one unit (systemd) / worker (plain) per environment with its owner and pid and changes nothing; `ports` reports every listen held by its service pid; `stop` with a damaged `migrate-intent.json` exits 1 and changes nothing; `stop` records the running set, stops and deletes every definition, reloads systemd; plain: the Codex worker's `aitp.pid` is deleted first and the port check names that worker's pid (exit 1), after ending it a rerun exits 0 with the intent unchanged; afterwards no process, unit or pid file, every listen free, product files unchanged, a second `stop` has nothing to do |
| `m6-old-layout`, `m6-new-layout`, `m6-mid-migration`, `m6-leftover-intent` | 6 | **implemented**: candidate `aitp uninstall --yes` over 0.2.1's three environments / environments on the single service (registry + `aitp-service.service` or detached `__service`) / an emulated interrupted migration (intent file, one old service already stopped and deleted) / a leftover intent and temporary registry file -> root, services, listeners and program gone; then the pinned 0.2.1 one-liner installs exactly 0.2.1 and serves (`--online`: from the GitHub release itself) |
| `migrate` | 1 (Linux part), 3 | **implemented**: 0.2.1 default + isolated Claude + isolated Codex, Codex stopped with `aitp stop`; candidate `aitp migrate`: `stopped:` lines for the two that ran, `services.json` enables exactly those (Codex `enabled:false`, `origin:"migrated-unknown"`), no intent file, no old unit / wants link / pid file / worker, exactly one supervisor (candidate image) holding both running listens, a request through each with its own CA and key, Codex's address free, listen addresses, CA files (`config.json` `ca_cert_path`/`ca_key_path`) and protected product files unchanged; a second `aitp migrate` exits 0, stops nothing, leaves `services.json` byte-identical and the same supervisor running |
| `migrate-killed` | 4 | **implemented**: same layout; `aitp migrate` paused and killed at `before-remove#1` (first old service stopped, its definition not yet deleted), then at `registry` (switch point written, intent not deleted), then run to the end: the environments that ran before the first attempt are enabled, Codex is not, nothing old left, one supervisor serving both |
| `m7-setup-script` | 7 | **implemented**: 0.2.1 default + isolated Claude + isolated Codex (Codex stopped); this branch's `scripts/setup.sh` (mounted at `/kit/scripts/setup.sh`) with `--download-base` naming a loopback server over a flat release directory (the candidate as `aitp-linux-x86_64` + a schema-1 manifest): exit 0, the candidate installed, `aitp init` then `aitp migrate` report in the output, the environments that ran enabled (Codex `migrated-unknown`), one supervisor started by migrate, nothing old left, listen addresses, CA files and protected files unchanged. A failing `aitp migrate` is covered by `scripts/test_setup.py` (stub program) |
| `m1-update-migrate` ... `m13-probe-errors` (except 6, 7) | 1-13 | pending; `m8`, `m9`, `m11` real machine only |

`aitp migrate` starts the supervisor itself (step 6, the operation layer's
whole-service start): both scenarios expect exit 0 and a supervisor under
`aitp-service.service` (systemd) or detached with `service.pid` (plain).

Pause points: `AITP_TEST_MIGRATE_PAUSE=<point>` (or `<point>#<n>` for the
n-th occurrence) makes `aitp migrate` print `paused at <point>` and wait
until it is killed. Points in order: `discovered`, `intent`, per old
definition `before-stop` / `before-remove` / `after-remove`, `reloaded`,
`ports`, `registry`, `switched` (`src/service_migration/pause.rs`). Only a
candidate built with `--features migrate-test-hooks` reads the variable; a
release build ignores it, so `migrate-killed` needs that build.

### Building blocks (`inside.py`, class `Ctx`)

| Call | Does |
| --- | --- |
| `legacy_layout(ctx, names)` | `prepare` + install 0.2.1 + `init_env` each name + `expect_serving` -> (0.2.1 sha256, snapshot) |
| `ctx.install("legacy" / "candidate")` | rename the program over `~/.local/bin/aitp` (what `update` and the one-liners do) |
| `ctx.init_env(name)`, `ctx.stop_env(name)` | `aitp init` / `init-codex` / `stop` with the selector variable of `default`, `claude`, `codex` |
| `ctx.aitp(name, *args)` | run the installed program as the user (exit status, output in `commands.jsonl`) |
| `ctx.aitp_background(...)` + `Ctx.kill_tree(p)` | start a command and kill it at the point under test |
| `ctx.legacy_oneliner(*args)` | the published 0.2.1 `setup.sh` pinned to the 0.2.1 files |
| `ctx.reboot()` | systemd: restart `user@<uid>`; plain: kill every process of the user |
| `ctx.observe(label)` | snapshot (above) |
| `ctx.expect_serving(names, label, image=sha)` | per environment: service pid known (unit `MainPID` / `aitp.pid`), listener held by it, running image, `aitp status` active, forwarded request with its key |
| `ctx.expect_same_services(before, after, label)` | same service processes, unit files, pid files, protected files |
| `ctx.env_dir(name)`, `ctx.unit_name(name)`, `ctx.config(name)` | 0.2.1 naming (environment directory hash from the product directory, unit suffix hash from the environment directory) |

`aitp update` itself cannot run here: it downloads a minisign-signed manifest
from fixed GitHub URLs. Its Linux effect - rename the new program over the
old path, then refresh **only the current environment's** service with that
path (`v0.2.1 lib.rs:5855-5858`) - is reproduced by `install("candidate")`
followed by `aitp(name, "restart")` for that environment; the difference is
that the new code, not the old, runs the refresh.

## Matrix hooks (what PR3b adds)

Each item becomes a function `scenario_xxx(ctx)` registered in `SCENARIOS`
under the existing name; add it to the scenario loop of the workflow.
Program-side test hooks that several items need: a **pause/fail point** for
`aitp migrate` (for example an environment variable naming a step,
honored only in test builds or only when a test-only file exists) so the
harness can kill it between side effects, and a way to build the candidate
with a version above 0.2.1 for the setup-script items (a local
`aitp-manifest.json` for it: one line, sorted, `"distribution":"aitp"`,
`"manifest_schema":1`).

| # | Steps in the container | Expect |
| --- | --- | --- |
| 1 | `legacy_layout(default, claude, codex)`; `install("candidate")`; `restart` the current env (update emulation); `expect_serving` (old layout); `aitp migrate` | exit 0; one supervisor process; no `aitp[-hash].service` / `aitp.pid` left; `services.json` lists 3 enabled; same listens (`snapshot["listens"]`); `expect_serving` with the candidate image; protected sha256 unchanged |
| 2 | `legacy_layout(claude, codex)` (no default) | migrate 0; `default` absent from `services.json` |
| 3 | `legacy_layout(all)`; `stop_env("codex")` | `codex` enabled=false, `origin: migrated-unknown`; others enabled and serving |
| 4 | for every pause point in step 3 (each stop, each delete) and after step 5: `aitp_background("migrate")` with the pause, `kill_tree`, `observe`, rerun | rerun 0; the enabled set equals the running set before the first attempt; `migrate-intent.json` gone |
| 5 | after #1: copy back the old units (default + one isolated) from the first snapshot's `unit_files`, `systemctl --user daemon-reload`, `reboot()`; plain: start `aitp __run-background-proxy` with `AITP_HOME=<env dir>` | each exits non-zero, log line "already migrated…run aitp migrate"; `aitp migrate` 0 removes them |
| 6 | four starting states (new layout, old layout, paused mid-migration, leftover intent file): candidate `aitp uninstall --yes`; then `legacy_oneliner("--base-url", ..., "--api-key", ...)` | `~/.aitp` gone, no unit/worker left; installed sha256 = published 0.2.1; `expect_serving(["default"])` with the 0.2.1 image (see `legacy-oneliner`: a leftover new program would be kept) |
| 7 | `legacy_layout(all)`; run the branch's `scripts/setup.sh --download-base <local dir with the candidate + manifest>`; second run with migrate forced to fail (pause/fail point) | first: exit 0, migrated, serving; second: setup exits non-zero and prints `aitp migrate` |
| 10 | systemd: pause migrate after discovery, `systemctl --user start` an old unit, resume; plain: start a 0.2.1 worker, delete its `aitp.pid` (spawn-then-record window, shapes doc §3) | exit 1 naming the address (and pid on Linux); after killing it, rerun 0 |
| 12 | `legacy_layout(all)`; branch `setup.sh --install-only`, then `--no-start` | no `migrate-intent.json`, no `services.json`; services as before (`expect_same_services` except the image after a restart); prints `Next: aitp migrate` |
| 13 | `chmod 000 ~/.aitp/services.json`; corrupt `migrate-intent.json`; a foreign listener on an environment's port (python socket as the user); a `systemctl` shim first in `PATH` that fails `show` | migrate exit 1 each time; `expect_same_services` against the snapshot before |

## Real-machine steps (draft; not run by this harness)

Common rules: a throwaway profile directory per run, the published 0.2.1
program and the candidate copied over with `scp`, every command with the
throwaway variables, cleanup with the candidate's `aitp uninstall --yes` in
the same variables, then delete the directory. Never touch the account's own
AITP or other proxies. Record `ps`/`launchctl print`/`Get-CimInstance
Win32_Process` output before and after each step as evidence.

### macOS (#8, and #1 on macOS) - a test Mac

LaunchAgent labels are per user, not per `HOME`: first check that
`launchctl print gui/$(id -u)/io.github.2742zdz.aitp.local-proxy` fails (no
AITP of the user's own); otherwise stop here. A throwaway `HOME` keeps the
plists out of the real `~/Library/LaunchAgents` (so nothing autoloads at the
next login).

1. `export HOME=$(mktemp -d /tmp/aitp-m8.XXXX)`; install 0.2.1 at
   `$HOME/.local/bin/aitp`; `aitp init --base-url <mock or test gateway>
   --api-key <test key>` and the same with `CLAUDE_CONFIG_DIR=$HOME/p1`.
2. Confirm both labels are loaded (`launchctl print gui/$UID/<label>` shows
   `pid =`), plists exist, listeners answer.
3. Install the candidate by rename; run `aitp migrate` with the pause point
   "after bootout, before plist removal"; kill it there.
4. Check: `launchctl print` fails for the old label, its plist is still
   there; parse the plist (`plutil -p`) and compare `--instance-dir`,
   `AITP_HOME` and the label suffix (`printf %s <dir> | shasum -a 256 | cut
   -c1-24`) - shapes doc §4.
5. Rerun `aitp migrate`: exit 0, old plists gone, supervisor label
   `io.github.2742zdz.aitp.local-proxy.service` loaded, both listeners serve.
6. Second half: fresh `HOME`, pause "after writing the new definition, before
   the first bootstrap", kill, rerun -> exit 0.
7. `aitp uninstall --yes`; `launchctl list | grep 2742zdz` empty; `rm -rf
   "$HOME"`.

### Windows (#9, #11, #12 Windows part, #1 single worker) - a test Windows machine

A real proxy of another product runs there: never stop it, never run an
uninstall outside the throwaway profile. Use a throwaway `USERPROFILE`,
`LOCALAPPDATA`, `APPDATA` (and `AITP_INSTALL_DIR` inside it) for every
command; serve the release files from a local directory
(`python -m http.server --bind 127.0.0.1`) and pass `-DownloadBase
http://127.0.0.1:<port>` (allowed for loopback).

1. **0.2.1 state**: pinned 0.2.1 `setup.ps1 -DownloadBase` (0.2.1 files)
   for the default environment; then two isolated environments started from
   two terminals (`$env:CLAUDE_CONFIG_DIR=<dir>; aitp start`), and one
   `aitp claude` session left open in a third (fake `claude.cmd` that waits).
   Record each `aitp.pid` (v2) and `Get-CimInstance Win32_Process -Filter
   "Name='aitp.exe'" | Select ProcessId,ExecutablePath,CommandLine`.
2. **Shapes doc §5 checks a-f** (readable `ExecutablePath`, whether
   `Move-Replace` succeeds with workers running, the open launcher, an orphan
   worker from a killed `aitp start`, `created` vs `StartTime.ToFileTimeUtc()`,
   the 0.2.1 helper stopping only its own environment).
3. **#9**: run the branch's `setup.ps1 -DownloadBase <candidate dir>`:
   expect `--stop-for-update` to stop all three workers (and to refuse while
   the launcher is open, printing its pid), replacement to succeed, and
   `aitp migrate` to bring back exactly the three environments. Repeat with
   one worker started elevated: expect "stop it from an administrator
   terminal", nothing replaced, the stopped ones restarted.
4. **#11**: default configured, `aitp stop`, then the branch's one-liner:
   after it the default environment is enabled (init started it).
5. **#12**: `-InstallOnly` and `-NoStart` over the 0.2.1 state: no
   `migrate-intent.json`, the workers that ran before run again (claude/codex
   loop), non-zero exit when one cannot be restarted.
6. **#1 (single worker)**: 0.2.1 default only, `aitp update` is not possible
   offline - install the candidate by the branch's one-liner instead and run
   the 0.2.1-style helper commands (`aitp stop` / `aitp restart` with
   `AITP_HOME=<env dir>`) before `aitp migrate`.
7. Cleanup: candidate `aitp uninstall --yes` in the throwaway variables; no
   `aitp.exe` process with a path in the throwaway directory remains; delete
   the directory.
