# What 0.2.1 leaves on disk and runs (service shapes)

Reference for the single-service migration (`aitp migrate`): every service
shape AITP 0.2.1 creates, how it is named, what identifies it, and how
0.2.1 itself finds and stops it. Line numbers are `v0.2.1` source
(`git show v0.2.1:<path>`); `lib.rs` means `src/lib.rs`. The shapes did not
change between 0.1.7 and 0.2.1 (same unit text, plist, worker command and
state files); every AITP release since 0.1.0 writes the Windows v2 state.
The Linux shapes are exercised by the harness in
[`tests/legacy`](../tests/legacy/README.md).

## 1. Environments and names

| | Default environment | Isolated environment |
| --- | --- | --- |
| Selected by | no product variable, or one that names the default product directory (`~/.claude`, `~/.codex`) | `CLAUDE_CONFIG_DIR` / `CODEX_HOME` naming another directory (`environment_scope.rs:180-201`) |
| Directory (`app_config_dir()`, `app_config.rs:438`) | `<root>` = `AITP_HOME` or `~/.aitp` (`environment_scope.rs:97-104`) | `<root>/environments/<product>-<24hex>`, hex = sha256 of the normalized **product** directory (`:77-80`, `:82-95`) |
| `product-dir` record | none | the product directory, written by init (`:412-432`) |
| Service name suffix | none | `-<24hex>`, hex = sha256 of the **environment directory** path (`service_suffix_for`, `:68-75`) - a different hash from the directory name |
| Products served | Claude and Codex (whichever was initialized) | its one product |

`aitp --instance-dir <dir>` sets the environment directory directly; the root
is still `AITP_HOME` or `~/.aitp` (`environment_scope.rs:287-312`). The
launcher pins its start this way: `aitp --instance-dir <app_config_dir()>
start` (`environment_scope.rs:546-549`, `claude_launcher.rs:81-105`).

**Inside every service process `root == directory`.** Each shape below runs
the program with `AITP_HOME=<environment directory>` (and the unit/plist also
with `--instance-dir <same>`), so the service sees itself as a default
environment (`isolated == false`). Ownership of an old service therefore has
to be read from the environment directory it names, not from its own idea of
the root (rev 5 R4-B2).

## 2. Linux with systemd

| Item | 0.2.1 |
| --- | --- |
| Unit | `~/.config/systemd/user/aitp[-<24hex>].service` (`$XDG_CONFIG_HOME` honored; `lib.rs:8941-8955`, `:9015-9023`) |
| Content (`render_user_service`, `lib.rs:8984-9013`) | `Description=AITP local Claude Code proxy`, `After/Wants=network-online.target`, `Type=simple`, `Environment="AITP_HOME=<env dir>"`, `WorkingDirectory=<home>`, `ExecStart="<program>" --instance-dir "<env dir>"`, `Restart=on-failure`, `RestartSec=2s`, journal output, `WantedBy=default.target` |
| Paths in the unit | program and env dir pass through `fs::canonicalize` when they exist (`absolute_existing_or_raw`, `:8949-8950`); the program is the path `update` replaced, else `current_exe()` (`service_program`, `:8963-8982`) |
| Start | under `<env>/aitp.lock` (flock, `:9632-9670`): stop any background worker of the env, write unit, `daemon-reload`, `enable`, `start` or `restart` (`:4990-5040`) |
| Stop | `disable --now <unit>` when `LoadState` is not `not-found` (`:5156-5199`, `:10078-10086`); **the unit file stays on disk** (disabled) |
| Running check | `systemctl --user is-active --quiet <unit>` (`:10088-10102`); status prints `service active: <ActiveState>` (e.g. `active`, `:5233-5306`) |
| Logs | journal |
| systemd reachable? | `systemctl --user show-environment` succeeds (`:10002-10016`); `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS` filled in from `/run/user/<uid>` when missing (`:10018-10036`) |
| After reboot | enabled units start with the user manager (linger or login) |

## 3. Linux without systemd (background worker)

| Item | 0.2.1 |
| --- | --- |
| Command | `<program> __run-background-proxy` (`LINUX_BACKGROUND_COMMAND`, `lib.rs:337`; parser `:698-704`), environment: `AITP_HOME=<env dir>`, `CLAUDE_CONFIG_DIR` and `CODEX_HOME` removed, everything else inherited from the process that ran `start` (`:9260-9269`) |
| Detach | the worker calls `setsid()` (`:9243-9258`); its parent exits, it is reparented to init |
| State file | `<env>/aitp.pid`, JSON `{"schema_version":1,"pid":N,"start_time_ticks":T,"instance":"<env dir>"}`, mode 0600 (`struct :4564-4572`, write `:9531-9540`); `instance` is `app_config_dir().display()` (not canonicalized) |
| Identity | `instance` equals the directory string (or, without `instance`, only the default environment accepts it), the pid exists, is not a zombie, `/proc/<pid>/stat` start ticks equal, and `/proc/<pid>/cmdline` has the exact argument `__run-background-proxy` (`:9547-9569`, `:9576-9624`) |
| Lock | `<env>/aitp.lock` (flock) around start and stop |
| Log | `<env>/aitp.log` (0600, `O_NOFOLLOW`, `:9280-9310`) |
| Start (`:9271-9407`) | stop old worker, check the listen address is free, spawn (`:9312-9323`), wait up to 1 s for the identity (`:9324-9351`), **then** write the state (`:9352-9359`), then wait up to 5 s for the listener owned by that pid; on any error kill the child and remove the state (`:9398-9405`) |
| Stop (`:9414-9454`) | SIGTERM, 3 s, re-check identity, SIGKILL, 2 s; state removed once gone; a state that does not match is deleted as stale |
| Status | `service manager: background process`, `service active: yes`, `pid: N` (`:5245-5257`) |
| After reboot | nothing runs until `start`, init or the launcher |

**Spawn-then-record window (matrix #10).** Between `spawn()` (`lib.rs:9316`)
and the state write (`:9359`) a worker exists without `aitp.pid`. If the
`start`/init/launcher process is killed in that window (the error path at
`:9398` only runs when the parent survives), the worker keeps running,
detached, with no record; it may already hold its listener. Windows has the
same window between `spawn()` (`lib.rs:9768`) and the v2 write (`:9785`). No
record-based discovery can see such a worker; only the listen-address check
of rev 6.1 §3 step 4 does.

## 4. macOS (LaunchAgent)

| Item | 0.2.1 |
| --- | --- |
| Label | `io.github.2742zdz.aitp.local-proxy[-<24hex>]` (`environment_scope.rs:537-544`) |
| Plist | `~/Library/LaunchAgents/<label>.plist` (`lib.rs:9174-9185`), content `render_launchd_plist` (`:9128-9172`): `ProgramArguments = [<program>, --instance-dir, <env dir>]`, `EnvironmentVariables = {AITP_HOME: <env dir>}`, `WorkingDirectory=<home>`, `RunAtLoad`, `KeepAlive`, `StandardOutPath`/`StandardErrorPath = <env dir>/aitp.log`; program and env dir canonicalized when they exist (`:9089-9126`) |
| Start (`:5042-5096`) | write plist (only if changed); `bootstrap gui/<uid> <plist>` when not loaded or changed (after `bootout` if loaded); `enable`; `kickstart -k`; wait up to 15 s for the listener |
| Stop (`:5201-5212`) | `launchctl bootout gui/<uid> <plist>`, errors ignored; **the plist stays** |
| Running check | `launchctl print gui/<uid>/<label>` succeeds (`:9228-9230`); status prints `service active: yes` and the first 8 lines of that output (`:5308-5334`) |
| Lock | **none** (rev 5 R5) |
| After login | launchd loads every plist in `~/Library/LaunchAgents`; with `RunAtLoad` a stopped (booted-out) agent whose plist is still there **runs again at the next login** |

**Ownership after `bootout` (matrix #8).** Yes, the plist alone is enough to
re-check ownership: it names the program, `--instance-dir <env dir>` and
`AITP_HOME=<env dir>` explicitly, and the label suffix must equal
`sha256(<env dir>)[:24]` (empty for the root). A migration that finds the
agent not loaded can parse the plist (strictly: a plist dict with exactly
these keys, `ProgramArguments` of length 3 with `--instance-dir` in the
middle, `AITP_HOME` equal to that directory) and accept it only when the
directory is the root or `<root>/environments/<id>` with a confirmed
identity. Caveat to test on the Mac: the plist stores the canonicalized
directory while the suffix hash was computed from the directory as the
scope resolved it (`environment_scope::normalize`, which also resolves
existing links); with a link in the home path (`/var` -> `/private/var`
style) the two could differ, so compare after normalizing both.

## 5. Windows (background worker)

| Item | 0.2.1 |
| --- | --- |
| Command | `<program> __run-background-proxy --instance-v2` (`lib.rs:9758-9772`; parser accepts the bare form too, `:707-716`), flags `DETACHED_PROCESS \| CREATE_NEW_PROCESS_GROUP \| CREATE_NO_WINDOW`, environment `AITP_HOME=<env dir>` without the product variables, output to `<env>/aitp.log` |
| State v2 (written by every AITP release) | `<env>/aitp.pid` = `{"version":2,"pid":N,"created":<FILETIME u64>,"instance":"<env dir>"}` (`:9820-9826`, write `:9776-9786`) |
| Identity of v2 | `instance` must equal the directory string, else an **error** ("belongs to a different environment"); the pid opened with query (+terminate) rights, `GetProcessTimes` creation time equal to `created`, still running (`:9838-9858`). No executable or command-line check |
| Bare PID (legacy) | file holding only a decimal pid. Read for upgrade compatibility only (`:9859-9879`): an isolated environment refuses it ("unverified legacy process state"); the default environment accepts it only when `Win32_Process.ExecutablePath` equals one of the known program paths and `CommandLine` ends in `__run-background-proxy` (`legacy_windows_worker_matches`, `:9881-9903`). **No AITP release writes it** (0.1.0 already wrote v2: `git show v0.1.0:src/lib.rs`, lines 9284 and 9304) |
| Lock | `<env>/aitp.lock` (`File::lock`, `:9964-9980`) |
| Start (`:5118-5146`) | lock, stop the recorded worker, check the listen address, spawn, record; does **not** wait for the listener |
| Stop (`:5214-5223`, `:9805-9817`) | identity check, `TerminateProcess` + wait (`windows_background.rs`), stop `aitp logs` followers recorded in `<env>/log-followers/<pid>.json` (`:9905-9962`), remove `aitp.pid` |
| Process open (`windows_background.rs`) | pid gone -> none; access denied even for query -> treated as gone (record dropped); query-only access -> "restricted": can be compared, not stopped ("running with higher privileges") |
| Update | the helper runs as PowerShell with `AITP_HOME=<current env dir>` and no product variables (`lib.rs:8638-8643`), and calls `<exe> stop`, then replaces, then `restart` (or `start` after a failure), 30 s each (`:8795`, `:8807`, `:8834`, `:8842`): **only the current environment's worker is stopped** |
| Status | `service active: yes` + `pid: N` (`:5336-5362`) |
| After reboot | nothing runs until `start`, init or the launcher |

### Can the two formats find every running 0.2.1 worker? (spec residual risk 2)

Source-level answer: **the records find every worker that 0.2.1 started
normally for this root, and nothing else.** Every start path - `start`,
`restart`, init's start, the launcher's `--instance-dir <app_config_dir()>
start`, the update helper's `restart`/`start` - goes through
`start_windows_background_proxy`, which writes the v2 record into the same
directory the worker serves before returning, under that directory's
`aitp.lock`; that directory is always the root or `<root>/environments/
<product>-<24hex>`. So scanning `<root>/aitp.pid` and
`<root>/environments/*/aitp.pid` with the v2 identity rule (pid + creation
time) is complete for those workers, and the bare format is irrelevant for
AITP (never written; treat one as "identity unknown" and refuse).

Holders the records **cannot** see (all can keep `aitp.exe` open):

1. A worker whose parent was killed between spawn and record (section 3).
2. A worker started with `--instance-dir` outside the root, or under another
   `AITP_HOME` (another root): its record is elsewhere.
3. A record deleted by hand, or dropped because `OpenProcess` was denied
   (a worker running elevated/under another account) - the process lives on.
4. Programs that are not workers: `aitp claude` / `aitp codex` wait for their
   child on Windows (`claude_launcher.rs:124-127`, no `exec`), so the
   launcher stays alive for the whole session; a foreground `aitp`, `aitp ui`,
   `aitp logs` (its follower record covers only stopping it).

Conclusion for rev 6.1 matrix #9 / `--stop-for-update`: stop by record, then
decide "everything is stopped" by the listen-address probe (step 4) **and**
by enumerating processes whose `ExecutablePath` is the installed `aitp.exe`
(or the `.aitp.replace.*.bak` it may have been renamed to); any remaining
one -> refuse and print its pid and command line. A null `ExecutablePath`
(process not queryable) counts as "unknown" -> refuse.

To verify on the real Windows machine (none of this can run in Docker):

- a. `Win32_Process.ExecutablePath` and `CommandLine` are readable without
  elevation for the same user's workers, and null for a worker started from
  an elevated terminal.
- b. Whether `[IO.File]::Move` (setup.ps1 `Move-Replace`) succeeds while a
  worker runs from `aitp.exe` - NTFS usually allows renaming a running image;
  if it does, the old workers keep running from the `.bak` path and the
  "replace fails" symptom becomes "stale workers keep running".
- c. An `aitp claude` session left open blocks or does not block that move.
- d. Kill the `aitp start` process right after the spawn (e.g. a debugger
  break or `Stop-Process` in a tight loop) and confirm the orphan worker is
  found only by the address probe / process enumeration.
- e. The v2 `created` value equals the creation time PowerShell sees
  (`(Get-Process -Id N).StartTime.ToFileTimeUtc()`), so a script-side
  cross-check is possible.
- f. Two isolated environments started from two project terminals each have
  their record under `environments/`, and the 0.2.1 update helper started
  from one of them stops only that one (the other keeps `aitp.exe` busy).

## 6. Uninstall in 0.2.1 (what it finds)

`discover_layout` (`uninstall.rs:404-445`) lists the root plus every
`environments/<name>` whose name parses as `claude|codex-<24hex>`
(`environment_product`); links are reported, not followed.
`plan_services` then:

- Linux (`:2054-2171`): per environment, a matching background record ->
  stop it; unit names = the expected name of every environment **plus every
  file in the unit directory and `default.target.wants` named
  `aitp[-<24hex>].service`** (`is_service_file_name`, `:2023-2038`); each
  loaded or present one is `disable --now` + deleted (`:2971-2986`), then
  `daemon-reload`. Without a reachable systemd it reports a failure with the
  manual command instead.
- macOS (`:2173-2209`): expected labels plus every
  `io.github.2742zdz.aitp.local-proxy[-<24hex>].plist` in LaunchAgents;
  `bootout` when loaded (waits up to 10 s), then delete the plist
  (`:2988-3012`).
- Windows (`:2211-2262`): per environment, the record (v2 or bare, with the
  install directories' `aitp.exe` and the current program as the known
  executables, `:571-578`) and log followers -> stop and remove.

So 0.2.1 uninstall, like its stop, sees only recorded Windows/Linux-plain
workers; units and plists it finds by file name even when their environment
directory is gone.

## 7. The pinned 0.2.1 one-liner (way back, matrix #6)

`setup.sh --download-base URL` (and `setup.ps1 -DownloadBase URL`,
`AITP_SETUP_DOWNLOAD_BASE`) reads `URL/aitp-manifest.json` and the program
from `URL/<asset>` (`v0.2.1:scripts/setup.sh:320-335`, `:373-377`;
`setup.ps1:465-490`). `URL = https://github.com/2742zdz/AITP/releases/download/v0.2.1`
is exactly such a flat directory, so the 0.2.1 one-liner pinned to 0.2.1 is:

```bash
curl -fsSL https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.sh | bash -s -- \
  --download-base https://github.com/2742zdz/AITP/releases/download/v0.2.1 \
  --base-url <gateway> --api-key <key>
```

```powershell
& ([scriptblock]::Create((irm https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.ps1))) `
  -DownloadBase https://github.com/2742zdz/AITP/releases/download/v0.2.1 -BaseUrl <gateway> -ApiKey <key>
```

(the script itself must come from the v0.2.1 tag too; `latest/download/setup.*`
would be the new script.) Checked on 2026-12-15 in a Linux container with
the published v0.2.1 `setup.sh`: `--install-only` with that URL installed the
program with sha256 `187999b3...` and `aitp --version` = `aitp 0.2.1`; the
harness scenario `legacy-oneliner` repeats the full install (init + start +
a forwarded request) offline from the same published files.

**Trap:** when the installed program reports a version newer than the
manifest's, the 0.2.1 script keeps it and still exits 0 ("aitp X is newer
than 0.2.1; keeping it", `setup.sh:391-396`, `setup.ps1:544-546`), and then
runs that program's `init`. Measured: with a program answering `aitp 9.0.0`
in place, the pinned one-liner left it there. The way back therefore only
works after the new `aitp uninstall` has really removed the program (or the
user deletes it); the matrix #6 check must assert `aitp --version` = 0.2.1
after the one-liner.
