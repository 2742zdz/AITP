# Field acceptance for 0.2.0 (release candidate)

The six gates a 0.2.0 release candidate must pass on real machines before it
is announced. `scripts/e2e` (mock Gateways, deterministic) runs first; the
scripts in `scripts/field/` add what mocks cannot show: a real Gateway, a
real Claude Code session, a second OS account, the release program of the
previous version, and the rollback steps of README (as written in the
Linux background-proxy drill; with one stated substitution in the
foreground-proxy drills of macOS and Windows, see gate 4).

| Gate | What | Linux | macOS | Windows | Script |
| --- | --- | --- | --- | --- | --- |
| 1 | another local user cannot read the credentials, use the proxy, or use `aitp ui` | automated, `aitp ui` included (container with two accounts) | owner side automated (`aitp ui` included); second account automated in one `sudo` run (`macos_run_as_root.sh`) | owner side automated; second account over ssh with `run_as_other.ps1` + `other_user_probes.ps1` (`aitp ui` half-manual) | `second_user.sh`, `second_user_docker.sh`, `second_user.ps1`, `macos_run_as_root.sh`, `run_as_other.ps1`, `other_user_probes.ps1` |
| 2 | `aitp ui` works in Safari and Edge | – | WebDriver (Safari; `safaridriver --enable` once, as root) | WebDriver (Edge headless) | `ui_webdriver.py` |
| 3 | mid-session switch with real Claude Code, by command line or page | automated (both) | automated (both; Claude Code as the native program) | automated (command line) | `real_switch.py`, `relay.py` |
| 4 | round trip old → new → old (new key) → new | automated | automated | automated | `rollback_drill.sh`, `rollback_drill.ps1` |
| 5 | official (setup-token) ⇄ custom | simulated (mock of the official API, real Claude Code); real: manual, needs the user's setup-token | | | `official_switch.py` |
| 6 | kernel off-state in the downstream product | downstream CI (other repository) | | | – |

Every script prints `[PASS]` / `[FAIL]` / `[INFO]` / `[SKIP]` lines and a
`summary:` line (the two Windows helpers for a second account,
`run_as_other.ps1` and `other_user_probes.ps1`, print one result line per
probe instead and exit 0 only when every probe got the expected refusal). Keep the whole output with the machine, OS version, program
versions (`aitp --version`, its SHA-256, `claude --version`) and the date.

**A run passes only with exit status 0 (or 4 where noted) and a `summary:`
line with `FAIL=0`.** A traceback, a `STOP:` line, a timeout (exit 124 from
a step, or the script killed), or a missing `summary:` line is never a
pass, whatever `[PASS]` lines came before.

| Script | 0 | 1 | 2 | 3 | 4 | 130 |
| --- | --- | --- | --- | --- | --- | --- |
| `scripts/e2e/run_acceptance.py` | passed, cleanup verified | a check failed | setup error / unsafe environment | cleanup failed | passed, cleanup not verifiable (macOS, Windows) | interrupted |
| `real_switch.py`, `official_switch.py`, `ui_webdriver.py` | as `run_acceptance.py` | | | | | |
| `rollback_drill.sh` / `.ps1` | passed, cleanup done | a check failed | STOP (setup error, old release not verified) | checks passed, cleanup failed | – | interrupted (sh) |
| `second_user.sh` / `.ps1` | passed, cleanup done | a check failed | STOP (setup error, no usable second account) | checks passed, cleanup failed | – | interrupted (sh) |
| `second_user_docker.sh` | exit status of `second_user.sh` in the container | | | | | |
| `probe.py` (called by the `.ps1` scripts) | all its checks passed | a check failed or the probe could not run | | | | |
| `run_as_other.ps1` | exit status of the script run as the other account (124: timed out) | | STOP: the account is an administrator | the script's process or the saved ACLs could not be cleaned up | | |
| `macos_run_as_root.sh` | passed, the temporary account is gone | a check failed | setup error | the temporary account could not be removed | – | – |
| `other_user_probes.ps1` | every probe got the expected refusal | a probe showed access, failed otherwise, or the input was unusable | | | | |

## Ground rules (every gate)

- **Throwaway directories only.** Every script makes a new directory and
  points `HOME`, `USERPROFILE`, `LOCALAPPDATA`, `APPDATA`, `TMPDIR`/`TEMP`,
  `AITP_HOME`, `CLAUDE_CONFIG_DIR` and `CODEX_HOME` into it, removes the
  proxy variables and sets `AITP_UPSTREAM_PROXY=direct`. Your own
  `~/.claude`, `~/.aitp` and `~/.codex` are never read or written.
- **No service is installed.** Linux: a `systemctl` that always fails is
  first on `PATH` (checked before aitp runs), so aitp uses its own managed
  background process. macOS and Windows: the proxy runs in the foreground
  (`AITP_SKIP_START=1`), started and stopped by the script; launchd and the
  Windows task/autostart mechanisms are not touched.
- **No real program on `PATH`.** The program under test is always called by
  absolute path (a copy inside the workspace wherever it is installed or
  replaced), and each script stops if an `aitp` resolves on its sanitized
  `PATH`. Check this yourself before
  running any other test script: `command -v aitp` / `Get-Command aitp`
  must find nothing in the environment the script builds.
- **Another proxy program on the machine** (for example one installed under
  `LOCALAPPDATA`) is never stopped or changed: the scripts stop only
  processes they started or whose executable lies in their own directory.
- **What "protected" means per OS.** Unix (Linux, macOS): the mode bits of
  each credential file give the owner read/write and nothing to group or
  others (600; 400 is also accepted), whatever the directory's mode.
  Windows: each credential file's ACL allows only the user, SYSTEM and
  Administrators; `providers.json` and `config.json` additionally carry a
  protected (not inherited) ACL that allows only the user.
- **Accounts:** `second_user.sh` / `.ps1`, `run_as_other.ps1` and
  `other_user_probes.ps1` never create or delete an OS account;
  `macos_run_as_root.sh` creates one temporary standard account per run on
  the Mac and always deletes it (owner's approval needed). `second_user_docker.sh` creates two accounts inside a disposable
  container (no network, removed with it); nothing on the host. A second
  account on a real Mac or Windows PC needs the owner's approval first.
- **Real Gateway key:** read only from a file (`--key-file`), copied into the
  workspace as a 0600 file (on a remote machine: into a 0700 throwaway
  directory, deleted afterwards), and passed to aitp on standard input
  (`aitp provider add --api-key-stdin`). It is never put on a command line;
  every result line of `real_switch.py` is filtered for the key and the
  Gateway URL, and the relay logs a credential only as length + short
  SHA-256. `--keep` keeps a workspace that still holds the key (in
  `secrets/`, the provider store and Claude Code's projection): delete it.
  Keep real calls small: gate 3 sends 3–4 model requests (Claude Code may
  add a side request).
- **Windows over ssh:** the ssh shell is `cmd`; run a script as
  `powershell -NoProfile -ExecutionPolicy Bypass -File <absolute path> …`.
  The scripts start every program with `Start-Process -WindowStyle Hidden
  -PassThru` and wait for it (an `init` with redirected output in an ssh
  session can otherwise hang); Claude Code is started through `probe.py`
  in the sanitized environment of `scripts/e2e` (started with the ssh
  session's own environment it answered 401 without reaching the mock).
  Run the Python scripts as `python -X utf8 -I …` (`-I` ignores
  `PYTHONIOENCODING`). **macOS over ssh:** the shell is zsh,
  where an unmatched glob aborts the whole command; quote globs or use
  `find`.

## Binaries

- **Release candidate:** the assets of the draft or pre-release, checked
  against its `aitp-manifest.json` (`python3 -I scripts/release_manifest.py
  verify --manifest <dir>/aitp-manifest.json --dist <dir>`).
- **Unreleased build:** the `aitp-<platform>` artifacts of the `Release`
  workflow's preview run of a pull request whose Rust sources equal the
  commit under test (`gh run download <run> -n aitp-macos-aarch64`), or a
  local `cargo build --locked --release --bin aitp`. An unreleased build may
  still answer the previous version to `--version`; identify it by SHA-256.
- **Previous release (gate 4):** every asset of that release plus
  `aitp-manifest.json` and `aitp-manifest.json.minisig` in one directory
  (`gh release download v0.1.7 -R 2742zdz/AITP -D old`), since the signature
  check verifies the whole release.

## Manual isolated environment (gates 1d, 2, 5)

For the manual steps, every variable points into a new directory and the
program under test is called only as `"$A"` (never a bare `aitp`). Bash,
Linux / macOS (on Windows set the same variables in a new PowerShell
window: `$env:USERPROFILE`, `$env:LOCALAPPDATA`, `$env:APPDATA`, `$env:TEMP`
and the AITP ones). **If any setup step fails, stop and start over in a new
terminal** (`set -e` below closes the shell on a failure; `set +e` at the end
turns it off again):

```bash
set -e
F=$(mktemp -d "${TMPDIR:-/tmp}/aitp-field-manual.XXXXXX"); chmod 700 "$F"; mkdir -m 700 "$F/home" "$F/tmp"
cp <new aitp> "$F/aitp"
cat > "$F/env.sh" <<ENV
export HOME="$F/home" TMPDIR="$F/tmp" AITP_HOME="$F/home/.aitp" \\
  CLAUDE_CONFIG_DIR="$F/home/.claude" CODEX_HOME="$F/home/.codex" \\
  AITP_SKIP_START=1 AITP_UPSTREAM_PROXY=direct PATH=/usr/bin:/bin:/usr/sbin:/sbin A="$F/aitp" F="$F"
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
ENV
. "$F/env.sh"                                        # a second terminal: . <F>/env.sh (same values)
! command -v aitp                                    # an aitp on PATH stops here
# a provider in front of the real Gateway, holding the real key itself:
printf 'sk-field-C-%s\n' "$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')" > "$F/c.key"; chmod 600 "$F/c.key"
python3 -I -B scripts/field/relay.py --id C --upstream-file <url file> \
  --accept-key-file "$F/c.key" --upstream-key-file <key file> --log "$F/relay-C.jsonl" > "$F/relay.out" &
RELAY_PID=$!; sleep 1; PORT=$(sed -n 's/^READY port=//p' "$F/relay.out"); [ -n "$PORT" ]
"$A" init --base-url "http://127.0.0.1:$PORT" --api-key "$(cat "$F/c.key")"   # synthetic key only
"$A" > "$F/proxy.log" 2>&1 &                         # the proxy, in the foreground mode
PROXY_PID=$!
set +e
claude                                               # Claude Code, in this shell only
```

Clean up: exit Claude Code, `kill "$PROXY_PID" "$RELAY_PID"`, check that
`kill -0 "$PROXY_PID" "$RELAY_PID"` reports both gone, then `rm -rf "$F"`.

## 0. Deterministic pre-check (mock Gateways)

1. Linux, from the repository root:
   `python3 -I scripts/e2e/run_acceptance.py --aitp <new> --old-aitp old/aitp-linux-x86_64 --claude <claude> --switch profile-use --strict`
   Expected: `summary: PASS=… FAIL=0 XFAIL=0`, exit 0 (scenarios 1, 2, 3, 5).

## Gate 1. A second local user

### 1a. Linux (automated, disposable container)

1. `scripts/field/second_user_docker.sh --aitp <new linux program> --image <image>`
   (`<image>`: Ubuntu 22.04 or newer with `python3`, `curl` and `runuser`).
   The container has no network and two fresh accounts, `field-owner` and
   `field-other`. Expected, all `[PASS]`, exit 0:
   - control: the owner gets 200 through the proxy with the local secret;
   - every file holding a credential (`config.json`, `providers.json`,
     `settings.json`, `aitp-ca.key`; found by content) has mode 600 (400
     is accepted too);
   - requests without the local secret (none, a wrong one, the secret as
     `x-api-key`, a wrong `x-api-key`) get exactly 401 and reach no Gateway;
   - the proxy's state endpoint answers 204 without the token derived
     from the CA key (all another local user can send) and, with it, its
     JSON without any credential (`[INFO]` lists its fields);
   - `.aitp` and `.claude` (both created by aitp here) have mode 700;
   - control: `field-other` can run the program under test (so the
     refusals below come from permissions);
   - `field-other` cannot read those files, cannot create files in `.aitp`
     or open `providers.json` for writing; `aitp provider list` and `aitp
     profile use` with the owner's `HOME` and `AITP_HOME` fail (aitp refuses
     the directory owned by another user), show no key tail, and
     leave the owner's active profile and revision unchanged; its requests
     through the proxy get 401 and reach no Gateway; it cannot list
     `.aitp` or `.claude`.

### 1b. macOS (owner side automated; second account needs approval)

1. `bash scripts/field/second_user.sh --aitp <new macos program>`
   Expected: the owner-side `[PASS]` lines of 1a, `[SKIP] other user`.
2. **Needs a second OS user (user approval).** With approval, the owner (an
   administrator) creates a standard account, e.g. `sudo sysadminctl
   -addUser fieldother -password -` (asks for its password).
3. `sudo -v` (caches the owner's sudo credential), then
   `bash scripts/field/second_user.sh --aitp <new macos program> --other fieldother`
   Expected: every `[PASS]` of 1a, exit 0.
4. Delete the account: `sudo sysadminctl -deleteUser fieldother`.

**In one `sudo` run (also over ssh).** `scripts/field/macos_run_as_root.sh`
does steps 2–4 and `safaridriver --enable` (gate 2a) with one password
prompt. Copy it as `run_as_root.sh` into a new directory
`~/aitp-field-mac` (mode 700) with the program under test
(`aitp-macos-aarch64`), its SHA-256 (`aitp.sha256`) and the kit
(`kit/scripts/field`, `kit/scripts/e2e`), then run `sudo bash
~/aitp-field-mac/run_as_root.sh` (over ssh: `sudo -S` with the password on
standard input, then `sudo -k`). As root it checks the program's SHA-256,
creates `aitpfield<4 hex>` (standard; password random, only in a 0600 file
of that directory), runs `second_user.sh --owner <you> --other <account>`
(both sides through `sudo -n -u`), always deletes the account in a trap
(`sysadminctl -deleteUser`, then checks that the account record and
`/Users/<account>` are gone), appends everything to `results.log` and
prints one `SUMMARY:` line. An account left by an interrupted run is
deleted first on the next run. Exit 0: passed and the account is gone; 1:
a check failed; 2: setup error; 3: the account could not be removed.

### 1c. Windows (owner side automated; second account needs approval)

1. `powershell -NoProfile -ExecutionPolicy Bypass -File <abs>\scripts\field\second_user.ps1 -Aitp <abs>\aitp.exe -Python <abs>\python.exe`
   The workspace lies in the user profile, so files inherit the ACL a real
   `~\.claude` would. Expected, all `[PASS]`, exit 0:
   - every file holding a credential grants access only to the user,
     SYSTEM or Administrators;
   - `.aitp\providers.json`, `.aitp\config.json`, `.claude\settings.json`
     and `.claude\aitp-ca.key` have a protected ACL (inheritance off) that
     grants only the current user;
   - the request refusals and the state endpoint as in 1a.
2. **Needs a second Windows account (user approval).** With approval, an
   administrator creates a standard account: `net user fieldother * /add`.
3. Run step 1 again with `-Hold`. It prints, for the other account, one
   `Get-Content` per credential file, one `New-Item` in `.aitp` and two
   `curl.exe` requests through the proxy, then waits.
4. In a session of the other account (`runas /user:fieldother powershell`),
   run each printed line. Expected: each `Get-Content` and the `New-Item`
   fail with access denied; each `curl.exe` prints `401`.
5. Press Enter in the first window. Expected: `[PASS] nothing reached the
   Gateway while the other account probed`, exit 0.
6. Delete the account: `net user fieldother /delete` (and its profile
   folder, if one was created).

**Over ssh, without a second session.** `runas` and `Start-Process
-Credential` alone fail from an ssh session (the new logon cannot open the
session's window station: exit 0xC0000142). `run_as_other.ps1` grants the
account access to the window station and desktop its own process runs in
(over OpenSSH: those of the ssh logon session), runs one script with
`Start-Process -Credential -LoadUserProfile`, prints its output and writes
the saved ACLs back (exit 3 if that fails); it
refuses an administrator account and changes no user right (a scheduled
task with a stored password would add "Log on as a batch job"). As an
administrator, with a standard account created first (`net user <name>
<password> /add`; `net user` asks for confirmation, i.e. fails without a
terminal, for a password longer than 14 characters) and its password in a
file only you can read:

1. Copy `other_user_probes.ps1` into a new folder the account can read (for
   example `C:\Users\Public\<new folder>`).
2. Start step 3 with its standard input from a pipe you control (Read-Host
   reads the Enter from there), e.g. from Linux:
   `ssh <pc> "powershell … second_user.ps1 … -Hold" < <fifo>`.
3. Put the printed lines into a targets file in that folder, one per line:
   `read|<path>` per `Get-Content`, `newitem|<path>`, `list|<home>\.aitp`,
   `list|<home>\.claude`, `curl|<host:port>`, then in a second ssh session:
   `powershell -NoProfile -ExecutionPolicy Bypass -File <abs>\scripts\field\run_as_other.ps1 -User <name> -PasswordFile <file> -Script <folder>\other_user_probes.ps1 -ScriptArgs probes,<folder>\targets.txt`
   Expected: `OTHER-DENIED` (an `UnauthorizedAccessException`; any other
   error is `OTHER-ERROR`) for every `read`, `newitem` and `list`; `CURL …
   401` twice; exit 0.
4. Send Enter to step 2's pipe; expected as step 5 above.
5. Delete the account and its profile (`Get-CimInstance Win32_UserProfile |
   Where-Object LocalPath -like '*\<name>' | Remove-CimInstance`), the
   folder of step 1 and the password file.

### 1d. `aitp ui`

`aitp ui` is a short-lived foreground process of its own (the proxy has no
page): it listens on `127.0.0.1:<random port>`, makes a one-time code and
writes it, inside a meta refresh, into a launch file in a new 0700 directory
under the state directory (`.aitp/ui-launch-*/`), which it hands to the
platform opener (`xdg-open`, `open`, `ShellExecuteW`). The page exchanges
the code for a session (`POST /api/hello`, then `POST /api/session` with an
HMAC of the challenge keyed by the code; the code itself is never sent);
every other API call needs that session (`X-AITP-Session`).

**Linux and macOS (automated, part of `second_user.sh`).** The script puts
opener shims first on `PATH` that only record the launch file's path (no
browser starts) and checks, with the code still unused:

1. the launch directory has mode 700 and the launch file 600 (400 is
   accepted too);
2. owner and other user alike, without a session: `GET /api/snapshot`
   and a write (`POST /api/profiles/<id>/use`), each with no and with a
   guessed session, get 401; a login with a well-formed guessed code gets
   401 `code_refused` (`GET /` may load the static page: `[INFO]`);
3. other user: cannot list the launch directory or read the launch file;
4. other user: `aitp ui` with the owner's `HOME` and `AITP_HOME` (under a
   pseudo-terminal, so it would print a code) either fails without a code,
   or starts its own page, as itself, with its own code: that page's
   snapshot must be readable and in repair mode with none of the owner's
   data (no key, key tail, provider name or Gateway address); its repair
   hint (`foreign_owner`) names the owner's account and uid, here and in
   the terminal, and offers no command (never a `chown` to the other
   user); a write with a well-formed baseline gets a definite refusal (409
   `repair`, "未写入：…", not 500 "unknown"); and nothing is created in the
   owner's `.aitp`;
5. `providers.json` and the active profile and revision are unchanged;
6. owner: the issued code still logs in and the page reads the store (the
   code was not consumed by 2–4), the launch file and its directory are gone
   after the exchange, and the same code is refused a second time
   (`code_gone`).

On macOS without a second account only the owner side of 1–6 runs
(`[SKIP] ui (other user)`).

**Windows (manual).** The opener is `ShellExecuteW` and cannot be
intercepted, so `second_user.ps1` reports `[SKIP]` for 1d. With a second
account (approval needed, as 1c), in the manual isolated environment: the
owner runs `& "$A" ui --no-open` in an interactive PowerShell window (it
prints the address and the code; no launch file). From the other account:
`curl.exe -s -o NUL -w "%{http_code}" -H "X-AITP-Session: x"
http://127.0.0.1:<port>/api/snapshot` prints 401, and `& "$A" ui --no-open`
with the owner's `USERPROFILE`, `LOCALAPPDATA`, `APPDATA` and `AITP_HOME`
fails or shows a repair-mode page without the owner's data. The owner then
types the code: it still works. (The launch file's owner-only ACL is not
checked by hand: Edge consumes and removes it at once.)

Over ssh: the owner's `aitp ui --no-open` runs in an ssh session with a
terminal (`ssh -tt`), in the manual isolated environment, and prints its
address and code; then, as the other account (`run_as_other.ps1`, the
program copied into the account's folder):
`-Script <folder>\other_user_probes.ps1 -ScriptArgs ui,<owner home>,<port>,<profile id>,<folder>\aitp.exe`.
It probes the owner's page without a session and starts its own `aitp ui
--no-open` with the owner's profile variables in its own console (it
reads the code back from the console buffer, logs in, and expects a
repair-mode snapshot without profiles and a 409 `repair` refusal of a
write; exit 1 otherwise). The owner then logs in with the code (a Python client
of the page's API, as `second_user.sh`'s) and uses it a second time
(`code_gone`).

## Gate 2. Browsers

### 2a. WebDriver (automated)

`scripts/field/ui_webdriver.py` drives the browser through its WebDriver
program (a small standard-library client) against an isolated `aitp ui`
with a mock Gateway, with the scenarios of `scripts/ui_browser_test.js`
that need no request interception: login from the launch file (address bar
without the code, the code refused a second time), add a provider through
the form (key shown only as `****` + 4), test connection, switch with the
confirmation dialog (`aitp profile list` agrees), model mapping through the
dialog, reload → dead page, then a new `aitp ui`: code entry, and the page
dead with inputs emptied and disabled once the process stops.

- Windows, Edge (headless, throwaway profile; ssh is fine): download the
  `msedgedriver` of the installed Edge version
  (`https://msedgedriver.microsoft.com/<version>/edgedriver_win64.zip`, check
  its Authenticode signature) into a throwaway folder, then
  `python -X utf8 -I <abs>\scripts\field\ui_webdriver.py --aitp <abs>\aitp.exe --browser edge --driver <abs>\msedgedriver.exe`.
  The opener (ShellExecuteW) cannot be intercepted, so `aitp ui --no-open`
  runs in a pseudo console (ConPTY) and the launch file of the first
  scenario is written by the script with the same HTML `aitp ui` writes.
  The workspace is made in the user profile with an inherited ACL: under
  `%TEMP%` (wider ACL on some PCs) `aitp ui` shows only its repair page.
  (A directory made by Python's `mkdir(mode=0o700)`, 3.12.4+, with its
  `OWNER RIGHTS` entry showed the repair page too before that entry was
  checked as the owner; the script still resets the ACL.)
- macOS, Safari: `--browser safari` (default driver `/usr/bin/safaridriver`;
  `aitp ui`'s own launch file through the opener shim). Needs a logged-in
  GUI session and remote automation turned on once: `sudo safaridriver
  --enable` (enough on Safari 18.6 / macOS 15.8.3; Safari's own Settings →
  Developer → "Allow remote automation" box did not have to be ticked).
  Without it the session is refused ("You must enable 'Allow remote
  automation' in the Developer section of Safari Settings"). Safari opens
  its own automation window; the test runs fine over ssh while the user is
  logged in at the Mac.

### 2b. By hand

On macOS with Safari and on Windows with Edge, each in the manual isolated
environment above with a second provider added (`printf '%s\n' <key> |
"$A" provider add --name second --base-url … --api-key-stdin`) and Claude Code
connected. A checklist to finalize against the merged page:

1. Run `"$A" ui`. Expected: the default browser (set Safari / Edge as the
   default for this test, or paste the printed address and type the code)
   opens the page and logs in once; the address bar no longer shows the code.
2. Reload the page. Expected: the session ends; the page asks to run
   `"$A" ui` again (no silent re-login).
3. Add a provider (custom, a mock or the real Gateway). Expected: saved;
   the key shows only as `****` plus four characters.
4. "Test connection" on it. Expected: success for a valid key; a clear
   error for a wrong key, without the key or the Gateway's response body.
5. Switch the profile to it. Expected: the status bar shows saved and
   applied revisions equal; `"$A" profile list` in a terminal shows the
   same active profile.
6. Edit the provider and leave the key empty. Expected: the key is kept.
7. Remove a provider that is not in use. Expected: removed;
   removing the active one is refused.
8. Leave the page for 30 minutes (or press Ctrl-C in the terminal).
   Expected: the page shows that the session ended; no action succeeds.
9. Note browser name and version, OS version, and any layout or font
   problem (fonts are embedded; nothing may load from the network:
   check the browser's network panel).

## Gate 3. Mid-session switch with real Claude Code

The real Gateway serves both providers through `scripts/field/relay.py`, a
logging pass-through: provider A holds a synthetic key that relay A swaps
for the real key and slows down (so the answer is still streaming when the
switch happens); provider B holds the real key. The relay logs show which
provider served each request, with which credential.

1. Put the Gateway's base URL and key into two files readable only by you
   (`chmod 600`).
2. Linux / macOS:
   `python3 -I scripts/field/real_switch.py --aitp <new> --claude <claude> --key-file <key file> --base-url-file <url file>`
   Windows (Claude Code needs Git Bash):
   `set "CLAUDE_CODE_GIT_BASH_PATH=C:\Program Files\Git\bin\bash.exe"` then
   `python -X utf8 -I <abs>\scripts\field\real_switch.py --aitp <abs>\aitp.exe --claude <abs>\claude.exe --pass-env CLAUDE_CODE_GIT_BASH_PATH --key-file … --base-url-file …`
   Claude Code without Node.js (macOS): the native program of the npm
   package for the platform (`npm pack @anthropic-ai/claude-code-darwin-arm64@<version>`
   elsewhere, copy `package/claude`). Without `--claude`: the same switch
   with raw requests through the proxy.
   `--switch ui` (Linux, macOS) switches through the page instead of the
   command line: an `aitp ui` session (opener shims, code exchange) is opened
   before turn 1, and the switch is `POST /api/profiles/<id>/use` with the
   snapshot's baseline, which must answer `disk=committed proxy=applied`.
3. Expected (exit 0; 4 on macOS/Windows means everything passed and only
   the process cleanup could not be verified by the platform):
   - `settings.json` holds the local secret; provider B is saved from
     standard input and no key appears in the CLI output;
   - precondition: turn 1 is streaming from A (first event out, not
     finished);
   - `aitp profile use field-b` prints `已切换到 field-b` (exit 0), or with
     `--switch ui` the page's API answers `disk=committed proxy=applied`,
     while A is still streaming: relay A forwards content deltas after the
     confirmation (the evidence shows how long after);
   - turn 1 finishes from A: complete stream (`message_stop`), Claude
     Code's result is exactly the numbers 1 to 40; no request of turn 1
     reaches B;
   - turn 2 of the same session (sent once turn 1 ended and at least 3 s
     after the switch) is answered `pong` by B with B's key; no request
     starts at A after the switch command started;
   - a new session is answered by B; the session exits 0.
   - Raw variant: the in-flight stream finishes from A; afterwards
     `/v1/messages`, `count_tokens` and `/v1/models` go to B with B's key; a
     wrong local secret gets 401 and reaches no provider.
4. Optional, by eye: `scripts/demo/hot_switch.sh` shows the same with two
   fake providers in a split terminal.

## Gate 4. Upgrade round trip and the documented rollback

The installed program is `~/.local/bin/aitp` (Windows:
`%LOCALAPPDATA%\AITP\bin\aitp.exe`) inside the workspace; a mock Gateway
accepts synthetic keys.

1. Linux / macOS:
   `scripts/field/rollback_drill.sh --new <new> --old <old dir>/aitp-<platform> --old-release-dir <old dir> --old-version 0.1.7 [--claude <claude>]`
   Windows:
   `powershell -NoProfile -ExecutionPolicy Bypass -File <abs>\scripts\field\rollback_drill.ps1 -New <abs>\aitp.exe -Old <abs old dir>\aitp-windows-x86_64.exe -OldReleaseDir <abs old dir> -OldVersion 0.1.7 -Python <abs>\python.exe [-Claude <abs>\claude.exe]`
   Before the old program runs at all (not even `--version`), it must match
   the SHA-256 in its release's manifest, the manifest must name
   `--old-version` and its signature must verify; otherwise `STOP` (exit 2).
   The re-check at README step 3 stops the same way. Every aitp and Claude
   Code call in the Unix script has a timeout (exit 124 = failure). With `--claude` / `-Claude`, "start Claude
   Code again" of README step 5 is a real `claude -p` (also after s4b);
   without it a request through the proxy stands in (reported as `[INFO]`).
2. What it does, and expected after every step: a request through the
   proxy reaches the Gateway with that step's key; CA path and SHA-256,
   listen port, the files under `CODEX_HOME` and the Codex route AITP keeps
   in `config.json` (`init-codex` at step 1) are unchanged since step 1;
   every installed program is verified byte for byte after the copy.
   1. **s1, old:** the old release installed, `aitp init` (key A),
      `aitp init-codex`.
   2. **s2, new:** as the installer upgrades (previous program kept as
      `aitp-previous`, `AITP_BINARY_UPDATED=1 aitp init`, key A).
      Expected: `settings.json` holds the local secret; a manual provider
      `field-keep` is added; `providers.json` lists both.
   3. **s3, back to the old release, README "Going back to 0.1.x" steps
      1–5** (as written in the Linux background-proxy drill; the
      foreground-proxy drills of macOS, Windows and `--foreground` replace
      step 2 by stopping their own foreground proxy, and say so): (1) no
      session open; (2) `aitp --environment claude stop` with the new
      program exits 0, then connecting to the proxy is refused; (3) the old program matches the SHA-256 in its
      release's manifest and the manifest signature verifies (minisign if
      installed, else `scripts/release_manifest.py verify --version`), then it is
      copied over the installed program; (4) `<install dir>/aitp
      --environment claude init --base-url … --api-key <key A2>` exits 0
      and does not report "left running"; (5) `aitp --environment claude
      doctor claude` exits 0 and (with `--claude`) Claude Code started again
      is answered with key A2. Expected also: `settings.json` holds key A2;
      `providers.json` is byte-identical to s2.
   4. **s4a, new again without `init`** (the new proxy starts on the old
      program's configuration): `settings.json` holds a local secret again,
      the active provider (`provider list --json`) shows key A2's last four
      characters; provider ids and names equal s2's and `field-keep`'s whole
      entry is content-equivalent (same parsed JSON).
   5. **s4b, new again through the installer path** (`init`, key A2):
      requests work, catalogue equal to s2, `doctor` passes.
3. Expected: `summary: PASS=… FAIL=0`, exit 0. The mock Gateway runs with
   `--health` (answers `GET /health`, which `doctor` probes), so `doctor`
   must exit 0. A Gateway without `/health` (401, 403 or 404 there) passes
   the new program's `doctor` ("the address answers HTTP; Gateway function
   not verified") but still fails 0.1.x's: see the observations below.

## Gate 5. Official (setup-token) ⇄ custom

### 5a. Simulated (mock of the official API)

`python3 -I scripts/field/official_switch.py --aitp <new> --claude <claude>`
(Linux; needs `openssl`). No setup-token and no Anthropic endpoint: the
official provider gets a synthetic `sk-ant-oat01-…` token and `--egress
http://127.0.0.1:<port>`, an HTTP proxy of the script that terminates TLS
for `CONNECT api.anthropic.com:443` with a certificate of a throwaway test
CA and hands the requests to the mock Gateway of `scripts/e2e` (any other
CONNECT target is refused and logged). Only the foreground proxy process
gets `SSL_CERT_FILE` = that CA (aitp adds those roots to the platform's, as
for a company CA; Claude Code never sees it); a control step without it
must show the certificate refused and nothing at the mock. No test-only
switch in aitp is used. Checked, in one Claude Code session: official →
custom while an answer streams from the official mock (it finishes there;
the next turn goes to the custom provider with its key), custom → official
while an answer streams from the custom provider (it finishes there; the
next turn goes to the official mock with `Authorization: Bearer <token>`
and `anthropic-beta` carrying `oauth-2025-04-20`), raw `count_tokens` and
`/v1/models` on official, a wrong token (the mock's 401 reaches the client;
Claude Code shows the error at once), and where every credential went (the
official mock saw only the tokens, the custom provider only its key, the
egress proxy only `api.anthropic.com:443` without a credential header,
nobody the local secret or an `x-api-key`). The two switches share one
Claude Code session; the wrong-token step uses a new one. Each switch must
be confirmed while the old answer still streams, and that answer must end
as one complete stream (status 200, every chunk) from the old provider.

What it cannot show: the real API's acceptance of a setup-token, its
headers and errors, and egress through a real network.

### 5b. Real token (manual, needs the user's token)

Not runnable without a Claude subscription setup-token (`claude
setup-token`). With the token in a
file readable only by you, on one machine, with a pinned Claude Code
version, in the manual isolated environment above (custom provider = relay
C in front of the real Gateway; its log shows what reaches it). Claude Code
runs in the first terminal; the `"$A"` commands run in a second terminal
after `. <F>/env.sh` (the file the setup wrote), so both see the same
variables and the same `"$A"`:

1. Custom first: start Claude Code, short prompt. Expected: answered;
   `relay-C.jsonl` shows the request with `credential_matched: true`.
2. Save the token without a command line:
   `"$A" provider add --template official --name official --api-key-stdin --egress direct < <token file>`
   (or `--egress http://host:port`; official defaults to a fixed egress).
   Expected: exit 0; `"$A" provider list` shows only `****` and four
   characters of the token.
3. Custom → official in the running session: `"$A" profile use official`,
   wait 3 s, short prompt. Expected: `已切换到 official`; answered; nothing
   new in `relay-C.jsonl` (the token never reaches the custom Gateway).
4. Cold start on official: a new Claude Code session, short prompt, then
   `/context` and `/model`. Expected: answered; count_tokens and the model
   list work.
5. 401: `printf 'sk-ant-oat01-wrong\n' | "$A" provider add --template official --name official-bad --api-key-stdin --egress direct`,
   `"$A" profile use official-bad`, short prompt. Expected: Claude Code
   shows the authentication error at once (no long retry loop); nothing
   reaches relay C.
6. Official → custom: `"$A" profile use <custom name from "$A" profile list>`,
   wait 3 s, prompt. Expected: answered through relay C with the synthetic
   key; the token's short hash (`printf %s "$(cat <token file>)" | sha256sum
   | cut -c1-12`) never appears in `relay-C.jsonl`.
7. Clean up: `"$A" provider rm official-bad` and `official`, the clean-up of
   the manual environment; revoke the token if it was made only for this
   test.

## Gate 6. Kernel off-state (downstream CI)

Covered by the downstream product's contract CI (other repository): with
the kernel pinned to the candidate commit, the off-state adds no file,
listener or background task, and registration and signing are unchanged.
Record the CI run URL and its result here; nothing in this repository runs
it.

## Results

Append one section per run: date, commit, machine, OS, program SHA-256,
Claude Code version, and the `summary:` lines.

### 2026-12-14 (later), main ebb7754 (second accounts, browsers by WebDriver, official simulated)

Programs (answer `aitp 0.1.7`): Linux x86_64 built here from ebb7754
(`cargo build --locked --release`, sha256 `a35d681c…`); Windows x86_64
cross-built here from ebb7754 (`x86_64-pc-windows-gnu`, `1936e888…`);
macOS arm64 = the `aitp-macos-aarch64` artifact of `Release` preview run
49405852949, whose head tree is identical to ebb7754 (`ff86a320…`).
Claude Code 2.1.347 (native program of the npm package). Kit: ebb7754 plus
the kit changes of the pull request that adds this section. Only gates 1,
2 and 5 were run; the earlier results below stand for the others. Exit
codes in brackets.

| Gate | Linux x86_64 | macOS 15.8.3 arm64 | Windows 11 26200 x64 |
| --- | --- | --- | --- |
| 1b/1c second account | – | PASS (`macos_run_as_root.sh` → `second_user.sh --owner <owner> --other aitpfieldf282`, 52 [0], 1d included): every owner check of 1a; the other account cannot read, list or write `.aitp` / `.claude`, `aitp provider list` and `profile use` with the owner's `AITP_HOME` refused (`untrusted_directory` / permission denied) with the active profile unchanged, its proxy requests 401, nothing at the Gateway | PASS: `second_user.ps1 -Hold` 17 [0]; the other account (a standard account made for this run, member of Users only) through `run_as_other.ps1`: reading `config.json`, `providers.json`, `settings.json`, `aitp-ca.key` denied, creating a file in `.aitp` denied, listing `.aitp`, `.claude` and the owner's profile folder denied, both proxy requests 401; nothing reached the Gateway meanwhile (2 → 2 log lines) |
| 1d `aitp ui`, second account | – | PASS (in the 52 above): launch directory 700 / file 600, the other account cannot list or read it; no or guessed session and a guessed code refused for both users; the other account's own `aitp ui` with the owner's `HOME` serves a repair page without the owner's data whose hint names the owner (`<owner>`, uid 501) without a command, its write a 409 `repair` ("未写入：…"); nothing created in `.aitp`; the owner's code then works once (`code_gone` after) | PASS: the owner's `aitp ui --no-open` (ssh terminal); from the other account its snapshot and writes without or with a guessed session 401, a guessed code 401 `code_refused`; the other account's own `aitp ui --no-open` with the owner's profile variables exits 1 without a code ("cannot resolve directory `\\?\C:\Users\<owner>`": access denied); the owner's `.aitp` entries unchanged; the owner's code then logs in (mode `ok`, 2 profiles) and is refused a second time (`code_gone`) |
| 2 browsers | – | Safari 18.6 (safaridriver of Safari 18.6, after `safaridriver --enable` in the run above): PASS 8 [4] (`ui_webdriver.py`, with `aitp ui`'s own launch file) | Edge 142.0.3595.53 headless + msedgedriver 142.0.3595.53: PASS 8 [4] (`ui_webdriver.py`: launch file (code then `code_gone`), add provider, test connection (the Gateway got the new key), switch, mapping, reload → dead, code entry, a typed key then stopped → dead and emptied) |
| 5 official ⇄ custom, **simulated** | PASS 17 [0] (`official_switch.py`, Claude Code 2.1.347) | not run | not run |

Gate 5 (simulated) details: the official mock received the token as
`Authorization: Bearer` (no `x-api-key`) with `oauth-2025-04-20` among the
`anthropic-beta` values it received; the custom provider received its own
key (and the same `anthropic-beta` list). Official → custom and custom →
official were each confirmed (`已切换到 …`) while a 12-chunk answer still
streamed; both answers ended as one complete stream from the provider they
started on, nothing of them reached the other one, and the next turn went
to the new provider. The wrong token: a raw request got the mock's 401
`authentication_error` (one request at the mock, answered 401); Claude
Code answered "Not logged in · Please run /login" (is_error) after about
2 s, with 2 `api_retry` events (2 requests at the mock, all with the wrong
token and answered 401, none at the custom provider). Without the test CA
the mock's certificate was refused (`invalid peer certificate:
UnknownIssuer`; the egress proxy saw the TLS alert "unknown ca") and
nothing reached the mock. Credential hashes: the official mock saw only
the token and the wrong token, the custom provider only its key, neither
the local secret; the egress proxy saw 7 tunnels, all to
`api.anthropic.com:443` with only a `Host` header, none refused.

The temporary Mac accounts: `macos_run_as_root.sh` ran three times
(2026-12-15 00:07–00:09 UTC), each with its own account, created and
deleted in the same run: `aitpfield6121` and `aitpfield8252` (the first two
runs stopped in `second_user.sh` on a kit bug: under bash 3.2 with a UTF-8
locale, `$owner_name（` reads the full-width parenthesis as part of the
variable name, "unbound variable"; the second run still had the unfixed
copy), then `aitpfieldf282` (the passing run). After each run the account
record was gone (`dscl . -read`) and so was `/Users/<account>`; afterwards
`dscl . -list /Users` lists no `aitpfield*`, `/tmp` holds no
`aitp-field-*` directory and `sudo -n true` asks for a password again (no
cached credential). `safaridriver --enable` stays on (approved).

The second Windows account: created with `net user … /add` (standard,
Users only) before the run and deleted after it (`net user … /delete`,
profile removed with `Remove-CimInstance`; afterwards `net user` does not
know it, no `Win32_UserProfile`, no ProfileList key, no folder under
`C:\Users`). The second-account steps ran with earlier versions of
`run_as_other.ps1` / `other_user_probes.ps1` that printed the same probe
lines (the run's lines show `UnauthorizedAccessException` for every
denial) but did not judge them; the committed versions add the judging
and exit status, write the saved window-station ACLs back instead of
removing entries, and give the other account's `aitp ui` a readable
console handle. They were checked afterwards as the owner only (the
administrator refusal, the ACL round trip, both modes with expected and
unexpected results), since only one temporary account was approved.

Observations (not failures of a gate):

- `aitp ui` on Windows treats an `OWNER RIGHTS` (S-1-3-4) entry in the
  inherited ACL of `.aitp` as "modifiable by other users" and shows only
  the repair page (with the right `icacls` commands). Python 3.12.4+
  creates exactly that ACL for `mkdir(mode=0o700)`, so a workspace made by
  `scripts/e2e` gets it; a normal profile does not. The entry grants only
  the object's owner (the user or, for an elevated creator,
  Administrators), so the refusal may be stricter than needed.
- On Windows, another account's `aitp ui` with the owner's profile fails
  at start (directory resolution) with exit 1 instead of serving the
  repair page that Linux shows; no code is printed and no owner data was
  shown.
- A failed upstream connection (here: the untrusted mock certificate)
  closes the client's connection without an HTTP answer (the client sees
  "remote end closed connection"); the proxy log names the cause.

### 2026-12-14, main 625b01e (0.2.0 RC readiness: `aitp ui`, model mapping, rotate-secret)

Programs (all answer `aitp 0.1.7`; identified by SHA-256): Linux x86_64
built here from 625b01e (`cargo build --locked --release`, sha256
`6ee72165…`); Windows x86_64 cross-built here from 625b01e
(`x86_64-pc-windows-gnu`, `8beff6b9…`); macOS arm64 = the `aitp-macos-aarch64`
artifact of `Release` preview run 49387410820, whose head tree is identical
to 625b01e (`735b6505…`). Old = the v0.1.7 release assets (manifest
signature verified). Claude Code 2.1.347 (latest that day) everywhere: the
native program of the npm package for each platform (no Node.js needed,
also on macOS). Real Gateway: an Anthropic-compatible coding-plan endpoint
(it maps `claude-*` names itself). Kit: 625b01e plus the kit changes of the
pull request that adds this section (`second_user.sh` gate 1d,
`real_switch.py --switch ui`, `relay.py` body digest). Exit codes in
brackets (4 = passed, cleanup not verifiable on that platform).

| Gate | Linux x86_64 (host; Ubuntu 22.04 container for gate 1) | macOS 15.8.3 arm64 | Windows 11 26200 x64 |
| --- | --- | --- | --- |
| 0 mock harness | PASS: `--switch profile-use` 34 [0] (1, 2, 3, 5, `--allow-same-version`); `--switch ui` 10 [0] (scenario 2); Claude Code 2.1.347 | not run | not run |
| 1a–c second user | PASS 50 [0], two accounts (1d included) | owner side PASS 26 [0] (1d owner side included); second account not run: needs approval | owner side PASS 16 [0]; second account not run: needs approval |
| 1d `aitp ui` | PASS (in the total above): launch dir 700 / file 600; reads and writes without or with a guessed session and a guessed code all 401 for both users; other user cannot list or read the launch file; its own `aitp ui` with the owner's `HOME` serves a repair-mode page with none of the owner's data and its write is refused by the store checks; the owner's code still works once, then is refused | owner side PASS (in the total above); other user not run: needs approval | not run: opener cannot be intercepted, second account needs approval |
| 2 browsers | page test (`scripts/ui_browser_test.js`) headless: Chrome 141 + Firefox 144, 26 PASS [0] | Safari not run: needs a person at the Mac | Edge not run: needs a person at the PC |
| 3 switch, command line | Claude Code PASS 9 [0] | Claude Code PASS 9 [4] | Claude Code PASS 9 [4] |
| 3 switch, page API (Python client of the page's API, no browser) | Claude Code PASS 10 [0] | Claude Code PASS 10 [4] | not run (opener cannot be intercepted) |
| 4 round trip | background + `--claude` PASS 44 [0]; foreground PASS 38 [0] | foreground + `--claude` PASS 40 [0] | foreground + `-Claude` PASS 39 [0] |
| 5 official | not run: needs the user's setup-token | | |
| 6 off-state | downstream CI (not part of this run) | | |

In gate 3 relay A was still forwarding content 13.9–15.4 s after the switch
was confirmed (command line and page alike).

Stage ③ model mapping (spec §8.3), Linux, Claude Code 2.1.347, real
Gateway behind two relays (A, B; each accepts only its own synthetic key):

| Check | Result |
| --- | --- |
| C1 rename | PASS: one profile mapping all five tiers (Opus → `glm-5-4-261123`, Sonnet → `doubao-seed-2-1-pro-260628`, Haiku → `claude-sonnet-4-6`, Fable → `claude-opus-4-5`, other → `claude-haiku-4-5`); `claude -p --model opus / sonnet / haiku / fable / <unknown name>` each reached A with the mapped name, 200. `--resume` of a mapped session, a client cancel mid-stream (peer gone, nothing re-sent to A or B), `count_tokens` (raw, and Claude Code's interactive `/context`: 28 `count_tokens` requests, all renamed, 200) PASS. Byte check: a body with an escaped `model` key, a nested `model`, odd spacing, `1e2` and `-0` reached the relay as exactly prefix + new token + suffix (SHA-256 equal). |
| C1 passthrough | PASS: Sonnet set back to `inherit` with passthrough on: `claude-sonnet-5-5` sent unchanged (not the default tier's model), 200. |
| C2 targets | PASS for `glm-5-4-261123` and `doubao-seed-2-1-pro-260628`: Claude Code session with the Read tool, two turns, SSE, `MAX_THINKING_TOKENS=2048`; every request renamed, 200, right answers. Thinking blocks came back from `doubao-seed-2-1-pro-260628` (2), none from `glm-5-4-261123`. |
| C3 cross-provider | PASS (store written by hand, since neither the CLI nor the page creates one): `profile use` of the cross-provider profile without `--yes` and no terminal shows before/after per tier and exits 3 without switching; with `--yes` it switches; Sonnet went to A as `glm-5-4-261123` with A's key and Opus to B as `doubao-seed-2-1-pro-260628` with B's key, one request each. A store where one target name goes to two providers is refused as corrupt (§2.1). Thinking-signature behaviour across providers not tested. |
| C3 mid-stream switch | PASS: a stream mapped to `glm-5-4-261123` on A kept streaming 25.7 s after `profile use field-b` confirmed, finished complete; the next `messages` and `count_tokens` went to B as B's Opus mapping `doubao-seed-2-1-pro-260628`; nothing new at A. |
| C4 strict refusal | PASS: passthrough off, Sonnet without a mapping: raw `messages` and `count_tokens` get a local 400 `invalid_request_error` with `x-should-retry: false` and aitp's message; nothing reaches A or B. Claude Code (`-p --model sonnet`) shows the message, exits 1 within 0.3 s, no `api_retry` event (one attempt). |
| C5 official + mapping | not run: needs the user's setup-token (with gate 5). |

Requests to the real Gateway in this run: about 75, of which about 30 are
`count_tokens` from one `/context`.

Observations (not failures of a gate):

- Another user's `aitp ui` with the owner's `HOME` is not refused: it
  starts, prints its own code and serves a repair-mode page (no owner data,
  writes refused). Its repair hint tells that user to run `sudo chown
  "$(id -un)" '<owner's .aitp>' && chmod go-w …`, i.e. to take the owner's
  directory over; the hint fits a directory that should be one's own, not
  another user's.
- That repair-mode page answers a write (well-formed request) with 500
  `unknown` ("本次修改的结果未知；页面会重新读取状态"): the write lock on the
  owner's directory fails before the repair check. Nothing is written; only
  the wording is off (the result is known: refused).
- Both fixed after this run: the hint now names the owner and offers no
  command, and the write is a 409 `repair` refusal ("未写入：…").
- `.aitp` and `.claude` are now created 0700 on Linux and macOS (the
  earlier run saw 0755).

### 2026-12-14, main cef1e1e (stage ①, before `aitp ui`)

Programs: main = the `Release` preview artifacts of a pull request with the
same Rust sources as cef1e1e (Linux x86_64 sha256 `ef7147ee…`, macOS arm64
`88de2c7c…`, Windows x86_64 `57139328…`), all answering `aitp 0.1.7`;
old = the v0.1.7 release assets (manifest signature verified). Real
Gateway: an Anthropic-compatible coding-plan endpoint (it maps `claude-*`
model names). Each cell names the kit commit it ran with and the exit code
in brackets (4 = passed, cleanup not verifiable on that platform). The
macOS and Windows runs of gates 1 and 4 used a kit directory whose path
holds a space and brackets (`aitp field [k]`).

| Gate | Linux x86_64 (host; Ubuntu 22.04 container for gate 1) | macOS 15.8.3 arm64 | Windows 11 26200 x64 |
| --- | --- | --- | --- |
| 0 mock harness | kit f5569a1: PASS 34 [0] (1, 2, 3, 5 with `--allow-same-version`; Claude Code 2.1.326) | not run | not run |
| 1 second user | kit f5569a1: PASS 23 [0], two accounts | kit f5569a1: owner side PASS 11 [0]; second account not run (needs approval) | kit f5569a1: owner side PASS 13 [0]; second account not run (needs approval) |
| 2 browsers | – (needs `aitp ui`) | not run (needs `aitp ui`) | not run (needs `aitp ui`) |
| 3 mid-session switch | kit f5569a1: Claude Code 2.1.326 PASS 9 [0]; raw PASS 10 [0] | kit 281291f + first review fixes: raw PASS 7 [4] (no Node.js) | kit 281291f + first review fixes: Claude Code 2.1.314 PASS 9 [4] |
| 4 round trip | kit f5569a1: background + `--claude` PASS 44 [0]; foreground PASS 38 [0]; wrong `--old-version` STOP [2] | kit f5569a1: foreground PASS 38 [0] | kit f5569a1: foreground + `-Claude` PASS 39 [0]; wrong `-OldVersion` STOP [2] |
| 5 official | needs the user's setup-token | | |
| 6 off-state | downstream CI | | |

In gate 3 relay A was still forwarding content 11.8–14.8 s after `aitp
profile use` confirmed the switch.

Observations (not failures of a gate):

- `aitp doctor` exits 1 (`FAIL AITP health`) for a Gateway without a
  successful `GET /health`: the mock without `--health` (404) and the real
  coding-plan Gateway (401 there), although every other check passes.
  README step 5 of "Going back to 0.1.x" uses doctor as the check; on such a
  Gateway it cannot pass. Also so in v0.1.7.
- `.aitp` and `.claude` are created with mode 755 on Linux and macOS: other
  users can list the file names (the files themselves are 600).
- Windows: `providers.json`, `config.json` and `settings.json` get a
  protected owner-only ACL; `aitp-ca.key` keeps the inherited ACL (owner,
  SYSTEM, Administrators under a normal profile). Under a directory whose
  inherited ACL is wider (on the test PC, `%TEMP%` also grants a sandbox
  users group Modify), the CA key inherits that too.
- The proxy's state endpoint answers any local user (it holds ids, digests,
  the revision and the user name; no credential).
