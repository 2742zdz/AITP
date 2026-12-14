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
| 1 | another local user cannot read the credentials, use the proxy, or use `aitp ui` | automated, `aitp ui` included (container with two accounts) | owner side automated (`aitp ui` included); second account manual | owner side automated (`aitp ui` manual); second account manual | `second_user.sh`, `second_user_docker.sh`, `second_user.ps1` |
| 2 | `aitp ui` works in Safari and Edge | – | manual (Safari) | manual (Edge) | – |
| 3 | mid-session switch with real Claude Code, by command line or page | automated (both) | automated (both; Claude Code as the native program) | automated (command line) | `real_switch.py`, `relay.py` |
| 4 | round trip old → new → old (new key) → new | automated | automated | automated | `rollback_drill.sh`, `rollback_drill.ps1` |
| 5 | official (setup-token) ⇄ custom | manual, needs the user's setup-token | | | – |
| 6 | kernel off-state in the downstream product | downstream CI (other repository) | | | – |

Every script prints `[PASS]` / `[FAIL]` / `[INFO]` / `[SKIP]` lines and a
`summary:` line. Keep the whole output with the machine, OS version, program
versions (`aitp --version`, its SHA-256, `claude --version`) and the date.

**A run passes only with exit status 0 (or 4 where noted) and a `summary:`
line with `FAIL=0`.** A traceback, a `STOP:` line, a timeout (exit 124 from
a step, or the script killed), or a missing `summary:` line is never a
pass, whatever `[PASS]` lines came before.

| Script | 0 | 1 | 2 | 3 | 4 | 130 |
| --- | --- | --- | --- | --- | --- | --- |
| `scripts/e2e/run_acceptance.py` | passed, cleanup verified | a check failed | setup error / unsafe environment | cleanup failed | passed, cleanup not verifiable (macOS, Windows) | interrupted |
| `real_switch.py` | as `run_acceptance.py` | | | | | |
| `rollback_drill.sh` / `.ps1` | passed, cleanup done | a check failed | STOP (setup error, old release not verified) | checks passed, cleanup failed | – | interrupted (sh) |
| `second_user.sh` / `.ps1` | passed, cleanup done | a check failed | STOP (setup error, no usable second account) | checks passed, cleanup failed | – | interrupted (sh) |
| `second_user_docker.sh` | exit status of `second_user.sh` in the container | | | | | |
| `probe.py` (called by the `.ps1` scripts) | all its checks passed | a check failed or the probe could not run | | | | |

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
- **Accounts:** `second_user.sh` / `.ps1` never create or delete an OS
  account. `second_user_docker.sh` creates two accounts inside a disposable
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

## Gate 2. Browsers (manual)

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

## Gate 5. Official (setup-token) ⇄ custom (manual, needs the user's token)

Not runnable without a Claude subscription setup-token (`claude
setup-token`); mock Gateways cannot stand in for it. With the token in a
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
