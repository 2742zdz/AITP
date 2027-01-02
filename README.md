# AITP

English | [中文](README.zh-CN.md)

AITP is a local proxy client for Claude Code and Codex. It runs on your
machine, points the official clients at a local proxy, and forwards their
traffic to an API relay Gateway that you choose with a base URL and an API
key. AITP marks the client settings, certificates and background service
it installs, and `aitp uninstall` removes them again.

## Install

[aitp.lol](https://aitp.lol) generates the command below for your Gateway
and key (macOS / Linux, or Windows: one line for CMD and PowerShell), in the browser: it sends nothing and
stores no key (it remembers only the Gateway URL). Its `https://aitp.lol/setup.sh` and `https://aitp.lol/setup.ps1`
are copies of the installers of the release that was the latest when the
site was last built (each successful publish run deploys it again), taken
only after the release manifest's signature verifies with the keys built
into the program and both match the manifest (`.github/workflows/pages.yml`). The GitHub URLs
below keep working.

Linux and macOS (bash; x86_64 and arm64):

```sh
curl -fsSL https://github.com/2742zdz/AITP/releases/latest/download/setup.sh | bash -s -- \
    --base-url https://gateway.example.com --api-key '<api_key>'
```

Windows (Windows PowerShell 5.1 or PowerShell 7; x64 and arm64), the same
line from CMD or PowerShell:

```powershell
powershell -c "irm https://github.com/2742zdz/AITP/releases/latest/download/setup.ps1 | iex; Install-Aitp -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'"
```

Piped into `iex`, `setup.ps1` only defines the function `Install-Aitp`
(nothing else lands in the session); `Install-Aitp` takes the options in the
table below. Run with arguments it installs at once, so the older form
`& ([scriptblock]::Create((irm <url>/setup.ps1))) -BaseUrl '...' -ApiKey '...'`
keeps working (pass `-Name value`, not `-Name:value`). Inside the double
quotes CMD expands `%NAME%` (and `!NAME!`) and a calling PowerShell expands
`$` and the backtick: for a key containing any of ``" % ! $ ` `` leave out
`-ApiKey` and type the key when the installer asks.

The installer reads `aitp-manifest.json` of the latest release, downloads
the program for your platform from that same release, checks its size and
SHA-256 against the manifest and installs it: `~/.local/bin/aitp`, or
`%LOCALAPPDATA%\AITP\bin\aitp.exe` (added to your user PATH) on Windows. An
installed program that is already current is not downloaded again; a newer
one is kept. A replaced program stays next to it as `aitp-previous`
(`aitp-previous.exe`). Then it runs `aitp init --base-url ... --api-key ...`,
which configures Claude Code, and `aitp migrate`, which makes sure the one
background service runs every environment (since 0.3.0; see "Upgrading
from 0.2.x"). If `aitp migrate` fails, the installer says the setup is not
complete, prints the reason and the command to run once it is fixed.
Running the installer again updates AITP and applies the given Gateway
again.

| bash | PowerShell | |
| --- | --- | --- |
| `--base-url URL` | `-BaseUrl URL` | the Gateway (required) |
| `--api-key KEY` | `-ApiKey KEY` | the API key; omitted: asked for without echo |
| `--install-dir DIR` | `-InstallDir DIR` | another install directory (also `AITP_INSTALL_DIR`) |
| `--no-start` | `-NoStart` | configure, but do not start the local proxy and do not run `aitp migrate` (run it later) |
| `--codex` | `-Codex` | also configure Codex (`aitp init-codex`) |
| `--install-only` | `-InstallOnly` | only install or update the program; no `aitp migrate` (run it later) |
| `--verbose` | `-Verbose` | show every step and the full `aitp init` output (default: a short summary; warnings and errors always show) |
| `--proxy URL` | `-Proxy URL` | download through this HTTP proxy, `http://host:port` or `http://user:password@host:port` (installers since 0.2.0) |

`--proxy` / `-Proxy` is used only for the installer's own downloads. It is
not passed to `aitp init` (which has no proxy option) and not stored; the
installer never prints it, and setup.sh hands it to curl on standard input,
not on curl's command line. AITP's own traffic follows `aitp upstream-proxy`
(default `system`: the proxy of its environment or operating system); when
`--proxy` was given, the installer ends with a line showing how to set it
(`aitp --environment claude upstream-proxy http://host:port`, after `aitp
init`).

A proxy URL with a password is still visible outside the installer: in the
one-line command itself (the arguments of `bash -s -- …` or `powershell -c
"…"`, readable by other processes while it runs), in your shell history,
and in a PowerShell transcript; percent-encoding is only an encoding, not
protection. Inside the Windows line's double quotes CMD expands `%…%` and
PowerShell expands `$`, which changes such a password. Prefer a proxy that
needs no credentials here (for example one on this machine), or
credentials you can revoke afterwards.

On Windows a running `aitp.exe` cannot be replaced. Before replacing it,
the installer has the downloaded program stop the background service (or
the 0.2.x local proxies) of every environment; `aitp migrate` starts them
again at the end. Other programs still running `aitp.exe` are not stopped:
a terminal with `aitp claude` open, `aitp logs`, `aitp ui` or a foreground
`aitp`. The installer lists their pids and fails without replacing
anything: **close those terminals first**, then run the command again. If
stopping fails partway, the installer starts again what it stopped (with
the installed program) and replaces nothing. Once the program is replaced
it starts nothing itself: if `aitp init` or `aitp migrate` then fails, the
local proxies stay stopped until you fix the reason and run `aitp migrate`
(or the setup command) again. With `-NoStart`, `-InstallOnly` or
`AITP_SKIP_START=1` it stops the running Claude Code and Codex proxies,
replaces the program and starts them again, and fails if one does not
start. The replacement is
two renames (the old program aside, the new one into place), not one atomic
step: if the second rename fails, the installer moves the old program back;
if even that fails (or the installer is killed in between), the old program
is left next to it as `.aitp.replace.*` and the error names the file to
rename back to `aitp.exe`.

Afterwards run Claude Code as usual (`claude`): `aitp init` points its user
settings (`~/.claude/settings.json`) at the local proxy. `aitp claude` works
too and starts the proxy first if it is not running. Codex goes through the
proxy with `aitp codex`.

If another local proxy program built on the same kernel set up Claude Code
or Codex before, the last setup you run wins: `aitp init` and
`aitp init-codex` take those settings over, keep a backup next to them
(`settings.json.bak-<time>`, `.env.bak-<time>` / `auth.json.bak-<time>`)
and say so. That program and its CA are left installed; to switch back, run
its setup again, or use a separate `CLAUDE_CONFIG_DIR` / `CODEX_HOME` to
keep both. Editor-wide settings (`--configure-vscode-editor`) and another
program's installation CA are still refused.

The installer never prints the API key. It hands it to `aitp init` as a
command-line argument, the only way `aitp init` takes it, so it is visible
to other processes of the same machine while `aitp init` runs (and, in the
one-liners above, in your shell history: omit `--api-key` / `-ApiKey` to be
asked for it instead).

**Trust.** The installer trusts what it downloads because it comes over
HTTPS from GitHub; it checks the program against the manifest, but does not
verify the manifest's minisign signature itself. `aitp update` does (see
below). The copies on aitp.lol were checked against the signed manifest
when they were published, but reach you over HTTPS from GitHub Pages under
that domain, so you also trust the domain's DNS. To check a release by hand
before installing, see "To check the keys yourself".

To remove AITP (services, settings, data and the program):

```sh
aitp uninstall
```

## Usage

Configure Claude Code (and, separately, Codex) for a Gateway:

```sh
aitp init       --base-url https://gateway.example.com --api-key <api_key>
aitp init-codex --base-url https://gateway.example.com --api-key <api_key> [--websockets]
```

Then run the local proxy as a user service and launch a client through it:

```sh
aitp start            # install and start the user service
aitp status           # show the service and every environment
aitp claude           # launch Claude Code through the local proxy
aitp codex            # launch Codex through the local proxy
aitp doctor           # check the proxy and the client configuration
```

Other commands:

```sh
aitp update                         # update the program (signed releases, see below)
aitp upstream-proxy [system|direct|http://host:port]   # the proxy AITP itself uses
aitp uninstall [--dry-run]          # remove AITP services, settings, data and program
aitp --help                         # all commands and options
```

Initialization uses provider-specific CA files and leaves editor settings
alone unless you opt in (`--configure-vscode-editor`; on Windows also
`--trust-vscode-ca`, which adds the local CA to the CurrentUser Root store).

### Several Claude Code providers (since 0.2.0)

AITP keeps a list of Claude Code providers (Anthropic-compatible gateways)
in `providers.json` next to `config.json`, readable by the current user only
(on Windows a protected ACL that grants only your account; Windows 10
version 1709 or later is required). The local CA's private key is kept the
same way. On Linux and macOS, directories AITP creates for its state are
mode 700, and each saved change removes group and other access from
`~/.aitp` (and its environment directories), keeping the owner's bits. An
existing directory chosen with `AITP_HOME` or `--instance-dir` is skipped
by that step (the store's older check still removes write access for
others), and an existing `.claude` is never changed (one AITP creates is
700). Each `aitp init` is a one-click slot keyed by its base
URL: running the same command again updates that slot's key and switches
back to it; another gateway's command adds a slot and switches to it.

```sh
aitp provider list [--json]                    # keys are never shown (only ****last4)
aitp provider add --base-url <url> --api-key <key> [--name <name>] \
    [--auth bearer|x-api-key] [--egress inherit|system|direct|http://host:port] [--use]
aitp provider add --template official --api-key-stdin --egress <egress> [--use]
aitp provider rm <id|name>
aitp profile list [--json]
aitp profile use <id|name> [--adopt-restored] [--yes]
aitp profile edit <id|name> [--opus|--sonnet|--haiku|--fable|--default <model>|-|inherit] \
    [--passthrough on|off] [--reset] [--yes]   # model mapping (see below)
aitp ui [--no-open]                            # local management page (127.0.0.1)
aitp rotate-secret
```

`aitp ui` opens a local page to add, edit, test and remove providers and to
switch profiles. It runs as its own short-lived process (Ctrl-C ends it; it
also ends after 30 minutes without an action), prints the address and a
one-time code, and opens the browser through a file only you can read. It
never writes Claude Code's settings: adding a provider does not select it,
and switching needs Claude Code already connected (one-line setup or
`aitp init`). Each profile shows its five tiers (Opus, Sonnet, Haiku, Fable,
other) with the provider and model each sends to, the passthrough switch and
a preview of the saved profile; "编辑模型映射" changes them (a model list is
fetched only when you ask). A change that needs the cross-provider
confirmation below opens it in the page, a provider's dialog lists the tiers
that use it, and deleting a provider lists the profiles removed with it. See
`SECURITY.md` for what the page protects against.

- Claude Code's settings no longer hold a provider key: `init` writes a
  random local secret (`aitp-local-…`) as `CLAUDE_CODE_OAUTH_TOKEN`. The
  proxy accepts it only as `Authorization: Bearer`, replaces it with the
  selected provider's key, and refuses (401) anything else, with a message
  naming the environment variable that probably overrides the setting
  (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN`;
  `aitp doctor` lists them).
- Request bodies are forwarded unchanged (model mapping, below, changes
  only the top-level `model` string). Outbound, the client's
  `Authorization`, `x-api-key` and cookies are removed and exactly one
  credential header is added (`Authorization: Bearer` or `x-api-key`); for an
  `x-api-key` provider only the `oauth-2025-04-20` token is removed from
  `anthropic-beta`.
- A switch is applied by the running proxy, without a restart: it checks
  `providers.json` every 500 ms (and reads it in full at least every 5 s).
  Each request keeps the provider it was routed to until its response ends,
  so a response that is still streaming finishes from the old provider; the
  next request (also on the same connection) goes to the new one.
  `profile use`, `provider add --use`, `provider rm` and `init` wait up to
  8 s for the proxy to confirm the saved change over its local, CA-verified
  state endpoint, and print `已切换到 <name>` only then (`已在磁盘选中` when
  the proxy is not running; exit 3 when a running proxy did not confirm it).
  Changing the listener, the CA or the egress, or the default route while
  Codex has no route of its own, still restarts the proxy.
- The state endpoint (and the capabilities endpoint model mapping asks
  before its first schema 2 save) answers only a process of your user: the
  request carries a token derived from the local CA's private key and the
  path (other local
  users get the same empty 204 as any unknown path). `init` keeps a valid
  CA, so the token stays the same; it makes a new CA only when the old one
  is missing or invalid, and then restarts the proxy, which loads the new
  key with it. A proxy started before a new CA (for example one left
  running by hand) is not recognized until `aitp restart`. A program and a
  proxy of different builds (right after an update, before the restart)
  may not confirm each other: the change is saved, the command exits 3 with
  "已保存…但代理未确认生效" and the reason, and `aitp restart` makes the
  saved change effective. A CA key that cannot be read also leaves the
  change unconfirmed, with that reason.
- `aitp init` keeps the model choices in Claude Code's settings
  (`ANTHROPIC_MODEL`, the `ANTHROPIC_DEFAULT_*_MODEL` tiers and their
  labels, `ANTHROPIC_SMALL_FAST_MODEL`, `CLAUDE_CODE_SUBAGENT_MODEL`); it
  rewrites only the keys it manages. `ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION`
  is removed with the other Bedrock settings.
- `providers.applied.json` records what the proxy applied (ids and
  digests, no keys). A `providers.json` that is older than the one applied
  before, has the same revision with other contents, or is another store
  (for example one restored from a backup) is not used: Claude Code gets a
  503 with the fix, `aitp doctor` names it, and only `aitp profile use
  <name> --adopt-restored` accepts it (it drops the old-session grants and
  issues a new local secret unless the restored one is the current one).
  `init` never adopts. Restoring `providers.json`, `providers.applied.json`
  and Claude Code's `settings.json` together from one backup is
  self-consistent and is accepted as it is.
- When no profile is selected or the store cannot be used, Claude Code gets
  a 503 with `x-should-retry: false`, so it shows the message at once
  instead of retrying.
- Each provider has its own egress: `inherit` (the default; follows
  `aitp upstream-proxy`), `system`, `direct` or a fixed
  `http://[user:password@]host:port` proxy.
- Claude Desktop keeps the route it loaded at start and works only with a
  custom Bearer provider with inherited egress; run `aitp restart` after a
  switch.
- `aitp rotate-secret` replaces the local secret in `providers.json` and
  in Claude Code's settings (only `CLAUDE_CODE_OAUTH_TOKEN`). The running
  proxy applies it without a restart; from that moment it accepts the old
  secret for 30 more seconds while open Claude Code sessions re-read their
  settings (until then the old secret is still the current one). After a
  suspected leak, also run `aitp stop` and `aitp start` once it reports
  `代理已生效`. Exit codes and details: [SECURITY.md](SECURITY.md).
- Where the keys and the local secret are stored, their permissions, and
  what to do when a key leaks: [SECURITY.md](SECURITY.md).

**Model mapping.** By default AITP forwards Claude Code's model requests
unchanged. With model mapping, when a name needs to change, AITP replaces
only the top-level `model` string in `/v1/messages` and
`/v1/messages/count_tokens` request bodies; every other byte of the body is
kept. (Authentication headers follow the rules above.)

- A profile has five tiers: Opus, Sonnet, Haiku, Fable and "other"
  (`--default`). A request's top-level `model` picks the tier: a Claude
  family name (`claude-opus-5-5`, `claude-haiku-4-5-20251001`, …, ASCII
  case-insensitive) its family's tier, a name some tier already sends that
  tier's provider (sent as it is), anything else "other". Request headers
  play no part.
- `--<tier> <model>` sends that name instead; `-` keeps the requested name;
  `inherit` removes a family tier's override. A family tier without a
  model never takes the "other" tier's model.
- `--passthrough on` (the default) sends a name no tier maps as it is.
  With `off`, such a request is answered locally with 400 and
  `x-should-retry: false`; so is a body that cannot be read (not JSON, a
  `Content-Encoding` other than identity, more than 64 MiB or deeper than
  128 levels). No provider sees these requests.
- Nothing else is changed: Claude Code still sets `max_tokens`, effort and
  beta headers for the Claude model it thinks it uses, and a provider's
  refusal is returned as it is (no retry, never another provider). For a
  target that needs other values, use Claude Code's own
  `ANTHROPIC_DEFAULT_*_MODEL`; AITP never writes settings for mapping
  (`aitp doctor` only comments on them). Only targets checked end to end
  are listed in [docs/compatibility.md](docs/compatibility.md).
- `/v1/models` goes to the "other" tier's provider unchanged. Each request
  keeps the plan (provider and body) it was given until its response ends.
- A store with mapping is written as `providers.json` schema 2; a store
  without any is written exactly as before (schema 1). Before the first
  schema 2 save, `profile edit` asks the running proxy whether it reads
  schema 2: an older proxy (no answer) is refused with `aitp restart`; a
  proxy that is not running gives "saved only". `aitp doctor` shows the
  schema and which profiles need schema 2.
- A profile whose tiers go to several providers can be stored and is
  routed, but nothing creates one yet. Enabling one, or changing where an
  active one sends (including `--reset`, a tier that starts or stops
  forwarding, and a provider's URL path or egress), asks first on a
  terminal; elsewhere it needs `--yes`, and without it nothing is saved
  and the current choice stays (also for the one-line `init`, which then
  keeps config.json's routes as they are).

The two "Going back" procedures below replace the program in place and
apply only while the installed program is **0.2.x**. From 0.3.0 there is no
in-place way back: see "Going back to 0.2.x" under "Upgrading from 0.2.x".

**Going back to a version without model mapping (0.2.x).** Run any write
command or `aitp restart` with the **new** program (it finishes an
interrupted operation), run `aitp profile edit <name> --reset` for each
profile `aitp doctor` lists under "store schema", check with `aitp doctor`
that the store is schema 1 and nothing is pending, then replace the
program. An older program refuses a schema 2 store as a whole (a running
older proxy keeps serving the last store it applied; started, it answers
503).

**Upgrading.** The first start of the new proxy moves the Claude route of
`config.json` into `providers.json` and replaces the key in Claude Code's
settings with the local secret (so does the first provider/profile change).
Until then `aitp provider list` and `aitp profile list` show that route
marked `(pending)`, without saving anything; with `--json`, which lists only
what is saved, they exit 1 with the same explanation. Claude Code sessions
that were already open keep working: until they read the new setting they
hold the old key, which the proxy still accepts for the provider it belongs
to (a legacy grant) until that provider's key changes. Claude Code 2.1.326 re-reads its settings a
moment after they change (under 3 s in our tests), not at its next request:
a request sent within that moment still carries the old key and reaches only
the provider that key belongs to; later requests follow `aitp profile use`.
If a session does not follow a switch, restart it once.

**Going back to 0.1.x.** 0.1.x does not know the local secret and forwards
it as a key (401). Re-running the one-line command does not go back: it
installs the latest release (and a command generated by your Gateway may
carry a one-time install code that cannot be used again).
Use the program of the specific older version instead, and keep the same
`--environment` selector (if any) in every step:

1. Close every Claude Code session.
2. Stop the proxy with the **new** program: `aitp --environment claude
   stop` (a bare `stop` can select the Codex environment, for example when
   `CODEX_HOME` is set). On Windows, if a Codex proxy runs the same
   `aitp.exe`, also `aitp --environment codex stop`, or the program cannot
   be replaced. Skipped, the new proxy keeps running, the old `init` leaves
   it as it is ("local proxy left running"), and in our run every Claude
   Code request then failed with 401: the settings hold the key, which the
   new proxy does not take as its local secret.
3. Put a 0.1.x release program in place of the current one: the release
   asset for your platform (or `aitp-previous`, `aitp-previous.exe` on
   Windows, next to the program), checked against the SHA-256 in that
   release's `aitp-manifest.json` and the manifest's signature (see "To
   check the keys yourself"). `--version` alone does not tell a release
   from a later build. Copy it over the installed program, so that the
   service and `aitp` on your PATH run the old program: `~/.local/bin/aitp`
   or `%LOCALAPPDATA%\AITP\bin\aitp.exe` by default, or `aitp` / `aitp.exe`
   in the directory you gave the installer with `--install-dir` /
   `-InstallDir`.
4. Run that installed old program: `<install dir>/aitp --environment claude
   init --base-url <url> --api-key <key>`, for a custom Bearer provider
   (0.1.x has no official, `x-api-key` or per-provider egress; set `aitp
   upstream-proxy` first if needed). It writes the key into Claude Code's
   settings and starts the old proxy.
5. Check with `<install dir>/aitp --environment claude doctor claude`, then
   start Claude Code again. 0.1.x's doctor also requires a successful `GET
   <base URL>/health`: on a Gateway that answers 401, 403 or 404 there it
   prints `FAIL AITP health` although the Gateway works; then the other
   lines must be OK and a request from Claude Code is the check.

`providers.json` stays. When you upgrade again, a key changed under 0.1.x is
imported automatically only if the active provider is the custom provider
`aitp init` created, its URL is the one last written to `config.json`, and
its key still equals the key last written there; anything else is reported
with the `aitp init` command to run. These steps were run once on Linux
x86_64 (main → v0.1.7 → main, background proxy, a mock Gateway, real
`claude -p` of Claude Code 2.1.326): requests worked after step 5 and again
after upgrading.

## Several environments (since 0.3.0)

An **environment** is one Claude Code or Codex configuration directory that
AITP serves, with its own providers, local CA, port and Claude Code
settings. The **default** environment serves `~/.claude` and `~/.codex`.
Pointing `CLAUDE_CONFIG_DIR` (Claude Code) or `CODEX_HOME` (Codex) at
another directory and running `aitp init` (or `aitp init-codex`) with it
set creates an isolated environment; its id is `claude-<24 hex digits>`
(`codex-…` for Codex) and its data is in `~/.aitp/environments/<id>`
(under `AITP_HOME` if you set it). For example, to give one project its own
Claude Code configuration with [direnv](https://direnv.net):

```sh
cd ~/work/project
echo 'export CLAUDE_CONFIG_DIR="$HOME/.claude-project"' >> .envrc
direnv allow
aitp init --base-url https://gateway.example.com --api-key <api_key>
claude            # in this directory, Claude Code now uses that environment
```

**One background service.** Since 0.3.0 a single background service runs
every environment; each environment keeps its own port, CA and settings,
which the upgrade does not change. A problem in one environment (for
example its port is taken) keeps only that environment from serving; the
command that started it names it and exits 1. Variables such as
`HTTPS_PROXY`, `NO_PROXY` or `SSL_CERT_FILE` now apply to the whole service
and are taken from where it was started (the service manager, or on
Windows and on Linux without systemd the command that started it);
`aitp status` lists which were set ("service inputs"). After changing
them, run `aitp --environment all restart`.

**Commands.** After `aitp migrate` (see "Upgrading from 0.2.x"), `start`,
`stop`, `restart`, `status`, `logs` and `doctor` take `--environment
all|default|claude|codex|<id>`, written before the command. `claude` and
`codex` mean the environment that `CLAUDE_CONFIG_DIR` / `CODEX_HOME` select.
Without the option they act on every environment, unless `CLAUDE_CONFIG_DIR`
or `CODEX_HOME` is set (for example by direnv in a project): then on that
environment. `aitp status` lists the ids.

```sh
aitp status                                   # the service and every environment
aitp --environment all restart                # restart the whole service
aitp --environment default stop               # stop only the default environment
aitp --environment claude-<24 hex> start      # start one environment again
aitp --environment claude-<24 hex> logs       # the log lines of one environment
```

Stopping one environment is remembered: it stays stopped, also after a
restart of the service or of the computer, until you start it again
(`aitp claude` and `aitp codex` start it when needed). `restart` of a
stopped environment is refused; use `start`. `aitp --environment all stop`
stops the service itself and leaves each environment's started/stopped
choice as it is. Commands that change an environment's configuration
(`init`, `provider`, `profile`, `upstream-proxy`, `rotate-secret`) still
work on exactly one environment: the one `CLAUDE_CONFIG_DIR` /
`CODEX_HOME` select, so run them in the project's directory.

**The management page.** After `aitp migrate`, `aitp ui` lists every
environment, switches between them at the top, and starts and stops each
one. The Claude Code environments show their providers and profiles as
before; a Codex environment shows only its state, with start and stop.
"Add directory" (Claude Code only) creates a brand-new environment from a
directory, a Gateway base URL and a key, registers it and starts it. A
directory that already has an environment (also an unfinished one) is
refused with the command to finish it in a terminal
(`CLAUDE_CONFIG_DIR=<dir> aitp init`), as are `~/.claude` and directories
inside or around another environment's. Claude Code uses the new
environment only where `CLAUDE_CONFIG_DIR` points at that directory, so set
the variable in the project (as above). Before `aitp migrate` the page manages
only the environment it was opened in and says to run `aitp migrate`.

**Open sessions.** Claude Code reads `CLAUDE_CONFIG_DIR` when it starts.
A session that was already open in a project, from before that project's
environment was added, keeps what it started with: close it and start it
again.

**Known limitations.**

- All environments share one process. If it crashes, systemd (Linux) and
  launchd (macOS) start it again; on Windows and on Linux without systemd
  nothing does until `aitp claude`, `aitp codex` or `aitp start` starts it.
- Windows: a background service started from an OpenSSH session ends with
  that session (as in 0.2.x). Start it from a terminal on the desktop.
- A new environment gets a free port at `aitp init`, but another program
  can take it before the service listens on it. The environment then
  reports that another program uses its port (exit 1): stop that program
  and run `aitp --environment <id> restart`.
- Linux and macOS: a `start` or `stop` run in another terminal while
  `aitp update` replaces the program can leave the service in the other
  state. Run `aitp --environment all restart` afterwards.

## agy (Google Antigravity CLI)

`aitp agy login` signs agy in through AITP: agy keeps only a placeholder,
AITP keeps the real Google refresh token and refreshes agy's access tokens.
It also puts an `agy` entry first on `PATH` (new terminals), so plain `agy`
runs through AITP; `aitp agy -- <arguments>` does the same without `PATH`.
`aitp agy status` and `aitp agy logout` complete the set. The first login
restarts the background service once (requests in flight may be cut off).
Finish signing in within 5 minutes: agy stops waiting for the code after that.
IDEs, cron and
systemd need `PATH` set explicitly. See [docs/agy.md](docs/agy.md) for the
details, a custom `AITP_HOME` and the known limitations (telemetry can also
be turned off in agy's `/config`).

## Upgrading from 0.2.x

0.2.x ran one background service per environment. `aitp migrate` replaces
them with the one service of 0.3.0: it finds the old services of every
environment, stops and removes them, records the environments and starts
the new service. Environments that were running run again (each is down for
a few seconds); environments that were stopped are recorded as stopped
(`aitp --environment <id> start` when you want them). Ports, CAs and
Claude Code settings stay as they are. `aitp migrate` covers every
environment (it takes no `--environment`) and can be run again at any
time; it starts from what it finds.

- **With the one-line command** (recommended): it runs `aitp migrate` after
  `aitp init`. Nothing else to do. With `--no-start` / `-NoStart`,
  `--install-only` / `-InstallOnly` or `AITP_SKIP_START=1` it does not, and
  ends with `Next: aitp migrate`.
- **With `aitp update`:** the new program keeps the old services working
  as before; `aitp status`, `aitp claude`, `aitp codex` and `aitp ui`
  remind you to run `aitp migrate`. Run it yourself; until then several
  environments cannot be managed together. A 0.3.x `aitp update` refuses to
  install 0.4.0 or later before you have.
- **On Windows**, before the one-line command, close every terminal in
  which `aitp claude` runs (and `aitp logs`, `aitp ui`); see "Install".

**`aitp migrate` exits 0** when the one service runs and every environment
that should run confirmed it; otherwise **1**, with the reason and "Fix
this, then run `aitp migrate` again". If it reports that a port is in use
or that an old proxy cannot be stopped, end the process whose pid it
prints (`kill <pid>`; on Windows Task Manager or `taskkill /PID <pid>`),
then run `aitp migrate` again. An environment that was running before an
interrupted `aitp migrate` runs again after the next successful one (also
if you stopped it in between: stop it again afterwards).

**After the upgrade** `aitp update` restarts the whole service: every
environment is interrupted for a moment, and responses still streaming are
cut off.

### Going back to 0.2.x

There is no in-place downgrade. 0.3.x problems are fixed by a new version
(`aitp update`, or the one-line command again). If you have to go back, the
only way is to remove 0.3 completely and install 0.2.1:

1. Note your Gateway URLs and keys: uninstalling removes them with every
   environment's AITP data. Close Claude Code, Codex and every terminal
   running `aitp claude` or `aitp logs`.
2. Run `aitp uninstall` with the **0.3** program. It fails and names what
   is left if it could not remove everything (on Windows, for example, an
   `aitp logs` still running keeps the program file): close that and run it
   again. The program itself must be gone, because the 0.2.1 installer
   keeps an installed newer program.
3. Run the 0.2.1 one-line command with its download base pinned to
   v0.2.1. Without `--download-base` / `-DownloadBase`, even the 0.2.1
   installer installs the latest release, and aitp.lol serves the latest
   installer.

   ```sh
   curl -fsSL https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.sh | bash -s -- \
       --download-base https://github.com/2742zdz/AITP/releases/download/v0.2.1 \
       --base-url https://gateway.example.com --api-key '<api_key>'
   ```

   ```powershell
   powershell -c "irm https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.ps1 | iex; Install-Aitp -DownloadBase 'https://github.com/2742zdz/AITP/releases/download/v0.2.1' -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'"
   ```

4. Isolated environments: run `aitp init` again in each project (with its
   `CLAUDE_CONFIG_DIR` / `CODEX_HOME` set).

### Recovery commands

| Situation | Command |
| --- | --- |
| not migrated yet, a migration failed or was interrupted, old service definitions left over | `aitp migrate` |
| `aitp migrate` reports a port in use or an old proxy it cannot stop | end the printed pid (or the process holding that address), then `aitp migrate` |
| the service serves another AITP directory (`AITP_HOME`) | `AITP_HOME=<that directory> aitp --environment all stop`, or `aitp uninstall` with that `AITP_HOME` |
| the default environment is stopped | `aitp --environment default start` |
| an isolated environment is stopped | `aitp --environment <id> start` |
| an environment reports that another program uses its port | stop that program, then `aitp --environment <id> restart` |
| not confirmed (exit code 3) | `aitp --environment <id> status`, then what it says |
| an earlier `aitp init` of that environment did not finish | run that `aitp init` again in the project's directory |
| `aitp uninstall` did not finish | run `aitp uninstall` again |
| the service's files are from a newer version | `aitp update`, or the one-line command again |
| Windows, an update started by 0.2.x reports a failure | `aitp status` in a normal terminal, then what it says |
| back to 0.2.x | `aitp uninstall`, then the pinned 0.2.1 one-line command (above) |

Exit codes of the service commands (and of `init` / `init-codex` once
migrated): 0 done, 1 failed, 3 not confirmed (the change is saved, but the
service did not confirm it in time), 4 overridden (another command changed
the same environment meanwhile; check `aitp status`). `aitp migrate` exits
only 0 or 1.

## Updates and their signatures

`aitp update` downloads `aitp-manifest.json` and the program for your
platform from this repository's GitHub Releases. The manifest lists every
release asset with its size and SHA-256 and is signed with
[minisign](https://jedisct1.github.io/minisign/)'s legacy Ed25519 format
(`minisign -S -l`). The program accepts an update only if the manifest's
signature verifies with one of the two public keys built into it, and only
if the downloaded file matches the manifest.

| Key | Key id | Public key |
| --- | --- | --- |
| Release | `7B8244A1E282487E` | `RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A` |
| Recovery | `30D8EBD4CDEAE8F0` | `RWTw6OrN1OvYMNRnHzX9mhZugihDvcDXMqqpCGfKAIOxZwUnQU1sba/L` |

- The **release** key signs every release. Its private key is held only by
  the `Release` workflow, as a secret of the protected `release` environment
  (a required reviewer approves each publish run); it is not in this
  repository and no other job or pull request can read it.
- The **recovery** key's private key is kept offline by the maintainer. It
  signs by hand when the release key cannot be used (lost, or to be
  replaced), and lets a later version drop the release key.

Trade-off: whoever controls the maintainer's GitHub account (and so can
approve the `release` environment) can publish a release that installed
programs accept. This is accepted in exchange for releases without an
offline signing step; the recovery key stays out of reach of GitHub.

To check the keys yourself:

```sh
# the keys the program is built with (source of truth: src/bin/aitp/brand.rs)
python3 scripts/release_manifest.py keys --require-real

# a downloaded release, against one of the keys above
minisign -V -P RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A \
    -m aitp-manifest.json -x aitp-manifest.json.minisig
sha256sum aitp-*        # compare with the manifest
```

A key id is the 8 bytes that follow the 2-byte `Ed` algorithm tag in the
Base64-decoded public key, read as a little-endian number and shown in
hexadecimal (as minisign prints it).

## Building

The toolchain is pinned in `rust-toolchain.toml`.

```sh
cargo build --locked --release --bin aitp
cargo test --locked
```

`scripts/build-release.sh` builds the release program with the build
machine's directories remapped to neutral `/aitp/...` prefixes,
`scripts/check_release.py` checks its contents and `scripts/check_asset.py`
its format. Release programs are static Linux (musl) programs for x86_64 and
aarch64, macOS programs for x86_64 and arm64, and Windows programs for x86_64
and arm64.

## Releasing

Releases are built and signed by the `Release` workflow
(`.github/workflows/release.yml`). A pull request, or a run by hand on a
branch, builds a preview of the six programs and the unsigned manifest; it
never sees the signing key. The manifest also lists the two installers,
`setup.sh` and `setup.ps1`, published with each release exactly as they are
in `scripts/` of the tagged commit.

1. Set the version in `Cargo.toml` (and `Cargo.lock`) on `main`, then push the
   tag `vX.Y.Z` for that commit. The workflow builds and checks the six
   programs, writes `aitp-manifest.json` and uploads them to a **draft**
   release; the run's summary lists the files' SHA-256.
2. Publish: run the workflow on the tag with the confirmation
   `gh workflow run Release --ref vX.Y.Z -f publish_confirmation='publish vX.Y.Z'`
   and approve the `release` environment. The run checks the draft against
   the digests the tag run recorded and regenerates the manifest from the
   programs (byte for byte), then signs it with the release key
   (`scripts/sign_manifest.py`), uploads `aitp-manifest.json.minisig` to the
   draft, verifies the signature with the keys built into the program and
   publishes the release (immutable). It becomes the latest release (the one
   `aitp update` reads) only if its version is higher than the current
   latest; publishing an older version leaves the latest release as it is
   (the run's summary says so).

Do not change the draft, or which release is the latest, while the publish
run is running: it re-reads the draft right before publishing, but cannot
lock it. Publish runs of different tags run one at a time; while one runs, a
newer waiting one cancels an older waiting one (start that again).

**Signing with the recovery key instead** (the release key unavailable): if
the draft already holds `aitp-manifest.json.minisig`, the publish run does
not sign; it only verifies that signature with the built-in keys. On the
offline signing machine, download `aitp-manifest.json` from the draft,
compare its SHA-256 with the tag run's summary, and sign it:

```sh
minisign -S -l -s aitp-recovery.key -p aitp-recovery.pub -m aitp-manifest.json \
    -x aitp-manifest.json.minisig -t "aitp-manifest X.Y.Z sha256:<manifest sha256>"
minisign -V -p aitp-recovery.pub -m aitp-manifest.json
```

Upload only `aitp-manifest.json.minisig` to the draft
(`gh release upload vX.Y.Z aitp-manifest.json.minisig`, or edit the draft),
optionally check it with `python3 scripts/release_manifest.py verify
--manifest aitp-manifest.json --dist <directory with the release files>`,
then publish as in step 2.

A failed tag run leaves no release or only a draft; delete the draft before
building the tag again. A published release cannot be changed: fix a problem
with a new version.

## Security and compatibility

- Report security problems privately: see [SECURITY.md](SECURITY.md).
- Claude Code versions and systems verified with AITP:
  [docs/compatibility.md](docs/compatibility.md).

The site [aitp.lol](https://aitp.lol) is built with Astro from `site/`
(`npm ci && npm run build` there; output `site/dist`, Node 22.23.4 or newer).

## License

MIT, see [LICENSE](LICENSE).
