# Client compatibility / 客户端兼容性

Which Claude Code versions have been verified with AITP, on which systems
and with which kind of credential. A combination is marked verified only
after a real run (the real client program, not a mock), with the date of
that run; everything else is marked **未验证 / not verified**.

记录哪些 Claude Code 版本在哪些系统、哪种凭证下用 AITP 实际验证过。只有用真实客户端
（不是模拟程序）跑过一次才算验证过，并写上那次运行的日期；其余组合一律标为
**未验证**。

Auth method / 认证方式:

- **API key in settings** (0.1.x): `aitp init --base-url <url> --api-key <key>`
  (the one-line installer does this) writes the Gateway key into Claude
  Code's settings. / 0.1.x：`aitp init` 把 Gateway Key 写进 Claude Code 设置。
- **Local secret** (provider profiles, since 0.2.0): the same `aitp
  init` writes a random local secret into Claude Code's settings; the proxy
  replaces it with the provider's key (Bearer). / 0.2.0 起：设置里是本机
  密钥，代理换成服务商 Key（Bearer）。
- **x-api-key provider**, **official template** (setup-token): providers
  added with `aitp provider add`. / 用 `aitp provider add` 添加的服务商。

## Claude Code

| Claude Code | AITP | OS | Auth method | Last verified (UTC) | What was checked |
| --- | --- | --- | --- | --- | --- |
| 2.1.326 | 0.1.7 | Linux x86_64 | API key in settings | 2026-12-13 | `aitp init --base-url <relay> --api-key <key>` in a throwaway `HOME`/`CLAUDE_CONFIG_DIR`, then real requests through a local relay: a simple prompt, a multi-turn conversation with tools, MCP tools; the request bodies arrived unchanged |
| 2.1.347 | main `625b01e` (unreleased) | Linux x86_64 | Local secret; Bearer provider | 2026-12-14 | real `claude` sessions through AITP to Volcengine Ark coding plan (Anthropic-compatible) behind a logging relay: a switch between two providers while an answer streams (by `aitp profile use` and through the `aitp ui` page's API), the streaming answer finished from the first provider and the next turn and a new session went to the second; model mapping verified (every tier renamed, passthrough, strict refusal as a local 400 with no retry, `count_tokens` from `/context`, `--resume`, cancel, tools, two turns, SSE); `claude -p` after the 0.1.7 → new → 0.1.7 → new round trip (mock Gateway) |
| 2.1.347 | main `625b01e` (unreleased) | macOS 15.8 arm64 | Local secret; Bearer provider | 2026-12-14 | real `claude` (native program, no Node.js) through AITP to Volcengine Ark coding plan behind a logging relay: switch while streaming, by `aitp profile use` and through the `aitp ui` page's API; `claude -p` after the round trip (mock Gateway). Model mapping not checked on this system |
| 2.1.347 | main `625b01e` (unreleased) | Windows 11 x64 | Local secret; Bearer provider | 2026-12-14 | real `claude` (with Git Bash) through AITP to Volcengine Ark coding plan behind a logging relay: switch while streaming by `aitp profile use`; `claude -p` after the round trip (mock Gateway). The page and model mapping not checked on this system |
| 2.1.347 | main `ebb7754` (unreleased) | Linux x86_64 | Official template (setup-token), **simulated**; Bearer provider | 2026-12-14 | real `claude` session against a mock of the official API (synthetic `sk-ant-oat01-…` token; the mock behind the official provider's egress proxy, which terminates TLS for `api.anthropic.com` with a test CA trusted only by the AITP proxy): official → custom and custom → official while an answer streams (each finished from the provider it started on, the next turn went to the new one), the token sent as `Authorization: Bearer` with `oauth-2025-04-20` in `anthropic-beta`, the custom key only to the custom provider, raw `count_tokens` and `/v1/models` on official; a wrong token: the mock's 401 reached a raw request unchanged and Claude Code showed an error after about 2 s. Not the real API |
| 2.1.326 | main `df41bb5` (unreleased) | Linux x86_64 | Local secret | 2026-12-14 | real `claude -p` (one turn) through the background proxy (no system service) to the mock Gateway of `scripts/e2e`, in a throwaway `HOME`/`CLAUDE_CONFIG_DIR`; once after `aitp init`, once after rolling back to v0.1.7 (with 0.1.7 serving) and once after upgrading again. Nothing else (tools, `count_tokens`, cancel, a real Gateway) was checked with this version |

## Model mapping targets / 模型映射目标

A target is listed only after a real Claude Code session used it end to end
through AITP's mapping (tools, two turns, SSE; a single 200 answer does not
count) and `count_tokens` went through the mapping too; the notes say
whether that `count_tokens` came from Claude Code or from a raw request.

只有经过 AITP 映射、用真实 Claude Code 端到端跑通（工具、多轮、SSE）、并且
`count_tokens` 也经过映射的目标才列在这里；备注写明 `count_tokens` 来自 Claude
Code 还是直接请求。

| Gateway | Target model | Claude Code | AITP | OS | Last verified (UTC) | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| Volcengine Ark coding plan (Anthropic-compatible) | `glm-5-4-261123` | 2.1.347 | main `625b01e` | Linux x86_64 | 2026-12-14 | mapping verified; `count_tokens` from Claude Code `/context`; no thinking blocks returned |
| Volcengine Ark coding plan (Anthropic-compatible) | `doubao-seed-2-1-pro-260628` | 2.1.347 | main `625b01e` | Linux x86_64 | 2026-12-14 | mapping verified; `count_tokens` by a raw request through AITP; thinking blocks returned |

Everything else is **未验证 / not verified** with a real Claude Code:
Linux aarch64; macOS x86_64; Windows arm64; model mapping on macOS and
Windows; the `x-api-key` provider on every system; the official template
against the real API on every system (only simulated, on Linux).

What CI covers instead, on every pull request: the installers and the
program's tests on Linux x86_64, on macOS x86_64 and arm64, and on Windows
x64 (Windows PowerShell 5.1 and PowerShell 7). Windows arm64 and Linux
aarch64 programs are built and checked by the release workflow, not by
pull-request CI. None of this uses a real Claude Code.

除上表外，其他组合都**未验证**（没有用真实 Claude Code 跑过）：Linux aarch64；
macOS x86_64；Windows arm64；macOS 和 Windows 上的模型映射；所有系统上的
`x-api-key` 服务商；所有系统上对接真实官方 API 的官方模板（只在 Linux 上用模拟的
官方 API 跑过）。

CI 在每个 PR 上做的是：在 Linux x86_64、macOS x86_64 和 arm64、Windows x64
（Windows PowerShell 5.1 和 PowerShell 7）上运行安装程序和程序本身的测试。Windows
arm64 和 Linux aarch64 的程序由发布工作流构建和检查，不在 PR 的 CI 里。这些都不使用
真实的 Claude Code。

## agy (Google Antigravity CLI)

See [agy.md](agy.md). `aitp agy status` prints the version of the official
agy it found. / 用法见 [agy.md](agy.md)；`aitp agy status` 会显示找到的官方 agy
版本。

| agy | AITP | OS | Account | Last verified (UTC) | What was checked |
| --- | --- | --- | --- | --- | --- |
| 1.5.32 | main `3204370` (in 0.4.0) | Linux x86_64 | none (mock Google) | 2026-12-17 | offline run of `scripts/agy-offline-e2e` (real agy program, mock Google endpoints on a private Docker network): `aitp agy login --no-browser` (code exchange through AITP), the entry on `PATH`, a forced refresh through AITP, telemetry refused, the service started by the entry, logout, uninstall |
| 1.5.32 | main `3204370` (in 0.4.0) | macOS 15.8 arm64 | real Google account | 2026-12-17 | login, the entry, a forced refresh, telemetry refused, logout, uninstall |
| 1.5.32 | main `3204370` (in 0.4.0) | Windows 11 x64 | real Google account | 2026-12-17 | login, the entry, a forced refresh, telemetry refused, logout, uninstall; the user `PATH` byte for byte as before after the uninstall |

Other agy versions are **not verified**. When agy is updated, run
`scripts/agy-offline-e2e` (see its README) before adding a row; a refusal
such as `unknown_field` in `aitp agy status` means agy changed its refresh
request.

其他 agy 版本都**未验证**。agy 升级后，先按 `scripts/agy-offline-e2e` 的 README 跑
一遍离线联调再加行；`aitp agy status` 里出现 `unknown_field` 之类的拒绝，说明 agy
改了刷新请求的格式。

## Adding a row / 添加一行

Run the real client against AITP in a throwaway profile (for example
`CLAUDE_CONFIG_DIR` pointing to a temporary directory), note
`claude --version`, `aitp --version`, the OS and architecture, and what you
checked (start, a streamed reply, tools, `count_tokens`, cancel, a 401 with a
wrong key). Open a pull request with the row; do not include keys or
request contents.

用临时配置目录（例如把 `CLAUDE_CONFIG_DIR` 指向临时目录）让真实客户端经过 AITP 跑一
遍，记下 `claude --version`、`aitp --version`、系统和架构，以及检查了哪些项（启动、
流式回复、工具、`count_tokens`、取消、Key 错误时的 401）。提 PR 添加这一行，不要附
Key 或请求内容。
