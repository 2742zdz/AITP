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
- **Local secret** (provider profiles, added after 0.1.7): the same `aitp
  init` writes a random local secret into Claude Code's settings; the proxy
  replaces it with the provider's key (Bearer). / 0.1.7 之后：设置里是本机
  密钥，代理换成服务商 Key（Bearer）。
- **x-api-key provider**, **official template** (setup-token): providers
  added with `aitp provider add`. / 用 `aitp provider add` 添加的服务商。

## Claude Code

| Claude Code | AITP | OS | Auth method | Last verified (UTC) | What was checked |
| --- | --- | --- | --- | --- | --- |
| 2.1.326 | 0.1.7 | Linux x86_64 | API key in settings | 2026-12-13 | `aitp init --base-url <relay> --api-key <key>` in a throwaway `HOME`/`CLAUDE_CONFIG_DIR`, then real requests through a local relay: a simple prompt, a multi-turn conversation with tools, MCP tools; the request bodies arrived unchanged |
| 2.1.326 | main `df41bb5` (unreleased) | Linux x86_64 | Local secret | 2026-12-14 | `aitp init` against the mock Gateway of `scripts/e2e` in a throwaway `HOME`/`CLAUDE_CONFIG_DIR` (background proxy, no system service): one `claude -p` turn answered through the proxy with the provider key; the same after rolling back to v0.1.7 (README, "Going back to 0.1.x") and upgrading again |
| any | any | Linux x86_64 | x-api-key provider, official template | 未验证 / not verified | |
| any | any | Linux aarch64 | any | 未验证 / not verified | |
| any | any | macOS x86_64, arm64 | any | 未验证 / not verified | CI only (see below) |
| any | any | Windows x64 | any | 未验证 / not verified | CI only (see below) |
| any | any | Windows arm64 | any | 未验证 / not verified | release build only |

macOS and Windows: the installers and the program are tested by CI on
every pull request (macOS x86_64 and arm64; Windows PowerShell 5.1 and
PowerShell 7), but no run with a real Claude Code is recorded here yet.

macOS 与 Windows：每个 PR 的 CI 都会测试安装程序和程序本身（macOS x86_64 / arm64；
Windows PowerShell 5.1 和 PowerShell 7），但这里还没有记录用真实 Claude Code 跑过的
结果。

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
