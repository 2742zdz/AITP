# Client compatibility / 客户端兼容性

Which Claude Code versions have been verified with AITP, on which systems
and with which kind of credential. A row is added only after a real run
(the real client program, not a mock), with the date of that run.
Unverified combinations are left out rather than guessed.

记录哪些 Claude Code 版本在哪些系统、哪种凭证下用 AITP 实际验证过。只有用真实客户端
（不是模拟程序）跑过一次才加一行，并写上那次运行的日期。没验证过的组合不写，也不猜。

Auth mode / 认证方式:

- **API key**: a Gateway API key given to `aitp init --base-url <url> --api-key <key>`
  (the one-line installer does this). / 交给 `aitp init` 的 Gateway API Key（一键
  安装就是这种）。

## Claude Code

| Claude Code | AITP | OS | Auth mode | Last verified (UTC) | What was checked |
| --- | --- | --- | --- | --- | --- |
| 2.1.326 | 0.1.7 | Linux x86_64 | API key | 2026-12-13 | `aitp init --base-url <relay> --api-key <key>` in a throwaway `HOME`/`CLAUDE_CONFIG_DIR`, then real requests through a local relay: a simple prompt, a multi-turn conversation with tools, MCP tools; the request bodies arrived unchanged |
| | | macOS | | | not yet recorded |
| | | Windows | | | not yet recorded |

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
