# AITP 0.3.0 release notes (draft)

Draft for the 0.3.0 release; check every item against the final
implementation before publishing. Details: README, "Several environments"
and "Upgrading from 0.2.x".

中文在后面。

## What changes

- **One background service for all environments.** 0.2.x ran one service
  per environment (the default one and each `CLAUDE_CONFIG_DIR` /
  `CODEX_HOME` directory you ran `aitp init` with). 0.3.0 runs them all in
  one service. Each environment keeps its own port, local CA and Claude Code
  settings; a problem in one environment affects only that one.
- **Commands for several environments.** `start`, `stop`, `restart`,
  `status`, `logs` and `doctor` take `--environment
  all|default|claude|codex|<id>` (before the command); without it they act
  on every environment (or on the one `CLAUDE_CONFIG_DIR` / `CODEX_HOME`
  select). `aitp status` shows the service and each environment with its
  id. A stopped environment stays stopped until you start it again.
- **Management page.** After `aitp migrate`, `aitp ui` lists every
  environment, switches between them, starts and stops each one, and adds
  a brand-new Claude Code environment from a directory ("Add directory").
  Codex environments show their state, with start and stop.
- **`aitp migrate`** moves a 0.2.x installation to the one service. The
  one-line command runs it for you.

## Upgrading

- **One-line command** (recommended): installs, runs `aitp init`, then
  `aitp migrate`. If `aitp migrate` fails, setup says it is not complete and
  shows why; fix that and run `aitp migrate` (or the one-line command)
  again.
- **`aitp update`** from 0.2.x replaces only the program; the old services
  keep working. Run `aitp migrate` yourself afterwards. 0.4.0 will need it:
  a 0.3.x `aitp update` will not install 0.4.0 before you have migrated.
- `--no-start` / `-NoStart`, `--install-only` / `-InstallOnly` and
  `AITP_SKIP_START=1` do not migrate; they end with `Next: aitp migrate`.
- **Windows:** close every terminal running `aitp claude` (and `aitp logs`,
  `aitp ui`) before running the one-line command, otherwise setup lists
  their pids and fails without replacing anything. If setup fails after
  the program was replaced (`aitp init` or `aitp migrate`), the local
  proxies stay stopped until `aitp migrate` succeeds.
- `aitp migrate` exits 0 when the one service runs and every environment
  that should run confirmed it, otherwise 1 with the reason. If it reports
  a port in use or an old proxy it cannot stop, end the process whose pid
  it prints, then run `aitp migrate` again.
- Environments that were running run again after the migration; stopped
  ones stay stopped. Ports, CAs and Claude Code settings do not change.
- **`aitp update` restarts the whole service**: every environment is
  interrupted for a moment and streaming responses are cut off.
- Claude Code sessions opened in a project before its environment was added
  keep their old settings: restart them.
- **Going back to 0.2.x:** no in-place downgrade. Run `aitp uninstall` with
  0.3.0 (it removes the AITP data of every environment, including providers
  and keys; it must also remove the program, so close `aitp logs` first on
  Windows), then the 0.2.1 one-line command with `--download-base
  https://github.com/2742zdz/AITP/releases/download/v0.2.1` (PowerShell
  `-DownloadBase`); see the README for the full commands.

## Exit codes of the service commands

| Code | Meaning |
| --- | --- |
| 0 | done |
| 1 | failed (the reason and a command to fix it are printed) |
| 3 | not confirmed: saved, but the service did not confirm it in time; run `aitp --environment <id> status` |
| 4 | overridden: another command changed the same environment meanwhile; check `aitp status` |

## Known limitations

- All environments share one process. If it crashes, systemd (Linux) and
  launchd (macOS) start it again. On Windows and on Linux without systemd
  nothing does: `aitp claude` and `aitp codex` start it when it is not
  running, otherwise run `aitp start`.
- Windows: a background service started from an OpenSSH session ends with
  that session (as in 0.2.x); start it from a terminal on the desktop.
- A new environment's port, chosen at `aitp init`, can be taken by another
  program before the service listens on it; the environment then reports
  it (exit 1). Stop that program and run `aitp --environment <id> restart`.
- Linux and macOS: a `start` or `stop` run in another terminal during
  `aitp update` can leave the service in the other state; run
  `aitp --environment all restart` afterwards.
- Variables such as `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` apply to the
  whole service and come from where it was started; after changing them run
  `aitp --environment all restart`.
- "Add directory" on the management page supports Claude Code only, with a
  Gateway base URL and a Bearer key, and only a directory that has no
  environment yet; it refuses an existing (or unfinished) one with the
  terminal command that finishes it (`CLAUDE_CONFIG_DIR=<dir> aitp init`).
  Configure Codex environments with `aitp init-codex`.
- Commands that change an environment's configuration (`init`, `provider`,
  `profile`, `upstream-proxy`, `rotate-secret`) are still chosen by
  `CLAUDE_CONFIG_DIR` / `CODEX_HOME`, not by `--environment <id>`.

---

# AITP 0.3.0 发布说明（草稿）

## 变化

- **一个后台服务运行所有环境。** 0.2.x 为每个环境（默认环境，以及每个你运行过
  `aitp init` 的 `CLAUDE_CONFIG_DIR` / `CODEX_HOME` 目录）各运行一个服务；0.3.0 由
  一个服务运行全部环境。每个环境保留自己的端口、本地 CA 和 Claude Code 设置；某个环境
  出问题只影响它自己。
- **多环境命令。** `start`、`stop`、`restart`、`status`、`logs`、`doctor` 接受
  `--environment all|default|claude|codex|<id>`（写在命令前面）；不带时作用于所有
  环境（或 `CLAUDE_CONFIG_DIR` / `CODEX_HOME` 选中的那个）。`aitp status` 显示服务和每个环境及其 id。停止的环境会
  一直停着，直到你再启动它。
- **管理页。** 运行 `aitp migrate` 之后，`aitp ui` 列出所有环境，可以切换、逐个启动和
  停止，并用一个目录添加全新的 Claude Code 环境（“添加目录”）。Codex 环境显示状态，
  可以启动和停止。
- **`aitp migrate`** 把 0.2.x 的安装换成一个服务。一键命令会自动运行它。

## 升级注意

- **一键命令**（推荐）：安装、运行 `aitp init`，再运行 `aitp migrate`。`aitp migrate`
  失败时，安装程序会说明安装没有完成并显示原因；处理后重新运行 `aitp migrate`（或
  一键命令）。
- 从 0.2.x 用 **`aitp update`** 只替换程序，旧服务照常工作。之后请自己运行
  `aitp migrate`。0.4.0 需要它：迁移之前，0.3.x 的 `aitp update` 不会安装 0.4.0。
- `--no-start` / `-NoStart`、`--install-only` / `-InstallOnly` 和
  `AITP_SKIP_START=1` 不迁移，最后提示 `Next: aitp migrate`。
- **Windows：** 运行一键命令之前，关闭所有运行着 `aitp claude`（以及 `aitp logs`、
  `aitp ui`）的终端，否则安装程序会列出它们的 pid 并以失败结束，不替换任何东西。如果
  程序替换之后安装失败（`aitp init` 或 `aitp migrate`），本地代理会保持停止，直到
  `aitp migrate` 成功。
- `aitp migrate` 在一个服务已运行、且每个应该运行的环境都已确认时退出 0，否则退出 1
  并显示原因。它报告端口被占用或某个旧代理停不掉时，结束它显示的 pid 对应的进程，再
  运行 `aitp migrate`。
- 迁移后，原来在运行的环境会重新运行，停着的保持停止。端口、CA 和 Claude Code 设置
  不变。
- **`aitp update` 会重启整个服务**：所有环境都会短暂中断，正在流式返回的响应会被
  切断。
- 在项目的环境添加之前就已打开的 Claude Code 会话会继续用旧设置：请重新打开。
- **回退到 0.2.x：** 不支持原地降级。先用 0.3.0 运行 `aitp uninstall`（会删除每个
  环境的 AITP 数据，包括服务商和 Key；它还必须删掉程序本身，所以 Windows 上请先关掉
  `aitp logs`），再运行带 `--download-base
  https://github.com/2742zdz/AITP/releases/download/v0.2.1`（PowerShell 用
  `-DownloadBase`）的 0.2.1 一键命令；完整命令见 README。

## 服务类命令的退出码

| 退出码 | 含义 |
| --- | --- |
| 0 | 完成 |
| 1 | 失败（会显示原因和修复命令） |
| 3 | 未确认：已保存，但服务没有及时确认；运行 `aitp --environment <id> status` |
| 4 | 被覆盖：另一条命令同时改了同一个环境；用 `aitp status` 查看 |

## 已知限制

- 所有环境共用一个进程。它崩溃时，systemd（Linux）和 launchd（macOS）会重新拉起；
  Windows 和没有 systemd 的 Linux 不会：`aitp claude` 和 `aitp codex` 在服务没有运行
  时会启动它，否则请运行 `aitp start`。
- Windows：在 OpenSSH 会话里启动的后台服务会随会话结束（与 0.2.x 相同）；请在桌面上的
  终端里启动。
- 新环境在 `aitp init` 时选定的端口，可能在服务开始监听之前被别的程序占用；这个环境会
  报告这一点（退出码 1）。停掉那个程序，再运行 `aitp --environment <id> restart`。
- Linux 和 macOS：`aitp update` 期间在另一个终端运行的 `start` 或 `stop` 可能让服务停在
  相反的状态；之后运行 `aitp --environment all restart`。
- `HTTPS_PROXY`、`NO_PROXY`、`SSL_CERT_FILE` 这类变量对整个服务生效，取自启动服务的
  地方；改了之后运行 `aitp --environment all restart`。
- 管理页的“添加目录”只支持 Claude Code，使用 Gateway 地址和 Bearer Key，并且只接受还
  没有环境的目录；已有环境（包括没完成的）的目录会被拒绝，并给出在终端里完成它的命令
  （`CLAUDE_CONFIG_DIR=<目录> aitp init`）。Codex 环境用 `aitp init-codex` 配置。
- 修改环境配置的命令（`init`、`provider`、`profile`、`upstream-proxy`、
  `rotate-secret`）仍由 `CLAUDE_CONFIG_DIR` / `CODEX_HOME` 选择环境，不接受
  `--environment <id>`。
