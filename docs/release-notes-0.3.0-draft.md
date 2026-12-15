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
  `status`, `logs` and `doctor` take `--environment all|default|<id>`;
  without it they act on every environment (or on the one
  `CLAUDE_CONFIG_DIR` / `CODEX_HOME` select). `aitp status` shows the
  service and each environment with its id. A stopped environment stays
  stopped until you start it again.
- **Management page.** `aitp ui` switches between environments and adds a
  new Claude Code environment from a directory ("Add directory"). Codex
  environments show their state, with start and stop.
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
- `--no-start` / `-NoStart` and `--install-only` / `-InstallOnly` do not
  migrate; they end with `Next: aitp migrate`.
- **Windows:** close every terminal running `aitp claude` (and `aitp logs`,
  `aitp ui`) before running the one-line command, otherwise setup lists
  their pids and stops without changing anything.
- If `aitp migrate` reports a port in use or an old proxy it cannot stop,
  end the process whose pid it prints, then run `aitp migrate` again.
- Environments that were running run again after the migration; stopped
  ones stay stopped. Ports, CAs and Claude Code settings do not change.
- **`aitp update` restarts the whole service**: every environment is
  interrupted for a moment (TODO: measured duration) and streaming responses
  are cut off.
- Claude Code sessions opened in a project before its environment was added
  keep their old settings: restart them.
- **Going back to 0.2.x:** no in-place downgrade. Run `aitp uninstall` with
  0.3.0 (it removes the AITP data of every environment, including providers
  and keys), then the 0.2.1 one-line command with `--download-base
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

- All environments share one process: if it crashes, every environment
  stops until it is started again.
- macOS (launchd) and Linux with systemd start the service again on their
  own (TODO: check against the final service definitions). On Windows
  and on Linux without systemd nothing restarts it
  automatically; `aitp claude` and `aitp codex` check it each time and
  start it when it is not running, otherwise run `aitp start`.
- Variables such as `HTTPS_PROXY`, `NO_PROXY`, `SSL_CERT_FILE` apply to the
  whole service and come from where it was started; after changing them run
  `aitp --environment all restart`.
- "Add directory" on the management page supports Claude Code only, with a
  Gateway base URL and a Bearer key. Configure Codex environments with
  `aitp init-codex`.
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
  `--environment all|default|<id>`；不带时作用于所有环境（或 `CLAUDE_CONFIG_DIR` /
  `CODEX_HOME` 选中的那个）。`aitp status` 显示服务和每个环境及其 id。停止的环境会
  一直停着，直到你再启动它。
- **管理页。** `aitp ui` 可以切换环境，并用一个目录添加新的 Claude Code 环境（“添加
  目录”）。Codex 环境显示状态，可以启动和停止。
- **`aitp migrate`** 把 0.2.x 的安装换成一个服务。一键命令会自动运行它。

## 升级注意

- **一键命令**（推荐）：安装、运行 `aitp init`，再运行 `aitp migrate`。`aitp migrate`
  失败时，安装程序会说明安装没有完成并显示原因；处理后重新运行 `aitp migrate`（或
  一键命令）。
- 从 0.2.x 用 **`aitp update`** 只替换程序，旧服务照常工作。之后请自己运行
  `aitp migrate`。0.4.0 需要它：迁移之前，0.3.x 的 `aitp update` 不会安装 0.4.0。
- `--no-start` / `-NoStart` 和 `--install-only` / `-InstallOnly` 不迁移，最后提示
  `Next: aitp migrate`。
- **Windows：** 运行一键命令之前，关闭所有运行着 `aitp claude`（以及 `aitp logs`、
  `aitp ui`）的终端，否则安装程序会列出它们的 pid 并停止，不做任何改动。
- `aitp migrate` 报告端口被占用或某个旧代理停不掉时，结束它显示的 pid 对应的进程，再
  运行 `aitp migrate`。
- 迁移后，原来在运行的环境会重新运行，停着的保持停止。端口、CA 和 Claude Code 设置
  不变。
- **`aitp update` 会重启整个服务**：所有环境都会短暂中断（TODO：实测时长），正在
  流式返回的响应会被切断。
- 在项目的环境添加之前就已打开的 Claude Code 会话会继续用旧设置：请重新打开。
- **回退到 0.2.x：** 不支持原地降级。先用 0.3.0 运行 `aitp uninstall`（会删除每个
  环境的 AITP 数据，包括服务商和 Key），再运行带 `--download-base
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

- 所有环境共用一个进程：它崩溃时，所有环境都会停止，直到再次启动。
- macOS（launchd）和有 systemd 的 Linux 会自动重新拉起服务（TODO：按最终服务定义核对）。Windows 和没有 systemd
  的 Linux 不会自动拉起；`aitp claude` 和 `aitp codex` 每次都会检查，服务没有运行时
  会启动它，否则请运行 `aitp start`。
- `HTTPS_PROXY`、`NO_PROXY`、`SSL_CERT_FILE` 这类变量对整个服务生效，取自启动服务的
  地方；改了之后运行 `aitp --environment all restart`。
- 管理页的“添加目录”只支持 Claude Code，使用 Gateway 地址和 Bearer Key。Codex 环境
  用 `aitp init-codex` 配置。
- 修改环境配置的命令（`init`、`provider`、`profile`、`upstream-proxy`、
  `rotate-secret`）仍由 `CLAUDE_CONFIG_DIR` / `CODEX_HOME` 选择环境，不接受
  `--environment <id>`。
