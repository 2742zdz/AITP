# agy (Google Antigravity CLI) through AITP / 通过 AITP 使用 agy

AITP can hold agy's Google sign-in for you. agy signs in through AITP and
only ever stores a placeholder; AITP keeps the real Google refresh token in
its own data directory and refreshes agy's access tokens when agy asks.
Everything else agy sends goes to Google directly through AITP's local
port (telemetry is refused).

AITP 可以替 agy 保管 Google 登录。agy 经 AITP 登录后只保存一个占位值；真实的
Google refresh token 留在 AITP 自己的数据目录里，agy 需要新 access token 时由
AITP 代为刷新。agy 的其他请求经 AITP 的本机端口直达 Google（遥测被拒绝）。

## Use / 用法

Install the official agy first (its installer puts it in
`~/.local/bin/agy`), and set up AITP (`aitp init …`, the single background
service). Then:

先装好官方 agy（官方安装脚本放在 `~/.local/bin/agy`），并完成 AITP 设置
（`aitp init …`，单一后台服务）。然后：

```sh
aitp agy login               # opens the browser; add --no-browser to paste the code
aitp agy status              # entry, PATH, agy version, sign-in, listener, last refresh
agy                          # in a NEW terminal: runs through AITP
aitp agy -- -p "hello"       # the same without relying on PATH
aitp agy logout              # forget the sign-in
```

- `aitp agy login` turns on AITP's agy port, runs the official
  `agy login` with AITP's settings, and adopts the new sign-in only when
  agy saved exactly this login's placeholder (and its empty `-session`
  marker).
- agy waits at most 5 minutes for the authorization code (then
  `login timed out after 5m0s waiting for authorization code`): finish
  signing in in the browser, or paste the code with `--no-browser`, within
  5 minutes, or run the login again.
- The first `aitp agy login` (while AITP has no agy port yet) restarts the
  default environment's background service so that it binds the port:
  Claude Code or Codex requests running through AITP at that moment may be
  cut off. Later logins find the port and do not restart anything.
- A failed or cancelled login (agy exits with an error, Ctrl+C, no
  placeholder saved) is not adopted. AITP's previous credential stays, but
  agy may already have written this login's placeholder over its own file;
  `agy` then says the login did not finish. Run `aitp agy login` again (no
  `--replace` needed), or `aitp agy logout` to remove it.
- It also creates the `agy` entry (`<AITP home>/shims/agy`, a link to AITP;
  on Windows `agy.exe`, a copy of AITP with a checksum record) and puts
  that directory first on `PATH`: a marked block in `~/.bashrc` plus the
  first existing `~/.bash_profile`/`~/.bash_login`/`~/.profile` (bash),
  `${ZDOTDIR:-~}/.zshrc` (zsh) or an existing `~/.profile` (other shells);
  on Windows the front of the user `PATH`. The block puts the directory in
  front unless `PATH` already starts with it (also when it is further
  back); sourcing it again does not grow `PATH`. Running the login again
  changes nothing. A block you edited, damaged markers, a startup file that
  is a symbolic link or has Windows (CRLF) line endings are left alone and
  reported. An `agy` in the entry's place that AITP did not make (another
  program, a link elsewhere) is never replaced. Open a new terminal
  afterwards.
- `agy login` / `agy logout` through the entry are refused: use
  `aitp agy login` / `aitp agy logout`. `agy login --status` still works.
- If agy already holds its own Google sign-in, another AITP home's
  sign-in, or a token file AITP cannot check, `aitp agy login` refuses;
  `aitp agy login --replace` replaces it (that sign-in is not kept). A
  token file that is a link or not a regular file, or a `-session` marker
  that is a link, a directory or not empty, is never written through or
  replaced, also with `--replace`: move it away yourself.
- One `aitp agy login` / `aitp agy logout` (or `aitp uninstall`) at a time;
  another one fails at once.
- `aitp agy logout` forgets AITP's credential first (a refresh in flight is
  void) and then removes agy's token file only when it holds a placeholder
  of this AITP home (current, from a login that did not finish, or
  forgotten); the `-session` marker only while it is empty. If the removal
  fails, run it again. Nothing is revoked at Google.
- `aitp uninstall` removes AITP's credential, the entry (only one AITP
  made), the `PATH` blocks (only as written for this home; a line break
  AITP added before the block goes too, so the file is as before), the user
  `PATH` entry on Windows (only if AITP added it) and agy's token file only
  while it holds this home's placeholder; agy itself stays.
- `agy --version` and `agy --help` run without these checks (also before
  AITP is set up).
- `aitp agy status` also shows the official agy's version and the last
  token request AITP answered for this sign-in (when, success or the
  reason it failed, with what to do). `unknown_field` and similar reasons
  mean agy sent a refresh request AITP does not know, usually after an agy
  update: update AITP; the sign-in is kept.
- A shell startup file that did not exist and that AITP created for the
  block (for example `~/.zshrc`) is removed by the uninstall when nothing
  else is in it.

中文要点：

- `aitp agy login` 打开 AITP 的 agy 端口，用 AITP 的设置运行官方
  `agy login`；只有 agy 保存的正好是这次登录的占位值（以及空的 `-session`
  标记），才采用新登录。
- agy 最多等 5 分钟授权码（超时会显示
  `login timed out after 5m0s waiting for authorization code`）：请在 5 分钟内在
  浏览器里完成登录，或用 `--no-browser` 粘贴授权码；超时就重新运行登录。
- 第一次 `aitp agy login`（AITP 还没有 agy 端口时）会重启默认环境的后台服务以
  绑定该端口：此刻经 AITP 进行中的 Claude Code / Codex 长请求可能被中断。之后
  再登录时端口已在，不会重启。
- 登录失败或取消（agy 报错退出、Ctrl+C、没保存占位值）时不采用新登录。AITP
  原有的凭据还在，但 agy 可能已经用这次的占位值覆盖了它自己的文件；这时运行
  `agy` 会提示“登录未完成”。重新运行 `aitp agy login`（不需要 `--replace`），
  或用 `aitp agy logout` 删掉它。
- 同时创建 `agy` 入口（`<AITP 数据目录>/shims/agy`，指向 AITP 的符号链接；
  Windows 是 AITP 的副本 `agy.exe`，并记录其校验和），并把这个目录放到 `PATH`
  最前面：bash 写 `~/.bashrc` 和已存在的第一个
  `~/.bash_profile`/`~/.bash_login`/`~/.profile`，zsh 写 `${ZDOTDIR:-~}/.zshrc`，
  其他 shell 只写已存在的 `~/.profile`；Windows 放到用户 `PATH` 最前。这个块在
  `PATH` 不是以该目录开头时把它放到最前（即使它已经在后面）；重复 source 不会让
  `PATH` 变长。重复登录不会再改。被你改过的块、损坏的标记、符号链接形式或 Windows
  换行（CRLF）的配置文件都不动，只提示。入口位置上不是 AITP 创建的 `agy`（别的
  程序、指向别处的链接）一律不替换。改完请新开终端。
- 通过入口运行 `agy login` / `agy logout` 会被拒绝，请用 `aitp agy login` /
  `aitp agy logout`；`agy login --status` 照常可用。
- agy 已经有它自己的 Google 登录、另一个 AITP 数据目录的登录，或 token 文件
  无法核对时，`aitp agy login` 会拒绝；`aitp agy login --replace` 才会替换（原
  登录不保留）。token 文件是符号链接或不是普通文件，或 `-session` 是符号链接、
  目录或非空文件时，一律不经它写入、不替换（`--replace` 也不行），请自己移走。
- 同一时间只能有一个 `aitp agy login` / `aitp agy logout`（或 `aitp uninstall`），
  另一个会立即失败。
- `aitp agy logout` 先作废 AITP 的凭据（进行中的刷新作废），再删除 agy 的 token
  文件——仅当里面是本 AITP 数据目录的占位值（当前的、未完成登录的或已作废的）；
  `-session` 只在为空时删除。删除失败可以重试。不会去 Google 撤销。
- `aitp uninstall` 删除 AITP 的凭据、入口（仅 AITP 创建的）、`PATH` 标记块（仅
  本数据目录原样写入的块；AITP 为它补的换行也一并去掉，文件恢复原样）、Windows
  用户 `PATH` 项（仅 AITP 新增的），以及 agy 的 token 文件（仅当里面是本数据目录
  的占位值）；agy 本身保留。
- `agy --version`、`agy --help` 不做上述检查（AITP 还没设置时也能用）。
- `aitp agy status` 还会显示官方 agy 的版本，以及本次登录以来 AITP 最近一次处理的
  token 请求（时间、成功或失败原因及处理建议）。出现 `unknown_field` 之类的原因，
  说明 agy 发来了 AITP 不认识的刷新请求，通常是 agy 升级了：请更新 AITP，登录不会
  丢失。
- 原本不存在、由 AITP 为写入标记块而新建的 shell 配置文件（例如 `~/.zshrc`），卸载
  时如果里面没有别的内容，会被一并删除。

## PATH outside a terminal / 终端以外的 PATH

IDEs, cron, systemd units and other programs that do not read your shell's
startup files do not see the entry. Give them `PATH` explicitly
(`<AITP home>/shims` first), or run `aitp agy -- <arguments>`.

IDE、cron、systemd 等不读取 shell 启动文件的程序看不到入口。请显式给它们设置
`PATH`（`<AITP 数据目录>/shims` 放最前），或改用 `aitp agy -- <参数>`。

`aitp agy status` reports whether the first `agy` on the current `PATH` is
the entry. agy's own `agy install` may put its directory first again; the
status line tells you.

## Custom AITP home / 自定义 AITP_HOME

The agy commands always use the default environment of the program root:
`~/.aitp`, or `AITP_HOME` when set. `CLAUDE_CONFIG_DIR`/`CODEX_HOME` and
`--environment` do not apply (`--environment` is refused). The entry finds
its root from where it lives (`<root>/shims/agy`), so `agy` works without
`AITP_HOME` in the environment; a set `AITP_HOME` wins.

agy 命令总是使用程序根目录的默认环境：`~/.aitp`，设置了 `AITP_HOME` 时用它。
`CLAUDE_CONFIG_DIR`/`CODEX_HOME` 不影响它，`--environment` 会被拒绝。入口按自己
所在位置（`<根目录>/shims/agy`）找到根目录，所以不设 `AITP_HOME` 也能用；设置了
`AITP_HOME` 时以它为准。

## Known limitations / 已知限制

- Running the official agy around the entry (by its full path, or with a
  `PATH` without the entry) does not go through AITP: once its access token
  expires agy signs out. `aitp agy login` restores it.
- Token refreshes are sent by AITP (rustls), so their TLS fingerprint
  differs from agy's own (Go).
- Refreshing with agy's client identity on agy's behalf is a grey area of
  Google's terms; use it at your own discretion.
- AITP's local port speaks HTTP/1.1 to agy; agy falls back to it.
- agy's telemetry is refused on AITP's port. You can also turn it off in
  agy: `/config` → "Enable Telemetry".
- The one-at-a-time rule holds within one AITP home. Two AITP homes
  (different `AITP_HOME`) share agy's own files; their logins and logouts
  are not kept apart, so do not run them at the same time.
- Windows: the `agy.exe` entry is refreshed by `aitp agy login` and, after an
  update, the next time it runs. Windows puts the system `PATH` before the
  user `PATH`, so an `agy` on the system `PATH` runs instead of the entry;
  `aitp agy status` shows which `agy` runs.

- 绕开入口运行官方 agy（用完整路径，或 `PATH` 里没有入口）不经过 AITP：
  access token 过期后 agy 会退出登录，用 `aitp agy login` 恢复。
- 刷新请求由 AITP（rustls）发出，TLS 指纹和 agy（Go）不同。
- 用 agy 的客户端身份代为刷新，是否符合 Google 条款属于灰色地带，请自行判断。
- AITP 本机端口对 agy 只支持 HTTP/1.1，agy 会自动退回。
- agy 的遥测在 AITP 端口上被拒绝；也可以在 agy 里关闭：`/config` →
  "Enable Telemetry"。
- “同一时间只能有一个”只在同一个 AITP 数据目录内成立。两个 AITP 数据目录（不同的
  `AITP_HOME`）共用 agy 自己的文件，它们的登录、退出不互斥，请不要同时运行。
- Windows：`agy.exe` 入口由 `aitp agy login` 刷新，更新后会在下次运行时刷新。
  Windows 把系统 `PATH` 放在用户 `PATH` 前面，所以系统 `PATH` 里的 `agy` 会先于
  入口运行；用 `aitp agy status` 查看实际运行的是哪个 `agy`。
