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
aitp agy status              # entry, PATH, sign-in and listener state
agy                          # in a NEW terminal: runs through AITP
aitp agy -- -p "hello"       # the same without relying on PATH
aitp agy logout              # forget the sign-in
```

- `aitp agy login` turns on AITP's agy port (the background service of the
  default environment restarts once to bind it), runs the official
  `agy login` with AITP's settings, and keeps the new sign-in only when agy
  saved exactly this login's placeholder. A failed or cancelled login keeps
  the previous sign-in.
- It also creates the `agy` entry (`<AITP home>/shims/agy`, a link to AITP;
  on Windows `agy.exe`, a copy of AITP) and puts that directory first on
  `PATH`: a marked block in `~/.bashrc` plus the first existing
  `~/.bash_profile`/`~/.bash_login`/`~/.profile` (bash), `${ZDOTDIR:-~}/.zshrc`
  (zsh) or an existing `~/.profile` (other shells); on Windows the user
  `PATH`. Running it again changes nothing. A block you edited, damaged
  markers or a startup file that is a symbolic link are left alone and
  reported. Open a new terminal afterwards.
- `agy login` / `agy logout` through the entry are refused: use
  `aitp agy login` / `aitp agy logout`. `agy login --status` still works.
- If agy already holds its own Google sign-in, another AITP home's
  sign-in, or a token file AITP cannot check, `aitp agy login` refuses;
  `aitp agy login --replace` replaces it (that sign-in is not kept). A
  token file that is a link or not a regular file is never written
  through. A failed or cancelled login closes its login window.
- `aitp agy logout` forgets AITP's credential first and removes agy's token
  file only when it holds a placeholder this AITP home recorded. Nothing is
  revoked at Google.
- `aitp uninstall` removes AITP's credential, the entry (only one AITP
  made), the `PATH` blocks (only as written for this home), the user `PATH`
  entry on Windows (only if AITP added it) and agy's token file only while
  it holds this home's placeholder; agy itself stays.
- `agy --version` and `agy --help` run without these checks.

中文要点：

- `aitp agy login` 打开 AITP 的 agy 端口（默认环境的后台服务为绑定端口会重启
  一次），用 AITP 的设置运行官方 `agy login`；只有 agy 保存的正好是这次登录的
  占位值，才采用新登录。登录失败或取消时，旧登录不变。
- 同时创建 `agy` 入口（`<AITP 数据目录>/shims/agy`，指向 AITP 的符号链接；
  Windows 是 AITP 的副本 `agy.exe`），并把这个目录放到 `PATH` 最前面：bash 写
  `~/.bashrc` 和已存在的第一个 `~/.bash_profile`/`~/.bash_login`/`~/.profile`，
  zsh 写 `${ZDOTDIR:-~}/.zshrc`，其他 shell 只写已存在的 `~/.profile`；Windows 改
  用户 `PATH`。重复执行不会再改。被你改过的块、损坏的标记、符号链接形式的配置
  文件都不动，只提示。改完请新开终端。
- 通过入口运行 `agy login` / `agy logout` 会被拒绝，请用 `aitp agy login` /
  `aitp agy logout`；`agy login --status` 照常可用。
- agy 已经有它自己的 Google 登录、另一个 AITP 数据目录的登录，或 token 文件
  无法核对时，`aitp agy login` 会拒绝；`aitp agy login --replace` 才会替换（原
  登录不保留）。token 文件是符号链接或不是普通文件时，一律不经它写入。登录失败
  或取消时会关闭这次的登录窗口。
- `aitp agy logout` 先作废 AITP 的凭据，再删除 agy 的 token 文件——仅当里面是
  本 AITP 数据目录记录过的占位值。不会去 Google 撤销。
- `aitp uninstall` 删除 AITP 的凭据、入口（仅 AITP 创建的）、`PATH` 标记块（仅
  本数据目录原样写入的块）、Windows 用户 `PATH` 项（仅 AITP 新增的），以及 agy
  的 token 文件（仅当里面是本数据目录的占位值）；agy 本身保留。
- `agy --version`、`agy --help` 不做上述检查。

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
- Windows：`agy.exe` 入口由 `aitp agy login` 刷新，更新后会在下次运行时刷新。
  Windows 把系统 `PATH` 放在用户 `PATH` 前面，所以系统 `PATH` 里的 `agy` 会先于
  入口运行；用 `aitp agy status` 查看实际运行的是哪个 `agy`。
