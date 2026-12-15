# Security policy

中文说明在后半部分。

## Reporting a vulnerability

Please report security problems privately through GitHub Security
Advisories: <https://github.com/2742zdz/AITP/security/advisories/new>
(the repository's **Security** tab, "Report a vulnerability"). Do not open a
public issue, pull request or discussion for a vulnerability.

Useful in a report: the AITP version (`aitp --version`), the operating
system, what an attacker needs (local user, network position, a malicious
Gateway, a crafted link), and the steps to reproduce. Leave out real API
keys, tokens and private request contents.

AITP is maintained by one person. Reports are handled on a **best-effort**
basis: there is no guaranteed response or fix time. A confirmed problem is
fixed in a new release, and the advisory is published when the release is
out.

## Supported versions

Only the **latest release** is supported. Fixes are not backported. There
are two ways to update, and they check different things:

- `aitp update` verifies the release manifest's minisign signature with the
  keys built into the program, then checks the download against the manifest.
- Running the one-line installer again checks the program's size and SHA-256
  against the manifest it fetched over HTTPS from GitHub, but does not verify
  the manifest's signature itself.

## Where AITP keeps keys

AITP stores keys unencrypted in files in your user profile. Since provider
profiles (since 0.2.0), what AITP writes and what it checks on reading
differ by file:

- **Writing.** The files in the table, except the CA key, are written as
  private files: on macOS and Linux mode 0600, through a new file and an
  atomic rename; on Windows with a protected ACL that grants only your
  account (Windows 10 version 1709 or later; older Windows is refused).
- **Reading the provider store files** (`providers.json`, its journal and
  `providers.applied.json`): AITP checks that the file belongs to you and
  is not a link, and removes access for others with a warning. The store
  directory (`~/.aitp`) must belong to you; write access for others is
  removed with a warning.
- **Reading `config.json` and Claude Code's `settings.json`:** AITP checks
  only that the file belongs to you; it does not change its permissions
  (the next write replaces the file with a private one). A file written by
  0.1.x or by you keeps its permissions until then.
- **The CA private key** never gets the private ACL: mode 0600 on macOS and
  Linux; on Windows it gets the permissions its folder passes on.

| File (defaults) | Holds |
| --- | --- |
| `~/.aitp/providers.json` | every Claude Code provider key, proxy credentials of a provider's fixed egress, the local secret, and SHA-256 digests (not copies) of keys that sessions opened before an upgrade may still send |
| `~/.aitp/config.json` | the selected Claude Code provider's URL and key (the copy 0.1.x reads), the Codex key if Codex is set up, and the `aitp upstream-proxy` setting (with its credentials) |
| `~/.aitp/config.json.bak-<time>` | earlier `config.json`, made by `aitp init` |
| `~/.aitp/providers.journal.json` | while a change is being saved (or after one was interrupted): the next `config.json`, so possibly keys |
| `~/.aitp/providers.json.corrupt-<time>`, `providers.journal.json.corrupt-<time>` | a store or journal AITP could not use, set aside |
| `~/.aitp/providers.applied.json` | ids and digests of what the proxy applied; no key |
| `~/.claude/settings.json` (`$CLAUDE_CONFIG_DIR`) | the local secret as `CLAUDE_CODE_OAUTH_TOKEN`; no provider key |
| `settings.json.bak-<time>` | earlier settings. The backup made when the new version first writes the local secret (its first `init`, or the first proxy start after an upgrade) holds the **old provider key**; backups made by 0.1.x hold keys too and keep the permissions they were written with |
| `~/.claude/aitp-ca.key` (the `ca_key_path` in `config.json`) | the local CA's private key (see above) |

With 0.1.x, the key is in `config.json` and in the `env` section of Claude
Code's `settings.json` (mode 0600 on macOS and Linux).

## What the local secret protects

`aitp init` writes a random local secret (`aitp-local-…`) into Claude Code's
settings instead of a provider key. The local proxy listens only on this
machine's loopback address. On its Claude Code entry it accepts a request
only with that secret (forwarded with the selected provider's key) or with
a key that has a legacy grant (an old provider key that sessions opened
before the upgrade still send; forwarded to the provider it belongs to).
This is about Claude Code: Codex and Claude Desktop use their own
credentials on the proxy.

- It keeps provider keys out of Claude Code's current `settings.json`: a
  copy of that one file (a screenshot) does not reveal a key. A synced or
  shared configuration directory still does if it holds the
  `settings.json.bak-<time>` backups from the upgrade or from 0.1.x.
- It is useless off this machine: no Gateway accepts it, and only the
  loopback proxy turns it into a key.
- Without it (or a granted old key), Claude Code requests are refused
  (401) instead of being forwarded with the stored key, so programs and
  other accounts that know neither cannot use your Claude Code providers
  through the proxy. 0.1.x forwarded such requests with the stored key.
- It does not protect against programs running as your user: they can read
  `providers.json` (and `config.json`) directly. Another account on the
  same machine that obtains the secret can use the proxy, because loopback
  is shared between accounts.
- Requests that carry several credentials (more than one `Authorization`
  or `x-api-key` header, or both kinds), an `Authorization` that is not a
  Bearer token, or another local proxy program's local secret (exactly
  `<name>-local-` followed by 43 base64url characters) are refused (401)
  and never forwarded. This holds in every distribution of the proxy,
  also before provider profiles are enabled; a distribution without
  provider profiles also refuses its own local-secret shape. A local secret of any
  program, this one included, is refused as a provider or route key when
  it is entered, migrated or imported. One saved by an earlier version is
  never sent: requests to that provider or route are refused (503) and
  `aitp doctor` names it, while the other providers and routes keep
  working.
- These rules cover the API requests the proxy manages and their
  credential headers. Plain HTTP requests to other hosts and CONNECT
  tunnels to other hosts are relayed unchanged; the proxy does not read
  them.
- `aitp rotate-secret` replaces only the local secret: in `providers.json`
  and in `CLAUDE_CODE_OAUTH_TOKEN` of the Claude Code settings this proxy
  manages, and there only over exactly the secret it replaces. It refuses
  (exit 2, the secret unchanged) when those settings hold another token,
  point elsewhere or are managed by another program; opening the store may
  still finish an earlier interrupted operation, as every command that
  writes it does.
  - Until the running proxy has applied the new store, the old secret is
    still the current one. From the moment it applies it, the proxy accepts
    the old secret for 30 more seconds so open Claude Code sessions can
    re-read their settings (only a rotation gets this; `--adopt-restored`
    and `init` do not; a switch or an import saved right after the rotation
    keeps it).
  - After a suspected leak: run `aitp rotate-secret`, wait for `代理已生效`
    (applied), then `aitp stop` and `aitp start`. Only then does the old
    secret stop working at once.
  - Exit codes for scripts: 0 rotated (applied by the running proxy, or the
    proxy is not running); 2 refused, the secret is unchanged; 3 not
    finished: the new secret is saved but the settings were not updated
    (run `aitp rotate-secret` again, or `aitp init …`), the running proxy
    did not confirm it within 8 s (or already applies a later change), or
    another interrupted operation is pending (then nothing was rotated by
    this run); 1 any other error, an unreadable `config.json` included.
  - A rotation whose settings write did not happen (exit 3) is not
    recorded anywhere but in the store: while the settings still hold the
    replaced secret, `aitp rotate-secret` again only finishes that write
    (under the same checks that the settings point at this proxy; never a
    second rotation), and `aitp init …` repairs it by writing the settings
    as it always does. If no running proxy ever confirmed the store, that
    state looks like a replaced store and both refuse; `aitp profile use
    <name> --adopt-restored` repairs it (it issues a secret and writes it
    to the settings).
- Limit of the restore check: restoring `providers.json`,
  `providers.applied.json` and Claude Code's `settings.json` together from
  one backup is self-consistent and is accepted; the local secret, the
  grants and the provider keys are then the ones that backup held. An old
  secret or key can come back this way, which is one more reason to revoke
  a leaked key where it was issued.

## The local management page (`aitp ui`, since 0.2.0)

`aitp ui` runs its own short-lived process that serves the page on
`127.0.0.1` at a random port; the background proxy gets no management
listener. The process ends on Ctrl-C, after 30 minutes without an action
on the page, or when its one-time code expires unused (10 minutes).

- **Login:** a one-time code (80 random bits) is handed to the browser
  through a file only your user can read (a new 0700 / owner-only
  directory in the AITP state directory, used only when no other user can
  rename or replace any directory on its path; on macOS the launch
  directory and file must also carry no access-list entry that allows
  anyone else anything, while the directories above may grant others read
  or search but not write, delete or permission changes), or typed from the
  terminal. The page exchanges it once for a session kept only in the
  page's memory; reloading the page or losing the connection ends it (run
  `aitp ui` again).
- **Requests:** only `Host: 127.0.0.1:<port>` exactly, the page's own
  `Origin` on every write, a JSON body, and the session header; no CORS
  headers are ever sent. Provider keys and proxy passwords are encrypted
  in the browser before they are sent, with a key the page receives once
  at login and never sends back (a program that later takes over the port
  sees only ciphertext), and are never shown again (only the last four
  characters). The code itself is never sent: the page first checks a
  signature over its own random nonce and a short-lived challenge against
  the process's public key (ECDSA P-256, generated at start and embedded
  in every copy of the page), then proves the code with an HMAC bound to
  that challenge, and it accepts a session only with a signature over the
  exchange; the page's script and stylesheet are pinned by Subresource
  Integrity. A program that takes the port after `aitp ui` exits, even
  between those two steps, never receives a code typed into a page left
  open.
- **Repair mode:** the page reads its configuration by path. When another
  user could change the state directory, its files or any directory on
  the way to them, the page refuses every change and only shows how to
  fix it (by hand when the path cannot be put into a command safely); it
  never changes a permission itself.
- **Covered:** other ordinary users of the computer and web pages. They
  can open a TCP connection to the port and load the page's static files,
  and nothing more: no code, no data, no writes, no test request with a
  stored key.
- **Not covered:** browser extensions with access to the page, other
  processes of your own account, administrators, and a program that takes
  the same address before `aitp ui` starts. SSH or WSL port forwards to
  the page are unsupported; a valid code is still required.
- "Test connection" and "fetch the model list" run from the `aitp ui`
  process with its own environment; the result can differ from the
  background proxy's egress.

## If your API key may have leaked

Revoking the key at the Gateway matters most: AITP cannot revoke a key, and
copies of it may be in backups. If you think a key was exposed (a shared
machine, a backup, a screenshot of a command line):

1. Revoke or rotate the key **at your Gateway**; only the service that
   issued it can.
2. Configure the new key:
   - for the provider the one-line setup or `aitp init` created: run the
     setup again, or `aitp init --base-url <same url> --api-key <new key>`;
     it updates that provider's key and switches to it;
   - for a provider added with `aitp provider add`: add one with the new
     key and `--use` (another `--name`, `--api-key-stdin` keeps it out of
     your shell history), then `aitp provider rm <old name>`;
   - with Codex: `aitp init-codex --base-url <url> --api-key <new key>`.
   A changed or removed key also ends the acceptance of that old key from
   sessions opened before an upgrade, once the proxy applies the change.
3. A key typed on a command line may also be in your shell history; delete
   it there. The installer asks for the key without echo if you leave
   `--api-key` / `-ApiKey` out.
4. Delete old copies that may hold the key: `settings.json.bak-<time>`
   (including the ones made at the upgrade, which hold the key from before
   the local secret), `config.json.bak-<time>`,
   `providers.json.corrupt-<time>`, `providers.journal.json.corrupt-<time>`,
   and your own backups of `~/.aitp` and of Claude Code's configuration
   directory.

## Removing AITP and its local CA

```sh
aitp uninstall --dry-run   # list what would be removed, change nothing
aitp uninstall             # remove it (add --yes without a terminal)
```

`aitp uninstall` removes the services, the client settings it wrote, its
data (including the stored API key), the program, and the local CA it
generated together with the certificate trust it added (for example the
Windows CurrentUser root store entry from `--trust-vscode-ca`). Its limits:

- In client settings it removes values equal to what AITP wrote, but some
  things go as a whole: the AITP-managed block in Codex's `.env` (including
  lines you added inside the block) and the separate environment
  directories AITP recognizes (whole directory trees).
- Backups AITP made (`settings.json.bak-<time>` and similar) are kept; they
  may hold old settings or keys. Uninstall lists them at the end.
- On Linux without `certutil`, trust entries in the NSS certificate
  database (used by browsers) are not cleaned up.

Run `--dry-run` first, then read the "kept / needs your attention" list
and the backups list in the output, and delete what you no longer need.
Afterwards, revoke the key at your Gateway if you no longer use it.

The local CA is generated per installation, with the name `AITP local
installation CA <8 hex digits>`; its files are `ca_cert_path` and
`ca_key_path` in `~/.aitp/config.json` (by default `aitp-ca.crt` and
`aitp-ca.key` in `~/.claude`). Whoever has its private key can impersonate
any HTTPS site to programs that trust it. Claude Code trusts it through
`NODE_EXTRA_CA_CERTS` in its own settings. Other trust stores get it only
through Codex, Desktop or an opt-in:

- Linux `aitp init-codex` with `certutil`: the NSS database `~/.pki/nssdb`;
- Linux Claude Desktop (`aitp desktop claude`): `desktop/claude/home/.pki/nssdb`
  and the bundle `desktop/claude/state/ca-bundle.pem`, under the AITP
  configuration directory (`~/.aitp` by default);
- Codex Desktop: `desktop/home/.pki/nssdb` under the same directory;
- Windows `--trust-vscode-ca`: Current User > Trusted Root Certification
  Authorities.

If `aitp uninstall` cannot run, remove it by hand, trust first:

1. Note the SHA-256 fingerprint of the current certificate and of every
   backup copy (`aitp-ca.crt.bak-<time>`):
   `openssl x509 -in <file> -noout -fingerprint -sha256`.
2. In every store above that exists, remove the certificates with those
   fingerprints, and only those (another AITP installation has its own CA
   with another fingerprint): NSS with `certutil -d sql:<dir> -L` and
   `-D -n <nickname>`; Windows in `certmgr.msc`; delete the Desktop
   `ca-bundle.pem`.
3. Remove the `NODE_EXTRA_CA_CERTS` entry that points to it from Claude
   Code's `settings.json`.
4. Then delete the certificate and key files and their `.bak-<time>`
   copies.

## Release signing keys

`aitp update` accepts an update only if the release manifest verifies with
one of the two minisign keys built into the program (README, "Updates and
their signatures"); the one-line installer does not verify this signature. If the release key is lost or compromised, the maintainer
signs a release with the offline recovery key; that release can drop the
compromised key, and programs that have installed it no longer accept
releases signed with that key. The affected versions and the replacement
will be announced in a security advisory.

---

## 报告安全问题

请通过 GitHub Security Advisories 私下报告：
<https://github.com/2742zdz/AITP/security/advisories/new>（仓库的
**Security** 页，“Report a vulnerability”）。请不要用公开的 issue、PR 或讨论
报告漏洞。

报告里最好写明：AITP 版本（`aitp --version`）、操作系统、攻击者需要的条件（本机
用户、网络位置、恶意 Gateway、构造的链接等）和复现步骤。不要附上真实的 API Key、
令牌或请求内容。

AITP 由一个人维护，报告按**尽力而为**的方式处理，不承诺响应或修复时间。确认的问题
会在新版本中修复，发布后再公开安全公告。

## 支持的版本

只支持**最新发布版**，不向旧版本回移修复。两种更新方式核对的内容不同：

- `aitp update` 先用程序内置的密钥验证发布清单的 minisign 签名，再按清单核对下载的
  文件。
- 重新运行一键安装命令时，安装程序按通过 HTTPS 从 GitHub 取得的清单核对程序的大小和
  SHA-256，但自己不验证清单签名。

## AITP 把 Key 存在哪里

AITP 把 Key 不加密地保存在你用户目录下的文件里。从多服务商功能（0.2.0 起）
开始，AITP 写入时和读取时对不同文件的处理不同：

- **写入。** 下表中除 CA 私钥外的文件都写成私有文件：macOS 和 Linux 上权限为
  0600，先写新文件再原子重命名；Windows 上是只授权给你账户的受保护 ACL（需要
  Windows 10 1709 或更高版本，更旧的 Windows 会被拒绝）。
- **读取服务商存储文件**（`providers.json`、它的日志和 `providers.applied.json`）：
  检查文件属于你、不是链接，并去掉其他用户的访问权限、给出警告。存储目录
  （`~/.aitp`）必须属于你，其他用户的写权限会被去掉并给出警告。
- **读取 `config.json` 和 Claude Code 的 `settings.json`：** 只检查文件属于你，不
  修改权限（下次写入时会换成私有文件）。0.1.x 或你自己写的文件在那之前保持原来的
  权限。
- **CA 私钥**不使用私有 ACL：macOS 和 Linux 上权限为 0600；Windows 上沿用所在文件夹
  传下来的权限。

| 文件（默认位置） | 内容 |
| --- | --- |
| `~/.aitp/providers.json` | 所有 Claude Code 服务商的 Key、服务商固定出口代理的凭据、本机密钥，以及升级前已打开的会话可能还在发送的旧 Key 的 SHA-256 摘要（不是 Key 本身） |
| `~/.aitp/config.json` | 当前选中的 Claude Code 服务商的地址和 Key（供 0.1.x 读取的副本）、配置了 Codex 时的 Codex Key，以及 `aitp upstream-proxy` 的设置（含凭据） |
| `~/.aitp/config.json.bak-<时间>` | `aitp init` 留下的旧 `config.json` |
| `~/.aitp/providers.journal.json` | 保存改动的过程中（或改动被中断后）存在：下一版 `config.json`，所以可能含 Key |
| `~/.aitp/providers.json.corrupt-<时间>`、`providers.journal.json.corrupt-<时间>` | AITP 无法使用而移到一旁的存储或日志 |
| `~/.aitp/providers.applied.json` | 代理已应用内容的 ID 和摘要，不含 Key |
| `~/.claude/settings.json`（`$CLAUDE_CONFIG_DIR`） | 作为 `CLAUDE_CODE_OAUTH_TOKEN` 的本机密钥，不含服务商 Key |
| `settings.json.bak-<时间>` | 旧设置。新版本第一次写入本机密钥时（它的第一次 `init`，或升级后代理第一次启动）做的备份里是**旧的服务商 Key**；0.1.x 做的备份里也有 Key，权限保持写入时的设置 |
| `~/.claude/aitp-ca.key`（`config.json` 里的 `ca_key_path`） | 本地 CA 的私钥（见上文） |

0.1.x 把 Key 保存在 `config.json` 和 Claude Code `settings.json` 的 `env` 部分
（macOS 和 Linux 上权限为 0600）。

## 本机密钥能防什么

`aitp init` 在 Claude Code 的设置里写入一个随机的本机密钥（`aitp-local-…`），
而不是服务商的 Key。本地代理只监听本机回环地址。在 Claude Code 的入口上，它只接受
带这个密钥的请求（换成选中服务商的 Key 转发），或者带有旧授权（legacy grant）的
Key 的请求（升级前已打开的会话还在发送的旧服务商 Key，转发给它所属的服务商）。这里
只说 Claude Code：Codex 和 Claude Desktop 在代理上使用各自的凭据。

- 当前的 `settings.json` 里不再有服务商 Key：这一个文件的副本（截图）不会泄露 Key。
  同步或共享的配置目录如果包含升级时或 0.1.x 留下的 `settings.json.bak-<时间>`
  备份，仍然会泄露。
- 离开这台机器就没有用：没有 Gateway 接受它，只有本机回环上的代理会把它换成 Key。
- 不带它（也不带有授权的旧 Key）的 Claude Code 请求会被拒绝（401），而不是加上
  保存的 Key 转发，所以两者都不知道的程序和其他账户无法通过代理使用你的 Claude Code
  服务商。0.1.x 会用保存的 Key 转发这类请求。
- 它防不了以你的身份运行的程序：它们可以直接读取 `providers.json`（和
  `config.json`）。同一台机器上的其他账户如果拿到这个密钥，可以使用代理，因为回环
  地址是所有账户共用的。
- `aitp rotate-secret` 只更换本机密钥：`providers.json` 里的，以及本代理管理的
  Claude Code 设置里的 `CLAUDE_CODE_OAUTH_TOKEN`，而且只覆盖正要被换掉的那个密钥。
  设置里是别的值、指向别处或由其他程序管理时拒绝（退出码 2，密钥不变）；打开存储时
  仍可能先完成之前中断的操作（所有写存储的命令都会这样）。
  - 正在运行的代理应用新存储之前，旧密钥仍是当前密钥。从代理应用的那一刻起，旧密钥
    再被接受 30 秒，让已打开的 Claude Code 会话重新读取设置（只有更换密钥才有这段
    宽限，`--adopt-restored` 和 `init` 没有；紧接着保存的切换或导入不影响这段宽限）。
  - 怀疑密钥泄露时：运行 `aitp rotate-secret`，等到 `代理已生效`，再运行
    `aitp stop` 和 `aitp start`，旧密钥这时才立即失效。
  - 脚本可用的退出码：0 已更换（代理已生效，或代理未运行）；2 拒绝，密钥不变；3 没有
    完成：新密钥已保存但设置没有更新（再运行一次 `aitp rotate-secret`，或运行
    `aitp init …`），或正在运行的代理 8 秒内没有确认（或已在用之后的修改），或有另一个
    中断的操作待完成（这时本次没有更换）；1 其他错误，包括 `config.json` 无法读取。
  - 设置没有写成的更换（退出码 3）只记在存储里：只要设置里还是被换掉的那个密钥，再运行
    `aitp rotate-secret` 只会补完设置（同样检查设置指向本代理，不会再换一次），
    `aitp init …` 照常写设置，也能修好。如果从没有正在运行的代理确认过这个存储，这种
    状态看起来像被替换的存储，两者都会拒绝；运行
    `aitp profile use <名称> --adopt-restored` 可以修好（它发一个新密钥并写进设置）。
- 恢复检查的限制：把 `providers.json`、`providers.applied.json` 和 Claude Code 的
  `settings.json` 从同一份备份一起恢复，三者是一致的，会被接受；这时本机密钥、旧授权
  和服务商 Key 就是那份备份里的。旧的密钥或 Key 可能这样回来，这也是泄露的 Key 要到
  签发方撤销的原因之一。

## 本地管理页（`aitp ui`，0.2.0 起）

`aitp ui` 自己启动一个短时进程，在 `127.0.0.1` 的随机端口上提供页面；后台代理不增加
任何管理端口。按 Ctrl-C、页面 30 分钟没有操作、或一次性登录码 10 分钟内未使用时，进程
退出。

- **登录：** 一次性登录码（80 位随机数）通过只有当前用户能读的文件交给浏览器（AITP
  状态目录里新建的 0700 / 仅本人可访问的目录；只在路径上每一级目录都不能被其他用户改名
  或替换时使用；在 macOS 上，这个目录和文件还不能有允许其他任何人任何权限的访问控制项，
  上级目录可以允许其他人读取或进入，但不能允许写入、删除或修改权限），或在终端里看到后
  手动输入。页面用它换
  一次会话，会话只保存在页面内存里；刷新页面或连接断开后会话结束（重新运行 `aitp ui`）。
- **请求：** Host 必须正好是 `127.0.0.1:<端口>`，每个写操作必须带页面自己的
  `Origin`、JSON 请求体和会话头；从不返回 CORS 头。服务商 Key 和代理密码在浏览器里加密
  后才发送，密钥只在登录时交给页面一次、之后从不随请求发出（之后抢占这个端口的程序只能
  看到密文）；保存后不再显示（只显示后四位）。登录码本身从不发送：页面先用本进程的公钥
  （启动时生成的 ECDSA P-256，每份页面都带着）校验服务端对页面随机数和短时有效挑战的签名，
  再用绑定这个挑战的 HMAC 证明自己知道登录码；登录结果也必须带签名才被接受；页面的脚本
  和样式表用 Subresource Integrity 固定。`aitp ui` 退出后占用这个端口的程序（即使发生在
  这两步之间），收不到留在页面里输入的登录码。
- **修复模式：** 页面按路径读取配置。只要其他用户能修改状态目录、其中的文件，或通往它们
  的任何一级目录，页面就拒绝一切修改，只显示修复方法（路径无法安全放进命令时只给手动
  步骤）；页面自己从不修改权限。
- **能防：** 本机其他普通用户和网页。它们能连上这个端口、加载页面的静态文件，仅此而已：
  拿不到登录码和数据，不能修改，也不能让页面用保存的 Key 发测试请求。
- **不能防：** 能访问该页面的浏览器扩展、你自己账户下的其他进程、管理员，以及在
  `aitp ui` 启动前抢占同一地址的程序。不支持通过 SSH 或 WSL 转发访问；即使转发，仍需要
  有效的登录码。
- “测试连接”和“拉取模型列表”由 `aitp ui` 进程按它自己的环境发出，结果可能与后台代理
  的出口不同。

## API Key 可能泄露时

最重要的是到 Gateway 撤销 Key：AITP 无法撤销 Key，而备份里可能还有它的副本。如果
你认为 Key 已经泄露（共用电脑、备份、命令行截图等）：

1. 到**你的 Gateway** 撤销或更换这个 Key，只有签发它的服务可以。
2. 配置新的 Key：
   - 一键安装或 `aitp init` 建立的服务商：重新运行一键安装命令，或
     `aitp init --base-url <同一地址> --api-key <新 Key>`，它会更新这个服务商的 Key
     并切换过去；
   - 用 `aitp provider add` 添加的服务商：用新 Key 再添加一个并加 `--use`（换一个
     `--name`；用 `--api-key-stdin` 不会留在 shell 历史里），然后
     `aitp provider rm <旧名称>`；
   - 使用 Codex 时：`aitp init-codex --base-url <地址> --api-key <新 Key>`。
   Key 被更换或删除后，代理一旦应用这个改动，就不再接受升级前已打开的会话发来的旧
   Key。
3. 在命令行里输入过的 Key 可能还在 shell 历史里，请一并删除。一键命令不带
   `--api-key` / `-ApiKey` 时，安装程序会以不回显的方式询问 Key。
4. 删除可能含有这个 Key 的旧副本：`settings.json.bak-<时间>`（包括升级时做的、
   含有换成本机密钥之前那个 Key 的备份）、`config.json.bak-<时间>`、
   `providers.json.corrupt-<时间>`、`providers.journal.json.corrupt-<时间>`，以及你
   自己备份的 `~/.aitp` 和 Claude Code 配置目录。

## 卸载 AITP 和本地 CA

```sh
aitp uninstall --dry-run   # 只列出将要删除的内容，不做改动
aitp uninstall             # 卸载（没有终端时加 --yes）
```

`aitp uninstall` 删除服务、它写入的客户端设置、它的数据（包括保存的 API Key）、
程序本身，以及它生成的本地 CA 和它添加过的证书信任（例如 `--trust-vscode-ca`
加入的 Windows 当前用户根证书）。它的限制：

- 客户端设置里只删除与 AITP 写入的值一致的项，但有几处是整块删除：Codex `.env`
  里 AITP 管理的整个区块（区块内你自己加的行也会删掉），以及 AITP 认出的独立环境
  目录（整个目录树）。
- AITP 做的备份（`settings.json.bak-<时间>` 等）会保留，里面可能有旧设置或旧 Key；
  卸载结束时会列出它们。
- Linux 上没有 `certutil` 时，不会清理 NSS 证书库（浏览器使用）里的信任记录。

请先用 `--dry-run` 查看，卸载后再看一遍输出里“保留/需要处理”和备份的清单，删掉不再
需要的文件。卸载后如果不再使用这个 Key，请到 Gateway 撤销它。

本地 CA 每次安装单独生成，名称为 `AITP local installation CA <8 位十六进制>`；它的
文件是 `~/.aitp/config.json` 里的 `ca_cert_path` 和 `ca_key_path`（默认是
`~/.claude` 里的 `aitp-ca.crt` 和 `aitp-ca.key`）。拿到它私钥的人，可以对信任它的
程序冒充任何 HTTPS 网站。Claude Code 通过自己设置里的 `NODE_EXTRA_CA_CERTS` 信任它。
只有 Codex、Desktop 或你明确选择时，它才会加入其他信任库：

- Linux 上有 `certutil` 时的 `aitp init-codex`：NSS 数据库 `~/.pki/nssdb`；
- Linux Claude Desktop（`aitp desktop claude`）：AITP 配置目录（默认 `~/.aitp`）下的
  `desktop/claude/home/.pki/nssdb` 和证书包 `desktop/claude/state/ca-bundle.pem`；
- Codex Desktop：同一目录下的 `desktop/home/.pki/nssdb`；
- Windows 的 `--trust-vscode-ca`：“当前用户 > 受信任的根证书颁发机构”。

如果无法运行 `aitp uninstall`，可以手工清理，先清信任：

1. 记下当前证书和每个备份副本（`aitp-ca.crt.bak-<时间>`）的 SHA-256 指纹：
   `openssl x509 -in <文件> -noout -fingerprint -sha256`。
2. 在上面实际存在的每个信任库里，只删除这些指纹的证书（另一个 AITP 安装有自己的
   CA，指纹不同）：NSS 用 `certutil -d sql:<目录> -L` 查看、`-D -n <昵称>` 删除；
   Windows 在 `certmgr.msc` 中删除；删除 Desktop 的 `ca-bundle.pem`。
3. 从 Claude Code 的 `settings.json` 里删掉指向它的 `NODE_EXTRA_CA_CERTS`。
4. 最后删除证书和私钥文件以及它们的 `.bak-<时间>` 副本。

## 发布签名密钥

`aitp update` 只接受能用内置的两把 minisign 公钥之一验证通过的发布清单（见
README“Updates and their signatures”）；一键安装程序不验证这个签名。如果 Release 密钥丢失或泄露，维护者会用离线
保存的 Recovery 密钥签发新版本；新版本可以去掉出问题的密钥，装上它之后的程序就不
再接受用该密钥签名的发布。受影响的版本和替换方案会通过安全公告说明。
