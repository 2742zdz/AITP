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
profiles (added after 0.1.7), AITP writes the files below as private files:
on macOS and Linux mode 0600, through a new file and an atomic rename; on
Windows with a protected ACL that grants only your account (Windows 10
version 1709 or later; older Windows is refused). When it reads them it
checks that they belong to you; access for others is removed with a
warning. Files written by an older version keep the permissions they have
until AITP writes them again.

| File (defaults) | Holds |
| --- | --- |
| `~/.aitp/providers.json` | every Claude Code provider key, proxy credentials of a provider's fixed egress, the local secret, and SHA-256 digests (not copies) of keys that sessions opened before an upgrade may still send |
| `~/.aitp/config.json` | the selected Claude Code provider's URL and key (the copy 0.1.x reads), the Codex key if Codex is set up, and the `aitp upstream-proxy` setting (with its credentials) |
| `~/.aitp/config.json.bak-<time>` | earlier `config.json`, made by `aitp init` |
| `~/.aitp/providers.journal.json` | while a change is being saved (or after one was interrupted): the next `config.json`, so possibly keys |
| `~/.aitp/providers.json.corrupt-<time>`, `providers.journal.json.corrupt-<time>` | a store or journal AITP could not use, set aside |
| `~/.aitp/providers.applied.json` | ids and digests of what the proxy applied; no key |
| `~/.claude/settings.json` (`$CLAUDE_CONFIG_DIR`) | the local secret as `CLAUDE_CODE_OAUTH_TOKEN`; no provider key |
| `settings.json.bak-<time>` | earlier settings; one made before the upgrade (by 0.1.x) may hold a key and keeps the permissions it was written with |
| `~/.claude/aitp-ca.key` (the `ca_key_path` in `config.json`) | the local CA's private key, written with mode 0600 on macOS and Linux; on Windows it gets the folder's inherited permissions, not the private ACL |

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

- It keeps provider keys out of Claude Code's settings: a copy of
  `settings.json` (a screenshot, a synced or shared configuration
  directory) does not reveal a key.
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
- There is no command that only replaces the local secret. `aitp profile
  use <name> --adopt-restored` issues a new one unless the restored one is
  current; otherwise `aitp uninstall` and setting up again creates a new
  store with a new secret (and drops the saved providers).

<!-- TODO(aitp ui): trust boundary of the local management page (`aitp ui`), to be filled in by the PR that adds it. -->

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
4. Delete old copies that may hold the key: `settings.json.bak-<time>`,
   `config.json.bak-<time>`, `providers.json.corrupt-<time>`,
   `providers.journal.json.corrupt-<time>`, and your own backups of
   `~/.aitp`.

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
`NODE_EXTRA_CA_CERTS` in its own settings; it is added to other trust stores
only by Codex setup or an opt-in (Linux `aitp init-codex` with `certutil`:
the NSS database `~/.pki/nssdb`; Windows `--trust-vscode-ca`: CurrentUser
Root). If `aitp uninstall` cannot run, remove it by hand: note the
certificate's SHA-256 fingerprint (`openssl x509 -in <ca_cert_path>
-noout -fingerprint -sha256`), delete the two files and their `.bak-<time>`
copies, remove the `NODE_EXTRA_CA_CERTS` entry that points to it from
Claude Code's `settings.json`, and remove the certificate with that
fingerprint from the stores above (Windows: Current User > Trusted Root
Certification Authorities in `certmgr.msc`; another AITP installation has
its own CA with another fingerprint).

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

AITP 把 Key 不加密地保存在你用户目录下的文件里。从多服务商功能（0.1.7 之后加入）
开始，AITP 把下表的文件写成私有文件：macOS 和 Linux 上权限为 0600，先写新文件再
原子重命名；Windows 上是只授权给你账户的受保护 ACL（需要 Windows 10 1709 或更高
版本，更旧的 Windows 会被拒绝）。读取时会检查文件属于你；其他用户的访问权限会被
去掉并给出警告。旧版本写的文件在 AITP 重新写入之前保持原来的权限。

| 文件（默认位置） | 内容 |
| --- | --- |
| `~/.aitp/providers.json` | 所有 Claude Code 服务商的 Key、服务商固定出口代理的凭据、本机密钥，以及升级前已打开的会话可能还在发送的旧 Key 的 SHA-256 摘要（不是 Key 本身） |
| `~/.aitp/config.json` | 当前选中的 Claude Code 服务商的地址和 Key（供 0.1.x 读取的副本）、配置了 Codex 时的 Codex Key，以及 `aitp upstream-proxy` 的设置（含凭据） |
| `~/.aitp/config.json.bak-<时间>` | `aitp init` 留下的旧 `config.json` |
| `~/.aitp/providers.journal.json` | 保存改动的过程中（或改动被中断后）存在：下一版 `config.json`，所以可能含 Key |
| `~/.aitp/providers.json.corrupt-<时间>`、`providers.journal.json.corrupt-<时间>` | AITP 无法使用而移到一旁的存储或日志 |
| `~/.aitp/providers.applied.json` | 代理已应用内容的 ID 和摘要，不含 Key |
| `~/.claude/settings.json`（`$CLAUDE_CONFIG_DIR`） | 作为 `CLAUDE_CODE_OAUTH_TOKEN` 的本机密钥，不含服务商 Key |
| `settings.json.bak-<时间>` | 旧设置；升级前（由 0.1.x）做的备份里可能有 Key，权限保持写入时的设置 |
| `~/.claude/aitp-ca.key`（`config.json` 里的 `ca_key_path`） | 本地 CA 的私钥：macOS 和 Linux 上写入权限为 0600；Windows 上沿用所在文件夹继承的权限，不是私有 ACL |

0.1.x 把 Key 保存在 `config.json` 和 Claude Code `settings.json` 的 `env` 部分
（macOS 和 Linux 上权限为 0600）。

## 本机密钥能防什么

`aitp init` 在 Claude Code 的设置里写入一个随机的本机密钥（`aitp-local-…`），
而不是服务商的 Key。本地代理只监听本机回环地址。在 Claude Code 的入口上，它只接受
带这个密钥的请求（换成选中服务商的 Key 转发），或者带有旧授权（legacy grant）的
Key 的请求（升级前已打开的会话还在发送的旧服务商 Key，转发给它所属的服务商）。这里
只说 Claude Code：Codex 和 Claude Desktop 在代理上使用各自的凭据。

- Claude Code 的设置里不再有服务商 Key：`settings.json` 的副本（截图、同步或共享的
  配置目录）不会泄露 Key。
- 离开这台机器就没有用：没有 Gateway 接受它，只有本机回环上的代理会把它换成 Key。
- 不带它（也不带有授权的旧 Key）的 Claude Code 请求会被拒绝（401），而不是加上
  保存的 Key 转发，所以两者都不知道的程序和其他账户无法通过代理使用你的 Claude Code
  服务商。0.1.x 会用保存的 Key 转发这类请求。
- 它防不了以你的身份运行的程序：它们可以直接读取 `providers.json`（和
  `config.json`）。同一台机器上的其他账户如果拿到这个密钥，可以使用代理，因为回环
  地址是所有账户共用的。
- 没有单独更换本机密钥的命令。`aitp profile use <名称> --adopt-restored` 会发新的
  密钥（恢复的密钥正是当前密钥时除外）；其他情况下，`aitp uninstall` 后重新配置会
  创建带新密钥的新存储（已保存的服务商也会被删除）。

<!-- TODO(aitp ui)：本机管理页面（`aitp ui`）的信任边界，由加入该功能的 PR 补充。 -->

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
4. 删除可能含有这个 Key 的旧副本：`settings.json.bak-<时间>`、
   `config.json.bak-<时间>`、`providers.json.corrupt-<时间>`、
   `providers.journal.json.corrupt-<时间>`，以及你自己备份的 `~/.aitp`。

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
程序冒充任何 HTTPS 网站。Claude Code 通过自己设置里的 `NODE_EXTRA_CA_CERTS` 信任它；
只有配置 Codex 或你明确选择时它才会加入其他信任库（Linux 上有 `certutil` 时的
`aitp init-codex`：NSS 数据库 `~/.pki/nssdb`；Windows 的 `--trust-vscode-ca`：当前
用户的受信任根证书）。如果无法运行 `aitp uninstall`，可以手工清理：先记下证书的
SHA-256 指纹（`openssl x509 -in <ca_cert_path> -noout -fingerprint -sha256`），
删除这两个文件和它们的 `.bak-<时间>` 副本，从 Claude Code 的 `settings.json` 里删掉
指向它的 `NODE_EXTRA_CA_CERTS`，再从上面的信任库里删除这个指纹的证书（Windows：
`certmgr.msc` 中“当前用户 > 受信任的根证书颁发机构”；另一个 AITP 安装有自己的 CA，
指纹不同）。

## 发布签名密钥

`aitp update` 只接受能用内置的两把 minisign 公钥之一验证通过的发布清单（见
README“Updates and their signatures”）；一键安装程序不验证这个签名。如果 Release 密钥丢失或泄露，维护者会用离线
保存的 Recovery 密钥签发新版本；新版本可以去掉出问题的密钥，装上它之后的程序就不
再接受用该密钥签名的发布。受影响的版本和替换方案会通过安全公告说明。
