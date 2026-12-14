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

## If your API key may have leaked

AITP stores the Gateway API key unencrypted in files in your user profile:
its configuration (`~/.aitp/config.json` by default) and, for Claude Code, the
`env` section of `~/.claude/settings.json`. On macOS and Linux, AITP writes
these files with mode 0600 (readable only by your user). Backups of earlier
settings (`settings.json.bak-<time>`) may hold an earlier key and may keep
the permissions the original file had. That is why revoking the key at the
Gateway matters most.

With several Claude Code providers (unreleased), the provider keys are in
`providers.json` (mode 0600; on Windows not yet ACL-hardened) and Claude
Code's settings hold a random local secret instead of a key; the proxy
accepts only that secret (and, for sessions opened before the upgrade, the
key they started with, for its own provider). `providers.applied.json`
records the newest store the proxy applied: an older or replaced
`providers.json` (for example from a backup) is refused until
`aitp profile use <name> --adopt-restored`. Limit: restoring
`providers.json`, `providers.applied.json` and Claude Code's `settings.json`
together from one backup is self-consistent and is accepted; the secret and
the grants accepted are then the ones that backup already held. If you think the key was
exposed (a shared machine, a backup, a screenshot of a command line):

1. Revoke or rotate the key **at your Gateway**. AITP cannot revoke a key;
   only the service that issued it can.
2. Configure the new key: run the one-line setup again, or
   `aitp init --base-url <url> --api-key <new key>` (and `aitp init-codex`
   if you use Codex).
3. A key typed on a command line may also be in your shell history; delete
   it there. The installer asks for the key without echo if you leave
   `--api-key` / `-ApiKey` out.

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

## API Key 可能泄露时

AITP 把 Gateway 的 API Key 不加密地保存在你的用户目录下：它自己的配置（默认
`~/.aitp/config.json`），以及 Claude Code 的 `~/.claude/settings.json` 的 `env`
部分。在 macOS 和 Linux 上，AITP 写这些文件时权限为 0600（只有当前用户可读）。
旧设置的备份（`settings.json.bak-<时间>`）里可能还有以前的 Key，权限也可能沿用原
文件的设置。所以最重要的是到 Gateway 撤销
Key。如果你认为 Key 已经泄露（共用电脑、备份、命令行截图等）：

1. 到**你的 Gateway** 撤销或更换这个 Key。AITP 无法撤销 Key，只有签发它的服务
   可以。
2. 配置新的 Key：重新运行一键安装命令，或运行
   `aitp init --base-url <地址> --api-key <新 Key>`（使用 Codex 时再运行
   `aitp init-codex`）。
3. 在命令行里输入过的 Key 可能还在 shell 历史里，请一并删除。一键命令不带
   `--api-key` / `-ApiKey` 时，安装程序会以不回显的方式询问 Key。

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

## 发布签名密钥

`aitp update` 只接受能用内置的两把 minisign 公钥之一验证通过的发布清单（见
README“Updates and their signatures”）；一键安装程序不验证这个签名。如果 Release 密钥丢失或泄露，维护者会用离线
保存的 Recovery 密钥签发新版本；新版本可以去掉出问题的密钥，装上它之后的程序就不
再接受用该密钥签名的发布。受影响的版本和替换方案会通过安全公告说明。
