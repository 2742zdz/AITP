# AITP

[English](README.md) | 中文

AITP 是 Claude Code 和 Codex 的本地代理客户端。它运行在你的电脑上，把官方客户端
指向本地代理，再把它们的流量转发到你用地址（base URL）和 API Key 指定的 API 中转
Gateway。AITP 会标记它安装的客户端设置、证书和后台服务，`aitp uninstall` 会把它们
再删掉。

本文是 [README.md](README.md) 中面向用户部分的中文翻译；构建和发布流程只有英文版。
两者不一致时以英文版为准。

## 安装

[aitp.lol](https://aitp.lol) 会在浏览器里为你的 Gateway 和 Key 生成下面的命令
（macOS / Linux，或 Windows：CMD 和 PowerShell 通用的一行）。页面不发送任何数据，
也不保存 Key（只记住 Gateway 地址）。它提供的 `https://aitp.lol/setup.sh` 和
`https://aitp.lol/setup.ps1` 是网站最近一次构建时最新发布版的安装程序副本（每次成功
发布都会重新部署），只有在发布清单的签名能用程序内置的密钥验证通过、两个文件又与
清单一致时才会复制（`.github/workflows/pages.yml`）。下面的 GitHub 地址同样可用。

Linux 和 macOS（bash；x86_64 和 arm64）：

```sh
curl -fsSL https://github.com/2742zdz/AITP/releases/latest/download/setup.sh | bash -s -- \
    --base-url https://gateway.example.com --api-key '<api_key>'
```

Windows（Windows PowerShell 5.1 或 PowerShell 7；x64 和 arm64），在 CMD 或
PowerShell 中都是同一行：

```powershell
powershell -c "irm https://github.com/2742zdz/AITP/releases/latest/download/setup.ps1 | iex; Install-Aitp -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'"
```

通过管道交给 `iex` 时，`setup.ps1` 只定义函数 `Install-Aitp`（不会在会话里留下别的
东西）；`Install-Aitp` 接受下表中的选项。带参数直接运行时它会立即安装，所以旧写法
`& ([scriptblock]::Create((irm <url>/setup.ps1))) -BaseUrl '...' -ApiKey '...'`
仍然可用（参数写成 `-Name value`，不要写成 `-Name:value`）。在双引号里，CMD 会展开
`%NAME%`（以及 `!NAME!`），外层的 PowerShell 会展开 `$` 和反引号：如果 Key 含有
``" % ! $ ` `` 中的任何一个，请省略 `-ApiKey`，等安装程序询问时再输入。

安装程序读取最新发布版的 `aitp-manifest.json`，从同一个发布版下载你平台的程序，按
清单核对大小和 SHA-256 后安装：`~/.local/bin/aitp`，Windows 上是
`%LOCALAPPDATA%\AITP\bin\aitp.exe`（并加入用户 PATH）。已经是最新版的程序不会重新
下载；更新的版本会保留。被替换的程序以 `aitp-previous`（`aitp-previous.exe`）的
名字留在旁边。然后它运行 `aitp init --base-url ... --api-key ...` 配置 Claude
Code，再运行 `aitp migrate`，确保由一个后台服务运行所有环境（0.3.0 起，见“从 0.2.x
升级”）。`aitp migrate` 失败时，安装程序会说明安装没有完成，显示原因以及处理后要运行的命令。
再次运行安装程序会更新 AITP 并重新应用给定的 Gateway。

| bash | PowerShell | |
| --- | --- | --- |
| `--base-url URL` | `-BaseUrl URL` | Gateway 地址（必填） |
| `--api-key KEY` | `-ApiKey KEY` | API Key；省略时以不回显的方式询问 |
| `--install-dir DIR` | `-InstallDir DIR` | 换一个安装目录（也可用 `AITP_INSTALL_DIR`） |
| `--no-start` | `-NoStart` | 只配置，不启动本地代理，也不运行 `aitp migrate`（之后自己运行） |
| `--codex` | `-Codex` | 同时配置 Codex（`aitp init-codex`） |
| `--install-only` | `-InstallOnly` | 只安装或更新程序；不运行 `aitp migrate`（之后自己运行） |
| `--verbose` | `-Verbose` | 显示每一步和完整的 `aitp init` 输出（默认只显示简短摘要；警告和错误总会显示） |
| `--proxy URL` | `-Proxy URL` | 通过这个 HTTP 代理下载，`http://host:port` 或 `http://user:password@host:port`（0.2.0 起的安装程序） |

`--proxy` / `-Proxy` 只用于安装程序自己的下载。它不会传给 `aitp init`（`aitp init`
没有代理选项），也不会被保存；安装程序从不打印它，setup.sh 通过标准输入把它交给
curl，不放在 curl 的命令行里。AITP 自己的流量按 `aitp upstream-proxy` 的设置走（默认
`system`：所在环境或操作系统的代理）；指定了 `--proxy` 时，安装程序最后会多一行，
提示在 `aitp init` 之后用 `aitp --environment claude upstream-proxy http://host:port`
设置。

带密码的代理地址在安装程序之外仍然看得到：在一键命令本身里（`bash -s -- …` 或
`powershell -c "…"` 的参数，运行期间其他进程可以读到）、shell 历史里，以及
PowerShell 的记录（transcript）里；百分号编码只是编码，不是保护。在 Windows 那行命令
的双引号里，CMD 会展开 `%…%`，PowerShell 会展开 `$`，这会改变这样的密码。这里最好用
不需要凭据的代理（例如本机上的代理），或者用过后可以作废的凭据。

Windows 上正在运行的 `aitp.exe` 无法被替换。替换之前，安装程序会让下载的新程序停止
所有环境的后台服务（或 0.2.x 的本地代理），最后由 `aitp migrate` 重新启动。其他仍在
运行 `aitp.exe` 的程序不会被停止：开着 `aitp claude` 的终端、`aitp logs`、`aitp ui`
或前台运行的 `aitp`。安装程序会列出它们的 pid，不替换任何东西并以失败结束：
**请先关闭这些终端**，再重新运行命令。如果停止到一半失败，安装程序会用已安装的程序
重新启动它停掉的，并且不替换。程序替换之后，安装程序自己不再启动任何东西：如果接着
`aitp init` 或 `aitp migrate` 失败，本地代理会保持停止，直到你处理好原因并重新运行
`aitp migrate`（或安装命令）。使用 `-NoStart`、`-InstallOnly` 或
`AITP_SKIP_START=1` 时，它停止正在运行的 Claude Code 和 Codex 代理，替换程序后再启动它们，
有一个启动不了就以失败结束。替换分两次
重命名（旧程序移开、新程序放到位），不是一个原子操作：如果第二次重命名失败，安装
程序会把旧程序移回去；如果连这一步也失败（或安装程序在中途被终止），旧程序会以
`.aitp.replace.*` 的名字留在旁边，错误信息会写明要把哪个文件改回 `aitp.exe`。

之后照常运行 Claude Code（`claude`）即可：`aitp init` 已把它的用户设置
（`~/.claude/settings.json`）指向本地代理。也可以用 `aitp claude`，它会在代理没有
运行时先启动代理。Codex 通过 `aitp codex` 走代理。

如果之前有另一个基于同一内核的本地代理程序配置过 Claude Code，以最后运行的配置为准：
`aitp init` 会接管这些设置，在旁边保留一份副本（`settings.json.bak-<时间>`）并提示
你。那个程序和它的 CA 仍然保留；要切换回去，重新运行它的配置即可。另一个程序的
Codex 和编辑器设置仍会被拒绝：请给 Codex 单独设置 `CODEX_HOME`，并且不要使用编辑器
全局设置的选项。

安装程序从不打印 API Key。它把 Key 作为命令行参数交给 `aitp init`（`aitp init` 只
接受这种方式），所以在 `aitp init` 运行期间，同一台机器上的其他进程能看到它（在上面
的一键命令里，它还会留在 shell 历史中：省略 `--api-key` / `-ApiKey` 就会改为询问）。

**信任。** 安装程序信任它下载的内容，因为这些内容通过 HTTPS 来自 GitHub；它按清单
核对程序，但自己不验证清单的 minisign 签名，`aitp update` 会验证（见下文）。
aitp.lol 上的副本在发布时已对照签名清单核对过，但它们经由 GitHub Pages 以该域名送达，
所以你也在信任这个域名的 DNS。要在安装前手工核对一个发布版，见“自己核对密钥”。

卸载 AITP（服务、设置、数据和程序）：

```sh
aitp uninstall
```

## 使用

为某个 Gateway 配置 Claude Code（以及单独配置 Codex）：

```sh
aitp init       --base-url https://gateway.example.com --api-key <api_key>
aitp init-codex --base-url https://gateway.example.com --api-key <api_key> [--websockets]
```

然后以用户服务的方式运行本地代理，并通过它启动客户端：

```sh
aitp start            # 安装并启动用户服务
aitp status           # 查看服务和每个环境的状态
aitp claude           # 通过本地代理启动 Claude Code
aitp codex            # 通过本地代理启动 Codex
aitp doctor           # 检查代理和客户端配置
```

其他命令：

```sh
aitp update                         # 更新程序（签名发布版，见下文）
aitp upstream-proxy [system|direct|http://host:port]   # AITP 自己使用的代理
aitp uninstall [--dry-run]          # 删除 AITP 的服务、设置、数据和程序
aitp --help                         # 全部命令和选项
```

初始化时使用各提供方专用的 CA 文件；除非你明确选择（`--configure-vscode-editor`；
Windows 上还有 `--trust-vscode-ca`，它会把本地 CA 加入当前用户的根证书存储），否则
不改动编辑器设置。

### 多个 Claude Code 服务商（0.2.0 起）

AITP 把 Claude Code 的服务商（兼容 Anthropic 接口的 Gateway）列表保存在
`config.json` 旁边的 `providers.json` 里，只有当前用户可读（Windows 上是只授权给你
账户的受保护 ACL，需要 Windows 10 1709 或更高版本）。本机 CA 的私钥也一样保存；
Linux 和 macOS 上 AITP 为自己的状态新建的目录权限是 700，每次保存改动时会去掉
`~/.aitp`（及其环境目录）的组和其他用户权限，保留所有者权限。已存在的、用 `AITP_HOME`
或 `--instance-dir` 指定的目录不做这一步（store 原有的检查仍会去掉其他用户的写权限）；
已存在的 `.claude` 从不改动（由 AITP 新建的是 700）。每次 `aitp init` 按地址对应一个
服务商：用同一地址再运行会更新它的 Key 并切换回去；换一个 Gateway 的命令会新增一个
并切换过去。

```sh
aitp provider list [--json]                    # 从不显示 Key（只显示 ****后四位）
aitp provider add --base-url <地址> --api-key <Key> [--name <名称>] \
    [--auth bearer|x-api-key] [--egress inherit|system|direct|http://host:port] [--use]
aitp provider add --template official --api-key-stdin --egress <出口> [--use]
aitp provider rm <id|名称>
aitp profile list [--json]
aitp profile use <id|名称> [--adopt-restored] [--yes]
aitp profile edit <id|名称> [--opus|--sonnet|--haiku|--fable|--default <模型>|-|inherit] \
    [--passthrough on|off] [--reset] [--yes]   # 模型映射（见下文）
aitp ui [--no-open]                            # 本机管理页（127.0.0.1）
aitp rotate-secret
```

从 0.1.x 升级后、代理还没启动过（也还没有修改过服务商或配置）时，`config.json` 里的
Claude 路由尚未移进 `providers.json`：两个 list 命令把它标成 `(pending)` 显示，不写任何
文件；`--json` 只列出已保存的内容，这时以退出码 1 给出同样的说明。下次 `aitp start`
或第一次修改服务商/配置时会自动迁移。

`aitp ui` 打开一个本机网页，用来添加、编辑、测试、删除服务商和切换配置。它是一个
单独的短时进程（按 Ctrl-C 结束，30 分钟没有操作也会退出），会打印地址和一次性登录码，
并通过只有你能读的文件打开浏览器。它从不修改 Claude Code 的设置：添加服务商不会自动
选中；切换配置要求 Claude Code 已经接入（一键命令或 `aitp init`）。每个配置显示五个档位
（Opus、Sonnet、Haiku、Fable、其他）各自发往的服务商和模型、“未映射的模型名原样发送”开关
和已保存配置的预览，用“编辑模型映射”修改（模型列表只在你点击时拉取）。需要下文“跨服务商
确认”的修改会在网页里弹出确认；编辑服务商时会列出用到它的档位，删除服务商时会列出一并删除
的配置。它能防什么见 `SECURITY.md`。

- Claude Code 的设置里不再保存服务商 Key：`init` 写入一个随机的本机密钥
  （`aitp-local-…`）作为 `CLAUDE_CODE_OAUTH_TOKEN`。代理只接受以
  `Authorization: Bearer` 发来的这个密钥，把它换成选中服务商的 Key，其他请求一律
  拒绝（401；升级前已打开的会话发来的、属于同一服务商的旧 Key 除外，直到这个
  服务商的 Key 改变）。
- 切换由正在运行的代理直接应用，不用重启 Claude Code：每个请求在响应结束前都留在
  原来的服务商，下一个请求走新的服务商。
- 每个服务商有自己的出口：`inherit`（默认，跟随 `aitp upstream-proxy`）、`system`、
  `direct` 或固定的 `http://[user:password@]host:port` 代理。
- `providers.json` 比代理之前应用的旧、或者是另一个存储（例如从备份恢复的）时不会被
  使用：Claude Code 收到带修复方法的 503，`aitp doctor` 会指出问题，只有
  `aitp profile use <名称> --adopt-restored` 能接受它。`init` 从不接受恢复的存储。
  限制：把 `providers.json`、`providers.applied.json` 和 Claude Code 的
  `settings.json` 从同一份备份一起恢复，三者是一致的，会被原样接受；这时接受的本机
  密钥和旧授权就是那份备份里的。
- `aitp rotate-secret` 更换本机密钥（`providers.json` 和 Claude Code 设置里的
  `CLAUDE_CODE_OAUTH_TOKEN`）。正在运行的代理直接应用，从应用时起旧密钥再接受 30 秒，
  让已打开的 Claude Code 会话重新读取设置（应用之前旧密钥仍是当前密钥）。怀疑泄露时，
  在显示 `代理已生效` 后再运行 `aitp stop` 和 `aitp start`。退出码等细节见
  [SECURITY.md](SECURITY.md)。
- Key 和本机密钥存在哪里、权限如何、Key 泄露时怎么办，见 [SECURITY.md](SECURITY.md)。
  更多细节（升级时已打开的会话、Claude Desktop 等）见英文版 README。

**模型映射。** 默认原样转发 Claude Code 的模型请求体。启用模型映射后，需要改名时，AITP 只替换 /v1/messages 和 /v1/messages/count_tokens 请求体顶层的 model 字符串，其余请求体字节保持原样。认证头的处理见上文。

- 每个配置有五档：Opus、Sonnet、Haiku、Fable 和“其他”（`--default`）。按请求体顶层的
  `model` 选档：Claude 家族名（`claude-opus-5-5`、`claude-haiku-4-5-20251001` 等，
  不区分 ASCII 大小写）归对应档；已是某档目标名的，原样发往那一档的服务商；其余归“其他”。
  请求头不参与。
- `--<档> <模型>` 改发这个名字；`-` 保留原名；`inherit` 删除家族档的覆盖。没有设置模型的
  家族档不会继承“其他”档的模型。
- `--passthrough on`（默认）时，没有映射的名字原样发送；`off` 时这类请求在本机返回
  400（带 `x-should-retry: false`），读不了的请求体（不是 JSON、`Content-Encoding` 不是
  identity、超过 64 MiB 或嵌套超过 128 层）也一样。这些请求不会发给任何服务商。
- 其他一律不改：Claude Code 仍按它以为的 Claude 模型设定 `max_tokens`、effort 和 beta，
  服务商的拒绝原样返回（不重试，也不换服务商）。需要别的取值时，用 Claude Code 自己的
  `ANTHROPIC_DEFAULT_*_MODEL`；AITP 从不为映射写设置（`aitp doctor` 只做提示）。只有端到端
  验证过的目标才会写进 [docs/compatibility.md](docs/compatibility.md)。
- `/v1/models` 原样发往“其他”档的服务商。每个请求在响应结束前都按它得到的那份计划
  （服务商和请求体）发送。
- 有映射的存储写成 `providers.json` schema 2；没有映射的仍按原格式写成 schema 1。第一次
  写 schema 2 前，`profile edit` 先询问运行中的代理是否支持 schema 2：旧代理（没有应答）
  会被拒绝并提示 `aitp restart`；代理未运行时结果是“仅保存”。`aitp doctor` 会显示 schema
  以及哪些配置需要 schema 2。
- 档位分属多个服务商的配置可以保存并会按档路由，但目前没有创建入口。启用这样的配置、
  或改变正在使用的这类配置的发送目的地（包括 `--reset`、某档从本机拒绝变为转发或反过来、
  修改服务商地址的路径或出口）时，终端里会先询问；其他情况必须带 `--yes`，否则不保存、保持
  当前选择（一键 `init` 也是如此，此时 config.json 的路由保持不变）。

下面两段“回退”都是原地替换程序，只适用于已安装的程序是 **0.2.x** 的情况。从 0.3.0
起不能原地回退：见“从 0.2.x 升级”下的“回退到 0.2.x”。

**回退到没有模型映射的版本（0.2.x）。** 先用**新**程序运行任一写命令或 `aitp restart`
（完成未结束的操作），对 `aitp doctor` 在 “store schema” 下列出的每个配置运行
`aitp profile edit <名称> --reset`，再用 `aitp doctor` 确认存储是 schema 1 且没有待恢复
的操作，然后替换程序。旧程序会整体拒绝 schema 2 的存储（正在运行的旧代理继续使用上次应用
的存储；重新启动后返回 503）。

**回退到 0.1.x。** 0.1.x 不认识本机密钥，会把它当作 Key 转发（401）。重新运行一键
命令不能回退：它安装的是最新发布版（而且 Gateway 生成的命令里可能带有只能用一次的
安装码）。请使用那个旧版本的程序，并且每一步都带同样的 `--environment` 选择（如果
用了的话）：

1. 关闭所有 Claude Code 会话。
2. 用**新**程序停止代理：`aitp --environment claude stop`（不带选择的 `stop` 可能
   选中 Codex 的环境，例如设置了 `CODEX_HOME` 时）。Windows 上如果 Codex 的代理也在
   运行同一个 `aitp.exe`，再运行 `aitp --environment codex stop`，否则程序无法替换。
   跳过这一步的话，新代理会继续运行，旧版的 `init` 不会动它（“local proxy left
   running”）；我们实测时所有 Claude Code 请求随后都是 401：设置里已经是 Key，新代理
   不把它当作本机密钥。
3. 用 0.1.x 的发布版程序替换当前程序：你平台的发布文件（或程序旁边的
   `aitp-previous`，Windows 上是 `aitp-previous.exe`），按那个发布版
   `aitp-manifest.json` 里的 SHA-256 和清单签名核对过（见“自己核对密钥”）。只看
   `--version` 分不出发布版和之后的构建。把它复制到已安装的程序上，让服务和 PATH 里的
   `aitp` 都运行旧程序：默认是 `~/.local/bin/aitp` 或
   `%LOCALAPPDATA%\AITP\bin\aitp.exe`；安装时用了 `--install-dir` / `-InstallDir`
   的，就是那个目录里的 `aitp` / `aitp.exe`。
4. 运行这个已安装的旧程序：`<安装目录>/aitp --environment claude init --base-url
   <地址> --api-key <Key>`，配置自定义的 Bearer 服务商（0.1.x 没有官方模板、
   `x-api-key` 和按服务商的出口；需要时先设置 `aitp upstream-proxy`）。它会把 Key
   写进 Claude Code 的设置并启动旧代理。
5. 用 `<安装目录>/aitp --environment claude doctor claude` 检查，然后重新打开
   Claude Code。0.1.x 的 doctor 还要求 `GET <地址>/health` 成功：Gateway 在那里
   回 401、403 或 404 时，即使 Gateway 可用，它也会显示 `FAIL AITP health`；这时
   其余各行都应为 OK，再以 Claude Code 发一个请求为准。

`providers.json` 会保留。再次升级时，只有在当前选中的是 `aitp init` 建立的自定义
服务商、它的地址就是上次写进 `config.json` 的地址、并且它的 Key 仍等于上次写进去的
Key 时，0.1.x 下换过的 Key 才会被自动导入；其他情况会提示要运行的 `aitp init` 命令。
这些步骤在 Linux x86_64 上实际跑过一次（main → v0.1.7 → main，后台代理，模拟
Gateway，Claude Code 2.1.326 的真实 `claude -p`）：第 5 步之后和再次升级之后请求都
正常。

## 多个环境（0.3.0 起）

**环境**是 AITP 服务的一个 Claude Code 或 Codex 配置目录，有自己的服务商、本地 CA、
端口和 Claude Code 设置。**默认**环境服务 `~/.claude` 和 `~/.codex`。把
`CLAUDE_CONFIG_DIR`（Claude Code）或 `CODEX_HOME`（Codex）指向另一个目录，并在设置
了它的情况下运行 `aitp init`（或 `aitp init-codex`），就会建立一个独立环境；它的
id 是 `claude-<24 位十六进制>`（Codex 是 `codex-…`），数据在
`~/.aitp/environments/<id>`（设置了 `AITP_HOME` 时在它下面）。例如用
[direnv](https://direnv.net) 让某个项目使用自己的 Claude Code 配置：

```sh
cd ~/work/project
echo 'export CLAUDE_CONFIG_DIR="$HOME/.claude-project"' >> .envrc
direnv allow
aitp init --base-url https://gateway.example.com --api-key <api_key>
claude            # 在这个目录里，Claude Code 现在使用这个环境
```

**一个后台服务。** 0.3.0 起由一个后台服务运行所有环境；每个环境保留自己的端口、CA
和设置，升级不会改动它们。某个环境出问题（例如端口被占用）只会让这个环境无法服务；
启动它的命令会指出是哪个环境并以退出码 1 结束。`HTTPS_PROXY`、`NO_PROXY`、
`SSL_CERT_FILE` 这类变量现在对整个服务生效，取自启动服务的地方（服务管理器；Windows
和没有 systemd 的 Linux 上是启动服务的那条命令）；`aitp status` 会列出设置了哪些
（“service inputs”）。改了之后运行 `aitp --environment all restart`。

**命令。** 运行过 `aitp migrate`（见“从 0.2.x 升级”）之后，`start`、`stop`、
`restart`、`status`、`logs` 和 `doctor` 接受 `--environment
all|default|claude|codex|<id>`，写在命令前面。`claude` 和 `codex` 指
`CLAUDE_CONFIG_DIR` / `CODEX_HOME` 选中的环境。不带这个选项时作用于所有环境，除非设置
了 `CLAUDE_CONFIG_DIR` 或 `CODEX_HOME`（例如 direnv 在项目里设置的）：这时只作用于
那个环境。`aitp status` 会列出各环境的 id。

```sh
aitp status                                   # 服务和每个环境的状态
aitp --environment all restart                # 重启整个服务
aitp --environment default stop               # 只停止默认环境
aitp --environment claude-<24 位十六进制> start   # 重新启动某个环境
aitp --environment claude-<24 位十六进制> logs    # 某个环境的日志
```

停止某个环境会被记住：之后重启服务或重启电脑，它都保持停止，直到你再启动它
（`aitp claude` 和 `aitp codex` 需要时会启动它）。停止的环境不能 `restart`，请用
`start`。`aitp --environment all stop` 停止服务本身，各环境“启动 / 停止”的选择保持
不变。修改环境配置的命令（`init`、`provider`、`profile`、`upstream-proxy`、
`rotate-secret`）仍然只作用于一个环境：由 `CLAUDE_CONFIG_DIR` / `CODEX_HOME` 选中的
那个，所以请在项目目录里运行。

**管理页。** 运行 `aitp migrate` 之后，`aitp ui` 列出所有环境，顶部可以切换，每个
环境都可以启动和停止。Claude Code 环境照旧显示服务商和配置；Codex 环境只显示状态，
可以启动和停止。“添加目录”（仅 Claude Code）用一个目录、Gateway 地址和 Key 建立一个
全新的环境，登记并启动它。已经有环境（包括没完成的）的目录会被拒绝，并给出在终端里
完成它的命令（`CLAUDE_CONFIG_DIR=<目录> aitp init`）；`~/.claude` 以及与其他环境目录
相同、包含或位于其中的目录也会被拒绝。Claude Code 只在 `CLAUDE_CONFIG_DIR` 指向这个
目录时才使用新环境，所以请在项目里设置这个变量（如上）。运行 `aitp migrate` 之前，管理页只管理打开它
的那个环境，并提示运行 `aitp migrate`。

**已打开的会话。** Claude Code 在启动时读取 `CLAUDE_CONFIG_DIR`。在项目的环境添加之前
就已打开的会话，会继续使用它启动时的配置：请关闭后重新打开。

**已知限制。**

- 所有环境共用一个进程。它崩溃时，systemd（Linux）和 launchd（macOS）会重新拉起；
  Windows 和没有 systemd 的 Linux 不会，直到 `aitp claude`、`aitp codex` 或
  `aitp start` 启动它。
- Windows：在 OpenSSH 会话里启动的后台服务会随会话结束（与 0.2.x 相同）。请在桌面上的
  终端里启动。
- 新环境在 `aitp init` 时分到一个空闲端口，但在服务开始监听之前，别的程序可能先占用
  它。这时这个环境会报告端口被其他程序占用（退出码 1）：停掉那个程序，再运行
  `aitp --environment <id> restart`。
- Linux 和 macOS：`aitp update` 替换程序期间，在另一个终端运行的 `start` 或 `stop`
  可能让服务停在相反的状态。之后运行 `aitp --environment all restart`。

## agy（Google Antigravity CLI）

`aitp agy login` 让 agy 经 AITP 登录：agy 只保存占位值，真实的 Google refresh
token 由 AITP 保管并代为刷新 access token。它还会把 `agy` 入口放到 `PATH` 最前面
（新开终端生效），直接运行 `agy` 就经过 AITP；不依赖 `PATH` 时用
`aitp agy -- <参数>`。另有 `aitp agy status`、`aitp agy logout`。第一次登录会重启
一次后台服务（进行中的请求可能被中断）。请在 5 分钟内完成授权，超时后 agy 不再
等待授权码。IDE、cron、systemd
需要显式设置 `PATH`。详情、自定义 `AITP_HOME` 和已知限制（遥测也可以在 agy 的
`/config` 里关闭）见 [docs/agy.md](docs/agy.md)。

## 从 0.2.x 升级

0.2.x 为每个环境运行一个后台服务。`aitp migrate` 把它们换成 0.3.0 的一个服务：找到
所有环境的旧服务，停止并删除它们，登记这些环境，再启动新服务。原来在运行的环境会
重新运行（每个中断几秒）；原来停着的环境登记为停止（需要时
`aitp --environment <id> start`）。端口、CA 和 Claude Code 设置保持不变。
`aitp migrate` 作用于所有环境（不接受 `--environment`），随时可以重新运行，每次都从
它看到的现状开始。

- **用一键命令**（推荐）：它在 `aitp init` 之后运行 `aitp migrate`，不需要再做别的。
  带 `--no-start` / `-NoStart`、`--install-only` / `-InstallOnly` 或
  `AITP_SKIP_START=1` 时不运行，最后提示 `Next: aitp migrate`。
- **用 `aitp update`**：新程序让旧服务照常工作；`aitp status`、`aitp claude`、
  `aitp codex` 和 `aitp ui` 会提示运行 `aitp migrate`。请自己运行它；在此之前不能统一
  管理多个环境。迁移之前，0.3.x 的 `aitp update` 会拒绝安装 0.4.0 或更高版本。
- **Windows 上**，运行一键命令之前，请关闭所有运行着 `aitp claude`（以及 `aitp logs`、
  `aitp ui`）的终端；见“安装”。

**`aitp migrate` 退出码为 0**，表示一个服务已在运行，且每个应该运行的环境都已确认；
否则为 **1**，并显示原因和“Fix this, then run `aitp migrate` again”。如果它报告端口
被占用或某个旧代理停不掉，结束它显示的 pid 对应的进程（`kill <pid>`；Windows 上用任务
管理器或 `taskkill /PID <pid>`），再运行 `aitp migrate`。`aitp migrate` 被中断时原来
在运行的环境，在下一次成功之后会重新运行（期间你手动停掉的也一样：之后再停一次）。

**升级之后**，`aitp update` 会重启整个服务：所有环境都会短暂中断，仍在流式返回的响应
会被切断。

### 回退到 0.2.x

不支持原地降级。0.3.x 的问题通过新版本修复（`aitp update`，或重新运行一键命令）。
如果必须回退，唯一的办法是完全卸载 0.3，再安装 0.2.1：

1. 记下你的 Gateway 地址和 Key：卸载会连同每个环境的 AITP 数据一起删除它们。关闭
   Claude Code、Codex 和所有运行着 `aitp claude` 或 `aitp logs` 的终端。
2. 用 **0.3** 的程序运行 `aitp uninstall`。没能全部删除时它会以失败结束并列出剩下的
   东西（例如 Windows 上仍在运行的 `aitp logs` 会占住程序文件）：关掉它再运行一次。
   程序本身必须被删掉，因为 0.2.1 的安装程序会保留已安装的更新版本。
3. 运行 0.2.1 的一键命令，并把下载地址固定到 v0.2.1。不带 `--download-base` /
   `-DownloadBase` 的话，即使是 0.2.1 的安装程序也会安装最新发布版；aitp.lol 提供的
   也是最新版的安装程序。

   ```sh
   curl -fsSL https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.sh | bash -s -- \
       --download-base https://github.com/2742zdz/AITP/releases/download/v0.2.1 \
       --base-url https://gateway.example.com --api-key '<api_key>'
   ```

   ```powershell
   powershell -c "irm https://github.com/2742zdz/AITP/releases/download/v0.2.1/setup.ps1 | iex; Install-Aitp -DownloadBase 'https://github.com/2742zdz/AITP/releases/download/v0.2.1' -BaseUrl 'https://gateway.example.com' -ApiKey '<api_key>'"
   ```

4. 独立环境：在每个项目里（设置好它的 `CLAUDE_CONFIG_DIR` / `CODEX_HOME`）重新运行
   `aitp init`。

### 恢复命令

| 状况 | 命令 |
| --- | --- |
| 还没迁移、迁移失败或被中断、残留旧服务定义 | `aitp migrate` |
| `aitp migrate` 报告端口被占用或某个旧代理停不掉 | 结束显示的 pid（或占用该地址的进程），再 `aitp migrate` |
| 服务属于另一个 AITP 目录（`AITP_HOME`） | `AITP_HOME=<那个目录> aitp --environment all stop`，或带那个 `AITP_HOME` 运行 `aitp uninstall` |
| 默认环境已停止 | `aitp --environment default start` |
| 独立环境已停止 | `aitp --environment <id> start` |
| 某个环境报告端口被其他程序占用 | 停掉那个程序，再 `aitp --environment <id> restart` |
| 未确认（退出码 3） | `aitp --environment <id> status`，按它的提示处理 |
| 这个环境之前的 `aitp init` 没有完成 | 在项目目录里重新运行那条 `aitp init` |
| `aitp uninstall` 没有完成 | 再运行一次 `aitp uninstall` |
| 服务的文件来自更新的版本 | `aitp update`，或重新运行一键命令 |
| Windows 上由 0.2.x 发起的更新报告失败 | 在普通终端运行 `aitp status`，按它的提示处理 |
| 回退到 0.2.x | `aitp uninstall`，再运行固定版本的 0.2.1 一键命令（见上） |

服务类命令（以及迁移之后的 `init` / `init-codex`）的退出码：0 完成，1 失败，3 未确认
（改动已保存，但服务没有及时确认），4 被覆盖（另一条命令同时改了同一个环境；用
`aitp status` 查看）。`aitp migrate` 只返回 0 或 1。

## 更新与签名

`aitp update` 从本仓库的 GitHub Releases 下载 `aitp-manifest.json` 和你平台的
程序。清单列出每个发布文件的大小和 SHA-256，并用
[minisign](https://jedisct1.github.io/minisign/) 的旧版 Ed25519 格式签名
（`minisign -S -l`）。只有清单签名能用程序内置的两把公钥之一验证通过、并且下载的
文件与清单一致时，程序才接受更新。

| 密钥 | Key ID | 公钥 |
| --- | --- | --- |
| Release | `7B8244A1E282487E` | `RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A` |
| Recovery | `30D8EBD4CDEAE8F0` | `RWTw6OrN1OvYMNRnHzX9mhZugihDvcDXMqqpCGfKAIOxZwUnQU1sba/L` |

- **Release** 密钥为每个发布版签名。它的私钥只由 `Release` 工作流持有，是受保护的
  `release` 环境的机密（每次发布运行都要经指定的审批人批准）；它不在本仓库里，其他
  任务和 PR 都读不到。
- **Recovery** 密钥的私钥由维护者离线保存。当 Release 密钥无法使用（丢失或需要更换）
  时用它手工签名，并允许之后的版本去掉 Release 密钥。

取舍：能控制维护者 GitHub 账号（因而能批准 `release` 环境）的人，可以发布被已安装
程序接受的版本。这是为了发布时不需要离线签名步骤而接受的风险；Recovery 密钥不在
GitHub 能触及的地方。

### 自己核对密钥

```sh
# 程序构建时内置的密钥（以 src/bin/aitp/brand.rs 为准）
python3 scripts/release_manifest.py keys --require-real

# 用上面的某把密钥核对下载的发布版
minisign -V -P RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A \
    -m aitp-manifest.json -x aitp-manifest.json.minisig
sha256sum aitp-*        # 与清单比较
```

Key ID 是公钥经 Base64 解码后，紧跟在 2 字节算法标记 `Ed` 之后的 8 个字节，按小端
序读成一个数并以十六进制显示（与 minisign 的输出一致）。

## 安全与兼容性

- 安全问题请私下报告，见 [SECURITY.md](SECURITY.md)。
- 实测过的 Claude Code 版本和系统见 [docs/compatibility.md](docs/compatibility.md)。

## 许可

MIT，见 [LICENSE](LICENSE)。
