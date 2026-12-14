// The page text, Chinese (the default page, /) and English (/en/).
//
// Every statement here must hold for the latest published AITP release:
// the site is rebuilt on every merge to main and after every publish.
// Messages that change while the page runs (validation, copy status) live
// in public/app.js.

export type Lang = 'zh' | 'en';

export const REPO = 'https://github.com/2742zdz/AITP';

export interface Command {
  cmd: string;
  text: string;
}

export interface Text {
  htmlLang: string;
  title: string;
  description: string;
  skip: string;
  nav: { install: string; commands: string; updates: string; uninstall: string; privacy: string };
  other: { label: string; href: string; hreflang: string; aria: string };
  hero: {
    eyebrow: string;
    title: string;
    lead: string;
    primary: string;
    secondary: string;
    facts: string[];
  };
  install: {
    kicker: string;
    title: string;
    lead: string;
    baseUrl: string;
    baseUrlHint: string;
    apiKey: string;
    apiKeyHint: string;
    show: string;
    options: string;
    codex: string;
    noStart: string;
    github: string;
    shell: string;
    bash: string;
    windows: string;
    where: string;
    waiting: string;
    copy: string;
    privacyTitle: string;
    privacy: string;
  };
  after: {
    title: string;
    claude: string;
    codex: string;
    start: string;
  };
  how: {
    kicker: string;
    title: string;
    steps: { title: string; text: string }[];
  };
  commands: {
    kicker: string;
    title: string;
    lead: string;
    head: [string, string];
    rows: Command[];
    more: string;
  };
  updates: {
    kicker: string;
    title: string;
    lead: string;
    head: [string, string, string];
    keys: { name: string; id: string; key: string }[];
    points: string[];
    trust: string;
    check: string;
    checkHref: string;
  };
  uninstall: {
    kicker: string;
    title: string;
    lead: string;
    points: string[];
  };
  privacy: {
    kicker: string;
    title: string;
    points: string[];
  };
  soon: {
    badge: string;
    title: string;
    lead: string;
    points: string[];
    note: string;
  };
  footer: {
    source: string;
    security: string;
    readme: string;
    readmeHref: string;
    compat: string;
    license: string;
  };
}

const KEYS = [
  { name: 'Release', id: '7B8244A1E282487E', key: 'RWR+SILioUSCe02FjXoH9VHY/swzxXGRUmz3ixLge+R1Q9YhspEvMs8A' },
  { name: 'Recovery', id: '30D8EBD4CDEAE8F0', key: 'RWTw6OrN1OvYMNRnHzX9mhZugihDvcDXMqqpCGfKAIOxZwUnQU1sba/L' },
];

export const TEXT: Record<Lang, Text> = {
  zh: {
    htmlLang: 'zh-CN',
    title: 'AITP · Claude Code 与 Codex 的本地代理，一条命令装好',
    description: 'AITP 是开源的本地代理：一条命令安装，把 Claude Code（以及可选的 Codex）接到你指定的 API 中转 Gateway。更新有签名，不发送使用统计，一条命令卸载。',
    skip: '跳到安装命令',
    nav: { install: '安装', commands: '命令', updates: '签名更新', uninstall: '卸载', privacy: '隐私' },
    other: { label: 'English', href: '/en/', hreflang: 'en', aria: 'English version' },
    hero: {
      eyebrow: '开源 · MIT 许可',
      title: '把 Claude Code 接到你自己的 Gateway，一条命令。',
      lead: 'AITP 是运行在你电脑上的本地代理。它安装后自动配置 Claude Code（也可以同时配置 Codex），把官方客户端的请求转发到你用地址和 API Key 指定的 API 中转 Gateway。',
      primary: '生成安装命令',
      secondary: '查看源代码',
      facts: ['更新经过签名校验', '不发送使用统计', '一条命令卸载', 'macOS · Linux · Windows'],
    },
    install: {
      kicker: '一键安装',
      title: '生成你的安装命令',
      lead: '填入 Gateway 地址和 API Key，一条命令即可从最新发布版安装 AITP 并完成配置。再次运行同一条命令会更新 AITP 并重新应用这个 Gateway。',
      baseUrl: 'Gateway 地址',
      baseUrlHint: '你的 Gateway 提供的地址，例如 https://gateway.example.com',
      apiKey: 'API Key',
      apiKeyHint: '可不填。留空时安装程序会以不回显的方式询问，Key 不会留在命令历史里。',
      show: '显示',
      options: '选项',
      codex: '同时配置 Codex',
      noStart: '暂不启动本地代理',
      github: '从 GitHub 而不是 aitp.lol 下载安装程序',
      shell: '你的系统',
      bash: 'macOS / Linux',
      windows: 'Windows',
      where: '粘贴到“终端”中运行。',
      waiting: '填入 Gateway 地址后显示命令。',
      copy: '复制',
      privacyTitle: 'Key 只留在本页',
      privacy: '命令在你的浏览器里生成。本页不发送任何数据、不保存 Key，也不加载其他网站的内容；只记住你填过的 Gateway 地址。',
    },
    after: {
      title: '装好之后',
      claude: '照常运行 Claude Code，它已经通过本地代理连接：',
      codex: 'Codex 通过代理运行：',
      start: '稍后启动代理：',
    },
    how: {
      kicker: '安装过程',
      title: '这条命令做了什么',
      steps: [
        {
          title: '下载并核对程序',
          text: '安装程序读取最新发布版的 aitp-manifest.json，下载你平台的程序，按清单核对大小和 SHA-256，装到 ~/.local/bin/aitp（Windows 为 %LOCALAPPDATA%\\AITP\\bin\\aitp.exe，并加入用户 PATH）。已是最新版就不重复下载。',
        },
        {
          title: '配置 Claude Code',
          text: '运行 aitp init：生成本机专用的 CA，把 Claude Code 的用户设置（~/.claude/settings.json，原文件先备份）指向本地代理，并启动或刷新本地代理的用户服务。勾选“同时配置 Codex”时还会运行 aitp init-codex。',
        },
        {
          title: '照常使用',
          text: '直接运行 claude 即可，请求经本地代理转发到你的 Gateway。安装程序不会打印 API Key。',
        },
      ],
    },
    commands: {
      kicker: '命令',
      title: '常用的 aitp 命令',
      lead: '装好之后一般不需要再碰它们；排查问题或换 Gateway 时会用到。',
      head: ['命令', '作用'],
      rows: [
        { cmd: 'aitp status', text: '查看本地代理用户服务的状态' },
        { cmd: 'aitp doctor', text: '检查代理和客户端配置' },
        { cmd: 'aitp claude', text: '代理没在运行时先启动它，再启动 Claude Code' },
        { cmd: 'aitp codex', text: '通过本地代理启动 Codex' },
        { cmd: 'aitp start', text: '安装并启动用户服务' },
        { cmd: 'aitp stop', text: '停止并停用用户服务' },
        { cmd: 'aitp restart', text: '重启用户服务' },
        { cmd: 'aitp logs', text: '持续查看服务日志' },
        { cmd: 'aitp init --base-url <地址> --api-key <Key>', text: '为另一个 Gateway 或新的 Key 重新配置 Claude Code' },
        { cmd: 'aitp init-codex --base-url <地址> --api-key <Key>', text: '配置 Codex（可加 --websockets）' },
        { cmd: 'aitp update', text: '更新程序，只接受签名校验通过的发布版' },
        { cmd: 'aitp upstream-proxy [system|direct|http://host:port]', text: '查看或设置 AITP 自己使用的出口代理' },
        { cmd: 'aitp uninstall [--dry-run]', text: '卸载；--dry-run 只列出将要删除的内容' },
      ],
      more: '全部命令和选项',
    },
    updates: {
      kicker: '签名更新',
      title: '只接受签过名的更新',
      lead: 'aitp update 从本仓库的 GitHub Releases 下载 aitp-manifest.json 和你平台的程序。清单列出每个发布文件的大小和 SHA-256，并用 minisign（Ed25519）签名。只有清单签名能用程序内置的两把公钥之一验证通过、下载的文件又与清单一致时，程序才接受更新。',
      head: ['密钥', 'Key ID', '公钥'],
      keys: KEYS,
      points: [
        'Release 密钥给每个发布版签名。私钥只保存在 Release 工作流受保护的 release 环境中，每次发布都要维护者批准；它不在仓库里，其他任务和 PR 都读不到。',
        'Recovery 密钥的私钥由维护者离线保存，只在 Release 密钥无法使用（丢失或需要更换）时手工签名。',
        '取舍：能控制维护者 GitHub 账号的人可以发布被已安装程序接受的版本。这是为了发布时不需要离线签名步骤而接受的风险；Recovery 密钥不在 GitHub 上。',
      ],
      trust: '一键安装程序本身通过 HTTPS 从 GitHub 获取文件，按清单核对程序，但不自己验证清单签名（aitp update 会）。aitp.lol 上的 setup.sh / setup.ps1 是发布时验签通过后复制的，经 GitHub Pages 和本域名的 DNS 送达。',
      check: '自己核对密钥和发布文件的方法',
      checkHref: `${REPO}/blob/main/README.zh-CN.md#更新与签名`,
    },
    uninstall: {
      kicker: '卸载',
      title: '一条命令卸载',
      lead: 'aitp uninstall 删除 AITP 安装的服务、设置、数据和程序本身，包括它生成的本地 CA 和它添加过的证书信任（例如 Windows 当前用户的根证书）。',
      points: [
        '先运行 aitp uninstall --dry-run，看清楚要删什么、保留什么，再正式卸载；在没有终端的环境里需要 --yes 确认。',
        '客户端设置里只删除与 AITP 写入的值一致的项。但有几处是整块删除：Codex .env 里 AITP 管理的整个区块（区块内你自己加的行也会删掉），以及 AITP 认出的独立环境目录（整个目录树）。',
        'AITP 做的备份（例如 settings.json.bak-<时间>）会保留，里面可能有旧设置或旧 Key；卸载结束时会列出它们，不需要了请自己删除。',
        'Linux 上没有安装 certutil 时，不会清理浏览器 NSS 证书库里的信任记录。卸载后请看一遍输出里“保留/需要处理”的清单。',
      ],
    },
    privacy: {
      kicker: '隐私',
      title: '不发送使用统计',
      points: [
        'AITP 不向维护者或任何分析服务发送使用统计。它接管的模型请求只转发到你选择的 Gateway。',
        '程序只在你运行 aitp update 时访问 GitHub Releases 检查更新，不会在后台自动检查。',
        '详细的请求日志和请求正文追踪只在你明确打开时才会写入（例如 aitp --verbose）。',
        'aitp init 会在 Claude Code 设置里打开 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC，本地代理也会拒绝 Claude Code 发往 Datadog、Sentry 的日志和错误上报。',
        '本页面（aitp.lol）同样不加载任何统计脚本或第三方资源。',
      ],
    },
    soon: {
      badge: '开发中',
      title: '多服务商切换',
      lead: '这是正在开发、尚未发布的功能。当前发布版还没有这项能力，细节在发布前可能变化。',
      points: [
        '保存多个服务商和账号，并在它们之间切换。',
        '一个只在本机打开的管理页面。',
      ],
      note: '发布后会在这里和 GitHub Releases 说明。',
    },
    footer: {
      source: 'GitHub 源代码',
      security: '安全问题报告',
      readme: '中文说明',
      readmeHref: `${REPO}/blob/main/README.zh-CN.md`,
      compat: '兼容性',
      license: 'MIT 许可',
    },
  },
  en: {
    htmlLang: 'en',
    title: 'AITP · A local proxy for Claude Code and Codex, set up in one command',
    description: 'AITP is an open-source local proxy: one command installs it and points Claude Code (and optionally Codex) at the API relay Gateway you choose. Signed updates, no usage statistics, one-command uninstall.',
    skip: 'Skip to the setup command',
    nav: { install: 'Install', commands: 'Commands', updates: 'Signed updates', uninstall: 'Uninstall', privacy: 'Privacy' },
    other: { label: '中文', href: '/', hreflang: 'zh-CN', aria: '中文版' },
    hero: {
      eyebrow: 'Open source · MIT',
      title: 'Point Claude Code at your own Gateway, in one command.',
      lead: 'AITP is a local proxy that runs on your machine. It configures Claude Code (and, if you like, Codex) and forwards the official clients\' traffic to the API relay Gateway you choose with a base URL and an API key.',
      primary: 'Generate the setup command',
      secondary: 'View the source',
      facts: ['Signature-checked updates', 'No usage statistics', 'One-command uninstall', 'macOS · Linux · Windows'],
    },
    install: {
      kicker: 'One-line setup',
      title: 'Generate your setup command',
      lead: 'Enter your Gateway and API key; one command installs AITP from its latest release and configures it. Running the same command again updates AITP and applies the Gateway again.',
      baseUrl: 'Gateway base URL',
      baseUrlHint: 'The address your Gateway gives you, e.g. https://gateway.example.com',
      apiKey: 'API key',
      apiKeyHint: 'Optional. Leave it empty and the installer asks for it without echo, so it stays out of your shell history.',
      show: 'Show',
      options: 'Options',
      codex: 'Also configure Codex',
      noStart: 'Do not start the local proxy yet',
      github: 'Download the installer from GitHub instead of aitp.lol',
      shell: 'Your system',
      bash: 'macOS / Linux',
      windows: 'Windows',
      where: 'Paste into Terminal.',
      waiting: 'Enter the Gateway base URL to see the command.',
      copy: 'Copy',
      privacyTitle: 'Your key stays here',
      privacy: 'This page builds the command in your browser. It sends nothing anywhere, stores no key and loads nothing from other sites; it only remembers the Gateway URL you entered.',
    },
    after: {
      title: 'Afterwards',
      claude: 'Run Claude Code as usual; it now goes through the local proxy:',
      codex: 'Codex goes through the proxy with:',
      start: 'Start the proxy later with:',
    },
    how: {
      kicker: 'What it does',
      title: 'What the command does',
      steps: [
        {
          title: 'Downloads and checks the program',
          text: 'The installer reads aitp-manifest.json of the latest release, downloads the program for your platform, checks its size and SHA-256 against the manifest and installs it to ~/.local/bin/aitp (on Windows %LOCALAPPDATA%\\AITP\\bin\\aitp.exe, added to your user PATH). A program that is already current is not downloaded again.',
        },
        {
          title: 'Configures Claude Code',
          text: 'It runs aitp init, which creates a CA for this installation, points Claude Code\'s user settings (~/.claude/settings.json, backed up first) at the local proxy and starts (or refreshes) the local proxy\'s user service. With "Also configure Codex" it runs aitp init-codex too.',
        },
        {
          title: 'You use Claude Code as usual',
          text: 'Run claude; its requests go through the local proxy to your Gateway. The installer never prints the API key.',
        },
      ],
    },
    commands: {
      kicker: 'Commands',
      title: 'The aitp commands you may need',
      lead: 'After setup you rarely need them; they help when checking a problem or switching Gateways.',
      head: ['Command', 'What it does'],
      rows: [
        { cmd: 'aitp status', text: 'Show the status of the local proxy\'s user service' },
        { cmd: 'aitp doctor', text: 'Check the proxy and the client configuration' },
        { cmd: 'aitp claude', text: 'Start the proxy if it is not running, then launch Claude Code' },
        { cmd: 'aitp codex', text: 'Launch Codex through the local proxy' },
        { cmd: 'aitp start', text: 'Install and start the user service' },
        { cmd: 'aitp stop', text: 'Stop and disable the user service' },
        { cmd: 'aitp restart', text: 'Restart the user service' },
        { cmd: 'aitp logs', text: 'Follow the service logs' },
        { cmd: 'aitp init --base-url <url> --api-key <key>', text: 'Configure Claude Code again, for another Gateway or a new key' },
        { cmd: 'aitp init-codex --base-url <url> --api-key <key>', text: 'Configure Codex (optionally --websockets)' },
        { cmd: 'aitp update', text: 'Update the program; only signature-verified releases are accepted' },
        { cmd: 'aitp upstream-proxy [system|direct|http://host:port]', text: 'Show or set the proxy AITP itself uses' },
        { cmd: 'aitp uninstall [--dry-run]', text: 'Uninstall; --dry-run only lists what would be removed' },
      ],
      more: 'All commands and options',
    },
    updates: {
      kicker: 'Signed updates',
      title: 'Only signed updates are accepted',
      lead: 'aitp update downloads aitp-manifest.json and the program for your platform from this repository\'s GitHub Releases. The manifest lists every release file with its size and SHA-256 and is signed with minisign (Ed25519). The program accepts an update only if the manifest\'s signature verifies with one of the two public keys built into it, and the downloaded file matches the manifest.',
      head: ['Key', 'Key id', 'Public key'],
      keys: KEYS,
      points: [
        'The Release key signs every release. Its private key is held only by the Release workflow, in the protected release environment (the maintainer approves each publish run); it is not in the repository and no other job or pull request can read it.',
        'The Recovery key\'s private key is kept offline by the maintainer. It signs by hand only when the Release key cannot be used (lost, or to be replaced).',
        'Trade-off: whoever controls the maintainer\'s GitHub account can publish a release that installed programs accept. This is accepted for releases without an offline signing step; the Recovery key stays out of reach of GitHub.',
      ],
      trust: 'The one-line installer gets its files over HTTPS from GitHub and checks the program against the manifest, but does not verify the manifest\'s signature itself (aitp update does). The setup.sh / setup.ps1 on aitp.lol were copied after their signature verified at publish time, and reach you through GitHub Pages and this domain\'s DNS.',
      check: 'How to check the keys and a release yourself',
      checkHref: `${REPO}#updates-and-their-signatures`,
    },
    uninstall: {
      kicker: 'Uninstall',
      title: 'Uninstall in one command',
      lead: 'aitp uninstall removes the services, settings, data and the program AITP installed, including the local CA it generated and the certificate trust it added (for example the Windows CurrentUser root store).',
      points: [
        'Run aitp uninstall --dry-run first to see what will be removed and what is kept; without a terminal it needs --yes.',
        'In client settings it removes only values equal to what AITP wrote. A few things go as a whole: the AITP-managed block in Codex\'s .env (including lines you added inside it), and the separate environment directories AITP recognizes (whole directory trees).',
        'Backups AITP made (for example settings.json.bak-<time>) are kept and may hold old settings or keys; uninstall lists them at the end, delete them yourself when no longer needed.',
        'On Linux without certutil, trust entries in the browser NSS certificate database are not cleaned up. Afterwards, read the "kept / needs your attention" list in the output.',
      ],
    },
    privacy: {
      kicker: 'Privacy',
      title: 'No usage statistics',
      points: [
        'AITP sends no usage statistics to the maintainer or to any analytics service. The model requests it manages are forwarded only to the Gateway you chose.',
        'The program contacts GitHub Releases only when you run aitp update; it does not check for updates in the background.',
        'Detailed request logs and request-body traces are written only when you turn them on explicitly (for example aitp --verbose).',
        'aitp init turns on CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC in Claude Code\'s settings, and the local proxy refuses Claude Code\'s log and error reports to Datadog and Sentry.',
        'This page (aitp.lol) loads no analytics either, and nothing from other sites.',
      ],
    },
    soon: {
      badge: 'In development',
      title: 'Switching between providers',
      lead: 'This is in development and not released. The current release does not do this yet, and details may change before it ships.',
      points: [
        'Keep several providers and accounts, and switch between them.',
        'A management page that opens on your machine only.',
      ],
      note: 'It will be announced here and in GitHub Releases.',
    },
    footer: {
      source: 'Source on GitHub',
      security: 'Report a security issue',
      readme: 'README',
      readmeHref: `${REPO}#readme`,
      compat: 'Compatibility',
      license: 'MIT license',
    },
  },
};
