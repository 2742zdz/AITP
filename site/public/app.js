// AITP setup command generator. Everything happens in this page: the API key
// is never sent anywhere, never stored and never put into the URL. The only
// thing remembered (localStorage) is the Gateway base URL. The page's own
// language (<html lang>: / is Chinese, /en/ English) picks the messages.
//
// The pure functions (quoting, validation, command building) are exported
// for scripts/test_site.js when this file runs under Node.
(function () {
  'use strict';

  var SITE_BASE = 'https://aitp.lol';
  var GITHUB_BASE = 'https://github.com/2742zdz/AITP/releases/latest/download';
  var REPO_URL = 'https://github.com/2742zdz/AITP';

  // --- quoting --------------------------------------------------------------

  // POSIX shell (bash, zsh): single quotes keep everything literal; a single
  // quote ends the string, is written escaped, and the string starts again.
  function shellQuote(value) {
    return "'" + value.replace(/'/g, "'\\''") + "'";
  }

  // PowerShell: in a single-quoted string only a single quote is special,
  // doubled. PowerShell also takes the typographic single quotes U+2018,
  // U+2019, U+201A and U+201B as single quotes, so they are doubled too.
  function psQuote(value) {
    return "'" + value.replace(/['\u2018\u2019\u201a\u201b]/g, '$&$&') + "'";
  }

  // The Windows line, powershell -c "...", is pasted into CMD or PowerShell.
  // Printable ASCII only: the classic console turns pasted dashes and
  // no-break spaces into - and space, and PowerShell takes typographic double
  // quotes as ". Inside the double quotes no " may close it early, CMD must
  // not expand %VAR% or !VAR! (delayed expansion on), and a calling
  // PowerShell must not expand $ or the backtick. CMD's & | < > ^ are
  // literal there.
  function windowsSafe(value) {
    return /^[\x20-\x7e]*$/.test(value) && !/["%!$`]/.test(value);
  }

  // --- validation -----------------------------------------------------------

  var LOCAL_HOSTS = ['localhost', '127.0.0.1', '[::1]'];
  // What the installers accept (setup.sh check_url, setup.ps1 Assert-Url).
  var INSTALLER_URL = /^https?:\/\/([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?(\/[^\s?#]*)?$/;

  // The Gateway base URL: { url, warnings } or { error }. `url` is the
  // serialized absolute http(s) URL without a trailing slash; non-ASCII host
  // names come out in punycode and unsafe path characters percent-encoded.
  function parseBaseUrl(raw) {
    var text = String(raw).trim();
    if (text === '') return { error: 'empty' };
    if (/[\u0000-\u001f\u007f]/.test(text)) return { error: 'invalid' };
    var url;
    try {
      url = new URL(text);
    } catch (e) {
      return { error: 'invalid' };
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return { error: 'scheme' };
    if (url.username !== '' || url.password !== '') return { error: 'credentials' };
    if (url.search !== '' || url.hash !== '' || /[?#]/.test(text)) return { error: 'query' };
    if (url.hostname === '') return { error: 'invalid' };
    var serialized = url.href.replace(/\/+$/, '');
    if (!INSTALLER_URL.test(serialized)) return { error: 'invalid' };
    var warnings = [];
    if (url.protocol === 'http:' && LOCAL_HOSTS.indexOf(url.hostname) < 0) warnings.push('http');
    if (/\/v1$/.test(serialized)) warnings.push('v1');
    return { url: serialized, warnings: warnings };
  }

  // The API key: { key } (surrounding whitespace removed; '' = ask for it)
  // or { error }.
  function parseApiKey(raw) {
    var key = String(raw).trim();
    if (/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/.test(key)) return { error: 'control' };
    return { key: key };
  }

  // --- commands -------------------------------------------------------------

  function installerBase(github) {
    return github ? GITHUB_BASE : SITE_BASE;
  }

  function bashCommand(url, key, options) {
    var parts = ['curl -fsSL ' + installerBase(options.github) + '/setup.sh | bash -s --',
      '--base-url ' + shellQuote(url)];
    if (key !== '') parts.push('--api-key ' + shellQuote(key));
    if (options.codex) parts.push('--codex');
    if (options.noStart) parts.push('--no-start');
    return parts.join(' ');
  }

  // setup.ps1 piped into iex only defines Install-Aitp (AITP 0.1.6+).
  function windowsCommand(url, key, options) {
    var parts = ['irm ' + installerBase(options.github) + '/setup.ps1 | iex; Install-Aitp',
      '-BaseUrl ' + psQuote(url)];
    if (key !== '') parts.push('-ApiKey ' + psQuote(key));
    if (options.codex) parts.push('-Codex');
    if (options.noStart) parts.push('-NoStart');
    return 'powershell -c "' + parts.join(' ') + '"';
  }

  var BUILDERS = { bash: bashCommand, windows: windowsCommand };

  // { command } or { error }: the one-line command for `shell` ('bash' for
  // macOS / Linux, 'windows'). options: { codex, noStart, github }.
  function buildCommand(shell, rawUrl, rawKey, options) {
    var builder = BUILDERS[shell];
    if (!builder) return { error: 'shell' };
    var base = parseBaseUrl(rawUrl);
    if (base.error) return { error: 'url-' + base.error };
    var api = parseApiKey(rawKey);
    if (api.error) return { error: 'key-' + api.error };
    if (shell === 'windows' && !windowsSafe(api.key)) return { error: 'key-windows' };
    if (shell === 'windows' && !windowsSafe(base.url)) return { error: 'url-windows' };
    return { command: builder(base.url, api.key, options || {}), url: base.url, warnings: base.warnings };
  }

  // The base URL a link passes in the fragment (#base_url=...), validated;
  // null when there is none or it is not usable.
  function fragmentBaseUrl(hash) {
    var text = String(hash || '').replace(/^#/, '');
    if (text === '') return null;
    var value;
    try {
      value = new URLSearchParams(text).get('base_url');
    } catch (e) {
      return null;
    }
    if (value === null) return null;
    var base = parseBaseUrl(value);
    return base.error ? null : base.url;
  }

  // The link to the page in the other language (`path`: '/' or '/en/'). A
  // Gateway that a link filled in (and that is still unchanged in the field)
  // goes along in the fragment, validated again, so the other page shows it
  // with the same notice; nothing else does (never the key).
  function languageHref(path, linkUrl) {
    if (!linkUrl) return path;
    var base = parseBaseUrl(linkUrl);
    if (base.error) return path;
    return path + '#base_url=' + encodeURIComponent(base.url);
  }

  // The later start command for a `--no-start` setup: only what it configured.
  // With separately selected Claude and Codex environments a bare
  // `aitp start` also refreshes Codex's running proxy.
  function startCommand(codex) {
    return codex ? 'aitp start' : 'aitp --environment claude start';
  }

  var api = {
    shellQuote: shellQuote,
    psQuote: psQuote,
    windowsSafe: windowsSafe,
    parseBaseUrl: parseBaseUrl,
    parseApiKey: parseApiKey,
    buildCommand: buildCommand,
    startCommand: startCommand,
    fragmentBaseUrl: fragmentBaseUrl,
    languageHref: languageHref,
    SITE_BASE: SITE_BASE,
    GITHUB_BASE: GITHUB_BASE
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
  if (typeof document === 'undefined') return;

  // --- the page -------------------------------------------------------------

  var TEXT = {
    en: {
      show: 'Show',
      hide: 'Hide',
      showKey: 'Show the API key',
      hideKey: 'Hide the API key',
      bashWhere: 'Paste into Terminal.',
      windowsWhere: 'Paste into Command Prompt or PowerShell.',
      copied: 'Copied',
      copyFailed: 'Copy failed. Press Show first (the key is masked), then select the command and copy it.',
      keyMasked: 'The key is masked here; Copy copies the full command.',
      keyPrompt: 'No key given: the installer will ask for it.',
      waiting: 'Enter the Gateway base URL to see the command.',
      fixAbove: 'Correct the field marked above to see the command.',
      'url-empty': 'Enter the Gateway base URL to see the command.',
      'url-invalid': 'This is not a valid http(s) URL.',
      'url-scheme': 'The URL must start with https:// (or http:// for this machine).',
      'url-credentials': 'The URL must not contain a user name or password.',
      'url-query': 'The URL must not contain ? or #.',
      'url-windows': 'This URL contains %, ! or $, which Command Prompt or PowerShell would change inside the Windows command.',
      'key-control': 'The key contains a line break or control character; paste it again.',
      'key-windows': 'This key contains " % ! $ ` or a non-ASCII character, which Command Prompt or PowerShell would change inside the Windows command. Leave the key empty and type it when the installer asks.',
      'warn-http': 'Plain http: the API key would travel unencrypted. Use https unless the Gateway runs on this machine.',
      'warn-v1': 'The URL ends in /v1. Usually the Gateway root without /v1 is meant; check your Gateway\'s instructions.',
      'from-link': 'This address was filled in by the link you opened ({host}); AITP does not check it. Continue only if this is your Gateway: your key and requests will go there.',
    },
    zh: {
      show: '显示',
      hide: '隐藏',
      showKey: '显示 API Key',
      hideKey: '隐藏 API Key',
      bashWhere: '粘贴到“终端”中运行。',
      windowsWhere: '粘贴到“命令提示符”或 PowerShell 中运行。',
      copied: '已复制',
      copyFailed: '复制失败。请先点“显示”（Key 被遮住了），再手动选中命令复制。',
      keyMasked: '此处遮住了 Key；“复制”会复制完整命令。',
      keyPrompt: '未填 Key：安装程序会询问。',
      waiting: '填入 Gateway 地址后显示命令。',
      fixAbove: '请先修正上方标出的输入项。',
      'url-empty': '填入 Gateway 地址后显示命令。',
      'url-invalid': '这不是有效的 http(s) 地址。',
      'url-scheme': '地址须以 https:// 开头（本机可用 http://）。',
      'url-credentials': '地址中不能包含用户名或密码。',
      'url-query': '地址中不能包含 ? 或 #。',
      'url-windows': '此地址含有 %、! 或 $，在“命令提示符”或 PowerShell 中会被改写，无法用于 Windows 命令。',
      'key-control': 'Key 中有换行或控制字符，请重新粘贴。',
      'key-windows': '此 Key 含有 "、%、!、$、` 或非 ASCII 字符，在“命令提示符”或 PowerShell 中会被改写。请将 Key 留空，等安装程序询问时再输入。',
      'warn-http': '这是明文 http：API Key 将不加密传输。除非 Gateway 就在本机，请使用 https。',
      'warn-v1': '地址以 /v1 结尾。通常应填不带 /v1 的 Gateway 根地址，请核对 Gateway 的说明。',
      'from-link': '此地址由你打开的链接预填（{host}），AITP 不对它做任何核实。确认这是你自己的 Gateway 再继续：你的 Key 和请求都会发往它。',
    }
  };

  var SHELLS = ['bash', 'windows'];
  var STORE_URL = 'aitp.base_url';

  var state = {
    lang: 'en',
    shell: 'bash',
    showKey: false,
    // The Gateway a link filled in (#base_url=...), if any.
    linkUrl: null
  };

  function $(id) {
    return document.getElementById(id);
  }

  function store(name, value) {
    try {
      if (value === null) window.localStorage.removeItem(name);
      else window.localStorage.setItem(name, value);
    } catch (e) { /* storage unavailable: nothing is remembered */ }
  }

  function load(name) {
    try {
      return window.localStorage.getItem(name);
    } catch (e) {
      return null;
    }
  }

  function t(name) {
    return TEXT[state.lang][name] || TEXT.en[name] || name;
  }

  function updateKeyToggle() {
    var button = $('key-toggle');
    $('api-key').type = state.showKey ? 'text' : 'password';
    button.textContent = state.showKey ? t('hide') : t('show');
    button.setAttribute('aria-pressed', state.showKey ? 'true' : 'false');
    button.setAttribute('aria-label', state.showKey ? t('hideKey') : t('showKey'));
  }

  function options() {
    return {
      codex: $('opt-codex').checked,
      noStart: $('opt-no-start').checked,
      github: $('opt-github').checked
    };
  }

  // The current command, or null with a reason shown.
  var current = null;

  function setMessage(element, name) {
    element.textContent = name ? t(name) : '';
    element.hidden = !name;
  }

  function render() {
    var rawUrl = $('base-url').value;
    var rawKey = $('api-key').value;
    var result = buildCommand(state.shell, rawUrl, rawKey, options());
    var output = $('command');
    var copy = $('copy');
    var base = parseBaseUrl(rawUrl);
    $('base-url').setAttribute('aria-invalid', (base.error && base.error !== 'empty') || result.error === 'url-windows' ? 'true' : 'false');
    var keyCheck = parseApiKey(rawKey);
    $('api-key').setAttribute('aria-invalid', keyCheck.error || result.error === 'key-windows' ? 'true' : 'false');

    setMessage($('url-error'), base.error && base.error !== 'empty' ? 'url-' + base.error : null);
    setMessage($('key-error'), keyCheck.error ? 'key-' + keyCheck.error : null);
    var warnings = base.warnings || [];
    setMessage($('url-warning'), warnings.length ? 'warn-' + warnings[0] : null);
    setMessage($('url-warning-2'), warnings.length > 1 ? 'warn-' + warnings[1] : null);
    // A Gateway prefilled by a link (#base_url=...) is named as such while it is unchanged.
    var fromLink = state.linkUrl && !base.error && base.url === state.linkUrl;
    $('url-from-link').textContent = fromLink ? t('from-link').replace('{host}', new URL(base.url).host) : '';
    $('url-from-link').hidden = !fromLink;
    var languageLinks = document.querySelectorAll('[data-lang-path]');
    for (var i = 0; i < languageLinks.length; i++) {
      languageLinks[i].setAttribute('href', languageHref(languageLinks[i].getAttribute('data-lang-path'), fromLink ? base.url : null));
    }

    $('shell-where').textContent = t(state.shell + 'Where');
    $('after-start').hidden = !$('opt-no-start').checked;
    $('after-codex').hidden = !$('opt-codex').checked;
    var start = startCommand($('opt-codex').checked);
    $('start-command').textContent = start;
    $('copy-start').setAttribute('data-copy', start);

    if (result.error) {
      current = null;
      output.textContent = '';
      output.parentNode.hidden = true;
      copy.disabled = true;
      // A field error is shown at its field; the Windows limits only here.
      var reason = result.error === 'url-empty' ? 'waiting'
        : result.error === 'key-windows' || result.error === 'url-windows' ? result.error
        : 'fixAbove';
      setMessage($('command-status'), reason);
      $('command-status').className = result.error === 'url-empty' ? 'status' : 'status error';
      setMessage($('key-note'), null);
      return;
    }
    current = result.command;
    var key = keyCheck.key;
    var shown = current;
    if (key !== '' && !state.showKey) {
      // Built again with a mask in place of the key (same quoting rules).
      // An ASCII placeholder passes every shell's checks; only the key
      // argument is replaced by dots (the URL may contain the same text).
      var dots = "'\u2022\u2022\u2022\u2022\u2022\u2022\u2022\u2022'";
      shown = buildCommand(state.shell, rawUrl, 'AITPMASKEDKEY', options()).command
        .replace(" --api-key 'AITPMASKEDKEY'", ' --api-key ' + dots)
        .replace(" -ApiKey 'AITPMASKEDKEY'", ' -ApiKey ' + dots);
    }
    output.textContent = shown;
    output.parentNode.hidden = false;
    copy.disabled = false;
    setMessage($('command-status'), null);
    setMessage($('key-note'), key === '' ? 'keyPrompt' : state.showKey ? null : 'keyMasked');
  }

  function selectShell(shell, focus) {
    state.shell = shell;
    for (var i = 0; i < SHELLS.length; i++) {
      var tab = $('tab-' + SHELLS[i]);
      var selected = SHELLS[i] === shell;
      tab.setAttribute('aria-selected', selected ? 'true' : 'false');
      tab.tabIndex = selected ? 0 : -1;
      if (selected && focus) tab.focus();
    }
    $('panel').setAttribute('aria-labelledby', 'tab-' + shell);
    render();
  }

  function flash(button, status, name, ok) {
    status.textContent = t(name);
    status.className = ok ? 'copy-status' : 'copy-status error';
    if (ok) {
      button.classList.add('done');
      window.setTimeout(function () {
        button.classList.remove('done');
        status.textContent = '';
      }, 2000);
    }
  }

  function copyText(text, button, status) {
    if (!text) return;
    var done = function () { flash(button, status, 'copied', true); };
    var fail = function () { flash(button, status, 'copyFailed', false); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, fail);
    } else {
      fail();
    }
  }

  function defaultShell() {
    var platform = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || navigator.userAgent || '';
    return /win/i.test(platform) && !/darwin/i.test(platform) ? 'windows' : 'bash';
  }

  function init() {
    state.lang = /^zh\b/i.test(document.documentElement.lang) ? 'zh' : 'en';

    var fromLink = fragmentBaseUrl(window.location.hash);
    var remembered = load(STORE_URL);
    if (fromLink) {
      $('base-url').value = fromLink;
      state.linkUrl = fromLink;
    }
    else if (remembered && !parseBaseUrl(remembered).error) $('base-url').value = remembered;

    $('base-url').addEventListener('input', render);
    $('base-url').addEventListener('change', function () {
      var base = parseBaseUrl($('base-url').value);
      store(STORE_URL, base.error ? null : base.url);
    });
    $('api-key').addEventListener('input', render);
    $('key-toggle').addEventListener('click', function () {
      state.showKey = !state.showKey;
      updateKeyToggle();
      render();
    });
    ['opt-codex', 'opt-no-start', 'opt-github'].forEach(function (id) {
      $(id).addEventListener('change', render);
    });
    SHELLS.forEach(function (shell, index) {
      var tab = $('tab-' + shell);
      tab.addEventListener('click', function () { selectShell(shell, false); });
      tab.addEventListener('keydown', function (event) {
        var next = null;
        if (event.key === 'ArrowRight') next = SHELLS[(index + 1) % SHELLS.length];
        else if (event.key === 'ArrowLeft') next = SHELLS[(index + SHELLS.length - 1) % SHELLS.length];
        else if (event.key === 'Home') next = SHELLS[0];
        else if (event.key === 'End') next = SHELLS[SHELLS.length - 1];
        if (next) {
          event.preventDefault();
          selectShell(next, true);
        }
      });
    });
    $('copy').addEventListener('click', function () {
      copyText(current, $('copy'), $('copy-status'));
    });
    var copyButtons = document.querySelectorAll('[data-copy]');
    for (var i = 0; i < copyButtons.length; i++) {
      (function (button) {
        button.addEventListener('click', function () {
          copyText(button.getAttribute('data-copy'), button, $(button.getAttribute('data-status')));
        });
      })(copyButtons[i]);
    }

    state.shell = defaultShell();
    updateKeyToggle();
    selectShell(state.shell, false);
    document.documentElement.classList.add('ready');
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
