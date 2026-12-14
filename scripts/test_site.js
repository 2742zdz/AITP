// Tests of the setup command generator (site/public/app.js): quoting, validation
// and the generated commands. Plain Node, no dependencies:
//   node scripts/test_site.js
'use strict';

const assert = require('node:assert/strict');
const path = require('node:path');
const {test} = require('node:test');

const site = require(path.resolve(__dirname, '../site/public/app.js'));

const URL_OK = 'https://gateway.example.com';

test('bash single quotes: a quote ends the string, is escaped, and it starts again', () => {
    assert.equal(site.shellQuote('abc'), "'abc'");
    assert.equal(site.shellQuote("a'b"), "'a'\\''b'");
    assert.equal(site.shellQuote("''"), "''\\'''\\'''");
    assert.equal(site.shellQuote('$(id) `id` $HOME "x" \\ ! *'), "'$(id) `id` $HOME \"x\" \\ ! *'");
});

test('PowerShell single quotes double every single quote, typographic ones too', () => {
    assert.equal(site.psQuote('abc'), "'abc'");
    assert.equal(site.psQuote("a'b"), "'a''b'");
    assert.equal(site.psQuote('a‘b’c‚d‛e'), "'a‘‘b’’c‚‚d‛‛e'");
    assert.equal(site.psQuote('$env:X `n "y"'), "'$env:X `n \"y\"'");
});

test('bash command', () => {
    const key = "sk-a'b$c";
    const result = site.buildCommand('bash', URL_OK, key, {});
    assert.equal(result.command,
        "curl -fsSL https://aitp.lol/setup.sh | bash -s -- --base-url 'https://gateway.example.com' --api-key 'sk-a'\\''b$c'");
    const flags = site.buildCommand('bash', URL_OK + '/', 'k', {codex: true, noStart: true, github: true});
    assert.equal(flags.command,
        "curl -fsSL https://github.com/2742zdz/AITP/releases/latest/download/setup.sh | bash -s -- " +
        "--base-url 'https://gateway.example.com' --api-key 'k' --codex --no-start");
});

test('Windows command: one line for CMD and PowerShell', () => {
    const result = site.buildCommand('windows', URL_OK, "k'ey", {codex: true});
    assert.equal(result.command,
        'powershell -c "irm https://aitp.lol/setup.ps1 | iex; Install-Aitp ' +
        "-BaseUrl 'https://gateway.example.com' -ApiKey 'k''ey' -Codex" + '"');
    const github = site.buildCommand('windows', URL_OK, 'k', {noStart: true, github: true});
    assert.equal(github.command,
        'powershell -c "irm https://github.com/2742zdz/AITP/releases/latest/download/setup.ps1 | iex; Install-Aitp ' +
        "-BaseUrl 'https://gateway.example.com' -ApiKey 'k' -NoStart" + '"');
    // & ^ | < > are literal inside the double quotes.
    const literal = site.buildCommand('windows', URL_OK, "a&b^c|d<e>f'g", {});
    assert.ok(literal.command.includes("-ApiKey 'a&b^c|d<e>f''g'"));
    // Exactly the two wrapping double quotes.
    assert.equal(literal.command.split('"').length - 1, 2);
});

test('Windows refuses a key that CMD or PowerShell would change inside the double quotes', () => {
    for (const key of ['a"b', 'a%PATH%b', '%', '"', 'a!PATH!b', '!', 'a$HOME', '$(calc)', 'a`b',
        'a\u201cb', 'a\u201db', 'a\u201eb', 'sk\u2013x', 'sk\u2014x', 'a\u00a0b', 'a\u202fb', 'a\u2018b', 'k\u00e9y']) {
        assert.deepEqual(site.buildCommand('windows', URL_OK, key, {}), {error: 'key-windows'}, key);
        // macOS / Linux takes it.
        assert.ok(site.buildCommand('bash', URL_OK, key, {}).command, key);
    }
    assert.equal(site.windowsSafe("sk-aaa_BBB-000'x"), true);
});

test('an empty key leaves the key option out (the installer asks for it)', () => {
    for (const key of ['', '   ']) {
        assert.equal(site.buildCommand('bash', URL_OK, key, {}).command,
            "curl -fsSL https://aitp.lol/setup.sh | bash -s -- --base-url 'https://gateway.example.com'");
        assert.equal(site.buildCommand('windows', URL_OK, key, {codex: true}).command,
            'powershell -c "irm https://aitp.lol/setup.ps1 | iex; Install-Aitp -BaseUrl \'https://gateway.example.com\' -Codex"');
    }
});

test('keys: surrounding whitespace removed, control characters refused', () => {
    assert.deepEqual(site.parseApiKey('  sk-1 \t'), {key: 'sk-1'});
    for (const key of ['a\nb', 'a\rb', 'a\u0000b', 'a\u001bb', 'a\u007fb', 'a\u0085b', 'a\u2028b', 'a\u2029b', 'a\tb']) {
        assert.deepEqual(site.parseApiKey(key), {error: 'control'}, JSON.stringify(key));
        assert.deepEqual(site.buildCommand('bash', URL_OK, key, {}), {error: 'key-control'});
    }
});

test('base URLs: http(s), no credentials, query or fragment, no trailing slash', () => {
    const ok = {
        'https://gateway.example.com': 'https://gateway.example.com',
        'https://gateway.example.com/': 'https://gateway.example.com',
        '  https://gateway.example.com/api//  ': 'https://gateway.example.com/api',
        'HTTPS://Gateway.Example.COM:8443/x': 'https://gateway.example.com:8443/x',
        'http://localhost:8080': 'http://localhost:8080',
        'http://127.0.0.1': 'http://127.0.0.1',
        'http://[::1]:9/': 'http://[::1]:9',
        'https://例子.example/': 'https://xn--fsqu00a.example',
        "https://g.example/a'b c": "https://g.example/a'b%20c",
    };
    for (const [raw, url] of Object.entries(ok)) {
        const result = site.parseBaseUrl(raw);
        assert.equal(result.url, url, raw);
        assert.deepEqual(result.warnings, [], raw);
    }
    const bad = {
        '': 'empty',
        '   ': 'empty',
        'gateway.example.com': 'invalid',
        'ftp://gateway.example.com': 'scheme',
        'javascript:alert(1)': 'scheme',
        'file:///etc/passwd': 'scheme',
        'https://user:pw@gateway.example.com': 'credentials',
        'https://user@gateway.example.com': 'credentials',
        'https://gateway.example.com/?a=1': 'query',
        'https://gateway.example.com/?': 'query',
        'https://gateway.example.com/#x': 'query',
        'https://gateway.example.com/#': 'query',
        'https://gate\nway.example.com': 'invalid',
        'https://gateway.example.com/\u0000': 'invalid',
    };
    for (const [raw, error] of Object.entries(bad)) {
        assert.deepEqual(site.parseBaseUrl(raw), {error}, JSON.stringify(raw));
    }
    assert.deepEqual(site.buildCommand('bash', 'ftp://x.example', 'k', {}), {error: 'url-scheme'});
    assert.deepEqual(site.buildCommand('bash', '', 'k', {}), {error: 'url-empty'});
});

test('base URLs: plain http to another machine and a /v1 suffix are warnings', () => {
    assert.deepEqual(site.parseBaseUrl('http://gateway.example.com'), {url: 'http://gateway.example.com', warnings: ['http']});
    assert.deepEqual(site.parseBaseUrl('https://gateway.example.com/v1/'), {url: 'https://gateway.example.com/v1', warnings: ['v1']});
    const result = site.buildCommand('bash', 'http://gateway.example.com', 'k', {});
    assert.ok(result.command.includes("--base-url 'http://gateway.example.com'"));
    assert.deepEqual(result.warnings, ['http']);
});

test('a URL that CMD or PowerShell would change is refused for Windows only', () => {
    for (const raw of ['https://g.example/a%25b', 'https://g.example/a!PATH!b', 'https://g.example/a$HOME']) {
        assert.equal(site.parseBaseUrl(raw).url, raw);
        assert.deepEqual(site.buildCommand('windows', raw, 'k', {}), {error: 'url-windows'});
        assert.ok(site.buildCommand('bash', raw, 'k', {}).command);
    }
});

test('the base URL from a link fragment, validated', () => {
    assert.equal(site.fragmentBaseUrl('#base_url=https://gateway.example.com/'), 'https://gateway.example.com');
    assert.equal(site.fragmentBaseUrl('#base_url=' + encodeURIComponent('https://g.example/x')), 'https://g.example/x');
    assert.equal(site.fragmentBaseUrl('#other=1&base_url=https://g.example'), 'https://g.example');
    for (const hash of ['', '#', '#x=1', '#base_url=', '#base_url=javascript:alert(1)',
        '#base_url=' + encodeURIComponent('https://u:p@g.example'), '#base_url=' + encodeURIComponent('https://g.example/?k=1')]) {
        assert.equal(site.fragmentBaseUrl(hash), null, hash);
    }
});

test('the page sends and stores nothing about the key', () => {
    const source = require('node:fs').readFileSync(path.resolve(__dirname, '../site/public/app.js'), 'utf8');
    for (const forbidden of ['fetch(', 'XMLHttpRequest', 'sendBeacon', 'WebSocket', 'sessionStorage', 'document.cookie', 'innerHTML', 'eval(']) {
        assert.ok(!source.includes(forbidden), forbidden);
    }
    // localStorage only ever holds the base URL and the language.
    const keys = [...source.matchAll(/localStorage\.(\w+)\(/g)].map((match) => match[1]);
    assert.deepEqual([...new Set(keys)].sort(), ['getItem', 'removeItem', 'setItem']);
    assert.ok(!/store\([^)]*api/i.test(source));
});

test('the later start command starts only what the setup configured', () => {
    assert.equal(site.startCommand(false), 'aitp --environment claude start');
    assert.equal(site.startCommand(true), 'aitp start');
});

test('the page has every element the generator script looks up', () => {
    const fs = require('node:fs');
    const source = fs.readFileSync(path.resolve(__dirname, '../site/public/app.js'), 'utf8');
    const page = fs.readFileSync(path.resolve(__dirname, '../site/src/components/Page.astro'), 'utf8');
    const ids = new Set([...source.matchAll(/\$\('([\w-]+)'\)/g)].map((match) => match[1]));
    for (const shell of ['bash', 'windows']) ids.add('tab-' + shell);
    for (const id of ['opt-codex', 'opt-no-start', 'opt-github']) ids.add(id);
    assert.ok(ids.size > 20, [...ids].join(' '));
    for (const id of ids) {
        assert.ok(page.includes(`id="${id}"`), id);
    }
    // Every data-copy button names a status element that exists.
    for (const match of page.matchAll(/data-status="([\w-]+)"/g)) {
        assert.ok(page.includes(`id="${match[1]}"`), match[1]);
    }
});

test('the language link carries only a validated Gateway from a link, never the key', () => {
    assert.equal(site.languageHref('/en/', null), '/en/');
    assert.equal(site.languageHref('/', ''), '/');
    assert.equal(site.languageHref('/en/', 'https://gateway.example.com/'),
        '/en/#base_url=' + encodeURIComponent('https://gateway.example.com'));
    // What the other page reads back is the same Gateway.
    const href = site.languageHref('/', 'https://g.example/a b');
    assert.equal(site.fragmentBaseUrl(href.slice(href.indexOf('#'))), 'https://g.example/a%20b');
    for (const bad of ['javascript:alert(1)', 'https://u:p@g.example', 'https://g.example/?api_key=sk-1', 'https://g.example/#k']) {
        assert.equal(site.languageHref('/en/', bad), '/en/', bad);
    }
    // The page sets the links from the Gateway only (no key in any URL).
    const source = require('node:fs').readFileSync(path.resolve(__dirname, '../site/public/app.js'), 'utf8');
    const call = source.match(/languageHref\(languageLinks\[i\][^;]*;/)[0];
    assert.ok(!/key/i.test(call), call);
    const page = require('node:fs').readFileSync(path.resolve(__dirname, '../site/src/components/Page.astro'), 'utf8');
    assert.equal((page.match(/data-lang-path=/g) || []).length, 2);
});
