#!/usr/bin/env node
// Real-browser check of `aitp ui` (spec §9): the launch file opened in a
// headless browser leads to the page, whose own fetch exchanges the code
// (the server refuses an exchange without the page's exact Origin, so a
// success proves the Origin header); then the code-entry fallback (the
// page without `#k`, the code typed in). Chrome also adds a provider
// through the page's form (the key encrypted in the browser) and switches
// to it.
//
// Plain Node 24 (global WebSocket), no dependencies. Chrome is driven over
// the DevTools protocol, Firefox over WebDriver BiDi. A browser that is not
// installed is SKIP; with none at all the script exits 0 (CI may skip it).
//
//   node scripts/ui_browser_test.js --aitp target/debug/aitp [--browsers chrome,firefox] [--keep]
//
// Everything runs in a throwaway home (HOME, AITP_HOME, CLAUDE_CONFIG_DIR,
// CODEX_HOME, TMPDIR); the platform opener is a script on PATH that only
// records the launch file's path. Nothing outside the workspace is read or
// written, and no service is installed (AITP_SKIP_START=1).
'use strict';

const assert = require('node:assert/strict');
const {spawn, spawnSync} = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

function parseArgs(argv) {
    const args = {aitp: null, browsers: ['chrome', 'firefox'], keep: false};
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--aitp') args.aitp = path.resolve(argv[++i]);
        else if (argv[i] === '--browsers') args.browsers = argv[++i].split(',').filter(Boolean);
        else if (argv[i] === '--keep') args.keep = true;
        else throw new Error(`unknown argument ${argv[i]}`);
    }
    if (!args.aitp) throw new Error('--aitp <path to the aitp program> is required');
    return args;
}

function findBrowser(name) {
    const candidates = name === 'chrome'
        ? [process.env.CHROME_BIN, '/opt/google/chrome/chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser',
            '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome']
        : [process.env.FIREFOX_BIN, '/usr/lib/firefox/firefox', '/usr/bin/firefox', '/Applications/Firefox.app/Contents/MacOS/firefox'];
    return candidates.find((candidate) => candidate && fs.existsSync(candidate)) || null;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitFor(what, check, timeoutMs = 20000) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        const value = await check();
        if (value) return value;
        if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
        await sleep(100);
    }
}

function freePort() {
    return new Promise((resolve, reject) => {
        const server = net.createServer();
        server.listen(0, '127.0.0.1', () => {
            const {port} = server.address();
            server.close(() => resolve(port));
        });
        server.on('error', reject);
    });
}

// ---------------------------------------------------------------- Workspace

class Workspace {
    constructor(aitp) {
        this.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aitp-ui-browser-'));
        fs.chmodSync(this.dir, 0o700);
        this.home = path.join(this.dir, 'home');
        this.bin = path.join(this.dir, 'bin');
        fs.mkdirSync(this.home, {mode: 0o700});
        fs.mkdirSync(this.bin, {mode: 0o700});
        fs.mkdirSync(path.join(this.dir, 'tmp'), {mode: 0o700});
        this.aitp = path.join(this.bin, 'aitp');
        fs.copyFileSync(aitp, this.aitp);
        fs.chmodSync(this.aitp, 0o755);
        this.opened = path.join(this.dir, 'opened.log');
        for (const opener of ['xdg-open', 'open']) {
            const file = path.join(this.bin, opener);
            fs.writeFileSync(file, '#!/bin/sh\nprintf \'%s\\n\' "$1" >> "$UI_OPENED_LOG"\n', {mode: 0o755});
        }
        this.children = [];
    }

    env(extra) {
        const env = {};
        for (const [key, value] of Object.entries(process.env)) {
            const upper = key.toUpperCase();
            if (upper.startsWith('AITP_') || upper.endsWith('_PROXY') || ['CLAUDE_CONFIG_DIR', 'CODEX_HOME', 'ANTHROPIC_BASE_URL', 'CLAUDE_CODE_OAUTH_TOKEN'].includes(upper)) continue;
            if (upper.startsWith('XDG_')) continue;
            env[key] = value;
        }
        return Object.assign(env, {
            HOME: this.home,
            TMPDIR: path.join(this.dir, 'tmp'),
            AITP_HOME: path.join(this.home, '.aitp'),
            CLAUDE_CONFIG_DIR: path.join(this.home, '.claude'),
            CODEX_HOME: path.join(this.home, '.codex'),
            AITP_SKIP_START: '1',
            AITP_UPSTREAM_PROXY: 'direct',
            UI_OPENED_LOG: this.opened,
            PATH: `${this.bin}${path.delimiter}${process.env.PATH}`,
        }, extra || {});
    }

    run(...args) {
        const result = spawnSync(this.aitp, args, {env: this.env(), encoding: 'utf8', timeout: 60000});
        assert.equal(result.status, 0, `aitp ${args.join(' ')}: ${result.stdout}${result.stderr}`);
        return result.stdout;
    }

    store() {
        return JSON.parse(fs.readFileSync(path.join(this.home, '.aitp', 'providers.json'), 'utf8'));
    }

    /** `aitp ui` (non-TTY): its address, and the launch file the opener got. */
    async startUi() {
        fs.rmSync(this.opened, {force: true});
        const child = spawn(this.aitp, ['ui'], {env: this.env(), stdio: ['ignore', 'pipe', 'pipe'], detached: true});
        this.children.push(child);
        let out = '';
        child.stdout.on('data', (data) => (out += data));
        child.stderr.on('data', (data) => (out += data));
        const port = await waitFor('aitp ui to listen', () => {
            const match = /^http:\/\/127\.0\.0\.1:(\d+)\//.exec(out);
            return match ? Number(match[1]) : null;
        });
        const file = await waitFor('the launch file', () =>
            fs.existsSync(this.opened) ? fs.readFileSync(this.opened, 'utf8').trim().split('\n').pop() : null);
        const code = /#k=([A-Z2-7-]+)/.exec(fs.readFileSync(file, 'utf8'))[1];
        return {child, port, file, code, output: () => out};
    }

    async cleanup(keep) {
        for (const child of this.children) killGroup(child);
        // Browser helper processes may still be writing their profile.
        await sleep(500);
        if (!keep) fs.rmSync(this.dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 200});
    }
}

/** Each spawned program leads its own process group: stop the whole group. */
function killGroup(child) {
    try {
        process.kill(-child.pid, 'SIGKILL');
    } catch (_) {
        try {
            child.kill('SIGKILL');
        } catch (_) {
            /* already gone */
        }
    }
}

/** A direct exchange attempt: 401 once the page has used the code. */
async function exchangeStatus(port, code) {
    const response = await fetch(`http://127.0.0.1:${port}/api/session`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}`},
        body: JSON.stringify({code}),
    });
    return response.status;
}

// ---------------------------------------------------------------- Chrome (CDP)

class Cdp {
    static async connect(url) {
        const socket = new WebSocket(url);
        await new Promise((resolve, reject) => {
            socket.onopen = resolve;
            socket.onerror = () => reject(new Error(`cannot connect to ${url}`));
        });
        return new Cdp(socket);
    }

    constructor(socket) {
        this.socket = socket;
        this.id = 0;
        this.pending = new Map();
        this.events = [];
        socket.onmessage = (message) => {
            const data = JSON.parse(message.data);
            if (data.id && this.pending.has(data.id)) {
                const {resolve, reject} = this.pending.get(data.id);
                this.pending.delete(data.id);
                if (data.error) reject(new Error(JSON.stringify(data.error)));
                else resolve(data.result);
            } else if (data.method) this.events.push(data);
        };
    }

    send(method, params, sessionId) {
        const id = ++this.id;
        this.socket.send(JSON.stringify({id, method, params: params || {}, sessionId}));
        return new Promise((resolve, reject) => this.pending.set(id, {resolve, reject}));
    }

    close() {
        this.socket.close();
    }
}

async function withChrome(binary, ws, body) {
    const profile = path.join(ws.dir, 'chrome-profile');
    const child = spawn(binary, [
        '--headless=new', '--no-sandbox', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
        '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
    ], {env: ws.env(), stdio: ['ignore', 'ignore', 'pipe'], detached: true});
    ws.children.push(child);
    const portFile = path.join(profile, 'DevToolsActivePort');
    const [port, browserPath] = await waitFor('Chrome DevTools', () =>
        fs.existsSync(portFile) ? fs.readFileSync(portFile, 'utf8').trim().split('\n') : null);
    const cdp = await Cdp.connect(`ws://127.0.0.1:${port}${browserPath}`);
    try {
        const {targetId} = await cdp.send('Target.createTarget', {url: 'about:blank'});
        const {sessionId} = await cdp.send('Target.attachToTarget', {targetId, flatten: true});
        await cdp.send('Network.enable', {}, sessionId);
        await cdp.send('Page.enable', {}, sessionId);
        const page = {
            navigate: (url) => cdp.send('Page.navigate', {url}, sessionId),
            evaluate: async (expression) => {
                const result = await cdp.send('Runtime.evaluate', {expression, awaitPromise: true, returnByValue: true}, sessionId);
                if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
                return result.result.value;
            },
            /** Headers of POST /api/session as sent on the wire. */
            sessionHeaders: () => {
                const sent = cdp.events.filter((event) => event.method === 'Network.requestWillBeSent'
                    && event.params.request.url.endsWith('/api/session') && event.params.request.method === 'POST');
                const ids = new Set(sent.map((event) => event.params.requestId));
                const extra = cdp.events.filter((event) => event.method === 'Network.requestWillBeSentExtraInfo' && ids.has(event.params.requestId));
                return extra.map((event) => event.params.headers).concat(sent.map((event) => event.params.request.headers));
            },
        };
        await body(page);
    } finally {
        cdp.close();
        killGroup(child);
    }
}

// ---------------------------------------------------------------- Firefox (WebDriver BiDi)

async function withFirefox(binary, ws, body) {
    const profile = path.join(ws.dir, 'firefox-profile');
    fs.mkdirSync(profile, {mode: 0o700});
    // Remote access only from this machine; no first-run pages or updates.
    fs.writeFileSync(path.join(profile, 'user.js'), [
        'user_pref("browser.shell.checkDefaultBrowser", false);',
        'user_pref("browser.startup.homepage_override.mstone", "ignore");',
        'user_pref("datareporting.policy.dataSubmissionEnabled", false);',
        'user_pref("app.update.disabledForTesting", true);',
        'user_pref("remote.prefs.recommended", true);',
    ].join('\n'));
    const port = await freePort();
    const child = spawn(binary, ['--headless', '--no-remote', '--profile', profile, '--remote-debugging-port', String(port), 'about:blank'],
        {env: ws.env({MOZ_DISABLE_AUTO_SAFE_MODE: '1'}), stdio: ['ignore', 'ignore', 'pipe'], detached: true});
    ws.children.push(child);
    let stderr = '';
    child.stderr.on('data', (data) => (stderr += data));
    await waitFor('Firefox WebDriver BiDi', () => stderr.includes('WebDriver BiDi listening'), 30000);
    const bidi = await Cdp.connect(`ws://127.0.0.1:${port}/session`);
    const send = (method, params) => bidi.send(method, params);
    try {
        await send('session.new', {capabilities: {}});
        const tree = await send('browsingContext.getTree', {});
        const context = tree.contexts[0].context;
        const page = {
            navigate: (url) => send('browsingContext.navigate', {context, url, wait: 'none'}),
            evaluate: async (expression) => {
                const result = await send('script.evaluate', {expression, target: {context}, awaitPromise: true, resultOwnership: 'none'});
                if (result.type === 'exception') throw new Error(JSON.stringify(result.exceptionDetails));
                return result.result.value;
            },
            sessionHeaders: () => [],
        };
        await body(page);
    } finally {
        bidi.close();
        killGroup(child);
    }
}

// ---------------------------------------------------------------- Checks

const LOGGED_IN = `(() => { const strip = document.getElementById('strip');
  return Boolean(strip && !strip.hidden && document.querySelector('.brand')); })()`;

async function launchFileFlow(page, ws, results, browser) {
    const ui = await ws.startUi();
    try {
        await page.navigate(`file://${ui.file}`);
        await waitFor(`${browser}: page logged in from the launch file`, async () => {
            try {
                return await page.evaluate(LOGGED_IN);
            } catch (_) {
                return false;
            }
        }, 30000);
        const href = await page.evaluate('location.href');
        assert.equal(href, `http://127.0.0.1:${ui.port}/`, 'the code is removed from the address bar');
        assert.equal(fs.existsSync(path.dirname(ui.file)), false, 'the launch file is removed on exchange');
        assert.equal(await exchangeStatus(ui.port, ui.code), 401, 'the code worked once (the page used it)');
        const headers = page.sessionHeaders();
        let origin = 'not captured (the server accepted the exchange, which requires it)';
        for (const set of headers) {
            for (const [key, value] of Object.entries(set)) {
                if (key.toLowerCase() === 'origin') {
                    assert.equal(value, `http://127.0.0.1:${ui.port}`);
                    origin = value;
                }
            }
        }
        results.push(['PASS', browser, 'launch file -> page -> session exchange', `Origin: ${origin}`]);
        return ui;
    } catch (error) {
        results.push(['FAIL', browser, 'launch file -> page -> session exchange', `${error.message}\n${ui.output()}`]);
        return null;
    }
}

async function codeEntryFlow(page, ws, results, browser) {
    const ui = await ws.startUi();
    try {
        await page.navigate(`http://127.0.0.1:${ui.port}/`);
        await waitFor(`${browser}: the code-entry form`, async () => {
            try {
                return await page.evaluate('Boolean(document.getElementById("code"))');
            } catch (_) {
                return false;
            }
        });
        // Typed in lower case with spaces: the server normalizes it.
        const typed = ui.code.toLowerCase().replace(/-/g, ' ');
        await page.evaluate(`(() => { const input = document.getElementById('code'); input.value = ${JSON.stringify(typed)};
            input.form.requestSubmit(); return true; })()`);
        await waitFor(`${browser}: page logged in from the typed code`, () => page.evaluate(LOGGED_IN));
        results.push(['PASS', browser, 'code-entry fallback', 'typed code accepted']);
        return ui;
    } catch (error) {
        results.push(['FAIL', browser, 'code-entry fallback', `${error.message}\n${ui.output()}`]);
        return null;
    }
}

/** Chrome: add a provider through the form (key sealed in the browser), then switch to it. */
async function addAndSwitchFlow(page, ws, results, browser) {
    const key = `sk-browser-${Date.now()}-0123456789`;
    try {
        await page.evaluate(`(() => { [...document.querySelectorAll('.tab')].find((tab) => tab.textContent === '服务商').click(); return true; })()`);
        await waitFor('the providers page', () => page.evaluate(`Boolean([...document.querySelectorAll('button')].find((b) => b.textContent.includes('新增服务商')))`));
        await page.evaluate(`(() => { [...document.querySelectorAll('button')].find((b) => b.textContent.includes('新增服务商')).click(); return true; })()`);
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(`(() => {
            document.getElementById('f-name').value = 'browser-b';
            document.getElementById('f-url').value = 'http://127.0.0.1:9/browser';
            document.getElementById('f-cred').value = ${JSON.stringify(key)};
            document.querySelector('#dlg-provider form').requestSubmit();
            return true; })()`);
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-provider").open')));
        const saved = ws.store().providers.find((provider) => provider.name === 'browser-b');
        assert.ok(saved, 'the provider was saved');
        assert.equal(saved.credential, key, 'the key decrypted on the server is the typed one');
        const shown = await page.evaluate('document.body.innerText');
        assert.ok(!shown.includes(key), 'the key is not shown on the page');
        // Switch to its profile (the proxy is not running: saved on disk).
        await page.evaluate(`(() => { [...document.querySelectorAll('.tab')].find((tab) => tab.textContent === '配置').click(); return true; })()`);
        await page.evaluate(`(() => { [...document.querySelectorAll('.rail-item')].find((item) => item.textContent.includes('browser-b')).click(); return true; })()`);
        await waitFor('the switch button', () => page.evaluate('Boolean(document.getElementById("switch-btn")) && !document.getElementById("switch-btn").disabled'));
        await page.evaluate('document.getElementById("switch-btn").click(), true');
        await waitFor('the switch confirmation', () => page.evaluate('document.getElementById("dlg-switch").open'));
        const text = await page.evaluate('document.getElementById("dlg-switch").innerText');
        assert.ok(text.includes('prompt 缓存会重新建立'), text);
        await page.evaluate(`(() => { document.querySelector('#dlg-switch button[value="ok"]').click(); return true; })()`);
        const profile = ws.store().profiles.find((item) => item.name === 'browser-b');
        await waitFor('the switch saved on disk', () => ws.store().active.claude === profile.id);
        await waitFor('the result shown', () => page.evaluate(`document.body.innerText.includes('已在磁盘选中「browser-b」')`));
        results.push(['PASS', browser, 'add a provider (key encrypted in the browser) and switch', 'store updated, key never shown']);
    } catch (error) {
        results.push(['FAIL', browser, 'add a provider (key encrypted in the browser) and switch', error.stack || error.message]);
    }
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    const results = [];
    const browsers = args.browsers.map((name) => [name, findBrowser(name)]);
    if (!browsers.some(([, binary]) => binary)) {
        console.log('SKIP no supported browser found');
        return 0;
    }
    for (const [name, binary] of browsers) {
        if (!binary) {
            results.push(['SKIP', name, 'browser not installed', '']);
            continue;
        }
        const ws = new Workspace(args.aitp);
        try {
            ws.run('init', '--base-url', 'http://127.0.0.1:9/a', '--api-key', 'sk-browser-a-0123456789');
            const runner = name === 'chrome' ? withChrome : withFirefox;
            await runner(binary, ws, async (page) => {
                const first = await launchFileFlow(page, ws, results, name);
                if (first) killGroup(first.child);
                const second = await codeEntryFlow(page, ws, results, name);
                if (second && name === 'chrome') await addAndSwitchFlow(page, ws, results, name);
            });
        } catch (error) {
            results.push(['FAIL', name, 'browser session', error.stack || error.message]);
        } finally {
            await ws.cleanup(args.keep);
        }
    }
    for (const [status, browser, check, evidence] of results) {
        console.log(`${status.padEnd(4)} ${browser.padEnd(7)} ${check}${evidence ? `\n       ${evidence.split('\n').join('\n       ')}` : ''}`);
    }
    return results.some(([status]) => status === 'FAIL') ? 1 : 0;
}

main().then((code) => process.exit(code), (error) => {
    console.error(error.stack || error.message);
    process.exit(1);
});
