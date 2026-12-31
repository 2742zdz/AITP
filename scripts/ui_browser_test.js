#!/usr/bin/env node
// Real-browser checks of `aitp ui` (spec §9, review round 1 F16). Plain
// Node 24 (global WebSocket, fetch), no dependencies. Chrome is driven over
// the DevTools protocol (with request interception for the ordering and
// body checks), Firefox over WebDriver BiDi.
//
//   node scripts/ui_browser_test.js --aitp target/debug/aitp [--browsers chrome,firefox] [--keep]
//
// Chrome:
//   - launch file -> page -> session exchange (the page's Origin captured);
//   - a squatter on the port after the process exited answers the exchange:
//     the page refuses it (server proof);
//   - code entry; adding a provider through the form: the request body
//     carries only ciphertext (key and proxy password never in clear);
//   - an older snapshot resolving after a write does not undo it;
//   - test and models interleaved and resolved in reverse order;
//   - 409 after the provider's URL changed: "按最新数据继续" shows the change
//     and asks for the key again;
//   - model mapping (stage 3b-2): the pulled model list offered, only the
//     changed tier sent, the tier table and the saved-profile preview
//     following; an older snapshot after a mapping write dropped; a
//     snapshot missing the tiers refused; the delete confirmation naming
//     the profiles it removes; a cross-provider switch confirmed with the
//     tiers listed, a stale confirmation refused, the resubmitted request
//     being the first plus the token; a provider edit's confirmation
//     resubmitting the validated request; a pulled list dropped when the
//     data changes; a dialog closed mid-request never confirming; an
//     unchanged save keeping its wording as history; a refused write with
//     an unchanged snapshot clearing a cached green test result; a late
//     answer of a dialog closed and reopened at once reaching nothing;
//   - repair mode starting while a dialog is open: dialog closed, inputs
//     cleared; a save sent at that moment shown as not written, one whose
//     commit started (pending journal, answer lost) as unknown;
//   - disconnect: the page goes dead, every input empty and disabled;
//   - reload: dead, no login form;
//   - another user's data (debug build, AITP_TEST_EUID): the page names the
//     owner and offers no command;
//   - the old layout (multi-environment spec §3.10, rev 6): one environment
//     with the `migrate` hint, `/api/env/<id>/…` reaching the old handlers,
//     other ids / add / start / stop refused with 409 and the same hint;
//   - multiple environments against a mock back end serving the same page
//     (default, an isolated Claude, a Codex-only environment): a clean
//     first use, switching, a late response of the previous environment
//     dropped, a stale list read after start not undoing it, the Codex
//     environment with start / stop only, the add flow (preflight, the
//     sealed submit using the values frozen at the preflight, success,
//     refusals, a timeout with a partial result, a response missing keys),
//     an open dialog's credential cleared by a switch; screenshots narrow
//     and wide with --screenshots <dir>.
// Firefox: launch file -> page -> exchange, code entry, reload, a mapping
// edit through the dialog.
//
// Everything runs in a throwaway home (HOME, AITP_HOME, CLAUDE_CONFIG_DIR,
// CODEX_HOME, TMPDIR) under the system temp directory; the platform opener
// is a script on PATH that only records the launch file's path, and the
// browsers run with throwaway profiles inside the same workspace. No
// service is installed (AITP_SKIP_START=1). `--aitp` is a debug build: the
// old-layout home (AITP_TEST_OLD_LAYOUT) and another user's data
// (AITP_TEST_EUID) are debug-only hooks. CHROME_BIN / FIREFOX_BIN pick
// the browser program to run (with that throwaway profile); nothing else
// is taken from the environment. A browser that is not installed is SKIP.
// Windows: refused (exit 0, SKIP): the opener is ShellExecuteW there and
// cannot be intercepted, so a real browser would open.
'use strict';

const assert = require('node:assert/strict');
const {spawn, spawnSync} = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

function parseArgs(argv) {
    const args = {aitp: null, browsers: ['chrome', 'firefox'], keep: false, screenshots: null};
    for (let i = 0; i < argv.length; i++) {
        if (argv[i] === '--aitp') args.aitp = path.resolve(argv[++i]);
        else if (argv[i] === '--browsers') args.browsers = argv[++i].split(',').filter(Boolean);
        else if (argv[i] === '--keep') args.keep = true;
        else if (argv[i] === '--screenshots') args.screenshots = path.resolve(argv[++i]);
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
        let value;
        try {
            value = await check();
        } catch (_) {
            value = false;
        }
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

/** A gateway answering /v1/models with two models. */
function startGateway() {
    return new Promise((resolve) => {
        const server = http.createServer((request, response) => {
            request.resume();
            if (request.url.startsWith('/gw/v1/models')) {
                response.writeHead(200, {'content-type': 'application/json'});
                response.end(JSON.stringify({data: [{id: 'model-a'}, {id: 'model-b'}], has_more: false}));
                return;
            }
            response.writeHead(404);
            response.end();
        });
        server.listen(0, '127.0.0.1', () => resolve({server, url: `http://127.0.0.1:${server.address().port}/gw`}));
    });
}

// ---------------------------------------------------------------- Workspace

class Workspace {
    /** `oldLayout`: `init` leaves the old layout (no services.json). */
    constructor(aitp, oldLayout = true) {
        this.oldLayout = oldLayout;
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
        this.servers = [];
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
            ...(this.oldLayout ? {AITP_TEST_OLD_LAYOUT: '1'} : {}),
            UI_OPENED_LOG: this.opened,
            PATH: `${this.bin}${path.delimiter}${process.env.PATH}`,
        }, extra || {});
    }

    run(...args) {
        const result = spawnSync(this.aitp, args, {env: this.env(), encoding: 'utf8', timeout: 60000});
        assert.equal(result.status, 0, `aitp ${args.join(' ')}: ${result.stdout}${result.stderr}`);
        return result.stdout;
    }

    storePath() {
        return path.join(this.home, '.aitp', 'providers.json');
    }

    store() {
        return JSON.parse(fs.readFileSync(this.storePath(), 'utf8'));
    }
    // Replaced atomically: the page's 5 s poll must never read a half-written
    // file (that is a corrupt store, i.e. repair mode, which closes dialogs).
    writeStore(store) {
        const temp = this.storePath() + '.test-tmp';
        fs.writeFileSync(temp, JSON.stringify(store, null, 2) + '\n', {mode: 0o600});
        fs.renameSync(temp, this.storePath());
    }

    /** `aitp ui` (non-TTY): its address, and the launch file the opener got. */
    async startUi(extra) {
        fs.rmSync(this.opened, {force: true});
        const child = spawn(this.aitp, ['ui'], {env: this.env(extra), stdio: ['ignore', 'pipe', 'pipe'], detached: true});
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

    async stopUi(ui) {
        killGroup(ui.child);
        await waitFor('aitp ui to exit', () => ui.child.exitCode !== null || ui.child.signalCode !== null, 10000);
    }

    async cleanup(keep) {
        for (const child of this.children) killGroup(child);
        for (const server of this.servers) server.close();
        // Browser helper processes may still be writing their profile.
        await sleep(500);
        if (!keep) fs.rmSync(this.dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 200});
    }
}

/** A direct exchange attempt, as the page makes it (hello, then the HMAC
 *  keyed by the code): 401 once the page has used the code. */
async function exchangeStatus(port, code) {
    const crypto = require('node:crypto');
    const post = (path, body) => fetch(`http://127.0.0.1:${port}${path}`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json', Origin: `http://127.0.0.1:${port}`},
        body: JSON.stringify(body),
    });
    const nonce = crypto.randomBytes(32).toString('base64url');
    const {challenge} = await (await post('/api/hello', {nonce})).json();
    const proof = crypto.createHmac('sha256', code.replace(/-/g, '').toUpperCase()).update(`aitp-ui-code\n${challenge}\n${nonce}`).digest('base64url');
    return (await post('/api/session', {nonce, challenge, proof})).status;
}

// ---------------------------------------------------------------- Chrome (CDP)

class Wire {
    static async connect(url) {
        const socket = new WebSocket(url);
        await new Promise((resolve, reject) => {
            socket.onopen = resolve;
            socket.onerror = () => reject(new Error(`cannot connect to ${url}`));
        });
        return new Wire(socket);
    }

    constructor(socket) {
        this.socket = socket;
        this.id = 0;
        this.pending = new Map();
        this.events = [];
        this.listeners = [];
        socket.onmessage = (message) => {
            const data = JSON.parse(message.data);
            if (data.id && this.pending.has(data.id)) {
                const {resolve, reject} = this.pending.get(data.id);
                this.pending.delete(data.id);
                if (data.error) reject(new Error(JSON.stringify(data.error)));
                else resolve(data.result);
            } else if (data.method) {
                this.events.push(data);
                for (const listener of this.listeners) listener(data);
            }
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
    const cdp = await Wire.connect(`ws://127.0.0.1:${port}${browserPath}`);
    try {
        const {targetId} = await cdp.send('Target.createTarget', {url: 'about:blank'});
        const {sessionId} = await cdp.send('Target.attachToTarget', {targetId, flatten: true});
        await cdp.send('Network.enable', {}, sessionId);
        await cdp.send('Page.enable', {}, sessionId);
        // Accept confirm() dialogs (plain-HTTP warning, delete); their texts
        // are kept for the checks.
        const dialogMessages = [];
        cdp.listeners.push((event) => {
            if (event.method === 'Page.javascriptDialogOpening' && event.sessionId === sessionId) {
                dialogMessages.push(event.params.message);
                cdp.send('Page.handleJavaScriptDialog', {accept: true}, sessionId).catch(() => {});
            }
        });
        const page = {
            browser: 'chrome',
            dialogMessages,
            send: (method, params) => cdp.send(method, params, sessionId),
            /** The session header of the page's latest request. */
            lastSession: () => {
                for (const event of [...cdp.events].reverse()) {
                    if (event.method !== 'Network.requestWillBeSent' || event.sessionId !== sessionId) continue;
                    const headers = event.params.request.headers || {};
                    for (const [key, value] of Object.entries(headers)) if (key.toLowerCase() === 'x-aitp-session') return value;
                }
                return null;
            },
            navigate: (url) => cdp.send('Page.navigate', {url}, sessionId),
            reload: () => cdp.send('Page.reload', {}, sessionId),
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
            /**
             * Intercepts requests matching `pattern` at `stage`: `decide(event)`
             * returns 'continue' or 'hold' (held ones are released later, in
             * any order, through the returned release(requestId)).
             */
            intercept: async (patterns, decide) => {
                const held = new Map();
                const listener = (event) => {
                    if (event.method !== 'Fetch.requestPaused' || event.sessionId !== sessionId) return;
                    const verdict = decide(event.params);
                    if (verdict === 'hold') held.set(event.params.requestId, event.params);
                    else if (typeof verdict === 'function') {
                        // A response rewritten by `verdict(json)` (Response stage).
                        const requestId = event.params.requestId;
                        cdp.send('Fetch.getResponseBody', {requestId}, sessionId).then((got) => {
                            const text = got.base64Encoded ? Buffer.from(got.body, 'base64').toString('utf8') : got.body;
                            const body = JSON.stringify(verdict(JSON.parse(text)));
                            return cdp.send('Fetch.fulfillRequest', {requestId, responseCode: 200,
                                responseHeaders: [{name: 'Content-Type', value: 'application/json'}], body: Buffer.from(body).toString('base64')}, sessionId);
                        }).catch(() => {});
                    } else if (verdict === 'fail500') {
                        cdp.send('Fetch.fulfillRequest', {requestId: event.params.requestId, responseCode: 500, body: Buffer.from('{}').toString('base64')}, sessionId).catch(() => {});
                    } else cdp.send('Fetch.continueRequest', {requestId: event.params.requestId}, sessionId).catch(() => {});
                };
                cdp.listeners.push(listener);
                await cdp.send('Fetch.enable', {patterns}, sessionId);
                return {
                    held,
                    release: (requestId) => cdp.send('Fetch.continueRequest', {requestId}, sessionId),
                    stop: async () => {
                        cdp.listeners.splice(cdp.listeners.indexOf(listener), 1);
                        for (const requestId of held.keys()) await cdp.send('Fetch.continueRequest', {requestId}, sessionId).catch(() => {});
                        await cdp.send('Fetch.disable', {}, sessionId);
                    },
                };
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
    const bidi = await Wire.connect(`ws://127.0.0.1:${port}/session`);
    const send = (method, params) => bidi.send(method, params);
    try {
        await send('session.new', {capabilities: {}});
        const tree = await send('browsingContext.getTree', {});
        const context = tree.contexts[0].context;
        const page = {
            browser: 'firefox',
            navigate: (url) => send('browsingContext.navigate', {context, url, wait: 'none'}),
            reload: () => send('browsingContext.reload', {context, wait: 'none'}),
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

// Logged in and the selected environment shown (not still waiting for its
// first valid snapshot).
const LOGGED_IN = `(() => { const strip = document.getElementById('strip');
  const view = document.getElementById('main').dataset.view;
  return Boolean(strip && !strip.hidden && document.querySelector('.brand') && view && view !== 'pending'); })()`;
const DEAD_TEXT = `(() => { const veil = document.getElementById('dead'); return veil && !veil.hidden ? veil.innerText : ''; })()`;
const INPUTS_EMPTY = `[...document.querySelectorAll('input, textarea')].every((input) => input.value === '' || input.type === 'radio' || input.type === 'checkbox')`;

async function check(results, browser, name, run) {
    try {
        const evidence = await run();
        results.push(['PASS', browser, name, evidence || '']);
        return true;
    } catch (error) {
        results.push(['FAIL', browser, name, error.stack || error.message]);
        return false;
    }
}

const click = (selectorExpression) => `(() => { const node = ${selectorExpression}; if (!node) throw new Error('missing'); node.click(); return true; })()`;
const byText = (selector, text) => `[...document.querySelectorAll(${JSON.stringify(selector)})].find((node) => node.textContent.includes(${JSON.stringify(text)}))`;

async function login(page, ui) {
    await page.navigate(`file://${ui.file}`);
    await waitFor('page logged in from the launch file', () => page.evaluate(LOGGED_IN), 30000);
}

async function chromeSession(page, ws, results, gateway) {
    // 1. Launch file, Origin; an anonymous read of the page first does not
    //    take anything away (every copy carries the same public key).
    let ui = await ws.startUi();
    await check(results, 'chrome', 'launch file -> page -> session exchange (after an anonymous pre-read)', async () => {
        const pre = await (await fetch(`http://127.0.0.1:${ui.port}/`)).text();
        assert.ok(/<meta name="aitp-key" content="[A-Za-z0-9_-]{87}">/.test(pre), 'the public key is in the page');
        assert.ok(/<script src="\/app.js" integrity="sha256-/.test(pre), 'the script is pinned');
        await login(page, ui);
        assert.equal(await page.evaluate('location.href'), `http://127.0.0.1:${ui.port}/`);
        assert.equal(fs.existsSync(path.dirname(ui.file)), false, 'launch file removed on exchange');
        assert.equal(await exchangeStatus(ui.port, ui.code), 401, 'the code worked once');
        let origin = null;
        for (const set of page.sessionHeaders()) for (const [key, value] of Object.entries(set)) if (key.toLowerCase() === 'origin') origin = value;
        assert.equal(origin, `http://127.0.0.1:${ui.port}`);
        return `Origin: ${origin}`;
    });
    // 2. Reload: dead, no login form.
    await check(results, 'chrome', 'reload ends the session (no login form)', async () => {
        await page.reload();
        await waitFor('dead after reload', async () => (await page.evaluate(DEAD_TEXT)).includes('页面已刷新'));
        assert.equal(await page.evaluate('Boolean(document.getElementById("code"))'), false);
    });
    await ws.stopUi(ui);
    // 3. A squatter after the process exited: the page refuses it BEFORE
    //    the code leaves (signature over the page's nonce).
    ui = await ws.startUi();
    await check(results, 'chrome', 'a squatter on the port is refused before the code is sent', async () => {
        await page.navigate(`http://127.0.0.1:${ui.port}/`);
        await waitFor('code entry', () => page.evaluate('Boolean(document.getElementById("code"))'));
        await ws.stopUi(ui);
        const received = [];
        const squatter = http.createServer((request, response) => {
            let body = '';
            request.on('data', (chunk) => (body += chunk));
            request.on('end', () => {
                received.push(`${request.method} ${request.url} ${body}`);
                response.writeHead(200, {'content-type': 'application/json'});
                response.end(JSON.stringify({ok: true, signature: 'A'.repeat(86), session: 'A'.repeat(43), seal: 'B'.repeat(43)}));
            });
        });
        await new Promise((resolve, reject) => squatter.listen(ui.port, '127.0.0.1', resolve).on('error', reject));
        ws.servers.push(squatter);
        // A code (here the old one; the user would type a new run's code).
        const typed = 'ABCD-EFGH-IJKL-MNOP';
        await page.evaluate(`(() => { const input = document.getElementById('code'); input.value = ${JSON.stringify(typed)}; input.form.requestSubmit(); return true; })()`);
        await waitFor('the refusal', async () => (await page.evaluate(DEAD_TEXT)).includes('服务端校验失败'));
        assert.ok(received.some((line) => line.startsWith('POST /api/hello')), received.join('\n'));
        assert.ok(!received.some((line) => line.includes(typed) || line.includes('/api/session')), `the code reached the squatter: ${received.join('\n')}`);
        squatter.close();
        return `squatter saw only: ${received.map((line) => line.split(' ').slice(0, 2).join(' ')).join(', ')}`;
    });
    // 3b. The process exits between the hello and the exchange, a squatter
    //     takes the port: it receives no code (only an HMAC bound to the old
    //     process's challenge), and the page refuses its session.
    ui = await ws.startUi();
    await check(results, 'chrome', 'a squatter between the hello and the exchange receives no code', async () => {
        await page.navigate(`http://127.0.0.1:${ui.port}/`);
        await waitFor('code entry', () => page.evaluate('Boolean(document.getElementById("code"))'));
        let paused = null;
        const gate = await page.intercept([{urlPattern: '*/api/session', requestStage: 'Request'}], (params) => {
            paused = params;
            return 'hold';
        });
        await page.evaluate(`(() => { const input = document.getElementById('code'); input.value = ${JSON.stringify(ui.code)}; input.form.requestSubmit(); return true; })()`);
        await waitFor('the exchange paused', () => paused !== null);
        await ws.stopUi(ui);
        const received = [];
        const squatter = http.createServer((request, response) => {
            let body = '';
            request.on('data', (chunk) => (body += chunk));
            request.on('end', () => {
                received.push(body);
                response.writeHead(200, {'content-type': 'application/json'});
                response.end(JSON.stringify({ok: true, session: 'A'.repeat(43), seal: 'B'.repeat(43), signature: 'C'.repeat(86)}));
            });
        });
        await new Promise((resolve, reject) => squatter.listen(ui.port, '127.0.0.1', resolve).on('error', reject));
        ws.servers.push(squatter);
        const [requestId] = gate.held.keys();
        gate.held.clear();
        await gate.release(requestId);
        await waitFor('the refusal', async () => (await page.evaluate(DEAD_TEXT)).includes('服务端校验失败'));
        await gate.stop();
        assert.equal(received.length, 1, 'the squatter got the exchange request');
        const plain = ui.code.replace(/-/g, '');
        assert.ok(!received[0].includes(plain) && !received[0].includes(ui.code), `the code reached the squatter: ${received[0]}`);
        assert.ok(JSON.parse(received[0]).proof, received[0]);
        squatter.close();
    });
    // 4. Code entry on a fresh tab-less navigation (new process, new origin).
    ui = await ws.startUi();
    // S6: the code submitted twice at once (one attempt wins, the other's
    // late "code used" must not bring the login form back) and the first
    // snapshot after login failing (the app shows the unconfirmed error
    // state, not the login form, until the poll reads one).
    await check(results, 'chrome', 'code-entry fallback; a losing attempt and a failed first read keep the app', async () => {
        await page.navigate(`http://127.0.0.1:${ui.port}/`);
        await waitFor('code entry', () => page.evaluate('Boolean(document.getElementById("code"))'));
        let failedReads = 0;
        const gate = await page.intercept([{urlPattern: '*/api/env/*/snapshot', requestStage: 'Request'}], () => {
            if (failedReads === 0) {
                failedReads += 1;
                return 'fail500';
            }
            return 'continue';
        });
        const typed = ui.code.toLowerCase().replace(/-/g, ' ');
        await page.evaluate(`(() => { const input = document.getElementById('code');
            input.value = ${JSON.stringify(typed)}; input.form.requestSubmit();
            input.value = ${JSON.stringify(typed)}; input.form.requestSubmit(); return true; })()`);
        await waitFor('the unconfirmed state after login', () => page.evaluate(`document.body.innerText.includes('已登录，但读取当前状态失败')`));
        assert.equal(await page.evaluate('Boolean(document.getElementById("code"))'), false, 'no login form once the session is accepted');
        assert.equal(failedReads, 1);
        await waitFor('logged in from the typed code', () => page.evaluate(LOGGED_IN), 15000);
        await gate.stop();
        assert.equal(await page.evaluate('Boolean(document.getElementById("code"))'), false, 'the losing attempt did not bring the form back');
        const box = await page.evaluate(`(() => { const r = document.querySelector('.strip').getBoundingClientRect(); return r.width; })()`);
        assert.ok(box > 0);
    });
    // 5. Add a provider: only ciphertext in the request body.
    const key = `sk-browser-${Date.now()}-0123456789`;
    const proxyPassword = `pw${Date.now()}secret`;
    await check(results, 'chrome', 'add a provider: the request body carries only ciphertext', async () => {
        const bodies = [];
        const capture = await page.intercept([{urlPattern: '*/api/env/*/providers', requestStage: 'Request'}], (params) => {
            if (params.request.method === 'POST') bodies.push(params.request.postData || '');
            return 'continue';
        });
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('button', '新增服务商')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(`(() => {
            document.getElementById('f-name').value = 'browser-b';
            document.getElementById('f-url').value = 'http://127.0.0.1:9/browser';
            document.getElementById('f-cred').value = ${JSON.stringify(key)};
            const proxy = document.querySelector('input[name="egress"][value="proxy"]');
            proxy.checked = true; proxy.dispatchEvent(new Event('change'));
            document.getElementById('f-proxy').value = ${JSON.stringify(`http://u:${proxyPassword}@127.0.0.1:7890`)};
            document.querySelector('#dlg-provider form').requestSubmit();
            return true; })()`);
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-provider").open')));
        await capture.stop();
        assert.equal(bodies.length, 1);
        const sent = JSON.parse(bodies[0]);
        assert.ok(sent.credential.ct && sent.credential.nonce && sent.egress.proxy.ct, bodies[0]);
        assert.ok(!bodies[0].includes(key) && !bodies[0].includes(proxyPassword), 'plaintext in the body');
        const saved = ws.store().providers.find((provider) => provider.name === 'browser-b');
        assert.equal(saved.credential, key);
        assert.ok(!(await page.evaluate('document.body.innerText')).includes(key));
        assert.ok(await page.evaluate(INPUTS_EMPTY), 'inputs cleared after save');
    });
    // 4b. The old layout (no services.json): one environment, the migrate
    //     hint, the environment routes reaching the old handlers, everything
    //     else refused with 409 and the same hint (nothing read or written).
    await check(results, 'chrome', 'old layout: one environment, the migrate hint, 409 for other ids, add and start/stop', async () => {
        const hint = 'aitp migrate` 后可管理多个环境';
        await waitFor('the layout notice', () => page.evaluate(`(document.getElementById('layout-notice') || {}).innerText || ''`).then((text) => text.includes(hint)));
        assert.equal(await page.evaluate('document.getElementById("env-switch").options.length'), 1);
        assert.equal(await page.evaluate('document.getElementById("env-switch").value'), 'default');
        assert.equal(await page.evaluate('document.querySelector("[data-key=service-start]").disabled && document.querySelector("[data-key=service-stop]").disabled'), true);
        assert.equal(await page.evaluate('document.querySelector("[data-key=env-add]").disabled'), true);
        // The default environment shows the Claude part and the Codex row.
        assert.ok(await page.evaluate('Boolean(document.querySelector("#env-card dd[data-family=codex]")) && document.getElementById("main").dataset.view === "claude"'));
        const session = page.lastSession();
        assert.ok(session, 'the session header');
        const api = (method, apiPath, body) => fetch(`http://127.0.0.1:${ui.port}${apiPath}`, {
            method,
            headers: Object.assign({'X-AITP-Session': session}, body === undefined ? {} : {'Content-Type': 'application/json', Origin: `http://127.0.0.1:${ui.port}`}),
            body: body === undefined ? undefined : JSON.stringify(body),
        });
        const list = await (await api('GET', '/api/environments')).json();
        assert.equal(list.layout, 'legacy');
        assert.ok(list.notice.includes(hint), list.notice);
        assert.equal(list.can_add, false);
        assert.deepEqual(list.environments.map((env) => env.id), ['default']);
        assert.equal(list.environments[0].service, false);
        const legacyRefusal = async (response, what) => {
            assert.equal(response.status, 409, what);
            const data = await response.json();
            assert.equal(data.error, 'legacy_layout', what);
            assert.ok(data.message.includes(hint), what);
        };
        const other = 'claude-0123456789abcdef01234567';
        await legacyRefusal(await api('GET', `/api/env/${other}/snapshot`), 'another id (read)');
        await legacyRefusal(await api('POST', `/api/env/${other}/providers/p_0123456789ab/delete`, {baseline: 'absent'}), 'another id (write)');
        await legacyRefusal(await api('POST', '/api/env/default/service/start', {}), 'start');
        await legacyRefusal(await api('POST', '/api/env/default/service/stop', {}), 'stop');
        await legacyRefusal(await api('POST', '/api/environments/preflight', {dir: '/tmp/x'}), 'preflight');
        await legacyRefusal(await api('POST', '/api/environments', {}), 'add');
        assert.equal((await api('GET', '/api/env/Default/snapshot')).status, 404, 'a malformed id');
        // The environment route and the old unprefixed route read the same.
        const scoped = await (await api('GET', '/api/env/default/snapshot')).json();
        const plain = await (await api('GET', '/api/snapshot')).json();
        assert.equal(scoped.ok, true);
        assert.equal(scoped.baseline, plain.baseline);
        return list.notice;
    });
    // 6. An older snapshot resolving after a write does not undo it.
    await check(results, 'chrome', 'an older snapshot arriving after a write is dropped', async () => {
        let first = true;
        const hold = await page.intercept([{urlPattern: '*/api/env/*/snapshot', requestStage: 'Response'}], () => {
            if (first) {
                first = false;
                return 'hold';
            }
            return 'continue';
        });
        await waitFor('a poll held', () => hold.held.size === 1, 12000);
        await page.evaluate(click(byText('.tab', '配置')));
        await page.evaluate(click(byText('.rail-item', 'browser-b')));
        await waitFor('the switch button', () => page.evaluate('Boolean(document.getElementById("switch-btn")) && !document.getElementById("switch-btn").disabled'));
        await page.evaluate(click('document.getElementById("switch-btn")'));
        await waitFor('the switch confirmation', () => page.evaluate('document.getElementById("dlg-switch").open'));
        assert.ok((await page.evaluate('document.getElementById("dlg-switch").innerText')).includes('prompt 缓存会重新建立'));
        await page.evaluate(click('document.querySelector(\'#dlg-switch button[value="ok"]\')'));
        const profile = ws.store().profiles.find((item) => item.name === 'browser-b');
        await waitFor('the switch saved', () => ws.store().active.claude === profile.id);
        await waitFor('the result shown', () => page.evaluate(`document.body.innerText.includes('切换到「browser-b」')`));
        const [requestId] = hold.held.keys();
        hold.held.clear();
        await hold.release(requestId);
        await sleep(500);
        await hold.stop();
        const strip = await page.evaluate('document.getElementById("strip").innerText');
        assert.ok(strip.includes('browser-b'), strip);
    });
    // 6b. The read after a write fails: "写入已有结果，当前状态未确认" until a
    //     snapshot requested after the POST returned is adopted.
    await check(results, 'chrome', 'a failed read after a write leaves the write unconfirmed until a later read', async () => {
        let failing = false;
        let failed = 0;
        const gate = await page.intercept([
            {urlPattern: '*/use', requestStage: 'Response'},
            {urlPattern: '*/api/env/*/snapshot', requestStage: 'Request'},
        ], (params) => {
            if (params.request.url.endsWith('/use')) {
                failing = true;
                return 'continue';
            }
            if (failing && params.request.method === 'GET') {
                failing = false;
                failed += 1;
                return 'fail500';
            }
            return 'continue';
        });
        await page.evaluate(click(byText('.rail-item', '127.0.0.1:')));
        await waitFor('the switch button', () => page.evaluate('Boolean(document.getElementById("switch-btn")) && !document.getElementById("switch-btn").disabled'));
        await page.evaluate(click('document.getElementById("switch-btn")'));
        await waitFor('the switch confirmation', () => page.evaluate('document.getElementById("dlg-switch").open'));
        await page.evaluate(click('document.querySelector(\'#dlg-switch button[value="ok"]\')'));
        await waitFor('the unconfirmed state', () => page.evaluate(`document.body.innerText.includes('当前状态未确认')`));
        assert.equal(failed, 1);
        await waitFor('confirmed by the next read', () => page.evaluate(`!document.body.innerText.includes('当前状态未确认')`), 12000);
        await gate.stop();
    });
    // 7. Test and models interleaved, resolved in reverse order.
    await check(results, 'chrome', 'test and models resolve separately in reverse order', async () => {
        const hold = await page.intercept([{urlPattern: '*/test', requestStage: 'Response'}, {urlPattern: '*/models', requestStage: 'Response'}], () => 'hold');
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'gateway')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(click('document.getElementById("btn-test")'));
        await page.evaluate(click('document.getElementById("btn-models")'));
        await waitFor('both requests held', () => hold.held.size === 2);
        const ids = [...hold.held.entries()];
        const models = ids.find(([, params]) => params.request.url.endsWith('/models'))[0];
        const test = ids.find(([, params]) => params.request.url.endsWith('/test'))[0];
        hold.held.clear();
        await hold.release(models);
        await waitFor('models shown', () => page.evaluate(`document.getElementById('dlg-provider').innerText.includes('拉到 2 个模型')`));
        assert.ok((await page.evaluate(`document.getElementById('dlg-provider').innerText`)).includes('正在测试'), 'test still pending');
        await hold.release(test);
        await waitFor('test shown', () => page.evaluate(`document.getElementById('dlg-provider').innerText.includes('模型列表正常（2 个）')`));
        assert.ok((await page.evaluate(`document.getElementById('dlg-provider').innerText`)).includes('model-b'));
        await hold.stop();
        await page.evaluate(click(byText('#dlg-provider button', '取消')));
    });
    // 8. 409 after the URL changed: the latest data, the key asked again.
    await check(results, 'chrome', '409 after a URL change: latest data shown, key required', async () => {
        await page.evaluate(click(byText('.rail-item', 'browser-b')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        const store = ws.store();
        const changed = store.providers.find((provider) => provider.name === 'browser-b');
        changed.base_url = 'http://127.0.0.2:9/changed';
        // The egress group (untouched in the dialog) changes too.
        changed.egress = {mode: 'direct'};
        ws.writeStore(store);
        // A key typed for the old destination, then the save hits 409.
        await page.evaluate(`(() => { document.getElementById('f-name').value = 'browser-b2'; document.getElementById('f-cred').value = 'sk-typed-for-destination-A-1'; document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
        await waitFor('the conflict or the stale notice', () => page.evaluate(byText('#dlg-provider button', '按最新数据继续') + ' !== undefined'));
        await page.evaluate(click(byText('#dlg-provider button', '按最新数据继续')));
        await waitFor('the change list', () => page.evaluate(`document.getElementById('dlg-provider').innerText.includes('http://127.0.0.2:9/changed')`));
        assert.equal(await page.evaluate('document.getElementById("f-name").value'), 'browser-b2', 'the edited name is kept');
        assert.equal(await page.evaluate('document.getElementById("f-url").value'), 'http://127.0.0.2:9/changed', 'the unedited URL follows the latest data');
        assert.equal(await page.evaluate('document.getElementById("f-cred").value'), '', 'the key for the old destination is cleared');
        assert.equal(await page.evaluate(`document.querySelector('input[name="egress"]:checked').value`), 'direct', 'the unedited egress group follows the latest data');
        await page.evaluate(`(() => { document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
        await waitFor('the key asked again', () => page.evaluate(`document.getElementById('dlg-provider').innerText.includes('请重新填写 Key')`));
        assert.equal(ws.store().providers.find((provider) => provider.base_url === 'http://127.0.0.2:9/changed').name, 'browser-b');
        // Retyped: saved.
        await page.evaluate(`(() => { document.getElementById('f-cred').value = 'sk-retyped-for-destination-B'; document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-provider").open')));
        const saved = ws.store().providers.find((provider) => provider.base_url === 'http://127.0.0.2:9/changed');
        assert.equal(saved.name, 'browser-b2');
        assert.equal(saved.credential, 'sk-retyped-for-destination-B');
        assert.equal(saved.egress.mode, 'direct');
        assert.ok((await page.evaluate('document.body.innerText')).includes('操作时：'), 'the notice is labelled as an observation');
    });
    // M1. Model mapping through the dialog: the pulled list is offered, only
    //     the changed tier is sent, the table and the saved-profile preview
    //     follow the snapshot read after the write.
    const gatewayProfile = () => ws.store().profiles.find((profile) => profile.tiers.default.provider === ws.store().providers.find((p) => p.name === 'gateway').id);
    const mappingBodies = [];
    const captureMapping = async () => page.intercept([{urlPattern: '*/api/env/*/profiles/*', requestStage: 'Request'}], (params) => {
        if (params.request.method === 'POST') mappingBodies.push({url: params.request.url, body: JSON.parse(params.request.postData || '{}')});
        return 'continue';
    });
    const openMappingDialog = async () => {
        await page.evaluate(click(byText('.tab', '配置')));
        await page.evaluate(click(byText('.rail-item', '127.0.0.1:')));
        await waitFor('the mapping button', () => page.evaluate('Boolean(document.getElementById("mapping-btn")) && !document.getElementById("mapping-btn").disabled'));
        await page.evaluate(click('document.getElementById("mapping-btn")'));
        await waitFor('the mapping dialog', () => page.evaluate('document.getElementById("dlg-mapping").open'));
    };
    const setTier = (tier, choice, model) => `(() => { const select = document.getElementById('m-choice-${tier}'); select.value = ${JSON.stringify(choice)};
        select.dispatchEvent(new Event('change')); ${model === undefined ? '' : `document.getElementById('m-model-${tier}').value = ${JSON.stringify(model)};`} return true; })()`;
    await check(results, 'chrome', 'model mapping: pulled list offered, only the changed tier sent, table and preview follow', async () => {
        const capture = await captureMapping();
        await openMappingDialog();
        await page.evaluate(click('document.querySelector("#dlg-mapping [data-pull]")'));
        await waitFor('the pulled models offered', () => page.evaluate(`document.querySelectorAll('#m-list-opus option').length === 2`));
        await page.evaluate(setTier('opus', 'model', 'model-a'));
        await page.evaluate(`(() => { document.querySelector('#dlg-mapping form').requestSubmit(); return true; })()`);
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-mapping").open')));
        await capture.stop();
        assert.equal(mappingBodies.length, 1);
        const sent = mappingBodies[0].body;
        assert.deepEqual(Object.keys(sent).sort(), ['baseline', 'tiers']);
        assert.deepEqual(sent.tiers, {opus: {op: 'set', model: 'model-a'}});
        assert.equal(gatewayProfile().tiers.opus.model, 'model-a');
        assert.equal(ws.store().schema, 2);
        await waitFor('the tier row', () => page.evaluate(`document.querySelector('#tier-table tr[data-tier="opus"]').innerText.includes('model-a')`));
        const preview = await page.evaluate('document.getElementById("preview").innerText');
        assert.ok(preview.includes('model-a') && preview.includes('改名'), preview);
        const body = await page.evaluate('document.body.innerText');
        assert.ok(body.includes('仅保存'), 'the outcome is "saved only" (proxy not running)');
        assert.ok(!body.includes('已切换到'), 'never the switch text');
    });
    // M2. An older snapshot resolving after a mapping write does not undo it.
    await check(results, 'chrome', 'model mapping: an older snapshot arriving after the write is dropped', async () => {
        let first = true;
        const hold = await page.intercept([{urlPattern: '*/api/env/*/snapshot', requestStage: 'Response'}], () => {
            if (first) {
                first = false;
                return 'hold';
            }
            return 'continue';
        });
        await waitFor('a poll held', () => hold.held.size === 1, 12000);
        await openMappingDialog();
        await page.evaluate(setTier('sonnet', 'model', 'model-b'));
        await page.evaluate(`(() => { document.querySelector('#dlg-mapping form').requestSubmit(); return true; })()`);
        await waitFor('saved', () => gatewayProfile().tiers.sonnet && gatewayProfile().tiers.sonnet.model === 'model-b');
        await waitFor('the dialog to close', async () => !(await page.evaluate('document.getElementById("dlg-mapping").open')));
        const [requestId] = hold.held.keys();
        hold.held.clear();
        await hold.release(requestId);
        await sleep(500);
        await hold.stop();
        assert.ok(await page.evaluate(`document.querySelector('#tier-table tr[data-tier="sonnet"]').innerText.includes('model-b')`));
    });
    // M3. A snapshot with a missing key is refused (never read as empty).
    await check(results, 'chrome', 'a snapshot missing the tiers is refused, the page keeps the last valid one', async () => {
        let mutated = 0;
        const gate = await page.intercept([{urlPattern: '*/api/env/*/snapshot', requestStage: 'Response'}], () => (json) => {
            mutated += 1;
            for (const profile of json.profiles) delete profile.tiers;
            return json;
        });
        await waitFor('the refusal', () => page.evaluate(`document.getElementById('toast').innerText.includes('快照不完整')`), 12000);
        await gate.stop();
        assert.ok(mutated >= 1);
        assert.ok(await page.evaluate(`document.querySelector('#tier-table tr[data-tier="opus"]').innerText.includes('model-a')`));
    });
    // M4. The delete confirmation names every profile the delete removes.
    await check(results, 'chrome', 'delete lists the profiles removed with the provider', async () => {
        ws.run('provider', 'add', '--base-url', 'http://127.0.0.1:9/c', '--api-key', 'sk-browser-c-0123456789', '--name', 'browser-c');
        const store = ws.store();
        const c = store.providers.find((p) => p.name === 'browser-c').id;
        const b = store.providers.find((p) => p.name === 'browser-b2').id;
        const bProfile = store.profiles.find((profile) => profile.tiers.default.provider === b);
        bProfile.tiers.haiku = {provider: c, model: 'c-model'};
        store.revision += 1;
        ws.writeStore(store);
        await page.evaluate(click(byText('.tab', '服务商')));
        await waitFor('browser-c listed', () => page.evaluate(byText('.rail-item', 'browser-c') + ' !== undefined'), 12000);
        await page.evaluate(click(byText('.rail-item', 'browser-c')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await waitFor('used-by shown', () => page.evaluate(`document.getElementById('used-by').innerText.includes('Haiku')`));
        const before = page.dialogMessages.length;
        await page.evaluate(click('document.getElementById("btn-delete")'));
        await waitFor('deleted', () => !ws.store().providers.some((p) => p.name === 'browser-c'));
        const message = page.dialogMessages.slice(before).join('\n');
        assert.ok(message.includes(`「${bProfile.name}」`) && message.includes('「browser-c」'), message);
        assert.ok(!ws.store().profiles.some((profile) => profile.id === bProfile.id), 'the profile using it went with it');
    });
    // M5. A cross-provider switch: the route confirmation lists the tiers;
    //     a confirmation gone stale cannot be confirmed; the resubmitted
    //     request is the first one plus the token.
    await check(results, 'chrome', 'cross-provider switch: confirmation, stale refusal, same request plus token', async () => {
        // browser-b2 gets its own profile again (the delete removed it).
        ws.run('profile', 'list');
        const store = ws.store();
        const b = store.providers.find((p) => p.name === 'browser-b2').id;
        if (!store.profiles.some((profile) => profile.tiers.default.provider === b)) {
            store.profiles.push({id: 'c_0000000000bb', name: 'browser-b-again', passthrough: true, tiers: {default: {provider: b, model: null}}, source: {kind: 'manual'}});
        }
        const gp = store.profiles.find((profile) => profile.id === gatewayProfile().id);
        gp.tiers.haiku = {provider: b, model: 'kimi-x'};
        store.revision += 1;
        ws.writeStore(store);
        const useBodies = [];
        const capture = await page.intercept([{urlPattern: '*/use', requestStage: 'Request'}], (params) => {
            useBodies.push(JSON.parse(params.request.postData || '{}'));
            return 'continue';
        });
        const switchTo = async (name) => {
            await page.evaluate(click(byText('.tab', '配置')));
            await waitFor(`${name} listed`, () => page.evaluate(byText('.rail-item', name) + ' !== undefined'), 12000);
            await page.evaluate(click(byText('.rail-item', name)));
            await waitFor('the switch button', () => page.evaluate('Boolean(document.getElementById("switch-btn")) && !document.getElementById("switch-btn").disabled'));
            await page.evaluate(click('document.getElementById("switch-btn")'));
            await waitFor('the switch confirmation', () => page.evaluate('document.getElementById("dlg-switch").open'));
            await page.evaluate(click('document.querySelector(\'#dlg-switch button[value="ok"]\')'));
        };
        const bProfileName = ws.store().profiles.find((profile) => profile.tiers.default.provider === b).name;
        // Away from the cross profile to a single-provider one: no route dialog.
        await switchTo(bProfileName);
        await waitFor('switched to B', () => ws.store().active.claude === ws.store().profiles.find((profile) => profile.name === bProfileName).id);
        assert.equal(await page.evaluate('document.getElementById("dlg-route").open'), false);
        // Back to the cross profile: the route confirmation.
        await switchTo('127.0.0.1:');
        await waitFor('the route confirmation', () => page.evaluate('document.getElementById("dlg-route").open'));
        const diff = await page.evaluate('document.getElementById("route-diff").innerText');
        assert.ok(diff.includes('Haiku') && diff.includes('browser-b2') && diff.includes('kimi-x'), diff);
        // The store moves while it is open: stale, cannot be confirmed.
        const moved = ws.store();
        moved.providers.find((p) => p.name === 'browser-b2').updated_at = '2026-01-01T00:00:00Z';
        moved.revision += 1;
        ws.writeStore(moved);
        await waitFor('the confirmation stale', () => page.evaluate('document.getElementById("route-ok").disabled'), 12000);
        await page.evaluate(click(byText('#dlg-route button', '取消')));
        await waitFor('not switched notice', () => page.evaluate(`document.body.innerText.includes('未确认，没有切换')`));
        assert.notEqual(ws.store().active.claude, gatewayProfile().id);
        // Again, confirmed.
        const before = useBodies.length;
        await switchTo('127.0.0.1:');
        await waitFor('the route confirmation', () => page.evaluate('document.getElementById("dlg-route").open'));
        await page.evaluate(click('document.getElementById("route-ok")'));
        await waitFor('switched to the cross profile', () => ws.store().active.claude === gatewayProfile().id);
        await capture.stop();
        const [first, second] = useBodies.slice(before);
        assert.deepEqual(Object.keys(first), ['baseline']);
        assert.deepEqual(second, Object.assign({}, first, {confirm: second.confirm}));
        assert.match(second.confirm, /^[0-9a-f]{32}$/);
    });
    // M6. A provider edit under the active cross profile: the request sent
    //     after the confirmation is the one validated first (a field changed
    //     meanwhile is not taken).
    await check(results, 'chrome', 'provider edit confirmation resubmits the validated request', async () => {
        const bodies = [];
        const capture = await page.intercept([{urlPattern: '*/edit', requestStage: 'Request'}], (params) => {
            bodies.push(JSON.parse(params.request.postData || '{}'));
            return 'continue';
        });
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'browser-b2')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await waitFor('used-by shown', () => page.evaluate(`document.getElementById('used-by').innerText.includes('Haiku')`));
        await page.evaluate(`(() => { document.getElementById('f-url').value = 'http://127.0.0.2:9/changed2'; document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
        await waitFor('the route confirmation', () => page.evaluate('document.getElementById("dlg-route").open'));
        await page.evaluate(`(() => { document.getElementById('f-url').value = 'http://127.0.0.2:9/typed-later'; return true; })()`);
        await page.evaluate(click('document.getElementById("route-ok")'));
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-provider").open')));
        await capture.stop();
        assert.equal(bodies.length, 2);
        assert.equal(bodies[0].base_url, 'http://127.0.0.2:9/changed2');
        assert.deepEqual(bodies[1], Object.assign({}, bodies[0], {confirm: bodies[1].confirm}));
        assert.equal(ws.store().providers.find((p) => p.name === 'browser-b2').base_url, 'http://127.0.0.2:9/changed2');
    });
    // M7. The mapping dialog: a pulled list is dropped once the data
    //     changes; a dialog closed while its first request is in flight
    //     never opens the confirmation or sends again.
    await check(results, 'chrome', 'mapping dialog: stale list dropped; a closed dialog never confirms or resubmits', async () => {
        await openMappingDialog();
        await page.evaluate(click('document.querySelector("#dlg-mapping [data-pull]")'));
        await waitFor('the pulled models offered', () => page.evaluate(`document.querySelectorAll('#m-list-opus option').length === 2`));
        const moved = ws.store();
        moved.providers.find((p) => p.name === 'gateway').updated_at = '2026-01-02T00:00:00Z';
        moved.revision += 1;
        ws.writeStore(moved);
        await waitFor('the list dropped', () => page.evaluate(`document.querySelectorAll('#m-list-opus option').length === 0`), 12000);
        await page.evaluate(click(byText('#dlg-mapping button', '按最新数据继续')));
        // Haiku's target on browser-b2 renamed: the active route changes.
        const posts = [];
        const hold = await page.intercept([{urlPattern: '*/api/env/*/profiles/*', requestStage: 'Request'}], (params) => {
            if (params.request.method !== 'POST') return 'continue';
            posts.push(params.request.postData);
            return 'hold';
        });
        await page.evaluate(setTier('haiku', 'model', 'kimi-renamed'));
        await page.evaluate(`(() => { document.querySelector('#dlg-mapping form').requestSubmit(); return true; })()`);
        await waitFor('the request held', () => hold.held.size === 1);
        await page.evaluate(click(byText('#dlg-mapping button', '取消')));
        const [requestId] = hold.held.keys();
        hold.held.clear();
        await hold.release(requestId);
        await hold.stop();
        await sleep(1500);
        assert.equal(await page.evaluate('document.getElementById("dlg-route").open'), false, 'no confirmation for a closed dialog');
        assert.equal(posts.length, 1, 'never resubmitted');
        assert.equal(gatewayProfile().tiers.haiku.model, 'kimi-x');
    });
    // M8. An unchanged mapping save keeps its own wording, also as history.
    await check(results, 'chrome', 'an unchanged mapping save stays "not changed" after a later revision', async () => {
        await openMappingDialog();
        await page.evaluate(`(() => { document.querySelector('#dlg-mapping form').requestSubmit(); return true; })()`);
        await waitFor('the dialog to close', async () => !(await page.evaluate('document.getElementById("dlg-mapping").open')));
        await waitFor('the unchanged notice', () => page.evaluate(`document.body.innerText.includes('没有改变，未提交')`));
        const moved = ws.store();
        moved.providers.find((p) => p.name === 'gateway').updated_at = '2026-01-03T00:00:00Z';
        moved.revision += 1;
        ws.writeStore(moved);
        await waitFor('the history wording', () => page.evaluate(`document.body.innerText.includes('操作时没有改变，未提交')`), 12000);
        assert.ok(!(await page.evaluate('document.body.innerText')).includes('操作时未使用中的配置'));
    });
    // M9. A test result does not outlive a refused write whose snapshot is
    //     unchanged: no green indicator stays, in the dialog or the table.
    await check(results, 'chrome', 'a refused write with an unchanged snapshot clears the cached test result', async () => {
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'gateway')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(click('document.getElementById("btn-test")'));
        await waitFor('the test result', () => page.evaluate(`document.getElementById('dlg-provider').innerText.includes('连接正常')`));
        const row = `[...document.querySelectorAll('table.data tbody tr')].find((tr) => tr.innerText.includes('gateway')).innerText`;
        await waitFor('green in the table', () => page.evaluate(`${row}.includes('可用')`));
        const before = JSON.stringify(ws.store());
        // A name longer than 64 characters: refused (400), nothing written.
        await page.evaluate(`(() => { document.getElementById('f-name').value = ${JSON.stringify('n'.repeat(70))}; document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
        await waitFor('the refusal shown', () => page.evaluate(`document.querySelector('#dlg-provider .form-error[role="alert"]') && !document.querySelector('#dlg-provider .form-error[role="alert"]').hidden`));
        assert.equal(JSON.stringify(ws.store()), before, 'nothing written');
        await waitFor('the dialog result cleared', () => page.evaluate(`!document.getElementById('dlg-provider').innerText.includes('连接正常')`));
        await page.evaluate(click(byText('#dlg-provider button', '取消')));
        await waitFor('no green in the table', () => page.evaluate(`!${row}.includes('可用') && ${row}.includes('未测试')`));
        await sleep(5500);
        assert.ok(await page.evaluate(`!${row}.includes('可用')`), 'a later poll of the same snapshot does not bring it back');
    });
    // M10. A dialog closed and reopened at once (before its close event is
    //      dispatched): a late answer of the old one never reaches the new
    //      one (no result, no toast, no confirmation).
    await check(results, 'chrome', 'a late answer of a dialog closed and reopened at once reaches nothing', async () => {
        // The provider dialog with a test in flight.
        let hold = await page.intercept([{urlPattern: '*/test', requestStage: 'Response'}], () => 'hold');
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'gateway')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(click('document.getElementById("btn-test")'));
        await waitFor('the test held', () => hold.held.size === 1);
        await page.evaluate(`(() => { ${byText('#dlg-provider button', '取消')}.click(); ${byText('.rail-item', 'gateway')}.click(); return true; })()`);
        assert.equal(await page.evaluate('document.getElementById("dlg-provider").open'), true, 'reopened');
        let [requestId] = hold.held.keys();
        hold.held.clear();
        await hold.release(requestId);
        await hold.stop();
        await sleep(1000);
        let text = await page.evaluate('document.getElementById("dlg-provider").innerText');
        assert.ok(!text.includes('连接正常') && !text.includes('正在测试'), text);
        assert.equal(await page.evaluate('document.getElementById("btn-test").disabled'), false);
        await page.evaluate(click(byText('#dlg-provider button', '取消')));
        // The mapping dialog with a model list in flight.
        hold = await page.intercept([{urlPattern: '*/models', requestStage: 'Response'}], () => 'hold');
        await openMappingDialog();
        await page.evaluate(click('document.querySelector("#dlg-mapping [data-pull]")'));
        await waitFor('the models held', () => hold.held.size === 1);
        await page.evaluate(`(() => { ${byText('#dlg-mapping button', '取消')}.click(); document.getElementById('mapping-btn').click(); return true; })()`);
        assert.equal(await page.evaluate('document.getElementById("dlg-mapping").open'), true, 'reopened');
        // An earlier toast's text stays in the (hidden) toast: start empty.
        await page.evaluate(`(() => { document.getElementById('toast').textContent = ''; return true; })()`);
        [requestId] = hold.held.keys();
        hold.held.clear();
        await hold.release(requestId);
        await hold.stop();
        await sleep(1000);
        text = await page.evaluate(`document.getElementById('toast').innerText`);
        assert.ok(!text.includes('拉到'), text);
        assert.equal(await page.evaluate(`document.querySelectorAll('#dlg-mapping datalist option').length`), 0);
        assert.equal(await page.evaluate('document.getElementById("dlg-route").open'), false);
        await page.evaluate(click(byText('#dlg-mapping button', '取消')));
    });
    // 9. Repair mode while the dialog is open: closed, inputs cleared.
    await check(results, 'chrome', 'repair mode closes an open dialog, clears its inputs, keeps "未写入" for its save', async () => {
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'browser-b2')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(`(() => { document.getElementById('f-cred').value = 'sk-typed-but-not-saved-000'; return true; })()`);
        const journal = path.join(ws.home, '.aitp', 'providers.journal.json');
        fs.writeFileSync(journal, '{"schema":1}\n', {mode: 0o600});
        try {
            // Saved at once (before the page's poll sees repair mode): the
            // server refuses it (409 repair), repair mode closes the dialog,
            // and the page still says it was not written.
            await page.evaluate(`(() => { document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
            await waitFor('repair mode', () => page.evaluate(`document.body.innerText.includes('需要先在终端修复')`), 12000);
            await waitFor('the refusal kept on the page', () => page.evaluate(`document.body.innerText.includes('保存「browser-b2」：未写入：')`), 12000);
            assert.ok(!(await page.evaluate('document.body.innerText')).includes('结果未知'));
            assert.equal(await page.evaluate('document.getElementById("dlg-provider").open'), false);
            assert.equal(await page.evaluate('Boolean(document.getElementById("f-cred"))'), false);
            assert.ok(await page.evaluate(INPUTS_EMPTY));
        } finally {
            fs.rmSync(journal, {force: true});
        }
        await waitFor('back to normal', () => page.evaluate(`!document.body.innerText.includes('需要先在终端修复')`), 12000);
    });
    // 9b. A save whose commit started (a pending journal, the answer lost
    //     as a 500): repair mode closes the dialog and the page says the
    //     result is unknown, not "not written".
    await check(results, 'chrome', 'a save with an unknown result keeps "结果未知" on the repair page', async () => {
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'browser-b2')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        const journal = path.join(ws.home, '.aitp', 'providers.journal.json');
        const gate = await page.intercept([{urlPattern: '*/api/env/*/providers/*', requestStage: 'Request'}], (params) => {
            if (params.request.method !== 'POST') return 'continue';
            fs.writeFileSync(journal, '{"schema":1}\n', {mode: 0o600});
            return 'fail500';
        });
        try {
            await page.evaluate(`(() => { document.getElementById('f-cred').value = 'sk-typed-unknown-result-01'; document.querySelector('#dlg-provider form').requestSubmit(); return true; })()`);
            await waitFor('repair mode', () => page.evaluate(`document.body.innerText.includes('需要先在终端修复')`), 12000);
            await waitFor('the unknown result kept on the page', () => page.evaluate(`document.body.innerText.includes('保存「browser-b2」：') && document.body.innerText.includes('结果未知')`), 12000);
            assert.ok(!(await page.evaluate('document.body.innerText')).includes('未写入'));
            assert.equal(await page.evaluate('document.getElementById("dlg-provider").open'), false);
        } finally {
            await gate.stop();
            fs.rmSync(journal, {force: true});
        }
        await waitFor('back to normal', () => page.evaluate(`!document.body.innerText.includes('需要先在终端修复')`), 12000);
    });
    // 10. Disconnect: dead, every input empty and disabled.
    await check(results, 'chrome', 'disconnect: dead page, inputs empty and disabled', async () => {
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('.rail-item', 'gateway')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(`(() => { document.getElementById('f-cred').value = 'sk-typed-before-disconnect-1'; return true; })()`);
        await ws.stopUi(ui);
        await waitFor('dead after the connection drops', async () => (await page.evaluate(DEAD_TEXT)).includes('连接已断开'), 15000);
        assert.ok(await page.evaluate(INPUTS_EMPTY));
        assert.ok(await page.evaluate('[...document.querySelectorAll("button, input")].every((node) => node.disabled)'));
        assert.equal(await page.evaluate('document.getElementById("dlg-provider").open'), false);
    });
    // 11. Another user's data (gate 1d; the debug build told it runs as
    //     another uid): the page names the owner, shows no data and offers
    //     no command (never a chown to the current user).
    await check(results, 'chrome', "another user's data: owner named, no data, no command", async () => {
        const owner = process.getuid();
        ui = await ws.startUi({AITP_TEST_EUID: String(owner + 4242)});
        try {
            await login(page, ui);
            await waitFor('the foreign-owner page', () => page.evaluate(`document.body.innerText.includes('这份 AITP 数据属于另一个用户')`), 12000);
            const text = await page.evaluate('document.body.innerText');
            assert.ok(text.includes(`uid ${owner}`), text);
            for (const word of ['chown', 'chmod', '在终端运行', 'browser-b2', 'gateway']) assert.ok(!text.includes(word), `${word}: ${text}`);
            assert.equal(await page.evaluate('document.querySelectorAll(".cmd code").length'), 0);
        } finally {
            await ws.stopUi(ui);
        }
    });
    await newLayoutSession(page, ws, results, gateway);
    await mockSession(page, ws, results);
}

// 12. The new layout on the real back end, read-only: a fresh home whose
//     `init` (no service started) leaves services.json. The list, the
//     per-environment read and the refusals; nothing is added, started or
//     stopped here (that is covered by tests/aitp_ui_single.rs).
async function newLayoutSession(page, ws, results, gateway) {
    const fresh = new Workspace(ws.aitpSource, false);
    try {
        fresh.run('init', '--base-url', gateway.url, '--api-key', 'sk-browser-n-0123456789');
        assert.ok(fs.existsSync(path.join(fresh.home, '.aitp', 'services.json')), 'init left the new layout');
        const ui = await fresh.startUi();
        try {
            await check(results, 'chrome', 'new layout (real back end): listed, no migrate hint, add enabled; refusals are definite', async () => {
                await login(page, ui);
                await waitFor('the environment list', () => page.evaluate('document.getElementById("env-switch").options.length === 1 && document.getElementById("env-switch").value === "default"'));
                assert.equal(await page.evaluate('Boolean(document.getElementById("layout-notice"))'), false, 'no migrate hint');
                await waitFor('add enabled', () => page.evaluate('!document.querySelector("[data-key=env-add]").disabled'));
                const session = page.lastSession();
                const api = (method, apiPath, body) => fetch(`http://127.0.0.1:${ui.port}${apiPath}`, {
                    method,
                    headers: Object.assign({'X-AITP-Session': session}, body === undefined ? {} : {'Content-Type': 'application/json', Origin: `http://127.0.0.1:${ui.port}`}),
                    body: body === undefined ? undefined : JSON.stringify(body),
                });
                const list = await (await api('GET', '/api/environments')).json();
                assert.equal(list.layout, 'ready');
                assert.equal(list.can_add, true);
                assert.equal(list.notice, null);
                assert.deepEqual(list.environments.map((env) => env.id), ['default']);
                const env = list.environments[0];
                assert.equal(env.service, true);
                assert.equal(env.enabled, false);
                assert.equal(env.providers, true);
                const snapshot = await (await api('GET', '/api/env/default/snapshot')).json();
                assert.equal(snapshot.ok, true);
                const unknown = await api('GET', '/api/env/claude-0123456789abcdef01234567/snapshot');
                assert.equal(unknown.status, 404);
                assert.equal((await unknown.json()).error, 'unknown_environment');
                const refused = await api('POST', '/api/environments/preflight', {dir: path.join(fresh.home, '.claude')});
                assert.equal(refused.status, 409);
                assert.equal((await refused.json()).error, 'default_product_dir');
                return `default: ${env.state}/${env.reason}`;
            });
            await check(results, 'chrome', 'codex, antigravity & grok UI tabs: sealed add, empty-key edit, switch, health test, delete', async () => {
                const codexKey1 = `sk-cx-browser-1-${Date.now()}-a1b2`;
                const codexKey2 = `sk-cx-browser-2-${Date.now()}-c3d4`;
                const agyKey = `sk-ag-browser-1-${Date.now()}-e5f6`;
                const grokKey = `sk-gk-browser-1-${Date.now()}-789a`;
                const codexStorePath = path.join(fresh.home, '.aitp', 'codex-providers.json');
                const agyStorePath = path.join(fresh.home, '.aitp', 'agy-providers.json');
                const grokStorePath = path.join(fresh.home, '.aitp', 'grok-providers.json');

                // Switch to Codex product tab and add Codex provider 1 via sealed dialog.
                const bodies = [];
                const capture = await page.intercept([{urlPattern: '*/api/env/*/codex/providers', requestStage: 'Request'}], (params) => {
                    if (params.request.method === 'POST') bodies.push(params.request.postData || '');
                    return 'continue';
                });
                await page.evaluate(click('document.querySelector(".prod-tab[data-product=codex]")'));
                await waitFor('codex panel', () => page.evaluate('Boolean(document.getElementById("panel-codex"))'));
                await page.evaluate(click('document.getElementById("codex-add-btn")'));
                await waitFor('simple provider dialog', () => page.evaluate('document.getElementById("dlg-simple-provider").open'));
                await page.evaluate(`(() => {
                    document.getElementById('s-name').value = 'Codex Alpha';
                    document.getElementById('s-url').value = ${JSON.stringify(gateway.url)};
                    document.getElementById('s-key').value = ${JSON.stringify(codexKey1)};
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('simple dialog closed', async () => !(await page.evaluate('document.getElementById("dlg-simple-provider").open')));
                await capture.stop();
                assert.equal(bodies.length, 1);
                const sent = JSON.parse(bodies[0]);
                assert.ok(sent.api_key && sent.api_key.ct && sent.api_key.nonce, bodies[0]);
                assert.ok(!bodies[0].includes(codexKey1), 'plaintext codex key on wire');
                assert.ok(await page.evaluate(INPUTS_EMPTY), 'inputs cleared after codex save');
                await waitFor('Codex Alpha card', () => page.evaluate('document.getElementById("panel-codex").innerText.includes("Codex Alpha")'));
                assert.ok(!(await page.evaluate('document.body.innerText')).includes(codexKey1));

                // Edit Codex Alpha with empty API key (same origin): preserves original key on disk.
                const id1 = JSON.parse(fs.readFileSync(codexStorePath, 'utf8')).providers[0].id;
                await page.evaluate(click(`document.querySelector('[data-key="codex-edit:${id1}"]')`));
                await waitFor('simple edit dialog', () => page.evaluate('document.getElementById("dlg-simple-provider").open'));
                // Changing URL origin without a new API key is refused by the dialog.
                await page.evaluate(`(() => {
                    document.getElementById('s-url').value = 'https://other-origin.example';
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('origin-change key requirement', () => page.evaluate('document.getElementById("dlg-simple-provider").innerText.includes("重新填写 API Key")'));
                await page.evaluate(`(() => {
                    document.getElementById('s-name').value = 'Codex Alpha Edited';
                    document.getElementById('s-url').value = ${JSON.stringify(gateway.url)};
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('simple edit closed', async () => !(await page.evaluate('document.getElementById("dlg-simple-provider").open')));
                const afterEdit = JSON.parse(fs.readFileSync(codexStorePath, 'utf8'));
                assert.equal(afterEdit.providers[0].name, 'Codex Alpha Edited');
                assert.equal(afterEdit.providers[0].api_key, codexKey1, 'empty api_key preserved original key');

                // Add Codex Beta, switch to it, run non-billable test, then delete Alpha.
                await page.evaluate(click('document.getElementById("codex-add-btn")'));
                await waitFor('simple add dialog 2', () => page.evaluate('document.getElementById("dlg-simple-provider").open'));
                await page.evaluate(`(() => {
                    document.getElementById('s-name').value = 'Codex Beta';
                    document.getElementById('s-url').value = ${JSON.stringify(gateway.url)};
                    document.getElementById('s-key').value = ${JSON.stringify(codexKey2)};
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('simple add dialog 2 closed', async () => !(await page.evaluate('document.getElementById("dlg-simple-provider").open')));
                const id2 = JSON.parse(fs.readFileSync(codexStorePath, 'utf8')).providers.find((p) => p.name === 'Codex Beta').id;
                await waitFor('use button for Beta', () => page.evaluate(`Boolean(document.querySelector('[data-key="codex-use:${id2}"]'))`));
                await page.evaluate(click(`document.querySelector('[data-key="codex-use:${id2}"]')`));
                await waitFor('Beta active on disk', () => JSON.parse(fs.readFileSync(codexStorePath, 'utf8')).active_id === id2);
                await page.evaluate(click(`document.querySelector('[data-key="codex-test:${id2}"]')`));
                await waitFor('health test result', () => page.evaluate('document.getElementById("panel-codex").innerText.includes("HTTP 404") || document.getElementById("panel-codex").innerText.includes("HTTP 200")'));
                await page.evaluate(click(`document.querySelector('[data-key="codex-del:${id1}"]')`));
                await waitFor('Alpha deleted on disk', () => JSON.parse(fs.readFileSync(codexStorePath, 'utf8')).providers.length === 1);

                // Switch to Antigravity product tab and add an Antigravity provider via sealed dialog.
                const agyBodies = [];
                const agyCapture = await page.intercept([{urlPattern: '*/api/env/*/agy/providers', requestStage: 'Request'}], (params) => {
                    if (params.request.method === 'POST') agyBodies.push(params.request.postData || '');
                    return 'continue';
                });
                await page.evaluate(click('document.querySelector(".prod-tab[data-product=antigravity]")'));
                await waitFor('antigravity panel', () => page.evaluate('Boolean(document.getElementById("panel-antigravity"))'));
                await page.evaluate(click('document.getElementById("antigravity-add-btn")'));
                await waitFor('agy dialog open', () => page.evaluate('document.getElementById("dlg-simple-provider").open'));
                await page.evaluate(`(() => {
                    document.getElementById('s-name').value = 'Agy Main';
                    document.getElementById('s-url').value = ${JSON.stringify(gateway.url.replace(/\/gw$/, ''))};
                    document.getElementById('s-key').value = ${JSON.stringify(agyKey)};
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('agy dialog closed', async () => !(await page.evaluate('document.getElementById("dlg-simple-provider").open')));
                await agyCapture.stop();
                assert.equal(agyBodies.length, 1);
                assert.ok(!agyBodies[0].includes(agyKey), 'plaintext agy key on wire');
                assert.equal(JSON.parse(fs.readFileSync(agyStorePath, 'utf8')).providers[0].api_key, agyKey);
                await waitFor('Agy Main card', () => page.evaluate('document.getElementById("panel-antigravity").innerText.includes("Agy Main")'));
                assert.ok(!(await page.evaluate('document.body.innerText')).includes(agyKey));

                // Switch to Grok product tab and add a Grok provider via sealed dialog.
                const grokBodies = [];
                const grokCapture = await page.intercept([{urlPattern: '*/api/env/*/grok/providers', requestStage: 'Request'}], (params) => {
                    if (params.request.method === 'POST') grokBodies.push(params.request.postData || '');
                    return 'continue';
                });
                await page.evaluate(click('document.querySelector(".prod-tab[data-product=grok]")'));
                await waitFor('grok panel', () => page.evaluate('Boolean(document.getElementById("panel-grok"))'));
                await page.evaluate(click('document.getElementById("grok-add-btn")'));
                await waitFor('grok dialog open', () => page.evaluate('document.getElementById("dlg-simple-provider").open'));
                await page.evaluate(`(() => {
                    document.getElementById('s-name').value = 'Grok Main';
                    document.getElementById('s-url').value = ${JSON.stringify(gateway.url.replace(/\/gw$/, ''))};
                    document.getElementById('s-key').value = ${JSON.stringify(grokKey)};
                    document.querySelector('#dlg-simple-provider form').requestSubmit();
                    return true;
                })()`);
                await waitFor('grok dialog closed', async () => !(await page.evaluate('document.getElementById("dlg-simple-provider").open')));
                await grokCapture.stop();
                assert.equal(grokBodies.length, 1);
                assert.ok(!grokBodies[0].includes(grokKey), 'plaintext grok key on wire');
                assert.equal(JSON.parse(fs.readFileSync(grokStorePath, 'utf8')).providers[0].api_key, grokKey);
                await waitFor('Grok Main card', () => page.evaluate('document.getElementById("panel-grok").innerText.includes("Grok Main")'));
                assert.ok(!(await page.evaluate('document.body.innerText')).includes(grokKey));
            });
        } finally {
            await fresh.stopUi(ui);
        }
    } catch (error) {
        results.push(['FAIL', 'chrome', 'new layout (real back end)', error.stack || error.message]);
    } finally {
        await fresh.cleanup(false);
    }
}

// ---------------------------------------------------------------- Mock multi-environment back end
//
// The page's own files (src/ui/assets) served by a small HTTP server that
// speaks the page's protocol: the signed hello and exchange, the sealed
// credentials (opened here with the same HKDF / AES-GCM and AAD), and the
// multi-environment contract of spec §3.10 that the back end of the new
// layout will serve. Responses can be held and released in any order.

const ASSETS = path.join(__dirname, '..', 'src', 'ui', 'assets');
const PREVIEW = ['claude-opus-5-5', 'claude-sonnet-5-5', 'claude-haiku-5-5', 'claude-haiku-4-5-20251001', 'claude-fable-5-2', 'other-model-name'];
const MOCK_CLAUDE = 'claude-aaaaaaaaaaaaaaaaaaaaaaaa';
const MOCK_CODEX = 'codex-bbbbbbbbbbbbbbbbbbbbbbbb';

function mockSnapshot(providerName, listen, alternative) {
    const provider = 'p_000000000001';
    const profile = 'c_000000000001';
    const tiers = () => ['opus', 'sonnet', 'haiku', 'fable', 'default'].map((tier) => ({tier, state: tier === 'default' ? 'keep' : 'inherit', provider_id: provider, model: null, forwards: true}));
    const preview = () => PREVIEW.map((name) => ({name, tier: name.includes('opus') ? 'opus' : name.includes('sonnet') ? 'sonnet' : name.includes('haiku') ? 'haiku' : name.includes('fable') ? 'fable' : 'default', provider_id: provider, sent: name, rule: 'passthrough', refused: null}));
    const extra = alternative ? [{id: 'c_000000000002', name: alternative, provider_id: provider, model: null, active: false, source: 'manual', passthrough: true, cross_provider: false, tiers: tiers(), preview: preview()}] : [];
    return {
        ok: true, mode: 'ok', repair: null, baseline: 'a'.repeat(32), revision: 3, saved_active: profile,
        providers: [{
            id: provider, name: providerName, template: 'custom', protocol: 'anthropic', base_url: `https://${providerName}.example/api`,
            auth: 'bearer', credential: '****wxyz', egress: {mode: 'inherit', proxy: null}, source: 'manual', active: true,
            plain_http_remote: false, used_by: ['opus', 'sonnet', 'haiku', 'fable', 'default'].map((tier) => ({profile_id: profile, tier})),
            removes: [profile], in_active_route: true,
        }],
        profiles: [{
            id: profile, name: providerName, provider_id: provider, model: null, active: true, source: 'manual', passthrough: true, cross_provider: false,
            tiers: ['opus', 'sonnet', 'haiku', 'fable', 'default'].map((tier) => ({tier, state: tier === 'default' ? 'keep' : 'inherit', provider_id: provider, model: null, forwards: true})),
            preview: PREVIEW.map((name) => ({name, tier: name.includes('opus') ? 'opus' : name.includes('sonnet') ? 'sonnet' : name.includes('haiku') ? 'haiku' : name.includes('fable') ? 'fable' : 'default', provider_id: provider, sent: name, rule: 'passthrough', refused: null})),
        }, ...extra],
        settings: 'this_instance', receipt: {status: 'present', applied_active: profile, applied_revision: 3},
        proxy: {state: 'applied', observed_at: '2026-12-15T00:00:00Z', applied_revision: 3, applied_profile: profile},
        listen, notice: null, version: '0.3.0', store_schema: 2, saved_status: 'applied', model_hints: [],
    };
}

function mockEnvironments() {
    return [
        {id: 'default', kind: 'default', dir: '/home/u/.aitp', products: [{family: 'claude', dir: '/home/u/.claude', present: true}, {family: 'codex', dir: '/home/u/.codex', present: true}],
            identity: 'confirmed', enabled: true, state: 'running', reason: null, listen: '127.0.0.1:41001', probe: 'applied', providers: true, service: true},
        {id: MOCK_CLAUDE, kind: 'claude', dir: `/home/u/.aitp/environments/${MOCK_CLAUDE}`, products: [{family: 'claude', dir: '/work/project-a/.claude', present: true}],
            identity: 'confirmed', enabled: true, state: 'running', reason: null, listen: '127.0.0.1:41003', probe: 'applied', providers: true, service: true},
        {id: MOCK_CODEX, kind: 'codex', dir: `/home/u/.aitp/environments/${MOCK_CODEX}`, products: [{family: 'codex', dir: '/work/project-b/.codex', present: true}],
            identity: 'confirmed', enabled: false, state: 'stopped', reason: null, listen: '127.0.0.1:41005', probe: 'not_running', providers: false, service: true},
    ];
}

class MockBackend {
    constructor() {
        const crypto = require('node:crypto');
        this.crypto = crypto;
        const {privateKey, publicKey} = crypto.generateKeyPairSync('ec', {namedCurve: 'P-256'});
        this.privateKey = privateKey;
        const jwk = publicKey.export({format: 'jwk'});
        this.publicText = Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x, 'base64url'), Buffer.from(jwk.y, 'base64url')]).toString('base64url');
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        this.code = [...crypto.randomBytes(16)].map((byte) => alphabet[byte % 32]).join('');
        this.session = null;
        this.seal = null;
        this.challenges = new Set();
        this.reset();
    }

    reset() {
        this.environments = mockEnvironments();
        this.snapshots = {default: mockSnapshot('prov-default', '127.0.0.1:41001'), [MOCK_CLAUDE]: mockSnapshot('prov-project-a', '127.0.0.1:41003')};
        this.requests = [];
        this.holds = [];
        // The preflight answer without its op and id: the route issues a
        // fresh op per preflight (an add consumes it once) and one
        // environment id per directory, so every scenario adds its own
        // environment (like the back end).
        this.preflight = (body) => [200, {ok: true, dir: body.dir.replace('/./', '/')}];
        this.ids = new Map();
        this.lastId = null;
        this.ops = new Set();
        this.opCount = 0;
        this.lastOp = null;
        // Called with the environment on a profile write (a test changes what
        // the next list read shows).
        this.onWrite = null;
        this.add = (body) => [200, {ok: true, outcome: 'done', id: body.id, dir: body.dir, created: true, registered: true, running: true, message: null}];
        this.added = [];
    }

    sign(message) {
        return this.crypto.sign('sha256', Buffer.from(message), {key: this.privateKey, dsaEncoding: 'ieee-p1363'}).toString('base64url');
    }

    open(sealed, aad) {
        const key = Buffer.from(this.crypto.hkdfSync('sha256', Buffer.from(this.seal, 'base64url'), Buffer.alloc(0), Buffer.from('aitp-ui-cred-v1'), 32));
        const data = Buffer.from(sealed.ct, 'base64url');
        const decipher = this.crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(sealed.nonce, 'base64url'));
        decipher.setAAD(Buffer.from(aad));
        decipher.setAuthTag(data.subarray(data.length - 16));
        return Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]).toString('utf8');
    }

    /** Drops every hold and sends what is held (a failed check leaves none behind). */
    releaseAll() {
        for (const entry of this.holds.splice(0)) for (const send of entry.held.splice(0)) send();
        this.onWrite = null;
    }

    /** Holds the next responses matching `predicate(method, path)` until released. */
    hold(predicate) {
        const entry = {predicate, held: []};
        this.holds.push(entry);
        return {
            held: entry.held,
            release: (index) => entry.held.splice(index, 1)[0](),
            fail: (index) => entry.held.splice(index, 1)[0].fail(),
            // Stops holding new responses; the held ones stay until released.
            unhook: () => this.holds.splice(this.holds.indexOf(entry), 1),
            stop: () => {
                this.holds.splice(this.holds.indexOf(entry), 1);
                for (const send of entry.held.splice(0)) send();
            },
        };
    }

    route(method, url, body) {
        const index = /^\/api\/env\/([^/]+)\/(.*)$/.exec(url);
        if (method === 'GET' && url === '/api/environments')
            return [200, {ok: true, layout: 'ready', notice: null, can_add: true, current: 'default', environments: JSON.parse(JSON.stringify(this.environments))}];
        if (method === 'POST' && url === '/api/environments/preflight') {
            const [status, data] = this.preflight(body);
            if (status === 200) {
                data.op = `op_${String(++this.opCount).padStart(6, '0')}`;
                this.ops.add(data.op);
                this.lastOp = data.op;
                if (!this.ids.has(data.dir)) this.ids.set(data.dir, `claude-${(0xc00000 + this.ids.size).toString(16).padStart(24, '0')}`);
                data.id = this.ids.get(data.dir);
                this.lastId = data.id;
            }
            return [status, data];
        }
        if (method === 'POST' && url === '/api/environments') {
            if (!this.ops.delete(body.op)) return [409, {ok: false, error: 'op_unknown', message: '检查结果已过期，请重新检查目录'}];
            let key;
            try {
                key = this.open(body.credential, `POST\n/api/environments\n${body.dir}\n${body.base_url}\n${body.op}`);
            } catch (_) {
                return [400, {ok: false, error: 'credential_sealed', message: '凭证必须在页面内加密后提交'}];
            }
            this.added.push({body, key});
            const [status, data] = this.add(body);
            if (this.environments.some((item) => item.id === body.id)) return [409, {ok: false, error: 'exists', message: '未添加：这个目录已经初始化过'}];
            if (status === 200 && data.created) {
                this.environments.push({id: body.id, kind: 'claude', dir: `/home/u/.aitp/environments/${body.id}`, products: [{family: 'claude', dir: body.dir, present: true}],
                    identity: 'confirmed', enabled: data.registered === true, state: data.running ? 'running' : 'stopped', reason: null, listen: '127.0.0.1:41007',
                    probe: data.running ? 'running' : 'not_running', providers: true, service: true});
                this.snapshots[body.id] = mockSnapshot('prov-new', '127.0.0.1:41007');
            }
            return [status, data];
        }
        if (!index) return [404, null];
        const [, id, rest] = index;
        const env = this.environments.find((item) => item.id === id);
        if (!env) return [404, {ok: false, error: 'unknown_environment', message: '环境不存在'}];
        if (method === 'GET' && rest === 'snapshot') {
            if (!env.providers) return [404, null];
            // The proxy part of the snapshot and the list come from the same
            // state (the environment's probe and listen address).
            const snap = JSON.parse(JSON.stringify(this.snapshots[id]));
            snap.listen = env.listen;
            snap.proxy.state = env.probe;
            return [200, snap];
        }
        if (method === 'POST' && /^service\/(start|stop)$/.test(rest)) {
            const start = rest.endsWith('start');
            const state = start ? 'running' : 'stopped';
            // Takes effect when the answer is sent (a held start / stop has
            // not happened yet for reads issued meanwhile).
            const effect = () => {
                env.state = state;
                env.probe = start ? 'running' : 'not_running';
                env.enabled = start;
                env.reason = null;
            };
            return [200, {ok: true, outcome: 'ok', state, reason: null, message: null}, effect];
        }
        const use = /^profiles\/(c_[0-9a-f]{12})\/use$/.exec(rest);
        if (method === 'POST' && use && env.providers) {
            const snap = this.snapshots[id];
            for (const profile of snap.profiles) profile.active = profile.id === use[1];
            snap.saved_active = use[1];
            if (this.onWrite) this.onWrite(env);
            return [200, {ok: true, disk: 'committed', target: {store_id: 's_mock', revision: 4}, proxy: 'applied', observed_revision: 4}];
        }
        return [404, null];
    }

    async start() {
        const server = http.createServer((request, response) => {
            let raw = '';
            request.on('data', (chunk) => (raw += chunk));
            request.on('end', () => {
                const url = request.url.split('?')[0].split('#')[0];
                const reply = (status, type, body) => {
                    response.writeHead(status, {'content-type': type, 'cache-control': 'no-store'});
                    response.end(body);
                };
                if (request.method === 'GET' && (url === '/' || url === '/app.js' || url === '/style.css')) {
                    const file = url === '/' ? 'index.html' : url.slice(1);
                    let text = fs.readFileSync(path.join(ASSETS, file), 'utf8');
                    if (file === 'index.html') text = text.replace('<meta name="aitp-key" content="">', `<meta name="aitp-key" content="${this.publicText}">`);
                    reply(200, file.endsWith('.js') ? 'text/javascript' : file.endsWith('.css') ? 'text/css' : 'text/html; charset=utf-8', text);
                    return;
                }
                if (!url.startsWith('/api/')) {
                    reply(404, 'text/plain', '');
                    return;
                }
                let body = null;
                try {
                    body = raw ? JSON.parse(raw) : null;
                } catch (_) {
                    body = null;
                }
                const json = (status, data) => reply(status, 'application/json', data === null ? '' : JSON.stringify(data));
                if (url === '/api/hello') {
                    const challenge = this.crypto.randomBytes(16).toString('base64url');
                    this.challenges.add(challenge);
                    json(200, {ok: true, challenge, signature: this.sign(`aitp-ui-hello\n${body.nonce}\n${challenge}`)});
                    return;
                }
                if (url === '/api/session') {
                    const proof = this.crypto.createHmac('sha256', this.code).update(`aitp-ui-code\n${body.challenge}\n${body.nonce}`).digest('base64url');
                    if (this.session || !this.challenges.has(body.challenge) || proof !== body.proof) {
                        json(401, {ok: false, error: 'code_refused', message: '登录码不对'});
                        return;
                    }
                    this.session = this.crypto.randomBytes(24).toString('base64url');
                    this.seal = this.crypto.randomBytes(32).toString('base64url');
                    json(200, {ok: true, session: this.session, seal: this.seal, signature: this.sign(`aitp-ui-exchange\n${body.nonce}\n${body.challenge}\n${this.session}\n${this.seal}`)});
                    return;
                }
                if (!this.session || request.headers['x-aitp-session'] !== this.session) {
                    json(401, null);
                    return;
                }
                this.requests.push({method: request.method, url, body});
                // Computed now (the state at the time of the request), sent when released.
                const [status, data, effect] = this.route(request.method, url, body);
                const send = () => {
                    if (effect) effect();
                    json(status, data);
                };
                // A body that cannot be read: the headers promise more than is sent.
                send.fail = () => {
                    response.writeHead(200, {'content-type': 'application/json', 'content-length': '4096'});
                    response.write('{');
                    response.destroy();
                };
                const hold = this.holds.find((entry) => entry.predicate(request.method, url));
                if (hold) hold.held.push(send);
                else send();
            });
        });
        await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
        this.server = server;
        this.port = server.address().port;
        return this;
    }
}

const pageText = 'document.body.innerText';
const mainView = 'document.getElementById("main").dataset.view';
const selectEnv = (id) => `(() => { const select = document.getElementById('env-switch'); select.value = ${JSON.stringify(id)}; select.dispatchEvent(new Event('change')); return select.value; })()`;

async function screenshot(page, dir, name, width, height) {
    if (!dir) return null;
    fs.mkdirSync(dir, {recursive: true});
    await page.send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: 1, mobile: width < 600});
    await sleep(400);
    const {data} = await page.send('Page.captureScreenshot', {format: 'png'});
    const file = path.join(dir, `${name}-${width}.png`);
    fs.writeFileSync(file, Buffer.from(data, 'base64'));
    await page.send('Emulation.clearDeviceMetricsOverride', {});
    return file;
}

async function mockSession(page, ws, results) {
    const mock = await new MockBackend().start();
    ws.servers.push(mock.server);
    const shots = ws.screenshots;
    const shotAll = async (name) => {
        const files = [];
        for (const [width, height] of [[390, 844], [1440, 900]]) files.push(await screenshot(page, shots, name, width, height));
        return files.filter(Boolean).join(', ');
    };
    const ok = await check(results, 'chrome', 'multi-env: clean first use, three environments, default shows Claude + the Codex row', async () => {
        const code = `${mock.code.slice(0, 4)}-${mock.code.slice(4, 8)}-${mock.code.slice(8, 12)}-${mock.code.slice(12)}`;
        await page.navigate(`http://127.0.0.1:${mock.port}/#k=${code}`);
        await waitFor('logged in (mock)', () => page.evaluate(LOGGED_IN), 20000);
        await waitFor('the default snapshot', () => page.evaluate(`${pageText}.includes('prov-default')`));
        assert.equal(await page.evaluate(mainView), 'claude');
        const options = await page.evaluate('[...document.getElementById("env-switch").options].map((o) => o.value)');
        assert.deepEqual(options, ['default', MOCK_CLAUDE, MOCK_CODEX]);
        assert.ok(await page.evaluate('Boolean(document.querySelector("#env-card dd[data-family=codex]")) && Boolean(document.querySelector("#env-card dd[data-family=claude]"))'));
        assert.equal(await page.evaluate('Boolean(document.getElementById("layout-notice"))'), false, 'no migrate hint in the new layout');
        assert.ok(mock.requests.some((r) => r.url === '/api/env/default/snapshot'));
        return shotAll('default');
    });
    if (!ok) return;
    await check(results, 'chrome', 'multi-env: a late snapshot of the previous environment is dropped after a switch', async () => {
        const hold = mock.hold((method, url) => method === 'GET' && url === '/api/env/default/snapshot');
        await waitFor('a default poll held', () => hold.held.length >= 1, 12000);
        mock.snapshots.default = mockSnapshot('prov-default-late', '127.0.0.1:41001');
        assert.equal(await page.evaluate(selectEnv(MOCK_CLAUDE)), MOCK_CLAUDE);
        await waitFor('the project snapshot', () => page.evaluate(`${pageText}.includes('prov-project-a')`));
        hold.stop();
        await sleep(600);
        const text = await page.evaluate(pageText);
        assert.ok(text.includes('prov-project-a') && !text.includes('prov-default'), text.slice(0, 400));
        assert.equal(await page.evaluate('document.getElementById("env-switch").value'), MOCK_CLAUDE);
        mock.snapshots.default = mockSnapshot('prov-default', '127.0.0.1:41001');
        return shotAll('claude');
    });
    await check(results, 'chrome', 'multi-env: switching closes an open dialog and clears its credential', async () => {
        await page.evaluate(click(byText('.tab', '服务商')));
        await page.evaluate(click(byText('button', '新增服务商')));
        await waitFor('the provider dialog', () => page.evaluate('document.getElementById("dlg-provider").open'));
        await page.evaluate(`(() => { document.getElementById('f-cred').value = 'sk-typed-before-switch-01'; return true; })()`);
        await page.evaluate(selectEnv('default'));
        await waitFor('the dialog closed', async () => !(await page.evaluate('document.getElementById("dlg-provider").open')));
        assert.ok(await page.evaluate(INPUTS_EMPTY));
        assert.ok(!(await page.evaluate('document.documentElement.outerHTML')).includes('sk-typed-before-switch-01'));
        await waitFor('the default snapshot again', () => page.evaluate(`${pageText}.includes('prov-default')`));
    });
    await check(results, 'chrome', 'multi-env: the Codex environment has status and start/stop only; a stale list read after start is dropped', async () => {
        const before = mock.requests.length;
        await page.evaluate(selectEnv(MOCK_CODEX));
        await waitFor('the codex view', async () => (await page.evaluate(mainView)) === 'codex');
        const state = await page.evaluate(`(() => ({
            tabs: document.querySelectorAll('.tab').length,
            diagnostics: Boolean(document.querySelector('[data-key=diagnostics]')),
            buttons: [...document.querySelectorAll('#main button')].map((b) => b.dataset.key).filter(Boolean),
            text: document.getElementById('env-card').innerText,
        }))()`);
        assert.equal(state.tabs, 0);
        assert.equal(state.diagnostics, false);
        assert.deepEqual(state.buttons.sort(), ['service-start', 'service-stop']);
        for (const word of ['/work/project-b/.codex', '127.0.0.1:41005', '已停止', '没有程序在监听', '已确认']) assert.ok(state.text.includes(word), `${word}: ${state.text}`);
        await sleep(300);
        assert.ok(!mock.requests.slice(before).some((r) => r.url.startsWith(`/api/env/${MOCK_CODEX}/`) && r.method === 'GET'), 'no snapshot read for a Codex environment');
        // A list read sent before the start, answered after it: dropped.
        const stale = mock.hold((method, url) => method === 'GET' && url === '/api/environments');
        await waitFor('a list poll held', () => stale.held.length >= 1, 12000);
        const heldCount = stale.held.length;
        mock.holds.splice(mock.holds.indexOf(mock.holds.find((h) => h.held === stale.held)), 1);
        await page.evaluate(click('document.querySelector("[data-key=service-start]")'));
        await waitFor('the start result', () => page.evaluate(`(document.getElementById('env-notice') || {}).innerText || ''`).then((text) => text.includes('已启动，代理运行中')));
        assert.ok(mock.requests.some((r) => r.method === 'POST' && r.url === `/api/env/${MOCK_CODEX}/service/start`));
        for (let i = 0; i < heldCount; i++) stale.release(0);
        await sleep(600);
        const card = await page.evaluate('document.getElementById("env-card").innerText');
        assert.ok(card.includes('运行中') && !card.includes('已停止'), card);
        assert.equal(await page.evaluate('document.querySelector("[data-key=service-start]").disabled'), true);
        return shotAll('codex');
    });
    await check(results, 'chrome', 'multi-env: a list read issued while a stop is in flight is dropped even when answered first; the write token is held until the conclusion', async () => {
        mock.releaseAll();
        const post = mock.hold((method, url) => method === 'POST' && url === `/api/env/${MOCK_CODEX}/service/stop`);
        await page.evaluate(click('document.querySelector("[data-key=service-stop]")'));
        await waitFor('the stop held', () => post.held.length === 1, 5000);
        // Observed while the stop is in flight (it has not taken effect yet).
        mock.environments.find((item) => item.id === MOCK_CODEX).reason = 'port_in_use';
        const lists = mock.hold((method, url) => method === 'GET' && url === '/api/environments');
        await waitFor('a list poll issued while the stop is in flight', () => lists.held.length >= 1, 12000);
        assert.equal(await page.evaluate('document.getElementById("env-switch").disabled'), true, 'no switching during the write');
        const stale = lists.held.length;
        post.unhook();
        post.release(0);
        await waitFor('the read after the stop', () => lists.held.length > stale, 5000);
        // The stale read answers first: dropped (issued before the stop returned).
        for (let i = 0; i < stale; i++) lists.release(0);
        await sleep(400);
        let card = await page.evaluate('document.getElementById("env-card").innerText');
        assert.ok(!card.includes('监听端口被占用'), card);
        assert.equal(await page.evaluate('document.getElementById("env-switch").disabled'), true, 'token held until the read back');
        assert.equal(await page.evaluate('Boolean(document.getElementById("env-notice"))'), false, 'no conclusion before the read back');
        lists.stop();
        await waitFor('the stop result', () => page.evaluate(`(document.getElementById('env-notice') || {}).innerText || ''`).then((text) => text.includes('已停止')));
        card = await page.evaluate('document.getElementById("env-card").innerText');
        assert.ok(card.includes('已停止') && !card.includes('监听端口被占用'), card);
        assert.equal(await page.evaluate('document.getElementById("env-switch").disabled'), false, 'token released after the conclusion');
    });
    await check(results, 'chrome', 'multi-env: a request of the previous environment that fails after a switch is discarded; the page stays alive', async () => {
        mock.releaseAll();
        const hold = mock.hold((method, url) => method === 'GET' && url === '/api/env/default/snapshot');
        await page.evaluate(selectEnv('default'));
        await waitFor('the default read held', () => hold.held.length >= 1, 5000);
        assert.equal(await page.evaluate(selectEnv(MOCK_CLAUDE)), MOCK_CLAUDE);
        await waitFor('the project snapshot', () => page.evaluate(`${pageText}.includes('prov-project-a')`));
        hold.unhook();
        while (hold.held.length) hold.fail(0);
        await sleep(600);
        assert.equal(await page.evaluate('document.getElementById("dead").hidden'), true, 'the page is still alive');
        assert.ok((await page.evaluate(pageText)).includes('prov-project-a'));
        assert.equal(await page.evaluate('document.getElementById("env-switch").disabled'), false);
    });
    await check(results, 'chrome', 'multi-env: a configuration write reads the environment list again (card and switcher follow the write)', async () => {
        mock.releaseAll();
        mock.snapshots[MOCK_CLAUDE] = mockSnapshot('prov-project-a', '127.0.0.1:41003', 'project-alt');
        await page.evaluate(selectEnv('default'));
        await page.evaluate(selectEnv(MOCK_CLAUDE));
        await waitFor('the project snapshot', () => page.evaluate(`${pageText}.includes('prov-project-a')`));
        await page.evaluate(click(byText('.tab', '配置')));
        await waitFor('the second profile', () => page.evaluate(`Boolean(${byText('.rail-item', 'project-alt')})`));
        await page.evaluate(click(byText('.rail-item', 'project-alt')));
        await waitFor('the switch button', () => page.evaluate('Boolean(document.getElementById("switch-btn")) && !document.getElementById("switch-btn").disabled'));
        mock.onWrite = (env) => {
            env.reason = 'writer_wait';
        };
        await page.evaluate(click('document.getElementById("switch-btn")'));
        await waitFor('the switch confirmation', () => page.evaluate('document.getElementById("dlg-switch").open'));
        await page.evaluate(click('document.querySelector(\'#dlg-switch button[value="ok"]\')'));
        await waitFor('the card after the write', () => page.evaluate(`document.getElementById('env-card').innerText.includes('等待另一个写入完成')`), 3000);
        const index = mock.requests.findIndex((r) => r.method === 'POST' && r.url === `/api/env/${MOCK_CLAUDE}/profiles/c_000000000002/use`);
        assert.ok(index >= 0);
        const next = mock.requests.slice(index + 1, index + 3).map((r) => `${r.method} ${r.url}`).sort();
        assert.deepEqual(next, ['GET /api/env/' + MOCK_CLAUDE + '/snapshot', 'GET /api/environments'], 'snapshot and list read right after the write');
        mock.onWrite = null;
        mock.environments.find((item) => item.id === MOCK_CLAUDE).reason = null;
        mock.snapshots[MOCK_CLAUDE] = mockSnapshot('prov-project-a', '127.0.0.1:41003');
        await page.evaluate(click(byText('.tab', '服务商')));
    });
    const openAdd = async () => {
        await page.evaluate(click('document.querySelector("[data-key=env-add]")'));
        await waitFor('the add dialog', () => page.evaluate('document.getElementById("dlg-env").open'));
    };
    const fill = (dir, url, key) => page.evaluate(`(() => { document.getElementById('e-dir').value = ${JSON.stringify(dir)};
        document.getElementById('e-url').value = ${JSON.stringify(url)}; document.getElementById('e-key').value = ${JSON.stringify(key)};
        document.querySelector('#dlg-env form').requestSubmit(); return true; })()`);
    const confirmAdd = () => page.evaluate(`(() => { document.querySelector('#dlg-env form').requestSubmit(); return true; })()`);
    const closeAdd = async () => {
        await page.evaluate(click('document.getElementById("e-cancel")'));
        await waitFor('the add dialog closed', async () => !(await page.evaluate('document.getElementById("dlg-env").open')));
    };
    await check(results, 'chrome', 'multi-env add: preflight, then the values frozen at the preflight sealed and sent; result and hint shown', async () => {
        await openAdd();
        const key = `sk-add-${Date.now()}-0123456789`;
        await fill('/work/new/./.claude', 'https://gw.example/api', key);
        await waitFor('the confirmation', () => page.evaluate('Boolean(document.getElementById("e-confirm"))'));
        const confirmText = await page.evaluate('document.getElementById("e-confirm").innerText');
        const added = mock.lastId;
        assert.ok(confirmText.includes('/work/new/.claude') && confirmText.includes(added), confirmText);
        assert.ok(await page.evaluate('document.getElementById("e-url").disabled && document.getElementById("e-key").disabled'));
        // Changed behind the form's back after the preflight: not what is sent.
        await page.evaluate(`(() => { document.getElementById('e-url').value = 'https://other.example'; document.getElementById('e-key').value = 'sk-other-value-000'; return true; })()`);
        await confirmAdd();
        await waitFor('the result', () => page.evaluate('Boolean(document.getElementById("e-result"))'));
        const preflight = mock.requests.filter((r) => r.url === '/api/environments/preflight').pop();
        assert.deepEqual(Object.keys(preflight.body), ['dir'], 'the preflight carries only the directory');
        const sent = mock.added.pop();
        assert.equal(sent.key, key, 'the key sealed at the frozen values');
        assert.equal(sent.body.base_url, 'https://gw.example/api');
        assert.equal(sent.body.dir, '/work/new/.claude');
        assert.equal(sent.body.op, mock.lastOp, 'the op of this preflight');
        assert.ok(!JSON.stringify(sent.body).includes(key), 'plaintext key in the body');
        const text = await page.evaluate('document.getElementById("dlg-env").innerText');
        for (const word of ['已添加', '已登记到后台服务', '代理运行中', 'export CLAUDE_CONFIG_DIR=/work/new/.claude', '需要重开']) assert.ok(text.includes(word), `${word}: ${text}`);
        assert.ok(await page.evaluate('[...document.querySelectorAll("#dlg-env input")].every((i) => i.type !== "password" || i.value === "")'), 'key cleared');
        // The list read after the add shows the new environment (write, then read).
        await waitFor('the new environment listed', () => page.evaluate(`[...document.getElementById('env-switch').options].some((o) => o.value === ${JSON.stringify(added)})`));
        const shot = await shotAll('add-result');
        await page.evaluate(click('document.getElementById("e-goto")'));
        await waitFor('switched to the new environment', () => page.evaluate(`document.getElementById('env-switch').value === ${JSON.stringify(added)} && document.body.innerText.includes('prov-new')`));
        return shot;
    });
    await check(results, 'chrome', 'multi-env add: refusals keep the form; nothing reported as added', async () => {
        mock.preflight = () => [409, {ok: false, error: 'default_product_dir', message: '未添加：不能使用默认的 ~/.claude'}];
        await openAdd();
        await fill('/home/u/.claude', 'https://gw.example/api', 'sk-refused-000000001');
        await waitFor('the preflight refusal', () => page.evaluate(`document.getElementById('e-error').innerText.includes('不能使用默认的')`));
        assert.equal(await page.evaluate('Boolean(document.getElementById("e-confirm")) || Boolean(document.getElementById("e-result"))'), false);
        assert.equal(await page.evaluate('document.getElementById("e-dir").disabled'), false);
        mock.preflight = (body) => [200, {ok: true, dir: body.dir}];
        mock.add = () => [409, {ok: false, error: 'exists', message: '未添加：这个目录已经初始化过'}];
        await fill('/work/again/.claude', 'https://gw.example/api', 'sk-refused-000000002');
        await waitFor('the confirmation', () => page.evaluate('Boolean(document.getElementById("e-confirm"))'));
        await confirmAdd();
        await waitFor('the submit refusal', () => page.evaluate(`document.getElementById('e-error').innerText.includes('已经初始化过')`));
        assert.equal(await page.evaluate('Boolean(document.getElementById("e-result")) || Boolean(document.getElementById("e-confirm"))'), false);
        assert.equal(await page.evaluate('document.getElementById("e-key").value'), '', 'the key is not kept after a submit');
        await closeAdd();
    });
    await check(results, 'chrome', 'multi-env add: a timeout reports the partial result; a response missing keys is unknown, never "no"', async () => {
        mock.add = (body) => [200, {ok: false, outcome: 'timed_out', id: body.id, dir: body.dir, created: true, registered: false, running: null, message: '初始化超过 120 秒'}];
        await openAdd();
        await fill('/work/slow/.claude', 'https://gw.example/api', 'sk-timeout-0000000001');
        await waitFor('the confirmation', () => page.evaluate('Boolean(document.getElementById("e-confirm"))'));
        await confirmAdd();
        await waitFor('the result', () => page.evaluate('Boolean(document.getElementById("e-result"))'));
        let states = await page.evaluate('[...document.querySelectorAll("#e-result li")].map((li) => li.dataset.state + ":" + li.innerText)');
        assert.deepEqual(states.map((line) => line.split(':')[0]), ['yes', 'no', 'unknown'], states.join(' | '));
        assert.ok((await page.evaluate('document.getElementById("dlg-env").innerText')).includes('120 秒'));
        await closeAdd();
        mock.add = (body) => [200, {ok: true, outcome: 'done', id: body.id, dir: body.dir, created: true}];
        await openAdd();
        await fill('/work/partial/.claude', 'https://gw.example/api', 'sk-partial-0000000001');
        await waitFor('the confirmation', () => page.evaluate('Boolean(document.getElementById("e-confirm"))'));
        await confirmAdd();
        await waitFor('the result', () => page.evaluate('Boolean(document.getElementById("e-result"))'));
        states = await page.evaluate('[...document.querySelectorAll("#e-result li")].map((li) => li.dataset.state)');
        assert.deepEqual(states, ['yes', 'unknown', 'unknown']);
        assert.ok((await page.evaluate('document.getElementById("dlg-env").innerText')).includes('响应不完整'));
        await closeAdd();
    });
    await check(results, 'chrome', 'multi-env add: busy until the result is shown; resubmit, back, cancel, Esc and switching do nothing meanwhile; exactly one add', async () => {
        mock.releaseAll();
        mock.add = (body) => [200, {ok: true, outcome: 'done', id: body.id, dir: body.dir, created: true, registered: true, running: true, message: null}];
        const adds = () => mock.requests.filter((r) => r.method === 'POST' && r.url === '/api/environments').length;
        const env = await page.evaluate('document.getElementById("env-switch").value');
        await openAdd();
        await fill('/work/once/.claude', 'https://gw.example/api', 'sk-once-00000000001');
        await waitFor('the confirmation', () => page.evaluate('Boolean(document.getElementById("e-confirm"))'));
        const before = adds();
        const lists = mock.hold((method, url) => method === 'GET' && url === '/api/environments' && adds() > before);
        await confirmAdd();
        await waitFor('the list read after the add held', () => lists.held.length >= 1, 5000);
        const stillOpen = async (after) => assert.equal(await page.evaluate('document.getElementById("dlg-env").open'), true, `still open after ${after}`);
        await stillOpen('the add was sent');
        await confirmAdd();
        await stillOpen('a second submit');
        await page.evaluate('(() => { document.getElementById("e-back").click(); document.getElementById("e-cancel").click(); return true; })()');
        await stillOpen('back and cancel');
        // A click first (as a user would have typed and clicked): Esc alone
        // carries no user activation, and without one the browser closes a
        // dialog whatever its cancel handler does.
        const at = await page.evaluate('(() => { const r = document.getElementById("dlg-env-title").getBoundingClientRect(); return {x: r.left + 5, y: r.top + r.height / 2}; })()');
        for (const type of ['mousePressed', 'mouseReleased']) await page.send('Input.dispatchMouseEvent', {type, x: at.x, y: at.y, button: 'left', clickCount: 1});
        await page.send('Input.dispatchKeyEvent', {type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
        await page.send('Input.dispatchKeyEvent', {type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27});
        await sleep(200);
        await stillOpen('Esc');
        await page.evaluate(selectEnv(env === 'default' ? MOCK_CLAUDE : 'default'));
        await sleep(400);
        assert.equal(await page.evaluate('document.getElementById("dlg-env").open'), true, 'still open');
        assert.equal(await page.evaluate('document.getElementById("env-switch").value'), env, 'no switch while adding');
        assert.equal(await page.evaluate('Boolean(document.getElementById("e-result"))'), false);
        assert.ok(await page.evaluate('["e-next", "e-back", "e-cancel"].every((id) => document.getElementById(id).disabled)'));
        assert.equal(adds(), before + 1, 'exactly one add');
        lists.stop();
        await waitFor('the result', () => page.evaluate('Boolean(document.getElementById("e-result"))'));
        const text = await page.evaluate('document.getElementById("dlg-env").innerText');
        assert.ok(text.includes('export CLAUDE_CONFIG_DIR=/work/once/.claude'), text);
        assert.equal(await page.evaluate('document.getElementById("e-cancel").disabled'), false);
        await sleep(300);
        assert.equal(adds(), before + 1, 'exactly one add');
        await closeAdd();
    });
    await check(results, 'chrome', 'multi-env: a late read of the same environment from an earlier visit is dropped (generation, not id)', async () => {
        mock.releaseAll();
        if (await page.evaluate('document.getElementById("dlg-env").open')) await closeAdd();
        await waitFor('no write in progress', async () => !(await page.evaluate('document.getElementById("env-switch").disabled')), 5000);
        await page.evaluate(selectEnv('default'));
        await waitFor('the default snapshot', () => page.evaluate(`${pageText}.includes('prov-default')`));
        mock.snapshots[MOCK_CLAUDE] = mockSnapshot('prov-old', '127.0.0.1:41003');
        let first = true;
        const hold = mock.hold((method, url) => {
            if (method !== 'GET' || url !== `/api/env/${MOCK_CLAUDE}/snapshot` || !first) return false;
            first = false;
            return true;
        });
        await page.evaluate(selectEnv(MOCK_CLAUDE));
        await waitFor('the first visit read held', () => hold.held.length === 1, 5000);
        mock.snapshots[MOCK_CLAUDE] = mockSnapshot('prov-fresh', '127.0.0.1:41003');
        await page.evaluate(selectEnv('default'));
        await page.evaluate(selectEnv(MOCK_CLAUDE));
        await waitFor('the second visit read', () => page.evaluate(`${pageText}.includes('prov-fresh')`));
        hold.stop();
        await sleep(600);
        const text = await page.evaluate(pageText);
        assert.ok(text.includes('prov-fresh') && !text.includes('prov-old'), text.slice(0, 300));
    });
    mock.server.close();
}

async function firefoxSession(page, ws, results) {
    let ui = await ws.startUi();
    await check(results, 'firefox', 'launch file -> page -> session exchange', async () => {
        await login(page, ui);
        assert.equal(await exchangeStatus(ui.port, ui.code), 401, 'the code worked once');
        return 'Origin enforced by the server (exchange accepted)';
    });
    await check(results, 'firefox', 'reload ends the session (no login form)', async () => {
        await page.reload();
        await waitFor('dead after reload', async () => (await page.evaluate(DEAD_TEXT)).includes('页面已刷新'));
        assert.equal(await page.evaluate('Boolean(document.getElementById("code"))'), false);
    });
    await ws.stopUi(ui);
    ui = await ws.startUi();
    await check(results, 'firefox', 'code-entry fallback', async () => {
        await page.navigate(`http://127.0.0.1:${ui.port}/`);
        await waitFor('code entry', () => page.evaluate('Boolean(document.getElementById("code"))'));
        await page.evaluate(`(() => { const input = document.getElementById('code'); input.value = ${JSON.stringify(ui.code)}; input.form.requestSubmit(); return true; })()`);
        await waitFor('logged in from the typed code', () => page.evaluate(LOGGED_IN));
    });
    await check(results, 'firefox', 'model mapping through the dialog', async () => {
        await waitFor('the mapping button', () => page.evaluate('Boolean(document.getElementById("mapping-btn")) && !document.getElementById("mapping-btn").disabled'));
        await page.evaluate(click('document.getElementById("mapping-btn")'));
        await waitFor('the mapping dialog', () => page.evaluate('document.getElementById("dlg-mapping").open'));
        await page.evaluate(`(() => { const select = document.getElementById('m-choice-opus'); select.value = 'model'; select.dispatchEvent(new Event('change'));
            document.getElementById('m-model-opus').value = 'ff-model'; document.querySelector('#dlg-mapping form').requestSubmit(); return true; })()`);
        await waitFor('the dialog to close after saving', async () => !(await page.evaluate('document.getElementById("dlg-mapping").open')));
        assert.equal(ws.store().profiles[0].tiers.opus.model, 'ff-model');
        await waitFor('the tier row', () => page.evaluate(`document.querySelector('#tier-table tr[data-tier="opus"]').innerText.includes('ff-model')`));
    });
}

async function main() {
    const args = parseArgs(process.argv.slice(2));
    if (process.platform === 'win32') {
        console.log('SKIP Windows: the opener (ShellExecuteW) cannot be intercepted; a real browser would open');
        return 0;
    }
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
        ws.aitpSource = args.aitp;
        ws.screenshots = args.screenshots;
        try {
            const gateway = await startGateway();
            ws.servers.push(gateway.server);
            ws.run('init', '--base-url', gateway.url, '--api-key', 'sk-browser-a-0123456789');
            // Its display name.
            ws.run('provider', 'list');
            const store = ws.store();
            store.providers[0].name = 'gateway';
            ws.writeStore(store);
            if (name === 'chrome') await withChrome(binary, ws, (page) => chromeSession(page, ws, results, gateway));
            else await withFirefox(binary, ws, (page) => firefoxSession(page, ws, results));
        } catch (error) {
            results.push(['FAIL', name, 'browser session', error.stack || error.message]);
        } finally {
            await ws.cleanup(args.keep);
        }
    }
    for (const [status, browser, name, evidence] of results) {
        console.log(`${status.padEnd(4)} ${browser.padEnd(7)} ${name}${evidence ? `\n       ${evidence.split('\n').join('\n       ')}` : ''}`);
    }
    return results.some(([status]) => status === 'FAIL') ? 1 : 0;
}

main().then((code) => process.exit(code), (error) => {
    console.error(error.stack || error.message);
    process.exit(1);
});
