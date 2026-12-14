/* AITP 管理页。数据只来自本机 127.0.0.1 上的 `aitp ui` 进程。
 *
 * 规则（规格 §7 / §11.3，评审第 1 轮）：
 * - 所有面板都由同一份快照（一次 GET /api/snapshot）渲染；每次写操作后
 *   都重新读取快照。
 * - 每个请求有序号；比最近一次写操作更早发出的读取结果一律丢弃。
 * - 缺失的字段显示为“未知”，从不当作 0、false 或隐藏；每种响应都先校验形状。
 * - 同一时间只有一个写操作（写令牌）：它覆盖提交入口、POST 和写后的快照读取，
 *   期间所有写按钮和网络动作按钮都停用。
 * - 测试/模型结果绑定（服务商 ID、基线、写代次）；过期的回调什么都不做。
 * - 写操作的结论绑定它的目标修订号；快照已经变了，就作为“历史”显示。
 * - 凭证只存在于打开的对话框里，并在浏览器内加密后提交；关闭、保存、
 *   会话结束都会先把输入框清空。加密密钥来自登录时一次性交付的 seal。
 * - 登录响应必须带服务端证明（页面内嵌密钥的 HMAC），否则不接受会话。
 * - 任何网络错误都让页面失效：不重连、不重读，请重新运行 aitp ui。刷新页面同样失效。
 * - 渲染只用 textContent / DOM API，不拼 HTML。
 */
"use strict";

(() => {
  // ---------------------------------------------------------------- 主题
  const root = document.documentElement;
  const darkQuery = matchMedia("(prefers-color-scheme: dark)");
  const savedTheme = () => {
    try {
      const value = localStorage.getItem("aitp-theme");
      return value === "light" || value === "dark" ? value : null;
    } catch (_) {
      return null;
    }
  };
  const applyTheme = () => {
    root.dataset.theme = savedTheme() || (darkQuery.matches ? "dark" : "light");
  };
  applyTheme();
  // 没有手动选择时跟随系统的实时变化。
  darkQuery.addEventListener("change", () => {
    if (savedTheme()) return;
    applyTheme();
    if (S.snap && !S.dead) renderStrip();
  });

  // 页面内嵌的服务端证明密钥：读出后立即从文档里移除。
  // 本进程的 ECDSA P-256 公钥（每次返回的页面都带着同一把）。
  const keyMeta = document.querySelector('meta[name="aitp-key"]');
  const keyText = keyMeta ? keyMeta.getAttribute("content") || "" : "";

  // ---------------------------------------------------------------- DOM
  const SVG = "http://www.w3.org/2000/svg";
  const $ = (id) => document.getElementById(id);

  /** el("div", {class: "x", text: "y"}, child, ...) */
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === undefined || value === null || value === false) continue;
      if (key === "text") node.textContent = String(value);
      else if (key === "class") node.className = value;
      else if (key === "on") {
        for (const [event, handler] of Object.entries(value)) node.addEventListener(event, handler);
      } else if (key === "disabled" || key === "checked" || key === "hidden") node[key] = Boolean(value);
      else if (key === "value") node.value = String(value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    append(node, children);
    return node;
  }

  function append(node, children) {
    for (const child of children.flat()) {
      if (child === undefined || child === null || child === false) continue;
      node.append(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  }

  function icon(id, cls) {
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("class", cls ? `icon ${cls}` : "icon");
    svg.setAttribute("aria-hidden", "true");
    const use = document.createElementNS(SVG, "use");
    use.setAttribute("href", `#i-${id}`);
    svg.append(use);
    return svg;
  }

  function clear(node) {
    while (node.firstChild) node.firstChild.remove();
    return node;
  }

  const mono = (text, cls) => el("span", { class: cls ? `mono ${cls}` : "mono", text });
  const unknown = () => el("span", { class: "unknown", text: "未知" });
  const has = (object, key) => object !== null && typeof object === "object" && Object.prototype.hasOwnProperty.call(object, key);
  const isStr = (value) => typeof value === "string";
  const isNum = (value) => typeof value === "number" && Number.isFinite(value);
  const isBool = (value) => typeof value === "boolean";
  const numOrNull = (value) => value === null || isNum(value);
  const strOrNull = (value) => value === null || isStr(value);

  // ---------------------------------------------------------------- 状态
  const S = {
    session: null,
    key: null,
    serverKey: null,
    dead: false,
    seq: 0,
    lastWriteSeq: 0,
    appliedSeq: 0,
    snap: null,
    snapSig: null,
    view: "profiles",
    selected: null,
    // 写令牌：counter 只增不减，held 是持有者的编号（0 = 空闲）。
    writeCounter: 0,
    writeHeld: 0,
    switching: null,
    // 每个 (服务商, 动作) 一个槽位：{seq, baseline, gen, busy, result}
    net: new Map(),
    netSeq: 0,
    notice: null,
    unconfirmed: false,
    // POST 返回时的请求序号；之后发出的快照才能确认这次写入（null = 无待确认）。
    writeReturnedSeq: null,
    poll: null,
    // 登录：每次尝试一个编号；会话一旦被接受，之后的尝试和迟到的回调都不再生效。
    loginGen: 0,
    loggedIn: false,
    dialogs: new Set(),
    afterValidSnapshot: [],
  };

  class Dead extends Error {}

  const writeHeld = () => S.writeHeld !== 0;

  /** 取写令牌；已被持有时返回 0。 */
  function takeWrite() {
    if (S.writeHeld !== 0 || S.dead) return 0;
    S.writeCounter += 1;
    S.writeHeld = S.writeCounter;
    syncControls();
    return S.writeHeld;
  }

  function releaseWrite(token) {
    if (S.writeHeld === token) S.writeHeld = 0;
    syncControls();
  }

  /** 写令牌或失效状态变化后，主界面和每个打开的对话框重算按钮状态。 */
  function syncControls() {
    if (S.dead) return;
    for (const node of document.querySelectorAll("[data-write]")) node.disabled = writeHeld() || node.dataset.blocked === "1";
    for (const dialog of S.dialogs) dialog.sync();
  }

  // ---------------------------------------------------------------- 会话与请求
  function clearSecrets(nodes) {
    for (const node of nodes) if (node) node.value = "";
  }

  function closeAllDialogs() {
    for (const dialog of [...S.dialogs]) dialog.close();
    for (const node of document.querySelectorAll("dialog")) {
      for (const input of node.querySelectorAll("input, textarea")) input.value = "";
      if (node.open) node.close();
      clear(node);
    }
  }

  function goDead(message) {
    if (S.dead) return;
    closeAllDialogs();
    S.dead = true;
    S.session = null;
    S.key = null;
    S.serverKey = null;
    if (S.poll) clearInterval(S.poll);
    for (const input of document.querySelectorAll("input, textarea")) input.value = "";
    for (const control of document.querySelectorAll("button, input, select, textarea")) control.disabled = true;
    const veil = clear($("dead"));
    veil.append(
      el(
        "div",
        { class: "card" },
        el("h2", { text: "管理页已失效" }),
        el("p", { text: message || "连接已断开；本次修改结果未知，重新运行 aitp ui 查看。" }),
        el("p", { text: "页面不会自动重连。" }),
      ),
    );
    veil.hidden = false;
  }

  /** 发送请求；网络错误一律让页面失效。 */
  async function call(method, path, body, options) {
    const write = Boolean(options && options.write);
    if (S.dead) throw new Dead();
    const seq = ++S.seq;
    if (write) S.lastWriteSeq = seq;
    const headers = {};
    if (S.session) headers["X-AITP-Session"] = S.session;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let response;
    let data = null;
    try {
      response = await fetch(path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
      });
      const text = await response.text();
      if (options && options.text) data = text;
      else {
        try {
          data = text ? JSON.parse(text) : null;
        } catch (_) {
          data = null;
        }
      }
    } catch (_) {
      goDead();
      throw new Dead();
    }
    if (S.dead) throw new Dead();
    if (response.status === 401 && path !== "/api/session") {
      goDead("会话已失效（aitp ui 可能已退出或重启）；重新运行 aitp ui。");
      throw new Dead();
    }
    return { seq, status: response.status, data };
  }

  function b64urlDecode(text) {
    if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("bad base64url");
    const padded = text.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((text.length + 3) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function b64urlEncode(bytes) {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  async function deriveKey(sealText) {
    const raw = b64urlDecode(sealText);
    try {
      const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
      return await crypto.subtle.deriveKey(
        { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("aitp-ui-cred-v1") },
        base,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"],
      );
    } finally {
      raw.fill(0);
    }
  }

  /** 凭证在浏览器内加密：AAD = 方法 + 路径 + 基线。明文缓冲区用后清零。 */
  async function seal(path, baseline, plain) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(plain);
    try {
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(`POST\n${path}\n${baseline}`) },
          S.key,
          data,
        ),
      );
      return { nonce: b64urlEncode(nonce), ct: b64urlEncode(ct) };
    } finally {
      data.fill(0);
    }
  }

  /** 本进程对 message 的签名（ECDSA P-256 / SHA-256，IEEE P1363 r||s）。 */
  async function signedByServer(message, signature) {
    if (!S.serverKey || !isStr(signature)) return false;
    let bytes;
    try {
      bytes = b64urlDecode(signature);
    } catch (_) {
      return false;
    }
    if (bytes.length !== 64) return false;
    try {
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, S.serverKey, bytes, new TextEncoder().encode(message));
    } catch (_) {
      return false;
    }
  }

  // ---------------------------------------------------------------- 登录
  const SESSION_FLAG = "aitp-ui-had-session";

  function setLoggedIn(on) {
    $("app").classList.toggle("logged-out", !on);
    $("strip").hidden = !on;
    $("rail").hidden = !on;
  }

  function showLogin(message) {
    if (S.loggedIn || S.dead) return;
    setLoggedIn(false);
    const main = clear($("main"));
    const input = el("input", {
      class: "input mono",
      id: "code",
      "data-key": "code",
      autocomplete: "off",
      autocapitalize: "characters",
      spellcheck: "false",
      placeholder: "XXXX-XXXX-XXXX-XXXX",
      "aria-label": "登录码",
      maxlength: "40",
    });
    const error = el("div", { class: "error", id: "login-error", role: "alert", text: message || "" });
    const submit = el("button", { class: "btn primary block", type: "submit", text: "进入管理页" });
    const form = el(
      "form",
      {
        on: {
          submit: async (event) => {
            event.preventDefault();
            const code = input.value.trim();
            input.value = "";
            if (!code) return;
            submit.disabled = true;
            await login(code);
            if (!S.dead) submit.disabled = false;
          },
        },
      },
      input,
      error,
      submit,
    );
    main.append(
      el(
        "div",
        { class: "login" },
        el("h1", { text: "AITP 管理页" }),
        el("p", { text: "输入运行 aitp ui 的终端里显示的登录码。登录码 10 分钟内有效，只能使用一次。" }),
        form,
      ),
    );
    input.focus();
  }

  /** 与服务端相同的登录码规范化：大小写、分隔符不计，0/1/8 读作 O/I/B；必须是 16 个 base32 字符。 */
  function normalizeCode(input) {
    if (input.length > 64) return null;
    let code = "";
    for (const ch of input) {
      if (ch === "-" || ch === " " || ch === "\t") continue;
      if (ch === "0") code += "O";
      else if (ch === "1") code += "I";
      else if (ch === "8") code += "B";
      else if (/^[A-Za-z]$/.test(ch)) code += ch.toUpperCase();
      else if (/^[2-7]$/.test(ch)) code += ch;
      else return null;
    }
    return code.length === 16 ? code : null;
  }

  async function login(typed) {
    if (S.loggedIn || S.dead) return;
    const gen = ++S.loginGen;
    // 只有最新一次、且尚未登录时的结果才能改动页面（迟到的失败回调不能清掉已登录的页面）。
    const latest = () => !S.loggedIn && !S.dead && gen === S.loginGen;
    const code = normalizeCode(typed);
    if (!code) {
      showLogin("登录码格式不对（16 个字母或数字，形如 XXXX-XXXX-XXXX-XXXX）。");
      return;
    }
    // 先确认服务端就是本进程（端口可能已被后来的程序占用）：校验它对随机数和挑战的签名。
    // 登录码本身从不发送：只发送以登录码为密钥、绑定这个挑战的 HMAC。
    const nonce = b64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
    let hello;
    try {
      hello = await call("POST", "/api/hello", { nonce });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (!latest()) return;
    const challenge = hello.data && isStr(hello.data.challenge) && hello.data.challenge.length <= 128 ? hello.data.challenge : null;
    const helloSigned = hello.status === 200 && challenge && (await signedByServer(`aitp-ui-hello\n${nonce}\n${challenge}`, hello.data.signature));
    if (!latest()) return;
    if (!helloSigned) {
      goDead("服务端校验失败，请重新运行 aitp ui");
      return;
    }
    let proof;
    const keyBytes = new TextEncoder().encode(code);
    try {
      const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
      proof = b64urlEncode(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`aitp-ui-code\n${challenge}\n${nonce}`))));
    } finally {
      keyBytes.fill(0);
    }
    if (!latest()) return;
    let result;
    try {
      result = await call("POST", "/api/session", { nonce, challenge, proof });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (S.loggedIn || S.dead) return;
    const data = result.data;
    if (result.status === 200 && data && isStr(data.session) && isStr(data.seal)) {
      // 服务端只发出一个会话：签名有效就接受，不论它来自哪一次尝试。
      const signed = await signedByServer(`aitp-ui-exchange\n${nonce}\n${challenge}\n${data.session}\n${data.seal}`, data.signature);
      if (S.loggedIn || S.dead) return;
      if (!signed) {
        data.seal = null;
        goDead("服务端校验失败，请重新运行 aitp ui");
        return;
      }
      // 从这一刻起登录表单立即消失，之后的登录尝试和回调都被忽略。
      S.loggedIn = true;
      S.session = data.session;
      showPending("正在读取状态…");
      // 凭证密钥只在这里交付一次，之后从不随请求发送。
      S.key = await deriveKey(data.seal);
      data.seal = null;
      try {
        sessionStorage.setItem(SESSION_FLAG, "1");
      } catch (_) {
        /* 无法记录也没关系：刷新时仍按 navigation 类型判断 */
      }
      if (S.dead) return;
      S.poll = setInterval(() => {
        refresh().catch(() => {});
      }, 5000);
      const ok = await refresh();
      // 第一次读取失败：已登录，显示“未确认”的错误状态（不是登录表单），轮询会继续重试。
      if (!ok && !S.snap && !S.dead) showPending("已登录，但读取当前状态失败；当前状态未确认，稍后会自动重试。", true);
      return;
    }
    if (!latest()) return;
    const messages = {
      challenge_unknown: "登录请求已过期；请重新输入登录码。",
      code_refused: "登录码不对。",
      code_gone: "登录码已使用或已过期；重新运行 aitp ui。",
    };
    const message =
      result.status === 429
        ? "尝试过于频繁，请稍后再试。"
        : (data && messages[data.error]) || "登录失败；重新运行 aitp ui。";
    showLogin(message);
  }

  /** 已登录、还没有有效快照时的主区域（替换登录表单）。 */
  function showPending(text, failed) {
    setLoggedIn(true);
    clear($("strip"));
    clear($("rail"));
    const main = clear($("main"));
    main.append(el("div", { class: "page", id: "pending" }, failed ? banner("warn", "alert", text) : el("p", { class: "muted", text })));
  }

  // ---------------------------------------------------------------- 快照
  /** 读取快照；返回是否得到了一份有效快照。 */
  async function refresh() {
    let result;
    try {
      result = await call("GET", "/api/snapshot");
    } catch (error) {
      if (error instanceof Dead) return false;
      throw error;
    }
    // 比最近一次写操作（或已采用的快照）更早发出的读取：丢弃。
    if (result.seq < S.lastWriteSeq || result.seq < S.appliedSeq) return false;
    if (result.status !== 200 || !validSnapshot(result.data)) {
      toast("读取状态失败（快照不完整）", "bad");
      return false;
    }
    S.appliedSeq = result.seq;
    const snap = result.data;
    // 没有变化（除了观测时间）就不重建界面，保持焦点和滚动位置。
    const sig = JSON.stringify(Object.assign({}, snap, { proxy: Object.assign({}, snap.proxy, { observed_at: null }) }));
    // 写操作只有在采用了一份“POST 返回之后才发出”的快照时才算确认；
    // POST 返回之前发出的轮询从不确认它。
    const confirms = S.writeReturnedSeq !== null && result.seq > S.writeReturnedSeq;
    const changed = sig !== S.snapSig || (confirms && S.unconfirmed);
    S.snap = snap;
    S.snapSig = sig;
    let waiting = [];
    if (confirms) {
      S.writeReturnedSeq = null;
      S.unconfirmed = false;
      waiting = S.afterValidSnapshot.splice(0);
    }
    // 修复模式：先清空凭证再关掉所有对话框。
    if (snap.mode === "repair") closeAllDialogs();
    for (const [key, slot] of S.net) if (slot.baseline !== snap.baseline) S.net.delete(key);
    if (changed || waiting.length) render();
    for (const dialog of S.dialogs) dialog.onSnapshot(snap);
    for (const run of waiting) run();
    return true;
  }

  /** 修复方法：命令和手动步骤恰好有一个（路径无法安全放进命令时只有手动步骤）。 */
  function validFix(repair) {
    return (isStr(repair.command) && repair.manual === null) || (repair.command === null && isStr(repair.manual));
  }

  /** 快照必须带齐这些键；缺键不当成空、0 或 false。 */
  function validSnapshot(data) {
    if (!data || data.ok !== true || (data.mode !== "ok" && data.mode !== "repair")) return false;
    if (!strOrNull(data.baseline) || !numOrNull(data.revision) || !strOrNull(data.saved_active)) return false;
    if (!isStr(data.settings) || !strOrNull(data.listen)) return false;
    const proxy = data.proxy;
    if (!proxy || !isStr(proxy.state) || !numOrNull(proxy.applied_revision) || !strOrNull(proxy.applied_profile)) return false;
    if (!data.receipt || !isStr(data.receipt.status)) return false;
    if (data.mode === "repair" && (!data.repair || !isStr(data.repair.message) || !validFix(data.repair))) return false;
    if (!Array.isArray(data.providers) || !Array.isArray(data.profiles)) return false;
    for (const p of data.providers) {
      if (!p || !isStr(p.id) || !isStr(p.name) || !isStr(p.template) || !isStr(p.base_url) || !isStr(p.auth)) return false;
      if (!isStr(p.credential) || !isStr(p.source) || !isBool(p.active) || !has(p, "plain_http_remote")) return false;
      if (!p.egress || !isStr(p.egress.mode) || !strOrNull(p.egress.proxy)) return false;
    }
    for (const p of data.profiles) {
      if (!p || !isStr(p.id) || !isStr(p.name) || !isStr(p.provider_id) || !isBool(p.active)) return false;
    }
    return true;
  }

  const providers = () => (S.snap ? S.snap.providers : []);
  const profiles = () => (S.snap ? S.snap.profiles : []);
  const providerById = (id) => providers().find((provider) => provider.id === id);
  const profileById = (id) => profiles().find((profile) => profile.id === id);

  // ---------------------------------------------------------------- 文案
  const PROXY_STATE = {
    applied: ["ok", "代理运行中，已生效"],
    pending: ["busy", "代理运行中，尚未应用最新保存"],
    refused: ["bad", "代理拒绝了已保存的配置"],
    running: ["ok", "代理运行中"],
    not_running: ["idle", "代理未运行"],
    foreign: ["bad", "监听地址上不是本环境的代理"],
    unsupported: ["warn", "代理版本过旧，不报告生效状态"],
    user_mismatch: ["bad", "代理以另一个系统用户运行"],
    unknown: ["idle", "代理状态未知"],
  };

  const SETTINGS_TEXT = {
    this_instance: ["ok", "Claude Code 已接入"],
    missing_token: ["warn", "Claude Code 未接入：缺少本机密钥"],
    taken_over: ["warn", "Claude Code 由另一个程序接管"],
    foreign: ["warn", "Claude Code 指向别处"],
    not_connected: ["idle", "Claude Code 未接入"],
    unknown: ["idle", "Claude Code 设置无法确认"],
  };

  const STAGE_TEXT = {
    dns: "域名解析失败",
    connect: "无法连接到服务商",
    tls: "TLS 握手或证书校验失败",
    proxy: "出口代理不可用",
    http: "服务商返回了错误状态",
    parse: "响应无法解析（不是 Anthropic 兼容接口？）",
    budget: "超出测试预算（10 秒 / 1 MiB）",
  };

  const EGRESS_TEXT = { inherit: "继承", system: "跟随系统", direct: "直连", proxy: "指定" };
  const PROXY_RESULTS = ["applied", "not_running", "superseded", "refused", "timed_out", "foreign", "user_mismatch", "unconfirmed"];

  const revText = (value) => (isNum(value) ? `r${value}` : "未知");

  function proxyLine(state, observed, target) {
    const pieces = {
      applied: `代理已生效（${revText(target)}）`,
      not_running: "代理未运行，启动后生效",
      superseded: `${revText(target)} 已被后续操作取代（代理当前 ${revText(observed)}）`,
      refused: "代理拒绝了这次修改；运行 aitp doctor 查看原因",
      timed_out: `代理 8 秒内没有确认生效（代理当前 ${revText(observed)}）；运行 aitp doctor 查看`,
      foreign: "监听地址上不是本环境的 AITP 代理；运行 aitp doctor 查看",
      user_mismatch: "后台代理以另一个系统用户运行，读不到这里的配置",
      unconfirmed: "无法确认代理是否生效；运行 aitp doctor 查看",
    };
    return pieces[state] || "代理状态未知；运行 aitp doctor 查看";
  }

  const PROXY_SHORT = {
    applied: "已应用",
    not_running: "代理未运行",
    superseded: "已被取代",
    refused: "被代理拒绝",
    timed_out: "未确认生效",
    foreign: "代理不是本环境的",
    user_mismatch: "代理用户不一致",
    unconfirmed: "未确认",
  };

  function stageText(failure) {
    const base = STAGE_TEXT[failure.stage] || "失败（阶段未知）";
    if (failure.stage === "http" && isNum(failure.status)) {
      if (failure.status === 401 || failure.status === 403)
        return `服务商返回 HTTP ${failure.status}：这个接口拒绝了凭证（不代表订阅或账号失效）`;
      if (failure.status >= 300 && failure.status < 400) return `服务商返回 HTTP ${failure.status} 重定向（不跟随）`;
      return `服务商返回 HTTP ${failure.status}`;
    }
    return base;
  }

  // ---------------------------------------------------------------- 渲染（保留焦点）
  function render() {
    if (S.dead || !S.snap) return;
    const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
    normalizeSelection();
    renderStrip();
    renderRail();
    renderMain();
    syncControls();
    if (focused) {
      const again = document.querySelector(`[data-key="${CSS.escape(focused)}"]`);
      if (again && !again.disabled) again.focus();
    }
  }

  /** 侧栏和详情在同一次渲染里使用同一个选中项。 */
  function normalizeSelection() {
    if (S.selected && profileById(S.selected)) return;
    const active = profiles().find((profile) => profile.active);
    S.selected = active ? active.id : profiles()[0] ? profiles()[0].id : null;
  }

  function stripItem(...children) {
    return el("div", { class: "strip-item" }, ...children);
  }

  function renderStrip() {
    const snap = S.snap;
    const strip = clear($("strip"));
    const theme = root.dataset.theme;
    strip.append(el("div", { class: "brand" }, icon("logo"), "AITP"));
    const proxy = snap.proxy;
    const [dotClass, proxyText] = PROXY_STATE[proxy.state] || ["idle", "代理状态未知"];
    strip.append(stripItem(el("span", { class: `dot ${dotClass}` }), proxyText, snap.listen ? mono(snap.listen, "hide-sm") : null));
    strip.append(el("span", { class: "strip-sep" }));
    const pending = proxy.state === "pending";
    const rev = el("div", { class: pending ? "strip-item rev pending" : "strip-item rev", title: "已保存的修订号 → 代理实际在用的修订号" });
    if (pending) rev.append(el("span", { class: "dot busy" }));
    rev.append(
      "已保存 ",
      snap.revision === null ? mono("—") : mono(`r${snap.revision}`),
      el("span", { class: "arrow", text: "→" }),
      "已生效 ",
      proxy.applied_revision === null ? (proxy.state === "not_running" ? mono("—", "applied") : unknown()) : mono(`r${proxy.applied_revision}`, "applied"),
    );
    strip.append(rev);
    strip.append(el("span", { class: "strip-sep" }));
    const activeProfile = snap.saved_active ? profileById(snap.saved_active) : null;
    strip.append(stripItem("当前配置 ", el("strong", { text: snap.saved_active === null ? "无" : activeProfile ? activeProfile.name : snap.saved_active })));
    strip.append(el("span", { class: "strip-sep hide-sm" }));
    const [settingsDot, settingsText] = SETTINGS_TEXT[snap.settings] || ["idle", "Claude Code 状态未知"];
    strip.append(el("div", { class: "strip-item hide-sm" }, el("span", { class: `dot ${settingsDot}` }), settingsText));
    strip.append(el("span", { class: "spacer" }));
    strip.append(
      el("button", { class: "icon-btn", "data-key": "diagnostics", "aria-label": "复制诊断信息", title: "复制诊断信息（已脱敏）", on: { click: copyDiagnostics } }, icon("doc")),
    );
    strip.append(
      el(
        "button",
        {
          class: "icon-btn",
          "data-key": "theme",
          "aria-label": theme === "dark" ? "切换到浅色" : "切换到深色",
          on: {
            click: () => {
              const next = root.dataset.theme === "dark" ? "light" : "dark";
              try {
                localStorage.setItem("aitp-theme", next);
              } catch (_) {
                /* 无法保存主题也没关系 */
              }
              root.dataset.theme = next;
              render();
            },
          },
        },
        icon(theme === "dark" ? "sun" : "moon"),
      ),
    );
  }

  /** 连通状态（只看“测试连接”的结果）。 */
  function healthOf(providerId) {
    const slot = S.net.get(`${providerId}|test`);
    if (!slot || slot.baseline !== S.snap.baseline) return ["idle", "未测试", null];
    if (slot.busy) return ["busy", "测试中", null];
    if (!slot.result) return ["idle", "未知", null];
    if (slot.result.ok === true) return ["ok", "可用", slot.result.millis];
    if (slot.result.ok === false) return ["bad", "异常", null];
    return ["idle", "结果未知", null];
  }

  /** 写按钮：data-write 让写令牌统一控制它。 */
  function writeButton(attrs, ...children) {
    const button = el("button", Object.assign({ "data-write": "1" }, attrs), ...children);
    if (attrs.disabled) button.dataset.blocked = "1";
    return button;
  }

  function renderRail() {
    const rail = clear($("rail"));
    const repair = S.snap.mode === "repair";
    const tabs = el("div", { class: "tabs", role: "tablist" });
    for (const [view, label] of [
      ["profiles", "配置"],
      ["providers", "服务商"],
    ]) {
      tabs.append(
        el("button", {
          class: "tab",
          role: "tab",
          "data-key": `tab:${view}`,
          "aria-selected": String(S.view === view),
          disabled: repair,
          text: label,
          on: {
            click: () => {
              S.view = view;
              render();
            },
          },
        }),
      );
    }
    rail.append(tabs);
    rail.append(
      el(
        "div",
        { class: "rail-head" },
        el("span", { text: S.view === "profiles" ? "配置" : "服务商" }),
        S.view === "providers"
          ? writeButton({ class: "icon-btn", "data-key": "rail-add", "aria-label": "新增服务商", disabled: repair, on: { click: (event) => openProvider(null, "custom", event.currentTarget) } }, icon("plus", "sm"))
          : null,
      ),
    );
    const list = el("ul", { class: "rail-list" });
    rail.append(list);
    if (repair) return;
    if (S.view === "profiles") {
      if (!profiles().length) list.append(el("li", { class: "hint", text: "还没有配置" }));
      for (const profile of profiles()) {
        const provider = providerById(profile.provider_id);
        const [dot, label] = provider ? healthOf(provider.id) : ["idle", "未知"];
        list.append(
          el(
            "li",
            {},
            el(
              "button",
              {
                class: "rail-item",
                "data-key": `profile:${profile.id}`,
                "aria-current": String(profile.id === S.selected),
                on: {
                  click: () => {
                    S.selected = profile.id;
                    render();
                  },
                },
              },
              el("span", { class: S.switching === profile.id ? "dot busy" : `dot ${dot}`, title: label }),
              el("span", {}, el("span", { class: "name", text: profile.name }), el("span", { class: "sub mono", text: provider ? provider.base_url.replace(/^https?:\/\//, "") : "未知服务商" })),
              profile.active ? el("span", { class: "tag", text: "当前" }) : null,
            ),
          ),
        );
      }
    } else {
      if (!providers().length) list.append(el("li", { class: "hint", text: "还没有服务商" }));
      for (const provider of providers()) {
        const [dot, label] = healthOf(provider.id);
        list.append(
          el(
            "li",
            {},
            el(
              "button",
              { class: "rail-item", "data-key": `provider:${provider.id}`, "aria-current": "false", on: { click: (event) => openProvider(provider, null, event.currentTarget) } },
              el("span", { class: `dot ${dot}`, title: label }),
              el("span", {}, el("span", { class: "name", text: provider.name }), el("span", { class: "sub", text: `${provider.template === "official" ? "Claude 官方" : "自定义"} · ${egressText(provider)}` })),
              provider.source === "one_click" ? el("span", { class: "tag", text: "一键" }) : null,
            ),
          ),
        );
      }
    }
  }

  function egressText(provider) {
    const label = EGRESS_TEXT[provider.egress.mode] || "未知";
    return provider.egress.mode === "proxy" && provider.egress.proxy ? `${label} ${provider.egress.proxy.replace(/^http:\/\//, "")}` : label;
  }

  function banner(kind, iconId, ...content) {
    return el("div", { class: `banner ${kind}` }, iconId ? icon(iconId) : null, el("span", { class: "grow" }, ...content));
  }

  /** 写操作结论：绑定目标修订号；快照已不是那个修订，就作为历史显示。 */
  function noticeBanner() {
    const notice = S.notice;
    if (!notice) return null;
    const dismiss = el("button", { class: "btn ghost", "data-key": "notice-close", text: "知道了", on: { click: () => { S.notice = null; render(); } } });
    if (notice.kind === "bad" || !isNum(notice.revision)) return el("div", { class: `banner ${notice.kind}` }, icon("alert"), el("span", { class: "grow", text: notice.text }), dismiss);
    const snap = S.snap;
    if (snap.revision === notice.revision) {
      return el("div", { class: `banner ${notice.kind}` }, icon(notice.kind === "ok" ? "check" : "alert"), el("span", { class: "grow", text: notice.text }), dismiss);
    }
    const active = snap.saved_active ? profileById(snap.saved_active) : null;
    const now = `当前已是 ${revText(snap.revision)}${active ? ` / ${active.name}` : ""}`;
    const history = `${notice.label}的请求：操作时${PROXY_SHORT[notice.proxy] || "结果未知"}（r${notice.revision}）；${now}。`;
    return el("div", { class: "banner info" }, icon("doc"), el("span", { class: "grow", text: history }), dismiss);
  }

  function topBanners() {
    const snap = S.snap;
    const nodes = [];
    if (S.unconfirmed) nodes.push(banner("warn", "alert", "写入已有结果，当前状态未确认（读取最新状态失败；稍后会重试）。"));
    const notice = noticeBanner();
    if (notice) nodes.push(notice);
    if (S.switching) {
      const target = profileById(S.switching);
      nodes.push(el("div", { class: "banner busy" }, el("span", { class: "dot busy" }), el("span", { class: "grow", text: `正在切换到「${target ? target.name : S.switching}」：等待代理确认…` })));
    }
    const proxy = snap.proxy;
    if (proxy.state === "pending" && !S.switching) {
      nodes.push(banner("warn", "alert", "配置已保存为 ", mono(revText(snap.revision)), "，代理当前生效的是 ", proxy.applied_revision === null ? unknown() : mono(`r${proxy.applied_revision}`), "。代理通常几秒内应用；如果一直没有生效，运行 aitp doctor 查看。"));
    }
    if (proxy.state === "refused") nodes.push(banner("bad", "alert", "代理拒绝了已保存的配置；运行 aitp doctor 查看原因。"));
    if (snap.settings !== "this_instance" && snap.mode !== "repair") {
      const text =
        snap.settings === "taken_over"
          ? "Claude Code 由另一个程序接管；AITP 不会抢回它的设置。切换配置不可用。"
          : snap.settings === "unknown"
            ? "无法确认 Claude Code 的设置；切换配置不可用。"
            : "Claude Code 未接入：运行一键命令或 aitp init。接入前不能切换配置。";
      nodes.push(banner("info", "alert", text));
    }
    if (snap.notice) nodes.push(banner("warn", "alert", snap.notice));
    return nodes;
  }

  function renderMain() {
    const main = clear($("main"));
    const snap = S.snap;
    if (snap.mode === "repair") main.append(renderRepair(snap.repair));
    else if (!providers().length) main.append(renderEmpty());
    else if (S.view === "profiles") main.append(renderProfile());
    else main.append(renderProviders());
  }

  function copyButton(text, key) {
    return el(
      "button",
      { class: "icon-btn", "data-key": key, "aria-label": "复制", on: { click: () => copyText(text).then((ok) => toast(ok ? "已复制" : "复制失败，请手动选择文字", ok ? "ok" : "bad")) } },
      icon("copy", "sm"),
    );
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {
      return false;
    }
  }

  function renderRepair(repair) {
    return el(
      "div",
      { class: "page" },
      el(
        "div",
        { class: "repair-card" },
        el("h1", { text: "需要先在终端修复" }),
        el("p", { text: repair.message }),
        ...(isStr(repair.command)
          ? [el("p", { text: "网页不会替你恢复或修改。请在终端运行：" }), el("div", { class: "cmd" }, el("code", { text: repair.command }), copyButton(repair.command, "repair-copy"))]
          : [el("p", { text: "网页不会替你恢复或修改。这个路径无法安全地放进命令里，请手动处理：" }), el("p", { class: "manual", text: repair.manual })]),
        el("p", { text: "修复后，重新运行 aitp ui。" }),
      ),
    );
  }

  function renderEmpty() {
    const command = "aitp provider add --base-url <地址> --api-key-stdin";
    return el(
      "div",
      { class: "page" },
      ...topBanners(),
      el(
        "div",
        { class: "empty" },
        el("h1", { text: "还没有服务商" }),
        el("p", { text: "运行你的服务商提供的一键命令，或点「新增服务商」。也可以在终端手动添加（Key 从标准输入读取，不留在命令行里）：" }),
        el("div", { class: "cmd" }, el("code", {}, el("span", { class: "prompt", text: "$ " }), command), copyButton(command, "empty-copy")),
        el(
          "div",
          { class: "empty-actions" },
          writeButton({ class: "btn primary", "data-key": "empty-add", on: { click: (event) => openProvider(null, "custom", event.currentTarget) } }, icon("plus", "sm"), "新增服务商"),
          writeButton({ class: "btn", "data-key": "empty-official", on: { click: (event) => openProvider(null, "official", event.currentTarget) } }, "添加 Claude 官方订阅"),
        ),
        el(
          "ol",
          { class: "steps" },
          el("li", {}, el("span", { class: "n", text: "1" }), "添加服务商：地址、Key、出口代理。AITP 会为它建一条同名配置。"),
          el("li", {}, el("span", { class: "n", text: "2" }), "Claude Code 接入后（一键命令或 aitp init），在这里切换配置。"),
          el("li", {}, el("span", { class: "n", text: "3" }), "切换不需要重启 Claude Code，从下一个请求开始生效。"),
        ),
      ),
    );
  }

  function renderProfile() {
    const profile = profileById(S.selected);
    const page = el("div", { class: "page" }, ...topBanners());
    if (!profile) {
      page.append(el("p", { class: "hint", text: "还没有配置。" }));
      return page;
    }
    const provider = providerById(profile.provider_id);
    const proxy = S.snap.proxy;
    // “按下表转发”只在代理确实应用了这个配置时才说。
    const applied = proxy.state === "applied" && proxy.applied_profile === profile.id;
    const connected = S.snap.settings === "this_instance";
    let headline;
    if (applied) headline = "当前配置，代理已生效。Claude Code 的每个请求按下表转发。";
    else if (profile.active) headline = "已选中，代理未确认生效。";
    else headline = "切换后，Claude Code 的请求从下一个请求开始按下表转发。";
    page.append(
      el(
        "div",
        { class: "page-head" },
        el("div", {}, el("h1", { text: profile.name }), el("p", { text: headline })),
        el(
          "div",
          { class: "actions" },
          provider ? writeButton({ class: "btn ghost", "data-key": `edit-from-profile:${provider.id}`, on: { click: (event) => openProvider(provider, null, event.currentTarget) } }, icon("edit", "sm"), "编辑服务商") : null,
          profile.active
            ? el("button", { class: "btn", disabled: true }, icon("check", "sm"), applied ? "正在使用" : proxy.state === "not_running" ? "已选中（代理未运行）" : "已选中，代理未确认")
            : writeButton(
                {
                  class: "btn primary",
                  id: "switch-btn",
                  "data-key": `switch:${profile.id}`,
                  disabled: Boolean(S.switching) || !connected,
                  title: connected ? "" : "Claude Code 未接入，不能切换",
                  on: { click: (event) => openSwitch(profile, event.currentTarget) },
                },
                icon("switch", "sm"),
                S.switching === profile.id ? "切换中…" : "切换到此配置",
              ),
        ),
      ),
    );
    const [dot, label, millis] = provider ? healthOf(provider.id) : ["idle", "未知", null];
    const [proxyDot] = PROXY_STATE[proxy.state] || ["idle"];
    page.append(
      el(
        "section",
        { class: "route", "aria-label": "转发路线" },
        el(
          "div",
          { class: "route-path" },
          el("span", { class: "node" }, icon("term", "sm"), "Claude Code"),
          el("span", { class: applied ? "wire live" : "wire" }),
          el("span", { class: "node" }, el("span", { class: `dot ${proxyDot}` }), "AITP ", S.snap.listen ? mono(S.snap.listen, "muted") : unknown()),
          el("span", { class: applied ? "wire live" : "wire" }),
          el("span", { class: "node" }, el("span", { class: `dot ${dot}` }), provider ? provider.name : "未知服务商", " ", provider ? mono(provider.base_url.replace(/^https?:\/\//, ""), "muted") : null),
        ),
        el(
          "table",
          { class: "tiers" },
          el("thead", {}, el("tr", {}, el("th", { text: "档位" }), el("th", { text: "服务商 · 模型" }), el("th", { class: "num", text: "连通（本次会话）" }))),
          el(
            "tbody",
            {},
            el(
              "tr",
              {},
              el("td", { class: "tier-name", text: "全部" }),
              el("td", {}, el("div", { class: "trace" }, el("span", { class: "lead", "aria-hidden": "true" }), el("span", { class: "prov", text: provider ? provider.name : "未知服务商" }), el("span", { class: "sep", text: "·" }), el("span", { class: "chip", text: "原样发送（Claude Code 选择的模型）" }))),
              el("td", { class: "num" }, el("span", { class: "state" }, el("span", { class: `dot ${dot}` }), label, millis ? mono(` ${millis} ms`) : null)),
            ),
          ),
        ),
      ),
    );
    page.append(el("p", { class: "hint mt", text: "模型映射在后续版本提供；现在所有请求按 Claude Code 选择的模型原样发送。" }));
    return page;
  }

  function renderProviders() {
    const page = el("div", { class: "page" }, ...topBanners());
    page.append(
      el(
        "div",
        { class: "page-head" },
        el("div", {}, el("h1", { text: "服务商" }), el("p", { text: "一个服务商对应一个账号或一个 Key。凭证保存在本机，不会再显示完整内容。" })),
        el("div", { class: "actions" }, writeButton({ class: "btn primary", "data-key": "providers-add", on: { click: (event) => openProvider(null, "custom", event.currentTarget) } }, icon("plus", "sm"), "新增服务商")),
      ),
    );
    const body = el("tbody");
    for (const provider of providers()) {
      const [dot, label, millis] = healthOf(provider.id);
      body.append(
        el(
          "tr",
          {},
          el(
            "td",
            {},
            el("span", { class: "prov-name", text: provider.name }),
            provider.source === "one_click" ? [" ", el("span", { class: "chip accent", text: "一键配置" })] : null,
            provider.active ? [" ", el("span", { class: "chip ok", text: "当前" })] : null,
            el("span", { class: "prov-url mono", text: provider.base_url }),
          ),
          el("td", { text: provider.template === "official" ? "Claude 官方" : "自定义" }),
          el("td", { text: provider.protocol === "anthropic" ? "Anthropic" : provider.protocol || "未知" }),
          el("td", { class: "mono", text: provider.credential }),
          el("td", { text: egressText(provider) }),
          el("td", {}, el("span", { class: "state" }, el("span", { class: `dot ${dot}` }), label, millis ? mono(` ${millis} ms`) : null)),
          el(
            "td",
            {},
            el(
              "div",
              { class: "row-actions" },
              writeButton({ class: "icon-btn", "data-key": `test:${provider.id}`, "aria-label": `测试连接 ${provider.name}`, title: "测试连接", on: { click: () => tableTest(provider) } }, icon("test", "sm")),
              writeButton({ class: "icon-btn", "data-key": `edit:${provider.id}`, "aria-label": `编辑 ${provider.name}`, title: "编辑", on: { click: (event) => openProvider(provider, null, event.currentTarget) } }, icon("edit", "sm")),
            ),
          ),
        ),
      );
    }
    page.append(
      el(
        "div",
        { class: "table-wrap" },
        el(
          "table",
          { class: "data" },
          el("thead", {}, el("tr", {}, el("th", { text: "名称" }), el("th", { text: "类型" }), el("th", { text: "协议" }), el("th", { text: "凭证" }), el("th", { text: "出口" }), el("th", { text: "连通（本次会话）" }), el("th", {}, el("span", { class: "sr", text: "操作" })))),
          body,
        ),
      ),
    );
    page.append(el("p", { class: "hint mt", text: "用一键命令添加的服务商标记为「一键配置」；再次运行同一网站的命令只会更新它的 Key。测试按本次 aitp ui 的环境进行，可能与后台代理的出口不同。" }));
    return page;
  }

  // ---------------------------------------------------------------- 写操作
  /** 写响应的形状；不完整就是“结果未知”。 */
  function validWrite(data) {
    return (
      data &&
      data.ok === true &&
      (data.disk === "committed" || data.disk === "already_selected") &&
      data.target &&
      isStr(data.target.store_id) &&
      isNum(data.target.revision) &&
      PROXY_RESULTS.includes(data.proxy) &&
      has(data, "observed_revision") &&
      numOrNull(data.observed_revision)
    );
  }

  /**
   * 写操作：调用者已持有写令牌。POST 之后（成功、失败或结果未知）都重新读取快照；
   * 读取失败就进入“写入已有结果，当前状态未确认”。返回 {result, confirmed}。
   */
  async function postWrite(path, body) {
    let result;
    try {
      result = await call("POST", path, body, { write: true });
    } catch (error) {
      if (error instanceof Dead) return null;
      throw error;
    }
    // 从现在起发出的快照才能确认这次写入。
    S.writeReturnedSeq = S.seq;
    await refresh();
    if (S.dead) return null;
    // 期间已经采用了一份更新的快照也算确认（writeReturnedSeq 已清空）。
    const confirmed = S.writeReturnedSeq === null;
    if (!confirmed && !S.unconfirmed) {
      S.unconfirmed = true;
      render();
    }
    return { result, confirmed };
  }

  /** 把写结果变成绑定目标修订号的结论。 */
  function noticeFor(label, result) {
    const data = result.data;
    if (result.status === 200 && validWrite(data)) {
      const good = data.proxy === "applied" || data.proxy === "not_running";
      return {
        kind: good ? "ok" : "warn",
        label,
        revision: data.target.revision,
        proxy: data.proxy,
        // 写操作结束那一刻的观察，明确标为“操作时”；现在的状态看顶部状态栏。
        text: `${label}：${data.disk === "already_selected" ? "已是当前选择" : "已保存"}（r${data.target.revision}）；操作时：${proxyLine(data.proxy, data.observed_revision, data.target.revision)}。现在的状态见顶部状态栏。`,
      };
    }
    if (result.status === 200) return { kind: "bad", label, revision: null, unknown: true, text: `${label}：结果未知（响应不完整）；写入可能已有结果，以页面上的当前状态为准。` };
    return { kind: "bad", label, revision: null, text: `${label}：${errorText(result)}` };
  }

  function errorText(result) {
    const data = result.data || {};
    if (data.error === "repair" && data.repair && isStr(data.repair.message)) return isStr(data.repair.command) ? `${data.repair.message}；在终端运行：${data.repair.command}` : `${data.repair.message}；手动处理：${data.repair.manual}`;
    if (isStr(data.message)) return data.message;
    if (result.status === 500) return "本次修改的结果未知；页面已重新读取状态。";
    return `请求失败（HTTP ${result.status}）`;
  }

  function openSwitch(profile, trigger) {
    if (S.switching || writeHeld() || S.dead || S.snap.mode === "repair") return;
    const current = profiles().find((item) => item.active);
    const from = current ? providerById(current.provider_id) : null;
    const to = providerById(profile.provider_id);
    const node = clear($("dlg-switch"));
    const baseline = S.snap.baseline;
    const toName = to ? to.name : "新服务商";
    const confirmButton = el("button", { class: "btn primary", value: "ok", autofocus: true }, icon("switch", "sm"), "切换");
    node.append(
      el(
        "form",
        { method: "dialog" },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-switch-title", text: `切换到「${profile.name}」` }), el("p", { text: "正在运行的 Claude Code 不需要重启，从下一个请求开始生效。" })),
        el(
          "div",
          { class: "dlg-body" },
          el("div", { class: "diff" }, el("span", { class: "k", text: "全部" }), el("span", {}, el("span", { class: "from", text: from ? `${from.name} · 原样` : "无" }), el("br"), el("span", { class: "to", text: `${toName} · 原样` }))),
          el(
            "ul",
            { class: "consequences" },
            el("li", {}, icon("alert", "sm"), el("span", { text: `当前会话已有的对话历史，会随下一个请求发给「${toName}」。` })),
            el("li", {}, icon("alert", "sm"), el("span", { text: "新服务商没有这段对话的缓存，prompt 缓存会重新建立，费用可能更高。" })),
            el("li", {}, icon("alert", "sm"), el("span", { text: "正在输出的回答会继续由原服务商完成。" })),
          ),
        ),
        el("div", { class: "dlg-foot" }, el("span"), el("div", { class: "right" }, el("button", { class: "btn ghost", value: "cancel", text: "取消" }), confirmButton)),
      ),
    );
    const dialog = {
      sync() {
        confirmButton.disabled = writeHeld() || S.dead;
      },
      onSnapshot() {},
      close() {
        if (node.open) node.close();
      },
    };
    S.dialogs.add(dialog);
    node.onclose = () => {
      S.dialogs.delete(dialog);
      const confirmed = node.returnValue === "ok";
      node.returnValue = "";
      clear(node);
      restoreFocus(trigger);
      if (confirmed && !S.dead) doSwitch(profile, baseline);
    };
    node.returnValue = "";
    dialog.sync();
    node.showModal();
  }

  async function doSwitch(profile, baseline) {
    if (S.snap.mode === "repair") return;
    const token = takeWrite();
    if (!token) return;
    S.switching = profile.id;
    S.notice = null;
    render();
    const done = await postWrite(`/api/profiles/${profile.id}/use`, { baseline });
    S.switching = null;
    releaseWrite(token);
    if (!done) return;
    S.notice = noticeFor(`切换到「${profile.name}」`, done.result);
    render();
  }

  function restoreFocus(trigger) {
    if (!trigger || S.dead) return;
    const key = trigger.dataset ? trigger.dataset.key : null;
    const target = key ? document.querySelector(`[data-key="${CSS.escape(key)}"]`) : null;
    if (target && !target.disabled) target.focus();
  }

  // ---------------------------------------------------------------- 测试与模型
  /** 网络动作的响应形状。 */
  function readNetwork(action, result) {
    const data = result.data;
    if (result.status !== 200 || !data || !isBool(data.ok)) return { ok: null, error: errorText(result) };
    if (data.ok === false) return isStr(data.stage) ? { ok: false, failure: { stage: data.stage, status: isNum(data.status) ? data.status : null } } : { ok: null, error: "结果未知（响应不完整）" };
    // 成功的形状按动作逐项校验；不完整就是“结果未知”，从不算“可用”。
    const unknownResult = { ok: null, error: "结果未知（响应不完整）" };
    if (data.action !== action || !isNum(data.millis) && action === "test") return unknownResult;
    if (action === "models") {
      if (!Array.isArray(data.models) || !data.models.every(isStr) || !isBool(data.truncated)) return unknownResult;
      return { ok: true, models: data.models, truncated: data.truncated };
    }
    if (data.via === "models") return isNum(data.count) ? { ok: true, via: "models", count: data.count, millis: data.millis } : unknownResult;
    if (data.via === "count_tokens") return { ok: true, via: "count_tokens", count: null, millis: data.millis };
    return unknownResult;
  }

  /**
   * 测试或拉取模型。只有槽位里最后一次请求、且基线和写代次都没变时，结果才会被采用；
   * 否则回调什么都不做。返回采用的结果或 null。
   */
  async function runNetwork(provider, action) {
    if (S.dead || writeHeld() || S.snap.mode === "repair") return null;
    const key = `${provider.id}|${action}`;
    const baseline = S.snap.baseline;
    const gen = S.writeCounter;
    const seq = ++S.netSeq;
    S.net.set(key, { seq, baseline, gen, busy: true, result: null });
    render();
    let result;
    try {
      result = await call("POST", `/api/providers/${provider.id}/${action}`, { baseline });
    } catch (error) {
      if (error instanceof Dead) return null;
      throw error;
    }
    const slot = S.net.get(key);
    if (!slot || slot.seq !== seq || S.dead) return null;
    if (!S.snap || S.snap.baseline !== baseline || S.writeCounter !== gen) {
      S.net.delete(key);
      render();
      return null;
    }
    slot.busy = false;
    slot.result = readNetwork(action, result);
    render();
    return { seq, result: slot.result };
  }

  /** plain_http_remote 未知时不发请求；是明文远程地址时先确认。 */
  function confirmPlain(provider, action) {
    if (provider.plain_http_remote !== true && provider.plain_http_remote !== false) {
      toast("无法确认这个地址是否为明文 HTTP；没有发出请求", "bad");
      return false;
    }
    return !provider.plain_http_remote || confirm(`「${provider.name}」使用明文 HTTP 连接非本机地址，凭证会以明文发出。仍要${action === "test" ? "测试" : "拉取"}吗？`);
  }

  async function tableTest(provider) {
    if (!confirmPlain(provider, "test")) return;
    const done = await runNetwork(provider, "test");
    if (!done) return;
    const r = done.result;
    if (r.ok === true) toast(`「${provider.name}」连接正常`, "ok");
    else toast(`「${provider.name}」测试失败：${r.failure ? stageText(r.failure) : r.error}`, "bad");
  }

  // ---------------------------------------------------------------- 服务商对话框
  function radio(name, value, label, checked, disabled, extra) {
    return el("label", { class: "radio" }, el("input", { type: "radio", name, value, checked, disabled }), label, extra ? el("span", { class: "soon", text: extra }) : null);
  }

  /** 对话框里与服务商数据对应的字段（用来判断用户改过哪些）。 */
  const dtoFields = (provider) => ({
    name: provider.name,
    url: provider.base_url,
    auth: provider.auth,
    mode: provider.egress.mode,
    keepProxy: provider.egress.mode === "proxy" && Boolean(provider.egress.proxy),
  });

  const originOf = (url) => {
    try {
      return new URL(url).origin;
    } catch (_) {
      return null;
    }
  };

  /**
   * 新增/编辑服务商。对话框持有自己的基线；409 后由用户确认“按最新数据继续”，
   * 对话框按最新的服务商数据重画，保留用户的草稿，并列出变化。
   */
  function openProvider(provider, kind, trigger) {
    if (writeHeld() || S.dead || S.snap.mode === "repair") return;
    const node = clear($("dlg-provider"));
    const editing = Boolean(provider);
    const providerId = editing ? provider.id : null;
    let current = provider; // 对话框当前依据的服务商数据
    let baseline = S.snap.baseline;
    let template = editing ? provider.template : kind === "official" ? "official" : "custom";
    let changes = []; // 409 后与旧数据相比的变化
    let requireKey = false;
    let instance = 0; // 每次重画一个新编号，旧回调据此作废
    let saving = 0; // 正在保存的写令牌
    let stale = false;
    let secrets = [];
    const dialog = {
      sync: () => {},
      onSnapshot: () => {},
      close() {
        if (node.open) node.close();
      },
    };
    S.dialogs.add(dialog);
    node.onclose = () => {
      clearSecrets(secrets);
      secrets = [];
      instance += 1;
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };

    const draw = (draft) => {
      clearSecrets(secrets);
      clear(node);
      const my = ++instance;
      const official = template === "official";
      const oneClick = editing && current.source === "one_click";
      const errorBox = el("div", { class: "form-error", role: "alert", hidden: true });
      const showError = (text, action) => {
        clear(errorBox);
        errorBox.append(icon("alert", "sm"), el("span", { text }), action || null);
        errorBox.hidden = false;
      };
      const name = el("input", { class: "input", id: "f-name", value: draft ? draft.name : editing ? current.name : "", placeholder: official ? "例如：官方 · 工作 Max" : "例如：我的中转站", maxlength: "64", autocomplete: "off" });
      const url = el("input", { class: "input mono", id: "f-url", value: official ? "https://api.anthropic.com" : draft ? draft.url : editing ? current.base_url : "", placeholder: "https://example.com/api", disabled: official || oneClick, autocomplete: "off", spellcheck: "false" });
      const credential = el("input", { class: "input mono", id: "f-cred", type: "password", autocomplete: "off", spellcheck: "false", placeholder: editing ? `已保存 ${current.credential}；留空表示不修改` : official ? "sk-ant-oat01-…" : "sk-…" });
      const proxyInput = el("input", { class: "input mono", id: "f-proxy", type: "password", "aria-label": "代理地址（可能含账号和密码）", placeholder: "http://127.0.0.1:7890", autocomplete: "off", spellcheck: "false" });
      if (draft) {
        credential.value = draft.credential;
        proxyInput.value = draft.proxy;
        draft.credential = "";
        draft.proxy = "";
      }
      secrets = [credential, proxyInput];
      const egressMode = draft ? draft.mode : editing ? current.egress.mode : official ? "proxy" : "inherit";
      const egressRadios = el(
        "div",
        { class: "radios", id: "egress" },
        ...[
          ["inherit", "继承"],
          ["system", "跟随系统"],
          ["proxy", "指定地址"],
          ["direct", "直连"],
        ].map(([value, label]) => radio("egress", value, label, value === egressMode, oneClick)),
      );
      const egressExtra = el("div", { class: "egress-extra" });
      const hasSavedProxy = editing && current.egress.mode === "proxy" && Boolean(current.egress.proxy);
      const keepProxy = el("input", { type: "checkbox", id: "f-keep-proxy", checked: draft ? draft.keepProxy && hasSavedProxy : hasSavedProxy });
      const syncEgress = () => {
        clear(egressExtra);
        const checked = node.querySelector('input[name="egress"]:checked');
        const value = checked ? checked.value : "inherit";
        if (value === "proxy") {
          if (hasSavedProxy) {
            egressExtra.append(el("label", { class: "check" }, keepProxy, "保留已保存的代理 ", mono(current.egress.proxy)));
            proxyInput.disabled = keepProxy.checked || oneClick;
            keepProxy.disabled = oneClick;
          }
          egressExtra.append(proxyInput);
          if (official) egressExtra.append(el("span", { class: "hint", text: "访问 api.anthropic.com 通常需要代理；也可以改成“跟随系统”或“直连”。" }));
        } else {
          // 隐藏的代理输入也清空。
          proxyInput.value = "";
          if (value === "inherit") egressExtra.append(el("span", { class: "hint", text: "使用 aitp upstream-proxy 的全局设置。" }));
        }
      };
      keepProxy.addEventListener("change", syncEgress);
      for (const input of egressRadios.querySelectorAll("input")) input.addEventListener("change", syncEgress);
      const authMode = draft ? draft.auth : editing ? current.auth : "bearer";
      const testSlot = el("div", { class: "test-results" });
      const modelSlot = el("div", { class: "test-results" });
      const saveButton = el("button", { class: "btn primary", type: "submit", text: "保存" });
      const testButton = editing ? el("button", { type: "button", class: "btn", id: "btn-test" }, icon("test", "sm"), "测试连接") : null;
      const modelsButton = editing ? el("button", { type: "button", class: "btn ghost", id: "btn-models" }, icon("refresh", "sm"), "拉取模型列表") : null;
      const deleteButton = editing && !current.active ? el("button", { type: "button", class: "btn ghost danger", id: "btn-delete" }, icon("trash", "sm"), "删除") : null;
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true });
      const where = () => el("div", { class: "detail", text: "按本次 aitp ui 的环境测试，可能与后台代理的出口不同。" });
      const busy = { test: false, models: false };

      // 按钮状态只在这里算：写令牌、过期、保存中、各自的进行中状态。
      // 换模板：目的地和凭证都重置（不把为一个目的地输入的 Key 带到另一个）。
      // 写入进行中或写入结果尚未确认时不能换（对话框实例不能在写入途中改变）。
      const writePending = () => writeHeld() || S.writeReturnedSeq !== null;
      const switchTemplate = (next) => {
        if (editing || my !== instance || next === template || writePending() || saving !== 0 || S.dead) return;
        const kept = readDraft();
        kept.url = "";
        kept.credential = "";
        kept.proxy = "";
        template = next;
        draw(kept);
      };

      dialog.sync = () => {
        if (my !== instance) return;
        for (const seg of node.querySelectorAll(".seg")) if (!editing) seg.disabled = writePending() || S.dead || saving !== 0;
        // “按最新数据继续”与换模板同一条件：写入进行中或等待确认（saving = -1）时不能按。
        for (const adopt of node.querySelectorAll("[data-adopt]")) adopt.disabled = writePending() || S.dead || saving !== 0;
        const blocked = writeHeld() || S.dead || stale || saving !== 0;
        saveButton.disabled = writeHeld() || S.dead || saving !== 0;
        if (testButton) testButton.disabled = blocked || busy.test;
        if (modelsButton) modelsButton.disabled = blocked || busy.models;
        if (deleteButton) deleteButton.disabled = blocked;
      };
      const adoptButton = () =>
        el("button", {
          type: "button",
          class: "btn ghost",
          text: "按最新数据继续",
          "data-adopt": "1",
          disabled: writePending() || S.dead || saving !== 0,
          on: {
            click: () => {
              // 写入未确认时按下会换掉对话框实例，等待确认的回调就再也关不掉它。
              if (my !== instance || !S.snap || S.dead || writePending() || saving !== 0) return;
              if (S.snap.mode === "repair") return;
              const latest = editing ? providerById(providerId) : null;
              if (editing && !latest) {
                showError("这个服务商已被删除；关闭对话框。");
                return;
              }
              const kept = readDraft();
              if (editing) {
                const before = current;
                // 用户没改过的字段跟随最新数据；改过的才保留。
                const shown = dtoFields(before);
                const fresh = dtoFields(latest);
                for (const field of ["name", "url", "auth"]) if (kept[field] === shown[field]) kept[field] = fresh[field];
                // 出口（方式、保留代理、新代理）是一组：改过任何一项就整组保留，否则整组跟随最新数据。
                const egressEdited = kept.mode !== shown.mode || (kept.mode === "proxy" && (kept.keepProxy !== shown.keepProxy || kept.proxy !== ""));
                if (!egressEdited) {
                  kept.mode = fresh.mode;
                  kept.keepProxy = fresh.keepProxy;
                  kept.proxy = "";
                } else if (kept.keepProxy && before.egress.proxy !== latest.egress.proxy) {
                  // “保留已保存的代理”是对旧代理的选择，不沿用到另一个代理。
                  kept.keepProxy = false;
                }
                changes = [];
                if (before.base_url !== latest.base_url) changes.push(`地址：${before.base_url} → ${latest.base_url}`);
                if (before.auth !== latest.auth) changes.push(`认证方式：${before.auth} → ${latest.auth}`);
                if (before.egress.mode !== latest.egress.mode || before.egress.proxy !== latest.egress.proxy)
                  changes.push(`出口：${egressText(before)} → ${egressText(latest)}`);
                if (before.name !== latest.name) changes.push(`名称：${before.name} → ${latest.name}`);
                // 与服务端规则一致：目的地（origin）或认证方式变了，Key 必须重新填写。
                const destinationChanged = originOf(before.base_url) !== originOf(latest.base_url) || before.auth !== latest.auth;
                requireKey = requireKey || destinationChanged;
                // 为旧目的地输入的 Key 不带到新目的地：清空，必须重新输入。
                if (destinationChanged) kept.credential = "";
                current = latest;
              }
              baseline = S.snap.baseline;
              stale = false;
              draw(kept);
            },
          },
        });

      dialog.onSnapshot = (snap) => {
        if (my !== instance || !node.open) return;
        stale = snap.baseline !== baseline;
        clear(staleBox);
        staleBox.hidden = !stale;
        if (stale) {
          staleBox.append(icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；保存会被拒绝。核对后可按最新数据继续。" }), adoptButton());
          clear(testSlot);
          clear(modelSlot);
        }
        dialog.sync();
      };

      const readDraft = () => {
        const egressChecked = node.querySelector('input[name="egress"]:checked');
        const authChecked = node.querySelector('input[name="auth"]:checked');
        return {
          mode: egressChecked ? egressChecked.value : "inherit",
          name: name.value.trim(),
          url: url.value.trim(),
          auth: authChecked ? authChecked.value : "bearer",
          credential: credential.value,
          proxy: proxyInput.value.trim(),
          keepProxy: Boolean(hasSavedProxy && keepProxy.checked),
        };
      };

      const body = el(
        "div",
        { class: "dlg-body" },
        changes.length
          ? el("div", { class: "banner warn" }, icon("alert"), el("div", { class: "grow" }, el("div", { text: "这个服务商已被其他操作修改（以下为最新数据）：" }), ...changes.map((line) => el("div", { class: "mono", text: line })), requireKey ? el("div", { text: "地址或认证方式已改变：请重新填写 Key。" }) : null))
          : null,
        el(
          "div",
          { class: "field" },
          el("span", { class: "label", text: "模板" }),
          el(
            "div",
            { class: "segmented", role: "radiogroup" },
            el("button", { type: "button", class: "seg", id: "f-seg-official", role: "radio", "aria-checked": String(official), disabled: editing && !official, on: { click: () => switchTemplate("official") } }, el("strong", { text: "Claude 官方" }), el("span", { text: "用 setup-token 使用订阅" })),
            el("button", { type: "button", class: "seg", id: "f-seg-custom", role: "radio", "aria-checked": String(!official), disabled: editing && official, on: { click: () => switchTemplate("custom") } }, el("strong", { text: "自定义" }), el("span", { text: "中转站或兼容接口" })),
          ),
        ),
        official
          ? null
          : el("div", { class: "field" }, el("span", { class: "label", text: "协议" }), el("div", { class: "radios" }, radio("proto", "anthropic", "Anthropic", true, false), radio("proto", "responses", "OpenAI Responses", false, true, "即将支持"), radio("proto", "gemini", "Gemini", false, true, "即将支持"))),
        el("div", { class: "two" }, el("div", { class: "field" }, el("label", { for: "f-name", text: "名称" }), name), el("div", { class: "field" }, el("label", { for: "f-url", text: "地址" }), url)),
        official ? null : el("p", { class: "hint", text: oneClick ? "一键配置的服务商地址固定；其他地址请新增服务商。" : "填服务商文档里 Anthropic 兼容接口的地址，不要带 /v1/messages。" }),
        editing && current.plain_http_remote === true ? el("p", { class: "hint", text: `注意：${current.base_url} 是明文 HTTP 的非本机地址，测试时凭证会以明文发出。` }) : null,
        el(
          "div",
          { class: "two" },
          el(
            "div",
            { class: "field" },
            el("label", { for: "f-cred" }, official ? "setup-token" : "API Key", editing && !requireKey ? null : el("span", { class: "req", text: " *" })),
            credential,
            official ? el("span", { class: "hint", text: "在终端运行 claude setup-token 获取。" }) : null,
            editing ? el("span", { class: "hint", text: "改了地址的域名/端口或认证方式时必须重新填写。" }) : null,
          ),
          official
            ? el("div", { class: "field" }, el("span", { class: "label", text: "认证方式" }), el("input", { class: "input", value: "Authorization: Bearer", disabled: true }))
            : el("div", { class: "field" }, el("span", { class: "label", text: "认证方式" }), el("div", { class: "radios", id: "auth" }, radio("auth", "bearer", "Bearer", authMode !== "x-api-key", oneClick), radio("auth", "x-api-key", "x-api-key", authMode === "x-api-key", oneClick))),
        ),
        el("div", { class: "field" }, el("span", { class: "label", text: oneClick ? "出口（一键配置固定）" : "出口" }), egressRadios, egressExtra),
        testSlot,
        modelSlot,
        staleBox,
        errorBox,
      );

      const footLeft = editing ? el("div", { class: "row-gap" }, testButton, modelsButton, deleteButton) : el("span", { class: "hint", text: "保存后可以测试连接。" });
      const form = el(
        "form",
        { method: "dialog", novalidate: true, on: { submit: (event) => { event.preventDefault(); save(); } } },
        el(
          "div",
          { class: "dlg-head" },
          el("h3", { id: "dlg-provider-title", text: editing ? `编辑「${current.name}」` : "新增服务商" }),
          el("p", { text: oneClick ? "由一键命令添加。再次运行同一网站的命令只会更新这里的 Key。" : editing ? "凭证只保存在本机，保存后不会再显示完整内容。" : "保存后会建一条同名配置；不会自动切换，也不会修改 Claude Code 的设置。" }),
        ),
        body,
        el("div", { class: "dlg-foot" }, footLeft, el("div", { class: "right" }, el("button", { type: "button", class: "btn ghost", text: "取消", on: { click: () => dialog.close() } }), saveButton)),
      );
      node.append(form);
      syncEgress();

      const network = async (action) => {
        if (my !== instance || S.snap.baseline !== baseline) return;
        if (!confirmPlain(current, action)) return;
        const slotNode = action === "test" ? testSlot : modelSlot;
        busy[action] = true;
        dialog.sync();
        clear(slotNode);
        slotNode.append(el("div", { class: "test-result" }, el("span", { class: "dot busy" }), el("span", { text: action === "test" ? "正在测试…" : "正在拉取模型列表…" })));
        const done = await runNetwork(current, action);
        if (my !== instance) return; // 对话框已重画或关闭：什么都不做
        busy[action] = false;
        dialog.sync();
        if (!done) {
          clear(slotNode);
          return;
        }
        clear(slotNode);
        const r = done.result;
        if (r.ok !== true) {
          slotNode.append(el("div", { class: "test-result bad" }, icon("x", "sm"), el("div", {}, el("div", { text: r.failure ? stageText(r.failure) : r.error }), where())));
          return;
        }
        if (action === "models") {
          const count = `拉到 ${r.models.length} 个模型${r.truncated === true ? "（已截断）" : r.truncated === null ? "（是否截断未知）" : ""}`;
          slotNode.append(el("div", { class: "test-result ok" }, icon("check", "sm"), el("div", {}, el("div", { text: count }), r.models.length ? el("ul", { class: "model-list" }, ...r.models.map((id) => el("li", { text: id }))) : null, where())));
          return;
        }
        const via = r.via === "count_tokens" ? "count_tokens 正常（模型列表接口不可用）" : r.via === "models" ? `模型列表正常（${r.count === null ? "数量未知" : `${r.count} 个`}）` : "通过方式未知";
        slotNode.append(el("div", { class: "test-result ok" }, icon("check", "sm"), el("div", {}, el("div", { text: `连接正常 · ${via}${r.millis ? ` · ${r.millis} ms` : ""}` }), where())));
      };
      if (testButton) testButton.addEventListener("click", () => network("test"));
      if (modelsButton) modelsButton.addEventListener("click", () => network("models"));
      if (deleteButton)
        deleteButton.addEventListener("click", async () => {
          if (my !== instance || S.snap.mode === "repair") return;
          if (!confirm(`删除「${current.name}」？使用它的配置也会一起删除。`)) return;
          const token = takeWrite();
          if (!token) return;
          saving = token;
          dialog.sync();
          const done = await postWrite(`/api/providers/${current.id}/delete`, { baseline });
          saving = 0;
          releaseWrite(token);
          if (!done || my !== instance) return;
          finish(done, `删除「${current.name}」`);
        });

      /** 写完成：成功且快照有效就关闭对话框；快照未确认就保持打开、锁住，等有效快照。 */
      const finish = (done, label) => {
        const result = done.result;
        const ok = result.status === 200 && validWrite(result.data);
        if (ok && !done.confirmed) {
          showError("已提交；读取最新状态失败，正在等待确认…");
          saving = -1;
          dialog.sync();
          S.afterValidSnapshot.push(() => {
            if (my !== instance) return;
            saving = 0;
            S.notice = noticeFor(label, result);
            dialog.close();
            render();
          });
          return;
        }
        if (ok) {
          S.notice = noticeFor(label, result);
          dialog.close();
          render();
          return;
        }
        dialog.sync();
        if (result.status === 200) {
          // 200 但响应不完整：写入可能已有结果（与切换相同）；是否已确认由顶部横幅说明。
          S.notice = noticeFor(label, result);
          render();
          showError("结果未知（响应不完整）：写入可能已有结果。请先核对页面上的当前状态，再决定是否重试。");
          return;
        }
        // 未提交：输入保留在这个对话框里，从不自动重试；基线冲突由用户确认后按最新数据再提交。
        const conflict = result.data && result.data.error === "baseline";
        showError(errorText(result), conflict ? adoptButton() : null);
      };

      async function save() {
        if (my !== instance) return;
        errorBox.hidden = true;
        if (S.dead || S.snap.mode === "repair") return;
        if (stale) {
          showError("数据已被其他操作改变；先按最新数据继续。", adoptButton());
          return;
        }
        // 本次提交的快照：第一个 await 之前读完所有输入。
        const draft = Object.assign(readDraft(), { baseline, template });
        const path = editing ? `/api/providers/${current.id}/edit` : "/api/providers";
        if (!editing && !draft.credential) {
          showError(official ? "请填写 setup-token" : "请填写 API Key");
          return;
        }
        if (editing && requireKey && !draft.credential) {
          showError("地址或认证方式已改变：请重新填写 Key。");
          return;
        }
        if (draft.mode === "proxy" && !draft.keepProxy && !oneClick && !draft.proxy) {
          showError("请填写代理地址，或选择其他出口");
          return;
        }
        const token = takeWrite();
        if (!token) return;
        saving = token;
        dialog.sync();
        const payload = { baseline: draft.baseline };
        try {
          if (!editing) {
            payload.template = draft.template;
            if (draft.name) payload.name = draft.name;
            if (!official) {
              payload.base_url = draft.url;
              payload.auth = draft.auth;
            }
            payload.credential = await seal(path, draft.baseline, draft.credential);
            payload.egress = draft.mode === "proxy" ? { mode: "proxy", proxy: await seal(path, draft.baseline, draft.proxy) } : { mode: draft.mode };
          } else {
            if (draft.name !== current.name) payload.name = draft.name;
            if (!official && !oneClick) {
              if (draft.url !== current.base_url) payload.base_url = draft.url;
              if (draft.auth !== current.auth) payload.auth = draft.auth;
            }
            payload.credential = draft.credential ? await seal(path, draft.baseline, draft.credential) : null;
            if (!oneClick) {
              if (draft.mode === "proxy") {
                if (draft.keepProxy) {
                  if (current.egress.mode !== "proxy") payload.egress = { mode: "proxy", keep: true };
                } else payload.egress = { mode: "proxy", proxy: await seal(path, draft.baseline, draft.proxy) };
              } else if (draft.mode !== current.egress.mode) payload.egress = { mode: draft.mode };
            }
          }
        } catch (_) {
          saving = 0;
          releaseWrite(token);
          showError("加密凭证失败；请重新运行 aitp ui");
          return;
        } finally {
          draft.credential = "";
          draft.proxy = "";
        }
        const done = await postWrite(path, payload);
        saving = 0;
        releaseWrite(token);
        if (!done || my !== instance) return;
        const result = done.result;
        if (result.status === 200 && validWrite(result.data)) {
          clearSecrets(secrets);
        }
        finish(done, editing ? `保存「${draft.name || current.name}」` : `新增服务商「${draft.name || "（自动命名）"}」`);
      }

      dialog.sync();
      if (S.snap) dialog.onSnapshot(S.snap);
    };
    draw(null);
    node.showModal();
    const first = node.querySelector("#f-name");
    if (first) first.focus();
  }

  // ---------------------------------------------------------------- 诊断
  async function copyDiagnostics(event) {
    const trigger = event && event.currentTarget;
    let result;
    try {
      result = await call("GET", "/api/diagnostics", undefined, { text: true });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (S.dead) return;
    if (result.status !== 200 || !isStr(result.data)) {
      toast("读取诊断信息失败", "bad");
      return;
    }
    if (await copyText(result.data)) {
      if (!S.dead) toast("已复制诊断信息（已脱敏）", "ok");
      return;
    }
    if (S.dead) return;
    const node = clear($("dlg-text"));
    node.append(
      el(
        "form",
        { method: "dialog" },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-text-title", text: "诊断信息（已脱敏）" }), el("p", { text: "无法写入剪贴板，请手动复制。" })),
        el("div", { class: "dlg-body" }, el("textarea", { class: "textbox", readonly: true, value: result.data })),
        el("div", { class: "dlg-foot" }, el("span"), el("button", { class: "btn", value: "close", text: "关闭" })),
      ),
    );
    const dialog = { sync() {}, onSnapshot() {}, close() { if (node.open) node.close(); } };
    S.dialogs.add(dialog);
    node.onclose = () => {
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };
    node.showModal();
  }

  // ---------------------------------------------------------------- 吐司
  let toastTimer = null;
  function toast(text, kind) {
    if (S.dead) return;
    const node = clear($("toast"));
    node.className = `toast show ${kind === "bad" ? "bad" : kind === "warn" ? "warn" : "ok"}`;
    node.append(icon(kind === "bad" || kind === "warn" ? "alert" : "check"), el("span", { text }));
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.remove("show"), 3600);
  }

  // ---------------------------------------------------------------- 启动
  async function start() {
    // 刷新、或这个标签页已经有过会话：会话已结束，不提供登录框。
    const navigation = performance.getEntriesByType("navigation")[0];
    let hadSession = false;
    try {
      hadSession = sessionStorage.getItem(SESSION_FLAG) === "1";
    } catch (_) {
      hadSession = false;
    }
    // 先清掉地址栏里的登录码，再解析。
    const hash = location.hash;
    history.replaceState(null, "", "/");
    if ((navigation && navigation.type === "reload") || hadSession) {
      setLoggedIn(false);
      goDead("页面已刷新，会话已结束；重新运行 aitp ui。");
      return;
    }
    // 页面内嵌的本进程公钥；没有它就无法确认服务端。
    try {
      if (!keyText) throw new Error("missing");
      const raw = b64urlDecode(keyText);
      S.serverKey = await crypto.subtle.importKey("raw", raw, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    } catch (_) {
      setLoggedIn(false);
      goDead("页面里没有可用的服务端公钥；重新运行 aitp ui。");
      return;
    }
    if (hash.startsWith("#k=")) {
      let code = null;
      try {
        code = decodeURIComponent(hash.slice(3));
      } catch (_) {
        code = null;
      }
      if (code === null) {
        showLogin("地址里的登录码格式不对；请手动输入终端里显示的登录码。");
        return;
      }
      setLoggedIn(false);
      await login(code);
      return;
    }
    showLogin("");
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => void start());
  else void start();
})();
