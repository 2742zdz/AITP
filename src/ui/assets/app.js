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
 * - 模型映射（阶段 ③）：档位、预览、生效确认都来自快照（服务端用请求同一套规则算出）；
 *   多步提交（跨服务商确认后再提交）发送的是第一次校验过的同一份请求体，只加确认令牌；
 *   确认对话框绑定那份请求体的基线，快照变了就不能确认。
 * - 多环境（单服务多环境规格 §3.10）：顶部切换环境；每个环境的读写都走 /api/env/<id>/…，
 *   环境列表来自 GET /api/environments。每次切换生成新的页面代次（S.envGen）：读写、
 *   确认、等待、错误、草稿都带 (环境 id, 代次)，旧代次的响应一律丢弃；切换时关闭本环境的
 *   对话框（清空其中的凭证、作废未完成的确认）、清掉连通结果、结论和待确认的写入。
 *   写令牌被持有时不能切换。Codex 环境只有状态与启停，不读快照。
 * - 添加目录分两步：先预检（只送目录），再用预检那一刻冻结的表单值密封提交
 *   （AAD = POST + 路径 + 规范化目录 + base URL + 操作 id）；结果 {created, registered,
 *   running} 分别显示，缺键显示为“未知”。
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
    if (S.envs && !S.dead) {
      renderStrip();
      // 重建的切换器等按钮要按写令牌重新停用。
      syncControls();
    }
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
    product: "claude",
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
    // Codex / Antigravity 面板状态（绑定环境与页面代次）。
    simpleNet: new Map(),
    simpleNotice: null,
    simpleSwitching: null,
    unconfirmed: false,
    // POST 返回时的请求序号；之后发出的快照才能确认这次写入（null = 无待确认）。
    writeReturnedSeq: null,
    // 读取下限：最近一次写 POST 返回时已发出的最大序号。不大于它的快照与环境列表读取
    // 都在写入结果出来之前发出，到达时一律丢弃（不论写入成功、失败还是结果未知）。
    readFloor: 0,
    poll: null,
    // 登录：每次尝试一个编号；会话一旦被接受，之后的尝试和迟到的回调都不再生效。
    loginGen: 0,
    loggedIn: false,
    dialogs: new Set(),
    afterValidSnapshot: [],
    // 多环境：环境列表（已校验）、采用它的请求序号、所选环境与页面代次。
    envs: null,
    envsSeq: 0,
    envsSig: null,
    envsError: null,
    envId: null,
    envGen: 0,
    // 启停结论与进行中的启停，都绑定 (环境 id, 代次)。
    envNotice: null,
    serviceBusy: null,
    snapError: false,
  };

  class Dead extends Error {}
  /** 旧代次的环境请求出错：只丢弃，不让页面失效（调用者按 Dead 一样静默返回）。 */
  class Stale extends Dead {}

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

  /**
   * 登记一个打开的对话框。同一个 <dialog> 元素上更早的登记（它的关闭事件被新打开的
   * 对话框抢先，从未派发到自己的处理函数）一并移除，不再收到快照或写令牌通知。
   */
  function ownDialog(node, dialog) {
    for (const other of [...S.dialogs]) {
      if (other.node !== node) continue;
      S.dialogs.delete(other);
      // 被取代的对话框做一次与正常关闭相同的清理（作废它的回调、清空它的凭证）。
      other.retire();
    }
    dialog.node = node;
    S.dialogs.add(dialog);
  }

  // ---------------------------------------------------------------- 会话与请求
  function clearSecrets(nodes) {
    for (const node of nodes) if (node) node.value = "";
  }

  /**
   * 关闭对话框并清空其中的输入。envOnly：只关当前环境的对话框（切换环境、进入修复模式），
   * 不碰与环境无关的“添加目录”对话框。
   */
  function closeAllDialogs(envOnly) {
    for (const dialog of [...S.dialogs]) if (!envOnly || !dialog.global) dialog.close();
    for (const node of document.querySelectorAll("dialog")) {
      if (envOnly && node.id === "dlg-env") continue;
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

  /**
   * 发送请求；网络错误让页面失效。例外：/api/env/<id>/… 的请求出错时页面已切换到
   * 新代次，这个错误属于旧环境，只丢弃（抛 Stale），不影响当前页面。
   */
  async function call(method, path, body, options) {
    const write = Boolean(options && options.write);
    if (S.dead) throw new Dead();
    const seq = ++S.seq;
    // 发出时的页面代次：切换环境之后返回的响应据此丢弃。
    const gen = S.envGen;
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
      if (write) S.readFloor = Math.max(S.readFloor, S.seq);
      if (S.dead) throw new Dead();
      if (path.startsWith("/api/env/") && gen !== S.envGen) throw new Stale();
      goDead();
      throw new Dead();
    }
    // 写入的结果出来了：在此之前发出的读取都可能早于它，之后到达时丢弃。
    if (write) S.readFloor = Math.max(S.readFloor, S.seq);
    if (S.dead) throw new Dead();
    if (response.status === 401 && path !== "/api/session") {
      goDead("会话已失效（aitp ui 可能已退出或重启）；重新运行 aitp ui。");
      throw new Dead();
    }
    return { seq, gen, status: response.status, data };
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

  /** 凭证在浏览器内加密：AAD = 方法 + 路径 + 基线（+ 可选字段用途）。明文缓冲区用后清零。 */
  async function seal(path, baseline, plain, field) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(plain);
    const aad = field ? `POST\n${path}\n${baseline}\n${field}` : `POST\n${path}\n${baseline}`;
    try {
      const ct = new Uint8Array(
        await crypto.subtle.encrypt(
          { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(aad) },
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
    delete main.dataset.view;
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
        poll().catch(() => {});
      }, 5000);
      // 先读环境列表（决定所选环境），再读该环境的快照。
      if (!(await refreshEnvs())) {
        if (!S.envs && !S.dead) showPending(`已登录，但读取环境列表失败${S.envsError ? `：${S.envsError}` : ""}；稍后会自动重试。`, true);
        return;
      }
      const ok = await refresh();
      // 第一次读取失败：已登录，显示“未确认”的错误状态（不是登录表单），轮询会继续重试。
      if (!ok && !S.snap && !S.dead && snapshotView()) render();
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
    main.dataset.view = "pending";
    main.append(el("div", { class: "page", id: "pending" }, failed ? banner("warn", "alert", text) : el("p", { class: "muted", text })));
  }

  // ---------------------------------------------------------------- 快照
  /** 轮询：环境列表与所选环境的快照。 */
  async function poll() {
    await Promise.all([refreshEnvs(), refresh()]);
  }

  /** 读取所选环境的快照；返回是否得到了一份有效快照。 */
  async function refresh() {
    if (!snapshotView()) return false;
    let result;
    try {
      result = await call("GET", envPath("snapshot"));
    } catch (error) {
      if (error instanceof Dead) return false;
      throw error;
    }
    // 切换环境之前发出的读取：属于另一个环境（或另一代），丢弃。
    if (result.gen !== S.envGen) return false;
    // 比最近一次写操作（或已采用的快照）更早发出的读取：丢弃。
    if (result.seq < S.lastWriteSeq || result.seq <= S.readFloor || result.seq < S.appliedSeq) return false;
    if (result.status !== 200 || !validSnapshot(result.data)) {
      toast("读取状态失败（快照不完整）", "bad");
      if (!S.snap) {
        S.snapError = true;
        render();
      }
      return false;
    }
    S.snapError = false;
    S.appliedSeq = result.seq;
    const snap = result.data;
    // 没有变化（除了观测时间）就不重建界面，保持焦点和滚动位置。
    const sig = JSON.stringify(Object.assign({}, snap, { proxy: Object.assign({}, snap.proxy, { observed_at: null }) }));
    // 写操作只有在采用了一份“POST 返回之后才发出”的快照时才算确认；
    // POST 返回之前发出的轮询从不确认它。
    const confirms = S.writeReturnedSeq !== null && result.seq > S.writeReturnedSeq;
    const changed = sig !== S.snapSig || (confirms && S.unconfirmed);
    // 进入修复模式：之前操作的结论作废；只保留随后由导致它的那次写入放上的结论（见 postWrite）。
    if (snap.mode === "repair" && !(S.snap && S.snap.mode === "repair")) S.notice = null;
    S.snap = snap;
    S.snapSig = sig;
    let waiting = [];
    if (confirms) {
      S.writeReturnedSeq = null;
      S.unconfirmed = false;
      waiting = S.afterValidSnapshot.splice(0);
    }
    // 目录/所有者安全修复：全产品锁死并关闭本环境所有对话框。
    if (snap.mode === "repair" && isSecurityRepair(snap.repair)) {
      S.product = claudeView() ? "claude" : "codex";
      closeAllDialogs(true);
    } else if (snap.mode === "repair" && S.product === "claude") {
      // Claude 修复模式：先清空凭证再关掉本环境的对话框。
      closeAllDialogs(true);
    }
    // 一次写入（不论结果）之后，旧的连通结果作废：即使快照没有变化，也要重画所有连通标记。
    let dropped = false;
    for (const [key, slot] of S.net) {
      if (slot.baseline !== snap.baseline || slot.gen !== S.writeCounter) {
        S.net.delete(key);
        dropped = true;
      }
    }
    for (const [key, slot] of S.simpleNet) {
      const sec = simpleSection(slot.product);
      if (!sec || slot.baseline !== sec.baseline || slot.gen !== S.writeCounter) {
        S.simpleNet.delete(key);
        dropped = true;
      }
    }
    if (changed || dropped || waiting.length) render();
    for (const dialog of S.dialogs) dialog.onSnapshot(snap);
    for (const run of waiting) run();
    return true;
  }

  const SECURITY_REPAIRS = ["symlink", "foreign_owner", "root_owned", "permissions", "permissions_unknown", "path_unresolved", "path_replaceable"];
  const isSecurityRepair = (repair) => Boolean(repair && SECURITY_REPAIRS.includes(repair.code));

  function validSimpleRepair(repair) {
    if (repair === null) return true;
    return Boolean(repair && isStr(repair.code) && isStr(repair.message) && strOrNull(repair.command) && strOrNull(repair.manual));
  }

  function validSimpleProvider(p) {
    return Boolean(
      p &&
        isStr(p.id) &&
        isStr(p.name) &&
        isStr(p.base_url) &&
        isStr(p.credential) &&
        isStr(p.source) &&
        isBool(p.active) &&
        isBool(p.plain_http_remote) &&
        p.egress &&
        isStr(p.egress.mode) &&
        strOrNull(p.egress.proxy),
    );
  }

  function validSimpleReceipt(r) {
    return Boolean(r && isStr(r.status) && strOrNull(r.applied_active) && numOrNull(r.applied_revision) && strOrNull(r.error));
  }

  function validCodexSection(c) {
    return Boolean(
      c &&
        isBool(c.supported) &&
        isBool(c.configured) &&
        isBool(c.pending_migration) &&
        strOrNull(c.baseline) &&
        numOrNull(c.revision) &&
        strOrNull(c.active_id) &&
        Array.isArray(c.providers) &&
        c.providers.every(validSimpleProvider) &&
        validSimpleReceipt(c.receipt) &&
        validSimpleRepair(c.repair),
    );
  }

  function validAgySection(a) {
    return Boolean(
      validCodexSection(a) &&
        a.listener_status &&
        isStr(a.listener_status.status) &&
        strOrNull(a.listener_status.mode) &&
        strOrNull(a.listener_status.listen) &&
        isBool(a.listener_status.readiness_ok),
    );
  }

  /**
   * 修复方法：命令和手动步骤恰好有一个（路径无法安全放进命令时只有手动步骤）；
   * 数据属于另一个用户（foreign_owner）时两者都没有：当前用户没有可运行的修复。
   */
  function validFix(repair) {
    if (repair.code === "foreign_owner") return repair.command === null && repair.manual === null;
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
    if (!numOrNull(data.store_schema) || !(data.saved_status === null || SAVED_STATUS.includes(data.saved_status))) return false;
    if (!Array.isArray(data.model_hints)) return false;
    for (const h of data.model_hints) if (!h || !isStr(h.variable) || has(h, "value") || !(h.tier === null || TIERS.includes(h.tier))) return false;
    for (const p of data.providers) {
      if (!p || !isStr(p.id) || !isStr(p.name) || !isStr(p.template) || !isStr(p.base_url) || !isStr(p.auth)) return false;
      if (!isStr(p.credential) || !isStr(p.source) || !isBool(p.active) || !has(p, "plain_http_remote")) return false;
      if (!p.egress || !isStr(p.egress.mode) || !strOrNull(p.egress.proxy)) return false;
      if (!Array.isArray(p.used_by) || !p.used_by.every((u) => u && isStr(u.profile_id) && TIERS.includes(u.tier))) return false;
      if (!Array.isArray(p.removes) || !p.removes.every(isStr) || !isBool(p.in_active_route)) return false;
    }
    for (const p of data.profiles) {
      if (!p || !isStr(p.id) || !isStr(p.name) || !isStr(p.provider_id) || !isBool(p.active)) return false;
      if (!strOrNull(p.model) || !isBool(p.passthrough) || !isBool(p.cross_provider) || !validTiers(p.tiers) || !validPreview(p.preview)) return false;
    }
    if (has(data, "codex") && !validCodexSection(data.codex)) return false;
    if (has(data, "antigravity") && !validAgySection(data.antigravity)) return false;
    if (has(data, "grok") && !validAgySection(data.grok)) return false;
    return true;
  }

  /** 五个档位，按固定顺序；三态与模型名一致。 */
  function validTiers(tiers) {
    if (!Array.isArray(tiers) || tiers.length !== TIERS.length) return false;
    return tiers.every((t, index) => {
      if (!t || t.tier !== TIERS[index] || !isStr(t.provider_id) || !isBool(t.forwards) || !strOrNull(t.model)) return false;
      if (!["inherit", "keep", "model"].includes(t.state)) return false;
      if (t.tier === "default" && t.state === "inherit") return false;
      return (t.state === "model") === isStr(t.model);
    });
  }

  /** 预览：每行要么发送（档位、服务商、名字、规则），要么在本机拒绝（拒绝种类）。 */
  function validPreview(rows) {
    if (!Array.isArray(rows) || rows.length !== PREVIEW_NAMES.length) return false;
    return rows.every((r, index) => {
      if (!r || r.name !== PREVIEW_NAMES[index]) return false;
      if (r.refused === null) return TIERS.includes(r.tier) && isStr(r.provider_id) && isStr(r.sent) && ["mapped", "already_target", "passthrough"].includes(r.rule);
      return isStr(r.refused) && r.tier === null && r.provider_id === null && r.sent === null && r.rule === null;
    });
  }

  const providers = () => (S.snap ? S.snap.providers : []);
  const profiles = () => (S.snap ? S.snap.profiles : []);
  const providerById = (id) => providers().find((provider) => provider.id === id);
  const profileById = (id) => profiles().find((profile) => profile.id === id);

  // ---------------------------------------------------------------- 环境
  const ENV_ID = /^(default|(claude|codex)-[0-9a-f]{24})$/;
  const ENV_KINDS = ["default", "claude", "codex"];
  const ENV_STATES = ["starting", "running", "draining", "stopped", "failed", "held"];
  const IDENTITY = ["confirmed", "missing", "unusable", "mismatch", "legacy"];

  const envList = () => (S.envs ? S.envs.environments : []);
  const envById = (id) => envList().find((env) => env.id === id) || null;
  const currentEnv = () => envById(S.envId);
  /** 所选环境有 Claude 部分（服务商、配置、快照）。 */
  const claudeView = () => {
    const env = currentEnv();
    return Boolean(env && env.providers);
  };
  /** 所选环境有快照可读（Claude 或支持 Codex 服务商的 Codex 环境）。 */
  const snapshotView = () => {
    const env = currentEnv();
    return Boolean(env && (env.providers || env.codex_providers === true));
  };
  const simpleSection = (product) => {
    if (!S.snap) return null;
    if (product === "codex") return S.snap.codex || null;
    if (product === "antigravity") return S.snap.antigravity || null;
    if (product === "grok") return S.snap.grok || null;
    return null;
  };
  /** 当前实际展示的产品（rail 与 main 共用；仅 Claude 不可用且选中 Claude 时回落到 Codex）。 */
  function activeProduct() {
    if (!claudeView() && S.product === "claude") return "codex";
    return S.product;
  }
  /** 所选环境的接口路径；调用时取值，响应按发出时的代次核对。 */
  const envPath = (sub) => `/api/env/${S.envId}/${sub}`;

  /** 环境列表必须带齐这些键；缺键不当成空、0 或 false。 */
  function validEnvs(data) {
    if (!data || data.ok !== true || (data.layout !== "legacy" && data.layout !== "ready")) return false;
    if (!strOrNull(data.notice) || !isBool(data.can_add) || !isStr(data.current) || !ENV_ID.test(data.current)) return false;
    if (!Array.isArray(data.environments)) return false;
    const seen = new Set();
    for (const e of data.environments) {
      if (!e || !isStr(e.id) || !ENV_ID.test(e.id) || seen.has(e.id) || !ENV_KINDS.includes(e.kind) || !isStr(e.dir)) return false;
      seen.add(e.id);
      if (!Array.isArray(e.products) || !e.products.every((p) => p && isStr(p.family) && strOrNull(p.dir) && (p.present === null || isBool(p.present)))) return false;
      if (!IDENTITY.includes(e.identity) || !(e.enabled === null || isBool(e.enabled))) return false;
      if (!(e.state === null || ENV_STATES.includes(e.state)) || !strOrNull(e.reason) || !strOrNull(e.listen) || !isStr(e.probe)) return false;
      if (!isBool(e.providers) || !isBool(e.service)) return false;
      if (has(e, "codex_providers") && !isBool(e.codex_providers)) return false;
    }
    return true;
  }

  /** 读取环境列表；返回是否采用了一份有效列表。 */
  async function refreshEnvs() {
    let result;
    try {
      result = await call("GET", "/api/environments");
    } catch (error) {
      if (error instanceof Dead) return false;
      throw error;
    }
    // 比最近一次写操作的结果（或已采用的列表）更早发出的读取：丢弃（启停、添加、
    // 配置写入之后不被旧列表覆盖）。
    if (result.seq < S.lastWriteSeq || result.seq <= S.readFloor || result.seq < S.envsSeq) return false;
    if (result.status !== 200 || !validEnvs(result.data)) {
      S.envsError = result.status === 200 ? "列表不完整" : errorText(result, "未读取");
      // 列表是全局的，但读取期间切换过环境时，失败提示不打扰新环境的页面。
      if (S.envs && result.gen === S.envGen) toast(`读取环境列表失败：${S.envsError}`, "bad");
      return false;
    }
    S.envsSeq = result.seq;
    S.envsError = null;
    const sig = JSON.stringify(result.data);
    const first = !S.envs;
    const changed = sig !== S.envsSig;
    S.envs = result.data;
    S.envsSig = sig;
    // 第一次：选中 aitp ui 启动时所在的环境。之后所选环境不在列表里也不自动换（页面标出来）。
    if (S.envId === null) {
      S.envId = S.envs.current;
      const cur = currentEnv();
      S.product = cur && !cur.providers ? "codex" : "claude";
    }
    if (first || changed) render();
    // 只通知发出读取时就已打开、仍属于当前代次的对话框（切换后本环境的对话框已关闭）。
    for (const dialog of S.dialogs) if (dialog.onEnvs && (dialog.global || result.gen === S.envGen)) dialog.onEnvs();
    return true;
  }

  /**
   * 切换环境：新代次；本环境的对话框（含其中的凭证与未完成的确认）、连通结果、结论、
   * 待确认的写入一律清掉；之后到达的旧代次响应都被丢弃。写令牌被持有时不切换。
   */
  function switchEnv(id, nextProduct) {
    if (S.dead || writeHeld() || !ENV_ID.test(id) || id === S.envId) return false;
    closeAllDialogs(true);
    S.envGen += 1;
    S.envId = id;
    S.snap = null;
    S.snapSig = null;
    S.snapError = false;
    S.net.clear();
    S.simpleNet.clear();
    S.notice = null;
    S.simpleNotice = null;
    S.envNotice = null;
    S.unconfirmed = false;
    S.writeReturnedSeq = null;
    S.afterValidSnapshot = [];
    S.switching = null;
    S.simpleSwitching = null;
    S.selected = null;
    S.view = "profiles";
    const target = envById(id);
    S.product = nextProduct || (target && !target.providers ? "codex" : "claude");
    clearToast();
    render();
    refresh().catch(() => {});
    return true;
  }

  function envLabel(env) {
    if (!env) return "未知环境";
    if (env.kind === "default") return "默认环境";
    const product = env.products.find((p) => p.family === env.kind);
    const dir = product && product.dir ? shortPath(product.dir) : env.id;
    return `${env.kind === "codex" ? "Codex" : "Claude"} · ${dir}`;
  }

  /** 路径的最后两段（完整路径在环境卡片和提示里）。 */
  function shortPath(path) {
    const parts = path.split(/[\\/]+/).filter(Boolean);
    return parts.length > 2 ? `…/${parts.slice(-2).join("/")}` : path;
  }

  const ENV_STATE_TEXT = {
    starting: ["busy", "正在启动"],
    running: ["ok", "运行中"],
    draining: ["busy", "正在停止"],
    stopped: ["idle", "已停止"],
    failed: ["bad", "启动失败"],
    held: ["warn", "暂停（初始化进行中）"],
  };

  const REASON_TEXT = {
    port_in_use: "监听端口被占用",
    legacy_service: "旧版服务仍在运行；运行 aitp migrate",
    identity_unconfirmed: "环境身份无法确认",
    config_unreadable: "配置文件无法读取",
    future_schema: "配置来自更新的版本",
    missing: "环境目录不存在",
    unregistered: "未登记",
    unsupported_family: "本版本不支持这个产品",
    revision_regressed: "登记表修订号回退",
    writer_wait: "等待另一个写入完成",
    registry_unreadable: "登记表无法读取",
  };

  const PROBE_TEXT = {
    applied: ["ok", "本环境的代理（CA 校验通过）"],
    pending: ["ok", "本环境的代理（CA 校验通过）"],
    refused: ["ok", "本环境的代理（CA 校验通过）"],
    running: ["ok", "本环境的代理（CA 校验通过）"],
    unsupported: ["warn", "本环境的代理（版本过旧）"],
    not_running: ["idle", "没有程序在监听"],
    foreign: ["bad", "监听地址上不是本环境的代理"],
    user_mismatch: ["bad", "代理以另一个系统用户运行"],
    unknown: ["idle", "未知"],
  };

  const IDENTITY_TEXT = {
    confirmed: "已确认",
    missing: "缺少目录记录",
    unusable: "无法使用（权限、链接或格式）",
    mismatch: "目录记录与 id 不一致",
    legacy: "旧布局（未登记）",
  };

  function envState(env) {
    if (!env || env.state === null) return ["idle", "状态未知"];
    return ENV_STATE_TEXT[env.state];
  }

  /** 顶部的环境切换器（写入进行中停用）。 */
  function envSwitcher() {
    const select = el("select", { class: "select env-select", id: "env-switch", "data-key": "env-switch", "data-write": "1", "aria-label": "环境", title: "切换环境" });
    for (const env of envList()) {
      const [, state] = envState(env);
      select.append(el("option", { value: env.id, text: `${envLabel(env)}（${state}）` }));
    }
    if (S.envId && !currentEnv()) select.append(el("option", { value: S.envId, text: `${S.envId}（不在环境列表中）` }));
    select.value = S.envId || "";
    if (envList().length < 2 && currentEnv()) select.dataset.blocked = "1";
    select.addEventListener("change", () => {
      if (!switchEnv(select.value)) select.value = S.envId || "";
    });
    return select;
  }

  /** 旧布局的提示（列表、添加、启停都要 migrate 之后才可用）。 */
  function layoutBanner() {
    if (!S.envs || !S.envs.notice) return null;
    return el("div", { class: "banner info", id: "layout-notice" }, icon("alert"), el("span", { class: "grow", text: S.envs.notice }));
  }

  /** 启停结论：只属于发起它的 (环境, 代次)。 */
  function envNoticeBanner() {
    const n = S.envNotice;
    if (!n || n.env !== S.envId || n.gen !== S.envGen) return null;
    const dismiss = el("button", { class: "btn ghost", "data-key": "env-notice-close", text: "知道了", on: { click: () => { S.envNotice = null; render(); } } });
    return el("div", { class: `banner ${n.kind}`, id: "env-notice" }, icon(n.kind === "ok" ? "check" : "alert"), el("span", { class: "grow", text: n.text }), dismiss);
  }

  function productRow(env, product) {
    const name = product.family === "claude" ? "Claude Code" : product.family === "codex" ? "Codex" : product.family;
    let value;
    if (product.dir === null) value = [unknown(), " ", el("span", { class: "muted", text: "（没有可读的目录记录）" })];
    else value = [mono(product.dir), product.present === false ? [" ", el("span", { class: "chip", text: "目录不存在" })] : product.present === null ? [" ", el("span", { class: "chip", text: "是否存在未知" })] : null];
    // 默认环境：Codex 与 Claude 共用同一个代理，这一行就是 Codex 的状态行。
    const shared = env.kind === "default" && product.family === "codex" ? el("span", { class: "muted", text: "（与默认环境共用代理）" }) : null;
    return [el("dt", { text: `${name} 目录` }), el("dd", { "data-family": product.family }, value, shared ? " " : null, shared)];
  }

  /** 环境卡片：身份、产品目录、监听、状态/原因、CA 探测，以及启停。 */
  function envCard(env) {
    if (!env) {
      return el(
        "section",
        { class: "env-card", id: "env-card", "aria-label": "环境" },
        el("div", { class: "env-head" }, el("span", { class: "dot idle" }), el("h2", { text: S.envId || "未知环境" })),
        el("p", { class: "muted", text: "这个环境已不在环境列表中（可能已被移除）；在上方选择其他环境。" }),
      );
    }
    const [dot, stateText] = envState(env);
    const busy = S.serviceBusy && S.serviceBusy.env === env.id && S.serviceBusy.gen === S.envGen ? S.serviceBusy.action : null;
    const legacy = S.envs.layout === "legacy";
    const hint = legacy && S.envs.notice ? S.envs.notice : "";
    const controls = el(
      "div",
      { class: "actions" },
      writeButton(
        { class: "btn", "data-key": "service-start", disabled: !env.service || env.state === "running" || env.state === "starting", title: env.service ? "" : hint, on: { click: () => serviceAction(env.id, "start") } },
        icon("switch", "sm"),
        busy === "start" ? "正在启动…" : "启动",
      ),
      writeButton(
        { class: "btn ghost", "data-key": "service-stop", disabled: !env.service || env.state === "stopped", title: env.service ? "" : hint, on: { click: () => serviceAction(env.id, "stop") } },
        busy === "stop" ? "正在停止…" : "停止",
      ),
    );
    const reason = env.reason === null ? null : REASON_TEXT[env.reason] || env.reason;
    const [probeDot, probeText] = PROBE_TEXT[env.probe] || ["idle", `未知（${env.probe}）`];
    const rows = el("dl", { class: "env-grid" });
    append(rows, [el("dt", { text: "环境 id" }), el("dd", {}, mono(env.id))]);
    append(rows, [el("dt", { text: "数据目录" }), el("dd", {}, mono(env.dir))]);
    for (const product of env.products) append(rows, productRow(env, product));
    append(rows, [el("dt", { text: "监听" }), el("dd", {}, env.listen === null ? unknown() : mono(env.listen))]);
    append(rows, [el("dt", { text: "状态" }), el("dd", {}, el("span", { class: "state" }, el("span", { class: `dot ${dot}` }), stateText), reason ? [" · ", el("span", { text: reason })] : null)]);
    append(rows, [el("dt", { text: "CA 探测" }), el("dd", {}, el("span", { class: "state" }, el("span", { class: `dot ${probeDot}` }), probeText))]);
    append(rows, [el("dt", { text: "身份" }), el("dd", { text: IDENTITY_TEXT[env.identity] })]);
    append(rows, [el("dt", { text: "自动启动" }), el("dd", {}, env.enabled === true ? "已启用" : env.enabled === false ? "已停用" : legacy ? el("span", { class: "muted", text: "旧布局不登记" }) : unknown())]);
    return el(
      "section",
      { class: "env-card", id: "env-card", "aria-label": "环境" },
      el("div", { class: "env-head" }, el("span", { class: `dot ${dot}` }), el("h2", { text: envLabel(env) }), env.id === S.envs.current ? el("span", { class: "chip", text: "aitp ui 所在环境" }) : null, el("span", { class: "spacer" }), controls),
      rows,
    );
  }

  /** 页面顶部（每个视图都有）：布局提示、启停结论、环境卡片。 */
  function envHead() {
    return [layoutBanner(), envNoticeBanner(), envCard(currentEnv())];
  }

  /** Codex 环境：只有状态和启停。 */
  function renderCodexEnv() {
    const env = currentEnv();
    return el(
      "div",
      { class: "page" },
      ...envHead(),
      el("p", { class: "hint mt", text: `Codex 环境在管理页只显示状态和启停；Codex 的设置用命令行管理（aitp --environment ${env ? env.id : S.envId} status）。` }),
    );
  }

  /** 选中的 Claude 环境还没有有效快照。 */
  function renderEnvPending() {
    return el(
      "div",
      { class: "page" },
      ...envHead(),
      S.snapError ? banner("warn", "alert", "已登录，但读取当前状态失败；当前状态未确认，稍后会自动重试。") : el("p", { class: "muted", id: "env-pending", text: "正在读取这个环境的状态…" }),
    );
  }

  const SERVICE_OUTCOMES = ["ok", "unconfirmed", "overridden", "failed"];

  function validService(data) {
    return data && isBool(data.ok) && SERVICE_OUTCOMES.includes(data.outcome) && has(data, "state") && (data.state === null || ENV_STATES.includes(data.state)) && has(data, "reason") && strOrNull(data.reason) && has(data, "message") && strOrNull(data.message);
  }

  /** 启停的结论（绑定发起时的环境与代次）。 */
  function serviceNotice(id, action, result) {
    const label = `${action === "start" ? "启动" : "停止"}「${envById(id) ? envLabel(envById(id)) : id}」`;
    const status = `运行 aitp --environment ${id} status 查看`;
    const data = result.data;
    if (result.status === 200 && validService(data)) {
      const reason = data.reason === null ? "" : `（${REASON_TEXT[data.reason] || data.reason}）`;
      const extra = data.message ? `；${data.message}` : "";
      if (data.outcome === "ok") return { kind: "ok", text: `${label}：${action === "start" ? "已启动，代理运行中" : "已停止"}${extra}` };
      if (data.outcome === "unconfirmed") return { kind: "warn", text: `${label}：已记录，但没有在时限内确认结果${reason}${extra}；${status}` };
      if (data.outcome === "overridden") return { kind: "warn", text: `${label}：被随后的另一个启停操作覆盖${extra}；${status}` };
      return { kind: "bad", text: `${label}：失败${reason}${extra}；${status}` };
    }
    if (result.status === 200) return { kind: "bad", text: `${label}：结果未知（响应不完整）；以页面上的当前状态为准` };
    if (result.status >= 500) return { kind: "bad", text: `${label}：结果未知；以页面上的当前状态为准，或${status}` };
    return { kind: "bad", text: `${label}：${errorText(result, "未执行")}` };
  }

  /**
   * 启动 / 停止：写操作。写令牌一直持有到写后读（环境列表与本环境快照）和结论都已
   * 放到页面上，期间不能切换环境、不能再发起写入。
   */
  async function serviceAction(id, action) {
    if (S.dead || id !== S.envId) return;
    const gen = S.envGen;
    const token = takeWrite();
    if (!token) return;
    S.serviceBusy = { env: id, gen, action };
    S.envNotice = null;
    render();
    try {
      let result;
      try {
        result = await call("POST", `/api/env/${id}/service/${action}`, {}, { write: true });
      } catch (error) {
        if (error instanceof Dead) return;
        throw error;
      }
      // 写后读：列表（各环境状态）与本环境快照（代理状态）都在这次写入返回之后重新读取。
      await Promise.all([refreshEnvs(), refresh()]);
      if (S.dead || gen !== S.envGen) return;
      S.envNotice = Object.assign({ env: id, gen }, serviceNotice(id, action, result));
    } finally {
      S.serviceBusy = null;
      releaseWrite(token);
      if (!S.dead) render();
    }
  }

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
  const PROXY_RESULTS = ["applied", "not_running", "superseded", "refused", "timed_out", "foreign", "user_mismatch", "unconfirmed", "not_waited"];
  const SAVED_STATUS = ["applied", "refused", "unconfirmed"];
  const TIERS = ["opus", "sonnet", "haiku", "fable", "default"];
  const PREVIEW_NAMES = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-haiku-4-5-20251001", "claude-fable-5-2", "other-model-name"];
  const TIER_LABEL = { opus: "Opus", sonnet: "Sonnet", haiku: "Haiku", fable: "Fable", default: "其他" };
  const REFUSAL_TEXT = {
    mapping_not_mapped: "本机拒绝：这一档没有设置模型，且未允许原样发送",
    mapping_marker_conflict: "本机拒绝：上下文标记冲突",
    mapping_output_too_long: "本机拒绝：改名后超过 200 字节",
    mapping_ambiguous_target: "本机拒绝：同一个名字对应多个服务商",
  };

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
      not_waited: "这个配置不在使用中，代理无需应用",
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
    not_waited: "未使用中的配置",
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
    if (S.dead || !S.envs) return;
    setLoggedIn(true);
    const focused = document.activeElement && document.activeElement.dataset ? document.activeElement.dataset.key : null;
    if (S.snap) normalizeSelection();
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
    strip.append(el("div", { class: "brand" }, icon("logo"), "AITP", envSwitcher()));
    if (claudeView() && snap) renderSnapStrip(strip, snap);
    else {
      // Codex 环境，或还没有快照：只显示环境状态。
      const [dot, text] = envState(currentEnv());
      const env = currentEnv();
      strip.append(stripItem(el("span", { class: `dot ${dot}` }), text, env && env.listen ? mono(env.listen, "hide-sm") : null));
    }
    strip.append(el("span", { class: "spacer" }));
    strip.append(
      writeButton(
        { class: "icon-btn", "data-key": "env-add", "aria-label": "添加目录", title: S.envs.can_add ? "添加并初始化一个 Claude 目录" : S.envs.notice || "这个版本不能添加目录", disabled: !S.envs.can_add, on: { click: (event) => openAddEnv(event.currentTarget) } },
        icon("plus"),
      ),
    );
    if (snapshotView() && snap)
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

  /** 状态栏里本环境快照的部分（代理、修订号、当前配置、Claude Code 设置）。 */
  function renderSnapStrip(strip, snap) {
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
  }

  /** 连通状态（只看“测试连接”的结果）。 */
  function healthOf(providerId) {
    const slot = S.net.get(`${providerId}|test`);
    // 只认这一份数据、这一代写入下的结果：之后任何写入（成功、失败或结果未知）都让它作废。
    if (!slot || slot.baseline !== S.snap.baseline || slot.gen !== S.writeCounter) return ["idle", "未测试", null];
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
    if (!snapshotView() || !S.snap) {
      // 不支持快照的 Codex 环境（或还在读取）：侧栏列出所有环境，点一下切换。
      rail.append(el("div", { class: "rail-head" }, el("span", { text: "环境" })));
      const list = el("ul", { class: "rail-list", id: "env-list" });
      for (const env of envList()) {
        const [dot, label] = envState(env);
        list.append(
          el(
            "li",
            {},
            el(
              "button",
              { class: "rail-item", "data-key": `env:${env.id}`, "data-write": "1", "aria-current": String(env.id === S.envId), on: { click: () => switchEnv(env.id) } },
              el("span", { class: `dot ${dot}`, title: label }),
              el("span", {}, el("span", { class: "name", text: envLabel(env) }), el("span", { class: "sub mono", text: env.id })),
            ),
          ),
        );
      }
      rail.append(list);
      return;
    }
    const snap = S.snap;
    const securityLocked = snap.mode === "repair" && isSecurityRepair(snap.repair);
    const hasCodexSec = Boolean(snap.codex);
    const hasAgySec = Boolean(snap.antigravity);
    const hasGrokSec = Boolean(snap.grok);
    const currentProd = activeProduct();
    if (hasCodexSec || hasAgySec || hasGrokSec) {
      const prodTabs = el("div", { class: "product-tabs", role: "tablist", "aria-label": "产品切换" });
      const items = [
        ["claude", "Claude", claudeView() ? providers().length : null, !claudeView() || securityLocked],
        ["codex", "Codex", snap.codex && snap.codex.supported ? snap.codex.providers.length : null, securityLocked],
        ["antigravity", "Antigravity", snap.antigravity && snap.antigravity.supported ? snap.antigravity.providers.length : null, securityLocked],
        ["grok", "Grok", snap.grok && snap.grok.supported ? snap.grok.providers.length : null, securityLocked],
      ];
      for (const [prod, label, count, disabled] of items) {
        prodTabs.append(
          el(
            "button",
            {
              class: "prod-tab",
              role: "tab",
              "data-key": `prod:${prod}`,
              "data-product": prod,
              "aria-selected": String(currentProd === prod),
              disabled,
              on: {
                click: () => {
                  if (S.product === prod) return;
                  S.product = prod;
                  render();
                },
              },
            },
            label,
            isNum(count) && count > 0 ? el("span", { class: "prod-count", text: String(count) }) : null,
          ),
        );
      }
      rail.append(prodTabs);
    }

    if (currentProd === "codex" || currentProd === "antigravity" || currentProd === "grok") {
      const prod = currentProd;
      const meta = SIMPLE_META[prod];
      const sec = simpleSection(prod);
      const canAdd = Boolean(sec && sec.supported && !sec.repair && !securityLocked);
      rail.append(
        el(
          "div",
          { class: "rail-head" },
          el("span", { text: meta.title }),
          canAdd
            ? writeButton(
                { class: "icon-btn", "data-key": `${prod}-rail-add`, "aria-label": `新增 ${meta.short} 服务商`, on: { click: (event) => openSimpleProvider(prod, null, event.currentTarget) } },
                icon("plus", "sm"),
              )
            : null,
        ),
      );
      const list = el("ul", { class: "rail-list", id: `${prod}-rail-list` });
      rail.append(list);
      if (securityLocked || !sec || !sec.supported || sec.repair) return;
      if (!sec.providers.length) {
        list.append(el("li", { class: "hint", text: "还没有服务商" }));
        return;
      }
      for (const provider of sec.providers) {
        const [dot, label] = simpleHealthOf(prod, provider.id);
        const switching = S.simpleSwitching && S.simpleSwitching.product === prod && S.simpleSwitching.id === provider.id;
        list.append(
          el(
            "li",
            {},
            el(
              "button",
              {
                class: "rail-item",
                "data-key": `${prod}-provider:${provider.id}`,
                "aria-current": String(provider.active),
                disabled: sec.pending_migration,
                on: { click: (event) => !sec.pending_migration && openSimpleProvider(prod, provider, event.currentTarget) },
              },
              el("span", { class: switching ? "dot busy" : `dot ${dot}`, title: label }),
              el("span", {}, el("span", { class: "name", text: provider.name }), el("span", { class: "sub mono", text: provider.base_url.replace(/^https?:\/\//, "") })),
              provider.active ? el("span", { class: "tag", text: "当前" }) : null,
            ),
          ),
        );
      }
      return;
    }

    const repair = snap.mode === "repair";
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
              profile.cross_provider ? el("span", { class: "tag", text: "多服务商" }) : profileMaps(profile) ? el("span", { class: "tag", text: "映射" }) : null,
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
    const history =
      notice.disk === "unchanged"
        ? `${notice.label}的请求：操作时没有改变，未提交；${now}。`
        : `${notice.label}的请求：操作时${PROXY_SHORT[notice.proxy] || "结果未知"}（r${notice.revision}）；${now}。`;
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
    else if (snap.saved_status === "refused")
      nodes.push(banner("bad", "alert", `生效记录显示：代理拒绝了这次保存（它不支持 schema ${isNum(snap.store_schema) ? snap.store_schema : "未知"} 的配置文件）；运行 aitp restart 换成新版代理。`));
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
    // 主区域显示的是什么：codex / antigravity / pending / claude。
    if (!snapshotView()) {
      main.dataset.view = "codex";
      main.append(renderCodexEnv());
      return;
    }
    if (!snap) {
      main.dataset.view = "pending";
      main.append(renderEnvPending());
      return;
    }
    if (snap.mode === "repair" && isSecurityRepair(snap.repair)) {
      main.dataset.view = claudeView() ? "claude" : "codex";
      const page = renderRepair(snap.repair);
      page.prepend(...envHead().filter(Boolean));
      main.append(page);
      return;
    }
    const prod = activeProduct();
    if (prod === "codex") {
      main.dataset.view = "codex";
      const page = renderSimpleProduct("codex");
      page.prepend(...envHead().filter(Boolean));
      main.append(page);
      return;
    }
    if (prod === "antigravity") {
      main.dataset.view = "antigravity";
      const page = renderSimpleProduct("antigravity");
      page.prepend(...envHead().filter(Boolean));
      main.append(page);
      return;
    }
    if (prod === "grok") {
      main.dataset.view = "grok";
      const page = renderSimpleProduct("grok");
      page.prepend(...envHead().filter(Boolean));
      main.append(page);
      return;
    }
    main.dataset.view = "claude";
    let page;
    if (snap.mode === "repair") page = renderRepair(snap.repair);
    else if (!providers().length) page = renderEmpty();
    else if (S.view === "profiles") page = renderProfile();
    else page = renderProviders();
    // 每个视图顶部：布局提示、启停结论、环境卡片。
    page.prepend(...envHead().filter(Boolean));
    main.append(page);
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

  /** 修复模式页面；上方保留本次写操作的结论（例如对话框被关闭时的“未写入”）。 */
  function renderRepair(repair) {
    if (repair.code === "foreign_owner")
      return el(
        "div",
        { class: "page" },
        noticeBanner(),
        el(
          "div",
          { class: "repair-card" },
          el("h1", { text: "这份 AITP 数据属于另一个用户" }),
          el("p", { text: repair.message }),
          el("p", { text: "网页不显示其中的内容，也不能修改。" }),
        ),
      );
    return el(
      "div",
      { class: "page" },
      noticeBanner(),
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
    const [proxyDot] = PROXY_STATE[proxy.state] || ["idle"];
    // 路线上列出这个配置实际用到的每个服务商。
    const used = [];
    for (const tier of profile.tiers) if (!used.includes(tier.provider_id)) used.push(tier.provider_id);
    const nodes = used.map((id) => {
      const target = providerById(id);
      const [dot] = target ? healthOf(target.id) : ["idle"];
      return el("span", { class: "node" }, el("span", { class: `dot ${dot}` }), target ? target.name : "未知服务商", " ", target ? mono(target.base_url.replace(/^https?:\/\//, ""), "muted") : null);
    });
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
          ...nodes,
        ),
        el(
          "table",
          { class: "tiers", id: "tier-table" },
          el("thead", {}, el("tr", {}, el("th", { text: "档位" }), el("th", { text: "服务商 · 模型" }), el("th", { class: "num", text: "连通（本次会话）" }))),
          el("tbody", {}, ...profile.tiers.map((tier) => tierRow(profile, tier))),
        ),
      ),
    );
    page.append(
      el(
        "div",
        { class: "mapping-bar" },
        el("span", { class: "state" }, el("span", { class: `dot ${profile.passthrough ? "ok" : "warn"}` }), profile.passthrough ? "未映射的模型名原样发送" : "严格模式：未映射的模型名在本机拒绝"),
        writeButton({ class: "btn", id: "mapping-btn", "data-key": `mapping:${profile.id}`, on: { click: (event) => openMapping(profile, event.currentTarget) } }, icon("edit", "sm"), "编辑模型映射"),
      ),
    );
    page.append(previewSection(profile));
    if (profile.active && S.snap.model_hints.length) page.append(hintsSection());
    page.append(el("p", { class: "hint mt", text: "启用模型映射后，需要改名时，AITP 只替换 /v1/messages 和 /v1/messages/count_tokens 请求体顶层的 model 字符串，其余请求体字节保持原样。/v1/models 发往「其他」档的服务商。" }));
    return page;
  }

  /** 这个配置是否改名或不是默认的原样发送（用于侧栏标记）。 */
  function profileMaps(profile) {
    return !profile.passthrough || profile.tiers.some((tier) => tier.state === "model");
  }

  /** 档位一行：服务商 · 模型（原样 / 改名 / 本机拒绝）。 */
  function tierRow(profile, tier) {
    const target = providerById(tier.provider_id);
    const [dot, label, millis] = target ? healthOf(target.id) : ["idle", "未知", null];
    let model;
    if (!tier.forwards) model = el("span", { class: "chip bad", text: "本机拒绝（没有设置模型，且未允许原样发送）" });
    else if (tier.state === "model") model = el("span", { class: "model mono", text: tier.model });
    else model = el("span", { class: "chip", text: "原样（Claude Code 选择的模型）" });
    const inherit = tier.state === "inherit" && tier.tier !== "default" ? el("span", { class: "chip", text: "沿用「其他」档的服务商" }) : null;
    return el(
      "tr",
      { "data-tier": tier.tier },
      el("td", { class: "tier-name", text: TIER_LABEL[tier.tier] }),
      el("td", {}, el("div", { class: "trace" }, el("span", { class: "lead", "aria-hidden": "true" }), el("span", { class: "prov", text: target ? target.name : "未知服务商" }), el("span", { class: "sep", text: "·" }), model, inherit)),
      el("td", { class: "num" }, el("span", { class: "state" }, el("span", { class: `dot ${dot}` }), label, millis ? mono(` ${millis} ms`) : null)),
    );
  }

  /** 已保存配置的预览：服务端用请求同一套规则算出。 */
  function previewSection(profile) {
    const body = el("tbody");
    for (const row of profile.preview) {
      const name = row.name === "other-model-name" ? el("span", { class: "muted", text: "其他名字" }) : mono(row.name);
      let result;
      if (row.refused !== null) result = el("span", { class: "chip bad", text: REFUSAL_TEXT[row.refused] || `本机拒绝（${row.refused}）` });
      else {
        const target = providerById(row.provider_id);
        result = el("div", { class: "trace" }, el("span", { class: "prov", text: `${TIER_LABEL[row.tier]} · ${target ? target.name : "未知服务商"}` }), el("span", { class: "sep", text: "→" }), mono(row.sent), row.rule === "mapped" ? el("span", { class: "chip accent", text: "改名" }) : el("span", { class: "chip", text: "原样" }));
      }
      body.append(el("tr", {}, el("td", {}, name), el("td", {}, result)));
    }
    return el(
      "section",
      { class: "route mt", id: "preview", "aria-label": "已保存配置的预览" },
      el("div", { class: "route-path" }, el("strong", { text: "已保存配置的预览" }), el("span", { class: "muted", text: "Claude Code 发出这些模型名时，请求会这样发送" })),
      el("table", { class: "tiers" }, el("thead", {}, el("tr", {}, el("th", { text: "请求的模型" }), el("th", { text: "档位 · 服务商 → 发送的模型" }))), body),
    );
  }

  /** Claude Code 设置里的模型变量（只提示，不修改）。 */
  function hintsSection() {
    const list = el("ul", { class: "consequences", id: "model-hints" });
    for (const hint of S.snap.model_hints) {
      // 只显示变量名和处理方式，从不显示它的值（设置里的变量可能是任何内容）。
      const text = hint.tier === null ? `${hint.variable} 的值不是 Claude 模型名，会按「其他」档处理` : `${hint.variable} 的值是「${TIER_LABEL[hint.tier]}」档的目标名，会原样发往那一档的服务商`;
      list.append(el("li", {}, icon("alert", "sm"), el("span", { text })));
    }
    return el("div", { class: "banner info mt" }, el("div", { class: "grow" }, el("div", { text: "Claude Code 设置里的模型变量（只提示，AITP 不会修改）：" }), list));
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
            provider.in_active_route ? [" ", el("span", { class: "chip ok", text: "当前配置使用中" })] : null,
            provider.active ? [" ", el("span", { class: "chip", text: "默认" })] : null,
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
      (data.disk === "committed" || data.disk === "already_selected" || (data.disk === "unchanged" && data.proxy === "not_waited")) &&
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
   * outcome(result) 给出这次写入的结论：页面在此期间进入修复模式时，发起它的对话框
   * 已被快照关闭（不是用户关的），结论改放在页面横幅上（“未写入”与“结果未知”分开说）。
   */
  async function postWrite(path, body, outcome) {
    let result;
    try {
      result = await call("POST", path, body, { write: true });
    } catch (error) {
      if (error instanceof Dead) return null;
      throw error;
    }
    // 写令牌被持有时不能切换环境；万一代次已变，这个结果不属于当前视图。
    if (result.gen !== S.envGen) return null;
    // 从现在起发出的快照才能确认这次写入。
    S.writeReturnedSeq = S.seq;
    // 写后读：快照和环境列表（环境卡片、切换器上的探测与状态）都在写入之后重新读取。
    await Promise.all([refresh(), refreshEnvs()]);
    if (S.dead || result.gen !== S.envGen) return null;
    if (outcome && S.snap.mode === "repair") {
      S.notice = outcome(result);
      render();
    }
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

  /** 失败的说明；refused 是明确拒绝（什么都没做）时的开头：写操作“未写入”，测试与拉取“未执行”。 */
  function errorText(result, refused = "未写入") {
    const data = result.data || {};
    if (data.error === "repair" && data.repair && isStr(data.repair.message)) {
      const r = data.repair;
      const how = isStr(r.command) ? `；在终端运行：${r.command}` : isStr(r.manual) ? `；手动处理：${r.manual}` : "";
      return `${refused}：${r.message}${how}`;
    }
    if (isStr(data.message)) return data.message;
    if (result.status === 500) return "本次修改的结果未知；页面已重新读取状态。";
    return `请求失败（HTTP ${result.status}）`;
  }

  // ---------------------------------------------------------------- 跨服务商确认（§5）
  /** 409 route_confirmation 带来的确认材料；形状不对就是 null（当作普通失败显示）。 */
  function routeConfirmOf(result) {
    const data = result.data;
    if (result.status !== 409 || !data || data.error !== "route_confirmation") return null;
    const c = data.confirm;
    const row = (r, index) =>
      r && r.tier === TIERS[index] && isStr(r.provider_id) && strOrNull(r.provider_name) && strOrNull(r.base_url) && strOrNull(r.egress) && strOrNull(r.model) && isBool(r.forwards);
    const rows = (value) => Array.isArray(value) && value.length === TIERS.length && value.every(row);
    if (!c || !isStr(c.token) || !/^[0-9a-f]{32}$/.test(c.token) || !(c.before === null || rows(c.before)) || !rows(c.after)) return null;
    const tierList = (value) => Array.isArray(value) && value.every((tier) => TIERS.includes(tier));
    if (!tierList(c.egress_changed) || !tierList(c.egress_credentials_changed) || !c.egress_credentials_changed.every((tier) => c.egress_changed.includes(tier))) return null;
    if (!Array.isArray(c.names) || !c.names.every((n) => n && isStr(n.name) && strOrNull(n.before) && strOrNull(n.after))) return null;
    return c;
  }

  function routeText(r) {
    if (!r) return "无";
    const where = r.base_url ? `（${r.base_url}${r.egress && r.egress !== "inherit" ? `，出口 ${r.egress}` : ""}）` : "";
    const model = !r.forwards ? "本机拒绝" : r.model !== null ? r.model : "原样";
    return `${r.provider_name !== null ? r.provider_name : r.provider_id}${where} · ${model}`;
  }

  /**
   * 跨服务商确认对话框（切换、编辑服务商、编辑模型映射共用）：逐档列出新旧目的地。
   * 绑定发起请求时的基线；之后的快照基线变了，这次确认作废（按钮停用）。
   * 返回 Promise<boolean>：只有确认且未作废才是 true。
   */
  function askRoute(confirm, baseline, title) {
    return new Promise((resolve) => {
      if (S.dead) {
        resolve(false);
        return;
      }
      const node = clear($("dlg-route"));
      let stale = false;
      const ok = el("button", { class: "btn primary", value: "ok", id: "route-ok" }, icon("check", "sm"), "确认");
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true }, icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；这次确认已失效。关闭后核对页面，再重新提交。" }));
      const diff = el("div", { class: "diff", id: "route-diff" });
      for (let index = 0; index < TIERS.length; index++) {
        const tier = TIERS[index];
        const before = confirm.before === null ? null : confirm.before[index];
        const after = confirm.after[index];
        const from = confirm.before === null ? "（没有选中的配置）" : routeText(before);
        const to = routeText(after);
        // 出口认证信息（代理账号密码）变了，脱敏后的文字可能完全相同：明确写出来，从不显示凭证。
        const authNote = confirm.egress_credentials_changed.includes(tier) ? el("span", { class: "chip warn", text: "出口认证信息已修改" }) : null;
        diff.append(el("span", { class: "k", text: TIER_LABEL[tier] }), el("span", {}, from === to ? [el("span", { text: to }), authNote ? " " : null, authNote] : [el("span", { class: "from", text: from }), el("br"), el("span", { class: "to", text: to }), authNote ? " " : null, authNote]));
      }
      // 已在请求里带着某个目标名的请求，去向变了（发往别的服务商或在本机拒绝）。
      const names = confirm.names.length
        ? el(
            "div",
            { class: "field", id: "route-names" },
            el("span", { class: "label", text: "按模型名的去向变化（请求已带着这些名字时）" }),
            el("ul", { class: "consequences" }, ...confirm.names.map((n) => el("li", {}, el("span", { class: "mono", text: `${n.name}：${n.before === null ? "本机拒绝" : n.before} → ${n.after === null ? "本机拒绝" : n.after}` })))),
          )
        : null;
      node.append(
        el(
          "form",
          { method: "dialog" },
          el("div", { class: "dlg-head" }, el("h3", { id: "dlg-route-title", text: title }), el("p", { text: "这个修改会改变 Claude Code 的请求按档位发往的服务商（涉及多个服务商）。请核对后确认。" })),
          el(
            "div",
            { class: "dlg-body" },
            diff,
            names,
            el(
              "ul",
              { class: "consequences" },
              el("li", {}, icon("alert", "sm"), el("span", { text: "每个请求按它的模型名发往对应档的服务商：主对话（完整对话、system、tools；用 /model 切换主模型后整段对话随之改发）、子代理（它的提示和工具结果，可能含文件内容）、count_tokens（messages 与 tools）、quota 探测（固定文本）。" })),
              el("li", {}, icon("alert", "sm"), el("span", { text: "换了服务商的请求没有原来的 prompt 缓存，缓存会重新建立，费用可能更高；AITP 不对任何服务商的缓存作承诺。" })),
              el("li", {}, icon("alert", "sm"), el("span", { text: "跨服务商复用 thinking 签名未经验证；上游报错原样返回，绝不换服务商重试。" })),
            ),
            staleBox,
          ),
          el("div", { class: "dlg-foot" }, el("span"), el("div", { class: "right" }, el("button", { class: "btn ghost", value: "cancel", text: "取消" }), ok)),
        ),
      );
      const dialog = {
        sync() {
          ok.disabled = stale || S.dead;
        },
        onSnapshot(snap) {
          if (snap.baseline !== baseline && !stale) {
            stale = true;
            staleBox.hidden = false;
            dialog.sync();
          }
        },
        close() {
          if (node.open) node.close();
        },
        // 只结束一次：正常关闭按用户的选择，被取代时当作未确认。
        retire(yes) {
          if (settled) return;
          settled = true;
          resolve(Boolean(yes));
        },
      };
      let settled = false;
      ownDialog(node, dialog);
      node.onclose = () => {
        // 关闭事件是异步派发的：对话框已被重新打开时，这是上一次关闭的事件，什么都不做。
        if (node.open) return;
        S.dialogs.delete(dialog);
        const yes = node.returnValue === "ok" && !stale && !S.dead && !settled;
        node.returnValue = "";
        clear(node);
        dialog.retire(yes);
      };
      node.returnValue = "";
      dialog.sync();
      if (S.snap) dialog.onSnapshot(S.snap);
      node.showModal();
    });
  }

  /**
   * 一次写入，必要时经过跨服务商确认：第一次提交 payload；返回 409 route_confirmation
   * 就弹出确认，确认后提交同一份 payload（只加确认令牌）。最多确认一次。
   * 每次提交前取写令牌、提交后释放；返回最后一次 postWrite 的结果，或 null（失效、
   * 拿不到写令牌）或 {cancelled: true}（未确认）。onToken(token) 让调用者标记“保存中”。
   */
  async function writeConfirmed(path, payload, title, onToken, alive, outcome) {
    // 绑定发起时的页面代次：切换环境之后不再弹出确认，也不再提交。
    const gen = S.envGen;
    const live = () => !S.dead && gen === S.envGen && (!alive || alive());
    let body = payload;
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!live()) return null;
      const token = takeWrite();
      if (!token) return null;
      if (onToken) onToken(token);
      const done = await postWrite(path, body, outcome);
      if (onToken) onToken(0);
      releaseWrite(token);
      if (!done) return null;
      const confirm = attempt === 0 ? routeConfirmOf(done.result) : null;
      if (!confirm) return done;
      // 发起这次写入的对话框已关闭：不再弹出确认，也不再提交。
      if (!live()) return null;
      if (!(await askRoute(confirm, payload.baseline, title))) return { cancelled: true };
      if (!live()) return null;
      body = Object.assign({}, payload, { confirm: confirm.token });
    }
    return null;
  }

  /** 一个档位的简短描述（服务商 · 模型）。 */
  function tierText(tier) {
    const target = providerById(tier.provider_id);
    const model = !tier.forwards ? "本机拒绝" : tier.state === "model" ? tier.model : "原样";
    return `${target ? target.name : "未知服务商"} · ${model}`;
  }

  function openSwitch(profile, trigger) {
    if (S.switching || writeHeld() || S.dead || S.snap.mode === "repair") return;
    const current = profiles().find((item) => item.active);
    const to = providerById(profile.provider_id);
    const node = clear($("dlg-switch"));
    const baseline = S.snap.baseline;
    const toName = to ? to.name : "新服务商";
    const confirmButton = el("button", { class: "btn primary", value: "ok", autofocus: true }, icon("switch", "sm"), "切换");
    const staleNote = el("div", { class: "form-error", role: "status", hidden: true }, icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；关闭后核对页面再切换。" }));
    node.append(
      el(
        "form",
        { method: "dialog" },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-switch-title", text: `切换到「${profile.name}」` }), el("p", { text: "正在运行的 Claude Code 不需要重启，从下一个请求开始生效。" })),
        el(
          "div",
          { class: "dlg-body" },
          el(
            "div",
            { class: "diff", id: "switch-diff" },
            ...profile.tiers.flatMap((tier, index) => {
              const was = current ? tierText(current.tiers[index]) : "无";
              const now = tierText(tier);
              return [el("span", { class: "k", text: TIER_LABEL[tier.tier] }), el("span", {}, was === now ? el("span", { text: now }) : [el("span", { class: "from", text: was }), el("br"), el("span", { class: "to", text: now })])];
            }),
          ),
          el(
            "ul",
            { class: "consequences" },
            el(
              "li",
              {},
              icon("alert", "sm"),
              el("span", {
                text: profile.cross_provider
                  ? "当前会话已有的对话历史，会随下一个请求按它的模型名发往对应档的服务商（见上表）。"
                  : `当前会话已有的对话历史，会随下一个请求发给「${toName}」。`,
              }),
            ),
            el("li", {}, icon("alert", "sm"), el("span", { text: "新服务商没有这段对话的缓存，prompt 缓存会重新建立，费用可能更高。" })),
            el("li", {}, icon("alert", "sm"), el("span", { text: "正在输出的回答会继续由原服务商完成。" })),
          ),
          staleNote,
        ),
        el("div", { class: "dlg-foot" }, el("span"), el("div", { class: "right" }, el("button", { class: "btn ghost", value: "cancel", text: "取消" }), confirmButton)),
      ),
    );
    let stale = false;
    const dialog = {
      sync() {
        confirmButton.disabled = writeHeld() || S.dead || stale;
      },
      // 打开后数据变了：这份差异已过期，不能再确认。
      onSnapshot(snap) {
        if (snap.baseline !== baseline && !stale) {
          stale = true;
          staleNote.hidden = false;
          dialog.sync();
        }
      },
      close() {
        if (node.open) node.close();
      },
      // 被取代：这次切换不再执行。
      retire() {
        retired = true;
      },
    };
    let retired = false;
    ownDialog(node, dialog);
    node.onclose = () => {
      // 关闭事件是异步派发的：对话框已被重新打开时，这是上一次关闭的事件，什么都不做。
      if (node.open) return;
      S.dialogs.delete(dialog);
      const confirmed = node.returnValue === "ok" && !stale && !retired;
      dialog.retire();
      node.returnValue = "";
      clear(node);
      restoreFocus(trigger);
      if (confirmed && !S.dead) doSwitch(profile, baseline);
    };
    node.returnValue = "";
    dialog.sync();
    if (S.snap) dialog.onSnapshot(S.snap);
    node.showModal();
  }

  async function doSwitch(profile, baseline) {
    if (S.snap.mode === "repair" || writeHeld()) return;
    const label = `切换到「${profile.name}」`;
    const gen = S.envGen;
    const alive = () => gen === S.envGen;
    S.notice = null;
    const done = await writeConfirmed(
      envPath(`profiles/${profile.id}/use`),
      { baseline },
      label,
      (token) => {
        if (!alive()) return;
        S.switching = token ? profile.id : null;
        render();
      },
      alive,
      (result) => noticeFor(label, result),
    );
    // 期间切换了环境：结论属于旧环境，不放到新页面上（switchEnv 已清掉 switching）。
    if (!alive()) return;
    S.switching = null;
    if (!done) {
      render();
      return;
    }
    S.notice = done.cancelled ? { kind: "warn", label, revision: null, text: `${label}：未确认，没有切换。` } : noticeFor(label, done.result);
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
    if (result.status !== 200 || !data || !isBool(data.ok)) return { ok: null, error: errorText(result, "未执行") };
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
      result = await call("POST", envPath(`providers/${provider.id}/${action}`), { baseline });
    } catch (error) {
      if (error instanceof Dead) return null;
      throw error;
    }
    const slot = S.net.get(key);
    // 切换环境之后到达：属于另一个环境（槽位已在切换时清空）。
    if (result.gen !== S.envGen || !slot || slot.seq !== seq || S.dead) return null;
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
      // 关闭或被取代：清空凭证，作废这个对话框的所有回调（它们都检查 instance）。
      retire() {
        clearSecrets(secrets);
        secrets = [];
        instance += 1;
      },
    };
    ownDialog(node, dialog);
    node.onclose = () => {
      // 关闭事件是异步派发的：对话框已被重新打开时，这是上一次关闭的事件，什么都不做。
      if (node.open) return;
      dialog.retire();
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
      // 正在使用的配置的任何一档用到它，就不能删除（与服务端规则一致）。
      const deleteButton = editing && !current.in_active_route ? el("button", { type: "button", class: "btn ghost danger", id: "btn-delete" }, icon("trash", "sm"), "删除") : null;
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true });
      const where = () => el("div", { class: "detail", text: "按本次 aitp ui 的环境测试，可能与后台代理的出口不同。" });
      const busy = { test: false, models: false };
      // 对话框里显示的测试/模型结果属于哪一代写入；之后的任何写入都把它们清掉。
      const shownGen = { test: null, models: null };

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
        for (const [action, slotNode] of [["test", testSlot], ["models", modelSlot]]) {
          if (shownGen[action] !== null && shownGen[action] !== S.writeCounter && !busy[action]) {
            clear(slotNode);
            shownGen[action] = null;
          }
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
        editing ? usedBySection(current) : null,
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
        shownGen[action] = S.writeCounter;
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
          const removed = current.removes.map((id) => {
            const profile = profileById(id);
            return profile ? `「${profile.name}」` : id;
          });
          const also = removed.length ? `将一并删除这些配置：${removed.join("、")}。` : "没有配置使用它。";
          if (!confirm(`删除「${current.name}」？${also}`)) return;
          const token = takeWrite();
          if (!token) return;
          saving = token;
          dialog.sync();
          const label = `删除「${current.name}」`;
          const done = await postWrite(envPath(`providers/${current.id}/delete`), { baseline }, (result) => noticeFor(label, result));
          saving = 0;
          releaseWrite(token);
          if (!done || my !== instance) return;
          finish(done, label);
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
        // 密封的上下文是完整路径（含环境 id）：为一个环境加密的凭证在另一个环境打不开。
        const path = editing ? envPath(`providers/${current.id}/edit`) : envPath("providers");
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
        const saveLabel = editing ? `保存「${draft.name || current.name}」` : `新增服务商「${draft.name || "（自动命名）"}」`;
        const outcome = (result) => noticeFor(saveLabel, result);
        let done = await postWrite(path, payload, outcome);
        saving = 0;
        releaseWrite(token);
        if (!done || my !== instance) return;
        // 跨服务商确认（§5）：确认后提交同一份请求体（只加确认令牌）。
        const confirmation = routeConfirmOf(done.result);
        if (confirmation) {
          const label = editing ? `保存「${draft.name || current.name}」` : "新增服务商";
          // 对话框已关闭（或已重画）：不再弹出确认，也不再提交。
          if (my !== instance || !node.open || S.dead) return;
          const yes = await askRoute(confirmation, payload.baseline, label);
          if (my !== instance || !node.open || S.dead) return;
          if (!yes) {
            showError("未确认，没有保存。");
            dialog.sync();
            return;
          }
          const again = takeWrite();
          if (!again) return;
          saving = again;
          dialog.sync();
          done = await postWrite(path, Object.assign({}, payload, { confirm: confirmation.token }), outcome);
          saving = 0;
          releaseWrite(again);
          if (!done || my !== instance) return;
        }
        const result = done.result;
        if (result.status === 200 && validWrite(result.data)) {
          clearSecrets(secrets);
        }
        finish(done, saveLabel);
      }

      dialog.sync();
      if (S.snap) dialog.onSnapshot(S.snap);
    };
    draw(null);
    node.showModal();
    const first = node.querySelector("#f-name");
    if (first) first.focus();
  }

  /** 服务商对话框：哪些配置的哪些档位发往这个服务商。 */
  function usedBySection(provider) {
    const groups = new Map();
    for (const use of provider.used_by) {
      if (!groups.has(use.profile_id)) groups.set(use.profile_id, []);
      const profile = profileById(use.profile_id);
      const tier = profile ? profile.tiers.find((t) => t.tier === use.tier) : null;
      groups.get(use.profile_id).push(tier && !tier.forwards ? `${TIER_LABEL[use.tier]}（当前本机拒绝）` : TIER_LABEL[use.tier]);
    }
    if (!groups.size) return el("p", { class: "hint", id: "used-by", text: "没有配置的档位发往这个服务商。" });
    const lines = [...groups.entries()].map(([id, tiers]) => {
      const profile = profileById(id);
      return el("li", {}, el("span", { text: `「${profile ? profile.name : id}」${profile && profile.active ? "（当前）" : ""}：${tiers.join("、")}` }));
    });
    return el("div", { class: "field", id: "used-by" }, el("span", { class: "label", text: "引用此服务商的档位（修改地址、认证或出口会改变它们的去向）" }), el("ul", { class: "consequences" }, ...lines));
  }

  // ---------------------------------------------------------------- 模型映射对话框
  const MAPPING_RESULT = {
    applied: ["ok", (r) => `修改已保存，已生效（r${r}）`],
    not_running: ["ok", (r) => `仅保存（r${r}，代理未运行），启动后生效`],
    not_waited: ["ok", (r) => `修改已保存（r${r}）；这个配置不在使用中`],
    superseded: ["warn", (r, o) => `r${r} 已被更新的修订取代（代理当前 ${revText(o)}）`],
  };

  /** 映射写入的结论（不复用切换的文案）。 */
  function mappingNotice(label, result) {
    const data = result.data;
    if (result.status === 200 && validWrite(data)) {
      if (data.disk === "unchanged") return { kind: "ok", label, revision: data.target.revision, proxy: "not_waited", disk: "unchanged", text: `${label}：没有改变，未提交。` };
      const known = MAPPING_RESULT[data.proxy];
      const [kind, text] = known || ["warn", (r) => `已保存（r${r}），未确认生效：${proxyLine(data.proxy, data.observed_revision, r)}`];
      return { kind, label, revision: data.target.revision, proxy: data.proxy, text: `${label}：${text(data.target.revision, data.observed_revision)}` };
    }
    if (result.status === 200) return { kind: "bad", label, revision: null, text: `${label}：结果未知（响应不完整）；以页面上的当前状态为准。` };
    return { kind: "bad", label, revision: null, text: `${label}：${errorText(result)}` };
  }

  /**
   * 编辑一个配置的模型映射。对话框持有自己的基线和打开时的档位；提交时冻结整份草稿，
   * 只发送改过的档位（缺省等于 keep）；409 基线冲突后由用户按最新数据继续，
   * 没改过的档位跟随最新数据。模型列表按（服务商, 基线）绑定，基线一变就丢弃。
   */
  function openMapping(profile, trigger) {
    if (writeHeld() || S.dead || S.snap.mode === "repair") return;
    const node = clear($("dlg-mapping"));
    const profileId = profile.id;
    let current = profile;
    let baseline = S.snap.baseline;
    let instance = 0;
    let saving = 0;
    let stale = false;
    const lists = new Map(); // provider id -> {baseline, models}
    const dialog = {
      sync: () => {},
      onSnapshot: () => {},
      close() {
        if (node.open) node.close();
      },
      // 关闭或被取代：作废这个对话框的所有回调（它们都检查 instance）。
      retire() {
        instance += 1;
      },
    };
    ownDialog(node, dialog);
    node.onclose = () => {
      // 关闭事件是异步派发的：对话框已被重新打开时，这是上一次关闭的事件，什么都不做。
      if (node.open) return;
      dialog.retire();
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };
    const initialRows = (prof) => {
      const rows = {};
      for (const tier of prof.tiers) rows[tier.tier] = { choice: tier.state, model: tier.state === "model" ? tier.model : "" };
      return rows;
    };

    const draw = (draft) => {
      clear(node);
      const my = ++instance;
      const shown = initialRows(current);
      const defaultProvider = current.tiers[TIERS.length - 1].provider_id;
      const errorBox = el("div", { class: "form-error", role: "alert", hidden: true });
      const showError = (text, action) => {
        clear(errorBox);
        errorBox.append(icon("alert", "sm"), el("span", { text }), action || null);
        errorBox.hidden = false;
      };
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true });
      const passthrough = el("input", { type: "checkbox", id: "m-passthrough", checked: draft ? draft.passthrough : current.passthrough });
      const rowsBody = el("tbody");
      const controls = {};
      for (const tier of current.tiers) {
        const key = tier.tier;
        const target = providerById(tier.provider_id);
        const start = draft ? draft.rows[key] : shown[key];
        // 发往另一个服务商的档位不能删除覆盖（会改变去向）。
        const canInherit = key !== "default" && (tier.state === "inherit" || tier.provider_id === defaultProvider);
        const select = el(
          "select",
          { class: "input", id: `m-choice-${key}`, "aria-label": `${TIER_LABEL[key]} 档的模型` },
          canInherit ? el("option", { value: "inherit", text: "沿用「其他」档的服务商，原样发送" }) : null,
          el("option", { value: "keep", text: "原样（Claude Code 选择的模型）" }),
          el("option", { value: "model", text: "指定模型…" }),
        );
        select.value = canInherit || start.choice !== "inherit" ? start.choice : "keep";
        const listId = `m-list-${key}`;
        const input = el("input", { class: "input mono", id: `m-model-${key}`, list: listId, value: start.model, placeholder: "模型 ID", autocomplete: "off", spellcheck: "false", maxlength: "200" });
        const datalist = el("datalist", { id: listId });
        const note = el("span", { class: "hint" });
        controls[key] = { select, input, datalist, note, provider: tier.provider_id };
        rowsBody.append(
          el(
            "tr",
            { "data-tier": key },
            el("td", { class: "tier-name", text: TIER_LABEL[key] }),
            el("td", {}, el("span", { class: "prov", text: target ? target.name : "未知服务商" })),
            el("td", {}, el("div", { class: "row-gap" }, select, input, datalist), note),
          ),
        );
      }
      const refreshRows = () => {
        for (const key of TIERS) {
          const c = controls[key];
          c.input.disabled = c.select.value !== "model";
          const models = lists.get(c.provider);
          clear(c.datalist);
          // 只用这一份快照、这一代写入下拉到的列表；之后的任何写入或基线变化都让它作废。
          const fresh = models && !stale && S.snap && models.baseline === S.snap.baseline && models.gen === S.writeCounter;
          if (models && !fresh) lists.delete(c.provider);
          if (fresh) for (const id of models.models) c.datalist.append(el("option", { value: id }));
          c.note.textContent = c.select.value !== "model" && !passthrough.checked ? "严格模式下这一档会在本机拒绝" : "";
        }
      };
      for (const key of TIERS) controls[key].select.addEventListener("change", refreshRows);
      passthrough.addEventListener("change", refreshRows);

      const readDraft = () => {
        const rows = {};
        for (const key of TIERS) rows[key] = { choice: controls[key].select.value, model: controls[key].input.value };
        return { passthrough: passthrough.checked, rows };
      };

      // 拉取模型列表：每个用到的服务商一个按钮，结果绑定（服务商, 基线）。
      const pulling = new Set();
      const providerIds = [];
      for (const tier of current.tiers) if (!providerIds.includes(tier.provider_id)) providerIds.push(tier.provider_id);
      const pullButtons = providerIds.map((id) => {
        const target = providerById(id);
        const button = el("button", { type: "button", class: "btn ghost", "data-pull": id }, icon("refresh", "sm"), `拉取「${target ? target.name : id}」的模型列表`);
        button.addEventListener("click", async () => {
          if (my !== instance || !target || stale) return;
          if (!confirmPlain(target, "models")) return;
          pulling.add(id);
          dialog.sync();
          const done = await runNetwork(target, "models");
          if (my !== instance) return;
          pulling.delete(id);
          dialog.sync();
          if (!done) return;
          if (done.result.ok === true) {
            lists.set(id, { baseline, gen: S.writeCounter, models: done.result.models });
            toast(`拉到 ${done.result.models.length} 个模型`, "ok");
          } else toast(`拉取失败：${done.result.failure ? stageText(done.result.failure) : done.result.error}`, "bad");
          refreshRows();
        });
        return button;
      });
      const saveButton = el("button", { class: "btn primary", type: "submit", id: "m-save", text: "保存" });

      const adoptButton = () =>
        el("button", {
          type: "button",
          class: "btn ghost",
          text: "按最新数据继续",
          "data-adopt": "1",
          on: {
            click: () => {
              if (my !== instance || !S.snap || S.dead || writeHeld() || S.writeReturnedSeq !== null || saving !== 0) return;
              const latest = profileById(profileId);
              if (!latest) {
                showError("这个配置已被删除；关闭对话框。");
                return;
              }
              // 改过的档位保留；没改过的跟随最新数据。
              const kept = readDraft();
              const fresh = initialRows(latest);
              const same = (a, b) => a.choice === b.choice && (a.choice !== "model" || a.model === b.model);
              for (const key of TIERS) if (same(kept.rows[key], shown[key])) kept.rows[key] = fresh[key];
              if (kept.passthrough === current.passthrough) kept.passthrough = latest.passthrough;
              current = latest;
              baseline = S.snap.baseline;
              stale = false;
              draw(kept);
            },
          },
        });

      dialog.sync = () => {
        if (my !== instance) return;
        saveButton.disabled = writeHeld() || S.dead || saving !== 0;
        for (const button of pullButtons) button.disabled = writeHeld() || S.dead || stale || saving !== 0 || pulling.has(button.dataset.pull);
        for (const adopt of node.querySelectorAll("[data-adopt]")) adopt.disabled = writeHeld() || S.writeReturnedSeq !== null || S.dead || saving !== 0;
      };
      dialog.onSnapshot = (snap) => {
        if (my !== instance || !node.open) return;
        stale = snap.baseline !== baseline;
        clear(staleBox);
        staleBox.hidden = !stale;
        if (stale) {
          staleBox.append(icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；保存会被拒绝。核对后可按最新数据继续。" }), adoptButton());
          lists.clear();
        }
        refreshRows();
        dialog.sync();
      };

      async function save() {
        if (my !== instance || S.dead || S.snap.mode === "repair") return;
        errorBox.hidden = true;
        if (stale) {
          showError("数据已被其他操作改变；先按最新数据继续。", adoptButton());
          return;
        }
        // 本次提交的快照：第一个 await 之前读完所有输入。
        const frozen = readDraft();
        const sent = baseline;
        const payload = { baseline: sent };
        const tiers = {};
        for (const key of TIERS) {
          const row = frozen.rows[key];
          const before = shown[key];
          if (row.choice === "model" && row.model === "") {
            showError(`请填写「${TIER_LABEL[key]}」档的模型，或选择原样`);
            return;
          }
          if (row.choice === before.choice && (row.choice !== "model" || row.model === before.model)) continue;
          tiers[key] = row.choice === "inherit" ? { op: "remove" } : row.choice === "keep" ? { op: "set", model: null } : { op: "set", model: row.model };
        }
        if (Object.keys(tiers).length) payload.tiers = tiers;
        if (frozen.passthrough !== current.passthrough) payload.passthrough = frozen.passthrough;
        const label = `修改「${current.name}」的模型映射`;
        const done = await writeConfirmed(
          envPath(`profiles/${profileId}`),
          payload,
          label,
          (token) => {
            saving = token;
            dialog.sync();
          },
          () => my === instance && node.open,
          (result) => mappingNotice(label, result),
        );
        if (!done || my !== instance) return;
        if (done.cancelled) {
          showError("未确认，没有保存。");
          return;
        }
        const result = done.result;
        const ok = result.status === 200 && validWrite(result.data);
        if (ok && !done.confirmed) {
          showError("已提交；读取最新状态失败，正在等待确认…");
          saving = -1;
          dialog.sync();
          S.afterValidSnapshot.push(() => {
            if (my !== instance) return;
            saving = 0;
            S.notice = mappingNotice(label, result);
            dialog.close();
            render();
          });
          return;
        }
        if (ok) {
          S.notice = mappingNotice(label, result);
          dialog.close();
          render();
          return;
        }
        if (result.status === 200) {
          S.notice = mappingNotice(label, result);
          render();
          showError("结果未知（响应不完整）：写入可能已有结果。请先核对页面上的当前状态，再决定是否重试。");
          return;
        }
        // 未提交：输入保留，从不自动重试。
        const conflict = result.data && result.data.error === "baseline";
        showError(errorText(result), conflict ? adoptButton() : null);
      }

      node.append(
        el(
          "form",
          { method: "dialog", novalidate: true, on: { submit: (event) => { event.preventDefault(); save(); } } },
          el("div", { class: "dlg-head" }, el("h3", { id: "dlg-mapping-title", text: `模型映射：「${current.name}」` }), el("p", { text: "需要改名时，AITP 只替换请求体顶层的 model 字符串。服务商不在这里修改。" })),
          el(
            "div",
            { class: "dlg-body" },
            el("table", { class: "tiers" }, el("thead", {}, el("tr", {}, el("th", { text: "档位" }), el("th", { text: "服务商" }), el("th", { text: "发送的模型" }))), rowsBody),
            el("label", { class: "check" }, passthrough, "未映射的模型名原样发送（关闭后为严格模式：没有设置模型的档位在本机拒绝）"),
            el("div", { class: "row-gap" }, ...pullButtons),
            el("p", { class: "hint", text: "模型列表不会自动拉取；拉取后可在输入框里选择，也可以手动填写。只有端到端验证过的目标才会列进兼容表。" }),
            staleBox,
            errorBox,
          ),
          el("div", { class: "dlg-foot" }, el("span"), el("div", { class: "right" }, el("button", { type: "button", class: "btn ghost", text: "取消", on: { click: () => dialog.close() } }), saveButton)),
        ),
      );
      refreshRows();
      dialog.sync();
      if (S.snap) dialog.onSnapshot(S.snap);
    };
    draw(null);
    node.showModal();
  }


  // ---------------------------------------------------------------- Codex & Antigravity
  const SIMPLE_META = {
    codex: {
      title: "Codex 服务商",
      short: "Codex",
      prefix: "codex/providers",
      initCmd: "aitp init-codex --base-url <地址> --api-key-stdin",
      subtitle: "一键热切换，不改动 ~/.codex/，不重启 Codex CLI / VS Code / Desktop App，新请求与新 WebSocket 立即走新服务商。",
      urlPlaceholder: "https://api.example.com",
      urlHint: "填 Codex 网关地址（末尾的 /v1 会自动规范化），不能带账号、查询参数或 #。",
      unsupportedTitle: "当前环境不支持 Codex 服务商",
      unsupportedBody: "纯 Claude 隔离环境不包含 Codex 路由。请切换到默认环境或 Codex 隔离环境管理 Codex 服务商。",
      switchSuffix: "热切换",
    },
    antigravity: {
      title: "Antigravity 服务商",
      short: "Antigravity",
      prefix: "agy/providers",
      initCmd: "aitp init-antigravity --base-url <地址>",
      subtitle: "零重登热切换：切换网关或 Key 时保持本地占位凭证不变，无需重启 agy CLI / VS Code 插件 / Desktop App。",
      urlPlaceholder: "https://gw.example.com",
      urlHint: "Antigravity 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #。",
      unsupportedTitle: "Antigravity 仅绑定默认环境",
      unsupportedBody: "Antigravity（agy）的网关与占位凭证全局绑定在默认环境（default）。切换到默认环境即可查看与热切换 Antigravity 服务商。",
      switchSuffix: "零重登热切换",
      listenerLabel: "agy 监听器",
      listenerId: "agy-listener-status",
    },
    grok: {
      title: "Grok 服务商",
      short: "Grok",
      prefix: "grok/providers",
      initCmd: "aitp init-grok --base-url <地址>",
      subtitle: "零重登热切换：切换网关或 Key 时保持本地占位凭证不变，无需重启 grok CLI。",
      urlPlaceholder: "https://gw.example.com",
      urlHint: "Grok 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #。",
      unsupportedTitle: "Grok 仅绑定默认环境",
      unsupportedBody: "Grok 的网关与占位凭证全局绑定在默认环境（default）。切换到默认环境即可查看与热切换 Grok 服务商。",
      switchSuffix: "零重登热切换",
      listenerLabel: "grok 监听器",
      listenerId: "grok-listener-status",
    },
  };

  const SIMPLE_RECEIPT_TEXT = {
    applied: ["ok", "代理已热重载生效"],
    pending: ["busy", "等待代理热重载应用"],
    refused: ["bad", "代理拒绝了本次重载"],
    mismatch: ["warn", "与已提交网关配置不一致"],
    broken: ["bad", "配置无法加载"],
    not_running: ["idle", "代理未运行，启动后自动生效"],
    not_gateway: ["warn", "未处于网关模式"],
    stale: ["warn", "回执属于旧代理实例"],
    missing: ["idle", "尚无代理回执"],
    corrupt: ["warn", "回执文件损坏"],
    foreign: ["bad", "端口被其他程序占用"],
    unsupported: ["warn", "代理版本过旧"],
    unconfirmed: ["idle", "代理状态未确认"],
  };

  const AGY_LISTENER_TEXT = {
    running: ["ok", "监听运行中"],
    not_running: ["idle", "未运行"],
    broker: ["warn", "当前为 Broker 模式"],
    disabled: ["idle", "已停用"],
    mismatch: ["warn", "监听配置待同步"],
    unconfirmed: ["warn", "监听状态未确认"],
    unknown: ["idle", "未知"],
  };

  const SIMPLE_WRITE_PROXY_RESULTS = ["applied", "not_running", "not_gateway", "superseded", "refused", "timed_out", "foreign", "unconfirmed", "not_waited"];

  function validSimpleWrite(data) {
    return Boolean(
      data &&
        data.ok === true &&
        ["committed", "already_selected", "unchanged"].includes(data.disk) &&
        isStr(data.id) &&
        isNum(data.revision) &&
        isStr(data.active_id) &&
        SIMPLE_WRITE_PROXY_RESULTS.includes(data.proxy) &&
        has(data, "observed_revision") &&
        numOrNull(data.observed_revision) &&
        (!has(data, "detail") || strOrNull(data.detail)),
    );
  }

  function simpleWriteProxyLine(product, data) {
    const meta = SIMPLE_META[product];
    const hasSidecar = Boolean(meta && meta.listenerLabel);
    const label = hasSidecar ? meta.listenerLabel : "代理";
    const detail = data.detail ? `（${data.detail}）` : "";
    switch (data.proxy) {
      case "applied":
        return hasSidecar ? `${label}已热重载（r${data.revision}，零重登生效）` : `${label}已热重载（r${data.revision}）`;
      case "not_running":
        return `${label}未运行，启动后生效`;
      case "not_gateway":
        return `${meta.short} 尚未启用网关模式；运行 ${meta.initCmd} 后生效`;
      case "superseded":
        return `r${data.revision} 已被后续操作取代（当前 ${revText(data.observed_revision)}）`;
      case "refused":
        return `${label}拒绝了本次重载${detail}`;
      case "timed_out":
        return `已落盘，但 ${label} 在时限内未确认生效${detail}`;
      case "foreign":
        return `端口被其他程序占用${detail}`;
      case "unconfirmed":
        return `无法确认 ${label} 是否已生效${detail}`;
      case "not_waited":
        return "非当前激活项，无需热重载";
      default:
        return `${label}状态未知`;
    }
  }

  function simpleNoticeFor(product, label, result) {
    const data = result.data;
    if (result.status === 200 && validSimpleWrite(data)) {
      if (data.disk === "unchanged") return { kind: "ok", text: `${label}：内容没有变化，未写入。` };
      const good = data.proxy === "applied" || data.proxy === "not_running" || data.proxy === "not_waited";
      return {
        kind: good ? "ok" : "warn",
        text: `${label}：${data.disk === "already_selected" ? "已是当前激活服务商" : "已保存"}（r${data.revision}）；${simpleWriteProxyLine(product, data)}。`,
      };
    }
    if (result.status === 200) return { kind: "bad", text: `${label}：结果未知（响应不完整）；以当前快照为准。` };
    return { kind: "bad", text: `${label}：${errorText(result)}` };
  }

  function simpleHealthOf(product, id) {
    const sec = simpleSection(product);
    const slot = S.simpleNet.get(`${product}|${id}|test`);
    if (!sec || !slot || slot.baseline !== sec.baseline || slot.gen !== S.writeCounter) return ["idle", "未测试", null];
    if (slot.busy) return ["busy", "测试中", null];
    if (!slot.result) return ["idle", "未知", null];
    if (slot.result.ok === true) {
      const label = slot.result.via === "health_lenient" ? `可达 (HTTP ${slot.result.status})` : `正常 (HTTP ${slot.result.status})`;
      return ["ok", label, slot.result.millis];
    }
    if (slot.result.ok === false) return ["bad", "异常", null];
    return ["idle", "结果未知", null];
  }

  function readSimpleTest(result) {
    const data = result.data;
    if (result.status !== 200 || !data || !isBool(data.ok)) return { ok: null, error: errorText(result, "未执行") };
    if (data.ok === false) {
      return isStr(data.stage)
        ? { ok: false, failure: { stage: data.stage, status: isNum(data.status) ? data.status : null } }
        : { ok: null, error: "结果未知（响应不完整）" };
    }
    if (data.action === "test" && (data.via === "health" || data.via === "health_lenient") && isNum(data.status) && isNum(data.millis)) {
      return { ok: true, via: data.via, status: data.status, millis: data.millis };
    }
    return { ok: null, error: "结果未知（响应不完整）" };
  }

  function simpleNoticeBanner(product) {
    const n = S.simpleNotice;
    if (!n || n.env !== S.envId || n.gen !== S.envGen || n.product !== product) return null;
    const dismiss = el("button", {
      class: "btn ghost",
      "data-key": `${product}-notice-close`,
      text: "知道了",
      on: {
        click: () => {
          S.simpleNotice = null;
          render();
        },
      },
    });
    return el("div", { class: `banner ${n.kind}`, id: `${product}-notice` }, icon(n.kind === "ok" ? "check" : "alert"), el("span", { class: "grow", text: n.text }), dismiss);
  }

  function renderSimpleRepair(repair) {
    if (repair.code === "foreign_owner") return renderRepair(repair);
    return el(
      "div",
      { class: "repair-card" },
      el("h1", { text: "需要先在终端修复" }),
      el("p", { text: repair.message }),
      ...(isStr(repair.command)
        ? [el("p", { text: "网页不会替你恢复或修改。请在终端运行：" }), el("div", { class: "cmd" }, el("code", { text: repair.command }), copyButton(repair.command, "simple-repair-copy"))]
        : isStr(repair.manual)
          ? [el("p", { text: "请手动处理：" }), el("p", { class: "manual", text: repair.manual })]
          : []),
    );
  }

  function renderSimpleProduct(product) {
    const meta = SIMPLE_META[product];
    const sec = simpleSection(product);
    const page = el("div", { class: "page", id: `panel-${product}` });
    const notice = simpleNoticeBanner(product);
    if (notice) page.append(notice);

    if (!sec) {
      page.append(banner("warn", "alert", `当前快照未包含 ${meta.short} 数据；请升级 aitp。`));
      return page;
    }

    if (!sec.supported) {
      const hasDefault = Boolean(envById("default"));
      page.append(
        el(
          "div",
          { class: "simple-unsupported", id: `${product}-unsupported` },
          el("h2", { text: meta.unsupportedTitle }),
          el("p", { text: meta.unsupportedBody }),
          hasDefault
            ? el(
                "div",
                { class: "row-gap" },
                writeButton(
                  {
                    class: "btn primary",
                    "data-key": `${product}-goto-default`,
                    on: { click: () => switchEnv("default", product) },
                  },
                  icon("switch", "sm"),
                  "切换到默认环境",
                ),
              )
            : null,
        ),
      );
      return page;
    }

    if (sec.repair) {
      page.append(renderSimpleRepair(sec.repair));
      return page;
    }

    page.append(
      el(
        "div",
        { class: "page-head" },
        el("div", {}, el("h1", { text: meta.title }), el("p", { text: meta.subtitle })),
        el(
          "div",
          { class: "actions" },
          writeButton(
            {
              class: "btn primary",
              id: `${product}-add-btn`,
              "data-key": `${product}-add`,
              on: { click: (event) => openSimpleProvider(product, null, event.currentTarget) },
            },
            icon("plus", "sm"),
            `新增 ${meta.short} 服务商`,
          ),
        ),
      ),
    );

    // 状态与回执条
    const activeProvider = sec.providers.find((p) => p.active) || null;
    const [rDot, rText] = SIMPLE_RECEIPT_TEXT[sec.receipt.status] || ["idle", `回执状态：${sec.receipt.status}`];
    const statusStrip = el("div", { class: "simple-status", id: `${product}-status` });
    statusStrip.append(
      el("span", { class: "kv" }, "当前激活 ", el("strong", { text: activeProvider ? activeProvider.name : "无" })),
      el("span", { class: "kv" }, "已保存 ", mono(sec.pending_migration ? "待迁移" : sec.revision === null ? "—" : `r${sec.revision}`)),
      el(
        "span",
        { class: "kv" },
        el("span", { class: `dot ${rDot}` }),
        rText,
        sec.receipt.applied_revision !== null ? mono(` (r${sec.receipt.applied_revision})`) : null,
      ),
    );
    if (meta.listenerLabel && sec.listener_status) {
      const ls = sec.listener_status;
      const [lDot, lText] = AGY_LISTENER_TEXT[ls.status] || ["idle", ls.status];
      statusStrip.append(
        el(
          "span",
          { class: "kv", id: meta.listenerId },
          el("span", { class: `dot ${lDot}` }),
          `${meta.listenerLabel}：${lText}`,
          ls.listen ? mono(` ${ls.listen}`) : null,
          ls.readiness_ok ? el("span", { class: "chip ok", text: "就绪校验通过" }) : null,
        ),
      );
    }
    page.append(statusStrip);

    if (sec.receipt.error) {
      page.append(banner("warn", "alert", `代理回执告警：${sec.receipt.error}`));
    }
    if (sec.pending_migration) {
      page.append(
        banner(
          "info",
          "alert",
          `当前展示的是旧配置中的 ${meta.short} 路由（尚未写入独立多服务商文件）。新增一个服务商或重启代理后将自动迁移。`,
        ),
      );
    }

    if (!sec.providers.length) {
      page.append(
        el(
          "div",
          { class: "empty", id: `${product}-empty` },
          el("h1", { text: `还没有 ${meta.short} 服务商` }),
          el("p", { text: `可以先在终端初始化 ${meta.short}，或直接点上方「新增 ${meta.short} 服务商」保存多套地址与 Key：` }),
          el("div", { class: "cmd" }, el("code", {}, el("span", { class: "prompt", text: "$ " }), meta.initCmd), copyButton(meta.initCmd, `${product}-init-copy`)),
          el(
            "div",
            { class: "empty-actions" },
            writeButton(
              {
                class: "btn primary",
                "data-key": `${product}-empty-add`,
                on: { click: (event) => openSimpleProvider(product, null, event.currentTarget) },
              },
              icon("plus", "sm"),
              `新增 ${meta.short} 服务商`,
            ),
          ),
        ),
      );
      return page;
    }

    const list = el("div", { class: "simple-list", id: `${product}-list` });
    for (const provider of sec.providers) {
      const pendingRow = sec.pending_migration || provider.id === "(pending)";
      const [hDot, hLabel, hMillis] = simpleHealthOf(product, provider.id);
      const switching = S.simpleSwitching && S.simpleSwitching.product === product && S.simpleSwitching.id === provider.id;
      const slot = S.simpleNet.get(`${product}|${provider.id}|test`);
      const showTestFailure = slot && !slot.busy && slot.baseline === sec.baseline && slot.gen === S.writeCounter && slot.result && slot.result.ok !== true;

      const actions = el("div", { class: "simple-card-actions" });
      if (provider.active) {
        actions.append(el("button", { class: "btn", disabled: true }, icon("check", "sm"), "正在使用"));
      } else {
        actions.append(
          writeButton(
            {
              class: "btn primary",
              "data-key": `${product}-use:${provider.id}`,
              disabled: pendingRow || Boolean(S.simpleSwitching),
              on: { click: () => doSimpleUse(product, provider) },
            },
            icon("switch", "sm"),
            switching ? "切换中…" : "设为当前",
          ),
        );
      }
      actions.append(
        writeButton(
          {
            class: "btn",
            "data-key": `${product}-test:${provider.id}`,
            disabled: pendingRow,
            title: "非计费 /health 可达性检测（不发模型请求）",
            on: { click: () => tableSimpleTest(product, provider) },
          },
          icon("test", "sm"),
          "测试连接",
        ),
        writeButton(
          {
            class: "btn ghost",
            "data-key": `${product}-edit:${provider.id}`,
            disabled: pendingRow,
            on: { click: (event) => openSimpleProvider(product, provider, event.currentTarget) },
          },
          icon("edit", "sm"),
          "编辑",
        ),
        !provider.active
          ? writeButton(
              {
                class: "btn ghost danger",
                "data-key": `${product}-del:${provider.id}`,
                disabled: pendingRow,
                on: { click: () => doSimpleDelete(product, provider) },
              },
              icon("trash", "sm"),
              "删除",
            )
          : null,
      );

      list.append(
        el(
          "article",
          { class: provider.active ? "simple-card active" : "simple-card", "data-provider-id": provider.id },
          el(
            "div",
            { class: "simple-card-main" },
            el(
              "div",
              { class: "simple-card-title" },
              el("span", { class: switching ? "dot busy" : `dot ${hDot}`, title: hLabel }),
              el("span", { class: "prov-name", text: provider.name }),
              provider.active ? el("span", { class: "chip ok", text: "当前" }) : null,
              pendingRow ? el("span", { class: "chip warn", text: "待迁移" }) : null,
              provider.source === "init" ? el("span", { class: "chip accent", text: "初始化" }) : provider.source === "migration" ? el("span", { class: "chip", text: "迁移" }) : null,
            ),
            el(
              "div",
              { class: "simple-card-meta" },
              mono(provider.base_url),
              el("span", {}, "Key: ", mono(provider.credential)),
              el("span", {}, `出口: ${egressText(provider)}`),
              el("span", { class: "state" }, el("span", { class: `dot ${hDot}` }), hLabel, hMillis !== null ? mono(` ${hMillis} ms`) : null),
            ),
            showTestFailure
              ? el(
                  "div",
                  { class: "inline-error" },
                  icon("alert", "sm"),
                  el("span", { text: slot.result.failure ? stageText(slot.result.failure) : slot.result.error }),
                )
              : null,
          ),
          actions,
        ),
      );
    }
    page.append(list);
    page.append(
      el("p", {
        class: "hint mt",
        text: "测试连接仅请求非计费 /health 接口（不携带凭证、不发任何模型请求），按该服务商自身的出口代理探测可达性。",
      }),
    );
    return page;
  }

  async function runSimpleTest(product, provider) {
    const sec = simpleSection(product);
    if (S.dead || writeHeld() || !sec || !sec.supported || sec.repair || !sec.baseline) return null;
    const key = `${product}|${provider.id}|test`;
    const baseline = sec.baseline;
    const gen = S.writeCounter;
    const seq = ++S.netSeq;
    S.simpleNet.set(key, { product, seq, baseline, gen, busy: true, result: null });
    render();
    let result;
    try {
      result = await call("POST", envPath(`${SIMPLE_META[product].prefix}/${provider.id}/test`), { baseline });
    } catch (error) {
      if (error instanceof Dead) return null;
      throw error;
    }
    const slot = S.simpleNet.get(key);
    if (result.gen !== S.envGen || !slot || slot.seq !== seq || S.dead) return null;
    const fresh = simpleSection(product);
    if (!fresh || fresh.baseline !== baseline || S.writeCounter !== gen) {
      S.simpleNet.delete(key);
      render();
      return null;
    }
    slot.busy = false;
    slot.result = readSimpleTest(result);
    render();
    return { seq, result: slot.result };
  }

  async function tableSimpleTest(product, provider) {
    if (!confirmPlain(provider, "test")) return;
    const done = await runSimpleTest(product, provider);
    if (!done) return;
    const r = done.result;
    if (r.ok === true) {
      const hint = r.via === "health_lenient" ? `HTTP ${r.status} 可达` : `HTTP ${r.status} 正常`;
      toast(`「${provider.name}」${hint}（${r.millis} ms）`, "ok");
    } else {
      toast(`「${provider.name}」测试失败：${r.failure ? stageText(r.failure) : r.error}`, "bad");
    }
  }

  async function doSimpleUse(product, provider) {
    const sec = simpleSection(product);
    if (S.dead || writeHeld() || !sec || !sec.supported || sec.repair || !sec.baseline) return;
    const gen = S.envGen;
    const envId = S.envId;
    const token = takeWrite();
    if (!token) return;
    S.simpleSwitching = { product, id: provider.id };
    S.simpleNotice = null;
    render();
    const label = `${SIMPLE_META[product].switchSuffix}到「${provider.name}」`;
    try {
      const done = await postWrite(envPath(`${SIMPLE_META[product].prefix}/${provider.id}/use`), { baseline: sec.baseline });
      if (!done || S.dead || gen !== S.envGen) return;
      S.simpleNotice = Object.assign({ env: envId, gen, product }, simpleNoticeFor(product, label, done.result));
    } finally {
      S.simpleSwitching = null;
      releaseWrite(token);
      if (!S.dead && gen === S.envGen) render();
    }
  }

  async function doSimpleDelete(product, provider) {
    const sec = simpleSection(product);
    if (S.dead || writeHeld() || !sec || !sec.supported || sec.repair || !sec.baseline) return;
    if (provider.active) return;
    if (!confirm(`确定删除 ${SIMPLE_META[product].short} 服务商「${provider.name}」？`)) return;
    const gen = S.envGen;
    const envId = S.envId;
    const token = takeWrite();
    if (!token) return;
    S.simpleNotice = null;
    const label = `删除「${provider.name}」`;
    try {
      const done = await postWrite(envPath(`${SIMPLE_META[product].prefix}/${provider.id}/delete`), { baseline: sec.baseline });
      if (!done || S.dead || gen !== S.envGen) return;
      S.simpleNotice = Object.assign({ env: envId, gen, product }, simpleNoticeFor(product, label, done.result));
    } finally {
      releaseWrite(token);
      if (!S.dead && gen === S.envGen) render();
    }
  }

  const simpleDtoFields = (provider) => ({
    name: provider.name,
    url: provider.base_url,
    mode: provider.egress.mode,
    keepProxy: provider.egress.mode === "proxy" && Boolean(provider.egress.proxy),
  });

  /** 新增 / 编辑 Codex 或 Antigravity 服务商对话框（使用 WebCrypto seal 加密提交）。 */
  function openSimpleProvider(product, provider, trigger) {
    const sec = simpleSection(product);
    if (writeHeld() || S.dead || !sec || !sec.supported || sec.repair || !sec.baseline) return;
    const meta = SIMPLE_META[product];
    const node = clear($("dlg-simple-provider"));
    const editing = Boolean(provider);
    const providerId = editing ? provider.id : null;
    let current = provider;
    let baseline = sec.baseline;
    let changes = [];
    let requireKey = false;
    let instance = 0;
    let saving = 0;
    let stale = false;
    let secrets = [];
    const dialog = {
      sync: () => {},
      onSnapshot: () => {},
      close() {
        if (node.open) node.close();
      },
      retire() {
        clearSecrets(secrets);
        secrets = [];
        instance += 1;
      },
    };
    ownDialog(node, dialog);
    node.onclose = () => {
      if (node.open) return;
      dialog.retire();
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };

    const draw = (draft) => {
      clearSecrets(secrets);
      clear(node);
      const my = ++instance;
      const errorBox = el("div", { class: "form-error", role: "alert", hidden: true });
      const showError = (text, action) => {
        clear(errorBox);
        errorBox.append(icon("alert", "sm"), el("span", { text }), action || null);
        errorBox.hidden = false;
      };
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true });

      const name = el("input", {
        class: "input",
        id: "s-name",
        value: draft ? draft.name : editing ? current.name : "",
        placeholder: editing ? "" : "留空则按域名自动命名",
        maxlength: "64",
        autocomplete: "off",
      });
      const url = el("input", {
        class: "input mono",
        id: "s-url",
        value: draft ? draft.url : editing ? current.base_url : "",
        placeholder: meta.urlPlaceholder,
        autocomplete: "off",
        spellcheck: "false",
      });
      const apiKey = el("input", {
        class: "input mono",
        id: "s-key",
        type: "password",
        autocomplete: "off",
        spellcheck: "false",
        placeholder: editing ? `已保存 ${current.credential}；留空表示保留原 Key` : "sk-…",
      });
      const proxyInput = el("input", {
        class: "input mono",
        id: "s-proxy",
        type: "password",
        "aria-label": "代理地址（可能含账号和密码）",
        placeholder: "http://127.0.0.1:7890",
        autocomplete: "off",
        spellcheck: "false",
      });
      if (draft) {
        apiKey.value = draft.apiKey;
        proxyInput.value = draft.proxy;
        draft.apiKey = "";
        draft.proxy = "";
      }
      secrets = [apiKey, proxyInput];

      const egressMode = draft ? draft.mode : editing ? current.egress.mode : "inherit";
      const egressRadios = el(
        "div",
        { class: "radios", id: "s-egress" },
        ...[
          ["inherit", "继承"],
          ["system", "跟随系统"],
          ["proxy", "指定地址"],
          ["direct", "直连"],
        ].map(([value, label]) => radio("s-egress", value, label, value === egressMode, false)),
      );
      const egressExtra = el("div", { class: "egress-extra" });
      const hasSavedProxy = editing && current.egress.mode === "proxy" && Boolean(current.egress.proxy);
      const keepProxy = el("input", { type: "checkbox", id: "s-keep-proxy", checked: draft ? draft.keepProxy && hasSavedProxy : hasSavedProxy });
      const activateBox = !editing ? el("input", { type: "checkbox", id: "s-activate", checked: draft ? draft.activate : false }) : null;

      const syncEgress = () => {
        clear(egressExtra);
        const checked = node.querySelector('input[name="s-egress"]:checked');
        const value = checked ? checked.value : "inherit";
        if (value === "proxy") {
          if (hasSavedProxy) {
            egressExtra.append(el("label", { class: "check" }, keepProxy, "保留已保存的代理 ", mono(current.egress.proxy)));
            proxyInput.disabled = keepProxy.checked;
          }
          egressExtra.append(proxyInput);
        } else {
          proxyInput.value = "";
          if (value === "inherit") egressExtra.append(el("span", { class: "hint", text: "使用 aitp upstream-proxy 的全局设置。" }));
        }
      };
      keepProxy.addEventListener("change", syncEgress);
      for (const input of egressRadios.querySelectorAll("input")) input.addEventListener("change", syncEgress);

      const testSlot = el("div", { class: "test-results" });
      const saveButton = el("button", { class: "btn primary", type: "submit", id: "s-save", text: "保存" });
      const testButton = editing ? el("button", { type: "button", class: "btn", id: "s-btn-test" }, icon("test", "sm"), "测试连接") : null;
      const deleteButton = editing && !current.active ? el("button", { type: "button", class: "btn ghost danger", id: "s-btn-delete" }, icon("trash", "sm"), "删除") : null;
      let testBusy = false;

      const readDraft = () => {
        const checked = node.querySelector('input[name="s-egress"]:checked');
        return {
          name: name.value.trim(),
          url: url.value.trim(),
          apiKey: apiKey.value,
          mode: checked ? checked.value : "inherit",
          proxy: proxyInput.value.trim(),
          keepProxy: Boolean(hasSavedProxy && keepProxy.checked),
          activate: Boolean(activateBox && activateBox.checked),
        };
      };

      const adoptButton = () =>
        el("button", {
          type: "button",
          class: "btn ghost",
          text: "按最新数据继续",
          "data-adopt": "1",
          on: {
            click: () => {
              if (my !== instance || S.dead || writeHeld() || saving !== 0) return;
              const freshSec = simpleSection(product);
              if (!freshSec || !freshSec.supported || freshSec.repair || !freshSec.baseline) return;
              const kept = readDraft();
              if (editing) {
                const latest = freshSec.providers.find((p) => p.id === providerId);
                if (!latest) {
                  showError("这个服务商已被删除；请关闭对话框。");
                  return;
                }
                const before = current;
                const shown = simpleDtoFields(before);
                const fresh = simpleDtoFields(latest);
                if (kept.name === shown.name) kept.name = fresh.name;
                if (kept.url === shown.url) kept.url = fresh.url;
                // 出口（方式、保留代理、新代理）作为整体合并：未改过则跟随最新数据。
                const egressEdited = kept.mode !== shown.mode || (kept.mode === "proxy" && (kept.keepProxy !== shown.keepProxy || kept.proxy !== ""));
                if (!egressEdited) {
                  kept.mode = fresh.mode;
                  kept.keepProxy = fresh.keepProxy;
                  kept.proxy = "";
                } else if (kept.keepProxy && before.egress.proxy !== latest.egress.proxy) {
                  kept.keepProxy = false;
                }
                changes = [];
                if (before.base_url !== latest.base_url) changes.push(`地址：${before.base_url} → ${latest.base_url}`);
                if (before.egress.mode !== latest.egress.mode || before.egress.proxy !== latest.egress.proxy)
                  changes.push(`出口：${egressText(before)} → ${egressText(latest)}`);
                if (before.name !== latest.name) changes.push(`名称：${before.name} → ${latest.name}`);
                const destinationChanged = originOf(before.base_url) !== originOf(latest.base_url);
                requireKey = requireKey || destinationChanged;
                if (destinationChanged) kept.apiKey = "";
                current = latest;
              }
              baseline = freshSec.baseline;
              stale = false;
              draw(kept);
            },
          },
        });

      dialog.sync = () => {
        if (my !== instance) return;
        const blocked = writeHeld() || S.dead || stale || saving !== 0;
        saveButton.disabled = writeHeld() || S.dead || saving !== 0;
        if (testButton) testButton.disabled = blocked || testBusy;
        if (deleteButton) deleteButton.disabled = blocked;
        for (const adopt of node.querySelectorAll("[data-adopt]")) adopt.disabled = writeHeld() || S.dead || saving !== 0;
      };
      dialog.onSnapshot = () => {
        if (my !== instance || !node.open) return;
        const freshSec = simpleSection(product);
        if (!freshSec || freshSec.repair) {
          dialog.close();
          return;
        }
        stale = freshSec.baseline !== baseline;
        clear(staleBox);
        staleBox.hidden = !stale;
        if (stale) {
          staleBox.append(icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；保存会被拒绝。核对后可按最新数据继续。" }), adoptButton());
          clear(testSlot);
        }
        dialog.sync();
      };

      if (testButton) {
        testButton.addEventListener("click", async () => {
          if (my !== instance || stale) return;
          if (!confirmPlain(current, "test")) return;
          testBusy = true;
          dialog.sync();
          clear(testSlot);
          testSlot.append(el("div", { class: "test-result" }, el("span", { class: "dot busy" }), el("span", { text: "正在测试 /health 可达性…" })));
          const done = await runSimpleTest(product, current);
          if (my !== instance) return;
          testBusy = false;
          dialog.sync();
          clear(testSlot);
          if (!done) return;
          const r = done.result;
          if (r.ok === true) {
            const detail = r.via === "health_lenient" ? `HTTP ${r.status} 可达（/health 未校验认证）` : `HTTP ${r.status} 健康检查通过`;
            testSlot.append(el("div", { class: "test-result ok" }, icon("check", "sm"), el("div", {}, el("div", { text: `${detail} · ${r.millis} ms` }))));
          } else {
            testSlot.append(el("div", { class: "test-result bad" }, icon("x", "sm"), el("div", {}, el("div", { text: r.failure ? stageText(r.failure) : r.error }))));
          }
        });
      }

      if (deleteButton) {
        deleteButton.addEventListener("click", async () => {
          if (my !== instance || stale || current.active) return;
          if (!confirm(`确定删除 ${meta.short} 服务商「${current.name}」？`)) return;
          const gen = S.envGen;
          const envId = S.envId;
          const token = takeWrite();
          if (!token) return;
          saving = token;
          dialog.sync();
          const label = `删除「${current.name}」`;
          const done = await postWrite(envPath(`${meta.prefix}/${current.id}/delete`), { baseline });
          saving = 0;
          releaseWrite(token);
          if (!done || my !== instance || gen !== S.envGen) return;
          if (done.result.status === 200 && validSimpleWrite(done.result.data)) {
            S.simpleNotice = Object.assign({ env: envId, gen, product }, simpleNoticeFor(product, label, done.result));
            dialog.close();
            render();
          } else {
            const conflict = done.result.data && done.result.data.error === "baseline";
            showError(errorText(done.result), conflict ? adoptButton() : null);
          }
        });
      }

      async function save() {
        if (my !== instance || S.dead) return;
        errorBox.hidden = true;
        if (stale) {
          showError("数据已被其他操作改变；先按最新数据继续。", adoptButton());
          return;
        }
        const gen = S.envGen;
        const envId = S.envId;
        const draft = readDraft();
        if (!draft.url) {
          showError("请填写服务商地址");
          return;
        }
        if (!editing && !draft.apiKey) {
          showError("请填写 API Key");
          return;
        }
        if (editing && !draft.name) {
          showError("名称不能为空");
          return;
        }
        if (editing) {
          const originChanged = originOf(draft.url) !== originOf(current.base_url);
          if ((requireKey || originChanged) && !draft.apiKey) {
            showError("地址的域名、端口或协议已改变：请重新填写 API Key。");
            return;
          }
        }
        if (draft.mode === "proxy" && !draft.keepProxy && !draft.proxy) {
          showError("请填写代理地址，或选择其他出口");
          return;
        }
        const path = editing ? envPath(`${meta.prefix}/${current.id}/edit`) : envPath(meta.prefix);
        const token = takeWrite();
        if (!token) return;
        saving = token;
        dialog.sync();
        const payload = { baseline };
        try {
          if (!editing) {
            if (draft.name) payload.name = draft.name;
            payload.base_url = draft.url;
            payload.api_key = await seal(path, baseline, draft.apiKey, "api_key");
            payload.egress = draft.mode === "proxy" ? { mode: "proxy", proxy: await seal(path, baseline, draft.proxy, "proxy") } : { mode: draft.mode };
            payload.activate = draft.activate;
          } else {
            if (draft.name !== current.name) payload.name = draft.name;
            if (draft.url !== current.base_url) payload.base_url = draft.url;
            payload.api_key = draft.apiKey ? await seal(path, baseline, draft.apiKey, "api_key") : null;
            if (draft.mode === "proxy") {
              if (draft.keepProxy) {
                if (current.egress.mode !== "proxy") payload.egress = { mode: "proxy", keep: true };
              } else {
                payload.egress = { mode: "proxy", proxy: await seal(path, baseline, draft.proxy, "proxy") };
              }
            } else if (draft.mode !== current.egress.mode) {
              payload.egress = { mode: draft.mode };
            }
          }
        } catch (_) {
          saving = 0;
          releaseWrite(token);
          showError("加密凭证失败；请重新运行 aitp ui");
          return;
        } finally {
          draft.apiKey = "";
          draft.proxy = "";
        }
        const label = editing ? `保存「${draft.name || current.name}」` : `新增 ${meta.short} 服务商「${draft.name || "（自动命名）"}」`;
        const done = await postWrite(path, payload);
        saving = 0;
        releaseWrite(token);
        if (!done || my !== instance || gen !== S.envGen) return;
        const result = done.result;
        if (result.status === 200 && validSimpleWrite(result.data)) {
          clearSecrets(secrets);
          S.simpleNotice = Object.assign({ env: envId, gen, product }, simpleNoticeFor(product, label, result));
          dialog.close();
          render();
          return;
        }
        const conflict = result.data && result.data.error === "baseline";
        showError(errorText(result), conflict ? adoptButton() : null);
      }

      const footLeft = editing ? el("div", { class: "row-gap" }, testButton, deleteButton) : el("span", { class: "hint", text: "凭证在浏览器端加密后提交。" });
      node.append(
        el(
          "form",
          {
            method: "dialog",
            novalidate: true,
            on: {
              submit: (event) => {
                event.preventDefault();
                save();
              },
            },
          },
          el(
            "div",
            { class: "dlg-head" },
            el("h3", { id: "dlg-simple-title", text: editing ? `编辑 ${meta.short}「${current.name}」` : `新增 ${meta.short} 服务商` }),
            el("p", { text: editing ? "留空 API Key 表示保留已保存的凭证。修改当前激活项会自动热重载。" : "支持同一地址保存多个账号（使用不同名称区分），随时一键热切换。" }),
          ),
          el(
            "div",
            { class: "dlg-body" },
            changes.length
              ? el(
                  "div",
                  { class: "banner warn" },
                  icon("alert"),
                  el(
                    "div",
                    { class: "grow" },
                    el("div", { text: "这个服务商已被其他操作修改（以下为最新数据）：" }),
                    ...changes.map((line) => el("div", { class: "mono", text: line })),
                    requireKey ? el("div", { text: "地址的域名、端口或协议已改变：请重新填写 API Key。" }) : null,
                  ),
                )
              : null,
            el("div", { class: "two" }, el("div", { class: "field" }, el("label", { for: "s-name", text: "名称" }), name), el("div", { class: "field" }, el("label", { for: "s-url", text: "地址" }), url)),
            el("p", { class: "hint", text: meta.urlHint }),
            el(
              "div",
              { class: "field" },
              el("label", { for: "s-key" }, "API Key", editing && !requireKey ? null : el("span", { class: "req", text: " *" })),
              apiKey,
              editing ? el("span", { class: "hint", text: "修改地址的域名、端口或协议时必须重新填写 API Key。" }) : null,
            ),
            el("div", { class: "field" }, el("span", { class: "label", text: "出口代理" }), egressRadios, egressExtra),
            activateBox ? el("label", { class: "check" }, activateBox, "保存后立即设为当前服务商") : null,
            testSlot,
            staleBox,
            errorBox,
          ),
          el(
            "div",
            { class: "dlg-foot" },
            footLeft,
            el("div", { class: "right" }, el("button", { type: "button", class: "btn ghost", text: "取消", on: { click: () => dialog.close() } }), saveButton),
          ),
        ),
      );
      syncEgress();
      dialog.sync();
    };
    draw(null);
    node.showModal();
    const first = node.querySelector("#s-name");
    if (first) first.focus();
  }

  // ---------------------------------------------------------------- 添加目录
  const ADD_OUTCOMES = ["done", "unconfirmed", "overridden", "timed_out", "failed"];
  const OP_ID = /^[A-Za-z0-9_-]{1,128}$/;

  function validPreflight(data) {
    return data && data.ok === true && isStr(data.dir) && data.dir !== "" && isStr(data.id) && /^claude-[0-9a-f]{24}$/.test(data.id) && isStr(data.op) && OP_ID.test(data.op);
  }

  /**
   * 添加结果：三项分别读取，缺键或类型不对的那一项是“未知”（null），从不当成 false；
   * 只要有一项不完整，整体标为不完整。
   */
  function readAddResult(data) {
    const tri = (key) => (data && has(data, key) && (data[key] === null || isBool(data[key])) ? data[key] : undefined);
    const fields = { created: tri("created"), registered: tri("registered"), running: tri("running") };
    const complete = Boolean(data) && isBool(data.ok) && ADD_OUTCOMES.includes(data.outcome) && Object.values(fields).every((v) => v !== undefined) && strOrNull(data.message);
    for (const key of Object.keys(fields)) if (fields[key] === undefined) fields[key] = null;
    return Object.assign(fields, { complete, ok: complete ? data.ok : null, outcome: complete ? data.outcome : null, message: data && isStr(data.message) ? data.message : null });
  }

  /** 单引号包起来（含特殊字符时），可直接粘贴到 sh / zsh / bash。 */
  function shellQuote(text) {
    return /^[A-Za-z0-9_@%+=:,./-]+$/.test(text) ? text : `'${text.replace(/'/g, "'\\''")}'`;
  }

  /**
   * 添加并初始化一个 Claude 目录（v1：base URL + Bearer Key）。两步：
   * 1. 预检只送目录，服务端返回规范化目录、期望的环境 id 和一次性操作 id；
   * 2. 确认后用第 1 步那一刻冻结的表单值（不是当前输入框）密封 Key 并提交。
   * 进行中不能关闭；结束后（不论结果）重新读取环境列表。
   */
  function openAddEnv(trigger) {
    if (writeHeld() || S.dead || !S.envs || !S.envs.can_add) return;
    const node = clear($("dlg-env"));
    let instance = 0;
    let busy = false;
    let frozen = null; // 第 1 步提交时的 {dir, base_url, key}
    let pre = null; // 预检结果 {dir, id, op}
    let added = null; // 第 2 步的结果
    const dialog = {
      global: true,
      sync: () => {},
      onSnapshot: () => {},
      onEnvs: () => {},
      close() {
        if (node.open) node.close();
      },
      retire() {
        instance += 1;
        if (frozen) frozen.key = "";
        frozen = null;
        pre = null;
        clearSecrets([...node.querySelectorAll("input")]);
      },
    };
    ownDialog(node, dialog);
    // 预检或提交进行中：Esc 不关闭（结果要显示在这里）。
    node.oncancel = (event) => {
      if (busy) event.preventDefault();
    };
    node.onclose = () => {
      if (node.open) return;
      dialog.retire();
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };

    const dir = el("input", { class: "input mono", id: "e-dir", placeholder: "/path/to/project/.claude", autocomplete: "off", spellcheck: "false" });
    const url = el("input", { class: "input mono", id: "e-url", placeholder: "https://example.com/api", autocomplete: "off", spellcheck: "false" });
    const key = el("input", { class: "input mono", id: "e-key", type: "password", placeholder: "sk-…", autocomplete: "off", spellcheck: "false" });
    // 结果页不再显示输入框（那里可能已不是提交的值）；提交的值见上方的确认摘要。
    const fields = el(
      "div",
      { class: "env-fields" },
      el("div", { class: "field" }, el("label", { for: "e-dir", text: "Claude 配置目录（CLAUDE_CONFIG_DIR）" }), dir, el("span", { class: "hint", text: "不能是默认的 ~/.claude、~/.codex，不能在 AITP 数据目录里，也不能与已有环境的目录重叠。目录不存在时会创建。" })),
      el("div", { class: "two" }, el("div", { class: "field" }, el("label", { for: "e-url", text: "服务商地址" }), url), el("div", { class: "field" }, el("label", { for: "e-key" }, "API Key", el("span", { class: "req", text: " *" })), key)),
    );
    const errorBox = el("div", { class: "form-error", role: "alert", id: "e-error", hidden: true });
    const showError = (text) => {
      clear(errorBox);
      errorBox.append(icon("alert", "sm"), el("span", { text }));
      errorBox.hidden = false;
    };
    const step = el("div", { class: "env-step" });
    const back = el("button", { type: "button", class: "btn ghost", id: "e-back", text: "返回修改" });
    const next = el("button", { type: "submit", class: "btn primary", id: "e-next", text: "检查目录" });
    const cancel = el("button", { type: "button", class: "btn ghost", id: "e-cancel", text: "取消", on: { click: () => dialog.close() } });

    dialog.sync = () => {
      const form = pre === null && added === null;
      for (const input of [dir, url, key]) input.disabled = busy || !form || S.dead;
      next.disabled = busy || S.dead || added !== null || (pre !== null && writeHeld());
      next.hidden = added !== null;
      back.hidden = pre === null || added !== null;
      back.disabled = busy;
      cancel.disabled = busy;
      cancel.textContent = added !== null ? "关闭" : "取消";
      fields.hidden = added !== null;
      for (const button of node.querySelectorAll("[data-goto]")) button.disabled = busy || writeHeld() || S.dead || !envById(button.dataset.goto);
    };
    dialog.onEnvs = () => dialog.sync();

    const toForm = (message) => {
      if (frozen) frozen.key = "";
      frozen = null;
      pre = null;
      next.textContent = "检查目录";
      clear(step);
      if (message) showError(message);
      dialog.sync();
    };
    back.addEventListener("click", () => toForm(null));

    const showConfirm = () => {
      clear(step);
      next.textContent = "添加并初始化";
      step.append(
        el(
          "div",
          { class: "diff", id: "e-confirm" },
          el("span", { class: "k", text: "目录" }),
          mono(pre.dir),
          el("span", { class: "k", text: "环境" }),
          mono(pre.id),
          el("span", { class: "k", text: "服务商" }),
          el("span", {}, mono(frozen.base_url), " · Bearer"),
        ),
        pre.dir !== frozen.dir ? el("p", { class: "hint", text: `规范化后的目录与输入不同（输入：${frozen.dir}）；将使用上面的目录。` }) : null,
        el("p", { class: "hint", text: "确认后会在这个目录初始化 Claude 配置，并为它启动一个独立的代理。" }),
      );
    };

    const line = (value, yes, no, unsure) =>
      el("li", { "data-state": value === true ? "yes" : value === false ? "no" : "unknown" }, icon(value === true ? "check" : value === false ? "x" : "alert", "sm"), el("span", { text: value === true ? yes : value === false ? no : unsure }));

    /** 结果只按提交时的快照 sent（目录、环境 id）显示。 */
    const showResult = (r, status, sent) => {
      const summary = node.querySelector("#e-confirm");
      clear(step);
      if (summary) step.append(summary);
      const id = sent.id;
      const dirText = sent.dir;
      if (status !== 200) step.append(banner("bad", "alert", `结果未知（HTTP ${status}）；下面以重新读取的环境列表为准。`));
      else if (!r.complete) step.append(banner("bad", "alert", "结果未知（响应不完整）；缺少的项显示为“未知”，以环境列表为准。"));
      else if (r.outcome === "timed_out") step.append(banner("warn", "alert", "初始化超过 120 秒，已终止；下面是重新观察到的落盘状态。"));
      else if (r.outcome === "failed") step.append(banner("bad", "alert", `初始化没有完成${r.message ? `：${r.message}` : ""}。`));
      else if (r.outcome === "unconfirmed") step.append(banner("warn", "alert", `初始化没有确认完成${r.message ? `：${r.message}` : ""}`));
      else if (r.outcome === "overridden") step.append(banner("warn", "alert", `启停被随后的操作改变${r.message ? `：${r.message}` : ""}`));
      else if (r.ok === false && r.message) step.append(banner("warn", "alert", r.message));
      step.append(
        el(
          "ul",
          { class: "consequences add-result", id: "e-result" },
          line(r.created, "已添加：目录已初始化", "未添加：目录没有初始化", "是否已添加：未知"),
          line(r.registered, "已登记到后台服务", "未登记到后台服务", "是否已登记：未知"),
          line(r.running, "代理运行中", "代理未运行（可在环境页启动）", "代理是否运行：未知"),
        ),
      );
      if (r.created !== false && dirText) {
        const command = `export CLAUDE_CONFIG_DIR=${shellQuote(dirText)}`;
        step.append(
          el(
            "div",
            { class: "banner info", id: "e-hint" },
            el(
              "div",
              { class: "grow" },
              el("p", { class: "hint-text", text: "Claude Code 只有在项目里 CLAUDE_CONFIG_DIR 指向这个目录时才会使用它，例如在项目的 direnv .envrc 里写：" }),
              el("div", { class: "cmd" }, el("code", { text: command }), copyButton(command, "e-hint-copy")),
              el("p", { class: "hint-text", text: "之前借用默认环境代理的 Claude Code 会话需要重开。" }),
            ),
          ),
        );
      }
      if (id) step.append(el("div", { class: "row-gap" }, el("button", { type: "button", class: "btn", "data-goto": id, id: "e-goto", text: "切换到这个环境", on: { click: () => { dialog.close(); switchEnv(id); } } })));
      dialog.sync();
    };

    async function submit() {
      if (busy || added !== null || S.dead) return;
      errorBox.hidden = true;
      const my = instance;
      if (pre === null) {
        // 第 1 步：冻结本次提交的表单值，只把目录发给预检。
        const values = { dir: dir.value.trim(), base_url: url.value.trim(), key: key.value };
        if (!values.dir || !values.base_url || !values.key) {
          values.key = "";
          showError("目录、地址和 Key 都要填写");
          return;
        }
        frozen = values;
        busy = true;
        dialog.sync();
        let result;
        try {
          result = await call("POST", "/api/environments/preflight", { dir: frozen.dir });
        } catch (error) {
          if (error instanceof Dead) return;
          throw error;
        } finally {
          busy = false;
        }
        if (my !== instance || S.dead) return;
        if (result.status === 200 && validPreflight(result.data)) {
          pre = { dir: result.data.dir, id: result.data.id, op: result.data.op };
          showConfirm();
          dialog.sync();
          return;
        }
        toForm(result.status === 200 ? "检查结果不完整；没有添加，请重试" : errorText(result, "未添加"));
        return;
      }
      // 第 2 步：用冻结的值和预检结果提交；当前输入框的内容不参与。
      // 写令牌和 busy 一直持有到结果（或退回表单）已经显示：这期间不能再次提交、
      // 返回或取消。预检结果在这里被消耗成不可变的快照，结果只按这份快照显示。
      const token = takeWrite();
      if (!token) return;
      busy = true;
      const sent = Object.freeze({ dir: pre.dir, id: pre.id, op: pre.op, base_url: frozen.base_url });
      const secret = frozen.key;
      frozen.key = "";
      // 操作 id 只用一次：之后再提交必须重新预检。
      pre = null;
      dialog.sync();
      const path = "/api/environments";
      try {
        let credential;
        try {
          credential = await seal(path, `${sent.dir}\n${sent.base_url}\n${sent.op}`, secret);
        } catch (_) {
          if (my === instance) toForm("加密凭证失败；请重新运行 aitp ui");
          return;
        }
        let result;
        try {
          result = await call("POST", path, { op: sent.op, id: sent.id, dir: sent.dir, base_url: sent.base_url, credential }, { write: true });
        } catch (error) {
          if (error instanceof Dead) return;
          throw error;
        }
        // 写后读：不论结果，都重新读取环境列表和当前环境的快照（POST 返回之前发出的
        // 读取已被丢弃）。
        await Promise.all([refreshEnvs(), refresh()]);
        if (my !== instance || S.dead) return;
        clearSecrets([key]);
        if (result.status === 200) {
          added = readAddResult(result.data);
          showResult(added, 200, sent);
          return;
        }
        if (result.status >= 500) {
          added = readAddResult(null);
          showResult(added, result.status, sent);
          return;
        }
        // 明确拒绝（什么都没写）：回到第 1 步，预检结果作废，要重新检查。
        toForm(errorText(result, "未添加"));
      } finally {
        busy = false;
        releaseWrite(token);
        if (my === instance && !S.dead) dialog.sync();
      }
    }

    node.append(
      el(
        "form",
        { method: "dialog", novalidate: true, on: { submit: (event) => { event.preventDefault(); submit(); } } },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-env-title", text: "添加目录" }), el("p", { text: "为一个项目添加独立的 Claude 环境。这个版本只支持自定义服务商：地址 + Bearer Key。" })),
        el(
          "div",
          { class: "dlg-body" },
          fields,
          step,
          errorBox,
        ),
        el("div", { class: "dlg-foot" }, back, el("div", { class: "right" }, cancel, next)),
      ),
    );
    dialog.sync();
    node.showModal();
    dir.focus();
  }

  // ---------------------------------------------------------------- 诊断
  async function copyDiagnostics(event) {
    const trigger = event && event.currentTarget;
    let result;
    try {
      result = await call("GET", envPath("diagnostics"), undefined, { text: true });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    // 读取期间切换了环境：这份诊断属于另一个环境，不复制。
    if (S.dead || result.gen !== S.envGen) return;
    if (result.status !== 200 || !isStr(result.data)) {
      toast("读取诊断信息失败", "bad");
      return;
    }
    const copied = await copyText(result.data);
    if (S.dead || result.gen !== S.envGen) return;
    if (copied) {
      toast("已复制诊断信息（已脱敏）", "ok");
      return;
    }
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
    const dialog = { sync() {}, onSnapshot() {}, close() { if (node.open) node.close(); }, retire() {} };
    ownDialog(node, dialog);
    node.onclose = () => {
      // 关闭事件是异步派发的：对话框已被重新打开时，这是上一次关闭的事件，什么都不做。
      if (node.open) return;
      S.dialogs.delete(dialog);
      clear(node);
      restoreFocus(trigger);
    };
    node.showModal();
  }

  // ---------------------------------------------------------------- 吐司
  let toastTimer = null;
  /** 切换环境时清掉旧环境的提示和它的计时器。 */
  function clearToast() {
    clearTimeout(toastTimer);
    toastTimer = null;
    const node = $("toast");
    if (node) {
      clear(node);
      node.className = "toast";
    }
  }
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
