/* AITP 管理页。数据只来自本机 127.0.0.1 上的 `aitp ui` 进程。
 *
 * 规则（规格 §7 / §11.3）：
 * - 所有面板都由同一份快照（一次 GET /api/snapshot）渲染；每次写操作后
 *   都重新读取快照。
 * - 每个请求有序号；比最近一次写操作更早发出的读取结果一律丢弃。
 * - 缺失的字段显示为“未知”，从不当作 0、false 或隐藏。
 * - 测试/模型结果绑定服务商 ID 和基线，基线变化后作废。
 * - 凭证只存在于打开的对话框里，并在浏览器内加密后提交；关闭、保存、
 *   会话结束都会清空。加密密钥来自登录时一次性交付的 seal，之后不再发送。
 * - 任何网络错误都让页面失效：不重连、不重读，请重新运行 aitp ui。
 * - 渲染只用 textContent / DOM API，不拼 HTML。
 */
"use strict";

(() => {
  // ---------------------------------------------------------------- 主题
  const root = document.documentElement;
  let savedTheme = null;
  try {
    savedTheme = localStorage.getItem("aitp-theme");
  } catch (_) {
    savedTheme = null;
  }
  root.dataset.theme =
    savedTheme === "light" || savedTheme === "dark"
      ? savedTheme
      : matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light";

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
  /** 缺失的键显示为“未知”。 */
  const has = (object, key) => object !== null && typeof object === "object" && Object.prototype.hasOwnProperty.call(object, key);

  // ---------------------------------------------------------------- 状态
  const S = {
    session: null,
    key: null,
    dead: false,
    seq: 0,
    lastWriteSeq: 0,
    appliedSeq: 0,
    snap: null,
    view: "profiles",
    selected: null,
    switching: null,
    writing: false,
    results: new Map(),
    netSeq: new Map(),
    notice: null,
    poll: null,
    dialogWatch: null,
  };

  class Dead extends Error {}

  // ---------------------------------------------------------------- 会话与请求
  function goDead(message) {
    if (S.dead) return;
    S.dead = true;
    S.session = null;
    S.key = null;
    if (S.poll) clearInterval(S.poll);
    for (const dialog of document.querySelectorAll("dialog")) {
      if (dialog.open) dialog.close();
      clear(dialog);
    }
    for (const input of document.querySelectorAll("input, textarea")) input.value = "";
    for (const control of document.querySelectorAll("button, input, select, textarea")) control.disabled = true;
    const veil = clear($("dead"));
    veil.append(
      el(
        "div",
        { class: "card" },
        el("h2", { text: "连接已断开" }),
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
    if (response.status === 401 && path !== "/api/session") {
      goDead("会话已失效（aitp ui 可能已退出或重启）；重新运行 aitp ui。");
      throw new Dead();
    }
    return { seq, status: response.status, data };
  }

  function b64urlDecode(text) {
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

  async function deriveKey(seal) {
    const raw = b64urlDecode(seal);
    const base = await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
    raw.fill(0);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("aitp-ui-cred-v1") },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
  }

  /** 凭证在浏览器内加密：AAD = 方法 + 路径 + 基线。 */
  async function seal(path, baseline, plain) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(plain);
    const ct = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: "AES-GCM", iv: nonce, additionalData: new TextEncoder().encode(`POST\n${path}\n${baseline}`) },
        S.key,
        data,
      ),
    );
    data.fill(0);
    return { nonce: b64urlEncode(nonce), ct: b64urlEncode(ct) };
  }

  // ---------------------------------------------------------------- 登录
  function showLogin(message) {
    $("strip").hidden = true;
    $("rail").hidden = true;
    const main = clear($("main"));
    const input = el("input", {
      class: "input mono",
      id: "code",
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
            submit.disabled = false;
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

  async function login(code) {
    let result;
    try {
      result = await call("POST", "/api/session", { code });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (result.status === 200 && result.data && typeof result.data.session === "string" && typeof result.data.seal === "string") {
      S.session = result.data.session;
      // 凭证密钥只在这里交付一次，之后从不随请求发送。
      S.key = await deriveKey(result.data.seal);
      result.data.seal = null;
      $("strip").hidden = false;
      $("rail").hidden = false;
      await refresh();
      if (S.dead) return;
      S.poll = setInterval(() => {
        refresh().catch(() => {});
      }, 5000);
      return;
    }
    const messages = {
      code_refused: "登录码不对。",
      code_gone: "登录码已使用或已过期；重新运行 aitp ui。",
    };
    const message =
      result.status === 429
        ? "尝试过于频繁，请稍后再试。"
        : (result.data && messages[result.data.error]) || "登录失败；重新运行 aitp ui。";
    showLogin(message);
  }

  // ---------------------------------------------------------------- 快照
  async function refresh() {
    let result;
    try {
      result = await call("GET", "/api/snapshot");
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    // 比最近一次写操作（或已采用的快照）更早发出的读取：丢弃。
    if (result.seq < S.lastWriteSeq || result.seq < S.appliedSeq) return;
    if (result.status !== 200 || !validSnapshot(result.data)) {
      toast("读取状态失败（快照不完整）", "bad");
      return;
    }
    S.appliedSeq = result.seq;
    S.snap = result.data;
    // 绑定旧基线的测试结果作废；旧修订的操作结论撤下。
    for (const [id, item] of S.results) if (item.baseline !== S.snap.baseline) S.results.delete(id);
    if (S.notice && S.notice.revision !== S.snap.revision) S.notice = null;
    render();
    if (S.dialogWatch) S.dialogWatch(S.snap);
  }

  /** 快照必须带齐这些键；缺键不当成空、0 或 false。 */
  function validSnapshot(data) {
    if (!data || data.ok !== true || (data.mode !== "ok" && data.mode !== "repair")) return false;
    for (const key of ["baseline", "revision", "saved_active", "settings", "proxy", "receipt", "listen"]) if (!has(data, key)) return false;
    if (!Array.isArray(data.providers) || !Array.isArray(data.profiles)) return false;
    for (const provider of data.providers)
      for (const key of ["id", "name", "template", "base_url", "auth", "credential", "egress", "source", "active"])
        if (!has(provider, key)) return false;
    for (const provider of data.providers) if (!has(provider.egress, "mode")) return false;
    for (const profile of data.profiles) for (const key of ["id", "name", "provider_id", "active"]) if (!has(profile, key)) return false;
    return true;
  }

  const providers = () => (S.snap && Array.isArray(S.snap.providers) ? S.snap.providers : []);
  const profiles = () => (S.snap && Array.isArray(S.snap.profiles) ? S.snap.profiles : []);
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
    foreign: ["warn", "Claude Code 指向别的代理"],
    not_connected: ["idle", "Claude Code 未接入"],
    unknown: ["idle", "Claude Code 设置无法读取"],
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

  function proxyLine(state, revision, target) {
    const pieces = {
      applied: `代理已生效（revision ${revision}）`,
      not_running: "代理未运行，启动后生效",
      superseded: `revision ${target} 已被后续操作取代（当前 revision ${revision === null || revision === undefined ? "未知" : revision}）`,
      refused: "代理拒绝了这次修改；运行 aitp doctor 查看原因",
      timed_out: `代理 8 秒内没有确认生效（代理当前生效 revision ${revision === null || revision === undefined ? "未知" : revision}）；运行 aitp doctor 查看`,
      foreign: "监听地址上不是本环境的 AITP 代理；运行 aitp doctor 查看",
      user_mismatch: "后台代理以另一个系统用户运行，读不到这里的配置",
      unconfirmed: "无法确认代理是否生效；运行 aitp doctor 查看",
    };
    return pieces[state] || "代理状态未知；运行 aitp doctor 查看";
  }

  function stageText(failure) {
    const base = STAGE_TEXT[failure.stage] || "失败";
    if (failure.stage === "http" && typeof failure.status === "number") {
      if (failure.status === 401 || failure.status === 403)
        return `服务商返回 HTTP ${failure.status}：这个接口拒绝了凭证（不代表订阅或账号失效）`;
      if (failure.status >= 300 && failure.status < 400) return `服务商返回 HTTP ${failure.status} 重定向（不跟随）`;
      return `服务商返回 HTTP ${failure.status}`;
    }
    return base;
  }

  // ---------------------------------------------------------------- 渲染
  function render() {
    if (S.dead || !S.snap) return;
    renderStrip();
    renderRail();
    renderMain();
  }

  function stripItem(...children) {
    return el("div", { class: "strip-item" }, ...children);
  }

  function renderStrip() {
    const snap = S.snap;
    const strip = clear($("strip"));
    const theme = root.dataset.theme;
    strip.append(el("div", { class: "brand" }, icon("logo"), "AITP"));
    const proxy = has(snap, "proxy") ? snap.proxy : null;
    const [dotClass, proxyText] = proxy && PROXY_STATE[proxy.state] ? PROXY_STATE[proxy.state] : ["idle", "代理状态未知"];
    strip.append(
      stripItem(
        el("span", { class: `dot ${dotClass}` }),
        proxyText,
        has(snap, "listen") && snap.listen ? mono(snap.listen, "hide-sm") : null,
      ),
    );
    strip.append(el("span", { class: "strip-sep" }));
    const saved = has(snap, "revision") ? snap.revision : undefined;
    const applied = proxy && has(proxy, "applied_revision") ? proxy.applied_revision : undefined;
    const pending = proxy && proxy.state === "pending";
    const rev = el("div", {
      class: pending ? "strip-item rev pending" : "strip-item rev",
      title: "已保存的修订号 → 代理实际在用的修订号",
    });
    if (pending) rev.append(el("span", { class: "dot busy" }));
    rev.append(
      "已保存 ",
      saved === undefined ? unknown() : saved === null ? mono("—") : mono(`r${saved}`),
      el("span", { class: "arrow", text: "→" }),
      "已生效 ",
      applied === undefined || applied === null ? (proxy && proxy.state === "not_running" ? mono("—", "applied") : unknown()) : mono(`r${applied}`, "applied"),
    );
    strip.append(rev);
    strip.append(el("span", { class: "strip-sep" }));
    const active = has(snap, "saved_active") ? snap.saved_active : undefined;
    const activeProfile = active ? profileById(active) : null;
    strip.append(
      stripItem(
        "当前配置 ",
        el("strong", {
          text: active === undefined ? "未知" : active === null ? "无" : activeProfile ? activeProfile.name : active,
        }),
      ),
    );
    strip.append(el("span", { class: "strip-sep hide-sm" }));
    const [settingsDot, settingsText] = SETTINGS_TEXT[snap.settings] || ["idle", "Claude Code 状态未知"];
    strip.append(el("div", { class: "strip-item hide-sm" }, el("span", { class: `dot ${settingsDot}` }), settingsText));
    strip.append(el("span", { class: "spacer" }));
    strip.append(
      el(
        "button",
        {
          class: "icon-btn",
          "aria-label": "复制诊断信息",
          title: "复制诊断信息（已脱敏）",
          on: { click: copyDiagnostics },
        },
        icon("doc"),
      ),
    );
    strip.append(
      el(
        "button",
        {
          class: "icon-btn",
          "aria-label": theme === "dark" ? "切换到浅色" : "切换到深色",
          on: {
            click: () => {
              const next = root.dataset.theme === "dark" ? "light" : "dark";
              root.dataset.theme = next;
              try {
                localStorage.setItem("aitp-theme", next);
              } catch (_) {
                /* 无法保存主题也没关系 */
              }
              renderStrip();
            },
          },
        },
        icon(theme === "dark" ? "sun" : "moon"),
      ),
    );
  }

  function healthOf(providerId) {
    const result = S.results.get(providerId);
    if (!result || result.baseline !== S.snap.baseline) return ["idle", "未测试", null];
    if (result.busy) return ["busy", "测试中", null];
    if (result.ok) return ["ok", "可用", result.millis];
    return ["bad", "异常", null];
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
    const title = S.view === "profiles" ? "配置" : "服务商";
    rail.append(
      el(
        "div",
        { class: "rail-head" },
        el("span", { text: title }),
        S.view === "providers"
          ? el(
              "button",
              { class: "icon-btn", "aria-label": "新增服务商", disabled: repair || S.writing, on: { click: () => openProvider(null, "custom") } },
              icon("plus", "sm"),
            )
          : null,
      ),
    );
    const list = el("ul", { class: "rail-list" });
    if (repair) {
      rail.append(list);
      return;
    }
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
                "aria-current": String(profile.id === S.selected),
                on: {
                  click: () => {
                    S.selected = profile.id;
                    render();
                  },
                },
              },
              el("span", { class: S.switching === profile.id ? "dot busy" : `dot ${dot}`, title: label }),
              el(
                "span",
                {},
                el("span", { class: "name", text: profile.name }),
                el("span", { class: "sub mono", text: provider ? provider.base_url.replace(/^https?:\/\//, "") : "未知服务商" }),
              ),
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
              { class: "rail-item", "aria-current": "false", on: { click: () => openProvider(provider) } },
              el("span", { class: `dot ${dot}`, title: label }),
              el(
                "span",
                {},
                el("span", { class: "name", text: provider.name }),
                el("span", { class: "sub", text: `${provider.template === "official" ? "Claude 官方" : "自定义"} · ${egressText(provider)}` }),
              ),
              provider.source === "one_click" ? el("span", { class: "tag", text: "一键" }) : null,
            ),
          ),
        );
      }
    }
    rail.append(list);
  }

  function egressText(provider) {
    if (!provider.egress || !has(provider.egress, "mode")) return "出口未知";
    const label = EGRESS_TEXT[provider.egress.mode] || provider.egress.mode;
    return provider.egress.mode === "proxy" && provider.egress.proxy ? `${label} ${provider.egress.proxy.replace(/^http:\/\//, "")}` : label;
  }

  function banner(kind, iconId, ...content) {
    return el("div", { class: `banner ${kind}` }, iconId ? icon(iconId) : null, el("span", { class: "grow" }, ...content));
  }

  function topBanners() {
    const snap = S.snap;
    const nodes = [];
    if (S.notice) nodes.push(banner(S.notice.kind, S.notice.kind === "ok" ? "check" : "alert", S.notice.text));
    if (S.switching) {
      const target = profileById(S.switching);
      nodes.push(
        el(
          "div",
          { class: "banner busy" },
          el("span", { class: "dot busy" }),
          el("span", { class: "grow", text: `正在切换到「${target ? target.name : S.switching}」：等待代理确认…` }),
        ),
      );
    }
    const proxy = snap.proxy || {};
    if (proxy.state === "pending" && !S.switching) {
      nodes.push(
        banner(
          "warn",
          "alert",
          "配置已保存为 ",
          mono(`r${snap.revision}`),
          "，代理当前生效的是 ",
          proxy.applied_revision === null || proxy.applied_revision === undefined ? unknown() : mono(`r${proxy.applied_revision}`),
          "。代理通常几秒内应用；如果一直没有生效，运行 aitp doctor 查看。",
        ),
      );
    }
    if (proxy.state === "refused") nodes.push(banner("bad", "alert", "代理拒绝了已保存的配置；运行 aitp doctor 查看原因。"));
    if (snap.settings !== "this_instance" && snap.mode !== "repair") {
      const text =
        snap.settings === "taken_over"
          ? "Claude Code 由另一个程序接管；AITP 不会抢回它的设置。切换配置不可用。"
          : snap.settings === "unknown"
            ? "Claude Code 的设置无法读取；切换配置不可用。"
            : "Claude Code 未接入：运行一键命令或 aitp init。接入前不能切换配置。";
      nodes.push(banner("info", "alert", text));
    }
    if (snap.notice) nodes.push(banner("warn", "alert", snap.notice));
    return nodes;
  }

  function renderMain() {
    const main = clear($("main"));
    const snap = S.snap;
    if (snap.mode === "repair") {
      main.append(renderRepair(snap.repair || {}));
      return;
    }
    if (!providers().length) {
      main.append(renderEmpty());
      return;
    }
    if (S.view === "profiles") main.append(renderProfile());
    else main.append(renderProviders());
  }

  function copyButton(text) {
    return el(
      "button",
      {
        class: "icon-btn",
        "aria-label": "复制",
        on: { click: () => copyText(text).then((ok) => toast(ok ? "已复制" : "复制失败，请手动选择文字", ok ? "ok" : "bad")) },
      },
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
        el("p", { text: has(repair, "message") ? repair.message : "原因未知" }),
        el("p", { text: "网页不会替你恢复或修改。请在终端运行：" }),
        el("div", { class: "cmd" }, el("code", { text: repair.command || "aitp doctor" }), copyButton(repair.command || "aitp doctor")),
        el("p", { text: "修复后，重新运行 aitp ui。" }),
      ),
    );
  }

  function renderEmpty() {
    return el(
      "div",
      { class: "page" },
      ...topBanners(),
      el(
        "div",
        { class: "empty" },
        el("h1", { text: "还没有服务商" }),
        el("p", {
          text: "最简单的方式：在你使用的中转站网站上复制它提供的一键命令，在终端里运行，完成后它会出现在这里。也可以在这里手动添加。",
        }),
        el(
          "div",
          { class: "cmd" },
          el("span", { class: "os", text: "macOS / Linux" }),
          el("code", {}, el("span", { class: "prompt", text: "$ " }), "curl -fsSL https://aitp.lol/setup.sh | bash"),
          copyButton("curl -fsSL https://aitp.lol/setup.sh | bash"),
        ),
        el(
          "div",
          { class: "cmd" },
          el("span", { class: "os", text: "Windows" }),
          el("code", {}, el("span", { class: "prompt", text: "PS> " }), "irm https://aitp.lol/setup.ps1 | iex"),
          copyButton("irm https://aitp.lol/setup.ps1 | iex"),
        ),
        el(
          "div",
          { class: "empty-actions" },
          el("button", { class: "btn primary", disabled: S.writing, on: { click: () => openProvider(null, "custom") } }, icon("plus", "sm"), "手动添加服务商"),
          el("button", { class: "btn", disabled: S.writing, on: { click: () => openProvider(null, "official") } }, "添加 Claude 官方订阅"),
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
    const list = profiles();
    if (!S.selected || !profileById(S.selected)) {
      const active = list.find((profile) => profile.active);
      S.selected = active ? active.id : list[0] ? list[0].id : null;
    }
    const profile = profileById(S.selected);
    const page = el("div", { class: "page" }, ...topBanners());
    if (!profile) {
      page.append(el("p", { class: "hint", text: "还没有配置。" }));
      return page;
    }
    const provider = providerById(profile.provider_id);
    const connected = S.snap.settings === "this_instance";
    const switchBlocked = Boolean(S.switching) || S.writing || !connected;
    page.append(
      el(
        "div",
        { class: "page-head" },
        el(
          "div",
          {},
          el("h1", { text: profile.name }),
          el("p", {
            text: profile.active
              ? "当前配置。Claude Code 的每个请求按下表转发。"
              : "Claude Code 的请求会按下表转发；切换后从下一个请求开始生效。",
          }),
        ),
        el(
          "div",
          { class: "actions" },
          provider
            ? el("button", { class: "btn ghost", disabled: S.writing, on: { click: () => openProvider(provider) } }, icon("edit", "sm"), "编辑服务商")
            : null,
          profile.active
            ? el(
                "button",
                { class: "btn", disabled: true },
                icon("check", "sm"),
                (S.snap.proxy || {}).state === "applied" ? "正在使用" : (S.snap.proxy || {}).state === "not_running" ? "已选中（代理未运行）" : "已选中（代理未确认生效）",
              )
            : el(
                "button",
                {
                  class: "btn primary",
                  id: "switch-btn",
                  disabled: switchBlocked,
                  title: connected ? "" : "Claude Code 未接入，不能切换",
                  on: { click: () => openSwitch(profile) },
                },
                icon("switch", "sm"),
                S.switching === profile.id ? "切换中…" : "切换到此配置",
              ),
        ),
      ),
    );
    const [dot, label, millis] = provider ? healthOf(provider.id) : ["idle", "未知", null];
    page.append(
      el(
        "section",
        { class: "route", "aria-label": "转发路线" },
        el(
          "div",
          { class: "route-path" },
          el("span", { class: "node" }, icon("term", "sm"), "Claude Code"),
          el("span", { class: profile.active ? "wire live" : "wire" }),
          el("span", { class: "node" }, el("span", { class: `dot ${PROXY_STATE[(S.snap.proxy || {}).state] ? PROXY_STATE[S.snap.proxy.state][0] : "idle"}` }), "AITP ", mono(S.snap.listen || "未知", "muted")),
          el("span", { class: profile.active ? "wire live" : "wire" }),
          el(
            "span",
            { class: "node" },
            el("span", { class: `dot ${dot}` }),
            provider ? provider.name : "未知服务商",
            " ",
            provider ? mono(provider.base_url.replace(/^https?:\/\//, ""), "muted") : null,
          ),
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
              el(
                "td",
                {},
                el(
                  "div",
                  { class: "trace" },
                  el("span", { class: "lead", "aria-hidden": "true" }),
                  el("span", { class: "prov", text: provider ? provider.name : "未知服务商" }),
                  el("span", { class: "sep", text: "·" }),
                  el("span", { class: "chip", text: "原样发送（Claude Code 选择的模型）" }),
                ),
              ),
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
        el("div", { class: "actions" }, el("button", { class: "btn primary", disabled: S.writing, on: { click: () => openProvider(null, "custom") } }, icon("plus", "sm"), "新增服务商")),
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
          el("td", { text: provider.protocol === "anthropic" ? "Anthropic" : provider.protocol }),
          el("td", { class: "mono", text: provider.credential }),
          el("td", { text: egressText(provider) }),
          el("td", {}, el("span", { class: "state" }, el("span", { class: `dot ${dot}` }), label, millis ? mono(` ${millis} ms`) : null)),
          el(
            "td",
            {},
            el(
              "div",
              { class: "row-actions" },
              el("button", { class: "icon-btn", "aria-label": `测试连接 ${provider.name}`, title: "测试连接", disabled: S.writing, on: { click: () => { if (confirmPlain(provider, "test")) runNetwork(provider, "test", null); } } }, icon("test", "sm")),
              el("button", { class: "icon-btn", "aria-label": `编辑 ${provider.name}`, title: "编辑", disabled: S.writing, on: { click: () => openProvider(provider) } }, icon("edit", "sm")),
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
          el(
            "thead",
            {},
            el(
              "tr",
              {},
              el("th", { text: "名称" }),
              el("th", { text: "类型" }),
              el("th", { text: "协议" }),
              el("th", { text: "凭证" }),
              el("th", { text: "出口" }),
              el("th", { text: "连通（本次会话）" }),
              el("th", {}, el("span", { class: "sr", text: "操作" })),
            ),
          ),
          body,
        ),
      ),
    );
    page.append(el("p", { class: "hint mt", text: "用一键命令添加的服务商标记为「一键配置」；再次运行同一网站的命令只会更新它的 Key。测试按本次 aitp ui 的环境进行，可能与后台代理的出口不同。" }));
    return page;
  }

  // ---------------------------------------------------------------- 写操作
  /** 操作结论绑定当前修订号：快照修订变化后自动撤下。 */
  function setNotice(kind, text) {
    S.notice = { kind, text, revision: S.snap ? S.snap.revision : null };
  }

  /** 写操作：无论成功、失败还是结果未知，之后都重新读取快照。 */
  async function write(path, body) {
    S.writing = true;
    render();
    let result = null;
    try {
      result = await call("POST", path, body, { write: true });
    } catch (error) {
      if (!(error instanceof Dead)) throw error;
      return null;
    } finally {
      S.writing = false;
    }
    await refresh();
    return result;
  }

  function writeOutcome(result, savedText) {
    const data = result.data || {};
    if (result.status === 200 && data.ok === true) {
      const revision = data.target && typeof data.target.revision === "number" ? data.target.revision : null;
      const line = proxyLine(data.proxy, data.observed_revision, revision);
      const good = data.proxy === "applied" || data.proxy === "not_running";
      return { kind: good ? "ok" : "warn", text: `${savedText}（revision ${revision === null ? "未知" : revision}）；${line}` };
    }
    return { kind: "bad", text: errorText(result) };
  }

  function errorText(result) {
    const data = result.data || {};
    if (data.error === "repair" && data.repair) return `${data.repair.message}；在终端运行：${data.repair.command}`;
    if (typeof data.message === "string") return data.message;
    if (result.status === 500) return "本次修改的结果未知；页面已重新读取状态。";
    return `请求失败（HTTP ${result.status}）`;
  }

  function openSwitch(profile) {
    if (S.switching || S.writing) return;
    const current = profiles().find((item) => item.active);
    const from = current ? providerById(current.provider_id) : null;
    const to = providerById(profile.provider_id);
    const dialog = clear($("dlg-switch"));
    const baseline = S.snap.baseline;
    const toName = to ? to.name : "新服务商";
    dialog.append(
      el(
        "form",
        { method: "dialog" },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-switch-title", text: `切换到「${profile.name}」` }), el("p", { text: "正在运行的 Claude Code 不需要重启，从下一个请求开始生效。" })),
        el(
          "div",
          { class: "dlg-body" },
          el(
            "div",
            { class: "diff" },
            el("span", { class: "k", text: "全部" }),
            el(
              "span",
              {},
              el("span", { class: "from", text: from ? `${from.name} · 原样` : "无" }),
              el("br"),
              el("span", { class: "to", text: `${toName} · 原样` }),
            ),
          ),
          el(
            "ul",
            { class: "consequences" },
            el("li", {}, icon("alert", "sm"), el("span", { text: `当前会话已有的对话历史，会随下一个请求发给「${toName}」。` })),
            el("li", {}, icon("alert", "sm"), el("span", { text: "新服务商没有这段对话的缓存，prompt 缓存会重新建立，费用可能更高。" })),
            el("li", {}, icon("alert", "sm"), el("span", { text: "正在输出的回答会继续由原服务商完成。" })),
          ),
        ),
        el(
          "div",
          { class: "dlg-foot" },
          el("span"),
          el(
            "div",
            { class: "right" },
            el("button", { class: "btn ghost", value: "cancel", text: "取消" }),
            el("button", { class: "btn primary", value: "ok", autofocus: true }, icon("switch", "sm"), "切换"),
          ),
        ),
      ),
    );
    dialog.onclose = () => {
      const confirmed = dialog.returnValue === "ok";
      dialog.returnValue = "";
      clear(dialog);
      if (confirmed) doSwitch(profile, baseline);
    };
    dialog.returnValue = "";
    dialog.showModal();
  }

  async function doSwitch(profile, baseline) {
    if (S.switching) return;
    S.switching = profile.id;
    S.notice = null;
    render();
    const result = await write(`/api/profiles/${profile.id}/use`, { baseline });
    S.switching = null;
    if (!result) return;
    const data = result.data || {};
    if (result.status === 200 && data.ok === true) {
      const outcome =
        data.disk === "already_selected"
          ? writeOutcome(result, `「${profile.name}」已是当前配置`)
          : writeOutcome(result, `已在磁盘选中「${profile.name}」`);
      if (data.proxy === "applied" && data.disk !== "already_selected") {
        setNotice("ok", `已切换到「${profile.name}」（revision ${data.target.revision}，代理已生效）：下一个请求发往新服务商。`);
      } else setNotice(outcome.kind, outcome.text);
    } else setNotice("bad", errorText(result));
    render();
  }

  // ---------------------------------------------------------------- 测试与模型
  /** 明文 HTTP 发往非本机地址时先确认；返回是否继续。 */
  function confirmPlain(provider, action) {
    return !provider.plain_http_remote || confirm(`「${provider.name}」使用明文 HTTP 连接非本机地址，凭证会以明文发出。仍要${action === "test" ? "测试" : "拉取"}吗？`);
  }

  async function runNetwork(provider, action, onDone) {
    const baseline = S.snap.baseline;
    // 每个服务商一个槽位：只有最后发出的请求能写入或清理结果。
    const seq = (S.netSeq.get(provider.id) || 0) + 1;
    S.netSeq.set(provider.id, seq);
    const owns = () => S.netSeq.get(provider.id) === seq;
    if (action === "test") {
      S.results.set(provider.id, { baseline, busy: true });
      render();
    }
    let result;
    try {
      result = await call("POST", `/api/providers/${provider.id}/${action}`, { baseline });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (S.dead) return;
    if (!owns()) {
      if (onDone) onDone(null);
      return;
    }
    // 基线已变：结果作废。
    if (!S.snap || S.snap.baseline !== baseline) {
      const current = S.results.get(provider.id);
      if (current && current.baseline === baseline) S.results.delete(provider.id);
      render();
      if (onDone) onDone(null);
      return;
    }
    const data = result.data || {};
    let item;
    if (result.status === 200 && data.ok === true) item = { baseline, ok: true, millis: data.millis || null, data };
    else if (result.status === 200 && data.ok === false && data.stage) item = { baseline, ok: false, failure: { stage: data.stage, status: data.status } };
    else item = { baseline, ok: false, error: errorText(result) };
    if (action === "test") S.results.set(provider.id, item);
    render();
    if (onDone) onDone(item);
    else if (!item.ok) toast(`「${provider.name}」测试失败：${item.failure ? stageText(item.failure) : item.error}`, "bad");
    else toast(`「${provider.name}」连接正常`, "ok");
  }

  // ---------------------------------------------------------------- 服务商对话框
  function radio(name, value, label, checked, disabled, extra) {
    return el(
      "label",
      { class: "radio" },
      el("input", { type: "radio", name, value, checked, disabled }),
      label,
      extra ? el("span", { class: "soon", text: extra }) : null,
    );
  }

  function openProvider(provider, kind) {
    if (S.writing || S.dead) return;
    const dialog = clear($("dlg-provider"));
    const editing = Boolean(provider);
    // 本对话框的基线：409 后只有用户确认才换成最新的。
    let baseline = S.snap.baseline;
    let template = editing ? provider.template : kind === "official" ? "official" : "custom";
    const oneClick = editing && provider.source === "one_click";
    const close = () => {
      if (dialog.open) dialog.close();
    };
    dialog.onclose = () => {
      S.dialogWatch = null;
      clear(dialog);
    };

    const draw = () => {
      clear(dialog);
      const official = template === "official";
      const errorBox = el("div", { class: "form-error", role: "alert", hidden: true });
      const showError = (text, action) => {
        clear(errorBox);
        errorBox.append(icon("alert", "sm"), el("span", { text }), action || null);
        errorBox.hidden = false;
      };
      const staleBox = el("div", { class: "form-error", role: "status", hidden: true });
      // 快照基线变了：测试结果作废、按钮停用，直到用户确认按最新数据继续。
      S.dialogWatch = (snap) => {
        if (!dialog.open) return;
        const stale = snap.baseline !== baseline;
        staleBox.hidden = !stale;
        clear(staleBox);
        if (stale) {
          staleBox.append(icon("alert", "sm"), el("span", { text: "数据已被其他操作改变；保存会被拒绝。核对后可按最新数据继续。" }), adoptButton());
          clear(testSlot);
        }
        for (const button of form.querySelectorAll("#btn-test, #btn-models, #btn-delete")) button.disabled = stale;
      };
      const adoptButton = () =>
        el("button", {
          type: "button",
          class: "btn ghost",
          text: "按最新数据继续",
          on: {
            click: () => {
              if (!S.snap || S.dead) return;
              const fresh = editing ? providerById(provider.id) : true;
              if (!fresh) {
                showError("这个服务商已被删除；关闭对话框。");
                return;
              }
              baseline = S.snap.baseline;
              errorBox.hidden = true;
              staleBox.hidden = true;
              for (const button of form.querySelectorAll("#btn-test, #btn-models, #btn-delete")) button.disabled = false;
            },
          },
        });
      const name = el("input", { class: "input", id: "f-name", value: editing ? provider.name : "", placeholder: official ? "例如：官方 · 工作 Max" : "例如：我的中转站", maxlength: "64", autocomplete: "off" });
      const url = el("input", {
        class: "input mono",
        id: "f-url",
        value: editing ? provider.base_url : official ? "https://api.anthropic.com" : "",
        placeholder: "https://example.com/api",
        disabled: official || oneClick,
        autocomplete: "off",
        spellcheck: "false",
      });
      const credential = el("input", {
        class: "input mono",
        id: "f-cred",
        type: "password",
        autocomplete: "off",
        spellcheck: "false",
        placeholder: editing ? `已保存 ${provider.credential}；留空表示不修改` : official ? "sk-ant-oat01-…" : "sk-…",
      });
      const egressMode = editing ? provider.egress.mode : official ? "proxy" : "inherit";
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
      const proxyInput = el("input", { class: "input mono", id: "f-proxy", "aria-label": "代理地址", placeholder: "http://127.0.0.1:7890", autocomplete: "off", spellcheck: "false" });
      const hasSavedProxy = editing && provider.egress.mode === "proxy" && provider.egress.proxy;
      const keepProxy = el("input", { type: "checkbox", id: "f-keep-proxy", checked: Boolean(hasSavedProxy) });
      const syncEgress = () => {
        clear(egressExtra);
        const checked = dialog.querySelector('input[name="egress"]:checked');
        const value = checked ? checked.value : "inherit";
        if (value === "proxy") {
          if (hasSavedProxy) {
            egressExtra.append(el("label", { class: "check" }, keepProxy, "保留已保存的代理 ", mono(provider.egress.proxy)));
            proxyInput.disabled = keepProxy.checked || oneClick;
            keepProxy.disabled = oneClick;
          }
          egressExtra.append(proxyInput);
          if (official) egressExtra.append(el("span", { class: "hint", text: "访问 api.anthropic.com 通常需要代理；也可以改成“跟随系统”或“直连”。" }));
        } else if (value === "inherit") {
          egressExtra.append(el("span", { class: "hint", text: "使用 aitp upstream-proxy 的全局设置。" }));
        }
      };
      keepProxy.addEventListener("change", syncEgress);
      for (const input of egressRadios.querySelectorAll("input")) input.addEventListener("change", syncEgress);
      const authMode = editing ? provider.auth : "bearer";
      const testSlot = el("div", { id: "test-slot" });
      const saveButton = el("button", { class: "btn primary", type: "submit", text: "保存" });

      const body = el(
        "div",
        { class: "dlg-body" },
        el(
          "div",
          { class: "field" },
          el("span", { class: "label", text: "模板" }),
          el(
            "div",
            { class: "segmented", role: "radiogroup" },
            el(
              "button",
              { type: "button", class: "seg", role: "radio", "aria-checked": String(official), disabled: editing && !official, on: { click: () => { if (!editing) { template = "official"; draw(); } } } },
              el("strong", { text: "Claude 官方" }),
              el("span", { text: "用 setup-token 使用订阅" }),
            ),
            el(
              "button",
              { type: "button", class: "seg", role: "radio", "aria-checked": String(!official), disabled: editing && official, on: { click: () => { if (!editing) { template = "custom"; draw(); } } } },
              el("strong", { text: "自定义" }),
              el("span", { text: "中转站或兼容接口" }),
            ),
          ),
        ),
        official
          ? null
          : el(
              "div",
              { class: "field" },
              el("span", { class: "label", text: "协议" }),
              el(
                "div",
                { class: "radios" },
                radio("proto", "anthropic", "Anthropic", true, false),
                radio("proto", "responses", "OpenAI Responses", false, true, "即将支持"),
                radio("proto", "gemini", "Gemini", false, true, "即将支持"),
              ),
            ),
        el(
          "div",
          { class: "two" },
          el("div", { class: "field" }, el("label", { for: "f-name", text: "名称" }), name),
          el("div", { class: "field" }, el("label", { for: "f-url", text: "地址" }), url),
        ),
        official ? null : el("p", { class: "hint", text: oneClick ? "一键配置的服务商地址固定；其他地址请新增服务商。" : "填服务商文档里 Anthropic 兼容接口的地址，不要带 /v1/messages。" }),
        el(
          "div",
          { class: "two" },
          el(
            "div",
            { class: "field" },
            el("label", { for: "f-cred" }, official ? "setup-token" : "API Key", editing ? null : el("span", { class: "req", text: " *" })),
            credential,
            official ? el("span", { class: "hint", text: "在终端运行 claude setup-token 获取。" }) : null,
            editing ? el("span", { class: "hint", text: "改了地址或认证方式时必须重新填写。" }) : null,
          ),
          official
            ? el("div", { class: "field" }, el("span", { class: "label", text: "认证方式" }), el("input", { class: "input", value: "Authorization: Bearer", disabled: true }))
            : el(
                "div",
                { class: "field" },
                el("span", { class: "label", text: "认证方式" }),
                el("div", { class: "radios", id: "auth" }, radio("auth", "bearer", "Bearer", authMode !== "x-api-key", oneClick), radio("auth", "x-api-key", "x-api-key", authMode === "x-api-key", oneClick)),
              ),
        ),
        el("div", { class: "field" }, el("span", { class: "label", text: oneClick ? "出口（一键配置固定）" : "出口" }), egressRadios, egressExtra),
        testSlot,
        staleBox,
        errorBox,
      );

      const testButtons = editing
        ? el(
            "div",
            { class: "row-gap" },
            el("button", { type: "button", class: "btn", id: "btn-test", on: { click: () => dialogNetwork("test") } }, icon("test", "sm"), "测试连接"),
            el("button", { type: "button", class: "btn ghost", id: "btn-models", on: { click: () => dialogNetwork("models") } }, icon("refresh", "sm"), "拉取模型列表"),
            provider.active ? null : el("button", { type: "button", class: "btn ghost danger", id: "btn-delete", on: { click: () => removeProvider() } }, icon("trash", "sm"), "删除"),
          )
        : el("span", { class: "hint", text: "保存后可以测试连接。" });

      const form = el(
        "form",
        { method: "dialog", novalidate: true, on: { submit: (event) => { event.preventDefault(); save(); } } },
        el(
          "div",
          { class: "dlg-head" },
          el("h3", { id: "dlg-provider-title", text: editing ? `编辑「${provider.name}」` : "新增服务商" }),
          el("p", {
            text: oneClick
              ? "由一键命令添加。再次运行同一网站的命令只会更新这里的 Key。"
              : editing
                ? "凭证只保存在本机，保存后不会再显示完整内容。"
                : "保存后会建一条同名配置；不会自动切换，也不会修改 Claude Code 的设置。",
          }),
        ),
        body,
        el(
          "div",
          { class: "dlg-foot" },
          testButtons,
          el("div", { class: "right" }, el("button", { type: "button", class: "btn ghost", text: "取消", on: { click: close } }), saveButton),
        ),
      );
      dialog.append(form);
      syncEgress();

      async function dialogNetwork(action) {
        if (S.snap.baseline !== baseline) {
          showError("数据已被其他操作改变；关闭后重新打开再测试。");
          return;
        }
        if (!confirmPlain(provider, action)) return;
        clear(testSlot);
        testSlot.append(el("div", { class: "test-result" }, el("span", { class: "dot busy" }), el("span", { text: "正在请求（按本次 aitp ui 的环境，可能与后台代理的出口不同）…" })));
        for (const button of form.querySelectorAll("#btn-test, #btn-models")) button.disabled = true;
        await runNetwork(provider, action, (item) => {
          if (!dialog.open || S.dead) return;
          for (const button of form.querySelectorAll("#btn-test, #btn-models")) button.disabled = false;
          clear(testSlot);
          if (!item) {
            testSlot.append(el("div", { class: "test-result bad" }, icon("x", "sm"), el("span", { text: "数据已被其他操作改变，结果作废。" })));
            return;
          }
          const where = el("div", { class: "detail", text: "按本次 aitp ui 的环境测试，可能与后台代理的出口不同。" });
          if (!item.ok) {
            testSlot.append(el("div", { class: "test-result bad" }, icon("x", "sm"), el("div", {}, el("div", { text: item.failure ? stageText(item.failure) : item.error }), where)));
            return;
          }
          if (action === "models") {
            const ids = Array.isArray(item.data.models) ? item.data.models : [];
            const listNode = el("ul", { class: "model-list" }, ...ids.map((id) => el("li", { text: String(id) })));
            testSlot.append(
              el(
                "div",
                { class: "test-result ok" },
                icon("check", "sm"),
                el("div", {}, el("div", { text: `拉到 ${ids.length} 个模型${item.data.truncated ? "（已截断）" : ""}` }), ids.length ? listNode : null, where),
              ),
            );
            return;
          }
          const via = item.data.via === "count_tokens" ? "count_tokens 正常（模型列表接口不可用）" : `模型列表正常（${item.data.count} 个）`;
          testSlot.append(el("div", { class: "test-result ok" }, icon("check", "sm"), el("div", {}, el("div", { text: `连接正常 · ${via}${item.millis ? ` · ${item.millis} ms` : ""}` }), where)));
        });
      }

      async function removeProvider() {
        if (!confirm(`删除「${provider.name}」？使用它的配置也会一起删除。`)) return;
        const result = await write(`/api/providers/${provider.id}/delete`, { baseline });
        if (!result || S.dead) return;
        if (result.status === 200 && result.data && result.data.ok) {
          close();
          const outcome = writeOutcome(result, `已删除「${provider.name}」`);
          setNotice(outcome.kind, outcome.text);
          render();
        } else showError(errorText(result));
      }

      async function save() {
        errorBox.hidden = true;
        // 本次提交的快照：第一个 await 之前读完所有输入。
        const egressChecked = dialog.querySelector('input[name="egress"]:checked');
        const authChecked = dialog.querySelector('input[name="auth"]:checked');
        const draft = {
          baseline,
          template,
          mode: egressChecked ? egressChecked.value : "inherit",
          name: name.value.trim(),
          url: url.value.trim(),
          auth: authChecked ? authChecked.value : "bearer",
          credential: credential.value,
          proxy: proxyInput.value.trim(),
          keepProxy: Boolean(hasSavedProxy && keepProxy.checked),
        };
        const path = editing ? `/api/providers/${provider.id}/edit` : "/api/providers";
        const payload = { baseline: draft.baseline };
        if (!editing && !draft.credential) {
          showError(official ? "请填写 setup-token" : "请填写 API Key");
          return;
        }
        if (draft.mode === "proxy" && !draft.keepProxy && !oneClick && !draft.proxy) {
          showError("请填写代理地址，或选择其他出口");
          return;
        }
        const controls = [...form.querySelectorAll("button, input")];
        const locked = controls.filter((control) => !control.disabled);
        for (const control of locked) control.disabled = true;
        const unlock = () => {
          if (!S.dead) for (const control of locked) control.disabled = false;
        };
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
            if (draft.name !== provider.name) payload.name = draft.name;
            if (!official && !oneClick) {
              if (draft.url !== provider.base_url) payload.base_url = draft.url;
              if (draft.auth !== provider.auth) payload.auth = draft.auth;
            }
            payload.credential = draft.credential ? await seal(path, draft.baseline, draft.credential) : null;
            if (!oneClick) {
              if (draft.mode === "proxy") {
                if (draft.keepProxy) {
                  if (provider.egress.mode !== "proxy") payload.egress = { mode: "proxy", keep: true };
                } else payload.egress = { mode: "proxy", proxy: await seal(path, draft.baseline, draft.proxy) };
              } else if (draft.mode !== provider.egress.mode) payload.egress = { mode: draft.mode };
            }
          }
        } catch (_) {
          unlock();
          showError("加密凭证失败；请重新运行 aitp ui");
          return;
        }
        draft.credential = "";
        draft.proxy = "";
        const result = await write(path, payload);
        if (!result || S.dead) return;
        if (result.status === 200 && result.data && result.data.ok) {
          credential.value = "";
          proxyInput.value = "";
          close();
          const outcome = writeOutcome(result, editing ? `已保存「${draft.name || provider.name}」` : "已添加服务商");
          setNotice(outcome.kind, outcome.text + (editing ? "" : "。需要时在“配置”里切换。"));
          render();
          return;
        }
        unlock();
        // 未提交：输入保留，从不自动重试；基线冲突时由用户确认后按最新数据再提交。
        const conflict = result.data && result.data.error === "baseline";
        showError(errorText(result), conflict ? adoptButton() : null);
      }
    };
    draw();
    dialog.showModal();
    const first = dialog.querySelector("#f-name");
    if (first) first.focus();
  }

  // ---------------------------------------------------------------- 诊断
  async function copyDiagnostics() {
    let result;
    try {
      result = await call("GET", "/api/diagnostics", undefined, { text: true });
    } catch (error) {
      if (error instanceof Dead) return;
      throw error;
    }
    if (S.dead) return;
    if (result.status !== 200 || typeof result.data !== "string") {
      toast("读取诊断信息失败", "bad");
      return;
    }
    if (await copyText(result.data)) {
      toast("已复制诊断信息（已脱敏）", "ok");
      return;
    }
    const dialog = clear($("dlg-text"));
    dialog.append(
      el(
        "form",
        { method: "dialog" },
        el("div", { class: "dlg-head" }, el("h3", { id: "dlg-text-title", text: "诊断信息（已脱敏）" }), el("p", { text: "无法写入剪贴板，请手动复制。" })),
        el("div", { class: "dlg-body" }, el("textarea", { class: "textbox", readonly: true, value: result.data })),
        el("div", { class: "dlg-foot" }, el("span"), el("button", { class: "btn", value: "close", text: "关闭" })),
      ),
    );
    dialog.onclose = () => clear(dialog);
    if (S.dead) return;
    dialog.showModal();
  }

  // ---------------------------------------------------------------- 吐司
  let toastTimer = null;
  function toast(text, kind) {
    const node = clear($("toast"));
    node.append(icon(kind === "bad" ? "alert" : "check"), el("span", { text }));
    node.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => node.classList.remove("show"), 3600);
  }

  // ---------------------------------------------------------------- 启动
  async function start() {
    // 刷新页面即结束会话（会话只在内存里）。
    const navigation = performance.getEntriesByType("navigation")[0];
    if (navigation && navigation.type === "reload") {
      history.replaceState(null, "", "/");
      showLogin("页面已刷新，会话已结束；重新运行 aitp ui 获取新的登录码。");
      return;
    }
    const hash = location.hash;
    if (hash.startsWith("#k=")) {
      const code = decodeURIComponent(hash.slice(3));
      // 立即清掉地址栏里的登录码。
      history.replaceState(null, "", "/");
      await login(code);
      return;
    }
    showLogin("");
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", () => void start());
  else void start();
})();
