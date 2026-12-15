//! Routes: static assets (no session), the session exchange, and the
//! private API (session required): `GET /api/snapshot`,
//! `GET /api/diagnostics`, and POST writes and network actions. Every
//! request passes the contract in `http` before any store read, probe,
//! network action or session check.
//!
//! Environments (`envs`): `GET /api/environments`, the same routes under
//! `/api/env/<id>/…` (sealed credentials bind that full path), and
//! `POST /api/env/<id>/service/start|stop`, `POST /api/environments` and
//! `/api/environments/preflight`. The old layout serves only the
//! environment this process was started in; the rest answers 409 with the
//! `migrate` hint.

use super::auth::Exchange;
use super::crypto::{self, Sealed};
use super::http::{self, Head, Response};
use super::net;
use super::state::{self, Classified, Settings, StoreView};
use super::{Scoped, Ui, dto, envs, single};
use crate::provider_cli::{self, Target, Waited};
use crate::provider_store::{self as store, Op, Secret, SettingsStep};
use crate::provider_tx::{self as tx, TxError};
use crate::upstream_proxy::{HttpClients, UpstreamProxy};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

/// Runs `work` on its own thread (store reads, locks, probes and waits
/// block; some build their own runtime).
pub(super) async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = sender.send(work());
    });
    receiver.await.ok()
}

pub(super) fn error(status: u16, code: &str, message: &str) -> Response {
    Response::json(
        status,
        &json!({"ok": false, "error": code, "message": message}),
    )
}

/// A definite refusal (409): nothing was written or sent.
fn repair_response(repair: &state::Repair) -> Response {
    Response::json(
        409,
        &json!({
            "ok": false,
            "error": "repair",
            "message": format!("未写入：{}", repair.message),
            "repair": dto::RepairDto::from(repair),
        }),
    )
}

/// Only where the outcome is really not known: a commit that started and
/// failed, or a worker that stopped without an answer.
fn unknown_result() -> Response {
    error(500, "unknown", "本次修改的结果未知；页面会重新读取状态")
}

/// A refusal before any write, for a state the eligibility check did not
/// name (409): nothing was written.
fn not_written() -> Response {
    error(
        409,
        "not_written",
        "未写入：无法确认当前数据；页面会重新读取状态，请核对后重试",
    )
}

/// Nothing of a failed commit persisted: no journal (exactly: `NotFound`)
/// and the store as read before it (`before`: its digest, or `None` for no
/// store, again exactly `NotFound`). Any read error is "not proven".
fn untouched(paths: &store::StorePaths, before: Option<&str>) -> bool {
    let missing = |path: &std::path::Path| matches!(std::fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound);
    missing(&paths.journal)
        && match before {
            None => missing(&paths.store),
            Some(digest) => {
                std::fs::read(&paths.store).is_ok_and(|bytes| store::sha256_hex(&bytes) == digest)
            }
        }
}

/// The write locks could not be taken: nothing was written. The reason
/// the page would show (repair mode, e.g. another user's data) when there
/// is one, else the lock refusal.
fn lock_refused(paths: &store::StoreCtx) -> Response {
    match state::classify(paths).repair {
        Some(repair) => repair_response(&repair),
        None => error(
            409,
            "lock_unavailable",
            "未写入：无法锁定 AITP 的数据目录；运行 aitp doctor 查看",
        ),
    }
}

/// One connection: one request, answered, then closed.
pub(super) async fn connection(ui: Arc<Ui>, mut stream: TcpStream) {
    let (head, started) = match http::read_head(&mut stream).await {
        http::ReadHead::Head(head, started) => (head, started),
        http::ReadHead::Reject(status) => {
            http::write(&mut stream, &Response::status(status)).await;
            return;
        }
        http::ReadHead::Gone => return,
    };
    let response = route(&ui, &head, &mut stream, started).await;
    http::write(&mut stream, &response).await;
}

/// A failed check, counted in one locked step: `true` when the bucket
/// still had a token (answer 401), `false` when it is empty (429).
fn count_failure(ui: &Ui) -> bool {
    let mut bucket = ui.bucket.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if !bucket.allows(now) {
        return false;
    }
    bucket.fail(now);
    true
}

/// The session check: `Ok(seal key)` or the status to answer. A valid
/// session is never throttled; failures go through the bucket.
fn session(ui: &Ui, head: &Head) -> Result<[u8; 32], Response> {
    let auth = ui.auth.lock().unwrap_or_else(|e| e.into_inner());
    let accepted = match (http::session_header(head), auth.session()) {
        (Ok(Some(value)), Some(session)) if session.matches(value) => Some(*session.seal()),
        _ => None,
    };
    drop(auth);
    match accepted {
        Some(seal) => Ok(seal),
        None if count_failure(ui) => Err(Response::status(401)),
        None => Err(Response::status(429)),
    }
}

fn valid_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

enum Action {
    Hello,
    Session,
    AddProvider,
    Edit(String),
    Delete(String),
    Test(String),
    Models(String),
    Use(String),
    /// `POST /api/profiles/<id>`: the profile's model mapping.
    Mapping(String),
    /// `POST /api/environments` and `/api/environments/preflight`.
    AddEnvironment,
    /// `POST /api/env/<id>/service/start|stop` (`true`: start).
    Service(bool),
}

fn post_action(path: &str) -> Option<Action> {
    let parts: Vec<&str> = path.split('/').collect();
    match parts.as_slice() {
        ["", "api", "hello"] => Some(Action::Hello),
        ["", "api", "session"] => Some(Action::Session),
        ["", "api", "providers"] => Some(Action::AddProvider),
        ["", "api", "providers", id, action] if valid_id(id, "p_") => match *action {
            "edit" => Some(Action::Edit(id.to_string())),
            "delete" => Some(Action::Delete(id.to_string())),
            "test" => Some(Action::Test(id.to_string())),
            "models" => Some(Action::Models(id.to_string())),
            _ => None,
        },
        ["", "api", "profiles", id, "use"] if valid_id(id, "c_") => {
            Some(Action::Use(id.to_string()))
        }
        ["", "api", "profiles", id] if valid_id(id, "c_") => Some(Action::Mapping(id.to_string())),
        ["", "api", "environments"] | ["", "api", "environments", "preflight"] => {
            Some(Action::AddEnvironment)
        }
        _ => None,
    }
}

/// A POST under `/api/env/<id>/…`: the id and the same action as the
/// unprefixed route (never the session routes or the global ones), or
/// start / stop.
fn env_post_action(path: &str) -> Option<(&str, Action)> {
    let (id, rest) = envs::split(path)?;
    let action = match rest {
        "service/start" => Action::Service(true),
        "service/stop" => Action::Service(false),
        _ => match post_action(&format!("/api/{rest}"))? {
            Action::Hello | Action::Session | Action::AddEnvironment | Action::Service(_) => {
                return None;
            }
            action => action,
        },
    };
    Some((id, action))
}

/// 409 with the hint of the layout this build serves: nothing was read,
/// written or started (the old layout, or one that cannot be examined).
fn environments_refused(ui: &Ui) -> Response {
    match envs::layout(&ui.current.service_root) {
        envs::Layout::Legacy => error(409, "legacy_layout", &envs::legacy_hint()),
        envs::Layout::Ready | envs::Layout::Unsupported => {
            error(409, "layout_unsupported", &envs::unsupported_hint())
        }
    }
}

/// The environment `/api/env/<id>/…` reads and writes. Old layout: only
/// the one this process serves (another id, or a layout that is no longer
/// exactly the old one, is refused like `/api/environments`). New layout:
/// a known, confirmed environment that has a Claude part, through its own
/// registered context (`single::scope`).
async fn env_gate(ui: &Arc<Ui>, id: &str) -> Result<Scoped, Response> {
    match envs::layout(&ui.current.service_root) {
        envs::Layout::Legacy if id == ui.current.id => Ok(ui.process_scope()),
        envs::Layout::Ready => {
            let (ui, id) = (Arc::clone(ui), id.to_string());
            blocking(move || single::scope(&ui.current, &id))
                .await
                .unwrap_or_else(|| Err(error(500, "unknown", "读取环境失败")))
        }
        _ => Err(environments_refused(ui)),
    }
}

/// The environment of an unprefixed route (`/api/snapshot`, `/api/…`):
/// in the new layout this process's environment through the same checks
/// as `/api/env/<its id>/…` (registry, identity); in the confirmed old
/// layout as before; otherwise refused.
async fn process_gate(ui: &Arc<Ui>) -> Result<Scoped, Response> {
    match envs::layout(&ui.current.service_root) {
        envs::Layout::Ready => env_gate(ui, &ui.current.id.clone()).await,
        envs::Layout::Legacy => Ok(ui.process_scope()),
        // Neither layout confirmed: refused like the prefixed routes.
        envs::Layout::Unsupported => Err(environments_refused(ui)),
    }
}

async fn route(ui: &Arc<Ui>, head: &Head, stream: &mut TcpStream, started: Vec<u8>) -> Response {
    let path = match http::check_host(head, ui.port) {
        Ok(path) => path,
        Err(status) => return Response::status(status),
    };
    match head.method.as_str() {
        "GET" => {
            // A GET carries no body (before any store read).
            if http::check_get(head).is_err() || !started.is_empty() {
                return Response::status(400);
            }
            if let Some(asset) = super::assets::find(&path) {
                let body = if asset.path == "/" {
                    super::assets::index(ui.server_key.public_text())
                } else {
                    asset.body.to_vec()
                };
                return Response {
                    status: 200,
                    content_type: asset.content_type,
                    body,
                };
            }
            if !path.starts_with("/api/") {
                return Response::status(404);
            }
            // Private: the session first, then the route.
            if let Err(response) = session(ui, head) {
                return response;
            }
            let (scope, read) = match path.as_str() {
                "/api/environments" => return environments(ui).await,
                unprefixed @ ("/api/snapshot" | "/api/diagnostics") => match process_gate(ui).await
                {
                    Ok(scope) => (scope, &unprefixed["/api/".len()..]),
                    Err(response) => return response,
                },
                // The same reads under `/api/env/<id>/`.
                other => match envs::split(other) {
                    Some((id, rest @ ("snapshot" | "diagnostics"))) => {
                        match env_gate(ui, id).await {
                            Ok(scope) => (scope, rest),
                            Err(response) => return response,
                        }
                    }
                    _ => return Response::status(404),
                },
            };
            match read {
                "snapshot" => snapshot(scope).await,
                "diagnostics" => {
                    // A user action (copying the diagnostics), unlike polling.
                    ui.touch();
                    diagnostics(ui, scope).await
                }
                _ => Response::status(404),
            }
        }
        "POST" => {
            // The contract (Origin, content type, length) before anything.
            let length = match http::check_post(head, ui.port) {
                Ok(length) => length,
                Err(status) => return Response::status(status),
            };
            // `/api/env/<id>/…`: the same action; the full path stays the
            // sealing context (a credential sealed for one environment does
            // not open under another).
            let (scoped, action) = match env_post_action(&path) {
                Some((id, action)) => (Some(id), Some(action)),
                None => (None, post_action(&path)),
            };
            let seal = match action {
                Some(Action::Session | Action::Hello) => None,
                _ => match session(ui, head) {
                    Ok(seal) => Some(seal),
                    Err(response) => return response,
                },
            };
            let Some(action) = action else {
                return Response::status(404);
            };
            // Adding a directory and start / stop: only the new layout
            // (refused before the body is read otherwise).
            if matches!(action, Action::AddEnvironment | Action::Service(_)) {
                if envs::layout(&ui.current.service_root) != envs::Layout::Ready {
                    return environments_refused(ui);
                }
                let Some(body) = http::read_body(stream, started, length).await else {
                    return Response::status(400);
                };
                // The session was checked above.
                let Some(seal) = seal else {
                    return Response::status(401);
                };
                return match action {
                    Action::Service(start) => {
                        single::service(ui, scoped.unwrap_or_default(), start, &body).await
                    }
                    _ if path == "/api/environments/preflight" => {
                        single::preflight(ui, &body).await
                    }
                    _ => single::add(ui, &seal, &body).await,
                };
            }
            // Any other environment than this process's in the old layout,
            // or an unknown, unconfirmed or Codex one in the new layout:
            // refused before the body is read.
            let scope = match scoped {
                Some(id) => match env_gate(ui, id).await {
                    Ok(scope) => scope,
                    Err(response) => return response,
                },
                // The session exchange touches no environment.
                None if seal.is_none() => ui.process_scope(),
                None => match process_gate(ui).await {
                    Ok(scope) => scope,
                    Err(response) => return response,
                },
            };
            let Some(body) = http::read_body(stream, started, length).await else {
                return Response::status(400);
            };
            let Some(seal) = seal else {
                return match action {
                    Action::Hello => hello(ui, &body),
                    _ => exchange(ui, &body),
                };
            };
            // Each endpoint parses its own strict body from the raw bytes
            // (unknown or repeated fields refused) and counts as a user
            // action only once it is valid.
            match action {
                Action::Session | Action::Hello => unreachable!("handled above"),
                Action::AddEnvironment | Action::Service(_) => unreachable!("handled above"),
                Action::AddProvider => add(ui, scope, &path, &seal, &body).await,
                Action::Edit(id) => edit(ui, scope, &path, &seal, &id, &body).await,
                Action::Delete(id) => delete(ui, scope, &id, &body).await,
                Action::Use(id) => use_profile(ui, scope, &id, &body).await,
                Action::Mapping(id) => mapping(ui, scope, &id, &body).await,
                Action::Test(id) => network(ui, scope, &id, &body, false).await,
                Action::Models(id) => network(ui, scope, &id, &body, true).await,
            }
        }
        _ => Response::status(405),
    }
}

// ------------------------------------------------------------------ Session

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HelloBody {
    nonce: String,
}

/// The challenge: before the page sends any code it checks this process's
/// signature over its own nonce and the challenge. No session, no code, no
/// server state and no bucket: an anonymous flood of hellos can neither
/// lock out nor evict anything.
fn hello(ui: &Arc<Ui>, body: &[u8]) -> Response {
    let Ok(body) = parse_object::<HelloBody>(body) else {
        return Response::status(400);
    };
    if !super::auth::valid_nonce(&body.nonce) {
        return Response::status(400);
    }
    let challenge = ui.challenges.issue(Instant::now());
    let signature = ui
        .server_key
        .sign(&super::auth::hello_message(&body.nonce, &challenge));
    Response::json(
        200,
        &json!({"ok": true, "challenge": challenge, "signature": signature}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionBody {
    nonce: String,
    challenge: String,
    /// HMAC-SHA256 keyed by the normalized code over
    /// `aitp-ui-code \n challenge \n nonce`, base64url: the code itself is
    /// never sent, so a program that takes the port between the hello and
    /// this request learns nothing it can use.
    proof: String,
}

/// The exchange. A right proof always passes; failures (a wrong, used or
/// expired code, an unknown or expired challenge, a malformed body) go through the
/// bucket, and an empty bucket answers them 429. The response is signed
/// (over the page's nonce, the challenge, the session and the seal key) so
/// the page accepts a session only from this process.
fn exchange(ui: &Arc<Ui>, body: &[u8]) -> Response {
    use base64::Engine;
    let failed = |status: u16, code: &str, message: &str| {
        if count_failure(ui) {
            error(status, code, message)
        } else {
            Response::status(429)
        }
    };
    let body = match parse_object::<SessionBody>(body) {
        Ok(body) if super::auth::valid_nonce(&body.nonce) && body.challenge.len() <= 128 => body,
        _ => return failed(400, "bad_request", "请求无效"),
    };
    let Ok(proof) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&body.proof) else {
        return failed(400, "bad_request", "请求无效");
    };
    // A challenge this process issued, untampered and unexpired (the
    // code it proves is what is one-time).
    if !ui.challenges.valid(&body.challenge, Instant::now()) {
        return failed(400, "challenge_unknown", "登录请求已过期；重新输入登录码");
    }
    let message = super::auth::code_message(&body.challenge, &body.nonce);
    let result = ui
        .auth
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .exchange_with(|code| code.proven_by(&message, &proof), Instant::now());
    match result {
        Exchange::Ok(session, seal) => {
            ui.remove_launch_file();
            ui.touch();
            let signature = ui.server_key.sign(&super::auth::exchange_message(
                &body.nonce,
                &body.challenge,
                &session,
                &seal,
            ));
            Response::json(
                200,
                &json!({"ok": true, "session": session.as_str(), "seal": seal.as_str(), "signature": signature}),
            )
        }
        Exchange::Refused => failed(401, "code_refused", "登录码不对"),
        Exchange::Gone => failed(401, "code_gone", "登录码已使用或已过期；重新运行 aitp ui"),
    }
}

// ------------------------------------------------------------------ Reads

fn now_text() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// One inspect-only read, the settings status and the proxy observation.
/// What one observation read: the classified state, the settings status
/// and the settings `env` (one read of the settings file), the proxy.
type Observed = (
    Classified,
    Settings,
    Option<serde_json::Map<String, serde_json::Value>>,
    dto::ProxyDto,
);

fn observe(paths: &store::StoreCtx) -> Observed {
    let classified = state::classify(paths);
    let (settings, env) = state::settings_read(&classified);
    // Only an address that passes the loopback rule is ever connected to
    // (an invalid listen address is a repair state, never probed).
    let probe = classified
        .config
        .as_ref()
        .filter(|_| classified.listen().is_some())
        .map(|config| {
            provider_cli::probe_state_until(config, Instant::now() + Duration::from_secs(3))
        });
    let proxy = dto::proxy(probe.as_ref(), &classified, now_text());
    (classified, settings, env, proxy)
}

/// `GET /api/environments`. The old layout: the current environment only,
/// with the `migrate` hint; its state and listen address come from the
/// same observation as the snapshot.
async fn environments(ui: &Arc<Ui>) -> Response {
    match envs::layout(&ui.current.service_root) {
        envs::Layout::Legacy => {}
        envs::Layout::Ready => return single::environments(ui).await,
        envs::Layout::Unsupported => return environments_refused(ui),
    }
    let paths = ui.process_scope().paths();
    let ui = Arc::clone(ui);
    let Some(value) = blocking(move || {
        let (classified, _, _, proxy) = observe(&paths);
        let listen = classified
            .config
            .as_ref()
            .map(|config| config.listen.clone());
        serde_json::to_value(envs::legacy_list(&ui.current, proxy.state, listen))
    })
    .await
    else {
        return error(500, "unknown", "读取环境列表失败");
    };
    match value {
        Ok(mut value) => {
            value["ok"] = json!(true);
            Response::json(200, &value)
        }
        Err(_) => error(500, "unknown", "读取环境列表失败"),
    }
}

async fn snapshot(scope: Scoped) -> Response {
    let paths = scope.paths();
    let Some(value) = blocking(move || {
        let (classified, settings, env, proxy) = observe(&paths);
        serde_json::to_value(dto::snapshot(&classified, settings, env.as_ref(), proxy))
    })
    .await
    else {
        return error(500, "unknown", "读取状态失败");
    };
    match value {
        Ok(mut value) => {
            value["ok"] = json!(true);
            Response::json(200, &value)
        }
        Err(_) => error(500, "unknown", "读取状态失败"),
    }
}

async fn diagnostics(ui: &Arc<Ui>, scope: Scoped) -> Response {
    let paths = scope.paths();
    let failure = ui
        .last_failure
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&scope.dir)
        .map(|(action, failure)| (*action, failure.stage.code(), failure.status));
    let code = ui.code.to_string();
    let session = ui
        .auth
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .session()
        .map(|session| session.header_value().to_string());
    let Some(text) = blocking(move || {
        let (classified, settings, env, proxy) = observe(&paths);
        let mut scrubber = crate::redact::Scrubber::default();
        scrubber.add(&code);
        scrubber.add(&code.replace('-', ""));
        if let Some(session) = &session {
            scrubber.add(session);
        }
        if let Some((store, _)) = classified.current() {
            if let Some(secret) = &store.local_secret {
                scrubber.add(secret.expose());
            }
            for provider in &store.providers {
                scrubber.add(provider.credential.expose());
                if let Some(url) = &provider.egress.url {
                    scrubber.add(url.expose());
                    // The password alone, as written and decoded.
                    if let Ok(parsed) = url::Url::parse(url.expose())
                        && let Some(password) = parsed.password()
                    {
                        scrubber.add(password);
                        if let Ok(decoded) = percent_encoding_decode(password) {
                            scrubber.add(&decoded);
                        }
                    }
                }
            }
        }
        let snapshot = dto::snapshot(&classified, settings, env.as_ref(), proxy);
        scrubber.scrub(&diagnostics_text(&snapshot, failure))
    })
    .await
    else {
        return error(500, "unknown", "读取状态失败");
    };
    Response {
        status: 200,
        content_type: "text/plain; charset=utf-8",
        body: text.into_bytes(),
    }
}

/// `%XX` decoding of URL user information.
fn percent_encoding_decode(text: &str) -> Result<String, ()> {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hex = bytes.get(index + 1..index + 3).ok_or(())?;
            let hex = std::str::from_utf8(hex).map_err(|_| ())?;
            decoded.push(u8::from_str_radix(hex, 16).map_err(|_| ())?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ())
}

fn diagnostics_text(
    snapshot: &dto::SnapshotDto,
    failure: Option<(&str, &str, Option<u16>)>,
) -> String {
    let unknown = || "未知".to_string();
    let mut lines = vec![
        format!("{} 诊断信息（已脱敏）", crate::brand::BRAND.product_name),
        format!("时间: {}", now_text()),
        format!("版本: {}", snapshot.version),
        format!("模式: {}", snapshot.mode),
    ];
    if let Some(repair) = &snapshot.repair {
        let how = match (&repair.command, &repair.manual) {
            (Some(command), _) => format!("; 修复命令: {command}"),
            (None, Some(manual)) => format!("; 手动处理: {manual}"),
            (None, None) => String::new(),
        };
        lines.push(format!("需修复: {} ({}){how}", repair.message, repair.code));
    }
    lines.push(format!(
        "已保存 revision: {}; 当前配置: {}",
        snapshot.revision.map_or_else(unknown, |r| r.to_string()),
        snapshot
            .saved_active
            .clone()
            .unwrap_or_else(|| "无".to_string())
    ));
    lines.push(format!(
        "存储 schema: {}; 生效记录对已保存修订: {}",
        snapshot
            .store_schema
            .map_or_else(unknown, |schema| schema.to_string()),
        snapshot.saved_status.unwrap_or("未知")
    ));
    lines.push(format!("Claude Code 设置: {}", snapshot.settings));
    lines.push(format!(
        "生效记录: {} (revision {}, 配置 {})",
        snapshot.receipt.status,
        snapshot
            .receipt
            .applied_revision
            .map_or_else(unknown, |r| r.to_string()),
        snapshot
            .receipt
            .applied_active
            .clone()
            .unwrap_or_else(unknown)
    ));
    lines.push(format!(
        "代理观测（{}）: {} (revision {}, 配置 {}); 地址 {}",
        snapshot.proxy.observed_at,
        snapshot.proxy.state,
        snapshot
            .proxy
            .applied_revision
            .map_or_else(unknown, |r| r.to_string()),
        snapshot
            .proxy
            .applied_profile
            .clone()
            .unwrap_or_else(unknown),
        snapshot.listen.clone().unwrap_or_else(unknown)
    ));
    if let Some(notice) = &snapshot.notice {
        lines.push(format!("提示: {notice}"));
    }
    lines.push(format!("服务商（{} 个）:", snapshot.providers.len()));
    for provider in &snapshot.providers {
        lines.push(format!(
            "  - {} {} [{}] {} auth={} 凭证={} 出口={}{} 来源={}{}",
            provider.id,
            provider.name,
            provider.template,
            provider.base_url,
            provider.auth,
            provider.credential,
            provider.egress.mode,
            provider
                .egress
                .proxy
                .as_ref()
                .map(|proxy| format!(" {proxy}"))
                .unwrap_or_default(),
            provider.source,
            if provider.active { " (当前)" } else { "" }
        ));
    }
    match failure {
        Some((action, stage, status)) => lines.push(format!(
            "本会话最近一次网络操作失败（仅本次 aitp ui 会话）: {action} 阶段={stage} 状态={}",
            status.map_or_else(|| "-".to_string(), |s| s.to_string())
        )),
        None => lines.push("本会话最近一次网络操作失败: 无".to_string()),
    }
    lines.join("\n") + "\n"
}

// ------------------------------------------------------------------ Writes

/// `{"baseline": …}` and nothing else.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaselineBody {
    baseline: String,
}

/// A strict body: unknown or repeated fields, a wrong type or a baseline
/// longer than any this process issues are refused.
fn parse<T: serde::de::DeserializeOwned>(
    body: &[u8],
    baseline: impl Fn(&T) -> &str,
) -> Result<T, Response> {
    let parsed: T = parse_object(body).map_err(|_| Response::status(400))?;
    if !state::baseline_shape(baseline(&parsed)) {
        return Err(Response::status(400));
    }
    Ok(parsed)
}

/// A body that is a JSON object (serde would also take a struct written
/// as an array), parsed strictly into `T`.
pub(super) fn parse_object<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, ()> {
    let first = body.iter().find(|b| !b.is_ascii_whitespace());
    if first != Some(&b'{') {
        return Err(());
    }
    serde_json::from_slice(body).map_err(|_| ())
}

pub(super) fn tx_error(failure: &TxError) -> Response {
    let (status, code, message) = match failure {
        TxError::UnknownTemplate => (400, "template_invalid", "模板无效"),
        TxError::OfficialBaseUrl | TxError::OfficialAuth => {
            (400, "official_fixed", "Claude 官方的地址和认证方式是固定的")
        }
        TxError::OfficialEgressMissing => (400, "egress_required", "请选择出口"),
        TxError::CustomBaseUrlMissing => (400, "base_url_required", "请填写地址"),
        TxError::BaseUrl(_) => (
            400,
            "base_url_invalid",
            "地址无效：需以 http:// 或 https:// 开头，不能带账号、查询参数或 #",
        ),
        TxError::SetupTokenCustom | TxError::UnknownAuth => (400, "auth_invalid", "认证方式无效"),
        TxError::Egress(_) => (
            400,
            "egress_invalid",
            "出口代理地址无效：只支持 http:// 代理",
        ),
        TxError::KeyShape => (
            400,
            "credential_invalid",
            "凭证必须是一行，不能为空，首尾不能有空格",
        ),
        TxError::LocalSecret => (
            400,
            "credential_is_local_secret",
            "这是 AITP 的本机密钥，不是服务商的 Key",
        ),
        TxError::ForeignLocalSecret => (
            400,
            "credential_is_local_secret",
            "这是另一个本机代理程序的本机密钥，不是服务商的 Key",
        ),
        TxError::NameTaken(_) => (400, "name_taken", "已有同名的服务商"),
        TxError::NameInvalid => (
            400,
            "name_invalid",
            "名称需为 1–64 个字符，不含控制字符，首尾不能有空格",
        ),
        TxError::Invalid(_) => (
            400,
            "invalid",
            "保存被拒绝：配置无效（例如出口代理指向 AITP 自己，或凭证过长）",
        ),
        TxError::ProviderMissing => (404, "provider_missing", "服务商不存在（可能已被删除）"),
        TxError::OneClickLocked => (
            400,
            "one_click_locked",
            "一键配置的服务商只能修改名称和凭证；其他地址请新增服务商",
        ),
        TxError::CredentialRequired => (
            400,
            "credential_required",
            "地址或认证方式已改变，需要重新填写凭证",
        ),
        TxError::EgressKeepWithoutProxy => (
            400,
            "egress_keep_invalid",
            "没有已保存的代理地址，请填写新地址",
        ),
        TxError::ActiveProvider(_) => (
            409,
            "provider_active",
            "正在使用的配置用到了这个服务商，不能删除；先切换到其他配置",
        ),
        TxError::ProfileMissing => (404, "profile_missing", "配置不存在（可能已被删除）"),
        TxError::DefaultInherit => (
            400,
            "mapping_invalid",
            "「其他」档不能删除覆盖；选择「原样」",
        ),
        TxError::CrossProviderRemove(_) => (
            400,
            "cross_provider_remove",
            "这一档发往另一个服务商，删除覆盖会改变它的去向；可以修改模型，或在命令行用 aitp profile edit <配置> --reset 整体重置",
        ),
        TxError::Mapping(failure) => return mapping_error(failure),
    };
    error(status, code, message)
}

/// A mapping the store would refuse, in the page's words.
fn mapping_error(failure: &crate::model_map::decide::ProfileError) -> Response {
    use crate::model_map::decide::{ProfileError, TargetError};
    let label = |tier: crate::model_map::Tier| match tier {
        crate::model_map::Tier::Default => "其他",
        other => other.label(),
    };
    let message = match failure {
        ProfileError::InvalidTarget { tier, error } => format!(
            "「{}」档的模型名{}",
            label(*tier),
            match error {
                TargetError::Empty => "不能为空",
                TargetError::TooLong => "超过 200 字节",
                TargetError::ControlCharacter => "含控制字符",
                TargetError::SurroundingWhitespace => "首尾不能有空白",
            }
        ),
        ProfileError::TargetConflict { tiers, .. } => format!(
            "同一个模型名被 {} 档发往不同的服务商；请改成不同的名字",
            tiers
                .iter()
                .map(|tier| label(*tier))
                .collect::<Vec<_>>()
                .join("、")
        ),
    };
    error(400, "mapping_invalid", &message)
}

fn baseline_conflict() -> Response {
    error(
        409,
        "baseline",
        "本次修改未提交：数据已被其他操作改变，请核对后重新提交",
    )
}

/// What a write does inside the locks.
enum Plan {
    Commit(Op, Box<store::Store>),
    AlreadySelected(String),
    /// A pure mapping change of `profile` (`switch` without a config or
    /// settings step).
    Mapping {
        profile: String,
        next: Box<store::Store>,
    },
    /// The edit changes nothing once normalized: not committed.
    Unchanged,
}

/// Where the active profile sends each tier, for the confirmation (§5).
#[derive(serde::Serialize)]
struct RouteRow {
    tier: &'static str,
    provider_id: String,
    provider_name: Option<String>,
    base_url: Option<String>,
    egress: Option<String>,
    model: Option<String>,
    forwards: bool,
}

fn route_rows(store: &store::Store) -> Option<Vec<RouteRow>> {
    let profile = store.active_profile()?;
    let mapping = profile.mapping();
    Some(
        crate::model_map::Tier::ALL
            .into_iter()
            .map(|tier| {
                let effective = mapping.effective(tier);
                let provider = store.provider(effective.provider);
                RouteRow {
                    tier: tier.key(),
                    provider_id: effective.provider.to_string(),
                    provider_name: provider.map(|p| p.name.clone()),
                    base_url: provider.map(|p| crate::redact::url(&p.base_url)),
                    egress: provider.map(|p| crate::redact::egress(&p.egress)),
                    model: effective.model.map(str::to_string),
                    forwards: effective.model.is_some() || mapping.passthrough,
                }
            })
            .collect(),
    )
}

/// The confirmation a change of where the active profile sends needs
/// (§5): `None` when it needs none, else the rows before and after and the
/// token that confirms exactly this change on exactly this baseline.
fn route_confirmation(
    action: &str,
    baseline: &str,
    current: Option<&store::Store>,
    next: &store::Store,
) -> Option<serde_json::Value> {
    if !store::needs_route_confirmation(current, next) {
        return None;
    }
    let before = current.and_then(route_rows);
    let after = route_rows(next);
    // Per tier: the egress setting changed (also its credentials, which the
    // redacted rows cannot show); never the credentials themselves.
    let egress_of = |store: &store::Store, tier: crate::model_map::Tier| {
        store
            .active_profile()
            .and_then(|profile| store.provider(profile.mapping().effective(tier).provider))
            .map(|provider| provider.egress.clone())
    };
    let mut egress_changed = Vec::new();
    let mut egress_credentials_changed = Vec::new();
    if let Some(current) = current {
        for tier in crate::model_map::Tier::ALL {
            let (old, new) = (egress_of(current, tier), egress_of(next, tier));
            if old != new {
                egress_changed.push(tier.key());
                let shown = |egress: &Option<store::EgressSetting>| {
                    egress.as_ref().map(crate::redact::egress)
                };
                if shown(&old) == shown(&new) {
                    egress_credentials_changed.push(tier.key());
                }
            }
        }
    }
    // Names some tier sends whose destination changes (a request already
    // carrying that name goes elsewhere, or is refused locally).
    let provider_name = |store: &store::Store, id: &Option<String>| {
        id.as_deref().map(|id| {
            store
                .provider(id)
                .map_or(id.to_string(), |p| p.name.clone())
        })
    };
    let names: Vec<serde_json::Value> = current
        .map(|current| {
            store::changed_name_destinations(current, next)
                .into_iter()
                .map(|(name, before, after)| {
                    json!({
                        "name": name,
                        "before": provider_name(current, &before),
                        "after": provider_name(next, &after),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    // The token binds the whole change, not its redacted rows: the request
    // (path), the baseline and every byte of the store the commit would
    // write, without the time stamps a resubmission changes (another
    // egress credential, auth, key or profile is another token). Only its
    // digest leaves this process.
    let mut written = next.clone();
    for provider in &mut written.providers {
        provider.created_at.clear();
        provider.updated_at.clear();
    }
    for grant in &mut written.legacy_grants {
        grant.created_at.clear();
    }
    let digest = store::sha256_hex(&written.to_bytes().unwrap_or_default());
    let material = format!("aitp-route-confirm\n{action}\n{baseline}\n{digest}");
    let token = store::sha256_hex(material.as_bytes())[..32].to_string();
    Some(json!({
        "token": token,
        "before": before,
        "after": after,
        "names": names,
        "egress_changed": egress_changed,
        "egress_credentials_changed": egress_credentials_changed,
    }))
}

enum Failed {
    Response(Response),
    /// The commit started and failed: the result is unknown.
    Unknown,
}

/// Both locks, the inspect-only eligibility check (no `prepare`
/// recovery), the baseline, the change, the commit; then, with the locks
/// released, the wait for the running proxy.
async fn write(
    ui: &Arc<Ui>,
    scope: Scoped,
    baseline: String,
    confirm: Option<String>,
    action: String,
    plan: impl FnOnce(&Classified) -> Result<Plan, Response> + Send + 'static,
) -> Response {
    let _serial = ui.writes.lock().await;
    let paths = scope.paths();
    // (target, disk, wait for the proxy, the proxy answered the
    // capabilities check before a first schema 2 save)
    type Done = (Target, &'static str, bool, bool);
    let Some(result) = blocking(move || -> Result<Done, Failed> {
        // Eligibility first, without the locks: a page in repair mode
        // (another user's data among them) never opens a lock file in the
        // data directory. Checked again below, under the locks.
        if let Some(repair) = state::classify(&paths).repair {
            return Err(Failed::Response(repair_response(&repair)));
        }
        // No configuration or provider data is written before both locks
        // are held (opening them may create the lock files): a lock
        // failure is a definite refusal, never "unknown".
        let refused = |_| Failed::Response(lock_refused(&paths));
        let initialization = paths.env().lock_initialization().map_err(refused)?;
        let providers = store::lock_providers_inspect(&paths).map_err(refused)?;
        let classified = state::classify(&paths);
        if let Some(repair) = &classified.repair {
            return Err(Failed::Response(repair_response(repair)));
        }
        if classified.baseline().as_deref() != Some(baseline.as_str()) {
            return Err(Failed::Response(baseline_conflict()));
        }
        let refused = || Failed::Response(not_written());
        let config = classified.config.clone().ok_or_else(refused)?;
        let confirmed = |next: &store::Store| -> Result<(), Failed> {
            match route_confirmation(
                &action,
                &baseline,
                classified.current().map(|(store, _)| store),
                next,
            ) {
                Some(needed)
                    if confirm.as_deref() != needed["token"].as_str() =>
                {
                    Err(Failed::Response(Response::json(
                        409,
                        &json!({
                            "ok": false,
                            "error": "route_confirmation",
                            "message": "这个修改会改变 Claude Code 请求按档位发往的服务商，需要确认",
                            "confirm": needed,
                        }),
                    )))
                }
                _ => Ok(()),
            }
        };
        // A failed commit is a definite refusal only when the disk proves
        // that nothing persisted (still under the locks): no journal (no
        // writer will finish it later) and the store exactly as it was
        // read. Anything else, whatever the error says, is unknown.
        let before = classified.current().map(|(_, digest)| digest.to_string());
        let commit_error = |failure: anyhow::Error| {
            if !untouched(&paths, before.as_deref()) {
                return Failed::Unknown;
            }
            if format!("{failure:#}").contains("refusing to save an invalid") {
                Failed::Response(tx_error(&TxError::Invalid(failure)))
            } else if let Some(repair) = state::classify(&paths).repair {
                // e.g. a receipt that became unreadable.
                Failed::Response(repair_response(&repair))
            } else {
                Failed::Response(error(
                    409,
                    "not_committed",
                    "未写入：保存被拒绝，数据没有改变（例如配置文件会超过 1 MiB）；运行 aitp doctor 查看",
                ))
            }
        };
        let (target, disk, wait, was_running) = match plan(&classified).map_err(Failed::Response)? {
            Plan::Unchanged => {
                let (store, digest) = classified.current().ok_or_else(refused)?;
                (
                    Target {
                        store_id: store.store_id.clone(),
                        revision: store.revision,
                        digest: digest.to_string(),
                        profile: None,
                    },
                    "unchanged",
                    false,
                    false,
                )
            }
            Plan::Mapping { profile, next } => {
                let (current, digest) = classified.current().ok_or_else(refused)?;
                confirmed(&next)?;
                // §2.4: the first schema 2 store only after the running
                // proxy declared that it reads schema 2.
                let upgrade = tx::is_schema_upgrade(Some(current), &next);
                let mut was_running = false;
                if upgrade {
                    match provider_cli::probe_capabilities(&config) {
                        provider_cli::Capability::Supported => was_running = true,
                        provider_cli::Capability::NotRunning => {}
                        provider_cli::Capability::Undeclared => {
                            return Err(Failed::Response(error(
                                409,
                                "schema_undeclared",
                                "未保存：运行中的代理（该监听器）未声明支持 schema 2；先运行 aitp restart",
                            )));
                        }
                        provider_cli::Capability::Refused(reason) => {
                            return Err(Failed::Response(error(
                                409,
                                "capability_refused",
                                &format!(
                                    "未保存：无法确认运行中的代理支持 schema 2（{reason}）；运行 aitp doctor 查看"
                                ),
                            )));
                        }
                    }
                }
                let active = current.active.claude.as_deref() == Some(profile.as_str());
                let outcome = tx::commit_mapping(
                    &paths,
                    (current, digest),
                    *next,
                    classified.listen(),
                    if upgrade {
                        tx::Upgrade::Checked
                    } else {
                        tx::Upgrade::Refuse
                    },
                    // Nothing repaired; an unreadable receipt refuses.
                    store::FloorRead::Inspect,
                )
                .map_err(commit_error)?;
                (Target::of(&outcome), "committed", active || upgrade, was_running)
            }
            Plan::AlreadySelected(profile) => {
                let (store, digest) = classified.current().ok_or_else(refused)?;
                (
                    Target {
                        store_id: store.store_id.clone(),
                        revision: store.revision,
                        digest: digest.to_string(),
                        profile: Some(profile),
                    },
                    "already_selected",
                    true,
                    false,
                )
            }
            Plan::Commit(op, next) => {
                // Tiers on several providers (§5): confirmed in the page.
                confirmed(&next)?;
                let outcome = tx::commit(
                    &paths,
                    classified.current(),
                    &config,
                    op,
                    *next,
                    SettingsStep::None,
                    // Nothing repaired; an unreadable receipt refuses.
                    store::FloorRead::Inspect,
                    // Only a mapping edit writes the first schema 2 store.
                    tx::Upgrade::Refuse,
                )
                .map_err(commit_error)?;
                (Target::of(&outcome), "committed", true, false)
            }
        };
        drop(providers);
        drop(initialization);
        Ok((target, disk, wait, was_running))
    })
    .await
    else {
        return unknown_result();
    };
    let (target, disk, wait, was_running) = match result {
        Ok(result) => result,
        Err(Failed::Response(response)) => return response,
        Err(Failed::Unknown) => return unknown_result(),
    };
    let (proxy, observed) = if wait {
        let waited_target = target.clone();
        let env = Arc::clone(&scope.env);
        let Some(waited) =
            blocking(move || provider_cli::wait_applied_in(&env, &waited_target)).await
        else {
            return unknown_result();
        };
        match waited {
            // It answered the capabilities check and then went away: not
            // "saved only".
            Waited::NotRunning if was_running => ("unconfirmed", None),
            other => proxy_outcome(&other, target.revision),
        }
    } else {
        // Nothing for the proxy to apply now (an inactive profile's
        // mapping, or nothing changed).
        ("not_waited", None)
    };
    Response::json(
        200,
        &json!({
            "ok": true,
            "disk": disk,
            "target": {"store_id": target.store_id, "revision": target.revision},
            "proxy": proxy,
            "observed_revision": observed,
        }),
    )
}

/// The proxy part of a write result, as the command line reports it
/// (`Superseded` is never success).
pub(super) fn proxy_outcome(waited: &Waited, revision: u64) -> (&'static str, Option<u64>) {
    match waited {
        Waited::Applied => ("applied", Some(revision)),
        Waited::NotRunning => ("not_running", None),
        Waited::Superseded { revision, .. } => ("superseded", Some(*revision)),
        Waited::Refused(_) => ("refused", None),
        Waited::TimedOut(applied) => ("timed_out", applied.as_ref().map(|a| a.revision)),
        Waited::Foreign(_) => ("foreign", None),
        Waited::UserMismatch(_) => ("user_mismatch", None),
        Waited::Unconfirmed(_) => ("unconfirmed", None),
    }
}

/// Opens a sealed credential bound to this request.
fn unseal(
    seal: &[u8; 32],
    path: &str,
    baseline: &str,
    sealed: &Sealed,
) -> Result<Secret, Response> {
    crypto::open(seal, &crypto::aad("POST", path, baseline), sealed).ok_or_else(|| {
        error(
            400,
            "credential_sealed",
            "凭证必须在页面内加密后提交；重新运行 aitp ui",
        )
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    baseline: String,
    template: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    auth: Option<String>,
    credential: Sealed,
    egress: EgressBody,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressBody {
    mode: String,
    #[serde(default)]
    keep: bool,
    #[serde(default)]
    proxy: Option<Sealed>,
}

async fn add(ui: &Arc<Ui>, scope: Scoped, path: &str, seal: &[u8; 32], body: &[u8]) -> Response {
    let body: AddBody = match parse(body, |body: &AddBody| &body.baseline) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let key = match unseal(seal, path, &body.baseline, &body.credential) {
        Ok(key) => key,
        Err(response) => return response,
    };
    let official = body.template == "official";
    let egress = match (body.egress.mode.as_str(), &body.egress.proxy) {
        ("proxy", Some(sealed)) if !body.egress.keep => {
            match unseal(seal, path, &body.baseline, sealed) {
                // Only a proxy URL, never a mode word, as an edit checks it.
                Ok(url)
                    if store::EgressSetting::parse(url.expose())
                        .is_ok_and(|setting| setting.mode == "proxy") =>
                {
                    Some(url.expose().to_string())
                }
                Ok(_) => return tx_error(&TxError::Egress(anyhow::anyhow!("egress"))),
                Err(response) => return response,
            }
        }
        ("inherit" | "system" | "direct", None) if !body.egress.keep => {
            Some(body.egress.mode.clone())
        }
        _ => return tx_error(&TxError::Egress(anyhow::anyhow!("egress"))),
    };
    let input = tx::AddInput {
        template: Some(body.template.clone()),
        name: body.name.filter(|name| !name.is_empty()),
        // Fixed for the official template, whatever was sent.
        base_url: if official { None } else { body.base_url },
        auth: if official { None } else { body.auth },
        egress,
    };
    let fields = match tx::add_fields(&input) {
        Ok(fields) => fields,
        Err(error) => return tx_error(&error),
    };
    if let Err(error) = tx::check_key(&key) {
        return tx_error(&error);
    }
    ui.touch();
    write(
        ui,
        scope,
        body.baseline,
        None,
        path.to_string(),
        move |classified| {
            let empty = store::Store::new_empty();
            let current = classified
                .current()
                .map(|(store, _)| store)
                .unwrap_or(&empty);
            // A first store (never enabled): revision 0 until its commit.
            let mut current = current.clone();
            if matches!(classified.store, Some(StoreView::Absent)) {
                current.revision = 0;
            }
            // Never selects the new profile (no `--use`) and never writes the
            // Claude settings.
            tx::add(&current, &fields, &key, false, classified.listen())
                .map(|added| Plan::Commit(Op::ProviderAdd, Box::new(added.next)))
                .map_err(|error| tx_error(&error))
        },
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditBody {
    baseline: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    auth: Option<String>,
    /// `null` or absent: keep (only for the same origin and auth).
    #[serde(default)]
    credential: Option<Sealed>,
    #[serde(default)]
    egress: Option<EgressBody>,
    /// The token of a route confirmation (§5) for exactly this edit.
    #[serde(default, deserialize_with = "present")]
    confirm: Option<String>,
}

async fn edit(
    ui: &Arc<Ui>,
    scope: Scoped,
    path: &str,
    seal: &[u8; 32],
    id: &str,
    body: &[u8],
) -> Response {
    let body: EditBody = match parse(body, |body: &EditBody| &body.baseline) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let credential = match &body.credential {
        None => None,
        Some(sealed) => match unseal(seal, path, &body.baseline, sealed) {
            Ok(key) => Some(key),
            Err(response) => return response,
        },
    };
    let egress = match &body.egress {
        None => None,
        Some(egress) => match (egress.mode.as_str(), egress.keep, &egress.proxy) {
            ("proxy", true, None) => Some(tx::EgressEdit::ProxyKeep),
            ("proxy", false, Some(sealed)) => match unseal(seal, path, &body.baseline, sealed) {
                Ok(url) => Some(tx::EgressEdit::ProxyReplace(url)),
                Err(response) => return response,
            },
            ("inherit" | "system" | "direct", false, None) => {
                Some(tx::EgressEdit::Mode(egress.mode.clone()))
            }
            _ => return tx_error(&TxError::Egress(anyhow::anyhow!("egress"))),
        },
    };
    let input = tx::EditInput {
        name: body.name,
        base_url: body.base_url,
        auth: body.auth,
        credential,
        egress,
    };
    ui.touch();
    let id = id.to_string();
    write(
        ui,
        scope,
        body.baseline,
        body.confirm,
        path.to_string(),
        move |classified| {
            let (current, _) = classified
                .current()
                .ok_or_else(|| tx_error(&TxError::ProviderMissing))?;
            tx::edit(current, &id, input, classified.listen())
                // An existing journal operation name keeps older versions able
                // to read an interrupted edit's journal (no settings step).
                .map(|next| Plan::Commit(Op::ProviderAdd, Box::new(next)))
                .map_err(|error| tx_error(&error))
        },
    )
    .await
}

fn only_baseline(body: &[u8]) -> Result<String, Response> {
    parse(body, |body: &BaselineBody| &body.baseline).map(|body| body.baseline)
}

async fn delete(ui: &Arc<Ui>, scope: Scoped, id: &str, body: &[u8]) -> Response {
    let baseline = match only_baseline(body) {
        Ok(baseline) => baseline,
        Err(response) => return response,
    };
    ui.touch();
    let id = id.to_string();
    let action = format!("/api/providers/{id}/delete");
    write(ui, scope, baseline, None, action, move |classified| {
        let (current, _) = classified
            .current()
            .ok_or_else(|| tx_error(&TxError::ProviderMissing))?;
        // The profiles removed with it are those the page listed for this
        // baseline (`removes` in the snapshot).
        tx::remove(current, &id)
            .map(|next| Plan::Commit(Op::ProviderRm, Box::new(next)))
            .map_err(|error| tx_error(&error))
    })
    .await
}

/// `{"baseline": …, "confirm"?: …}` (a switch).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UseBody {
    baseline: String,
    #[serde(default, deserialize_with = "present")]
    confirm: Option<String>,
}

/// A value that must be a JSON object (serde would also take a struct
/// written as an array); `T` still refuses unknown and repeated fields.
struct ObjectOnly<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for ObjectOnly<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Object<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for Object<T> {
            type Value = T;
            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        deserializer
            .deserialize_map(Object(std::marker::PhantomData))
            .map(ObjectOnly)
    }
}

/// A field that may be absent but never `null`.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

async fn use_profile(ui: &Arc<Ui>, scope: Scoped, id: &str, body: &[u8]) -> Response {
    let body: UseBody = match parse(body, |body: &UseBody| &body.baseline) {
        Ok(body) => body,
        Err(response) => return response,
    };
    ui.touch();
    let id = id.to_string();
    let action = format!("/api/profiles/{id}/use");
    write(
        ui,
        scope,
        body.baseline,
        body.confirm,
        action,
        move |classified| {
            // Only when Claude Code already goes through this instance: the
            // page never takes over or writes the settings.
            if state::settings_status(classified) != Settings::ThisInstance {
                return Err(error(
                    409,
                    "not_connected",
                    "Claude Code 未接入：运行一键命令或 aitp init",
                ));
            }
            let (current, _) = classified
                .current()
                .ok_or_else(|| error(404, "profile_missing", "配置不存在"))?;
            if current.profile(&id).is_none() {
                return Err(error(404, "profile_missing", "配置不存在（可能已被删除）"));
            }
            Ok(match tx::use_profile(current, &id) {
                tx::UsePlan::AlreadySelected => Plan::AlreadySelected(id),
                tx::UsePlan::Switch(next) => Plan::Commit(Op::Switch, next),
            })
        },
    )
    .await
}

/// `POST /api/profiles/<id>` (§7.1): `{baseline, passthrough?, tiers?:
/// {<tier>: {"op": "keep" | "set" | "remove", "model"?}}, confirm?}`. An
/// absent tier is `keep` (an older page never clears a tier it does not
/// show); providers come only from the store.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MappingBody {
    baseline: String,
    #[serde(default, deserialize_with = "present")]
    passthrough: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    tiers: Option<ObjectOnly<TiersBody>>,
    #[serde(default, deserialize_with = "present")]
    confirm: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TiersBody {
    #[serde(default, deserialize_with = "present")]
    opus: Option<ObjectOnly<TierOpBody>>,
    #[serde(default, deserialize_with = "present")]
    sonnet: Option<ObjectOnly<TierOpBody>>,
    #[serde(default, deserialize_with = "present")]
    haiku: Option<ObjectOnly<TierOpBody>>,
    #[serde(default, deserialize_with = "present")]
    fable: Option<ObjectOnly<TierOpBody>>,
    #[serde(default, deserialize_with = "present")]
    default: Option<ObjectOnly<TierOpBody>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TierOpBody {
    op: String,
    /// Absent, or (`set` only) a string or `null` (send the requested name).
    #[serde(default, deserialize_with = "present")]
    model: Option<Option<String>>,
}

/// The edit a mapping body asks for; `Err` for a malformed operation.
fn mapping_input(body: &MappingBody) -> Result<tx::ProfileEditInput, Response> {
    use crate::model_map::Tier;
    let mut input = tx::ProfileEditInput {
        passthrough: body.passthrough,
        ..tx::ProfileEditInput::default()
    };
    if let Some(ObjectOnly(tiers)) = &body.tiers {
        for (tier, op) in [
            (Tier::Opus, &tiers.opus),
            (Tier::Sonnet, &tiers.sonnet),
            (Tier::Haiku, &tiers.haiku),
            (Tier::Fable, &tiers.fable),
            (Tier::Default, &tiers.default),
        ] {
            let Some(ObjectOnly(op)) = op else { continue };
            match (op.op.as_str(), &op.model) {
                ("keep", None) => {}
                ("set", Some(model)) => input.tiers.push((tier, tx::TierEdit::Set(model.clone()))),
                ("remove", None) => input.tiers.push((tier, tx::TierEdit::Remove)),
                _ => return Err(Response::status(400)),
            }
        }
    }
    Ok(input)
}

async fn mapping(ui: &Arc<Ui>, scope: Scoped, id: &str, body: &[u8]) -> Response {
    let body: MappingBody = match parse(body, |body: &MappingBody| &body.baseline) {
        Ok(body) => body,
        Err(response) => return response,
    };
    let input = match mapping_input(&body) {
        Ok(input) => input,
        Err(response) => return response,
    };
    ui.touch();
    let id = id.to_string();
    let action = format!("/api/profiles/{id}");
    write(
        ui,
        scope,
        body.baseline,
        body.confirm,
        action,
        move |classified| {
            let (current, _) = classified
                .current()
                .ok_or_else(|| tx_error(&TxError::ProfileMissing))?;
            match tx::edit_profile(current, &id, &input) {
                Ok(tx::ProfileEditPlan::Unchanged) => Ok(Plan::Unchanged),
                Ok(tx::ProfileEditPlan::Commit(next)) => Ok(Plan::Mapping { profile: id, next }),
                Err(failure) => Err(tx_error(&failure)),
            }
        },
    )
    .await
}

// ------------------------------------------------------------------ Network actions

fn failure_response(failure: &net::Failure) -> Response {
    Response::json(
        200,
        &json!({"ok": false, "stage": failure.stage.code(), "status": failure.status}),
    )
}

/// test / models whose worker stopped without an answer: nothing is
/// written by these actions, so never "the result of the change is
/// unknown".
fn network_stopped() -> Response {
    error(500, "failed", "未完成：内部错误；请重试")
}

/// test / models: eligibility and the baseline checked on every request,
/// and everything the request uses from that one snapshot.
async fn network(ui: &Arc<Ui>, scope: Scoped, id: &str, body: &[u8], models: bool) -> Response {
    let baseline = match only_baseline(body) {
        Ok(baseline) => baseline,
        Err(response) => return response,
    };
    ui.touch();
    let action = if models { "models" } else { "test" };
    // The last failure is kept per environment (its state directory).
    let failure_key = scope.dir.clone();
    // One budget for the whole action, preparation included.
    let deadline = Instant::now() + net::BUDGET_TIME;
    let over_budget = |ui: &Arc<Ui>| {
        let failure = net::Failure {
            stage: net::Stage::Budget,
            status: None,
        };
        let response = failure_response(&failure);
        ui.last_failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(failure_key.clone(), (action, failure));
        response
    };
    let paths = scope.paths();
    let id = id.to_string();
    type Prepared = (
        net::Target,
        Option<String>,
        Option<std::net::SocketAddr>,
        String,
    );
    let prepared = tokio::time::timeout_at(
        deadline.into(),
        blocking(move || -> Result<Prepared, Response> {
            let classified = state::classify(&paths);
            if let Some(repair) = &classified.repair {
                return Err(repair_response(repair));
            }
            if classified.baseline().as_deref() != Some(baseline.as_str()) {
                return Err(baseline_conflict());
            }
            let (current, _) = classified
                .current()
                .ok_or_else(|| tx_error(&TxError::ProviderMissing))?;
            let provider = current
                .provider(&id)
                .ok_or_else(|| tx_error(&TxError::ProviderMissing))?;
            let egress = provider
                .egress
                .choice()
                .map_err(|_| tx_error(&TxError::Egress(anyhow::anyhow!("egress"))))?;
            let config = classified.config.as_ref().ok_or_else(not_written)?;
            // The self-loop check needs the real listen address.
            // The same rule as the proxy's ingress: a loopback socket address.
            let listen: std::net::SocketAddr = config
                .listen
                .parse()
                .ok()
                .filter(|listen: &std::net::SocketAddr| listen.ip().is_loopback())
                .ok_or_else(|| {
                    error(
                        409,
                        "listen_invalid",
                        "config.json 里的代理监听地址无效（必须是本机回环地址）；运行 aitp init 修复",
                    )
                })?;
            // A regular file of bounded size (a FIFO would block); without it
            // no TLS root is trusted and an https test fails at `tls`.
            let ca = provider_cli::ca_file_ok(std::path::Path::new(&config.ca_cert_path))
                .ok()
                .and_then(|()| std::fs::read_to_string(&config.ca_cert_path).ok())
                .unwrap_or_default();
            // A saved key that is a local secret is never sent.
            if let Some(refusal) = tx::local_secret_error(provider.credential.expose()) {
                return Err(tx_error(&refusal));
            }
            let base_url = if provider.template == store::Template::Official {
                store::OFFICIAL_BASE_URL.to_string()
            } else {
                provider.base_url.clone()
            };
            Ok((
                net::Target {
                    base_url,
                    auth: provider.auth_style,
                    credential: provider.credential.clone(),
                    egress,
                },
                config.upstream_proxy.clone(),
                Some(listen),
                ca,
            ))
        }),
    )
    .await;
    let (target, setting, listen, ca) = match prepared {
        Err(_) => return over_budget(ui),
        Ok(Some(Ok(prepared))) => prepared,
        Ok(Some(Err(response))) => return response,
        Ok(None) => return network_stopped(),
    };
    // The inference client: provider egress, self-loop check against the
    // real listen address, the inference TLS roots, no redirects.
    let clients = tokio::time::timeout_at(
        deadline.into(),
        blocking(move || {
            let upstream =
                UpstreamProxy::new(setting.as_deref(), listen, Vec::new()).track_system();
            HttpClients::new(Arc::new(upstream), move || {
                crate::upstream_tls::upstream_http_client_builder(&ca)
                    .redirect(reqwest::redirect::Policy::none())
                    .connect_timeout(net::BUDGET_TIME)
            })
        }),
    )
    .await;
    let clients = match clients {
        Err(_) => return over_budget(ui),
        Ok(Some(clients)) => clients,
        Ok(None) => return network_stopped(),
    };
    let result = if models {
        net::models(&clients, deadline, &target).await.map(|models| {
            json!({"ok": true, "action": action, "models": models.ids, "truncated": models.truncated})
        })
    } else {
        net::test(&clients, deadline, &target)
            .await
            .map(|tested| match tested {
                net::Tested::Models { count, millis } => {
                    json!({"ok": true, "action": action, "via": "models", "count": count, "millis": millis})
                }
                net::Tested::CountTokens { millis } => {
                    json!({"ok": true, "action": action, "via": "count_tokens", "millis": millis})
                }
            })
    };
    // The budget covers everything up to here (client construction and
    // the final parse included): late success is not success.
    let result = match result {
        Ok(_) if Instant::now() > deadline => Err(net::Failure {
            stage: net::Stage::Budget,
            status: None,
        }),
        other => other,
    };
    match result {
        Ok(value) => Response::json(200, &value),
        Err(failure) => {
            let response = failure_response(&failure);
            ui.last_failure
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(failure_key, (action, failure));
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_outcomes_mirror_the_command_line_and_superseded_is_not_success() {
        assert_eq!(proxy_outcome(&Waited::Applied, 5), ("applied", Some(5)));
        assert_eq!(proxy_outcome(&Waited::NotRunning, 5), ("not_running", None));
        let superseded = Waited::Superseded {
            revision: 7,
            active_profile: None,
        };
        assert_eq!(proxy_outcome(&superseded, 5), ("superseded", Some(7)));
        assert_eq!(
            proxy_outcome(&Waited::TimedOut(None), 5),
            ("timed_out", None)
        );
        for waited in [
            Waited::Refused("r".into()),
            Waited::Foreign("f".into()),
            Waited::UserMismatch("u".into()),
            Waited::Unconfirmed("c".into()),
        ] {
            assert_ne!(proxy_outcome(&waited, 5).0, "applied");
        }
    }

    #[test]
    fn post_routes_take_only_well_formed_ids() {
        assert!(matches!(post_action("/api/session"), Some(Action::Session)));
        assert!(matches!(
            post_action("/api/providers/p_0123456789ab/edit"),
            Some(Action::Edit(_))
        ));
        assert!(post_action("/api/providers/p_0123/edit").is_none());
        assert!(post_action("/api/providers/../edit").is_none());
        assert!(post_action("/api/profiles/p_0123456789ab/use").is_none());
        assert!(matches!(
            post_action("/api/profiles/c_0123456789ab"),
            Some(Action::Mapping(_))
        ));
        assert!(post_action("/api/profiles/c_0123/").is_none());
        assert!(matches!(
            post_action("/api/profiles/c_0123456789ab/use"),
            Some(Action::Use(_))
        ));
        assert!(matches!(
            post_action("/api/environments"),
            Some(Action::AddEnvironment)
        ));
        assert!(matches!(
            post_action("/api/environments/preflight"),
            Some(Action::AddEnvironment)
        ));
    }

    /// `/api/env/<id>/…` takes exactly the unprefixed actions plus start /
    /// stop; never the session or global routes, never a malformed id.
    #[test]
    fn environment_routes_mirror_the_unprefixed_ones() {
        const NAME: &str = "claude-0123456789abcdef01234567";
        let scoped =
            |path: &str| env_post_action(path).map(|(id, action)| (id.to_string(), action));
        assert!(matches!(
            scoped("/api/env/default/providers"),
            Some((id, Action::AddProvider)) if id == "default"
        ));
        assert!(matches!(
            scoped(&format!("/api/env/{NAME}/providers/p_0123456789ab/edit")),
            Some((id, Action::Edit(p))) if id == NAME && p == "p_0123456789ab"
        ));
        assert!(matches!(
            scoped("/api/env/default/profiles/c_0123456789ab/use"),
            Some((_, Action::Use(_)))
        ));
        assert!(matches!(
            scoped("/api/env/default/service/start"),
            Some((_, Action::Service(true)))
        ));
        assert!(matches!(
            scoped("/api/env/default/service/stop"),
            Some((_, Action::Service(false)))
        ));
        for refused in [
            "/api/env/default/session",
            "/api/env/default/hello",
            "/api/env/default/environments",
            "/api/env/default/environments/preflight",
            "/api/env/default/service/restart",
            "/api/env/default/env/default/providers",
            "/api/env/claude-1/providers",
            "/api/env/Default/providers",
            "/api/env//providers",
        ] {
            assert!(scoped(refused).is_none(), "{refused}");
        }
    }
}
