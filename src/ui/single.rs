//! The management page in the new layout (rev 6 §2: `<root>/services.json`
//! exists), multi-environment spec §3.10:
//!
//! - `GET /api/environments`: every registered environment and the one
//!   this process was started in, with the registry's desired state, the
//!   supervisor's receipt (state, reason, listener) and a CA probe of the
//!   listener. A registry that cannot be read is an error, never an empty
//!   list.
//! - `/api/env/<id>/…`: the environment's own stores through a registered
//!   [`EnvContext`] built from a confirmed [`EnvIdentity`] (the same
//!   classification, locks and ownership checks as before). Unknown ids
//!   are 404, unconfirmed ones 409; a Codex environment has no provider or
//!   profile routes (404).
//! - `POST /api/env/<id>/service/start|stop`: the service operation layer
//!   (L4, registry, supervisor, receipt); "not confirmed" and "changed by a
//!   later write" are their own outcomes, never "ok".
//! - Adding a directory: a preflight (checks, the expected id, a one-time
//!   operation id), then the sealed submit, which runs `init --create-only`
//!   with the expected id, directory and root as a child process of this
//!   program and reports what it observes afterwards (created, registered,
//!   running) one by one; a timeout is reported as such.
use super::api::{blocking, error, parse_object, tx_error};
use super::crypto::{self, Sealed};
use super::envs::{self, Current, EnvironmentDto, EnvironmentsDto};
use super::http::Response;
use super::{Scoped, Ui};
use crate::brand::BRAND;
use crate::env_context::EnvContext;
use crate::env_create::{self, Candidate, Refusal};
use crate::env_identity::{EnvId, EnvIdentity, FAMILIES, FamilyKey, Verified};
use crate::environment_scope;
use crate::provider_cli;
use crate::provider_store::Secret;
use crate::provider_tx as tx;
use crate::service_ops::{self, Ctx, Target};
use crate::service_platform as platform;
use crate::service_registry::{
    self as registry, EnvReceipt, Registry, RegistryRead, ServiceReceipt, SlotState,
};
use serde::Deserialize;
use serde_json::json;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The path the add is sealed for (the preflight is `…/preflight`).
const ADD_PATH: &str = "/api/environments";
/// A child `init` that has not finished by then is stopped (§3.10 step 5).
const ADD_TIMEOUT: Duration = Duration::from_secs(120);
/// An operation id is good for this long, once.
const OP_TTL: Duration = Duration::from_secs(10 * 60);
/// Preflights kept at most (the oldest goes first).
const MAX_OPS: usize = 8;
/// The child's output kept for the result message.
const OUTPUT_CAP: usize = 64 * 1024;

// ------------------------------------------------------------------ Registry and receipt

/// The registry, the receipt and the supervisor, read once per request.
///
/// A receipt slot is evidence only through [`View::trusted_slot`]: the
/// receipt of the running supervisor ([`registry::valid_receipt`]) whose
/// registry view is healthy, of this registry instance, and at least as new
/// as the registry's revision. Anything else is "not known" (never
/// "running"), whatever the slot says.
struct View {
    registry: Registry,
    receipt: Option<ServiceReceipt>,
    /// The receipt shows the registry as it is now.
    current: bool,
    /// Proven: no supervisor runs for this root.
    stopped: bool,
}

/// The receipt (already valid: its run is the running supervisor) shows a
/// healthy view of `registry` as it is now (the same checks as `judge`).
fn receipt_current(registry: &Registry, receipt: Option<&ServiceReceipt>) -> bool {
    receipt.is_some_and(|receipt| {
        receipt.run.is_some()
            && receipt.registry.status == "ok"
            && receipt.registry.reason.is_none()
            && receipt.registry.instance.as_deref() == Some(registry.instance.as_str())
            && receipt
                .registry
                .observed_revision
                .is_some_and(|seen| seen >= registry.revision)
    })
}

/// 409: the registry cannot be used (nothing read or written beyond it).
fn registry_error(root: &Path, read: &RegistryRead) -> Response {
    let path = registry::registry_path(root);
    let detail = match read {
        RegistryRead::Missing => "文件不存在".to_string(),
        RegistryRead::Unreadable(reason) => format!("无法读取：{reason}"),
        RegistryRead::FutureSchema(schema) => format!("来自更新的版本（schema {schema}）"),
        RegistryRead::Corrupt(reason) => format!("格式无效：{reason}"),
        RegistryRead::Ok(_) => "未知".to_string(),
    };
    error(
        409,
        "registry_unreadable",
        &format!(
            "无法读取环境登记表 {}（{detail}）；运行 {} --environment all status 查看",
            path.display(),
            BRAND.binary_name
        ),
    )
}

impl View {
    fn read(root: &Path) -> Result<Self, Response> {
        let registry = match registry::read_registry(root) {
            RegistryRead::Ok(registry) => registry,
            other => return Err(registry_error(root, &other)),
        };
        let receipt = registry::valid_receipt(root);
        let stopped = receipt.is_none() && platform::state(root) == platform::State::Stopped;
        Ok(Self::from_parts(registry, receipt, stopped))
    }

    /// `receipt` must already be valid (or `None`).
    fn from_parts(registry: Registry, receipt: Option<ServiceReceipt>, stopped: bool) -> Self {
        let current = receipt_current(&registry, receipt.as_ref());
        Self {
            registry,
            receipt,
            current,
            stopped,
        }
    }

    /// The one source of an environment's state, reason and listener.
    fn trusted_slot(&self, id: EnvId) -> Option<&EnvReceipt> {
        if !self.current {
            return None;
        }
        self.receipt.as_ref()?.environments.get(&id.to_string())
    }

    /// The listener, only from a trusted slot.
    fn listen(&self, id: EnvId) -> Option<String> {
        self.trusted_slot(id).and_then(|slot| slot.listen.clone())
    }

    fn registered(&self, id: EnvId) -> bool {
        self.registry.environments.contains_key(&id.to_string())
    }

    /// `(state, reason)` of `id`; `None` where it is not known.
    fn state(&self, id: EnvId) -> (Option<&'static str>, Option<String>) {
        let key = id.to_string();
        let Some(entry) = self.registry.environments.get(&key) else {
            return (None, Some(registry::reason::UNREGISTERED.to_string()));
        };
        if entry.hold.is_some() {
            return (Some("held"), None);
        }
        if self.stopped {
            return (Some("stopped"), None);
        }
        if !self.current {
            // No trusted receipt: not known (the receipt's own registry
            // error, when it reports one, is the reason).
            let reason = self
                .receipt
                .as_ref()
                .and_then(|receipt| receipt.registry.reason.clone());
            return (None, reason);
        }
        match self.trusted_slot(id) {
            Some(slot) => (Some(slot_state(slot.state)), slot.reason.clone()),
            // The current view has no slot for a disabled environment.
            None if !entry.enabled => (Some("stopped"), None),
            None => (None, None),
        }
    }
}

fn slot_state(state: SlotState) -> &'static str {
    match state {
        SlotState::Starting => "starting",
        SlotState::Running => "running",
        SlotState::Draining => "draining",
        SlotState::Stopped => "stopped",
        SlotState::Failed => "failed",
        SlotState::Held => "held",
    }
}

fn home() -> Result<PathBuf, Response> {
    environment_scope::layout()
        .map(|(home, _)| home)
        .map_err(|_| error(500, "unknown", "无法确定用户主目录"))
}

/// `default`, `claude` or `codex` (the page lists no other family).
fn kind(id: EnvId) -> Option<&'static str> {
    match id {
        EnvId::Default => Some("default"),
        EnvId::Named {
            family: FamilyKey::Claude,
            ..
        } => Some("claude"),
        EnvId::Named {
            family: FamilyKey::Codex,
            ..
        } => Some("codex"),
        EnvId::Named { .. } => None,
    }
}

fn unknown_environment(id: &str) -> Response {
    error(
        404,
        "unknown_environment",
        &format!("环境 {id} 没有登记（可能已被移除）"),
    )
}

// ------------------------------------------------------------------ The list

fn identity_word(verified: &Verified) -> &'static str {
    match verified {
        Verified::Confirmed => "confirmed",
        Verified::Missing => "missing",
        Verified::Unusable(_) => "unusable",
        Verified::Mismatch => "mismatch",
    }
}

/// The CA probe of `listen` in the snapshot's proxy vocabulary.
fn probe(config: Option<&crate::AppConfig>, listen: Option<&str>, until: Instant) -> &'static str {
    let (Some(config), Some(listen)) = (config, listen) else {
        return "unknown";
    };
    // Only a loopback socket address is ever connected to.
    if !listen
        .parse::<std::net::SocketAddr>()
        .is_ok_and(|address| address.ip().is_loopback())
    {
        return "unknown";
    }
    let mut config = config.clone();
    config.listen = listen.to_string();
    match provider_cli::probe_state_until(&config, until) {
        provider_cli::Probe::NotRunning => "not_running",
        provider_cli::Probe::Foreign(_) => "foreign",
        provider_cli::Probe::Unsupported => "unsupported",
        provider_cli::Probe::Error(_) => "unknown",
        provider_cli::Probe::State(state) => {
            let user = crate::provider_store::current_user();
            if state.user != user && state.user != "unknown" && user != "unknown" {
                "user_mismatch"
            } else {
                "running"
            }
        }
    }
}

fn products(root: &Path, home: &Path, id: EnvId) -> Vec<envs::ProductDto> {
    match id {
        EnvId::Default => ["claude", "codex"]
            .into_iter()
            .map(|family| {
                let dir = home.join(format!(".{family}"));
                envs::product(family, environment_scope::normalize(&dir).ok())
            })
            .collect(),
        EnvId::Named { family, .. } => {
            vec![envs::product(
                family.name(),
                envs::read_product_dir(&id.dir(root)),
            )]
        }
    }
}

/// The products of an environment whose directory is not read (its
/// identity is not confirmed): the families, no directory.
fn unread_products(id: EnvId) -> Vec<envs::ProductDto> {
    match id {
        EnvId::Default => ["claude", "codex"]
            .into_iter()
            .map(|family| envs::product(family, None))
            .collect(),
        EnvId::Named { family, .. } => vec![envs::product(family.name(), None)],
    }
}

/// The environments listed: every registered one the page shows, and this
/// process's own when it is not registered (yet) but exists (a default
/// environment without its `config.json` does not).
fn listed_ids(view: &View, current: &Current) -> Vec<EnvId> {
    let root = &current.service_root;
    let unregistered_current = EnvId::parse(&current.id).filter(|id| {
        view.registered(*id)
            || *id != EnvId::Default
            || std::fs::symlink_metadata(id.dir(root).join(crate::CONFIG_FILENAME.get())).is_ok()
    });
    let mut ids: Vec<EnvId> = view
        .registry
        .environments
        .keys()
        .filter_map(|key| EnvId::parse(key))
        .chain(unregistered_current)
        .filter(|id| kind(*id).is_some())
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn list(current: &Current) -> Result<EnvironmentsDto, Response> {
    let root = &current.service_root;
    let home = home()?;
    let view = View::read(root)?;
    let ids = listed_ids(&view, current);
    let until = Instant::now() + Duration::from_secs(3);
    let environments = std::thread::scope(|threads| {
        let handles: Vec<_> = ids
            .iter()
            .map(|&id| {
                let (view, home) = (&view, &home);
                threads.spawn(move || {
                    let identity = EnvIdentity::verify(root, home, id);
                    // Unconfirmed: only the registry's and the receipt's
                    // facts and the identity error; nothing of its own
                    // directory is read and its listener is not probed.
                    let confirmed = identity.verified == Verified::Confirmed;
                    let config = confirmed
                        .then(|| {
                            crate::read_app_config_at_if_present(
                                &id.dir(root).join(crate::CONFIG_FILENAME.get()),
                            )
                            .ok()
                            .flatten()
                        })
                        .flatten();
                    let listen = view.listen(id);
                    let (state, reason) = view.state(id);
                    let kind = kind(id).unwrap_or("claude");
                    let products = if confirmed {
                        products(root, home, id)
                    } else {
                        unread_products(id)
                    };
                    EnvironmentDto {
                        id: id.to_string(),
                        kind,
                        dir: id.dir(root).display().to_string(),
                        products,
                        identity: identity_word(&identity.verified),
                        enabled: view
                            .registry
                            .environments
                            .get(&id.to_string())
                            .map(|entry| entry.enabled),
                        state,
                        reason,
                        probe: probe(config.as_ref(), listen.as_deref(), until),
                        listen,
                        providers: kind != "codex",
                        service: true,
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join())
            .collect::<Result<Vec<_>, _>>()
    })
    .map_err(|_| error(500, "unknown", "读取环境列表失败"))?;
    Ok(EnvironmentsDto {
        layout: "ready",
        notice: None,
        can_add: true,
        current: current.id.clone(),
        environments,
    })
}

/// `GET /api/environments` in the new layout.
pub(super) async fn environments(ui: &Arc<Ui>) -> Response {
    let ui = Arc::clone(ui);
    let Some(listed) = blocking(move || list(&ui.current)).await else {
        return error(500, "unknown", "读取环境列表失败");
    };
    let list = match listed {
        Ok(list) => list,
        Err(response) => return response,
    };
    match serde_json::to_value(list) {
        Ok(mut value) => {
            value["ok"] = json!(true);
            Response::json(200, &value)
        }
        Err(_) => error(500, "unknown", "读取环境列表失败"),
    }
}

// ------------------------------------------------------------------ Per-environment stores

/// The stores of environment `id` (`/api/env/<id>/…` except start / stop).
pub(super) fn scope(current: &Current, id: &str) -> Result<Scoped, Response> {
    let root = &current.service_root;
    let env = EnvId::parse(id).ok_or_else(|| unknown_environment(id))?;
    let registered = match registry::read_registry(root) {
        RegistryRead::Ok(registry) => registry.environments.contains_key(id),
        other => return Err(registry_error(root, &other)),
    };
    if !registered && id != current.id {
        return Err(unknown_environment(id));
    }
    if kind(env) == Some("codex") {
        return Err(error(
            404,
            "not_applicable",
            "Codex 环境没有服务商和配置；在管理页只能查看状态和启停",
        ));
    }
    let identity = EnvIdentity::verify(root, &home()?, env);
    if identity.verified != Verified::Confirmed {
        return Err(error(
            409,
            "identity_unconfirmed",
            &format!(
                "环境 {id} 的身份无法确认（{}）；运行 {} --environment {id} status 查看",
                identity_word(&identity.verified),
                BRAND.binary_name
            ),
        ));
    }
    Ok(Scoped {
        dir: identity.dir.clone(),
        env: EnvContext::registered(root.clone(), identity),
    })
}

// ------------------------------------------------------------------ Start / stop

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyBody {}

/// The page's outcome of a service operation's exit code (§2.2).
fn outcome(code: i32) -> &'static str {
    match code {
        0 => "ok",
        service_ops::EXIT_UNCONFIRMED => "unconfirmed",
        service_ops::EXIT_SUPERSEDED => "overridden",
        _ => "failed",
    }
}

fn service_blocking(current: &Current, env: EnvId, start: bool) -> Response {
    let root = current.service_root.clone();
    let key = env.to_string();
    let home = match home() {
        Ok(home) => home,
        Err(response) => return response,
    };
    let view = match View::read(&root) {
        Ok(view) => view,
        Err(response) => return response,
    };
    if !view.registered(env) && key != current.id {
        return unknown_environment(&key);
    }
    if start {
        let identity = EnvIdentity::verify(&root, &home, env);
        if identity.verified != Verified::Confirmed {
            return error(
                409,
                "identity_unconfirmed",
                &format!(
                    "未启动：环境 {key} 的身份无法确认（{}）；运行 {} --environment {key} status 查看",
                    identity_word(&identity.verified),
                    BRAND.binary_name
                ),
            );
        }
        if view
            .registry
            .environments
            .get(&key)
            .is_some_and(|entry| entry.hold.is_some())
        {
            return error(
                409,
                "held",
                "未启动：这个环境正在初始化（写入首个本机密钥）；在对应项目目录重新运行原来的 init",
            );
        }
    }
    let ctx = Ctx { root, home };
    let target = Target::Envs(vec![env]);
    let result = if start {
        service_ops::start(&ctx, &target)
    } else {
        service_ops::stop(&ctx, &target)
    };
    let report = match result {
        Ok(report) => report,
        // Refused or interrupted inside the operation layer: what it wrote
        // is not known here.
        Err(failure) => {
            return error(
                500,
                "unknown",
                &format!("结果未知：{failure:#}；以页面上的当前状态为准"),
            );
        }
    };
    let outcome = outcome(report.code());
    let (state, reason) = View::read(&ctx.root).map_or((None, None), |view| view.state(env));
    let message = (outcome != "ok")
        .then(|| report.summary())
        .filter(|text| !text.is_empty());
    Response::json(
        200,
        &json!({
            "ok": outcome == "ok",
            "outcome": outcome,
            "state": state,
            "reason": reason,
            "message": message,
        }),
    )
}

/// `POST /api/env/<id>/service/start|stop` (`{}`): one write at a time.
pub(super) async fn service(ui: &Arc<Ui>, id: &str, start: bool, body: &[u8]) -> Response {
    if parse_object::<EmptyBody>(body).is_err() {
        return Response::status(400);
    }
    let Some(env) = EnvId::parse(id) else {
        return unknown_environment(id);
    };
    ui.touch();
    let _serial = ui.writes.lock().await;
    let ui = Arc::clone(ui);
    blocking(move || service_blocking(&ui.current, env, start))
        .await
        .unwrap_or_else(|| error(500, "unknown", "结果未知；以页面上的当前状态为准"))
}

// ------------------------------------------------------------------ Adding a directory

/// What a preflight checked, kept for its one submit.
#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingAdd {
    candidate: Candidate,
    issued: Instant,
}

/// The preflights not used yet.
#[derive(Default)]
pub(crate) struct Ops {
    pending: Vec<(String, PendingAdd)>,
}

impl Ops {
    fn issue(&mut self, candidate: Candidate, now: Instant) -> String {
        self.pending
            .retain(|(_, pending)| now.saturating_duration_since(pending.issued) < OP_TTL);
        while self.pending.len() >= MAX_OPS {
            self.pending.remove(0);
        }
        let op = format!("op_{}", uuid::Uuid::new_v4().simple());
        self.pending.push((
            op.clone(),
            PendingAdd {
                candidate,
                issued: now,
            },
        ));
        op
    }

    /// The preflight of `op`, removed (an expired one is gone too).
    fn take(&mut self, op: &str, now: Instant) -> Option<Candidate> {
        let index = self.pending.iter().position(|(id, _)| id == op)?;
        let (_, pending) = self.pending.remove(index);
        (now.saturating_duration_since(pending.issued) < OP_TTL).then_some(pending.candidate)
    }
}

/// A refusal in the page's words (nothing was written).
fn refusal_response(status: u16, refusal: &Refusal) -> Response {
    let text = match refusal {
        Refusal::Invalid(reason) => format!("目录无效（需要一行绝对路径）：{reason}"),
        Refusal::InsideRoot(root) => format!(
            "不能使用 {} 的数据目录 {}，也不能是其中或包含它的目录",
            BRAND.product_name,
            root.display()
        ),
        Refusal::DefaultDir(dir) => format!(
            "不能使用默认的 {}，也不能是其中或包含它的目录",
            dir.display()
        ),
        Refusal::Alias { env, dir } => {
            format!("这个目录就是已有环境 {env} 的目录 {}", dir.display())
        }
        Refusal::Nested { env, dir } => {
            format!("这个目录与已有环境 {env} 的目录 {} 互相包含", dir.display())
        }
        Refusal::NotOwned(reason) => {
            format!("目录（或最近的已存在上级目录）需要属于本用户、其他用户不可写：{reason}")
        }
        Refusal::Exists { id, dir } => format!(
            "这个目录已经有 {} 环境 {id}（可能未完成）；在终端运行 {} 完成它",
            BRAND.product_name,
            env_create::finish_command(dir)
        ),
        Refusal::UnsafeRoot(reason) => format!(
            "{} 的数据目录需要属于本用户、不是链接、其他用户不可写：{reason}",
            BRAND.product_name
        ),
        Refusal::Unreadable(reason) => format!("无法确认：{reason}"),
    };
    error(status, refusal.code(), &format!("未添加：{text}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreflightBody {
    dir: String,
}

/// `POST /api/environments/preflight` (`{dir}`): the checks, the
/// normalized directory, the expected id and a one-time operation id.
pub(super) async fn preflight(ui: &Arc<Ui>, body: &[u8]) -> Response {
    let Ok(body) = parse_object::<PreflightBody>(body) else {
        return Response::status(400);
    };
    let dir = match env_create::parse_dir(&body.dir) {
        Ok(dir) => dir,
        Err(refusal) => return refusal_response(400, &refusal),
    };
    ui.touch();
    let root = ui.current.service_root.clone();
    let Some(checked) = blocking(move || -> Result<Candidate, Response> {
        let home = home()?;
        env_create::check(&root, &home, &dir, true)
            .map_err(|refusal| refusal_response(409, &refusal))
    })
    .await
    else {
        return error(500, "failed", "未完成：内部错误；请重试");
    };
    let candidate = match checked {
        Ok(candidate) => candidate,
        Err(response) => return response,
    };
    let Some(dir) = candidate.dir.to_str().map(str::to_string) else {
        return refusal_response(400, &Refusal::Invalid("not UTF-8".into()));
    };
    let id = candidate.id.to_string();
    let op = ui
        .adds
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .issue(candidate, Instant::now());
    Response::json(200, &json!({"ok": true, "dir": dir, "id": id, "op": op}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    op: String,
    id: String,
    dir: String,
    base_url: String,
    credential: Sealed,
}

/// How the child `init` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    /// It exited with this code (`None`: by a signal).
    Exited(Option<i32>),
    /// It ran past the timeout and was stopped.
    TimedOut,
}

/// What the disk shows afterwards (`None`: not known).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Observed {
    created: Option<bool>,
    registered: Option<bool>,
    running: Option<bool>,
}

/// What the disk shows after the child ended. `created` is `true` only
/// when the child exited 0 (it confirmed the environment itself); after any
/// other end it is `false` only when the environment directory is
/// confirmed absent, otherwise not known. `running` comes only from a
/// trusted receipt slot, and is not known for an environment that is not
/// registered.
fn observe(root: &Path, id: EnvId, ended: Ended) -> Observed {
    let created = if ended == Ended::Exited(Some(0)) {
        Some(true)
    } else {
        match std::fs::symlink_metadata(id.dir(root)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
            _ => None,
        }
    };
    let Ok(view) = View::read(root) else {
        return Observed {
            created,
            registered: None,
            running: None,
        };
    };
    Observed {
        created,
        registered: Some(view.registered(id)),
        running: running(&view, id),
    }
}

/// Whether the proxy runs, from the trusted slot alone: `true` when it
/// says running, `false` only when it says stopped, otherwise not known
/// (a hold, the desired state or a missing slot never say "not running").
fn running(view: &View, id: EnvId) -> Option<bool> {
    match view.trusted_slot(id).map(|slot| slot.state) {
        Some(SlotState::Running) => Some(true),
        Some(SlotState::Stopped) => Some(false),
        _ => None,
    }
}

/// The add's answer from how the child ended and what the disk shows.
fn add_response(
    candidate: &Candidate,
    ended: Ended,
    observed: Observed,
    detail: Option<String>,
) -> Response {
    let detail_suffix = detail
        .as_deref()
        .map(|detail| format!("（{detail}）"))
        .unwrap_or_default();
    match ended {
        // Refused under L2 before this run wrote anything: whatever is
        // there now was made by another initialization, never this add.
        Ended::Exited(Some(crate::EXIT_CREATE_EXISTS)) => {
            return error(
                409,
                "exists",
                &format!(
                    "未添加：目录已由其他初始化创建（可能未完成）；在终端运行 {} 完成它{detail_suffix}",
                    env_create::finish_command(&candidate.dir)
                ),
            );
        }
        Ended::Exited(Some(crate::EXIT_CREATE_CHANGED))
            if observed.created == Some(false) && observed.registered == Some(false) =>
        {
            return error(
                409,
                "changed",
                &format!("未添加：目录在检查之后发生了变化，请重新检查{detail_suffix}"),
            );
        }
        _ => {}
    }
    let status_hint = format!(
        "运行 {} --environment {} status 查看",
        BRAND.binary_name, candidate.id
    );
    let (outcome, message) = match ended {
        Ended::TimedOut => (
            "timed_out",
            Some(format!(
                "初始化超过 {} 秒，已终止；结果未知，各项以重新观察到的状态为准；{status_hint}",
                ADD_TIMEOUT.as_secs()
            )),
        ),
        Ended::Exited(Some(0)) => ("done", None),
        Ended::Exited(Some(service_ops::EXIT_UNCONFIRMED)) => (
            "unconfirmed",
            Some(format!(
                "初始化没有确认完成（代理的启动未确认）{detail_suffix}；{status_hint}"
            )),
        ),
        Ended::Exited(Some(service_ops::EXIT_SUPERSEDED)) => (
            "overridden",
            Some(format!(
                "这个环境的启停已被之后的操作改变{detail_suffix}；{status_hint}"
            )),
        ),
        Ended::Exited(_) => (
            "failed",
            Some(format!("初始化失败{detail_suffix}；{status_hint}")),
        ),
    };
    let ok = outcome == "done"
        && observed.created == Some(true)
        && observed.registered == Some(true)
        && observed.running == Some(true);
    let message = if outcome == "done" && !ok {
        Some(format!("已初始化，但代理没有确认在运行；{status_hint}"))
    } else {
        message
    };
    Response::json(
        200,
        &json!({
            "ok": ok,
            "outcome": outcome,
            "id": candidate.id.to_string(),
            "dir": candidate.dir.display().to_string(),
            "created": observed.created,
            "registered": observed.registered,
            "running": observed.running,
            "message": message,
        }),
    )
}

/// Debug builds: `<prefix>TEST_UI_ADD_TIMEOUT_MS` shortens the timeout
/// (the timeout tests); release builds never read it.
fn add_timeout() -> Duration {
    #[cfg(debug_assertions)]
    if let Ok(text) = std::env::var(format!(
        "{}TEST_UI_ADD_TIMEOUT_MS",
        BRAND.scripts.env_prefix
    )) && let Ok(millis) = text.parse::<u64>()
    {
        return Duration::from_millis(millis);
    }
    ADD_TIMEOUT
}

/// Reads at most [`OUTPUT_CAP`] bytes of `stream` (the rest is drained).
fn collect(stream: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut kept = Vec::new();
        if let Some(mut stream) = stream {
            let mut buffer = [0_u8; 4096];
            while let Ok(read) = stream.read(&mut buffer) {
                if read == 0 {
                    break;
                }
                let room = OUTPUT_CAP.saturating_sub(kept.len());
                kept.extend_from_slice(&buffer[..read.min(room)]);
            }
        }
        kept
    })
}

/// The last non-empty line of the child's output, without the key.
fn last_line(output: &[u8], key: &Secret) -> Option<String> {
    let text = String::from_utf8_lossy(output);
    let line = text
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())?;
    let mut scrubber = crate::redact::Scrubber::default();
    scrubber.add(key.expose());
    let line = scrubber.scrub(line);
    Some(line.chars().take(400).collect())
}

/// Runs `init --create-only` for `candidate` (key on standard input) and
/// reports what it did.
fn run_add(root: &Path, candidate: &Candidate, base_url: &str, key: &Secret) -> Response {
    let not_started = |what: String| {
        error(
            409,
            "not_started",
            &format!("未添加：无法启动初始化（{what}）"),
        )
    };
    let Some(dir) = candidate.dir.to_str() else {
        return refusal_response(400, &Refusal::Invalid("not UTF-8".into()));
    };
    let Some(root_text) = root.to_str() else {
        return not_started("数据目录不是 UTF-8".to_string());
    };
    let program = match std::env::current_exe() {
        Ok(program) => std::fs::canonicalize(&program).unwrap_or(program),
        Err(failure) => return not_started(failure.to_string()),
    };
    let id = candidate.id.to_string();
    let mut command = std::process::Command::new(&program);
    command.args([
        "init",
        "--create-only",
        "--expect-id",
        &id,
        "--expect-dir",
        dir,
        "--expect-root",
        root_text,
        "--brief",
        "--base-url",
        base_url,
        "--api-key-stdin",
    ]);
    // This process's environment without what would select another
    // environment or skip the start (RB13), then the directory and root.
    for family in &FAMILIES {
        if family.key != FamilyKey::Claude {
            command.env_remove(family.var);
        }
    }
    command
        .env_remove(BRAND.env.skip_start)
        .env_remove(BRAND.env.binary_updated)
        .env(FamilyKey::Claude.rule().var, dir)
        .env(BRAND.env.home, root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(failure) => return not_started(failure.to_string()),
    };
    if let Some(mut stdin) = child.stdin.take() {
        // The key alone (no newline: a key of the full 4 KiB fits), then
        // end of input. A child that stopped early does not read it: its
        // exit says why.
        let _ = stdin.write_all(key.expose().as_bytes());
        drop(stdin);
    }
    let out = collect(child.stdout.take());
    let err = collect(child.stderr.take());
    let deadline = Instant::now() + add_timeout();
    let ended = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ended::Exited(status.code()),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(100));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break Ended::TimedOut;
            }
        }
    };
    let mut output = out.join().unwrap_or_default();
    output.extend(err.join().unwrap_or_default());
    let observed = observe(root, candidate.id, ended);
    add_response(candidate, ended, observed, last_line(&output, key))
}

/// `POST /api/environments` (`{op, id, dir, base_url, credential}`): the
/// key sealed for `POST`, this path and `dir \n base_url \n op`. The
/// operation id is used up by this request, whatever follows.
pub(super) async fn add(ui: &Arc<Ui>, seal: &[u8; 32], body: &[u8]) -> Response {
    let Ok(body) = parse_object::<AddBody>(body) else {
        return Response::status(400);
    };
    let taken = ui
        .adds
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take(&body.op, Instant::now());
    let Some(candidate) = taken else {
        return error(
            409,
            "op_unknown",
            "未添加：检查结果已过期或已使用，请重新检查目录",
        );
    };
    if candidate.id.to_string() != body.id || candidate.dir.to_str() != Some(body.dir.as_str()) {
        return error(
            409,
            "changed",
            "未添加：提交的目录与检查结果不一致，请重新检查目录",
        );
    }
    let context = format!("{}\n{}\n{}", body.dir, body.base_url, body.op);
    let Some(key) = crypto::open(
        seal,
        &crypto::aad("POST", ADD_PATH, &context),
        &body.credential,
    ) else {
        return error(
            400,
            "credential_sealed",
            "凭证必须在页面内加密后提交；重新运行 aitp ui",
        );
    };
    let Ok(base_url) = crate::normalize_base_url(&body.base_url) else {
        return error(
            400,
            "base_url_invalid",
            "地址无效：需以 http:// 或 https:// 开头，不能带账号、查询参数或 #",
        );
    };
    if let Err(failure) = tx::check_key(&key) {
        return tx_error(&failure);
    }
    if key.expose().len() > 4096 {
        return error(400, "credential_invalid", "凭证过长（最多 4 KiB）");
    }
    ui.touch();
    let _serial = ui.writes.lock().await;
    let root = ui.current.service_root.clone();
    blocking(move || run_add(&root, &candidate, &base_url, &key))
        .await
        .unwrap_or_else(|| error(500, "unknown", "结果未知；以重新读取的环境列表为准"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate() -> Candidate {
        Candidate {
            dir: PathBuf::from("/work/p/.claude"),
            id: EnvId::parse("claude-0123456789abcdef01234567").unwrap(),
        }
    }

    fn json(response: &Response) -> serde_json::Value {
        serde_json::from_slice(&response.body).unwrap()
    }

    #[test]
    fn an_operation_id_is_used_once_and_expires() {
        let mut ops = Ops::default();
        let now = Instant::now();
        let op = ops.issue(candidate(), now);
        assert!(op.len() <= 128 && op.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        assert_eq!(ops.take(&op, now), Some(candidate()));
        assert_eq!(ops.take(&op, now), None);
        let op = ops.issue(candidate(), now);
        assert_eq!(ops.take(&op, now + OP_TTL), None);
        assert_eq!(ops.take(&op, now), None, "an expired id is gone too");
        // At most MAX_OPS are kept; the oldest goes first.
        let first = ops.issue(candidate(), now);
        for _ in 0..MAX_OPS {
            ops.issue(candidate(), now);
        }
        assert_eq!(ops.take(&first, now), None);
        assert_eq!(ops.pending.len(), MAX_OPS);
    }

    #[test]
    fn outcomes_keep_unconfirmed_and_superseded_apart_from_ok() {
        assert_eq!(outcome(0), "ok");
        assert_eq!(outcome(service_ops::EXIT_UNCONFIRMED), "unconfirmed");
        assert_eq!(outcome(service_ops::EXIT_SUPERSEDED), "overridden");
        assert_eq!(outcome(1), "failed");
        assert_eq!(outcome(2), "failed");
    }

    #[test]
    fn a_timeout_is_reported_as_such_with_what_was_observed() {
        let observed = Observed {
            created: Some(true),
            registered: None,
            running: None,
        };
        let response = add_response(&candidate(), Ended::TimedOut, observed, None);
        assert_eq!(response.status, 200);
        let value = json(&response);
        assert_eq!(value["outcome"], "timed_out");
        assert_eq!(value["ok"], false);
        assert_eq!(value["created"], true);
        // Unknown stays unknown (null), never false.
        assert!(value["registered"].is_null());
        assert!(value["running"].is_null());
        for key in ["created", "registered", "running", "message", "id", "dir"] {
            assert!(value.get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn partial_results_are_reported_one_by_one() {
        let nothing = Observed {
            created: Some(false),
            registered: Some(false),
            running: None,
        };
        let unknown = Observed {
            created: None,
            registered: Some(false),
            running: None,
        };
        // Exit 5: always "exists" (another initialization made it), even
        // with something on disk; never this add's result.
        for observed in [nothing, unknown] {
            let response = add_response(
                &candidate(),
                Ended::Exited(Some(crate::EXIT_CREATE_EXISTS)),
                observed,
                None,
            );
            assert_eq!(response.status, 409);
            let value = json(&response);
            assert_eq!(value["error"], "exists");
            assert!(value["message"].as_str().unwrap().contains("init"));
        }
        // Exit 6 with nothing written: a refusal.
        let response = add_response(
            &candidate(),
            Ended::Exited(Some(crate::EXIT_CREATE_CHANGED)),
            nothing,
            None,
        );
        assert_eq!(response.status, 409);
        assert_eq!(json(&response)["error"], "changed");
        // The same exit with something there: reported, not known.
        let value = json(&add_response(
            &candidate(),
            Ended::Exited(Some(crate::EXIT_CREATE_CHANGED)),
            unknown,
            Some("detail".into()),
        ));
        assert_eq!(
            (value["outcome"].as_str(), value["ok"].as_bool()),
            (Some("failed"), Some(false))
        );
        assert!(value["created"].is_null());
        assert!(value["message"].as_str().unwrap().contains("detail"));
        // Exit 3 and 4: their own outcomes, never "done", and the message
        // never says it was initialized.
        for (code, outcome) in [
            (service_ops::EXIT_UNCONFIRMED, "unconfirmed"),
            (service_ops::EXIT_SUPERSEDED, "overridden"),
        ] {
            let value = json(&add_response(
                &candidate(),
                Ended::Exited(Some(code)),
                Observed {
                    created: None,
                    registered: Some(true),
                    running: None,
                },
                None,
            ));
            assert_eq!(value["outcome"], outcome);
            assert_eq!(value["ok"], false);
            let message = value["message"].as_str().unwrap();
            assert!(!message.contains("已初始化"), "{message}");
            assert!(message.contains("status"), "{message}");
        }
        // Exit 0 without a confirmed running proxy: done, not ok, a message.
        let value = json(&add_response(
            &candidate(),
            Ended::Exited(Some(0)),
            Observed {
                created: Some(true),
                registered: Some(true),
                running: None,
            },
            None,
        ));
        assert_eq!(value["outcome"], "done");
        assert_eq!(value["ok"], false);
        assert!(value["message"].as_str().unwrap().contains("已初始化"));
        let done = Observed {
            created: Some(true),
            registered: Some(true),
            running: Some(true),
        };
        let value = json(&add_response(
            &candidate(),
            Ended::Exited(Some(0)),
            done,
            None,
        ));
        assert_eq!(
            (value["outcome"].as_str(), value["ok"].as_bool()),
            (Some("done"), Some(true))
        );
        assert!(value["message"].is_null());
    }

    const NAMED: &str = "claude-0123456789abcdef01234567";

    fn registry_with(enabled: bool) -> Registry {
        let mut registry = Registry::new();
        registry.instance = "instance-1".to_string();
        registry.revision = 5;
        registry.environments.insert(
            NAMED.to_string(),
            registry::Entry {
                enabled,
                restart: 0,
                origin: None,
                hold: None,
            },
        );
        registry
    }

    fn receipt_of(instance: &str, revision: u64, state: SlotState) -> ServiceReceipt {
        ServiceReceipt {
            schema: 1,
            run: Some(registry::RunInfo {
                id: "run-1".to_string(),
                pid: 1,
                started: String::new(),
                program: String::new(),
                version: String::new(),
                inputs: Vec::new(),
            }),
            registry: registry::RegistryState {
                instance: Some(instance.to_string()),
                observed_revision: Some(revision),
                status: "ok".to_string(),
                reason: None,
            },
            environments: std::collections::BTreeMap::from([(
                NAMED.to_string(),
                EnvReceipt {
                    generation: 1,
                    profile_run_id: Some("profile-1".to_string()),
                    enabled_seen: true,
                    applied_restart: 0,
                    state,
                    reason: None,
                    listen: Some("127.0.0.1:41001".to_string()),
                    desktop: registry::DesktopState::None,
                    desktop_listen: None,
                    since: String::new(),
                },
            )]),
        }
    }

    #[test]
    fn only_a_receipt_of_this_registry_as_it_is_now_says_running() {
        let id = EnvId::parse(NAMED).unwrap();
        // The same `enabled` as the slot saw, but another registry instance
        // or an older revision: not known, no listener.
        for receipt in [
            receipt_of("instance-2", 5, SlotState::Running),
            receipt_of("instance-1", 4, SlotState::Running),
        ] {
            let view = View::from_parts(registry_with(true), Some(receipt), false);
            assert_eq!(view.state(id), (None, None));
            assert_eq!(view.listen(id), None);
        }
        // An unhealthy registry view of the right instance and revision.
        let mut receipt = receipt_of("instance-1", 5, SlotState::Running);
        receipt.registry.status = "error".to_string();
        receipt.registry.reason = Some("registry_unreadable".to_string());
        let view = View::from_parts(registry_with(true), Some(receipt), false);
        assert_eq!(view.state(id).0, None);
        assert_eq!(view.listen(id), None);
        // No receipt, the supervisor not proven gone: not known.
        let view = View::from_parts(registry_with(true), None, false);
        assert_eq!(view.state(id), (None, None));
        // The current receipt: its slot.
        let view = View::from_parts(
            registry_with(true),
            Some(receipt_of("instance-1", 6, SlotState::Running)),
            false,
        );
        assert_eq!(view.state(id).0, Some("running"));
        assert_eq!(view.listen(id).as_deref(), Some("127.0.0.1:41001"));
        // Proven: no supervisor.
        let view = View::from_parts(registry_with(true), None, true);
        assert_eq!(view.state(id).0, Some("stopped"));
    }

    #[test]
    fn running_is_only_what_the_trusted_slot_says() {
        let id = EnvId::parse(NAMED).unwrap();
        let current = |state| Some(receipt_of("instance-1", 5, state));
        let view = View::from_parts(registry_with(true), current(SlotState::Running), false);
        assert_eq!(running(&view, id), Some(true));
        let view = View::from_parts(registry_with(true), current(SlotState::Stopped), false);
        assert_eq!(running(&view, id), Some(false));
        for state in [SlotState::Starting, SlotState::Failed, SlotState::Held] {
            let view = View::from_parts(registry_with(true), current(state), false);
            assert_eq!(running(&view, id), None, "{state:?}");
        }
        // Held in the registry, disabled without a slot, no supervisor, an
        // older receipt: never "not running".
        let mut held = registry_with(true);
        held.environments.get_mut(NAMED).unwrap().hold = Some(registry::Hold {
            pid: 1,
            started: String::new(),
        });
        let mut empty = receipt_of("instance-1", 5, SlotState::Running);
        empty.environments.clear();
        for view in [
            View::from_parts(held, None, false),
            View::from_parts(registry_with(false), Some(empty), false),
            View::from_parts(registry_with(true), None, true),
            View::from_parts(
                registry_with(true),
                Some(receipt_of("instance-1", 4, SlotState::Stopped)),
                false,
            ),
        ] {
            assert_eq!(running(&view, id), None);
        }
    }

    #[test]
    fn a_default_environment_without_its_config_is_not_listed_unless_registered() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().to_path_buf();
        let current = Current {
            id: "default".to_string(),
            service_root: root.clone(),
            dir: root.clone(),
        };
        let view = View::from_parts(registry_with(true), None, false);
        assert_eq!(
            listed_ids(&view, &current),
            vec![EnvId::parse(NAMED).unwrap()]
        );
        std::fs::write(root.join(crate::CONFIG_FILENAME.get()), b"{}").unwrap();
        assert_eq!(listed_ids(&view, &current).len(), 2);
        std::fs::remove_file(root.join(crate::CONFIG_FILENAME.get())).unwrap();
        let mut registry = registry_with(true);
        registry.environments.insert(
            "default".to_string(),
            registry::Entry {
                enabled: true,
                restart: 0,
                origin: None,
                hold: None,
            },
        );
        let view = View::from_parts(registry, None, false);
        assert_eq!(listed_ids(&view, &current).len(), 2);
    }

    #[test]
    fn created_is_only_true_after_a_clean_exit_and_only_false_when_absent() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().to_path_buf();
        let id = candidate().id;
        // No registry here: registered and running are not known.
        let observed = observe(&root, id, Ended::Exited(Some(1)));
        assert_eq!(
            observed,
            Observed {
                created: Some(false),
                registered: None,
                running: None
            }
        );
        std::fs::create_dir_all(id.dir(&root)).unwrap();
        // Something is there after a failed, killed or timed-out child:
        // not known (never taken from what happens to exist).
        for ended in [
            Ended::Exited(Some(1)),
            Ended::Exited(None),
            Ended::TimedOut,
            Ended::Exited(Some(service_ops::EXIT_UNCONFIRMED)),
        ] {
            assert_eq!(observe(&root, id, ended).created, None, "{ended:?}");
        }
        assert_eq!(
            observe(&root, id, Ended::Exited(Some(0))).created,
            Some(true)
        );
        // Not registered: running is not known, never "not running".
        registry::write_registry(&root, &Registry::new()).unwrap();
        let observed = observe(&root, id, Ended::Exited(Some(1)));
        assert_eq!(observed.registered, Some(false));
        assert_eq!(observed.running, None);
    }

    #[test]
    fn the_key_never_reaches_the_message() {
        let key = Secret::new("sk-secret-value-123");
        let output = b"something\nError: bad key sk-secret-value-123 refused\n\n";
        let line = last_line(output, &key).unwrap();
        assert!(!line.contains("sk-secret-value-123"), "{line}");
        assert!(line.starts_with("Error: bad key"), "{line}");
    }
}
