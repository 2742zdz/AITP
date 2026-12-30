//! The single service's commands and service operation layer (§3.6, §3.7
//! of the single-service design, rev 6 §2 and §5).
//!
//! A program root uses the single service once `<root>/services.json`
//! exists ("new layout"); without it ("old layout") every command keeps the
//! one-service-per-environment behavior of 0.2.1. Only `aitp migrate` and
//! the init of a fresh installation create the registry; nothing here
//! creates it otherwise.
//!
//! Every service-control write goes through one path: take L4, change the
//! registry under a short L5, make sure the supervisor runs (enabling
//! writes only), release L4, then wait for the supervisor's receipt (§2.2):
//! exit 3 when it is not confirmed in time, 4 when a later write changed
//! the same environment, 1 when the environment failed.
//!
//! Used by `ServiceTopology::Single` only; with one service per environment
//! no function here is reached.
use crate::brand::BRAND;
use crate::env_identity::{EnvId, EnvIdentity, FamilyKey, ProductDir, Verified};
use crate::service_platform::{self as platform, LogSource};
use crate::service_registry::{
    self as registry, Before, Entry, Hold, Operation, Probe, Registry, RegistryRead, Reread,
    ServiceReceipt, SlotState, StopListen, Verdict, Written,
};
use crate::{AppConfig, Command, DoctorTarget, ServiceTopology, policy};
use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Every service command ends by this (locks, OS calls and the wait).
pub(crate) const COMMAND_BUDGET: Duration = Duration::from_secs(60);
/// A command waits this long for the receipt (§3.3 time budgets).
pub(crate) const RECEIPT_WAIT: Duration = Duration::from_secs(15);
/// The receipt did not confirm the operation in time.
pub(crate) const EXIT_UNCONFIRMED: i32 = 3;
/// A later write changed the same environment.
pub(crate) const EXIT_SUPERSEDED: i32 = 4;
/// The hidden command `update` runs with the new program (rev 6 §5).
pub(crate) const REFRESH_COMMAND: &str = "__service-refresh";

pub(crate) fn single() -> bool {
    policy().service_topology == ServiceTopology::Single
}

// ------------------------------------------------------------------ Layout

/// Whether `root` switched to the single service: its registry exists.
/// A registry that exists but cannot be read is still the new layout (the
/// commands then refuse to write it); only an error reading whether it
/// exists is an error (rev 6 §2, S1).
pub(crate) fn is_single_layout(root: &Path) -> Result<bool> {
    match registry::read_registry(root) {
        RegistryRead::Missing => Ok(false),
        RegistryRead::Unreadable(reason) => bail!(
            "cannot read {} ({reason}); nothing was changed",
            registry::registry_path(root).display()
        ),
        _ => Ok(true),
    }
}

/// `dir` = `<R>/environments/<id>` with `id` an environment id: `(R, id)`.
fn environment_parent(dir: &Path) -> Option<(PathBuf, EnvId)> {
    let parent = dir.parent()?;
    if parent.file_name()? != "environments" {
        return None;
    }
    let id = EnvId::parse(dir.file_name()?.to_str()?)?;
    Some((parent.parent()?.to_path_buf(), id))
}

/// The environment `dir` is under `root`, when it is one.
fn environment_of(root: &Path, dir: &Path) -> Option<EnvId> {
    if dir == root {
        return Some(EnvId::Default);
    }
    match environment_parent(dir) {
        Some((parent, id)) if parent == root => Some(id),
        _ => None,
    }
}

/// The service root a directory named as program home or instance belongs
/// to: `<R>/environments/<id>` is environment `id` of `R`; any other
/// directory is its own root (rev 6 §2). The one resolver of every
/// single-service entry.
pub(crate) fn service_root_of(named: &Path) -> (PathBuf, Option<EnvId>) {
    match environment_parent(named) {
        Some((root, id)) => (root, Some(id)),
        None => (named.to_path_buf(), None),
    }
}

/// The service root and environment of a resolved scope (`root` from the
/// home variable, `directory` the environment): `None` when the scope is
/// not an environment of a root, or the root keeps the old layout. A
/// home variable that names an environment directory of a new-layout
/// root must be a confirmed environment.
fn resolve_single(root: &Path, directory: &Path) -> Result<Option<(PathBuf, EnvId)>> {
    let (service_root, named) = service_root_of(root);
    let env = if directory == root {
        named.unwrap_or(EnvId::Default)
    } else if named.is_none()
        && let Some(id) = environment_of(root, directory)
    {
        id
    } else {
        // Not an environment of a root: only the old layout serves it.
        if is_single_layout(&service_root)? {
            bail!(
                "{} is not an environment of {}; nothing was changed",
                directory.display(),
                service_root.display()
            );
        }
        return Ok(None);
    };
    // A home variable naming an environment directory is checked before
    // any layout decision (old layout included).
    if named.is_some() {
        let identity = EnvIdentity::verify(&service_root, &home()?, env);
        if identity.verified != Verified::Confirmed {
            bail!(
                "{} names environment {env}, which is not confirmed ({}); nothing was changed. Run `{}`",
                BRAND.env.home,
                describe_verified(&identity.verified),
                env_command(&env, "status")
            );
        }
    }
    if !is_single_layout(&service_root)? {
        return Ok(None);
    }
    Ok(Some((service_root, env)))
}

/// The root and environment of this process's resolved scope, when the
/// root uses the single service. An error (the layout or the identity
/// cannot be confirmed) is never taken for the old layout.
pub(crate) fn active_single() -> Result<Option<(PathBuf, EnvId)>> {
    if !single() {
        return Ok(None);
    }
    let Some(scope) = crate::environment_scope::active() else {
        return Ok(None);
    };
    resolve_single(&scope.root, &scope.directory)
}

/// [`active_single`] for the Claude product, resolved again from the
/// process environment now (not the scope cached at startup): what
/// `init --create-only` checks once it holds the initialization lock.
pub(crate) fn resolve_claude_single_now() -> Result<Option<(PathBuf, EnvId)>> {
    if !single() {
        return Ok(None);
    }
    let (home, root) = crate::environment_scope::layout()?;
    let (directory, _) = crate::environment_scope::product_directory(&root, &home, "claude")?;
    resolve_single(&root, &directory)
}

/// [`active_single`] for hints only (an error shows the old form).
pub(crate) fn active_single_for_hint() -> Option<(PathBuf, EnvId)> {
    active_single().ok().flatten()
}

fn home() -> Result<PathBuf> {
    Ok(crate::environment_scope::layout()?.0)
}

fn version() -> &'static str {
    crate::runtime::version()
}

fn program() -> Result<PathBuf> {
    let exe = std::env::current_exe()
        .with_context(|| format!("failed to resolve the {} program", BRAND.binary_name))?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

/// `aitp --environment <id> <command>` (the hint every message uses).
fn env_command(id: &EnvId, command: &str) -> String {
    format!("{} --environment {id} {command}", BRAND.binary_name)
}

/// `aitp --environment all <command>`: the whole service, named explicitly.
fn all_command(command: &str) -> String {
    format!("{} --environment all {command}", BRAND.binary_name)
}

/// Each environment's address in the valid receipt (read before a write).
fn receipt_listens(root: &Path) -> BTreeMap<String, String> {
    registry::valid_receipt(root)
        .map(|receipt| {
            receipt
                .environments
                .into_iter()
                .filter_map(|(id, slot)| Some((id, slot.listen?)))
                .collect()
        })
        .unwrap_or_default()
}

// ------------------------------------------------------------------ Hints for the old layout

/// The line an old-layout root shows after `status` and on every launch
/// (`aitp claude`, `aitp codex`): users updated by a 0.2.1 updater see it
/// only here.
pub(crate) fn migrate_hint() -> String {
    format!(
        "{bin} 已升级到 {version}：运行 `{bin} migrate` 换成单服务（一个后台服务管理所有环境），之后可在 `{bin} ui` 管理多个环境",
        bin = BRAND.binary_name,
        version = version(),
    )
}

/// After `status` in an old-layout root that has this environment set up.
pub(crate) fn print_legacy_status_hint() {
    if legacy_with_config() {
        println!("{}", migrate_hint());
    }
}

/// On every launch in an old-layout root (standard error, like the other
/// launcher notes: never mixed into the program's own output).
pub(crate) fn print_legacy_launch_hint() {
    if legacy_with_config() {
        eprintln!("{}", migrate_hint());
    }
}

fn legacy_with_config() -> bool {
    if !single() {
        return false;
    }
    let Some(scope) = crate::environment_scope::active() else {
        return false;
    };
    matches!(is_single_layout(&service_root_of(&scope.root).0), Ok(false))
        && scope.directory.join(crate::CONFIG_FILENAME.get()).is_file()
}

// ------------------------------------------------------------------ Dispatch

/// What [`dispatch`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Dispatch {
    /// The command was handled here.
    Done,
    /// Run it as before (old layout, or a command this layer leaves alone).
    Continue,
}

/// Set when `doctor` printed the service section and found an error.
static SERVICE_DOCTOR_FAILED: OnceLock<bool> = OnceLock::new();

pub(crate) fn service_doctor_failed() -> bool {
    SERVICE_DOCTOR_FAILED.get().copied().unwrap_or(false)
}

/// The single service's command entry, before the environment is resolved.
/// Returns [`Dispatch::Continue`] for an old-layout root and for commands
/// it does not handle; `selector` may be cleared (`doctor` with `all` or an
/// id: its product checks follow the product variables).
pub(crate) fn dispatch(
    command: &Command,
    selector: &mut Option<(String, String)>,
) -> Result<Dispatch> {
    if !single() {
        return Ok(Dispatch::Continue);
    }
    let service_command = matches!(
        command,
        Command::Start
            | Command::Stop
            | Command::Restart
            | Command::Status
            | Command::Logs
            | Command::Doctor(DoctorTarget::All)
            | Command::Doctor(DoctorTarget::Antigravity)
            | Command::Doctor(DoctorTarget::Grok)
            | Command::RunProxy { .. }
    );
    #[cfg(target_os = "linux")]
    let worker = matches!(command, Command::RunLinuxBackgroundProxy);
    #[cfg(target_os = "windows")]
    let worker = matches!(command, Command::RunWindowsBackgroundProxy);
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    let worker = false;
    if !service_command && !worker {
        return Ok(Dispatch::Continue);
    }
    let (home, home_root) = crate::environment_scope::layout()?;
    let pinned = match selector.as_ref() {
        Some((flag, value)) if flag == "--instance-dir" => {
            Some(crate::environment_scope::normalize(Path::new(value))?)
        }
        _ => None,
    };
    // The root whose registry decides (rev 6 §2): the parent root of an
    // environment directory named by `--instance-dir` or the home variable.
    let (root, named_env) = service_root_of(pinned.as_deref().unwrap_or(&home_root));
    if !is_single_layout(&root)? {
        return Ok(Dispatch::Continue);
    }
    // New layout. Old service forms (an old unit's `--instance-dir` start,
    // the old background worker, a process whose home variable names an
    // environment directory) never serve.
    let old_form = worker
        || matches!(command, Command::RunProxy { .. }) && pinned.is_some()
        || pinned.is_none() && named_env.is_some();
    if old_form {
        refuse_old_form(&root)?;
    }
    if matches!(command, Command::RunProxy { .. }) {
        // The foreground proxy stays a one-environment debugging tool.
        return Ok(Dispatch::Continue);
    }
    let ctx = Ctx { root, home };
    let target = if matches!(
        command,
        Command::Doctor(DoctorTarget::Antigravity | DoctorTarget::Grok)
    ) {
        // Resolve dedicated default-root doctor checks directly to Default
        // without consulting unrelated product env overrides (`B11`).
        Target::Envs(vec![EnvId::Default])
    } else {
        match &pinned {
            Some(dir) => {
                let env = environment_of(&ctx.root, dir).context("not an environment directory")?;
                if env != EnvId::Default {
                    let identity = EnvIdentity::verify(&ctx.root, &ctx.home, env);
                    if identity.verified != Verified::Confirmed {
                        bail!(
                            "{} is not a confirmed environment ({}); nothing was changed. Run `{}`",
                            dir.display(),
                            describe_verified(&identity.verified),
                            env_command(&env, "status")
                        );
                    }
                }
                Target::Envs(vec![env])
            }
            None => resolve_target(&ctx, selector.as_ref())?,
        }
    };
    match command {
        Command::Start => finish_report(start(&ctx, &target)?),
        Command::Stop => finish_report(stop(&ctx, &target)?),
        Command::Restart => finish_report(restart(&ctx, &target)?),
        Command::Status => {
            #[cfg(target_os = "windows")]
            crate::warn_incomplete_windows_update();
            status(&ctx, &target)
        }
        Command::Logs => logs(&ctx, &target),
        Command::Doctor(doc_target) => {
            let failed = doctor_section(&ctx, &target);
            let _ = SERVICE_DOCTOR_FAILED.set(failed);
            // Product checks follow the product variables, as before.
            if !matches!(*doc_target, DoctorTarget::Antigravity | DoctorTarget::Grok)
                && selector.as_ref().is_some_and(|(_, value)| {
                    !matches!(value.as_str(), "default" | "claude" | "codex")
                })
            {
                *selector = None;
            }
            Ok(Dispatch::Continue)
        }
        _ => Ok(Dispatch::Continue),
    }
}

/// rev 6 §2: an old per-environment service form started in a root that
/// switched to the single service.
fn refuse_old_form(root: &Path) -> Result<()> {
    let message = format!(
        "{root} now runs every environment in one background service ({registry}); this is a leftover per-environment service definition and does not serve. Run `{bin} migrate` to remove it",
        root = root.display(),
        registry = registry::REGISTRY_FILENAME,
        bin = BRAND.binary_name,
    );
    eprintln!("[{}] {message}", chrono::Utc::now().to_rfc3339());
    bail!("{message}")
}

/// Which environments a service command covers (§3.7, Q2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// No selector and no product variable, or `--environment all`: the
    /// whole service.
    All,
    Envs(Vec<EnvId>),
}

pub(crate) struct Ctx {
    pub(crate) root: PathBuf,
    pub(crate) home: PathBuf,
}

fn resolve_target(ctx: &Ctx, selector: Option<&(String, String)>) -> Result<Target> {
    let env_of_product = |product: &str| -> Result<EnvId> {
        let (dir, _) = crate::environment_scope::product_directory(&ctx.root, &ctx.home, product)?;
        environment_of(&ctx.root, &dir).context("the product directory has no environment id")
    };
    match selector {
        Some((_, value)) => Ok(match value.as_str() {
            "all" => Target::All,
            "default" => Target::Envs(vec![EnvId::Default]),
            product @ ("claude" | "codex") => Target::Envs(vec![env_of_product(product)?]),
            other => match EnvId::parse(other) {
                Some(id) => Target::Envs(vec![id]),
                None => bail!(
                    "unknown environment: {other}; expected all, default, claude, codex, or an environment id from `{}`",
                    all_command("status")
                ),
            },
        }),
        None => {
            let mut envs = Vec::new();
            for product in ["claude", "codex"] {
                let env = env_of_product(product)?;
                if env != EnvId::Default && !envs.contains(&env) {
                    envs.push(env);
                }
            }
            Ok(if envs.is_empty() {
                Target::All
            } else {
                Target::Envs(envs)
            })
        }
    }
}

fn describe_verified(verified: &Verified) -> String {
    match verified {
        Verified::Confirmed => "confirmed".to_string(),
        Verified::Missing => "not set up".to_string(),
        Verified::Unusable(reason) => reason.clone(),
        Verified::Mismatch => "its product-dir record does not match its name".to_string(),
    }
}

// ------------------------------------------------------------------ Registry transaction

fn registry_refusal(root: &Path, read: RegistryRead) -> anyhow::Error {
    let path = registry::registry_path(root);
    match read {
        RegistryRead::Missing => anyhow::anyhow!(
            "{} has no {}: it is not set up for the single background service, or it is being uninstalled; nothing was changed",
            root.display(),
            registry::REGISTRY_FILENAME
        ),
        RegistryRead::Unreadable(reason) => {
            anyhow::anyhow!(
                "cannot read {} ({reason}); nothing was changed",
                path.display()
            )
        }
        RegistryRead::FutureSchema(schema) => anyhow::anyhow!(
            "{} was written by a newer {product} (schema {schema}); nothing was changed. Use that version (`{bin} update`, or run the one-command setup again)",
            path.display(),
            product = BRAND.product_name,
            bin = BRAND.binary_name
        ),
        RegistryRead::Corrupt(reason) => anyhow::anyhow!(
            "{} is not a valid registry ({reason}); nothing was changed. Restore it from a backup, or move it aside and run `{} migrate`",
            path.display(),
            BRAND.binary_name
        ),
        RegistryRead::Ok(_) => anyhow::anyhow!("unexpected registry state"),
    }
}

/// Reads the registry for a change (the caller holds L4).
fn read_for_change(root: &Path) -> Result<Registry> {
    match registry::read_registry(root) {
        RegistryRead::Ok(registry) => Ok(registry),
        other => Err(registry_refusal(root, other)),
    }
}

/// One read-modify-write of the registry under L5 (the caller holds L4).
/// Never creates it; entries whose directory lost its `config.json` are
/// dropped on the way (held ones are kept). The revision advances only
/// when something changed.
fn transact<T>(
    root: &Path,
    deadline: Instant,
    edit: impl FnOnce(&mut Registry) -> Result<T>,
) -> Result<(Registry, T)> {
    let _services = registry::lock_services(root, deadline)?;
    let before = read_for_change(root)?;
    let mut next = before.clone();
    let value = edit(&mut next)?;
    prune(root, &mut next);
    if next != before {
        next.revision = before
            .revision
            .checked_add(1)
            .context("the registry revision cannot advance any further")?;
        registry::write_registry(root, &next)?;
    }
    Ok((next, value))
}

/// Drops entries whose environment directory has no `config.json` and no
/// hold (§3.2), and keys that are not environment ids are left alone.
fn prune(root: &Path, registry: &mut Registry) {
    registry.environments.retain(|key, entry| {
        let Some(id) = EnvId::parse(key) else {
            return true;
        };
        // Only a `config.json` proven missing drops the entry; any other
        // error (an inaccessible directory) keeps it.
        entry.hold.is_some()
            || !matches!(
                std::fs::symlink_metadata(id.dir(root).join(crate::CONFIG_FILENAME.get())),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound
            )
    });
}

fn new_entry(enabled: bool) -> Entry {
    Entry {
        enabled,
        restart: 0,
        origin: None,
        hold: None,
    }
}

/// For `aitp migrate` (rev 6 §3 step 5; the caller holds L2 and L4): the
/// registry, created when missing, with `edit` applied under L5; the
/// revision advances when anything changed. Migration is the only other
/// creator of the registry besides a fresh installation's init.
#[allow(dead_code)] // the migration (a separate change) calls it
pub(crate) fn write_registry_for_migration(
    root: &Path,
    deadline: Instant,
    edit: impl FnOnce(&mut Registry) -> Result<()>,
) -> Result<Registry> {
    let _services = registry::lock_services(root, deadline)?;
    let before = match registry::read_registry(root) {
        RegistryRead::Missing => None,
        RegistryRead::Ok(registry) => Some(registry),
        other => return Err(registry_refusal(root, other)),
    };
    let mut next = before.clone().unwrap_or_else(Registry::new);
    edit(&mut next)?;
    if before.as_ref() != Some(&next) {
        if let Some(before) = &before {
            next.revision = before
                .revision
                .checked_add(1)
                .context("the registry revision cannot advance any further")?;
        }
        registry::write_registry(root, &next)?;
    }
    Ok(next)
}

/// For `aitp migrate` step 6 (no lock held): `start` of the whole
/// service through the operation layer (L4, definition and start as
/// needed, the receipt judged for every enabled environment).
pub(crate) fn start_whole_service(root: &Path) -> Result<Report> {
    let ctx = Ctx {
        root: root.to_path_buf(),
        home: home()?,
    };
    start(&ctx, &Target::All)
}

/// Creates the registry of a fresh installation (L2 → L4 → L5; the
/// caller holds L2). Only the init of a fresh installation calls this.
fn create_registry(root: &Path, deadline: Instant) -> Result<()> {
    let _control = registry::lock_service_control(root, deadline)?;
    let _services = registry::lock_services(root, deadline)?;
    match registry::read_registry(root) {
        RegistryRead::Missing => registry::write_registry(root, &Registry::new()),
        RegistryRead::Ok(_) => Ok(()),
        other => Err(registry_refusal(root, other)),
    }
}

// ------------------------------------------------------------------ Waiting for the receipt

/// One environment's result.
struct EnvResult {
    text: String,
    code: i32,
}

/// A command's results, printed together.
pub(crate) struct Report {
    lines: Vec<String>,
    results: Vec<EnvResult>,
}

impl Report {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            results: Vec::new(),
        }
    }

    fn line(&mut self, text: impl Into<String>) {
        self.lines.push(text.into());
    }

    /// 1 (failed) over 4 (superseded) over 3 (not confirmed) over 0.
    pub(crate) fn code(&self) -> i32 {
        let codes = self.results.iter().map(|result| result.code);
        if codes.clone().any(|code| code == 1) {
            1
        } else if codes.clone().any(|code| code == EXIT_SUPERSEDED) {
            EXIT_SUPERSEDED
        } else if codes.clone().any(|code| code == EXIT_UNCONFIRMED) {
            EXIT_UNCONFIRMED
        } else {
            0
        }
    }

    /// Every result line, joined.
    pub(crate) fn summary(&self) -> String {
        self.results
            .iter()
            .map(|result| result.text.clone())
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub(crate) fn print(&self) {
        for line in &self.lines {
            println!("{line}");
        }
        for result in &self.results {
            println!("{}", result.text);
        }
    }

    /// The first non-zero result, as an error (in-process callers).
    pub(crate) fn into_result(self) -> Result<()> {
        if self.code() == 0 {
            return Ok(());
        }
        let text = self
            .results
            .iter()
            .filter(|result| result.code != 0)
            .map(|result| result.text.clone())
            .collect::<Vec<_>>()
            .join("; ");
        bail!("{text}")
    }
}

/// Prints `report` and exits with its code.
fn finish_report(report: Report) -> Result<Dispatch> {
    report.print();
    exit_code(&report)?;
    Ok(Dispatch::Done)
}

/// The configuration of `env` (its CA for probes), when readable.
fn env_config(root: &Path, env: EnvId) -> Option<AppConfig> {
    crate::read_app_config_at_if_present(&env.dir(root).join(crate::CONFIG_FILENAME.get()))
        .ok()
        .flatten()
}

/// Asks `listen` for the state of `config`'s environment (its CA only).
fn probe(config: Option<&AppConfig>, listen: &str, deadline: Instant) -> Probe {
    let Some(config) = config else {
        return Probe::Unconfirmed;
    };
    let mut config = config.clone();
    config.listen = listen.to_string();
    let until = deadline.min(Instant::now() + Duration::from_secs(4));
    match crate::provider_cli::probe_state_until(&config, until) {
        crate::provider_cli::Probe::State(state) => Probe::Serving(state.run_id.clone()),
        crate::provider_cli::Probe::NotRunning => Probe::NotRunning,
        _ => Probe::Unconfirmed,
    }
}

/// What one environment waits for.
struct Pending {
    op: Operation,
    written: Written,
    config: Option<AppConfig>,
    /// The listener a stop must find closed.
    stop_listen: StopListen,
}

/// Waits (until `deadline`, at most [`RECEIPT_WAIT`]) for every pending
/// operation and adds one result line each.
fn wait_all(root: &Path, pending: Vec<Pending>, deadline: Instant, report: &mut Report) {
    let deadline = deadline.min(Instant::now() + RECEIPT_WAIT);
    let mut left = pending;
    loop {
        let receipt = registry::valid_receipt(root);
        let current = match registry::read_registry(root) {
            RegistryRead::Ok(registry) => Reread::Read(registry),
            _ => Reread::Unreadable,
        };
        let mut waiting = Vec::new();
        for item in left {
            let verdict = registry::judge(
                item.op,
                &item.written,
                receipt.as_ref(),
                &current,
                &item.stop_listen,
                version(),
                &|listen| probe(item.config.as_ref(), listen, deadline),
            );
            if verdict == Verdict::Wait && Instant::now() < deadline {
                waiting.push(item);
            } else {
                report
                    .results
                    .push(describe(&item, &verdict, receipt.as_ref()));
            }
        }
        if waiting.is_empty() {
            return;
        }
        left = waiting;
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn op_env(op: Operation) -> Option<EnvId> {
    match op {
        Operation::Start(env) | Operation::Restart(env) | Operation::Stop(env) => Some(env),
        Operation::StartAll | Operation::RestartAll => None,
    }
}

fn describe(item: &Pending, verdict: &Verdict, receipt: Option<&ServiceReceipt>) -> EnvResult {
    let env = op_env(item.op);
    let id = env.unwrap_or(EnvId::Default);
    let name = env.map_or_else(|| "service".to_string(), |env| env.to_string());
    let status_hint = env.map_or_else(|| all_command("status"), |env| env_command(&env, "status"));
    let (text, code) = match verdict {
        Verdict::Succeeded => {
            let listen =
                env.and_then(|env| receipt?.environments.get(&env.to_string())?.listen.clone());
            let text = match (item.op, listen) {
                (Operation::Stop(_), _) => format!("{name}: stopped"),
                (Operation::StartAll, _) => {
                    format!("{name}: running ({} {})", BRAND.binary_name, version())
                }
                (Operation::RestartAll, _) => {
                    format!("{name}: restarted ({} {})", BRAND.binary_name, version())
                }
                (_, Some(listen)) => format!("{name}: running (http://{listen})"),
                (_, None) => format!("{name}: running"),
            };
            (text, 0)
        }
        Verdict::Superseded => (
            format!(
                "{name}: changed again by a later command before this one took effect; run `{status_hint}`"
            ),
            EXIT_SUPERSEDED,
        ),
        Verdict::Failed(reason) => (
            format!("{name}: failed ({reason}); {}", failure_hint(&id, reason)),
            1,
        ),
        Verdict::Wait => (
            format!(
                "{name}: not confirmed within {} s; run `{status_hint}`",
                RECEIPT_WAIT.as_secs()
            ),
            EXIT_UNCONFIRMED,
        ),
    };
    EnvResult { text, code }
}

/// §3.12: the command that fixes `reason`.
fn failure_hint(env: &EnvId, reason: &str) -> String {
    match reason {
        registry::reason::PORT_IN_USE => format!(
            "another program uses its port; stop it, then run `{}`",
            env_command(env, "restart")
        ),
        registry::reason::MISSING => {
            "its configuration is gone; rerun initialization in that project".to_string()
        }
        registry::reason::DRAINING_STUCK => format!(
            "its previous proxy still has requests that did not finish; run `{}` (restarts every environment)",
            all_command("restart")
        ),
        registry::reason::IDENTITY_UNCONFIRMED => {
            format!("run `{}` and follow it", env_command(env, "status"))
        }
        registry::reason::CONFIG_UNREADABLE => {
            "its config.json cannot be read; rerun initialization in that project".to_string()
        }
        "held" => "an initialization is writing its first local secret; rerun the original init in that project directory".to_string(),
        registry::reason::UNSUPPORTED_FAMILY => format!(
            "this {} version does not serve it; run `{} update`, then `{}`",
            BRAND.binary_name,
            BRAND.binary_name,
            all_command("restart")
        ),
        _ => format!("see `{}`", env_command(env, "logs")),
    }
}

/// What was known of the running service before a write (§2.2 `run0`,
/// `G0`).
enum Snapshot {
    /// Proven: no supervisor holds this root's supervisor lock.
    NoSupervisor,
    /// A valid receipt named this run and these generations.
    Run {
        id: String,
        generations: BTreeMap<String, u64>,
    },
    /// Nothing could be proven: no write is judged new against it.
    Unknown,
}

/// Taken under L4, before the write.
fn before_write(root: &Path) -> Snapshot {
    if let Some(receipt) = registry::valid_receipt(root)
        && let Some(run) = receipt.run
    {
        return Snapshot::Run {
            id: run.id,
            generations: receipt
                .environments
                .into_iter()
                .map(|(id, slot)| (id, slot.generation))
                .collect(),
        };
    }
    match registry::try_lock_supervisor(root) {
        Ok(Some(_free)) => Snapshot::NoSupervisor,
        _ => Snapshot::Unknown,
    }
}

fn written(registry: &Registry, env: Option<&EnvId>, snapshot: &Snapshot) -> Written {
    let key = env.map(ToString::to_string);
    Written {
        instance: registry.instance.clone(),
        revision: registry.revision,
        restart: key
            .as_ref()
            .and_then(|key| registry.environments.get(key))
            .map_or(0, |entry| entry.restart),
        before: match snapshot {
            Snapshot::NoSupervisor => Before::NoSupervisor,
            Snapshot::Run { id, generations } => Before::Run {
                id: id.clone(),
                generation: key.and_then(|key| generations.get(&key).copied()),
            },
            Snapshot::Unknown => Before::Unknown,
        },
    }
}

// ------------------------------------------------------------------ Operations

/// Every registered environment that is enabled.
fn enabled_envs(registry: &Registry) -> Vec<EnvId> {
    registry
        .environments
        .iter()
        .filter(|(_, entry)| entry.enabled)
        .filter_map(|(key, _)| EnvId::parse(key))
        .collect()
}

/// Refuses to enable `env` unless it is set up and confirmed.
fn check_startable(ctx: &Ctx, env: EnvId) -> Result<()> {
    let identity = EnvIdentity::verify(&ctx.root, &ctx.home, env);
    match identity.verified {
        Verified::Confirmed => Ok(()),
        Verified::Missing => {
            bail!("environment {env} is not set up here; run initialization in that project first")
        }
        other => bail!(
            "environment {env} is not confirmed ({}); nothing was changed. Run `{}`",
            describe_verified(&other),
            env_command(&env, "status")
        ),
    }
}

fn hold_refusal(env: &EnvId) -> anyhow::Error {
    anyhow::anyhow!(
        "environment {env} is held by an initialization that writes its first local secret; nothing was changed. Rerun the original init in that project directory"
    )
}

/// `start`: the whole service (enabled set unchanged), or these
/// environments (enabled).
pub(crate) fn start(ctx: &Ctx, target: &Target) -> Result<Report> {
    let deadline = Instant::now() + COMMAND_BUDGET;
    let program = program()?;
    let mut report = Report::new();
    match target {
        Target::All => {
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            let registry = read_for_change(&ctx.root)?;
            let snapshot = before_write(&ctx.root);
            platform::ensure_running(&ctx.root, &program, false)?;
            drop(control);
            let mut pending = vec![Pending {
                op: Operation::StartAll,
                written: written(&registry, None, &snapshot),
                config: None,
                stop_listen: StopListen::Unknown,
            }];
            for env in enabled_envs(&registry) {
                pending.push(Pending {
                    op: Operation::Start(env),
                    written: written(&registry, Some(&env), &snapshot),
                    config: env_config(&ctx.root, env),
                    stop_listen: StopListen::Unknown,
                });
            }
            wait_all(&ctx.root, pending, deadline, &mut report);
        }
        Target::Envs(envs) => {
            for env in envs {
                check_startable(ctx, *env)?;
            }
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            let snapshot = before_write(&ctx.root);
            let (registry, ()) = transact(&ctx.root, deadline, |registry| {
                for env in envs {
                    let entry = registry
                        .environments
                        .entry(env.to_string())
                        .or_insert_with(|| new_entry(true));
                    if entry.hold.is_some() {
                        return Err(hold_refusal(env));
                    }
                    entry.enabled = true;
                    entry.origin = None;
                }
                Ok(())
            })?;
            platform::ensure_running(&ctx.root, &program, false)?;
            drop(control);
            let pending = envs
                .iter()
                .map(|env| Pending {
                    op: Operation::Start(*env),
                    written: written(&registry, Some(env), &snapshot),
                    config: env_config(&ctx.root, *env),
                    stop_listen: StopListen::Unknown,
                })
                .collect();
            wait_all(&ctx.root, pending, deadline, &mut report);
        }
    }
    Ok(report)
}

/// `stop`: the whole service by its OS identity (enabled set unchanged), or
/// these environments (disabled; the service is never started for it).
pub(crate) fn stop(ctx: &Ctx, target: &Target) -> Result<Report> {
    let deadline = Instant::now() + COMMAND_BUDGET;
    let mut report = Report::new();
    match target {
        Target::All => {
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            // The layout may have changed while this command waited (S2).
            if !is_single_layout(&ctx.root)? {
                bail!(
                    "{} no longer uses the single background service; nothing was stopped",
                    ctx.root.display()
                );
            }
            let stopped = platform::stop(&ctx.root)?;
            drop(control);
            match stopped {
                platform::StopOutcome::Stopped => report.line(format!(
                    "{} background service stopped (all environments).",
                    BRAND.product_name
                )),
                platform::StopOutcome::NotRunning => report.line(format!(
                    "{} background service is not running.",
                    BRAND.product_name
                )),
                platform::StopOutcome::Unknown(reason) => report.results.push(EnvResult {
                    text: format!(
                        "service: not confirmed stopped ({reason}); run `{}`",
                        all_command("status")
                    ),
                    code: EXIT_UNCONFIRMED,
                }),
            }
            let traces = legacy_traces(&ctx.root)?;
            if !traces.is_empty() {
                report.results.push(EnvResult {
                    text: format!(
                        "old per-environment services may still run: {}; run `{} migrate`",
                        traces
                            .iter()
                            .map(|path| path.display().to_string())
                            .collect::<Vec<_>>()
                            .join(", "),
                        BRAND.binary_name
                    ),
                    code: 1,
                });
            }
        }
        Target::Envs(envs) => {
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            let snapshot = before_write(&ctx.root);
            let listens = receipt_listens(&ctx.root);
            let (registry, ()) = transact(&ctx.root, deadline, |registry| {
                for env in envs {
                    if let Some(entry) = registry.environments.get_mut(&env.to_string()) {
                        entry.enabled = false;
                    }
                }
                Ok(())
            })?;
            let state = platform::state(&ctx.root);
            drop(control);
            let mut pending = Vec::new();
            for env in envs {
                if !registry.environments.contains_key(&env.to_string()) {
                    report.results.push(EnvResult {
                        text: format!("{env}: not registered (nothing to stop)"),
                        code: 0,
                    });
                    continue;
                }
                match &state {
                    platform::State::Stopped => report.results.push(EnvResult {
                        text: format!(
                            "{env}: recorded as stopped (the background service is not running)"
                        ),
                        code: 0,
                    }),
                    platform::State::Unknown(reason) => report.results.push(EnvResult {
                        text: format!(
                            "{env}: recorded as stopped, but whether the background service still serves it is not confirmed ({reason}); run `{}`",
                            env_command(env, "status")
                        ),
                        code: EXIT_UNCONFIRMED,
                    }),
                    platform::State::Running(_) => {
                        let config = env_config(&ctx.root, *env);
                        // The address it served before the write (S1).
                        let listen = listens
                            .get(&env.to_string())
                            .cloned()
                            .or_else(|| config.as_ref().map(|config| config.listen.clone()));
                        pending.push(Pending {
                            op: Operation::Stop(*env),
                            written: written(&registry, Some(env), &snapshot),
                            stop_listen: listen.map_or(StopListen::Unknown, StopListen::Address),
                            config,
                        });
                    }
                }
            }
            wait_all(&ctx.root, pending, deadline, &mut report);
        }
    }
    Ok(report)
}

/// What a whole restart waits for: the new run and every enabled
/// environment served by it.
fn whole_restart_pending(root: &Path, registry: &Registry, snapshot: &Snapshot) -> Vec<Pending> {
    let mut pending = vec![Pending {
        op: Operation::RestartAll,
        written: written(registry, None, snapshot),
        config: None,
        stop_listen: StopListen::Unknown,
    }];
    for env in enabled_envs(registry) {
        pending.push(Pending {
            // A new supervisor: any running generation is new.
            op: Operation::Start(env),
            written: written(registry, Some(&env), snapshot),
            config: env_config(root, env),
            stop_listen: StopListen::Unknown,
        });
    }
    pending
}

/// `restart`: the whole service, or these enabled environments (a new
/// generation each).
pub(crate) fn restart(ctx: &Ctx, target: &Target) -> Result<Report> {
    let deadline = Instant::now() + COMMAND_BUDGET;
    let program = program()?;
    let mut report = Report::new();
    match target {
        Target::All => {
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            let registry = read_for_change(&ctx.root)?;
            let snapshot = before_write(&ctx.root);
            platform::ensure_running(&ctx.root, &program, true)?;
            drop(control);
            let pending = whole_restart_pending(&ctx.root, &registry, &snapshot);
            wait_all(&ctx.root, pending, deadline, &mut report);
        }
        Target::Envs(envs) => {
            let control = registry::lock_service_control(&ctx.root, deadline)?;
            let snapshot = before_write(&ctx.root);
            let (registry, ()) = transact(&ctx.root, deadline, |registry| {
                for env in envs {
                    match registry.environments.get(&env.to_string()) {
                        Some(entry) if entry.hold.is_some() => return Err(hold_refusal(env)),
                        Some(entry) if entry.enabled => {}
                        _ => bail!(
                            "environment {env} is stopped; start it with `{}`",
                            env_command(env, "start")
                        ),
                    }
                }
                for env in envs {
                    let entry = registry
                        .environments
                        .get_mut(&env.to_string())
                        .expect("checked above");
                    entry.restart = entry
                        .restart
                        .checked_add(1)
                        .context("the restart counter cannot advance any further")?;
                }
                Ok(())
            })?;
            platform::ensure_running(&ctx.root, &program, false)?;
            drop(control);
            let pending = envs
                .iter()
                .map(|env| Pending {
                    op: Operation::Restart(*env),
                    written: written(&registry, Some(env), &snapshot),
                    config: env_config(&ctx.root, *env),
                    stop_listen: StopListen::Unknown,
                })
                .collect();
            wait_all(&ctx.root, pending, deadline, &mut report);
        }
    }
    Ok(report)
}

/// `start` of the active environment from a launcher in this process
/// (`aitp codex`, Desktop): enabled, the service made to run, confirmed.
pub(crate) fn start_active() -> Result<()> {
    let (root, env) = active_single()?.context("not a single-service environment")?;
    let ctx = Ctx {
        root,
        home: home()?,
    };
    let report = start(&ctx, &Target::Envs(vec![env]))?;
    if !crate::brief_output() {
        report.print();
    }
    report.into_result()
}

/// The active environment made to run with its configuration read anew:
/// restarted when enabled (a running generation reloads), started
/// otherwise; confirmed (`aitp agy login` after it turns the agy listener
/// on).
pub(crate) fn reload_active() -> Result<()> {
    let (root, env) = active_single()?.context("not a single-service environment")?;
    let ctx = Ctx {
        root,
        home: home()?,
    };
    let enabled = read_for_change(&ctx.root)?
        .environments
        .get(&env.to_string())
        .is_some_and(|entry| entry.enabled);
    let target = Target::Envs(vec![env]);
    let report = if enabled {
        restart(&ctx, &target)?
    } else {
        start(&ctx, &target)?
    };
    report.print();
    report.into_result()
}

/// After a write of the active environment's proxy configuration (the
/// A-class rule): an enabled environment is restarted and confirmed, a
/// stopped one gets the hint. `false`: not a single-service environment
/// (the caller prints its old hint). `what` is printed first.
pub(crate) fn apply_config_change(what: &str) -> Result<bool> {
    let Some((root, env)) = active_single()? else {
        return Ok(false);
    };
    println!("{what}");
    let ctx = Ctx {
        root,
        home: home()?,
    };
    let enabled = read_for_change(&ctx.root)?
        .environments
        .get(&env.to_string())
        .is_some_and(|entry| entry.enabled);
    if enabled {
        let report = restart(&ctx, &Target::Envs(vec![env]))?;
        report.print();
        exit_code(&report)?;
    } else {
        println!(
            "environment {env} is stopped; the change takes effect at `{}`",
            env_command(&env, "start")
        );
    }
    Ok(true)
}

// ------------------------------------------------------------------ __service-refresh (update)

/// `__service-refresh --was-running`, run with the new program after
/// `update` replaced it: the whole service restarts and must report this
/// program's version. Only in the new layout (rev 6 §5).
pub(crate) fn run_refresh(args: &[String]) -> Result<()> {
    let stop = match args {
        [arg] if arg == "--was-running" => false,
        [arg] if arg == "--stop" => true,
        _ => bail!(
            "usage: {} {REFRESH_COMMAND} --was-running|--stop",
            BRAND.binary_name
        ),
    };
    let (home, named) = crate::environment_scope::layout()?;
    let (root, _) = service_root_of(&named);
    if !is_single_layout(&root)? {
        bail!(
            "{} does not use the single background service; nothing to refresh",
            root.display()
        );
    }
    let ctx = Ctx { root, home };
    if stop {
        // The Windows replacement helper, before the replacement: exit 0
        // when it stopped a running service (the new program starts it
        // again), REFRESH_NOT_RUNNING when none ran (left stopped), 3 when
        // that could not be told.
        let deadline = Instant::now() + COMMAND_BUDGET;
        let _control = registry::lock_service_control(&ctx.root, deadline)?;
        let code = match platform::stop(&ctx.root)? {
            platform::StopOutcome::Stopped => 0,
            platform::StopOutcome::NotRunning => REFRESH_NOT_RUNNING,
            platform::StopOutcome::Unknown(reason) => {
                println!("background service: not confirmed stopped ({reason})");
                EXIT_UNCONFIRMED
            }
        };
        let _ = std::io::stdout().flush();
        std::process::exit(code);
    }
    let report = restart(&ctx, &Target::All)?;
    report.print();
    match report.code() {
        0 => Ok(()),
        code => {
            let _ = std::io::stdout().flush();
            std::process::exit(code)
        }
    }
}

/// `__service-refresh --stop`: no service was running.
pub(crate) const REFRESH_NOT_RUNNING: i32 = 10;

/// Whether the supervisor of the update's root runs, for `update` (rev 6
/// §5): `None` when the root does not use the single service. Read again
/// right before the replacement; an unknown state refuses the update.
pub(crate) fn update_service_state() -> Result<Option<(PathBuf, bool)>> {
    if !single() {
        return Ok(None);
    }
    let (_, named) = crate::environment_scope::layout()?;
    let (root, _) = service_root_of(&named);
    if !is_single_layout(&root)? {
        return Ok(None);
    }
    let running = update_service_running(&root)?;
    Ok(Some((root, running)))
}

/// [`update_service_state`] for `root`, without the layout check.
pub(crate) fn update_service_running(root: &Path) -> Result<bool> {
    match platform::state(root) {
        platform::State::Running(_) => Ok(true),
        platform::State::Stopped => Ok(false),
        platform::State::Unknown(reason) => {
            Err(anyhow::Error::new(platform::Unconfirmed(format!(
                "cannot tell whether the {} background service runs ({reason}); nothing was replaced. Run `{}`",
                BRAND.product_name,
                all_command("status")
            ))))
        }
    }
}

/// Whether `error` is an unconfirmed state (the command exits 3).
pub(crate) fn is_unconfirmed(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| cause.is::<platform::Unconfirmed>())
}

/// rev 6 §5 (S7): before the old layout is removed (0.4), a 0.3 `update`
/// that would install 0.4 or later into an old-layout root is refused.
pub(crate) fn refuse_update_to(target_version: &str) -> Result<()> {
    if !single() {
        return Ok(());
    }
    let (_, named) = crate::environment_scope::layout()?;
    refuse_update_of(&service_root_of(&named).0, target_version)
}

/// [`refuse_update_to`] for `root`: an old-layout root that has an
/// environment set up may not receive 0.4 or later.
fn refuse_update_of(root: &Path, target_version: &str) -> Result<()> {
    if is_single_layout(root)? || nothing_set_up(root)? {
        return Ok(());
    }
    if crate::compare_versions(target_version, "0.4.0")? != std::cmp::Ordering::Less {
        bail!(
            "{bin} {target_version} no longer runs one service per environment; run `{bin} migrate` first, then `{bin} update` again",
            bin = BRAND.binary_name
        );
    }
    Ok(())
}

/// Proven: neither `config.json` nor `environments/` exists in `root`.
/// Any other error reading them is an error.
fn nothing_set_up(root: &Path) -> Result<bool> {
    for path in [
        root.join(crate::CONFIG_FILENAME.get()),
        root.join("environments"),
    ] {
        match std::fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Ok(false),
            Err(error) => {
                return Err(error).with_context(|| format!("cannot inspect {}", path.display()));
            }
        }
    }
    Ok(true)
}

/// Whether `root` or any directory under `environments/` has a
/// `config.json`; an error reading them is an error (never "none").
fn configured(root: &Path) -> Result<bool> {
    let exists = |path: &Path| -> Result<bool> {
        match std::fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error).with_context(|| format!("cannot inspect {}", path.display())),
        }
    };
    if exists(&root.join(crate::CONFIG_FILENAME.get()))? {
        return Ok(true);
    }
    let directory = root.join("environments");
    let entries = match std::fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", directory.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("cannot inspect {}", directory.display()))?;
        if exists(&entry.path().join(crate::CONFIG_FILENAME.get()))? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// After `update` replaced the program in an old-layout root.
pub(crate) fn print_legacy_update_hint() {
    if !single() {
        return;
    }
    let Ok((_, root)) = crate::environment_scope::layout() else {
        return;
    };
    if matches!(is_single_layout(&root), Ok(false)) {
        println!("{}", migrate_hint());
    }
}

// ------------------------------------------------------------------ Old services

/// Old per-environment service definitions and state files of `root`
/// (only by name: an old unit or agent of the default environment cannot
/// be told apart from another root's, so it counts).
pub(crate) fn legacy_traces(root: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let pid_files = std::iter::once(root.to_path_buf())
        .chain(
            std::fs::read_dir(root.join("environments"))
                .into_iter()
                .flatten()
                .flatten()
                .map(|entry| entry.path()),
        )
        .map(|dir| dir.join(BRAND.service.pid_filename));
    for path in pid_files {
        if std::fs::symlink_metadata(&path).is_ok() {
            found.push(path);
        }
    }
    #[cfg(target_os = "linux")]
    let definitions = Some((
        crate::user_systemd_dir()?,
        BRAND.service.systemd_unit_prefix.to_string(),
        ".service",
    ));
    #[cfg(target_os = "macos")]
    let definitions = Some((
        crate::home_dir()
            .context("failed to resolve home directory")?
            .join("Library")
            .join("LaunchAgents"),
        BRAND.service.launchd_label.to_string(),
        ".plist",
    ));
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let definitions: Option<(PathBuf, String, &str)> = None;
    if let Some((directory, prefix, suffix)) = definitions {
        match std::fs::read_dir(&directory) {
            Ok(entries) => {
                for entry in entries.flatten() {
                    if entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| is_old_service_name(name, &prefix, suffix))
                    {
                        found.push(entry.path());
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("cannot inspect {}", directory.display()));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// `<prefix>.<suffix>` or `<prefix>-<24 hex><suffix>` (the per-environment
/// names; the single service's `-service` never matches).
fn is_old_service_name(name: &str, prefix: &str, suffix: &str) -> bool {
    let Some(middle) = name
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
    else {
        return false;
    };
    middle.is_empty()
        || middle.strip_prefix('-').is_some_and(|hash| {
            hash.len() == 24
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

/// A fresh installation (rev 6 §2): no old service trace and no
/// environment configuration under `root`.
fn fresh_installation(root: &Path) -> Result<bool> {
    // Only a debug build (as `cargo test` builds the program) reads
    // `<prefix>TEST_OLD_LAYOUT=1`: the tests of the one-service-per-
    // environment behavior start from an old-layout root that way.
    #[cfg(debug_assertions)]
    if std::env::var(format!("{}TEST_OLD_LAYOUT", BRAND.scripts.env_prefix)).as_deref() == Ok("1") {
        return Ok(false);
    }
    if configured(root)? {
        return Ok(false);
    }
    Ok(legacy_traces(root)?.is_empty())
}

// ------------------------------------------------------------------ init and the first local secret

/// The environment an init (or a provider write) works on, in a root that
/// uses the single service. Created by [`SingleInit::begin`] while the
/// caller holds L2.
pub(crate) struct SingleInit {
    ctx: Ctx,
    env: EnvId,
    /// This process holds the environment's hold (taken over or set).
    held: bool,
    /// The registry revision that carried our hold.
    hold_revision: u64,
}

/// The root and environment of the init running in this process (port
/// selection reads it).
static INIT_TARGET: OnceLock<(PathBuf, EnvId)> = OnceLock::new();

pub(crate) fn init_target() -> Option<&'static (PathBuf, EnvId)> {
    INIT_TARGET.get()
}

fn own_hold() -> Result<Hold> {
    Ok(Hold {
        pid: std::process::id(),
        started: registry::process_start(std::process::id())
            .context("cannot read this process's start time")?,
    })
}

/// Whether the process of a hold still runs (a failed query is never
/// taken as gone).
#[derive(Debug, PartialEq, Eq)]
enum HoldState {
    Alive,
    Gone,
    Unknown(String),
}

fn hold_state(hold: &Hold) -> HoldState {
    match registry::process_start_checked(hold.pid) {
        Ok(Some(started)) if started == hold.started => HoldState::Alive,
        Ok(_) => HoldState::Gone,
        Err(error) => HoldState::Unknown(error),
    }
}

/// Refuses another process's hold unless its process is proven gone (read
/// under L4, before the L5 write: no process query inside L5).
fn check_foreign_hold(key: &str, hold: &Hold) -> Result<()> {
    match hold_state(hold) {
        HoldState::Gone => Ok(()),
        HoldState::Alive => bail!(
            "another initialization of environment {key} is in progress (process {}); nothing was changed",
            hold.pid
        ),
        HoldState::Unknown(reason) => bail!(
            "environment {key} is held by process {}, and whether it still runs cannot be told ({reason}); nothing was changed",
            hold.pid
        ),
    }
}

/// The hold of `key` as read under L4 (compared again in the L5 write).
fn current_hold(root: &Path, key: &str) -> Result<Option<Option<Hold>>> {
    Ok(read_for_change(root)?
        .environments
        .get(key)
        .map(|entry| entry.hold.clone()))
}

/// A not-confirmed outcome before anything was written: printed, exit 3.
fn exit_unconfirmed(message: &str) -> ! {
    println!("{message}");
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(EXIT_UNCONFIRMED)
}

/// Ends a command after its report was printed: 0 → `Ok`, 1 → an error,
/// 3 / 4 → that exit code.
/// Reloads `EnvId::Default` ONLY when the single background service is
/// positively confirmed `Running` AND `EnvId::Default` is enabled in the
/// registry (`B2`, `B4`). Holds `service-control.lock` across the state check
/// and registry restart-counter bump and NEVER invokes `ensure_running()` or
/// `start()`. Returns `Err` on `State::Unknown` or unreadable/corrupt registry.
pub(crate) fn reload_default_if_running() -> Result<Option<Report>> {
    let Some((root, _)) = active_single()? else {
        return Ok(None);
    };
    let deadline = Instant::now() + COMMAND_BUDGET;
    let control = registry::lock_service_control(&root, deadline)?;
    match platform::state(&root) {
        platform::State::Running(_) => {}
        platform::State::Stopped => return Ok(None),
        platform::State::Unknown(reason) => {
            bail!(
                "cannot confirm whether the {} background service is running ({reason}); refusing to assume stopped",
                BRAND.product_name
            );
        }
    }
    let snapshot = before_write(&root);
    let current = read_for_change(&root)?;
    let env = EnvId::Default;
    let Some(entry) = current.environments.get(&env.to_string()) else {
        return Ok(None);
    };
    if entry.hold.is_some() {
        return Err(hold_refusal(&env));
    }
    if !entry.enabled {
        return Ok(None);
    }
    let (registry, ()) = transact(&root, deadline, |registry| {
        let Some(entry) = registry.environments.get_mut(&env.to_string()) else {
            return Ok(());
        };
        if entry.hold.is_some() {
            return Err(hold_refusal(&env));
        }
        if !entry.enabled {
            return Ok(());
        }
        entry.restart = entry
            .restart
            .checked_add(1)
            .context("the restart counter cannot advance any further")?;
        Ok(())
    })?;
    drop(control);
    let mut report = Report::new();
    let pending = vec![Pending {
        op: Operation::Restart(env),
        written: written(&registry, Some(&env), &snapshot),
        config: env_config(&root, env),
        stop_listen: StopListen::Unknown,
    }];
    wait_all(&root, pending, deadline, &mut report);
    Ok(Some(report))
}

/// Stops and disables the default environment in a single-service root
/// (used by standalone Antigravity-only `agy logout`). Returns `Ok(None)`
/// for old-layout or per-environment distributions.
pub(crate) fn stop_default_env() -> Result<Option<Report>> {
    let Some((root, _)) = active_single()? else {
        return Ok(None);
    };
    let ctx = Ctx {
        root,
        home: home()?,
    };
    stop(&ctx, &Target::Envs(vec![EnvId::Default])).map(Some)
}

pub(crate) fn exit_code(report: &Report) -> Result<()> {
    match report.code() {
        0 => Ok(()),
        1 => bail!(
            "{} environment(s) did not reach the requested state",
            report
                .results
                .iter()
                .filter(|result| result.code == 1)
                .count()
        ),
        code => {
            let _ = std::io::stdout().flush();
            let _ = std::io::stderr().flush();
            std::process::exit(code)
        }
    }
}

impl SingleInit {
    /// For init (the caller holds L2): `None` in an old-layout root (init
    /// as in 0.2.1). A fresh installation gets its registry here, before
    /// anything is written (empty: no environment can start yet). Takes
    /// over a hold left by a crashed initialization of this environment,
    /// whether or not this run writes a first secret (§3.6 step 1).
    pub(crate) fn begin(fresh_allowed: bool) -> Result<Option<Self>> {
        if !single() {
            return Ok(None);
        }
        let begun = Self::begin_inner(fresh_allowed)?;
        // The product directory record: only now (L2 held, the layout
        // confirmed).
        crate::environment_scope::record_product_dir(true)?;
        Ok(begun)
    }

    fn begin_inner(fresh_allowed: bool) -> Result<Option<Self>> {
        let scope = crate::environment_scope::active().context("no environment resolved")?;
        let deadline = Instant::now() + COMMAND_BUDGET;
        let (root, env) = match resolve_single(&scope.root, &scope.directory)? {
            Some(found) => found,
            None => {
                // The old layout, or a fresh installation that switches
                // now (never through a home variable naming an
                // environment directory).
                let (service_root, named) = service_root_of(&scope.root);
                let Some(env) = environment_of(&scope.root, &scope.directory) else {
                    return Ok(None);
                };
                if named.is_some()
                    || service_root != scope.root
                    || !fresh_allowed
                    || !fresh_installation(&scope.root)?
                {
                    return Ok(None);
                }
                crate::private_file::create_state_dir(&scope.root)
                    .with_context(|| format!("failed to create {}", scope.root.display()))?;
                create_registry(&scope.root, deadline)?;
                (scope.root.clone(), env)
            }
        };
        let _ = INIT_TARGET.set((root.clone(), env));
        let mut init = Self {
            ctx: Ctx {
                root,
                home: home()?,
            },
            env,
            held: false,
            hold_revision: 0,
        };
        init.take_over_stale_hold(deadline)?;
        Ok(Some(init))
    }

    /// For a provider write of the active environment (`provider add
    /// --use`, `profile use --adopt-restored`; the caller holds L2).
    pub(crate) fn for_provider_write() -> Result<Option<Self>> {
        let Some((root, env)) = active_single()? else {
            return Ok(None);
        };
        let mut init = Self {
            ctx: Ctx {
                root,
                home: home()?,
            },
            env,
            held: false,
            hold_revision: 0,
        };
        init.take_over_stale_hold(Instant::now() + COMMAND_BUDGET)?;
        Ok(Some(init))
    }

    fn take_over_stale_hold(&mut self, deadline: Instant) -> Result<()> {
        let key = self.env.to_string();
        let _control = registry::lock_service_control(&self.ctx.root, deadline)?;
        let mine = own_hold()?;
        let observed = match current_hold(&self.ctx.root, &key)? {
            Some(Some(hold)) => hold,
            _ => return Ok(()),
        };
        if observed != mine {
            check_foreign_hold(&key, &observed)?;
        }
        let (registry, ()) = transact(&self.ctx.root, deadline, |registry| {
            let entry = registry
                .environments
                .get_mut(&key)
                .filter(|entry| entry.hold.as_ref() == Some(&observed))
                .with_context(|| format!("environment {key} changed meanwhile; rerun"))?;
            entry.hold = Some(mine.clone());
            Ok(())
        })?;
        self.held = true;
        self.hold_revision = registry.revision;
        if observed != mine {
            println!(
                "took over the unfinished initialization of environment {key} (its process is gone)"
            );
        }
        Ok(())
    }

    /// §3.6 steps 2–3, before a first local secret is committed: a
    /// registered environment is held (in one L4 → L5 transaction) and its
    /// running generation must be gone; an unregistered one is registered
    /// only after the commit. When that is not confirmed, the hold is
    /// released, nothing is written and the command exits 3.
    pub(crate) fn before_secret(&mut self) -> Result<()> {
        let deadline = Instant::now() + COMMAND_BUDGET;
        let key = self.env.to_string();
        let listens;
        if self.held {
            listens = receipt_listens(&self.ctx.root);
        } else {
            let control = registry::lock_service_control(&self.ctx.root, deadline)?;
            let mine = own_hold()?;
            let observed = match current_hold(&self.ctx.root, &key)? {
                None => return Ok(()),
                Some(hold) => hold,
            };
            if let Some(hold) = &observed
                && *hold != mine
            {
                check_foreign_hold(&key, hold)?;
            }
            listens = receipt_listens(&self.ctx.root);
            let (registry, ()) = transact(&self.ctx.root, deadline, |registry| {
                let entry = registry
                    .environments
                    .get_mut(&key)
                    .filter(|entry| entry.hold == observed)
                    .with_context(|| format!("environment {key} changed meanwhile; rerun"))?;
                entry.hold = Some(mine.clone());
                Ok(())
            })?;
            drop(control);
            self.held = true;
            self.hold_revision = registry.revision;
        }
        if let Err(reason) = self.wait_slot_down(deadline, listens.get(&key).cloned()) {
            self.release();
            exit_unconfirmed(&format!(
                "environment {key}: {reason}; nothing was written. Run `{}`",
                env_command(&self.env, "status")
            ));
        }
        Ok(())
    }

    /// Step 3: no supervisor (proven), or one whose valid receipt of the
    /// registry that carries our hold shows the slot held or stopped, and
    /// its original listener closed. `Err` says what was not confirmed.
    fn wait_slot_down(
        &self,
        deadline: Instant,
        receipt_listen: Option<String>,
    ) -> std::result::Result<(), String> {
        if platform::state(&self.ctx.root) == platform::State::Stopped {
            return Ok(());
        }
        let key = self.env.to_string();
        let Some(config) = env_config(&self.ctx.root, self.env) else {
            return Err("its config.json cannot be read, so its listener cannot be checked".into());
        };
        let listen = receipt_listen.unwrap_or_else(|| config.listen.clone());
        let mine = own_hold().map_err(|error| format!("{error:#}"))?;
        let wait_until = deadline.min(Instant::now() + RECEIPT_WAIT);
        loop {
            if let Some(receipt) = registry::valid_receipt(&self.ctx.root)
                && receipt.registry.status == "ok"
                && receipt.registry.reason.is_none()
                && let RegistryRead::Ok(current) = registry::read_registry(&self.ctx.root)
                && receipt.registry.instance.as_deref() == Some(current.instance.as_str())
                && receipt.registry.observed_revision >= Some(self.hold_revision)
                && current
                    .environments
                    .get(&key)
                    .and_then(|entry| entry.hold.as_ref())
                    == Some(&mine)
                && let Some(slot) = receipt.environments.get(&key)
                && matches!(slot.state, SlotState::Held | SlotState::Stopped)
                && probe(Some(&config), &listen, wait_until) == Probe::NotRunning
            {
                return Ok(());
            }
            if Instant::now() >= wait_until {
                return Err(format!(
                    "the background service did not confirm within {} s that it stopped serving it",
                    RECEIPT_WAIT.as_secs()
                ));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Clears our hold without other changes (the write did not happen).
    pub(crate) fn release(&mut self) {
        if !self.held {
            return;
        }
        let key = self.env.to_string();
        let deadline = Instant::now() + COMMAND_BUDGET;
        let result = (|| -> Result<()> {
            let _control = registry::lock_service_control(&self.ctx.root, deadline)?;
            let mine = own_hold()?;
            transact(&self.ctx.root, deadline, |registry| {
                if let Some(entry) = registry.environments.get_mut(&key)
                    && entry.hold.as_ref() == Some(&mine)
                {
                    entry.hold = None;
                }
                Ok(())
            })?;
            Ok(())
        })();
        match result {
            Ok(()) => self.held = false,
            Err(error) => eprintln!(
                "warning: could not release the hold of environment {key}: {error:#}; rerun the original init in that project directory"
            ),
        }
    }

    /// §3.6 step 4 and the effect table: after the commit, in one L4 → L5
    /// transaction, our hold is cleared and the entry registered (a new
    /// environment: enabled unless the start is skipped) or, when enabled
    /// and its proxy configuration changed, restarted; then the service is
    /// made to run (or restarted as a whole when the program changed) and
    /// the receipt is awaited. `Err` carries what was not confirmed.
    /// `Err`: the service could not be made to run; the report's code is
    /// the init's exit code (§3.7: 1 failed, 3 not confirmed, 4
    /// superseded). Its lines are printed here; [`Report::summary`] is
    /// the result text.
    pub(crate) fn finish(
        mut self,
        config_changed: bool,
        binary_changed: bool,
        skip_start: bool,
    ) -> Result<Report> {
        let report = self.finish_inner(config_changed, binary_changed, skip_start, false)?;
        for line in &report.lines {
            crate::say!("{line}");
        }
        Ok(report)
    }

    /// Like [`finish`], but ensures the default environment is enabled when
    /// `!skip_start` (used by `init-antigravity` so a previously stopped
    /// default environment starts immediately on Gateway activation).
    pub(crate) fn finish_ensuring_enabled(
        mut self,
        config_changed: bool,
        binary_changed: bool,
        skip_start: bool,
    ) -> Result<Report> {
        let report = self.finish_inner(config_changed, binary_changed, skip_start, true)?;
        for line in &report.lines {
            crate::say!("{line}");
        }
        Ok(report)
    }

    fn finish_inner(
        &mut self,
        config_changed: bool,
        binary_changed: bool,
        skip_start: bool,
        ensure_enabled: bool,
    ) -> Result<Report> {
        let deadline = Instant::now() + COMMAND_BUDGET;
        let key = self.env.to_string();
        let env = self.env;
        let program = program()?;
        let mut report = Report::new();
        let control = registry::lock_service_control(&self.ctx.root, deadline)?;
        let snapshot = before_write(&self.ctx.root);
        let state = platform::state(&self.ctx.root);
        let running = state != platform::State::Stopped;
        // The program changed (an update, or a supervisor of another
        // version still runs): the whole service restarts once, whether or
        // not this environment is enabled (S6).
        let run_version = registry::valid_receipt(&self.ctx.root)
            .and_then(|receipt| receipt.run)
            .map(|run| run.version);
        let old_version_runs = run_version.as_deref().is_some_and(|run| run != version());
        let whole = running && (binary_changed || old_version_runs);
        if running && run_version.is_none() && !whole {
            report.line(format!(
                "cannot confirm which version the {} background service runs; if {} was updated, run `{}`",
                BRAND.product_name,
                BRAND.binary_name,
                all_command("restart")
            ));
        }
        let held = self.held;
        let mine = own_hold()?;
        let (registry, (new, restarted)) = transact(&self.ctx.root, deadline, |registry| {
            let new = !registry.environments.contains_key(&key);
            let entry = registry
                .environments
                .entry(key.clone())
                .or_insert_with(|| new_entry(!skip_start));
            if entry.hold.as_ref() == Some(&mine) {
                entry.hold = None;
            }
            if ensure_enabled && !skip_start && !entry.enabled {
                entry.enabled = true;
            }
            let restarted =
                !new && entry.enabled && !whole && !skip_start && (config_changed || held);
            if restarted {
                entry.restart = entry
                    .restart
                    .checked_add(1)
                    .context("the restart counter cannot advance any further")?;
            }
            Ok((new, restarted))
        })?;
        self.held = false;
        let enabled = registry
            .environments
            .get(&key)
            .is_some_and(|entry| entry.enabled);
        if skip_start {
            drop(control);
            report.line(format!(
                "{product} background service start skipped ({skip}=1); start this environment with `{start}`",
                product = BRAND.product_name,
                skip = BRAND.env.skip_start,
                start = env_command(&env, "start"),
            ));
            return Ok(report);
        }
        if !enabled {
            report.line(format!(
                "environment {key} is stopped; the change takes effect at `{}`",
                env_command(&env, "start")
            ));
            if whole {
                platform::ensure_running(&self.ctx.root, &program, true)?;
                drop(control);
                let pending = whole_restart_pending(&self.ctx.root, &registry, &snapshot);
                wait_all(&self.ctx.root, pending, deadline, &mut report);
            }
            return Ok(report);
        }
        platform::ensure_running(&self.ctx.root, &program, whole)?;
        drop(control);
        let pending = if whole {
            // Every enabled environment (this one included) is confirmed,
            // as a whole restart does.
            whole_restart_pending(&self.ctx.root, &registry, &snapshot)
        } else {
            let op = if restarted && !new {
                Operation::Restart(env)
            } else {
                Operation::Start(env)
            };
            vec![Pending {
                op,
                written: written(&registry, Some(&env), &snapshot),
                config: env_config(&self.ctx.root, env),
                stop_listen: StopListen::Unknown,
            }]
        };
        wait_all(&self.ctx.root, pending, deadline, &mut report);
        Ok(report)
    }

    /// After a provider write that published a first local secret: the
    /// hold is cleared and an enabled environment restarted (its new
    /// generation reads the new secret). What was not confirmed is printed
    /// and ends the command (exit 1, 3 or 4).
    pub(crate) fn after_provider_write(mut self) -> Result<()> {
        if !self.held {
            return Ok(());
        }
        let report = self.finish_inner(false, false, false, false)?;
        for line in &report.lines {
            println!("{line}");
        }
        for result in report.results.iter().filter(|result| result.code != 0) {
            println!("{}", result.text);
        }
        exit_code(&report)
    }
}

impl Drop for SingleInit {
    /// An error between the hold and the commit: the environment is not
    /// left held (a crash still is; the next init takes it over).
    fn drop(&mut self) {
        self.release();
    }
}

/// Port selection (§3.5) in a root that uses the single service: whether
/// the supervisor serves `listen` for the environment init works on
/// (valid receipt, the slot running on that address; Linux: the
/// listener's owner is the supervisor).
pub(crate) fn serves_listen(root: &Path, env: EnvId, listen: &str) -> bool {
    let Some(receipt) = registry::valid_receipt(root) else {
        return false;
    };
    let Some(slot) = receipt.environments.get(&env.to_string()) else {
        return false;
    };
    if slot.state != SlotState::Running || slot.listen.as_deref() != Some(listen) {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        let Ok(address) = listen.parse::<std::net::SocketAddr>() else {
            return false;
        };
        let pid = receipt.run.as_ref().map(|run| run.pid);
        crate::listen_port_owners(address)
            .iter()
            .any(|owner| Some(owner.pid) == pid)
    }
    #[cfg(not(target_os = "linux"))]
    true
}

// ------------------------------------------------------------------ status

/// Every environment of `root`: registered ones and set-up directories.
fn known_envs(root: &Path, registry: Option<&Registry>) -> Vec<EnvId> {
    let mut envs = Vec::new();
    if let Some(registry) = registry {
        envs.extend(
            registry
                .environments
                .keys()
                .filter_map(|key| EnvId::parse(key)),
        );
    }
    if root.join(crate::CONFIG_FILENAME.get()).is_file() {
        envs.push(EnvId::Default);
    }
    if let Ok(entries) = std::fs::read_dir(root.join("environments")) {
        for entry in entries.flatten() {
            if entry.path().join(crate::CONFIG_FILENAME.get()).is_file()
                && let Some(id) = entry.file_name().to_str().and_then(EnvId::parse)
            {
                envs.push(id);
            }
        }
    }
    envs.sort();
    envs.dedup();
    envs
}

fn target_envs(target: &Target, root: &Path, registry: Option<&Registry>) -> Vec<EnvId> {
    match target {
        Target::All => known_envs(root, registry),
        Target::Envs(envs) => envs.clone(),
    }
}

/// The supervisor part of `status` and `doctor`.
struct ServiceView {
    manager: platform::Manager,
    state: platform::State,
    pid: Option<u32>,
    receipt: Option<ServiceReceipt>,
    registry: RegistryRead,
}

impl ServiceView {
    fn read(root: &Path) -> Self {
        let mut view = Self {
            manager: platform::manager(),
            state: platform::state(root),
            pid: None,
            receipt: registry::valid_receipt(root),
            registry: registry::read_registry(root),
        };
        view.pid = view.state.pid();
        view
    }

    /// The receipt shows the registry as it is now (the same health
    /// checks as `judge`): otherwise every slot is "not confirmed".
    fn receipt_current(&self) -> bool {
        let (Some(receipt), Some(registry)) = (&self.receipt, self.registry()) else {
            return false;
        };
        receipt.registry.status == "ok"
            && receipt.registry.reason.is_none()
            && receipt.registry.instance.as_deref() == Some(registry.instance.as_str())
            && receipt.registry.observed_revision >= Some(registry.revision)
    }

    fn registry(&self) -> Option<&Registry> {
        match &self.registry {
            RegistryRead::Ok(registry) => Some(registry),
            _ => None,
        }
    }
}

/// One environment's line facts.
struct EnvView {
    id: EnvId,
    identity: EnvIdentity,
    config: Option<AppConfig>,
    entry: Option<Entry>,
    slot: Option<registry::EnvReceipt>,
}

impl EnvView {
    fn read(ctx: &Ctx, view: &ServiceView, id: EnvId) -> Self {
        Self {
            id,
            identity: EnvIdentity::verify(&ctx.root, &ctx.home, id),
            config: env_config(&ctx.root, id),
            entry: view
                .registry()
                .and_then(|registry| registry.environments.get(&id.to_string()).cloned()),
            slot: view
                .receipt
                .as_ref()
                .and_then(|receipt| receipt.environments.get(&id.to_string()).cloned()),
        }
    }

    fn products(&self) -> String {
        self.identity
            .product_dirs
            .iter()
            .map(|(family, dir)| match dir {
                ProductDir::Dir(path) => format!("{} {}", family.name(), path.display()),
                ProductDir::NotApplicable => format!("{} -", family.name()),
                ProductDir::Unusable(reason) => {
                    format!("{} unusable ({reason})", family.name())
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn families(&self) -> String {
        self.id
            .families()
            .iter()
            .map(|family: &FamilyKey| family.name())
            .collect::<Vec<_>>()
            .join("+")
    }

    /// `(state, problem)`: what the service does with it, and whether that
    /// is a problem (`Some(fix)`).
    fn state(&self, view: &ServiceView) -> (String, Option<String>) {
        if self.identity.verified != Verified::Confirmed {
            return (
                format!(
                    "identity not confirmed ({})",
                    describe_verified(&self.identity.verified)
                ),
                Some("rerun initialization in that project".to_string()),
            );
        }
        let Some(entry) = &self.entry else {
            return (
                "not registered".to_string(),
                Some(format!("run `{}`", env_command(&self.id, "start"))),
            );
        };
        if entry.hold.is_some() {
            return (
                "held by an initialization".to_string(),
                Some(failure_hint(&self.id, "held")),
            );
        }
        if !entry.enabled {
            let origin = entry
                .origin
                .as_deref()
                .map(|origin| format!(", {origin}"))
                .unwrap_or_default();
            return (format!("stopped (disabled{origin})"), None);
        }
        match &view.state {
            platform::State::Running(_) => {}
            platform::State::Stopped => {
                return (
                    "enabled; the background service is not running".to_string(),
                    Some(format!("run `{}`", all_command("start"))),
                );
            }
            platform::State::Unknown(reason) => {
                return (
                    format!(
                        "enabled; not confirmed (whether the background service runs cannot be told: {reason})"
                    ),
                    Some(format!("run `{}` again", all_command("status"))),
                );
            }
        }
        if !view.receipt_current() {
            return (
                "enabled; not confirmed (the service has not reported the current registry)"
                    .to_string(),
                Some(format!("run `{}` again", env_command(&self.id, "status"))),
            );
        }
        match &self.slot {
            None => (
                "enabled; not reported by the service yet".to_string(),
                Some(format!("run `{}` again", env_command(&self.id, "status"))),
            ),
            Some(slot) => {
                let reason = slot
                    .reason
                    .as_deref()
                    .map(|reason| format!(" ({reason})"))
                    .unwrap_or_default();
                let state = format!("{:?}", slot.state).to_lowercase();
                match slot.state {
                    SlotState::Running => (format!("{state}{reason}"), None),
                    SlotState::Failed | SlotState::Held => (
                        format!("{state}{reason}"),
                        Some(failure_hint(
                            &self.id,
                            slot.reason.as_deref().unwrap_or("held"),
                        )),
                    ),
                    _ => (format!("{state}{reason}"), None),
                }
            }
        }
    }
}

fn status(ctx: &Ctx, target: &Target) -> Result<Dispatch> {
    let view = ServiceView::read(&ctx.root);
    println!("{} {}", BRAND.binary_name, version());
    println!(
        "layout: single background service ({})",
        registry::registry_path(&ctx.root).display()
    );
    if view.registry().is_none() {
        let error = registry_refusal(&ctx.root, registry::read_registry(&ctx.root));
        println!("registry: {error:#}");
    }
    println!("service manager: {}", view.manager.label());
    println!(
        "service active: {}",
        match &view.state {
            platform::State::Running(_) => "yes".to_string(),
            platform::State::Stopped => "no".to_string(),
            platform::State::Unknown(reason) => format!("not confirmed ({reason})"),
        }
    );
    if let Some(pid) = view.pid {
        println!("pid: {pid}");
    }
    match view
        .receipt
        .as_ref()
        .and_then(|receipt| receipt.run.as_ref())
    {
        Some(run) => {
            let same = if run.version == version() {
                String::new()
            } else {
                format!(
                    " (differs from this program: run `{} --environment all restart`)",
                    BRAND.binary_name
                )
            };
            println!("service program: {} {}{same}", run.program, run.version);
            if !run.inputs.is_empty() {
                println!(
                    "service inputs: {} (set when the service started; changing them needs `{} --environment all restart`)",
                    run.inputs.join(", "),
                    BRAND.binary_name
                );
            }
        }
        None if view.pid.is_some() => println!("service receipt: not confirmed yet"),
        None => {}
    }
    if let Ok(Some(path)) = platform::definition_path()
        && path.exists()
    {
        println!("service definition: {}", path.display());
    }
    match platform::log_source(&ctx.root) {
        LogSource::Journal(unit) => println!("logs: journalctl --user -u {unit}"),
        LogSource::File(path) => println!("logs: {}", path.display()),
    }
    let traces = legacy_traces(&ctx.root).unwrap_or_default();
    if !traces.is_empty() {
        println!(
            "old per-environment services left: {}; run `{} migrate`",
            traces
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            BRAND.binary_name
        );
    }
    println!();
    let envs = target_envs(target, &ctx.root, view.registry());
    if envs.is_empty() {
        println!("environments: none registered");
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    for id in envs {
        let env = EnvView::read(ctx, &view, id);
        println!("environment {id} ({})", env.families());
        let products = env.products();
        if !products.is_empty() {
            println!("  product: {products}");
        }
        if let Some(config) = &env.config {
            println!("  listen: http://{}", config.listen);
        }
        let (state, fix) = env.state(&view);
        println!("  state: {state}");
        if let Some(slot) = &env.slot
            && view.receipt_current()
            && slot.state == SlotState::Running
            && let Some(listen) = &slot.listen
        {
            let answer = match probe(env.config.as_ref(), listen, deadline) {
                Probe::Serving(run) if slot.profile_run_id.as_deref() == Some(run.as_str()) => {
                    "ok (answers with this environment's CA)".to_string()
                }
                Probe::Serving(_) => {
                    "not confirmed (answers, but not as the run the service reports)".to_string()
                }
                Probe::NotRunning => "not listening".to_string(),
                Probe::Unconfirmed => "not confirmed".to_string(),
            };
            println!("  proxy: {answer}");
        }
        if let Some(fix) = fix {
            println!("  fix: {fix}");
        }
    }
    Ok(Dispatch::Done)
}

// ------------------------------------------------------------------ doctor (service part)

fn doctor_section(ctx: &Ctx, target: &Target) -> bool {
    let mut report = crate::DoctorReport::new();
    let view = ServiceView::read(&ctx.root);
    match &view.registry {
        RegistryRead::Ok(_) => report.ok(
            "service layout",
            format!(
                "single background service ({})",
                registry::registry_path(&ctx.root).display()
            ),
        ),
        _ => {
            let read = registry::read_registry(&ctx.root);
            report.error(
                "service layout",
                format!("{:#}", registry_refusal(&ctx.root, read)),
            );
        }
    }
    if let Err(error) = platform::check_owner(&ctx.root) {
        report.error("service definition", format!("{error:#}"));
    }
    match &view.state {
        platform::State::Running(pid) => {
            report.ok("service", format!("{} (pid {pid})", view.manager.label()))
        }
        platform::State::Stopped => report.warn(
            "service",
            format!("not running; start it with `{}`", all_command("start")),
        ),
        platform::State::Unknown(reason) => report.error(
            "service",
            format!("not confirmed ({reason}); run `{}`", all_command("status")),
        ),
    }
    match view
        .receipt
        .as_ref()
        .and_then(|receipt| receipt.run.as_ref())
    {
        Some(run) if run.version == version() => report.ok(
            "service program",
            format!("{} {}", run.program, run.version),
        ),
        Some(run) => report.warn(
            "service program",
            format!(
                "runs {} {}, not this program ({}); run `{} --environment all restart`",
                run.program,
                run.version,
                version(),
                BRAND.binary_name
            ),
        ),
        None if view.pid.is_some() => report.warn(
            "service receipt",
            format!("not confirmed; run `{}`", all_command("status")),
        ),
        None => {}
    }
    if let Ok(traces) = legacy_traces(&ctx.root)
        && !traces.is_empty()
    {
        report.warn(
            "old services",
            format!(
                "{} left; run `{} migrate`",
                traces
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                BRAND.binary_name
            ),
        );
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    for id in target_envs(target, &ctx.root, view.registry()) {
        let env = EnvView::read(ctx, &view, id);
        let label = format!("environment {id}");
        let (state, fix) = env.state(&view);
        let disabled = env.entry.as_ref().is_some_and(|entry| !entry.enabled);
        match fix {
            Some(fix) if env.identity.verified != Verified::Confirmed => {
                report.error(&label, format!("{state}; {fix}"))
            }
            Some(fix) => report.warn(&label, format!("{state}; {fix}")),
            None if disabled => report.ok(&label, state),
            None => report.ok(&label, state),
        }
        if let Some(slot) = &env.slot
            && view.receipt_current()
            && slot.state == SlotState::Running
            && let Some(listen) = &slot.listen
        {
            match probe(env.config.as_ref(), listen, deadline) {
                Probe::Serving(run) if slot.profile_run_id.as_deref() == Some(run.as_str()) => {
                    report.ok(
                        &format!("{label} proxy"),
                        format!("http://{listen} answers with this environment's CA"),
                    )
                }
                other => report.error(
                    &format!("{label} proxy"),
                    format!("http://{listen}: {other:?}"),
                ),
            }
        }
    }
    println!();
    report.errors > 0
}

// ------------------------------------------------------------------ logs

fn logs(ctx: &Ctx, target: &Target) -> Result<Dispatch> {
    let tags = match target {
        Target::All => None,
        Target::Envs(envs) => Some(envs.iter().map(ToString::to_string).collect::<Vec<_>>()),
    };
    let keep = |line: &str| {
        tags.as_ref().is_none_or(|tags| {
            log_env_tag(line).is_some_and(|tag| tags.iter().any(|wanted| wanted == tag))
        })
    };
    match platform::log_source(&ctx.root) {
        LogSource::Journal(unit) => follow_journal(&unit, &keep),
        LogSource::File(path) => follow_file(&path, &keep),
    }?;
    Ok(Dispatch::Done)
}

/// The environment a log message was written for: its prefix
/// `[env=<id>]`, after the optional `[<time>] ` (S12: never anywhere in
/// the text).
fn log_env_tag(message: &str) -> Option<&str> {
    let mut rest = message;
    if !rest.starts_with("[env=")
        && rest.starts_with('[')
        && let Some(end) = rest.find("] ")
    {
        rest = &rest[end + 2..];
    }
    let rest = rest.strip_prefix("[env=")?;
    Some(&rest[..rest.find(']')?])
}

#[cfg(target_os = "linux")]
fn follow_journal(unit: &str, keep: &dyn Fn(&str) -> bool) -> Result<()> {
    use std::io::BufRead as _;
    let mut command = std::process::Command::new("journalctl");
    crate::apply_systemd_user_environment(&mut command);
    let mut child = command
        .args(["--user", "-u", unit, "-n", "200", "-f", "--no-pager"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .context("failed to run journalctl")?;
    let stdout = child.stdout.take().context("journalctl output")?;
    let mut out = std::io::stdout();
    for line in std::io::BufReader::new(stdout).lines() {
        let line = line?;
        // `<time> <host> <identifier>[<pid>]: <message>`.
        let message = line.find("]: ").map_or(line.as_str(), |at| &line[at + 3..]);
        if keep(message) {
            writeln!(out, "{line}")?;
            out.flush()?;
        }
    }
    let status = child.wait()?;
    if !status.success() {
        bail!("journalctl exited with {status}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn follow_journal(_unit: &str, _keep: &dyn Fn(&str) -> bool) -> Result<()> {
    bail!("no journal on this platform")
}

/// Prints the last lines of `path` that `keep` accepts, then follows it
/// (a truncated or replaced file is read from its start again).
fn follow_file(path: &Path, keep: &dyn Fn(&str) -> bool) -> Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut position = 0_u64;
    let mut pending = String::new();
    let mut first = true;
    let mut out = std::io::stdout();
    loop {
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !first => {
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("cannot read {}", path.display()));
            }
        };
        let length = file.metadata()?.len();
        if length < position {
            position = 0;
            pending.clear();
        }
        if first {
            // Start within the last 256 KiB.
            position = length.saturating_sub(256 * 1024);
        }
        file.seek(SeekFrom::Start(position))?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        position += bytes.len() as u64;
        pending.push_str(&String::from_utf8_lossy(&bytes));
        let mut lines = pending.split('\n').map(str::to_string).collect::<Vec<_>>();
        pending = lines.pop().unwrap_or_default();
        if first {
            let kept = lines.iter().filter(|line| keep(line)).collect::<Vec<_>>();
            for line in kept.iter().skip(kept.len().saturating_sub(80)) {
                writeln!(out, "{line}")?;
            }
            first = false;
        } else {
            for line in lines.iter().filter(|line| keep(line)) {
                writeln!(out, "{line}")?;
            }
        }
        out.flush()?;
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[cfg(test)]
#[path = "service_ops_tests.rs"]
mod tests;
