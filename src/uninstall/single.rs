//! `uninstall` of the single service (`ServiceTopology::Single`; §3.9 of
//! the single-service design, rev 6 §7). On top of the plan every
//! distribution builds:
//!
//! - first, the supervisor (`supervisor`): found by its service-manager
//!   identity or `<root>/service.pid`, checked to serve this root, stopped,
//!   confirmed exited by taking its lifetime lock (L7), then its definition
//!   and state file deleted. A refusal stops the uninstall before the plan
//!   is shown; a failed stop ends it before anything else changes;
//! - then the old per-environment services (0.2.x units, LaunchAgents and
//!   workers, migrated or not) through `service_migration`: its discovery
//!   and ownership judgment (anything it cannot decide stops the uninstall
//!   before the plan is shown), its stop and delete under each
//!   environment's L4′ (one 10 s deadline for the whole run), then every
//!   configured listen address must be free. A failure there also ends the
//!   uninstall before anything else changes;
//! - the root files only the single service writes (registry, receipt,
//!   service log, migration intent, temporary files of atomic writes) are
//!   removed by path, the registry under the service-control lock (L4)
//!   through `services.lock` (L5), never parsed;
//! - the root's lock files are planned even when absent (taking a lock
//!   creates its file) and removed after their lock is released, L7, L5,
//!   L4, then L2;
//! - the root itself must go: one left non-empty fails the uninstall, with
//!   what is still in it; an installation directory inside the root goes
//!   first;
//! - a root (or its `environments` directory) reached through a symbolic
//!   link is refused before any change.
//!
//! Execution holds L1 (installation), L2 (initialization) and L4
//! (service control) from before the first change to the end, and first
//! discovers everything again: the plan may only shrink (`confirm`).
//!
//! These files are recognized here only; `is_app_home_file`, shared with
//! the per-environment distributions, does not change.
use super::{Action, Area, Discovery, Outcome, Plan};
use crate::brand::BRAND;
use crate::service_migration::{self as migration, Host as _};
use crate::service_registry as registry;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) mod confirm;
mod supervisor;
#[cfg(test)]
mod tests;

pub(crate) use supervisor::Supervisor;

/// `<root>/migrate-intent.json` (written by `migrate`): removed by path,
/// never read.
pub(super) const INTENT_FILENAME: &str = migration::INTENT_FILENAME;
/// L4′ of the old services: one deadline for the whole run (rev 6 §2.5),
/// as `migrate` uses.
const OLD_SERVICE_LOCK_WAIT: Duration = Duration::from_secs(10);
/// L2, in the root.
const INITIALIZATION_LOCK: &str = "initialization.lock";
/// How long L2 is waited for: an `init` holding it finishes first.
const INITIALIZATION_WAIT: Duration = Duration::from_secs(10);
/// L4 and L5: the total deadline of a service command.
const SERVICE_CONTROL_WAIT: Duration = Duration::from_secs(60);
const SERVICES_WAIT: Duration = Duration::from_secs(10);
/// The parent's confirmed plan, beside the temporary copy that continues a
/// Windows uninstall.
#[cfg(windows)]
pub(super) const CONFIRMED_PLAN_FILENAME: &str = "confirmed-plan.json";
/// Directories under the root the plan removes as a whole.
const ROOT_TREES: [&str; 3] = [super::ENVIRONMENTS_DIR, "log-followers", "desktop"];

/// Root files of the single service, removed after the environments.
fn service_files() -> [&'static str; 3] {
    [
        registry::RECEIPT_FILENAME,
        registry::SERVICE_LOG_FILENAME,
        INTENT_FILENAME,
    ]
}

/// The root's lock files in the order they are released and removed: L7,
/// L5, L4, L2.
fn lock_files() -> [&'static str; 4] {
    [
        registry::SUPERVISOR_LOCK,
        registry::SERVICES_LOCK,
        registry::SERVICE_CONTROL_LOCK,
        INITIALIZATION_LOCK,
    ]
}

/// The lock files this run holds, in the order they are released and
/// removed: the agy mode and command locks (held while the agy files
/// go, so no mode transition or `agy login`/`agy logout` runs meanwhile),
/// then L7, L5, L4, L2.
fn held_lock_files() -> Vec<&'static str> {
    let mut files = vec![
        crate::agy_gateway::MODE_LOCK_FILE,
        crate::agy_cli::COMMAND_LOCK,
        crate::grok_gateway::COMMAND_LOCK_FILE,
    ];
    files.extend(lock_files());
    files
}

/// Whether a root file is one the generic plan must leave to this module
/// (a lock file this run holds).
pub(super) fn is_held_lock_file(name: &str) -> bool {
    held_lock_files().contains(&name)
}

/// Whether `base` is a root file this program replaces atomically.
fn is_atomic_target(base: &str) -> bool {
    super::is_app_home_file(base)
        || crate::provider_store::is_store_file(base)
        || [registry::REGISTRY_FILENAME, registry::SERVICE_PID_FILENAME].contains(&base)
        || service_files().contains(&base)
}

/// A temporary file of an atomic write of a root file, exactly as the
/// writers name it: `.<file>.<infix>-<pid>-<32 hex>`.
pub(super) fn is_root_temporary(name: &str) -> bool {
    let marker = format!(".{}-", BRAND.config.temp_file_infix);
    let Some(rest) = name.strip_prefix('.') else {
        return false;
    };
    let Some(at) = rest.rfind(&marker) else {
        return false;
    };
    let (base, tail) = (&rest[..at], &rest[at + marker.len()..]);
    let Some((pid, unique)) = tail.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && unique.len() == 32
        && unique
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && is_atomic_target(base)
}

/// A name that looks like a temporary file but is not one the program
/// writes: left alone (the root then is not empty and the uninstall says
/// so).
pub(super) fn is_lookalike_temporary(name: &str) -> bool {
    name.starts_with('.')
        && name.contains(&format!(".{}-", BRAND.config.temp_file_infix))
        && !is_root_temporary(name)
}

/// The service root is never an environment directory (a home variable
/// left pointing at one): refuse, like the supervisor does.
pub(super) fn refuse_environment_root(root: &Path) -> Result<()> {
    if root
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == super::ENVIRONMENTS_DIR)
        && root
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(crate::env_identity::EnvId::parse)
            .is_some()
    {
        bail!(
            "{} names an environment directory, not a {brand_product} home; set {} to the home that holds it (or unset it) and rerun; nothing was removed",
            root.display(),
            BRAND.env.home,
            brand_product = BRAND.product_name
        );
    }
    Ok(())
}

/// A root, or its `environments` directory, reached through a symbolic
/// link: refused before any change (deleting through or around the link
/// is not what the plan can show).
pub(super) fn refuse_linked_root(discovery: &Discovery) -> Result<()> {
    let linked =
        |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    let root = &discovery.root;
    let environments = root.join(super::ENVIRONMENTS_DIR);
    let link = if discovery.home_is_link || linked(root) {
        Some(root.clone())
    } else if linked(&environments) {
        Some(environments)
    } else {
        None
    };
    if let Some(link) = link {
        let real = fs::canonicalize(&link).unwrap_or_else(|_| link.clone());
        bail!(
            "{} is reached through a symbolic link ({}); uninstall does not delete through or around links. Rerun with {}={} (or move the directory into place); nothing was changed",
            link.display(),
            real.display(),
            BRAND.env.home,
            if link == *root {
                real.display().to_string()
            } else {
                root.display().to_string()
            }
        );
    }
    Ok(())
}

// ------------------------------------------------------------------ Plan

/// The supervisor step, first in the plan. Fails (nothing is shown or
/// changed) when a definition serves another root or cannot be confirmed.
pub(super) fn plan_supervisor(root: &Path, plan: &mut Plan) -> Result<()> {
    let mut notes = Vec::new();
    if let Some((text, supervisor)) = supervisor::plan(root, &mut notes)
        .context("uninstall stopped before changing anything (background service)")?
    {
        plan.act(Area::Services, text, Action::StopSupervisor(supervisor));
    }
    note_left_in_place(plan, &notes);
    Ok(())
}

/// The machine as `service_migration` sees it. A debug build run by the
/// tests may switch the service manager off
/// (`<prefix>TEST_NO_SERVICE_MANAGER=1`, like `__migrate-probe
/// --no-service-manager`), so no test reaches the host's `systemd --user`.
fn migration_host() -> migration::RealHost {
    #[cfg(debug_assertions)]
    let off = cfg!(test)
        || std::env::var_os(format!(
            "{}TEST_NO_SERVICE_MANAGER",
            BRAND.scripts.env_prefix
        ))
        .is_some_and(|value| value == "1");
    #[cfg(not(debug_assertions))]
    let off = false;
    migration::RealHost {
        service_manager: !off,
    }
}

/// The old services of one environment directory, as discovered.
pub(crate) struct OldServices {
    pub(super) root: PathBuf,
    pub(super) dir: PathBuf,
    pub(super) definitions: Vec<migration::Definition>,
}

/// The listen addresses checked after the stops (the discovery they were
/// read in).
pub(crate) struct Listens(migration::Discovery);

/// The old per-environment services, after the supervisor: discovered and
/// judged by `service_migration`; anything it cannot decide (a manager
/// that does not answer, a running state or owner it cannot tell, another
/// root's service under one of this root's names) stops the uninstall
/// before anything is shown or changed. Services of other roots are left
/// alone. Then every configured listen must be free.
pub(super) fn plan_old_services(root: &Path, plan: &mut Plan) -> Result<()> {
    let host = migration_host();
    let found = migration::discover(root, &host, &migration::directory_verdict);
    let blockers = found.blockers();
    if !blockers.is_empty() {
        bail!(
            "the old background services of {} cannot be handled safely:\n  - {}\nuninstall stopped before changing anything",
            root.display(),
            blockers
                .iter()
                .map(
                    |blocker| if blocker.contains("cannot read its listen address") {
                        // An address that cannot be read is never skipped
                        // (a damaged Desktop receipt would hide the main one).
                        format!(
                            "{blocker}; fix or delete that file, then rerun `{} uninstall`",
                            BRAND.binary_name
                        )
                    } else {
                        for_uninstall(blocker)
                    }
                )
                .collect::<Vec<_>>()
                .join("\n  - ")
        );
    }
    note_left_in_place(plan, &found.notes);
    let groups = found.owned_by_environment();
    if !groups.is_empty() {
        // `service_migration` records every environment it stops in the
        // intent file and refuses one it cannot read: an old (or damaged)
        // intent goes first, by path; the one written while stopping goes
        // with the root's files.
        let intent = root.join(INTENT_FILENAME);
        if fs::symlink_metadata(&intent).is_ok() {
            plan.act(
                Area::Services,
                format!(
                    "remove {} (an earlier migration's record, not read)",
                    intent.display()
                ),
                Action::RemoveIntent(intent),
            );
        }
    }
    let mut units = false;
    for (dir, definitions) in groups {
        units |= definitions
            .iter()
            .any(|definition| matches!(definition.kind, migration::Kind::SystemdUnit { .. }));
        plan.act(
            Area::Services,
            format!(
                "stop and delete the old background service of {}: {}",
                dir.display(),
                definitions
                    .iter()
                    .map(migration::Definition::describe)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            Action::StopOldServices(OldServices {
                root: root.to_path_buf(),
                dir,
                definitions,
            }),
        );
    }
    if units {
        plan.act(
            Area::Services,
            "reload the systemd user manager",
            Action::ReloadOldUnits,
        );
    }
    if found
        .environments
        .iter()
        .any(|environment| matches!(environment.listens, migration::Listens::Configured { .. }))
    {
        plan.act(
            Area::Services,
            "check that every environment's listen address is free",
            Action::CheckListens(Listens(found)),
        );
    }
    Ok(())
}

/// What is seen and deliberately left alone ("<what>; <why>").
fn note_left_in_place(plan: &mut Plan, notes: &[String]) {
    for note in notes {
        let (text, reason) = note.split_once("; ").unwrap_or((note, "left in place"));
        plan.note(Area::Services, text, Outcome::Manual(reason.to_string()));
    }
}

/// `service_migration`'s advice, for a rerun of uninstall.
fn for_uninstall(text: &str) -> String {
    let rerun = format!("rerun `{} uninstall`", BRAND.binary_name);
    text.replace(
        &format!("run `{} migrate` again", BRAND.binary_name),
        &rerun,
    )
    .replace("run the migration again", &rerun)
}

/// The root's own files, after the environments: registry, the other
/// files of the service, temporary files, lock files, then the root.
/// Planned even when absent: they may be created while this runs.
pub(super) fn plan_root(root: &Path, plan: &mut Plan) {
    plan.act(
        Area::Data,
        format!(
            "remove {} (under the service-control lock)",
            registry::registry_path(root).display()
        ),
        Action::RemoveRegistry(root.to_path_buf()),
    );
    for name in service_files() {
        plan.remove_file(Area::Data, root.join(name));
    }
    // The default environment's old service lock (L4′): taken, so created,
    // while its old services stop.
    plan.remove_file(Area::Data, root.join(BRAND.service.lock_filename));
    plan.act(
        Area::Data,
        format!(
            "remove temporary files {}{}.<file>.{}-<pid>-<id>",
            root.display(),
            std::path::MAIN_SEPARATOR,
            BRAND.config.temp_file_infix
        ),
        Action::RemoveTemporaries(root.to_path_buf()),
    );
    for name in held_lock_files() {
        let path = root.join(name);
        if plan.planned_paths.insert(path.clone()) {
            plan.act(
                Area::Data,
                format!("remove {} (after releasing its lock)", path.display()),
                Action::RemoveRootLock(path),
            );
        }
    }
    plan.act(
        Area::Data,
        format!("remove {} (must be empty by then)", root.display()),
        Action::RemoveRoot(root.to_path_buf()),
    );
}

/// An installation directory inside the root: its program goes before the
/// root, so the root's removal moves after the program's, with the
/// directories between. Refused (before any change) where the plan would
/// delete the program with a whole directory of the root first.
pub(super) fn place_root_after_program(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    let root = &discovery.root;
    let Ok(real_root) = fs::canonicalize(root) else {
        return Ok(());
    };
    let mut inside = Vec::new();
    for dir in &discovery.install_dirs {
        let real = fs::canonicalize(dir).unwrap_or_else(|_| dir.clone());
        let Ok(relative) = real.strip_prefix(&real_root) else {
            continue;
        };
        if let Some(first) = relative.components().next()
            && ROOT_TREES
                .iter()
                .any(|tree| first.as_os_str() == std::ffi::OsStr::new(tree))
        {
            bail!(
                "the installation directory {} is inside {}, which uninstall deletes as a whole; move the program out of {} first; nothing was changed",
                dir.display(),
                real_root.join(first).display(),
                root.display()
            );
        }
        inside.push(real);
    }
    if inside.is_empty() {
        return Ok(());
    }
    let Some(index) = plan
        .items
        .iter()
        .position(|item| matches!(&item.action, Action::RemoveRoot(_)))
    else {
        return Ok(());
    };
    let mut item = plan.items.remove(index);
    item.area = Area::Program;
    for dir in inside {
        for ancestor in dir.ancestors().take_while(|path| *path != real_root) {
            plan.remove_empty_dir(Area::Program, ancestor.to_path_buf());
        }
    }
    plan.items.push(item);
    Ok(())
}

/// The plan the user confirmed: this one, or in the temporary copy that
/// continues a Windows uninstall, the parent's.
pub(super) fn confirmed_entries(plan: &Plan, args: &super::Args) -> Result<Vec<confirm::Entry>> {
    #[cfg(windows)]
    if args.relaunched_from.is_some() {
        let path = std::env::current_exe()
            .context("failed to resolve the current executable")?
            .with_file_name(CONFIRMED_PLAN_FILENAME);
        let bytes = fs::read(&path)
            .with_context(|| format!("cannot read the confirmed plan {}", path.display()))?;
        return serde_json::from_slice(&bytes)
            .with_context(|| format!("cannot read the confirmed plan {}", path.display()));
    }
    #[cfg(not(windows))]
    let _ = args;
    Ok(confirm::entries(plan))
}

// ------------------------------------------------------------------ Locks

/// The root locks this run holds, by file.
#[derive(Default)]
pub(crate) struct RootLocks {
    held: Vec<(PathBuf, fs::File)>,
}

impl RootLocks {
    fn holds(&self, name: &str) -> bool {
        self.held
            .iter()
            .any(|(path, _)| path.file_name().is_some_and(|file| file == name))
    }

    pub(super) fn push(&mut self, path: PathBuf, file: fs::File) {
        self.held.push((path, file));
    }

    /// Releases the lock held through `path` (closing its file).
    pub(super) fn release(&mut self, path: &Path) {
        self.held.retain(|(held, _)| held != path);
    }
}

/// L2 (waited for up to 10 s), then L4, of an existing root (taking them
/// creates their files; a missing root has nothing to lock).
pub(super) fn lock_root(root: &Path) -> Result<RootLocks> {
    let mut locks = RootLocks::default();
    if !root.is_dir() {
        return Ok(locks);
    }
    let deadline = Instant::now() + INITIALIZATION_WAIT;
    let initialization = loop {
        if let Some(file) = crate::try_lock_initialization_in(root)
            .context("uninstall stopped before changing anything")?
        {
            break file;
        }
        if Instant::now() >= deadline {
            bail!(
                "another {brand_product} command (`init` or a management page change) is changing {}; let it finish, then rerun `{} uninstall`. Nothing was removed.",
                root.display(),
                BRAND.binary_name,
                brand_product = BRAND.product_name
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    locks.push(root.join(INITIALIZATION_LOCK), initialization);
    let control = lock_service_control(root)?;
    locks.push(root.join(registry::SERVICE_CONTROL_LOCK), control);
    // An `init-antigravity`/`agy login`/`agy logout` or mode transition in
    // progress: refused at once; none can start until the agy files are gone
    // (both locks are planned whether or not their files existed, so taking
    // them does not change the plan).
    let agy = root.join(crate::agy_cli::COMMAND_LOCK);
    match crate::agy_cli::try_lock_command(&agy)
        .context("uninstall stopped before changing anything")?
    {
        Some(file) => locks.push(agy, file),
        None => bail!(
            "an `{bin} agy login` or `{bin} agy logout` (or `{bin} init-antigravity`) is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed",
            bin = BRAND.binary_name
        ),
    }
    let mode = root.join(crate::agy_gateway::MODE_LOCK_FILE);
    match crate::agy_gateway::try_lock_mode(&mode)
        .context("uninstall stopped before changing anything")?
    {
        Some(file) => locks.push(mode, file),
        None => bail!(
            "an `{bin} agy` mode transition is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed",
            bin = BRAND.binary_name
        ),
    }
    let grok = root.join(crate::grok_gateway::COMMAND_LOCK_FILE);
    match crate::grok_gateway::try_lock_command(&grok)
        .context("uninstall stopped before changing anything")?
    {
        Some(file) => locks.push(grok, file),
        None => bail!(
            "an `{bin} init-grok` or `{bin} grok logout` is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed",
            bin = BRAND.binary_name
        ),
    }
    Ok(locks)
}

/// L4, with an error that says why it could not be taken.
fn lock_service_control(root: &Path) -> Result<fs::File> {
    let path = root.join(registry::SERVICE_CONTROL_LOCK);
    let file = crate::private_file::open_lock(&path).with_context(|| {
        format!(
            "cannot open {}; fix its permissions (or remove it if no {} command runs), then rerun. Nothing was removed",
            path.display(),
            BRAND.product_name
        )
    })?;
    let deadline = Instant::now() + SERVICE_CONTROL_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(fs::TryLockError::WouldBlock) => bail!(
                "another {brand_product} service command (start, stop, restart, migrate or the management page) has held {} for {} s; rerun `{} uninstall` after it finishes. Nothing was removed",
                path.display(),
                SERVICE_CONTROL_WAIT.as_secs(),
                BRAND.binary_name,
                brand_product = BRAND.product_name
            ),
            Err(fs::TryLockError::Error(error)) => {
                return Err(error).with_context(|| {
                    format!(
                        "cannot lock {} (a file system that does not support locks?). Nothing was removed",
                        path.display()
                    )
                });
            }
        }
    }
}

// ------------------------------------------------------------------ Execution

pub(super) fn stop_supervisor(supervisor: &Supervisor, locks: &mut RootLocks) -> Result<Outcome> {
    supervisor::stop(supervisor, locks)
}

/// Stops and deletes the old services of one environment under its L4′
/// (`deadline`: set by the first one, for the whole run).
pub(super) fn stop_old_services(
    services: &OldServices,
    deadline: &mut Option<Instant>,
) -> Result<Outcome> {
    let host = migration_host();
    let deadline = *deadline.get_or_insert_with(|| host.now() + OLD_SERVICE_LOCK_WAIT);
    let report = migration::stop_environment(
        &services.root,
        &services.dir,
        &services.definitions,
        &host,
        &migration::directory_verdict,
        deadline,
        &mut || Ok(()),
        None,
    );
    for note in &report.notes {
        println!("NOTE {note}");
    }
    if report.errors.is_empty() {
        return Ok(Outcome::Done);
    }
    Ok(Outcome::Failed(format!(
        "{}; nothing else was changed, then {}",
        report
            .errors
            .iter()
            .map(|error| for_uninstall(error))
            .collect::<Vec<_>>()
            .join("; "),
        for_uninstall(&format!("run `{} migrate` again", BRAND.binary_name))
    )))
}

/// `systemctl --user daemon-reload` after old units were deleted.
pub(super) fn reload_old_units() -> Result<Outcome> {
    migration::finish_removals(&migration_host(), true)?;
    Ok(Outcome::Done)
}

/// Every configured listen address must be free once the services are
/// stopped: one still held means a service (one without a record, or one
/// that came back) still runs.
pub(super) fn check_listens(listens: &Listens) -> Result<Outcome> {
    let held = migration::check_listens(&listens.0)
        .into_iter()
        .filter(|check| !check.passed())
        .map(|check| for_uninstall(&check.describe()))
        .collect::<Vec<_>>();
    if held.is_empty() {
        return Ok(Outcome::Done);
    }
    Ok(Outcome::Failed(format!(
        "{}; nothing else was changed",
        held.join("; ")
    )))
}

/// The registry, under L4 (held since before the plan was rediscovered)
/// through L5; never parsed (damaged or of a future schema alike).
pub(super) fn remove_registry(root: &Path, locks: &RootLocks) -> Result<Outcome> {
    let path = registry::registry_path(root);
    if !root.is_dir() {
        return Ok(Outcome::Absent);
    }
    if !locks.holds(registry::SERVICE_CONTROL_LOCK) {
        bail!(
            "{} is not held; not removed",
            registry::SERVICE_CONTROL_LOCK
        );
    }
    let services = registry::lock_services(root, Instant::now() + SERVICES_WAIT)?;
    let removed = fs::remove_file(&path);
    drop(services);
    match removed {
        Ok(()) => Ok(Outcome::Done),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Outcome::Absent),
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

/// The root's temporary files of atomic writes (`is_root_temporary`).
pub(super) fn remove_temporaries(dir: &Path) -> Result<Outcome> {
    let paths = super::matching_files(dir, is_root_temporary)?;
    if paths.is_empty() {
        return Ok(Outcome::Absent);
    }
    for path in paths {
        match fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("failed to remove {}", path.display()));
            }
            _ => {}
        }
    }
    Ok(Outcome::Done)
}

/// The root, which must be gone at the end: one still holding anything
/// fails, naming what is left.
pub(super) fn remove_root(root: &Path) -> Result<Outcome> {
    match super::execute_remove_empty_dir(root).or_else(super::concurrent_removal_outcome)? {
        Outcome::Kept(_) => {
            let mut left = fs::read_dir(root)
                .map(|entries| {
                    entries
                        .flatten()
                        .map(|entry| entry.path().display().to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            left.sort();
            Ok(Outcome::Failed(format!(
                "is not empty, still there: {}. Move out what you want to keep, delete the rest, then rerun `{} uninstall`",
                if left.is_empty() {
                    "(cannot list it)".to_string()
                } else {
                    left.join(", ")
                },
                BRAND.binary_name
            )))
        }
        outcome => Ok(outcome),
    }
}

/// After a run that otherwise succeeded: the program must be gone from
/// every installation directory this run removes it from.
pub(super) fn check_program_gone(discovery: &Discovery, plan: &mut Plan) {
    if plan.items.iter().any(|item| !item.outcome.succeeded()) {
        return;
    }
    for dir in &discovery.install_dirs {
        let Ok(left) = super::matching_files(dir, |name| BRAND.is_executable_name(name)) else {
            continue;
        };
        for path in left {
            plan.note(
                Area::Program,
                path.display().to_string(),
                Outcome::Failed(
                    "the program is still there after the uninstall; delete it yourself".into(),
                ),
            );
        }
    }
}

// ------------------------------------------------------------------ Definitions

/// Space-separated words, each possibly double-quoted with `\` escapes
/// (systemd's environment and command lines).
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn systemd_words(value: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        while chars.next_if(|ch| ch.is_whitespace()).is_some() {}
        if chars.peek().is_none() {
            return Some(words);
        }
        let mut word = String::new();
        let mut quoted = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' => quoted = !quoted,
                '\\' => word.push(chars.next()?),
                ch if ch.is_whitespace() && !quoted => break,
                ch => word.push(ch),
            }
        }
        if quoted {
            return None;
        }
        words.push(word);
    }
}

/// The home variable's value in a unit file's `Environment=` lines.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn unit_file_home(text: &str, variable: &str) -> Option<String> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("Environment="))
        .filter_map(|value| environment_home(value, variable))
        .next_back()
}

/// The home variable's value in a systemd environment list.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(super) fn environment_home(value: &str, variable: &str) -> Option<String> {
    let prefix = format!("{variable}=");
    systemd_words(value)?
        .into_iter()
        .filter_map(|word| word.strip_prefix(&prefix).map(str::to_string))
        .next_back()
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn xml_unescape(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The element after `<key>{key}</key>` at the top level of a plist's
/// dictionary: its inner text up to `close`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn plist_value<'a>(text: &'a str, key: &str, open: &str, close: &str) -> Option<&'a str> {
    let (_, rest) = text.split_once(&format!("<key>{key}</key>"))?;
    let rest = rest.trim_start().strip_prefix(open)?;
    let (inner, _) = rest.split_once(close)?;
    Some(inner)
}

/// The `<string>` items of `ProgramArguments`.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn plist_arguments(text: &str) -> Option<Vec<String>> {
    let array = plist_value(text, "ProgramArguments", "<array>", "</array>")?;
    let mut items = Vec::new();
    let mut rest = array.trim();
    while !rest.is_empty() {
        let inner = rest.strip_prefix("<string>")?;
        let (value, after) = inner.split_once("</string>")?;
        items.push(xml_unescape(value));
        rest = after.trim();
    }
    Some(items)
}

/// The home variable's value inside `EnvironmentVariables` only.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn plist_home(text: &str, variable: &str) -> Option<String> {
    let dict = plist_value(text, "EnvironmentVariables", "<dict>", "</dict>")?;
    let (_, rest) = dict.split_once(&format!("<key>{variable}</key>"))?;
    let rest = rest.trim_start().strip_prefix("<string>")?;
    let (value, _) = rest.split_once("</string>")?;
    Some(xml_unescape(value))
}

/// The lines of a block `<name> = {` … `}` of `launchctl print`'s service
/// (exactly that name: not `inherited environment` or `default
/// environment`).
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn launchctl_print_block<'a>(text: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let header = format!("{name} = {{");
    let mut lines = text.lines();
    lines.find(|line| line.trim() == header)?;
    let mut block = Vec::new();
    for line in lines {
        let line = line.trim();
        if line == "}" {
            return Some(block);
        }
        block.push(line);
    }
    None
}

/// The home variable in `launchctl print`'s `environment` block only.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn launchctl_print_home(text: &str, variable: &str) -> Option<String> {
    launchctl_print_block(text, "environment")?
        .into_iter()
        .find_map(|line| {
            let (name, value) = line.split_once(" => ")?;
            (name == variable).then(|| value.to_string())
        })
}
