//! `aitp migrate` (rev 6.1 §3 steps 1-6), `aitp migrate --stop-for-update
//! --installed-exe <program>` (rev 6.1 §4, steps 1-4 before the one-liner
//! replaces the program) and `aitp __check-replaced --installed-exe
//! <program>` (whether anything still runs the installed program).
//!
//! The only recovery promise is that running `aitp migrate` again
//! converges from any interrupted state: every run discovers the old
//! services anew and the intent file only ever grows until the registry is
//! written. Exit status 0 means the root uses the single service and the
//! supervisor runs (individual environments are reported one by one); 1 is
//! everything else, with the reason and "run `aitp migrate` again".
//!
//! Locks (rev 6 §6): L2 (initialization) then L4 (service control) for
//! steps 1-5, L4′ per old environment inside step 3, L5 around the
//! registry write; step 6 runs after both are released. `--stop-for-update`
//! first takes L1 (the installation directory of `--installed-exe`).

use super::{
    Discovery, EnvVerdict, Host, IdentityCheck, Kind, OccupantRole, Owner, PortCheck, PortOutcome,
    discover, finish_removals, pause, read_intent, record_intent, scan_installed, stop_environment,
};
use crate::brand::BRAND;
use crate::service_registry::{self as registry, Entry, Registry, RegistryRead};
use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub(crate) const COMMAND: &str = "migrate";
pub(crate) const CHECK_REPLACED: &str = "__check-replaced";
/// `origin` of an environment that was not running when it was migrated
/// (rev 6.1 §3 step 5, Q3).
pub(crate) const ORIGIN_MIGRATED_UNKNOWN: &str = "migrated-unknown";
/// L2 and L4 are tried this long (rev 5 §3.8: "an initialization is in
/// progress" after 10 s).
const LOCK_WAIT: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args {
    stop_for_update: bool,
    installed_exe: Option<PathBuf>,
}

pub(crate) fn parse(args: &[String]) -> Result<Args> {
    let mut parsed = Args {
        stop_for_update: false,
        installed_exe: None,
    };
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--stop-for-update" if !parsed.stop_for_update => parsed.stop_for_update = true,
            "--installed-exe" if parsed.installed_exe.is_none() => {
                let Some(path) = rest.next().filter(|path| !path.is_empty()) else {
                    bail!("{COMMAND}: --installed-exe needs a path");
                };
                parsed.installed_exe = Some(PathBuf::from(path));
            }
            other => bail!(
                "Unexpected argument for `{} {COMMAND}`: {other}\n\nusage: {} {COMMAND} [--stop-for-update --installed-exe <program>]",
                BRAND.binary_name,
                BRAND.binary_name
            ),
        }
    }
    if parsed.stop_for_update != parsed.installed_exe.is_some() {
        bail!("{COMMAND}: --stop-for-update and --installed-exe <program> go together");
    }
    Ok(parsed)
}

// ------------------------------------------------------------------ the service seam

/// What the migration needs from the single service's operation layer:
/// whether the supervisor of a root runs, starting it (step 6) and
/// stopping it (`--stop-for-update`).
pub(crate) trait Service {
    /// The pid of the supervisor of `root` when it runs now (its receipt
    /// is valid, §2.2).
    fn running(&self, root: &Path) -> Option<u32>;
    /// Step 6, holding no lock: make the supervisor of `root` run and
    /// report each environment. The lines are printed as they are.
    fn start(&self, root: &Path) -> Result<Vec<String>>;
    /// `--stop-for-update`: stop the supervisor of `root`; `Ok(false)`
    /// when none ran.
    fn stop(&self, root: &Path) -> Result<bool>;
}

/// The operation layer as this build has it: the supervisor's own receipt
/// (`service_registry`). Installing the supervisor's definition and
/// starting or stopping it belong to the service commands; until they are
/// part of the build, a supervisor that does not run already is reported
/// as not started, and a running one as not stoppable.
pub(crate) struct ServiceLayer;

impl Service for ServiceLayer {
    fn running(&self, root: &Path) -> Option<u32> {
        registry::valid_receipt(root)
            .and_then(|receipt| receipt.run)
            .map(|run| run.pid)
    }

    fn start(&self, root: &Path) -> Result<Vec<String>> {
        let Some(pid) = self.running(root) else {
            bail!(
                "{} is written, but this build cannot start the {} service; start it with the service commands, then run `{} {COMMAND}` again",
                registry::registry_path(root).display(),
                BRAND.product_name,
                BRAND.binary_name
            );
        };
        Ok(receipt_report(root, pid, Duration::from_secs(15)))
    }

    fn stop(&self, root: &Path) -> Result<bool> {
        match self.running(root) {
            None => Ok(false),
            Some(pid) => bail!(
                "the {} service of {} runs (pid {pid}) and this build cannot stop it; end it, then retry",
                BRAND.product_name,
                root.display()
            ),
        }
    }
}

/// Waits up to `wait` until the running supervisor reports the registry
/// as it is now, then one line per environment from its receipt.
fn receipt_report(root: &Path, pid: u32, wait: Duration) -> Vec<String> {
    let deadline = Instant::now() + wait;
    loop {
        let current = match registry::read_registry(root) {
            RegistryRead::Ok(registry) => Some(registry),
            _ => None,
        };
        let receipt = registry::valid_receipt(root);
        if let (Some(registry), Some(receipt)) = (&current, &receipt)
            && receipt.registry.instance.as_deref() == Some(registry.instance.as_str())
            && receipt
                .registry
                .observed_revision
                .is_some_and(|seen| seen >= registry.revision)
        {
            let mut lines = vec![format!(
                "service: running (pid {pid}); {} environment(s) registered",
                registry.environments.len()
            )];
            for (id, entry) in &registry.environments {
                let state = receipt.environments.get(id);
                let text = match state {
                    Some(state) => {
                        let mut text = format!("{:?}", state.state).to_lowercase();
                        if let Some(listen) = &state.listen {
                            text.push_str(&format!(" on {listen}"));
                        }
                        if let Some(reason) = &state.reason {
                            text.push_str(&format!(" ({reason})"));
                        }
                        text
                    }
                    None => "not reported".to_string(),
                };
                let enabled = if entry.enabled {
                    "enabled"
                } else {
                    "not enabled"
                };
                lines.push(format!("environment {id}: {enabled}, {text}"));
            }
            return lines;
        }
        if Instant::now() >= deadline {
            return vec![format!(
                "service: running (pid {pid}); it has not reported the new registry yet, see `{} status`",
                BRAND.binary_name
            )];
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

// ------------------------------------------------------------------ the run

/// Everything a run talks to; tests use fakes.
pub(crate) struct Machine<'a> {
    pub(crate) host: &'a dyn Host,
    pub(crate) verify: IdentityCheck<'a>,
    pub(crate) service: &'a dyn Service,
    /// Step 4's probe of every listen address.
    pub(crate) ports: &'a dyn Fn(&Discovery) -> Vec<PortCheck>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Mode {
    Migrate,
    /// Steps 1-4 and stopping the supervisor; no registry.
    StopForUpdate {
        installed: PathBuf,
    },
}

/// `aitp migrate` and `--stop-for-update` in this process.
pub(crate) fn run(args: Args) -> Result<()> {
    let (home, given) = crate::environment_scope::layout()?;
    let root = service_root(&home, &given)?;
    let verify = super::identity_check(&home);
    let host = super::RealHost {
        service_manager: true,
    };
    let machine = Machine {
        host: &host,
        verify: &verify,
        service: &ServiceLayer,
        ports: &super::check_listens,
    };
    let mode = match args.installed_exe {
        Some(installed) if args.stop_for_update => Mode::StopForUpdate { installed },
        _ => Mode::Migrate,
    };
    let say = |line: &str| {
        use std::io::Write;
        let mut stdout = std::io::stdout().lock();
        // The one-liner reads `stopped:` lines as they come; a line it
        // misses is an environment it does not start again on failure.
        let _ = writeln!(stdout, "{line}");
        let _ = stdout.flush();
    };
    // L1 (rev 6.1 §4): no update or uninstall replaces the program while
    // its services are being stopped.
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    let _installation = match &mode {
        Mode::StopForUpdate { installed } if crate::serializes_installation_changes() => {
            let directory = installed
                .parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .with_context(|| format!("{} has no directory", installed.display()))?;
            Some(crate::lock_update_directory(directory)?)
        }
        _ => None,
    };
    migrate(&machine, &root, &mode, &say)
}

/// The service root of the directory the user named (`AITP_HOME` or the
/// default), rev 6 §2: a confirmed `<R>/environments/<id>` means `R`; a
/// directory named like an environment that is not confirmed is refused;
/// any other directory is the root itself.
pub(crate) fn service_root(home: &Path, given: &Path) -> Result<PathBuf> {
    let parent = given.parent();
    let named_like_environment = parent
        .and_then(Path::file_name)
        .is_some_and(|name| name == super::ENVIRONMENTS_DIR)
        && given
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(crate::env_identity::EnvId::parse)
            .is_some();
    if !named_like_environment {
        return Ok(given.to_path_buf());
    }
    let id = given
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(crate::env_identity::EnvId::parse)
        .context("not an environment name")?;
    let root = parent
        .and_then(Path::parent)
        .context("an environment directory has a root")?;
    let identity = crate::env_identity::EnvIdentity::verify(root, home, id);
    if identity.verified != crate::env_identity::Verified::Confirmed {
        bail!(
            "{}={} names environment {id} of {}, which is not confirmed ({:?}); nothing was changed. Point {} at the program root instead",
            BRAND.env.home,
            given.display(),
            root.display(),
            identity.verified,
            BRAND.env.home
        );
    }
    Ok(root.to_path_buf())
}

/// The layout of a root (rev 6 §2): the registry exists or it does not;
/// any other answer refuses.
enum Layout {
    Old,
    New,
}

fn layout(root: &Path) -> Result<Layout> {
    match registry::read_registry(root) {
        RegistryRead::Missing => Ok(Layout::Old),
        RegistryRead::Ok(_) => Ok(Layout::New),
        RegistryRead::Unreadable(reason) | RegistryRead::Corrupt(reason) => bail!(
            "cannot read {} ({reason}); nothing was changed. Fix or remove it, then run `{} {COMMAND}` again",
            registry::registry_path(root).display(),
            BRAND.binary_name
        ),
        RegistryRead::FutureSchema(schema) => bail!(
            "{} was written by a newer {} (schema {schema}); nothing was changed. Use that version",
            registry::registry_path(root).display(),
            BRAND.product_name
        ),
    }
}

/// L2: `<root>/initialization.lock`, tried until `deadline`.
fn lock_initialization(root: &Path, deadline: Instant) -> Result<std::fs::File> {
    loop {
        if let Some(lock) = crate::try_lock_initialization_in(root)? {
            return Ok(lock);
        }
        if Instant::now() >= deadline {
            bail!(
                "an initialization of {} is in progress; nothing was changed. Let it finish, then run `{} {COMMAND}` again",
                root.display(),
                BRAND.binary_name
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One run: steps 1-6 (`Migrate`) or steps 1-4 plus the supervisor's stop
/// (`StopForUpdate`). `say` prints one line at once.
pub(crate) fn migrate(
    machine: &Machine,
    root: &Path,
    mode: &Mode,
    say: &dyn Fn(&str),
) -> Result<()> {
    let root_exists = match std::fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => true,
        Ok(_) => bail!("{} is not a directory", root.display()),
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", root.display()));
        }
    };
    if !root_exists && *mode == Mode::Migrate {
        bail!(
            "{} does not exist: nothing to migrate (run `{} init` first)",
            root.display(),
            BRAND.binary_name
        );
    }
    // Before anything is locked or stopped (rev 6.1 §4): an occupant that
    // is no service (a launcher, `logs`, `ui`, the proxy in the
    // foreground, an unreadable process) is listed, never stopped.
    if let Mode::StopForUpdate { installed } = mode
        && machine.host.platform() == super::Platform::Windows
    {
        let scan = scan_installed(machine.host, installed)?;
        let refused = scan
            .others
            .iter()
            .filter(|occupant| occupant.role != OccupantRole::Supervisor)
            .map(describe_occupant)
            .collect::<Vec<_>>();
        if !refused.is_empty() {
            bail!(
                "{} is in use by programs that are not services; nothing was stopped. Close them (the terminal of an `{bin} claude`, `{bin} codex`, `{bin} logs`, `{bin} ui` or a proxy in the foreground), then retry:\n  {}",
                installed.display(),
                refused.join("\n  "),
                bin = BRAND.binary_name
            );
        }
    }

    if !root_exists {
        // An installed program without a root (installed only): no old
        // service to stop, but nothing may run the program either.
        if let Mode::StopForUpdate { installed } = mode {
            nothing_runs(machine.host, installed, say)?;
        }
        return Ok(());
    }

    let deadline = Instant::now() + LOCK_WAIT;
    let initialization = lock_initialization(root, deadline)?;
    let control = registry::lock_service_control(root, Instant::now() + LOCK_WAIT)
        .with_context(|| {
            format!(
                "another {} command is changing the service; nothing was changed. Retry when it has finished",
                BRAND.binary_name
            )
        })?;
    let layout = layout(root)?;

    // Step 1: discover; any doubt changes nothing.
    let discovery = discover(root, machine.host, machine.verify);
    let blockers = discovery.blockers();
    if !blockers.is_empty() {
        bail!(
            "nothing was changed:\n  {}\nFix this, then run `{} {COMMAND}` again",
            blockers.join("\n  "),
            BRAND.binary_name
        );
    }
    for note in &discovery.notes {
        say(&format!("note: {note}"));
    }
    pause::point("discovered");

    // Step 2: the intent is on disk before anything is stopped; a damaged
    // one refuses, never reads as empty.
    let running = discovery.running_ids();
    if running.is_empty() {
        read_intent(root)?;
    } else {
        record_intent(root, &running).context("nothing was stopped")?;
    }
    pause::point("intent");

    // Step 3: stop each old service and delete its definition.
    let mut failures = Vec::new();
    let mut units_changed = false;
    for (dir, definitions) in discovery.owned_by_environment() {
        let report = stop_environment(
            root,
            &dir,
            &definitions,
            machine.host,
            machine.verify,
            Instant::now() + super::stop::LOCK_WAIT,
        );
        units_changed |= definitions
            .iter()
            .any(|definition| matches!(definition.kind, Kind::SystemdUnit { .. }));
        // Only an environment the old program can start again: the
        // one-liner restores these with `<old program> --instance-dir
        // <dir> start` when the update fails.
        let serves_environment = definitions
            .iter()
            .any(|definition| matches!(definition.owner, Owner::Environment { .. }));
        if report.stopped && serves_environment {
            say(&format!("stopped: {}", dir.display()));
        }
        for id in &report.intent_added {
            say(&format!(
                "note: environment {id} started after discovery; recorded as running"
            ));
        }
        for note in &report.notes {
            say(&format!("note: {note}"));
        }
        failures.extend(report.errors);
    }
    if let Err(error) = finish_removals(machine.host, units_changed) {
        failures.push(format!("systemctl --user daemon-reload: {error:#}"));
    }
    pause::point("reloaded");

    let supervisor = match mode {
        Mode::StopForUpdate { .. } => {
            match machine.service.stop(root) {
                // Not a `stopped:` line: those name environment directories.
                Ok(true) => say(&format!("note: stopped the {} service", BRAND.product_name)),
                Ok(false) => {}
                Err(error) => failures.push(format!("{error:#}")),
            }
            None
        }
        Mode::Migrate => machine.service.running(root),
    };

    // Step 4: every configured listen address is free (or, in the new
    // layout, held by this root's own supervisor only).
    let ports = (machine.ports)(&discovery);
    for check in &ports {
        if !port_passes(check, supervisor) {
            failures.push(check.describe());
        }
    }
    pause::point("ports");
    if !failures.is_empty() {
        bail!(
            "the migration did not finish:\n  {}\nFix this, then run `{} {COMMAND}` again",
            failures.join("\n  "),
            BRAND.binary_name
        );
    }

    if let Mode::StopForUpdate { installed } = mode {
        nothing_runs(machine.host, installed, say)?;
        drop(control);
        drop(initialization);
        return Ok(());
    }

    // Step 5, the switch point: the registry, then the intent is gone.
    let written = write_registry(root, &discovery, layout, say)?;
    pause::point("registry");
    match std::fs::remove_file(root.join(super::INTENT_FILENAME)) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "{} is written but the intent file cannot be deleted; run `{} {COMMAND}` again",
                    registry::registry_path(root).display(),
                    BRAND.binary_name
                )
            });
        }
    }
    drop(control);
    drop(initialization);
    pause::point("switched");

    // Step 6: no lock held; the operation layer takes L4 itself.
    say(&format!(
        "{} uses the single {} service ({} environment(s) registered)",
        root.display(),
        BRAND.product_name,
        written.environments.len()
    ));
    for line in machine.service.start(root)? {
        say(&line);
    }
    Ok(())
}

/// `--stop-for-update`, at the end (Windows): nothing may run the installed
/// program any more (a worker without a record, a service that could not
/// be stopped, anything started meanwhile); then the renamed-aside copies
/// nothing runs are deleted.
fn nothing_runs(host: &dyn Host, installed: &Path, say: &dyn Fn(&str)) -> Result<()> {
    if host.platform() != super::Platform::Windows {
        return Ok(());
    }
    let scan = scan_installed(host, installed)?;
    let left = scan
        .workers
        .iter()
        .chain(&scan.others)
        .map(describe_occupant)
        .collect::<Vec<_>>();
    if !left.is_empty() {
        bail!(
            "{} still runs after the stop:\n  {}\nEnd these processes, then retry",
            installed.display(),
            left.join("\n  ")
        );
    }
    for note in remove_aside_copies(installed) {
        say(&format!("note: {note}"));
    }
    Ok(())
}

/// A listen check that does not block: free, or (new layout) held only by
/// the running supervisor of this root.
fn port_passes(check: &PortCheck, supervisor: Option<u32>) -> bool {
    match (&check.outcome, supervisor) {
        (PortOutcome::Free, _) => true,
        (
            PortOutcome::Held {
                holders,
                holders_error: None,
            },
            Some(pid),
        ) => !holders.is_empty() && holders.iter().all(|holder| holder.pid == pid),
        _ => false,
    }
}

fn describe_occupant(occupant: &super::windows::Occupant) -> String {
    format!(
        "pid {}: {} ({})",
        occupant.pid,
        occupant
            .executable
            .as_deref()
            .unwrap_or("path not readable"),
        match &occupant.role {
            OccupantRole::Worker => "a background proxy".to_string(),
            OccupantRole::Supervisor => format!("the {} service", BRAND.product_name),
            OccupantRole::Launcher(word) => format!("`{} {word}`", BRAND.binary_name),
            OccupantRole::Ui => format!("`{} ui`", BRAND.binary_name),
            OccupantRole::Logs => format!("`{} logs`", BRAND.binary_name),
            OccupantRole::Foreground => "the proxy in the foreground".to_string(),
            OccupantRole::Other(word) => format!("`{} {word}`", BRAND.binary_name),
            OccupantRole::Unidentified =>
                "cannot be identified (another user, or elevated)".to_string(),
        }
    )
}

/// Deletes the renamed-aside programs (`.<binary>.replace.*.bak`) next to
/// `installed` that nothing runs any more (rev 6.2 §10); one that cannot
/// be deleted is left and named.
fn remove_aside_copies(installed: &Path) -> Vec<String> {
    let Some(directory) = installed.parent() else {
        return Vec::new();
    };
    let prefix = format!(".{}.replace.", BRAND.binary_name.to_lowercase());
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut notes = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if !(name.starts_with(&prefix) && name.ends_with(".bak")) {
            continue;
        }
        if entry.file_type().is_ok_and(|kind| kind.is_file())
            && let Err(error) = std::fs::remove_file(entry.path())
        {
            notes.push(format!(
                "could not delete the previous program {}: {error}",
                entry.path().display()
            ));
        }
    }
    notes
}

/// Step 5 under L5: creates the registry (old layout) with every
/// confirmed environment, enabled when it is in the intent, or (new
/// layout) only enables what the intent names. Returns what is written.
fn write_registry(
    root: &Path,
    discovery: &Discovery,
    layout: Layout,
    say: &dyn Fn(&str),
) -> Result<Registry> {
    let _services = registry::lock_services(root, Instant::now() + LOCK_WAIT)?;
    // Read again under the lock: stop_environment may have added to it.
    let intent = read_intent(root)?.unwrap_or_default();
    let before = match (registry::read_registry(root), layout) {
        (RegistryRead::Missing, Layout::Old) => None,
        (RegistryRead::Ok(registry), Layout::New) => Some(registry),
        (RegistryRead::Missing, Layout::New) => bail!(
            "{} disappeared during the migration (an uninstall?); it is not created again",
            registry::registry_path(root).display()
        ),
        (RegistryRead::Ok(_), Layout::Old) => bail!(
            "{} appeared during the migration; run `{} {COMMAND}` again",
            registry::registry_path(root).display(),
            BRAND.binary_name
        ),
        (other, _) => bail!(
            "cannot read {}: {other:?}; run `{} {COMMAND}` again",
            registry::registry_path(root).display(),
            BRAND.binary_name
        ),
    };
    let confirmed: BTreeSet<&str> = discovery
        .environments
        .iter()
        .filter(|environment| environment.verdict == EnvVerdict::Confirmed)
        .map(|environment| environment.id.as_str())
        .collect();
    // Everything that ran must be registered, or be gone for good.
    let mut enable = BTreeSet::new();
    for id in &intent {
        if confirmed.contains(id.as_str()) {
            enable.insert(id.clone());
            continue;
        }
        let verdict = (discovery.environments.iter())
            .find(|environment| environment.id == *id)
            .map(|environment| environment.verdict.clone())
            .unwrap_or(EnvVerdict::Missing);
        match verdict {
            EnvVerdict::Missing => say(&format!(
                "note: environment {id} was running but no longer exists; not registered"
            )),
            other => bail!(
                "environment {id} was running but is not confirmed now ({}); nothing was registered. Fix it, then run `{} {COMMAND}` again",
                super::judge::verdict_text(&other),
                BRAND.binary_name
            ),
        }
    }
    let mut next = before.clone().unwrap_or_else(Registry::new);
    if before.is_none() {
        for id in &confirmed {
            let enabled = enable.contains(*id);
            next.environments.insert(
                (*id).to_string(),
                Entry {
                    enabled,
                    restart: 0,
                    origin: (!enabled).then(|| ORIGIN_MIGRATED_UNKNOWN.to_string()),
                    hold: None,
                },
            );
        }
        for environment in &discovery.environments {
            if environment.verdict != EnvVerdict::Confirmed
                && environment.verdict != EnvVerdict::Missing
            {
                say(&format!(
                    "note: environment {} is not confirmed ({}); not registered",
                    environment.id,
                    super::judge::verdict_text(&environment.verdict)
                ));
            }
        }
    } else {
        for id in &enable {
            next.environments
                .entry(id.clone())
                .and_modify(|entry| entry.enabled = true)
                .or_insert(Entry {
                    enabled: true,
                    restart: 0,
                    origin: None,
                    hold: None,
                });
        }
    }
    if before.as_ref() != Some(&next) {
        if let Some(before) = &before {
            next.revision = before
                .revision
                .checked_add(1)
                .context("the registry revision cannot advance any further")?;
        }
        registry::write_registry(root, &next)
            .with_context(|| format!("cannot write {}", registry::registry_path(root).display()))?;
    }
    for (id, entry) in &next.environments {
        if before.is_none() || enable.contains(id) {
            say(&format!(
                "registered: {id} ({})",
                if entry.enabled {
                    "enabled: it was running"
                } else {
                    "not enabled: it was not running"
                }
            ));
        }
    }
    Ok(next)
}

// ------------------------------------------------------------------ __check-replaced

/// `__check-replaced --installed-exe <program>` (the setup-script
/// contract): exit 0 when no process runs `<program>` or one of its
/// renamed-aside copies, 1 (their pids on standard output) when one does,
/// 2 when this cannot be told. Read-only.
pub(crate) fn run_check_replaced(args: &[String]) -> Result<()> {
    let code = match check_replaced(
        args,
        &super::RealHost {
            service_manager: true,
        },
    ) {
        Ok(lines) if lines.is_empty() => return Ok(()),
        Ok(lines) => {
            for line in lines {
                println!("{line}");
            }
            1
        }
        Err(error) => {
            eprintln!("Error: {error:#}");
            2
        }
    };
    use std::io::Write;
    std::io::stdout().flush().ok();
    std::process::exit(code);
}

/// The processes that still run the installed program (empty: none).
pub(crate) fn check_replaced(args: &[String], host: &dyn Host) -> Result<Vec<String>> {
    let installed = match args {
        [flag, path] if flag == "--installed-exe" && !path.is_empty() => PathBuf::from(path),
        _ => bail!(
            "usage: {} {CHECK_REPLACED} --installed-exe <program>",
            BRAND.binary_name
        ),
    };
    if !installed.is_file() {
        bail!("{} is not a file", installed.display());
    }
    let scan = scan_installed(host, &installed)?;
    Ok(scan
        .workers
        .iter()
        .chain(&scan.others)
        .map(describe_occupant)
        .collect())
}
