//! Step 3: stop each old service, then delete its definition (rev 6.1 §3
//! step 3). Both steps are idempotent: "not loaded", "process gone" and
//! "file already gone" count as done. Each step judges the definition again
//! from the current manager answer and files ([`judge::again`]) and refuses
//! when its owner is not the one discovery saw; only files that existed
//! and were verified at discovery are ever deleted.
//!
//! [`stop_environment`] holds one environment's old service lock (L4′)
//! across the stop and delete of all its definitions.

use super::judge::{self, Context};
use super::{
    Definition, Host, IdentityCheck, Kind, LinuxSignal, Manager, Owner, ProcessState, Signalled,
    linux_worker, record_intent, systemd,
};
use anyhow::{Context as _, Result, bail};
use serde::Serialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum StepOutcome {
    Done,
    AlreadyDone,
}

/// How long a stop may take before it fails (0.2.1 timings).
const TERM_WAIT: Duration = Duration::from_secs(3);
const KILL_WAIT: Duration = Duration::from_secs(2);
const UNLOAD_WAIT: Duration = Duration::from_secs(10);
/// L4′: an old environment's service lock, never waited on for longer.
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);

/// L4′ (spec §2.5): the old service lock `<env>/<lock file>` that 0.2.x
/// holds around its own start and stop, tried until `deadline`. None when
/// the directory is gone (an orphan) or on macOS (0.2.x takes no lock).
fn lock_environment(host: &dyn Host, dir: &Path, deadline: Instant) -> Result<Option<fs::File>> {
    if host.platform() == super::Platform::MacOs {
        return Ok(None);
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_dir() => {}
        Ok(_) => bail!("{} is not a directory", dir.display()),
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot inspect {}", dir.display()));
        }
    }
    let path = dir.join(crate::BRAND.service.lock_filename);
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options
        .open(&path)
        .with_context(|| format!("cannot open {}", path.display()))?;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Some(file)),
            Err(fs::TryLockError::WouldBlock) if host.now() < deadline => host.sleep(POLL),
            Err(fs::TryLockError::WouldBlock) => bail!(
                "{} is held by another {} command; let it finish, then retry",
                path.display(),
                crate::BRAND.binary_name
            ),
            Err(fs::TryLockError::Error(error)) => {
                return Err(error).with_context(|| format!("cannot lock {}", path.display()));
            }
        }
    }
}

/// The definition as it is now, refusing one that is not this root's or
/// whose owner changed since discovery. `None`: it no longer exists.
fn current(cx: Context, definition: &Definition) -> Result<Option<Definition>> {
    if !definition.owned() {
        bail!(
            "{} is not a service of this root; not touching it",
            definition.describe()
        );
    }
    let Some(fresh) = judge::again(cx, definition)? else {
        return Ok(None);
    };
    if fresh.owner != definition.owner {
        bail!(
            "{} changed since discovery (now {:?}, was {:?}); run the migration again",
            definition.describe(),
            fresh.owner,
            definition.owner
        );
    }
    if let Manager::QueryFailed(reason) = &fresh.manager {
        bail!(
            "{}: cannot query the service manager: {reason}",
            definition.describe()
        );
    }
    Ok(Some(fresh))
}

/// Stops the service of `definition` (first half of step 3), holding its
/// environment's L4′ for up to 10 s.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn stop_definition(
    root: &Path,
    definition: &Definition,
    host: &dyn Host,
    verify: IdentityCheck,
) -> Result<StepOutcome> {
    let cx = Context { root, host, verify };
    let _lock = match definition.environment_dir(root) {
        Some(dir) => lock_environment(host, &dir, host.now() + LOCK_WAIT)?,
        None => None,
    };
    stop_locked(cx, definition, &mut Vec::new())
}

/// Deletes the definition of a stopped service (second half of step 3).
/// Refuses while it still runs.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn remove_definition(
    root: &Path,
    definition: &Definition,
    host: &dyn Host,
    verify: IdentityCheck,
) -> Result<StepOutcome> {
    let cx = Context { root, host, verify };
    let _lock = match definition.environment_dir(root) {
        Some(dir) => lock_environment(host, &dir, host.now() + LOCK_WAIT)?,
        None => None,
    };
    remove_locked(cx, definition)
}

/// One step of [`EnvironmentStop`].
#[derive(Debug, Serialize)]
pub(crate) struct StepReport {
    pub(crate) definition: String,
    pub(crate) stop: Result<StepOutcome, String>,
    pub(crate) remove: Option<Result<StepOutcome, String>>,
}

/// What [`stop_environment`] did for one environment directory.
#[derive(Debug, Serialize)]
pub(crate) struct EnvironmentStop {
    pub(crate) dir: PathBuf,
    /// A service of this environment was running and this run stopped it
    /// (the one-liner prints `stopped: <dir>` and restores it on failure),
    /// whatever happened in the later steps.
    pub(crate) stopped: bool,
    /// Environments that were not running at discovery but ran when the
    /// lock was held: added to the intent before stopping them.
    pub(crate) intent_added: Vec<String>,
    /// Things worth knowing that are not failures (a signal sent with
    /// kill(2) because the kernel has no pidfd).
    pub(crate) notes: Vec<String>,
    pub(crate) steps: Vec<StepReport>,
    pub(crate) errors: Vec<String>,
}

/// Stops and deletes every definition of one environment (`definitions`
/// from [`super::Discovery::owned_by_environment`]) under one hold of its
/// L4′, taken by `deadline` (the time left of the whole run). An
/// environment whose service did not run at discovery but runs now is
/// added to the intent first (rev 6.1 B1: never lose a running one).
/// `on_stopped` runs once, as soon as a stop of this environment's service
/// is confirmed and before its definition is deleted; when it fails,
/// nothing more is stopped or deleted. `windows_checked`
/// (`--stop-for-update`): the Windows workers (pid, creation time) whose
/// image was checked; a record naming any other process now is refused,
/// never stopped.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stop_environment(
    root: &Path,
    dir: &Path,
    definitions: &[Definition],
    host: &dyn Host,
    verify: IdentityCheck,
    deadline: Instant,
    on_stopped: &mut dyn FnMut() -> Result<()>,
    windows_checked: Option<&BTreeSet<(u32, u64)>>,
) -> EnvironmentStop {
    let cx = Context { root, host, verify };
    let mut report = EnvironmentStop {
        dir: dir.to_path_buf(),
        stopped: false,
        intent_added: Vec::new(),
        notes: Vec::new(),
        steps: Vec::new(),
        errors: Vec::new(),
    };
    let _lock = match lock_environment(host, dir, deadline) {
        Ok(lock) => lock,
        Err(error) => {
            report.errors.push(format!("{error:#}"));
            return report;
        }
    };
    let mut in_intent: Vec<String> = Vec::new();
    for definition in definitions {
        super::pause::point("before-stop");
        // One judgment decides both the intent and the stop; one that
        // cannot be made refuses this definition.
        let stop = match current(cx, definition) {
            Err(error) => Err(error),
            Ok(fresh) => {
                // Whatever runs now is in the intent before it is stopped.
                if let Some(fresh) = &fresh
                    && fresh.running()
                    && let Owner::Environment { id } = &fresh.owner
                    && !in_intent.contains(id)
                {
                    if let Err(error) = record_intent(root, &[id.clone()].into()) {
                        report.errors.push(format!(
                            "{id} runs and cannot be recorded in the intent: {error:#}; nothing more was stopped"
                        ));
                        return report;
                    }
                    in_intent.push(id.clone());
                    if !definition.running() {
                        report.intent_added.push(id.clone());
                    }
                }
                stop_judged(cx, definition, fresh, &mut report.notes, windows_checked)
            }
        };
        if matches!(stop, Ok(StepOutcome::Done)) && !report.stopped {
            report.stopped = true;
            if let Err(error) = on_stopped() {
                report.errors.push(format!(
                    "{}: {error:#}; nothing more was stopped",
                    definition.describe()
                ));
                return report;
            }
        }
        let remove = stop.is_ok().then(|| {
            super::pause::point("before-remove");
            let removed = remove_locked(cx, definition);
            super::pause::point("after-remove");
            removed
        });
        let step = StepReport {
            definition: definition.describe(),
            stop: stop.map_err(|error| format!("{error:#}")),
            remove: remove.map(|result| result.map_err(|error| format!("{error:#}"))),
        };
        for error in [Some(&step.stop), step.remove.as_ref()]
            .into_iter()
            .flatten()
            .filter_map(|result| result.as_ref().err())
        {
            report.errors.push(format!("{}: {error}", step.definition));
        }
        report.steps.push(step);
    }
    report
}

/// After units were stopped or deleted: `systemctl --user daemon-reload`.
pub(crate) fn finish_removals(host: &dyn Host, units_changed: bool) -> Result<()> {
    if units_changed && host.platform() == super::Platform::Linux {
        host.systemd_daemon_reload()?;
    }
    Ok(())
}

fn stop_locked(
    cx: Context,
    definition: &Definition,
    notes: &mut Vec<String>,
) -> Result<StepOutcome> {
    let fresh = current(cx, definition)?;
    stop_judged(cx, definition, fresh, notes, None)
}

/// Stops `definition` as `fresh` (its judgment under the lock) shows it.
fn stop_judged(
    cx: Context,
    definition: &Definition,
    fresh: Option<Definition>,
    notes: &mut Vec<String>,
    windows_checked: Option<&BTreeSet<(u32, u64)>>,
) -> Result<StepOutcome> {
    let Some(fresh) = fresh else {
        return Ok(StepOutcome::AlreadyDone);
    };
    if let ProcessState::Unknown { reason } = &fresh.process {
        bail!(
            "{}: cannot tell whether it runs: {reason}",
            definition.describe()
        );
    }
    match &fresh.kind {
        Kind::SystemdUnit { name, .. } => match fresh.manager {
            Manager::NotLoaded => Ok(StepOutcome::AlreadyDone),
            Manager::Loaded => {
                let was_running = fresh.running();
                // Also disables an inactive unit, so it does not start at
                // the next login.
                cx.host.systemd_disable_now(name)?;
                let shown = systemd::parse_show(&cx.host.systemd_show(name)?)?;
                systemd::stopped(&shown)
                    .with_context(|| format!("systemd user unit {name} after `disable --now`"))?;
                Ok(if was_running {
                    StepOutcome::Done
                } else {
                    StepOutcome::AlreadyDone
                })
            }
            _ => bail!("systemd user unit {name}: unexpected manager state"),
        },
        Kind::LaunchAgent { target, .. } => match fresh.manager {
            Manager::NotLoaded => Ok(StepOutcome::AlreadyDone),
            Manager::Loaded => {
                cx.host.launchctl_bootout(target)?;
                let deadline = cx.host.now() + UNLOAD_WAIT;
                while cx.host.launchctl_print(target)?.is_some() {
                    if cx.host.now() >= deadline {
                        bail!("launchctl bootout {target} did not unload it");
                    }
                    cx.host.sleep(POLL);
                }
                Ok(StepOutcome::Done)
            }
            _ => bail!("LaunchAgent {target}: unexpected manager state"),
        },
        Kind::LinuxWorker { .. } => match fresh.process {
            ProcessState::Running {
                pid: Some(pid),
                started: Some(ticks),
            } => stop_linux_worker(cx.host, pid, ticks, notes),
            ProcessState::Stopped => Ok(StepOutcome::AlreadyDone),
            _ => bail!("{}: no recorded identity to stop", definition.describe()),
        },
        Kind::WindowsWorker { .. } => match fresh.process {
            ProcessState::Running {
                pid: Some(pid),
                started: Some(created),
            } => {
                if let Some(checked) = windows_checked
                    && !checked.contains(&(pid, created))
                {
                    bail!(
                        "{}: names pid {pid} now, whose program was not checked before the stop; not stopped",
                        definition.describe()
                    );
                }
                cx.host.windows_stop(pid, created)?;
                // Confirmed by the process itself: a later failure to judge
                // the definition again does not undo this stop.
                match cx.host.windows_process(pid)? {
                    super::WindowsProcess::Present {
                        created: now,
                        running: true,
                        ..
                    } if now == created => bail!("pid {pid} still runs after the stop"),
                    _ => Ok(StepOutcome::Done),
                }
            }
            ProcessState::Stopped => Ok(StepOutcome::AlreadyDone),
            _ => bail!("{}: no recorded identity to stop", definition.describe()),
        },
    }
}

/// SIGTERM, 3 s, SIGKILL, 2 s (0.2.1). Each signal goes to the process with
/// the recorded pid **and** start time only (through a pidfd where the
/// kernel has one); a stopping worker whose main thread already exited is
/// waited on, never treated as gone.
fn stop_linux_worker(
    host: &dyn Host,
    pid: u32,
    ticks: u64,
    notes: &mut Vec<String>,
) -> Result<StepOutcome> {
    let state = linux_worker::State {
        schema_version: 1,
        pid,
        start_time_ticks: ticks,
        instance: None,
    };
    let gone = || -> Result<bool> {
        Ok(
            linux_worker::identity(&state, host.linux_process(pid)?.as_ref())
                == linux_worker::Identity::GoneOrReused,
        )
    };
    // The first signal only to a verified worker; once it is stopping,
    // waiting for its exit (or a zombie leader) is enough.
    match linux_worker::identity(&state, host.linux_process(pid)?.as_ref()) {
        linux_worker::Identity::VerifiedWorker => {}
        linux_worker::Identity::GoneOrReused => return Ok(StepOutcome::Done),
        linux_worker::Identity::Unknown(reason) => {
            bail!("pid {pid} is not verified as the background proxy ({reason}); not signalling it")
        }
    }
    for (signal, wait) in [
        (LinuxSignal::Term, TERM_WAIT),
        (LinuxSignal::Kill, KILL_WAIT),
    ] {
        if gone()? {
            return Ok(StepOutcome::Done);
        }
        match host.linux_signal(pid, ticks, signal)? {
            Signalled::Gone => return Ok(StepOutcome::Done),
            Signalled::Sent => {}
            Signalled::SentWithoutPidfd => notes.push(format!(
                "pid {pid}: {signal:?} sent with kill(2) right after the start-time check (no pidfd in this kernel)"
            )),
        }
        let deadline = host.now() + wait;
        while host.now() < deadline {
            if gone()? {
                return Ok(StepOutcome::Done);
            }
            host.sleep(POLL);
        }
    }
    if gone()? {
        return Ok(StepOutcome::Done);
    }
    bail!(
        "the background proxy pid {pid} does not stop; end it (kill {pid}), then run `{} migrate` again",
        crate::BRAND.binary_name
    )
}

fn remove_locked(cx: Context, definition: &Definition) -> Result<StepOutcome> {
    let Some(fresh) = current(cx, definition)? else {
        return Ok(StepOutcome::AlreadyDone);
    };
    match &fresh.process {
        ProcessState::Stopped => {}
        ProcessState::Running { .. } => bail!("{} is still running", definition.describe()),
        ProcessState::Unknown { reason } => {
            bail!(
                "{}: cannot tell whether it runs: {reason}",
                definition.describe()
            )
        }
    }
    // Only what was there and verified at discovery is deleted; a path that
    // appeared since is left for the next run to judge.
    let verified =
        |now: &Option<PathBuf>, then: &Option<PathBuf>, what: &str| -> Result<Option<PathBuf>> {
            match (now, then) {
                (Some(now), Some(then)) if now == then => Ok(Some(now.clone())),
                (Some(now), _) => bail!(
                    "{what} {} appeared after discovery; run the migration again",
                    now.display()
                ),
                (None, _) => Ok(None),
            }
        };
    let mut outcome = StepOutcome::AlreadyDone;
    let mut delete = |path: &Path| -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => outcome = StepOutcome::Done,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot delete {}", path.display()));
            }
        }
        Ok(())
    };
    match (&fresh.kind, &definition.kind) {
        (
            Kind::SystemdUnit {
                unit_file,
                wants_link,
                ..
            },
            Kind::SystemdUnit {
                unit_file: then_file,
                wants_link: then_link,
                ..
            },
        ) => {
            let link = verified(wants_link, then_link, "the wants link")?;
            let file = verified(unit_file, then_file, "the unit file")?;
            // The link first: a run interrupted between the two leaves a
            // unit file that the next run judges by itself.
            if let Some(link) = link {
                delete(&link)?;
            }
            if let Some(file) = file {
                delete(&file)?;
            }
        }
        (Kind::LaunchAgent { plist, .. }, Kind::LaunchAgent { plist: then, .. }) => {
            if let Some(plist) = verified(plist, then, "the plist")? {
                delete(&plist)?;
            }
        }
        (Kind::LinuxWorker { pid_file, .. }, Kind::LinuxWorker { .. })
        | (Kind::WindowsWorker { pid_file, .. }, Kind::WindowsWorker { .. }) => {
            // The judgment just read it as a regular file of a stopped
            // worker.
            delete(pid_file)?;
        }
        _ => bail!("{} changed kind since discovery", definition.describe()),
    }
    Ok(outcome)
}
