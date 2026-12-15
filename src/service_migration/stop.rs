//! Step 3: stop each old service, then delete its definition (rev 6.1 §3
//! step 3). Both steps are idempotent: "not loaded", "process gone" and
//! "file already gone" count as done. Each step looks at the current state
//! again instead of trusting the discovery, and refuses definitions that
//! are not this root's.

use super::{Definition, Host, Kind, LinuxSignal};
use super::{linux_worker, systemd, windows};
use anyhow::{Context, Result, bail};
use serde::Serialize;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::Duration;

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
const LOCK_WAIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);

fn refuse_foreign(definition: &Definition) -> Result<()> {
    if !definition.owned() {
        bail!(
            "{} is not a service of this root; not touching it",
            definition.describe()
        );
    }
    Ok(())
}

/// L4′ (spec §2.5): the old service lock `<env>/<lock file>` that 0.2.x
/// holds around its own start and stop, tried for at most 10 s. None when
/// the directory is gone (an orphan) or on macOS (0.2.x takes no lock).
fn lock_environment(host: &dyn Host, dir: Option<&Path>) -> Result<Option<fs::File>> {
    let Some(dir) = dir else { return Ok(None) };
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
    let deadline = host.now() + LOCK_WAIT;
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

/// Stops the service of `definition` (first half of step 3).
pub(crate) fn stop_definition(
    root: &Path,
    definition: &Definition,
    host: &dyn Host,
) -> Result<StepOutcome> {
    refuse_foreign(definition)?;
    let _lock = lock_environment(host, definition.environment_dir(root).as_deref())?;
    match &definition.kind {
        Kind::SystemdUnit { name, .. } => stop_unit(name, host),
        Kind::LinuxWorker { dir, pid_file } => stop_linux_worker(root, dir, pid_file, host),
        Kind::LaunchAgent { target, .. } => stop_agent(target, host),
        Kind::WindowsWorker { dir, pid_file } => stop_windows_worker(root, dir, pid_file, host),
    }
}

/// Deletes the definition of a stopped service (second half of step 3).
/// Refuses while it still runs.
pub(crate) fn remove_definition(
    root: &Path,
    definition: &Definition,
    host: &dyn Host,
) -> Result<StepOutcome> {
    refuse_foreign(definition)?;
    let _lock = lock_environment(host, definition.environment_dir(root).as_deref())?;
    match &definition.kind {
        Kind::SystemdUnit { name, files } => {
            let shown = systemd::parse_show(&host.systemd_show(name)?);
            match systemd::load_state(&shown) {
                systemd::Load::NotFound => {}
                systemd::Load::Loaded if !systemd::active(&shown)? => {}
                systemd::Load::Loaded => bail!("systemd user unit {name} is still running"),
                systemd::Load::Other(state) => {
                    bail!("systemd user unit {name} has LoadState {state:?}")
                }
            }
            let unit_dir = host.systemd_unit_dir()?;
            let mut paths = files.clone();
            for path in [
                unit_dir.join(name),
                unit_dir.join("default.target.wants").join(name),
            ] {
                if !paths.contains(&path) {
                    paths.push(path);
                }
            }
            remove_files(&paths)
        }
        Kind::LinuxWorker { dir, pid_file } => {
            if linux_worker_running(root, dir, pid_file, host)?.is_some() {
                bail!(
                    "the background proxy recorded in {} is still running",
                    pid_file.display()
                );
            }
            remove_files(std::slice::from_ref(pid_file))
        }
        Kind::LaunchAgent {
            label,
            target,
            plist,
        } => {
            if host.launchctl_print(target)?.is_some() {
                bail!("LaunchAgent {label} is still loaded");
            }
            let path = match plist {
                Some(path) => path.clone(),
                None => host.launch_agents_dir()?.join(format!("{label}.plist")),
            };
            remove_files(&[path])
        }
        Kind::WindowsWorker { dir, pid_file } => {
            if windows_worker_running(root, dir, pid_file, host)?.is_some() {
                bail!(
                    "the background proxy recorded in {} is still running",
                    pid_file.display()
                );
            }
            remove_files(std::slice::from_ref(pid_file))
        }
    }
}

/// After units were stopped or deleted: `systemctl --user daemon-reload`.
pub(crate) fn finish_removals(host: &dyn Host, units_changed: bool) -> Result<()> {
    if units_changed && host.platform() == super::Platform::Linux {
        host.systemd_daemon_reload()?;
    }
    Ok(())
}

fn remove_files(paths: &[PathBuf]) -> Result<StepOutcome> {
    let mut outcome = StepOutcome::AlreadyDone;
    for path in paths {
        match fs::remove_file(path) {
            Ok(()) => outcome = StepOutcome::Done,
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("cannot delete {}", path.display()));
            }
        }
    }
    Ok(outcome)
}

fn stop_unit(name: &str, host: &dyn Host) -> Result<StepOutcome> {
    let shown = systemd::parse_show(&host.systemd_show(name)?);
    match systemd::load_state(&shown) {
        systemd::Load::NotFound => return Ok(StepOutcome::AlreadyDone),
        systemd::Load::Loaded => {}
        systemd::Load::Other(state) => bail!("systemd user unit {name} has LoadState {state:?}"),
    }
    let was_active = systemd::active(&shown)?;
    // Also disables an inactive unit, so it does not start at the next login.
    host.systemd_disable_now(name)?;
    let shown = systemd::parse_show(&host.systemd_show(name)?);
    if systemd::load_state(&shown) == systemd::Load::Loaded && systemd::active(&shown)? {
        bail!("systemd user unit {name} is still active after `disable --now`");
    }
    Ok(if was_active {
        StepOutcome::Done
    } else {
        StepOutcome::AlreadyDone
    })
}

/// The worker recorded in `pid_file` while it still runs, `None` when the
/// file is gone or its process is.
fn linux_worker_running(
    root: &Path,
    dir: &Path,
    pid_file: &Path,
    host: &dyn Host,
) -> Result<Option<linux_worker::State>> {
    let raw = match fs::read_to_string(pid_file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", pid_file.display()));
        }
    };
    let state = linux_worker::parse_state(&raw)
        .with_context(|| format!("cannot parse {}", pid_file.display()))?;
    if !linux_worker::matches(&state, host.linux_process(state.pid)?) {
        return Ok(None);
    }
    if !super::discover::instance_is(state.instance.as_deref(), dir, root) {
        bail!(
            "the running worker (pid {}) in {} was recorded for {}",
            state.pid,
            pid_file.display(),
            state.instance.as_deref().unwrap_or("no directory")
        );
    }
    Ok(Some(state))
}

fn stop_linux_worker(
    root: &Path,
    dir: &Path,
    pid_file: &Path,
    host: &dyn Host,
) -> Result<StepOutcome> {
    let Some(state) = linux_worker_running(root, dir, pid_file, host)? else {
        return Ok(StepOutcome::AlreadyDone);
    };
    let still_running = || -> Result<bool> {
        Ok(linux_worker::matches(
            &state,
            host.linux_process(state.pid)?,
        ))
    };
    for (signal, wait) in [
        (LinuxSignal::Term, TERM_WAIT),
        (LinuxSignal::Kill, KILL_WAIT),
    ] {
        // Never signal a pid that is no longer the recorded worker.
        if !still_running()? {
            return Ok(StepOutcome::Done);
        }
        host.linux_signal(state.pid, signal)?;
        let deadline = host.now() + wait;
        while host.now() < deadline {
            if !still_running()? {
                return Ok(StepOutcome::Done);
            }
            host.sleep(POLL);
        }
    }
    if still_running()? {
        bail!(
            "the background proxy pid {} does not stop; end it (kill {}), then run `{} migrate` again",
            state.pid,
            state.pid,
            crate::BRAND.binary_name
        );
    }
    Ok(StepOutcome::Done)
}

fn stop_agent(target: &str, host: &dyn Host) -> Result<StepOutcome> {
    if host.launchctl_print(target)?.is_none() {
        return Ok(StepOutcome::AlreadyDone);
    }
    host.launchctl_bootout(target)?;
    let deadline = host.now() + UNLOAD_WAIT;
    while host.launchctl_print(target)?.is_some() {
        if host.now() >= deadline {
            bail!("launchctl bootout {target} did not unload it");
        }
        host.sleep(POLL);
    }
    Ok(StepOutcome::Done)
}

/// The worker recorded in `pid_file` while it still runs: `(pid, created)`.
fn windows_worker_running(
    root: &Path,
    dir: &Path,
    pid_file: &Path,
    host: &dyn Host,
) -> Result<Option<(u32, u64)>> {
    let raw = match fs::read_to_string(pid_file) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", pid_file.display()));
        }
    };
    match windows::parse_state(&raw)
        .with_context(|| format!("cannot parse {}", pid_file.display()))?
    {
        windows::State::V2 {
            pid,
            created,
            instance,
        } => match host.windows_process(pid)? {
            super::WindowsProcess::Present {
                created: actual,
                running: true,
                ..
            } if actual == created => {
                if !super::discover::instance_is(Some(&instance), dir, root) {
                    bail!(
                        "the running worker (pid {pid}) in {} was recorded for {instance}",
                        pid_file.display()
                    );
                }
                Ok(Some((pid, created)))
            }
            _ => Ok(None),
        },
        windows::State::Bare(pid) => match host.windows_process(pid)? {
            super::WindowsProcess::Present { running: true, .. } => bail!(
                "{} holds only a pid ({pid}), which cannot prove the process is a worker of this environment; end it, then retry",
                pid_file.display()
            ),
            _ => Ok(None),
        },
    }
}

fn stop_windows_worker(
    root: &Path,
    dir: &Path,
    pid_file: &Path,
    host: &dyn Host,
) -> Result<StepOutcome> {
    let outcome = match windows_worker_running(root, dir, pid_file, host)? {
        Some((pid, created)) => {
            host.windows_stop(pid, created)?;
            StepOutcome::Done
        }
        None => StepOutcome::AlreadyDone,
    };
    host.windows_stop_log_followers(dir)?;
    Ok(outcome)
}
