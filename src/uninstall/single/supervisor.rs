//! The supervisor of a root: found by its service-manager identity or its
//! state file, checked to serve this root (both what the manager runs and
//! what the definition on disk says), stopped, confirmed exited (its
//! lifetime lock), and only then its definition and state file deleted.
//! Anything that cannot be confirmed refuses; a refusal or a failed stop
//! ends the uninstall before anything else changes.
use super::super::{Outcome, is_program_file};
use super::RootLocks;
use super::confirm::{Entry, ProcessId, RawPath};
use crate::brand::BRAND;
use crate::service_registry as registry;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::{Duration, Instant};

/// What stops the supervisor of a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Supervisor {
    pub(crate) root: PathBuf,
    /// Only an existing root has a state file and a lifetime lock (taking
    /// it creates the root).
    pub(crate) root_exists: bool,
    /// The detached supervisor `service.pid` named when the plan was made.
    pub(crate) process: Option<ProcessId>,
    #[cfg(target_os = "linux")]
    pub(crate) unit: Option<Definition>,
    #[cfg(target_os = "macos")]
    pub(crate) agent: Option<Definition>,
}

/// A service-manager definition of the supervisor that serves this root.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Definition {
    /// systemd: the unit name; launchd: `gui/<uid>/<label>`.
    pub(crate) name: String,
    /// The files that define it (systemd: the wants link first).
    pub(crate) files: Vec<PathBuf>,
    pub(crate) loaded: bool,
}

impl Supervisor {
    pub(crate) fn entries(&self) -> Vec<Entry> {
        let mut entries = Vec::new();
        #[cfg(target_os = "linux")]
        let definitions = [("systemd", &self.unit)];
        #[cfg(target_os = "macos")]
        let definitions = [("launchd", &self.agent)];
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        for (kind, definition) in definitions {
            if let Some(definition) = definition {
                entries.push(Entry::Service {
                    kind: kind.into(),
                    name: definition.name.clone(),
                    files: definition.files.iter().map(|p| RawPath::of(p)).collect(),
                    serves: Some(RawPath::of(&self.root)),
                    loaded: definition.loaded,
                });
            }
        }
        if self.root_exists {
            entries.push(Entry::Process {
                dir: RawPath::of(&self.root),
                process: self.process.clone(),
            });
            entries.push(Entry::SupervisorLock(RawPath::of(&self.root)));
        }
        entries
    }

    fn is_empty(&self) -> bool {
        self.entries().is_empty()
    }
}

/// The supervisor step, or why the uninstall must not go on (a definition
/// that serves another root or cannot be confirmed, a manager that cannot
/// be asked); with notes on what is left in place.
pub(crate) fn plan(root: &Path, notes: &mut Vec<String>) -> Result<Option<(String, Supervisor)>> {
    let root_exists = root.is_dir();
    let mut parts = Vec::new();
    #[cfg(target_os = "linux")]
    let unit = systemd::plan(root, notes)?;
    #[cfg(not(target_os = "linux"))]
    let _ = &notes;
    #[cfg(target_os = "linux")]
    if let Some(unit) = &unit {
        parts.push(format!("systemd user unit {}", unit.name));
    }
    #[cfg(target_os = "macos")]
    let agent = launchd::plan(root)?;
    #[cfg(target_os = "macos")]
    if let Some(agent) = &agent {
        parts.push(format!("LaunchAgent {}", agent.name));
    }
    let process = if root_exists {
        let state = registry::service_pid_path(root);
        match registry::read_service_pid(root) {
            Some(record) => {
                parts.push(format!("pid {}", record.pid));
                Some(ProcessId {
                    pid: record.pid,
                    started: record.started,
                })
            }
            None => {
                if fs::symlink_metadata(&state).is_ok() {
                    parts.push(format!("state file {}", state.display()));
                }
                None
            }
        }
    } else {
        None
    };
    let supervisor = Supervisor {
        root: root.to_path_buf(),
        root_exists,
        process,
        #[cfg(target_os = "linux")]
        unit,
        #[cfg(target_os = "macos")]
        agent,
    };
    if supervisor.is_empty() {
        return Ok(None);
    }
    let text = if parts.is_empty() {
        format!(
            "make sure no {brand_product} background service of {} runs",
            root.display(),
            brand_product = BRAND.product_name
        )
    } else {
        format!(
            "stop and remove the {brand_product} background service of {} ({})",
            root.display(),
            parts.join(", "),
            brand_product = BRAND.product_name
        )
    };
    Ok(Some((text, supervisor)))
}

/// Why a definition is refused; `None` when it serves `root` with the
/// service command.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn refusal(
    what: &str,
    source: &str,
    argv: Option<&[String]>,
    home: Option<String>,
    root: &Path,
) -> Option<String> {
    match argv {
        Some([_, command]) if command == registry::SERVICE_COMMAND => {}
        Some(argv) => {
            return Some(format!(
                "{what}: {source} runs {argv:?}, not `{} {}`; it is not this program's service. Remove it yourself, then rerun",
                BRAND.binary_name,
                registry::SERVICE_COMMAND
            ));
        }
        None => {
            return Some(format!(
                "{what}: cannot read the command {source} runs; stop and delete it yourself if it is this one, then rerun"
            ));
        }
    }
    match home {
        Some(home) if super::super::same_directory(Path::new(&home), root) => None,
        Some(home) => Some(format!(
            "{what}: {source} serves {home}, not {}; uninstall that one with `{}={home} {} uninstall`",
            root.display(),
            BRAND.env.home,
            BRAND.binary_name
        )),
        None => Some(format!(
            "{what}: {source} names no {}, so it cannot be told which {} home it serves; stop and delete it yourself if it is this one, then rerun",
            BRAND.env.home, BRAND.product_name
        )),
    }
}

// ------------------------------------------------------------------ systemd

#[cfg(target_os = "linux")]
pub(crate) mod systemd {
    use super::*;
    use std::collections::BTreeMap;

    /// What the user manager says about a unit.
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum Load {
        Loaded(BTreeMap<String, String>),
        NotFound,
    }

    /// `systemctl --user show`: loaded, not found, or an error (the
    /// manager could not be asked, or answered something else).
    pub(crate) fn query(name: &str) -> Result<Load> {
        let output = crate::systemctl_user_command()
            .args([
                "--user",
                "show",
                name,
                "-p",
                "LoadState,ActiveState,ExecStart,Environment",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run systemctl --user show")?;
        if !output.status.success() {
            bail!(
                "systemctl --user show {name} failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        parse_show(&String::from_utf8_lossy(&output.stdout), name)
    }

    pub(crate) fn parse_show(text: &str, name: &str) -> Result<Load> {
        let show = text
            .lines()
            .filter_map(|line| line.split_once('='))
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect::<BTreeMap<_, _>>();
        match show.get("LoadState").map(String::as_str) {
            Some("loaded") => Ok(Load::Loaded(show)),
            Some("not-found") => Ok(Load::NotFound),
            Some(other) => bail!("systemd reports {name} as {other}"),
            None => bail!("systemd did not report the state of {name}"),
        }
    }

    /// The argv of the one `ExecStart=` the manager reports
    /// (`{ path=… ; argv[]=… ; … }`).
    pub(crate) fn show_argv(value: &str) -> Option<Vec<String>> {
        if value.matches("argv[]=").count() != 1 {
            return None;
        }
        let (_, rest) = value.split_once("argv[]=")?;
        let (argv, _) = rest.split_once(" ; ")?;
        super::super::systemd_words(argv)
    }

    /// The argv of a unit file's one `ExecStart=` line (special prefixes
    /// `-@:+!` dropped).
    pub(crate) fn file_argv(text: &str) -> Option<Vec<String>> {
        let lines = text
            .lines()
            .filter_map(|line| line.trim().strip_prefix("ExecStart="))
            .collect::<Vec<_>>();
        let [line] = lines[..] else {
            return None;
        };
        super::super::systemd_words(line.trim_start_matches(['-', '@', ':', '+', '!']))
    }

    /// A wants link left without its unit file is the link's only evidence:
    /// when the manager does not load the unit either, it is left in place
    /// and reported in `notes` (as `service_migration` does for old units).
    /// The unit's files under `unit_dir` (the wants link first): whether
    /// the unit file exists, the files that do, and the note for a wants
    /// link left without its unit file.
    pub(crate) fn on_disk(unit_dir: &Path, name: &str) -> (bool, Vec<PathBuf>, Option<String>) {
        let unit_file = unit_dir.join(name);
        let wants = unit_dir.join("default.target.wants").join(name);
        let unit_exists = fs::symlink_metadata(&unit_file).is_ok();
        let dangling = (!unit_exists && fs::symlink_metadata(&wants).is_ok()).then(|| {
            format!(
                "{} points to a unit file that no longer exists; left in place (remove it by hand if unwanted)",
                wants.display()
            )
        });
        let files = [wants, unit_file]
            .into_iter()
            .filter(|path| fs::symlink_metadata(path).is_ok())
            .collect();
        (unit_exists, files, dangling)
    }

    pub(crate) fn plan(root: &Path, notes: &mut Vec<String>) -> Result<Option<Definition>> {
        let name = registry::systemd_unit();
        let unit_dir = crate::user_systemd_dir()?;
        let unit_file = unit_dir.join(&name);
        let (unit_exists, files, dangling) = on_disk(&unit_dir, &name);
        let what = format!("systemd user unit {name}");
        if crate::ensure_systemd_user_available().is_err() {
            if !unit_exists {
                notes.extend(dangling);
                // No manager runs it here; a supervisor running anyway is
                // found by its lifetime lock.
                return Ok(None);
            }
            bail!(
                "{what}: systemd --user is not reachable, so it cannot be stopped. Run `systemctl --user disable --now {name}` in a login session, or delete {} if it no longer runs, then rerun; nothing was changed",
                files
                    .iter()
                    .map(|path| path.display().to_string())
                    .collect::<Vec<_>>()
                    .join(" and ")
            );
        }
        let load = query(&name).with_context(|| format!("{what}: nothing was changed"))?;
        let loaded = matches!(load, Load::Loaded(_));
        if !loaded && !unit_exists {
            notes.extend(dangling);
            return Ok(None);
        }
        // What the manager runs…
        if let Load::Loaded(show) = &load {
            let argv = show.get("ExecStart").and_then(|value| show_argv(value));
            let home = show
                .get("Environment")
                .and_then(|value| super::super::environment_home(value, BRAND.env.home));
            if let Some(reason) = refusal(&what, "the manager", argv.as_deref(), home, root) {
                bail!("{reason}; nothing was changed");
            }
        }
        // …and what the file on disk says, when there is one.
        match fs::read_to_string(&unit_file) {
            Ok(text) => {
                let home = super::super::unit_file_home(&text, BRAND.env.home);
                if let Some(reason) = refusal(
                    &what,
                    "its unit file",
                    file_argv(&text).as_deref(),
                    home,
                    root,
                ) {
                    bail!("{reason}; nothing was changed");
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!(
                        "{what}: cannot read {}; nothing was changed",
                        unit_file.display()
                    )
                });
            }
        }
        Ok(Some(Definition {
            name,
            files,
            loaded,
        }))
    }

    /// Stops a loaded unit; the manager must then report it inactive.
    pub(crate) fn stop(unit: &Definition) -> Result<()> {
        if !unit.loaded {
            return Ok(());
        }
        crate::run_systemctl(&["stop", &unit.name])?;
        match query(&unit.name)? {
            Load::Loaded(show) => match show.get("ActiveState").map(String::as_str) {
                Some("inactive" | "failed") => Ok(()),
                state => bail!(
                    "systemd still reports {} as {}",
                    unit.name,
                    state.unwrap_or("unknown")
                ),
            },
            Load::NotFound => Ok(()),
        }
    }

    /// Deletes the definition (wants link first) and reloads; the manager
    /// must then no longer know the unit.
    pub(crate) fn delete(unit: &Definition) -> Result<()> {
        for path in &unit.files {
            match fs::remove_file(path) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(error)
                        .with_context(|| format!("failed to remove {}", path.display()));
                }
                _ => {}
            }
        }
        crate::run_systemctl(&["daemon-reload"])?;
        match query(&unit.name)? {
            Load::NotFound => Ok(()),
            Load::Loaded(_) => bail!(
                "systemd still knows {} after its files were deleted",
                unit.name
            ),
        }
    }
}

// ------------------------------------------------------------------ launchd

#[cfg(target_os = "macos")]
pub(crate) mod launchd {
    use super::*;

    /// `launchctl print`: its text when loaded, `None` when launchd has no
    /// such service (exit 113 only), an error otherwise.
    pub(crate) fn query(target: &str) -> Result<Option<String>> {
        let output = std::process::Command::new(crate::macos_launchctl_command())
            .args(["print", target])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run launchctl print")?;
        match output.status.code() {
            Some(0) => Ok(Some(String::from_utf8_lossy(&output.stdout).into_owned())),
            Some(113) => Ok(None),
            _ => bail!(
                "launchctl print {target} failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        }
    }

    pub(crate) fn plan(root: &Path) -> Result<Option<Definition>> {
        let label = registry::launchd_label();
        let target = format!("{}/{label}", crate::launchctl_gui_domain()?);
        let plist = crate::launchd_agents_dir()?.join(format!("{label}.plist"));
        let what = format!("LaunchAgent {label}");
        let printed = query(&target).with_context(|| format!("{what}: nothing was changed"))?;
        let exists = fs::symlink_metadata(&plist).is_ok();
        if printed.is_none() && !exists {
            return Ok(None);
        }
        if let Some(text) = &printed {
            let argv = super::super::launchctl_print_block(text, "arguments")
                .map(|lines| lines.into_iter().map(str::to_string).collect::<Vec<_>>());
            let home = super::super::launchctl_print_home(text, BRAND.env.home);
            if let Some(reason) = refusal(&what, "launchd", argv.as_deref(), home, root) {
                bail!("{reason}; nothing was changed");
            }
        }
        if exists {
            let text = fs::read_to_string(&plist).with_context(|| {
                format!(
                    "{what}: cannot read {}; nothing was changed",
                    plist.display()
                )
            })?;
            let argv = super::super::plist_arguments(&text);
            let home = super::super::plist_home(&text, BRAND.env.home);
            if let Some(reason) = refusal(&what, "its plist", argv.as_deref(), home, root) {
                bail!("{reason}; nothing was changed");
            }
        }
        Ok(Some(Definition {
            name: target,
            files: if exists { vec![plist] } else { Vec::new() },
            loaded: printed.is_some(),
        }))
    }

    /// Boots a loaded agent out; launchd must then report it gone.
    pub(crate) fn stop(agent: &Definition) -> Result<()> {
        if !agent.loaded || query(&agent.name)?.is_none() {
            return Ok(());
        }
        let output = std::process::Command::new(crate::macos_launchctl_command())
            .args(["bootout", &agent.name])
            .stdin(std::process::Stdio::null())
            .output()
            .context("failed to run launchctl bootout")?;
        let deadline = Instant::now() + Duration::from_secs(10);
        while query(&agent.name)?.is_some() {
            if Instant::now() >= deadline {
                bail!(
                    "launchctl bootout {} did not unload it: {}",
                    agent.name,
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    pub(crate) fn delete(agent: &Definition) -> Result<()> {
        for path in &agent.files {
            match fs::remove_file(path) {
                Err(error) if error.kind() != ErrorKind::NotFound => {
                    return Err(error)
                        .with_context(|| format!("failed to remove {}", path.display()));
                }
                _ => {}
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------ Execution

/// Stops the supervisor (manager first, then the detached process its state
/// file names), confirms none of this root runs by taking its lifetime lock
/// (held from then on, so none starts while this runs), and only then
/// deletes its definition and state file.
pub(crate) fn stop(supervisor: &Supervisor, locks: &mut RootLocks) -> Result<Outcome> {
    #[cfg(target_os = "linux")]
    if let Some(unit) = &supervisor.unit {
        systemd::stop(unit)?;
    }
    #[cfg(target_os = "macos")]
    if let Some(agent) = &supervisor.agent {
        launchd::stop(agent)?;
    }
    let root = &supervisor.root;
    if supervisor.root_exists {
        stop_detached(root, supervisor.process.as_ref())?;
        let lock = registry::try_lock_supervisor(root)?.with_context(|| {
            format!(
                "a {brand_product} background service of {} is still running (it holds {}); end the `{} {}` process, then rerun",
                root.display(),
                registry::SUPERVISOR_LOCK,
                BRAND.binary_name,
                registry::SERVICE_COMMAND,
                brand_product = BRAND.product_name
            )
        })?;
        locks.push(root.join(registry::SUPERVISOR_LOCK), lock);
    }
    #[cfg(target_os = "linux")]
    if let Some(unit) = &supervisor.unit {
        systemd::delete(unit)?;
    }
    #[cfg(target_os = "macos")]
    if let Some(agent) = &supervisor.agent {
        launchd::delete(agent)?;
    }
    if supervisor.root_exists {
        let state = registry::service_pid_path(root);
        match fs::remove_file(&state) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error).with_context(|| format!("failed to remove {}", state.display()));
            }
            _ => {}
        }
    }
    Ok(Outcome::Done)
}

/// Whether a process image is this program (its executable, or a copy the
/// update or uninstall renamed aside).
fn is_program_image(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| BRAND.is_executable_name(name) || is_program_file(name))
}

/// The detached supervisor confirmed in the plan (`confirmed`: the pid
/// and start time `service.pid` named then; the file is not read again to
/// pick a process). A `service.pid` that now names another process or
/// root is an error. The confirmed pid is stopped only while it still has
/// that start time, this program's image and (Linux) the service command;
/// a pid that is gone or started at another time has exited. A process
/// with the confirmed pid and start time that is not this program's
/// service is an error, never signalled.
pub(crate) fn stop_detached(root: &Path, confirmed: Option<&ProcessId>) -> Result<()> {
    if let Some(record) = registry::read_service_pid(root) {
        let now = ProcessId {
            pid: record.pid,
            started: record.started.clone(),
        };
        if confirmed != Some(&now) || Path::new(&record.root) != root {
            bail!(
                "{} now names pid {} (started {}) of {}, not the background service confirmed in the plan; nothing else was changed, rerun `{} uninstall`",
                registry::service_pid_path(root).display(),
                record.pid,
                record.started,
                record.root,
                BRAND.binary_name
            );
        }
    }
    let Some(confirmed) = confirmed else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        unix::stop(confirmed.pid, &confirmed.started)
    }
    #[cfg(windows)]
    {
        // The handle checked is the handle stopped.
        let Some(process) = crate::windows_background::Process::open(confirmed.pid, true)? else {
            return Ok(());
        };
        if format!("filetime:{}", process.created) != confirmed.started || !process.running() {
            return Ok(());
        }
        if !is_program_image(&process.image()?) {
            bail!(
                "pid {} has the confirmed creation time but is not {}; not stopping it",
                confirmed.pid,
                BRAND.binary_name
            );
        }
        process.stop()
    }
    #[cfg(not(any(unix, windows)))]
    bail!("cannot stop a background service on this platform")
}

#[cfg(unix)]
mod unix {
    use super::*;

    /// The running image of `pid`.
    fn image(pid: u32) -> Option<PathBuf> {
        #[cfg(target_os = "linux")]
        {
            let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
            let text = link.to_str()?;
            Some(PathBuf::from(
                text.strip_suffix(" (deleted)").unwrap_or(text),
            ))
        }
        #[cfg(target_os = "macos")]
        {
            let mut buffer = vec![0_u8; 4096];
            let length = unsafe {
                libc::proc_pidpath(
                    i32::try_from(pid).ok()?,
                    buffer.as_mut_ptr().cast(),
                    buffer.len() as u32,
                )
            };
            if length <= 0 {
                return None;
            }
            buffer.truncate(length as usize);
            use std::os::unix::ffi::OsStringExt;
            Some(PathBuf::from(std::ffi::OsString::from_vec(buffer)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = pid;
            None
        }
    }

    /// Whether `pid` is still the recorded supervisor.
    pub(crate) fn same(pid: u32, started: &str) -> bool {
        registry::process_start(pid).as_deref() == Some(started)
            && image(pid).is_some_and(|image| is_program_image(&image))
            && {
                #[cfg(target_os = "linux")]
                {
                    registry::linux_cmdline_has(pid, registry::SERVICE_COMMAND)
                }
                #[cfg(not(target_os = "linux"))]
                {
                    true
                }
            }
    }

    /// A process signalled through a pidfd (Linux) when the kernel has
    /// them, so a pid reused after the check is never signalled; else by
    /// pid, re-checked right before each signal.
    struct Target {
        pid: libc::pid_t,
        #[cfg(target_os = "linux")]
        pidfd: Option<std::os::fd::OwnedFd>,
    }

    impl Target {
        fn open(pid: u32) -> Result<Self> {
            let pid = libc::pid_t::try_from(pid).context("service pid is out of range")?;
            #[cfg(target_os = "linux")]
            {
                use std::os::fd::FromRawFd;
                let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
                if fd >= 0 {
                    // SAFETY: a new descriptor this process owns.
                    let pidfd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as i32) };
                    return Ok(Self {
                        pid,
                        pidfd: Some(pidfd),
                    });
                }
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ENOSYS) {
                    return Err(error).context("cannot open the background service process");
                }
                println!(
                    "NOTE this kernel has no pidfd; the {} background service (pid {pid}) is signalled by its pid, checked right before",
                    BRAND.product_name
                );
                Ok(Self { pid, pidfd: None })
            }
            #[cfg(not(target_os = "linux"))]
            Ok(Self { pid })
        }

        fn signal(&self, signal: i32) -> std::io::Result<()> {
            #[cfg(target_os = "linux")]
            if let Some(pidfd) = &self.pidfd {
                use std::os::fd::AsRawFd;
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_pidfd_send_signal,
                        pidfd.as_raw_fd(),
                        signal,
                        std::ptr::null::<libc::siginfo_t>(),
                        0,
                    )
                };
                return if result == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                };
            }
            if unsafe { libc::kill(self.pid, signal) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    }

    /// A detached supervisor gets this long after SIGTERM (its own stop
    /// budget is 8 s), then SIGKILL.
    const STOP_WAIT: Duration = Duration::from_secs(10);

    pub(super) fn stop(pid: u32, started: &str) -> Result<()> {
        // "Cannot tell" is not "gone"; gone or started at another time is.
        match registry::process_start_checked(pid) {
            Err(error) => bail!(
                "cannot tell whether the {} background service (pid {pid}) runs: {error}",
                BRAND.product_name
            ),
            Ok(None) => return Ok(()),
            Ok(Some(now)) if now != started => return Ok(()),
            Ok(Some(_)) => {}
        }
        if !same(pid, started) {
            bail!(
                "pid {pid} has the confirmed start time but is not this program's `{} {}`; not stopping it",
                BRAND.binary_name,
                registry::SERVICE_COMMAND
            );
        }
        let target = Target::open(pid)?;
        for (signal, wait) in [
            (libc::SIGTERM, STOP_WAIT),
            (libc::SIGKILL, Duration::from_secs(2)),
        ] {
            // Checked again with the pidfd held: it names this process.
            if !same(pid, started) {
                return Ok(());
            }
            if let Err(error) = target.signal(signal)
                && error.raw_os_error() != Some(libc::ESRCH)
            {
                return Err(error).with_context(|| {
                    format!(
                        "failed to stop the {} background service (pid {pid})",
                        BRAND.product_name
                    )
                });
            }
            let deadline = Instant::now() + wait;
            while Instant::now() < deadline {
                if !same(pid, started) {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        bail!(
            "the {} background service (pid {pid}) did not exit",
            BRAND.product_name
        )
    }
}

#[cfg(all(test, unix))]
pub(crate) use unix::same as same_process;

/// The unit file `ExecStart` argv (for tests on every platform).
#[cfg(test)]
pub(crate) fn unit_file_argv(text: &str) -> Option<Vec<String>> {
    let lines = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("ExecStart="))
        .collect::<Vec<_>>();
    let [line] = lines[..] else {
        return None;
    };
    super::systemd_words(line.trim_start_matches(['-', '@', ':', '+', '!']))
}
