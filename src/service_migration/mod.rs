//! Old per-environment services, for the move to the single service
//! (design rev 6.1 §3 steps 1-4, rev 6.2 §10; removed in 0.4 together with
//! the old layout).
//!
//! The steps *find*, *stop and delete* the services 0.2.x left behind,
//! record which environments were running, and check afterwards that every
//! configured listen address is free; [`migrate`] puts them together under
//! the locks, writes the registry and starts the supervisor (`aitp
//! migrate`, `--stop-for-update`, `__check-replaced`).
//!
//! The shapes it reads are documented in `docs/legacy-0.2.1-shapes.md`:
//! - Linux: systemd user units `<prefix>[-<24hex>].service` and the
//!   detached worker's `<env>/<pid file>` (`schema_version` 1);
//! - macOS: LaunchAgents `<label>[-<24hex>]` and their plists;
//! - Windows: the worker's v2 state `<env>/<pid file>`, plus a scan of the
//!   processes running the installed program ([`scan_installed`]).
//!
//! "Absent" and "could not tell" are kept apart (rev 6.1 §2 S1): only a
//! file that does not exist, a manager that says "not loaded" and a
//! process confirmed gone count as absent or stopped; every other failure is
//! an explicit error state that blocks the migration ([`Discovery::blockers`]).
//!
//! One judgment per definition ([`judge`]) is shared by discovery and by
//! the stop and delete steps: those judge the definition again from the
//! current manager answer and files and refuse when its owner changed.
//!
//! Every operating-system call goes through [`Host`], so the decisions for
//! all three platforms are tested on any platform with a fake host.

mod discover;
mod intent;
mod judge;
mod launchd;
mod linux_worker;
pub(crate) mod migrate;
mod pause;
mod ports;
pub(crate) mod probe;
mod stop;
mod systemd;
#[cfg(windows)]
mod win32;
mod windows;

#[cfg(test)]
mod tests;

// The interface `aitp migrate` and `--stop-for-update` build on; some of it
// is only exercised by tests until then.
#[allow(unused_imports)]
pub(crate) use discover::discover;
#[allow(unused_imports)]
pub(crate) use intent::{INTENT_FILENAME, read_intent, record_intent};
#[allow(unused_imports)]
pub(crate) use ports::{PortCheck, PortOutcome, check_listens};
#[allow(unused_imports)]
pub(crate) use stop::{
    EnvironmentStop, StepOutcome, finish_removals, remove_definition, stop_definition,
    stop_environment,
};
#[allow(unused_imports)]
pub(crate) use windows::{OccupantRole, scan_installed};

use serde::Serialize;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// The verdict on one environment (design spec §2.1), as
/// [`identity_check`] reads it from `EnvIdentity::verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub(crate) enum EnvVerdict {
    Confirmed,
    Missing,
    Unusable(String),
    /// The recorded product directory hashes to another name.
    Mismatch,
}

/// `verify(root, id)`: the environment identity check.
pub(crate) type IdentityCheck<'a> = &'a dyn Fn(&Path, &str) -> EnvVerdict;

/// The identity check of the single service (`EnvIdentity::verify`, spec
/// §2.1) for the user whose home is `home`: an id that is not an
/// environment name is unusable, never a default.
pub(crate) fn identity_check(home: &Path) -> impl Fn(&Path, &str) -> EnvVerdict + '_ {
    move |root: &Path, id: &str| {
        let Some(env) = crate::env_identity::EnvId::parse(id) else {
            return EnvVerdict::Unusable(format!("{id} is not an environment name"));
        };
        match crate::env_identity::EnvIdentity::verify(root, home, env).verified {
            crate::env_identity::Verified::Confirmed => EnvVerdict::Confirmed,
            crate::env_identity::Verified::Missing => EnvVerdict::Missing,
            crate::env_identity::Verified::Unusable(reason) => EnvVerdict::Unusable(reason),
            crate::env_identity::Verified::Mismatch => EnvVerdict::Mismatch,
        }
    }
}

/// The judgment by directory only, for `aitp uninstall`, which removes the
/// whole root anyway: the default environment is confirmed when
/// `<root>/<config file>` is a file, a named one when
/// `<root>/environments/<id>` is a real directory. `migrate` uses
/// [`identity_check`] instead.
pub(crate) fn directory_verdict(root: &Path, id: &str) -> EnvVerdict {
    use std::io::ErrorKind;
    if id == DEFAULT_ID {
        return match std::fs::symlink_metadata(root.join(crate::CONFIG_FILENAME.get())) {
            Ok(meta) if meta.file_type().is_file() => EnvVerdict::Confirmed,
            Ok(_) => EnvVerdict::Unusable("the configuration is not a regular file".into()),
            Err(error) if error.kind() == ErrorKind::NotFound => EnvVerdict::Missing,
            Err(error) => {
                EnvVerdict::Unusable(format!("cannot inspect the configuration: {error}"))
            }
        };
    }
    if crate::environment_scope::environment_product(id).is_none() {
        return EnvVerdict::Unusable(format!("{id} is not an environment name"));
    }
    match std::fs::symlink_metadata(root.join(ENVIRONMENTS_DIR).join(id)) {
        Ok(meta) if meta.file_type().is_dir() => EnvVerdict::Confirmed,
        Ok(meta) if meta.file_type().is_symlink() => {
            EnvVerdict::Unusable("the environment directory is a symbolic link".into())
        }
        Ok(_) => EnvVerdict::Unusable("the environment path is not a directory".into()),
        Err(error) if error.kind() == ErrorKind::NotFound => EnvVerdict::Missing,
        Err(error) => EnvVerdict::Unusable(format!("cannot inspect the environment: {error}")),
    }
}

pub(crate) const DEFAULT_ID: &str = "default";
pub(crate) const ENVIRONMENTS_DIR: &str = "environments";

/// The environment id of a directory of `root` (`default` for the root,
/// the directory name under `environments/`), if it is one.
pub(crate) fn id_of_dir(root: &Path, dir: &Path) -> Option<String> {
    if dir == root {
        return Some(DEFAULT_ID.to_string());
    }
    let name = dir.file_name()?.to_str()?;
    (dir.parent() == Some(root.join(ENVIRONMENTS_DIR).as_path())
        && crate::environment_scope::environment_product(name).is_some())
    .then(|| name.to_string())
}

/// What one discovery saw (rev 6.1 §3 step 1).
#[derive(Debug, Serialize)]
pub(crate) struct Discovery {
    pub(crate) root: PathBuf,
    /// The default environment (when it has a configuration or a Desktop
    /// receipt) and every `environments/<name>` this program could have
    /// created.
    pub(crate) environments: Vec<Environment>,
    pub(crate) definitions: Vec<Definition>,
    /// Failures that are not tied to one definition (a directory that
    /// cannot be listed, a service manager that does not answer): each one
    /// blocks.
    pub(crate) errors: Vec<String>,
    /// What was seen and deliberately left alone (not blocking).
    pub(crate) notes: Vec<String>,
}

#[derive(Debug, Serialize)]
pub(crate) struct Environment {
    pub(crate) id: String,
    pub(crate) dir: PathBuf,
    pub(crate) verdict: EnvVerdict,
    pub(crate) listens: Listens,
}

/// The listen addresses an environment's old service binds: the main one
/// from `config.json` and the Claude Desktop one from a valid
/// `desktop/claude/state/proxy.json` (0.2.1 `read_endpoint` rules).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum Listens {
    /// Neither a configuration nor a valid Desktop receipt.
    NotConfigured,
    Configured {
        main: Option<SocketAddr>,
        desktop: Option<SocketAddr>,
    },
    Error {
        reason: String,
    },
}

/// One old service definition and what is known about it.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct Definition {
    pub(crate) kind: Kind,
    pub(crate) manager: Manager,
    pub(crate) process: ProcessState,
    pub(crate) owner: Owner,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum Kind {
    /// A systemd user unit; `unit_file`: the unit file (a regular file),
    /// `wants_link`: its `default.target.wants` link (pointing at that
    /// file), each when it existed and was verified at discovery. Nothing
    /// else is ever deleted for it.
    SystemdUnit {
        name: String,
        unit_file: Option<PathBuf>,
        wants_link: Option<PathBuf>,
    },
    /// The Linux detached worker's state file.
    LinuxWorker { dir: PathBuf, pid_file: PathBuf },
    /// A LaunchAgent; `plist` when the file existed at discovery.
    LaunchAgent {
        label: String,
        target: String,
        plist: Option<PathBuf>,
    },
    /// The Windows worker's state file.
    WindowsWorker { dir: PathBuf, pid_file: PathBuf },
}

/// What the service manager says about a definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", content = "reason", rename_all = "snake_case")]
pub(crate) enum Manager {
    Loaded,
    /// The manager reports it does not know the definition.
    NotLoaded,
    /// A worker without a service manager (its state file is the record).
    Unmanaged,
    QueryFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum ProcessState {
    Running {
        pid: Option<u32>,
        /// Linux start ticks / Windows creation time of a recorded worker:
        /// with the pid, what a stop re-checks before signalling.
        #[serde(skip_serializing_if = "Option::is_none")]
        started: Option<u64>,
    },
    /// Confirmed not running (not loaded, inactive, the recorded process is
    /// gone or is another process now).
    Stopped,
    Unknown {
        reason: String,
    },
}

/// Whose definition it is (spec §3.3, rev 6.1 B4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum Owner {
    /// Serves a confirmed environment of this root.
    Environment {
        id: String,
    },
    /// Names a directory of this root that no longer is an environment:
    /// stop and delete, never register.
    Orphan {
        dir: PathBuf,
    },
    /// Serves a directory outside this root: never touched.
    Foreign {
        dir: PathBuf,
    },
    Unknown {
        reason: String,
    },
}

impl Definition {
    pub(crate) fn running(&self) -> bool {
        matches!(self.process, ProcessState::Running { .. })
    }

    /// Ours to stop and delete.
    pub(crate) fn owned(&self) -> bool {
        matches!(self.owner, Owner::Environment { .. } | Owner::Orphan { .. })
    }

    /// The environment directory this definition serves (owned ones): what
    /// a caller restores with `<old program> --instance-dir <dir> start`
    /// after a failed `--stop-for-update`, and what it reports as
    /// `stopped: <dir>` ([`EnvironmentStop::stopped`]).
    pub(crate) fn environment_dir(&self, root: &Path) -> Option<PathBuf> {
        match (&self.kind, &self.owner) {
            (Kind::LinuxWorker { dir, .. } | Kind::WindowsWorker { dir, .. }, _) => {
                Some(dir.clone())
            }
            (_, Owner::Environment { id }) if id == DEFAULT_ID => Some(root.to_path_buf()),
            (_, Owner::Environment { id }) => Some(root.join(ENVIRONMENTS_DIR).join(id)),
            (_, Owner::Orphan { dir }) => Some(dir.clone()),
            _ => None,
        }
    }

    /// The service name or file a person recognizes.
    pub(crate) fn describe(&self) -> String {
        match &self.kind {
            Kind::SystemdUnit { name, .. } => format!("systemd user unit {name}"),
            Kind::LinuxWorker { pid_file, .. } | Kind::WindowsWorker { pid_file, .. } => {
                format!("background proxy recorded in {}", pid_file.display())
            }
            Kind::LaunchAgent { label, .. } => format!("LaunchAgent {label}"),
        }
    }

    /// The service name this definition has (units and agents), used to
    /// find another root's service under one of this root's names.
    fn service_name(&self) -> Option<&str> {
        match &self.kind {
            Kind::SystemdUnit { name, .. } => Some(name),
            Kind::LaunchAgent { label, .. } => Some(label),
            _ => None,
        }
    }
}

impl Discovery {
    /// Environment ids whose old service is running now (the intent of
    /// step 2). Orphans are stopped but never registered.
    pub(crate) fn running_ids(&self) -> std::collections::BTreeSet<String> {
        self.definitions
            .iter()
            .filter(|definition| definition.running())
            .filter_map(|definition| match &definition.owner {
                Owner::Environment { id } => Some(id.clone()),
                _ => None,
            })
            .collect()
    }

    /// Owned definitions grouped by the environment directory they serve,
    /// for [`stop_environment`] (one L4′ hold per environment).
    pub(crate) fn owned_by_environment(&self) -> Vec<(PathBuf, Vec<Definition>)> {
        let mut groups: Vec<(PathBuf, Vec<Definition>)> = Vec::new();
        for definition in self.definitions.iter().filter(|d| d.owned()) {
            let Some(dir) = definition.environment_dir(&self.root) else {
                continue;
            };
            match groups.iter_mut().find(|(known, _)| *known == dir) {
                Some((_, list)) => list.push(definition.clone()),
                None => groups.push((dir, vec![definition.clone()])),
            }
        }
        groups
    }

    /// Reasons this discovery cannot be acted on: nothing may be changed
    /// while any is present (rev 6.1 §3 step 1, S1).
    pub(crate) fn blockers(&self) -> Vec<String> {
        let mut blockers = self.errors.clone();
        let own_names = self.own_service_names();
        for definition in &self.definitions {
            let what = definition.describe();
            if let Manager::QueryFailed(reason) = &definition.manager {
                blockers.push(format!(
                    "{what}: cannot query the service manager: {reason}"
                ));
            }
            if let ProcessState::Unknown { reason } = &definition.process {
                blockers.push(format!("{what}: cannot tell whether it runs: {reason}"));
            }
            match &definition.owner {
                Owner::Unknown { reason } => {
                    blockers.push(format!(
                        "{what}: cannot tell which environment it serves: {reason}"
                    ));
                }
                Owner::Foreign { dir }
                    if definition
                        .service_name()
                        .is_some_and(|name| own_names.iter().any(|own| own == name)) =>
                {
                    blockers.push(format!(
                        "{what} serves {} (another {brand_home} root) under a name of this root; stop it with that root ({brand_home}={} {brand_binary} stop) or use that root",
                        dir.display(),
                        dir.display(),
                        brand_home = crate::BRAND.env.home,
                        brand_binary = crate::BRAND.binary_name,
                    ));
                }
                _ => {}
            }
        }
        for environment in &self.environments {
            if let Listens::Error { reason } = &environment.listens {
                blockers.push(format!(
                    "environment {}: cannot read its listen address: {reason}",
                    environment.id
                ));
            }
        }
        blockers
    }

    /// The unit names / labels this root's environments use.
    fn own_service_names(&self) -> Vec<String> {
        self.environments
            .iter()
            .filter(|environment| environment.verdict != EnvVerdict::Missing)
            .flat_map(|environment| {
                let suffix =
                    crate::environment_scope::service_suffix_for(&self.root, &environment.dir);
                [
                    format!(
                        "{}{suffix}.service",
                        crate::BRAND.service.systemd_unit_prefix
                    ),
                    format!("{}{suffix}", crate::BRAND.service.launchd_label),
                ]
            })
            .collect()
    }
}

/// The platform whose service shapes [`discover`] reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Platform {
    Linux,
    MacOs,
    Windows,
    Other,
}

/// Whether a systemd user manager can be asked (rev 6.1 S1: a failed
/// query is not "no systemd").
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum SystemdAvailability {
    Available,
    /// The machine was not booted with systemd (no `/run/systemd/system`),
    /// or the service manager is switched off for this run.
    UnavailableByPlatform,
    /// systemd runs, but the user manager did not answer.
    QueryFailed(String),
}

/// `/proc` facts of a Linux process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxProcess {
    /// The thread-group leader is a zombie (`Z`/`X` in `/proc/<pid>/stat`).
    /// Alone this does not mean the process is gone: when the main thread
    /// exits first, the others keep running (and keep its sockets) while the
    /// leader already reads `Z`.
    pub(crate) zombie: bool,
    /// Entries of `/proc/<pid>/task`: more than one means threads still run.
    pub(crate) threads: usize,
    pub(crate) start_ticks: u64,
    /// The exact argument `__run-background-proxy` is on its command line
    /// (false for an empty command line).
    pub(crate) worker_marker: bool,
}

/// What a signal to a recorded Linux worker did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum Signalled {
    /// Sent through a pidfd opened for the process whose start time was
    /// checked after opening it.
    Sent,
    /// The kernel has no pidfd (before 5.3): sent with kill(2) after the
    /// start-time check, which leaves a tiny reuse window.
    SentWithoutPidfd,
    /// No process with that pid and start time.
    Gone,
}

/// A Windows process opened by pid with the strict rules of the migration:
/// only "no such pid", "exited" and "created at another time" count as gone;
/// denied access and failed queries are errors.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WindowsProcess {
    /// No process has that pid.
    Gone,
    Present {
        created: u64,
        running: bool,
        /// Opened with query rights only (runs elevated or as another
        /// user): it can be compared, not stopped.
        restricted: bool,
    },
}

/// One process of the Windows scan: its current image path
/// (`QueryFullProcessImageNameW`, which follows a rename), that path
/// resolved on disk (long names, no `..`, no verbatim prefix) when Windows
/// resolves it, and its command line; `None` where Windows refuses them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProcessRow {
    pub(crate) pid: u32,
    pub(crate) executable: Option<String>,
    pub(crate) resolved: Option<String>,
    pub(crate) command_line: Option<String>,
}

/// Every operating-system call of this module. [`RealHost`] is the
/// machine; tests use a fake. Methods of another platform return an error.
pub(crate) trait Host {
    fn platform(&self) -> Platform;

    // systemd --user (Linux)
    fn systemd_unit_dir(&self) -> anyhow::Result<PathBuf>;
    fn systemd_availability(&self) -> SystemdAvailability;
    /// `systemctl --user show <unit> -p …` as `Key=Value` text.
    fn systemd_show(&self, unit: &str) -> anyhow::Result<String>;
    fn systemd_disable_now(&self, unit: &str) -> anyhow::Result<()>;
    fn systemd_daemon_reload(&self) -> anyhow::Result<()>;

    // Linux processes
    fn linux_process(&self, pid: u32) -> anyhow::Result<Option<LinuxProcess>>;
    /// Sends `signal` to `pid` only if it still has start time
    /// `start_ticks` (through a pidfd where the kernel has one).
    fn linux_signal(
        &self,
        pid: u32,
        start_ticks: u64,
        signal: LinuxSignal,
    ) -> anyhow::Result<Signalled>;

    // launchd (macOS)
    fn launchd_domain(&self) -> anyhow::Result<String>;
    fn launch_agents_dir(&self) -> anyhow::Result<PathBuf>;
    /// `launchctl print <target>`: `Ok(Some(text))` loaded, `Ok(None)` the
    /// manager reports it does not know the target (exit 113 only).
    fn launchctl_print(&self, target: &str) -> anyhow::Result<Option<String>>;
    fn launchctl_bootout(&self, target: &str) -> anyhow::Result<()>;

    // Windows processes
    fn windows_process(&self, pid: u32) -> anyhow::Result<WindowsProcess>;
    /// Terminates `pid` if it is still the process created at `created`
    /// and waits for it to exit.
    fn windows_stop(&self, pid: u32, created: u64) -> anyhow::Result<()>;
    /// Every process whose image name is the program's (including the
    /// renamed-aside copies the setup script leaves), with its current
    /// image path.
    fn windows_program_processes(&self) -> anyhow::Result<Vec<ProcessRow>>;

    /// Waits between checks of a stop in progress.
    fn sleep(&self, duration: std::time::Duration);
    fn now(&self) -> std::time::Instant;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LinuxSignal {
    Term,
    Kill,
}

mod real;
pub(crate) use real::RealHost;
