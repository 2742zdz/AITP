//! The confirmed plan, structured (one entry per object the plan changes,
//! with the identity it was confirmed with) and compared with the plan
//! rediscovered under the locks: that one may only shrink. A new object, a
//! larger one (more files, a running service that was stopped) or a changed
//! identity (other content, another process) stops the uninstall before any
//! change.
use super::super::{Action, Plan};
use super::is_root_temporary;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// A path, losslessly: its bytes (Unix) or UTF-16 units (Windows).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct RawPath(#[cfg(unix)] Vec<u8>, #[cfg(not(unix))] Vec<u16>);

impl RawPath {
    pub(crate) fn of(path: &Path) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Self(path.as_os_str().as_bytes().to_vec())
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            Self(path.as_os_str().encode_wide().collect())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self(path.to_string_lossy().encode_utf16().collect())
        }
    }

    pub(crate) fn path(&self) -> PathBuf {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            PathBuf::from(std::ffi::OsStr::from_bytes(&self.0))
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            PathBuf::from(std::ffi::OsString::from_wide(&self.0))
        }
        #[cfg(not(any(unix, windows)))]
        {
            PathBuf::from(String::from_utf16_lossy(&self.0))
        }
    }
}

/// A process as confirmed: its pid and creation time.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct ProcessId {
    pub(crate) pid: u32,
    pub(crate) started: String,
}

/// One object the plan changes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum Entry {
    /// A file rewritten: sha256 of what it holds and of what it becomes.
    EditFile {
        path: RawPath,
        original: String,
        replacement: String,
    },
    /// A file deleted because nothing but the program's values is left in
    /// it: sha256 of what it holds.
    DeleteEditedFile {
        path: RawPath,
        original: String,
    },
    RemoveFile(RawPath),
    RestoreFile {
        from: RawPath,
        to: RawPath,
    },
    RemoveTree(RawPath),
    RemoveEmptyDir(RawPath),
    /// Temporary files of atomic writes in a directory.
    Temporaries(RawPath),
    Registry(RawPath),
    RemoveRoot(RawPath),
    RecordProductDir {
        environment: RawPath,
        product_dir: RawPath,
    },
    /// The supervisor's lifetime lock of a root (its stop is confirmed).
    SupervisorLock(RawPath),
    /// A service-manager definition: its name, the files that define it,
    /// the root it serves and whether it was loaded (running or not).
    Service {
        kind: String,
        name: String,
        files: BTreeSet<RawPath>,
        serves: Option<RawPath>,
        loaded: bool,
    },
    /// A background process (an old worker or the detached supervisor):
    /// the directory whose record names it, and the process.
    Process {
        dir: RawPath,
        process: Option<ProcessId>,
    },
    /// The old services of one environment directory
    /// (`service_migration`).
    OldServices {
        dir: RawPath,
        definitions: BTreeSet<OldService>,
    },
    SystemdReload,
    Nss {
        db: String,
        known: BTreeSet<String>,
    },
    Lease(RawPath),
    RootCa(String),
    UserPath {
        directory: RawPath,
        value: String,
        replacement: String,
    },
}

/// One old service definition as confirmed: what it is, whose it is
/// (`service_migration`'s owner), the files that define it and the
/// process it ran (pid and start time), if any.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) struct OldService {
    pub(crate) what: String,
    pub(crate) owner: String,
    pub(crate) files: BTreeSet<RawPath>,
    pub(crate) process: Option<String>,
}

impl OldService {
    fn of(definition: &crate::service_migration::Definition) -> Self {
        use crate::service_migration::{Kind, ProcessState};
        let files = match &definition.kind {
            Kind::SystemdUnit {
                unit_file,
                wants_link,
                ..
            } => unit_file.iter().chain(wants_link).collect::<Vec<_>>(),
            Kind::LinuxWorker { pid_file, .. } | Kind::WindowsWorker { pid_file, .. } => {
                vec![pid_file]
            }
            Kind::LaunchAgent { plist, .. } => plist.iter().collect(),
        };
        Self {
            what: definition.describe(),
            owner: serde_json::to_string(&definition.owner).unwrap_or_default(),
            files: files.into_iter().map(|path| RawPath::of(path)).collect(),
            process: match &definition.process {
                ProcessState::Running { pid, started } => Some(format!("{pid:?}/{started:?}")),
                _ => None,
            },
        }
    }

    /// The same definition with fewer files, or no longer running.
    fn within(&self, confirmed: &OldService) -> bool {
        self.what == confirmed.what
            && self.owner == confirmed.owner
            && self.files.is_subset(&confirmed.files)
            && (self.process.is_none() || self.process == confirmed.process)
    }
}

impl Entry {
    /// Whether this (rediscovered) entry is `confirmed` or smaller: a
    /// service with fewer files or no longer loaded, a process gone.
    fn within(&self, confirmed: &Entry) -> bool {
        match (self, confirmed) {
            (
                Entry::Service {
                    kind,
                    name,
                    files,
                    serves,
                    loaded,
                },
                Entry::Service {
                    kind: kind0,
                    name: name0,
                    files: files0,
                    serves: serves0,
                    loaded: loaded0,
                },
            ) => {
                kind == kind0
                    && name == name0
                    && serves == serves0
                    && files.is_subset(files0)
                    && (!loaded || *loaded0)
            }
            (Entry::Process { dir, process: None }, Entry::Process { dir: dir0, .. }) => {
                dir == dir0
            }
            (
                Entry::OldServices { dir, definitions },
                Entry::OldServices {
                    dir: dir0,
                    definitions: definitions0,
                },
            ) => {
                dir == dir0
                    && definitions
                        .iter()
                        .all(|old| definitions0.iter().any(|known| old.within(known)))
            }
            _ => self == confirmed,
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The entries of a plan.
pub(crate) fn entries(plan: &Plan) -> Vec<Entry> {
    plan.items
        .iter()
        .flat_map(|item| entries_of(&item.action))
        .collect()
}

fn entries_of(action: &Action) -> Vec<Entry> {
    let raw = |path: &Path| RawPath::of(path);
    vec![match action {
        Action::None => return Vec::new(),
        Action::Edit {
            path,
            original,
            replacement: Some(replacement),
            ..
        } => Entry::EditFile {
            path: raw(path),
            original: digest(original),
            replacement: digest(replacement),
        },
        Action::Edit {
            path,
            original,
            replacement: None,
            ..
        } => Entry::DeleteEditedFile {
            path: raw(path),
            original: digest(original),
        },
        Action::RemoveFile(file)
            if file
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(is_root_temporary) =>
        {
            Entry::Temporaries(raw(file.parent().unwrap_or(file)))
        }
        Action::RemoveFile(file)
        | Action::RemoveFileAfter { path: file, .. }
        | Action::RemoveRootLock(file)
        | Action::RemoveIntent(file) => Entry::RemoveFile(raw(file)),
        Action::RestoreFile { from, to, .. } => Entry::RestoreFile {
            from: raw(from),
            to: raw(to),
        },
        Action::RemoveTree(dir) | Action::RemoveTreeAfter { path: dir, .. } => {
            Entry::RemoveTree(raw(dir))
        }
        Action::RemoveEmptyDir(dir) => Entry::RemoveEmptyDir(raw(dir)),
        Action::RemoveRoot(dir) => Entry::RemoveRoot(raw(dir)),
        Action::RemoveRegistry(root) => Entry::Registry(raw(root)),
        Action::RemoveTemporaries(dir) => Entry::Temporaries(raw(dir)),
        Action::RecordProductDir {
            environment,
            product_dir,
            ..
        } => Entry::RecordProductDir {
            environment: raw(environment),
            product_dir: raw(product_dir),
        },
        Action::StopSupervisor(supervisor) => return supervisor.entries(),
        Action::StopOldServices(services) => Entry::OldServices {
            dir: raw(&services.dir),
            definitions: services.definitions.iter().map(OldService::of).collect(),
        },
        #[cfg(not(target_os = "linux"))]
        Action::ReloadOldUnits => Entry::SystemdReload,
        // Changes nothing.
        Action::CheckListens(_) => return Vec::new(),
        #[cfg(target_os = "linux")]
        Action::StopBackground { dir, .. } => Entry::Process {
            dir: raw(dir),
            process: crate::linux_background_state_at(dir)
                .ok()
                .flatten()
                .map(|state| ProcessId {
                    pid: state.pid,
                    started: format!("ticks:{}", state.start_time_ticks),
                }),
        },
        #[cfg(windows)]
        Action::StopBackground {
            dir,
            isolated,
            executables,
        } => Entry::Process {
            dir: raw(dir),
            process: crate::windows_background_process_at(dir, *isolated, false, executables)
                .ok()
                .flatten()
                .map(|process| ProcessId {
                    pid: process.pid,
                    started: format!("filetime:{}", process.created),
                }),
        },
        #[cfg(target_os = "linux")]
        Action::SystemdUnit {
            name,
            files,
            loaded,
        } => Entry::Service {
            kind: "systemd".into(),
            name: name.clone(),
            files: files.iter().map(|path| raw(path)).collect(),
            serves: None,
            loaded: *loaded,
        },
        #[cfg(target_os = "linux")]
        Action::SystemdReload | Action::ReloadOldUnits => Entry::SystemdReload,
        #[cfg(target_os = "linux")]
        Action::Nss { db, known } => Entry::Nss {
            db: db.clone(),
            known: known.clone(),
        },
        #[cfg(target_os = "macos")]
        Action::Launchd { target, plist } => Entry::Service {
            kind: "launchd".into(),
            name: target.clone(),
            files: std::iter::once(raw(plist)).collect(),
            serves: None,
            loaded: true,
        },
        #[cfg(windows)]
        Action::Lease(file) => Entry::Lease(raw(file)),
        #[cfg(windows)]
        Action::RootCa(thumbprint) => Entry::RootCa(thumbprint.clone()),
        #[cfg(windows)]
        Action::UserPath {
            directory,
            value,
            replacement,
            ..
        } => Entry::UserPath {
            directory: raw(directory),
            value: digest(value.as_bytes()),
            replacement: digest(replacement.as_bytes()),
        },
    }]
}

/// Fails when `again` (discovered under the locks) changes anything the
/// confirmed plan did not show, or more of it.
pub(crate) fn compare(confirmed: &[Entry], again: &Plan) -> Result<()> {
    let unplanned = entries(again)
        .into_iter()
        .filter(|entry| !confirmed.iter().any(|known| entry.within(known)))
        .map(|entry| describe(&entry))
        .collect::<BTreeSet<_>>();
    if !unplanned.is_empty() {
        bail!(
            "something changed since the plan was confirmed; it would now also change:\n  - {}\nNothing was removed. Rerun `{} uninstall` and confirm the new plan.",
            unplanned.into_iter().collect::<Vec<_>>().join("\n  - "),
            crate::brand::BRAND.binary_name
        );
    }
    Ok(())
}

fn describe(entry: &Entry) -> String {
    let show = |path: &RawPath| path.path().display().to_string();
    match entry {
        Entry::EditFile { path, .. } => format!("edit {} (its content changed)", show(path)),
        Entry::DeleteEditedFile { path, .. } => {
            format!("delete {} (its content changed)", show(path))
        }
        Entry::RemoveFile(path) | Entry::Registry(path) => format!("remove {}", show(path)),
        Entry::RestoreFile { from, to } => {
            format!("restore {} from {}", show(to), show(from))
        }
        Entry::RemoveTree(path) => format!("remove directory {}", show(path)),
        Entry::RemoveEmptyDir(path) | Entry::RemoveRoot(path) => {
            format!("remove directory {} if empty", show(path))
        }
        Entry::Temporaries(path) => format!("remove temporary files in {}", show(path)),
        Entry::RecordProductDir { environment, .. } => {
            format!("record the project directory of {}", show(environment))
        }
        Entry::SupervisorLock(root) => format!("stop the background service of {}", show(root)),
        Entry::Service {
            kind,
            name,
            files,
            loaded,
            ..
        } => format!(
            "{kind} service {name}{} ({})",
            if *loaded { ", loaded" } else { "" },
            files.iter().map(show).collect::<Vec<_>>().join(", ")
        ),
        Entry::Process { dir, process } => match process {
            Some(process) => format!(
                "stop process {} (started {}) of {}",
                process.pid,
                process.started,
                show(dir)
            ),
            None => format!("stop the background process of {}", show(dir)),
        },
        Entry::OldServices { dir, definitions } => format!(
            "stop and delete the old background service of {}: {}",
            show(dir),
            definitions
                .iter()
                .map(|old| old.what.clone())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Entry::SystemdReload => "reload the systemd user manager".into(),
        Entry::Nss { db, .. } => format!("certificates in {db}"),
        Entry::Lease(path) => format!("restore {}", show(path)),
        Entry::RootCa(thumbprint) => format!("remove root certificate {thumbprint}"),
        Entry::UserPath { directory, .. } => format!("user PATH entry {}", show(directory)),
    }
}

#[cfg(test)]
pub(crate) fn within_for_tests(entry: &Entry, confirmed: &Entry) -> bool {
    entry.within(confirmed)
}
