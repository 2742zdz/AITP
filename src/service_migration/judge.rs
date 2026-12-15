//! One judgment per old definition, from what the service manager reports
//! now and what the files on disk say now. Discovery uses it to find the
//! definitions; the stop and delete steps use it again right before acting
//! and refuse when the owner changed in between.
//!
//! Ownership has two sources that must agree (rev 6.1 B4.2, spec §3.3):
//! what the manager runs (systemd `ExecStart`/`Environment`/`FragmentPath`,
//! `launchctl print` arguments/environment) and what the definition file
//! says (strict parse of the unit file or plist). A conflict is a blocker.

use super::{
    DEFAULT_ID, Definition, ENVIRONMENTS_DIR, EnvVerdict, Host, IdentityCheck, Kind, Manager,
    Owner, ProcessState, SystemdAvailability, WindowsProcess, id_of_dir, launchd, linux_worker,
    systemd, windows,
};
use crate::brand::BRAND;
use crate::environment_scope;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

/// What a judgment needs: the root, the machine, the identity check.
#[derive(Clone, Copy)]
pub(crate) struct Context<'a> {
    pub(crate) root: &'a Path,
    pub(crate) host: &'a dyn Host,
    pub(crate) verify: IdentityCheck<'a>,
}

pub(crate) fn verdict_text(verdict: &EnvVerdict) -> String {
    match verdict {
        EnvVerdict::Confirmed => "confirmed".into(),
        EnvVerdict::Missing => "no environment record".into(),
        EnvVerdict::Unusable(reason) => reason.clone(),
        EnvVerdict::Mismatch => "its record names another product directory".into(),
    }
}

/// `path` with `.` dropped and `..` applied, without touching the disk.
pub(crate) fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Owner of a definition found inside directory `dir` of this root (a
/// worker's state file): decided by the environment's verdict.
fn owner_by_location(cx: Context, dir: &Path) -> Owner {
    let Some(id) = id_of_dir(cx.root, dir) else {
        return Owner::Unknown {
            reason: format!("{} is not an environment directory", dir.display()),
        };
    };
    match (cx.verify)(cx.root, &id) {
        EnvVerdict::Confirmed => Owner::Environment { id },
        // The root without a configuration is no environment any more.
        EnvVerdict::Missing if id == DEFAULT_ID => Owner::Orphan {
            dir: dir.to_path_buf(),
        },
        other => Owner::Unknown {
            reason: format!(
                "environment {id} is not confirmed ({})",
                verdict_text(&other)
            ),
        },
    }
}

/// Owner of a unit or agent by the directory it serves (`served`, as its
/// definition or the manager spells it) and its service `name`, which must
/// be the name 0.2.x derives from the **normalized** environment directory
/// (rev 6.2 §10). The directory as written and as resolved must name the
/// same place, else the owner is unknown (rev 6.1 S5).
pub(crate) fn owner_by_served_dir(
    cx: Context,
    served: &str,
    name: &str,
    base: &str,
    extension: &str,
) -> Owner {
    let raw = PathBuf::from(served);
    if served.is_empty() || !raw.is_absolute() {
        return Owner::Unknown {
            reason: format!("it serves a directory that is not absolute ({served:?})"),
        };
    }
    let normalized = match environment_scope::normalize(&raw) {
        Ok(path) => path,
        Err(error) => {
            return Owner::Unknown {
                reason: format!("cannot resolve the directory it serves ({served}): {error:#}"),
            };
        }
    };
    let id = match (id_of_dir(cx.root, &raw), id_of_dir(cx.root, &normalized)) {
        (None, None) => return Owner::Foreign { dir: raw },
        (Some(written), Some(resolved)) if written == resolved => written,
        _ => {
            return Owner::Unknown {
                reason: format!(
                    "{served} and its resolved form {} name different places",
                    normalized.display()
                ),
            };
        }
    };
    let dir = if id == DEFAULT_ID {
        cx.root.to_path_buf()
    } else {
        cx.root.join(ENVIRONMENTS_DIR).join(&id)
    };
    let expected = format!(
        "{base}{}{extension}",
        environment_scope::service_suffix_for(cx.root, &dir)
    );
    if expected != name {
        return Owner::Unknown {
            reason: format!("its name is not {expected}, the name of the directory it serves"),
        };
    }
    if id != DEFAULT_ID
        && fs::symlink_metadata(&dir).is_err_and(|error| error.kind() == ErrorKind::NotFound)
    {
        return Owner::Orphan { dir };
    }
    match (cx.verify)(cx.root, &id) {
        EnvVerdict::Confirmed => Owner::Environment { id },
        EnvVerdict::Missing if id == DEFAULT_ID => Owner::Orphan { dir },
        other => Owner::Unknown {
            reason: format!(
                "environment {id} is not confirmed ({})",
                verdict_text(&other)
            ),
        },
    }
}

/// Owner problems (manager vs. disk, foreign links) turn any owner into
/// an unknown one.
fn with_problems(owner: Owner, problems: Vec<String>) -> Owner {
    if problems.is_empty() {
        return owner;
    }
    let mut reasons = problems;
    if let Owner::Unknown { reason } = owner {
        reasons.insert(0, reason);
    }
    Owner::Unknown {
        reason: reasons.join("; "),
    }
}

/// A state file read without following links: `Ok(None)` only when it
/// does not exist; a link, a directory or an unreadable file is an error.
pub(crate) fn read_state_file(path: &Path) -> Result<Option<String>, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_file() => {
            Err(format!("{} is not a regular file", path.display()))
        }
        Ok(_) => fs::read_to_string(path)
            .map(Some)
            .map_err(|error| format!("cannot read {}: {error}", path.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("cannot inspect {}: {error}", path.display())),
    }
}

/// The recorded directory is this one: an absolute path, either the text
/// 0.2.x wrote (`app_config_dir().display()`) or the same directory once
/// resolved. 0.2.x accepted a record without a directory only for the
/// default environment.
pub(crate) fn instance_is(instance: Option<&str>, dir: &Path, root: &Path) -> bool {
    match instance {
        Some(text) => {
            Path::new(text).is_absolute()
                && (text == dir.display().to_string()
                    || environment_scope::normalize(Path::new(text)).is_ok_and(|path| path == dir))
        }
        None => dir == root,
    }
}

/// A file 0.2.x wrote at `path`: `Ok(None)` absent, `Ok(Some(text))` a
/// regular file, `Err` anything else.
fn read_definition_file(path: &Path) -> Result<Option<String>, String> {
    read_state_file(path)
}

// ------------------------------------------------------------ workers

pub(crate) fn linux_worker(cx: Context, dir: &Path) -> Option<Definition> {
    let pid_file = dir.join(BRAND.service.pid_filename);
    let kind = Kind::LinuxWorker {
        dir: dir.to_path_buf(),
        pid_file: pid_file.clone(),
    };
    let mut owner = owner_by_location(cx, dir);
    let process = match read_state_file(&pid_file) {
        Ok(None) => return None,
        Err(reason) => ProcessState::Unknown { reason },
        Ok(Some(raw)) => match linux_worker::parse_state(&raw) {
            Err(error) => ProcessState::Unknown {
                reason: format!("cannot parse {}: {error:#}", pid_file.display()),
            },
            Ok(state) => match cx.host.linux_process(state.pid) {
                Err(error) => ProcessState::Unknown {
                    reason: format!("cannot inspect pid {}: {error:#}", state.pid),
                },
                Ok(process) => match linux_worker::identity(&state, process.as_ref()) {
                    linux_worker::Identity::GoneOrReused => ProcessState::Stopped,
                    linux_worker::Identity::Unknown(reason) => ProcessState::Unknown { reason },
                    linux_worker::Identity::VerifiedWorker => {
                        if !instance_is(state.instance.as_deref(), dir, cx.root) {
                            owner = Owner::Unknown {
                                reason: format!(
                                    "the running worker (pid {}) was recorded for {}",
                                    state.pid,
                                    state.instance.as_deref().unwrap_or("no directory")
                                ),
                            };
                        }
                        ProcessState::Running {
                            pid: Some(state.pid),
                            started: Some(state.start_time_ticks),
                        }
                    }
                },
            },
        },
    };
    Some(Definition {
        kind,
        manager: Manager::Unmanaged,
        process,
        owner,
    })
}

pub(crate) fn windows_worker(cx: Context, dir: &Path) -> Option<Definition> {
    let pid_file = dir.join(BRAND.service.pid_filename);
    let kind = Kind::WindowsWorker {
        dir: dir.to_path_buf(),
        pid_file: pid_file.clone(),
    };
    let mut owner = owner_by_location(cx, dir);
    let process = match read_state_file(&pid_file) {
        Ok(None) => return None,
        Err(reason) => ProcessState::Unknown { reason },
        Ok(Some(raw)) => match windows::parse_state(&raw) {
            Err(error) => ProcessState::Unknown {
                reason: format!("cannot parse {}: {error:#}", pid_file.display()),
            },
            Ok(windows::State::V2 {
                pid,
                created,
                instance,
            }) => {
                // The recorded directory is checked whether or not the
                // process still runs (rev 6.1 S9).
                if !instance_is(Some(&instance), dir, cx.root) {
                    owner = Owner::Unknown {
                        reason: format!("{} records the worker of {instance}", pid_file.display()),
                    };
                }
                match cx.host.windows_process(pid) {
                    Err(error) => ProcessState::Unknown {
                        reason: format!("cannot inspect pid {pid}: {error:#}"),
                    },
                    Ok(WindowsProcess::Present {
                        created: actual,
                        running: true,
                        ..
                    }) if actual == created => ProcessState::Running {
                        pid: Some(pid),
                        started: Some(created),
                    },
                    Ok(_) => ProcessState::Stopped,
                }
            }
            Ok(windows::State::Bare(pid)) => match cx.host.windows_process(pid) {
                Err(error) => ProcessState::Unknown {
                    reason: format!("cannot inspect pid {pid}: {error:#}"),
                },
                Ok(WindowsProcess::Present { running: true, .. }) => ProcessState::Unknown {
                    reason: format!(
                        "{} holds only a pid ({pid}), which cannot prove the process is a worker of this environment",
                        pid_file.display()
                    ),
                },
                Ok(_) => ProcessState::Stopped,
            },
        },
    };
    Some(Definition {
        kind,
        manager: Manager::Unmanaged,
        process,
        owner,
    })
}

// ------------------------------------------------------------ systemd

/// The unit `name`: the files in `unit_dir` (the unit file itself and its
/// `default.target.wants` link) and, when the user manager answers, what it
/// has loaded. `None`: nothing of it exists anywhere.
pub(crate) fn systemd_unit(
    cx: Context,
    name: &str,
    unit_dir: &Path,
    availability: &SystemdAvailability,
) -> Option<Definition> {
    let base = BRAND.service.systemd_unit_prefix;
    let unit_path = unit_dir.join(name);
    let wants_path = unit_dir.join("default.target.wants").join(name);
    let mut problems = Vec::new();

    // The unit file: only a regular file is one 0.2.x wrote.
    let (unit_file, disk_owner) = match read_definition_file(&unit_path) {
        Ok(None) => (None, None),
        Ok(Some(text)) => {
            let owner = match systemd::unit_file_dir(&text, BRAND.env.home) {
                Ok(served) => owner_by_served_dir(cx, &served, name, base, ".service"),
                Err(error) => Owner::Unknown {
                    reason: format!(
                        "{} is not a unit this program wrote: {error:#}",
                        unit_path.display()
                    ),
                },
            };
            (Some(unit_path.clone()), Some(owner))
        }
        Err(reason) => (
            None,
            Some(Owner::Unknown {
                reason: format!("{reason} (0.2.x writes a regular unit file)"),
            }),
        ),
    };
    // The wants link: a symbolic link to that unit file (compared after
    // resolving both). A dangling one is not judged here: with the unit
    // file gone its name is its only evidence, so it is left in place and
    // reported ([`dangling_wants_link`]).
    let wants_link = match fs::symlink_metadata(&wants_path) {
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            problems.push(format!("cannot inspect {}: {error}", wants_path.display()));
            None
        }
        Ok(meta) if !meta.file_type().is_symlink() => {
            problems.push(format!("{} is not a symbolic link", wants_path.display()));
            None
        }
        Ok(_) => match (fs::canonicalize(&wants_path), fs::canonicalize(&unit_path)) {
            (Ok(target), Ok(unit)) if target == unit => Some(wants_path.clone()),
            (Err(error), _) if error.kind() == ErrorKind::NotFound => None,
            (Ok(target), _) => {
                problems.push(format!(
                    "{} points to {}, not to the unit file",
                    wants_path.display(),
                    target.display()
                ));
                None
            }
            (Err(error), _) => {
                problems.push(format!("cannot resolve {}: {error}", wants_path.display()));
                None
            }
        },
    };
    let present = disk_owner.is_some() || wants_link.is_some() || !problems.is_empty();
    let kind = Kind::SystemdUnit {
        name: name.to_string(),
        unit_file: unit_file.clone(),
        wants_link: wants_link.clone(),
    };
    // Owner from the files alone (a verified wants link implies the unit
    // file it resolves to).
    let file_owner = |problems: Vec<String>| -> Owner {
        let owner = match &disk_owner {
            Some(owner) => owner.clone(),
            None => Owner::Unknown {
                reason: "no unit file to read".into(),
            },
        };
        with_problems(owner, problems)
    };
    let failed = |reason: String, problems: Vec<String>| Definition {
        kind: kind.clone(),
        manager: Manager::QueryFailed(reason),
        process: ProcessState::Unknown {
            reason: "the user manager did not answer for it".into(),
        },
        owner: file_owner(problems),
    };

    match availability {
        SystemdAvailability::UnavailableByPlatform if !present => return None,
        SystemdAvailability::UnavailableByPlatform => {
            return Some(failed(
                "systemd is not running here, but the unit is on disk".into(),
                problems,
            ));
        }
        SystemdAvailability::QueryFailed(reason) => {
            return present.then(|| failed(reason.clone(), problems));
        }
        SystemdAvailability::Available => {}
    }
    let shown = match cx
        .host
        .systemd_show(name)
        .and_then(|text| systemd::parse_show(&text))
    {
        Ok(shown) => shown,
        Err(error) => return Some(failed(format!("{error:#}"), problems)),
    };
    match systemd::load_state(&shown) {
        systemd::Load::NotFound if !present => None,
        systemd::Load::NotFound => Some(Definition {
            kind: kind.clone(),
            manager: Manager::NotLoaded,
            process: ProcessState::Stopped,
            owner: file_owner(problems),
        }),
        systemd::Load::Other(state) => Some(failed(format!("LoadState {state:?}"), problems)),
        systemd::Load::Loaded => {
            let process = match systemd::active(&shown) {
                Ok(true) => ProcessState::Running {
                    pid: systemd::main_pid(&shown),
                    started: None,
                },
                Ok(false) => ProcessState::Stopped,
                Err(error) => ProcessState::Unknown {
                    reason: format!("{error:#}"),
                },
            };
            let manager_owner = manager_unit_owner(cx, name, &shown);
            // The file the manager loaded must be the one on disk here.
            match shown.get("FragmentPath").map(String::as_str) {
                Some(fragment) if !fragment.is_empty() => {
                    let same = match (fs::canonicalize(fragment), fs::canonicalize(&unit_path)) {
                        (Ok(loaded), Ok(here)) => loaded == here,
                        // The file is gone (deleted, not yet reloaded).
                        _ => lexical(Path::new(fragment)) == lexical(&unit_path),
                    };
                    if !same {
                        problems.push(format!(
                            "the manager loaded it from {fragment}, not from {}",
                            unit_path.display()
                        ));
                    }
                }
                _ => problems.push("the manager reports no unit file".into()),
            }
            if let Some(disk_owner) = &disk_owner
                && *disk_owner != manager_owner
            {
                problems.push(format!(
                    "the manager runs it as {manager_owner:?} but the unit file says {disk_owner:?}"
                ));
            }
            Some(Definition {
                kind,
                manager: Manager::Loaded,
                process,
                owner: with_problems(manager_owner, problems),
            })
        }
    }
}

/// `<unit dir>/default.target.wants/<name>` is a symbolic link to nothing:
/// never deleted by this program (only its name ties it to an
/// environment), reported instead.
pub(crate) fn dangling_wants_link(unit_dir: &Path, name: &str) -> Option<PathBuf> {
    let path = unit_dir.join("default.target.wants").join(name);
    let is_link = fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink());
    (is_link && fs::metadata(&path).is_err_and(|error| error.kind() == ErrorKind::NotFound))
        .then_some(path)
}

/// The owner by what the manager runs (`ExecStart`, `Environment`).
pub(crate) fn manager_unit_owner(
    cx: Context,
    name: &str,
    shown: &std::collections::BTreeMap<String, String>,
) -> Owner {
    let served = systemd::exec_start_argv(shown.get("ExecStart").map(String::as_str).unwrap_or(""))
        .and_then(|argv| {
            let environment =
                systemd::environment(shown.get("Environment").map(String::as_str).unwrap_or(""))?;
            systemd::served_dir(&argv, &environment, BRAND.env.home)
        });
    match served {
        Ok(served) => owner_by_served_dir(
            cx,
            &served,
            name,
            BRAND.service.systemd_unit_prefix,
            ".service",
        ),
        Err(error) => Owner::Unknown {
            reason: format!("the manager's command line is not one this program writes: {error:#}"),
        },
    }
}

// ------------------------------------------------------------ launchd

/// The LaunchAgent `label`: its plist in `agents` and, when loaded, what
/// launchd runs. `None`: neither exists.
pub(crate) fn launch_agent(
    cx: Context,
    label: &str,
    domain: &str,
    agents: &Path,
) -> Option<Definition> {
    let base = BRAND.service.launchd_label;
    let target = format!("{domain}/{label}");
    let plist_path = agents.join(format!("{label}.plist"));
    let (plist, disk_owner) = match read_definition_file(&plist_path) {
        Ok(None) => (None, None),
        Ok(Some(text)) => {
            let owner = match launchd::plist_dir(&text, label, BRAND.env.home) {
                Ok(served) => owner_by_served_dir(cx, &served, label, base, ""),
                Err(error) => Owner::Unknown {
                    reason: format!(
                        "{} is not a plist this program wrote: {error:#}",
                        plist_path.display()
                    ),
                },
            };
            (Some(plist_path.clone()), Some(owner))
        }
        Err(reason) => (
            None,
            Some(Owner::Unknown {
                reason: format!("{reason} (0.2.x writes a regular plist)"),
            }),
        ),
    };
    let kind = Kind::LaunchAgent {
        label: label.to_string(),
        target: target.clone(),
        plist,
    };
    let file_owner = || {
        disk_owner.clone().unwrap_or(Owner::Unknown {
            reason: "no plist to read".into(),
        })
    };
    match cx.host.launchctl_print(&target) {
        Err(error) => Some(Definition {
            kind,
            manager: Manager::QueryFailed(format!("{error:#}")),
            process: ProcessState::Unknown {
                reason: "launchctl did not answer for it".into(),
            },
            owner: file_owner(),
        }),
        Ok(None) if disk_owner.is_none() => None,
        Ok(None) => Some(Definition {
            kind,
            manager: Manager::NotLoaded,
            process: ProcessState::Stopped,
            owner: file_owner(),
        }),
        Ok(Some(text)) => {
            let (process, manager_owner) = match launchd::parse_print(&text) {
                Err(error) => (
                    ProcessState::Unknown {
                        reason: format!("cannot read launchctl print: {error:#}"),
                    },
                    Owner::Unknown {
                        reason: format!("cannot read launchctl print: {error:#}"),
                    },
                ),
                // Loaded is running for 0.2.x (`RunAtLoad` + `KeepAlive`;
                // its status reports a loaded agent as active).
                Ok(printed) => (
                    ProcessState::Running {
                        pid: printed.pid,
                        started: None,
                    },
                    match launchd::served_dir(
                        &printed.arguments,
                        &printed.environment,
                        BRAND.env.home,
                    ) {
                        Ok(served) => owner_by_served_dir(cx, &served, label, base, ""),
                        Err(error) => Owner::Unknown {
                            reason: format!(
                                "launchd's arguments are not ones this program writes: {error:#}"
                            ),
                        },
                    },
                ),
            };
            let mut problems = Vec::new();
            if let Some(disk_owner) = &disk_owner
                && *disk_owner != manager_owner
            {
                problems.push(format!(
                    "launchd runs it as {manager_owner:?} but the plist says {disk_owner:?}"
                ));
            }
            Some(Definition {
                kind,
                manager: Manager::Loaded,
                process,
                owner: with_problems(manager_owner, problems),
            })
        }
    }
}

/// Judges `definition` again from the current state (for the stop and
/// delete steps). `Ok(None)`: it no longer exists anywhere.
pub(crate) fn again(cx: Context, definition: &Definition) -> anyhow::Result<Option<Definition>> {
    Ok(match &definition.kind {
        Kind::SystemdUnit { name, .. } => {
            let availability = cx.host.systemd_availability();
            // Never "gone" because the manager did not answer.
            if let SystemdAvailability::QueryFailed(reason) = &availability {
                anyhow::bail!("{name}: the user manager does not answer: {reason}");
            }
            let unit_dir = cx.host.systemd_unit_dir()?;
            systemd_unit(cx, name, &unit_dir, &availability)
        }
        Kind::LaunchAgent { label, target, .. } => {
            let agents = cx.host.launch_agents_dir()?;
            let domain = target
                .strip_suffix(&format!("/{label}"))
                .ok_or_else(|| anyhow::anyhow!("unexpected launchd target {target}"))?;
            launch_agent(cx, label, domain, &agents)
        }
        Kind::LinuxWorker { dir, .. } => linux_worker(cx, dir),
        Kind::WindowsWorker { dir, .. } => windows_worker(cx, dir),
    })
}
