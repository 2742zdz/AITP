//! Step 1: find every old service of one root (rev 6.1 §3).

use super::{
    DEFAULT_ID, Definition, Discovery, ENVIRONMENTS_DIR, EnvVerdict, Environment, Host,
    IdentityCheck, Kind, Listens, Manager, Owner, Platform, ProcessState, launchd, linux_worker,
    systemd, windows,
};
use crate::brand::BRAND;
use crate::environment_scope;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Discovers the old services of `root` (a normalized program root). Never
/// changes anything. Failures are recorded in the result, never turned
/// into "absent" ([`Discovery::blockers`]).
pub(crate) fn discover(root: &Path, host: &dyn Host, verify: IdentityCheck) -> Discovery {
    let mut discovery = Discovery {
        root: root.to_path_buf(),
        environments: Vec::new(),
        definitions: Vec::new(),
        errors: Vec::new(),
    };
    // Directories that may hold a worker's state file: the root and every
    // environments/<name> this program could have created.
    let mut dirs: Vec<(String, PathBuf, EnvVerdict)> = Vec::new();
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => {
            let verdict = verify(root, DEFAULT_ID);
            dirs.push((DEFAULT_ID.to_string(), root.to_path_buf(), verdict.clone()));
            if verdict != EnvVerdict::Missing {
                discovery.environments.push(Environment {
                    id: DEFAULT_ID.to_string(),
                    dir: root.to_path_buf(),
                    verdict,
                    listens: read_listens(root),
                });
            }
            list_environments(root, verify, &mut discovery, &mut dirs);
        }
        Ok(_) => discovery
            .errors
            .push(format!("{} is not a directory", root.display())),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => discovery
            .errors
            .push(format!("cannot inspect {}: {error}", root.display())),
    }

    match host.platform() {
        Platform::Linux => {
            for (id, dir, verdict) in &dirs {
                if let Some(definition) =
                    linux_worker_definition(root, id, dir, verdict, host, &mut discovery.errors)
                {
                    discovery.definitions.push(definition);
                }
            }
            systemd_definitions(root, &dirs, host, verify, &mut discovery);
        }
        Platform::MacOs => launchd_definitions(root, &dirs, host, verify, &mut discovery),
        Platform::Windows => {
            for (id, dir, verdict) in &dirs {
                if let Some(definition) =
                    windows_worker_definition(root, id, dir, verdict, host, &mut discovery.errors)
                {
                    discovery.definitions.push(definition);
                }
            }
        }
        Platform::Other => {}
    }
    discovery
}

fn list_environments(
    root: &Path,
    verify: IdentityCheck,
    discovery: &mut Discovery,
    dirs: &mut Vec<(String, PathBuf, EnvVerdict)>,
) {
    let environments = root.join(ENVIRONMENTS_DIR);
    let entries = match fs::read_dir(&environments) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return,
        Err(error) => {
            discovery
                .errors
                .push(format!("cannot list {}: {error}", environments.display()));
            return;
        }
    };
    let mut names = BTreeSet::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if let Some(name) = entry.file_name().to_str()
                    && environment_scope::environment_product(name).is_some()
                {
                    names.insert(name.to_string());
                }
            }
            Err(error) => {
                discovery
                    .errors
                    .push(format!("cannot list {}: {error}", environments.display()));
                return;
            }
        }
    }
    for name in names {
        let dir = environments.join(&name);
        let verdict = verify(root, &name);
        dirs.push((name.clone(), dir.clone(), verdict.clone()));
        discovery.environments.push(Environment {
            id: name,
            listens: read_listens(&dir),
            dir,
            verdict,
        });
    }
}

/// The main listen of `<dir>/config.json` and the Claude Desktop listen of
/// `<dir>/desktop/claude/state/proxy.json`.
pub(crate) fn read_listens(dir: &Path) -> Listens {
    let config = dir.join(crate::CONFIG_FILENAME.get());
    let raw = match fs::read(&config) {
        Ok(raw) => raw,
        Err(error) if error.kind() == ErrorKind::NotFound => return Listens::NotConfigured,
        Err(error) => {
            return Listens::Error {
                reason: format!("cannot read {}: {error}", config.display()),
            };
        }
    };
    let listen = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("listen")?.as_str()?.parse::<SocketAddr>().ok());
    let Some(main) = listen else {
        return Listens::Error {
            reason: format!("{} has no valid listen address", config.display()),
        };
    };
    let receipt = dir.join("desktop/claude/state/proxy.json");
    let desktop = match fs::read(&receipt) {
        Ok(raw) => {
            #[derive(serde::Deserialize)]
            struct Receipt {
                listen: SocketAddr,
            }
            match serde_json::from_slice::<Receipt>(&raw) {
                Ok(receipt) => Some(receipt.listen),
                Err(error) => {
                    return Listens::Error {
                        reason: format!("cannot parse {}: {error}", receipt.display()),
                    };
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return Listens::Error {
                reason: format!("cannot read {}: {error}", receipt.display()),
            };
        }
    };
    Listens::Configured { main, desktop }
}

/// Owner of a definition found inside directory `dir` of this root (a
/// worker's state file): decided by the environment's verdict.
fn owner_by_location(root: &Path, id: &str, dir: &Path, verdict: &EnvVerdict) -> Owner {
    match verdict {
        EnvVerdict::Confirmed => Owner::Environment { id: id.to_string() },
        // The root without a configuration is no environment any more.
        EnvVerdict::Missing if dir == root => Owner::Orphan {
            dir: dir.to_path_buf(),
        },
        other => Owner::Unknown {
            reason: format!(
                "environment {id} is not confirmed ({})",
                verdict_text(other)
            ),
        },
    }
}

fn verdict_text(verdict: &EnvVerdict) -> String {
    match verdict {
        EnvVerdict::Confirmed => "confirmed".into(),
        EnvVerdict::Missing => "no environment record".into(),
        EnvVerdict::Unusable(reason) => reason.clone(),
        EnvVerdict::Mismatch => "its record names another product directory".into(),
    }
}

/// Owner of a unit or agent by the directory it serves (`served`, as its
/// definition or the manager spells it) and its service `name` (which must
/// be the name 0.2.x derives from that directory).
fn owner_by_served_dir(
    root: &Path,
    served: &str,
    name: &str,
    base: &str,
    extension: &str,
    verify: IdentityCheck,
) -> Owner {
    let raw = PathBuf::from(served);
    if !raw.is_absolute() {
        return Owner::Unknown {
            reason: format!("it serves a relative directory {served:?}"),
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
    let environments = root.join(ENVIRONMENTS_DIR);
    let place = |path: &Path| -> Option<String> {
        if path == root {
            return Some(DEFAULT_ID.to_string());
        }
        let name = path.file_name()?.to_str()?;
        (path.parent() == Some(environments.as_path())
            && environment_scope::environment_product(name).is_some())
        .then(|| name.to_string())
    };
    let Some((id, _)) = [raw.clone(), normalized.clone()]
        .into_iter()
        .find_map(|path| place(&path).map(|id| (id, path)))
    else {
        return Owner::Foreign { dir: raw };
    };
    let dir = if id == DEFAULT_ID {
        root.to_path_buf()
    } else {
        environments.join(&id)
    };
    let expected = [raw.as_path(), normalized.as_path(), dir.as_path()]
        .iter()
        .any(|path| {
            format!(
                "{base}{}{extension}",
                environment_scope::service_suffix_for(root, path)
            ) == name
        });
    if !expected {
        return Owner::Unknown {
            reason: format!("its name does not belong to the directory it serves ({served})"),
        };
    }
    if id != DEFAULT_ID
        && fs::symlink_metadata(&dir).is_err_and(|error| error.kind() == ErrorKind::NotFound)
    {
        return Owner::Orphan { dir };
    }
    match verify(root, &id) {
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

/// `<base>` or `<base>-<24 hex>` followed by `extension`.
pub(crate) fn service_name_matches(name: &str, base: &str, extension: &str) -> bool {
    let Some(middle) = name
        .strip_prefix(base)
        .and_then(|rest| rest.strip_suffix(extension))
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

/// Names of `dir`'s entries that match the old service pattern.
fn matching_names(
    dir: &Path,
    base: &str,
    extension: &str,
    errors: &mut Vec<String>,
) -> Vec<String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            errors.push(format!("cannot list {}: {error}", dir.display()));
            return Vec::new();
        }
    };
    let mut names = Vec::new();
    for entry in entries {
        match entry {
            Ok(entry) => {
                if let Some(name) = entry.file_name().to_str()
                    && service_name_matches(name, base, extension)
                {
                    names.push(name.to_string());
                }
            }
            Err(error) => {
                errors.push(format!("cannot list {}: {error}", dir.display()));
                return names;
            }
        }
    }
    names
}

/// Whether `path` exists (as itself, links not followed); other errors are
/// recorded and count as present, so nothing is skipped on a guess.
fn exists(path: &Path, errors: &mut Vec<String>) -> bool {
    match fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(error) if error.kind() == ErrorKind::NotFound => false,
        Err(error) => {
            errors.push(format!("cannot inspect {}: {error}", path.display()));
            true
        }
    }
}

fn read_state_file(path: &Path) -> Result<Option<String>, String> {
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

/// The recorded directory is this one: the same text 0.2.x wrote
/// (`app_config_dir().display()`), or the same directory once resolved.
pub(super) fn instance_is(instance: Option<&str>, dir: &Path, root: &Path) -> bool {
    match instance {
        Some(text) => {
            text == dir.display().to_string()
                || environment_scope::normalize(Path::new(text)).is_ok_and(|path| path == dir)
        }
        // 0.2.x accepted a record without a directory only for the default
        // environment.
        None => dir == root,
    }
}

fn linux_worker_definition(
    root: &Path,
    id: &str,
    dir: &Path,
    verdict: &EnvVerdict,
    host: &dyn Host,
    _errors: &mut Vec<String>,
) -> Option<Definition> {
    let pid_file = dir.join(BRAND.service.pid_filename);
    let kind = Kind::LinuxWorker {
        dir: dir.to_path_buf(),
        pid_file: pid_file.clone(),
    };
    let mut owner = owner_by_location(root, id, dir, verdict);
    let process = match read_state_file(&pid_file) {
        Ok(None) => return None,
        Err(reason) => ProcessState::Unknown { reason },
        Ok(Some(raw)) => match linux_worker::parse_state(&raw) {
            Err(error) => ProcessState::Unknown {
                reason: format!("cannot parse {}: {error:#}", pid_file.display()),
            },
            Ok(state) => match host.linux_process(state.pid) {
                Err(error) => ProcessState::Unknown {
                    reason: format!("cannot inspect pid {}: {error:#}", state.pid),
                },
                Ok(process) if linux_worker::matches(&state, process) => {
                    if !instance_is(state.instance.as_deref(), dir, root) {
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
                    }
                }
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

fn windows_worker_definition(
    root: &Path,
    id: &str,
    dir: &Path,
    verdict: &EnvVerdict,
    host: &dyn Host,
    _errors: &mut Vec<String>,
) -> Option<Definition> {
    let pid_file = dir.join(BRAND.service.pid_filename);
    let kind = Kind::WindowsWorker {
        dir: dir.to_path_buf(),
        pid_file: pid_file.clone(),
    };
    let mut owner = owner_by_location(root, id, dir, verdict);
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
            }) => match host.windows_process(pid) {
                Err(error) => ProcessState::Unknown {
                    reason: format!("cannot inspect pid {pid}: {error:#}"),
                },
                Ok(super::WindowsProcess::Present {
                    created: actual,
                    running: true,
                    ..
                }) if actual == created => {
                    if !instance_is(Some(&instance), dir, root) {
                        owner = Owner::Unknown {
                            reason: format!(
                                "the running worker (pid {pid}) was recorded for {instance}"
                            ),
                        };
                    }
                    ProcessState::Running { pid: Some(pid) }
                }
                Ok(_) => ProcessState::Stopped,
            },
            Ok(windows::State::Bare(pid)) => match host.windows_process(pid) {
                Err(error) => ProcessState::Unknown {
                    reason: format!("cannot inspect pid {pid}: {error:#}"),
                },
                Ok(super::WindowsProcess::Present { running: true, .. }) => ProcessState::Unknown {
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

fn systemd_definitions(
    root: &Path,
    dirs: &[(String, PathBuf, EnvVerdict)],
    host: &dyn Host,
    verify: IdentityCheck,
    discovery: &mut Discovery,
) {
    let base = BRAND.service.systemd_unit_prefix;
    let unit_dir = match host.systemd_unit_dir() {
        Ok(dir) => dir,
        Err(error) => {
            discovery.errors.push(format!(
                "cannot resolve the systemd user unit directory: {error:#}"
            ));
            return;
        }
    };
    let wants_dir = unit_dir.join("default.target.wants");
    let mut names = dirs
        .iter()
        .map(|(_, dir, _)| {
            format!(
                "{base}{}.service",
                environment_scope::service_suffix_for(root, dir)
            )
        })
        .collect::<BTreeSet<_>>();
    for dir in [&unit_dir, &wants_dir] {
        names.extend(matching_names(dir, base, ".service", &mut discovery.errors));
    }
    let reachable = host.systemd_reachable();
    for name in names {
        let unit_file = unit_dir.join(&name);
        let files = [unit_file.clone(), wants_dir.join(&name)]
            .into_iter()
            .filter(|path| exists(path, &mut discovery.errors))
            .collect::<Vec<_>>();
        // The unit file itself, else the wants link (it points at it).
        let file_owner = || -> Owner {
            let Some(path) = files.first() else {
                return Owner::Unknown {
                    reason: "no unit file to read".into(),
                };
            };
            match fs::read_to_string(path) {
                Ok(text) => match systemd::unit_file_dir(&text, BRAND.env.home) {
                    Ok(served) => {
                        owner_by_served_dir(root, &served, &name, base, ".service", verify)
                    }
                    Err(error) => Owner::Unknown {
                        reason: format!(
                            "{} is not a unit this program wrote: {error:#}",
                            path.display()
                        ),
                    },
                },
                Err(error) => Owner::Unknown {
                    reason: format!("cannot read {}: {error}", path.display()),
                },
            }
        };
        let kind = Kind::SystemdUnit {
            name: name.clone(),
            files: files.clone(),
        };
        if !reachable {
            if files.is_empty() {
                continue;
            }
            discovery.definitions.push(Definition {
                kind,
                manager: Manager::QueryFailed("systemd --user is not reachable".into()),
                process: ProcessState::Unknown {
                    reason: "the user manager does not answer".into(),
                },
                owner: file_owner(),
            });
            continue;
        }
        let shown = match host.systemd_show(&name) {
            Ok(text) => systemd::parse_show(&text),
            Err(error) => {
                discovery.definitions.push(Definition {
                    kind,
                    manager: Manager::QueryFailed(format!("{error:#}")),
                    process: ProcessState::Unknown {
                        reason: "the user manager did not answer for it".into(),
                    },
                    owner: if files.is_empty() {
                        Owner::Unknown {
                            reason: "no unit file to read".into(),
                        }
                    } else {
                        file_owner()
                    },
                });
                continue;
            }
        };
        let definition = match systemd::load_state(&shown) {
            systemd::Load::NotFound if files.is_empty() => continue,
            systemd::Load::NotFound => Definition {
                kind,
                manager: Manager::NotLoaded,
                process: ProcessState::Stopped,
                owner: file_owner(),
            },
            systemd::Load::Other(state) => Definition {
                kind,
                manager: Manager::QueryFailed(format!("unexpected LoadState {state:?}")),
                process: ProcessState::Unknown {
                    reason: format!("LoadState {state:?}"),
                },
                owner: if files.is_empty() {
                    Owner::Unknown {
                        reason: "no unit file to read".into(),
                    }
                } else {
                    file_owner()
                },
            },
            systemd::Load::Loaded => {
                let process = match systemd::active(&shown) {
                    Ok(true) => ProcessState::Running {
                        pid: systemd::main_pid(&shown),
                    },
                    Ok(false) => ProcessState::Stopped,
                    Err(error) => ProcessState::Unknown {
                        reason: format!("{error:#}"),
                    },
                };
                let served = systemd::exec_start_argv(
                    shown.get("ExecStart").map(String::as_str).unwrap_or(""),
                )
                .and_then(|argv| {
                    let environment = systemd::environment(
                        shown.get("Environment").map(String::as_str).unwrap_or(""),
                    )?;
                    systemd::served_dir(&argv, &environment, BRAND.env.home)
                });
                let owner = match served {
                    Ok(served) => {
                        owner_by_served_dir(root, &served, &name, base, ".service", verify)
                    }
                    Err(error) => Owner::Unknown {
                        reason: format!(
                            "the manager's command line is not one this program writes: {error:#}"
                        ),
                    },
                };
                Definition {
                    kind,
                    manager: Manager::Loaded,
                    process,
                    owner,
                }
            }
        };
        discovery.definitions.push(definition);
    }
}

fn launchd_definitions(
    root: &Path,
    dirs: &[(String, PathBuf, EnvVerdict)],
    host: &dyn Host,
    verify: IdentityCheck,
    discovery: &mut Discovery,
) {
    let base = BRAND.service.launchd_label;
    let (domain, agents) = match (host.launchd_domain(), host.launch_agents_dir()) {
        (Ok(domain), Ok(agents)) => (domain, agents),
        (Err(error), _) | (_, Err(error)) => {
            discovery
                .errors
                .push(format!("cannot resolve the launchd domain: {error:#}"));
            return;
        }
    };
    let mut labels = dirs
        .iter()
        .map(|(_, dir, _)| format!("{base}{}", environment_scope::service_suffix_for(root, dir)))
        .collect::<BTreeSet<_>>();
    labels.extend(
        matching_names(&agents, base, ".plist", &mut discovery.errors)
            .into_iter()
            .map(|name| name.trim_end_matches(".plist").to_string()),
    );
    for label in labels {
        let target = format!("{domain}/{label}");
        let plist = agents.join(format!("{label}.plist"));
        let plist = exists(&plist, &mut discovery.errors).then_some(plist);
        let plist_owner = || -> Owner {
            let Some(path) = &plist else {
                return Owner::Unknown {
                    reason: "no plist to read".into(),
                };
            };
            match fs::read_to_string(path) {
                Ok(text) => match launchd::plist_dir(&text, &label, BRAND.env.home) {
                    Ok(served) => owner_by_served_dir(root, &served, &label, base, "", verify),
                    Err(error) => Owner::Unknown {
                        reason: format!(
                            "{} is not a plist this program wrote: {error:#}",
                            path.display()
                        ),
                    },
                },
                Err(error) => Owner::Unknown {
                    reason: format!("cannot read {}: {error}", path.display()),
                },
            }
        };
        let kind = Kind::LaunchAgent {
            label: label.clone(),
            target: target.clone(),
            plist: plist.clone(),
        };
        let definition = match host.launchctl_print(&target) {
            Err(error) => Definition {
                kind,
                manager: Manager::QueryFailed(format!("{error:#}")),
                process: ProcessState::Unknown {
                    reason: "launchctl did not answer for it".into(),
                },
                owner: plist_owner(),
            },
            Ok(None) if plist.is_none() => continue,
            Ok(None) => Definition {
                kind,
                manager: Manager::NotLoaded,
                process: ProcessState::Stopped,
                owner: plist_owner(),
            },
            Ok(Some(text)) => match launchd::parse_print(&text) {
                Err(error) => Definition {
                    kind,
                    manager: Manager::Loaded,
                    process: ProcessState::Running { pid: None },
                    owner: Owner::Unknown {
                        reason: format!("cannot read launchctl print: {error:#}"),
                    },
                },
                // Loaded is running for 0.2.x (`RunAtLoad` + `KeepAlive`;
                // its status reports a loaded agent as active).
                Ok(printed) => Definition {
                    kind,
                    manager: Manager::Loaded,
                    process: ProcessState::Running { pid: printed.pid },
                    owner: match launchd::served_dir(
                        &printed.arguments,
                        &printed.environment,
                        BRAND.env.home,
                    ) {
                        Ok(served) => owner_by_served_dir(root, &served, &label, base, "", verify),
                        Err(error) => Owner::Unknown {
                            reason: format!(
                                "launchd's arguments are not ones this program writes: {error:#}"
                            ),
                        },
                    },
                },
            },
        };
        discovery.definitions.push(definition);
    }
}
