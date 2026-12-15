//! Step 1: find every old service of one root (rev 6.1 §3).

use super::judge::{self, Context};
use super::{
    DEFAULT_ID, Discovery, ENVIRONMENTS_DIR, EnvVerdict, Environment, Host, IdentityCheck, Listens,
    Platform, SystemdAvailability,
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
    let cx = Context { root, host, verify };
    let mut discovery = Discovery {
        root: root.to_path_buf(),
        environments: Vec::new(),
        definitions: Vec::new(),
        errors: Vec::new(),
    };
    // Directories that may hold a worker's state file: the root and every
    // environments/<name> this program could have created.
    let mut dirs: Vec<PathBuf> = Vec::new();
    match fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_dir() => {
            dirs.push(root.to_path_buf());
            let verdict = verify(root, DEFAULT_ID);
            let listens = read_listens(root);
            if verdict != EnvVerdict::Missing || !matches!(listens, Listens::NotConfigured) {
                discovery.environments.push(Environment {
                    id: DEFAULT_ID.to_string(),
                    dir: root.to_path_buf(),
                    verdict,
                    listens,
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
            discovery
                .definitions
                .extend(dirs.iter().filter_map(|dir| judge::linux_worker(cx, dir)));
            systemd_definitions(cx, &dirs, &mut discovery);
        }
        Platform::MacOs => launchd_definitions(cx, &dirs, &mut discovery),
        Platform::Windows => {
            discovery
                .definitions
                .extend(dirs.iter().filter_map(|dir| judge::windows_worker(cx, dir)));
        }
        Platform::Other => {}
    }
    discovery
}

fn list_environments(
    root: &Path,
    verify: IdentityCheck,
    discovery: &mut Discovery,
    dirs: &mut Vec<PathBuf>,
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
        dirs.push(dir.clone());
        discovery.environments.push(Environment {
            id: name,
            listens: read_listens(&dir),
            dir,
            verdict,
        });
    }
}

fn loopback_with_port(address: SocketAddr) -> bool {
    address.ip().is_loopback() && address.port() != 0
}

/// The main listen of `<dir>/config.json` and the Claude Desktop listen of
/// `<dir>/desktop/claude/state/proxy.json`. The receipt counts only when
/// 0.2.1 `read_endpoint` would accept it (its `main_listen` is the
/// configured one, a loopback address with a port, not the main address);
/// otherwise 0.2.1 binds elsewhere and rewrites it, so a stale receipt is
/// not a listener. Without a configuration a receipt is still checked.
pub(crate) fn read_listens(dir: &Path) -> Listens {
    let config = dir.join(crate::CONFIG_FILENAME.get());
    let main = match fs::read(&config) {
        Ok(raw) => {
            let listen = serde_json::from_slice::<serde_json::Value>(&raw)
                .ok()
                .and_then(|value| value.get("listen")?.as_str()?.parse::<SocketAddr>().ok());
            match listen {
                Some(listen) if loopback_with_port(listen) => Some(listen),
                _ => {
                    return Listens::Error {
                        reason: format!(
                            "{} has no loopback listen address with a port",
                            config.display()
                        ),
                    };
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return Listens::Error {
                reason: format!("cannot read {}: {error}", config.display()),
            };
        }
    };
    let receipt = dir.join("desktop/claude/state/proxy.json");
    let desktop = match fs::read(&receipt) {
        Ok(raw) => {
            #[derive(serde::Deserialize)]
            struct Receipt {
                main_listen: String,
                listen: SocketAddr,
            }
            match serde_json::from_slice::<Receipt>(&raw) {
                Ok(receipt) => {
                    let matches_main =
                        main.is_none_or(|main| receipt.main_listen == main.to_string());
                    (matches_main
                        && loopback_with_port(receipt.listen)
                        && receipt.listen.to_string() != receipt.main_listen)
                        .then_some(receipt.listen)
                }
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
    if main.is_none() && desktop.is_none() {
        return Listens::NotConfigured;
    }
    Listens::Configured { main, desktop }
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

fn systemd_definitions(cx: Context, dirs: &[PathBuf], discovery: &mut Discovery) {
    let base = BRAND.service.systemd_unit_prefix;
    let unit_dir = match cx.host.systemd_unit_dir() {
        Ok(dir) => dir,
        Err(error) => {
            discovery.errors.push(format!(
                "cannot resolve the systemd user unit directory: {error:#}"
            ));
            return;
        }
    };
    let availability = cx.host.systemd_availability();
    if let SystemdAvailability::QueryFailed(reason) = &availability {
        // A failed query is not "no systemd" (S1): units could be loaded
        // that no file here shows.
        discovery
            .errors
            .push(format!("cannot query the systemd user manager: {reason}"));
    }
    let wants_dir = unit_dir.join("default.target.wants");
    let mut names = dirs
        .iter()
        .map(|dir| {
            format!(
                "{base}{}.service",
                environment_scope::service_suffix_for(cx.root, dir)
            )
        })
        .collect::<BTreeSet<_>>();
    for dir in [&unit_dir, &wants_dir] {
        names.extend(matching_names(dir, base, ".service", &mut discovery.errors));
    }
    for name in names {
        if let Some(definition) = judge::systemd_unit(cx, &name, &unit_dir, &availability) {
            discovery.definitions.push(definition);
        }
    }
}

fn launchd_definitions(cx: Context, dirs: &[PathBuf], discovery: &mut Discovery) {
    let base = BRAND.service.launchd_label;
    let (domain, agents) = match (cx.host.launchd_domain(), cx.host.launch_agents_dir()) {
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
        .map(|dir| {
            format!(
                "{base}{}",
                environment_scope::service_suffix_for(cx.root, dir)
            )
        })
        .collect::<BTreeSet<_>>();
    labels.extend(
        matching_names(&agents, base, ".plist", &mut discovery.errors)
            .into_iter()
            .map(|name| name.trim_end_matches(".plist").to_string()),
    );
    for label in labels {
        if let Some(definition) = judge::launch_agent(cx, &label, &domain, &agents) {
            discovery.definitions.push(definition);
        }
    }
}
