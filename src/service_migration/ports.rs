//! Step 4: every configured listen address must be free (rev 6.1 §3 step
//! 4, B3). Binding is the check on every platform: it also catches an old
//! proxy that has no record (a worker whose `start` was killed between
//! spawn and record, or whose state file was deleted) and one that came
//! back after discovery. Only the exact configured address is bound
//! (rev 6.2 §10: a wildcard or the other family reads as free while the
//! loopback address is held). The holders are listed where the platform
//! tells: `/proc` on Linux, `lsof` on macOS, `GetExtendedTcpTable` on
//! Windows.

use super::{Discovery, Listens};
use serde::Serialize;
use std::net::{SocketAddr, TcpListener};

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PortCheck {
    pub(crate) environment: String,
    /// `main` or `desktop`.
    pub(crate) role: &'static str,
    pub(crate) address: SocketAddr,
    pub(crate) outcome: PortOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum PortOutcome {
    Free,
    /// In use; `holders`: pid and process name where known.
    Held {
        holders: Vec<Holder>,
    },
    /// The probe itself failed (not "in use"): refuses as well.
    Error {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Holder {
    pub(crate) pid: u32,
    pub(crate) name: String,
}

impl PortCheck {
    pub(crate) fn passed(&self) -> bool {
        self.outcome == PortOutcome::Free
    }

    /// One line for the user: the address, the holders, what to do.
    pub(crate) fn describe(&self) -> String {
        let what = format!(
            "{} listen {} of environment {}",
            self.role, self.address, self.environment
        );
        match &self.outcome {
            PortOutcome::Free => format!("{what}: free"),
            PortOutcome::Held { holders } if holders.is_empty() => format!(
                "{what} is still in use; end the process that holds it, then run `{} migrate` again",
                crate::BRAND.binary_name
            ),
            PortOutcome::Held { holders } => format!(
                "{what} is still in use by {}; end it, then run `{} migrate` again",
                holders
                    .iter()
                    .map(|holder| format!("pid {} ({})", holder.pid, holder.name))
                    .collect::<Vec<_>>()
                    .join(", "),
                crate::BRAND.binary_name
            ),
            PortOutcome::Error { reason } => format!("{what}: cannot check it: {reason}"),
        }
    }
}

/// Probes every listen address of the discovered environments. An
/// environment whose addresses cannot be read is reported by
/// [`Discovery::blockers`], not here.
pub(crate) fn check_listens(discovery: &Discovery) -> Vec<PortCheck> {
    let mut checks = Vec::new();
    for environment in &discovery.environments {
        let Listens::Configured { main, desktop } = &environment.listens else {
            continue;
        };
        let addresses =
            std::iter::once(("main", *main)).chain(desktop.map(|addr| ("desktop", addr)));
        for (role, address) in addresses {
            checks.push(PortCheck {
                environment: environment.id.clone(),
                role,
                address,
                outcome: probe(address),
            });
        }
    }
    checks
}

/// How long an address that is in use may take to come free: a service
/// stopped a moment ago may still be closing its listener (measured in the
/// 0.2.1 harness: the bind failed, then no process held the socket). A
/// holder that stays is reported after this.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(2);

/// Binds `address` and releases it at once; an address in use is tried
/// again for up to [`SETTLE`].
pub(crate) fn probe(address: SocketAddr) -> PortOutcome {
    let deadline = std::time::Instant::now() + SETTLE;
    loop {
        let outcome = probe_once(address);
        if !matches!(outcome, PortOutcome::Held { .. }) || std::time::Instant::now() >= deadline {
            return outcome;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

fn probe_once(address: SocketAddr) -> PortOutcome {
    match TcpListener::bind(address) {
        Ok(listener) => {
            drop(listener);
            PortOutcome::Free
        }
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => PortOutcome::Held {
            holders: holders(address),
        },
        Err(error) => PortOutcome::Error {
            reason: error.to_string(),
        },
    }
}

/// Holders are informational: the failed bind already refuses, so a
/// holder query that fails only leaves the list empty.
#[cfg(target_os = "linux")]
fn holders(address: SocketAddr) -> Vec<Holder> {
    crate::listen_endpoint_owners(address)
        .into_iter()
        .map(|owner| Holder {
            pid: owner.pid,
            name: owner.name,
        })
        .collect()
}

/// `lsof -nP -iTCP:<port> -sTCP:LISTEN` (no sudo for the user's own
/// processes; rev 6.2 §10), filtered to listeners on this address or the
/// unspecified one.
#[cfg(target_os = "macos")]
fn holders(address: SocketAddr) -> Vec<Holder> {
    let Ok(output) = std::process::Command::new("/usr/sbin/lsof")
        .args([
            "-nP",
            &format!("-iTCP:{}", address.port()),
            "-sTCP:LISTEN",
            "-Fpcn",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    parse_lsof(&String::from_utf8_lossy(&output.stdout), address)
}

/// `lsof -F pcn` output: `p<pid>`, `c<command>`, then `n<address>` per
/// file of that process.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn parse_lsof(text: &str, address: SocketAddr) -> Vec<Holder> {
    let port = format!(":{}", address.port());
    let accepted = [
        format!("{}{port}", address.ip()),
        format!("[{}]{port}", address.ip()),
        format!("*{port}"),
        if address.is_ipv4() {
            format!("0.0.0.0{port}")
        } else {
            format!("[::]{port}")
        },
    ];
    let mut holders: Vec<Holder> = Vec::new();
    let (mut pid, mut name) = (None, String::new());
    for line in text.lines() {
        let (tag, value) = line.split_at(line.len().min(1));
        match tag {
            "p" => {
                pid = value.parse::<u32>().ok();
                name.clear();
            }
            "c" => name = value.to_string(),
            "n" if accepted.iter().any(|accepted| accepted == value) => {
                if let Some(pid) = pid
                    && !holders.iter().any(|holder| holder.pid == pid)
                {
                    holders.push(Holder {
                        pid,
                        name: name.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    holders
}

/// `GetExtendedTcpTable` (rev 6.2 §10), not CIM.
#[cfg(windows)]
fn holders(address: SocketAddr) -> Vec<Holder> {
    super::win32::listen_holders(address)
        .unwrap_or_default()
        .into_iter()
        .map(|pid| Holder {
            pid,
            name: super::win32::image_name(pid).unwrap_or_else(|| "unknown".into()),
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn holders(_address: SocketAddr) -> Vec<Holder> {
    Vec::new()
}
