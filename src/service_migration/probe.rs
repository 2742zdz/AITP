//! `__migrate-probe`: a hidden internal command that runs the migration's
//! discovery, stop and port steps on their own, for tests and the 0.2.1
//! harness (`aitp migrate` puts the same steps together); prints one
//! JSON document on stdout and fails when any step would refuse.
//!
//! ```text
//! __migrate-probe discover [--no-service-manager]
//! __migrate-probe ports [--no-service-manager]
//! __migrate-probe stop [--no-service-manager]   # steps 1-4: intent, stop, delete, ports
//! __migrate-probe scan --installed-exe <path> [--replaced]
//!     # Windows: processes of the program; without --replaced only
//!     # non-workers refuse (before the replacement), with it any process
//!     # does (after it)
//! ```

use super::{
    Discovery, Host, IdentityCheck, Kind, Listens, PortCheck, RealHost, check_listens, discover,
    finish_removals, identity_check, record_intent, scan_installed, stop_environment,
};
use anyhow::{Result, bail};
use serde_json::json;
use std::path::PathBuf;

pub(crate) const COMMAND: &str = "__migrate-probe";

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Discover,
    Ports,
    Stop,
    Scan,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Args {
    action: Action,
    installed_exe: Option<PathBuf>,
    replaced: bool,
    service_manager: bool,
}

pub(crate) fn parse(args: &[String]) -> Result<Args> {
    let action = match args.first().map(String::as_str) {
        Some("discover") => Action::Discover,
        Some("ports") => Action::Ports,
        Some("stop") => Action::Stop,
        Some("scan") => Action::Scan,
        other => bail!("{COMMAND}: expected discover, ports, stop or scan, got {other:?}"),
    };
    let mut parsed = Args {
        action,
        installed_exe: None,
        replaced: false,
        service_manager: true,
    };
    let mut rest = args[1..].iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--installed-exe" => {
                let Some(path) = rest.next() else {
                    bail!("{COMMAND}: --installed-exe needs a path");
                };
                parsed.installed_exe = Some(PathBuf::from(path));
            }
            "--no-service-manager" => parsed.service_manager = false,
            "--replaced" if parsed.action == Action::Scan => parsed.replaced = true,
            other => bail!("{COMMAND}: unexpected argument {other}"),
        }
    }
    if (parsed.action == Action::Scan) != parsed.installed_exe.is_some() {
        bail!("{COMMAND}: --installed-exe goes with scan, and only with it");
    }
    Ok(parsed)
}

pub(crate) fn run(args: Args) -> Result<()> {
    let (home, root) = crate::environment_scope::layout()?;
    let verify = identity_check(&home);
    let host = RealHost {
        service_manager: args.service_manager,
    };
    let (report, failures) = match args.action {
        Action::Discover => {
            let discovery = discover(&root, &host, &verify);
            let blockers = discovery.blockers();
            (
                json!({ "discovery": discovery, "running": discovery.running_ids(), "blockers": blockers }),
                blockers,
            )
        }
        Action::Ports => {
            let discovery = discover(&root, &host, &verify);
            let ports = check_listens(&discovery);
            // Listing and parsing failures are failures here too (S4): an
            // environment whose address cannot be read was not checked.
            let mut failures = discovery.errors.clone();
            for environment in &discovery.environments {
                if let Listens::Error { reason } = &environment.listens {
                    failures.push(format!("environment {}: {reason}", environment.id));
                }
            }
            failures.extend(port_failures(&ports));
            (json!({ "ports": ports, "errors": failures }), failures)
        }
        Action::Stop => stop_all(&root, &host, &verify),
        Action::Scan => {
            let installed = args.installed_exe.unwrap_or_default();
            let scan = scan_installed(&host, &installed)?;
            let refused = if args.replaced {
                scan.workers.iter().chain(&scan.others).collect::<Vec<_>>()
            } else {
                scan.others.iter().collect()
            };
            let failures = refused
                .iter()
                .map(|occupant| {
                    format!(
                        "pid {}: {} ({:?}); close it, then retry",
                        occupant.pid,
                        occupant.executable.as_deref().unwrap_or("unreadable path"),
                        occupant.role
                    )
                })
                .collect::<Vec<_>>();
            debug_assert_eq!(
                failures.is_empty(),
                !if args.replaced {
                    scan.blocks_after_replace()
                } else {
                    scan.blocks_stop_for_update()
                }
            );
            (json!({ "scan": scan }), failures)
        }
    };
    println!("{}", serde_json::to_string_pretty(&report)?);
    if !failures.is_empty() {
        bail!("{}", failures.join("\n"));
    }
    Ok(())
}

fn port_failures(ports: &[PortCheck]) -> Vec<String> {
    ports
        .iter()
        .filter(|check| !check.passed())
        .map(PortCheck::describe)
        .collect()
}

/// Steps 1-4 of rev 6.1 §3 (what `--stop-for-update` will do): discover;
/// refuse on any blocker; record the running set; per environment, under
/// its L4′, stop and delete every definition; reload systemd; probe every
/// listen.
fn stop_all(
    root: &std::path::Path,
    host: &dyn Host,
    verify: IdentityCheck,
) -> (serde_json::Value, Vec<String>) {
    let deadline = host.now() + super::stop::LOCK_WAIT;
    let discovery: Discovery = discover(root, host, verify);
    let blockers = discovery.blockers();
    if !blockers.is_empty() {
        return (
            json!({ "discovery": discovery, "blockers": blockers, "changed": false }),
            blockers,
        );
    }
    let intent = match record_intent(root, &discovery.running_ids()) {
        Ok(intent) => intent,
        Err(error) => {
            let failure = format!("{error:#}; nothing was stopped");
            return (
                json!({ "discovery": discovery, "intent_error": failure, "changed": false }),
                vec![failure],
            );
        }
    };
    let mut failures = Vec::new();
    let mut environments = Vec::new();
    let mut units_changed = false;
    for (dir, definitions) in discovery.owned_by_environment() {
        let report = stop_environment(
            root,
            &dir,
            &definitions,
            host,
            verify,
            deadline,
            &mut || Ok(()),
            None,
        );
        units_changed |= definitions
            .iter()
            .any(|definition| matches!(definition.kind, Kind::SystemdUnit { .. }));
        failures.extend(report.errors.iter().cloned());
        environments.push(report);
    }
    // `stopped: <dir>` of the one-liner contract: environments whose service
    // this run actually stopped, even when a later step failed.
    let stopped = environments
        .iter()
        .filter(|report| report.stopped)
        .map(|report| report.dir.clone())
        .collect::<Vec<_>>();
    let reload = finish_removals(host, units_changed).map_err(|error| format!("{error:#}"));
    if let Err(error) = &reload {
        failures.push(format!("systemctl --user daemon-reload: {error}"));
    }
    let ports = check_listens(&discovery);
    failures.extend(port_failures(&ports));
    (
        json!({
            "discovery": discovery,
            "intent": intent,
            "environments": environments,
            "stopped": stopped,
            "daemon_reload": reload.is_ok(),
            "ports": ports,
            "changed": true,
        }),
        failures,
    )
}
