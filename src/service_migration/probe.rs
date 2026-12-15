//! `__migrate-probe`: a hidden internal command that runs the migration's
//! discovery, stop and port steps on their own, for tests and the 0.2.1
//! harness. Not a user command (`aitp migrate` comes later); prints one
//! JSON document on stdout and fails when any step would refuse.
//!
//! ```text
//! __migrate-probe discover [--no-service-manager]
//! __migrate-probe ports
//! __migrate-probe stop [--no-service-manager]   # steps 1-4: intent, stop, delete, ports
//! __migrate-probe scan --installed-exe <path>  # Windows: processes of the program
//! ```

use super::{
    Discovery, Host, PortCheck, RealHost, StepOutcome, check_listens, discover, finish_removals,
    provisional_verdict, record_intent, remove_definition, scan_installed, stop_definition,
};
use anyhow::{Result, bail};
use serde::Serialize;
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
            other => bail!("{COMMAND}: unexpected argument {other}"),
        }
    }
    if (parsed.action == Action::Scan) != parsed.installed_exe.is_some() {
        bail!("{COMMAND}: --installed-exe goes with scan, and only with it");
    }
    Ok(parsed)
}

pub(crate) fn run(args: Args) -> Result<()> {
    let (_, root) = crate::environment_scope::layout()?;
    let host = RealHost {
        service_manager: args.service_manager,
    };
    let (report, failures) = match args.action {
        Action::Discover => {
            let discovery = discover(&root, &host, &provisional_verdict);
            let blockers = discovery.blockers();
            (
                json!({ "discovery": discovery, "running": discovery.running_ids(), "blockers": blockers }),
                blockers,
            )
        }
        Action::Ports => {
            let discovery = discover(&root, &host, &provisional_verdict);
            let ports = check_listens(&discovery);
            let failures = port_failures(&ports);
            (json!({ "ports": ports }), failures)
        }
        Action::Stop => stop_all(&root, &host),
        Action::Scan => {
            let installed = args.installed_exe.unwrap_or_default();
            let scan = scan_installed(&host, &installed)?;
            let failures = scan
                .others
                .iter()
                .map(|occupant| {
                    format!(
                        "pid {} runs {} ({:?}); close it, then retry",
                        occupant.pid,
                        installed.display(),
                        occupant.role
                    )
                })
                .collect::<Vec<_>>();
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

#[derive(Serialize)]
struct StepReport {
    definition: String,
    stop: Option<std::result::Result<StepOutcome, String>>,
    remove: Option<std::result::Result<StepOutcome, String>>,
}

/// Steps 1-4 of rev 6.1 §3 (what `--stop-for-update` will do): discover;
/// refuse on any blocker; record the running set; stop and delete every
/// definition of this root; reload systemd; probe every listen.
fn stop_all(root: &std::path::Path, host: &dyn Host) -> (serde_json::Value, Vec<String>) {
    let discovery: Discovery = discover(root, host, &provisional_verdict);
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
    let mut steps = Vec::new();
    let mut units_changed = false;
    // `stopped: <dir>` of the one-liner contract: environments whose
    // service this run actually stopped.
    let mut stopped_dirs = Vec::new();
    for definition in discovery
        .definitions
        .iter()
        .filter(|definition| definition.owned())
    {
        let mut step = StepReport {
            definition: definition.describe(),
            stop: None,
            remove: None,
        };
        let stopped = stop_definition(root, definition, host);
        let stopped_ok = stopped.is_ok();
        if matches!(stopped, Ok(StepOutcome::Done))
            && let Some(dir) = definition.environment_dir(root)
        {
            stopped_dirs.push(dir);
        }
        step.stop = Some(stopped.map_err(|error| format!("{error:#}")));
        if stopped_ok {
            let removed = remove_definition(root, definition, host);
            if removed.is_ok() && matches!(definition.kind, super::Kind::SystemdUnit { .. }) {
                units_changed = true;
            }
            step.remove = Some(removed.map_err(|error| format!("{error:#}")));
        }
        for result in [&step.stop, &step.remove].into_iter().flatten() {
            if let Err(error) = result {
                failures.push(format!("{}: {error}", step.definition));
            }
        }
        steps.push(step);
    }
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
            "steps": steps,
            "stopped": stopped_dirs,
            "daemon_reload": reload.is_ok(),
            "ports": ports,
            "changed": true,
        }),
        failures,
    )
}
