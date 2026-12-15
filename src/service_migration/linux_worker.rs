//! The Linux detached worker's state file and identity (shapes doc §3).

use anyhow::{Result, bail};
use serde::Deserialize;

/// `<env>/<pid file>` as 0.2.x writes it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub(crate) struct State {
    pub(crate) schema_version: u32,
    pub(crate) pid: u32,
    pub(crate) start_time_ticks: u64,
    #[serde(default)]
    pub(crate) instance: Option<String>,
}

pub(crate) fn parse_state(raw: &str) -> Result<State> {
    let state: State = serde_json::from_str(raw)?;
    if state.schema_version != 1 || state.pid <= 1 || state.start_time_ticks == 0 {
        bail!("not a background state this program wrote");
    }
    Ok(state)
}

/// What a recorded worker's pid is now (rev 6.1 S1, three states).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Identity {
    /// No such process, a process started at another time (pid reused), or
    /// an exited zombie whose threads are all gone.
    GoneOrReused,
    /// Same start time, not a zombie, the worker argument on its command
    /// line (0.2.1 `linux_background_state_matches_at` without the
    /// directory check; ownership is decided separately).
    VerifiedWorker,
    /// Same start time but it cannot be shown to be the worker: an empty or
    /// other command line, or (measured in the 0.2.1 harness right after
    /// SIGTERM) a zombie leader whose other threads still run and hold the
    /// listener. Refused at discovery; a stop keeps waiting on it.
    Unknown(String),
}

pub(crate) fn identity(state: &State, process: Option<&super::LinuxProcess>) -> Identity {
    let Some(process) = process else {
        return Identity::GoneOrReused;
    };
    if process.start_ticks != state.start_time_ticks {
        return Identity::GoneOrReused;
    }
    if process.zombie {
        return if process.threads > 1 {
            Identity::Unknown(format!(
                "pid {} has exited its main thread but {} threads still run",
                state.pid,
                process.threads - 1
            ))
        } else {
            Identity::GoneOrReused
        };
    }
    if !process.worker_marker {
        return Identity::Unknown(format!(
            "pid {} started at the recorded time but its command line is not the worker's",
            state.pid
        ));
    }
    Identity::VerifiedWorker
}
