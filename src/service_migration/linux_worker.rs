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

/// The recorded worker still runs (0.2.1 `linux_background_state_matches_at`
/// without the directory check; ownership is decided separately): same pid
/// and start time, the worker argument on its command line, not a zombie.
///
/// Except (measured in the 0.2.1 harness right after SIGTERM): when the main
/// thread exits first, the leader reads `Z` and its command line reads empty
/// while the other threads still run and hold the listener. Such a process
/// is still running; pid and start time identify it.
pub(crate) fn matches(state: &State, process: Option<super::LinuxProcess>) -> bool {
    process.is_some_and(|process| {
        process.start_ticks == state.start_time_ticks
            && if process.zombie {
                process.threads > 1
            } else {
                process.worker_marker
            }
    })
}
