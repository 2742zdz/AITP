//! The Windows worker's state file (shapes doc §5) and the scan of the
//! processes that run the installed program (rev 6.1 §4).

use super::{Host, ProcessRow};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// `<env>/<pid file>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum State {
    /// `{"version":2,"pid":N,"created":<FILETIME>,"instance":"<dir>"}`,
    /// written by every release.
    V2 {
        pid: u32,
        created: u64,
        instance: String,
    },
    /// A bare decimal pid: read by 0.2.x for upgrades, never written by
    /// any release; its identity cannot be proved.
    Bare(u32),
}

#[derive(Deserialize)]
struct V2 {
    version: u32,
    pid: u32,
    created: u64,
    instance: String,
}

pub(crate) fn parse_state(raw: &str) -> Result<State> {
    if let Ok(state) = serde_json::from_str::<V2>(raw) {
        if state.version != 2 || state.pid <= 1 {
            bail!("not a background state this program wrote");
        }
        return Ok(State::V2 {
            pid: state.pid,
            created: state.created,
            instance: state.instance,
        });
    }
    let pid = raw
        .trim()
        .parse::<u32>()
        .context("not a background state this program wrote")?;
    if pid <= 1 {
        bail!("not a background state this program wrote");
    }
    Ok(State::Bare(pid))
}

/// What a process running the installed program is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "role", content = "detail", rename_all = "snake_case")]
pub(crate) enum OccupantRole {
    /// `__run-background-proxy [--instance-v2]`: an old worker.
    Worker,
    /// `__service`: the single service.
    Supervisor,
    /// `claude` / `codex`: a launcher waiting for its session.
    Launcher(String),
    Ui,
    Logs,
    /// No command: the proxy in the foreground.
    Foreground,
    /// Another command (detail: the command word).
    Other(String),
    /// Its executable path cannot be read (elevated, another user).
    Unidentified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Occupant {
    pub(crate) pid: u32,
    pub(crate) role: OccupantRole,
    pub(crate) executable: Option<String>,
    pub(crate) command_line: Option<String>,
}

/// The processes that keep the installed program busy, split the way the
/// one-liner needs: workers can be stopped through their records; every
/// other occupant is listed and the run fails (rev 6.1 §4).
#[derive(Debug, Default, Serialize)]
pub(crate) struct ExeScan {
    pub(crate) workers: Vec<Occupant>,
    pub(crate) others: Vec<Occupant>,
}

/// Processes running `installed` (or a copy the setup script renamed
/// aside next to it, `.<binary>.replace.<guid>.bak`), except this one,
/// judged by their **current image path** (rev 6.2 §10: a renamed-aside old
/// process must not look like the installed program, and other products'
/// workers share the `__run-background-proxy` command line). A process of
/// the program's image name whose path cannot be read counts as an
/// occupant of unknown role (unknown refuses).
pub(crate) fn scan_installed(host: &dyn Host, installed: &Path) -> Result<ExeScan> {
    let rows = host.windows_program_processes()?;
    Ok(classify(&rows, installed, std::process::id()))
}

pub(crate) fn classify(rows: &[ProcessRow], installed: &Path, own_pid: u32) -> ExeScan {
    let mut scan = ExeScan::default();
    for row in rows.iter().filter(|row| row.pid != own_pid) {
        let role = match &row.executable {
            None => OccupantRole::Unidentified,
            Some(path) if same_program(path, installed) => role_of(row.command_line.as_deref()),
            Some(_) => continue,
        };
        let occupant = Occupant {
            pid: row.pid,
            role,
            executable: row.executable.clone(),
            command_line: row.command_line.clone(),
        };
        if occupant.role == OccupantRole::Worker {
            scan.workers.push(occupant);
        } else {
            scan.others.push(occupant);
        }
    }
    scan
}

/// `path` is the installed program, or the renamed-aside copy of it
/// (case-insensitive, `\\?\` prefix ignored).
fn same_program(path: &str, installed: &Path) -> bool {
    let plain = |text: &str| {
        text.strip_prefix(r"\\?\")
            .unwrap_or(text)
            .replace('/', "\\")
            .to_lowercase()
    };
    let path = plain(path);
    let installed = plain(&installed.to_string_lossy());
    if path == installed {
        return true;
    }
    let (Some((dir, name)), Some((installed_dir, _))) =
        (path.rsplit_once('\\'), installed.rsplit_once('\\'))
    else {
        return false;
    };
    let aside = format!(".{}.replace.", crate::BRAND.binary_name.to_lowercase());
    dir == installed_dir && name.starts_with(&aside) && name.ends_with(".bak")
}

/// The command of a program command line (selector options skipped).
fn role_of(command_line: Option<&str>) -> OccupantRole {
    let Some(command_line) = command_line else {
        return OccupantRole::Unidentified;
    };
    let words = command_words(command_line);
    let mut args = words.iter().skip(1).map(String::as_str);
    let command = loop {
        match args.next() {
            Some("--environment" | "--instance-dir") => {
                args.next();
            }
            Some(word)
                if word.starts_with("--environment=") || word.starts_with("--instance-dir=") => {}
            other => break other,
        }
    };
    match command {
        None | Some("-v" | "--verbose") => OccupantRole::Foreground,
        Some("__run-background-proxy") => OccupantRole::Worker,
        Some("__service") => OccupantRole::Supervisor,
        Some(word @ ("claude" | "codex")) => OccupantRole::Launcher(word.to_string()),
        Some("ui") => OccupantRole::Ui,
        Some("logs") => OccupantRole::Logs,
        Some(other) => OccupantRole::Other(other.to_string()),
    }
}

/// Words of a Windows command line (CommandLineToArgvW rules for quotes
/// and backslashes).
fn command_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.peek().is_some_and(|ch| ch.is_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            return words;
        }
        let mut word = String::new();
        let mut quoted = false;
        while let Some(&ch) = chars.peek() {
            if ch.is_whitespace() && !quoted {
                break;
            }
            chars.next();
            match ch {
                '\\' => {
                    let mut slashes = 1;
                    while chars.peek() == Some(&'\\') {
                        chars.next();
                        slashes += 1;
                    }
                    if chars.peek() == Some(&'"') {
                        word.extend(std::iter::repeat_n('\\', slashes / 2));
                        if slashes % 2 == 1 {
                            chars.next();
                            word.push('"');
                        }
                    } else {
                        word.extend(std::iter::repeat_n('\\', slashes));
                    }
                }
                '"' => quoted = !quoted,
                other => word.push(other),
            }
        }
        words.push(word);
    }
}
