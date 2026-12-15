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

/// One process of the scan. The report names the pid, the image path, the
/// role and the command word only, never the full command line (it may
/// carry arguments a user typed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Occupant {
    pub(crate) pid: u32,
    pub(crate) role: OccupantRole,
    pub(crate) executable: Option<String>,
    /// Its image is the installed program itself or a legal renamed-aside
    /// copy of it ([`is_legal_aside_name`]) in the same directory: the
    /// evidence `--stop-for-update` needs before it stops a recorded worker.
    #[serde(skip)]
    pub(crate) legal_image: bool,
}

/// The processes that keep the installed program busy, split the way the
/// one-liner needs: workers can be stopped through their records; every
/// other occupant is listed and the run fails (rev 6.1 §4).
#[derive(Debug, Default, Serialize)]
pub(crate) struct ExeScan {
    pub(crate) workers: Vec<Occupant>,
    pub(crate) others: Vec<Occupant>,
}

impl ExeScan {
    /// Before the replacement (`--stop-for-update`): workers are stopped
    /// through their records, so only the other occupants refuse.
    pub(crate) fn blocks_stop_for_update(&self) -> bool {
        !self.others.is_empty()
    }

    /// After the replacement: nothing at all may still run the installed
    /// program or a renamed-aside copy of it.
    pub(crate) fn blocks_after_replace(&self) -> bool {
        !self.workers.is_empty() || !self.others.is_empty()
    }
}

/// Processes running `installed` (or a copy the setup script renamed
/// aside next to it, `.<binary>.replace.<guid>.bak`), except this one,
/// judged by their **current image path** (rev 6.2 §10: a renamed-aside old
/// process must not look like the installed program, and other products'
/// workers share the `__run-background-proxy` command line). Paths are
/// compared after resolving them (long names, `..`, verbatim prefix); a
/// process of the program's image name whose path cannot be read or
/// resolved counts as an occupant of unknown role (unknown refuses).
pub(crate) fn scan_installed(host: &dyn Host, installed: &Path) -> Result<ExeScan> {
    let rows = host.windows_program_processes()?;
    let (resolved, sure) = resolve_installed(installed);
    Ok(classify(&rows, &resolved, sure, std::process::id()))
}

/// The installed program's path resolved on disk (long names): the file
/// itself, else its directory (the program may be renamed aside right
/// now) plus its name. `false`: neither resolves, the text is only
/// normalized, and nothing can be told apart by path.
fn resolve_installed(installed: &Path) -> (String, bool) {
    if let Ok(path) = std::fs::canonicalize(installed) {
        return (normalize_path(&path.to_string_lossy()), true);
    }
    if let (Some(dir), Some(name)) = (installed.parent(), installed.file_name())
        && let Ok(dir) = std::fs::canonicalize(dir)
    {
        return (normalize_path(&dir.join(name).to_string_lossy()), true);
    }
    (normalize_path(&installed.to_string_lossy()), false)
}

/// A Windows path as text, for comparison: verbatim prefix removed
/// (`\\?\UNC\` becomes `\\`), `/` as `\`, `.` dropped, `..` applied,
/// lower case.
pub(crate) fn normalize_path(text: &str) -> String {
    let text = if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        text.strip_prefix(r"\\?\").unwrap_or(text).to_string()
    };
    let text = text.replace('/', "\\");
    let (prefix, rest) = if let Some(rest) = text.strip_prefix(r"\\") {
        (r"\\", rest)
    } else {
        ("", text.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                // Never above the drive or share.
                if parts.len() > 1 {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    format!("{prefix}{}", parts.join("\\")).to_lowercase()
}

/// `installed_resolved`: `installed` was resolved on disk; when it was
/// not, every process that could be the program (same name, aside name,
/// short name) is of unknown role, never told apart by text.
pub(crate) fn classify(
    rows: &[ProcessRow],
    installed: &str,
    installed_resolved: bool,
    own_pid: u32,
) -> ExeScan {
    let mut scan = ExeScan::default();
    let installed = normalize_path(installed);
    for row in rows.iter().filter(|row| row.pid != own_pid) {
        let mut image = None;
        let role = match (&row.executable, &row.resolved) {
            (None, _) => OccupantRole::Unidentified,
            (Some(path), resolved) if !installed_resolved => {
                let path = normalize_path(resolved.as_deref().unwrap_or(path));
                if same_program(&path, &installed) || same_file_name(&path, &installed) {
                    OccupantRole::Unidentified
                } else {
                    continue;
                }
            }
            (Some(_), Some(resolved)) if same_program(&normalize_path(resolved), &installed) => {
                image = Some(normalize_path(resolved));
                role_of(row.command_line.as_deref())
            }
            (Some(_), Some(_)) => continue,
            // Not resolvable on disk: the text form decides, and a name that
            // could be the program (short name, odd spelling) is unknown.
            (Some(path), None) => {
                let path = normalize_path(path);
                if same_program(&path, &installed) {
                    image = Some(path);
                    role_of(row.command_line.as_deref())
                } else if same_file_name(&path, &installed) {
                    OccupantRole::Unidentified
                } else {
                    continue;
                }
            }
        };
        let occupant = Occupant {
            pid: row.pid,
            role,
            executable: row.executable.clone(),
            legal_image: image.is_some_and(|image| legal_image(&image, &installed)),
        };
        if occupant.role == OccupantRole::Worker {
            scan.workers.push(occupant);
        } else {
            scan.others.push(occupant);
        }
    }
    scan
}

/// Both normalized: `path` is the installed program, or the renamed-aside
/// copy of it in the same directory.
fn same_program(path: &str, installed: &str) -> bool {
    if path == installed {
        return true;
    }
    let (Some((dir, name)), Some((installed_dir, _))) =
        (path.rsplit_once('\\'), installed.rsplit_once('\\'))
    else {
        return false;
    };
    dir == installed_dir && is_aside_name(name)
}

/// Both normalized: `image` is the installed program or a legal
/// renamed-aside copy of it in the same directory.
fn legal_image(image: &str, installed: &str) -> bool {
    if image == installed {
        return true;
    }
    match (image.rsplit_once('\\'), installed.rsplit_once('\\')) {
        (Some((dir, name)), Some((installed_dir, _))) => {
            dir == installed_dir && is_legal_aside_name(name)
        }
        _ => false,
    }
}

/// The exact name the setup script gives the program it renames aside:
/// `.<binary>.replace.<32 lowercase hex>.bak` (a GUID without dashes).
pub(crate) fn is_legal_aside_name(name: &str) -> bool {
    let prefix = format!(".{}.replace.", crate::BRAND.binary_name.to_lowercase());
    name.strip_prefix(&prefix)
        .and_then(|rest| rest.strip_suffix(".bak"))
        .is_some_and(|guid| {
            guid.len() == 32
                && guid
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
}

fn is_aside_name(name: &str) -> bool {
    let aside = format!(".{}.replace.", crate::BRAND.binary_name.to_lowercase());
    name.starts_with(&aside) && name.ends_with(".bak")
}

/// Same file name as the program, or an aside name, in any directory.
fn same_file_name(path: &str, installed: &str) -> bool {
    let name = path.rsplit('\\').next().unwrap_or(path);
    let installed_name = installed.rsplit('\\').next().unwrap_or(installed);
    name == installed_name || is_aside_name(name) || name.contains('~')
}

/// The command of a program command line (selector options skipped). The
/// worker is exactly what 0.2.x spawns: `__run-background-proxy` alone or
/// with `--instance-v2`; anything else with that word is another command.
fn role_of(command_line: Option<&str>) -> OccupantRole {
    let Some(command_line) = command_line else {
        return OccupantRole::Unidentified;
    };
    let words = command_words(command_line);
    let args = words.iter().skip(1).map(String::as_str).collect::<Vec<_>>();
    match args.as_slice() {
        ["__run-background-proxy"] | ["__run-background-proxy", "--instance-v2"] => {
            return OccupantRole::Worker;
        }
        ["__run-background-proxy", ..] => {
            return OccupantRole::Other("__run-background-proxy".into());
        }
        _ => {}
    }
    let mut args = args.into_iter();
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
        Some("__service") => OccupantRole::Supervisor,
        Some(word @ ("claude" | "codex")) => OccupantRole::Launcher(word.to_string()),
        Some("ui") => OccupantRole::Ui,
        Some("logs") => OccupantRole::Logs,
        Some(other) => OccupantRole::Other(other.to_string()),
    }
}

/// Win32 error codes of `OpenProcess`, as the migration reads them (rev
/// 6.1 S1): only "no such process" (`ERROR_INVALID_PARAMETER`) means gone;
/// access denied and everything else is an error, never "gone".
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) enum OpenFailure {
    NoSuchProcess,
    /// Try again with query rights only (`ERROR_ACCESS_DENIED` for the
    /// full rights).
    RetryLimited,
    Error(i32),
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const ERROR_ACCESS_DENIED: i32 = 5;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const ERROR_INVALID_PARAMETER: i32 = 87;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const STILL_ACTIVE: u32 = 259;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WAIT_OBJECT_0: u32 = 0;
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) const WAIT_TIMEOUT: u32 = 258;

/// `first`: the error of the open with the wanted rights; `limited`: the
/// error of the retry with query rights only.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn open_failure(first: i32, limited: Option<i32>) -> OpenFailure {
    match (first, limited) {
        (ERROR_INVALID_PARAMETER, _) => OpenFailure::NoSuchProcess,
        (ERROR_ACCESS_DENIED, None) => OpenFailure::RetryLimited,
        (ERROR_ACCESS_DENIED, Some(ERROR_INVALID_PARAMETER)) => OpenFailure::NoSuchProcess,
        (ERROR_ACCESS_DENIED, Some(code)) => OpenFailure::Error(code),
        (code, _) => OpenFailure::Error(code),
    }
}

/// `WaitForSingleObject(handle, 0)`: running, exited, or an error.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn wait_running(result: u32, error: i32) -> Result<bool> {
    match result {
        WAIT_TIMEOUT => Ok(true),
        WAIT_OBJECT_0 => Ok(false),
        other => bail!("cannot wait on the process ({other:#x}, error {error})"),
    }
}

/// `GetExitCodeProcess` (restricted handles): running, exited, or an error.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn exit_code_running(succeeded: bool, code: u32, error: i32) -> Result<bool> {
    if !succeeded {
        bail!("cannot read the process exit code (error {error})");
    }
    Ok(code == STILL_ACTIVE)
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
