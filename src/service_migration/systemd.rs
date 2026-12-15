//! systemd user units of 0.2.x: what the manager reports and what the unit
//! file says (`render_user_service`, shapes doc §2).

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

/// Properties [`super::Host::systemd_show`] asks for.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) const SHOW_PROPERTIES: &str =
    "LoadState,ActiveState,MainPID,ExecStart,Environment,FragmentPath";

/// `Key=Value` lines of `systemctl show`. A property this code reads that
/// appears twice is refused (rev 6.1 S1: never pick one of two answers).
pub(crate) fn parse_show(text: &str) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if map.insert(key.to_string(), value.to_string()).is_some()
            && SHOW_PROPERTIES.split(',').any(|known| known == key)
        {
            bail!("systemctl show reports {key} twice");
        }
    }
    Ok(map)
}

/// The manager's view of one unit.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Load {
    Loaded,
    NotFound,
    /// Masked, broken, or something this code does not know: never guessed.
    Other(String),
}

pub(crate) fn load_state(show: &BTreeMap<String, String>) -> Load {
    match show.get("LoadState").map(String::as_str) {
        Some("loaded") => Load::Loaded,
        Some("not-found") => Load::NotFound,
        Some(other) => Load::Other(other.to_string()),
        None => Load::Other("no LoadState in the manager's answer".into()),
    }
}

/// Running (or about to): `active`, `activating` (including the
/// auto-restart wait), `reloading`, `deactivating`. Stopped: `inactive`,
/// `failed`. Anything else is not guessed.
pub(crate) fn active(show: &BTreeMap<String, String>) -> Result<bool> {
    match show.get("ActiveState").map(String::as_str) {
        Some("active" | "activating" | "reloading" | "deactivating") => Ok(true),
        Some("inactive" | "failed") => Ok(false),
        Some(other) => bail!("unexpected ActiveState {other:?}"),
        None => bail!("no ActiveState in the manager's answer"),
    }
}

/// After `disable --now`: stopped only when the manager no longer knows the
/// unit or reports it loaded and inactive/failed. An unknown LoadState, a
/// masked unit or an empty answer is not a successful stop (rev 6.1 S1).
pub(crate) fn stopped(show: &BTreeMap<String, String>) -> Result<()> {
    match load_state(show) {
        Load::NotFound => Ok(()),
        Load::Loaded if !active(show)? => Ok(()),
        Load::Loaded => bail!("still active"),
        Load::Other(state) => bail!("LoadState {state:?} after the stop"),
    }
}

pub(crate) fn main_pid(show: &BTreeMap<String, String>) -> Option<u32> {
    show.get("MainPID")
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|pid| *pid != 0)
}

/// The command line of the one `ExecStart=` the manager reports, e.g.
/// `{ path=/p ; argv[]=/p --instance-dir /d ; ignore_errors=no ; … }`.
/// systemd quotes arguments with special characters (double quotes,
/// backslash escapes); without that quoting a space-containing path
/// splits into more arguments and the caller refuses it.
pub(crate) fn exec_start_argv(value: &str) -> Result<Vec<String>> {
    let value = value.trim();
    if value.is_empty() {
        bail!("the manager reports no ExecStart");
    }
    if value.matches("argv[]=").count() != 1 {
        bail!("expected exactly one ExecStart, got {value:?}");
    }
    let (_, rest) = value
        .split_once("argv[]=")
        .context("ExecStart without argv")?;
    let (argv, _) = rest
        .split_once(" ; ")
        .context("ExecStart argv is not terminated")?;
    split_words(argv)
}

/// The `Environment=` property: assignments separated by spaces, quoted
/// like [`exec_start_argv`].
pub(crate) fn environment(value: &str) -> Result<Vec<String>> {
    split_words(value.trim())
}

/// Words separated by spaces; double-quoted words with `\` escapes.
pub(crate) fn split_words(text: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = text.chars().peekable();
    loop {
        while chars.peek() == Some(&' ') {
            chars.next();
        }
        let Some(&first) = chars.peek() else {
            return Ok(words);
        };
        let mut word = String::new();
        if first == '"' {
            chars.next();
            loop {
                match chars.next() {
                    Some('"') => break,
                    Some('\\') => word.push(chars.next().context("unterminated escape")?),
                    Some(ch) => word.push(ch),
                    None => bail!("unterminated quoted word in {text:?}"),
                }
            }
            if chars.peek().is_some_and(|ch| *ch != ' ') {
                bail!("text after a quoted word in {text:?}");
            }
        } else {
            while let Some(&ch) = chars.peek() {
                if ch == ' ' {
                    break;
                }
                if ch == '"' || ch == '\\' {
                    bail!("unexpected quoting in {text:?}");
                }
                word.push(ch);
                chars.next();
            }
        }
        words.push(word);
    }
}

/// The directory a unit serves: `ExecStart=<program> --instance-dir <dir>`
/// and exactly one environment assignment `<home var>=<dir>` naming the
/// same directory.
pub(crate) fn served_dir(
    argv: &[String],
    environment: &[String],
    home_var: &str,
) -> Result<String> {
    let [program, flag, dir] = argv else {
        bail!("ExecStart is not `<program> --instance-dir <dir>`: {argv:?}");
    };
    // A Unix path whatever platform judges it (the tests run everywhere).
    if !program.starts_with('/') {
        bail!("ExecStart program {program:?} is not an absolute path");
    }
    if flag != "--instance-dir" {
        bail!("ExecStart is not `<program> --instance-dir <dir>`: {argv:?}");
    }
    let [assignment] = environment else {
        bail!("expected exactly one environment assignment, got {environment:?}");
    };
    let value = assignment
        .strip_prefix(home_var)
        .and_then(|rest| rest.strip_prefix('='))
        .with_context(|| format!("the environment does not set {home_var}"))?;
    if value != dir {
        bail!("{home_var}={value} differs from --instance-dir {dir}");
    }
    Ok(dir.clone())
}

/// Strict reading of a unit file 0.2.x wrote: in `[Service]` exactly one
/// `Environment=` and one `ExecStart=`, both in `render_user_service`'s
/// quoting; no line continuations.
pub(crate) fn unit_file_dir(text: &str, home_var: &str) -> Result<String> {
    let mut section = "";
    let mut environment = Vec::new();
    let mut exec_start = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.ends_with('\\') {
            bail!("the unit uses line continuations");
        }
        if line.starts_with('[') {
            section = line;
            continue;
        }
        if section != "[Service]" {
            continue;
        }
        if let Some(value) = line.strip_prefix("Environment=") {
            environment.push(value);
        } else if let Some(value) = line.strip_prefix("ExecStart=") {
            exec_start.push(value);
        }
    }
    let ([environment], [exec_start]) = (environment.as_slice(), exec_start.as_slice()) else {
        bail!("expected exactly one Environment= and one ExecStart= in [Service]");
    };
    served_dir(
        &split_words(exec_start)?,
        &split_words(environment)?,
        home_var,
    )
}
