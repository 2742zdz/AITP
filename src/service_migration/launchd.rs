//! LaunchAgents of 0.2.x: `launchctl print` output and the plist
//! `render_launchd_plist` writes (shapes doc §4).

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;

/// What `launchctl print gui/<uid>/<label>` reports.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Printed {
    pub(crate) arguments: Vec<String>,
    pub(crate) environment: BTreeMap<String, String>,
    pub(crate) running: bool,
    pub(crate) pid: Option<u32>,
}

/// What `launchctl print` exiting with `code` means (rev 6.2 §10, measured
/// on macOS 15): exit 113 is "Could not find service … in domain", i.e. not
/// loaded; success is loaded; anything else is a failed query (S1: never
/// read as "not loaded").
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) enum PrintExit {
    Loaded,
    NotLoaded,
    Failed,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn print_exit(success: bool, code: Option<i32>) -> PrintExit {
    match (success, code) {
        (true, _) => PrintExit::Loaded,
        (false, Some(113)) => PrintExit::NotLoaded,
        _ => PrintExit::Failed,
    }
}

/// Reads the `arguments = {…}` and `environment = {…}` blocks, `state =`
/// and `pid =` of `launchctl print`. Nested blocks of other names
/// (`inherited environment`, `default environment`, …) are skipped. Only
/// the tab indentation is removed, never part of a value; output that ends
/// before the service block closes, or that repeats a field, is refused.
pub(crate) fn parse_print(text: &str) -> Result<Printed> {
    let unindent = |line: &str| {
        line.trim_start_matches('\t')
            .trim_end_matches('\r')
            .to_string()
    };
    let mut arguments: Option<Vec<String>> = None;
    let mut environment: Option<BTreeMap<String, String>> = None;
    let mut state: Option<String> = None;
    let mut pid: Option<Option<u32>> = None;
    let mut lines = text.lines().map(unindent);
    let mut opened = false;
    let mut closed = false;
    let block = |lines: &mut dyn Iterator<Item = String>, name: &str| -> Result<Vec<String>> {
        let mut values = Vec::new();
        #[allow(clippy::while_let_on_iterator)]
        while let Some(line) = lines.next() {
            if line == "}" {
                return Ok(values);
            }
            values.push(line);
        }
        bail!("launchctl print ends inside the {name} block")
    };
    while let Some(line) = lines.next() {
        if !opened {
            opened = line.ends_with(" = {");
            continue;
        }
        if closed {
            if !line.is_empty() {
                bail!("launchctl print shows text after the service block");
            }
            continue;
        }
        match line.as_str() {
            "}" => closed = true,
            "arguments = {" => {
                if arguments.replace(block(&mut lines, "arguments")?).is_some() {
                    bail!("launchctl print shows more than one arguments block");
                }
            }
            "environment = {" => {
                let mut values = BTreeMap::new();
                for entry in block(&mut lines, "environment")? {
                    let (key, value) = entry
                        .split_once(" => ")
                        .with_context(|| format!("unexpected environment line {entry:?}"))?;
                    if values.insert(key.to_string(), value.to_string()).is_some() {
                        bail!("launchctl print sets {key} twice");
                    }
                }
                if environment.replace(values).is_some() {
                    bail!("launchctl print shows more than one environment block");
                }
            }
            other if other.ends_with(" = {") => {
                // A nested block of another name: skip it (count braces).
                let mut depth = 1;
                let mut ended = false;
                for line in lines.by_ref() {
                    if line.ends_with(" = {") {
                        depth += 1;
                    } else if line == "}" {
                        depth -= 1;
                        if depth == 0 {
                            ended = true;
                            break;
                        }
                    }
                }
                if !ended {
                    bail!("launchctl print ends inside a nested block");
                }
            }
            other => {
                if let Some(value) = other.strip_prefix("state = ") {
                    if state.replace(value.to_string()).is_some() {
                        bail!("launchctl print shows state twice");
                    }
                } else if let Some(value) = other.strip_prefix("pid = ") {
                    let parsed = value
                        .parse::<u32>()
                        .with_context(|| format!("unexpected pid {value:?} in launchctl print"))?;
                    if pid.replace(Some(parsed)).is_some() {
                        bail!("launchctl print shows pid twice");
                    }
                }
            }
        }
    }
    if !closed {
        bail!("launchctl print output is truncated");
    }
    Ok(Printed {
        arguments: arguments.context("launchctl print shows no arguments")?,
        environment: environment.unwrap_or_default(),
        running: state.as_deref() == Some("running"),
        pid: pid.flatten(),
    })
}

/// The directory an agent serves: arguments `<program> --instance-dir
/// <dir>` and the environment variable `<home var>` equal to `<dir>`.
pub(crate) fn served_dir(
    arguments: &[String],
    environment: &BTreeMap<String, String>,
    home_var: &str,
) -> Result<String> {
    let [program, flag, dir] = arguments else {
        bail!("arguments are not `<program> --instance-dir <dir>`: {arguments:?}");
    };
    // A Unix path whatever platform judges it (the tests run everywhere).
    if !program.starts_with('/') {
        bail!("program {program:?} is not an absolute path");
    }
    if flag != "--instance-dir" {
        bail!("arguments are not `<program> --instance-dir <dir>`: {arguments:?}");
    }
    match environment.get(home_var) {
        Some(value) if value == dir => Ok(dir.clone()),
        Some(value) => bail!("{home_var}={value} differs from --instance-dir {dir}"),
        None => bail!("the agent does not set {home_var}"),
    }
}

/// A plist value (the subset 0.2.x writes).
#[derive(Debug, PartialEq, Eq)]
enum Value {
    String(String),
    Bool(bool),
    Array(Vec<Value>),
    Dict(Vec<(String, Value)>),
}

/// Strict reading of a plist 0.2.x wrote: a dict with exactly the keys
/// `render_launchd_plist` writes, `Label` equal to `label`, three program
/// arguments with `--instance-dir` in the middle and an environment of
/// exactly `<home var>` equal to that directory.
pub(crate) fn plist_dir(text: &str, label: &str, home_var: &str) -> Result<String> {
    let Value::Dict(entries) = parse_plist(text)? else {
        bail!("the plist is not a dictionary");
    };
    let mut keys = entries
        .iter()
        .map(|(key, _)| key.as_str())
        .collect::<Vec<_>>();
    keys.sort_unstable();
    let mut expected = [
        "EnvironmentVariables",
        "KeepAlive",
        "Label",
        "ProgramArguments",
        "RunAtLoad",
        "StandardErrorPath",
        "StandardOutPath",
        "WorkingDirectory",
    ];
    expected.sort_unstable();
    if keys != expected {
        bail!("unexpected plist keys {keys:?}");
    }
    let get = |name: &str| {
        entries
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    };
    match get("Label") {
        Some(Value::String(value)) if value == label => {}
        other => bail!("Label {other:?} is not {label}"),
    }
    let Some(Value::Array(arguments)) = get("ProgramArguments") else {
        bail!("ProgramArguments is not an array");
    };
    let arguments = arguments
        .iter()
        .map(|value| match value {
            Value::String(text) => Ok(text.clone()),
            other => bail!("program argument {other:?} is not a string"),
        })
        .collect::<Result<Vec<_>>>()?;
    let Some(Value::Dict(variables)) = get("EnvironmentVariables") else {
        bail!("EnvironmentVariables is not a dictionary");
    };
    let mut environment = BTreeMap::new();
    for (key, value) in variables {
        let Value::String(value) = value else {
            bail!("environment value of {key} is not a string");
        };
        environment.insert(key.clone(), value.clone());
    }
    if environment.len() != 1 {
        bail!("expected exactly one environment variable, got {environment:?}");
    }
    served_dir(&arguments, &environment, home_var)
}

fn parse_plist(text: &str) -> Result<Value> {
    let mut tokens = Tokens::new(text);
    let mut prolog = true;
    while prolog {
        match tokens.peek_tag()? {
            Some(tag) if tag.starts_with('?') || tag.starts_with('!') => {
                tokens.next_tag()?;
            }
            _ => prolog = false,
        }
    }
    let open = tokens.next_tag()?.context("empty plist")?;
    if open != "plist version=\"1.0\"" && open != "plist" {
        bail!("not a plist: <{open}>");
    }
    let value = parse_value(&mut tokens)?;
    tokens.expect("/plist")?;
    tokens.end()?;
    Ok(value)
}

fn parse_value(tokens: &mut Tokens) -> Result<Value> {
    let tag = tokens.next_tag()?.context("missing plist value")?;
    match tag.as_str() {
        "string" => {
            let text = tokens.text_until("string")?;
            Ok(Value::String(text))
        }
        "string/" => Ok(Value::String(String::new())),
        "true/" => Ok(Value::Bool(true)),
        "false/" => Ok(Value::Bool(false)),
        "array" => {
            let mut items = Vec::new();
            while tokens.peek_tag()?.as_deref() != Some("/array") {
                items.push(parse_value(tokens)?);
            }
            tokens.expect("/array")?;
            Ok(Value::Array(items))
        }
        "dict" => {
            let mut entries: Vec<(String, Value)> = Vec::new();
            while tokens.peek_tag()?.as_deref() != Some("/dict") {
                tokens.expect("key")?;
                let key = tokens.text_until("key")?;
                if entries.iter().any(|(known, _)| *known == key) {
                    bail!("duplicate plist key {key}");
                }
                let value = parse_value(tokens)?;
                entries.push((key, value));
            }
            tokens.expect("/dict")?;
            Ok(Value::Dict(entries))
        }
        other => bail!("unsupported plist element <{other}>"),
    }
}

/// Tags and text of a small XML document; whitespace between tags is
/// ignored, any other text outside `<string>`/`<key>` is an error.
struct Tokens<'a> {
    rest: &'a str,
}

impl<'a> Tokens<'a> {
    fn new(text: &'a str) -> Self {
        Self { rest: text }
    }

    fn skip_space(&mut self) -> Result<()> {
        let trimmed = self.rest.trim_start();
        if !trimmed.is_empty() && !trimmed.starts_with('<') {
            bail!(
                "unexpected text in plist: {:?}",
                trimmed.chars().take(40).collect::<String>()
            );
        }
        self.rest = trimmed;
        Ok(())
    }

    fn peek_tag(&mut self) -> Result<Option<String>> {
        self.skip_space()?;
        if self.rest.is_empty() {
            return Ok(None);
        }
        let end = self.rest.find('>').context("unterminated tag")?;
        Ok(Some(self.rest[1..end].trim().to_string()))
    }

    fn next_tag(&mut self) -> Result<Option<String>> {
        let tag = self.peek_tag()?;
        if tag.is_some() {
            let end = self.rest.find('>').context("unterminated tag")?;
            self.rest = &self.rest[end + 1..];
        }
        Ok(tag)
    }

    fn expect(&mut self, name: &str) -> Result<()> {
        match self.next_tag()? {
            Some(tag) if tag == name => Ok(()),
            other => bail!("expected <{name}>, got {other:?}"),
        }
    }

    fn text_until(&mut self, name: &str) -> Result<String> {
        let close = format!("</{name}>");
        let end = self
            .rest
            .find(&close)
            .with_context(|| format!("unterminated <{name}>"))?;
        let raw = &self.rest[..end];
        if raw.contains('<') {
            bail!("markup inside <{name}>");
        }
        self.rest = &self.rest[end + close.len()..];
        unescape(raw)
    }

    fn end(&mut self) -> Result<()> {
        self.skip_space()?;
        if !self.rest.is_empty() {
            bail!("content after the plist");
        }
        Ok(())
    }
}

fn unescape(raw: &str) -> Result<String> {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        rest = &rest[index..];
        let end = rest.find(';').context("unterminated entity")?;
        out.push(match &rest[..=end] {
            "&amp;" => '&',
            "&lt;" => '<',
            "&gt;" => '>',
            "&quot;" => '"',
            "&apos;" => '\'',
            other => bail!("unsupported entity {other}"),
        });
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
