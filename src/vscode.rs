use crate::brand::BRAND;
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MARKER: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.markers.vscode_proxy);

pub fn certificate_trust(home: &Path, ca_cert: &Path) -> Result<bool> {
    let (program, app) = certificate_loader_program(home).context(
        "could not locate VSCode's certificate loader; editor settings were not changed",
    )?;
    inspect_certificate_trust(&program, &app, ca_cert)
}

#[cfg(windows)]
pub fn trust_windows_current_user_ca(ca_cert: &Path) -> Result<()> {
    use sha2::{Digest, Sha256};
    let raw = fs::read(ca_cert).context("could not read the public installation CA")?;
    let certificates = rustls_pemfile::certs(&mut std::io::Cursor::new(&raw))
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("could not parse the public installation CA")?;
    if certificates.len() != 1 {
        bail!("expected exactly one public installation CA");
    }
    let hash = format!("{:x}", Sha256::digest(certificates[0].as_ref()));
    let program =
        PathBuf::from(env::var_os("SystemRoot").context("Windows SystemRoot is missing")?)
            .join("System32/WindowsPowerShell/v1.0/powershell.exe");
    eprintln!(
        "Windows may show a Security Warning for the existing {brand_product} CA (SHA-256: {hash}). Confirm that certificate within 90 seconds to finish VSCode setup.",
        brand_product = BRAND.product_name
    );
    let script = crate::script_brand::render(include_str!("vscode_trust_windows.ps1"));
    let mut child = Command::new(program)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script.as_str(),
        ])
        .env(crate::script_brand::env("VSCODE_CA_PATH"), ca_cert)
        .env(crate::script_brand::env("VSCODE_CA_SHA256"), hash)
        .env_remove("PSModulePath")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("could not start Windows current-user CA trust setup")?;
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(25)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                bail!(
                    "Windows CA trust confirmation did not complete within 90 seconds; editor settings were preserved"
                );
            }
        }
    }
    let result = child.wait_with_output()?;
    let value: Value = serde_json::from_slice(&result.stdout)
        .context("Windows CA trust setup returned an invalid result")?;
    if value.get("error").and_then(Value::as_str) == Some("interactive_session_required") {
        bail!(
            "Windows CA trust needs an interactive Windows desktop; run initialization in a Windows terminal and confirm the Security Warning; editor settings were preserved"
        );
    }
    if !result.status.success()
        || value.get("current_user_only").and_then(Value::as_bool) != Some(true)
        || value.get("imported").and_then(Value::as_bool).is_none()
    {
        bail!(
            "Windows current-user CA trust could not be established; editor settings were preserved"
        );
    }
    Ok(())
}

fn inspect_certificate_trust(program: &Path, app: &Path, ca_cert: &Path) -> Result<bool> {
    let mut child = Command::new(program)
        .args(["-"])
        .arg(ca_cert)
        .arg(app)
        .env("ELECTRON_RUN_AS_NODE", "1")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("could not inspect VSCode's certificate loader")?;
    let input = (|| -> Result<()> {
        use std::io::Write;
        child
            .stdin
            .take()
            .context("certificate loader has no input")?
            .write_all(include_bytes!("vscode_certificates.js"))?;
        Ok(())
    })();
    if input.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        bail!("could not initialize VSCode's certificate inspection");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while match child.try_wait() {
        Ok(status) => status.is_none(),
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            bail!("could not wait for VSCode's certificate inspection");
        }
    } {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("VSCode's certificate inspection timed out");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let output = child.wait_with_output()?;
    let value: Value = serde_json::from_slice(&output.stdout).map_err(|_| {
        anyhow::anyhow!("VSCode's certificate inspection returned an invalid result")
    })?;
    if !output.status.success() {
        bail!(
            "VSCode's certificate loader could not verify the {brand_product} CA",
            brand_product = BRAND.product_name
        );
    }
    value
        .get("trusted")
        .and_then(Value::as_bool)
        .context("VSCode's certificate inspection returned no trust result")
}

fn certificate_loader_program(home: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut candidates = Vec::new();
    #[cfg(target_os = "macos")]
    for app in [
        PathBuf::from("/Applications/Visual Studio Code.app"),
        home.join("Applications/Visual Studio Code.app"),
    ] {
        candidates.push((
            app.join("Contents/MacOS/Code"),
            app.join("Contents/Resources/app"),
        ));
    }
    #[cfg(target_os = "windows")]
    {
        let mut roots = vec![
            env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData/Local"))
                .join("Programs/Microsoft VS Code"),
        ];
        for variable in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(root) = env::var_os(variable) {
                roots.push(PathBuf::from(root).join("Microsoft VS Code"));
            }
        }
        if let Some(portable) = env::var_os("VSCODE_PORTABLE") {
            let portable = PathBuf::from(portable);
            if portable.is_absolute()
                && let Some(root) = portable.parent()
            {
                roots.insert(0, root.to_path_buf());
            }
        }
        if let Some(search_path) = env::var_os("PATH") {
            for directory in env::split_paths(&search_path) {
                if directory.is_absolute()
                    && directory.join("code.cmd").is_file()
                    && let Some(root) = directory.parent()
                {
                    roots.push(root.to_path_buf());
                }
            }
        }
        for root in roots {
            if let Some(candidate) = windows_certificate_loader(&root) {
                candidates.push(candidate);
            }
        }
    }
    #[cfg(target_os = "linux")]
    for root in [
        "/usr/share/code",
        "/usr/lib/code",
        "/opt/visual-studio-code",
    ] {
        candidates.push((
            PathBuf::from(root).join("code"),
            PathBuf::from(root).join("resources/app"),
        ));
    }
    let agent = env::var_os("VSCODE_AGENT_FOLDER")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".vscode-server"));
    for (directory, suffix) in [
        (agent.join("cli/servers"), "server"),
        (agent.join("bin"), ""),
    ] {
        if let Ok(entries) = fs::read_dir(directory) {
            let mut roots: Vec<_> = entries
                .flatten()
                .map(|entry| entry.path().join(suffix))
                .collect();
            roots.sort();
            for root in roots.into_iter().rev() {
                candidates.push((
                    root.join(if cfg!(windows) { "node.exe" } else { "node" }),
                    root,
                ));
            }
        }
    }
    candidates
        .into_iter()
        .find(|(program, app)| program.is_file() && app.is_dir())
}

#[cfg(any(windows, test))]
fn windows_certificate_loader(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let program = root.join("Code.exe");
    if !program.is_file() {
        return None;
    }
    if let Ok(command) = fs::read_to_string(root.join("bin/code.cmd")) {
        let references: Vec<_> = command
            .split(r#""%~dp0..\"#)
            .skip(1)
            .filter_map(|part| part.split_once('"').map(|(reference, _)| reference))
            .filter(|reference| {
                *reference == r"resources\app\out\cli.js"
                    || reference.ends_with(r"\resources\app\out\cli.js")
            })
            .collect();
        if references.len() != 1 {
            return None;
        }
        let app = if references[0] == r"resources\app\out\cli.js" {
            root.join("resources/app")
        } else {
            let version = references[0].strip_suffix(r"\resources\app\out\cli.js")?;
            if !(10..=40).contains(&version.len())
                || !version
                    .chars()
                    .all(|character| character.is_ascii_hexdigit())
            {
                return None;
            }
            root.join(version).join("resources/app")
        };
        return app.join("out/cli.js").is_file().then_some((program, app));
    }
    let app = root.join("resources/app");
    app.is_dir().then_some((program, app))
}

struct Document {
    tokens: Vec<Range<usize>>,
    comments: Vec<Range<usize>>,
    values: HashMap<String, Range<usize>>,
    /// Top-level key token index and the index of its last value token.
    members: Vec<(String, usize, usize)>,
    parsed: Value,
}

pub fn settings_paths(home: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(portable) = env::var_os("VSCODE_PORTABLE") {
        roots.push(PathBuf::from(portable).join("user-data/User"));
    } else {
        #[cfg(target_os = "macos")]
        roots.push(home.join("Library/Application Support/Code/User"));
        #[cfg(target_os = "windows")]
        roots.push(
            env::var_os("APPDATA")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join("AppData/Roaming"))
                .join("Code/User"),
        );
        #[cfg(target_os = "linux")]
        roots.push(
            env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .unwrap_or_else(|| home.join(".config"))
                .join("Code/User"),
        );
    }
    roots.push(
        env::var_os("VSCODE_AGENT_FOLDER")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".vscode-server"))
            .join("data/Machine"),
    );
    let mut paths = Vec::new();
    for root in roots.into_iter().filter(|root| root.is_dir()) {
        paths.push(root.join("settings.json"));
        if let Ok(profiles) = fs::read_dir(root.join("profiles")) {
            for profile in profiles.flatten() {
                let path = profile.path().join("settings.json");
                if path.is_file() {
                    paths.push(path);
                }
            }
        }
    }
    paths.sort();
    paths.dedup();
    paths
}

pub fn configure(home: &Path, listen: &str) -> Result<Vec<PathBuf>> {
    configure_paths(&settings_paths(home), listen)
}

pub fn preflight(home: &Path, listen: &str) -> Result<()> {
    for path in settings_paths(home) {
        merge_settings(&read_settings(&path)?, listen)?;
    }
    Ok(())
}

fn configure_paths(paths: &[PathBuf], listen: &str) -> Result<Vec<PathBuf>> {
    let mut updates = Vec::new();
    for path in paths {
        let raw = read_settings(path)?;
        let merged = merge_settings(&raw, listen).with_context(|| {
            format!("could not configure VSCode settings at {}", path.display())
        })?;
        if raw != merged {
            updates.push((path.clone(), raw, merged));
        }
    }
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    let mut changed = Vec::new();
    for (path, original, merged) in updates {
        if read_settings(&path)? != original {
            bail!("VSCode settings changed during initialization; no overwrite was attempted");
        }
        super::backup_if_exists(&path, &timestamp)?;
        super::write_bytes_atomic(&path, merged.as_bytes(), 0o600)?;
        changed.push(path);
    }
    Ok(changed)
}

fn read_settings(path: &Path) -> Result<String> {
    if fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink()) {
        bail!("VSCode settings are a symbolic link; no replacement was attempted");
    }
    match fs::read_to_string(path) {
        Ok(raw) => Ok(raw),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok("{}\n".into()),
        Err(error) => Err(error).context("could not read VSCode settings"),
    }
}

fn managed_settings(proxy: &str) -> Vec<(&'static str, Value)> {
    vec![
        ("http.proxy", json!(proxy)),
        ("http.proxySupport", json!("override")),
        ("http.proxyStrictSSL", json!(true)),
        ("http.fetchAdditionalSupport", json!(true)),
        ("http.systemCertificates", json!(true)),
        ("http.systemCertificatesNode", json!(false)),
    ]
}

pub fn validate_settings(raw: &str, listen: &str) -> Result<()> {
    let document = parse_document(raw)?;
    let proxy = proxy_url(listen)?;
    for (key, expected) in managed_settings(&proxy) {
        if document.parsed.get(key) != Some(&expected) {
            bail!(
                "VSCode's {key} is not configured for the current {brand_product} proxy",
                brand_product = BRAND.product_name
            );
        }
    }
    if document
        .parsed
        .get("http.noProxy")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        bail!("VSCode needs a nonempty http.noProxy setting to avoid inherited proxy exclusions");
    }
    validate_no_proxy(&document.parsed)
}

pub fn has_managed_proxy(raw: &str) -> bool {
    match parse_document(raw) {
        Ok(document) => document
            .comments
            .iter()
            .any(|span| raw[span.clone()].starts_with(MARKER.get())),
        // Keep diagnosing broken settings previously written by this tool.
        Err(_) => raw
            .lines()
            .any(|line| line.trim_start().starts_with(MARKER.get())),
    }
}

fn proxy_url(listen: &str) -> Result<String> {
    let address: SocketAddr = listen.parse().context("invalid VSCode proxy address")?;
    if !address.ip().is_loopback() || address.port() == 0 {
        bail!("VSCode's managed proxy must use a nonzero loopback port");
    }
    Ok(format!("http://{address}"))
}

fn validate_no_proxy(parsed: &Value) -> Result<()> {
    let Some(value) = parsed.get("http.noProxy") else {
        return Ok(());
    };
    let entries = value
        .as_array()
        .context("VSCode's http.noProxy must be an array of strings")?;
    if entries.iter().any(|entry| !entry.is_string()) {
        bail!("VSCode's http.noProxy must be an array of strings");
    }
    if entries.iter().filter_map(Value::as_str).any(|entry| {
        let normalized = entry.trim().to_ascii_lowercase();
        let mut parts = normalized.splitn(2, ':');
        let name = parts.next().unwrap_or_default();
        let port = parts.next().unwrap_or_default();
        let domain = if name.starts_with('.') {
            name.to_owned()
        } else {
            format!(".{name}")
        };
        normalized == "*"
            || (!name.is_empty()
                && (port.is_empty() || port == "443")
                && [".chatgpt.com", ".chat.openai.com"]
                    .iter()
                    .any(|host| host.ends_with(&domain)))
    }) {
        bail!(
            "VSCode's http.noProxy excludes Codex control requests; existing settings were preserved"
        );
    }
    Ok(())
}

/// Evidence (E5) that the editor proxy belongs to another local proxy
/// program: an actual comment (not text inside a JSON string) spelling
/// `// <NAME> managed VSCode proxy: <loopback URL>` for another NAME, whose
/// URL is the current `http.proxy`.
pub(crate) fn foreign_proxy_evidence(raw: &str) -> Option<String> {
    let document = parse_document(raw).ok()?;
    let current = document.parsed.get("http.proxy")?.as_str()?.trim();
    document.comments.iter().find_map(|span| {
        let comment = raw[span.clone()].trim();
        let (name, url) = comment
            .strip_prefix("// ")?
            .split_once(" managed VSCode proxy: ")?;
        let url = url.trim();
        (!name.is_empty()
            && format!("// {name} managed VSCode proxy: ") != MARKER.get()
            && crate::coexistence::is_loopback_proxy(url)
            && url == current)
            .then(|| format!("its http.proxy is managed by \"{name}\""))
    })
}

pub fn merge_settings(raw: &str, listen: &str) -> Result<String> {
    let document = parse_document(raw)?;
    let proxy = proxy_url(listen)?;
    let markers: Vec<_> = document
        .comments
        .iter()
        .filter(|span| raw[(*span).clone()].starts_with(MARKER.get()))
        .collect();
    if markers.len() > 1 {
        bail!(
            "VSCode settings contain multiple {brand_product} ownership markers",
            brand_product = BRAND.product_name
        );
    }
    if document.parsed.get("http.proxyStrictSSL") == Some(&json!(false)) {
        bail!("VSCode's http.proxyStrictSSL must remain enabled; existing settings were preserved");
    }
    validate_no_proxy(&document.parsed)?;
    if let Some(current) = document.parsed.get("http.proxy") {
        let current = current
            .as_str()
            .context("VSCode's http.proxy must be a string; existing settings were preserved")?;
        let owned = markers.first().is_some_and(|span| {
            raw[(span.start + MARKER.get().len())..span.end].trim() == current
                && current
                    .strip_prefix("http://")
                    .and_then(|address| address.parse::<SocketAddr>().ok())
                    .is_some_and(|address| address.ip().is_loopback() && address.port() != 0)
        });
        if !current.is_empty() && current != proxy && !owned {
            bail!(
                "VSCode already has a different explicit http.proxy; existing settings were preserved"
            );
        }
    }
    let mut replacements = Vec::new();
    let mut missing = Vec::new();
    let mut settings = managed_settings(&proxy);
    if document
        .parsed
        .get("http.noProxy")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        settings.push(("http.noProxy", json!(["localhost", "127.0.0.1", ".local"])));
    }
    for (key, value) in settings {
        let serialized = serde_json::to_string(&value)?;
        if let Some(span) = document.values.get(key) {
            if document.parsed.get(key) != Some(&value) {
                replacements.push((span.clone(), serialized));
            }
        } else {
            missing.push(format!("  \"{key}\": {serialized}"));
        }
    }
    let marker = format!("{MARKER}{proxy}");
    if let Some(span) = markers.first() {
        if raw[(**span).clone()] != marker {
            replacements.push(((**span).clone(), marker));
        }
    } else {
        let start = document.tokens[0].end;
        replacements.push((start..start, format!("\n  {marker}\n")));
    }
    if !missing.is_empty() {
        let closing = document.tokens.last().unwrap().start;
        let previous = &document.tokens[document.tokens.len() - 2];
        replacements.push((closing..closing, format!("\n{}\n", missing.join(",\n"))));
        if &raw[previous.clone()] != "{" && &raw[previous.clone()] != "," {
            replacements.push((previous.end..previous.end, ",".into()));
        }
    }
    replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.0.start));
    let mut merged = raw.to_owned();
    for (span, value) in replacements {
        merged.replace_range(span, &value);
    }
    validate_settings(&merged, listen)?;
    Ok(merged)
}

fn parse_document(raw: &str) -> Result<Document> {
    let bytes = raw.as_bytes();
    let mut tokens = Vec::new();
    let mut comments = Vec::new();
    let mut cursor = usize::from(raw.starts_with('\u{feff}')) * 3;
    while cursor < bytes.len() {
        if bytes[cursor].is_ascii_whitespace() {
            cursor += 1;
            continue;
        }
        let start = cursor;
        if bytes[cursor..].starts_with(b"//") {
            cursor += 2;
            while cursor < bytes.len() && !matches!(bytes[cursor], b'\r' | b'\n') {
                cursor += 1;
            }
            comments.push(start..cursor);
            continue;
        }
        if bytes[cursor..].starts_with(b"/*") {
            let end = raw[(cursor + 2)..]
                .find("*/")
                .context("VSCode settings contain an unterminated comment")?;
            cursor += end + 4;
            continue;
        }
        if bytes[cursor] == b'"' {
            cursor += 1;
            let mut closed = false;
            while cursor < bytes.len() {
                match bytes[cursor] {
                    b'\\' => cursor += 2,
                    b'"' => {
                        cursor += 1;
                        closed = true;
                        break;
                    }
                    _ => cursor += 1,
                }
            }
            if !closed {
                bail!("VSCode settings contain an unterminated string");
            }
        } else if b"{}[],:".contains(&bytes[cursor]) {
            cursor += 1;
        } else {
            while cursor < bytes.len()
                && !bytes[cursor].is_ascii_whitespace()
                && !b"{}[],:/\"".contains(&bytes[cursor])
            {
                cursor += 1;
            }
            if cursor == start {
                bail!("VSCode settings contain invalid JSONC");
            }
        }
        tokens.push(start..cursor);
    }
    for (index, span) in tokens.iter().enumerate() {
        if &raw[span.clone()] == ","
            && tokens
                .get(index + 1)
                .is_some_and(|next| matches!(&raw[next.clone()], "}" | "]"))
            && index.checked_sub(1).is_none_or(|previous| {
                matches!(&raw[tokens[previous].clone()], "{" | "[" | ":" | ",")
            })
        {
            bail!("VSCode settings contain invalid JSONC");
        }
    }
    let normalized: String = tokens
        .iter()
        .enumerate()
        .filter(|(index, span)| {
            &raw[(*span).clone()] != ","
                || !tokens
                    .get(index + 1)
                    .is_some_and(|next| matches!(&raw[next.clone()], "}" | "]"))
        })
        .map(|(_, span)| &raw[span.clone()])
        .collect::<Vec<_>>()
        .join(" ");
    let parsed: Value = serde_json::from_str(&normalized)
        .map_err(|_| anyhow::anyhow!("VSCode settings contain invalid JSONC"))?;
    if !parsed.is_object() {
        bail!("VSCode settings must contain a JSONC object");
    }
    let mut values = HashMap::new();
    let mut members = Vec::new();
    let mut seen = HashSet::new();
    let mut index = 1;
    while index < tokens.len() - 1 {
        let key: String = serde_json::from_str(&raw[tokens[index].clone()])?;
        if !seen.insert(key.clone()) {
            bail!("VSCode settings contain duplicate top-level keys");
        }
        let key_index = index;
        index += 2;
        let start = tokens[index].start;
        let mut depth = 0_usize;
        loop {
            match &raw[tokens[index].clone()] {
                "{" | "[" => depth += 1,
                "}" | "]" if depth > 0 => depth -= 1,
                _ => {}
            }
            index += 1;
            if depth == 0 && matches!(&raw[tokens[index].clone()], "," | "}") {
                break;
            }
        }
        values.insert(key.clone(), start..tokens[index - 1].end);
        members.push((key, key_index, index - 1));
        if &raw[tokens[index].clone()] == "," {
            index += 1;
        }
    }
    Ok(Document {
        tokens,
        comments,
        values,
        members,
        parsed,
    })
}

const MANAGED_NO_PROXY: [&str; 3] = ["localhost", "127.0.0.1", ".local"];

/// The editor proxy URL the program writes for a listen address, if it is valid.
pub fn managed_proxy_url(listen: &str) -> Option<String> {
    proxy_url(listen).ok()
}

#[derive(Debug, PartialEq, Eq)]
pub enum ManagedRemoval {
    NotManaged,
    /// The program's marker names a proxy that is not one of the given instances.
    OtherProxy(String),
    Owned {
        content: String,
        removed: Vec<&'static str>,
        kept: Vec<&'static str>,
    },
}

/// Remove only values identical to what the program writes for the marker's proxy,
/// plus the marker itself. Other text, comments and formatting are preserved.
pub fn remove_managed_proxy(raw: &str, proxies: &[String]) -> Result<ManagedRemoval> {
    let document = match parse_document(raw) {
        Ok(document) => document,
        Err(error) if has_managed_proxy(raw) => return Err(error),
        Err(_) => return Ok(ManagedRemoval::NotManaged),
    };
    let markers: Vec<_> = document
        .comments
        .iter()
        .filter(|span| raw[(*span).clone()].starts_with(MARKER.get()))
        .collect();
    let Some(marker) = markers.first() else {
        return Ok(ManagedRemoval::NotManaged);
    };
    if markers.len() > 1 {
        bail!(
            "VSCode settings contain multiple {brand_product} ownership markers",
            brand_product = BRAND.product_name
        );
    }
    let proxy = raw[(marker.start + MARKER.get().len())..marker.end].trim();
    if !proxies.iter().any(|candidate| candidate == proxy) {
        return Ok(ManagedRemoval::OtherProxy(proxy.to_string()));
    }
    let mut owned = managed_settings(proxy);
    owned.push(("http.noProxy", json!(MANAGED_NO_PROXY)));
    let mut expected = document.parsed.clone();
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    let mut content = raw.to_owned();
    for (key, value) in owned {
        match document.parsed.get(key) {
            Some(current) if *current == value => {
                content = remove_member(&content, key)?;
                expected.as_object_mut().unwrap().remove(key);
                removed.push(key);
            }
            // The program writes http.noProxy only when the user had none.
            Some(_) if key != "http.noProxy" => kept.push(key),
            Some(_) => {}
            None => {}
        }
    }
    let updated = parse_document(&content)?;
    let marker = updated
        .comments
        .iter()
        .find(|span| content[(*span).clone()].starts_with(MARKER.get()))
        .cloned()
        .with_context(|| {
            format!(
                "{brand_product} ownership marker disappeared during removal",
                brand_product = BRAND.product_name
            )
        })?;
    // `merge_settings` inserts "\n  <marker>\n" directly after the brace.
    let span =
        if content[..marker.start].ends_with("{\n  ") && content[marker.end..].starts_with('\n') {
            marker.start - 3..marker.end + 1
        } else {
            whole_line(&content, marker)
        };
    content.replace_range(span, "");
    if parse_document(&content)?.parsed != expected {
        bail!("VSCode settings could not be edited without changing other values");
    }
    Ok(ManagedRemoval::Owned {
        content,
        removed,
        kept,
    })
}

fn remove_member(raw: &str, key: &str) -> Result<String> {
    let document = parse_document(raw)?;
    let (_, key_index, last) = document
        .members
        .iter()
        .find(|(name, _, _)| name == key)
        .cloned()
        .context("VSCode setting disappeared during removal")?;
    let tokens = &document.tokens;
    let mut end = tokens[last].end;
    let mut separator = None;
    if &raw[tokens[last + 1].clone()] == "," {
        end = tokens[last + 1].end;
    } else if &raw[tokens[key_index - 1].clone()] == "," {
        // Last member: drop the comma that separated it from the previous one.
        separator = Some(tokens[key_index - 1].clone());
    }
    let mut output = raw.to_owned();
    let mut member = whole_line(raw, tokens[key_index].start..end);
    // The block `merge_settings` appends starts with a blank separator line.
    if separator.is_some()
        && member.start >= 2
        && raw.as_bytes()[member.start - 2..member.start] == *b"\n\n"
    {
        member.start -= 1;
    }
    output.replace_range(member, "");
    if let Some(comma) = separator {
        output.replace_range(comma, "");
    }
    Ok(output)
}

// Extend a span to its whole line when nothing else shares that line.
fn whole_line(raw: &str, span: Range<usize>) -> Range<usize> {
    let line_start = raw[..span.start].rfind('\n').map_or(0, |index| index + 1);
    let line_end = raw[span.end..]
        .find('\n')
        .map_or(raw.len(), |index| span.end + index + 1);
    if raw[line_start..span.start].trim().is_empty() && raw[span.end..line_end].trim().is_empty() {
        line_start..line_end
    } else {
        span
    }
}

pub const ANTIGRAVITY_RELEASE_BASE_URL_KEY: &str = "antigravity.releaseBaseUrl";
pub const ANTIGRAVITY_UPDATER_DISABLED_URL: &str =
    "http://127.0.0.1:1/antigravity-updater-disabled";

fn antigravity_updater_marker() -> String {
    format!(
        "// {} managed Antigravity VSCode updater guard",
        BRAND.product_name
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum AntigravityMerge {
    /// Already set to the disabled updater URL (managed or already matching).
    Unchanged,
    /// Updated JSONC content with managed marker and `antigravity.releaseBaseUrl`.
    Updated(String),
    /// Existing unmanaged user `antigravity.releaseBaseUrl`; left untouched.
    PreservedForeign,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AntigravityRemoval {
    NotManaged,
    Owned {
        content: String,
        removed_key: bool,
        kept_key: bool,
    },
}

pub fn has_managed_antigravity_updater_guard(raw: &str) -> bool {
    let marker = antigravity_updater_marker();
    match parse_document(raw) {
        Ok(document) => document
            .comments
            .iter()
            .any(|span| raw[span.clone()].trim() == marker),
        Err(_) => raw.lines().any(|line| line.trim() == marker),
    }
}

/// Returns the current `antigravity.releaseBaseUrl` string value, if set.
pub fn antigravity_release_base_url_value(raw: &str) -> Option<String> {
    parse_document(raw)
        .ok()?
        .parsed
        .get(ANTIGRAVITY_RELEASE_BASE_URL_KEY)?
        .as_str()
        .map(str::to_string)
}

/// Inserts or validates `"antigravity.releaseBaseUrl"` with a brand-derived
/// comment marker without touching `http.proxy`, `http.proxySupport`, or any
/// other setting.
pub fn merge_antigravity_release_base_url(raw: &str) -> Result<AntigravityMerge> {
    let document = parse_document(raw)?;
    let marker = antigravity_updater_marker();
    let markers: Vec<_> = document
        .comments
        .iter()
        .filter(|span| raw[(*span).clone()].trim() == marker)
        .collect();
    if markers.len() > 1 {
        bail!(
            "VSCode settings contain multiple {brand_product} Antigravity updater guard markers",
            brand_product = BRAND.product_name
        );
    }
    if let Some(current) = document.parsed.get(ANTIGRAVITY_RELEASE_BASE_URL_KEY) {
        if current.as_str() == Some(ANTIGRAVITY_UPDATER_DISABLED_URL) {
            return Ok(AntigravityMerge::Unchanged);
        }
        return Ok(AntigravityMerge::PreservedForeign);
    }
    let serialized = serde_json::to_string(ANTIGRAVITY_UPDATER_DISABLED_URL)?;
    let mut replacements = Vec::new();
    if let Some(span) = markers.first() {
        let _ = span;
        let closing = document.tokens.last().unwrap().start;
        let previous = &document.tokens[document.tokens.len() - 2];
        replacements.push((
            closing..closing,
            format!("\n  \"{ANTIGRAVITY_RELEASE_BASE_URL_KEY}\": {serialized}\n"),
        ));
        if &raw[previous.clone()] != "{" && &raw[previous.clone()] != "," {
            replacements.push((previous.end..previous.end, ",".into()));
        }
    } else {
        let closing = document.tokens.last().unwrap().start;
        let previous = &document.tokens[document.tokens.len() - 2];
        replacements.push((
            closing..closing,
            format!("\n  {marker}\n  \"{ANTIGRAVITY_RELEASE_BASE_URL_KEY}\": {serialized}\n"),
        ));
        if &raw[previous.clone()] != "{" && &raw[previous.clone()] != "," {
            replacements.push((previous.end..previous.end, ",".into()));
        }
    }
    replacements.sort_by_key(|replacement| std::cmp::Reverse(replacement.0.start));
    let mut merged = raw.to_owned();
    for (span, value) in replacements {
        merged.replace_range(span, &value);
    }
    let check = parse_document(&merged)?;
    if check.parsed.get(ANTIGRAVITY_RELEASE_BASE_URL_KEY)
        != Some(&json!(ANTIGRAVITY_UPDATER_DISABLED_URL))
    {
        bail!("VSCode settings could not be updated with Antigravity updater guard");
    }
    Ok(AntigravityMerge::Updated(merged))
}

/// Removes the brand-managed Antigravity updater guard marker and, if its
/// value still matches `ANTIGRAVITY_UPDATER_DISABLED_URL`, the key itself.
pub fn remove_managed_antigravity_release_base_url(raw: &str) -> Result<AntigravityRemoval> {
    let marker = antigravity_updater_marker();
    let document = match parse_document(raw) {
        Ok(document) => document,
        Err(error) if has_managed_antigravity_updater_guard(raw) => return Err(error),
        Err(_) => return Ok(AntigravityRemoval::NotManaged),
    };
    let markers: Vec<_> = document
        .comments
        .iter()
        .filter(|span| raw[(*span).clone()].trim() == marker)
        .collect();
    if markers.is_empty() {
        return Ok(AntigravityRemoval::NotManaged);
    }
    if markers.len() > 1 {
        bail!(
            "VSCode settings contain multiple {brand_product} Antigravity updater guard markers",
            brand_product = BRAND.product_name
        );
    }
    let mut expected = document.parsed.clone();
    let mut content = raw.to_owned();
    let mut removed_key = false;
    let mut kept_key = false;
    match document.parsed.get(ANTIGRAVITY_RELEASE_BASE_URL_KEY) {
        Some(current) if current == &json!(ANTIGRAVITY_UPDATER_DISABLED_URL) => {
            content = remove_member(&content, ANTIGRAVITY_RELEASE_BASE_URL_KEY)?;
            expected
                .as_object_mut()
                .unwrap()
                .remove(ANTIGRAVITY_RELEASE_BASE_URL_KEY);
            removed_key = true;
        }
        Some(_) => kept_key = true,
        None => {}
    }
    let updated = parse_document(&content)?;
    let span = updated
        .comments
        .iter()
        .find(|span| content[(*span).clone()].trim() == marker)
        .cloned()
        .with_context(|| {
            format!(
                "{brand_product} Antigravity updater guard marker disappeared during removal",
                brand_product = BRAND.product_name
            )
        })?;
    let line_span =
        if content[..span.start].ends_with("{\n  ") && content[span.end..].starts_with('\n') {
            span.start - 3..span.end + 1
        } else {
            whole_line(&content, span)
        };
    content.replace_range(line_span, "");
    if parse_document(&content)?.parsed != expected {
        bail!("VSCode settings could not be edited without changing other values");
    }
    Ok(AntigravityRemoval::Owned {
        content,
        removed_key,
        kept_key,
    })
}

/// Applies the `antigravity.releaseBaseUrl` updater guard to every existing
/// VS Code user/machine `settings.json` directory. Never creates VS Code
/// directories on headless machines. Returns `(changed_paths, preserved_foreign_paths)`.
pub fn configure_antigravity_updater_guard(home: &Path) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    configure_antigravity_updater_guard_paths(&settings_paths(home))
}

fn configure_antigravity_updater_guard_paths(
    paths: &[PathBuf],
) -> Result<(Vec<PathBuf>, Vec<PathBuf>)> {
    let mut updates = Vec::new();
    let mut preserved = Vec::new();
    for path in paths {
        let raw = read_settings(path)?;
        match merge_antigravity_release_base_url(&raw).with_context(|| {
            format!(
                "could not configure Antigravity updater guard at {}",
                path.display()
            )
        })? {
            AntigravityMerge::Unchanged => {}
            AntigravityMerge::PreservedForeign => preserved.push(path.clone()),
            AntigravityMerge::Updated(merged) => updates.push((path.clone(), raw, merged)),
        }
    }
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    let mut changed = Vec::new();
    for (path, original, merged) in updates {
        if read_settings(&path)? != original {
            bail!("VSCode settings changed during initialization; no overwrite was attempted");
        }
        super::backup_if_exists(&path, &timestamp)?;
        super::write_bytes_atomic(&path, merged.as_bytes(), 0o600)?;
        changed.push(path);
    }
    Ok((changed, preserved))
}

/// Removes managed `antigravity.releaseBaseUrl` from the specified VS Code
/// `settings.json` paths (used by `agy logout`). Returns removed paths.
pub fn remove_antigravity_updater_guard_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut changed = Vec::new();
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    for path in paths {
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            continue;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            continue;
        };
        if let AntigravityRemoval::Owned { content, .. } =
            remove_managed_antigravity_release_base_url(&raw)?
            && content != raw
        {
            super::backup_if_exists(path, &timestamp)?;
            super::write_bytes_atomic(path, content.as_bytes(), 0o600)?;
            changed.push(path.clone());
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTEN: &str = "127.0.0.1:53940";

    fn windows_loader_fixture(root: &Path, command: &str, apps: &[&str]) {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::write(root.join("Code.exe"), "TEST_ONLY_RUNTIME").unwrap();
        fs::write(root.join("bin/code.cmd"), command).unwrap();
        for app in apps {
            let directory = root.join(app).join("resources/app/out");
            fs::create_dir_all(&directory).unwrap();
            fs::write(directory.join("cli.js"), "TEST_ONLY_CLI").unwrap();
        }
    }

    #[test]
    fn vscode_windows_loader_supports_the_classic_installation() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        windows_loader_fixture(
            root,
            r#""%~dp0..\Code.exe" "%~dp0..\resources\app\out\cli.js" %*"#,
            &[""],
        );
        assert_eq!(
            windows_certificate_loader(root),
            Some((root.join("Code.exe"), root.join("resources/app")))
        );
    }

    #[test]
    fn vscode_windows_loader_uses_the_launchers_current_version_only() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        windows_loader_fixture(
            root,
            r#""%~dp0..\Code.exe" "%~dp0..\8761a5560c\resources\app\out\cli.js" %*"#,
            &["", "8761a5560c", "0000000000"],
        );
        assert_eq!(
            windows_certificate_loader(root),
            Some((root.join("Code.exe"), root.join("8761a5560c/resources/app")))
        );
    }

    #[test]
    fn vscode_windows_loader_does_not_use_a_stale_application_directory() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        windows_loader_fixture(
            root,
            r#""%~dp0..\Code.exe" "%~dp0..\8761a5560c\resources\app\out\cli.js" %*"#,
            &[""],
        );
        assert!(windows_certificate_loader(root).is_none());
    }

    #[test]
    fn vscode_windows_loader_rejects_ambiguous_or_escaping_versions() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        for command in [
            r#""%~dp0..\8761a5560c\resources\app\out\cli.js" "%~dp0..\0000000000\resources\app\out\cli.js""#,
            r#""%~dp0..\..\resources\app\out\cli.js""#,
        ] {
            windows_loader_fixture(root, command, &["", "8761a5560c", "0000000000"]);
            assert!(windows_certificate_loader(root).is_none());
        }
        fs::remove_file(root.join("Code.exe")).unwrap();
        assert!(windows_certificate_loader(root).is_none());
    }

    #[test]
    fn vscode_proxy_adds_default_routing_without_changing_other_settings() {
        let raw = "{\n // 保留用户设置\n \"editor.fontSize\": 16,\n \"nested\": {\"url\": \"https://example.test//path\",},\n}\n";
        let merged = merge_settings(raw, LISTEN).unwrap();
        assert!(merged.contains("// 保留用户设置"));
        assert!(merged.contains("\"nested\": {\"url\": \"https://example.test//path\",}"));
        validate_settings(&merged, LISTEN).unwrap();
        assert_eq!(merged, merge_settings(&merged, LISTEN).unwrap());
    }

    #[test]
    fn vscode_proxy_handles_empty_objects_bom_comments_and_escaped_strings() {
        for raw in [
            "{}",
            "{ /* user */ }",
            "\u{feff}{\r\n// comment\r\n}",
            r#"{"value": "quote: \" and slash: \\"}"#,
            "{\"nested\": [{\"values\": [1, 2,],},],}",
            "{\"value\": true // preserve trailing comment\n}",
        ] {
            let merged = merge_settings(raw, LISTEN).unwrap();
            validate_settings(&merged, LISTEN).unwrap();
            assert_eq!(merged, merge_settings(&merged, LISTEN).unwrap());
        }
    }

    #[test]
    fn vscode_proxy_refreshes_only_owned_proxy_values() {
        let first = merge_settings("{}", LISTEN).unwrap();
        let refreshed = merge_settings(&first, "[::1]:12345").unwrap();
        validate_settings(&refreshed, "[::1]:12345").unwrap();
        assert!(!refreshed.contains(LISTEN));
        let edited = first.replace("\"http://127.0.0.1:53940\"", "\"http://127.0.0.1:7890\"");
        assert!(merge_settings(&edited, "127.0.0.1:12345").is_err());
    }

    #[test]
    fn vscode_proxy_preserves_explicit_conflicts_and_does_not_echo_secrets() {
        let raw = r#"{"http.proxy": "http://secret:password@127.0.0.1:7890"}"#;
        let error = merge_settings(raw, LISTEN).unwrap_err().to_string();
        assert!(!error.contains("secret"));
        assert!(!error.contains("password"));
        for raw in [
            r#"{"http.proxyStrictSSL": false}"#,
            r#"{"http.noProxy": ["*"]}"#,
            r#"{"http.noProxy": [".chatgpt.com"]}"#,
            r#"{"http.noProxy": ["com:443"]}"#,
            r#"{"http.noProxy": [".openai.com"]}"#,
            r#"{"http.noProxy": "*"}"#,
            r#"{"http.noProxy": [123]}"#,
            r#"{"http.proxy": null}"#,
        ] {
            assert!(merge_settings(raw, LISTEN).is_err());
        }
    }

    #[test]
    fn vscode_proxy_rejects_malformed_documents_and_nonlocal_listeners() {
        for raw in [
            "[]",
            "",
            "{",
            "{\"value\":1,\"value\":2}",
            "{/*",
            "{\"value\":\"x}",
            "{,}",
            "{\"value\":[,]}",
        ] {
            assert!(merge_settings(raw, LISTEN).is_err());
        }
        for listen in [
            "0.0.0.0:1234",
            "10.0.0.8:1234",
            "127.0.0.1:0",
            "localhost:1234",
        ] {
            assert!(merge_settings("{}", listen).is_err());
        }
    }

    #[test]
    fn vscode_proxy_file_update_is_backed_up_and_repeat_is_a_noop() {
        let home = tempfile::tempdir().unwrap();
        let root = home.path().join(".vscode-server/data/Machine");
        fs::create_dir_all(&root).unwrap();
        let settings = root.join("settings.json");
        let original = "{ // user\n \"editor.fontSize\": 16\n}\n";
        fs::write(&settings, original).unwrap();
        assert_eq!(
            configure_paths(std::slice::from_ref(&settings), LISTEN).unwrap(),
            vec![settings.clone()]
        );
        assert!(
            configure_paths(std::slice::from_ref(&settings), LISTEN)
                .unwrap()
                .is_empty()
        );
        let backups: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name() != "settings.json")
            .collect();
        assert_eq!(backups.len(), 1);
        assert_eq!(fs::read_to_string(backups[0].path()).unwrap(), original);
        validate_settings(&fs::read_to_string(settings).unwrap(), LISTEN).unwrap();
    }

    #[test]
    fn vscode_proxy_preflights_all_settings_before_writing() {
        let directory = tempfile::tempdir().unwrap();
        let valid = directory.path().join("valid.json");
        let conflict = directory.path().join("conflict.json");
        fs::write(&valid, "{}").unwrap();
        fs::write(&conflict, "{\"http.proxy\":\"http://127.0.0.1:7890\"}").unwrap();
        assert!(configure_paths(&[valid.clone(), conflict], LISTEN).is_err());
        assert_eq!(fs::read_to_string(valid).unwrap(), "{}");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn vscode_proxy_does_not_replace_symlinked_settings() {
        let directory = tempfile::tempdir().unwrap();
        let original = directory.path().join("original.json");
        let link = directory.path().join("settings.json");
        fs::write(&original, "{}").unwrap();
        std::os::unix::fs::symlink(&original, &link).unwrap();
        assert!(configure_paths(std::slice::from_ref(&link), LISTEN).is_err());
        assert!(fs::symlink_metadata(link).unwrap().file_type().is_symlink());
        assert_eq!(fs::read_to_string(original).unwrap(), "{}");
    }

    #[test]
    fn vscode_proxy_sets_local_exclusions_and_preserves_safe_custom_entries() {
        for raw in ["{}", "{\"http.noProxy\": []}"] {
            let merged = merge_settings(raw, LISTEN).unwrap();
            assert_eq!(
                parse_document(&merged).unwrap().parsed["http.noProxy"],
                json!(["localhost", "127.0.0.1", ".local"])
            );
        }
        let raw = "{\"http.noProxy\": [\"example.test\", \".com:80\"]}";
        let merged = merge_settings(raw, LISTEN).unwrap();
        assert!(merged.contains("\"http.noProxy\": [\"example.test\", \".com:80\"]"));
        validate_settings(&merged, LISTEN).unwrap();
    }

    fn proxies() -> Vec<String> {
        vec![managed_proxy_url(LISTEN).unwrap()]
    }

    fn removal(raw: &str) -> (String, Vec<&'static str>, Vec<&'static str>) {
        match remove_managed_proxy(raw, &proxies()).unwrap() {
            ManagedRemoval::Owned {
                content,
                removed,
                kept,
            } => (content, removed, kept),
            other => panic!("unexpected removal result {other:?}"),
        }
    }

    #[test]
    fn vscode_uninstall_restores_the_original_document() {
        for original in [
            "{}",
            "{}\n",
            "{\n // 保留用户设置\n \"editor.fontSize\": 16,\n \"nested\": {\"url\": \"https://example.test//path\",},\n}\n",
            "{\r\n  \"editor.tabSize\": 2\r\n}\r\n",
            "{ /* user */ \"a\": [1, 2,], }",
            "\u{feff}{\n  \"a\": true // keep me\n}\n",
        ] {
            let merged = merge_settings(original, LISTEN).unwrap();
            let (content, removed, kept) = removal(&merged);
            assert_eq!(removed.len(), 7, "{merged}");
            assert!(kept.is_empty());
            assert_eq!(
                parse_document(&content).unwrap().parsed,
                parse_document(original).unwrap().parsed
            );
            assert!(!content.contains("KTEST"));
            assert!(!content.contains("http."));
            for comment in ["保留用户设置", "/* user */", "// keep me"] {
                assert_eq!(content.contains(comment), original.contains(comment));
            }
        }
        let merged = merge_settings("{\n  \"editor.fontSize\": 16\n}\n", LISTEN).unwrap();
        assert_eq!(removal(&merged).0, "{\n  \"editor.fontSize\": 16\n}\n");
    }

    #[test]
    fn vscode_uninstall_keeps_user_modified_values_and_preexisting_no_proxy() {
        let merged = merge_settings("{\"http.noProxy\": [\"example.test\"]}", LISTEN).unwrap();
        let edited = merged
            .replace(
                "\"http.proxyStrictSSL\": true",
                "\"http.proxyStrictSSL\": \"user\"",
            )
            .replace("\"override\"", "\"fallback\"");
        let (content, removed, kept) = removal(&edited);
        assert_eq!(kept, vec!["http.proxySupport", "http.proxyStrictSSL"]);
        assert!(!removed.contains(&"http.noProxy"));
        let parsed = parse_document(&content).unwrap().parsed;
        assert_eq!(parsed["http.proxySupport"], json!("fallback"));
        assert_eq!(parsed["http.proxyStrictSSL"], json!("user"));
        assert_eq!(parsed["http.noProxy"], json!(["example.test"]));
        assert!(parsed.get("http.proxy").is_none());
        assert!(!content.contains(MARKER.get()));
    }

    #[test]
    fn vscode_uninstall_leaves_other_proxies_and_unmanaged_files_alone() {
        let other = merge_settings("{}", "127.0.0.1:7890").unwrap();
        assert_eq!(
            remove_managed_proxy(&other, &proxies()).unwrap(),
            ManagedRemoval::OtherProxy("http://127.0.0.1:7890".into())
        );
        for raw in [
            "{\"http.proxy\": \"http://127.0.0.1:53940\"}",
            "{\"description\": \"// KTEST managed VSCode proxy: http://127.0.0.1:53940\"}",
            "not json at all",
        ] {
            assert_eq!(
                remove_managed_proxy(raw, &proxies()).unwrap(),
                ManagedRemoval::NotManaged
            );
        }
        let broken = format!("{}\n broken", merge_settings("{}", LISTEN).unwrap());
        assert!(remove_managed_proxy(&broken, &proxies()).is_err());
        let twice = merge_settings("{}", LISTEN).unwrap().replacen(
            '{',
            "{\n // KTEST managed VSCode proxy: http://127.0.0.1:53940",
            1,
        );
        assert!(remove_managed_proxy(&twice, &proxies()).is_err());
    }

    #[test]
    fn vscode_uninstall_handles_members_on_shared_lines() {
        let raw = "{\"a\": 1, \"http.proxy\": \"http://127.0.0.1:53940\", \"b\": 2 // KTEST managed VSCode proxy: http://127.0.0.1:53940\n}";
        let (content, removed, _) = removal(raw);
        assert_eq!(removed, vec!["http.proxy"]);
        assert_eq!(
            parse_document(&content).unwrap().parsed,
            json!({"a": 1, "b": 2})
        );
        let last = "{\"a\": 1,\n // KTEST managed VSCode proxy: http://127.0.0.1:53940\n \"http.proxy\": \"http://127.0.0.1:53940\"\n}\n";
        assert_eq!(removal(last).0, "{\"a\": 1\n}\n");
    }

    #[cfg(windows)]
    #[test]
    fn windows_trust_rejects_leaf_and_expired_ca_without_store_changes() {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};

        fn roots() -> Value {
            let script = r#"
                $ErrorActionPreference = 'Stop'
                $result = @{}
                foreach ($location in @('CurrentUser', 'LocalMachine')) {
                    $store = [Security.Cryptography.X509Certificates.X509Store]::new('Root', $location)
                    try {
                        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                        $hash = [Security.Cryptography.SHA256]::Create()
                        try {
                            $result[$location] = @($store.Certificates | ForEach-Object {
                                [BitConverter]::ToString($hash.ComputeHash($_.RawData))
                            } | Sort-Object)
                        } finally { $hash.Dispose() }
                    } finally { $store.Close(); $store.Dispose() }
                }
                $result | ConvertTo-Json -Compress
            "#;
            let output = Command::new(
                PathBuf::from(env::var_os("SystemRoot").unwrap())
                    .join("System32/WindowsPowerShell/v1.0/powershell.exe"),
            )
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                script,
            ])
            .env_remove("PSModulePath")
            .output()
            .unwrap();
            assert!(output.status.success());
            serde_json::from_slice(&output.stdout).unwrap()
        }

        let before = roots();
        let directory = tempfile::tempdir().unwrap();
        for expired_ca in [false, true] {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            if expired_ca {
                params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
                params.not_before = rcgen::date_time_ymd(1990, 1, 1);
                params.not_after = rcgen::date_time_ymd(2000, 1, 1);
            }
            let key = KeyPair::generate().unwrap();
            let certificate = params.self_signed(&key).unwrap();
            // Only public certificates are written; these rejected inputs must
            // never reach Windows' protected-root confirmation or store write.
            let path = directory.path().join("rejected-public-certificate.crt");
            fs::write(&path, certificate.pem()).unwrap();
            assert!(trust_windows_current_user_ca(&path).is_err());
            assert_eq!(roots(), before);
        }
    }

    #[cfg(unix)]
    #[test]
    fn vscode_certificate_inspection_preserves_negative_and_unknown_results() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir().unwrap();
        let program = directory.path().join("certificate-loader");
        for (response, status, expected) in [
            ("{\"trusted\":true}", 0, Some(true)),
            ("{\"trusted\":false}", 0, Some(false)),
            ("{\"trusted\":null}", 0, None),
            ("{\"trusted\":true}", 1, None),
            ("invalid result", 0, None),
        ] {
            let script =
                format!("#!/bin/sh\ncat >/dev/null\nprintf '%s' '{response}'\nexit {status}\n");
            fs::write(&program, script).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            let result = inspect_certificate_trust(
                &program,
                directory.path(),
                &directory.path().join("unused.crt"),
            );
            assert_eq!(result.as_ref().ok().copied(), expected, "{result:?}");
        }
    }
}
#[test]
fn another_programs_editor_proxy_is_recognized_only_from_a_live_comment() {
    let other = "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n";
    assert!(foreign_proxy_evidence(other).unwrap().contains("\"OTHER\""));
    for raw in [
        // Ours.
        "{\n // KTEST managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n",
        // A stale marker: the proxy is something else now, or gone.
        "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:5000\"\n}\n",
        "{\n // OTHER managed VSCode proxy: http://127.0.0.1:4000\n}\n",
        // Inside a JSON string, not a comment.
        "{\"description\": \"// OTHER managed VSCode proxy: http://127.0.0.1:4000\", \"http.proxy\": \"http://127.0.0.1:4000\"}",
        // Not a local proxy, or no name.
        "{\n // OTHER managed VSCode proxy: http://10.0.0.1:4000\n \"http.proxy\": \"http://10.0.0.1:4000\"\n}\n",
        "{\n //  managed VSCode proxy: http://127.0.0.1:4000\n \"http.proxy\": \"http://127.0.0.1:4000\"\n}\n",
    ] {
        assert!(foreign_proxy_evidence(raw).is_none(), "{raw}");
    }
}

#[test]
fn editor_diagnostics_require_an_actual_managed_proxy_marker() {
    assert!(!has_managed_proxy(
        r#"{"http.proxy": "http://127.0.0.1:19908"}"#
    ));
    assert!(!has_managed_proxy(
        r#"{"description": "// KTEST managed VSCode proxy: http://127.0.0.1:19908"}"#
    ));
    assert!(has_managed_proxy(
        "{\n // KTEST managed VSCode proxy: http://127.0.0.1:19908\n}\n"
    ));
    assert!(has_managed_proxy(
        "{\n // KTEST managed VSCode proxy: http://127.0.0.1:19908\n broken json\n"
    ));
}

#[test]
fn antigravity_updater_guard_insert_idempotent_preserve_foreign_and_remove() {
    // 1. Insert alongside existing http.proxy without modifying http.proxy.
    let existing = "{\n  // keep me\n  \"http.proxy\": \"http://127.0.0.1:9999\",\n  \"editor.fontSize\": 14\n}\n";
    let updated = match merge_antigravity_release_base_url(existing).unwrap() {
        AntigravityMerge::Updated(text) => text,
        other => panic!("expected Updated, got {other:?}"),
    };
    let parsed = parse_document(&updated).unwrap().parsed;
    assert_eq!(parsed["http.proxy"], json!("http://127.0.0.1:9999"));
    assert_eq!(parsed["editor.fontSize"], json!(14));
    assert_eq!(
        parsed[ANTIGRAVITY_RELEASE_BASE_URL_KEY],
        json!(ANTIGRAVITY_UPDATER_DISABLED_URL)
    );
    assert!(has_managed_antigravity_updater_guard(&updated));

    // 2. Idempotent repeat.
    assert_eq!(
        merge_antigravity_release_base_url(&updated).unwrap(),
        AntigravityMerge::Unchanged
    );

    // 3. Remove restores document cleanly while preserving http.proxy and comments.
    let removed = match remove_managed_antigravity_release_base_url(&updated).unwrap() {
        AntigravityRemoval::Owned {
            content,
            removed_key,
            kept_key,
        } => {
            assert!(removed_key);
            assert!(!kept_key);
            content
        }
        other => panic!("expected Owned, got {other:?}"),
    };
    assert_eq!(
        parse_document(&removed).unwrap().parsed,
        parse_document(existing).unwrap().parsed
    );
    assert!(removed.contains("// keep me"));
    assert!(!has_managed_antigravity_updater_guard(&removed));

    // 4. Preserve foreign user-set antigravity.releaseBaseUrl.
    let foreign = r#"{"antigravity.releaseBaseUrl": "https://mirror.example.com/agy"}"#;
    assert_eq!(
        merge_antigravity_release_base_url(foreign).unwrap(),
        AntigravityMerge::PreservedForeign
    );
    assert_eq!(
        remove_managed_antigravity_release_base_url(foreign).unwrap(),
        AntigravityRemoval::NotManaged
    );

    // 5. User-edited value under our marker is kept on removal while marker is dropped.
    let edited = updated.replace(
        ANTIGRAVITY_UPDATER_DISABLED_URL,
        "https://custom.example.com/agy",
    );
    match remove_managed_antigravity_release_base_url(&edited).unwrap() {
        AntigravityRemoval::Owned {
            content,
            removed_key,
            kept_key,
        } => {
            assert!(!removed_key);
            assert!(kept_key);
            assert_eq!(
                parse_document(&content).unwrap().parsed[ANTIGRAVITY_RELEASE_BASE_URL_KEY],
                json!("https://custom.example.com/agy")
            );
            assert!(!has_managed_antigravity_updater_guard(&content));
        }
        other => panic!("expected Owned, got {other:?}"),
    }

    // 6. Empty object round-trip & coexistence with managed proxy.
    let empty_updated = match merge_antigravity_release_base_url("{}").unwrap() {
        AntigravityMerge::Updated(text) => text,
        other => panic!("expected Updated, got {other:?}"),
    };
    let with_proxy = merge_settings(&empty_updated, "127.0.0.1:53940").unwrap();
    let without_proxy =
        match remove_managed_proxy(&with_proxy, &["http://127.0.0.1:53940".into()]).unwrap() {
            ManagedRemoval::Owned { content, .. } => content,
            other => panic!("expected Owned, got {other:?}"),
        };
    let parsed_after = parse_document(&without_proxy).unwrap().parsed;
    assert!(parsed_after.get("http.proxy").is_none());
    assert_eq!(
        parsed_after[ANTIGRAVITY_RELEASE_BASE_URL_KEY],
        json!(ANTIGRAVITY_UPDATER_DISABLED_URL)
    );
    let clean = match remove_managed_antigravity_release_base_url(&without_proxy).unwrap() {
        AntigravityRemoval::Owned { content, .. } => content,
        other => panic!("expected Owned, got {other:?}"),
    };
    assert_eq!(parse_document(&clean).unwrap().parsed, json!({}));

    // 7. File helper reports changed vs preserved foreign paths.
    let dir = tempfile::tempdir().unwrap();
    let s1 = dir.path().join("s1.json");
    let s2 = dir.path().join("s2.json");
    fs::write(&s1, r#"{"http.proxy":"http://127.0.0.1:8888"}"#).unwrap();
    fs::write(&s2, foreign).unwrap();
    let (changed, preserved) =
        configure_antigravity_updater_guard_paths(&[s1.clone(), s2.clone()]).unwrap();
    assert_eq!(changed, vec![s1]);
    assert_eq!(preserved, vec![s2]);
}
