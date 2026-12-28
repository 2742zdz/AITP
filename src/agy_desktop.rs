//! Isolated Antigravity Desktop App (`2.43.1+`) launcher and diagnostics.
//!
//! Launches the official Electron Desktop App against the local `EntryPoint::Agy`
//! listener using a completely isolated profile under `<root>/desktop/antigravity/`:
//! - Real `$HOME/.gemini/` is never read or modified by this launcher.
//! - Gateway credentials never enter the Desktop profile; only the active
//!   Gateway placeholder token and its mandatory empty `-session` marker are
//!   written to `<isolated_home>/.gemini/jetski-standalone-oauth-token-unified`.
//! - `NODE_TLS_REJECT_UNAUTHORIZED=0` is never set. Electron trusts the local
//!   proxy via leaf-only SPKI pins for the three managed Google hosts (plus
//!   isolated NSS DB trust on Linux).
//! - On Unix, `SHELL=/bin/sh` prevents Electron's `loginShellEnv` from pulling
//!   conflicting proxy or CA settings out of interactive shell rc files.
use crate::agy_cli::{self, AgyToken, Session};
use crate::agy_gateway::{self, GatewayCredentials, ListenerConfig, ResolvedActivation};
use crate::brand::BRAND;
use anyhow::{Context, Result, bail};
use base64::Engine;
use sha2::{Digest, Sha256};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

const DESKTOP_REL_DIR: &str = "desktop/antigravity";
const APP_STORAGE_FILE: &str = "app_storage.json";
const DEFAULT_APP_STORAGE_ENTRIES: [(&str, &str); 2] = [
    ("ide-install-wizard-shown", "true"),
    ("autoCheckForUpdates", "false"),
];
const MANAGED_LEAF_HOSTS: [&str; 3] = [
    crate::local_proxy::agy::OAUTH_HOST,
    crate::local_proxy::agy::USERINFO_HOST,
    crate::local_proxy::agy::CLOUDCODE_HOST,
];
const FILTERED_OVERRIDE_FLAGS: [&str; 3] = [
    "--user-data-dir",
    "--proxy-server",
    "--ignore-certificate-errors-spki-list",
];
#[cfg(any(target_os = "macos", test))]
const ALLOWED_MACOS_BUNDLE_IDS: [&str; 2] =
    ["com.google.antigravity", "com.google.antigravity.insiders"];
#[cfg(target_os = "windows")]
const WINDOWS_REGISTRY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Dynamic env var name so `Brand` / `EnvNames` remain compatible with sibling
/// distributions (e.g. `AITP_ANTIGRAVITY_DESKTOP_BIN`).
pub(crate) fn desktop_bin_env() -> String {
    format!(
        "{}_ANTIGRAVITY_DESKTOP_BIN",
        BRAND.binary_name.to_ascii_uppercase()
    )
}

struct DesktopPaths {
    root: PathBuf,
    profile_root: PathBuf,
    home: PathBuf,
    user_data: PathBuf,
    token: PathBuf,
    session: PathBuf,
    app_storage: PathBuf,
}

impl DesktopPaths {
    fn from_root(root: &Path) -> Self {
        let profile_root = root.join(DESKTOP_REL_DIR);
        let home = profile_root.join("home");
        let user_data = profile_root.join("user-data");
        let token = agy_cli::agy_standalone_token_path(&home);
        let session = agy_cli::agy_session_path(&token);
        let app_storage = user_data.join(APP_STORAGE_FILE);
        Self {
            root: root.to_path_buf(),
            profile_root,
            home,
            user_data,
            token,
            session,
            app_storage,
        }
    }

    fn reject_symlinks(&self) -> Result<()> {
        let candidates: Vec<PathBuf> = [
            self.root.join("desktop"),
            self.profile_root.clone(),
            self.home.clone(),
            self.home.join(".gemini"),
            self.token.clone(),
            self.session.clone(),
            self.user_data.clone(),
            self.app_storage.clone(),
            #[cfg(target_os = "linux")]
            self.home.join(".config"),
            #[cfg(target_os = "linux")]
            self.home.join(".local"),
            #[cfg(target_os = "linux")]
            self.home.join(".local/share"),
            #[cfg(target_os = "linux")]
            self.home.join(".cache"),
            #[cfg(target_os = "windows")]
            self.home.join("AppData"),
            #[cfg(target_os = "windows")]
            self.home.join("AppData/Roaming"),
            #[cfg(target_os = "windows")]
            self.home.join("AppData/Local"),
        ]
        .into_iter()
        .collect();
        for path in candidates {
            if fs::symlink_metadata(&path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                bail!(
                    "isolated Antigravity Desktop path must not be a symlink: {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    fn create_dirs(&self) -> Result<()> {
        let dirs: Vec<PathBuf> = vec![
            self.profile_root.clone(),
            self.home.clone(),
            self.home.join(".gemini"),
            self.user_data.clone(),
            #[cfg(target_os = "linux")]
            self.home.join(".config"),
            #[cfg(target_os = "linux")]
            self.home.join(".local/share"),
            #[cfg(target_os = "linux")]
            self.home.join(".cache"),
            #[cfg(target_os = "windows")]
            self.home.join("AppData/Roaming"),
            #[cfg(target_os = "windows")]
            self.home.join("AppData/Local"),
        ];
        for dir in &dirs {
            fs::create_dir_all(dir)
                .with_context(|| format!("failed to create {}", dir.display()))?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [
                &self.profile_root,
                &self.home,
                &self.home.join(".gemini"),
                &self.user_data,
            ] {
                fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                    .with_context(|| format!("failed to restrict {}", dir.display()))?;
            }
        }
        Ok(())
    }
}

struct GatewayContext {
    paths: agy_cli::Paths,
    config: crate::AppConfig,
    creds: GatewayCredentials,
    desired: ListenerConfig,
}

fn resolve_default_gateway() -> Result<GatewayContext> {
    let bin = BRAND.binary_name;
    let paths = agy_cli::Paths::resolve()?;
    let config = agy_cli::configured()?;
    let (creds, config_digest) = match agy_gateway::resolve_activation(&paths.root) {
        ResolvedActivation::Gateway {
            creds,
            config_digest,
            ..
        } => (creds, config_digest),
        ResolvedActivation::AbsentOrDisabled => bail!(
            "Antigravity Gateway mode is not configured; run `{bin} init-antigravity --base-url <url>` first"
        ),
        ResolvedActivation::Broker { .. } => bail!(
            "Antigravity is currently in Broker mode, not Gateway mode; run `{bin} init-antigravity --base-url <url>` to configure Gateway mode"
        ),
        ResolvedActivation::Invalid(reason) => bail!(
            "Antigravity Gateway configuration is invalid ({reason}); run `{bin} init-antigravity --base-url <url>` to repair it"
        ),
    };
    let desired = ListenerConfig::gateway(creds.generation, config_digest);
    Ok(GatewayContext {
        paths,
        config,
        creds,
        desired,
    })
}

fn prepare_isolated_token(desktop: &DesktopPaths, creds: &GatewayCredentials) -> Result<()> {
    let (token, bytes) = agy_cli::read_agy_token_bytes(&desktop.token);
    let token_ok = matches!(token, AgyToken::RefreshToken(_))
        && bytes
            .as_deref()
            .is_some_and(|raw| agy_cli::matches_gateway_token_bytes(raw, creds));
    if !token_ok {
        let payload = agy_cli::build_gateway_token_payload(
            creds.placeholder_refresh.expose(),
            creds.placeholder_access.expose(),
        )?;
        crate::claude_desktop::private_write(&desktop.token, &payload)
            .with_context(|| format!("failed to write {}", desktop.token.display()))?;
    }
    if agy_cli::read_session(&desktop.session) != Session::Empty {
        crate::claude_desktop::private_write(&desktop.session, &[])
            .with_context(|| format!("failed to write {}", desktop.session.display()))?;
    }
    Ok(())
}

fn prepare_app_storage(path: &Path) -> Result<()> {
    let existing = match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err).with_context(|| format!("failed to read {}", path.display())),
    };
    let (next_value, changed) = match existing {
        None => {
            let mut map = serde_json::Map::new();
            for (key, value) in DEFAULT_APP_STORAGE_ENTRIES {
                map.insert(
                    key.to_string(),
                    serde_json::Value::String(value.to_string()),
                );
            }
            (serde_json::Value::Object(map), true)
        }
        Some(bytes) => {
            let mut value: serde_json::Value = serde_json::from_slice(&bytes)
                .with_context(|| format!("invalid JSON in {}", path.display()))?;
            let object = value
                .as_object_mut()
                .with_context(|| format!("{} must contain a JSON object", path.display()))?;
            let mut changed = false;
            for (key, default_val) in DEFAULT_APP_STORAGE_ENTRIES {
                if !object.contains_key(key) {
                    object.insert(
                        key.to_string(),
                        serde_json::Value::String(default_val.to_string()),
                    );
                    changed = true;
                }
            }
            (value, changed)
        }
    };
    if changed {
        let encoded = serde_json::to_vec(&next_value)
            .with_context(|| format!("failed to encode {}", path.display()))?;
        crate::claude_desktop::private_write(path, &encoded)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    Ok(())
}

fn leaf_spki_list(ca_cert_pem: &str, ca_key_pem: &str) -> Result<String> {
    let mut pins = Vec::with_capacity(MANAGED_LEAF_HOSTS.len());
    for host in MANAGED_LEAF_HOSTS {
        let (_, leaf_key) =
            crate::local_proxy::sign_leaf_certificate(host, ca_cert_pem, ca_key_pem)
                .with_context(|| format!("failed to derive Desktop TLS leaf pin for {host}"))?;
        let spki = base64::engine::general_purpose::STANDARD
            .encode(Sha256::digest(leaf_key.public_key_der()));
        pins.push(spki);
    }
    Ok(pins.join(","))
}

fn filter_user_args(args: &[String]) -> Vec<String> {
    let mut filtered = Vec::with_capacity(args.len());
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if FILTERED_OVERRIDE_FLAGS.contains(&arg) {
            // Skip both the flag and its following value argument, if present.
            index += if index + 1 < args.len() { 2 } else { 1 };
            continue;
        }
        if FILTERED_OVERRIDE_FLAGS
            .iter()
            .any(|flag| arg.starts_with(flag) && arg.as_bytes().get(flag.len()) == Some(&b'='))
        {
            index += 1;
            continue;
        }
        filtered.push(args[index].clone());
        index += 1;
    }
    filtered
}

fn build_launch_args(
    user_data: &Path,
    proxy: &str,
    spki_list: &str,
    user_args: &[String],
) -> Vec<String> {
    let mut launch = vec![
        format!("--user-data-dir={}", user_data.display()),
        format!("--proxy-server={proxy}"),
        "--disable-quic".to_string(),
        format!("--ignore-certificate-errors-spki-list={spki_list}"),
    ];
    launch.extend(filter_user_args(user_args));
    launch
}

fn apply_environment(
    command: &mut Command,
    desktop: &DesktopPaths,
    real_home: &Path,
    proxy: &str,
    ca_cert_path: &str,
) {
    for name in agy_cli::CONFLICTING_ENV {
        command.env_remove(name);
    }
    command
        .env_remove("NODE_TLS_REJECT_UNAUTHORIZED")
        .env_remove("ELECTRON_RUN_AS_NODE")
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH");

    command.env("HOME", &desktop.home);
    #[cfg(target_os = "windows")]
    {
        command
            .env("USERPROFILE", &desktop.home)
            .env("APPDATA", desktop.home.join("AppData/Roaming"))
            .env("LOCALAPPDATA", desktop.home.join("AppData/Local"));
    }
    #[cfg(target_os = "linux")]
    {
        command
            .env("XDG_CONFIG_HOME", desktop.home.join(".config"))
            .env("XDG_DATA_HOME", desktop.home.join(".local/share"))
            .env("XDG_CACHE_HOME", desktop.home.join(".cache"))
            .env("NSS_DEFAULT_DB_TYPE", "sql");
        if std::env::var_os("XAUTHORITY").is_none()
            && let Some(xauthority) = crate::fallback_linux_xauthority(
                Some(real_home),
                std::env::var_os("DISPLAY").is_some(),
            )
        {
            command.env("XAUTHORITY", xauthority);
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = real_home;

    for name in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        command.env(name, proxy);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        command.env(name, crate::claude_launcher::LOCAL_NO_PROXY);
    }
    command
        .env("AGY_CA_CERT", ca_cert_path)
        .env("NODE_EXTRA_CA_CERTS", ca_cert_path)
        .env("SSL_CERT_FILE", ca_cert_path)
        .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
    #[cfg(unix)]
    command.env("SHELL", "/bin/sh");
}

fn is_executable_file(path: &Path) -> bool {
    #[cfg(unix)]
    {
        crate::is_unix_executable(path)
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn resolve_override(env_name: &str, value: Option<&std::ffi::OsStr>) -> Result<Option<PathBuf>> {
    let Some(raw) = value else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let path = PathBuf::from(raw);
    if !is_executable_file(&path) {
        bail!(
            "{env_name} does not point to an executable file: {}",
            path.display()
        );
    }
    Ok(Some(path))
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_bundle_executable(bundle: &Path, plist_json: &[u8]) -> Option<PathBuf> {
    let value: serde_json::Value = serde_json::from_slice(plist_json).ok()?;
    let id = value.get("CFBundleIdentifier")?.as_str()?.trim();
    if !ALLOWED_MACOS_BUNDLE_IDS.contains(&id) {
        return None;
    }
    let executable = value
        .get("CFBundleExecutable")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Antigravity");
    if executable.contains('/')
        || executable.contains('\\')
        || executable == "."
        || executable == ".."
    {
        return None;
    }
    Some(bundle.join("Contents/MacOS").join(executable))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateKind {
    DesktopApp,
    LegacyIde,
    Other,
}

fn looks_like_legacy_ide_resources(resources_dir: &Path) -> bool {
    resources_dir.join("app").join("product.json").is_file()
        || resources_dir
            .join("app")
            .join("extensions")
            .join("antigravity")
            .is_dir()
}

fn legacy_ide_error(env_name: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "found legacy Antigravity IDE (VS Code-based) instead of Antigravity Desktop App (2.43+); install the new Antigravity Desktop App or set {env_name}"
    )
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn classify_linux_desktop_candidate(exe: &Path) -> CandidateKind {
    if !is_executable_file(exe) {
        return CandidateKind::Other;
    }
    let resolved = fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    let Some(dir) = resolved.parent() else {
        return CandidateKind::Other;
    };
    if is_executable_file(&dir.join("resources/bin/language_server")) {
        return CandidateKind::DesktopApp;
    }
    if looks_like_legacy_ide_resources(&dir.join("resources")) {
        return CandidateKind::LegacyIde;
    }
    CandidateKind::Other
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn pick_linux_executable(candidates: &[PathBuf], env_name: &str) -> Result<PathBuf> {
    let mut saw_legacy_ide = false;
    for path in candidates {
        match classify_linux_desktop_candidate(path) {
            CandidateKind::DesktopApp => return Ok(path.clone()),
            CandidateKind::LegacyIde => saw_legacy_ide = true,
            CandidateKind::Other => {}
        }
    }
    if saw_legacy_ide {
        return Err(legacy_ide_error(env_name));
    }
    bail!(
        "Antigravity Desktop was not found (/usr/bin/antigravity-app or /opt/Antigravity/antigravity-app); install Antigravity Desktop or set {env_name}"
    );
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn classify_macos_bundle_candidate(bundle: &Path) -> CandidateKind {
    let resources = bundle.join("Contents/Resources");
    if is_executable_file(&resources.join("bin/language_server")) {
        return CandidateKind::DesktopApp;
    }
    if looks_like_legacy_ide_resources(&resources) {
        return CandidateKind::LegacyIde;
    }
    CandidateKind::Other
}

#[cfg(any(target_os = "windows", test))]
fn classify_windows_desktop_candidate(exe: &Path) -> CandidateKind {
    if !exe.is_file() {
        return CandidateKind::Other;
    }
    let Some(dir) = exe.parent() else {
        return CandidateKind::Other;
    };
    if dir
        .join("resources")
        .join("bin")
        .join("language_server.exe")
        .is_file()
    {
        return CandidateKind::DesktopApp;
    }
    if looks_like_legacy_ide_resources(&dir.join("resources")) {
        return CandidateKind::LegacyIde;
    }
    CandidateKind::Other
}

#[cfg(any(target_os = "windows", test))]
fn pick_windows_executable(candidates: &[PathBuf], saw_legacy_ide: &mut bool) -> Option<PathBuf> {
    for path in candidates {
        match classify_windows_desktop_candidate(path) {
            CandidateKind::DesktopApp => return Some(path.clone()),
            CandidateKind::LegacyIde => *saw_legacy_ide = true,
            CandidateKind::Other => {}
        }
    }
    None
}

#[cfg(target_os = "macos")]
enum MacosBundleResolution {
    DesktopApp(PathBuf),
    LegacyIde,
    NotFound,
}

#[cfg(target_os = "macos")]
fn resolve_macos_bundle_executable(bundle: &Path) -> MacosBundleResolution {
    let plist = bundle.join("Contents/Info.plist");
    if !plist.is_file() {
        return MacosBundleResolution::NotFound;
    }
    let output = match Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(&plist)
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return MacosBundleResolution::NotFound,
    };
    let Some(exec) = parse_macos_bundle_executable(bundle, &output.stdout) else {
        return MacosBundleResolution::NotFound;
    };
    if !is_executable_file(&exec) {
        return MacosBundleResolution::NotFound;
    }
    match classify_macos_bundle_candidate(bundle) {
        CandidateKind::DesktopApp => MacosBundleResolution::DesktopApp(exec),
        CandidateKind::LegacyIde => MacosBundleResolution::LegacyIde,
        CandidateKind::Other => MacosBundleResolution::NotFound,
    }
}

#[cfg(any(target_os = "windows", test))]
fn is_windows_desktop_display_name(name: &str) -> bool {
    let trimmed = name.trim();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("antigravity") && !lower.contains("ide")
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_display_icon(raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Common formats: `"C:\Path\Antigravity.exe",0` or `C:\Path\Antigravity.exe,0`
    let unquoted = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split_once('"').map(|(inner, _)| inner)?
    } else {
        trimmed.split_once(',').map_or(trimmed, |(path, _)| path)
    };
    let path = unquoted.trim();
    if path.is_empty() || !path.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    Some(PathBuf::from(path))
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_uninstall_candidate(
    install_location: Option<&str>,
    display_icon: Option<&str>,
) -> Option<PathBuf> {
    if let Some(location) = install_location.map(str::trim).filter(|s| !s.is_empty()) {
        let base = location.trim_end_matches(['\\', '/']);
        if !base.is_empty() {
            return Some(PathBuf::from(format!(r"{base}\Antigravity.exe")));
        }
    }
    display_icon.and_then(parse_windows_display_icon)
}

#[cfg(any(target_os = "windows", test))]
const WINDOWS_UNINSTALL_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$roots = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$roots | ForEach-Object {
  Get-ItemProperty -Path $_ | Where-Object {
    $_.DisplayName -and $_.DisplayName -match '^Antigravity' -and $_.DisplayName -notmatch 'IDE'
  } | ForEach-Object {
    [PSCustomObject]@{
      DisplayName = $_.DisplayName
      InstallLocation = $_.InstallLocation
      DisplayIcon = $_.DisplayIcon
    }
  }
} | ConvertTo-Json -Compress
"#;

#[cfg(target_os = "windows")]
fn lookup_windows_uninstall_executable(saw_legacy_ide: &mut bool) -> Option<PathBuf> {
    use std::io::Read;
    use std::process::Stdio;
    let mut child = Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            WINDOWS_UNINSTALL_SCRIPT,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + WINDOWS_REGISTRY_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    let stdout = child.stdout.take()?;
    let mut buf = Vec::new();
    stdout.take(64 * 1024).read_to_end(&mut buf).ok()?;
    let text = String::from_utf8(buf).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let parsed: serde_json::Value = serde_json::from_str(trimmed).ok()?;
    let entries: Vec<&serde_json::Value> = match &parsed {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(_) => vec![&parsed],
        _ => return None,
    };
    for entry in entries {
        let Some(name) = entry.get("DisplayName").and_then(serde_json::Value::as_str) else {
            continue;
        };
        if !is_windows_desktop_display_name(name) {
            continue;
        }
        let install_location = entry
            .get("InstallLocation")
            .and_then(serde_json::Value::as_str);
        let display_icon = entry.get("DisplayIcon").and_then(serde_json::Value::as_str);
        if let Some(candidate) = parse_windows_uninstall_candidate(install_location, display_icon) {
            match classify_windows_desktop_candidate(&candidate) {
                CandidateKind::DesktopApp => return Some(candidate),
                CandidateKind::LegacyIde => *saw_legacy_ide = true,
                CandidateKind::Other => {}
            }
        }
    }
    None
}

fn resolve_executable(real_home: &Path) -> Result<PathBuf> {
    let env_name = desktop_bin_env();
    let override_val = std::env::var_os(&env_name);
    if let Some(path) = resolve_override(&env_name, override_val.as_deref())? {
        return Ok(path);
    }

    #[cfg(target_os = "linux")]
    {
        let _ = real_home;
        let candidates = [
            PathBuf::from("/usr/bin/antigravity-app"),
            PathBuf::from("/opt/Antigravity/antigravity-app"),
        ];
        pick_linux_executable(&candidates, &env_name)
    }

    #[cfg(target_os = "macos")]
    {
        let mut saw_legacy_ide = false;
        for bundle in [
            PathBuf::from("/Applications/Antigravity.app"),
            real_home.join("Applications/Antigravity.app"),
        ] {
            match resolve_macos_bundle_executable(&bundle) {
                MacosBundleResolution::DesktopApp(exec) => return Ok(exec),
                MacosBundleResolution::LegacyIde => saw_legacy_ide = true,
                MacosBundleResolution::NotFound => {}
            }
        }
        if saw_legacy_ide {
            return Err(legacy_ide_error(&env_name));
        }
        bail!(
            "Antigravity.app was not found in /Applications or ~/Applications; install Antigravity Desktop or set {env_name}"
        );
    }

    #[cfg(target_os = "windows")]
    {
        let _ = real_home;
        let mut candidates = Vec::new();
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            candidates.push(local.join("Programs\\Antigravity\\Antigravity.exe"));
            candidates.push(local.join("Programs\\antigravity-app\\Antigravity.exe"));
            candidates.push(local.join("Antigravity\\Antigravity.exe"));
        }
        if let Some(pf) = std::env::var_os("ProgramFiles").map(PathBuf::from) {
            candidates.push(pf.join("Antigravity\\Antigravity.exe"));
        }
        if let Some(pw64) = std::env::var_os("ProgramW6432").map(PathBuf::from) {
            candidates.push(pw64.join("Antigravity\\Antigravity.exe"));
        }
        let mut saw_legacy_ide = false;
        if let Some(found) = pick_windows_executable(&candidates, &mut saw_legacy_ide) {
            return Ok(found);
        }
        if let Some(found) = lookup_windows_uninstall_executable(&mut saw_legacy_ide) {
            return Ok(found);
        }
        if saw_legacy_ide {
            return Err(legacy_ide_error(&env_name));
        }
        bail!(
            "Antigravity Desktop executable was not found; install Antigravity Desktop or set {env_name}"
        );
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = real_home;
        bail!("Antigravity Desktop is supported on Linux, macOS, and Windows only; set {env_name}");
    }
}

/// Read-only check used by `init-antigravity` and `doctor antigravity` to
/// detect whether the Antigravity Desktop App executable is available.
pub(crate) fn has_installed_executable(real_home: &Path) -> bool {
    resolve_executable(real_home).is_ok()
}

fn read_ca_pair(config: &crate::AppConfig) -> Result<(String, String)> {
    let ca_cert = fs::read_to_string(&config.ca_cert_path)
        .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
    let ca_key = fs::read_to_string(&config.ca_key_path)
        .with_context(|| format!("failed to read {}", config.ca_key_path))?;
    Ok((ca_cert, ca_key))
}

pub(crate) fn run(args: &[String]) -> Result<()> {
    let ctx = resolve_default_gateway()?;
    let (ca_cert_pem, ca_key_pem) = read_ca_pair(&ctx.config)?;
    let spki_list = leaf_spki_list(&ca_cert_pem, &ca_key_pem)?;
    let executable = resolve_executable(&ctx.paths.home)?;

    let desktop = DesktopPaths::from_root(&ctx.paths.root);
    desktop.reject_symlinks()?;
    desktop.create_dirs()?;
    prepare_isolated_token(&desktop, &ctx.creds)?;
    prepare_app_storage(&desktop.app_storage)?;

    #[cfg(target_os = "linux")]
    crate::ensure_desktop_nss_ca(&desktop.home, &ctx.config.ca_cert_path)?;

    let endpoint: SocketAddr =
        agy_cli::ensure_gateway_ready(&ctx.paths, &ctx.config, &ctx.desired)?;
    let proxy = format!("http://{endpoint}");
    let launch_args = build_launch_args(&desktop.user_data, &proxy, &spki_list, args);

    let mut command = Command::new(&executable);
    command.args(&launch_args);
    apply_environment(
        &mut command,
        &desktop,
        &ctx.paths.home,
        &proxy,
        &ctx.config.ca_cert_path,
    );

    println!(
        "Starting Antigravity Desktop through the {} local proxy.",
        BRAND.product_name
    );
    println!("  executable={}", executable.display());
    println!("  profile={}", desktop.user_data.display());
    println!("  proxy={proxy}");

    let status = command
        .status()
        .with_context(|| format!("failed to start {}", executable.display()))?;
    if !status.success() {
        std::process::exit(status.code().unwrap_or(1));
    }
    Ok(())
}

pub(crate) fn doctor() -> Result<()> {
    let mut errors = Vec::new();
    println!("Antigravity Desktop doctor:");

    let ctx = match resolve_default_gateway() {
        Ok(ctx) => {
            println!(
                "  [OK] Antigravity mode: gateway (generation {}, host {})",
                ctx.creds.generation,
                agy_cli::gateway_url_host(&ctx.creds.base_url)
            );
            ctx
        }
        Err(err) => {
            println!("  [ERROR] Antigravity mode: {err:#}");
            bail!("Antigravity Desktop doctor found error(s)");
        }
    };

    match read_ca_pair(&ctx.config) {
        Ok((ca_cert, ca_key)) => {
            match agy_gateway::verify_readiness(&ctx.paths.root, &ca_cert, &ca_key, &ctx.desired) {
                Ok(endpoint) => {
                    println!("  [OK] agy listener: ready at {endpoint}");
                }
                Err(err) => {
                    let msg = format!("agy listener not ready ({err:#})");
                    println!("  [ERROR] {msg}");
                    errors.push(msg);
                }
            }
            match leaf_spki_list(&ca_cert, &ca_key) {
                Ok(_) => println!("  [OK] leaf SPKI pins: derived"),
                Err(err) => {
                    let msg = format!("leaf SPKI pin derivation failed ({err:#})");
                    println!("  [ERROR] {msg}");
                    errors.push(msg);
                }
            }
        }
        Err(err) => {
            let msg = format!("local proxy CA unreadable ({err:#})");
            println!("  [ERROR] {msg}");
            errors.push(msg);
        }
    }

    match resolve_executable(&ctx.paths.home) {
        Ok(path) => {
            println!("  [OK] executable: {}", path.display());
        }
        Err(err) => {
            let msg = format!("executable: {err:#}");
            println!("  [ERROR] {msg}");
            errors.push(msg);
        }
    }

    let desktop = DesktopPaths::from_root(&ctx.paths.root);
    if !desktop.profile_root.exists() {
        println!(
            "  [OK] isolated profile: not initialized yet (created on first `{} desktop antigravity` launch)",
            BRAND.binary_name
        );
    } else if let Err(err) = desktop.reject_symlinks() {
        let msg = format!("isolated profile: {err:#}");
        println!("  [ERROR] {msg}");
        errors.push(msg);
    } else {
        let (token, bytes) = agy_cli::read_agy_token_bytes(&desktop.token);
        match (token, bytes.as_deref()) {
            (AgyToken::RefreshToken(_), Some(raw))
                if agy_cli::matches_gateway_token_bytes(raw, &ctx.creds) =>
            {
                println!("  [OK] isolated token: matches active Gateway placeholder");
            }
            _ => {
                let msg = format!(
                    "isolated token at {} is missing or does not match active Gateway credentials",
                    desktop.token.display()
                );
                println!("  [ERROR] {msg}");
                errors.push(msg);
            }
        }
        match agy_cli::read_session(&desktop.session) {
            Session::Empty => println!("  [OK] isolated session: empty marker present"),
            _ => {
                let msg = format!(
                    "isolated session marker at {} is missing or invalid",
                    desktop.session.display()
                );
                println!("  [ERROR] {msg}");
                errors.push(msg);
            }
        }
        match fs::read(&desktop.app_storage) {
            Ok(bytes) => match serde_json::from_slice::<serde_json::Value>(&bytes) {
                Ok(serde_json::Value::Object(map)) => {
                    let missing: Vec<&str> = DEFAULT_APP_STORAGE_ENTRIES
                        .iter()
                        .filter_map(|(k, _)| (!map.contains_key(*k)).then_some(*k))
                        .collect();
                    if missing.is_empty() {
                        println!("  [OK] app_storage.json: valid");
                    } else {
                        let msg = format!(
                            "app_storage.json is missing default key(s): {}",
                            missing.join(", ")
                        );
                        println!("  [ERROR] {msg}");
                        errors.push(msg);
                    }
                }
                _ => {
                    let msg = format!(
                        "app_storage.json at {} is not a valid JSON object",
                        desktop.app_storage.display()
                    );
                    println!("  [ERROR] {msg}");
                    errors.push(msg);
                }
            },
            Err(err) => {
                let msg = format!(
                    "app_storage.json at {} is unreadable ({err})",
                    desktop.app_storage.display()
                );
                println!("  [ERROR] {msg}");
                errors.push(msg);
            }
        }
    }

    if !errors.is_empty() {
        bail!("Antigravity Desktop doctor found {} error(s)", errors.len());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::ffi::OsStr;

    #[test]
    fn desktop_bin_env_is_derived_from_brand() {
        let name = desktop_bin_env();
        assert_eq!(
            name,
            format!(
                "{}_ANTIGRAVITY_DESKTOP_BIN",
                BRAND.binary_name.to_ascii_uppercase()
            )
        );
    }

    #[test]
    fn filter_user_args_strips_both_equals_and_two_arg_forms() {
        let args = vec![
            "--verbose".to_string(),
            "--user-data-dir=/tmp/evil".to_string(),
            "--proxy-server".to_string(),
            "http://evil:9999".to_string(),
            "--ignore-certificate-errors-spki-list=AAAA".to_string(),
            "--ignore-certificate-errors-spki-list".to_string(),
            "BBBB".to_string(),
            "--user-data-dir".to_string(),
            "/tmp/evil2".to_string(),
            "--keep-me".to_string(),
            "value".to_string(),
            "--proxy-server".to_string(),
        ];
        assert_eq!(
            filter_user_args(&args),
            vec!["--verbose", "--keep-me", "value"]
        );
    }

    #[test]
    fn build_launch_args_includes_required_flags_and_filters_overrides() {
        let args = build_launch_args(
            Path::new("/root/desktop/antigravity/user-data"),
            "http://127.0.0.1:19999",
            "pin1,pin2,pin3",
            &[
                "--proxy-server=http://evil:80".to_string(),
                "--enable-logging".to_string(),
            ],
        );
        assert_eq!(
            args,
            vec![
                "--user-data-dir=/root/desktop/antigravity/user-data",
                "--proxy-server=http://127.0.0.1:19999",
                "--disable-quic",
                "--ignore-certificate-errors-spki-list=pin1,pin2,pin3",
                "--enable-logging",
            ]
        );
    }

    #[test]
    fn app_storage_seeds_defaults_and_preserves_existing_keys() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app_storage.json");
        prepare_app_storage(&path).unwrap();
        let seeded: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(seeded["ide-install-wizard-shown"], "true");
        assert_eq!(seeded["autoCheckForUpdates"], "false");

        let existing = serde_json::json!({
            "autoCheckForUpdates": "true",
            "customKey": 42,
        });
        fs::write(&path, serde_json::to_vec(&existing).unwrap()).unwrap();
        prepare_app_storage(&path).unwrap();
        let merged: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(merged["ide-install-wizard-shown"], "true");
        assert_eq!(merged["autoCheckForUpdates"], "true");
        assert_eq!(merged["customKey"], 42);

        fs::write(&path, b"not-json").unwrap();
        assert!(prepare_app_storage(&path).is_err());
    }

    #[test]
    fn isolated_token_writes_matching_unified_placeholder_and_empty_session() {
        let dir = tempfile::tempdir().unwrap();
        let desktop = DesktopPaths::from_root(dir.path());
        desktop.create_dirs().unwrap();
        let creds = GatewayCredentials {
            generation: 1,
            base_url: "https://gw.example.com".to_string(),
            api_key: agy_gateway::Secret::new("sk-test-key"),
            placeholder_refresh: agy_gateway::Secret::new(
                agy_gateway::new_gateway_refresh_placeholder(),
            ),
            placeholder_access: agy_gateway::Secret::new(
                agy_gateway::new_gateway_access_placeholder(),
            ),
            created_at: "2026-12-25T00:00:00Z".to_string(),
        };
        prepare_isolated_token(&desktop, &creds).unwrap();
        let (tok, bytes) = agy_cli::read_agy_token_bytes(&desktop.token);
        assert!(matches!(tok, AgyToken::RefreshToken(_)));
        assert!(agy_cli::matches_gateway_token_bytes(
            bytes.as_deref().unwrap(),
            &creds
        ));
        let parsed: serde_json::Value = serde_json::from_slice(bytes.as_deref().unwrap()).unwrap();
        assert_eq!(parsed["auth_method"], "consumer");
        assert_eq!(parsed["unified"], true);
        assert_eq!(agy_cli::read_session(&desktop.session), Session::Empty);

        // Tampered session and token are refreshed cleanly.
        fs::write(&desktop.token, b"{}").unwrap();
        fs::write(&desktop.session, b"stale").unwrap();
        prepare_isolated_token(&desktop, &creds).unwrap();
        let (_, bytes2) = agy_cli::read_agy_token_bytes(&desktop.token);
        assert!(agy_cli::matches_gateway_token_bytes(
            bytes2.as_deref().unwrap(),
            &creds
        ));
        assert_eq!(agy_cli::read_session(&desktop.session), Session::Empty);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&desktop.token).unwrap().permissions().mode() & 0o777,
                0o600
            );
            assert_eq!(
                fs::metadata(&desktop.session).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn leaf_spki_list_produces_three_valid_sha256_pins() {
        let (ca_cert, ca_key) = crate::generate_installation_ca().unwrap();
        let list = leaf_spki_list(&ca_cert, &ca_key).unwrap();
        let pins: Vec<&str> = list.split(',').collect();
        assert_eq!(pins.len(), 3);
        for pin in pins {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(pin)
                .unwrap();
            assert_eq!(decoded.len(), 32);
        }
        // Deterministic for the same CA key.
        assert_eq!(list, leaf_spki_list(&ca_cert, &ca_key).unwrap());
    }

    #[test]
    fn override_fails_closed_when_invalid_and_ignores_empty() {
        assert_eq!(resolve_override("TEST_BIN", None).unwrap(), None);
        assert_eq!(
            resolve_override("TEST_BIN", Some(OsStr::new(""))).unwrap(),
            None
        );
        let missing = Path::new("/nonexistent/antigravity-desktop-bin");
        assert!(resolve_override("TEST_BIN", Some(missing.as_os_str())).is_err());

        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("fake-app");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        #[cfg(unix)]
        {
            // Non-executable file must be rejected.
            assert!(resolve_override("TEST_BIN", Some(bin.as_os_str())).is_err());
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(
            resolve_override("TEST_BIN", Some(bin.as_os_str())).unwrap(),
            Some(bin)
        );
    }

    #[test]
    fn apply_environment_isolates_home_proxy_ca_and_strips_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let desktop = DesktopPaths::from_root(dir.path());
        let mut command = Command::new("unused");
        apply_environment(
            &mut command,
            &desktop,
            Path::new("/real/home"),
            "http://127.0.0.1:19999",
            "/root/ca.crt",
        );
        let vars: HashMap<_, _> = command.get_envs().collect();
        let lookup = |name: &str| -> Option<Option<&OsStr>> {
            #[cfg(windows)]
            {
                vars.iter()
                    .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(name))
                    .map(|(_, v)| *v)
            }
            #[cfg(not(windows))]
            {
                vars.get(OsStr::new(name)).copied()
            }
        };
        for key in agy_cli::CONFLICTING_ENV {
            let expected = match *key {
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "http_proxy" | "https_proxy"
                | "all_proxy" => Some(OsStr::new("http://127.0.0.1:19999")),
                "NO_PROXY" | "no_proxy" => Some(OsStr::new(crate::claude_launcher::LOCAL_NO_PROXY)),
                "AGY_CA_CERT" => Some(OsStr::new("/root/ca.crt")),
                _ => None,
            };
            assert_eq!(lookup(key), Some(expected), "{key}");
        }
        assert_eq!(
            vars.get(OsStr::new("NODE_TLS_REJECT_UNAUTHORIZED")),
            Some(&None)
        );
        assert_eq!(vars.get(OsStr::new("ELECTRON_RUN_AS_NODE")), Some(&None));
        assert_eq!(vars.get(OsStr::new("NODE_OPTIONS")), Some(&None));
        assert_eq!(vars.get(OsStr::new("NODE_PATH")), Some(&None));
        assert_eq!(
            vars.get(OsStr::new("HOME")),
            Some(&Some(desktop.home.as_os_str()))
        );
        assert_eq!(
            vars.get(OsStr::new("AGY_CLI_FORCE_FILE_TOKEN_STORAGE")),
            Some(&Some(OsStr::new("1")))
        );
        assert_eq!(
            vars.get(OsStr::new("NODE_EXTRA_CA_CERTS")),
            Some(&Some(OsStr::new("/root/ca.crt")))
        );
        assert_eq!(
            vars.get(OsStr::new("SSL_CERT_FILE")),
            Some(&Some(OsStr::new("/root/ca.crt")))
        );
        #[cfg(unix)]
        assert_eq!(
            vars.get(OsStr::new("SHELL")),
            Some(&Some(OsStr::new("/bin/sh")))
        );
    }

    #[test]
    fn macos_bundle_plist_validation_accepts_only_antigravity_ids() {
        let bundle = Path::new("/Applications/Antigravity.app");
        let ok = serde_json::json!({
            "CFBundleIdentifier": "com.google.antigravity",
            "CFBundleExecutable": "Antigravity"
        });
        assert_eq!(
            parse_macos_bundle_executable(bundle, &serde_json::to_vec(&ok).unwrap()),
            Some(bundle.join("Contents/MacOS/Antigravity"))
        );
        let insiders = serde_json::json!({
            "CFBundleIdentifier": "com.google.antigravity.insiders"
        });
        assert_eq!(
            parse_macos_bundle_executable(bundle, &serde_json::to_vec(&insiders).unwrap()),
            Some(bundle.join("Contents/MacOS/Antigravity"))
        );
        let wrong_id = serde_json::json!({
            "CFBundleIdentifier": "com.google.other",
            "CFBundleExecutable": "Antigravity"
        });
        assert_eq!(
            parse_macos_bundle_executable(bundle, &serde_json::to_vec(&wrong_id).unwrap()),
            None
        );
        let traversal = serde_json::json!({
            "CFBundleIdentifier": "com.google.antigravity",
            "CFBundleExecutable": "../evil"
        });
        assert_eq!(
            parse_macos_bundle_executable(bundle, &serde_json::to_vec(&traversal).unwrap()),
            None
        );
    }

    #[test]
    fn windows_uninstall_helpers_exclude_ide_and_parse_display_icon() {
        assert!(is_windows_desktop_display_name("Antigravity"));
        assert!(is_windows_desktop_display_name("Antigravity 2.43.1"));
        assert!(!is_windows_desktop_display_name("Antigravity IDE"));
        assert!(!is_windows_desktop_display_name("Google Antigravity IDE"));
        assert!(!is_windows_desktop_display_name("Other App"));

        assert_eq!(
            parse_windows_display_icon(r#""C:\Program Files\Antigravity\Antigravity.exe",0"#),
            Some(PathBuf::from(
                r"C:\Program Files\Antigravity\Antigravity.exe"
            ))
        );
        assert_eq!(
            parse_windows_display_icon(r"C:\Apps\Antigravity\Antigravity.exe,0"),
            Some(PathBuf::from(r"C:\Apps\Antigravity\Antigravity.exe"))
        );
        assert_eq!(parse_windows_display_icon(r"C:\Apps\icon.ico"), None);

        assert_eq!(
            parse_windows_uninstall_candidate(
                Some(r"C:\Apps\Antigravity"),
                Some(r"C:\Other\Other.exe,0")
            ),
            Some(PathBuf::from(r"C:\Apps\Antigravity\Antigravity.exe"))
        );
        assert_eq!(
            parse_windows_uninstall_candidate(None, Some(r"C:\Apps\Antigravity.exe,0")),
            Some(PathBuf::from(r"C:\Apps\Antigravity.exe"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn reject_symlinks_blocks_symlinked_token_file() {
        let dir = tempfile::tempdir().unwrap();
        let desktop = DesktopPaths::from_root(dir.path());
        desktop.create_dirs().unwrap();
        let target = dir.path().join("outside");
        fs::write(&target, b"secret").unwrap();
        std::os::unix::fs::symlink(&target, &desktop.token).unwrap();
        assert!(desktop.reject_symlinks().is_err());
    }

    #[cfg(unix)]
    fn write_executable(path: &Path) {
        use std::os::unix::fs::PermissionsExt;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn linux_desktop_candidate_distinguishes_hub_from_legacy_ide_and_follows_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        // Legacy IDE (has resources/app/extensions/antigravity, no language_server).
        let legacy_root = dir.path().join("legacy");
        let legacy_exe = legacy_root.join("antigravity-app");
        write_executable(&legacy_exe);
        fs::create_dir_all(legacy_root.join("resources/app/extensions/antigravity")).unwrap();
        assert_eq!(
            classify_linux_desktop_candidate(&legacy_exe),
            CandidateKind::LegacyIde
        );

        let err = pick_linux_executable(std::slice::from_ref(&legacy_exe), "TEST_DESKTOP_BIN")
            .unwrap_err()
            .to_string();
        assert!(err.contains("legacy Antigravity IDE"), "{err}");
        assert!(err.contains("TEST_DESKTOP_BIN"), "{err}");

        // Legacy IDE detected via product.json alone.
        let legacy_product = dir.path().join("legacy-product");
        let legacy_product_exe = legacy_product.join("antigravity-app");
        write_executable(&legacy_product_exe);
        fs::create_dir_all(legacy_product.join("resources/app")).unwrap();
        fs::write(legacy_product.join("resources/app/product.json"), b"{}").unwrap();
        assert_eq!(
            classify_linux_desktop_candidate(&legacy_product_exe),
            CandidateKind::LegacyIde
        );

        // Hub Desktop App with non-executable language_server is rejected.
        let non_exec_root = dir.path().join("non-exec-ls");
        let non_exec_exe = non_exec_root.join("antigravity-app");
        write_executable(&non_exec_exe);
        let non_exec_ls = non_exec_root.join("resources/bin/language_server");
        fs::create_dir_all(non_exec_ls.parent().unwrap()).unwrap();
        fs::write(&non_exec_ls, b"not-exec").unwrap();
        assert_eq!(
            classify_linux_desktop_candidate(&non_exec_exe),
            CandidateKind::Other
        );

        // Hub Desktop App referenced via symlink resolves to real dir and is accepted.
        let hub_root = dir.path().join("hub");
        let hub_exe = hub_root.join("antigravity-app");
        write_executable(&hub_exe);
        write_executable(&hub_root.join("resources/bin/language_server"));
        let link = bin_dir.join("antigravity-app");
        std::os::unix::fs::symlink(&hub_exe, &link).unwrap();
        assert_eq!(
            classify_linux_desktop_candidate(&link),
            CandidateKind::DesktopApp
        );
        // Legacy candidate first, Hub second -> picks Hub.
        assert_eq!(
            pick_linux_executable(&[legacy_exe, link.clone()], "TEST_DESKTOP_BIN").unwrap(),
            link
        );

        // No candidates -> generic not-found message.
        let missing_err = pick_linux_executable(&[dir.path().join("missing")], "TEST_DESKTOP_BIN")
            .unwrap_err()
            .to_string();
        assert!(!missing_err.contains("legacy"), "{missing_err}");
        assert!(missing_err.contains("TEST_DESKTOP_BIN"), "{missing_err}");
    }

    #[cfg(unix)]
    #[test]
    fn macos_bundle_candidate_distinguishes_hub_from_legacy_ide() {
        let dir = tempfile::tempdir().unwrap();

        let legacy_bundle = dir.path().join("Legacy.app");
        fs::create_dir_all(legacy_bundle.join("Contents/Resources/app")).unwrap();
        fs::write(
            legacy_bundle.join("Contents/Resources/app/product.json"),
            b"{}",
        )
        .unwrap();
        assert_eq!(
            classify_macos_bundle_candidate(&legacy_bundle),
            CandidateKind::LegacyIde
        );

        let hub_bundle = dir.path().join("Hub.app");
        write_executable(&hub_bundle.join("Contents/Resources/bin/language_server"));
        assert_eq!(
            classify_macos_bundle_candidate(&hub_bundle),
            CandidateKind::DesktopApp
        );

        let empty_bundle = dir.path().join("Empty.app");
        fs::create_dir_all(empty_bundle.join("Contents/Resources")).unwrap();
        assert_eq!(
            classify_macos_bundle_candidate(&empty_bundle),
            CandidateKind::Other
        );
    }

    #[test]
    fn windows_desktop_candidate_distinguishes_hub_from_legacy_ide() {
        let dir = tempfile::tempdir().unwrap();

        let legacy_root = dir.path().join("legacy");
        let legacy_exe = legacy_root.join("Antigravity.exe");
        fs::create_dir_all(legacy_root.join("resources/app/extensions/antigravity")).unwrap();
        fs::write(&legacy_exe, b"exe").unwrap();
        assert_eq!(
            classify_windows_desktop_candidate(&legacy_exe),
            CandidateKind::LegacyIde
        );
        let mut saw_legacy = false;
        assert_eq!(
            pick_windows_executable(std::slice::from_ref(&legacy_exe), &mut saw_legacy),
            None
        );
        assert!(saw_legacy);

        let hub_root = dir.path().join("hub");
        let hub_exe = hub_root.join("Antigravity.exe");
        let ls = hub_root.join("resources/bin/language_server.exe");
        fs::create_dir_all(ls.parent().unwrap()).unwrap();
        fs::write(&hub_exe, b"exe").unwrap();
        fs::write(&ls, b"ls").unwrap();
        assert_eq!(
            classify_windows_desktop_candidate(&hub_exe),
            CandidateKind::DesktopApp
        );
        let mut saw_legacy = false;
        assert_eq!(
            pick_windows_executable(&[legacy_exe, hub_exe.clone()], &mut saw_legacy),
            Some(hub_exe)
        );
        assert!(saw_legacy);
    }

    #[test]
    fn windows_uninstall_script_uses_valid_pipeline() {
        assert!(!WINDOWS_UNINSTALL_SCRIPT.contains("foreach ($root"));
        assert!(WINDOWS_UNINSTALL_SCRIPT.contains("$roots | ForEach-Object {"));
        assert!(WINDOWS_UNINSTALL_SCRIPT.contains("} | ConvertTo-Json -Compress"));
    }

    #[test]
    fn explicit_override_allows_legacy_ide_or_wrapper_without_language_server() {
        let dir = tempfile::tempdir().unwrap();
        let wrapper = dir.path().join("Antigravity");
        fs::create_dir_all(dir.path().join("resources/app/extensions/antigravity")).unwrap();
        #[cfg(unix)]
        write_executable(&wrapper);
        #[cfg(not(unix))]
        fs::write(&wrapper, b"wrapper").unwrap();
        assert_eq!(
            resolve_override("TEST_DESKTOP_BIN", Some(wrapper.as_os_str())).unwrap(),
            Some(wrapper)
        );
    }
}
