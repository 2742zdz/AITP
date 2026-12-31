//! Grok Transparent Local Proxy CLI (`init-grok`, `grok status`, `grok logout`,
//! `grok [--] <args>`, `doctor grok`), placeholder `~/.grok/auth.json`
//! management, and the `<root>/shims/grok` transparent launcher.
//!
//! Works identically in both `Cli::Multi` (AITP) and `Cli::Single`
//! distributions, operating on the default environment of the program root
//! (the brand's home directory) while respecting `$GROK_HOME` (and
//! `$GROK_AUTH_PATH`) for `auth.json`.
//!
//! NEVER writes or modifies `cli_chat_proxy_base_url` in `~/.grok/config.toml`.
use crate::agy_cli::{self, EntryOwner, SHIMS_DIR, ShellState, ShimRecord};
#[cfg(unix)]
use crate::agy_cli::{ShellFile, ShellPlan, ShellRecord};
use crate::agy_credentials::constant_time_eq;
use crate::brand::BRAND;
use crate::grok_gateway::{
    self as gw_store, GrokGatewayCredentials, GrokGatewayStoreFile, GrokListenerConfig,
    GrokListenerRead, GrokMode, PLACEHOLDER_EXPIRES_AT_RFC3339, PLACEHOLDER_SUBJECT, READY_WAIT,
    ResolvedGrokActivation, SHELL_STATE_FILE, SHIM_RECORD_FILE, XAI_AUTH_SCOPE,
    XAI_OAUTH2_CLIENT_ID, XAI_OAUTH2_ISSUER,
};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub(crate) const GROK_LOCAL_NO_PROXY: &str = "localhost,127.0.0.1,::1";
pub(crate) const SET_ASIDE_PREFIX: &str = ".grok-old-";
pub(crate) const MANAGED_GROK_CLI_DIR: &str = "grok-cli";
pub(crate) const MANAGED_GROK_HOME_DIR: &str = "grok-home";
pub(crate) const UNIFIED_EMPTY_AUTH_FILE: &str = "unified-auth.json";
const CURSOR_SESSION_SCOPE: &str = "cursor::session";
const OFFICIAL_CLASSIC_BASE_URLS: &[&str] = &[
    "https://x.ai/cli",
    "https://storage.googleapis.com/grok-build-public-artifacts/cli",
];
const MAX_GROK_BINARY_BYTES: u64 = 512 * 1024 * 1024;
const MAX_VERSION_PROBE_BYTES: usize = 4096;
const VERSION_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const AUTH_JSON_MAX_BYTES: usize = 256 * 1024;
const MAX_DEPTH: u32 = 2;

/// Environment variables cleared before launching `grok` so conflicting proxy,
/// CA, API-key, or base-URL overrides cannot bypass the transparent local
/// HTTPS proxy.
pub(crate) const CONFLICTING_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "GROK_EXTRA_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "SSL_CERT_FILE",
    "XAI_API_KEY",
    "GROK_API_KEY",
    "GROK_CODE_XAI_API_KEY",
    "GROK_DEPLOYMENT_KEY",
    "GROK_AUTH",
    "GROK_MODELS_BASE_URL",
    "GROK_MODELS_LIST_URL",
    "GROK_XAI_API_BASE_URL",
    "GROK_DISABLE_API_KEY_AUTH",
    "GROK_AUTH_PROVIDER_COMMAND",
    "GROK_OIDC_ISSUER",
    "GROK_OIDC_CLIENT_ID",
    "CURSOR_AUTH_TOKEN",
    "CURSOR_API_KEY",
    "CURSOR_API_ENDPOINT",
    "CLI_CHAT_PROXY_BASE_URL",
    "GROK_PRODUCTION_CLI_CHAT_PROXY_BASE_URL",
];

const PROXY_ENV: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

fn depth_variable() -> String {
    format!("{}_GROK_DEPTH", BRAND.binary_name.to_ascii_uppercase())
}

fn forwarded_variable() -> String {
    format!("{}_GROK_ENTRY", BRAND.binary_name.to_ascii_uppercase())
}

// ------------------------------------------------------------------ Commands

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrokCommand {
    Logout,
    Status,
    Run(Vec<String>),
}

impl GrokCommand {
    pub(crate) fn writes_private_state(&self) -> bool {
        matches!(self, Self::Logout)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct InitGrokArgs {
    pub(crate) base_url: String,
    pub(crate) api_key: String,
    pub(crate) brief: bool,
    pub(crate) replace: bool,
}

fn init_grok_usage() -> String {
    let bin = BRAND.binary_name;
    format!(
        "Usage:\n  {bin} init-grok --base-url <url> [--api-key <key>] [--replace] [--brief]\n  {bin} init-grok <base_url> <api_key> [--replace] [--brief]"
    )
}

pub(crate) fn usage_lines() -> String {
    let bin = BRAND.binary_name;
    format!(
        "\n  {bin} init-grok --base-url <url> [--api-key <key>] [--replace] [--brief]  # configure Grok transparent proxy mode\n  {bin} grok status                                                # show the grok setup and status\n  {bin} grok logout                                                # sign out of grok\n  {bin} grok [--] [grok arguments]                                 # run grok through {bin} (what the `grok` entry does)\n  {bin} doctor grok                                                # check Grok configuration"
    )
}

/// Parses `<bin> init-grok ...` without ever echoing raw secret values.
pub(crate) fn parse_init_grok(args: &[String]) -> Result<InitGrokArgs> {
    let mut base_url: Option<String> = None;
    let mut api_key: Option<String> = None;
    let mut brief = false;
    let mut replace = false;
    let mut positionals: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--base-url" => {
                i += 1;
                let value = args.get(i).with_context(|| {
                    format!("Missing value for --base-url\n\n{}", init_grok_usage())
                })?;
                if base_url.replace(value.clone()).is_some() {
                    bail!("--base-url given twice");
                }
            }
            "--api-key" => {
                i += 1;
                let value = args.get(i).with_context(|| {
                    format!("Missing value for --api-key\n\n{}", init_grok_usage())
                })?;
                if api_key.replace(value.clone()).is_some() {
                    bail!("--api-key given twice");
                }
            }
            "--brief" => brief = true,
            "--replace" => replace = true,
            "-h" | "--help" => bail!("{}", init_grok_usage()),
            _ if arg.starts_with("--base-url=") => {
                let value = &arg["--base-url=".len()..];
                if base_url.replace(value.to_string()).is_some() {
                    bail!("--base-url given twice");
                }
            }
            _ if arg.starts_with("--api-key=") => {
                let value = &arg["--api-key=".len()..];
                if api_key.replace(value.to_string()).is_some() {
                    bail!("--api-key given twice");
                }
            }
            _ if arg.starts_with('-') => {
                let name = arg.split('=').next().unwrap_or(arg);
                bail!(
                    "Unknown option for `init-grok`: {name}\n\n{}",
                    init_grok_usage()
                );
            }
            value => {
                if positionals.len() >= 2 {
                    bail!(
                        "Unexpected positional argument for `init-grok` (value not shown)\n\n{}",
                        init_grok_usage()
                    );
                }
                positionals.push(value.to_string());
            }
        }
        i += 1;
    }

    let mut iter = positionals.into_iter();
    if base_url.is_none()
        && let Some(value) = iter.next()
    {
        base_url = Some(value);
    }
    if api_key.is_none()
        && let Some(value) = iter.next()
    {
        api_key = Some(value);
    }
    if iter.next().is_some() {
        bail!(
            "Unexpected positional argument for `init-grok` (value not shown)\n\n{}",
            init_grok_usage()
        );
    }

    let raw_url =
        base_url.with_context(|| format!("--base-url is required\n\n{}", init_grok_usage()))?;
    let base_url = gw_store::validate_grok_base_url(&raw_url)?;
    let raw_key = match api_key {
        Some(key) => key,
        None => agy_cli::read_secret_from_tty(&format!("Grok Gateway API key for {base_url}: "))?,
    };
    let api_key = gw_store::validate_grok_api_key(&raw_key)?;

    Ok(InitGrokArgs {
        base_url,
        api_key,
        brief,
        replace,
    })
}

pub(crate) fn parse(args: &[String]) -> Result<GrokCommand> {
    match args.first().map(String::as_str) {
        Some("logout") => {
            if let Some(extra) = args.get(1) {
                bail!("Unexpected argument after grok logout: {extra}");
            }
            Ok(GrokCommand::Logout)
        }
        Some("status") => {
            if let Some(extra) = args.get(1) {
                bail!("Unexpected argument after grok status: {extra}");
            }
            Ok(GrokCommand::Status)
        }
        Some("--") => Ok(GrokCommand::Run(args[1..].to_vec())),
        _ => Ok(GrokCommand::Run(args.to_vec())),
    }
}

pub(crate) fn parse_entry(args: &[String]) -> Result<GrokCommand> {
    Ok(GrokCommand::Run(args.to_vec()))
}

/// Whether this process was started as the `grok` shim entry.
pub(crate) fn invoked_as_entry() -> bool {
    #[cfg(windows)]
    let name = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.file_stem().map(OsStr::to_os_string));
    #[cfg(not(windows))]
    let name = std::env::args_os()
        .next()
        .and_then(|first| Path::new(&first).file_name().map(OsStr::to_os_string));
    name.is_some_and(|name| name.eq_ignore_ascii_case("grok"))
}

pub(crate) fn prepare_entry() -> Result<()> {
    #[cfg(windows)]
    {
        let exe = std::env::current_exe().context("failed to resolve the grok entry")?;
        if std::env::var_os(forwarded_variable()).is_some() || current_depth() >= MAX_DEPTH {
            bail!(
                "the grok entry started itself again; run `{} init-grok` to repair it",
                BRAND.binary_name
            );
        }
        let record = agy_cli::read_shim_record(&exe.with_file_name(SHIM_RECORD_FILE))
            .filter(|record| trusted_windows_record(record, &exe))
            .with_context(|| {
                format!(
                    "the grok entry has no valid record of its program; run `{} init-grok` again",
                    BRAND.binary_name
                )
            })?;
        let mut command = std::process::Command::new(&record.program);
        command
            .arg("grok")
            .arg("--")
            .args(std::env::args_os().skip(1))
            .env(forwarded_variable(), "1");
        if std::env::var_os(BRAND.env.home).is_none() && !is_default_root(&record.root) {
            command.env(BRAND.env.home, &record.root);
        }
        let status = command
            .status()
            .with_context(|| format!("failed to run {}", record.program.display()))?;
        std::process::exit(status.code().unwrap_or(1));
    }
    #[cfg(not(windows))]
    {
        if std::env::var_os(BRAND.env.home).is_some() {
            return Ok(());
        }
        let Some(root) = unix_entry_root() else {
            return Ok(());
        };
        if !is_default_root(&root) {
            // SAFETY: runs before any other thread exists in `run_with`.
            unsafe { std::env::set_var(BRAND.env.home, &root) };
        }
        Ok(())
    }
}

fn is_default_root(root: &Path) -> bool {
    let Ok((_, default)) = crate::environment_scope::layout() else {
        return false;
    };
    crate::environment_scope::normalize(root).is_ok_and(|root| root == default)
}

#[cfg(not(windows))]
fn unix_entry_root() -> Option<PathBuf> {
    let first = PathBuf::from(std::env::args_os().next()?);
    let exe = std::env::current_exe().ok()?;
    let entry = if first.components().count() > 1 {
        first
    } else {
        let path = std::env::var_os("PATH")?;
        let exe_canon = std::fs::canonicalize(&exe).ok()?;
        std::env::split_paths(&path)
            .map(|directory| directory.join("grok"))
            .find(|candidate| std::fs::canonicalize(candidate).ok().as_ref() == Some(&exe_canon))?
    };
    let parent = entry.parent()?;
    let directory = std::fs::canonicalize(parent)
        .or_else(|_| std::path::absolute(parent))
        .ok()?;
    if directory.file_name()? == SHIMS_DIR {
        return directory.parent().map(Path::to_path_buf);
    }
    None
}

#[cfg(windows)]
fn trusted_windows_record(record: &ShimRecord, exe: &Path) -> bool {
    let program = &record.program;
    let entry_dir = exe.parent().and_then(|dir| dunce::canonicalize(dir).ok());
    let dir_ok = entry_dir.as_ref().is_some_and(|dir| {
        dunce::canonicalize(record.root.join(SHIMS_DIR))
            .ok()
            .as_ref()
            == Some(dir)
    });
    record.matches_brand()
        && program.is_absolute()
        && record.root.is_absolute()
        && program.is_file()
        && !program
            .file_stem()
            .is_some_and(|stem| stem.eq_ignore_ascii_case("grok"))
        && !program.with_file_name(SHIM_RECORD_FILE).exists()
        && identity(program).is_some()
        && identity(program) != identity(exe)
        && dir_ok
}

// ------------------------------------------------------------------ Paths & auth.json

pub(crate) struct Paths {
    pub(crate) root: PathBuf,
    pub(crate) home: PathBuf,
    pub(crate) grok_home: PathBuf,
}

impl Paths {
    pub(crate) fn resolve() -> Result<Self> {
        let (home, root) = crate::environment_scope::layout()?;
        let grok_home = resolve_grok_home(&home);
        Ok(Self {
            root,
            home,
            grok_home,
        })
    }

    pub(crate) fn shims(&self) -> PathBuf {
        self.root.join(SHIMS_DIR)
    }

    pub(crate) fn managed_grok_home(&self) -> PathBuf {
        self.root.join(MANAGED_GROK_HOME_DIR)
    }

    pub(crate) fn unified_empty_auth_path(&self) -> PathBuf {
        self.managed_grok_home().join(UNIFIED_EMPTY_AUTH_FILE)
    }

    pub(crate) fn ensure_unified_empty_auth_file(&self) -> Result<PathBuf> {
        ensure_non_symlink_dir(&self.managed_grok_home())?;
        let path = self.unified_empty_auth_path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if !meta.file_type().is_file() {
                bail!(
                    "{} is not a regular file (symlinks are not followed)",
                    path.display()
                );
            }
            let raw = std::fs::read(&path)
                .with_context(|| format!("failed to read existing {}", path.display()))?;
            if raw == b"{}\n" || raw == b"{}" {
                return Ok(path);
            }
            bail!(
                "{} already exists with non-empty content and will not be overwritten; remove or move it before launching [unified] grok",
                path.display()
            );
        }
        crate::private_file::write(&path, b"{}\n")
            .with_context(|| format!("failed to write {}", path.display()))?;
        Ok(path)
    }

    pub(crate) fn managed_grok_bin_dir(&self) -> PathBuf {
        self.root.join(MANAGED_GROK_CLI_DIR).join("bin")
    }

    pub(crate) fn managed_grok_bin(&self) -> PathBuf {
        self.managed_grok_bin_dir()
            .join(if cfg!(windows) { "grok.exe" } else { "grok" })
    }

    pub(crate) fn auth_json(&self) -> PathBuf {
        resolve_auth_json_path(&self.grok_home)
    }

    pub(crate) fn grok_home_explicit(&self) -> bool {
        env_var_non_empty("GROK_HOME") || env_var_non_empty("GROK_AUTH_PATH")
    }

    /// Returns `(effective_grok_home, is_isolated)`.
    ///
    /// Isolated mode (`<root>/grok-home`) is selected automatically whenever
    /// the caller did not explicitly set `$GROK_HOME`/`$GROK_AUTH_PATH` AND:
    /// - `<root>/grok-home/auth.json` or `<root>/grok-cli/bin/grok[.exe]` already exists, OR
    /// - default `~/.grok/auth.json` holds a `cursor::session` scope (without our xAI scope), OR
    /// - binary discovery resolves to `ManagedClassic` or `SystemUnified`.
    ///
    /// This preserves a user's existing `[unified]` Grok / `cursor::session`
    /// installation untouched while Grok runs transparently against the
    /// configured Gateway.
    pub(crate) fn effective_grok_home_with(
        &self,
        search: &OsStr,
        explicit_override: bool,
    ) -> (PathBuf, bool) {
        if explicit_override {
            return (self.grok_home.clone(), false);
        }
        let managed_home = self.managed_grok_home();
        if managed_home.join("auth.json").exists() || self.managed_grok_bin().exists() {
            return (managed_home, true);
        }
        if default_auth_has_cursor_session_only(&self.grok_home.join("auth.json")) {
            return (managed_home, true);
        }
        match resolve_grok_binary(self, search) {
            GrokBinaryResolution::ManagedClassic { .. }
            | GrokBinaryResolution::SystemUnified { .. } => (managed_home, true),
            GrokBinaryResolution::SystemClassic { .. } | GrokBinaryResolution::Missing => {
                (self.grok_home.clone(), false)
            }
        }
    }

    pub(crate) fn effective_auth_json_with(
        &self,
        search: &OsStr,
        explicit_override: bool,
    ) -> (PathBuf, bool) {
        let (home, isolated) = self.effective_grok_home_with(search, explicit_override);
        if isolated {
            (home.join("auth.json"), true)
        } else {
            (resolve_auth_json_path(&home), false)
        }
    }
}

fn env_var_non_empty(name: &str) -> bool {
    std::env::var_os(name).is_some_and(|v| !v.is_empty())
}

fn default_auth_has_cursor_session_only(auth_path: &Path) -> bool {
    matches!(
        read_auth_file(auth_path),
        AuthFileRead::Map { map, .. }
            if map.contains_key(CURSOR_SESSION_SCOPE) && !map.contains_key(XAI_AUTH_SCOPE)
    )
}

/// Resolves Grok home identically to official `xai-dirs`: non-empty
/// `$GROK_HOME` verbatim, otherwise `<home>/.grok`.
pub(crate) fn resolve_grok_home(home: &Path) -> PathBuf {
    if let Some(env_val) = std::env::var_os("GROK_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_val);
    }
    home.join(".grok")
}

/// Resolves `auth.json` identically to `xai-grok-login`: non-empty
/// `$GROK_AUTH_PATH`, otherwise `<grok_home>/auth.json`.
pub(crate) fn resolve_auth_json_path(grok_home: &Path) -> PathBuf {
    if let Some(env_val) = std::env::var_os("GROK_AUTH_PATH").filter(|v| !v.is_empty()) {
        return PathBuf::from(env_val);
    }
    grok_home.join("auth.json")
}

#[derive(Debug)]
pub(crate) enum AuthFileRead {
    Missing,
    NotRegular,
    Unusable(String),
    Map {
        map: BTreeMap<String, Value>,
        raw: Vec<u8>,
    },
}

pub(crate) fn read_auth_file(path: &Path) -> AuthFileRead {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return AuthFileRead::Missing,
        Err(error) => return AuthFileRead::Unusable(error.to_string()),
    };
    if !meta.file_type().is_file() {
        return AuthFileRead::NotRegular;
    }
    if meta.len() as usize > AUTH_JSON_MAX_BYTES {
        return AuthFileRead::Unusable("file exceeds size limit".to_string());
    }
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(error) => return AuthFileRead::Unusable(error.to_string()),
    };
    let trimmed = match std::str::from_utf8(&raw) {
        Ok(text) => text.trim(),
        Err(_) => return AuthFileRead::Unusable("not valid UTF-8".to_string()),
    };
    if trimmed.is_empty() {
        return AuthFileRead::Map {
            map: BTreeMap::new(),
            raw,
        };
    }
    match serde_json::from_str::<BTreeMap<String, Value>>(trimmed) {
        Ok(map) => AuthFileRead::Map { map, raw },
        Err(_) => AuthFileRead::Unusable("not a valid JSON object".to_string()),
    }
}

/// Builds the official `xai-grok-login` `GrokAuth` entry for the default xAI
/// OAuth2 scope (`https://auth.x.ai::b1a00492-073a-47ea-816f-4c329264a828`).
pub(crate) fn build_placeholder_auth_entry(
    placeholder_access: &str,
    placeholder_refresh: &str,
) -> Value {
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
    json!({
        "key": placeholder_access,
        "auth_mode": "oidc",
        "create_time": now,
        "user_id": PLACEHOLDER_SUBJECT,
        "email": Value::Null,
        "coding_data_retention_opt_out": true,
        "refresh_token": placeholder_refresh,
        "expires_at": PLACEHOLDER_EXPIRES_AT_RFC3339,
        "oidc_issuer": XAI_OAUTH2_ISSUER,
        "oidc_client_id": XAI_OAUTH2_CLIENT_ID,
    })
}

fn entry_key_and_refresh(entry: &Value) -> (Option<&str>, Option<&str>) {
    let Some(obj) = entry.as_object() else {
        return (None, None);
    };
    (
        obj.get("key").and_then(Value::as_str),
        obj.get("refresh_token").and_then(Value::as_str),
    )
}

pub(crate) fn entry_matches_creds(entry: &Value, creds: &GrokGatewayCredentials) -> bool {
    let (Some(key), Some(refresh)) = entry_key_and_refresh(entry) else {
        return false;
    };
    let Some(obj) = entry.as_object() else {
        return false;
    };
    constant_time_eq(key, creds.placeholder_access.expose())
        && constant_time_eq(refresh, creds.placeholder_refresh.expose())
        && obj.get("auth_mode").and_then(Value::as_str) == Some("oidc")
        && obj.get("oidc_issuer").and_then(Value::as_str) == Some(XAI_OAUTH2_ISSUER)
        && obj.get("oidc_client_id").and_then(Value::as_str) == Some(XAI_OAUTH2_CLIENT_ID)
}

/// All credential token fields that may appear in a `GrokAuth` JSON object.
const AUTH_CREDENTIAL_FIELDS: &[&str] = &["key", "refresh_token", "access_token", "id_token"];

/// Collects every populated non-empty credential field from `entry`. Returns
/// `None` if `entry` is not a JSON object or if any credential field has a
/// non-string, non-null type (conservative fail-closed ownership check).
fn populated_credential_tokens(entry: &Value) -> Option<Vec<&str>> {
    let obj = entry.as_object()?;
    let mut tokens = Vec::new();
    for field in AUTH_CREDENTIAL_FIELDS {
        match obj.get(*field) {
            None | Some(Value::Null) => {}
            Some(Value::String(value)) if value.is_empty() => {}
            Some(Value::String(value)) => tokens.push(value.as_str()),
            Some(_) => return None,
        }
    }
    Some(tokens)
}

/// Returns `true` ONLY when at least one credential field is populated AND
/// EVERY populated credential field (`key`, `refresh_token`, `access_token`,
/// `id_token`) matches a placeholder recorded by this root's `store`. Mixed
/// entries (e.g. a real access token paired with an old placeholder refresh
/// token, or vice versa) conservatively return `false`.
pub(crate) fn entry_is_recorded_ours(entry: &Value, store: Option<&GrokGatewayStoreFile>) -> bool {
    let Some(tokens) = populated_credential_tokens(entry) else {
        return false;
    };
    !tokens.is_empty()
        && tokens
            .iter()
            .all(|token| gw_store::is_recorded_placeholder(token, store))
}

fn entry_is_any_brand_placeholder(entry: &Value) -> bool {
    let Some(tokens) = populated_credential_tokens(entry) else {
        return false;
    };
    !tokens.is_empty()
        && tokens
            .iter()
            .all(|token| gw_store::is_any_brand_grok_placeholder(token))
}

/// Writes an owner-only (`0600`) backup of an existing `auth.json` before
/// `--replace` overwrites it. Fails closed if the backup cannot be written.
fn backup_auth_json_once(auth_path: &Path, raw: &[u8], timestamp: &str) -> Result<PathBuf> {
    let bin = BRAND.binary_name;
    let file_name = auth_path
        .file_name()
        .and_then(OsStr::to_str)
        .unwrap_or("auth.json");
    let backup = auth_path.with_file_name(format!("{file_name}.{bin}-backup-{timestamp}"));
    crate::private_file::write(&backup, raw).with_context(|| {
        format!(
            "failed to back up {} to {}; aborting without overwriting it",
            auth_path.display(),
            backup.display()
        )
    })?;
    Ok(backup)
}

fn write_auth_map_atomic(auth_path: &Path, map: &BTreeMap<String, Value>) -> Result<()> {
    if let Some(parent) = auth_path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let mut bytes = serde_json::to_vec_pretty(map)?;
    bytes.push(b'\n');
    crate::private_file::write(auth_path, &bytes)
        .with_context(|| format!("failed to write {}", auth_path.display()))
}

type AuthMap = BTreeMap<String, Value>;

/// Inspects `auth.json` for conflicts before overwriting. Returns an optional
/// raw backup buffer when `--replace` is needed to replace an existing real
/// login or corrupt file.
fn check_auth_json_conflict(
    auth_path: &Path,
    gw: Option<&GrokGatewayStoreFile>,
    replace: bool,
) -> Result<(AuthMap, Option<Vec<u8>>)> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    match read_auth_file(auth_path) {
        AuthFileRead::Missing => Ok((BTreeMap::new(), None)),
        AuthFileRead::NotRegular => bail!(
            "{} is not a regular file (symbolic links are not followed); remove it yourself and rerun `{bin} init-grok`",
            auth_path.display()
        ),
        AuthFileRead::Unusable(reason) => {
            if !replace {
                bail!(
                    "{} could not be parsed ({reason}); pass `--replace` to back it up and replace it",
                    auth_path.display()
                );
            }
            // Never swallow a read failure into an empty buffer: `--replace`
            // must preserve the existing file in a verified backup before
            // overwriting it.
            let raw = std::fs::read(auth_path).with_context(|| {
                format!(
                    "cannot read {} to back it up before replacing ({reason}); aborting without overwriting it",
                    auth_path.display()
                )
            })?;
            Ok((BTreeMap::new(), Some(raw)))
        }
        AuthFileRead::Map { map, raw } => {
            let Some(existing) = map.get(XAI_AUTH_SCOPE) else {
                // Unrelated scopes only (or empty map): safe to insert our
                // scope while preserving the rest.
                return Ok((map, None));
            };
            if entry_is_recorded_ours(existing, gw) {
                return Ok((map, None));
            }
            if !replace {
                if entry_is_any_brand_placeholder(existing) {
                    bail!(
                        "{} holds a Grok placeholder from another {product} home; rerun with `--replace` to take it over",
                        auth_path.display()
                    );
                }
                bail!(
                    "{} already holds an existing Grok sign-in; rerun `{bin} init-grok --base-url <url> --replace` to back it up and switch to {product}",
                    auth_path.display()
                );
            }
            Ok((map, Some(raw)))
        }
    }
}

/// Removes our placeholder `XAI_AUTH_SCOPE` entry from `auth.json` (deleting
/// `auth.json` if empty, or preserving unrelated scopes). Never removes a
/// non-placeholder real xAI login.
pub(crate) fn remove_placeholder_from_auth_json(
    auth_path: &Path,
    gw: Option<&GrokGatewayStoreFile>,
) -> Result<String> {
    match read_auth_file(auth_path) {
        AuthFileRead::Missing => Ok(format!("{} was already absent.", auth_path.display())),
        AuthFileRead::NotRegular => Ok(format!(
            "kept {} (not a regular file).",
            auth_path.display()
        )),
        AuthFileRead::Unusable(why) => {
            Ok(format!("kept {} (unreadable: {why}).", auth_path.display()))
        }
        AuthFileRead::Map { mut map, .. } => {
            let Some(existing) = map.get(XAI_AUTH_SCOPE) else {
                return Ok(format!(
                    "kept {} (no {} Grok sign-in entry present).",
                    auth_path.display(),
                    BRAND.product_name
                ));
            };
            if !entry_is_recorded_ours(existing, gw) {
                return Ok(format!(
                    "kept {} (not this {} home's placeholder).",
                    auth_path.display(),
                    BRAND.product_name
                ));
            }
            map.remove(XAI_AUTH_SCOPE);
            if map.is_empty() {
                crate::agy_credentials::remove_if_present(auth_path)
                    .with_context(|| format!("failed to remove {}", auth_path.display()))?;
                Ok(format!("removed placeholder {}.", auth_path.display()))
            } else {
                write_auth_map_atomic(auth_path, &map)?;
                Ok(format!(
                    "removed {} placeholder scope from {} (kept other scopes).",
                    BRAND.product_name,
                    auth_path.display()
                ))
            }
        }
    }
}

// ------------------------------------------------------------------ Real `grok` Discovery & Shim

#[cfg(unix)]
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|meta| (meta.dev(), meta.ino()))
}

#[cfg(windows)]
fn identity(path: &Path) -> Option<PathBuf> {
    dunce::canonicalize(path).ok()
}

#[cfg(unix)]
fn is_program(path: &Path) -> bool {
    crate::is_unix_executable(path)
}

#[cfg(windows)]
fn is_program(path: &Path) -> bool {
    path.is_file()
}

fn is_grok_entry_dir(directory: &Path) -> bool {
    directory.file_name().is_some_and(|name| name == SHIMS_DIR)
        && directory.parent().is_some_and(|root| {
            [
                SHELL_STATE_FILE,
                gw_store::LISTENER_FILE,
                gw_store::GATEWAY_FILE,
                gw_store::ENDPOINT_FILE,
                agy_cli::SHELL_STATE_FILE,
            ]
            .iter()
            .any(|file| root.join(file).exists())
        })
}

pub(crate) fn entry_path(shims: &Path) -> PathBuf {
    shims.join(if cfg!(windows) { "grok.exe" } else { "grok" })
}

pub(crate) fn entry_owner(shims: &Path) -> EntryOwner {
    let entry = entry_path(shims);
    let meta = match std::fs::symlink_metadata(&entry) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return EntryOwner::Absent,
        Err(_) => return EntryOwner::Foreign,
    };
    #[cfg(unix)]
    {
        if !meta.file_type().is_symlink() {
            return EntryOwner::Foreign;
        }
        let own = std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::canonicalize(exe).ok());
        if own.is_some() && std::fs::canonicalize(&entry).ok() == own {
            return EntryOwner::Ours;
        }
        // Also recognize symlinks pointing at an earlier installed copy of the
        // same brand binary name (e.g., after an upgrade).
        if let Ok(target) = std::fs::read_link(&entry)
            && target
                .file_name()
                .and_then(OsStr::to_str)
                .is_some_and(|name| name == BRAND.binary_name)
        {
            return EntryOwner::Ours;
        }
        EntryOwner::Foreign
    }
    #[cfg(windows)]
    {
        let _ = meta;
        let Some(record) = agy_cli::read_shim_record(&shims.join(SHIM_RECORD_FILE)) else {
            return EntryOwner::Foreign;
        };
        if !record.matches_brand() {
            return EntryOwner::Foreign;
        }
        let Some(actual) = agy_cli::file_sha256(&entry) else {
            return EntryOwner::Foreign;
        };
        if actual == record.sha256 || record.previous_sha256.as_deref() == Some(actual.as_str()) {
            EntryOwner::Ours
        } else {
            EntryOwner::Foreign
        }
    }
}

pub(crate) fn entry_is_current(shims: &Path) -> bool {
    let entry = entry_path(shims);
    #[cfg(unix)]
    {
        let own = std::env::current_exe()
            .ok()
            .and_then(|exe| std::fs::canonicalize(exe).ok());
        std::fs::symlink_metadata(&entry).is_ok_and(|meta| meta.file_type().is_symlink())
            && std::fs::canonicalize(&entry).ok() == own
    }
    #[cfg(windows)]
    {
        let Some(root) = shims.parent() else {
            return false;
        };
        let own = std::env::current_exe().ok();
        let same = match (std::fs::read(&entry), own.as_ref().map(std::fs::read)) {
            (Ok(entry_bytes), Some(Ok(own_bytes))) => entry_bytes == own_bytes,
            _ => false,
        };
        let canon_root = dunce::canonicalize(root).ok();
        same && entry_owner(shims) == EntryOwner::Ours
            && agy_cli::read_shim_record(&shims.join(SHIM_RECORD_FILE)).is_some_and(|record| {
                canon_root.is_some()
                    && dunce::canonicalize(&record.root).ok() == canon_root
                    && own.as_ref().is_some_and(|own| {
                        dunce::canonicalize(own).ok() == dunce::canonicalize(&record.program).ok()
                    })
            })
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn record_for(shims: &Path) -> Option<ShimRecord> {
    let root = shims.parent()?;
    let record = agy_cli::read_shim_record(&shims.join(SHIM_RECORD_FILE))?;
    if !record.matches_brand() {
        return None;
    }
    let canon_root = std::fs::canonicalize(root).ok()?;
    let canon_rec = std::fs::canonicalize(&record.root).ok()?;
    (canon_root == canon_rec).then_some(record)
}

pub(crate) fn is_entry_leftover(name: &str) -> bool {
    name.starts_with(".grok.") && name.ends_with(".tmp")
        || (name.starts_with(SET_ASIDE_PREFIX) && name.ends_with(".exe"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrokBinaryKind {
    /// Standard xAI OAuth (`cli-chat-proxy.grok.com`) build (or non-unified stub).
    Classic(String),
    /// Cursor `[unified]` (`api2.cursor.sh` / `cursor::session`) build.
    Unified(String),
    /// Failed to execute, timed out, or exited non-zero.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum GrokBinaryResolution {
    /// Official `[unified]` build installed on the user's system; launched
    /// natively via `api.x.ai` + `XAI_API_KEY` + isolated `GROK_AUTH_PATH` so
    /// user `~/.grok/auth.json` (`cursor::session`) stays untouched.
    SystemUnified {
        path: PathBuf,
        version: String,
    },
    /// Official classic build installed on the user's system.
    SystemClassic {
        path: PathBuf,
        version: String,
    },
    /// Fallback classic build auto-installed under `<root>/grok-cli/bin/` when
    /// no system `grok` binary is installed.
    ManagedClassic {
        path: PathBuf,
        version: String,
    },
    Missing,
}

/// Probes `<path> --version` with a bounded timeout and stdout cap to classify
/// classic (`cli-chat-proxy.grok.com`) vs `[unified]` (`api2.cursor.sh`) builds.
#[cfg(test)]
pub(crate) fn probe_grok_binary(path: &Path) -> GrokBinaryKind {
    probe_grok_binary_with_env(path, None, current_depth())
}

fn probe_grok_binary_with_env(
    path: &Path,
    shim_free_path: Option<&OsStr>,
    depth: u32,
) -> GrokBinaryKind {
    use std::io::{BufRead, BufReader, Read};
    use std::process::Stdio;
    if depth >= MAX_DEPTH {
        return GrokBinaryKind::Unknown;
    }
    let mut cmd = std::process::Command::new(path);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env(depth_variable(), (depth + 1).to_string());
    if let Some(clean_path) = shim_free_path {
        cmd.env("PATH", clean_path);
    }
    let Ok(mut child) = cmd.spawn() else {
        return GrokBinaryKind::Unknown;
    };
    let rx = child.stdout.take().map(|stdout| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<String>(1);
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout.take(MAX_VERSION_PROBE_BYTES as u64));
            let mut line = Vec::new();
            let mut first_line = String::new();
            loop {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let trimmed = String::from_utf8_lossy(&line).trim().to_string();
                        if !trimmed.is_empty() {
                            first_line = trimmed;
                            break;
                        }
                    }
                }
            }
            let _ = tx.send(first_line);
        });
        rx
    });
    let deadline = Instant::now() + VERSION_PROBE_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
            Err(_) => break None,
        }
    };
    let Some(status) = status else {
        return GrokBinaryKind::Unknown;
    };
    if !status.success() {
        return GrokBinaryKind::Unknown;
    }
    let first_line = match rx {
        Some(rx) => {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining) {
                Ok(line) => line,
                Err(_) => return GrokBinaryKind::Unknown,
            }
        }
        None => String::new(),
    };
    if first_line.to_ascii_lowercase().contains("[unified]") {
        GrokBinaryKind::Unified(first_line)
    } else {
        GrokBinaryKind::Classic(first_line)
    }
}

fn candidate_grok_binaries(
    search: &OsStr,
    home: &Path,
    grok_home: &Path,
    shims: &Path,
) -> Vec<PathBuf> {
    let own = std::env::current_exe().ok().and_then(|exe| identity(&exe));
    let shims_canonical = std::fs::canonicalize(shims).ok();
    let in_shims = |directory: &Path| {
        directory == shims
            || std::fs::canonicalize(directory)
                .ok()
                .is_some_and(|canonical| Some(&canonical) == shims_canonical.as_ref())
    };
    let name = if cfg!(windows) { "grok.exe" } else { "grok" };
    let fallbacks = [
        grok_home.join("bin"),
        home.join(".grok").join("bin"),
        home.join(".local").join("bin"),
    ];
    let mut seen_ids = Vec::new();
    let mut out = Vec::new();
    for candidate in std::env::split_paths(search)
        .chain(fallbacks)
        .filter(|directory| {
            !directory.as_os_str().is_empty()
                && !in_shims(directory)
                && !is_grok_entry_dir(directory)
        })
        .map(|directory| directory.join(name))
    {
        if !is_program(&candidate) || candidate.with_file_name(SHIM_RECORD_FILE).exists() {
            continue;
        }
        let Some(id) = identity(&candidate) else {
            continue;
        };
        if Some(&id) == own.as_ref() || seen_ids.contains(&id) {
            continue;
        }
        seen_ids.push(id);
        out.push(candidate);
    }
    out
}

/// Resolves the best `grok` binary, preferring the user's installed system
/// binary (whether `[unified]` or classic, in PATH order) so users always run
/// their preferred official CLI natively, falling back to our managed classic
/// copy (`<root>/grok-cli/bin/grok[.exe]`) when no system binary is installed.
/// Failed/unknown probes are kept only as a last-resort fallback.
pub(crate) fn resolve_grok_binary(paths: &Paths, search: &OsStr) -> GrokBinaryResolution {
    let clean_path = path_without(search, &paths.shims());
    let depth = current_depth();
    let system_candidates =
        candidate_grok_binaries(search, &paths.home, &paths.grok_home, &paths.shims());
    let mut first_unknown: Option<PathBuf> = None;
    for candidate in system_candidates {
        match probe_grok_binary_with_env(&candidate, Some(&clean_path), depth) {
            GrokBinaryKind::Unified(version) => {
                return GrokBinaryResolution::SystemUnified {
                    path: candidate,
                    version,
                };
            }
            GrokBinaryKind::Classic(version) => {
                return GrokBinaryResolution::SystemClassic {
                    path: candidate,
                    version,
                };
            }
            GrokBinaryKind::Unknown => {
                if first_unknown.is_none() {
                    first_unknown = Some(candidate);
                }
            }
        }
    }

    let managed = paths.managed_grok_bin();
    if std::fs::symlink_metadata(&managed).is_ok_and(|m| m.file_type().is_file())
        && is_program(&managed)
        && let GrokBinaryKind::Classic(version) =
            probe_grok_binary_with_env(&managed, Some(&clean_path), depth)
    {
        return GrokBinaryResolution::ManagedClassic {
            path: managed,
            version,
        };
    }

    if let Some(path) = first_unknown {
        return GrokBinaryResolution::SystemClassic {
            path,
            version: String::new(),
        };
    }
    GrokBinaryResolution::Missing
}

fn grok_cli_base_url_env_name() -> String {
    format!(
        "{}_GROK_CLI_BASE_URL",
        BRAND.binary_name.to_ascii_uppercase()
    )
}

fn grok_auto_install_env_name() -> String {
    format!(
        "{}_GROK_AUTO_INSTALL",
        BRAND.binary_name.to_ascii_uppercase()
    )
}

pub(crate) fn is_valid_grok_version(version: &str) -> bool {
    if version.is_empty() || version.len() > 64 {
        return false;
    }
    let (core, suffix) = match version.split_once('-') {
        Some((c, s)) => (c, Some(s)),
        None => (version, None),
    };
    let mut parts = core.split('.');
    let valid_core = matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(a), Some(b), Some(c), None)
            if !a.is_empty()
                && !b.is_empty()
                && !c.is_empty()
                && a.bytes().all(|x| x.is_ascii_digit())
                && b.bytes().all(|x| x.is_ascii_digit())
                && c.bytes().all(|x| x.is_ascii_digit())
    );
    if !valid_core {
        return false;
    }
    suffix.is_none_or(|s| {
        !s.is_empty()
            && !s.contains("..")
            && s.bytes()
                .all(|x| x.is_ascii_alphanumeric() || matches!(x, b'.' | b'_' | b'-'))
    })
}

fn classic_grok_asset_name(version: &str) -> Result<String> {
    let platform = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        ("macos", "x86_64") => "macos-x86_64",
        ("macos", "aarch64") => "macos-aarch64",
        ("windows", "x86_64") => "windows-x86_64.exe",
        ("windows", "aarch64") => "windows-aarch64.exe",
        (os, arch) => bail!("unsupported platform for classic grok binary: {os}-{arch}"),
    };
    Ok(format!("grok-{version}-{platform}"))
}

fn validate_grok_download_base(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed).context("invalid grok CLI download base URL")?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("grok CLI download base URL must not contain credentials");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("grok CLI download base URL must not contain query or fragment");
    }
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let host = parsed.host_str().unwrap_or("");
            if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                bail!("plain HTTP grok CLI download base is only allowed on loopback");
            }
        }
        scheme => bail!("unsupported scheme in grok CLI download base: {scheme}"),
    }
    Ok(trimmed.to_string())
}

fn validate_grok_redirect_url(url: &url::Url, require_https: bool) -> Result<()> {
    if !url.username().is_empty() || url.password().is_some() {
        bail!("grok CLI download redirect URL must not contain credentials");
    }
    match url.scheme() {
        "https" => Ok(()),
        "http" if !require_https => {
            let host = url.host_str().unwrap_or("");
            if matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
                Ok(())
            } else {
                bail!("plain HTTP grok CLI download redirect is only allowed on loopback");
            }
        }
        "http" => bail!("refusing HTTPS-to-HTTP downgrade redirect while downloading classic grok"),
        scheme => bail!("unsupported scheme in grok CLI download redirect: {scheme}"),
    }
}

async fn get_with_validated_redirects(
    start_url: &str,
    timeout: std::time::Duration,
    egress: &crate::Egress,
) -> Result<reqwest::Response> {
    const MAX_REDIRECTS: usize = 5;
    let mut current = url::Url::parse(start_url).context("invalid grok CLI download URL")?;
    let require_https = current.scheme() == "https";
    validate_grok_redirect_url(&current, require_https)?;

    for hop in 0..=MAX_REDIRECTS {
        let client = egress
            .client_builder(current.as_str())?
            .timeout(timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("failed to build classic grok HTTP client")?;
        let resp = client
            .get(current.clone())
            .send()
            .await
            .with_context(|| format!("failed to fetch {current}"))?;
        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                bail!("too many redirects fetching {start_url}");
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    anyhow::anyhow!("redirect HTTP {status} from {current} missing Location header")
                })?;
            let next = current
                .join(loc)
                .with_context(|| format!("invalid redirect Location {loc:?} from {current}"))?;
            validate_grok_redirect_url(&next, require_https)?;
            current = next;
            continue;
        }
        return Ok(resp);
    }
    bail!("too many redirects fetching {start_url}")
}

fn ensure_non_symlink_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.file_type().is_dir() {
            bail!(
                "{} is not a directory (symlinks are not followed)",
                path.display()
            );
        }
        return Ok(());
    }
    std::fs::create_dir_all(path).with_context(|| format!("failed to create {}", path.display()))
}

/// Downloads and verifies the official classic Grok CLI binary into
/// `<root>/grok-cli/bin/grok[.exe]`, leaving any existing system `[unified]`
/// binary and `~/.grok/auth.json` untouched.
pub(crate) fn install_managed_classic_grok(
    paths: &Paths,
    config: &crate::AppConfig,
    custom_base_override: Option<&str>,
) -> Result<(PathBuf, String)> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    let clean_path = path_without(&search, &paths.shims());
    let depth = current_depth();
    let managed_root = paths.root.join(MANAGED_GROK_CLI_DIR);
    ensure_non_symlink_dir(&managed_root)?;
    let bin_dir = paths.managed_grok_bin_dir();
    ensure_non_symlink_dir(&bin_dir)?;
    let dest = paths.managed_grok_bin();
    if let Ok(meta) = std::fs::symlink_metadata(&dest) {
        if !meta.file_type().is_file() {
            bail!(
                "{} is not a regular file (symlinks are not followed)",
                dest.display()
            );
        }
        if is_program(&dest)
            && let GrokBinaryKind::Classic(ver) =
                probe_grok_binary_with_env(&dest, Some(&clean_path), depth)
            && ver.to_ascii_lowercase().starts_with("grok ")
        {
            return Ok((dest, ver));
        }
    }

    let bases: Vec<String> = match custom_base_override {
        Some(raw) => vec![validate_grok_download_base(raw)?],
        None => OFFICIAL_CLASSIC_BASE_URLS
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
    };
    let egress = crate::Egress::for_config(config);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start download runtime")?;

    let mut last_error: Option<anyhow::Error> = None;
    for base in bases {
        match runtime.block_on(download_classic_grok_from_base(
            &base,
            &bin_dir,
            &dest,
            &egress,
            &clean_path,
            depth,
        )) {
            Ok(result) => return Ok(result),
            Err(err) => last_error = Some(err),
        }
    }
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("classic grok download failed")))
}

async fn download_classic_grok_from_base(
    base: &str,
    bin_dir: &Path,
    dest: &Path,
    egress: &crate::Egress,
    clean_path: &OsStr,
    depth: u32,
) -> Result<(PathBuf, String)> {
    use futures_util::StreamExt;
    use std::io::Write;

    const MAX_CHANNEL_BYTES: usize = 128;
    let channel_url = format!("{base}/stable");
    let resp =
        get_with_validated_redirects(&channel_url, std::time::Duration::from_secs(15), egress)
            .await?;
    if !resp.status().is_success() {
        bail!("GET {channel_url} returned HTTP {}", resp.status());
    }
    if let Some(len) = resp.content_length()
        && len > MAX_CHANNEL_BYTES as u64
    {
        bail!("unexpected response size from {channel_url}");
    }
    let mut body = Vec::new();
    let mut channel_stream = resp.bytes_stream();
    while let Some(chunk) = channel_stream.next().await {
        let chunk = chunk.context("failed to read stable version")?;
        if body.len().saturating_add(chunk.len()) > MAX_CHANNEL_BYTES {
            bail!("unexpected response size from {channel_url}");
        }
        body.extend_from_slice(&chunk);
    }
    let version = std::str::from_utf8(&body)
        .context("stable version is not UTF-8")?
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if !is_valid_grok_version(&version) {
        bail!("invalid classic grok version from {channel_url}: {version:?}");
    }

    let asset = classic_grok_asset_name(&version)?;
    let asset_url = format!("{base}/{asset}");
    crate::say!("downloading classic grok {version}...");
    let dl_resp =
        get_with_validated_redirects(&asset_url, std::time::Duration::from_secs(300), egress)
            .await?;
    if !dl_resp.status().is_success() {
        bail!("GET {asset_url} returned HTTP {}", dl_resp.status());
    }
    if let Some(len) = dl_resp.content_length()
        && len > MAX_GROK_BINARY_BYTES
    {
        bail!("classic grok binary exceeds size limit ({len} bytes)");
    }

    let tmp_name = if cfg!(windows) {
        format!(".grok.{}.tmp.exe", uuid::Uuid::new_v4().simple())
    } else {
        format!(".grok.{}.tmp", uuid::Uuid::new_v4().simple())
    };
    let tmp_path = bin_dir.join(tmp_name);
    let mut written: u64 = 0;
    let write_res: Result<()> = async {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)
            .with_context(|| format!("failed to create {}", tmp_path.display()))?;
        let mut stream = dl_resp.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("classic grok download interrupted")?;
            written = written.saturating_add(chunk.len() as u64);
            if written > MAX_GROK_BINARY_BYTES {
                bail!("classic grok binary exceeded size limit");
            }
            file.write_all(&chunk)
                .context("failed writing classic grok binary")?;
        }
        file.flush()
            .context("failed flushing classic grok binary")?;
        Ok(())
    }
    .await;
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) =
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).context("failed to chmod classic grok binary");
        }
    }

    let verified_version = match probe_grok_binary_with_env(&tmp_path, Some(clean_path), depth) {
        GrokBinaryKind::Classic(ver) if ver.to_ascii_lowercase().starts_with("grok ") => ver,
        GrokBinaryKind::Unified(ver) => {
            let _ = std::fs::remove_file(&tmp_path);
            bail!("downloaded grok binary is unexpectedly a [unified] build ({ver})");
        }
        other => {
            let _ = std::fs::remove_file(&tmp_path);
            bail!("downloaded classic grok binary failed verification ({other:?})");
        }
    };

    #[cfg(windows)]
    {
        if dest.exists() {
            let aside = bin_dir.join(format!(".grok-old-{}.exe", uuid::Uuid::new_v4().simple()));
            if let Err(err) = std::fs::rename(dest, &aside) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err).context("failed to replace existing managed grok binary");
            }
            if let Err(err) = std::fs::rename(&tmp_path, dest) {
                let _ = std::fs::rename(&aside, dest);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err).context("failed to install managed grok binary");
            }
            let _ = std::fs::remove_file(&aside);
        } else if let Err(err) = std::fs::rename(&tmp_path, dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).context("failed to install managed grok binary");
        }
    }
    #[cfg(not(windows))]
    {
        if let Err(err) = std::fs::rename(&tmp_path, dest) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err).context("failed to install managed grok binary");
        }
    }

    Ok((dest.to_path_buf(), verified_version))
}

fn path_without(search: &OsStr, shims: &Path) -> OsString {
    let shims_canonical = std::fs::canonicalize(shims).ok();
    let kept = std::env::split_paths(search).filter(|directory| {
        !is_grok_entry_dir(directory)
            && directory != shims
            && !std::fs::canonicalize(directory)
                .ok()
                .is_some_and(|canonical| Some(&canonical) == shims_canonical.as_ref())
    });
    std::env::join_paths(kept).unwrap_or_else(|_| search.to_os_string())
}

fn current_depth() -> u32 {
    std::env::var(depth_variable())
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

fn sanitize_proxy_environment(own: &[SocketAddr]) {
    for name in PROXY_ENV {
        if std::env::var(name).is_ok_and(|value| agy_cli::points_at(&value, own)) {
            // SAFETY: runs before starting any background threads.
            unsafe { std::env::remove_var(name) };
        }
    }
}

/// Environment mutations for launching the official `grok` binary through the
/// transparent local HTTPS proxy.
#[cfg(test)]
pub(crate) fn child_environment(
    endpoint: SocketAddr,
    ca_cert_path: &str,
    search: &OsStr,
    shims: &Path,
    depth: u32,
) -> (Vec<&'static str>, Vec<(OsString, OsString)>) {
    child_environment_with_home(endpoint, ca_cert_path, search, shims, depth, None)
}

pub(crate) fn child_environment_with_home(
    endpoint: SocketAddr,
    ca_cert_path: &str,
    search: &OsStr,
    shims: &Path,
    depth: u32,
    grok_home_override: Option<&Path>,
) -> (Vec<&'static str>, Vec<(OsString, OsString)>) {
    let proxy = OsString::from(format!("http://{endpoint}"));
    let mut remove = CONFLICTING_ENV.to_vec();
    let mut set: Vec<(OsString, OsString)> = vec![
        ("HTTPS_PROXY".into(), proxy.clone()),
        ("https_proxy".into(), proxy.clone()),
        ("HTTP_PROXY".into(), proxy.clone()),
        ("http_proxy".into(), proxy),
        ("NO_PROXY".into(), GROK_LOCAL_NO_PROXY.into()),
        ("no_proxy".into(), GROK_LOCAL_NO_PROXY.into()),
        ("GROK_EXTRA_CA_BUNDLE".into(), ca_cert_path.into()),
        ("NODE_EXTRA_CA_CERTS".into(), ca_cert_path.into()),
        ("SSL_CERT_FILE".into(), ca_cert_path.into()),
        ("OTEL_TRACES_EXPORTER".into(), "none".into()),
        (depth_variable().into(), (depth + 1).to_string().into()),
        ("PATH".into(), path_without(search, shims)),
    ];
    if let Some(isolated_home) = grok_home_override {
        remove.push("GROK_AUTH_PATH");
        set.push(("GROK_HOME".into(), isolated_home.as_os_str().to_os_string()));
    }
    (remove, set)
}

// ------------------------------------------------------------------ Shell PATH Block

fn shell_markers() -> (String, String) {
    let bin = BRAND.binary_name;
    (
        format!("# >>> {bin} grok entry (`{bin} uninstall` removes this block) >>>"),
        format!("# <<< {bin} grok entry <<<"),
    )
}

#[cfg_attr(windows, allow(dead_code))]
fn single_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn render_shell_block(shims: &Path) -> String {
    let (start, end) = shell_markers();
    let directory = single_quoted(&shims.to_string_lossy());
    format!(
        "{start}\ncase \"${{PATH}}:\" in\n  {directory}:*) ;;\n  *) PATH={directory}:\"${{PATH}}\"; export PATH ;;\nesac\n{end}\n"
    )
}

fn find_grok_block(text: &str) -> std::result::Result<Option<(usize, usize)>, &'static str> {
    let (start, end) = shell_markers();
    let starts = text.match_indices(&start).collect::<Vec<_>>();
    let ends = text.match_indices(&end).collect::<Vec<_>>();
    let whole_line = |at: usize, len: usize| {
        (at == 0 || text[..at].ends_with('\n'))
            && (at + len == text.len() || text[at + len..].starts_with('\n'))
    };
    if !starts.iter().all(|(at, _)| whole_line(*at, start.len()))
        || !ends.iter().all(|(at, _)| whole_line(*at, end.len()))
    {
        return Err("its grok entry block markers are damaged");
    }
    let bin = BRAND.binary_name;
    let loose = format!("{bin} grok entry");
    if text.matches(&loose).count() != starts.len() + ends.len() {
        return Err("its grok entry block markers are damaged");
    }
    match (starts.as_slice(), ends.as_slice()) {
        ([], []) => Ok(None),
        ([(begin, _)], [(finish, _)]) if begin < finish => {
            let mut stop = finish + end.len();
            if text[stop..].starts_with('\n') {
                stop += 1;
            }
            Ok(Some((*begin, stop)))
        }
        _ => Err("its grok entry block markers are damaged"),
    }
}

#[cfg_attr(windows, allow(dead_code))]
pub(crate) fn edit_shell_text(
    text: &str,
    block: &str,
    recorded: Option<(&str, bool)>,
) -> std::result::Result<Option<(String, bool)>, &'static str> {
    if text.contains('\r') {
        return Err("it has Windows (CRLF) line endings");
    }
    match find_grok_block(text)? {
        None => {
            let mut next = text.to_string();
            let added_newline = !next.is_empty() && !next.ends_with('\n');
            if added_newline {
                next.push('\n');
            }
            next.push_str(block);
            Ok(Some((next, added_newline)))
        }
        Some((begin, stop)) => {
            let current = &text[begin..stop];
            if current == block {
                return Ok(None);
            }
            let Some((_, added_newline)) = recorded.filter(|(recorded, _)| *recorded == current)
            else {
                return Err("its grok entry block was changed by hand or belongs to another home");
            };
            Ok(Some((
                format!("{}{block}{}", &text[..begin], &text[stop..]),
                added_newline,
            )))
        }
    }
}

pub(crate) fn remove_shell_block(
    text: &str,
    recorded: Option<(&str, bool)>,
    rendered: &str,
) -> std::result::Result<Option<String>, &'static str> {
    let Some((begin, stop)) = find_grok_block(text)? else {
        return Ok(None);
    };
    let current = &text[begin..stop];
    let (ours, added_newline) = match recorded {
        Some((recorded, added_newline)) => (recorded == current, added_newline),
        None => (rendered == current, false),
    };
    if !ours {
        return Err("its grok entry block was changed by hand or belongs to another home");
    }
    let mut before = &text[..begin];
    if added_newline && stop == text.len() {
        before = before.strip_suffix('\n').unwrap_or(before);
    }
    Ok(Some(format!("{before}{}", &text[stop..])))
}

pub(crate) fn read_shell_state(root: &Path) -> ShellState {
    read_shell_state_with(root, crate::private_file::Repair::Fix)
}

pub(crate) fn read_shell_state_inspect(root: &Path) -> ShellState {
    read_shell_state_with(root, crate::private_file::Repair::Inspect)
}

fn read_shell_state_with(root: &Path, repair: crate::private_file::Repair) -> ShellState {
    let path = root.join(SHELL_STATE_FILE);
    match crate::private_file::read_with(&path, gw_store::MAX_FILE_BYTES, repair) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice(&bytes).unwrap_or_default()
        }
        _ => ShellState::default(),
    }
}

fn write_shell_state(root: &Path, state: &ShellState) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(state)?;
    crate::private_file::write(&root.join(SHELL_STATE_FILE), &bytes)
        .with_context(|| format!("failed to write {}", root.join(SHELL_STATE_FILE).display()))
}

#[cfg(unix)]
fn plan_grok_shell_block(
    path: &Path,
    shims: &Path,
    recorded: Option<&ShellRecord>,
    create: bool,
) -> Result<ShellPlan> {
    use std::os::unix::fs::PermissionsExt;
    let block = render_shell_block(shims);
    let (text, mode, existed) = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Ok(ShellPlan::Refused("it is a symbolic link"));
        }
        Ok(meta) if !meta.is_file() => return Ok(ShellPlan::Refused("it is not a regular file")),
        Ok(meta) => {
            let bytes = std::fs::read(path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let Ok(text) = String::from_utf8(bytes) else {
                return Ok(ShellPlan::Refused("it is not UTF-8"));
            };
            (text, meta.permissions().mode() & 0o777, true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Ok(ShellPlan::Skipped);
            }
            (String::new(), 0o644, false)
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let recorded_pair = recorded.map(|r| (r.block.as_str(), r.added_newline));
    match edit_shell_text(&text, &block, recorded_pair) {
        Ok(None) => Ok(ShellPlan::Unchanged(ShellRecord {
            path: path.to_path_buf(),
            block,
            added_newline: recorded.is_some_and(|r| r.added_newline),
            created: recorded.is_some_and(|r| r.created),
        })),
        Ok(Some((next, added_newline))) => Ok(ShellPlan::Write {
            text,
            next,
            mode,
            create: !existed,
            record: ShellRecord {
                path: path.to_path_buf(),
                block,
                added_newline,
                created: !existed,
            },
        }),
        Err(why) => Ok(ShellPlan::Refused(why)),
    }
}

fn write_entry(shims: &Path, root: &Path) -> Result<bool> {
    if !std::fs::symlink_metadata(shims).is_ok_and(|meta| meta.is_dir()) {
        bail!(
            "{} is not a directory (a link is not followed); remove it and rerun `{} init-grok`",
            shims.display(),
            BRAND.binary_name
        );
    }
    if entry_is_current(shims) {
        return Ok(false);
    }
    if entry_owner(shims) == EntryOwner::Foreign {
        bail!(
            "{} is not an entry {} made; remove it yourself and rerun `{} init-grok`",
            entry_path(shims).display(),
            BRAND.product_name,
            BRAND.binary_name
        );
    }
    let exe = std::env::current_exe().context("failed to resolve this program")?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let entry = entry_path(shims);
    let temporary = shims.join(format!(".grok.{}.tmp", uuid::Uuid::new_v4().simple()));
    #[cfg(unix)]
    {
        let _ = root;
        std::os::unix::fs::symlink(&exe, &temporary)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
        if let Err(error) = std::fs::rename(&temporary, &entry) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error).with_context(|| format!("failed to replace {}", entry.display()));
        }
        Ok(true)
    }
    #[cfg(windows)]
    {
        let record_path = shims.join(SHIM_RECORD_FILE);
        let exe = dunce::simplified(&exe).to_path_buf();
        if let Err(error) = std::fs::copy(&exe, &temporary) {
            let _ = std::fs::remove_file(&temporary);
            return Err(error).with_context(|| format!("failed to create {}", temporary.display()));
        }
        let new_sha256 = agy_cli::file_sha256(&temporary)
            .with_context(|| format!("failed to read {}", temporary.display()))?;
        let old_sha256 = if entry.exists() {
            agy_cli::file_sha256(&entry)
        } else {
            None
        };
        let record = ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: exe.clone(),
            root: root.to_path_buf(),
            sha256: new_sha256.clone(),
            previous_sha256: old_sha256,
        };
        crate::private_file::write(&record_path, &serde_json::to_vec(&record)?)?;
        let aside_path = if entry.exists() {
            let aside = shims.join(format!(
                "{SET_ASIDE_PREFIX}{}.exe",
                uuid::Uuid::new_v4().simple()
            ));
            if let Err(error) = std::fs::rename(&entry, &aside) {
                let _ = std::fs::remove_file(&temporary);
                return Err(error)
                    .with_context(|| format!("failed to replace {}", entry.display()));
            }
            Some(aside)
        } else {
            None
        };
        if let Err(error) = std::fs::rename(&temporary, &entry) {
            let _ = std::fs::remove_file(&temporary);
            if let Some(aside) = aside_path {
                let _ = std::fs::rename(&aside, &entry);
            }
            return Err(error).with_context(|| format!("failed to replace {}", entry.display()));
        }
        let final_record = ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: exe,
            root: root.to_path_buf(),
            sha256: new_sha256,
            previous_sha256: None,
        };
        let _ = crate::private_file::write(&record_path, &serde_json::to_vec(&final_record)?);
        Ok(true)
    }
}

fn install_entry(paths: &Paths) -> Result<Vec<String>> {
    let shims = paths.shims();
    crate::private_file::create_state_dir(&paths.root)
        .with_context(|| format!("failed to create {}", paths.root.display()))?;
    std::fs::create_dir_all(&shims)
        .with_context(|| format!("failed to create {}", shims.display()))?;
    let mut lines = Vec::new();
    if write_entry(&shims, &paths.root)? {
        lines.push(format!("grok entry: {}", entry_path(&shims).display()));
    }
    let mut state = read_shell_state(&paths.root);
    #[cfg(unix)]
    {
        let shell = std::env::var("SHELL").unwrap_or_default();
        let mut placed = false;
        let representable = !shims.to_string_lossy().contains([':', '\n', '\r']);
        let files: Vec<ShellFile> = if representable {
            agy_cli::shell_files(&shell, &paths.home)
        } else {
            lines.push(format!(
                "warning: {} cannot be one PATH entry (it contains `:` or a line break); no shell file was changed",
                shims.display()
            ));
            placed = true;
            Vec::new()
        };
        for file in files {
            let recorded = state
                .files
                .iter()
                .find(|record| record.path == file.path)
                .cloned();
            let warn = |why: &str| {
                format!(
                    "warning: {} was not changed ({why}); put {} first on PATH yourself",
                    file.path.display(),
                    shims.display()
                )
            };
            match plan_grok_shell_block(&file.path, &shims, recorded.as_ref(), file.create) {
                Ok(ShellPlan::Write {
                    text,
                    next,
                    mode,
                    create,
                    record,
                }) => {
                    let previous = state.files.clone();
                    state.files.retain(|known| known.path != record.path);
                    state.files.push(record.clone());
                    write_shell_state(&paths.root, &state)?;
                    match agy_cli::commit_shell_block(&file.path, &text, &next, mode, create) {
                        Ok(()) => {
                            placed = true;
                            lines.push(format!(
                                "added the grok entry to PATH in {}",
                                file.path.display()
                            ));
                        }
                        Err(error) => {
                            state.files = previous;
                            let _ = write_shell_state(&paths.root, &state);
                            lines.push(warn(&format!("{error:#}")));
                        }
                    }
                }
                Ok(ShellPlan::Unchanged(record)) => {
                    placed = true;
                    if recorded.as_ref() != Some(&record) {
                        state.files.retain(|known| known.path != file.path);
                        state.files.push(record);
                    }
                }
                Ok(ShellPlan::Skipped) => {}
                Ok(ShellPlan::Refused(why)) => lines.push(warn(why)),
                Err(error) => lines.push(warn(&format!("{error:#}"))),
            }
        }
        if !placed {
            lines.push(format!(
                "note: no shell startup file was changed for {}; put {} first on PATH yourself",
                if shell.is_empty() {
                    "this shell"
                } else {
                    shell.as_str()
                },
                shims.display()
            ));
        }
    }
    #[cfg(windows)]
    {
        let entry_str = shims.to_string_lossy().into_owned();
        let fresh = state.windows_path_entry.is_none()
            && !crate::uninstall::user_path_contains(&shims).unwrap_or(false);
        if fresh {
            state.windows_path_entry = Some(entry_str);
            write_shell_state(&paths.root, &state)?;
        }
        match crate::uninstall::prepend_user_path(&shims) {
            Ok(change) => match change {
                crate::uninstall::PathChange::Added => lines.push(format!(
                    "added {} to the front of your user PATH (new terminals)",
                    shims.display()
                )),
                crate::uninstall::PathChange::Moved => lines.push(format!(
                    "moved {} to the front of your user PATH (new terminals)",
                    shims.display()
                )),
                crate::uninstall::PathChange::Unchanged => {}
            },
            Err(error) => {
                if fresh && !crate::uninstall::user_path_contains(&shims).unwrap_or(true) {
                    state.windows_path_entry = None;
                    let _ = write_shell_state(&paths.root, &state);
                }
                lines.push(format!(
                    "warning: the user PATH was not changed ({error:#}); put {} first on PATH yourself",
                    shims.display()
                ));
            }
        }
    }
    write_shell_state(&paths.root, &state)?;
    Ok(lines)
}

// ------------------------------------------------------------------ Config & Standalone Detection

#[allow(dead_code)]
pub(crate) fn is_standalone_grok_only(cfg: &crate::AppConfig, root: &Path) -> bool {
    agy_cli::is_standalone_base_config(cfg, root)
        && matches!(
            gw_store::read_listener_inspect(root),
            Ok(GrokListenerRead::Config(c)) if c.mode == GrokMode::Gateway
        )
}

fn prepare_grok_config_and_ca(paths: &Paths, timestamp: &str) -> Result<(crate::AppConfig, bool)> {
    agy_cli::prepare_standalone_config_and_ca(
        &paths.root,
        timestamp,
        crate::provider_store::Op::GrokInit,
    )
}

// ------------------------------------------------------------------ init-grok

pub(crate) fn init_grok(args: InitGrokArgs) -> Result<()> {
    crate::set_brief_output(args.brief);
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;

    let base_url = gw_store::validate_grok_base_url(&args.base_url)?;
    let api_key = gw_store::validate_grok_api_key(&args.api_key)?;

    let paths = Paths::resolve()?;
    let mut own = Vec::new();
    if let Some(endpoint) = gw_store::read_endpoint(&paths.root) {
        own.push(endpoint.listen);
    }
    if let Ok(Some(config)) = crate::app_config::read_app_config_if_present()
        && let Ok(listen) = config.listen.parse::<SocketAddr>()
    {
        own.push(listen);
    }
    sanitize_proxy_environment(&own);
    let _cmd_lock = gw_store::lock_command(&paths.root)?;

    // Check foreign shim before mutating anything.
    let shims = paths.shims();
    if let Ok(meta) = std::fs::symlink_metadata(&shims)
        && !meta.is_dir()
    {
        bail!(
            "{} is not a directory (a link is not followed); remove it and rerun `{bin} init-grok`",
            shims.display()
        );
    }
    if entry_owner(&shims) == EntryOwner::Foreign {
        bail!(
            "{} is not an entry {product} made; remove it yourself and rerun `{bin} init-grok`",
            entry_path(&shims).display()
        );
    }

    let _init_lock = crate::lock_initialization()?;
    crate::refuse_foreign_targets(&crate::Command::InitGrok(args.clone()))?;
    let single = crate::service_ops::SingleInit::begin(true)?;
    let timestamp = chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    let (config, _ca_changed) = prepare_grok_config_and_ca(&paths, &timestamp)?;

    let skipped = crate::should_skip_initialization_proxy_start(
        std::env::var(BRAND.env.skip_start).ok().as_deref(),
    );
    let search = std::env::var_os("PATH").unwrap_or_default();
    let custom_cli_base = std::env::var(grok_cli_base_url_env_name())
        .ok()
        .filter(|v| !v.trim().is_empty());
    let auto_install_disabled = std::env::var(grok_auto_install_env_name())
        .ok()
        .is_some_and(|v| v.trim() == "0" || v.trim().eq_ignore_ascii_case("false"));
    let mut binary_resolution = resolve_grok_binary(&paths, &search);
    if matches!(binary_resolution, GrokBinaryResolution::Missing)
        && !auto_install_disabled
        && (!skipped || custom_cli_base.is_some())
    {
        match install_managed_classic_grok(&paths, &config, custom_cli_base.as_deref()) {
            Ok((installed_path, installed_ver)) => {
                crate::say!(
                    "installed classic grok ({installed_ver}) at {}",
                    installed_path.display()
                );
                binary_resolution = resolve_grok_binary(&paths, &search);
            }
            Err(err) => {
                println!(
                    "warning: could not auto-install classic grok ({err:#}); install grok from https://x.ai/cli and rerun `{bin} init-grok`"
                );
            }
        }
    }

    let gw_before = gw_store::read_gateway_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;
    let (auth_path, isolated_grok_home) =
        paths.effective_auth_json_with(&search, paths.grok_home_explicit());
    if isolated_grok_home {
        ensure_non_symlink_dir(&paths.managed_grok_home())?;
    }
    let (mut auth_map, backup_raw) =
        check_auth_json_conflict(&auth_path, gw_before.as_ref(), args.replace)?;

    // Pre-validate `grok-providers.json` BEFORE writing `grok-gateway.json` or
    // `auth.json` (`Cli::Multi` only; `Cli::Single` leaves `init-grok` untouched).
    let grok_provider_session = if crate::policy().cli == crate::product_policy::Cli::Multi {
        Some(crate::grok_providers::InitGrokSession::prepare(
            &paths.root,
            &base_url,
            &api_key,
            config.listen.parse().ok(),
        )?)
    } else {
        None
    };

    // Back up existing real/corrupt auth.json BEFORE mutating gateway state or
    // overwriting auth.json so a backup failure aborts cleanly without data loss.
    if let Some(raw) = backup_raw.as_deref() {
        let backup = backup_auth_json_once(&auth_path, raw, &timestamp)?;
        crate::say!(
            "backed up previous {} to {}",
            auth_path.display(),
            backup.display()
        );
    }

    // Install shim and PATH entry.
    for line in install_entry(&paths)? {
        if line.starts_with("warning:") {
            println!("{line}");
        } else {
            crate::say!("{line}");
        }
    }

    // Commit gateway credentials + listener marker transactionally.
    let activation = gw_store::commit_gateway_mode(&paths.root, &base_url, &api_key)?;

    // Commit `grok-providers.json` BEFORE writing `auth.json`
    // (`Cli::Multi` only) so a provider-store write error leaves auth.json
    // untouched and allows clean idempotent retry.
    if let Some(session) = grok_provider_session {
        session.commit(config.listen.parse().ok())?;
    }

    auth_map.insert(
        XAI_AUTH_SCOPE.to_string(),
        build_placeholder_auth_entry(
            activation.placeholder_access.expose(),
            activation.placeholder_refresh.expose(),
        ),
    );
    write_auth_map_atomic(&auth_path, &auth_map)?;

    let is_unified_binary = matches!(
        binary_resolution,
        GrokBinaryResolution::SystemUnified { .. }
    );
    if is_unified_binary {
        paths.ensure_unified_empty_auth_file()?;
    }

    match &binary_resolution {
        GrokBinaryResolution::SystemUnified { path, version } => {
            crate::say!(
                "using official [unified] grok ({version}) at {} via native xAI route (original ~/.grok/auth.json untouched)",
                path.display()
            );
        }
        GrokBinaryResolution::ManagedClassic { .. }
        | GrokBinaryResolution::SystemClassic { .. } => {}
        GrokBinaryResolution::Missing => {
            println!(
                "warning: official `grok` binary was not found on PATH, in {}, or in {}; install it before running `grok`",
                paths.grok_home.join("bin").display(),
                paths.home.join(".local").join("bin").display()
            );
        }
    }

    // Activate background proxy and wait for readiness (unless skip-start is set).
    let binary_changed = crate::binary_changed_during_initialization(
        std::env::var(BRAND.env.binary_updated).ok().as_deref(),
    );
    let desired = GrokListenerConfig::gateway(activation.generation, activation.config_digest);
    match single {
        Some(single) => {
            let report = single
                .finish_ensuring_enabled(true, binary_changed, skipped)
                .with_context(|| format!("failed to start or refresh the {product} local proxy"))?;
            if !report.summary().is_empty() {
                crate::say!("{}", report.summary());
            }
            drop(_init_lock);
            if report.code() != 0 {
                crate::service_ops::exit_code(&report)?;
            }
            if !skipped {
                let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
                    .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
                let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                    .with_context(|| format!("failed to read {}", config.ca_key_path))?;
                gw_store::wait_for_desired_state_with_unified(
                    &paths.root,
                    &ca_pem,
                    &ca_key_pem,
                    &desired,
                    Instant::now() + READY_WAIT,
                    is_unified_binary,
                )?;
            }
            crate::service_ops::exit_code(&report)?;
        }
        None => {
            if !skipped {
                crate::start_managed_service_after_initialization(true)?;
            }
            drop(_init_lock);
            if !skipped {
                let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
                    .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
                let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
                    .with_context(|| format!("failed to read {}", config.ca_key_path))?;
                gw_store::wait_for_desired_state_with_unified(
                    &paths.root,
                    &ca_pem,
                    &ca_key_pem,
                    &desired,
                    Instant::now() + READY_WAIT,
                    is_unified_binary,
                )?;
            }
        }
    }

    crate::say!(
        "{product} configured Grok transparent proxy mode (generation {}, host {}).",
        activation.generation,
        agy_cli::gateway_url_host(&base_url)
    );
    crate::say!("Run `grok` (new terminals) or `{bin} grok`.");
    Ok(())
}

// ------------------------------------------------------------------ run / status / logout / launch

pub(crate) fn run(command: GrokCommand) -> Result<()> {
    let paths = Paths::resolve()?;
    let mut own = Vec::new();
    if let Some(endpoint) = gw_store::read_endpoint(&paths.root) {
        own.push(endpoint.listen);
    }
    if let Ok(Some(config)) = crate::app_config::read_app_config_if_present()
        && let Ok(listen) = config.listen.parse::<SocketAddr>()
    {
        own.push(listen);
    }
    sanitize_proxy_environment(&own);
    match command {
        GrokCommand::Logout => logout(&paths),
        GrokCommand::Status => status(&paths),
        GrokCommand::Run(args) => launch(&paths, &args),
    }
}

fn status(paths: &Paths) -> Result<()> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let listener = gw_store::read_listener_inspect(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
    match listener {
        GrokListenerRead::Missing => {
            println!("grok: not configured (run `{bin} init-grok --base-url <url>`).");
        }
        GrokListenerRead::Config(cfg) if cfg.mode == GrokMode::Disabled => {
            println!("grok: disabled (generation {}).", cfg.generation);
        }
        GrokListenerRead::Config(cfg) => {
            println!(
                "grok: transparent proxy mode (generation {})",
                cfg.generation
            );
            match gw_store::resolve_activation(&paths.root) {
                ResolvedGrokActivation::Gateway { creds, .. } => {
                    println!(
                        "  gateway: host {}",
                        agy_cli::gateway_url_host(&creds.base_url)
                    );
                    let search = std::env::var_os("PATH").unwrap_or_default();
                    let (auth_path, isolated) =
                        paths.effective_auth_json_with(&search, paths.grok_home_explicit());
                    let auth_state = match read_auth_file(&auth_path) {
                        AuthFileRead::Map { map, .. } => match map.get(XAI_AUTH_SCOPE) {
                            Some(entry) if entry_matches_creds(entry, &creds) => {
                                if isolated {
                                    "matches current placeholder (isolated coexistence)".to_string()
                                } else {
                                    "matches current placeholder".to_string()
                                }
                            }
                            Some(_) => format!(
                                "does not match active placeholder (run `{bin} init-grok --base-url <url> --replace`)"
                            ),
                            None => format!("missing xAI OAuth scope (run `{bin} init-grok`)"),
                        },
                        AuthFileRead::Missing => format!("missing (run `{bin} init-grok`)"),
                        AuthFileRead::NotRegular => "not a regular file".to_string(),
                        AuthFileRead::Unusable(why) => format!("unreadable ({why})"),
                    };
                    println!("  auth file: {} ({auth_state})", auth_path.display());
                    if let Ok(Some(app_cfg)) = crate::app_config::read_app_config_if_present()
                        && let (Ok(ca_pem), Ok(ca_key_pem)) = (
                            std::fs::read_to_string(&app_cfg.ca_cert_path),
                            std::fs::read_to_string(&app_cfg.ca_key_path),
                        )
                    {
                        match gw_store::verify_readiness(&paths.root, &ca_pem, &ca_key_pem, &cfg) {
                            Ok(addr) => println!("  listener: ready at http://{addr}"),
                            Err(err) => println!("  listener: not ready ({err:#})"),
                        }
                    } else if let Some(ep) = gw_store::read_endpoint_inspect(&paths.root) {
                        println!("  listener: published at http://{}", ep.listen);
                    } else {
                        println!("  listener: not running (run `{bin} start`)");
                    }
                }
                other => {
                    println!("  state: invalid ({other:?}); run `{bin} init-grok` to repair");
                }
            }
        }
    }
    let shims = paths.shims();
    let entry = entry_path(&shims);
    let shim_state = if entry_is_current(&shims) {
        format!("installed at {}", entry.display())
    } else {
        format!("missing or outdated ({})", entry.display())
    };
    println!("  shim: {shim_state}");
    let search = std::env::var_os("PATH").unwrap_or_default();
    match resolve_grok_binary(paths, &search) {
        GrokBinaryResolution::SystemUnified { path, version } => println!(
            "  official grok: {} ({version}, native xAI route)",
            path.display()
        ),
        GrokBinaryResolution::ManagedClassic { path, version } => {
            println!("  official grok: {} ({version}, managed)", path.display())
        }
        GrokBinaryResolution::SystemClassic { path, version } => {
            if version.is_empty() {
                println!("  official grok: {}", path.display());
            } else {
                println!("  official grok: {} ({version})", path.display());
            }
        }
        GrokBinaryResolution::Missing => println!("  official grok: not found on PATH"),
    }
    let _ = product;
    Ok(())
}

/// Reloads or stops the proxy service during `grok logout` and verifies that
/// the old Grok listener actually stops accepting connections before removing
/// any stale `grok-endpoint.json`. If reload fails or the listener remains
/// alive past `wait`, `grok-endpoint.json` is preserved and an explicit error
/// is returned so logout never falsely reports success.
fn converge_grok_logout_shutdown(
    root: &Path,
    disabled_cfg: &GrokListenerConfig,
    ca_pem: &str,
    ca_key_pem: &str,
    wait: std::time::Duration,
    apply_service_stop_or_reload: impl FnOnce() -> Result<()>,
) -> Result<()> {
    // Capture the published listener address BEFORE invoking reload/stop so
    // even if the service removes `grok-endpoint.json` while the previous
    // listener is still alive, we still verify that original socket stops
    // accepting connections.
    let prev_listen = gw_store::read_endpoint(root).map(|ep| ep.listen);
    apply_service_stop_or_reload()?;
    let deadline = Instant::now() + wait;
    gw_store::wait_for_desired_state(root, ca_pem, ca_key_pem, disabled_cfg, deadline)
        .with_context(|| {
            format!(
                "the old grok listener did not shut down cleanly; run `{bin} stop` or `{bin} restart` and rerun `{bin} grok logout`",
                bin = BRAND.binary_name
            )
        })?;
    if let Some(addr) = prev_listen {
        while gw_store::loopback_accepting(addr) {
            if Instant::now() >= deadline {
                bail!(
                    "the previous grok listener is still accepting connections; run `{bin} stop` or `{bin} restart` and rerun `{bin} grok logout`",
                    bin = BRAND.binary_name
                );
            }
            std::thread::sleep(gw_store::READY_POLL_INTERVAL);
        }
    }
    // Listener is confirmed stopped (no longer accepting connections): safe to
    // remove any leftover dead endpoint record.
    gw_store::cleanup_stale_endpoint(root, None);
    Ok(())
}

fn logout(paths: &Paths) -> Result<()> {
    let _lock = gw_store::lock_command(&paths.root)?;
    let listener = gw_store::read_listener_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
    let gw = gw_store::read_gateway_strict(&paths.root)
        .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;

    let is_gateway = matches!(
        listener,
        GrokListenerRead::Config(ref cfg) if cfg.mode == GrokMode::Gateway
    );
    let has_gw_creds = gw_store::gateway_store_has_creds(gw.as_ref());
    let has_endpoint = paths.root.join(gw_store::ENDPOINT_FILE).exists();
    let default_auth_path = paths.auth_json();
    let managed_auth_path = paths.managed_grok_home().join("auth.json");

    // 1. Disable listener marker if Gateway mode is active.
    let disabled_cfg = match listener {
        GrokListenerRead::Config(ref cfg) if cfg.mode == GrokMode::Gateway => {
            Some(gw_store::disable_listener_mode(&paths.root)?)
        }
        GrokListenerRead::Config(ref cfg) if cfg.mode == GrokMode::Disabled => Some(cfg.clone()),
        _ => None,
    };
    // 2. Retire any stored Gateway credentials (preserving last_generation and
    // retired placeholders so auth.json ownership stays recognizable).
    if has_gw_creds {
        gw_store::retire_gateway_credentials(&paths.root)?;
    }
    // 3. Attempt removing placeholder scope from auth.json (isolated managed
    // grok-home if present, plus default auth.json if it still holds our
    // recorded placeholder), preserving any error until after step 4 so a
    // read-only auth.json directory never skips shutting down a live listener.
    let gw_after = gw_store::read_gateway_inspect(&paths.root).ok().flatten();
    let gw_ref = gw_after.as_ref().or(gw.as_ref());
    let managed_cleanup = if managed_auth_path != default_auth_path
        && std::fs::symlink_metadata(&managed_auth_path).is_ok()
    {
        let res = remove_placeholder_from_auth_json(&managed_auth_path, gw_ref);
        if let Ok(ref msg) = res {
            println!("{msg}");
        }
        Some(res)
    } else {
        None
    };
    if (is_gateway || has_gw_creds || has_endpoint || managed_cleanup.is_some())
        && std::fs::symlink_metadata(paths.managed_grok_home())
            .is_ok_and(|m| m.file_type().is_dir())
    {
        let managed_unified_auth = paths.unified_empty_auth_path();
        if std::fs::symlink_metadata(&managed_unified_auth).is_ok_and(|m| m.file_type().is_file())
            && std::fs::read(&managed_unified_auth).is_ok_and(|b| b == b"{}\n" || b == b"{}")
        {
            let _ = std::fs::remove_file(&managed_unified_auth);
        }
    }
    let auth_cleanup = if managed_cleanup.is_some()
        && !matches!(
            read_auth_file(&default_auth_path),
            AuthFileRead::Map { map, .. }
                if map.get(XAI_AUTH_SCOPE).is_some_and(|e| entry_is_recorded_ours(e, gw_ref))
        ) {
        Ok(String::new())
    } else {
        let res = remove_placeholder_from_auth_json(&default_auth_path, gw_ref);
        if let Ok(ref msg) = res {
            println!("{msg}");
        }
        res
    };

    // 4. Stop standalone Grok-only service or reload mixed-mode service ONLY
    // when Grok was active, had credentials, or still has an endpoint record
    // from an interrupted logout. Repeated logout on an already-logged-out
    // installation does not restart unrelated Claude/Codex/Antigravity proxies.
    if is_gateway || has_gw_creds || has_endpoint {
        let skipped = crate::should_skip_initialization_proxy_start(
            std::env::var(BRAND.env.skip_start).ok().as_deref(),
        );
        let app_cfg = crate::app_config::read_app_config_at_if_present(
            &paths.root.join(crate::CONFIG_FILENAME.get()),
        )
        .context("cannot read configuration during grok logout")?;
        let wait_cfg = disabled_cfg.unwrap_or_else(|| GrokListenerConfig::disabled(0));
        let ca_pem = app_cfg
            .as_ref()
            .and_then(|c| std::fs::read_to_string(&c.ca_cert_path).ok())
            .unwrap_or_default();
        let ca_key_pem = app_cfg
            .as_ref()
            .and_then(|c| std::fs::read_to_string(&c.ca_key_path).ok())
            .unwrap_or_default();
        if skipped {
            // Even when service management is skipped (e.g. test harness),
            // verify no live listener is still accepting on the endpoint.
            converge_grok_logout_shutdown(
                &paths.root,
                &wait_cfg,
                &ca_pem,
                &ca_key_pem,
                std::time::Duration::from_millis(250),
                || Ok(()),
            )?;
        } else {
            let standalone = app_cfg.as_ref().is_some_and(|cfg| {
                agy_cli::is_standalone_base_config(cfg, &paths.root)
                    && !crate::agy_gateway::has_active_or_invalid_agy(&paths.root)
            });
            converge_grok_logout_shutdown(
                &paths.root,
                &wait_cfg,
                &ca_pem,
                &ca_key_pem,
                READY_WAIT,
                || {
                    if app_cfg.is_none() {
                        return Ok(());
                    }
                    if standalone {
                        match crate::policy().service_topology {
                            crate::ServiceTopology::Single => {
                                if let Some(report) = crate::service_ops::stop_default_env()? {
                                    if !report.summary().is_empty() {
                                        println!("{}", report.summary());
                                    }
                                    crate::service_ops::exit_code(&report)?;
                                } else {
                                    crate::run_service_stop()?;
                                }
                            }
                            crate::ServiceTopology::PerEnvironment => {
                                crate::run_service_stop()?;
                            }
                        }
                    } else {
                        reload_running_service_for_logout()?;
                    }
                    Ok(())
                },
            )?;
        }
    }

    if let Some(res) = managed_cleanup {
        res?;
    }
    auth_cleanup?;

    println!(
        "grok is signed out of {}; nothing was revoked at xAI.",
        BRAND.product_name
    );
    Ok(())
}

fn reload_running_service_for_logout() -> Result<()> {
    match crate::policy().service_topology {
        crate::ServiceTopology::Single if crate::service_ops::active_single()?.is_some() => {
            if let Some(report) = crate::service_ops::reload_default_if_running()? {
                if !report.summary().is_empty() {
                    println!("{}", report.summary());
                }
                crate::service_ops::exit_code(&report)?;
            }
            Ok(())
        }
        _ => crate::reload_managed_service_if_running()
            .context("cannot reload the local proxy service during grok logout")
            .map(|_| ()),
    }
}

fn informational(args: &[String]) -> bool {
    matches!(
        args,
        [one] if ["--version", "-V", "--help", "-h"].contains(&one.as_str())
    )
}

fn grok_command(
    paths: &Paths,
    route: Option<(SocketAddr, &str, &str)>,
) -> Result<std::process::Command> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    let explicit = paths.grok_home_explicit();
    grok_command_with(paths, &search, explicit, route)
}

fn grok_command_with(
    paths: &Paths,
    search: &OsStr,
    explicit_grok_home: bool,
    route: Option<(SocketAddr, &str, &str)>,
) -> Result<std::process::Command> {
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let depth = current_depth();
    if depth >= MAX_DEPTH {
        bail!(
            "the grok entry started itself again; the grok binary it found is not the official program"
        );
    }
    let (real, is_unified) = match resolve_grok_binary(paths, search) {
        GrokBinaryResolution::SystemUnified { path, .. } => (path, true),
        GrokBinaryResolution::ManagedClassic { path, .. }
        | GrokBinaryResolution::SystemClassic { path, .. } => (path, false),
        GrokBinaryResolution::Missing => bail!(
            "the official `grok` binary was not found on PATH, in {}, or in {}; rerun `{bin} init-grok` or install grok from https://x.ai/cli ({product} keeps it isolated)",
            paths.grok_home.join("bin").display(),
            paths.home.join(".local").join("bin").display()
        ),
    };
    let mut command = std::process::Command::new(real);
    let (remove, set) = match route {
        Some((endpoint, ca, placeholder_access)) if is_unified => {
            let empty_auth = paths.ensure_unified_empty_auth_file()?;
            let (rem, mut set_env) =
                child_environment_with_home(endpoint, ca, search, &paths.shims(), depth, None);
            // Keep user's GROK_HOME (sessions, config.toml, skills, runtime)
            // intact; isolate only GROK_AUTH_PATH so [unified] bypasses
            // ~/.grok/auth.json (cursor::session) and routes through api.x.ai.
            set_env.push((
                "GROK_AUTH_PATH".into(),
                empty_auth.as_os_str().to_os_string(),
            ));
            let unified_key = gw_store::unified_api_key_for_placeholder(placeholder_access);
            set_env.push(("XAI_API_KEY".into(), unified_key.as_str().into()));
            (rem, set_env)
        }
        Some((endpoint, ca, _)) => {
            let (effective_home, isolated) =
                paths.effective_grok_home_with(search, explicit_grok_home);
            let grok_home_override = isolated.then_some(effective_home.as_path());
            child_environment_with_home(
                endpoint,
                ca,
                search,
                &paths.shims(),
                depth,
                grok_home_override,
            )
        }
        None => {
            let mut rem = CONFLICTING_ENV.to_vec();
            let mut set_env = vec![
                (depth_variable().into(), (depth + 1).to_string().into()),
                ("PATH".into(), path_without(search, &paths.shims())),
            ];
            if !is_unified {
                let (effective_home, isolated) =
                    paths.effective_grok_home_with(search, explicit_grok_home);
                if isolated {
                    rem.push("GROK_AUTH_PATH");
                    set_env.push((
                        "GROK_HOME".into(),
                        effective_home.as_os_str().to_os_string(),
                    ));
                }
            }
            (rem, set_env)
        }
    };
    for name in remove {
        command.env_remove(name);
    }
    command.env_remove(forwarded_variable());
    for (name, value) in set {
        command.env(name, value);
    }
    Ok(command)
}

fn ensure_grok_ready(
    paths: &Paths,
    config: &crate::AppConfig,
    desired: &GrokListenerConfig,
    require_unified: bool,
) -> Result<SocketAddr> {
    let ca_pem = std::fs::read_to_string(&config.ca_cert_path)
        .with_context(|| format!("failed to read {}", config.ca_cert_path))?;
    let ca_key_pem = std::fs::read_to_string(&config.ca_key_path)
        .with_context(|| format!("failed to read {}", config.ca_key_path))?;
    if let Ok(address) = gw_store::verify_readiness_with_unified(
        &paths.root,
        &ca_pem,
        &ca_key_pem,
        desired,
        require_unified,
    ) {
        return Ok(address);
    }
    match crate::policy().service_topology {
        crate::ServiceTopology::Single if crate::service_ops::active_single()?.is_some() => {
            if let Err(reload_err) = crate::service_ops::reload_active() {
                crate::service_ops::start_active().with_context(|| {
                    format!("failed to start service after reload failed: {reload_err:#}")
                })?;
            }
        }
        _ => {
            crate::start_managed_service_after_initialization(true)?;
        }
    }
    gw_store::wait_for_desired_state_with_unified(
        &paths.root,
        &ca_pem,
        &ca_key_pem,
        desired,
        Instant::now() + READY_WAIT,
        require_unified,
    )?
    .with_context(|| {
        format!(
            "the grok listener did not become ready; see `{bin} logs`",
            bin = BRAND.binary_name
        )
    })
}

fn run_grok_process(mut command: std::process::Command) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        Err(command.exec()).context("failed to start grok")
    }
    #[cfg(not(unix))]
    {
        let status = command.status().context("failed to start grok")?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

fn launch(paths: &Paths, args: &[String]) -> Result<()> {
    if informational(args) {
        let mut command = grok_command(paths, None)?;
        command.args(args);
        return run_grok_process(command);
    }
    let bin = BRAND.binary_name;
    let product = BRAND.product_name;
    let config = agy_cli::configured()?;
    let (creds, config_digest) = match gw_store::resolve_activation(&paths.root) {
        ResolvedGrokActivation::Gateway {
            creds,
            config_digest,
            ..
        } => (creds, config_digest),
        ResolvedGrokActivation::AbsentOrDisabled => bail!(
            "Grok transparent proxy mode is not configured; run `{bin} init-grok --base-url <url>`"
        ),
        ResolvedGrokActivation::Invalid(reason) => bail!(
            "Grok Gateway configuration is invalid ({reason}); run `{bin} init-grok --base-url <url>` to repair it"
        ),
    };
    let search = std::env::var_os("PATH").unwrap_or_default();
    let (auth_path, _) = paths.effective_auth_json_with(&search, paths.grok_home_explicit());
    match read_auth_file(&auth_path) {
        AuthFileRead::Map { map, .. }
            if map
                .get(XAI_AUTH_SCOPE)
                .is_some_and(|entry| entry_matches_creds(entry, &creds)) => {}
        AuthFileRead::Missing => bail!(
            "grok has no saved placeholder auth at {}; run `{bin} init-grok --base-url <url>`",
            auth_path.display()
        ),
        AuthFileRead::NotRegular => bail!(
            "grok's auth file {} is not a regular file; remove it yourself, then run `{bin} init-grok --base-url <url>`",
            auth_path.display()
        ),
        _ => bail!(
            "grok's auth file {} does not match this {product} home's Gateway placeholder; run `{bin} init-grok --base-url <url> --replace`",
            auth_path.display()
        ),
    }
    let is_unified = matches!(
        resolve_grok_binary(paths, &search),
        GrokBinaryResolution::SystemUnified { .. }
    );
    let desired = GrokListenerConfig::gateway(creds.generation, config_digest);
    let endpoint = ensure_grok_ready(paths, &config, &desired, is_unified)?;
    let mut command = grok_command(
        paths,
        Some((
            endpoint,
            &config.ca_cert_path,
            creds.placeholder_access.expose(),
        )),
    )?;
    command.args(args);
    run_grok_process(command)
}

// ------------------------------------------------------------------ doctor grok

/// Populates `doctor` checks for Grok transparent proxy configuration,
/// placeholder `auth.json`, CA, live listener readiness, `grok` shim, and
/// official `grok` binary discovery. NEVER sends a model request.
pub(crate) fn check_grok(
    report: &mut crate::DoctorReport,
    cfg: Option<&crate::AppConfig>,
) -> Option<String> {
    let Ok(paths) = Paths::resolve() else {
        report.error("Grok paths", "could not resolve default program root");
        return None;
    };
    let search = std::env::var_os("PATH").unwrap_or_default();
    check_grok_with(report, cfg, &paths, &search)
}

pub(crate) fn check_grok_with(
    report: &mut crate::DoctorReport,
    cfg: Option<&crate::AppConfig>,
    paths: &Paths,
    search: &OsStr,
) -> Option<String> {
    let bin = BRAND.binary_name;
    let listener = match gw_store::read_listener_inspect(&paths.root) {
        Ok(l) => l,
        Err(error) => {
            report.error("Grok mode", format!("invalid listener state ({error})"));
            return None;
        }
    };
    let resolved_binary = resolve_grok_binary(paths, search);
    let is_unified_binary = matches!(resolved_binary, GrokBinaryResolution::SystemUnified { .. });
    match resolved_binary {
        GrokBinaryResolution::SystemUnified { path, version } => report.ok(
            "official grok",
            format!("{} ({version}, native xAI route)", path.display()),
        ),
        GrokBinaryResolution::ManagedClassic { path, version } => report.ok(
            "official grok",
            format!("{} ({version}, managed)", path.display()),
        ),
        GrokBinaryResolution::SystemClassic { path, version } => {
            if version.is_empty() {
                report.ok("official grok", path.display().to_string());
            } else {
                report.ok("official grok", format!("{} ({version})", path.display()));
            }
        }
        GrokBinaryResolution::Missing => report.warn(
            "official grok",
            format!(
                "official `grok` binary not found on PATH, in {}, or in {}",
                paths.grok_home.join("bin").display(),
                paths.home.join(".local").join("bin").display()
            ),
        ),
    }
    let shims = paths.shims();
    let entry = entry_path(&shims);
    if entry_is_current(&shims) {
        report.ok("grok shim", entry.display().to_string());
    } else {
        report.warn(
            "grok shim",
            format!("{} is missing or outdated", entry.display()),
        );
    }

    match listener {
        GrokListenerRead::Missing => {
            report.warn(
                "Grok mode",
                format!("not configured; run `{bin} init-grok --base-url <url>`"),
            );
            None
        }
        GrokListenerRead::Config(lc) if lc.mode == GrokMode::Disabled => {
            report.warn(
                "Grok mode",
                format!(
                    "disabled (generation {}); run `{bin} init-grok --base-url <url>` to enable",
                    lc.generation
                ),
            );
            None
        }
        GrokListenerRead::Config(lc) => {
            report.ok(
                "Grok mode",
                format!("transparent proxy (generation {})", lc.generation),
            );
            let gw_url = match gw_store::resolve_activation(&paths.root) {
                ResolvedGrokActivation::Gateway { creds, .. } => {
                    report.ok(
                        "Grok Gateway",
                        format!("host {}", agy_cli::gateway_url_host(&creds.base_url)),
                    );
                    let (auth_path, isolated) =
                        paths.effective_auth_json_with(search, paths.grok_home_explicit());
                    match read_auth_file(&auth_path) {
                        AuthFileRead::Map { map, .. }
                            if map
                                .get(XAI_AUTH_SCOPE)
                                .is_some_and(|e| entry_matches_creds(e, &creds)) =>
                        {
                            let detail = if isolated {
                                format!(
                                    "{} matches active placeholder (isolated coexistence)",
                                    auth_path.display()
                                )
                            } else {
                                format!("{} matches active placeholder", auth_path.display())
                            };
                            report.ok("grok auth.json", detail);
                        }
                        AuthFileRead::Missing => report.error(
                            "grok auth.json",
                            format!(
                                "{} is missing; run `{bin} init-grok --base-url <url>`",
                                auth_path.display()
                            ),
                        ),
                        AuthFileRead::NotRegular => report.error(
                            "grok auth.json",
                            format!("{} is not a regular file", auth_path.display()),
                        ),
                        AuthFileRead::Unusable(why) => report.error(
                            "grok auth.json",
                            format!("{} is unreadable ({why})", auth_path.display()),
                        ),
                        AuthFileRead::Map { .. } => report.error(
                            "grok auth.json",
                            format!(
                                "{} does not match active placeholder; run `{bin} init-grok --base-url <url> --replace`",
                                auth_path.display()
                            ),
                        ),
                    }
                    Some(creds.base_url)
                }
                other => {
                    report.error(
                        "Grok Gateway",
                        format!("invalid gateway configuration ({other:?}); run `{bin} init-grok`"),
                    );
                    None
                }
            };

            // Listener readiness probe (never sends a model request!).
            if let Some(app_cfg) = cfg {
                match (
                    std::fs::read_to_string(&app_cfg.ca_cert_path),
                    std::fs::read_to_string(&app_cfg.ca_key_path),
                ) {
                    (Ok(ca_pem), Ok(ca_key_pem)) => {
                        match gw_store::verify_readiness_with_unified(
                            &paths.root,
                            &ca_pem,
                            &ca_key_pem,
                            &lc,
                            is_unified_binary,
                        ) {
                            Ok(addr) => report.ok(
                                "grok listener",
                                format!("ready at http://{addr} (generation {})", lc.generation),
                            ),
                            Err(err) => report.warn(
                                "grok listener",
                                format!("{err:#}; start or restart with `{bin} restart`"),
                            ),
                        }
                    }
                    _ => report.error(
                        "grok listener",
                        "installation CA certificate/key unreadable",
                    ),
                }
            } else {
                report.warn(
                    "grok listener",
                    "app config missing; cannot probe readiness",
                );
            }
            gw_url
        }
    }
}

#[cfg(test)]
#[path = "grok_cli_tests.rs"]
mod tests;
