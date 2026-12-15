//! The program's config file (`config.json`): its type, provider
//! credentials, the local proxy listen address, and reading and writing it.

use super::*;

pub(crate) struct AppConfigUpdate {
    pub(crate) config: AppConfig,
    pub(crate) changed: bool,
}

// The derived code below is used through `AppConfig::serialize` /
// `AppConfig::deserialize` (`remote = "Self"`); the trait impls after the
// struct name the brand's config type in shape errors, which derived code
// would take from the Rust type name.
// Fields: keep in sync with `APP_CONFIG_FIELDS` and the hand-written
// `AppConfigVisitor::visit_seq`.
#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
#[serde(remote = "Self")]
pub(crate) struct AppConfig {
    pub(crate) version: u32,
    pub(crate) base_url: String,
    pub(crate) api_key: String,
    pub(crate) listen: String,
    pub(crate) ca_cert_path: String,
    #[serde(default)]
    pub(crate) ca_key_path: String,
    #[serde(default = "default_true")]
    pub(crate) chatgpt_chat_passthrough: bool,
    #[serde(default = "default_true")]
    pub(crate) desktop_browser_use: bool,
    /// `system` (default when absent), `direct`, or an http:// proxy URL for
    /// the program's own egress; see `upstream_proxy`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) upstream_proxy: Option<String>,
    #[serde(default)]
    pub(crate) providers: ProviderCredentials,
}

#[derive(Clone, Serialize, Deserialize, Default, Eq, PartialEq)]
pub(crate) struct ProviderCredentials {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) claude: Option<ProviderCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) codex: Option<ProviderCredential>,
}

impl ProviderCredentials {
    pub(crate) fn is_empty(&self) -> bool {
        self.claude.is_none() && self.codex.is_none()
    }
}

#[derive(Clone, Serialize, Deserialize, Eq, PartialEq)]
pub(crate) struct ProviderCredential {
    pub(crate) base_url: String,
    pub(crate) api_key: String,
}

// Initialization holds the shared root lock, so stopped environments also
// reserve their configured ports. Never copy another environment's credentials.
fn other_environment_listeners() -> Result<Vec<String>> {
    let Some(scope) = environment_scope::active() else {
        return Ok(Vec::new());
    };
    let mut paths = vec![scope.root.join(CONFIG_FILENAME.get())];
    match fs::read_dir(scope.root.join("environments")) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    paths.push(entry.path().join(CONFIG_FILENAME.get()));
                }
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "cannot inspect {brand_product} environments",
                    brand_product = BRAND.product_name
                )
            });
        }
    }
    let own = scope.directory.join(CONFIG_FILENAME.get());
    let mut reserved = Vec::new();
    for path in paths.into_iter().filter(|path| path != &own) {
        let raw = match fs::read(&path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(error).context("cannot read another environment's port reservation");
            }
        };
        let value: Value = serde_json::from_slice(&raw).with_context(|| {
            format!(
                "invalid {brand_product} environment configuration",
                brand_product = BRAND.product_name
            )
        })?;
        if let Some(listen) = value["listen"].as_str() {
            reserved.push(listen.to_string());
        }
    }
    Ok(reserved)
}

#[cfg(target_os = "linux")]
fn selected_service_owns_listener(addr: SocketAddr) -> bool {
    let pid = linux_background_state()
        .ok()
        .flatten()
        .filter(linux_background_state_is_running)
        .map(|s| s.pid)
        .or_else(|| {
            if ensure_systemd_user_available().is_ok() {
                systemctl_value("MainPID")
                    .ok()?
                    .parse::<u32>()
                    .ok()
                    .filter(|pid| *pid != 0)
            } else {
                None
            }
        });
    pid.is_some_and(|pid| {
        listen_port_owners(addr)
            .iter()
            .any(|owner| owner.pid == pid)
    })
}

#[cfg(not(target_os = "linux"))]
fn selected_service_owns_listener(addr: SocketAddr) -> bool {
    managed_service_is_active() && verify_selected_proxy_identity(&addr.to_string()).is_ok()
}

pub(crate) fn select_local_proxy_listen(existing: Option<&str>) -> Result<String> {
    let reserved = other_environment_listeners()?;
    if let Some(listen) =
        existing.filter(|value| !value.trim().is_empty() && !reserved.iter().any(|r| r == value))
        && let Ok(addr) = listen.parse::<SocketAddr>()
        && addr.ip().is_loopback()
    {
        // Keep the current port when our managed service owns it. On a
        // repeat initialization this avoids needless proxy churn.
        if selected_service_owns_listener(addr)
            && TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
        {
            return Ok(listen.to_string());
        }
        // Preserve an available existing port; only replace it when an
        // unrelated process has claimed it.
        if StdTcpListener::bind(addr).is_ok() {
            return Ok(listen.to_string());
        }
    }

    for _ in 0..128 {
        let listener = StdTcpListener::bind(("127.0.0.1", 0)).with_context(|| {
            format!(
                "failed to allocate a loopback port for the {brand_product} local proxy",
                brand_product = BRAND.product_name
            )
        })?;
        let listen = listener.local_addr()?.to_string();
        if !reserved.contains(&listen) {
            return Ok(listen);
        }
    }
    bail!("failed to allocate a distinct local proxy port")
}

#[derive(Clone, Copy)]
pub(crate) enum ProviderKind {
    Claude,
    Codex,
}

impl ProviderKind {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Claude => "Claude",
            Self::Codex => "Codex",
        }
    }
}

pub(crate) fn update_app_provider_config(
    provider: ProviderKind,
    credential: ProviderCredential,
    ca_paths: Option<(PathBuf, PathBuf)>,
) -> Result<AppConfigUpdate> {
    let path = app_config_path()?;
    update_app_provider_config_at(&path, provider, credential, ca_paths)
}

pub(crate) fn update_app_provider_config_at(
    path: &Path,
    provider: ProviderKind,
    credential: ProviderCredential,
    ca_paths: Option<(PathBuf, PathBuf)>,
) -> Result<AppConfigUpdate> {
    update_app_provider_config_with(path, provider, credential, ca_paths, &write_app_config_at)
}

/// `update_app_provider_config_at` with the config written by `write`
/// (provider profiles journal it, or write nothing yet).
pub(crate) fn update_app_provider_config_with(
    path: &Path,
    provider: ProviderKind,
    credential: ProviderCredential,
    ca_paths: Option<(PathBuf, PathBuf)>,
    write: &dyn Fn(&Path, &AppConfig) -> Result<()>,
) -> Result<AppConfigUpdate> {
    let existing = fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<AppConfig>(&raw).ok());
    let previous = existing.clone();
    let mut config = existing.unwrap_or_else(|| AppConfig {
        version: CONFIG_VERSION.get(),
        base_url: credential.base_url.clone(),
        api_key: credential.api_key.clone(),
        listen: String::new(),
        ca_cert_path: ca_paths
            .as_ref()
            .map(|(cert, _)| cert.display().to_string())
            .unwrap_or_default(),
        ca_key_path: ca_paths
            .as_ref()
            .map(|(_, key)| key.display().to_string())
            .unwrap_or_default(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: ProviderCredentials::default(),
    });
    let existing_listen = (!config.listen.trim().is_empty()).then_some(config.listen.as_str());
    config.listen = select_local_proxy_listen(existing_listen)?;

    if config.version != CONFIG_VERSION.get()
        || config.ca_cert_path.trim().is_empty()
        || config.ca_key_path.trim().is_empty()
    {
        if let Some((cert, key)) = ca_paths.as_ref() {
            config.version = CONFIG_VERSION.get();
            config.ca_cert_path = cert.display().to_string();
            config.ca_key_path = key.display().to_string();
        } else {
            bail!(
                "{brand_product} config is obsolete; initialize {} again with the one-command setup",
                provider.name(),
                brand_product = BRAND.product_name
            );
        }
    }
    if let Some((cert, key)) = ca_paths.as_ref()
        && read_runtime_ca(&config).is_err()
    {
        config.version = CONFIG_VERSION.get();
        config.ca_cert_path = cert.display().to_string();
        config.ca_key_path = key.display().to_string();
    }
    if let Some((cert, key)) = ca_paths {
        if config.ca_cert_path.trim().is_empty() {
            config.ca_cert_path = cert.display().to_string();
        }
        if config.ca_key_path.trim().is_empty() {
            config.ca_key_path = key.display().to_string();
        }
    }

    match provider {
        ProviderKind::Claude => config.providers.claude = Some(credential),
        ProviderKind::Codex => config.providers.codex = Some(credential),
    }
    let selected = match provider {
        ProviderKind::Claude => config.providers.claude.as_ref(),
        ProviderKind::Codex => config.providers.codex.as_ref(),
    }
    .expect("selected provider credential was just inserted");
    config.base_url = selected.base_url.clone();
    config.api_key = selected.api_key.clone();
    write(path, &config)?;
    Ok(AppConfigUpdate {
        changed: proxy_runtime_config_changed(previous.as_ref(), &config),
        config,
    })
}

pub(crate) fn proxy_runtime_config_changed(
    previous: Option<&AppConfig>,
    current: &AppConfig,
) -> bool {
    proxy_runtime_config_changed_for(previous, current, crate::provider_profiles::enabled())
}

pub(crate) fn proxy_runtime_config_changed_for(
    previous: Option<&AppConfig>,
    current: &AppConfig,
    profiles: bool,
) -> bool {
    let Some(previous) = previous else {
        return true;
    };
    if profiles {
        // Provider profiles (§1.7): the Claude route is switched by the
        // running proxy's poller, so a diff only in `providers.claude` does
        // not restart it. The default route still does while Codex uses it
        // (no `providers.codex`), as before.
        return previous.version != current.version
            || previous.listen != current.listen
            || previous.ca_cert_path != current.ca_cert_path
            || previous.ca_key_path != current.ca_key_path
            || previous.chatgpt_chat_passthrough != current.chatgpt_chat_passthrough
            || previous.desktop_browser_use != current.desktop_browser_use
            || previous.upstream_proxy != current.upstream_proxy
            || previous.providers.codex != current.providers.codex
            || ((previous.base_url != current.base_url || previous.api_key != current.api_key)
                && current.providers.codex.is_none());
    }
    previous.version != current.version
        || previous.listen != current.listen
        || previous.ca_cert_path != current.ca_cert_path
        || previous.ca_key_path != current.ca_key_path
        || previous.chatgpt_chat_passthrough != current.chatgpt_chat_passthrough
        || previous.desktop_browser_use != current.desktop_browser_use
        || previous.upstream_proxy != current.upstream_proxy
        || previous.providers != current.providers
        || (previous.providers.is_empty()
            && (previous.base_url != current.base_url || previous.api_key != current.api_key))
}

/// Field order of an array-form config.json (the struct's field order).
/// Keep in sync with the `AppConfig` fields and `AppConfigVisitor::visit_seq`
/// (`app_config_field_order_is_consistent` checks all three).
pub(crate) const APP_CONFIG_FIELDS: &[&str] = &[
    "version",
    "base_url",
    "api_key",
    "listen",
    "ca_cert_path",
    "ca_key_path",
    "chatgpt_chat_passthrough",
    "desktop_browser_use",
    "upstream_proxy",
    "providers",
];

impl Serialize for AppConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AppConfig::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for AppConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_struct(
            "AppConfig",
            APP_CONFIG_FIELDS,
            AppConfigVisitor(crate::brand::brand()),
        )
    }
}

/// `struct <brand type name> with <n> elements`: the expectation of an
/// array-form config that is too short.
struct AppConfigElements(&'static brand::Brand);

impl serde::de::Expected for AppConfigElements {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "struct {} with {} elements",
            self.0.config.type_name,
            APP_CONFIG_FIELDS.len()
        )
    }
}

/// Reads a config for `brand`, whose config type name the shape errors use.
pub(crate) struct AppConfigVisitor(pub(crate) &'static brand::Brand);

impl<'de> serde::de::Visitor<'de> for AppConfigVisitor {
    type Value = AppConfig;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "struct {}", self.0.config.type_name)
    }

    // Field errors (missing, duplicate, mistyped) name fields, not the type,
    // so the derived code handles objects as before.
    fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<AppConfig, A::Error> {
        AppConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))
    }

    // As derived code reads an array: fields in order, a defaulted field may
    // be missing at the end, a missing required one is a length error.
    // Keep in sync with the `AppConfig` fields and `APP_CONFIG_FIELDS`.
    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<AppConfig, A::Error> {
        let brand = self.0;
        let required_error =
            |index| serde::de::Error::invalid_length(index, &AppConfigElements(brand));
        fn required<'de, A: serde::de::SeqAccess<'de>, T: Deserialize<'de>>(
            seq: &mut A,
            index: &mut usize,
            error: impl Fn(usize) -> A::Error,
        ) -> Result<T, A::Error> {
            let element = seq.next_element()?.ok_or_else(|| error(*index));
            *index += 1;
            element
        }
        let mut index = 0;
        let version = required(&mut seq, &mut index, required_error)?;
        let base_url = required(&mut seq, &mut index, required_error)?;
        let api_key = required(&mut seq, &mut index, required_error)?;
        let listen = required(&mut seq, &mut index, required_error)?;
        let ca_cert_path = required(&mut seq, &mut index, required_error)?;
        Ok(AppConfig {
            version,
            base_url,
            api_key,
            listen,
            ca_cert_path,
            ca_key_path: seq.next_element()?.unwrap_or_default(),
            chatgpt_chat_passthrough: seq.next_element()?.unwrap_or_else(default_true),
            desktop_browser_use: seq.next_element()?.unwrap_or_else(default_true),
            upstream_proxy: seq.next_element()?.unwrap_or_default(),
            providers: seq.next_element()?.unwrap_or_default(),
        })
    }
}

fn default_true() -> bool {
    true
}

pub(crate) fn app_config_dir() -> Result<PathBuf> {
    if let Some(scope) = environment_scope::active() {
        return Ok(scope.directory.clone());
    }
    if let Some(dir) = env_dir_override(BRAND.env.home) {
        return Ok(dir);
    }
    let home = home_dir().context("failed to resolve home directory")?;
    Ok(home.join(BRAND.home_dir_name))
}

pub(crate) fn app_config_path() -> Result<PathBuf> {
    Ok(app_config_dir()?.join(CONFIG_FILENAME.get()))
}

pub(crate) fn write_app_config_at(path: &Path, config: &AppConfig) -> Result<()> {
    let parent = path.parent().with_context(|| {
        format!(
            "failed to resolve {brand_product} config parent directory",
            brand_product = BRAND.product_name
        )
    })?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let value = serde_json::to_value(config).with_context(|| {
        format!(
            "failed to serialize {brand_product} config",
            brand_product = BRAND.product_name
        )
    })?;
    write_json_object(path, value)
}

/// The configuration, or `None` when none was written yet; a configuration
/// that exists but cannot be read or parsed is an error.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn read_app_config_if_present() -> Result<Option<AppConfig>> {
    read_app_config_at_if_present(&app_config_path()?)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
pub(crate) fn read_app_config_at_if_present(path: &Path) -> Result<Option<AppConfig>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        _ => {
            let raw = read_config_text(path).map_err(|error| {
                with_read_context(error, || format!("failed to read {}", path.display()))
            })?;
            serde_json::from_str(&raw)
                .map(Some)
                .with_context(|| format!("failed to parse {}", path.display()))
        }
    }
}

/// The text of `config.json`. With provider profiles it holds the
/// projected key: only a file this user owns is read. Without them it is a
/// plain read; only a read this user is denied is explained (another owner
/// and the fix), so nothing that was read before is refused now.
fn read_config_text(path: &Path) -> Result<String> {
    if !crate::provider_profiles::enabled() {
        return fs::read_to_string(path).map_err(|error| {
            if error.kind() == ErrorKind::PermissionDenied {
                explain_config_read_error(path, error.into())
            } else {
                error.into()
            }
        });
    }
    let raw = read_owned_config(path)?.ok_or_else(|| {
        std::io::Error::new(ErrorKind::NotFound, format!("{} not found", path.display()))
    })?;
    Ok(String::from_utf8(raw)?)
}

/// `config.json` read through `private_file::read_owned` (provider
/// profiles): a file of another account is refused with the manual fix.
pub(crate) fn read_owned_config(path: &Path) -> Result<Option<Vec<u8>>> {
    crate::private_file::read_owned(path).map_err(|error| explain_config_read_error(path, error))
}

/// `config.json` belongs to another account, typically because it was
/// written by a command run with sudo or as administrator: the message says
/// who owns it and how to fix it by hand. It is never repaired (an owner
/// changed or a copy made) automatically.
#[derive(Debug)]
pub(crate) struct ConfigNotOwned(String);

impl std::fmt::Display for ConfigNotOwned {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for ConfigNotOwned {}

/// `error` from reading `config.json` at `path`, replaced by
/// [`ConfigNotOwned`] when the file (or the directory that keeps it from
/// being inspected) belongs to another account; otherwise unchanged.
pub(crate) fn explain_config_read_error(path: &Path, error: anyhow::Error) -> anyhow::Error {
    match crate::private_file::other_owner(path) {
        Some(other) => anyhow::Error::new(ConfigNotOwned(config_not_owned_message(
            path,
            &other,
            cfg!(windows),
        ))),
        None => error,
    }
}

/// One line (it is also a `doctor` row): what is wrong, the likely cause
/// and the manual fix, in the brand's names.
fn config_not_owned_message(
    path: &Path,
    other: &crate::private_file::OtherOwner,
    windows: bool,
) -> String {
    use crate::private_file::OtherOwner;
    let product = BRAND.product_name;
    let bin = BRAND.binary_name;
    let quote =
        |path: &Path| crate::environment_scope::shell_quote_for(&path.to_string_lossy(), windows);
    let directory = path.parent().unwrap_or(path);
    let shown = path.display();
    if windows {
        let owner = match other {
            OtherOwner::File { owner, .. } | OtherOwner::Directory { owner } => owner,
        };
        return format!(
            "{shown} is owned by another user ({owner}), so {product} will not use it; this usually happens when {bin} was run as administrator. To fix it, run `takeown /F {path}` in a PowerShell window that is not running as administrator, or delete the file and run the {product} setup command again",
            path = quote(path),
        );
    }
    match other {
        OtherOwner::File {
            owner,
            directory_too: false,
        } => format!(
            "{shown} is owned by another user ({owner}), so {product} will not use it; this usually happens when {bin} was run with sudo. To fix it, run `sudo chown \"$USER\" {path}`, or delete the file and run the {product} setup command again",
            path = quote(path),
        ),
        OtherOwner::File {
            owner,
            directory_too: true,
        } => format!(
            "{shown} is owned by another user ({owner}), and so is its directory, so {product} will not use it; this usually happens when {bin} was run with sudo. To fix it, run `sudo chown -R \"$USER\" {directory}`",
            directory = quote(directory),
        ),
        OtherOwner::Directory { owner } => format!(
            "{shown} cannot be read: its directory is owned by another user ({owner}), so {product} cannot use it; this usually happens when {bin} was run with sudo. To fix it, run `sudo chown -R \"$USER\" {directory}`",
            directory = quote(directory),
        ),
    }
}

/// `context` on a read error, except on [`ConfigNotOwned`]: it already
/// names the file and the fix, and stays the first line (a `doctor` row
/// shows only that line).
fn with_read_context(error: anyhow::Error, context: impl FnOnce() -> String) -> anyhow::Error {
    if error.is::<ConfigNotOwned>() {
        error
    } else {
        error.context(context())
    }
}

pub(crate) fn read_app_config() -> Result<AppConfig> {
    let path = app_config_path()?;
    let raw = read_config_text(&path).map_err(|error| {
        with_read_context(error, || {
            format!(
                "failed to read {}; run the {brand_product} setup command first",
                path.display(),
                brand_product = BRAND.product_name
            )
        })
    })?;
    serde_json::from_str(&raw).with_context(|| format!("failed to parse {}", path.display()))
}

#[cfg(test)]
mod config_owner_tests {
    use super::*;
    use crate::private_file::OtherOwner;

    /// Every wording names the file, the owner, the likely cause and the
    /// manual fix in the brand's names, on one line.
    #[test]
    fn config_owner_messages_name_the_owner_and_the_fix() {
        let path = Path::new("/home/u/it's/config.json");
        let file = |directory_too| OtherOwner::File {
            owner: "root (uid 0)".to_string(),
            directory_too,
        };
        let message = config_not_owned_message(path, &file(false), false);
        assert_eq!(
            message,
            "/home/u/it's/config.json is owned by another user (root (uid 0)), so KTEST will not use it; this usually happens when ktest was run with sudo. To fix it, run `sudo chown \"$USER\" '/home/u/it'\\''s/config.json'`, or delete the file and run the KTEST setup command again"
        );
        let message = config_not_owned_message(path, &file(true), false);
        assert!(
            message.contains("and so is its directory")
                && message.ends_with("run `sudo chown -R \"$USER\" '/home/u/it'\\''s'`"),
            "{message}"
        );
        let directory = OtherOwner::Directory {
            owner: "root (uid 0)".to_string(),
        };
        let message = config_not_owned_message(path, &directory, false);
        assert!(
            message.starts_with("/home/u/it's/config.json cannot be read: its directory is owned by another user (root (uid 0))")
                && message.ends_with("run `sudo chown -R \"$USER\" '/home/u/it'\\''s'`"),
            "{message}"
        );
        let windows = OtherOwner::File {
            owner: "BUILTIN\\Administrators".to_string(),
            directory_too: false,
        };
        let path = Path::new("C:\\Users\\u\\AppData\\Roaming\\KTEST\\config.json");
        let message = config_not_owned_message(path, &windows, true);
        assert!(
            message.contains("is owned by another user (BUILTIN\\Administrators)")
                && message.contains("was run as administrator")
                && message
                    .contains("`takeown /F 'C:\\Users\\u\\AppData\\Roaming\\KTEST\\config.json'`")
                && message.ends_with("or delete the file and run the KTEST setup command again"),
            "{message}"
        );
        for message in [
            config_not_owned_message(path, &windows, true),
            config_not_owned_message(path, &file(false), false),
            config_not_owned_message(path, &directory, false),
        ] {
            assert!(!message.contains('\n'), "{message}");
            // `provider_cli::foreign_owner` recognizes the reason.
            assert!(message.contains("is owned by another user"), "{message}");
        }
    }

    /// Without provider profiles (unit tests) a config of another account
    /// that can be read is still read; with them (`read_owned_config`) it
    /// is refused with the fix. A denied plain read names the owner and
    /// stays the first line; other errors are unchanged.
    #[cfg(unix)]
    #[test]
    fn a_config_of_another_account_is_explained_not_repaired() {
        use crate::private_file::TEST_OWNER;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.json");
        fs::write(&path, b"{not json").unwrap();
        let foreign = |run: &dyn Fn()| {
            TEST_OWNER.with(|owner| owner.set(Some(4242)));
            run();
            TEST_OWNER.with(|owner| owner.set(None));
        };
        foreign(&|| {
            let error = read_app_config_at_if_present(&path).err().unwrap();
            assert!(
                format!("{error:#}").contains("failed to parse"),
                "{error:#}"
            );
            let error = read_owned_config(&path).err().unwrap();
            assert!(error.is::<ConfigNotOwned>(), "{error:#}");
            assert!(
                error.to_string().contains("is owned by another user"),
                "{error}"
            );
            assert!(error.to_string().contains("sudo chown -R"), "{error}");
            let denied = explain_config_read_error(
                &path,
                std::io::Error::from(ErrorKind::PermissionDenied).into(),
            );
            let denied = with_read_context(denied, || "failed to read".to_string());
            assert!(denied.is::<ConfigNotOwned>(), "{denied:#}");
            assert!(denied.to_string().contains("run with sudo"), "{denied}");
        });
        // The file is this user's: nothing is explained, the context stays.
        let denied = explain_config_read_error(
            &path,
            std::io::Error::from(ErrorKind::PermissionDenied).into(),
        );
        let denied = with_read_context(denied, || "failed to read".to_string());
        assert!(!denied.is::<ConfigNotOwned>());
        assert_eq!(format!("{denied:#}"), "failed to read: permission denied");
        assert_eq!(fs::read(&path).unwrap(), b"{not json");
    }
}
