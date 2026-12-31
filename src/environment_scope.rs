//! Resolve once, before side effects. Config paths and service identities must
//! use the same selection, including children started by a launcher.
use crate::brand::BRAND;
use crate::{Command, DoctorTarget};
use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    path::{Component, Path, PathBuf},
    sync::OnceLock,
};

static ACTIVE: OnceLock<Scope> = OnceLock::new();

/// Records which product directory an isolated environment serves.
pub(crate) const PRODUCT_DIR_FILENAME: &str = "product-dir";

#[derive(Debug)]
pub(crate) struct Scope {
    pub root: PathBuf,
    pub directory: PathBuf,
    pub isolated: bool,
    product_dir: Option<PathBuf>,
    /// Selector that names exactly this scope from the user's shell, repeated
    /// in hints so a copied command never acts on another environment.
    selector: Option<String>,
    /// Started by a service manager, launcher or as a background worker
    /// (`--instance-dir` or the worker command). Such a process runs with
    /// its instance as program home, so service names derived here may not
    /// be the user's.
    managed: bool,
}

/// How a command maps onto environments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// `ACTIVE` holds the one selected environment.
    Single,
    /// Both product environments are selected and the command is safe to run
    /// once in each; `ACTIVE` stays unset.
    Each,
}

/// Products that `Resolution::Each` runs, in order.
pub(crate) const EACH_PRODUCT: [&str; 2] = ["claude", "codex"];

impl Scope {
    fn new(root: PathBuf, directory: PathBuf) -> Self {
        let isolated = root != directory;
        Self {
            root,
            directory,
            isolated,
            product_dir: None,
            selector: None,
            managed: false,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn service_suffix(&self) -> String {
        service_suffix_for(&self.root, &self.directory)
    }
}

/// Service suffix of any environment directory, independent of the active scope.
#[cfg_attr(not(any(target_os = "linux", target_os = "macos")), allow(dead_code))]
pub(crate) fn service_suffix_for(root: &Path, directory: &Path) -> String {
    if root != directory {
        format!("-{}", digest(directory))
    } else {
        String::new()
    }
}

/// `<product>-<digest>` for an already normalized product directory.
pub(crate) fn environment_name(product: &str, directory: &Path) -> String {
    format!("{product}-{}", digest(directory))
}

/// Product of an `environments/<name>` directory created by this program.
pub(crate) fn environment_product(name: &str) -> Option<&'static str> {
    let (product, hash) = name.split_once('-')?;
    let product = match product {
        "claude" => "claude",
        "codex" => "codex",
        _ => return None,
    };
    (hash.len() == 24
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then_some(product)
}

/// Normalized user home and program root, resolved exactly like `initialize`.
pub(crate) fn layout() -> Result<(PathBuf, PathBuf)> {
    let home = normalize(&crate::home_dir().context("failed to resolve home directory")?)?;
    let root = match override_dir(BRAND.env.home)? {
        Some(directory) => directory,
        None => normalize(&home.join(BRAND.home_dir_name))?,
    };
    Ok((home, root))
}

pub(crate) fn product_override(product: &str) -> Result<Option<PathBuf>> {
    override_dir(match product {
        "claude" => "CLAUDE_CONFIG_DIR",
        _ => "CODEX_HOME",
    })
}

fn digest(path: &Path) -> String {
    let mut digest = Sha256::new();
    digest.update(path.as_os_str().as_encoded_bytes());
    format!("{:x}", digest.finalize())[..24].to_string()
}

// Resolve existing ancestors (including symlinks) without creating a directory.
// Do not collapse `..` before following a symlink.
pub(crate) fn normalize(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let mut resolved = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(_) => {
                resolved.push(component.as_os_str());
                continue;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                resolved.pop();
            }
            _ => {
                resolved.push(component.as_os_str());
                match fs::symlink_metadata(&resolved) {
                    Ok(_) => {
                        resolved = fs::canonicalize(&resolved).with_context(|| {
                            format!("cannot resolve directory {}", resolved.display())
                        })?;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(error).context("cannot inspect configuration directory");
                    }
                }
            }
        }
        if resolved.exists() && !resolved.is_dir() {
            bail!(
                "configuration directory is not a directory: {}",
                resolved.display()
            );
        }
    }
    // Windows canonicalize returns a verbatim path. Use ordinary spelling when
    // semantically equivalent, so Desktop/user-data and CA consumers keep working.
    #[cfg(windows)]
    let resolved = dunce::simplified(&resolved).to_path_buf();
    Ok(resolved)
}

fn override_dir(name: &str) -> Result<Option<PathBuf>> {
    let Some(raw) = env::var_os(name) else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .with_context(|| format!("{name} must be valid UTF-8"))?;
    if text.contains(['\r', '\n']) {
        bail!("{name} must be a single-line directory path");
    }
    if text.trim().is_empty() {
        bail!("{name} is set but empty; unset it to select the default environment");
    }
    Ok(Some(normalize(Path::new(&raw))?))
}

/// Environment directory and, when isolated, the product directory it serves.
pub(crate) fn product_directory(
    root: &Path,
    home: &Path,
    product: &str,
) -> Result<(PathBuf, Option<PathBuf>)> {
    let (variable, default) = match product {
        "claude" => ("CLAUDE_CONFIG_DIR", ".claude"),
        "codex" => ("CODEX_HOME", ".codex"),
        _ => bail!("unknown environment: {product}; expected default, claude, or codex"),
    };
    let Some(directory) = override_dir(variable)? else {
        return Ok((root.to_path_buf(), None));
    };
    if normalize(&home.join(default)).ok().as_ref() == Some(&directory) {
        return Ok((root.to_path_buf(), None));
    }
    let environment = root
        .join("environments")
        .join(environment_name(product, &directory));
    Ok((environment, Some(directory)))
}

/// Leading selector is deliberately separate from forwarded product arguments.
pub(crate) fn parse_selector(args: &mut Vec<String>) -> Result<Option<(String, String)>> {
    if !args
        .first()
        .is_some_and(|a| a == "--environment" || a == "--instance-dir")
    {
        return Ok(None);
    }
    if args.len() < 2 {
        bail!("environment selector requires a value");
    }
    let selector = args.remove(0);
    let value = args.remove(0);
    Ok(Some((selector, value)))
}

fn command_product(command: &Command) -> Option<&'static str> {
    match command {
        Command::Init(_)
        | Command::Claude(_)
        | Command::Profiles(_)
        | Command::Doctor(DoctorTarget::Claude)
        | Command::ClaudeDesktopDoctor
        | Command::Desktop {
            product: crate::desktop_product::DesktopProduct::Claude,
            ..
        } => Some("claude"),
        Command::InitCodex(_)
        | Command::Codex(_)
        | Command::CodexProviders(_)
        | Command::VSCode
        | Command::Desktop {
            product: crate::desktop_product::DesktopProduct::Codex,
            ..
        }
        | Command::Doctor(DoctorTarget::Codex) => Some("codex"),
        _ => None,
    }
}

/// Service and diagnostic commands that, with both product environments
/// selected, run once in each. Foreground and log commands still need a choice.
fn runs_in_each_environment(command: &Command) -> bool {
    matches!(
        command,
        Command::Doctor(DoctorTarget::All)
            | Command::Status
            | Command::Start
            | Command::Stop
            | Command::Restart
    )
}

/// Copyable arguments for the ambiguity hint. A proxy URL may carry
/// credentials, so it is never repeated.
fn command_example(command: &Command) -> &'static str {
    match command {
        Command::RunProxy { verbose: false } => "",
        Command::RunProxy { verbose: true } => " -v",
        Command::Logs => " logs",
        Command::Update => " update",
        Command::UpstreamProxy(None) => " upstream-proxy",
        // The parser's keywords (any case, surrounding space ignored).
        Command::UpstreamProxy(Some(value)) => match value.trim().to_ascii_lowercase().as_str() {
            "" | "system" => " upstream-proxy system",
            "direct" | "none" => " upstream-proxy direct",
            _ => " upstream-proxy <proxy-url>",
        },
        _ => " <command>",
    }
}

/// The variable as the user set it (selection uses the normalized path).
fn raw_variable(name: &str) -> String {
    env::var_os(name).map_or_else(String::new, |value| value.to_string_lossy().into_owned())
}

fn both_selected_error(example: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "both Claude and Codex environments are selected (CLAUDE_CONFIG_DIR={}, CODEX_HOME={}); choose one:\n  {brand_binary} --environment claude{example}\n  {brand_binary} --environment codex{example}\n  {brand_binary} --environment default{example}",
        raw_variable("CLAUDE_CONFIG_DIR"),
        raw_variable("CODEX_HOME"),
        brand_binary = BRAND.binary_name,
    )
}

pub(crate) fn initialize(
    command: &Command,
    selector: Option<(String, String)>,
) -> Result<Resolution> {
    // Uninstall enumerates every environment itself and never uses a scope.
    // So does the migration probe (it works on the whole root).
    if matches!(
        command,
        Command::Help
            | Command::Version
            | Command::Uninstall(_)
            | Command::MigrateProbe(_)
            | Command::Migrate(_)
            | Command::CheckReplaced(_)
    ) {
        return Ok(Resolution::Single);
    }
    let (home, root) = layout()?;
    // agy, init-antigravity, agy-provider, grok, init-grok, and grok-provider
    // work on the program root's default environment, whatever
    // CLAUDE_CONFIG_DIR / CODEX_HOME select (set AITP_HOME for another root).
    if matches!(
        command,
        Command::Agy(_)
            | Command::InitAntigravity(_)
            | Command::AgyProviders(_)
            | Command::Doctor(DoctorTarget::Antigravity)
            | Command::Grok(_)
            | Command::InitGrok(_)
            | Command::GrokProviders(_)
            | Command::Doctor(DoctorTarget::Grok)
    ) {
        if selector.is_some() {
            let name = match command {
                Command::InitAntigravity(_) => "init-antigravity",
                Command::AgyProviders(_) => "agy-provider",
                Command::Doctor(DoctorTarget::Antigravity) => "doctor antigravity",
                Command::InitGrok(_) => "init-grok",
                Command::GrokProviders(_) => "grok-provider",
                Command::Doctor(DoctorTarget::Grok) => "doctor grok",
                Command::Grok(_) => "grok",
                _ => "agy",
            };
            bail!(
                "`{} {name}` uses the default environment of the program root; remove the environment selector (set {} to choose another root)",
                BRAND.binary_name,
                BRAND.env.home
            );
        }
        ACTIVE
            .set(Scope::new(root.clone(), root))
            .map_err(|_| anyhow::anyhow!("environment was already resolved"))?;
        return Ok(Resolution::Single);
    }
    let product = command_product(command);
    let (selected, product_dir) = match selector.as_ref() {
        Some((flag, value)) if flag == "--instance-dir" => {
            if product.is_some() {
                bail!("--instance-dir is only for proxy service commands");
            }
            (normalize(Path::new(value))?, None)
        }
        Some((_, value)) => {
            if product.is_some_and(|p| p != value) {
                bail!("environment selector conflicts with the product command");
            }
            if value == "default" {
                (root.clone(), None)
            } else {
                product_directory(&root, &home, value)?
            }
        }
        None => match product {
            Some(p) => product_directory(&root, &home, p)?,
            None => {
                let claude = product_directory(&root, &home, "claude")?;
                let codex = product_directory(&root, &home, "codex")?;
                match (claude.0 != root, codex.0 != root) {
                    (true, true) if runs_in_each_environment(command) => {
                        return Ok(Resolution::Each);
                    }
                    (true, true) => {
                        return Err(both_selected_error(command_example(command)));
                    }
                    (true, false) => claude,
                    (false, true) => codex,
                    _ => (root.clone(), None),
                }
            }
        },
    };
    let mut scope = Scope::new(root, selected);
    scope.product_dir = product_dir;
    // Keep an already configured legacy launcher route until explicit init.
    // Never silently fall back for start/stop/restart or a fresh project.
    if scope.isolated
        && !scope.directory.join("config.json").exists()
        && matches!(command, Command::Claude(_) | Command::Codex(_))
        && legacy_route_matches(&scope.root, product.unwrap())?
    {
        eprintln!(
            "Using this environment's existing shared proxy route; rerun initialization to create an isolated proxy."
        );
        scope = Scope::new(scope.root.clone(), scope.root);
    }
    // Would a bare management command pick another environment here?
    let overridden = |product| {
        product_directory(&scope.root, &home, product).map_or(true, |(dir, _)| dir != scope.root)
    };
    let any_override = overridden("claude") || overridden("codex");
    scope.managed = selector
        .as_ref()
        .is_some_and(|(flag, _)| flag == "--instance-dir")
        || is_background_worker(command);
    scope.selector = selector_hint(&scope, selector.as_ref(), any_override);
    if scope.isolated {
        eprintln!(
            "{brand_product} environment: {}",
            scope.directory.display(),
            brand_product = BRAND.product_name
        );
    }
    ACTIVE
        .set(scope)
        .map_err(|_| anyhow::anyhow!("environment was already resolved"))?;
    Ok(Resolution::Single)
}

fn legacy_route_matches(root: &Path, product: &str) -> Result<bool> {
    let Ok(raw) = fs::read(root.join("config.json")) else {
        return Ok(false);
    };
    let Ok(config) = serde_json::from_slice::<crate::AppConfig>(&raw) else {
        return Ok(false);
    };
    let proxy = format!("http://{}", config.listen);
    if product == "claude" {
        let path = crate::resolve_claude_config_paths()?.settings_path;
        let Ok(raw) = fs::read(path) else {
            return Ok(false);
        };
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw) else {
            return Ok(false);
        };
        return Ok(value["env"]["https_proxy"].as_str() == Some(&proxy)
            && value["env"]["NODE_EXTRA_CA_CERTS"].as_str() == Some(&config.ca_cert_path));
    }
    let Ok(raw) = fs::read_to_string(crate::codex_config_dir()?.join(".env")) else {
        return Ok(false);
    };
    // Match the exact managed block, not unrelated text/comments in the file.
    let expected = crate::merge_codex_ide_env("", &config.listen, &config.ca_cert_path);
    Ok(raw.contains(expected.trim()))
}

/// Let `uninstall` map this isolated environment to its product
/// directory later. Only initialization creates a missing environment.
pub(crate) fn record_product_dir(create: bool) -> Result<()> {
    let Some(scope) = active().filter(|scope| scope.isolated) else {
        return Ok(());
    };
    record_product_dir_in(scope, create)
}

/// [`record_product_dir`] for `scope`. A missing environment directory is
/// created owner-only (`private_file::create_state_dir`, every
/// distribution) right before its first file; an existing one is left as
/// it is.
fn record_product_dir_in(scope: &Scope, create: bool) -> Result<()> {
    let Some(product_dir) = &scope.product_dir else {
        return Ok(());
    };
    if !create && !scope.directory.is_dir() {
        return Ok(());
    }
    let path = scope.directory.join(PRODUCT_DIR_FILENAME);
    let text = product_dir
        .to_str()
        .context("product directory must be valid UTF-8")?;
    if fs::read_to_string(&path).ok().as_deref() == Some(text) {
        return Ok(());
    }
    crate::private_file::create_state_dir(&scope.directory)
        .with_context(|| format!("failed to create {}", scope.directory.display()))?;
    crate::write_bytes_atomic(&path, text.as_bytes(), 0o600)
        .with_context(|| format!("failed to record {}", path.display()))
}

/// Product directory recorded for the active isolated environment.
pub(crate) fn recorded_product_dir() -> Option<PathBuf> {
    let scope = active().filter(|scope| scope.isolated)?;
    let recorded = fs::read_to_string(scope.directory.join(PRODUCT_DIR_FILENAME)).ok()?;
    Some(PathBuf::from(recorded.trim())).filter(|path| path.is_dir())
}

pub(crate) fn active() -> Option<&'static Scope> {
    ACTIVE.get()
}
pub(crate) fn isolated() -> bool {
    active().is_some_and(|scope| scope.isolated)
}
/// See `Scope::managed`.
pub(crate) fn launched_by_manager() -> bool {
    active().is_some_and(|scope| scope.managed)
}
/// The selector that names `scope` from the user's shell: the instance
/// directory when it was pinned, the product of an isolated environment, or
/// `default` when a bare command would pick a product environment instead.
fn selector_hint(
    scope: &Scope,
    typed: Option<&(String, String)>,
    any_override: bool,
) -> Option<String> {
    if scope.managed {
        return Some(format!("--instance-dir {}", shell_quote(&scope.directory)));
    }
    if scope.isolated {
        let product = scope
            .directory
            .parent()
            .filter(|parent| *parent == scope.root.join("environments"))
            .and_then(|_| scope.directory.file_name()?.to_str())
            .and_then(environment_product);
        return Some(match product {
            Some(product) => format!("--environment {product}"),
            None => format!("--instance-dir {}", shell_quote(&scope.directory)),
        });
    }
    (any_override || typed.is_some()).then(|| "--environment default".to_string())
}

/// Background workers run with their instance as program home and without
/// the product variables; only the instance directory names them.
fn is_background_worker(command: &Command) -> bool {
    match command {
        #[cfg(target_os = "linux")]
        Command::RunLinuxBackgroundProxy => true,
        #[cfg(target_os = "windows")]
        Command::RunWindowsBackgroundProxy => true,
        _ => false,
    }
}

/// One argument for the user's shell (POSIX shells; PowerShell on Windows),
/// so `$`, quotes and spaces in a path cannot change the target.
fn shell_quote(path: &Path) -> String {
    shell_quote_for(&path.to_string_lossy(), cfg!(windows))
}

pub(crate) fn shell_quote_for(text: &str, powershell: bool) -> String {
    if powershell {
        // PowerShell ends a single-quoted string at any of these; doubling
        // one keeps it literally.
        let mut quoted = String::from("'");
        for c in text.chars() {
            if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
                quoted.push(c);
            }
            quoted.push(c);
        }
        quoted.push('\'');
        quoted
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
    }
}

/// ` <selector>` naming the active scope (empty when a bare command already
/// does), for hints written `{brand_binary}{selector} <command>`.
pub(crate) fn selector_suffix() -> String {
    active()
        .and_then(|scope| scope.selector.as_deref())
        .map_or_else(String::new, |selector| format!(" {selector}"))
}
/// [`selector_suffix`] for hints that name a service command (`start`,
/// `stop`, `restart`, `status`, `logs`): in a root that uses the single
/// service, ` --environment <id>` (a bare service command there acts on
/// the whole service); otherwise exactly [`selector_suffix`].
pub(crate) fn service_selector_suffix() -> String {
    match crate::service_ops::active_single_for_hint() {
        Some((_, env)) => format!(" --environment {env}"),
        None => selector_suffix(),
    }
}

/// Arguments that run `command_args` in one product environment.
pub(crate) fn each_environment_args(product: &str, command_args: &[&str]) -> Vec<String> {
    ["--environment", product]
        .iter()
        .chain(command_args)
        .map(|arg| arg.to_string())
        .collect()
}
#[cfg(target_os = "linux")]
pub(crate) fn service_name() -> String {
    format!(
        "{}{}.service",
        BRAND.service.systemd_unit_prefix,
        active().map_or_else(String::new, Scope::service_suffix)
    )
}
#[cfg(target_os = "macos")]
pub(crate) fn launchd_label() -> String {
    format!(
        "{}{}",
        BRAND.service.launchd_label,
        active().map_or_else(String::new, Scope::service_suffix)
    )
}

// Pin the already resolved directory: never re-infer from two inherited vars.
pub(crate) fn pin_start(command: &mut std::process::Command) -> Result<()> {
    command.arg("--instance-dir").arg(crate::app_config_dir()?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The record is written as before: nothing is created before the
    /// product directory is checked, an existing record is left untouched,
    /// nothing is created when not asked to. A missing environment
    /// directory is created 0700 (Unix) in every distribution (unit tests
    /// run without provider profiles); an existing one keeps its mode.
    #[test]
    fn product_dir_record_creates_only_missing_directories_private() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let scope = |name: &str, product: PathBuf| {
            let mut scope = Scope::new(root.clone(), root.join("environments").join(name));
            scope.product_dir = Some(product);
            scope
        };
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            let bad = PathBuf::from(std::ffi::OsStr::from_bytes(b"/p/\xff"));
            let scope = scope("bad", bad.clone());
            let error = record_product_dir_in(&scope, true).unwrap_err();
            assert!(error.to_string().contains("valid UTF-8"), "{error:#}");
            assert!(!scope.directory.exists());
        }
        let product = temp.path().join("product");
        let fresh = scope("fresh", product.clone());
        record_product_dir_in(&fresh, true).unwrap();
        let record = fresh.directory.join(PRODUCT_DIR_FILENAME);
        assert_eq!(
            fs::read_to_string(&record).unwrap(),
            product.to_str().unwrap()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            for path in [&root, &root.join("environments"), &fresh.directory] {
                assert_eq!(mode(path), 0o700, "{}", path.display());
            }
            // An existing environment directory keeps its permissions.
            let existing = scope("existing", product.clone());
            fs::create_dir(&existing.directory).unwrap();
            fs::set_permissions(&existing.directory, fs::Permissions::from_mode(0o755)).unwrap();
            record_product_dir_in(&existing, true).unwrap();
            assert_eq!(mode(&existing.directory), 0o755);
            assert!(existing.directory.join(PRODUCT_DIR_FILENAME).is_file());
        }
        // An existing record: nothing is written again.
        let modified = fs::metadata(&record).unwrap().modified().unwrap();
        record_product_dir_in(&fresh, false).unwrap();
        assert_eq!(fs::metadata(&record).unwrap().modified().unwrap(), modified);
        // Not created when not asked to.
        let absent = scope("absent", product.clone());
        record_product_dir_in(&absent, false).unwrap();
        assert!(!absent.directory.exists());
    }
    #[test]
    fn normalized_aliases_share_identity() {
        let temp = tempfile::tempdir().unwrap();
        fs::create_dir(temp.path().join("a")).unwrap();
        assert_eq!(
            normalize(&temp.path().join("a/../b")).unwrap(),
            normalize(&temp.path().join("b")).unwrap()
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(temp.path().join("a"), temp.path().join("alias")).unwrap();
            assert_eq!(
                normalize(&temp.path().join("alias/new")).unwrap(),
                normalize(&temp.path().join("a/new")).unwrap()
            );
        }
        assert!(normalize(&temp.path().join("a/file/child")).is_ok());
        fs::write(temp.path().join("a/file"), "x").unwrap();
        assert!(normalize(&temp.path().join("a/file/child")).is_err());
    }
    #[test]
    fn selector_hints_name_the_resolved_scope() {
        let root = PathBuf::from("/k");
        let codex = Scope::new(
            root.clone(),
            root.join("environments/codex-0123456789abcdef01234567"),
        );
        // Implicitly selected by CODEX_HOME: still named explicitly.
        assert_eq!(
            selector_hint(&codex, None, true).as_deref(),
            Some("--environment codex")
        );
        let default = Scope::new(root.clone(), root.clone());
        assert_eq!(selector_hint(&default, None, false), None);
        assert_eq!(
            selector_hint(&default, None, true).as_deref(),
            Some("--environment default")
        );
        // A legacy launcher route fell back from a product selector.
        let typed = ("--environment".to_string(), "claude".to_string());
        assert_eq!(
            selector_hint(&default, Some(&typed), false).as_deref(),
            Some("--environment default")
        );
        // A service manager or worker: only the instance directory names it,
        // even when it is the program home (root == directory).
        let pinned = ("--instance-dir".to_string(), "rel".to_string());
        let mut odd = Scope::new(
            PathBuf::from("/x/it's $HOME"),
            PathBuf::from("/x/it's $HOME"),
        );
        odd.managed = true;
        let quoted = selector_hint(&odd, Some(&pinned), true).unwrap();
        assert_eq!(selector_hint(&odd, None, false), Some(quoted.clone()));
        assert_eq!(
            quoted,
            format!("--instance-dir {}", shell_quote(&odd.directory))
        );
        assert_eq!(
            shell_quote_for("/x/it's $HOME", false),
            "'/x/it'\\''s $HOME'"
        );
        assert_eq!(
            shell_quote_for("C:\\Users\\O\u{2019}Brien's $x", true),
            "'C:\\Users\\O\u{2019}\u{2019}Brien''s $x'"
        );
        assert_eq!(command_example(&Command::Logs), " logs");
        assert_eq!(
            command_example(&Command::UpstreamProxy(Some("http://u:p@h:1".into()))),
            " upstream-proxy <proxy-url>"
        );
        for value in ["direct", " NONE "] {
            assert_eq!(
                command_example(&Command::UpstreamProxy(Some(value.into()))),
                " upstream-proxy direct"
            );
        }
        assert_eq!(
            command_example(&Command::UpstreamProxy(None)),
            " upstream-proxy"
        );
        assert_eq!(command_example(&Command::Status), " <command>");
    }
    #[test]
    fn default_and_projects_have_distinct_service_identities() {
        let root = PathBuf::from("/ktest");
        let default = Scope::new(root.clone(), root.clone());
        let a = Scope::new(root.clone(), root.join("environments/a"));
        let b = Scope::new(root.clone(), root.join("environments/b"));
        assert!(!default.isolated);
        assert!(default.service_suffix().is_empty());
        assert!(a.isolated && b.isolated);
        assert_ne!(a.service_suffix(), b.service_suffix());
        assert_eq!(
            a.service_suffix(),
            service_suffix_for(&root, &root.join("environments/a"))
        );
    }
    #[test]
    fn environment_names_round_trip_and_reject_foreign_directories() {
        let name = environment_name("codex", Path::new("/work/project/codex"));
        assert_eq!(environment_product(&name), Some("codex"));
        assert_eq!(
            environment_product("claude-0123456789abcdef01234567"),
            Some("claude")
        );
        for foreign in [
            "codex",
            "codex-0123",
            "codex-0123456789ABCDEF01234567",
            "other-0123456789abcdef01234567",
            "codex-0123456789abcdef012345678",
        ] {
            assert_eq!(environment_product(foreign), None, "{foreign}");
        }
    }
}

#[cfg(test)]
mod desktop_scope_tests {
    use super::*;
    #[test]
    fn desktop_and_doctor_select_their_product_environment() {
        use crate::desktop_product::DesktopProduct;
        for (product, expected) in [
            (DesktopProduct::Claude, "claude"),
            (DesktopProduct::Codex, "codex"),
        ] {
            assert_eq!(
                command_product(&Command::Desktop {
                    product,
                    args: vec![]
                }),
                Some(expected)
            );
        }
        assert_eq!(
            command_product(&Command::ClaudeDesktopDoctor),
            Some("claude")
        );
        assert_eq!(
            command_product(&Command::Doctor(DoctorTarget::Claude)),
            Some("claude")
        );
        assert_eq!(
            command_product(&Command::Doctor(DoctorTarget::Codex)),
            Some("codex")
        );
    }
}
