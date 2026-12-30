//! The environment a running proxy and a provider transaction serve,
//! passed explicitly along the proxy path, the provider store transaction
//! and the management page instead of being read from process-wide state
//! at each step.
//!
//! [`Source::Process`]: every method calls the function the code called
//! before, at the same point and with the same errors (the environment this
//! process resolved, its variables, its home). Nothing is resolved when a
//! context is built.
//!
//! [`Source::Registered`] (the single service): everything comes from one
//! verified [`EnvIdentity`] snapshot and the program root; no product
//! variable and no process scope is read, and a family the environment
//! does not serve is never read or written (no fallback to a default
//! directory).
use crate::app_config::AppConfig;
use crate::brand::BRAND;
use crate::claude_settings::ClaudeConfigPaths;
use crate::env_identity::{EnvIdentity, FamilyKey, ProductDir};
use crate::provider_store::StorePaths;
use anyhow::{Context, Result};
use std::env;
use std::path::PathBuf;
use std::sync::Arc;

/// One environment's directories and identity, as one value.
#[derive(Debug)]
pub(crate) struct EnvContext {
    source: Source,
    /// Tests: directories that replace the process's (the context reaches
    /// the code that reads them).
    #[cfg(test)]
    test: TestDirs,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct TestDirs {
    pub(crate) codex: Option<PathBuf>,
    pub(crate) desktop_account_root: Option<PathBuf>,
}

#[derive(Debug)]
enum Source {
    /// This process's environment: `environment_scope::active()` and the
    /// process variables, read when a method is called.
    Process,
    /// A registered environment of the single service.
    Registered(Box<Registered>),
}

#[derive(Debug)]
struct Registered {
    /// The program root (`initialization.lock`).
    root: PathBuf,
    identity: EnvIdentity,
}

/// Why a family's files are not read in a registered environment.
fn not_served(identity: &EnvIdentity, family: FamilyKey) -> anyhow::Error {
    match identity.product_dir(family) {
        ProductDir::Unusable(reason) => anyhow::anyhow!(
            "the {} directory of environment {} is not usable: {reason}",
            family.name(),
            identity.id
        ),
        _ => anyhow::anyhow!(
            "environment {} does not serve {}",
            identity.id,
            family.name()
        ),
    }
}

impl EnvContext {
    /// This process's environment.
    pub(crate) fn process() -> Arc<Self> {
        Arc::new(Self {
            source: Source::Process,
            #[cfg(test)]
            test: TestDirs::default(),
        })
    }

    /// The registered environment `identity` (verified by the caller) of
    /// the program root `root`.
    pub(crate) fn registered(root: PathBuf, identity: EnvIdentity) -> Arc<Self> {
        Arc::new(Self {
            source: Source::Registered(Box::new(Registered { root, identity })),
            #[cfg(test)]
            test: TestDirs::default(),
        })
    }

    /// The product directory of `family`, or why it is not read.
    fn product_dir(registered: &Registered, family: FamilyKey) -> Result<PathBuf> {
        match registered.identity.product_dir(family) {
            ProductDir::Dir(directory) => Ok(directory.clone()),
            _ => Err(not_served(&registered.identity, family)),
        }
    }

    /// Whether this environment does not serve Claude at all (a registered
    /// Codex environment, or a default environment without a Claude
    /// directory): the steps that need Claude settings are "not applicable"
    /// rather than failing. A Claude directory that exists but is not the
    /// user's alone is not: those steps fail (no "never enabled" proof).
    /// Never for this process's environment.
    pub(crate) fn claude_not_applicable(&self) -> bool {
        match &self.source {
            Source::Process => false,
            // Unusable is not "not applicable": the proof fails instead.
            Source::Registered(registered) => matches!(
                registered.identity.product_dir(FamilyKey::Claude),
                ProductDir::NotApplicable
            ),
        }
    }

    /// Tests: this process's environment with `test`'s directories.
    #[cfg(test)]
    pub(crate) fn with_test_dirs(test: TestDirs) -> Arc<Self> {
        Arc::new(Self {
            source: Source::Process,
            test,
        })
    }

    /// `config.json`, with the "run the setup command" hint when it cannot
    /// be read.
    pub(crate) fn read_app_config(&self) -> Result<AppConfig> {
        match &self.source {
            Source::Process => crate::read_app_config(),
            Source::Registered(registered) => {
                let path = registered.identity.dir.join(crate::CONFIG_FILENAME.get());
                crate::app_config::read_app_config_at_if_present(&path)?
                    .with_context(|| format!("{} is missing", path.display()))
            }
        }
    }

    /// The store paths of this environment's program directory.
    pub(crate) fn store_paths(&self) -> Result<StorePaths> {
        match &self.source {
            Source::Process => StorePaths::current(),
            Source::Registered(registered) => Ok(StorePaths::for_dir(&registered.identity.dir)),
        }
    }

    /// The program root and this environment's directory, as the process
    /// resolved them (`None` before resolution). The management page derives
    /// the environment's id (`default` or `<family>-<hash>`) from these.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    pub(crate) fn scope_dirs(&self) -> Option<(PathBuf, PathBuf)> {
        match &self.source {
            Source::Process => crate::environment_scope::active()
                .map(|scope| (scope.root.clone(), scope.directory.clone())),
            // A registered environment: its program root and directory.
            Source::Registered(registered) => {
                Some((registered.root.clone(), registered.identity.dir.clone()))
            }
        }
    }

    /// Whether this is an isolated (non-default) environment as the
    /// process resolved it.
    pub(crate) fn isolated(&self) -> bool {
        match &self.source {
            Source::Process => crate::environment_scope::isolated(),
            Source::Registered(registered) => {
                registered.identity.id != crate::env_identity::EnvId::Default
            }
        }
    }

    /// The Claude settings the provider store manages: an isolated
    /// environment's recorded directory only (an error when it is not
    /// available), else the usual locations.
    pub(crate) fn claude_paths(&self) -> Result<ClaudeConfigPaths> {
        match &self.source {
            Source::Process => crate::provider_store::claude_paths(),
            Source::Registered(registered) => {
                let directory = Self::product_dir(registered, FamilyKey::Claude)?;
                Ok(match registered.identity.id {
                    // The usual locations of the default directory (the
                    // state file beside it in the home).
                    crate::env_identity::EnvId::Default => ClaudeConfigPaths {
                        settings_path: directory.join("settings.json"),
                        state_path: registered.identity.home.join(".claude.json"),
                        credentials_path: directory.join(".credentials.json"),
                        config_dir: directory,
                    },
                    crate::env_identity::EnvId::Named { .. } => ClaudeConfigPaths {
                        settings_path: directory.join("settings.json"),
                        state_path: directory.join(".claude.json"),
                        credentials_path: directory.join(".credentials.json"),
                        config_dir: directory,
                    },
                })
            }
        }
    }

    /// The Claude settings the startup `no_proxy` migration rewrites: the
    /// recorded product directory, else the usual locations (unlike
    /// [`Self::claude_paths`], a missing record falls back).
    pub(crate) fn no_proxy_settings_path(&self) -> Result<PathBuf> {
        match &self.source {
            Source::Process => Ok(match crate::environment_scope::recorded_product_dir() {
                Some(directory) => directory.join("settings.json"),
                None => crate::resolve_claude_config_paths()?.settings_path,
            }),
            Source::Registered(_) => Ok(self.claude_paths()?.settings_path),
        }
    }

    /// The Codex directory the startup `respect_system_proxy` migration
    /// rewrites: the recorded product directory, else the Codex home.
    pub(crate) fn codex_migration_dir(&self) -> Result<PathBuf> {
        match &self.source {
            Source::Process => match crate::environment_scope::recorded_product_dir() {
                Some(directory) => Ok(directory),
                None => crate::codex_config_dir(),
            },
            Source::Registered(registered) => Self::product_dir(registered, FamilyKey::Codex),
        }
    }

    /// The Codex home (the saved Chat preference).
    pub(crate) fn codex_config_dir(&self) -> Result<PathBuf> {
        #[cfg(test)]
        if let Some(dir) = &self.test.codex {
            return Ok(dir.clone());
        }
        match &self.source {
            Source::Process => crate::codex_config_dir(),
            Source::Registered(registered) => Self::product_dir(registered, FamilyKey::Codex),
        }
    }

    /// Where the Gateway extension keeps its state; `None` when the
    /// program directory cannot be resolved.
    pub(crate) fn gateway_state_dir(&self) -> Option<PathBuf> {
        match &self.source {
            Source::Process => crate::app_config_dir().ok(),
            Source::Registered(registered) => Some(registered.identity.dir.clone()),
        }
    }

    /// AITP's agy files: the default environment's directory; `None` in
    /// an isolated environment (agy always uses the default one) or when
    /// the program directory cannot be resolved.
    pub(crate) fn agy_root(&self) -> Option<PathBuf> {
        match &self.source {
            Source::Process => (!crate::environment_scope::isolated())
                .then(crate::app_config_dir)
                .and_then(Result::ok),
            Source::Registered(registered) => (registered.identity.id
                == crate::env_identity::EnvId::Default)
                .then(|| registered.identity.dir.clone()),
        }
    }

    /// Grok transparent proxy files: the default environment's directory;
    /// `None` in an isolated Claude/Codex environment or when the program
    /// directory cannot be resolved.
    pub(crate) fn grok_root(&self) -> Option<PathBuf> {
        self.agy_root()
    }

    /// The Claude Desktop identity root (Linux only); an error when the
    /// program directory cannot be resolved there.
    pub(crate) fn desktop_config_root(&self) -> Result<Option<PathBuf>> {
        match &self.source {
            Source::Process => Ok(if cfg!(target_os = "linux") {
                Some(crate::app_config_dir()?)
            } else {
                None
            }),
            Source::Registered(registered) => {
                Ok(cfg!(target_os = "linux").then(|| registered.identity.dir.clone()))
            }
        }
    }

    /// The directory whose `desktop/account-id` names the Desktop account
    /// when the request carries none: the home variable as set, else
    /// `HOME` with the program directory name.
    pub(crate) fn desktop_account_root(&self) -> Option<PathBuf> {
        #[cfg(test)]
        if let Some(dir) = &self.test.desktop_account_root {
            return Some(dir.clone());
        }
        match &self.source {
            Source::Process => env::var_os(BRAND.env.home).map(PathBuf::from).or_else(|| {
                env::var_os("HOME").map(|home| PathBuf::from(home).join(BRAND.home_dir_name))
            }),
            // The environment's own directory (the service's home variable
            // names the root).
            Source::Registered(registered) => Some(registered.identity.dir.clone()),
        }
    }

    /// The initialization lock of this environment's root, waiting while
    /// another process initializes.
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
    pub(crate) fn lock_initialization(&self) -> Result<std::fs::File> {
        match &self.source {
            Source::Process => crate::lock_initialization(),
            Source::Registered(registered) => crate::lock_initialization_in(&registered.root),
        }
    }

    /// The initialization lock of this environment's root; `None` while
    /// another process initializes.
    pub(crate) fn try_lock_initialization(&self) -> Result<Option<std::fs::File>> {
        match &self.source {
            Source::Process => crate::try_lock_initialization(),
            Source::Registered(registered) => crate::try_lock_initialization_in(&registered.root),
        }
    }
}

/// Each `Process` method returns what the function it replaced returned,
/// with the same side effects, for the same variables and directories: a
/// child of this test binary resolves the environment the way the program
/// does (`environment_scope::initialize`), then reports either the
/// original expressions (as of the commit before the context existed) or
/// the context's methods, and the two reports must be equal.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider_store::{self as store, StoreCtx};
    use std::ffi::OsString;
    use std::fmt::Debug;
    use std::fs;
    use std::path::Path;

    const TEST: &str = "env_context::tests::process_methods_equal_the_functions_they_replace";
    const MODE: &str = "ENV_CONTEXT_TEST_MODE";
    const CASE: &str = "ENV_CONTEXT_TEST_CASE";
    const MARKER: &str = "env-context-report ";
    const LISTEN: &str = "127.0.0.1:40001";

    fn text<T: Debug>(result: Result<T>) -> String {
        match result {
            Ok(value) => format!("ok {value:?}"),
            Err(error) => format!("error {error:#}"),
        }
    }

    /// Everything under `root` (sorted, `/`-separated, with its kind).
    fn tree(root: &Path) -> Vec<String> {
        let mut entries = Vec::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            let Ok(read) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in read.flatten() {
                let path = entry.path();
                let relative = path.strip_prefix(root).unwrap().to_string_lossy();
                let kind = match fs::symlink_metadata(&path) {
                    Ok(meta) if meta.is_dir() => {
                        pending.push(path.clone());
                        "dir"
                    }
                    Ok(_) => "file",
                    Err(_) => "?",
                };
                entries.push(format!("{kind} {}", relative.replace('\\', "/")));
            }
        }
        entries.sort();
        entries
    }

    /// The report of one mode, in the order the proxy path reads them.
    fn report(original: bool) -> Vec<(&'static str, String)> {
        let mut lines = Vec::new();
        let mut line = |name, value| lines.push((name, value));
        if original {
            line(
                "read_app_config",
                text(crate::read_app_config().map(|c| c.listen)),
            );
            line("store_paths", text(StorePaths::current().map(|p| p.dir)));
            line("isolated", crate::environment_scope::isolated().to_string());
            line(
                "claude_paths",
                text(store::claude_paths().map(|p| p.settings_path)),
            );
            // claude_settings.rs (P3), lib.rs (P4) before the context.
            line(
                "no_proxy_settings_path",
                text((|| -> Result<PathBuf> {
                    Ok(match crate::environment_scope::recorded_product_dir() {
                        Some(directory) => directory.join("settings.json"),
                        None => crate::resolve_claude_config_paths()?.settings_path,
                    })
                })()),
            );
            line(
                "codex_migration_dir",
                text((|| -> Result<PathBuf> {
                    Ok(match crate::environment_scope::recorded_product_dir() {
                        Some(directory) => directory,
                        None => crate::codex_config_dir()?,
                    })
                })()),
            );
            line("codex_config_dir", text(crate::codex_config_dir()));
            // run_local_proxy's Config (P7).
            line(
                "gateway_state_dir",
                format!("{:?}", crate::app_config_dir().ok()),
            );
            line(
                "desktop_config_root",
                text((|| -> Result<Option<PathBuf>> {
                    Ok(if cfg!(target_os = "linux") {
                        Some(crate::app_config_dir()?)
                    } else {
                        None
                    })
                })()),
            );
            // local_proxy.rs desktop_account_id_fallback (P9).
            line(
                "desktop_account_root",
                format!(
                    "{:?}",
                    std::env::var_os(crate::BRAND.env.home)
                        .map(PathBuf::from)
                        .or_else(|| {
                            std::env::var_os("HOME")
                                .map(|home| PathBuf::from(home).join(crate::BRAND.home_dir_name))
                        })
                ),
            );
            // provider_store.rs identity_confirmed / settings_local_token.
            if let Ok(paths) = StorePaths::current() {
                line(
                    "identity_confirmed",
                    (crate::environment_scope::isolated()
                        || !paths
                            .dir
                            .join(crate::environment_scope::PRODUCT_DIR_FILENAME)
                            .exists())
                    .to_string(),
                );
                line(
                    "settings_local_token",
                    text(
                        store::claude_paths()
                            .and_then(|p| store::settings_has_local_token(&p.settings_path)),
                    ),
                );
            }
            line(
                "try_lock_initialization",
                text(crate::try_lock_initialization().map(|lock| lock.is_some())),
            );
        } else {
            // Only this side builds a context: the original side runs no
            // code of this module.
            let env = EnvContext::process();
            line(
                "read_app_config",
                text(env.read_app_config().map(|c| c.listen)),
            );
            line("store_paths", text(env.store_paths().map(|p| p.dir)));
            line("isolated", env.isolated().to_string());
            line(
                "claude_paths",
                text(env.claude_paths().map(|p| p.settings_path)),
            );
            line("no_proxy_settings_path", text(env.no_proxy_settings_path()));
            line("codex_migration_dir", text(env.codex_migration_dir()));
            line("codex_config_dir", text(env.codex_config_dir()));
            line(
                "gateway_state_dir",
                format!("{:?}", env.gateway_state_dir()),
            );
            line("desktop_config_root", text(env.desktop_config_root()));
            line(
                "desktop_account_root",
                format!("{:?}", env.desktop_account_root()),
            );
            if let Ok(paths) = StoreCtx::new(Arc::clone(&env)) {
                line(
                    "identity_confirmed",
                    store::identity_confirmed(&paths).to_string(),
                );
                line(
                    "settings_local_token",
                    text(store::settings_local_token(&paths)),
                );
            }
            line(
                "try_lock_initialization",
                text(env.try_lock_initialization().map(|lock| lock.is_some())),
            );
        }
        lines
    }

    /// The child: resolve as the program does, then report.
    fn child(mode: &str, case: &str) {
        let (command, selector) = match case {
            "legacy-route" => (crate::Command::Claude(Vec::new()), None),
            "instance-dir" => (
                crate::Command::RunProxy { verbose: false },
                Some((
                    "--instance-dir".to_string(),
                    std::env::var("ENV_CONTEXT_TEST_INSTANCE").unwrap(),
                )),
            ),
            _ => (crate::Command::RunProxy { verbose: false }, None),
        };
        let resolved = crate::environment_scope::initialize(&command, selector)
            .map(|resolution| format!("{resolution:?}"));
        // A line of its own (the harness may have started one).
        println!();
        println!("{MARKER}initialize {}", text(resolved));
        for (name, value) in report(mode == "original") {
            println!("{MARKER}{name} {value}");
        }
        for entry in tree(&std::env::current_dir().unwrap()) {
            println!("{MARKER}tree {entry}");
        }
    }

    fn write(path: &Path, bytes: &[u8]) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn config(ca: &Path) -> Vec<u8> {
        let mut config: AppConfig = serde_json::from_value(serde_json::json!({
            "version": crate::CONFIG_VERSION.get(),
            "base_url": "https://a.example",
            "api_key": "sk-test-0001",
            "listen": LISTEN,
            "ca_cert_path": ca.to_string_lossy(),
        }))
        .unwrap();
        config.ca_key_path = String::new();
        store::config_bytes(&config).unwrap()
    }

    /// Lays out `case` under `root`; the variables to set, the working
    /// directory, and the variables to remove.
    fn fixture(root: &Path, case: &str) -> Vec<(&'static str, OsString)> {
        let home = root.join("home");
        let app = home.join(".ktest");
        let claude = root.join("claude-proj");
        let codex = root.join("codex-proj");
        let ca = app.join("ktest-ca.crt");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&claude).unwrap();
        fs::create_dir_all(&codex).unwrap();
        // Paths as the program normalizes them (the environment name is a
        // digest of the normalized product directory).
        let normalized = |path: &Path| crate::environment_scope::normalize(path).unwrap();
        let environment =
            |product, directory: &Path| {
                normalized(&app).join("environments").join(
                    crate::environment_scope::environment_name(product, &normalized(directory)),
                )
            };
        let claude_env = environment("claude", &claude);
        let mut vars = vec![("HOME", home.clone().into_os_string())];
        write(&app.join("config.json"), &config(&ca));
        write(
            &home.join(".claude/settings.json"),
            br#"{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"sk-test-home"}}"#,
        );
        write(
            &claude.join("settings.json"),
            br#"{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"sk-test-proj"}}"#,
        );
        let record = |directory: &Path, value: &[u8]| {
            write(
                &directory.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
                value,
            )
        };
        match case {
            "default" => {}
            "isolated" | "isolated-missing-record" | "isolated-corrupt-record" => {
                vars.push(("CLAUDE_CONFIG_DIR", claude.clone().into_os_string()));
                write(&claude_env.join("config.json"), &config(&ca));
                match case {
                    "isolated" => record(
                        &claude_env,
                        normalized(&claude).to_str().unwrap().as_bytes(),
                    ),
                    "isolated-corrupt-record" => record(&claude_env, b"\n  not a directory \n"),
                    _ => {}
                }
            }
            "codex-isolated" => {
                vars.push(("CODEX_HOME", codex.clone().into_os_string()));
                let codex_env = environment("codex", &codex);
                write(&codex_env.join("config.json"), &config(&ca));
                record(&codex_env, normalized(&codex).to_str().unwrap().as_bytes());
            }
            "legacy-route" => {
                // An isolated product directory without its own config: the
                // launcher keeps the shared route its settings name.
                vars.push(("CLAUDE_CONFIG_DIR", claude.clone().into_os_string()));
                let settings = serde_json::json!({"env": {
                    "https_proxy": format!("http://{LISTEN}"),
                    "NODE_EXTRA_CA_CERTS": ca.to_string_lossy(),
                }});
                write(
                    &claude.join("settings.json"),
                    &serde_json::to_vec(&settings).unwrap(),
                );
            }
            "instance-dir" => {
                write(&claude_env.join("config.json"), &config(&ca));
                record(
                    &claude_env,
                    normalized(&claude).to_str().unwrap().as_bytes(),
                );
                vars.push(("ENV_CONTEXT_TEST_INSTANCE", claude_env.into_os_string()));
            }
            "service" => {
                // A background service of an isolated environment: its
                // directory is the program home, no product variable.
                write(&claude_env.join("config.json"), &config(&ca));
                record(
                    &claude_env,
                    normalized(&claude).to_str().unwrap().as_bytes(),
                );
                vars.push(("KTEST_HOME", claude_env.into_os_string()));
            }
            "unreadable" => {
                // config.json and the Claude settings cannot be read.
                fs::remove_file(app.join("config.json")).unwrap();
                fs::create_dir_all(app.join("config.json")).unwrap();
                fs::remove_file(home.join(".claude/settings.json")).unwrap();
                fs::create_dir_all(home.join(".claude/settings.json")).unwrap();
            }
            "permission-denied" => {
                // An isolated environment whose config.json and Claude
                // settings this user may not read (root still may).
                vars.push(("CLAUDE_CONFIG_DIR", claude.clone().into_os_string()));
                write(&claude_env.join("config.json"), &config(&ca));
                record(
                    &claude_env,
                    normalized(&claude).to_str().unwrap().as_bytes(),
                );
                #[cfg(unix)]
                for path in [claude.join("settings.json"), claude_env.join("config.json")] {
                    use std::os::unix::fs::PermissionsExt;
                    fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
                }
            }
            "empty-variable" => {
                vars.push(("CLAUDE_CONFIG_DIR", OsString::new()));
                vars.push(("KTEST_HOME", OsString::from("  ")));
            }
            "relative" => {
                // Relative to the working directory (the root).
                vars.push(("KTEST_HOME", OsString::from("home/.ktest")));
                vars.push(("CODEX_HOME", OsString::from("codex-proj")));
            }
            "no-home" => {
                vars.clear();
            }
            other => panic!("unknown case {other}"),
        }
        vars
    }

    fn run(case: &str, mode: &str) -> Vec<String> {
        let root = tempfile::tempdir().unwrap();
        let vars = fixture(root.path(), case);
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        command
            .args([TEST, "--exact", "--nocapture", "--test-threads", "1"])
            .env_clear()
            .current_dir(root.path())
            .env(MODE, mode)
            .env(CASE, case);
        for name in ["PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        for (name, value) in &vars {
            command.env(name, value);
            if *name == "HOME" {
                command.env("USERPROFILE", value);
            }
        }
        let output = command.output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{case} {mode}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        // The root and the environment names (digests of paths under it)
        // differ between runs.
        let mut spellings = Vec::new();
        for product in ["claude", "codex"] {
            let directory =
                crate::environment_scope::normalize(&root.path().join(format!("{product}-proj")))
                    .unwrap();
            spellings.push((
                crate::environment_scope::environment_name(product, &directory),
                format!("{product}-<digest>"),
            ));
        }
        // The root as resolved (Windows: without the verbatim prefix; a
        // long name where the temporary directory has a short one) and as
        // given; each also as `Debug` writes it (Windows: doubled `\`).
        let mut roots = Vec::new();
        if let Ok(canonical) = fs::canonicalize(root.path()) {
            let canonical = canonical.to_string_lossy().into_owned();
            if let Some(plain) = canonical.strip_prefix(r"\\?\") {
                roots.push(plain.to_string());
            }
            roots.push(canonical);
        }
        roots.push(root.path().to_string_lossy().into_owned());
        for spelling in roots {
            if spelling.contains('\\') {
                spellings.push((spelling.replace('\\', r"\\"), "<T>".to_string()));
            }
            spellings.push((spelling, "<T>".to_string()));
        }
        let lines: Vec<String> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix(MARKER))
            .map(|line| {
                spellings.iter().fold(line.to_string(), |line, (from, to)| {
                    line.replace(from.as_str(), to)
                })
            })
            .collect();
        assert!(!lines.is_empty(), "{case} {mode}: no report\n{stdout}");
        #[cfg(unix)]
        {
            // Let the temporary directory go.
            use std::os::unix::fs::PermissionsExt;
            for path in tree(root.path()) {
                if let Some(file) = path.strip_prefix("file ") {
                    let _ = fs::set_permissions(
                        root.path().join(file),
                        fs::Permissions::from_mode(0o600),
                    );
                }
            }
        }
        lines
    }

    #[test]
    fn process_methods_equal_the_functions_they_replace() {
        if let (Ok(mode), Ok(case)) = (std::env::var(MODE), std::env::var(CASE)) {
            child(&mode, &case);
            return;
        }
        let mut reports = std::collections::HashMap::new();
        for case in [
            "default",
            "isolated",
            "isolated-missing-record",
            "isolated-corrupt-record",
            "codex-isolated",
            "legacy-route",
            "instance-dir",
            "service",
            "unreadable",
            "permission-denied",
            "empty-variable",
            "relative",
            "no-home",
        ] {
            let original = run(case, "original");
            let context = run(case, "context");
            assert_eq!(original, context, "{case}");
            reports.insert(case, original);
        }
        // The cases reach the states they are named for.
        let has = |case: &str, line: &str| {
            assert!(
                reports[case].iter().any(|l| l == line),
                "{case} lacks {line:?}: {:#?}",
                reports[case]
            )
        };
        has("default", "isolated false");
        has("default", "identity_confirmed true");
        has("isolated", "isolated true");
        has("codex-isolated", "isolated true");
        has("instance-dir", "isolated true");
        has("legacy-route", "isolated false");
        has("service", "isolated false");
        has("service", "identity_confirmed false");
        has(
            "isolated-missing-record",
            "claude_paths error this environment's Claude directory is not available",
        );
        has(
            "isolated-corrupt-record",
            "claude_paths error this environment's Claude directory is not available",
        );
        has("relative", "isolated true");
        for case in ["empty-variable", "no-home"] {
            assert!(
                reports[case][0].starts_with("initialize error "),
                "{case}: {:#?}",
                reports[case]
            );
        }
        assert!(
            reports["unreadable"]
                .iter()
                .any(|l| l.starts_with("read_app_config error ")),
            "{:#?}",
            reports["unreadable"]
        );
    }
}

/// A registered environment reads only its own files: the same files
/// placed in the default locations (sentinels) are never read, a family it
/// does not serve is never read or written, and nothing comes from the
/// process (its variables, its scope).
#[cfg(test)]
mod registered_tests {
    use super::*;
    use crate::env_identity::{EnvId, EnvIdentity, Verified};
    use crate::provider_store::{self as store, StoreCtx};
    use std::fs;
    use std::path::Path;

    struct Layout {
        _temporary: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
    }

    fn private_dir(path: &Path) {
        fs::create_dir_all(path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn settings_with_local_token(directory: &Path) {
        private_dir(directory);
        let token = store::new_local_secret();
        fs::write(
            directory.join("settings.json"),
            serde_json::to_vec(&serde_json::json!({"env": {
                "CLAUDE_CODE_OAUTH_TOKEN": token.expose(),
            }}))
            .unwrap(),
        )
        .unwrap();
    }

    /// A root and a home whose default directories hold sentinels: a
    /// Claude settings file with a local secret, a Codex Chat preference,
    /// a Desktop account in the root.
    fn layout() -> Layout {
        let temporary = tempfile::tempdir().unwrap();
        let base = crate::environment_scope::normalize(temporary.path()).unwrap();
        let root = base.join("root");
        let home = base.join("home");
        private_dir(&root);
        private_dir(&home);
        settings_with_local_token(&home.join(".claude"));
        private_dir(&home.join(".codex"));
        fs::write(home.join(".codex/.codex-global-state.json"), b"sentinel").unwrap();
        private_dir(&root.join("desktop"));
        fs::write(root.join("desktop/account-id"), b"root-account").unwrap();
        fs::write(root.join(crate::CONFIG_FILENAME.get()), b"{}").unwrap();
        Layout {
            _temporary: temporary,
            root,
            home,
        }
    }

    /// A recorded `family` environment with its product directory.
    fn named(layout: &Layout, family: &str) -> (Arc<EnvContext>, PathBuf, PathBuf) {
        let product = layout
            .root
            .parent()
            .unwrap()
            .join(format!("{family}-product"));
        private_dir(&product);
        let id = EnvId::parse(&crate::environment_scope::environment_name(
            family, &product,
        ))
        .unwrap();
        let dir = id.dir(&layout.root);
        private_dir(&dir);
        crate::private_file::write(
            &dir.join(crate::environment_scope::PRODUCT_DIR_FILENAME),
            product.to_str().unwrap().as_bytes(),
        )
        .unwrap();
        private_dir(&dir.join("desktop"));
        fs::write(dir.join("desktop/account-id"), b"environment-account").unwrap();
        let identity = EnvIdentity::verify(&layout.root, &layout.home, id);
        assert_eq!(identity.verified, Verified::Confirmed);
        (
            EnvContext::registered(layout.root.clone(), identity),
            dir,
            product,
        )
    }

    #[test]
    fn a_codex_environment_never_reads_claude_or_the_default_codex_directory() {
        let layout = layout();
        let (env, dir, product) = named(&layout, "codex");
        assert!(env.isolated());
        assert_eq!(env.codex_config_dir().unwrap(), product);
        assert_eq!(env.codex_migration_dir().unwrap(), product);
        assert_eq!(env.store_paths().unwrap().dir, dir);
        assert_eq!(env.gateway_state_dir(), Some(dir.clone()));
        // P9: the environment's own Desktop account, not the root's.
        assert_eq!(env.desktop_account_root(), Some(dir.clone()));
        // Claude is not served: errors, never the default directory.
        assert!(env.claude_not_applicable());
        assert!(env.claude_paths().is_err());
        assert!(env.no_proxy_settings_path().is_err());
        // The store's Claude steps are "not applicable": the sentinel's
        // local secret in ~/.claude proves nothing here.
        let paths = StoreCtx::new(Arc::clone(&env)).unwrap();
        assert!(matches!(store::settings_local_token(&paths), Ok(false)));
        assert!(store::never_enabled(&paths));
        // Its config is its own (the root's is never read instead).
        let Err(error) = env.read_app_config() else {
            panic!("a config was read");
        };
        let error = format!("{error:#}");
        assert!(
            error.contains(&dir.join(crate::CONFIG_FILENAME.get()).display().to_string()),
            "{error}"
        );
    }

    #[test]
    fn a_claude_environment_reads_its_own_settings_and_no_codex_directory() {
        let layout = layout();
        let (env, dir, product) = named(&layout, "claude");
        let claude = env.claude_paths().unwrap();
        assert_eq!(claude.settings_path, product.join("settings.json"));
        assert_eq!(claude.state_path, product.join(".claude.json"));
        assert_eq!(
            env.no_proxy_settings_path().unwrap(),
            product.join("settings.json")
        );
        assert!(!env.claude_not_applicable());
        assert!(env.codex_config_dir().is_err());
        assert!(env.codex_migration_dir().is_err());
        assert_eq!(env.desktop_account_root(), Some(dir));
        // No settings of its own yet: no local secret, whatever the
        // default directory holds.
        let paths = StoreCtx::new(Arc::clone(&env)).unwrap();
        assert!(matches!(store::settings_local_token(&paths), Ok(false)));
        settings_with_local_token(&product);
        assert!(matches!(store::settings_local_token(&paths), Ok(true)));
    }

    #[test]
    fn the_default_environment_reads_the_default_directories_of_its_home() {
        let layout = layout();
        let identity = EnvIdentity::verify(&layout.root, &layout.home, EnvId::Default);
        assert_eq!(identity.verified, Verified::Confirmed);
        let env = EnvContext::registered(layout.root.clone(), identity);
        assert!(!env.isolated());
        let claude = env.claude_paths().unwrap();
        assert_eq!(
            claude.settings_path,
            layout.home.join(".claude/settings.json")
        );
        assert_eq!(claude.state_path, layout.home.join(".claude.json"));
        assert_eq!(env.codex_config_dir().unwrap(), layout.home.join(".codex"));
        assert_eq!(env.desktop_account_root(), Some(layout.root.clone()));
        // The root's initialization lock, exclusive.
        let held = env.try_lock_initialization().unwrap();
        assert!(held.is_some());
        assert!(env.try_lock_initialization().unwrap().is_none());
        drop(held);
        assert!(layout.root.join("initialization.lock").is_file());
        // Without ~/.claude, Claude is not applicable (not an error).
        fs::remove_dir_all(layout.home.join(".claude")).unwrap();
        let identity = EnvIdentity::verify(&layout.root, &layout.home, EnvId::Default);
        let env = EnvContext::registered(layout.root.clone(), identity);
        assert!(env.claude_not_applicable());
        assert!(env.claude_paths().is_err());
    }

    /// A Claude directory others may write is not "not applicable": the
    /// settings proofs fail, so nothing counts as never enabled.
    #[cfg(unix)]
    #[test]
    fn an_unusable_claude_directory_fails_the_proofs() {
        use std::os::unix::fs::PermissionsExt;
        let layout = layout();
        fs::set_permissions(
            layout.home.join(".claude"),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let identity = EnvIdentity::verify(&layout.root, &layout.home, EnvId::Default);
        assert_eq!(identity.verified, Verified::Confirmed);
        let env = EnvContext::registered(layout.root.clone(), identity);
        assert!(!env.claude_not_applicable());
        assert!(env.claude_paths().is_err());
        let paths = StoreCtx::new(Arc::clone(&env)).unwrap();
        assert!(store::settings_local_token(&paths).is_err());
        assert!(!store::never_enabled(&paths));
    }
}
