//! Provider profiles on the command line: `provider list/add/rm`,
//! `profile list/use`, the `init` hook (one-click slot dedupe), the locked
//! `config.json` writers, the proxy startup (recovery, migration, import,
//! settings migration), the launcher secret and the doctor lines.
//!
//! B1: a switch is applied by restarting the managed proxy; the proxy
//! builds its routes once at startup.

use super::*;
use crate::provider_profiles::{ActiveRoutes, ProfileRuntime, StoreStatus, bin};
use crate::provider_store::{
    self as store, AuthStyle, EgressSetting, Loaded, OFFICIAL_BASE_URL, Op, Secret, SettingsStep,
    Source, Store, StorePaths, Template,
};

const PROFILE_USAGE_TAIL: &str = "\
Provider profiles (Claude Code):
  {bin} provider list [--json]                                     # list saved providers (keys are never shown)
  {bin} provider add [--template official|custom] [--name <name>] [--base-url <url>]
                     (--api-key <key> | --api-key-stdin) [--auth bearer|x-api-key]
                     [--egress inherit|system|direct|http://host:port] [--use]
  {bin} provider rm <id|name>                                      # remove a provider that is not in use
  {bin} profile list [--json]                                      # list profiles; * marks the active one
  {bin} profile use <id|name>                                      # switch Claude Code to a profile";

/// The usage tail printed after the unchanged usage text.
pub(crate) fn usage_tail() -> String {
    PROFILE_USAGE_TAIL.replace("{bin}", bin())
}

#[derive(Debug)]
pub(crate) enum ProfileCommand {
    ProviderList { json: bool },
    ProviderAdd(AddArgs),
    ProviderRm(String),
    ProfileList { json: bool },
    ProfileUse(String),
}

#[derive(Debug, Default)]
pub(crate) struct AddArgs {
    template: Option<String>,
    name: Option<String>,
    base_url: Option<String>,
    api_key: Option<Secret>,
    api_key_stdin: bool,
    auth: Option<String>,
    egress: Option<String>,
    activate: bool,
}

/// Parses `provider …` / `profile …` (`group` is the first word).
pub(crate) fn parse(group: &str, args: &[String]) -> Result<ProfileCommand> {
    let usage = || format!("{}\n\n{}", "usage:", usage_tail());
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let json = |rest: &[&str]| -> Result<bool> {
        match rest {
            [] => Ok(false),
            ["--json"] => Ok(true),
            _ => bail!(
                "Unexpected argument for `{} {group} list`\n{}",
                bin(),
                usage()
            ),
        }
    };
    match (group, words.as_slice()) {
        ("provider", ["list", rest @ ..]) => Ok(ProfileCommand::ProviderList { json: json(rest)? }),
        ("profile", ["list", rest @ ..]) => Ok(ProfileCommand::ProfileList { json: json(rest)? }),
        ("provider", ["rm", reference]) => Ok(ProfileCommand::ProviderRm(reference.to_string())),
        ("profile", ["use", reference]) => Ok(ProfileCommand::ProfileUse(reference.to_string())),
        ("provider", ["add", rest @ ..]) => {
            let mut parsed = AddArgs::default();
            let mut words = rest.iter();
            while let Some(word) = words.next() {
                let mut value = |name: &str| -> Result<String> {
                    words
                        .next()
                        .map(|value| value.to_string())
                        .with_context(|| format!("Missing value for {name}"))
                };
                match *word {
                    "--template" => parsed.template = Some(value("--template")?),
                    "--name" => parsed.name = Some(value("--name")?),
                    "--base-url" => parsed.base_url = Some(value("--base-url")?),
                    "--api-key" => parsed.api_key = Some(Secret::new(value("--api-key")?)),
                    "--api-key-stdin" => parsed.api_key_stdin = true,
                    "--auth" => parsed.auth = Some(value("--auth")?),
                    "--egress" => parsed.egress = Some(value("--egress")?),
                    "--use" => parsed.activate = true,
                    // Only the option's name: `--api-key=<key>` must not
                    // echo the key.
                    other => bail!(
                        "Unknown option for `{} provider add`: {}\n{}",
                        bin(),
                        other.split('=').next().unwrap_or_default(),
                        usage()
                    ),
                }
            }
            Ok(ProfileCommand::ProviderAdd(parsed))
        }
        _ => bail!("Unknown `{} {group}` command\n{}", bin(), usage()),
    }
}

/// Prints `message`, flushes, and exits with `code` (2 validation, 3 not
/// applied).
fn exit_with(code: i32, message: &str) -> ! {
    if code == 3 {
        println!("{message}");
    } else {
        eprintln!("{message}");
    }
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

fn listen_of(config: Option<&AppConfig>) -> Option<SocketAddr> {
    config.and_then(|config| config.listen.parse().ok())
}

fn load_failure(loaded: &Loaded) -> Option<String> {
    let bin = bin();
    match loaded {
        Loaded::Unreadable(reason) => Some(format!(
            "providers.json is unreadable ({reason}); fix its owner or permissions, then rerun"
        )),
        Loaded::FutureSchema(_) => Some(format!(
            "providers.json was written by a newer {bin}; update {bin}"
        )),
        Loaded::Corrupt(reason) => Some(format!(
            "providers.json is corrupt ({reason}); rerun `{bin} init …`"
        )),
        _ => None,
    }
}

// ------------------------------------------------------------------ Locked writers

/// Both locks held, recovery done, the store migrated if it can be and the
/// import check run.
struct Writer {
    paths: StorePaths,
    _providers_lock: fs::File,
    config: AppConfig,
    store: Box<Store>,
    digest: String,
}

impl Writer {
    /// The caller holds the initialization lock.
    fn open() -> Result<Self> {
        let bin = bin();
        let paths = StorePaths::current()?;
        let providers_lock = store::lock_providers(&paths)?;
        let prepared = store::prepare(&paths, store::Preparer::Writer)?;
        for notice in &prepared.notices {
            println!("{notice}");
        }
        report_settings_error(prepared.settings_error.as_deref());
        refuse_while_pending(&paths, &prepared);
        let Some(config) = prepared.config else {
            bail!("run `{bin} init` first");
        };
        if let Some(message) = load_failure(&prepared.loaded) {
            bail!(message);
        }
        let (store, digest) = match prepared.loaded {
            Loaded::Ok(store, digest) => (store, digest),
            // Never enabled here (a Codex-only setup): start empty; the
            // first Claude provider issues the local secret.
            _ if store::never_enabled(&paths) => {
                let mut empty = Store::new_empty();
                empty.revision = 0;
                (Box::new(empty), String::new())
            }
            _ => bail!(
                "providers.json is missing but provider profiles were enabled here; rerun `{bin} init …`"
            ),
        };
        Ok(Self {
            paths,
            _providers_lock: providers_lock,
            config,
            store,
            digest,
        })
    }

    fn listen(&self) -> Option<SocketAddr> {
        self.config.listen.parse().ok()
    }

    /// Commits `next`; config.json's Claude route follows the projection.
    fn commit(&self, op: Op, next: Store) -> Result<store::CommitOutcome> {
        let mut target = self.config.clone();
        target.providers.claude = next.projection();
        let config_target = (target != self.config).then_some(&target);
        // The first Claude provider of a Codex-only setup also points Claude
        // Code at the proxy with the new secret, as init would.
        // Only when the new provider is also selected (`--use`): adding an
        // entry never takes over another Claude Code configuration.
        // The first activation of a Claude profile by `provider add --use`
        // (no profile was active before, whether or not an earlier add
        // already issued the secret).
        let first = op == Op::ProviderAdd
            && self.store.active.claude.is_none()
            && next.active.claude.is_some();
        let current = (!self.digest.is_empty()).then_some((&*self.store, self.digest.as_str()));
        let outcome = store::commit(
            &self.paths,
            current,
            op,
            next,
            config_target,
            if first {
                SettingsStep::WriteLocalSecret
            } else {
                SettingsStep::None
            },
            self.listen(),
        )
        .map_err(|error| {
            if error.to_string().contains("refusing to save an invalid") {
                exit_with(2, &format!("{error:#}"));
            }
            error
        })?;
        for warning in &outcome.warnings {
            println!("warning: {warning}");
        }
        report_settings_error(outcome.settings_error.as_deref());
        Ok(outcome)
    }
}

/// A writer never takes over the journal of an operation recovery could not
/// finish, and never writes while a reconcile is pending (exit 3).
fn refuse_while_pending(paths: &StorePaths, prepared: &store::Prepared) {
    let bin = bin();
    if paths.journal.exists() {
        exit_with(3, &pending_journal_message(paths));
    }
    if prepared.recovery.refuse_writes {
        exit_with(
            3,
            &format!("the provider store and config.json disagree; run `{bin} init …` first"),
        );
    }
}

/// What to do about a journal that recovery cannot finish here: the
/// settings file it writes, and the way out when that file is gone for good.
fn pending_journal_message(paths: &StorePaths) -> String {
    let bin = bin();
    let journal = paths.journal.display();
    let target = store::pending_settings_path(paths)
        .map(|path| format!("; it writes the Claude Code settings at {path}"))
        .unwrap_or_default();
    format!(
        "an interrupted operation is still pending ({journal}){target}. Make that path available again and rerun this command; if it is no longer needed, delete {journal} and run `{bin} init …` again"
    )
}

fn report_settings_error(error: Option<&str>) {
    if let Some(error) = error {
        println!(
            "saved, but Claude Code settings were not updated ({error}); rerun `{} init …`",
            bin()
        );
    }
}

/// `config.json` writers that do not change the store (`init-codex`,
/// `upstream-proxy`): the providers lock, recovery and the journal.
pub(crate) struct ConfigWriter {
    paths: StorePaths,
    _providers_lock: fs::File,
    op: Op,
}

impl ConfigWriter {
    /// `None` with profiles off. The caller holds the initialization lock.
    pub(crate) fn open(op: Op) -> Result<Option<Self>> {
        if !provider_profiles::enabled() {
            return Ok(None);
        }
        let paths = StorePaths::current()?;
        let providers_lock = store::lock_providers(&paths)?;
        let prepared = store::prepare(&paths, store::Preparer::Writer)?;
        for notice in &prepared.notices {
            println!("{notice}");
        }
        report_settings_error(prepared.settings_error.as_deref());
        refuse_while_pending(&paths, &prepared);
        Ok(Some(Self {
            paths,
            _providers_lock: providers_lock,
            op,
        }))
    }

    pub(crate) fn write(&self, path: &Path, config: &AppConfig) -> Result<()> {
        if path != self.paths.config {
            return write_app_config_at(path, config);
        }
        let listen = config.listen.parse().ok();
        let loaded = store::load(&self.paths.store, listen);
        // config.json's Claude route stays the store's projection (unless a
        // reconcile is pending, which only init resolves).
        let mut config = config.clone();
        if let Some((store, _)) = loaded.store()
            && store.local_secret.is_some()
            && !self.paths.dir.join(store::RECONCILE_FILE).exists()
        {
            config.providers.claude = store.projection();
        }
        store::write_config_journaled(&self.paths, loaded.store(), self.op, &config)
    }

    pub(crate) fn backup(&self, path: &Path, timestamp: &str) -> Result<()> {
        private_file::backup(path, timestamp)
    }
}

// ------------------------------------------------------------------ init

/// The profiles part of `init`: opened right after the initialization lock.
pub(crate) struct InitSession {
    paths: StorePaths,
    _providers_lock: fs::File,
    current: Option<(Box<Store>, String)>,
    next: Store,
    profile_name: String,
    /// No local secret existed before this init (judged before migration).
    first_secret: bool,
}

impl InitSession {
    /// This init publishes a local secret for the first time: a proxy
    /// started before it (or an older program) may still forward the
    /// settings token unchanged.
    pub(crate) fn first_secret(&self) -> bool {
        self.first_secret
    }
}

pub(crate) struct InitCommitted {
    name: String,
    revision: u64,
}

impl InitSession {
    pub(crate) fn open(base_url: &str, api_key: &str) -> Result<Self> {
        let bin = bin();
        let paths = StorePaths::current()?;
        let providers_lock = store::lock_providers(&paths)?;
        let first_secret = !matches!(
            store::load(&paths.store, None),
            Loaded::Ok(store, _) if store.local_secret.is_some()
        );
        let prepared = store::prepare(&paths, store::Preparer::Init)?;
        for notice in &prepared.notices {
            println!("{notice}");
        }
        // init repairs a pending reconcile, never an unfinished journal.
        if paths.journal.exists() {
            exit_with(3, &pending_journal_message(&paths));
        }
        let migrated = prepared.migrated;
        let mut loaded = prepared.loaded;
        match &loaded {
            Loaded::Unreadable(_) | Loaded::FutureSchema(_) => {
                bail!(load_failure(&loaded).unwrap_or_default());
            }
            Loaded::Corrupt(reason) => {
                let quarantined = store::quarantine_store(&paths)?;
                println!(
                    "providers.json was corrupt ({reason}); saved as {} and rebuilt",
                    quarantined.display()
                );
                loaded = Loaded::Missing;
            }
            Loaded::Missing | Loaded::Ok(..) => {}
        }
        let current = match loaded {
            Loaded::Ok(store, digest) => Some((store, digest)),
            Loaded::Missing => None,
            other => bail!(load_failure(&other).unwrap_or_default()),
        };
        let mut next = current
            .as_ref()
            .map(|(store, _)| (**store).clone())
            .or(migrated)
            .unwrap_or_else(Store::new_empty);
        if next
            .local_secret
            .as_ref()
            .is_some_and(|secret| secret.expose() == api_key)
        {
            exit_with(
                2,
                &format!("that is {bin}'s local secret (from Claude settings), not a provider key"),
            );
        }
        next.ensure_local_secret();
        let slot = next
            .providers
            .iter()
            .find(|provider| provider.source.slot() == Some(base_url))
            .map(|provider| provider.id.clone());
        let provider_id = match slot {
            Some(id) => {
                let provider = next
                    .providers
                    .iter_mut()
                    .find(|provider| provider.id == id)
                    .expect("slot provider");
                if provider.credential.expose() != api_key {
                    provider.credential = Secret::new(api_key);
                    provider.updated_at = Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string();
                }
                id
            }
            None => {
                let provider = next.new_provider(
                    &store::host_name(base_url),
                    Template::Custom,
                    base_url,
                    api_key,
                    AuthStyle::Bearer,
                    EgressSetting::inherit(),
                    Source::one_click(base_url),
                );
                let id = provider.id.clone();
                next.add_provider_with_profile(provider);
                id
            }
        };
        let profile = next.slot_profile(&provider_id);
        next.active.claude = Some(profile.clone());
        let profile_name = next.profile(&profile).expect("profile").name.clone();
        // Validated now, before anything (the running proxy included) is
        // touched: the commit would refuse it after the proxy was stopped.
        let mut candidate = next.clone();
        candidate.revision = current
            .as_ref()
            .map_or(0, |(store, _)| store.revision)
            .saturating_add(1);
        if let Err(error) = candidate.validate(None) {
            exit_with(2, &format!("{error:#}"));
        }
        Ok(Self {
            first_secret,
            paths,
            _providers_lock: providers_lock,
            current,
            next,
            profile_name,
        })
    }

    /// Commits the store, `config` (computed by init, not yet written) and
    /// the Claude settings with the local secret.
    pub(crate) fn commit(self, config: &AppConfig) -> Result<InitCommitted> {
        let listen = config.listen.parse().ok();
        let outcome = store::commit(
            &self.paths,
            self.current
                .as_ref()
                .map(|(store, digest)| (&**store, digest.as_str())),
            Op::Init,
            self.next,
            Some(config),
            SettingsStep::WriteLocalSecret,
            listen,
        )?;
        for warning in &outcome.warnings {
            println!("warning: {warning}");
        }
        report_settings_error(outcome.settings_error.as_deref());
        // init reconciles the store and config.json.
        store::clear_reconcile(&self.paths)?;
        Ok(InitCommitted {
            name: self.profile_name,
            revision: outcome.revision,
        })
    }
}

/// The result line of `init` (printed after the proxy start, also with
/// `--brief`), then the management hint.
pub(crate) fn report_init(committed: &InitCommitted, applied: &Applied) {
    let InitCommitted { name, revision } = committed;
    match applied {
        Applied::Restarted => println!("已切换到 {name}（revision {revision}，代理已生效）"),
        Applied::NotRunning => {
            println!("已在磁盘选中 {name}（revision {revision}）；代理未运行，启动后生效")
        }
        Applied::Failed(reason) => println!(
            "已保存（revision {revision}），但代理未确认生效：{reason}；见 `{} logs`",
            bin()
        ),
    }
    if !brief_output() {
        println!("管理服务商：运行 {} profile list", bin());
    }
}

// ------------------------------------------------------------------ Commands

pub(crate) fn run(command: ProfileCommand) -> Result<()> {
    match command {
        ProfileCommand::ProviderList { json } => list(true, json),
        ProfileCommand::ProfileList { json } => list(false, json),
        ProfileCommand::ProviderAdd(args) => add(args),
        ProfileCommand::ProviderRm(reference) => remove(&reference),
        ProfileCommand::ProfileUse(reference) => use_profile(&reference),
    }
}

/// `****` and the last four characters; a key shorter than 12 characters
/// is masked completely (as uninstall masks keys).
fn last4(secret: &Secret) -> String {
    let chars: Vec<char> = secret.expose().chars().collect();
    if chars.len() < 12 {
        return "****".to_string();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("****{tail}")
}

fn saved_line(store: &Store) -> String {
    let running = configured_local_proxy_reachable();
    format!(
        "saved: revision {}; proxy: {}",
        store.revision,
        if running {
            "running (it applies the store it loaded at its last start)"
        } else {
            "not running"
        }
    )
}

/// Read-only: no lock, no recovery; a store that cannot be read is an error.
fn read_only_store() -> Result<(StorePaths, Option<AppConfig>, Box<Store>)> {
    let bin = bin();
    let paths = StorePaths::current()?;
    let config = store::read_config(&paths).ok().flatten();
    let loaded = store::load(&paths.store, listen_of(config.as_ref()));
    if let Some(message) = load_failure(&loaded) {
        bail!(message);
    }
    match loaded {
        Loaded::Ok(store, _) => Ok((paths, config, store)),
        _ => bail!("no providers are saved yet; run `{bin} init` first"),
    }
}

fn list(providers: bool, json: bool) -> Result<()> {
    let (_paths, config, store) = read_only_store()?;
    if providers {
        let rows: Vec<Value> = store
            .providers
            .iter()
            .map(|provider| {
                let profiles: Vec<&str> = store
                    .profiles
                    .iter()
                    .filter(|profile| profile.tiers.default.provider == provider.id)
                    .map(|profile| profile.name.as_str())
                    .collect();
                serde_json::json!({
                    "id": provider.id,
                    "name": provider.name,
                    "type": match provider.template { Template::Official => "official", Template::Custom => "custom" },
                    "url": provider.base_url,
                    "auth": provider.auth_style.label(),
                    "egress": provider.egress.describe(),
                    "source": provider.source.kind,
                    "profiles": profiles,
                    "key": last4(&provider.credential),
                    "active": store.active_provider_id() == Some(provider.id.as_str()),
                })
            })
            .collect();
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({"revision": store.revision, "providers": rows})
                )?
            );
            return Ok(());
        }
        println!(
            "ID              NAME                 TYPE      URL                                  AUTH        EGRESS      SOURCE     PROFILES  KEY"
        );
        for row in &rows {
            let text = |key: &str| row[key].as_str().unwrap_or_default().to_string();
            println!(
                "{:<15} {:<20} {:<9} {:<36} {:<11} {:<11} {:<10} {:<9} {}",
                text("id"),
                text("name"),
                text("type"),
                text("url"),
                text("auth"),
                text("egress"),
                text("source"),
                row["profiles"].as_array().map_or(0, Vec::len),
                text("key")
            );
        }
        println!("{}", saved_line(&store));
        if let Some(notice) = config
            .as_ref()
            .and_then(|config| mismatch_notice(&store, config))
        {
            println!("{notice}");
        }
        return Ok(());
    }
    let rows: Vec<Value> = store
        .profiles
        .iter()
        .map(|profile| {
            let provider = store.provider(&profile.tiers.default.provider);
            serde_json::json!({
                "id": profile.id,
                "name": profile.name,
                "active": store.active.claude.as_deref() == Some(profile.id.as_str()),
                "provider": provider.map(|p| p.name.clone()),
                "url": provider.map(|p| p.base_url.clone()),
            })
        })
        .collect();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"revision": store.revision, "profiles": rows})
            )?
        );
        return Ok(());
    }
    println!("  ID              NAME                 PROVIDER             URL");
    for row in &rows {
        let text = |key: &str| row[key].as_str().unwrap_or_default().to_string();
        println!(
            "{} {:<15} {:<20} {:<20} {}",
            if row["active"] == true { "*" } else { " " },
            text("id"),
            text("name"),
            text("provider"),
            text("url")
        );
    }
    println!("{}", saved_line(&store));
    if let Some(notice) = config
        .as_ref()
        .and_then(|config| mismatch_notice(&store, config))
    {
        println!("{notice}");
    }
    if let Some(config) = &config
        && let Ok(paths) = store::claude_paths()
        && let Ok(settings) = load_json_object(&paths.settings_path)
        && settings
            .get("env")
            .and_then(|env| env.get("https_proxy"))
            .and_then(Value::as_str)
            != Some(format!("http://{}", config.listen).as_str())
    {
        println!(
            "notice: {} does not route Claude Code through this {} proxy (managed elsewhere?)",
            paths.settings_path.display(),
            bin()
        );
    }
    Ok(())
}

fn read_api_key(args: &AddArgs) -> Result<Secret> {
    match (&args.api_key, args.api_key_stdin) {
        (Some(key), false) => Ok(key.clone()),
        (None, true) => {
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .context("failed to read the key from standard input")?;
            Ok(Secret::new(line.trim_end_matches(['\r', '\n']).to_string()))
        }
        _ => exit_with(2, "give exactly one of --api-key or --api-key-stdin"),
    }
}

fn add(args: AddArgs) -> Result<()> {
    let bin = bin();
    let template = match args.template.as_deref() {
        None | Some("custom") => Template::Custom,
        Some("official") => Template::Official,
        Some(_) => exit_with(2, "unknown template; use official or custom"),
    };
    let (base_url, auth, egress) = match template {
        Template::Official => {
            if args.base_url.is_some() {
                exit_with(
                    2,
                    &format!(
                        "the official template always uses {OFFICIAL_BASE_URL}; remove --base-url"
                    ),
                );
            }
            if args.auth.is_some() {
                exit_with(
                    2,
                    "the official template always uses its setup-token; remove --auth",
                );
            }
            let Some(egress) = &args.egress else {
                exit_with(
                    2,
                    "the official template needs an explicit --egress (inherit, system, direct or http://host:port)",
                );
            };
            (
                OFFICIAL_BASE_URL.to_string(),
                AuthStyle::SetupToken,
                egress.clone(),
            )
        }
        Template::Custom => {
            let Some(url) = &args.base_url else {
                exit_with(2, "--base-url is required for a custom provider");
            };
            let url =
                normalize_base_url(url).unwrap_or_else(|error| exit_with(2, &format!("{error:#}")));
            let auth = match args.auth.as_deref() {
                None | Some("bearer") => AuthStyle::Bearer,
                Some("x-api-key") => AuthStyle::XApiKey,
                Some("setup-token") => {
                    exit_with(2, "setup-token auth is only for --template official")
                }
                Some(_) => exit_with(2, "unknown auth; use bearer or x-api-key"),
            };
            (
                url,
                auth,
                args.egress.clone().unwrap_or_else(|| "inherit".to_string()),
            )
        }
    };
    let egress =
        EgressSetting::parse(&egress).unwrap_or_else(|error| exit_with(2, &format!("{error:#}")));
    let key = read_api_key(&args)?;
    if validate_api_key(key.expose()).is_err() || key.expose().trim() != key.expose() {
        exit_with(
            2,
            "the key must be one non-empty line without surrounding spaces",
        );
    }
    let _initialization_lock = lock_initialization()?;
    let writer = Writer::open()?;
    let mut next = (*writer.store).clone();
    next.ensure_local_secret();
    if next
        .local_secret
        .as_ref()
        .is_some_and(|secret| secret.expose() == key.expose())
    {
        exit_with(
            2,
            &format!("that is {bin}'s local secret (from Claude settings), not a provider key"),
        );
    }
    let wanted = args.name.clone().unwrap_or_else(|| match template {
        Template::Official => "Claude official".to_string(),
        Template::Custom => store::host_name(&base_url),
    });
    if args.name.is_some()
        && next
            .providers
            .iter()
            .any(|provider| provider.name.eq_ignore_ascii_case(&wanted))
    {
        exit_with(2, &format!("a provider named {wanted} already exists"));
    }
    let provider = next.new_provider(
        &wanted,
        template,
        &base_url,
        key.expose(),
        auth,
        egress,
        Source::manual(),
    );
    let name = provider.name.clone();
    let profile = next.add_provider_with_profile(provider);
    if args.activate {
        next.active.claude = Some(profile.clone());
    }
    // (A first store is validated with the revision its commit gives it.)
    let mut checked = next.clone();
    checked.revision = checked.revision.max(1);
    if let Err(error) = checked.validate(writer.listen()) {
        exit_with(2, &format!("{error:#}"));
    }
    let outcome = writer.commit(Op::ProviderAdd, next)?;
    let profile_name = name.clone();
    drop(writer);
    drop(_initialization_lock);
    if args.activate {
        println!("下一次请求会把已有的对话历史发给新服务商，prompt 缓存会重新建立，可能多花钱。");
        apply_and_report(&profile_name, outcome.revision);
    } else {
        println!(
            "saved provider {name} (revision {}); switch with `{bin} profile use {name}`",
            outcome.revision
        );
        restart_quietly(outcome.revision);
    }
    Ok(())
}

fn remove(reference: &str) -> Result<()> {
    let _initialization_lock = lock_initialization()?;
    let writer = Writer::open()?;
    let provider = match writer.store.find_provider(reference) {
        Ok(provider) => provider.clone(),
        Err(ids) if ids.is_empty() => exit_with(2, &format!("no provider {reference}")),
        Err(ids) => exit_with(
            2,
            &format!("{reference} matches several providers: {}", ids.join(", ")),
        ),
    };
    if writer.store.active_provider_id() == Some(provider.id.as_str()) {
        exit_with(
            2,
            &format!(
                "{} is used by the active profile; switch to another profile first",
                provider.name
            ),
        );
    }
    let mut next = (*writer.store).clone();
    next.providers.retain(|p| p.id != provider.id);
    next.profiles
        .retain(|profile| profile.tiers.default.provider != provider.id);
    next.legacy_grants
        .retain(|grant| grant.provider != provider.id);
    let outcome = writer.commit(Op::ProviderRm, next)?;
    drop(writer);
    drop(_initialization_lock);
    println!(
        "removed provider {} (revision {})",
        provider.name, outcome.revision
    );
    // Its legacy grant stops working once the proxy reloads the store.
    match restart_proxy_for_profiles() {
        Applied::Failed(reason) => exit_with(
            3,
            &format!(
                "已保存（revision {}），但代理未确认生效：{reason}；见 `{} logs`",
                outcome.revision,
                bin()
            ),
        ),
        _ => Ok(()),
    }
}

fn use_profile(reference: &str) -> Result<()> {
    let _initialization_lock = lock_initialization()?;
    let writer = Writer::open()?;
    let profile = match writer.store.find_profile(reference) {
        Ok(profile) => profile.clone(),
        Err(ids) if ids.is_empty() => exit_with(2, &format!("no profile {reference}")),
        Err(ids) => exit_with(
            2,
            &format!("{reference} matches several profiles: {}", ids.join(", ")),
        ),
    };
    if writer.store.active.claude.as_deref() == Some(profile.id.as_str()) {
        // Already selected: without a receipt (B2) the running proxy may
        // still hold an older store, so it reloads the saved one.
        let revision = writer.store.revision;
        drop(writer);
        drop(_initialization_lock);
        match restart_proxy_for_profiles() {
            Applied::Restarted => {
                println!(
                    "{} 已是当前配置，代理已重新加载（revision {revision}）",
                    profile.name
                )
            }
            Applied::NotRunning => println!(
                "{} 已在磁盘选中（revision {revision}）；代理未运行",
                profile.name
            ),
            Applied::Failed(reason) => exit_with(
                3,
                &format!(
                    "{} 已在磁盘选中（revision {revision}），但代理未确认生效：{reason}；见 `{} logs`",
                    profile.name,
                    bin()
                ),
            ),
        }
        return Ok(());
    }
    let mut next = (*writer.store).clone();
    next.active.claude = Some(profile.id.clone());
    let outcome = writer.commit(Op::Switch, next)?;
    drop(writer);
    drop(_initialization_lock);
    println!("下一次请求会把已有的对话历史发给新服务商，prompt 缓存会重新建立，可能多花钱。");
    apply_and_report(&profile.name, outcome.revision);
    Ok(())
}

/// How a saved change reached the proxy (B1: by restarting it).
pub(crate) enum Applied {
    Restarted,
    NotRunning,
    Failed(String),
}

fn apply_and_report(name: &str, revision: u64) {
    match restart_proxy_for_profiles() {
        Applied::Restarted => {
            println!(
                "已切换到 {name}（已重启代理，revision {revision}；重启会中断正在输出的回答）"
            );
        }
        Applied::NotRunning => {
            println!("已在磁盘选中 {name}（revision {revision}）；代理未运行，启动后生效");
        }
        Applied::Failed(reason) => exit_with(
            3,
            &format!(
                "已保存（revision {revision}），但代理未确认生效：{reason}；见 `{} logs`",
                bin()
            ),
        ),
    }
}

/// A saved change that is not a switch: the running proxy reloads the
/// store (a removed or ambiguous grant stops working); not applied is 3.
fn restart_quietly(revision: u64) {
    if let Applied::Failed(reason) = restart_proxy_for_profiles() {
        exit_with(
            3,
            &format!(
                "已保存（revision {revision}），但代理未确认生效：{reason}；见 `{} logs`",
                bin()
            ),
        );
    }
}

// ------------------------------------------------------------------ Proxy startup

/// The store side of the proxy startup: recovery, migration, import and
/// the settings migration (only when both locks are free), then the routes
/// of the store on disk. Writes nothing when the locks are busy.
pub(crate) fn proxy_startup() -> Result<StartupStore> {
    let paths = StorePaths::current()?;
    let config = store::read_config(&paths).ok().flatten();
    let listen = listen_of(config.as_ref());
    match store::try_lock_bounded(&paths)? {
        Some(_locks) => {
            let prepared = store::prepare(&paths, store::Preparer::Proxy)?;
            for notice in &prepared.notices {
                eprintln!("provider store: {notice}");
            }
            if let Some(error) = &prepared.settings_error {
                eprintln!("provider store: Claude Code settings not migrated: {error}");
            }
            if prepared.recovery.settings_pending {
                eprintln!(
                    "provider store: Claude Code settings are pending; the next `{}` command finishes them",
                    bin()
                );
            }
            if prepared.recovery.refuse_writes {
                eprintln!(
                    "provider store: config.json and providers.json disagree; run `{} init …`",
                    bin()
                );
            } else if !store::identity_confirmed(&paths) {
                eprintln!(
                    "provider store: this process cannot confirm its environment; Claude Code settings are left as they are"
                );
            } else if let (Some(config), Loaded::Ok(store, _)) =
                (&prepared.config, &prepared.loaded)
            {
                // A key imported (or migrated earlier) for the active
                // provider: the settings follow it to the local secret.
                match store::migrate_settings_token(store, config) {
                    Ok(true) => {
                        eprintln!("provider store: Claude Code settings now use the local secret")
                    }
                    Ok(false) => {}
                    Err(error) => {
                        eprintln!("provider store: Claude Code settings not migrated: {error:#}")
                    }
                }
            }
        }
        None => eprintln!(
            "provider store: busy (another {} command is running); using the store on disk",
            bin()
        ),
    }
    let loaded = store::load(&paths.store, listen);
    let (routes, store) = match loaded {
        Loaded::Missing => (
            ActiveRoutes::with_status(if store::never_enabled(&paths) {
                StoreStatus::Inactive
            } else {
                StoreStatus::Unknown
            }),
            None,
        ),
        Loaded::Ok(store, _) => (
            ActiveRoutes::from_store(
                &store,
                !store::identity_confirmed(&paths) || store::settings_local_token().unwrap_or(true),
            )?,
            Some(store),
        ),
        other => (
            ActiveRoutes::with_status(StoreStatus::Broken(
                other.broken_reason().unwrap_or_default(),
            )),
            None,
        ),
    };
    let active = routes
        .active
        .as_ref()
        .map(|route| format!(" ({}, {})", route.name, route.base_url))
        .unwrap_or_default();
    eprintln!(
        "provider store: {} revision {}{active}; {} legacy grant(s)",
        routes.status.label(),
        routes.revision,
        routes.legacy_len()
    );
    Ok(StartupStore { routes, store })
}

/// Recovery (and migration) under both locks before a managed start reads
/// config.json; nothing is written when the locks stay busy.
pub(crate) fn recover_before_start() -> Result<()> {
    let paths = StorePaths::current()?;
    let Some(_locks) = store::try_lock_bounded(&paths)? else {
        return Ok(());
    };
    let prepared = store::prepare(&paths, store::Preparer::Proxy)?;
    for notice in &prepared.notices {
        eprintln!("provider store: {notice}");
    }
    Ok(())
}

/// The store the proxy loaded at startup.
pub(crate) struct StartupStore {
    routes: ActiveRoutes,
    store: Option<Box<Store>>,
}

impl StartupStore {
    /// The runtime, with the Claude Desktop guard computed from `claude`:
    /// exactly the route the proxy state is built from.
    pub(crate) fn into_runtime(self, claude: Option<&ProviderCredential>) -> ProfileRuntime {
        let desktop_block = provider_profiles::desktop_block(
            self.store.as_deref(),
            claude.map(|route| (route.base_url.as_str(), route.api_key.as_str())),
        );
        ProfileRuntime {
            routes: self.routes,
            desktop_block,
        }
    }
}

/// The §1.8 notice for read-only commands (nothing is imported here).
fn mismatch_notice(store: &Store, config: &AppConfig) -> Option<String> {
    let current = config.providers.claude.as_ref()?;
    if store.last_projection.claude.as_ref().is_some_and(|last| {
        last.base_url == current.base_url && last.api_key.expose() == current.api_key
    }) {
        return None;
    }
    Some(format!(
        "检测到本版本之外的修改: config.json names {}; to use it run `{} init --base-url {} --api-key <key>`",
        store::display_url(&current.base_url),
        bin(),
        store::display_url(&current.base_url)
    ))
}

// ------------------------------------------------------------------ Launcher and doctor

/// The token the `claude` launcher hands its child: the local secret once
/// profiles are enabled in this environment; `None` while never enabled.
pub(crate) fn launcher_secret() -> Result<Option<String>> {
    let paths = StorePaths::current()?;
    let listen = listen_of(store::read_config(&paths).ok().flatten().as_ref());
    match store::load(&paths.store, listen) {
        Loaded::Ok(store, _) => Ok(store.local_secret.as_ref().map(|s| s.expose().to_string())),
        Loaded::Missing if store::never_enabled(&paths) => Ok(None),
        other => bail!(
            "the provider store is not usable ({}); run `{} doctor`",
            other.describe(),
            bin()
        ),
    }
}

/// Doctor lines with profiles on.
pub(crate) fn doctor(report: &mut DoctorReport, token: Option<&str>) {
    let bin = bin();
    let Ok(paths) = StorePaths::current() else {
        return;
    };
    let config = store::read_config(&paths).ok().flatten();
    let loaded = store::load(&paths.store, listen_of(config.as_ref()));
    match &loaded {
        Loaded::Ok(store, _) => {
            report.ok("provider store", format!("revision {}", store.revision));
            let secret = store.local_secret.as_ref().map(Secret::expose);
            match token {
                Some(token) if Some(token) == secret => {
                    report.ok("CLAUDE_CODE_OAUTH_TOKEN", "the local secret");
                }
                Some(token)
                    if store
                        .unambiguous_grants()
                        .iter()
                        .any(|(digest, _)| *digest == store::sha256_bytes(token.as_bytes())) =>
                {
                    report.warn(
                        "CLAUDE_CODE_OAUTH_TOKEN",
                        "legacy key in settings; it is replaced at the next proxy start",
                    );
                }
                Some(_) if secret.is_none() => {
                    report.ok(
                        "CLAUDE_CODE_OAUTH_TOKEN",
                        "configured (profiles not enabled)",
                    );
                }
                _ => report.error(
                    "CLAUDE_CODE_OAUTH_TOKEN",
                    format!("is not the local secret; rerun `{bin} init …`"),
                ),
            }
            match store.active_provider() {
                Some(provider) => report.ok(
                    "active profile",
                    format!(
                        "{} → {} ({}, egress {})",
                        store.active_profile().map_or("", |p| p.name.as_str()),
                        provider.name,
                        provider.base_url,
                        provider.egress.describe()
                    ),
                ),
                None if store.local_secret.is_some() => report.error(
                    "active profile",
                    format!("none selected; run `{bin} profile use <name>`"),
                ),
                None => {}
            }
            if let Some(notice) = config
                .as_ref()
                .and_then(|config| mismatch_notice(store, config))
            {
                report.warn("config.json", notice);
            }
            if let Some(config) = &config
                && let Some(reason) = provider_profiles::desktop_block(
                    Some(store),
                    config
                        .providers
                        .claude
                        .as_ref()
                        .map(|route| (route.base_url.as_str(), route.api_key.as_str())),
                )
            {
                report.warn("Claude Desktop", reason);
            }
        }
        Loaded::Missing => {
            if !store::never_enabled(&paths) {
                report.error(
                    "provider store",
                    format!("providers.json is missing but profiles were enabled here; rerun `{bin} init …`"),
                );
            }
        }
        other => report.error("provider store", load_failure(other).unwrap_or_default()),
    }
    if paths.journal.exists() {
        report.warn(
            "provider store",
            format!(
                "an interrupted operation is pending; the next `{bin}` provider command finishes it"
            ),
        );
    }
    report.ok(
        "provider switching",
        format!("applied by restarting the proxy; Claude Desktop follows a switch only after `{bin} restart`"),
    );
    for variable in [
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_OAUTH_TOKEN",
    ] {
        if env_var_is_set(variable) {
            report.warn(
                "shell env",
                format!("{variable} is set and overrides the {bin} setting; unset {variable} (PowerShell: Remove-Item Env:{variable})"),
            );
        }
    }
}

/// Keys of an instance's providers that uninstall recognizes in Claude
/// settings: the local secret and the credentials of valid grants. A pure
/// check: no mode or DACL is changed (uninstall runs it before asking).
pub(crate) fn instance_claude_keys(dir: &Path) -> Vec<String> {
    let paths = StorePaths::for_dir(dir);
    let Loaded::Ok(store, _) = store::inspect(&paths.store, None) else {
        return Vec::new();
    };
    let mut keys: Vec<String> = store
        .local_secret
        .iter()
        .map(|secret| secret.expose().to_string())
        .collect();
    for (_, provider) in store.unambiguous_grants() {
        if let Some(provider) = store.provider(provider) {
            keys.push(provider.credential.expose().to_string());
        }
    }
    keys
}
