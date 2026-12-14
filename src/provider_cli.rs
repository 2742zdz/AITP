//! Provider profiles on the command line: `provider list/add/rm`,
//! `profile list/use`, the `init` hook (one-click slot dedupe), the locked
//! `config.json` writers, the proxy startup (recovery, migration, import,
//! settings migration), the launcher secret and the doctor lines.
//!
//! A saved change reaches a running proxy through its read-only poller;
//! the commands wait (bounded) for the proxy's authenticated state to show
//! the committed store, and report what applies.

use super::*;
use crate::provider_profiles::{
    ActiveRoutes, ProfileRuntime, StartupState, StoreSource, StoreStatus, bin,
};
use crate::provider_store::{
    self as store, AuthStyle, EgressSetting, FloorCheck, Loaded, OFFICIAL_BASE_URL, Op,
    RefusedBlock, Secret, SettingsStep, Source, Store, StorePaths, Template, Trusted,
};

const PROFILE_USAGE_TAIL: &str = "\
Provider profiles (Claude Code):
  {bin} provider list [--json]                                     # list saved providers (keys are never shown)
  {bin} provider add [--template official|custom] [--name <name>] [--base-url <url>]
                     (--api-key <key> | --api-key-stdin) [--auth bearer|x-api-key]
                     [--egress inherit|system|direct|http://host:port] [--use]
  {bin} provider rm <id|name>                                      # remove a provider that is not in use
  {bin} profile list [--json]                                      # list profiles; * marks the active one
  {bin} profile use <id|name> [--adopt-restored]                   # switch Claude Code to a profile";

/// The usage tail printed after the unchanged usage text.
pub(crate) fn usage_tail() -> String {
    PROFILE_USAGE_TAIL.replace("{bin}", bin())
}

#[derive(Debug)]
pub(crate) enum ProfileCommand {
    ProviderList {
        json: bool,
    },
    ProviderAdd(AddArgs),
    ProviderRm(String),
    ProfileList {
        json: bool,
    },
    ProfileUse {
        reference: String,
        adopt_restored: bool,
    },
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
        ("profile", ["use", reference]) => Ok(ProfileCommand::ProfileUse {
            reference: reference.to_string(),
            adopt_restored: false,
        }),
        ("profile", ["use", reference, "--adopt-restored"])
        | ("profile", ["use", "--adopt-restored", reference]) => Ok(ProfileCommand::ProfileUse {
            reference: reference.to_string(),
            adopt_restored: true,
        }),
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
    /// The store on disk looks restored (§2.5); only `--adopt-restored`
    /// opens it.
    restored: Option<&'static str>,
}

impl Writer {
    /// The caller holds the initialization lock.
    fn open() -> Result<Self> {
        Self::open_with(false)
    }

    fn open_with(adopt_restored: bool) -> Result<Self> {
        let bin = bin();
        let paths = StorePaths::current()?;
        let providers_lock = store::lock_providers(&paths)?;
        let prepared = store::prepare(&paths, store::Preparer::Writer)?;
        for notice in &prepared.notices {
            println!("{notice}");
        }
        report_settings_error(prepared.settings_error.as_deref());
        if let Some(kind) = prepared.restored {
            if !adopt_restored {
                refuse_restored(&paths, kind);
            }
            // Adopting: an interrupted operation of the restored state is set
            // aside, never replayed.
            if paths.journal.exists() {
                store::quarantine_journal(&paths)?;
                println!(
                    "set aside the journal of an interrupted operation (not replayed) as {}.corrupt-<time>",
                    paths.journal.display()
                );
            }
        }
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
        let restored = if digest.is_empty() {
            None
        } else {
            store::restored_kind(&paths, &store, &digest)
        };
        if let Some(kind) = restored
            && !adopt_restored
        {
            bail!(store::restored_message(kind));
        }
        Ok(Self {
            paths,
            _providers_lock: providers_lock,
            config,
            store,
            digest,
            restored,
        })
    }

    /// The on-disk store as the proxy reports it.
    fn target(&self) -> Target {
        Target {
            store_id: self.store.store_id.clone(),
            revision: self.store.revision,
            digest: self.digest.clone(),
            profile: self.store.active.claude.clone(),
        }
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

/// A store that looks restored (§1.9): exit 1, or exit 3 when an
/// interrupted operation is pending on it (it was not replayed).
fn refuse_restored(paths: &StorePaths, kind: &str) -> ! {
    if paths.journal.exists() {
        exit_with(
            3,
            &format!(
                "an interrupted operation is pending on a providers.json that looks restored from a backup ({kind}); it was not replayed. Run `{} profile use <name> --adopt-restored` to use this store",
                bin()
            ),
        );
    }
    exit_with(1, &store::restored_message(kind))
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
        if let Some((store, digest)) = loaded.store()
            && store.local_secret.is_some()
            && !self.paths.dir.join(store::RECONCILE_FILE).exists()
            && store::restored_kind(&self.paths, store, digest).is_none()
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
    target: Target,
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
        // init never adopts a restored store (O2), and replays nothing for it.
        if let Some(kind) = prepared.restored {
            refuse_restored(&paths, kind);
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
        // init never adopts a restored store (O2).
        if let Some((store, digest)) = &current
            && let Some(kind) = store::restored_kind(&paths, store, digest)
        {
            bail!(store::restored_message(kind));
        }
        let mut next = current
            .as_ref()
            .map(|(store, _)| (**store).clone())
            .or(migrated)
            .unwrap_or_else(Store::new_empty);
        // A store rebuilt where one was applied before: the running proxy
        // and the next start accept it as adopted from the recorded floor.
        let floor = if current.is_none() {
            store::read_floor(&paths)
        } else {
            None
        };
        if let Some(floor) = floor {
            next.adopted_from = Some(floor.adopted_from());
        }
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
        // The same checked step as the commit: a revision that cannot
        // advance is refused here, before settings or credentials are
        // backed up or removed.
        candidate.revision = current
            .as_ref()
            .map_or(0, |(store, _)| store.revision)
            .checked_add(1)
            .context("the store revision cannot advance any further")?;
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
            target: Target::of(&outcome),
        })
    }
}

impl InitCommitted {
    /// Waits for the running proxy to apply this init (bounded).
    pub(crate) fn wait(&self) -> Waited {
        wait_applied(&self.target)
    }
}

/// The result line of `init` (printed once the result is final, also with
/// `--brief`), then the management hint. init always exits 0.
pub(crate) fn report_init(committed: &InitCommitted, waited: &Waited) {
    let line = result_line(&committed.name, &committed.target, waited);
    println!("{}", line.text);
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
        ProfileCommand::ProfileUse {
            reference,
            adopt_restored,
        } => use_profile(&reference, adopt_restored),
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

/// Saved vs applied: the store on disk and what the running proxy reports
/// over its authenticated state path.
fn saved_line(store: &Store, digest: &str, config: Option<&AppConfig>) -> String {
    let proxy = match config.map(probe_state) {
        None | Some(Probe::NotRunning) => "not running".to_string(),
        Some(Probe::State(receipt)) => {
            let applied = &receipt.applied;
            let same = applied.store_id.as_deref() == Some(store.store_id.as_str())
                && applied.revision == store.revision
                && applied.store_sha256.as_deref() == Some(digest);
            let mut text = if same {
                format!("applied (revision {})", applied.revision)
            } else {
                format!("applies revision {} ({})", applied.revision, applied.status)
            };
            if let Some(refused) = &receipt.last_refused {
                text.push_str(&format!("; refused {}", refused.reason));
            }
            text
        }
        Some(Probe::Unsupported) => "running (does not report what it applies)".to_string(),
        Some(Probe::Foreign(detail)) => format!("another program listens ({detail})"),
        Some(Probe::Error(detail)) => format!("state unknown ({detail})"),
    };
    format!("saved: revision {}; proxy: {proxy}", store.revision)
}

/// Read-only: no lock, no recovery; a store that cannot be read is an error.
fn read_only_store() -> Result<(StorePaths, Option<AppConfig>, Box<Store>, String)> {
    let bin = bin();
    let paths = StorePaths::current()?;
    let config = store::read_config(&paths).ok().flatten();
    let loaded = store::load(&paths.store, listen_of(config.as_ref()));
    if let Some(message) = load_failure(&loaded) {
        bail!(message);
    }
    match loaded {
        Loaded::Ok(store, digest) => Ok((paths, config, store, digest)),
        _ => bail!("no providers are saved yet; run `{bin} init` first"),
    }
}

fn list(providers: bool, json: bool) -> Result<()> {
    let (paths, config, store, digest) = read_only_store()?;
    // §1.9: provider/profile commands refuse a store that looks restored
    // (exit 1, also with --json); only `profile use --adopt-restored`
    // accepts it.
    if let Some(kind) = store::restored_kind(&paths, &store, &digest) {
        exit_with(1, &store::restored_message(kind));
    }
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
        println!("{}", saved_line(&store, &digest, config.as_ref()));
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
    println!("{}", saved_line(&store, &digest, config.as_ref()));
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
        let target = Target::of(&outcome);
        finish(result_line(&profile_name, &target, &wait_applied(&target)));
    } else {
        // The running proxy picks the change up by itself (a grant this
        // key made ambiguous stops working there within seconds).
        println!(
            "saved provider {name} (revision {}); switch with `{bin} profile use {name}`",
            outcome.revision
        );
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
    // Its legacy grant stops working once the proxy applies the store.
    let target = Target::of(&outcome);
    let line = match wait_applied(&target) {
        Waited::Applied => ResultLine::ok(format!(
            "removed provider {} (revision {}，代理已生效)",
            provider.name, target.revision
        )),
        Waited::NotRunning => ResultLine::ok(format!(
            "removed provider {} (revision {})；代理未运行",
            provider.name, target.revision
        )),
        other => result_line(&provider.name, &target, &other),
    };
    finish(line);
    Ok(())
}

fn use_profile(reference: &str, adopt_restored: bool) -> Result<()> {
    let _initialization_lock = lock_initialization()?;
    let writer = Writer::open_with(adopt_restored)?;
    let profile = match writer.store.find_profile(reference) {
        Ok(profile) => profile.clone(),
        Err(ids) if ids.is_empty() => exit_with(2, &format!("no profile {reference}")),
        Err(ids) => exit_with(
            2,
            &format!("{reference} matches several profiles: {}", ids.join(", ")),
        ),
    };
    if let Some(kind) = writer.restored {
        return adopt(
            writer,
            _initialization_lock,
            &profile.id,
            &profile.name,
            kind,
        );
    }
    if adopt_restored {
        // Explicitly asked for: the same adoption (grants cleared, a new
        // local secret unless the current one is the trusted one), also
        // when no trusted record tells a restore apart.
        println!("providers.json does not look restored; adopting it as requested");
        return adopt(
            writer,
            _initialization_lock,
            &profile.id,
            &profile.name,
            "requested",
        );
    }
    if writer.store.active.claude.as_deref() == Some(profile.id.as_str()) {
        // Already selected (no commit): what the proxy applies is compared
        // with the full triple on disk.
        let target = writer.target();
        drop(writer);
        drop(_initialization_lock);
        finish(already_active_line(
            &profile.name,
            &target,
            &wait_applied(&target),
        ));
        return Ok(());
    }
    let mut next = (*writer.store).clone();
    next.active.claude = Some(profile.id.clone());
    let outcome = writer.commit(Op::Switch, next)?;
    drop(writer);
    drop(_initialization_lock);
    println!("下一次请求会把已有的对话历史发给新服务商，prompt 缓存会重新建立，可能多花钱。");
    let target = Target::of(&outcome);
    finish(result_line(&profile.name, &target, &wait_applied(&target)));
    Ok(())
}

/// `profile use --adopt-restored` (§2.5): the restored store on disk
/// becomes the truth, above the floor, without its legacy grants, and with
/// a new local secret unless its secret is the trusted one.
fn adopt(
    writer: Writer,
    initialization_lock: fs::File,
    profile_id: &str,
    profile_name: &str,
    kind: &str,
) -> Result<()> {
    let floor = store::read_floor(&writer.paths);
    let settings = store::claude_paths()
        .ok()
        .and_then(|paths| store::settings_secret_sha256(&paths.settings_path));
    // One representation: the hex SHA-256 of the secret (as recorded in the
    // receipt's floor and computed from the settings token).
    let trusted_secret = floor
        .as_ref()
        .and_then(|floor| floor.secret_sha256.clone())
        .or(settings);
    let mut next = (*writer.store).clone();
    next.revision = floor
        .as_ref()
        .filter(|floor| floor.store_id == next.store_id)
        .map_or(next.revision, |floor| floor.revision.max(next.revision));
    next.legacy_grants.clear();
    next.adopted_from = floor.as_ref().map(Trusted::adopted_from);
    next.active.claude = Some(profile_id.to_string());
    let keeps_secret = trusted_secret.is_some()
        && next.local_secret.as_ref().map(store::secret_digest) == trusted_secret;
    if !keeps_secret {
        next.local_secret = Some(store::new_local_secret());
    }
    let mut target_config = writer.config.clone();
    target_config.providers.claude = next.projection();
    let config_target = (target_config != writer.config).then_some(&target_config);
    let outcome = store::commit(
        &writer.paths,
        Some((&writer.store, &writer.digest)),
        Op::Adopt,
        next,
        config_target,
        if keeps_secret {
            SettingsStep::None
        } else {
            SettingsStep::WriteLocalSecret
        },
        writer.listen(),
    )?;
    for warning in &outcome.warnings {
        println!("warning: {warning}");
    }
    drop(writer);
    drop(initialization_lock);
    println!(
        "adopted the restored providers.json ({kind}) as revision {}; legacy grants were cleared{}",
        outcome.revision,
        if keeps_secret {
            ""
        } else {
            "; a new local secret was issued"
        }
    );
    let target = Target::of(&outcome);
    let line = result_line(profile_name, &target, &wait_applied(&target));
    if let Some(error) = &outcome.settings_error {
        // The store is committed; Claude Code still holds the old secret.
        println!("{}", line.text);
        exit_with(
            3,
            &format!(
                "Claude Code settings were not updated ({error}); rerun `{} init …`",
                bin()
            ),
        );
    }
    finish(line);
    Ok(())
}

// ------------------------------------------------------------------ Applied state

/// The committed store a command waits for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) store_id: String,
    pub(crate) revision: u64,
    pub(crate) digest: String,
    /// When set, the applied profile must be this one too.
    pub(crate) profile: Option<String>,
}

impl Target {
    fn of(outcome: &store::CommitOutcome) -> Self {
        Self {
            store_id: outcome.store_id.clone(),
            revision: outcome.revision,
            digest: outcome.digest.clone(),
            profile: None,
        }
    }

    fn matches(&self, applied: &store::AppliedBlock) -> bool {
        applied.store_id.as_deref() == Some(self.store_id.as_str())
            && applied.revision == self.revision
            && applied.store_sha256.as_deref() == Some(self.digest.as_str())
            && self
                .profile
                .as_ref()
                .is_none_or(|profile| applied.active_profile.as_ref() == Some(profile))
    }

    fn refused(&self, refused: Option<&RefusedBlock>) -> Option<String> {
        let refused = refused?;
        (refused
            .store_id
            .as_deref()
            .is_none_or(|id| id == self.store_id)
            && refused
                .revision
                .is_none_or(|revision| revision == self.revision)
            && refused.store_sha256.as_deref() == Some(self.digest.as_str()))
        .then(|| refused.reason.clone())
    }
}

/// What the authenticated local-only state path answered.
#[derive(Debug)]
pub(crate) enum Probe {
    /// Nothing listens on the configured address.
    NotRunning,
    /// Something listens, but not this environment's proxy (no CONNECT, or
    /// TLS not verified against this environment's CA).
    Foreign(String),
    /// This environment's proxy, without a state path (an older version).
    Unsupported,
    /// A transient failure (try again within the budget).
    Error(String),
    State(Box<store::StateResponse>),
}

/// The outcome of [`wait_applied`] (§2.4).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Waited {
    Applied,
    NotRunning,
    Superseded {
        revision: u64,
        active_profile: Option<String>,
    },
    Refused(String),
    TimedOut(Option<store::AppliedBlock>),
    Foreign(String),
    UserMismatch(String),
    Unconfirmed(String),
}

/// One probe judged against `target`; `None` while it is still pending.
pub(crate) fn judge(probe: &Probe, target: &Target, user: &str) -> Option<Waited> {
    match probe {
        Probe::NotRunning => Some(Waited::NotRunning),
        Probe::Foreign(detail) => Some(Waited::Foreign(detail.clone())),
        Probe::Unsupported => Some(Waited::Unconfirmed(format!(
            "the running proxy does not report what it applies (an older version?); restart it (`{} restart`)",
            bin()
        ))),
        Probe::Error(_) => None,
        Probe::State(receipt) => {
            if receipt.user != user && receipt.user != "unknown" && user != "unknown" {
                return Some(Waited::UserMismatch(receipt.user.clone()));
            }
            let applied = &receipt.applied;
            if target.matches(applied) {
                return Some(Waited::Applied);
            }
            if applied.store_id.as_deref() == Some(target.store_id.as_str())
                && applied.revision > target.revision
            {
                return Some(Waited::Superseded {
                    revision: applied.revision,
                    active_profile: applied.active_profile.clone(),
                });
            }
            target
                .refused(receipt.last_refused.as_ref())
                .map(Waited::Refused)
        }
    }
}

/// Total wait: more than the poller's forced recheck, a receipt write and
/// one probe.
pub(crate) const WAIT_BUDGET: Duration = Duration::from_secs(8);
const PROBE_EVERY: Duration = Duration::from_millis(200);
/// A refusal is reported after it holds this long (a store adopted with a
/// new secret is refused until its settings are written).
const REFUSAL_SETTLE: Duration = Duration::from_secs(1);

/// Probes the authenticated state path every 200 ms until the proxy shows
/// `target`, a later revision, a refusal, or the budget ends.
pub(crate) fn wait_applied(target: &Target) -> Waited {
    let deadline = std::time::Instant::now() + WAIT_BUDGET;
    let config = StorePaths::current().and_then(|paths| store::read_config(&paths));
    wait_applied_until(config, target, deadline, &write_in_progress)
}

/// A refusal seen while a write may still be completing is not final: a
/// journal is pending, or the Claude settings changed within the last
/// seconds (an adopted store is refused until its new secret is there).
fn write_in_progress() -> bool {
    let recent = |path: &Path| {
        fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(3))
    };
    StorePaths::current().is_ok_and(|paths| paths.journal.exists())
        || store::claude_paths().is_ok_and(|paths| recent(&paths.settings_path))
}

/// [`wait_applied`] against one absolute deadline shared by the config
/// read, every probe (each of its steps) and every pause. Only a refused
/// connection means "not running"; a config or address that cannot be
/// read leaves the change unconfirmed.
pub(crate) fn wait_applied_until(
    config: Result<Option<AppConfig>>,
    target: &Target,
    deadline: std::time::Instant,
    transient: &dyn Fn() -> bool,
) -> Waited {
    let config = match config {
        Ok(Some(config)) => config,
        Ok(None) => {
            return Waited::Unconfirmed(
                "config.json is missing; the proxy cannot be checked".to_string(),
            );
        }
        Err(error) => {
            return Waited::Unconfirmed(format!(
                "config.json cannot be read ({error:#}); the proxy cannot be checked"
            ));
        }
    };
    if config.listen.parse::<SocketAddr>().is_err() {
        return Waited::Unconfirmed(format!(
            "the configured proxy address {} is not valid; the proxy cannot be checked",
            config.listen
        ));
    }
    if let Err(reason) = ca_file_ok(Path::new(&config.ca_cert_path)) {
        return Waited::Unconfirmed(format!("{reason}; the proxy cannot be checked"));
    }
    let user = store::current_user();
    let mut refused_since: Option<(std::time::Instant, String)> = None;
    let mut last_applied = None;
    loop {
        let probe = probe_state_until(&config, deadline);
        if let Probe::State(receipt) = &probe {
            last_applied = Some(receipt.applied.clone());
        }
        match judge(&probe, target, &user) {
            Some(Waited::Refused(reason)) => {
                let since = refused_since
                    .get_or_insert_with(|| (std::time::Instant::now(), reason.clone()));
                // Final once it held for a moment and no write is still
                // completing; while one is, waited out within the budget.
                if since.0.elapsed() >= REFUSAL_SETTLE && !transient() {
                    return Waited::Refused(reason);
                }
            }
            Some(waited) => return waited,
            // A state that no longer refuses the target ends the refusal; a
            // probe that failed (for example at the deadline) says nothing.
            None if matches!(probe, Probe::State(_)) => refused_since = None,
            None => {}
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return match refused_since {
                Some((_, reason)) => Waited::Refused(reason),
                None => Waited::TimedOut(last_applied),
            };
        }
        std::thread::sleep(PROBE_EVERY.min(remaining));
    }
}

/// Largest CA certificate file the probe reads.
const MAX_CA_BYTES: u64 = 1024 * 1024;

/// The CA file must be a regular file of bounded size before it is opened
/// (opening a FIFO, for example, would block past any deadline).
fn ca_file_ok(path: &Path) -> std::result::Result<(), String> {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() && metadata.len() <= MAX_CA_BYTES => Ok(()),
        Ok(metadata) if metadata.is_file() => Err(format!(
            "the configured CA file {} is larger than {} bytes",
            path.display(),
            MAX_CA_BYTES
        )),
        Ok(_) => Err(format!(
            "the configured CA file {} is not a regular file",
            path.display()
        )),
        Err(error) => Err(format!(
            "the configured CA file {} cannot be read ({error})",
            path.display()
        )),
    }
}

/// `GET /.well-known/{bin}-local-proxy/state` through CONNECT
/// `api.anthropic.com:443` and TLS verified against this environment's CA:
/// only a listener holding this environment's CA key can answer.
pub(crate) fn probe_state(config: &AppConfig) -> Probe {
    probe_state_until(config, std::time::Instant::now() + Duration::from_secs(8))
}

/// [`probe_state`] whose every step ends by `deadline`.
pub(crate) fn probe_state_until(config: &AppConfig, deadline: std::time::Instant) -> Probe {
    let Ok(address) = config.listen.parse::<SocketAddr>() else {
        return Probe::Error(format!("invalid proxy address {}", config.listen));
    };
    let bound =
        |step: Duration| step.min(deadline.saturating_duration_since(std::time::Instant::now()));
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return Probe::Error(error.to_string()),
    };
    runtime.block_on(async {
        let step = Duration::from_secs(2);
        // Windows answers a connect to a closed loopback port with a refusal
        // only after about 2 s of retries: the connect gets a longer bound so
        // "not running" is recognized there too.
        let mut stream = match timeout(
            bound(Duration::from_secs(5)),
            TokioTcpStream::connect(address),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) if error.kind() == ErrorKind::ConnectionRefused => {
                return Probe::NotRunning;
            }
            Ok(Err(error)) => return Probe::Error(format!("connect: {error}")),
            Err(_) => return Probe::Error("connect timed out".to_string()),
        };
        let connect =
            format!("CONNECT {ANTHROPIC_HOST}:443 HTTP/1.1\r\nHost: {ANTHROPIC_HOST}:443\r\n\r\n");
        if let Err(error) = stream.write_all(connect.as_bytes()).await {
            return Probe::Error(format!("CONNECT: {error}"));
        }
        let mut head = Vec::new();
        let answered = timeout(bound(step), async {
            while !head.ends_with(b"\r\n\r\n") && head.len() < 16 * 1024 {
                head.push(stream.read_u8().await?);
            }
            std::io::Result::Ok(())
        })
        .await;
        match answered {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Probe::Foreign(format!("no CONNECT answer ({error})")),
            Err(_) => return Probe::Error("CONNECT answer timed out".to_string()),
        }
        match http_status_code(&String::from_utf8_lossy(&head)) {
            Ok(200) => {}
            Ok(status) => return Probe::Foreign(format!("CONNECT answered HTTP {status}")),
            Err(error) => return Probe::Foreign(format!("{error:#}")),
        }
        if let Err(reason) = ca_file_ok(Path::new(&config.ca_cert_path)) {
            return Probe::Error(reason);
        }
        let roots = match load_ca_root_store(Path::new(&config.ca_cert_path)) {
            Ok(roots) => roots,
            Err(error) => return Probe::Error(format!("{error:#}")),
        };
        let tls_config = match rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        {
            Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
            Err(error) => return Probe::Error(error.to_string()),
        };
        let Ok(name) = rustls::pki_types::ServerName::try_from(ANTHROPIC_HOST.to_string()) else {
            return Probe::Error("server name".to_string());
        };
        let mut tls = match timeout(
            bound(step),
            TlsConnector::from(Arc::new(tls_config)).connect(name, stream),
        )
        .await
        {
            Ok(Ok(tls)) => tls,
            Ok(Err(error)) => {
                return Probe::Foreign(format!(
                    "TLS not verified against this environment's CA ({error})"
                ));
            }
            Err(_) => return Probe::Error("TLS handshake timed out".to_string()),
        };
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {ANTHROPIC_HOST}\r\nConnection: close\r\n\r\n",
            crate::local_proxy::state_path()
        );
        if let Err(error) = tls.write_all(request.as_bytes()).await {
            return Probe::Error(format!("state request: {error}"));
        }
        let mut response = Vec::new();
        let read = timeout(bound(step), async {
            let mut limited = (&mut tls).take(128 * 1024);
            limited.read_to_end(&mut response).await
        })
        .await;
        match read {
            Ok(Ok(_)) => {}
            // A peer closing TLS without close_notify still delivered the body.
            Ok(Err(error)) if error.kind() == ErrorKind::UnexpectedEof => {}
            Ok(Err(error)) => return Probe::Error(format!("state response: {error}")),
            Err(_) => return Probe::Error("state response timed out".to_string()),
        }
        let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
            return Probe::Error("state response has no header end".to_string());
        };
        match http_status_code(&String::from_utf8_lossy(&response[..end])) {
            Ok(200) => match store::StateResponse::parse(&response[end + 4..]) {
                Some(state) => Probe::State(Box::new(state)),
                None => Probe::Error("the state response is not valid".to_string()),
            },
            Ok(_) => Probe::Unsupported,
            Err(error) => Probe::Error(format!("{error:#}")),
        }
    })
}

/// A line to print and the exit code it implies.
pub(crate) struct ResultLine {
    text: String,
    code: i32,
}

impl ResultLine {
    fn ok(text: String) -> Self {
        Self { text, code: 0 }
    }
}

/// Prints the result; exit code 3 when the change is not confirmed.
fn finish(line: ResultLine) {
    if line.code == 0 {
        println!("{}", line.text);
    } else {
        exit_with(line.code, &line.text);
    }
}

fn not_confirmed(revision: u64, reason: &str) -> ResultLine {
    ResultLine {
        text: format!(
            "已保存（revision {revision}），但代理未确认生效：{reason}；见 `{} logs`",
            bin()
        ),
        code: 3,
    }
}

/// The name of profile `id` in the store on disk (else the id).
fn profile_label(id: Option<&str>) -> String {
    let Some(id) = id else {
        return "无".to_string();
    };
    StorePaths::current()
        .ok()
        .and_then(|paths| match store::load(&paths.store, None) {
            Loaded::Ok(store, _) => store.profile(id).map(|profile| profile.name.clone()),
            _ => None,
        })
        .unwrap_or_else(|| id.to_string())
}

fn waited_reason(waited: &Waited) -> String {
    match waited {
        Waited::Refused(reason) => format!("the proxy refused this store ({reason})"),
        Waited::TimedOut(_) => format!(
            "the proxy did not apply it within {} s",
            WAIT_BUDGET.as_secs()
        ),
        Waited::Foreign(detail) => {
            format!("the listener is not this environment's proxy ({detail})")
        }
        Waited::UserMismatch(user) => format!(
            "the background proxy runs as another account ({user}); it cannot read providers.json"
        ),
        Waited::Unconfirmed(reason) => reason.clone(),
        Waited::Applied | Waited::NotRunning | Waited::Superseded { .. } => String::new(),
    }
}

/// §2.4 result lines for a committed switch (`init`, `profile use`,
/// `provider add --use`).
pub(crate) fn result_line(name: &str, target: &Target, waited: &Waited) -> ResultLine {
    let revision = target.revision;
    match waited {
        Waited::Applied => ResultLine::ok(format!(
            "已切换到 {name}（revision {revision}，代理已生效）"
        )),
        Waited::NotRunning => ResultLine::ok(format!(
            "已在磁盘选中 {name}（revision {revision}）；代理未运行，启动后生效"
        )),
        Waited::Superseded {
            revision: current,
            active_profile,
        } => ResultLine {
            text: format!(
                "revision {revision} 已被后续操作取代（当前 revision {current}，配置 {}）",
                profile_label(active_profile.as_deref())
            ),
            code: 3,
        },
        other => not_confirmed(revision, &waited_reason(other)),
    }
}

/// `profile use X` where X is already selected on disk (§2.4).
pub(crate) fn already_active_line(name: &str, target: &Target, waited: &Waited) -> ResultLine {
    let revision = target.revision;
    match waited {
        Waited::Applied => ResultLine::ok(format!(
            "{name} 已是当前配置，代理已生效（revision {revision}）"
        )),
        Waited::NotRunning => ResultLine::ok(format!(
            "{name} 已在磁盘选中（revision {revision}）；代理未运行"
        )),
        // A later revision is another store state (the same profile id may
        // now name other credentials): shown as it is, never success.
        Waited::Superseded {
            revision: current,
            active_profile,
        } => ResultLine {
            text: format!(
                "{name} 已在磁盘选中（revision {revision}），但代理当前生效的是 revision {current}（配置 {}）",
                profile_label(active_profile.as_deref())
            ),
            code: 3,
        },
        Waited::TimedOut(Some(applied)) => ResultLine {
            text: format!(
                "{name} 已在磁盘选中（revision {revision}），但代理当前生效的是 {}/revision {}/{}",
                applied.store_id.as_deref().unwrap_or("-"),
                applied.revision,
                applied.status
            ),
            code: 3,
        },
        other => ResultLine {
            text: format!(
                "{name} 已在磁盘选中（revision {revision}），但代理当前生效的是：{}",
                waited_reason(other)
            ),
            code: 3,
        },
    }
}

// ------------------------------------------------------------------ Proxy startup

/// The store side of the proxy startup (§2.3): the trusted records are
/// read first (the previous receipt's floor, the settings token), then
/// recovery, migration, import and the settings migration (only when both
/// locks are free), then the store on disk is checked against the floor.
/// Writes nothing when the locks are busy.
pub(crate) fn proxy_startup() -> Result<StartupStore> {
    let paths = StorePaths::current()?;
    // 1–2: trusted records, before anything is adopted or written.
    let floor = match store::read_receipt(&paths) {
        Ok(receipt) => receipt.and_then(|receipt| receipt.trusted),
        Err(error) => {
            eprintln!(
                "provider store: warning: {error:#}; restored-store detection uses the Claude settings only"
            );
            None
        }
    };
    let settings_path = store::identity_confirmed(&paths)
        .then(|| store::claude_paths().ok().map(|paths| paths.settings_path))
        .flatten();
    let settings_secret = settings_path
        .as_deref()
        .and_then(store::settings_secret_sha256);
    let config = store::read_config(&paths).ok().flatten();
    let listen = listen_of(config.as_ref());
    // A failure here (a journal that cannot be read now, a lock error)
    // leaves the store on disk to the checks below and the poller, which
    // keeps its source: the proxy recovers once the file is readable.
    let prepare = || -> Result<()> {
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
                } else if let (Some(config), Loaded::Ok(store, digest)) =
                    (&prepared.config, &prepared.loaded)
                    && store::check_floor(store, digest, floor.as_ref(), None) == FloorCheck::Accept
                {
                    // A key imported (or migrated earlier) for the active
                    // provider: the settings follow it to the local secret.
                    match store::migrate_settings_token(store, config) {
                        Ok(true) => {
                            eprintln!(
                                "provider store: Claude Code settings now use the local secret"
                            )
                        }
                        Ok(false) => {}
                        Err(error) => {
                            eprintln!(
                                "provider store: Claude Code settings not migrated: {error:#}"
                            )
                        }
                    }
                }
            }
            None => eprintln!(
                "provider store: busy (another {} command is running); using the store on disk",
                bin()
            ),
        }
        Ok(())
    };
    if let Err(error) = prepare() {
        eprintln!("provider store: startup recovery failed: {error:#}; using the store on disk");
    }
    // 3–4: the store on disk against the floor (the settings token only
    // when no floor is recorded).
    let loaded = store::load(&paths.store, listen);
    let refused = |kind: &str, store: Option<(&Store, &str)>| RefusedBlock {
        store_id: store.map(|(store, _)| store.store_id.clone()),
        revision: store.map(|(store, _)| store.revision),
        store_sha256: store.map(|(_, digest)| digest.to_string()),
        reason: kind.to_string(),
    };
    // Only the floor read from disk is history: the store read here is a
    // candidate, applied (and only then recorded) once this process holds
    // the receipt lock and re-read it.
    let trusted = floor.clone();
    let mut last_refused = None;
    let (routes, store) = match loaded {
        Loaded::Missing => (
            ActiveRoutes::with_status(if store::never_enabled(&paths) {
                StoreStatus::Inactive
            } else {
                StoreStatus::Unknown
            }),
            None,
        ),
        Loaded::Ok(store, digest) => {
            let settings = if floor.is_none() {
                settings_secret.clone()
            } else {
                None
            };
            match store::check_floor(&store, &digest, floor.as_ref(), settings.as_deref()) {
                FloorCheck::Accept => {
                    match ActiveRoutes::from_loaded(
                        &store,
                        &digest,
                        settings_path.as_deref().is_none_or(|path| {
                            store::settings_has_local_token(path).unwrap_or(true)
                        }),
                    ) {
                        Ok(routes) => (routes, Some(store)),
                        Err(error) => {
                            eprintln!("provider store: not applied: {error:#}");
                            last_refused = Some(refused("corrupt", Some((&store, &digest))));
                            (
                                ActiveRoutes::with_status(StoreStatus::Broken(
                                    "corrupt".to_string(),
                                )),
                                None,
                            )
                        }
                    }
                }
                FloorCheck::Restored(kind) => {
                    eprintln!("provider store: {}", store::restored_message(kind));
                    last_refused = Some(refused(kind, Some((&store, &digest))));
                    (
                        ActiveRoutes::with_status(StoreStatus::Broken(
                            "store_restored".to_string(),
                        )),
                        None,
                    )
                }
            }
        }
        other => {
            let reason = other.broken_reason().unwrap_or_default();
            last_refused = Some(refused(
                match other {
                    Loaded::FutureSchema(_) => "future_schema",
                    Loaded::Unreadable(_) => "unreadable",
                    _ => "corrupt",
                },
                None,
            ));
            (ActiveRoutes::with_status(StoreStatus::Broken(reason)), None)
        }
    };
    eprintln!("provider store: {}", routes.describe());
    Ok(StartupStore {
        state: StartupState {
            routes,
            trusted,
            last_refused,
            pending_journal: paths.journal.exists(),
        },
        store,
        source: StoreSource {
            paths,
            listen,
            settings_path,
        },
    })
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
    state: StartupState,
    store: Option<Box<Store>>,
    source: StoreSource,
}

impl StartupStore {
    /// The runtime, with the Claude Desktop guard computed from `claude`:
    /// exactly the route the proxy state is built from.
    pub(crate) fn into_runtime(self, claude: Option<&ProviderCredential>) -> ProfileRuntime {
        let desktop_block = provider_profiles::desktop_block(
            self.store.as_deref(),
            claude.map(|route| (route.base_url.as_str(), route.api_key.as_str())),
        );
        ProfileRuntime::started(self.state, desktop_block, Some(self.source))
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
        Loaded::Ok(store, digest) => {
            report.ok("provider store", format!("revision {}", store.revision));
            if let Some(kind) = store::restored_kind(&paths, store, digest) {
                report.error("provider store", store::restored_message(kind));
            }
            // Saved vs applied, from the proxy's authenticated state.
            match config.as_ref().map(probe_state) {
                Some(Probe::State(receipt)) => {
                    let applied = &receipt.applied;
                    let line = format!(
                        "run {} applies revision {} ({}){}{}",
                        receipt.run_id,
                        applied.revision,
                        applied.status,
                        receipt
                            .last_refused
                            .as_ref()
                            .map(|refused| format!(
                                "; refused revision {} ({})",
                                refused.revision.map_or("?".to_string(), |r| r.to_string()),
                                refused.reason
                            ))
                            .unwrap_or_default(),
                        if paths.journal.exists() {
                            "; an interrupted operation is pending"
                        } else {
                            ""
                        }
                    );
                    let same = applied.store_id.as_deref() == Some(store.store_id.as_str())
                        && applied.revision == store.revision
                        && applied.store_sha256.as_deref() == Some(digest.as_str());
                    if same {
                        report.ok("applied by the proxy", line);
                    } else {
                        report.warn("applied by the proxy", line);
                    }
                    let user = store::current_user();
                    if receipt.user != user && receipt.user != "unknown" && user != "unknown" {
                        report.error(
                            "proxy user",
                            format!(
                                "the background proxy runs as another account ({}); it cannot read providers.json",
                                receipt.user
                            ),
                        );
                    }
                }
                Some(Probe::NotRunning) | None => {
                    report.ok("applied by the proxy", "the proxy is not running")
                }
                Some(Probe::Unsupported) => report.warn(
                    "applied by the proxy",
                    format!(
                        "the running proxy does not report its state; restart it (`{bin} restart`)"
                    ),
                ),
                Some(Probe::Foreign(detail)) => report.error(
                    "applied by the proxy",
                    format!("the listener is not this environment's proxy ({detail})"),
                ),
                Some(Probe::Error(detail)) => {
                    report.warn("applied by the proxy", format!("state unknown ({detail})"))
                }
            }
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
        format!("the running proxy applies a saved change within seconds; Claude Desktop follows a switch only after `{bin} restart`"),
    );
    report.ok(
        "restore detection",
        "a providers.json older than the applied one is refused; providers.json, providers.applied.json and the Claude settings restored together from one backup are accepted as they are",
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

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            store_id: "s1".to_string(),
            revision: 5,
            digest: "d5".to_string(),
            profile: None,
        }
    }

    fn state(store_id: &str, revision: u64, digest: &str, user: &str) -> Probe {
        Probe::State(Box::new(store::StateResponse {
            schema: 1,
            run_id: "r".to_string(),
            user: user.to_string(),
            applied: store::AppliedBlock {
                store_id: Some(store_id.to_string()),
                revision,
                store_sha256: Some(digest.to_string()),
                active_profile: Some("c_000000000001".to_string()),
                status: "active".to_string(),
            },
            last_refused: None,
        }))
    }

    /// §8.2 `a_b_a_between_polls_reports_superseded`: B committed, then A
    /// before the proxy polled: B's waiter sees a later revision of the
    /// same store and reports it as superseded (never "B applied", never
    /// "B was not applied"), exit 3.
    #[test]
    fn a_b_a_between_polls_reports_superseded() {
        let user = "uid:1";
        let waited = judge(&state("s1", 6, "d6", user), &target(), user).unwrap();
        assert_eq!(
            waited,
            Waited::Superseded {
                revision: 6,
                active_profile: Some("c_000000000001".to_string())
            }
        );
        let line = result_line("B", &target(), &waited);
        assert_eq!(line.code, 3);
        assert!(
            line.text
                .contains("revision 5 已被后续操作取代（当前 revision 6"),
            "{}",
            line.text
        );
        assert!(!line.text.contains("已切换到"), "{}", line.text);
        // An older revision or another store is still pending.
        assert_eq!(judge(&state("s1", 4, "d4", user), &target(), user), None);
        assert_eq!(judge(&state("s2", 9, "d9", user), &target(), user), None);
        // Exactly the target triple: applied.
        assert_eq!(
            judge(&state("s1", 5, "d5", user), &target(), user),
            Some(Waited::Applied)
        );
        // Same revision, other bytes: never applied.
        assert_eq!(judge(&state("s1", 5, "dX", user), &target(), user), None);
        let line = result_line("A", &target(), &Waited::Applied);
        assert_eq!(
            (line.code, line.text.as_str()),
            (0, "已切换到 A（revision 5，代理已生效）")
        );
    }

    /// §8.2: the already-active check compares the full triple.
    #[test]
    fn already_active_compares_full_triple() {
        let applied = store::AppliedBlock {
            store_id: Some("s1".to_string()),
            revision: 4,
            store_sha256: Some("d4".to_string()),
            active_profile: Some("c_000000000001".to_string()),
            status: "active".to_string(),
        };
        let line = already_active_line("A", &target(), &Waited::TimedOut(Some(applied)));
        assert_eq!(line.code, 3);
        assert!(
            line.text
                .contains("A 已在磁盘选中（revision 5），但代理当前生效的是 s1/revision 4/active"),
            "{}",
            line.text
        );
        let line = already_active_line("A", &target(), &Waited::Applied);
        assert_eq!(
            (line.code, line.text.as_str()),
            (0, "A 已是当前配置，代理已生效（revision 5）")
        );
        // A later revision, even with the same profile id: not success.
        let line = already_active_line(
            "A",
            &target(),
            &Waited::Superseded {
                revision: 6,
                active_profile: Some("c_000000000001".to_string()),
            },
        );
        assert_eq!(line.code, 3, "{}", line.text);
        assert!(
            line.text.contains("但代理当前生效的是 revision 6"),
            "{}",
            line.text
        );
        // The triple alone is not enough when the profile differs.
        let mut with_profile = target();
        with_profile.profile = Some("c_000000000009".to_string());
        assert_eq!(
            judge(&state("s1", 5, "d5", "uid:1"), &with_profile, "uid:1"),
            None
        );
        let line = already_active_line("A", &target(), &Waited::NotRunning);
        assert_eq!(line.code, 0);
        assert!(line.text.contains("代理未运行"));
    }

    /// §8.2: a proxy that runs as another user is reported, never waited
    /// on as applied.
    #[test]
    fn user_identity_mismatch_reported() {
        let waited = judge(&state("s1", 5, "d5", "uid:4242"), &target(), "uid:1").unwrap();
        assert_eq!(waited, Waited::UserMismatch("uid:4242".to_string()));
        let line = result_line("A", &target(), &waited);
        assert_eq!(line.code, 3);
        assert!(
            line.text
                .contains("the background proxy runs as another account (uid:4242)"),
            "{}",
            line.text
        );
    }

    #[test]
    fn refusal_of_the_target_and_other_outcomes() {
        let user = "uid:1";
        let Probe::State(mut receipt) = state("s1", 4, "d4", user) else {
            unreachable!()
        };
        receipt.last_refused = Some(RefusedBlock {
            store_id: Some("s1".to_string()),
            revision: Some(5),
            store_sha256: Some("d5".to_string()),
            reason: "digest_conflict".to_string(),
        });
        assert_eq!(
            judge(&Probe::State(receipt), &target(), user),
            Some(Waited::Refused("digest_conflict".to_string()))
        );
        assert_eq!(
            judge(&Probe::NotRunning, &target(), user),
            Some(Waited::NotRunning)
        );
        assert_eq!(judge(&Probe::Error("x".into()), &target(), user), None);
        assert!(matches!(
            judge(&Probe::Unsupported, &target(), user),
            Some(Waited::Unconfirmed(_))
        ));
        let line = result_line("A", &target(), &Waited::NotRunning);
        assert_eq!(line.code, 0);
        assert_eq!(
            line.text,
            "已在磁盘选中 A（revision 5）；代理未运行，启动后生效"
        );
        for waited in [
            Waited::Refused("corrupt".into()),
            Waited::TimedOut(None),
            Waited::Foreign("x".into()),
        ] {
            let line = result_line("A", &target(), &waited);
            assert_eq!(line.code, 3);
            assert!(
                line.text
                    .starts_with("已保存（revision 5），但代理未确认生效：")
            );
        }
    }

    /// Review B2 blocker 6: a config that cannot be read, or an address
    /// that does not parse, is never "not running".
    #[test]
    fn unreadable_config_or_address_is_unconfirmed() {
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        assert!(matches!(
            wait_applied_until(Err(anyhow::anyhow!("denied")), &target(), deadline, &|| {
                false
            }),
            Waited::Unconfirmed(_)
        ));
        assert!(matches!(
            wait_applied_until(Ok(None), &target(), deadline, &|| false),
            Waited::Unconfirmed(_)
        ));
        let config: AppConfig = serde_json::from_value(serde_json::json!({
            "version": crate::CONFIG_VERSION.get(), "base_url": "http://127.0.0.1:9",
            "api_key": "k", "listen": "not-an-address", "ca_cert_path": "/x", "ca_key_path": "/y"
        }))
        .unwrap();
        let waited = wait_applied_until(Ok(Some(config)), &target(), deadline, &|| false);
        assert!(matches!(waited, Waited::Unconfirmed(_)), "{waited:?}");
        assert_eq!(result_line("A", &target(), &waited).code, 3);
    }

    /// Review B2 round 2 (E): a CA path that is not a regular file (a FIFO
    /// without a writer would block any read) is reported before the wait,
    /// never opened.
    #[cfg(unix)]
    #[test]
    fn a_ca_path_that_is_not_a_regular_file_is_unconfirmed() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("ca.crt");
        let path = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        let config: AppConfig = serde_json::from_value(serde_json::json!({
            "version": crate::CONFIG_VERSION.get(), "base_url": "http://127.0.0.1:9",
            "api_key": "k", "listen": "127.0.0.1:1", "ca_cert_path": fifo, "ca_key_path": "/y"
        }))
        .unwrap();
        let started = std::time::Instant::now();
        let waited = wait_applied_until(
            Ok(Some(config)),
            &target(),
            started + Duration::from_secs(8),
            &|| false,
        );
        assert!(
            matches!(&waited, Waited::Unconfirmed(reason) if reason.contains("not a regular file")),
            "{waited:?}"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn adopt_restored_parses_in_either_position() {
        for words in [
            ["use", "A", "--adopt-restored"],
            ["use", "--adopt-restored", "A"],
        ] {
            let args: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            assert!(matches!(
                parse("profile", &args).unwrap(),
                ProfileCommand::ProfileUse { reference, adopt_restored: true } if reference == "A"
            ));
        }
    }
}
