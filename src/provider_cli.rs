//! Provider profiles on the command line: `provider list/add/rm`,
//! `profile list/use`, the `init` hook (one-click slot dedupe), the locked
//! `config.json` writers, the proxy startup (recovery, migration, import,
//! settings migration), the launcher secret and the doctor lines.
//!
//! A saved change reaches a running proxy through its read-only poller;
//! the commands wait (bounded) for the proxy's authenticated state to show
//! the committed store, and report what applies.

use super::*;
use crate::model_map::Tier as MapTier;

// A child module: it uses this file's locked writer and wait helpers.
pub(crate) mod rotate_secret;

use crate::env_context::EnvContext;
use crate::provider_profiles::{
    ActiveRoutes, ProfileRuntime, StartupState, StoreSource, StoreStatus, bin,
};
use crate::provider_store::{
    self as store, AuthStyle, EgressSetting, FloorCheck, Loaded, Op, RefusedBlock, Secret,
    SettingsStep, Source, Store, StoreCtx, StorePaths, Template, Trusted,
};
use crate::provider_tx as tx;

const PROFILE_USAGE_TAIL: &str = "\
Provider profiles (Claude Code):
  {bin} provider list [--json]                                     # list saved providers (keys are never shown)
  {bin} provider add [--template official|custom] [--name <name>] [--base-url <url>]
                     (--api-key <key> | --api-key-stdin) [--auth bearer|x-api-key]
                     [--egress inherit|system|direct|http://host:port] [--use]
  {bin} provider rm <id|name>                                      # remove a provider that is not in use
  {bin} profile list [--json]                                      # list profiles; * marks the active one
  {bin} profile use <id|name> [--adopt-restored] [--yes]           # switch Claude Code to a profile
  {bin} profile edit <id|name> [--opus|--sonnet|--haiku|--fable|--default <model>|-|inherit]
                     [--passthrough on|off] [--reset] [--yes]      # model names a profile sends (- keeps the name)
";

/// The `ui` line of the usage tail (feature `ui`).
#[cfg(feature = "ui")]
const PROFILE_USAGE_UI: &str = "  {bin} ui [--no-open]                                             # open the local management page\n";
#[cfg(not(feature = "ui"))]
const PROFILE_USAGE_UI: &str = "";

// No line continuation here: it would drop the leading spaces.
const PROFILE_USAGE_REST: &str = "  {bin} rotate-secret                                              # replace the local secret in Claude Code settings
                                                                   # (the old one works 30 s more once the proxy applies it;
                                                                   #  exit 0 rotated, 2 refused, 3 saved but not finished)";

/// The usage tail printed after the unchanged usage text.
pub(crate) fn usage_tail() -> String {
    format!("{PROFILE_USAGE_TAIL}{PROFILE_USAGE_UI}{PROFILE_USAGE_REST}").replace("{bin}", bin())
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
        /// Confirms a change of where tiers on several providers send (§5).
        yes: bool,
    },
    ProfileEdit {
        reference: String,
        input: tx::ProfileEditInput,
        yes: bool,
    },
    /// `profile edit` with arguments that do not validate: exit 2 (§7.2).
    ProfileEditInvalid(String),
    /// `ui`: the local management page.
    #[cfg(feature = "ui")]
    Ui {
        no_open: bool,
    },
    /// `rotate-secret` (see `rotate_secret.rs`).
    RotateSecret,
}

/// Parses `ui [--no-open]`.
#[cfg(feature = "ui")]
pub(crate) fn parse_ui(args: &[String]) -> Result<ProfileCommand> {
    match args {
        [] => Ok(ProfileCommand::Ui { no_open: false }),
        [flag] if flag == "--no-open" => Ok(ProfileCommand::Ui { no_open: true }),
        [other, ..] => bail!(
            "Unknown option for `{} ui`: {}\n\n{}\n\n{}",
            bin(),
            other.split('=').next().unwrap_or_default(),
            "usage:",
            usage_tail()
        ),
    }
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
        ("profile", ["use", rest @ ..]) => {
            let mut reference = None;
            let (mut adopt_restored, mut yes) = (false, false);
            for word in rest {
                match *word {
                    "--adopt-restored" if !adopt_restored => adopt_restored = true,
                    "--yes" if !yes => yes = true,
                    other if !other.starts_with("--") && reference.is_none() => {
                        reference = Some(other.to_string())
                    }
                    _ => bail!(
                        "Unexpected argument for `{} profile use`\n{}",
                        bin(),
                        usage()
                    ),
                }
            }
            let Some(reference) = reference else {
                bail!("Missing profile for `{} profile use`\n{}", bin(), usage());
            };
            Ok(ProfileCommand::ProfileUse {
                reference,
                adopt_restored,
                yes,
            })
        }
        ("profile", ["edit", rest @ ..]) => Ok(parse_edit(rest).unwrap_or_else(|error| {
            ProfileCommand::ProfileEditInvalid(format!("{error}\n{}", usage()))
        })),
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

/// Parses the words after `profile edit`.
fn parse_edit(words: &[&str]) -> Result<ProfileCommand> {
    let bin = bin();
    let mut reference = None;
    let mut input = tx::ProfileEditInput::default();
    let mut yes = false;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut value = |name: &str| -> Result<String> {
            words
                .next()
                .map(|value| value.to_string())
                .with_context(|| format!("Missing value for {name}"))
        };
        let tier = match *word {
            "--opus" => Some(MapTier::Opus),
            "--sonnet" => Some(MapTier::Sonnet),
            "--haiku" => Some(MapTier::Haiku),
            "--fable" => Some(MapTier::Fable),
            "--default" => Some(MapTier::Default),
            _ => None,
        };
        if let Some(tier) = tier {
            if input.tiers.iter().any(|(seen, _)| *seen == tier) {
                bail!("{word} is given twice");
            }
            let model = value(word)?;
            if model.starts_with("--") {
                bail!("Missing value for {word}");
            }
            let edit = match model.as_str() {
                "-" => tx::TierEdit::Set(None),
                // `--default inherit` is refused with the profile (exit 2).
                "inherit" => tx::TierEdit::Remove,
                // Checked with the whole profile (exit 2).
                _ => tx::TierEdit::Set(Some(model)),
            };
            input.tiers.push((tier, edit));
            continue;
        }
        match *word {
            "--passthrough" if input.passthrough.is_none() => {
                input.passthrough = Some(match value("--passthrough")?.as_str() {
                    "on" => true,
                    "off" => false,
                    _ => bail!("--passthrough takes on or off"),
                })
            }
            "--reset" if !input.reset => input.reset = true,
            "--yes" if !yes => yes = true,
            other if !other.starts_with("--") && reference.is_none() => {
                reference = Some(other.to_string())
            }
            // Only the option's name.
            other => bail!(
                "Unexpected argument for `{bin} profile edit`: {}",
                other.split('=').next().unwrap_or_default()
            ),
        }
    }
    let Some(reference) = reference else {
        bail!("Missing profile for `{bin} profile edit`");
    };
    if input.reset && (input.passthrough.is_some() || !input.tiers.is_empty()) {
        bail!("--reset cannot be combined with other changes");
    }
    if !input.reset && input.passthrough.is_none() && input.tiers.is_empty() {
        bail!("nothing to change: give a tier, --passthrough or --reset");
    }
    Ok(ProfileCommand::ProfileEdit {
        reference,
        input,
        yes,
    })
}

/// Prints `message`, flushes, and exits with `code` (2 validation, 3 not
/// applied).
fn exit_with(code: i32, message: &str) -> ! {
    if code == 3 {
        println!("{message}");
    } else {
        svc_log!("{message}");
    }
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code)
}

fn listen_of(config: Option<&AppConfig>) -> Option<SocketAddr> {
    config.and_then(|config| config.listen.parse().ok())
}

/// An unreadable reason that is another account owning the store or its
/// directory (`private_file`'s reason and messages).
fn foreign_owner(reason: &str) -> bool {
    reason == "foreign_owner"
        || reason.contains("is owned by another user")
        || reason.contains("is owned by another account")
}

fn load_failure(loaded: &Loaded) -> Option<String> {
    let bin = bin();
    match loaded {
        // Another user's store (or directory): never "fix its owner", which
        // would make someone else's keys this user's.
        Loaded::Unreadable(reason) if foreign_owner(reason) => Some(format!(
            "providers.json is unreadable ({reason}): this data belongs to another user; run {bin} as that user"
        )),
        Loaded::Unreadable(reason) => Some(format!(
            "providers.json is unreadable ({reason}); if this data is yours, fix its permissions and rerun; if it belongs to another user, run {bin} as that user"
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
    paths: StoreCtx,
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
        let paths = StoreCtx::current()?;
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
            // aside (never replayed) by the adoption itself, once confirmed.
            refuse_while_reconciling(&paths, &prepared);
        } else {
            refuse_while_pending(&paths, &prepared);
        }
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
    /// Never the first schema 2 store (only `profile edit` writes that,
    /// after the capabilities check).
    fn commit(&self, op: Op, next: Store) -> Result<store::CommitOutcome> {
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
        let outcome = tx::commit(
            &self.paths,
            current,
            &self.config,
            op,
            next,
            if first {
                SettingsStep::WriteLocalSecret
            } else {
                SettingsStep::None
            },
            store::FloorRead::Repair,
            tx::Upgrade::Refuse,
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

/// [`refuse_while_pending`] without the journal check (an adoption of a
/// restored store sets that journal aside itself).
fn refuse_while_reconciling(paths: &StorePaths, prepared: &store::Prepared) {
    if prepared.recovery.refuse_writes {
        exit_with(
            3,
            &format!(
                "the provider store and config.json disagree; run `{} init …` first",
                bin()
            ),
        );
    }
    let _ = paths;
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
    paths: StoreCtx,
    _providers_lock: fs::File,
    op: Op,
}

impl ConfigWriter {
    /// `None` with profiles off. The caller holds the initialization lock.
    pub(crate) fn open(op: Op) -> Result<Option<Self>> {
        if crate::policy().claude_routing == crate::ClaudeRouting::Preserve {
            return Ok(None);
        }
        let paths = StoreCtx::current()?;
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
    paths: StoreCtx,
    _providers_lock: fs::File,
    current: Option<(Box<Store>, String)>,
    next: Store,
    profile_name: String,
    /// No local secret existed before this init (judged before migration).
    first_secret: bool,
    /// The slot's profile needed the cross-provider confirmation: the
    /// current choice stayed, and config.json follows it, not the slot.
    kept_selection: bool,
}

impl InitSession {
    /// This init publishes a local secret for the first time: a proxy
    /// started before it (or an older program) may still forward the
    /// settings token unchanged.
    pub(crate) fn first_secret(&self) -> bool {
        self.first_secret
    }

    /// When the slot's profile was not enabled (§5, the current choice
    /// stays): config.json's Claude route for the kept choice.
    pub(crate) fn kept_projection(&self) -> Option<Option<ProviderCredential>> {
        self.kept_selection.then(|| self.next.projection())
    }
}

pub(crate) struct InitCommitted {
    name: String,
    target: Target,
}

impl InitSession {
    pub(crate) fn open(base_url: &str, api_key: &str) -> Result<Self> {
        let bin = bin();
        // Any program's local secret, before anything is opened or written.
        if let Some(message) = crate::local_secret_key_refusal(api_key) {
            exit_with(2, &message);
        }
        let paths = StoreCtx::current()?;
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
        let mut profile_name = next.profile(&profile).expect("profile").name.clone();
        let mut kept_selection = false;
        // §5: init cannot ask (installers run it); a profile whose tiers
        // are on several providers is not enabled by it. The key is still
        // updated; the current choice stays.
        if store::needs_route_confirmation(current.as_ref().map(|(store, _)| &**store), &next) {
            let kept = current
                .as_ref()
                .and_then(|(store, _)| store.active.claude.clone());
            println!(
                "配置 {profile_name} 的档位分属多个服务商，init 不会启用它，保持当前选择；确认后运行：{} --yes",
                command_line(&["profile", "use", &profile])
            );
            next.active.claude = kept.clone();
            kept_selection = true;
            profile_name = kept
                .and_then(|id| next.profile(&id).map(|profile| profile.name.clone()))
                .unwrap_or_else(|| "无".to_string());
        }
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
            kept_selection,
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
    #[cfg(feature = "ui")]
    if !brief_output() {
        println!("管理服务商：运行 {} ui", bin());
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
            yes,
        } => use_profile(&reference, adopt_restored, yes),
        ProfileCommand::ProfileEdit {
            reference,
            input,
            yes,
        } => edit_profile(&reference, &input, yes),
        ProfileCommand::ProfileEditInvalid(message) => exit_with(2, &message),
        #[cfg(feature = "ui")]
        ProfileCommand::Ui { no_open } => crate::ui::run(no_open),
        ProfileCommand::RotateSecret => rotate_secret::run(),
    }
}

/// `****` and the last four characters; a key shorter than 12 characters
/// is masked completely (as uninstall masks keys).
fn last4(secret: &Secret) -> String {
    crate::redact::last4(secret.expose())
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

/// A store read by [`read_only_store`]; `digest` is `None` for a pending
/// migration (not saved yet).
struct ReadOnlyStore {
    paths: StoreCtx,
    config: Option<AppConfig>,
    store: Box<Store>,
    digest: Option<String>,
}

/// Read-only: no lock, no recovery; a store that cannot be read is an error.
/// With no store yet, the store that the next proxy start or provider/profile
/// change migrates from a legacy `config.json` route is returned without a
/// digest; nothing is written here.
fn read_only_store() -> Result<ReadOnlyStore> {
    let bin = bin();
    let paths = StoreCtx::current()?;
    let config = store::read_config(&paths).ok().flatten();
    let loaded = store::load(&paths.store, listen_of(config.as_ref()));
    if let Some(message) = load_failure(&loaded) {
        bail!(message);
    }
    match loaded {
        Loaded::Ok(store, digest) => Ok(ReadOnlyStore {
            paths,
            config,
            store,
            digest: Some(digest),
        }),
        loaded => match store::pending_migration(&paths, &loaded, config.as_ref()) {
            Some(pending) => Ok(ReadOnlyStore {
                paths,
                config,
                store: Box::new(pending),
                digest: None,
            }),
            None => bail!("no providers are saved yet; run `{bin} init` first"),
        },
    }
}

/// Why a legacy route is listed although no store is saved yet.
fn pending_migration_text() -> String {
    format!(
        "the Claude route in config.json (saved by an earlier version) moves into the provider store when the proxy starts (`{}`) or on the next provider/profile change",
        command_line(&["start"])
    )
}

/// The lines after a list: saved vs applied and a config.json notice, or
/// for a pending migration (nothing saved, no ids yet) why it is listed.
fn list_footer(store: &Store, digest: Option<&str>, config: Option<&AppConfig>) {
    let Some(digest) = digest else {
        println!("not saved yet: {}", pending_migration_text());
        return;
    };
    println!("{}", saved_line(store, digest, config));
    if let Some(notice) = config.and_then(|config| mismatch_notice(store, config)) {
        println!("{notice}");
    }
}

fn list(providers: bool, json: bool) -> Result<()> {
    let ReadOnlyStore {
        paths,
        config,
        store,
        digest,
    } = read_only_store()?;
    match &digest {
        // §1.9: provider/profile commands refuse a store that looks restored
        // (exit 1, also with --json); only `profile use --adopt-restored`
        // accepts it.
        Some(digest) => {
            if let Some(kind) = store::restored_kind(&paths, &store, digest) {
                exit_with(1, &store::restored_message(kind));
            }
        }
        // --json lists what is saved (ids and a revision a script can use);
        // a pending migration has neither yet.
        None if json => bail!(
            "no providers are saved yet: {}; --json lists saved providers only",
            pending_migration_text()
        ),
        None => {}
    }
    // A pending migration's ids are drawn again when it is saved.
    let id = |row: &Value| match digest {
        Some(_) => row["id"].as_str().unwrap_or_default().to_string(),
        None => "(pending)".to_string(),
    };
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
                    "tiers": tier_refs(&store, &provider.id),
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
                id(row),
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
        list_footer(&store, digest.as_deref(), config.as_ref());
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
                "passthrough": profile.passthrough,
                "tiers": tiers_json(&store, profile),
                "preview": preview_json(profile),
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
    for (row, profile) in rows.iter().zip(&store.profiles) {
        let text = |key: &str| row[key].as_str().unwrap_or_default().to_string();
        println!(
            "{} {:<15} {:<20} {:<20} {}",
            if row["active"] == true { "*" } else { " " },
            id(row),
            text("name"),
            text("provider"),
            text("url")
        );
        // A profile that maps: where each tier sends.
        if !profile.is_trivial() {
            for line in store::describe_tiers(&store, profile) {
                println!("      {line}");
            }
        }
    }
    list_footer(&store, digest.as_deref(), config.as_ref());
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

/// `[{profile, tier}]`: every tier that sends to `provider_id` (a family
/// tier without an override sends to the default tier's provider).
fn tier_refs(store: &Store, provider_id: &str) -> Vec<Value> {
    let mut refs = Vec::new();
    for profile in &store.profiles {
        let mapping = profile.mapping();
        for tier in MapTier::ALL {
            if mapping.effective(tier).provider == provider_id {
                refs.push(serde_json::json!({"profile": profile.name, "tier": tier.key()}));
            }
        }
    }
    refs
}

/// Each tier of `profile`: its provider, the model it sends (`null`: the
/// requested name) and whether it is an override.
fn tiers_json(store: &Store, profile: &store::Profile) -> Value {
    let mapping = profile.mapping();
    let mut tiers = serde_json::Map::new();
    for tier in MapTier::ALL {
        let effective = mapping.effective(tier);
        tiers.insert(
            tier.key().to_string(),
            serde_json::json!({
                "provider": effective.provider,
                "provider_name": store.provider(effective.provider).map(|p| p.name.clone()),
                "model": effective.model,
                "override": tier != MapTier::Default && mapping.tier(tier).is_some(),
            }),
        );
    }
    Value::Object(tiers)
}

/// Names the saved-profile preview shows (§7.1, from §10).
pub(crate) const PREVIEW_NAMES: [&str; 6] = [
    "claude-opus-5-5",
    "claude-sonnet-5-5",
    "claude-haiku-5-5",
    "claude-haiku-4-5-20251001",
    "claude-fable-5-2",
    "other-model-name",
];

/// What the proxy does with each preview name under `profile` (the same
/// decision requests get).
fn preview_json(profile: &store::Profile) -> Vec<Value> {
    let mapping = profile.mapping();
    PREVIEW_NAMES
        .iter()
        .map(
            |name| match crate::model_map::plan::preview(&mapping, name) {
                Ok(preview) => serde_json::json!({
                    "model": name,
                    "tier": preview.tier.key(),
                    "provider": preview.provider,
                    "sent": preview.model,
                    "rule": match preview.rule {
                        crate::model_map::decide::Rule::Mapped => "mapped",
                        crate::model_map::decide::Rule::AlreadyTarget => "already_target",
                        crate::model_map::decide::Rule::Passthrough => "passthrough",
                    },
                }),
                Err(rejection) => serde_json::json!({
                    "model": name,
                    "refused": rejection.kind(),
                }),
            },
        )
        .collect()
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
    let input = tx::AddInput {
        template: args.template.clone(),
        name: args.name.clone(),
        base_url: args.base_url.clone(),
        auth: args.auth.clone(),
        egress: args.egress.clone(),
    };
    let fields = tx::add_fields(&input).unwrap_or_else(|error| exit_with(2, &error.cli_message()));
    let key = read_api_key(&args)?;
    if let Err(error) = tx::check_key(&key) {
        exit_with(2, &error.cli_message());
    }
    let _initialization_lock = lock_initialization()?;
    let writer = Writer::open()?;
    let tx::Added { next, name, .. } =
        tx::add(&writer.store, &fields, &key, args.activate, writer.listen())
            .unwrap_or_else(|error| exit_with(2, &error.cli_message()));
    // The first activation publishes a first local secret (see
    // `Writer::commit`): the single service holds the environment first.
    let mut hold = if writer.store.active.claude.is_none() && next.active.claude.is_some() {
        crate::service_ops::SingleInit::for_provider_write()?
    } else {
        None
    };
    if let Some(hold) = hold.as_mut() {
        hold.before_secret()?;
    }
    let outcome = writer.commit(Op::ProviderAdd, next)?;
    let profile_name = name.clone();
    drop(writer);
    drop(_initialization_lock);
    if let Some(hold) = hold {
        hold.after_provider_write()?;
    }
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
    let next = tx::remove(&writer.store, &provider.id)
        .unwrap_or_else(|error| exit_with(2, &error.cli_message()));
    let cascaded = tx::cascaded_profiles(&writer.store, &provider.id);
    if !cascaded.is_empty() {
        println!(
            "also removing the profiles that use {}: {}",
            provider.name,
            cascaded.join(", ")
        );
    }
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

/// §5: a change of where the active profile sends, when its tiers (before
/// or after) are on several providers, is confirmed before the commit:
/// `--yes`, or a question on an interactive terminal. Without either the
/// current choice stays and the explicit command is printed (`false`).
fn confirm_route_change(current: Option<&Store>, next: &Store, yes: bool, command: &str) -> bool {
    println!("此操作会改变 Claude Code 请求按档位发往的服务商：");
    println!("  之前：");
    match current {
        Some(current) => {
            for line in store::describe_active_tiers(current) {
                println!("    {line}");
            }
        }
        None => println!("    未知（恢复的存储不是代理当前使用的路由）"),
    }
    println!("  之后：");
    for line in store::describe_active_tiers(next) {
        println!("    {line}");
    }
    println!(
        "每个请求按它的模型名发往对应档的服务商：主对话（完整对话、system、tools；`/model` 切换主模型后整段对话随之改发）、子代理（其提示和工具结果，可能含文件内容）、count_tokens（messages 与 tools）、quota 探测（固定文本）。换了服务商的请求没有原来的 prompt 缓存，缓存会重新建立，可能多花钱；AITP 不对任何服务商的缓存作承诺。跨服务商复用 thinking 签名未经验证，上游报错原样返回，绝不换服务商重试。"
    );
    if yes {
        return true;
    }
    use std::io::IsTerminal;
    if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        print!("继续？[y/N] ");
        let _ = std::io::stdout().flush();
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_ok()
            && matches!(answer.trim(), "y" | "Y" | "yes" | "YES")
        {
            return true;
        }
        println!("未修改，保持当前选择。");
        return false;
    }
    println!("未修改，保持当前选择。确认后运行：{command} --yes");
    false
}

fn use_profile(reference: &str, adopt_restored: bool, yes: bool) -> Result<()> {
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
            (&profile.id, &profile.name),
            kind,
            yes,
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
            (&profile.id, &profile.name),
            "requested",
            yes,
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
    let tx::UsePlan::Switch(next) = tx::use_profile(&writer.store, &profile.id) else {
        unreachable!("an already selected profile returned above");
    };
    if store::needs_route_confirmation(Some(&writer.store), &next)
        && !confirm_route_change(
            Some(&writer.store),
            &next,
            yes,
            &command_line(&["profile", "use", &profile.id]),
        )
    {
        drop(writer);
        drop(_initialization_lock);
        exit_with(3, "未切换（需要确认）");
    }
    let outcome = writer.commit(Op::Switch, *next)?;
    drop(writer);
    drop(_initialization_lock);
    println!("下一次请求会把已有的对话历史发给新服务商，prompt 缓存会重新建立，可能多花钱。");
    let target = Target::of(&outcome);
    finish(result_line(&profile.name, &target, &wait_applied(&target)));
    Ok(())
}

/// `profile edit` (§7.2): the model names a profile sends and
/// `passthrough`. Saved as a pure mapping change (`switch`, no config or
/// settings step); a first schema 2 store asks the running proxy first and
/// waits for it after (§2.4).
fn edit_profile(reference: &str, input: &tx::ProfileEditInput, yes: bool) -> Result<()> {
    let bin = bin();
    let initialization_lock = lock_initialization()?;
    let writer = Writer::open()?;
    let profile = match writer.store.find_profile(reference) {
        Ok(profile) => profile.clone(),
        Err(ids) if ids.is_empty() => exit_with(2, &format!("no profile {reference}")),
        Err(ids) => exit_with(
            2,
            &format!("{reference} matches several profiles: {}", ids.join(", ")),
        ),
    };
    let next = match tx::edit_profile(&writer.store, &profile.id, input) {
        Ok(tx::ProfileEditPlan::Commit(next)) => *next,
        Ok(tx::ProfileEditPlan::Unchanged) => {
            println!(
                "{}：未改变（revision {}）",
                profile.name, writer.store.revision
            );
            return Ok(());
        }
        Err(error) => exit_with(2, &error.cli_message()),
    };
    if store::needs_route_confirmation(Some(&writer.store), &next) {
        let command = edit_command(&profile.id, input);
        if !confirm_route_change(Some(&writer.store), &next, yes, &command) {
            drop(writer);
            drop(initialization_lock);
            exit_with(3, "未修改（需要确认）");
        }
    }
    let upgrade = tx::is_schema_upgrade(Some(&writer.store), &next);
    // A proxy that answered the capabilities check must confirm the save; it
    // stopping in between is not "saved only".
    let mut proxy_was_running = false;
    if upgrade {
        // §2.4: an older proxy refuses the whole store and keeps serving the
        // old revision; ask before the first schema 2 store is written.
        match probe_capabilities(&writer.config) {
            Capability::Supported => proxy_was_running = true,
            Capability::NotRunning => {}
            Capability::Undeclared => {
                drop(writer);
                drop(initialization_lock);
                exit_with(
                    3,
                    &format!(
                        "未保存：运行中的代理（该监听器）未声明支持 schema 2，先运行 `{bin} restart`"
                    ),
                );
            }
            Capability::Refused(reason) => {
                drop(writer);
                drop(initialization_lock);
                exit_with(3, &format!("未保存：{reason}"));
            }
        }
    }
    let active = writer.store.active.claude.as_deref() == Some(profile.id.as_str());
    let outcome = tx::commit_mapping(
        &writer.paths,
        (&writer.store, &writer.digest),
        next,
        writer.listen(),
        if upgrade {
            tx::Upgrade::Checked
        } else {
            tx::Upgrade::Refuse
        },
        store::FloorRead::Repair,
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
    drop(writer);
    drop(initialization_lock);
    let target = Target::of(&outcome);
    if !active && !upgrade {
        // Not in the active route: nothing for the proxy to apply now.
        println!(
            "{}：修改已保存（revision {}）",
            profile.name, target.revision
        );
        return Ok(());
    }
    finish(edit_line(
        &profile.name,
        &target,
        &wait_applied(&target),
        proxy_was_running,
    ));
    Ok(())
}

/// The `profile edit` command that repeats `input` (printed for `--yes`).
fn edit_command(profile: &str, input: &tx::ProfileEditInput) -> String {
    let mut words: Vec<String> = vec!["profile".into(), "edit".into(), profile.into()];
    if input.reset {
        words.push("--reset".into());
    }
    for (tier, edit) in &input.tiers {
        words.push(format!("--{}", tier.key()));
        words.push(match edit {
            tx::TierEdit::Set(Some(model)) => model.clone(),
            tx::TierEdit::Set(None) => "-".to_string(),
            tx::TierEdit::Remove => "inherit".to_string(),
        });
    }
    if let Some(passthrough) = input.passthrough {
        words.push("--passthrough".into());
        words.push(if passthrough { "on" } else { "off" }.into());
    }
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    command_line(&words)
}

/// A command of this program for the user's shell: the environment
/// selector in effect, then `words`, each quoted when needed.
fn command_line(words: &[&str]) -> String {
    let mut line = format!("{}{}", bin(), crate::environment_scope::selector_suffix());
    for word in words {
        line.push(' ');
        line.push_str(&shell_quote(word));
    }
    line
}

/// One argument for the shell the setup targets on this platform (POSIX
/// sh; PowerShell on Windows). Only letters, digits and `._:@/=,+-` stay
/// bare (no glob or bracket characters: `model[1m]` is quoted).
fn shell_quote(word: &str) -> String {
    let bare = !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:@/=,+-".contains(&b));
    if bare {
        return word.to_string();
    }
    if cfg!(windows) {
        format!("'{}'", word.replace('\'', "''"))
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// The result line of `profile edit` (§7.1 outcomes; never the switch text).
pub(crate) fn edit_line(
    name: &str,
    target: &Target,
    waited: &Waited,
    proxy_was_running: bool,
) -> ResultLine {
    let revision = target.revision;
    match waited {
        Waited::NotRunning if proxy_was_running => ResultLine {
            text: format!(
                "{name}：已保存（revision {revision}），未确认生效：检查时代理在运行，之后不再应答；运行 `{}` 查看",
                command_line(&["doctor"])
            ),
            code: 3,
        },
        Waited::Applied => {
            ResultLine::ok(format!("{name}：修改已保存，已生效（revision {revision}）"))
        }
        Waited::NotRunning => ResultLine::ok(format!(
            "{name}：仅保存（revision {revision}，代理未运行），启动后生效"
        )),
        Waited::Superseded {
            revision: current, ..
        } => ResultLine {
            text: format!(
                "{name}：revision {revision} 已被更新的修订取代（当前 revision {current}）"
            ),
            code: 3,
        },
        other => ResultLine {
            text: format!(
                "{name}：已保存（revision {revision}），未确认生效：{}；运行 `{} doctor` 查看",
                waited_reason(other),
                bin()
            ),
            code: 3,
        },
    }
}

/// `profile use --adopt-restored` (§2.5): the restored store on disk
/// becomes the truth, above the floor, without its legacy grants, and with
/// a new local secret unless its secret is the trusted one.
fn adopt(
    writer: Writer,
    initialization_lock: fs::File,
    (profile_id, profile_name): (&str, &str),
    kind: &str,
    yes: bool,
) -> Result<()> {
    let floor = store::read_floor(&writer.paths);
    let settings = writer
        .paths
        .claude_paths()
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
    // A restored store is not what the proxy routes by: what it would
    // enable is judged against an unknown route (§5).
    let before = writer.restored.is_none().then_some(&*writer.store);
    if store::needs_route_confirmation(before, &next)
        && !confirm_route_change(
            before,
            &next,
            yes,
            &command_line(&["profile", "use", profile_id, "--adopt-restored"]),
        )
    {
        drop(writer);
        drop(initialization_lock);
        exit_with(3, "未采用（需要确认）");
    }
    // Confirmed: an interrupted operation of the restored state is set
    // aside, never replayed.
    if writer.restored.is_some() && writer.paths.journal.exists() {
        store::quarantine_journal(&writer.paths)?;
        println!(
            "set aside the journal of an interrupted operation (not replayed) as {}.corrupt-<time>",
            writer.paths.journal.display()
        );
    }
    let mut target_config = writer.config.clone();
    target_config.providers.claude = next.projection();
    let config_target = (target_config != writer.config).then_some(&target_config);
    // A new local secret: the single service holds the environment first.
    let mut hold = if keeps_secret {
        None
    } else {
        crate::service_ops::SingleInit::for_provider_write()?
    };
    if let Some(hold) = hold.as_mut() {
        hold.before_secret()?;
    }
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
    if let Some(hold) = hold {
        hold.after_provider_write()?;
    }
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
    pub(crate) fn of(outcome: &store::CommitOutcome) -> Self {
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
    wait_applied_in(&EnvContext::process(), target)
}

/// [`wait_applied`] for the proxy of `env`.
pub(crate) fn wait_applied_in(env: &EnvContext, target: &Target) -> Waited {
    let deadline = std::time::Instant::now() + WAIT_BUDGET;
    let config = env
        .store_paths()
        .and_then(|paths| store::read_config(&paths));
    wait_applied_until(config, target, deadline, &|| write_in_progress(env))
}

/// A refusal seen while a write may still be completing is not final: a
/// journal is pending, or the Claude settings changed within the last
/// seconds (an adopted store is refused until its new secret is there).
fn write_in_progress(env: &EnvContext) -> bool {
    let recent = |path: &Path| {
        fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(3))
    };
    env.store_paths().is_ok_and(|paths| paths.journal.exists())
        || env
            .claude_paths()
            .is_ok_and(|paths| recent(&paths.settings_path))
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
    // The state token comes from the CA key: an unreadable key is a local
    // error, not a proxy that is slow to apply.
    if let Err(reason) = state_token(&config) {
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
pub(crate) fn ca_file_ok(path: &Path) -> std::result::Result<(), String> {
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

/// The state path's token from this environment's CA key (a file only this
/// user can read; read only when it is a regular file of bounded size).
fn state_token(config: &AppConfig) -> std::result::Result<String, String> {
    path_token(config, &crate::local_proxy::state_path())
}

/// The token of the local-only path `path` (state or capabilities), bound
/// to that path.
fn path_token(config: &AppConfig, path: &str) -> std::result::Result<String, String> {
    let key_path = Path::new(&config.ca_key_path);
    ca_file_ok(key_path)?;
    fs::read_to_string(key_path)
        .map(|key| crate::local_proxy::local_path_token(path, &key))
        .map_err(|error| {
            format!(
                "the configured CA file {} cannot be read ({error})",
                key_path.display()
            )
        })
}

/// `GET /.well-known/{bin}-local-proxy/state` through CONNECT
/// `api.anthropic.com:443` and TLS verified against this environment's CA:
/// only a listener holding this environment's CA key can answer, and it
/// answers only a request carrying the token derived from that key.
pub(crate) fn probe_state(config: &AppConfig) -> Probe {
    probe_state_until(config, std::time::Instant::now() + Duration::from_secs(8))
}

/// [`probe_state`] whose every step ends by `deadline`.
pub(crate) fn probe_state_until(config: &AppConfig, deadline: std::time::Instant) -> Probe {
    match probe_local_path(config, deadline, &crate::local_proxy::state_path()) {
        Raw::NotRunning => Probe::NotRunning,
        Raw::Foreign(detail) => Probe::Foreign(detail),
        Raw::Error(detail) => Probe::Error(detail),
        Raw::Answer(200, body) => match store::StateResponse::parse(&body) {
            Some(state) => Probe::State(Box::new(state)),
            None => Probe::Error("the state response is not valid".to_string()),
        },
        Raw::Answer(..) => Probe::Unsupported,
    }
}

/// What one local-only path answered.
enum Raw {
    /// Only a refused TCP connection.
    NotRunning,
    Foreign(String),
    Error(String),
    /// This environment's proxy answered with this status and body.
    Answer(u16, Vec<u8>),
}

/// `GET <path>` through CONNECT `api.anthropic.com:443` and TLS verified
/// against this environment's CA (the configured address, this
/// environment's CA only, the target host name), every step bounded by
/// `deadline`.
fn probe_local_path(config: &AppConfig, deadline: std::time::Instant, path: &str) -> Raw {
    let Ok(address) = config.listen.parse::<SocketAddr>() else {
        return Raw::Error(format!("invalid proxy address {}", config.listen));
    };
    if !address.ip().is_loopback() {
        return Raw::Error(format!(
            "refusing non-loopback proxy address {}",
            config.listen
        ));
    }
    let bound =
        |step: Duration| step.min(deadline.saturating_duration_since(std::time::Instant::now()));
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => return Raw::Error(error.to_string()),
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
                return Raw::NotRunning;
            }
            Ok(Err(error)) => return Raw::Error(format!("connect: {error}")),
            Err(_) => return Raw::Error("connect timed out".to_string()),
        };
        let connect =
            format!("CONNECT {ANTHROPIC_HOST}:443 HTTP/1.1\r\nHost: {ANTHROPIC_HOST}:443\r\n\r\n");
        if let Err(error) = stream.write_all(connect.as_bytes()).await {
            return Raw::Error(format!("CONNECT: {error}"));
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
            Ok(Err(error)) => return Raw::Foreign(format!("no CONNECT answer ({error})")),
            Err(_) => return Raw::Error("CONNECT answer timed out".to_string()),
        }
        match http_status_code(&String::from_utf8_lossy(&head)) {
            Ok(200) => {}
            Ok(status) => return Raw::Foreign(format!("CONNECT answered HTTP {status}")),
            Err(error) => return Raw::Foreign(format!("{error:#}")),
        }
        if let Err(reason) = ca_file_ok(Path::new(&config.ca_cert_path)) {
            return Raw::Error(reason);
        }
        let roots = match load_ca_root_store(Path::new(&config.ca_cert_path)) {
            Ok(roots) => roots,
            Err(error) => return Raw::Error(format!("{error:#}")),
        };
        let tls_config = match rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        {
            Ok(builder) => builder.with_root_certificates(roots).with_no_client_auth(),
            Err(error) => return Raw::Error(error.to_string()),
        };
        let Ok(name) = rustls::pki_types::ServerName::try_from(ANTHROPIC_HOST.to_string()) else {
            return Raw::Error("server name".to_string());
        };
        let mut tls = match timeout(
            bound(step),
            TlsConnector::from(Arc::new(tls_config)).connect(name, stream),
        )
        .await
        {
            Ok(Ok(tls)) => tls,
            Ok(Err(error)) => {
                return Raw::Foreign(format!(
                    "TLS not verified against this environment's CA ({error})"
                ));
            }
            Err(_) => return Raw::Error("TLS handshake timed out".to_string()),
        };
        let token = match path_token(config, path) {
            Ok(token) => token,
            Err(reason) => return Raw::Error(reason),
        };
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: {ANTHROPIC_HOST}\r\n{}: {token}\r\nConnection: close\r\n\r\n",
            crate::local_proxy::STATE_TOKEN_HEADER
        );
        if let Err(error) = tls.write_all(request.as_bytes()).await {
            return Raw::Error(format!("request: {error}"));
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
            Ok(Err(error)) => return Raw::Error(format!("response: {error}")),
            Err(_) => return Raw::Error("response timed out".to_string()),
        }
        let Some(end) = response.windows(4).position(|window| window == b"\r\n\r\n") else {
            return Raw::Error("response has no header end".to_string());
        };
        match http_status_code(&String::from_utf8_lossy(&response[..end])) {
            Ok(status) => Raw::Answer(status, response[end + 4..].to_vec()),
            Err(error) => Raw::Error(format!("{error:#}")),
        }
    })
}

/// The capabilities check before the first schema 2 store is written
/// (§2.4).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Capability {
    /// This environment's proxy, as this user, reads schema 2.
    Supported,
    /// Only a refused TCP connection: saved only, applied at the next start.
    NotRunning,
    /// 204: the listener has not declared that it reads schema 2 (an older
    /// version, or profiles off).
    Undeclared,
    /// Anything else: refused, with the reason.
    Refused(String),
}

/// Asks the running proxy which store schemas it reads (§2.4).
pub(crate) fn probe_capabilities(config: &AppConfig) -> Capability {
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    if let Err(reason) = ca_file_ok(Path::new(&config.ca_cert_path)) {
        return Capability::Refused(reason);
    }
    capability_of(
        probe_local_path(config, deadline, &crate::local_proxy::capabilities_path()),
        &store::current_user(),
    )
}

fn capability_of(raw: Raw, user: &str) -> Capability {
    match raw {
        Raw::NotRunning => Capability::NotRunning,
        Raw::Foreign(detail) => Capability::Refused(format!(
            "the listener is not this environment's proxy ({detail})"
        )),
        Raw::Error(detail) => {
            Capability::Refused(format!("the proxy cannot be checked ({detail})"))
        }
        Raw::Answer(204, _) => Capability::Undeclared,
        Raw::Answer(200, body) => match store::Capabilities::parse(&body) {
            Err(reason) => Capability::Refused(format!(
                "the proxy's capabilities answer is not understood ({reason})"
            )),
            Ok(capabilities) if !capabilities.store_schemas.contains(&store::SCHEMA_V2) => {
                Capability::Refused("the running proxy does not read schema 2".to_string())
            }
            Ok(capabilities)
                if capabilities.user != user
                    && capabilities.user != "unknown"
                    && user != "unknown" =>
            {
                Capability::Refused(format!(
                    "the background proxy runs as another account ({}); it cannot read providers.json",
                    capabilities.user
                ))
            }
            Ok(_) => Capability::Supported,
        },
        Raw::Answer(status, _) => Capability::Refused(format!(
            "the proxy answered the capabilities check with HTTP {status}"
        )),
    }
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
pub(crate) fn proxy_startup(env: &Arc<EnvContext>) -> Result<StartupStore> {
    proxy_startup_until(env, &|| false)
}

/// [`proxy_startup`] that writes nothing once `cancelled` (the single
/// service's retired generation): checked before the locks, before the
/// recovery and before the settings migration.
pub(crate) fn proxy_startup_until(
    env: &Arc<EnvContext>,
    cancelled: &dyn Fn() -> bool,
) -> Result<StartupStore> {
    let paths = StoreCtx::new(Arc::clone(env))?;
    // 1–2: trusted records, before anything is adopted or written.
    let floor = match store::read_receipt(&paths) {
        Ok(receipt) => receipt.and_then(|receipt| receipt.trusted),
        Err(error) => {
            svc_log!(
                "provider store: warning: {error:#}; restored-store detection uses the Claude settings only"
            );
            None
        }
    };
    let settings_path = store::identity_confirmed(&paths)
        .then(|| paths.claude_paths().ok().map(|paths| paths.settings_path))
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
        if cancelled() {
            bail!("cancelled");
        }
        match store::try_lock_bounded(&paths)? {
            Some(_locks) => {
                if cancelled() {
                    bail!("cancelled");
                }
                let prepared = store::prepare(&paths, store::Preparer::Proxy)?;
                for notice in &prepared.notices {
                    svc_log!("provider store: {notice}");
                }
                if let Some(error) = &prepared.settings_error {
                    svc_log!("provider store: Claude Code settings not migrated: {error}");
                }
                if prepared.recovery.settings_pending {
                    svc_log!(
                        "provider store: Claude Code settings are pending; the next `{}` command finishes them",
                        bin()
                    );
                }
                if prepared.recovery.refuse_writes {
                    svc_log!(
                        "provider store: config.json and providers.json disagree; run `{} init …`",
                        bin()
                    );
                } else if !store::identity_confirmed(&paths) {
                    svc_log!(
                        "provider store: this process cannot confirm its environment; Claude Code settings are left as they are"
                    );
                } else if let (Some(config), Loaded::Ok(store, digest)) =
                    (&prepared.config, &prepared.loaded)
                    && store::check_floor(store, digest, floor.as_ref(), None) == FloorCheck::Accept
                    && !cancelled()
                {
                    // A key imported (or migrated earlier) for the active
                    // provider: the settings follow it to the local secret.
                    match store::migrate_settings_token(&paths, store, config) {
                        Ok(true) => {
                            svc_log!(
                                "provider store: Claude Code settings now use the local secret"
                            )
                        }
                        Ok(false) => {}
                        Err(error) => {
                            svc_log!("provider store: Claude Code settings not migrated: {error:#}")
                        }
                    }
                }
            }
            None => svc_log!(
                "provider store: busy (another {} command is running); using the store on disk",
                bin()
            ),
        }
        Ok(())
    };
    if let Err(error) = prepare() {
        svc_log!("provider store: startup recovery failed: {error:#}; using the store on disk");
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
                            svc_log!("provider store: not applied: {error:#}");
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
                    svc_log!("provider store: {}", store::restored_message(kind));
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
    svc_log!("provider store: {}", routes.describe());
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
    let paths = StoreCtx::current()?;
    let Some(_locks) = store::try_lock_bounded(&paths)? else {
        return Ok(());
    };
    let prepared = store::prepare(&paths, store::Preparer::Proxy)?;
    for notice in &prepared.notices {
        svc_log!("provider store: {notice}");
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
    let paths = StoreCtx::current()?;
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
    let Ok(paths) = StoreCtx::current() else {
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
            report.ok("store schema", format!("schema {} on disk", store.schema));
            let mapped: Vec<&str> = store
                .schema2_profiles()
                .iter()
                .map(|profile| profile.name.as_str())
                .collect();
            if mapped.is_empty() && store.schema >= store::SCHEMA_V2 {
                report.ok(
                    "store schema",
                    format!(
                        "no profile needs schema 2; `{bin} profile edit <name> --reset` writes the store as schema 1"
                    ),
                );
            } else if !mapped.is_empty() {
                report.ok(
                    "store schema",
                    format!(
                        "schema 2 is needed by: {}; before going back to a version without model mapping, run `{bin} profile edit <name> --reset` for each",
                        mapped.join(", ")
                    ),
                );
            }
            // What the receipt says about exactly the store on disk (§2.4):
            // a refusal of these bytes, these bytes applied, or neither.
            // What runs now is the live check below ("applied by the proxy").
            let receipt = store::read_receipt_with(&paths, private_file::Repair::Inspect)
                .ok()
                .flatten();
            match receipt.as_ref().map(|receipt| saved_status(receipt, store, digest)) {
                Some(SavedStatus::Refused) => report.error(
                    "saved revision",
                    format!(
                        "the last record shows the proxy refused this save (it does not read schema {}); run `{bin} restart`",
                        store.schema
                    ),
                ),
                Some(SavedStatus::Applied) => report.ok(
                    "saved revision",
                    format!(
                        "the last record shows revision {} applied",
                        store.revision
                    ),
                ),
                Some(SavedStatus::Unconfirmed) | None => report.ok(
                    "saved revision",
                    format!(
                        "revision {} is not confirmed by the applied record",
                        store.revision
                    ),
                ),
            }
            if let Some(profile) = store.active_profile()
                && !profile.is_trivial()
            {
                for line in settings_model_hints(&profile.mapping()) {
                    report.warn("model setting", line);
                }
            }
            // Persisted evidence: what the proxy last recorded as applied,
            // and each provider's egress (without proxy credentials).
            match store::read_receipt_with(&paths, private_file::Repair::Inspect) {
                Ok(None) => report.ok(
                    "applied record",
                    "none yet (no proxy has applied a provider store here)",
                ),
                Ok(Some(receipt)) => report.ok(
                    "applied record",
                    format!(
                        "revision {} ({}), profile {}",
                        receipt.applied.revision,
                        receipt.applied.status,
                        receipt.applied.active_profile.as_deref().unwrap_or("none")
                    ),
                ),
                Err(error) => report.warn(
                    "applied record",
                    format!("{error:#}; `{bin} restart` writes it again"),
                ),
            }
            for provider in &store.providers {
                report.ok(
                    "provider egress",
                    format!(
                        "{}: {}",
                        provider.name,
                        crate::redact::egress(&provider.egress)
                    ),
                );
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
            // A saved key that is a local secret (written by an earlier
            // version): requests to that provider are refused, the others
            // work.
            for provider in &store.providers {
                if crate::local_secret::issuer(provider.credential.expose().trim()).is_some() {
                    report.error(
                        &format!("provider {}", provider.name),
                        provider_profiles::local_secret_key_hint(),
                    );
                }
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

/// What the receipt on disk says about the store on disk (§2.4, offline
/// saves): only an exact match counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SavedStatus {
    /// The last refusal is `future_schema` of exactly these bytes.
    Refused,
    /// The applied triple is exactly this store.
    Applied,
    /// Anything else: a missing, stale or older receipt proves nothing.
    Unconfirmed,
}

pub(crate) fn saved_status(receipt: &store::Receipt, store: &Store, digest: &str) -> SavedStatus {
    let refused = receipt.last_refused.as_ref().is_some_and(|refused| {
        refused.reason == "future_schema" && refused.store_sha256.as_deref() == Some(digest)
    });
    let applied = receipt.applied.store_id.as_deref() == Some(store.store_id.as_str())
        && receipt.applied.revision == store.revision
        && receipt.applied.store_sha256.as_deref() == Some(digest);
    if refused {
        SavedStatus::Refused
    } else if applied {
        SavedStatus::Applied
    } else {
        SavedStatus::Unconfirmed
    }
}

/// The Claude settings variables that choose a model name (§7.1).
const MODEL_VARIABLES: [&str; 8] = [
    "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_DEFAULT_FABLE_MODEL",
    "ANTHROPIC_DEFAULT_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL",
    "CLAUDE_CODE_SUBAGENT_MODEL",
];

/// Hints for model variables in the Claude settings under a mapping
/// profile (only hints; the settings are never changed): a Claude family
/// name gets none, a configured target name is sent as it is to that
/// tier's destination, any other name is handled as "other".
fn settings_model_hints(mapping: &crate::model_map::MappingProfile) -> Vec<String> {
    let Ok(paths) = store::claude_paths() else {
        return Vec::new();
    };
    let Ok(settings) = load_json_object(&paths.settings_path) else {
        return Vec::new();
    };
    let Some(env) = settings.get("env").and_then(Value::as_object) else {
        return Vec::new();
    };
    model_hints(env, mapping)
}

fn model_hints(
    env: &serde_json::Map<String, Value>,
    mapping: &crate::model_map::MappingProfile,
) -> Vec<String> {
    model_hint_rows(env, mapping)
        .into_iter()
        .map(|hint| match hint.tier {
            Some(tier) => format!(
                "{} names a model a tier sends; it is sent as it is to the {} tier's provider",
                hint.variable,
                tier.label()
            ),
            None => format!(
                "{} is not a Claude model name; it is handled as \"other\" (the default tier)",
                hint.variable
            ),
        })
        .collect()
}

/// One model variable of the Claude settings that a mapping profile
/// treats specially (§7.1): a Claude family name has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ModelHint {
    pub(crate) variable: &'static str,
    pub(crate) value: String,
    /// The tier whose target this name is (sent as it is to that tier's
    /// provider); `None`: not a Claude name, handled as "other".
    pub(crate) tier: Option<MapTier>,
}

/// The settings model variables (`env`) classified against `mapping`.
pub(crate) fn model_hint_rows(
    env: &serde_json::Map<String, Value>,
    mapping: &crate::model_map::MappingProfile,
) -> Vec<ModelHint> {
    use crate::model_map::classify::{Class, classify};
    let mut hints = Vec::new();
    for variable in MODEL_VARIABLES {
        let Some(value) = env.get(variable).and_then(Value::as_str) else {
            continue;
        };
        if value.is_empty() || crate::model_map::decide::check_requested(value).is_err() {
            continue;
        }
        let tier = match classify(mapping, value) {
            Class::Family { .. } => continue,
            Class::AlreadyTarget { tiers } => match tiers.into_iter().flatten().next() {
                Some(tier) => Some(tier),
                None => continue,
            },
            Class::Other { .. } => None,
        };
        hints.push(ModelHint {
            variable,
            value: value.to_string(),
            tier,
        });
    }
    hints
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

    /// Another user's store or directory: the message says whose it is and
    /// never tells this user to change its owner.
    #[cfg(unix)]
    #[test]
    fn another_users_store_is_never_taken_over() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("state");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let store = dir.join("providers.json");
        std::fs::write(&store, b"{}").unwrap();
        std::fs::set_permissions(&store, std::fs::Permissions::from_mode(0o600)).unwrap();
        // Pretend to be another uid: the directory (checked first) and the
        // file are someone else's.
        let real = std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&dir).unwrap());
        crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(real + 4242)));
        let loaded = store::inspect(&store, None);
        crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
        let message = load_failure(&loaded).expect("refused");
        assert!(message.contains("belongs to another user"), "{message}");
        assert!(!message.contains("fix its owner"), "{message}");
        let own = load_failure(&Loaded::Unreadable("symlink".to_string())).unwrap();
        assert!(own.contains("if this data is yours"), "{own}");
        assert!(!own.contains("fix its owner"), "{own}");
        assert!(foreign_owner("foreign_owner"));
        assert!(!foreign_owner("symlink"));
    }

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
                ProfileCommand::ProfileUse { reference, adopt_restored: true, yes: false } if reference == "A"
            ));
        }
    }

    /// §2.4: each row of the capabilities table; only a refused connection
    /// is "saved only", and 204 is "not declared".
    #[test]
    fn capability_table() {
        let user = "uid:1";
        let answer = |body: &str| Raw::Answer(200, body.as_bytes().to_vec());
        assert_eq!(capability_of(Raw::NotRunning, user), Capability::NotRunning);
        assert_eq!(
            capability_of(Raw::Answer(204, Vec::new()), user),
            Capability::Undeclared
        );
        assert_eq!(
            capability_of(
                answer(r#"{"capabilities":1,"store_schemas":[1,2],"user":"uid:1","run_id":"r"}"#),
                user
            ),
            Capability::Supported
        );
        // Windows reports `unknown`: never a mismatch.
        assert_eq!(
            capability_of(
                answer(r#"{"capabilities":1,"store_schemas":[1,2],"user":"unknown","run_id":"r"}"#),
                user
            ),
            Capability::Supported
        );
        let refused = |raw: Raw| match capability_of(raw, user) {
            Capability::Refused(reason) => reason,
            other => panic!("{other:?}"),
        };
        assert!(
            refused(answer(
                r#"{"capabilities":1,"store_schemas":[1,2],"user":"uid:2","run_id":"r"}"#
            ))
            .contains("another account")
        );
        assert!(
            refused(answer(
                r#"{"capabilities":1,"store_schemas":[1],"user":"uid:1","run_id":"r"}"#
            ))
            .contains("does not read schema 2")
        );
        assert!(
            refused(answer(
                r#"{"capabilities":2,"store_schemas":[1,2,3],"user":"uid:1","run_id":"r","more":1}"#
            ))
            .contains("unknown_version")
        );
        assert!(
            refused(answer(
                r#"{"capabilities":1,"store_schemas":[1,2],"user":"uid:1","run_id":"r","x":1}"#
            ))
            .contains("malformed")
        );
        assert!(refused(answer("not json")).contains("malformed"));
        assert!(refused(Raw::Answer(404, Vec::new())).contains("HTTP 404"));
        assert!(refused(Raw::Foreign("TLS".into())).contains("not this environment's proxy"));
        assert!(refused(Raw::Error("connect timed out".into())).contains("timed out"));
    }

    /// §7.1/§2.4: the outcomes of `profile edit` (never the switch text).
    #[test]
    fn edit_result_lines() {
        let line = edit_line("A", &target(), &Waited::Applied, false);
        assert_eq!(
            (line.code, line.text.as_str()),
            (0, "A：修改已保存，已生效（revision 5）")
        );
        let line = edit_line("A", &target(), &Waited::NotRunning, false);
        assert_eq!(line.code, 0);
        assert!(line.text.contains("仅保存"), "{}", line.text);
        // The proxy answered the capabilities check, then went away.
        let line = edit_line("A", &target(), &Waited::NotRunning, true);
        assert_eq!(line.code, 3, "{}", line.text);
        assert!(line.text.contains("doctor"), "{}", line.text);
        let line = edit_line(
            "A",
            &target(),
            &Waited::Superseded {
                revision: 6,
                active_profile: None,
            },
            true,
        );
        assert_eq!(line.code, 3);
        assert!(line.text.contains("已被更新的修订取代"), "{}", line.text);
        for waited in [
            Waited::Refused("future_schema".into()),
            Waited::TimedOut(None),
            Waited::Foreign("x".into()),
            Waited::UserMismatch("uid:2".into()),
            Waited::Unconfirmed("x".into()),
        ] {
            let line = edit_line("A", &target(), &waited, true);
            assert_eq!(line.code, 3, "{waited:?}");
            assert!(line.text.contains("未确认生效"), "{}", line.text);
            assert!(line.text.contains("doctor"), "{}", line.text);
            assert!(!line.text.contains("已切换到"), "{}", line.text);
        }
    }

    /// §8.2 offline saves: the receipt confirms a refusal or an apply only
    /// for exactly the bytes on disk; an old refusal (other digest) is
    /// "unconfirmed", never "refused".
    #[test]
    fn offline_save_confirmation() {
        let mut store = Store::new_empty();
        store.revision = 5;
        let receipt = |applied: (&str, u64, &str), refused: Option<(&str, &str)>| store::Receipt {
            schema: 1,
            run_id: "r".into(),
            pid: 1,
            listen: "127.0.0.1:1".into(),
            user: "uid:1".into(),
            applied: store::AppliedBlock {
                store_id: Some(applied.0.to_string()),
                revision: applied.1,
                store_sha256: Some(applied.2.to_string()),
                active_profile: None,
                status: "active".into(),
            },
            trusted: None,
            last_refused: refused.map(|(reason, digest)| RefusedBlock {
                store_id: None,
                revision: None,
                store_sha256: Some(digest.to_string()),
                reason: reason.to_string(),
            }),
            pending_journal: false,
            written_at: String::new(),
        };
        let id = store.store_id.clone();
        // A new proxy started after the offline save applied it.
        assert_eq!(
            saved_status(&receipt((&id, 5, "d5"), None), &store, "d5"),
            SavedStatus::Applied
        );
        // An old proxy refused exactly these bytes.
        assert_eq!(
            saved_status(
                &receipt((&id, 4, "d4"), Some(("future_schema", "d5"))),
                &store,
                "d5"
            ),
            SavedStatus::Refused
        );
        // A stale refusal of other bytes, or another reason: unconfirmed.
        assert_eq!(
            saved_status(
                &receipt((&id, 4, "d4"), Some(("future_schema", "d3"))),
                &store,
                "d5"
            ),
            SavedStatus::Unconfirmed
        );
        assert_eq!(
            saved_status(
                &receipt((&id, 4, "d4"), Some(("corrupt", "d5"))),
                &store,
                "d5"
            ),
            SavedStatus::Unconfirmed
        );
        assert_eq!(
            saved_status(&receipt((&id, 5, "dX"), None), &store, "d5"),
            SavedStatus::Unconfirmed
        );
    }

    /// §7.1: settings model variables are only classified.
    #[test]
    fn settings_model_variable_hints() {
        let mut mapping = crate::model_map::MappingProfile::single("p_000000000001");
        mapping.opus = Some(crate::model_map::TierTarget::new(
            "p_000000000001",
            Some("glm-5"),
        ));
        let env: serde_json::Map<String, Value> = serde_json::from_value(serde_json::json!({
            "ANTHROPIC_MODEL": "claude-opus-5-5",
            "ANTHROPIC_DEFAULT_HAIKU_MODEL": "glm-5",
            "ANTHROPIC_DEFAULT_SONNET_MODEL": "foo",
            "ANTHROPIC_DEFAULT_FABLE_MODEL_NAME": "display only",
            "ANTHROPIC_DEFAULT_MODEL": "",
        }))
        .unwrap();
        let hints = model_hints(&env, &mapping);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert!(
            hints[0].starts_with("ANTHROPIC_DEFAULT_SONNET_MODEL")
                || hints[1].starts_with("ANTHROPIC_DEFAULT_SONNET_MODEL")
        );
        assert!(
            hints
                .iter()
                .any(|hint| hint.starts_with("ANTHROPIC_DEFAULT_HAIKU_MODEL")
                    && hint.contains("Opus tier"))
        );
        assert!(hints.iter().any(|hint| hint.contains("\"other\"")));
    }

    #[test]
    fn profile_edit_parses() {
        let parse_words = |words: &[&str]| {
            let args: Vec<String> = words.iter().map(|w| w.to_string()).collect();
            parse("profile", &args)
        };
        let ProfileCommand::ProfileEdit {
            reference,
            input,
            yes,
        } = parse_words(&[
            "edit",
            "A",
            "--opus",
            "glm-5",
            "--haiku",
            "-",
            "--fable",
            "inherit",
            "--passthrough",
            "off",
            "--yes",
        ])
        .unwrap()
        else {
            panic!("not an edit");
        };
        assert_eq!(reference, "A");
        assert!(yes);
        assert_eq!(input.passthrough, Some(false));
        assert_eq!(
            input.tiers,
            [
                (MapTier::Opus, tx::TierEdit::Set(Some("glm-5".into()))),
                (MapTier::Haiku, tx::TierEdit::Set(None)),
                (MapTier::Fable, tx::TierEdit::Remove),
            ]
        );
        for words in [
            &["edit", "A"][..],
            &["edit", "--opus", "x"],
            &["edit", "A", "--opus"],
            &["edit", "A", "--opus", "x", "--opus", "y"],
            &["edit", "A", "--reset", "--opus", "x"],
            &["edit", "A", "--passthrough", "maybe"],
            &["edit", "A", "--default-provider", "B"],
            &["edit", "A", "B", "--reset"],
            &["edit", "A", "--opus", "--reset"],
        ] {
            assert!(
                matches!(
                    parse_words(words),
                    Ok(ProfileCommand::ProfileEditInvalid(_))
                ),
                "{words:?}"
            );
        }
        assert!(matches!(
            parse_words(&["use", "--yes", "A"]).unwrap(),
            ProfileCommand::ProfileUse {
                yes: true,
                adopt_restored: false,
                ..
            }
        ));
    }

    #[test]
    fn printed_arguments_are_quoted() {
        assert_eq!(shell_quote("glm-5"), "glm-5");
        assert_eq!(shell_quote("c_000000000001"), "c_000000000001");
        if cfg!(windows) {
            assert_eq!(shell_quote("glm-5[1m]"), "'glm-5[1m]'");
            assert_eq!(shell_quote("it's"), "'it''s'");
        } else {
            assert_eq!(shell_quote("glm-5[1m]"), "'glm-5[1m]'");
            assert_eq!(shell_quote("a*b"), "'a*b'");
            assert_eq!(shell_quote("it's"), "'it'\\''s'");
        }
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn the_printed_edit_command_repeats_the_edit() {
        let input = tx::ProfileEditInput {
            passthrough: Some(false),
            tiers: vec![
                (MapTier::Haiku, tx::TierEdit::Set(Some("x-2".into()))),
                (MapTier::Opus, tx::TierEdit::Set(Some("a b'c".into()))),
                (MapTier::Fable, tx::TierEdit::Set(None)),
                (MapTier::Sonnet, tx::TierEdit::Remove),
            ],
            reset: false,
        };
        // POSIX sh closes and reopens the quote; PowerShell doubles it.
        let quoted = if cfg!(windows) {
            "'a b''c'"
        } else {
            "'a b'\\''c'"
        };
        assert_eq!(
            edit_command("c_000000000001", &input),
            format!(
                "{} profile edit c_000000000001 --haiku x-2 --opus {quoted} --fable - --sonnet inherit --passthrough off",
                bin()
            )
        );
    }

    #[test]
    fn probe_state_until_refuses_non_loopback_listen_address() {
        for listen in ["192.0.2.1:19908", "0.0.0.0:19908", "[2001:db8::1]:19908"] {
            let cfg = AppConfig {
                version: crate::CONFIG_VERSION.get(),
                base_url: "https://example.test".to_string(),
                api_key: "sk-test".to_string(),
                listen: listen.to_string(),
                ca_cert_path: "/nonexistent/ca.crt".to_string(),
                ca_key_path: "/nonexistent/ca.key".to_string(),
                chatgpt_chat_passthrough: true,
                desktop_browser_use: true,
                upstream_proxy: None,
                providers: Default::default(),
            };
            let result = probe_state_until(
                &cfg,
                std::time::Instant::now() + std::time::Duration::from_secs(1),
            );
            assert!(
                matches!(result, Probe::Error(ref msg) if msg.contains("non-loopback")),
                "listen={listen}: {result:?}"
            );
        }
    }
}
