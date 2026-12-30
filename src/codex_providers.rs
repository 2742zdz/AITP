//! Codex multi-provider store, runtime hot-reload, and `codex-provider` CLI.
//!
//! Only enabled when `product_policy::policy().cli == Cli::Multi` (AITP).
//! In `Cli::Single` distributions (`saiai`), nothing in this module runs and
//! none of `codex-providers.*` is created, read, or deleted.

use crate::app_config::{
    AppConfig, ProviderCredential, app_config_dir, read_app_config_at_if_present,
    write_app_config_at,
};
use crate::brand::BRAND;
use crate::env_context::EnvContext;
use crate::private_file::Repair;
use crate::provider_cli::{Probe, probe_state_until};
use crate::provider_store::{EgressSetting, Secret};
use crate::simple_provider_store::{
    self as simple, MAX_STORE_BYTES, SCHEMA_V1, SimpleAppliedReceipt, SimpleLoadResult,
    SimpleProvider, SimpleProviderInput, SimpleProviderPatch, SimpleProviderStore,
    SimpleProviderStoreSpec, validate_provider_api_key,
};
use crate::upstream_proxy::EgressChoice;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Static store coordinates for Codex providers in one environment directory.
pub(crate) const SPEC: SimpleProviderStoreSpec = SimpleProviderStoreSpec {
    store_file: "codex-providers.json",
    lock_file: "codex-providers.lock",
    applied_file: "codex-providers.applied.json",
    applied_lock_file: "codex-providers.applied.lock",
    id_prefix: "cx_",
    product_name: "Codex",
    init_command: "init-codex",
    cli_command: "codex-provider",
};

/// Fast-path watcher interval for `codex-providers.json`.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Full re-read interval even if metadata stamp appears unchanged.
pub(crate) const FORCED_RECHECK: Duration = Duration::from_secs(5);
/// Default budget when CLI waits for a running proxy to apply a Codex switch.
pub(crate) const WAIT_BUDGET: Duration = Duration::from_secs(5);
const WAIT_POLL_EVERY: Duration = Duration::from_millis(100);

const CODEX_PROVIDER_USAGE_TAIL: &str = "\
Codex providers (hot-switch without restarting proxy or Codex):
  {bin} codex-provider list [--json]                               # list saved Codex providers (keys are masked)
  {bin} codex-provider add --base-url <url> (--api-key <key> | --api-key-stdin)
                           [--name <name>] [--egress inherit|system|direct|http://host:port] [--use]
  {bin} codex-provider edit <id|name> [--name <name>] [--base-url <url>]
                            [--api-key <key> | --api-key-stdin]
                            [--egress inherit|system|direct|http://host:port]
  {bin} codex-provider use <id|name>                               # hot-switch Codex to a saved provider
  {bin} codex-provider rm <id|name>                                # remove a non-active Codex provider";

pub(crate) fn usage_tail() -> String {
    CODEX_PROVIDER_USAGE_TAIL.replace("{bin}", BRAND.binary_name)
}

/// Whether `name` is owned by the Codex multi-provider store.
pub(crate) fn is_store_file(name: &str) -> bool {
    SPEC.is_store_file(name)
}

/// Normalizes a raw CLI Codex Gateway base URL exactly once: forbids
/// userinfo/query/fragment/invalid schemes via `normalize_base_url`, then
/// strips at most one terminal `/v1` segment.
pub(crate) fn normalize_codex_base_url(raw: &str) -> Result<String> {
    let normalized = crate::normalize_base_url(raw)?;
    crate::codex_proxy_gateway_root(&normalized)
}

/// Extracts an existing Codex route from `config.json` for lazy migration.
///
/// Only migrates when:
/// - `config.providers.codex` is explicitly set, OR
/// - legacy single-route config (`providers.codex` and `providers.claude` are
///   both `None`) has a valid non-empty `base_url` and `api_key`.
///
/// `config.json` already holds the gateway root that the proxy forwards to, so
/// we normalize without stripping `/v1` a second time. Never migrates a
/// Claude-only environment, standalone Antigravity-only config, or a
/// `local_secret` API key.
pub(crate) fn extract_legacy_codex_route(config: &AppConfig) -> Option<(String, String)> {
    let (raw_url, raw_key) = if let Some(codex) = config.providers.codex.as_ref() {
        (codex.base_url.as_str(), codex.api_key.as_str())
    } else if config.providers.claude.is_none()
        && !config.base_url.trim().is_empty()
        && !config.api_key.trim().is_empty()
    {
        (config.base_url.as_str(), config.api_key.as_str())
    } else {
        return None;
    };
    let base_url = crate::normalize_base_url(raw_url).ok()?;
    validate_provider_api_key(raw_key).ok()?;
    Some((base_url, raw_key.to_string()))
}

fn build_migrated_store(
    base_url: String,
    api_key: String,
    listen: Option<SocketAddr>,
) -> Result<SimpleProviderStore> {
    let mut store = SimpleProviderStore::new_empty();
    store.add(
        &SPEC,
        SimpleProviderInput {
            name: None,
            base_url,
            api_key: Secret::new(api_key),
            egress: EgressSetting::inherit(),
            source: "migration".to_string(),
        },
        true,
        listen,
    )?;
    Ok(store)
}

fn load_error_message(loaded: &SimpleLoadResult) -> Option<String> {
    let bin = BRAND.binary_name;
    match loaded {
        SimpleLoadResult::Unreadable(reason) => Some(format!(
            "{} is unreadable ({reason}); check its permissions or owner and rerun",
            SPEC.store_file
        )),
        SimpleLoadResult::FutureSchema(version) => Some(format!(
            "{} uses schema_version {version}, which is newer than this {bin}; update {bin}",
            SPEC.store_file
        )),
        SimpleLoadResult::Oversized => Some(format!(
            "{} exceeds maximum size of {} bytes; remove unused entries or inspect the file",
            SPEC.store_file, MAX_STORE_BYTES
        )),
        SimpleLoadResult::Corrupt(reason) => Some(format!(
            "{} is corrupt ({reason}); rerun `{bin} {} …` to rebuild it",
            SPEC.store_file, SPEC.init_command
        )),
        SimpleLoadResult::Missing | SimpleLoadResult::Ok(..) => None,
    }
}

/// Lazily imports a legacy Codex route from `config` into `codex-providers.json`
/// if the store file does not yet exist. Caller must hold `codex-providers.lock`
/// and have read `config` after acquiring the lock.
pub(crate) fn ensure_migrated_locked(
    dir: &Path,
    config: Option<&AppConfig>,
    listen: Option<SocketAddr>,
) -> Result<Option<(SimpleProviderStore, String)>> {
    match simple::load(&SPEC, dir, listen, Repair::Fix) {
        SimpleLoadResult::Ok(store, digest) => Ok(Some((store, digest))),
        SimpleLoadResult::Missing => {
            let Some((base_url, api_key)) = config.and_then(extract_legacy_codex_route) else {
                return Ok(None);
            };
            let store = build_migrated_store(base_url, api_key, listen)?;
            let digest = simple::save(&SPEC, dir, &store, listen)?;
            Ok(Some((store, digest)))
        }
        other => bail!(
            "{}",
            load_error_message(&other).unwrap_or_else(|| "failed to load Codex store".to_string())
        ),
    }
}

/// Projects the active Codex provider back into `config.json`'s
/// `providers.codex` field without modifying any other fields.
#[cfg(test)]
pub(crate) fn project_to_config(
    dir: &Path,
    store: &SimpleProviderStore,
    write_config: &dyn Fn(&Path, &AppConfig) -> Result<()>,
) -> Result<()> {
    let config_path = dir.join(crate::CONFIG_FILENAME.get());
    let Some(mut config) = read_app_config_at_if_present(&config_path)? else {
        return Ok(());
    };
    let projected = store.active_provider().map(|provider| ProviderCredential {
        base_url: provider.base_url.clone(),
        api_key: provider.api_key.expose().to_string(),
    });
    if config.providers.codex != projected {
        config.providers.codex = projected;
        write_config(&config_path, &config)?;
    }
    Ok(())
}

/// Coordinated commit of `codex-providers.json` + `config.json` projection for
/// ordinary CLI mutations (`add` / `edit` / `use` / `rm`).
///
/// Validates the candidate store and its `MAX_STORE_BYTES` cap first, writes
/// the `config.json` projection before replacing `codex-providers.json` (so
/// the running proxy's poller never observes an unprojected store), and rolls
/// `config.json` back to its previous state if saving `codex-providers.json`
/// fails.
pub(crate) fn commit_store_and_projection(
    dir: &Path,
    store: &SimpleProviderStore,
    listen: Option<SocketAddr>,
    write_config: &dyn Fn(&Path, &AppConfig) -> Result<()>,
) -> Result<String> {
    store.validate(&SPEC, listen, true)?;
    let _ = store.to_checked_bytes(&SPEC)?;
    let config_path = dir.join(crate::CONFIG_FILENAME.get());
    let previous_config = read_app_config_at_if_present(&config_path)?
        .with_context(|| format!("missing {}", config_path.display()))?;
    let projected = store.active_provider().map(|provider| ProviderCredential {
        base_url: provider.base_url.clone(),
        api_key: provider.api_key.expose().to_string(),
    });
    let config_changed = previous_config.providers.codex != projected;
    if config_changed {
        let mut next_config = previous_config.clone();
        next_config.providers.codex = projected;
        write_config(&config_path, &next_config)?;
    }
    match simple::save(&SPEC, dir, store, listen) {
        Ok(digest) => Ok(digest),
        Err(error) => {
            if config_changed {
                let _ = write_config(&config_path, &previous_config);
            }
            Err(error)
        }
    }
}

/// Pre-validated `init-codex` session (for `Cli::Multi`) holding
/// `codex-providers.lock` before `config.json` is mutated.
///
/// Ensures that future-schema / unreadable / oversized stores or invalid
/// inputs fail BEFORE `config.json` is written, and rolls `config.json` back
/// if persisting `codex-providers.json` fails afterwards.
pub(crate) struct InitCodexSession {
    dir: PathBuf,
    _codex_lock: fs::File,
    previous_config: Option<AppConfig>,
    next_store: SimpleProviderStore,
    quarantine_corrupt: Option<String>,
}

impl InitCodexSession {
    /// Acquires `codex-providers.lock`, loads and validates the existing store
    /// and candidate mutation from the raw CLI `base_url` (stripped at most
    /// once), before `config.json` is touched.
    pub(crate) fn prepare(dir: &Path, raw_base_url: &str, api_key: &str) -> Result<Self> {
        let codex_lock = simple::lock(&SPEC, dir)?;
        let canonical_url = normalize_codex_base_url(raw_base_url)?;
        validate_provider_api_key(api_key)?;
        let config_path = dir.join(crate::CONFIG_FILENAME.get());
        let previous_config = read_app_config_at_if_present(&config_path)?;
        let previous_listen = listen_of(previous_config.as_ref());

        let mut quarantine_corrupt = None;
        let mut next_store = match simple::load(&SPEC, dir, previous_listen, Repair::Fix) {
            SimpleLoadResult::Ok(store, _) => store,
            SimpleLoadResult::Missing => match previous_config
                .as_ref()
                .and_then(extract_legacy_codex_route)
            {
                Some((old_url, old_key)) => {
                    build_migrated_store(old_url, old_key, previous_listen)?
                }
                None => SimpleProviderStore::new_empty(),
            },
            SimpleLoadResult::Corrupt(reason) => {
                quarantine_corrupt = Some(reason);
                match previous_config
                    .as_ref()
                    .and_then(extract_legacy_codex_route)
                {
                    Some((old_url, old_key)) => {
                        build_migrated_store(old_url, old_key, previous_listen)?
                    }
                    None => SimpleProviderStore::new_empty(),
                }
            }
            // FutureSchema, Unreadable, Oversized: fail cleanly BEFORE writing config.json!
            other => bail!(
                "{}",
                load_error_message(&other)
                    .unwrap_or_else(|| "failed to load Codex store".to_string())
            ),
        };

        next_store.upsert_for_init(&SPEC, &canonical_url, api_key, previous_listen)?;
        next_store.validate(&SPEC, previous_listen, true)?;
        let _ = next_store.to_checked_bytes(&SPEC)?;

        Ok(Self {
            dir: dir.to_path_buf(),
            _codex_lock: codex_lock,
            previous_config,
            next_store,
            quarantine_corrupt,
        })
    }

    /// Commits `codex-providers.json` after `config.json` has been updated
    /// with the final `listen` address. If validation or persistence fails,
    /// restores `config.json` to its previous state.
    pub(crate) fn commit(
        self,
        final_listen: Option<SocketAddr>,
        write_config: &dyn Fn(&Path, &AppConfig) -> Result<()>,
    ) -> Result<SimpleProviderStore> {
        let config_path = self.dir.join(crate::CONFIG_FILENAME.get());
        let rollback_config = || match &self.previous_config {
            Some(prev) => {
                let _ = write_config(&config_path, prev);
            }
            None => {
                let _ = fs::remove_file(&config_path);
            }
        };

        if let Err(error) = self.next_store.validate(&SPEC, final_listen, true) {
            rollback_config();
            return Err(error);
        }
        if let Some(reason) = &self.quarantine_corrupt {
            match simple::quarantine(&SPEC, &self.dir) {
                Ok(quarantined) => {
                    crate::say!(
                        "{} was corrupt ({reason}); saved as {} and rebuilt",
                        SPEC.store_file,
                        quarantined.display()
                    );
                }
                Err(error) => {
                    rollback_config();
                    return Err(error);
                }
            }
        }
        if let Err(error) = simple::save(&SPEC, &self.dir, &self.next_store, final_listen) {
            rollback_config();
            return Err(error);
        }
        Ok(self.next_store)
    }
}

// ------------------------------------------------------------------ Runtime hot-reload

/// Active Codex upstream route resolved from `codex-providers.json`.
pub(crate) struct CodexActiveRoute {
    pub(crate) provider_id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) api_key: Zeroizing<String>,
    pub(crate) egress: EgressChoice,
    pub(crate) revision: u64,
    pub(crate) local_secret_issuer: Option<String>,
}

impl std::fmt::Debug for CodexActiveRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodexActiveRoute")
            .field("provider_id", &self.provider_id)
            .field("name", &self.name)
            .field("base_url", &self.base_url)
            .field("api_key", &"[redacted]")
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// Snapshot of the Codex route held by [`CodexRouteRuntime`].
#[derive(Clone, Debug)]
pub(crate) enum CodexResolvedRoute {
    Active(Arc<CodexActiveRoute>),
    Fallback,
    Broken(String),
}

/// Effective routing key used to detect real upstream changes that require
/// open WebSocket sessions to reconnect (excludes inactive provider edits or
/// name-only renames).
#[derive(Clone, PartialEq, Eq)]
struct EffectiveRouteKey {
    base_url: String,
    api_key: Zeroizing<String>,
    egress: EgressChoice,
    unusable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum StampRead {
    Present(FileStamp),
    NotFound,
    Error(String),
}

impl StampRead {
    fn read(path: &Path) -> Self {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Self::Present(FileStamp {
                len: metadata.len(),
                modified: metadata.modified().ok(),
                created: metadata.created().ok(),
                #[cfg(unix)]
                inode: {
                    use std::os::unix::fs::MetadataExt;
                    (
                        metadata.dev(),
                        metadata.ino(),
                        metadata.ctime(),
                        metadata.ctime_nsec(),
                    )
                },
            }),
            Err(error) if error.kind() == ErrorKind::NotFound => Self::NotFound,
            Err(error) => Self::Error(format!("cannot inspect {}: {error}", SPEC.store_file)),
        }
    }
}

#[derive(Default)]
struct CodexLedger {
    run_id: Option<String>,
    listen_text: String,
    stamp: Option<FileStamp>,
    last_full: Option<Instant>,
    recheck: bool,
    applied_once: bool,
    last_active: Option<String>,
    last_revision: u64,
    last_digest: Option<String>,
    last_effective: Option<EffectiveRouteKey>,
    published: Option<SimpleAppliedReceipt>,
    writer: Option<fs::File>,
    writer_wait_logged: bool,
    last_error_logged: Option<String>,
    retired: bool,
}

/// Hot-reloadable Codex route runtime backed by `codex-providers.json`.
pub(crate) struct CodexRouteRuntime {
    route: RwLock<CodexResolvedRoute>,
    dir: PathBuf,
    listen: Option<SocketAddr>,
    ledger: Mutex<CodexLedger>,
    retirement: OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
    /// Incremented ONLY when the effective active route `(base_url, api_key,
    /// egress, unusable)` changes after initial activation, so active Codex
    /// WebSocket relays can close gracefully and reconnect on the new route.
    route_changes: watch::Sender<u64>,
}

impl CodexRouteRuntime {
    pub(crate) fn for_env(env: &EnvContext, listen: Option<SocketAddr>) -> Result<Self> {
        let dir = env.store_paths()?.dir;
        Ok(Self::for_dir(dir, listen))
    }

    pub(crate) fn for_dir(dir: PathBuf, listen: Option<SocketAddr>) -> Self {
        let (route_changes, _) = watch::channel(0u64);
        Self {
            route: RwLock::new(CodexResolvedRoute::Fallback),
            dir,
            listen,
            ledger: Mutex::new(CodexLedger::default()),
            retirement: OnceLock::new(),
            route_changes,
        }
    }

    pub(crate) fn snapshot(&self) -> CodexResolvedRoute {
        self.route
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    /// Subscribes to effective Codex route changes (for WebSocket hot-switch).
    pub(crate) fn subscribe_route_changes(&self) -> watch::Receiver<u64> {
        self.route_changes.subscribe()
    }

    pub(crate) fn watch_retirement(&self, retired: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.retirement.set(Box::new(retired));
    }

    /// Associates this runtime's receipts with the running proxy generation's
    /// authenticated `run_id` (from `ProfileRuntime`).
    pub(crate) fn set_run_id(&self, run_id: String) {
        self.ledger().run_id = Some(run_id);
    }

    fn is_retired(&self, ledger: &CodexLedger) -> bool {
        ledger.retired || self.retirement.get().is_some_and(|check| check())
    }

    fn swap(&self, next: CodexResolvedRoute) {
        *self
            .route
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, CodexLedger> {
        self.ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn notify_if_effective_changed(&self, ledger: &mut CodexLedger, next: EffectiveRouteKey) {
        let changed = match &ledger.last_effective {
            Some(previous) => *previous != next,
            None => false,
        };
        ledger.last_effective = Some(next);
        if changed {
            self.route_changes
                .send_modify(|generation| *generation = generation.wrapping_add(1));
        }
    }

    /// Called once the proxy listener is bound: lazily migrates an existing
    /// `config.json` Codex route if `codex-providers.json` is absent (re-reading
    /// `config.json` inside `codex-providers.lock`, never recreating a missing
    /// directory and never blocking on the initialization lock), loads the
    /// active route into memory, and writes `codex-providers.applied.json` when
    /// it holds the receipt lock.
    pub(crate) fn bound(&self, listen: &str) {
        {
            let mut ledger = self.ledger();
            if self.is_retired(&ledger) {
                return;
            }
            ledger.listen_text = listen.to_string();
            ledger.recheck = true;
        }
        // Only attempt startup lazy migration if the environment directory and
        // config.json already exist (never recreate a removed directory).
        let store_path = SPEC.store_path(&self.dir);
        let config_path = self.dir.join(crate::CONFIG_FILENAME.get());
        if self.dir.is_dir() && !store_path.exists() && config_path.exists() {
            match simple::lock(&SPEC, &self.dir) {
                Ok(_lock) => {
                    // Re-read config.json strictly AFTER acquiring the lock.
                    if let Ok(Some(config)) = read_app_config_at_if_present(&config_path)
                        && extract_legacy_codex_route(&config).is_some()
                        && let Err(error) =
                            ensure_migrated_locked(&self.dir, Some(&config), self.listen)
                    {
                        svc_log!("codex store: lazy migration skipped: {error:#}");
                    }
                }
                Err(error) => {
                    svc_log!("codex store: cannot lock for lazy migration: {error:#}");
                }
            }
        }
        self.poll_once();
    }

    /// Retires this runtime generation and releases `codex-providers.applied.lock`.
    pub(crate) fn retire(&self) {
        let mut ledger = self.ledger();
        ledger.retired = true;
        ledger.writer = None;
    }

    fn acquire_writer(&self, ledger: &mut CodexLedger) -> bool {
        if self.is_retired(ledger) {
            return false;
        }
        if ledger.writer.is_some() {
            return true;
        }
        match simple::try_lock_applied(&SPEC, &self.dir) {
            Ok(Some(file)) => {
                ledger.writer = Some(file);
                if ledger.writer_wait_logged {
                    svc_log!("codex store: acquired {}", SPEC.applied_lock_file);
                }
                ledger.writer_wait_logged = false;
                true
            }
            Ok(None) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "codex store: another proxy generation still holds {}; route loaded without receipt ownership",
                        SPEC.applied_lock_file
                    );
                    ledger.writer_wait_logged = true;
                }
                false
            }
            Err(error) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "codex store: cannot lock {}: {error:#}",
                        SPEC.applied_lock_file
                    );
                    ledger.writer_wait_logged = true;
                }
                false
            }
        }
    }

    fn publish_receipt(
        &self,
        ledger: &mut CodexLedger,
        status: &str,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
        error: Option<String>,
    ) {
        if self.is_retired(ledger) {
            return;
        }
        // Receipt lock controls ONLY who writes `codex-providers.applied.json`,
        // never whether the runtime loads and serves the store's active route.
        if !self.acquire_writer(ledger) {
            ledger.recheck = true;
            return;
        }
        let receipt = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: ledger.run_id.clone(),
            applied_active: ledger.last_active.clone(),
            applied_revision: ledger.last_revision,
            store_sha256: ledger.last_digest.clone(),
            attempted_revision,
            attempted_digest,
            pid: std::process::id(),
            listen: (!ledger.listen_text.is_empty()).then(|| ledger.listen_text.clone()),
            status: status.to_string(),
            error,
            updated_at: String::new(),
        };
        let on_disk = simple::read_receipt(&SPEC, &self.dir)
            .ok()
            .flatten()
            .map(|mut r| {
                r.updated_at.clear();
                r
            });
        if ledger.published.as_ref() == Some(&receipt) && on_disk.as_ref() == Some(&receipt) {
            return;
        }
        match simple::write_receipt(&SPEC, &self.dir, receipt.clone()) {
            Ok(()) => {
                ledger.published = Some(receipt);
            }
            Err(error) => {
                svc_log!(
                    "codex store: failed to write {}: {error:#}",
                    SPEC.applied_file
                );
            }
        }
    }

    /// Checks `codex-providers.json` and hot-swaps memory state on change.
    ///
    /// Route loading is decoupled from `codex-providers.applied.lock`: even if
    /// another generation still holds the receipt lock, this runtime loads and
    /// applies the store's active route and per-provider `egress` immediately.
    pub(crate) fn poll_once(&self) {
        let mut ledger = self.ledger();
        if self.is_retired(&ledger) {
            return;
        }
        let store_path = SPEC.store_path(&self.dir);
        let stamp_read = StampRead::read(&store_path);
        let now = Instant::now();
        let forced = ledger
            .last_full
            .is_none_or(|last| now.saturating_duration_since(last) >= FORCED_RECHECK);

        match stamp_read {
            StampRead::NotFound => {
                ledger.stamp = None;
                ledger.last_full = Some(now);
                if ledger.applied_once {
                    // Store disappeared after activation: NEVER silently fall back
                    // to stale startup credentials! Keep the last validated route
                    // and record the error in the receipt.
                    self.handle_load_error(
                        &mut ledger,
                        format!("{} is missing after activation", SPEC.store_file),
                        None,
                        None,
                    );
                } else {
                    ledger.recheck = false;
                }
                return;
            }
            StampRead::Error(msg) => {
                ledger.stamp = None;
                ledger.last_full = Some(now);
                // Metadata/stat failure: retain last validated route if already
                // active, or fail closed if never activated (never fallback).
                self.handle_load_error(&mut ledger, msg, None, None);
                return;
            }
            StampRead::Present(stamp) => {
                if !ledger.recheck && !forced && ledger.stamp.as_ref() == Some(&stamp) {
                    return;
                }
                ledger.stamp = Some(stamp);
                ledger.last_full = Some(now);
            }
        }

        let detailed = simple::load_detailed(&SPEC, &self.dir, self.listen, Repair::Fix);
        match detailed.result {
            SimpleLoadResult::Ok(store, digest) => {
                ledger.recheck = false;
                ledger.last_error_logged = None;
                if let Some(provider) = store.active_provider() {
                    match build_active_route(provider, store.revision) {
                        Ok(route) => {
                            let changed = ledger.last_digest.as_deref() != Some(digest.as_str())
                                || ledger.last_active.as_deref() != Some(provider.id.as_str())
                                || ledger.last_revision != store.revision;
                            let effective = EffectiveRouteKey {
                                base_url: route.base_url.clone(),
                                api_key: route.api_key.clone(),
                                egress: route.egress.clone(),
                                unusable: route.local_secret_issuer.is_some(),
                            };
                            let id = route.provider_id.clone();
                            let name = route.name.clone();
                            let revision = route.revision;
                            self.swap(CodexResolvedRoute::Active(Arc::new(route)));
                            self.notify_if_effective_changed(&mut ledger, effective);
                            ledger.applied_once = true;
                            ledger.last_active = Some(id);
                            ledger.last_revision = revision;
                            ledger.last_digest = Some(digest.clone());
                            self.publish_receipt(
                                &mut ledger,
                                "active",
                                Some(revision),
                                Some(digest),
                                None,
                            );
                            if changed {
                                svc_log!(
                                    "codex store: applied provider {} (revision {})",
                                    name,
                                    revision
                                );
                            }
                        }
                        Err(error) => {
                            let msg = format!("{error:#}");
                            self.handle_load_error(
                                &mut ledger,
                                msg,
                                detailed.attempted_revision,
                                detailed.attempted_digest,
                            );
                        }
                    }
                } else {
                    self.swap(CodexResolvedRoute::Fallback);
                    ledger.applied_once = true;
                    ledger.last_active = None;
                    ledger.last_revision = store.revision;
                    ledger.last_digest = Some(digest.clone());
                    self.publish_receipt(
                        &mut ledger,
                        "inactive",
                        Some(store.revision),
                        Some(digest),
                        None,
                    );
                }
            }
            SimpleLoadResult::Missing => {
                // Race where file disappeared between stat and open.
                ledger.recheck = true;
                if ledger.applied_once {
                    self.handle_load_error(
                        &mut ledger,
                        format!("{} disappeared during reload", SPEC.store_file),
                        None,
                        None,
                    );
                }
            }
            other => {
                let msg = load_error_message(&other)
                    .unwrap_or_else(|| "codex provider store could not be loaded".to_string());
                self.handle_load_error(
                    &mut ledger,
                    msg,
                    detailed.attempted_revision,
                    detailed.attempted_digest,
                );
            }
        }
    }

    fn handle_load_error(
        &self,
        ledger: &mut CodexLedger,
        msg: String,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
    ) {
        if ledger.last_error_logged.as_deref() != Some(msg.as_str()) {
            svc_log!("codex store: {msg}");
            ledger.last_error_logged = Some(msg.clone());
        }
        ledger.recheck = true;
        if !ledger.applied_once {
            self.swap(CodexResolvedRoute::Broken(msg.clone()));
            self.publish_receipt(
                ledger,
                "broken",
                attempted_revision,
                attempted_digest,
                Some(msg),
            );
        } else {
            // Keep the last valid route serving while recording the attempted
            // digest/revision and error in the receipt so `wait_applied` fails
            // fast instead of timing out.
            self.publish_receipt(
                ledger,
                "active",
                attempted_revision,
                attempted_digest,
                Some(msg),
            );
        }
    }

    /// Foreground proxy poller (stopped when aborted/dropped).
    pub(crate) fn spawn_poller(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let runtime = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let runtime = Arc::clone(&runtime);
                let _ = tokio::task::spawn_blocking(move || runtime.poll_once()).await;
            }
        })
    }

    /// Single-service generation poller: ticks until `stop` becomes true,
    /// bounded by the environment's blocking semaphore.
    pub(crate) fn spawn_poller_until(
        self: &Arc<Self>,
        mut stop: watch::Receiver<bool>,
        blocking: Arc<tokio::sync::Semaphore>,
    ) -> tokio::task::JoinHandle<std::result::Result<(), String>> {
        let runtime = Arc::clone(self);
        crate::local_proxy::generation::spawn_env(async move {
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                tokio::select! {
                    biased;
                    _ = stop.wait_for(|stopped| *stopped) => return Ok(()),
                    _ = ticker.tick() => {}
                }
                let Ok(_permit) = blocking.clone().acquire_owned().await else {
                    return Ok(());
                };
                let runtime = Arc::clone(&runtime);
                crate::local_proxy::generation::spawn_blocking_env(move || runtime.poll_once())
                    .await
                    .map_err(|error| format!("codex store poller failed: {error}"))?;
            }
        })
    }
}

fn build_active_route(provider: &SimpleProvider, revision: u64) -> Result<CodexActiveRoute> {
    let egress = provider.egress.choice()?;
    let local_secret_issuer =
        crate::local_secret::issuer(provider.api_key.expose().trim()).map(str::to_string);
    Ok(CodexActiveRoute {
        provider_id: provider.id.clone(),
        name: provider.name.clone(),
        base_url: provider.base_url.clone(),
        api_key: Zeroizing::new(provider.api_key.expose().to_string()),
        egress,
        revision,
        local_secret_issuer,
    })
}

// ------------------------------------------------------------------ Receipt wait

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CodexWaitOutcome {
    Applied,
    NotRunning,
    Foreign(String),
    Superseded { revision: u64 },
    Refused(String),
    Unconfirmed(String),
    TimedOut,
}

/// Judges one on-disk receipt against an authenticated running proxy generation
/// (`expected_listen`, `expected_run_id`) and target commit.
///
/// Checks `schema_version`, listener ownership, `run_id`, and checks
/// `receipt.error` on `attempted_digest` / `attempted_revision` BEFORE
/// reporting applied success.
pub(crate) fn evaluate_receipt(
    receipt: &SimpleAppliedReceipt,
    expected_listen: &str,
    expected_run_id: Option<&str>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
) -> Option<CodexWaitOutcome> {
    if receipt.schema_version != SCHEMA_V1 {
        return None;
    }
    if receipt.listen.as_deref() != Some(expected_listen) {
        return None;
    }
    if let (Some(expected), Some(actual)) = (expected_run_id, receipt.run_id.as_deref())
        && expected != actual
    {
        return None;
    }
    // Check reload error FIRST so a rejected target fails fast instead of
    // waiting for timeout or matching a stale success state.
    if let Some(error) = &receipt.error {
        let matches_target = receipt.attempted_digest.as_deref() == Some(target_digest)
            || receipt.attempted_revision == Some(target_revision)
            || receipt.status == "broken";
        if matches_target {
            return Some(CodexWaitOutcome::Refused(error.clone()));
        }
    }
    if receipt.applied_revision > target_revision {
        return Some(CodexWaitOutcome::Superseded {
            revision: receipt.applied_revision,
        });
    }
    if receipt.applied_revision == target_revision
        && receipt.applied_active.as_deref() == Some(target_active)
        && receipt.store_sha256.as_deref() == Some(target_digest)
        && receipt.status == "active"
        && receipt.error.is_none()
    {
        return Some(CodexWaitOutcome::Applied);
    }
    None
}

/// Waits (bounded by `budget`) for this environment's authenticated running
/// proxy to publish an applied receipt matching `(target_revision,
/// target_active, target_digest)`.
pub(crate) fn wait_applied(
    dir: &Path,
    config: Option<&AppConfig>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
    budget: Duration,
) -> CodexWaitOutcome {
    let Some(config) = config else {
        return CodexWaitOutcome::NotRunning;
    };
    let deadline = Instant::now() + budget;
    loop {
        let run_id = match probe_state_until(config, deadline) {
            Probe::NotRunning => return CodexWaitOutcome::NotRunning,
            Probe::Foreign(detail) => return CodexWaitOutcome::Foreign(detail),
            Probe::Unsupported => {
                return CodexWaitOutcome::Unconfirmed(format!(
                    "running proxy does not report authenticated state; run `{} restart`",
                    BRAND.binary_name
                ));
            }
            Probe::Error(_) => None,
            Probe::State(state) => Some(state.run_id),
        };
        if let Some(run_id) = run_id
            && let Ok(Some(receipt)) = simple::read_receipt(&SPEC, dir)
            && let Some(outcome) = evaluate_receipt(
                &receipt,
                &config.listen,
                Some(&run_id),
                target_revision,
                target_active,
                target_digest,
            )
        {
            return outcome;
        }
        if Instant::now() >= deadline {
            return CodexWaitOutcome::TimedOut;
        }
        std::thread::sleep(WAIT_POLL_EVERY);
    }
}

fn format_wait_suffix(outcome: &CodexWaitOutcome) -> String {
    match outcome {
        CodexWaitOutcome::Applied => "proxy hot-reloaded".to_string(),
        CodexWaitOutcome::NotRunning => "proxy is not running".to_string(),
        CodexWaitOutcome::Foreign(detail) => {
            format!("another program listens on the configured port ({detail})")
        }
        CodexWaitOutcome::Superseded { revision } => {
            format!("superseded by revision {revision} on running proxy")
        }
        CodexWaitOutcome::Refused(reason) => format!("proxy refused reload ({reason})"),
        CodexWaitOutcome::Unconfirmed(reason) => reason.clone(),
        CodexWaitOutcome::TimedOut => format!(
            "saved on disk, but running proxy did not confirm within {}s (run `{} restart` if running an older proxy)",
            WAIT_BUDGET.as_secs(),
            BRAND.binary_name
        ),
    }
}

// ------------------------------------------------------------------ CLI

#[derive(Debug)]
pub(crate) enum CodexProviderCommand {
    List { json: bool },
    Add(CodexAddArgs),
    Edit(CodexEditArgs),
    Use(String),
    Rm(String),
}

#[derive(Default)]
pub(crate) struct CodexAddArgs {
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
    pub(crate) activate: bool,
}

impl std::fmt::Debug for CodexAddArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodexAddArgs")
            .field("name", &self.name)
            .field(
                "base_url",
                &self
                    .base_url
                    .as_deref()
                    .map(crate::provider_store::display_url),
            )
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("api_key_stdin", &self.api_key_stdin)
            .field("egress", &self.egress.as_ref().map(describe_egress_secret))
            .field("activate", &self.activate)
            .finish()
    }
}

#[derive(Default)]
pub(crate) struct CodexEditArgs {
    pub(crate) reference: String,
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
}

impl std::fmt::Debug for CodexEditArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CodexEditArgs")
            .field("reference", &self.reference)
            .field("name", &self.name)
            .field(
                "base_url",
                &self
                    .base_url
                    .as_deref()
                    .map(crate::provider_store::display_url),
            )
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("api_key_stdin", &self.api_key_stdin)
            .field("egress", &self.egress.as_ref().map(describe_egress_secret))
            .finish()
    }
}

fn describe_egress_secret(raw: &Secret) -> String {
    EgressSetting::parse(raw.expose())
        .map(|setting| setting.describe())
        .unwrap_or_else(|_| "[redacted]".to_string())
}

/// Formats an unrecognized CLI token safely without ever echoing raw values
/// that may contain secrets.
fn safe_unknown_arg(token: &str) -> String {
    if token.starts_with("--") {
        let flag = token.split('=').next().unwrap_or("--");
        format!("option `{flag}`")
    } else {
        "unexpected argument".to_string()
    }
}

/// Parses `codex-provider <subcommand> ...`.
pub(crate) fn parse(args: &[String]) -> Result<CodexProviderCommand> {
    let bin = BRAND.binary_name;
    let usage = || format!("usage:\n\n{}", usage_tail());
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => Ok(CodexProviderCommand::List { json: false }),
        ["list", "--json"] => Ok(CodexProviderCommand::List { json: true }),
        ["list", ..] => bail!(
            "Unexpected argument for `{bin} codex-provider list`\n{}",
            usage()
        ),
        ["use", reference] if !reference.starts_with("--") => {
            Ok(CodexProviderCommand::Use((*reference).to_string()))
        }
        ["use", ..] => bail!(
            "Expected `<id|name>` for `{bin} codex-provider use`\n{}",
            usage()
        ),
        ["rm", reference] if !reference.starts_with("--") => {
            Ok(CodexProviderCommand::Rm((*reference).to_string()))
        }
        ["rm", ..] => bail!(
            "Expected `<id|name>` for `{bin} codex-provider rm`\n{}",
            usage()
        ),
        ["add", rest @ ..] => {
            let mut parsed = CodexAddArgs::default();
            let mut iter = rest.iter();
            while let Some(word) = iter.next() {
                let mut value = |flag: &str, reject_flag_like: bool| -> Result<String> {
                    let next = iter
                        .next()
                        .with_context(|| format!("Missing value for {flag}"))?;
                    if reject_flag_like && next.starts_with("--") {
                        bail!("Missing value for {flag}");
                    }
                    Ok((*next).to_string())
                };
                match *word {
                    "--name" => parsed.name = Some(value("--name", true)?),
                    "--base-url" => parsed.base_url = Some(value("--base-url", true)?),
                    "--api-key" => parsed.api_key = Some(Secret::new(value("--api-key", false)?)),
                    "--api-key-stdin" => parsed.api_key_stdin = true,
                    "--egress" => parsed.egress = Some(Secret::new(value("--egress", true)?)),
                    "--use" => parsed.activate = true,
                    other => bail!(
                        "Unknown {} for `{bin} codex-provider add`\n{}",
                        safe_unknown_arg(other),
                        usage()
                    ),
                }
            }
            if parsed.base_url.is_none() {
                bail!(
                    "Missing `--base-url <url>` for `{bin} codex-provider add`\n{}",
                    usage()
                );
            }
            if parsed.api_key.is_some() == parsed.api_key_stdin {
                bail!("Give exactly one of `--api-key <key>` or `--api-key-stdin`");
            }
            Ok(CodexProviderCommand::Add(parsed))
        }
        ["edit", reference, rest @ ..] if !reference.starts_with("--") => {
            let mut parsed = CodexEditArgs {
                reference: (*reference).to_string(),
                ..CodexEditArgs::default()
            };
            let mut iter = rest.iter();
            while let Some(word) = iter.next() {
                let mut value = |flag: &str, reject_flag_like: bool| -> Result<String> {
                    let next = iter
                        .next()
                        .with_context(|| format!("Missing value for {flag}"))?;
                    if reject_flag_like && next.starts_with("--") {
                        bail!("Missing value for {flag}");
                    }
                    Ok((*next).to_string())
                };
                match *word {
                    "--name" => parsed.name = Some(value("--name", true)?),
                    "--base-url" => parsed.base_url = Some(value("--base-url", true)?),
                    "--api-key" => parsed.api_key = Some(Secret::new(value("--api-key", false)?)),
                    "--api-key-stdin" => parsed.api_key_stdin = true,
                    "--egress" => parsed.egress = Some(Secret::new(value("--egress", true)?)),
                    other => bail!(
                        "Unknown {} for `{bin} codex-provider edit`\n{}",
                        safe_unknown_arg(other),
                        usage()
                    ),
                }
            }
            if parsed.api_key.is_some() && parsed.api_key_stdin {
                bail!("Cannot specify both `--api-key` and `--api-key-stdin`");
            }
            if parsed.name.is_none()
                && parsed.base_url.is_none()
                && parsed.api_key.is_none()
                && !parsed.api_key_stdin
                && parsed.egress.is_none()
            {
                bail!(
                    "Nothing to edit: provide at least one of --name, --base-url, --api-key, --api-key-stdin, or --egress"
                );
            }
            Ok(CodexProviderCommand::Edit(parsed))
        }
        ["edit", ..] => bail!(
            "Expected `<id|name>` for `{bin} codex-provider edit`\n{}",
            usage()
        ),
        _ => bail!("Unknown `{bin} codex-provider` command\n{}", usage()),
    }
}

pub(crate) fn run(command: CodexProviderCommand) -> Result<()> {
    match command {
        CodexProviderCommand::List { json } => run_list(json),
        CodexProviderCommand::Add(args) => run_add(args),
        CodexProviderCommand::Edit(args) => run_edit(args),
        CodexProviderCommand::Use(reference) => run_use(&reference),
        CodexProviderCommand::Rm(reference) => run_rm(&reference),
    }
}

fn read_secret_input(api_key: Option<Secret>, api_key_stdin: bool) -> Result<Option<Secret>> {
    match (api_key, api_key_stdin) {
        (Some(key), false) => Ok(Some(key)),
        (None, true) => Ok(Some(Secret::new(crate::read_api_key_stdin(
            std::io::stdin().lock(),
        )?))),
        (None, false) => Ok(None),
        (Some(_), true) => bail!("Cannot specify both `--api-key` and `--api-key-stdin`"),
    }
}

fn listen_of(config: Option<&AppConfig>) -> Option<SocketAddr> {
    config.and_then(|cfg| cfg.listen.parse().ok())
}

struct ReadOnlyView {
    config: Option<AppConfig>,
    store: SimpleProviderStore,
    /// `None` when synthesized from legacy `config.json` without persisting.
    digest: Option<String>,
}

/// Strictly read-only store lookup for `codex-provider list`: never acquires a
/// write lock, never creates directories, and never writes `codex-providers.json`.
fn open_store_for_read(dir: &Path) -> Result<ReadOnlyView> {
    let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))?;
    let listen = listen_of(config.as_ref());
    match simple::load(&SPEC, dir, listen, Repair::Inspect) {
        SimpleLoadResult::Ok(store, digest) => Ok(ReadOnlyView {
            config,
            store,
            digest: Some(digest),
        }),
        SimpleLoadResult::Missing => {
            if let Some((base_url, api_key)) = config.as_ref().and_then(extract_legacy_codex_route)
            {
                let store = build_migrated_store(base_url, api_key, listen)?;
                return Ok(ReadOnlyView {
                    config,
                    store,
                    digest: None,
                });
            }
            bail!(
                "no Codex providers are saved yet; run `{} {}` first",
                BRAND.binary_name,
                SPEC.init_command
            );
        }
        other => bail!(
            "{}",
            load_error_message(&other).unwrap_or_else(|| "failed to load Codex store".to_string())
        ),
    }
}

fn proxy_status_summary(
    dir: &Path,
    config: Option<&AppConfig>,
    store: &SimpleProviderStore,
    digest: &str,
) -> String {
    let Some(config) = config else {
        return "not running".to_string();
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let run_id = match probe_state_until(config, deadline) {
        Probe::NotRunning => return "not running".to_string(),
        Probe::Foreign(detail) => return format!("another program listens ({detail})"),
        Probe::Unsupported => return "running (does not report authenticated state)".to_string(),
        Probe::Error(detail) => return format!("state unknown ({detail})"),
        Probe::State(state) => state.run_id,
    };
    match simple::read_receipt(&SPEC, dir) {
        Ok(Some(receipt)) => {
            if receipt.listen.as_deref() != Some(config.listen.as_str())
                || receipt
                    .run_id
                    .as_deref()
                    .is_some_and(|actual| actual != run_id)
            {
                return "running (stale receipt from another generation)".to_string();
            }
            let same = receipt.applied_revision == store.revision
                && receipt.applied_active.as_deref() == Some(store.active_id.as_str())
                && receipt.store_sha256.as_deref() == Some(digest)
                && receipt.status == "active"
                && receipt.error.is_none();
            let mut text = if same {
                format!("applied (revision {})", receipt.applied_revision)
            } else {
                format!(
                    "applies revision {} ({})",
                    receipt.applied_revision, receipt.status
                )
            };
            if let Some(error) = &receipt.error {
                text.push_str(&format!("; error: {error}"));
            }
            text
        }
        Ok(None) => "running (no receipt yet)".to_string(),
        Err(error) => format!("receipt unreadable ({error:#})"),
    }
}

fn run_list(json: bool) -> Result<()> {
    let dir = app_config_dir()?;
    let ReadOnlyView {
        config,
        store,
        digest,
    } = open_store_for_read(&dir)?;
    let pending = digest.is_none();
    let rows: Vec<serde_json::Value> = store
        .providers
        .iter()
        .map(|provider| {
            serde_json::json!({
                "id": if pending { "(pending)" } else { provider.id.as_str() },
                "name": provider.name,
                "base_url": provider.base_url,
                "egress": provider.egress.describe(),
                "source": provider.source,
                "key": crate::redact::last4(provider.api_key.expose()),
                "active": store.active_id == provider.id,
            })
        })
        .collect();
    if json {
        let mut payload = serde_json::json!({
            "revision": if pending { 0 } else { store.revision },
            "active_id": if pending { serde_json::Value::Null } else { serde_json::Value::String(store.active_id.clone()) },
            "providers": rows,
        });
        if pending {
            payload["pending_migration"] = serde_json::Value::Bool(true);
        }
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    println!(
        "  ID              NAME                 URL                                  EGRESS      SOURCE     KEY"
    );
    for row in &rows {
        let text = |key: &str| row[key].as_str().unwrap_or_default();
        println!(
            "{} {:<15} {:<20} {:<36} {:<11} {:<10} {}",
            if row["active"] == true { "*" } else { " " },
            text("id"),
            text("name"),
            text("base_url"),
            text("egress"),
            text("source"),
            text("key")
        );
    }
    if let Some(digest) = digest.as_deref() {
        println!(
            "saved: revision {}; proxy: {}",
            store.revision,
            proxy_status_summary(&dir, config.as_ref(), &store, digest)
        );
    } else {
        println!(
            "not saved yet: the Codex route in config.json will migrate into {} on proxy start or the next `{} {}` write",
            SPEC.store_file, BRAND.binary_name, SPEC.cli_command
        );
    }
    Ok(())
}

fn resolve_reference<'a>(
    store: &'a SimpleProviderStore,
    reference: &str,
) -> Result<&'a SimpleProvider> {
    match store.find(reference) {
        Ok(provider) => Ok(provider),
        Err(ids) if ids.is_empty() => bail!("no Codex provider matches \"{reference}\""),
        Err(ids) => bail!(
            "\"{reference}\" matches multiple Codex providers: {}",
            ids.join(", ")
        ),
    }
}

struct WriteContext {
    dir: PathBuf,
    config: AppConfig,
    store: SimpleProviderStore,
    config_writer: Option<crate::provider_cli::ConfigWriter>,
    _codex_lock: fs::File,
    _init_lock: fs::File,
}

impl WriteContext {
    fn open(require_existing_store: bool) -> Result<Self> {
        let init_lock = crate::lock_initialization()?;
        let config_writer =
            crate::provider_cli::ConfigWriter::open(crate::provider_store::Op::CodexInit)?;
        let dir = app_config_dir()?;
        let codex_lock = simple::lock(&SPEC, &dir)?;
        // Read config.json strictly AFTER acquiring all writer locks.
        let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))?
            .with_context(|| {
                format!(
                    "Codex is not initialized yet; run `{} {}` first",
                    BRAND.binary_name, SPEC.init_command
                )
            })?;
        let listen = listen_of(Some(&config));
        let store = match ensure_migrated_locked(&dir, Some(&config), listen)? {
            Some((store, _)) => store,
            None if !require_existing_store => SimpleProviderStore::new_empty(),
            None => bail!(
                "no Codex providers are saved yet; run `{} {}` or `{} {} add` first",
                BRAND.binary_name,
                SPEC.init_command,
                BRAND.binary_name,
                SPEC.cli_command
            ),
        };
        Ok(Self {
            dir,
            config,
            store,
            config_writer,
            _codex_lock: codex_lock,
            _init_lock: init_lock,
        })
    }

    fn listen(&self) -> Option<SocketAddr> {
        listen_of(Some(&self.config))
    }

    fn save_and_project(&self) -> Result<String> {
        let writer = self.config_writer.as_ref();
        commit_store_and_projection(
            &self.dir,
            &self.store,
            self.listen(),
            &|path, cfg| match writer {
                Some(w) => w.write(path, cfg),
                None => write_app_config_at(path, cfg),
            },
        )
    }
}

fn run_add(args: CodexAddArgs) -> Result<()> {
    let raw_url = args
        .base_url
        .as_deref()
        .context("Missing `--base-url <url>`")?;
    let base_url = normalize_codex_base_url(raw_url)?;
    let api_key =
        read_secret_input(args.api_key, args.api_key_stdin)?.context("Missing API key")?;
    validate_provider_api_key(api_key.expose())?;
    let egress = match args.egress.as_ref() {
        Some(raw) => EgressSetting::parse(raw.expose())?,
        None => EgressSetting::inherit(),
    };

    let mut ctx = WriteContext::open(false)?;
    let listen = ctx.listen();
    let id = ctx.store.add(
        &SPEC,
        SimpleProviderInput {
            name: args.name,
            base_url,
            api_key,
            egress,
            source: "manual".to_string(),
        },
        args.activate,
        listen,
    )?;
    let is_active = ctx.store.active_id == id;
    let name = ctx
        .store
        .find_by_id(&id)
        .expect("added provider")
        .name
        .clone();
    let revision = ctx.store.revision;
    let digest = ctx.save_and_project()?;
    let dir = ctx.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    if is_active {
        let waited = wait_applied(&dir, Some(&config), revision, &id, &digest, WAIT_BUDGET);
        println!(
            "added and activated Codex provider {} ({}, revision {}; {})",
            name,
            id,
            revision,
            format_wait_suffix(&waited)
        );
    } else {
        println!(
            "saved Codex provider {} ({}, revision {}); switch with `{} codex-provider use {}`",
            name, id, revision, BRAND.binary_name, name
        );
    }
    Ok(())
}

fn run_edit(args: CodexEditArgs) -> Result<()> {
    let base_url = args
        .base_url
        .as_deref()
        .map(normalize_codex_base_url)
        .transpose()?;
    let api_key = read_secret_input(args.api_key, args.api_key_stdin)?;
    if let Some(key) = &api_key {
        validate_provider_api_key(key.expose())?;
    }
    let egress = args
        .egress
        .as_ref()
        .map(|raw| EgressSetting::parse(raw.expose()))
        .transpose()?;

    let mut ctx = WriteContext::open(true)?;
    let target_id = resolve_reference(&ctx.store, &args.reference)?.id.clone();
    let listen = ctx.listen();
    let is_active = ctx.store.edit(
        &SPEC,
        &target_id,
        SimpleProviderPatch {
            name: args.name,
            base_url,
            api_key,
            egress,
        },
        listen,
    )?;
    let name = ctx
        .store
        .find_by_id(&target_id)
        .expect("edited provider")
        .name
        .clone();
    let revision = ctx.store.revision;
    let digest = ctx.save_and_project()?;
    let dir = ctx.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    if is_active {
        let waited = wait_applied(
            &dir,
            Some(&config),
            revision,
            &target_id,
            &digest,
            WAIT_BUDGET,
        );
        println!(
            "updated active Codex provider {} ({}, revision {}; {})",
            name,
            target_id,
            revision,
            format_wait_suffix(&waited)
        );
    } else {
        println!(
            "updated Codex provider {} ({}, revision {})",
            name, target_id, revision
        );
    }
    Ok(())
}

fn run_use(reference: &str) -> Result<()> {
    let mut ctx = WriteContext::open(true)?;
    let target_id = resolve_reference(&ctx.store, reference)?.id.clone();
    let listen = ctx.listen();
    ctx.store.use_provider(&SPEC, &target_id, listen)?;
    let name = ctx
        .store
        .find_by_id(&target_id)
        .expect("active provider")
        .name
        .clone();
    let revision = ctx.store.revision;
    let digest = ctx.save_and_project()?;
    let dir = ctx.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    let waited = wait_applied(
        &dir,
        Some(&config),
        revision,
        &target_id,
        &digest,
        WAIT_BUDGET,
    );
    println!(
        "switched Codex to {} ({}, revision {}; {})",
        name,
        target_id,
        revision,
        format_wait_suffix(&waited)
    );
    Ok(())
}

fn run_rm(reference: &str) -> Result<()> {
    let mut ctx = WriteContext::open(true)?;
    let target_id = resolve_reference(&ctx.store, reference)?.id.clone();
    let listen = ctx.listen();
    let removed = ctx.store.remove(&SPEC, &target_id, listen)?;
    let revision = ctx.store.revision;
    ctx.save_and_project()?;
    drop(ctx);

    println!(
        "removed Codex provider {} ({}, revision {})",
        removed.name, removed.id, revision
    );
    Ok(())
}

// ------------------------------------------------------------------ WebUI bridge

#[cfg(feature = "ui")]
pub(crate) struct CodexUiRepair {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) command: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct CodexUiReceipt {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) error: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct CodexUiInspect {
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) store: Option<SimpleProviderStore>,
    pub(crate) receipt: CodexUiReceipt,
    pub(crate) repair: Option<CodexUiRepair>,
}

#[cfg(feature = "ui")]
pub(crate) struct CodexUiWriteResult {
    pub(crate) disk: &'static str,
    pub(crate) id: String,
    pub(crate) revision: u64,
    pub(crate) active_id: String,
    pub(crate) proxy: &'static str,
    pub(crate) observed_revision: Option<u64>,
    pub(crate) detail: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) enum CodexUiWriteError {
    BaselineConflict,
    NotInitialized(String),
    SecurityRepair(crate::ui::state::Repair),
    StoreRepair(CodexUiRepair),
    NotFound(String),
    ActiveProvider(String),
    InvalidInput(&'static str, String),
    LockUnavailable(String),
    Unknown,
}

#[cfg(feature = "ui")]
fn classify_load_repair(loaded: &SimpleLoadResult) -> Option<CodexUiRepair> {
    let bin = BRAND.binary_name;
    match loaded {
        SimpleLoadResult::Unreadable(reason) => Some(CodexUiRepair {
            code: "codex_store_unreadable",
            message: format!(
                "{} 无法读取（{reason}）；请检查权限或所有者",
                SPEC.store_file
            ),
            command: Some(format!("{bin} doctor codex")),
        }),
        SimpleLoadResult::FutureSchema(version) => Some(CodexUiRepair {
            code: "codex_store_future",
            message: format!(
                "{} 由更新的版本写入（schema_version {version}）",
                SPEC.store_file
            ),
            command: Some(format!("{bin} update")),
        }),
        SimpleLoadResult::Oversized => Some(CodexUiRepair {
            code: "codex_store_oversized",
            message: format!(
                "{} 超过最大体积限制（{} 字节）",
                SPEC.store_file, MAX_STORE_BYTES
            ),
            command: None,
        }),
        SimpleLoadResult::Corrupt(reason) => Some(CodexUiRepair {
            code: "codex_store_corrupt",
            message: format!("{} 已损坏（{reason}）", SPEC.store_file),
            command: Some(format!("{bin} {} --base-url <地址>", SPEC.init_command)),
        }),
        SimpleLoadResult::Missing | SimpleLoadResult::Ok(..) => None,
    }
}

#[cfg(feature = "ui")]
fn inspect_receipt_for_ui(
    dir: &Path,
    config: Option<&AppConfig>,
    probe: Option<&Probe>,
    saved: Option<(&SimpleProviderStore, &str)>,
) -> CodexUiReceipt {
    let receipt = match simple::read_receipt(&SPEC, dir) {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            let status = match probe {
                Some(Probe::NotRunning) => "not_running",
                Some(Probe::Foreign(_)) => "foreign",
                Some(Probe::Unsupported) => "unsupported",
                _ => "missing",
            };
            return CodexUiReceipt {
                status,
                applied_active: None,
                applied_revision: None,
                error: None,
            };
        }
        Err(_) => {
            return CodexUiReceipt {
                status: "corrupt",
                applied_active: None,
                applied_revision: None,
                error: None,
            };
        }
    };
    let applied_active = receipt.applied_active.clone();
    let applied_revision = Some(receipt.applied_revision);
    let error = receipt.error.clone();
    let status = match probe {
        Some(Probe::NotRunning) => "not_running",
        Some(Probe::Foreign(_)) => "foreign",
        Some(Probe::Unsupported) => "unsupported",
        Some(Probe::State(state)) => {
            let expected_listen = config.map(|c| c.listen.as_str());
            if receipt.listen.as_deref() != expected_listen
                || receipt.run_id.as_deref() != Some(state.run_id.as_str())
            {
                "stale"
            } else if let Some((store, digest)) = saved {
                match evaluate_receipt(
                    &receipt,
                    expected_listen.unwrap_or_default(),
                    Some(&state.run_id),
                    store.revision,
                    &store.active_id,
                    digest,
                ) {
                    Some(CodexWaitOutcome::Applied) => "applied",
                    Some(CodexWaitOutcome::Refused(_)) => "refused",
                    Some(CodexWaitOutcome::Superseded { .. }) => "pending",
                    _ if receipt.status == "broken" => "broken",
                    _ => "pending",
                }
            } else if receipt.status == "active" {
                "applied"
            } else if receipt.status == "broken" {
                "broken"
            } else {
                "pending"
            }
        }
        None | Some(Probe::Error(_)) => "unconfirmed",
    };
    CodexUiReceipt {
        status,
        applied_active,
        applied_revision,
        error,
    }
}

/// Strictly read-only Codex provider inspection for WebUI snapshots:
/// never acquires write locks, never creates directories, and never triggers
/// persistent migration to `codex-providers.json`.
#[cfg(feature = "ui")]
pub(crate) fn inspect_for_ui(
    dir: &Path,
    config: Option<&AppConfig>,
    probe: Option<&Probe>,
) -> CodexUiInspect {
    let listen = listen_of(config);
    let loaded = simple::load(&SPEC, dir, listen, Repair::Inspect);
    match loaded {
        SimpleLoadResult::Ok(store, digest) => {
            let baseline = Some(simple::baseline_of(store.revision, &digest));
            let receipt = inspect_receipt_for_ui(dir, config, probe, Some((&store, &digest)));
            let configured = !store.providers.is_empty();
            CodexUiInspect {
                configured,
                pending_migration: false,
                baseline,
                store: Some(store),
                receipt,
                repair: None,
            }
        }
        SimpleLoadResult::Missing => {
            if let Some((base_url, api_key)) = config.and_then(extract_legacy_codex_route)
                && let Ok(store) = build_migrated_store(base_url, api_key, listen)
            {
                let receipt = inspect_receipt_for_ui(dir, config, probe, None);
                return CodexUiInspect {
                    configured: true,
                    pending_migration: true,
                    baseline: Some("pending".to_string()),
                    store: Some(store),
                    receipt,
                    repair: None,
                };
            }
            let receipt = inspect_receipt_for_ui(dir, config, probe, None);
            CodexUiInspect {
                configured: false,
                pending_migration: false,
                baseline: Some("absent".to_string()),
                store: None,
                receipt,
                repair: None,
            }
        }
        other => {
            let repair = classify_load_repair(&other);
            let receipt = inspect_receipt_for_ui(dir, config, probe, None);
            CodexUiInspect {
                configured: false,
                pending_migration: false,
                baseline: None,
                store: None,
                receipt,
                repair,
            }
        }
    }
}

#[cfg(feature = "ui")]
fn map_wait_outcome(
    outcome: &CodexWaitOutcome,
    revision: u64,
) -> (&'static str, Option<u64>, Option<String>) {
    match outcome {
        CodexWaitOutcome::Applied => ("applied", Some(revision), None),
        CodexWaitOutcome::NotRunning => ("not_running", None, None),
        CodexWaitOutcome::Foreign(detail) => ("foreign", None, Some(detail.clone())),
        CodexWaitOutcome::Superseded { revision } => ("superseded", Some(*revision), None),
        CodexWaitOutcome::Refused(reason) => ("refused", None, Some(reason.clone())),
        CodexWaitOutcome::Unconfirmed(reason) => ("unconfirmed", None, Some(reason.clone())),
        CodexWaitOutcome::TimedOut => ("timed_out", None, None),
    }
}

#[cfg(feature = "ui")]
fn map_store_error(error: anyhow::Error) -> CodexUiWriteError {
    let text = format!("{error:#}");
    if text.contains("already exists") {
        return CodexUiWriteError::InvalidInput("name_taken", "已有同名的 Codex 服务商".into());
    }
    if text.contains("provider name must be") {
        return CodexUiWriteError::InvalidInput(
            "name_invalid",
            "名称需为 1–64 个字符，不含控制字符，首尾不能有空格".into(),
        );
    }
    if text.contains("local secret") {
        return CodexUiWriteError::InvalidInput(
            "credential_is_local_secret",
            "这是本机代理密钥，不是上游服务商的 API Key".into(),
        );
    }
    if text.contains("API key") || text.contains("api_key") {
        return CodexUiWriteError::InvalidInput(
            "credential_invalid",
            "API Key 无效：必须是一行非空文本，首尾不能有空格，且不能超长".into(),
        );
    }
    if text.contains("cannot remove the active") {
        return CodexUiWriteError::ActiveProvider(
            "当前正在使用这个 Codex 服务商，不能删除；请先切换到其他服务商".into(),
        );
    }
    if text.contains("no Codex provider with id") {
        return CodexUiWriteError::NotFound("Codex 服务商不存在（可能已被删除）".into());
    }
    if text.contains("proxy") || text.contains("egress") || text.contains("own listen") {
        return CodexUiWriteError::InvalidInput(
            "egress_invalid",
            "出口代理无效：只支持 http:// 代理，且不能指向 AITP 自己".into(),
        );
    }
    if text.contains("URL")
        || text.contains("url")
        || text.contains("scheme")
        || text.contains("host")
    {
        return CodexUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：需以 http:// 或 https:// 开头，不能带账号、查询参数或 #".into(),
        );
    }
    CodexUiWriteError::InvalidInput("invalid", "保存被拒绝：配置无效".into())
}

#[cfg(feature = "ui")]
struct UiCodexWriteCtx {
    paths: crate::provider_store::StoreCtx,
    config: AppConfig,
    store: SimpleProviderStore,
    current_digest: Option<String>,
    _codex_lock: fs::File,
    _providers_lock: Option<fs::File>,
    _init_lock: fs::File,
}

#[cfg(feature = "ui")]
impl UiCodexWriteCtx {
    fn open(
        paths: crate::provider_store::StoreCtx,
        expected_baseline: &str,
        require_existing_store: bool,
    ) -> std::result::Result<Self, CodexUiWriteError> {
        let init_lock = paths
            .env()
            .lock_initialization()
            .map_err(|_| CodexUiWriteError::LockUnavailable("无法锁定初始化锁".into()))?;
        let has_claude_files = paths.store.exists()
            || paths.journal.exists()
            || paths
                .dir
                .join(crate::provider_store::RECONCILE_FILE)
                .exists();
        let providers_lock = if has_claude_files {
            let lock = crate::provider_store::lock_providers_inspect(&paths).map_err(|_| {
                CodexUiWriteError::LockUnavailable("无法锁定 Claude 服务商存储".into())
            })?;
            if paths.journal.exists()
                || paths
                    .dir
                    .join(crate::provider_store::RECONCILE_FILE)
                    .exists()
            {
                return Err(CodexUiWriteError::StoreRepair(CodexUiRepair {
                    code: "claude_journal_pending",
                    message: "Claude 存储有未完成的操作，暂不能修改 config.json；请先在终端修复"
                        .into(),
                    command: Some(format!("{} doctor", BRAND.binary_name)),
                }));
            }
            Some(lock)
        } else {
            None
        };
        let codex_lock = simple::lock(&SPEC, &paths.dir).map_err(|_| {
            CodexUiWriteError::LockUnavailable("无法锁定 codex-providers.lock".into())
        })?;

        // Re-check directory + config + Codex store + Claude store security
        // strictly UNDER the writer locks before reading or projecting anything.
        if let Some(repair) = crate::ui::state::check_dir_and_files(
            &paths.dir,
            &[&paths.config, &SPEC.store_path(&paths.dir), &paths.store],
        ) {
            return Err(CodexUiWriteError::SecurityRepair(repair));
        }

        let config = read_app_config_at_if_present(&paths.config)
            .map_err(|_| CodexUiWriteError::Unknown)?
            .ok_or_else(|| {
                CodexUiWriteError::NotInitialized(format!(
                    "当前环境尚未初始化；请先在终端运行 `{} {} --base-url <地址>`",
                    BRAND.binary_name, SPEC.init_command
                ))
            })?;
        // Enforce loopback listen address before allowing mutation or wait_applied probe.
        let listen = match config.listen.parse::<SocketAddr>() {
            Ok(addr) if addr.ip().is_loopback() => Some(addr),
            _ => {
                return Err(CodexUiWriteError::StoreRepair(CodexUiRepair {
                    code: "listen_invalid",
                    message: "config.json 里的代理监听地址无效（必须是本机回环地址）".into(),
                    command: Some(format!(
                        "{} {} --base-url <地址>",
                        BRAND.binary_name, SPEC.init_command
                    )),
                }));
            }
        };

        // Verify baseline BEFORE any lazy migration.
        let loaded = simple::load(&SPEC, &paths.dir, listen, Repair::Inspect);
        let (current_baseline, existing_store, current_digest) = match loaded {
            SimpleLoadResult::Ok(store, digest) => (
                simple::baseline_of(store.revision, &digest),
                Some(store),
                Some(digest),
            ),
            SimpleLoadResult::Missing => {
                let has_legacy = extract_legacy_codex_route(&config).is_some();
                (
                    if has_legacy {
                        "pending".to_string()
                    } else {
                        "absent".to_string()
                    },
                    None,
                    None,
                )
            }
            other => {
                let repair = classify_load_repair(&other).unwrap_or(CodexUiRepair {
                    code: "codex_store_corrupt",
                    message: format!("{} 无法读取", SPEC.store_file),
                    command: Some(format!("{} {}", BRAND.binary_name, SPEC.init_command)),
                });
                return Err(CodexUiWriteError::StoreRepair(repair));
            }
        };
        if current_baseline != expected_baseline {
            return Err(CodexUiWriteError::BaselineConflict);
        }

        // Synthesize any pending migration strictly IN MEMORY — never persist
        // before the requested mutation is validated and applied.
        let (store, current_digest) = match existing_store {
            Some(store) => (store, current_digest),
            None => match extract_legacy_codex_route(&config) {
                Some((base_url, api_key)) => {
                    let migrated =
                        build_migrated_store(base_url, api_key, listen).map_err(map_store_error)?;
                    (migrated, None)
                }
                None if !require_existing_store => (SimpleProviderStore::new_empty(), None),
                None => {
                    return Err(CodexUiWriteError::NotFound(
                        "当前还没有保存任何 Codex 服务商".into(),
                    ));
                }
            },
        };

        Ok(Self {
            paths,
            config,
            store,
            current_digest,
            _codex_lock: codex_lock,
            _providers_lock: providers_lock,
            _init_lock: init_lock,
        })
    }

    fn listen(&self) -> Option<SocketAddr> {
        listen_of(Some(&self.config))
    }

    fn save_and_project(&self) -> std::result::Result<String, CodexUiWriteError> {
        let paths = &self.paths;
        // Re-verify Claude store safety with inspect-only semantics BEFORE projecting
        // into `config.json`. Never call `provider_store::load` (`Repair::Fix`) from UI.
        if let Some(repair) = crate::ui::state::check_dir_and_files(
            &paths.dir,
            &[&paths.config, &SPEC.store_path(&paths.dir), &paths.store],
        ) {
            return Err(CodexUiWriteError::SecurityRepair(repair));
        }
        let claude_store_state = if paths.store.exists() {
            match crate::provider_store::inspect(&paths.store, self.listen()) {
                crate::provider_store::Loaded::Ok(store, digest) => Some((store, digest)),
                crate::provider_store::Loaded::Missing => None,
                crate::provider_store::Loaded::Unreadable(_) => {
                    return Err(CodexUiWriteError::StoreRepair(CodexUiRepair {
                        code: "store_unreadable",
                        message: "Claude 的 providers.json 无法读取，已拒绝投影到 config.json"
                            .into(),
                        command: Some(format!("{} doctor claude", BRAND.binary_name)),
                    }));
                }
                crate::provider_store::Loaded::FutureSchema(_) => {
                    return Err(CodexUiWriteError::StoreRepair(CodexUiRepair {
                        code: "store_future",
                        message:
                            "Claude 的 providers.json 由更新版本写入，已拒绝投影到 config.json"
                                .into(),
                        command: Some(format!("{} update", BRAND.binary_name)),
                    }));
                }
                crate::provider_store::Loaded::Corrupt(_) => {
                    return Err(CodexUiWriteError::StoreRepair(CodexUiRepair {
                        code: "store_corrupt",
                        message: "Claude 的 providers.json 已损坏，已拒绝投影到 config.json".into(),
                        command: Some(format!("{} init --base-url <地址>", BRAND.binary_name)),
                    }));
                }
            }
        } else {
            None
        };
        let write_config = |path: &Path, cfg: &AppConfig| -> Result<()> {
            if path != paths.config {
                return write_app_config_at(path, cfg);
            }
            let Some((claude_store, digest)) = claude_store_state.as_ref() else {
                return write_app_config_at(path, cfg);
            };
            let mut next = cfg.clone();
            if claude_store.local_secret.is_some()
                && !paths
                    .dir
                    .join(crate::provider_store::RECONCILE_FILE)
                    .exists()
                && crate::provider_store::restored_kind(paths, claude_store, digest).is_none()
            {
                next.providers.claude = claude_store.projection();
            }
            crate::provider_store::write_config_journaled(
                paths,
                Some((claude_store.as_ref(), digest.as_str())),
                crate::provider_store::Op::CodexInit,
                &next,
            )
        };
        commit_store_and_projection(&self.paths.dir, &self.store, self.listen(), &write_config)
            .map_err(|error| {
                let text = format!("{error:#}");
                if text.contains("exceeds maximum size") {
                    CodexUiWriteError::InvalidInput(
                        "invalid",
                        "保存被拒绝：codex-providers.json 超过 1 MiB 限制".into(),
                    )
                } else {
                    CodexUiWriteError::Unknown
                }
            })
    }
}

#[cfg(feature = "ui")]
pub(crate) fn ui_add(
    paths: crate::provider_store::StoreCtx,
    expected_baseline: &str,
    name: Option<String>,
    raw_base_url: &str,
    api_key: Secret,
    egress: EgressSetting,
    activate: bool,
) -> std::result::Result<CodexUiWriteResult, CodexUiWriteError> {
    let base_url = normalize_codex_base_url(raw_base_url).map_err(|_| {
        CodexUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：需以 http:// 或 https:// 开头，不能带账号、查询参数或 #".into(),
        )
    })?;
    validate_provider_api_key(api_key.expose()).map_err(map_store_error)?;
    let mut ctx = UiCodexWriteCtx::open(paths, expected_baseline, false)?;
    let listen = ctx.listen();
    let id = ctx
        .store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: name.filter(|s| !s.is_empty()),
                base_url,
                api_key,
                egress,
                source: "manual".to_string(),
            },
            activate,
            listen,
        )
        .map_err(map_store_error)?;
    let is_active = ctx.store.active_id == id;
    let active_id = ctx.store.active_id.clone();
    let revision = ctx.store.revision;
    let digest = ctx.save_and_project()?;
    let dir = ctx.paths.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    let (proxy, observed_revision, detail) = if is_active {
        let waited = wait_applied(
            &dir,
            Some(&config),
            revision,
            &active_id,
            &digest,
            WAIT_BUDGET,
        );
        map_wait_outcome(&waited, revision)
    } else {
        ("not_waited", None, None)
    };
    Ok(CodexUiWriteResult {
        disk: "committed",
        id,
        revision,
        active_id,
        proxy,
        observed_revision,
        detail,
    })
}

#[cfg(feature = "ui")]
pub(crate) fn ui_edit(
    paths: crate::provider_store::StoreCtx,
    expected_baseline: &str,
    id: &str,
    name: Option<String>,
    raw_base_url: Option<String>,
    api_key: Option<Secret>,
    egress: Option<simple::SimpleEgressEdit>,
) -> std::result::Result<CodexUiWriteResult, CodexUiWriteError> {
    let base_url = raw_base_url
        .as_deref()
        .map(normalize_codex_base_url)
        .transpose()
        .map_err(|_| {
            CodexUiWriteError::InvalidInput(
                "base_url_invalid",
                "地址无效：需以 http:// 或 https:// 开头，不能带账号、查询参数或 #".into(),
            )
        })?;
    if let Some(key) = &api_key {
        validate_provider_api_key(key.expose()).map_err(map_store_error)?;
    }
    let mut ctx = UiCodexWriteCtx::open(paths, expected_baseline, true)?;
    let existing = ctx
        .store
        .find_by_id(id)
        .ok_or_else(|| CodexUiWriteError::NotFound("Codex 服务商不存在（可能已被删除）".into()))?
        .clone();
    let resolved_egress = match egress {
        None => None,
        Some(simple::SimpleEgressEdit::Mode(mode)) => {
            let parsed = EgressSetting::parse(&mode).map_err(map_store_error)?;
            if parsed.mode == "proxy" {
                return Err(CodexUiWriteError::InvalidInput(
                    "egress_invalid",
                    "出口代理无效".into(),
                ));
            }
            (parsed != existing.egress).then_some(parsed)
        }
        Some(simple::SimpleEgressEdit::ProxyKeep) => {
            if existing.egress.mode != "proxy" || existing.egress.url.is_none() {
                return Err(CodexUiWriteError::InvalidInput(
                    "egress_keep_invalid",
                    "没有已保存的代理地址，请填写新地址".into(),
                ));
            }
            None
        }
        Some(simple::SimpleEgressEdit::ProxyReplace(url)) => {
            let parsed = EgressSetting::parse(url.expose()).map_err(map_store_error)?;
            if parsed.mode != "proxy" {
                return Err(CodexUiWriteError::InvalidInput(
                    "egress_invalid",
                    "出口代理地址无效：只支持 http:// 代理".into(),
                ));
            }
            (parsed != existing.egress).then_some(parsed)
        }
    };
    let patch_name = name.filter(|next| next != &existing.name);
    let patch_url = base_url.filter(|next| next != &existing.base_url);
    // Changing scheme (e.g. HTTPS -> HTTP), host, or port requires re-entering a new API key.
    if let Some(next_url) = patch_url.as_deref() {
        let same_origin = simple::url_origin(next_url).is_some()
            && simple::url_origin(next_url) == simple::url_origin(&existing.base_url);
        if !same_origin && api_key.is_none() {
            return Err(CodexUiWriteError::InvalidInput(
                "credential_required",
                "地址的域名、端口或协议已改变，需要重新填写 API Key".into(),
            ));
        }
    }
    let patch_key = api_key.filter(|next| next.expose() != existing.api_key.expose());
    if patch_name.is_none()
        && patch_url.is_none()
        && patch_key.is_none()
        && resolved_egress.is_none()
    {
        let revision = ctx.store.revision;
        let active_id = ctx.store.active_id.clone();
        return Ok(CodexUiWriteResult {
            disk: "unchanged",
            id: id.to_string(),
            revision,
            active_id,
            proxy: "not_waited",
            observed_revision: None,
            detail: None,
        });
    }
    let listen = ctx.listen();
    let is_active = ctx
        .store
        .edit(
            &SPEC,
            id,
            SimpleProviderPatch {
                name: patch_name,
                base_url: patch_url,
                api_key: patch_key,
                egress: resolved_egress,
            },
            listen,
        )
        .map_err(map_store_error)?;
    let revision = ctx.store.revision;
    let active_id = ctx.store.active_id.clone();
    let digest = ctx.save_and_project()?;
    let dir = ctx.paths.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    let (proxy, observed_revision, detail) = if is_active {
        let waited = wait_applied(
            &dir,
            Some(&config),
            revision,
            &active_id,
            &digest,
            WAIT_BUDGET,
        );
        map_wait_outcome(&waited, revision)
    } else {
        ("not_waited", None, None)
    };
    Ok(CodexUiWriteResult {
        disk: "committed",
        id: id.to_string(),
        revision,
        active_id,
        proxy,
        observed_revision,
        detail,
    })
}

#[cfg(feature = "ui")]
pub(crate) fn ui_use(
    paths: crate::provider_store::StoreCtx,
    expected_baseline: &str,
    id: &str,
) -> std::result::Result<CodexUiWriteResult, CodexUiWriteError> {
    let mut ctx = UiCodexWriteCtx::open(paths, expected_baseline, true)?;
    if ctx.store.find_by_id(id).is_none() {
        return Err(CodexUiWriteError::NotFound(
            "Codex 服务商不存在（可能已被删除）".into(),
        ));
    }
    let already = ctx.store.active_id == id;
    let (disk, revision, digest) = if already {
        let rev = ctx.store.revision;
        let digest = match ctx.current_digest.clone() {
            Some(d) => d,
            None => {
                let bytes = ctx.store.to_checked_bytes(&SPEC).map_err(map_store_error)?;
                crate::provider_store::sha256_hex(&bytes)
            }
        };
        ("already_selected", rev, digest)
    } else {
        let listen = ctx.listen();
        ctx.store
            .use_provider(&SPEC, id, listen)
            .map_err(map_store_error)?;
        let rev = ctx.store.revision;
        let digest = ctx.save_and_project()?;
        ("committed", rev, digest)
    };
    let active_id = ctx.store.active_id.clone();
    let dir = ctx.paths.dir.clone();
    let config = ctx.config.clone();
    drop(ctx);

    let waited = wait_applied(
        &dir,
        Some(&config),
        revision,
        &active_id,
        &digest,
        WAIT_BUDGET,
    );
    let (proxy, observed_revision, detail) = map_wait_outcome(&waited, revision);
    Ok(CodexUiWriteResult {
        disk,
        id: id.to_string(),
        revision,
        active_id,
        proxy,
        observed_revision,
        detail,
    })
}

#[cfg(feature = "ui")]
pub(crate) fn ui_delete(
    paths: crate::provider_store::StoreCtx,
    expected_baseline: &str,
    id: &str,
) -> std::result::Result<CodexUiWriteResult, CodexUiWriteError> {
    let mut ctx = UiCodexWriteCtx::open(paths, expected_baseline, true)?;
    let listen = ctx.listen();
    ctx.store
        .remove(&SPEC, id, listen)
        .map_err(map_store_error)?;
    let revision = ctx.store.revision;
    let active_id = ctx.store.active_id.clone();
    let _ = ctx.save_and_project()?;
    drop(ctx);

    Ok(CodexUiWriteResult {
        disk: "committed",
        id: id.to_string(),
        revision,
        active_id,
        proxy: "not_waited",
        observed_revision: None,
        detail: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_config::ProviderCredentials;

    fn sample_config(
        base_url: &str,
        api_key: &str,
        claude: Option<(&str, &str)>,
        codex: Option<(&str, &str)>,
    ) -> AppConfig {
        AppConfig {
            version: crate::CONFIG_VERSION.get(),
            base_url: base_url.to_string(),
            api_key: api_key.to_string(),
            listen: "127.0.0.1:19908".to_string(),
            ca_cert_path: "/tmp/ca.crt".to_string(),
            ca_key_path: "/tmp/ca.key".to_string(),
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            upstream_proxy: None,
            providers: ProviderCredentials {
                claude: claude.map(|(u, k)| ProviderCredential {
                    base_url: u.to_string(),
                    api_key: k.to_string(),
                }),
                codex: codex.map(|(u, k)| ProviderCredential {
                    base_url: u.to_string(),
                    api_key: k.to_string(),
                }),
            },
        }
    }

    #[test]
    fn lazy_migration_rules_handle_codex_legacy_and_claude_only() {
        // Explicit providers.codex migrates preserving its already-canonical URL.
        let cfg = sample_config(
            "https://claude.example",
            "sk-claude-1234",
            Some(("https://claude.example", "sk-claude-1234")),
            Some(("https://codex.example/tenant/v1", "sk-codex-1234")),
        );
        assert_eq!(
            extract_legacy_codex_route(&cfg),
            Some((
                "https://codex.example/tenant/v1".to_string(),
                "sk-codex-1234".to_string()
            ))
        );

        // Legacy single-route config (no providers.claude / providers.codex) migrates.
        let legacy = sample_config("https://legacy.example", "sk-legacy-1234", None, None);
        assert_eq!(
            extract_legacy_codex_route(&legacy),
            Some((
                "https://legacy.example".to_string(),
                "sk-legacy-1234".to_string()
            ))
        );

        // Claude-only config does NOT auto-migrate into Codex store.
        let claude_only = sample_config(
            "https://claude.example",
            "sk-claude-1234",
            Some(("https://claude.example", "sk-claude-1234")),
            None,
        );
        assert_eq!(extract_legacy_codex_route(&claude_only), None);

        // Standalone Antigravity-only config does NOT migrate.
        let agy_only = sample_config("", "", None, None);
        assert_eq!(extract_legacy_codex_route(&agy_only), None);

        // Local secret in config.json is NEVER migrated.
        let secret = crate::local_secret::issue();
        let bad = sample_config(
            "https://codex.example",
            &secret,
            None,
            Some(("https://codex.example", &secret)),
        );
        assert_eq!(extract_legacy_codex_route(&bad), None);
    }

    #[test]
    fn list_read_is_strictly_read_only_and_creates_no_files() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(crate::CONFIG_FILENAME.get());
        let cfg = sample_config(
            "https://a.example",
            "sk-a-11112222",
            None,
            Some(("https://a.example", "sk-a-11112222")),
        );
        write_app_config_at(&config_path, &cfg).unwrap();

        let view = open_store_for_read(dir.path()).unwrap();
        assert!(view.digest.is_none());
        assert_eq!(view.store.providers.len(), 1);
        assert_eq!(view.store.providers[0].base_url, "https://a.example");
        // Neither codex-providers.json nor codex-providers.lock was created!
        assert!(!SPEC.store_path(dir.path()).exists());
        assert!(!SPEC.lock_path(dir.path()).exists());
    }

    #[test]
    fn compatibility_projection_updates_only_providers_codex() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(crate::CONFIG_FILENAME.get());
        let initial = sample_config(
            "https://claude.example",
            "sk-claude-keep",
            Some(("https://claude.example", "sk-claude-keep")),
            Some(("https://old-codex.example", "sk-old-codex")),
        );
        write_app_config_at(&config_path, &initial).unwrap();

        let mut store = SimpleProviderStore::new_empty();
        store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("New Codex".to_string()),
                    base_url: "https://new-codex.example".to_string(),
                    api_key: Secret::new("sk-new-codex"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        project_to_config(dir.path(), &store, &write_app_config_at).unwrap();

        let updated = read_app_config_at_if_present(&config_path)
            .unwrap()
            .unwrap();
        assert!(
            updated.providers.codex
                == Some(ProviderCredential {
                    base_url: "https://new-codex.example".to_string(),
                    api_key: "sk-new-codex".to_string(),
                })
        );
        assert_eq!(updated.base_url, initial.base_url);
        assert_eq!(updated.api_key, initial.api_key);
        assert!(updated.providers.claude == initial.providers.claude);
        assert_eq!(updated.listen, initial.listen);
        assert_eq!(updated.ca_cert_path, initial.ca_cert_path);
    }

    #[test]
    fn init_codex_session_validates_before_touching_config_and_strips_v1_once() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(crate::CONFIG_FILENAME.get());
        let previous = sample_config(
            "https://a.example",
            "sk-a-1",
            None,
            Some(("https://a.example", "sk-a-1")),
        );
        write_app_config_at(&config_path, &previous).unwrap();

        // Future-schema store must refuse during prepare() BEFORE config.json is touched.
        crate::private_file::write(
            &SPEC.store_path(dir.path()),
            br#"{"schema_version":99,"revision":1,"active_id":"","providers":[]}"#,
        )
        .unwrap();
        let err = InitCodexSession::prepare(dir.path(), "https://b.example/v1", "sk-b-1")
            .err()
            .expect("future schema must be refused");
        assert!(err.to_string().contains("schema_version 99"), "{err:#}");
        // Remove future-schema file and test single `/v1` strip on `.../tenant/v1/v1`.
        fs::remove_file(SPEC.store_path(dir.path())).unwrap();

        let session =
            InitCodexSession::prepare(dir.path(), "https://b.example/tenant/v1/v1", "sk-b-1")
                .unwrap();
        let committed = session.commit(None, &write_app_config_at).unwrap();
        assert_eq!(committed.providers.len(), 2);
        assert_eq!(
            committed.active_provider().unwrap().base_url,
            "https://b.example/tenant/v1"
        );
        assert_eq!(
            normalize_codex_base_url("https://b.example/tenant/v1/v1").unwrap(),
            "https://b.example/tenant/v1"
        );
    }

    #[test]
    fn coordinated_commit_fails_cleanly_without_partial_store_when_projection_fails() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join(crate::CONFIG_FILENAME.get());
        let initial = sample_config(
            "https://a.example",
            "sk-a-1",
            None,
            Some(("https://a.example", "sk-a-1")),
        );
        write_app_config_at(&config_path, &initial).unwrap();

        let mut store = SimpleProviderStore::new_empty();
        store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("B".to_string()),
                    base_url: "https://b.example".to_string(),
                    api_key: Secret::new("sk-b-1"),
                    egress: EgressSetting::inherit(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();

        let err = commit_store_and_projection(dir.path(), &store, None, &|_, _| {
            bail!("simulated projection failure")
        })
        .unwrap_err();
        assert!(err.to_string().contains("simulated projection failure"));
        // Because projection is written first, codex-providers.json was NEVER written!
        assert!(!SPEC.store_path(dir.path()).exists());
    }

    #[test]
    fn runtime_loads_route_and_egress_even_when_receipt_lock_is_contended() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SimpleProviderStore::new_empty();
        let id = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Custom Egress".to_string()),
                    base_url: "https://b.example".to_string(),
                    api_key: Secret::new("sk-b-contended"),
                    egress: EgressSetting::parse("http://127.0.0.1:7890").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();

        // Hold codex-providers.applied.lock exclusively from another handle.
        let held_lock = simple::try_lock_applied(&SPEC, dir.path())
            .unwrap()
            .expect("test should acquire applied lock");

        let rt = CodexRouteRuntime::for_dir(dir.path().to_path_buf(), None);
        rt.bound("127.0.0.1:19908");

        // Route AND custom egress MUST be active despite contended receipt lock!
        let CodexResolvedRoute::Active(route) = rt.snapshot() else {
            panic!("runtime must load store route even without receipt lock");
        };
        assert_eq!(route.provider_id, id);
        assert_eq!(route.base_url, "https://b.example");
        assert!(matches!(route.egress, EgressChoice::Proxy(_)));
        // Receipt was not written while another holder owned the lock.
        assert!(simple::read_receipt(&SPEC, dir.path()).unwrap().is_none());

        // Once the other holder drops the lock, next poll writes the receipt.
        drop(held_lock);
        rt.poll_once();
        let receipt = simple::read_receipt(&SPEC, dir.path()).unwrap().unwrap();
        assert_eq!(receipt.applied_active.as_deref(), Some(id.as_str()));
        assert_eq!(receipt.applied_revision, 1);
    }

    #[test]
    fn runtime_retains_last_valid_route_when_store_disappears_after_activation() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SimpleProviderStore::new_empty();
        let id_b = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("B".to_string()),
                    base_url: "https://b.example".to_string(),
                    api_key: Secret::new("sk-b-keep-me"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();

        let rt = CodexRouteRuntime::for_dir(dir.path().to_path_buf(), None);
        rt.bound("127.0.0.1:19908");
        assert!(matches!(rt.snapshot(), CodexResolvedRoute::Active(_)));

        // Delete codex-providers.json after activation.
        fs::remove_file(SPEC.store_path(dir.path())).unwrap();
        rt.poll_once();

        // MUST NOT fall back to stale startup route; must keep last validated B!
        let CodexResolvedRoute::Active(route) = rt.snapshot() else {
            panic!("runtime must retain last validated route if store disappears");
        };
        assert_eq!(route.provider_id, id_b);
        assert_eq!(route.base_url, "https://b.example");
        let receipt = simple::read_receipt(&SPEC, dir.path()).unwrap().unwrap();
        assert!(
            receipt
                .error
                .as_deref()
                .is_some_and(|msg| msg.contains("missing after activation")),
            "{receipt:?}"
        );
    }

    #[test]
    fn watch_channel_notifies_only_on_effective_active_route_change() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = SimpleProviderStore::new_empty();
        let id_a = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("A".to_string()),
                    base_url: "https://a.example".to_string(),
                    api_key: Secret::new("sk-a-1111"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        let id_b = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("B".to_string()),
                    base_url: "https://b.example".to_string(),
                    api_key: Secret::new("sk-b-2222"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                false,
                None,
            )
            .unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();

        let rt = CodexRouteRuntime::for_dir(dir.path().to_path_buf(), None);
        let mut rx = rt.subscribe_route_changes();
        rt.bound("127.0.0.1:19908");
        // Initial load does NOT bump generation.
        assert_eq!(*rx.borrow_and_update(), 0);

        // Editing INACTIVE provider B must NOT notify.
        store
            .edit(
                &SPEC,
                &id_b,
                SimpleProviderPatch {
                    name: Some("B Renamed".to_string()),
                    base_url: None,
                    api_key: Some(Secret::new("sk-b-3333")),
                    egress: None,
                },
                None,
            )
            .unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();
        rt.poll_once();
        assert!(!rx.has_changed().unwrap());

        // Renaming active provider A without changing url/key/egress must NOT notify.
        store
            .edit(
                &SPEC,
                &id_a,
                SimpleProviderPatch {
                    name: Some("A Renamed".to_string()),
                    base_url: None,
                    api_key: None,
                    egress: None,
                },
                None,
            )
            .unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();
        rt.poll_once();
        assert!(!rx.has_changed().unwrap());

        // Switching active to B MUST notify!
        store.use_provider(&SPEC, &id_b, None).unwrap();
        simple::save(&SPEC, dir.path(), &store, None).unwrap();
        rt.poll_once();
        assert!(rx.has_changed().unwrap());
        assert_eq!(*rx.borrow_and_update(), 1);
    }

    #[test]
    fn evaluate_receipt_checks_ownership_and_prioritizes_attempted_errors() {
        let receipt = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: Some("run-1".to_string()),
            applied_active: Some("cx_0123456789ab".to_string()),
            applied_revision: 1,
            store_sha256: Some("digest-1".to_string()),
            attempted_revision: Some(2),
            attempted_digest: Some("digest-2".to_string()),
            pid: 42,
            listen: Some("127.0.0.1:19908".to_string()),
            status: "active".to_string(),
            error: Some("egress proxy invalid".to_string()),
            updated_at: "2026-12-30T01:00:00Z".to_string(),
        };
        // Wrong listener or wrong run_id is ignored (never falsely confirms).
        assert_eq!(
            evaluate_receipt(
                &receipt,
                "127.0.0.1:19999",
                Some("run-1"),
                1,
                "cx_0123456789ab",
                "digest-1"
            ),
            None
        );
        assert_eq!(
            evaluate_receipt(
                &receipt,
                "127.0.0.1:19908",
                Some("run-other"),
                1,
                "cx_0123456789ab",
                "digest-1"
            ),
            None
        );
        // Attempted revision 2 with error returns Refused immediately!
        assert_eq!(
            evaluate_receipt(
                &receipt,
                "127.0.0.1:19908",
                Some("run-1"),
                2,
                "cx_fedcba987654",
                "digest-2"
            ),
            Some(CodexWaitOutcome::Refused(
                "egress proxy invalid".to_string()
            ))
        );
    }

    #[test]
    fn cli_parser_redacts_secrets_and_guards_missing_option_values() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        // `--name --api-key SECRET` must refuse missing `--name` value without echoing SECRET!
        let err = parse(&s(&[
            "add",
            "--base-url",
            "https://gw.example",
            "--name",
            "--api-key",
            "TOP_SECRET_SHOULD_NEVER_ECHO",
        ]))
        .unwrap_err();
        assert!(
            err.to_string().contains("Missing value for --name"),
            "{err:#}"
        );
        assert!(
            !err.to_string().contains("TOP_SECRET_SHOULD_NEVER_ECHO"),
            "{err:#}"
        );

        // Stray positional secret token must NOT be echoed.
        let err = parse(&s(&[
            "add",
            "--base-url",
            "https://gw.example",
            "STRAY_SECRET_TOKEN_999",
        ]))
        .unwrap_err();
        assert!(
            !err.to_string().contains("STRAY_SECRET_TOKEN_999"),
            "{err:#}"
        );

        // Debug on CodexAddArgs and CodexEditArgs must never leak api_key or proxy credentials.
        let Ok(CodexProviderCommand::Add(add)) = parse(&s(&[
            "add",
            "--base-url",
            "https://gw.example",
            "--api-key",
            "SECRET_KEY_ADD",
            "--egress",
            "http://puser:SECRET_PROXY_PW@127.0.0.1:7890",
        ])) else {
            panic!("expected Add");
        };
        let add_debug = format!("{add:?}");
        assert!(!add_debug.contains("SECRET_KEY_ADD"), "{add_debug}");
        assert!(!add_debug.contains("SECRET_PROXY_PW"), "{add_debug}");

        let Ok(CodexProviderCommand::Edit(edit)) = parse(&s(&[
            "edit",
            "Main",
            "--api-key",
            "SECRET_KEY_EDIT",
            "--egress",
            "http://puser:SECRET_EDIT_PW@127.0.0.1:7890",
        ])) else {
            panic!("expected Edit");
        };
        let edit_debug = format!("{edit:?}");
        assert!(!edit_debug.contains("SECRET_KEY_EDIT"), "{edit_debug}");
        assert!(!edit_debug.contains("SECRET_EDIT_PW"), "{edit_debug}");
    }

    #[test]
    fn uninstall_recognizes_codex_provider_store_files() {
        let infix = BRAND.config.temp_file_infix;
        for owned in [
            "codex-providers.json",
            "codex-providers.lock",
            "codex-providers.applied.json",
            "codex-providers.applied.lock",
            "codex-providers.json.bak-20261230",
            "codex-providers.json.corrupt-20261230",
            &format!(".codex-providers.json.{infix}-42-deadbeef"),
        ] {
            assert!(
                crate::provider_store::is_store_file(owned),
                "provider_store::is_store_file must recognize {owned}"
            );
        }
        assert!(!crate::provider_store::is_store_file(
            "codex-providers.json.user"
        ));
    }
}
