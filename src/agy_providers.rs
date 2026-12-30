//! Antigravity (`agy`) multi-provider store, runtime hot-reload, and
//! `agy-provider` CLI.
//!
//! Strictly gated behind `product_policy::policy().cli == Cli::Multi` (AITP)
//! and scoped exclusively to the default environment directory (`env.agy_root()`
//! / default program root). In `Cli::Single` distributions (`saiai`), nothing
//! in this module runs and none of `agy-providers.*` is created, read, or
//! deleted.
//!
//! Lock order (never violated; matches `agy_gateway.rs`):
//! - CLI writes (`agy-provider add/edit/use/rm`):
//!   `agy-command.lock` -> `agy-mode.lock` -> `agy-gateway.lock` ->
//!   `agy-providers.lock`; release `agy-providers.lock` and `agy-gateway.lock`
//!   BEFORE locking `agy-endpoint.lock` to commit `agy-listener.json`.
//! - Runtime startup lazy migration (`AgyRouteRuntime::bound`, BEFORE acquiring
//!   `agy-providers.applied.lock`):
//!   `agy-gateway.lock` -> `agy-providers.lock`.
//! - Runtime steady-state (proxy generation):
//!   `agy-providers.applied.lock` (non-blocking per-generation receipt-writer
//!   lease; never taken by CLI, never held while acquiring `agy-command.lock`,
//!   `agy-mode.lock`, `agy-gateway.lock`, or `agy-providers.lock`) ->
//!   `DesktopGuard` (Single only) -> `agy-endpoint.lock`. `AgyLedger` mutex is
//!   always dropped BEFORE acquiring `DesktopGuard` / `agy-endpoint.lock`.
//! - Runtime retirement:
//!   drops `agy-providers.applied.lock` BEFORE `desktop_barrier()` (`DesktopGuard`).

use crate::agy_credentials::{self as creds, Persist};
use crate::agy_gateway::{
    self as gw, AgyMode, GatewayCredentials, GatewayStoreFile, ListenerConfig, ListenerRead,
    ProjectedGateway,
};
use crate::app_config::{AppConfig, read_app_config_at_if_present};
use crate::brand::BRAND;
use crate::private_file::{self, PrivateRead, Repair};
use crate::provider_cli::{Probe, probe_state_until};
use crate::provider_store::{EgressSetting, Secret, sha256_hex};
use crate::simple_provider_store::{
    self as simple, MAX_STORE_BYTES, SCHEMA_V1, SimpleAppliedReceipt, SimpleLoadResult,
    SimpleProvider, SimpleProviderInput, SimpleProviderPatch, SimpleProviderStore,
    SimpleProviderStoreSpec,
};
use crate::upstream_proxy::EgressChoice;
use anyhow::{Context, Result, bail};
use std::fs;
use std::io::ErrorKind;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::watch;
use zeroize::Zeroizing;

/// Static store coordinates for Antigravity providers in the default root.
pub(crate) const SPEC: SimpleProviderStoreSpec = SimpleProviderStoreSpec {
    store_file: "agy-providers.json",
    lock_file: "agy-providers.lock",
    applied_file: "agy-providers.applied.json",
    applied_lock_file: "agy-providers.applied.lock",
    id_prefix: "ag_",
    product_name: "Antigravity",
    init_command: "init-antigravity",
    cli_command: "agy-provider",
};

/// Fast-path watcher interval for `agy-providers.json`.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Full re-read interval even if metadata stamp appears unchanged.
pub(crate) const FORCED_RECHECK: Duration = Duration::from_secs(5);
/// Default budget when CLI waits for a running agy listener to apply a switch.
pub(crate) const WAIT_BUDGET: Duration = Duration::from_secs(5);
const WAIT_POLL_EVERY: Duration = Duration::from_millis(100);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

const AGY_PROVIDER_USAGE_TAIL: &str = "\
Antigravity providers (hot-switch without restarting proxy or agy):
  {bin} agy-provider list [--json]                                 # list saved Antigravity providers (keys are masked)
  {bin} agy-provider add --base-url <url> (--api-key <key> | --api-key-stdin)
                         [--name <name>] [--egress inherit|system|direct|http://host:port] [--use]
  {bin} agy-provider edit <id|name> [--name <name>] [--base-url <url>]
                          [--api-key <key> | --api-key-stdin]
                          [--egress inherit|system|direct|http://host:port]
  {bin} agy-provider use <id|name>                                 # hot-switch Antigravity to a saved provider
  {bin} agy-provider rm <id|name>                                  # remove a non-active Antigravity provider";

pub(crate) fn usage_tail() -> String {
    AGY_PROVIDER_USAGE_TAIL.replace("{bin}", BRAND.binary_name)
}

/// Whether `name` is owned by the Antigravity multi-provider store.
pub(crate) fn is_store_file(name: &str) -> bool {
    SPEC.is_store_file(name)
}

/// Validates and normalizes an Antigravity Gateway base URL exactly once:
/// requires `https://` or loopback-only `http://`, with no userinfo, path,
/// query, or fragment.
pub(crate) fn normalize_agy_base_url(raw: &str) -> Result<String> {
    gw::validate_gateway_base_url(raw)
}

/// Validates an Antigravity provider API key without ever echoing the value.
/// Refuses empty/whitespace-padded keys, control characters, oversized keys,
/// any `local_secret::issuer(...)`, and any brand's Antigravity placeholder.
pub(crate) fn validate_agy_api_key(raw: &str) -> Result<()> {
    simple::validate_provider_api_key(raw)?;
    let validated = gw::validate_gateway_api_key(raw)?;
    if validated != raw {
        bail!("The API key must not have leading or trailing whitespace");
    }
    Ok(())
}

/// Validates all Antigravity-specific store invariants on top of
/// `SimpleProviderStore::validate`.
pub(crate) fn validate_agy_store(
    store: &SimpleProviderStore,
    listen: Option<SocketAddr>,
    reject_local_secret: bool,
) -> Result<()> {
    store.validate(&SPEC, listen, reject_local_secret)?;
    for (index, provider) in store.providers.iter().enumerate() {
        let label = format!("providers[{index}]");
        if gw::validate_gateway_base_url(&provider.base_url)
            .ok()
            .as_deref()
            != Some(provider.base_url.as_str())
        {
            bail!("{label}: invalid Antigravity Gateway base_url");
        }
        if reject_local_secret {
            validate_agy_api_key(provider.api_key.expose()).with_context(|| label.clone())?;
        }
    }
    Ok(())
}

/// Extracts the active Antigravity Gateway `(base_url, api_key)` from
/// `agy-listener.json` + `agy-gateway.json` for lazy migration.
///
/// Only migrates when `listener` is `AgyMode::Gateway` AND `gw` holds a
/// matching `active`, recovered `pending`, or recovered `projection_previous`
/// credential with a valid URL and API key. Never migrates Broker mode,
/// Disabled mode, or invalid/retired credentials.
pub(crate) fn extract_legacy_agy_route_from(
    listener: &ListenerRead,
    gw_store: Option<&GatewayStoreFile>,
) -> Option<(String, String)> {
    let ListenerRead::V2(cfg) = listener else {
        return None;
    };
    if cfg.mode != AgyMode::Gateway {
        return None;
    }
    let expected_digest = cfg.config_digest.as_deref()?;
    let gw_store = gw_store?;
    let creds =
        gw_store
            .active
            .as_ref()
            .filter(|c| c.generation == cfg.generation && c.config_digest() == expected_digest)
            .or_else(|| {
                gw_store.pending.as_ref().filter(|c| {
                    c.generation == cfg.generation && c.config_digest() == expected_digest
                })
            })
            .or_else(|| {
                gw_store.projection_previous.as_ref().filter(|c| {
                    c.generation == cfg.generation && c.config_digest() == expected_digest
                })
            })?;
    let base_url = normalize_agy_base_url(&creds.base_url).ok()?;
    validate_agy_api_key(creds.api_key.expose()).ok()?;
    Some((base_url, creds.api_key.expose().to_string()))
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
    validate_agy_store(&store, listen, true)?;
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
            "{} is corrupt ({reason}); rerun `{bin} {} --base-url <url>` to rebuild it",
            SPEC.store_file, SPEC.init_command
        )),
        SimpleLoadResult::Missing | SimpleLoadResult::Ok(..) => None,
    }
}

/// Captures an exact bounded private snapshot of `agy-providers.json`,
/// strictly distinguishing missing files from unreadable/oversized files so
/// rollback never deletes an existing store after a read error.
fn read_store_snapshot(dir: &Path, repair: Repair) -> Result<Option<Vec<u8>>> {
    let path = SPEC.store_path(dir);
    match private_file::read_with(&path, MAX_STORE_BYTES, repair) {
        PrivateRead::Missing => Ok(None),
        PrivateRead::Bytes { bytes, .. } => {
            if bytes.len() > MAX_STORE_BYTES {
                bail!(
                    "{} exceeds maximum size of {} bytes",
                    SPEC.store_file,
                    MAX_STORE_BYTES
                );
            }
            Ok(Some(bytes))
        }
        PrivateRead::Unreadable(reason) => {
            bail!(
                "cannot snapshot {} before mutation ({reason})",
                SPEC.store_file
            )
        }
    }
}

/// Writes `new_bytes` to `<dir>/agy-providers.json` and verifies on-disk bytes
/// after any write error (e.g. Unix directory fsync error after atomic rename).
fn persist_provider_bytes(dir: &Path, old_bytes: Option<&[u8]>, new_bytes: &[u8]) -> Persist {
    let path = SPEC.store_path(dir);
    if private_file::write(&path, new_bytes).is_ok() {
        return Persist::Written;
    }
    match private_file::read_with(&path, MAX_STORE_BYTES, Repair::Inspect) {
        PrivateRead::Bytes { bytes, .. } if bytes == new_bytes => Persist::Written,
        PrivateRead::Bytes { bytes, .. } if Some(&bytes[..]) == old_bytes => Persist::NotWritten,
        PrivateRead::Missing if old_bytes.is_none() => Persist::NotWritten,
        _ => Persist::Unknown,
    }
}

/// Restores `<dir>/agy-providers.json` to `previous_bytes` (or removes it when
/// `None`) and verifies the restored state on disk.
fn restore_provider_bytes(dir: &Path, previous_bytes: Option<&[u8]>) -> Result<()> {
    let path = SPEC.store_path(dir);
    match previous_bytes {
        Some(prev) => match persist_provider_bytes(dir, None, prev) {
            Persist::Written => Ok(()),
            other => bail!("failed to restore {} ({other:?})", SPEC.store_file),
        },
        None => {
            creds::remove_if_present(&path)?;
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
                Ok(_) => bail!("failed to remove {} during rollback", SPEC.store_file),
                Err(error) => Err(error)
                    .with_context(|| format!("failed to verify rollback of {}", SPEC.store_file)),
            }
        }
    }
}

/// Lazily imports an active Gateway route from `agy-gateway.json` into
/// `agy-providers.json` if the store file does not yet exist.
///
/// Caller MUST hold `agy-gateway.lock` -> `agy-providers.lock` (in that exact
/// order) and have read `listener` and `gw_store` AFTER acquiring the locks.
pub(crate) fn ensure_migrated_locked(
    dir: &Path,
    listener: &ListenerRead,
    gw_store: Option<&GatewayStoreFile>,
    listen: Option<SocketAddr>,
) -> Result<Option<(SimpleProviderStore, String)>> {
    match simple::load(&SPEC, dir, listen, Repair::Fix) {
        SimpleLoadResult::Ok(store, digest) => Ok(Some((store, digest))),
        SimpleLoadResult::Missing => {
            let Some((base_url, api_key)) = extract_legacy_agy_route_from(listener, gw_store)
            else {
                return Ok(None);
            };
            let store = build_migrated_store(base_url, api_key, listen)?;
            let digest = simple::save(&SPEC, dir, &store, listen)?;
            Ok(Some((store, digest)))
        }
        other => bail!(
            "{}",
            load_error_message(&other)
                .unwrap_or_else(|| "failed to load Antigravity store".to_string())
        ),
    }
}

// ------------------------------------------------------------------ init-antigravity session

/// Pre-validated `init-antigravity` session (for `Cli::Multi` only).
///
/// Called while `init_antigravity` holds `agy-command.lock`. Pre-validates
/// `agy-providers.json` BEFORE `agy-gateway.json` or external token files are
/// touched (rejecting `FutureSchema` / `Unreadable` / `Oversized` upfront),
/// and commits `agy-providers.json` immediately after Gateway credentials commit
/// and BEFORE external client token files are published.
///
/// Lock safety: `prepare` acquires and releases `agy-providers.lock` BEFORE
/// `commit_gateway_mode` acquires `agy-mode.lock` -> `agy-gateway.lock`, so
/// the lock order is never inverted.
pub(crate) struct InitAgySession {
    dir: PathBuf,
    next_store: SimpleProviderStore,
    quarantine_corrupt: Option<String>,
}

impl InitAgySession {
    /// Pre-validates the existing `agy-providers.json` and computes the
    /// candidate store mutation using `upsert_for_init` BEFORE
    /// `agy-gateway.json` is written.
    pub(crate) fn prepare(
        dir: &Path,
        base_url: &str,
        api_key: &str,
        listen: Option<SocketAddr>,
    ) -> Result<Self> {
        let canonical_url = normalize_agy_base_url(base_url)?;
        validate_agy_api_key(api_key)?;

        let _providers_lock = simple::lock(&SPEC, dir)?;
        let listener = gw::read_listener_inspect(dir).unwrap_or(ListenerRead::Missing);
        let existing_gw = gw::read_gateway_inspect(dir).ok().flatten();

        let mut quarantine_corrupt = None;
        let mut next_store = match simple::load(&SPEC, dir, listen, Repair::Fix) {
            SimpleLoadResult::Ok(store, _) => store,
            SimpleLoadResult::Missing => {
                match extract_legacy_agy_route_from(&listener, existing_gw.as_ref()) {
                    Some((old_url, old_key)) => build_migrated_store(old_url, old_key, listen)?,
                    None => SimpleProviderStore::new_empty(),
                }
            }
            SimpleLoadResult::Corrupt(reason) => {
                quarantine_corrupt = Some(reason);
                match extract_legacy_agy_route_from(&listener, existing_gw.as_ref()) {
                    Some((old_url, old_key)) => build_migrated_store(old_url, old_key, listen)?,
                    None => SimpleProviderStore::new_empty(),
                }
            }
            // FutureSchema, Unreadable, Oversized: fail cleanly BEFORE writing agy-gateway.json!
            other => bail!(
                "{}",
                load_error_message(&other)
                    .unwrap_or_else(|| "failed to load Antigravity store".to_string())
            ),
        };

        next_store.upsert_for_init(&SPEC, &canonical_url, api_key, listen)?;
        validate_agy_store(&next_store, listen, true)?;
        let _ = next_store.to_checked_bytes(&SPEC)?;

        Ok(Self {
            dir: dir.to_path_buf(),
            next_store,
            quarantine_corrupt,
        })
    }

    /// Commits `agy-providers.json` immediately after `agy-gateway.json` has
    /// been committed and BEFORE external client tokens are published.
    pub(crate) fn commit(self, final_listen: Option<SocketAddr>) -> Result<SimpleProviderStore> {
        let _providers_lock = simple::lock(&SPEC, &self.dir)?;
        validate_agy_store(&self.next_store, final_listen, true)?;
        let bytes = self.next_store.to_checked_bytes(&SPEC)?;
        if let Some(reason) = &self.quarantine_corrupt {
            let quarantined = simple::quarantine(&SPEC, &self.dir)?;
            crate::say!(
                "{} was corrupt ({reason}); saved as {} and rebuilt",
                SPEC.store_file,
                quarantined.display()
            );
        }
        let previous = read_store_snapshot(&self.dir, Repair::Inspect)
            .ok()
            .flatten();
        match persist_provider_bytes(&self.dir, previous.as_deref(), &bytes) {
            Persist::Written => Ok(self.next_store),
            Persist::NotWritten => bail!("{} was not written", SPEC.store_file),
            Persist::Unknown => {
                bail!("{} could not be verified after writing", SPEC.store_file)
            }
        }
    }
}

// ------------------------------------------------------------------ Runtime hot-reload

/// Active Antigravity Gateway route resolved from `agy-providers.json` after
/// verifying consistency with committed `agy-listener.json` + `agy-gateway.json`
/// and the running listener's immutable placeholders.
pub(crate) struct AgyActiveRoute {
    pub(crate) provider_id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) api_key: Zeroizing<String>,
    pub(crate) egress: EgressChoice,
    pub(crate) revision: u64,
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
}

impl std::fmt::Debug for AgyActiveRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgyActiveRoute")
            .field("provider_id", &self.provider_id)
            .field("name", &self.name)
            .field(
                "base_url",
                &crate::provider_store::display_url(&self.base_url),
            )
            .field("api_key", &"[redacted]")
            .field("revision", &self.revision)
            .field("generation", &self.generation)
            .field("config_digest", &self.config_digest)
            .finish_non_exhaustive()
    }
}

/// Snapshot of the Antigravity Gateway route held by [`AgyRouteRuntime`].
#[derive(Clone, Debug)]
pub(crate) enum AgyResolvedRoute {
    Active(Arc<AgyActiveRoute>),
    Fallback,
    Broken(#[allow(dead_code)] String),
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

enum CommittedGateway {
    Matched {
        generation: u64,
        config_digest: String,
    },
    Uncommitted(String),
}

struct PendingEndpointSync {
    owner_id: String,
    guard: Option<crate::local_proxy::generation::DesktopGuard>,
    generation: u64,
    config_digest: String,
    revision: u64,
    store_digest: String,
}

#[derive(Default)]
struct AgyLedger {
    run_id: Option<String>,
    listen_text: String,
    endpoint_owner: Option<(String, Option<crate::local_proxy::generation::DesktopGuard>)>,
    endpoint_synced_digest: Option<String>,
    stamp: Option<FileStamp>,
    last_full: Option<Instant>,
    recheck: bool,
    applied_once: bool,
    last_active: Option<String>,
    last_revision: u64,
    last_digest: Option<String>,
    last_gateway_gen: Option<(u64, String)>,
    published: Option<SimpleAppliedReceipt>,
    writer: Option<fs::File>,
    writer_wait_logged: bool,
    last_error_logged: Option<String>,
    retired: bool,
}

/// Hot-reloadable Antigravity Gateway route runtime backed by
/// `agy-providers.json`.
pub(crate) struct AgyRouteRuntime {
    route: RwLock<AgyResolvedRoute>,
    dir: PathBuf,
    listen: Option<SocketAddr>,
    startup_creds: GatewayCredentials,
    startup_digest: String,
    ledger: Mutex<AgyLedger>,
    retirement: OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
}

impl AgyRouteRuntime {
    pub(crate) fn for_gateway(
        dir: PathBuf,
        listen: Option<SocketAddr>,
        startup_creds: GatewayCredentials,
        startup_digest: String,
    ) -> Self {
        Self {
            route: RwLock::new(AgyResolvedRoute::Fallback),
            dir,
            listen,
            startup_creds,
            startup_digest,
            ledger: Mutex::new(AgyLedger::default()),
            retirement: OnceLock::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> AgyResolvedRoute {
        self.route
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .clone()
    }

    pub(crate) fn watch_retirement(&self, retired: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.retirement.set(Box::new(retired));
    }

    /// Associates this runtime's receipts with the running proxy generation's
    /// authenticated `run_id` (from `ProfileRuntime`).
    pub(crate) fn set_run_id(&self, run_id: String) {
        self.ledger().run_id = Some(run_id);
    }

    /// Records the running agy listener's `owner_id` (and optional single-service
    /// `DesktopGuard`) so hot-reloaded `(generation, config_digest)` tuples are
    /// synced into `agy-endpoint.json` BEFORE `"active"` receipts are published.
    pub(crate) fn set_endpoint_owner(
        &self,
        owner_id: String,
        guard: Option<crate::local_proxy::generation::DesktopGuard>,
    ) {
        let mut ledger = self.ledger();
        ledger.endpoint_owner = Some((owner_id, guard));
        ledger.endpoint_synced_digest = None;
    }

    fn is_retired(&self, ledger: &AgyLedger) -> bool {
        ledger.retired || self.retirement.get().is_some_and(|check| check())
    }

    fn swap(&self, next: AgyResolvedRoute) {
        *self
            .route
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, AgyLedger> {
        self.ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Called once the agy listener is bound: lazily migrates `agy-gateway.json`
    /// into `agy-providers.json` if absent (only when `self.dir` and
    /// `agy-gateway.json` exist, acquiring `agy-gateway.lock` ->
    /// `agy-providers.lock` BEFORE ever acquiring `agy-providers.applied.lock`),
    /// loads the active route into memory, syncs `agy-endpoint.json`, and
    /// publishes `agy-providers.applied.json` when it holds the receipt lock.
    pub(crate) fn bound(&self, listen: &str) {
        {
            let mut ledger = self.ledger();
            if self.is_retired(&ledger) {
                return;
            }
            ledger.listen_text = listen.to_string();
            ledger.recheck = true;
        }
        let store_path = SPEC.store_path(&self.dir);
        let gateway_path = self.dir.join(gw::GATEWAY_FILE);
        if self.dir.is_dir() && !store_path.exists() && gateway_path.exists() {
            // Strict lock order: agy-gateway.lock -> agy-providers.lock
            // (always BEFORE acquiring agy-providers.applied.lock).
            match gw::lock_gateway(&self.dir) {
                Ok(_gw_lock) => match simple::lock(&SPEC, &self.dir) {
                    Ok(_providers_lock) => {
                        if let (Ok(listener), Ok(gw_store)) = (
                            gw::read_listener_strict(&self.dir),
                            gw::read_gateway_strict(&self.dir),
                        ) && extract_legacy_agy_route_from(&listener, gw_store.as_ref())
                            .is_some()
                            && let Err(error) = ensure_migrated_locked(
                                &self.dir,
                                &listener,
                                gw_store.as_ref(),
                                self.listen,
                            )
                        {
                            svc_log!("agy store: lazy migration skipped: {error:#}");
                        }
                    }
                    Err(error) => {
                        svc_log!("agy store: cannot lock providers for lazy migration: {error:#}");
                    }
                },
                Err(error) => {
                    svc_log!("agy store: cannot lock gateway for lazy migration: {error:#}");
                }
            }
        }
        self.poll_once();
    }

    /// Retires this runtime generation and releases `agy-providers.applied.lock`.
    pub(crate) fn retire(&self) {
        let mut ledger = self.ledger();
        ledger.retired = true;
        ledger.writer = None;
        ledger.endpoint_owner = None;
    }

    fn acquire_writer(&self, ledger: &mut AgyLedger) -> bool {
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
                    svc_log!("agy store: acquired {}", SPEC.applied_lock_file);
                }
                ledger.writer_wait_logged = false;
                true
            }
            Ok(None) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "agy store: another proxy generation still holds {}; route loaded without receipt ownership",
                        SPEC.applied_lock_file
                    );
                    ledger.writer_wait_logged = true;
                }
                false
            }
            Err(error) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "agy store: cannot lock {}: {error:#}",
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
        ledger: &mut AgyLedger,
        status: &str,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
        error: Option<String>,
    ) {
        if self.is_retired(ledger) {
            return;
        }
        // Receipt lock controls ONLY who writes `agy-providers.applied.json`,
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
                    "agy store: failed to write {}: {error:#}",
                    SPEC.applied_file
                );
            }
        }
    }

    /// Checks `agy-providers.json` and hot-swaps memory state on change.
    ///
    /// Ordering invariants:
    /// 1. Route loading is decoupled from `agy-providers.applied.lock`: even if
    ///    another generation still holds the receipt lock, this runtime loads
    ///    and applies committed routes and per-provider `egress` immediately.
    /// 2. Changed `(base_url, api_key)` is activated ONLY after verifying that
    ///    committed `agy-listener.json` + `agy-gateway.json` match it AND share
    ///    our immutable startup placeholders.
    /// 3. When `endpoint_owner` is set, `agy-endpoint.json` is synchronized
    ///    (outside `AgyLedger` mutex) BEFORE publishing the `"active"` receipt.
    pub(crate) fn poll_once(&self) {
        let pending_sync = {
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
                        // Store disappeared after activation: NEVER silently
                        // fall back to stale startup credentials! Keep the last
                        // validated route and record the error in the receipt.
                        self.handle_load_error(
                            &mut ledger,
                            format!("{} is missing after activation", SPEC.store_file),
                            None,
                            None,
                        );
                    } else {
                        ledger.recheck = false;
                    }
                    None
                }
                StampRead::Error(msg) => {
                    ledger.stamp = None;
                    ledger.last_full = Some(now);
                    // Metadata/stat failure: retain last validated route if
                    // already active, or fail closed if never activated.
                    self.handle_load_error(&mut ledger, msg, None, None);
                    None
                }
                StampRead::Present(stamp) => {
                    if !ledger.recheck && !forced && ledger.stamp.as_ref() == Some(&stamp) {
                        self.pending_endpoint_sync(&ledger)
                    } else {
                        ledger.stamp = Some(stamp);
                        ledger.last_full = Some(now);
                        self.reload_locked(&mut ledger)
                    }
                }
            }
        };

        // Phase 2: synchronize `agy-endpoint.json` OUTSIDE `AgyLedger` mutex
        // (zero lock nesting between `AgyLedger` and `DesktopGuard`/`agy-endpoint.lock`),
        // then publish `"active"` ONLY if synchronization succeeded!
        if let Some(sync) = pending_sync {
            let refreshed = gw::refresh_endpoint_if_owned(
                &self.dir,
                &sync.owner_id,
                sync.generation,
                &sync.config_digest,
                sync.guard.as_ref(),
            );
            let endpoint_matches = refreshed
                || gw::read_endpoint_v2(&self.dir).is_some_and(|ep| {
                    ep.mode == AgyMode::Gateway
                        && ep.owner_id.as_deref() == Some(sync.owner_id.as_str())
                        && ep.generation == sync.generation
                        && ep.config_digest.as_deref() == Some(sync.config_digest.as_str())
                });
            let mut ledger = self.ledger();
            if self.is_retired(&ledger) {
                return;
            }
            let still_current = ledger.last_gateway_gen.as_ref()
                == Some(&(sync.generation, sync.config_digest.clone()))
                && ledger.last_digest.as_deref() == Some(sync.store_digest.as_str());
            if !still_current {
                ledger.recheck = true;
                return;
            }
            if endpoint_matches {
                ledger.endpoint_synced_digest = Some(sync.config_digest);
                self.publish_receipt(
                    &mut ledger,
                    "active",
                    Some(sync.revision),
                    Some(sync.store_digest),
                    None,
                );
            } else {
                ledger.recheck = true;
                self.publish_receipt(
                    &mut ledger,
                    "pending",
                    Some(sync.revision),
                    Some(sync.store_digest),
                    Some(
                        "agy-endpoint.json could not be synchronized with committed Gateway generation"
                            .to_string(),
                    ),
                );
            }
        }
    }

    fn pending_endpoint_sync(&self, ledger: &AgyLedger) -> Option<PendingEndpointSync> {
        if self.is_retired(ledger) {
            return None;
        }
        let (owner_id, guard) = ledger.endpoint_owner.as_ref()?;
        let (generation, digest) = ledger.last_gateway_gen.as_ref()?;
        if ledger.endpoint_synced_digest.as_deref() == Some(digest.as_str()) {
            return None;
        }
        let store_digest = ledger.last_digest.clone()?;
        Some(PendingEndpointSync {
            owner_id: owner_id.clone(),
            guard: guard.clone(),
            generation: *generation,
            config_digest: digest.clone(),
            revision: ledger.last_revision,
            store_digest,
        })
    }

    fn reload_locked(&self, ledger: &mut AgyLedger) -> Option<PendingEndpointSync> {
        let detailed = simple::load_detailed(&SPEC, &self.dir, self.listen, Repair::Fix);
        match detailed.result {
            SimpleLoadResult::Ok(store, digest) => {
                if let Some(provider) = store.active_provider() {
                    let base_url = match normalize_agy_base_url(&provider.base_url) {
                        Ok(url) => url,
                        Err(error) => {
                            self.handle_load_error(
                                ledger,
                                format!("{error:#}"),
                                detailed.attempted_revision,
                                detailed.attempted_digest,
                            );
                            return None;
                        }
                    };
                    let key = provider.api_key.expose();
                    // P2 #9: invalid Antigravity keys route straight through
                    // `handle_load_error()` instead of swapping or writing "active".
                    if let Err(error) = validate_agy_api_key(key) {
                        self.handle_load_error(
                            ledger,
                            format!("{error:#}"),
                            detailed.attempted_revision,
                            detailed.attempted_digest,
                        );
                        return None;
                    }
                    let egress = match provider.egress.choice() {
                        Ok(egress) => egress,
                        Err(error) => {
                            self.handle_load_error(
                                ledger,
                                format!("{error:#}"),
                                detailed.attempted_revision,
                                detailed.attempted_digest,
                            );
                            return None;
                        }
                    };

                    // P1 #2 + P1 #4: verify committed `agy-listener.json` +
                    // `agy-gateway.json` + immutable startup placeholders BEFORE
                    // activating credentials! Egress-only edits on the same
                    // committed `(base_url, api_key)` pass immediately.
                    let (generation, config_digest) = match self
                        .verify_committed_gateway(&base_url, key)
                    {
                        CommittedGateway::Matched {
                            generation,
                            config_digest,
                        } => (generation, config_digest),
                        CommittedGateway::Uncommitted(reason) => {
                            ledger.recheck = true;
                            if ledger.applied_once {
                                // Projection still in flight or rolled back:
                                // retain previous validated route and wait
                                // without sending traffic to uncommitted upstream.
                                self.publish_receipt(
                                    ledger,
                                    "pending",
                                    detailed.attempted_revision,
                                    detailed.attempted_digest,
                                    None,
                                );
                            } else {
                                // Startup mismatch (e.g. interrupted init):
                                // NEVER silently pick stale agy-providers.json
                                // credentials; stay on authoritative Fallback
                                // (`startup_creds`) and surface mismatch!
                                if ledger.last_error_logged.as_deref() != Some(reason.as_str()) {
                                    svc_log!("agy store: {reason}");
                                    ledger.last_error_logged = Some(reason.clone());
                                }
                                self.swap(AgyResolvedRoute::Fallback);
                                self.publish_receipt(
                                    ledger,
                                    "mismatch",
                                    detailed.attempted_revision,
                                    detailed.attempted_digest,
                                    Some(reason),
                                );
                            }
                            return None;
                        }
                    };

                    ledger.recheck = false;
                    ledger.last_error_logged = None;
                    let changed = ledger.last_digest.as_deref() != Some(digest.as_str())
                        || ledger.last_active.as_deref() != Some(provider.id.as_str())
                        || ledger.last_revision != store.revision;
                    let route = AgyActiveRoute {
                        provider_id: provider.id.clone(),
                        name: provider.name.clone(),
                        base_url,
                        api_key: Zeroizing::new(key.to_string()),
                        egress,
                        revision: store.revision,
                        generation,
                        config_digest: config_digest.clone(),
                    };
                    let id = route.provider_id.clone();
                    let name = route.name.clone();
                    let revision = route.revision;
                    // Update memory route & readiness immediately.
                    self.swap(AgyResolvedRoute::Active(Arc::new(route)));
                    ledger.applied_once = true;
                    ledger.last_active = Some(id);
                    ledger.last_revision = revision;
                    ledger.last_digest = Some(digest.clone());
                    ledger.last_gateway_gen = Some((generation, config_digest.clone()));

                    if changed {
                        svc_log!(
                            "agy store: applied provider {} (revision {}, generation {})",
                            name,
                            revision,
                            generation
                        );
                    }

                    // P1 #5: if an endpoint owner is registered and its digest
                    // is not yet synchronized, defer `"active"` receipt until
                    // Phase 2 confirms `agy-endpoint.json` is synchronized!
                    if let Some(sync) = self.pending_endpoint_sync(ledger) {
                        return Some(sync);
                    }
                    self.publish_receipt(ledger, "active", Some(revision), Some(digest), None);
                    None
                } else {
                    ledger.recheck = false;
                    ledger.last_error_logged = None;
                    self.swap(AgyResolvedRoute::Fallback);
                    ledger.applied_once = true;
                    ledger.last_active = None;
                    ledger.last_revision = store.revision;
                    ledger.last_digest = Some(digest.clone());
                    ledger.last_gateway_gen =
                        Some((self.startup_creds.generation, self.startup_digest.clone()));
                    self.publish_receipt(
                        ledger,
                        "inactive",
                        Some(store.revision),
                        Some(digest),
                        None,
                    );
                    None
                }
            }
            SimpleLoadResult::Missing => {
                // Race where file disappeared between stat and open.
                ledger.recheck = true;
                if ledger.applied_once {
                    self.handle_load_error(
                        ledger,
                        format!("{} disappeared during reload", SPEC.store_file),
                        None,
                        None,
                    );
                }
                None
            }
            other => {
                let msg = load_error_message(&other).unwrap_or_else(|| {
                    "Antigravity provider store could not be loaded".to_string()
                });
                self.handle_load_error(
                    ledger,
                    msg,
                    detailed.attempted_revision,
                    detailed.attempted_digest,
                );
                None
            }
        }
    }

    /// Verifies that `(base_url, api_key)` matches the authoritatively
    /// committed `agy-listener.json` + `agy-gateway.json` AND shares this
    /// running listener's immutable `(placeholder_refresh, placeholder_access)`.
    fn verify_committed_gateway(&self, base_url: &str, api_key: &str) -> CommittedGateway {
        let listener = match gw::read_listener_strict(&self.dir) {
            Ok(ListenerRead::V2(cfg)) if cfg.mode == AgyMode::Gateway => cfg,
            _ => {
                return CommittedGateway::Uncommitted(
                    "agy-listener.json is not committed to Gateway mode".to_string(),
                );
            }
        };
        let Some(expected_digest) = listener.config_digest.as_deref() else {
            return CommittedGateway::Uncommitted(
                "agy-listener.json is missing Gateway config_digest".to_string(),
            );
        };
        let (creds, config_digest) = match gw::resolve_activation(&self.dir) {
            gw::ResolvedActivation::Gateway {
                creds,
                config_digest,
                ..
            } if creds.generation == listener.generation && config_digest == expected_digest => {
                (creds, config_digest)
            }
            _ => {
                return CommittedGateway::Uncommitted(
                    "agy-gateway.json does not match committed agy-listener.json".to_string(),
                );
            }
        };
        if !creds::constant_time_eq(
            creds.placeholder_refresh.expose(),
            self.startup_creds.placeholder_refresh.expose(),
        ) || !creds::constant_time_eq(
            creds.placeholder_access.expose(),
            self.startup_creds.placeholder_access.expose(),
        ) {
            return CommittedGateway::Uncommitted(
                "Gateway placeholders rotated; restart proxy for new generation".to_string(),
            );
        }
        if creds.base_url == base_url && creds::constant_time_eq(creds.api_key.expose(), api_key) {
            CommittedGateway::Matched {
                generation: creds.generation,
                config_digest,
            }
        } else {
            CommittedGateway::Uncommitted(
                "active provider in agy-providers.json does not match committed agy-gateway.json / agy-listener.json"
                    .to_string(),
            )
        }
    }

    fn handle_load_error(
        &self,
        ledger: &mut AgyLedger,
        msg: String,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
    ) {
        if ledger.last_error_logged.as_deref() != Some(msg.as_str()) {
            svc_log!("agy store: {msg}");
            ledger.last_error_logged = Some(msg.clone());
        }
        ledger.recheck = true;
        if !ledger.applied_once {
            self.swap(AgyResolvedRoute::Broken(msg.clone()));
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
                    .map_err(|error| format!("agy store poller failed: {error}"))?;
            }
        })
    }
}

// ------------------------------------------------------------------ Receipt wait

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AgyWaitOutcome {
    Applied,
    NotRunning,
    NotGatewayMode,
    Superseded { revision: u64 },
    Refused(String),
    Unconfirmed(String),
    TimedOut,
}

/// Judges one on-disk receipt against a live agy listener (`expected_listen`,
/// mandatory authenticated `expected_run_id` when known) and target commit.
///
/// Checks `schema_version`, listener address, exact `run_id` equality
/// (fail-closed: a missing `run_id` is rejected whenever `expected_run_id` is
/// `Some`), and prioritizes `receipt.error` on `attempted_digest` /
/// `attempted_revision` BEFORE reporting applied success.
pub(crate) fn evaluate_receipt(
    receipt: &SimpleAppliedReceipt,
    expected_listen: &str,
    expected_run_id: Option<&str>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
) -> Option<AgyWaitOutcome> {
    if receipt.schema_version != SCHEMA_V1 {
        return None;
    }
    if receipt.listen.as_deref() != Some(expected_listen) {
        return None;
    }
    // Fail-closed: whenever the caller knows the authenticated `run_id`,
    // a missing OR mismatched `receipt.run_id` is NEVER accepted.
    if let Some(expected) = expected_run_id
        && receipt.run_id.as_deref() != Some(expected)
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
            return Some(AgyWaitOutcome::Refused(error.clone()));
        }
    }
    if receipt.applied_revision > target_revision {
        return Some(AgyWaitOutcome::Superseded {
            revision: receipt.applied_revision,
        });
    }
    if receipt.applied_revision == target_revision
        && receipt.applied_active.as_deref() == Some(target_active)
        && receipt.store_sha256.as_deref() == Some(target_digest)
        && receipt.status == "active"
        && receipt.error.is_none()
    {
        return Some(AgyWaitOutcome::Applied);
    }
    None
}

fn agy_listener_accepting(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
        && addr.port() != 0
        && TcpStream::connect_timeout(&addr, TCP_PROBE_TIMEOUT).is_ok()
}

fn read_ca_pair(config: Option<&AppConfig>) -> Option<(String, String)> {
    let cfg = config?;
    let ca_pem = fs::read_to_string(&cfg.ca_cert_path).ok()?;
    let ca_key_pem = fs::read_to_string(&cfg.ca_key_path).ok()?;
    Some((ca_pem, ca_key_pem))
}

/// Waits (bounded by `budget`) for the running agy Gateway listener to:
/// 1. Authenticate its generation `run_id` via the main proxy state endpoint
///    (fail-closed: never skips `run_id` verification),
/// 2. Publish an `"active"` receipt in `agy-providers.applied.json` matching
///    `(expected_listen, expected_run_id, target_revision, target_active,
///    target_digest)`, AND
/// 3. Pass live `gw::verify_readiness()` confirming BOTH `agy-endpoint.json`
///    and live TLS `probe_readiness()` match the exact committed
///    `target_listener` `(mode, generation, config_digest)`.
pub(crate) fn wait_applied(
    dir: &Path,
    config: Option<&AppConfig>,
    target_listener: Option<&ListenerConfig>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
    budget: Duration,
) -> AgyWaitOutcome {
    let Some(endpoint) = gw::read_endpoint_v2(dir) else {
        return AgyWaitOutcome::NotRunning;
    };
    if endpoint.mode != AgyMode::Gateway {
        return AgyWaitOutcome::NotGatewayMode;
    }
    if !agy_listener_accepting(endpoint.listen) {
        return AgyWaitOutcome::NotRunning;
    }
    let Some(cfg) = config else {
        return AgyWaitOutcome::Unconfirmed(format!(
            "missing config.json to authenticate agy listener; run `{} restart` if needed",
            BRAND.binary_name
        ));
    };
    let Some((ca_pem, ca_key_pem)) = read_ca_pair(Some(cfg)) else {
        return AgyWaitOutcome::Unconfirmed(format!(
            "cannot read local CA to authenticate agy listener; run `{} restart` if needed",
            BRAND.binary_name
        ));
    };
    let deadline = Instant::now() + budget;
    let listen_text = endpoint.listen.to_string();

    loop {
        // Authenticate generation identity via main proxy state endpoint (fail-closed).
        let expected_run_id = match probe_state_until(cfg, deadline) {
            Probe::State(state) => state.run_id,
            Probe::NotRunning => {
                if !agy_listener_accepting(endpoint.listen) {
                    return AgyWaitOutcome::NotRunning;
                }
                return AgyWaitOutcome::Unconfirmed(
                    "main proxy state endpoint is not answering; cannot authenticate agy generation"
                        .to_string(),
                );
            }
            Probe::Foreign(detail) => {
                return AgyWaitOutcome::Unconfirmed(format!(
                    "another program listens on the main proxy port ({detail})"
                ));
            }
            Probe::Unsupported => {
                return AgyWaitOutcome::Unconfirmed(format!(
                    "running proxy does not report authenticated state; run `{} restart`",
                    BRAND.binary_name
                ));
            }
            Probe::Error(detail) => {
                if Instant::now() >= deadline {
                    return AgyWaitOutcome::Unconfirmed(format!(
                        "could not verify running proxy generation identity ({detail})"
                    ));
                }
                std::thread::sleep(WAIT_POLL_EVERY);
                continue;
            }
        };

        // Check receipt first so Refused / Superseded fails fast.
        if let Ok(Some(receipt)) = simple::read_receipt(&SPEC, dir)
            && let Some(outcome) = evaluate_receipt(
                &receipt,
                &listen_text,
                Some(&expected_run_id),
                target_revision,
                target_active,
                target_digest,
            )
        {
            match outcome {
                AgyWaitOutcome::Applied => {
                    // P1 #5: confirm BOTH agy-endpoint.json AND live readiness()
                    // match the exact committed `(generation, config_digest)`!
                    match target_listener {
                        Some(expected) => {
                            if gw::verify_readiness(dir, &ca_pem, &ca_key_pem, expected)
                                .is_ok_and(|addr| addr == endpoint.listen)
                            {
                                return AgyWaitOutcome::Applied;
                            }
                        }
                        None => {
                            if gw::probe_readiness(endpoint.listen, &ca_pem, &ca_key_pem)
                                .is_ok_and(|r| r.mode == AgyMode::Gateway)
                            {
                                return AgyWaitOutcome::Applied;
                            }
                        }
                    }
                }
                other => return other,
            }
        }
        if Instant::now() >= deadline {
            return AgyWaitOutcome::TimedOut;
        }
        std::thread::sleep(WAIT_POLL_EVERY);
    }
}

fn format_wait_suffix(outcome: &AgyWaitOutcome) -> String {
    match outcome {
        AgyWaitOutcome::Applied => "proxy hot-reloaded (zero re-login)".to_string(),
        AgyWaitOutcome::NotRunning => "agy listener is not running".to_string(),
        AgyWaitOutcome::NotGatewayMode => {
            format!(
                "agy is not running in Gateway mode; run `{} init-antigravity --base-url <url>` to activate",
                BRAND.binary_name
            )
        }
        AgyWaitOutcome::Superseded { revision } => {
            format!("superseded by revision {revision} on running proxy")
        }
        AgyWaitOutcome::Refused(reason) => format!("proxy refused reload ({reason})"),
        AgyWaitOutcome::Unconfirmed(reason) => reason.clone(),
        AgyWaitOutcome::TimedOut => format!(
            "saved on disk, but running agy listener did not confirm within {}s (run `{} restart` if running an older proxy)",
            WAIT_BUDGET.as_secs(),
            BRAND.binary_name
        ),
    }
}

// ------------------------------------------------------------------ CLI

#[derive(Debug)]
pub(crate) enum AgyProviderCommand {
    List { json: bool },
    Add(AgyAddArgs),
    Edit(AgyEditArgs),
    Use(String),
    Rm(String),
}

#[derive(Default)]
pub(crate) struct AgyAddArgs {
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
    pub(crate) activate: bool,
}

impl std::fmt::Debug for AgyAddArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgyAddArgs")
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
pub(crate) struct AgyEditArgs {
    pub(crate) reference: String,
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
}

impl std::fmt::Debug for AgyEditArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AgyEditArgs")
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

/// Known option names for `agy-provider` subcommands, refused as the bare
/// next-token value of `--api-key` so missing values never silently save a
/// CLI option as a literal API key (P2 #11).
fn is_known_option_flag(token: &str) -> bool {
    let flag = token.split('=').next().unwrap_or(token);
    matches!(
        flag,
        "--name"
            | "--base-url"
            | "--api-key"
            | "--api-key-stdin"
            | "--egress"
            | "--use"
            | "--json"
            | "--help"
            | "-h"
    )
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

/// Parses `agy-provider <subcommand> ...`.
pub(crate) fn parse(args: &[String]) -> Result<AgyProviderCommand> {
    let bin = BRAND.binary_name;
    let usage = || format!("usage:\n\n{}", usage_tail());
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => Ok(AgyProviderCommand::List { json: false }),
        ["list", "--json"] => Ok(AgyProviderCommand::List { json: true }),
        ["list", ..] => bail!(
            "Unexpected argument for `{bin} agy-provider list`\n{}",
            usage()
        ),
        ["use", reference] if !reference.starts_with("--") => {
            Ok(AgyProviderCommand::Use((*reference).to_string()))
        }
        ["use", ..] => bail!(
            "Expected `<id|name>` for `{bin} agy-provider use`\n{}",
            usage()
        ),
        ["rm", reference] if !reference.starts_with("--") => {
            Ok(AgyProviderCommand::Rm((*reference).to_string()))
        }
        ["rm", ..] => bail!(
            "Expected `<id|name>` for `{bin} agy-provider rm`\n{}",
            usage()
        ),
        ["add", rest @ ..] => {
            let mut parsed = AgyAddArgs::default();
            let mut iter = rest.iter();
            while let Some(word) = iter.next() {
                let mut value = |flag: &str| -> Result<String> {
                    let next = iter
                        .next()
                        .with_context(|| format!("Missing value for {flag}"))?;
                    if next.starts_with("--") {
                        bail!("Missing value for {flag}");
                    }
                    Ok((*next).to_string())
                };
                match *word {
                    "--name" => parsed.name = Some(value("--name")?),
                    "--base-url" => parsed.base_url = Some(value("--base-url")?),
                    "--api-key" => {
                        let next = iter.next().context("Missing value for --api-key")?;
                        if is_known_option_flag(next) {
                            bail!(
                                "Missing value for --api-key (use `--api-key=<value>` or `--api-key-stdin` if the key starts with `--`)"
                            );
                        }
                        parsed.api_key = Some(Secret::new(*next));
                    }
                    other if other.starts_with("--api-key=") => {
                        let val = &other["--api-key=".len()..];
                        if val.is_empty() {
                            bail!("Missing value for --api-key");
                        }
                        parsed.api_key = Some(Secret::new(val));
                    }
                    "--api-key-stdin" => parsed.api_key_stdin = true,
                    "--egress" => parsed.egress = Some(Secret::new(value("--egress")?)),
                    "--use" => parsed.activate = true,
                    other => bail!(
                        "Unknown {} for `{bin} agy-provider add`\n{}",
                        safe_unknown_arg(other),
                        usage()
                    ),
                }
            }
            if parsed.base_url.is_none() {
                bail!(
                    "Missing `--base-url <url>` for `{bin} agy-provider add`\n{}",
                    usage()
                );
            }
            if parsed.api_key.is_some() == parsed.api_key_stdin {
                bail!("Give exactly one of `--api-key <key>` or `--api-key-stdin`");
            }
            Ok(AgyProviderCommand::Add(parsed))
        }
        ["edit", reference, rest @ ..] if !reference.starts_with("--") => {
            let mut parsed = AgyEditArgs {
                reference: (*reference).to_string(),
                ..AgyEditArgs::default()
            };
            let mut iter = rest.iter();
            while let Some(word) = iter.next() {
                let mut value = |flag: &str| -> Result<String> {
                    let next = iter
                        .next()
                        .with_context(|| format!("Missing value for {flag}"))?;
                    if next.starts_with("--") {
                        bail!("Missing value for {flag}");
                    }
                    Ok((*next).to_string())
                };
                match *word {
                    "--name" => parsed.name = Some(value("--name")?),
                    "--base-url" => parsed.base_url = Some(value("--base-url")?),
                    "--api-key" => {
                        let next = iter.next().context("Missing value for --api-key")?;
                        if is_known_option_flag(next) {
                            bail!(
                                "Missing value for --api-key (use `--api-key=<value>` or `--api-key-stdin` if the key starts with `--`)"
                            );
                        }
                        parsed.api_key = Some(Secret::new(*next));
                    }
                    other if other.starts_with("--api-key=") => {
                        let val = &other["--api-key=".len()..];
                        if val.is_empty() {
                            bail!("Missing value for --api-key");
                        }
                        parsed.api_key = Some(Secret::new(val));
                    }
                    "--api-key-stdin" => parsed.api_key_stdin = true,
                    "--egress" => parsed.egress = Some(Secret::new(value("--egress")?)),
                    other => bail!(
                        "Unknown {} for `{bin} agy-provider edit`\n{}",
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
            Ok(AgyProviderCommand::Edit(parsed))
        }
        ["edit", ..] => bail!(
            "Expected `<id|name>` for `{bin} agy-provider edit`\n{}",
            usage()
        ),
        _ => bail!("Unknown `{bin} agy-provider` command\n{}", usage()),
    }
}

pub(crate) fn run(command: AgyProviderCommand) -> Result<()> {
    match command {
        AgyProviderCommand::List { json } => run_list(json),
        AgyProviderCommand::Add(args) => run_add(args),
        AgyProviderCommand::Edit(args) => run_edit(args),
        AgyProviderCommand::Use(reference) => run_use(&reference),
        AgyProviderCommand::Rm(reference) => run_rm(&reference),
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
    /// `None` when synthesized from `agy-gateway.json` without persisting.
    digest: Option<String>,
}

/// Strictly read-only store lookup for `agy-provider list`: never acquires a
/// write lock, never creates directories, and never writes `agy-providers.json`.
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
            let listener = gw::read_listener_inspect(dir).unwrap_or(ListenerRead::Missing);
            let gw_store = gw::read_gateway_inspect(dir).ok().flatten();
            if let Some((base_url, api_key)) =
                extract_legacy_agy_route_from(&listener, gw_store.as_ref())
            {
                let store = build_migrated_store(base_url, api_key, listen)?;
                return Ok(ReadOnlyView {
                    config,
                    store,
                    digest: None,
                });
            }
            bail!(
                "no Antigravity providers are saved yet; run `{} {} --base-url <url>` first",
                BRAND.binary_name,
                SPEC.init_command
            );
        }
        other => bail!(
            "{}",
            load_error_message(&other)
                .unwrap_or_else(|| "failed to load Antigravity store".to_string())
        ),
    }
}

fn proxy_status_summary(
    dir: &Path,
    config: Option<&AppConfig>,
    store: &SimpleProviderStore,
    digest: &str,
) -> String {
    let Some(endpoint) = gw::read_endpoint_v2(dir) else {
        return "not running".to_string();
    };
    if endpoint.mode != AgyMode::Gateway {
        return format!("running in {:?} mode", endpoint.mode);
    }
    if !agy_listener_accepting(endpoint.listen) {
        return "not running".to_string();
    }
    let Some(cfg) = config else {
        return "running (config.json missing; identity unconfirmed)".to_string();
    };
    let Some((ca_pem, ca_key_pem)) = read_ca_pair(Some(cfg)) else {
        return "running (CA unreadable)".to_string();
    };
    // P2 #8: enforce the same strict authenticated run_id verification as wait_applied.
    let deadline = Instant::now() + Duration::from_secs(2);
    let run_id = match probe_state_until(cfg, deadline) {
        Probe::State(state) => state.run_id,
        Probe::NotRunning => return "running (main proxy state unavailable)".to_string(),
        Probe::Foreign(detail) => return format!("another program listens ({detail})"),
        Probe::Unsupported => return "running (does not report authenticated state)".to_string(),
        Probe::Error(detail) => return format!("running (identity unconfirmed: {detail})"),
    };
    let readiness = match gw::probe_readiness(endpoint.listen, &ca_pem, &ca_key_pem) {
        Ok(readiness) if readiness.mode == AgyMode::Gateway => readiness,
        Ok(other) => return format!("running in {:?} mode", other.mode),
        Err(_) => return "not answering".to_string(),
    };
    let listener_matches = match gw::read_listener_inspect(dir) {
        Ok(ListenerRead::V2(expected)) if expected.mode == AgyMode::Gateway => {
            expected.matches_endpoint(&endpoint) && expected.matches_readiness(&readiness)
        }
        _ => false,
    };
    let listen_text = endpoint.listen.to_string();
    match simple::read_receipt(&SPEC, dir) {
        Ok(Some(receipt)) => {
            if receipt.listen.as_deref() != Some(listen_text.as_str())
                || receipt.run_id.as_deref() != Some(run_id.as_str())
            {
                return "running (stale receipt from another generation)".to_string();
            }
            let same = listener_matches
                && receipt.applied_revision == store.revision
                && receipt.applied_active.as_deref() == Some(store.active_id.as_str())
                && receipt.store_sha256.as_deref() == Some(digest)
                && receipt.status == "active"
                && receipt.error.is_none();
            let mut text = if same {
                format!("applied (revision {})", receipt.applied_revision)
            } else if !listener_matches && receipt.error.is_none() {
                format!(
                    "pending readiness sync (revision {}, {})",
                    receipt.applied_revision, receipt.status
                )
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
    let paths = crate::agy_cli::Paths::resolve()?;
    let ReadOnlyView {
        config,
        store,
        digest,
    } = open_store_for_read(&paths.root)?;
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
            "saved: revision {}; agy listener: {}",
            store.revision,
            proxy_status_summary(&paths.root, config.as_ref(), &store, digest)
        );
    } else {
        println!(
            "not saved yet: the Antigravity Gateway route in {} will migrate into {} on proxy start or the next `{} {}` write",
            gw::GATEWAY_FILE,
            SPEC.store_file,
            BRAND.binary_name,
            SPEC.cli_command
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
        Err(ids) if ids.is_empty() => bail!("no Antigravity provider matches \"{reference}\""),
        Err(ids) => bail!(
            "\"{reference}\" matches multiple Antigravity providers: {}",
            ids.join(", ")
        ),
    }
}

/// Holds locks in strict canonical order:
/// `agy-command.lock` -> `agy-mode.lock` -> `agy-gateway.lock` ->
/// `agy-providers.lock`.
struct WriteContext {
    dir: PathBuf,
    config: Option<AppConfig>,
    gateway_listener: Option<ListenerConfig>,
    store: SimpleProviderStore,
    previous_store_bytes: Option<Vec<u8>>,
    // Field drop order is top-to-bottom, so list inner locks first!
    providers_lock: fs::File,
    gw_lock: fs::File,
    mode_lock: fs::File,
    _cmd_lock: fs::File,
}

struct CommitOutcome {
    digest: String,
    #[cfg_attr(not(test), allow(dead_code))]
    projected: Option<ProjectedGateway>,
    config: Option<AppConfig>,
    target_listener: Option<ListenerConfig>,
}

impl WriteContext {
    fn open(dir: PathBuf, require_existing_store: bool) -> Result<Self> {
        let cmd_lock = crate::agy_cli::lock_command(&dir)?;
        let mode_lock = gw::lock_mode(&dir)?;
        let gw_lock = gw::lock_gateway(&dir)?;
        let providers_lock = simple::lock(&SPEC, &dir)?;

        // Read all state strictly AFTER holding the full lock stack.
        let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))?;
        let listen = listen_of(config.as_ref());
        let listener = gw::read_listener_strict(&dir)
            .map_err(|error| anyhow::anyhow!("cannot read agy listener state ({error})"))?;
        let gw_store = gw::read_gateway_strict(&dir)
            .map_err(|error| anyhow::anyhow!("cannot read agy gateway state ({error})"))?;
        let gateway_listener = match &listener {
            ListenerRead::V2(cfg) if cfg.mode == AgyMode::Gateway => Some(cfg.clone()),
            _ => None,
        };
        let store = match ensure_migrated_locked(&dir, &listener, gw_store.as_ref(), listen)? {
            Some((store, _)) => store,
            None if !require_existing_store => SimpleProviderStore::new_empty(),
            None => bail!(
                "no Antigravity providers are saved yet; run `{} {} --base-url <url>` or `{} {} add` first",
                BRAND.binary_name,
                SPEC.init_command,
                BRAND.binary_name,
                SPEC.cli_command
            ),
        };
        // P2 #6: capture bounded private snapshot; fail closed if unreadable
        // instead of treating a read error as Missing.
        let previous_store_bytes = read_store_snapshot(&dir, Repair::Fix)?;

        Ok(Self {
            dir,
            config,
            gateway_listener,
            store,
            previous_store_bytes,
            providers_lock,
            gw_lock,
            mode_lock,
            _cmd_lock: cmd_lock,
        })
    }

    fn listen(&self) -> Option<SocketAddr> {
        listen_of(self.config.as_ref())
    }

    /// Validates `self.store`, atomically writes `agy-providers.json` together
    /// with a crash-recoverable in-place projection into `agy-gateway.json` +
    /// `agy-listener.json` (preserving `placeholder_refresh` &
    /// `placeholder_access`), and releases all locks cleanly.
    ///
    /// Returns `(store_digest, projected, config, target_listener)`.
    fn commit(self) -> Result<CommitOutcome> {
        let listen = self.listen();
        validate_agy_store(&self.store, listen, true)?;
        let next_store_bytes = self.store.to_checked_bytes(&SPEC)?;
        if let Some(endpoint) = gw::read_endpoint_v2(&self.dir) {
            validate_agy_store(&self.store, Some(endpoint.listen), true)?;
        }

        let active_url = self.store.active_provider().map(|p| p.base_url.clone());
        let active_key = self
            .store
            .active_provider()
            .map(|p| Zeroizing::new(p.api_key.expose().to_string()));
        let dir = self.dir;
        let previous_store_bytes = self.previous_store_bytes;
        let config = self.config;
        let initial_gateway_listener = self.gateway_listener;
        let mode_lock = self.mode_lock;
        let gw_lock = self.gw_lock;
        let providers_lock = self.providers_lock;
        let cmd_lock = self._cmd_lock;

        let next_digest = sha256_hex(&next_store_bytes);
        let (digest, projected) = gw::commit_provider_with_gateway_projection(
            &dir,
            &mode_lock,
            gw_lock,
            providers_lock,
            active_url.as_deref(),
            active_key.as_deref().map(String::as_str),
            || {
                let persisted = persist_provider_bytes(
                    &dir,
                    previous_store_bytes.as_deref(),
                    &next_store_bytes,
                );
                Ok((next_digest, persisted))
            },
            || restore_provider_bytes(&dir, previous_store_bytes.as_deref()),
            || simple::lock(&SPEC, &dir),
        )?;
        let target_listener = match (&projected, initial_gateway_listener) {
            (Some(p), _) => Some(ListenerConfig::gateway(
                p.generation,
                p.config_digest.clone(),
            )),
            (None, existing) => existing,
        };
        drop(mode_lock);
        drop(cmd_lock);
        Ok(CommitOutcome {
            digest,
            projected,
            config,
            target_listener,
        })
    }
}

fn run_add(args: AgyAddArgs) -> Result<()> {
    let raw_url = args
        .base_url
        .as_deref()
        .context("Missing `--base-url <url>`")?;
    let base_url = normalize_agy_base_url(raw_url)?;
    let api_key =
        read_secret_input(args.api_key, args.api_key_stdin)?.context("Missing API key")?;
    validate_agy_api_key(api_key.expose())?;
    let egress = match args.egress.as_ref() {
        Some(raw) => EgressSetting::parse(raw.expose())?,
        None => EgressSetting::inherit(),
    };

    let paths = crate::agy_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), false)?;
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
    let CommitOutcome {
        digest,
        config,
        target_listener,
        ..
    } = ctx.commit()?;

    if is_active {
        if let Some(target_listener) = target_listener.as_ref() {
            let waited = wait_applied(
                &paths.root,
                config.as_ref(),
                Some(target_listener),
                revision,
                &id,
                &digest,
                WAIT_BUDGET,
            );
            println!(
                "added and activated Antigravity provider {} ({}, revision {}; {})",
                name,
                id,
                revision,
                format_wait_suffix(&waited)
            );
        } else {
            println!(
                "saved Antigravity provider {} ({}, revision {}; Antigravity Gateway mode is not active; run `{} {} --base-url <url>` to enable)",
                name, id, revision, BRAND.binary_name, SPEC.init_command
            );
        }
    } else {
        println!(
            "saved Antigravity provider {} ({}, revision {}); switch with `{} agy-provider use {}`",
            name, id, revision, BRAND.binary_name, name
        );
    }
    Ok(())
}

fn run_edit(args: AgyEditArgs) -> Result<()> {
    let base_url = args
        .base_url
        .as_deref()
        .map(normalize_agy_base_url)
        .transpose()?;
    let api_key = read_secret_input(args.api_key, args.api_key_stdin)?;
    if let Some(key) = &api_key {
        validate_agy_api_key(key.expose())?;
    }
    let egress = args
        .egress
        .as_ref()
        .map(|raw| EgressSetting::parse(raw.expose()))
        .transpose()?;

    let paths = crate::agy_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), true)?;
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
    let CommitOutcome {
        digest,
        config,
        target_listener,
        ..
    } = ctx.commit()?;

    if is_active {
        if let Some(target_listener) = target_listener.as_ref() {
            let waited = wait_applied(
                &paths.root,
                config.as_ref(),
                Some(target_listener),
                revision,
                &target_id,
                &digest,
                WAIT_BUDGET,
            );
            println!(
                "updated active Antigravity provider {} ({}, revision {}; {})",
                name,
                target_id,
                revision,
                format_wait_suffix(&waited)
            );
        } else {
            println!(
                "updated active Antigravity provider {} ({}, revision {}; Antigravity Gateway mode is not active)",
                name, target_id, revision
            );
        }
    } else {
        println!(
            "updated Antigravity provider {} ({}, revision {})",
            name, target_id, revision
        );
    }
    Ok(())
}

fn run_use(reference: &str) -> Result<()> {
    let paths = crate::agy_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), true)?;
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
    let CommitOutcome {
        digest,
        config,
        target_listener,
        ..
    } = ctx.commit()?;

    if let Some(target_listener) = target_listener.as_ref() {
        let waited = wait_applied(
            &paths.root,
            config.as_ref(),
            Some(target_listener),
            revision,
            &target_id,
            &digest,
            WAIT_BUDGET,
        );
        println!(
            "switched Antigravity to {} ({}, revision {}; {})",
            name,
            target_id,
            revision,
            format_wait_suffix(&waited)
        );
    } else {
        println!(
            "selected Antigravity provider {} ({}, revision {}; Antigravity Gateway mode is not active; run `{} {} --base-url <url>` to enable)",
            name, target_id, revision, BRAND.binary_name, SPEC.init_command
        );
    }
    Ok(())
}

fn run_rm(reference: &str) -> Result<()> {
    let paths = crate::agy_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), true)?;
    let target_id = resolve_reference(&ctx.store, reference)?.id.clone();
    let listen = ctx.listen();
    let removed = ctx.store.remove(&SPEC, &target_id, listen)?;
    let revision = ctx.store.revision;
    let _ = ctx.commit()?;

    println!(
        "removed Antigravity provider {} ({}, revision {})",
        removed.name, removed.id, revision
    );
    Ok(())
}

// ------------------------------------------------------------------ WebUI bridge

#[cfg(feature = "ui")]
pub(crate) struct AgyUiRepair {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) command: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct AgyUiReceipt {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) error: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct AgyUiListenerStatus {
    pub(crate) status: &'static str,
    pub(crate) mode: Option<&'static str>,
    pub(crate) listen: Option<String>,
    pub(crate) readiness_ok: bool,
}

#[cfg(feature = "ui")]
pub(crate) struct AgyUiInspect {
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) store: Option<SimpleProviderStore>,
    pub(crate) receipt: AgyUiReceipt,
    pub(crate) listener_status: AgyUiListenerStatus,
    pub(crate) repair: Option<AgyUiRepair>,
}

#[cfg(feature = "ui")]
pub(crate) struct AgyUiWriteResult {
    pub(crate) disk: &'static str,
    pub(crate) id: String,
    pub(crate) revision: u64,
    pub(crate) active_id: String,
    pub(crate) proxy: &'static str,
    pub(crate) observed_revision: Option<u64>,
    pub(crate) detail: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) enum AgyUiWriteError {
    BaselineConflict,
    StoreRepair(AgyUiRepair),
    NotFound(String),
    ActiveProvider(String),
    InvalidInput(&'static str, String),
    LockUnavailable(String),
    Unknown,
}

#[cfg(feature = "ui")]
fn mode_label(mode: AgyMode) -> &'static str {
    match mode {
        AgyMode::Gateway => "gateway",
        AgyMode::Broker => "broker",
        AgyMode::Disabled => "disabled",
    }
}

#[cfg(feature = "ui")]
fn classify_load_repair(loaded: &SimpleLoadResult) -> Option<AgyUiRepair> {
    let bin = BRAND.binary_name;
    match loaded {
        SimpleLoadResult::Unreadable(reason) => Some(AgyUiRepair {
            code: "agy_store_unreadable",
            message: format!(
                "{} 无法读取（{reason}）；请检查权限或所有者",
                SPEC.store_file
            ),
            command: Some(format!("{bin} doctor antigravity")),
        }),
        SimpleLoadResult::FutureSchema(version) => Some(AgyUiRepair {
            code: "agy_store_future",
            message: format!(
                "{} 由更新的版本写入（schema_version {version}）",
                SPEC.store_file
            ),
            command: Some(format!("{bin} update")),
        }),
        SimpleLoadResult::Oversized => Some(AgyUiRepair {
            code: "agy_store_oversized",
            message: format!(
                "{} 超过最大体积限制（{} 字节）",
                SPEC.store_file, MAX_STORE_BYTES
            ),
            command: None,
        }),
        SimpleLoadResult::Corrupt(reason) => Some(AgyUiRepair {
            code: "agy_store_corrupt",
            message: format!("{} 已损坏（{reason}）", SPEC.store_file),
            command: Some(format!("{bin} {} --base-url <地址>", SPEC.init_command)),
        }),
        SimpleLoadResult::Missing | SimpleLoadResult::Ok(..) => None,
    }
}

#[cfg(feature = "ui")]
fn inspect_listener_and_receipt(
    dir: &Path,
    config: Option<&AppConfig>,
    probe: Option<&Probe>,
    listener: &ListenerRead,
    saved: Option<(&SimpleProviderStore, &str)>,
) -> (AgyUiListenerStatus, AgyUiReceipt) {
    let configured_mode = match listener {
        ListenerRead::V2(cfg) => Some(mode_label(cfg.mode)),
        _ => None,
    };
    let endpoint = gw::read_endpoint_v2_inspect(dir);
    let listener_status = match &endpoint {
        None => AgyUiListenerStatus {
            status: "not_running",
            mode: configured_mode,
            listen: None,
            readiness_ok: false,
        },
        Some(ep) if ep.mode == AgyMode::Broker => AgyUiListenerStatus {
            status: "broker",
            mode: Some("broker"),
            listen: Some(ep.listen.to_string()),
            readiness_ok: false,
        },
        Some(ep) if ep.mode == AgyMode::Disabled => AgyUiListenerStatus {
            status: "disabled",
            mode: Some("disabled"),
            listen: None,
            readiness_ok: false,
        },
        Some(ep) => {
            let listen_text = Some(ep.listen.to_string());
            if !agy_listener_accepting(ep.listen) {
                AgyUiListenerStatus {
                    status: "not_running",
                    mode: configured_mode.or(Some("gateway")),
                    listen: listen_text,
                    readiness_ok: false,
                }
            } else if let Some((ca_pem, ca_key_pem)) = read_ca_pair(config) {
                match gw::probe_readiness(ep.listen, &ca_pem, &ca_key_pem) {
                    Ok(readiness) if readiness.mode == AgyMode::Gateway => {
                        let matches = match listener {
                            ListenerRead::V2(expected) if expected.mode == AgyMode::Gateway => {
                                expected.matches_endpoint(ep)
                                    && expected.matches_readiness(&readiness)
                            }
                            _ => false,
                        };
                        AgyUiListenerStatus {
                            status: if matches { "running" } else { "mismatch" },
                            mode: Some("gateway"),
                            listen: listen_text,
                            readiness_ok: matches,
                        }
                    }
                    Ok(other) => AgyUiListenerStatus {
                        status: match other.mode {
                            AgyMode::Broker => "broker",
                            AgyMode::Disabled => "disabled",
                            AgyMode::Gateway => "mismatch",
                        },
                        mode: Some(mode_label(other.mode)),
                        listen: listen_text,
                        readiness_ok: false,
                    },
                    Err(_) => AgyUiListenerStatus {
                        status: "unconfirmed",
                        mode: configured_mode.or(Some("gateway")),
                        listen: listen_text,
                        readiness_ok: false,
                    },
                }
            } else {
                AgyUiListenerStatus {
                    status: "unconfirmed",
                    mode: configured_mode.or(Some("gateway")),
                    listen: listen_text,
                    readiness_ok: false,
                }
            }
        }
    };

    let receipt = match simple::read_receipt(&SPEC, dir) {
        Err(_) => AgyUiReceipt {
            status: "corrupt",
            applied_active: None,
            applied_revision: None,
            error: None,
        },
        Ok(None) => {
            let status = match listener_status.status {
                "not_running" => "not_running",
                "broker" | "disabled" => "not_gateway",
                _ => "missing",
            };
            AgyUiReceipt {
                status,
                applied_active: None,
                applied_revision: None,
                error: None,
            }
        }
        Ok(Some(receipt)) => {
            let applied_active = receipt.applied_active.clone();
            let applied_revision = Some(receipt.applied_revision);
            let error = receipt.error.clone();
            let status = if listener_status.status == "not_running" {
                "not_running"
            } else if matches!(listener_status.status, "broker" | "disabled") {
                "not_gateway"
            } else {
                match (probe, endpoint.as_ref()) {
                    (Some(Probe::State(state)), Some(ep)) => {
                        let listen_text = ep.listen.to_string();
                        if receipt.listen.as_deref() != Some(listen_text.as_str())
                            || receipt.run_id.as_deref() != Some(state.run_id.as_str())
                        {
                            "stale"
                        } else if let Some((store, digest)) = saved {
                            match evaluate_receipt(
                                &receipt,
                                &listen_text,
                                Some(&state.run_id),
                                store.revision,
                                &store.active_id,
                                digest,
                            ) {
                                Some(AgyWaitOutcome::Applied) => {
                                    if listener_status.readiness_ok {
                                        "applied"
                                    } else {
                                        "pending"
                                    }
                                }
                                Some(AgyWaitOutcome::Refused(_)) => "refused",
                                Some(AgyWaitOutcome::Superseded { .. }) => "pending",
                                _ if receipt.status == "mismatch" => "mismatch",
                                _ if receipt.status == "broken" => "broken",
                                _ => "pending",
                            }
                        } else if receipt.status == "active" {
                            "applied"
                        } else if receipt.status == "mismatch" {
                            "mismatch"
                        } else if receipt.status == "broken" {
                            "broken"
                        } else {
                            "pending"
                        }
                    }
                    (Some(Probe::Foreign(_)), _) => "foreign",
                    (Some(Probe::Unsupported), _) => "unsupported",
                    _ => "unconfirmed",
                }
            };
            AgyUiReceipt {
                status,
                applied_active,
                applied_revision,
                error,
            }
        }
    };
    (listener_status, receipt)
}

/// Strictly read-only Antigravity provider inspection for WebUI snapshots:
/// never acquires write locks, never creates directories, and never triggers
/// persistent migration to `agy-providers.json`.
#[cfg(feature = "ui")]
pub(crate) fn inspect_for_ui(
    dir: &Path,
    config: Option<&AppConfig>,
    probe: Option<&Probe>,
) -> AgyUiInspect {
    let listen = listen_of(config).filter(|addr| addr.ip().is_loopback());
    let ep_listen = gw::read_endpoint_v2_inspect(dir)
        .map(|ep| ep.listen)
        .filter(|addr| addr.ip().is_loopback());
    let listener = gw::read_listener_inspect(dir).unwrap_or(ListenerRead::Missing);
    let loaded = simple::load(&SPEC, dir, listen, Repair::Inspect);
    match loaded {
        SimpleLoadResult::Ok(store, digest) => {
            // Enforce Antigravity-specific URL and dual-listener egress invariants
            // so a hand-edited store with remote HTTP, non-root path, or self-loop
            // egress is classified as repair rather than exposed/probed.
            let agy_valid =
                validate_agy_store(&store, listen, false).and_then(|()| match ep_listen {
                    Some(ep_addr) => validate_agy_store(&store, Some(ep_addr), false),
                    None => Ok(()),
                });
            if let Err(error) = agy_valid {
                let (listener_status, receipt) =
                    inspect_listener_and_receipt(dir, config, probe, &listener, None);
                return AgyUiInspect {
                    configured: false,
                    pending_migration: false,
                    baseline: None,
                    store: None,
                    receipt,
                    listener_status,
                    repair: Some(AgyUiRepair {
                        code: "agy_store_corrupt",
                        message: format!(
                            "{} 包含无效的 Antigravity 配置（{error:#}）",
                            SPEC.store_file
                        ),
                        command: Some(format!(
                            "{} {} --base-url <地址>",
                            BRAND.binary_name, SPEC.init_command
                        )),
                    }),
                };
            }
            let baseline = Some(simple::baseline_of(store.revision, &digest));
            let (listener_status, receipt) = inspect_listener_and_receipt(
                dir,
                config,
                probe,
                &listener,
                Some((&store, &digest)),
            );
            let configured = !store.providers.is_empty();
            AgyUiInspect {
                configured,
                pending_migration: false,
                baseline,
                store: Some(store),
                receipt,
                listener_status,
                repair: None,
            }
        }
        SimpleLoadResult::Missing => {
            let gw_store = gw::read_gateway_inspect(dir).ok().flatten();
            if let Some((base_url, api_key)) =
                extract_legacy_agy_route_from(&listener, gw_store.as_ref())
                && let Ok(store) = build_migrated_store(base_url, api_key, listen)
            {
                let (listener_status, receipt) =
                    inspect_listener_and_receipt(dir, config, probe, &listener, None);
                return AgyUiInspect {
                    configured: true,
                    pending_migration: true,
                    baseline: Some("pending".to_string()),
                    store: Some(store),
                    receipt,
                    listener_status,
                    repair: None,
                };
            }
            let (listener_status, receipt) =
                inspect_listener_and_receipt(dir, config, probe, &listener, None);
            AgyUiInspect {
                configured: false,
                pending_migration: false,
                baseline: Some("absent".to_string()),
                store: None,
                receipt,
                listener_status,
                repair: None,
            }
        }
        other => {
            let repair = classify_load_repair(&other);
            let (listener_status, receipt) =
                inspect_listener_and_receipt(dir, config, probe, &listener, None);
            AgyUiInspect {
                configured: false,
                pending_migration: false,
                baseline: None,
                store: None,
                receipt,
                listener_status,
                repair,
            }
        }
    }
}

#[cfg(feature = "ui")]
fn map_wait_outcome(
    outcome: &AgyWaitOutcome,
    revision: u64,
) -> (&'static str, Option<u64>, Option<String>) {
    match outcome {
        AgyWaitOutcome::Applied => ("applied", Some(revision), None),
        AgyWaitOutcome::NotRunning => ("not_running", None, None),
        AgyWaitOutcome::NotGatewayMode => ("not_gateway", None, None),
        AgyWaitOutcome::Superseded { revision } => ("superseded", Some(*revision), None),
        AgyWaitOutcome::Refused(reason) => ("refused", None, Some(reason.clone())),
        AgyWaitOutcome::Unconfirmed(reason) => ("unconfirmed", None, Some(reason.clone())),
        AgyWaitOutcome::TimedOut => ("timed_out", None, None),
    }
}

#[cfg(feature = "ui")]
fn map_store_error(error: anyhow::Error) -> AgyUiWriteError {
    let text = format!("{error:#}");
    if text.contains("already exists") {
        return AgyUiWriteError::InvalidInput("name_taken", "已有同名的 Antigravity 服务商".into());
    }
    if text.contains("provider name must be") {
        return AgyUiWriteError::InvalidInput(
            "name_invalid",
            "名称需为 1–64 个字符，不含控制字符，首尾不能有空格".into(),
        );
    }
    if text.contains("local secret") {
        return AgyUiWriteError::InvalidInput(
            "credential_is_local_secret",
            "这是本机代理密钥，不是上游服务商的 API Key".into(),
        );
    }
    if text.contains("placeholder") {
        return AgyUiWriteError::InvalidInput(
            "credential_invalid",
            "不能将 Antigravity 本地占位凭证作为上游 API Key".into(),
        );
    }
    if text.contains("API key") || text.contains("api_key") {
        return AgyUiWriteError::InvalidInput(
            "credential_invalid",
            "API Key 无效：必须是一行非空文本，首尾不能有空格，且不能超长".into(),
        );
    }
    if text.contains("cannot remove the active") {
        return AgyUiWriteError::ActiveProvider(
            "当前正在使用这个 Antigravity 服务商，不能删除；请先切换到其他服务商".into(),
        );
    }
    if text.contains("no Antigravity provider with id") {
        return AgyUiWriteError::NotFound("Antigravity 服务商不存在（可能已被删除）".into());
    }
    if text.contains("proxy") || text.contains("egress") || text.contains("own listen") {
        return AgyUiWriteError::InvalidInput(
            "egress_invalid",
            "出口代理无效：只支持 http:// 代理，且不能指向 AITP 自己".into(),
        );
    }
    if text.contains("URL")
        || text.contains("url")
        || text.contains("https")
        || text.contains("scheme")
        || text.contains("host")
        || text.contains("path")
    {
        return AgyUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：Antigravity 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #".into(),
        );
    }
    AgyUiWriteError::InvalidInput("invalid", "保存被拒绝：配置无效".into())
}

#[cfg(feature = "ui")]
impl WriteContext {
    /// Opens the Antigravity write context with strict canonical lock order
    /// (`agy-command.lock` -> `agy-mode.lock` -> `agy-gateway.lock` ->
    /// `agy-providers.lock`) and verifies `expected_baseline` BEFORE any lazy
    /// migration or mutation touches disk.
    fn open_checked(
        dir: PathBuf,
        expected_baseline: &str,
        require_existing_store: bool,
    ) -> std::result::Result<Self, AgyUiWriteError> {
        let cmd_lock = crate::agy_cli::lock_command(&dir)
            .map_err(|_| AgyUiWriteError::LockUnavailable("无法锁定 agy-command.lock".into()))?;
        let mode_lock = gw::lock_mode(&dir)
            .map_err(|_| AgyUiWriteError::LockUnavailable("无法锁定 agy-mode.lock".into()))?;
        let gw_lock = gw::lock_gateway(&dir)
            .map_err(|_| AgyUiWriteError::LockUnavailable("无法锁定 agy-gateway.lock".into()))?;
        let providers_lock = simple::lock(&SPEC, &dir)
            .map_err(|_| AgyUiWriteError::LockUnavailable("无法锁定 agy-providers.lock".into()))?;

        let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))
            .map_err(|_| AgyUiWriteError::Unknown)?;
        // Enforce loopback listen address when config.json exists before allowing
        // mutation or wait_applied probing.
        let listen = match config.as_ref() {
            Some(cfg) => match cfg.listen.parse::<SocketAddr>() {
                Ok(addr) if addr.ip().is_loopback() => Some(addr),
                _ => {
                    return Err(AgyUiWriteError::StoreRepair(AgyUiRepair {
                        code: "listen_invalid",
                        message: "config.json 里的代理监听地址无效（必须是本机回环地址）".into(),
                        command: Some(format!(
                            "{} {} --base-url <地址>",
                            BRAND.binary_name, SPEC.init_command
                        )),
                    }));
                }
            },
            None => None,
        };
        let listener = gw::read_listener_strict(&dir).map_err(|_| AgyUiWriteError::Unknown)?;
        let gw_store = gw::read_gateway_strict(&dir).map_err(|_| AgyUiWriteError::Unknown)?;
        let gateway_listener = match &listener {
            ListenerRead::V2(cfg) if cfg.mode == AgyMode::Gateway => Some(cfg.clone()),
            _ => None,
        };

        // Capture the ORIGINAL on-disk bytes BEFORE any migration or mutation so
        // rollback accurately restores the absent-file state if commit fails.
        let previous_store_bytes =
            read_store_snapshot(&dir, Repair::Inspect).map_err(|_| AgyUiWriteError::Unknown)?;

        // Check baseline BEFORE any lazy migration.
        let loaded = simple::load(&SPEC, &dir, listen, Repair::Inspect);
        let (current_baseline, existing_store) = match loaded {
            SimpleLoadResult::Ok(store, digest) => {
                (simple::baseline_of(store.revision, &digest), Some(store))
            }
            SimpleLoadResult::Missing => {
                let has_legacy =
                    extract_legacy_agy_route_from(&listener, gw_store.as_ref()).is_some();
                (
                    if has_legacy {
                        "pending".to_string()
                    } else {
                        "absent".to_string()
                    },
                    None,
                )
            }
            other => {
                let repair = classify_load_repair(&other).unwrap_or(AgyUiRepair {
                    code: "agy_store_corrupt",
                    message: format!("{} 无法读取", SPEC.store_file),
                    command: Some(format!("{} {}", BRAND.binary_name, SPEC.init_command)),
                });
                return Err(AgyUiWriteError::StoreRepair(repair));
            }
        };
        if current_baseline != expected_baseline {
            return Err(AgyUiWriteError::BaselineConflict);
        }

        // Synthesize any pending migration strictly IN MEMORY — never persist
        // before the requested mutation is validated and applied.
        let store = match existing_store {
            Some(store) => store,
            None => match extract_legacy_agy_route_from(&listener, gw_store.as_ref()) {
                Some((base_url, api_key)) => {
                    build_migrated_store(base_url, api_key, listen).map_err(map_store_error)?
                }
                None if !require_existing_store => SimpleProviderStore::new_empty(),
                None => {
                    return Err(AgyUiWriteError::NotFound(
                        "当前还没有保存任何 Antigravity 服务商".into(),
                    ));
                }
            },
        };

        Ok(Self {
            dir,
            config,
            gateway_listener,
            store,
            previous_store_bytes,
            providers_lock,
            gw_lock,
            mode_lock,
            _cmd_lock: cmd_lock,
        })
    }
}

#[cfg(feature = "ui")]
pub(crate) fn ui_add(
    dir: PathBuf,
    expected_baseline: &str,
    name: Option<String>,
    raw_base_url: &str,
    api_key: Secret,
    egress: EgressSetting,
    activate: bool,
) -> std::result::Result<AgyUiWriteResult, AgyUiWriteError> {
    let base_url = normalize_agy_base_url(raw_base_url).map_err(|_| {
        AgyUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：Antigravity 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #".into(),
        )
    })?;
    validate_agy_api_key(api_key.expose()).map_err(map_store_error)?;
    let mut ctx = WriteContext::open_checked(dir.clone(), expected_baseline, false)?;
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
    let CommitOutcome {
        digest,
        config,
        target_listener,
        ..
    } = ctx.commit().map_err(|error| {
        let text = format!("{error:#}");
        if text.contains("exceeds maximum size")
            || text.contains("proxy")
            || text.contains("egress")
            || text.contains("loop")
            || text.contains("base_url")
            || text.contains("API key")
        {
            map_store_error(error)
        } else {
            AgyUiWriteError::Unknown
        }
    })?;

    let (proxy, observed_revision, detail) = if is_active {
        if let Some(target_listener) = target_listener.as_ref() {
            let waited = wait_applied(
                &dir,
                config.as_ref(),
                Some(target_listener),
                revision,
                &active_id,
                &digest,
                WAIT_BUDGET,
            );
            map_wait_outcome(&waited, revision)
        } else {
            ("not_gateway", None, None)
        }
    } else {
        ("not_waited", None, None)
    };
    Ok(AgyUiWriteResult {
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
    dir: PathBuf,
    expected_baseline: &str,
    id: &str,
    name: Option<String>,
    raw_base_url: Option<String>,
    api_key: Option<Secret>,
    egress: Option<simple::SimpleEgressEdit>,
) -> std::result::Result<AgyUiWriteResult, AgyUiWriteError> {
    let base_url = raw_base_url
        .as_deref()
        .map(normalize_agy_base_url)
        .transpose()
        .map_err(|_| {
            AgyUiWriteError::InvalidInput(
                "base_url_invalid",
                "地址无效：Antigravity 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #".into(),
            )
        })?;
    if let Some(key) = &api_key {
        validate_agy_api_key(key.expose()).map_err(map_store_error)?;
    }
    let mut ctx = WriteContext::open_checked(dir.clone(), expected_baseline, true)?;
    let existing = ctx
        .store
        .find_by_id(id)
        .ok_or_else(|| {
            AgyUiWriteError::NotFound("Antigravity 服务商不存在（可能已被删除）".into())
        })?
        .clone();
    let resolved_egress = match egress {
        None => None,
        Some(simple::SimpleEgressEdit::Mode(mode)) => {
            let parsed = EgressSetting::parse(&mode).map_err(map_store_error)?;
            if parsed.mode == "proxy" {
                return Err(AgyUiWriteError::InvalidInput(
                    "egress_invalid",
                    "出口代理无效".into(),
                ));
            }
            (parsed != existing.egress).then_some(parsed)
        }
        Some(simple::SimpleEgressEdit::ProxyKeep) => {
            if existing.egress.mode != "proxy" || existing.egress.url.is_none() {
                return Err(AgyUiWriteError::InvalidInput(
                    "egress_keep_invalid",
                    "没有已保存的代理地址，请填写新地址".into(),
                ));
            }
            None
        }
        Some(simple::SimpleEgressEdit::ProxyReplace(url)) => {
            let parsed = EgressSetting::parse(url.expose()).map_err(map_store_error)?;
            if parsed.mode != "proxy" {
                return Err(AgyUiWriteError::InvalidInput(
                    "egress_invalid",
                    "出口代理地址无效：只支持 http:// 代理".into(),
                ));
            }
            (parsed != existing.egress).then_some(parsed)
        }
    };
    let patch_name = name.filter(|next| next != &existing.name);
    let patch_url = base_url.filter(|next| next != &existing.base_url);
    // Changing scheme, host, or port requires re-entering a new API key.
    if let Some(next_url) = patch_url.as_deref() {
        let same_origin = simple::url_origin(next_url).is_some()
            && simple::url_origin(next_url) == simple::url_origin(&existing.base_url);
        if !same_origin && api_key.is_none() {
            return Err(AgyUiWriteError::InvalidInput(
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
        return Ok(AgyUiWriteResult {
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
    let CommitOutcome {
        digest,
        config,
        target_listener,
        ..
    } = ctx.commit().map_err(|error| {
        let text = format!("{error:#}");
        if text.contains("exceeds maximum size")
            || text.contains("proxy")
            || text.contains("egress")
            || text.contains("loop")
            || text.contains("base_url")
            || text.contains("API key")
        {
            map_store_error(error)
        } else {
            AgyUiWriteError::Unknown
        }
    })?;

    let (proxy, observed_revision, detail) = if is_active {
        if let Some(target_listener) = target_listener.as_ref() {
            let waited = wait_applied(
                &dir,
                config.as_ref(),
                Some(target_listener),
                revision,
                &active_id,
                &digest,
                WAIT_BUDGET,
            );
            map_wait_outcome(&waited, revision)
        } else {
            ("not_gateway", None, None)
        }
    } else {
        ("not_waited", None, None)
    };
    Ok(AgyUiWriteResult {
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
    dir: PathBuf,
    expected_baseline: &str,
    id: &str,
) -> std::result::Result<AgyUiWriteResult, AgyUiWriteError> {
    let mut ctx = WriteContext::open_checked(dir.clone(), expected_baseline, true)?;
    if ctx.store.find_by_id(id).is_none() {
        return Err(AgyUiWriteError::NotFound(
            "Antigravity 服务商不存在（可能已被删除）".into(),
        ));
    }
    let already = ctx.store.active_id == id;
    let (disk, revision, active_id, digest, config, target_listener) = if already {
        let rev = ctx.store.revision;
        let active_id = ctx.store.active_id.clone();
        let digest = match ctx.previous_store_bytes.as_deref() {
            Some(bytes) => sha256_hex(bytes),
            None => {
                let bytes = ctx.store.to_checked_bytes(&SPEC).map_err(map_store_error)?;
                sha256_hex(&bytes)
            }
        };
        let config = ctx.config.clone();
        let target_listener = ctx.gateway_listener.clone();
        drop(ctx);
        (
            "already_selected",
            rev,
            active_id,
            digest,
            config,
            target_listener,
        )
    } else {
        let listen = ctx.listen();
        ctx.store
            .use_provider(&SPEC, id, listen)
            .map_err(map_store_error)?;
        let rev = ctx.store.revision;
        let active_id = ctx.store.active_id.clone();
        let CommitOutcome {
            digest,
            config,
            target_listener,
            ..
        } = ctx.commit().map_err(|_| AgyUiWriteError::Unknown)?;
        ("committed", rev, active_id, digest, config, target_listener)
    };

    let (proxy, observed_revision, detail) = if let Some(target_listener) = target_listener.as_ref()
    {
        let waited = wait_applied(
            &dir,
            config.as_ref(),
            Some(target_listener),
            revision,
            &active_id,
            &digest,
            WAIT_BUDGET,
        );
        map_wait_outcome(&waited, revision)
    } else {
        ("not_gateway", None, None)
    };
    Ok(AgyUiWriteResult {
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
    dir: PathBuf,
    expected_baseline: &str,
    id: &str,
) -> std::result::Result<AgyUiWriteResult, AgyUiWriteError> {
    let mut ctx = WriteContext::open_checked(dir, expected_baseline, true)?;
    let listen = ctx.listen();
    ctx.store
        .remove(&SPEC, id, listen)
        .map_err(map_store_error)?;
    let revision = ctx.store.revision;
    let active_id = ctx.store.active_id.clone();
    let _ = ctx.commit().map_err(|_| AgyUiWriteError::Unknown)?;
    Ok(AgyUiWriteResult {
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

    #[test]
    fn validates_agy_urls_keys_and_rejects_local_secrets_and_placeholders() {
        assert_eq!(
            normalize_agy_base_url("https://gw.example.test/").unwrap(),
            "https://gw.example.test"
        );
        assert_eq!(
            normalize_agy_base_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        for bad_url in [
            "http://gw.example.test",
            "https://gw.example.test/v1",
            "https://user:SECRET_PASS@gw.example.test",
            "https://gw.example.test?a=1",
            "https://gw.example.test#frag",
        ] {
            let err = normalize_agy_base_url(bad_url).unwrap_err().to_string();
            assert!(!err.contains("SECRET_PASS"), "{err}");
        }

        assert!(validate_agy_api_key("sk-agy-valid-1234").is_ok());
        for bad_key in [
            crate::local_secret::issue(),
            format!("saiai-local-{}", "A".repeat(43)),
            gw::new_gateway_refresh_placeholder(),
            gw::new_gateway_access_placeholder(),
            creds::new_placeholder(),
            " sk-padded ".to_string(),
        ] {
            let err = validate_agy_api_key(&bad_key).unwrap_err().to_string();
            assert!(!err.contains(&bad_key), "leaked secret: {err}");
        }
    }

    #[test]
    fn list_open_store_for_read_is_strictly_read_only_on_pending_migration() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        gw::commit_gateway_mode(root, "https://gw-legacy.example.test", "sk-agy-legacy-9999")
            .unwrap();

        let view = open_store_for_read(root).unwrap();
        assert!(view.digest.is_none(), "pending migration has no digest yet");
        assert_eq!(view.store.providers.len(), 1);
        assert_eq!(
            view.store.providers[0].base_url,
            "https://gw-legacy.example.test"
        );
        assert_eq!(view.store.providers[0].source, "migration");
        // Strictly read-only: neither agy-providers.json nor agy-providers.lock created!
        assert!(!SPEC.store_path(root).exists());
        assert!(!SPEC.lock_path(root).exists());
    }

    #[test]
    fn write_context_projects_in_place_preserving_placeholders_and_rolls_back_on_fault() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act1 = gw::commit_gateway_mode(root, "https://gw-a.example.test", "sk-agy-A1").unwrap();
        let orig_refresh = act1.placeholder_refresh.expose().to_string();
        let orig_access = act1.placeholder_access.expose().to_string();
        let orig_gw_before = gw::read_gateway_strict(root).unwrap().unwrap();
        let orig_retired = orig_gw_before.retired_placeholders.clone();

        // First WriteContext lazily migrates A1, then adds & activates B2.
        let mut ctx = WriteContext::open(root.to_path_buf(), false).unwrap();
        assert_eq!(ctx.store.providers.len(), 1);
        assert_eq!(ctx.store.providers[0].base_url, "https://gw-a.example.test");
        let id_b = ctx
            .store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Gateway B".to_string()),
                    base_url: "https://gw-b.example.test".to_string(),
                    api_key: Secret::new("sk-agy-B2"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        let CommitOutcome {
            projected,
            target_listener,
            ..
        } = ctx.commit().unwrap();
        let projected = projected.expect("expected in-place gateway projection");
        assert_eq!(projected.generation, 2);
        let target_listener = target_listener.expect("expected Gateway target_listener");
        assert_eq!(target_listener.generation, 2);
        assert_eq!(
            target_listener.config_digest.as_deref(),
            Some(projected.config_digest.as_str())
        );

        // Verify agy-gateway.json updated base_url/api_key/generation while
        // preserving placeholder_refresh, placeholder_access, retired, and mode!
        let gw_after = gw::read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(gw_after.last_generation, 2);
        assert!(gw_after.pending.is_none());
        assert!(gw_after.projection_previous.is_none());
        assert_eq!(gw_after.retired_placeholders, orig_retired);
        let active = gw_after.active.as_ref().unwrap();
        assert_eq!(active.generation, 2);
        assert_eq!(active.base_url, "https://gw-b.example.test");
        assert_eq!(active.api_key.expose(), "sk-agy-B2");
        assert_eq!(active.placeholder_refresh.expose(), orig_refresh);
        assert_eq!(active.placeholder_access.expose(), orig_access);
        assert_eq!(active.config_digest(), projected.config_digest);

        // Verify agy-listener.json matches resolve_activation cleanly!
        match gw::resolve_activation(root) {
            gw::ResolvedActivation::Gateway {
                creds,
                config_digest,
                is_recovered_pending,
            } => {
                assert!(!is_recovered_pending);
                assert_eq!(creds.generation, 2);
                assert_eq!(creds.base_url, "https://gw-b.example.test");
                assert_eq!(creds.placeholder_refresh.expose(), orig_refresh);
                assert_eq!(creds.placeholder_access.expose(), orig_access);
                assert_eq!(config_digest, projected.config_digest);
            }
            other => panic!("expected Gateway activation, got {other:?}"),
        }

        // Inject agy-listener.json write fault -> BOTH agy-gateway.json AND
        // agy-providers.json must roll back to generation 2 / Gateway B!
        let listener_path = root.join(creds::ENABLED_FILE);
        gw::set_write_fault(&listener_path, Some(gw::WriteFault::BeforeRename));
        let mut ctx2 = WriteContext::open(root.to_path_buf(), true).unwrap();
        let id_a = ctx2.store.providers[0].id.clone();
        ctx2.store.use_provider(&SPEC, &id_a, None).unwrap();
        let err = ctx2
            .commit()
            .err()
            .expect("expected agy-listener.json write fault");
        gw::set_write_fault(&listener_path, None);
        assert!(err.to_string().contains("not written"), "{err:#}");

        // Both files rolled back cleanly!
        let gw_rolled_back = gw::read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(gw_rolled_back.last_generation, 2);
        assert_eq!(
            gw_rolled_back.active.as_ref().unwrap().base_url,
            "https://gw-b.example.test"
        );
        let SimpleLoadResult::Ok(store_rolled_back, _) =
            simple::load(&SPEC, root, None, Repair::Inspect)
        else {
            panic!("expected valid store after rollback");
        };
        assert_eq!(store_rolled_back.active_id, id_b);
    }

    #[test]
    fn init_agy_session_rejects_future_schema_oversized_before_mutation_and_handles_multi_account()
    {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Future schema fails cleanly before any agy-gateway.json is written.
        private_file::write(
            &SPEC.store_path(root),
            br#"{"schema_version":99,"revision":1,"active_id":"","providers":[]}"#,
        )
        .unwrap();
        let err = InitAgySession::prepare(root, "https://gw.example.test", "sk-agy-1", None)
            .err()
            .expect("must reject future schema");
        assert!(err.to_string().contains("schema_version 99"), "{err:#}");

        // Oversized store fails cleanly as Oversized (not quarantined as Corrupt).
        private_file::write(&SPEC.store_path(root), &vec![b' '; MAX_STORE_BYTES + 16]).unwrap();
        let err = InitAgySession::prepare(root, "https://gw.example.test", "sk-agy-1", None)
            .err()
            .expect("must reject oversized store");
        assert!(err.to_string().contains("exceeds maximum size"), "{err:#}");
        fs::remove_file(SPEC.store_path(root)).unwrap();

        // Clean first init creates provider A1.
        let s1 = InitAgySession::prepare(root, "https://shared.example.test/", "sk-agy-A1", None)
            .unwrap();
        let st1 = s1.commit(None).unwrap();
        assert_eq!(st1.providers.len(), 1);
        assert_eq!(st1.providers[0].base_url, "https://shared.example.test");
        let id_a1 = st1.active_id.clone();

        // Add second account A2 on the same URL.
        let mut st_two = st1;
        let id_a2 = st_two
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Account 2".to_string()),
                    base_url: "https://shared.example.test".to_string(),
                    api_key: Secret::new("sk-agy-A2"),
                    egress: EgressSetting::inherit(),
                    source: "manual".to_string(),
                },
                false,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &st_two, None).unwrap();

        // Re-running init-antigravity with A2's key selects A2 without overwriting A1!
        let s2 = InitAgySession::prepare(root, "https://shared.example.test", "sk-agy-A2", None)
            .unwrap();
        let st_after = s2.commit(None).unwrap();
        assert_eq!(st_after.active_id, id_a2);
        assert_eq!(st_after.providers.len(), 2);
        assert_eq!(
            st_after.find_by_id(&id_a1).unwrap().api_key.expose(),
            "sk-agy-A1"
        );
    }

    #[test]
    fn runtime_loads_egress_despite_receipt_lock_contention_and_never_falls_back_on_missing() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Commit Gateway mode matching the provider's (base_url, api_key).
        let _act =
            gw::commit_gateway_mode(root, "https://custom.example.test", "sk-custom-egress-1")
                .unwrap();
        let startup_creds = gw::read_gateway_strict(root)
            .unwrap()
            .unwrap()
            .active
            .unwrap();
        let startup_digest = startup_creds.config_digest();

        let mut store = SimpleProviderStore::new_empty();
        let id_custom = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Custom Egress".to_string()),
                    base_url: "https://custom.example.test".to_string(),
                    api_key: Secret::new("sk-custom-egress-1"),
                    egress: EgressSetting::parse("http://127.0.0.1:7899").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();

        // Hold agy-providers.applied.lock exclusively from another handle!
        let external_lock = simple::try_lock_applied(&SPEC, root)
            .unwrap()
            .expect("acquired external lock");

        let runtime = AgyRouteRuntime::for_gateway(
            root.to_path_buf(),
            None,
            startup_creds.clone(),
            startup_digest.clone(),
        );
        runtime.bound("127.0.0.1:41234");

        // Route AND custom egress MUST be active immediately despite receipt lock contention!
        match runtime.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_custom);
                assert_eq!(active.base_url, "https://custom.example.test");
                assert_eq!(active.api_key.as_str(), "sk-custom-egress-1");
                assert!(matches!(active.egress, EgressChoice::Proxy(_)));
                assert_eq!(active.config_digest, startup_digest);
            }
            other => panic!("expected Active route despite receipt lock, got {other:?}"),
        }
        assert!(simple::read_receipt(&SPEC, root).unwrap().is_none());

        // Release external lock -> next poll writes the receipt!
        drop(external_lock);
        runtime.poll_once();
        let receipt = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(receipt.applied_active.as_deref(), Some(id_custom.as_str()));
        assert_eq!(receipt.applied_revision, 1);
        assert_eq!(receipt.listen.as_deref(), Some("127.0.0.1:41234"));
        assert!(receipt.error.is_none());

        // Delete agy-providers.json after activation -> MUST retain last valid
        // route (never fall back to startup_creds!) and record error in receipt.
        fs::remove_file(SPEC.store_path(root)).unwrap();
        runtime.poll_once();
        match runtime.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_custom);
                assert_eq!(active.base_url, "https://custom.example.test");
            }
            other => panic!("must retain last active route on missing store, got {other:?}"),
        }
        let receipt_err = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert!(
            receipt_err
                .error
                .as_deref()
                .is_some_and(|e| e.contains("missing after activation")),
            "{receipt_err:?}"
        );

        // Corrupt store BEFORE first activation -> fail-closed Broken!
        let dir2 = tempfile::tempdir().unwrap();
        private_file::write(&SPEC.store_path(dir2.path()), b"{not-json").unwrap();
        let rt2 = AgyRouteRuntime::for_gateway(
            dir2.path().to_path_buf(),
            None,
            startup_creds,
            startup_digest,
        );
        rt2.bound("127.0.0.1:41235");
        assert!(matches!(rt2.snapshot(), AgyResolvedRoute::Broken(_)));
        let broken_receipt = simple::read_receipt(&SPEC, dir2.path()).unwrap().unwrap();
        assert_eq!(broken_receipt.status, "broken");
        assert!(broken_receipt.error.is_some());
    }

    /// Regression test for P1 #2 & P1 #4:
    /// - At startup, if `agy-providers.json` holds stale credentials that do NOT
    ///   match committed `agy-gateway.json`/`agy-listener.json`, the runtime
    ///   MUST NOT silently activate those stale credentials (keeps Fallback).
    /// - After activation, an uncommitted credential change in `agy-providers.json`
    ///   retains the previous valid route and writes `"pending"`, NEVER `"active"`.
    /// - An egress-only change on the SAME committed `(base_url, api_key)` IS
    ///   hot-reloaded immediately!
    #[test]
    fn runtime_blocks_uncommitted_credentials_allows_egress_only_and_guards_startup_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        gw::commit_gateway_mode(root, "https://committed-a.example.test", "sk-agy-A1").unwrap();
        let creds_a = gw::read_gateway_strict(root)
            .unwrap()
            .unwrap()
            .active
            .unwrap();
        let digest_a = creds_a.config_digest();

        // P1 #4: stale agy-providers.json at startup pointing at old URL/key.
        let mut stale_store = SimpleProviderStore::new_empty();
        stale_store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Stale Old".to_string()),
                    base_url: "https://stale-old.example.test".to_string(),
                    api_key: Secret::new("sk-agy-STALE"),
                    egress: EgressSetting::inherit(),
                    source: "init".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &stale_store, None).unwrap();

        let rt = AgyRouteRuntime::for_gateway(
            root.to_path_buf(),
            None,
            creds_a.clone(),
            digest_a.clone(),
        );
        rt.bound("127.0.0.1:41240");
        assert!(
            matches!(rt.snapshot(), AgyResolvedRoute::Fallback),
            "startup mismatch must keep Fallback (authoritative agy-gateway.json), never stale provider"
        );
        let mismatch_receipt = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(mismatch_receipt.status, "mismatch");
        assert!(mismatch_receipt.error.is_some());

        // Now save a provider matching committed A -> activates cleanly.
        let mut store = SimpleProviderStore::new_empty();
        let id_a = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Committed A".to_string()),
                    base_url: "https://committed-a.example.test".to_string(),
                    api_key: Secret::new("sk-agy-A1"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "init".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();
        rt.poll_once();
        match rt.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_a);
                assert!(matches!(active.egress, EgressChoice::Direct));
            }
            other => panic!("expected Active, got {other:?}"),
        }

        // Egress-only change on SAME committed (base_url, api_key) -> hot-reloads immediately!
        store
            .edit(
                &SPEC,
                &id_a,
                SimpleProviderPatch {
                    name: None,
                    base_url: None,
                    api_key: None,
                    egress: Some(EgressSetting::parse("http://127.0.0.1:7891").unwrap()),
                },
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();
        rt.poll_once();
        match rt.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_a);
                assert!(matches!(active.egress, EgressChoice::Proxy(_)));
                assert_eq!(active.revision, 2);
            }
            other => panic!("egress-only edit must hot-reload immediately, got {other:?}"),
        }

        // P1 #2: write uncommitted Provider B to agy-providers.json WITHOUT
        // committing agy-gateway.json / agy-listener.json -> MUST retain Provider A
        // and write "pending", NEVER swap to B or write "active"!
        store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Uncommitted B".to_string()),
                    base_url: "https://uncommitted-b.example.test".to_string(),
                    api_key: Secret::new("sk-agy-B2"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();
        rt.poll_once();
        match rt.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_a);
                assert_eq!(active.base_url, "https://committed-a.example.test");
                assert_eq!(active.api_key.as_str(), "sk-agy-A1");
            }
            other => panic!("uncommitted switch must retain previous route, got {other:?}"),
        }
        let pending_receipt = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(pending_receipt.status, "pending");
        assert_eq!(
            pending_receipt.applied_active.as_deref(),
            Some(id_a.as_str())
        );
    }

    /// Regression test for P1 #5:
    /// `"active"` receipt MUST NOT be written while `agy-endpoint.json` cannot
    /// be synchronized (e.g. lost ownership), and IS written once ownership
    /// matches and `agy-endpoint.json` is refreshed.
    #[test]
    fn runtime_defers_active_receipt_until_endpoint_sync_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act =
            gw::commit_gateway_mode(root, "https://gw-sync.example.test", "sk-agy-S1").unwrap();
        let creds = gw::read_gateway_strict(root)
            .unwrap()
            .unwrap()
            .active
            .unwrap();
        let digest = creds.config_digest();

        let mut store = SimpleProviderStore::new_empty();
        let id = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Sync A".to_string()),
                    base_url: "https://gw-sync.example.test".to_string(),
                    api_key: Secret::new("sk-agy-S1"),
                    egress: EgressSetting::inherit(),
                    source: "init".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();

        // Publish endpoint with a DIFFERENT owner_id than runtime claims ->
        // sync must fail and receipt must be "pending" with error, NEVER "active"!
        let desired = gw::DesiredEndpoint {
            mode: AgyMode::Gateway,
            generation: act.generation,
            config_digest: Some(act.config_digest.clone()),
        };
        let real_owner = match gw::publish_endpoint_owned(
            root,
            "127.0.0.1:41245".parse().unwrap(),
            "127.0.0.1:19908",
            &desired,
            None,
        ) {
            gw::PublishOutcome::Published { owner_id } => owner_id,
            other => panic!("expected Published, got {other:?}"),
        };

        let rt = AgyRouteRuntime::for_gateway(root.to_path_buf(), None, creds, digest);
        rt.set_endpoint_owner("wrong-owner".to_string(), None);
        rt.bound("127.0.0.1:41245");

        let r_pending = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(r_pending.status, "pending");
        assert!(r_pending.error.is_some());

        // Now attach the real owner_id -> next poll syncs and writes "active"!
        rt.set_endpoint_owner(real_owner, None);
        rt.poll_once();
        let r_active = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(r_active.status, "active");
        assert_eq!(r_active.applied_active.as_deref(), Some(id.as_str()));
        assert!(r_active.error.is_none());
    }

    /// Regression test for P2 #9:
    /// Hand-edited invalid Antigravity key (e.g. local_secret or placeholder)
    /// MUST route through `handle_load_error()` instead of activating or
    /// writing an `"active"` receipt without error.
    #[test]
    fn invalid_agy_api_key_in_store_routes_through_handle_load_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        gw::commit_gateway_mode(root, "https://gw-key.example.test", "sk-agy-VALID").unwrap();
        let creds = gw::read_gateway_strict(root)
            .unwrap()
            .unwrap()
            .active
            .unwrap();
        let digest = creds.config_digest();

        // Start with valid active provider.
        let mut store = SimpleProviderStore::new_empty();
        let id_ok = store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Valid".to_string()),
                    base_url: "https://gw-key.example.test".to_string(),
                    api_key: Secret::new("sk-agy-VALID"),
                    egress: EgressSetting::inherit(),
                    source: "init".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        simple::save(&SPEC, root, &store, None).unwrap();

        let rt =
            AgyRouteRuntime::for_gateway(root.to_path_buf(), None, creds.clone(), digest.clone());
        rt.bound("127.0.0.1:41246");
        assert!(matches!(rt.snapshot(), AgyResolvedRoute::Active(_)));

        // Hand-edit agy-providers.json to replace api_key with a local_secret!
        let mut bad_store = store.clone();
        bad_store.revision = 2;
        bad_store.providers[0].api_key = Secret::new(crate::local_secret::issue());
        let bad_bytes = bad_store.to_bytes().unwrap();
        let bad_digest = sha256_hex(&bad_bytes);
        private_file::write(&SPEC.store_path(root), &bad_bytes).unwrap();
        rt.poll_once();

        // Must retain previous valid route AND write error + attempted_revision/digest!
        match rt.snapshot() {
            AgyResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id_ok);
                assert_eq!(active.api_key.as_str(), "sk-agy-VALID");
            }
            other => panic!("must retain last valid route, got {other:?}"),
        }
        let receipt = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(receipt.attempted_revision, Some(2));
        assert_eq!(
            receipt.attempted_digest.as_deref(),
            Some(bad_digest.as_str())
        );
        assert!(receipt.error.is_some());

        // Before first activation: must fail closed with Broken!
        let dir2 = tempfile::tempdir().unwrap();
        private_file::write(&SPEC.store_path(dir2.path()), &bad_bytes).unwrap();
        let rt2 = AgyRouteRuntime::for_gateway(dir2.path().to_path_buf(), None, creds, digest);
        rt2.bound("127.0.0.1:41247");
        assert!(matches!(rt2.snapshot(), AgyResolvedRoute::Broken(_)));
        let r2 = simple::read_receipt(&SPEC, dir2.path()).unwrap().unwrap();
        assert_eq!(r2.status, "broken");
        assert_eq!(r2.attempted_revision, Some(2));
        assert!(r2.error.is_some());
    }

    #[test]
    fn evaluate_receipt_prioritizes_error_and_fails_closed_on_missing_or_mismatched_run_id() {
        let receipt = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: Some("run-1".to_string()),
            applied_active: Some("ag_000000000001".to_string()),
            applied_revision: 1,
            store_sha256: Some("old-digest".to_string()),
            attempted_revision: Some(2),
            attempted_digest: Some("bad-digest".to_string()),
            pid: 42,
            listen: Some("127.0.0.1:41234".to_string()),
            status: "active".to_string(),
            error: Some("agy-providers.json is corrupt".to_string()),
            updated_at: "2026-12-30T00:00:00.000Z".to_string(),
        };
        assert_eq!(
            evaluate_receipt(
                &receipt,
                "127.0.0.1:41234",
                Some("run-1"),
                2,
                "ag_000000000002",
                "bad-digest"
            ),
            Some(AgyWaitOutcome::Refused(
                "agy-providers.json is corrupt".to_string()
            ))
        );
        // Wrong run_id is rejected.
        assert_eq!(
            evaluate_receipt(
                &receipt,
                "127.0.0.1:41234",
                Some("run-other"),
                2,
                "ag_000000000002",
                "bad-digest"
            ),
            None
        );
        // P2 #8: missing receipt.run_id MUST be rejected when expected_run_id is Some!
        let no_run_id = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: None,
            applied_active: Some("ag_000000000002".to_string()),
            applied_revision: 2,
            store_sha256: Some("good-digest".to_string()),
            attempted_revision: Some(2),
            attempted_digest: Some("good-digest".to_string()),
            pid: 42,
            listen: Some("127.0.0.1:41234".to_string()),
            status: "active".to_string(),
            error: None,
            updated_at: "2026-12-30T00:00:00.000Z".to_string(),
        };
        assert_eq!(
            evaluate_receipt(
                &no_run_id,
                "127.0.0.1:41234",
                Some("run-1"),
                2,
                "ag_000000000002",
                "good-digest"
            ),
            None
        );
    }

    #[test]
    fn cli_parser_and_debug_redact_secrets_and_reject_swallowed_flags() {
        let parsed = parse(&[
            "add".into(),
            "--base-url".into(),
            "https://gw.example.test".into(),
            "--api-key".into(),
            "sk-SUPER-SECRET-AGY-KEY".into(),
            "--egress".into(),
            "http://proxyuser:PROXY_PASS_777@127.0.0.1:8080".into(),
            "--name".into(),
            "Main".into(),
            "--use".into(),
        ])
        .unwrap();
        let debug = format!("{parsed:?}");
        assert!(!debug.contains("sk-SUPER-SECRET-AGY-KEY"), "{debug}");
        assert!(!debug.contains("PROXY_PASS_777"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");

        // `--name` must NOT swallow `--api-key` as its value!
        let err = parse(&[
            "add".into(),
            "--base-url".into(),
            "https://gw.example.test".into(),
            "--name".into(),
            "--api-key".into(),
            "sk-LEAK-CHECK-1".into(),
        ])
        .unwrap_err()
        .to_string();
        assert!(err.contains("Missing value for --name"), "{err}");
        assert!(!err.contains("sk-LEAK-CHECK-1"), "{err}");

        // P2 #11: `--api-key` must NOT swallow known option flags as literal keys!
        for bad_args in [
            vec![
                "add",
                "--base-url",
                "https://gw.example.test",
                "--api-key",
                "--api-key-stdin",
            ],
            vec!["edit", "Main", "--api-key", "--api-key-stdin"],
            vec!["edit", "Main", "--api-key", "--egress", "direct"],
            vec![
                "add",
                "--base-url",
                "https://gw.example.test",
                "--api-key",
                "--use",
            ],
        ] {
            let owned: Vec<String> = bad_args.into_iter().map(String::from).collect();
            let err = parse(&owned).unwrap_err().to_string();
            assert!(
                err.contains("Missing value for --api-key"),
                "expected missing-value error for {owned:?}, got: {err}"
            );
        }

        // Inline `--api-key=<value>` allows intentionally flag-like credentials and redacts in Debug.
        let inline = parse(&[
            "add".into(),
            "--base-url".into(),
            "https://gw.example.test".into(),
            "--api-key=--literal-flag-secret".into(),
        ])
        .unwrap();
        let inline_dbg = format!("{inline:?}");
        assert!(
            !inline_dbg.contains("--literal-flag-secret"),
            "{inline_dbg}"
        );
        assert!(inline_dbg.contains("[redacted]"), "{inline_dbg}");

        // Stray positional secret must NEVER be echoed in error!
        let err = parse(&[
            "add".into(),
            "--base-url".into(),
            "https://gw.example.test".into(),
            "--api-key".into(),
            "sk-ok".into(),
            "sk-STRAY-SECRET-2".into(),
        ])
        .unwrap_err()
        .to_string();
        assert!(!err.contains("sk-STRAY-SECRET-2"), "{err}");

        // Unknown `--flag=SECRET` must not echo the value after `=`.
        let err = parse(&[
            "edit".into(),
            "Main".into(),
            "--bogus=SECRET_VALUE_3".into(),
        ])
        .unwrap_err()
        .to_string();
        assert!(!err.contains("SECRET_VALUE_3"), "{err}");
        assert!(err.contains("--bogus"), "{err}");
    }

    #[test]
    fn is_store_file_is_wired_into_provider_store_cleanup() {
        let infix = BRAND.config.temp_file_infix;
        for owned in [
            "agy-providers.json",
            "agy-providers.lock",
            "agy-providers.applied.json",
            "agy-providers.applied.lock",
            "agy-providers.json.bak-20261230",
            "agy-providers.json.corrupt-20261230",
            &format!(".agy-providers.json.{infix}-42-deadbeef"),
        ] {
            assert!(
                crate::provider_store::is_store_file(owned),
                "provider_store::is_store_file must recognize {owned}"
            );
        }
        assert!(!crate::provider_store::is_store_file(
            "agy-providers.json.user"
        ));
    }
}
