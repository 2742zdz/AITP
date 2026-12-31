//! Grok multi-provider store, runtime hot-reload, and `grok-provider` CLI.
//!
//! Strictly gated behind `product_policy::policy().cli == Cli::Multi` (AITP)
//! and scoped exclusively to the default environment directory (`env.grok_root()`
//! / default program root). In `Cli::Single` distributions, nothing
//! in this module runs and none of `grok-providers.*` is created, read, or
//! deleted.
//!
//! Lock order (never violated; matches `grok_gateway.rs`):
//! - CLI / UI writes (`grok-provider add/edit/use/rm`):
//!   `grok-command.lock` -> `grok-gateway.lock` -> `grok-providers.lock`;
//!   release `grok-providers.lock` and `grok-gateway.lock` BEFORE locking
//!   `grok-endpoint.lock` to commit `grok-listener.json`.
//! - Runtime startup lazy migration (`GrokRouteRuntime::bound`, BEFORE
//!   acquiring `grok-providers.applied.lock`):
//!   `grok-gateway.lock` -> `grok-providers.lock`.
//! - Runtime steady-state (proxy generation):
//!   `grok-providers.applied.lock` (non-blocking per-generation receipt-writer
//!   lease; never taken by CLI, never held while acquiring `grok-command.lock`,
//!   `grok-gateway.lock`, or `grok-providers.lock`) -> `DesktopGuard` (Single
//!   only) -> `grok-endpoint.lock`. `GrokLedger` mutex is always dropped
//!   BEFORE acquiring `DesktopGuard` / `grok-endpoint.lock`.
//! - Runtime retirement:
//!   drops `grok-providers.applied.lock` BEFORE `desktop_barrier()`
//!   (`DesktopGuard`).

use crate::agy_credentials::{self as creds, Persist};
use crate::app_config::{AppConfig, read_app_config_at_if_present};
use crate::brand::BRAND;
use crate::grok_gateway::{
    self as gw, GrokGatewayCredentials, GrokGatewayStoreFile, GrokListenerConfig, GrokListenerRead,
    GrokMode, ProjectedGrokGateway,
};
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

/// Static store coordinates for Grok providers in the default root.
pub(crate) const SPEC: SimpleProviderStoreSpec = SimpleProviderStoreSpec {
    store_file: "grok-providers.json",
    lock_file: "grok-providers.lock",
    applied_file: "grok-providers.applied.json",
    applied_lock_file: "grok-providers.applied.lock",
    id_prefix: "gk_",
    // Trailing space prevents LLVM from packing bare "Grok" immediately before
    // "test" in non-NUL-terminated __TEXT,__const (which would form "Groktest").
    product_name: "Grok ",
    init_command: "init-grok",
    cli_command: "grok-provider",
};

/// Fast-path watcher interval for `grok-providers.json`.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(250);
/// Full re-read interval even if metadata stamp appears unchanged.
pub(crate) const FORCED_RECHECK: Duration = Duration::from_secs(5);
/// Default budget when CLI waits for a running grok listener to apply a switch.
pub(crate) const WAIT_BUDGET: Duration = Duration::from_secs(5);
const WAIT_POLL_EVERY: Duration = Duration::from_millis(100);
const TCP_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

const GROK_PROVIDER_USAGE_TAIL: &str = "\
Grok providers (hot-switch without restarting proxy or grok):
  {bin} grok-provider list [--json]                                # list saved Grok providers (keys are masked)
  {bin} grok-provider add --base-url <url> (--api-key <key> | --api-key-stdin)
                          [--name <name>] [--egress inherit|system|direct|http://host:port] [--use]
  {bin} grok-provider edit <id|name> [--name <name>] [--base-url <url>]
                           [--api-key <key> | --api-key-stdin]
                           [--egress inherit|system|direct|http://host:port]
  {bin} grok-provider use <id|name>                                # hot-switch Grok to a saved provider
  {bin} grok-provider rm <id|name>                                 # remove a non-active Grok provider";

pub(crate) fn usage_tail() -> String {
    GROK_PROVIDER_USAGE_TAIL.replace("{bin}", BRAND.binary_name)
}

/// Whether `name` is owned by the Grok multi-provider store.
pub(crate) fn is_store_file(name: &str) -> bool {
    SPEC.is_store_file(name)
}

/// Validates and normalizes a Grok Gateway base URL: requires `https://` or
/// loopback-only `http://`, with no userinfo, path, query, or fragment.
pub(crate) fn normalize_grok_base_url(raw: &str) -> Result<String> {
    gw::validate_grok_base_url(raw)
}

/// Validates a Grok provider API key without ever echoing the value.
/// Refuses empty/whitespace-padded keys, control characters, oversized keys,
/// any `local_secret::issuer(...)`, and any brand's Grok/Antigravity
/// placeholder.
pub(crate) fn validate_grok_api_key(raw: &str) -> Result<()> {
    simple::validate_provider_api_key(raw)?;
    let validated = gw::validate_grok_api_key(raw)?;
    if validated != raw {
        bail!("The API key must not have leading or trailing whitespace");
    }
    Ok(())
}

/// Validates all Grok-specific store invariants on top of
/// `SimpleProviderStore::validate`.
pub(crate) fn validate_grok_store(
    store: &SimpleProviderStore,
    listen: Option<SocketAddr>,
    reject_local_secret: bool,
) -> Result<()> {
    store.validate(&SPEC, listen, reject_local_secret)?;
    for (index, provider) in store.providers.iter().enumerate() {
        let label = format!("providers[{index}]");
        if gw::validate_grok_base_url(&provider.base_url)
            .ok()
            .as_deref()
            != Some(provider.base_url.as_str())
        {
            bail!("{label}: invalid Grok Gateway base_url");
        }
        if reject_local_secret {
            validate_grok_api_key(provider.api_key.expose()).with_context(|| label.clone())?;
        }
    }
    Ok(())
}

/// Extracts the active Grok Gateway `(base_url, api_key)` from
/// `grok-listener.json` + `grok-gateway.json` for lazy migration.
///
/// Only migrates when `listener` is `GrokMode::Gateway` AND `gw` holds a
/// matching `active`, recovered `pending`, or recovered `projection_previous`
/// credential with a valid URL and API key. Never migrates Disabled mode or
/// invalid/retired credentials.
pub(crate) fn extract_legacy_grok_route_from(
    listener: &GrokListenerRead,
    gw_store: Option<&GrokGatewayStoreFile>,
) -> Option<(String, String)> {
    let GrokListenerRead::Config(cfg) = listener else {
        return None;
    };
    if cfg.mode != GrokMode::Gateway {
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
    let base_url = normalize_grok_base_url(&creds.base_url).ok()?;
    validate_grok_api_key(creds.api_key.expose()).ok()?;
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
    validate_grok_store(&store, listen, true)?;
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

/// Captures an exact bounded private snapshot of `grok-providers.json`,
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

/// Writes `new_bytes` to `<dir>/grok-providers.json` and verifies on-disk
/// bytes after any write error.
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

/// Restores `<dir>/grok-providers.json` to `previous_bytes` (or removes it
/// when `None`) and verifies the restored state on disk.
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

/// Lazily imports an active Gateway route from `grok-gateway.json` into
/// `grok-providers.json` if the store file does not yet exist.
///
/// Caller MUST hold `grok-gateway.lock` -> `grok-providers.lock` (in that exact
/// order) and have read `listener` and `gw_store` AFTER acquiring the locks.
pub(crate) fn ensure_migrated_locked(
    dir: &Path,
    listener: &GrokListenerRead,
    gw_store: Option<&GrokGatewayStoreFile>,
    listen: Option<SocketAddr>,
) -> Result<Option<(SimpleProviderStore, String)>> {
    match simple::load(&SPEC, dir, listen, Repair::Fix) {
        SimpleLoadResult::Ok(store, digest) => Ok(Some((store, digest))),
        SimpleLoadResult::Missing => {
            let Some((base_url, api_key)) = extract_legacy_grok_route_from(listener, gw_store)
            else {
                return Ok(None);
            };
            let store = build_migrated_store(base_url, api_key, listen)?;
            let digest = simple::save(&SPEC, dir, &store, listen)?;
            Ok(Some((store, digest)))
        }
        other => bail!(
            "{}",
            load_error_message(&other).unwrap_or_else(|| "failed to load Grok store".to_string())
        ),
    }
}

// ------------------------------------------------------------------ init-grok session

/// Pre-validated `init-grok` session (for `Cli::Multi` only).
///
/// Called while `init_grok` holds `grok-command.lock`. Pre-validates
/// `grok-providers.json` BEFORE `grok-gateway.json` or `~/.grok/auth.json` are
/// touched (rejecting `FutureSchema` / `Unreadable` / `Oversized` upfront),
/// and commits `grok-providers.json` immediately after Gateway credentials
/// commit and BEFORE `auth.json` is written.
///
/// Lock safety: `prepare` acquires and releases `grok-providers.lock` BEFORE
/// `commit_gateway_mode` acquires `grok-gateway.lock`, so the lock order is
/// never inverted.
pub(crate) struct InitGrokSession {
    dir: PathBuf,
    next_store: SimpleProviderStore,
    quarantine_corrupt: Option<String>,
}

impl InitGrokSession {
    pub(crate) fn prepare(
        dir: &Path,
        base_url: &str,
        api_key: &str,
        listen: Option<SocketAddr>,
    ) -> Result<Self> {
        let canonical_url = normalize_grok_base_url(base_url)?;
        validate_grok_api_key(api_key)?;

        let _providers_lock = simple::lock(&SPEC, dir)?;
        let listener = gw::read_listener_inspect(dir).unwrap_or(GrokListenerRead::Missing);
        let existing_gw = gw::read_gateway_inspect(dir).ok().flatten();

        let rebuild_from_legacy = || -> Result<SimpleProviderStore> {
            match extract_legacy_grok_route_from(&listener, existing_gw.as_ref()) {
                Some((old_url, old_key)) => build_migrated_store(old_url, old_key, listen),
                None => Ok(SimpleProviderStore::new_empty()),
            }
        };
        let mut quarantine_corrupt = None;
        let mut next_store = match simple::load(&SPEC, dir, listen, Repair::Fix) {
            SimpleLoadResult::Ok(store, _) => match validate_grok_store(&store, listen, true) {
                Ok(()) => store,
                Err(error) => {
                    quarantine_corrupt = Some(format!("{error:#}"));
                    rebuild_from_legacy()?
                }
            },
            SimpleLoadResult::Missing => rebuild_from_legacy()?,
            SimpleLoadResult::Corrupt(reason) => {
                quarantine_corrupt = Some(reason);
                rebuild_from_legacy()?
            }
            // FutureSchema, Unreadable, Oversized: fail cleanly BEFORE writing grok-gateway.json!
            other => bail!(
                "{}",
                load_error_message(&other)
                    .unwrap_or_else(|| "failed to load Grok store".to_string())
            ),
        };

        next_store.upsert_for_init(&SPEC, &canonical_url, api_key, listen)?;
        validate_grok_store(&next_store, listen, true)?;
        let _ = next_store.to_checked_bytes(&SPEC)?;

        Ok(Self {
            dir: dir.to_path_buf(),
            next_store,
            quarantine_corrupt,
        })
    }

    pub(crate) fn commit(self, final_listen: Option<SocketAddr>) -> Result<SimpleProviderStore> {
        let _providers_lock = simple::lock(&SPEC, &self.dir)?;
        validate_grok_store(&self.next_store, final_listen, true)?;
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

/// Active Grok Gateway route resolved from `grok-providers.json` after
/// verifying consistency with committed `grok-listener.json` +
/// `grok-gateway.json` and the running listener's immutable placeholders.
pub(crate) struct GrokActiveRoute {
    pub(crate) provider_id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) api_key: Zeroizing<String>,
    pub(crate) egress: EgressChoice,
    pub(crate) revision: u64,
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
}

impl std::fmt::Debug for GrokActiveRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrokActiveRoute")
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

/// Snapshot of the Grok Gateway route held by [`GrokRouteRuntime`].
#[derive(Clone, Debug)]
pub(crate) enum GrokResolvedRoute {
    Active(Arc<GrokActiveRoute>),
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

enum CommittedGrokGateway {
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
struct GrokLedger {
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

/// Hot-reloadable Grok Gateway route runtime backed by `grok-providers.json`.
pub(crate) struct GrokRouteRuntime {
    route: RwLock<GrokResolvedRoute>,
    dir: PathBuf,
    listen: Option<SocketAddr>,
    startup_creds: GrokGatewayCredentials,
    startup_digest: String,
    ledger: Mutex<GrokLedger>,
    retirement: OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
}

impl GrokRouteRuntime {
    pub(crate) fn for_gateway(
        dir: PathBuf,
        listen: Option<SocketAddr>,
        startup_creds: GrokGatewayCredentials,
        startup_digest: String,
    ) -> Self {
        Self {
            route: RwLock::new(GrokResolvedRoute::Fallback),
            dir,
            listen,
            startup_creds,
            startup_digest,
            ledger: Mutex::new(GrokLedger::default()),
            retirement: OnceLock::new(),
        }
    }

    pub(crate) fn snapshot(&self) -> GrokResolvedRoute {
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

    /// Records the running grok listener's `owner_id` (and optional
    /// single-service `DesktopGuard`) so hot-reloaded `(generation,
    /// config_digest)` tuples are synced into `grok-endpoint.json` BEFORE
    /// `"active"` receipts are published.
    pub(crate) fn set_endpoint_owner(
        &self,
        owner_id: String,
        guard: Option<crate::local_proxy::generation::DesktopGuard>,
    ) {
        let mut ledger = self.ledger();
        ledger.endpoint_owner = Some((owner_id, guard));
        ledger.endpoint_synced_digest = None;
    }

    fn is_retired(&self, ledger: &GrokLedger) -> bool {
        ledger.retired || self.retirement.get().is_some_and(|check| check())
    }

    fn swap(&self, next: GrokResolvedRoute) {
        *self
            .route
            .write()
            .unwrap_or_else(|error| error.into_inner()) = next;
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, GrokLedger> {
        self.ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    /// Called once the grok listener is bound: lazily migrates
    /// `grok-gateway.json` into `grok-providers.json` if absent (acquiring
    /// `grok-gateway.lock` -> `grok-providers.lock` BEFORE ever acquiring
    /// `grok-providers.applied.lock`), loads the active route into memory,
    /// syncs `grok-endpoint.json`, and publishes `grok-providers.applied.json`
    /// when it holds the receipt lock.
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
            // Strict lock order: grok-gateway.lock -> grok-providers.lock
            // (always BEFORE acquiring grok-providers.applied.lock).
            match gw::lock_gateway(&self.dir) {
                Ok(_gw_lock) => match simple::lock(&SPEC, &self.dir) {
                    Ok(_providers_lock) => {
                        if let (Ok(listener), Ok(gw_store)) = (
                            gw::read_listener_strict(&self.dir),
                            gw::read_gateway_strict(&self.dir),
                        ) && extract_legacy_grok_route_from(&listener, gw_store.as_ref())
                            .is_some()
                            && let Err(error) = ensure_migrated_locked(
                                &self.dir,
                                &listener,
                                gw_store.as_ref(),
                                self.listen,
                            )
                        {
                            svc_log!("grok store: lazy migration skipped: {error:#}");
                        }
                    }
                    Err(error) => {
                        svc_log!("grok store: cannot lock providers for lazy migration: {error:#}");
                    }
                },
                Err(error) => {
                    svc_log!("grok store: cannot lock gateway for lazy migration: {error:#}");
                }
            }
        }
        self.poll_once();
    }

    /// Retires this runtime generation and releases `grok-providers.applied.lock`.
    pub(crate) fn retire(&self) {
        let mut ledger = self.ledger();
        ledger.retired = true;
        ledger.writer = None;
        ledger.endpoint_owner = None;
    }

    fn acquire_writer(&self, ledger: &mut GrokLedger) -> bool {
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
                    svc_log!("grok store: acquired {}", SPEC.applied_lock_file);
                }
                ledger.writer_wait_logged = false;
                true
            }
            Ok(None) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "grok store: another proxy generation still holds {}; route loaded without receipt ownership",
                        SPEC.applied_lock_file
                    );
                    ledger.writer_wait_logged = true;
                }
                false
            }
            Err(error) => {
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "grok store: cannot lock {}: {error:#}",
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
        ledger: &mut GrokLedger,
        status: &str,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
        error: Option<String>,
    ) {
        if self.is_retired(ledger) {
            return;
        }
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
                    "grok store: failed to write {}: {error:#}",
                    SPEC.applied_file
                );
            }
        }
    }

    /// Checks `grok-providers.json` and hot-swaps memory state on change.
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

        // Phase 2: synchronize `grok-endpoint.json` OUTSIDE `GrokLedger` mutex,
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
                || gw::read_endpoint(&self.dir).is_some_and(|ep| {
                    ep.mode == GrokMode::Gateway
                        && ep.owner_id == sync.owner_id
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
                        "grok-endpoint.json could not be synchronized with committed Gateway generation"
                            .to_string(),
                    ),
                );
            }
        }
    }

    fn pending_endpoint_sync(&self, ledger: &GrokLedger) -> Option<PendingEndpointSync> {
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

    fn reload_locked(&self, ledger: &mut GrokLedger) -> Option<PendingEndpointSync> {
        let detailed = simple::load_detailed(&SPEC, &self.dir, self.listen, Repair::Fix);
        match detailed.result {
            SimpleLoadResult::Ok(store, digest) => {
                if let Some(provider) = store.active_provider() {
                    let base_url = match normalize_grok_base_url(&provider.base_url) {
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
                    if let Err(error) = validate_grok_api_key(key) {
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

                    let (generation, config_digest) = match self
                        .verify_committed_gateway(&base_url, key)
                    {
                        CommittedGrokGateway::Matched {
                            generation,
                            config_digest,
                        } => (generation, config_digest),
                        CommittedGrokGateway::Uncommitted(reason) => {
                            ledger.recheck = true;
                            if ledger.applied_once {
                                self.publish_receipt(
                                    ledger,
                                    "pending",
                                    detailed.attempted_revision,
                                    detailed.attempted_digest,
                                    None,
                                );
                            } else {
                                if ledger.last_error_logged.as_deref() != Some(reason.as_str()) {
                                    svc_log!("grok store: {reason}");
                                    ledger.last_error_logged = Some(reason.clone());
                                }
                                self.swap(GrokResolvedRoute::Fallback);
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
                    let route = GrokActiveRoute {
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
                    self.swap(GrokResolvedRoute::Active(Arc::new(route)));
                    ledger.applied_once = true;
                    ledger.last_active = Some(id);
                    ledger.last_revision = revision;
                    ledger.last_digest = Some(digest.clone());
                    ledger.last_gateway_gen = Some((generation, config_digest.clone()));

                    if changed {
                        svc_log!(
                            "grok store: applied provider {} (revision {}, generation {})",
                            name,
                            revision,
                            generation
                        );
                    }

                    if let Some(sync) = self.pending_endpoint_sync(ledger) {
                        return Some(sync);
                    }
                    self.publish_receipt(ledger, "active", Some(revision), Some(digest), None);
                    None
                } else {
                    ledger.recheck = false;
                    ledger.last_error_logged = None;
                    self.swap(GrokResolvedRoute::Fallback);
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
                let msg = load_error_message(&other)
                    .unwrap_or_else(|| "Grok provider store could not be loaded".to_string());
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

    fn verify_committed_gateway(&self, base_url: &str, api_key: &str) -> CommittedGrokGateway {
        let listener = match gw::read_listener_strict(&self.dir) {
            Ok(GrokListenerRead::Config(cfg)) if cfg.mode == GrokMode::Gateway => cfg,
            _ => {
                return CommittedGrokGateway::Uncommitted(
                    "grok-listener.json is not committed to Gateway mode".to_string(),
                );
            }
        };
        let Some(expected_digest) = listener.config_digest.as_deref() else {
            return CommittedGrokGateway::Uncommitted(
                "grok-listener.json is missing Gateway config_digest".to_string(),
            );
        };
        let (creds, config_digest) = match gw::resolve_activation(&self.dir) {
            gw::ResolvedGrokActivation::Gateway {
                creds,
                config_digest,
                ..
            } if creds.generation == listener.generation && config_digest == expected_digest => {
                (creds, config_digest)
            }
            _ => {
                return CommittedGrokGateway::Uncommitted(
                    "grok-gateway.json does not match committed grok-listener.json".to_string(),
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
            return CommittedGrokGateway::Uncommitted(
                "Gateway placeholders rotated; restart proxy for new generation".to_string(),
            );
        }
        if creds.base_url == base_url && creds::constant_time_eq(creds.api_key.expose(), api_key) {
            CommittedGrokGateway::Matched {
                generation: creds.generation,
                config_digest,
            }
        } else {
            CommittedGrokGateway::Uncommitted(
                "active provider in grok-providers.json does not match committed grok-gateway.json / grok-listener.json"
                    .to_string(),
            )
        }
    }

    fn handle_load_error(
        &self,
        ledger: &mut GrokLedger,
        msg: String,
        attempted_revision: Option<u64>,
        attempted_digest: Option<String>,
    ) {
        if ledger.last_error_logged.as_deref() != Some(msg.as_str()) {
            svc_log!("grok store: {msg}");
            ledger.last_error_logged = Some(msg.clone());
        }
        ledger.recheck = true;
        if !ledger.applied_once {
            self.swap(GrokResolvedRoute::Broken(msg.clone()));
            self.publish_receipt(
                ledger,
                "broken",
                attempted_revision,
                attempted_digest,
                Some(msg),
            );
        } else {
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
                    .map_err(|error| format!("grok store poller failed: {error}"))?;
            }
        })
    }
}

// ------------------------------------------------------------------ Receipt wait

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GrokWaitOutcome {
    Applied,
    NotRunning,
    NotGatewayMode,
    Superseded { revision: u64 },
    Refused(String),
    Unconfirmed(String),
    TimedOut,
}

/// Judges one on-disk receipt against a live grok listener (`expected_listen`,
/// mandatory authenticated `expected_run_id` when known) and target commit.
pub(crate) fn evaluate_receipt(
    receipt: &SimpleAppliedReceipt,
    expected_listen: &str,
    expected_run_id: Option<&str>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
) -> Option<GrokWaitOutcome> {
    if receipt.schema_version != SCHEMA_V1 {
        return None;
    }
    if receipt.listen.as_deref() != Some(expected_listen) {
        return None;
    }
    if let Some(expected) = expected_run_id
        && receipt.run_id.as_deref() != Some(expected)
    {
        return None;
    }
    if let Some(error) = &receipt.error {
        // Only treat an error as refusing THIS write when its attempted digest
        // (or revision, when no digest was captured) matches the target commit.
        // A stale `broken` receipt from an earlier digest/revision must NOT
        // prematurely fail a newer valid write before the poller reloads it.
        let matches_target = match receipt.attempted_digest.as_deref() {
            Some(digest) => digest == target_digest,
            None => receipt.attempted_revision == Some(target_revision),
        };
        if matches_target {
            return Some(GrokWaitOutcome::Refused(error.clone()));
        }
    }
    if receipt.applied_revision > target_revision {
        return Some(GrokWaitOutcome::Superseded {
            revision: receipt.applied_revision,
        });
    }
    if receipt.applied_revision == target_revision
        && receipt.applied_active.as_deref() == Some(target_active)
        && receipt.store_sha256.as_deref() == Some(target_digest)
        && receipt.status == "active"
        && receipt.error.is_none()
    {
        return Some(GrokWaitOutcome::Applied);
    }
    None
}

fn grok_listener_accepting(addr: SocketAddr) -> bool {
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

/// Waits (bounded by `budget`) for the running grok Gateway listener to:
/// 1. Authenticate its generation `run_id` via the main proxy state endpoint,
/// 2. Publish an `"active"` receipt in `grok-providers.applied.json` matching
///    `(expected_listen, expected_run_id, target_revision, target_active,
///    target_digest)`, AND
/// 3. Pass live `gw::verify_readiness()` confirming BOTH `grok-endpoint.json`
///    and live TLS `probe_readiness()` match `target_listener`.
pub(crate) fn wait_applied(
    dir: &Path,
    config: Option<&AppConfig>,
    target_listener: Option<&GrokListenerConfig>,
    target_revision: u64,
    target_active: &str,
    target_digest: &str,
    budget: Duration,
) -> GrokWaitOutcome {
    let Some(endpoint) = gw::read_endpoint(dir) else {
        return GrokWaitOutcome::NotRunning;
    };
    if endpoint.mode != GrokMode::Gateway {
        return GrokWaitOutcome::NotGatewayMode;
    }
    if !grok_listener_accepting(endpoint.listen) {
        return GrokWaitOutcome::NotRunning;
    }
    let Some(cfg) = config else {
        return GrokWaitOutcome::Unconfirmed(format!(
            "missing config.json to authenticate grok listener; run `{} restart` if needed",
            BRAND.binary_name
        ));
    };
    let Some((ca_pem, ca_key_pem)) = read_ca_pair(Some(cfg)) else {
        return GrokWaitOutcome::Unconfirmed(format!(
            "cannot read local CA to authenticate grok listener; run `{} restart` if needed",
            BRAND.binary_name
        ));
    };
    let deadline = Instant::now() + budget;
    let listen_text = endpoint.listen.to_string();

    loop {
        let expected_run_id = match probe_state_until(cfg, deadline) {
            Probe::State(state) => state.run_id,
            Probe::NotRunning => {
                if !grok_listener_accepting(endpoint.listen) {
                    return GrokWaitOutcome::NotRunning;
                }
                return GrokWaitOutcome::Unconfirmed(
                    "main proxy state endpoint is not answering; cannot authenticate grok generation"
                        .to_string(),
                );
            }
            Probe::Foreign(detail) => {
                return GrokWaitOutcome::Unconfirmed(format!(
                    "another program listens on the main proxy port ({detail})"
                ));
            }
            Probe::Unsupported => {
                return GrokWaitOutcome::Unconfirmed(format!(
                    "running proxy does not report authenticated state; run `{} restart`",
                    BRAND.binary_name
                ));
            }
            Probe::Error(detail) => {
                if Instant::now() >= deadline {
                    return GrokWaitOutcome::Unconfirmed(format!(
                        "could not verify running proxy generation identity ({detail})"
                    ));
                }
                std::thread::sleep(WAIT_POLL_EVERY);
                continue;
            }
        };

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
                GrokWaitOutcome::Applied => match target_listener {
                    Some(expected) => {
                        if gw::verify_readiness(dir, &ca_pem, &ca_key_pem, expected)
                            .is_ok_and(|addr| addr == endpoint.listen)
                        {
                            return GrokWaitOutcome::Applied;
                        }
                    }
                    None => {
                        if gw::probe_readiness(endpoint.listen, &ca_pem, &ca_key_pem)
                            .is_ok_and(|r| r.mode == GrokMode::Gateway)
                        {
                            return GrokWaitOutcome::Applied;
                        }
                    }
                },
                other => return other,
            }
        }
        if Instant::now() >= deadline {
            return GrokWaitOutcome::TimedOut;
        }
        std::thread::sleep(WAIT_POLL_EVERY);
    }
}

fn format_wait_suffix(outcome: &GrokWaitOutcome) -> String {
    match outcome {
        GrokWaitOutcome::Applied => "proxy hot-reloaded (zero re-login)".to_string(),
        GrokWaitOutcome::NotRunning => "grok listener is not running".to_string(),
        GrokWaitOutcome::NotGatewayMode => {
            format!(
                "grok is not running in Gateway mode; run `{} init-grok --base-url <url>` to activate",
                BRAND.binary_name
            )
        }
        GrokWaitOutcome::Superseded { revision } => {
            format!("superseded by revision {revision} on running proxy")
        }
        GrokWaitOutcome::Refused(reason) => format!("proxy refused reload ({reason})"),
        GrokWaitOutcome::Unconfirmed(reason) => reason.clone(),
        GrokWaitOutcome::TimedOut => format!(
            "saved on disk, but running grok listener did not confirm within {}s (run `{} restart` if running an older proxy)",
            WAIT_BUDGET.as_secs(),
            BRAND.binary_name
        ),
    }
}

// ------------------------------------------------------------------ CLI

#[derive(Debug)]
pub(crate) enum GrokProviderCommand {
    List { json: bool },
    Add(GrokAddArgs),
    Edit(GrokEditArgs),
    Use(String),
    Rm(String),
}

#[derive(Default)]
pub(crate) struct GrokAddArgs {
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
    pub(crate) activate: bool,
}

impl std::fmt::Debug for GrokAddArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrokAddArgs")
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
pub(crate) struct GrokEditArgs {
    pub(crate) reference: String,
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) api_key_stdin: bool,
    pub(crate) egress: Option<Secret>,
}

impl std::fmt::Debug for GrokEditArgs {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GrokEditArgs")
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

fn safe_unknown_arg(token: &str) -> String {
    if token.starts_with("--") {
        let flag = token.split('=').next().unwrap_or("--");
        format!("option `{flag}`")
    } else {
        "unexpected argument".to_string()
    }
}

/// Parses `grok-provider <subcommand> ...`.
pub(crate) fn parse(args: &[String]) -> Result<GrokProviderCommand> {
    let bin = BRAND.binary_name;
    let usage = || format!("usage:\n\n{}", usage_tail());
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["list"] => Ok(GrokProviderCommand::List { json: false }),
        ["list", "--json"] => Ok(GrokProviderCommand::List { json: true }),
        ["list", ..] => bail!(
            "Unexpected argument for `{bin} grok-provider list`\n{}",
            usage()
        ),
        ["use", reference] if !reference.starts_with("--") => {
            Ok(GrokProviderCommand::Use((*reference).to_string()))
        }
        ["use", ..] => bail!(
            "Expected `<id|name>` for `{bin} grok-provider use`\n{}",
            usage()
        ),
        ["rm", reference] if !reference.starts_with("--") => {
            Ok(GrokProviderCommand::Rm((*reference).to_string()))
        }
        ["rm", ..] => bail!(
            "Expected `<id|name>` for `{bin} grok-provider rm`\n{}",
            usage()
        ),
        ["add", rest @ ..] => {
            let mut parsed = GrokAddArgs::default();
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
                        "Unknown {} for `{bin} grok-provider add`\n{}",
                        safe_unknown_arg(other),
                        usage()
                    ),
                }
            }
            if parsed.base_url.is_none() {
                bail!(
                    "Missing `--base-url <url>` for `{bin} grok-provider add`\n{}",
                    usage()
                );
            }
            if parsed.api_key.is_some() == parsed.api_key_stdin {
                bail!("Give exactly one of `--api-key <key>` or `--api-key-stdin`");
            }
            Ok(GrokProviderCommand::Add(parsed))
        }
        ["edit", reference, rest @ ..] if !reference.starts_with("--") => {
            let mut parsed = GrokEditArgs {
                reference: (*reference).to_string(),
                ..GrokEditArgs::default()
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
                        "Unknown {} for `{bin} grok-provider edit`\n{}",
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
            Ok(GrokProviderCommand::Edit(parsed))
        }
        ["edit", ..] => bail!(
            "Expected `<id|name>` for `{bin} grok-provider edit`\n{}",
            usage()
        ),
        _ => bail!("Unknown `{bin} grok-provider` command\n{}", usage()),
    }
}

pub(crate) fn run(command: GrokProviderCommand) -> Result<()> {
    match command {
        GrokProviderCommand::List { json } => run_list(json),
        GrokProviderCommand::Add(args) => run_add(args),
        GrokProviderCommand::Edit(args) => run_edit(args),
        GrokProviderCommand::Use(reference) => run_use(&reference),
        GrokProviderCommand::Rm(reference) => run_rm(&reference),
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
    /// `None` when synthesized from `grok-gateway.json` without persisting.
    digest: Option<String>,
}

/// Strictly read-only store lookup for `grok-provider list`: never acquires a
/// write lock, never creates directories, and never writes `grok-providers.json`.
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
            let listener = gw::read_listener_inspect(dir).unwrap_or(GrokListenerRead::Missing);
            let gw_store = gw::read_gateway_inspect(dir).ok().flatten();
            if let Some((base_url, api_key)) =
                extract_legacy_grok_route_from(&listener, gw_store.as_ref())
            {
                let store = build_migrated_store(base_url, api_key, listen)?;
                return Ok(ReadOnlyView {
                    config,
                    store,
                    digest: None,
                });
            }
            bail!(
                "no Grok providers are saved yet; run `{} {} --base-url <url>` first",
                BRAND.binary_name,
                SPEC.init_command
            );
        }
        other => bail!(
            "{}",
            load_error_message(&other).unwrap_or_else(|| "failed to load Grok store".to_string())
        ),
    }
}

fn proxy_status_summary(
    dir: &Path,
    config: Option<&AppConfig>,
    store: &SimpleProviderStore,
    digest: &str,
) -> String {
    let Some(endpoint) = gw::read_endpoint(dir) else {
        return "not running".to_string();
    };
    if endpoint.mode != GrokMode::Gateway {
        return format!("running in {:?} mode", endpoint.mode);
    }
    if !grok_listener_accepting(endpoint.listen) {
        return "not running".to_string();
    }
    let Some(cfg) = config else {
        return "running (config.json missing; identity unconfirmed)".to_string();
    };
    let Some((ca_pem, ca_key_pem)) = read_ca_pair(Some(cfg)) else {
        return "running (CA unreadable)".to_string();
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    let run_id = match probe_state_until(cfg, deadline) {
        Probe::State(state) => state.run_id,
        Probe::NotRunning => return "running (main proxy state unavailable)".to_string(),
        Probe::Foreign(detail) => return format!("another program listens ({detail})"),
        Probe::Unsupported => return "running (does not report authenticated state)".to_string(),
        Probe::Error(detail) => return format!("running (identity unconfirmed: {detail})"),
    };
    let readiness = match gw::probe_readiness(endpoint.listen, &ca_pem, &ca_key_pem) {
        Ok(readiness) if readiness.mode == GrokMode::Gateway => readiness,
        Ok(other) => return format!("running in {:?} mode", other.mode),
        Err(_) => return "not answering".to_string(),
    };
    let listener_matches = match gw::read_listener_inspect(dir) {
        Ok(GrokListenerRead::Config(expected)) if expected.mode == GrokMode::Gateway => {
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
    let paths = crate::grok_cli::Paths::resolve()?;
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
            "saved: revision {}; grok listener: {}",
            store.revision,
            proxy_status_summary(&paths.root, config.as_ref(), &store, digest)
        );
    } else {
        println!(
            "not saved yet: the Grok Gateway route in {} will migrate into {} on proxy start or the next `{} {}` write",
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
        Err(ids) if ids.is_empty() => bail!("no Grok provider matches \"{reference}\""),
        Err(ids) => bail!(
            "\"{reference}\" matches multiple Grok providers: {}",
            ids.join(", ")
        ),
    }
}

/// Holds locks in strict canonical order:
/// `grok-command.lock` -> `grok-gateway.lock` -> `grok-providers.lock`.
struct WriteContext {
    dir: PathBuf,
    config: Option<AppConfig>,
    gateway_listener: Option<GrokListenerConfig>,
    store: SimpleProviderStore,
    previous_store_bytes: Option<Vec<u8>>,
    // Field drop order is top-to-bottom, so list inner locks first!
    providers_lock: fs::File,
    gw_lock: fs::File,
    cmd_lock: fs::File,
}

struct CommitOutcome {
    digest: String,
    #[cfg_attr(not(test), allow(dead_code))]
    projected: Option<ProjectedGrokGateway>,
    config: Option<AppConfig>,
    target_listener: Option<GrokListenerConfig>,
}

impl WriteContext {
    fn open(dir: PathBuf, require_existing_store: bool) -> Result<Self> {
        let cmd_lock = gw::lock_command(&dir)?;
        let gw_lock = gw::lock_gateway(&dir)?;
        let providers_lock = simple::lock(&SPEC, &dir)?;

        let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))?;
        let listen = listen_of(config.as_ref());
        let listener = gw::read_listener_strict(&dir)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
        let gw_store = gw::read_gateway_strict(&dir)
            .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;
        let gateway_listener = match &listener {
            GrokListenerRead::Config(cfg) if cfg.mode == GrokMode::Gateway => Some(cfg.clone()),
            _ => None,
        };
        let store = match ensure_migrated_locked(&dir, &listener, gw_store.as_ref(), listen)? {
            Some((store, _)) => store,
            None if !require_existing_store => SimpleProviderStore::new_empty(),
            None => bail!(
                "no Grok providers are saved yet; run `{} {} --base-url <url>` or `{} {} add` first",
                BRAND.binary_name,
                SPEC.init_command,
                BRAND.binary_name,
                SPEC.cli_command
            ),
        };
        let previous_store_bytes = read_store_snapshot(&dir, Repair::Fix)?;

        Ok(Self {
            dir,
            config,
            gateway_listener,
            store,
            previous_store_bytes,
            providers_lock,
            gw_lock,
            cmd_lock,
        })
    }

    fn listen(&self) -> Option<SocketAddr> {
        listen_of(self.config.as_ref())
    }

    fn commit(self) -> Result<CommitOutcome> {
        let listen = self.listen();
        validate_grok_store(&self.store, listen, true)?;
        let next_store_bytes = self.store.to_checked_bytes(&SPEC)?;
        if let Some(endpoint) = gw::read_endpoint(&self.dir) {
            validate_grok_store(&self.store, Some(endpoint.listen), true)?;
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
        let cmd_lock = self.cmd_lock;
        let gw_lock = self.gw_lock;
        let providers_lock = self.providers_lock;

        let next_digest = sha256_hex(&next_store_bytes);
        let (digest, projected) = gw::commit_provider_with_gateway_projection(
            &dir,
            &cmd_lock,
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
            (Some(p), _) => Some(GrokListenerConfig::gateway(
                p.generation,
                p.config_digest.clone(),
            )),
            (None, existing) => existing,
        };
        drop(cmd_lock);
        Ok(CommitOutcome {
            digest,
            projected,
            config,
            target_listener,
        })
    }
}

fn run_add(args: GrokAddArgs) -> Result<()> {
    let raw_url = args
        .base_url
        .as_deref()
        .context("Missing `--base-url <url>`")?;
    let base_url = normalize_grok_base_url(raw_url)?;
    let api_key =
        read_secret_input(args.api_key, args.api_key_stdin)?.context("Missing API key")?;
    validate_grok_api_key(api_key.expose())?;
    let egress = match args.egress.as_ref() {
        Some(raw) => EgressSetting::parse(raw.expose())?,
        None => EgressSetting::inherit(),
    };

    let paths = crate::grok_cli::Paths::resolve()?;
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
                "added and activated Grok provider {} ({}, revision {}; {})",
                name,
                id,
                revision,
                format_wait_suffix(&waited)
            );
        } else {
            println!(
                "saved Grok provider {} ({}, revision {}; Grok Gateway mode is not active; run `{} {} --base-url <url>` to enable)",
                name, id, revision, BRAND.binary_name, SPEC.init_command
            );
        }
    } else {
        println!(
            "saved Grok provider {} ({}, revision {}); switch with `{} grok-provider use {}`",
            name, id, revision, BRAND.binary_name, name
        );
    }
    Ok(())
}

fn run_edit(args: GrokEditArgs) -> Result<()> {
    let base_url = args
        .base_url
        .as_deref()
        .map(normalize_grok_base_url)
        .transpose()?;
    let api_key = read_secret_input(args.api_key, args.api_key_stdin)?;
    if let Some(key) = &api_key {
        validate_grok_api_key(key.expose())?;
    }
    let egress = args
        .egress
        .as_ref()
        .map(|raw| EgressSetting::parse(raw.expose()))
        .transpose()?;

    let paths = crate::grok_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), true)?;
    let existing = resolve_reference(&ctx.store, &args.reference)?.clone();
    let target_id = existing.id.clone();
    if let Some(next_url) = base_url.as_deref() {
        let same_origin = simple::url_origin(next_url).is_some()
            && simple::url_origin(next_url) == simple::url_origin(&existing.base_url);
        if !same_origin && api_key.is_none() {
            bail!(
                "changing the Grok Gateway origin requires passing a new `--api-key <key>` or `--api-key-stdin`"
            );
        }
    }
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
                "updated active Grok provider {} ({}, revision {}; {})",
                name,
                target_id,
                revision,
                format_wait_suffix(&waited)
            );
        } else {
            println!(
                "updated active Grok provider {} ({}, revision {}; Grok Gateway mode is not active)",
                name, target_id, revision
            );
        }
    } else {
        println!(
            "updated Grok provider {} ({}, revision {})",
            name, target_id, revision
        );
    }
    Ok(())
}

fn run_use(reference: &str) -> Result<()> {
    let paths = crate::grok_cli::Paths::resolve()?;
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
            "switched Grok to {} ({}, revision {}; {})",
            name,
            target_id,
            revision,
            format_wait_suffix(&waited)
        );
    } else {
        println!(
            "selected Grok provider {} ({}, revision {}; Grok Gateway mode is not active; run `{} {} --base-url <url>` to enable)",
            name, target_id, revision, BRAND.binary_name, SPEC.init_command
        );
    }
    Ok(())
}

fn run_rm(reference: &str) -> Result<()> {
    let paths = crate::grok_cli::Paths::resolve()?;
    let mut ctx = WriteContext::open(paths.root.clone(), true)?;
    let target_id = resolve_reference(&ctx.store, reference)?.id.clone();
    let listen = ctx.listen();
    let removed = ctx.store.remove(&SPEC, &target_id, listen)?;
    let revision = ctx.store.revision;
    let _ = ctx.commit()?;

    println!(
        "removed Grok provider {} ({}, revision {})",
        removed.name, removed.id, revision
    );
    Ok(())
}

// ------------------------------------------------------------------ WebUI bridge

#[cfg(feature = "ui")]
pub(crate) struct GrokUiRepair {
    pub(crate) code: &'static str,
    pub(crate) message: String,
    pub(crate) command: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct GrokUiReceipt {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) error: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) struct GrokUiListenerStatus {
    pub(crate) status: &'static str,
    pub(crate) mode: Option<&'static str>,
    pub(crate) listen: Option<String>,
    pub(crate) readiness_ok: bool,
}

#[cfg(feature = "ui")]
pub(crate) struct GrokUiInspect {
    pub(crate) configured: bool,
    pub(crate) pending_migration: bool,
    pub(crate) baseline: Option<String>,
    pub(crate) store: Option<SimpleProviderStore>,
    pub(crate) receipt: GrokUiReceipt,
    pub(crate) listener_status: GrokUiListenerStatus,
    pub(crate) repair: Option<GrokUiRepair>,
}

#[cfg(feature = "ui")]
pub(crate) struct GrokUiWriteResult {
    pub(crate) disk: &'static str,
    pub(crate) id: String,
    pub(crate) revision: u64,
    pub(crate) active_id: String,
    pub(crate) proxy: &'static str,
    pub(crate) observed_revision: Option<u64>,
    pub(crate) detail: Option<String>,
}

#[cfg(feature = "ui")]
pub(crate) enum GrokUiWriteError {
    BaselineConflict,
    StoreRepair(GrokUiRepair),
    NotFound(String),
    ActiveProvider(String),
    InvalidInput(&'static str, String),
    LockUnavailable(String),
    Unknown,
}

#[cfg(feature = "ui")]
fn mode_label(mode: GrokMode) -> &'static str {
    match mode {
        GrokMode::Gateway => "gateway",
        GrokMode::Disabled => "disabled",
    }
}

#[cfg(feature = "ui")]
fn classify_load_repair(loaded: &SimpleLoadResult) -> Option<GrokUiRepair> {
    let bin = BRAND.binary_name;
    match loaded {
        SimpleLoadResult::Unreadable(reason) => Some(GrokUiRepair {
            code: "grok_store_unreadable",
            message: format!(
                "{} 无法读取（{reason}）；请检查权限或所有者",
                SPEC.store_file
            ),
            command: Some(format!("{bin} doctor grok")),
        }),
        SimpleLoadResult::FutureSchema(version) => Some(GrokUiRepair {
            code: "grok_store_future",
            message: format!(
                "{} 由更新的版本写入（schema_version {version}）",
                SPEC.store_file
            ),
            command: Some(format!("{bin} update")),
        }),
        SimpleLoadResult::Oversized => Some(GrokUiRepair {
            code: "grok_store_oversized",
            message: format!(
                "{} 超过最大体积限制（{} 字节）",
                SPEC.store_file, MAX_STORE_BYTES
            ),
            command: None,
        }),
        SimpleLoadResult::Corrupt(reason) => Some(GrokUiRepair {
            code: "grok_store_corrupt",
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
    listener: &GrokListenerRead,
    saved: Option<(&SimpleProviderStore, &str)>,
) -> (GrokUiListenerStatus, GrokUiReceipt) {
    let configured_mode = match listener {
        GrokListenerRead::Config(cfg) => Some(mode_label(cfg.mode)),
        GrokListenerRead::Missing => None,
    };
    let endpoint = gw::read_endpoint_inspect(dir);
    let listener_status = match &endpoint {
        None => GrokUiListenerStatus {
            status: if configured_mode == Some("disabled") {
                "disabled"
            } else {
                "not_running"
            },
            mode: configured_mode,
            listen: None,
            readiness_ok: false,
        },
        Some(ep) if ep.mode == GrokMode::Disabled => GrokUiListenerStatus {
            status: "disabled",
            mode: Some("disabled"),
            listen: None,
            readiness_ok: false,
        },
        Some(ep) => {
            let listen_text = Some(ep.listen.to_string());
            if !grok_listener_accepting(ep.listen) {
                GrokUiListenerStatus {
                    status: "not_running",
                    mode: configured_mode.or(Some("gateway")),
                    listen: listen_text,
                    readiness_ok: false,
                }
            } else if let Some((ca_pem, ca_key_pem)) = read_ca_pair(config) {
                match gw::probe_readiness(ep.listen, &ca_pem, &ca_key_pem) {
                    Ok(readiness) if readiness.mode == GrokMode::Gateway => {
                        let matches = match listener {
                            GrokListenerRead::Config(expected)
                                if expected.mode == GrokMode::Gateway =>
                            {
                                expected.matches_endpoint(ep)
                                    && expected.matches_readiness(&readiness)
                            }
                            _ => false,
                        };
                        GrokUiListenerStatus {
                            status: if matches { "running" } else { "mismatch" },
                            mode: Some("gateway"),
                            listen: listen_text,
                            readiness_ok: matches,
                        }
                    }
                    Ok(other) => GrokUiListenerStatus {
                        status: match other.mode {
                            GrokMode::Disabled => "disabled",
                            GrokMode::Gateway => "mismatch",
                        },
                        mode: Some(mode_label(other.mode)),
                        listen: listen_text,
                        readiness_ok: false,
                    },
                    Err(_) => GrokUiListenerStatus {
                        status: "unconfirmed",
                        mode: configured_mode.or(Some("gateway")),
                        listen: listen_text,
                        readiness_ok: false,
                    },
                }
            } else {
                GrokUiListenerStatus {
                    status: "unconfirmed",
                    mode: configured_mode.or(Some("gateway")),
                    listen: listen_text,
                    readiness_ok: false,
                }
            }
        }
    };

    let receipt = match simple::read_receipt(&SPEC, dir) {
        Err(_) => GrokUiReceipt {
            status: "corrupt",
            applied_active: None,
            applied_revision: None,
            error: None,
        },
        Ok(None) => {
            let status = match listener_status.status {
                "not_running" => "not_running",
                "disabled" => "not_gateway",
                _ => "missing",
            };
            GrokUiReceipt {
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
            } else if listener_status.status == "disabled" {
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
                                Some(GrokWaitOutcome::Applied) => {
                                    if listener_status.readiness_ok {
                                        "applied"
                                    } else {
                                        "pending"
                                    }
                                }
                                Some(GrokWaitOutcome::Refused(_)) => "refused",
                                Some(GrokWaitOutcome::Superseded { .. }) => "pending",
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
            GrokUiReceipt {
                status,
                applied_active,
                applied_revision,
                error,
            }
        }
    };
    (listener_status, receipt)
}

/// Strictly read-only Grok provider inspection for WebUI snapshots:
/// never acquires write locks, never creates directories, and never triggers
/// persistent migration to `grok-providers.json`.
#[cfg(feature = "ui")]
pub(crate) fn inspect_for_ui(
    dir: &Path,
    config: Option<&AppConfig>,
    probe: Option<&Probe>,
) -> GrokUiInspect {
    let listen = listen_of(config).filter(|addr| addr.ip().is_loopback());
    let ep_listen = gw::read_endpoint_inspect(dir)
        .map(|ep| ep.listen)
        .filter(|addr| addr.ip().is_loopback());
    let listener = gw::read_listener_inspect(dir).unwrap_or(GrokListenerRead::Missing);
    let loaded = simple::load(&SPEC, dir, listen, Repair::Inspect);
    match loaded {
        SimpleLoadResult::Ok(store, digest) => {
            let grok_valid =
                validate_grok_store(&store, listen, false).and_then(|()| match ep_listen {
                    Some(ep_addr) => validate_grok_store(&store, Some(ep_addr), false),
                    None => Ok(()),
                });
            if let Err(error) = grok_valid {
                let (listener_status, receipt) =
                    inspect_listener_and_receipt(dir, config, probe, &listener, None);
                return GrokUiInspect {
                    configured: false,
                    pending_migration: false,
                    baseline: None,
                    store: None,
                    receipt,
                    listener_status,
                    repair: Some(GrokUiRepair {
                        code: "grok_store_corrupt",
                        message: format!("{} 包含无效的 Grok 配置（{error:#}）", SPEC.store_file),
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
            GrokUiInspect {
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
                extract_legacy_grok_route_from(&listener, gw_store.as_ref())
                && let Ok(store) = build_migrated_store(base_url, api_key, listen)
            {
                let (listener_status, receipt) =
                    inspect_listener_and_receipt(dir, config, probe, &listener, None);
                return GrokUiInspect {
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
            GrokUiInspect {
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
            GrokUiInspect {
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
    outcome: &GrokWaitOutcome,
    revision: u64,
) -> (&'static str, Option<u64>, Option<String>) {
    match outcome {
        GrokWaitOutcome::Applied => ("applied", Some(revision), None),
        GrokWaitOutcome::NotRunning => ("not_running", None, None),
        GrokWaitOutcome::NotGatewayMode => ("not_gateway", None, None),
        GrokWaitOutcome::Superseded { revision } => ("superseded", Some(*revision), None),
        GrokWaitOutcome::Refused(reason) => ("refused", None, Some(reason.clone())),
        GrokWaitOutcome::Unconfirmed(reason) => ("unconfirmed", None, Some(reason.clone())),
        GrokWaitOutcome::TimedOut => ("timed_out", None, None),
    }
}

#[cfg(feature = "ui")]
fn map_store_error(error: anyhow::Error) -> GrokUiWriteError {
    let text = format!("{error:#}");
    if text.contains("already exists") {
        return GrokUiWriteError::InvalidInput("name_taken", "已有同名的 Grok 服务商".into());
    }
    if text.contains("provider name must be") {
        return GrokUiWriteError::InvalidInput(
            "name_invalid",
            "名称需为 1–64 个字符，不含控制字符，首尾不能有空格".into(),
        );
    }
    if text.contains("local secret") || text.contains("local proxy secret") {
        return GrokUiWriteError::InvalidInput(
            "credential_is_local_secret",
            "这是本机代理密钥，不是上游服务商的 API Key".into(),
        );
    }
    if text.contains("placeholder") {
        return GrokUiWriteError::InvalidInput(
            "credential_invalid",
            "不能将 Grok 本地占位凭证作为上游 API Key".into(),
        );
    }
    if text.contains("API key") || text.contains("api_key") {
        return GrokUiWriteError::InvalidInput(
            "credential_invalid",
            "API Key 无效：必须是一行非空文本，首尾不能有空格，且不能超长".into(),
        );
    }
    if text.contains("cannot remove the active") {
        return GrokUiWriteError::ActiveProvider(
            "当前正在使用这个 Grok 服务商，不能删除；请先切换到其他服务商".into(),
        );
    }
    if text.contains("no Grok provider with id") {
        return GrokUiWriteError::NotFound("Grok 服务商不存在（可能已被删除）".into());
    }
    if text.contains("proxy") || text.contains("egress") || text.contains("own listen") {
        return GrokUiWriteError::InvalidInput(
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
        return GrokUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：Grok 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #"
                .into(),
        );
    }
    GrokUiWriteError::InvalidInput("invalid", "保存被拒绝：配置无效".into())
}

#[cfg(feature = "ui")]
impl WriteContext {
    fn open_checked(
        dir: PathBuf,
        expected_baseline: &str,
        require_existing_store: bool,
    ) -> std::result::Result<Self, GrokUiWriteError> {
        let cmd_lock = gw::lock_command(&dir)
            .map_err(|_| GrokUiWriteError::LockUnavailable("无法锁定 grok-command.lock".into()))?;
        let gw_lock = gw::lock_gateway(&dir)
            .map_err(|_| GrokUiWriteError::LockUnavailable("无法锁定 grok-gateway.lock".into()))?;
        let providers_lock = simple::lock(&SPEC, &dir).map_err(|_| {
            GrokUiWriteError::LockUnavailable("无法锁定 grok-providers.lock".into())
        })?;

        let config = read_app_config_at_if_present(&dir.join(crate::CONFIG_FILENAME.get()))
            .map_err(|_| GrokUiWriteError::Unknown)?;
        let listen = match config.as_ref() {
            Some(cfg) => match cfg.listen.parse::<SocketAddr>() {
                Ok(addr) if addr.ip().is_loopback() => Some(addr),
                _ => {
                    return Err(GrokUiWriteError::StoreRepair(GrokUiRepair {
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
        let listener = gw::read_listener_strict(&dir).map_err(|_| GrokUiWriteError::Unknown)?;
        let gw_store = gw::read_gateway_strict(&dir).map_err(|_| GrokUiWriteError::Unknown)?;
        let gateway_listener = match &listener {
            GrokListenerRead::Config(cfg) if cfg.mode == GrokMode::Gateway => Some(cfg.clone()),
            _ => None,
        };

        let previous_store_bytes =
            read_store_snapshot(&dir, Repair::Inspect).map_err(|_| GrokUiWriteError::Unknown)?;

        let loaded = simple::load(&SPEC, &dir, listen, Repair::Inspect);
        let (current_baseline, existing_store) = match loaded {
            SimpleLoadResult::Ok(store, digest) => {
                (simple::baseline_of(store.revision, &digest), Some(store))
            }
            SimpleLoadResult::Missing => {
                let has_legacy =
                    extract_legacy_grok_route_from(&listener, gw_store.as_ref()).is_some();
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
                let repair = classify_load_repair(&other).unwrap_or(GrokUiRepair {
                    code: "grok_store_corrupt",
                    message: format!("{} 无法读取", SPEC.store_file),
                    command: Some(format!("{} {}", BRAND.binary_name, SPEC.init_command)),
                });
                return Err(GrokUiWriteError::StoreRepair(repair));
            }
        };
        if current_baseline != expected_baseline {
            return Err(GrokUiWriteError::BaselineConflict);
        }

        let store = match existing_store {
            Some(store) => store,
            None => match extract_legacy_grok_route_from(&listener, gw_store.as_ref()) {
                Some((base_url, api_key)) => {
                    build_migrated_store(base_url, api_key, listen).map_err(map_store_error)?
                }
                None if !require_existing_store => SimpleProviderStore::new_empty(),
                None => {
                    return Err(GrokUiWriteError::NotFound(
                        "当前还没有保存任何 Grok 服务商".into(),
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
            cmd_lock,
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
) -> std::result::Result<GrokUiWriteResult, GrokUiWriteError> {
    let base_url = normalize_grok_base_url(raw_base_url).map_err(|_| {
        GrokUiWriteError::InvalidInput(
            "base_url_invalid",
            "地址无效：Grok 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #"
                .into(),
        )
    })?;
    validate_grok_api_key(api_key.expose()).map_err(map_store_error)?;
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
            GrokUiWriteError::Unknown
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
    Ok(GrokUiWriteResult {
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
) -> std::result::Result<GrokUiWriteResult, GrokUiWriteError> {
    let base_url = raw_base_url
        .as_deref()
        .map(normalize_grok_base_url)
        .transpose()
        .map_err(|_| {
            GrokUiWriteError::InvalidInput(
                "base_url_invalid",
                "地址无效：Grok 仅支持 https:// 或本机回环 http://，且不能带路径、账号、查询参数或 #"
                    .into(),
            )
        })?;
    if let Some(key) = &api_key {
        validate_grok_api_key(key.expose()).map_err(map_store_error)?;
    }
    let mut ctx = WriteContext::open_checked(dir.clone(), expected_baseline, true)?;
    let existing = ctx
        .store
        .find_by_id(id)
        .ok_or_else(|| GrokUiWriteError::NotFound("Grok 服务商不存在（可能已被删除）".into()))?
        .clone();
    let resolved_egress = match egress {
        None => None,
        Some(simple::SimpleEgressEdit::Mode(mode)) => {
            let parsed = EgressSetting::parse(&mode).map_err(map_store_error)?;
            if parsed.mode == "proxy" {
                return Err(GrokUiWriteError::InvalidInput(
                    "egress_invalid",
                    "出口代理无效".into(),
                ));
            }
            (parsed != existing.egress).then_some(parsed)
        }
        Some(simple::SimpleEgressEdit::ProxyKeep) => {
            if existing.egress.mode != "proxy" || existing.egress.url.is_none() {
                return Err(GrokUiWriteError::InvalidInput(
                    "egress_keep_invalid",
                    "没有已保存的代理地址，请填写新地址".into(),
                ));
            }
            None
        }
        Some(simple::SimpleEgressEdit::ProxyReplace(url)) => {
            let parsed = EgressSetting::parse(url.expose()).map_err(map_store_error)?;
            if parsed.mode != "proxy" {
                return Err(GrokUiWriteError::InvalidInput(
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
            return Err(GrokUiWriteError::InvalidInput(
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
        return Ok(GrokUiWriteResult {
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
            GrokUiWriteError::Unknown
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
    Ok(GrokUiWriteResult {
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
) -> std::result::Result<GrokUiWriteResult, GrokUiWriteError> {
    let mut ctx = WriteContext::open_checked(dir.clone(), expected_baseline, true)?;
    if ctx.store.find_by_id(id).is_none() {
        return Err(GrokUiWriteError::NotFound(
            "Grok 服务商不存在（可能已被删除）".into(),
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
        } = ctx.commit().map_err(|_| GrokUiWriteError::Unknown)?;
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
    Ok(GrokUiWriteResult {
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
) -> std::result::Result<GrokUiWriteResult, GrokUiWriteError> {
    let mut ctx = WriteContext::open_checked(dir, expected_baseline, true)?;
    let listen = ctx.listen();
    ctx.store
        .remove(&SPEC, id, listen)
        .map_err(map_store_error)?;
    let revision = ctx.store.revision;
    let active_id = ctx.store.active_id.clone();
    let _ = ctx.commit().map_err(|_| GrokUiWriteError::Unknown)?;
    Ok(GrokUiWriteResult {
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
    fn lazy_migration_imports_active_gateway_and_skips_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Disabled mode -> no migration.
        let _ = gw::disable_listener_mode(root).unwrap();
        assert!(open_store_for_read(root).is_err());

        // Active Gateway mode -> read-only inspect synthesizes without creating file.
        let act =
            gw::commit_gateway_mode(root, "https://grok-gw.example.com/", "sk-grok-1").unwrap();
        let view = open_store_for_read(root).unwrap();
        assert!(view.digest.is_none());
        assert_eq!(view.store.providers.len(), 1);
        assert_eq!(
            view.store.providers[0].base_url,
            "https://grok-gw.example.com"
        );
        assert_eq!(view.store.providers[0].api_key.expose(), "sk-grok-1");
        assert!(!SPEC.store_path(root).exists());

        // WriteContext::open persists lazy migration cleanly under locks.
        let ctx = WriteContext::open(root.to_path_buf(), true).unwrap();
        assert!(SPEC.store_path(root).exists());
        assert_eq!(ctx.store.providers.len(), 1);
        assert!(ctx.store.active_id.starts_with("gk_"));
        assert_eq!(
            ctx.gateway_listener.as_ref().unwrap().generation,
            act.generation
        );
    }

    #[test]
    fn write_context_projects_new_provider_preserving_placeholders() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act = gw::commit_gateway_mode(root, "https://gw1.example.com", "sk-grok-1").unwrap();

        let mut ctx = WriteContext::open(root.to_path_buf(), false).unwrap();
        let id2 = ctx
            .store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Backup".to_string()),
                    base_url: "https://gw2.example.com".to_string(),
                    api_key: Secret::new("sk-grok-2"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        let outcome = ctx.commit().unwrap();
        let projected = outcome.projected.expect("expected in-place projection");
        assert_eq!(projected.generation, act.generation + 1);
        assert_eq!(
            outcome.target_listener.as_ref().unwrap().generation,
            projected.generation
        );

        let gw_after = gw::read_gateway_strict(root).unwrap().unwrap();
        let active = gw_after.active.as_ref().unwrap();
        assert_eq!(active.base_url, "https://gw2.example.com");
        assert_eq!(active.api_key.expose(), "sk-grok-2");
        assert_eq!(
            active.placeholder_refresh.expose(),
            act.placeholder_refresh.expose()
        );
        assert_eq!(
            active.placeholder_access.expose(),
            act.placeholder_access.expose()
        );

        // Verify active ID in store.
        let view = open_store_for_read(root).unwrap();
        assert_eq!(view.store.active_id, id2);
    }

    #[test]
    fn init_grok_session_upserts_and_preserves_other_providers() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let _ = gw::commit_gateway_mode(root, "https://gw1.example.com", "sk-grok-1").unwrap();

        // Add second provider manually.
        let mut ctx = WriteContext::open(root.to_path_buf(), false).unwrap();
        let _ = ctx
            .store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("Second".to_string()),
                    base_url: "https://gw2.example.com".to_string(),
                    api_key: Secret::new("sk-grok-2"),
                    egress: EgressSetting::inherit(),
                    source: "manual".to_string(),
                },
                false,
                None,
            )
            .unwrap();
        ctx.commit().unwrap();

        // Re-running init-grok for gw1 updates gw1 in place while preserving Second.
        let session =
            InitGrokSession::prepare(root, "https://gw1.example.com", "sk-grok-1-new", None)
                .unwrap();
        let committed = session.commit(None).unwrap();
        assert_eq!(committed.providers.len(), 2);
        let active = committed.active_provider().unwrap();
        assert_eq!(active.base_url, "https://gw1.example.com");
        assert_eq!(active.api_key.expose(), "sk-grok-1-new");
    }

    #[test]
    fn cli_parser_rejects_option_as_api_key_and_parses_all_subcommands() {
        let s = |vals: &[&str]| vals.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();

        assert!(matches!(
            parse(&s(&["list"])).unwrap(),
            GrokProviderCommand::List { json: false }
        ));
        assert!(matches!(
            parse(&s(&["list", "--json"])).unwrap(),
            GrokProviderCommand::List { json: true }
        ));
        assert!(matches!(
            parse(&s(&["use", "Main"])).unwrap(),
            GrokProviderCommand::Use(r) if r == "Main"
        ));
        assert!(matches!(
            parse(&s(&["rm", "gk_0123456789ab"])).unwrap(),
            GrokProviderCommand::Rm(r) if r == "gk_0123456789ab"
        ));
        let added = match parse(&s(&[
            "add",
            "--name",
            "Primary",
            "--base-url",
            "https://gw.example.com",
            "--api-key",
            "sk-grok-key",
            "--egress",
            "direct",
            "--use",
        ]))
        .unwrap()
        {
            GrokProviderCommand::Add(a) => a,
            other => panic!("unexpected: {other:?}"),
        };
        assert_eq!(added.name.as_deref(), Some("Primary"));
        assert_eq!(added.base_url.as_deref(), Some("https://gw.example.com"));
        assert_eq!(
            added.api_key.as_ref().map(|k| k.expose()),
            Some("sk-grok-key")
        );
        assert!(added.activate);

        // Missing value for --api-key before another option must fail!
        assert!(parse(&s(&["edit", "Main", "--api-key", "--egress", "direct",])).is_err());
        // Empty edit rejected.
        assert!(parse(&s(&["edit", "Main"])).is_err());
    }

    #[test]
    fn evaluate_receipt_enforces_run_id_and_prioritizes_errors() {
        let base = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: Some("run-1".to_string()),
            applied_active: Some("gk_0123456789ab".to_string()),
            applied_revision: 2,
            store_sha256: Some("abc".to_string()),
            attempted_revision: Some(2),
            attempted_digest: Some("abc".to_string()),
            pid: 1,
            listen: Some("127.0.0.1:41234".to_string()),
            status: "active".to_string(),
            error: None,
            updated_at: String::new(),
        };
        assert_eq!(
            evaluate_receipt(
                &base,
                "127.0.0.1:41234",
                Some("run-1"),
                2,
                "gk_0123456789ab",
                "abc"
            ),
            Some(GrokWaitOutcome::Applied)
        );
        // Wrong or missing run_id rejected (fail-closed).
        assert_eq!(
            evaluate_receipt(
                &base,
                "127.0.0.1:41234",
                Some("run-2"),
                2,
                "gk_0123456789ab",
                "abc"
            ),
            None
        );
        // Error on target digest fails fast as Refused.
        let mut refused = base.clone();
        refused.error = Some("invalid url".to_string());
        refused.attempted_digest = Some("def".to_string());
        refused.attempted_revision = Some(3);
        assert_eq!(
            evaluate_receipt(
                &refused,
                "127.0.0.1:41234",
                Some("run-1"),
                3,
                "gk_0123456789ab",
                "def"
            ),
            Some(GrokWaitOutcome::Refused("invalid url".to_string()))
        );
        // Superseded revision detected.
        assert_eq!(
            evaluate_receipt(
                &base,
                "127.0.0.1:41234",
                Some("run-1"),
                1,
                "gk_0123456789ab",
                "old"
            ),
            Some(GrokWaitOutcome::Superseded { revision: 2 })
        );
        // Stale `broken` receipt from an older digest/revision MUST NOT
        // prematurely refuse a newer valid write while waiting for reload.
        let stale_broken = SimpleAppliedReceipt {
            schema_version: SCHEMA_V1,
            run_id: Some("run-1".to_string()),
            applied_active: None,
            applied_revision: 0,
            store_sha256: None,
            attempted_revision: Some(1),
            attempted_digest: Some("old-corrupt-digest".to_string()),
            pid: 1,
            listen: Some("127.0.0.1:41234".to_string()),
            status: "broken".to_string(),
            error: Some("grok-providers.json is corrupt".to_string()),
            updated_at: String::new(),
        };
        assert_eq!(
            evaluate_receipt(
                &stale_broken,
                "127.0.0.1:41234",
                Some("run-1"),
                2,
                "gk_0123456789ab",
                "new-valid-digest"
            ),
            None
        );
        // Even if the rebuilt store happens to share revision 1 with a new digest,
        // a broken receipt bearing the old digest is still ignored as stale.
        assert_eq!(
            evaluate_receipt(
                &stale_broken,
                "127.0.0.1:41234",
                Some("run-1"),
                1,
                "gk_0123456789ab",
                "new-valid-digest"
            ),
            None
        );
        // A broken receipt whose attempted digest DOES match the target still fails fast.
        assert_eq!(
            evaluate_receipt(
                &stale_broken,
                "127.0.0.1:41234",
                Some("run-1"),
                1,
                "gk_0123456789ab",
                "old-corrupt-digest"
            ),
            Some(GrokWaitOutcome::Refused(
                "grok-providers.json is corrupt".to_string()
            ))
        );
    }

    #[test]
    fn init_grok_session_quarantines_grok_specific_corrupt_url_with_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Write a store that passes generic `simple::load` (valid JSON & https URL)
        // but violates Grok's root-only base_url rule (`https://gateway.example/v1`).
        let bad_store = serde_json::json!({
            "schema_version": SCHEMA_V1,
            "revision": 1,
            "active_id": "gk_0123456789ab",
            "providers": [
                {
                    "id": "gk_0123456789ab",
                    "name": "BadPath",
                    "base_url": "https://gateway.example/v1",
                    "api_key": "sk-grok-old-bad",
                    "egress": { "mode": "inherit" },
                    "source": "manual",
                    "created_at": "2026-12-30T00:00:00Z",
                    "updated_at": "2026-12-30T00:00:00Z"
                }
            ]
        });
        private_file::write(
            &SPEC.store_path(root),
            &serde_json::to_vec_pretty(&bad_store).unwrap(),
        )
        .unwrap();

        let session =
            InitGrokSession::prepare(root, "https://good-gw.example.com", "sk-grok-good", None)
                .unwrap();
        let rebuilt = session.commit(None).unwrap();
        assert_eq!(rebuilt.providers.len(), 1);
        assert_eq!(rebuilt.providers[0].base_url, "https://good-gw.example.com");
        assert_eq!(rebuilt.providers[0].api_key.expose(), "sk-grok-good");

        // Verify the corrupt file was quarantined alongside the rebuilt store.
        let quarantined = fs::read_dir(root).unwrap().filter_map(|e| e.ok()).any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("grok-providers.json.corrupt-")
        });
        assert!(
            quarantined,
            "expected quarantined grok-providers.json.corrupt-* file"
        );
    }

    #[test]
    fn route_runtime_hot_reloads_and_syncs_endpoint_before_active_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act = gw::commit_gateway_mode(root, "https://gw1.example.com", "sk-grok-1").unwrap();
        let desired = gw::GrokDesiredEndpoint {
            mode: GrokMode::Gateway,
            generation: act.generation,
            config_digest: Some(act.config_digest.clone()),
        };
        let listen: SocketAddr = "127.0.0.1:41666".parse().unwrap();
        let owner_id =
            match gw::publish_endpoint_owned(root, listen, "127.0.0.1:38443", &desired, None) {
                gw::PublishOutcome::Published { owner_id } => owner_id,
                other => panic!("unexpected publish: {other:?}"),
            };
        let gw_store = gw::read_gateway_strict(root).unwrap().unwrap();
        let rt = GrokRouteRuntime::for_gateway(
            root.to_path_buf(),
            Some("127.0.0.1:38443".parse().unwrap()),
            gw_store.active.unwrap(),
            act.config_digest.clone(),
        );
        rt.set_run_id("run-test-1".to_string());
        rt.set_endpoint_owner(owner_id.clone(), None);
        rt.bound(&listen.to_string());

        // Lazy migration happened automatically and receipt is active!
        assert!(SPEC.store_path(root).exists());
        match rt.snapshot() {
            GrokResolvedRoute::Active(active) => {
                assert_eq!(active.base_url, "https://gw1.example.com");
                assert_eq!(active.api_key.as_str(), "sk-grok-1");
                assert_eq!(active.generation, 1);
            }
            other => panic!("expected Active, got {other:?}"),
        }

        // Hot-switch to gw2 via WriteContext.
        let mut ctx = WriteContext::open(root.to_path_buf(), true).unwrap();
        let id2 = ctx
            .store
            .add(
                &SPEC,
                SimpleProviderInput {
                    name: Some("GW2".to_string()),
                    base_url: "https://gw2.example.com".to_string(),
                    api_key: Secret::new("sk-grok-2"),
                    egress: EgressSetting::parse("direct").unwrap(),
                    source: "manual".to_string(),
                },
                true,
                None,
            )
            .unwrap();
        let outcome = ctx.commit().unwrap();
        let projected = outcome.projected.unwrap();

        // Poll picks up gw2, updates memory route, syncs grok-endpoint.json, and writes active receipt!
        rt.poll_once();
        match rt.snapshot() {
            GrokResolvedRoute::Active(active) => {
                assert_eq!(active.provider_id, id2);
                assert_eq!(active.base_url, "https://gw2.example.com");
                assert_eq!(active.api_key.as_str(), "sk-grok-2");
                assert_eq!(active.generation, projected.generation);
                assert_eq!(active.config_digest, projected.config_digest);
            }
            other => panic!("expected Active gw2, got {other:?}"),
        }
        let ep = gw::read_endpoint(root).unwrap();
        assert_eq!(ep.owner_id, owner_id);
        assert_eq!(ep.generation, projected.generation);
        assert_eq!(
            ep.config_digest.as_deref(),
            Some(projected.config_digest.as_str())
        );

        let receipt = simple::read_receipt(&SPEC, root).unwrap().unwrap();
        assert_eq!(receipt.status, "active");
        assert_eq!(receipt.applied_active.as_deref(), Some(id2.as_str()));
        assert_eq!(receipt.run_id.as_deref(), Some("run-test-1"));

        rt.retire();
    }
}
