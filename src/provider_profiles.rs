//! Provider profiles: the opt-in feature switch, and the routes the local
//! proxy builds from the provider store (the active profile's provider, the
//! local secret and the legacy grants), the read-only poller that applies a
//! saved change while the proxy runs, the receipt
//! (`providers.applied.json`) and the trusted floor, the inbound credential
//! check on the Claude Code main entry and the Claude Desktop guard.
//!
//! A distribution turns the feature on through `run_with`; with it off
//! nothing in this module runs and the kernel behaves exactly as before.
//! Text here takes the program name as a positional argument ([`bin`]).

use crate::brand::BRAND;
use crate::model_map::plan::{ModelPlan, Operation, RoutePlan, plan as model_plan};
use crate::model_map::{MappingProfile, Tier as MapTier};
use crate::provider_store::{
    self as store, AppliedBlock, AuthStyle, FloorCheck, Loaded, Provider, Receipt, RefusedBlock,
    Store, StoreCtx, Template, Trusted, sha256_bytes, sha256_hex,
};
use crate::upstream_proxy::EgressChoice;
use anyhow::{Result, bail};
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Optional kernel features a distribution's entry point turns on
/// (`run_with`). `Features::none()` is the behavior of `run`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Features {
    pub(crate) provider_profiles: bool,
    /// Hosts of the Gateways the distribution's own installer configures
    /// that read gzip request bodies (provider profiles only; see
    /// [`accepts_gzip_request_bodies`]).
    pub(crate) gzip_request_hosts: &'static [&'static str],
}

impl Features {
    /// No optional feature.
    pub const fn none() -> Self {
        Self {
            provider_profiles: false,
            gzip_request_hosts: &[],
        }
    }

    /// Several Claude Code providers and profiles, a local secret in the
    /// Claude settings, and the `provider` / `profile` commands. Only for a
    /// distribution without a Gateway extension.
    pub const fn provider_profiles() -> Self {
        Self {
            provider_profiles: true,
            gzip_request_hosts: &[],
        }
    }

    /// With provider profiles: the provider `init` creates for a Gateway on
    /// one of `hosts` (exact host names) receives a request Claude Code
    /// compressed as gzip, never a plain copy. Every other provider receives
    /// plain bodies (Claude Code never compresses for a custom base URL).
    pub const fn with_gzip_request_hosts(self, hosts: &'static [&'static str]) -> Self {
        Self {
            gzip_request_hosts: hosts,
            ..self
        }
    }
}

static FEATURES: OnceLock<Features> = OnceLock::new();

/// Installs the features once per process; another set is refused.
pub(crate) fn install(features: Features) -> Result<()> {
    install_into(&FEATURES, features)
}

fn install_into(slot: &OnceLock<Features>, features: Features) -> Result<()> {
    if *slot.get_or_init(|| features) != features {
        bail!("this process already runs with other kernel features");
    }
    Ok(())
}

/// Whether provider profiles are on in this process.
pub(crate) fn enabled() -> bool {
    FEATURES
        .get()
        .is_some_and(|features| features.provider_profiles)
}

/// The installed [`Features::with_gzip_request_hosts`] (none before an
/// install; tests may set their own on the current thread).
fn gzip_request_hosts() -> &'static [&'static str] {
    #[cfg(test)]
    if let Some(hosts) = TEST_GZIP_REQUEST_HOSTS.with(std::cell::Cell::get) {
        return hosts;
    }
    FEATURES
        .get()
        .map_or(&[], |features| features.gzip_request_hosts)
}

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_GZIP_REQUEST_HOSTS: std::cell::Cell<Option<&'static [&'static str]>> =
        const { std::cell::Cell::new(None) };
}

/// Whether `provider` receives gzip request bodies as gzip: only the
/// provider `init` created (its one-click source; its address is locked
/// to the one init wrote) for a Gateway on one of `hosts`. Derived from
/// the stored provider, never stored: an older version reading the store
/// sees nothing new, an edit cannot drop it, and existing stores need no
/// migration.
pub(crate) fn accepts_gzip_request_bodies(provider: &Provider, hosts: &[&str]) -> bool {
    provider.source.slot() == Some(provider.base_url.as_str())
        && url::Url::parse(&provider.base_url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
            .is_some_and(|host| hosts.iter().any(|candidate| host == *candidate))
}

/// The program name, for profile text (a positional argument, never a
/// named brand placeholder).
pub(crate) fn bin() -> &'static str {
    BRAND.binary_name
}

/// Largest inbound credential accepted (also the stored credential bound).
pub(crate) const MAX_CREDENTIAL_BYTES: usize = 4096;

/// Status of the store the proxy loaded at startup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum StoreStatus {
    /// Profiles provably never enabled here: requests keep today's behavior.
    Inactive,
    /// No loadable store, but evidence (or no proof) that profiles were on.
    Unknown,
    /// A local secret exists and no profile is selected.
    NoActiveProfile,
    Active,
    /// The store could not be loaded (unreadable, corrupt, future schema).
    Broken(String),
}

impl StoreStatus {
    /// The receipt's `status` value.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Inactive => "inactive",
            Self::Unknown => "unknown",
            Self::NoActiveProfile => "no_active_profile",
            Self::Active => "active",
            Self::Broken(_) => "broken",
        }
    }

    pub(crate) fn label(&self) -> String {
        match self {
            Self::Inactive => "inactive".to_string(),
            Self::Unknown => "unknown".to_string(),
            Self::NoActiveProfile => "no_active_profile".to_string(),
            Self::Active => "active".to_string(),
            Self::Broken(reason) => format!("broken ({reason})"),
        }
    }
}

/// The upstream of one provider, fixed for a request until its response
/// ends.
pub(crate) struct ProviderRoute {
    pub(crate) provider_id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) credential: Zeroizing<String>,
    pub(crate) auth_style: AuthStyle,
    pub(crate) egress: EgressChoice,
    /// A gzip request body is sent to it as gzip
    /// ([`accepts_gzip_request_bodies`]).
    pub(crate) accepts_gzip: bool,
}

impl std::fmt::Debug for ProviderRoute {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ProviderRoute")
            .field("provider_id", &self.provider_id)
            .field("base_url", &self.base_url)
            .field("credential", &"[redacted]")
            .field("auth_style", &self.auth_style)
            .field("accepts_gzip", &self.accepts_gzip)
            .finish_non_exhaustive()
    }
}

/// The active profile's mapping and the route of every provider its tiers
/// send to, all from one store.
pub(crate) struct ActiveMapping {
    pub(crate) profile_name: String,
    pub(crate) mapping: MappingProfile,
    routes: HashMap<String, Arc<ProviderRoute>>,
}

/// Routes built from one store.
pub(crate) struct ActiveRoutes {
    pub(crate) status: StoreStatus,
    pub(crate) revision: u64,
    /// The store these routes come from (`None` without a store).
    pub(crate) store_id: Option<String>,
    /// SHA-256 of that store's bytes.
    pub(crate) digest: Option<String>,
    pub(crate) active_profile: Option<String>,
    /// The active profile's default tier ("other").
    pub(crate) active: Option<Arc<ProviderRoute>>,
    /// The active profile's tiers (present exactly when `active` is).
    pub(crate) mapping: Option<Arc<ActiveMapping>>,
    secret_sha256: Option<[u8; 32]>,
    /// The secret a `rotate-secret` commit replaced (the store's
    /// `rotated_from`); only that one gets a grace when applied.
    rotated_from: Option<[u8; 32]>,
    /// The local secret this store replaced (`rotate-secret`), still
    /// accepted until the instant: Claude Code re-reads settings.json only
    /// every few seconds.
    previous_secret: Option<([u8; 32], Instant)>,
    /// SHA-256 of a provider's credential → that provider's own route: only
    /// valid, unambiguous legacy grants.
    legacy: HashMap<[u8; 32], Arc<ProviderRoute>>,
}

impl ActiveRoutes {
    pub(crate) fn with_status(status: StoreStatus) -> Self {
        Self {
            status,
            revision: 0,
            store_id: None,
            digest: None,
            active_profile: None,
            active: None,
            mapping: None,
            secret_sha256: None,
            rotated_from: None,
            previous_secret: None,
            legacy: HashMap::new(),
        }
    }

    /// Routes of a loaded store. `settings_local_token` tells whether the
    /// Claude settings carry a token with the local-secret prefix (a store
    /// without a secret is then not proof that profiles were never on).
    #[cfg(test)]
    pub(crate) fn from_store(store: &Store, settings_local_token: bool) -> Result<Self> {
        Self::from_loaded(store, "", settings_local_token)
    }

    /// [`Self::from_store`] for a store read from disk with `digest`.
    pub(crate) fn from_loaded(
        store: &Store,
        digest: &str,
        settings_local_token: bool,
    ) -> Result<Self> {
        let routes = Self::build(store, settings_local_token)?;
        Ok(Self {
            store_id: Some(store.store_id.clone()),
            digest: (!digest.is_empty()).then(|| digest.to_string()),
            active_profile: store.active.claude.clone(),
            ..routes
        })
    }

    fn build(store: &Store, settings_local_token: bool) -> Result<Self> {
        let gzip_hosts = gzip_request_hosts();
        let route = |id: &str| -> Result<Arc<ProviderRoute>> {
            let provider = store
                .provider(id)
                .ok_or_else(|| anyhow::anyhow!("profile names a missing provider {id}"))?;
            Ok(Arc::new(ProviderRoute {
                provider_id: provider.id.clone(),
                name: provider.name.clone(),
                base_url: provider.base_url.clone(),
                credential: Zeroizing::new(provider.credential.expose().to_string()),
                auth_style: provider.auth_style,
                egress: provider.egress.choice()?,
                accepts_gzip: accepts_gzip_request_bodies(provider, gzip_hosts),
            }))
        };
        let Some(secret) = store.local_secret.as_ref() else {
            let status = if settings_local_token {
                StoreStatus::Unknown
            } else {
                StoreStatus::Inactive
            };
            return Ok(Self {
                revision: store.revision,
                ..Self::with_status(status)
            });
        };
        let mut mapping = None;
        let mut active = None;
        if let Some(profile) = store.active_profile() {
            let tiers = profile.mapping();
            let mut routes = HashMap::new();
            for tier in MapTier::ALL {
                let provider = tiers.effective(tier).provider;
                if !routes.contains_key(provider) {
                    routes.insert(provider.to_string(), route(provider)?);
                }
            }
            active = routes.get(&tiers.default.provider).cloned();
            mapping = Some(Arc::new(ActiveMapping {
                profile_name: profile.name.clone(),
                mapping: tiers,
                routes,
            }));
        }
        let mut legacy = HashMap::new();
        for (digest, provider) in store.unambiguous_grants() {
            legacy.insert(digest, route(provider)?);
        }
        Ok(Self {
            status: if active.is_some() {
                StoreStatus::Active
            } else {
                StoreStatus::NoActiveProfile
            },
            revision: store.revision,
            store_id: None,
            digest: None,
            active_profile: None,
            active,
            mapping,
            secret_sha256: Some(sha256_bytes(secret.expose().as_bytes())),
            rotated_from: store.rotated_from.as_deref().and_then(digest_from_hex),
            previous_secret: None,
            legacy,
        })
    }

    /// Routes of the same store (same id) whose `rotate-secret` commit
    /// replaced exactly `current`'s local secret accept it for
    /// [`PREVIOUS_SECRET_GRACE`] from `now` (when the proxy applies them).
    /// Any other secret change (`--adopt-restored`, `init`) gets none; a
    /// later store with the same secret keeps a window, never extends it.
    fn keep_previous_secret(&mut self, current: &ActiveRoutes, now: Instant) {
        if self.store_id.is_none() || self.store_id != current.store_id {
            return;
        }
        let (Some(new), Some(old)) = (self.secret_sha256, current.secret_sha256) else {
            return;
        };
        self.previous_secret = if new != old {
            // This adoption is the rotation: its marker is new and names
            // exactly the secret the running routes hold.
            (self.rotated_from == Some(old) && current.rotated_from != self.rotated_from)
                .then_some((old, now + PREVIOUS_SECRET_GRACE))
        } else {
            current
                .previous_secret
                .filter(|(previous, until)| *previous != new && now < *until)
        };
    }

    /// Whether `digest` is the replaced local secret, still in its window.
    fn previous_secret_matches(&self, digest: &[u8; 32], now: Instant) -> bool {
        self.previous_secret
            .as_ref()
            .is_some_and(|(previous, until)| now < *until && bool::from(previous.ct_eq(digest)))
    }

    pub(crate) fn legacy_len(&self) -> usize {
        self.legacy.len()
    }

    /// The receipt's `applied` block.
    pub(crate) fn applied(&self) -> AppliedBlock {
        AppliedBlock {
            store_id: self.store_id.clone(),
            revision: self.revision,
            store_sha256: self.digest.clone(),
            active_profile: self.active_profile.clone(),
            status: self.status.code().to_string(),
        }
    }

    fn same_store(&self, store: &Store, digest: &str) -> bool {
        self.store_id.as_deref() == Some(store.store_id.as_str())
            && self.revision == store.revision
            && self.digest.as_deref() == Some(digest)
    }

    pub(crate) fn describe(&self) -> String {
        let mapped = match &self.mapping {
            Some(active) if !active.mapping.is_trivial() => {
                format!(", model mapping on, {} provider(s)", active.routes.len())
            }
            _ => String::new(),
        };
        let active = self
            .active
            .as_ref()
            .map(|route| format!(" ({}, {}{mapped})", route.name, route.base_url))
            .unwrap_or_default();
        format!(
            "{} revision {}{active}; {} legacy grant(s)",
            self.status.label(),
            self.revision,
            self.legacy_len()
        )
    }
}

/// A 64-digit lowercase hex SHA-256 (as the store writes it).
fn digest_from_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut digest = [0u8; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(digest)
}

/// How long the running proxy still accepts a local secret that
/// `rotate-secret` replaced: Claude Code (2.1.326) re-reads settings.json
/// about every 3 s, the poller sees the store within 5 s.
pub(crate) const PREVIOUS_SECRET_GRACE: Duration = Duration::from_secs(30);

/// Fast-path poll interval: a metadata stamp of `providers.json`.
pub(crate) const POLL_INTERVAL: Duration = Duration::from_millis(500);
/// A full read (digest of the bytes) at least this often, so a change that
/// keeps size and modification time is still seen.
pub(crate) const FORCED_RECHECK: Duration = Duration::from_secs(5);

/// Where the running proxy reads the store, and how it judges it.
pub(crate) struct StoreSource {
    /// The store and the environment it belongs to.
    pub(crate) paths: StoreCtx,
    /// The listener (a provider egress may not point at it).
    pub(crate) listen: Option<SocketAddr>,
    /// This environment's Claude settings (`None` when it cannot be
    /// confirmed): a second trusted record of the local secret.
    pub(crate) settings_path: Option<PathBuf>,
}

/// File metadata compared on the fast path.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Stamp {
    len: u64,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
    #[cfg(unix)]
    inode: (u64, u64, i64, i64),
}

impl Stamp {
    fn read(path: &std::path::Path) -> Option<Self> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        Some(Self {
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
        })
    }
}

#[cfg(test)]
pub(crate) static FAST_PATH_BLIND: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// What the poller and the receipt carry besides the routes.
#[derive(Default)]
struct Ledger {
    /// The highest store this environment applied (only moves forward).
    trusted: Option<Trusted>,
    last_refused: Option<RefusedBlock>,
    pending_journal: bool,
    listen: String,
    stamp: Option<Stamp>,
    last_full: Option<Instant>,
    /// A full check on the next tick (after a refusal).
    recheck: bool,
    /// The receipt last written (without `written_at`).
    published: Option<Receipt>,
    publish_error: bool,
    /// `providers.applied.lock`, held exclusively while this process lives:
    /// only its holder writes the receipt, and routes are enabled only by
    /// the holder (after its floor is on disk).
    writer: Option<std::fs::File>,
    writer_wait_logged: bool,
    /// Why `providers.applied.lock` could not be taken (not "held by
    /// another process").
    writer_error: Option<String>,
    /// Set once, by `retire`: this runtime never takes the writer lock,
    /// applies or writes anything again.
    retired: bool,
}

/// What the first apply after binding established (§2.4 of the single
/// service design): whether the environment may count as running.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Bound {
    /// This process holds `providers.applied.lock`, applied the store and
    /// published its receipt by the usual rules.
    Active,
    /// It holds the lock and profiles are lawfully not enabled here (never
    /// enabled, or nothing to route): no receipt is written for it.
    Inactive,
    /// Another process of this environment still holds the lock.
    WriterWait,
    /// The lock cannot be taken, the store is unknown or broken, its
    /// receipt could not be written, or the runtime was retired.
    Refused(String),
}

/// Provider profiles in a running proxy: the routes of the applied store,
/// swapped by the poller. A request takes one snapshot at route selection
/// and keeps it until its response ends.
pub(crate) struct ProfileRuntime {
    routes: RwLock<Arc<ActiveRoutes>>,
    /// Why Claude Desktop requests that carry the route credential are
    /// refused, if they are (computed once at startup).
    pub(crate) desktop_block: Option<String>,
    run_id: String,
    user: String,
    ledger: Mutex<Ledger>,
    source: Option<StoreSource>,
    /// The single service: its generation's retirement, seen at once by
    /// every step that takes the lock or writes (before `retire`).
    retirement: std::sync::OnceLock<Box<dyn Fn() -> bool + Send + Sync>>,
}

/// The startup result the runtime is built from (§2.3).
pub(crate) struct StartupState {
    pub(crate) routes: ActiveRoutes,
    pub(crate) trusted: Option<Trusted>,
    pub(crate) last_refused: Option<RefusedBlock>,
    pub(crate) pending_journal: bool,
}

impl ProfileRuntime {
    /// Tests: a runtime without a store on disk.
    #[cfg(test)]
    pub(crate) fn new(routes: ActiveRoutes, desktop_block: Option<String>) -> Self {
        Self::started(
            StartupState {
                routes,
                trusted: None,
                last_refused: None,
                pending_journal: false,
            },
            desktop_block,
            None,
        )
    }

    pub(crate) fn started(
        startup: StartupState,
        desktop_block: Option<String>,
        source: Option<StoreSource>,
    ) -> Self {
        // With a store on disk, nothing is enabled before this process holds
        // the receipt lock and re-read the floor and the store (bound()):
        // until then requests get Unknown (503, retried).
        let routes = if source.is_some() {
            ActiveRoutes::with_status(StoreStatus::Unknown)
        } else {
            startup.routes
        };
        Self {
            routes: RwLock::new(Arc::new(routes)),
            desktop_block,
            run_id: uuid::Uuid::new_v4().to_string(),
            user: store::current_user(),
            ledger: Mutex::new(Ledger {
                trusted: startup.trusted,
                last_refused: startup.last_refused,
                pending_journal: startup.pending_journal,
                ..Ledger::default()
            }),
            source,
            retirement: std::sync::OnceLock::new(),
        }
    }

    /// The routes in effect now (one snapshot per request).
    pub(crate) fn snapshot(&self) -> Arc<ActiveRoutes> {
        Arc::clone(
            &self
                .routes
                .read()
                .unwrap_or_else(|error| error.into_inner()),
        )
    }

    /// This run's id (the state path and the receipt name it).
    pub(crate) fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Tests: what the poller does on an accepted store.
    #[cfg(test)]
    pub(crate) fn replace_routes(&self, routes: ActiveRoutes) {
        self.swap(routes);
    }

    fn swap(&self, routes: ActiveRoutes) {
        *self
            .routes
            .write()
            .unwrap_or_else(|error| error.into_inner()) = Arc::new(routes);
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.ledger
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn receipt_with(&self, ledger: &Ledger) -> Receipt {
        self.compose(
            ledger,
            self.snapshot().applied(),
            ledger.trusted.clone(),
            ledger.last_refused.clone(),
        )
    }

    fn compose(
        &self,
        ledger: &Ledger,
        applied: AppliedBlock,
        trusted: Option<Trusted>,
        last_refused: Option<RefusedBlock>,
    ) -> Receipt {
        Receipt {
            schema: 1,
            run_id: self.run_id.clone(),
            pid: std::process::id(),
            listen: ledger.listen.clone(),
            user: self.user.clone(),
            applied,
            trusted,
            last_refused,
            pending_journal: ledger.pending_journal,
            written_at: String::new(),
        }
    }

    /// Writes `content` as the receipt (atomically); the ledger remembers
    /// what was written only when the write succeeded.
    fn persist(&self, source: &StoreSource, ledger: &mut Ledger, content: Receipt) -> Result<()> {
        if self.is_retired(ledger) {
            bail!("this proxy generation was retired");
        }
        if ledger.writer.is_none() {
            bail!("this process does not hold {}", store::APPLIED_LOCK_FILE);
        }
        // Never a lower floor of the same store than the one on disk.
        if let Ok(Some(disk)) = store::read_receipt(&source.paths)
            && let (Some(on_disk), Some(writing)) = (&disk.trusted, &content.trusted)
            && on_disk.store_id == writing.store_id
            && on_disk.revision > writing.revision
        {
            ledger.trusted = Some(on_disk.clone());
            ledger.recheck = true;
            bail!(
                "the receipt on disk already records revision {}",
                on_disk.revision
            );
        }
        let mut receipt = content.clone();
        receipt.written_at = chrono::Utc::now()
            .format("%Y-%m-%dT%H:%M:%S%.3fZ")
            .to_string();
        let written = receipt.to_bytes().and_then(|bytes| {
            crate::private_file::write(&store::receipt_path(&source.paths), &bytes)
        });
        match written {
            Ok(()) => {
                ledger.published = Some(content);
                ledger.publish_error = false;
                Ok(())
            }
            Err(error) => {
                if !ledger.publish_error {
                    svc_log!("provider store: could not write the receipt: {error:#}");
                }
                ledger.publish_error = true;
                Err(error)
            }
        }
    }

    /// The floor only moves forward: a floor on disk that is a later
    /// revision of the same store than the one in memory (written by an
    /// earlier run after this one read it) is taken over, never
    /// overwritten.
    fn merge_disk_floor(source: &StoreSource, ledger: &mut Ledger) {
        let Ok(Some(receipt)) = store::read_receipt(&source.paths) else {
            return;
        };
        let Some(disk) = receipt.trusted else {
            return;
        };
        let ahead = match &ledger.trusted {
            None => true,
            Some(memory) => disk.store_id == memory.store_id && disk.revision > memory.revision,
        };
        if ahead {
            ledger.trusted = Some(disk);
        }
    }

    /// The authenticated state path's answer (a subset of the receipt).
    pub(crate) fn state_body(&self) -> Vec<u8> {
        let ledger = self.ledger();
        let response = store::StateResponse {
            schema: 1,
            run_id: self.run_id.clone(),
            user: self.user.clone(),
            applied: self.snapshot().applied(),
            last_refused: ledger.last_refused.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&response).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// The capabilities path's answer (§2.4): the store schemas this proxy
    /// reads, its user and its run.
    pub(crate) fn capabilities_body(&self) -> Vec<u8> {
        let response = store::Capabilities {
            capabilities: store::CAPABILITIES_VERSION,
            store_schemas: vec![store::SCHEMA_V1, store::SCHEMA_V2],
            user: self.user.clone(),
            run_id: self.run_id.clone(),
        };
        let mut bytes = serde_json::to_vec_pretty(&response).unwrap_or_default();
        bytes.push(b'\n');
        bytes
    }

    /// Takes `providers.applied.lock` (exclusive, kept for the life of the
    /// process). On taking it, the floor on disk becomes this process's
    /// floor (only holders write it, and only forward), and a full check
    /// follows. `false` while another process of this environment holds it.
    fn acquire_writer(&self, source: &StoreSource, ledger: &mut Ledger) -> bool {
        if self.is_retired(ledger) {
            return false;
        }
        if ledger.writer.is_some() {
            return true;
        }
        let path = source.paths.dir.join(store::APPLIED_LOCK_FILE);
        let locked = crate::private_file::open_lock(&path).and_then(|file| match file.try_lock() {
            Ok(()) => Ok(Some(file)),
            Err(std::fs::TryLockError::WouldBlock) => Ok(None),
            Err(std::fs::TryLockError::Error(error)) => Err(error.into()),
        });
        match locked {
            Ok(Some(file)) => {
                ledger.writer = Some(file);
                ledger.writer_error = None;
                if let Ok(Some(receipt)) = store::read_receipt(&source.paths)
                    && let Some(floor) = receipt.trusted
                {
                    ledger.trusted = Some(floor);
                }
                ledger.recheck = true;
                if ledger.writer_wait_logged {
                    svc_log!("provider store: took over {}", store::APPLIED_LOCK_FILE);
                }
                true
            }
            Ok(None) => {
                ledger.writer_error = None;
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "provider store: another proxy of this environment still holds {}; Claude requests get 503 until it exits",
                        store::APPLIED_LOCK_FILE
                    );
                }
                ledger.writer_wait_logged = true;
                false
            }
            Err(error) => {
                ledger.writer_error = Some(format!(
                    "cannot lock {}: {error:#}",
                    store::APPLIED_LOCK_FILE
                ));
                if !ledger.writer_wait_logged {
                    svc_log!(
                        "provider store: cannot lock {}: {error:#}; Claude requests get 503",
                        store::APPLIED_LOCK_FILE
                    );
                }
                ledger.writer_wait_logged = true;
                false
            }
        }
    }

    /// After a successful bind: records the listener, takes the receipt
    /// lock, re-reads the floor and the store on disk and enables routes
    /// only once their floor is written (blocking file I/O).
    pub(crate) fn bound(&self, listen: &str) -> Bound {
        self.ledger().listen = listen.to_string();
        self.poll_once();
        self.bound_state()
    }

    /// What `bound` would report now (the poller may have taken the lock
    /// since).
    pub(crate) fn bound_state(&self) -> Bound {
        if self.source.is_none() {
            return Bound::Active;
        }
        let ledger = self.ledger();
        if self.is_retired(&ledger) {
            return Bound::Refused("retired".to_string());
        }
        if ledger.writer.is_none() {
            return match &ledger.writer_error {
                Some(error) => Bound::Refused(error.clone()),
                None => Bound::WriterWait,
            };
        }
        let published = ledger.published.is_some() && !ledger.publish_error;
        drop(ledger);
        let status = self.snapshot().status.clone();
        match status {
            // Lawfully not enabled: no receipt by design.
            StoreStatus::Inactive => Bound::Inactive,
            // Applied and recorded by the usual rules.
            StoreStatus::Active | StoreStatus::NoActiveProfile if published => Bound::Active,
            StoreStatus::Active | StoreStatus::NoActiveProfile => {
                Bound::Refused("the provider receipt could not be written".to_string())
            }
            // Evidence of profiles but no store, a store that cannot be
            // applied, a refused recovery: never counted as serving.
            other => Bound::Refused(format!("provider store {}", other.label())),
        }
    }

    /// Ties this runtime to its generation's retirement: once `retired`
    /// says so, it takes no lock and writes nothing, as after `retire`.
    pub(crate) fn watch_retirement(&self, retired: impl Fn() -> bool + Send + Sync + 'static) {
        let _ = self.retirement.set(Box::new(retired));
    }

    fn is_retired(&self, ledger: &Ledger) -> bool {
        ledger.retired || self.retirement.get().is_some_and(|retired| retired())
    }

    /// Ends this runtime for good (§2.4 step 3): inside the ledger's lock,
    /// marks it retired and releases `providers.applied.lock`, so a poller
    /// tick already under way can neither take the lock again nor apply or
    /// write anything. The caller then awaits the poller.
    pub(crate) fn retire(&self) {
        let mut ledger = self.ledger();
        ledger.retired = true;
        ledger.writer = None;
    }

    /// One poller tick (blocking file I/O; read-only except the receipt).
    pub(crate) fn poll_once(&self) {
        let Some(source) = &self.source else {
            return;
        };
        if self.is_retired(&self.ledger()) {
            return;
        }
        if !self.acquire_writer(source, &mut self.ledger()) {
            return;
        }
        let stamp = Stamp::read(&source.paths.store);
        let full = {
            let ledger = self.ledger();
            #[cfg(test)]
            let changed =
                ledger.stamp != stamp && !FAST_PATH_BLIND.load(std::sync::atomic::Ordering::SeqCst);
            #[cfg(not(test))]
            let changed = ledger.stamp != stamp;
            // While profiles count as never enabled (Preserve), the proof is
            // re-derived on every tick: evidence may appear without any
            // change to providers.json.
            ledger.recheck
                || changed
                || self.snapshot().status == StoreStatus::Inactive
                // Refused against the settings token (no floor yet): that
                // file can change without providers.json changing.
                || (ledger.trusted.is_none() && ledger.last_refused.is_some())
                || ledger
                    .last_full
                    .is_none_or(|last| last.elapsed() >= FORCED_RECHECK)
        };
        if full {
            self.full_check(source, stamp);
        }
        self.publish();
    }

    /// Reads the store through one checked handle, digests and classifies
    /// those bytes, and applies or refuses them (§2.2, §2.5).
    fn full_check(&self, source: &StoreSource, stamp: Option<Stamp>) {
        let read = crate::private_file::read(&source.paths.store, store::MAX_STORE_BYTES);
        let pending_journal = source.paths.journal.exists();
        let current = self.snapshot();
        let mut ledger = self.ledger();
        if self.is_retired(&ledger) {
            return;
        }
        ledger.stamp = stamp;
        ledger.last_full = Some(Instant::now());
        ledger.recheck = false;
        ledger.pending_journal = pending_journal;
        Self::merge_disk_floor(source, &mut ledger);
        let bytes = match read {
            crate::private_file::PrivateRead::Missing => {
                match current.status {
                    // Nothing applied: "never enabled" is a proof about now,
                    // derived on every check. Evidence that appeared (a
                    // journal, a backup, a local-prefix settings token)
                    // ends Preserve; without any, Preserve.
                    _ if current.store_id.is_none() => {
                        let status = if store::never_enabled(&source.paths) {
                            StoreStatus::Inactive
                        } else {
                            StoreStatus::Unknown
                        };
                        if current.status != status {
                            if status == StoreStatus::Unknown {
                                svc_log!(
                                    "provider store: missing, but provider profiles were enabled here; requests get 503 until a store is saved"
                                );
                            }
                            self.swap(ActiveRoutes::with_status(status));
                        }
                    }
                    // Removed after a good apply: the last good routes stay
                    // (removing the file revokes nothing); recorded.
                    _ => {
                        let missing = RefusedBlock {
                            store_id: None,
                            revision: None,
                            store_sha256: None,
                            reason: "missing".to_string(),
                        };
                        if ledger.last_refused.as_ref() != Some(&missing) {
                            svc_log!(
                                "provider store: providers.json is missing; keeping {}",
                                current.describe()
                            );
                            ledger.last_refused = Some(missing);
                        }
                    }
                }
                return;
            }
            crate::private_file::PrivateRead::Unreadable(reason) => {
                self.refuse(&mut ledger, &current, None, "unreadable", &reason);
                return;
            }
            crate::private_file::PrivateRead::Bytes { bytes, .. } => bytes,
        };
        let digest = sha256_hex(&bytes);
        let (store, digest) = match store::classify(&bytes, source.listen) {
            Loaded::Ok(store, digest) => (store, digest),
            Loaded::FutureSchema(_) => {
                self.refuse(
                    &mut ledger,
                    &current,
                    Some((None, digest)),
                    "future_schema",
                    "",
                );
                return;
            }
            other => {
                let detail = other.describe();
                self.refuse(
                    &mut ledger,
                    &current,
                    Some((None, digest)),
                    "corrupt",
                    &detail,
                );
                return;
            }
        };
        // (An Inactive store, one without a local secret, is judged again:
        // its status depends on the settings evidence, which may change.)
        if current.same_store(&store, &digest)
            && current.status != StoreStatus::Inactive
            && ledger.trusted.as_ref() == Some(&Trusted::of(&store, &digest))
        {
            return;
        }
        // Without a floor (none recorded yet), the settings token is the
        // second trusted record.
        let settings = if ledger.trusted.is_none() {
            source
                .settings_path
                .as_deref()
                .and_then(store::settings_secret_sha256)
        } else {
            None
        };
        match store::check_floor(
            &store,
            &digest,
            ledger.trusted.as_ref(),
            settings.as_deref(),
        ) {
            FloorCheck::Restored(kind) => {
                self.refuse(
                    &mut ledger,
                    &current,
                    Some((Some(&store), digest)),
                    kind,
                    "",
                );
            }
            FloorCheck::Accept => {
                let local = source
                    .settings_path
                    .as_deref()
                    .is_none_or(|path| store::settings_has_local_token(path).unwrap_or(true));
                match ActiveRoutes::from_loaded(&store, &digest, local) {
                    Ok(mut routes) => {
                        routes.keep_previous_secret(&current, Instant::now());
                        // The new floor is on disk before anything (the
                        // routes, the state path) reports it: a revision
                        // the proxy confirmed is never above the floor a
                        // writer or the next start reads. A failed write
                        // applies nothing; the next tick tries again.
                        let trusted = Trusted::of(&store, &digest);
                        let content =
                            self.compose(&ledger, routes.applied(), Some(trusted.clone()), None);
                        if let Err(error) = self.persist(source, &mut ledger, content) {
                            svc_log!(
                                "provider store: not applied (revision {}): {error:#}; keeping {}",
                                store.revision,
                                current.describe()
                            );
                            ledger.recheck = true;
                            // Leaving Preserve is decided by the state just
                            // computed (a local secret, or settings evidence
                            // for a store without one): never Preserve while
                            // it cannot be applied.
                            if current.status == StoreStatus::Inactive
                                && routes.status != StoreStatus::Inactive
                            {
                                self.swap(ActiveRoutes::with_status(StoreStatus::Unknown));
                            }
                            return;
                        }
                        svc_log!("provider store: applied {}", routes.describe());
                        self.swap(routes);
                        ledger.trusted = Some(trusted);
                        ledger.last_refused = None;
                    }
                    Err(error) => {
                        let detail = format!("{error:#}");
                        self.refuse(
                            &mut ledger,
                            &current,
                            Some((Some(&store), digest)),
                            "corrupt",
                            &detail,
                        );
                    }
                }
            }
        }
    }

    /// Keeps the routes in effect (a proxy without a store yet reports it
    /// broken) and records the refusal.
    fn refuse(
        &self,
        ledger: &mut Ledger,
        current: &ActiveRoutes,
        seen: Option<(Option<&Store>, String)>,
        reason: &'static str,
        detail: &str,
    ) {
        let (store_id, revision, store_sha256) = match seen {
            Some((Some(store), digest)) => (
                Some(store.store_id.clone()),
                Some(store.revision),
                Some(digest),
            ),
            Some((None, digest)) => (None, None, Some(digest)),
            None => (None, None, None),
        };
        let refused = RefusedBlock {
            store_id,
            revision,
            store_sha256,
            reason: reason.to_string(),
        };
        // A store now exists: never fall back to Preserve (also when this
        // refusal was already recorded, for example at startup).
        if matches!(current.status, StoreStatus::Unknown | StoreStatus::Inactive) {
            let broken = match reason {
                "revision_regressed" | "store_replaced" | "digest_conflict" => "store_restored",
                other => other,
            };
            self.swap(ActiveRoutes::with_status(StoreStatus::Broken(
                broken.to_string(),
            )));
        }
        if ledger.last_refused.as_ref() == Some(&refused) {
            return;
        }
        let detail = if detail.is_empty() {
            String::new()
        } else {
            format!(" ({detail})")
        };
        svc_log!(
            "provider store: not applied: {reason}{detail}; keeping {}",
            current.describe()
        );
        ledger.last_refused = Some(refused);
        ledger.recheck = true;
    }

    /// Writes the receipt when its content changed, or when the file is
    /// missing or names another run (republish). Never while profiles were
    /// provably never enabled and nothing was ever applied (the receipt is
    /// itself evidence that they were).
    fn publish(&self) {
        let Some(source) = &self.source else {
            return;
        };
        let mut ledger = self.ledger();
        if self.is_retired(&ledger) || ledger.writer.is_none() {
            return;
        }
        Self::merge_disk_floor(source, &mut ledger);
        let content = self.receipt_with(&ledger);
        if content.applied.status == "inactive" && content.trusted.is_none() {
            return;
        }
        // The file on disk, compared in full (a stale copy with this run's
        // id is repaired too).
        let on_disk = store::read_receipt(&source.paths)
            .ok()
            .flatten()
            .map(|mut receipt| {
                receipt.written_at = String::new();
                receipt
            });
        if ledger.published.as_ref() == Some(&content) && on_disk.as_ref() == Some(&content) {
            return;
        }
        let _ = self.persist(source, &mut ledger, content);
    }

    /// Runs the poller until the returned handle is aborted (dropped by
    /// the listener loop when the proxy stops).
    pub(crate) fn spawn_poller(self: &Arc<Self>) -> Option<tokio::task::JoinHandle<()>> {
        self.source.as_ref()?;
        let runtime = Arc::clone(self);
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let runtime = Arc::clone(&runtime);
                let _ = tokio::task::spawn_blocking(move || runtime.poll_once()).await;
            }
        }))
    }
}

impl ProfileRuntime {
    /// The poller of a single-service generation: ticks until `stop` turns
    /// true, then returns once the tick under way (its blocking work
    /// included) has finished; never two ticks at a time. `blocking` bounds
    /// the environment's costly blocking work. A tick that panicked ends
    /// the poller with an error (the generation fails) instead of being
    /// ignored.
    pub(crate) fn spawn_poller_until(
        self: &Arc<Self>,
        mut stop: tokio::sync::watch::Receiver<bool>,
        blocking: Arc<tokio::sync::Semaphore>,
    ) -> Option<tokio::task::JoinHandle<std::result::Result<(), String>>> {
        self.source.as_ref()?;
        let runtime = Arc::clone(self);
        Some(crate::local_proxy::generation::spawn_env(async move {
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
                    .map_err(|error| format!("provider store poller failed: {error}"))?;
            }
        }))
    }
}

/// What the main entry does with a forwarded Claude request.
#[derive(Debug)]
pub(crate) enum MainDecision {
    /// Profiles never enabled: today's behavior.
    Preserve,
    /// The credential is accepted; [`Grant::pin`] fixes the request's plan.
    Forward(Grant),
    /// Answered locally, never forwarded.
    Reply {
        status: u16,
        body: Vec<u8>,
        kind: &'static str,
    },
}

/// An accepted request, tied to the one snapshot its credential was checked
/// against: the active profile's routes, or a legacy grant's own route.
pub(crate) struct Grant {
    routes: Arc<ActiveRoutes>,
    /// A legacy grant: its provider, never mapped.
    legacy: Option<Arc<ProviderRoute>>,
}

impl std::fmt::Debug for Grant {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Grant")
            .field("revision", &self.routes.revision)
            .field("legacy", &self.legacy.is_some())
            .finish()
    }
}

/// The fixed plan of one forwarded request (§4.3): the provider's route
/// and the exact body (one [`RoutePlan`]) and the URL, all from one
/// snapshot, held until the response ends or is cancelled.
pub(crate) struct Pinned {
    pub(crate) plan: RoutePlan<Arc<ProviderRoute>>,
    pub(crate) url: url::Url,
    /// Keeps the snapshot the plan came from.
    _routes: Arc<ActiveRoutes>,
}

impl Pinned {
    pub(crate) fn route(&self) -> &Arc<ProviderRoute> {
        self.plan.route()
    }

    pub(crate) fn model_plan(&self) -> &ModelPlan {
        self.plan.plan()
    }
}

/// Why a granted request is answered locally (no provider sees it).
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The normalized method and path are not forwarded (a reason code).
    Path(&'static str),
    /// The mapping refused the request: 400 with `x-should-retry: false`.
    Mapping { body: Vec<u8>, kind: &'static str },
}

impl Grant {
    /// Tests: the grant of the local secret on `routes`.
    #[cfg(test)]
    pub(crate) fn of_active(routes: Arc<ActiveRoutes>) -> Self {
        Self {
            routes,
            legacy: None,
        }
    }

    /// Builds the request's plan from this grant's snapshot: the operation
    /// from the normalized method and path the request is forwarded by,
    /// then the tier and the body (only a mapping profile reads it), then
    /// the URL of the chosen provider. Any failure answers locally.
    pub(crate) fn pin(
        self,
        method: &str,
        target: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<Pinned, Refusal> {
        // The request's own buffer, moved without a copy.
        let body = bytes::Bytes::from(body);
        let upstream = |route: &ProviderRoute| {
            crate::local_proxy::provider_upstream(&route.base_url, method, target)
                .map_err(Refusal::Path)
        };
        if let Some(route) = self.legacy {
            let (url, _) = upstream(&route)?;
            let plan = ModelPlan::unmapped(route.provider_id.clone(), &body)
                .pin(|_| Some(route))
                .ok_or(Refusal::Path("missing_route"))?;
            return Ok(Pinned {
                plan,
                url,
                _routes: self.routes,
            });
        }
        let Some(active) = self.routes.mapping.clone() else {
            return Err(Refusal::Path("no_active_profile"));
        };
        let default = active
            .routes
            .get(&active.mapping.default.provider)
            .cloned()
            .ok_or(Refusal::Path("no_active_profile"))?;
        let (default_url, operation) = upstream(&default)?;
        let encodings = header_values(headers, "content-encoding");
        let plan = model_plan(
            &active.mapping,
            operation,
            encodings.iter().map(|value| value.as_bytes()),
            &body,
        )
        .map_err(|rejection| Refusal::Mapping {
            body: rejection.body(bin(), &active.profile_name),
            kind: rejection.kind(),
        })?
        // The route from the same snapshot as the profile.
        .pin(|provider| active.routes.get(provider).cloned())
        .ok_or(Refusal::Path("missing_route"))?;
        let url = if Arc::ptr_eq(plan.route(), &default) {
            default_url
        } else {
            // The same request kind below the chosen provider's base path.
            let (url, chosen) = upstream(plan.route())?;
            if chosen != operation {
                return Err(Refusal::Path("operation_changed"));
            }
            url
        };
        Ok(Pinned {
            plan,
            url,
            _routes: self.routes,
        })
    }
}

/// The operation of a normalized relative path (`provider_upstream`).
pub(crate) fn operation_of(method: &str, relative: &str) -> Option<Operation> {
    match (method, relative) {
        ("POST", "/v1/messages") => Some(Operation::Messages),
        ("POST", "/v1/messages/count_tokens") => Some(Operation::CountTokens),
        ("GET" | "HEAD", path) if path == "/v1/models" || path.starts_with("/v1/models/") => {
            Some(Operation::Models)
        }
        _ => None,
    }
}

fn anthropic_error(error_type: &str, message: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "type": "error",
        "error": {"type": error_type, "message": message},
    }))
    .unwrap_or_default()
}

fn unavailable(message: String, kind: &'static str) -> MainDecision {
    MainDecision::Reply {
        status: 503,
        body: anthropic_error("api_error", &message),
        kind,
    }
}

fn unauthorized(message: String, kind: &'static str) -> MainDecision {
    MainDecision::Reply {
        status: 401,
        body: anthropic_error("authentication_error", &message),
        kind,
    }
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

fn has_oauth_beta(headers: &[(String, String)]) -> bool {
    header_values(headers, "anthropic-beta")
        .iter()
        .flat_map(|value| value.split(','))
        .any(|token| token.trim() == OAUTH_BETA)
}

pub(crate) const OAUTH_BETA: &str = "oauth-2025-04-20";

fn bearer(value: &str) -> Option<&str> {
    let (scheme, token) = value.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// What to do about a saved provider key that is a local secret (an earlier
/// version could save one); `doctor` prints it.
pub(crate) fn local_secret_key_hint() -> String {
    let bin = bin();
    format!(
        "its saved key is a local secret, not a provider key; requests to it are refused, other providers keep working. Enter the provider's key in `{bin} ui`, or remove and add it again (`{bin} provider rm` / `{bin} provider add`)"
    )
}

/// The answer (503, not retried) to a request whose provider's saved key is
/// a local secret: the key is never sent, other providers are unaffected.
pub(crate) fn local_secret_key_refusal(provider: &str) -> Vec<u8> {
    let bin = bin();
    anthropic_error(
        "api_error",
        &format!(
            "{bin}：服务商「{provider}」保存的 Key 是本机代理程序的本机密钥，不是服务商的 Key，请求已拒绝，没有发送；其他服务商不受影响。请在 `{bin} ui` 里修改它的 Key，或删除后重新添加（`{bin} provider rm` / `{bin} provider add`），也可以先用 `{bin} profile use` 切换到其他服务商。"
        ),
    )
}

/// A caller credential refused on the Claude Code entry: always 401 with an
/// Anthropic error body. `kind` names the case in logs (never the value).
pub(crate) struct CredentialRefusal {
    pub(crate) kind: &'static str,
    pub(crate) body: Vec<u8>,
}

impl From<CredentialRefusal> for MainDecision {
    fn from(refusal: CredentialRefusal) -> Self {
        MainDecision::Reply {
            status: 401,
            body: refusal.body,
            kind: refusal.kind,
        }
    }
}

/// "The request carries <what> credentials", with the Claude Code variables
/// that commonly cause it.
fn environment_refusal(what: &str, kind: &'static str) -> CredentialRefusal {
    let bin = bin();
    CredentialRefusal {
        kind,
        body: anthropic_error(
            "authentication_error",
            &format!(
                "{bin}：请求带了{what}凭证。可能被环境变量 ANTHROPIC_API_KEY、ANTHROPIC_AUTH_TOKEN 或 CLAUDE_CODE_OAUTH_TOKEN 覆盖，请检查启动 Claude Code 的环境后重启。"
            ),
        ),
    }
}

/// The request's one credential (a Bearer token or an `x-api-key` value)
/// when it carries exactly one usable credential header.
fn single_credential(headers: &[(String, String)]) -> Option<(&str, bool)> {
    match (
        header_values(headers, "authorization").as_slice(),
        header_values(headers, "x-api-key").as_slice(),
    ) {
        ([value], []) => bearer(value).map(|token| (token, false)),
        ([], [value]) => Some((*value, true)),
        _ => None,
    }
}

/// The credential rules of the Claude Code entry that hold in every
/// distribution, with or without provider profiles, wherever a caller's
/// credential could be forwarded or accepted:
/// - several `Authorization` or `x-api-key` headers, or both kinds: 401;
/// - an `Authorization` that is not a Bearer token: 401;
/// - another local proxy program's local secret (its exact shape): 401,
///   never forwarded (a local secret only opens its own program's
///   loopback proxy);
/// - with `refuse_own` (the Preserve forwarder, which is reached without
///   provider profiles; a not-enabled store answers its own shape with 503
///   before): this program's own exact shape, 401, never forwarded.
///
/// A request without any credential is not refused here.
pub(crate) fn caller_credential_refusal(
    headers: &[(String, String)],
    refuse_own: bool,
) -> Option<CredentialRefusal> {
    let authorization = header_values(headers, "authorization");
    let api_keys = header_values(headers, "x-api-key");
    if authorization.len() > 1
        || api_keys.len() > 1
        || (!authorization.is_empty() && !api_keys.is_empty())
    {
        return Some(environment_refusal("重复或冲突的", "ambiguous"));
    }
    if let [value] = authorization.as_slice()
        && bearer(value).is_none()
    {
        return Some(environment_refusal("非 Bearer 的", "scheme"));
    }
    let (value, _) = single_credential(headers)?;
    let bin = bin();
    let name = crate::local_secret::issuer(value.trim())?;
    if name == bin {
        return refuse_own.then(|| CredentialRefusal {
            kind: "own_local_secret",
            body: anthropic_error(
                "authentication_error",
                &format!(
                    "{bin}：请求带的是 {bin} 的本机密钥，这个版本不使用本机密钥，已拒绝，没有转发。Claude Code 的设置可能来自其他版本的 {bin}：请重新运行 `{bin} init …` 后重启 Claude Code。"
                ),
            ),
        });
    }
    Some(CredentialRefusal {
        kind: "foreign_local_secret",
        body: anthropic_error(
            "authentication_error",
            &format!(
                "{bin}：请求带的是另一个本机代理程序（{name}）的本机密钥，已拒绝，没有转发。Claude Code 的设置可能已被 {name} 接管，而这个会话仍连着 {bin}：要改用 {name}，重启 Claude Code；要继续用 {bin}，重新运行 `{bin} init …` 后重启 Claude Code。"
            ),
        ),
    })
}

impl ProfileRuntime {
    /// The decision for a forwarded path on the main entry
    /// (`api.anthropic.com`). The diagnosis text is chosen after the
    /// authorization decision and never changes it.
    pub(crate) fn decide(&self, headers: &[(String, String)]) -> MainDecision {
        let bin = bin();
        let routes = self.snapshot();
        match &routes.status {
            StoreStatus::Inactive => {
                // A proxy started before the store existed must not forward a
                // local secret that settings published meanwhile (its exact
                // shape; the Preserve forwarder applies the shared rules).
                let carries_secret = header_values(headers, "authorization")
                    .iter()
                    .filter_map(|value| bearer(value))
                    .chain(header_values(headers, "x-api-key"))
                    .any(|token| crate::local_secret::is_own(token.trim()));
                if carries_secret {
                    return unavailable(
                        format!(
                            "{bin} is switching to provider profiles; retry in a moment, or run `{bin} restart`"
                        ),
                        "restart_pending",
                    );
                }
                return MainDecision::Preserve;
            }
            StoreStatus::Unknown => {
                return unavailable(
                    format!(
                        "{bin} cannot confirm the provider configuration yet (providers.json missing or busy); retry, or run `{bin} doctor`"
                    ),
                    "unknown",
                );
            }
            StoreStatus::NoActiveProfile => {
                return unavailable(
                    format!("no Claude profile is selected; run `{bin} profile use <name>`"),
                    "no_active_profile",
                );
            }
            StoreStatus::Broken(reason) if reason == "store_restored" => {
                return unavailable(
                    format!(
                        "providers.json looks restored from a backup; run `{bin} profile use <name> --adopt-restored` to use it, or `{bin} doctor`"
                    ),
                    "broken",
                );
            }
            StoreStatus::Broken(reason) => {
                return unavailable(
                    format!("provider store is unreadable ({reason}); run `{bin} doctor`"),
                    "broken",
                );
            }
            StoreStatus::Active => {}
        }
        if let Some(refusal) = caller_credential_refusal(headers, false) {
            return refusal.into();
        }
        let Some((value, from_api_key)) = single_credential(headers) else {
            return environment_refusal("缺失的", "missing").into();
        };
        if value.len() > MAX_CREDENTIAL_BYTES {
            return environment_refusal("过长的", "too_long").into();
        }
        let digest = sha256_bytes(value.as_bytes());
        // The local secret is accepted only as a Bearer token.
        if !from_api_key
            && let Some(secret) = routes.secret_sha256.as_ref()
            && bool::from(secret.ct_eq(&digest))
            && routes.active.is_some()
        {
            return MainDecision::Forward(Grant {
                routes: Arc::clone(&routes),
                legacy: None,
            });
        }
        // The secret `rotate-secret` just replaced, within its window.
        if !from_api_key
            && routes.previous_secret_matches(&digest, Instant::now())
            && routes.active.is_some()
        {
            return MainDecision::Forward(Grant {
                routes: Arc::clone(&routes),
                legacy: None,
            });
        }
        if let Some(route) = routes.legacy.get(&digest) {
            return MainDecision::Forward(Grant {
                legacy: Some(Arc::clone(route)),
                routes: Arc::clone(&routes),
            });
        }
        // Unknown credential: a possible cause, by the shape Claude Code
        // 2.1.326 gives each variable.
        let variable = if from_api_key {
            "ANTHROPIC_API_KEY"
        } else if !has_oauth_beta(headers) {
            "ANTHROPIC_AUTH_TOKEN"
        } else {
            return unauthorized(
                format!(
                    "{bin}：本机凭证不符。可能被环境变量 CLAUDE_CODE_OAUTH_TOKEN 覆盖，请检查启动 Claude Code 的环境；否则重启 Claude Code，仍失败再运行 `{bin} init …`。"
                ),
                "unknown",
            );
        };
        let unset = format!("unset {variable} / PowerShell: Remove-Item Env:{variable}");
        unauthorized(
            format!(
                "{bin}：本机凭证不符。Claude Code 的设置可能被环境变量 {variable} 覆盖，请检查启动 Claude Code 的环境（{unset}）后重启 Claude Code。"
            ),
            "unknown",
        )
    }
}

/// Claude Desktop keeps the route it loaded at startup (`config.json`'s
/// Claude projection, sent with Bearer and the global egress). It is
/// refused unless that route is exactly one store provider that the
/// Desktop path can honor (custom, Bearer, inherited egress).
pub(crate) fn desktop_block(
    store: Option<&Store>,
    claude_route: Option<(&str, &str)>,
) -> Option<String> {
    // Computed whenever profiles are on (also never enabled: Desktop would
    // otherwise fall back to another route's key).
    let bin = bin();
    let unmatched = || {
        Some(format!(
            "Claude Desktop uses the route {bin} loaded at start (unmatched), which needs a match the Desktop path cannot honor; select a custom Bearer provider with inherited egress and run `{bin} restart`"
        ))
    };
    let (Some(store), Some((base_url, api_key))) = (store, claude_route) else {
        return unmatched();
    };
    let matches: Vec<_> = store
        .providers
        .iter()
        .filter(|provider| {
            provider.base_url == base_url
                && bool::from(
                    provider
                        .credential
                        .expose()
                        .as_bytes()
                        .ct_eq(api_key.as_bytes()),
                )
        })
        .collect();
    let [provider] = matches.as_slice() else {
        return unmatched();
    };
    let need =
        if provider.template == Template::Official || provider.auth_style != AuthStyle::Bearer {
            "auth"
        } else if !provider.egress.is_inherit() {
            "egress"
        } else {
            return None;
        };
    Some(format!(
        "Claude Desktop uses the route {bin} loaded at start ({}), which needs {need} the Desktop path cannot honor; select a custom Bearer provider with inherited egress and run `{bin} restart`",
        provider.name
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only the provider init created (one-click, its locked address) on a
    /// listed host reads gzip bodies. The flag is derived, never stored: the
    /// store's bytes do not change (an older version still reads them), and
    /// it survives a write, a read back and an edit of name and key.
    #[test]
    fn gzip_request_bodies_follow_the_init_provider_on_a_listed_host() {
        use crate::provider_store::{EgressSetting, Source};
        let hosts: &[&str] = &["ccyou.dev"];
        let mut store = Store::new_empty();
        let new = |store: &Store, url: &str, source: Source| {
            store.new_provider(
                "P",
                Template::Custom,
                url,
                "TEST_ONLY_KEY_0001",
                AuthStyle::Bearer,
                EgressSetting::inherit(),
                source,
            )
        };
        let init = new(
            &store,
            "https://ccyou.dev",
            Source::one_click("https://ccyou.dev"),
        );
        assert!(accepts_gzip_request_bodies(&init, hosts));
        assert!(!accepts_gzip_request_bodies(&init, &[]));
        assert!(!accepts_gzip_request_bodies(&init, &["other.example"]));
        let upper = new(
            &store,
            "https://CCYOU.dev/",
            Source::one_click("https://CCYOU.dev/"),
        );
        assert!(accepts_gzip_request_bodies(&upper, hosts));
        assert!(!accepts_gzip_request_bodies(
            &new(&store, "https://ccyou.dev", Source::manual()),
            hosts
        ));
        for url in [
            "https://other.example",
            "https://ccyou.dev.other.example",
            "https://other.example/ccyou.dev",
            "https://www.ccyou.dev",
        ] {
            assert!(
                !accepts_gzip_request_bodies(&new(&store, url, Source::one_click(url)), hosts),
                "{url}"
            );
        }
        let id = init.id.clone();
        store.add_provider_with_profile(init);
        store.ensure_local_secret();
        store.revision = 1;
        let bytes = store.to_bytes().unwrap();
        assert!(
            !String::from_utf8_lossy(&bytes)
                .to_ascii_lowercase()
                .contains("gzip")
        );
        let read: Store = serde_json::from_slice(&bytes).unwrap();
        assert!(accepts_gzip_request_bodies(
            read.provider(&id).unwrap(),
            hosts
        ));
        #[cfg(feature = "ui")]
        {
            let edited = crate::provider_tx::edit(
                &read,
                &id,
                crate::provider_tx::EditInput {
                    name: Some("renamed".into()),
                    base_url: None,
                    auth: None,
                    credential: Some(crate::provider_store::Secret::new("TEST_ONLY_KEY_0002")),
                    egress: None,
                },
                None,
            )
            .unwrap();
            let provider = edited.provider(&id).unwrap();
            assert_eq!(provider.name, "renamed");
            assert!(accepts_gzip_request_bodies(provider, hosts));
        }
    }

    #[test]
    fn features_install_once_and_refuse_another_set() {
        let slot = OnceLock::new();
        install_into(&slot, Features::provider_profiles()).unwrap();
        install_into(&slot, Features::provider_profiles()).unwrap();
        assert!(install_into(&slot, Features::none()).is_err());
        assert_eq!(slot.get(), Some(&Features::provider_profiles()));
        assert_eq!(Features::default(), Features::none());
        let hosts = Features::provider_profiles().with_gzip_request_hosts(&["ccyou.dev"]);
        assert!(hosts.provider_profiles);
        assert_eq!(hosts.gzip_request_hosts, ["ccyou.dev"]);
        assert_eq!(Features::provider_profiles().gzip_request_hosts.len(), 0);
    }

    /// Provider profiles need a distribution without a Gateway extension;
    /// the refusal comes before any global state is installed.
    #[test]
    fn run_with_rejects_combo_before_any_install() {
        let extension = crate::RuntimeContext {
            version: "9.9.9",
            gateway: &crate::gateway_test::TEST_GATEWAY,
        };
        let error = crate::run_with(
            &crate::brand_test::KTEST_BRAND,
            extension,
            Features::provider_profiles(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("without a Gateway extension"),
            "{error}"
        );
        assert!(crate::brand::installed().is_none());
        assert!(!crate::runtime::installed());
        assert!(FEATURES.get().is_none());
        // The valid combinations pass the same check.
        crate::validate_features(&extension, Features::none()).unwrap();
        let plain = crate::RuntimeContext {
            version: "9.9.9",
            gateway: &crate::NoGatewayExtension,
        };
        crate::validate_features(&plain, Features::provider_profiles()).unwrap();
    }

    fn rotation_store() -> Store {
        use crate::provider_store::{EgressSetting, Source};
        let mut store = Store::new_empty();
        let provider = store.new_provider(
            "a",
            Template::Custom,
            "https://a.example",
            "sk-test-A-0001",
            AuthStyle::Bearer,
            EgressSetting::inherit(),
            Source::manual(),
        );
        let profile = store.add_provider_with_profile(provider);
        store.active.claude = Some(profile);
        store.ensure_local_secret();
        store
    }

    /// As a `rotate-secret` commit writes it (with the marker).
    fn rotated(store: &Store) -> Store {
        let mut next = store.clone();
        next.revision += 1;
        next.rotated_from = store.local_secret.as_ref().map(store::secret_digest);
        next.local_secret = Some(store::new_local_secret());
        next
    }

    fn digest_of(store: &Store) -> [u8; 32] {
        sha256_bytes(store.local_secret.as_ref().unwrap().expose().as_bytes())
    }

    fn bearer_of(store: &Store) -> Vec<(String, String)> {
        vec![(
            "authorization".to_string(),
            format!("Bearer {}", store.local_secret.as_ref().unwrap().expose()),
        )]
    }

    /// `rotate-secret`: the routes of the rotated store accept the replaced
    /// secret (as a Bearer only) until the grace ends; a later store with
    /// the same secret keeps that window without extending it; another
    /// rotation replaces it; another store id never inherits it.
    #[test]
    fn a_replaced_local_secret_is_accepted_only_within_its_grace() {
        let first = rotation_store();
        let current = ActiveRoutes::from_loaded(&first, "d1", true).unwrap();
        let second = rotated(&first);
        let now = Instant::now();
        let mut routes = ActiveRoutes::from_loaded(&second, "d2", true).unwrap();
        routes.keep_previous_secret(&current, now);
        let old = digest_of(&first);
        assert!(routes.previous_secret_matches(&old, now));
        assert!(
            routes.previous_secret_matches(
                &old,
                now + PREVIOUS_SECRET_GRACE - Duration::from_millis(1)
            )
        );
        assert!(!routes.previous_secret_matches(&old, now + PREVIOUS_SECRET_GRACE));
        assert!(!routes.previous_secret_matches(&digest_of(&second), now));

        // A switch after the rotation (same secret, the marker kept by its
        // commit) keeps the window.
        let mut switch = second.clone();
        switch.revision += 1;
        let later = now + Duration::from_secs(10);
        let mut after_switch = ActiveRoutes::from_loaded(&switch, "d3", true).unwrap();
        after_switch.keep_previous_secret(&routes, later);
        assert_eq!(
            after_switch.previous_secret,
            Some((old, now + PREVIOUS_SECRET_GRACE))
        );
        // ... and drops it once it has ended.
        let mut expired = ActiveRoutes::from_loaded(&switch, "d3", true).unwrap();
        expired.keep_previous_secret(&routes, now + PREVIOUS_SECRET_GRACE);
        assert_eq!(expired.previous_secret, None);

        // A second rotation: only the secret it replaced is accepted.
        let third = rotated(&switch);
        let mut again = ActiveRoutes::from_loaded(&third, "d4", true).unwrap();
        again.keep_previous_secret(&after_switch, later);
        assert!(again.previous_secret_matches(&digest_of(&second), later));
        assert!(!again.previous_secret_matches(&old, later));

        // A secret change that is not a rotation (`--adopt-restored`,
        // `init`: no marker), or whose marker names another secret, gets
        // no grace.
        let mut adopted = rotated(&first);
        adopted.rotated_from = None;
        let mut no_marker = ActiveRoutes::from_loaded(&adopted, "d6", true).unwrap();
        no_marker.keep_previous_secret(&current, now);
        assert_eq!(no_marker.previous_secret, None);
        let mut elsewhere = rotated(&first);
        elsewhere.rotated_from = Some(store::secret_digest(&store::new_local_secret()));
        let mut other_marker = ActiveRoutes::from_loaded(&elsewhere, "d7", true).unwrap();
        other_marker.keep_previous_secret(&current, now);
        assert_eq!(other_marker.previous_secret, None);

        // A secret change whose marker is not new (an `init` or an adoption
        // after a rotation keeps or carries the old marker) gets none.
        let mut stale = rotated(&first);
        stale.rotated_from = second.rotated_from.clone();
        let mut carried = ActiveRoutes::from_loaded(&stale, "d8", true).unwrap();
        let mut marked = ActiveRoutes::from_loaded(&second, "d2", true).unwrap();
        marked.secret_sha256 = current.secret_sha256;
        carried.keep_previous_secret(&marked, now);
        assert_eq!(carried.previous_secret, None);

        // Another store (an adoption with a new id) inherits nothing.
        let mut other = rotated(&first);
        other.store_id = Store::new_empty().store_id;
        let mut replaced = ActiveRoutes::from_loaded(&other, "d5", true).unwrap();
        replaced.keep_previous_secret(&current, now);
        assert_eq!(replaced.previous_secret, None);

        // The decision: both secrets reach the active provider as a Bearer;
        // the replaced one never as x-api-key.
        let runtime = ProfileRuntime::started(
            StartupState {
                routes,
                trusted: None,
                last_refused: None,
                pending_journal: false,
            },
            None,
            None,
        );
        for store in [&first, &second] {
            assert!(matches!(
                runtime.decide(&bearer_of(store)),
                MainDecision::Forward(_)
            ));
        }
        let api_key = vec![(
            "x-api-key".to_string(),
            first.local_secret.as_ref().unwrap().expose().to_string(),
        )];
        assert!(!matches!(
            runtime.decide(&api_key),
            MainDecision::Forward(_)
        ));
        assert!(!matches!(
            runtime.decide(&bearer_of(&rotated(&second))),
            MainDecision::Forward(_)
        ));
    }
}
