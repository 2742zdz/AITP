//! AITP Antigravity Gateway Mode: standalone private storage, crash-safe
//! transactional mode state machine, race-free endpoint ownership protocol,
//! and mode+generation-aware readiness/activation coordination.
//!
//! Files live under the default environment directory (`env.agy_root()`):
//! - `agy-gateway.json`: Gateway URL, API key, placeholder refresh/access
//!   tokens, durable monotonic `last_generation`, and retired placeholders.
//! - `agy-gateway.lock`: guards `agy-gateway.json`.
//! - `agy-mode.lock`: serializes all mode transitions.
//! - `agy-endpoint.lock`: leaf lock serializing `agy-listener.json` commits
//!   and `agy-endpoint.json` publication/cleanup/unpublication.
//!
//! Lock order (never violated):
//! - CLI / storage: `agy-command.lock` -> `agy-mode.lock` ->
//!   (`agy-gateway.lock` [-> `agy-providers.lock`] OR `agy-credentials.lock`,
//!   never both) -> `agy-endpoint.lock` (release `agy-providers.lock` and
//!   `agy-gateway.lock` BEFORE locking `agy-endpoint.lock`).
//! - Runtime startup lazy migration (`bound()`, BEFORE acquiring
//!   `agy-providers.applied.lock`): `agy-gateway.lock` -> `agy-providers.lock`.
//! - Runtime steady-state (proxy generation): `agy-providers.applied.lock`
//!   (non-blocking per-generation receipt-writer lease; never taken by CLI,
//!   never held while acquiring `agy-command.lock`, `agy-mode.lock`,
//!   `agy-gateway.lock`, or `agy-providers.lock`) -> `DesktopGuard`
//!   (Single only) -> `agy-endpoint.lock`. `AgyLedger` mutex is always dropped
//!   BEFORE acquiring `DesktopGuard` / `agy-endpoint.lock`.
//! - Runtime retirement: drops `agy-providers.applied.lock` BEFORE
//!   `desktop_barrier()` (`DesktopGuard`).
//! - Runtime unpublish on exit: `agy-endpoint.lock` only (owner_id check).
//! - Uninstall coordinator: `L1` -> `L2` -> `L4` -> non-blocking
//!   `agy-command.lock` -> non-blocking `agy-mode.lock`.
use crate::agy_credentials::{self as creds, Persist, constant_time_eq};
use crate::brand::BRAND;
use anyhow::{Context, Result, bail};
use base64::Engine;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};
use url::{Host, Url};
use zeroize::Zeroizing;

pub(crate) const GATEWAY_FILE: &str = "agy-gateway.json";
pub(crate) const GATEWAY_LOCK_FILE: &str = "agy-gateway.lock";
pub(crate) const MODE_LOCK_FILE: &str = "agy-mode.lock";
pub(crate) const ENDPOINT_LOCK_FILE: &str = "agy-endpoint.lock";

const STORE_VERSION: u64 = 1;
pub(crate) const LISTENER_VERSION_V1: u64 = 1;
pub(crate) const LISTENER_VERSION_V2: u64 = 2;
pub(crate) const ENDPOINT_VERSION_V1: u64 = 1;
pub(crate) const ENDPOINT_VERSION_V2: u64 = 2;
pub(crate) const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_LISTENER_BYTES: usize = 4096;
const MAX_ENDPOINT_BYTES: usize = 4096;
pub(crate) const MAX_API_KEY_BYTES: usize = 2048;
pub(crate) const MAX_RETIRED: usize = 8;
pub(crate) const READY_POLL_INTERVAL: Duration = Duration::from_millis(200);
#[allow(dead_code)] // Used by PR-B CLI activation callers.
pub(crate) const READY_WAIT: Duration = Duration::from_secs(10);
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_CHECK_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_READINESS_RESPONSE_BYTES: usize = 8 * 1024;

// ------------------------------------------------------------------ Secret

/// A secret string: zeroized on drop, never printed by `Debug`, with manual
/// `Serialize` / `Deserialize` (locked `zeroize` has no `serde` feature).
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Secret(Zeroizing<String>);

impl Secret {
    pub(crate) fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("[redacted]")
    }
}

impl Serialize for Secret {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::new)
    }
}

// ------------------------------------------------------------------ Schema

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AgyMode {
    Disabled,
    Broker,
    Gateway,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GatewayCredentials {
    pub(crate) generation: u64,
    pub(crate) base_url: String,
    pub(crate) api_key: Secret,
    pub(crate) placeholder_refresh: Secret,
    pub(crate) placeholder_access: Secret,
    pub(crate) created_at: String,
}

impl fmt::Debug for GatewayCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayCredentials")
            .field("generation", &self.generation)
            .field("base_url", &"<redacted>")
            .field("api_key", &self.api_key)
            .field("placeholder_refresh", &self.placeholder_refresh)
            .field("placeholder_access", &self.placeholder_access)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl GatewayCredentials {
    /// Non-secret SHA-256 digest binding listener metadata to this exact
    /// Gateway generation and credential tuple.
    pub(crate) fn config_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"agy-gateway-v1\0");
        hasher.update(self.generation.to_string().as_bytes());
        hasher.update(b"\0");
        hasher.update(self.base_url.as_bytes());
        hasher.update(b"\0");
        hasher.update(sha256_hex(self.api_key.expose().as_bytes()).as_bytes());
        hasher.update(b"\0");
        hasher.update(sha256_hex(self.placeholder_refresh.expose().as_bytes()).as_bytes());
        hasher.update(b"\0");
        hasher.update(sha256_hex(self.placeholder_access.expose().as_bytes()).as_bytes());
        hex_lower(&hasher.finalize())
    }

    fn validate(&self, last_generation: u64) -> std::result::Result<(), &'static str> {
        if self.generation == 0 || self.generation > last_generation {
            return Err("invalid_generation");
        }
        let normalized =
            validate_gateway_base_url(&self.base_url).map_err(|_| "invalid_base_url")?;
        if normalized != self.base_url {
            return Err("unnormalized_base_url");
        }
        let trimmed_key =
            validate_gateway_api_key(self.api_key.expose()).map_err(|_| "invalid_api_key")?;
        if trimmed_key != self.api_key.expose() {
            return Err("unnormalized_api_key");
        }
        if !is_gateway_refresh_placeholder(self.placeholder_refresh.expose()) {
            return Err("invalid_refresh_placeholder");
        }
        if !is_gateway_access_placeholder(self.placeholder_access.expose()) {
            return Err("invalid_access_placeholder");
        }
        if constant_time_eq(
            self.placeholder_refresh.expose(),
            self.placeholder_access.expose(),
        ) {
            return Err("duplicate_placeholder");
        }
        if self.created_at.is_empty() {
            return Err("empty_created_at");
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GatewayStoreFile {
    pub(crate) version: u64,
    pub(crate) last_generation: u64,
    pub(crate) active: Option<GatewayCredentials>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<GatewayCredentials>,
    /// Previous `active` credential retained during an in-place provider
    /// projection until `agy-listener.json` commits the new generation.
    /// Shares the exact same `placeholder_refresh` and `placeholder_access` as
    /// `active` so a crash before `agy-listener.json` commits recovers
    /// cleanly without `gateway_mismatch` or client re-login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) projection_previous: Option<GatewayCredentials>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) retired_placeholders: Vec<String>,
    pub(crate) updated_at: String,
}

impl fmt::Debug for GatewayStoreFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayStoreFile")
            .field("version", &self.version)
            .field("last_generation", &self.last_generation)
            .field("active", &self.active.is_some())
            .field("pending", &self.pending.is_some())
            .field("projection_previous", &self.projection_previous.is_some())
            .field("retired_placeholders", &self.retired_placeholders.len())
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

impl GatewayStoreFile {
    fn empty(last_generation: u64) -> Self {
        Self {
            version: STORE_VERSION,
            last_generation,
            active: None,
            pending: None,
            projection_previous: None,
            retired_placeholders: Vec::new(),
            updated_at: now_rfc3339(),
        }
    }

    fn retire_refresh(&mut self, placeholder: &str) {
        if !is_gateway_refresh_placeholder(placeholder) {
            return;
        }
        self.retired_placeholders
            .retain(|known| known != placeholder);
        self.retired_placeholders.push(placeholder.to_string());
        let excess = self.retired_placeholders.len().saturating_sub(MAX_RETIRED);
        self.retired_placeholders.drain(..excess);
    }

    fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.version != STORE_VERSION {
            return Err("unsupported_version");
        }
        if let Some(active) = &self.active {
            active.validate(self.last_generation)?;
        }
        if let Some(pending) = &self.pending {
            pending.validate(self.last_generation)?;
            if let Some(active) = &self.active {
                if pending.generation <= active.generation {
                    return Err("pending_generation_order");
                }
                if constant_time_eq(
                    pending.placeholder_refresh.expose(),
                    active.placeholder_refresh.expose(),
                ) || constant_time_eq(
                    pending.placeholder_access.expose(),
                    active.placeholder_access.expose(),
                ) {
                    return Err("pending_reuses_placeholder");
                }
            }
        }
        if let Some(prev) = &self.projection_previous {
            prev.validate(self.last_generation)?;
            let Some(active) = &self.active else {
                return Err("projection_previous_without_active");
            };
            if prev.generation >= active.generation {
                return Err("projection_previous_generation_order");
            }
            if !constant_time_eq(
                prev.placeholder_refresh.expose(),
                active.placeholder_refresh.expose(),
            ) || !constant_time_eq(
                prev.placeholder_access.expose(),
                active.placeholder_access.expose(),
            ) {
                return Err("projection_previous_placeholder_mismatch");
            }
        }
        if self.retired_placeholders.len() > MAX_RETIRED
            || !self
                .retired_placeholders
                .iter()
                .all(|placeholder| is_gateway_refresh_placeholder(placeholder))
        {
            return Err("invalid_retired");
        }
        if self.updated_at.is_empty() {
            return Err("empty_updated_at");
        }
        Ok(())
    }
}

/// Result of a committed Gateway mode transition.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GatewayActivation {
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
    pub(crate) placeholder_refresh: Secret,
    pub(crate) placeholder_access: Secret,
    pub(crate) base_url: String,
    /// `true` once Step 3 promoted `pending -> active` in `agy-gateway.json`;
    /// `false` if Step 2 (`agy-listener.json`) committed cleanly while Step 3
    /// failed (runtime recovers seamlessly from `pending` without rotating).
    pub(crate) promotion_complete: bool,
}

impl fmt::Debug for GatewayActivation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GatewayActivation")
            .field("generation", &self.generation)
            .field("config_digest", &self.config_digest)
            .field("placeholder_refresh", &self.placeholder_refresh)
            .field("placeholder_access", &self.placeholder_access)
            .field("base_url", &"<redacted>")
            .field("promotion_complete", &self.promotion_complete)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListenerConfig {
    pub(crate) version: u64,
    pub(crate) mode: AgyMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
}

impl ListenerConfig {
    pub(crate) fn disabled(generation: u64) -> Self {
        Self {
            version: LISTENER_VERSION_V2,
            mode: AgyMode::Disabled,
            generation,
            config_digest: None,
        }
    }

    pub(crate) fn broker(generation: u64) -> Self {
        Self {
            version: LISTENER_VERSION_V2,
            mode: AgyMode::Broker,
            generation,
            config_digest: None,
        }
    }

    pub(crate) fn gateway(generation: u64, config_digest: String) -> Self {
        Self {
            version: LISTENER_VERSION_V2,
            mode: AgyMode::Gateway,
            generation,
            config_digest: Some(config_digest),
        }
    }

    fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.version != LISTENER_VERSION_V2 {
            return Err("unsupported_version");
        }
        match self.mode {
            AgyMode::Gateway => {
                if self.generation == 0 {
                    return Err("invalid_generation");
                }
                match self.config_digest.as_deref() {
                    Some(digest) if is_sha256_hex(digest) => Ok(()),
                    _ => Err("invalid_config_digest"),
                }
            }
            AgyMode::Broker | AgyMode::Disabled => {
                if self.config_digest.is_some() {
                    return Err("unexpected_config_digest");
                }
                Ok(())
            }
        }
    }

    pub(crate) fn matches_endpoint(&self, endpoint: &EndpointV2) -> bool {
        endpoint.mode == self.mode
            && endpoint.generation == self.generation
            && endpoint.config_digest == self.config_digest
    }

    pub(crate) fn matches_readiness(&self, readiness: &Readiness) -> bool {
        readiness.version == LISTENER_VERSION_V2
            && readiness.mode == self.mode
            && readiness.generation == self.generation
            && readiness.config_digest == self.config_digest
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ListenerRead {
    Missing,
    V1Broker { enabled: bool },
    V2(ListenerConfig),
}

impl ListenerRead {
    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Missing | Self::V1Broker { .. } => 0,
            Self::V2(cfg) => cfg.generation,
        }
    }

    fn desired_active(&self) -> Option<DesiredEndpoint> {
        match self {
            Self::Missing | Self::V1Broker { enabled: false } => None,
            Self::V1Broker { enabled: true } => Some(DesiredEndpoint {
                mode: AgyMode::Broker,
                generation: 0,
                config_digest: None,
            }),
            Self::V2(cfg) => match cfg.mode {
                AgyMode::Disabled => None,
                AgyMode::Broker | AgyMode::Gateway => Some(DesiredEndpoint {
                    mode: cfg.mode,
                    generation: cfg.generation,
                    config_digest: cfg.config_digest.clone(),
                }),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DesiredEndpoint {
    pub(crate) mode: AgyMode,
    pub(crate) generation: u64,
    pub(crate) config_digest: Option<String>,
}

impl DesiredEndpoint {
    fn matches_endpoint(&self, endpoint: &EndpointV2) -> bool {
        endpoint.mode == self.mode
            && endpoint.generation == self.generation
            && endpoint.config_digest == self.config_digest
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EndpointV2 {
    pub(crate) version: u64,
    pub(crate) listen: SocketAddr,
    pub(crate) main_listen: String,
    pub(crate) mode: AgyMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) owner_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Readiness {
    pub(crate) version: u64,
    pub(crate) mode: AgyMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PublishOutcome {
    Published { owner_id: String },
    Superseded,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AgyStoreError {
    Unreadable,
    TooLarge,
    Corrupt(&'static str),
    UnsupportedVersion(u64),
}

impl fmt::Display for AgyStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => formatter.write_str("agy store file is unreadable"),
            Self::TooLarge => formatter.write_str("agy store file is too large"),
            Self::Corrupt(why) => write!(formatter, "agy store file is invalid ({why})"),
            Self::UnsupportedVersion(version) => {
                write!(formatter, "unsupported agy store file version {version}")
            }
        }
    }
}

impl std::error::Error for AgyStoreError {}

#[derive(Clone, Debug)]
pub(crate) enum ResolvedActivation {
    AbsentOrDisabled,
    Invalid(&'static str),
    Broker {
        generation: u64,
        #[allow(dead_code)]
        is_v1: bool,
    },
    Gateway {
        creds: GatewayCredentials,
        config_digest: String,
        #[cfg_attr(not(test), allow(dead_code))]
        is_recovered_pending: bool,
    },
}

// ------------------------------------------------------------------ Test faults

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteFault {
    BeforeRename,
    AfterRename,
    UnknownAfterWrite,
}

#[cfg(test)]
static TEST_WRITE_FAULTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, WriteFault>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
pub(crate) fn set_write_fault(path: &Path, fault: Option<WriteFault>) {
    let mut map = TEST_WRITE_FAULTS.lock().unwrap();
    match fault {
        Some(fault) => {
            map.insert(path.to_path_buf(), fault);
        }
        None => {
            map.remove(path);
        }
    }
}

#[cfg(test)]
type InterleaveHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
static BEFORE_MARKER_COMMIT: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, InterleaveHook>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
pub(crate) fn set_before_marker_commit(dir: &Path, hook: Option<InterleaveHook>) {
    let mut map = BEFORE_MARKER_COMMIT.lock().unwrap();
    match hook {
        Some(hook) => {
            map.insert(dir.to_path_buf(), hook);
        }
        None => {
            map.remove(dir);
        }
    }
}

#[cfg(test)]
static IN_MARKER_COMMIT_LOCK: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, InterleaveHook>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
pub(crate) fn set_in_marker_commit_lock(dir: &Path, hook: Option<InterleaveHook>) {
    let mut map = IN_MARKER_COMMIT_LOCK.lock().unwrap();
    match hook {
        Some(hook) => {
            map.insert(dir.to_path_buf(), hook);
        }
        None => {
            map.remove(dir);
        }
    }
}

// ------------------------------------------------------------------ Validation & helpers

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn generate_prefixed_placeholder(kind: &str) -> String {
    let bytes: [u8; 32] = rand::random();
    format!(
        "{}-agy-gw-{kind}-{}",
        BRAND.binary_name,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

pub(crate) fn new_gateway_refresh_placeholder() -> String {
    generate_prefixed_placeholder("rt")
}

pub(crate) fn new_gateway_access_placeholder() -> String {
    generate_prefixed_placeholder("at")
}

fn has_gateway_placeholder_shape(token: &str, kind: &str) -> bool {
    let prefix = format!("-agy-gw-{kind}-");
    token
        .strip_prefix(BRAND.binary_name)
        .and_then(|rest| rest.strip_prefix(&prefix))
        .is_some_and(|random| {
            random.len() == 43
                && random
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

pub(crate) fn is_gateway_refresh_placeholder(token: &str) -> bool {
    has_gateway_placeholder_shape(token, "rt")
}

pub(crate) fn is_gateway_access_placeholder(token: &str) -> bool {
    has_gateway_placeholder_shape(token, "at")
}

pub(crate) fn is_gateway_placeholder_shape(token: &str) -> bool {
    is_gateway_refresh_placeholder(token) || is_gateway_access_placeholder(token)
}

/// Brand-independent placeholder detector used ONLY to reject pasting any
/// kernel brand's placeholder token as a Gateway API key (`B13`, `N4`). Never
/// use this as authority to remove or overwrite a user's token file.
pub(crate) fn is_any_brand_agy_placeholder(token: &str) -> bool {
    const RANDOM_LEN: usize = 43;
    // Reject non-ASCII before byte slicing so multibyte UTF-8 never panics.
    if !token.is_ascii() || token.len() <= RANDOM_LEN {
        return false;
    }
    let Some((head, random)) = token.split_at_checked(token.len() - RANDOM_LEN) else {
        return false;
    };
    if !random
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return false;
    }
    let prefix = head
        .strip_suffix("-agy-gw-rt-")
        .or_else(|| head.strip_suffix("-agy-gw-at-"))
        .or_else(|| head.strip_suffix("-agy-"));
    let Some(prefix) = prefix else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 32
        && prefix
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Every Gateway refresh placeholder recorded in `store` (`active`, `pending`,
/// and `retired_placeholders`).
pub(crate) fn known_gateway_placeholders(store: Option<&GatewayStoreFile>) -> Vec<String> {
    store
        .into_iter()
        .flat_map(|store| {
            store
                .active
                .iter()
                .map(|c| c.placeholder_refresh.expose().to_string())
                .chain(
                    store
                        .pending
                        .iter()
                        .map(|c| c.placeholder_refresh.expose().to_string()),
                )
                .chain(
                    store
                        .projection_previous
                        .iter()
                        .map(|c| c.placeholder_refresh.expose().to_string()),
                )
                .chain(store.retired_placeholders.iter().cloned())
        })
        .collect()
}

/// Whether `token` matches a Gateway refresh placeholder recorded by THIS
/// program root (active, pending, or retired).
pub(crate) fn is_recorded_gateway_placeholder(
    token: &str,
    store: Option<&GatewayStoreFile>,
) -> bool {
    is_gateway_refresh_placeholder(token)
        && known_gateway_placeholders(store)
            .iter()
            .any(|known| constant_time_eq(known, token))
}

/// Whether `token` matches either a Broker OR Gateway placeholder recorded by
/// THIS program root.
pub(crate) fn is_recorded_any_placeholder(
    token: &str,
    broker: Option<&creds::CredentialFile>,
    gw: Option<&GatewayStoreFile>,
) -> bool {
    crate::agy_cli::is_recorded_placeholder(token, broker)
        || is_recorded_gateway_placeholder(token, gw)
}

/// Whether `store` currently holds any active, pending, or in-flight projected
/// Gateway credentials.
pub(crate) fn gateway_store_has_creds(store: Option<&GatewayStoreFile>) -> bool {
    store.is_some_and(|s| {
        s.active.is_some() || s.pending.is_some() || s.projection_previous.is_some()
    })
}

/// Whether the default root has any Antigravity configuration/state file or
/// `shims` directory (broad discovery predicate used by `uninstall`).
pub(crate) fn has_any_agy_state(dir: &Path) -> bool {
    [
        creds::ENABLED_FILE,
        GATEWAY_FILE,
        creds::ENDPOINT_FILE,
        creds::CREDENTIALS_FILE,
        creds::LAST_REFRESH_FILE,
        crate::agy_cli::SHELL_STATE_FILE,
        crate::agy_cli::VSCODE_STATE_FILE,
        crate::agy_cli::VSCODE_REAL_DIR,
        crate::agy_cli::SHIMS_DIR,
    ]
    .iter()
    .any(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
}

/// Authoritative doctor-specific predicate (`B11`): returns `true` ONLY when
/// `agy-listener.json` enables Broker or Gateway mode, OR when it is
/// malformed/unreadable (so doctor reports the error). Returns `false` for
/// missing or disabled listeners even if retired creds, shell state, or an
/// empty `shims/` directory remain.
pub(crate) fn has_active_or_invalid_agy(dir: &Path) -> bool {
    match read_listener_inspect(dir) {
        Ok(ListenerRead::Missing) | Ok(ListenerRead::V1Broker { enabled: false }) => false,
        Ok(ListenerRead::V1Broker { enabled: true }) => true,
        Ok(ListenerRead::V2(cfg)) => matches!(cfg.mode, AgyMode::Broker | AgyMode::Gateway),
        Err(_) => true,
    }
}

/// Validates and normalizes an Antigravity Gateway base URL without ever
/// echoing the raw URL in error messages.
pub(crate) fn validate_gateway_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Antigravity Gateway base URL is required");
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("Antigravity Gateway base URL contains invalid characters");
    }
    let parsed = Url::parse(trimmed).map_err(|_| anyhow::anyhow!("invalid Gateway base URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("Antigravity Gateway base URL must not contain user information");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("Antigravity Gateway base URL must not contain query or fragment");
    }
    match parsed.path() {
        "" | "/" => {}
        _ => bail!("Antigravity Gateway base URL must not contain a path"),
    }
    let host = parsed
        .host()
        .context("Antigravity Gateway base URL host is required")?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let loopback = match host {
                Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !loopback {
                bail!("Antigravity Gateway base URL must use https (or loopback-only http)");
            }
        }
        _ => bail!("Antigravity Gateway base URL must use https (or loopback-only http)"),
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Validates a Gateway API key without echoing its value in errors.
pub(crate) fn validate_gateway_api_key(raw: &str) -> Result<String> {
    // Reject raw control characters BEFORE trimming (`B13`).
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        bail!("Antigravity Gateway API key contains invalid characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Antigravity Gateway API key is required");
    }
    if trimmed.len() > MAX_API_KEY_BYTES {
        bail!("Antigravity Gateway API key is too long");
    }
    let bearer = format!("Bearer {trimmed}");
    HeaderValue::from_str(&bearer)
        .map_err(|_| anyhow::anyhow!("Antigravity Gateway API key contains invalid characters"))?;
    if crate::local_secret::issuer(trimmed).is_some() {
        bail!("Antigravity Gateway API key cannot be a local proxy secret");
    }
    if creds::is_placeholder_shape(trimmed)
        || is_gateway_placeholder_shape(trimmed)
        || is_any_brand_agy_placeholder(trimmed)
    {
        bail!("Antigravity Gateway API key cannot be a placeholder token");
    }
    Ok(trimmed.to_string())
}

// ------------------------------------------------------------------ Locks

pub(crate) fn try_lock_mode(path: &Path) -> Result<Option<std::fs::File>> {
    try_lock_file(path)
}

fn try_lock_file(path: &Path) -> Result<Option<std::fs::File>> {
    let file = crate::private_file::open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

pub(crate) fn lock_mode(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let lock = crate::private_file::open_lock(&dir.join(MODE_LOCK_FILE))?;
    lock.lock().context("failed to lock the agy mode state")?;
    Ok(lock)
}

pub(crate) fn lock_gateway(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let lock = crate::private_file::open_lock(&dir.join(GATEWAY_LOCK_FILE))?;
    lock.lock()
        .context("failed to lock the agy gateway credential file")?;
    Ok(lock)
}

fn lock_endpoint(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let lock = crate::private_file::open_lock(&dir.join(ENDPOINT_LOCK_FILE))?;
    lock.lock()
        .context("failed to lock the agy endpoint file")?;
    Ok(lock)
}

// ------------------------------------------------------------------ Persistence

fn write_with_fault(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(test)]
    {
        let fault = TEST_WRITE_FAULTS.lock().unwrap().get(path).copied();
        match fault {
            Some(WriteFault::BeforeRename) => bail!("injected write failure"),
            Some(WriteFault::AfterRename) => {
                crate::private_file::write(path, bytes)?;
                bail!("injected directory sync failure");
            }
            Some(WriteFault::UnknownAfterWrite) => {
                bail!("injected ambiguous write failure");
            }
            None => {}
        }
    }
    crate::private_file::write(path, bytes)
}

fn persist_private(path: &Path, old: Option<&[u8]>, new: &[u8], max_bytes: usize) -> Persist {
    #[cfg(test)]
    if TEST_WRITE_FAULTS.lock().unwrap().get(path).copied() == Some(WriteFault::UnknownAfterWrite) {
        return Persist::Unknown;
    }
    if write_with_fault(path, new).is_ok() {
        return Persist::Written;
    }
    match crate::private_file::read(path, max_bytes) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } if bytes == new => Persist::Written,
        crate::private_file::PrivateRead::Bytes { bytes, .. } if Some(&bytes[..]) == old => {
            Persist::NotWritten
        }
        crate::private_file::PrivateRead::Missing if old.is_none() => Persist::NotWritten,
        _ => Persist::Unknown,
    }
}

fn require_written(persisted: Persist, what: &str) -> Result<()> {
    match persisted {
        Persist::Written => Ok(()),
        Persist::NotWritten => bail!("the {what} was not written"),
        Persist::Unknown => bail!("the {what} could not be verified after writing"),
    }
}

// ------------------------------------------------------------------ Strict readers

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListenerV1 {
    #[allow(dead_code)]
    version: u64,
    enabled: bool,
}

#[derive(Deserialize)]
struct VersionProbe {
    version: u64,
}

fn read_private_bounded_with(
    path: &Path,
    max_bytes: usize,
    repair: crate::private_file::Repair,
) -> std::result::Result<Option<Vec<u8>>, AgyStoreError> {
    match crate::private_file::read_with(path, max_bytes, repair) {
        crate::private_file::PrivateRead::Missing => Ok(None),
        crate::private_file::PrivateRead::Unreadable(error) => {
            let text = error.to_string();
            if text.contains("exceeds") || text.contains("too large") {
                Err(AgyStoreError::TooLarge)
            } else {
                Err(AgyStoreError::Unreadable)
            }
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            if bytes.len() > max_bytes {
                Err(AgyStoreError::TooLarge)
            } else {
                Ok(Some(bytes))
            }
        }
    }
}

fn read_private_bounded(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<Option<Vec<u8>>, AgyStoreError> {
    read_private_bounded_with(path, max_bytes, crate::private_file::Repair::Fix)
}

/// Rejects duplicate JSON object keys anywhere in a value (prevents
/// last-key-wins smuggling in private state files).
fn parse_strict_json<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
) -> std::result::Result<T, &'static str> {
    struct NoDupValue;
    impl<'de> serde::de::Deserialize<'de> for NoDupValue {
        fn deserialize<D: serde::Deserializer<'de>>(
            deserializer: D,
        ) -> std::result::Result<Self, D::Error> {
            struct V;
            impl<'de> serde::de::Visitor<'de> for V {
                type Value = NoDupValue;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a JSON value without duplicate object keys")
                }
                fn visit_bool<E>(self, _: bool) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_i64<E>(self, _: i64) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_u64<E>(self, _: u64) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_f64<E>(self, _: f64) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_str<E>(self, _: &str) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                    Ok(NoDupValue)
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    while seq.next_element::<NoDupValue>()?.is_some() {}
                    Ok(NoDupValue)
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> std::result::Result<Self::Value, A::Error> {
                    let mut seen = std::collections::HashSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !seen.insert(key) {
                            return Err(serde::de::Error::custom("duplicate key"));
                        }
                        let _ = map.next_value::<NoDupValue>()?;
                    }
                    Ok(NoDupValue)
                }
            }
            deserializer.deserialize_any(V)
        }
    }
    let _: NoDupValue = serde_json::from_slice(bytes).map_err(|_| "parse")?;
    serde_json::from_slice(bytes).map_err(|_| "parse")
}

fn read_listener_with_bytes(
    dir: &Path,
) -> std::result::Result<(ListenerRead, Option<Vec<u8>>), AgyStoreError> {
    let Some(bytes) = read_private_bounded(&dir.join(creds::ENABLED_FILE), MAX_LISTENER_BYTES)?
    else {
        return Ok((ListenerRead::Missing, None));
    };
    let probe: VersionProbe = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
    let parsed = match probe.version {
        LISTENER_VERSION_V1 => {
            let v1: ListenerV1 = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
            ListenerRead::V1Broker {
                enabled: v1.enabled,
            }
        }
        LISTENER_VERSION_V2 => {
            let v2: ListenerConfig = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
            v2.validate().map_err(AgyStoreError::Corrupt)?;
            ListenerRead::V2(v2)
        }
        other => return Err(AgyStoreError::UnsupportedVersion(other)),
    };
    Ok((parsed, Some(bytes)))
}

pub(crate) fn read_listener_strict(dir: &Path) -> std::result::Result<ListenerRead, AgyStoreError> {
    read_listener_with_bytes(dir).map(|(parsed, _)| parsed)
}

fn read_gateway_with_bytes_repair(
    dir: &Path,
    repair: crate::private_file::Repair,
) -> std::result::Result<Option<(GatewayStoreFile, Vec<u8>)>, AgyStoreError> {
    let Some(bytes) = read_private_bounded_with(&dir.join(GATEWAY_FILE), MAX_FILE_BYTES, repair)?
    else {
        return Ok(None);
    };
    let probe: VersionProbe = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
    if probe.version != STORE_VERSION {
        return Err(AgyStoreError::UnsupportedVersion(probe.version));
    }
    let store: GatewayStoreFile = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
    store.validate().map_err(AgyStoreError::Corrupt)?;
    Ok(Some((store, bytes)))
}

fn read_gateway_with_bytes(
    dir: &Path,
) -> std::result::Result<Option<(GatewayStoreFile, Vec<u8>)>, AgyStoreError> {
    read_gateway_with_bytes_repair(dir, crate::private_file::Repair::Fix)
}

pub(crate) fn read_gateway_strict(
    dir: &Path,
) -> std::result::Result<Option<GatewayStoreFile>, AgyStoreError> {
    read_gateway_with_bytes(dir).map(|opt| opt.map(|(store, _)| store))
}

/// Read-only inspection of `agy-gateway.json` (never repairs permissions;
/// used by `uninstall --dry-run` and `doctor`).
pub(crate) fn read_gateway_inspect(
    dir: &Path,
) -> std::result::Result<Option<GatewayStoreFile>, AgyStoreError> {
    read_gateway_with_bytes_repair(dir, crate::private_file::Repair::Inspect)
        .map(|opt| opt.map(|(store, _)| store))
}

/// Read-only inspection of `agy-listener.json` (never repairs permissions).
pub(crate) fn read_listener_inspect(
    dir: &Path,
) -> std::result::Result<ListenerRead, AgyStoreError> {
    let Some(bytes) = read_private_bounded_with(
        &dir.join(creds::ENABLED_FILE),
        MAX_LISTENER_BYTES,
        crate::private_file::Repair::Inspect,
    )?
    else {
        return Ok(ListenerRead::Missing);
    };
    let probe: VersionProbe = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
    match probe.version {
        LISTENER_VERSION_V1 => {
            let v1: ListenerV1 = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
            Ok(ListenerRead::V1Broker {
                enabled: v1.enabled,
            })
        }
        LISTENER_VERSION_V2 => {
            let v2: ListenerConfig = parse_strict_json(&bytes).map_err(AgyStoreError::Corrupt)?;
            v2.validate().map_err(AgyStoreError::Corrupt)?;
            Ok(ListenerRead::V2(v2))
        }
        other => Err(AgyStoreError::UnsupportedVersion(other)),
    }
}

fn encode_gateway(store: &GatewayStoreFile) -> Result<Vec<u8>> {
    store
        .validate()
        .map_err(|why| anyhow::anyhow!("refusing to write invalid agy gateway store ({why})"))?;
    let bytes = serde_json::to_vec_pretty(store).context("failed to encode agy gateway store")?;
    if bytes.len() > MAX_FILE_BYTES {
        bail!("refusing to write agy gateway store over its size limit");
    }
    Ok(bytes)
}

fn encode_listener(listener: &ListenerConfig) -> Result<Vec<u8>> {
    listener
        .validate()
        .map_err(|why| anyhow::anyhow!("refusing to write invalid agy listener state ({why})"))?;
    let bytes = serde_json::to_vec(listener).context("failed to encode agy listener state")?;
    if bytes.len() > MAX_LISTENER_BYTES {
        bail!("refusing to write agy listener state over its size limit");
    }
    Ok(bytes)
}

fn commit_listener_locked(
    dir: &Path,
    old_bytes: Option<&[u8]>,
    listener: &ListenerConfig,
) -> Result<Persist> {
    let bytes = encode_listener(listener)?;
    #[cfg(test)]
    if let Some(hook) = BEFORE_MARKER_COMMIT.lock().unwrap().remove(dir) {
        hook();
    }
    let _endpoint_lock = lock_endpoint(dir)?;
    #[cfg(test)]
    if let Some(hook) = IN_MARKER_COMMIT_LOCK.lock().unwrap().remove(dir) {
        hook();
    }
    Ok(persist_private(
        &dir.join(creds::ENABLED_FILE),
        old_bytes,
        &bytes,
        MAX_LISTENER_BYTES,
    ))
}

// ------------------------------------------------------------------ Reconcile & Transitions

fn matches_listener(creds: &GatewayCredentials, listener: &ListenerRead) -> bool {
    matches!(
        listener,
        ListenerRead::V2(cfg)
            if cfg.mode == AgyMode::Gateway
                && cfg.generation == creds.generation
                && cfg.config_digest.as_deref() == Some(creds.config_digest().as_str())
    )
}

fn reconcile_pending(store: &mut GatewayStoreFile, listener: &ListenerRead) -> bool {
    let mut changed = false;
    if let Some(prev) = store.projection_previous.take() {
        let active_matches = store
            .active
            .as_ref()
            .is_some_and(|active| matches_listener(active, listener));
        if !active_matches && matches_listener(&prev, listener) {
            // An earlier projection crashed before committing agy-listener.json;
            // restore the committed `prev` credential as `active`.
            store.active = Some(prev);
        } else if !active_matches {
            // Listener moved on to another mode/generation; remember placeholder
            // only if it differs from whatever remains active.
            let same_as_active = store.active.as_ref().is_some_and(|a| {
                constant_time_eq(
                    a.placeholder_refresh.expose(),
                    prev.placeholder_refresh.expose(),
                )
            });
            if !same_as_active {
                store.retire_refresh(prev.placeholder_refresh.expose());
            }
        }
        changed = true;
    }
    if let Some(pending) = store.pending.take() {
        if matches_listener(&pending, listener) {
            if let Some(old_active) = store.active.replace(pending) {
                store.retire_refresh(old_active.placeholder_refresh.expose());
            }
        } else {
            store.retire_refresh(pending.placeholder_refresh.expose());
        }
        changed = true;
    }
    if changed {
        store.updated_at = now_rfc3339();
    }
    changed
}

fn next_gen(listener: &ListenerRead, gw: Option<&GatewayStoreFile>) -> Result<u64> {
    let floor = listener
        .generation()
        .max(gw.map_or(0, |store| store.last_generation));
    floor
        .checked_add(1)
        .context("the agy mode generation is exhausted")
}

/// Crash-safe three-step Gateway mode transition:
/// 1. Stage new credentials in `pending` and bump `last_generation` under
///    `agy-gateway.lock` (requires `Persist::Written`).
/// 2. Release `agy-gateway.lock`, then commit `agy-listener.json` under
///    `agy-endpoint.lock` (requires `Persist::Written`).
///    - On `NotWritten`: best-effort clear `pending` (keeping `active` &
///      `last_generation`).
///    - On `Unknown`: leave both `active` and `pending` untouched for
///      reconciliation.
/// 3. Promote `pending -> active` under `agy-gateway.lock` (retiring old
///    `active.placeholder_refresh`).
///
/// Never touches `agy-credentials.json`.
#[cfg_attr(not(test), allow(dead_code))] // Entry point consumed by PR-B CLI commands.
pub(crate) fn commit_gateway_mode(
    dir: &Path,
    base_url: &str,
    api_key: &str,
) -> Result<GatewayActivation> {
    let base_url = validate_gateway_base_url(base_url)?;
    let api_key = validate_gateway_api_key(api_key)?;
    let _mode_lock = lock_mode(dir)?;

    let (listener, listener_old) = read_listener_with_bytes(dir).map_err(anyhow::Error::new)?;
    let gw_lock = lock_gateway(dir)?;
    let mut current_gw = read_gateway_with_bytes(dir).map_err(anyhow::Error::new)?;
    let gw_last_gen = current_gw.as_ref().map(|(s, _)| s);
    let next_generation = next_gen(&listener, gw_last_gen)?;

    let placeholder_refresh = Secret::new(new_gateway_refresh_placeholder());
    let placeholder_access = Secret::new(new_gateway_access_placeholder());
    let new_creds = GatewayCredentials {
        generation: next_generation,
        base_url: base_url.clone(),
        api_key: Secret::new(api_key),
        placeholder_refresh: placeholder_refresh.clone(),
        placeholder_access: placeholder_access.clone(),
        created_at: now_rfc3339(),
    };
    let config_digest = new_creds.config_digest();

    let (mut staged, old_gw_bytes) = match current_gw.take() {
        Some((mut store, bytes)) => {
            reconcile_pending(&mut store, &listener);
            (store, Some(bytes))
        }
        None => (GatewayStoreFile::empty(next_generation), None),
    };
    staged.last_generation = next_generation;
    staged.pending = Some(new_creds);
    staged.updated_at = now_rfc3339();
    let staged_bytes = encode_gateway(&staged)?;
    let stage_persisted = persist_private(
        &dir.join(GATEWAY_FILE),
        old_gw_bytes.as_deref(),
        &staged_bytes,
        MAX_FILE_BYTES,
    );
    drop(gw_lock);
    require_written(stage_persisted, "agy gateway credential file")?;

    // Release agy-gateway.lock BEFORE committing agy-listener.json under
    // agy-endpoint.lock (strict lock order).
    let target_listener = ListenerConfig::gateway(next_generation, config_digest.clone());
    let commit_persisted = commit_listener_locked(dir, listener_old.as_deref(), &target_listener)?;
    match commit_persisted {
        Persist::Written => {}
        Persist::NotWritten => {
            // Best-effort rollback of pending while preserving active and
            // monotonic last_generation.
            if let Ok(_gw_lock) = lock_gateway(dir) {
                let mut rolled_back = staged.clone();
                if let Some(pending) = rolled_back.pending.take() {
                    rolled_back.retire_refresh(pending.placeholder_refresh.expose());
                }
                rolled_back.updated_at = now_rfc3339();
                if let Ok(bytes) = encode_gateway(&rolled_back) {
                    let _ = persist_private(
                        &dir.join(GATEWAY_FILE),
                        Some(&staged_bytes),
                        &bytes,
                        MAX_FILE_BYTES,
                    );
                }
            }
            bail!("the agy listener state was not written");
        }
        Persist::Unknown => {
            // Leave both active and pending untouched so the next reader or
            // transaction reconciles with the actual committed marker.
            bail!("the agy listener state could not be verified after writing");
        }
    }

    // Step 3: promote pending -> active. Step 2 already committed
    // `agy-listener.json`, so if Step 3 fails we return `Ok` with
    // `promotion_complete: false` so callers do not unnecessarily re-rotate;
    // runtime `resolve_activation` recovers seamlessly from `pending`.
    let promotion_complete = match (|| -> Result<bool> {
        let _gw_lock = lock_gateway(dir)?;
        let mut promoted = staged;
        if let Some(pending) = promoted.pending.take()
            && let Some(old_active) = promoted.active.replace(pending)
        {
            promoted.retire_refresh(old_active.placeholder_refresh.expose());
        }
        promoted.updated_at = now_rfc3339();
        let promoted_bytes = encode_gateway(&promoted)?;
        let promote_persisted = persist_private(
            &dir.join(GATEWAY_FILE),
            Some(&staged_bytes),
            &promoted_bytes,
            MAX_FILE_BYTES,
        );
        Ok(promote_persisted == Persist::Written)
    })() {
        Ok(true) => true,
        Ok(false) => {
            eprintln!(
                "agy: warning: gateway generation {next_generation} is committed but active promotion did not finish; runtime will recover from pending"
            );
            false
        }
        Err(_) => {
            eprintln!(
                "agy: warning: gateway generation {next_generation} is committed but active promotion failed; runtime will recover from pending"
            );
            false
        }
    };

    Ok(GatewayActivation {
        generation: next_generation,
        config_digest,
        placeholder_refresh,
        placeholder_access,
        base_url,
        promotion_complete,
    })
}

fn commit_non_gateway_mode(dir: &Path, mode: AgyMode) -> Result<ListenerConfig> {
    debug_assert!(matches!(mode, AgyMode::Broker | AgyMode::Disabled));
    let _mode_lock = lock_mode(dir)?;
    let (listener, listener_old) = read_listener_with_bytes(dir).map_err(anyhow::Error::new)?;

    let gw_lock = lock_gateway(dir)?;
    let current_gw = read_gateway_with_bytes(dir).map_err(anyhow::Error::new)?;
    let next_generation = next_gen(&listener, current_gw.as_ref().map(|(s, _)| s))?;

    // Advance durable generation floor in agy-gateway.json whenever it exists,
    // verified BEFORE writing agy-listener.json so generations can never be
    // reused even if agy-listener.json later goes missing.
    if let Some((mut store, old_gw_bytes)) = current_gw {
        reconcile_pending(&mut store, &listener);
        store.last_generation = next_generation;
        store.updated_at = now_rfc3339();
        let next_bytes = encode_gateway(&store)?;
        let persisted = persist_private(
            &dir.join(GATEWAY_FILE),
            Some(&old_gw_bytes),
            &next_bytes,
            MAX_FILE_BYTES,
        );
        drop(gw_lock);
        require_written(persisted, "agy gateway credential file")?;
    } else {
        drop(gw_lock);
    }

    let target = match mode {
        AgyMode::Broker => ListenerConfig::broker(next_generation),
        AgyMode::Disabled => ListenerConfig::disabled(next_generation),
        AgyMode::Gateway => unreachable!(),
    };
    let persisted = commit_listener_locked(dir, listener_old.as_deref(), &target)?;
    require_written(persisted, "agy listener state")?;
    Ok(target)
}

#[cfg_attr(not(test), allow(dead_code))] // Entry point consumed by PR-B CLI commands.
pub(crate) fn commit_broker_mode(dir: &Path) -> Result<ListenerConfig> {
    commit_non_gateway_mode(dir, AgyMode::Broker)
}

#[cfg_attr(not(test), allow(dead_code))] // Entry point consumed by PR-B CLI commands.
pub(crate) fn disable_listener_mode(dir: &Path) -> Result<ListenerConfig> {
    commit_non_gateway_mode(dir, AgyMode::Disabled)
}

/// Retires all stored Gateway credentials while preserving
/// `last_generation` (never deletes `agy-gateway.json`). Refuses if the
/// committed listener mode is currently `Gateway`.
#[cfg_attr(not(test), allow(dead_code))] // Entry point consumed by PR-B CLI commands.
pub(crate) fn retire_gateway_credentials(dir: &Path) -> Result<()> {
    let _mode_lock = lock_mode(dir)?;
    let listener = read_listener_strict(dir).map_err(anyhow::Error::new)?;
    if matches!(listener, ListenerRead::V2(ref cfg) if cfg.mode == AgyMode::Gateway) {
        bail!("cannot retire agy gateway credentials while Gateway mode is active");
    }
    let _gw_lock = lock_gateway(dir)?;
    let Some((mut store, old_bytes)) = read_gateway_with_bytes(dir).map_err(anyhow::Error::new)?
    else {
        return Ok(());
    };
    if let Some(active) = store.active.take() {
        store.retire_refresh(active.placeholder_refresh.expose());
    }
    if let Some(pending) = store.pending.take() {
        store.retire_refresh(pending.placeholder_refresh.expose());
    }
    if let Some(prev) = store.projection_previous.take() {
        store.retire_refresh(prev.placeholder_refresh.expose());
    }
    store.last_generation = store.last_generation.max(listener.generation());
    store.updated_at = now_rfc3339();
    let bytes = encode_gateway(&store)?;
    let persisted = persist_private(
        &dir.join(GATEWAY_FILE),
        Some(&old_bytes),
        &bytes,
        MAX_FILE_BYTES,
    );
    require_written(persisted, "agy gateway credential file")
}

/// Result of an in-place Gateway credential projection (preserving the
/// existing `placeholder_refresh` and `placeholder_access` tokens).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectedGateway {
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
}

/// Coordinates writing `agy-providers.json` together with a crash-recoverable
/// in-place projection to `agy-gateway.json` + `agy-listener.json` when Gateway
/// mode is currently active and `(base_url, api_key)` changed.
///
/// Preserves `placeholder_refresh`, `placeholder_access`, `created_at`,
/// `retired_placeholders`, and `mode = Gateway` verbatim so running clients
/// (`agy` CLI, VS Code extension, Desktop App) never re-login or restart.
///
/// Crash-recovery and rollback protocol:
/// 1. Caller holds `agy-command.lock` -> `agy-mode.lock` (`_mode_lock`) ->
///    `agy-gateway.lock` (`gw_lock`) -> `agy-providers.lock` (`providers_lock`).
/// 2. Pre-validates and encodes `agy-gateway.json` (retaining old `active` in
///    `projection_previous`) and `agy-listener.json` BEFORE writing any file.
/// 3. Step 1: writes `agy-gateway.json` (`active = new`, `projection_previous = old`).
///    A crash here leaves `agy-listener.json` pointing at `old`, which
///    `resolve_activation()` recovers seamlessly from `projection_previous`.
/// 4. Step 2: invokes `write_providers()` which returns `(T, Persist)` verified
///    against on-disk bytes after any ambiguous error.
///    - On `Persist::NotWritten`: restores `agy-gateway.json` and verifies
///      restoration (propagating rollback failures explicitly).
///    - On `Persist::Unknown` or error: restores BOTH `agy-gateway.json` and
///      `agy-providers.json` via `restore_providers()` and propagates any
///      rollback failure explicitly.
/// 5. Releases `agy-providers.lock` and `agy-gateway.lock` BEFORE locking
///    `agy-endpoint.lock` (strict lock order).
/// 6. Step 3: commits `agy-listener.json` with `(next_generation, config_digest)`.
///    - On `Persist::NotWritten` or error: requires BOTH `agy-gateway.lock` and
///      `agy-providers.lock` to be re-acquired cleanly (never ignores lock
///      errors) before restoring and verifying BOTH `agy-gateway.json` and
///      `agy-providers.json`, propagating any lock or rollback failure.
///    - On `Persist::Unknown`: leaves `projection_previous` intact so either
///      outcome remains recoverable on disk and returns an explicit error.
/// 7. Step 4 (best-effort cleanup): re-acquires `agy-gateway.lock` under
///    `_mode_lock` and clears `projection_previous = None` once
///    `agy-listener.json` is committed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_provider_with_gateway_projection<T>(
    dir: &Path,
    _mode_lock: &std::fs::File,
    gw_lock: std::fs::File,
    providers_lock: std::fs::File,
    active_base_url: Option<&str>,
    active_api_key: Option<&str>,
    write_providers: impl FnOnce() -> Result<(T, Persist)>,
    restore_providers: impl FnOnce() -> Result<()>,
    reacquire_providers_lock: impl Fn() -> Result<std::fs::File>,
) -> Result<(T, Option<ProjectedGateway>)> {
    let (listener, listener_old) = read_listener_with_bytes(dir).map_err(anyhow::Error::new)?;
    let is_gateway = matches!(
        listener,
        ListenerRead::V2(ref cfg) if cfg.mode == AgyMode::Gateway
    );
    let current_gw = read_gateway_with_bytes(dir).map_err(anyhow::Error::new)?;

    let projection = if is_gateway
        && let (Some(base_url), Some(api_key), Some((mut gw_store, old_gw_bytes))) =
            (active_base_url, active_api_key, current_gw)
    {
        let base_url = validate_gateway_base_url(base_url)?;
        let api_key = validate_gateway_api_key(api_key)?;
        reconcile_pending(&mut gw_store, &listener);
        if let Some(active) = gw_store.active.as_ref()
            && active.base_url == base_url
            && constant_time_eq(active.api_key.expose(), &api_key)
        {
            None
        } else {
            let next_generation = next_gen(&listener, Some(&gw_store))?;
            if let Some(previous_active) = gw_store.active.clone() {
                let mut next_active = previous_active.clone();
                // Preserve placeholder_refresh, placeholder_access, created_at,
                // retired_placeholders, and Gateway mode verbatim!
                next_active.generation = next_generation;
                next_active.base_url = base_url;
                next_active.api_key = Secret::new(api_key);
                let config_digest = next_active.config_digest();
                gw_store.active = Some(next_active);
                gw_store.projection_previous = Some(previous_active);
                gw_store.last_generation = next_generation;
                gw_store.pending = None;
                gw_store.updated_at = now_rfc3339();
                let staged_gw_bytes = encode_gateway(&gw_store)?;
                let mut finalized_gw_store = gw_store;
                finalized_gw_store.projection_previous = None;
                let finalized_gw_bytes = encode_gateway(&finalized_gw_store)?;
                let next_listener = ListenerConfig::gateway(next_generation, config_digest.clone());
                // Validate & encode listener BEFORE touching any file.
                let _ = encode_listener(&next_listener)?;
                Some((
                    old_gw_bytes,
                    staged_gw_bytes,
                    finalized_gw_bytes,
                    next_listener,
                    ProjectedGateway {
                        generation: next_generation,
                        config_digest,
                    },
                ))
            } else {
                None
            }
        }
    } else {
        None
    };

    let Some((old_gw_bytes, staged_gw_bytes, finalized_gw_bytes, next_listener, projected)) =
        projection
    else {
        let (value, persisted) = write_providers()?;
        drop(providers_lock);
        drop(gw_lock);
        require_written(persisted, "agy provider store")?;
        return Ok((value, None));
    };

    // Step 1: write crash-recoverable agy-gateway.json (active = new,
    // projection_previous = old) under agy-gateway.lock.
    let gw_path = dir.join(GATEWAY_FILE);
    let gw_persisted = persist_private(
        &gw_path,
        Some(&old_gw_bytes),
        &staged_gw_bytes,
        MAX_FILE_BYTES,
    );
    if gw_persisted != Persist::Written {
        drop(providers_lock);
        drop(gw_lock);
        return Err(require_written(gw_persisted, "agy gateway credential file")
            .expect_err("non-written persist must fail"));
    }

    // Step 2: write agy-providers.json with read-back verification; roll back
    // agy-gateway.json (and agy-providers.json if ambiguous) on failure and
    // propagate any rollback error explicitly.
    let written = match write_providers() {
        Ok((value, Persist::Written)) => value,
        Ok((_, Persist::NotWritten)) => {
            let gw_rb = persist_private(
                &gw_path,
                Some(&staged_gw_bytes),
                &old_gw_bytes,
                MAX_FILE_BYTES,
            );
            drop(providers_lock);
            drop(gw_lock);
            if gw_rb != Persist::Written {
                bail!(
                    "the agy provider store was not written, and rolling back agy-gateway.json failed ({gw_rb:?})"
                );
            }
            bail!("the agy provider store was not written");
        }
        Ok((_, Persist::Unknown)) => {
            let gw_rb = persist_private(
                &gw_path,
                Some(&staged_gw_bytes),
                &old_gw_bytes,
                MAX_FILE_BYTES,
            );
            let prov_rb = restore_providers();
            drop(providers_lock);
            drop(gw_lock);
            let mut details =
                vec!["the agy provider store could not be verified after writing".to_string()];
            if gw_rb != Persist::Written {
                details.push(format!("rollback of agy-gateway.json failed ({gw_rb:?})"));
            }
            if let Err(rb_err) = prov_rb {
                details.push(format!(
                    "rollback of agy-providers.json failed ({rb_err:#})"
                ));
            }
            bail!("{}", details.join("; "));
        }
        Err(error) => {
            let gw_rb = persist_private(
                &gw_path,
                Some(&staged_gw_bytes),
                &old_gw_bytes,
                MAX_FILE_BYTES,
            );
            let prov_rb = restore_providers();
            drop(providers_lock);
            drop(gw_lock);
            let mut rb_errors = Vec::new();
            if gw_rb != Persist::Written {
                rb_errors.push(format!("agy-gateway.json rollback failed ({gw_rb:?})"));
            }
            if let Err(rb_err) = prov_rb {
                rb_errors.push(format!("agy-providers.json rollback failed ({rb_err:#})"));
            }
            if !rb_errors.is_empty() {
                return Err(error.context(format!(
                    "provider store write failed and rollback was incomplete: {}",
                    rb_errors.join("; ")
                )));
            }
            return Err(error);
        }
    };

    // Release agy-providers.lock and agy-gateway.lock BEFORE acquiring
    // agy-endpoint.lock (strict lock order).
    drop(providers_lock);
    drop(gw_lock);

    // Helper for lock-checked dual-file rollback on Step 3 failure.
    let rollback_both = |cause: String| -> anyhow::Error {
        let gw_lock = match lock_gateway(dir) {
            Ok(lock) => lock,
            Err(lock_err) => {
                return anyhow::anyhow!(
                    "{cause}; rollback aborted because agy-gateway.lock could not be re-acquired ({lock_err:#})"
                );
            }
        };
        let providers_lock = match reacquire_providers_lock() {
            Ok(lock) => lock,
            Err(lock_err) => {
                drop(gw_lock);
                return anyhow::anyhow!(
                    "{cause}; rollback aborted because agy-providers.lock could not be re-acquired ({lock_err:#})"
                );
            }
        };
        let gw_rb = persist_private(
            &gw_path,
            Some(&staged_gw_bytes),
            &old_gw_bytes,
            MAX_FILE_BYTES,
        );
        let prov_rb = restore_providers();
        drop(providers_lock);
        drop(gw_lock);
        let mut rb_errors = Vec::new();
        if gw_rb != Persist::Written {
            rb_errors.push(format!("agy-gateway.json rollback failed ({gw_rb:?})"));
        }
        if let Err(rb_err) = prov_rb {
            rb_errors.push(format!("agy-providers.json rollback failed ({rb_err:#})"));
        }
        if rb_errors.is_empty() {
            anyhow::anyhow!("{cause}")
        } else {
            anyhow::anyhow!("{cause}; rollback was incomplete: {}", rb_errors.join("; "))
        }
    };

    // Step 3: commit agy-listener.json with updated (generation, config_digest).
    match commit_listener_locked(dir, listener_old.as_deref(), &next_listener) {
        Ok(Persist::Written) => {
            // Step 4 (best-effort cleanup): clear `projection_previous` under
            // `agy-gateway.lock`. If this fails, `active` already matches the
            // committed `agy-listener.json` and the next transition reconciles it.
            if let Ok(_gw_lock) = lock_gateway(dir) {
                let _ = persist_private(
                    &gw_path,
                    Some(&staged_gw_bytes),
                    &finalized_gw_bytes,
                    MAX_FILE_BYTES,
                );
            }
            Ok((written, Some(projected)))
        }
        Ok(Persist::NotWritten) => Err(rollback_both(
            "the agy listener state was not written".to_string(),
        )),
        Ok(Persist::Unknown) => {
            // Keep `projection_previous` intact so whichever outcome landed in
            // `agy-listener.json` recovers cleanly via `resolve_activation()`.
            bail!("the agy listener state could not be verified after writing")
        }
        Err(error) => Err(rollback_both(format!("{error:#}"))),
    }
}

// ------------------------------------------------------------------ Activation resolution

/// Resolves the active Agy mode for proxy startup. In Gateway mode, recovers
/// seamlessly from `pending` (interrupted mode commit) or `projection_previous`
/// (interrupted in-place provider projection before `agy-listener.json`
/// committed).
pub(crate) fn resolve_activation(dir: &Path) -> ResolvedActivation {
    let listener = match read_listener_strict(dir) {
        Ok(listener) => listener,
        Err(_) => return ResolvedActivation::Invalid("listener_invalid"),
    };
    match listener {
        ListenerRead::Missing | ListenerRead::V1Broker { enabled: false } => {
            ResolvedActivation::AbsentOrDisabled
        }
        ListenerRead::V1Broker { enabled: true } => ResolvedActivation::Broker {
            generation: 0,
            is_v1: true,
        },
        ListenerRead::V2(cfg) => match cfg.mode {
            AgyMode::Disabled => ResolvedActivation::AbsentOrDisabled,
            AgyMode::Broker => ResolvedActivation::Broker {
                generation: cfg.generation,
                is_v1: false,
            },
            AgyMode::Gateway => {
                let Some(expected_digest) = cfg.config_digest else {
                    return ResolvedActivation::Invalid("gateway_missing_digest");
                };
                let store = match read_gateway_strict(dir) {
                    Ok(Some(store)) => store,
                    Ok(None) => return ResolvedActivation::Invalid("gateway_missing"),
                    Err(_) => return ResolvedActivation::Invalid("gateway_invalid"),
                };
                if let Some(active) = store.active.as_ref()
                    && active.generation == cfg.generation
                    && active.config_digest() == expected_digest
                {
                    return ResolvedActivation::Gateway {
                        creds: active.clone(),
                        config_digest: expected_digest,
                        is_recovered_pending: false,
                    };
                }
                if let Some(pending) = store.pending
                    && pending.generation == cfg.generation
                    && pending.config_digest() == expected_digest
                {
                    return ResolvedActivation::Gateway {
                        creds: pending,
                        config_digest: expected_digest,
                        is_recovered_pending: true,
                    };
                }
                if let Some(prev) = store.projection_previous
                    && prev.generation == cfg.generation
                    && prev.config_digest() == expected_digest
                    && store.active.as_ref().is_some_and(|active| {
                        constant_time_eq(
                            prev.placeholder_refresh.expose(),
                            active.placeholder_refresh.expose(),
                        ) && constant_time_eq(
                            prev.placeholder_access.expose(),
                            active.placeholder_access.expose(),
                        )
                    })
                {
                    return ResolvedActivation::Gateway {
                        creds: prev,
                        config_digest: expected_digest,
                        is_recovered_pending: true,
                    };
                }
                ResolvedActivation::Invalid("gateway_mismatch")
            }
        },
    }
}

// ------------------------------------------------------------------ Endpoint ownership

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointV1 {
    version: u64,
    listen: SocketAddr,
    main_listen: String,
}

pub(crate) fn endpoint_v2_bytes(
    listen: SocketAddr,
    main_listen: &str,
    mode: AgyMode,
    generation: u64,
    config_digest: Option<&str>,
    owner_id: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&EndpointV2 {
        version: ENDPOINT_VERSION_V2,
        listen,
        main_listen: main_listen.to_string(),
        mode,
        generation,
        config_digest: config_digest.map(str::to_string),
        owner_id: Some(owner_id.to_string()),
    })?)
}

/// Reads either a v2 `agy-endpoint.json` or a legacy v1 file (represented as
/// `mode: Broker, generation: 0, config_digest: None, owner_id: None`).
fn parse_endpoint_v2(bytes: &[u8]) -> Option<EndpointV2> {
    let probe: VersionProbe = parse_strict_json(bytes).ok()?;
    match probe.version {
        ENDPOINT_VERSION_V1 => {
            let v1: EndpointV1 = parse_strict_json(bytes).ok()?;
            if v1.version != ENDPOINT_VERSION_V1 {
                return None;
            }
            Some(EndpointV2 {
                version: ENDPOINT_VERSION_V1,
                listen: v1.listen,
                main_listen: v1.main_listen,
                mode: AgyMode::Broker,
                generation: 0,
                config_digest: None,
                owner_id: None,
            })
        }
        ENDPOINT_VERSION_V2 => {
            let v2: EndpointV2 = parse_strict_json(bytes).ok()?;
            if v2.version != ENDPOINT_VERSION_V2 {
                return None;
            }
            Some(v2)
        }
        _ => None,
    }
}

pub(crate) fn read_endpoint_v2(dir: &Path) -> Option<EndpointV2> {
    let bytes = read_private_bounded(&dir.join(creds::ENDPOINT_FILE), MAX_ENDPOINT_BYTES)
        .ok()
        .flatten()?;
    parse_endpoint_v2(&bytes)
}

/// Strictly inspect-only endpoint reader for WebUI / read-only observation:
/// never repairs permissions (`Repair::Inspect`).
#[cfg(feature = "ui")]
pub(crate) fn read_endpoint_v2_inspect(dir: &Path) -> Option<EndpointV2> {
    let bytes = match crate::private_file::read_with(
        &dir.join(creds::ENDPOINT_FILE),
        MAX_ENDPOINT_BYTES,
        crate::private_file::Repair::Inspect,
    ) {
        crate::private_file::PrivateRead::Bytes { bytes, .. }
            if bytes.len() <= MAX_ENDPOINT_BYTES =>
        {
            bytes
        }
        _ => return None,
    };
    parse_endpoint_v2(&bytes)
}

fn with_optional_guard<T>(
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match guard {
        Some(guard) => guard.guarded(f),
        None => f(),
    }
}

fn loopback_accepting(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
        && addr.port() != 0
        && TcpStream::connect_timeout(&addr, LIVE_CHECK_TIMEOUT).is_ok()
}

/// Publishes `agy-endpoint.json` with a fresh `owner_id`, strictly serialized
/// against marker commits under `agy-endpoint.lock` (and under `DesktopGuard`
/// in `Single`). Returns `Superseded` without writing if `agy-listener.json`
/// already moved on.
pub(crate) fn publish_endpoint_owned(
    dir: &Path,
    listen: SocketAddr,
    main_listen: &str,
    expected: &DesiredEndpoint,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) -> PublishOutcome {
    let outcome = with_optional_guard(guard, || {
        let _endpoint_lock = lock_endpoint(dir)?;
        let current = read_listener_strict(dir)
            .ok()
            .and_then(|listener| listener.desired_active());
        if current.as_ref() != Some(expected) {
            return Ok(PublishOutcome::Superseded);
        }
        let owner_id = uuid::Uuid::new_v4().simple().to_string();
        let bytes = endpoint_v2_bytes(
            listen,
            main_listen,
            expected.mode,
            expected.generation,
            expected.config_digest.as_deref(),
            &owner_id,
        )?;
        let path = dir.join(creds::ENDPOINT_FILE);
        let old = read_private_bounded(&path, MAX_ENDPOINT_BYTES)
            .ok()
            .flatten();
        match persist_private(&path, old.as_deref(), &bytes, MAX_ENDPOINT_BYTES) {
            Persist::Written => {
                eprintln!("agy listener on http://{listen}");
                Ok(PublishOutcome::Published { owner_id })
            }
            Persist::NotWritten | Persist::Unknown => {
                // Only remove if read-back shows our own owner_id (never
                // clobber another owner).
                if read_endpoint_v2(dir).is_some_and(|e| e.owner_id.as_deref() == Some(&owner_id)) {
                    let _ = creds::remove_if_present(&path);
                }
                Ok(PublishOutcome::Failed)
            }
        }
    });
    match outcome {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("agy listener unavailable: {error:#}");
            PublishOutcome::Failed
        }
    }
}

/// Removes a stale `agy-endpoint.json` BEFORE `State::build`, preserving a
/// live owner whose `(mode, generation, config_digest)` still matches the
/// valid desired `agy-listener.json`.
pub(crate) fn cleanup_stale_endpoint(
    dir: &Path,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) {
    let _ = with_optional_guard(guard, || {
        let _endpoint_lock = lock_endpoint(dir)?;
        let desired = read_listener_strict(dir)
            .ok()
            .and_then(|listener| listener.desired_active());
        if let (Some(desired), Some(existing)) = (desired, read_endpoint_v2(dir))
            && desired.matches_endpoint(&existing)
            && loopback_accepting(existing.listen)
        {
            return Ok(());
        }
        creds::remove_if_present(&dir.join(creds::ENDPOINT_FILE))
    });
}

/// Unpublishes `agy-endpoint.json` ONLY if its `owner_id` matches `owner_id`.
/// Safe to call even after `retire.retire()` in `Single` because it acquires
/// `agy-endpoint.lock` only and checks exact ownership.
pub(crate) fn unpublish_endpoint_if_owned(dir: &Path, owner_id: &str) {
    let Ok(_endpoint_lock) = lock_endpoint(dir) else {
        return;
    };
    if read_endpoint_v2(dir).is_some_and(|endpoint| endpoint.owner_id.as_deref() == Some(owner_id))
    {
        let _ = creds::remove_if_present(&dir.join(creds::ENDPOINT_FILE));
    }
}

/// Refreshes an already-published `agy-endpoint.json` in place with a
/// hot-reloaded `(generation, config_digest)` ONLY when:
/// - the current `agy-endpoint.json` is still owned by `owner_id`,
/// - `agy-listener.json` commits `AgyMode::Gateway` with the exact same
///   `(generation, config_digest)`, and
/// - the endpoint's `(generation, config_digest)` actually differs.
///
/// Lock order: `DesktopGuard` (Single only) -> `agy-endpoint.lock`.
/// Caller MUST NOT hold `agy-gateway.lock` or `agy-providers.lock`.
pub(crate) fn refresh_endpoint_if_owned(
    dir: &Path,
    owner_id: &str,
    generation: u64,
    config_digest: &str,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) -> bool {
    let expected = DesiredEndpoint {
        mode: AgyMode::Gateway,
        generation,
        config_digest: Some(config_digest.to_string()),
    };
    with_optional_guard(guard, || {
        let _endpoint_lock = lock_endpoint(dir)?;
        let current = read_listener_strict(dir)
            .ok()
            .and_then(|listener| listener.desired_active());
        if current.as_ref() != Some(&expected) {
            return Ok(false);
        }
        let Some(existing) = read_endpoint_v2(dir) else {
            return Ok(false);
        };
        if existing.owner_id.as_deref() != Some(owner_id) {
            return Ok(false);
        }
        if expected.matches_endpoint(&existing) {
            return Ok(false);
        }
        let bytes = endpoint_v2_bytes(
            existing.listen,
            &existing.main_listen,
            AgyMode::Gateway,
            generation,
            Some(config_digest),
            owner_id,
        )?;
        let path = dir.join(creds::ENDPOINT_FILE);
        let old = read_private_bounded(&path, MAX_ENDPOINT_BYTES)
            .ok()
            .flatten();
        Ok(persist_private(&path, old.as_deref(), &bytes, MAX_ENDPOINT_BYTES) == Persist::Written)
    })
    .unwrap_or(false)
}

// ------------------------------------------------------------------ Readiness & Activation

/// The authenticated local readiness endpoint path on `oauth2.googleapis.com:443`.
pub(crate) fn agy_readiness_path() -> String {
    format!(
        "/.well-known/{}-local-proxy/agy-readiness",
        crate::provider_profiles::bin()
    )
}

/// Probes `address` over TLS on `oauth2.googleapis.com:443` with the
/// installation's `STATE_TOKEN_HEADER` and parses the JSON readiness payload.
pub(crate) fn probe_readiness(
    address: SocketAddr,
    ca_pem: &str,
    ca_key_pem: &str,
) -> Result<Readiness> {
    use std::io::{Read, Write};
    if !address.ip().is_loopback() || address.port() == 0 {
        bail!("the agy listener address is not loopback");
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(cert.context("unreadable CA certificate")?)?;
    }
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();

    let deadline = Instant::now() + PROBE_TOTAL_TIMEOUT;
    let left = || {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .context("the agy listener did not answer in time")
    };
    let mut stream = TcpStream::connect_timeout(&address, PROBE_CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(left()?))?;
    stream.set_write_timeout(Some(left()?))?;

    let host = crate::local_proxy::agy::OAUTH_HOST;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.set_read_timeout(Some(left()?))?;
        if stream.read(&mut byte)? != 1 || head.len() > 1024 {
            bail!("the agy listener closed the connection");
        }
        head.push(byte[0]);
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        bail!("the agy listener refused the OAuth host");
    }

    let name = rustls::pki_types::ServerName::try_from(host)?.to_owned();
    let mut connection = rustls::ClientConnection::new(std::sync::Arc::new(config), name)?;
    let mut tls = rustls::Stream::new(&mut connection, &mut stream);
    let path = agy_readiness_path();
    let token = crate::local_proxy::local_path_token(&path, ca_key_pem);
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\n{}: {token}\r\nConnection: close\r\n\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER
    );
    tls.write_all(request.as_bytes())?;
    tls.flush()?;

    let mut raw = Vec::new();
    let mut buf = [0_u8; 1024];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len() + n > MAX_READINESS_RESPONSE_BYTES {
                    bail!("the agy readiness response was too large");
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error).context("failed to read agy readiness response"),
        }
    }
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        bail!("invalid agy readiness response");
    };
    let status_line = std::str::from_utf8(&raw[..split])
        .ok()
        .and_then(|head| head.lines().next())
        .context("invalid agy readiness response status line")?;
    if !status_line.starts_with("HTTP/1.1 200 ") {
        bail!("agy readiness probe refused ({status_line})");
    }
    let body = &raw[split + 4..];
    let readiness: Readiness =
        parse_strict_json(body).map_err(|_| anyhow::anyhow!("invalid agy readiness JSON"))?;
    if readiness.version != LISTENER_VERSION_V2 {
        bail!("unsupported agy readiness version {}", readiness.version);
    }
    Ok(readiness)
}

/// Confirms that `agy-endpoint.json` AND the live readiness probe match the
/// exact expected `(mode, generation, config_digest)`.
pub(crate) fn verify_readiness(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    expected: &ListenerConfig,
) -> Result<SocketAddr> {
    let endpoint = read_endpoint_v2(dir).context("agy endpoint is not published")?;
    if !expected.matches_endpoint(&endpoint) {
        bail!("agy endpoint does not match expected mode or generation");
    }
    let readiness = probe_readiness(endpoint.listen, ca_pem, ca_key_pem)?;
    if !expected.matches_readiness(&readiness) {
        bail!("agy listener readiness does not match expected mode or generation");
    }
    Ok(endpoint.listen)
}

/// Polls until the running proxy converges on `desired`.
/// - For `Gateway` / `Broker`: requires `agy-endpoint.json` AND live
///   `probe_readiness` to match exact `(mode, generation, config_digest)`.
/// - For `Disabled`: requires `agy-endpoint.json` to be absent OR its loopback
///   port to refuse TCP connections.
pub(crate) fn wait_for_desired_state(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    desired: &ListenerConfig,
    deadline: Instant,
) -> Result<Option<SocketAddr>> {
    loop {
        match desired.mode {
            AgyMode::Gateway | AgyMode::Broker => {
                if let Ok(address) = verify_readiness(dir, ca_pem, ca_key_pem, desired) {
                    return Ok(Some(address));
                }
            }
            AgyMode::Disabled => match read_endpoint_v2(dir) {
                None => {
                    if !dir.join(creds::ENDPOINT_FILE).exists() {
                        return Ok(None);
                    }
                    // Unreadable/corrupt endpoint file: wait until absent.
                }
                Some(endpoint) => {
                    if !loopback_accepting(endpoint.listen) {
                        return Ok(None);
                    }
                }
            },
        }
        if Instant::now() >= deadline {
            bail!(
                "the agy listener did not converge on the desired {:?} generation {}; see `{bin} logs`",
                desired.mode,
                desired.generation,
                bin = BRAND.binary_name
            );
        }
        std::thread::sleep(READY_POLL_INTERVAL);
    }
}

/// Topology-aware activation helper: restarts/starts the service and waits
/// until it converges on `desired`.
///
/// For `ServiceTopology::PerEnvironment`, verifies that `root` matches the
/// process's default environment root so restarting the service and polling
/// readiness always refer to the same environment (N2).
#[allow(dead_code)] // Called by PR-B CLI commands and PR-A unit tests.
pub(crate) fn activate_desired_state(
    root: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    desired: &ListenerConfig,
    wait: Duration,
) -> Result<Option<SocketAddr>> {
    match crate::policy().service_topology {
        crate::ServiceTopology::Single => {
            if let Err(reload_err) = crate::service_ops::reload_active() {
                crate::service_ops::start_active().with_context(|| {
                    format!("failed to start service after reload failed: {reload_err:#}")
                })?;
            }
        }
        crate::ServiceTopology::PerEnvironment => {
            let requested = crate::environment_scope::normalize(root)?;
            if let Some(scope) = crate::environment_scope::active() {
                let active_dir = crate::environment_scope::normalize(&scope.directory)?;
                if scope.isolated || active_dir != requested {
                    bail!(
                        "cannot activate agy for {} when the active environment scope is {}",
                        requested.display(),
                        active_dir.display()
                    );
                }
            } else {
                let (_, current_root) = crate::environment_scope::layout()?;
                if requested != current_root {
                    bail!(
                        "cannot activate agy for {} when the active environment root is {}",
                        requested.display(),
                        current_root.display()
                    );
                }
            }
            crate::run_service_restart()?;
        }
    }
    wait_for_desired_state(root, ca_pem, ca_key_pem, desired, Instant::now() + wait)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_redacts_debug_and_round_trips_serde() {
        let s = Secret::new("SENTINEL_KEY_VALUE");
        assert!(!format!("{s:?}").contains("SENTINEL"));
        assert_eq!(format!("{s:?}"), "[redacted]");
        let json = serde_json::to_string(&s).unwrap();
        assert_eq!(json, "\"SENTINEL_KEY_VALUE\"");
        let parsed: Secret = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.expose(), "SENTINEL_KEY_VALUE");
    }

    #[test]
    fn url_and_api_key_validation() {
        assert_eq!(
            validate_gateway_base_url(" https://gw.example.com/ ").unwrap(),
            "https://gw.example.com"
        );
        assert_eq!(
            validate_gateway_base_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_gateway_base_url("http://[::1]:9090").unwrap(),
            "http://[::1]:9090"
        );
        assert_eq!(
            validate_gateway_base_url("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        for bad in [
            "",
            "http://gw.example.com",
            "http://0.0.0.0:8080",
            "http://[::]:8080",
            "https://user:pass@gw.example.com",
            "https://gw.example.com/subpath",
            "https://gw.example.com?a=1",
            "https://gw.example.com#frag",
            "ftp://gw.example.com",
        ] {
            let err = validate_gateway_base_url(bad).unwrap_err().to_string();
            assert!(!bad.is_empty() || !err.is_empty());
            if bad.len() > 8 {
                assert!(!err.contains(bad), "error echoed raw URL: {err}");
            }
        }

        assert_eq!(
            validate_gateway_api_key(" sk-valid-key ").unwrap(),
            "sk-valid-key"
        );
        for bad in [
            "".to_string(),
            "a".repeat(MAX_API_KEY_BYTES + 1),
            "bad\r\nheader".to_string(),
            "\nsk-leading-nl".to_string(),
            "sk-trailing-cr\r".to_string(),
            "sk-nul\0byte".to_string(),
            crate::local_secret::issue(),
            creds::new_placeholder(),
            new_gateway_refresh_placeholder(),
            new_gateway_access_placeholder(),
            format!("otherbrand-agy-{}", "A".repeat(43)),
            format!("otherbrand-agy-gw-rt-{}", "B".repeat(43)),
            format!("otherbrand-agy-gw-at-{}", "C".repeat(43)),
            // Brand name containing `-agy-` (`N4`).
            format!("my-agy-brand-agy-{}", "D".repeat(43)),
            format!("my-agy-brand-agy-gw-rt-{}", "E".repeat(43)),
        ] {
            assert!(validate_gateway_api_key(&bad).is_err(), "accepted bad key");
        }
        // Multibyte UTF-8 key of length 44 bytes (split index 1 inside `é`)
        // must never panic or echo the secret value.
        let multibyte = format!("\u{00e9}{}", "a".repeat(42));
        if let Err(err) = validate_gateway_api_key(&multibyte) {
            let text = err.to_string();
            assert!(
                !text.contains(&multibyte),
                "error echoed multibyte key: {text}"
            );
        }
        assert!(!is_any_brand_agy_placeholder(&multibyte));
    }

    #[test]
    fn has_active_or_invalid_agy_gates_doctor_strictly() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        // Missing listener + residual files (retired creds, shell state, empty shims) -> false.
        assert!(!has_active_or_invalid_agy(root));
        std::fs::create_dir_all(root.join("shims")).unwrap();
        std::fs::write(root.join("agy-shell.json"), b"{}").unwrap();
        assert!(has_any_agy_state(root));
        assert!(!has_active_or_invalid_agy(root));

        // V1 disabled -> false.
        crate::private_file::write(
            &root.join(creds::ENABLED_FILE),
            br#"{"version":1,"enabled":false}"#,
        )
        .unwrap();
        assert!(!has_active_or_invalid_agy(root));
        // V1 enabled -> true.
        crate::private_file::write(
            &root.join(creds::ENABLED_FILE),
            br#"{"version":1,"enabled":true}"#,
        )
        .unwrap();
        assert!(has_active_or_invalid_agy(root));

        // V2 Gateway -> true.
        commit_gateway_mode(root, "https://gw.example.com", "sk-1").unwrap();
        assert!(has_active_or_invalid_agy(root));

        // V2 Disabled (even with gateway store file present) -> false.
        disable_listener_mode(root).unwrap();
        assert!(!has_active_or_invalid_agy(root));

        // V2 Broker -> true.
        commit_broker_mode(root).unwrap();
        assert!(has_active_or_invalid_agy(root));

        // Malformed listener -> true so doctor surfaces the error.
        std::fs::write(root.join(creds::ENABLED_FILE), b"{not-json").unwrap();
        assert!(has_active_or_invalid_agy(root));
    }

    #[test]
    fn commit_gateway_broker_disable_and_monotonic_floor_across_missing_listener() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // First Gateway commit -> generation 1.
        let act1 = commit_gateway_mode(root, "https://gw1.example.com", "sk-gw-1").unwrap();
        assert_eq!(act1.generation, 1);
        assert!(is_gateway_refresh_placeholder(
            act1.placeholder_refresh.expose()
        ));
        assert!(is_gateway_access_placeholder(
            act1.placeholder_access.expose()
        ));
        assert!(!creds::listener_enabled(root));
        let l1 = read_listener_strict(root).unwrap();
        assert!(
            matches!(l1, ListenerRead::V2(ref c) if c.mode == AgyMode::Gateway && c.generation == 1)
        );
        assert!(matches!(
            resolve_activation(root),
            ResolvedActivation::Gateway { .. }
        ));

        // Switch to Broker -> generation 2; gateway store floor advances to 2.
        let b2 = commit_broker_mode(root).unwrap();
        assert_eq!((b2.mode, b2.generation), (AgyMode::Broker, 2));
        assert!(creds::listener_enabled(root));
        assert_eq!(
            read_gateway_strict(root).unwrap().unwrap().last_generation,
            2
        );

        // Disable -> generation 3; gateway store floor advances to 3.
        let d3 = disable_listener_mode(root).unwrap();
        assert_eq!((d3.mode, d3.generation), (AgyMode::Disabled, 3));
        assert!(!creds::listener_enabled(root));
        assert_eq!(
            read_gateway_strict(root).unwrap().unwrap().last_generation,
            3
        );

        // Delete agy-listener.json completely: generation floor MUST remain 3!
        std::fs::remove_file(root.join(creds::ENABLED_FILE)).unwrap();
        assert!(matches!(
            read_listener_strict(root),
            Ok(ListenerRead::Missing)
        ));

        // Next Gateway commit MUST get generation 4 (never reuse 1, 2, or 3!).
        let act4 = commit_gateway_mode(root, "https://gw4.example.com", "sk-gw-4").unwrap();
        assert_eq!(act4.generation, 4);
        let store = read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(store.last_generation, 4);
        assert!(store.pending.is_none());
        assert_eq!(store.active.as_ref().unwrap().generation, 4);
        assert!(
            store
                .retired_placeholders
                .contains(&act1.placeholder_refresh.expose().to_string())
        );

        // Retiring credentials while Gateway is active is refused.
        assert!(retire_gateway_credentials(root).is_err());

        // Switching to Disabled allows retiring credentials without deleting
        // agy-gateway.json or lowering last_generation.
        let d5 = disable_listener_mode(root).unwrap();
        assert_eq!(d5.generation, 5);
        retire_gateway_credentials(root).unwrap();
        let retired = read_gateway_strict(root).unwrap().unwrap();
        assert!(retired.active.is_none());
        assert!(retired.pending.is_none());
        assert_eq!(retired.last_generation, 5);
        assert!(
            retired
                .retired_placeholders
                .contains(&act4.placeholder_refresh.expose().to_string())
        );
    }

    #[test]
    fn generation_overflow_and_corrupt_listener_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Corrupt listener -> fail closed on every transaction.
        crate::private_file::write(&root.join(creds::ENABLED_FILE), b"{not-json").unwrap();
        assert!(matches!(
            read_listener_strict(root),
            Err(AgyStoreError::Corrupt(_))
        ));
        assert!(commit_gateway_mode(root, "https://gw.example.com", "sk-1").is_err());
        assert!(commit_broker_mode(root).is_err());
        assert!(disable_listener_mode(root).is_err());
        assert!(matches!(
            resolve_activation(root),
            ResolvedActivation::Invalid(_)
        ));

        // u64::MAX floor refuses overflow.
        let max_listener = ListenerConfig::broker(u64::MAX);
        crate::private_file::write(
            &root.join(creds::ENABLED_FILE),
            &serde_json::to_vec(&max_listener).unwrap(),
        )
        .unwrap();
        assert!(commit_gateway_mode(root, "https://gw.example.com", "sk-1").is_err());
        assert!(commit_broker_mode(root).is_err());
        assert!(disable_listener_mode(root).is_err());
    }

    #[test]
    fn interrupted_gateway_commit_recovers_from_pending_and_handles_not_written_and_unknown() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act1 = commit_gateway_mode(root, "https://gw1.example.com", "sk-1").unwrap();
        assert_eq!(act1.generation, 1);

        // Step 2 NotWritten: rolls back pending, keeps active and bumped floor.
        let listener_path = root.join(creds::ENABLED_FILE);
        set_write_fault(&listener_path, Some(WriteFault::BeforeRename));
        assert!(commit_gateway_mode(root, "https://gw2.example.com", "sk-2").is_err());
        set_write_fault(&listener_path, None);
        let s = read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(s.active.as_ref().unwrap().generation, 1);
        assert!(s.pending.is_none());
        assert_eq!(s.last_generation, 2);
        assert_eq!(s.retired_placeholders.len(), 1);

        // Step 2 Unknown: leaves BOTH active and pending untouched.
        set_write_fault(&listener_path, Some(WriteFault::UnknownAfterWrite));
        assert!(commit_gateway_mode(root, "https://gw3.example.com", "sk-3").is_err());
        set_write_fault(&listener_path, None);
        let s = read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(s.active.as_ref().unwrap().generation, 1);
        assert_eq!(s.pending.as_ref().unwrap().generation, 3);

        // Simulate Step 2 committed on disk while Step 3 failed: runtime
        // resolves seamlessly from `pending`!
        let gw_path = root.join(GATEWAY_FILE);
        let pending_digest = s.pending.as_ref().unwrap().config_digest();
        crate::private_file::write(
            &listener_path,
            &serde_json::to_vec(&ListenerConfig::gateway(3, pending_digest.clone())).unwrap(),
        )
        .unwrap();
        match resolve_activation(root) {
            ResolvedActivation::Gateway {
                creds,
                config_digest,
                is_recovered_pending,
            } => {
                assert_eq!(creds.generation, 3);
                assert_eq!(config_digest, pending_digest);
                assert!(is_recovered_pending);
            }
            other => panic!("expected recovered pending gateway, got {other:?}"),
        }

        // Now Step 1 failure on next commit aborts before writing listener.
        let before_listener = std::fs::read(&listener_path).unwrap();
        set_write_fault(&gw_path, Some(WriteFault::BeforeRename));
        assert!(commit_gateway_mode(root, "https://gw4.example.com", "sk-4").is_err());
        set_write_fault(&gw_path, None);
        assert_eq!(std::fs::read(&listener_path).unwrap(), before_listener);

        // Step 1 Unknown also aborts cleanly before writing listener.
        set_write_fault(&gw_path, Some(WriteFault::UnknownAfterWrite));
        assert!(commit_gateway_mode(root, "https://gw4.example.com", "sk-4").is_err());
        set_write_fault(&gw_path, None);
        assert_eq!(std::fs::read(&listener_path).unwrap(), before_listener);

        // AfterRename sync error with matching read-back succeeds (Persist::Written).
        set_write_fault(&gw_path, Some(WriteFault::AfterRename));
        let act4 = commit_gateway_mode(root, "https://gw4.example.com", "sk-4").unwrap();
        set_write_fault(&gw_path, None);
        assert_eq!(act4.generation, 4);
    }

    #[test]
    fn marker_commit_hook_interleaves_strictly_with_publish_endpoint_owned() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act1 = commit_gateway_mode(root, "https://gw1.example.com", "sk-1").unwrap();
        let desired1 = DesiredEndpoint {
            mode: AgyMode::Gateway,
            generation: act1.generation,
            config_digest: Some(act1.config_digest.clone()),
        };

        let root_clone = root.to_path_buf();
        let d1_clone = desired1.clone();
        // Before marker commit switches to Broker (gen 2), gen 1 publishes cleanly.
        set_before_marker_commit(
            root,
            Some(Box::new(move || {
                let outcome = publish_endpoint_owned(
                    &root_clone,
                    "127.0.0.1:41234".parse().unwrap(),
                    "127.0.0.1:1",
                    &d1_clone,
                    None,
                );
                assert!(matches!(outcome, PublishOutcome::Published { .. }));
            })),
        );
        let _broker = commit_broker_mode(root).unwrap();
        // After commit, a late publish for gen 1 is Superseded.
        assert_eq!(
            publish_endpoint_owned(
                root,
                "127.0.0.1:41235".parse().unwrap(),
                "127.0.0.1:1",
                &desired1,
                None,
            ),
            PublishOutcome::Superseded
        );
    }

    #[test]
    fn marker_commit_hook_is_dir_scoped_and_step3_failure_reports_incomplete_promotion() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let root_a = dir_a.path();
        let root_b = dir_b.path();

        // N1: a hook registered on dir_a is NOT consumed by dir_b.
        let fired_a = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&fired_a);
        set_before_marker_commit(
            root_a,
            Some(Box::new(move || {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            })),
        );
        let _ = commit_broker_mode(root_b).unwrap();
        assert!(
            !fired_a.load(std::sync::atomic::Ordering::SeqCst),
            "dir_b stole dir_a's hook!"
        );
        let _ = commit_broker_mode(root_a).unwrap();
        assert!(fired_a.load(std::sync::atomic::Ordering::SeqCst));

        // N3: Step 2 succeeds while Step 3 fails -> returns Ok with
        // promotion_complete: false, and resolve_activation recovers pending.
        let gw_path = root_b.join(GATEWAY_FILE);
        let rb = root_b.to_path_buf();
        set_before_marker_commit(
            root_b,
            Some(Box::new(move || {
                // Inject Step 3 failure on agy-gateway.json right before Step 2 commits.
                set_write_fault(&rb.join(GATEWAY_FILE), Some(WriteFault::BeforeRename));
            })),
        );
        let act = commit_gateway_mode(root_b, "https://gw-n3.example.com", "sk-n3").unwrap();
        set_write_fault(&gw_path, None);
        assert!(
            !act.promotion_complete,
            "expected promotion_complete=false when Step 3 failed"
        );
        assert!(matches!(
            resolve_activation(root_b),
            ResolvedActivation::Gateway {
                is_recovered_pending: true,
                ..
            }
        ));
    }

    #[test]
    fn concurrent_marker_commit_and_publish_endpoint_never_publish_stale_owner() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act1 = commit_gateway_mode(root, "https://gw-c.example.com", "sk-c").unwrap();
        let desired1 = DesiredEndpoint {
            mode: AgyMode::Gateway,
            generation: act1.generation,
            config_digest: Some(act1.config_digest.clone()),
        };

        // Hold `agy-endpoint.lock` deterministically inside `commit_broker_mode`
        // via `IN_MARKER_COMMIT_LOCK`: spawn `publish_endpoint_owned` strictly
        // AFTER `t_commit` already holds `agy-endpoint.lock`, so `t_publish`
        // cannot acquire the lock until `Broker` gen 2 is written and unlocked.
        // Zero sleep, unconditionally `Superseded`, zero stale endpoint!
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();

        let root_commit = root.to_path_buf();
        let t_commit = std::thread::spawn(move || {
            set_in_marker_commit_lock(
                &root_commit,
                Some(Box::new(move || {
                    locked_tx.send(()).unwrap();
                    release_rx.recv().unwrap();
                })),
            );
            commit_broker_mode(&root_commit).unwrap()
        });
        locked_rx.recv().unwrap();

        let (pub_started_tx, pub_started_rx) = std::sync::mpsc::channel();
        let root_pub = root.to_path_buf();
        let t_publish = std::thread::spawn(move || {
            pub_started_tx.send(()).unwrap();
            publish_endpoint_owned(
                &root_pub,
                "127.0.0.1:42000".parse().unwrap(),
                "127.0.0.1:1",
                &desired1,
                None,
            )
        });
        pub_started_rx.recv().unwrap();
        release_tx.send(()).unwrap();

        let broker_cfg = t_commit.join().unwrap();
        let pub_outcome = t_publish.join().unwrap();
        assert_eq!(broker_cfg.mode, AgyMode::Broker);
        assert_eq!(pub_outcome, PublishOutcome::Superseded);
        assert!(
            read_endpoint_v2(root).is_none(),
            "Superseded publisher wrote a stale endpoint!"
        );
    }

    #[test]
    fn endpoint_ownership_interleaving_and_stale_cleanup_preserve_live_owner() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act = commit_gateway_mode(root, "https://gw.example.com", "sk-1").unwrap();
        let desired = DesiredEndpoint {
            mode: AgyMode::Gateway,
            generation: act.generation,
            config_digest: Some(act.config_digest.clone()),
        };

        // Bind a real loopback listener to represent a live same-generation owner.
        let live = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live.local_addr().unwrap();
        let owner1 = match publish_endpoint_owned(root, live_addr, "127.0.0.1:1", &desired, None) {
            PublishOutcome::Published { owner_id } => owner_id,
            other => panic!("expected Published, got {other:?}"),
        };

        // cleanup_stale_endpoint MUST keep a live same-generation owner.
        cleanup_stale_endpoint(root, None);
        assert_eq!(
            read_endpoint_v2(root).unwrap().owner_id.as_deref(),
            Some(owner1.as_str())
        );

        // A stale owner cannot unpublish the current owner.
        unpublish_endpoint_if_owned(root, "wrong-owner");
        assert!(read_endpoint_v2(root).is_some());

        // Switching mode before publish causes Superseded without overwriting.
        let old_desired = desired.clone();
        let broker_cfg = commit_broker_mode(root).unwrap();
        let superseded = publish_endpoint_owned(
            root,
            "127.0.0.1:9999".parse().unwrap(),
            "127.0.0.1:1",
            &old_desired,
            None,
        );
        assert_eq!(superseded, PublishOutcome::Superseded);
        // Now cleanup removes the old generation's endpoint even though its socket is live.
        cleanup_stale_endpoint(root, None);
        assert!(read_endpoint_v2(root).is_none());

        // Dead socket of matching generation is cleaned up.
        drop(live);
        let broker_desired = DesiredEndpoint {
            mode: AgyMode::Broker,
            generation: broker_cfg.generation,
            config_digest: None,
        };
        let owner2 =
            match publish_endpoint_owned(root, live_addr, "127.0.0.1:1", &broker_desired, None) {
                PublishOutcome::Published { owner_id } => owner_id,
                other => panic!("expected Published, got {other:?}"),
            };
        cleanup_stale_endpoint(root, None);
        assert!(read_endpoint_v2(root).is_none());

        // Matching owner unpublishes cleanly.
        let _ = publish_endpoint_owned(root, live_addr, "127.0.0.1:1", &broker_desired, None);
        let owner3 = read_endpoint_v2(root).unwrap().owner_id.unwrap();
        assert_ne!(owner2, owner3);
        unpublish_endpoint_if_owned(root, &owner3);
        assert!(read_endpoint_v2(root).is_none());
    }

    #[test]
    fn provider_projection_rolls_back_on_provider_write_error_and_refreshes_owned_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let act1 = commit_gateway_mode(root, "https://gw1.example.com", "sk-gw-1").unwrap();
        let desired1 = DesiredEndpoint {
            mode: AgyMode::Gateway,
            generation: act1.generation,
            config_digest: Some(act1.config_digest.clone()),
        };
        let owner_id = match publish_endpoint_owned(
            root,
            "127.0.0.1:41555".parse().unwrap(),
            "127.0.0.1:19908",
            &desired1,
            None,
        ) {
            PublishOutcome::Published { owner_id } => owner_id,
            other => panic!("expected Published, got {other:?}"),
        };

        // Failure in `write_providers` must roll back agy-gateway.json and leave listener untouched.
        let mode_lock = lock_mode(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("agy-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let err = commit_provider_with_gateway_projection::<()>(
            root,
            &mode_lock,
            gw_lock,
            p_lock,
            Some("https://gw2.example.com"),
            Some("sk-gw-2"),
            || bail!("injected provider write failure"),
            || Ok(()),
            || {
                let f = crate::private_file::open_lock(&root.join("agy-providers.lock"))?;
                f.lock()?;
                Ok(f)
            },
        )
        .unwrap_err();
        drop(mode_lock);
        assert!(err.to_string().contains("injected provider write failure"));
        let gw_still = read_gateway_strict(root).unwrap().unwrap();
        assert_eq!(gw_still.last_generation, 1);
        assert_eq!(
            gw_still.active.as_ref().unwrap().base_url,
            "https://gw1.example.com"
        );

        // Successful projection advances generation to 2, clears projection_previous,
        // and preserves placeholders.
        let mode_lock = lock_mode(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("agy-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let (_, projected) = commit_provider_with_gateway_projection(
            root,
            &mode_lock,
            gw_lock,
            p_lock,
            Some("https://gw2.example.com"),
            Some("sk-gw-2"),
            || Ok(((), Persist::Written)),
            || Ok(()),
            || {
                let f = crate::private_file::open_lock(&root.join("agy-providers.lock"))?;
                f.lock()?;
                Ok(f)
            },
        )
        .unwrap();
        drop(mode_lock);
        let projected = projected.expect("projected");
        assert_eq!(projected.generation, 2);
        assert!(
            read_gateway_strict(root)
                .unwrap()
                .unwrap()
                .projection_previous
                .is_none()
        );

        // Wrong owner cannot refresh endpoint.
        assert!(!refresh_endpoint_if_owned(
            root,
            "wrong-owner",
            projected.generation,
            &projected.config_digest,
            None,
        ));
        assert_eq!(read_endpoint_v2(root).unwrap().generation, 1);

        // Matching owner refreshes endpoint in place while preserving listen & owner_id.
        assert!(refresh_endpoint_if_owned(
            root,
            &owner_id,
            projected.generation,
            &projected.config_digest,
            None,
        ));
        let ep = read_endpoint_v2(root).unwrap();
        assert_eq!(ep.owner_id.as_deref(), Some(owner_id.as_str()));
        assert_eq!(ep.listen, "127.0.0.1:41555".parse::<SocketAddr>().unwrap());
        assert_eq!(ep.generation, 2);
        assert_eq!(
            ep.config_digest.as_deref(),
            Some(projected.config_digest.as_str())
        );

        // Crash recovery (P1 #1): simulate ambiguous listener write leaving
        // `projection_previous` on disk while `agy-listener.json` still names
        // generation 2 -> `resolve_activation()` recovers generation 2 cleanly
        // (zero `gateway_mismatch`, zero client re-login), and the next
        // transaction reconciles `projection_previous` cleanly.
        let listener_path = root.join(creds::ENABLED_FILE);
        set_write_fault(&listener_path, Some(WriteFault::UnknownAfterWrite));
        let mode_lock = lock_mode(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("agy-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let err = commit_provider_with_gateway_projection(
            root,
            &mode_lock,
            gw_lock,
            p_lock,
            Some("https://gw3.example.com"),
            Some("sk-gw-3"),
            || Ok(((), Persist::Written)),
            || Ok(()),
            || {
                let f = crate::private_file::open_lock(&root.join("agy-providers.lock"))?;
                f.lock()?;
                Ok(f)
            },
        )
        .unwrap_err();
        drop(mode_lock);
        set_write_fault(&listener_path, None);
        assert!(err.to_string().contains("could not be verified"), "{err:#}");
        let gw_crashed = read_gateway_strict(root).unwrap().unwrap();
        assert!(gw_crashed.projection_previous.is_some());
        assert_eq!(gw_crashed.active.as_ref().unwrap().generation, 3);
        assert_eq!(
            gw_crashed.projection_previous.as_ref().unwrap().generation,
            2
        );
        match resolve_activation(root) {
            ResolvedActivation::Gateway {
                creds,
                config_digest,
                is_recovered_pending,
            } => {
                assert!(is_recovered_pending);
                assert_eq!(creds.generation, 2);
                assert_eq!(creds.base_url, "https://gw2.example.com");
                assert_eq!(creds.api_key.expose(), "sk-gw-2");
                assert_eq!(config_digest, projected.config_digest);
            }
            other => panic!("expected recovery from projection_previous, got {other:?}"),
        }

        // Rollback lock acquisition failure (P2 #6): when Step 3 fails AND
        // re-acquiring providers lock fails, rollback aborts without clobbering
        // and propagates the explicit error.
        let restored = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let restored_flag = std::sync::Arc::clone(&restored);
        set_write_fault(&listener_path, Some(WriteFault::BeforeRename));
        let mode_lock = lock_mode(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("agy-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let err = commit_provider_with_gateway_projection(
            root,
            &mode_lock,
            gw_lock,
            p_lock,
            Some("https://gw4.example.com"),
            Some("sk-gw-4"),
            || Ok(((), Persist::Written)),
            move || {
                restored_flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            || bail!("injected providers lock re-acquire error"),
        )
        .unwrap_err();
        drop(mode_lock);
        set_write_fault(&listener_path, None);
        assert!(
            err.to_string()
                .contains("agy-providers.lock could not be re-acquired"),
            "{err:#}"
        );
        assert!(
            !restored.load(std::sync::atomic::Ordering::SeqCst),
            "restore_providers MUST NOT run without holding agy-providers.lock"
        );
    }
}
