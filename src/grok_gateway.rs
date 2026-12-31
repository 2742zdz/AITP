//! Grok Transparent Local Proxy Mode: standalone private storage, crash-safe
//! transactional activation state machine, race-free endpoint ownership
//! protocol, and readiness/activation coordination.
//!
//! Files live under the default environment directory (`env.grok_root()`):
//! - `grok-gateway.json`: Gateway URL, API key, synthetic JWT placeholder
//!   access token, placeholder refresh token, durable monotonic
//!   `last_generation`, and retired placeholders.
//! - `grok-listener.json`: committed listener mode (`disabled` / `gateway`),
//!   generation, and config digest.
//! - `grok-endpoint.json`: active loopback listener address and owner id.
//! - `grok-gateway.lock`, `grok-endpoint.lock`, `grok-command.lock`.
//!
//! Lock order (never violated):
//! - CLI / UI writes (`grok-provider add/edit/use/rm`):
//!   `grok-command.lock` -> `grok-gateway.lock` -> `grok-providers.lock`;
//!   release `grok-providers.lock` and `grok-gateway.lock` BEFORE locking
//!   `grok-endpoint.lock` to commit `grok-listener.json`.
//! - Runtime startup lazy migration (`GrokRouteRuntime::bound`, BEFORE
//!   acquiring `grok-providers.applied.lock`):
//!   `grok-gateway.lock` -> `grok-providers.lock`.
//! - Runtime steady-state (proxy generation):
//!   `grok-providers.applied.lock` (non-blocking per-generation receipt-writer
//!   lease; never taken by CLI, never held while acquiring
//!   `grok-command.lock`, `grok-gateway.lock`, or `grok-providers.lock`) ->
//!   `DesktopGuard` (Single only) -> `grok-endpoint.lock`. `GrokLedger` mutex
//!   is always dropped BEFORE acquiring `DesktopGuard` / `grok-endpoint.lock`.
//! - Runtime retirement: drops `grok-providers.applied.lock` BEFORE
//!   `desktop_barrier()` (`DesktopGuard`).
//! - Runtime unpublish on exit: `grok-endpoint.lock` only (owner_id check).
//!
//! Supports crash-recoverable in-place projection from `grok_providers.rs`
//! onto `grok-gateway.json` + `grok-listener.json` without rotating
//! placeholders or forcing re-login.
use crate::agy_credentials::{Persist, constant_time_eq};
pub(crate) use crate::agy_gateway::Secret;
use crate::brand::BRAND;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::header::HeaderValue;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};
use url::{Host, Url};

pub(crate) const GATEWAY_FILE: &str = "grok-gateway.json";
pub(crate) const LISTENER_FILE: &str = "grok-listener.json";
pub(crate) const ENDPOINT_FILE: &str = "grok-endpoint.json";
pub(crate) const GATEWAY_LOCK_FILE: &str = "grok-gateway.lock";
pub(crate) const ENDPOINT_LOCK_FILE: &str = "grok-endpoint.lock";
pub(crate) const COMMAND_LOCK_FILE: &str = "grok-command.lock";
pub(crate) const SHELL_STATE_FILE: &str = "grok-shell.json";
pub(crate) const SHIM_RECORD_FILE: &str = "grok-shim.json";

const STORE_VERSION: u64 = 1;
pub(crate) const LISTENER_VERSION: u64 = 1;
pub(crate) const ENDPOINT_VERSION: u64 = 1;
pub(crate) const MAX_FILE_BYTES: usize = 64 * 1024;
const MAX_LISTENER_BYTES: usize = 4096;
const MAX_ENDPOINT_BYTES: usize = 4096;
pub(crate) const MAX_API_KEY_BYTES: usize = 2048;
pub(crate) const MAX_RETIRED: usize = 8;
pub(crate) const READY_POLL_INTERVAL: Duration = Duration::from_millis(200);
pub(crate) const READY_WAIT: Duration = Duration::from_secs(10);
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const PROBE_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
const LIVE_CHECK_TIMEOUT: Duration = Duration::from_millis(200);
const MAX_READINESS_RESPONSE_BYTES: usize = 8 * 1024;

/// Fixed far-future expiration timestamp (`2099-01-01T00:00:00Z`) embedded in
/// synthetic placeholder JWT access tokens so official `grok` CLI treats the
/// placeholder as valid and non-expired.
pub(crate) const PLACEHOLDER_JWT_EXP_UNIX: i64 = 4_070_908_800;
pub(crate) const PLACEHOLDER_EXPIRES_AT_RFC3339: &str = "2099-01-01T00:00:00Z";
pub(crate) const PLACEHOLDER_SUBJECT: &str = "grok-local-proxy";
pub(crate) const XAI_OAUTH2_ISSUER: &str = "https://auth.x.ai";
pub(crate) const XAI_OAUTH2_CLIENT_ID: &str = "b1a00492-073a-47ea-816f-4c329264a828";
pub(crate) const XAI_AUTH_SCOPE: &str = "https://auth.x.ai::b1a00492-073a-47ea-816f-4c329264a828";

/// `base64url({"alg":"ES256","typ":"JWT"})` (no padding).
const PLACEHOLDER_JWT_HEADER_B64: &str = "eyJhbGciOiJFUzI1NiIsInR5cCI6IkpXVCJ9";

/// Deterministic `xai-`-prefixed local placeholder API key derived from the
/// active generation's `placeholder_access` token for native `[unified]`
/// `api.x.ai` interception. Preserved across zero-relogin hot-switches and
/// never forwarded upstream.
pub(crate) fn unified_api_key_for_placeholder(
    placeholder_access: &str,
) -> zeroize::Zeroizing<String> {
    zeroize::Zeroizing::new(format!("xai-{placeholder_access}"))
}

// ------------------------------------------------------------------ Schema

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum GrokMode {
    Disabled,
    Gateway,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrokGatewayCredentials {
    pub(crate) generation: u64,
    pub(crate) base_url: String,
    pub(crate) api_key: Secret,
    pub(crate) placeholder_refresh: Secret,
    pub(crate) placeholder_access: Secret,
    pub(crate) created_at: String,
}

impl fmt::Debug for GrokGatewayCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrokGatewayCredentials")
            .field("generation", &self.generation)
            .field("base_url", &"<redacted>")
            .field("api_key", &self.api_key)
            .field("placeholder_refresh", &self.placeholder_refresh)
            .field("placeholder_access", &self.placeholder_access)
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl GrokGatewayCredentials {
    /// Non-secret SHA-256 digest binding listener metadata to this exact
    /// Gateway generation and credential tuple.
    pub(crate) fn config_digest(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"grok-gateway-v1\0");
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
        let normalized = validate_grok_base_url(&self.base_url).map_err(|_| "invalid_base_url")?;
        if normalized != self.base_url {
            return Err("unnormalized_base_url");
        }
        let trimmed_key =
            validate_grok_api_key(self.api_key.expose()).map_err(|_| "invalid_api_key")?;
        if trimmed_key != self.api_key.expose() {
            return Err("unnormalized_api_key");
        }
        if !is_grok_refresh_placeholder(self.placeholder_refresh.expose()) {
            return Err("invalid_refresh_placeholder");
        }
        if !is_grok_access_placeholder(self.placeholder_access.expose()) {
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
pub(crate) struct GrokGatewayStoreFile {
    pub(crate) version: u64,
    pub(crate) last_generation: u64,
    pub(crate) active: Option<GrokGatewayCredentials>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) pending: Option<GrokGatewayCredentials>,
    /// Previous `active` credential retained during an in-place provider
    /// projection until `grok-listener.json` commits the new generation.
    /// Shares the exact same `placeholder_refresh` and `placeholder_access` as
    /// `active` so a crash before `grok-listener.json` commits recovers
    /// cleanly without `gateway_mismatch` or client re-login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) projection_previous: Option<GrokGatewayCredentials>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) retired_placeholders: Vec<String>,
    pub(crate) updated_at: String,
}

impl fmt::Debug for GrokGatewayStoreFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrokGatewayStoreFile")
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

impl GrokGatewayStoreFile {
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

    fn retire_placeholder(&mut self, placeholder: &str) {
        if !is_grok_refresh_placeholder(placeholder) && !is_grok_access_placeholder(placeholder) {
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
                .all(|p| is_grok_refresh_placeholder(p) || is_grok_access_placeholder(p))
        {
            return Err("invalid_retired");
        }
        if self.updated_at.is_empty() {
            return Err("empty_updated_at");
        }
        Ok(())
    }
}

/// Result of a committed Grok Gateway activation.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GrokGatewayActivation {
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
    pub(crate) placeholder_refresh: Secret,
    pub(crate) placeholder_access: Secret,
    pub(crate) base_url: String,
    pub(crate) promotion_complete: bool,
}

impl fmt::Debug for GrokGatewayActivation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("GrokGatewayActivation")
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
pub(crate) struct GrokListenerConfig {
    pub(crate) version: u64,
    pub(crate) mode: GrokMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
}

impl GrokListenerConfig {
    pub(crate) fn disabled(generation: u64) -> Self {
        Self {
            version: LISTENER_VERSION,
            mode: GrokMode::Disabled,
            generation,
            config_digest: None,
        }
    }

    pub(crate) fn gateway(generation: u64, config_digest: String) -> Self {
        Self {
            version: LISTENER_VERSION,
            mode: GrokMode::Gateway,
            generation,
            config_digest: Some(config_digest),
        }
    }

    fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.version != LISTENER_VERSION {
            return Err("unsupported_version");
        }
        match self.mode {
            GrokMode::Gateway => {
                if self.generation == 0 {
                    return Err("invalid_generation");
                }
                match self.config_digest.as_deref() {
                    Some(digest) if is_sha256_hex(digest) => Ok(()),
                    _ => Err("invalid_config_digest"),
                }
            }
            GrokMode::Disabled => {
                if self.config_digest.is_some() {
                    return Err("unexpected_config_digest");
                }
                Ok(())
            }
        }
    }

    pub(crate) fn matches_endpoint(&self, endpoint: &GrokEndpoint) -> bool {
        endpoint.mode == self.mode
            && endpoint.generation == self.generation
            && endpoint.config_digest == self.config_digest
    }

    pub(crate) fn matches_readiness(&self, readiness: &GrokReadiness) -> bool {
        readiness.version == LISTENER_VERSION
            && readiness.mode == self.mode
            && readiness.generation == self.generation
            && readiness.config_digest == self.config_digest
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GrokListenerRead {
    Missing,
    Config(GrokListenerConfig),
}

impl GrokListenerRead {
    pub(crate) fn generation(&self) -> u64 {
        match self {
            Self::Missing => 0,
            Self::Config(cfg) => cfg.generation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrokEndpoint {
    pub(crate) version: u64,
    pub(crate) mode: GrokMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
    pub(crate) listen: SocketAddr,
    pub(crate) main_listen: String,
    pub(crate) owner_id: String,
}

impl GrokEndpoint {
    fn validate(&self) -> std::result::Result<(), &'static str> {
        if self.version != ENDPOINT_VERSION {
            return Err("unsupported_version");
        }
        if !self.listen.ip().is_loopback() || self.listen.port() == 0 {
            return Err("non_loopback_listen");
        }
        if self.owner_id.is_empty() || self.owner_id.len() > 128 {
            return Err("invalid_owner_id");
        }
        match self.mode {
            GrokMode::Gateway => {
                if self.generation == 0 {
                    return Err("invalid_generation");
                }
                match self.config_digest.as_deref() {
                    Some(digest) if is_sha256_hex(digest) => Ok(()),
                    _ => Err("invalid_config_digest"),
                }
            }
            GrokMode::Disabled => Err("disabled_endpoint"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrokReadiness {
    pub(crate) version: u64,
    pub(crate) mode: GrokMode,
    pub(crate) generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_digest: Option<String>,
    /// True when the running listener intercepts `api.x.ai:443` for native
    /// `[unified]` Grok CLI support. Omitted by older listeners (defaults to
    /// `false` so launchers restart/reject incompatible listeners).
    #[serde(default)]
    pub(crate) unified_xai_api: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GrokDesiredEndpoint {
    pub(crate) mode: GrokMode,
    pub(crate) generation: u64,
    pub(crate) config_digest: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ResolvedGrokActivation {
    AbsentOrDisabled,
    Gateway {
        creds: GrokGatewayCredentials,
        config_digest: String,
        #[allow(dead_code)]
        from_pending: bool,
    },
    Invalid(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrokStoreError {
    TooLarge,
    Unreadable,
    Corrupt(&'static str),
}

impl fmt::Display for GrokStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => formatter.write_str("file exceeds size limit"),
            Self::Unreadable => formatter.write_str("file is unreadable or unsafe"),
            Self::Corrupt(reason) => write!(formatter, "corrupt state ({reason})"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PublishOutcome {
    Published { owner_id: String },
    Superseded,
    Failed,
}

// ------------------------------------------------------------------ Helpers

fn now_rfc3339() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex_lower(&Sha256::digest(bytes))
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn random_hex(len: usize) -> String {
    let mut bytes = vec![0u8; len];
    rand::fill(&mut bytes[..]);
    hex_lower(&bytes)
}

fn refresh_prefix() -> String {
    format!("{}-grok-rt-", BRAND.binary_name)
}

fn access_jti_prefix() -> String {
    format!("{}-grok-at-", BRAND.binary_name)
}

pub(crate) fn new_placeholder_refresh() -> String {
    format!("{}{}", refresh_prefix(), random_hex(32))
}

/// Generates a synthetic JWT-shaped placeholder access token with a far-future
/// `exp` claim (`2099-01-01T00:00:00Z`) and `sub: "grok-local-proxy"` so the
/// official `grok` CLI treats it as a valid, non-expired JWT.
pub(crate) fn new_placeholder_access() -> String {
    let now = chrono::Utc::now().timestamp();
    let jti = format!("{}{}", access_jti_prefix(), random_hex(16));
    let payload_json = serde_json::json!({
        "sub": PLACEHOLDER_SUBJECT,
        "iss": XAI_OAUTH2_ISSUER,
        "iat": now,
        "exp": PLACEHOLDER_JWT_EXP_UNIX,
        "jti": jti,
    });
    let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json.to_string().as_bytes());
    let mut sig = [0u8; 32];
    rand::fill(&mut sig);
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig);
    format!("{PLACEHOLDER_JWT_HEADER_B64}.{payload_b64}.{sig_b64}")
}

fn is_hex_lower(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_grok_refresh_placeholder(token: &str) -> bool {
    let prefix = refresh_prefix();
    token
        .strip_prefix(&prefix)
        .is_some_and(|rest| rest.len() == 64 && is_hex_lower(rest))
}

#[derive(Deserialize)]
struct PlaceholderJwtPayload {
    sub: String,
    iss: String,
    exp: i64,
    jti: String,
}

fn parse_grok_access_jti(token: &str) -> Option<String> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if header != PLACEHOLDER_JWT_HEADER_B64 || sig.len() < 16 {
        return None;
    }
    if URL_SAFE_NO_PAD.decode(sig).is_err() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let claims: PlaceholderJwtPayload = serde_json::from_slice(&decoded).ok()?;
    if claims.sub != PLACEHOLDER_SUBJECT || claims.iss != XAI_OAUTH2_ISSUER || claims.exp <= 0 {
        return None;
    }
    Some(claims.jti)
}

pub(crate) fn is_grok_access_placeholder(token: &str) -> bool {
    let prefix = access_jti_prefix();
    parse_grok_access_jti(token).is_some_and(|jti| {
        jti.strip_prefix(&prefix)
            .is_some_and(|rest| rest.len() == 32 && is_hex_lower(rest))
    })
}

/// Whether `token` has the placeholder shape of ANY brand built on this kernel
/// (e.g. `aitp-grok-rt-...`, `<brand>-grok-rt-...`, or synthetic JWT with
/// `<brand>-grok-at-...` jti).
pub(crate) fn is_any_brand_grok_placeholder(token: &str) -> bool {
    let valid_brand = |brand: &str| {
        !brand.is_empty()
            && brand
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if let Some((brand, rest)) = token.split_once("-grok-rt-")
        && valid_brand(brand)
        && rest.len() == 64
        && is_hex_lower(rest)
    {
        return true;
    }
    if let Some(jti) = parse_grok_access_jti(token)
        && let Some((brand, rest)) = jti.split_once("-grok-at-")
        && valid_brand(brand)
        && rest.len() == 32
        && is_hex_lower(rest)
    {
        return true;
    }
    false
}

/// Collects every known Grok placeholder (active, pending, retired) recorded
/// in `store`.
pub(crate) fn known_grok_placeholders(store: Option<&GrokGatewayStoreFile>) -> Vec<String> {
    let mut out = Vec::new();
    let Some(store) = store else {
        return out;
    };
    if let Some(active) = &store.active {
        out.push(active.placeholder_refresh.expose().to_string());
        out.push(active.placeholder_access.expose().to_string());
    }
    if let Some(pending) = &store.pending {
        out.push(pending.placeholder_refresh.expose().to_string());
        out.push(pending.placeholder_access.expose().to_string());
    }
    if let Some(prev) = &store.projection_previous {
        out.push(prev.placeholder_refresh.expose().to_string());
        out.push(prev.placeholder_access.expose().to_string());
    }
    out.extend(store.retired_placeholders.iter().cloned());
    out
}

pub(crate) fn is_recorded_placeholder(token: &str, store: Option<&GrokGatewayStoreFile>) -> bool {
    known_grok_placeholders(store)
        .iter()
        .any(|known| constant_time_eq(token, known))
}

pub(crate) fn gateway_store_has_creds(store: Option<&GrokGatewayStoreFile>) -> bool {
    store.is_some_and(|s| {
        s.active.is_some() || s.pending.is_some() || s.projection_previous.is_some()
    })
}

/// Files of this feature in the default environment directory (uninstall owns
/// them).
pub(crate) fn is_grok_file(name: &str) -> bool {
    [
        GATEWAY_FILE,
        LISTENER_FILE,
        ENDPOINT_FILE,
        GATEWAY_LOCK_FILE,
        ENDPOINT_LOCK_FILE,
        COMMAND_LOCK_FILE,
        SHELL_STATE_FILE,
    ]
    .iter()
    .any(|file| {
        name == *file || name.starts_with(&format!(".{file}.{}-", BRAND.config.temp_file_infix))
    })
}

/// Whether `dir` holds any Grok state file or owned `shims/grok` entry
/// (excludes lock files so acquiring locks during uninstall never changes
/// discovery between planning and confirmation).
/// Zero side effects: creates no files or locks.
pub(crate) fn has_any_grok_state(dir: &Path) -> bool {
    let state_present = [
        GATEWAY_FILE,
        LISTENER_FILE,
        ENDPOINT_FILE,
        SHELL_STATE_FILE,
        crate::grok_cli::MANAGED_GROK_CLI_DIR,
        crate::grok_cli::MANAGED_GROK_HOME_DIR,
    ]
    .iter()
    .any(|name| {
        !matches!(
            std::fs::symlink_metadata(dir.join(name)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    });
    if state_present {
        return true;
    }
    let shims = dir.join(crate::agy_cli::SHIMS_DIR);
    let grok_entry = crate::grok_cli::entry_path(&shims);
    !matches!(
        std::fs::symlink_metadata(&grok_entry),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) || !matches!(
        std::fs::symlink_metadata(shims.join(SHIM_RECORD_FILE)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

/// Whether `dir` has active Gateway mode or an unreadable/corrupt Grok
/// listener state (gates implicit Grok checks in bare `doctor`).
pub(crate) fn has_active_or_invalid_grok(dir: &Path) -> bool {
    match read_listener_inspect(dir) {
        Ok(GrokListenerRead::Missing) => false,
        Ok(GrokListenerRead::Config(cfg)) => cfg.mode == GrokMode::Gateway,
        Err(_) => true,
    }
}

/// Validates and normalizes a Grok Gateway base URL without echoing the raw
/// URL in error messages.
pub(crate) fn validate_grok_base_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Grok Gateway base URL is required");
    }
    if trimmed
        .bytes()
        .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
    {
        bail!("Grok Gateway base URL contains invalid characters");
    }
    let parsed =
        Url::parse(trimmed).map_err(|_| anyhow::anyhow!("invalid Grok Gateway base URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("Grok Gateway base URL must not contain user information");
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        bail!("Grok Gateway base URL must not contain query or fragment");
    }
    match parsed.path() {
        "" | "/" => {}
        _ => bail!("Grok Gateway base URL must not contain a path"),
    }
    let host = parsed
        .host()
        .context("Grok Gateway base URL host is required")?;
    match parsed.scheme() {
        "https" => {}
        "http" => {
            let loopback = match host {
                Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                Host::Ipv4(ip) => ip.is_loopback(),
                Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !loopback {
                bail!("Grok Gateway base URL must use https (or loopback-only http)");
            }
        }
        _ => bail!("Grok Gateway base URL must use https (or loopback-only http)"),
    }
    Ok(parsed.as_str().trim_end_matches('/').to_string())
}

/// Validates a Grok Gateway API key without echoing its value in errors.
pub(crate) fn validate_grok_api_key(raw: &str) -> Result<String> {
    if raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        bail!("Grok Gateway API key contains invalid characters");
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("Grok Gateway API key is required");
    }
    if trimmed.len() > MAX_API_KEY_BYTES {
        bail!("Grok Gateway API key is too long");
    }
    let bearer = format!("Bearer {trimmed}");
    HeaderValue::from_str(&bearer)
        .map_err(|_| anyhow::anyhow!("Grok Gateway API key contains invalid characters"))?;
    if crate::local_secret::issuer(trimmed).is_some() {
        bail!("Grok Gateway API key cannot be a local proxy secret");
    }
    if is_grok_refresh_placeholder(trimmed)
        || is_grok_access_placeholder(trimmed)
        || is_any_brand_grok_placeholder(trimmed)
        || crate::agy_gateway::is_any_brand_agy_placeholder(trimmed)
    {
        bail!("Grok Gateway API key cannot be a placeholder token");
    }
    Ok(trimmed.to_string())
}

// ------------------------------------------------------------------ Locks

pub(crate) fn try_lock_command(path: &Path) -> Result<Option<std::fs::File>> {
    let file = crate::private_file::open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => {
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

pub(crate) fn lock_command(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let path = dir.join(COMMAND_LOCK_FILE);
    match try_lock_command(&path)? {
        Some(file) => Ok(file),
        None => bail!(
            "another `{bin} init-grok` or `{bin} grok logout` is already running; wait for it to finish",
            bin = BRAND.binary_name
        ),
    }
}

pub(crate) fn lock_gateway(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let lock = crate::private_file::open_lock(&dir.join(GATEWAY_LOCK_FILE))?;
    lock.lock()
        .context("failed to lock the grok gateway credential file")?;
    Ok(lock)
}

fn lock_endpoint(dir: &Path) -> Result<std::fs::File> {
    crate::private_file::create_state_dir(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let lock = crate::private_file::open_lock(&dir.join(ENDPOINT_LOCK_FILE))?;
    lock.lock()
        .context("failed to lock the grok endpoint file")?;
    Ok(lock)
}

// ------------------------------------------------------------------ Persistence & Strict Readers

#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteFault {
    BeforeRename,
    UnknownAfterWrite,
}

#[cfg(test)]
static WRITE_FAULTS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, WriteFault>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

#[cfg(test)]
fn set_write_fault(path: &Path, fault: Option<WriteFault>) {
    let mut map = WRITE_FAULTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    match fault {
        Some(f) => {
            map.insert(path.to_path_buf(), f);
        }
        None => {
            map.remove(path);
        }
    }
}

#[cfg(test)]
fn take_write_fault(path: &Path) -> Option<WriteFault> {
    WRITE_FAULTS
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .remove(path)
}

fn persist_private(path: &Path, old: Option<&[u8]>, new: &[u8], max_bytes: usize) -> Persist {
    #[cfg(test)]
    if let Some(fault) = take_write_fault(path) {
        return match fault {
            WriteFault::BeforeRename => Persist::NotWritten,
            WriteFault::UnknownAfterWrite => Persist::Unknown,
        };
    }
    if crate::private_file::write(path, new).is_ok() {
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

fn read_private_bounded_with(
    path: &Path,
    max_bytes: usize,
    repair: crate::private_file::Repair,
) -> std::result::Result<Option<Vec<u8>>, GrokStoreError> {
    match crate::private_file::read_with(path, max_bytes, repair) {
        crate::private_file::PrivateRead::Missing => Ok(None),
        crate::private_file::PrivateRead::Unreadable(error) => {
            let text = error.to_string();
            if text.contains("exceeds") || text.contains("too large") {
                Err(GrokStoreError::TooLarge)
            } else {
                Err(GrokStoreError::Unreadable)
            }
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            if bytes.len() > max_bytes {
                Err(GrokStoreError::TooLarge)
            } else {
                Ok(Some(bytes))
            }
        }
    }
}

fn read_private_bounded(
    path: &Path,
    max_bytes: usize,
) -> std::result::Result<Option<Vec<u8>>, GrokStoreError> {
    read_private_bounded_with(path, max_bytes, crate::private_file::Repair::Fix)
}

/// Rejects duplicate JSON object keys anywhere in a value.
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

fn read_listener_with_bytes_mode(
    dir: &Path,
    repair: crate::private_file::Repair,
) -> std::result::Result<(GrokListenerRead, Option<Vec<u8>>), GrokStoreError> {
    let Some(bytes) =
        read_private_bounded_with(&dir.join(LISTENER_FILE), MAX_LISTENER_BYTES, repair)?
    else {
        return Ok((GrokListenerRead::Missing, None));
    };
    let cfg: GrokListenerConfig = parse_strict_json(&bytes).map_err(GrokStoreError::Corrupt)?;
    cfg.validate().map_err(GrokStoreError::Corrupt)?;
    Ok((GrokListenerRead::Config(cfg), Some(bytes)))
}

pub(crate) fn read_listener_strict(
    dir: &Path,
) -> std::result::Result<GrokListenerRead, GrokStoreError> {
    read_listener_with_bytes_mode(dir, crate::private_file::Repair::Fix).map(|(r, _)| r)
}

pub(crate) fn read_listener_inspect(
    dir: &Path,
) -> std::result::Result<GrokListenerRead, GrokStoreError> {
    read_listener_with_bytes_mode(dir, crate::private_file::Repair::Inspect).map(|(r, _)| r)
}

fn read_gateway_with_bytes_mode(
    dir: &Path,
    repair: crate::private_file::Repair,
) -> std::result::Result<(Option<GrokGatewayStoreFile>, Option<Vec<u8>>), GrokStoreError> {
    let Some(bytes) = read_private_bounded_with(&dir.join(GATEWAY_FILE), MAX_FILE_BYTES, repair)?
    else {
        return Ok((None, None));
    };
    let store: GrokGatewayStoreFile = parse_strict_json(&bytes).map_err(GrokStoreError::Corrupt)?;
    store.validate().map_err(GrokStoreError::Corrupt)?;
    Ok((Some(store), Some(bytes)))
}

pub(crate) fn read_gateway_strict(
    dir: &Path,
) -> std::result::Result<Option<GrokGatewayStoreFile>, GrokStoreError> {
    read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Fix).map(|(s, _)| s)
}

pub(crate) fn read_gateway_inspect(
    dir: &Path,
) -> std::result::Result<Option<GrokGatewayStoreFile>, GrokStoreError> {
    read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Inspect).map(|(s, _)| s)
}

fn encode_gateway(store: &GrokGatewayStoreFile) -> Result<Vec<u8>> {
    store
        .validate()
        .map_err(|why| anyhow::anyhow!("refusing to write invalid grok gateway store ({why})"))?;
    let bytes = serde_json::to_vec_pretty(store).context("failed to encode grok gateway store")?;
    if bytes.len() > MAX_FILE_BYTES {
        bail!("refusing to write grok gateway store over its size limit");
    }
    Ok(bytes)
}

fn encode_listener(listener: &GrokListenerConfig) -> Result<Vec<u8>> {
    listener
        .validate()
        .map_err(|why| anyhow::anyhow!("refusing to write invalid grok listener state ({why})"))?;
    let bytes =
        serde_json::to_vec_pretty(listener).context("failed to encode grok listener state")?;
    if bytes.len() > MAX_LISTENER_BYTES {
        bail!("refusing to write grok listener state over its size limit");
    }
    Ok(bytes)
}

fn commit_listener_locked(
    dir: &Path,
    old_bytes: Option<&[u8]>,
    cfg: &GrokListenerConfig,
) -> Result<Persist> {
    let bytes = encode_listener(cfg)?;
    let _ep_lock = lock_endpoint(dir)?;
    Ok(persist_private(
        &dir.join(LISTENER_FILE),
        old_bytes,
        &bytes,
        MAX_LISTENER_BYTES,
    ))
}

fn write_listener_atomic_under_endpoint_lock(
    dir: &Path,
    old_bytes: Option<&[u8]>,
    cfg: &GrokListenerConfig,
) -> Result<()> {
    let persisted = commit_listener_locked(dir, old_bytes, cfg)?;
    require_written(persisted, "grok listener config")
}

// ------------------------------------------------------------------ Transactional State Machine

fn matches_listener(creds: &GrokGatewayCredentials, listener: &GrokListenerRead) -> bool {
    matches!(
        listener,
        GrokListenerRead::Config(cfg)
            if cfg.mode == GrokMode::Gateway
                && cfg.generation == creds.generation
                && cfg.config_digest.as_deref() == Some(creds.config_digest().as_str())
    )
}

fn reconcile_pending(store: &mut GrokGatewayStoreFile, listener: &GrokListenerRead) -> bool {
    let mut changed = false;
    if let Some(prev) = store.projection_previous.take() {
        let active_matches = store
            .active
            .as_ref()
            .is_some_and(|active| matches_listener(active, listener));
        if !active_matches && matches_listener(&prev, listener) {
            store.active = Some(prev);
        } else if !active_matches {
            let same_as_active = store.active.as_ref().is_some_and(|a| {
                constant_time_eq(
                    a.placeholder_refresh.expose(),
                    prev.placeholder_refresh.expose(),
                ) && constant_time_eq(
                    a.placeholder_access.expose(),
                    prev.placeholder_access.expose(),
                )
            });
            if !same_as_active {
                store.retire_placeholder(prev.placeholder_refresh.expose());
                store.retire_placeholder(prev.placeholder_access.expose());
            }
        }
        changed = true;
    }
    if let Some(pending) = store.pending.take() {
        if matches_listener(&pending, listener) {
            if let Some(old_active) = store.active.replace(pending) {
                store.retire_placeholder(old_active.placeholder_refresh.expose());
                store.retire_placeholder(old_active.placeholder_access.expose());
            }
        } else {
            store.retire_placeholder(pending.placeholder_refresh.expose());
            store.retire_placeholder(pending.placeholder_access.expose());
        }
        changed = true;
    }
    if changed {
        store.updated_at = now_rfc3339();
    }
    changed
}

fn next_gen(listener: &GrokListenerRead, gw: Option<&GrokGatewayStoreFile>) -> Result<u64> {
    let floor = listener
        .generation()
        .max(gw.map_or(0, |store| store.last_generation));
    floor
        .checked_add(1)
        .context("the grok mode generation is exhausted")
}

/// Stages a new Grok Gateway credential into `pending` (Step 1 of
/// `commit_gateway_mode`). If an existing `pending` or `projection_previous`
/// credential matches the currently committed `grok-listener.json`, it is
/// reconciled into `active` BEFORE staging the new replacement so an
/// interruption between Step 1 and Step 2 never orphans the currently
/// committed listener.
fn stage_gateway_mode(
    dir: &Path,
    base_url: &str,
    api_key: &str,
    listener_before: &GrokListenerRead,
) -> Result<(u64, String, Secret, Secret)> {
    let _gw_lock = lock_gateway(dir)?;
    let (existing, old_bytes) = read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Fix)
        .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;
    let mut store = existing.unwrap_or_else(|| GrokGatewayStoreFile::empty(0));
    reconcile_pending(&mut store, listener_before);
    let next_gen = next_gen(listener_before, Some(&store))?;
    let placeholder_refresh = Secret::new(new_placeholder_refresh());
    let placeholder_access = Secret::new(new_placeholder_access());
    let pending = GrokGatewayCredentials {
        generation: next_gen,
        base_url: base_url.to_string(),
        api_key: Secret::new(api_key.to_string()),
        placeholder_refresh: placeholder_refresh.clone(),
        placeholder_access: placeholder_access.clone(),
        created_at: now_rfc3339(),
    };
    let digest = pending.config_digest();
    store.last_generation = next_gen;
    store.pending = Some(pending);
    store.updated_at = now_rfc3339();
    let bytes = encode_gateway(&store)?;
    let persisted = persist_private(
        &dir.join(GATEWAY_FILE),
        old_bytes.as_deref(),
        &bytes,
        MAX_FILE_BYTES,
    );
    require_written(persisted, "grok gateway credentials (stage)")?;
    Ok((next_gen, digest, placeholder_refresh, placeholder_access))
}

/// Commits Grok Gateway mode with monotonic generation numbering:
/// 1. Stage `pending` in `grok-gateway.json` under `grok-gateway.lock`
///    (promoting any previously committed `pending` into `active` first).
/// 2. Commit `grok-listener.json` (`mode: gateway`, `generation`, `config_digest`)
///    under `grok-endpoint.lock` (after releasing `grok-gateway.lock`).
/// 3. Promote `pending -> active` in `grok-gateway.json` under `grok-gateway.lock`,
///    retiring the prior active placeholders.
pub(crate) fn commit_gateway_mode(
    dir: &Path,
    raw_base_url: &str,
    raw_api_key: &str,
) -> Result<GrokGatewayActivation> {
    let base_url = validate_grok_base_url(raw_base_url)?;
    let api_key = validate_grok_api_key(raw_api_key)?;

    // Read current listener generation before acquiring gateway lock.
    let (listener_before, listener_bytes) =
        read_listener_with_bytes_mode(dir, crate::private_file::Repair::Fix)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;

    // Step 1: stage pending credential under grok-gateway.lock.
    let (generation, config_digest, placeholder_refresh, placeholder_access) =
        stage_gateway_mode(dir, &base_url, &api_key, &listener_before)?;

    // Step 2: commit grok-listener.json under grok-endpoint.lock.
    let listener_cfg = GrokListenerConfig::gateway(generation, config_digest.clone());
    write_listener_atomic_under_endpoint_lock(dir, listener_bytes.as_deref(), &listener_cfg)?;

    // Step 3: promote pending -> active under grok-gateway.lock (best-effort
    // recovery: if Step 3 fails, runtime still resolves cleanly from `pending`).
    let promotion_complete = (|| -> Result<()> {
        let _gw_lock = lock_gateway(dir)?;
        let (existing, old_bytes) =
            read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Fix)
                .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;
        let Some(mut store) = existing else {
            bail!("grok gateway store disappeared before promotion");
        };
        let Some(pending) = store.pending.take() else {
            return Ok(());
        };
        if pending.generation != generation {
            store.pending = Some(pending);
            return Ok(());
        }
        if let Some(old_active) = store.active.replace(pending) {
            store.retire_placeholder(old_active.placeholder_refresh.expose());
            store.retire_placeholder(old_active.placeholder_access.expose());
        }
        store.updated_at = now_rfc3339();
        let bytes = serde_json::to_vec_pretty(&store)?;
        let persisted = persist_private(
            &dir.join(GATEWAY_FILE),
            old_bytes.as_deref(),
            &bytes,
            MAX_FILE_BYTES,
        );
        require_written(persisted, "grok gateway credentials (promote)")
    })()
    .is_ok();

    Ok(GrokGatewayActivation {
        generation,
        config_digest,
        placeholder_refresh,
        placeholder_access,
        base_url,
        promotion_complete,
    })
}

/// Disables the Grok listener cleanly with a monotonically increasing
/// generation number.
pub(crate) fn disable_listener_mode(dir: &Path) -> Result<GrokListenerConfig> {
    let (listener_before, listener_bytes) =
        read_listener_with_bytes_mode(dir, crate::private_file::Repair::Fix)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
    let store_gen = read_gateway_strict(dir)
        .ok()
        .flatten()
        .map_or(0, |s| s.last_generation);
    let next_gen = listener_before
        .generation()
        .max(store_gen)
        .saturating_add(1);
    let disabled = GrokListenerConfig::disabled(next_gen);
    write_listener_atomic_under_endpoint_lock(dir, listener_bytes.as_deref(), &disabled)?;
    Ok(disabled)
}

/// Retires active and pending credentials in `grok-gateway.json` while
/// preserving monotonic `last_generation` and `retired_placeholders` (so
/// `grok logout` and `uninstall` can still recognize placeholder entries).
pub(crate) fn retire_gateway_credentials(dir: &Path) -> Result<()> {
    let _gw_lock = lock_gateway(dir)?;
    let (existing, old_bytes) = read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Fix)
        .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;
    let Some(mut store) = existing else {
        return Ok(());
    };
    if store.active.is_none() && store.pending.is_none() && store.projection_previous.is_none() {
        return Ok(());
    }
    if let Some(active) = store.active.take() {
        store.retire_placeholder(active.placeholder_refresh.expose());
        store.retire_placeholder(active.placeholder_access.expose());
    }
    if let Some(pending) = store.pending.take() {
        store.retire_placeholder(pending.placeholder_refresh.expose());
        store.retire_placeholder(pending.placeholder_access.expose());
    }
    if let Some(prev) = store.projection_previous.take() {
        store.retire_placeholder(prev.placeholder_refresh.expose());
        store.retire_placeholder(prev.placeholder_access.expose());
    }
    store.updated_at = now_rfc3339();
    let bytes = encode_gateway(&store)?;
    let persisted = persist_private(
        &dir.join(GATEWAY_FILE),
        old_bytes.as_deref(),
        &bytes,
        MAX_FILE_BYTES,
    );
    require_written(persisted, "grok gateway credential retirement")
}

/// Result of an in-place Grok Gateway credential projection (preserving the
/// existing `placeholder_refresh` and `placeholder_access` tokens).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ProjectedGrokGateway {
    pub(crate) generation: u64,
    pub(crate) config_digest: String,
}

/// Coordinates writing `grok-providers.json` together with a crash-recoverable
/// in-place projection to `grok-gateway.json` + `grok-listener.json` when
/// Gateway mode is currently active and `(base_url, api_key)` changed.
///
/// Preserves `placeholder_refresh`, `placeholder_access`, `created_at`,
/// `retired_placeholders`, and `mode = Gateway` verbatim so running `grok` CLI
/// sessions switch providers with ZERO re-login and ZERO restarts.
///
/// Lock order: caller holds `grok-command.lock` (`_cmd_lock`) ->
/// `grok-gateway.lock` (`gw_lock`) -> `grok-providers.lock` (`providers_lock`),
/// releasing `providers_lock` and `gw_lock` BEFORE locking `grok-endpoint.lock`
/// to commit `grok-listener.json`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn commit_provider_with_gateway_projection<T>(
    dir: &Path,
    _cmd_lock: &std::fs::File,
    gw_lock: std::fs::File,
    providers_lock: std::fs::File,
    active_base_url: Option<&str>,
    active_api_key: Option<&str>,
    write_providers: impl FnOnce() -> Result<(T, Persist)>,
    restore_providers: impl FnOnce() -> Result<()>,
    reacquire_providers_lock: impl Fn() -> Result<std::fs::File>,
) -> Result<(T, Option<ProjectedGrokGateway>)> {
    let (listener, listener_old) =
        read_listener_with_bytes_mode(dir, crate::private_file::Repair::Fix)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
    let is_gateway = matches!(
        listener,
        GrokListenerRead::Config(ref cfg) if cfg.mode == GrokMode::Gateway
    );
    let (current_gw, old_gw_bytes) =
        read_gateway_with_bytes_mode(dir, crate::private_file::Repair::Fix)
            .map_err(|error| anyhow::anyhow!("cannot read grok gateway state ({error})"))?;

    let projection = if is_gateway
        && let (Some(base_url), Some(api_key), Some(mut gw_store), Some(old_gw_bytes)) =
            (active_base_url, active_api_key, current_gw, old_gw_bytes)
    {
        let base_url = validate_grok_base_url(base_url)?;
        let api_key = validate_grok_api_key(api_key)?;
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
                let next_listener =
                    GrokListenerConfig::gateway(next_generation, config_digest.clone());
                // Validate & encode listener BEFORE touching any file.
                let _ = encode_listener(&next_listener)?;
                Some((
                    old_gw_bytes,
                    staged_gw_bytes,
                    finalized_gw_bytes,
                    next_listener,
                    ProjectedGrokGateway {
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
        require_written(persisted, "grok provider store")?;
        return Ok((value, None));
    };

    // Step 1: write crash-recoverable grok-gateway.json (active = new,
    // projection_previous = old) under grok-gateway.lock.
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
        return Err(
            require_written(gw_persisted, "grok gateway credential file")
                .expect_err("non-written persist must fail"),
        );
    }

    // Step 2: write grok-providers.json with read-back verification; roll back
    // grok-gateway.json (and grok-providers.json if ambiguous) on failure.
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
                    "the grok provider store was not written, and rolling back grok-gateway.json failed ({gw_rb:?})"
                );
            }
            bail!("the grok provider store was not written");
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
                vec!["the grok provider store could not be verified after writing".to_string()];
            if gw_rb != Persist::Written {
                details.push(format!("rollback of grok-gateway.json failed ({gw_rb:?})"));
            }
            if let Err(rb_err) = prov_rb {
                details.push(format!(
                    "rollback of grok-providers.json failed ({rb_err:#})"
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
                rb_errors.push(format!("grok-gateway.json rollback failed ({gw_rb:?})"));
            }
            if let Err(rb_err) = prov_rb {
                rb_errors.push(format!("grok-providers.json rollback failed ({rb_err:#})"));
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

    // Release grok-providers.lock and grok-gateway.lock BEFORE acquiring
    // grok-endpoint.lock (strict lock order).
    drop(providers_lock);
    drop(gw_lock);

    // Helper for lock-checked dual-file rollback on Step 3 failure.
    let rollback_both = |cause: String| -> anyhow::Error {
        let gw_lock = match lock_gateway(dir) {
            Ok(lock) => lock,
            Err(lock_err) => {
                return anyhow::anyhow!(
                    "{cause}; rollback aborted because grok-gateway.lock could not be re-acquired ({lock_err:#})"
                );
            }
        };
        let providers_lock = match reacquire_providers_lock() {
            Ok(lock) => lock,
            Err(lock_err) => {
                drop(gw_lock);
                return anyhow::anyhow!(
                    "{cause}; rollback aborted because grok-providers.lock could not be re-acquired ({lock_err:#})"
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
            rb_errors.push(format!("grok-gateway.json rollback failed ({gw_rb:?})"));
        }
        if let Err(rb_err) = prov_rb {
            rb_errors.push(format!("grok-providers.json rollback failed ({rb_err:#})"));
        }
        if rb_errors.is_empty() {
            anyhow::anyhow!("{cause}")
        } else {
            anyhow::anyhow!("{cause}; rollback was incomplete: {}", rb_errors.join("; "))
        }
    };

    // Step 3: commit grok-listener.json with updated (generation, config_digest).
    match commit_listener_locked(dir, listener_old.as_deref(), &next_listener) {
        Ok(Persist::Written) => {
            // Step 4 (best-effort cleanup): clear `projection_previous` under
            // `grok-gateway.lock`. If this fails, `active` already matches the
            // committed `grok-listener.json` and the next transition reconciles it.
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
            "the grok listener state was not written".to_string(),
        )),
        Ok(Persist::Unknown) => {
            // Keep `projection_previous` intact so whichever outcome landed in
            // `grok-listener.json` recovers cleanly via `resolve_activation()`.
            bail!("the grok listener state could not be verified after writing")
        }
        Err(error) => Err(rollback_both(format!("{error:#}"))),
    }
}

/// Resolves the authoritative Grok listener activation state, transparently
/// recovering from a crash between Step 2 (`grok-listener.json`) and Step 3
/// (`pending -> active` promotion).
pub(crate) fn resolve_activation(dir: &Path) -> ResolvedGrokActivation {
    let listener = match read_listener_inspect(dir) {
        Ok(l) => l,
        Err(GrokStoreError::TooLarge) => {
            return ResolvedGrokActivation::Invalid("listener_too_large");
        }
        Err(GrokStoreError::Unreadable) => {
            return ResolvedGrokActivation::Invalid("listener_unreadable");
        }
        Err(GrokStoreError::Corrupt(reason)) => return ResolvedGrokActivation::Invalid(reason),
    };
    let GrokListenerRead::Config(cfg) = listener else {
        return ResolvedGrokActivation::AbsentOrDisabled;
    };
    if cfg.mode == GrokMode::Disabled {
        return ResolvedGrokActivation::AbsentOrDisabled;
    }
    let Some(expected_digest) = cfg.config_digest.as_deref() else {
        return ResolvedGrokActivation::Invalid("missing_config_digest");
    };
    let store = match read_gateway_inspect(dir) {
        Ok(Some(store)) => store,
        Ok(None) => return ResolvedGrokActivation::Invalid("missing_gateway_store"),
        Err(GrokStoreError::TooLarge) => {
            return ResolvedGrokActivation::Invalid("gateway_too_large");
        }
        Err(GrokStoreError::Unreadable) => {
            return ResolvedGrokActivation::Invalid("gateway_unreadable");
        }
        Err(GrokStoreError::Corrupt(reason)) => return ResolvedGrokActivation::Invalid(reason),
    };
    if let Some(active) = &store.active
        && active.generation == cfg.generation
        && active.config_digest() == expected_digest
    {
        return ResolvedGrokActivation::Gateway {
            creds: active.clone(),
            config_digest: expected_digest.to_string(),
            from_pending: false,
        };
    }
    if let Some(pending) = &store.pending
        && pending.generation == cfg.generation
        && pending.config_digest() == expected_digest
    {
        return ResolvedGrokActivation::Gateway {
            creds: pending.clone(),
            config_digest: expected_digest.to_string(),
            from_pending: true,
        };
    }
    if let Some(prev) = &store.projection_previous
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
        return ResolvedGrokActivation::Gateway {
            creds: prev.clone(),
            config_digest: expected_digest.to_string(),
            from_pending: true,
        };
    }
    ResolvedGrokActivation::Invalid("gateway_mismatch")
}

// ------------------------------------------------------------------ Endpoint Ownership Protocol

pub(crate) fn read_endpoint(dir: &Path) -> Option<GrokEndpoint> {
    read_endpoint_with_repair(dir, crate::private_file::Repair::Fix)
}

pub(crate) fn read_endpoint_inspect(dir: &Path) -> Option<GrokEndpoint> {
    read_endpoint_with_repair(dir, crate::private_file::Repair::Inspect)
}

fn read_endpoint_with_repair(
    dir: &Path,
    repair: crate::private_file::Repair,
) -> Option<GrokEndpoint> {
    let bytes = read_private_bounded_with(&dir.join(ENDPOINT_FILE), MAX_ENDPOINT_BYTES, repair)
        .ok()
        .flatten()?;
    let endpoint: GrokEndpoint = parse_strict_json(&bytes).ok()?;
    endpoint.validate().ok()?;
    Some(endpoint)
}

fn run_guarded<T>(
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
    work: impl FnOnce() -> Result<T>,
) -> Result<T> {
    match guard {
        Some(guard) => guard.guarded(work),
        None => work(),
    }
}

/// Publishes `grok-endpoint.json` atomically under `grok-endpoint.lock` only if
/// `grok-listener.json` still matches `desired` (prevents stale generations
/// from overwriting a newer activation).
pub(crate) fn publish_endpoint_owned(
    dir: &Path,
    listen: SocketAddr,
    main_listen: &str,
    desired: &GrokDesiredEndpoint,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) -> PublishOutcome {
    if !listen.ip().is_loopback() || listen.port() == 0 {
        return PublishOutcome::Failed;
    }
    let result = run_guarded(guard, || {
        let _lock = lock_endpoint(dir)?;
        let current = read_listener_strict(dir)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
        let matches = matches!(
            current,
            GrokListenerRead::Config(ref cfg)
                if cfg.mode == desired.mode
                    && cfg.generation == desired.generation
                    && cfg.config_digest == desired.config_digest
        );
        if !matches {
            return Ok(PublishOutcome::Superseded);
        }
        let owner_id = uuid::Uuid::new_v4().to_string();
        let endpoint = GrokEndpoint {
            version: ENDPOINT_VERSION,
            mode: desired.mode,
            generation: desired.generation,
            config_digest: desired.config_digest.clone(),
            listen,
            main_listen: main_listen.to_string(),
            owner_id: owner_id.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&endpoint)?;
        let path = dir.join(ENDPOINT_FILE);
        let old = read_private_bounded(&path, MAX_ENDPOINT_BYTES)
            .ok()
            .flatten();
        if persist_private(&path, old.as_deref(), &bytes, MAX_ENDPOINT_BYTES) == Persist::Written {
            Ok(PublishOutcome::Published { owner_id })
        } else {
            Ok(PublishOutcome::Failed)
        }
    });
    result.unwrap_or(PublishOutcome::Failed)
}

/// Refreshes `grok-endpoint.json` in place for a live Grok Gateway listener
/// after a hot-reloaded provider projection advances `(generation,
/// config_digest)`. Preserves `listen`, `main_listen`, and `owner_id` verbatim,
/// and refuses if `grok-listener.json` no longer matches or if another
/// `owner_id` took over `grok-endpoint.json`.
pub(crate) fn refresh_endpoint_if_owned(
    dir: &Path,
    owner_id: &str,
    generation: u64,
    config_digest: &str,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) -> bool {
    let result = run_guarded(guard, || {
        let _lock = lock_endpoint(dir)?;
        let current = read_listener_strict(dir)
            .map_err(|error| anyhow::anyhow!("cannot read grok listener state ({error})"))?;
        let matches = matches!(
            current,
            GrokListenerRead::Config(ref cfg)
                if cfg.mode == GrokMode::Gateway
                    && cfg.generation == generation
                    && cfg.config_digest.as_deref() == Some(config_digest)
        );
        if !matches {
            return Ok(false);
        }
        let Some(mut ep) = read_endpoint(dir) else {
            return Ok(false);
        };
        if ep.mode != GrokMode::Gateway || ep.owner_id != owner_id {
            return Ok(false);
        }
        if ep.generation == generation && ep.config_digest.as_deref() == Some(config_digest) {
            return Ok(true);
        }
        ep.generation = generation;
        ep.config_digest = Some(config_digest.to_string());
        let bytes = serde_json::to_vec_pretty(&ep)?;
        let path = dir.join(ENDPOINT_FILE);
        let old = read_private_bounded(&path, MAX_ENDPOINT_BYTES)
            .ok()
            .flatten();
        Ok(persist_private(&path, old.as_deref(), &bytes, MAX_ENDPOINT_BYTES) == Persist::Written)
    });
    result.unwrap_or(false)
}

/// Removes a stale `grok-endpoint.json` when Grok is absent, disabled, invalid,
/// or failed to bind.
pub(crate) fn cleanup_stale_endpoint(
    dir: &Path,
    guard: Option<&crate::local_proxy::generation::DesktopGuard>,
) {
    let path = dir.join(ENDPOINT_FILE);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return;
    }
    let _ = run_guarded(guard, || {
        let _lock = lock_endpoint(dir)?;
        let _ = crate::agy_credentials::remove_if_present(&path);
        Ok(())
    });
}

/// Removes `grok-endpoint.json` ONLY if it is still owned by `owner_id`.
pub(crate) fn unpublish_endpoint_if_owned(dir: &Path, owner_id: &str) {
    let path = dir.join(ENDPOINT_FILE);
    if matches!(
        std::fs::symlink_metadata(&path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return;
    }
    let Ok(_lock) = lock_endpoint(dir) else {
        return;
    };
    if read_endpoint(dir).is_some_and(|ep| ep.owner_id == owner_id) {
        let _ = crate::agy_credentials::remove_if_present(&path);
    }
}

// ------------------------------------------------------------------ Readiness & Activation

/// The authenticated local readiness endpoint path on `auth.x.ai:443`.
pub(crate) fn grok_readiness_path() -> String {
    format!(
        "/.well-known/{}-local-proxy/grok-readiness",
        crate::provider_profiles::bin()
    )
}

pub(crate) fn loopback_accepting(address: SocketAddr) -> bool {
    TcpStream::connect_timeout(&address, LIVE_CHECK_TIMEOUT).is_ok()
}

/// Probes `address` over TLS on `auth.x.ai:443` with the installation's
/// `STATE_TOKEN_HEADER` and parses the JSON readiness payload.
pub(crate) fn probe_readiness(
    address: SocketAddr,
    ca_pem: &str,
    ca_key_pem: &str,
) -> Result<GrokReadiness> {
    use std::io::{Read, Write};
    if !address.ip().is_loopback() || address.port() == 0 {
        bail!("the grok listener address is not loopback");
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
            .context("the grok listener did not answer in time")
    };
    let mut stream = TcpStream::connect_timeout(&address, PROBE_CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(left()?))?;
    stream.set_write_timeout(Some(left()?))?;

    let host = crate::local_proxy::grok::AUTH_HOST;
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())?;
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        stream.set_read_timeout(Some(left()?))?;
        if stream.read(&mut byte)? != 1 || head.len() > 1024 {
            bail!("the grok listener closed the connection");
        }
        head.push(byte[0]);
    }
    if !head.starts_with(b"HTTP/1.1 200") {
        bail!("the grok listener refused the auth host");
    }

    let name = rustls::pki_types::ServerName::try_from(host)?.to_owned();
    let mut connection = rustls::ClientConnection::new(std::sync::Arc::new(config), name)?;
    let mut tls = rustls::Stream::new(&mut connection, &mut stream);
    let path = grok_readiness_path();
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
                    bail!("the grok readiness response was too large");
                }
                raw.extend_from_slice(&buf[..n]);
            }
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error).context("failed to read grok readiness response"),
        }
    }
    let Some(split) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        bail!("invalid grok readiness response");
    };
    let status_line = std::str::from_utf8(&raw[..split])
        .ok()
        .and_then(|head| head.lines().next())
        .context("invalid grok readiness response status line")?;
    if !status_line.starts_with("HTTP/1.1 200 ") {
        bail!("grok readiness probe refused ({status_line})");
    }
    let body = &raw[split + 4..];
    let readiness: GrokReadiness =
        parse_strict_json(body).map_err(|_| anyhow::anyhow!("invalid grok readiness JSON"))?;
    if readiness.version != LISTENER_VERSION {
        bail!("unsupported grok readiness version {}", readiness.version);
    }
    Ok(readiness)
}

/// Confirms that `grok-endpoint.json` AND the live readiness probe match the
/// exact expected `(mode, generation, config_digest)`.
pub(crate) fn verify_readiness(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    expected: &GrokListenerConfig,
) -> Result<SocketAddr> {
    verify_readiness_with_unified(dir, ca_pem, ca_key_pem, expected, false)
}

/// Same as `verify_readiness`, and when `require_unified` is true also
/// requires the running listener to advertise native `api.x.ai` interception
/// (`unified_xai_api == true`) so a `[unified]` launch never sends its
/// placeholder `XAI_API_KEY` through an older tunnel-only listener.
pub(crate) fn verify_readiness_with_unified(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    expected: &GrokListenerConfig,
    require_unified: bool,
) -> Result<SocketAddr> {
    let endpoint = read_endpoint(dir).context("grok endpoint is not published")?;
    if !expected.matches_endpoint(&endpoint) {
        bail!("grok endpoint does not match expected mode or generation");
    }
    let readiness = probe_readiness(endpoint.listen, ca_pem, ca_key_pem)?;
    if !expected.matches_readiness(&readiness) {
        bail!("grok listener readiness does not match expected mode or generation");
    }
    if require_unified && !readiness.unified_xai_api {
        bail!(
            "running grok listener does not support native [unified] api.x.ai interception; restart the proxy with `{bin} restart`",
            bin = BRAND.binary_name
        );
    }
    Ok(endpoint.listen)
}

/// Polls until the running proxy converges on `desired`.
pub(crate) fn wait_for_desired_state(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    desired: &GrokListenerConfig,
    deadline: Instant,
) -> Result<Option<SocketAddr>> {
    wait_for_desired_state_with_unified(dir, ca_pem, ca_key_pem, desired, deadline, false)
}

pub(crate) fn wait_for_desired_state_with_unified(
    dir: &Path,
    ca_pem: &str,
    ca_key_pem: &str,
    desired: &GrokListenerConfig,
    deadline: Instant,
    require_unified: bool,
) -> Result<Option<SocketAddr>> {
    loop {
        match desired.mode {
            GrokMode::Gateway => {
                if let Ok(address) =
                    verify_readiness_with_unified(dir, ca_pem, ca_key_pem, desired, require_unified)
                {
                    return Ok(Some(address));
                }
            }
            GrokMode::Disabled => match read_endpoint(dir) {
                None => {
                    if !dir.join(ENDPOINT_FILE).exists() {
                        return Ok(None);
                    }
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
                "the grok listener did not converge on the desired {:?} generation {}; see `{bin} logs`",
                desired.mode,
                desired.generation,
                bin = BRAND.binary_name
            );
        }
        std::thread::sleep(READY_POLL_INTERVAL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_jwt_has_valid_header_far_future_exp_and_subject() {
        let token = new_placeholder_access();
        assert!(is_grok_access_placeholder(&token));
        assert!(is_any_brand_grok_placeholder(&token));
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], PLACEHOLDER_JWT_HEADER_B64);

        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "JWT");

        let payload: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(payload["sub"], PLACEHOLDER_SUBJECT);
        assert_eq!(payload["iss"], XAI_OAUTH2_ISSUER);
        assert_eq!(payload["exp"], PLACEHOLDER_JWT_EXP_UNIX);
        assert!(payload["exp"].as_i64().unwrap() > chrono::Utc::now().timestamp() + 86_400 * 365);
        assert!(
            payload["jti"]
                .as_str()
                .unwrap()
                .starts_with(&access_jti_prefix())
        );

        let sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
        assert_eq!(sig.len(), 32);
    }

    #[test]
    fn placeholder_refresh_format_and_secret_redaction() {
        let rt = new_placeholder_refresh();
        assert!(is_grok_refresh_placeholder(&rt));
        assert!(is_any_brand_grok_placeholder(&rt));
        assert!(!is_grok_access_placeholder(&rt));

        let creds = GrokGatewayCredentials {
            generation: 1,
            base_url: "https://gw.example.com".to_string(),
            api_key: Secret::new("sk-super-secret-value"),
            placeholder_refresh: Secret::new(rt.clone()),
            placeholder_access: Secret::new(new_placeholder_access()),
            created_at: now_rfc3339(),
        };
        let dbg = format!("{creds:?}");
        assert!(!dbg.contains("sk-super-secret-value"), "{dbg}");
        assert!(!dbg.contains(&rt), "{dbg}");
        assert!(!dbg.contains("gw.example.com"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
    }

    #[test]
    fn base_url_and_api_key_validation_never_echo_secrets() {
        assert_eq!(
            validate_grok_base_url("https://gw.example.com/").unwrap(),
            "https://gw.example.com"
        );
        assert_eq!(
            validate_grok_base_url("http://127.0.0.1:8080/").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_grok_base_url("http://localhost:9000").unwrap(),
            "http://localhost:9000"
        );
        let err = validate_grok_base_url("http://remote.example.com")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("remote.example.com"), "{err}");
        assert!(validate_grok_base_url("https://user:pass@gw.example.com").is_err());
        assert!(validate_grok_base_url("https://gw.example.com/v1").is_err());
        assert!(validate_grok_base_url("https://gw.example.com?a=1").is_err());

        assert_eq!(
            validate_grok_api_key("  sk-valid-key  ").unwrap(),
            "sk-valid-key"
        );
        let err = validate_grok_api_key("sk-bad\nkey")
            .unwrap_err()
            .to_string();
        assert!(!err.contains("sk-bad"), "{err}");
        assert!(validate_grok_api_key(&new_placeholder_refresh()).is_err());
        assert!(validate_grok_api_key(&new_placeholder_access()).is_err());
    }

    #[test]
    fn commit_monotonic_generation_retire_and_crash_recovery() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!has_any_grok_state(dir.path()));
        assert_eq!(
            resolve_activation(dir.path()),
            ResolvedGrokActivation::AbsentOrDisabled
        );

        let a1 = commit_gateway_mode(dir.path(), "https://gw1.example.com/", "sk-key-1").unwrap();
        assert_eq!(a1.generation, 1);
        assert!(a1.promotion_complete);
        assert!(has_any_grok_state(dir.path()));
        assert!(has_active_or_invalid_grok(dir.path()));

        match resolve_activation(dir.path()) {
            ResolvedGrokActivation::Gateway {
                creds,
                config_digest,
                from_pending,
            } => {
                assert_eq!(creds.generation, 1);
                assert_eq!(creds.base_url, "https://gw1.example.com");
                assert_eq!(creds.api_key.expose(), "sk-key-1");
                assert_eq!(config_digest, a1.config_digest);
                assert!(!from_pending);
            }
            other => panic!("unexpected activation: {other:?}"),
        }

        // Second commit increments generation and retires previous placeholders.
        let a2 = commit_gateway_mode(dir.path(), "https://gw2.example.com", "sk-key-2").unwrap();
        assert_eq!(a2.generation, 2);
        assert_ne!(
            a1.placeholder_refresh.expose(),
            a2.placeholder_refresh.expose()
        );
        let store = read_gateway_strict(dir.path()).unwrap().unwrap();
        assert!(is_recorded_placeholder(
            a1.placeholder_refresh.expose(),
            Some(&store)
        ));
        assert!(is_recorded_placeholder(
            a2.placeholder_refresh.expose(),
            Some(&store)
        ));

        // Simulate crash between Step 2 and Step 3: move active back into pending.
        let mut simulated = store.clone();
        let active_creds = simulated.active.take().unwrap();
        simulated.pending = Some(active_creds);
        crate::private_file::write(
            &dir.path().join(GATEWAY_FILE),
            &serde_json::to_vec_pretty(&simulated).unwrap(),
        )
        .unwrap();
        match resolve_activation(dir.path()) {
            ResolvedGrokActivation::Gateway {
                creds,
                from_pending,
                ..
            } => {
                assert_eq!(creds.generation, 2);
                assert!(from_pending);
            }
            other => panic!("expected recovery from pending, got {other:?}"),
        }

        // Disable and retire.
        let disabled = disable_listener_mode(dir.path()).unwrap();
        assert_eq!(disabled.mode, GrokMode::Disabled);
        assert_eq!(disabled.generation, 3);
        retire_gateway_credentials(dir.path()).unwrap();
        assert_eq!(
            resolve_activation(dir.path()),
            ResolvedGrokActivation::AbsentOrDisabled
        );
        assert!(!has_active_or_invalid_grok(dir.path()));

        // Next commit resumes monotonically above disabled generation (4).
        let a4 = commit_gateway_mode(dir.path(), "https://gw3.example.com", "sk-key-3").unwrap();
        assert_eq!(a4.generation, 4);
    }

    #[test]
    fn endpoint_publish_ownership_and_supersession() {
        let dir = tempfile::tempdir().unwrap();
        let a1 = commit_gateway_mode(dir.path(), "https://gw1.example.com", "sk-key-1").unwrap();
        let desired = GrokDesiredEndpoint {
            mode: GrokMode::Gateway,
            generation: a1.generation,
            config_digest: Some(a1.config_digest.clone()),
        };
        let addr: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let owner1 =
            match publish_endpoint_owned(dir.path(), addr, "127.0.0.1:38443", &desired, None) {
                PublishOutcome::Published { owner_id } => owner_id,
                other => panic!("expected Published, got {other:?}"),
            };
        let ep = read_endpoint(dir.path()).unwrap();
        assert_eq!(ep.listen, addr);
        assert_eq!(ep.owner_id, owner1);

        // Wrong owner cannot unpublish.
        unpublish_endpoint_if_owned(dir.path(), "wrong-owner");
        assert!(read_endpoint(dir.path()).is_some());

        // Advance generation -> stale desired is superseded.
        let _a2 = commit_gateway_mode(dir.path(), "https://gw2.example.com", "sk-key-2").unwrap();
        assert_eq!(
            publish_endpoint_owned(dir.path(), addr, "127.0.0.1:38443", &desired, None),
            PublishOutcome::Superseded
        );

        // Real owner unpublishes cleanly.
        unpublish_endpoint_if_owned(dir.path(), &owner1);
        assert!(read_endpoint(dir.path()).is_none());
    }

    #[test]
    fn reinit_stage_preserves_committed_pending_credentials_across_interruption() {
        let dir = tempfile::tempdir().unwrap();
        let a1 = commit_gateway_mode(dir.path(), "https://gw1.example.com", "sk-key-1").unwrap();
        // Simulate Step 3 never having run for generation 1: move active -> pending
        // while `grok-listener.json` remains committed at generation 1.
        let mut store = read_gateway_strict(dir.path()).unwrap().unwrap();
        let gen1_creds = store.active.take().unwrap();
        store.pending = Some(gen1_creds);
        crate::private_file::write(
            &dir.path().join(GATEWAY_FILE),
            &serde_json::to_vec_pretty(&store).unwrap(),
        )
        .unwrap();

        // Simulate an interrupted reinitialization that stages generation 2
        // (Step 1) and crashes BEFORE updating `grok-listener.json` (Step 2).
        let listener_before = read_listener_strict(dir.path()).unwrap();
        let (gen2, _digest2, _, _) = stage_gateway_mode(
            dir.path(),
            "https://gw2.example.com",
            "sk-key-2",
            &listener_before,
        )
        .unwrap();
        assert_eq!(gen2, 2);

        // Generation 1 must have been promoted to `active` so the still-committed
        // listener is NEVER orphaned into `Invalid("gateway_mismatch")`.
        let store_after = read_gateway_strict(dir.path()).unwrap().unwrap();
        assert_eq!(store_after.active.as_ref().unwrap().generation, 1);
        assert_eq!(store_after.pending.as_ref().unwrap().generation, 2);
        match resolve_activation(dir.path()) {
            ResolvedGrokActivation::Gateway {
                creds,
                config_digest,
                from_pending,
            } => {
                assert_eq!(creds.generation, 1);
                assert_eq!(creds.base_url, "https://gw1.example.com");
                assert_eq!(config_digest, a1.config_digest);
                assert!(!from_pending);
            }
            other => panic!("committed pending credential was orphaned: {other:?}"),
        }
    }

    #[test]
    fn in_place_projection_preserves_placeholders_refreshes_endpoint_and_recovers_from_crash() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let a1 = commit_gateway_mode(root, "https://gw1.example.com", "sk-gw-1").unwrap();
        let desired1 = GrokDesiredEndpoint {
            mode: GrokMode::Gateway,
            generation: a1.generation,
            config_digest: Some(a1.config_digest.clone()),
        };
        let addr: SocketAddr = "127.0.0.1:41555".parse().unwrap();
        let owner_id = match publish_endpoint_owned(root, addr, "127.0.0.1:38443", &desired1, None)
        {
            PublishOutcome::Published { owner_id } => owner_id,
            other => panic!("expected Published, got {other:?}"),
        };

        // Project new upstream URL & API key in place: placeholders MUST stay identical!
        let cmd_lock = lock_command(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("grok-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let ((), projected) = commit_provider_with_gateway_projection(
            root,
            &cmd_lock,
            gw_lock,
            p_lock,
            Some("https://gw2.example.com"),
            Some("sk-gw-2"),
            || Ok(((), Persist::Written)),
            || Ok(()),
            || {
                let f = crate::private_file::open_lock(&root.join("grok-providers.lock"))?;
                f.lock()?;
                Ok(f)
            },
        )
        .unwrap();
        drop(cmd_lock);
        let projected = projected.expect("projection must bump generation");
        assert_eq!(projected.generation, 2);
        assert_ne!(projected.config_digest, a1.config_digest);

        let gw_after = read_gateway_strict(root).unwrap().unwrap();
        assert!(gw_after.projection_previous.is_none());
        let active = gw_after.active.as_ref().unwrap();
        assert_eq!(active.generation, 2);
        assert_eq!(active.base_url, "https://gw2.example.com");
        assert_eq!(active.api_key.expose(), "sk-gw-2");
        assert_eq!(
            active.placeholder_refresh.expose(),
            a1.placeholder_refresh.expose()
        );
        assert_eq!(
            active.placeholder_access.expose(),
            a1.placeholder_access.expose()
        );

        // Wrong owner cannot refresh endpoint.
        assert!(!refresh_endpoint_if_owned(
            root,
            "wrong-owner",
            projected.generation,
            &projected.config_digest,
            None,
        ));
        assert_eq!(read_endpoint(root).unwrap().generation, 1);

        // Matching owner refreshes endpoint in place while preserving listen & owner_id.
        assert!(refresh_endpoint_if_owned(
            root,
            &owner_id,
            projected.generation,
            &projected.config_digest,
            None,
        ));
        let ep = read_endpoint(root).unwrap();
        assert_eq!(ep.owner_id, owner_id);
        assert_eq!(ep.listen, addr);
        assert_eq!(ep.generation, 2);
        assert_eq!(
            ep.config_digest.as_deref(),
            Some(projected.config_digest.as_str())
        );

        // Crash recovery: ambiguous listener write leaves `projection_previous`
        // on disk while `grok-listener.json` still names generation 2 ->
        // `resolve_activation()` recovers generation 2 cleanly.
        let listener_path = root.join(LISTENER_FILE);
        set_write_fault(&listener_path, Some(WriteFault::UnknownAfterWrite));
        let cmd_lock = lock_command(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("grok-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let err = commit_provider_with_gateway_projection(
            root,
            &cmd_lock,
            gw_lock,
            p_lock,
            Some("https://gw3.example.com"),
            Some("sk-gw-3"),
            || Ok(((), Persist::Written)),
            || Ok(()),
            || {
                let f = crate::private_file::open_lock(&root.join("grok-providers.lock"))?;
                f.lock()?;
                Ok(f)
            },
        )
        .unwrap_err();
        drop(cmd_lock);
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
            ResolvedGrokActivation::Gateway {
                creds,
                config_digest,
                from_pending,
            } => {
                assert!(from_pending);
                assert_eq!(creds.generation, 2);
                assert_eq!(creds.base_url, "https://gw2.example.com");
                assert_eq!(creds.api_key.expose(), "sk-gw-2");
                assert_eq!(config_digest, projected.config_digest);
            }
            other => panic!("expected recovery from projection_previous, got {other:?}"),
        }

        // Rollback lock acquisition failure: when Step 3 fails AND re-acquiring
        // providers lock fails, rollback aborts without clobbering.
        let restored = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let restored_flag = std::sync::Arc::clone(&restored);
        set_write_fault(&listener_path, Some(WriteFault::BeforeRename));
        let cmd_lock = lock_command(root).unwrap();
        let gw_lock = lock_gateway(root).unwrap();
        let p_lock = crate::private_file::open_lock(&root.join("grok-providers.lock")).unwrap();
        p_lock.lock().unwrap();
        let err = commit_provider_with_gateway_projection(
            root,
            &cmd_lock,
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
        drop(cmd_lock);
        set_write_fault(&listener_path, None);
        assert!(
            err.to_string()
                .contains("grok-providers.lock could not be re-acquired"),
            "{err:#}"
        );
        assert!(
            !restored.load(std::sync::atomic::Ordering::SeqCst),
            "restore_providers MUST NOT run without holding grok-providers.lock"
        );
    }
}
