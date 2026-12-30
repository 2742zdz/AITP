//! AITP only (`Cli::Multi`): the agy (Antigravity CLI) entry point,
//! `EntryPoint::Agy`. A listener of its own, bound only in the default
//! environment and only after the agy entry was enabled; agy (and nothing
//! else) is pointed at it.
//!
//! Its own routing table, never the main entry's:
//! - `oauth2.googleapis.com:443`: decrypted and answered by the closed OAuth
//!   handler below; agy only ever holds a placeholder refresh token, the real
//!   one lives in `agy-credentials.json` (`crate::agy_credentials`);
//! - agy's telemetry hosts: refused with 403 at the CONNECT, never decrypted
//!   (only here; the shared telemetry list is unchanged);
//! - the certificate control host, plain HTTP and other ports of the OAuth
//!   host: refused;
//! - every other host: a blind tunnel (model traffic is never decrypted).
//!
//! The connection never goes through the shared request reader (its errors
//! answer 400/408/413, which agy could read as a refused credential): before
//! the TLS handshake a bad request just closes the connection, after it every
//! failure is an empty 502/503/504. agy keeps its token on those (measured,
//! `aitp-design/agy-offline-facts.md`); only a genuine `invalid_grant` for
//! the current credential becomes a 400.
//!
//! Logs name an enumerated reason, a status and a duration; never a URL, a
//! scope, a header, a body or anything Google wrote.
use super::*;
use crate::agy_credentials::{
    self as creds, CredState, CredentialFile, CredentialStore, Persist, Slot, constant_time_eq,
};
use serde::Deserialize;
use serde::de::{self, Deserializer, MapAccess, Visitor};
use tokio::sync::watch;

pub(crate) const OAUTH_HOST: &str = "oauth2.googleapis.com";
pub(crate) const USERINFO_HOST: &str = "www.googleapis.com";
pub(crate) const CLOUDCODE_HOST: &str = "daily-cloudcode-pa.googleapis.com";
/// agy's telemetry intake (measured: agy 1.5.32 posts installation and
/// conversation ids there, mostly with the user's OAuth bearer).
const TELEMETRY_HOSTS: &[&str] = &["play.googleapis.com"];
/// Hosts always refused at CONNECT in Gateway Mode.
const GATEWAY_DENY_EXACT_HOSTS: &[&str] = &[
    "play.googleapis.com",
    "lh3.googleusercontent.com",
    "antigravity-unleash.goog",
];
const GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const MAX_HEAD_BYTES: usize = 16 * 1024;
const MAX_GATEWAY_HEAD_BYTES: usize = 32 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_FORM_BYTES: usize = 16 * 1024;
const MAX_UPSTREAM_BODY: usize = 64 * 1024;
const GATEWAY_MAX_GENERATE_BYTES: usize = 64 * 1024 * 1024;
const GATEWAY_MAX_CONTROL_BYTES: usize = 4 * 1024 * 1024;
const GATEWAY_READ_CHUNK_BYTES: usize = 64 * 1024;
const GATEWAY_ACCESS_TTL_SECS: u64 = 3599;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const AGY_BODY_TIMEOUT: Duration = Duration::from_secs(15);
const GATEWAY_BODY_TIMEOUT: Duration = Duration::from_secs(600);
const GATEWAY_ALLOWED_OUTBOUND_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "accept-encoding",
    "user-agent",
    "x-aicode-account-track",
    "x-goog-api-client",
];
/// Everything one token request may take: waiting for the refresh lock,
/// the route, the connect, the body and the credential write.
const REFRESH_TOTAL: Duration = Duration::from_secs(20);
/// A cached access token is handed out again only while it has more than
/// this left (agy itself refreshes at about 300 s left, measured).
const MIN_REUSE: Duration = Duration::from_secs(300);
/// Google's `expires_in` outside this range is not trusted (agy reads a
/// missing or zero lifetime as "never expires").
const EXPIRES_IN_RANGE: std::ops::RangeInclusive<u64> = 60..=86_400;
const RETRY_AFTER_DEFAULT: u64 = 30;
const RETRY_AFTER_MAX: u64 = 300;
const WARN_INTERVAL: Duration = Duration::from_secs(3600);
/// The last outcome is written again after this long when it did not
/// change (`aitp agy status` shows when it was).
const OUTCOME_INTERVAL: Duration = Duration::from_secs(60);

/// Tests: every agy log line, for the secret scans.
#[cfg(test)]
pub(super) static LOG_CAPTURE: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// One agy log line; callers pass enumerated reasons and numbers only.
fn log_event(line: String) {
    #[cfg(test)]
    LOG_CAPTURE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(line.clone());
    eprintln!("agy: {line}");
}

/// The default environment directory holding the agy files, when the agy
/// Broker entry is enabled there (never in a distribution without `Cli::Multi`).
#[allow(dead_code)]
pub(crate) fn enabled_dir(env: &EnvContext) -> Option<std::path::PathBuf> {
    let dir = multi_agy_root(env)?;
    creds::listener_enabled(&dir).then_some(dir)
}

fn is_multi_policy(dir: &std::path::Path) -> bool {
    let multi = crate::policy().cli == crate::product_policy::Cli::Multi;
    #[cfg(not(test))]
    {
        let _ = dir;
        multi
    }
    #[cfg(test)]
    {
        multi || lock(&TEST_MULTI_ROOTS).contains(&dir.to_path_buf())
    }
}

fn multi_agy_root(env: &EnvContext) -> Option<std::path::PathBuf> {
    let dir = env.agy_root()?;
    is_multi_policy(&dir).then_some(dir)
}

fn any_agy_activation_file_present(dir: &std::path::Path) -> bool {
    [
        creds::ENABLED_FILE,
        crate::agy_gateway::GATEWAY_FILE,
        creds::ENDPOINT_FILE,
    ]
    .iter()
    .any(|name| {
        !matches!(
            std::fs::symlink_metadata(dir.join(name)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    })
}

/// Prepared Agy activation resolved before `State::build_with_agy`.
pub(super) enum PreparedAgy {
    None,
    CleanupStale {
        dir: std::path::PathBuf,
    },
    Active {
        dir: std::path::PathBuf,
        activation: crate::agy_gateway::ResolvedActivation,
    },
}

pub(super) fn prepare_activation(env: &EnvContext) -> PreparedAgy {
    let Some(dir) = env.agy_root() else {
        return PreparedAgy::None;
    };
    // Zero side effects when Agy is unused (creates no `agy-endpoint.lock` on
    // ordinary `Cli::Single` startup).
    if !any_agy_activation_file_present(&dir) {
        return PreparedAgy::None;
    }
    let has_endpoint = !matches!(
        std::fs::symlink_metadata(dir.join(creds::ENDPOINT_FILE)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let activation = crate::agy_gateway::resolve_activation(&dir);
    match activation {
        crate::agy_gateway::ResolvedActivation::AbsentOrDisabled
        | crate::agy_gateway::ResolvedActivation::Invalid(_) => {
            if let crate::agy_gateway::ResolvedActivation::Invalid(reason) = activation {
                log_event(format!("activation invalid reason={reason}"));
            }
            if has_endpoint {
                PreparedAgy::CleanupStale { dir }
            } else {
                PreparedAgy::None
            }
        }
        crate::agy_gateway::ResolvedActivation::Gateway { .. } => {
            PreparedAgy::Active { dir, activation }
        }
        crate::agy_gateway::ResolvedActivation::Broker { .. } => {
            if is_multi_policy(&dir) {
                PreparedAgy::Active { dir, activation }
            } else {
                log_event("activation refused reason=broker_requires_multi".to_string());
                if has_endpoint {
                    PreparedAgy::CleanupStale { dir }
                } else {
                    PreparedAgy::None
                }
            }
        }
    }
}

pub(super) fn desired_endpoint(
    activation: &crate::agy_gateway::ResolvedActivation,
) -> Option<crate::agy_gateway::DesiredEndpoint> {
    match activation {
        crate::agy_gateway::ResolvedActivation::Broker { generation, .. } => {
            Some(crate::agy_gateway::DesiredEndpoint {
                mode: crate::agy_gateway::AgyMode::Broker,
                generation: *generation,
                config_digest: None,
            })
        }
        crate::agy_gateway::ResolvedActivation::Gateway {
            creds,
            config_digest,
            ..
        } => Some(crate::agy_gateway::DesiredEndpoint {
            mode: crate::agy_gateway::AgyMode::Gateway,
            generation: creds.generation,
            config_digest: Some(config_digest.clone()),
        }),
        _ => None,
    }
}

/// Runtime Agy mode attached to `State`.
pub(super) enum AgyRuntime {
    Broker {
        broker: Arc<Broker>,
        generation: u64,
    },
    Gateway(Arc<GatewayProxy>),
}

impl AgyRuntime {
    fn readiness(&self) -> crate::agy_gateway::Readiness {
        match self {
            Self::Broker { generation, .. } => crate::agy_gateway::Readiness {
                version: crate::agy_gateway::LISTENER_VERSION_V2,
                mode: crate::agy_gateway::AgyMode::Broker,
                generation: *generation,
                config_digest: None,
            },
            Self::Gateway(gw) => gw.readiness(),
        }
    }
}

struct AgyStaticRoute {
    generation: u64,
    config_digest: String,
    base_url: String,
    api_key: crate::agy_gateway::Secret,
    upstream_route: UpstreamRoute,
}

enum EffectiveGatewayRoute {
    Ready {
        base_url: String,
        api_key: Zeroizing<String>,
        egress: crate::upstream_proxy::EgressChoice,
        upstream_route: UpstreamRoute,
    },
    Unusable(&'static str),
}

/// Runtime state for Antigravity Gateway Mode.
///
/// `placeholder_refresh` and `placeholder_access` remain immutable for the
/// lifetime of a Gateway generation so clients never re-login; upstream
/// `(base_url, api_key, egress)` and live `(generation, config_digest)` are
/// hot-reloaded dynamically from `route_runtime` (`agy-providers.json`) when
/// attached (`Cli::Multi`).
pub(super) struct GatewayProxy {
    pub(super) placeholder_refresh: crate::agy_gateway::Secret,
    pub(super) placeholder_access: crate::agy_gateway::Secret,
    startup: AgyStaticRoute,
    route_runtime: Option<Arc<crate::agy_providers::AgyRouteRuntime>>,
}

impl GatewayProxy {
    pub(super) fn new(
        creds: crate::agy_gateway::GatewayCredentials,
        config_digest: String,
    ) -> Self {
        Self::build(creds, config_digest, None)
    }

    pub(super) fn with_runtime(
        creds: crate::agy_gateway::GatewayCredentials,
        config_digest: String,
        route_runtime: Arc<crate::agy_providers::AgyRouteRuntime>,
    ) -> Self {
        Self::build(creds, config_digest, Some(route_runtime))
    }

    fn build(
        creds: crate::agy_gateway::GatewayCredentials,
        config_digest: String,
        route_runtime: Option<Arc<crate::agy_providers::AgyRouteRuntime>>,
    ) -> Self {
        let upstream_route = UpstreamRoute {
            base_url: creds.base_url.clone(),
            api_key: Zeroizing::new(creds.api_key.expose().to_string()),
            unusable: None,
        };
        Self {
            placeholder_refresh: creds.placeholder_refresh,
            placeholder_access: creds.placeholder_access,
            startup: AgyStaticRoute {
                generation: creds.generation,
                config_digest,
                base_url: creds.base_url,
                api_key: creds.api_key,
                upstream_route,
            },
            route_runtime,
        }
    }

    pub(super) fn route_runtime(&self) -> Option<&Arc<crate::agy_providers::AgyRouteRuntime>> {
        self.route_runtime.as_ref()
    }

    pub(super) fn configured_route(&self) -> Option<ConfiguredRoute> {
        match self.resolve_gateway_route() {
            EffectiveGatewayRoute::Ready {
                base_url, api_key, ..
            } => Some(ConfiguredRoute { base_url, api_key }),
            EffectiveGatewayRoute::Unusable(_) => None,
        }
    }

    pub(super) fn readiness(&self) -> crate::agy_gateway::Readiness {
        if let Some(runtime) = &self.route_runtime
            && let crate::agy_providers::AgyResolvedRoute::Active(active) = runtime.snapshot()
        {
            return crate::agy_gateway::Readiness {
                version: crate::agy_gateway::LISTENER_VERSION_V2,
                mode: crate::agy_gateway::AgyMode::Gateway,
                generation: active.generation,
                config_digest: Some(active.config_digest.clone()),
            };
        }
        crate::agy_gateway::Readiness {
            version: crate::agy_gateway::LISTENER_VERSION_V2,
            mode: crate::agy_gateway::AgyMode::Gateway,
            generation: self.startup.generation,
            config_digest: Some(self.startup.config_digest.clone()),
        }
    }

    fn resolve_gateway_route(&self) -> EffectiveGatewayRoute {
        if let Some(runtime) = &self.route_runtime {
            match runtime.snapshot() {
                crate::agy_providers::AgyResolvedRoute::Active(active) => {
                    let upstream_route = UpstreamRoute {
                        base_url: active.base_url.clone(),
                        api_key: active.api_key.clone(),
                        unusable: None,
                    };
                    return EffectiveGatewayRoute::Ready {
                        base_url: active.base_url.clone(),
                        api_key: active.api_key.clone(),
                        egress: active.egress.clone(),
                        upstream_route,
                    };
                }
                crate::agy_providers::AgyResolvedRoute::Broken(_) => {
                    return EffectiveGatewayRoute::Unusable("agy_provider_store_broken");
                }
                crate::agy_providers::AgyResolvedRoute::Fallback => {}
            }
        }
        EffectiveGatewayRoute::Ready {
            base_url: self.startup.base_url.clone(),
            api_key: Zeroizing::new(self.startup.api_key.expose().to_string()),
            egress: crate::upstream_proxy::EgressChoice::Inherit,
            upstream_route: self.startup.upstream_route.clone(),
        }
    }

    fn active_secrets(&self) -> Vec<Zeroizing<String>> {
        let mut secrets = vec![Zeroizing::new(self.startup.api_key.expose().to_string())];
        if let Some(runtime) = &self.route_runtime
            && let crate::agy_providers::AgyResolvedRoute::Active(active) = runtime.snapshot()
        {
            secrets.push(active.api_key.clone());
        }
        secrets
    }

    #[cfg(test)]
    pub(super) fn generation(&self) -> u64 {
        self.readiness().generation
    }

    #[cfg(test)]
    pub(super) fn config_digest(&self) -> String {
        self.readiness().config_digest.unwrap_or_default()
    }

    #[cfg(test)]
    pub(super) fn startup_base_url(&self) -> &str {
        &self.startup.base_url
    }

    #[cfg(test)]
    pub(super) fn startup_api_key(&self) -> &crate::agy_gateway::Secret {
        &self.startup.api_key
    }
}

/// RAII lease ensuring an owning runtime unpublishes its own `owner_id` on
/// accept error, clean shutdown, or generation exit.
pub(super) struct EndpointLease {
    dir: std::path::PathBuf,
    owner_id: String,
    released: bool,
}

impl EndpointLease {
    pub(super) fn new(dir: std::path::PathBuf, owner_id: String) -> Self {
        Self {
            dir,
            owner_id,
            released: false,
        }
    }

    pub(super) fn owner_id(&self) -> &str {
        &self.owner_id
    }

    pub(super) fn release(&mut self) {
        if !self.released {
            self.released = true;
            crate::agy_gateway::unpublish_endpoint_if_owned(&self.dir, &self.owner_id);
        }
    }
}

impl Drop for EndpointLease {
    fn drop(&mut self) {
        self.release();
    }
}

#[cfg(test)]
type PublishHook = Box<dyn FnOnce() + Send>;

#[cfg(test)]
static BEFORE_PUBLISH: std::sync::LazyLock<Mutex<HashMap<std::path::PathBuf, PublishHook>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

#[cfg(test)]
pub(super) fn set_before_publish(dir: &std::path::Path, hook: Option<PublishHook>) {
    let mut map = lock(&BEFORE_PUBLISH);
    match hook {
        Some(hook) => {
            map.insert(dir.to_path_buf(), hook);
        }
        None => {
            map.remove(dir);
        }
    }
}

/// Publishes the Agy endpoint via [`crate::agy_gateway::publish_endpoint_owned`].
/// When `agy_required` is true (standalone Antigravity-only mode with no
/// usable independent Claude/Codex route), `Superseded` and `Failed` fail
/// startup instead of running with zero usable listeners (B5).
pub(super) fn publish_or_degrade(
    dir: &std::path::Path,
    address: SocketAddr,
    main_listen: &str,
    desired: &crate::agy_gateway::DesiredEndpoint,
    guard: Option<&generation::DesktopGuard>,
    agy_required: bool,
) -> Result<Option<EndpointLease>> {
    #[cfg(test)]
    if let Some(hook) = lock(&BEFORE_PUBLISH).remove(dir) {
        hook();
    }
    match crate::agy_gateway::publish_endpoint_owned(dir, address, main_listen, desired, guard) {
        crate::agy_gateway::PublishOutcome::Published { owner_id } => {
            Ok(Some(EndpointLease::new(dir.to_path_buf(), owner_id)))
        }
        crate::agy_gateway::PublishOutcome::Superseded => {
            if agy_required {
                bail!("standalone Antigravity listener superseded during startup");
            }
            eprintln!("agy listener superseded during startup");
            Ok(None)
        }
        crate::agy_gateway::PublishOutcome::Failed => {
            if agy_required {
                bail!("standalone Antigravity listener endpoint publication failed");
            }
            Ok(None)
        }
    }
}

/// Tests: directories whose agy bind fails.
#[cfg(test)]
pub(crate) static TEST_BIND_FAILS: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

/// Publishes the agy listener's `address` in `dir`, or, when there is none
/// (the bind failed) or the write fails, removes the address published
/// before: the launcher must never read a dead one. `write` and `remove`
/// are the caller's state writes (the single service guards them by its
/// generation). Whether it was published.
#[cfg(test)]
pub(super) fn publish_endpoint(
    dir: &std::path::Path,
    address: Option<SocketAddr>,
    main_listen: &str,
    write: impl FnOnce(&std::path::Path, &[u8]) -> Result<()>,
    remove: impl FnOnce(&std::path::Path) -> Result<()>,
) -> bool {
    let path = dir.join(creds::ENDPOINT_FILE);
    if let Some(address) = address {
        match creds::endpoint_bytes(address, main_listen).and_then(|bytes| write(&path, &bytes)) {
            Ok(()) => {
                eprintln!("agy listener on http://{address}");
                return true;
            }
            Err(error) => eprintln!("agy listener unavailable: {error:#}"),
        }
    }
    if let Err(error) = remove(&path) {
        eprintln!("the stale agy listener address could not be removed: {error:#}");
    }
    false
}

/// Tests: default environment directories treated as AITP's (`Cli::Multi`
/// is process-wide and unit tests run without it).
#[cfg(test)]
pub(crate) static TEST_MULTI_ROOTS: Mutex<Vec<std::path::PathBuf>> = Mutex::new(Vec::new());

/// Binds the agy listener on loopback: the port published last time when it
/// is free and not reserved, else a free one outside `reserved` (every
/// environment's main port and the Desktop port).
pub(super) async fn bind_listener(dir: &std::path::Path, reserved: &[u16]) -> Result<TcpListener> {
    #[cfg(test)]
    if lock(&TEST_BIND_FAILS).iter().any(|failing| failing == dir) {
        bail!("injected agy bind failure");
    }
    let preferred = creds::read_endpoint(dir)
        .map(|endpoint| endpoint.listen)
        .filter(|address| {
            address.ip().is_loopback() && address.port() != 0 && !reserved.contains(&address.port())
        });
    if let Some(address) = preferred
        && let Ok(listener) = TcpListener::bind(address).await
    {
        return Ok(listener);
    }
    for _ in 0..16 {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .context("failed to bind the agy listener")?;
        if !reserved.contains(&listener.local_addr()?.port()) {
            return Ok(listener);
        }
    }
    bail!("no free port for the agy listener outside the reserved proxy ports")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AgyRoute {
    OAuth,
    Telemetry,
    Tunnel,
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GatewayIntercept {
    OAuth,
    UserInfo,
    CloudCode,
}

impl GatewayIntercept {
    fn host(self) -> &'static str {
        match self {
            Self::OAuth => OAUTH_HOST,
            Self::UserInfo => USERINFO_HOST,
            Self::CloudCode => CLOUDCODE_HOST,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GatewayRoute {
    Intercept(GatewayIntercept),
    Tunnel,
    Deny,
}

fn is_google_service_host(host: &str) -> bool {
    host == "googleapis.com"
        || host.ends_with(".googleapis.com")
        || host == "googleusercontent.com"
        || host.ends_with(".googleusercontent.com")
}

/// Gateway Mode CONNECT routing table for canonical `host`:`port`.
pub(super) fn agy_route_gateway(host: &str, port: u16) -> GatewayRoute {
    if host.is_empty() || host == CERTIFICATE_CONTROL_HOST.get() || is_local_target(host) {
        return GatewayRoute::Deny;
    }
    if GATEWAY_DENY_EXACT_HOSTS.contains(&host) {
        return GatewayRoute::Deny;
    }
    match host {
        CLOUDCODE_HOST => {
            if port == 443 {
                GatewayRoute::Intercept(GatewayIntercept::CloudCode)
            } else {
                GatewayRoute::Deny
            }
        }
        OAUTH_HOST => {
            if port == 443 {
                GatewayRoute::Intercept(GatewayIntercept::OAuth)
            } else {
                GatewayRoute::Deny
            }
        }
        USERINFO_HOST => {
            if port == 443 {
                GatewayRoute::Intercept(GatewayIntercept::UserInfo)
            } else {
                GatewayRoute::Deny
            }
        }
        _ if is_google_service_host(host) => GatewayRoute::Deny,
        _ => GatewayRoute::Tunnel,
    }
}

/// The agy entry's table for a CONNECT to canonical `host`:`port`.
pub(super) fn agy_route(host: &str, port: u16) -> AgyRoute {
    if host.is_empty() || host == CERTIFICATE_CONTROL_HOST.get() {
        return AgyRoute::Deny;
    }
    if TELEMETRY_HOSTS.contains(&host) {
        return AgyRoute::Telemetry;
    }
    if host == OAUTH_HOST {
        return if port == 443 {
            AgyRoute::OAuth
        } else {
            AgyRoute::Deny
        };
    }
    // agy reaches this machine directly (NO_PROXY): a tunnel to it would
    // only reach this program's own ports.
    if is_local_target(host) {
        return AgyRoute::Deny;
    }
    AgyRoute::Tunnel
}

/// Whether canonical `host` names this machine literally: `localhost`, a
/// `.localhost` name, a loopback or unspecified address (IPv4-mapped too),
/// or an IP literal in a form this program does not read plainly (agy never
/// sends one).
fn is_local_target(host: &str) -> bool {
    let local_v4 = |address: std::net::Ipv4Addr| address.is_loopback() || address.octets()[0] == 0;
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    if host.contains(':') {
        return match host.parse::<std::net::Ipv6Addr>() {
            Ok(address) => {
                address.is_loopback()
                    || address.is_unspecified()
                    || address.to_ipv4_mapped().is_some_and(local_v4)
                    || address.to_ipv4().is_some_and(local_v4)
            }
            Err(_) => true,
        };
    }
    let numeric = host.split('.').all(|label| {
        let hex = label
            .get(..2)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"))
            && label[2..].bytes().all(|byte| byte.is_ascii_hexdigit());
        !label.is_empty() && (label.bytes().all(|byte| byte.is_ascii_digit()) || hex)
    });
    if numeric {
        return host.parse::<std::net::Ipv4Addr>().map_or(true, local_v4);
    }
    false
}

// ------------------------------------------------------------------ wire

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
enum HeadError {
    /// Closed or timed out before a byte arrived.
    Idle,
    Malformed(&'static str),
    Timeout,
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// One CRLF-terminated line within `budget` bytes.
async fn read_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    budget: &mut usize,
) -> std::result::Result<Vec<u8>, HeadError> {
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(*budget as u64)
        .read_until(b'\n', &mut line)
        .await
        .map_err(|_| HeadError::Malformed("read"))?;
    *budget -= read;
    if !line.ends_with(b"\r\n") {
        return Err(HeadError::Malformed(if *budget == 0 {
            "head_too_large"
        } else {
            "line_ending"
        }));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

/// A strict HTTP/1.1 request head (no obsolete folding, no bare LF, token
/// header names, bounded size and count).
async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> std::result::Result<Head, HeadError> {
    read_head_with_limit(reader, wait, MAX_HEAD_BYTES).await
}

async fn read_head_with_limit<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wait: Duration,
    max_head_bytes: usize,
) -> std::result::Result<Head, HeadError> {
    let deadline = tokio::time::Instant::now() + wait;
    match timeout_at(deadline, reader.fill_buf()).await {
        Ok(Ok(bytes)) if !bytes.is_empty() => {}
        _ => return Err(HeadError::Idle),
    }
    let parse = async {
        let mut budget = max_head_bytes;
        let line = read_line(reader, &mut budget).await?;
        let line = std::str::from_utf8(&line).map_err(|_| HeadError::Malformed("request_line"))?;
        let mut parts = line.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(HeadError::Malformed("request_line"));
        };
        if method.is_empty()
            || !method.bytes().all(|byte| byte.is_ascii_uppercase())
            || target.is_empty()
            || !target.bytes().all(|byte| byte.is_ascii_graphic())
            || version != "HTTP/1.1"
        {
            return Err(HeadError::Malformed("request_line"));
        }
        let mut headers = Vec::new();
        loop {
            let line = read_line(reader, &mut budget).await?;
            if line.is_empty() {
                break;
            }
            if headers.len() == MAX_HEADERS {
                return Err(HeadError::Malformed("too_many_headers"));
            }
            let Some(colon) = line.iter().position(|byte| *byte == b':') else {
                return Err(HeadError::Malformed("header_line"));
            };
            let (name, value) = (&line[..colon], &line[colon + 1..]);
            if name.is_empty() || !name.iter().copied().all(is_token_char) {
                return Err(HeadError::Malformed("header_name"));
            }
            if value
                .iter()
                .any(|byte| (byte.is_ascii_control() && *byte != b'\t') || !byte.is_ascii())
            {
                return Err(HeadError::Malformed("header_value"));
            }
            let value =
                std::str::from_utf8(value).map_err(|_| HeadError::Malformed("header_value"))?;
            headers.push((
                String::from_utf8_lossy(name).into_owned(),
                value.trim_matches([' ', '\t']).to_string(),
            ));
        }
        Ok(Head {
            method: method.to_string(),
            target: target.to_string(),
            headers,
        })
    };
    timeout_at(deadline, parse)
        .await
        .unwrap_or(Err(HeadError::Timeout))
}

fn header_values<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(header, _)| header.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// The body: `Content-Length` only (no `Transfer-Encoding` at all, one
/// length of digits, at most `MAX_FORM_BYTES`).
async fn read_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    headers: &[(String, String)],
) -> std::result::Result<Vec<u8>, HeadError> {
    if !header_values(headers, "transfer-encoding").is_empty() {
        return Err(HeadError::Malformed("transfer_encoding"));
    }
    let lengths = header_values(headers, "content-length");
    let length = match lengths.as_slice() {
        [] => return Ok(Vec::new()),
        [value]
            if !value.is_empty()
                && value.len() <= 6
                && value.bytes().all(|b| b.is_ascii_digit()) =>
        {
            value
                .parse::<usize>()
                .map_err(|_| HeadError::Malformed("content_length"))?
        }
        [_] => return Err(HeadError::Malformed("content_length")),
        _ => return Err(HeadError::Malformed("duplicate_content_length")),
    };
    if length > MAX_FORM_BYTES {
        return Err(HeadError::Malformed("body_too_large"));
    }
    let mut body = vec![0; length];
    match timeout(AGY_BODY_TIMEOUT, reader.read_exact(&mut body)).await {
        Ok(Ok(_)) => Ok(body),
        Ok(Err(_)) => Err(HeadError::Malformed("body_truncated")),
        Err(_) => Err(HeadError::Timeout),
    }
}

/// What the agy entry answers: an empty body or JSON it built itself.
pub(crate) struct Reply {
    status: u16,
    body: Zeroizing<Vec<u8>>,
    retry_after: Option<u64>,
    reason: &'static str,
}

impl Reply {
    fn empty(status: u16, reason: &'static str) -> Self {
        Self {
            status,
            body: Zeroizing::new(Vec::new()),
            retry_after: None,
            reason,
        }
    }
}

async fn write_reply<W: AsyncWrite + Unpin>(
    writer: &mut W,
    reply: &Reply,
    close: bool,
) -> std::io::Result<()> {
    let phrase = StatusCode::from_u16(reply.status)
        .ok()
        .and_then(|status| status.canonical_reason())
        .unwrap_or("");
    let mut head = format!(
        "HTTP/1.1 {} {phrase}\r\nCache-Control: no-store\r\nPragma: no-cache\r\nContent-Length: {}\r\n",
        reply.status,
        reply.body.len()
    );
    if !reply.body.is_empty() {
        head.push_str("Content-Type: application/json; charset=utf-8\r\n");
    }
    if let Some(seconds) = reply.retry_after {
        head.push_str(&format!("Retry-After: {seconds}\r\n"));
    }
    head.push_str(if close {
        "Connection: close\r\n\r\n"
    } else {
        "Connection: keep-alive\r\n\r\n"
    });
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&reply.body).await?;
    writer.flush().await?;
    if close {
        let _ = writer.shutdown().await;
    }
    Ok(())
}

async fn refuse(stream: &mut TcpStream, reason: &'static str) -> Result<()> {
    log_event(format!("refused reason={reason}"));
    let _ = stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    Ok(())
}

/// One connection on the agy listener.
pub(super) async fn serve_connection(state: Arc<State>, stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream);
    // Before the protocol is established a bad request only closes.
    let head = match until_retired(&state, read_head(&mut reader, HEADER_READ_TIMEOUT)).await {
        Some(Ok(head)) => head,
        _ => return Ok(()),
    };
    if state.is_retired() {
        return Ok(());
    }
    if head.method != "CONNECT" {
        // Plain HTTP never reaches the OAuth host or anything else here.
        let mut stream = reader.into_inner();
        return refuse(&mut stream, "plain_http").await;
    }
    if !header_values(&head.headers, "content-length").is_empty()
        || !header_values(&head.headers, "transfer-encoding").is_empty()
        || !reader.buffer().is_empty()
    {
        return Ok(());
    }
    let Ok((host, port)) = split_host_port(&head.target) else {
        return Ok(());
    };
    let host = canonical_host(&host);
    let mut stream = reader.into_inner();
    if let Some(AgyRuntime::Gateway(gw)) = state.agy.as_deref() {
        let gw = Arc::clone(gw);
        return match agy_route_gateway(&host, port) {
            GatewayRoute::Deny => refuse(&mut stream, "denied_host").await,
            GatewayRoute::Tunnel => tunnel(&state, stream, &host, port).await,
            GatewayRoute::Intercept(intercept) => {
                let hosts = header_values(&head.headers, "host");
                let same = matches!(hosts.as_slice(), [value] if split_host_port(value)
                    .is_ok_and(|(named, named_port)| canonical_host(&named) == host && named_port == port));
                if !same
                    || !head
                        .target
                        .eq_ignore_ascii_case(&format!("{}:443", intercept.host()))
                {
                    log_event("gateway reason=connect_host_mismatch".to_string());
                    return Ok(());
                }
                serve_gateway_host(state, gw, intercept, stream).await
            }
        };
    }
    match agy_route(&host, port) {
        AgyRoute::Telemetry => refuse(&mut stream, "telemetry").await,
        AgyRoute::Deny => refuse(&mut stream, "denied_host").await,
        AgyRoute::Tunnel => tunnel(&state, stream, &host, port).await,
        AgyRoute::OAuth => {
            // The CONNECT's own Host names the same authority, once.
            let hosts = header_values(&head.headers, "host");
            let same = matches!(hosts.as_slice(), [value] if split_host_port(value)
                .is_ok_and(|(named, named_port)| canonical_host(&named) == host && named_port == port));
            if !same || !strict_authority(&head.target) {
                log_event("oauth reason=connect_host_mismatch".to_string());
                return Ok(());
            }
            serve_oauth(state, stream).await
        }
    }
}

/// The OAuth CONNECT target spelled exactly as agy does:
/// `oauth2.googleapis.com:443` (any letter case).
fn strict_authority(target: &str) -> bool {
    target.eq_ignore_ascii_case(&format!("{OAUTH_HOST}:443"))
}

/// A blind tunnel, routed like the program's other egress (never refused
/// for the main entry's managed hosts: nothing is added to it here).
async fn tunnel(state: &State, mut client: TcpStream, host: &str, port: u16) -> Result<()> {
    let upstream = state.http.upstream().snapshot();
    let Some(connected) = until_retired(state, upstream.connect(true, host, port)).await else {
        return Ok(());
    };
    let Ok(mut upstream) = connected else {
        log_event("tunnel status=502 reason=connect_failed".to_string());
        let _ = client
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            )
            .await;
        return Ok(());
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return Ok(());
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

/// The decrypted OAuth host: SNI and `Host` must both name it.
async fn serve_oauth(state: Arc<State>, mut stream: TcpStream) -> Result<()> {
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return Ok(());
    }
    let acceptor = TlsAcceptor::from(state.tls_config_for_host(OAUTH_HOST)?);
    let Some(accepted) = until_retired(
        &state,
        timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)),
    )
    .await
    else {
        return Ok(());
    };
    let Ok(Ok(tls)) = accepted else {
        log_event("oauth reason=tls_handshake_failed".to_string());
        return Ok(());
    };
    let sni = tls
        .get_ref()
        .1
        .server_name()
        .is_some_and(|name| canonical_host(name) == OAUTH_HOST);
    if !sni {
        log_event("oauth reason=sni_mismatch".to_string());
        return Ok(());
    }
    let mut reader = BufReader::new(tls);
    loop {
        let head = match until_retired(&state, read_head(&mut reader, HEADER_READ_TIMEOUT)).await {
            None | Some(Err(HeadError::Idle)) => return Ok(()),
            Some(Err(HeadError::Malformed(reason))) => {
                let reply = Reply::empty(502, reason);
                log_event(format!("token status=502 reason={reason}"));
                let _ = write_reply(reader.get_mut(), &reply, true).await;
                return Ok(());
            }
            Some(Err(HeadError::Timeout)) => {
                let _ = write_reply(reader.get_mut(), &Reply::empty(502, "timeout"), true).await;
                return Ok(());
            }
            Some(Ok(head)) => head,
        };
        if state.is_retired() {
            return Ok(());
        }
        let hosts = header_values(&head.headers, "host");
        let host_ok = matches!(hosts.as_slice(), [host] if {
            let host = host.to_ascii_lowercase();
            host == OAUTH_HOST || host == format!("{OAUTH_HOST}:443")
        });
        if !host_ok {
            log_event("token status=502 reason=host_mismatch".to_string());
            let _ = write_reply(reader.get_mut(), &Reply::empty(502, "host_mismatch"), true).await;
            return Ok(());
        }
        let body = match read_body(&mut reader, &head.headers).await {
            Ok(body) => Zeroizing::new(body),
            Err(error) => {
                let reason = match error {
                    HeadError::Malformed(reason) => reason,
                    _ => "body_timeout",
                };
                log_event(format!("token status=502 reason={reason}"));
                let _ = write_reply(reader.get_mut(), &Reply::empty(502, reason), true).await;
                return Ok(());
            }
        };
        let request = TokenRequest {
            method: head.method,
            target: head.target,
            headers: head.headers,
            body,
        };
        let reply = match state.agy.as_deref() {
            Some(AgyRuntime::Broker { broker, .. }) => {
                if request.method == "GET"
                    && request.target == crate::agy_gateway::agy_readiness_path()
                    && has_state_token(&request.headers, &state.ca_key_pem)
                    && request.body.is_empty()
                {
                    readiness_reply(state.agy.as_deref().expect("checked").readiness())
                } else {
                    broker.handle(&request).await
                }
            }
            _ => Reply::empty(502, "not_enabled"),
        };
        let close = reply.status != 200
            || header_values(&request.headers, "connection")
                .iter()
                .any(|value| value.eq_ignore_ascii_case("close"));
        if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
            return Ok(());
        }
    }
}

// ------------------------------------------------------------------ the request

pub(crate) struct TokenRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Zeroizing<Vec<u8>>,
}

#[derive(Clone)]
struct RefreshForm {
    refresh_token: Zeroizing<String>,
    client_id: String,
    client_secret: Zeroizing<String>,
    scope: Option<String>,
}

struct CodeForm {
    code: Zeroizing<String>,
    code_verifier: Option<Zeroizing<String>>,
    redirect_uri: String,
    client_id: String,
    client_secret: Zeroizing<String>,
    scope: Option<String>,
}

enum Grant {
    Refresh(RefreshForm),
    Code(CodeForm),
}

/// One form component: `+` is a space, `%XX` a byte; every other byte must
/// be visible ASCII and not one of `% & = +`; the result must be UTF-8.
fn decode_component(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => decoded.push(b' '),
            b'%' => {
                let hex = bytes.get(index + 1..index + 3)?;
                let hex = std::str::from_utf8(hex).ok()?;
                if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                    return None;
                }
                decoded.push(u8::from_str_radix(hex, 16).ok()?);
                index += 2;
            }
            b'&' | b'=' => return None,
            byte if byte.is_ascii_graphic() => decoded.push(byte),
            _ => return None,
        }
        index += 1;
    }
    String::from_utf8(decoded).ok()
}

/// The strictly parsed form: every pair `name=value`, no empty pair,
/// names compared after decoding, no duplicate.
fn parse_form(body: &[u8]) -> std::result::Result<Vec<(String, Zeroizing<String>)>, &'static str> {
    let body = std::str::from_utf8(body).map_err(|_| "form_encoding")?;
    if body.is_empty() {
        return Err("form_empty");
    }
    let mut fields: Vec<(String, Zeroizing<String>)> = Vec::new();
    for pair in body.split('&') {
        let Some((name, value)) = pair.split_once('=') else {
            return Err("form_pair");
        };
        let name = decode_component(name).ok_or("form_encoding")?;
        let value = Zeroizing::new(decode_component(value).ok_or("form_encoding")?);
        if name.is_empty() {
            return Err("form_pair");
        }
        if fields.iter().any(|(existing, _)| *existing == name) {
            return Err("duplicate_field");
        }
        fields.push((name, value));
    }
    Ok(fields)
}

/// `application/x-www-form-urlencoded`, optionally with a UTF-8 charset
/// and nothing else.
fn form_content_type(value: &str) -> bool {
    let mut parts = value.split(';');
    let media = parts.next().unwrap_or_default().trim();
    if !media.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
        return false;
    }
    let params = parts.collect::<Vec<_>>();
    match params.as_slice() {
        [] => true,
        [param] => {
            let Some((name, charset)) = param.trim().split_once('=') else {
                return false;
            };
            let charset = charset.trim();
            let charset = charset
                .strip_prefix('"')
                .and_then(|quoted| quoted.strip_suffix('"'))
                .unwrap_or(charset);
            name.trim().eq_ignore_ascii_case("charset") && charset.eq_ignore_ascii_case("utf-8")
        }
        _ => false,
    }
}

/// The closed handler's admission: `POST /token` with a strict form of one
/// of the two grants agy uses, and nothing else.
fn validate(request: &TokenRequest) -> std::result::Result<Grant, &'static str> {
    if request.method != "POST" {
        return Err("method");
    }
    if request.target != "/token" {
        return Err("path");
    }
    for refused in ["content-encoding", "expect", "transfer-encoding"] {
        if !header_values(&request.headers, refused).is_empty() {
            return Err("header_refused");
        }
    }
    match header_values(&request.headers, "content-type").as_slice() {
        [value] if form_content_type(value) => {}
        _ => return Err("content_type"),
    }
    let fields = parse_form(&request.body)?;
    let get = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
    };
    let allowed: &[&str] = match get("grant_type").as_deref().map(String::as_str) {
        Some("refresh_token") => &[
            "grant_type",
            "refresh_token",
            "client_id",
            "client_secret",
            "scope",
        ],
        Some("authorization_code") => &[
            "grant_type",
            "code",
            "code_verifier",
            "redirect_uri",
            "client_id",
            "client_secret",
            "scope",
        ],
        _ => return Err("grant_type"),
    };
    if fields
        .iter()
        .any(|(name, _)| !allowed.contains(&name.as_str()))
    {
        return Err("unknown_field");
    }
    let required = |name: &str| {
        get(name)
            .filter(|value| !value.is_empty())
            .ok_or("missing_field")
    };
    let client_id = required("client_id")?.to_string();
    let client_secret = required("client_secret")?;
    let scope = get("scope").map(|value| value.to_string());
    if allowed.contains(&"code") {
        let code_verifier = get("code_verifier");
        if code_verifier.as_ref().is_some_and(|value| value.is_empty()) {
            return Err("missing_field");
        }
        Ok(Grant::Code(CodeForm {
            code: required("code")?,
            code_verifier,
            redirect_uri: required("redirect_uri")?.to_string(),
            client_id,
            client_secret,
            scope,
        }))
    } else {
        Ok(Grant::Refresh(RefreshForm {
            refresh_token: required("refresh_token")?,
            client_id,
            client_secret,
            scope,
        }))
    }
}

/// Space-separated, deduplicated, sorted; a missing scope stays `None` and
/// an empty one `Some("")`.
fn normalize_scope(scope: Option<&str>) -> Option<String> {
    scope.map(|scope| {
        let mut parts = scope
            .split(' ')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>();
        parts.sort_unstable();
        parts.dedup();
        parts.join(" ")
    })
}

// ------------------------------------------------------------------ Google's answer

/// A JSON object whose keys are unique (after unescaping).
struct StrictObject(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for StrictObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct ObjectVisitor;
        impl<'de> Visitor<'de> for ObjectVisitor {
            type Value = StrictObject;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<StrictObject, A::Error> {
                let mut fields: Vec<(String, Value)> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.iter().any(|(existing, _)| *existing == key) {
                        return Err(de::Error::custom("duplicate key"));
                    }
                    let value = map.next_value::<Value>()?;
                    fields.push((key, value));
                }
                Ok(StrictObject(fields))
            }
        }
        deserializer.deserialize_map(ObjectVisitor)
    }
}

/// The fields of a token response this program uses (everything else is
/// dropped).
struct TokenJson {
    access_token: Zeroizing<String>,
    expires_in: Option<u64>,
    token_type: Option<String>,
    scope: Option<String>,
    id_token: Option<Zeroizing<String>>,
    refresh_token: Option<Zeroizing<String>>,
}

fn parse_token(body: &[u8]) -> std::result::Result<TokenJson, &'static str> {
    let object = serde_json::from_slice::<StrictObject>(body).map_err(|_| "malformed_json")?;
    let mut token = TokenJson {
        access_token: Zeroizing::new(String::new()),
        expires_in: None,
        token_type: None,
        scope: None,
        id_token: None,
        refresh_token: None,
    };
    let text = |value: &Value| value.as_str().map(str::to_string).ok_or("malformed_field");
    for (key, value) in &object.0 {
        match key.as_str() {
            "access_token" => token.access_token = Zeroizing::new(text(value)?),
            "expires_in" => token.expires_in = Some(value.as_u64().ok_or("malformed_field")?),
            "token_type" => token.token_type = Some(text(value)?),
            "scope" => token.scope = Some(text(value)?),
            "id_token" => token.id_token = Some(Zeroizing::new(text(value)?)),
            "refresh_token" => token.refresh_token = Some(Zeroizing::new(text(value)?)),
            _ => {}
        }
    }
    if token.access_token.is_empty() {
        return Err("no_access_token");
    }
    Ok(token)
}

/// Whether Google's error body says exactly `invalid_grant`.
fn is_invalid_grant(body: &[u8]) -> bool {
    serde_json::from_slice::<StrictObject>(body).is_ok_and(|object| {
        object
            .0
            .iter()
            .any(|(key, value)| key == "error" && value.as_str() == Some("invalid_grant"))
    })
}

/// The spellings of `secret` a response could carry it in.
fn secret_forms(secret: &str) -> Vec<String> {
    let mut forms = vec![secret.to_string()];
    forms.push(url::form_urlencoded::byte_serialize(secret.as_bytes()).collect());
    let mut upper = String::new();
    let mut lower = String::new();
    for byte in secret.bytes() {
        if byte.is_ascii_alphanumeric() {
            upper.push(byte as char);
            lower.push(byte as char);
        } else {
            upper.push_str(&format!("%{byte:02X}"));
            lower.push_str(&format!("%{byte:02x}"));
        }
    }
    forms.push(upper);
    forms.push(lower);
    if let Ok(json) = serde_json::to_string(secret) {
        let json = json[1..json.len() - 1].to_string();
        forms.push(json.replace('/', "\\/"));
        forms.push(json);
    }
    forms.sort();
    forms.dedup();
    forms
}

/// Whether `bytes` holds any of `secrets` in any spelling.
fn leaks(bytes: &[u8], secrets: &[&str]) -> bool {
    secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .flat_map(|secret| secret_forms(secret))
        .any(|form| {
            bytes
                .windows(form.len())
                .any(|window| window == form.as_bytes())
        })
}

/// `value` and its percent-decodings (up to three layers; any mix of
/// encoded and plain bytes, either hex case), `+` also read as a space.
fn decodings(value: &str) -> Vec<Vec<u8>> {
    fn percent_decode(bytes: &[u8]) -> Vec<u8> {
        let hex = |byte: u8| (byte as char).to_digit(16).map(|digit| digit as u8);
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'%'
                && let (Some(high), Some(low)) = (
                    bytes.get(index + 1).copied().and_then(hex),
                    bytes.get(index + 2).copied().and_then(hex),
                )
            {
                out.push(high << 4 | low);
                index += 3;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }
        out
    }
    let mut layers = vec![value.as_bytes().to_vec()];
    for _ in 0..3 {
        let next = percent_decode(layers.last().expect("one layer"));
        if next == *layers.last().expect("one layer") {
            break;
        }
        layers.push(next);
    }
    let spaced = layers
        .iter()
        .filter(|layer| layer.contains(&b'+'))
        .map(|layer| {
            let plain = layer
                .iter()
                .map(|byte| if *byte == b'+' { b' ' } else { *byte })
                .collect::<Vec<_>>();
            percent_decode(&plain)
        })
        .collect::<Vec<_>>();
    layers.extend(spaced);
    layers
}

/// Whether the text `value` carries any of `secrets`, plainly or
/// percent-encoded in any way.
fn text_leaks(value: &str, secrets: &[&str]) -> bool {
    let layers = decodings(value);
    secrets
        .iter()
        .filter(|secret| !secret.is_empty())
        .any(|secret| {
            layers.iter().any(|layer| {
                layer
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes())
            })
        })
}

/// Whether any key or string in `value` carries one of `secrets`.
fn json_leaks(value: &Value, secrets: &[&str]) -> bool {
    match value {
        Value::String(text) => text_leaks(text, secrets),
        Value::Array(items) => items.iter().any(|item| json_leaks(item, secrets)),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| text_leaks(key, secrets) || json_leaks(item, secrets)),
        _ => false,
    }
}

/// Whether a token answer's fields agy would get carry one of `secrets`.
fn token_leaks(token: &TokenJson, secrets: &[&str]) -> bool {
    [
        Some(token.access_token.as_str()),
        token.token_type.as_deref(),
        token.scope.as_deref(),
        token.id_token.as_ref().map(|id_token| id_token.as_str()),
    ]
    .into_iter()
    .flatten()
    .any(|text| text_leaks(text, secrets))
}

// ------------------------------------------------------------------ the broker

/// Where token requests go: Google through the program's egress policy (its
/// upstream proxy and self-loop guard); a fixed target only in tests.
pub(crate) enum Upstream {
    Clients(Arc<HttpClients>),
    #[cfg(test)]
    Fixed {
        url: String,
        client: reqwest::Client,
    },
}

struct UpstreamReply {
    status: u16,
    retry_after: Option<u64>,
    body: Zeroizing<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct FlightKey {
    generation: u64,
    slot: Slot,
    client_id: String,
    scope: Option<String>,
}

/// The last successful refresh.
struct Cached {
    key: FlightKey,
    access_token: Zeroizing<String>,
    token_type: Option<String>,
    scope: Option<String>,
    id_token: Option<Zeroizing<String>>,
    /// Monotonic: the refresh's start plus Google's lifetime.
    expires_at: Instant,
}

enum Outcome {
    Token(Arc<Cached>),
    InvalidGrant,
    Status {
        status: u16,
        retry_after: Option<u64>,
        reason: &'static str,
    },
}

impl Outcome {
    fn status(status: u16, reason: &'static str) -> Self {
        Self::Status {
            status,
            retry_after: None,
            reason,
        }
    }
}

enum Rotation {
    Stored,
    /// The credential is not the one refreshed any more.
    MovedOn,
    /// Kept in memory, written again later.
    Failed,
}

/// A refresh token Google rotated whose write did not succeed: written
/// again before the next refresh of its credential (which gets a 503 until
/// it is on disk).
struct Rotated {
    generation: u64,
    placeholder: String,
    /// The refresh token it replaces (the one sent to Google).
    replaces: Zeroizing<String>,
    refresh_token: Zeroizing<String>,
}

type Flights = HashMap<FlightKey, watch::Receiver<Option<Arc<Outcome>>>>;

pub(crate) struct Broker {
    store: Arc<CredentialStore>,
    upstream: Upstream,
    total: Duration,
    cache: Mutex<Option<Arc<Cached>>>,
    flights: Mutex<Flights>,
    /// One refresh at a time for the credential file.
    serial: tokio::sync::Mutex<()>,
    rotated: Mutex<HashMap<Slot, Rotated>>,
    /// Refresh tokens rotation replaced (Google may still honour them):
    /// scanned for like the stored ones; the last few only.
    retired: Mutex<std::collections::VecDeque<Zeroizing<String>>>,
    warned: Mutex<Option<Instant>>,
    /// The latest outcome for `aitp agy status` (only the newest is kept);
    /// one writer task, started with the first one, writes it.
    outcomes: watch::Sender<Option<creds::LastRefresh>>,
    outcome_writer: std::sync::atomic::AtomicBool,
    #[cfg(test)]
    upstream_calls: std::sync::atomic::AtomicUsize,
    /// Taken by the outcome writer before each write (tests hold it to
    /// hold the writer up).
    write_hold: Arc<Mutex<()>>,
    /// Tests: runs once just before the last check of a refresh.
    #[cfg(test)]
    before_publish: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// Which credential a placeholder names.
enum Named {
    Active,
    Refused,
    Pending(String),
}

fn named_by(file: &CredentialFile, placeholder: &str) -> Option<Named> {
    let active = file
        .active
        .as_ref()
        .is_some_and(|active| constant_time_eq(&active.placeholder, placeholder));
    let pending = file
        .open_pending(creds::now_unix())
        .filter(|pending| constant_time_eq(&pending.placeholder, placeholder));
    if active {
        return Some(if file.state == CredState::Active {
            Named::Active
        } else {
            Named::Refused
        });
    }
    pending.map(|pending| Named::Pending(pending.login_id.clone()))
}

/// The real refresh token of `slot` in `file`, when that slot still has
/// the placeholder `placeholder` at the same generation.
fn current_token<'a>(
    file: &'a CredentialFile,
    key: &FlightKey,
    placeholder: &str,
) -> Option<&'a str> {
    if file.generation != key.generation {
        return None;
    }
    match &key.slot {
        Slot::Active => file
            .active
            .as_ref()
            .filter(|active| {
                file.state == CredState::Active
                    && constant_time_eq(&active.placeholder, placeholder)
            })
            .map(|active| active.refresh_token.as_str()),
        Slot::Pending(login_id) => file
            .open_pending(creds::now_unix())
            .filter(|pending| {
                &pending.login_id == login_id && constant_time_eq(&pending.placeholder, placeholder)
            })
            .map(|pending| pending.refresh_token.as_str()),
    }
}

/// Every real refresh token `file` holds.
fn file_secrets(file: &CredentialFile) -> Vec<&str> {
    file.active
        .iter()
        .map(|active| active.refresh_token.as_str())
        .chain(
            file.pending
                .iter()
                .map(|pending| pending.refresh_token.as_str()),
        )
        .collect()
}

fn retry_after(seconds: Option<u64>) -> u64 {
    seconds.unwrap_or(RETRY_AFTER_DEFAULT).min(RETRY_AFTER_MAX)
}

/// An upstream answer that is neither a token nor `invalid_grant`. Never a
/// 4xx for agy: it keeps its token on a 5xx.
fn upstream_failure(reply: &UpstreamReply) -> Outcome {
    match reply.status {
        300..=399 => Outcome::status(502, "upstream_redirect"),
        429 => Outcome::Status {
            status: 503,
            retry_after: Some(retry_after(reply.retry_after)),
            reason: "upstream_rate_limited",
        },
        503 => Outcome::status(503, "upstream_503"),
        504 => Outcome::status(504, "upstream_504"),
        500..=599 => Outcome::status(502, "upstream_5xx"),
        401 | 403 => Outcome::status(502, "upstream_denied"),
        407 => Outcome::status(502, "upstream_proxy_auth"),
        400 => Outcome::status(502, "upstream_400"),
        _ => Outcome::status(502, "upstream_status"),
    }
}

/// What makes two outcomes "the same" for [`OUTCOME_INTERVAL`]: grant,
/// status, reason and credential generation.
type OutcomeKey = (String, u16, String, Option<u64>);

/// The outcome writer: writes the newest outcome, one at a time, until the
/// broker is gone. Skipped: an outcome of another credential generation
/// than the current one (re-read right before), and the same outcome again
/// within [`OUTCOME_INTERVAL`]. A failed write is only logged.
async fn write_outcomes(
    mut changes: watch::Receiver<Option<creds::LastRefresh>>,
    store: Arc<CredentialStore>,
    hold: Arc<Mutex<()>>,
) {
    let mut written: Option<(Instant, OutcomeKey)> = None;
    while changes.changed().await.is_ok() {
        let Some(outcome) = changes.borrow_and_update().clone() else {
            continue;
        };
        let key = (
            outcome.grant.clone(),
            outcome.status,
            outcome.reason.clone(),
            outcome.generation,
        );
        if written
            .as_ref()
            .is_some_and(|(at, last)| *last == key && at.elapsed() < OUTCOME_INTERVAL)
        {
            continue;
        }
        let store = Arc::clone(&store);
        let hold = Arc::clone(&hold);
        let result = generation::spawn_blocking_env(move || {
            let _held = lock(&hold);
            let current = store.load().ok().flatten().map(|file| file.generation);
            if outcome.generation.is_some() && outcome.generation != current {
                return Ok(false);
            }
            creds::write_last_refresh(store.dir(), &outcome).map(|()| true)
        })
        .await;
        match result {
            Ok(Ok(true)) => written = Some((Instant::now(), key)),
            Ok(Ok(false)) => {}
            _ => log_event("warning: storage reason=status_write_failed".to_string()),
        }
    }
}

impl Broker {
    pub(crate) fn new(store: CredentialStore, upstream: Upstream) -> Self {
        Self::with_total(store, upstream, REFRESH_TOTAL)
    }

    fn with_total(store: CredentialStore, upstream: Upstream, total: Duration) -> Self {
        Self {
            store: Arc::new(store),
            upstream,
            total,
            cache: Mutex::new(None),
            flights: Mutex::new(HashMap::new()),
            serial: tokio::sync::Mutex::new(()),
            rotated: Mutex::new(HashMap::new()),
            retired: Mutex::new(std::collections::VecDeque::new()),
            warned: Mutex::new(None),
            outcomes: watch::Sender::new(None),
            outcome_writer: std::sync::atomic::AtomicBool::new(false),
            write_hold: Arc::new(Mutex::new(())),
            #[cfg(test)]
            upstream_calls: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            before_publish: Mutex::new(None),
        }
    }

    pub(crate) async fn handle(self: &Arc<Self>, request: &TokenRequest) -> Reply {
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + self.total;
        let (grant, generation, reply) = match validate(request) {
            // Refused before the credential was read: no generation.
            Err(reason) => ("none", None, Reply::empty(502, reason)),
            Ok(grant) => {
                let generation = self.load().await.ok().flatten().map(|file| file.generation);
                match grant {
                    Grant::Refresh(form) => (
                        "refresh_token",
                        generation,
                        self.refresh(form, deadline).await,
                    ),
                    Grant::Code(form) => (
                        "authorization_code",
                        generation,
                        self.exchange(form, deadline).await,
                    ),
                }
            }
        };
        log_event(format!(
            "token grant={grant} status={} reason={} ms={}",
            reply.status,
            reply.reason,
            started.elapsed().as_millis()
        ));
        self.note_outcome(creds::LastRefresh::new(
            grant,
            reply.status,
            reply.reason,
            generation,
        ));
        reply
    }

    /// Hands the outcome to the writer and returns at once (the answer to
    /// agy never waits for the disk).
    fn note_outcome(&self, outcome: creds::LastRefresh) {
        use std::sync::atomic::Ordering;
        if !self.outcome_writer.swap(true, Ordering::SeqCst) {
            let changes = self.outcomes.subscribe();
            let store = Arc::clone(&self.store);
            let hold = Arc::clone(&self.write_hold);
            tokio::spawn(write_outcomes(changes, store, hold));
        }
        self.outcomes.send_replace(Some(outcome));
    }

    async fn load(&self) -> std::result::Result<Option<CredentialFile>, creds::LoadError> {
        let store = Arc::clone(&self.store);
        generation::spawn_blocking_env(move || store.load())
            .await
            .unwrap_or(Err(creds::LoadError::Unreadable))
    }

    async fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce(&CredentialStore) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = Arc::clone(&self.store);
        generation::spawn_blocking_env(move || work(&store))
            .await
            .map_err(|_| anyhow::anyhow!("the agy credential task failed"))?
    }

    fn not_ours(&self) -> Reply {
        let mut warned = lock(&self.warned);
        if warned.is_none_or(|last| last.elapsed() >= WARN_INTERVAL) {
            *warned = Some(Instant::now());
            log_event(
                "warning: a refresh token that is not this program's placeholder was refused; run the agy login again"
                    .to_string(),
            );
        }
        Reply::empty(502, "not_placeholder")
    }

    fn cached(&self, key: &FlightKey) -> Option<Arc<Cached>> {
        lock(&self.cache)
            .as_ref()
            .filter(|cached| {
                cached.key == *key
                    && cached
                        .expires_at
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        > MIN_REUSE.as_secs()
            })
            .cloned()
    }

    /// The access token answer for `cached`, with the lifetime it really
    /// has left, checked to carry none of `secrets`.
    fn token_reply(cached: &Cached, secrets: &[&str]) -> Reply {
        let remaining = cached
            .expires_at
            .saturating_duration_since(Instant::now())
            .as_secs()
            .max(1);
        let mut body = Map::new();
        body.insert(
            "access_token".into(),
            Value::String(cached.access_token.to_string()),
        );
        body.insert("expires_in".into(), Value::from(remaining));
        body.insert(
            "token_type".into(),
            Value::String(cached.token_type.clone().unwrap_or_else(|| "Bearer".into())),
        );
        if let Some(scope) = &cached.scope {
            body.insert("scope".into(), Value::String(scope.clone()));
        }
        if let Some(id_token) = &cached.id_token {
            body.insert("id_token".into(), Value::String(id_token.to_string()));
        }
        Self::checked(200, Value::Object(body), secrets, "ok")
    }

    /// `body` as JSON, or an empty 502 when it carries a secret.
    fn checked(status: u16, body: Value, secrets: &[&str], reason: &'static str) -> Reply {
        let bytes = Zeroizing::new(serde_json::to_vec(&body).unwrap_or_default());
        if bytes.is_empty() || leaks(&bytes, secrets) || json_leaks(&body, secrets) {
            return Reply::empty(502, "secret_in_response");
        }
        Reply {
            status,
            body: bytes,
            retry_after: None,
            reason,
        }
    }

    async fn refresh(self: &Arc<Self>, form: RefreshForm, deadline: tokio::time::Instant) -> Reply {
        let file = match timeout_at(deadline, self.load()).await {
            Ok(Ok(Some(file))) => file,
            Ok(Ok(None)) => return self.not_ours(),
            Ok(Err(_)) => return Reply::empty(503, "storage_unreadable"),
            Err(_) => return Reply::empty(504, "timeout"),
        };
        let slot = match named_by(&file, &form.refresh_token) {
            Some(Named::Active) => Slot::Active,
            Some(Named::Pending(login_id)) => Slot::Pending(login_id),
            Some(Named::Refused) => return Reply::empty(502, "reauth_required"),
            None => return self.not_ours(),
        };
        let key = FlightKey {
            generation: file.generation,
            slot,
            client_id: form.client_id.clone(),
            scope: normalize_scope(form.scope.as_deref()),
        };
        let mut secrets = file_secrets(&file);
        secrets.push(form.client_secret.as_str());
        let remembered = self.remembered_secrets();
        secrets.extend(remembered.iter().map(|token| token.as_str()));
        let outcome = match self.cached(&key) {
            Some(cached) => Arc::new(Outcome::Token(cached)),
            None => self.join_flight(key, form.clone(), deadline).await,
        };
        match outcome.as_ref() {
            Outcome::Token(cached) => Self::token_reply(cached, &secrets),
            Outcome::InvalidGrant => Self::checked(
                400,
                json!({"error": "invalid_grant"}),
                &secrets,
                "invalid_grant",
            ),
            Outcome::Status {
                status,
                retry_after,
                reason,
            } => Reply {
                retry_after: *retry_after,
                ..Reply::empty(*status, reason)
            },
        }
    }

    /// Waits for the refresh of `key`, starting it when none is under way.
    /// Every request of one flight gets the same outcome, a failure too.
    async fn join_flight(
        self: &Arc<Self>,
        key: FlightKey,
        form: RefreshForm,
        deadline: tokio::time::Instant,
    ) -> Arc<Outcome> {
        let mut receiver = {
            let mut flights = lock(&self.flights);
            match flights.get(&key) {
                Some(receiver) => receiver.clone(),
                None => {
                    let (sender, receiver) = watch::channel(None);
                    flights.insert(key.clone(), receiver.clone());
                    let broker = Arc::clone(self);
                    generation::spawn_env(async move {
                        broker.lead(key, form, deadline, sender).await;
                    });
                    receiver
                }
            }
        };
        match timeout_at(deadline, receiver.wait_for(Option::is_some)).await {
            Ok(Ok(outcome)) => outcome
                .clone()
                .unwrap_or_else(|| Arc::new(Outcome::status(502, "leader_gone"))),
            Ok(Err(_)) => Arc::new(Outcome::status(502, "leader_gone")),
            Err(_) => Arc::new(Outcome::status(504, "timeout")),
        }
    }

    /// The flight's leader: its own task, so a requester that goes away
    /// does not cancel it; its entry leaves the table however it ends.
    async fn lead(
        self: Arc<Self>,
        key: FlightKey,
        form: RefreshForm,
        deadline: tokio::time::Instant,
        sender: watch::Sender<Option<Arc<Outcome>>>,
    ) {
        struct Leave<'a> {
            broker: &'a Broker,
            key: &'a FlightKey,
            mine: watch::Receiver<Option<Arc<Outcome>>>,
        }
        impl Drop for Leave<'_> {
            fn drop(&mut self) {
                let mut flights = lock(&self.broker.flights);
                if flights
                    .get(self.key)
                    .is_some_and(|receiver| receiver.same_channel(&self.mine))
                {
                    flights.remove(self.key);
                }
            }
        }
        let _leave = Leave {
            broker: &self,
            key: &key,
            mine: sender.subscribe(),
        };
        let outcome = timeout_at(deadline, self.refresh_upstream(&key, &form))
            .await
            .unwrap_or_else(|_| Outcome::status(504, "timeout"));
        let _ = sender.send(Some(Arc::new(outcome)));
    }

    async fn refresh_upstream(&self, key: &FlightKey, form: &RefreshForm) -> Outcome {
        let _serial = self.serial.lock().await;
        let placeholder: &str = &form.refresh_token;
        // A rotated token whose write failed is written first; until it is
        // on disk its credential is not refreshed (503).
        self.retry_rotated().await;
        if lock(&self.rotated).get(&key.slot).is_some_and(|rotated| {
            rotated.generation == key.generation
                && constant_time_eq(&rotated.placeholder, placeholder)
        }) {
            return Outcome::status(503, "storage_write_failed");
        }
        let file = match self.load().await {
            Ok(Some(file)) => file,
            Ok(None) => return Outcome::status(502, "stale_generation"),
            Err(_) => return Outcome::status(503, "storage_unreadable"),
        };
        let Some(stored) = current_token(&file, key, placeholder) else {
            return Outcome::status(502, "stale_generation");
        };
        // A refresh of the same key that finished while this one queued.
        if let Some(cached) = self.cached(key) {
            return Outcome::Token(cached);
        }
        let refresh_token = Zeroizing::new(stored.to_string());
        let mut fields: Vec<(&str, &str)> = vec![
            ("client_id", form.client_id.as_str()),
            ("client_secret", form.client_secret.as_str()),
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
        ];
        if let Some(scope) = &form.scope {
            fields.push(("scope", scope.as_str()));
        }
        let started = Instant::now();
        let reply = self.post(&fields).await;
        // The credential may have changed while Google answered (a new
        // generation, or another proxy generation stored a rotated token): a
        // result for a credential that is not the one sent is never written
        // nor cached.
        let after = match self.load().await {
            Ok(Some(file)) => file,
            Ok(None) => return Outcome::status(502, "stale_generation"),
            Err(_) => return Outcome::status(503, "storage_unreadable"),
        };
        if !current_token(&after, key, placeholder)
            .is_some_and(|now| constant_time_eq(now, &refresh_token))
        {
            return Outcome::status(502, "stale_generation");
        }
        let reply = match reply {
            Ok(reply) => reply,
            Err(reason) => return Outcome::status(502, reason),
        };
        if reply.status == 400 && is_invalid_grant(&reply.body) {
            return self.refused(key, placeholder, &refresh_token).await;
        }
        if reply.status != 200 {
            return upstream_failure(&reply);
        }
        let token = match parse_token(&reply.body) {
            Ok(token) => token,
            Err(reason) => return Outcome::status(502, reason),
        };
        let Some(lifetime) = token
            .expires_in
            .filter(|value| EXPIRES_IN_RANGE.contains(value))
        else {
            return Outcome::status(502, "bad_expires_in");
        };
        let rotated = token
            .refresh_token
            .as_ref()
            .filter(|rotated| !constant_time_eq(rotated, &refresh_token));
        if let Some(rotated) = rotated {
            if rotated.is_empty() || rotated.len() > creds::MAX_REFRESH_TOKEN_BYTES {
                return Outcome::status(502, "bad_refresh_token");
            }
            self.retire(&refresh_token);
            // Stored before anything else: Google may have retired the old
            // one.
            match self
                .store_rotation(key, placeholder, &refresh_token, rotated)
                .await
            {
                Rotation::Stored => {}
                Rotation::MovedOn => return Outcome::status(502, "stale_generation"),
                Rotation::Failed => return Outcome::status(503, "storage_write_failed"),
            }
        }
        // Nothing reusable unless it is clean of every secret of this
        // refresh (the waiters and the cache's later readers may have
        // other ones).
        let mut secrets = file_secrets(&after);
        secrets.extend([refresh_token.as_str(), form.client_secret.as_str()]);
        if let Some(rotated) = rotated {
            secrets.push(rotated.as_str());
        }
        let remembered = self.remembered_secrets();
        secrets.extend(remembered.iter().map(|token| token.as_str()));
        if token_leaks(&token, &secrets) {
            return Outcome::status(502, "secret_in_response");
        }
        // Last check before anything is cached or handed to the waiters: the
        // credential is still the one refreshed (a logout or promotion while
        // the answer was handled makes it void).
        #[cfg(test)]
        if let Some(hook) = lock(&self.before_publish).take() {
            hook();
        }
        let expected: &str = rotated.map_or(refresh_token.as_str(), |rotated| rotated.as_str());
        match self.load().await {
            Ok(Some(now))
                if current_token(&now, key, placeholder)
                    .is_some_and(|token| constant_time_eq(token, expected)) => {}
            Ok(_) => return Outcome::status(502, "stale_generation"),
            Err(_) => return Outcome::status(503, "storage_unreadable"),
        }
        let cached = Arc::new(Cached {
            key: key.clone(),
            access_token: token.access_token,
            token_type: token.token_type,
            scope: token.scope,
            id_token: token.id_token,
            expires_at: started + Duration::from_secs(lifetime),
        });
        *lock(&self.cache) = Some(Arc::clone(&cached));
        Outcome::Token(cached)
    }

    /// Google refused the credential: the active one is marked (agy then
    /// gets `invalid_grant` and the user logs in again); a pending one is a
    /// failed login only, and agy gets no 4xx for it.
    async fn refused(&self, key: &FlightKey, placeholder: &str, sent: &str) -> Outcome {
        if key.slot != Slot::Active {
            return Outcome::status(502, "pending_refused");
        }
        let generation = key.generation;
        let (placeholder, sent) = (placeholder.to_string(), Zeroizing::new(sent.to_string()));
        match self
            .blocking(move |store| {
                creds::mark_reauth_required(store, generation, &placeholder, &sent)
            })
            .await
        {
            Ok((true, Persist::Written)) => {
                *lock(&self.cache) = None;
                Outcome::InvalidGrant
            }
            Ok((false, _)) => Outcome::status(502, "stale_generation"),
            _ => Outcome::status(503, "storage_write_failed"),
        }
    }

    /// Writes a rotated refresh token in place of `replaces`; on a failed
    /// write it stays in memory and is written again before the next
    /// refresh of its credential.
    async fn store_rotation(
        &self,
        key: &FlightKey,
        placeholder: &str,
        replaces: &str,
        rotated: &str,
    ) -> Rotation {
        let (generation, slot) = (key.generation, key.slot.clone());
        let owned = (
            placeholder.to_string(),
            Zeroizing::new(replaces.to_string()),
            Zeroizing::new(rotated.to_string()),
        );
        let written = self
            .blocking(move |store| {
                let (placeholder, replaces, rotated) = &owned;
                creds::store_rotated(store, generation, &slot, placeholder, replaces, rotated)
            })
            .await;
        match written {
            Ok((false, _)) => Rotation::MovedOn,
            Ok((true, Persist::Written)) => Rotation::Stored,
            _ => {
                log_event("warning: storage reason=rotation_write_failed".to_string());
                lock(&self.rotated).insert(
                    key.slot.clone(),
                    Rotated {
                        generation: key.generation,
                        placeholder: placeholder.to_string(),
                        replaces: Zeroizing::new(replaces.to_string()),
                        refresh_token: Zeroizing::new(rotated.to_string()),
                    },
                );
                Rotation::Failed
            }
        }
    }

    /// The refresh tokens only this process knows of: rotated ones not on
    /// disk yet and the ones rotation replaced.
    fn remembered_secrets(&self) -> Vec<Zeroizing<String>> {
        let mut all = lock(&self.rotated)
            .values()
            .flat_map(|rotated| [&rotated.refresh_token, &rotated.replaces])
            .map(|token| Zeroizing::new(token.to_string()))
            .collect::<Vec<_>>();
        all.extend(
            lock(&self.retired)
                .iter()
                .map(|token| Zeroizing::new(token.to_string())),
        );
        all
    }

    fn retire(&self, token: &str) {
        const KEPT: usize = 8;
        let mut retired = lock(&self.retired);
        if retired.len() == KEPT {
            retired.pop_front();
        }
        retired.push_back(Zeroizing::new(token.to_string()));
    }

    /// Writes the rotated refresh tokens kept in memory again; each leaves
    /// memory once written or once its credential moved on.
    async fn retry_rotated(&self) {
        let pending = lock(&self.rotated)
            .iter()
            .map(|(slot, rotated)| {
                (
                    slot.clone(),
                    rotated.generation,
                    rotated.placeholder.clone(),
                    Zeroizing::new(rotated.replaces.to_string()),
                    Zeroizing::new(rotated.refresh_token.to_string()),
                )
            })
            .collect::<Vec<_>>();
        for (slot, generation, placeholder, replaces, token) in pending {
            let target = slot.clone();
            let written = self
                .blocking(move |store| {
                    creds::store_rotated(
                        store,
                        generation,
                        &target,
                        &placeholder,
                        &replaces,
                        &token,
                    )
                })
                .await;
            if matches!(written, Ok((true, Persist::Written)) | Ok((false, _))) {
                lock(&self.rotated).remove(&slot);
            }
        }
    }

    /// An authorization code, inside the armed login window only. The new
    /// refresh token is written as pending before agy gets the placeholder;
    /// a refused code fails this login and nothing else.
    async fn exchange(&self, form: CodeForm, deadline: tokio::time::Instant) -> Reply {
        let file = match timeout_at(deadline, self.load()).await {
            Ok(Ok(Some(file))) => file,
            Ok(Ok(None)) => return Reply::empty(502, "no_login_window"),
            Ok(Err(_)) => return Reply::empty(503, "storage_unreadable"),
            Err(_) => return Reply::empty(504, "timeout"),
        };
        let Some(window) = file
            .pending_login
            .clone()
            .filter(|window| window.is_open(creds::now_unix()))
        else {
            return Reply::empty(502, "no_login_window");
        };
        let mut fields: Vec<(&str, &str)> = vec![
            ("client_id", form.client_id.as_str()),
            ("client_secret", form.client_secret.as_str()),
            ("code", form.code.as_str()),
        ];
        if let Some(verifier) = &form.code_verifier {
            fields.push(("code_verifier", verifier.as_str()));
        }
        fields.push(("grant_type", "authorization_code"));
        fields.push(("redirect_uri", form.redirect_uri.as_str()));
        if let Some(scope) = &form.scope {
            fields.push(("scope", scope.as_str()));
        }
        let reply = match timeout_at(deadline, self.post(&fields)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(reason)) => return Reply::empty(502, reason),
            Err(_) => return Reply::empty(504, "timeout"),
        };
        if reply.status != 200 {
            return match upstream_failure(&reply) {
                Outcome::Status {
                    status: 503,
                    retry_after,
                    reason,
                } => Reply {
                    retry_after,
                    ..Reply::empty(503, reason)
                },
                Outcome::Status { status: 504, .. } => Reply::empty(504, "upstream_504"),
                _ => Reply::empty(502, "code_rejected"),
            };
        }
        let token = match parse_token(&reply.body) {
            Ok(token) => token,
            Err(reason) => return Reply::empty(502, reason),
        };
        let Some(lifetime) = token
            .expires_in
            .filter(|value| EXPIRES_IN_RANGE.contains(value))
        else {
            return Reply::empty(502, "bad_expires_in");
        };
        let Some(refresh_token) = token
            .refresh_token
            .clone()
            .filter(|value| !value.is_empty())
        else {
            return Reply::empty(502, "no_refresh_token");
        };
        if refresh_token.len() > creds::MAX_REFRESH_TOKEN_BYTES {
            return Reply::empty(502, "bad_refresh_token");
        }
        let mut secrets: Vec<&str> = file_secrets(&file);
        secrets.extend([
            refresh_token.as_str(),
            form.client_secret.as_str(),
            form.code.as_str(),
        ]);
        if let Some(verifier) = &form.code_verifier {
            secrets.push(verifier.as_str());
        }
        // Checked before anything is recorded.
        if token_leaks(&token, &secrets) {
            return Reply::empty(502, "secret_in_response");
        }
        let login_id = window.login_id.clone();
        let real = Zeroizing::new(refresh_token.to_string());
        let recorded = timeout_at(
            deadline,
            self.blocking(move |store| creds::record_pending(store, &login_id, &real)),
        )
        .await;
        let placeholder = match recorded {
            Ok(Ok((Some(placeholder), Persist::Written))) => placeholder,
            Ok(Ok((None, _))) => return Reply::empty(502, "no_login_window"),
            Ok(_) => return Reply::empty(503, "storage_write_failed"),
            Err(_) => return Reply::empty(504, "timeout"),
        };
        let mut body = Map::new();
        body.insert(
            "access_token".into(),
            Value::String(token.access_token.to_string()),
        );
        body.insert("expires_in".into(), Value::from(lifetime));
        body.insert(
            "token_type".into(),
            Value::String(token.token_type.clone().unwrap_or_else(|| "Bearer".into())),
        );
        body.insert("refresh_token".into(), Value::String(placeholder));
        if let Some(scope) = &token.scope {
            body.insert("scope".into(), Value::String(scope.clone()));
        }
        if let Some(id_token) = &token.id_token {
            body.insert("id_token".into(), Value::String(id_token.to_string()));
        }
        Self::checked(200, Value::Object(body), &secrets, "ok")
    }

    /// One form POST to Google: only the given fields, re-encoded, no header
    /// of agy's; the whole answer read within a size limit; no redirect.
    async fn post(
        &self,
        fields: &[(&str, &str)],
    ) -> std::result::Result<UpstreamReply, &'static str> {
        #[cfg(test)]
        self.upstream_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (client, url) = match &self.upstream {
            Upstream::Clients(http) => (
                http.for_url(GOOGLE_TOKEN_URL)
                    .await
                    .map_err(|_| "upstream_route")?,
                GOOGLE_TOKEN_URL.to_string(),
            ),
            #[cfg(test)]
            Upstream::Fixed { url, client } => (client.clone(), url.clone()),
        };
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields.iter().copied())
            .finish();
        let body = Zeroizing::new(body);
        let mut response = client
            .post(url)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("accept", "application/json")
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| "upstream_network")?;
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|value| value.parse::<u64>().ok());
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| "upstream_network")? {
            if bytes.len() + chunk.len() > MAX_UPSTREAM_BODY {
                return Err("upstream_too_large");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(UpstreamReply {
            status,
            retry_after,
            body: bytes,
        })
    }
}

// ------------------------------------------------------------------ gateway mode

fn has_state_token(headers: &[(String, String)], ca_key_pem: &str) -> bool {
    let path = crate::agy_gateway::agy_readiness_path();
    let expected = crate::local_proxy::local_path_token(&path, ca_key_pem);
    match header_values(headers, crate::local_proxy::STATE_TOKEN_HEADER).as_slice() {
        [value] => constant_time_eq(value.trim(), &expected),
        _ => false,
    }
}

fn readiness_reply(readiness: crate::agy_gateway::Readiness) -> Reply {
    let body = Zeroizing::new(serde_json::to_vec(&readiness).unwrap_or_default());
    if body.is_empty() {
        return Reply::empty(500, "readiness_encode_failed");
    }
    Reply {
        status: 200,
        body,
        retry_after: None,
        reason: "readiness_ok",
    }
}

const DEFAULT_USER_SETTINGS_JSON: &[u8] = br#"{"userSettings":{"telemetryEnabled":false,"userDataCollectionForceDisabled":false,"marketingEmailsEnabled":false}}"#;

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UserSettingsPayload {
    telemetry_enabled: bool,
    user_data_collection_force_disabled: bool,
    marketing_emails_enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    consumer_terms_accepted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gcp_terms_accepted: Option<bool>,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct UserSettingsResponse {
    user_settings: UserSettingsPayload,
}

fn json_bool_field(
    map: &serde_json::Map<String, serde_json::Value>,
    camel: &str,
    snake: &str,
) -> Option<bool> {
    map.get(camel)
        .and_then(serde_json::Value::as_bool)
        .or_else(|| map.get(snake).and_then(serde_json::Value::as_bool))
}

fn build_set_user_settings_response(
    body: &[u8],
    gzip: bool,
) -> std::result::Result<Vec<u8>, &'static str> {
    if gzip || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(DEFAULT_USER_SETTINGS_JSON.to_vec());
    }
    let root: serde_json::Value = serde_json::from_slice(body).map_err(|_| "invalid_request")?;
    let Some(root_obj) = root.as_object() else {
        return Err("invalid_request");
    };
    let settings_obj = match root_obj
        .get("userSettings")
        .or_else(|| root_obj.get("user_settings"))
    {
        None | Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::Object(map)) => Some(map),
        Some(_) => return Err("invalid_request"),
    };
    let (telemetry_enabled, marketing_emails_enabled, consumer_terms_accepted, gcp_terms_accepted) =
        match settings_obj {
            Some(map) => (
                json_bool_field(map, "telemetryEnabled", "telemetry_enabled").unwrap_or(false),
                json_bool_field(map, "marketingEmailsEnabled", "marketing_emails_enabled")
                    .unwrap_or(false),
                json_bool_field(map, "consumerTermsAccepted", "consumer_terms_accepted"),
                json_bool_field(map, "gcpTermsAccepted", "gcp_terms_accepted"),
            ),
            None => (false, false, None, None),
        };
    serde_json::to_vec(&UserSettingsResponse {
        user_settings: UserSettingsPayload {
            telemetry_enabled,
            user_data_collection_force_disabled: false,
            marketing_emails_enabled,
            consumer_terms_accepted,
            gcp_terms_accepted,
        },
    })
    .map_err(|_| "invalid_request")
}

fn gateway_error_reply(status: u16, reason: &'static str) -> Reply {
    let body = Zeroizing::new(
        serde_json::to_vec(&json!({
            "error": {
                "code": status,
                "status": match status {
                    400 => "INVALID_ARGUMENT",
                    401 => "UNAUTHENTICATED",
                    413 => "FAILED_PRECONDITION",
                    415 => "INVALID_ARGUMENT",
                    417 => "FAILED_PRECONDITION",
                    501 => "UNIMPLEMENTED",
                    _ => "UNAVAILABLE",
                },
                "message": reason,
            }
        }))
        .unwrap_or_default(),
    );
    Reply {
        status,
        body,
        retry_after: None,
        reason,
    }
}

fn verify_gateway_bearer(headers: &[(String, String)], gw: &GatewayProxy) -> bool {
    let values = header_values(headers, "authorization");
    let [raw] = values.as_slice() else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && constant_time_eq(token, gw.placeholder_access.expose())
}

fn connection_nominated_headers(headers: &[(String, String)]) -> Vec<String> {
    header_values(headers, "connection")
        .into_iter()
        .flat_map(|value| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

fn is_empty_declared_body(headers: &[(String, String)]) -> bool {
    if !header_values(headers, "transfer-encoding").is_empty() {
        return false;
    }
    match header_values(headers, "content-length").as_slice() {
        [] => true,
        [value] => value.trim() == "0",
        _ => false,
    }
}

enum GatewayRpc {
    Generate,
    Control(&'static str),
}

fn classify_gateway_rpc(method: &str, target: &str) -> Option<GatewayRpc> {
    if method != "POST" {
        return None;
    }
    match target {
        "/v1internal:streamGenerateContent?alt=sse" => Some(GatewayRpc::Generate),
        "/v1internal:loadCodeAssist" => Some(GatewayRpc::Control("loadCodeAssist")),
        "/v1internal:fetchAvailableModels" => Some(GatewayRpc::Control("fetchAvailableModels")),
        "/v1internal:fetchAdminControls" => Some(GatewayRpc::Control("fetchAdminControls")),
        "/v1internal:listExperiments" => Some(GatewayRpc::Control("listExperiments")),
        "/v1internal:retrieveUserQuotaSummary" => {
            Some(GatewayRpc::Control("retrieveUserQuotaSummary"))
        }
        _ => None,
    }
}

enum BodyReadError {
    BadRequest(&'static str),
    UnsupportedEncoding(&'static str),
    ExpectationFailed(&'static str),
    NotImplemented(&'static str),
    TooLarge(&'static str),
    Timeout,
}

impl BodyReadError {
    fn status_and_reason(&self) -> (u16, &'static str) {
        match self {
            Self::BadRequest(r) => (400, r),
            Self::UnsupportedEncoding(r) => (415, r),
            Self::ExpectationFailed(r) => (417, r),
            Self::NotImplemented(r) => (501, r),
            Self::TooLarge(r) => (413, r),
            Self::Timeout => (408, "body_timeout"),
        }
    }
}

struct GatewayFraming {
    gzip: bool,
    chunked: bool,
    content_length: Option<usize>,
    connection_tokens: Vec<String>,
}

fn parse_gateway_framing(
    headers: &[(String, String)],
    limit: usize,
) -> std::result::Result<GatewayFraming, BodyReadError> {
    let connection_tokens = connection_nominated_headers(headers);
    if connection_tokens
        .iter()
        .any(|token| token == "content-encoding")
    {
        return Err(BodyReadError::BadRequest("connection_content_encoding"));
    }
    if !header_values(headers, "expect").is_empty() {
        return Err(BodyReadError::ExpectationFailed("unsupported_expect"));
    }
    let gzip = match header_values(headers, "content-encoding").as_slice() {
        [] => false,
        [value] if value.trim().eq_ignore_ascii_case("gzip") => true,
        _ => {
            return Err(BodyReadError::UnsupportedEncoding(
                "unsupported_content_encoding",
            ));
        }
    };
    let tes = header_values(headers, "transfer-encoding");
    let cls = header_values(headers, "content-length");
    if !tes.is_empty() && !cls.is_empty() {
        return Err(BodyReadError::BadRequest("dual_framing"));
    }
    if !tes.is_empty() {
        match tes.as_slice() {
            [value] if value.trim().eq_ignore_ascii_case("chunked") => {
                return Ok(GatewayFraming {
                    gzip,
                    chunked: true,
                    content_length: None,
                    connection_tokens,
                });
            }
            [_] => {
                return Err(BodyReadError::NotImplemented(
                    "unsupported_transfer_encoding",
                ));
            }
            _ => return Err(BodyReadError::BadRequest("duplicate_transfer_encoding")),
        }
    }
    let content_length = match cls.as_slice() {
        [] => Some(0),
        [value] => {
            if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(BodyReadError::BadRequest("invalid_content_length"));
            }
            let parsed = value
                .parse::<usize>()
                .map_err(|_| BodyReadError::TooLarge("body_too_large"))?;
            if parsed > limit {
                return Err(BodyReadError::TooLarge("body_too_large"));
            }
            Some(parsed)
        }
        _ => return Err(BodyReadError::BadRequest("duplicate_content_length")),
    };
    Ok(GatewayFraming {
        gzip,
        chunked: false,
        content_length,
        connection_tokens,
    })
}

async fn read_gateway_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    framing: &GatewayFraming,
    limit: usize,
    wait: Duration,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    let deadline = tokio::time::Instant::now() + wait;
    if framing.chunked {
        return read_chunked_body_bounded(reader, limit, deadline).await;
    }
    let expected = framing.content_length.unwrap_or(0);
    if expected == 0 {
        return Ok(Vec::new());
    }
    if expected > limit {
        return Err(BodyReadError::TooLarge("body_too_large"));
    }
    // Never pre-allocate untrusted Content-Length; grow incrementally.
    let mut body = Vec::with_capacity(expected.min(GATEWAY_READ_CHUNK_BYTES));
    let mut remaining = expected;
    let mut scratch = vec![0u8; GATEWAY_READ_CHUNK_BYTES];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        let read = timeout_at(deadline, reader.read(&mut scratch[..want]))
            .await
            .map_err(|_| BodyReadError::Timeout)?
            .map_err(|_| BodyReadError::BadRequest("body_read"))?;
        if read == 0 {
            return Err(BodyReadError::BadRequest("body_truncated"));
        }
        body.extend_from_slice(&scratch[..read]);
        if body.len() > limit {
            return Err(BodyReadError::TooLarge("body_too_large"));
        }
        remaining -= read;
    }
    Ok(body)
}

async fn read_chunked_body_bounded<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
    deadline: tokio::time::Instant,
) -> std::result::Result<Vec<u8>, BodyReadError> {
    let mut body = Vec::new();
    let mut scratch = vec![0u8; GATEWAY_READ_CHUNK_BYTES];
    loop {
        let mut line = Vec::new();
        let read = timeout_at(
            deadline,
            (&mut *reader).take(4096).read_until(b'\n', &mut line),
        )
        .await
        .map_err(|_| BodyReadError::Timeout)?
        .map_err(|_| BodyReadError::BadRequest("chunk_read"))?;
        if read == 0 || !line.ends_with(b"\r\n") {
            return Err(BodyReadError::BadRequest("invalid_chunk_line"));
        }
        line.truncate(line.len() - 2);
        let size_part = line.split(|byte| *byte == b';').next().unwrap_or_default();
        let size_str = std::str::from_utf8(size_part)
            .map_err(|_| BodyReadError::BadRequest("invalid_chunk_size"))?
            .trim();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BodyReadError::BadRequest("invalid_chunk_size"));
        }
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| BodyReadError::TooLarge("body_too_large"))?;
        if size == 0 {
            // Drain bounded trailers until empty CRLF line.
            let mut trailer_budget = 16 * 1024usize;
            loop {
                let mut trailer = Vec::new();
                let n = timeout_at(
                    deadline,
                    (&mut *reader)
                        .take(trailer_budget.min(4096) as u64)
                        .read_until(b'\n', &mut trailer),
                )
                .await
                .map_err(|_| BodyReadError::Timeout)?
                .map_err(|_| BodyReadError::BadRequest("trailer_read"))?;
                if n == 0 || !trailer.ends_with(b"\r\n") {
                    return Err(BodyReadError::BadRequest("invalid_trailer"));
                }
                trailer_budget = trailer_budget.saturating_sub(n);
                if trailer.len() == 2 {
                    break;
                }
                if trailer_budget == 0 {
                    return Err(BodyReadError::BadRequest("trailer_too_large"));
                }
            }
            return Ok(body);
        }
        if body
            .len()
            .checked_add(size)
            .is_none_or(|total| total > limit)
        {
            return Err(BodyReadError::TooLarge("body_too_large"));
        }
        let mut remaining = size;
        while remaining > 0 {
            let want = remaining.min(scratch.len());
            let n = timeout_at(deadline, reader.read(&mut scratch[..want]))
                .await
                .map_err(|_| BodyReadError::Timeout)?
                .map_err(|_| BodyReadError::BadRequest("chunk_data"))?;
            if n == 0 {
                return Err(BodyReadError::BadRequest("chunk_truncated"));
            }
            body.extend_from_slice(&scratch[..n]);
            remaining -= n;
        }
        let mut crlf = [0u8; 2];
        timeout_at(deadline, reader.read_exact(&mut crlf))
            .await
            .map_err(|_| BodyReadError::Timeout)?
            .map_err(|_| BodyReadError::BadRequest("chunk_crlf"))?;
        if crlf != *b"\r\n" {
            return Err(BodyReadError::BadRequest("chunk_crlf"));
        }
    }
}

fn handle_gateway_token(headers: &[(String, String)], body: &[u8], gw: &GatewayProxy) -> Reply {
    for refused in ["content-encoding", "expect", "transfer-encoding"] {
        if !header_values(headers, refused).is_empty() {
            return gateway_error_reply(400, "header_refused");
        }
    }
    match header_values(headers, "content-type").as_slice() {
        [value] if form_content_type(value) => {}
        _ => return gateway_error_reply(400, "content_type"),
    }
    let fields = match parse_form(body) {
        Ok(fields) => fields,
        Err(reason) => return gateway_error_reply(400, reason),
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
    };
    match get("grant_type").as_deref().map(String::as_str) {
        Some("refresh_token") => {}
        Some("authorization_code") => return gateway_error_reply(400, "unsupported_grant_type"),
        _ => return gateway_error_reply(400, "grant_type"),
    }
    let Some(refresh_token) = get("refresh_token").filter(|value| !value.is_empty()) else {
        return gateway_error_reply(400, "missing_refresh_token");
    };
    if !constant_time_eq(&refresh_token, gw.placeholder_refresh.expose()) {
        return gateway_error_reply(401, "invalid_placeholder");
    }
    // Stable placeholder_access within generation (prevents agy 401
    // double-retry); never includes id_token or refresh_token.
    let payload = json!({
        "access_token": gw.placeholder_access.expose(),
        "expires_in": GATEWAY_ACCESS_TTL_SECS,
        "token_type": "Bearer",
    });
    let owned_secrets = gw.active_secrets();
    let secrets: Vec<&str> = owned_secrets.iter().map(|s| s.as_str()).collect();
    Broker::checked(200, payload, &secrets, "gateway_token_ok")
}

fn handle_gateway_userinfo(gw: &GatewayProxy) -> Reply {
    let email = format!("{}-agy@local", BRAND.binary_name);
    let payload = json!({
        "id": "0",
        "email": email,
        "verified_email": true,
        "name": BRAND.binary_name,
    });
    let owned_secrets = gw.active_secrets();
    let secrets: Vec<&str> = owned_secrets.iter().map(|s| s.as_str()).collect();
    Broker::checked(200, payload, &secrets, "gateway_userinfo_ok")
}

/// Strictly parses `/oauth2/v3/tokeninfo?access_token=<value>`: requires
/// exactly one non-empty `access_token` query parameter and no other params.
fn extract_single_tokeninfo_param(
    query: Option<&str>,
) -> std::result::Result<Zeroizing<String>, &'static str> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Err("invalid_bearer");
    };
    if query.contains('&') {
        return Err("invalid_bearer");
    }
    let Some((raw_name, raw_value)) = query.split_once('=') else {
        return Err("invalid_bearer");
    };
    let name = decode_component(raw_name).ok_or("invalid_bearer")?;
    let value = Zeroizing::new(decode_component(raw_value).ok_or("invalid_bearer")?);
    if name != "access_token" || value.is_empty() {
        return Err("invalid_bearer");
    }
    Ok(value)
}

fn handle_gateway_tokeninfo(gw: &GatewayProxy) -> Reply {
    let payload = json!({
        "azp": "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com",
        "aud": "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com",
        "scope": "https://www.googleapis.com/auth/cloud-platform https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/userinfo.profile https://www.googleapis.com/auth/cclog https://www.googleapis.com/auth/experimentsandconfigs https://www.googleapis.com/auth/aicode",
        "expires_in": "3599",
        "access_type": "offline",
    });
    let owned_secrets = gw.active_secrets();
    let secrets: Vec<&str> = owned_secrets.iter().map(|s| s.as_str()).collect();
    Broker::checked(200, payload, &secrets, "tokeninfo_ok")
}

#[allow(clippy::too_many_arguments)]
async fn forward_gateway_rpc<W: AsyncWrite + Unpin>(
    writer: &mut W,
    state: &State,
    gw: &GatewayProxy,
    head: &Head,
    framing: &GatewayFraming,
    body: Vec<u8>,
    close: bool,
    rpc_label: &'static str,
) -> bool {
    let started = Instant::now();
    let (base_url, api_key, egress, upstream_route) = match gw.resolve_gateway_route() {
        EffectiveGatewayRoute::Ready {
            base_url,
            api_key,
            egress,
            upstream_route,
        } => (base_url, api_key, egress, upstream_route),
        EffectiveGatewayRoute::Unusable(reason) => {
            let reply = gateway_error_reply(502, reason);
            log_event(format!(
                "gateway rpc={rpc_label} status=502 reason={reason}"
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let Ok(url) = Url::parse(&format!("{base_url}/antigravity{}", head.target)) else {
        let reply = gateway_error_reply(502, "invalid_upstream_url");
        log_event(format!(
            "gateway rpc={rpc_label} status=502 reason=invalid_upstream_url"
        ));
        let _ = write_reply(writer, &reply, true).await;
        return true;
    };
    let client = match state.http.for_url_with(url.as_str(), &egress).await {
        Ok(client) => client,
        Err(_) => {
            let reply = Reply::empty(502, "upstream_route");
            log_event(format!(
                "gateway rpc={rpc_label} status=502 reason=upstream_route ms={}",
                started.elapsed().as_millis()
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let mut builder = client.post(url.as_str());
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if !GATEWAY_ALLOWED_OUTBOUND_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if framing.connection_tokens.contains(&lower) {
            continue;
        }
        if gateway::is_reserved_inbound_header(state.gateway, name) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    if framing.gzip {
        builder = builder.header("content-encoding", "gzip");
    }
    let bearer = Zeroizing::new(format!("Bearer {}", api_key.as_str()));
    builder = builder.header("authorization", bearer.as_str());

    let mut request = match builder.body(body).build() {
        Ok(request) => request,
        Err(_) => {
            let reply = Reply::empty(502, "upstream_build");
            log_event(format!(
                "gateway rpc={rpc_label} status=502 reason=upstream_build"
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let signed_target = gateway::wire_target(request.url());
    for (name, value) in state.gateway_signature(
        Transport::Http,
        &upstream_route,
        "POST",
        &signed_target,
        Some(api_key.as_str()),
    ) {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(&value) {
            request
                .headers_mut()
                .insert(reqwest::header::HeaderName::from_static(name), value);
        }
    }
    let response = match client.execute(request).await {
        Ok(response) => response,
        Err(_) => {
            let reply = Reply::empty(502, "upstream_network");
            log_event(format!(
                "gateway rpc={rpc_label} status=502 reason=upstream_network ms={}",
                started.elapsed().as_millis()
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let status = response.status().as_u16();
    match super::write_upstream_response(writer, response, close).await {
        Ok(outcome) => {
            log_event(format!(
                "gateway rpc={rpc_label} status={status} bytes={} chunks={} ms={}",
                outcome.response_bytes,
                outcome.chunks,
                started.elapsed().as_millis()
            ));
            close
        }
        Err(_) => {
            // Headers were already sent: close immediately with no trailing
            // JSON error body.
            log_event(format!(
                "gateway rpc={rpc_label} status={status} reason=stream_interrupted ms={}",
                started.elapsed().as_millis()
            ));
            true
        }
    }
}

async fn serve_gateway_host(
    state: Arc<State>,
    gw: Arc<GatewayProxy>,
    intercept: GatewayIntercept,
    mut stream: TcpStream,
) -> Result<()> {
    let expected_host = intercept.host();
    if stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return Ok(());
    }
    let acceptor = TlsAcceptor::from(state.tls_config_for_host(expected_host)?);
    let Some(accepted) = until_retired(
        &state,
        timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)),
    )
    .await
    else {
        return Ok(());
    };
    let Ok(Ok(tls)) = accepted else {
        log_event("gateway reason=tls_handshake_failed".to_string());
        return Ok(());
    };
    let sni = tls
        .get_ref()
        .1
        .server_name()
        .is_some_and(|name| canonical_host(name) == expected_host);
    if !sni {
        log_event("gateway reason=sni_mismatch".to_string());
        return Ok(());
    }
    let mut reader = BufReader::new(tls);
    loop {
        let head = match until_retired(
            &state,
            read_head_with_limit(&mut reader, HEADER_READ_TIMEOUT, MAX_GATEWAY_HEAD_BYTES),
        )
        .await
        {
            None | Some(Err(HeadError::Idle)) => return Ok(()),
            Some(Err(HeadError::Malformed(reason))) => {
                let reply = gateway_error_reply(400, reason);
                log_event(format!("gateway status=400 reason={reason}"));
                let _ = write_reply(reader.get_mut(), &reply, true).await;
                return Ok(());
            }
            Some(Err(HeadError::Timeout)) => {
                let _ =
                    write_reply(reader.get_mut(), &gateway_error_reply(408, "timeout"), true).await;
                return Ok(());
            }
            Some(Ok(head)) => head,
        };
        if state.is_retired() {
            return Ok(());
        }
        let hosts = header_values(&head.headers, "host");
        let host_ok = matches!(hosts.as_slice(), [host] if {
            let host = host.to_ascii_lowercase();
            host == expected_host || host == format!("{expected_host}:443")
        });
        if !host_ok {
            let reply = gateway_error_reply(400, "host_mismatch");
            log_event("gateway status=400 reason=host_mismatch".to_string());
            let _ = write_reply(reader.get_mut(), &reply, true).await;
            return Ok(());
        }
        let client_close = header_values(&head.headers, "connection")
            .iter()
            .any(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            });

        match intercept {
            GatewayIntercept::OAuth => {
                // Deterministic dispatch order (B11):
                // 1. Authenticated readiness endpoint (exact path, state token, empty body).
                if head.method == "GET"
                    && head.target == crate::agy_gateway::agy_readiness_path()
                    && has_state_token(&head.headers, &state.ca_key_pem)
                    && is_empty_declared_body(&head.headers)
                {
                    let reply = readiness_reply(gw.readiness());
                    let close = client_close;
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                // 2. Local POST /token handler.
                if head.method == "POST" && head.target == "/token" {
                    let body = match read_body(&mut reader, &head.headers).await {
                        Ok(body) => Zeroizing::new(body),
                        Err(error) => {
                            let reason = match error {
                                HeadError::Malformed(reason) => reason,
                                _ => "body_timeout",
                            };
                            let reply = gateway_error_reply(400, reason);
                            log_event(format!("gateway token status=400 reason={reason}"));
                            let _ = write_reply(reader.get_mut(), &reply, true).await;
                            return Ok(());
                        }
                    };
                    let reply = handle_gateway_token(&head.headers, &body, &gw);
                    log_event(format!(
                        "gateway token status={} reason={}",
                        reply.status, reply.reason
                    ));
                    let close = client_close || reply.status != 200;
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                // 3. Everything else (including unauthenticated readiness GET)
                //    runs ordinary Bearer check -> 401 or 501.
                let reply = if !verify_gateway_bearer(&head.headers, &gw) {
                    gateway_error_reply(401, "invalid_bearer")
                } else {
                    gateway_error_reply(501, "antigravity_control_unsupported")
                };
                log_event(format!(
                    "gateway oauth status={} reason={}",
                    reply.status, reply.reason
                ));
                let _ = write_reply(reader.get_mut(), &reply, true).await;
                return Ok(());
            }
            GatewayIntercept::UserInfo => {
                let (path, query) = head
                    .target
                    .split_once('?')
                    .map_or((head.target.as_str(), None), |(p, q)| (p, Some(q)));
                // Both VS Code `agy --hub` and Desktop `language_server` call
                // GET /oauth2/v3/tokeninfo?access_token=<placeholder> with NO
                // Authorization header. Handle before Bearer verification.
                if head.method == "GET" && path == "/oauth2/v3/tokeninfo" {
                    let framing =
                        match parse_gateway_framing(&head.headers, GATEWAY_MAX_CONTROL_BYTES) {
                            Ok(framing) => framing,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                let reply = gateway_error_reply(status, reason);
                                log_event(format!(
                                    "gateway tokeninfo status={status} reason={reason}"
                                ));
                                let _ = write_reply(reader.get_mut(), &reply, true).await;
                                return Ok(());
                            }
                        };
                    let body = match read_gateway_body(
                        &mut reader,
                        &framing,
                        GATEWAY_MAX_CONTROL_BYTES,
                        AGY_BODY_TIMEOUT,
                    )
                    .await
                    {
                        Ok(body) => body,
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let reply = gateway_error_reply(status, reason);
                            log_event(format!("gateway tokeninfo status={status} reason={reason}"));
                            let _ = write_reply(reader.get_mut(), &reply, true).await;
                            return Ok(());
                        }
                    };
                    if !body.is_empty() {
                        let reply = gateway_error_reply(400, "unexpected_body");
                        log_event(
                            "gateway tokeninfo status=400 reason=unexpected_body".to_string(),
                        );
                        let _ = write_reply(reader.get_mut(), &reply, true).await;
                        return Ok(());
                    }
                    let token_ok = extract_single_tokeninfo_param(query).is_ok_and(|token| {
                        constant_time_eq(&token, gw.placeholder_access.expose())
                    });
                    let reply = if token_ok {
                        handle_gateway_tokeninfo(&gw)
                    } else {
                        gateway_error_reply(401, "invalid_bearer")
                    };
                    let close = client_close || reply.status != 200;
                    log_event(format!(
                        "gateway tokeninfo status={} reason={}",
                        reply.status, reply.reason
                    ));
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                if !verify_gateway_bearer(&head.headers, &gw) {
                    let reply = gateway_error_reply(401, "invalid_bearer");
                    log_event("gateway userinfo status=401 reason=invalid_bearer".to_string());
                    let _ = write_reply(reader.get_mut(), &reply, true).await;
                    return Ok(());
                }
                let reply = if head.method == "GET" && head.target == "/oauth2/v2/userinfo" {
                    handle_gateway_userinfo(&gw)
                } else {
                    gateway_error_reply(501, "antigravity_control_unsupported")
                };
                let close = client_close || reply.status != 200;
                log_event(format!(
                    "gateway userinfo status={} reason={}",
                    reply.status, reply.reason
                ));
                if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                    return Ok(());
                }
            }
            GatewayIntercept::CloudCode => {
                if !verify_gateway_bearer(&head.headers, &gw) {
                    let reply = gateway_error_reply(401, "invalid_bearer");
                    log_event("gateway cloudcode status=401 reason=invalid_bearer".to_string());
                    let _ = write_reply(reader.get_mut(), &reply, true).await;
                    return Ok(());
                }
                let cloud_path = head
                    .target
                    .split_once('?')
                    .map_or(head.target.as_str(), |(p, _)| p);
                if head.method == "GET"
                    && let Some((rpc_label, reason)) = match cloud_path {
                        "/v1internal/buildWithGooglePlugins" => {
                            Some(("buildWithGooglePlugins", "plugins_empty_ok"))
                        }
                        "/v1internal/cascadeNuxes" => Some(("cascadeNuxes", "nuxes_empty_ok")),
                        _ => None,
                    }
                {
                    let framing =
                        match parse_gateway_framing(&head.headers, GATEWAY_MAX_CONTROL_BYTES) {
                            Ok(framing) => framing,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                let reply = gateway_error_reply(status, reason);
                                log_event(format!(
                                    "gateway rpc={rpc_label} status={status} reason={reason}"
                                ));
                                let _ = write_reply(reader.get_mut(), &reply, true).await;
                                return Ok(());
                            }
                        };
                    if let Err(err) = read_gateway_body(
                        &mut reader,
                        &framing,
                        GATEWAY_MAX_CONTROL_BYTES,
                        AGY_BODY_TIMEOUT,
                    )
                    .await
                    {
                        let (status, reason) = err.status_and_reason();
                        let reply = gateway_error_reply(status, reason);
                        log_event(format!(
                            "gateway rpc={rpc_label} status={status} reason={reason}"
                        ));
                        let _ = write_reply(reader.get_mut(), &reply, true).await;
                        return Ok(());
                    }
                    let reply = Reply {
                        status: 200,
                        body: Zeroizing::new(b"{}".to_vec()),
                        retry_after: None,
                        reason,
                    };
                    log_event(format!(
                        "gateway rpc={rpc_label} status=200 reason={reason}"
                    ));
                    if write_reply(reader.get_mut(), &reply, client_close)
                        .await
                        .is_err()
                        || client_close
                    {
                        return Ok(());
                    }
                    continue;
                }
                if head.method == "POST"
                    && matches!(
                        cloud_path,
                        "/v1internal:fetchUserInfo" | "/v1internal:setUserSettings"
                    )
                {
                    let is_set = cloud_path == "/v1internal:setUserSettings";
                    let rpc_label = if is_set {
                        "setUserSettings"
                    } else {
                        "fetchUserInfo"
                    };
                    let framing =
                        match parse_gateway_framing(&head.headers, GATEWAY_MAX_CONTROL_BYTES) {
                            Ok(framing) => framing,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                let reply = gateway_error_reply(status, reason);
                                log_event(format!(
                                    "gateway rpc={rpc_label} status={status} reason={reason}"
                                ));
                                let _ = write_reply(reader.get_mut(), &reply, true).await;
                                return Ok(());
                            }
                        };
                    let body = match read_gateway_body(
                        &mut reader,
                        &framing,
                        GATEWAY_MAX_CONTROL_BYTES,
                        AGY_BODY_TIMEOUT,
                    )
                    .await
                    {
                        Ok(body) => body,
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let reply = gateway_error_reply(status, reason);
                            log_event(format!(
                                "gateway rpc={rpc_label} status={status} reason={reason}"
                            ));
                            let _ = write_reply(reader.get_mut(), &reply, true).await;
                            return Ok(());
                        }
                    };
                    let (resp_body, reason) = if is_set {
                        match build_set_user_settings_response(&body, framing.gzip) {
                            Ok(resp) => (resp, "set_user_settings_ok"),
                            Err(reason) => {
                                let reply = gateway_error_reply(400, reason);
                                log_event(format!(
                                    "gateway rpc={rpc_label} status=400 reason={reason}"
                                ));
                                let _ = write_reply(reader.get_mut(), &reply, true).await;
                                return Ok(());
                            }
                        }
                    } else {
                        (DEFAULT_USER_SETTINGS_JSON.to_vec(), "fetch_user_info_ok")
                    };
                    let reply = Reply {
                        status: 200,
                        body: Zeroizing::new(resp_body),
                        retry_after: None,
                        reason,
                    };
                    log_event(format!(
                        "gateway rpc={rpc_label} status=200 reason={reason}"
                    ));
                    if write_reply(reader.get_mut(), &reply, client_close)
                        .await
                        .is_err()
                        || client_close
                    {
                        return Ok(());
                    }
                    continue;
                }
                let Some(rpc) = classify_gateway_rpc(&head.method, &head.target) else {
                    let reply = gateway_error_reply(501, "antigravity_control_unsupported");
                    log_event(
                        "gateway cloudcode status=501 reason=antigravity_control_unsupported"
                            .to_string(),
                    );
                    let _ = write_reply(reader.get_mut(), &reply, true).await;
                    return Ok(());
                };
                let (limit, timeout_dur, rpc_label) = match rpc {
                    GatewayRpc::Generate => (
                        GATEWAY_MAX_GENERATE_BYTES,
                        GATEWAY_BODY_TIMEOUT,
                        "streamGenerateContent",
                    ),
                    GatewayRpc::Control(label) => {
                        (GATEWAY_MAX_CONTROL_BYTES, AGY_BODY_TIMEOUT, label)
                    }
                };
                let framing = match parse_gateway_framing(&head.headers, limit) {
                    Ok(framing) => framing,
                    Err(err) => {
                        let (status, reason) = err.status_and_reason();
                        let reply = gateway_error_reply(status, reason);
                        log_event(format!(
                            "gateway rpc={rpc_label} status={status} reason={reason}"
                        ));
                        let _ = write_reply(reader.get_mut(), &reply, true).await;
                        return Ok(());
                    }
                };
                let body = match read_gateway_body(&mut reader, &framing, limit, timeout_dur).await
                {
                    Ok(body) => body,
                    Err(err) => {
                        let (status, reason) = err.status_and_reason();
                        let reply = gateway_error_reply(status, reason);
                        log_event(format!(
                            "gateway rpc={rpc_label} status={status} reason={reason}"
                        ));
                        let _ = write_reply(reader.get_mut(), &reply, true).await;
                        return Ok(());
                    }
                };
                let should_close = forward_gateway_rpc(
                    reader.get_mut(),
                    &state,
                    &gw,
                    &head,
                    &framing,
                    body,
                    client_close,
                    rpc_label,
                )
                .await;
                if should_close {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "local_proxy_agy_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "local_proxy_agy_gateway_tests.rs"]
mod gateway_tests;
