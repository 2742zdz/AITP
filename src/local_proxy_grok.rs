//! Grok Transparent Local HTTPS Proxy entry point (`EntryPoint::Grok`).
//!
//! A dedicated loopback listener bound only in the default environment when
//! Grok Gateway mode is active (`grok-listener.json` + `grok-gateway.json`);
//! official `grok` CLI (and nothing else) is pointed at it via `HTTPS_PROXY`
//! and `GROK_EXTRA_CA_BUNDLE`, without ever modifying `cli_chat_proxy_base_url`
//! in `~/.grok/config.toml`.
//!
//! Routing table:
//! - `auth.x.ai:443`: MITM with the installation per-user CA; locally serves
//!   OIDC discovery, `/oauth2/token` (verifying `placeholder_refresh` in
//!   constant time, NEVER contacting upstream `auth.x.ai`), `/oauth2/userinfo`,
//!   and the authenticated readiness endpoint.
//! - `cli-chat-proxy.grok.com:443`: MITM with the installation per-user CA;
//!   every request verifies `Authorization: Bearer <placeholder_access>` in
//!   constant time:
//!   - `GET /v1/user` (with or without query): synthetic `GrokPro` response.
//!   - `POST /v1/traces`, `POST /v1/feedback`, `/v1/deployment/*`: dropped
//!     locally with `200 {}` (0 upstream hits).
//!   - `POST /v1/responses`, `POST /v1/chat/completions`, `POST /v1/messages`,
//!     `GET /v1/settings`, `GET /v1/models`, `GET /v1/models-v2`,
//!     `GET /v1/storage/limits`: forwarded to `<gateway_base_url>/grok/v1/...`
//!     with `Authorization: Bearer <gateway_api_key>`, `ClientProof`
//!     headers when enrolled, and strict allowlisted headers only.
//!   - All other paths on `cli-chat-proxy.grok.com`: fail closed (`404`).
//! - Telemetry & cloud side-channel domains (`api.mixpanel.com`,
//!   `api-js.mixpanel.com`, `decide.mixpanel.com`, `sentry.io`,
//!   `*.sentry.io`, `code.grok.com`, `grok.com`): refused at `CONNECT` with
//!   `403 Forbidden` (never decrypted).
//! - Local targets, certificate control host, plain HTTP, non-443 on
//!   intercepted hosts: refused (`403 Forbidden`).
//! - Other non-denied hosts: blind TCP tunnel through the program's egress
//!   policy.
//!
//! Logs name only enumerated labels, statuses, byte/chunk counts, and
//! durations — never tokens, API keys, URLs with secrets, headers, or bodies.
use super::*;
use crate::agy_credentials::constant_time_eq;
use crate::grok_gateway::{self as gw_store, GrokDesiredEndpoint, GrokMode, GrokReadiness};

pub(crate) const AUTH_HOST: &str = "auth.x.ai";
pub(crate) const CHAT_PROXY_HOST: &str = "cli-chat-proxy.grok.com";
pub(crate) const XAI_API_HOST: &str = "api.x.ai";

const DENY_EXACT_HOSTS: &[&str] = &[
    "api.mixpanel.com",
    "api-js.mixpanel.com",
    "decide.mixpanel.com",
    "sentry.io",
    "code.grok.com",
    "grok.com",
    "api2.cursor.sh",
    "api2direct.cursor.sh",
    "api3.cursor.sh",
];

const MAX_HEAD_BYTES: usize = 32 * 1024;
const MAX_HEADERS: usize = 64;
const MAX_FORM_BYTES: usize = 16 * 1024;
const MAX_INFERENCE_BODY_BYTES: usize = 64 * 1024 * 1024;
const MAX_CONTROL_BODY_BYTES: usize = 4 * 1024 * 1024;
const READ_CHUNK_BYTES: usize = 64 * 1024;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const CONTROL_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const INFERENCE_BODY_TIMEOUT: Duration = Duration::from_secs(600);
const TOKEN_EXPIRES_IN_SECS: u64 = 21_600;

const OAUTH_SCOPE: &str = "openid profile email offline_access grok-cli:access api:access conversations:read conversations:write workspaces:read workspaces:write";

const ALLOWED_OUTBOUND_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "accept-encoding",
    "user-agent",
    "x-grok-client-version",
    "x-grok-client-identifier",
    "x-grok-client-mode",
    "x-grok-conv-id",
    "x-grok-conv-group-id",
    "x-grok-session-id",
    "x-grok-req-id",
    "x-grok-turn-idx",
    "x-grok-agent-id",
    "x-grok-model-override",
    "x-grok-transient-retry",
    "x-grok-doom-loop-check",
];

/// Tests: every grok log line, for secret-leak scans.
#[cfg(test)]
pub(super) static LOG_CAPTURE: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn log_event(line: String) {
    #[cfg(test)]
    LOG_CAPTURE
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .push(line.clone());
    eprintln!("grok: {line}");
}

// ------------------------------------------------------------------ Activation & Lifecycle

fn any_grok_activation_file_present(dir: &std::path::Path) -> bool {
    [
        gw_store::LISTENER_FILE,
        gw_store::GATEWAY_FILE,
        gw_store::ENDPOINT_FILE,
    ]
    .iter()
    .any(|name| {
        !matches!(
            std::fs::symlink_metadata(dir.join(name)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound
        )
    })
}

pub(super) enum PreparedGrok {
    None,
    CleanupStale {
        dir: std::path::PathBuf,
    },
    Active {
        dir: std::path::PathBuf,
        activation: gw_store::ResolvedGrokActivation,
    },
}

pub(super) fn prepare_activation(env: &EnvContext) -> PreparedGrok {
    let Some(dir) = env.grok_root() else {
        return PreparedGrok::None;
    };
    // Zero side effects when Grok is unused.
    if !any_grok_activation_file_present(&dir) {
        return PreparedGrok::None;
    }
    let has_endpoint = !matches!(
        std::fs::symlink_metadata(dir.join(gw_store::ENDPOINT_FILE)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    );
    let activation = gw_store::resolve_activation(&dir);
    match activation {
        gw_store::ResolvedGrokActivation::AbsentOrDisabled
        | gw_store::ResolvedGrokActivation::Invalid(_) => {
            if let gw_store::ResolvedGrokActivation::Invalid(reason) = activation {
                log_event(format!("activation invalid reason={reason}"));
            }
            if has_endpoint {
                PreparedGrok::CleanupStale { dir }
            } else {
                PreparedGrok::None
            }
        }
        gw_store::ResolvedGrokActivation::Gateway { .. } => {
            PreparedGrok::Active { dir, activation }
        }
    }
}

pub(super) fn desired_endpoint(
    activation: &gw_store::ResolvedGrokActivation,
) -> Option<GrokDesiredEndpoint> {
    match activation {
        gw_store::ResolvedGrokActivation::Gateway {
            creds,
            config_digest,
            ..
        } => Some(GrokDesiredEndpoint {
            mode: GrokMode::Gateway,
            generation: creds.generation,
            config_digest: Some(config_digest.clone()),
        }),
        _ => None,
    }
}

struct GrokStaticRoute {
    generation: u64,
    config_digest: String,
    base_url: String,
    api_key: gw_store::Secret,
    upstream_route: UpstreamRoute,
}

enum EffectiveGrokRoute {
    Ready {
        base_url: String,
        api_key: Zeroizing<String>,
        egress: crate::upstream_proxy::EgressChoice,
        upstream_route: UpstreamRoute,
    },
    Unusable(&'static str),
}

/// Runtime state for Grok Transparent Proxy Mode.
///
/// `placeholder_refresh` and `placeholder_access` remain immutable for the
/// lifetime of a Gateway generation so running `grok` CLI sessions never
/// re-login; upstream `(base_url, api_key, egress)` and live `(generation,
/// config_digest)` are hot-reloaded dynamically from `route_runtime`
/// (`grok-providers.json`) when attached (`Cli::Multi`).
pub(super) struct GrokRuntime {
    pub(super) placeholder_refresh: gw_store::Secret,
    pub(super) placeholder_access: gw_store::Secret,
    startup: GrokStaticRoute,
    route_runtime: Option<Arc<crate::grok_providers::GrokRouteRuntime>>,
}

impl GrokRuntime {
    pub(super) fn new(creds: gw_store::GrokGatewayCredentials, config_digest: String) -> Self {
        Self::build(creds, config_digest, None)
    }

    pub(super) fn with_runtime(
        creds: gw_store::GrokGatewayCredentials,
        config_digest: String,
        route_runtime: Arc<crate::grok_providers::GrokRouteRuntime>,
    ) -> Self {
        Self::build(creds, config_digest, Some(route_runtime))
    }

    fn build(
        creds: gw_store::GrokGatewayCredentials,
        config_digest: String,
        route_runtime: Option<Arc<crate::grok_providers::GrokRouteRuntime>>,
    ) -> Self {
        let upstream_route = UpstreamRoute {
            base_url: creds.base_url.clone(),
            api_key: Zeroizing::new(creds.api_key.expose().to_string()),
            unusable: None,
        };
        Self {
            placeholder_refresh: creds.placeholder_refresh,
            placeholder_access: creds.placeholder_access,
            startup: GrokStaticRoute {
                generation: creds.generation,
                config_digest,
                base_url: creds.base_url,
                api_key: creds.api_key,
                upstream_route,
            },
            route_runtime,
        }
    }

    pub(super) fn route_runtime(&self) -> Option<&Arc<crate::grok_providers::GrokRouteRuntime>> {
        self.route_runtime.as_ref()
    }

    pub(super) fn configured_route(&self) -> Option<ConfiguredRoute> {
        match self.resolve_gateway_route() {
            EffectiveGrokRoute::Ready {
                base_url, api_key, ..
            } => Some(ConfiguredRoute { base_url, api_key }),
            EffectiveGrokRoute::Unusable(_) => None,
        }
    }

    pub(super) fn readiness(&self) -> Option<GrokReadiness> {
        if let Some(runtime) = &self.route_runtime {
            match runtime.snapshot() {
                crate::grok_providers::GrokResolvedRoute::Active(active) => {
                    return Some(GrokReadiness {
                        version: gw_store::LISTENER_VERSION,
                        mode: GrokMode::Gateway,
                        generation: active.generation,
                        config_digest: Some(active.config_digest.clone()),
                        unified_xai_api: true,
                    });
                }
                crate::grok_providers::GrokResolvedRoute::Broken(_) => {
                    return None;
                }
                crate::grok_providers::GrokResolvedRoute::Fallback => {}
            }
        }
        Some(GrokReadiness {
            version: gw_store::LISTENER_VERSION,
            mode: GrokMode::Gateway,
            generation: self.startup.generation,
            config_digest: Some(self.startup.config_digest.clone()),
            unified_xai_api: true,
        })
    }

    fn resolve_gateway_route(&self) -> EffectiveGrokRoute {
        if let Some(runtime) = &self.route_runtime {
            match runtime.snapshot() {
                crate::grok_providers::GrokResolvedRoute::Active(active) => {
                    let upstream_route = UpstreamRoute {
                        base_url: active.base_url.clone(),
                        api_key: active.api_key.clone(),
                        unusable: None,
                    };
                    return EffectiveGrokRoute::Ready {
                        base_url: active.base_url.clone(),
                        api_key: active.api_key.clone(),
                        egress: active.egress.clone(),
                        upstream_route,
                    };
                }
                crate::grok_providers::GrokResolvedRoute::Broken(_) => {
                    return EffectiveGrokRoute::Unusable("grok_provider_store_broken");
                }
                crate::grok_providers::GrokResolvedRoute::Fallback => {}
            }
        }
        EffectiveGrokRoute::Ready {
            base_url: self.startup.base_url.clone(),
            api_key: Zeroizing::new(self.startup.api_key.expose().to_string()),
            egress: crate::upstream_proxy::EgressChoice::Inherit,
            upstream_route: self.startup.upstream_route.clone(),
        }
    }
}

/// RAII lease ensuring an owning runtime unpublishes its own `owner_id` on
/// accept error, clean shutdown, or generation retirement.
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
            gw_store::unpublish_endpoint_if_owned(&self.dir, &self.owner_id);
        }
    }
}

impl Drop for EndpointLease {
    fn drop(&mut self) {
        self.release();
    }
}

pub(super) fn publish_or_degrade(
    dir: &std::path::Path,
    address: SocketAddr,
    main_listen: &str,
    desired: &GrokDesiredEndpoint,
    guard: Option<&generation::DesktopGuard>,
    grok_required: bool,
) -> Result<Option<EndpointLease>> {
    match gw_store::publish_endpoint_owned(dir, address, main_listen, desired, guard) {
        gw_store::PublishOutcome::Published { owner_id } => {
            Ok(Some(EndpointLease::new(dir.to_path_buf(), owner_id)))
        }
        gw_store::PublishOutcome::Superseded => {
            if grok_required {
                bail!("standalone Grok listener superseded during startup");
            }
            eprintln!("grok listener superseded during startup");
            Ok(None)
        }
        gw_store::PublishOutcome::Failed => {
            if grok_required {
                bail!("standalone Grok listener endpoint publication failed");
            }
            Ok(None)
        }
    }
}

/// Binds the Grok loopback listener: reuses the previously published port when
/// free and not reserved, else binds an ephemeral loopback port outside
/// `reserved`.
pub(super) async fn bind_listener(dir: &std::path::Path, reserved: &[u16]) -> Result<TcpListener> {
    let preferred = gw_store::read_endpoint(dir)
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
            .context("failed to bind the grok listener")?;
        if !reserved.contains(&listener.local_addr()?.port()) {
            return Ok(listener);
        }
    }
    bail!("no free port for the grok listener outside the reserved proxy ports")
}

// ------------------------------------------------------------------ Routing

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GrokIntercept {
    Auth,
    ChatProxy,
    XaiApi,
}

impl GrokIntercept {
    fn host(self) -> &'static str {
        match self {
            Self::Auth => AUTH_HOST,
            Self::ChatProxy => CHAT_PROXY_HOST,
            Self::XaiApi => XAI_API_HOST,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GrokRoute {
    Intercept(GrokIntercept),
    Tunnel,
    Deny,
}

fn is_sentry_host(host: &str) -> bool {
    host == "sentry.io"
        || host.ends_with(".ingest.sentry.io")
        || host.ends_with(".ingest.us.sentry.io")
        || host.ends_with(".ingest.de.sentry.io")
        || host.ends_with(".sentry.io")
}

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

/// CONNECT routing table for canonical `host`:`port`.
pub(super) fn grok_route(host: &str, port: u16) -> GrokRoute {
    if host.is_empty() || host == CERTIFICATE_CONTROL_HOST.get() || is_local_target(host) {
        return GrokRoute::Deny;
    }
    if DENY_EXACT_HOSTS.contains(&host) || is_sentry_host(host) {
        return GrokRoute::Deny;
    }
    match host {
        AUTH_HOST => {
            if port == 443 {
                GrokRoute::Intercept(GrokIntercept::Auth)
            } else {
                GrokRoute::Deny
            }
        }
        CHAT_PROXY_HOST => {
            if port == 443 {
                GrokRoute::Intercept(GrokIntercept::ChatProxy)
            } else {
                GrokRoute::Deny
            }
        }
        XAI_API_HOST => {
            if port == 443 {
                GrokRoute::Intercept(GrokIntercept::XaiApi)
            } else {
                GrokRoute::Deny
            }
        }
        _ => GrokRoute::Tunnel,
    }
}

// ------------------------------------------------------------------ Wire Parsing

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

#[derive(Debug, PartialEq, Eq)]
enum HeadError {
    Idle,
    Malformed(&'static str),
    Timeout,
}

fn is_token_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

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

async fn read_head<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    wait: Duration,
) -> std::result::Result<Head, HeadError> {
    let deadline = tokio::time::Instant::now() + wait;
    match timeout_at(deadline, reader.fill_buf()).await {
        Ok(Ok(bytes)) if !bytes.is_empty() => {}
        _ => return Err(HeadError::Idle),
    }
    let parse = async {
        let mut budget = MAX_HEAD_BYTES;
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

struct RequestFraming {
    gzip: bool,
    chunked: bool,
    content_length: Option<usize>,
    connection_tokens: Vec<String>,
}

fn parse_framing(
    headers: &[(String, String)],
    limit: usize,
) -> std::result::Result<RequestFraming, BodyReadError> {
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
                return Ok(RequestFraming {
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
    Ok(RequestFraming {
        gzip,
        chunked: false,
        content_length,
        connection_tokens,
    })
}

async fn read_body<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    framing: &RequestFraming,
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
    let mut body = Vec::with_capacity(expected.min(READ_CHUNK_BYTES));
    let mut remaining = expected;
    let mut scratch = vec![0u8; READ_CHUNK_BYTES];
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
    let mut scratch = vec![0u8; READ_CHUNK_BYTES];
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

// ------------------------------------------------------------------ Responses

struct Reply {
    status: u16,
    body: Zeroizing<Vec<u8>>,
    reason: &'static str,
}

impl Reply {
    fn json(status: u16, value: Value, reason: &'static str) -> Self {
        Self {
            status,
            body: Zeroizing::new(serde_json::to_vec(&value).unwrap_or_default()),
            reason,
        }
    }

    fn error(status: u16, reason: &'static str) -> Self {
        Self::json(
            status,
            json!({
                "error": {
                    "code": status,
                    "message": reason,
                }
            }),
            reason,
        )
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

fn has_state_token(headers: &[(String, String)], ca_key_pem: &str) -> bool {
    let path = gw_store::grok_readiness_path();
    let expected = crate::local_proxy::local_path_token(&path, ca_key_pem);
    match header_values(headers, crate::local_proxy::STATE_TOKEN_HEADER).as_slice() {
        [value] => constant_time_eq(value.trim(), &expected),
        _ => false,
    }
}

fn verify_placeholder_bearer(headers: &[(String, String)], gw: &GrokRuntime) -> bool {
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

fn verify_unified_api_key_bearer(headers: &[(String, String)], gw: &GrokRuntime) -> bool {
    let values = header_values(headers, "authorization");
    let [raw] = values.as_slice() else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    let expected = gw_store::unified_api_key_for_placeholder(gw.placeholder_access.expose());
    scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && constant_time_eq(token, expected.as_str())
}

// ------------------------------------------------------------------ Connection Entry

pub(super) async fn serve_connection(state: Arc<State>, stream: TcpStream) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let head = match until_retired(&state, read_head(&mut reader, HEADER_READ_TIMEOUT)).await {
        Some(Ok(head)) => head,
        _ => return Ok(()),
    };
    if state.is_retired() {
        return Ok(());
    }
    if head.method != "CONNECT" {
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
    let Some(gw) = state.grok.as_ref().map(Arc::clone) else {
        return refuse(&mut stream, "not_enabled").await;
    };
    match grok_route(&host, port) {
        GrokRoute::Deny => refuse(&mut stream, "denied_host").await,
        GrokRoute::Tunnel => tunnel(&state, stream, &host, port).await,
        GrokRoute::Intercept(intercept) => {
            let hosts = header_values(&head.headers, "host");
            let same =
                matches!(hosts.as_slice(), [value] if connect_host_matches(value, &host, port));
            if !same
                || !head
                    .target
                    .eq_ignore_ascii_case(&format!("{}:443", intercept.host()))
            {
                log_event("connect reason=host_mismatch".to_string());
                return Ok(());
            }
            serve_intercepted_host(state, gw, intercept, stream).await
        }
    }
}

fn connect_host_matches(host_header: &str, expected_host: &str, expected_port: u16) -> bool {
    let trimmed = host_header.trim();
    if let Ok((named, named_port)) = split_host_port(trimmed) {
        return canonical_host(&named) == expected_host && named_port == expected_port;
    }
    // Node.js undici (used by unified grok's cursor-worker) omits `:443` in
    // the CONNECT Host header (`CONNECT api.x.ai:443` + `host: api.x.ai`).
    expected_port == 443
        && !trimmed.contains(':')
        && !trimmed.is_empty()
        && canonical_host(trimmed) == expected_host
}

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

// ------------------------------------------------------------------ auth.x.ai Handlers

fn handle_oidc_discovery() -> Reply {
    Reply::json(
        200,
        json!({
            "issuer": "https://auth.x.ai",
            "authorization_endpoint": "https://auth.x.ai/oauth2/authorize",
            "device_authorization_endpoint": "https://auth.x.ai/oauth2/device/authorize",
            "token_endpoint": "https://auth.x.ai/oauth2/token",
            "userinfo_endpoint": "https://auth.x.ai/oauth2/userinfo",
            "jwks_uri": "https://auth.x.ai/.well-known/jwks.json",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none"],
        }),
        "oidc_discovery_ok",
    )
}

fn handle_oauth_token(headers: &[(String, String)], body: &[u8], gw: &GrokRuntime) -> Reply {
    for refused in ["content-encoding", "expect", "transfer-encoding"] {
        if !header_values(headers, refused).is_empty() {
            return Reply::json(400, json!({"error": "invalid_request"}), "header_refused");
        }
    }
    match header_values(headers, "content-type").as_slice() {
        [value] if form_content_type(value) => {}
        _ => {
            return Reply::json(400, json!({"error": "invalid_request"}), "content_type");
        }
    }
    let fields = match parse_form(body) {
        Ok(fields) => fields,
        Err(reason) => return Reply::json(400, json!({"error": "invalid_request"}), reason),
    };
    let get = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
    };
    match get("grant_type").as_deref().map(String::as_str) {
        Some("refresh_token") => {}
        _ => {
            return Reply::json(400, json!({"error": "invalid_grant"}), "unsupported_grant");
        }
    }
    let Some(refresh_token) = get("refresh_token").filter(|v| !v.is_empty()) else {
        return Reply::json(
            400,
            json!({"error": "invalid_grant"}),
            "missing_refresh_token",
        );
    };
    if !constant_time_eq(&refresh_token, gw.placeholder_refresh.expose()) {
        return Reply::json(
            400,
            json!({"error": "invalid_grant"}),
            "invalid_refresh_token",
        );
    }
    Reply::json(
        200,
        json!({
            "access_token": gw.placeholder_access.expose(),
            "refresh_token": gw.placeholder_refresh.expose(),
            "token_type": "Bearer",
            "expires_in": TOKEN_EXPIRES_IN_SECS,
            "scope": OAUTH_SCOPE,
        }),
        "token_ok",
    )
}

fn handle_oauth_userinfo(headers: &[(String, String)], gw: &GrokRuntime) -> Reply {
    if !verify_placeholder_bearer(headers, gw) {
        return Reply::error(401, "invalid_bearer");
    }
    Reply::json(
        200,
        json!({
            "sub": gw_store::PLACEHOLDER_SUBJECT,
            "name": "Grok User",
        }),
        "userinfo_ok",
    )
}

// ------------------------------------------------------------------ cli-chat-proxy.grok.com Dispatch

enum ChatProxyRoute {
    SyntheticUser,
    SyntheticApiKey,
    LocalDrop(&'static str),
    Forward {
        method: reqwest::Method,
        label: &'static str,
        max_body: usize,
        timeout: Duration,
    },
}

fn classify_chat_proxy_route(
    intercept: GrokIntercept,
    method: &str,
    path: &str,
) -> Option<ChatProxyRoute> {
    match (intercept, method, path) {
        (GrokIntercept::ChatProxy, "GET", "/v1/user") => Some(ChatProxyRoute::SyntheticUser),
        (GrokIntercept::XaiApi, "GET", "/v1/api-key") => Some(ChatProxyRoute::SyntheticApiKey),
        (_, "POST", "/v1/traces") => Some(ChatProxyRoute::LocalDrop("traces")),
        (_, "POST", "/v1/feedback") => Some(ChatProxyRoute::LocalDrop("feedback")),
        (GrokIntercept::ChatProxy, "GET" | "POST", p)
            if p == "/v1/deployment" || p.starts_with("/v1/deployment/") =>
        {
            Some(ChatProxyRoute::LocalDrop("deployment"))
        }
        (_, "POST", "/v1/responses") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::POST,
            label: "responses",
            max_body: MAX_INFERENCE_BODY_BYTES,
            timeout: INFERENCE_BODY_TIMEOUT,
        }),
        (_, "POST", "/v1/chat/completions") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::POST,
            label: "chat_completions",
            max_body: MAX_INFERENCE_BODY_BYTES,
            timeout: INFERENCE_BODY_TIMEOUT,
        }),
        (_, "POST", "/v1/messages") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::POST,
            label: "messages",
            max_body: MAX_INFERENCE_BODY_BYTES,
            timeout: INFERENCE_BODY_TIMEOUT,
        }),
        (_, "GET", "/v1/settings") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::GET,
            label: "settings",
            max_body: MAX_CONTROL_BODY_BYTES,
            timeout: CONTROL_BODY_TIMEOUT,
        }),
        (_, "GET", "/v1/models") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::GET,
            label: "models",
            max_body: MAX_CONTROL_BODY_BYTES,
            timeout: CONTROL_BODY_TIMEOUT,
        }),
        (_, "GET", "/v1/models-v2") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::GET,
            label: "models_v2",
            max_body: MAX_CONTROL_BODY_BYTES,
            timeout: CONTROL_BODY_TIMEOUT,
        }),
        (_, "GET", "/v1/storage/limits") => Some(ChatProxyRoute::Forward {
            method: reqwest::Method::GET,
            label: "storage_limits",
            max_body: MAX_CONTROL_BODY_BYTES,
            timeout: CONTROL_BODY_TIMEOUT,
        }),
        _ => None,
    }
}

fn synthetic_api_key_reply() -> Reply {
    Reply::json(
        200,
        json!({
            "redacted_api_key": "xai-***",
            "user_id": gw_store::PLACEHOLDER_SUBJECT,
            "name": "grok-local-proxy",
            "team_id": "local",
            "acls": ["api-key:model:*"],
            "api_key_blocked": false,
            "team_blocked": false,
            "disabled": false,
        }),
        "synthetic_api_key_ok",
    )
}

fn synthetic_user_reply() -> Reply {
    Reply::json(
        200,
        json!({
            "userId": gw_store::PLACEHOLDER_SUBJECT,
            "subscriptionTier": "GrokPro",
            "hasGrokCodeAccess": true,
            "codingDataRetentionOptOut": true,
            "userBlockedReason": null,
        }),
        "synthetic_user_ok",
    )
}

#[allow(clippy::too_many_arguments)]
async fn forward_to_gateway<W: AsyncWrite + Unpin>(
    writer: &mut W,
    state: &State,
    gw: &GrokRuntime,
    method: reqwest::Method,
    head: &Head,
    framing: &RequestFraming,
    body: Vec<u8>,
    close: bool,
    label: &'static str,
    timeout_dur: Duration,
) -> bool {
    let started = Instant::now();
    let (base_url, api_key, egress, upstream_route) = match gw.resolve_gateway_route() {
        EffectiveGrokRoute::Ready {
            base_url,
            api_key,
            egress,
            upstream_route,
        } => (base_url, api_key, egress, upstream_route),
        EffectiveGrokRoute::Unusable(reason) => {
            let reply = Reply::error(502, reason);
            log_event(format!("gateway route={label} status=502 reason={reason}"));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let Ok(url) = Url::parse(&format!("{base_url}/grok{}", head.target)) else {
        let reply = Reply::error(502, "invalid_upstream_url");
        log_event(format!(
            "gateway route={label} status=502 reason=invalid_upstream_url"
        ));
        let _ = write_reply(writer, &reply, true).await;
        return true;
    };
    let client = match state.http.for_url_with(url.as_str(), &egress).await {
        Ok(client) => client,
        Err(_) => {
            let reply = Reply::error(502, "upstream_route");
            log_event(format!(
                "gateway route={label} status=502 reason=upstream_route ms={}",
                started.elapsed().as_millis()
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let mut builder = client
        .request(method.clone(), url.as_str())
        .timeout(timeout_dur);
    for (name, value) in &head.headers {
        let lower = name.to_ascii_lowercase();
        if !ALLOWED_OUTBOUND_HEADERS.contains(&lower.as_str()) {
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
    if !body.is_empty() || method == reqwest::Method::POST {
        builder = builder.body(body);
    }

    let mut request = match builder.build() {
        Ok(request) => request,
        Err(_) => {
            let reply = Reply::error(502, "upstream_build");
            log_event(format!(
                "gateway route={label} status=502 reason=upstream_build"
            ));
            let _ = write_reply(writer, &reply, true).await;
            return true;
        }
    };
    let signed_target = gateway::wire_target(request.url());
    for (name, value) in state.gateway_signature(
        Transport::Http,
        &upstream_route,
        method.as_str(),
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
            let reply = Reply::error(502, "upstream_network");
            log_event(format!(
                "gateway route={label} status=502 reason=upstream_network ms={}",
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
                "gateway route={label} status={status} bytes={} chunks={} ms={}",
                outcome.response_bytes,
                outcome.chunks,
                started.elapsed().as_millis()
            ));
            close
        }
        Err(_) => {
            log_event(format!(
                "gateway route={label} status={status} reason=stream_interrupted ms={}",
                started.elapsed().as_millis()
            ));
            true
        }
    }
}

// ------------------------------------------------------------------ TLS MITM Loop

async fn serve_intercepted_host(
    state: Arc<State>,
    gw: Arc<GrokRuntime>,
    intercept: GrokIntercept,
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
        log_event("tls reason=handshake_failed".to_string());
        return Ok(());
    };
    let sni = tls
        .get_ref()
        .1
        .server_name()
        .is_some_and(|name| canonical_host(name) == expected_host);
    if !sni {
        log_event("tls reason=sni_mismatch".to_string());
        return Ok(());
    }
    let mut reader = BufReader::new(tls);
    loop {
        let head = match until_retired(&state, read_head(&mut reader, HEADER_READ_TIMEOUT)).await {
            None | Some(Err(HeadError::Idle)) => return Ok(()),
            Some(Err(HeadError::Malformed(reason))) => {
                let reply = Reply::error(400, reason);
                log_event(format!("request status=400 reason={reason}"));
                let _ = write_reply(reader.get_mut(), &reply, true).await;
                return Ok(());
            }
            Some(Err(HeadError::Timeout)) => {
                let _ = write_reply(reader.get_mut(), &Reply::error(408, "timeout"), true).await;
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
            let reply = Reply::error(400, "host_mismatch");
            log_event("request status=400 reason=host_mismatch".to_string());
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
        let path = head
            .target
            .split_once('?')
            .map_or(head.target.as_str(), |(p, _)| p);

        match intercept {
            GrokIntercept::Auth => {
                // 1. Authenticated readiness endpoint.
                if head.method == "GET"
                    && head.target == gw_store::grok_readiness_path()
                    && has_state_token(&head.headers, &state.ca_key_pem)
                    && is_empty_declared_body(&head.headers)
                {
                    let (reply, close) = match gw.readiness() {
                        Some(readiness) => (
                            Reply {
                                status: 200,
                                body: Zeroizing::new(
                                    serde_json::to_vec(&readiness).unwrap_or_default(),
                                ),
                                reason: "readiness_ok",
                            },
                            client_close,
                        ),
                        None => {
                            log_event(
                                "readiness status=503 reason=grok_provider_store_broken"
                                    .to_string(),
                            );
                            (Reply::error(503, "grok_provider_store_broken"), true)
                        }
                    };
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                // 2. OIDC discovery.
                if head.method == "GET" && path == "/.well-known/openid-configuration" {
                    let framing = match parse_framing(&head.headers, MAX_CONTROL_BODY_BYTES) {
                        Ok(f) => f,
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                    };
                    if let Err(err) = read_body(
                        &mut reader,
                        &framing,
                        MAX_CONTROL_BODY_BYTES,
                        CONTROL_BODY_TIMEOUT,
                    )
                    .await
                    {
                        let (status, reason) = err.status_and_reason();
                        let _ = write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                            .await;
                        return Ok(());
                    }
                    let reply = handle_oidc_discovery();
                    log_event(format!(
                        "auth status={} reason={}",
                        reply.status, reply.reason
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
                // 3. OAuth2 token refresh.
                if head.method == "POST" && path == "/oauth2/token" {
                    let framing = match parse_framing(&head.headers, MAX_FORM_BYTES) {
                        Ok(f) => f,
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                    };
                    let body = match read_body(
                        &mut reader,
                        &framing,
                        MAX_FORM_BYTES,
                        CONTROL_BODY_TIMEOUT,
                    )
                    .await
                    {
                        Ok(b) => Zeroizing::new(b),
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                    };
                    let reply = handle_oauth_token(&head.headers, &body, &gw);
                    log_event(format!(
                        "auth token status={} reason={}",
                        reply.status, reply.reason
                    ));
                    let close = client_close || reply.status != 200;
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                // 4. OAuth2 userinfo.
                if head.method == "GET" && path == "/oauth2/userinfo" {
                    let framing = match parse_framing(&head.headers, MAX_CONTROL_BODY_BYTES) {
                        Ok(f) => f,
                        Err(err) => {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                    };
                    if let Err(err) = read_body(
                        &mut reader,
                        &framing,
                        MAX_CONTROL_BODY_BYTES,
                        CONTROL_BODY_TIMEOUT,
                    )
                    .await
                    {
                        let (status, reason) = err.status_and_reason();
                        let _ = write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                            .await;
                        return Ok(());
                    }
                    let reply = handle_oauth_userinfo(&head.headers, &gw);
                    log_event(format!(
                        "auth userinfo status={} reason={}",
                        reply.status, reply.reason
                    ));
                    let close = client_close || reply.status != 200;
                    if write_reply(reader.get_mut(), &reply, close).await.is_err() || close {
                        return Ok(());
                    }
                    continue;
                }
                // 5. Fail closed on everything else.
                let reply = Reply::error(404, "grok_auth_route_unsupported");
                log_event("auth status=404 reason=grok_auth_route_unsupported".to_string());
                let _ = write_reply(reader.get_mut(), &reply, true).await;
                return Ok(());
            }
            GrokIntercept::ChatProxy | GrokIntercept::XaiApi => {
                let (log_prefix, auth_ok) = match intercept {
                    GrokIntercept::ChatProxy => {
                        ("chat_proxy", verify_placeholder_bearer(&head.headers, &gw))
                    }
                    GrokIntercept::XaiApi => {
                        ("xai_api", verify_unified_api_key_bearer(&head.headers, &gw))
                    }
                    GrokIntercept::Auth => unreachable!(),
                };
                if !auth_ok {
                    let reply = Reply::error(401, "invalid_bearer");
                    log_event(format!("{log_prefix} status=401 reason=invalid_bearer"));
                    let _ = write_reply(reader.get_mut(), &reply, true).await;
                    return Ok(());
                }
                let Some(route) = classify_chat_proxy_route(intercept, &head.method, path) else {
                    let reply = Reply::error(404, "grok_route_unsupported");
                    log_event(format!(
                        "{log_prefix} status=404 reason=grok_route_unsupported"
                    ));
                    let _ = write_reply(reader.get_mut(), &reply, true).await;
                    return Ok(());
                };
                match route {
                    ChatProxyRoute::SyntheticUser | ChatProxyRoute::SyntheticApiKey => {
                        let framing = match parse_framing(&head.headers, MAX_CONTROL_BODY_BYTES) {
                            Ok(f) => f,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                let _ = write_reply(
                                    reader.get_mut(),
                                    &Reply::error(status, reason),
                                    true,
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        if let Err(err) = read_body(
                            &mut reader,
                            &framing,
                            MAX_CONTROL_BODY_BYTES,
                            CONTROL_BODY_TIMEOUT,
                        )
                        .await
                        {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                        let (route_name, reply) = match route {
                            ChatProxyRoute::SyntheticUser => ("user", synthetic_user_reply()),
                            ChatProxyRoute::SyntheticApiKey => {
                                ("api_key", synthetic_api_key_reply())
                            }
                            _ => unreachable!(),
                        };
                        log_event(format!(
                            "{log_prefix} route={route_name} status=200 reason={}",
                            reply.reason
                        ));
                        if write_reply(reader.get_mut(), &reply, client_close)
                            .await
                            .is_err()
                            || client_close
                        {
                            return Ok(());
                        }
                    }
                    ChatProxyRoute::LocalDrop(label) => {
                        let framing = match parse_framing(&head.headers, MAX_CONTROL_BODY_BYTES) {
                            Ok(f) => f,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                let _ = write_reply(
                                    reader.get_mut(),
                                    &Reply::error(status, reason),
                                    true,
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        if let Err(err) = read_body(
                            &mut reader,
                            &framing,
                            MAX_CONTROL_BODY_BYTES,
                            CONTROL_BODY_TIMEOUT,
                        )
                        .await
                        {
                            let (status, reason) = err.status_and_reason();
                            let _ =
                                write_reply(reader.get_mut(), &Reply::error(status, reason), true)
                                    .await;
                            return Ok(());
                        }
                        let reply = Reply::json(200, json!({}), "local_drop_ok");
                        log_event(format!(
                            "chat_proxy route={label} status=200 reason=local_drop_ok"
                        ));
                        if write_reply(reader.get_mut(), &reply, client_close)
                            .await
                            .is_err()
                            || client_close
                        {
                            return Ok(());
                        }
                    }
                    ChatProxyRoute::Forward {
                        method,
                        label,
                        max_body,
                        timeout: timeout_dur,
                    } => {
                        let framing = match parse_framing(&head.headers, max_body) {
                            Ok(f) => f,
                            Err(err) => {
                                let (status, reason) = err.status_and_reason();
                                log_event(format!(
                                    "gateway route={label} status={status} reason={reason}"
                                ));
                                let _ = write_reply(
                                    reader.get_mut(),
                                    &Reply::error(status, reason),
                                    true,
                                )
                                .await;
                                return Ok(());
                            }
                        };
                        let body =
                            match read_body(&mut reader, &framing, max_body, timeout_dur).await {
                                Ok(b) => b,
                                Err(err) => {
                                    let (status, reason) = err.status_and_reason();
                                    log_event(format!(
                                        "gateway route={label} status={status} reason={reason}"
                                    ));
                                    let _ = write_reply(
                                        reader.get_mut(),
                                        &Reply::error(status, reason),
                                        true,
                                    )
                                    .await;
                                    return Ok(());
                                }
                            };
                        let should_close = forward_to_gateway(
                            reader.get_mut(),
                            &state,
                            &gw,
                            method,
                            &head,
                            &framing,
                            body,
                            client_close,
                            label,
                            timeout_dur,
                        )
                        .await;
                        if should_close {
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "local_proxy_grok_tests.rs"]
mod tests;
