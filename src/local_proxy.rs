use anyhow::{Context, Result, bail};
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use reqwest::{Method, StatusCode};
use rustls::ServerConfig;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, timeout_at};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header::{HeaderName, HeaderValue};
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::{Connector, client_async_tls_with_config};
use url::Url;
use zeroize::Zeroizing;

#[path = "local_proxy_auth.rs"]
mod auth;
#[path = "local_proxy_claude.rs"]
mod claude_desktop;
#[cfg(test)]
#[path = "local_proxy_ingress_tests.rs"]
mod ingress_tests;
#[cfg(test)]
#[path = "provider_ingress_tests.rs"]
mod provider_ingress_tests;

use crate::brand::{BRAND, Brand};
use crate::env_context::EnvContext;
use crate::gateway::{
    self, ConfiguredRoute, GatewayExtension, GatewayHttp, GatewaySession, GatewayStart,
    NativeChatProtocol, SignInput, Transport,
};
use crate::provider_profiles::MainDecision;
use crate::upstream_proxy::{HttpClients, Snapshot, UpstreamProxy};
use crate::upstream_tls;
use auth::*;

const ANTHROPIC_HOST: &str = "api.anthropic.com";
const OPENAI_HOST: &str = "api.openai.com";
const CHATGPT_HOST: &str = "chatgpt.com";
// Packaged Windows Desktop 26.908.4834.0 also uses this authenticated
// control-plane alias. Treat it exactly like chatgpt.com: falling through to
// a direct CONNECT bypasses the local sidecars and fails on networks which
// require this proxy's routing.
const CHAT_OPENAI_HOST: &str = "chat.openai.com";
// The packaged Desktop currently uses this host for authenticated Web/Wham
// control-plane calls. It must receive the same local MITM/sidecar treatment
// as chatgpt.com; otherwise CONNECT falls through to the real provider with
// the local placeholder and the app appears logged out.
const CHATGPT_AUX_HOST: &str = "ab.chatgpt.com";
pub(crate) const CERTIFICATE_CONTROL_HOST: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.certificates.control_host);
// Third-party telemetry and error-reporting intake hosts that the local proxy
// refuses with 403 before any upstream connect.  Exact hosts must be measured
// from the clients this program launches; the Sentry suffixes generalise measured
// (and bundle-extracted) per-organisation ingest hosts.  Only hosts serving
// nothing but event/log/crash ingestion belong here; feature-gate hosts (Statsig,
// GrowthBook), auth, update, GitHub and shared CDN hosts must never be added.
// Hosts are canonical (lowercase, no trailing dot).
const TELEMETRY_DENY_EXACT_HOSTS: &[&str] = &[
    // Claude Code Datadog log intake (measured, telemetry env unset).
    "http-intake.logs.us5.datadoghq.com",
    "browser-intake-us5-datadoghq.com",
];
// Sentry event/envelope/minidump ingestion.  The per-organisation label
// (`o33249` for Codex Desktop, `o1158394` for Claude Code) is the only part
// that varies, so these are matched as label-boundary suffixes.  sentry.io
// itself, docs, and `mcp.sentry.dev` stay reachable.
const TELEMETRY_DENY_HOST_SUFFIXES: &[&str] = &[".ingest.sentry.io", ".ingest.us.sentry.io"];
pub(crate) const CERTIFICATE_SPKI_HEADER: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.certificates.spki_header);
const CHATGPT_CHAT_PASSTHROUGH_ENV: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.env.chatgpt_chat_passthrough);
const DESKTOP_EMAIL: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.placeholders.desktop_email);
const DESKTOP_STATSIG_MAX_REQUEST_BYTES: usize = 1024 * 1024;
// Codex Desktop 26.908.4834.0 / Statsig JS 3.33.4 gates bundled locale
// messages behind layer 72216192. Keep this local bootstrap deliberately
// narrow: it enables i18n and, unless disabled, Desktop browser and Computer
// Use control. It does not opt the synthetic local identity into unrelated
// hosted experiments or send it to the Statsig control plane.
const DESKTOP_STATSIG_LOCAL_TEMPLATE: &str = r#"{"feature_gates":{},"dynamic_configs":{},"layer_configs":{"72216192":{"name":"72216192","value":{"enable_i18n":true},"rule_id":"@@ID@@-i18n","secondary_exposures":[],"is_user_in_experiment":false,"is_experiment_active":false,"allocated_experiment_name":"","explicit_parameters":["enable_i18n"],"undelegated_secondary_exposures":[]}},"has_updates":true,"time":0,"user":{"userID":"@@ID@@-proxy-user","customIDs":{"stableID":"@@ID@@-proxy"}}}"#;
/// The local Statsig bootstrap with the brand's synthetic identifiers.
static DESKTOP_STATSIG_LOCAL_PAYLOAD: LazyLock<String> =
    LazyLock::new(|| desktop_statsig_local_payload(crate::brand::brand()));
// Desktop only offers its node_repl control tools to a thread when one of
// these Statsig gates is on; with none of them the model sees no browser or
// Computer Use tool at all. 410262010 = in-app browser, 410065390 = Chrome/Edge
// through the extension (otherwise greyed out as "disabled by your
// organization or unavailable in your region"), 1506311413 = Computer Use,
// 1892382740 = the cua_repl runtime ("tinysky") that Windows Computer Use
// runs on, 1146407612 = MCP-app pages in the in-app browser. A real consumer
// login on Desktop 26.1013 ended up with the matching backends
// (chrome,iab,mcpapps) and tinysky on. All of them run locally (native
// messaging / pipes), so model traffic stays on the proxied app-server and
// needs no ChatGPT browser login.
const DESKTOP_CONTROL_GATES: [&str; 5] = [
    "410262010",
    "410065390",
    "1506311413",
    "1892382740",
    "1146407612",
];
const DESKTOP_BROWSER_USE_ENV: crate::brand::BrandValue<&'static str> =
    crate::brand::BrandValue(|brand| brand.env.desktop_browser_use);
static DESKTOP_STATSIG_BROWSER_PAYLOAD: LazyLock<String> = LazyLock::new(|| {
    desktop_statsig_base(crate::brand::brand(), DesktopFeatures { browser_use: true }).to_string()
});
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(600);
// Match the Gateway's default ingress ceiling. Buffer only bytes received,
// never allocate the client-declared length before the upload arrives.
const MAX_REQUEST_BODY_BYTES: usize = 256 * 1024 * 1024;
const MAX_HEADER_LINE: usize = 32 * 1024;
const MAX_HEADER_BYTES: usize = 256 * 1024;
const MAX_CHAT_INIT_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_DESKTOP_STATE_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
struct RequestReadFailure(StatusCode);

impl std::fmt::Display for RequestReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for RequestReadFailure {}

fn request_read_error_status(error: &anyhow::Error) -> StatusCode {
    error
        .downcast_ref::<RequestReadFailure>()
        .map_or(StatusCode::BAD_REQUEST, |failure| failure.0)
}

// Service-managed stdout/stderr is the primary diagnostic stream on all
// supported platforms. Keep every proxy line timestamped consistently; this
// is especially important for macOS/Windows file logs, where the service
// manager does not add journal timestamps.
macro_rules! eprintln {
    ($($arg:tt)*) => {
        match crate::local_proxy::generation::log_tag() {
            // The single service: which environment's line.
            Some(tag) => ::std::eprintln!(
                "[{}] [env={tag}] {}",
                chrono::Utc::now().to_rfc3339(),
                format_args!($($arg)*)
            ),
            None => ::std::eprintln!(
                "[{}] {}",
                chrono::Utc::now().to_rfc3339(),
                format_args!($($arg)*)
            ),
        }
    };
}

/// One environment's proxy generation in the single service (declared
/// after the log macro, which it uses).
#[path = "local_proxy_generation.rs"]
pub(crate) mod generation;

/// AITP only: the agy (Antigravity CLI) entry point (declared after the log
/// macro, which it uses).
#[path = "local_proxy_agy.rs"]
pub(crate) mod agy;

/// Grok Transparent Local HTTPS Proxy entry point (declared after the log
/// macro, which it uses).
#[path = "local_proxy_grok.rs"]
pub(crate) mod grok;

#[derive(Clone)]
pub struct Config {
    pub listen: String,
    pub base_url: String,
    pub api_key: String,
    pub claude: Option<RouteConfig>,
    pub codex: Option<RouteConfig>,
    pub ca_cert_pem: String,
    pub ca_key_pem: String,
    pub verbose: bool,
    pub chatgpt_chat_passthrough: bool,
    /// Lets Desktop control its in-app browser, the user's browser through the
    /// official extension, and other apps through Computer Use.
    pub desktop_browser_use: bool,
    /// State directory of the Gateway extension (device keys and the like);
    /// `None` disables its persistent features.
    pub gateway_state_dir: Option<std::path::PathBuf>,
    /// Selected program environment root; independent of client-proof storage.
    pub desktop_config_root: Option<std::path::PathBuf>,
    /// `upstream_proxy` setting: `system` (default), `direct`, or a URL.
    pub upstream_proxy: Option<String>,
}

#[derive(Clone)]
pub struct RouteConfig {
    pub base_url: String,
    pub api_key: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Config")
            .field("listen", &self.listen)
            .field("base_url", &self.base_url)
            .field("api_key", &"[redacted]")
            .field("claude", &self.claude.as_ref().map(|_| "[configured]"))
            .field("codex", &self.codex.as_ref().map(|_| "[configured]"))
            .field("runtime_ca", &true)
            .field("verbose", &self.verbose)
            .field("chatgpt_chat_passthrough", &self.chatgpt_chat_passthrough)
            .field("desktop_browser_use", &self.desktop_browser_use)
            .field("gateway_state", &self.gateway_state_dir.is_some())
            .finish()
    }
}

/// Gateway HTTP clients for an extension, resolved again for each request.
struct ProxyGatewayHttp(Arc<HttpClients>);

impl GatewayHttp for ProxyGatewayHttp {
    fn client_for<'a>(
        &'a self,
        url: &'a str,
    ) -> futures_util::future::BoxFuture<'a, Result<reqwest::Client>> {
        Box::pin(self.0.for_url(url))
    }
}

struct State {
    listen: String,
    default_route: UpstreamRoute,
    claude_route: Option<UpstreamRoute>,
    codex_route: Option<UpstreamRoute>,
    ca_cert_pem: String,
    ca_key_pem: Zeroizing<String>,
    verbose: bool,
    chatgpt_chat_passthrough: bool,
    desktop_features: DesktopFeatures,
    // Gateway and plain-HTTP egress clients, one per upstream route.
    http: Arc<HttpClients>,
    websocket_tls: rustls::ClientConfig,
    certs: Mutex<HashMap<String, ManagedCertificate>>,
    openai_trace: Option<Arc<OpenAITrace>>,
    /// The single service: the process's one trace writer, records marked
    /// with this environment (`openai_trace` is then `None`).
    shared_trace: Option<generation::SharedTrace>,
    gateway_state_dir: Option<std::path::PathBuf>,
    desktop_config_root: Option<std::path::PathBuf>,
    gateway: &'static dyn GatewayExtension,
    // Started with the listener; until then requests are sent unsigned.
    gateway_session: std::sync::OnceLock<Arc<dyn GatewaySession>>,
    /// Provider profiles (`None` unless the distribution turned them on).
    profiles: Option<Arc<crate::provider_profiles::ProfileRuntime>>,
    /// Hot-reloadable Codex route runtime (`None` in `Cli::Single`).
    codex_runtime: Option<Arc<crate::codex_providers::CodexRouteRuntime>>,
    /// The environment this proxy serves (the saved Chat preference, the
    /// Desktop account fallback).
    env: Arc<EnvContext>,
    /// Claude Desktop authorization codes and model lists of this proxy.
    claude_desktop: claude_desktop::DesktopCaches,
    /// The single service: the generation's retirement (`None` for a
    /// per-environment proxy, which runs until it exits).
    retire: Option<Arc<generation::Retire>>,
    /// The single service: Desktop state writes of this generation.
    desktop_guard: Option<generation::DesktopGuard>,
    /// AITP only: the agy runtime (Broker or Gateway mode), when active in
    /// this (default) environment.
    agy: Option<Arc<agy::AgyRuntime>>,
    /// True when startup depends on the Agy listener because no default,
    /// Claude, or Codex route is configured (B5).
    agy_required: bool,
    /// Grok transparent proxy runtime, when active in the default environment.
    grok: Option<Arc<grok::GrokRuntime>>,
    /// True when startup depends on the Grok listener because no default,
    /// Claude, Codex, or Agy route is configured.
    grok_required: bool,
}

/// Why an upstream route cannot be used for forwarding or enrollment.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RouteUnusable {
    LocalSecret(String),
    NotConfigured(String),
    StoreBroken(String),
}

impl RouteUnusable {
    fn error_type(&self) -> &'static str {
        match self {
            Self::LocalSecret(_) => "route_key_is_local_secret",
            Self::NotConfigured(_) => "route_not_configured",
            Self::StoreBroken(_) => "codex_provider_store_broken",
        }
    }

    fn message(&self) -> &str {
        match self {
            Self::LocalSecret(message)
            | Self::NotConfigured(message)
            | Self::StoreBroken(message) => message,
        }
    }
}

#[derive(Clone)]
struct UpstreamRoute {
    base_url: String,
    api_key: Zeroizing<String>,
    /// Why this route is not used (its key is a local secret, or standalone
    /// Antigravity-only mode left it unconfigured): its Gateway enrollment
    /// and every request on it are refused with this reason; other routes
    /// work.
    unusable: Option<RouteUnusable>,
}

impl UpstreamRoute {
    /// A refusal answer for a request on an unusable route: 503 with
    /// `x-should-retry: false` (Claude Code honors it and shows the error at
    /// once; Codex does not read it).
    fn refusal_body(&self) -> Option<Vec<u8>> {
        let reason = self.unusable.as_ref()?;
        serde_json::to_vec(&json!({
            "type": "error",
            "error": {"type": reason.error_type(), "message": reason.message()},
        }))
        .ok()
    }
}

fn validate_route(name: &str, route: RouteConfig) -> Result<UpstreamRoute> {
    validate_route_with(
        name,
        route,
        crate::policy().route_userinfo == crate::RouteUserinfo::Refuse,
    )
}

/// `refuse_userinfo`: a base URL with user information is refused
/// (`RouteUserinfo::Refuse`; otherwise the behavior is unchanged).
fn validate_route_with(
    name: &str,
    route: RouteConfig,
    refuse_userinfo: bool,
) -> Result<UpstreamRoute> {
    let base = route.base_url.trim().trim_end_matches('/').to_string();
    let parsed = Url::parse(&base).with_context(|| {
        format!(
            "invalid {name} {brand_product} base URL: {base}",
            brand_product = BRAND.product_name
        )
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        scheme => bail!(
            "{name} {brand_product} base URL must use http or https, got {scheme}",
            brand_product = BRAND.product_name
        ),
    }
    if parsed.host_str().is_none() {
        bail!(
            "{name} {brand_product} base URL host is required",
            brand_product = BRAND.product_name
        );
    }
    // As `init` writes it: credentials travel only as the route key, never
    // as URL user information (the URL itself is not repeated here).
    if refuse_userinfo && (!parsed.username().is_empty() || parsed.password().is_some()) {
        bail!("{}", crate::provider_store::userinfo_message(name));
    }
    if route.api_key.trim().is_empty() {
        bail!(
            "{name} {brand_product} API key is required",
            brand_product = BRAND.product_name
        );
    }
    // Every distribution: a local secret (any program's) only opens a
    // loopback proxy; as a route key, Gateway enrollment and every request
    // of the route would send it upstream. Only this route is refused (a
    // value an earlier version saved must not stop the other routes).
    let unusable = crate::local_secret::issuer(route.api_key.trim()).map(|issuer| {
        RouteUnusable::LocalSecret(format!(
            "{name} {brand_product} API key is a local secret of {issuer}, not a provider key; requests on this route are refused. {}",
            crate::route_key_fix(name),
            brand_product = BRAND.product_name,
        ))
    });
    Ok(UpstreamRoute {
        base_url: base,
        api_key: Zeroizing::new(route.api_key),
        unusable,
    })
}

#[derive(Clone)]
struct ManagedCertificate {
    config: Arc<ServerConfig>,
    spki_sha256: String,
}

struct ParsedConnect {
    host: String,
    port: u16,
}

enum InitialProxyRequest {
    Connect(ParsedConnect),
    Http(IncomingRequest),
}

#[derive(Debug, Clone)]
pub(crate) struct IncomingRequest {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) http_version: String,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

struct OpenAITrace {
    file: Mutex<fs::File>,
}

impl OpenAITrace {
    fn from_env() -> Result<Option<Arc<Self>>> {
        if env::var(BRAND.env.openai_trace).ok().as_deref() != Some("1") {
            return Ok(None);
        }
        let path = env::var(BRAND.env.openai_trace_path)
            .unwrap_or_else(|_| format!("/tmp/{}-openai-trace.jsonl", BRAND.binary_name));
        let path = std::path::PathBuf::from(path);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!(
                    "failed to create OpenAI trace directory {}",
                    parent.display()
                )
            })?;
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .with_context(|| format!("failed to open OpenAI trace {}", path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .with_context(|| format!("failed to protect OpenAI trace {}", path.display()))?;
        }
        eprintln!("OpenAI trace enabled path={}", path.display());
        Ok(Some(Arc::new(Self {
            file: Mutex::new(file),
        })))
    }

    fn write(&self, record: Value) {
        let Ok(mut file) = self.file.lock() else {
            return;
        };
        let Ok(mut bytes) = serde_json::to_vec(&record) else {
            return;
        };
        bytes.push(b'\n');
        let _ = file.write_all(&bytes);
        let _ = file.flush();
    }
}

/// A trace destination of one proxy.
enum TraceSink<'a> {
    File(&'a OpenAITrace),
    Shared(&'a generation::SharedTrace),
}

impl TraceSink<'_> {
    fn write(&self, record: Value) {
        match self {
            Self::File(trace) => trace.write(record),
            Self::Shared(trace) => trace.write(record),
        }
    }
}

struct UpstreamResponseOutcome {
    status: StatusCode,
    response_bytes: u64,
    chunks: u64,
}

pub(crate) struct StaticResponse {
    pub(crate) status: StatusCode,
    pub(crate) content_type: &'static str,
    pub(crate) body: &'static [u8],
    pub(crate) reason: &'static str,
}

pub(crate) type AccountSidecarResponse = (
    StatusCode,
    Vec<u8>,
    &'static str,
    &'static [(&'static str, &'static str)],
);

/// Stops a background task when the owner goes away.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
pub(crate) async fn run(cfg: Config) -> Result<()> {
    run_with_profiles(cfg, None, EnvContext::process(), tokio::signal::ctrl_c).await
}

/// Serves `env` until a future from `shutdown` completes (an error from it
/// is the result, as a failed Ctrl-C listener was). Like the Ctrl-C
/// listener it replaces, a new one is made for every turn of the accept
/// loop (`tokio::signal::ctrl_c` in production).
pub(crate) async fn run_with_profiles<F>(
    cfg: Config,
    profiles: Option<crate::provider_profiles::ProfileRuntime>,
    env: Arc<EnvContext>,
    shutdown: impl FnMut() -> F,
) -> Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    run_with_runtimes(cfg, profiles, None, env, shutdown).await
}

async fn run_with_runtimes<F>(
    cfg: Config,
    profiles: Option<crate::provider_profiles::ProfileRuntime>,
    explicit_codex_runtime: Option<crate::codex_providers::CodexRouteRuntime>,
    env: Arc<EnvContext>,
    mut shutdown: impl FnMut() -> F,
) -> Result<()>
where
    F: std::future::Future<Output = std::io::Result<()>>,
{
    // AITP's agy listener comes first: the egress policy must know it (a
    // user proxy set to it would be a loop), and stale endpoints are cleaned
    // up even if `State::build_with_agy` fails (B4).
    let (agy_init, agy_publish) = match agy::prepare_activation(&env) {
        agy::PreparedAgy::None => (None, None),
        agy::PreparedAgy::CleanupStale { dir } => {
            crate::agy_gateway::cleanup_stale_endpoint(&dir, None);
            (None, None)
        }
        agy::PreparedAgy::Active { dir, activation } => {
            let mut reserved = vec![];
            if let Ok(main) = cfg.listen.parse::<SocketAddr>() {
                reserved.push(main.port());
            }
            reserved.extend(crate::claude_desktop::preferred_port(
                cfg.desktop_config_root.as_deref(),
                &cfg.listen,
            ));
            match agy::bind_listener(&dir, &reserved).await {
                Ok(listener) => {
                    if let Some(desired) = agy::desired_endpoint(&activation) {
                        (
                            Some((dir.clone(), activation)),
                            Some((dir, listener, desired)),
                        )
                    } else {
                        crate::agy_gateway::cleanup_stale_endpoint(&dir, None);
                        (None, None)
                    }
                }
                Err(error) => {
                    crate::agy_gateway::cleanup_stale_endpoint(&dir, None);
                    eprintln!("agy listener unavailable: {error:#}");
                    (None, None)
                }
            }
        }
    };
    let agy_address = agy_publish
        .as_ref()
        .and_then(|(_, listener, _)| listener.local_addr().ok());
    let (grok_init, grok_publish) = match grok::prepare_activation(&env) {
        grok::PreparedGrok::None => (None, None),
        grok::PreparedGrok::CleanupStale { dir } => {
            crate::grok_gateway::cleanup_stale_endpoint(&dir, None);
            (None, None)
        }
        grok::PreparedGrok::Active { dir, activation } => {
            let mut reserved = vec![];
            if let Ok(main) = cfg.listen.parse::<SocketAddr>() {
                reserved.push(main.port());
            }
            reserved.extend(crate::claude_desktop::preferred_port(
                cfg.desktop_config_root.as_deref(),
                &cfg.listen,
            ));
            reserved.extend(agy_address.map(|a| a.port()));
            match grok::bind_listener(&dir, &reserved).await {
                Ok(listener) => {
                    if let Some(desired) = grok::desired_endpoint(&activation) {
                        (
                            Some((dir.clone(), activation)),
                            Some((dir, listener, desired)),
                        )
                    } else {
                        crate::grok_gateway::cleanup_stale_endpoint(&dir, None);
                        (None, None)
                    }
                }
                Err(error) => {
                    crate::grok_gateway::cleanup_stale_endpoint(&dir, None);
                    eprintln!("grok listener unavailable: {error:#}");
                    (None, None)
                }
            }
        }
    };
    let grok_address = grok_publish
        .as_ref()
        .and_then(|(_, listener, _)| listener.local_addr().ok());
    let extra_listens: Vec<SocketAddr> = agy_address.into_iter().chain(grok_address).collect();
    let codex_runtime = explicit_codex_runtime.or_else(|| {
        (crate::policy().cli == crate::Cli::Multi)
            .then(|| {
                crate::codex_providers::CodexRouteRuntime::for_env(&env, cfg.listen.parse().ok())
                    .ok()
            })
            .flatten()
    });
    let track_system = crate::policy().claude_routing == crate::ClaudeRouting::Store
        || codex_runtime.is_some()
        || (crate::policy().cli == crate::Cli::Multi
            && (agy_init.is_some() || grok_init.is_some()));
    let mut state = State::build_with_agy_grok_and_system(
        cfg,
        env,
        None,
        &extra_listens,
        agy_init,
        grok_init,
        track_system,
    )?;
    state.profiles = profiles.map(Arc::new);
    state.codex_runtime = codex_runtime.map(Arc::new);
    let state = Arc::new(state);
    eprintln!(
        "upstream proxy: {}",
        state.http.upstream().snapshot().description()
    );
    state.http.upstream().spawn_refresh();
    state.start_gateway_session();
    let listener = TcpListener::bind(&state.listen)
        .await
        .with_context(|| format!("failed to bind local proxy on {}", state.listen))?;
    let bound = listener
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| state.listen.clone());
    // Provider profiles: the receipt is written only after a successful
    // bind, then the read-only poller applies saved changes. Nothing of this
    // exists with profiles off.
    let _poller = match &state.profiles {
        Some(profiles) => {
            let first = Arc::clone(profiles);
            let bound = bound.clone();
            let _ = tokio::task::spawn_blocking(move || first.bound(&bound)).await;
            profiles.spawn_poller().map(AbortOnDrop)
        }
        None => None,
    };
    // Codex multi-provider hot-reload (`Cli::Multi` only).
    let _codex_poller = match &state.codex_runtime {
        Some(codex_rt) => {
            if let Some(profiles) = &state.profiles {
                codex_rt.set_run_id(profiles.run_id().to_string());
            }
            let first = Arc::clone(codex_rt);
            let bound = bound.clone();
            let _ = tokio::task::spawn_blocking(move || first.bound(&bound)).await;
            Some(AbortOnDrop(codex_rt.spawn_poller()))
        }
        None => None,
    };

    let mut desktop_listener = match crate::claude_desktop::bind_if_initialized(
        state.desktop_config_root.as_deref(),
        &state.listen,
    )
    .await
    {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Claude Desktop listener unavailable: {error:#}");
            None
        }
    };
    // Published only after both binds, serialized against marker commits (B3).
    // In standalone Antigravity-only mode (`state.agy_required`), publication
    // failure or supersession fails startup instead of leaving zero usable
    // listeners (B5).
    let mut agy_listener = None;
    let mut agy_lease: Option<agy::EndpointLease> = None;
    let mut _agy_poller: Option<AbortOnDrop> = None;
    if let Some((dir, listener, desired)) = agy_publish {
        let address = listener
            .local_addr()
            .context("failed to read bound agy listener address")?;
        if let Some(lease) = agy::publish_or_degrade(
            &dir,
            address,
            &state.listen,
            &desired,
            None,
            state.agy_required,
        )? {
            if let Some(agy_rt) = state.agy_route_runtime() {
                if let Some(profiles) = &state.profiles {
                    agy_rt.set_run_id(profiles.run_id().to_string());
                }
                agy_rt.set_endpoint_owner(lease.owner_id().to_string(), None);
                let first = Arc::clone(agy_rt);
                let agy_bound = address.to_string();
                let _ = tokio::task::spawn_blocking(move || first.bound(&agy_bound)).await;
                _agy_poller = Some(AbortOnDrop(agy_rt.spawn_poller()));
            }
            agy_listener = Some(listener);
            agy_lease = Some(lease);
        }
    } else if state.agy_required {
        bail!("agy listener is required because no other usable route is configured");
    }
    let mut grok_listener = None;
    let mut grok_lease: Option<grok::EndpointLease> = None;
    let mut _grok_poller: Option<AbortOnDrop> = None;
    if let Some((dir, listener, desired)) = grok_publish {
        let address = listener
            .local_addr()
            .context("failed to read bound grok listener address")?;
        if let Some(lease) = grok::publish_or_degrade(
            &dir,
            address,
            &state.listen,
            &desired,
            None,
            state.grok_required,
        )? {
            if let Some(grok_rt) = state.grok_route_runtime() {
                if let Some(profiles) = &state.profiles {
                    grok_rt.set_run_id(profiles.run_id().to_string());
                }
                grok_rt.set_endpoint_owner(lease.owner_id().to_string(), None);
                let first = Arc::clone(grok_rt);
                let grok_bound = address.to_string();
                let _ = tokio::task::spawn_blocking(move || first.bound(&grok_bound)).await;
                _grok_poller = Some(AbortOnDrop(grok_rt.spawn_poller()));
            }
            eprintln!("grok listener on http://{address}");
            grok_listener = Some(listener);
            grok_lease = Some(lease);
        }
    } else if state.grok_required {
        bail!("grok listener is required because no other usable route is configured");
    }
    eprintln!(
        "{brand_binary} local proxy listening on http://{}",
        state.listen,
        brand_binary = BRAND.binary_name
    );
    if state.default_route.base_url.is_empty() {
        if state.grok.is_some() && state.agy.is_none() {
            eprintln!("running in Grok-only mode (no default Claude/OpenAI route)");
        } else {
            eprintln!("running in Antigravity-only mode (no default Claude/OpenAI route)");
        }
    } else {
        eprintln!(
            "forwarding managed Claude/OpenAI traffic to {}",
            state.default_route.base_url
        );
    }
    eprintln!("press Ctrl-C to stop");

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, remote_addr) = accepted.context("failed to accept local proxy connection")?;
                let state = Arc::clone(&state);
                let verbose = state.verbose;
                tokio::spawn(async move {
                    if let Err(err) = handle_client(state, stream, remote_addr).await
                        && (verbose || !is_benign_client_error(&err))
                    {
                        eprintln!("local proxy client {} error: {err:#}", remote_addr);
                    }
                });
            }
            accepted = async {
                match &desktop_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (stream, remote_addr) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        eprintln!("Claude Desktop listener stopped after accept error: {error}");
                        desktop_listener = None;
                        continue;
                    }
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    if let Err(error) = handle_client_on(state, stream, remote_addr, EntryPoint::ClaudeDesktop).await {
                        eprintln!("Claude Desktop proxy connection failed: {error:#}");
                    }
                });
            }
            accepted = async {
                match &agy_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (stream, remote_addr) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        eprintln!("agy listener stopped after accept error: {error}");
                        agy_listener = None;
                        if let Some(mut lease) = agy_lease.take() {
                            lease.release();
                        }
                        // P2 #10: stop the agy poller and retire the runtime so
                        // `agy-providers.applied.lock` is released immediately.
                        _agy_poller = None;
                        if let Some(agy_rt) = state.agy_route_runtime().cloned() {
                            let _ = tokio::task::spawn_blocking(move || agy_rt.retire()).await;
                        }
                        if state.agy_required {
                            return Err(anyhow::Error::new(error)
                                .context("standalone Antigravity listener stopped after accept error"));
                        }
                        continue;
                    }
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_client_on(state, stream, remote_addr, EntryPoint::Agy).await;
                });
            }
            accepted = async {
                match &grok_listener {
                    Some(listener) => listener.accept().await,
                    None => std::future::pending().await,
                }
            } => {
                let (stream, remote_addr) = match accepted {
                    Ok(connection) => connection,
                    Err(error) => {
                        eprintln!("grok listener stopped after accept error: {error}");
                        grok_listener = None;
                        if let Some(mut lease) = grok_lease.take() {
                            lease.release();
                        }
                        _grok_poller = None;
                        if let Some(grok_rt) = state.grok_route_runtime().cloned() {
                            let _ = tokio::task::spawn_blocking(move || grok_rt.retire()).await;
                        }
                        if state.grok_required {
                            return Err(anyhow::Error::new(error)
                                .context("standalone Grok listener stopped after accept error"));
                        }
                        continue;
                    }
                };
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_client_on(state, stream, remote_addr, EntryPoint::Grok).await;
                });
            }
            signal = shutdown() => {
                signal.context("failed to listen for Ctrl-C")?;
                if let Some(mut lease) = agy_lease.take() {
                    lease.release();
                }
                if let Some(mut lease) = grok_lease.take() {
                    lease.release();
                }
                _agy_poller = None;
                if let Some(agy_rt) = state.agy_route_runtime().cloned() {
                    let _ = tokio::task::spawn_blocking(move || agy_rt.retire()).await;
                }
                _grok_poller = None;
                if let Some(grok_rt) = state.grok_route_runtime().cloned() {
                    let _ = tokio::task::spawn_blocking(move || grok_rt.retire()).await;
                }
                eprintln!("{brand_binary} local proxy stopped", brand_binary = BRAND.binary_name);
                return Ok(());
            }
        }
    }
}

impl State {
    /// Tests: a proxy of this process's environment.
    #[cfg(test)]
    fn for_process(cfg: Config) -> Result<Self> {
        Self::new(cfg, EnvContext::process())
    }

    #[cfg(test)]
    fn new(cfg: Config, env: Arc<EnvContext>) -> Result<Self> {
        Self::build(cfg, env, None, &[])
    }

    /// `managed`: the single service's snapshot of every managed listener
    /// and CA (never an upstream proxy, never trusted upstream); `None`
    /// for this listener and CA only.
    /// `extra_listens` (a per-environment proxy): this program's other
    /// listeners of this process (the agy listener), never an upstream
    /// proxy either.
    #[cfg_attr(not(test), allow(dead_code))] // Kept as compatibility wrapper for State::build_with_agy (B6).
    fn build(
        cfg: Config,
        env: Arc<EnvContext>,
        managed: Option<&generation::ManagedSet>,
        extra_listens: &[SocketAddr],
    ) -> Result<Self> {
        Self::build_with_agy(cfg, env, managed, extra_listens, None)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn build_with_agy(
        cfg: Config,
        env: Arc<EnvContext>,
        managed: Option<&generation::ManagedSet>,
        extra_listens: &[SocketAddr],
        agy_init: Option<(std::path::PathBuf, crate::agy_gateway::ResolvedActivation)>,
    ) -> Result<Self> {
        Self::build_with_agy_grok_and_system(
            cfg,
            env,
            managed,
            extra_listens,
            agy_init,
            None,
            crate::policy().claude_routing == crate::ClaudeRouting::Store,
        )
    }

    fn build_with_agy_and_grok(
        cfg: Config,
        env: Arc<EnvContext>,
        managed: Option<&generation::ManagedSet>,
        extra_listens: &[SocketAddr],
        agy_init: Option<(std::path::PathBuf, crate::agy_gateway::ResolvedActivation)>,
        grok_init: Option<(
            std::path::PathBuf,
            crate::grok_gateway::ResolvedGrokActivation,
        )>,
    ) -> Result<Self> {
        Self::build_with_agy_grok_and_system(
            cfg,
            env,
            managed,
            extra_listens,
            agy_init,
            grok_init,
            crate::policy().claude_routing == crate::ClaudeRouting::Store,
        )
    }

    fn build_with_agy_grok_and_system(
        cfg: Config,
        env: Arc<EnvContext>,
        managed: Option<&generation::ManagedSet>,
        extra_listens: &[SocketAddr],
        agy_init: Option<(std::path::PathBuf, crate::agy_gateway::ResolvedActivation)>,
        grok_init: Option<(
            std::path::PathBuf,
            crate::grok_gateway::ResolvedGrokActivation,
        )>,
        track_system: bool,
    ) -> Result<Self> {
        ensure_rustls_crypto_provider();

        if cfg.listen.trim().is_empty() {
            bail!("local proxy listen address is required");
        }
        let listen_addr = cfg
            .listen
            .parse::<SocketAddr>()
            .with_context(|| format!("invalid local proxy listen address {}", cfg.listen))?;
        if !listen_addr.ip().is_loopback() {
            bail!(
                "local proxy listen address must be loopback-only, got {}",
                cfg.listen
            );
        }
        let has_active_agy = agy_init.is_some();
        let has_active_grok = grok_init.is_some();
        let default_route = if (has_active_agy || has_active_grok)
            && cfg.base_url.trim().is_empty()
            && cfg.api_key.trim().is_empty()
        {
            UpstreamRoute {
                base_url: String::new(),
                api_key: Zeroizing::new(String::new()),
                unusable: Some(RouteUnusable::NotConfigured(format!(
                    "default {brand_product} route is not configured in standalone mode; requests on this route are refused. Run `{bin} init` or `{bin} init-codex` to configure it.",
                    brand_product = BRAND.product_name,
                    bin = BRAND.binary_name,
                ))),
            }
        } else {
            validate_route(
                "default",
                RouteConfig {
                    base_url: cfg.base_url,
                    api_key: cfg.api_key,
                },
            )?
        };
        let claude_route = cfg
            .claude
            .map(|route| validate_route("Claude", route))
            .transpose()?;
        let codex_route = cfg
            .codex
            .map(|route| validate_route("Codex", route))
            .transpose()?;
        for route in [
            Some(&default_route),
            claude_route.as_ref(),
            codex_route.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            if let Some(reason) = &route.unusable {
                eprintln!("warning: {}", reason.message());
            }
        }

        build_leaf_server_config(ANTHROPIC_HOST, &cfg.ca_cert_pem, &cfg.ca_key_pem).with_context(
            || {
                format!(
                    "failed to validate installation-specific {brand_product} CA",
                    brand_product = BRAND.product_name
                )
            },
        )?;

        let mut gateways: Vec<(String, u16)> = [
            Some(&default_route),
            claude_route.as_ref(),
            codex_route.as_ref(),
        ]
        .into_iter()
        .flatten()
        .filter_map(|route| {
            let url = Url::parse(&route.base_url).ok()?;
            Some((url.host_str()?.to_string(), url.port_or_known_default()?))
        })
        .collect();
        // Prewarm active Antigravity Gateway ONLY for https non-loopback
        // destinations (N1).
        if let Some((_, crate::agy_gateway::ResolvedActivation::Gateway { creds, .. })) = &agy_init
            && let Ok(url) = Url::parse(&creds.base_url)
            && url.scheme() == "https"
            && let Some(host) = url.host()
        {
            let is_loopback = match host {
                url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !is_loopback
                && let (Some(host_str), Some(port)) = (url.host_str(), url.port_or_known_default())
            {
                gateways.push((host_str.to_string(), port));
            }
        }
        // Prewarm active Grok Gateway ONLY for https non-loopback destinations.
        if let Some((_, crate::grok_gateway::ResolvedGrokActivation::Gateway { creds, .. })) =
            &grok_init
            && let Ok(url) = Url::parse(&creds.base_url)
            && url.scheme() == "https"
            && let Some(host) = url.host()
        {
            let is_loopback = match host {
                url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
                url::Host::Ipv4(ip) => ip.is_loopback(),
                url::Host::Ipv6(ip) => ip.is_loopback(),
            };
            if !is_loopback
                && let (Some(host_str), Some(port)) = (url.host_str(), url.port_or_known_default())
            {
                gateways.push((host_str.to_string(), port));
            }
        }
        let upstream = match managed {
            None if extra_listens.is_empty() => {
                UpstreamProxy::new(cfg.upstream_proxy.as_deref(), Some(listen_addr), gateways)
            }
            None => UpstreamProxy::new_with(
                cfg.upstream_proxy.as_deref(),
                crate::upstream_proxy::Listen::managed(
                    Some(listen_addr),
                    extra_listens.to_vec(),
                    true,
                ),
                gateways,
                None,
            ),
            Some(managed) => UpstreamProxy::new_with(
                cfg.upstream_proxy.as_deref(),
                crate::upstream_proxy::Listen::managed(
                    Some(listen_addr),
                    managed.listens.clone(),
                    managed.complete,
                ),
                gateways,
                managed.blocking.clone(),
            ),
        };
        // Providers whose egress is `system` need the system policy too.
        let upstream = Arc::new(if track_system {
            upstream.track_system()
        } else {
            upstream
        });
        let installation_ca = match managed {
            None => cfg.ca_cert_pem.clone(),
            Some(managed) => managed.excluded_ca_pem(&cfg.ca_cert_pem),
        };
        let websocket_ca = installation_ca.clone();
        let http = Arc::new(HttpClients::new(upstream, move || {
            upstream_tls::upstream_http_client_builder(&installation_ca)
                .redirect(reqwest::redirect::Policy::none())
                .pool_idle_timeout(Duration::from_secs(90))
                // Covers the TCP connect, a proxy CONNECT and TLS, not the
                // streamed response.
                .connect_timeout(Duration::from_secs(30))
        }));
        let websocket_tls = upstream_tls::upstream_websocket_tls_config(&websocket_ca);
        let (openai_trace, shared_trace) = match managed {
            None => (OpenAITrace::from_env()?, None),
            Some(managed) => (None, generation::SharedTrace::from_env(&managed.env_tag)?),
        };
        let chatgpt_chat_passthrough =
            match env::var(CHATGPT_CHAT_PASSTHROUGH_ENV.get()).ok().as_deref() {
                Some("0") => false,
                Some("1") => true,
                _ => cfg.chatgpt_chat_passthrough,
            };
        // This is an opt-in operator diagnostic for a single inherited service
        // process. It never enables body tracing; verbose records remain
        // limited to request metadata and response outcomes.
        let verbose = cfg.verbose || env::var(BRAND.env.proxy_verbose).ok().as_deref() == Some("1");
        let browser_use = desktop_browser_use_setting(
            env::var(DESKTOP_BROWSER_USE_ENV.get()).ok().as_deref(),
            cfg.desktop_browser_use,
        );

        let agy = agy_init.and_then(|(dir, activation)| match activation {
            crate::agy_gateway::ResolvedActivation::Broker { generation, .. } => {
                Some(Arc::new(agy::AgyRuntime::Broker {
                    broker: Arc::new(agy::Broker::new(
                        crate::agy_credentials::CredentialStore::new(dir),
                        agy::Upstream::Clients(Arc::clone(&http)),
                    )),
                    generation,
                }))
            }
            crate::agy_gateway::ResolvedActivation::Gateway {
                creds,
                config_digest,
                ..
            } => {
                let gw_proxy = if crate::policy().cli == crate::Cli::Multi {
                    let agy_rt = Arc::new(crate::agy_providers::AgyRouteRuntime::for_gateway(
                        dir,
                        cfg.listen.parse().ok(),
                        creds.clone(),
                        config_digest.clone(),
                    ));
                    agy::GatewayProxy::with_runtime(creds, config_digest, agy_rt)
                } else {
                    agy::GatewayProxy::new(creds, config_digest)
                };
                Some(Arc::new(agy::AgyRuntime::Gateway(Arc::new(gw_proxy))))
            }
            _ => None,
        });

        let grok = grok_init.and_then(|(dir, activation)| match activation {
            crate::grok_gateway::ResolvedGrokActivation::Gateway {
                creds,
                config_digest,
                ..
            } => {
                let grok_runtime = if crate::policy().cli == crate::Cli::Multi {
                    let grok_rt = Arc::new(crate::grok_providers::GrokRouteRuntime::for_gateway(
                        dir,
                        cfg.listen.parse().ok(),
                        creds.clone(),
                        config_digest.clone(),
                    ));
                    grok::GrokRuntime::with_runtime(creds, config_digest, grok_rt)
                } else {
                    grok::GrokRuntime::new(creds, config_digest)
                };
                Some(Arc::new(grok_runtime))
            }
            _ => None,
        });

        let has_usable_independent_route = default_route.unusable.is_none()
            || claude_route
                .as_ref()
                .is_some_and(|route| route.unusable.is_none())
            || codex_route
                .as_ref()
                .is_some_and(|route| route.unusable.is_none());
        let agy_required = !has_usable_independent_route && grok.is_none();
        let grok_required = !has_usable_independent_route && agy.is_none() && grok.is_some();

        Ok(Self {
            listen: cfg.listen,
            default_route,
            claude_route,
            codex_route,
            ca_cert_pem: cfg.ca_cert_pem,
            ca_key_pem: Zeroizing::new(cfg.ca_key_pem),
            verbose,
            chatgpt_chat_passthrough,
            desktop_features: DesktopFeatures { browser_use },
            http,
            websocket_tls,
            certs: Mutex::new(HashMap::new()),
            openai_trace,
            shared_trace,
            gateway_state_dir: cfg.gateway_state_dir,
            desktop_config_root: cfg.desktop_config_root,
            gateway: crate::runtime::gateway(),
            gateway_session: std::sync::OnceLock::new(),
            profiles: None,
            codex_runtime: None,
            env,
            claude_desktop: claude_desktop::DesktopCaches::default(),
            retire: None,
            desktop_guard: None,
            agy,
            agy_required,
            grok,
            grok_required,
        })
    }

    /// Where trace records go, if tracing is on.
    fn trace_sink(&self) -> Option<TraceSink<'_>> {
        match (&self.openai_trace, &self.shared_trace) {
            (Some(trace), _) => Some(TraceSink::File(trace)),
            (None, Some(shared)) => Some(TraceSink::Shared(shared)),
            (None, None) => None,
        }
    }

    /// Hot-reloadable Antigravity Gateway route runtime (`Some` only when
    /// running Antigravity in Gateway mode under `Cli::Multi`).
    pub(crate) fn agy_route_runtime(&self) -> Option<&Arc<crate::agy_providers::AgyRouteRuntime>> {
        match self.agy.as_deref() {
            Some(agy::AgyRuntime::Gateway(gw)) => gw.route_runtime(),
            _ => None,
        }
    }

    /// Hot-reloadable Grok Gateway route runtime (`Some` only when running
    /// Grok in Gateway mode under `Cli::Multi`).
    pub(crate) fn grok_route_runtime(
        &self,
    ) -> Option<&Arc<crate::grok_providers::GrokRouteRuntime>> {
        self.grok.as_deref().and_then(|gw| gw.route_runtime())
    }

    /// Whether this generation was retired (never for a per-environment
    /// proxy).
    fn is_retired(&self) -> bool {
        self.retire
            .as_ref()
            .is_some_and(|retire| retire.is_retired())
    }

    /// Writes a Claude Desktop state file; in the single service only while
    /// this generation is the slot's current one and not retired (under the
    /// environment's Desktop lock, shared across generations).
    fn desktop_write(&self, path: &std::path::Path, bytes: &[u8]) -> Result<()> {
        match &self.desktop_guard {
            None => crate::claude_desktop::private_write(path, bytes),
            Some(guard) => guard.write(path, bytes),
        }
    }

    /// Starts this run's Gateway extension session for the effective Claude
    /// and Codex routes (preserving `[Anthropic, OpenAI]` ordering), appending
    /// an active Antigravity Gateway route third (N2). It returns at once;
    /// slow work is the extension's.
    fn start_gateway_session(self: &Arc<Self>) {
        let mut routes: Vec<ConfiguredRoute> = [
            self.route_for_host(ANTHROPIC_HOST),
            self.route_for_host(OPENAI_HOST),
        ]
        .into_iter()
        // An unusable route is never enrolled (local secret or unconfigured).
        .filter(|route| route.unusable.is_none())
        .map(|route| ConfiguredRoute {
            base_url: route.base_url.clone(),
            api_key: Zeroizing::new(route.api_key.to_string()),
        })
        .collect();
        if let Some(agy::AgyRuntime::Gateway(gw)) = self.agy.as_deref()
            && let Some(route) = gw.configured_route()
        {
            routes.push(route);
        }
        if let Some(grok_rt) = self.grok.as_deref()
            && let Some(route) = grok_rt.configured_route()
        {
            routes.push(route);
        }
        let session = self.gateway.start(GatewayStart {
            state_dir: self.gateway_state_dir.clone(),
            routes,
            http: Arc::new(ProxyGatewayHttp(Arc::clone(&self.http))),
            runtime: tokio::runtime::Handle::current(),
            version: crate::runtime::version(),
        });
        let _ = self.gateway_session.set(session);
    }

    /// Extension headers for one Gateway request attempt; `bearer` is the
    /// exact API key carried in its `Authorization: Bearer` header.
    fn gateway_signature(
        &self,
        transport: Transport,
        route: &UpstreamRoute,
        method: &str,
        target: &str,
        bearer: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        let Some(session) = self.gateway_session.get() else {
            return Vec::new();
        };
        gateway::signature(
            self.gateway,
            session.as_ref(),
            &SignInput {
                transport,
                gateway: &route.base_url,
                method,
                target,
                bearer,
            },
        )
    }

    fn tls_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>> {
        Ok(Arc::clone(&self.certificate_for_host(host)?.config))
    }

    fn tls_spki_for_host(&self, host: &str) -> Result<String> {
        Ok(self.certificate_for_host(host)?.spki_sha256)
    }

    fn desktop_tls_spki_list(&self) -> Result<String> {
        [
            OPENAI_HOST,
            CHATGPT_HOST,
            CHAT_OPENAI_HOST,
            CHATGPT_AUX_HOST,
        ]
        .into_iter()
        .map(|host| self.tls_spki_for_host(host))
        .collect::<Result<Vec<_>>>()
        .map(|pins| pins.join(","))
    }

    fn certificate_for_host(&self, host: &str) -> Result<ManagedCertificate> {
        let host = canonical_host(host);
        {
            let certs = self.lock_cert_cache();
            if let Some(certificate) = certs.get(&host) {
                return Ok(certificate.clone());
            }
        }

        let certificate = build_leaf_server_config(&host, &self.ca_cert_pem, &self.ca_key_pem)?;
        let mut certs = self.lock_cert_cache();
        Ok(certs.entry(host).or_insert(certificate).clone())
    }

    fn route_for_host(&self, host: &str) -> &UpstreamRoute {
        let host = canonical_host(host);
        match host.as_str() {
            ANTHROPIC_HOST => self.claude_route.as_ref().unwrap_or(&self.default_route),
            OPENAI_HOST | CHATGPT_HOST | CHAT_OPENAI_HOST | CHATGPT_AUX_HOST => {
                self.codex_route.as_ref().unwrap_or(&self.default_route)
            }
            _ => &self.default_route,
        }
    }

    /// Snapshot of the effective Codex upstream route and its per-provider
    /// egress. In `Cli::Single`, returns the static `codex_route` with
    /// `EgressChoice::Inherit`.
    fn effective_codex_route(&self) -> (UpstreamRoute, crate::upstream_proxy::EgressChoice) {
        let Some(runtime) = &self.codex_runtime else {
            return (
                self.route_for_host(OPENAI_HOST).clone(),
                crate::upstream_proxy::EgressChoice::Inherit,
            );
        };
        match runtime.snapshot() {
            crate::codex_providers::CodexResolvedRoute::Active(active) => {
                let unusable = active.local_secret_issuer.as_ref().map(|issuer| {
                    RouteUnusable::LocalSecret(format!(
                        "Codex {brand_product} API key is a local secret of {issuer}, not a provider key; requests on this route are refused. {}",
                        crate::route_key_fix("Codex"),
                        brand_product = BRAND.product_name,
                    ))
                });
                (
                    UpstreamRoute {
                        base_url: active.base_url.clone(),
                        api_key: active.api_key.clone(),
                        unusable,
                    },
                    active.egress.clone(),
                )
            }
            crate::codex_providers::CodexResolvedRoute::Broken(reason) => (
                UpstreamRoute {
                    base_url: String::new(),
                    api_key: Zeroizing::new(String::new()),
                    unusable: Some(RouteUnusable::StoreBroken(reason)),
                },
                crate::upstream_proxy::EgressChoice::Inherit,
            ),
            crate::codex_providers::CodexResolvedRoute::Fallback => (
                self.route_for_host(OPENAI_HOST).clone(),
                crate::upstream_proxy::EgressChoice::Inherit,
            ),
        }
    }

    fn upstream_url(&self, target: &str, route: &UpstreamRoute) -> Result<String> {
        let path_query = path_query_from_target(target)?;
        Ok(format!("{}{}", route.base_url, path_query))
    }

    fn websocket_upstream_url(&self, target: &str, route: &UpstreamRoute) -> Result<Url> {
        let mut url = Url::parse(&self.upstream_url(target, route)?)
            .context("failed to parse Gateway WebSocket URL")?;
        let scheme = match url.scheme() {
            "http" => "ws",
            "https" => "wss",
            scheme => bail!("unsupported Gateway WebSocket scheme {scheme}"),
        };
        url.set_scheme(scheme)
            .map_err(|_| anyhow::anyhow!("failed to set Gateway WebSocket scheme"))?;
        Ok(url)
    }

    fn trace_openai_request(&self, event: &str, direction: &str, request: &IncomingRequest) {
        let Some(trace) = self.trace_sink() else {
            return;
        };
        // Credential headers are redacted whole, and their values wherever
        // else they appear in the record (see `TraceRedactor`).
        let redactor = TraceRedactor::from_headers(&request.headers);
        if is_chatgpt_upload_target(&request.target)
            || is_chatgpt_device_cookie_target(&request.target)
        {
            trace.write(json!({
                "event": event, "direction": direction,
                "method": redactor.token(&request.method),
                "path": redactor.text(request.target.split('?').next().unwrap_or_default()),
                "bytes": request.body.len(),
                "sha256": format!("{:x}", Sha256::digest(&request.body)),
            }));
            return;
        }
        let mut headers = Map::new();
        for (name, value) in &request.headers {
            let value = if is_credential_header(name) {
                Value::String(TRACE_REDACTED.to_string())
            } else {
                redactor.text(value)
            };
            headers.insert(redactor.token(&name.to_ascii_lowercase()), value);
        }
        trace.write(json!({
            "event": event,
            "direction": direction,
            "method": redactor.token(&request.method),
            "path": redactor.text(&request.target),
            "headers": headers,
            "body": redactor.bytes(&request.body),
        }));
    }

    /// Records one relayed WebSocket frame. Text and close reasons go
    /// through the redactor built from the connection's handshake headers.
    fn trace_openai_frame(&self, direction: &str, message: &Message, redactor: &TraceRedactor) {
        let Some(trace) = self.trace_sink() else {
            return;
        };
        let (kind, body) = match message {
            Message::Text(text) => ("text", redactor.text(text.as_str())),
            Message::Binary(bytes) => ("binary", trace_digest(bytes)),
            Message::Ping(bytes) => ("ping", trace_digest(bytes)),
            Message::Pong(bytes) => ("pong", trace_digest(bytes)),
            Message::Close(frame) => (
                "close",
                frame
                    .as_ref()
                    .map_or(Value::Null, |value| redactor.text(value.reason.as_str())),
            ),
            Message::Frame(_) => ("frame", Value::Null),
        };
        trace.write(json!({
            "event": "frame",
            "direction": direction,
            "kind": kind,
            "body": body,
        }));
    }

    fn lock_cert_cache(&self) -> MutexGuard<'_, HashMap<String, ManagedCertificate>> {
        match self.certs.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                eprintln!("certificate cache lock was poisoned; recovering cached certificates");
                poisoned.into_inner()
            }
        }
    }
}

fn ensure_rustls_crypto_provider() {
    if CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    }
}

pub fn validate_tls_config(ca_cert_pem: &str, ca_key_pem: &str) -> Result<()> {
    ensure_rustls_crypto_provider();
    build_leaf_server_config(ANTHROPIC_HOST, ca_cert_pem, ca_key_pem)?;
    Ok(())
}

fn is_benign_client_error(err: &anyhow::Error) -> bool {
    let message = format!("{err:#}");
    is_idle_http_connection_end(err)
        || message.contains("client disconnected while")
        || is_benign_direct_tunnel_close(err)
        || (message.contains("client TLS handshake failed for ") && is_peer_connection_close(err))
}

fn is_idle_http_connection_end(err: &anyhow::Error) -> bool {
    let message = format!("{err:#}");
    message.contains("idle HTTP connection closed before request line")
        || message.contains("idle HTTP connection timed out before request line")
        || (message.contains("idle HTTP connection reset before request line")
            && is_peer_connection_close(err))
}

fn is_peer_connection_close(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
            matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
            )
        })
    })
}

fn is_benign_direct_tunnel_close(err: &anyhow::Error) -> bool {
    let message = format!("{err:#}");
    message.contains("direct tunnel copy failed for ")
        && (err.chain().any(|cause| {
            cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                matches!(
                    io.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
        }) || message.contains("Connection reset by peer")
            || message.contains("Broken pipe")
            || message.contains("UnexpectedEof")
            || message.contains("unexpected end of file")
            || message.contains("early eof"))
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum EntryPoint {
    Main,
    ClaudeDesktop,
    /// AITP only: agy's own listener with its own routing table (see
    /// `local_proxy_agy.rs`); never reaches the main entry's handling.
    Agy,
    /// Grok transparent proxy listener with its own routing table (see
    /// `local_proxy_grok.rs`); never reaches the main entry's handling.
    Grok,
}

impl EntryPoint {
    /// Hosts this listener terminates TLS for. The Desktop listener manages
    /// only the two Claude hosts; OpenAI/ChatGPT hosts stay Main-only, so a
    /// CONNECT to them on the Desktop listener hits the passthrough guard and
    /// fails closed instead of receiving the OpenAI route credential.
    fn manages(self, host: &str) -> bool {
        match self {
            Self::Main => is_managed_host(host),
            Self::ClaudeDesktop => host == "claude.ai" || host == ANTHROPIC_HOST,
            Self::Agy => {
                host == agy::OAUTH_HOST || host == agy::USERINFO_HOST || host == agy::CLOUDCODE_HOST
            }
            Self::Grok => host == grok::AUTH_HOST || host == grok::CHAT_PROXY_HOST,
        }
    }
}

/// `future`, or `None` once this generation is retired first (a
/// per-environment proxy: always `future`).
async fn until_retired<F: std::future::Future>(state: &State, future: F) -> Option<F::Output> {
    match &state.retire {
        None => Some(future.await),
        Some(retire) => tokio::select! {
            biased;
            _ = retire.wait() => None,
            output = future => Some(output),
        },
    }
}

async fn handle_client(
    state: Arc<State>,
    stream: TcpStream,
    remote_addr: SocketAddr,
) -> Result<()> {
    handle_client_on(state, stream, remote_addr, EntryPoint::Main).await
}

async fn handle_client_on(
    state: Arc<State>,
    stream: TcpStream,
    remote_addr: SocketAddr,
    entry: EntryPoint,
) -> Result<()> {
    if entry == EntryPoint::Agy {
        return agy::serve_connection(state, stream).await;
    }
    if entry == EntryPoint::Grok {
        return grok::serve_connection(state, stream).await;
    }
    let peer = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| remote_addr.to_string());
    let mut reader = BufReader::new(stream);
    // Retired while waiting for the first request: the connection closes.
    let Some(read) = until_retired(&state, read_initial_proxy_request(&mut reader)).await else {
        return Ok(());
    };
    let request = match read {
        Ok(request) => request,
        Err(err) => {
            let _ = write_plain_error(reader.get_mut(), request_read_error_status(&err)).await;
            return Err(err);
        }
    };
    // Read, but not dispatched yet.
    if state.is_retired() {
        return Ok(());
    }

    if let InitialProxyRequest::Http(request) = request {
        let mut stream = reader.into_inner();
        if let Ok(target) = parse_http_proxy_target(&request) {
            let host = canonical_host(target.host_str().unwrap_or_default());
            let port = target.port_or_known_default().unwrap_or(80);
            if let Some(reason) = telemetry_deny_reason(&host) {
                return refuse_telemetry_host(
                    &mut stream,
                    &host,
                    port,
                    "http",
                    reason,
                    &peer,
                    state.verbose,
                )
                .await;
            }
        }
        if entry == EntryPoint::ClaudeDesktop
            && let Ok(target) = parse_http_proxy_target(&request)
            && matches!(
                canonical_host(target.host_str().unwrap_or_default()).as_str(),
                "claude.ai" | ANTHROPIC_HOST
            )
        {
            return write_plain_error(&mut stream, StatusCode::BAD_REQUEST).await;
        }
        return serve_http_proxy_request(state, stream, request, &peer).await;
    }
    let InitialProxyRequest::Connect(connect) = request else {
        unreachable!("HTTP requests returned above");
    };

    let mut stream = reader.into_inner();
    if let Some(reason) = telemetry_deny_reason(&connect.host) {
        return refuse_telemetry_host(
            &mut stream,
            &connect.host,
            connect.port,
            "connect",
            reason,
            &peer,
            state.verbose,
        )
        .await;
    }
    if connect.host == CERTIFICATE_CONTROL_HOST.get() && connect.port == 443 {
        let spki = if entry == EntryPoint::ClaudeDesktop {
            ["claude.ai", ANTHROPIC_HOST]
                .into_iter()
                .map(|host| state.tls_spki_for_host(host))
                .collect::<Result<Vec<_>>>()?
                .join(",")
        } else {
            state.desktop_tls_spki_list()?
        };
        stream
            .write_all(
                format!(
                    "HTTP/1.1 200 Connection Established\r\n{CERTIFICATE_SPKI_HEADER}: {spki}\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .context("failed to return managed certificate identity")?;
        stream.flush().await?;
        return Ok(());
    }
    if entry.manages(&connect.host) && connect.port == 443 {
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .context("failed to acknowledge managed CONNECT")?;
        if state.verbose {
            eprintln!(
                "mitm accepted host={}:{} remote={}",
                connect.host, connect.port, peer
            );
        }
        serve_managed_tls_on(state, stream, &connect.host, entry).await
    } else {
        let upstream = state.http.upstream().snapshot();
        serve_direct_tunnel(
            &state,
            stream,
            &upstream,
            &connect.host,
            connect.port,
            &peer,
            state.verbose,
        )
        .await
    }
}

/// Returns why `host` (already canonical) is a refused telemetry intake host.
fn telemetry_deny_reason(host: &str) -> Option<&'static str> {
    if TELEMETRY_DENY_EXACT_HOSTS.contains(&host) {
        return Some("telemetry_exact_host");
    }
    // Every suffix starts with '.', so a match always ends on a label
    // boundary and needs at least one label in front of it.
    TELEMETRY_DENY_HOST_SUFFIXES
        .iter()
        .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix))
        .then_some("telemetry_host_suffix")
}

/// Refuses a telemetry host before any upstream connect.  Measured on Claude
/// Code 2.1.306: the empty 403 leaves its Datadog batch cadence unchanged (no
/// retry loop).  See docs/CLIENT_DESIGN.md for the Codex Desktop observations.
async fn refuse_telemetry_host(
    stream: &mut TcpStream,
    host: &str,
    port: u16,
    kind: &str,
    reason: &str,
    peer: &str,
    verbose: bool,
) -> Result<()> {
    if verbose {
        eprintln!(
            "telemetry host refused kind={kind} host={host}:{port} reason={reason} remote={peer}"
        );
    }
    // The client may already have gone away; there is nothing to report then.
    let _ = stream
        .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        .await;
    let _ = stream.flush().await;
    let _ = stream.shutdown().await;
    Ok(())
}

async fn read_initial_proxy_request<R>(reader: &mut R) -> Result<InitialProxyRequest>
where
    R: AsyncBufRead + Unpin,
{
    let request = read_http_request(reader).await?;
    if request.method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(&request.target)?;
        return Ok(InitialProxyRequest::Connect(ParsedConnect {
            host: canonical_host(&host),
            port,
        }));
    }
    // Chromium/Electron sends absolute-form requests for ordinary HTTP URLs
    // when a --proxy-server HTTP proxy is configured.  Rejecting those before
    // their startup connectivity check makes Desktop report a generic offline
    // error even though its HTTPS CONNECT path is otherwise healthy.
    parse_http_proxy_target(&request)?;
    Ok(InitialProxyRequest::Http(request))
}

fn parse_http_proxy_target(request: &IncomingRequest) -> Result<Url> {
    if request.method.eq_ignore_ascii_case("CONNECT") {
        bail!("CONNECT is not an HTTP proxy request");
    }
    let target =
        Url::parse(&request.target).context("HTTP proxy target must be an absolute URL")?;
    if target.scheme() != "http" {
        bail!(
            "HTTP proxy request must use the http scheme, got {}",
            target.scheme()
        );
    }
    if target.host_str().is_none() {
        bail!("HTTP proxy target host is required");
    }
    if !target.username().is_empty() || target.password().is_some() {
        bail!("HTTP proxy target must not contain userinfo");
    }
    Ok(target)
}

async fn serve_http_proxy_request(
    state: Arc<State>,
    mut stream: TcpStream,
    request: IncomingRequest,
    peer: &str,
) -> Result<()> {
    let target = match parse_http_proxy_target(&request) {
        Ok(target) => target,
        Err(err) => {
            let _ = write_plain_error(&mut stream, StatusCode::BAD_REQUEST).await;
            return Err(err).context("rejected HTTP proxy request");
        }
    };
    let method = match Method::from_bytes(request.method.as_bytes()) {
        Ok(method) => method,
        Err(err) => {
            let _ = write_plain_error(&mut stream, StatusCode::METHOD_NOT_ALLOWED).await;
            return Err(err)
                .with_context(|| format!("unsupported HTTP proxy method {}", request.method));
        }
    };
    let host = canonical_host(target.host_str().unwrap_or_default());
    let port = target.port_or_known_default().unwrap_or(80);
    // The Chat relay gate holds on the plain HTTP proxy too, on the path
    // the absolute-form URL resolved to (the one that would be sent).
    if state.gateway.native_chat().is_none() && refused_without_chat_relay(&host, target.path()) {
        let resp = chat_relay_disabled_response();
        return write_static_response(&mut stream, resp.status, resp.content_type, resp.body, true)
            .await;
    }
    if state.verbose {
        eprintln!(
            "http proxy accepted method={} scheme=http host={}:{} remote={} bytes={}",
            request.method,
            host,
            port,
            peer,
            request.body.len(),
        );
    }
    let managed_host = is_managed_host(&host);
    let nominated = connection_nominated_headers(&request.headers);
    let client = match state.http.for_url(target.as_str()).await {
        Ok(client) => client,
        Err(err) => {
            let _ = write_plain_error(&mut stream, StatusCode::BAD_GATEWAY).await;
            return Err(err);
        }
    };
    let mut builder = client.request(method, target);
    for (name, value) in &request.headers {
        if nominated.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        if should_forward_http_proxy_header(name, managed_host, state.gateway) {
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    let response = builder.body(request.body).send().await.with_context(|| {
        format!(
            "HTTP proxy request failed method={} host={}:{}",
            request.method, host, port
        )
    });
    let response = match response {
        Ok(response) => response,
        Err(err) => {
            let _ = write_plain_error(&mut stream, StatusCode::BAD_GATEWAY).await;
            return Err(err);
        }
    };
    write_upstream_response(&mut stream, response, true)
        .await
        .with_context(|| {
            format!(
                "HTTP proxy response failed method={} host={}:{}",
                request.method, host, port
            )
        })?;
    Ok(())
}

async fn serve_direct_tunnel(
    state: &State,
    mut client: TcpStream,
    upstream: &Arc<Snapshot>,
    host: &str,
    port: u16,
    peer: &str,
    verbose: bool,
) -> Result<()> {
    // A tunnel still connecting when its generation retires is dropped.
    let Some(connected) =
        until_retired(state, connect_passthrough_target(upstream, host, port)).await
    else {
        return Ok(());
    };
    let mut upstream = match connected {
        Ok(upstream) => upstream,
        Err(err) => {
            let _ = write_plain_error(&mut client, StatusCode::BAD_GATEWAY).await;
            return Err(err).with_context(|| {
                format!("failed to open tunnel to {host}:{port} for local client {peer}")
            });
        }
    };
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .context("failed to acknowledge direct CONNECT")?;
    if verbose {
        eprintln!("tunnel accepted host={host}:{port} remote={peer}");
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .with_context(|| format!("direct tunnel copy failed for {host}:{port}"))?;
    Ok(())
}

#[cfg(test)]
async fn serve_managed_tls(state: Arc<State>, stream: TcpStream, host: &str) -> Result<()> {
    serve_managed_tls_on(state, stream, host, EntryPoint::Main).await
}

async fn serve_managed_tls_on(
    state: Arc<State>,
    stream: TcpStream,
    host: &str,
    entry: EntryPoint,
) -> Result<()> {
    let tls_config = state.tls_config_for_host(host)?;
    let acceptor = TlsAcceptor::from(tls_config);
    let Some(accepted) = until_retired(&state, acceptor.accept(stream)).await else {
        return Ok(());
    };
    let tls_stream = accepted.with_context(|| format!("client TLS handshake failed for {host}"))?;
    // Do not log request contents here.  The Desktop compatibility boundary is
    // negotiated before HTTP begins, so the host and ALPN alone identify a
    // browser transport change without exposing credentials or prompts.
    let alpn = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|value| String::from_utf8_lossy(value).into_owned())
        .unwrap_or_else(|| "none".to_string());
    let mut reader = BufReader::new(tls_stream);
    let mut handled_requests = 0usize;

    loop {
        // An idle keep-alive connection of a retired generation closes; a
        // request read meanwhile is never dispatched.
        let Some(read) = until_retired(&state, read_http_request(&mut reader)).await else {
            return Ok(());
        };
        let mut request = match read {
            Ok(request) => request,
            Err(err) => {
                if is_idle_http_connection_end(&err) {
                    return Ok(());
                }
                let _ = write_plain_error(reader.get_mut(), request_read_error_status(&err)).await;
                return Err(err).with_context(|| {
                    format!(
                        "managed TLS stream ended host={host} alpn={alpn} requests_handled={handled_requests}"
                    )
                });
            }
        };
        if state.is_retired() {
            return Ok(());
        }
        handled_requests += 1;
        let close_after = request_wants_close(&request);

        if entry == EntryPoint::ClaudeDesktop
            && claude_desktop::handle(&state, reader.get_mut(), &request, host, close_after).await?
        {
            if close_after {
                return Ok(());
            }
            continue;
        }
        let local_path = if host == ANTHROPIC_HOST
            && entry == EntryPoint::Main
            && request.method == "GET"
            && state.profiles.is_some()
        {
            request_path(&request.target).ok()
        } else {
            None
        };
        if let Some(profiles) = &state.profiles
            && let Some(path) = local_path.as_deref()
            && (path == state_path() || path == capabilities_path())
            && state_request_names_this_host(&request)
            && state_request_has_token(&request, &state.ca_key_pem)
        {
            // Provider profiles: the proxy's applied state or capabilities,
            // only over a TLS connection verified against this
            // environment's CA, and only to a process of this user (the
            // token bound to the path). Never forwarded; with profiles off,
            // or without the token, these paths are the 204 fallback.
            let body = if path == state_path() {
                profiles.state_body()
            } else {
                profiles.capabilities_body()
            };
            write_static_response_with_headers(
                reader.get_mut(),
                StatusCode::OK,
                "application/json",
                &body,
                close_after,
                &[("Cache-Control", "no-store")],
            )
            .await?;
            if close_after {
                return Ok(());
            }
            continue;
        }
        if host == ANTHROPIC_HOST {
            if let Some(resp) = local_sidecar_response(&request) {
                if state.verbose {
                    // Log only the path: sidecar queries can carry user data
                    // (for example the WebFetch preflight's `domain=`).
                    eprintln!(
                        "local sidecar response method={} path={} status={} reason={} close_after={}",
                        request.method,
                        request_path(&request.target).unwrap_or_else(|_| "<invalid>".to_string()),
                        resp.status,
                        resp.reason,
                        close_after
                    );
                }
                // HTTP methods are case-sensitive; only a real HEAD drops the body.
                let body = if request.method == "HEAD" {
                    b"".as_slice()
                } else {
                    resp.body
                };
                write_static_response(
                    reader.get_mut(),
                    resp.status,
                    resp.content_type,
                    body,
                    close_after,
                )
                .await?;
            } else {
                let path = request_path(&request.target)?;
                if !is_forwarded_anthropic_path(&path) {
                    if state.verbose {
                        eprintln!(
                            "local sidecar fallback method={} path={} status=204 reason=unknown_anthropic_sidecar close_after={}",
                            request.method, path, close_after
                        );
                    }
                    write_static_response(
                        reader.get_mut(),
                        StatusCode::NO_CONTENT,
                        "text/plain",
                        b"",
                        close_after,
                    )
                    .await?;
                } else {
                    let provider = match (&state.profiles, entry) {
                        (Some(profiles), EntryPoint::Main) => {
                            match profiles.decide(&request.headers) {
                                MainDecision::Preserve => None,
                                MainDecision::Forward(grant) => Some(grant),
                                MainDecision::Reply { status, body, kind } => {
                                    if state.verbose {
                                        eprintln!(
                                            "inbound credential rejected path={path} kind={kind} status={status}"
                                        );
                                    }
                                    // No profile selected, or a store that
                                    // cannot be used: a local state the user
                                    // must fix, so Claude Code shows it at
                                    // once instead of retrying. (`unknown`
                                    // and `restart_pending` clear by
                                    // themselves: retries help there.)
                                    let headers: &[(&str, &str)] = if status == 503
                                        && matches!(kind, "no_active_profile" | "broken")
                                    {
                                        &[("x-should-retry", "false")]
                                    } else {
                                        &[]
                                    };
                                    write_static_response_with_headers(
                                        reader.get_mut(),
                                        StatusCode::from_u16(status)?,
                                        "application/json",
                                        &body,
                                        close_after,
                                        headers,
                                    )
                                    .await?;
                                    if close_after {
                                        return Ok(());
                                    }
                                    continue;
                                }
                            }
                        }
                        (Some(profiles), EntryPoint::ClaudeDesktop) => {
                            if let Some(reason) = &profiles.desktop_block {
                                write_static_response(
                                    reader.get_mut(),
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    "application/json",
                                    &serde_json::to_vec(&json!({"error":{"type":"desktop_route_unsupported","message":reason}}))?,
                                    close_after,
                                )
                                .await?;
                                if close_after {
                                    return Ok(());
                                }
                                continue;
                            }
                            None
                        }
                        _ => None,
                    };
                    if let Some(grant) = provider {
                        forward_to_provider(&state, reader.get_mut(), request, close_after, grant)
                            .await?;
                        if close_after {
                            return Ok(());
                        }
                        continue;
                    }
                    let policy = if entry == EntryPoint::Main {
                        CredentialPolicy::Preserve
                    } else {
                        match claude_desktop::credential_policy(&state, &request) {
                            Ok(policy) => policy,
                            Err(error) => {
                                let (status, body) = claude_desktop::auth_error(&error);
                                write_static_response(
                                    reader.get_mut(),
                                    status,
                                    "application/json",
                                    body,
                                    close_after,
                                )
                                .await?;
                                if close_after {
                                    return Ok(());
                                }
                                continue;
                            }
                        }
                    };
                    if policy == CredentialPolicy::DesktopPlaceholder
                        && path == "/v1/messages"
                        && let Err(error) = claude_desktop::inspect_message(&request.body)
                    {
                        let body = serde_json::to_vec(
                            &json!({"error":{"type":"desktop_identity_invalid","message":error.to_string()}}),
                        )?;
                        write_static_response(
                            reader.get_mut(),
                            StatusCode::BAD_REQUEST,
                            "application/json",
                            &body,
                            close_after,
                        )
                        .await?;
                        if close_after {
                            return Ok(());
                        }
                        continue;
                    }
                    forward_to_gateway(
                        &state,
                        reader.get_mut(),
                        request,
                        close_after,
                        GatewayRoute::Anthropic,
                        policy,
                    )
                    .await?;
                }
            }
        } else if host == OPENAI_HOST
            || host == CHATGPT_HOST
            || host == CHAT_OPENAI_HOST
            || host == CHATGPT_AUX_HOST
        {
            state.trace_openai_request(
                if is_websocket_upgrade(&request) {
                    "handshake"
                } else {
                    "request"
                },
                "to_gateway",
                &request,
            );
            let is_chatgpt = matches!(host, CHATGPT_HOST | CHAT_OPENAI_HOST | CHATGPT_AUX_HOST);
            // The Gateway's ordinary Chat relay, if it has one.
            let chat = state.gateway.native_chat();
            if is_chatgpt {
                match normalize_chatgpt_gateway_target(&request.target, chat.as_ref()) {
                    Ok(target) => request.target = target,
                    Err(_) => {
                        let relay = chat.filter(|_| state.chatgpt_chat_passthrough);
                        let ordinary_chat_forwarded = relay.is_some_and(|chat| {
                            normalize_chatgpt_chat_target_with(&request.target, &chat)
                                .map(|target| {
                                    request.target = target;
                                })
                                .is_ok()
                        });
                        if !ordinary_chat_forwarded {
                            if relay.is_none()
                                && let Some(resp) =
                                    chatgpt_chat_disabled_response(&request, chat.as_ref())
                            {
                                write_static_response(
                                    reader.get_mut(),
                                    resp.status,
                                    resp.content_type,
                                    resp.body,
                                    close_after,
                                )
                                .await?;
                                if close_after {
                                    return Ok(());
                                }
                                continue;
                            }
                            if let Some((status, body, reason, headers)) =
                                chatgpt_account_sidecar_response_with(
                                    &request,
                                    state.desktop_features,
                                    &state.env,
                                )
                            {
                                if state.verbose {
                                    eprintln!(
                                        "chatgpt account sidecar response method={} target={} status={} reason={} close_after={}",
                                        request.method, request.target, status, reason, close_after
                                    );
                                }
                                write_static_response_with_headers(
                                    reader.get_mut(),
                                    status,
                                    "application/json",
                                    &body,
                                    close_after,
                                    headers,
                                )
                                .await?;
                                if close_after {
                                    return Ok(());
                                }
                                continue;
                            }
                            if let Some(resp) =
                                chatgpt_sidecar_response_with(&request, state.desktop_features)
                            {
                                if state.verbose {
                                    eprintln!(
                                        "chatgpt sidecar response method={} target={} status={} reason={} close_after={}",
                                        request.method,
                                        request.target,
                                        resp.status,
                                        resp.reason,
                                        close_after
                                    );
                                }
                                write_static_response(
                                    reader.get_mut(),
                                    resp.status,
                                    resp.content_type,
                                    resp.body,
                                    close_after,
                                )
                                .await?;
                                if close_after {
                                    return Ok(());
                                }
                                continue;
                            }
                            return normalize_chatgpt_gateway_target(
                                &request.target,
                                chat.as_ref(),
                            )
                            .map(|_| ());
                        }
                    }
                }
            }
            let path = request_path(&request.target)?;
            // Without a Chat relay, relay paths (already prefixed by the
            // client, or Codex images, however spelled) are refused
            // explicitly — before any WebSocket upgrade, and never answered
            // with an empty success.
            if chat.is_none() && may_reach_chat_relay(&request.target) {
                let resp = chat_relay_disabled_response();
                write_static_response(
                    reader.get_mut(),
                    resp.status,
                    resp.content_type,
                    resp.body,
                    close_after,
                )
                .await?;
                if close_after {
                    return Ok(());
                }
                continue;
            }
            if is_websocket_upgrade(&request) {
                let client_stream = reader.into_inner();
                return serve_openai_websocket(state, client_stream, request).await;
            }
            if is_forwarded_openai_path(&path, chat.as_ref()) {
                // Codex's OAuth request shape is preserved; only the Gateway
                // credential is substituted at this upstream boundary.
                forward_to_gateway(
                    &state,
                    reader.get_mut(),
                    request,
                    close_after,
                    GatewayRoute::OpenAI,
                    CredentialPolicy::Replace,
                )
                .await?;
            } else {
                if state.verbose {
                    eprintln!(
                        "openai sidecar fallback method={} target={} status=204 reason=unknown_openai_path close_after={}",
                        request.method, request.target, close_after
                    );
                }
                write_static_response(
                    reader.get_mut(),
                    StatusCode::NO_CONTENT,
                    "text/plain",
                    b"",
                    close_after,
                )
                .await?;
            }
        }

        if close_after {
            return Ok(());
        }
    }
}

fn build_openai_websocket_request(
    upstream_url: &Url,
    incoming_headers: &[(String, String)],
    gateway_key: &str,
    extension: &dyn GatewayExtension,
    sign: impl FnOnce(&str, &str) -> Vec<(&'static str, String)>,
) -> Result<tungstenite::http::Request<()>> {
    let mut upstream_request = upstream_url
        .as_str()
        .into_client_request()
        .context("failed to build Gateway WebSocket request")?;

    // Preserve Codex's WebSocket handshake and client metadata while changing
    // only the destination and the Gateway credential. The generated request
    // key is replaced with Codex's key so the client-facing accept value is
    // derived from the exact incoming handshake.
    let upstream_headers = upstream_request.headers_mut();
    let nominated = connection_nominated_headers(incoming_headers);
    let mut copied_names = std::collections::HashSet::new();
    for (name, value) in incoming_headers {
        if nominated.contains(&name.to_ascii_lowercase()) && !is_websocket_handshake_header(name) {
            continue;
        }
        if name.eq_ignore_ascii_case("sec-websocket-extensions") {
            // The Rust upstream relay does not enable a compression codec.
            // Do not negotiate permessage-deflate on that leg; otherwise the
            // upstream can send RSV1 frames that the relay cannot decode.
            continue;
        }
        // Reserved names can never be handshake headers (refused when the
        // brand and extension are installed), so this copy cannot relay one.
        if is_websocket_handshake_header(name)
            || should_forward_request_header_to_gateway(name, true, extension)
        {
            let header_name = HeaderName::from_bytes(name.as_bytes())
                .with_context(|| format!("invalid WebSocket header name {name:?}"))?;
            let header_value = HeaderValue::from_str(value)
                .with_context(|| format!("invalid WebSocket header value for {name:?}"))?;
            // Replace a generated handshake default once, then preserve all
            // client values (including duplicate future control headers).
            if copied_names.insert(header_name.clone()) {
                upstream_headers.remove(&header_name);
            }
            upstream_headers.append(header_name, header_value);
        }
    }
    upstream_headers.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_str(&format!("Bearer {}", gateway_key))
            .context("failed to build Gateway WebSocket authorization")?,
    );
    upstream_headers.insert(
        HeaderName::from_static("host"),
        HeaderValue::from_str(upstream_url.authority())
            .context("invalid Gateway WebSocket host")?,
    );
    // Only the handshake is signed, against the exact request-target sent.
    let target = upstream_request
        .uri()
        .path_and_query()
        .map_or_else(|| "/".to_string(), |target| target.as_str().to_string());
    // Like HTTP, a signature that cannot be encoded is skipped, never fatal.
    for (name, value) in sign(upstream_request.method().as_str(), &target) {
        if let Ok(value) = HeaderValue::from_str(&value) {
            upstream_request
                .headers_mut()
                .insert(HeaderName::from_static(name), value);
        }
    }

    Ok(upstream_request)
}

async fn serve_openai_websocket(
    state: Arc<State>,
    mut client_stream: TlsStream<TcpStream>,
    request: IncomingRequest,
) -> Result<()> {
    let sec_key = header_value(&request.headers, "sec-websocket-key")
        .context("OpenAI WebSocket request did not include Sec-WebSocket-Key")?;
    // Subscribe BEFORE resolving the route so a hot-switch during the handshake
    // is still observed immediately when the relay loop begins.
    let route_watch = state
        .codex_runtime
        .as_ref()
        .map(|rt| rt.subscribe_route_changes());
    let (codex_route, codex_egress) = state.effective_codex_route();
    let route = &codex_route;
    if let Some(body) = route.refusal_body() {
        // Refused before any upgrade: the handshake gets a plain answer
        // (`x-should-retry` as on HTTP; Codex does not read it).
        return write_static_response_with_headers(
            &mut client_stream,
            StatusCode::SERVICE_UNAVAILABLE,
            "application/json",
            &body,
            true,
            &[("x-should-retry", "false")],
        )
        .await;
    }
    let upstream_url = state.websocket_upstream_url(&request.target, route)?;
    let upstream_request = build_openai_websocket_request(
        &upstream_url,
        &request.headers,
        &route.api_key,
        state.gateway,
        |method, target| {
            state.gateway_signature(
                Transport::WebSocket,
                route,
                method,
                target,
                Some(&route.api_key),
            )
        },
    )?;

    // A fresh session cache per connection, as tokio-tungstenite's own
    // connector builds, so Gateway WebSocket handshakes never resume.
    let mut websocket_tls = state.websocket_tls.clone();
    websocket_tls.resumption = rustls::client::Resumption::default();
    let connector = Connector::Rustls(Arc::new(websocket_tls));
    let websocket_host = upstream_url
        .host_str()
        .context("Gateway WebSocket URL has no host")?
        .to_string();
    let websocket_port = upstream_url
        .port_or_known_default()
        .context("Gateway WebSocket URL has no port")?;
    let upstream_tcp = match state
        .http
        .connect_with(
            upstream_url.scheme() == "wss",
            &websocket_host,
            websocket_port,
            &codex_egress,
        )
        .await
    {
        Ok(stream) => stream,
        Err(error) => {
            let _ = write_plain_error(&mut client_stream, StatusCode::BAD_GATEWAY).await;
            return Err(error).context("failed to connect to the Gateway WebSocket");
        }
    };
    let (upstream_ws, upstream_response) =
        match client_async_tls_with_config(upstream_request, upstream_tcp, None, Some(connector))
            .await
        {
            Ok(result) => result,
            Err(tungstenite::Error::Http(response))
                if relays_websocket_rejection(response.status().as_u16()) =>
            {
                let _ = client_stream
                    .write_all(&build_openai_websocket_rejection(&response))
                    .await;
                let _ = client_stream.flush().await;
                bail!("Gateway WebSocket handshake returned {}", response.status());
            }
            Err(error) => {
                let _ = write_plain_error(&mut client_stream, StatusCode::BAD_GATEWAY).await;
                return Err(error).context("failed to establish Gateway WebSocket");
            }
        };
    if upstream_response.status().as_u16() != 101 {
        let _ = write_plain_error(&mut client_stream, StatusCode::BAD_GATEWAY).await;
        bail!(
            "Gateway WebSocket handshake returned {}",
            upstream_response.status()
        );
    }

    let accept_key = tungstenite::handshake::derive_accept_key(sec_key.as_bytes());
    // The client-facing side uses a raw WebSocket stream without an extension
    // codec. Do not accept permessage-deflate back to Codex; otherwise Codex
    // may send frames with RSV1 set and the raw client-side relay rejects them
    // as compressed.
    client_stream
        .write_all(&build_openai_websocket_response(
            &accept_key,
            upstream_response.headers(),
        ))
        .await
        .context("failed to acknowledge Codex WebSocket")?;

    let client_ws = WebSocketStream::from_raw_socket(client_stream, Role::Server, None).await;
    let redactor = TraceRedactor::from_headers(&request.headers);
    relay_openai_websocket_until(client_ws, upstream_ws, route_watch, |direction, message| {
        state.trace_openai_frame(direction, message, &redactor)
    })
    .await
}

#[cfg(test)]
async fn relay_openai_websocket<C, U>(
    client_ws: WebSocketStream<C>,
    upstream_ws: WebSocketStream<U>,
    trace: impl Fn(&str, &Message),
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    relay_openai_websocket_until(client_ws, upstream_ws, None, trace).await
}

async fn relay_openai_websocket_until<C, U>(
    client_ws: WebSocketStream<C>,
    upstream_ws: WebSocketStream<U>,
    mut route_watch: Option<tokio::sync::watch::Receiver<u64>>,
    trace: impl Fn(&str, &Message),
) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (mut client_sink, mut client_source) = client_ws.split();
    let (mut upstream_sink, mut upstream_source) = upstream_ws.split();

    loop {
        tokio::select! {
            biased;
            changed = async {
                match route_watch.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if changed.is_ok() {
                    // Effective Codex provider/key/egress switched: close both
                    // sides gracefully so Codex reconnects on the new route.
                    let close = Message::Close(Some(tungstenite::protocol::CloseFrame {
                        code: tungstenite::protocol::frame::coding::CloseCode::Restart,
                        reason: "codex provider switched".into(),
                    }));
                    let _ = tokio::join!(
                        timeout(WEBSOCKET_CLOSE_TIMEOUT, client_sink.send(close.clone())),
                        timeout(WEBSOCKET_CLOSE_TIMEOUT, upstream_sink.send(close)),
                    );
                    return Ok(());
                }
                route_watch = None;
            }
            client_message = client_source.next() => {
                match client_message {
                    Some(Ok(message)) => {
                        let is_close = message.is_close();
                        trace("to_gateway", &message);
                        upstream_sink.send(message).await.context("failed to forward Codex WebSocket frame to Gateway")?;
                        if is_close { return Ok(()); }
                    }
                    Some(Err(error)) => {
                        if matches!(error, tungstenite::Error::Capacity(_)) {
                            // A Codex message over the frame limit (base64 screenshots) never
                            // reaches the Gateway. Say why on both sides, best effort, instead of
                            // dropping the Gateway connection without a close frame; Codex then
                            // retries and falls back to HTTPS as before.
                            let _ = tokio::join!(
                                timeout(WEBSOCKET_CLOSE_TIMEOUT, upstream_sink.send(message_too_big_close())),
                                timeout(WEBSOCKET_CLOSE_TIMEOUT, client_sink.send(message_too_big_close())),
                            );
                        }
                        return Err(error).context("Codex WebSocket read failed");
                    }
                    None => return Ok(()),
                }
            }
            upstream_message = upstream_source.next() => {
                match upstream_message {
                    Some(Ok(message)) => {
                        let is_close = message.is_close();
                        trace("from_gateway", &message);
                        client_sink.send(message).await.context("failed to forward Gateway WebSocket frame to Codex")?;
                        if is_close { return Ok(()); }
                    }
                    Some(Err(error)) => return Err(error).context("Gateway WebSocket read failed"),
                    None => return Ok(()),
                }
            }
        }
    }
}

const WEBSOCKET_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

fn message_too_big_close() -> Message {
    Message::Close(Some(tungstenite::protocol::CloseFrame {
        code: tungstenite::protocol::frame::coding::CloseCode::Size,
        reason: "message too big".into(),
    }))
}

fn build_openai_websocket_response(
    accept_key: &str,
    upstream_headers: &tungstenite::http::HeaderMap,
) -> Vec<u8> {
    let mut response = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept_key}\r\n"
    )
    .into_bytes();
    append_websocket_upstream_headers(&mut response, upstream_headers);
    response.extend_from_slice(b"\r\n");
    response
}

const MAX_WEBSOCKET_REJECTION_BODY: usize = 64 * 1024;

/// Gateway handshake rejections that Codex handles better than a generic 502.
/// Measured with Codex 0.164: 400 ends the turn without the 5 WebSocket
/// retries and HTTPS fallback, and 426 falls back to HTTPS at once. A relayed
/// 401 triggers Codex auth recovery and roughly triples the handshakes, and
/// 403/429/5xx behave the same as 502, so those keep the 502.
fn relays_websocket_rejection(status: u16) -> bool {
    matches!(status, 400 | 426)
}

fn build_openai_websocket_rejection(
    upstream: &tungstenite::http::Response<Option<Vec<u8>>>,
) -> Vec<u8> {
    let status = upstream.status();
    let reason = status.canonical_reason().unwrap_or("");
    // tungstenite keeps only the bytes buffered after the headers, without
    // decoding chunked or compressed framing. Relay that body only when it is
    // provably the complete identity body; otherwise send the status reason.
    let headers = upstream.headers();
    let buffered = upstream.body().as_deref().unwrap_or_default();
    let mut lengths = headers.get_all("content-length").iter();
    let complete = headers.get("transfer-encoding").is_none()
        && headers.get("content-encoding").is_none()
        && buffered.len() <= MAX_WEBSOCKET_REJECTION_BODY
        && lengths
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<usize>().ok())
            == Some(buffered.len())
        && lengths.next().is_none();
    let body = if complete {
        buffered
    } else {
        reason.as_bytes()
    };
    let mut response = format!(
        "HTTP/1.1 {} {reason}\r\nConnection: close\r\nContent-Length: {}\r\n",
        status.as_u16(),
        body.len()
    )
    .into_bytes();
    let mut headers = headers.clone();
    if !complete {
        // Drop metadata that described the replaced body.
        for name in [
            "content-type",
            "content-encoding",
            "content-range",
            "content-md5",
            "content-digest",
            "repr-digest",
            "digest",
            "etag",
            "last-modified",
        ] {
            headers.remove(name);
        }
    }
    append_websocket_upstream_headers(&mut response, &headers);
    response.extend_from_slice(b"\r\n");
    response.extend_from_slice(body);
    response
}

fn append_websocket_upstream_headers(
    response: &mut Vec<u8>,
    upstream_headers: &tungstenite::http::HeaderMap,
) {
    let nominated: std::collections::HashSet<String> = upstream_headers
        .get_all("connection")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();
    for (name, value) in upstream_headers {
        let lower = name.as_str();
        if !should_forward_response_header(lower)
            || nominated.contains(lower)
            || matches!(
                lower,
                "authorization" | "cookie" | "set-cookie" | "chatgpt-account-id"
            )
            || (lower.starts_with("sec-websocket-") && lower != "sec-websocket-protocol")
        {
            continue;
        }
        response.extend_from_slice(name.as_str().as_bytes());
        response.extend_from_slice(b": ");
        response.extend_from_slice(value.as_bytes());
        response.extend_from_slice(b"\r\n");
    }
}

async fn read_http_request<R>(reader: &mut R) -> Result<IncomingRequest>
where
    R: AsyncBufRead + Unpin,
{
    read_http_request_with_timeouts(reader, HEADER_READ_TIMEOUT, BODY_READ_TIMEOUT).await
}

async fn read_http_request_with_timeouts<R>(
    reader: &mut R,
    header_wait: Duration,
    body_wait: Duration,
) -> Result<IncomingRequest>
where
    R: AsyncBufRead + Unpin,
{
    let request_line = read_http_request_line(reader, header_wait).await?;
    let parts = request_line.split_whitespace().collect::<Vec<_>>();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/") {
        bail!("invalid HTTP request line");
    }

    let mut headers = Vec::new();
    let mut header_bytes = request_line.len();
    let header_deadline = tokio::time::Instant::now() + header_wait;
    loop {
        let line = timeout_at(header_deadline, read_line_limited(reader))
            .await
            .map_err(|_| RequestReadFailure(StatusCode::REQUEST_TIMEOUT))??;
        header_bytes += line.len();
        if header_bytes > MAX_HEADER_BYTES {
            bail!("HTTP headers are too large");
        }
        if is_blank_line(&line) {
            break;
        }
        let trimmed = trim_crlf(&line);
        let Some((name, value)) = trimmed.split_once(':') else {
            bail!("invalid HTTP header line");
        };
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }

    let body = tokio::time::timeout(body_wait, read_request_body(reader, &headers))
        .await
        .map_err(|_| RequestReadFailure(StatusCode::REQUEST_TIMEOUT))??;
    Ok(IncomingRequest {
        method: parts[0].to_string(),
        target: parts[1].to_string(),
        http_version: parts[2].to_string(),
        headers,
        body,
    })
}

async fn read_http_request_line<R>(reader: &mut R, wait: Duration) -> Result<String>
where
    R: AsyncBufRead + Unpin,
{
    let deadline = tokio::time::Instant::now() + wait;
    // Chromium opens TLS preconnections before it has an HTTP request. Only
    // zero-byte idle connections are quiet; a partial request remains an error.
    let first = timeout_at(deadline, reader.fill_buf())
        .await
        .context("idle HTTP connection timed out before request line")?
        .map_err(|error| {
            let error = anyhow::Error::from(error);
            if is_peer_connection_close(&error) {
                // No HTTP bytes have been consumed. Chromium may cancel a
                // preconnection or close a reused socket during a cold launch.
                error.context("idle HTTP connection reset before request line")
            } else {
                error
            }
        })
        .context("failed to read HTTP request start")?;
    if first.is_empty() {
        bail!("idle HTTP connection closed before request line");
    }
    timeout_at(deadline, read_line_limited(reader))
        .await
        .context("timed out reading HTTP request line")?
}

async fn read_request_body<R>(reader: &mut R, headers: &[(String, String)]) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    read_request_body_with_limit(reader, headers, MAX_REQUEST_BODY_BYTES).await
}

async fn read_request_body_with_limit<R>(
    reader: &mut R,
    headers: &[(String, String)],
    limit: usize,
) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    if header_contains(headers, "transfer-encoding", "chunked") {
        return read_chunked_body_with_limit(reader, limit).await;
    }
    let Some(content_length) = header_value(headers, "content-length") else {
        return Ok(Vec::new());
    };
    let length = content_length
        .parse::<usize>()
        .with_context(|| format!("invalid content-length {content_length:?}"))?;
    if length > limit {
        return Err(RequestReadFailure(StatusCode::PAYLOAD_TOO_LARGE).into());
    }
    let mut body = Vec::new();
    reader
        .take(length as u64)
        .read_to_end(&mut body)
        .await
        .context("failed to read request body")?;
    if body.len() != length {
        bail!("incomplete request body");
    }
    Ok(body)
}

#[cfg(test)]
async fn read_chunked_body<R>(reader: &mut R) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    read_chunked_body_with_limit(reader, MAX_REQUEST_BODY_BYTES).await
}

async fn read_chunked_body_with_limit<R>(reader: &mut R, limit: usize) -> Result<Vec<u8>>
where
    R: AsyncBufRead + Unpin,
{
    let mut body = Vec::new();
    loop {
        let size_line = read_line_limited(reader).await?;
        let size_hex = trim_crlf(&size_line).split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .with_context(|| format!("invalid chunk size {size_hex:?}"))?;
        if size == 0 {
            let mut trailer_bytes = 0usize;
            loop {
                let trailer = read_line_limited(reader).await?;
                trailer_bytes += trailer.len();
                if trailer_bytes > MAX_HEADER_BYTES {
                    bail!("HTTP trailers are too large");
                }
                if is_blank_line(&trailer) {
                    break;
                }
            }
            break;
        }
        let start = body.len();
        let end = start
            .checked_add(size)
            .filter(|end| *end <= limit)
            .ok_or(RequestReadFailure(StatusCode::PAYLOAD_TOO_LARGE))?;
        reader
            .take(size as u64)
            .read_to_end(&mut body)
            .await
            .context("failed to read chunk body")?;
        if body.len() != end {
            bail!("incomplete chunk body");
        }
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .context("failed to read chunk terminator")?;
        if crlf != *b"\r\n" {
            bail!("invalid chunk terminator");
        }
    }
    Ok(body)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum GatewayRoute {
    Anthropic,
    OpenAI,
}
async fn forward_to_gateway<W>(
    state: &State,
    writer: &mut W,
    request: IncomingRequest,
    close_after: bool,
    gateway: GatewayRoute,
    credentials: CredentialPolicy,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let preferences_path = state
        .env
        .codex_config_dir()
        .ok()
        .map(|home| home.join(".codex-global-state.json"));
    forward_to_gateway_with_preferences_path(
        state,
        writer,
        request,
        close_after,
        gateway,
        credentials,
        preferences_path.as_deref(),
    )
    .await
}

async fn forward_to_gateway_with_preferences_path<W>(
    state: &State,
    writer: &mut W,
    request: IncomingRequest,
    close_after: bool,
    gateway: GatewayRoute,
    credentials: CredentialPolicy,
    preferences_path: Option<&std::path::Path>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    // Preserve is the only exit that forwards a caller's credential as it
    // is (Claude Code without provider profiles, or before the store is
    // enabled). The rules every distribution shares hold here, before
    // anything is sent; every other policy drops the caller's credentials.
    if credentials == CredentialPolicy::Preserve
        && let Some(refusal) =
            crate::provider_profiles::caller_credential_refusal(&request.headers, true)
    {
        if state.verbose {
            // The kind only, never a credential value.
            eprintln!(
                "inbound credential rejected path={} kind={} status=401",
                request_path(&request.target).unwrap_or_else(|_| "<invalid>".to_string()),
                refusal.kind
            );
        }
        return write_static_response(
            writer,
            StatusCode::UNAUTHORIZED,
            "application/json",
            &refusal.body,
            close_after,
        )
        .await;
    }
    let owned_codex;
    let (route, egress) = match gateway {
        GatewayRoute::Anthropic => (
            state.route_for_host(ANTHROPIC_HOST),
            crate::upstream_proxy::EgressChoice::Inherit,
        ),
        GatewayRoute::OpenAI => {
            let (codex_route, codex_egress) = state.effective_codex_route();
            owned_codex = codex_route;
            (&owned_codex, codex_egress)
        }
    };
    if let Some(body) = route.refusal_body() {
        if state.verbose {
            let reason = route
                .unusable
                .as_ref()
                .map_or("route_unusable", RouteUnusable::error_type);
            eprintln!(
                "request refused path={} reason={reason} status=503",
                request_path(&request.target).unwrap_or_else(|_| "<invalid>".to_string())
            );
        }
        return write_static_response_with_headers(
            writer,
            StatusCode::SERVICE_UNAVAILABLE,
            "application/json",
            &body,
            close_after,
            &[("x-should-retry", "false")],
        )
        .await;
    }
    let replace_authorization = credentials != CredentialPolicy::Preserve;
    let upstream_url = state.upstream_url(&request.target, route)?;
    let method = Method::from_bytes(request.method.as_bytes())
        .with_context(|| format!("unsupported HTTP method {}", request.method))?;
    let client = state
        .http
        .for_url_with(upstream_url.as_str(), &egress)
        .await?;
    let mut builder = client.request(method, &upstream_url);

    let mut has_authorization = false;
    let mut forwarded_authorization = Vec::new();
    let nominated = connection_nominated_headers(&request.headers);
    for (name, value) in &request.headers {
        if nominated.contains(&name.to_ascii_lowercase()) {
            continue;
        }
        if name.eq_ignore_ascii_case("authorization") {
            has_authorization = true;
        }
        // Any policy but Preserve drops every caller credential header
        // (including a stray `x-api-key`) before the route key is added.
        if should_forward_request_header_to_gateway(name, replace_authorization, state.gateway) {
            if name.eq_ignore_ascii_case("authorization") {
                forwarded_authorization.push(value.as_str());
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
    }
    // The proof binds the exact Bearer credential the Gateway receives:
    // either the substituted Gateway key or a single client-supplied Bearer.
    let proof_bearer = if replace_authorization || !has_authorization {
        builder = builder.bearer_auth(&*route.api_key);
        Some(route.api_key.as_str())
    } else {
        match forwarded_authorization.as_slice() {
            [value] => bearer_token(value),
            _ => None,
        }
    };

    // Native Mac requires only the provider-issued device proof. The Gateway
    // verifies its scoped digest and original account before forwarding it.
    // Session/auth cookies still never cross this credential substitution.
    let chat = state.gateway.native_chat();
    if gateway == GatewayRoute::OpenAI
        && replace_authorization
        && let Some(chat) = chat
        && is_chatgpt_device_cookie_target(&request.target)
        && !nominated.contains("cookie")
        && let Some(cookie) = chatgpt_device_cookie(&request.headers, chat.rejected_device_proofs)?
    {
        builder = builder.header("Cookie", cookie);
    }

    let request_method = request.method.clone();
    let upload = is_chatgpt_upload_target(&request.target);
    let request_target = if upload {
        request
            .target
            .split('?')
            .next()
            .unwrap_or_default()
            .to_string()
    } else {
        request.target.clone()
    };
    let log_upstream_url = if upload {
        upstream_url.split('?').next().unwrap_or_default()
    } else {
        &upstream_url
    };
    let request_bytes = request.body.len();
    // Without a Chat relay the preference file is never read.
    let preserve_chat_preference = chat
        .filter(|_| {
            gateway == GatewayRoute::OpenAI
                && state.chatgpt_chat_passthrough
                && replace_authorization
                && is_fresh_chat_init(&request)
                && preferences_path.and_then(saved_chat_model_at).is_some()
        })
        .map(|chat| chat.preference_restored_header);
    if state.verbose {
        eprintln!(
            "forward request method={} target={} upstream={} bytes={} close_after={}",
            request_method, request_target, log_upstream_url, request_bytes, close_after
        );
    }
    let started = Instant::now();
    let response = async {
        let mut upstream_request = builder.body(request.body).build()?;
        // Signed per attempt against the final URL, so ts/nonce are fresh.
        let target = gateway::wire_target(upstream_request.url());
        for (name, value) in state.gateway_signature(
            Transport::Http,
            route,
            upstream_request.method().as_str(),
            &target,
            proof_bearer,
        ) {
            if let Ok(value) = reqwest::header::HeaderValue::from_str(&value) {
                upstream_request
                    .headers_mut()
                    .insert(reqwest::header::HeaderName::from_static(name), value);
            }
        }
        client.execute(upstream_request).await
    }
    .await
    .map_err(|error| {
        if upload { error.without_url() } else { error }
    }).with_context(|| {
        format!(
            "request phase failed forwarding {request_method} {request_target} to {log_upstream_url}"
        )
    })?;
    let outcome = if let Some(restored_header) = preserve_chat_preference {
        write_chat_init_response(writer, response, close_after, restored_header).await
    } else {
        write_upstream_response(writer, response, close_after).await
    }
    .with_context(|| {
        format!("response phase failed forwarding {request_method} {request_target}")
    })?;
    if state.verbose {
        eprintln!(
            "forward response method={} target={} status={} elapsed_ms={} response_bytes={} chunks={}",
            request_method,
            request_target,
            outcome.status,
            started.elapsed().as_millis(),
            outcome.response_bytes,
            outcome.chunks
        );
    }
    Ok(())
}

/// Forwards a Claude request to the provider the profile check selected
/// (provider profiles). The plan (route, URL and body) is fixed from one
/// snapshot until the response ends; the caller's credential headers and
/// cookies never leave: exactly one credential header for the provider is
/// added. The body is the client's, except that a mapping profile may
/// replace the top-level `model` string.
async fn forward_to_provider<W>(
    state: &State,
    writer: &mut W,
    request: IncomingRequest,
    close_after: bool,
    grant: crate::provider_profiles::Grant,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let IncomingRequest {
        method: request_method_text,
        target: request_target_text,
        headers: request_headers,
        body: request_body,
        ..
    } = request;
    // The URL the credential is sent to is checked after normalization
    // (dot segments and their encodings), and exactly that URL is used.
    let pinned = match grant.pin(
        &request_method_text,
        &request_target_text,
        &request_headers,
        request_body,
    ) {
        Ok(pinned) => pinned,
        Err(crate::provider_profiles::Refusal::Path(reason)) => {
            if state.verbose {
                eprintln!(
                    "provider request refused method={} reason={reason}",
                    request_method_text
                );
            }
            let body = serde_json::to_vec(&json!({
                "type": "error",
                "error": {"type": "invalid_request_error", "message": format!("{} does not forward this request ({reason})", BRAND.binary_name)},
            }))?;
            write_static_response(
                writer,
                StatusCode::BAD_REQUEST,
                "application/json",
                &body,
                close_after,
            )
            .await?;
            return Ok(());
        }
        Err(crate::provider_profiles::Refusal::Mapping { body, kind }) => {
            if state.verbose {
                eprintln!(
                    "provider request refused method={} reason={kind}",
                    request_method_text
                );
            }
            // A setting the user must change: Claude Code shows it at once
            // instead of retrying.
            write_static_response_with_headers(
                writer,
                StatusCode::from_u16(crate::model_map::reject::Rejection::STATUS)?,
                "application/json",
                &body,
                close_after,
                &[("x-should-retry", "false")],
            )
            .await?;
            return Ok(());
        }
    };
    let route = Arc::clone(pinned.route());
    // A saved key that is a local secret (an earlier version could save
    // one) is never sent; only requests to that provider are refused.
    if crate::local_secret::issuer(route.credential.trim()).is_some() {
        if state.verbose {
            eprintln!(
                "provider request refused method={} provider={} reason=key_is_local_secret",
                request_method_text, route.provider_id
            );
        }
        return write_static_response_with_headers(
            writer,
            StatusCode::SERVICE_UNAVAILABLE,
            "application/json",
            &crate::provider_profiles::local_secret_key_refusal(&route.name),
            close_after,
            &[("x-should-retry", "false")],
        )
        .await;
    }
    let url = pinned.url.clone();
    let upstream_url = url
        .as_str()
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    let method = Method::from_bytes(request_method_text.as_bytes())
        .with_context(|| format!("unsupported HTTP method {}", request_method_text))?;
    let client = state.http.for_url_with(url.as_str(), &route.egress).await?;
    let mut builder = client.request(method, url);
    for (name, value) in provider_request_headers(&request_headers, route.auth_style, state.gateway)
    {
        builder = builder.header(name, value);
    }
    let (name, value) = provider_credential_header(route.auth_style, &route.credential)?;
    builder = builder.header(name, value);
    let request_method = request_method_text.clone();
    // Logs and errors never carry the query.
    let request_target = request_target_text
        .split('?')
        .next()
        .unwrap_or_default()
        .to_string();
    if state.verbose {
        let mapped = match pinned.model_plan().basis() {
            crate::model_map::plan::Basis::Model { tier, rule } => format!(
                " tier={} rule={rule:?} renamed={}",
                tier.key(),
                pinned.model_plan().renamed().is_some()
            ),
            _ => String::new(),
        };
        eprintln!(
            "forward request method={} target={} provider={} upstream={} bytes={}{mapped} close_after={}",
            request_method,
            request_target,
            route.provider_id,
            upstream_url,
            pinned.model_plan().body().len(),
            close_after
        );
    }
    let started = Instant::now();
    let full_url = url_with_query(&request_target_text, &upstream_url);
    let response = builder
        .body(pinned.model_plan().body().clone())
        .send()
        .await
        // The client error carries the full URL (with the query).
        .map_err(|error| error.without_url())
        .with_context(|| {
            format!(
                "request phase failed forwarding {request_method} {request_target} to {upstream_url}"
            )
        })?;
    let outcome = write_upstream_response(writer, response, close_after)
        .await
        .map_err(|error| without_query(error, full_url.as_deref(), &upstream_url))
        .with_context(|| {
            format!("response phase failed forwarding {request_method} {request_target}")
        })?;
    if state.verbose {
        eprintln!(
            "forward response method={} target={} status={} elapsed_ms={} response_bytes={} chunks={}",
            request_method,
            request_target,
            outcome.status,
            started.elapsed().as_millis(),
            outcome.response_bytes,
            outcome.chunks
        );
    }
    drop(route);
    drop(pinned);
    Ok(())
}

/// `upstream` with the target's query, when it has one.
fn url_with_query(target: &str, upstream: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    Some(format!("{upstream}?{query}"))
}

/// An error whose text no longer names the URL with its query (body
/// errors of the HTTP client carry it); the chain is flattened.
fn without_query(error: anyhow::Error, full_url: Option<&str>, upstream: &str) -> anyhow::Error {
    let Some(full_url) = full_url else {
        return error;
    };
    let text = format!("{error:#}");
    if !text.contains(full_url) {
        return error;
    }
    anyhow::anyhow!(text.replace(full_url, upstream))
}

/// The provider URL for a forwarded Claude request: the base URL joined
/// with the request target and normalized, accepted only when the final
/// method and path (below the base path) are a Messages, count_tokens or
/// Models request. Errors are fixed reason codes.
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) fn provider_upstream_url(
    base_url: &str,
    method: &str,
    target: &str,
) -> Result<Url, &'static str> {
    provider_upstream(base_url, method, target).map(|(url, _)| url)
}

/// [`provider_upstream_url`] with the request kind it accepted, derived from
/// the same normalized method and relative path (model mapping reads only
/// the bodies of Messages and count_tokens).
pub(crate) fn provider_upstream(
    base_url: &str,
    method: &str,
    target: &str,
) -> Result<(Url, crate::model_map::plan::Operation), &'static str> {
    let path_query = path_query_from_target(target).map_err(|_| "invalid_target")?;
    if path_query.contains('#') {
        return Err("invalid_target");
    }
    let base = Url::parse(base_url).map_err(|_| "invalid_base_url")?;
    let url = Url::parse(&format!("{}{path_query}", base_url.trim_end_matches('/')))
        .map_err(|_| "invalid_target")?;
    if url.origin() != base.origin() {
        return Err("origin_changed");
    }
    let base_path = base.path().trim_end_matches('/');
    let relative = url
        .path()
        .strip_prefix(base_path)
        .filter(|rest| rest.starts_with('/'))
        .ok_or("outside_base_path")?;
    let model_id = |id: &str| {
        !id.is_empty()
            && id != "."
            && id != ".."
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._:@-[]".contains(&b))
    };
    let allowed = match (method, relative) {
        ("POST", "/v1/messages" | "/v1/messages/count_tokens") => true,
        ("GET" | "HEAD", "/v1/models") => true,
        ("GET" | "HEAD", path) => path.strip_prefix("/v1/models/").is_some_and(model_id),
        _ => false,
    };
    if !allowed {
        return Err("path_not_forwarded");
    }
    let operation =
        crate::provider_profiles::operation_of(method, relative).ok_or("path_not_forwarded")?;
    Ok((url, operation))
}

/// The one credential header a provider receives.
fn provider_credential_header(
    auth_style: crate::provider_store::AuthStyle,
    credential: &str,
) -> Result<(&'static str, reqwest::header::HeaderValue)> {
    let (name, text) = match auth_style {
        crate::provider_store::AuthStyle::XApiKey => ("x-api-key", credential.to_string()),
        crate::provider_store::AuthStyle::Bearer | crate::provider_store::AuthStyle::SetupToken => {
            ("authorization", format!("Bearer {credential}"))
        }
    };
    let mut value =
        reqwest::header::HeaderValue::from_str(&text).context("invalid provider credential")?;
    value.set_sensitive(true);
    Ok((name, value))
}

/// Caller headers a provider receives: the forwarding rules, without any
/// credential or cookie; `anthropic-beta` loses only the OAuth token for an
/// `x-api-key` provider (dropped when nothing remains).
fn provider_request_headers(
    headers: &[(String, String)],
    auth_style: crate::provider_store::AuthStyle,
    extension: &dyn GatewayExtension,
) -> Vec<(String, String)> {
    let nominated = connection_nominated_headers(headers);
    let mut forwarded = Vec::new();
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if nominated.contains(&lower)
            || !should_forward_request_header(name, extension)
            || is_credential_header(name)
        {
            continue;
        }
        if lower == "anthropic-beta" && auth_style == crate::provider_store::AuthStyle::XApiKey {
            let kept: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty() && *token != crate::provider_profiles::OAUTH_BETA)
                .collect();
            if !kept.is_empty() {
                forwarded.push((name.clone(), kept.join(",")));
            }
            continue;
        }
        forwarded.push((name.clone(), value.clone()));
    }
    forwarded
}

fn is_fresh_chat_init(request: &IncomingRequest) -> bool {
    if !request.method.eq_ignore_ascii_case("POST")
        || request.target.split('?').next() != Some("/chatgpt/backend-api/conversation/init")
    {
        return false;
    }
    let Ok(Value::Object(body)) = serde_json::from_slice(&request.body) else {
        return false;
    };
    // Existing chats, Work/custom GPTs, explicit choices and model envelopes
    // must retain the account's complete initialization response.
    [
        "conversation_id",
        "conversation_origin",
        "gizmo_id",
        "requested_default_model",
        "model",
        "messages",
        "input",
        "prompt",
        "tools",
        "system_hints",
    ]
    .iter()
    .all(|key| body.get(*key).is_none_or(Value::is_null))
}

#[cfg(test)]
thread_local! {
    /// Times this thread looked at a saved Chat preference file.
    static PREFERENCE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn preference_reads() -> usize {
    PREFERENCE_READS.with(std::cell::Cell::get)
}

fn saved_chat_model_at(path: &std::path::Path) -> Option<String> {
    #[cfg(test)]
    PREFERENCE_READS.with(|reads| reads.set(reads.get() + 1));
    let file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_DESKTOP_STATE_BYTES + 1),
        &mut data,
    )
    .ok()?;
    if data.len() as u64 > MAX_DESKTOP_STATE_BYTES {
        return None;
    }
    let state: Value = serde_json::from_slice(&data).ok()?;
    let slug = state
        .get("electron-persisted-atom-state")?
        .get("chatgpt-last-selected-model-v1")?
        .get("slug")?
        .as_str()?;
    (slug != "auto"
        && !slug.is_empty()
        && slug.len() <= 128
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
    .then(|| slug.to_owned())
}

fn without_account_chat_defaults(body: &[u8]) -> Option<Vec<u8>> {
    let Value::Object(mut value) = serde_json::from_slice(body).ok()? else {
        return None;
    };
    // A quota-driven model replacement belongs to the selected account.
    if value
        .get("model_limits")
        .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()))
    {
        return None;
    }
    let mut changed = false;
    for key in ["default_model_slug", "intended_default_model_slug"] {
        if value
            .get(key)
            .is_some_and(|v| !v.is_null() && !v.is_string())
        {
            return None;
        }
    }
    for key in ["default_model_slug", "intended_default_model_slug"] {
        changed |= value.remove(key).is_some();
    }
    changed.then(|| serde_json::to_vec(&value).ok()).flatten()
}

async fn write_chat_init_response<W>(
    writer: &mut W,
    response: reqwest::Response,
    close_after: bool,
    restored_header: &'static str,
) -> Result<UpstreamResponseOutcome>
where
    W: AsyncWrite + Unpin,
{
    if response.status() != StatusCode::OK
        || !response
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
            })
        || response
            .headers()
            .get("content-encoding")
            .is_some_and(|v| v != "identity")
    {
        return write_upstream_response(writer, response, close_after).await;
    }
    let status = response.status();
    let mut headers = response.headers().clone();
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.context("reading native Chat initialization metadata")?;
        if body.len().saturating_add(chunk.len()) > MAX_CHAT_INIT_RESPONSE_BYTES {
            let prefix = futures_util::stream::iter([
                Ok::<_, reqwest::Error>(body),
                Ok::<_, reqwest::Error>(chunk.to_vec()),
            ]);
            let rest = stream.map(|r| r.map(|b| b.to_vec()));
            let mut original = tungstenite::http::Response::builder()
                .status(status)
                .body(reqwest::Body::wrap_stream(prefix.chain(rest)))?;
            *original.headers_mut() = headers;
            return write_upstream_response(writer, original.into(), close_after).await;
        }
        body.extend_from_slice(&chunk);
    }
    if let Some(adjusted) = without_account_chat_defaults(&body) {
        body = adjusted;
        for key in ["content-length", "etag", "content-md5", "digest"] {
            headers.remove(key);
        }
        headers.insert(restored_header, "1".parse()?);
    }
    let mut result = tungstenite::http::Response::builder()
        .status(status)
        .body(body)?;
    *result.headers_mut() = headers;
    write_upstream_response(writer, result.into(), close_after).await
}

async fn write_upstream_response<W>(
    writer: &mut W,
    response: reqwest::Response,
    close_after: bool,
) -> Result<UpstreamResponseOutcome>
where
    W: AsyncWrite + Unpin,
{
    let status = response.status();
    let reason = status.canonical_reason().unwrap_or("");
    let mut response_bytes = 0u64;
    let mut chunks = 0u64;
    write_client_bytes(
        writer,
        format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason).as_bytes(),
        "writing response headers",
        response_bytes,
        chunks,
    )
    .await?;

    for (name, value) in response.headers() {
        if should_forward_response_header(name.as_str()) {
            write_client_bytes(
                writer,
                name.as_str().as_bytes(),
                "writing response headers",
                response_bytes,
                chunks,
            )
            .await?;
            write_client_bytes(
                writer,
                b": ",
                "writing response headers",
                response_bytes,
                chunks,
            )
            .await?;
            write_client_bytes(
                writer,
                value.as_bytes(),
                "writing response headers",
                response_bytes,
                chunks,
            )
            .await?;
            write_client_bytes(
                writer,
                b"\r\n",
                "writing response headers",
                response_bytes,
                chunks,
            )
            .await?;
        }
    }

    let has_body = status != StatusCode::NO_CONTENT
        && status != StatusCode::NOT_MODIFIED
        && status.as_u16() >= 200;
    if close_after {
        write_client_bytes(
            writer,
            b"Connection: close\r\n",
            "writing response headers",
            response_bytes,
            chunks,
        )
        .await?;
    } else {
        write_client_bytes(
            writer,
            b"Connection: keep-alive\r\n",
            "writing response headers",
            response_bytes,
            chunks,
        )
        .await?;
    }
    if has_body {
        write_client_bytes(
            writer,
            b"Transfer-Encoding: chunked\r\n",
            "writing response headers",
            response_bytes,
            chunks,
        )
        .await?;
    } else {
        write_client_bytes(
            writer,
            b"Content-Length: 0\r\n",
            "writing response headers",
            response_bytes,
            chunks,
        )
        .await?;
    }
    write_client_bytes(
        writer,
        b"\r\n",
        "writing response headers",
        response_bytes,
        chunks,
    )
    .await?;

    if has_body {
        let mut stream = response.bytes_stream();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.with_context(|| {
                format!(
                    "upstream response stream interrupted after {response_bytes} response bytes in {chunks} chunk(s)"
                )
            })?;
            if chunk.is_empty() {
                continue;
            }
            write_client_bytes(
                writer,
                format!("{:X}\r\n", chunk.len()).as_bytes(),
                "streaming upstream response",
                response_bytes,
                chunks,
            )
            .await?;
            write_client_bytes(
                writer,
                &chunk,
                "streaming upstream response",
                response_bytes,
                chunks,
            )
            .await?;
            write_client_bytes(
                writer,
                b"\r\n",
                "streaming upstream response",
                response_bytes,
                chunks,
            )
            .await?;
            response_bytes += chunk.len() as u64;
            chunks += 1;
            writer.flush().await.with_context(|| {
                format!(
                    "client disconnected while flushing upstream response after {response_bytes} response bytes in {chunks} chunk(s)"
                )
            })?;
        }
        write_client_bytes(
            writer,
            b"0\r\n\r\n",
            "finishing upstream response",
            response_bytes,
            chunks,
        )
        .await?;
    }
    writer.flush().await.with_context(|| {
        format!(
            "client disconnected while finishing upstream response after {response_bytes} response bytes in {chunks} chunk(s)"
        )
    })?;
    Ok(UpstreamResponseOutcome {
        status,
        response_bytes,
        chunks,
    })
}

async fn write_client_bytes<W>(
    writer: &mut W,
    bytes: &[u8],
    phase: &str,
    response_bytes: u64,
    chunks: u64,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    writer.write_all(bytes).await.with_context(|| {
        format!(
            "client disconnected while {phase} after {response_bytes} response bytes in {chunks} chunk(s)"
        )
    })
}

async fn write_static_response<W>(
    writer: &mut W,
    status: StatusCode,
    content_type: &'static str,
    body: &[u8],
    close_after: bool,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    write_static_response_with_headers(writer, status, content_type, body, close_after, &[]).await
}

async fn write_static_response_with_headers<W>(
    writer: &mut W,
    status: StatusCode,
    content_type: &'static str,
    body: &[u8],
    close_after: bool,
    headers: &[(&str, &str)],
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let reason = status.canonical_reason().unwrap_or("");
    writer
        .write_all(format!("HTTP/1.1 {} {}\r\n", status.as_u16(), reason).as_bytes())
        .await?;
    if close_after {
        writer.write_all(b"Connection: close\r\n").await?;
    } else {
        writer.write_all(b"Connection: keep-alive\r\n").await?;
    }
    writer
        .write_all(format!("Content-Length: {}\r\n", body.len()).as_bytes())
        .await?;
    if !body.is_empty() {
        writer
            .write_all(format!("Content-Type: {content_type}\r\n").as_bytes())
            .await?;
    }
    for (name, value) in headers {
        writer
            .write_all(format!("{name}: {value}\r\n").as_bytes())
            .await?;
    }
    writer.write_all(b"\r\n").await?;
    if !body.is_empty() {
        writer.write_all(body).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn write_plain_error<W>(writer: &mut W, status: StatusCode) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let reason = status.canonical_reason().unwrap_or(status.as_str());
    write_static_response(writer, status, "text/plain", reason.as_bytes(), true).await
}

fn local_sidecar_response(request: &IncomingRequest) -> Option<StaticResponse> {
    let Ok(path) = request_path(&request.target) else {
        return Some(StaticResponse {
            status: StatusCode::BAD_REQUEST,
            content_type: "text/plain",
            body: b"bad request",
            reason: "invalid_target",
        });
    };

    let method = request.method.as_str();
    match path.as_str() {
        // Local policy: Claude Code's WebFetch asks Anthropic whether a domain
        // may be fetched and only proceeds on 200 + `can_fetch: true`.  This
        // proxy disables that remote domain preflight by always allowing it;
        // the queried domain is neither forwarded nor echoed back.
        "/api/web/domain_info" if method == "GET" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"can_fetch":true}"#,
            reason: "web_domain_info_allow",
        }),
        // Claude Code's connectivity check requires 200.  HEAD responses are
        // written without a body by the caller.
        "/api/hello" if method == "GET" || method == "HEAD" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"message":"hello"}"#,
            reason: "api_hello",
        }),
        "/api/claude_code/policy_limits" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"restrictions":{}}"#,
            reason: "claude_code_policy_limits",
        }),
        "/api/claude_code/settings" => Some(StaticResponse {
            status: StatusCode::NO_CONTENT,
            content_type: "text/plain",
            body: b"",
            reason: "claude_code_settings",
        }),
        _ if path.starts_with("/v1/mcp_servers") => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"data":[],"has_more":false}"#,
            reason: "mcp_servers_empty",
        }),
        _ if path.starts_with("/api/event_logging/")
            || path.starts_with("/api/eval/")
            || path.starts_with("/api/claude_cli/bootstrap")
            || path.starts_with("/api/claude_code_penguin_mode")
            || path.starts_with("/api/claude_code_grove") =>
        {
            Some(StaticResponse {
                status: StatusCode::NO_CONTENT,
                content_type: "text/plain",
                body: b"",
                reason: "nonessential_sidecar_noop",
            })
        }
        _ if path.starts_with("/api/oauth/") => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{}"#,
            reason: "oauth_sidecar_empty",
        }),
        _ => None,
    }
}

/// The state path is answered only when the request inside the verified
/// tunnel names the same authority as the tunnel: exactly one `Host` of
/// `api.anthropic.com` (`:443` allowed) and, for an absolute target, the
/// same authority over https. Anything else falls through (204 fallback).
fn state_request_names_this_host(request: &IncomingRequest) -> bool {
    let this = |authority: &str| {
        let authority = authority.trim().to_ascii_lowercase();
        authority == ANTHROPIC_HOST || authority == format!("{ANTHROPIC_HOST}:443")
    };
    let hosts: Vec<&str> = request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str())
        .collect();
    if hosts.len() != 1 || !this(hosts[0]) {
        return false;
    }
    if request.target.starts_with('/') {
        return true;
    }
    Url::parse(&request.target).is_ok_and(|url| {
        url.scheme() == "https"
            && url.username().is_empty()
            && url.password().is_none()
            && url.host_str().is_some_and(this)
            && url.port().is_none_or(|port| port == 443)
    })
}

/// The header that carries [`local_path_token`] on the state and
/// capabilities paths.
pub(crate) const STATE_TOKEN_HEADER: &str = "x-local-proxy-state-token";

/// What a process of this user presents on the state path: SHA-256 (hex)
/// of the path, a newline and this environment's CA private key, which
/// only this user can read. Another local user cannot form it and gets the
/// 204 fallback. The key changes only with a new CA (and a restart).
#[cfg(test)]
pub(crate) fn state_token(ca_key_pem: &str) -> String {
    local_path_token(&state_path(), ca_key_pem)
}

/// [`state_token`] for any local-only path (`path`, a newline and the CA
/// private key): a token for one path does not open another.
pub(crate) fn local_path_token(path: &str, ca_key_pem: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.as_bytes());
    hasher.update(b"\n");
    hasher.update(ca_key_pem.as_bytes());
    format!("{:x}", hasher.finalize())
}

/// Exactly one [`STATE_TOKEN_HEADER`], equal to this proxy's token for the
/// request's path (compared in constant time).
fn state_request_has_token(request: &IncomingRequest, ca_key_pem: &str) -> bool {
    let Ok(path) = request_path(&request.target) else {
        return false;
    };
    use subtle::ConstantTimeEq;
    let mut values = request
        .headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(STATE_TOKEN_HEADER))
        .map(|(_, value)| value.trim());
    match (values.next(), values.next()) {
        (Some(value), None) => value
            .as_bytes()
            .ct_eq(local_path_token(&path, ca_key_pem).as_bytes())
            .into(),
        _ => false,
    }
}

/// The local-only path that reports which store schemas a
/// provider-profiles proxy reads (§2.4).
pub(crate) fn capabilities_path() -> String {
    format!(
        "/.well-known/{}-local-proxy/capabilities",
        crate::provider_profiles::bin()
    )
}

/// The local-only path that reports a provider-profiles proxy's state.
pub(crate) fn state_path() -> String {
    format!(
        "/.well-known/{}-local-proxy/state",
        crate::provider_profiles::bin()
    )
}

fn is_forwarded_anthropic_path(path: &str) -> bool {
    path == "/v1/messages"
        || path == "/v1/messages/count_tokens"
        || path == "/v1/models"
        || path.starts_with("/v1/models/")
}

fn is_forwarded_openai_path(path: &str, chat: Option<&NativeChatProtocol>) -> bool {
    path == "/v1/responses"
        || path.starts_with("/v1/responses/")
        || path == "/v1/models"
        || path.starts_with("/v1/models/")
        || (chat.is_some()
            && (path == "/v1/codex/images/generations" || path == "/v1/codex/images/edits"))
        || is_forwarded_chatgpt_path_with(path, chat)
}

/// Gateway path of the ordinary Chat relay; nothing without a relay.
pub(crate) fn is_forwarded_chatgpt_path_with(
    path: &str,
    chat: Option<&NativeChatProtocol>,
) -> bool {
    let Some(chat) = chat else {
        return false;
    };
    path == "/chatgpt/backend-api/models"
        || path == "/chatgpt/backend-api/devicecheck"
        || path == "/chatgpt/backend-api/ios/attestation_challenge"
        || path == "/chatgpt/backend-api/f/conversation"
        || path.starts_with("/chatgpt/backend-api/f/conversation/")
        || path == "/chatgpt/backend-api/conversation/init"
        || path == "/chatgpt/backend-api/sentinel/chat-requirements/prepare"
        || path == "/chatgpt/backend-api/files"
        || path == "/chatgpt/backend-api/files/process_upload_stream"
        || path == "/chatgpt/backend-api/estuary/upload_content_bytes"
        || path == "/chatgpt/api/estuary/upload_content_bytes"
        || path.starts_with("/chatgpt/backend-api/files/download/")
        || path == "/chatgpt/backend-api/estuary/content"
        || path == "/chatgpt/backend-api/celsius/ws/user"
        || path.strip_prefix("/chatgpt") == Some(chat.updates_path)
        || is_chatgpt_owned_conversation_path(path.strip_prefix("/chatgpt").unwrap_or(path))
}

/// [`is_forwarded_chatgpt_path_with`] for the running extension (tests).
#[cfg(test)]
pub(crate) fn is_forwarded_chatgpt_path(path: &str) -> bool {
    is_forwarded_chatgpt_path_with(path, crate::runtime::gateway().native_chat().as_ref())
}

/// Codex image endpoints, a part of the Gateway's ChatGPT relay.
/// Whether `target` may reach the Chat relay (`/chatgpt`, Codex images),
/// compared on `relay_gate_path`. The outgoing URL is the Gateway base URL
/// followed by the target, so a path with dot segments could resolve into
/// the relay below any base path; such a path counts as reaching it.
fn may_reach_chat_relay(target: &str) -> bool {
    let Ok(path) = request_path(target) else {
        return false;
    };
    let Some(path) = relay_gate_path(&path) else {
        return true;
    };
    let under = |root: &str| {
        path == root
            || path
                .strip_prefix(root)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    under("/chatgpt") || under("/v1/codex/images") || under("/backend-api/codex/images")
}

/// Whether a request to `host` is refused because the Gateway has no Chat
/// relay: relay paths on any OpenAI host, and ordinary Chat paths on the
/// ChatGPT hosts — however spelled. Codex and other traffic is not.
fn refused_without_chat_relay(host: &str, target: &str) -> bool {
    let chatgpt = matches!(host, CHATGPT_HOST | CHAT_OPENAI_HOST | CHATGPT_AUX_HOST);
    if !chatgpt && host != OPENAI_HOST {
        return false;
    }
    may_reach_chat_relay(target)
        || chatgpt
            && request_path(target)
                .ok()
                .and_then(|path| relay_gate_path(&path))
                .is_some_and(|path| normalize_ordinary_chat_target(&path, None).is_ok())
}

/// `path` as the Chat relay gate compares it: any fragment cut (never sent),
/// lowercase, `%2f` and `%2e` decoded, `;` parameters and empty segments
/// dropped. `None` when it holds dot segments or backslashes, whose
/// resolution depends on the Gateway base path.
fn relay_gate_path(path: &str) -> Option<String> {
    let path = path.split('#').next().unwrap_or_default();
    if path.contains('\\') {
        return None;
    }
    let decoded = path
        .to_ascii_lowercase()
        .replace("%2f", "/")
        .replace("%2e", ".");
    let mut gate = String::new();
    for segment in decoded.split('/') {
        let segment = segment.split(';').next().unwrap_or_default();
        match segment {
            "" => {}
            "." | ".." => return None,
            segment => {
                gate.push('/');
                gate.push_str(segment);
            }
        }
    }
    Some(if gate.is_empty() { "/".into() } else { gate })
}

fn is_chatgpt_upload_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or_default();
    let path = path.strip_prefix("/chatgpt").unwrap_or(path);
    matches!(
        path,
        "/backend-api/files"
            | "/backend-api/files/process_upload_stream"
            | "/backend-api/estuary/upload_content_bytes"
            | "/api/estuary/upload_content_bytes"
    )
}

fn is_chatgpt_owned_conversation_path(path: &str) -> bool {
    let Some(tail) = path
        .strip_prefix("/backend-api/conversation/")
        .or_else(|| path.strip_prefix("/backend-api/conversations/"))
    else {
        return false;
    };
    let id = tail.strip_suffix("/messages").unwrap_or(tail);
    !id.is_empty()
        && id.len() <= 512
        && id != "init"
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn normalize_chatgpt_gateway_target(
    target: &str,
    chat: Option<&NativeChatProtocol>,
) -> Result<String> {
    let path = request_path(target)?;
    let normalized = if path == "/backend-api/codex/responses" {
        "/v1/responses"
    } else if path.starts_with("/backend-api/codex/responses/") {
        return Ok(target.replacen("/backend-api/codex/responses", "/v1/responses", 1));
    } else if path == "/backend-api/codex/models" {
        "/v1/models"
    } else if path.starts_with("/backend-api/codex/models/") {
        return Ok(target.replacen("/backend-api/codex/models", "/v1/models", 1));
    } else if chat.is_some() && path == "/backend-api/codex/images/generations" {
        "/v1/codex/images/generations"
    } else if chat.is_some() && path == "/backend-api/codex/images/edits" {
        "/v1/codex/images/edits"
    } else {
        bail!("unsupported ChatGPT Codex path: {path}");
    };
    let query = target.split_once('?').map(|(_, value)| value);
    Ok(match query {
        Some(value) if !value.is_empty() => format!("{normalized}?{value}"),
        _ => normalized.to_string(),
    })
}

/// Gateway target of an ordinary Chat request for a relay with `chat`.
pub(crate) fn normalize_chatgpt_chat_target_with(
    target: &str,
    chat: &NativeChatProtocol,
) -> Result<String> {
    normalize_ordinary_chat_target(target, Some(chat.updates_path))
}

/// [`normalize_chatgpt_chat_target_with`] for the running extension (tests).
#[cfg(test)]
pub(crate) fn normalize_chatgpt_chat_target(target: &str) -> Result<String> {
    let chat = crate::runtime::gateway()
        .native_chat()
        .context("the running Gateway has no Chat relay")?;
    normalize_chatgpt_chat_target_with(target, &chat)
}

/// Ordinary Chat target (optionally including a Gateway's updates path).
fn normalize_ordinary_chat_target(target: &str, updates_path: Option<&str>) -> Result<String> {
    let path = request_path(target)?;
    if path == "/api/estuary/upload_content_bytes" {
        return Ok(format!("/chatgpt{target}"));
    }
    if path == "/celsius/ws/user" {
        return Ok(target.replacen(
            "/celsius/ws/user",
            "/chatgpt/backend-api/celsius/ws/user",
            1,
        ));
    }
    let allowed = path == "/backend-api/models"
        || path == "/backend-api/devicecheck"
        || path == "/backend-api/ios/attestation_challenge"
        || path == "/backend-api/f/conversation"
        || path.starts_with("/backend-api/f/conversation/")
        || path == "/backend-api/conversation/init"
        || path == "/backend-api/sentinel/chat-requirements/prepare"
        || path == "/backend-api/files"
        || path == "/backend-api/files/process_upload_stream"
        || path == "/backend-api/estuary/upload_content_bytes"
        || path.starts_with("/backend-api/files/download/")
        || path == "/backend-api/estuary/content"
        || path == "/backend-api/celsius/ws/user"
        || Some(path.as_str()) == updates_path
        || is_chatgpt_owned_conversation_path(&path);
    if !allowed {
        bail!("unsupported ChatGPT ordinary Chat path: {path}");
    }
    Ok(target.replacen("/backend-api/", "/chatgpt/backend-api/", 1))
}

/// The brand's `DESKTOP_BROWSER_USE` variable (`0`/`1`) overrides the configured value; any other
/// value keeps the configuration so a typo cannot silently flip the default.
fn desktop_browser_use_setting(env_value: Option<&str>, configured: bool) -> bool {
    match env_value {
        Some("0") => false,
        Some("1") => true,
        _ => configured,
    }
}

/// Local Desktop capabilities that change the synthetic identity's responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DesktopFeatures {
    pub(crate) browser_use: bool,
}

#[cfg(test)]
fn chatgpt_sidecar_response(request: &IncomingRequest) -> Option<StaticResponse> {
    chatgpt_sidecar_response_with(request, DesktopFeatures { browser_use: true })
}

pub(crate) fn chatgpt_sidecar_response_with(
    request: &IncomingRequest,
    features: DesktopFeatures,
) -> Option<StaticResponse> {
    let path = request_path(&request.target).ok()?;
    if matches!(
        path.as_str(),
        "/backend-api/plugins/featured"
            | "/backend-api/ps/plugins/home"
            | "/ps/plugins/home"
            | "/backend-api/ps/plugins/suggested/codex"
            | "/backend-api/ps/plugins/list"
    ) && !request.method.eq_ignore_ascii_case("GET")
    {
        return Some(desktop_control_unsupported_response());
    }
    match path.as_str() {
        // This bootstraps native conversation notifications and asynchronous
        // task delivery. An empty 200 makes Desktop construct a WebSocket with
        // a missing URL. It is not telemetry, and a shared account's provider
        // subscription must not be exposed without scoped delivery support.
        "/backend-api/celsius/ws/user" | "/celsius/ws/user" => Some(StaticResponse {
            status: StatusCode::NOT_IMPLEMENTED,
            content_type: "application/json",
            body: br#"{"error":{"type":"native_chat_updates_unsupported","message":"Background Chat updates are not supported yet."}}"#,
            reason: "native_chat_updates_unsupported",
        }),
        "/v1/initialize" if !request.method.eq_ignore_ascii_case("POST") => Some(StaticResponse {
            status: StatusCode::METHOD_NOT_ALLOWED,
            content_type: "application/json",
            body: br#"{"error":"method_not_allowed"}"#,
            reason: "desktop_statsig_method_not_allowed",
        }),
        "/v1/initialize" if request.body.len() > DESKTOP_STATSIG_MAX_REQUEST_BYTES => {
            Some(StaticResponse {
                status: StatusCode::PAYLOAD_TOO_LARGE,
                content_type: "application/json",
                body: br#"{"error":"payload_too_large"}"#,
                reason: "desktop_statsig_payload_too_large",
            })
        }
        "/v1/initialize" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: if features.browser_use {
                DESKTOP_STATSIG_BROWSER_PAYLOAD.as_bytes()
            } else {
                DESKTOP_STATSIG_LOCAL_PAYLOAD.as_bytes()
            },
            reason: "desktop_statsig_local_bootstrap",
        }),
        "/ces/statsc/flush" if request.method.eq_ignore_ascii_case("POST") => {
            Some(StaticResponse {
                status: StatusCode::OK,
                content_type: "application/json",
                body: br#"{"success":true}"#,
                reason: "desktop_statsc_noop",
            })
        }
        "/otlp/v1/metrics" if request.method.eq_ignore_ascii_case("POST") => {
            let json = header_value(&request.headers, "content-type")
                .is_some_and(|value| value.starts_with("application/json"));
            Some(StaticResponse {
                status: StatusCode::OK,
                content_type: if json { "application/json" } else { "application/x-protobuf" },
                body: if json { b"{}" } else { b"" },
                reason: "desktop_metrics_noop",
            })
        }
        "/ces/v1/rgstr" | "/ces/v1/telemetry/intake" => Some(StaticResponse {
            status: StatusCode::NO_CONTENT,
            content_type: "text/plain",
            body: b"",
            reason: "desktop_telemetry_noop",
        }),
        "/backend-api/plugins/featured" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"plugins":[],"pagination":{"total":0,"limit":200,"offset":0}}"#,
            reason: "desktop_plugins_empty",
        }),
        "/backend-api/ps/plugins/home" | "/ps/plugins/home" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"sections":[]}"#,
            reason: "desktop_plugin_home_empty",
        }),
        "/backend-api/ps/plugins/suggested/codex" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"plugins":[],"enabled":false}"#,
            reason: "desktop_recommended_plugins_disabled",
        }),
        "/backend-api/ps/plugins/list" => Some(StaticResponse {
            status: StatusCode::OK,
            content_type: "application/json",
            body: br#"{"plugins":[],"pagination":{"total":0,"limit":200,"offset":0}}"#,
            reason: "desktop_plugins_empty",
        }),
        // Desktop 26.924 renders notification settings with `data.settings.map(...)`.
        // A generic 200/{} crashes the renderer, while a 501 keeps the page
        // loading and retrying. The local account has no hosted categories.
        "/backend-api/notifications/settings" | "/notifications/settings"
            if request.method.eq_ignore_ascii_case("GET") =>
        {
            Some(StaticResponse {
                status: StatusCode::OK,
                content_type: "application/json",
                body: br#"{"settings":[]}"#,
                reason: "desktop_notification_settings_empty",
            })
        }
        "/backend-api/notifications/settings" | "/notifications/settings" => Some(StaticResponse {
                status: StatusCode::NOT_IMPLEMENTED,
                content_type: "application/json",
                body: DESKTOP_NOTIFICATION_SETTINGS_UNSUPPORTED.as_bytes(),
                reason: "desktop_notification_settings_unsupported",
            }),
        _ if path.starts_with("/backend-api/wham/")
            || path.starts_with("/backend-api/")
            || path.starts_with("/wham/")
            || path.starts_with("/accounts/")
            || path == "/me"
            || path.starts_with("/settings/")
            || path.starts_with("/beacons/")
            || path == "/settings/user"
            || path == "/automations" =>
        {
            Some(desktop_control_unsupported_response())
        }
        _ => None,
    }
}

/// `{"error":{"type":…,"message":…}}` in this field order. Both values are
/// fixed text or brand names restricted to plain characters (`brand::validate`).
fn desktop_error_body(error_type: &str, message: &str) -> String {
    format!(r#"{{"error":{{"type":"{error_type}","message":"{message}"}}}}"#)
}

static DESKTOP_NOTIFICATION_SETTINGS_UNSUPPORTED: LazyLock<String> = LazyLock::new(|| {
    desktop_error_body(
        "desktop_notification_settings_unsupported",
        &format!(
            "Notification settings are unavailable through {} Desktop.",
            BRAND.product_name
        ),
    )
});

static DESKTOP_CONTROL_UNSUPPORTED: LazyLock<String> = LazyLock::new(|| {
    desktop_error_body(
        "desktop_control_unsupported",
        &desktop_control_unsupported_message(&BRAND),
    )
});

/// Message for a Desktop control endpoint the local proxy does not offer
/// (Codex and Claude Desktop alike).
pub(crate) fn desktop_control_unsupported_message(brand: &Brand) -> String {
    format!(
        "This Desktop control endpoint is unavailable through {}.",
        brand.product_name
    )
}

fn desktop_control_unsupported_response() -> StaticResponse {
    StaticResponse {
        status: StatusCode::NOT_IMPLEMENTED,
        content_type: "application/json",
        body: DESKTOP_CONTROL_UNSUPPORTED.as_bytes(),
        reason: "desktop_control_unsupported",
    }
}

/// Explicit answer for ordinary Chat requests that are not relayed (user
/// switch off, or a Gateway without a Chat relay).
fn chatgpt_chat_disabled_response(
    request: &IncomingRequest,
    chat: Option<&NativeChatProtocol>,
) -> Option<StaticResponse> {
    let covered = match chat {
        Some(chat) => normalize_chatgpt_chat_target_with(&request.target, chat).is_ok(),
        None => refused_without_chat_relay(CHATGPT_HOST, &request.target),
    };
    covered.then(chat_relay_disabled_response)
}

fn chat_relay_disabled_response() -> StaticResponse {
    StaticResponse {
        status: StatusCode::NOT_IMPLEMENTED,
        content_type: "application/json",
        body: br#"{"error":{"type":"chat_mode_temporarily_disabled","message":"Chat mode is temporarily unsupported; switch to Codex mode."}}"#,
        reason: "chat_mode_temporarily_disabled",
    }
}

#[cfg(test)]
fn chatgpt_account_sidecar_response(request: &IncomingRequest) -> Option<AccountSidecarResponse> {
    chatgpt_account_sidecar_response_with(
        request,
        DesktopFeatures { browser_use: true },
        &EnvContext::process(),
    )
}

/// `env`: the environment whose recorded Desktop account answers a request
/// that names none.
pub(crate) fn chatgpt_account_sidecar_response_with(
    request: &IncomingRequest,
    features: DesktopFeatures,
    env: &EnvContext,
) -> Option<AccountSidecarResponse> {
    let path = request_path(&request.target).ok()?;
    // These are local identity reads, not hosted account APIs. A write must
    // never receive a synthetic success or be sent to a pooled account.
    if is_desktop_identity_read_path(&path) && !request.method.eq_ignore_ascii_case("GET") {
        return Some((
            StatusCode::NOT_IMPLEMENTED,
            desktop_error_body(
                "desktop_identity_write_unsupported",
                &format!(
                    "Hosted account changes are unavailable through {} Desktop.",
                    BRAND.product_name
                ),
            )
            .into_bytes(),
            "desktop_identity_write_unsupported",
            &[],
        ));
    }
    let account_id = header_value(&request.headers, "chatgpt-account-id")
        .map(str::to_owned)
        .or_else(|| oauth_claim_account_id(&request.headers))
        .or_else(|| desktop_account_id_fallback(env))
        .unwrap_or_else(|| "fixture-chatgpt-account".to_string());
    let user_id =
        oauth_claim_user_id(&request.headers).unwrap_or_else(|| synthetic_user_id(&BRAND));
    if path == "/v1/initialize"
        && request.method.eq_ignore_ascii_case("POST")
        && request.body.len() <= DESKTOP_STATSIG_MAX_REQUEST_BYTES
    {
        // Re-evaluation must retain the identity used by the SDK. Returning a
        // fixed user here makes Desktop's identity check wait indefinitely.
        let body = desktop_statsig_request(request)?;
        let user = desktop_statsig_user(body.get("user")?)?;
        return Some((
            StatusCode::OK,
            serde_json::to_vec(&desktop_statsig_payload(user, features)?).ok()?,
            "desktop_statsig_identity_bootstrap",
            &[],
        ));
    }
    if matches!(
        path.as_str(),
        "/backend-api/wham/statsig/bootstrap" | "/wham/statsig/bootstrap"
    ) && !matches!(request.method.as_str(), "GET" | "POST")
    {
        return Some((
            StatusCode::NOT_IMPLEMENTED,
            desktop_control_unsupported_response().body.to_vec(),
            "desktop_control_unsupported",
            &[],
        ));
    }
    if path == "/backend-api/ps/mcp" {
        if !request.method.eq_ignore_ascii_case("POST") {
            return Some((
                StatusCode::NOT_IMPLEMENTED,
                desktop_control_unsupported_response().body.to_vec(),
                "desktop_control_unsupported",
                &[],
            ));
        }
        let request_json: Value = serde_json::from_slice(&request.body).ok()?;
        let id = request_json.get("id").cloned().unwrap_or(Value::Null);
        let method = request_json.get("method").and_then(Value::as_str);
        if id.is_null() || method.is_some_and(|value| value.starts_with("notifications/")) {
            return Some((
                StatusCode::ACCEPTED,
                Vec::new(),
                "desktop_mcp_notification",
                &[],
            ));
        }
        let response = match method {
            Some("initialize") => json!({"jsonrpc": "2.0", "id": id, "result": {
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": BRAND.placeholders.synthetic_id_prefix, "version": "1"}
            }}),
            Some("tools/list") => json!({"jsonrpc": "2.0", "id": id, "result": {"tools": []}}),
            Some("ping") => json!({"jsonrpc": "2.0", "id": id, "result": {}}),
            Some(_) => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32601, "message": "Method not found"
            }}),
            None => json!({"jsonrpc": "2.0", "id": id, "error": {
                "code": -32600, "message": "Invalid Request"
            }}),
        };
        return Some((
            StatusCode::OK,
            serde_json::to_vec(&response).ok()?,
            "desktop_mcp_response",
            &[],
        ));
    }
    // Match the known local identity contract once. Native Desktop fetch adds
    // /backend-api, while older callers may supply the relative path directly.
    // This only selects local responses; forwarded business URLs are unchanged.
    let response = match desktop_identity_path(&path) {
        // The Desktop renderer uses the optimized account endpoint for seat
        // access.  It is not the same wire shape as the app-server's
        // `/wham/accounts/check` workspace-discovery endpoint: the renderer
        // dereferences `account_user.seat_type` directly during startup.
        "/accounts/optimized/check" => json!({
            "account": {
                "id": account_id,
                "is_fedramp_compliant_workspace": false
            },
            "account_user": {
                "account_id": account_id,
                "user_id": user_id,
                "seat_type": "default",
                "trial_expires_at": null,
                "pending_seat_upgrade_request": false
            }
        }),
        "/wham/accounts/check" => json!({
            "account_ordering": [account_id],
            "default_account_id": account_id,
            "accounts": [{
                "id": account_id,
                "account_user_id": user_id,
                "account_user_role": "standard-user",
                // Codex app-server 0.155+ uses these fields to resolve the
                // selected workspace before `account/read` can report the
                // local ChatGPT identity. `NO_CONSTRAINT` keeps the effective
                // ChatGPT origin and adds no regional routing override.
                "workspace_backend_origin": "NO_CONSTRAINT",
                "account_routing_override": "NO_CONSTRAINT",
                "structure": "personal",
                "plan_type": "plus",
                "is_zdr": false,
                "is_openai_internal": false,
                "can_access_with_session": true,
                "enable_account_switching": false,
                "is_deactivated": false,
                "name": null,
                "profile_picture_url": null
            }]
        }),
        // Codex Desktop 26.917 reads the versioned full-account endpoint in
        // addition to the older wham and optimized endpoints. Its renderer
        // expects an ordered map of account records, not the wham array. A
        // generic `{}` fallback makes `account_ordering.map(...)` throw and
        // displays "ChatGPT hit a snag" despite an HTTP 200 response.
        _ if is_desktop_full_account_path(&path) => desktop_account_catalog(&account_id, &user_id),
        // Codex Desktop's model picker treats this authenticated control-plane
        // response as the source of optional Daybreak access. A null root
        // means no special access program is present; an object such as `{}`
        // can be interpreted as a non-standard access state and hide Astra.
        "/accounts/verified_access" => Value::Null,
        "/wham/statsig/bootstrap" => {
            if request.body.len() > DESKTOP_STATSIG_MAX_REQUEST_BYTES {
                return Some((
                    StatusCode::PAYLOAD_TOO_LARGE,
                    br#"{"error":"payload_too_large"}"#.to_vec(),
                    "desktop_statsig_payload_too_large",
                    &[],
                ));
            }
            let mut user = json!({
                "userID": user_id,
                "custom": {"auth_method": "chatgpt"},
                "customIDs": {"account_id": account_id, "workspace_id": account_id}
            });
            if let Ok(body) = serde_json::from_slice::<Value>(&request.body)
                && let Some(stable_id) = body
                    .get("stable_id")
                    .and_then(desktop_statsig_identity_value)
            {
                user["customIDs"]["stableID"] = Value::String(stable_id.to_owned());
            }
            json!({"statsigPayload": serde_json::to_string(&desktop_statsig_payload(user, features)?).ok()?})
        }
        "/conversations" => json!({
            "items": [],
            "total": 0,
            "limit": 100,
            "offset": 0
        }),
        // Desktop 26.1002 iterates this optional tool catalog even on a
        // plain Chat. The neutral local identity must return an array;
        // a generic {} response throws "system_hints is not iterable".
        "/system_hints" if request.method.eq_ignore_ascii_case("GET") => {
            json!({"system_hints": []})
        }
        "/wham/profiles/me" => json!({
            "profile": {
                "display_name": null,
                "username": null,
                "profile_picture_url": null
            },
            "stats": {
                "daily_usage_buckets": null
            },
            "metadata": {
                "stats_error": null
            }
        }),
        // Desktop 26.1007 reads this identity endpoint during sidebar render.
        // It is distinct from `/wham/profiles/me` (usage), and dereferences
        // `profile_details.profile_picture_url` even when no hosted profile
        // is configured. Keep optional identity fields empty for the local
        // account; a generic `{}` response crashes the entire renderer.
        "/profiles/me" if request.method.eq_ignore_ascii_case("GET") => {
            json!({
                "profile_details": {
                    "display_name": null,
                    "username": null,
                    "profile_picture_url": null
                }
            })
        }
        "/profiles/me" => {
            return Some((
                StatusCode::NOT_IMPLEMENTED,
                desktop_error_body(
                    "desktop_profile_update_unsupported",
                    &format!(
                        "Profile updates are unavailable through {} Desktop.",
                        BRAND.product_name
                    ),
                )
                .into_bytes(),
                "desktop_profile_update_unsupported",
                &[],
            ));
        }
        "/me" => json!({
            "id": account_id,
            "account_id": account_id,
            "email": DESKTOP_EMAIL.get()
        }),
        // The Desktop rate-limit/sidebar code dereferences this array even
        // when no checkout flow is enabled. Returning an empty collection is
        // the neutral authenticated shape; `{}` makes the renderer panic on
        // `payment_methods.length`.
        "/payments/payment_methods" => json!({
            "payment_methods": []
        }),
        // Desktop's native fetch resolves the relative settings read under
        // /backend-api. Both spellings refer to the same local identity;
        // hosted account settings and writes remain unavailable.
        "/settings/user" => json!({}),
        // Desktop reads Work settings before every local browser connection
        // ("read Work browser access") and refuses Chrome control unless the
        // read succeeds. `settings: null` means no hosted Work policy, so the
        // local `localBrowserUse` default applies; writes stay unsupported.
        "/wham/work/settings" if features.browser_use => json!({"settings": null}),
        _ if desktop_settings_account_id(&path).is_some() => {
            if desktop_settings_account_id(&path) != Some(account_id.as_str()) {
                return None;
            }
            json!({"account_id": account_id, "settings": {}})
        }
        _ => return None,
    };
    Some((
        StatusCode::OK,
        serde_json::to_vec(&response).ok()?,
        "desktop_account_identity",
        &[],
    ))
}

fn is_desktop_full_account_path(path: &str) -> bool {
    desktop_identity_path(path) == "/accounts/check/v4-2023-04-27"
}

fn desktop_identity_path(path: &str) -> &str {
    path.strip_prefix("/backend-api")
        .filter(|relative| relative.starts_with('/'))
        .unwrap_or(path)
}

fn desktop_settings_account_id(path: &str) -> Option<&str> {
    let account_id = desktop_identity_path(path)
        .strip_prefix("/accounts/")?
        .strip_suffix("/settings")?;
    (!account_id.is_empty() && !account_id.contains('/')).then_some(account_id)
}

fn is_desktop_identity_read_path(path: &str) -> bool {
    matches!(
        desktop_identity_path(path),
        "/accounts/optimized/check"
            | "/wham/accounts/check"
            | "/accounts/verified_access"
            | "/conversations"
            | "/system_hints"
            | "/wham/profiles/me"
            | "/me"
            | "/payments/payment_methods"
            | "/settings/user"
            | "/wham/work/settings"
    ) || is_desktop_full_account_path(path)
        || desktop_settings_account_id(path).is_some()
}

// The synthetic Desktop identity has no hosted subscription. Keep the complete
// account record together: sidebar membership, Chat home, and Work home read
// the same catalog, and subscription observers run even when trial UI is off.
// Desktop 26.1007 mounts a timer that dereferences `entitlement.expires_at`
// before checking whether the account has a trial. An omitted object throws
// inside Jotai's onMount and becomes a renderer-wide AggregateError.
fn desktop_account_catalog(account_id: &str, user_id: &str) -> Value {
    let record = json!({
        "account": {
            "account_id": account_id,
            "account_user_id": user_id,
            "account_user_role": "standard-user",
            "account_owner_id": null,
            "structure": "personal",
            "plan_type": "plus",
            "is_zdr": false,
            "is_openai_internal": false,
            "is_deactivated": false,
            "is_fedramp_compliant_workspace": false,
            "is_hipaa_compliant_workspace": false,
            "ekm_config": null
        },
        "entitlement": {
            "subscription_id": null,
            "subscription_plan": null,
            "expires_at": null,
            "renews_at": null,
            "has_active_subscription": false,
            "is_active_subscription_gratis": false,
            "trial": null
        },
        "last_active_subscription": {
            "subscription_id": null,
            "purchase_origin_platform": null,
            "will_renew": false
        },
        "eligible_offers": [],
        "eligible_promo_campaigns": {},
        "features": [],
        "can_access_with_session": true
    });
    let mut accounts = Map::new();
    accounts.insert(account_id.to_owned(), record);
    json!({"account_ordering": [account_id], "accounts": accounts})
}

fn desktop_statsig_request(request: &IncomingRequest) -> Option<Value> {
    if request.body.len() > DESKTOP_STATSIG_MAX_REQUEST_BYTES {
        return None;
    }
    let url = Url::parse(&format!("http://localhost{}", request.target)).ok()?;
    let encoding: Vec<_> = url.query_pairs().filter(|(key, _)| key == "se").collect();
    if encoding.is_empty() {
        return serde_json::from_slice(&request.body).ok();
    }
    if encoding.len() != 1 || encoding[0].1 != "1" {
        return None;
    }
    // Statsig JS 3.34 sends initialize JSON as reversed base64 when se=1.
    // Decode only this bounded local control request; model traffic is untouched.
    let reversed: Vec<u8> = request.body.iter().rev().copied().collect();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(reversed)
        .ok()?;
    serde_json::from_slice(&decoded).ok()
}

fn desktop_statsig_identity_value(value: &Value) -> Option<&str> {
    let text = value.as_str()?;
    (!text.is_empty() && text.len() <= 512 && !text.chars().any(char::is_control)).then_some(text)
}

// Only identity fields are projected. Never echo arbitrary request metadata,
// private attributes, credentials or hosted experiment settings.
fn desktop_statsig_user(input: &Value) -> Option<Value> {
    let mut user = json!({"userID": desktop_statsig_identity_value(input.get("userID")?)?});
    let mut ids = Map::new();
    for key in ["account_id", "workspace_id", "stableID"] {
        if let Some(value) = input
            .get("customIDs")
            .and_then(|ids| ids.get(key))
            .and_then(desktop_statsig_identity_value)
        {
            ids.insert(key.to_owned(), Value::String(value.to_owned()));
        }
    }
    user["customIDs"] = Value::Object(ids);
    if input
        .get("custom")
        .and_then(|v| v.get("auth_method"))
        .and_then(Value::as_str)
        == Some("chatgpt")
    {
        user["custom"] = json!({"auth_method": "chatgpt"});
    }
    Some(user)
}

pub(crate) fn desktop_statsig_local_payload(brand: &Brand) -> String {
    DESKTOP_STATSIG_LOCAL_TEMPLATE.replace("@@ID@@", brand.placeholders.synthetic_id_prefix)
}

/// User id of the synthetic Desktop identity when a request carries none.
pub(crate) fn synthetic_user_id(brand: &Brand) -> String {
    format!("{}-proxy-user", brand.placeholders.synthetic_id_prefix)
}

pub(crate) fn desktop_statsig_base(brand: &Brand, features: DesktopFeatures) -> Value {
    let mut payload: Value = serde_json::from_str(&desktop_statsig_local_payload(brand))
        .expect("valid local Statsig payload");
    if features.browser_use {
        for gate in DESKTOP_CONTROL_GATES {
            payload["feature_gates"][gate] = json!({
                "name": gate,
                "value": true,
                "rule_id": format!("{}-browser-use", brand.placeholders.synthetic_id_prefix),
                "id_type": "userID",
                "secondary_exposures": []
            });
        }
    }
    payload
}

fn desktop_statsig_payload(user: Value, features: DesktopFeatures) -> Option<Value> {
    let mut payload = desktop_statsig_base(crate::brand::brand(), features);
    payload["user"] = user;
    Some(payload)
}

fn oauth_claim_user_id(headers: &[(String, String)]) -> Option<String> {
    let authorization = header_value(headers, "authorization")?;
    let token = authorization.strip_prefix("Bearer ")?.trim();
    if token.len() > 32 * 1024 {
        return None;
    }
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(token.split('.').nth(1)?)
        .ok()?;
    let claims: Value = serde_json::from_slice(&decoded).ok()?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(|auth| auth.get("chatgpt_user_id"))
        .and_then(desktop_statsig_identity_value)
        .map(str::to_owned)
}

fn oauth_claim_account_id(headers: &[(String, String)]) -> Option<String> {
    let authorization = header_value(headers, "authorization")?;
    let token = authorization.strip_prefix("Bearer ")?.trim();
    let payload = token.split('.').nth(1)?;
    let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .ok()?;
    let claims: Value = serde_json::from_slice(&decoded).ok()?;
    claims
        .get("https://api.openai.com/auth")
        .and_then(Value::as_object)
        .and_then(|auth| auth.get("chatgpt_account_id"))
        .and_then(Value::as_str)
        .or_else(|| claims.get("chatgpt_account_id").and_then(Value::as_str))
        .map(str::to_owned)
}

fn desktop_account_id_fallback(env: &EnvContext) -> Option<String> {
    // A direct call: the brand variable read stays visible to source checks.
    let root = EnvContext::desktop_account_root(env)?;
    let value = fs::read_to_string(root.join("desktop/account-id")).ok()?;
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_string())
}

const TRACE_REDACTED: &str = "<redacted>";

/// Credential values shorter than this are never searched for in text: a
/// request carrying one is recorded as metadata only instead.
const TRACE_MIN_SECRET_LEN: usize = 8;

/// Longer bodies and frames are recorded as metadata only, never scanned.
const TRACE_SCAN_BUDGET: usize = 8 * 1024 * 1024;

fn trace_digest(bytes: &[u8]) -> Value {
    json!({
        "bytes": bytes.len(),
        "sha256": format!("{:x}", Sha256::digest(bytes)),
    })
}

/// Keeps one request's (or WebSocket connection's) credential values out of
/// its trace records.
///
/// The values are those of the credential headers: each whole value, the
/// token after an Authorization scheme and each cookie value (also without
/// its optional double quotes). When every value has at least
/// `TRACE_MIN_SECRET_LEN` characters, text is recorded with each occurrence
/// replaced; when any is shorter, text is recorded as length and digest only,
/// since searching for a short value would match ordinary text. Tokens (the
/// method, header names) that contain any value are replaced whole.
struct TraceRedactor {
    secrets: Vec<String>,
    opaque: bool,
}

impl TraceRedactor {
    fn from_headers(headers: &[(String, String)]) -> Self {
        let mut values = Vec::new();
        for (name, value) in headers
            .iter()
            .filter(|(name, _)| is_credential_header(name))
        {
            let value = value.trim();
            values.push(value);
            if let Some((_, token)) = value.split_once(' ') {
                values.push(token.trim());
            }
            if name.eq_ignore_ascii_case("cookie") {
                for (_, cookie) in value.split(';').filter_map(|pair| pair.split_once('=')) {
                    let cookie = cookie.trim();
                    values.push(cookie);
                    if let Some(bare) = cookie
                        .strip_prefix('"')
                        .and_then(|cookie| cookie.strip_suffix('"'))
                    {
                        values.push(bare);
                    }
                }
            }
        }
        let mut secrets: Vec<String> = values
            .into_iter()
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .collect();
        secrets.sort();
        secrets.dedup();
        let opaque = secrets
            .iter()
            .any(|secret| secret.chars().count() < TRACE_MIN_SECRET_LEN);
        Self { secrets, opaque }
    }

    /// Text as recorded: redacted, or length and digest only.
    fn text(&self, text: &str) -> Value {
        if self.opaque || text.len() > TRACE_SCAN_BUDGET {
            return trace_digest(text.as_bytes());
        }
        Value::String(self.redact(text))
    }

    /// A body as recorded; one over the budget is never decoded or scanned.
    fn bytes(&self, bytes: &[u8]) -> Value {
        if self.opaque || bytes.len() > TRACE_SCAN_BUDGET {
            return trace_digest(bytes);
        }
        Value::String(self.redact(&String::from_utf8_lossy(bytes)))
    }

    /// A method or header name: kept, or replaced whole when it contains a
    /// credential value of any length.
    fn token(&self, token: &str) -> String {
        if self
            .secrets
            .iter()
            .any(|secret| token.contains(secret.as_str()))
        {
            TRACE_REDACTED.to_string()
        } else {
            token.to_string()
        }
    }

    /// Replaces every occurrence of any value, overlapping ones included
    /// (the search advances one character at a time). Matches are found in
    /// the original text and merged, so one replacement never hides part of
    /// another value from the search.
    fn redact(&self, text: &str) -> String {
        let mut ranges: Vec<(usize, usize)> = Vec::new();
        for secret in &self.secrets {
            let mut from = 0;
            while let Some(offset) = text[from..].find(secret.as_str()) {
                let start = from + offset;
                let end = start + secret.len();
                // Matches of one value arrive in order: extend the last run.
                match ranges.last_mut() {
                    Some((run_start, run_end)) if *run_start <= start && start <= *run_end => {
                        *run_end = (*run_end).max(end);
                    }
                    _ => ranges.push((start, end)),
                }
                from = start + text[start..].chars().next().map_or(1, char::len_utf8);
            }
        }
        if ranges.is_empty() {
            return text.to_string();
        }
        ranges.sort_unstable();
        let mut redacted = String::with_capacity(text.len());
        let mut copied = 0;
        let mut current: Option<(usize, usize)> = None;
        for (start, end) in ranges {
            match &mut current {
                Some((_, current_end)) if start <= *current_end => {
                    *current_end = (*current_end).max(end);
                }
                _ => {
                    if let Some((current_start, current_end)) = current.take() {
                        redacted.push_str(&text[copied..current_start]);
                        redacted.push_str(TRACE_REDACTED);
                        copied = current_end;
                    }
                    current = Some((start, end));
                }
            }
        }
        if let Some((current_start, current_end)) = current {
            redacted.push_str(&text[copied..current_start]);
            redacted.push_str(TRACE_REDACTED);
            copied = current_end;
        }
        redacted.push_str(&text[copied..]);
        redacted
    }
}

fn is_managed_host(host: &str) -> bool {
    host == ANTHROPIC_HOST
        || host == OPENAI_HOST
        || host == CHATGPT_HOST
        || host == CHAT_OPENAI_HOST
        || host == CHATGPT_AUX_HOST
}

fn is_websocket_upgrade(request: &IncomingRequest) -> bool {
    header_contains(&request.headers, "upgrade", "websocket")
        && header_contains(&request.headers, "connection", "upgrade")
        && header_value(&request.headers, "sec-websocket-key").is_some()
}

fn is_websocket_handshake_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "upgrade"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "sec-websocket-extensions"
            | "sec-websocket-protocol"
    )
}

/// Passthrough connection for a non-managed CONNECT target, routed like all
/// other egress of the program (directly or through the user's proxy).
async fn connect_passthrough_target(
    upstream: &Arc<Snapshot>,
    host: &str,
    port: u16,
) -> Result<TcpStream> {
    if is_managed_host(host) && port == 443 {
        bail!("managed host must use local MITM route");
    }
    upstream.connect(true, host, port).await
}

fn build_leaf_server_config(
    host: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> Result<ManagedCertificate> {
    let (cert_der, leaf_key) = sign_leaf_certificate(host, ca_cert_pem, ca_key_pem)?;
    let spki_sha256 =
        base64::engine::general_purpose::STANDARD.encode(Sha256::digest(leaf_key.public_key_der()));
    let key_der = leaf_key.serialize_der();

    let cert_chain = vec![CertificateDer::from(cert_der)];
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_der));
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .context("failed to build TLS server config")?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(ManagedCertificate {
        config: Arc::new(config),
        spki_sha256,
    })
}

pub(crate) fn sign_leaf_certificate(
    host: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
) -> Result<(Vec<u8>, KeyPair)> {
    let ca_key = KeyPair::from_pem(ca_key_pem).with_context(|| {
        format!(
            "failed to parse {brand_product} CA key",
            brand_product = BRAND.product_name
        )
    })?;
    ensure_ca_key_matches_certificate(ca_cert_pem, &ca_key)?;
    let ca_params = CertificateParams::from_ca_cert_pem(ca_cert_pem).with_context(|| {
        format!(
            "failed to parse {brand_product} CA certificate",
            brand_product = BRAND.product_name
        )
    })?;
    let ca_cert = ca_params.self_signed(&ca_key).with_context(|| {
        format!(
            "failed to load {brand_product} CA",
            brand_product = BRAND.product_name
        )
    })?;

    let mut params = CertificateParams::new(vec![host.to_string()])?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, host);
    params.distinguished_name = dn;
    // Older installation CAs share this CA's subject name and may remain trusted in
    // an OS store. Without an authority key identifier, OpenSSL/BoringSSL
    // clients can pick such a stale CA by name and fail the signature check.
    params.use_authority_key_identifier_extension = true;
    let leaf_key = desktop_leaf_key(&ca_key, host)?;
    let leaf = params
        .signed_by(&leaf_key, &ca_cert, &ca_key)
        .context("failed to sign leaf certificate")?;
    Ok((leaf.der().to_vec(), leaf_key))
}

// Leaves are issued from parameters re-parsed from the CA certificate, so a
// certificate paired with the wrong key would still sign leaves (now naming
// the certificate's key identifier) that no client can verify.
fn ensure_ca_key_matches_certificate(ca_cert_pem: &str, ca_key: &KeyPair) -> Result<()> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes()).map_err(|_| {
        anyhow::anyhow!(
            "failed to parse {brand_product} CA certificate PEM",
            brand_product = BRAND.product_name
        )
    })?;
    let certificate = pem.parse_x509().map_err(|_| {
        anyhow::anyhow!(
            "failed to parse {brand_product} CA certificate",
            brand_product = BRAND.product_name
        )
    })?;
    if certificate.public_key().raw != ca_key.public_key_der().as_slice() {
        bail!(
            "{brand_product} CA key does not match the CA certificate",
            brand_product = BRAND.product_name
        );
    }
    Ok(())
}

fn desktop_leaf_key(ca_key: &KeyPair, host: &str) -> Result<KeyPair> {
    use p256::pkcs8::EncodePrivateKey;
    // HKDF-SHA256 derives an independent, per-host P-256 key from this
    // installation's private CA key. A service refresh retains the same leaf
    // SPKI; a CA-key rotation changes it. No additional private key is stored.
    // Preserve the existing leaf-only pin boundary instead of pinning a CA
    // certificate anywhere in a Chromium-supplied chain.
    let private_der = Zeroizing::new(ca_key.serialize_der());
    let hkdf = hkdf::Hkdf::<Sha256>::new(Some(BRAND.certificates.tls_leaf_salt), &private_der);
    let mut seed = Zeroizing::new([0_u8; 32]);
    for counter in 0_u8..16 {
        let mut info = host.as_bytes().to_vec();
        info.extend_from_slice(&[0, counter]);
        hkdf.expand(&info, seed.as_mut())
            .map_err(|_| anyhow::anyhow!("failed to derive local TLS leaf key"))?;
        // Reject the extremely rare zero/out-of-range scalar. Keep the same
        // ECDSA P-256 algorithm as the previous randomly generated leaves.
        if let Ok(key) = p256::SecretKey::from_slice(seed.as_ref()) {
            let pkcs8 = key
                .to_pkcs8_der()
                .context("failed to encode local TLS leaf key")?;
            return KeyPair::from_pkcs8_der_and_sign_algo(
                &PrivatePkcs8KeyDer::from(pkcs8.as_bytes()),
                &rcgen::PKCS_ECDSA_P256_SHA256,
            )
            .context("failed to load local TLS leaf key");
        }
    }
    bail!("failed to derive a valid local TLS leaf key")
}

async fn read_line_limited<R>(reader: &mut R) -> Result<String>
where
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .context("failed to read header line")?;
    if read == 0 {
        bail!("connection closed while reading header line");
    }
    if line.len() > MAX_HEADER_LINE {
        bail!("header line is too large");
    }
    Ok(line)
}

fn split_host_port(authority: &str) -> Result<(String, u16)> {
    let authority = authority.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            bail!("invalid IPv6 authority");
        };
        let host = &rest[..end];
        let port_part = rest[end + 1..].strip_prefix(':').unwrap_or("");
        if port_part.is_empty() {
            bail!("CONNECT authority must include a port");
        }
        let port = port_part
            .parse::<u16>()
            .with_context(|| format!("invalid CONNECT port {port_part:?}"))?;
        return Ok((host.to_string(), port));
    }

    let Some((host, port_part)) = authority.rsplit_once(':') else {
        bail!("CONNECT authority must include host:port");
    };
    if host.is_empty() {
        bail!("CONNECT host is required");
    }
    let port = port_part
        .parse::<u16>()
        .with_context(|| format!("invalid CONNECT port {port_part:?}"))?;
    Ok((host.to_string(), port))
}

fn canonical_host(host: &str) -> String {
    host.trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn is_blank_line(line: &str) -> bool {
    line == "\r\n" || line == "\n" || line.trim().is_empty()
}

fn trim_crlf(line: &str) -> &str {
    line.trim_end_matches(['\r', '\n'])
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(header_name, _)| header_name.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn header_contains(headers: &[(String, String)], name: &str, token: &str) -> bool {
    header_value(headers, name)
        .map(|value| {
            value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
        .unwrap_or(false)
}

fn request_wants_close(request: &IncomingRequest) -> bool {
    if header_contains(&request.headers, "connection", "close") {
        return true;
    }
    if request.http_version.eq_ignore_ascii_case("HTTP/1.0") {
        return !header_contains(&request.headers, "connection", "keep-alive");
    }
    false
}

fn path_query_from_target(target: &str) -> Result<String> {
    if target.starts_with('/') {
        return Ok(target.to_string());
    }
    let parsed =
        Url::parse(target).with_context(|| format!("invalid request target {target:?}"))?;
    let path = if parsed.path().is_empty() {
        "/"
    } else {
        parsed.path()
    };
    let mut result = path.to_string();
    if let Some(query) = parsed.query() {
        result.push('?');
        result.push_str(query);
    }
    Ok(result)
}

fn request_path(target: &str) -> Result<String> {
    let path_query = path_query_from_target(target)?;
    Ok(path_query
        .split('?')
        .next()
        .unwrap_or(path_query.as_str())
        .to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Chat relay of the test Gateway extension (the unit-test runtime
    /// fallback).
    pub(super) fn test_gateway_chat() -> Option<NativeChatProtocol> {
        crate::runtime::gateway().native_chat()
    }

    /// A Gateway's Chat updates channel is relayed exactly, on both entry
    /// spellings, and nothing below or beside it is (any Gateway; the
    /// distribution's own channel is frozen by its program's tests).
    #[test]
    fn chat_updates_channel_is_relayed_exactly() {
        let chat = NativeChatProtocol {
            updates_path: "/backend-api/example/updates",
            preference_restored_header: "x-example-preference-restored",
            rejected_device_proofs: &[],
        };
        assert_eq!(
            normalize_chatgpt_chat_target_with("/backend-api/example/updates?since=1", &chat)
                .unwrap(),
            "/chatgpt/backend-api/example/updates?since=1"
        );
        assert!(is_forwarded_chatgpt_path_with(
            "/chatgpt/backend-api/example/updates",
            Some(&chat)
        ));
        for rejected in [
            "/backend-api/example/updates/admin",
            "/backend-api/other/updates",
        ] {
            assert!(
                normalize_chatgpt_chat_target_with(rejected, &chat).is_err(),
                "{rejected}"
            );
        }
        for unforwarded in [
            "/chatgpt/backend-api/example/updates/admin",
            "/backend-api/example/updates",
            "/chatgpt/backend-api/other/updates",
        ] {
            assert!(
                !is_forwarded_chatgpt_path_with(unforwarded, Some(&chat)),
                "{unforwarded}"
            );
        }
        assert!(!is_forwarded_chatgpt_path_with(
            "/chatgpt/backend-api/example/updates",
            None
        ));
    }
    use crate::gateway::{SignInput, Transport};
    use crate::gateway_test::{SIGNATURE_HEADER, TestGatewaySession};
    use rcgen::{BasicConstraints, IsCa};
    use tokio::time::timeout;
    use tokio_tungstenite::connect_async;

    #[tokio::test]
    async fn bounded_upload_rejects_declared_and_cumulative_oversize_before_reading() {
        let headers = vec![(
            "Content-Length".into(),
            (MAX_REQUEST_BODY_BYTES + 1).to_string(),
        )];
        let error = read_request_body(&mut &b""[..], &headers)
            .await
            .unwrap_err();
        assert_eq!(
            request_read_error_status(&error),
            StatusCode::PAYLOAD_TOO_LARGE
        );

        for input in ["5\r\n", "3\r\nabc\r\n2\r\n", "ffffffffffffffff\r\n"] {
            let error = read_chunked_body_with_limit(&mut input.as_bytes(), 4)
                .await
                .unwrap_err();
            assert_eq!(
                request_read_error_status(&error),
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }
    }

    #[tokio::test]
    async fn bounded_upload_keeps_binary_bytes_and_the_next_request() {
        let headers = vec![("Content-Length".into(), "4".into())];
        let mut fixed = &b"\0\xffabNEXT"[..];
        assert_eq!(
            read_request_body_with_limit(&mut fixed, &headers, 4)
                .await
                .unwrap(),
            b"\0\xffab"
        );
        assert_eq!(fixed, b"NEXT");
        let mut chunked = &b"2\r\n\0\xff\r\n2;extension=yes\r\nab\r\n0\r\n\r\nNEXT"[..];
        assert_eq!(
            read_chunked_body_with_limit(&mut chunked, 4).await.unwrap(),
            b"\0\xffab"
        );
        assert_eq!(chunked, b"NEXT");
    }

    #[tokio::test]
    async fn bounded_upload_rejects_truncation_and_bad_chunk_framing() {
        let headers = vec![("Content-Length".into(), "4".into())];
        assert!(
            read_request_body_with_limit(&mut &b"abc"[..], &headers, 4)
                .await
                .is_err()
        );
        for input in ["4\r\nabc", "1\r\naXX", "not-hex\r\n"] {
            let error = read_chunked_body_with_limit(&mut input.as_bytes(), 4)
                .await
                .unwrap_err();
            assert_eq!(request_read_error_status(&error), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn bounded_upload_times_out_partial_headers_fixed_and_chunked_bodies() {
        for input in [
            "POST /v1/messages HTTP/1.1\r\nX-Partial: ",
            "POST /v1/messages HTTP/1.1\r\nContent-Length: 4\r\n\r\na",
            "POST /v1/messages HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\na",
        ] {
            let (mut sender, receiver) = tokio::io::duplex(256);
            sender.write_all(input.as_bytes()).await.unwrap();
            let error = read_http_request_with_timeouts(
                &mut BufReader::new(receiver),
                Duration::from_millis(20),
                Duration::from_millis(20),
            )
            .await
            .unwrap_err();
            assert_eq!(
                request_read_error_status(&error),
                StatusCode::REQUEST_TIMEOUT
            );
            assert!(!is_benign_client_error(&error));
            // Keep sender alive while waiting, so EOF cannot satisfy the test.
            drop(sender);
        }
    }

    #[tokio::test]
    async fn bounded_upload_returns_413_over_tls_without_contacting_gateway() {
        ensure_rustls_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_cert_pem.as_bytes()))
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = Arc::new(
            State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url: format!("http://{}", gateway.local_addr().unwrap()),
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: false,
                chatgpt_chat_passthrough: false,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap(),
        );
        for framing in [
            format!("Content-Length: {}\r\n\r\n", MAX_REQUEST_BODY_BYTES + 1),
            format!(
                "Transfer-Encoding: chunked\r\n\r\n{:x}\r\n",
                MAX_REQUEST_BODY_BYTES + 1
            ),
        ] {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = proxy.local_addr().unwrap();
            let state = state.clone();
            let task = tokio::spawn(async move {
                let (stream, _) = proxy.accept().await.unwrap();
                serve_managed_tls(state, stream, ANTHROPIC_HOST).await
            });
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut tls = connector
                .connect(ANTHROPIC_HOST.try_into().unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(
                format!("POST /v1/messages HTTP/1.1\r\nHost: {ANTHROPIC_HOST}\r\n{framing}")
                    .as_bytes(),
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let mut reader = BufReader::new(tls);
            let status = timeout(Duration::from_secs(2), read_line_limited(&mut reader))
                .await
                .unwrap()
                .unwrap();
            assert!(status.starts_with("HTTP/1.1 413 "), "{status}");
            let error = timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap_err();
            assert_eq!(
                request_read_error_status(&error),
                StatusCode::PAYLOAD_TOO_LARGE
            );
        }
        assert!(
            timeout(Duration::from_millis(20), gateway.accept())
                .await
                .is_err()
        );
    }

    #[test]
    fn native_codex_images_keep_their_own_protocol_route() {
        for operation in ["generations", "edits"] {
            let path = format!("/backend-api/codex/images/{operation}");
            let target = format!("{path}?opaque=a%2Fb&opaque=%2B");
            let normalized =
                normalize_chatgpt_gateway_target(&target, test_gateway_chat().as_ref()).unwrap();
            assert_eq!(
                normalized,
                format!("/v1/codex/images/{operation}?opaque=a%2Fb&opaque=%2B")
            );
            assert!(is_forwarded_openai_path(
                &request_path(&normalized).unwrap(),
                test_gateway_chat().as_ref()
            ));
            assert!(!is_forwarded_chatgpt_path(
                &request_path(&normalized).unwrap()
            ));
            assert!(
                normalize_chatgpt_gateway_target(
                    &format!("{path}/unexpected"),
                    test_gateway_chat().as_ref()
                )
                .is_err()
            );
        }
        assert!(!is_forwarded_openai_path(
            "/v1/codex/images/unknown",
            test_gateway_chat().as_ref()
        ));
        assert!(!is_forwarded_openai_path(
            "/v1/images/generations",
            test_gateway_chat().as_ref()
        ));
    }

    #[test]
    fn leaf_names_its_issuer_key_so_a_stale_same_name_ca_is_not_chosen() {
        use x509_parser::extensions::ParsedExtension;
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let (_, ca_pem) = x509_parser::pem::parse_x509_pem(ca_cert_pem.as_bytes()).unwrap();
        let ca = ca_pem.parse_x509().unwrap();
        let ca_ski = ca
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(id) => Some(id.0.to_vec()),
                _ => None,
            })
            .expect("generated CA has no subject key identifier");

        let (leaf_der, _) =
            sign_leaf_certificate(ANTHROPIC_HOST, &ca_cert_pem, &ca_key_pem).unwrap();
        let (_, leaf) = x509_parser::parse_x509_certificate(&leaf_der).unwrap();
        let leaf_aki = leaf
            .extensions()
            .iter()
            .find_map(|extension| match extension.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => {
                    aki.key_identifier.as_ref().map(|id| id.0.to_vec())
                }
                _ => None,
            })
            .expect("leaf certificate lacks an authority key identifier");
        assert_eq!(leaf_aki, ca_ski);
    }

    #[test]
    fn rejects_a_ca_certificate_paired_with_another_key() {
        let (ca_cert_pem, _) = test_ca();
        let (_, other_key_pem) = test_ca();
        let error = validate_tls_config(&ca_cert_pem, &other_key_pem).unwrap_err();
        assert!(format!("{error:#}").contains("does not match"), "{error:#}");
    }

    pub(super) fn test_ca() -> (String, String) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    fn request_with_version_and_connection(
        http_version: &str,
        connection: Option<&str>,
    ) -> IncomingRequest {
        let mut headers = Vec::new();
        if let Some(connection) = connection {
            headers.push(("Connection".to_string(), connection.to_string()));
        }
        IncomingRequest {
            method: "GET".to_string(),
            target: "/api/claude_code/settings".to_string(),
            http_version: http_version.to_string(),
            headers,
            body: Vec::new(),
        }
    }

    #[test]
    fn detects_forwarded_anthropic_paths() {
        assert!(is_forwarded_anthropic_path("/v1/messages"));
        assert!(is_forwarded_anthropic_path("/v1/messages/count_tokens"));
        assert!(is_forwarded_anthropic_path("/v1/models"));
        assert!(is_forwarded_anthropic_path("/v1/models/claude-sonnet-4"));
        assert!(!is_forwarded_anthropic_path("/api/oauth/usage"));
    }

    #[test]
    fn detects_forwarded_openai_paths() {
        assert!(is_forwarded_openai_path(
            "/v1/responses",
            test_gateway_chat().as_ref()
        ));
        assert!(is_forwarded_openai_path(
            "/v1/responses/compact",
            test_gateway_chat().as_ref()
        ));
        assert!(is_forwarded_openai_path(
            "/v1/models",
            test_gateway_chat().as_ref()
        ));
        assert!(is_forwarded_openai_path(
            "/v1/models/gpt-5.3-codex",
            test_gateway_chat().as_ref()
        ));
        assert!(!is_forwarded_openai_path(
            "/backend-api/codex/models",
            test_gateway_chat().as_ref()
        ));
    }

    /// Every layer of the Native Chat gate holds on its own, not only the
    /// first one an ingress request meets.
    #[test]
    fn each_native_chat_gate_closes_without_the_capability_and_keeps_codex() {
        let on = test_gateway_chat();
        let on = on.as_ref();
        for path in ["/v1/codex/images/generations", "/v1/codex/images/edits"] {
            assert!(is_forwarded_openai_path(path, on), "{path}");
            assert!(!is_forwarded_openai_path(path, None), "{path}");
        }
        for path in ["/v1/responses", "/v1/responses/compact", "/v1/models"] {
            assert!(is_forwarded_openai_path(path, None), "{path}");
        }
        for (target, mapped) in [
            (
                "/backend-api/codex/images/generations",
                "/v1/codex/images/generations",
            ),
            ("/backend-api/codex/images/edits", "/v1/codex/images/edits"),
        ] {
            assert_eq!(
                normalize_chatgpt_gateway_target(target, on).unwrap(),
                mapped
            );
            assert!(
                normalize_chatgpt_gateway_target(target, None).is_err(),
                "{target}"
            );
        }
        for (target, mapped) in [
            ("/backend-api/codex/responses", "/v1/responses"),
            (
                "/backend-api/codex/responses/compact",
                "/v1/responses/compact",
            ),
            (
                "/backend-api/codex/models?client_version=1",
                "/v1/models?client_version=1",
            ),
        ] {
            assert_eq!(
                normalize_chatgpt_gateway_target(target, None).unwrap(),
                mapped
            );
        }
        for path in [
            "/chatgpt/backend-api/models",
            "/chatgpt/backend-api/devicecheck",
            "/chatgpt/backend-api/f/conversation",
            "/chatgpt/backend-api/test-gateway/chat-updates",
        ] {
            assert!(is_forwarded_chatgpt_path_with(path, on), "{path}");
            assert!(!is_forwarded_chatgpt_path_with(path, None), "{path}");
        }
        let request = |target: &str| IncomingRequest {
            method: "POST".into(),
            target: target.into(),
            http_version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        for target in [
            "/backend-api/f/conversation",
            "/backend-api/codex/images/generations",
            "/v1/codex/images/edits",
        ] {
            let response = chatgpt_chat_disabled_response(&request(target), None)
                .unwrap_or_else(|| panic!("{target}"));
            assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
            assert_eq!(response.reason, "chat_mode_temporarily_disabled");
        }
        for path in [
            "/v1/responses/%2E%2e/x",
            "/v1/responses/./x",
            "/v1/responses\\x",
            "/a/.%2E;p/b",
        ] {
            assert_eq!(relay_gate_path(path), None, "{path}");
        }
        for (path, gate) in [
            ("/v1/responses", "/v1/responses"),
            ("/v1/responses/..x", "/v1/responses/..x"),
            ("/v1/.well", "/v1/.well"),
            ("/ChatGPT//Backend-API/", "/chatgpt/backend-api"),
            ("/chatgpt%2Fbackend-api;x=1/f", "/chatgpt/backend-api/f"),
            ("/chatgpt#x", "/chatgpt"),
            ("/backend-api/devicecheck#/../x", "/backend-api/devicecheck"),
        ] {
            assert_eq!(relay_gate_path(path).as_deref(), Some(gate), "{path}");
        }
        // Every spelling of a relay path, on the hosts it belongs to.
        for (host, target) in [
            (OPENAI_HOST, "/ChatGPT/backend-api/celsius/ws/user"),
            (OPENAI_HOST, "/chatgpt/"),
            (OPENAI_HOST, "//chatgpt/backend-api/models"),
            (OPENAI_HOST, "/chatgpt;x/backend-api/models"),
            (OPENAI_HOST, "/v1/codex/images/generations/"),
            (OPENAI_HOST, "/V1/Codex/Images/edits"),
            (OPENAI_HOST, "/v1/codex/images"),
            (CHATGPT_HOST, "/Backend-API/f/conversation"),
            (CHAT_OPENAI_HOST, "/backend-api/devicecheck/"),
            (CHATGPT_AUX_HOST, "/backend-api/codex/images/generations/"),
            (CHATGPT_HOST, "/celsius/ws/user"),
            (OPENAI_HOST, "/chatgpt#x"),
            (CHATGPT_HOST, "/backend-api/devicecheck#x"),
        ] {
            assert!(refused_without_chat_relay(host, target), "{host}{target}");
        }
        // Codex, the Desktop sidecars and other hosts are not.
        for (host, target) in [
            (OPENAI_HOST, "/v1/responses"),
            (OPENAI_HOST, "/v1/responses/compact"),
            (OPENAI_HOST, "/v1/models/gpt-5.3-codex"),
            (OPENAI_HOST, "/v1/codex/imagesx"),
            (OPENAI_HOST, "/chatgptx"),
            (CHATGPT_HOST, "/backend-api/codex/responses"),
            (CHATGPT_HOST, "/backend-api/codex/models?client_version=1"),
            (CHATGPT_HOST, "/backend-api/me"),
            (ANTHROPIC_HOST, "/chatgpt/backend-api/models"),
            ("example.com", "/backend-api/f/conversation"),
        ] {
            assert!(!refused_without_chat_relay(host, target), "{host}{target}");
        }
        // Ordinary Codex traffic stays open, including relay-looking queries.
        for target in [
            "/v1/responses",
            "/v1/responses/compact",
            "/v1/models?client_version=0.1.0",
            "/v1/responses?x=/chatgpt/../..",
        ] {
            assert!(!may_reach_chat_relay(target), "{target}");
        }
        for target in [
            "/backend-api/codex/responses",
            "/v1/responses",
            "/backend-api/me",
        ] {
            assert!(
                chatgpt_chat_disabled_response(&request(target), None).is_none(),
                "{target}"
            );
        }
    }

    #[test]
    fn normalizes_chatgpt_codex_targets_for_gateway() {
        assert_eq!(
            normalize_chatgpt_gateway_target(
                "/backend-api/codex/responses?stream=true",
                test_gateway_chat().as_ref()
            )
            .unwrap(),
            "/v1/responses?stream=true"
        );
        assert_eq!(
            normalize_chatgpt_gateway_target(
                "/backend-api/codex/models/gpt-5",
                test_gateway_chat().as_ref()
            )
            .unwrap(),
            "/v1/models/gpt-5"
        );
        assert!(
            normalize_chatgpt_gateway_target(
                "/backend-api/conversations",
                test_gateway_chat().as_ref()
            )
            .is_err()
        );
        assert!(is_managed_host(CHATGPT_HOST));
        assert!(is_managed_host(CHAT_OPENAI_HOST));
        assert!(is_managed_host(CHATGPT_AUX_HOST));
    }

    #[test]
    fn normalizes_ordinary_chatgpt_targets_only_when_allowlisted() {
        assert_eq!(
            normalize_chatgpt_chat_target("/backend-api/ios/attestation_challenge?x=a%2Fb&x=a+b")
                .unwrap(),
            "/chatgpt/backend-api/ios/attestation_challenge?x=a%2Fb&x=a+b"
        );
        assert!(is_forwarded_openai_path(
            "/chatgpt/backend-api/ios/attestation_challenge",
            test_gateway_chat().as_ref()
        ));
        assert!(
            normalize_chatgpt_chat_target("/backend-api/ios/attestation_challenge/future").is_err()
        );
        assert_eq!(
            normalize_chatgpt_chat_target("/backend-api/models?language=zh-CN&x=a%2Bb&x=c")
                .unwrap(),
            "/chatgpt/backend-api/models?language=zh-CN&x=a%2Bb&x=c"
        );
        assert!(is_forwarded_openai_path(
            "/chatgpt/backend-api/models",
            test_gateway_chat().as_ref()
        ));
        assert!(
            normalize_chatgpt_gateway_target("/backend-api/models", test_gateway_chat().as_ref())
                .is_err()
        );
        assert!(normalize_chatgpt_chat_target("/backend-api/models/future").is_err());
        assert!(normalize_chatgpt_chat_target("/backend-api/models-admin").is_err());
        assert_eq!(
            normalize_chatgpt_chat_target("/backend-api/f/conversation?foo=bar").unwrap(),
            "/chatgpt/backend-api/f/conversation?foo=bar"
        );
        assert_eq!(
            normalize_chatgpt_chat_target("/backend-api/f/conversation/prepare").unwrap(),
            "/chatgpt/backend-api/f/conversation/prepare"
        );
        assert_eq!(
            normalize_chatgpt_chat_target(
                "/backend-api/files/download/file_123?conversation_id=conv-1"
            )
            .unwrap(),
            "/chatgpt/backend-api/files/download/file_123?conversation_id=conv-1"
        );
        assert!(normalize_chatgpt_chat_target("/backend-api/conversations").is_err());
        assert!(is_forwarded_chatgpt_path(
            "/chatgpt/backend-api/f/conversation"
        ));
        assert!(is_forwarded_chatgpt_path(
            "/chatgpt/backend-api/files/download/file_123"
        ));
        assert_eq!(
            normalize_chatgpt_chat_target("/backend-api/estuary/content?id=file_123").unwrap(),
            "/chatgpt/backend-api/estuary/content?id=file_123"
        );
        assert!(!is_forwarded_chatgpt_path("/backend-api/f/conversation"));
        assert!(!should_forward_request_header_to_gateway(
            "Authorization",
            true,
            crate::runtime::gateway()
        ));
        for name in ["Cookie", "x-api-key", "X-API-Key", "Proxy-Authorization"] {
            assert!(
                !should_forward_request_header_to_gateway(name, true, crate::runtime::gateway()),
                "{name}"
            );
        }
        // Preserve keeps the caller's own credential.
        for name in ["Authorization", "Cookie", "x-api-key"] {
            assert!(
                should_forward_request_header_to_gateway(name, false, crate::runtime::gateway()),
                "{name}"
            );
        }
        assert!(should_forward_request_header_to_gateway(
            "originator",
            true,
            crate::runtime::gateway()
        ));
    }

    #[test]
    fn disables_ordinary_chat_with_explicit_unsupported_response() {
        let request = IncomingRequest {
            method: "POST".to_string(),
            target: "/backend-api/f/conversation".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response =
            chatgpt_chat_disabled_response(&request, test_gateway_chat().as_ref()).unwrap();
        assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(response.reason, "chat_mode_temporarily_disabled");
        assert!(
            !chatgpt_chat_disabled_response(
                &IncomingRequest {
                    target: "/backend-api/codex/models".to_string(),
                    ..request
                },
                test_gateway_chat().as_ref()
            )
            .is_some()
        );
    }

    #[test]
    fn serves_empty_notification_settings_without_accepting_updates() {
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/notifications/settings".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        for target in [
            "/backend-api/notifications/settings",
            "/notifications/settings",
        ] {
            for method in ["GET", "PATCH"] {
                let response = chatgpt_sidecar_response(&IncomingRequest {
                    method: method.to_string(),
                    target: target.to_string(),
                    ..request.clone()
                })
                .expect("notification settings response");
                let body: Value = serde_json::from_slice(response.body).unwrap();
                if method == "GET" {
                    assert_eq!(response.status, StatusCode::OK);
                    assert_eq!(response.reason, "desktop_notification_settings_empty");
                    assert_eq!(body["settings"], json!([]));
                } else {
                    assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
                    assert_eq!(response.reason, "desktop_notification_settings_unsupported");
                    assert_eq!(
                        body["error"]["type"],
                        "desktop_notification_settings_unsupported"
                    );
                }
            }
        }
    }

    #[test]
    fn native_chat_updates_bootstrap_is_not_an_empty_success_sidecar() {
        for target in [
            "/backend-api/celsius/ws/user",
            "/backend-api/celsius/ws/user?include_external=all",
            "/celsius/ws/user",
        ] {
            let request = IncomingRequest {
                method: "GET".to_string(),
                target: target.to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let response = chatgpt_sidecar_response(&request)
                .expect("unsupported native conversation updates must fail explicitly");
            assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
            let body: Value = serde_json::from_slice(response.body).unwrap();
            assert_eq!(body["error"]["type"], "native_chat_updates_unsupported");
            assert!(body.get("websocket_url").is_none());
            assert_eq!(response.reason, "native_chat_updates_unsupported");
            let forwarded = normalize_chatgpt_chat_target(target).unwrap();
            assert!(is_forwarded_chatgpt_path(
                &request_path(&forwarded).unwrap()
            ));
        }
    }

    /// A Desktop request that names no account gets the account recorded
    /// in the environment the proxy serves (its context).
    #[test]
    fn desktop_account_fallback_is_read_from_the_proxys_environment() {
        let request = IncomingRequest {
            method: "GET".into(),
            target: "/backend-api/wham/accounts/check".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![],
            body: vec![],
        };
        let root = tempfile::tempdir().unwrap();
        let env = EnvContext::with_test_dirs(crate::env_context::TestDirs {
            desktop_account_root: Some(root.path().to_path_buf()),
            ..Default::default()
        });
        let account = |env: &EnvContext| {
            let (_, body, _, _) = chatgpt_account_sidecar_response_with(
                &request,
                DesktopFeatures { browser_use: true },
                env,
            )
            .unwrap();
            serde_json::from_slice::<Value>(&body).unwrap()["default_account_id"].clone()
        };
        assert_eq!(account(&env), "fixture-chatgpt-account");
        fs::create_dir_all(root.path().join("desktop")).unwrap();
        fs::write(
            root.path().join("desktop/account-id"),
            " account-recorded \n",
        )
        .unwrap();
        assert_eq!(account(&env), "account-recorded");
    }

    #[test]
    fn native_chat_system_hints_catalog_is_an_array_for_official_renderer() {
        let request = IncomingRequest {
            method: "GET".into(),
            target: "/backend-api/system_hints?mode=plugins&exclude_logo=true".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![],
            body: vec![],
        };
        let (status, body, _, _) = chatgpt_account_sidecar_response(&request).unwrap();
        assert_eq!(status, StatusCode::OK);
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["system_hints"], json!([]));
        assert_eq!(
            chatgpt_account_sidecar_response(&IncomingRequest {
                method: "POST".into(),
                ..request
            })
            .unwrap()
            .0,
            StatusCode::NOT_IMPLEMENTED
        );
    }

    #[test]
    fn native_chat_device_cookie_is_narrow_and_never_a_local_placeholder() {
        let headers = vec![(
            "Cookie".into(),
            "session=MOCK_ONLY_AUTH; _devicecheck=MOCK_ONLY_PROOF; other=MOCK_ONLY_OTHER".into(),
        )];
        assert_eq!(
            chatgpt_device_cookie(
                &headers,
                test_gateway_chat().unwrap().rejected_device_proofs
            )
            .unwrap()
            .as_deref(),
            Some("_devicecheck=MOCK_ONLY_PROOF")
        );
        for invalid in [
            "_devicecheck=",
            "_devicecheck=\"MOCK_ONLY_PROOF\"",
            "_devicecheck=MOCK_ONLY_FIRST; _devicecheck=MOCK_ONLY_SECOND",
        ] {
            assert!(
                chatgpt_device_cookie(
                    &[("Cookie".into(), invalid.into())],
                    test_gateway_chat().unwrap().rejected_device_proofs
                )
                .is_err()
            );
        }
        assert!(
            chatgpt_device_cookie(
                &[(
                    "Cookie".into(),
                    "_devicecheck=test-gateway-placeholder".into()
                )],
                test_gateway_chat().unwrap().rejected_device_proofs
            )
            .unwrap()
            .is_none()
        );
        // Nor any program's local secret.
        for secret in [
            crate::local_secret::issue(),
            format!("other-local-{}", "A".repeat(43)),
        ] {
            assert!(
                chatgpt_device_cookie(
                    &[("Cookie".into(), format!("_devicecheck={secret}"))],
                    test_gateway_chat().unwrap().rejected_device_proofs
                )
                .unwrap()
                .is_none()
            );
        }
        assert!(!is_chatgpt_device_cookie_target("/v1/responses"));
        assert!(!is_chatgpt_device_cookie_target(
            "/chatgpt/backend-api/files"
        ));
        for target in [
            "/backend-api/f/conversation/prepare?x=a%2Fb&x=a+b",
            "/chatgpt/backend-api/f/conversation/prepare",
        ] {
            assert!(is_chatgpt_device_cookie_target(target));
        }
        assert!(!is_chatgpt_device_cookie_target(
            "/backend-api/f/conversation/prepare/future"
        ));
        assert!(normalize_chatgpt_chat_target("/backend-api/devicecheck/future").is_err());
        let settings = IncomingRequest {
            method: "POST".into(),
            target: "/settings/user".into(),
            http_version: "HTTP/1.1".into(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(
            chatgpt_account_sidecar_response(&settings)
                .unwrap()
                .3
                .is_empty()
        );
    }

    #[tokio::test]
    async fn native_chat_device_registration_uses_tls_forwarding_and_keeps_proofs_private() {
        ensure_rustls_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_cert_pem.as_bytes()))
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        for (method, path, body, cookie, expected_cookie) in [
            (
                "POST",
                "/backend-api/devicecheck?x=a%2Fb&x=a+b",
                "{ \"device_token\":\"MOCK_ONLY_APPLE\",\"bundle_id\":\"com.openai.codex\",\"future\":null }",
                "session=MOCK_ONLY_AUTH; _devicecheck=test-gateway-placeholder",
                None,
            ),
            (
                "GET",
                "/backend-api/ios/attestation_challenge?x=a%2Fb",
                "",
                "session=MOCK_ONLY_AUTH; _devicecheck=MOCK_ONLY_PROOF",
                Some("_devicecheck=MOCK_ONLY_PROOF"),
            ),
            (
                "POST",
                "/backend-api/f/conversation/prepare?x=a%2Fb&x=a+b",
                "{ \"model\":\"auto\",\"app_attest_challenge\":\"MOCK_ONLY_CHALLENGE\",\"future\":null }",
                "session=MOCK_ONLY_AUTH; _devicecheck=MOCK_ONLY_PROOF",
                Some("_devicecheck=MOCK_ONLY_PROOF"),
            ),
            (
                "POST",
                "/backend-api/f/conversation/prepare",
                "{ \"model\":\"auto\",\"future\":null }",
                "session=MOCK_ONLY_AUTH",
                None,
            ),
            (
                "POST",
                "/backend-api/f/conversation/prepare",
                "{ \"model\":\"auto\",\"future\":null }",
                "session=MOCK_ONLY_AUTH; _devicecheck=test-gateway-placeholder",
                None,
            ),
            (
                "POST",
                "/backend-api/f/conversation",
                "{ \"model\":\"auto\",\"app_attest_challenge\":\"MOCK_ONLY_CHALLENGE\",\"future\":null }",
                "session=MOCK_ONLY_AUTH; _devicecheck=MOCK_ONLY_PROOF",
                Some("_devicecheck=MOCK_ONLY_PROOF"),
            ),
        ] {
            let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", gateway.local_addr().unwrap());
            let captured = tokio::spawn(async move {
                let (stream, _) = gateway.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let request = read_http_request(&mut reader).await.unwrap();
                reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nSet-Cookie: _devicecheck=MOCK_ONLY_PROOF; Domain=.chatgpt.com; Path=/; Secure; HttpOnly\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}").await.unwrap();
                request
            });
            let trace_dir = tempfile::tempdir().unwrap();
            let trace_path = trace_dir.path().join("trace.jsonl");
            let mut state = State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url,
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem: ca_cert_pem.clone(),
                ca_key_pem: ca_key_pem.clone(),
                verbose: false,
                chatgpt_chat_passthrough: true,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap();
            state.openai_trace = Some(Arc::new(OpenAITrace {
                file: Mutex::new(fs::File::create(&trace_path).unwrap()),
            }));
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = proxy.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (stream, _) = proxy.accept().await.unwrap();
                serve_managed_tls(Arc::new(state), stream, CHATGPT_HOST)
                    .await
                    .unwrap();
            });
            let stream = TcpStream::connect(address).await.unwrap();
            let mut tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from("chatgpt.com").unwrap(),
                    stream,
                )
                .await
                .unwrap();
            let wire = format!(
                "{method} {path} HTTP/1.1\r\nHost: chatgpt.com\r\nAuthorization: Bearer MOCK_ONLY_LOCAL\r\nCookie: {cookie}\r\nOAI-DID: MOCK_ONLY_DEVICE\r\nX-Sentinel-DC: MOCK_ONLY_HEADER_PROOF\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            tls.write_all(wire.as_bytes()).await.unwrap();
            let mut response_reader = BufReader::new(tls);
            let mut response_headers = String::new();
            loop {
                let mut line = String::new();
                response_reader.read_line(&mut line).await.unwrap();
                assert!(!line.is_empty());
                response_headers.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            assert_eq!(
                read_chunked_body(&mut response_reader).await.unwrap(),
                b"{}"
            );
            task.await.unwrap();
            let request = captured.await.unwrap();
            assert_eq!(request.target, format!("/chatgpt{path}"));
            assert_eq!(request.method, method);
            assert_eq!(request.body, body.as_bytes());
            assert_eq!(header_value(&request.headers, "cookie"), expected_cookie);
            assert_eq!(
                header_value(&request.headers, "authorization"),
                Some("Bearer MOCK_ONLY_GATEWAY")
            );
            assert_eq!(
                header_value(&request.headers, "x-sentinel-dc"),
                Some("MOCK_ONLY_HEADER_PROOF")
            );
            assert!(response_headers.contains("_devicecheck=MOCK_ONLY_PROOF; Domain=.chatgpt.com"));
            let trace = fs::read_to_string(&trace_path).unwrap();
            for secret in [
                "MOCK_ONLY_APPLE",
                "MOCK_ONLY_PROOF",
                "MOCK_ONLY_LOCAL",
                "MOCK_ONLY_AUTH",
                "MOCK_ONLY_CHALLENGE",
                "MOCK_ONLY_HEADER_PROOF",
            ] {
                assert!(!trace.contains(secret));
            }
        }
    }

    #[test]
    fn native_chat_delivery_routes_preserve_queries_and_bound_conversation_paths() {
        for target in [
            "/backend-api/conversation/TEST_ONLY_ID?history_off=true&x=a%2Bb",
            "/backend-api/conversations/TEST_ONLY_ID?num_turns=10",
            "/backend-api/conversations/TEST_ONLY_ID/messages?cursor=TEST_ONLY",
            "/backend-api/test-gateway/chat-updates",
        ] {
            let forwarded = normalize_chatgpt_chat_target(target).unwrap();
            assert_eq!(forwarded, format!("/chatgpt{target}"));
            assert!(is_forwarded_chatgpt_path(
                &request_path(&forwarded).unwrap()
            ));
        }
        for target in [
            "/backend-api/conversations",
            "/backend-api/conversation/../accounts",
            "/backend-api/conversation/%2Faccounts",
            "/backend-api/conversation/id/unknown",
            "/backend-api/celsius/ws/admin",
            "/backend-api/test-gateway/chat-updates/admin",
        ] {
            assert!(normalize_chatgpt_chat_target(target).is_err());
        }
    }

    #[test]
    fn desktop_profile_identity_read_has_the_required_nested_shape() {
        for target in [
            "/backend-api/profiles/me",
            "/profiles/me",
            "/backend-api/profiles/me?source=sidebar",
        ] {
            let request = IncomingRequest {
                method: "GET".to_string(),
                target: target.to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: vec![(
                    "ChatGPT-Account-ID".to_string(),
                    "local-account".to_string(),
                )],
                body: Vec::new(),
            };
            let (status, bytes, reason, headers) =
                chatgpt_account_sidecar_response(&request).unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(reason, "desktop_account_identity");
            assert!(headers.is_empty());
            let response: Value = serde_json::from_slice(&bytes).unwrap();
            let profile = response["profile_details"].as_object().unwrap();
            for field in ["display_name", "username", "profile_picture_url"] {
                assert_eq!(profile.get(field), Some(&Value::Null));
            }
            assert_eq!(response.as_object().unwrap().len(), 1);
            assert!(normalize_chatgpt_chat_target(target).is_err());
        }
    }

    #[test]
    fn desktop_profile_identity_does_not_report_success_for_updates() {
        for target in ["/backend-api/profiles/me", "/profiles/me"] {
            for method in ["POST", "PATCH", "PUT", "DELETE"] {
                let request = IncomingRequest {
                    method: method.to_string(),
                    target: target.to_string(),
                    http_version: "HTTP/1.1".to_string(),
                    headers: Vec::new(),
                    body: br#"{"display_name":"fixture"}"#.to_vec(),
                };
                let (status, bytes, reason, headers) =
                    chatgpt_account_sidecar_response(&request).unwrap();
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED);
                assert_eq!(reason, "desktop_profile_update_unsupported");
                assert!(headers.is_empty());
                let response: Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    response["error"]["type"],
                    "desktop_profile_update_unsupported"
                );
                assert!(response.get("profile_details").is_none());
            }
        }
    }

    #[test]
    fn serves_desktop_non_model_sidecars_locally() {
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/accounts/check".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = chatgpt_sidecar_response(&request).expect("desktop sidecar response");
        // Account reads are handled by the complete identity response first.
        // Falling through must not manufacture a second, malformed success.
        assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);

        let telemetry = IncomingRequest {
            target: "/ces/v1/rgstr".to_string(),
            ..request
        };
        let response = chatgpt_sidecar_response(&telemetry).expect("telemetry sidecar response");
        assert_eq!(response.status, StatusCode::NO_CONTENT);

        let telemetry_intake = IncomingRequest {
            target: "/ces/v1/telemetry/intake".to_string(),
            ..telemetry
        };
        let response =
            chatgpt_sidecar_response(&telemetry_intake).expect("telemetry intake sidecar response");
        assert_eq!(response.status, StatusCode::NO_CONTENT);

        let recommended_plugins = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/ps/plugins/suggested/codex?scope=GLOBAL".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = chatgpt_sidecar_response(&recommended_plugins).unwrap();
        let body: Value = serde_json::from_slice(response.body).unwrap();
        assert_eq!(body["plugins"], json!([]));
        assert_eq!(body["enabled"], false);
    }

    #[test]
    fn desktop_plugin_home_has_sections_for_renderer_find_without_changing_plugin_lists() {
        for target in [
            "/backend-api/ps/plugins/home",
            "/backend-api/ps/plugins/home?scope=GLOBAL",
            "/ps/plugins/home",
            "/ps/plugins/home?scope=GLOBAL",
        ] {
            let request = IncomingRequest {
                method: "GET".to_string(),
                target: target.to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let response = chatgpt_sidecar_response(&request).unwrap();
            assert_eq!(response.status, StatusCode::OK);
            assert_eq!(response.reason, "desktop_plugin_home_empty");
            let body: Value = serde_json::from_slice(response.body).unwrap();
            assert_eq!(body, json!({ "sections": [] }));
        }
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/ps/plugins/list".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let response = chatgpt_sidecar_response(&request).unwrap();
        assert_eq!(response.reason, "desktop_plugins_empty");
        let body: Value = serde_json::from_slice(response.body).unwrap();
        assert_eq!(body["plugins"], json!([]));
        assert!(body.get("sections").is_none());
    }

    #[test]
    fn serves_desktop_control_plane_shapes_locally() {
        let conversations = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/conversations?limit=100&offset=0".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            body: Vec::new(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&conversations).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["items"], json!([]));
        assert_eq!(body["total"], 0);

        let me = IncomingRequest {
            target: "/backend-api/me".to_string(),
            ..conversations.clone()
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&me).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["email"], DESKTOP_EMAIL.get());

        let accounts = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/accounts/check".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            ..conversations.clone()
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&accounts).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["default_account_id"], "account-test");
        assert_eq!(body["accounts"][0]["account_user_role"], "standard-user");
        assert_eq!(
            body["accounts"][0]["workspace_backend_origin"],
            "NO_CONSTRAINT"
        );
        assert_eq!(
            body["accounts"][0]["account_routing_override"],
            "NO_CONSTRAINT"
        );
        assert_eq!(body["accounts"][0]["is_zdr"], false);

        let optimized_accounts = IncomingRequest {
            target: "/backend-api/accounts/optimized/check".to_string(),
            ..accounts
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&optimized_accounts).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["account_user"]["seat_type"], "default");
        assert_eq!(body["account"]["is_fedramp_compliant_workspace"], false);

        let unprefixed_optimized_accounts = IncomingRequest {
            target: "/accounts/optimized/check".to_string(),
            ..optimized_accounts
        };
        let (_, body, _, _) =
            chatgpt_account_sidecar_response(&unprefixed_optimized_accounts).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["account_user"]["account_id"], "account-test");
        assert_eq!(body["account_user"]["seat_type"], "default");

        for target in [
            "/accounts/check/v4-2023-04-27",
            "/backend-api/accounts/check/v4-2023-04-27",
        ] {
            let versioned_accounts = IncomingRequest {
                target: target.to_string(),
                ..conversations.clone()
            };
            let (_, body, _, _) = chatgpt_account_sidecar_response(&versioned_accounts).unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["account_ordering"], json!(["account-test"]));
            assert!(body["accounts"].is_object());
            assert_eq!(
                body["accounts"]["account-test"]["account"]["account_id"],
                "account-test"
            );
            assert_eq!(
                body["accounts"]["account-test"]["can_access_with_session"],
                true
            );
            // Desktop 26.930's membership parser requires all of these
            // fields before it can evaluate Chat access.
            let account = &body["accounts"]["account-test"]["account"];
            for field in [
                "account_id",
                "account_user_id",
                "account_user_role",
                "structure",
                "plan_type",
            ] {
                assert!(
                    account[field]
                        .as_str()
                        .is_some_and(|value| !value.is_empty()),
                    "missing membership field {field} for {target}"
                );
            }
            assert!(account["is_zdr"].is_boolean());
            assert!(account["is_openai_internal"].is_boolean());
        }

        let verified_access = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/accounts/verified_access".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            body: Vec::new(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&verified_access).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body.is_null());

        let statsig = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/statsig/bootstrap".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            body: Vec::new(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&statsig).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        let payload: Value =
            serde_json::from_str(body["statsigPayload"].as_str().unwrap()).unwrap();
        assert_eq!(payload["has_updates"], true);
        assert_eq!(payload["user"]["userID"], "ktest-local-proxy-user");
        assert_eq!(
            payload["layer_configs"]["72216192"]["value"]["enable_i18n"],
            true
        );
        assert_eq!(
            payload["layer_configs"]["72216192"]["explicit_parameters"],
            json!(["enable_i18n"])
        );

        let unprefixed_statsig = IncomingRequest {
            target: "/wham/statsig/bootstrap".to_string(),
            ..statsig
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&unprefixed_statsig).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body["statsigPayload"].is_string());

        let profile = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/profiles/me".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            body: Vec::new(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&profile).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body["profile"].is_object());
        assert!(body["stats"].is_object());
        assert!(body["metadata"].is_object());

        let payment_methods = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/payments/payment_methods".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&payment_methods).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["payment_methods"], json!([]));

        let mcp = IncomingRequest {
            method: "POST".to_string(),
            target: "/backend-api/ps/mcp".to_string(),
            body: br#"{"jsonrpc":"2.0","id":7,"method":"initialize"}"#.to_vec(),
            ..conversations
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&mcp).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["jsonrpc"], "2.0");
        assert_eq!(body["id"], 7);
        assert_eq!(body["result"]["serverInfo"]["name"], "ktest-local");

        let tools_list = IncomingRequest {
            method: "POST".to_string(),
            target: "/backend-api/ps/mcp".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("ChatGPT-Account-ID".to_string(), "account-test".to_string())],
            body: br#"{"jsonrpc":"2.0","id":8,"method":"tools/list"}"#.to_vec(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&tools_list).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["id"], 8);
        assert_eq!(body["result"]["tools"], json!([]));

        let notification = IncomingRequest {
            body: br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec(),
            ..mcp
        };
        let (status, body, _, _) = chatgpt_account_sidecar_response(&notification).unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(body.is_empty());

        let settings = IncomingRequest {
            method: "POST".to_string(),
            target: "/backend-api/devicecheck".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(chatgpt_account_sidecar_response(&settings).is_none());
        assert_eq!(
            chatgpt_sidecar_response(&settings).unwrap().status,
            StatusCode::NOT_IMPLEMENTED
        );
    }

    #[test]
    fn unknown_desktop_controls_never_fabricate_success_or_plugin_catalogs() {
        for target in [
            "/backend-api/future/control?extension=TEST_ONLY",
            "/backend-api/wham/future",
            "/backend-api/ps/plugins/future",
            "/accounts/check/v5-future",
            "/backend-api/accounts/check/v5-future",
            "/accounts/future",
            "/settings/future",
            "/wham/future",
            "/automations",
        ] {
            for method in ["GET", "POST", "PATCH", "DELETE"] {
                let request = IncomingRequest {
                    method: method.into(),
                    target: target.into(),
                    http_version: "HTTP/1.1".into(),
                    headers: vec![],
                    body: vec![],
                };
                assert!(chatgpt_account_sidecar_response(&request).is_none());
                let response = chatgpt_sidecar_response(&request).unwrap();
                assert_eq!(response.status, StatusCode::NOT_IMPLEMENTED);
                let body: Value = serde_json::from_slice(response.body).unwrap();
                assert_eq!(body["error"]["type"], "desktop_control_unsupported");
                assert!(body.get("plugins").is_none());
                assert!(normalize_chatgpt_chat_target(target).is_err());
            }
        }
    }

    #[test]
    fn desktop_identity_and_optional_catalog_writes_cannot_report_success() {
        for target in [
            "/backend-api/me",
            "/backend-api/accounts/optimized/check",
            "/accounts/check/v4-2023-04-27",
            "/backend-api/accounts/check/v4-2023-04-27",
            "/backend-api/wham/profiles/me",
            "/backend-api/payments/payment_methods",
            "/settings/user",
            "/backend-api/ps/plugins/list",
            "/ps/plugins/home",
        ] {
            for method in ["POST", "PUT", "PATCH", "DELETE"] {
                let request = IncomingRequest {
                    method: method.into(),
                    target: target.into(),
                    http_version: "HTTP/1.1".into(),
                    headers: vec![],
                    body: br#"{"TEST_ONLY_CHANGE":true}"#.to_vec(),
                };
                let status = if let Some(response) = chatgpt_account_sidecar_response(&request) {
                    response.0
                } else {
                    chatgpt_sidecar_response(&request).unwrap().status
                };
                assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{method} {target}");
                assert!(normalize_chatgpt_chat_target(target).is_err());
            }
        }
    }

    #[tokio::test]
    async fn desktop_user_settings_aliases_are_local_reads_over_tls() {
        ensure_rustls_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_cert_pem.as_bytes()))
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = Arc::new(
            State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url: format!("http://{}", gateway.local_addr().unwrap()),
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: false,
                chatgpt_chat_passthrough: true,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap(),
        );
        for (method, path, expected_status) in [
            ("GET", "/settings/user", 200),
            ("GET", "/backend-api/settings/user", 200),
            ("GET", "/backend-api/settings/user?extension=MOCK_ONLY", 200),
            ("PATCH", "/settings/user", 501),
            ("PATCH", "/backend-api/settings/user", 501),
            ("GET", "/backend-api/wham/work/settings", 200),
            ("GET", "/wham/work/settings", 200),
            ("PATCH", "/backend-api/wham/work/settings", 501),
            ("GET", "/backend-api/wham/work/settings/future", 501),
            (
                "POST",
                "/backend-api/settings/user?extension=MOCK_ONLY",
                501,
            ),
            ("GET", "/backend-api/settings/user/future", 501),
            (
                "GET",
                "/backend-api/settings/user_tpp_last_used_model_config",
                501,
            ),
        ] {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = proxy.local_addr().unwrap();
            let state = Arc::clone(&state);
            let task = tokio::spawn(async move {
                let (stream, _) = proxy.accept().await.unwrap();
                serve_managed_tls(state, stream, CHATGPT_HOST)
                    .await
                    .unwrap();
            });
            let mut tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from(CHATGPT_HOST).unwrap(),
                    TcpStream::connect(address).await.unwrap(),
                )
                .await
                .unwrap();
            tls.write_all(format!(
                "{method} {path} HTTP/1.1\r\nHost: chatgpt.com\r\nChatGPT-Account-ID: MOCK_ONLY_LOCAL\r\nAuthorization: Bearer MOCK_ONLY_LOCAL\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ).as_bytes()).await.unwrap();
            let mut response = BufReader::new(tls);
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                response.read_line(&mut line).await.unwrap();
                assert!(!line.is_empty());
                headers.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            assert!(
                headers.starts_with(&format!("HTTP/1.1 {expected_status} ")),
                "{method} {path}: {headers}"
            );
            assert!(!headers.to_lowercase().contains("set-cookie:"));
            let length = headers
                .lines()
                .find_map(|line| line.strip_prefix("Content-Length: "))
                .unwrap()
                .parse::<usize>()
                .unwrap();
            let mut body = vec![0; length];
            response.read_exact(&mut body).await.unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            if expected_status == 200 {
                // The official settings schema accepts the neutral local
                // identity's empty optional settings, without hosted flags.
                let expected = if path.contains("/wham/work/settings") {
                    json!({"settings": null})
                } else {
                    json!({})
                };
                assert_eq!(body, expected);
            } else {
                assert!(body.get("error").is_some());
            }
            task.await.unwrap();
        }
        assert!(
            timeout(Duration::from_millis(20), gateway.accept())
                .await
                .is_err(),
            "local settings or an unsupported write reached the Gateway"
        );
    }

    #[test]
    fn desktop_local_identity_contract_has_consistent_native_read_aliases() {
        // These are the established local reads used by installed Desktop
        // consumers, rather than a list inferred from the routing match arms.
        for path in [
            "/accounts/optimized/check",
            "/wham/accounts/check",
            "/accounts/check/v4-2023-04-27",
            "/accounts/verified_access",
            "/wham/statsig/bootstrap",
            "/conversations",
            "/system_hints",
            "/wham/profiles/me",
            "/profiles/me",
            "/me",
            "/payments/payment_methods",
            "/settings/user",
            "/accounts/MOCK_ONLY_LOCAL/settings",
        ] {
            let mut responses = Vec::new();
            for target in [
                format!("{path}?extension=MOCK_ONLY"),
                format!("/backend-api{path}?extension=MOCK_ONLY"),
            ] {
                let request = IncomingRequest {
                    method: "GET".into(),
                    target,
                    http_version: "HTTP/1.1".into(),
                    headers: vec![("ChatGPT-Account-ID".into(), "MOCK_ONLY_LOCAL".into())],
                    body: vec![],
                };
                let response = chatgpt_account_sidecar_response(&request).unwrap();
                assert_eq!(response.0, StatusCode::OK, "GET {}", request.target);
                responses.push(response.1);
                for method in ["PUT", "PATCH", "DELETE"] {
                    assert_eq!(
                        chatgpt_account_sidecar_response(&IncomingRequest {
                            method: method.into(),
                            ..request.clone()
                        })
                        .unwrap()
                        .0,
                        StatusCode::NOT_IMPLEMENTED,
                        "{method} {}",
                        request.target
                    );
                }
            }
            assert_eq!(responses[0], responses[1], "{path}");
        }
        for target in [
            "/backend-apix/settings/user",
            "/backend-api//settings/user",
            "/backend-api/backend-api/settings/user",
            "/settings/user/future",
            "/backend-api/settings/user/future",
            "/backend-api/accounts/check/v5-future",
            "/accounts/MOCK_ONLY_FOREIGN/settings",
            "/backend-api/accounts/MOCK_ONLY_FOREIGN/settings",
            "/backend-api/v1/initialize",
        ] {
            let request = IncomingRequest {
                method: "GET".into(),
                target: target.into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![("ChatGPT-Account-ID".into(), "MOCK_ONLY_LOCAL".into())],
                body: vec![],
            };
            assert!(
                chatgpt_account_sidecar_response(&request).is_none(),
                "{target}"
            );
        }
    }

    #[test]
    fn desktop_account_catalog_has_no_hosted_subscription_or_trial() {
        let response = desktop_account_catalog("TEST_ONLY_ACCOUNT", "TEST_ONLY_USER");
        let record = &response["accounts"]["TEST_ONLY_ACCOUNT"];
        let entitlement = &record["entitlement"];
        for field in [
            "subscription_id",
            "subscription_plan",
            "expires_at",
            "renews_at",
            "trial",
        ] {
            assert!(entitlement.get(field).unwrap().is_null(), "{field}");
        }
        assert_eq!(entitlement["has_active_subscription"], false);
        assert_eq!(entitlement["is_active_subscription_gratis"], false);
        assert!(record["last_active_subscription"]["subscription_id"].is_null());
        assert_eq!(record["last_active_subscription"]["will_renew"], false);
        assert!(record["account"]["account_owner_id"].is_null());
        assert_eq!(record["eligible_offers"], json!([]));
        assert_eq!(record["eligible_promo_campaigns"], json!({}));
    }

    #[test]
    fn desktop_mcp_unknown_methods_return_protocol_errors_without_fake_results() {
        for (method, expected_code) in [
            (json!("tools/call"), -32601),
            (json!("future/control"), -32601),
            (json!(false), -32600),
        ] {
            let request = IncomingRequest {
                method: "POST".into(),
                target: "/backend-api/ps/mcp".into(),
                http_version: "HTTP/1.1".into(),
                headers: vec![],
                body: serde_json::to_vec(&json!({"jsonrpc": "2.0", "id": 17, "method": method}))
                    .unwrap(),
            };
            let (status, body, _, _) = chatgpt_account_sidecar_response(&request).unwrap();
            assert_eq!(status, StatusCode::OK);
            let response: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(response["id"], 17);
            assert_eq!(response["error"]["code"], expected_code);
            assert!(response.get("result").is_none());
            assert_eq!(
                chatgpt_account_sidecar_response(&IncomingRequest {
                    method: "GET".into(),
                    ..request
                })
                .unwrap()
                .0,
                StatusCode::NOT_IMPLEMENTED
            );
        }
    }

    #[test]
    fn desktop_account_settings_match_only_the_current_identity_and_exact_path() {
        let request = IncomingRequest {
            method: "GET".into(),
            target: "/backend-api/accounts/TEST_ONLY_ACCOUNT/settings".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![("chatgpt-account-id".into(), "TEST_ONLY_ACCOUNT".into())],
            body: vec![],
        };
        assert_eq!(
            chatgpt_account_sidecar_response(&request).unwrap().0,
            StatusCode::OK
        );
        for target in [
            "/backend-api/accounts/TEST_ONLY_FOREIGN/settings",
            "/backend-api/accounts/TEST_ONLY_ACCOUNT/future/settings",
            "/backend-api/accounts//settings",
            "/backend-api/accounts/TEST_ONLY_ACCOUNT/settings/future",
        ] {
            let request = IncomingRequest {
                target: target.into(),
                ..request.clone()
            };
            assert!(chatgpt_account_sidecar_response(&request).is_none());
            assert_eq!(
                chatgpt_sidecar_response(&request).unwrap().status,
                StatusCode::NOT_IMPLEMENTED
            );
        }
        for target in [
            "/backend-api/wham/statsig/bootstrap",
            "/wham/statsig/bootstrap",
        ] {
            let request = IncomingRequest {
                method: "PATCH".into(),
                target: target.into(),
                ..request.clone()
            };
            assert_eq!(
                chatgpt_account_sidecar_response(&request).unwrap().0,
                StatusCode::NOT_IMPLEMENTED
            );
        }
    }

    #[test]
    fn desktop_statsig_bootstrap_tracks_authenticated_identity_and_local_gates() {
        for (account, user) in [("account-one", "user-one"), ("account-two", "user-two")] {
            let claims = json!({"https://api.openai.com/auth": {
                "chatgpt_account_id": account, "chatgpt_user_id": user
            }});
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&claims).unwrap());
            let request = IncomingRequest {
                method: "POST".to_string(),
                target: "/wham/statsig/bootstrap".to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: vec![("Authorization".to_string(), format!("Bearer e30.{encoded}.fixture"))],
                body: br#"{"stable_id":"stable-test","token":"must-not-echo","prompt":"must-not-echo"}"#.to_vec(),
            };
            let (status, body, _, _) = chatgpt_account_sidecar_response(&request).unwrap();
            assert_eq!(status, StatusCode::OK);
            let envelope: Value = serde_json::from_slice(&body).unwrap();
            let payload: Value =
                serde_json::from_str(envelope["statsigPayload"].as_str().unwrap()).unwrap();
            assert_eq!(
                payload["user"],
                json!({
                    "userID": user, "custom": {"auth_method": "chatgpt"},
                    "customIDs": {"account_id": account, "workspace_id": account, "stableID": "stable-test"}
                })
            );
            assert_eq!(payload["feature_gates"], desktop_statsig_expected_gates());
            assert_eq!(payload["dynamic_configs"], json!({}));
            assert_eq!(payload["layer_configs"].as_object().unwrap().len(), 1);
            assert!(!String::from_utf8(body).unwrap().contains("must-not-echo"));

            let initialize = IncomingRequest {
                target: "/v1/initialize".to_string(),
                body: serde_json::to_vec(&json!({"user": payload["user"]})).unwrap(),
                ..request
            };
            let (_, body, _, _) = chatgpt_account_sidecar_response(&initialize).unwrap();
            let evaluated: Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(evaluated["user"], payload["user"]);
            assert_eq!(evaluated["feature_gates"], desktop_statsig_expected_gates());
        }
    }

    fn desktop_statsig_expected_gates() -> Value {
        let gate = |name: &str| {
            json!({"name": name, "value": true, "rule_id": "ktest-local-browser-use",
                "id_type": "userID", "secondary_exposures": []})
        };
        json!({
            "410262010": gate("410262010"),
            "410065390": gate("410065390"),
            "1506311413": gate("1506311413"),
            "1892382740": gate("1892382740"),
            "1146407612": gate("1146407612"),
        })
    }

    #[test]
    fn desktop_browser_use_off_restores_empty_gates_and_unsupported_work_settings() {
        let off = DesktopFeatures { browser_use: false };
        let initialize = IncomingRequest {
            method: "POST".to_string(),
            target: "/v1/initialize".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![],
            body: serde_json::to_vec(&json!({"user": {"userID": "user"}})).unwrap(),
        };
        let (_, body, _, _) =
            chatgpt_account_sidecar_response_with(&initialize, off, &EnvContext::process())
                .unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["feature_gates"], json!({}));
        assert_eq!(payload["layer_configs"].as_object().unwrap().len(), 1);

        let bootstrap = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/statsig/bootstrap".to_string(),
            body: vec![],
            ..initialize.clone()
        };
        let (_, body, _, _) =
            chatgpt_account_sidecar_response_with(&bootstrap, off, &EnvContext::process()).unwrap();
        let envelope: Value = serde_json::from_slice(&body).unwrap();
        let payload: Value =
            serde_json::from_str(envelope["statsigPayload"].as_str().unwrap()).unwrap();
        assert_eq!(payload["feature_gates"], json!({}));

        // An identity body that cannot be projected falls back to the static
        // bootstrap, which must honor the same switch.
        let unprojected = IncomingRequest {
            body: b"not json".to_vec(),
            ..initialize
        };
        assert!(
            chatgpt_account_sidecar_response_with(&unprojected, off, &EnvContext::process())
                .is_none()
        );
        let fallback = chatgpt_sidecar_response_with(&unprojected, off).unwrap();
        let payload: Value = serde_json::from_slice(fallback.body).unwrap();
        assert_eq!(payload["feature_gates"], json!({}));
        let on = chatgpt_sidecar_response(&unprojected).unwrap();
        let payload: Value = serde_json::from_slice(on.body).unwrap();
        assert_eq!(payload["feature_gates"], desktop_statsig_expected_gates());

        let work_settings = IncomingRequest {
            method: "GET".to_string(),
            target: "/backend-api/wham/work/settings".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![],
            body: vec![],
        };
        assert!(
            chatgpt_account_sidecar_response_with(&work_settings, off, &EnvContext::process())
                .is_none()
        );
        assert_eq!(
            chatgpt_sidecar_response_with(&work_settings, off)
                .unwrap()
                .status,
            StatusCode::NOT_IMPLEMENTED
        );
    }

    #[test]
    fn desktop_browser_use_env_overrides_only_with_exact_values() {
        for configured in [true, false] {
            assert_eq!(desktop_browser_use_setting(None, configured), configured);
            assert!(!desktop_browser_use_setting(Some("0"), configured));
            assert!(desktop_browser_use_setting(Some("1"), configured));
            for other in ["", "false", "true", "off", " 0"] {
                assert_eq!(
                    desktop_browser_use_setting(Some(other), configured),
                    configured
                );
            }
        }
    }

    #[test]
    fn desktop_work_settings_read_reports_no_hosted_policy() {
        for target in ["/backend-api/wham/work/settings", "/wham/work/settings"] {
            let request = IncomingRequest {
                method: "GET".to_string(),
                target: target.to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: vec![],
                body: vec![],
            };
            let (status, body, reason, _) = chatgpt_account_sidecar_response(&request).unwrap();
            assert_eq!(status, StatusCode::OK);
            assert_eq!(reason, "desktop_account_identity");
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({"settings": null})
            );
        }
    }

    #[test]
    fn desktop_statsig_initialize_projects_only_bounded_identity_fields() {
        let request = IncomingRequest {
            method: "POST".to_string(), target: "/v1/initialize".to_string(),
            http_version: "HTTP/1.1".to_string(), headers: vec![],
            body: serde_json::to_vec(&json!({"user": {
                "userID": "user", "custom": {"auth_method": "chatgpt", "token": "must-not-echo"},
                "customIDs": {"account_id": "account", "workspace_id": "account", "token": "must-not-echo"},
                "privateAttributes": {"secret": "must-not-echo"}
            }})).unwrap(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&request).unwrap();
        assert!(!String::from_utf8(body).unwrap().contains("must-not-echo"));
        let oversized = IncomingRequest {
            body: vec![0; DESKTOP_STATSIG_MAX_REQUEST_BYTES + 1],
            ..request.clone()
        };
        assert!(chatgpt_account_sidecar_response(&oversized).is_none());
        assert_eq!(
            chatgpt_sidecar_response(&oversized).unwrap().status,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        let get = IncomingRequest {
            method: "GET".to_string(),
            ..request
        };
        assert!(chatgpt_account_sidecar_response(&get).is_none());
        assert_eq!(
            chatgpt_sidecar_response(&get).unwrap().status,
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[test]
    fn desktop_statsig_encoded_initialize_retains_the_sdk_identity() {
        let user = json!({"userID": "encoded-user", "custom": {"auth_method": "chatgpt"},
            "customIDs": {"account_id": "encoded-account", "workspace_id": "encoded-account", "stableID": "encoded-stable"}});
        let body = serde_json::to_vec(&json!({"user": user,
            "statsigMetadata": {"private": "must-not-echo"}}))
        .unwrap();
        let encoded = base64::engine::general_purpose::STANDARD.encode(body);
        let request = IncomingRequest {
            method: "POST".to_string(),
            target: "/v1/initialize?k=fixture&se=1&sv=3.34.0".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![],
            body: encoded.bytes().rev().collect(),
        };
        let (_, body, _, _) = chatgpt_account_sidecar_response(&request).unwrap();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["user"], user);
        assert_eq!(payload["feature_gates"], desktop_statsig_expected_gates());
        assert!(!String::from_utf8(body).unwrap().contains("must-not-echo"));
        for target in [
            "/v1/initialize?se=2",
            "/v1/initialize?se=1&se=1",
            "/v1/initialize",
        ] {
            let invalid = IncomingRequest {
                target: target.to_string(),
                ..request.clone()
            };
            assert!(desktop_statsig_request(&invalid).is_none());
        }
        let invalid = IncomingRequest {
            body: b"invalid-base64".to_vec(),
            ..request
        };
        assert!(desktop_statsig_request(&invalid).is_none());
    }

    #[test]
    fn serves_only_bounded_post_statsig_initialize_requests_locally() {
        let request = IncomingRequest {
            method: "POST".to_string(),
            target: "/v1/initialize?k=client-test".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![("Authorization".to_string(), "Bearer ignored".to_string())],
            body: br#"{"statsigMetadata":{"sdkType":"javascript-client"}}"#.to_vec(),
        };
        let response = chatgpt_sidecar_response(&request).unwrap();
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.reason, "desktop_statsig_local_bootstrap");
        let payload: Value = serde_json::from_slice(response.body).unwrap();
        assert_eq!(
            payload["layer_configs"]["72216192"]["value"]["enable_i18n"],
            true
        );

        let get = IncomingRequest {
            method: "GET".to_string(),
            ..request.clone()
        };
        let response = chatgpt_sidecar_response(&get).unwrap();
        assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);

        let oversized = IncomingRequest {
            body: vec![0; DESKTOP_STATSIG_MAX_REQUEST_BYTES + 1],
            ..request
        };
        let response = chatgpt_sidecar_response(&oversized).unwrap();
        assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn openai_websocket_oversized_codex_message_closes_both_sides_with_1009() {
        // Small pipes: Codex is still blocked writing the oversized frame when
        // the relay gives up, as with a real 16 MiB+ request.
        let (codex_io, proxy_codex_io) = tokio::io::duplex(4096);
        let (proxy_gateway_io, gateway_io) = tokio::io::duplex(4096);
        let small = tungstenite::protocol::WebSocketConfig::default()
            .max_frame_size(Some(1024))
            .max_message_size(Some(1024));
        let proxy_codex =
            WebSocketStream::from_raw_socket(proxy_codex_io, Role::Server, Some(small)).await;
        let proxy_gateway =
            WebSocketStream::from_raw_socket(proxy_gateway_io, Role::Client, None).await;
        let codex = WebSocketStream::from_raw_socket(codex_io, Role::Client, None).await;
        let mut gateway = WebSocketStream::from_raw_socket(gateway_io, Role::Server, None).await;
        let relay = tokio::spawn(relay_openai_websocket(
            proxy_codex,
            proxy_gateway,
            |_, _| {},
        ));

        let (mut codex_sink, mut codex_source) = codex.split();
        let writer = tokio::spawn(async move {
            codex_sink
                .send(Message::Text("x".repeat(64 * 1024).into()))
                .await
        });
        let gateway_close = timeout(Duration::from_secs(3), gateway.next())
            .await
            .unwrap();
        let codex_close = timeout(Duration::from_secs(3), codex_source.next())
            .await
            .unwrap();
        for close in [gateway_close, codex_close] {
            match close {
                Some(Ok(Message::Close(Some(frame)))) => {
                    assert_eq!(
                        frame.code,
                        tungstenite::protocol::frame::coding::CloseCode::Size
                    );
                    assert_eq!(frame.reason.as_str(), "message too big");
                }
                other => panic!("expected a 1009 close, got {other:?}"),
            }
        }
        let error = timeout(Duration::from_secs(3), relay)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(format!("{error:#}").contains("Codex WebSocket read failed"));
        writer.abort();
    }

    #[tokio::test]
    async fn openai_websocket_preserves_duplicate_headers_and_query_on_wire() {
        struct CaptureHandshake(
            tokio::sync::oneshot::Sender<tungstenite::handshake::server::Request>,
        );

        impl tungstenite::handshake::server::Callback for CaptureHandshake {
            fn on_request(
                self,
                request: &tungstenite::handshake::server::Request,
                response: tungstenite::handshake::server::Response,
            ) -> Result<
                tungstenite::handshake::server::Response,
                tungstenite::handshake::server::ErrorResponse,
            > {
                self.0.send(request.clone()).unwrap();
                Ok(response)
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "ws://{}/v1/responses?future=a%2Fb&future=a+b",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let (captured_tx, captured_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let _websocket =
                tokio_tungstenite::accept_hdr_async(stream, CaptureHandshake(captured_tx))
                    .await
                    .unwrap();
        });
        let incoming = vec![
            ("User-Agent".into(), "codex_vscode/0.159.2".into()),
            ("Originator".into(), "codex_vscode".into()),
            ("Version".into(), "0.159.2".into()),
            ("OpenAI-Beta".into(), "responses=mock_native".into()),
            ("X-Codex-Future-Control".into(), "first".into()),
            ("x-codex-future-control".into(), "second".into()),
            ("Cookie".into(), "MOCK_ONLY_PRIVATE_COOKIE".into()),
            ("Authorization".into(), "Bearer MOCK_ONLY_CLIENT".into()),
            ("Connection".into(), "Upgrade, X-Mock-Hop".into()),
            ("X-Mock-Hop".into(), "MOCK_ONLY_HOP".into()),
            (
                "Sec-WebSocket-Extensions".into(),
                "permessage-deflate".into(),
            ),
            ("X-Ktest-Client-Proof".into(), "v1.MOCK_SPOOFED".into()),
        ];
        let mut signed = None;
        let request = build_openai_websocket_request(
            &url,
            &incoming,
            "MOCK_ONLY_GATEWAY",
            crate::runtime::gateway(),
            |method, target| {
                signed = Some((method.to_string(), target.to_string()));
                vec![("x-ktest-client-proof", "v1.MOCK_SIGNED".to_string())]
            },
        )
        .unwrap();
        assert_eq!(
            signed,
            Some((
                "GET".to_string(),
                "/v1/responses?future=a%2Fb&future=a+b".to_string()
            ))
        );
        let (client, _) = connect_async(request).await.unwrap();
        let outgoing = timeout(Duration::from_secs(3), captured_rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            outgoing.uri().path_and_query().unwrap().as_str(),
            "/v1/responses?future=a%2Fb&future=a+b"
        );
        let headers = outgoing.headers();
        assert_eq!(
            headers
                .get_all("x-codex-future-control")
                .iter()
                .map(|v| v.to_str().unwrap())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        for name in ["User-Agent", "Originator", "Version", "OpenAI-Beta"] {
            assert_eq!(
                headers.get(name).unwrap().to_str().unwrap(),
                header_value(&incoming, name).unwrap()
            );
        }
        assert_eq!(
            headers.get("authorization").unwrap(),
            "Bearer MOCK_ONLY_GATEWAY"
        );
        assert!(headers.get("cookie").is_none());
        assert!(headers.get("sec-websocket-extensions").is_none());
        assert!(headers.get("x-mock-hop").is_none());
        assert_eq!(
            headers
                .get_all("x-ktest-client-proof")
                .iter()
                .collect::<Vec<_>>(),
            vec!["v1.MOCK_SIGNED"]
        );
        drop(client);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn openai_websocket_gateway_rejection_is_relayed_not_rewritten_to_502() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = Url::parse(&format!(
            "ws://{}/v1/responses",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let body =
            r#"{"error":{"type":"invalid_request_error","code":"codex_version_unsupported"}}"#;
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = vec![0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            stream
                .write_all(
                    format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nSet-Cookie: MOCK_ONLY_PRIVATE\r\nX-Request-Id: mock_request\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
        });
        let request = build_openai_websocket_request(
            &url,
            &[],
            "MOCK_ONLY_GATEWAY",
            crate::runtime::gateway(),
            |_, _| Vec::new(),
        )
        .unwrap();
        let Err(tungstenite::Error::Http(response)) = connect_async(request).await else {
            panic!("expected an HTTP handshake rejection");
        };
        server.await.unwrap();
        let wire = String::from_utf8(build_openai_websocket_rejection(&response)).unwrap();
        assert!(wire.starts_with("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"));
        assert!(wire.contains("x-request-id: mock_request\r\n"));
        assert!(!wire.contains("MOCK_ONLY_PRIVATE"));
        // One write is not guaranteed to arrive in one read: the complete body
        // or the reason fallback, each with an exact Content-Length.
        let relayed = if wire.ends_with(&format!("\r\n\r\n{body}")) {
            assert!(wire.contains("content-type: application/json\r\n"));
            body
        } else {
            "Bad Request"
        };
        assert!(wire.contains(&format!("Content-Length: {}\r\n", relayed.len())));
        assert!(wire.ends_with(&format!("\r\n\r\n{relayed}")));
    }

    #[test]
    fn only_websocket_rejections_with_better_codex_handling_are_relayed() {
        for status in [400, 426] {
            assert!(relays_websocket_rejection(status));
        }
        for status in [401, 403, 404, 429, 500, 502, 503] {
            assert!(!relays_websocket_rejection(status));
        }
    }

    #[test]
    fn openai_websocket_rejection_relays_only_complete_identity_bodies() {
        let rejection = |headers: &[(&str, &str)], body: Vec<u8>| {
            let mut response = tungstenite::http::Response::builder().status(426);
            for (name, value) in headers {
                response = response.header(*name, *value);
            }
            String::from_utf8_lossy(&build_openai_websocket_rejection(
                &response.body(Some(body)).unwrap(),
            ))
            .into_owned()
        };
        let complete = rejection(
            &[
                ("content-type", "application/json"),
                ("content-length", "2"),
            ],
            b"{}".to_vec(),
        );
        assert!(complete.starts_with("HTTP/1.1 426 Upgrade Required\r\n"));
        assert!(complete.ends_with("content-type: application/json\r\n\r\n{}"));

        let oversized = vec![b'x'; MAX_WEBSOCKET_REJECTION_BODY + 1];
        let length = oversized.len().to_string();
        for (headers, body) in [
            // Partial: more bytes announced than tungstenite buffered.
            (
                vec![
                    ("content-type", "application/json"),
                    ("content-length", "9"),
                ],
                b"{}".to_vec(),
            ),
            (
                vec![
                    ("content-type", "application/json"),
                    ("transfer-encoding", "chunked"),
                ],
                b"2\r\n{}\r\n0\r\n\r\n".to_vec(),
            ),
            (
                vec![
                    ("content-type", "application/json"),
                    ("content-encoding", "gzip"),
                    ("content-length", "2"),
                ],
                b"\x1f\x8b".to_vec(),
            ),
            (vec![("content-type", "text/plain")], b"no length".to_vec()),
            (
                vec![
                    ("content-type", "text/plain"),
                    ("content-length", "2"),
                    ("content-length", "2"),
                    ("etag", "\"mock\""),
                ],
                b"{}".to_vec(),
            ),
            (
                vec![
                    ("content-type", "text/plain"),
                    ("content-length", length.as_str()),
                ],
                oversized,
            ),
        ] {
            let wire = rejection(&headers, body);
            assert!(
                wire.starts_with(
                    "HTTP/1.1 426 Upgrade Required\r\nConnection: close\r\nContent-Length: 16\r\n"
                ),
                "{wire}"
            );
            assert!(wire.ends_with("\r\n\r\nUpgrade Required"), "{wire}");
            assert!(!wire.contains("content-type"), "{wire}");
            assert!(!wire.contains("content-encoding"), "{wire}");
            assert!(!wire.contains("etag"), "{wire}");
        }
    }

    #[test]
    fn detects_openai_websocket_handshake() {
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "/v1/responses".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: vec![
                ("Connection".to_string(), "Upgrade".to_string()),
                ("Upgrade".to_string(), "websocket".to_string()),
                ("Sec-WebSocket-Key".to_string(), "key".to_string()),
            ],
            body: Vec::new(),
        };
        assert!(is_websocket_upgrade(&request));
    }

    #[test]
    fn chat_preference_applies_only_to_unconfigured_new_chat_initialization() {
        let request = IncomingRequest {
            method: "POST".into(),
            target: "/chatgpt/backend-api/conversation/init".into(),
            http_version: "HTTP/1.1".into(),
            headers: vec![],
            body: br#"{ "requested_default_model":null,"conversation_origin":null }"#.to_vec(),
        };
        assert!(is_fresh_chat_init(&request));
        for body in [
            json!({"conversation_id":"MOCK_EXISTING_CHAT"}),
            json!({"conversation_origin":"tpp"}),
            json!({"conversation_origin":"flora"}),
            json!({"gizmo_id":"MOCK_CUSTOM_GPT"}),
            json!({"requested_default_model":"gpt-6-pro"}),
            json!({"model":"gpt-6-pro"}),
            json!({"messages":[]}),
            json!({"input":"MOCK_MODEL_REQUEST"}),
            json!({"system_hints":["MOCK_MODEL_POLICY"]}),
        ] {
            assert!(!is_fresh_chat_init(&IncomingRequest {
                body: serde_json::to_vec(&body).unwrap(),
                ..request.clone()
            }));
        }
        for target in [
            "/v1/responses",
            "/chatgpt/backend-api/f/conversation",
            "/chatgpt/backend-api/models",
        ] {
            assert!(!is_fresh_chat_init(&IncomingRequest {
                target: target.into(),
                ..request.clone()
            }));
        }
    }

    #[test]
    fn saved_chat_preference_is_bounded_and_never_written() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".codex-global-state.json");
        let body = br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"gpt-5-6-thinking","thinkingEffort":"extended","versionId":"MOCK_VERSION"}},"unrelated":"MOCK_KEEP"}"#;
        fs::write(&path, body).unwrap();
        assert_eq!(
            saved_chat_model_at(&path).as_deref(),
            Some("gpt-5-6-thinking")
        );
        assert_eq!(fs::read(&path).unwrap(), body);
        for body in [br#"{"slug":"gpt-6"}"#.as_slice(),b"invalid JSON",br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"auto"}}}"#] {
            fs::write(&path,body).unwrap();assert!(saved_chat_model_at(&path).is_none());
        }
        fs::write(&path, vec![b' '; MAX_DESKTOP_STATE_BYTES as usize + 1]).unwrap();
        assert!(saved_chat_model_at(&path).is_none());
    }

    async fn chat_init_wire(
        status: StatusCode,
        content_type: &str,
        encoding: Option<&str>,
        body: Vec<u8>,
    ) -> (String, Vec<u8>) {
        let mut response = tungstenite::http::Response::builder()
            .status(status)
            .header("content-type", content_type)
            .header("x-mock-upstream", "keep")
            .header("etag", "MOCK_ORIGINAL");
        if let Some(value) = encoding {
            response = response.header("content-encoding", value);
        }
        let response: reqwest::Response = response.body(body.clone()).unwrap().into();
        let (mut writer, mut reader) = tokio::io::duplex(body.len() + 8192);
        write_chat_init_response(
            &mut writer,
            response,
            true,
            test_gateway_chat().unwrap().preference_restored_header,
        )
        .await
        .unwrap();
        drop(writer);
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw).await.unwrap();
        let split = raw.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
        let headers = String::from_utf8(raw[..split].to_vec()).unwrap();
        let mut chunked = BufReader::new(&raw[split + 4..]);
        let decoded = read_chunked_body(&mut chunked).await.unwrap();
        (headers, decoded)
    }

    #[tokio::test]
    async fn native_chat_initialization_retains_limits_and_only_withholds_account_defaults() {
        let body = json!({"default_model_slug":"gpt-6-pro","intended_default_model_slug":"gpt-6-pro",
            "type":"conversation_detail_metadata","model_limits":[],
            "blocked_features":[{"name":"image_gen","remaining":0}],
            "limits_progress":[{"feature_name":"image_gen","remaining":0}],
            "file_attachment_limits":{"max_count_per_turn":20},"future":"MOCK_KEEP"});
        let (headers, actual) = chat_init_wire(
            StatusCode::OK,
            "application/json",
            None,
            serde_json::to_vec(&body).unwrap(),
        )
        .await;
        let mut expected = body;
        expected
            .as_object_mut()
            .unwrap()
            .remove("default_model_slug");
        expected
            .as_object_mut()
            .unwrap()
            .remove("intended_default_model_slug");
        assert_eq!(serde_json::from_slice::<Value>(&actual).unwrap(), expected);
        assert!(headers.contains("x-test-gateway-chat-preference-restored: 1"));
        assert!(headers.contains("x-mock-upstream: keep"));
        assert!(!headers.contains("etag:"));
    }

    #[tokio::test]
    async fn native_chat_errors_quota_encoding_unknown_and_oversized_responses_pass_through() {
        for (status,kind,encoding,body) in [
            (StatusCode::FORBIDDEN,"text/html",None,b"MOCK_UPSTREAM_403".to_vec()),
            (StatusCode::OK,"application/json",Some("gzip"),b"MOCK_ENCODED_BYTES".to_vec()),
            (StatusCode::OK,"application/json",None,br#"{ "model_limits":[{"model_slug":"gpt-5-6-thinking","using_default_model_slug":"gpt-6-pro"}],"default_model_slug":"gpt-6-pro" }"#.to_vec()),
            (StatusCode::OK,"application/json",None,b"MOCK_FUTURE_FORMAT".to_vec()),
            (StatusCode::OK,"application/json",None,vec![b' ';MAX_CHAT_INIT_RESPONSE_BYTES+1]),
        ] {
            let (headers,actual)=chat_init_wire(status,kind,encoding,body.clone()).await;
            assert_eq!(actual,body);assert!(!headers.contains("x-test-gateway-chat-preference-restored"));
            assert!(headers.contains("etag: MOCK_ORIGINAL"));
        }
    }

    #[tokio::test]
    async fn native_chat_preference_keeps_original_initialization_request_on_wire() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let captured = read_http_request(&mut reader).await.unwrap();
            let body=br#"{"default_model_slug":"gpt-6-pro","intended_default_model_slug":"gpt-6-pro","file_attachment_limits":{"max_count_per_turn":20}}"#;
            reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
            reader.get_mut().write_all(body).await.unwrap();
            captured
        });
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let state = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url,
            api_key: "MOCK_ONLY_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        })
        .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".codex-global-state.json");
        let preferences=br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"gpt-5-6-thinking","thinkingEffort":"extended"}}}"#;
        fs::write(&path, preferences).unwrap();
        let body=br#"{ "conversation_origin":null, "requested_default_model":null,"timezone":"MOCK_ZONE","timezone_offset_min":0 }"#.to_vec();
        let target = "/chatgpt/backend-api/conversation/init?future=a%2Fb&future=a+b";
        let request = IncomingRequest {
            method: "POST".into(),
            target: target.into(),
            http_version: "HTTP/1.1".into(),
            body: body.clone(),
            headers: vec![
                ("User-Agent".into(), "MOCK_DESKTOP".into()),
                ("X-Desktop-Future".into(), "first".into()),
                ("x-desktop-future".into(), "second".into()),
                ("Authorization".into(), "Bearer MOCK_CLIENT".into()),
            ],
        };
        let (mut writer, mut output) = tokio::io::duplex(16384);
        forward_to_gateway_with_preferences_path(
            &state,
            &mut writer,
            request,
            true,
            GatewayRoute::OpenAI,
            CredentialPolicy::Replace,
            Some(&path),
        )
        .await
        .unwrap();
        drop(writer);
        let mut response = Vec::new();
        output.read_to_end(&mut response).await.unwrap();
        let captured = server.await.unwrap();
        assert_eq!(captured.body, body);
        assert_eq!(captured.target, target);
        assert_eq!(
            header_value(&captured.headers, "user-agent"),
            Some("MOCK_DESKTOP")
        );
        assert_eq!(
            captured
                .headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("x-desktop-future"))
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert_eq!(
            header_value(&captured.headers, "authorization"),
            Some("Bearer MOCK_ONLY_GATEWAY")
        );
        assert_eq!(fs::read(path).unwrap(), preferences);
        let split = response.windows(4).position(|s| s == b"\r\n\r\n").unwrap();
        assert!(
            String::from_utf8_lossy(&response[..split])
                .contains("x-test-gateway-chat-preference-restored: 1")
        );
        let mut reader = BufReader::new(&response[split + 4..]);
        assert_eq!(
            serde_json::from_slice::<Value>(&read_chunked_body(&mut reader).await.unwrap())
                .unwrap(),
            json!({"file_attachment_limits":{"max_count_per_turn":20}})
        );
    }

    /// The proxy path reads the saved Chat preference from the Codex
    /// directory of the environment it serves (its context), and the
    /// preference decides the answer.
    #[tokio::test]
    async fn native_chat_preference_is_read_from_the_proxys_environment() {
        for saved in [true, false] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                read_http_request(&mut reader).await.unwrap();
                let body = br#"{"default_model_slug":"gpt-6-pro","file_attachment_limits":{}}"#;
                reader.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).as_bytes()).await.unwrap();
                reader.get_mut().write_all(body).await.unwrap();
            });
            let codex = tempfile::tempdir().unwrap();
            if saved {
                fs::write(
                    codex.path().join(".codex-global-state.json"),
                    br#"{"electron-persisted-atom-state":{"chatgpt-last-selected-model-v1":{"slug":"gpt-5-6-thinking"}}}"#,
                )
                .unwrap();
            }
            let (ca_cert_pem, ca_key_pem) = test_ca();
            let env = EnvContext::with_test_dirs(crate::env_context::TestDirs {
                codex: Some(codex.path().to_path_buf()),
                ..Default::default()
            });
            let state = State::new(
                Config {
                    listen: "127.0.0.1:0".into(),
                    base_url,
                    api_key: "MOCK_ONLY_GATEWAY".into(),
                    claude: None,
                    codex: None,
                    ca_cert_pem,
                    ca_key_pem,
                    verbose: false,
                    chatgpt_chat_passthrough: true,
                    desktop_browser_use: true,
                    gateway_state_dir: None,
                    desktop_config_root: None,
                    upstream_proxy: None,
                },
                env,
            )
            .unwrap();
            let request = IncomingRequest {
                method: "POST".into(),
                target: "/chatgpt/backend-api/conversation/init".into(),
                http_version: "HTTP/1.1".into(),
                body: br#"{"conversation_origin":null,"requested_default_model":null}"#.to_vec(),
                headers: vec![("Authorization".into(), "Bearer MOCK_CLIENT".into())],
            };
            let reads = preference_reads();
            let (mut writer, mut output) = tokio::io::duplex(16384);
            forward_to_gateway(
                &state,
                &mut writer,
                request,
                true,
                GatewayRoute::OpenAI,
                CredentialPolicy::Replace,
            )
            .await
            .unwrap();
            drop(writer);
            let mut response = Vec::new();
            output.read_to_end(&mut response).await.unwrap();
            server.await.unwrap();
            assert!(preference_reads() > reads, "saved={saved}");
            assert_eq!(
                String::from_utf8_lossy(&response)
                    .contains("x-test-gateway-chat-preference-restored: 1"),
                saved,
                "{}",
                String::from_utf8_lossy(&response)
            );
        }
    }

    #[tokio::test]
    async fn openai_http_keeps_body_and_application_headers_and_removes_nominated_hops() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let request = read_http_request(&mut reader).await.unwrap();
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            request
        });
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let state = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url,
            api_key: "MOCK_ONLY_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        })
        .unwrap();
        let body = b"{ \"model\":\"mock_native\",\"reasoning\":{\"effort\":\"high\"},\"future\":[null,true] }".to_vec();
        let request = IncomingRequest {
            method: "POST".into(),
            target: "/v1/responses?future=a%2Fb&future=a+b".into(),
            http_version: "HTTP/1.1".into(),
            body: body.clone(),
            headers: vec![
                ("User-Agent".into(), "codex_cli_rs/0.159.2".into()),
                ("X-Codex-Future".into(), "first".into()),
                ("x-codex-future".into(), "second".into()),
                ("Connection".into(), "keep-alive, X-Mock-Hop".into()),
                ("connection".into(), "X-Other-Hop".into()),
                ("x-mock-hop".into(), "MOCK_HOP".into()),
                ("X-Other-Hop".into(), "MOCK_OTHER_HOP".into()),
                ("Authorization".into(), "Bearer MOCK_ONLY_CLIENT".into()),
                ("Cookie".into(), "MOCK_PRIVATE_COOKIE".into()),
            ],
        };
        let (mut writer, mut output) = tokio::io::duplex(16_384);
        forward_to_gateway(
            &state,
            &mut writer,
            request,
            true,
            GatewayRoute::OpenAI,
            CredentialPolicy::Replace,
        )
        .await
        .unwrap();
        drop(writer);
        let mut response = Vec::new();
        output.read_to_end(&mut response).await.unwrap();
        let captured = server.await.unwrap();
        assert_eq!(captured.body, body);
        assert_eq!(captured.target, "/v1/responses?future=a%2Fb&future=a+b");
        assert_eq!(
            header_value(&captured.headers, "authorization").unwrap(),
            "Bearer MOCK_ONLY_GATEWAY"
        );
        assert_eq!(
            captured
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("x-codex-future"))
                .map(|(_, value)| value.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        for name in ["cookie", "x-mock-hop", "x-other-hop", "connection"] {
            assert!(
                header_value(&captured.headers, name).is_none(),
                "unexpected hop or credential: {name}"
            );
        }
        assert!(
            String::from_utf8(response)
                .unwrap()
                .starts_with("HTTP/1.1 200")
        );
    }

    #[tokio::test]
    async fn native_chat_upload_wire_keeps_binary_json_headers_and_queries_without_tracing_capabilities()
     {
        for path in [
            "/backend-api/files",
            "/backend-api/files/process_upload_stream",
            "/backend-api/estuary/upload_content_bytes",
            "/api/estuary/upload_content_bytes",
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let request = read_http_request(&mut reader).await.unwrap();
                reader
                    .get_mut()
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    )
                    .await
                    .unwrap();
                request
            });
            let (ca_cert_pem, ca_key_pem) = test_ca();
            let mut state = State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url,
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: false,
                chatgpt_chat_passthrough: true,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap();
            let trace = tempfile::NamedTempFile::new().unwrap();
            state.openai_trace = Some(Arc::new(OpenAITrace {
                file: Mutex::new(trace.reopen().unwrap()),
            }));
            let target = format!("{path}?upload_url=MOCK_ONLY_CAPABILITY&future=a%2Fb&future=a+b");
            let normalized = normalize_chatgpt_chat_target(&target).unwrap();
            assert_eq!(normalized, format!("/chatgpt{target}"));
            assert!(is_forwarded_chatgpt_path(
                &request_path(&normalized).unwrap()
            ));
            let multipart = path.contains("estuary");
            let body = if multipart {
                b"--MOCK_ONLY_BOUNDARY\r\nContent-Disposition: form-data; name=\"file\"; filename=\"MOCK_ONLY.png\"\r\n\r\nPNG\0\xff\r\n--MOCK_ONLY_BOUNDARY--\r\n".to_vec()
            } else {
                b"{ \"file_id\":\"file-MOCK_ONLY\",\"future\":[true,null] }".to_vec()
            };
            let content_type = if multipart {
                "multipart/form-data; boundary=MOCK_ONLY_BOUNDARY"
            } else {
                "application/json"
            };
            let request = IncomingRequest {
                method: "POST".into(),
                target: normalized.clone(),
                http_version: "HTTP/1.1".into(),
                body: body.clone(),
                headers: vec![
                    ("Content-Type".into(), content_type.into()),
                    ("X-Upload-Future".into(), "first".into()),
                    ("x-upload-future".into(), "second".into()),
                    ("Authorization".into(), "Bearer MOCK_ONLY_CLIENT".into()),
                    ("Cookie".into(), "MOCK_ONLY_COOKIE".into()),
                ],
            };
            state.trace_openai_request("request", "to_gateway", &request);
            let (mut writer, mut output) = tokio::io::duplex(16384);
            forward_to_gateway(
                &state,
                &mut writer,
                request,
                true,
                GatewayRoute::OpenAI,
                CredentialPolicy::Replace,
            )
            .await
            .unwrap();
            drop(writer);
            let mut response = Vec::new();
            output.read_to_end(&mut response).await.unwrap();
            let captured = server.await.unwrap();
            assert_eq!(captured.method, "POST");
            assert_eq!(captured.target, normalized);
            assert_eq!(captured.body, body);
            assert_eq!(
                header_value(&captured.headers, "content-type"),
                Some(content_type)
            );
            assert_eq!(
                header_value(&captured.headers, "authorization"),
                Some("Bearer MOCK_ONLY_GATEWAY")
            );
            assert!(header_value(&captured.headers, "cookie").is_none());
            assert_eq!(
                captured
                    .headers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case("x-upload-future"))
                    .map(|(_, v)| v.as_str())
                    .collect::<Vec<_>>(),
                vec!["first", "second"]
            );
            let evidence = fs::read_to_string(trace.path()).unwrap();
            assert!(!evidence.contains("MOCK_ONLY_CAPABILITY"));
            assert!(!evidence.contains("MOCK_ONLY.png"));
            let evidence: Value = serde_json::from_str(evidence.trim()).unwrap();
            assert_eq!(evidence["bytes"], body.len());
            assert!(evidence.get("body").is_none());
            assert!(evidence.get("headers").is_none());
        }
        for path in [
            "/backend-api/files/admin",
            "/api/estuary/other",
            "/backend-api/files/upload_reservations",
        ] {
            assert!(normalize_chatgpt_chat_target(path).is_err());
        }
    }

    #[tokio::test]
    async fn ordinary_chat_model_catalog_preserves_native_query_and_response_on_wire() {
        for (target, payload) in [
            (
                "/backend-api/models?language=zh-CN&x=a%2Bb&x=c",
                br#"{ "models":[{"slug":"auto","title":"Automatic"}], "future":{"enabled":true} }"#
                    .as_slice(),
            ),
            (
                "/backend-api/ios/attestation_challenge?x=a%2Fb&x=a+b",
                br#"{ "attestation_challenge":"MOCK_ONLY_CHALLENGE", "future":null }"#.as_slice(),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", listener.local_addr().unwrap());
            let catalog = payload;
            let server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let request = read_http_request(&mut reader).await.unwrap();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    catalog.len()
                );
                reader
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
                reader.get_mut().write_all(catalog).await.unwrap();
                request
            });
            let (ca_cert_pem, ca_key_pem) = test_ca();
            let state = State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url,
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: false,
                chatgpt_chat_passthrough: true,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap();
            let request = IncomingRequest {
                method: "GET".into(),
                target: normalize_chatgpt_chat_target(target).unwrap(),
                http_version: "HTTP/1.1".into(),
                headers: vec![
                    ("Accept".into(), "application/json".into()),
                    ("X-OpenAI-Devicecheck".into(), "MOCK_ONLY_FIRST".into()),
                    ("X-OpenAI-Devicecheck".into(), "MOCK_ONLY_SECOND".into()),
                ],
                body: Vec::new(),
            };
            let (mut writer, mut output) = tokio::io::duplex(16_384);
            forward_to_gateway(
                &state,
                &mut writer,
                request,
                true,
                GatewayRoute::OpenAI,
                CredentialPolicy::Replace,
            )
            .await
            .unwrap();
            drop(writer);
            let mut response = Vec::new();
            output.read_to_end(&mut response).await.unwrap();
            let captured = server.await.unwrap();
            assert_eq!(captured.method, "GET");
            assert_eq!(captured.target, format!("/chatgpt{target}"));
            assert_eq!(
                captured
                    .headers
                    .iter()
                    .filter(|(key, _)| key.eq_ignore_ascii_case("X-OpenAI-Devicecheck"))
                    .map(|(_, value)| value.as_str())
                    .collect::<Vec<_>>(),
                vec!["MOCK_ONLY_FIRST", "MOCK_ONLY_SECOND"]
            );
            assert!(captured.body.is_empty());
            assert!(
                response
                    .windows(catalog.len())
                    .any(|bytes| bytes == catalog)
            );
        }
    }

    #[test]
    fn openai_websocket_response_keeps_application_headers_and_duplicate_values() {
        let mut headers = tungstenite::http::HeaderMap::new();
        headers.append("x-codex-future", "first".parse().unwrap());
        headers.append("x-codex-future", "second".parse().unwrap());
        headers.insert("x-codex-turn-state", "mock_state".parse().unwrap());
        headers.insert("sec-websocket-protocol", "mock_protocol".parse().unwrap());
        headers.insert("connection", "upgrade, x-mock-hop".parse().unwrap());
        for name in [
            "x-mock-hop",
            "authorization",
            "set-cookie",
            "chatgpt-account-id",
            "content-length",
            "sec-websocket-extensions",
            "sec-websocket-accept",
        ] {
            headers.insert(name, "private_value".parse().unwrap());
        }
        let wire = build_openai_websocket_response("mock_client_accept", &headers);
        let wire = String::from_utf8(wire).unwrap();
        assert!(wire.contains("x-codex-future: first\r\nx-codex-future: second\r\n"));
        assert!(wire.contains("x-codex-turn-state: mock_state\r\n"));
        assert!(wire.contains("sec-websocket-protocol: mock_protocol\r\n"));
        assert!(wire.contains("Sec-WebSocket-Accept: mock_client_accept\r\n"));
        assert!(!wire.contains("private_value"));
    }

    #[tokio::test]
    async fn restarted_proxy_preserves_leaf_pin_and_valid_tls_without_extra_key_files() {
        ensure_rustls_crypto_provider();
        let (ca_pem, key_pem) = test_ca();
        let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_pem.as_bytes()))
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der.clone()).unwrap();
        let client = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let connector = tokio_rustls::TlsConnector::from(client);
        let mut prior_pin = None;
        for _ in 0..2 {
            // A fresh server config represents a restarted service. The
            // launched Desktop pin must still match its domain's leaf key.
            let certificate =
                build_leaf_server_config(CHAT_OPENAI_HOST, &ca_pem, &key_pem).unwrap();
            if let Some(pin) = &prior_pin {
                assert_eq!(pin, &certificate.spki_sha256);
            }
            prior_pin = Some(certificate.spki_sha256);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let acceptor = TlsAcceptor::from(certificate.config);
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let mut tls = acceptor.accept(socket).await.unwrap();
                tls.write_all(b"OK").await.unwrap();
                tls.shutdown().await.unwrap();
            });
            let mut tls = connector
                .connect(
                    rustls::pki_types::ServerName::try_from(CHAT_OPENAI_HOST).unwrap(),
                    TcpStream::connect(address).await.unwrap(),
                )
                .await
                .unwrap();
            let chain = tls.get_ref().1.peer_certificates().unwrap();
            assert_eq!(chain.len(), 1, "only the pinned leaf is sent");
            let mut response = Vec::new();
            tls.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"OK");
            server.await.unwrap();
        }
    }

    #[test]
    fn builds_tls_config_with_explicit_crypto_provider() {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let cfg = Config {
            listen: "127.0.0.1:0".to_string(),
            base_url: "https://api.ktest.test".to_string(),
            api_key: "sk-test".to_string(),
            claude: Some(RouteConfig {
                base_url: "https://claude.example.test".to_string(),
                api_key: "claude-key".to_string(),
            }),
            codex: Some(RouteConfig {
                base_url: "https://codex.example.test".to_string(),
                api_key: "codex-key".to_string(),
            }),
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        };
        let state = State::for_process(cfg.clone()).unwrap();

        let config = state.tls_config_for_host(ANTHROPIC_HOST).unwrap();
        assert_eq!(config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        let first = state.tls_spki_for_host(CHATGPT_HOST).unwrap();
        let second = state.tls_spki_for_host(CHATGPT_HOST).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(first)
                .unwrap()
                .len(),
            32
        );
        let desktop_pins = state.desktop_tls_spki_list().unwrap();
        let decoded_pins = desktop_pins
            .split(',')
            .map(|pin| {
                base64::engine::general_purpose::STANDARD
                    .decode(pin)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(decoded_pins.len(), 4);
        assert!(decoded_pins.iter().all(|pin| pin.len() == 32));
        assert_eq!(
            decoded_pins
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            4
        );
        let restarted = State::for_process(cfg.clone()).unwrap();
        assert_eq!(desktop_pins, restarted.desktop_tls_spki_list().unwrap());
        for host in [
            OPENAI_HOST,
            CHATGPT_HOST,
            CHAT_OPENAI_HOST,
            CHATGPT_AUX_HOST,
        ] {
            assert_eq!(
                state.tls_spki_for_host(host).unwrap(),
                restarted.tls_spki_for_host(host).unwrap()
            );
        }
        let (rotated_cert, rotated_key) = test_ca();
        let rotated = State::for_process(Config {
            ca_cert_pem: rotated_cert,
            ca_key_pem: rotated_key,
            ..cfg
        })
        .unwrap();
        assert_ne!(desktop_pins, rotated.desktop_tls_spki_list().unwrap());
        assert_eq!(
            state.route_for_host(ANTHROPIC_HOST).base_url,
            "https://claude.example.test"
        );
        assert_eq!(
            state.route_for_host(ANTHROPIC_HOST).api_key.as_str(),
            "claude-key"
        );
        assert_eq!(
            state.route_for_host(OPENAI_HOST).base_url,
            "https://codex.example.test"
        );
        assert_eq!(
            state.route_for_host(CHATGPT_HOST).api_key.as_str(),
            "codex-key"
        );
        assert_eq!(
            state.route_for_host(CHAT_OPENAI_HOST).api_key.as_str(),
            "codex-key"
        );
        assert_eq!(
            state.route_for_host(CHATGPT_AUX_HOST).api_key.as_str(),
            "codex-key"
        );
    }

    #[test]
    fn treats_direct_tunnel_peer_closes_as_benign() {
        let reset = anyhow::anyhow!(
            "direct tunnel copy failed for www.google-analytics.com:443: Connection reset by peer (os error 104)"
        );
        assert!(is_benign_client_error(&reset));

        let broken_pipe = anyhow::anyhow!(
            "direct tunnel copy failed for example.com:443: Broken pipe (os error 32)"
        );
        assert!(is_benign_client_error(&broken_pipe));
    }

    #[test]
    fn treats_client_stream_disconnects_as_benign() {
        let err = anyhow::anyhow!(
            "response phase failed forwarding POST /v1/messages?beta=true: client disconnected while streaming upstream response after 4096 response bytes in 2 chunk(s): Broken pipe"
        );
        assert!(is_benign_client_error(&err));
    }

    #[test]
    fn detects_idle_http_connection_end() {
        let closed = anyhow::anyhow!("idle HTTP connection closed before request line");
        assert!(is_idle_http_connection_end(&closed));

        let timed_out = anyhow::anyhow!(
            "idle HTTP connection timed out before request line: deadline has elapsed"
        );
        assert!(is_idle_http_connection_end(&timed_out));
        let partial = anyhow::anyhow!("timed out reading HTTP request line: deadline has elapsed");
        assert!(!is_idle_http_connection_end(&partial));
        assert!(!is_benign_client_error(&partial));
        let headers = anyhow::anyhow!("connection closed while reading header line");
        assert!(!is_benign_client_error(&headers));
    }

    #[tokio::test]
    async fn distinguishes_empty_preconnections_from_partial_request_uploads() {
        let (mut sender, receiver) = tokio::io::duplex(256);
        let mut reader = BufReader::new(receiver);
        let idle = read_http_request_line(&mut reader, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(is_benign_client_error(&idle));
        sender.write_all(b"POST ").await.unwrap();
        let partial = read_http_request_line(&mut reader, Duration::from_millis(20))
            .await
            .unwrap_err();
        assert!(!is_benign_client_error(&partial));

        let (sender, receiver) = tokio::io::duplex(256);
        drop(sender);
        let empty_eof = read_http_request(&mut BufReader::new(receiver))
            .await
            .unwrap_err();
        assert!(is_benign_client_error(&empty_eof));
        let mut partial_headers =
            &b"POST /backend-api/f/conversation HTTP/1.1\r\nHost: chatgpt.com\r\n"[..];
        let partial_eof = read_http_request(&mut partial_headers).await.unwrap_err();
        assert!(!is_benign_client_error(&partial_eof));
    }

    #[test]
    fn treats_windows_direct_tunnel_shutdowns_as_benign_by_error_kind() {
        for kind in [
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
        ] {
            let err = anyhow::Error::from(std::io::Error::new(kind, "localized Windows close"))
                .context("direct tunnel copy failed for example.test:443");
            assert!(is_benign_client_error(&err));
        }
        let active_upload = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "localized Windows close",
        ))
        .context("failed to read request body");
        assert!(!is_benign_client_error(&active_upload));
    }

    #[test]
    fn quiets_only_peer_closed_tls_preconnections_and_keeps_certificate_errors() {
        for kind in [
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
            std::io::ErrorKind::UnexpectedEof,
        ] {
            let error = anyhow::Error::from(std::io::Error::new(kind, "localized peer close"))
                .context("client TLS handshake failed for chatgpt.com");
            assert!(is_benign_client_error(&error));
            for phase in [
                "failed to read request body",
                "failed to read header line",
                "failed to read upstream response",
                "upstream TLS handshake failed",
            ] {
                let error = anyhow::Error::from(std::io::Error::new(kind, "localized peer close"))
                    .context(phase);
                assert!(!is_benign_client_error(&error), "{phase}");
            }
        }
        let certificate = anyhow::Error::from(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            rustls::Error::AlertReceived(rustls::AlertDescription::CertificateUnknown),
        ))
        .context("client TLS handshake failed for chat.openai.com");
        assert!(!is_benign_client_error(&certificate));
    }

    #[tokio::test]
    async fn quiets_zero_byte_peer_resets_but_reports_partial_http_requests() {
        struct ClosingReader {
            remaining: &'static [u8],
            kind: std::io::ErrorKind,
        }
        impl tokio::io::AsyncRead for ClosingReader {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buffer: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                if self.remaining.is_empty() {
                    return std::task::Poll::Ready(Err(std::io::Error::new(
                        self.kind,
                        "localized peer close",
                    )));
                }
                let n = self.remaining.len().min(buffer.remaining());
                buffer.put_slice(&self.remaining[..n]);
                self.remaining = &self.remaining[n..];
                std::task::Poll::Ready(Ok(()))
            }
        }
        for kind in [
            std::io::ErrorKind::ConnectionAborted,
            std::io::ErrorKind::ConnectionReset,
        ] {
            for bytes in [
                &b""[..],
                &b"POST "[..],
                &b"POST /backend-api/f/conversation HTTP/1.1\r\nHost: chatgpt.com"[..],
                &b"POST /backend-api/f/conversation HTTP/1.1\r\nContent-Length: 2\r\n\r\nx"[..],
            ] {
                let reader = ClosingReader {
                    remaining: bytes,
                    kind,
                };
                let error = read_http_request(&mut BufReader::new(reader))
                    .await
                    .unwrap_err();
                assert_eq!(is_benign_client_error(&error), bytes.is_empty());
                assert_eq!(is_idle_http_connection_end(&error), bytes.is_empty());
            }
        }
    }

    #[test]
    fn acknowledges_only_exact_background_stats_and_metrics_posts() {
        for path in ["/ces/statsc/flush", "/otlp/v1/metrics"] {
            for content_type in ["application/json", "application/x-protobuf"] {
                let mut request = IncomingRequest {
                    method: "POST".to_string(),
                    target: path.to_string(),
                    http_version: "HTTP/1.1".to_string(),
                    headers: vec![("content-type".to_string(), content_type.to_string())],
                    body: b"TEST_ONLY_BACKGROUND_BYTES".to_vec(),
                };
                let response = chatgpt_sidecar_response(&request).unwrap();
                assert!(response.status.is_success());
                if path == "/ces/statsc/flush" {
                    // Desktop 26.1002 parses the JSON and requires success=true;
                    // an empty 204 increments its lost-metrics/retry counters.
                    assert_eq!(response.status, StatusCode::OK);
                    let body: Value = serde_json::from_slice(response.body).unwrap();
                    assert_eq!(body["success"], true);
                }
                if path == "/otlp/v1/metrics" {
                    assert_eq!(response.content_type, content_type);
                    assert_eq!(
                        response.body,
                        if content_type == "application/json" {
                            &b"{}"[..]
                        } else {
                            &b""[..]
                        }
                    );
                }
                request.method = "GET".to_string();
                assert!(chatgpt_sidecar_response(&request).is_none());
                request.method = "POST".to_string();
                request.target.push_str("/other");
                assert!(chatgpt_sidecar_response(&request).is_none());
            }
        }
    }

    #[test]
    fn keeps_direct_tunnel_setup_failures_visible() {
        let dns = anyhow::anyhow!(
            "failed to open direct tunnel to example.invalid:443 for local client 127.0.0.1:12345: failed to resolve example.invalid:443"
        );
        assert!(!is_benign_client_error(&dns));
    }

    #[test]
    fn splits_connect_authority() {
        assert_eq!(
            split_host_port("api.anthropic.com:443").unwrap(),
            ("api.anthropic.com".to_string(), 443)
        );
        assert_eq!(
            split_host_port("[::1]:443").unwrap(),
            ("::1".to_string(), 443)
        );
        assert_eq!(
            split_host_port("git.example.test:22").unwrap(),
            ("git.example.test".to_string(), 22)
        );
    }

    #[test]
    fn accepts_absolute_form_http_proxy_requests() {
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "http://connectivity-check.example.test/generate_204?source=desktop"
                .to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        let target = parse_http_proxy_target(&request).unwrap();
        assert_eq!(target.scheme(), "http");
        assert_eq!(target.host_str(), Some("connectivity-check.example.test"));
        assert_eq!(target.path(), "/generate_204");
    }

    #[test]
    fn rejects_unsafe_or_ambiguous_http_proxy_targets() {
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: "https://chatgpt.com/backend-api/wham/accounts/check".to_string(),
            http_version: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
        };
        assert!(
            parse_http_proxy_target(&request)
                .unwrap_err()
                .to_string()
                .contains("http scheme")
        );

        let relative = IncomingRequest {
            target: "/generate_204".to_string(),
            ..request.clone()
        };
        assert!(parse_http_proxy_target(&relative).is_err());

        let credentialed = IncomingRequest {
            target: "http://user:password@example.test/".to_string(),
            ..request
        };
        assert!(
            parse_http_proxy_target(&credentialed)
                .unwrap_err()
                .to_string()
                .contains("userinfo")
        );
    }

    /// Relays one absolute-form plain-HTTP proxy request to a local upstream
    /// and returns the raw request head the upstream received.
    async fn relay_plain_http_proxy_request(headers: Vec<(String, String)>) -> String {
        relay_plain_http_proxy_request_with(headers, crate::runtime::gateway()).await
    }

    pub(super) async fn relay_plain_http_proxy_request_with(
        headers: Vec<(String, String)>,
        gateway: &'static dyn GatewayExtension,
    ) -> String {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = vec![0u8; 4096];
            let read = stream.read(&mut request).await.unwrap();
            let request = String::from_utf8_lossy(&request[..read]).into_owned();
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            request
        });

        let (ca_cert_pem, ca_key_pem) = test_ca();
        let mut state = State::for_process(Config {
            listen: "127.0.0.1:0".to_string(),
            base_url: "https://gateway.example.test".to_string(),
            api_key: "test-key".to_string(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        })
        .unwrap();
        state.gateway = gateway;
        let state = Arc::new(state);
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let client = TcpStream::connect(proxy_addr);
        let server = proxy.accept();
        let (client, server) = tokio::join!(client, server);
        let mut client = client.unwrap();
        let (server, _) = server.unwrap();
        let request = IncomingRequest {
            method: "GET".to_string(),
            target: format!("http://127.0.0.1:{upstream_port}/generate_204"),
            http_version: "HTTP/1.1".to_string(),
            headers,
            body: Vec::new(),
        };
        let proxy_task = tokio::spawn(serve_http_proxy_request(
            state,
            server,
            request,
            "127.0.0.1:test",
        ));
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        proxy_task.await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 204"));
        upstream_task.await.unwrap()
    }

    #[tokio::test]
    async fn forwards_absolute_form_http_proxy_requests_unmodified_for_unmanaged_hosts() {
        let request = relay_plain_http_proxy_request(vec![
            ("Proxy-Connection".to_string(), "keep-alive".to_string()),
            ("Proxy-Authorization".to_string(), "Basic proxy".to_string()),
            ("PROXY-Custom".to_string(), "must-not-forward".to_string()),
            ("Connection".to_string(), "keep-alive, X-Other".to_string()),
            ("X-Other".to_string(), "must-not-forward".to_string()),
            ("Connection".to_string(), "x-hop".to_string()),
            ("X-Hop".to_string(), "must-not-forward".to_string()),
            (
                "Authorization".to_string(),
                "Bearer caller-own-token".to_string(),
            ),
            ("Cookie".to_string(), "session=caller-own".to_string()),
            ("X-Ktest-Client-Proof".to_string(), "forged".to_string()),
            ("X-Custom".to_string(), "kept".to_string()),
        ])
        .await;
        let lower = request.to_ascii_lowercase();
        assert!(request.starts_with("GET /generate_204 HTTP/1.1\r\n"));
        assert!(lower.contains("\r\nauthorization: bearer caller-own-token\r\n"));
        assert!(lower.contains("\r\ncookie: session=caller-own\r\n"));
        assert!(lower.contains("\r\nx-custom: kept\r\n"));
        assert!(!lower.contains("x-ktest-client-proof"));
        assert!(!lower.contains("proxy-connection"));
        assert!(!lower.contains("proxy-authorization"));
        assert!(!lower.contains("x-hop"));
        assert!(!lower.contains("proxy-custom"));
        assert!(!lower.contains("x-other"));
    }

    #[test]
    fn plain_http_to_managed_hosts_still_strips_credentials() {
        for host in [
            ANTHROPIC_HOST,
            OPENAI_HOST,
            CHATGPT_HOST,
            CHAT_OPENAI_HOST,
            CHATGPT_AUX_HOST,
        ] {
            assert!(is_managed_host(&canonical_host(host)));
        }
        for name in [
            "Authorization",
            "cookie",
            "X-Api-Key",
            "x-ktest-client-proof",
        ] {
            assert!(
                !should_forward_http_proxy_header(name, true, crate::runtime::gateway()),
                "{name}"
            );
        }
        for name in ["Authorization", "cookie", "x-api-key"] {
            assert!(
                should_forward_http_proxy_header(name, false, crate::runtime::gateway()),
                "{name}"
            );
        }
        assert!(!should_forward_http_proxy_header(
            "x-ktest-client-proof",
            false,
            crate::runtime::gateway()
        ));
        assert!(should_forward_http_proxy_header(
            "user-agent",
            true,
            crate::runtime::gateway()
        ));
        assert!(!should_forward_http_proxy_header(
            "Proxy-Anything",
            false,
            crate::runtime::gateway()
        ));
        assert!(should_forward_http_proxy_header(
            "x-proxy-note",
            false,
            crate::runtime::gateway()
        ));
        for target in [
            "http://API.Anthropic.COM./v1/messages",
            "http://chatgpt.com:80/",
            "http://Api.OpenAI.com/v1/responses",
        ] {
            let request = IncomingRequest {
                method: "GET".to_string(),
                target: target.to_string(),
                http_version: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                body: Vec::new(),
            };
            let url = parse_http_proxy_target(&request).unwrap();
            assert!(
                is_managed_host(&canonical_host(url.host_str().unwrap())),
                "{target}"
            );
        }
    }

    #[tokio::test]
    async fn anthropic_web_preflight_and_hello_are_answered_locally() {
        ensure_rustls_crypto_provider();
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let ca_der = rustls_pemfile::certs(&mut std::io::Cursor::new(ca_cert_pem.as_bytes()))
            .next()
            .unwrap()
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        ));
        let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let state = Arc::new(
            State::for_process(Config {
                listen: "127.0.0.1:0".into(),
                base_url: format!("http://{}", gateway.local_addr().unwrap()),
                api_key: "MOCK_ONLY_GATEWAY".into(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: false,
                chatgpt_chat_passthrough: false,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap(),
        );
        let cases: [(&str, &str, &str, &str); 12] = [
            (
                "GET",
                "/api/web/domain_info?domain=example.com",
                "HTTP/1.1 200 ",
                r#"{"can_fetch":true}"#,
            ),
            (
                "GET",
                "/api/hello",
                "HTTP/1.1 200 ",
                r#"{"message":"hello"}"#,
            ),
            ("HEAD", "/api/hello", "HTTP/1.1 200 ", ""),
            ("POST", "/api/web/domain_info", "HTTP/1.1 204 ", ""),
            ("GET", "/api/unknown_sidecar", "HTTP/1.1 204 ", ""),
            (
                "HEAD",
                "/api/web/domain_info?domain=example.com",
                "HTTP/1.1 204 ",
                "",
            ),
            (
                "get",
                "/api/web/domain_info?domain=example.com",
                "HTTP/1.1 204 ",
                "",
            ),
            (
                "GET",
                "/api/web/domain_info/?domain=example.com",
                "HTTP/1.1 204 ",
                "",
            ),
            (
                "GET",
                "/api/web%2Fdomain_info?domain=example.com",
                "HTTP/1.1 204 ",
                "",
            ),
            ("POST", "/api/hello", "HTTP/1.1 204 ", ""),
            ("head", "/api/hello", "HTTP/1.1 204 ", ""),
            // Only an exact `HEAD` suppresses a static body.
            (
                "head",
                "/api/claude_code/policy_limits",
                "HTTP/1.1 200 ",
                r#"{"restrictions":{}}"#,
            ),
        ];
        for (method, target, status, body) in cases {
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = proxy.local_addr().unwrap();
            let state = state.clone();
            let task = tokio::spawn(async move {
                let (stream, _) = proxy.accept().await.unwrap();
                serve_managed_tls(state, stream, ANTHROPIC_HOST).await
            });
            let tcp = TcpStream::connect(address).await.unwrap();
            let mut tls = connector
                .connect(ANTHROPIC_HOST.try_into().unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(
                format!(
                    "{method} {target} HTTP/1.1\r\nHost: {ANTHROPIC_HOST}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            tls.flush().await.unwrap();
            let mut response = Vec::new();
            let _ = timeout(Duration::from_secs(2), tls.read_to_end(&mut response))
                .await
                .unwrap();
            let response = String::from_utf8_lossy(&response).into_owned();
            assert!(
                response.starts_with(status),
                "{method} {target}: {response}"
            );
            let (head, actual_body) = response.split_once("\r\n\r\n").unwrap();
            assert_eq!(actual_body, body, "{method} {target}");
            assert!(
                format!("{head}\r\n").contains(&format!("Content-Length: {}\r\n", body.len())),
                "{head}"
            );
            assert!(!response.contains("example.com"));
            timeout(Duration::from_secs(2), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
        assert!(
            timeout(Duration::from_millis(20), gateway.accept())
                .await
                .is_err()
        );
    }

    fn telemetry_test_state() -> Arc<State> {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        Arc::new(
            State::for_process(Config {
                listen: "127.0.0.1:0".to_string(),
                base_url: "https://gateway.example.test".to_string(),
                api_key: "test-key".to_string(),
                claude: None,
                codex: None,
                ca_cert_pem,
                ca_key_pem,
                verbose: true,
                chatgpt_chat_passthrough: false,
                desktop_browser_use: true,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: None,
            })
            .unwrap(),
        )
    }

    /// Runs `handle_client` for one raw request and returns the client stream
    /// after the request bytes were written, plus the proxy task.
    async fn start_handle_client(raw: &[u8]) -> (TcpStream, tokio::task::JoinHandle<Result<()>>) {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        let (client, server) = tokio::join!(TcpStream::connect(proxy_addr), proxy.accept());
        let mut client = client.unwrap();
        let (server, remote) = server.unwrap();
        let task = tokio::spawn(handle_client(telemetry_test_state(), server, remote));
        client.write_all(raw).await.unwrap();
        (client, task)
    }

    async fn handle_client_response(raw: &[u8]) -> String {
        let (mut client, task) = start_handle_client(raw).await;
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .expect("proxy must close the refused connection")
            .unwrap();
        task.await.unwrap().unwrap();
        String::from_utf8(response).unwrap()
    }

    const TELEMETRY_403: &str =
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    #[test]
    fn telemetry_denylist_matches_only_measured_intake_hosts() {
        for host in [
            "browser-intake-us5-datadoghq.com",
            "http-intake.logs.us5.datadoghq.com",
            "o33249.ingest.us.sentry.io",
            "o33249.ingest.sentry.io",
            "o1158394.ingest.us.sentry.io",
            "a.b.ingest.sentry.io",
        ] {
            assert!(
                telemetry_deny_reason(&canonical_host(host)).is_some(),
                "{host}"
            );
        }
        assert_eq!(
            telemetry_deny_reason("http-intake.logs.us5.datadoghq.com"),
            Some("telemetry_exact_host")
        );
        assert_eq!(
            telemetry_deny_reason("o33249.ingest.us.sentry.io"),
            Some("telemetry_host_suffix")
        );
        for host in [
            // Look-alikes and label-boundary traps.
            "notsentry.io",
            "ingest.sentry.io",
            "ingest.us.sentry.io",
            "xingest.sentry.io",
            "o1-ingest.sentry.io",
            "ingest.sentry.io.evil.com",
            "o1.ingest.sentry.io.evil.com",
            "http-intake.logs.us5.datadoghq.com.evil.com",
            "xhttp-intake.logs.us5.datadoghq.com",
            "logs.us5.datadoghq.com",
            // Other Datadog/Sentry services users may call on purpose.
            "api.datadoghq.com",
            "sentry.io",
            "mcp.sentry.dev",
            // Feature gates, auth, update, source hosting and CDNs.
            "statsigapi.net",
            "api.oaistatsig.com",
            "statsigcdn.openai.com",
            "featuregates.org",
            "cdn.growthbook.io",
            "ab.chatgpt.com",
            "auth.openai.com",
            "platform.claude.com",
            "claude.ai",
            "downloads.claude.ai",
            "persistent.oaistatic.com",
            "github.com",
            "api.github.com",
            "raw.githubusercontent.com",
            "update.googleapis.com",
            ANTHROPIC_HOST,
            OPENAI_HOST,
            CHATGPT_HOST,
        ] {
            assert_eq!(telemetry_deny_reason(&canonical_host(host)), None, "{host}");
        }
    }

    #[tokio::test]
    async fn connect_to_telemetry_exact_host_is_refused_with_empty_403() {
        let response = handle_client_response(
            b"CONNECT HTTP-Intake.Logs.US5.DatadogHQ.com.:443 HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await;
        assert_eq!(response, TELEMETRY_403);
    }

    #[tokio::test]
    async fn connect_to_telemetry_suffix_host_is_refused_with_empty_403() {
        let response =
            handle_client_response(b"CONNECT o33249.Ingest.US.Sentry.io:443 HTTP/1.1\r\n\r\n")
                .await;
        assert_eq!(response, TELEMETRY_403);
    }

    #[tokio::test]
    async fn plain_http_to_telemetry_host_is_refused_before_forwarding() {
        let response = handle_client_response(
            b"POST http://O1158394.ingest.sentry.IO./api/1/envelope/ HTTP/1.1\r\nHost: o1158394.ingest.sentry.io\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert_eq!(response, TELEMETRY_403);
    }

    #[tokio::test]
    async fn plain_http_telemetry_check_uses_url_host_and_any_port() {
        // The URL authority decides; a harmless Host header cannot unblock it.
        let response = handle_client_response(
            b"GET http://HTTP-INTAKE.logs.us5.datadoghq.com.:8080/api/v2/logs HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
        .await;
        assert_eq!(response, TELEMETRY_403);
        let response = handle_client_response(
            b"CONNECT http-intake.logs.us5.datadoghq.com:80 HTTP/1.1\r\n\r\n",
        )
        .await;
        assert_eq!(response, TELEMETRY_403);
    }

    #[tokio::test]
    async fn plain_http_to_non_telemetry_host_with_telemetry_host_header_is_forwarded() {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream.accept().await.unwrap();
            let mut request = Vec::new();
            let mut chunk = [0u8; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = stream.read(&mut chunk).await.unwrap();
                assert!(read > 0, "upstream request ended before headers");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap();
            String::from_utf8_lossy(&request).into_owned()
        });
        let raw = format!(
            "GET http://127.0.0.1:{port}/generate_204 HTTP/1.1\r\nHost: o1.ingest.sentry.io\r\n\r\n"
        );
        let response = handle_client_response(raw.as_bytes()).await;
        assert!(response.starts_with("HTTP/1.1 204"), "{response}");
        let forwarded = upstream_task.await.unwrap().to_ascii_lowercase();
        assert!(forwarded.starts_with("get /generate_204 http/1.1\r\n"));
        assert!(forwarded.contains(&format!("\r\nhost: 127.0.0.1:{port}\r\n")));
        assert!(!forwarded.contains("sentry"));
    }

    #[tokio::test]
    async fn non_telemetry_connect_still_tunnels() {
        timeout(Duration::from_secs(10), async {
            let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = upstream.local_addr().unwrap().port();
            let upstream_task = tokio::spawn(async move {
                let (mut stream, _) = upstream.accept().await.unwrap();
                let mut buf = [0u8; 4];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
            });
            let connect = format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n");
            let (mut client, task) = start_handle_client(connect.as_bytes()).await;
            let established = b"HTTP/1.1 200 Connection Established\r\n\r\n";
            let mut head = vec![0u8; established.len()];
            client.read_exact(&mut head).await.unwrap();
            assert_eq!(head, established);
            client.write_all(b"ping").await.unwrap();
            let mut echoed = [0u8; 4];
            client.read_exact(&mut echoed).await.unwrap();
            assert_eq!(&echoed, b"ping");
            upstream_task.await.unwrap();
            drop(client);
            let _ = task.await.unwrap();
        })
        .await
        .expect("tunnel round trip must finish");
    }

    #[test]
    fn canonical_host_strips_case_brackets_and_trailing_dot() {
        assert_eq!(canonical_host("[API.Anthropic.Com.]"), "api.anthropic.com");
    }

    #[tokio::test]
    async fn direct_tunnel_connects_to_any_target_port() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let direct = Snapshot::direct_for_tests();
        let (connected, accepted) = tokio::join!(
            connect_passthrough_target(&direct, "127.0.0.1", port),
            listener.accept()
        );

        assert!(connected.is_ok());
        assert!(accepted.is_ok());
    }

    #[tokio::test]
    async fn direct_tunnel_cannot_bypass_anthropic_mitm_route() {
        let error = connect_passthrough_target(&Snapshot::direct_for_tests(), ANTHROPIC_HOST, 443)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("managed host must use local MITM route")
        );
    }

    #[tokio::test]
    async fn direct_tunnel_cannot_bypass_openai_mitm_route() {
        let error = connect_passthrough_target(&Snapshot::direct_for_tests(), OPENAI_HOST, 443)
            .await
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .contains("managed host must use local MITM route")
        );
    }

    #[test]
    fn rejects_non_loopback_proxy_listener() {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let error = State::for_process(Config {
            listen: "0.0.0.0:19908".to_string(),
            base_url: "https://api.ktest.test".to_string(),
            api_key: "sk-test".to_string(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: None,
        })
        .err()
        .unwrap();

        assert!(error.to_string().contains("must be loopback-only"));
    }

    #[test]
    fn honors_http_connection_close_rules() {
        assert!(!request_wants_close(&request_with_version_and_connection(
            "HTTP/1.1", None
        )));
        assert!(request_wants_close(&request_with_version_and_connection(
            "HTTP/1.1",
            Some("close")
        )));
        assert!(request_wants_close(&request_with_version_and_connection(
            "HTTP/1.0", None
        )));
        assert!(!request_wants_close(&request_with_version_and_connection(
            "HTTP/1.0",
            Some("keep-alive")
        )));
    }

    /// The value the test Gateway session signs an HTTP attempt with.
    pub(super) fn test_signature(
        method: &str,
        gateway: &str,
        target: &str,
        bearer: &str,
    ) -> String {
        crate::gateway_test::signature(
            &SignInput {
                transport: Transport::Http,
                gateway,
                method,
                target,
                bearer: Some(bearer),
            },
            bearer,
        )
    }

    /// Captures `count` forwarded requests and at least `enrolls` device
    /// enrollments (answered 429 so they stop); returns (forwarded, enrolls).
    pub(super) async fn capture_gateway_requests(
        count: usize,
        enrolls: usize,
    ) -> (
        String,
        tokio::task::JoinHandle<(Vec<IncomingRequest>, Vec<IncomingRequest>)>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut captured, mut enrollments) = (Vec::new(), Vec::new());
            while captured.len() < count || enrollments.len() < enrolls {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let request = read_http_request(&mut reader).await.unwrap();
                let response: &[u8] = if request.target.ends_with("/client/devices/enroll") {
                    enrollments.push(request);
                    b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                } else {
                    captured.push(request);
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                };
                reader.get_mut().write_all(response).await.unwrap();
            }
            (captured, enrollments)
        });
        (base_url, server)
    }

    /// Starts the test Gateway session, as the background loader would.
    pub(super) fn install_test_session(state: &State) {
        assert!(
            state
                .gateway_session
                .set(Arc::new(TestGatewaySession))
                .is_ok()
        );
    }

    /// The Gateway session starts only when the proxy starts (no disk or
    /// network work in `State::new`), once, with the run's state directory,
    /// configured routes and release version.
    #[tokio::test]
    async fn the_gateway_session_starts_with_the_run_only_when_the_proxy_starts() {
        type Start = (
            Option<std::path::PathBuf>,
            Vec<(String, String)>,
            &'static str,
        );
        static STARTS: std::sync::Mutex<Vec<Start>> = std::sync::Mutex::new(Vec::new());
        struct Recording;
        static RECORDING: Recording = Recording;
        impl GatewayExtension for Recording {
            fn start(&self, start: GatewayStart) -> Arc<dyn crate::gateway::GatewaySession> {
                STARTS.lock().unwrap().push((
                    start.state_dir,
                    start
                        .routes
                        .iter()
                        .map(|route| (route.base_url.clone(), route.api_key.to_string()))
                        .collect(),
                    start.version,
                ));
                Arc::new(TestGatewaySession)
            }
        }
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let directory = tempfile::tempdir().unwrap();
        let mut state = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:9/gateway".into(),
            api_key: "MOCK_ONLY_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            gateway_state_dir: Some(directory.path().to_path_buf()),
            desktop_config_root: Some(directory.path().to_path_buf()),
            upstream_proxy: None,
        })
        .unwrap();
        state.gateway = &RECORDING;
        assert!(state.gateway_session.get().is_none());
        assert!(STARTS.lock().unwrap().is_empty());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        let state = Arc::new(state);
        state.start_gateway_session();
        assert!(state.gateway_session.get().is_some());
        let route = (
            "http://127.0.0.1:9/gateway".to_string(),
            "MOCK_ONLY_GATEWAY".to_string(),
        );
        assert_eq!(
            *STARTS.lock().unwrap(),
            [(
                Some(directory.path().to_path_buf()),
                vec![route.clone(), route],
                crate::runtime::version()
            )]
        );
    }

    /// A proxy state for `base_url` with a started test Gateway session.
    pub(super) fn proof_test_state(base_url: &str) -> (State, tempfile::TempDir) {
        let (ca_cert_pem, ca_key_pem) = test_ca();
        let directory = tempfile::tempdir().unwrap();
        let state = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url: base_url.to_string(),
            api_key: "MOCK_ONLY_GATEWAY".into(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: true,
            desktop_browser_use: true,
            gateway_state_dir: Some(directory.path().to_path_buf()),
            desktop_config_root: Some(directory.path().to_path_buf()),
            upstream_proxy: None,
        })
        .unwrap();
        // Explicitly the test extension: another test in this process may
        // install a distribution's runtime context.
        let mut state = state;
        state.gateway = &crate::gateway_test::TEST_GATEWAY;
        install_test_session(&state);
        (state, directory)
    }

    fn proof_request(target: &str, authorization: &str) -> IncomingRequest {
        IncomingRequest {
            method: "post".into(),
            target: target.into(),
            http_version: "HTTP/1.1".into(),
            body: b"{}".to_vec(),
            headers: vec![
                ("Authorization".into(), authorization.into()),
                ("X-Ktest-Client-Proof".into(), "v1.MOCK_SPOOFED".into()),
                (
                    "x-ktest-client-proof".into(),
                    "v1.MOCK_SPOOFED_AGAIN".into(),
                ),
                ("X-Test-Gateway-Signature".into(), "MOCK_SPOOFED".into()),
            ],
        }
    }

    fn proof_headers(request: &IncomingRequest) -> Vec<&str> {
        request
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(SIGNATURE_HEADER))
            .map(|(_, value)| value.as_str())
            .collect()
    }

    #[tokio::test]
    async fn gateway_http_requests_are_signed_fresh_for_every_attempt() {
        let (base_url, server) = capture_gateway_requests(2, 0).await;
        // A path prefix in the Gateway base URL is part of the signed target.
        let gateway = format!("{base_url}/prefix");
        let (state, _directory) = proof_test_state(&gateway);
        let targets = ["/v1/responses?future=a%2Fb&x=", "/v1/responses?"];
        for target in targets {
            let (mut writer, mut output) = tokio::io::duplex(16_384);
            forward_to_gateway(
                &state,
                &mut writer,
                proof_request(target, "Bearer MOCK_ONLY_CLIENT"),
                true,
                GatewayRoute::OpenAI,
                CredentialPolicy::Replace,
            )
            .await
            .unwrap();
            drop(writer);
            output.read_to_end(&mut Vec::new()).await.unwrap();
        }
        let (captured, _) = server.await.unwrap();
        for (request, target) in captured.iter().zip(targets) {
            assert_eq!(request.target, format!("/prefix{target}"));
            // Signed once per attempt: the Gateway route, the wire target
            // and the credential actually sent; nothing inbound is relayed.
            assert_eq!(
                proof_headers(request),
                [test_signature(
                    "post",
                    &gateway,
                    &request.target,
                    "MOCK_ONLY_GATEWAY"
                )]
            );
            assert!(header_value(&request.headers, "x-ktest-client-proof").is_none());
        }
    }

    /// With provider profiles on, a route base URL with user information is
    /// refused at startup for every route, naming the route and the fix,
    /// without repeating the URL; with the feature off nothing changes.
    #[test]
    fn route_base_url_with_user_information_is_refused_with_profiles_only() {
        let route = |base_url: &str| RouteConfig {
            base_url: base_url.into(),
            api_key: "MOCK_ONLY_KEY".into(),
        };
        let init = |command: &str| format!("`{} {command} --base-url", BRAND.binary_name);
        for (name, label, command) in [
            ("default", "the default route", "init"),
            ("Claude", "the claude route", "init"),
            ("Codex", "the codex route", "init-codex"),
        ] {
            for base_url in [
                "https://user:TEST_ONLY_PASSWORD@gateway.example",
                "https://TEST_ONLY_USER@gateway.example/v1",
                "http://:TEST_ONLY_PASSWORD@127.0.0.1:9",
            ] {
                let error = validate_route_with(name, route(base_url), true)
                    .err()
                    .expect(base_url);
                let text = format!("{error:#}");
                assert!(text.contains(label), "{text}");
                assert!(text.contains("remove the user:password"), "{text}");
                assert!(text.contains("--api-key"), "{text}");
                assert!(text.contains(&init(command)), "{text}");
                assert!(!text.contains("TEST_ONLY"), "{text}");
                assert!(!text.contains("gateway.example"), "{text}");
                // Feature off: exactly as before.
                assert!(validate_route_with(name, route(base_url), false).is_ok());
            }
            assert!(validate_route_with(name, route("https://gateway.example/v1"), true).is_ok());
        }
    }

    /// An unusable route (its key is a local secret) is never enrolled; the
    /// usable route still is.
    #[tokio::test]
    async fn an_unusable_route_is_left_out_of_the_gateway_session() {
        static ROUTES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
        struct Recording;
        static RECORDING: Recording = Recording;
        impl GatewayExtension for Recording {
            fn start(&self, start: GatewayStart) -> Arc<dyn crate::gateway::GatewaySession> {
                ROUTES
                    .lock()
                    .unwrap()
                    .extend(start.routes.iter().map(|route| route.api_key.to_string()));
                Arc::new(TestGatewaySession)
            }
        }
        let route = |key: &str| {
            validate_route(
                "Codex",
                RouteConfig {
                    base_url: "http://127.0.0.1:9".into(),
                    api_key: key.into(),
                },
            )
            .unwrap()
        };
        let bad = format!("other-local-{}", "A".repeat(43));
        // (default key, Claude route key, Codex route key, enrolled keys)
        type Case<'a> = (&'a str, Option<&'a str>, Option<&'a str>, &'a [&'a str]);
        let cases: [Case; 4] = [
            // A bad Codex route: only the (default) Claude route.
            (
                "MOCK_ONLY_GATEWAY",
                None,
                Some(&bad),
                &["MOCK_ONLY_GATEWAY"],
            ),
            // A bad default route under good explicit routes: both enrolled.
            (
                &bad,
                Some("MOCK_ONLY_CLAUDE"),
                Some("MOCK_ONLY_CODEX"),
                &["MOCK_ONLY_CLAUDE", "MOCK_ONLY_CODEX"],
            ),
            // A bad default route that the Codex route falls back to.
            (&bad, Some("MOCK_ONLY_CLAUDE"), None, &["MOCK_ONLY_CLAUDE"]),
            // Every effective route bad: nothing enrolled.
            (&bad, None, None, &[]),
        ];
        for (default, claude, codex, enrolled) in cases {
            ROUTES.lock().unwrap().clear();
            let (mut state, _directory) = proof_test_state("http://127.0.0.1:9");
            state.gateway_session = std::sync::OnceLock::new();
            state.default_route = route(default);
            state.claude_route = claude.map(route);
            state.codex_route = codex.map(route);
            state.gateway = &RECORDING;
            Arc::new(state).start_gateway_session();
            assert_eq!(*ROUTES.lock().unwrap(), enrolled);
        }
    }

    /// In every distribution a route key that is any program's local secret
    /// makes only that route unusable (its enrollment and requests are
    /// refused with the reason), naming the route, the fix and whose secret
    /// it is, never the value; the start does not fail.
    #[test]
    fn a_route_key_that_is_a_local_secret_makes_only_that_route_unusable() {
        let other = format!("other-local-{}", "A".repeat(43));
        let own = crate::local_secret::issue();
        for profiles in [false, true] {
            for (key, issuer) in [(&other, "other"), (&own, BRAND.binary_name)] {
                for name in ["default", "Claude", "Codex"] {
                    let route = RouteConfig {
                        base_url: "https://gateway.example".into(),
                        api_key: format!(" {key} "),
                    };
                    let route = validate_route_with(name, route, profiles).unwrap();
                    let text = match route.unusable.as_ref().unwrap() {
                        RouteUnusable::LocalSecret(text) => text.clone(),
                        other => panic!("expected LocalSecret, got {other:?}"),
                    };
                    assert!(text.starts_with(name), "{text}");
                    assert!(
                        text.contains(&format!("a local secret of {issuer}")),
                        "{text}"
                    );
                    assert!(!text.contains(key.as_str()), "{text}");
                    let bin = BRAND.binary_name;
                    let (init, codex) = (format!("`{bin} init`"), format!("`{bin} init-codex`"));
                    // The default route serves both entries: both commands.
                    assert_eq!(text.contains(&init), name != "Codex", "{text}");
                    assert_eq!(text.contains(&codex), name != "Claude", "{text}");
                    let body = String::from_utf8(route.refusal_body().unwrap()).unwrap();
                    assert!(body.contains("route_key_is_local_secret"), "{body}");
                    assert!(!body.contains(key.as_str()), "{body}");
                }
            }
            for key in [
                "ktest-local-abc".to_string(),
                format!("other-local-proxy-placeholder-{}", "A".repeat(25)),
            ] {
                let route = RouteConfig {
                    base_url: "https://gateway.example".into(),
                    api_key: key,
                };
                let route = validate_route_with("Claude", route, profiles).unwrap();
                assert!(route.unusable.is_none() && route.refusal_body().is_none());
            }
        }
    }

    #[tokio::test]
    async fn desktop_placeholder_uses_anthropic_route_and_signs_replaced_key() {
        let (base_url, server) = capture_gateway_requests(1, 0).await;
        let (mut state, directory) = proof_test_state(&base_url);
        state.claude_route = Some(
            validate_route(
                "Claude",
                RouteConfig {
                    base_url: base_url.clone(),
                    api_key: "MOCK_ONLY_CLAUDE_KEY".into(),
                },
            )
            .unwrap(),
        );
        state.codex_route = Some(
            validate_route(
                "Codex",
                RouteConfig {
                    base_url: "http://127.0.0.1:1".into(),
                    api_key: "MOCK_ONLY_OPENAI_KEY".into(),
                },
            )
            .unwrap(),
        );
        let identity = crate::claude_desktop::Identity::prepare(directory.path()).unwrap();
        let mut request = proof_request(
            "/v1/messages?beta=true",
            &format!("Bearer {}", identity.access_token),
        );
        request.headers.extend([
            ("Cookie".into(), "sessionKey=LOCAL_ONLY".into()),
            ("x-api-key".into(), "LOCAL_ONLY".into()),
        ]);
        let original = request.body.clone();
        let policy = claude_desktop::credential_policy(&state, &request).unwrap();
        let (mut writer, mut output) = tokio::io::duplex(16_384);
        forward_to_gateway(
            &state,
            &mut writer,
            request,
            true,
            GatewayRoute::Anthropic,
            policy,
        )
        .await
        .unwrap();
        drop(writer);
        output.read_to_end(&mut Vec::new()).await.unwrap();
        let (captured, _) = server.await.unwrap();
        let request = &captured[0];
        assert_eq!(request.body, original);
        assert_eq!(
            header_value(&request.headers, "authorization"),
            Some("Bearer MOCK_ONLY_CLAUDE_KEY")
        );
        assert!(header_value(&request.headers, "cookie").is_none());
        assert!(header_value(&request.headers, "x-api-key").is_none());
        assert_eq!(
            proof_headers(request),
            [test_signature(
                "post",
                &base_url,
                &request.target,
                "MOCK_ONLY_CLAUDE_KEY"
            )]
        );
    }

    #[tokio::test]
    async fn claude_unknown_control_and_foreign_org_are_local_errors() {
        let (state, directory) = proof_test_state("http://127.0.0.1:1");
        crate::claude_desktop::Identity::prepare(directory.path()).unwrap();
        for (path, expected) in [
            ("/api/unknown", "501"),
            ("/api/organizations/foreign", "501"),
            ("/%61pi/private", "400"),
            ("/api/desktop/linux/x64/deb/latest", "204"),
        ] {
            let mut request = proof_request(path, "Bearer unused");
            request.method = "GET".into();
            let (mut writer, mut output) = tokio::io::duplex(16_384);
            assert!(
                claude_desktop::handle(&state, &mut writer, &request, "claude.ai", true)
                    .await
                    .unwrap()
            );
            drop(writer);
            let mut response = Vec::new();
            output.read_to_end(&mut response).await.unwrap();
            assert!(
                String::from_utf8(response)
                    .unwrap()
                    .starts_with(&format!("HTTP/1.1 {expected}"))
            );
        }
    }

    #[tokio::test]
    async fn claude_client_bearer_is_the_signed_api_key() {
        let (base_url, server) = capture_gateway_requests(1, 0).await;
        let (state, _directory) = proof_test_state(&base_url);
        let (mut writer, mut output) = tokio::io::duplex(16_384);
        forward_to_gateway(
            &state,
            &mut writer,
            proof_request("/v1/messages?beta=true", "Bearer MOCK_ONLY_CLAUDE_KEY"),
            true,
            GatewayRoute::Anthropic,
            CredentialPolicy::Preserve,
        )
        .await
        .unwrap();
        drop(writer);
        output.read_to_end(&mut Vec::new()).await.unwrap();
        let (captured, _) = server.await.unwrap();
        assert_eq!(
            header_value(&captured[0].headers, "authorization"),
            Some("Bearer MOCK_ONLY_CLAUDE_KEY")
        );
        assert_eq!(
            proof_headers(&captured[0]),
            [test_signature(
                "post",
                &base_url,
                "/v1/messages?beta=true",
                "MOCK_ONLY_CLAUDE_KEY"
            )]
        );
    }

    #[test]
    fn client_proof_is_never_relayed_on_any_outbound_path() {
        for name in ["X-Ktest-Client-Proof", "x-ktest-client-proof"] {
            assert!(!should_forward_request_header(
                name,
                crate::runtime::gateway()
            ));
            assert!(!should_forward_request_header_to_gateway(
                name,
                true,
                crate::runtime::gateway()
            ));
            assert!(!should_forward_request_header_to_gateway(
                name,
                false,
                crate::runtime::gateway()
            ));
            assert!(!should_forward_http_proxy_header(
                name,
                true,
                crate::runtime::gateway()
            ));
            assert!(!should_forward_http_proxy_header(
                name,
                false,
                crate::runtime::gateway()
            ));
        }
        assert_eq!(bearer_token("Bearer abc"), Some("abc"));
        assert_eq!(bearer_token("bearer  abc "), Some("abc"));
        assert_eq!(bearer_token("Basic abc"), None);
        assert_eq!(bearer_token("Bearer"), None);
    }
}
