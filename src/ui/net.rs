//! "测试连接" and "拉取模型列表" for a saved provider: its address,
//! credential, auth and egress all come from one store snapshot, never
//! from the request. The client is the inference one (provider egress
//! through `for_url_with`, the self-loop check, the TLS roots without the
//! local CA), with no redirects. One budget covers the whole action:
//! 10 s and 1 MiB. Results name a stage and a status, never an upstream
//! body.

use crate::provider_store::{AuthStyle, Secret};
use crate::upstream_proxy::{EgressChoice, HttpClients};
use serde_json::Value;
use std::collections::HashSet;
use std::time::{Duration, Instant};
use url::Url;

pub(crate) const BUDGET_TIME: Duration = Duration::from_secs(10);
pub(crate) const BUDGET_BYTES: usize = 1024 * 1024;
pub(crate) const MAX_PAGES: usize = 5;
pub(crate) const MAX_IDS: usize = 1000;
pub(crate) const MAX_ID_LEN: usize = 200;
const ANTHROPIC_VERSION: &str = "2023-06-01";
/// The fixed body of the count_tokens fallback.
const COUNT_TOKENS_BODY: &str =
    r#"{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"ping"}]}"#;

/// The provider as saved (one snapshot).
pub(crate) struct Target {
    pub(crate) base_url: String,
    pub(crate) auth: AuthStyle,
    pub(crate) credential: Secret,
    pub(crate) egress: EgressChoice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Dns,
    Connect,
    Tls,
    Proxy,
    Http,
    Parse,
    Budget,
}

impl Stage {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Connect => "connect",
            Self::Tls => "tls",
            Self::Proxy => "proxy",
            Self::Http => "http",
            Self::Parse => "parse",
            Self::Budget => "budget",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Failure {
    pub(crate) stage: Stage,
    pub(crate) status: Option<u16>,
}

fn fail(stage: Stage, status: Option<u16>) -> Failure {
    Failure { stage, status }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Models {
    pub(crate) ids: Vec<String>,
    /// A limit stopped the listing (pages, IDs, a repeated cursor, an ID
    /// that was too long and left out).
    pub(crate) truncated: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Tested {
    /// `GET /v1/models` answered 2xx.
    Models { count: usize, millis: u64 },
    /// models answered 404/405; count_tokens answered 2xx.
    CountTokens { millis: u64 },
}

/// The URL of `path_and_query` under the base, checked as inference
/// checks it (same origin, inside the base path, an allowed path).
fn url_for(base: &str, method: &str, path_and_query: &str) -> Result<Url, Failure> {
    crate::local_proxy::provider_upstream_url(base, method, path_and_query)
        .map_err(|_| fail(Stage::Parse, None))
}

struct Budget {
    deadline: Instant,
    bytes: usize,
}

impl Budget {
    fn until(deadline: Instant) -> Self {
        Self { deadline, bytes: 0 }
    }

    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// A transport error by stage (the chain is inspected here only, never
/// shown).
fn classify(error: reqwest::Error, via_proxy: bool) -> Failure {
    if error.is_timeout() {
        return fail(Stage::Budget, None);
    }
    // Without the URL: its host name must not steer the keywords below.
    let error = error.without_url();
    let mut chain = String::new();
    let mut source: Option<&dyn std::error::Error> = Some(&error);
    let mut tls = false;
    while let Some(current) = source {
        if current.downcast_ref::<rustls::Error>().is_some() {
            tls = true;
        }
        chain.push_str(&current.to_string().to_ascii_lowercase());
        chain.push('\n');
        source = current.source();
    }
    if tls || chain.contains("certificate") || chain.contains("tls") || chain.contains("handshake")
    {
        return fail(Stage::Tls, None);
    }
    if via_proxy || chain.contains("proxy") {
        return fail(Stage::Proxy, None);
    }
    if chain.contains("dns") || chain.contains("lookup") || chain.contains("resolve") {
        return fail(Stage::Dns, None);
    }
    if error.is_connect() || error.is_request() {
        return fail(Stage::Connect, None);
    }
    fail(Stage::Http, None)
}

async fn send(
    clients: &HttpClients,
    target: &Target,
    method: reqwest::Method,
    url: Url,
    body: Option<&'static str>,
    budget: &mut Budget,
) -> Result<(u16, Vec<u8>), Failure> {
    // A loopback target goes direct even with an egress proxy (as for
    // inference): only a proxy actually used makes a failure `proxy`.
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host == "localhost" || host.ends_with(".localhost")
        }
        None => false,
    };
    let via_proxy = matches!(target.egress, EgressChoice::Proxy(_)) && !loopback;
    let remaining = budget.remaining();
    let client = tokio::time::timeout(
        remaining,
        clients.for_url_with(url.as_str(), &target.egress),
    )
    .await
    .map_err(|_| fail(Stage::Budget, None))?
    .map_err(|_| fail(Stage::Proxy, None))?;
    let mut builder = client
        .request(method, url)
        .header("anthropic-version", ANTHROPIC_VERSION)
        .header("accept-encoding", "identity");
    let (name, mut value) = match target.auth {
        AuthStyle::XApiKey => (
            "x-api-key",
            reqwest::header::HeaderValue::from_str(target.credential.expose())
                .map_err(|_| fail(Stage::Parse, None))?,
        ),
        AuthStyle::Bearer | AuthStyle::SetupToken => (
            "authorization",
            reqwest::header::HeaderValue::from_str(&format!(
                "Bearer {}",
                target.credential.expose()
            ))
            .map_err(|_| fail(Stage::Parse, None))?,
        ),
    };
    value.set_sensitive(true);
    builder = builder.header(name, value);
    if target.auth == AuthStyle::SetupToken {
        builder = builder.header("anthropic-beta", crate::provider_profiles::OAUTH_BETA);
    }
    if let Some(body) = body {
        builder = builder
            .header("content-type", "application/json")
            .body(body);
    }
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(fail(Stage::Budget, None));
    }
    let mut response = tokio::time::timeout(remaining, builder.timeout(remaining).send())
        .await
        .map_err(|_| fail(Stage::Budget, None))?
        .map_err(|error| classify(error, via_proxy))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    loop {
        let remaining = budget.remaining();
        if remaining.is_zero() {
            return Err(fail(Stage::Budget, Some(status)));
        }
        match tokio::time::timeout(remaining, response.chunk()).await {
            Err(_) => return Err(fail(Stage::Budget, Some(status))),
            Ok(Err(error)) if error.is_timeout() => {
                return Err(fail(Stage::Budget, Some(status)));
            }
            Ok(Err(_)) => return Err(fail(Stage::Http, Some(status))),
            Ok(Ok(None)) => break,
            Ok(Ok(Some(chunk))) => {
                budget.bytes += chunk.len();
                if budget.bytes > BUDGET_BYTES {
                    return Err(fail(Stage::Budget, Some(status)));
                }
                body.extend_from_slice(&chunk);
            }
        }
    }
    Ok((status, body))
}

fn models_path(after: Option<&str>) -> String {
    match after {
        None => "/v1/models".to_string(),
        Some(after) => format!(
            "/v1/models?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("after_id", after)
                .finish()
        ),
    }
}

/// An ID shown on the page: non-empty, at most 200 characters, no
/// control characters, and never containing the credential (an upstream
/// that echoes it gets it dropped).
fn usable_id(id: &str, credential: &str) -> bool {
    !id.is_empty()
        && id.chars().count() <= MAX_ID_LEN
        && !id.chars().any(char::is_control)
        && (credential.is_empty() || !id.contains(credential))
}

/// One page: usable IDs, whether any was left out, `has_more`, and a
/// usable `last_id`.
fn parse_page(
    body: &[u8],
    credential: &str,
) -> Result<(Vec<String>, bool, bool, Option<String>), Failure> {
    let value: Value = serde_json::from_slice(body).map_err(|_| fail(Stage::Parse, None))?;
    let data = value
        .get("data")
        .or_else(|| value.get("models"))
        .and_then(Value::as_array)
        .ok_or_else(|| fail(Stage::Parse, None))?;
    let mut ids = Vec::new();
    let mut dropped = false;
    for model in data {
        let id = model
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| fail(Stage::Parse, None))?;
        if !usable_id(id, credential) {
            dropped = true;
            continue;
        }
        ids.push(id.to_string());
    }
    let has_more = value.get("has_more").and_then(Value::as_bool) == Some(true);
    let last = value
        .get("last_id")
        .and_then(Value::as_str)
        .filter(|last| usable_id(last, credential))
        .map(str::to_string);
    Ok((ids, dropped, has_more, last))
}

/// `GET <base>/v1/models`, following `has_more`/`last_id` with next pages
/// built here (`after_id`) on the same checked URL; any URL the upstream
/// supplies is ignored.
pub(crate) async fn models(
    clients: &HttpClients,
    deadline: Instant,
    target: &Target,
) -> Result<Models, Failure> {
    let mut budget = Budget::until(deadline);
    let mut ids: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    let mut cursors = HashSet::new();
    let mut truncated = false;
    let mut after: Option<String> = None;
    for page in 0..MAX_PAGES {
        let url = url_for(&target.base_url, "GET", &models_path(after.as_deref()))?;
        let (status, body) = send(
            clients,
            target,
            reqwest::Method::GET,
            url,
            None,
            &mut budget,
        )
        .await?;
        if !(200..300).contains(&status) {
            return Err(fail(Stage::Http, Some(status)));
        }
        let (page_ids, dropped, has_more, last) = parse_page(&body, target.credential.expose())
            .map_err(|failure| fail(failure.stage, Some(status)))?;
        truncated |= dropped;
        for id in page_ids {
            if ids.len() >= MAX_IDS {
                truncated = true;
                break;
            }
            if seen.insert(id.clone()) {
                ids.push(id);
            }
        }
        if !has_more || ids.len() >= MAX_IDS {
            truncated |= has_more;
            break;
        }
        let Some(last) = last else {
            truncated = true;
            break;
        };
        // A cursor seen before stops.
        if !cursors.insert(last.clone()) {
            truncated = true;
            break;
        }
        if page + 1 == MAX_PAGES {
            truncated = true;
            break;
        }
        after = Some(last);
    }
    Ok(Models { ids, truncated })
}

/// models page 1; only a 404/405 falls back to count_tokens (a fixed tiny
/// body). 401/403, TLS and egress failures are reported, nothing more is
/// sent.
pub(crate) async fn test(
    clients: &HttpClients,
    deadline: Instant,
    target: &Target,
) -> Result<Tested, Failure> {
    let started = Instant::now();
    let mut budget = Budget::until(deadline);
    let url = url_for(&target.base_url, "GET", "/v1/models")?;
    let (status, body) = send(
        clients,
        target,
        reqwest::Method::GET,
        url,
        None,
        &mut budget,
    )
    .await?;
    let millis = || started.elapsed().as_millis() as u64;
    match status {
        200..=299 => {
            // A 2xx that is not a model list is not "connected".
            let (ids, _, _, _) = parse_page(&body, target.credential.expose())
                .map_err(|failure| fail(failure.stage, Some(status)))?;
            Ok(Tested::Models {
                count: ids.len().min(MAX_IDS),
                millis: millis(),
            })
        }
        404 | 405 => {
            let url = url_for(&target.base_url, "POST", "/v1/messages/count_tokens")?;
            let (status, body) = send(
                clients,
                target,
                reqwest::Method::POST,
                url,
                Some(COUNT_TOKENS_BODY),
                &mut budget,
            )
            .await?;
            if !(200..300).contains(&status) {
                return Err(fail(Stage::Http, Some(status)));
            }
            let counted = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|value| value.get("input_tokens").and_then(Value::as_u64))
                .is_some();
            if !counted {
                return Err(fail(Stage::Parse, Some(status)));
            }
            Ok(Tested::CountTokens { millis: millis() })
        }
        status => Err(fail(Stage::Http, Some(status))),
    }
}

/// Non-billable health reachability target for Codex / Antigravity providers.
/// Never sends credentials or model requests.
pub(crate) struct HealthTarget {
    pub(crate) base_url: String,
    pub(crate) egress: EgressChoice,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum HealthTested {
    /// `GET <base_url>/health` answered 2xx.
    Ok { status: u16, millis: u64 },
    /// `GET <base_url>/health` answered 401/403/404 (`Health::Lenient`):
    /// host is reachable over HTTP/TLS, but `/health` is unverified.
    Lenient { status: u16, millis: u64 },
}

fn health_url_for(base: &str) -> Result<Url, Failure> {
    let base_url = Url::parse(base).map_err(|_| fail(Stage::Parse, None))?;
    if !matches!(base_url.scheme(), "http" | "https")
        || !base_url.username().is_empty()
        || base_url.password().is_some()
        || base_url.query().is_some()
        || base_url.fragment().is_some()
    {
        return Err(fail(Stage::Parse, None));
    }
    let joined = format!("{}/health", base.trim().trim_end_matches('/'));
    let parsed = Url::parse(&joined).map_err(|_| fail(Stage::Parse, None))?;
    if parsed.origin() != base_url.origin() {
        return Err(fail(Stage::Parse, None));
    }
    Ok(parsed)
}

/// Non-billable HTTP/TLS reachability check (`GET <base_url>/health`,
/// `Health::Lenient`: 2xx or 401/403/404 treated as reachable; redirects
/// are never followed; no credentials and no model requests are ever sent).
pub(crate) async fn test_health(
    clients: &HttpClients,
    deadline: Instant,
    target: &HealthTarget,
) -> Result<HealthTested, Failure> {
    let started = Instant::now();
    let budget = Budget::until(deadline);
    let url = health_url_for(&target.base_url)?;
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host == "localhost" || host.ends_with(".localhost")
        }
        None => false,
    };
    let via_proxy = matches!(target.egress, EgressChoice::Proxy(_)) && !loopback;
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(fail(Stage::Budget, None));
    }
    let client = tokio::time::timeout(
        remaining,
        clients.for_url_with(url.as_str(), &target.egress),
    )
    .await
    .map_err(|_| fail(Stage::Budget, None))?
    .map_err(|_| fail(Stage::Proxy, None))?;
    let remaining = budget.remaining();
    if remaining.is_zero() {
        return Err(fail(Stage::Budget, None));
    }
    let response = tokio::time::timeout(
        remaining,
        client
            .request(reqwest::Method::GET, url)
            .header("accept-encoding", "identity")
            .timeout(remaining)
            .send(),
    )
    .await
    .map_err(|_| fail(Stage::Budget, None))?
    .map_err(|error| classify(error, via_proxy))?;
    let status = response.status().as_u16();
    let millis = started.elapsed().as_millis() as u64;
    match status {
        200..=299 => Ok(HealthTested::Ok { status, millis }),
        401 | 403 | 404 => Ok(HealthTested::Lenient { status, millis }),
        other => Err(fail(Stage::Http, Some(other))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream_proxy::UpstreamProxy;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;
    /// Status, body, extra headers and a delay before answering.
    type Scripted = (u16, String, Vec<(&'static str, String)>, Duration);

    /// A mock that answers each request with the next scripted response.
    fn mock(responses: Vec<Scripted>) -> (String, Seen) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            let mut responses = responses.into_iter();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let mut lines = text.split("\r\n");
                let target = lines
                    .next()
                    .unwrap_or_default()
                    .split(' ')
                    .nth(1)
                    .unwrap_or_default()
                    .to_string();
                let headers: Vec<(String, String)> = lines
                    .filter_map(|line| line.split_once(':'))
                    .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                    .collect();
                let length: usize = headers
                    .iter()
                    .find(|(k, _)| k == "content-length")
                    .map(|(_, v)| v.parse().unwrap())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                let _ = stream.read_exact(&mut body);
                log.lock().unwrap().push((target, headers));
                let Some((status, body, extra, delay)) = responses.next() else {
                    return;
                };
                std::thread::sleep(delay);
                let mut reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body.len()
                );
                for (name, value) in extra {
                    reply.push_str(&format!("{name}: {value}\r\n"));
                }
                reply.push_str("\r\n");
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.write_all(body.as_bytes());
            }
        });
        (url, seen)
    }

    fn clients() -> HttpClients {
        HttpClients::new(
            Arc::new(UpstreamProxy::new(Some("direct"), None, Vec::new())),
            || reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()),
        )
    }

    fn target(base: &str, auth: AuthStyle) -> Target {
        Target {
            base_url: base.to_string(),
            auth,
            credential: Secret::new("SENTINEL_STORED_KEY_0001"),
            egress: EgressChoice::Direct,
        }
    }

    fn deadline() -> Instant {
        Instant::now() + BUDGET_TIME
    }

    fn ok(body: &str) -> Scripted {
        (200, body.to_string(), Vec::new(), Duration::ZERO)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn a_redirect_is_an_error_and_is_not_followed() {
        let (url, seen) = mock(vec![(
            302,
            String::new(),
            vec![("Location", "http://127.0.0.1:9/elsewhere".to_string())],
            Duration::ZERO,
        )]);
        let result = runtime().block_on(models(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result, Err(fail(Stage::Http, Some(302))));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn pages_follow_last_id_and_ignore_upstream_urls() {
        let (url, seen) = mock(vec![
            ok(
                r#"{"data":[{"id":"m1"},{"id":"m2"}],"has_more":true,"last_id":"m2","next_page":"http://127.0.0.1:9/steal"}"#,
            ),
            ok(r#"{"data":[{"id":"m3"}],"has_more":false,"last_id":"m3"}"#),
        ]);
        let base = format!("{url}/prefix");
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&base, AuthStyle::XApiKey),
            ))
            .unwrap();
        assert_eq!(result.ids, ["m1", "m2", "m3"]);
        assert!(!result.truncated);
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0, "/prefix/v1/models");
        assert_eq!(seen[1].0, "/prefix/v1/models?after_id=m2");
        let headers = &seen[0].1;
        assert!(
            headers
                .iter()
                .any(|(k, v)| k == "x-api-key" && v == "SENTINEL_STORED_KEY_0001")
        );
        assert!(!headers.iter().any(|(k, _)| k == "authorization"));
    }

    #[test]
    fn page_id_and_cursor_limits_hold() {
        // A repeated cursor stops.
        let page = r#"{"data":[{"id":"m1"}],"has_more":true,"last_id":"same"}"#;
        let (url, seen) = mock(vec![
            ok(page),
            ok(page),
            ok(page),
            ok(page),
            ok(page),
            ok(page),
        ]);
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ))
            .unwrap();
        assert!(result.truncated);
        assert_eq!(seen.lock().unwrap().len(), 2);
        // At most five pages.
        let pages: Vec<_> = (0..8)
            .map(|n| {
                ok(&format!(
                    r#"{{"data":[{{"id":"m{n}"}}],"has_more":true,"last_id":"m{n}"}}"#
                ))
            })
            .collect();
        let (url, seen) = mock(pages);
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ))
            .unwrap();
        assert_eq!(result.ids.len(), MAX_PAGES);
        assert!(result.truncated);
        assert_eq!(seen.lock().unwrap().len(), MAX_PAGES);
        // At most 1000 IDs, none longer than 200 characters.
        let many: Vec<String> = (0..1200).map(|n| format!(r#"{{"id":"m{n}"}}"#)).collect();
        let long = "x".repeat(201);
        let body = format!(
            r#"{{"data":[{{"id":"{long}"}},{}],"has_more":false}}"#,
            many.join(",")
        );
        let (url, _) = mock(vec![ok(&body)]);
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ))
            .unwrap();
        assert_eq!(result.ids.len(), MAX_IDS);
        assert!(result.truncated);
        assert!(result.ids.iter().all(|id| id.len() <= MAX_ID_LEN));
    }

    #[test]
    fn the_byte_and_time_budget_covers_the_whole_action() {
        let big = format!(r#"{{"data":[],"pad":"{}"}}"#, "x".repeat(BUDGET_BYTES + 10));
        let (url, _) = mock(vec![ok(&big)]);
        let result = runtime().block_on(models(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result, Err(fail(Stage::Budget, Some(200))));
        let (url, _) = mock(vec![(
            200,
            "{}".into(),
            Vec::new(),
            BUDGET_TIME + Duration::from_secs(2),
        )]);
        let started = Instant::now();
        let result = runtime().block_on(models(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result.unwrap_err().stage, Stage::Budget);
        assert!(started.elapsed() < BUDGET_TIME + Duration::from_secs(2));
    }

    #[test]
    fn test_falls_back_to_count_tokens_only_on_404_or_405() {
        for status in [404, 405] {
            let (url, seen) = mock(vec![
                (status, String::new(), Vec::new(), Duration::ZERO),
                ok(r#"{"input_tokens":1}"#),
            ]);
            let result = runtime()
                .block_on(test(
                    &clients(),
                    deadline(),
                    &target(&url, AuthStyle::Bearer),
                ))
                .unwrap();
            assert!(matches!(result, Tested::CountTokens { .. }));
            let seen = seen.lock().unwrap();
            assert_eq!(seen[1].0, "/v1/messages/count_tokens");
        }
        for status in [401, 403, 500] {
            let (url, seen) = mock(vec![
                (
                    status,
                    "upstream secret body".into(),
                    Vec::new(),
                    Duration::ZERO,
                ),
                ok("{}"),
            ]);
            let result = runtime().block_on(test(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ));
            assert_eq!(result, Err(fail(Stage::Http, Some(status))));
            assert_eq!(seen.lock().unwrap().len(), 1, "{status}");
        }
    }

    /// The official setup-token probe: exactly Authorization: Bearer,
    /// anthropic-version and the OAuth beta; no x-api-key, no cookie.
    #[test]
    fn the_official_probe_sends_the_exact_header_set() {
        let (url, seen) = mock(vec![ok(r#"{"data":[{"id":"claude-x"}]}"#)]);
        let result = runtime()
            .block_on(test(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::SetupToken),
            ))
            .unwrap();
        assert!(matches!(result, Tested::Models { count: 1, .. }));
        let seen = seen.lock().unwrap();
        let headers = &seen[0].1;
        let get = |name: &str| {
            headers
                .iter()
                .filter(|(k, _)| k == name)
                .map(|(_, v)| v.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(get("authorization"), ["Bearer SENTINEL_STORED_KEY_0001"]);
        assert_eq!(get("anthropic-version"), ["2023-06-01"]);
        assert_eq!(get("anthropic-beta"), ["oauth-2025-04-20"]);
        assert!(get("x-api-key").is_empty());
        assert!(get("cookie").is_empty());
        let names: Vec<&str> = headers.iter().map(|(k, _)| k.as_str()).collect();
        for name in &names {
            assert!(
                [
                    "authorization",
                    "anthropic-version",
                    "anthropic-beta",
                    "accept-encoding",
                    "accept",
                    "host"
                ]
                .contains(name),
                "unexpected header {name}"
            );
        }
    }

    #[test]
    fn echoed_credentials_and_malformed_successes_are_not_shown_as_success() {
        let echo = r#"{"data":[{"id":"SENTINEL_STORED_KEY_0001"},{"id":"m-SENTINEL_STORED_KEY_0001"},{"id":"ok"}],"has_more":false}"#;
        let (url, _) = mock(vec![ok(echo)]);
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ))
            .unwrap();
        assert_eq!(result.ids, ["ok"]);
        assert!(result.truncated);
        let (url, _) = mock(vec![ok("<html>not a model list</html>")]);
        let result = runtime().block_on(test(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result, Err(fail(Stage::Parse, Some(200))));
        let (url, _) = mock(vec![
            (404, String::new(), Vec::new(), Duration::ZERO),
            ok("{}"),
        ]);
        let result = runtime().block_on(test(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result, Err(fail(Stage::Parse, Some(200))));
        // A cursor that is not a usable ID ends the listing.
        let long = "x".repeat(MAX_ID_LEN + 1);
        let page = format!(r#"{{"data":[{{"id":"m1"}}],"has_more":true,"last_id":"{long}"}}"#);
        let (url, seen) = mock(vec![ok(&page), ok(&page)]);
        let result = runtime()
            .block_on(models(
                &clients(),
                deadline(),
                &target(&url, AuthStyle::Bearer),
            ))
            .unwrap();
        assert!(result.truncated);
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_connection_failure_is_reported_by_stage() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let result = runtime().block_on(test(
            &clients(),
            deadline(),
            &target(&url, AuthStyle::Bearer),
        ));
        assert_eq!(result.unwrap_err().stage, Stage::Connect);
    }

    #[test]
    fn health_probe_is_lenient_credential_free_and_never_follows_redirects() {
        // 200 OK -> Ok, with no authorization or x-api-key header sent.
        let (url, seen) = mock(vec![ok(r#"{"status":"ok"}"#)]);
        let base = format!("{url}/tenant");
        let got = runtime()
            .block_on(test_health(
                &clients(),
                deadline(),
                &HealthTarget {
                    base_url: base,
                    egress: EgressChoice::Direct,
                },
            ))
            .unwrap();
        assert!(matches!(got, HealthTested::Ok { status: 200, .. }));
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].0, "/tenant/health");
        assert!(
            !seen[0]
                .1
                .iter()
                .any(|(k, _)| k == "authorization" || k == "x-api-key")
        );

        // 401/403/404 -> Lenient reachable.
        for status in [401, 403, 404] {
            let (url, _) = mock(vec![(status, String::new(), Vec::new(), Duration::ZERO)]);
            let got = runtime()
                .block_on(test_health(
                    &clients(),
                    deadline(),
                    &HealthTarget {
                        base_url: url,
                        egress: EgressChoice::Direct,
                    },
                ))
                .unwrap();
            assert!(
                matches!(got, HealthTested::Lenient { status: s, .. } if s == status),
                "status {status}: {got:?}"
            );
        }

        // 302 redirect is NOT followed and returns Stage::Http.
        let (url, seen) = mock(vec![(
            302,
            String::new(),
            vec![("Location", "http://127.0.0.1:9/elsewhere".to_string())],
            Duration::ZERO,
        )]);
        let err = runtime()
            .block_on(test_health(
                &clients(),
                deadline(),
                &HealthTarget {
                    base_url: url,
                    egress: EgressChoice::Direct,
                },
            ))
            .unwrap_err();
        assert_eq!(err, fail(Stage::Http, Some(302)));
        assert_eq!(seen.lock().unwrap().len(), 1);

        // 500 -> Stage::Http.
        let (url, _) = mock(vec![(500, "err".into(), Vec::new(), Duration::ZERO)]);
        let err = runtime()
            .block_on(test_health(
                &clients(),
                deadline(),
                &HealthTarget {
                    base_url: url,
                    egress: EgressChoice::Direct,
                },
            ))
            .unwrap_err();
        assert_eq!(err, fail(Stage::Http, Some(500)));
    }
}
