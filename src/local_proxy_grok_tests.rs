use super::*;
use crate::grok_gateway::{self as gw_store, GrokMode};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct RecordedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

/// Starts a minimal mock gateway HTTP/1.1 server that records every
/// request and responds cleanly (SSE for `/grok/v1/responses`, 426 when
/// `x-grok-model-override: trigger-426`, JSON otherwise).
async fn start_mock_gateway() -> (
    SocketAddr,
    Arc<Mutex<Vec<RecordedRequest>>>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let hits = Arc::new(AtomicUsize::new(0));
    let recorded_clone = Arc::clone(&recorded);
    let hits_clone = Arc::clone(&hits);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let recorded = Arc::clone(&recorded_clone);
            let hits = Arc::clone(&hits_clone);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let Ok(head) = read_head(&mut reader, Duration::from_secs(5)).await else {
                    return;
                };
                let Ok(framing) = parse_framing(&head.headers, 4 * 1024 * 1024) else {
                    return;
                };
                let Ok(body) = read_body(
                    &mut reader,
                    &framing,
                    4 * 1024 * 1024,
                    Duration::from_secs(5),
                )
                .await
                else {
                    return;
                };
                hits.fetch_add(1, Ordering::SeqCst);
                let trigger_426 =
                    header_values(&head.headers, "x-grok-model-override").contains(&"trigger-426");
                let target = head.target.clone();
                recorded.lock().unwrap().push(RecordedRequest {
                    method: head.method,
                    target: head.target,
                    headers: head.headers,
                    body,
                });
                let stream = reader.get_mut();
                if trigger_426 {
                    let body = br#"{"error":"client_upgrade_required","min_version":"1.9.0"}"#;
                    let resp = format!(
                        "HTTP/1.1 426 Upgrade Required\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.write_all(body).await;
                    let _ = stream.flush().await;
                    return;
                }
                if target == "/grok/v1/responses" {
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let chunk1 =
                        b"event: response.output_text.delta\ndata: {\"delta\":\"hello \"}\n\n";
                    let chunk2 =
                        b"event: response.output_text.delta\ndata: {\"delta\":\"grok\"}\n\n";
                    let _ = stream
                        .write_all(format!("{:x}\r\n", chunk1.len()).as_bytes())
                        .await;
                    let _ = stream.write_all(chunk1).await;
                    let _ = stream.write_all(b"\r\n").await;
                    let _ = stream.flush().await;
                    let _ = stream
                        .write_all(format!("{:x}\r\n", chunk2.len()).as_bytes())
                        .await;
                    let _ = stream.write_all(chunk2).await;
                    let _ = stream.write_all(b"\r\n0\r\n\r\n").await;
                    let _ = stream.flush().await;
                    return;
                }
                let payload = serde_json::to_vec(&json!({
                    "ok": true,
                    "path": target,
                }))
                .unwrap();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.flush().await;
            });
        }
    });
    (addr, recorded, hits, handle)
}

async fn start_grok_proxy_harness(
    gateway_url: &str,
    api_key: &str,
) -> (
    tempfile::TempDir,
    SocketAddr,
    String,
    String,
    gw_store::GrokGatewayActivation,
    tokio::task::JoinHandle<()>,
) {
    let dir = tempfile::tempdir().unwrap();
    let (ca_cert_pem, ca_key_pem) = crate::generate_installation_ca().unwrap();
    let activation = gw_store::commit_gateway_mode(dir.path(), gateway_url, api_key).unwrap();
    let resolved = gw_store::resolve_activation(dir.path());
    let cfg = Config {
        listen: "127.0.0.1:40999".to_string(),
        base_url: String::new(),
        api_key: String::new(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: true,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".to_string()),
    };
    let state = Arc::new(
        State::build_with_agy_and_grok(
            cfg,
            EnvContext::process(),
            None,
            &[],
            None,
            Some((dir.path().to_path_buf(), resolved)),
        )
        .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = serve_connection(state, stream).await;
            });
        }
    });
    (dir, addr, ca_cert_pem, ca_key_pem, activation, handle)
}

async fn connect_raw(proxy_addr: SocketAddr, connect_target: &str) -> (u16, String) {
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let req = format!("CONNECT {connect_target} HTTP/1.1\r\nHost: {connect_target}\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

async fn tls_request(
    proxy_addr: SocketAddr,
    ca_cert_pem: &str,
    host: &str,
    raw_http_request: &str,
) -> (u16, String, Vec<u8>) {
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let connect = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n");
    stream.write_all(connect.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert_eq!(n, 1, "unexpected EOF on CONNECT");
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_cert_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    tls.write_all(raw_http_request.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();

    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP response header delimiter");
    let head_str = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let raw_body = &raw[split + 4..];
    let body = if head_str
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(raw_body)
    } else {
        raw_body.to_vec()
    };
    (status, head_str, body)
}

fn decode_chunked_body(mut raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(crlf) = raw.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&raw[..crlf]).unwrap().trim();
        let size = usize::from_str_radix(size_str, 16).unwrap();
        raw = &raw[crlf + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&raw[..size]);
        raw = &raw[size + 2..];
    }
    out
}

#[test]
fn routing_table_enforces_intercept_deny_and_tunnel() {
    assert_eq!(
        grok_route("auth.x.ai", 443),
        GrokRoute::Intercept(GrokIntercept::Auth)
    );
    assert_eq!(
        grok_route("cli-chat-proxy.grok.com", 443),
        GrokRoute::Intercept(GrokIntercept::ChatProxy)
    );
    assert_eq!(
        grok_route("api.x.ai", 443),
        GrokRoute::Intercept(GrokIntercept::XaiApi)
    );
    assert_eq!(grok_route("auth.x.ai", 80), GrokRoute::Deny);
    assert_eq!(grok_route("cli-chat-proxy.grok.com", 8443), GrokRoute::Deny);
    assert_eq!(grok_route("api.x.ai", 80), GrokRoute::Deny);

    // Telemetry and cloud side-channel hosts refused at CONNECT.
    for denied in [
        "api.mixpanel.com",
        "api-js.mixpanel.com",
        "decide.mixpanel.com",
        "sentry.io",
        "o450.ingest.sentry.io",
        "o450.ingest.us.sentry.io",
        "o450.ingest.de.sentry.io",
        "code.grok.com",
        "grok.com",
        "api2.cursor.sh",
        "api2direct.cursor.sh",
        "api3.cursor.sh",
        "localhost",
        "127.0.0.1",
        "::1",
    ] {
        assert_eq!(grok_route(denied, 443), GrokRoute::Deny, "host={denied}");
    }

    // Unrelated external hosts use blind tunnel.
    assert_eq!(grok_route("github.com", 443), GrokRoute::Tunnel);
    assert_eq!(grok_route("docs.rs", 443), GrokRoute::Tunnel);
}

#[tokio::test]
async fn e2e_grok_auth_broker_readiness_forwarding_drops_and_blocks() {
    LOG_CAPTURE.lock().unwrap().clear();
    let (gw_addr, recorded, hits, gw_handle) = start_mock_gateway().await;
    let gw_url = format!("http://{gw_addr}");
    let gw_key = "sk-test-grok-secret-key-99999";
    let (_dir, proxy_addr, ca_cert, ca_key, act, proxy_handle) =
        start_grok_proxy_harness(&gw_url, gw_key).await;

    // 1. Readiness probe works over TLS to auth.x.ai:443 and advertises unified_xai_api.
    let readiness = tokio::task::spawn_blocking({
        let ca_cert = ca_cert.clone();
        let ca_key = ca_key.clone();
        move || gw_store::probe_readiness(proxy_addr, &ca_cert, &ca_key)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(readiness.mode, GrokMode::Gateway);
    assert!(readiness.unified_xai_api);

    // Older readiness JSON without `unified_xai_api` defaults to false so unified
    // launchers detect and restart/reject incompatible legacy listeners.
    let legacy_json = br#"{"version":1,"mode":"gateway","generation":1}"#;
    let legacy: gw_store::GrokReadiness = serde_json::from_slice(legacy_json).unwrap();
    assert!(!legacy.unified_xai_api);
    assert_eq!(readiness.generation, act.generation);
    assert_eq!(
        readiness.config_digest.as_deref(),
        Some(act.config_digest.as_str())
    );

    // 2. OIDC discovery on auth.x.ai:443.
    let (status, _, body) = tls_request(
        proxy_addr,
        &ca_cert,
        AUTH_HOST,
        "GET /.well-known/openid-configuration HTTP/1.1\r\nHost: auth.x.ai\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 200);
    let disc: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(disc["issuer"], "https://auth.x.ai");
    assert_eq!(disc["token_endpoint"], "https://auth.x.ai/oauth2/token");
    assert_eq!(
        disc["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );

    // 3. OAuth2 token refresh with valid placeholder refresh token.
    let form = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        act.placeholder_refresh.expose(),
        gw_store::XAI_OAUTH2_CLIENT_ID
    );
    let req = format!(
        "POST /oauth2/token HTTP/1.1\r\nHost: auth.x.ai\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert, AUTH_HOST, &req).await;
    assert_eq!(status, 200);
    let tok: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(tok["access_token"], act.placeholder_access.expose());
    assert_eq!(tok["refresh_token"], act.placeholder_refresh.expose());
    assert_eq!(tok["token_type"], "Bearer");
    assert_eq!(tok["expires_in"], 21600);
    assert!(tok["scope"].as_str().unwrap().contains("grok-cli:access"));

    // 4. OAuth2 token refresh with wrong refresh token -> 400 invalid_grant.
    let bad_form = "grant_type=refresh_token&refresh_token=wrong-token-value";
    let bad_req = format!(
        "POST /oauth2/token HTTP/1.1\r\nHost: auth.x.ai\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{bad_form}",
        bad_form.len()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert, AUTH_HOST, &bad_req).await;
    assert_eq!(status, 400);
    let err_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_json["error"], "invalid_grant");

    // 5. OAuth2 userinfo with valid vs wrong bearer.
    let (status, _, body) = tls_request(
        proxy_addr,
        &ca_cert,
        AUTH_HOST,
        &format!(
            "GET /oauth2/userinfo HTTP/1.1\r\nHost: auth.x.ai\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            act.placeholder_access.expose()
        ),
    )
    .await;
    assert_eq!(status, 200);
    let ui: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ui["sub"], "grok-local-proxy");
    assert_eq!(ui["name"], "Grok User");
    assert!(ui.get("email").is_none());

    let (status, _, _) = tls_request(
        proxy_addr,
        &ca_cert,
        AUTH_HOST,
        "GET /oauth2/userinfo HTTP/1.1\r\nHost: auth.x.ai\r\nAuthorization: Bearer real-user-token\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status, 401);

    // 6. Synthetic GET /v1/user?include=subscription unlocks SuperGrok locally (0 upstream hits).
    let (status, _, body) = tls_request(
        proxy_addr,
        &ca_cert,
        CHAT_PROXY_HOST,
        &format!(
            "GET /v1/user?include=subscription HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            act.placeholder_access.expose()
        ),
    )
    .await;
    assert_eq!(status, 200);
    let user: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(user["userId"], "grok-local-proxy");
    assert_eq!(user["subscriptionTier"], "GrokPro");
    assert_eq!(user["hasGrokCodeAccess"], true);
    assert_eq!(user["codingDataRetentionOptOut"], true);
    assert!(user["userBlockedReason"].is_null());
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 7. Local drops: /v1/traces, /v1/feedback, /v1/deployment/config -> 200 {} (0 upstream hits).
    for (method, path, payload) in [
        ("POST", "/v1/traces", r#"{"spans":[]}"#),
        ("POST", "/v1/feedback", r#"{"rating":5}"#),
        ("GET", "/v1/deployment/config", ""),
    ] {
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            act.placeholder_access.expose(),
            payload.len()
        );
        let (status, _, body) = tls_request(proxy_addr, &ca_cert, CHAT_PROXY_HOST, &req).await;
        assert_eq!(status, 200, "path={path}");
        assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), json!({}));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 8. Wrong placeholder token on /v1/responses -> 401 (0 upstream hits).
    let req_body = r#"{"model":"grok-4","input":"hi"}"#;
    let bad_bearer_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer foreign-real-token\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        req_body.len()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert, CHAT_PROXY_HOST, &bad_bearer_req).await;
    assert_eq!(status, 401);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 9. Valid POST /v1/responses SSE streaming forwarded to /grok/v1/responses with
    //    gateway Bearer key, allowlisted x-grok-* headers preserved, sensitive headers stripped.
    let sse_req = format!(
        "POST /v1/responses HTTP/1.1\r\n\
         Host: {CHAT_PROXY_HOST}\r\n\
         Authorization: Bearer {}\r\n\
         Content-Type: application/json\r\n\
         Accept: text/event-stream\r\n\
         User-Agent: grok-cli/1.2.3\r\n\
         x-grok-client-version: 1.2.3\r\n\
         x-grok-client-identifier: grok-build\r\n\
         x-grok-conv-id: conv-1\r\n\
         x-grok-session-id: sess-1\r\n\
         x-grok-req-id: req-1\r\n\
         Cookie: secret_cookie=1\r\n\
         x-userid: real-user-123\r\n\
         x-email: real@example.com\r\n\
         x-grok-user-id: real-grok-uid\r\n\
         x-grok-deployment-id: real-deploy\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{req_body}",
        act.placeholder_access.expose(),
        req_body.len()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert, CHAT_PROXY_HOST, &sse_req).await;
    assert_eq!(status, 200);
    let sse_text = String::from_utf8_lossy(&body);
    assert!(sse_text.contains("hello "), "{sse_text}");
    assert!(sse_text.contains("grok"), "{sse_text}");

    {
        let recs = recorded.lock().unwrap();
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!(r.method, "POST");
        assert_eq!(r.target, "/grok/v1/responses");
        assert_eq!(r.body, req_body.as_bytes());
        assert_eq!(
            header_values(&r.headers, "authorization"),
            vec![format!("Bearer {gw_key}").as_str()]
        );
        assert_eq!(
            header_values(&r.headers, "x-grok-client-version"),
            vec!["1.2.3"]
        );
        assert_eq!(
            header_values(&r.headers, "x-grok-client-identifier"),
            vec!["grok-build"]
        );
        assert_eq!(header_values(&r.headers, "x-grok-conv-id"), vec!["conv-1"]);
        assert_eq!(
            header_values(&r.headers, "x-grok-session-id"),
            vec!["sess-1"]
        );
        assert_eq!(header_values(&r.headers, "x-grok-req-id"), vec!["req-1"]);
        // Stripped sensitive headers must never reach gateway.
        assert!(header_values(&r.headers, "cookie").is_empty());
        assert!(header_values(&r.headers, "x-userid").is_empty());
        assert!(header_values(&r.headers, "x-email").is_empty());
        assert!(header_values(&r.headers, "x-grok-user-id").is_empty());
        assert!(header_values(&r.headers, "x-grok-deployment-id").is_empty());
    }

    // 10. Forwarded GET endpoints: /v1/settings, /v1/models, /v1/models-v2, /v1/storage/limits.
    for path in [
        "/v1/settings",
        "/v1/models",
        "/v1/models-v2",
        "/v1/storage/limits",
    ] {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            act.placeholder_access.expose()
        );
        let (status, _, body) = tls_request(proxy_addr, &ca_cert, CHAT_PROXY_HOST, &req).await;
        assert_eq!(status, 200, "path={path}");
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["path"], format!("/grok{path}"));
    }

    // 11. 426 Upgrade Required passed through verbatim from mock gateway.
    let upgrade_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nx-grok-model-override: trigger-426\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{req_body}",
        act.placeholder_access.expose(),
        req_body.len()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert, CHAT_PROXY_HOST, &upgrade_req).await;
    assert_eq!(status, 426);
    let err_426: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(err_426["error"], "client_upgrade_required");

    // 12. Unmapped path on cli-chat-proxy.grok.com -> 404 fail closed.
    let before_hits = hits.load(Ordering::SeqCst);
    let (status, _, _) = tls_request(
        proxy_addr,
        &ca_cert,
        CHAT_PROXY_HOST,
        &format!(
            "GET /v1/secret-admin HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            act.placeholder_access.expose()
        ),
    )
    .await;
    assert_eq!(status, 404);
    assert_eq!(hits.load(Ordering::SeqCst), before_hits);

    // 13. Mixpanel / Sentry / code.grok.com CONNECT refused with 403.
    for blocked in [
        "api.mixpanel.com:443",
        "o123.ingest.us.sentry.io:443",
        "code.grok.com:443",
    ] {
        let (status, _) = connect_raw(proxy_addr, blocked).await;
        assert_eq!(status, 403, "blocked={blocked}");
    }

    // 14. Zero secrets leaked in proxy logs.
    let logs = LOG_CAPTURE.lock().unwrap().join("\n");
    assert!(!logs.contains(gw_key), "API key leaked in logs: {logs}");
    assert!(
        !logs.contains(act.placeholder_access.expose()),
        "access placeholder leaked in logs: {logs}"
    );
    assert!(
        !logs.contains(act.placeholder_refresh.expose()),
        "refresh placeholder leaked in logs: {logs}"
    );

    proxy_handle.abort();
    gw_handle.abort();
}

/// Real loopback TLS hot-switch between two mock gateways WITHOUT restarting
/// the proxy and WITHOUT rotating `placeholder_refresh` or
/// `placeholder_access` (zero re-login!).
#[tokio::test]
async fn grok_gateway_hot_switch_updates_upstream_key_egress_and_readiness_without_restart() {
    let (gw1_addr, gw1_rec, gw1_hits, gw1_handle) = start_mock_gateway().await;
    let (gw2_addr, gw2_rec, gw2_hits, gw2_handle) = start_mock_gateway().await;
    let gw1_url = format!("http://{gw1_addr}");
    let gw2_url = format!("http://{gw2_addr}");
    let key1 = "sk-grok-hot-key-11111";
    let key2 = "sk-grok-hot-key-22222";

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (ca_cert_pem, ca_key_pem) = crate::generate_installation_ca().unwrap();

    // Commit generation 1 pointing at gw1.
    let act1 = gw_store::commit_gateway_mode(root, &gw1_url, key1).unwrap();
    let resolved = gw_store::resolve_activation(root);
    let (startup_creds, startup_digest) = match &resolved {
        gw_store::ResolvedGrokActivation::Gateway {
            creds,
            config_digest,
            ..
        } => (creds.clone(), config_digest.clone()),
        other => panic!("unexpected activation: {other:?}"),
    };

    // Build GrokRuntime with GrokRouteRuntime attached directly (mirrors Cli::Multi).
    let grok_rt = Arc::new(crate::grok_providers::GrokRouteRuntime::for_gateway(
        root.to_path_buf(),
        Some("127.0.0.1:40998".parse().unwrap()),
        startup_creds.clone(),
        startup_digest.clone(),
    ));
    let runtime = Arc::new(GrokRuntime::with_runtime(
        startup_creds,
        startup_digest,
        Arc::clone(&grok_rt),
    ));

    let cfg = Config {
        listen: "127.0.0.1:40998".to_string(),
        base_url: String::new(),
        api_key: String::new(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: true,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".to_string()),
    };
    let mut state = State::build_with_agy_grok_and_system(
        cfg,
        EnvContext::process(),
        None,
        &[],
        None,
        Some((root.to_path_buf(), resolved)),
        false,
    )
    .unwrap();
    state.grok = Some(Arc::clone(&runtime));
    let state = Arc::new(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let desired1 = gw_store::GrokDesiredEndpoint {
        mode: GrokMode::Gateway,
        generation: act1.generation,
        config_digest: Some(act1.config_digest.clone()),
    };
    let owner_id = match gw_store::publish_endpoint_owned(
        root,
        proxy_addr,
        "127.0.0.1:40998",
        &desired1,
        None,
    ) {
        gw_store::PublishOutcome::Published { owner_id } => owner_id,
        other => panic!("publish failed: {other:?}"),
    };
    grok_rt.set_run_id("run-hot-grok".to_string());
    grok_rt.set_endpoint_owner(owner_id.clone(), None);
    grok_rt.bound(&proxy_addr.to_string());

    let proxy_handle = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = serve_connection(state, stream).await;
                });
            }
        }
    });

    // 1. Traffic goes to gw1 with key1.
    let req_models = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        act1.placeholder_access.expose()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert_pem, CHAT_PROXY_HOST, &req_models).await;
    assert_eq!(status, 200);
    assert_eq!(gw1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(gw2_hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        header_values(&gw1_rec.lock().unwrap()[0].headers, "authorization"),
        vec![format!("Bearer {key1}").as_str()]
    );

    // 2. Add gw2 and project in place (preserving placeholder_refresh & placeholder_access!).
    let cmd_lock = gw_store::lock_command(root).unwrap();
    let gw_lock = gw_store::lock_gateway(root).unwrap();
    let p_lock = crate::simple_provider_store::lock(&crate::grok_providers::SPEC, root).unwrap();
    let mut store = match crate::simple_provider_store::load(
        &crate::grok_providers::SPEC,
        root,
        None,
        crate::private_file::Repair::Fix,
    ) {
        crate::simple_provider_store::SimpleLoadResult::Ok(s, _) => s,
        other => panic!("expected migrated store, got {other:?}"),
    };
    let id2 = store
        .add(
            &crate::grok_providers::SPEC,
            crate::simple_provider_store::SimpleProviderInput {
                name: Some("GW2".to_string()),
                base_url: gw2_url.clone(),
                api_key: crate::provider_store::Secret::new(key2),
                egress: crate::provider_store::EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let bytes = store
        .to_checked_bytes(&crate::grok_providers::SPEC)
        .unwrap();
    let ((), projected) = gw_store::commit_provider_with_gateway_projection(
        root,
        &cmd_lock,
        gw_lock,
        p_lock,
        Some(&gw2_url),
        Some(key2),
        || {
            crate::private_file::write(&crate::grok_providers::SPEC.store_path(root), &bytes)?;
            Ok(((), crate::agy_credentials::Persist::Written))
        },
        || Ok(()),
        || crate::simple_provider_store::lock(&crate::grok_providers::SPEC, root),
    )
    .unwrap();
    drop(cmd_lock);
    let projected = projected.expect("projection must advance generation");
    assert_eq!(projected.generation, 2);

    // 3. Hot-reload without restarting proxy!
    grok_rt.poll_once();

    // Live TLS readiness AND grok-endpoint.json both reflect generation 2!
    let expected_listener = gw_store::GrokListenerConfig::gateway(
        projected.generation,
        projected.config_digest.clone(),
    );
    let verified_addr = tokio::task::spawn_blocking({
        let root = root.to_path_buf();
        let ca_cert = ca_cert_pem.clone();
        let ca_key = ca_key_pem.clone();
        let expected = expected_listener.clone();
        move || gw_store::verify_readiness(&root, &ca_cert, &ca_key, &expected)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(verified_addr, proxy_addr);

    let receipt = crate::simple_provider_store::read_receipt(&crate::grok_providers::SPEC, root)
        .unwrap()
        .unwrap();
    assert_eq!(receipt.status, "active");
    assert_eq!(receipt.applied_active.as_deref(), Some(id2.as_str()));

    // 4. Subsequent request with the EXACT SAME placeholder_access goes to gw2 with key2!
    let (status, _, _) = tls_request(proxy_addr, &ca_cert_pem, CHAT_PROXY_HOST, &req_models).await;
    assert_eq!(status, 200);
    assert_eq!(gw1_hits.load(Ordering::SeqCst), 1);
    assert_eq!(gw2_hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        header_values(&gw2_rec.lock().unwrap()[0].headers, "authorization"),
        vec![format!("Bearer {key2}").as_str()]
    );

    // 5. OAuth2 token refresh with the EXACT SAME placeholder_refresh still succeeds (zero re-login!).
    let form = format!(
        "grant_type=refresh_token&refresh_token={}&client_id={}",
        act1.placeholder_refresh.expose(),
        gw_store::XAI_OAUTH2_CLIENT_ID
    );
    let tok_req = format!(
        "POST /oauth2/token HTTP/1.1\r\nHost: {AUTH_HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
        form.len()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert_pem, AUTH_HOST, &tok_req).await;
    assert_eq!(status, 200);
    let tok: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(tok["access_token"], act1.placeholder_access.expose());
    assert_eq!(tok["refresh_token"], act1.placeholder_refresh.expose());

    grok_rt.retire();
    proxy_handle.abort();
    gw1_handle.abort();
    gw2_handle.abort();
}

/// When `GrokRouteRuntime` holds `GrokResolvedRoute::Broken`, the readiness
/// endpoint MUST fail with HTTP 503 instead of falling back to startup
/// generation/digest so `ensure_grok_ready` never reports ready while traffic
/// returns 502.
#[tokio::test]
async fn broken_grok_provider_runtime_fails_readiness_with_503() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (ca_cert_pem, ca_key_pem) = crate::generate_installation_ca().unwrap();

    let act = gw_store::commit_gateway_mode(root, "http://127.0.0.1:9", "sk-grok-init").unwrap();
    // Write a corrupt grok-providers.json before bound() so runtime enters Broken!
    crate::private_file::write(
        &crate::grok_providers::SPEC.store_path(root),
        b"{not-valid-json",
    )
    .unwrap();

    let resolved = gw_store::resolve_activation(root);
    let (startup_creds, startup_digest) = match &resolved {
        gw_store::ResolvedGrokActivation::Gateway {
            creds,
            config_digest,
            ..
        } => (creds.clone(), config_digest.clone()),
        other => panic!("unexpected activation: {other:?}"),
    };
    let grok_rt = Arc::new(crate::grok_providers::GrokRouteRuntime::for_gateway(
        root.to_path_buf(),
        Some("127.0.0.1:40997".parse().unwrap()),
        startup_creds.clone(),
        startup_digest.clone(),
    ));
    let runtime = Arc::new(GrokRuntime::with_runtime(
        startup_creds,
        startup_digest,
        Arc::clone(&grok_rt),
    ));

    let cfg = Config {
        listen: "127.0.0.1:40997".to_string(),
        base_url: String::new(),
        api_key: String::new(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: true,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".to_string()),
    };
    let mut state = State::build_with_agy_grok_and_system(
        cfg,
        EnvContext::process(),
        None,
        &[],
        None,
        Some((root.to_path_buf(), resolved)),
        false,
    )
    .unwrap();
    state.grok = Some(Arc::clone(&runtime));
    let state = Arc::new(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    grok_rt.bound(&proxy_addr.to_string());
    assert!(matches!(
        grok_rt.snapshot(),
        crate::grok_providers::GrokResolvedRoute::Broken(_)
    ));
    assert!(runtime.readiness().is_none());

    let proxy_handle = tokio::spawn({
        let state = Arc::clone(&state);
        async move {
            while let Ok((stream, _)) = listener.accept().await {
                let state = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = serve_connection(state, stream).await;
                });
            }
        }
    });

    // Direct readiness HTTP request returns 503 with grok_provider_store_broken.
    let path = gw_store::grok_readiness_path();
    let token = crate::local_proxy::local_path_token(&path, &ca_key_pem);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {AUTH_HOST}\r\n{}: {token}\r\nConnection: close\r\n\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert_pem, AUTH_HOST, &req).await;
    assert_eq!(status, 503);
    assert!(
        String::from_utf8_lossy(&body).contains("grok_provider_store_broken"),
        "{}",
        String::from_utf8_lossy(&body)
    );

    // probe_readiness refuses 503 as well.
    let probe_err = tokio::task::spawn_blocking({
        let ca_cert = ca_cert_pem.clone();
        let ca_key = ca_key_pem.clone();
        move || gw_store::probe_readiness(proxy_addr, &ca_cert, &ca_key)
    })
    .await
    .unwrap()
    .unwrap_err();
    assert!(probe_err.to_string().contains("503"), "{probe_err:#}");

    // Forwarding traffic also fails closed with 502.
    let models_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {CHAT_PROXY_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        act.placeholder_access.expose()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert_pem, CHAT_PROXY_HOST, &models_req).await;
    assert_eq!(status, 502);

    grok_rt.retire();
    proxy_handle.abort();
}

#[tokio::test]
async fn e2e_grok_unified_xai_api_synthetic_key_forwarding_and_secret_isolation() {
    LOG_CAPTURE.lock().unwrap().clear();
    let (gw_addr, recorded, hits, gw_handle) = start_mock_gateway().await;
    let gw_url = format!("http://{gw_addr}");
    let gw_key = "sk-test-grok-unified-secret-77777";
    let (_dir, proxy_addr, ca_cert, _ca_key, act, proxy_handle) =
        start_grok_proxy_harness(&gw_url, gw_key).await;

    let unified_key = gw_store::unified_api_key_for_placeholder(act.placeholder_access.expose());

    // 1. Classic placeholder_access (without xai- prefix) is rejected on api.x.ai.
    let bad_req = format!(
        "GET /v1/api-key HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        act.placeholder_access.expose()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert, XAI_API_HOST, &bad_req).await;
    assert_eq!(status, 401);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. GET /v1/api-key with valid unified key returns synthetic 200 JSON (0 upstream hits).
    let api_key_req = format!(
        "GET /v1/api-key HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        unified_key.as_str()
    );
    let (status, _, body) = tls_request(proxy_addr, &ca_cert, XAI_API_HOST, &api_key_req).await;
    assert_eq!(status, 200);
    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["api_key_blocked"], false);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 3. GET /v1/models and POST /v1/responses forward to /grok/v1/... with gateway key and 2.0.31 headers.
    let models_req = format!(
        "GET /v1/models HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nUser-Agent: grok-shell/2.0.31\r\nx-grok-client-version: 2.0.31\r\nConnection: close\r\n\r\n",
        unified_key.as_str()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert, XAI_API_HOST, &models_req).await;
    assert_eq!(status, 200);

    let body_json =
        r#"{"model":"grok-4.6","input":[{"role":"user","content":"hi"}],"stream":true}"#;
    let resp_req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nUser-Agent: grok-shell/2.0.31\r\nx-grok-client-version: 2.0.31\r\nx-grok-conv-id: conv-unified-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
        unified_key.as_str(),
        body_json.len()
    );
    let (status, _, raw_sse) = tls_request(proxy_addr, &ca_cert, XAI_API_HOST, &resp_req).await;
    assert_eq!(status, 200);
    let sse_text = String::from_utf8_lossy(&raw_sse).into_owned();
    assert!(
        sse_text.contains("hello ") && sse_text.contains("grok"),
        "{sse_text}"
    );

    // 4. Unsupported path on api.x.ai fails closed with 404 (0 extra upstream hits).
    let hits_before_404 = hits.load(Ordering::SeqCst);
    let blocked_req = format!(
        "POST /v1/images/generations HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}",
        unified_key.as_str()
    );
    let (status, _, _) = tls_request(proxy_addr, &ca_cert, XAI_API_HOST, &blocked_req).await;
    assert_eq!(status, 404);
    assert_eq!(hits.load(Ordering::SeqCst), hits_before_404);

    // 5. Verify forwarded headers and zero secret leakage in logs.
    let reqs = recorded.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[0].target, "/grok/v1/models");
    assert_eq!(reqs[1].target, "/grok/v1/responses");
    assert_eq!(
        header_values(&reqs[1].headers, "authorization"),
        vec![format!("Bearer {gw_key}")]
    );
    assert_eq!(
        header_values(&reqs[1].headers, "x-grok-client-version"),
        vec!["2.0.31"]
    );
    assert_eq!(
        header_values(&reqs[1].headers, "x-grok-conv-id"),
        vec!["conv-unified-1"]
    );
    for line in LOG_CAPTURE.lock().unwrap().iter() {
        assert!(!line.contains(gw_key), "gateway key leaked in log: {line}");
        assert!(
            !line.contains(unified_key.as_str()),
            "unified placeholder leaked in log: {line}"
        );
    }

    proxy_handle.abort();
    gw_handle.abort();
}

#[test]
fn connect_host_matches_accepts_default_port_and_rejects_mismatches() {
    assert!(connect_host_matches("api.x.ai:443", "api.x.ai", 443));
    assert!(connect_host_matches("api.x.ai", "api.x.ai", 443));
    assert!(connect_host_matches("API.X.AI", "api.x.ai", 443));
    assert!(!connect_host_matches("api.x.ai:8443", "api.x.ai", 443));
    assert!(!connect_host_matches("api.x.ai:", "api.x.ai", 443));
    assert!(!connect_host_matches("api.x.ai:abc", "api.x.ai", 443));
    assert!(!connect_host_matches("other.x.ai", "api.x.ai", 443));
    assert!(!connect_host_matches("", "api.x.ai", 443));
    assert!(!connect_host_matches("api.x.ai", "api.x.ai", 8443));
}

#[tokio::test]
async fn e2e_grok_unified_connect_without_default_port_host_header_succeeds() {
    let (gw_addr, recorded, _hits, gw_handle) = start_mock_gateway().await;
    let gw_url = format!("http://{gw_addr}");
    let gw_key = "sk-test-grok-undici-connect-88888";
    let (_dir, proxy_addr, ca_cert, _ca_key, act, proxy_handle) =
        start_grok_proxy_harness(&gw_url, gw_key).await;

    let unified_key = gw_store::unified_api_key_for_placeholder(act.placeholder_access.expose());

    // Exact CONNECT wire format sent by Node.js undici ProxyAgent (omits `:443` in Host).
    let mut stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    let connect = format!(
        "CONNECT {XAI_API_HOST}:443 HTTP/1.1\r\nhost: {XAI_API_HOST}\r\nconnection: close\r\nproxy-connection: keep-alive\r\n\r\n"
    );
    stream.write_all(connect.as_bytes()).await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = stream.read(&mut byte).await.unwrap();
        assert_eq!(n, 1, "unexpected EOF on CONNECT with bare Host header");
        head.push(byte[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "CONNECT failed: {}",
        String::from_utf8_lossy(&head)
    );

    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_cert.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_cfg));
    let server_name = rustls::pki_types::ServerName::try_from(XAI_API_HOST.to_string()).unwrap();
    let mut tls = connector.connect(server_name, stream).await.unwrap();

    let body_json =
        r#"{"model":"grok-4.6","input":[{"role":"user","content":"hi"}],"stream":true}"#;
    let req = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: {XAI_API_HOST}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_json}",
        unified_key.as_str(),
        body_json.len()
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw = Vec::new();
    let _ = tls.read_to_end(&mut raw).await;
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("hello ") && text.contains("grok"), "{text}");
    assert_eq!(recorded.lock().unwrap().len(), 1);

    // Mismatched port in CONNECT Host is still rejected.
    let mut bad_stream = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
    bad_stream
        .write_all(
            format!("CONNECT {XAI_API_HOST}:443 HTTP/1.1\r\nHost: {XAI_API_HOST}:8443\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
    let mut bad_buf = [0u8; 64];
    let n = bad_stream.read(&mut bad_buf).await.unwrap();
    assert_eq!(n, 0, "expected connection close on mismatched CONNECT port");

    proxy_handle.abort();
    gw_handle.abort();
}
