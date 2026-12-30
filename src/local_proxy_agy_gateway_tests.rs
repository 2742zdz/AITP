//! Comprehensive unit and in-process TLS tests for Antigravity Gateway Mode
//! (PR-A Plan v3: B2, B3, B5, B7, B8, B9, B11, N1, N2, N4).
use super::super::tests::test_ca;
use super::*;
use crate::agy_gateway::{self as gw_store, AgyMode, DesiredEndpoint, ListenerConfig};

const GW_API_KEY: &str = "TEST_ONLY_AGY_GW_CANARY_KEY_0123456789";

fn test_gateway_proxy(base_url: String) -> Arc<GatewayProxy> {
    let creds = gw_store::GatewayCredentials {
        generation: 7,
        base_url,
        api_key: gw_store::Secret::new(GW_API_KEY),
        placeholder_refresh: gw_store::Secret::new(gw_store::new_gateway_refresh_placeholder()),
        placeholder_access: gw_store::Secret::new(gw_store::new_gateway_access_placeholder()),
        created_at: "2026-12-22T00:00:00Z".into(),
    };
    let digest = creds.config_digest();
    Arc::new(GatewayProxy::new(creds, digest))
}

fn gateway_state(gw: Arc<GatewayProxy>, extra_base: &str) -> (Arc<State>, String, String) {
    super::super::ensure_rustls_crypto_provider();
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let mut state = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: extra_base.into(),
        api_key: "sk-main-test-key".into(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    })
    .unwrap();
    state.agy = Some(Arc::new(AgyRuntime::Gateway(gw)));
    (Arc::new(state), ca_cert_pem, ca_key_pem)
}

async fn start_agy_server(state: Arc<State>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_client_on(state, stream, peer, EntryPoint::Agy).await;
            });
        }
    });
    (addr, handle)
}

async fn tls_connect(
    proxy_addr: SocketAddr,
    ca_pem: &str,
    host: &str,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut stream = TcpStream::connect(proxy_addr).await.unwrap();
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        stream.read_exact(&mut byte).await.unwrap();
        buf.push(byte[0]);
    }
    assert!(
        buf.starts_with(b"HTTP/1.1 200"),
        "CONNECT refused: {}",
        String::from_utf8_lossy(&buf)
    );
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let server_name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    connector.connect(server_name, stream).await.unwrap()
}

async fn send_raw(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    raw: &[u8],
) -> (u16, String, Vec<u8>) {
    tls.write_all(raw).await.unwrap();
    tls.flush().await.unwrap();
    let mut response = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match timeout(Duration::from_secs(5), tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                response.extend_from_slice(&chunk[..n]);
                if let Some(split) = response.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&response[..split]).to_string();
                    let body = &response[split + 4..];
                    if let Some(cl) = head.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.trim()
                            .eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())
                            .flatten()
                    }) && body.len() >= cl
                    {
                        let status = head
                            .lines()
                            .next()
                            .unwrap()
                            .split_whitespace()
                            .nth(1)
                            .unwrap()
                            .parse()
                            .unwrap();
                        return (status, head, body[..cl].to_vec());
                    }
                    if head
                        .to_ascii_lowercase()
                        .contains("transfer-encoding: chunked")
                        && body.ends_with(b"0\r\n\r\n")
                    {
                        let status = head
                            .lines()
                            .next()
                            .unwrap()
                            .split_whitespace()
                            .nth(1)
                            .unwrap()
                            .parse()
                            .unwrap();
                        return (status, head, body.to_vec());
                    }
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let split = response
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing header terminator");
    let head = String::from_utf8_lossy(&response[..split]).to_string();
    let status = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, head, response[split + 4..].to_vec())
}

#[derive(Clone, Debug)]
struct CapturedReq {
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

async fn start_mock_gateway(
    response_status: u16,
    response_headers: Vec<(&'static str, &'static str)>,
    response_body: Vec<u8>,
) -> (
    String,
    Arc<Mutex<Vec<CapturedReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&cap);
            let hdrs = response_headers.clone();
            let body_out = response_body.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let Ok(head) = read_head(&mut reader, Duration::from_secs(5)).await else {
                    return;
                };
                let cl = header_values(&head.headers, "content-length")
                    .first()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut body = vec![0u8; cl];
                if cl > 0 && reader.read_exact(&mut body).await.is_err() {
                    return;
                }
                cap.lock().unwrap().push(CapturedReq {
                    target: head.target,
                    headers: head.headers,
                    body,
                });
                let mut resp = format!(
                    "HTTP/1.1 {response_status} OK\r\nContent-Length: {}\r\nConnection: close\r\n",
                    body_out.len()
                );
                for (k, v) in hdrs {
                    resp.push_str(&format!("{k}: {v}\r\n"));
                }
                resp.push_str("\r\n");
                let writer = reader.get_mut();
                let _ = writer.write_all(resp.as_bytes()).await;
                let _ = writer.write_all(&body_out).await;
                let _ = writer.flush().await;
            });
        }
    });
    (format!("http://{addr}"), captured, handle)
}

#[test]
fn gateway_connect_routing_table_is_strict() {
    assert_eq!(
        agy_route_gateway(CLOUDCODE_HOST, 443),
        GatewayRoute::Intercept(GatewayIntercept::CloudCode)
    );
    assert_eq!(
        agy_route_gateway(OAUTH_HOST, 443),
        GatewayRoute::Intercept(GatewayIntercept::OAuth)
    );
    assert_eq!(
        agy_route_gateway(USERINFO_HOST, 443),
        GatewayRoute::Intercept(GatewayIntercept::UserInfo)
    );
    for denied in [
        ("", 443),
        (CERTIFICATE_CONTROL_HOST.get(), 443),
        ("localhost", 443),
        ("127.0.0.1", 8080),
        ("play.googleapis.com", 443),
        ("lh3.googleusercontent.com", 443),
        ("antigravity-unleash.goog", 443),
        ("aicode.googleapis.com", 443),
        ("businessaicode.googleapis.com", 443),
        ("storage.googleapis.com", 443),
        ("googleapis.com", 443),
        ("foo.googleusercontent.com", 443),
        (CLOUDCODE_HOST, 8443),
        (OAUTH_HOST, 80),
        (USERINFO_HOST, 8080),
    ] {
        assert_eq!(
            agy_route_gateway(denied.0, denied.1),
            GatewayRoute::Deny,
            "expected Deny for {denied:?}"
        );
    }
    assert_eq!(agy_route_gateway("example.com", 443), GatewayRoute::Tunnel);
}

#[tokio::test]
async fn readiness_endpoint_dispatch_order_in_gateway_and_broker_modes() {
    // B11: Gateway mode dispatch order on oauth2.googleapis.com:443
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let access = gw.placeholder_access.expose().to_string();
    let expected_gen = gw.generation();
    let expected_digest = gw.config_digest();
    let (state, ca_pem, ca_key_pem) = gateway_state(gw, "http://127.0.0.1:9");
    let (addr, server) = start_agy_server(state).await;
    let path = gw_store::agy_readiness_path();
    let token = crate::local_proxy::local_path_token(&path, &ca_key_pem);

    // 1. Unauthenticated GET readiness -> 401
    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nConnection: close\r\n\r\n");
    let (status, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    // 2. Wrong state token without Bearer -> 401
    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\n{}: wrong\r\nConnection: close\r\n\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER
    );
    let (status, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    // 3. Valid Bearer WITHOUT state token -> 501 (not 200!)
    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nAuthorization: Bearer {access}\r\nConnection: close\r\n\r\n"
    );
    let (status, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 501);

    // 4. Valid state token (no Bearer needed) -> 200 OK with exact JSON
    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\n{}: {token}\r\nConnection: close\r\n\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER
    );
    let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    let parsed: gw_store::Readiness = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.version, 2);
    assert_eq!(parsed.mode, AgyMode::Gateway);
    assert_eq!(parsed.generation, expected_gen);
    assert_eq!(
        parsed.config_digest.as_deref(),
        Some(expected_digest.as_str())
    );

    // B2: wait_for_desired_state confirms Gateway and times out on wrong generation.
    let dir = tempfile::tempdir().unwrap();
    let desired = DesiredEndpoint {
        mode: AgyMode::Gateway,
        generation: expected_gen,
        config_digest: Some(expected_digest.clone()),
    };
    let listener_cfg = ListenerConfig::gateway(expected_gen, expected_digest.clone());
    crate::private_file::write(
        &dir.path().join(creds::ENABLED_FILE),
        &serde_json::to_vec(&listener_cfg).unwrap(),
    )
    .unwrap();
    let _ = gw_store::publish_endpoint_owned(dir.path(), addr, "127.0.0.1:1", &desired, None);
    let dir_path = dir.path().to_path_buf();
    let ca_for_probe = ca_pem.clone();
    let key_for_probe = ca_key_pem.clone();
    let cfg_for_probe = listener_cfg.clone();
    let confirmed = tokio::task::spawn_blocking(move || {
        gw_store::wait_for_desired_state(
            &dir_path,
            &ca_for_probe,
            &key_for_probe,
            &cfg_for_probe,
            Instant::now() + Duration::from_secs(2),
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(confirmed, Some(addr));
    let dir_path = dir.path().to_path_buf();
    let ca_for_probe = ca_pem.clone();
    let key_for_probe = ca_key_pem.clone();
    let wrong_gen = ListenerConfig::gateway(expected_gen + 1, expected_digest);
    let wrong_result = tokio::task::spawn_blocking(move || {
        gw_store::wait_for_desired_state(
            &dir_path,
            &ca_for_probe,
            &key_for_probe,
            &wrong_gen,
            Instant::now() + Duration::from_millis(250),
        )
    })
    .await
    .unwrap();
    assert!(wrong_result.is_err());
    server.abort();

    // B11: Broker mode returns 200 with valid state token and 502 without.
    let broker_dir = tempfile::tempdir().unwrap();
    let (ca_pem2, ca_key_pem2) = test_ca();
    let mut bstate = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: "http://127.0.0.1:9".into(),
        api_key: "sk-main".into(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_pem2.clone(),
        ca_key_pem: ca_key_pem2.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    })
    .unwrap();
    let broker = Arc::new(Broker::new(
        creds::CredentialStore::new(broker_dir.path().to_path_buf()),
        Upstream::Clients(Arc::clone(&bstate.http)),
    ));
    bstate.agy = Some(Arc::new(AgyRuntime::Broker {
        broker,
        generation: 42,
    }));
    let (baddr, bserver) = start_agy_server(Arc::new(bstate)).await;
    let btoken = crate::local_proxy::local_path_token(&path, &ca_key_pem2);

    let mut tls = tls_connect(baddr, &ca_pem2, OAUTH_HOST).await;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nConnection: close\r\n\r\n");
    let (status, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 502);

    let mut tls = tls_connect(baddr, &ca_pem2, OAUTH_HOST).await;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {OAUTH_HOST}\r\n{}: {btoken}\r\nConnection: close\r\n\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER
    );
    let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    let parsed: gw_store::Readiness = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed.mode, AgyMode::Broker);
    assert_eq!(parsed.generation, 42);
    assert!(parsed.config_digest.is_none());
    bserver.abort();
}

#[tokio::test]
async fn gateway_local_token_userinfo_control_and_forwarding_wire_fidelity() {
    let sse_body = b"data: {\"candidates\":[]}\n\n".to_vec();
    let (gw_url, captured, mock_handle) =
        start_mock_gateway(200, vec![("content-type", "text/event-stream")], sse_body).await;
    let gw = test_gateway_proxy(gw_url);
    let refresh = gw.placeholder_refresh.expose().to_string();
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _ca_key) = gateway_state(gw, "http://127.0.0.1:9");
    let (addr, server) = start_agy_server(state).await;

    // Plain HTTP is refused 403.
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
        .await
        .unwrap();
    let mut pbuf = vec![0u8; 64];
    let n = plain.read(&mut pbuf).await.unwrap();
    assert!(String::from_utf8_lossy(&pbuf[..n]).starts_with("HTTP/1.1 403"));

    // /token: rejects authorization_code (400), rejects bad placeholder (401), accepts exact refresh (200).
    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let form_code = "grant_type=authorization_code&code=abc";
    let req = format!(
        "POST /token HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_code}",
        form_code.len()
    );
    let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 400);

    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let form_bad = "grant_type=refresh_token&refresh_token=wrong";
    let req = format!(
        "POST /token HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_bad}",
        form_bad.len()
    );
    let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 401);

    let mut tls = tls_connect(addr, &ca_pem, OAUTH_HOST).await;
    let form_ok = format!("grant_type=refresh_token&refresh_token={refresh}");
    let req = format!(
        "POST /token HTTP/1.1\r\nHost: {OAUTH_HOST}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form_ok}",
        form_ok.len()
    );
    let (st, _, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 200);
    let tok: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(tok["access_token"], access);
    assert_eq!(tok["expires_in"], 3599);
    assert_eq!(tok["token_type"], "Bearer");
    assert!(tok.get("id_token").is_none());
    assert!(tok.get("refresh_token").is_none());
    assert!(!String::from_utf8_lossy(&body).contains(GW_API_KEY));

    // userinfo: 401 without Bearer, 200 without picture with exact Bearer.
    let mut tls = tls_connect(addr, &ca_pem, USERINFO_HOST).await;
    let (st, _, _) = send_raw(
        &mut tls,
        format!(
            "GET /oauth2/v2/userinfo HTTP/1.1\r\nHost: {USERINFO_HOST}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert_eq!(st, 401);

    let mut tls = tls_connect(addr, &ca_pem, USERINFO_HOST).await;
    let (st, _, body) = send_raw(
        &mut tls,
        format!("GET /oauth2/v2/userinfo HTTP/1.1\r\nHost: {USERINFO_HOST}\r\nAuthorization: Bearer {access}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    let ui: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(ui["verified_email"], true);
    assert!(ui.get("picture").is_none());

    // fetchUserInfo -> 200 with default userSettings, writeTrajectoryAcls -> 501.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let (st, _, body) = send_raw(
        &mut tls,
        format!("POST /v1internal:fetchUserInfo HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body, DEFAULT_USER_SETTINGS_JSON);

    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let (st, _, _) = send_raw(
        &mut tls,
        format!("POST /v1internal:writeTrajectoryAcls HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes(),
    )
    .await;
    assert_eq!(st, 501);

    // Gzip + allowlist + Connection-nominated header stripping on streamGenerateContent.
    let fake_gzip = vec![0x1f, 0x8b, 0x08, 0x00, 0xaa, 0xbb, 0xcc, 0xdd];
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let mut req = format!(
        "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\n\
         Host: {CLOUDCODE_HOST}\r\n\
         Authorization: Bearer {access}\r\n\
         Content-Type: application/json\r\n\
         Content-Encoding: gzip\r\n\
         User-Agent: antigravity/cli/1.5.32\r\n\
         X-Aicode-Account-Track: consumer\r\n\
         X-Goog-Api-Client: gl-go/1.23\r\n\
         X-Drop-Me: secret-value\r\n\
         Accept: text/event-stream\r\n\
         Connection: x-goog-api-client, close\r\n\
         Content-Length: {}\r\n\r\n",
        fake_gzip.len()
    )
    .into_bytes();
    req.extend_from_slice(&fake_gzip);
    let (st, _, body) = send_raw(&mut tls, &req).await;
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&body).contains("candidates"));

    {
        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 1);
        let r = &seen[0];
        assert_eq!(
            r.target,
            "/antigravity/v1internal:streamGenerateContent?alt=sse"
        );
        assert_eq!(r.body, fake_gzip);
        assert_eq!(
            header_values(&r.headers, "authorization"),
            vec![format!("Bearer {GW_API_KEY}")]
        );
        assert_eq!(header_values(&r.headers, "content-encoding"), vec!["gzip"]);
        assert_eq!(
            header_values(&r.headers, "x-aicode-account-track"),
            vec!["consumer"]
        );
        assert_eq!(
            header_values(&r.headers, "accept"),
            vec!["text/event-stream"]
        );
        assert!(header_values(&r.headers, "x-drop-me").is_empty());
        // Nominated in Connection header -> stripped.
        assert!(header_values(&r.headers, "x-goog-api-client").is_empty());
    }

    // Framing rejections.
    for (extra, expected_status) in [
        ("Content-Encoding: br\r\nContent-Length: 2\r\n", 415),
        (
            "Content-Encoding: gzip\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n",
            415,
        ),
        (
            "Connection: content-encoding\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n",
            400,
        ),
        ("Expect: 100-continue\r\nContent-Length: 2\r\n", 417),
        ("Transfer-Encoding: chunked\r\nContent-Length: 2\r\n", 400),
        ("Transfer-Encoding: deflate\r\n", 501),
        ("Content-Length: 5000000\r\n", 413),
    ] {
        let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\n{extra}Connection: close\r\n\r\n"
        );
        let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(st, expected_status, "failed for headers: {extra}");
    }

    // Chunked control RPC forwards decoded bytes untouched.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{{}}\r\n0\r\n\r\n"
    );
    let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 200);
    assert_eq!(captured.lock().unwrap().last().unwrap().body, b"{}");

    server.abort();
    mock_handle.abort();
}

#[test]
fn standalone_antigravity_only_route_and_migration_guard() {
    let dir = tempfile::tempdir().unwrap();
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let creds = gw_store::GatewayCredentials {
        generation: gw.generation(),
        base_url: gw.startup_base_url().to_string(),
        api_key: gw.startup_api_key().clone(),
        placeholder_refresh: gw.placeholder_refresh.clone(),
        placeholder_access: gw.placeholder_access.clone(),
        created_at: "2026-12-22T00:00:00Z".into(),
    };
    let state = State::build_with_agy(
        Config {
            listen: "127.0.0.1:0".into(),
            base_url: String::new(),
            api_key: String::new(),
            claude: None,
            codex: None,
            ca_cert_pem,
            ca_key_pem,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: false,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: Some("direct".into()),
        },
        EnvContext::process(),
        None,
        &[],
        Some((
            dir.path().to_path_buf(),
            gw_store::ResolvedActivation::Gateway {
                creds,
                config_digest: gw.config_digest(),
                is_recovered_pending: false,
            },
        )),
    )
    .unwrap();
    assert!(matches!(
        state.default_route.unusable,
        Some(RouteUnusable::NotConfigured(_))
    ));
    let body = String::from_utf8(state.default_route.refusal_body().unwrap()).unwrap();
    assert!(body.contains("route_not_configured"), "{body}");

    // Without active Agy, empty base_url + api_key MUST still fail closed.
    assert!(
        State::build_with_agy(
            Config {
                listen: "127.0.0.1:0".into(),
                base_url: String::new(),
                api_key: String::new(),
                claude: None,
                codex: None,
                ca_cert_pem: test_ca().0,
                ca_key_pem: test_ca().1,
                verbose: false,
                chatgpt_chat_passthrough: false,
                desktop_browser_use: false,
                gateway_state_dir: None,
                desktop_config_root: None,
                upstream_proxy: Some("direct".into()),
            },
            EnvContext::process(),
            None,
            &[],
            None,
        )
        .is_err()
    );

    // B7: migrated_store emits zero warnings for standalone empty config.json
    // even when ~/.claude/settings.json exists.
    let home_dir = tempfile::tempdir().unwrap();
    let claude_dir = home_dir.path().join(".claude");
    std::fs::create_dir_all(&claude_dir).unwrap();
    std::fs::write(claude_dir.join("settings.json"), b"{}").unwrap();
    let identity = crate::env_identity::EnvIdentity::verify(
        dir.path(),
        home_dir.path(),
        crate::env_identity::EnvId::Default,
    );
    let env = EnvContext::registered(dir.path().to_path_buf(), identity);
    let ctx = crate::provider_store::StoreCtx::new(env).unwrap();
    let cfg = crate::AppConfig {
        version: 1,
        base_url: String::new(),
        api_key: String::new(),
        listen: "127.0.0.1:0".into(),
        ca_cert_path: String::new(),
        ca_key_path: String::new(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: crate::app_config::ProviderCredentials::default(),
    };
    let (store, warning) = crate::provider_store::migrated_store(&ctx, &cfg);
    assert!(store.is_none());
    assert!(warning.is_none(), "unexpected warning: {warning:?}");
}

#[test]
fn gateway_mode_wait_disabled_and_broker_guard_and_uninstall_lock() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let _act = gw_store::commit_gateway_mode(root, "https://gw.example.com", GW_API_KEY).unwrap();

    // B5: Broker listener_enabled is false in Gateway mode.
    assert!(!creds::listener_enabled(root));

    // B2: Disabled wait confirms immediately when endpoint is absent.
    let disabled = gw_store::disable_listener_mode(root).unwrap();
    let (ca_pem, ca_key_pem) = test_ca();
    assert!(
        gw_store::wait_for_desired_state(
            root,
            &ca_pem,
            &ca_key_pem,
            &disabled,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap()
        .is_none()
    );

    // B2: Disabled wait confirms once endpoint port is not accepting.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = listener.local_addr().unwrap();
    drop(listener);
    crate::private_file::write(
        &root.join(creds::ENDPOINT_FILE),
        &gw_store::endpoint_v2_bytes(dead_addr, "127.0.0.1:1", AgyMode::Broker, 1, None, "own1")
            .unwrap(),
    )
    .unwrap();
    assert!(
        gw_store::wait_for_desired_state(
            root,
            &ca_pem,
            &ca_key_pem,
            &disabled,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap()
        .is_none()
    );

    // B8: busy agy-mode.lock refuses non-blocking try_lock_mode.
    let mode_path = root.join(gw_store::MODE_LOCK_FILE);
    let held = gw_store::try_lock_mode(&mode_path).unwrap().unwrap();
    assert!(gw_store::try_lock_mode(&mode_path).unwrap().is_none());
    drop(held);
    assert!(gw_store::try_lock_mode(&mode_path).unwrap().is_some());
}

// ------------------------------------------------------------------ Round 1 B1-B6 regression tests

#[tokio::test]
async fn b1_b2_broker_v1_v2_readiness_and_reenable_from_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (ca_pem, ca_key_pem) = test_ca();
    let ca_cert_path = root.join("ca.crt");
    let ca_key_path = root.join("ca.key");
    std::fs::write(&ca_cert_path, &ca_pem).unwrap();
    std::fs::write(&ca_key_path, &ca_key_pem).unwrap();
    let app_cfg = crate::AppConfig {
        version: 1,
        base_url: "http://127.0.0.1:9".into(),
        api_key: "sk-main".into(),
        listen: "127.0.0.1:0".into(),
        ca_cert_path: ca_cert_path.display().to_string(),
        ca_key_path: ca_key_path.display().to_string(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: crate::app_config::ProviderCredentials::default(),
    };

    // Helper: spawn a Broker listener with the given generation.
    let spawn_broker = |generation: u64, ca: String, key: String, bdir: std::path::PathBuf| async move {
        let mut st = State::for_process(Config {
            listen: "127.0.0.1:0".into(),
            base_url: "http://127.0.0.1:9".into(),
            api_key: "sk-main".into(),
            claude: None,
            codex: None,
            ca_cert_pem: ca,
            ca_key_pem: key,
            verbose: false,
            chatgpt_chat_passthrough: false,
            desktop_browser_use: false,
            gateway_state_dir: None,
            desktop_config_root: None,
            upstream_proxy: Some("direct".into()),
        })
        .unwrap();
        let broker = Arc::new(Broker::new(
            creds::CredentialStore::new(bdir),
            Upstream::Clients(Arc::clone(&st.http)),
        ));
        st.agy = Some(Arc::new(AgyRuntime::Broker { broker, generation }));
        start_agy_server(Arc::new(st)).await
    };

    // B1 (a): Fresh Broker login (Missing -> commit_broker_mode v2 -> live v2 endpoint -> ready + wait_for_desired_state).
    let l = crate::agy_cli::ensure_broker_listener_enabled(root).unwrap();
    let cfg1 = match l.clone() {
        gw_store::ListenerRead::V2(c) => c,
        other => panic!("expected V2 Broker, got {other:?}"),
    };
    assert_eq!((cfg1.mode, cfg1.generation), (AgyMode::Broker, 1));
    let (addr1, srv1) =
        spawn_broker(1, ca_pem.clone(), ca_key_pem.clone(), root.to_path_buf()).await;
    let d1 = DesiredEndpoint {
        mode: AgyMode::Broker,
        generation: 1,
        config_digest: None,
    };
    let _ = gw_store::publish_endpoint_owned(root, addr1, "127.0.0.1:1", &d1, None);
    let r = root.to_path_buf();
    let cfg_chk = app_cfg.clone();
    let ca_chk = ca_pem.clone();
    let l_chk = l.clone();
    let ready = tokio::task::spawn_blocking(move || {
        crate::agy_cli::ready_endpoint_for_test(&r, &cfg_chk, &ca_chk, &l_chk)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ready, Some(addr1));
    // B6: Broker convergence via wait_for_desired_state().
    let r = root.to_path_buf();
    let ca_chk = ca_pem.clone();
    let key_chk = ca_key_pem.clone();
    let c1 = cfg1.clone();
    let waited = tokio::task::spawn_blocking(move || {
        gw_store::wait_for_desired_state(
            &r,
            &ca_chk,
            &key_chk,
            &c1,
            Instant::now() + Duration::from_secs(2),
        )
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(waited, Some(addr1));
    // Calling ensure_broker_listener_enabled again preserves generation 1.
    let same = crate::agy_cli::ensure_broker_listener_enabled(root).unwrap();
    assert_eq!(same, l);
    srv1.abort();

    // B1 (b): Legacy v1 marker + new proxy v2 (Broker, gen=0) endpoint -> PASS.
    let v1_dir = tempfile::tempdir().unwrap();
    let v1_root = v1_dir.path();
    creds::enable_listener_v1_for_test(v1_root).unwrap();
    let (addr0, srv0) =
        spawn_broker(0, ca_pem.clone(), ca_key_pem.clone(), v1_root.to_path_buf()).await;
    let d0 = DesiredEndpoint {
        mode: AgyMode::Broker,
        generation: 0,
        config_digest: None,
    };
    let _ = gw_store::publish_endpoint_owned(v1_root, addr0, "127.0.0.1:1", &d0, None);
    let v1_listener = gw_store::read_listener_strict(v1_root).unwrap();
    let r = v1_root.to_path_buf();
    let cfg_chk = app_cfg.clone();
    let ca_chk = ca_pem.clone();
    let l_chk = v1_listener.clone();
    let ready_v1_with_v2_ep = tokio::task::spawn_blocking(move || {
        crate::agy_cli::ready_endpoint_for_test(&r, &cfg_chk, &ca_chk, &l_chk)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ready_v1_with_v2_ep, Some(addr0));
    // Unreadable CA key fails closed for v1 + v2 endpoint!
    let mut bad_cfg = app_cfg.clone();
    bad_cfg.ca_key_path = v1_root.join("missing.key").display().to_string();
    let r = v1_root.to_path_buf();
    let bad_cfg_chk = bad_cfg.clone();
    let ca_chk = ca_pem.clone();
    let l_chk = v1_listener.clone();
    assert!(
        tokio::task::spawn_blocking(move || {
            crate::agy_cli::ready_endpoint_for_test(&r, &bad_cfg_chk, &ca_chk, &l_chk)
        })
        .await
        .unwrap()
        .is_err()
    );

    // B1 (c): Legacy v1 marker + legacy v1 endpoint -> bare TLS probe PASS.
    crate::private_file::write(
        &v1_root.join(creds::ENDPOINT_FILE),
        &creds::endpoint_v1_bytes(addr0, "127.0.0.1:1").unwrap(),
    )
    .unwrap();
    let r = v1_root.to_path_buf();
    let ca_chk = ca_pem.clone();
    let ready_v1_with_v1_ep = tokio::task::spawn_blocking(move || {
        crate::agy_cli::ready_endpoint_for_test(&r, &bad_cfg, &ca_chk, &v1_listener)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(ready_v1_with_v1_ep, Some(addr0));
    srv0.abort();

    // B1 negative exact-generation check: live Broker gen 1 fails when listener demands gen 2.
    let wrong_gen_listener = gw_store::ListenerRead::V2(ListenerConfig::broker(2));
    let (addr_bad, srv_bad) =
        spawn_broker(1, ca_pem.clone(), ca_key_pem.clone(), root.to_path_buf()).await;
    let d1_bad = DesiredEndpoint {
        mode: AgyMode::Broker,
        generation: 1,
        config_digest: None,
    };
    let _ = gw_store::publish_endpoint_owned(root, addr_bad, "127.0.0.1:1", &d1_bad, None);
    let r = root.to_path_buf();
    let cfg_chk = app_cfg.clone();
    let ca_chk = ca_pem.clone();
    let wrong_ready = tokio::task::spawn_blocking(move || {
        crate::agy_cli::ready_endpoint_for_test(&r, &cfg_chk, &ca_chk, &wrong_gen_listener)
    })
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        wrong_ready, None,
        "mismatched Broker generation must fail readiness"
    );
    srv_bad.abort();

    // B6: Broker command-lock contention refuses concurrent lock acquisition.
    let cmd_lock_path = root.join(crate::agy_cli::COMMAND_LOCK);
    let held_cmd = crate::agy_cli::try_lock_command(&cmd_lock_path)
        .unwrap()
        .expect("should acquire agy-command.lock");
    assert!(
        crate::agy_cli::try_lock_command(&cmd_lock_path)
            .unwrap()
            .is_none()
    );
    drop(held_cmd);
    assert!(
        crate::agy_cli::try_lock_command(&cmd_lock_path)
            .unwrap()
            .is_some()
    );

    // B2: Disabled -> Broker AND Gateway -> Disabled -> Broker (monotonic generation!).
    let d2 = gw_store::disable_listener_mode(root).unwrap();
    assert_eq!((d2.mode, d2.generation), (AgyMode::Disabled, 2));
    let b3 = crate::agy_cli::ensure_broker_listener_enabled(root).unwrap();
    assert!(matches!(
        b3,
        gw_store::ListenerRead::V2(ref c) if c.mode == AgyMode::Broker && c.generation == 3
    ));
    let _gw4 = gw_store::commit_gateway_mode(root, "https://gw.example.com", GW_API_KEY).unwrap();
    // Broker guard refuses Gateway mode deterministically!
    assert!(crate::agy_cli::ensure_broker_listener_enabled(root).is_err());
    let d5 = gw_store::disable_listener_mode(root).unwrap();
    assert_eq!(d5.generation, 5);
    let b6 = crate::agy_cli::ensure_broker_listener_enabled(root).unwrap();
    assert!(matches!(
        b6,
        gw_store::ListenerRead::V2(ref c) if c.mode == AgyMode::Broker && c.generation == 6
    ));
}

#[tokio::test]
async fn b6_all_six_gateway_rpcs_wrong_query_and_size_boundaries() {
    let (gw_url, captured, mock_handle) = start_mock_gateway(
        200,
        vec![("content-type", "application/json")],
        b"{}".to_vec(),
    )
    .await;
    let gw = test_gateway_proxy(gw_url);
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _ca_key) = gateway_state(gw, "http://127.0.0.1:9");
    let (addr, server) = start_agy_server(state).await;

    let targets = [
        "/v1internal:streamGenerateContent?alt=sse",
        "/v1internal:loadCodeAssist",
        "/v1internal:fetchAvailableModels",
        "/v1internal:fetchAdminControls",
        "/v1internal:listExperiments",
        "/v1internal:retrieveUserQuotaSummary",
    ];
    for target in targets {
        let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST {target} HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(st, 200, "RPC failed: {target}");
    }
    {
        let seen = captured.lock().unwrap();
        assert_eq!(seen.len(), 6);
        for (req, expected) in seen.iter().zip(targets.iter()) {
            assert_eq!(req.target, format!("/antigravity{expected}"));
            assert_eq!(
                header_values(&req.headers, "authorization"),
                vec![format!("Bearer {GW_API_KEY}")]
            );
            assert!(!req.target.contains("%3A") && !req.target.contains("%3a"));
        }
    }

    // Wrong query string on generate / control -> 501.
    for bad_target in [
        "/v1internal:streamGenerateContent",
        "/v1internal:streamGenerateContent?alt=json",
        "/v1internal:loadCodeAssist?extra=1",
    ] {
        let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST {bad_target} HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(st, 501, "expected 501 for {bad_target}");
    }

    // Exact 4 MiB control body MUST be accepted (200 OK).
    let exact_4m = vec![b'x'; GATEWAY_MAX_CONTROL_BYTES];
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let mut req_exact = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        exact_4m.len()
    )
    .into_bytes();
    req_exact.extend_from_slice(&exact_4m);
    let (st_exact, _, _) = send_raw(&mut tls, &req_exact).await;
    assert_eq!(st_exact, 200, "exact 4 MiB control body should be accepted");

    // 4 MiB control boundary: declared overflow -> 413.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        GATEWAY_MAX_CONTROL_BYTES + 1
    );
    let (st, head, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 413);
    assert!(head.to_ascii_lowercase().contains("connection: close"));

    // Incremental chunked overflow on generate reader (verifies chunked cap enforcement
    // without buffering 64 MiB in memory).
    let chunked_overflow = b"258\r\n"
        .iter()
        .chain(std::iter::repeat_n(&b'a', 600))
        .chain(b"\r\n258\r\n")
        .chain(std::iter::repeat_n(&b'b', 600))
        .chain(b"\r\n0\r\n\r\n")
        .copied()
        .collect::<Vec<u8>>();
    let mut cursor = BufReader::new(std::io::Cursor::new(chunked_overflow));
    let framing = GatewayFraming {
        gzip: false,
        chunked: true,
        content_length: None,
        connection_tokens: Vec::new(),
    };
    let ov_err = read_gateway_body(&mut cursor, &framing, 1024, Duration::from_secs(2)).await;
    assert!(matches!(ov_err, Err(BodyReadError::TooLarge(_))));

    // 4 MiB control boundary: incremental chunked overflow -> 413 without buffering more than cap.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let chunk_size = 1024 * 1024;
    let head = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(head.as_bytes()).await.unwrap();
    // Announce 5 chunks of 1 MiB: the 5th header immediately triggers 413!
    let payload = vec![b'a'; chunk_size];
    let mut got_413 = false;
    for i in 0..5 {
        let ch = format!("{chunk_size:x}\r\n");
        if tls.write_all(ch.as_bytes()).await.is_err() {
            break;
        }
        if i < 4 {
            let _ = tls.write_all(&payload).await;
            let _ = tls.write_all(b"\r\n").await;
        } else {
            let _ = tls.flush().await;
            let mut resp = vec![0u8; 512];
            if let Ok(Ok(n)) = timeout(Duration::from_secs(3), tls.read(&mut resp)).await {
                got_413 = String::from_utf8_lossy(&resp[..n]).starts_with("HTTP/1.1 413");
            }
        }
    }
    assert!(got_413, "expected incremental chunked 413");

    // 64 MiB generate boundary: declared 64 MiB + 1 -> immediate 413 without allocating 64 MiB.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        GATEWAY_MAX_GENERATE_BYTES + 1
    );
    let (st, head, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 413);
    assert!(head.to_ascii_lowercase().contains("connection: close"));

    server.abort();
    mock_handle.abort();
}

#[tokio::test]
async fn b6_interrupted_sse_terminates_cleanly_with_single_upstream_attempt() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gw_addr = listener.local_addr().unwrap();
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    // Keep accepting in a loop through the entire observation window so any
    // accidental retry would actually connect and increment `hits > 1`!
    let mock = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                hits_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut reader = BufReader::new(stream);
                let _ = read_head(&mut reader, Duration::from_secs(5)).await;
                let writer = reader.get_mut();
                // Send 200 SSE headers + first partial chunk, then abruptly drop TCP!
                let _ = writer
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n\
                          1a\r\ndata: {\"partial\":\"hello\"}\n\r\n",
                    )
                    .await;
                let _ = writer.flush().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(reader);
            });
        }
    });

    let gw = test_gateway_proxy(format!("http://{gw_addr}"));
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _ca_key) = gateway_state(gw, "http://127.0.0.1:9");
    let (addr, server) = start_agy_server(state).await;

    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    tls.flush().await.unwrap();
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    let eof_reached = loop {
        match timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
            Ok(Ok(0)) => break true,
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof => break true,
            Ok(Err(error)) => panic!("unexpected stream error: {error}"),
            Err(_) => panic!("timed out waiting for interrupted SSE EOF"),
        }
    };
    assert!(
        eof_reached,
        "expected clean EOF after interrupted upstream SSE"
    );
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("partial"), "{text}");
    // Explicit framing check: NO terminating chunk (0\r\n\r\n) and NO trailing JSON error!
    assert!(
        !text.contains("0\r\n\r\n"),
        "interrupted SSE must NOT emit terminating 0 chunk: {text}"
    );
    assert!(!text.contains("error"), "unexpected trailing error: {text}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    server.abort();
    mock.abort();
}

#[tokio::test]
async fn b6_gateway_client_proof_enrollment_order_and_signing() {
    static ENROLLED: Mutex<Vec<(String, String)>> = Mutex::new(Vec::new());
    static SIGNED: Mutex<Vec<(String, String, Option<String>)>> = Mutex::new(Vec::new());
    struct ProofSession;
    impl crate::gateway::GatewaySession for ProofSession {
        fn sign(&self, input: &crate::gateway::SignInput<'_>) -> Vec<(String, String)> {
            SIGNED.lock().unwrap().push((
                input.gateway.to_string(),
                input.target.to_string(),
                input.bearer.map(str::to_string),
            ));
            vec![("x-test-proof".into(), format!("signed:{}", input.target))]
        }
    }
    struct ProofExt;
    impl crate::gateway::GatewayExtension for ProofExt {
        fn signature_headers(&self) -> &'static [&'static str] {
            &["x-test-proof"]
        }
        fn start(
            &self,
            start: crate::gateway::GatewayStart,
        ) -> Arc<dyn crate::gateway::GatewaySession> {
            *ENROLLED.lock().unwrap() = start
                .routes
                .into_iter()
                .map(|r| (r.base_url, r.api_key.to_string()))
                .collect();
            Arc::new(ProofSession)
        }
    }
    static PROOF_EXT: ProofExt = ProofExt;

    ENROLLED.lock().unwrap().clear();
    SIGNED.lock().unwrap().clear();
    let (gw_url, captured, mock_handle) = start_mock_gateway(
        200,
        vec![("content-type", "application/json")],
        b"{}".to_vec(),
    )
    .await;
    let gw = test_gateway_proxy(gw_url.clone());
    let access = gw.placeholder_access.expose().to_string();
    let (ca_pem, ca_key_pem) = test_ca();
    let mut state = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: "http://127.0.0.1:10".into(),
        api_key: "sk-default".into(),
        claude: Some(RouteConfig {
            base_url: "https://claude.example".into(),
            api_key: "sk-claude".into(),
        }),
        codex: Some(RouteConfig {
            base_url: "https://codex.example".into(),
            api_key: "sk-codex".into(),
        }),
        ca_cert_pem: ca_pem.clone(),
        ca_key_pem,
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    })
    .unwrap();
    state.gateway = &PROOF_EXT;
    state.agy = Some(Arc::new(AgyRuntime::Gateway(gw)));
    let state = Arc::new(state);
    state.start_gateway_session();

    // Exact enrollment order: [Anthropic, OpenAI, Antigravity].
    let enrolled = ENROLLED.lock().unwrap().clone();
    assert_eq!(
        enrolled,
        vec![
            ("https://claude.example".into(), "sk-claude".into()),
            ("https://codex.example".into(), "sk-codex".into()),
            (gw_url.clone(), GW_API_KEY.into()),
        ]
    );

    let (addr, server) = start_agy_server(state).await;
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (st, _, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 200);

    let signed = SIGNED.lock().unwrap().clone();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].0, gw_url);
    assert_eq!(
        signed[0].1,
        "/antigravity/v1internal:streamGenerateContent?alt=sse"
    );
    assert_eq!(signed[0].2.as_deref(), Some(GW_API_KEY));
    let seen = captured.lock().unwrap();
    assert_eq!(
        header_values(&seen[0].headers, "x-test-proof"),
        vec!["signed:/antigravity/v1internal:streamGenerateContent?alt=sse"]
    );
    server.abort();
    mock_handle.abort();
}

#[test]
fn b5_publish_or_degrade_and_activation_state_matrix() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let act = gw_store::commit_gateway_mode(root, "https://gw.example.com", GW_API_KEY).unwrap();
    let desired = DesiredEndpoint {
        mode: AgyMode::Gateway,
        generation: act.generation,
        config_digest: Some(act.config_digest.clone()),
    };
    // Switch away so publish returns Superseded.
    let _ = gw_store::commit_broker_mode(root).unwrap();
    let addr: SocketAddr = "127.0.0.1:43210".parse().unwrap();
    // Standalone (agy_required=true): Superseded MUST fail!
    assert!(publish_or_degrade(root, addr, "127.0.0.1:1", &desired, None, true).is_err());
    // Populated default route (agy_required=false): degrades cleanly (Ok(None)).
    assert!(
        publish_or_degrade(root, addr, "127.0.0.1:1", &desired, None, false)
            .unwrap()
            .is_none()
    );

    // Failed publication (WriteFault on agy-endpoint.json): fails when agy_required=true, degrades when false.
    let b_cfg = gw_store::read_listener_strict(root).unwrap();
    let b_gen = b_cfg.generation();
    let b_desired = DesiredEndpoint {
        mode: AgyMode::Broker,
        generation: b_gen,
        config_digest: None,
    };
    gw_store::set_write_fault(
        &root.join(creds::ENDPOINT_FILE),
        Some(gw_store::WriteFault::BeforeRename),
    );
    assert!(publish_or_degrade(root, addr, "127.0.0.1:1", &b_desired, None, true).is_err());
    assert!(
        publish_or_degrade(root, addr, "127.0.0.1:1", &b_desired, None, false)
            .unwrap()
            .is_none()
    );
    gw_store::set_write_fault(&root.join(creds::ENDPOINT_FILE), None);

    // Verify agy_required flag on State::build_with_agy for empty vs populated default route.
    let (ca, key) = test_ca();
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let mk_cfg = |base: &str, api_key: &str| Config {
        listen: "127.0.0.1:0".into(),
        base_url: base.into(),
        api_key: api_key.into(),
        claude: None,
        codex: None,
        ca_cert_pem: ca.clone(),
        ca_key_pem: key.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    };
    let gw_init = || {
        Some((
            root.to_path_buf(),
            gw_store::ResolvedActivation::Gateway {
                creds: gw_store::GatewayCredentials {
                    generation: gw.generation(),
                    base_url: gw.startup_base_url().to_string(),
                    api_key: gw.startup_api_key().clone(),
                    placeholder_refresh: gw.placeholder_refresh.clone(),
                    placeholder_access: gw.placeholder_access.clone(),
                    created_at: "2026-12-22T00:00:00Z".into(),
                },
                config_digest: gw.config_digest(),
                is_recovered_pending: false,
            },
        ))
    };
    let s_empty =
        State::build_with_agy(mk_cfg("", ""), EnvContext::process(), None, &[], gw_init()).unwrap();
    assert!(s_empty.agy_required);
    let s_pop = State::build_with_agy(
        mk_cfg("http://127.0.0.1:9", "sk-1"),
        EnvContext::process(),
        None,
        &[],
        gw_init(),
    )
    .unwrap();
    assert!(!s_pop.agy_required);

    // B5 part 2: default NotConfigured + explicit Claude/Codex LocalSecret MUST still set agy_required = true!
    let mut cfg_local_claude = mk_cfg("", "");
    cfg_local_claude.claude = Some(RouteConfig {
        base_url: "https://claude.example".into(),
        api_key: crate::local_secret::issue(),
    });
    let s_unusable_claude = State::build_with_agy(
        cfg_local_claude,
        EnvContext::process(),
        None,
        &[],
        gw_init(),
    )
    .unwrap();
    assert!(s_unusable_claude.agy_required);

    let mut cfg_local_codex = mk_cfg("", "");
    cfg_local_codex.codex = Some(RouteConfig {
        base_url: "https://codex.example".into(),
        api_key: crate::local_secret::issue(),
    });
    let s_unusable_codex =
        State::build_with_agy(cfg_local_codex, EnvContext::process(), None, &[], gw_init())
            .unwrap();
    assert!(s_unusable_codex.agy_required);

    let mut cfg_usable_claude = mk_cfg("", "");
    cfg_usable_claude.claude = Some(RouteConfig {
        base_url: "https://claude.example".into(),
        api_key: "sk-usable-claude".into(),
    });
    let s_usable_claude = State::build_with_agy(
        cfg_usable_claude,
        EnvContext::process(),
        None,
        &[],
        gw_init(),
    )
    .unwrap();
    assert!(!s_usable_claude.agy_required);

    // B6: Complete 6x2 activation-state x default-route matrix.
    for state_name in [
        "missing",
        "disabled",
        "malformed",
        "mismatched",
        "valid_unbindable",
        "active",
    ] {
        for empty_default in [false, true] {
            let d = tempfile::tempdir().unwrap();
            let home = tempfile::tempdir().unwrap();
            let r = d.path();
            TEST_MULTI_ROOTS.lock().unwrap().push(r.to_path_buf());
            crate::private_file::write(
                &r.join(creds::ENDPOINT_FILE),
                &gw_store::endpoint_v2_bytes(addr, "127.0.0.1:1", AgyMode::Broker, 1, None, "old")
                    .unwrap(),
            )
            .unwrap();
            match state_name {
                "missing" => {}
                "disabled" => {
                    let _ = gw_store::disable_listener_mode(r).unwrap();
                }
                "malformed" => {
                    crate::private_file::write(&r.join(creds::ENABLED_FILE), b"{bad").unwrap();
                }
                "mismatched" => {
                    let cfg = ListenerConfig::gateway(9, "a".repeat(64));
                    crate::private_file::write(
                        &r.join(creds::ENABLED_FILE),
                        &serde_json::to_vec(&cfg).unwrap(),
                    )
                    .unwrap();
                }
                "valid_unbindable" => {
                    let _ = gw_store::commit_broker_mode(r).unwrap();
                    TEST_BIND_FAILS.lock().unwrap().push(r.to_path_buf());
                }
                "active" => {
                    let _ = gw_store::commit_broker_mode(r).unwrap();
                }
                _ => unreachable!(),
            }
            let identity = crate::env_identity::EnvIdentity::verify(
                r,
                home.path(),
                crate::env_identity::EnvId::Default,
            );
            let env = EnvContext::registered(r.to_path_buf(), identity);
            let agy_init = match prepare_activation(&env) {
                PreparedAgy::None => None,
                PreparedAgy::CleanupStale { dir } => {
                    gw_store::cleanup_stale_endpoint(&dir, None);
                    None
                }
                PreparedAgy::Active { dir, activation } => {
                    if state_name == "valid_unbindable" {
                        gw_store::cleanup_stale_endpoint(&dir, None);
                        None
                    } else {
                        Some((dir, activation))
                    }
                }
            };
            let (b, k) = if empty_default {
                ("", "")
            } else {
                ("http://127.0.0.1:9", "sk-1")
            };
            let built = State::build_with_agy(mk_cfg(b, k), env, None, &[], agy_init);
            if state_name == "active" || !empty_default {
                assert!(built.is_ok(), "state={state_name} empty={empty_default}");
            } else {
                assert!(built.is_err(), "state={state_name} empty={empty_default}");
            }
            if state_name != "active" {
                assert!(
                    gw_store::read_endpoint_v2(r).is_none(),
                    "stale endpoint leaked for state={state_name} empty={empty_default}"
                );
            }
            TEST_BIND_FAILS.lock().unwrap().retain(|p| p != r);
            TEST_MULTI_ROOTS.lock().unwrap().retain(|p| p != r);
        }
    }

    // B6: EndpointLease retirement with and without replacement.
    let d_lease = tempfile::tempdir().unwrap();
    let rl = d_lease.path();
    let b = gw_store::commit_broker_mode(rl).unwrap();
    let bd = DesiredEndpoint {
        mode: AgyMode::Broker,
        generation: b.generation,
        config_digest: None,
    };
    // Without replacement: drop removes own endpoint.
    {
        let _lease1 = publish_or_degrade(rl, addr, "127.0.0.1:1", &bd, None, true)
            .unwrap()
            .unwrap();
        assert!(gw_store::read_endpoint_v2(rl).is_some());
    }
    assert!(gw_store::read_endpoint_v2(rl).is_none());
    // With replacement: retiring old lease does NOT remove new lease's endpoint.
    let lease_old = publish_or_degrade(rl, addr, "127.0.0.1:1", &bd, None, true)
        .unwrap()
        .unwrap();
    let _lease_new = publish_or_degrade(rl, addr, "127.0.0.1:2", &bd, None, true)
        .unwrap()
        .unwrap();
    drop(lease_old);
    assert_eq!(
        gw_store::read_endpoint_v2(rl).unwrap().main_listen,
        "127.0.0.1:2"
    );
}

#[test]
fn b6_standalone_profile_runtime_picks_up_subsequent_profile_activation() {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = dir.path();
    let identity = crate::env_identity::EnvIdentity::verify(
        root,
        home.path(),
        crate::env_identity::EnvId::Default,
    );
    let env = EnvContext::registered(root.to_path_buf(), identity);
    let ctx = crate::provider_store::StoreCtx::new(Arc::clone(&env)).unwrap();

    // Initially standalone Antigravity-only empty config.json (no providers.json).
    let cfg = crate::AppConfig {
        version: 1,
        base_url: String::new(),
        api_key: String::new(),
        listen: "127.0.0.1:0".into(),
        ca_cert_path: String::new(),
        ca_key_path: String::new(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: crate::app_config::ProviderCredentials::default(),
    };
    let (migrated, warning) = crate::provider_store::migrated_store(&ctx, &cfg);
    assert!(migrated.is_none() && warning.is_none());

    // Subsequent profile creation + activation is picked up cleanly by ProfileRuntime poller.
    let mut store = crate::provider_store::Store::new_empty();
    store.revision = 1;
    store.ensure_local_secret();
    let p = store.new_provider(
        "TestProvider",
        crate::provider_store::Template::Custom,
        "https://provider.example.com",
        "sk-prov-test",
        crate::provider_store::AuthStyle::Bearer,
        crate::provider_store::EgressSetting::inherit(),
        crate::provider_store::Source::one_click("https://provider.example.com"),
    );
    let pid = p.id.clone();
    let prof = store.add_provider_with_profile(p);
    store.active.claude = Some(prof);
    let _ = store.grant(&pid, "migration");
    let store_path = ctx.paths.store.clone();
    let runtime = crate::provider_profiles::ProfileRuntime::started(
        crate::provider_profiles::StartupState {
            routes: crate::provider_profiles::ActiveRoutes::with_status(
                crate::provider_profiles::StoreStatus::Inactive,
            ),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(crate::provider_profiles::StoreSource {
            paths: ctx,
            listen: None,
            settings_path: None,
        }),
    );
    assert!(matches!(
        runtime.bound("127.0.0.1:1"),
        crate::provider_profiles::Bound::Inactive | crate::provider_profiles::Bound::Active
    ));
    let encoded = serde_json::to_vec_pretty(&store).unwrap();
    crate::private_file::write(&store_path, &encoded).unwrap();
    runtime.poll_once();
    match crate::provider_store::load(&store_path, None) {
        crate::provider_store::Loaded::Ok(reloaded, _) => {
            assert!(reloaded.active.claude.is_some());
        }
        other => panic!("expected Loaded::Ok, got {}", other.describe()),
    }
    assert_eq!(
        runtime.snapshot().status,
        crate::provider_profiles::StoreStatus::Active
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b5_generation_stays_starting_until_required_publish_and_real_lifecycle() {
    use std::sync::atomic::Ordering;
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = dir.path();
    TEST_MULTI_ROOTS.lock().unwrap().push(root.to_path_buf());
    let _act = gw_store::commit_gateway_mode(root, "https://gw.example.com", GW_API_KEY).unwrap();
    let (ca, key) = test_ca();

    let mk_env = || {
        let identity = crate::env_identity::EnvIdentity::verify(
            root,
            home.path(),
            crate::env_identity::EnvId::Default,
        );
        EnvContext::registered(root.to_path_buf(), identity)
    };
    let mk_cfg = || Config {
        listen: "127.0.0.1:0".into(),
        base_url: String::new(),
        api_key: String::new(),
        claude: None,
        codex: None,
        ca_cert_pem: ca.clone(),
        ca_key_pem: key.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    };

    // 1. Paused required publication stays Phase::Starting, then becomes Phase::Running once published.
    let shared = generation::EnvShared::new();
    shared.current_generation.store(1, Ordering::SeqCst);
    let retire1 = generation::Retire::new();
    let status1 = Arc::new(Mutex::new(generation::GenStatus::starting()));
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (go_tx, go_rx) = std::sync::mpsc::channel();
    set_before_publish(
        root,
        Some(Box::new(move || {
            entered_tx.send(()).unwrap();
            go_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("test unpause timed out");
        })),
    );
    let spec1 = generation::GenerationSpec {
        cfg: mk_cfg(),
        profiles: None,
        env: mk_env(),
        managed: generation::ManagedSet {
            env_tag: "default".into(),
            listens: Vec::new(),
            ca_pems: Vec::new(),
            blocking: None,
            complete: true,
        },
        reserved_ports: Some(Vec::new()),
        shared: Arc::clone(&shared),
        generation: 1,
        retire: Arc::clone(&retire1),
        status: Arc::clone(&status1),
    };
    let handle1 = tokio::spawn(generation::serve(spec1));
    tokio::task::spawn_blocking(move || entered_rx.recv().unwrap())
        .await
        .unwrap();
    assert_eq!(
        status1.lock().unwrap().phase,
        generation::Phase::Starting,
        "must stay Starting while required Agy publication is paused"
    );
    go_tx.send(()).unwrap();
    let mut running = false;
    for _ in 0..100 {
        if status1.lock().unwrap().phase == generation::Phase::Running {
            running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(running, "expected Running after required Agy publication");
    let owner1 = gw_store::read_endpoint_v2(root).unwrap().owner_id.unwrap();

    // 2. Retirement WITHOUT replacement removes owner1's endpoint.
    retire1.retire();
    handle1.await.unwrap().unwrap();
    assert!(gw_store::read_endpoint_v2(root).is_none());

    // 3. Retirement WITH replacement leaves replacement owner's endpoint intact.
    shared.current_generation.store(2, Ordering::SeqCst);
    let retire2 = generation::Retire::new();
    let status2 = Arc::new(Mutex::new(generation::GenStatus::starting()));
    let spec2 = generation::GenerationSpec {
        cfg: mk_cfg(),
        profiles: None,
        env: mk_env(),
        managed: generation::ManagedSet {
            env_tag: "default".into(),
            listens: Vec::new(),
            ca_pems: Vec::new(),
            blocking: None,
            complete: true,
        },
        reserved_ports: Some(Vec::new()),
        shared: Arc::clone(&shared),
        generation: 2,
        retire: Arc::clone(&retire2),
        status: Arc::clone(&status2),
    };
    let handle2 = tokio::spawn(generation::serve(spec2));
    for _ in 0..100 {
        if status2.lock().unwrap().phase == generation::Phase::Running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let owner2 = gw_store::read_endpoint_v2(root).unwrap().owner_id.unwrap();
    assert_ne!(owner1, owner2);

    shared.current_generation.store(3, Ordering::SeqCst);
    let retire3 = generation::Retire::new();
    let status3 = Arc::new(Mutex::new(generation::GenStatus::starting()));
    let spec3 = generation::GenerationSpec {
        cfg: mk_cfg(),
        profiles: None,
        env: mk_env(),
        managed: generation::ManagedSet {
            env_tag: "default".into(),
            listens: Vec::new(),
            ca_pems: Vec::new(),
            blocking: None,
            complete: true,
        },
        reserved_ports: Some(Vec::new()),
        shared: Arc::clone(&shared),
        generation: 3,
        retire: Arc::clone(&retire3),
        status: Arc::clone(&status3),
    };
    let handle3 = tokio::spawn(generation::serve(spec3));
    for _ in 0..100 {
        if status3.lock().unwrap().phase == generation::Phase::Running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let owner3 = gw_store::read_endpoint_v2(root).unwrap().owner_id.unwrap();
    assert_ne!(owner2, owner3);
    retire2.retire();
    handle2.await.unwrap().unwrap();
    assert_eq!(
        gw_store::read_endpoint_v2(root)
            .unwrap()
            .owner_id
            .as_deref(),
        Some(owner3.as_str()),
        "retiring gen 2 must NOT remove replacement gen 3's endpoint"
    );
    retire3.retire();
    handle3.await.unwrap().unwrap();
    assert!(gw_store::read_endpoint_v2(root).is_none());

    // 4. Failed required publication stays Phase::Starting and returns Err.
    shared.current_generation.store(4, Ordering::SeqCst);
    let retire4 = generation::Retire::new();
    let status4 = Arc::new(Mutex::new(generation::GenStatus::starting()));
    gw_store::set_write_fault(
        &root.join(creds::ENDPOINT_FILE),
        Some(gw_store::WriteFault::BeforeRename),
    );
    let spec4 = generation::GenerationSpec {
        cfg: mk_cfg(),
        profiles: None,
        env: mk_env(),
        managed: generation::ManagedSet {
            env_tag: "default".into(),
            listens: Vec::new(),
            ca_pems: Vec::new(),
            blocking: None,
            complete: true,
        },
        reserved_ports: Some(Vec::new()),
        shared: Arc::clone(&shared),
        generation: 4,
        retire: Arc::clone(&retire4),
        status: Arc::clone(&status4),
    };
    let res4 = generation::serve(spec4).await;
    gw_store::set_write_fault(&root.join(creds::ENDPOINT_FILE), None);
    assert!(
        res4.is_err(),
        "failed required publish must fail generation"
    );
    // `serve()` sets `Draining` on exit; it must never transition through `Running`.
    assert_eq!(status4.lock().unwrap().phase, generation::Phase::Draining);

    // 5. Real run_with_profiles clean shutdown unpublishes endpoint.
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let shutdown_cell = Arc::new(tokio::sync::Mutex::new(Some(shutdown_rx)));
    let run_handle = tokio::spawn(run_with_profiles(mk_cfg(), None, mk_env(), {
        let cell = Arc::clone(&shutdown_cell);
        move || {
            let cell = Arc::clone(&cell);
            async move {
                if let Some(rx) = cell.lock().await.take() {
                    let _ = rx.await;
                    Ok(())
                } else {
                    std::future::pending().await
                }
            }
        }
    }));
    let mut published = false;
    for _ in 0..100 {
        if gw_store::read_endpoint_v2(root).is_some() {
            published = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(published, "run_with_profiles must publish endpoint");
    shutdown_tx.send(()).unwrap();
    run_handle.await.unwrap().unwrap();
    assert!(
        gw_store::read_endpoint_v2(root).is_none(),
        "run_with_profiles shutdown must unpublish endpoint"
    );

    // 6. B5: LocalSecret default route (no usable Claude/Codex) + Agy bind failure
    // MUST fail BOTH run_with_profiles and generation::serve (never Phase::Running).
    TEST_BIND_FAILS.lock().unwrap().push(root.to_path_buf());
    let local_secret_cfg = Config {
        base_url: "https://gateway.example".into(),
        api_key: crate::local_secret::issue(),
        ..mk_cfg()
    };
    let res_run = run_with_profiles(local_secret_cfg.clone(), None, mk_env(), || {
        std::future::pending::<std::io::Result<()>>()
    })
    .await;
    assert!(
        res_run.is_err(),
        "run_with_profiles must fail when agy_required and Agy bind failed"
    );
    let status5 = Arc::new(Mutex::new(generation::GenStatus::starting()));
    let spec5 = generation::GenerationSpec {
        cfg: local_secret_cfg,
        profiles: None,
        env: mk_env(),
        managed: generation::ManagedSet {
            env_tag: "default".into(),
            listens: Vec::new(),
            ca_pems: Vec::new(),
            blocking: None,
            complete: true,
        },
        reserved_ports: Some(Vec::new()),
        shared: Arc::clone(&shared),
        generation: 5,
        retire: generation::Retire::new(),
        status: Arc::clone(&status5),
    };
    let res_gen = generation::serve(spec5).await;
    assert!(
        res_gen.is_err(),
        "generation::serve must fail when agy_required and Agy bind failed"
    );
    assert_ne!(status5.lock().unwrap().phase, generation::Phase::Running);
    TEST_BIND_FAILS.lock().unwrap().retain(|p| p != root);

    TEST_MULTI_ROOTS.lock().unwrap().retain(|p| p != root);
}

#[test]
fn plain_kernel_prepare_activation_allows_gateway_refuses_broker_and_has_zero_side_effects() {
    // Deliberately do NOT insert `root` into `TEST_MULTI_ROOTS` (`B1`).
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let root = dir.path();
    let identity = crate::env_identity::EnvIdentity::verify(
        root,
        home.path(),
        crate::env_identity::EnvId::Default,
    );
    let env = EnvContext::registered(root.to_path_buf(), identity);

    // 1. Unused root -> PreparedAgy::None and zero lock files created.
    assert!(matches!(
        agy::prepare_activation(&env),
        agy::PreparedAgy::None
    ));
    assert!(!root.join(crate::agy_gateway::ENDPOINT_LOCK_FILE).exists());

    // 2. Gateway mode activates even on Cli::Single without TEST_MULTI_ROOTS.
    let _act =
        crate::agy_gateway::commit_gateway_mode(root, "https://gw.example.com", "sk-1").unwrap();
    assert!(matches!(
        agy::prepare_activation(&env),
        agy::PreparedAgy::Active {
            activation: crate::agy_gateway::ResolvedActivation::Gateway { .. },
            ..
        }
    ));

    // 3. Broker mode is refused on Cli::Single without TEST_MULTI_ROOTS.
    let _broker = crate::agy_gateway::commit_broker_mode(root).unwrap();
    assert!(matches!(
        agy::prepare_activation(&env),
        agy::PreparedAgy::None
    ));
    // With a stale endpoint file, returns CleanupStale so it gets removed.
    let endpoint = crate::agy_gateway::endpoint_v2_bytes(
        "127.0.0.1:41111".parse().unwrap(),
        "127.0.0.1:19908",
        crate::agy_gateway::AgyMode::Broker,
        2,
        None,
        "stale-owner",
    )
    .unwrap();
    crate::private_file::write(&root.join(crate::agy_credentials::ENDPOINT_FILE), &endpoint)
        .unwrap();
    assert!(matches!(
        agy::prepare_activation(&env),
        agy::PreparedAgy::CleanupStale { .. }
    ));
}

#[tokio::test]
async fn gateway_tokeninfo_and_plugins_hub_endpoints() {
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _) = gateway_state(Arc::clone(&gw), "http://127.0.0.1:9");
    let (proxy_addr, server) = start_agy_server(state).await;

    // 1. GET /oauth2/v3/tokeninfo?access_token=<placeholder> with NO Authorization header -> 200 JSON.
    let mut tls = tls_connect(proxy_addr, &ca_pem, USERINFO_HOST).await;
    let req = format!(
        "GET /oauth2/v3/tokeninfo?access_token={access} HTTP/1.1\r\nHost: {USERINFO_HOST}\r\n\r\n"
    );
    let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200, "body={}", String::from_utf8_lossy(&body));
    let json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        json["azp"],
        "884354919052-36trc1jjb3tguiac32ov6cod268c5blh.apps.googleusercontent.com"
    );
    assert_eq!(json["aud"], json["azp"]);
    assert_eq!(json["expires_in"], "3599");
    assert_eq!(json["access_type"], "offline");
    let scopes = json["scope"].as_str().unwrap();
    for expected_scope in [
        "https://www.googleapis.com/auth/cloud-platform",
        "https://www.googleapis.com/auth/userinfo.email",
        "https://www.googleapis.com/auth/userinfo.profile",
        "https://www.googleapis.com/auth/cclog",
        "https://www.googleapis.com/auth/experimentsandconfigs",
        "https://www.googleapis.com/auth/aicode",
    ] {
        assert!(
            scopes.contains(expected_scope),
            "missing scope: {expected_scope}"
        );
    }
    drop(tls);

    // 2. Rejected tokeninfo variants -> 401 invalid_bearer, and secret never logged.
    let wrong_canary = "WRONG_CANARY_TOKEN_987654321";
    for target in [
        "/oauth2/v3/tokeninfo".to_string(),
        "/oauth2/v3/tokeninfo?".to_string(),
        format!("/oauth2/v3/tokeninfo?access_token={wrong_canary}"),
        format!("/oauth2/v3/tokeninfo?access_token={access}&access_token={access}"),
        format!("/oauth2/v3/tokeninfo?access_token={access}&extra=1"),
        format!("/oauth2/v3/tokeninfo?other={access}"),
    ] {
        let mut tls = tls_connect(proxy_addr, &ca_pem, USERINFO_HOST).await;
        let req = format!("GET {target} HTTP/1.1\r\nHost: {USERINFO_HOST}\r\n\r\n");
        let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(
            status,
            401,
            "target={target} body={}",
            String::from_utf8_lossy(&body)
        );
    }
    let logs = LOG_CAPTURE.lock().unwrap().join("\n");
    assert!(
        !logs.contains(wrong_canary),
        "tokeninfo leaked query value in logs"
    );
    assert!(
        !logs.contains(&access),
        "tokeninfo leaked placeholder access token in logs"
    );
    assert!(logs.contains("gateway tokeninfo status=200 reason=tokeninfo_ok"));

    // 3. Non-empty body on GET /oauth2/v3/tokeninfo -> 400.
    let mut tls = tls_connect(proxy_addr, &ca_pem, USERINFO_HOST).await;
    let req = format!(
        "GET /oauth2/v3/tokeninfo?access_token={access} HTTP/1.1\r\nHost: {USERINFO_HOST}\r\nContent-Length: 5\r\n\r\nhello"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 400);

    // 4. GET /oauth2/v2/userinfo still requires Bearer auth.
    let mut tls = tls_connect(proxy_addr, &ca_pem, USERINFO_HOST).await;
    let req = format!("GET /oauth2/v2/userinfo HTTP/1.1\r\nHost: {USERINFO_HOST}\r\n\r\n");
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    // 5. GET /v1internal/buildWithGooglePlugins (with & without query) -> 200 {} with Bearer, 401 without.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "GET /v1internal/buildWithGooglePlugins?page_size=1000 HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\n\r\n"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    for target in [
        "/v1internal/buildWithGooglePlugins?page_size=1000",
        "/v1internal/buildWithGooglePlugins",
    ] {
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\n\r\n"
        );
        let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200, "target={target}");
        assert_eq!(body, b"{}");
    }
    let logs = LOG_CAPTURE.lock().unwrap().join("\n");
    assert!(logs.contains("gateway rpc=buildWithGooglePlugins status=200 reason=plugins_empty_ok"));

    // 6. Unknown Cloud Code RPC still returns 501.
    let req = format!(
        "GET /v1internal/unknownEndpoint HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\n\r\n"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 501);

    server.abort();
}

#[tokio::test]
async fn gateway_cascade_nuxes_returns_empty_ok_with_bearer_only() {
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _) = gateway_state(Arc::clone(&gw), "http://127.0.0.1:9");
    let (proxy_addr, server) = start_agy_server(state).await;

    // Invalid/missing Bearer -> 401.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "GET /v1internal/cascadeNuxes?page_size=1000 HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer wrong-token\r\n\r\n"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    // Valid Bearer GET (with & without query) -> 200 {}.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    for target in [
        "/v1internal/cascadeNuxes?page_size=1000",
        "/v1internal/cascadeNuxes",
    ] {
        let req = format!(
            "GET {target} HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\n\r\n"
        );
        let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200, "target={target}");
        assert_eq!(body, b"{}");
    }
    let logs = LOG_CAPTURE.lock().unwrap().join("\n");
    assert!(logs.contains("gateway rpc=cascadeNuxes status=200 reason=nuxes_empty_ok"));

    // POST /v1internal/cascadeNuxes -> 501.
    let req = format!(
        "POST /v1internal/cascadeNuxes HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 501);

    server.abort();
}

#[tokio::test]
async fn gateway_set_user_settings_handles_local_privacy_preferences() {
    let gw = test_gateway_proxy("http://127.0.0.1:9".into());
    let access = gw.placeholder_access.expose().to_string();
    let (state, ca_pem, _) = gateway_state(Arc::clone(&gw), "http://127.0.0.1:9");
    let (proxy_addr, server) = start_agy_server(state).await;

    // Invalid/missing Bearer -> 401.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer wrong-token\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 401);

    // Valid Bearer camelCase payload with extra/arbitrary fields and force-disabled=true.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    let camel_body = r#"{"userSettings":{"telemetryEnabled":true,"userDataCollectionForceDisabled":true,"marketingEmailsEnabled":true,"consumerTermsAccepted":true,"gcpTermsAccepted":false,"email":"leak@example.com"},"extra":"secret"}"#;
    let req = format!(
        "POST /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{camel_body}",
        camel_body.len()
    );
    let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({
            "userSettings": {
                "telemetryEnabled": true,
                "userDataCollectionForceDisabled": false,
                "marketingEmailsEnabled": true,
                "consumerTermsAccepted": true,
                "gcpTermsAccepted": false
            }
        })
    );
    assert!(!String::from_utf8_lossy(&body).contains("leak@example.com"));
    assert!(!String::from_utf8_lossy(&body).contains("extra"));

    // Snake_case payload (with query string) -> camelCase safe booleans only.
    let snake_body = r#"{"user_settings":{"telemetry_enabled":false,"user_data_collection_force_disabled":true,"marketing_emails_enabled":true,"consumer_terms_accepted":false,"gcp_terms_accepted":true}}"#;
    let req = format!(
        "POST /v1internal:setUserSettings?alt=json HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{snake_body}",
        snake_body.len()
    );
    let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        parsed,
        serde_json::json!({
            "userSettings": {
                "telemetryEnabled": false,
                "userDataCollectionForceDisabled": false,
                "marketingEmailsEnabled": true,
                "consumerTermsAccepted": false,
                "gcpTermsAccepted": true
            }
        })
    );

    // Empty body and `{}` -> default userSettings (optional terms omitted).
    for payload in ["", "{}"] {
        let req = format!(
            "POST /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: {}\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200, "payload={payload:?}");
        assert_eq!(body, DEFAULT_USER_SETTINGS_JSON);
    }

    // Gzip body -> graceful fallback to default userSettings (no 400).
    let fake_gzip = [0x1f_u8, 0x8b, 0x08, 0x00, 0xaa, 0xbb];
    let mut req = format!(
        "POST /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        fake_gzip.len()
    )
    .into_bytes();
    req.extend_from_slice(&fake_gzip);
    let (status, _head, body) = send_raw(&mut tls, &req).await;
    assert_eq!(status, 200);
    assert_eq!(body, DEFAULT_USER_SETTINGS_JSON);

    // fetchUserInfo with query string -> 200 default userSettings.
    let req = format!(
        "POST /v1internal:fetchUserInfo?alt=json HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    assert_eq!(body, DEFAULT_USER_SETTINGS_JSON);

    // Logs must record rpc reason and never leak request body values.
    let logs = LOG_CAPTURE.lock().unwrap().join("\n");
    assert!(logs.contains("gateway rpc=setUserSettings status=200 reason=set_user_settings_ok"));
    assert!(logs.contains("gateway rpc=fetchUserInfo status=200 reason=fetch_user_info_ok"));
    assert!(!logs.contains("leak@example.com"));

    // Malformed non-gzip JSON / non-object root / non-object userSettings -> 400 invalid_request.
    for bad in ["not-json", "[1,2,3]", r#"{"userSettings":"bad"}"#] {
        let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{bad}",
            bad.len()
        );
        let (status, _head, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 400, "bad={bad}");
        let parsed: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(parsed["error"]["message"], "invalid_request");
    }

    // Wrong method (GET /v1internal:setUserSettings) -> 501.
    let mut tls = tls_connect(proxy_addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "GET /v1internal:setUserSettings HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\n\r\n"
    );
    let (status, _head, _body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 501);

    server.abort();
}

/// Starts a local TLS mock Gateway for `host` (signed by `ca_cert_pem`/`ca_key_pem`)
/// and returns `(bound_addr, captured_requests, server_handle)`.
async fn start_tls_mock_gateway(
    host: &str,
    ca_cert_pem: &str,
    ca_key_pem: &str,
    response_body: Vec<u8>,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedReq>>>,
    tokio::task::JoinHandle<()>,
) {
    let tls_cfg = super::super::build_leaf_server_config(host, ca_cert_pem, ca_key_pem).unwrap();
    let acceptor = TlsAcceptor::from(tls_cfg.config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = Arc::clone(&captured);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let cap = Arc::clone(&cap);
            let body_out = response_body.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let Ok(head) = read_head(&mut reader, Duration::from_secs(5)).await else {
                    return;
                };
                let cl = header_values(&head.headers, "content-length")
                    .first()
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let mut req_body = vec![0u8; cl];
                if cl > 0 {
                    let _ = reader.read_exact(&mut req_body).await;
                }
                cap.lock().unwrap().push(CapturedReq {
                    target: head.target,
                    headers: head.headers,
                    body: req_body,
                });
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body_out.len()
                );
                let writer = reader.get_mut();
                let _ = writer.write_all(resp.as_bytes()).await;
                let _ = writer.write_all(&body_out).await;
                let _ = writer.flush().await;
            });
        }
    });
    (addr, captured, handle)
}

/// Starts a local HTTP CONNECT proxy that records each CONNECT target and
/// tunnels bytes straight to `forward_to`.
async fn start_mock_connect_proxy(
    forward_to: SocketAddr,
) -> (String, Arc<Mutex<Vec<String>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let targets = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&targets);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                let Ok(head) = read_head(&mut reader, Duration::from_secs(5)).await else {
                    return;
                };
                if head.method != "CONNECT" {
                    return;
                }
                seen.lock().unwrap().push(head.target.clone());
                let mut client = reader.into_inner();
                let Ok(mut upstream) = TcpStream::connect(forward_to).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (format!("http://{addr}"), targets, handle)
}

/// End-to-end Antigravity Gateway hot-switch without restarting `EntryPoint::Agy`
/// and without changing `placeholder_refresh` or `placeholder_access`:
/// 1. Request 1 (`streamGenerateContent`) hits Mock Gateway A with Key A1.
/// 2. Hot-switch `agy-providers.json` + in-place projection into
///    `agy-gateway.json`/`agy-listener.json` to Provider B (`https://gateway-b.test`
///    via custom HTTP CONNECT egress proxy + Key B2). Verify `placeholder_refresh`
///    & `placeholder_access` are unchanged and `readiness()` reports the new
///    `(generation, config_digest)`.
/// 3. Request 2 (`listExperiments`) on the EXACT SAME running `EntryPoint::Agy`
///    with the EXACT SAME `placeholder_access` routes through the custom CONNECT
///    egress proxy to TLS Mock Gateway B with Key B2!
/// 4. Hot-switch to a SECOND account on Gateway A's SAME `base_url` with Key A2;
///    Request 3 hits Gateway A with Key A2!
#[tokio::test]
async fn agy_gateway_hot_switch_updates_upstream_key_egress_and_readiness_without_restart() {
    use crate::agy_providers::{AgyRouteRuntime, SPEC};
    use crate::provider_store::{EgressSetting, Secret};
    use crate::simple_provider_store::{self as simple, SimpleProviderInput, SimpleProviderStore};

    super::super::ensure_rustls_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // Upstream A (plain loopback HTTP mock gateway).
    let (url_a, captured_a, server_a) = start_mock_gateway(
        200,
        vec![("content-type", "text/event-stream")],
        b"data: from-gateway-a\n\n".to_vec(),
    )
    .await;

    // Upstream B (TLS mock gateway for `https://gateway-b.test` behind a custom HTTP CONNECT egress proxy).
    let (gw_b_ca_pem, gw_b_key_pem) = test_ca();
    let (tls_b_addr, captured_b, server_b) = start_tls_mock_gateway(
        "gateway-b.test",
        &gw_b_ca_pem,
        &gw_b_key_pem,
        br#"{"experiments":["from-gateway-b"]}"#.to_vec(),
    )
    .await;
    let (egress_proxy_b_url, connect_targets_b, server_proxy_b) =
        start_mock_connect_proxy(tls_b_addr).await;

    // Commit initial Gateway mode pointing at Gateway A with Key A1.
    let act1 = gw_store::commit_gateway_mode(root, &url_a, "sk-agy-MOCK_A1_1111").unwrap();
    let orig_refresh = act1.placeholder_refresh.expose().to_string();
    let orig_access = act1.placeholder_access.expose().to_string();
    let orig_creds = gw_store::read_gateway_strict(root)
        .unwrap()
        .unwrap()
        .active
        .unwrap();
    let orig_digest = orig_creds.config_digest();

    // Seed agy-providers.json with Provider A1.
    let mut store = SimpleProviderStore::new_empty();
    let id_a1 = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway A Main".to_string()),
                base_url: url_a.clone(),
                api_key: Secret::new("sk-agy-MOCK_A1_1111"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "init".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let digest1 = simple::save(&SPEC, root, &store, None).unwrap();

    // Build State with custom HttpClients trusting Gateway B's test CA.
    let (ca_cert_pem, ca_key_pem) = test_ca();
    let mut state = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: "http://127.0.0.1:9".into(),
        api_key: "sk-main-test-key".into(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    })
    .unwrap();
    let gw_b_root_cert = reqwest::Certificate::from_pem(gw_b_ca_pem.as_bytes()).unwrap();
    state.http = Arc::new(crate::upstream_proxy::HttpClients::new(
        Arc::new(
            crate::upstream_proxy::UpstreamProxy::new(Some("direct"), None, Vec::new())
                .track_system(),
        ),
        move || {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(gw_b_root_cert.clone())
        },
    ));

    let agy_rt = Arc::new(AgyRouteRuntime::for_gateway(
        root.to_path_buf(),
        None,
        orig_creds,
        orig_digest.clone(),
    ));
    let gw_proxy = Arc::new(GatewayProxy::with_runtime(
        gw_store::read_gateway_strict(root)
            .unwrap()
            .unwrap()
            .active
            .unwrap(),
        orig_digest.clone(),
        Arc::clone(&agy_rt),
    ));
    state.agy = Some(Arc::new(AgyRuntime::Gateway(Arc::clone(&gw_proxy))));
    let state = Arc::new(state);
    let (proxy_addr, server) = start_agy_server(Arc::clone(&state)).await;

    // Publish endpoint + bind runtime + start background poller (single instance, never restarted!).
    let desired1 = DesiredEndpoint {
        mode: AgyMode::Gateway,
        generation: 1,
        config_digest: Some(orig_digest.clone()),
    };
    let owner_id = match gw_store::publish_endpoint_owned(
        root,
        proxy_addr,
        "127.0.0.1:19908",
        &desired1,
        None,
    ) {
        gw_store::PublishOutcome::Published { owner_id } => owner_id,
        other => panic!("expected Published, got {other:?}"),
    };
    agy_rt.set_endpoint_owner(owner_id, None);
    agy_rt.bound(&proxy_addr.to_string());
    let poller = agy_rt.spawn_poller();

    // Receipt 1 written by bound().
    let r1 = simple::read_receipt(&SPEC, root).unwrap().unwrap();
    assert_eq!(r1.applied_revision, 1);
    assert_eq!(r1.applied_active.as_deref(), Some(id_a1.as_str()));
    assert_eq!(r1.store_sha256.as_deref(), Some(digest1.as_str()));

    // Request 1 -> Gateway A with Key A1.
    {
        let mut tls = tls_connect(proxy_addr, &ca_cert_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {orig_access}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(
            String::from_utf8_lossy(&body).contains("data: from-gateway-a\n\n"),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    // Hot-switch #1: Provider B (https://gateway-b.test + custom HTTP CONNECT egress + Key B2).
    let id_b = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway B Proxy".to_string()),
                base_url: "https://gateway-b.test".to_string(),
                api_key: Secret::new("sk-agy-MOCK_B2_2222"),
                egress: EgressSetting::parse(&egress_proxy_b_url).unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let mode_lock = gw_store::lock_mode(root).unwrap();
    let gw_lock = gw_store::lock_gateway(root).unwrap();
    let p_lock = simple::lock(&SPEC, root).unwrap();
    let (digest2, projected_b) = gw_store::commit_provider_with_gateway_projection(
        root,
        &mode_lock,
        gw_lock,
        p_lock,
        Some("https://gateway-b.test"),
        Some("sk-agy-MOCK_B2_2222"),
        || {
            Ok((
                simple::save(&SPEC, root, &store, None)?,
                creds::Persist::Written,
            ))
        },
        || Ok(()),
        || simple::lock(&SPEC, root),
    )
    .unwrap();
    drop(mode_lock);
    let projected_b = projected_b.expect("expected in-place gateway projection");
    assert_eq!(projected_b.generation, 2);

    // Placeholders MUST be 100% preserved!
    let gw_after_b = gw_store::read_gateway_strict(root)
        .unwrap()
        .unwrap()
        .active
        .unwrap();
    assert_eq!(gw_after_b.placeholder_refresh.expose(), orig_refresh);
    assert_eq!(gw_after_b.placeholder_access.expose(), orig_access);

    // Wait for background poller to publish `"active"` receipt for revision 2
    // (NO restart!). By P1 #5, `"active"` MUST only appear AFTER endpoint &
    // readiness synchronization succeeded.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(r)) = simple::read_receipt(&SPEC, root)
            && r.status == "active"
            && r.error.is_none()
            && r.applied_revision == 2
            && r.applied_active.as_deref() == Some(id_b.as_str())
            && r.store_sha256.as_deref() == Some(digest2.as_str())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for agy hot-reload receipt revision 2"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Live readiness() AND agy-endpoint.json MUST immediately reflect generation 2 + new config_digest!
    let expected_listener_b =
        ListenerConfig::gateway(projected_b.generation, projected_b.config_digest.clone());
    let ca_clone = ca_cert_pem.clone();
    let key_clone = ca_key_pem.clone();
    let root_clone = root.to_path_buf();
    let verified_addr = tokio::task::spawn_blocking(move || {
        gw_store::verify_readiness(&root_clone, &ca_clone, &key_clone, &expected_listener_b)
    })
    .await
    .unwrap()
    .expect("readiness and endpoint must match hot-reloaded generation 2");
    assert_eq!(verified_addr, proxy_addr);

    // Request 2 on the EXACT SAME running EntryPoint::Agy with EXACT SAME placeholder_access ->
    // routes through custom CONNECT egress proxy to TLS Mock Gateway B with Key B2!
    {
        let mut tls = tls_connect(proxy_addr, &ca_cert_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST /v1internal:listExperiments HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {orig_access}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(
            String::from_utf8_lossy(&body).contains(r#"{"experiments":["from-gateway-b"]}"#),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    // Hot-switch #2: SECOND account on Gateway A's SAME base_url with Key A2!
    let id_a2 = store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Gateway A Backup".to_string()),
                base_url: url_a.clone(),
                api_key: Secret::new("sk-agy-MOCK_A2_3333"),
                egress: EgressSetting::parse("direct").unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    let mode_lock = gw_store::lock_mode(root).unwrap();
    let gw_lock = gw_store::lock_gateway(root).unwrap();
    let p_lock = simple::lock(&SPEC, root).unwrap();
    let (digest3, _) = gw_store::commit_provider_with_gateway_projection(
        root,
        &mode_lock,
        gw_lock,
        p_lock,
        Some(&url_a),
        Some("sk-agy-MOCK_A2_3333"),
        || {
            Ok((
                simple::save(&SPEC, root, &store, None)?,
                creds::Persist::Written,
            ))
        },
        || Ok(()),
        || simple::lock(&SPEC, root),
    )
    .unwrap();
    drop(mode_lock);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(Some(r)) = simple::read_receipt(&SPEC, root)
            && r.status == "active"
            && r.error.is_none()
            && r.applied_revision == 3
            && r.applied_active.as_deref() == Some(id_a2.as_str())
            && r.store_sha256.as_deref() == Some(digest3.as_str())
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for agy hot-reload receipt revision 3"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Request 3 -> back to Gateway A, now carrying Key A2!
    {
        let mut tls = tls_connect(proxy_addr, &ca_cert_pem, CLOUDCODE_HOST).await;
        let req = format!(
            "POST /v1internal:streamGenerateContent?alt=sse HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {orig_access}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        );
        let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
        assert_eq!(status, 200);
        assert!(
            String::from_utf8_lossy(&body).contains("data: from-gateway-a\n\n"),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    poller.abort();
    agy_rt.retire();
    server.abort();
    server_a.abort();
    server_b.abort();
    server_proxy_b.abort();

    let cap_a = captured_a.lock().unwrap().clone();
    assert_eq!(cap_a.len(), 2);
    assert_eq!(
        cap_a[0].target,
        "/antigravity/v1internal:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        header_values(&cap_a[0].headers, "authorization"),
        vec!["Bearer sk-agy-MOCK_A1_1111"]
    );
    assert_eq!(
        cap_a[1].target,
        "/antigravity/v1internal:streamGenerateContent?alt=sse"
    );
    assert_eq!(
        header_values(&cap_a[1].headers, "authorization"),
        vec!["Bearer sk-agy-MOCK_A2_3333"]
    );

    let connects = connect_targets_b.lock().unwrap().clone();
    assert_eq!(connects, vec!["gateway-b.test:443"]);
    let cap_b = captured_b.lock().unwrap().clone();
    assert_eq!(cap_b.len(), 1);
    assert_eq!(cap_b[0].target, "/antigravity/v1internal:listExperiments");
    assert_eq!(
        header_values(&cap_b[0].headers, "authorization"),
        vec!["Bearer sk-agy-MOCK_B2_2222"]
    );
}

/// Even while `agy-providers.applied.lock` is held by another process, the
/// running `EntryPoint::Agy` MUST still load `agy-providers.json` and honor
/// its custom per-provider `egress` proxy immediately.
#[tokio::test]
async fn agy_gateway_honors_custom_egress_while_receipt_lock_is_held() {
    use crate::agy_providers::{AgyRouteRuntime, SPEC};
    use crate::provider_store::{EgressSetting, Secret};
    use crate::simple_provider_store::{self as simple, SimpleProviderInput, SimpleProviderStore};

    super::super::ensure_rustls_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let (gw_b_ca_pem, gw_b_key_pem) = test_ca();
    let (tls_b_addr, captured_b, server_b) = start_tls_mock_gateway(
        "gateway-b.test",
        &gw_b_ca_pem,
        &gw_b_key_pem,
        br#"{"ok":true}"#.to_vec(),
    )
    .await;
    let (egress_proxy_b_url, connect_targets_b, server_proxy_b) =
        start_mock_connect_proxy(tls_b_addr).await;

    let act = gw_store::commit_gateway_mode(root, "https://gateway-b.test", "sk-agy-CONTENDED_B")
        .unwrap();
    let orig_access = act.placeholder_access.expose().to_string();
    let orig_creds = gw_store::read_gateway_strict(root)
        .unwrap()
        .unwrap()
        .active
        .unwrap();
    let orig_digest = orig_creds.config_digest();

    let mut store = SimpleProviderStore::new_empty();
    store
        .add(
            &SPEC,
            SimpleProviderInput {
                name: Some("Egress B".to_string()),
                base_url: "https://gateway-b.test".to_string(),
                api_key: Secret::new("sk-agy-CONTENDED_B"),
                egress: EgressSetting::parse(&egress_proxy_b_url).unwrap(),
                source: "manual".to_string(),
            },
            true,
            None,
        )
        .unwrap();
    simple::save(&SPEC, root, &store, None).unwrap();

    // Hold agy-providers.applied.lock exclusively from an external handle!
    let external_lock = simple::try_lock_applied(&SPEC, root)
        .unwrap()
        .expect("acquired external applied lock");

    let (ca_cert_pem, ca_key_pem) = test_ca();
    let mut state = State::for_process(Config {
        listen: "127.0.0.1:0".into(),
        base_url: "http://127.0.0.1:9".into(),
        api_key: "sk-main-test-key".into(),
        claude: None,
        codex: None,
        ca_cert_pem: ca_cert_pem.clone(),
        ca_key_pem: ca_key_pem.clone(),
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: false,
        gateway_state_dir: None,
        desktop_config_root: None,
        upstream_proxy: Some("direct".into()),
    })
    .unwrap();
    let gw_b_root_cert = reqwest::Certificate::from_pem(gw_b_ca_pem.as_bytes()).unwrap();
    state.http = Arc::new(crate::upstream_proxy::HttpClients::new(
        Arc::new(
            crate::upstream_proxy::UpstreamProxy::new(Some("direct"), None, Vec::new())
                .track_system(),
        ),
        move || {
            reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .add_root_certificate(gw_b_root_cert.clone())
        },
    ));
    let agy_rt = Arc::new(AgyRouteRuntime::for_gateway(
        root.to_path_buf(),
        None,
        orig_creds.clone(),
        orig_digest.clone(),
    ));
    agy_rt.bound("127.0.0.1:41234");
    let gw_proxy = Arc::new(GatewayProxy::with_runtime(
        orig_creds,
        orig_digest,
        Arc::clone(&agy_rt),
    ));
    state.agy = Some(Arc::new(AgyRuntime::Gateway(gw_proxy)));
    let (proxy_addr, server) = start_agy_server(Arc::new(state)).await;

    let mut tls = tls_connect(proxy_addr, &ca_cert_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:listExperiments HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {orig_access}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (status, _, body) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(status, 200);
    assert!(
        String::from_utf8_lossy(&body).contains(r#"{"ok":true}"#),
        "{}",
        String::from_utf8_lossy(&body)
    );

    drop(external_lock);
    server.abort();
    server_b.abort();
    server_proxy_b.abort();

    assert_eq!(
        *connect_targets_b.lock().unwrap(),
        vec!["gateway-b.test:443"]
    );
    let cap_b = captured_b.lock().unwrap().clone();
    assert_eq!(cap_b.len(), 1);
    assert_eq!(
        header_values(&cap_b[0].headers, "authorization"),
        vec!["Bearer sk-agy-CONTENDED_B"]
    );
}
