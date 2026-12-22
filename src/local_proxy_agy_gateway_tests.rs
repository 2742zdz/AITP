//! Comprehensive unit and in-process TLS tests for Antigravity Gateway Mode
//! (PR-A Plan v3: B2, B3, B5, B7, B8, B9, B11, N1, N2, N4).
use super::super::tests::test_ca;
use super::*;
use crate::agy_gateway::{self as gw_store, AgyMode, DesiredEndpoint, ListenerConfig};

const GW_API_KEY: &str = "sk-agy-gw-CANARY_secret_key_0123456789";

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
    let expected_gen = gw.generation;
    let expected_digest = gw.config_digest.clone();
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

    // fetchUserInfo -> 200 {}, writeTrajectoryAcls -> 501.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let (st, _, body) = send_raw(
        &mut tls,
        format!("POST /v1internal:fetchUserInfo HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}").as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(body, b"{}");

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
        generation: gw.generation,
        base_url: gw.base_url.clone(),
        api_key: gw.api_key.clone(),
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
                config_digest: gw.config_digest.clone(),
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

    // 4 MiB control boundary: declared overflow -> 413.
    let mut tls = tls_connect(addr, &ca_pem, CLOUDCODE_HOST).await;
    let req = format!(
        "POST /v1internal:loadCodeAssist HTTP/1.1\r\nHost: {CLOUDCODE_HOST}\r\nAuthorization: Bearer {access}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        GATEWAY_MAX_CONTROL_BYTES + 1
    );
    let (st, head, _) = send_raw(&mut tls, req.as_bytes()).await;
    assert_eq!(st, 413);
    assert!(head.to_ascii_lowercase().contains("connection: close"));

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
    let mock = tokio::spawn(async move {
        let Ok((stream, _)) = listener.accept().await else {
            return;
        };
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
    loop {
        match timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&buf[..n]),
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&raw);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("partial"), "{text}");
    // No trailing terminating chunk (0\r\n\r\n) and NO appended JSON error object!
    assert!(!text.contains("error"), "unexpected trailing error: {text}");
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
                    generation: gw.generation,
                    base_url: gw.base_url.clone(),
                    api_key: gw.api_key.clone(),
                    placeholder_refresh: gw.placeholder_refresh.clone(),
                    placeholder_access: gw.placeholder_access.clone(),
                    created_at: "2026-12-22T00:00:00Z".into(),
                },
                config_digest: gw.config_digest.clone(),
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

    // B6: Activation-state matrix cleans stale endpoints on missing, disabled, malformed, mismatched.
    for state_name in ["missing", "disabled", "malformed", "mismatched"] {
        let d = tempfile::tempdir().unwrap();
        let r = d.path();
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
            _ => unreachable!(),
        }
        gw_store::cleanup_stale_endpoint(r, None);
        assert!(
            gw_store::read_endpoint_v2(r).is_none(),
            "stale endpoint leaked for {state_name}"
        );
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
