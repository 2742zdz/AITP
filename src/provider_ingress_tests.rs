//! Provider profiles on the wire: the inbound credential check on the main
//! entry, the store statuses, outbound headers, legacy grants, the Claude
//! Desktop guard and per-provider egress. Mock gateways A and B record what
//! they receive; nothing leaves the machine.

use super::tests::test_ca;
use super::*;
use crate::provider_profiles::{ActiveRoutes, ProfileRuntime, StoreStatus};
use crate::provider_store::{
    AuthStyle, EgressSetting, LegacyGrant, Source, Store, Template, sha256_hex,
};

const KEY_A: &str = "sk-test-A-0001";
const KEY_B: &str = "sk-test-B-0001";

/// A gateway that answers every request 200 and records it.
struct Mock {
    url: String,
    seen: Arc<Mutex<Vec<IncomingRequest>>>,
}

async fn mock(name: &'static str) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Ok(request) = read_http_request(&mut reader).await {
                    recorded.lock().unwrap().push(request);
                    let body = format!("{{\"gw\":\"{name}\"}}");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if reader
                        .get_mut()
                        .write_all(response.as_bytes())
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    Mock { url, seen }
}

impl Mock {
    fn requests(&self) -> Vec<IncomingRequest> {
        self.seen.lock().unwrap().clone()
    }
}

fn provider(
    store: &mut Store,
    name: &str,
    url: &str,
    key: &str,
    auth: AuthStyle,
    egress: EgressSetting,
) -> (String, String) {
    let provider = store.new_provider(
        name,
        if auth == AuthStyle::SetupToken {
            Template::Official
        } else {
            Template::Custom
        },
        url,
        key,
        auth,
        egress,
        Source::manual(),
    );
    let id = provider.id.clone();
    let profile = store.add_provider_with_profile(provider);
    (id, profile)
}

fn grant(store: &mut Store, provider: &str, key: &str) {
    store.legacy_grants.push(LegacyGrant {
        provider: provider.to_string(),
        credential_sha256: sha256_hex(key.as_bytes()),
        created_at: "t".into(),
        reason: "migration".into(),
    });
}

fn new_store() -> Store {
    let mut store = Store::new_empty();
    store.revision = 1;
    store.ensure_local_secret();
    store
}

fn secret(store: &Store) -> String {
    store.local_secret.as_ref().unwrap().expose().to_string()
}

fn base_state(default_url: &str, desktop_root: Option<&std::path::Path>) -> State {
    State::for_process(config_with_ca(
        default_url,
        desktop_root,
        test_ca(),
        "127.0.0.1:0",
    ))
    .unwrap()
}

fn config_with_ca(
    default_url: &str,
    desktop_root: Option<&std::path::Path>,
    (ca_cert_pem, ca_key_pem): (String, String),
    listen: &str,
) -> Config {
    Config {
        listen: listen.to_string(),
        base_url: default_url.to_string(),
        api_key: "MOCK_DEFAULT_ROUTE_KEY".into(),
        claude: None,
        codex: None,
        ca_cert_pem,
        ca_key_pem,
        verbose: false,
        chatgpt_chat_passthrough: false,
        desktop_browser_use: true,
        gateway_state_dir: None,
        desktop_config_root: desktop_root.map(std::path::Path::to_path_buf),
        upstream_proxy: Some("direct".into()),
    }
}

fn with_routes(
    mut state: State,
    routes: ActiveRoutes,
    desktop_block: Option<String>,
) -> Arc<State> {
    state.profiles = Some(Arc::new(ProfileRuntime::new(routes, desktop_block)));
    Arc::new(state)
}

fn profile_state(store: &Store, default_url: &str) -> Arc<State> {
    store.validate(None).unwrap();
    with_routes(
        base_state(default_url, None),
        ActiveRoutes::from_store(store, false).unwrap(),
        None,
    )
}

/// One request over the managed TLS entry; the full response bytes.
async fn send(state: Arc<State>, entry: EntryPoint, request: impl AsRef<[u8]>) -> String {
    send_to(state, entry, "api.anthropic.com", request).await
}

async fn send_to(
    state: Arc<State>,
    entry: EntryPoint,
    host: &str,
    request: impl AsRef<[u8]>,
) -> String {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&state.ca_cert_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        handle_client_on(state, stream, peer, entry).await
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let name = rustls::pki_types::ServerName::try_from(host.to_string()).unwrap();
    let mut tls = connector.connect(name, stream).await.unwrap();
    tls.write_all(request.as_ref()).await.unwrap();
    let mut response = Vec::new();
    let result = timeout(Duration::from_secs(10), tls.read_to_end(&mut response))
        .await
        .unwrap();
    if let Err(error) = result {
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }
    let _ = task.await;
    String::from_utf8_lossy(&response).into_owned()
}

fn messages(headers: &[(&str, &str)], body: &str) -> String {
    let mut request = String::from(
        "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nConnection: close\r\n",
    );
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
    request
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn header<'a>(request: &'a IncomingRequest, name: &str) -> Vec<&'a str> {
    request
        .headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
        .collect()
}

/// No captured request carries the local secret anywhere.
fn assert_secret_stays(mocks: &[&Mock], secret: &str) {
    for mock in mocks {
        for request in mock.requests() {
            assert!(
                !request
                    .headers
                    .iter()
                    .any(|(_, value)| value.contains(secret))
                    && !String::from_utf8_lossy(&request.body).contains(secret),
                "the local secret reached {}",
                mock.url
            );
        }
    }
}

fn status(response: &str) -> u16 {
    response[9..12].parse().unwrap()
}

#[tokio::test]
async fn legacy_grant_stays_on_original_provider() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let mut store = new_store();
    let (pa, _) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let (_, profile_b) = provider(
        &mut store,
        "B",
        &b.url,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    grant(&mut store, &pa, KEY_A);
    store.active.claude = Some(profile_b);
    let state = profile_state(&store, &default.url);
    let response = send(
        Arc::clone(&state),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(KEY_A))], "{}"),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    assert!(response.contains(r#"{"gw":"A"}"#));
    let response = send(
        state,
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(&secret(&store)))], "{}"),
    )
    .await;
    assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    let [to_a] = a.requests().try_into().unwrap();
    assert_eq!(header(&to_a, "authorization"), [bearer(KEY_A)]);
    let [to_b] = b.requests().try_into().unwrap();
    assert_eq!(header(&to_b, "authorization"), [bearer(KEY_B)]);
    assert!(default.requests().is_empty());
    assert_secret_stays(&[&a, &b, &default], &secret(&store));
}

#[tokio::test]
async fn legacy_grant_of_b_never_reaches_active_a() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let mut store = new_store();
    let (_, profile_a) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let (pb, _) = provider(
        &mut store,
        "B",
        &b.url,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    grant(&mut store, &pb, KEY_B);
    store.active.claude = Some(profile_a);
    let state = profile_state(&store, &default.url);
    let response = send(
        Arc::clone(&state),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(KEY_B))], "{}"),
    )
    .await;
    assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    assert!(a.requests().is_empty(), "A must receive nothing");
    assert_eq!(header(&b.requests()[0], "authorization"), [bearer(KEY_B)]);
    // A stored credential without a grant is not a pass.
    let response = send(
        state,
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(KEY_A))], "{}"),
    )
    .await;
    assert_eq!(status(&response), 401, "{response}");
    assert!(a.requests().is_empty());
    assert_eq!(b.requests().len(), 1);
    assert!(default.requests().is_empty());
}

#[tokio::test]
async fn legacy_grant_invalid_after_key_change_or_delete() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let mut store = new_store();
    let (pa, _) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let (_, profile_b) = provider(
        &mut store,
        "B",
        &b.url,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    grant(&mut store, &pa, KEY_A);
    store.active.claude = Some(profile_b);
    // init with a new key for A: the old grant no longer matches.
    let mut changed = store.clone();
    changed.providers[0].credential = crate::provider_store::Secret::new("sk-test-A-0002");
    let response = send(
        profile_state(&changed, &default.url),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(KEY_A))], "{}"),
    )
    .await;
    assert_eq!(status(&response), 401, "{response}");
    // provider rm A: its grant goes with it.
    let mut removed = store.clone();
    removed.providers.retain(|p| p.id != pa);
    removed.profiles.retain(|p| p.tiers.default.provider != pa);
    removed.legacy_grants.clear();
    let response = send(
        profile_state(&removed, &default.url),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(KEY_A))], "{}"),
    )
    .await;
    assert_eq!(status(&response), 401, "{response}");
    assert!(a.requests().is_empty() && b.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn stored_credential_is_not_a_pass() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    for headers in [
        vec![("Authorization", bearer(KEY_A))],
        vec![("x-api-key", KEY_A.to_string())],
    ] {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&headers, "{}"),
        )
        .await;
        assert_eq!(status(&response), 401, "{response}");
    }
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn both_auth_kinds_rejected() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (pa, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    grant(&mut store, &pa, KEY_A);
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    for headers in [
        vec![
            ("Authorization", bearer(&secret)),
            ("x-api-key", KEY_A.to_string()),
        ],
        vec![
            ("Authorization", bearer(&secret)),
            ("Authorization", bearer(&secret)),
        ],
        vec![
            ("x-api-key", KEY_A.to_string()),
            ("X-Api-Key", KEY_A.to_string()),
        ],
    ] {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&headers, "{}"),
        )
        .await;
        assert_eq!(status(&response), 401, "{response}");
        assert!(response.contains("重复或冲突"), "{response}");
    }
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn r1_messages_name_the_variable() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    let unknown = "sk-test-from-the-shell";
    for (headers, variable) in [
        (
            vec![("x-api-key", unknown.to_string())],
            "ANTHROPIC_API_KEY",
        ),
        (
            vec![("Authorization", bearer(unknown))],
            "ANTHROPIC_AUTH_TOKEN",
        ),
        (
            vec![
                ("Authorization", bearer(unknown)),
                (
                    "anthropic-beta",
                    "claude-code-20250219,oauth-2025-04-20".to_string(),
                ),
            ],
            "CLAUDE_CODE_OAUTH_TOKEN",
        ),
    ] {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&headers, "{}"),
        )
        .await;
        assert_eq!(status(&response), 401, "{response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("content-type: application/json")
        );
        let body: Value = serde_json::from_str(response.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["type"], "error");
        assert_eq!(body["error"]["type"], "authentication_error");
        let message = body["error"]["message"].as_str().unwrap();
        assert!(
            message.contains(&format!(
                "可能被环境变量 {variable} 覆盖，请检查启动 Claude Code 的环境"
            )),
            "{message}"
        );
        assert!(!message.contains(unknown));
    }
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn diagnosis_never_changes_authorization() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (pa, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    grant(&mut store, &pa, KEY_A);
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    // The secret as Bearer is accepted with or without the OAuth beta, and a
    // granted key in either header kind is accepted.
    for (headers, expected) in [
        (vec![("Authorization", bearer(&secret))], 200),
        (
            vec![
                ("Authorization", bearer(&secret)),
                ("anthropic-beta", "oauth-2025-04-20".into()),
            ],
            200,
        ),
        (vec![("x-api-key", KEY_A.to_string())], 200),
        (vec![("Authorization", bearer(KEY_A))], 200),
        // Controller decision (spec N1): the local secret is accepted only
        // as a Bearer token.
        (vec![("x-api-key", secret.clone())], 401),
    ] {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&headers, "{}"),
        )
        .await;
        assert_eq!(status(&response), expected, "{headers:?}: {response}");
    }
    assert_eq!(a.requests().len(), 4);
    for request in a.requests() {
        assert_eq!(header(&request, "authorization"), [bearer(KEY_A)]);
        assert!(header(&request, "x-api-key").is_empty());
    }
    assert_secret_stays(&[&a, &default], &secret);
}

#[tokio::test]
async fn oversize_credential_401() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let long = "k".repeat(4097);
    let response = send(
        profile_state(&store, &default.url),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(&long))], "{}"),
    )
    .await;
    assert_eq!(status(&response), 401);
    assert!(response.contains("过长"), "{response}");
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn no_active_profile_and_broken_never_preserve() {
    let default = mock("D").await;
    let mut store = new_store();
    let (_, _) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let secret = secret(&store);
    let no_active = ActiveRoutes::from_store(&store, false).unwrap();
    assert_eq!(no_active.status, StoreStatus::NoActiveProfile);
    for (routes, text, retry) in [
        (no_active, "no Claude profile is selected", false),
        (
            ActiveRoutes::with_status(StoreStatus::Broken("corrupt: syntax".into())),
            "provider store is unreadable (corrupt: syntax)",
            false,
        ),
        (
            ActiveRoutes::with_status(StoreStatus::Unknown),
            "cannot confirm the provider configuration yet",
            true,
        ),
    ] {
        let state = with_routes(base_state(&default.url, None), routes, None);
        let response = send(
            state,
            EntryPoint::Main,
            messages(&[("Authorization", &bearer(&secret))], "{}"),
        )
        .await;
        assert_eq!(status(&response), 503, "{response}");
        assert!(response.contains(text), "{response}");
        // Claude Code shows a state the user must fix at once instead of
        // retrying it; a state that clears by itself is retried.
        assert_eq!(
            !response.contains("\r\nx-should-retry: false\r\n"),
            retry,
            "{response}"
        );
    }
    assert!(default.requests().is_empty(), "never Preserve");
    // Inactive (never enabled) keeps today's Preserve exactly.
    let state = with_routes(
        base_state(&default.url, None),
        ActiveRoutes::with_status(StoreStatus::Inactive),
        None,
    );
    let response = send(
        state,
        EntryPoint::Main,
        messages(&[("Authorization", "Bearer sk-test-client")], "{}"),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    assert_eq!(
        header(&default.requests()[0], "authorization"),
        ["Bearer sk-test-client"]
    );
}

#[tokio::test]
async fn outbound_auth_style_and_beta_rule() {
    let (bearer_mock, key_mock, default) =
        (mock("bearer").await, mock("key").await, mock("D").await);
    let body = r#"{"model":"claude-sonnet-5-5","messages":[{"role":"user","content":"hi"}]}"#;
    for (style, gateway) in [
        (AuthStyle::Bearer, &bearer_mock),
        (AuthStyle::XApiKey, &key_mock),
    ] {
        let mut store = new_store();
        let (_, profile) = provider(
            &mut store,
            "P",
            &gateway.url,
            KEY_A,
            style,
            EgressSetting::inherit(),
        );
        store.active.claude = Some(profile);
        let secret = secret(&store);
        let response = send(
            profile_state(&store, &default.url),
            EntryPoint::Main,
            messages(
                &[
                    ("Authorization", &bearer(&secret)),
                    (
                        "anthropic-beta",
                        "claude-code-20250219, oauth-2025-04-20 ,interleaved-thinking-2025-05-14",
                    ),
                    ("anthropic-beta", "oauth-2025-04-20"),
                    ("anthropic-version", "2023-06-01"),
                    ("Cookie", "session=1"),
                    ("x-app", "cli"),
                    ("user-agent", "claude-cli/2.1.326 (external, sdk-cli)"),
                ],
                body,
            ),
        )
        .await;
        assert_eq!(status(&response), 200, "{response}");
        let [request] = gateway.requests().try_into().unwrap();
        assert_eq!(sha256_hex(&request.body), sha256_hex(body.as_bytes()));
        assert!(header(&request, "cookie").is_empty());
        assert_eq!(header(&request, "anthropic-version"), ["2023-06-01"]);
        assert_eq!(header(&request, "x-app"), ["cli"]);
        match style {
            AuthStyle::Bearer => {
                assert_eq!(header(&request, "authorization"), [bearer(KEY_A)]);
                assert!(header(&request, "x-api-key").is_empty());
                assert_eq!(
                    header(&request, "anthropic-beta"),
                    [
                        "claude-code-20250219, oauth-2025-04-20 ,interleaved-thinking-2025-05-14",
                        "oauth-2025-04-20"
                    ]
                );
            }
            _ => {
                assert_eq!(header(&request, "x-api-key"), [KEY_A]);
                assert!(header(&request, "authorization").is_empty());
                // Only the OAuth token goes; an emptied header is dropped.
                assert_eq!(
                    header(&request, "anthropic-beta"),
                    ["claude-code-20250219,interleaved-thinking-2025-05-14"]
                );
            }
        }
        assert_secret_stays(&[gateway, &default], &secret);
    }
    // setup_token (official): Bearer and the beta unchanged.
    let headers = vec![
        ("Authorization".to_string(), "Bearer x".to_string()),
        ("x-api-key".to_string(), "y".to_string()),
        ("cookie".to_string(), "c=1".to_string()),
        (
            "anthropic-beta".to_string(),
            "oauth-2025-04-20,x".to_string(),
        ),
    ];
    let forwarded = provider_request_headers(
        &headers,
        AuthStyle::SetupToken,
        &crate::gateway_test::TEST_GATEWAY,
    );
    assert_eq!(
        forwarded,
        vec![(
            "anthropic-beta".to_string(),
            "oauth-2025-04-20,x".to_string()
        )]
    );
    let (name, value) =
        provider_credential_header(AuthStyle::SetupToken, "sk-ant-oat01-test").unwrap();
    assert_eq!(
        (name, value.to_str().unwrap()),
        ("authorization", "Bearer sk-ant-oat01-test")
    );
    assert!(value.is_sensitive());
}

#[tokio::test]
async fn sidecars_unchanged_including_capture_side_calls() {
    let default = mock("D").await;
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    for (method, path) in [
        ("GET", "/api/claude_code/settings"),
        ("GET", "/api/claude_code/policy_limits"),
        ("GET", "/api/oauth/profile"),
        ("POST", "/api/event_logging/v2/batch"),
        ("GET", "/api/directory/server-urls"),
    ] {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            secret(&store)
        );
        let off = send(
            Arc::new(base_state(&default.url, None)),
            EntryPoint::Main,
            request.clone(),
        )
        .await;
        let on = send(
            profile_state(&store, &default.url),
            EntryPoint::Main,
            request,
        )
        .await;
        assert_eq!(on, off, "{path}");
    }
    assert!(default.requests().is_empty());
}

#[test]
fn state_path_is_204_fallback_when_off() {
    let request = IncomingRequest {
        method: "GET".into(),
        target: "/.well-known/ktest-local-proxy/state".into(),
        http_version: "HTTP/1.1".into(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    assert!(local_sidecar_response(&request).is_none());
    assert!(!is_forwarded_anthropic_path(
        "/.well-known/ktest-local-proxy/state"
    ));
}

#[test]
fn desktop_guard() {
    use crate::provider_profiles::desktop_block;
    let mut store = new_store();
    let (_, a) = provider(
        &mut store,
        "A",
        "https://a.example",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    provider(
        &mut store,
        "P",
        "https://p.example",
        "sk-test-P",
        AuthStyle::Bearer,
        EgressSetting::parse("http://127.0.0.1:3128").unwrap(),
    );
    provider(
        &mut store,
        "X",
        "https://x.example",
        "sk-test-X",
        AuthStyle::XApiKey,
        EgressSetting::inherit(),
    );
    provider(
        &mut store,
        "O",
        crate::provider_store::OFFICIAL_BASE_URL,
        "sk-ant-oat01-test",
        AuthStyle::SetupToken,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(a);
    store.validate(None).unwrap();
    let check = |route: (&str, &str)| desktop_block(Some(&store), Some(route));
    assert_eq!(check(("https://a.example", KEY_A)), None);
    assert!(
        check(("https://p.example", "sk-test-P"))
            .unwrap()
            .contains("needs egress")
    );
    assert!(
        check(("https://x.example", "sk-test-X"))
            .unwrap()
            .contains("needs auth")
    );
    assert!(
        check((
            crate::provider_store::OFFICIAL_BASE_URL,
            "sk-ant-oat01-test"
        ))
        .unwrap()
        .contains("needs auth")
    );
    assert!(
        check(("https://a.example", "sk-test-other"))
            .unwrap()
            .contains("unmatched")
    );
    // Two providers with the same route: no single match.
    let mut twins = store.clone();
    let twin = twins.new_provider(
        "A2",
        Template::Custom,
        "https://a.example",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::manual(),
    );
    twins.add_provider_with_profile(twin);
    assert!(
        desktop_block(Some(&twins), Some(("https://a.example", KEY_A)))
            .unwrap()
            .contains("unmatched")
    );
    // The store's active provider does not matter, only Desktop's route.
    let mut other_active = store.clone();
    other_active.active.claude = Some(other_active.profiles[2].id.clone());
    assert_eq!(
        desktop_block(Some(&other_active), Some(("https://a.example", KEY_A))),
        None
    );
    // No store, or profiles never enabled.
    assert!(desktop_block(None, Some(("https://a.example", KEY_A))).is_some());
    // Never enabled: Desktop would fall back to another route's key.
    assert!(desktop_block(None, None).is_some());
}

#[tokio::test]
async fn desktop_guard_blocks_the_desktop_entry_without_a_request() {
    let root = tempfile::tempdir().unwrap();
    crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = with_routes(
        base_state(&default.url, Some(root.path())),
        ActiveRoutes::from_store(&store, false).unwrap(),
        Some("Claude Desktop uses the route ktest loaded at start (A), which needs egress".into()),
    );
    let response = send(
        state,
        EntryPoint::ClaudeDesktop,
        messages(&[("Authorization", "Bearer anything")], "{}"),
    )
    .await;
    assert_eq!(status(&response), 503, "{response}");
    assert!(response.contains("desktop_route_unsupported"), "{response}");
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn egress_modes_and_shared_clients() {
    use crate::upstream_proxy::{EgressChoice, Endpoint, HttpClients, UpstreamProxy};
    // A plain HTTP proxy that answers every request itself.
    let proxy = mock("proxy").await;
    let proxy_endpoint = Endpoint::parse(&proxy.url).unwrap();
    let clients = HttpClients::new(
        Arc::new(UpstreamProxy::new(Some("direct"), None, Vec::new()).track_system()),
        || reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()),
    );
    // A non-loopback target goes through the provider's own proxy.
    let client = clients
        .for_url_with(
            "http://gateway.test/v1/messages",
            &EgressChoice::Proxy(proxy_endpoint.clone()),
        )
        .await
        .unwrap();
    let response = client
        .post("http://gateway.test/v1/messages")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let [seen] = proxy.requests().try_into().unwrap();
    assert_eq!(seen.target, "http://gateway.test/v1/messages");
    // A loopback target is direct, whatever the provider's proxy.
    let a = mock("A").await;
    let url = format!("{}/v1/messages", a.url);
    for egress in [
        EgressChoice::Proxy(proxy_endpoint.clone()),
        EgressChoice::Direct,
        EgressChoice::Inherit,
        EgressChoice::System,
    ] {
        let client = clients.for_url_with(&url, &egress).await.unwrap();
        client.post(&url).body("{}").send().await.unwrap();
    }
    assert_eq!(a.requests().len(), 4);
    assert_eq!(proxy.requests().len(), 1);
    // One client per route: direct (three choices) and the proxy share the
    // cache; the system policy has its own.
    assert_eq!(clients.cached_routes(), (2, 1));
    // This listener is never a provider's proxy.
    let listener = Endpoint::parse("http://127.0.0.1:41000").unwrap();
    let looped = HttpClients::new(
        Arc::new(UpstreamProxy::new(
            Some("direct"),
            "127.0.0.1:41000".parse().ok(),
            Vec::new(),
        )),
        reqwest::Client::builder,
    );
    assert!(
        looped
            .for_url_with("http://gateway.test/", &EgressChoice::Proxy(listener))
            .await
            .is_err()
    );
    assert!(
        looped
            .for_url_with("http://gateway.test/", &EgressChoice::System)
            .await
            .is_err()
    );
}

#[test]
fn provider_url_is_checked_after_normalization() {
    let ok = |base: &str, method: &str, target: &str| provider_upstream_url(base, method, target);
    assert_eq!(
        ok("https://gw.example/v1x", "POST", "/v1/messages?beta=true")
            .unwrap()
            .as_str(),
        "https://gw.example/v1x/v1/messages?beta=true"
    );
    assert!(ok("https://gw.example", "GET", "/v1/models/claude-sonnet-5-5").is_ok());
    assert!(ok("https://gw.example", "GET", "/v1/models?limit=5").is_ok());
    for (method, target) in [
        ("GET", "/v1/models/../../api/oauth/profile"),
        ("GET", "/v1/models/%2e%2e/%2e%2e/api/oauth/profile"),
        ("GET", "/v1/models/..%2f..%2fapi"),
        ("POST", "/v1/models/x/../../../v1/oauth/token"),
        ("GET", "/v1/messages"),
        ("DELETE", "/v1/models/x"),
        ("POST", "/v1/messages/../../api/oauth/usage"),
    ] {
        assert!(
            ok("https://gw.example/base", method, target).is_err(),
            "{method} {target}"
        );
    }
}

#[tokio::test]
async fn normalized_paths_outside_the_allowlist_never_carry_the_credential() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &format!("{}/base", a.url),
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    let request = format!(
        "GET /v1/models/%2e%2e/%2e%2e/api/oauth/profile HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
        secret(&store)
    );
    let response = send(state, EntryPoint::Main, request).await;
    assert_eq!(status(&response), 400, "{response}");
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn a_proxy_without_profiles_never_forwards_a_local_secret() {
    // Review B1: settings may publish the secret before the proxy that was
    // started without a store restarts.
    let default = mock("D").await;
    let state = with_routes(
        base_state(&default.url, None),
        ActiveRoutes::with_status(StoreStatus::Inactive),
        None,
    );
    let own = crate::local_secret::issue();
    for headers in [
        vec![("Authorization", bearer(&own))],
        vec![("x-api-key", own.clone())],
    ] {
        let headers: Vec<(&str, &str)> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&headers, "{}"),
        )
        .await;
        assert_eq!(status(&response), 503, "{response}");
        assert!(response.contains("restart"), "{response}");
    }
    assert!(default.requests().is_empty());
    // The exact shape decides, not the prefix: values that only share it
    // (a legacy Codex placeholder, a Desktop session) are Preserved as
    // before.
    for token in [
        "ktest-local-abc".to_string(),
        format!("ktest-local-proxy-placeholder-{}", "A".repeat(25)),
        format!("ktest-local-{}", "0".repeat(64)),
    ] {
        let response = send(
            Arc::clone(&state),
            EntryPoint::Main,
            messages(&[("Authorization", &bearer(&token))], "{}"),
        )
        .await;
        assert_eq!(status(&response), 200, "{token}: {response}");
    }
    let forwarded: Vec<String> = default
        .requests()
        .iter()
        .map(|request| header(request, "authorization").join(","))
        .collect();
    assert_eq!(forwarded.len(), 3);
    assert!(forwarded[0].ends_with("ktest-local-abc"));
}

/// The rules shared with every distribution, with profiles on: another
/// program's local secret, several or mixed credentials and a non-Bearer
/// scheme are refused (401) whether the store is active or not enabled yet
/// (Preserve); nothing reaches any route.
#[tokio::test]
async fn shared_credential_rules_hold_active_and_inactive() {
    let (a, default) = (mock("A").await, mock("D").await);
    let mut store = new_store();
    let (pa, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    // Even a legacy grant equal to another program's secret is refused.
    let other = format!("other-local-{}", "A".repeat(43));
    grant(&mut store, &pa, &other);
    let active = profile_state(&store, &default.url);
    let inactive = with_routes(
        base_state(&default.url, None),
        ActiveRoutes::with_status(StoreStatus::Inactive),
        None,
    );
    let aitp = format!("aitp-local-{}", "Zz09-_".repeat(7) + "w");
    let cases: Vec<(Vec<(&str, String)>, &str)> = vec![
        (vec![("Authorization", bearer(&other))], "other"),
        (
            vec![("authorization", format!("bearer  {other} "))],
            "other",
        ),
        (vec![("x-api-key", other.clone())], "other"),
        (vec![("Authorization", bearer(&aitp))], "aitp"),
        (
            vec![
                ("Authorization", "Bearer sk-test-client".into()),
                ("Authorization", "Bearer sk-test-client".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![
                ("Authorization", "Bearer sk-test-client".into()),
                ("x-api-key", "sk-test-client".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![
                ("x-api-key", "sk-test-client".into()),
                ("X-Api-Key", "sk-test-client".into()),
            ],
            "重复或冲突",
        ),
        (
            vec![("Authorization", "Basic c2stdGVzdA==".into())],
            "非 Bearer",
        ),
        (
            vec![("Authorization", "sk-test-client".into())],
            "非 Bearer",
        ),
    ];
    for state in [&active, &inactive] {
        for (headers, text) in &cases {
            let headers: Vec<(&str, &str)> =
                headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
            let response = send(
                Arc::clone(state),
                EntryPoint::Main,
                messages(&headers, "{}"),
            )
            .await;
            assert_eq!(status(&response), 401, "{headers:?}: {response}");
            assert!(response.contains(text), "{headers:?}: {response}");
            // The refused value is never echoed.
            assert!(
                !response.contains(&other) && !response.contains(&aitp),
                "{response}"
            );
        }
    }
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn desktop_model_catalog_is_503_with_the_reason_when_blocked() {
    // Review B5: the model selector reports the guard, not a 502.
    let root = tempfile::tempdir().unwrap();
    let identity = crate::claude_desktop::Identity::prepare(root.path()).unwrap();
    let (a, default) = (mock("A").await, mock("D").await);
    let state = with_routes(
        base_state(&default.url, Some(root.path())),
        ActiveRoutes::with_status(StoreStatus::Inactive),
        Some("Claude Desktop uses the route ktest loaded at start (unmatched)".into()),
    );
    let request = format!(
        "GET /api/organizations/{}/model_selector/code HTTP/1.1\r\nHost: claude.ai\r\nCookie: sessionKey={}\r\nConnection: close\r\n\r\n",
        identity.organization, identity.session
    );
    let response = send_to(state, EntryPoint::ClaudeDesktop, "claude.ai", request).await;
    assert_eq!(status(&response), 503, "{response}");
    assert!(response.contains("desktop_route_unsupported"), "{response}");
    assert!(a.requests().is_empty() && default.requests().is_empty());
}

#[tokio::test]
async fn a_failed_provider_request_never_logs_the_query() {
    // Review round 2, item 11: the client error keeps the full URL.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &dead,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = profile_state(&store, "http://127.0.0.1:1");
    let request = IncomingRequest {
        method: "GET".into(),
        target: "/v1/models?cursor=PRIVATE_MARKER".into(),
        http_version: "HTTP/1.1".into(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    let grant =
        crate::provider_profiles::Grant::of_active(state.profiles.as_ref().unwrap().snapshot());
    let mut sink = Vec::new();
    let error = forward_to_provider(&state, &mut sink, request, true, grant)
        .await
        .unwrap_err();
    let text = format!("{error:#}");
    assert!(!text.contains("PRIVATE_MARKER"), "{text}");
    assert!(text.contains("request phase failed"), "{text}");
    assert!(
        without_query(
            anyhow::anyhow!("x for url (http://h/v1/models?cursor=SECRET)"),
            Some("http://h/v1/models?cursor=SECRET"),
            "http://h/v1/models"
        )
        .to_string()
        .contains("http://h/v1/models)")
    );
}

// ------------------------------------------------------------------ B2: hot switch, state path

/// A gateway that streams each response in `chunks` chunked pieces, 150 ms
/// apart, and records the requests (keep-alive).
async fn slow_mock(name: &'static str, chunks: usize) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Ok(request) = read_http_request(&mut reader).await {
                    recorded.lock().unwrap().push(request);
                    let writer = reader.get_mut();
                    if writer
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    for index in 0..chunks {
                        let data = format!("data: {name}{index}\n\n");
                        let chunk = format!("{:x}\r\n{data}\r\n", data.len());
                        if writer.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = writer.flush().await;
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    if writer.write_all(b"0\r\n\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Mock { url, seen }
}

async fn tls_to(
    state: Arc<State>,
    entry: EntryPoint,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut std::io::Cursor::new(&state.ca_cert_pem)) {
        roots.add(cert.unwrap()).unwrap();
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let _ = handle_client_on(state, stream, peer, entry).await;
    });
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com\r\n\r\n")
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await.unwrap());
    }
    let name = rustls::pki_types::ServerName::try_from("api.anthropic.com").unwrap();
    connector.connect(name, stream).await.unwrap()
}

/// Reads until `needle` is in the bytes read so far.
async fn read_until<R: AsyncRead + Unpin>(reader: &mut R, seen: &mut Vec<u8>, needle: &[u8]) {
    let mut buffer = [0u8; 4096];
    while !seen.windows(needle.len()).any(|window| window == needle) {
        let read = timeout(Duration::from_secs(10), reader.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert!(
            read > 0,
            "closed before {:?}",
            String::from_utf8_lossy(needle)
        );
        seen.extend_from_slice(&buffer[..read]);
    }
}

/// §8.3 `switch_mid_stream_and_keepalive_reselect`: a switch while A is
/// streaming never touches that stream (its route is pinned at selection);
/// the next request on the same keep-alive connection selects B.
#[tokio::test]
async fn switch_mid_stream_and_keepalive_reselect() {
    let (a, b, default) = (slow_mock("A", 6).await, mock("B").await, mock("D").await);
    let mut store = new_store();
    let (_, profile_a) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let (_, profile_b) = provider(
        &mut store,
        "B",
        &b.url,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile_a);
    let state = profile_state(&store, &default.url);
    let mut on_b = store.clone();
    on_b.active.claude = Some(profile_b);
    on_b.revision = 2;
    let secret = secret(&store);
    let mut tls = tls_to(Arc::clone(&state), EntryPoint::Main).await;
    let request = |close: bool| {
        format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {secret}\r\nanthropic-beta: oauth-2025-04-20\r\nContent-Type: application/json\r\nConnection: {}\r\nContent-Length: 2\r\n\r\n{{}}",
            if close { "close" } else { "keep-alive" }
        )
    };
    tls.write_all(request(false).as_bytes()).await.unwrap();
    let mut seen = Vec::new();
    read_until(&mut tls, &mut seen, b"data: A1").await;
    // The switch lands while A is still streaming.
    state
        .profiles
        .as_ref()
        .unwrap()
        .replace_routes(ActiveRoutes::from_store(&on_b, false).unwrap());
    read_until(&mut tls, &mut seen, b"data: A5").await;
    read_until(&mut tls, &mut seen, b"0\r\n\r\n").await;
    let first = String::from_utf8_lossy(&seen).into_owned();
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    for index in 0..6 {
        assert!(first.contains(&format!("data: A{index}")), "{first}");
    }
    // Same connection: the next request selects again.
    tls.write_all(request(true).as_bytes()).await.unwrap();
    let mut second = Vec::new();
    let _ = timeout(Duration::from_secs(10), tls.read_to_end(&mut second)).await;
    let second = String::from_utf8_lossy(&second).into_owned();
    assert!(second.contains(r#"{"gw":"B"}"#), "{second}");
    let [to_a] = a.requests().try_into().unwrap();
    assert_eq!(header(&to_a, "authorization"), [bearer(KEY_A)]);
    let [to_b] = b.requests().try_into().unwrap();
    assert_eq!(header(&to_b, "authorization"), [bearer(KEY_B)]);
    assert_secret_stays(&[&a, &b, &default], &secret);
}

/// §8.2 `receipt_only_after_bind_and_identifies_run` (the bind half): a
/// proxy that cannot bind writes no receipt.
#[tokio::test]
async fn a_failed_bind_writes_no_receipt() {
    let default = mock("D").await;
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = occupied.local_addr().unwrap().to_string();
    let dir = tempfile::tempdir().unwrap();
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let paths = crate::provider_store::StoreCtx::for_dir(dir.path());
    let runtime = ProfileRuntime::started(
        crate::provider_profiles::StartupState {
            routes: ActiveRoutes::from_store(&store, false).unwrap(),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(crate::provider_profiles::StoreSource {
            paths,
            listen: None,
            settings_path: None,
        }),
    );
    let error = run_with_profiles(
        config_with_ca(&default.url, None, test_ca(), &listen),
        Some(runtime),
        crate::env_context::EnvContext::process(),
        tokio::signal::ctrl_c,
    )
    .await
    .unwrap_err();
    assert!(format!("{error:#}").contains("failed to bind"), "{error:#}");
    assert!(!dir.path().join("providers.applied.json").exists());
    drop(occupied);
}

fn probe_config(listen: &str, ca_path: &std::path::Path) -> crate::AppConfig {
    crate::AppConfig {
        version: crate::CONFIG_VERSION.get(),
        base_url: "http://127.0.0.1:9".into(),
        api_key: "unused".into(),
        listen: listen.to_string(),
        ca_cert_path: ca_path.display().to_string(),
        ca_key_path: ca_path.with_extension("key").display().to_string(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: Default::default(),
    }
}

async fn serve(state: Arc<State>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = handle_client_on(state, stream, peer, EntryPoint::Main).await;
            });
        }
    });
    address
}

/// §8.2 `run_id_only_over_verified_tls`: the CLI's probe gets the run id
/// only from a listener holding this environment's CA; a listener with
/// another CA that serves a well-formed state body is a foreign listener.
/// The plaintext certificate-control reply is unchanged by profiles.
#[tokio::test(flavor = "multi_thread")]
async fn run_id_only_over_verified_tls() {
    let default = mock("D").await;
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let ca_path = dir.path().join("ca.crt");
    std::fs::write(&ca_path, &ca.0).unwrap();
    std::fs::write(ca_path.with_extension("key"), &ca.1).unwrap();
    let mut state =
        State::for_process(config_with_ca(&default.url, None, ca, "127.0.0.1:0")).unwrap();
    state.profiles = Some(Arc::new(ProfileRuntime::new(
        ActiveRoutes::from_store(&store, false).unwrap(),
        None,
    )));
    let state = Arc::new(state);
    let run_id = state.profiles.as_ref().unwrap().run_id().to_string();
    let address = serve(Arc::clone(&state)).await;
    let config = probe_config(&address, &ca_path);
    let probe = tokio::task::spawn_blocking(move || crate::provider_cli::probe_state(&config))
        .await
        .unwrap();
    let crate::provider_cli::Probe::State(receipt) = probe else {
        panic!("{probe:?}")
    };
    assert_eq!(receipt.run_id, run_id);
    assert_eq!(receipt.applied.status, "active");
    // Another CA, the same well-formed answer: refused at TLS.
    let mut forged = base_state(&default.url, None);
    forged.profiles = Some(Arc::new(ProfileRuntime::new(
        ActiveRoutes::from_store(&store, false).unwrap(),
        None,
    )));
    let forged_address = serve(Arc::new(forged)).await;
    let config = probe_config(&forged_address, &ca_path);
    let probe = tokio::task::spawn_blocking(move || crate::provider_cli::probe_state(&config))
        .await
        .unwrap();
    assert!(
        matches!(&probe, crate::provider_cli::Probe::Foreign(_)),
        "{probe:?}"
    );
    // Nothing listening.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_address = closed.local_addr().unwrap().to_string();
    drop(closed);
    let config = probe_config(&closed_address, &ca_path);
    let probe = tokio::task::spawn_blocking(move || crate::provider_cli::probe_state(&config))
        .await
        .unwrap();
    assert!(
        matches!(probe, crate::provider_cli::Probe::NotRunning),
        "{probe:?}"
    );
    // The plaintext certificate-control reply, profiles off and on, from
    // the same proxy state.
    let control = |state: Arc<State>| async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let _ = handle_client_on(state, stream, peer, EntryPoint::Main).await;
        });
        let mut stream = TcpStream::connect(address).await.unwrap();
        let host = CERTIFICATE_CONTROL_HOST.get();
        stream
            .write_all(
                format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes(),
            )
            .await
            .unwrap();
        let mut reply = Vec::new();
        let _ = timeout(Duration::from_secs(5), stream.read_to_end(&mut reply)).await;
        let _ = task.await;
        reply
    };
    // (Leaf keys derive from the CA key: two states from one CA answer the
    // same bytes.)
    let off = State::for_process(config_with_ca(
        &default.url,
        None,
        (state.ca_cert_pem.clone(), state.ca_key_pem.to_string()),
        "127.0.0.1:0",
    ))
    .unwrap();
    let with_profiles = control(Arc::clone(&state)).await;
    let without = control(Arc::new(off)).await;
    assert_eq!(with_profiles, without);
    assert!(String::from_utf8_lossy(&with_profiles).starts_with("HTTP/1.1 200"));
}

/// Review B2 (should): the state path is answered only when the request
/// inside the verified tunnel names the tunnel's authority; anything else
/// is the ordinary 204 fallback. The answer carries only what the CLI
/// decides on.
#[tokio::test]
async fn state_path_checks_the_inner_authority_and_is_narrow() {
    let default = mock("D").await;
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let path = crate::local_proxy::state_path();
    let state = profile_state(&store, &default.url);
    let token = format!(
        "{}: {}\r\n",
        crate::local_proxy::STATE_TOKEN_HEADER,
        crate::local_proxy::state_token(&state.ca_key_pem)
    );
    for (target, host, served) in [
        (path.clone(), Some("api.anthropic.com"), true),
        (path.clone(), Some("API.anthropic.com:443"), true),
        (
            format!("https://api.anthropic.com{path}"),
            Some("api.anthropic.com"),
            true,
        ),
        (path.clone(), Some("evil.example"), false),
        (path.clone(), None, false),
        (
            format!("https://evil.example{path}"),
            Some("api.anthropic.com"),
            false,
        ),
        (
            format!("http://api.anthropic.com{path}"),
            Some("api.anthropic.com"),
            false,
        ),
        (
            format!("https://api.anthropic.com:8443{path}"),
            Some("api.anthropic.com"),
            false,
        ),
    ] {
        let host_line = host
            .map(|host| format!("Host: {host}\r\n"))
            .unwrap_or_default();
        let request =
            format!("GET {target} HTTP/1.1\r\n{host_line}{token}Connection: close\r\n\r\n");
        let response = send(Arc::clone(&state), EntryPoint::Main, request).await;
        if served {
            assert!(
                response.starts_with("HTTP/1.1 200"),
                "{target} {host:?}: {response}"
            );
            let body = &response[response.find("\r\n\r\n").unwrap() + 4..];
            let value: serde_json::Value = serde_json::from_str(body).unwrap();
            let mut keys: Vec<&str> = value
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort();
            assert_eq!(
                keys,
                ["applied", "last_refused", "run_id", "schema", "user"]
            );
        } else {
            assert!(
                response.starts_with("HTTP/1.1 204"),
                "{target} {host:?}: {response}"
            );
        }
    }
    // Two Host headers: not served.
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: api.anthropic.com\r\nHost: api.anthropic.com\r\n{token}Connection: close\r\n\r\n"
    );
    let response = send(Arc::clone(&state), EntryPoint::Main, request).await;
    assert!(response.starts_with("HTTP/1.1 204"), "{response}");
    // Without the token (another local user cannot form it), with a wrong
    // one, or with two: the 204 fallback, as with profiles off.
    let header = crate::local_proxy::STATE_TOKEN_HEADER;
    for tokens in [
        String::new(),
        format!("{header}: {}\r\n", "0".repeat(64)),
        format!(
            "{header}: {}\r\n",
            crate::local_proxy::state_token("another key")
        ),
        format!("{token}{token}"),
    ] {
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: api.anthropic.com\r\n{tokens}Connection: close\r\n\r\n"
        );
        let response = send(Arc::clone(&state), EntryPoint::Main, request).await;
        assert!(
            response.starts_with("HTTP/1.1 204"),
            "{tokens:?}: {response}"
        );
    }
    assert!(default.requests().is_empty());
}

/// Review B2 (should): over the real TLS state path, a refusal of the
/// waited-for store is reported after it held a moment when no write is in
/// progress, and waited out to the deadline while one is.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_final_only_without_a_write_in_progress() {
    let default = mock("D").await;
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        "http://127.0.0.1:9",
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let ca_path = dir.path().join("ca.crt");
    std::fs::write(&ca_path, &ca.0).unwrap();
    std::fs::write(ca_path.with_extension("key"), &ca.1).unwrap();
    let mut state =
        State::for_process(config_with_ca(&default.url, None, ca, "127.0.0.1:0")).unwrap();
    let refused = crate::provider_store::RefusedBlock {
        store_id: Some(store.store_id.clone()),
        revision: Some(2),
        store_sha256: Some("d2".to_string()),
        reason: "store_replaced".to_string(),
    };
    state.profiles = Some(Arc::new(ProfileRuntime::started(
        crate::provider_profiles::StartupState {
            routes: ActiveRoutes::from_store(&store, false).unwrap(),
            trusted: None,
            last_refused: Some(refused),
            pending_journal: false,
        },
        None,
        None,
    )));
    let address = serve(Arc::new(state)).await;
    let target = crate::provider_cli::Target {
        store_id: store.store_id.clone(),
        revision: 2,
        digest: "d2".to_string(),
        profile: None,
    };
    for (transient, at_least, at_most) in [
        (
            false,
            Duration::from_millis(900),
            Duration::from_millis(2500),
        ),
        (
            true,
            Duration::from_millis(2900),
            Duration::from_millis(3600),
        ),
    ] {
        let config = probe_config(&address, &ca_path);
        let target = target.clone();
        let started = std::time::Instant::now();
        let waited = tokio::task::spawn_blocking(move || {
            crate::provider_cli::wait_applied_until(
                Ok(Some(config)),
                &target,
                std::time::Instant::now() + Duration::from_secs(3),
                &move || transient,
            )
        })
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(
            waited,
            crate::provider_cli::Waited::Refused("store_replaced".to_string())
        );
        assert!(
            elapsed >= at_least && elapsed <= at_most,
            "{transient}: {elapsed:?}"
        );
    }
}

/// Review B2 blocker 6, timed from the call: against a listener that
/// answers CONNECT after 1.5 s and then stalls the handshake, the wait ends
/// at its one absolute deadline (4 s here), not yet a not-applied state.
/// Probes that each ran their own bounds (1.5 s CONNECT, 2 s handshake)
/// would end the second one at about 7.2 s.
#[test]
fn the_wait_ends_at_its_deadline_timed_from_the_call() {
    use std::io::{Read, Write};
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let ca_path = dir.path().join("ca.crt");
    std::fs::write(&ca_path, &ca.0).unwrap();
    std::fs::write(ca_path.with_extension("key"), &ca.1).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = Arc::clone(&probes);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::thread::spawn(move || {
                let mut buffer = [0u8; 4096];
                let _ = stream.read(&mut buffer);
                std::thread::sleep(Duration::from_millis(1500));
                let _ = stream.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n");
                // Reads the ClientHello, never answers it.
                let _ = stream.read(&mut buffer);
                std::thread::sleep(Duration::from_secs(15));
            });
        }
    });
    let target = crate::provider_cli::Target {
        store_id: "store".to_string(),
        revision: 2,
        digest: "d2".to_string(),
        profile: None,
    };
    let started = std::time::Instant::now();
    let waited = crate::provider_cli::wait_applied_until(
        Ok(Some(probe_config(&address, &ca_path))),
        &target,
        started + Duration::from_secs(4),
        &|| false,
    );
    let elapsed = started.elapsed();
    assert_eq!(waited, crate::provider_cli::Waited::TimedOut(None));
    assert!(probes.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    assert!(elapsed >= Duration::from_secs(4), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(5500), "{elapsed:?}");
}

// ------------------------------------------------------------------ Model mapping (stage 3b)

use crate::provider_store::Tier as StoreTier;

/// A store with providers A (active profile) and B: A's profile maps Opus
/// to `glm-5` on A and Haiku to `kimi-x` on B (a tier on another provider,
/// which only a hand-edited store holds), passthrough as given.
fn mapping_store(a: &str, b: &str, passthrough: bool) -> (Store, String, String) {
    let mut store = new_store();
    let (pa, profile_a) = provider(
        &mut store,
        "A",
        a,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    let (pb, profile_b) = provider(
        &mut store,
        "B",
        b,
        KEY_B,
        AuthStyle::XApiKey,
        EgressSetting::inherit(),
    );
    let profile = store
        .profiles
        .iter_mut()
        .find(|profile| profile.id == profile_a)
        .unwrap();
    profile.passthrough = passthrough;
    profile.tiers.opus = Some(StoreTier {
        provider: pa.clone(),
        model: Some("glm-5".into()),
    });
    profile.tiers.haiku = Some(StoreTier {
        provider: pb,
        model: Some("kimi-x".into()),
    });
    store.active.claude = Some(profile_a.clone());
    store.validate(None).unwrap();
    (store, profile_a, profile_b)
}

fn mapped_request(secret: &str, path: &str, extra: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST {path} HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {secret}\r\nanthropic-beta: oauth-2025-04-20\r\nContent-Type: application/json\r\nConnection: close\r\n"
    )
    .into_bytes();
    for (name, value) in extra {
        request.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    request.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    request.extend_from_slice(body);
    request
}

/// [`send`] with raw request bytes.
async fn send_bytes(state: Arc<State>, request: Vec<u8>) -> String {
    let mut tls = tls_to(state, EntryPoint::Main).await;
    tls.write_all(&request).await.unwrap();
    let mut response = Vec::new();
    let _ = timeout(Duration::from_secs(10), tls.read_to_end(&mut response)).await;
    String::from_utf8_lossy(&response).into_owned()
}

/// §8.2 ingress: Messages and count_tokens get only the top-level `model`
/// token replaced (the expected bytes are written by hand); a family tier
/// without a mapping is sent as it is; a tier on B goes to B with B's auth;
/// the request headers are the same rules as without mapping.
#[tokio::test]
async fn mapping_renames_only_the_top_level_model_on_both_operations() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (store, _, _) = mapping_store(&a.url, &b.url, true);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    let prefix = br#"{"max_tokens":8, "model" :"#;
    let suffix = br#" ,"messages":[{"model":"claude-opus-5-5","content":"x"}],"n":1e2}"#;
    let body = [prefix.as_slice(), br#""claude-opus-5-5""#, suffix].concat();
    let expected = [prefix.as_slice(), br#""glm-5""#, suffix].concat();
    for path in [
        "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
    ] {
        let response = send_bytes(
            Arc::clone(&state),
            mapped_request(&secret, path, &[], &body),
        )
        .await;
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    }
    let seen = a.requests();
    assert_eq!(seen.len(), 2);
    for (request, path) in seen
        .iter()
        .zip(["/v1/messages", "/v1/messages/count_tokens"])
    {
        assert_eq!(request.body, expected);
        assert_eq!(request.target, format!("{path}?beta=true"));
        assert_eq!(header(request, "authorization"), [bearer(KEY_A)]);
        assert_eq!(
            header(request, "content-length"),
            [expected.len().to_string()]
        );
    }
    // Sonnet has no mapping and passthrough is on: the exact bytes.
    let sonnet = br#"{"model":"claude-sonnet-5-5","messages":[]}"#;
    send_bytes(
        Arc::clone(&state),
        mapped_request(&secret, "/v1/messages", &[], sonnet),
    )
    .await;
    assert_eq!(a.requests()[2].body, sonnet);
    // Haiku (the quota probe's name) goes to B, renamed, with B's auth.
    let haiku = br#"{"model":"claude-haiku-4-5-20251001","max_tokens":1}"#;
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(&secret, "/v1/messages", &[], haiku),
    )
    .await;
    assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    let [to_b] = b.requests().try_into().unwrap();
    assert_eq!(to_b.body, br#"{"model":"kimi-x","max_tokens":1}"#);
    assert_eq!(header(&to_b, "x-api-key"), [KEY_B]);
    assert!(header(&to_b, "authorization").is_empty());
    // A name some tier already sends goes to that tier's provider as is.
    let target = br#"{"model":"kimi-x"}"#;
    send_bytes(
        Arc::clone(&state),
        mapped_request(&secret, "/v1/messages", &[], target),
    )
    .await;
    assert_eq!(b.requests()[1].body, target);
    assert!(default.requests().is_empty());
    assert_secret_stays(&[&a, &b, &default], &secret);
}

/// §8.2: every local refusal answers 400 `invalid_request_error` with
/// `x-should-retry: false` and the profile's name, and neither provider
/// sees a request.
#[tokio::test]
async fn mapping_refusals_are_local_and_reach_no_provider() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (store, _, _) = mapping_store(&a.url, &b.url, false);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    let deep = format!(
        r#"{{"model":"claude-opus-5-5","x":{}1{}}}"#,
        "[".repeat(128),
        "]".repeat(128)
    );
    use crate::model_map::Tier as MapTier;
    use crate::model_map::reject::{InvalidModel, Rejection};
    type Case<'a> = (Rejection, Vec<(&'a str, &'a str)>, Vec<u8>);
    let not_mapped = |tier, model: &str| Rejection::NotMapped {
        tier,
        model: model.to_string(),
    };
    let cases: Vec<Case> = vec![
        (
            not_mapped(MapTier::Sonnet, "claude-sonnet-5-5"),
            vec![],
            br#"{"model":"claude-sonnet-5-5"}"#.to_vec(),
        ),
        (
            not_mapped(MapTier::Default, "foo"),
            vec![],
            br#"{"model":"foo"}"#.to_vec(),
        ),
        (Rejection::NotJson, vec![], b"{not json".to_vec()),
        (Rejection::NotObject, vec![], b"[1]".to_vec()),
        (
            Rejection::InvalidUtf8,
            vec![],
            b"{\"model\":\"\xff\"}".to_vec(),
        ),
        (
            Rejection::MissingModel,
            vec![],
            br#"{"max_tokens":1}"#.to_vec(),
        ),
        (
            Rejection::DuplicateModel,
            vec![],
            br#"{"model":"claude-opus-5-5","model":"claude-opus-5-5"}"#.to_vec(),
        ),
        (
            Rejection::InvalidModel(InvalidModel::Empty),
            vec![],
            br#"{"model":""}"#.to_vec(),
        ),
        (
            Rejection::InvalidModel(InvalidModel::NotString),
            vec![],
            br#"{"model":7}"#.to_vec(),
        ),
        (Rejection::TooDeep, vec![], deep.into_bytes()),
    ];
    // (A Content-Encoding is decoded before mapping reads the body, or
    // refused: `provider_routes_decode_gzip_bodies`.)
    for (rejection, headers, body) in cases {
        let kind = rejection.kind();
        let expected =
            String::from_utf8(rejection.body(crate::provider_profiles::bin(), "A")).unwrap();
        for path in ["/v1/messages", "/v1/messages/count_tokens"] {
            let response = send_bytes(
                Arc::clone(&state),
                mapped_request(&secret, path, &headers, &body),
            )
            .await;
            assert_eq!(status(&response), 400, "{kind}: {response}");
            assert!(
                response
                    .to_ascii_lowercase()
                    .contains("x-should-retry: false"),
                "{kind}: {response}"
            );
            // Exactly this refusal's body (its kind and message).
            let got = &response[response.find("\r\n\r\n").unwrap() + 4..];
            assert_eq!(got, expected, "{kind}");
        }
    }
    assert!(a.requests().is_empty() && b.requests().is_empty());
    assert!(default.requests().is_empty());
    // identity (any case, empty list elements) is no encoding.
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(
            &secret,
            "/v1/messages",
            &[("Content-Encoding", "Identity,, identity")],
            br#"{"model":"claude-opus-5-5"}"#,
        ),
    )
    .await;
    assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    assert_eq!(a.requests()[0].body, br#"{"model":"glm-5"}"#);
}

/// §2.7/§4.3: a legacy grant gets its own trivial plan (never mapped, the
/// body never read); `/v1/models` goes to the default tier unread.
#[tokio::test]
async fn legacy_grants_and_models_are_never_mapped() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (mut store, _, _) = mapping_store(&a.url, &b.url, false);
    let pb = store.providers[1].id.clone();
    grant(&mut store, &pb, KEY_B);
    let state = profile_state(&store, &default.url);
    let body = b"{not json, never read";
    let mut request = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: {KEY_B}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    request.extend_from_slice(body);
    let response = send_bytes(Arc::clone(&state), request).await;
    assert!(response.contains(r#"{"gw":"B"}"#), "{response}");
    assert_eq!(b.requests()[0].body, body);
    let secret = secret(&store);
    let response = send(
        Arc::clone(&state),
        EntryPoint::Main,
        format!(
            "GET /v1/models?limit=5 HTTP/1.1\r\nHost: api.anthropic.com\r\nAuthorization: Bearer {secret}\r\nConnection: close\r\n\r\n"
        ),
    )
    .await;
    assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    assert_eq!(a.requests()[0].target, "/v1/models?limit=5");
    assert!(default.requests().is_empty());
}

/// The off state and a trivial profile never parse the body: invalid JSON
/// goes out byte for byte (profiles never enabled: the default route, where
/// an encoded body also goes out as it is; a trivial profile: its provider,
/// which receives a gzip body decoded and refuses one that is not gzip).
#[tokio::test]
async fn preserve_and_trivial_profiles_never_parse_the_body() {
    let (a, default) = (mock("A").await, mock("D").await);
    let body = "{not json \u{1F600}";
    let state = with_routes(
        base_state(&default.url, None),
        ActiveRoutes::with_status(StoreStatus::Inactive),
        None,
    );
    let response = send(
        Arc::clone(&state),
        EntryPoint::Main,
        messages(&[("Content-Encoding", "gzip")], body),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    assert_eq!(default.requests()[0].body, body.as_bytes());
    let mut store = new_store();
    let (_, profile) = provider(
        &mut store,
        "A",
        &a.url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
    );
    store.active.claude = Some(profile);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    send(
        Arc::clone(&state),
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(&secret))], body),
    )
    .await;
    assert_eq!(a.requests()[0].body, body.as_bytes());
    let response = send(
        Arc::clone(&state),
        EntryPoint::Main,
        messages(
            &[
                ("Authorization", &bearer(&secret)),
                ("Content-Encoding", "gzip"),
            ],
            body,
        ),
    )
    .await;
    assert_eq!(status(&response), 400, "{response}");
    assert_eq!(a.requests().len(), 1);
    let packed = encoding::gzip(body.as_bytes());
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(
            &secret,
            "/v1/messages",
            &[("Content-Encoding", "gzip")],
            &packed,
        ),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    let [_, decoded] = a.requests().try_into().unwrap();
    assert_eq!(decoded.body, body.as_bytes());
    assert!(header(&decoded, "content-encoding").is_empty());
    assert_eq!(header(&decoded, "content-length"), [body.len().to_string()]);
}

/// The Gateway route (profiles off or inactive) forwards a gzip body and its
/// `Content-Encoding` as they are; only the length is the proxy's.
#[tokio::test]
async fn gateway_route_forwards_gzip_bodies_as_they_are() {
    let default = mock("D").await;
    let plain = br#"{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}"#;
    let packed = encoding::gzip(plain);
    for state in [
        Arc::new(base_state(&default.url, None)),
        with_routes(
            base_state(&default.url, None),
            ActiveRoutes::with_status(StoreStatus::Inactive),
            None,
        ),
    ] {
        let mut request = format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
            packed.len()
        )
        .into_bytes();
        request.extend_from_slice(&packed);
        let response = send(state, EntryPoint::Main, request).await;
        assert_eq!(status(&response), 200, "{response}");
    }
    let seen = default.requests();
    assert_eq!(seen.len(), 2);
    for request in seen {
        assert_eq!(request.body, packed);
        assert_eq!(header(&request, "content-encoding"), ["gzip"]);
        assert_eq!(
            header(&request, "content-length"),
            [packed.len().to_string()]
        );
        assert_eq!(header(&request, "content-type"), ["application/json"]);
    }
    // A coding named in Connection would be dropped as hop-by-hop and the
    // compressed bytes forwarded as plain: refused, nothing is sent.
    for connection in ["close, content-encoding", "Content-Encoding, close"] {
        let mut request = format!(
            "POST /v1/messages?beta=true HTTP/1.1\r\nHost: api.anthropic.com\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nConnection: {connection}\r\nContent-Length: {}\r\n\r\n",
            packed.len()
        )
        .into_bytes();
        request.extend_from_slice(&packed);
        let response = send(
            Arc::new(base_state(&default.url, None)),
            EntryPoint::Main,
            request,
        )
        .await;
        assert_eq!(status(&response), 400, "{response}");
        assert!(
            response.contains("content-encoding") || response.contains("Content-Encoding"),
            "{response}"
        );
        let got: Value =
            serde_json::from_str(&response[response.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(got["error"]["type"], "invalid_request_error");
    }
    assert_eq!(default.requests().len(), 2);
}

/// A body the mapping renamed is not the one the client digested: the
/// provider never receives the client's digest headers with it. An
/// unchanged body keeps them.
#[tokio::test]
async fn renamed_bodies_are_sent_without_the_client_digests() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (store, _, _) = mapping_store(&a.url, &b.url, true);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    let digests = [
        ("Content-MD5", "MOCK_MD5"),
        ("Digest", "sha-256=MOCK"),
        ("Content-Digest", "sha-256=:MOCK:"),
        ("Repr-Digest", "sha-256=:MOCK:"),
    ];
    let renamed = br#"{"max_tokens":8,"model":"claude-opus-5-5","messages":[]}"#;
    let unchanged = br#"{"model":"claude-sonnet-5-5","messages":[]}"#;
    for body in [&renamed[..], &unchanged[..]] {
        let response = send_bytes(
            Arc::clone(&state),
            mapped_request(&secret, "/v1/messages", &digests, body),
        )
        .await;
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    }
    let [renamed, unchanged] = a.requests().try_into().unwrap();
    assert_eq!(
        renamed.body,
        br#"{"max_tokens":8,"model":"glm-5","messages":[]}"#
    );
    assert_eq!(
        unchanged.body,
        br#"{"model":"claude-sonnet-5-5","messages":[]}"#
    );
    for (name, value) in digests {
        assert!(header(&renamed, name).is_empty(), "{name}");
        assert_eq!(header(&unchanged, name), [value], "{name}");
    }
}

/// Provider profiles decode a gzip body before the mapping reads it: the
/// provider receives the plain, mapped body without the headers that
/// described the compressed bytes. A body that cannot be decoded is
/// refused at once and reaches no provider.
#[tokio::test]
async fn provider_routes_decode_gzip_bodies() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (store, _, _) = mapping_store(&a.url, &b.url, false);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    let body = br#"{"max_tokens":8,"model":"claude-opus-5-5","messages":[]}"#;
    let expected = br#"{"max_tokens":8,"model":"glm-5","messages":[]}"#;
    let packed = encoding::gzip(body);
    let encoded_headers = [
        ("Content-Encoding", "gzip"),
        ("Content-MD5", "MOCK_MD5"),
        ("Digest", "sha-256=MOCK"),
        ("Content-Digest", "sha-256=:MOCK:"),
        ("Repr-Digest", "sha-256=:MOCK:"),
        ("anthropic-version", "2023-06-01"),
    ];
    for path in [
        "/v1/messages?beta=true",
        "/v1/messages/count_tokens?beta=true",
    ] {
        let response = send_bytes(
            Arc::clone(&state),
            mapped_request(&secret, path, &encoded_headers, &packed),
        )
        .await;
        assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    }
    let seen = a.requests();
    assert_eq!(seen.len(), 2);
    for request in &seen {
        assert_eq!(request.body, expected);
        assert_eq!(
            header(request, "content-length"),
            [expected.len().to_string()]
        );
        for name in [
            "content-encoding",
            "content-md5",
            "digest",
            "content-digest",
            "repr-digest",
        ] {
            assert!(header(request, name).is_empty(), "{name}");
        }
        assert_eq!(header(request, "content-type"), ["application/json"]);
        assert_eq!(header(request, "anthropic-version"), ["2023-06-01"]);
        assert_eq!(header(request, "authorization"), [bearer(KEY_A)]);
    }
    // Refused locally: not gzip, truncated, another coding, two codings.
    let not_mapped = br#"{"model":"claude-sonnet-5-5"}"#;
    type Headers<'a> = &'a [(&'a str, &'a str)];
    let cases: [(Headers, Vec<u8>, u16); 6] = [
        (&[("Content-Encoding", "gzip")], body.to_vec(), 400),
        (
            &[("Content-Encoding", "gzip")],
            packed[..packed.len() - 4].to_vec(),
            400,
        ),
        (&[("Content-Encoding", "br")], packed.clone(), 415),
        (&[("Content-Encoding", "gzip, gzip")], packed.clone(), 415),
        (
            &[("Content-Encoding", "gzip"), ("Content-Encoding", "gzip")],
            packed.clone(),
            415,
        ),
        (
            &[
                ("Content-Encoding", "identity"),
                ("Content-Encoding", "identity, br"),
            ],
            not_mapped.to_vec(),
            415,
        ),
    ];
    for (headers, request_body, code) in cases {
        let response = send_bytes(
            Arc::clone(&state),
            mapped_request(&secret, "/v1/messages", headers, &request_body),
        )
        .await;
        assert_eq!(status(&response), code, "{headers:?}: {response}");
        assert!(
            response
                .to_ascii_lowercase()
                .contains("x-should-retry: false"),
            "{response}"
        );
        let got: Value =
            serde_json::from_str(&response[response.find("\r\n\r\n").unwrap() + 4..]).unwrap();
        assert_eq!(got["type"], "error");
        assert_eq!(got["error"]["type"], "invalid_request_error");
    }
    // A gzip body over the limit once decoded: 413 request_too_large.
    let member = encoding::gzip(&vec![0u8; 1024 * 1024]);
    let oversize = member.repeat(encoding::MAX_DECODED_BODY_BYTES / (1024 * 1024) + 1);
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(
            &secret,
            "/v1/messages",
            &[("Content-Encoding", "gzip")],
            &oversize,
        ),
    )
    .await;
    assert_eq!(status(&response), 413, "{response}");
    assert!(
        response.contains(r#""type":"request_too_large""#),
        "{response}"
    );
    assert_eq!(a.requests().len(), 2);
    assert!(b.requests().is_empty() && default.requests().is_empty());
    assert_secret_stays(&[&a, &b, &default], &secret);
}

/// §4.3 "a switch during classification": the plan comes from the
/// snapshot the credential was checked against, whatever is applied by the
/// time the body is read.
#[tokio::test]
async fn the_plan_uses_the_snapshot_of_the_decision() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let (store, _, profile_b) = mapping_store(&a.url, &b.url, true);
    let state = profile_state(&store, &default.url);
    let runtime = state.profiles.as_ref().unwrap();
    let secret = secret(&store);
    let headers = vec![("Authorization".to_string(), bearer(&secret))];
    let crate::provider_profiles::MainDecision::Forward(grant) = runtime.decide(&headers) else {
        panic!("not granted");
    };
    let mut on_b = store.clone();
    on_b.active.claude = Some(profile_b);
    on_b.revision = 2;
    runtime.replace_routes(ActiveRoutes::from_store(&on_b, false).unwrap());
    let pinned = grant
        .pin(
            "POST",
            "/v1/messages",
            &headers,
            br#"{"model":"claude-opus-5-5"}"#.to_vec(),
        )
        .unwrap();
    assert_eq!(pinned.route().name, "A");
    assert_eq!(pinned.model_plan().body().as_ref(), br#"{"model":"glm-5"}"#);
    // The next decision sees B (trivial: the body is not read).
    let crate::provider_profiles::MainDecision::Forward(grant) = runtime.decide(&headers) else {
        panic!("not granted");
    };
    let pinned = grant
        .pin("POST", "/v1/messages", &headers, b"{not json".to_vec())
        .unwrap();
    assert_eq!(pinned.route().name, "B");
    assert_eq!(pinned.model_plan().body().as_ref(), b"{not json");
}

/// A streaming gateway that waits `delay` before answering (so a switch
/// can land before the first event), then sends `chunks` events.
async fn delayed_mock(name: &'static str, delay: Duration, chunks: usize) -> Mock {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                let mut reader = BufReader::new(stream);
                while let Ok(request) = read_http_request(&mut reader).await {
                    recorded.lock().unwrap().push(request);
                    tokio::time::sleep(delay).await;
                    let writer = reader.get_mut();
                    if writer
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    for index in 0..chunks {
                        let data = format!("data: {name}{index}\n\n");
                        let chunk = format!("{:x}\r\n{data}\r\n", data.len());
                        if writer.write_all(chunk.as_bytes()).await.is_err() {
                            return;
                        }
                        let _ = writer.flush().await;
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    if writer.write_all(b"0\r\n\r\n").await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Mock { url, seen }
}

async fn wait_for_requests(mock: &Mock, count: usize) {
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while mock.requests().len() < count {
        assert!(
            std::time::Instant::now() < deadline,
            "{} never got {count}",
            mock.url
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// §4.3 on one keep-alive connection: a switch before the first event and
/// one in the middle of a stream never touch the request in flight (its
/// provider and its renamed body were fixed at selection); each next
/// request plans again.
#[tokio::test]
async fn mapped_streams_stay_pinned_across_switches() {
    let delay = Duration::from_millis(400);
    let (a, b, default) = (
        delayed_mock("A", delay, 4).await,
        delayed_mock("B", delay, 4).await,
        mock("D").await,
    );
    let (store, profile_a, profile_b) = mapping_store(&a.url, &b.url, true);
    // B's own profile maps Opus to another name.
    let mut on_b = store.clone();
    let pb = on_b.providers[1].id.clone();
    let profile = on_b
        .profiles
        .iter_mut()
        .find(|profile| profile.id == profile_b)
        .unwrap();
    profile.tiers.opus = Some(StoreTier {
        provider: pb,
        model: Some("kimi-k3".into()),
    });
    on_b.active.claude = Some(profile_b);
    on_b.revision = 2;
    let mut back = store.clone();
    back.active.claude = Some(profile_a);
    back.revision = 3;
    let state = profile_state(&store, &default.url);
    let runtime = state.profiles.as_ref().unwrap();
    let secret = secret(&store);
    let body = br#"{"model":"claude-opus-5-5","stream":true}"#;
    let request = |close: bool| {
        let mut bytes = mapped_request(&secret, "/v1/messages?beta=true", &[], body);
        if !close {
            let text = String::from_utf8(bytes).unwrap();
            bytes = text
                .replacen("Connection: close", "Connection: keep-alive", 1)
                .into_bytes();
        }
        bytes
    };
    let mut tls = tls_to(Arc::clone(&state), EntryPoint::Main).await;
    // 1: A has the request, nothing answered yet; the switch lands now.
    tls.write_all(&request(false)).await.unwrap();
    wait_for_requests(&a, 1).await;
    runtime.replace_routes(ActiveRoutes::from_store(&on_b, false).unwrap());
    let mut seen = Vec::new();
    read_until(&mut tls, &mut seen, b"data: A3").await;
    read_until(&mut tls, &mut seen, b"0\r\n\r\n").await;
    assert!(!String::from_utf8_lossy(&seen).contains("data: B"));
    assert_eq!(a.requests()[0].body, br#"{"model":"glm-5","stream":true}"#);
    // 2: the next request on the connection goes to B under B's mapping; a
    // switch back lands in the middle of its stream.
    tls.write_all(&request(false)).await.unwrap();
    let mut seen = Vec::new();
    read_until(&mut tls, &mut seen, b"data: B1").await;
    runtime.replace_routes(ActiveRoutes::from_store(&back, false).unwrap());
    read_until(&mut tls, &mut seen, b"data: B3").await;
    read_until(&mut tls, &mut seen, b"0\r\n\r\n").await;
    assert!(!String::from_utf8_lossy(&seen).contains("data: A"));
    let [to_b] = b.requests().try_into().unwrap();
    assert_eq!(to_b.body, br#"{"model":"kimi-k3","stream":true}"#);
    assert_eq!(header(&to_b, "x-api-key"), [KEY_B]);
    // 3: and the one after goes back to A.
    tls.write_all(&request(true)).await.unwrap();
    let mut rest = Vec::new();
    let _ = timeout(Duration::from_secs(10), tls.read_to_end(&mut rest)).await;
    assert!(String::from_utf8_lossy(&rest).contains("data: A3"));
    assert_eq!(a.requests().len(), 2);
    assert_eq!(a.requests()[1].body, br#"{"model":"glm-5","stream":true}"#);
    assert_secret_stays(&[&a, &b, &default], &secret);
}

/// §4.3: a request the client cancels mid-stream is never sent again, and
/// nothing is retried on another provider.
#[tokio::test]
async fn a_cancelled_mapped_request_is_never_resent() {
    let (a, b, default) = (slow_mock("A", 20).await, mock("B").await, mock("D").await);
    let (store, _, _) = mapping_store(&a.url, &b.url, true);
    let state = profile_state(&store, &default.url);
    let secret = secret(&store);
    let mut tls = tls_to(Arc::clone(&state), EntryPoint::Main).await;
    tls.write_all(&mapped_request(
        &secret,
        "/v1/messages",
        &[],
        br#"{"model":"claude-opus-5-5"}"#,
    ))
    .await
    .unwrap();
    let mut seen = Vec::new();
    read_until(&mut tls, &mut seen, b"data: A1").await;
    drop(tls);
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(a.requests().len(), 1);
    assert!(b.requests().is_empty() && default.requests().is_empty());
}

/// §2.4: the capabilities path answers this environment's CLI over the
/// verified TLS with the store schemas, the user and the run; with
/// profiles off it is the 204 fallback; nothing listening is "not
/// running"; another CA is refused.
#[tokio::test(flavor = "multi_thread")]
async fn capabilities_path_and_probe() {
    use crate::provider_cli::{Capability, probe_capabilities};
    let default = mock("D").await;
    let (store, _, _) = mapping_store("http://127.0.0.1:9", "http://127.0.0.1:9/b", true);
    let dir = tempfile::tempdir().unwrap();
    let ca = test_ca();
    let ca_path = dir.path().join("ca.crt");
    std::fs::write(&ca_path, &ca.0).unwrap();
    std::fs::write(ca_path.with_extension("key"), &ca.1).unwrap();
    let mut on = State::for_process(config_with_ca(
        &default.url,
        None,
        ca.clone(),
        "127.0.0.1:0",
    ))
    .unwrap();
    on.profiles = Some(Arc::new(ProfileRuntime::new(
        ActiveRoutes::from_store(&store, false).unwrap(),
        None,
    )));
    let on = Arc::new(on);
    let body = on.profiles.as_ref().unwrap().capabilities_body();
    let parsed = crate::provider_store::Capabilities::parse(&body).unwrap();
    assert_eq!(parsed.capabilities, 1);
    assert_eq!(parsed.store_schemas, [1, 2]);
    assert_eq!(parsed.user, crate::provider_store::current_user());
    assert_eq!(parsed.run_id, on.profiles.as_ref().unwrap().run_id());
    // Like the state path: only with the token bound to this path (no
    // token, the state path's token, or another key's is the 204 fallback).
    let capabilities = |token: Option<String>| {
        let header = token
            .map(|token| format!("{}: {token}\r\n", crate::local_proxy::STATE_TOKEN_HEADER))
            .unwrap_or_default();
        format!(
            "GET {} HTTP/1.1\r\nHost: api.anthropic.com\r\n{header}Connection: close\r\n\r\n",
            capabilities_path()
        )
    };
    let key = on.ca_key_pem.to_string();
    for (token, expected) in [
        (None, 204),
        (Some(crate::local_proxy::state_token(&key)), 204),
        (
            Some(crate::local_proxy::local_path_token(
                &capabilities_path(),
                "another key",
            )),
            204,
        ),
        (
            Some(crate::local_proxy::local_path_token(
                &capabilities_path(),
                &key,
            )),
            200,
        ),
    ] {
        let response = send(Arc::clone(&on), EntryPoint::Main, capabilities(token)).await;
        assert_eq!(status(&response), expected, "{response}");
    }
    let address = serve(Arc::clone(&on)).await;
    let config = probe_config(&address, &ca_path);
    let probed = tokio::task::spawn_blocking(move || probe_capabilities(&config))
        .await
        .unwrap();
    assert_eq!(probed, Capability::Supported);
    // Profiles off on a listener with this CA: 204.
    let off = State::for_process(config_with_ca(&default.url, None, ca, "127.0.0.1:0")).unwrap();
    let address = serve(Arc::new(off)).await;
    let config = probe_config(&address, &ca_path);
    let probed = tokio::task::spawn_blocking(move || probe_capabilities(&config))
        .await
        .unwrap();
    assert_eq!(probed, Capability::Undeclared);
    // Another CA: refused.
    let mut forged = base_state(&default.url, None);
    forged.profiles = Some(Arc::new(ProfileRuntime::new(
        ActiveRoutes::from_store(&store, false).unwrap(),
        None,
    )));
    let address = serve(Arc::new(forged)).await;
    let config = probe_config(&address, &ca_path);
    let probed = tokio::task::spawn_blocking(move || probe_capabilities(&config))
        .await
        .unwrap();
    assert!(matches!(probed, Capability::Refused(_)), "{probed:?}");
    // Nothing listening: the only "not running".
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap().to_string();
    drop(closed);
    let config = probe_config(&address, &ca_path);
    let probed = tokio::task::spawn_blocking(move || probe_capabilities(&config))
        .await
        .unwrap();
    assert_eq!(probed, Capability::NotRunning);
    assert!(default.requests().is_empty());
}

#[test]
fn capabilities_path_is_204_fallback_when_off() {
    let request = IncomingRequest {
        method: "GET".into(),
        target: "/.well-known/ktest-local-proxy/capabilities".into(),
        http_version: "HTTP/1.1".into(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    assert!(local_sidecar_response(&request).is_none());
    assert!(!is_forwarded_anthropic_path(
        "/.well-known/ktest-local-proxy/capabilities"
    ));
}

/// A provider whose saved key is a local secret (an earlier version could
/// save one) leaves the store usable: inactive, nothing changes for the
/// others; active, or as a mapped tier, only the requests that would go to
/// it are refused (503 with `x-should-retry: false`, naming it), and its key
/// is never sent.
#[tokio::test]
async fn a_saved_local_secret_key_refuses_only_its_provider() {
    let (a, b, default) = (mock("A").await, mock("B").await, mock("D").await);
    let bad = format!("other-local-{}", "A".repeat(43));
    let (mut store, profile_a, profile_b) = mapping_store(&a.url, &b.url, true);
    store.providers[1].credential = crate::provider_store::Secret::new(bad.clone());
    // The load-time check accepts it: one bad record does not take down the
    // store (every request would otherwise be 503 `broken`).
    store.validate(None).unwrap();
    let secret = secret(&store);
    let refused = |response: &str| {
        assert_eq!(status(response), 503, "{response}");
        assert!(response.contains("「B」"), "{response}");
        assert!(
            response.contains("\r\nx-should-retry: false\r\n"),
            "{response}"
        );
        assert!(!response.contains(&bad), "{response}");
    };
    let body = |model: &str| format!(r#"{{"model":"{model}","max_tokens":1}}"#);
    // Active profile A: its default tier works, its haiku tier (on B) is
    // refused.
    let state = profile_state(&store, &default.url);
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(
            &secret,
            "/v1/messages",
            &[],
            body("claude-sonnet-5-5").as_bytes(),
        ),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    let response = send_bytes(
        Arc::clone(&state),
        mapped_request(
            &secret,
            "/v1/messages",
            &[],
            body("claude-haiku-4-5").as_bytes(),
        ),
    )
    .await;
    refused(&response);
    // B active: every request to it is refused; switching back to A works.
    store.active.claude = Some(profile_b);
    let state = profile_state(&store, &default.url);
    let response = send(
        state,
        EntryPoint::Main,
        messages(&[("Authorization", &bearer(&secret))], "{}"),
    )
    .await;
    refused(&response);
    store.active.claude = Some(profile_a);
    let state = profile_state(&store, &default.url);
    let response = send_bytes(
        state,
        mapped_request(
            &secret,
            "/v1/messages",
            &[],
            body("claude-sonnet-5-5").as_bytes(),
        ),
    )
    .await;
    assert_eq!(status(&response), 200, "{response}");
    assert!(b.requests().is_empty(), "B never received anything");
    assert_eq!(a.requests().len(), 2);
    assert!(default.requests().is_empty());
}

/// A store whose active profile is the one-click provider `init` creates
/// for `url`; with `mapped`, the Opus tier renames to `glm-5`.
fn one_click_store(url: &str, mapped: bool) -> Store {
    let mut store = new_store();
    let provider = store.new_provider(
        "A",
        Template::Custom,
        url,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::one_click(url),
    );
    let id = provider.id.clone();
    let profile = store.add_provider_with_profile(provider);
    if mapped {
        let entry = store
            .profiles
            .iter_mut()
            .find(|entry| entry.id == profile)
            .unwrap();
        entry.tiers.opus = Some(StoreTier {
            provider: id,
            model: Some("glm-5".into()),
        });
    }
    store.active.claude = Some(profile);
    store.validate(None).unwrap();
    store
}

/// [`profile_state`] with `hosts` as the distribution's gzip hosts.
fn gzip_host_state(store: &Store, default_url: &str, hosts: &'static [&'static str]) -> Arc<State> {
    crate::provider_profiles::TEST_GZIP_REQUEST_HOSTS.with(|cell| cell.set(Some(hosts)));
    let state = profile_state(store, default_url);
    crate::provider_profiles::TEST_GZIP_REQUEST_HOSTS.with(|cell| cell.set(None));
    state
}

/// The provider `init` created for a gzip host receives a gzip request as
/// gzip: the client's own bytes when the body is unchanged, the mapped body
/// compressed again otherwise, with one `Content-Encoding` and the length
/// of the bytes sent. A plain request stays plain; any other provider (or
/// the same one-click provider on another host) receives plain bodies.
#[tokio::test]
async fn gzip_provider_receives_gzip_and_others_plain() {
    let (a, default) = (mock("A").await, mock("D").await);
    let body = br#"{"model":"claude-opus-5-5","messages":[]}"#;
    let mapped = br#"{"model":"glm-5","messages":[]}"#;
    let packed = encoding::gzip(body);
    let gzip_headers: &[(&str, &str)] = &[
        ("Content-Encoding", "gzip"),
        ("Content-Digest", "sha-256=:MOCK:"),
    ];
    let send_one = |state: &Arc<State>, secret: &str, headers: &[(&str, &str)], body: &[u8]| {
        send_bytes(
            Arc::clone(state),
            mapped_request(secret, "/v1/messages", headers, body),
        )
    };
    // Unmapped: the client's compressed bytes, unchanged.
    let store = one_click_store(&a.url, false);
    let secret_plain = secret(&store);
    let state = gzip_host_state(&store, &default.url, &["127.0.0.1"]);
    let response = send_one(&state, &secret_plain, gzip_headers, &packed).await;
    assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    // Mapped: the renamed body, compressed again.
    let store = one_click_store(&a.url, true);
    let secret_mapped = secret(&store);
    let state_mapped = gzip_host_state(&store, &default.url, &["127.0.0.1"]);
    let response = send_one(&state_mapped, &secret_mapped, gzip_headers, &packed).await;
    assert!(response.contains(r#"{"gw":"A"}"#), "{response}");
    // Plain inbound stays plain (mapped).
    send_one(&state_mapped, &secret_mapped, &[], body).await;
    // Another host: the same one-click provider receives plain bodies.
    let state_other = gzip_host_state(&store, &default.url, &["ccyou.dev"]);
    send_one(&state_other, &secret_mapped, gzip_headers, &packed).await;
    let [unchanged, renamed, plain, other] = a.requests().try_into().unwrap();
    assert_eq!(unchanged.body, packed);
    assert_eq!(header(&unchanged, "content-encoding"), ["gzip"]);
    assert_eq!(
        header(&unchanged, "content-length"),
        [packed.len().to_string()]
    );
    assert!(header(&unchanged, "content-digest").is_empty());
    assert_eq!(
        encoding::gunzip(&renamed.body, 1024).unwrap(),
        mapped.as_slice()
    );
    assert_eq!(header(&renamed, "content-encoding"), ["gzip"]);
    assert_eq!(
        header(&renamed, "content-length"),
        [renamed.body.len().to_string()]
    );
    assert!(header(&renamed, "content-digest").is_empty());
    for request in [&plain, &other] {
        assert_eq!(request.body, mapped);
        assert!(header(request, "content-encoding").is_empty());
        assert_eq!(
            header(request, "content-length"),
            [mapped.len().to_string()]
        );
    }
    assert!(default.requests().is_empty());
    assert_secret_stays(&[&a, &default], &secret_plain);
    assert_secret_stays(&[&a, &default], &secret_mapped);
}
