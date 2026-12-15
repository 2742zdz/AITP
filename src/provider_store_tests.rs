//! Store, commit, recovery, migration and import tests (provider profiles).
//! Every test uses its own directories; the Claude directory is set per
//! thread (`TEST_CLAUDE_DIR`), never through the process environment.

use super::*;

const LISTEN: &str = "127.0.0.1:40001";
const URL_A: &str = "https://a.example";
const URL_B: &str = "https://b.example";
const KEY_A: &str = "sk-test-A-0001";
const KEY_A2: &str = "sk-test-A-0002";
const KEY_B: &str = "sk-test-B-0001";

struct Env {
    _dir: tempfile::TempDir,
    paths: StoreCtx,
    claude: PathBuf,
}

/// This process's environment for a call that reads only its Claude
/// settings (`TEST_CLAUDE_DIR`); the store directory is not used.
fn process_store() -> StoreCtx {
    StoreCtx::for_dir(Path::new("unused"))
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let claude = dir.path().join("claude");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&claude).unwrap();
        TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = Some(claude.clone()));
        Self {
            paths: StoreCtx::for_dir(&home),
            claude,
            _dir: dir,
        }
    }

    fn listen(&self) -> Option<SocketAddr> {
        LISTEN.parse().ok()
    }

    fn write_config(&self, config: &AppConfig) {
        private_file::write(&self.paths.config, &config_bytes(config).unwrap()).unwrap();
    }

    fn config(&self) -> AppConfig {
        read_config(&self.paths).unwrap().unwrap()
    }

    fn config_digest(&self) -> String {
        sha256_hex(&fs::read(&self.paths.config).unwrap())
    }

    fn loaded(&self) -> (Store, String) {
        match load(&self.paths.store, self.listen()) {
            Loaded::Ok(store, digest) => (*store, digest),
            other => panic!("store not loadable: {}", other.describe()),
        }
    }

    fn settings_path(&self) -> PathBuf {
        self.claude.join("settings.json")
    }

    fn write_settings(&self, token: &str) {
        let settings = serde_json::json!({"env": {
            "CLAUDE_CODE_OAUTH_TOKEN": token,
            "https_proxy": format!("http://{LISTEN}"),
            "NODE_EXTRA_CA_CERTS": "/ca/test-ca.crt",
        }});
        fs::write(
            self.settings_path(),
            serde_json::to_vec_pretty(&settings).unwrap(),
        )
        .unwrap();
    }

    fn settings_token(&self) -> String {
        let settings: Value =
            serde_json::from_slice(&fs::read(self.settings_path()).unwrap()).unwrap();
        settings["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
            .as_str()
            .unwrap()
            .to_string()
    }

    fn journal_exists(&self) -> bool {
        self.paths.journal.exists()
    }

    fn corrupt_journals(&self) -> usize {
        fs::read_dir(&self.paths.dir)
            .unwrap()
            .filter(|entry| {
                entry
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{JOURNAL_FILE}.corrupt-"))
            })
            .count()
    }

    /// A migrated store (provider A, its grant) and the config it projects.
    fn migrated(&self) -> (Store, String) {
        let config = app_config(Some((URL_A, KEY_A)), None);
        self.write_config(&config);
        let (store, warning) = migrated_store(&process_store(), &config);
        assert!(warning.is_none());
        let store = store.unwrap();
        let mut target = config.clone();
        target.providers.claude = store.projection();
        commit(
            &self.paths,
            None,
            Op::Create,
            store,
            Some(&target),
            SettingsStep::None,
            self.listen(),
        )
        .unwrap();
        self.loaded()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = None);
        crash_after(None);
    }
}

fn app_config(claude: Option<(&str, &str)>, codex: Option<(&str, &str)>) -> AppConfig {
    let route = |(base_url, api_key): (&str, &str)| ProviderCredential {
        base_url: base_url.to_string(),
        api_key: api_key.to_string(),
    };
    let top = claude
        .or(codex)
        .unwrap_or(("https://top.example", "sk-test-top"));
    AppConfig {
        version: CONFIG_VERSION.get(),
        base_url: top.0.to_string(),
        api_key: top.1.to_string(),
        listen: LISTEN.to_string(),
        ca_cert_path: "/ca/test-ca.crt".to_string(),
        ca_key_path: "/ca/test-ca.key".to_string(),
        chatgpt_chat_passthrough: true,
        desktop_browser_use: true,
        upstream_proxy: None,
        providers: ProviderCredentials {
            claude: claude.map(route),
            codex: codex.map(route),
        },
    }
}

/// `store` with provider B added (manual, Bearer) and activated when asked.
fn with_b(store: &Store, activate: bool) -> Store {
    let mut next = store.clone();
    let provider = next.new_provider(
        "B",
        Template::Custom,
        URL_B,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::manual(),
    );
    let profile = next.add_provider_with_profile(provider);
    if activate {
        next.active.claude = Some(profile);
    }
    next
}

fn valid_store_json() -> Value {
    let mut store = Store::new_empty();
    store.revision = 1;
    store.ensure_local_secret();
    let provider = store.new_provider(
        "a.example",
        Template::Custom,
        URL_A,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::one_click(URL_A),
    );
    let profile = store.add_provider_with_profile(provider);
    store.active.claude = Some(profile);
    serde_json::to_value(&store).unwrap()
}

#[test]
fn schema_detected_before_strict_parse() {
    assert!(matches!(
        classify(br#"{"schema":3,"x":1}"#, None),
        Loaded::FutureSchema(3)
    ));
    // Schema 2 is read now, strictly.
    assert!(matches!(
        classify(br#"{"schema":2,"x":1}"#, None),
        Loaded::Corrupt(reason) if reason.starts_with("shape")
    ));
    assert!(matches!(
        classify(br#"{"schema":"1"}"#, None),
        Loaded::Corrupt(_)
    ));
    assert!(matches!(classify(br#"{"x":1}"#, None), Loaded::Corrupt(_)));
    assert!(matches!(classify(b"[1]", None), Loaded::Corrupt(_)));
}

#[test]
fn load_classification_matrix() {
    let env = Env::new();
    let path = &env.paths.store;
    assert!(matches!(load(path, None), Loaded::Missing));

    let write = |value: &[u8]| private_file::write(path, value).unwrap();
    let valid = serde_json::to_vec_pretty(&valid_store_json()).unwrap();
    write(&valid);
    assert!(matches!(load(path, None), Loaded::Ok(..)));

    write(b"{");
    assert!(matches!(load(path, None), Loaded::Corrupt(reason) if reason == "syntax"));
    let mut unknown = valid_store_json();
    unknown["extra"] = Value::Bool(true);
    write(&serde_json::to_vec(&unknown).unwrap());
    assert!(matches!(load(path, None), Loaded::Corrupt(reason) if reason.starts_with("shape")));
    let mut dangling = valid_store_json();
    dangling["profiles"][0]["tiers"]["default"]["provider"] = "p_000000000000".into();
    write(&serde_json::to_vec(&dangling).unwrap());
    assert!(matches!(load(path, None), Loaded::Corrupt(reason) if reason.starts_with("invalid")));
    let mut large = valid.clone();
    large.extend(std::iter::repeat_n(b' ', MAX_STORE_BYTES));
    write(&large);
    assert!(matches!(load(path, None), Loaded::Corrupt(reason) if reason == "too_large"));
    write(br#"{"schema":7}"#);
    assert!(matches!(load(path, None), Loaded::FutureSchema(7)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        write(&valid);
        let link = env.paths.dir.join("link.json");
        std::os::unix::fs::symlink(path, &link).unwrap();
        assert!(matches!(load(&link, None), Loaded::Unreadable(reason) if reason == "symlink"));
        assert!(matches!(load(&env.paths.dir, None), Loaded::Unreadable(_)));
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            // root reads anything: check the owner instead.
            std::os::unix::fs::chown(path, Some(4242), None).unwrap();
            assert!(
                matches!(load(path, None), Loaded::Unreadable(reason) if reason == "foreign_owner")
            );
        } else {
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(
                matches!(load(path, None), Loaded::Unreadable(reason) if reason == "permission")
            );
        }
    }
}

#[test]
fn validate_official_setup_token_both_ways() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    base.validate(None).unwrap();
    let edit = |change: &dyn Fn(&mut Provider)| {
        let mut store = base.clone();
        change(&mut store.providers[0]);
        store.validate(None)
    };
    let official = |provider: &mut Provider| {
        provider.template = Template::Official;
        provider.auth_style = AuthStyle::SetupToken;
        provider.base_url = OFFICIAL_BASE_URL.to_string();
        provider.source = Source::manual();
    };
    // A store with only the official provider (its profile is one-click).
    let mut official_store = base.clone();
    official(&mut official_store.providers[0]);
    official_store.profiles[0].source = Source::manual();
    official_store.validate(None).unwrap();
    let edit_official = |change: &dyn Fn(&mut Provider)| {
        let mut store = official_store.clone();
        change(&mut store.providers[0]);
        store.validate(None)
    };
    assert!(edit_official(&|p| p.auth_style = AuthStyle::Bearer).is_err());
    assert!(edit_official(&|p| p.base_url = URL_B.to_string()).is_err());
    assert!(edit(&|p| p.auth_style = AuthStyle::SetupToken).is_err());
    // A custom provider may use the official URL with a real API key.
    let mut custom_official_url = base.clone();
    custom_official_url.providers[0].base_url = OFFICIAL_BASE_URL.to_string();
    custom_official_url.providers[0].auth_style = AuthStyle::XApiKey;
    custom_official_url.providers[0].source = Source::manual();
    custom_official_url.profiles[0].source = Source::manual();
    custom_official_url.validate(None).unwrap();
    // Egress through this listener is refused; the local secret saved as a
    // key does not invalidate the store (requests to that provider are
    // refused instead).
    assert!(
        edit(&|p| p.egress = EgressSetting::parse(&format!("http://{LISTEN}")).unwrap()).is_ok()
    );
    let mut looped = base.clone();
    looped.providers[0].egress = EgressSetting::parse(&format!("http://{LISTEN}")).unwrap();
    assert!(looped.validate(LISTEN.parse().ok()).is_err());
    let mut secret_key = base.clone();
    secret_key.providers[0].credential = secret_key.local_secret.clone().unwrap();
    secret_key.validate(None).unwrap();
}

#[test]
fn revision_checked_add_overflow_refused() {
    let env = Env::new();
    let (mut store, _) = env.migrated();
    store.revision = u64::MAX;
    private_file::write(&env.paths.store, &store.to_bytes().unwrap()).unwrap();
    let (current, digest) = env.loaded();
    let before = fs::read(&env.paths.store).unwrap();
    let error = commit(
        &env.paths,
        Some((&current, &digest)),
        Op::Switch,
        current.clone(),
        None,
        SettingsStep::None,
        env.listen(),
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("cannot advance"), "{error}");
    assert_eq!(fs::read(&env.paths.store).unwrap(), before);
    assert!(!env.journal_exists());
}

/// Switches from the migrated store to provider B, crashing after `step`.
fn crashed_switch(env: &Env, step: Step) -> (String, String, AppConfig) {
    let (store, digest) = env.loaded();
    let config_before = env.config_digest();
    let next = with_b(&store, true);
    let mut target = env.config();
    target.providers.claude = next.projection();
    crash_after(Some(step));
    let result = commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Switch,
        next,
        Some(&target),
        SettingsStep::None,
        env.listen(),
    );
    crash_after(None);
    assert!(result.is_err(), "{step:?}");
    assert!(env.journal_exists());
    (digest, config_before, target)
}

#[test]
fn recovery_table_r0_to_r11() {
    // R0: no journal.
    let env = Env::new();
    env.migrated();
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.message.is_none() && !recovery.pending_journal);

    // R1: crash before the store write.
    let (digest, config_before, _) = crashed_switch(&env, Step::Journal);
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("previous switch was interrupted before saving; nothing changed")
    );
    assert!(!env.journal_exists());
    assert_eq!(env.loaded().1, digest);
    assert_eq!(env.config_digest(), config_before);

    // R2: crash after the store, before config: config finished.
    let (_, _, target) = crashed_switch(&env, Step::Store);
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("finished interrupted switch (revision 2)")
    );
    assert!(!env.journal_exists());
    assert!(env.config() == target);

    // R3 (no settings step): crash after config.
    let env = Env::new();
    env.migrated();
    let (_, _, target) = crashed_switch(&env, Step::Config);
    let recovery = recover(&env.paths, Caller::Proxy, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("finished interrupted switch (revision 2)")
    );
    assert!(env.config() == target);
    assert!(!env.journal_exists());

    // R5: an unreadable journal is kept aside; consistent store and config
    // continue.
    fs::write(&env.paths.journal, b"not json").unwrap();
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.pending_journal && !recovery.refuse_writes);
    assert_eq!(
        recovery.message.as_deref(),
        Some(
            "an interrupted operation left an unreadable journal; run `ktest init …` to reconcile"
        )
    );
    assert_eq!(env.corrupt_journals(), 1);
    assert!(!env.journal_exists());
    // … and with config.json disagreeing with the store, writers refuse.
    let mut edited = env.config();
    edited.providers.claude = Some(ProviderCredential {
        base_url: "https://elsewhere.example".into(),
        api_key: "sk-test-other".into(),
    });
    env.write_config(&edited);
    fs::write(&env.paths.journal, br#"{"schema":9}"#).unwrap();
    assert!(
        recover(&env.paths, Caller::Cli, env.listen())
            .unwrap()
            .refuse_writes
    );

    // R6: a journal of a replaced store.
    let env = Env::new();
    env.migrated();
    crashed_switch(&env, Step::Journal);
    let mut journal: Value =
        serde_json::from_slice(&fs::read(&env.paths.journal).unwrap()).unwrap();
    journal["store_id"] = Uuid::new_v4().to_string().into();
    fs::write(&env.paths.journal, serde_json::to_vec(&journal).unwrap()).unwrap();
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("discarded a journal for a replaced store")
    );
    assert_eq!(env.corrupt_journals(), 1);

    // R7: the store moved on under the journal (manual edit or restore).
    let env = Env::new();
    env.migrated();
    crashed_switch(&env, Step::Journal);
    let (mut store, _) = env.loaded();
    store.revision = 9;
    private_file::write(&env.paths.store, &store.to_bytes().unwrap()).unwrap();
    let before = env.config_digest();
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.pending_journal);
    assert_eq!(env.corrupt_journals(), 1);
    assert_eq!(env.config_digest(), before);

    // R8: store done, config edited by a third party: not overwritten.
    let env = Env::new();
    env.migrated();
    crashed_switch(&env, Step::Store);
    let mut third_party = env.config();
    third_party.upstream_proxy = Some("direct".into());
    env.write_config(&third_party);
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.message.is_none());
    assert!(!env.journal_exists());
    assert!(env.config() == third_party);

    // R9: an interrupted migration with no store restarts.
    let env = Env::new();
    let config = app_config(Some((URL_A, KEY_A)), None);
    env.write_config(&config);
    let (store, _) = migrated_store(&process_store(), &config);
    crash_after(Some(Step::Journal));
    assert!(
        commit(
            &env.paths,
            None,
            Op::Create,
            store.unwrap(),
            Some(&config),
            SettingsStep::None,
            env.listen()
        )
        .is_err()
    );
    crash_after(None);
    let recovery = recover(&env.paths, Caller::Proxy, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("migration was interrupted; restarted")
    );
    assert!(!env.journal_exists());

    // R10: an I/O failure inside the commit names what happens next.
    let env = Env::new();
    env.migrated();
    let (store, digest) = env.loaded();
    let next = with_b(&store, true);
    let mut target = env.config();
    target.providers.claude = next.projection();
    // The store cannot be replaced (a non-empty directory in its place).
    let store_bytes_before = fs::read(&env.paths.store).unwrap();
    fs::remove_file(&env.paths.store).unwrap();
    fs::create_dir(&env.paths.store).unwrap();
    fs::write(env.paths.store.join("occupied"), b"").unwrap();
    let error = commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Switch,
        next,
        Some(&target),
        SettingsStep::None,
        env.listen(),
    )
    .err()
    .unwrap();
    assert!(
        format!("{error:#}")
            .contains("nothing was rolled back; the next command will finish or undo it"),
        "{error:#}"
    );
    assert!(env.journal_exists());
    fs::remove_dir_all(&env.paths.store).unwrap();
    fs::write(&env.paths.store, &store_bytes_before).unwrap();
    // R11: the next locked command undoes it (the store never changed).
    let config_before = env.config_digest();
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("previous switch was interrupted before saving; nothing changed")
    );
    assert_eq!(env.config_digest(), config_before);
    assert!(!env.journal_exists());
}

#[test]
fn settings_step_pending_for_the_proxy_and_finished_by_a_writer() {
    // R3 with a settings step, and R4.
    let env = Env::new();
    let (store, digest) = env.migrated();
    env.write_settings(KEY_A);
    let config = env.config();
    crash_after(Some(Step::Config));
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::Init,
            store.clone(),
            Some(&config),
            SettingsStep::WriteLocalSecret,
            env.listen()
        )
        .is_err()
    );
    crash_after(None);
    let recovery = recover(&env.paths, Caller::Proxy, env.listen()).unwrap();
    assert!(recovery.pending_journal && recovery.settings_pending);
    assert!(env.journal_exists());
    assert_eq!(env.settings_token(), KEY_A);
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert_eq!(
        recovery.message.as_deref(),
        Some("finished interrupted init (revision 2)")
    );
    assert_eq!(
        env.settings_token(),
        env.loaded().0.local_secret.unwrap().expose()
    );

    // R4: the settings step fails; the store and config are saved.
    let (store, digest) = env.loaded();
    fs::remove_file(env.settings_path()).unwrap();
    fs::create_dir(env.settings_path()).unwrap();
    let outcome = commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Init,
        store.clone(),
        Some(&config),
        SettingsStep::WriteLocalSecret,
        env.listen(),
    )
    .unwrap();
    assert!(outcome.settings_error.is_some());
    assert!(!env.journal_exists());
    let (saved, saved_digest) = env.loaded();
    assert_eq!(
        (outcome.store_id, outcome.revision, outcome.digest),
        (saved.store_id, 3, saved_digest)
    );
}

#[test]
fn first_init_interrupted_between_settings_and_state() {
    let env = Env::new();
    let config = app_config(Some((URL_A, KEY_A)), None);
    env.write_config(&config);
    let mut store = Store::new_empty();
    store.ensure_local_secret();
    let provider = store.new_provider(
        "a.example",
        Template::Custom,
        URL_A,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::one_click(URL_A),
    );
    let profile = store.add_provider_with_profile(provider);
    store.active.claude = Some(profile);
    let secret = store.local_secret.clone().unwrap();
    crash_after(Some(Step::SettingsFile));
    assert!(
        commit(
            &env.paths,
            None,
            Op::Init,
            store,
            Some(&config),
            SettingsStep::WriteLocalSecret,
            env.listen()
        )
        .is_err()
    );
    crash_after(None);
    let state = env.claude.join(".claude.json");
    assert_eq!(env.settings_token(), secret.expose());
    assert!(!state.exists());
    // The proxy leaves it pending; the next CLI writer finishes both files.
    let recovery = recover(&env.paths, Caller::Proxy, env.listen()).unwrap();
    assert!(recovery.settings_pending && env.journal_exists());
    recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(!env.journal_exists());
    let state: Value = serde_json::from_slice(&fs::read(&state).unwrap()).unwrap();
    assert_eq!(state["hasCompletedOnboarding"], true);
    assert_eq!(env.settings_token(), secret.expose());
    let settings: Value = serde_json::from_slice(&fs::read(env.settings_path()).unwrap()).unwrap();
    assert_eq!(settings["env"]["https_proxy"], format!("http://{LISTEN}"));
}

#[test]
fn config_only_op_recovery_by_config_digest() {
    for (step, expected) in [
        (
            Step::Journal,
            Some("previous codex_init was interrupted before saving; nothing changed — rerun it"),
        ),
        (Step::Config, Some("previous codex_init had completed")),
    ] {
        let env = Env::new();
        let (store, digest) = env.migrated();
        let before = env.config();
        let mut target = before.clone();
        target.providers.codex = Some(ProviderCredential {
            base_url: "https://codex.example".into(),
            api_key: "sk-test-codex".into(),
        });
        crash_after(Some(step));
        assert!(
            write_config_journaled(&env.paths, Some((&store, &digest)), Op::CodexInit, &target)
                .is_err()
        );
        crash_after(None);
        let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
        assert_eq!(recovery.message.as_deref(), expected, "{step:?}");
        assert!(!env.journal_exists());
        let expected_config = if step == Step::Journal {
            before
        } else {
            target
        };
        assert!(env.config() == expected_config);
    }
    // Neither digest: a third-party edit; the journal goes, nothing else.
    let env = Env::new();
    let (store, digest) = env.migrated();
    let mut target = env.config();
    target.upstream_proxy = Some("direct".into());
    crash_after(Some(Step::Journal));
    assert!(
        write_config_journaled(
            &env.paths,
            Some((&store, &digest)),
            Op::UpstreamProxy,
            &target
        )
        .is_err()
    );
    crash_after(None);
    let mut third_party = env.config();
    third_party.desktop_browser_use = false;
    env.write_config(&third_party);
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.message.is_none());
    assert!(env.config() == third_party);
    assert!(!env.journal_exists());
}

#[test]
fn migration_mapping_and_legacy_grant() {
    let env = Env::new();
    let config = app_config(Some(("https://gw.example:8443/v1/", KEY_A)), None);
    let (store, warning) = migrated_store(&process_store(), &config);
    assert!(warning.is_none());
    let store = store.unwrap();
    let provider = &store.providers[0];
    assert_eq!(provider.base_url, "https://gw.example:8443/v1");
    assert_eq!(provider.name, "gw.example:8443");
    assert_eq!(provider.template, Template::Custom);
    assert_eq!(provider.auth_style, AuthStyle::Bearer);
    assert!(provider.egress.is_inherit());
    assert_eq!(
        provider.source,
        Source::one_click("https://gw.example:8443/v1")
    );
    assert_eq!(provider.credential.expose(), KEY_A);
    let profile = store.active_profile().unwrap();
    assert_eq!(profile.tiers.default.provider, provider.id);
    assert_eq!(profile.source, provider.source);
    assert!(
        store
            .local_secret
            .as_ref()
            .unwrap()
            .expose()
            .starts_with("ktest-local-")
    );
    assert_eq!(store.legacy_grants.len(), 1);
    assert_eq!(store.legacy_grants[0].provider, provider.id);
    assert_eq!(
        store.legacy_grants[0].credential_sha256,
        sha256_hex(KEY_A.as_bytes())
    );
    assert_eq!(store.legacy_grants[0].reason, "migration");
    let last = store.last_projection.claude.as_ref().unwrap();
    assert_eq!(last.base_url, "https://gw.example:8443/v1/");
    assert_eq!(last.api_key.expose(), KEY_A);

    // Legacy top-level route (settings written by an older init).
    let mut legacy = app_config(None, None);
    legacy.base_url = URL_A.to_string();
    legacy.api_key = KEY_A.to_string();
    env.write_settings(KEY_A);
    let (store, _) = migrated_store(&process_store(), &legacy);
    let store = store.unwrap();
    assert!(store.last_projection.claude.is_none());
    assert_eq!(store.providers[0].base_url, URL_A);

    // An invalid URL is not migrated (warning).
    let (store, warning) = migrated_store(
        &process_store(),
        &app_config(Some(("not a url", KEY_A)), None),
    );
    assert!(store.is_none() && warning.is_some());
}

/// Any program's local secret, this one's included, is never a provider key
/// or route key: refused at migration, import and every write; a saved one
/// does not invalidate the store.
#[test]
fn a_local_secret_of_any_program_is_never_a_provider_key() {
    let own = crate::local_secret::issue();
    let other = format!("other-local-{}", "A".repeat(43));
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    for key in [own.as_str(), other.as_str()] {
        // Load: a store holding one (saved by an earlier version) stays
        // valid, so the other providers keep working; the proxy refuses to
        // send it (provider_ingress_tests).
        let mut store = base.clone();
        store.providers[0].credential = Secret::new(key.to_string());
        store.validate(None).unwrap();
        // Migration from config.json: not migrated, with a warning.
        let env = Env::new();
        env.write_settings(KEY_A);
        let (store, warning) =
            migrated_store(&process_store(), &app_config(Some((URL_A, key)), None));
        assert!(store.is_none());
        let warning = warning.unwrap();
        assert!(warning.contains("is a local secret"), "{warning}");
        assert!(!warning.contains(key), "{warning}");
    }
    // Store writes (add, edit, the management page) name whose secret it is.
    assert!(matches!(
        crate::provider_tx::check_key(&Secret::new(own.clone())),
        Err(crate::provider_tx::TxError::LocalSecret)
    ));
    assert!(matches!(
        crate::provider_tx::check_key(&Secret::new(other.clone())),
        Err(crate::provider_tx::TxError::ForeignLocalSecret)
    ));
    // Values that only share the prefix stay usable keys.
    for key in [
        "ktest-local-abc".to_string(),
        format!("other-local-proxy-placeholder-{}", "A".repeat(25)),
    ] {
        crate::provider_tx::check_key(&Secret::new(key.clone())).unwrap();
        let mut store = base.clone();
        store.providers[0].credential = Secret::new(key.clone());
        store.validate(None).unwrap();
    }
}

/// A key-only change in config.json to a local secret is never imported.
#[test]
fn a_local_secret_in_config_json_is_never_imported() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let last = store.last_projection.claude.as_ref().unwrap();
    for key in [
        crate::local_secret::issue(),
        format!("other-local-{}", "A".repeat(43)),
    ] {
        let config = app_config(Some((&last.base_url, &key)), None);
        assert!(matches!(
            projection_check(&store, &config),
            ProjectionCheck::Notice(_)
        ));
    }
    let config = app_config(Some((&last.base_url, KEY_B)), None);
    assert!(matches!(
        projection_check(&store, &config),
        ProjectionCheck::Importable
    ));
}

#[test]
fn codex_only_never_enabled() {
    let env = Env::new();
    let config = app_config(None, Some(("https://codex.example", "sk-test-codex")));
    env.write_config(&config);
    assert!(migrated_store(&process_store(), &config).0.is_none());
    assert!(never_enabled(&env.paths));
    // A store without a secret is Inactive only while settings lack one.
    let mut store = Store::new_empty();
    store.revision = 1;
    let routes = crate::provider_profiles::ActiveRoutes::from_store(&store, false).unwrap();
    assert_eq!(
        routes.status,
        crate::provider_profiles::StoreStatus::Inactive
    );
    let routes = crate::provider_profiles::ActiveRoutes::from_store(&store, true).unwrap();
    assert_eq!(
        routes.status,
        crate::provider_profiles::StoreStatus::Unknown
    );
}

#[test]
fn import_key_only_change_on_active_slot() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let active = store.active.claude.clone();
    let mut edited = env.config();
    edited.providers.claude.as_mut().unwrap().api_key = KEY_A2.to_string();
    env.write_config(&edited);
    let mismatch = check_projection(&env.paths, &store, &digest, &edited, env.listen()).unwrap();
    assert!(
        matches!(&mismatch, Mismatch::Imported(text) if text.contains("检测到本版本之外的修改"))
    );
    let (store, _) = env.loaded();
    assert_eq!(store.providers[0].credential.expose(), KEY_A2);
    assert_eq!(store.active.claude, active);
    assert_eq!(store.legacy_grants.len(), 1);
    assert_eq!(store.legacy_grants[0].reason, "import");
    assert_eq!(
        store.legacy_grants[0].credential_sha256,
        sha256_hex(KEY_A2.as_bytes())
    );
    assert_eq!(
        store
            .last_projection
            .claude
            .as_ref()
            .unwrap()
            .api_key
            .expose(),
        KEY_A2
    );
    assert!(env.config() == edited);
}

#[test]
fn mismatch_other_cases_not_imported() {
    type Edit = Box<dyn Fn(&Env, &Store) -> AppConfig>;
    let cases: Vec<Edit> = vec![
        // Another URL.
        Box::new(|env, _| {
            let mut config = env.config();
            config.providers.claude = Some(ProviderCredential {
                base_url: URL_B.into(),
                api_key: KEY_B.into(),
            });
            config
        }),
        // The local secret as the key.
        Box::new(|env, store| {
            let mut config = env.config();
            config.providers.claude.as_mut().unwrap().api_key =
                store.local_secret.as_ref().unwrap().expose().to_string();
            config
        }),
    ];
    for case in cases {
        let env = Env::new();
        let (store, digest) = env.migrated();
        let edited = case(&env, &store);
        env.write_config(&edited);
        let before = fs::read(&env.paths.store).unwrap();
        let mismatch =
            check_projection(&env.paths, &store, &digest, &edited, env.listen()).unwrap();
        assert!(matches!(&mismatch, Mismatch::Notice(text) if text.contains("init --base-url")));
        assert_eq!(fs::read(&env.paths.store).unwrap(), before);
    }
    // A manual active provider is never imported into.
    let env = Env::new();
    let (store, digest) = env.migrated();
    let next = with_b(&store, true);
    let mut target = env.config();
    target.providers.claude = next.projection();
    commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Switch,
        next,
        Some(&target),
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    let (store, digest) = env.loaded();
    let mut edited = env.config();
    edited.providers.claude.as_mut().unwrap().api_key = "sk-test-B-0002".into();
    env.write_config(&edited);
    let before = fs::read(&env.paths.store).unwrap();
    assert!(matches!(
        check_projection(&env.paths, &store, &digest, &edited, env.listen()).unwrap(),
        Mismatch::Notice(_)
    ));
    assert_eq!(fs::read(&env.paths.store).unwrap(), before);
    // No last projection but a route in config.json: notice.
    let mut no_last = store.clone();
    no_last.last_projection.claude = None;
    assert!(matches!(
        check_projection(&env.paths, &no_last, &digest, &edited, env.listen()).unwrap(),
        Mismatch::Notice(_)
    ));
}

#[test]
fn grant_ambiguity_order_independent() {
    // Migration or import refuses a grant for a key another provider uses.
    let (store, _) = migrated_store(&process_store(), &app_config(Some((URL_A, KEY_A)), None));
    let mut store = store.unwrap();
    let twin = store.new_provider(
        "twin",
        Template::Custom,
        URL_B,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::manual(),
    );
    let twin_name = twin.name.clone();
    store.add_provider_with_profile(twin);
    let a = store.providers[0].id.clone();
    assert_eq!(
        store.grant(&a, "import"),
        Some(ambiguous_grant_warning(&twin_name))
    );
    assert!(store.legacy_grants.is_empty());

    // A later provider with the granted key drops the grant (with a warning).
    let (store, _) = migrated_store(&process_store(), &app_config(Some((URL_A, KEY_A)), None));
    let mut store = store.unwrap();
    store.revision = 1;
    let twin = store.new_provider(
        "twin",
        Template::Custom,
        URL_B,
        KEY_A,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::manual(),
    );
    store.add_provider_with_profile(twin);
    assert!(store.unambiguous_grants().is_empty());
    let warnings = store.drop_invalid_grants();
    assert_eq!(warnings.len(), 1);
    assert!(store.legacy_grants.is_empty());

    // Hand-built: A and B share a key, C has its own; grants for A and C.
    let mut built = Store::new_empty();
    built.revision = 1;
    built.ensure_local_secret();
    let mut ids = Vec::new();
    for (name, url, key) in [
        ("A", URL_A, KEY_A),
        ("B", URL_B, KEY_A),
        ("C", "https://c.example", KEY_B),
    ] {
        let provider = built.new_provider(
            name,
            Template::Custom,
            url,
            key,
            AuthStyle::Bearer,
            EgressSetting::inherit(),
            Source::manual(),
        );
        ids.push(provider.id.clone());
        built.add_provider_with_profile(provider);
    }
    for (index, key) in [(0, KEY_A), (2, KEY_B)] {
        built.legacy_grants.push(LegacyGrant {
            provider: ids[index].clone(),
            credential_sha256: sha256_hex(key.as_bytes()),
            created_at: "t".into(),
            reason: "migration".into(),
        });
    }
    let expected = vec![(sha256_bytes(KEY_B.as_bytes()), ids[2].clone())];
    let grants = |store: &Store| {
        let mut grants: Vec<([u8; 32], String)> = store
            .unambiguous_grants()
            .into_iter()
            .map(|(digest, id)| (digest, id.to_string()))
            .collect();
        grants.sort();
        grants
    };
    // Every order of providers and grants gives the same map.
    for rotation in 0..3 {
        for reverse_grants in [false, true] {
            let mut permuted = built.clone();
            permuted.providers.rotate_left(rotation);
            if reverse_grants {
                permuted.legacy_grants.reverse();
            }
            assert_eq!(grants(&permuted), expected, "{rotation} {reverse_grants}");
            let routes =
                crate::provider_profiles::ActiveRoutes::from_store(&permuted, false).unwrap();
            assert_eq!(routes.legacy_len(), 1);
        }
    }
}

#[test]
fn never_enabled_proof() {
    let env = Env::new();
    assert!(never_enabled(&env.paths));
    for evidence in [
        STORE_FILE.to_string(),
        format!("{JOURNAL_FILE}.corrupt-1"),
        APPLIED_FILE.to_string(),
        format!("{STORE_FILE}.bak-1"),
        format!("{STORE_FILE}.corrupt-1"),
    ] {
        let path = env.paths.dir.join(&evidence);
        fs::write(&path, b"{}").unwrap();
        assert!(!never_enabled(&env.paths), "{evidence}");
        fs::remove_file(&path).unwrap();
    }
    assert!(never_enabled(&env.paths));
    env.write_settings(&crate::local_secret::issue());
    assert!(!never_enabled(&env.paths));
    // Only this program's exact local-secret shape counts: not the prefix
    // alone, a legacy Codex placeholder sharing it, or another program's
    // secret.
    for token in [
        "ktest-local-abc".to_string(),
        format!("ktest-local-proxy-placeholder-{}", "A".repeat(25)),
        format!("other-local-{}", "A".repeat(43)),
    ] {
        env.write_settings(&token);
        assert!(never_enabled(&env.paths), "{token}");
    }
    env.write_settings(KEY_A);
    assert!(never_enabled(&env.paths));
    // Unreadable settings: not proven.
    fs::write(env.settings_path(), b"{").unwrap();
    assert!(!never_enabled(&env.paths));
}

#[test]
fn settings_migration_only_with_a_valid_grant_of_the_active_provider() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let config = env.config();
    let secret = store.local_secret.clone().unwrap();
    // Another program's settings, or settings for another listener: kept.
    env.write_settings(KEY_A);
    let mut other = config.clone();
    other.listen = "127.0.0.1:40002".into();
    assert!(migrate_settings_token(&process_store(), &store, &other).is_err());
    assert_eq!(env.settings_token(), KEY_A);
    // An unknown token: kept.
    env.write_settings("sk-test-unknown");
    assert!(migrate_settings_token(&process_store(), &store, &config).is_err());
    assert_eq!(env.settings_token(), "sk-test-unknown");
    // The granted key of the active provider: replaced, with a private backup.
    env.write_settings(KEY_A);
    assert!(migrate_settings_token(&process_store(), &store, &config).unwrap());
    assert_eq!(env.settings_token(), secret.expose());
    assert!(!migrate_settings_token(&process_store(), &store, &config).unwrap());
}

#[cfg(unix)]
#[test]
fn unix_private_files() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    env.migrated();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&env.paths.store), 0o600);
    assert_eq!(mode(&env.paths.config), 0o600);
    crashed_switch(&env, Step::Journal);
    assert_eq!(mode(&env.paths.journal), 0o600);
    recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    fs::set_permissions(&env.paths.store, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_eq!(mode(&env.paths.store), 0o600);
    fs::write(&env.paths.store, b"{").unwrap();
    fs::set_permissions(&env.paths.store, fs::Permissions::from_mode(0o644)).unwrap();
    let quarantined = quarantine_store(&env.paths).unwrap();
    assert_eq!(mode(&quarantined), 0o600);
    // init's settings step writes private files.
    let (store, _) = migrated_store(&process_store(), &app_config(Some((URL_A, KEY_A)), None));
    write_init_settings(
        &process_store(),
        &store.unwrap(),
        &app_config(Some((URL_A, KEY_A)), None),
    )
    .unwrap();
    assert_eq!(mode(&env.settings_path()), 0o600);
    assert_eq!(mode(&env.claude.join(".claude.json")), 0o600);
}

/// Every private file of the profiles code paths on Windows: owner = user,
/// a protected DACL with one full-access ACE for the user.
#[cfg(windows)]
#[test]
fn windows_private_files() {
    use crate::private_file::windows_tests::{assert_private, assert_private_dacl};
    let env = Env::new();
    let (store, _) = env.migrated();
    let config = env.config();
    assert_private(&env.paths.store);
    assert_private(&env.paths.config);
    // The journal of an interrupted commit.
    crashed_switch(&env, Step::Journal);
    assert_private(&env.paths.journal);
    recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    // The settings migration: a private backup and private settings.
    env.write_settings(KEY_A);
    assert!(migrate_settings_token(&process_store(), &store, &config).unwrap());
    assert_private(&env.settings_path());
    let backups: Vec<PathBuf> = fs::read_dir(&env.claude)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().contains("settings.json.bak-"))
        .collect();
    assert_eq!(backups.len(), 1);
    assert_private(&backups[0]);
    // init's settings step.
    write_init_settings(&process_store(), &store, &config).unwrap();
    assert_private(&env.settings_path());
    assert_private(&env.claude.join(".claude.json"));
    // A store backup and a quarantined store.
    private_file::backup(&env.paths.store, "t1").unwrap();
    assert_private(&env.paths.dir.join(format!("{STORE_FILE}.bak-t1")));
    fs::write(&env.paths.store, b"{").unwrap();
    let quarantined = quarantine_store(&env.paths).unwrap();
    assert_private(&quarantined);
    // A store with an inherited DACL is repaired when loaded (its owner is
    // whoever created it: an elevated process creates files owned by the
    // Administrators group).
    fs::write(&env.paths.store, store.to_bytes().unwrap()).unwrap();
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_private_dacl(&env.paths.store);
}

/// Quarantine removes the store only after a private copy exists.
#[test]
fn quarantine_requires_a_copy() {
    let env = Env::new();
    fs::create_dir_all(&env.paths.dir).unwrap();
    assert!(quarantine_store(&env.paths).is_err());
    #[cfg(unix)]
    {
        let outside = env.claude.join("outside.json");
        fs::write(&outside, b"{").unwrap();
        std::os::unix::fs::symlink(&outside, &env.paths.store).unwrap();
        let error = format!("{:#}", quarantine_store(&env.paths).unwrap_err());
        assert!(error.contains("missing or a link"), "{error}");
        assert!(fs::symlink_metadata(&env.paths.store).is_ok());
        assert_eq!(fs::read(&outside).unwrap(), b"{");
        let corrupt = fs::read_dir(&env.paths.dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("corrupt")
        });
        assert!(!corrupt);
    }
}

/// Uninstall's key discovery is a pure check: a store readable by others
/// (and, on Unix, a directory writable by others) are read but not
/// repaired.
#[test]
fn inspect_never_changes_permissions() {
    let env = Env::new();
    let (store, _) = env.migrated();
    // A store as another program would write it (Unix 0644; Windows an
    // inherited DACL).
    fs::remove_file(&env.paths.store).unwrap();
    fs::write(&env.paths.store, store.to_bytes().unwrap()).unwrap();
    #[cfg(unix)]
    let before = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env.paths.store, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&env.paths.dir, fs::Permissions::from_mode(0o775)).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        move |paths: &StorePaths| (mode(&paths.store), mode(&paths.dir))
    };
    #[cfg(windows)]
    let before =
        |paths: &StorePaths| crate::private_file::windows_tests::security_snapshot(&paths.store);
    let snapshot = before(&env.paths);
    assert!(matches!(
        inspect(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    let keys = crate::provider_cli::instance_claude_keys(&env.paths.dir);
    assert!(keys.iter().any(|key| key == KEY_A), "{}", keys.len());
    assert_eq!(before(&env.paths), snapshot);
    // The ordinary load repairs.
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_ne!(before(&env.paths), snapshot);
}

/// The store directory must be this user's (Unix): another owner makes the
/// store unreadable and every writer refuses the lock; a link at
/// `providers.lock` is never followed.
#[cfg(unix)]
#[test]
fn untrusted_store_directory_refused() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    env.migrated();
    crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(4242)));
    let loaded = load(&env.paths.store, env.listen());
    let locked = lock_providers(&env.paths);
    crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
    assert!(
        matches!(&loaded, Loaded::Unreadable(reason) if reason.starts_with("untrusted_directory")),
        "{}",
        loaded.describe()
    );
    let error = format!("{:#}", locked.unwrap_err());
    assert!(error.contains("owned by another user"), "{error}");
    // Group-writable (a umask 002 home): fixed, then usable.
    fs::set_permissions(&env.paths.dir, fs::Permissions::from_mode(0o775)).unwrap();
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_eq!(
        fs::metadata(&env.paths.dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
    // providers.lock as a link: refused, the target not created.
    let target = env.claude.join("planted");
    std::os::unix::fs::symlink(&target, &env.paths.lock).unwrap();
    assert!(lock_providers(&env.paths).is_err());
    assert!(!target.exists());
}

/// With profiles on, `config.json` and the Claude settings are used only
/// when this user owns them.
#[cfg(unix)]
#[test]
fn config_and_settings_owner_checked() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let config = env.config();
    env.write_settings(KEY_A);
    // Owned: read.
    assert!(read_config(&env.paths).unwrap().is_some());
    assert!(!settings_local_token(&process_store()).unwrap());
    // Pretend both belong to another user.
    crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(4242)));
    let config_read = read_config(&env.paths);
    let digest = file_digest(&env.paths.config);
    let token = settings_local_token(&process_store());
    let migrated = migrate_settings_token(&process_store(), &store, &config);
    let init = write_init_settings(&process_store(), &store, &config);
    crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
    // `config.json` names the manual fix (whichever read meets it first).
    for error in [config_read.as_ref().err(), digest.as_ref().err()] {
        let error = error.expect("refused");
        assert!(error.is::<crate::ConfigNotOwned>(), "{error:#}");
        assert!(format!("{error}").contains("will not use it"), "{error}");
    }
    for result in [
        config_read.map(|_| ()),
        digest.map(|_| ()),
        token.map(|_| ()),
        migrated.map(|_| ()),
        init,
    ] {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("owned by another user"), "{error}");
    }
    // Nothing was written over the foreign settings.
    assert_eq!(env.settings_token(), KEY_A);
}

#[test]
fn strict_parse_rejects_duplicates_and_never_quotes_values() {
    let valid = serde_json::to_string(&valid_store_json()).unwrap();
    // A duplicated field (a JSON object keeps the last one) is corrupt.
    let duplicated = valid.replacen("\"revision\":1", "\"revision\":1,\"revision\":2", 1);
    assert!(
        matches!(classify(duplicated.as_bytes(), None), Loaded::Corrupt(reason) if reason.starts_with("shape"))
    );
    // A secret pasted into an enum field never appears in the reason.
    let mut pasted = valid_store_json();
    pasted["providers"][0]["auth_style"] = "sk-test-PASTED-SECRET".into();
    let Loaded::Corrupt(reason) = classify(&serde_json::to_vec(&pasted).unwrap(), None) else {
        panic!("expected corrupt");
    };
    assert!(!reason.contains("PASTED"), "{reason}");
    let mut pasted = valid_store_json();
    pasted["providers"][0]["id"] = "sk-test-PASTED-SECRET".into();
    let Loaded::Corrupt(reason) = classify(&serde_json::to_vec(&pasted).unwrap(), None) else {
        panic!("expected corrupt");
    };
    assert!(!reason.contains("PASTED"), "{reason}");
    let mut pasted = valid_store_json();
    pasted["active"]["claude"] = "sk-test-PASTED-SECRET".into();
    let Loaded::Corrupt(reason) = classify(&serde_json::to_vec(&pasted).unwrap(), None) else {
        panic!("expected corrupt");
    };
    assert!(!reason.contains("PASTED"), "{reason}");
}

#[test]
fn recovery_runs_before_config_is_read() {
    // Review B6: a key rotation interrupted after the store write must not
    // be "imported back" from the config.json read before recovery.
    let env = Env::new();
    let (store, digest) = env.migrated();
    let mut next = store.clone();
    next.providers[0].credential = Secret::new(KEY_A2);
    let mut target = env.config();
    target.providers.claude = next.projection();
    crash_after(Some(Step::Store));
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::Init,
            next,
            Some(&target),
            SettingsStep::None,
            env.listen()
        )
        .is_err()
    );
    crash_after(None);
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert!(
        prepared
            .notices
            .iter()
            .any(|n| n.starts_with("finished interrupted init")),
        "{:?}",
        prepared.notices
    );
    let (store, _) = env.loaded();
    assert_eq!(store.providers[0].credential.expose(), KEY_A2);
    assert!(store.legacy_grants.is_empty(), "no grant for the old key");
    assert!(prepared.config.unwrap() == target);
}

#[test]
fn a_pending_reconcile_holds_until_init() {
    // Review B7: an unreadable journal with config.json disagreeing keeps
    // every writer refusing, and nothing is imported, until init clears it.
    let env = Env::new();
    env.migrated();
    let mut edited = env.config();
    edited.providers.claude.as_mut().unwrap().api_key = KEY_A2.into();
    env.write_config(&edited);
    fs::write(&env.paths.journal, b"garbage").unwrap();
    for round in 0..2 {
        let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
        assert!(prepared.recovery.refuse_writes, "round {round}");
        assert_eq!(
            env.loaded().0.providers[0].credential.expose(),
            KEY_A,
            "never imported"
        );
        let proxy = prepare(&env.paths, Preparer::Proxy).unwrap();
        assert!(proxy.recovery.refuse_writes);
    }
    clear_reconcile(&env.paths).unwrap();
    assert!(
        !prepare(&env.paths, Preparer::Writer)
            .unwrap()
            .recovery
            .refuse_writes
    );
}

#[test]
fn migration_only_with_proof_of_a_legacy_install() {
    // Review B4: a lost store with evidence that profiles were enabled is
    // never rebuilt from the config.json projection.
    for evidence in ["settings", "backup"] {
        let env = Env::new();
        env.write_config(&app_config(Some((URL_A, KEY_A)), None));
        match evidence {
            "settings" => env.write_settings(&crate::local_secret::issue()),
            _ => fs::write(env.paths.dir.join(format!("{STORE_FILE}.bak-1")), b"{}").unwrap(),
        }
        let prepared = prepare(&env.paths, Preparer::Proxy).unwrap();
        assert!(matches!(prepared.loaded, Loaded::Missing), "{evidence}");
        assert!(!env.paths.store.exists());
    }
}

#[test]
fn proxy_migration_moves_the_settings_in_the_same_journal() {
    // Review deviation 5: the startup migration and the settings token move
    // are one journaled operation; an interruption is finished by the next
    // start, not left for a later switch to strand.
    let env = Env::new();
    let config = app_config(Some((URL_A, KEY_A)), None);
    env.write_config(&config);
    env.write_settings(KEY_A);
    crash_after(Some(Step::Config));
    assert!(prepare(&env.paths, Preparer::Proxy).is_err());
    crash_after(None);
    assert!(env.journal_exists());
    assert_eq!(env.settings_token(), KEY_A);
    prepare(&env.paths, Preparer::Proxy).unwrap();
    assert!(!env.journal_exists());
    assert_eq!(
        env.settings_token(),
        env.loaded().0.local_secret.unwrap().expose()
    );
}

#[test]
fn settings_that_bypass_the_proxy_are_not_migrated() {
    // Review B2: the secret is written only where it reaches this proxy.
    let env = Env::new();
    let (store, _) = env.migrated();
    let config = env.config();
    for (key, value) in [
        ("ANTHROPIC_BASE_URL", "https://elsewhere.example"),
        ("no_proxy", "localhost,.anthropic.com"),
        ("NO_PROXY", "*"),
        ("no_proxy", "api.anthropic.com"),
        ("HTTPS_PROXY", "http://127.0.0.1:3128"),
        ("all_proxy", "http://127.0.0.1:3128"),
    ] {
        env.write_settings(KEY_A);
        let path = env.settings_path();
        let mut settings: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        settings["env"][key] = value.into();
        fs::write(&path, serde_json::to_vec(&settings).unwrap()).unwrap();
        let error = migrate_settings_token(&process_store(), &store, &config).unwrap_err();
        assert!(error.to_string().contains("init"), "{key}: {error}");
        assert_eq!(env.settings_token(), KEY_A, "{key}");
    }
    for entry in [
        "anthropic.com",
        "*.anthropic.com",
        ".anthropic.com",
        "*",
        "API.ANTHROPIC.COM",
    ] {
        assert!(bypasses_anthropic(entry), "{entry}");
    }
    for entry in [
        "claude.ai",
        "downloads.claude.ai",
        "localhost",
        "",
        "xanthropic.com",
    ] {
        assert!(!bypasses_anthropic(entry), "{entry}");
    }
}

#[test]
fn recovery_writes_only_the_settings_the_operation_targeted() {
    // Review B11: an interrupted init bound to one Claude directory is not
    // replayed into another one.
    let env = Env::new();
    let config = app_config(Some((URL_A, KEY_A)), None);
    env.write_config(&config);
    let (store, _) = migrated_store(&process_store(), &config);
    crash_after(Some(Step::Config));
    assert!(
        commit(
            &env.paths,
            None,
            Op::Init,
            store.unwrap(),
            Some(&config),
            SettingsStep::WriteLocalSecret,
            env.listen()
        )
        .is_err()
    );
    crash_after(None);
    let other = env.paths.dir.join("other-claude");
    fs::create_dir_all(&other).unwrap();
    TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = Some(other.clone()));
    let recovery = recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(recovery.settings_pending && env.journal_exists());
    assert!(!other.join("settings.json").exists());
    // Back in its own directory, the next writer finishes it.
    TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = Some(env.claude.clone()));
    recover(&env.paths, Caller::Cli, env.listen()).unwrap();
    assert!(!env.journal_exists());
    assert!(env.settings_path().exists());
}

#[test]
fn owned_file_names_and_displayed_urls() {
    let infix = crate::brand::BRAND.config.temp_file_infix;
    assert!(is_store_file(&format!(".providers.json.{infix}-12-abc")));
    assert!(is_store_file("providers.json.bak-1") && is_store_file(RECONCILE_FILE));
    // A user's file next to the store is not the program's.
    assert!(!is_store_file(".providers.json.notes"));
    assert!(!is_store_file("providers.json.mine"));
    assert_eq!(
        display_url("https://user:pw@gw.example/v1?key=sk-test-x#f"),
        "https://gw.example/v1"
    );
}

#[test]
fn the_proxy_start_finishes_a_first_init_without_config() {
    // Review round 2, item 5: the store is written, config.json is not yet
    // there; the proxy start (which recovers before reading the config)
    // writes it from the journal.
    let env = Env::new();
    let config = app_config(Some((URL_A, KEY_A)), None);
    let (store, _) = migrated_store(&process_store(), &config);
    crash_after(Some(Step::Store));
    assert!(
        commit(
            &env.paths,
            None,
            Op::Init,
            store.unwrap(),
            Some(&config),
            SettingsStep::WriteLocalSecret,
            None
        )
        .is_err()
    );
    crash_after(None);
    assert!(!env.paths.config.exists());
    let prepared = prepare(&env.paths, Preparer::Proxy).unwrap();
    assert!(prepared.config.unwrap() == config);
    assert!(env.paths.config.exists());
}

#[test]
fn the_reconcile_marker_is_written_before_the_journal_moves() {
    // Review round 2, item 6: an interruption between the two leaves the
    // journal (and the marker), never neither.
    let env = Env::new();
    env.migrated();
    let mut edited = env.config();
    edited.providers.claude.as_mut().unwrap().api_key = KEY_A2.into();
    env.write_config(&edited);
    fs::write(&env.paths.journal, b"garbage").unwrap();
    crash_after(Some(Step::Reconcile));
    assert!(recover(&env.paths, Caller::Proxy, env.listen()).is_err());
    crash_after(None);
    assert!(env.paths.dir.join(RECONCILE_FILE).exists());
    assert!(env.journal_exists());
    let prepared = prepare(&env.paths, Preparer::Proxy).unwrap();
    assert!(prepared.recovery.refuse_writes);
    assert_eq!(
        env.loaded().0.providers[0].credential.expose(),
        KEY_A,
        "never imported"
    );
}

#[test]
fn an_unconfirmed_environment_never_migrates() {
    // Review round 2, item 8: a process serving an isolated environment
    // from its directory (product-dir record, not isolated itself) cannot
    // prove "never enabled": the store stays missing (Unknown).
    let env = Env::new();
    env.write_config(&app_config(Some((URL_A, KEY_A)), None));
    env.write_settings(KEY_A);
    fs::write(
        env.paths.dir.join(environment_scope::PRODUCT_DIR_FILENAME),
        env.claude.to_string_lossy().as_bytes(),
    )
    .unwrap();
    assert!(!identity_confirmed(&env.paths));
    assert!(!never_enabled(&env.paths));
    let prepared = prepare(&env.paths, Preparer::Proxy).unwrap();
    assert!(matches!(prepared.loaded, Loaded::Missing));
    assert_eq!(env.settings_token(), KEY_A);
}

#[test]
fn init_migrates_inside_its_own_operation() {
    // Review round 2, item 9: init's migration is not a separate commit
    // (an interruption before init's own journal left the settings with
    // the old key); prepare hands init the migrated store unsaved.
    let env = Env::new();
    env.write_config(&app_config(Some((URL_A, KEY_A)), None));
    env.write_settings(KEY_A);
    let prepared = prepare(&env.paths, Preparer::Init).unwrap();
    let migrated = prepared.migrated.expect("migrated store");
    assert_eq!(migrated.legacy_grants.len(), 1);
    assert!(!env.paths.store.exists() && !env.journal_exists());
    // init then commits it with the settings step: one journal.
    let config = env.config();
    commit(
        &env.paths,
        None,
        Op::Init,
        migrated,
        Some(&config),
        SettingsStep::WriteLocalSecret,
        env.listen(),
    )
    .unwrap();
    let (store, _) = env.loaded();
    assert_eq!(env.settings_token(), store.local_secret.unwrap().expose());
    assert_eq!(store.legacy_grants.len(), 1);
}

// ------------------------------------------------------------------ Runtime: poller, receipt, floor (B2)

use crate::provider_profiles::{
    ActiveRoutes, FAST_PATH_BLIND, ProfileRuntime, StartupState, StoreSource, StoreStatus,
};

/// A runtime over `env`'s store as the proxy builds it at startup (the
/// store on disk accepted, its floor recorded), with the receipt written.
fn runtime(env: &Env) -> ProfileRuntime {
    let (store, digest) = env.loaded();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::from_loaded(&store, &digest, true).unwrap(),
            trusted: Some(Trusted::of(&store, &digest)),
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    runtime
}

fn receipt(env: &Env) -> Receipt {
    read_receipt(&env.paths).unwrap().unwrap()
}

fn commit_next(env: &Env, next: Store) -> CommitOutcome {
    let (store, digest) = env.loaded();
    let mut target = env.config();
    target.providers.claude = next.projection();
    commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Switch,
        next,
        Some(&target),
        SettingsStep::None,
        env.listen(),
    )
    .unwrap()
}

/// The full table of §2.5 for a store against a floor.
#[test]
fn floor_check_table() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let floor = Trusted::of(&store, &digest);
    assert_eq!(
        check_floor(&store, &digest, Some(&floor), None),
        FloorCheck::Accept
    );
    let mut later = store.clone();
    later.revision += 1;
    assert_eq!(
        check_floor(&later, "x", Some(&floor), None),
        FloorCheck::Accept
    );
    assert_eq!(
        check_floor(&store, "other", Some(&floor), None),
        FloorCheck::Restored("digest_conflict")
    );
    let mut older = store.clone();
    older.revision = 0;
    assert_eq!(
        check_floor(&older, &digest, Some(&floor), None),
        FloorCheck::Restored("revision_regressed")
    );
    let mut foreign = store.clone();
    foreign.store_id = Uuid::new_v4().to_string();
    foreign.revision = 99;
    assert_eq!(
        check_floor(&foreign, "f", Some(&floor), None),
        FloorCheck::Restored("store_replaced")
    );
    // Adopted from exactly this floor: accepted; from anything else: not.
    foreign.adopted_from = Some(floor.adopted_from());
    assert_eq!(
        check_floor(&foreign, "f", Some(&floor), None),
        FloorCheck::Accept
    );
    foreign.adopted_from.as_mut().unwrap().revision += 1;
    assert_eq!(
        check_floor(&foreign, "f", Some(&floor), None),
        FloorCheck::Restored("store_replaced")
    );
    // No floor: the settings token is the trusted record.
    let secret = secret_digest(store.local_secret.as_ref().unwrap());
    assert_eq!(
        check_floor(&store, &digest, None, Some(&secret)),
        FloorCheck::Accept
    );
    assert_eq!(
        check_floor(&store, &digest, None, Some("7")),
        FloorCheck::Restored("store_replaced")
    );
    assert_eq!(check_floor(&store, &digest, None, None), FloorCheck::Accept);
}

/// §8.2: a later revision is applied by the poller and the floor moves;
/// the same revision with other bytes is refused, the routes are kept, and
/// writers refuse until `--adopt-restored`.
#[test]
fn same_revision_different_digest_conflict() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    let outcome = commit_next(&env, with_b(&store, true));
    runtime.poll_once();
    let applied = receipt(&env).applied;
    assert_eq!(applied.revision, 2);
    assert_eq!(
        applied.store_sha256.as_deref(),
        Some(outcome.digest.as_str())
    );
    assert_eq!(receipt(&env).trusted.unwrap().revision, 2);
    // Same revision, other bytes (a hand edit or a restore).
    let (mut conflicting, _) = env.loaded();
    conflicting.providers[1].name = "B2".to_string();
    private_file::write(&env.paths.store, &conflicting.to_bytes().unwrap()).unwrap();
    runtime.poll_once();
    let after = receipt(&env);
    assert_eq!(after.applied, applied, "routes kept");
    let refused = after.last_refused.unwrap();
    assert_eq!(refused.reason, "digest_conflict");
    assert_eq!(refused.revision, Some(2));
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
    // Writers refuse; an ordinary commit never heals it.
    let (disk, digest) = env.loaded();
    assert_eq!(
        restored_kind(&env.paths, &disk, &digest),
        Some("digest_conflict")
    );
    let error = commit(
        &env.paths,
        Some((&disk, &digest)),
        Op::Switch,
        disk.clone(),
        None,
        SettingsStep::None,
        env.listen(),
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("--adopt-restored"), "{error:#}");
}

/// §8.2: the poller writes only the receipt (never the store, the
/// journal, config.json or the settings).
#[test]
fn poller_never_writes_store_or_config() {
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let runtime = runtime(&env);
    // Contents, modification time and (Unix) permission bits.
    type Entry = (String, Vec<u8>, std::time::SystemTime, u32);
    let snapshot = |env: &Env| -> Vec<Entry> {
        let mut files = Vec::new();
        for dir in [&env.paths.dir, &env.claude] {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().to_string_lossy().into_owned();
                // The receipt is the poller's own file; the receipt lock
                // is held (Windows byte-range locks refuse reads) and
                // never written.
                if name == APPLIED_FILE || name == APPLIED_LOCK_FILE {
                    continue;
                }
                let metadata = entry.metadata().unwrap();
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    metadata.permissions().mode() & 0o7777
                };
                #[cfg(not(unix))]
                let mode = 0;
                files.push((
                    name,
                    fs::read(entry.path()).unwrap(),
                    metadata.modified().unwrap(),
                    mode,
                ));
            }
        }
        files.sort();
        files
    };
    let before = snapshot(&env);
    for _ in 0..3 {
        runtime.poll_once();
    }
    assert_eq!(snapshot(&env), before);
    commit_next(&env, with_b(&store, true));
    let before = snapshot(&env);
    for _ in 0..3 {
        runtime.poll_once();
    }
    assert_eq!(snapshot(&env), before);
    assert_eq!(receipt(&env).applied.revision, 2);
    // §1.3: "never writes" means contents. The one change the poller makes
    // to the store is the documented permission repair of its checked read
    // (a store others may read is tightened to 0600, contents untouched).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&env.paths.store, fs::Permissions::from_mode(0o644)).unwrap();
        let loosened = snapshot(&env);
        runtime.poll_once();
        runtime.poll_once();
        let after = snapshot(&env);
        assert_eq!(
            loosened.iter().map(|entry| &entry.0).collect::<Vec<_>>(),
            after.iter().map(|entry| &entry.0).collect::<Vec<_>>()
        );
        let changed: Vec<_> = loosened
            .iter()
            .zip(&after)
            .filter(|(old, new)| old != new)
            .map(|(old, new)| (old.0.clone(), old.3, new.3, old.1 == new.1, old.2 == new.2))
            .collect();
        assert_eq!(
            changed,
            [(STORE_FILE.to_string(), 0o644, 0o600, true, true)],
            "only the store's mode is repaired"
        );
    }
}

/// §8.2: a change the metadata fast path cannot see (fast path blinded)
/// is applied by the forced recheck, well within the 8 s wait budget.
#[test]
fn wait_budget_exceeds_forced_recheck() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    FAST_PATH_BLIND.store(true, std::sync::atomic::Ordering::SeqCst);
    struct Unblind;
    impl Drop for Unblind {
        fn drop(&mut self) {
            FAST_PATH_BLIND.store(false, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let _unblind = Unblind;
    let started = std::time::Instant::now();
    let outcome = commit_next(&env, with_b(&store, true));
    loop {
        runtime.poll_once();
        let applied = receipt(&env).applied;
        if applied.store_sha256.as_deref() == Some(outcome.digest.as_str()) {
            break;
        }
        assert!(
            started.elapsed() < crate::provider_cli::WAIT_BUDGET - Duration::from_millis(500),
            "not applied within the wait budget"
        );
        std::thread::sleep(crate::provider_profiles::POLL_INTERVAL);
    }
    assert!(
        started.elapsed() >= Duration::from_secs(3),
        "fast path was not blinded"
    );
}

/// §2.5 at runtime: a store adopted from the current floor is accepted
/// (the floor moves to it); a forged `adopted_from` is refused.
#[test]
fn adopted_from_must_name_the_floor() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    let floor = Trusted::of(&store, &digest);
    // A foreign store claiming another floor.
    let mut forged = Store::new_empty();
    forged.revision = 5;
    forged.ensure_local_secret();
    let mut fake = floor.adopted_from();
    fake.digest = "0".repeat(64);
    forged.adopted_from = Some(fake);
    private_file::write(&env.paths.store, &forged.to_bytes().unwrap()).unwrap();
    runtime.poll_once();
    let after = receipt(&env);
    assert_eq!(after.last_refused.unwrap().reason, "store_replaced");
    assert_eq!(
        after.applied.store_id.as_deref(),
        Some(store.store_id.as_str())
    );
    assert_eq!(after.trusted, Some(floor.clone()));
    // Adopted from the floor: applied, and the floor follows.
    forged.adopted_from = Some(floor.adopted_from());
    let bytes = forged.to_bytes().unwrap();
    private_file::write(&env.paths.store, &bytes).unwrap();
    runtime.poll_once();
    let after = receipt(&env);
    assert_eq!(
        after.applied.store_id.as_deref(),
        Some(forged.store_id.as_str())
    );
    assert_eq!(after.trusted.unwrap().store_id, forged.store_id);
    assert!(after.last_refused.is_none());
    assert_eq!(runtime.snapshot().status, StoreStatus::NoActiveProfile);
}

/// A proxy that started without a store (Unknown) moves to Active when a
/// store appears, and to Broken when an unreadable one does.
#[test]
fn unknown_moves_when_a_store_appears() {
    let env = Env::new();
    let paths = StoreCtx::for_dir(&env.paths.dir);
    let source = || StoreSource {
        paths: StoreCtx::for_dir(&env.paths.dir),
        listen: env.listen(),
        settings_path: Some(env.settings_path()),
    };
    let unknown = || StartupState {
        routes: ActiveRoutes::with_status(StoreStatus::Unknown),
        trusted: None,
        last_refused: None,
        pending_journal: false,
    };
    // Evidence that profiles were enabled: a local-prefix settings token.
    env.write_settings(new_local_secret().expose());
    let runtime = ProfileRuntime::started(unknown(), None, Some(source()));
    runtime.bound(LISTEN);
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Unknown);
    fs::write(&paths.store, b"{not json").unwrap();
    runtime.poll_once();
    assert_eq!(
        runtime.snapshot().status,
        StoreStatus::Broken("corrupt".to_string())
    );
    // (the next process takes the receipt lock once this one is gone)
    drop(runtime);
    let runtime = ProfileRuntime::started(unknown(), None, Some(source()));
    runtime.bound(LISTEN);
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
    assert_eq!(receipt(&env).trusted.unwrap().store_id, store.store_id);
}

/// A never-enabled proxy (Inactive, nothing applied) writes no receipt:
/// the receipt is itself evidence that profiles were enabled.
#[test]
fn inactive_writes_no_receipt() {
    let env = Env::new();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Inactive),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    runtime.poll_once();
    assert!(!env.paths.dir.join(APPLIED_FILE).exists());
    assert!(never_enabled(&env.paths));
}

/// `--adopt-restored` commits above the floor, keeps `adopted_from`, and
/// the next ordinary commit removes it.
#[test]
fn adopt_commit_keeps_adopted_from_until_the_next_commit() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let floor = Trusted::of(&store, &digest);
    let mut next = store.clone();
    next.revision = 7;
    next.adopted_from = Some(floor.adopted_from());
    let outcome = commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Adopt,
        next,
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    assert_eq!(outcome.revision, 8);
    let (adopted, adopted_digest) = env.loaded();
    assert_eq!(adopted.adopted_from, Some(floor.adopted_from()));
    // Nothing confirmed this store yet (no floor names it): kept.
    commit_next(&env, adopted.clone());
    assert_eq!(env.loaded().0.adopted_from, Some(floor.adopted_from()));
    assert_eq!(env.loaded().0.revision, 9);
    // Once the floor on disk names this store, the next commit drops it.
    let confirmed = Receipt {
        schema: 1,
        run_id: "r".to_string(),
        pid: 1,
        listen: LISTEN.to_string(),
        user: current_user(),
        applied: AppliedBlock::default(),
        trusted: Some(Trusted::of(&adopted, &adopted_digest)),
        last_refused: None,
        pending_journal: false,
        written_at: String::new(),
    };
    private_file::write(&receipt_path(&env.paths), &confirmed.to_bytes().unwrap()).unwrap();
    commit_next(&env, env.loaded().0);
    assert_eq!(env.loaded().0.adopted_from, None);
    assert_eq!(env.loaded().0.revision, 10);
}

/// Review B2 blocker 2: a proxy still on store A; a store B adopted from
/// A is committed, then an ordinary commit of B lands before the proxy
/// polled. B keeps `adopted_from`, so the proxy accepts it.
#[test]
fn an_ordinary_commit_before_the_proxy_confirms_keeps_the_adoption() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    let floor = Trusted::of(&store, &digest);
    let mut foreign = Store::new_empty();
    foreign.revision = 3;
    foreign.ensure_local_secret();
    let provider = foreign.new_provider(
        "B",
        Template::Custom,
        URL_B,
        KEY_B,
        AuthStyle::Bearer,
        EgressSetting::inherit(),
        Source::manual(),
    );
    let profile = foreign.add_provider_with_profile(provider);
    foreign.active.claude = Some(profile);
    private_file::write(&env.paths.store, &foreign.to_bytes().unwrap()).unwrap();
    let (on_disk, on_disk_digest) = env.loaded();
    let mut adopted = on_disk.clone();
    adopted.adopted_from = Some(floor.adopted_from());
    commit(
        &env.paths,
        Some((&on_disk, &on_disk_digest)),
        Op::Adopt,
        adopted,
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    // The next writer, before any poll.
    let (next, _) = env.loaded();
    let outcome = commit_next(&env, next);
    runtime.poll_once();
    let after = receipt(&env);
    assert_eq!(
        after.applied.store_sha256.as_deref(),
        Some(outcome.digest.as_str())
    );
    assert_eq!(after.trusted.unwrap().store_id, foreign.store_id);
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
}

/// init with profiles on keeps the user's model choices in the settings
/// and rewrites only the keys this program manages.
#[test]
fn init_settings_keep_the_users_model_choices() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let settings = serde_json::json!({"env": {
        "ANTHROPIC_MODEL": "claude-user-choice",
        "ANTHROPIC_DEFAULT_OPUS_MODEL": "opus-user",
        "ANTHROPIC_DEFAULT_HAIKU_MODEL_NAME": "Haiku (user)",
        "ANTHROPIC_SMALL_FAST_MODEL": "fast-user",
        "ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION": "us-west-2",
        "CLAUDE_CODE_USE_BEDROCK": "1",
        "CLAUDE_CODE_SUBAGENT_MODEL": "sub-user",
        "ANTHROPIC_API_KEY": "sk-should-go",
        "ANTHROPIC_BASE_URL": "https://should.go",
        "UNRELATED": "keep",
    }});
    fs::write(env.settings_path(), serde_json::to_vec(&settings).unwrap()).unwrap();
    write_init_settings(&process_store(), &store, &env.config()).unwrap();
    let written: Value = serde_json::from_slice(&fs::read(env.settings_path()).unwrap()).unwrap();
    let written = &written["env"];
    assert_eq!(written["ANTHROPIC_MODEL"], "claude-user-choice");
    assert_eq!(written["ANTHROPIC_DEFAULT_OPUS_MODEL"], "opus-user");
    assert_eq!(
        written["ANTHROPIC_DEFAULT_HAIKU_MODEL_NAME"],
        "Haiku (user)"
    );
    assert_eq!(written["ANTHROPIC_SMALL_FAST_MODEL"], "fast-user");
    assert_eq!(written["CLAUDE_CODE_SUBAGENT_MODEL"], "sub-user");
    assert_eq!(written["UNRELATED"], "keep");
    assert!(written.get("ANTHROPIC_API_KEY").is_none());
    assert!(written.get("ANTHROPIC_BASE_URL").is_none());
    // A Bedrock setting, removed with Bedrock routing (not a model choice).
    assert!(
        written
            .get("ANTHROPIC_SMALL_FAST_MODEL_AWS_REGION")
            .is_none()
    );
    assert!(written.get("CLAUDE_CODE_USE_BEDROCK").is_none());
    assert_eq!(
        written["CLAUDE_CODE_OAUTH_TOKEN"],
        store.local_secret.as_ref().unwrap().expose()
    );
}

/// Review B2 blocker 7: a new floor is on disk before the routes and the
/// state path report it. A receipt that cannot be written applies
/// nothing; the next tick applies once it can.
#[test]
fn a_floor_that_cannot_be_written_is_not_applied() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    let receipt_path = receipt_path(&env.paths);
    fs::remove_file(&receipt_path).unwrap();
    fs::create_dir(&receipt_path).unwrap();
    let outcome = commit_next(&env, with_b(&store, true));
    runtime.poll_once();
    assert_eq!(
        runtime.snapshot().revision,
        1,
        "applied without a floor on disk"
    );
    let state = StateResponse::parse(&runtime.state_body()).unwrap();
    assert_eq!(state.applied.revision, 1);
    fs::remove_dir(&receipt_path).unwrap();
    runtime.poll_once();
    assert_eq!(runtime.snapshot().revision, 2);
    let disk = receipt(&env);
    assert_eq!(disk.trusted.unwrap().store_sha256, outcome.digest);
    assert_eq!(disk.applied.revision, 2);
}

/// Review B2 blocker 7: a run whose startup snapshot is older than the
/// floor on disk (written after it read the receipt) never lowers it.
#[test]
fn a_starting_run_never_lowers_a_later_floor() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    // The floor on disk is a later revision of the same store.
    let mut later = Trusted::of(&store, &digest);
    later.revision = 5;
    later.store_sha256 = "f".repeat(64);
    let mut disk = Receipt {
        schema: 1,
        run_id: "earlier".to_string(),
        pid: 1,
        listen: LISTEN.to_string(),
        user: current_user(),
        applied: AppliedBlock::default(),
        trusted: Some(later.clone()),
        last_refused: None,
        pending_journal: false,
        written_at: String::new(),
    };
    disk.applied.status = "active".to_string();
    private_file::write(&receipt_path(&env.paths), &disk.to_bytes().unwrap()).unwrap();
    let runtime = runtime(&env);
    assert_eq!(receipt(&env).trusted, Some(later.clone()));
    // The store on disk (revision 1) is below that floor: refused.
    runtime.poll_once();
    assert_eq!(receipt(&env).trusted, Some(later));
    assert_eq!(
        receipt(&env).last_refused.unwrap().reason,
        "revision_regressed"
    );
}

/// Review B2 blocker 3: an old store restored together with its old,
/// unfinished init journal is classified before any replay: neither
/// config.json nor the settings (whose token tells the restore apart) are
/// rewritten, and the journal stays.
#[test]
fn a_restored_store_is_classified_before_its_journal_is_replayed() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let next = with_b(&store, true);
    let mut target = env.config();
    target.providers.claude = next.projection();
    target.base_url = URL_B.to_string();
    crash_after(Some(Step::Store));
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::Init,
            next,
            Some(&target),
            SettingsStep::WriteLocalSecret,
            env.listen(),
        )
        .is_err()
    );
    crash_after(None);
    assert!(env.journal_exists());
    // Meanwhile this environment moved on: its floor is a later revision
    // and the settings hold another secret.
    let (disk, disk_digest) = env.loaded();
    let mut floor = Trusted::of(&disk, &disk_digest);
    floor.revision = 9;
    floor.store_sha256 = "a".repeat(64);
    let receipt = Receipt {
        schema: 1,
        run_id: "r".to_string(),
        pid: 1,
        listen: LISTEN.to_string(),
        user: current_user(),
        applied: AppliedBlock::default(),
        trusted: Some(floor),
        last_refused: None,
        pending_journal: false,
        written_at: String::new(),
    };
    private_file::write(&receipt_path(&env.paths), &receipt.to_bytes().unwrap()).unwrap();
    let newer = new_local_secret();
    env.write_settings(newer.expose());
    let settings_before = fs::read(env.settings_path()).unwrap();
    let config_before = env.config_digest();
    for preparer in [Preparer::Writer, Preparer::Init, Preparer::Proxy] {
        let prepared = prepare(&env.paths, preparer).unwrap();
        assert_eq!(prepared.restored, Some("revision_regressed"));
        assert_eq!(fs::read(env.settings_path()).unwrap(), settings_before);
        assert_eq!(env.config_digest(), config_before);
        assert!(env.journal_exists());
    }
}

/// Review B2 blocker 8: a proxy that started with profiles provably never
/// enabled (Inactive, Preserve) re-derives that proof while no store is
/// applied: evidence that appeared since (a journal, a local-prefix
/// settings token) moves it to Unknown (503), never Preserve.
#[test]
fn never_enabled_is_rechecked_while_nothing_is_applied() {
    let env = Env::new();
    for evidence in ["journal", "settings"] {
        // (each case from a clean directory: the Unknown proxy of the
        // previous case wrote a receipt, itself evidence)
        let _ = fs::remove_file(&env.paths.journal);
        let _ = fs::remove_file(receipt_path(&env.paths));
        let runtime = ProfileRuntime::started(
            StartupState {
                routes: ActiveRoutes::with_status(StoreStatus::Inactive),
                trusted: None,
                last_refused: None,
                pending_journal: false,
            },
            None,
            Some(StoreSource {
                paths: StoreCtx::for_dir(&env.paths.dir),
                listen: env.listen(),
                settings_path: Some(env.settings_path()),
            }),
        );
        runtime.bound(LISTEN);
        runtime.poll_once();
        assert_eq!(runtime.snapshot().status, StoreStatus::Inactive);
        match evidence {
            "journal" => fs::write(&env.paths.journal, b"{}").unwrap(),
            _ => env.write_settings(new_local_secret().expose()),
        }
        // (providers.json itself did not change)
        runtime.poll_once();
        assert_eq!(
            runtime.snapshot().status,
            StoreStatus::Unknown,
            "{evidence}"
        );
    }
}

/// Review B2 blocker 8 / deviation 7: a store removed after a good apply
/// keeps the last good routes and is recorded as missing.
#[test]
fn a_removed_store_keeps_the_routes_and_is_recorded_missing() {
    let env = Env::new();
    env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    fs::remove_file(&env.paths.store).unwrap();
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
    assert_eq!(runtime.snapshot().revision, 1);
    assert_eq!(receipt(&env).last_refused.unwrap().reason, "missing");
}

/// Review B2 (should): without a floor, a store refused against the
/// settings token is applied on the next tick once the settings hold its
/// secret, although providers.json itself did not change.
#[test]
fn a_settings_refusal_is_rechecked_every_tick() {
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(new_local_secret().expose());
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Unknown),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    runtime.poll_once();
    assert_eq!(
        runtime.snapshot().status,
        StoreStatus::Broken("store_restored".to_string())
    );
    runtime.poll_once();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
}

/// Review B2 round 2 (A): only the holder of providers.applied.lock writes
/// the receipt. A second process of the same environment enables nothing
/// (Unknown, 503) and writes nothing until the first is gone; then it
/// re-reads the floor and the store on disk and takes over.
#[test]
fn only_the_lock_holder_writes_the_receipt_and_enables_routes() {
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let first = runtime(&env);
    first.poll_once();
    assert_eq!(first.snapshot().status, StoreStatus::Active);
    let first_receipt = receipt(&env);
    let second = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::from_loaded(&store, "", true).unwrap(),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    second.bound(LISTEN);
    second.poll_once();
    assert_eq!(second.snapshot().status, StoreStatus::Unknown);
    assert_eq!(receipt(&env), first_receipt, "the second process wrote");
    // The first applies a later revision; the second still writes nothing.
    let outcome = commit_next(&env, with_b(&store, true));
    first.poll_once();
    second.poll_once();
    let after = receipt(&env);
    assert_eq!(after.run_id, first_receipt.run_id);
    assert_eq!(after.trusted.as_ref().unwrap().revision, 2);
    // The first exits: the second takes the lock, takes the floor on disk
    // and applies the store.
    drop(first);
    second.poll_once();
    let taken = receipt(&env);
    assert_ne!(taken.run_id, first_receipt.run_id);
    assert_eq!(taken.trusted.unwrap().store_sha256, outcome.digest);
    assert_eq!(second.snapshot().status, StoreStatus::Active);
    assert_eq!(second.snapshot().revision, 2);
}

/// Review B2 round 2 (B): at startup, routes are enabled only once their
/// floor is on disk; while the receipt cannot be written, Unknown (503).
#[test]
fn startup_enables_routes_only_after_the_floor_is_written() {
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let path = receipt_path(&env.paths);
    fs::create_dir(&path).unwrap();
    let (loaded, digest) = env.loaded();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::from_loaded(&loaded, &digest, true).unwrap(),
            trusted: Some(Trusted::of(&loaded, &digest)),
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    assert_eq!(runtime.snapshot().status, StoreStatus::Unknown);
    let state = StateResponse::parse(&runtime.state_body()).unwrap();
    assert_eq!(state.applied.status, "unknown");
    fs::remove_dir(&path).unwrap();
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
    assert_eq!(receipt(&env).trusted.unwrap().revision, 1);
}

/// Review B2 round 2 (D): a legitimate `--adopt-restored` interrupted
/// after writing its store (new secret) and before the settings step is
/// resumed by the next writer: the journal's target is exactly the store on
/// disk, so it is finished before the store is classified (the settings
/// still hold the secret it replaced).
#[test]
fn an_interrupted_adopt_is_finished_before_classification() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let mut next = store.clone();
    next.local_secret = Some(new_local_secret());
    let new_secret = next.local_secret.as_ref().unwrap().expose().to_string();
    let mut target = env.config();
    target.providers.claude = next.projection();
    crash_after(Some(Step::Store));
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::Adopt,
            next,
            Some(&target),
            SettingsStep::WriteLocalSecret,
            env.listen(),
        )
        .is_err()
    );
    crash_after(None);
    assert!(env.journal_exists());
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert_eq!(prepared.restored, None);
    assert!(!env.journal_exists());
    assert_eq!(env.settings_token(), new_secret);
    let (disk, disk_digest) = env.loaded();
    assert_eq!(restored_kind(&env.paths, &disk, &disk_digest), None);
}

/// Review B2 round 2 (F): a proxy that started with profiles never
/// enabled (Inactive) sees a valid profiles store whose floor it cannot
/// write: never Preserve again (Unknown, 503) until it can apply it.
#[test]
fn a_store_that_cannot_be_applied_ends_preserve() {
    let env = Env::new();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Inactive),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    assert_eq!(runtime.snapshot().status, StoreStatus::Inactive);
    fs::create_dir(receipt_path(&env.paths)).unwrap();
    env.migrated();
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Unknown);
    fs::remove_dir(receipt_path(&env.paths)).unwrap();
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Active);
}

fn write_floor(env: &Env, floor: Trusted) {
    let receipt = Receipt {
        schema: 1,
        run_id: "r".to_string(),
        pid: 1,
        listen: LISTEN.to_string(),
        user: current_user(),
        applied: AppliedBlock::default(),
        trusted: Some(floor),
        last_refused: None,
        pending_journal: false,
        written_at: String::new(),
    };
    private_file::write(&receipt_path(&env.paths), &receipt.to_bytes().unwrap()).unwrap();
}

/// Review B2 round 3 (3): a store of the floor's id whose secret is not the
/// floor's is written to only when it records an adoption from exactly that
/// floor (id, revision, digest); any other `adopted_from` is refused with
/// the repair hint.
#[test]
fn a_new_secret_needs_an_adoption_from_exactly_the_floor() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let floor = Trusted::of(&store, &digest);
    write_floor(&env, floor.clone());
    for (adopted_from, allowed) in [
        (
            {
                let mut forged = floor.adopted_from();
                forged.digest = "0".repeat(64);
                Some(forged)
            },
            false,
        ),
        (
            {
                let mut forged = floor.adopted_from();
                forged.revision += 1;
                Some(forged)
            },
            false,
        ),
        (Some(floor.adopted_from()), true),
    ] {
        let mut swapped = store.clone();
        swapped.revision = 5;
        swapped.local_secret = Some(new_local_secret());
        swapped.adopted_from = adopted_from;
        private_file::write(&env.paths.store, &swapped.to_bytes().unwrap()).unwrap();
        let (disk, disk_digest) = env.loaded();
        let result = commit(
            &env.paths,
            Some((&disk, &disk_digest)),
            Op::Switch,
            disk.clone(),
            None,
            SettingsStep::None,
            env.listen(),
        );
        match result {
            Ok(_) => assert!(allowed),
            Err(error) => {
                assert!(!allowed, "{error:#}");
                assert!(error.to_string().contains("--adopt-restored"), "{error:#}");
            }
        }
    }
}

/// Review B2 round 3 (5): the adopt-journal pre-check uses the recovery's
/// checked, bounded read: a journal path that is a FIFO without a writer
/// never blocks the writer (it is reported as unreadable instead).
#[cfg(unix)]
#[test]
fn a_fifo_journal_never_blocks_the_pre_check() {
    let env = Env::new();
    env.migrated();
    let path = std::ffi::CString::new(env.paths.journal.to_str().unwrap()).unwrap();
    // SAFETY: a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let dir = env.paths.dir.clone();
    let claude = env.claude.clone();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = Some(claude));
        let result = prepare(&StoreCtx::for_dir(&dir), Preparer::Writer);
        let _ = sender.send(result.err().map(|error| format!("{error:#}")));
    });
    let outcome = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("the journal pre-check blocked");
    assert!(
        outcome
            .as_deref()
            .is_some_and(|error| error.contains("journal is unreadable")),
        "{outcome:?}"
    );
}

/// Review B2 round 3 (6): an applied store without a local secret
/// (Inactive) whose settings then gain a local-prefix token computes
/// Unknown; if that state cannot be written, the proxy still leaves
/// Preserve (Unknown, 503) instead of staying Inactive.
#[test]
fn leaving_preserve_follows_the_computed_state() {
    let env = Env::new();
    let mut empty = Store::new_empty();
    empty.revision = 1;
    private_file::write(&env.paths.store, &empty.to_bytes().unwrap()).unwrap();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Inactive),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    runtime.bound(LISTEN);
    assert_eq!(runtime.snapshot().status, StoreStatus::Inactive);
    assert!(runtime.snapshot().store_id.is_some());
    let path = receipt_path(&env.paths);
    let _ = fs::remove_file(&path);
    fs::create_dir(&path).unwrap();
    env.write_settings(new_local_secret().expose());
    runtime.poll_once();
    assert_eq!(runtime.snapshot().status, StoreStatus::Unknown);
}

/// Only the default program directory (and an environment in it, with
/// `environments`) loses group/other access; a directory elsewhere is
/// skipped; every failure is a warning naming the directory.
#[cfg(unix)]
#[test]
fn own_directories_narrowing_and_its_warnings() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let wide = |path: &Path| fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let root = home.join(BRAND.home_dir_name);
    let environment = root.join("environments").join("claude-x");
    fs::create_dir_all(&environment).unwrap();
    for path in [&home, &root, &root.join("environments"), &environment] {
        wide(path);
    }
    assert!(narrow_own_directories_in(&home, &root).is_empty());
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&home), 0o755);
    wide(&root);
    assert!(narrow_own_directories_in(&home, &environment).is_empty());
    for path in [&root, &root.join("environments"), &environment] {
        assert_eq!(mode(path), 0o700, "{}", path.display());
    }
    // Elsewhere (the home variable or --instance-dir): skipped.
    let elsewhere = temp.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    wide(&elsewhere);
    assert!(narrow_own_directories_in(&home, &elsewhere).is_empty());
    assert_eq!(mode(&elsewhere), 0o755);
    // A program directory that is a link: a warning naming it; the link's
    // target keeps its mode.
    let other_home = temp.path().join("other-home");
    fs::create_dir(&other_home).unwrap();
    std::os::unix::fs::symlink(&elsewhere, other_home.join(BRAND.home_dir_name)).unwrap();
    let warnings = narrow_own_directories_in(&other_home, &other_home.join(BRAND.home_dir_name));
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(warnings[0].contains("left as it is"), "{warnings:?}");
    assert_eq!(mode(&elsewhere), 0o755);
    // A location that cannot be resolved: a warning, nothing changed.
    let missing = temp.path().join("missing").join(BRAND.home_dir_name);
    let warnings = narrow_own_directories_in(&home, &missing);
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0].contains("keeps its permissions"),
        "{warnings:?}"
    );
    assert!(
        warnings[0].contains(&missing.display().to_string()),
        "{warnings:?}"
    );
}

// ------------------------------------------------------------------ Schema 2 (model mapping)

use crate::model_map::Tier as MapTier;
use crate::provider_tx::{self as tx, ProfileEditInput, ProfileEditPlan, TierEdit};

/// `store` with the active profile's mapping changed by `change`.
fn mapped(store: &Store, change: impl FnOnce(&mut Profile)) -> Store {
    let mut next = store.clone();
    let id = next.active.claude.clone().unwrap();
    change(
        next.profiles
            .iter_mut()
            .find(|profile| profile.id == id)
            .unwrap(),
    );
    next
}

fn tier(provider: &str, model: Option<&str>) -> Tier {
    Tier {
        provider: provider.to_string(),
        model: model.map(str::to_string),
    }
}

fn edit(store: &Store, profile: &str, input: ProfileEditInput) -> Store {
    match tx::edit_profile(store, profile, &input) {
        Ok(ProfileEditPlan::Commit(next)) => *next,
        Ok(ProfileEditPlan::Unchanged) => panic!("unchanged"),
        Err(error) => panic!("{}", error.cli_message()),
    }
}

fn set(tier: MapTier, model: Option<&str>) -> ProfileEditInput {
    ProfileEditInput {
        tiers: vec![(tier, TierEdit::Set(model.map(str::to_string)))],
        ..ProfileEditInput::default()
    }
}

/// A valid store with A active (one-click), B added, and A's profile
/// mapping Opus to glm-5 (schema 2).
fn schema2_store() -> Store {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let id = store.active.claude.clone().unwrap();
    edit(&store, &id, set(MapTier::Opus, Some("glm-5")))
}

fn shape(loaded: &Loaded) -> bool {
    matches!(loaded, Loaded::Corrupt(reason) if reason.starts_with("shape"))
}

/// §8.2: the strict decode matrix. Schema 1 keeps every rule it had
/// (new tiers, `passthrough`, a model, duplicates refused); schema 2
/// requires `passthrough` and refuses an explicit `null` tier; schema 3 is
/// the future.
#[test]
fn schema2_strict_decode_matrix() {
    let v1 = valid_store_json();
    let provider = v1["providers"][0]["id"].as_str().unwrap().to_string();
    let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
    assert!(matches!(classify(&bytes(&v1), None), Loaded::Ok(..)));

    let mut opus = v1.clone();
    opus["profiles"][0]["tiers"]["opus"] =
        serde_json::json!({"provider": provider, "model": "glm-5"});
    assert!(shape(&classify(&bytes(&opus), None)));
    let mut passthrough = v1.clone();
    passthrough["profiles"][0]["passthrough"] = Value::Bool(true);
    assert!(shape(&classify(&bytes(&passthrough), None)));
    let mut model = v1.clone();
    model["profiles"][0]["tiers"]["default"]["model"] = "glm-5".into();
    assert!(matches!(
        classify(&bytes(&model), None),
        Loaded::Corrupt(reason) if reason.contains("not supported in schema 1")
    ));
    let text = String::from_utf8(bytes(&v1)).unwrap();
    let duplicate = text.replacen(
        "\"tiers\":{\"default\":",
        &format!(
            "\"tiers\":{{\"default\":{{\"provider\":\"{provider}\",\"model\":null}},\"default\":"
        ),
        1,
    );
    assert_ne!(duplicate, text);
    assert!(shape(&classify(duplicate.as_bytes(), None)));

    let v2 = serde_json::to_value(schema2_store()).unwrap();
    assert_eq!(v2["schema"], 2);
    assert_eq!(v2["profiles"][0]["passthrough"], true);
    assert_eq!(v2["profiles"][0]["tiers"]["opus"]["model"], "glm-5");
    assert!(v2["profiles"][0]["tiers"].get("sonnet").is_none());
    assert!(matches!(classify(&bytes(&v2), None), Loaded::Ok(..)));
    let mut missing = v2.clone();
    missing["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("passthrough");
    assert!(shape(&classify(&bytes(&missing), None)));
    let mut null_tier = v2.clone();
    null_tier["profiles"][0]["tiers"]["haiku"] = Value::Null;
    assert!(shape(&classify(&bytes(&null_tier), None)));
    let mut unknown_tier = v2.clone();
    unknown_tier["profiles"][0]["tiers"]["sonnet_1m"] =
        serde_json::json!({"provider": provider, "model": null});
    assert!(shape(&classify(&bytes(&unknown_tier), None)));
    let text = String::from_utf8(bytes(&v2)).unwrap();
    let duplicate = text.replacen(
        "\"passthrough\":true",
        "\"passthrough\":true,\"passthrough\":false",
        1,
    );
    assert_ne!(duplicate, text);
    assert!(shape(&classify(duplicate.as_bytes(), None)));
    let mut dangling = v2.clone();
    dangling["profiles"][0]["tiers"]["opus"]["provider"] = "p_000000000000".into();
    assert!(matches!(
        classify(&bytes(&dangling), None),
        Loaded::Corrupt(reason) if reason.contains("a tier names a missing provider")
    ));
    let mut future = v2.clone();
    future["schema"] = 3.into();
    assert!(matches!(
        classify(&bytes(&future), None),
        Loaded::FutureSchema(3)
    ));
}

/// §2.3: a store whose profiles all fit schema 1 is written exactly as
/// before (no `passthrough`, only `default`), after folding overrides that
/// change nothing; each blocking condition alone keeps schema 2.
#[test]
fn schema1_written_when_every_profile_fits() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let base = with_b(&base, false);
    let a = base.providers[0].id.clone();
    let b = base.providers[1].id.clone();
    let plain = base.to_bytes().unwrap();
    let text = String::from_utf8(plain.clone()).unwrap();
    assert!(text.contains("\"schema\": 1"), "{text}");
    assert!(!text.contains("passthrough"), "{text}");
    let value: Value = serde_json::from_slice(&plain).unwrap();
    for profile in value["profiles"].as_array().unwrap() {
        let keys: Vec<&String> = profile.as_object().unwrap().keys().collect();
        assert_eq!(keys, ["id", "name", "source", "tiers"]);
        assert_eq!(profile["tiers"].as_object().unwrap().len(), 1);
    }
    // The byte layout of a schema 1 file round-trips unchanged.
    let Loaded::Ok(read, _) = classify(&plain, None) else {
        panic!("schema 1 not read");
    };
    assert_eq!(read.to_bytes().unwrap(), plain);

    // An override that changes nothing folds away.
    let folded = mapped(&base, |profile| profile.tiers.haiku = Some(tier(&a, None)));
    assert_eq!(folded.written_schema(), 1);
    assert_eq!(folded.to_bytes().unwrap(), plain);
    // Each blocking condition alone.
    let blocking = [
        mapped(&base, |profile| profile.passthrough = false),
        mapped(&base, |profile| {
            profile.tiers.opus = Some(tier(&a, Some("glm-5")))
        }),
        mapped(&base, |profile| {
            profile.tiers.default.model = Some("glm-4.6".into())
        }),
        mapped(&base, |profile| profile.tiers.fable = Some(tier(&b, None))),
    ];
    for store in &blocking {
        assert_eq!(store.written_schema(), 2);
        assert_eq!(store.schema2_profiles().len(), 1);
        let bytes = store.to_bytes().unwrap();
        let Loaded::Ok(read, _) = classify(&bytes, None) else {
            panic!("schema 2 not read");
        };
        assert_eq!(read.schema, 2);
        assert_eq!(read.to_bytes().unwrap(), bytes, "schema 2 round-trips");
        assert_eq!(
            read.profiles,
            store
                .profiles
                .iter()
                .map(Profile::folded)
                .collect::<Vec<_>>()
        );
    }
    // A schema 2 file whose profiles fit schema 1 reads fine and is written
    // as schema 1 by the next commit.
    let mut v2 = serde_json::to_value(&blocking[0]).unwrap();
    v2["profiles"][0]["passthrough"] = Value::Bool(true);
    let Loaded::Ok(read, _) = classify(&serde_json::to_vec(&v2).unwrap(), None) else {
        panic!("trivial schema 2 not read");
    };
    assert_eq!((read.schema, read.written_schema()), (2, 1));
    // `--reset` on it is a commit (written back as schema 1), not
    // "unchanged".
    let id = read.profiles[0].id.clone();
    let reset = ProfileEditInput {
        reset: true,
        ..ProfileEditInput::default()
    };
    let Ok(ProfileEditPlan::Commit(next)) = tx::edit_profile(&read, &id, &reset) else {
        panic!("a reset of a trivial schema 2 store must commit");
    };
    assert_eq!(next.written_schema(), 1);
}

/// The schema 1 bytes, written out by hand in the layout of the version
/// before model mapping (field order, indentation, `"model": null`).
#[test]
fn schema1_golden_bytes() {
    let at = "2026-01-01T00:00:00Z".to_string();
    let mut store = Store::new_empty();
    store.store_id = "11111111-1111-4111-8111-111111111111".to_string();
    store.revision = 3;
    store.local_secret = Some(Secret::new(format!("aitp-local-{}", "s".repeat(43))));
    store.providers.push(Provider {
        id: "p_000000000001".into(),
        name: "a.example".into(),
        protocol: "anthropic".into(),
        template: Template::Custom,
        base_url: URL_A.into(),
        credential: Secret::new(KEY_A),
        auth_style: AuthStyle::Bearer,
        egress: EgressSetting::inherit(),
        source: Source::one_click(URL_A),
        created_at: at.clone(),
        updated_at: at,
    });
    store.profiles.push(Profile {
        id: "c_000000000001".into(),
        name: "a.example".into(),
        passthrough: true,
        tiers: Tiers::single("p_000000000001"),
        source: Source::one_click(URL_A),
    });
    store.active.claude = Some("c_000000000001".into());
    let expected = r#"{
  "schema": 1,
  "store_id": "11111111-1111-4111-8111-111111111111",
  "revision": 3,
  "local_secret": "aitp-local-sssssssssssssssssssssssssssssssssssssssssss",
  "providers": [
    {
      "id": "p_000000000001",
      "name": "a.example",
      "protocol": "anthropic",
      "template": "custom",
      "base_url": "https://a.example",
      "credential": "sk-test-A-0001",
      "auth_style": "bearer",
      "egress": {
        "mode": "inherit"
      },
      "source": {
        "kind": "one_click",
        "slot": "https://a.example"
      },
      "created_at": "2026-01-01T00:00:00Z",
      "updated_at": "2026-01-01T00:00:00Z"
    }
  ],
  "profiles": [
    {
      "id": "c_000000000001",
      "name": "a.example",
      "tiers": {
        "default": {
          "provider": "p_000000000001",
          "model": null
        }
      },
      "source": {
        "kind": "one_click",
        "slot": "https://a.example"
      }
    }
  ],
  "active": {
    "claude": "c_000000000001"
  },
  "legacy_grants": [],
  "last_projection": {
    "claude": null
  }
}
"#;
    assert_eq!(
        String::from_utf8(store.to_bytes().unwrap()).unwrap(),
        expected
    );
    store.adopted_from = Some(AdoptedFrom {
        store_id: "22222222-2222-4222-8222-222222222222".into(),
        revision: 2,
        digest: "d".into(),
    });
    let with_adoption = expected.replacen(
        "    \"claude\": null\n  }\n}",
        "    \"claude\": null\n  },\n  \"adopted_from\": {\n    \"store_id\": \"22222222-2222-4222-8222-222222222222\",\n    \"revision\": 2,\n    \"digest\": \"d\"\n  }\n}",
        1,
    );
    assert_ne!(with_adoption, expected);
    assert_eq!(
        String::from_utf8(store.to_bytes().unwrap()).unwrap(),
        with_adoption
    );
}

/// `--reset` resets one profile only; the store goes back to schema 1 only
/// when no other profile needs schema 2; inherit, conflicts and invalid
/// names are refused; an edit that changes nothing is `Unchanged`.
#[test]
fn profile_edit_rules_and_reset() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let mut store = with_b(&base, false);
    let (pa, pb) = (store.profiles[0].id.clone(), store.profiles[1].id.clone());
    let b = store.providers[1].id.clone();
    store = edit(&store, &pa, set(MapTier::Opus, Some("glm-5")));
    store = edit(&store, &pb, set(MapTier::Haiku, Some("glm-4.5-air")));
    assert_eq!(store.written_schema(), 2);
    let reset = ProfileEditInput {
        reset: true,
        ..ProfileEditInput::default()
    };
    let one = edit(&store, &pa, reset.clone());
    assert!(one.profile(&pa).unwrap().is_trivial());
    assert_eq!(one.profile(&pb).unwrap(), store.profile(&pb).unwrap());
    assert_eq!(one.written_schema(), 2);
    let both = edit(&one, &pb, reset.clone());
    assert_eq!(both.written_schema(), 1);
    assert!(matches!(
        tx::edit_profile(&both, &pb, &reset),
        Ok(ProfileEditPlan::Unchanged)
    ));
    // `-` on a tier without an override, or the same model again: unchanged.
    assert!(matches!(
        tx::edit_profile(&both, &pa, &set(MapTier::Sonnet, None)),
        Ok(ProfileEditPlan::Unchanged)
    ));
    assert!(matches!(
        tx::edit_profile(&store, &pa, &set(MapTier::Opus, Some("glm-5"))),
        Ok(ProfileEditPlan::Unchanged)
    ));
    let off = ProfileEditInput {
        passthrough: Some(false),
        ..ProfileEditInput::default()
    };
    assert!(!edit(&both, &pa, off).profile(&pa).unwrap().passthrough);
    // Refusals.
    let refused = |store: &Store, input: ProfileEditInput| {
        tx::edit_profile(store, &pa, &input)
            .err()
            .map(|error| error.cli_message())
            .unwrap_or_default()
    };
    let inherit = |tier| ProfileEditInput {
        tiers: vec![(tier, TierEdit::Remove)],
        ..ProfileEditInput::default()
    };
    assert!(refused(&store, inherit(MapTier::Default)).contains("default tier"));
    assert!(refused(&store, set(MapTier::Opus, Some(" glm-5"))).contains("whitespace"));
    assert!(refused(&store, set(MapTier::Opus, Some(""))).contains("empty"));
    // A tier on another provider (only a hand-edited store has one): its
    // model may change, its override is never removed by inherit.
    let cross = mapped(&store, |profile| {
        profile.tiers.haiku = Some(tier(&b, Some("x-1")))
    });
    assert!(refused(&cross, inherit(MapTier::Haiku)).contains("another provider"));
    let renamed = edit(&cross, &pa, set(MapTier::Haiku, Some("x-2")));
    assert_eq!(
        renamed.profile(&pa).unwrap().tiers.haiku,
        Some(tier(&b, Some("x-2")))
    );
    // The same non-family target on two providers is refused.
    assert!(refused(&cross, set(MapTier::Opus, Some("x-1"))).contains("different providers"));
    // ... and a store that holds one does not load.
    let conflicting = mapped(&cross, |profile| {
        profile.tiers.opus = Some(tier(&profile.tiers.default.provider.clone(), Some("x-1")))
    });
    assert!(conflicting.validate(None).is_err());
    // Removing an override on the default provider is fine.
    let removed = edit(&store, &pa, inherit(MapTier::Opus));
    assert!(removed.profile(&pa).unwrap().is_trivial());
}

/// §2.7: `provider rm` refuses a provider any tier of the active profile
/// uses, and removes every other profile that uses it (listed first).
#[test]
fn provider_rm_checks_every_tier() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let (a, b) = (store.providers[0].id.clone(), store.providers[1].id.clone());
    let cross = mapped(&store, |profile| profile.tiers.haiku = Some(tier(&b, None)));
    assert!(matches!(
        tx::remove(&cross, &b),
        Err(tx::TxError::ActiveProvider(_))
    ));
    // B's own profile active, A's (cross) profile not: removing B cascades
    // A's profile too; removing A is refused only while A is used actively.
    let mut switched = cross.clone();
    switched.active.claude = Some(cross.profiles[1].id.clone());
    assert_eq!(
        tx::cascaded_profiles(&switched, &a),
        [cross.profiles[0].name.clone()]
    );
    let next = tx::remove(&switched, &a).unwrap();
    assert!(next.profiles.iter().all(|profile| !profile.uses(&a)));
    switched.active.claude = None;
    let names = tx::cascaded_profiles(&switched, &b);
    assert_eq!(names.len(), 2, "{names:?}");
    let next = tx::remove(&switched, &b).unwrap();
    assert!(next.profiles.is_empty());
    next.validate(None).unwrap();
}

/// §5: which changes need the cross-provider confirmation, from any entry.
#[test]
fn route_confirmation_triggers() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let (pa, pb) = (store.profiles[0].id.clone(), store.profiles[1].id.clone());
    let b = store.providers[1].id.clone();
    let confirm = |before: &Store, after: &Store| needs_route_confirmation(Some(before), after);
    // Single-provider changes keep stage 2's behavior.
    let mut on_b = store.clone();
    on_b.active.claude = Some(pb.clone());
    assert!(!confirm(&store, &on_b));
    assert!(!confirm(
        &store,
        &edit(&store, &pa, set(MapTier::Opus, Some("glm-5")))
    ));
    // A cross-provider profile enabled (from B): confirm.
    let mut cross = mapped(&store, |profile| {
        profile.tiers.haiku = Some(tier(&b, Some("x-1")))
    });
    cross.active.claude = Some(pb.clone());
    let mut enabled = cross.clone();
    enabled.active.claude = Some(pa.clone());
    assert!(confirm(&cross, &enabled));
    // Enabled already, nothing moves (a key change): no confirmation.
    let mut key = enabled.clone();
    key.providers[1].credential = Secret::new("sk-test-B-0002");
    assert!(!confirm(&enabled, &key));
    // A non-family target moving from B's tier to the default tier on A.
    let moved = edit(
        &edit(&enabled, &pa, set(MapTier::Haiku, Some("x-2"))),
        &pa,
        set(MapTier::Default, Some("x-1")),
    );
    assert!(confirm(&enabled, &moved));
    // `--reset` takes Haiku back to A: confirm (the same profile was cross).
    let reset = edit(
        &enabled,
        &pa,
        ProfileEditInput {
            reset: true,
            ..ProfileEditInput::default()
        },
    );
    assert!(confirm(&enabled, &reset));
    // The same origin with another path prefix is another recipient.
    let mut prefix = enabled.clone();
    prefix.providers[1].base_url = format!("{URL_B}/other");
    assert!(confirm(&enabled, &prefix));
    // Another egress too.
    let mut egress = enabled.clone();
    egress.providers[1].egress = EgressSetting::parse("direct").unwrap();
    assert!(confirm(&enabled, &egress));
    // A change to the inactive cross profile, or switching from it to a
    // single-provider profile: no confirmation.
    assert!(!confirm(
        &cross,
        &edit(&cross, &pa, set(MapTier::Haiku, Some("x-3")))
    ));
    assert!(!confirm(&enabled, &{
        let mut away = enabled.clone();
        away.active.claude = Some(pb.clone());
        away
    }));
    // A first store (nothing before) with a cross profile active: confirm.
    assert!(needs_route_confirmation(None, &enabled));
    // A new target name on A that was already sent to A as "other": no
    // request changes its provider, no confirmation.
    let renamed = edit(&enabled, &pa, set(MapTier::Opus, Some("x-a1")));
    assert!(!confirm(&enabled, &renamed));
    assert!(!confirm(
        &renamed,
        &edit(&renamed, &pa, set(MapTier::Opus, Some("x-a2")))
    ));
    // ... but with passthrough off "x-a1" was refused before: it now has a
    // provider, so it is a change.
    let strict = edit(
        &enabled,
        &pa,
        ProfileEditInput {
            passthrough: Some(false),
            ..ProfileEditInput::default()
        },
    );
    assert!(confirm(
        &strict,
        &edit(&strict, &pa, set(MapTier::Opus, Some("x-a1")))
    ));
}

/// §2.4: the first schema 2 store is never written without the
/// capabilities check; schema 2 → 2 and 2 → 1 need none.
#[test]
fn first_schema2_commit_needs_the_capabilities_check() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let config = env.config();
    let profile = store.active.claude.clone().unwrap();
    let next = edit(&store, &profile, set(MapTier::Opus, Some("glm-5")));
    assert!(tx::is_schema_upgrade(Some(&store), &next));
    assert!(tx::is_schema_upgrade(None, &next));
    let before = fs::read(&env.paths.store).unwrap();
    let error = tx::commit(
        &env.paths,
        Some((&store, &digest)),
        &config,
        Op::Switch,
        next.clone(),
        SettingsStep::None,
        FloorRead::Repair,
        tx::Upgrade::Refuse,
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("schema 2"), "{error:#}");
    assert_eq!(fs::read(&env.paths.store).unwrap(), before);
    assert!(!env.journal_exists());
    let outcome = tx::commit(
        &env.paths,
        Some((&store, &digest)),
        &config,
        Op::Switch,
        next,
        SettingsStep::None,
        FloorRead::Repair,
        tx::Upgrade::Checked,
    )
    .unwrap();
    // A pure mapping change: config.json untouched, journal gone.
    assert!(env.config() == config);
    // Even when config.json disagrees with the store (reported elsewhere),
    // a mapping edit never rewrites it.
    let (two, digest) = env.loaded();
    let mut odd = config.clone();
    odd.providers.claude.as_mut().unwrap().api_key = "sk-test-other".into();
    env.write_config(&odd);
    let config_bytes = fs::read(&env.paths.config).unwrap();
    tx::commit_mapping(
        &env.paths,
        (&two, &digest),
        edit(&two, &profile, set(MapTier::Sonnet, Some("glm-5-air"))),
        env.listen(),
        tx::Upgrade::Refuse,
        FloorRead::Repair,
    )
    .unwrap();
    assert_eq!(fs::read(&env.paths.config).unwrap(), config_bytes);
    env.write_config(&config);
    let (two, digest) = env.loaded();
    assert_eq!((two.schema, two.revision), (2, outcome.revision + 1));
    let more = edit(&two, &profile, set(MapTier::Haiku, Some("glm-4.5-air")));
    assert!(!tx::is_schema_upgrade(Some(&two), &more));
    let back = edit(
        &two,
        &profile,
        ProfileEditInput {
            reset: true,
            ..ProfileEditInput::default()
        },
    );
    assert!(!tx::is_schema_upgrade(Some(&two), &back));
    tx::commit(
        &env.paths,
        Some((&two, &digest)),
        &config,
        Op::Switch,
        back,
        SettingsStep::None,
        FloorRead::Repair,
        tx::Upgrade::Refuse,
    )
    .unwrap();
    assert_eq!(env.loaded().0.schema, 1);
}

/// §2.2: a valid schema 1 file with other whitespace and key order, and a
/// receipt naming exactly its bytes: read as the floor (no "restored"),
/// never rewritten by reading; the next commit writes the usual bytes with
/// the next revision.
#[test]
fn schema1_whitespace_and_key_order_matches_the_floor() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let canonical = fs::read(&env.paths.store).unwrap();
    let value: Value = serde_json::from_slice(&canonical).unwrap();
    // serde_json's map sorts keys; compact output: other order, no spaces.
    let variant = serde_json::to_vec(&value).unwrap();
    assert_ne!(variant, canonical);
    private_file::write(&env.paths.store, &variant).unwrap();
    let (read, digest) = env.loaded();
    assert_eq!(digest, sha256_hex(&variant));
    let floor = Trusted::of(&read, &digest);
    assert_eq!(
        check_floor(&read, &digest, Some(&floor), None),
        FloorCheck::Accept
    );
    // The proxy applies it and records exactly these bytes as the floor.
    let runtime = runtime(&env);
    runtime.poll_once();
    assert_eq!(receipt(&env).trusted.unwrap(), floor);
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert_eq!(prepared.restored, None);
    assert_eq!(
        fs::read(&env.paths.store).unwrap(),
        variant,
        "never rewritten"
    );
    let _ = store;
    let outcome = commit_next(&env, read.clone());
    assert_eq!(outcome.revision, read.revision + 1);
    let (after, _) = env.loaded();
    assert_eq!(
        fs::read(&env.paths.store).unwrap(),
        after.to_bytes().unwrap()
    );
}

/// A mapping commit (`switch`, no config or settings step) that stops
/// after `step`.
fn crashed_edit(env: &Env, next: Store, step: Step) -> String {
    let (store, digest) = env.loaded();
    crash_after(Some(step));
    let result = commit(
        &env.paths,
        Some((&store, &digest)),
        Op::Switch,
        next,
        None,
        SettingsStep::None,
        env.listen(),
    );
    crash_after(None);
    assert!(result.is_err(), "{step:?}");
    assert!(env.journal_exists());
    digest
}

/// §2.5: the three crash points of a schema 2 commit, each recovered by
/// this version: journal only (nothing changed), store written (finished),
/// store written with config.json still old (`profile use` on a schema 2
/// store: config.json is finished).
#[test]
fn schema2_crash_points_recover() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    let profile = store.active.claude.clone().unwrap();
    let mapped = edit(&store, &profile, set(MapTier::Opus, Some("glm-5")));
    // 1: only the journal (the first schema 2 store).
    let before = fs::read(&env.paths.store).unwrap();
    crashed_edit(&env, mapped.clone(), Step::Journal);
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert!(
        prepared
            .notices
            .iter()
            .any(|n| n.contains("nothing changed")),
        "{:?}",
        prepared.notices
    );
    assert_eq!(fs::read(&env.paths.store).unwrap(), before);
    assert!(!env.journal_exists());
    assert_eq!(env.loaded().1, digest);
    // 2: the store was written.
    crashed_edit(&env, mapped, Step::Store);
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert!(
        prepared
            .notices
            .iter()
            .any(|n| n.starts_with("finished interrupted switch")),
        "{:?}",
        prepared.notices
    );
    let (two, _) = env.loaded();
    assert_eq!(two.schema, 2);
    assert_eq!(
        two.active_profile().unwrap().tiers.opus,
        Some(tier(&two.providers[0].id, Some("glm-5")))
    );
    assert!(!env.journal_exists());
    // 3: `profile use` on the schema 2 store, interrupted after the store
    // was written and before config.json.
    let (digest_before, config_before, target) = crashed_switch(&env, Step::Store);
    assert_eq!(env.config_digest(), config_before);
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert!(
        prepared
            .notices
            .iter()
            .any(|n| n.starts_with("finished interrupted switch")),
        "{:?}",
        prepared.notices
    );
    assert!(env.config() == target);
    let (three, digest) = env.loaded();
    assert_ne!(digest, digest_before);
    assert_eq!(three.schema, 2, "the mapping of the other profile stays");
    assert_eq!(three.active_provider().unwrap().name, "B");
}

/// §2.6 with schema 2 stores: the floor sequence is unchanged (no schema
/// in the floor): a lower revision, the same revision with other bytes
/// (whitespace only), another id unless adopted from exactly the floor;
/// an adoption not yet confirmed survives a profile edit and a reset.
#[test]
fn schema2_floor_sequence() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let profile = store.active.claude.clone().unwrap();
    commit_next(
        &env,
        edit(&store, &profile, set(MapTier::Opus, Some("glm-5"))),
    );
    let (two, digest) = env.loaded();
    let floor = Trusted::of(&two, &digest);
    assert_eq!(
        check_floor(&two, &digest, Some(&floor), None),
        FloorCheck::Accept
    );
    let mut older = two.clone();
    older.revision -= 1;
    assert_eq!(
        check_floor(&older, "x", Some(&floor), None),
        FloorCheck::Restored("revision_regressed")
    );
    let bytes = fs::read(&env.paths.store).unwrap();
    let mut spaced = bytes.clone();
    spaced.push(b'\n');
    assert_eq!(
        check_floor(&two, &sha256_hex(&spaced), Some(&floor), None),
        FloorCheck::Restored("digest_conflict")
    );
    let mut foreign = two.clone();
    foreign.store_id = Uuid::new_v4().to_string();
    assert_eq!(
        check_floor(&foreign, "f", Some(&floor), None),
        FloorCheck::Restored("store_replaced")
    );
    foreign.adopted_from = Some(floor.adopted_from());
    assert_eq!(
        check_floor(&foreign, "f", Some(&floor), None),
        FloorCheck::Accept
    );
    // An adoption the floor does not confirm yet (no receipt here) is kept
    // through an edit and a reset.
    let mut adopted = two.clone();
    adopted.adopted_from = Some(AdoptedFrom {
        store_id: Uuid::new_v4().to_string(),
        revision: 7,
        digest: "d".repeat(64),
    });
    private_file::write(&env.paths.store, &adopted.to_bytes().unwrap()).unwrap();
    let (adopted, _) = env.loaded();
    commit_next(
        &env,
        edit(&adopted, &profile, set(MapTier::Haiku, Some("glm-4.5-air"))),
    );
    let (after_edit, _) = env.loaded();
    assert_eq!(after_edit.adopted_from, adopted.adopted_from);
    commit_next(
        &env,
        edit(
            &after_edit,
            &profile,
            ProfileEditInput {
                reset: true,
                ..ProfileEditInput::default()
            },
        ),
    );
    let (after_reset, _) = env.loaded();
    assert_eq!(after_reset.schema, 1);
    assert_eq!(after_reset.adopted_from, adopted.adopted_from);
}

/// The running proxy applies a schema 2 store (the poller), and refuses
/// none of it; the receipt stays schema 1.
#[test]
fn the_poller_applies_a_schema2_store() {
    let env = Env::new();
    let (store, _) = env.migrated();
    let runtime = runtime(&env);
    runtime.poll_once();
    let profile = store.active.claude.clone().unwrap();
    let outcome = commit_next(
        &env,
        edit(&store, &profile, set(MapTier::Opus, Some("glm-5"))),
    );
    runtime.poll_once();
    let receipt = receipt(&env);
    assert_eq!(receipt.schema, 1);
    assert_eq!(receipt.applied.revision, outcome.revision);
    assert_eq!(
        receipt.applied.store_sha256.as_deref(),
        Some(outcome.digest.as_str())
    );
    assert!(receipt.last_refused.is_none());
    let routes = runtime.snapshot();
    let mapping = routes.mapping.as_ref().unwrap();
    assert_eq!(
        mapping.mapping.opus.as_ref().unwrap().model.as_deref(),
        Some("glm-5")
    );
}

/// Review of 3b-1 (B1): a tier that is refused locally (no model,
/// passthrough off) and starts forwarding is a change of destination, even
/// with the same provider, URL and egress: by `--passthrough on`, or by
/// giving that tier a model (also a family name).
#[test]
fn refused_to_forwarded_needs_the_confirmation() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let pa = store.profiles[0].id.clone();
    let (a, b) = (store.providers[0].id.clone(), store.providers[1].id.clone());
    let strict = mapped(&store, |profile| {
        profile.passthrough = false;
        profile.tiers.opus = Some(tier(&a, Some("glm-5")));
        profile.tiers.haiku = Some(tier(&b, None));
    });
    strict.validate(None).unwrap();
    let on = edit(
        &strict,
        &pa,
        ProfileEditInput {
            passthrough: Some(true),
            ..ProfileEditInput::default()
        },
    );
    assert!(needs_route_confirmation(Some(&strict), &on));
    let family = edit(&strict, &pa, set(MapTier::Haiku, Some("claude-sonnet-5-5")));
    assert!(needs_route_confirmation(Some(&strict), &family));
    // Forwarding → refused is a change too (requests stop going to B).
    assert!(needs_route_confirmation(Some(&on), &strict));
}

/// Review of 3b-1 (S1): enabling another cross-provider profile is always
/// confirmed, even when its destinations equal the current route's.
#[test]
fn another_cross_profile_is_confirmed_even_with_the_same_destinations() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let (pa, pb) = (store.profiles[0].id.clone(), store.profiles[1].id.clone());
    let (a, b) = (store.providers[0].id.clone(), store.providers[1].id.clone());
    // Both profiles send default → A and haiku → B, nothing renamed.
    let mut twins = store.clone();
    for profile in &mut twins.profiles {
        profile.tiers = Tiers::single(&a);
        profile.tiers.haiku = Some(tier(&b, None));
    }
    // (Profile B's one-click source names A's slot no longer: manual.)
    twins.profiles[1].source = Source::manual();
    twins.active.claude = Some(pa.clone());
    let mut other = twins.clone();
    other.active.claude = Some(pb);
    assert_eq!(twins.active_destinations(), other.active_destinations());
    assert!(needs_route_confirmation(Some(&twins), &other));
    // The same profile again with nothing changed: no confirmation.
    assert!(!needs_route_confirmation(Some(&twins), &twins.clone()));
}

/// Review of 3b-1 (N1): a schema 2 tier must name its `model` (a string or
/// `null`); schema 1 keeps reading a default tier without one as before.
#[test]
fn schema2_tiers_name_their_model() {
    let v2 = serde_json::to_value(schema2_store()).unwrap();
    let bytes = |value: &Value| serde_json::to_vec(value).unwrap();
    let mut no_model = v2.clone();
    no_model["profiles"][0]["tiers"]["opus"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    assert!(shape(&classify(&bytes(&no_model), None)));
    let mut default_no_model = v2.clone();
    default_no_model["profiles"][0]["tiers"]["default"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    assert!(shape(&classify(&bytes(&default_no_model), None)));
    let mut explicit_null = v2.clone();
    explicit_null["profiles"][0]["tiers"]["opus"]["model"] = Value::Null;
    assert!(matches!(
        classify(&bytes(&explicit_null), None),
        Loaded::Ok(..)
    ));
    let mut v1 = valid_store_json();
    v1["profiles"][0]["tiers"]["default"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    assert!(matches!(classify(&bytes(&v1), None), Loaded::Ok(..)));
}

/// Confirm round: `/v1/models` goes to the default tier's provider even
/// when that tier forwards nothing; its address is always compared.
#[test]
fn the_models_destination_is_always_compared() {
    let base: Store = serde_json::from_value(valid_store_json()).unwrap();
    let store = with_b(&base, false);
    let b = store.providers[1].id.clone();
    let strict = mapped(&store, |profile| {
        profile.passthrough = false;
        for slot in [
            &mut profile.tiers.opus,
            &mut profile.tiers.sonnet,
            &mut profile.tiers.haiku,
            &mut profile.tiers.fable,
        ] {
            *slot = Some(tier(&b, Some("kimi-x")));
        }
    });
    strict.validate(None).unwrap();
    let mut moved = strict.clone();
    moved.providers[0].base_url = format!("{URL_A}/other");
    assert!(needs_route_confirmation(Some(&strict), &moved));
    let mut egress = strict.clone();
    egress.providers[0].egress = EgressSetting::parse("direct").unwrap();
    assert!(needs_route_confirmation(Some(&strict), &egress));
}

/// A legacy Claude route with user information is not migrated, with the
/// same wording as the proxy start (the URL is never repeated).
#[test]
fn a_route_with_user_information_is_not_migrated() {
    let config = app_config(Some(("https://u:TEST_ONLY_PW@a.example", KEY_A)), None);
    let (store, warning) = migrated_store(&process_store(), &config);
    assert!(store.is_none());
    let warning = warning.unwrap();
    assert!(warning.contains(&userinfo_message("Claude")), "{warning}");
    assert!(warning.contains("the claude route"), "{warning}");
    assert!(!warning.contains("TEST_ONLY_PW"), "{warning}");
    assert!(!warning.contains("a.example"), "{warning}");
}

/// A rotation's store commit as `rotate-secret` makes it (the floor
/// adoption set by the command); its settings write is separate.
fn rotate_store(env: &Env, store: &Store, digest: &str) -> (Store, String) {
    let mut next = store.clone();
    next.local_secret = Some(new_local_secret());
    next.adopted_from = read_floor(&env.paths)
        .map(|floor| floor.adopted_from())
        .or_else(|| store.adopted_from.clone());
    commit(
        &env.paths,
        Some((store, digest)),
        Op::RotateSecret,
        next,
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    env.loaded()
}

/// The whole rotation: store commit, then the settings write.
fn rotate(env: &Env, store: &Store, digest: &str) -> (Store, String, Rotation) {
    let (rotated, rotated_digest) = rotate_store(env, store, digest);
    let rotation = complete_rotation(&process_store(), &rotated, &env.config()).unwrap();
    (rotated, rotated_digest, rotation)
}

/// A migrated store, settings holding its secret, and a floor naming it
/// (a proxy confirmed it).
fn confirmed(env: &Env) -> (Store, String) {
    let (store, digest) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    write_floor(env, Trusted::of(&store, &digest));
    (store, digest)
}

fn secret_of(store: &Store) -> String {
    store.local_secret.as_ref().unwrap().expose().to_string()
}

/// `rotate-secret`: only that operation may replace the local secret of a
/// trusted store, as a store write with no settings step and no journal
/// left behind; it records `rotated_from`, which ordinary commits keep and
/// an adoption drops. A rotation stopped after its store commit is pending
/// (derived from store and settings) until its settings write, which
/// rewrites only the token and is idempotent.
#[test]
fn a_rotation_is_a_store_commit_then_a_settings_write() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let old = secret_of(&store);
    let settings_before: Value =
        serde_json::from_slice(&fs::read(env.settings_path()).unwrap()).unwrap();
    let mut changed = store.clone();
    changed.local_secret = Some(new_local_secret());
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::Switch,
            changed,
            None,
            SettingsStep::None,
            env.listen(),
        )
        .err()
        .is_some_and(|error| error
            .to_string()
            .contains("refusing to change the local secret"))
    );
    // Stopped after the store commit (a crash before the settings write).
    let (rotated, rotated_digest) = rotate_store(&env, &store, &digest);
    assert!(!env.journal_exists());
    assert_eq!(rotated.rotated_from, Some(sha256_hex(old.as_bytes())));
    assert_eq!(env.settings_token(), old);
    assert!(rotation_pending(&process_store(), &rotated));
    assert_eq!(restored_kind(&env.paths, &rotated, &rotated_digest), None);
    let new = secret_of(&rotated);
    assert_eq!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Done
    );
    assert!(!rotation_pending(&process_store(), &rotated));
    let mut expected = settings_before;
    expected["env"]["CLAUDE_CODE_OAUTH_TOKEN"] = Value::String(new.clone());
    let settings_after: Value =
        serde_json::from_slice(&fs::read(env.settings_path()).unwrap()).unwrap();
    assert_eq!(settings_after, expected);
    assert_eq!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Done
    );
    // An ordinary commit keeps the marker; an adoption drops it.
    commit(
        &env.paths,
        Some((&rotated, &rotated_digest)),
        Op::Switch,
        rotated.clone(),
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    let (latest, latest_digest) = env.loaded();
    assert_eq!(latest.rotated_from, rotated.rotated_from);
    let mut adopted = latest.clone();
    adopted.local_secret = Some(new_local_secret());
    commit(
        &env.paths,
        Some((&latest, &latest_digest)),
        Op::Adopt,
        adopted,
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    assert_eq!(env.loaded().0.rotated_from, None);
}

/// Without a floor, a rotation stopped before its settings write looks
/// like a replaced store (the store's own `rotated_from` is never trust
/// evidence); writers refuse it and nothing rewrites the settings.
#[test]
fn a_pending_rotation_without_a_floor_looks_replaced() {
    let env = Env::new();
    let (store, digest) = env.migrated();
    env.write_settings(&secret_of(&store));
    let (rotated, rotated_digest) = rotate_store(&env, &store, &digest);
    let settings = fs::read(env.settings_path()).unwrap();
    assert_eq!(
        restored_kind(&env.paths, &rotated, &rotated_digest),
        Some("store_replaced")
    );
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert_eq!(prepared.restored, Some("store_replaced"));
    assert_eq!(fs::read(env.settings_path()).unwrap(), settings);
}

/// Confirm round 2 (3): a rotation interrupted after its store write, with
/// the commit journal still on disk, is recovered first; the pending
/// rotation is then visible and finished.
#[test]
fn a_rotation_interrupted_with_its_commit_journal_is_pending_after_recovery() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let mut next = store.clone();
    next.local_secret = Some(new_local_secret());
    next.adopted_from = read_floor(&env.paths).map(|floor| floor.adopted_from());
    crash_after(Some(Step::Store));
    assert!(
        commit(
            &env.paths,
            Some((&store, &digest)),
            Op::RotateSecret,
            next,
            None,
            SettingsStep::None,
            env.listen(),
        )
        .is_err()
    );
    crash_after(None);
    assert!(env.journal_exists());
    let prepared = prepare(&env.paths, Preparer::Writer).unwrap();
    assert_eq!(prepared.restored, None);
    assert!(!env.journal_exists());
    let (rotated, _) = env.loaded();
    assert!(rotation_pending(&process_store(), &rotated));
    assert_eq!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Done
    );
    assert_eq!(env.settings_token(), secret_of(&rotated));
}

/// Confirm round 2 (1): the settings write runs the full ownership and
/// route guards: settings that now name another API origin, another proxy
/// or a bypass are never written, on the first write or a re-run.
#[test]
fn a_rotation_never_writes_settings_that_point_elsewhere() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let old = secret_of(&store);
    let (rotated, _) = rotate_store(&env, &store, &digest);
    for (key, value) in [
        ("ANTHROPIC_BASE_URL", "https://elsewhere.example"),
        ("https_proxy", "http://127.0.0.1:4000"),
        ("no_proxy", "api.anthropic.com"),
    ] {
        let mut settings = serde_json::json!({"env": {
            "CLAUDE_CODE_OAUTH_TOKEN": old,
            "https_proxy": format!("http://{LISTEN}"),
            "NODE_EXTRA_CA_CERTS": "/ca/test-ca.crt",
        }});
        settings["env"][key] = Value::String(value.to_string());
        fs::write(env.settings_path(), serde_json::to_vec(&settings).unwrap()).unwrap();
        let before = fs::read(env.settings_path()).unwrap();
        assert!(
            matches!(
                complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
                Rotation::NotDone(_)
            ),
            "{key}"
        );
        assert_eq!(fs::read(env.settings_path()).unwrap(), before, "{key}");
    }
}

/// Review B1: an old store restored while the receipt and the settings are
/// newer (a later rotation) is refused by the ordinary checks; nothing
/// rewrites the settings (no journal exists to replay).
#[test]
fn a_restored_rotated_store_never_rewrites_newer_settings() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let (first, first_digest) = rotate_store(&env, &store, &digest);
    let old_store = fs::read(&env.paths.store).unwrap();
    assert_eq!(
        complete_rotation(&process_store(), &first, &env.config()).unwrap(),
        Rotation::Done
    );
    write_floor(&env, Trusted::of(&first, &first_digest));
    let (second, second_digest, done) = rotate(&env, &first, &first_digest);
    assert_eq!(done, Rotation::Done);
    write_floor(&env, Trusted::of(&second, &second_digest));
    let settings = fs::read(env.settings_path()).unwrap();
    private_file::write(&env.paths.store, &old_store).unwrap();
    let (restored, _) = env.loaded();
    assert!(!rotation_pending(&process_store(), &restored));
    for preparer in [Preparer::Writer, Preparer::Init, Preparer::Proxy] {
        let prepared = prepare(&env.paths, preparer).unwrap();
        assert_eq!(prepared.restored, Some("revision_regressed"));
        assert_eq!(fs::read(env.settings_path()).unwrap(), settings);
    }
    assert_eq!(complete_rotation(&process_store(), &restored, &env.config()).unwrap(), Rotation::NotDone(
        "the Claude Code settings no longer hold the replaced secret (something else changed them)".to_string()
    ));
    assert_eq!(fs::read(env.settings_path()).unwrap(), settings);
}

/// Review B2: the settings write never replaces another token of the same
/// prefix (it is not pending then either).
#[test]
fn a_rotation_never_overwrites_another_token_of_the_same_prefix() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let (rotated, _) = rotate_store(&env, &store, &digest);
    env.write_settings(new_local_secret().expose());
    let before = fs::read(env.settings_path()).unwrap();
    assert!(!rotation_pending(&process_store(), &rotated));
    assert!(matches!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::NotDone(reason) if reason.contains("no longer hold the replaced secret")
    ));
    assert_eq!(fs::read(env.settings_path()).unwrap(), before);
}

/// An unreadable settings file is unknown (never "not written"); a crash
/// right after the settings write leaves settings the next run finds done.
#[test]
fn a_pending_rotation_converges_after_unknown_and_crash() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let old = secret_of(&store);
    let (rotated, _) = rotate_store(&env, &store, &digest);
    fs::write(env.settings_path(), b"{not json").unwrap();
    assert!(matches!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Unknown(reason) if reason.contains("cannot be read")
    ));
    env.write_settings(&old);
    assert!(rotation_pending(&process_store(), &rotated));
    crash_after(Some(Step::SettingsFile));
    assert!(complete_rotation(&process_store(), &rotated, &env.config()).is_err());
    crash_after(None);
    assert_eq!(env.settings_token(), secret_of(&rotated));
    assert!(!rotation_pending(&process_store(), &rotated));
    assert_eq!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Done
    );
}

/// `init` repairs a pending rotation with its ordinary settings write (the
/// store's current secret).
#[test]
fn init_settings_finish_a_pending_rotation() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let (rotated, _) = rotate_store(&env, &store, &digest);
    assert!(rotation_pending(&process_store(), &rotated));
    write_init_settings(&process_store(), &rotated, &env.config()).unwrap();
    assert_eq!(env.settings_token(), secret_of(&rotated));
    assert!(!rotation_pending(&process_store(), &rotated));
}

/// A rotation with a recorded floor (the proxy confirmed the old secret)
/// is trusted through `adopted_from` until the floor names the new secret:
/// ordinary commits continue meanwhile and drop it once confirmed.
#[test]
fn a_rotated_secret_is_trusted_from_the_floor_until_confirmed() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    let floor = Trusted::of(&store, &digest);
    let (rotated, rotated_digest, done) = rotate(&env, &store, &digest);
    assert_eq!(done, Rotation::Done);
    assert_eq!(env.settings_token(), secret_of(&rotated));
    assert_eq!(rotated.adopted_from, Some(floor.adopted_from()));
    assert_eq!(restored_kind(&env.paths, &rotated, &rotated_digest), None);
    commit(
        &env.paths,
        Some((&rotated, &rotated_digest)),
        Op::Switch,
        rotated.clone(),
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    let (kept, kept_digest) = env.loaded();
    assert_eq!(kept.adopted_from, Some(floor.adopted_from()));
    let mut forged = kept.clone();
    forged.adopted_from = None;
    let forged_bytes = forged.to_bytes().unwrap();
    assert!(
        commit(
            &env.paths,
            Some((&forged, &sha256_hex(&forged_bytes))),
            Op::Switch,
            forged.clone(),
            None,
            SettingsStep::None,
            env.listen(),
        )
        .err()
        .is_some_and(|error| error.to_string().contains("not the trusted one"))
    );
    write_floor(&env, Trusted::of(&kept, &kept_digest));
    commit(
        &env.paths,
        Some((&kept, &kept_digest)),
        Op::Switch,
        kept.clone(),
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    assert_eq!(env.loaded().0.adopted_from, None);
}

/// Rebase on schema 2: a rotation keeps the schema the content needs. A
/// schema 2 store stays schema 2 with every tier and `passthrough`
/// unchanged; a schema 1 store stays schema 1. `rotated_from` is valid in
/// both strict decodes and never forces schema 2.
#[test]
fn a_rotation_keeps_the_schema_and_the_model_mapping() {
    let env = Env::new();
    let (store, digest) = confirmed(&env);
    // Schema 1 in, schema 1 out (with the marker).
    let (v1, v1_digest) = rotate_store(&env, &store, &digest);
    let bytes = fs::read(&env.paths.store).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["schema"], 1);
    assert!(value["rotated_from"].is_string());
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_eq!(
        complete_rotation(&process_store(), &v1, &env.config()).unwrap(),
        Rotation::Done
    );
    // Map Opus (schema 2), then rotate.
    let id = v1.active.claude.clone().unwrap();
    let mapped = edit(&v1, &id, set(MapTier::Opus, Some("glm-5")));
    commit(
        &env.paths,
        Some((&v1, &v1_digest)),
        Op::Switch,
        mapped,
        None,
        SettingsStep::None,
        env.listen(),
    )
    .unwrap();
    let (v2, v2_digest) = env.loaded();
    let before: Value = serde_json::from_slice(&fs::read(&env.paths.store).unwrap()).unwrap();
    assert_eq!(before["schema"], 2);
    let (rotated, _) = rotate_store(&env, &v2, &v2_digest);
    let after: Value = serde_json::from_slice(&fs::read(&env.paths.store).unwrap()).unwrap();
    assert_eq!(after["schema"], 2);
    assert_eq!(after["profiles"], before["profiles"]);
    assert_eq!(after["providers"], before["providers"]);
    assert_eq!(after["active"], before["active"]);
    assert_eq!(
        after["rotated_from"].as_str(),
        Some(sha256_hex(secret_of(&v2).as_bytes()).as_str())
    );
    assert!(matches!(
        load(&env.paths.store, env.listen()),
        Loaded::Ok(..)
    ));
    assert_eq!(
        complete_rotation(&process_store(), &rotated, &env.config()).unwrap(),
        Rotation::Done
    );
    assert_eq!(env.settings_token(), secret_of(&rotated));
}

/// Names and bytes of every file in the environment directory.
fn dir_snapshot(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(entry.path()).unwrap_or_default(),
            )
        })
        .collect();
    files.sort();
    files
}

/// What read-only list commands show before a migration: exactly what the
/// next writer (or proxy start) migrates, computed without writing.
#[test]
fn pending_migration_is_what_prepare_migrates() {
    // (setup, expected pending)
    let cases: [(&str, bool); 6] = [
        ("legacy", true),
        ("userinfo", false),
        ("reconcile", false),
        ("local_token", false),
        ("store", false),
        ("no_config", false),
    ];
    for (case, expected) in cases {
        let env = Env::new();
        let url = if case == "userinfo" {
            "https://user:pw@a.example"
        } else {
            URL_A
        };
        let config = app_config(Some((url, KEY_A)), None);
        env.write_settings(KEY_A);
        match case {
            "no_config" => {}
            "store" => {
                env.migrated();
            }
            _ => env.write_config(&config),
        }
        if case == "reconcile" {
            private_file::write(&env.paths.dir.join(RECONCILE_FILE), b"").unwrap();
        }
        if case == "local_token" {
            env.write_settings(&crate::local_secret::issue());
        }
        let current = read_config(&env.paths).unwrap();
        let settings = fs::read(env.settings_path()).unwrap();
        let before = dir_snapshot(&env.paths.dir);
        let loaded = load(&env.paths.store, env.listen());
        let pending = pending_migration(&env.paths, &loaded, current.as_ref());
        assert_eq!(pending.is_some(), expected, "{case}");
        // Nothing written: no store, the same files and settings.
        assert_eq!(dir_snapshot(&env.paths.dir), before, "{case}");
        assert_eq!(fs::read(env.settings_path()).unwrap(), settings, "{case}");
        if case == "store" {
            continue;
        }
        // The writer's preparation agrees: it migrates exactly then, the
        // same provider.
        prepare(&env.paths, Preparer::Writer).unwrap();
        let migrated = match load(&env.paths.store, env.listen()) {
            Loaded::Ok(store, _) => Some(store),
            _ => None,
        };
        assert_eq!(migrated.is_some(), expected, "{case}");
        if let (Some(pending), Some(migrated)) = (pending, migrated) {
            assert_eq!(pending.providers.len(), 1);
            assert_eq!(pending.providers[0].name, migrated.providers[0].name);
            assert_eq!(
                pending.providers[0].base_url,
                migrated.providers[0].base_url
            );
            assert_eq!(pending.profiles[0].name, migrated.profiles[0].name);
        }
    }
}

// ------------------------------------------------------------------ Generation handoff (single service)

/// `runtime` takes the writer lock within 5 s: a lock released by one
/// generation may still be held for a moment by a child process another
/// test is forking (its copy of the descriptor, until its exec closes it).
fn takes_writer_lock(runtime: &ProfileRuntime) -> crate::provider_profiles::Bound {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        runtime.poll_once();
        let bound = runtime.bound_state();
        if bound != crate::provider_profiles::Bound::WriterWait
            || std::time::Instant::now() >= deadline
        {
            return bound;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A retired runtime (an old generation) never takes the writer lock again,
/// applies or writes a receipt, even from a poller tick submitted before
/// the retirement and run after it; the next generation takes the lock at
/// once and reports `Active`.
#[test]
fn a_retired_runtime_hands_the_writer_lock_to_the_next_generation() {
    use crate::provider_profiles::Bound;
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let old = runtime(&env);
    assert_eq!(old.bound_state(), Bound::Active);
    let old_run = receipt(&env).run_id;
    // The next generation waits while the old one holds the lock.
    let new = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Unknown),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    assert_eq!(new.bound(LISTEN), Bound::WriterWait);
    old.retire();
    // A late tick of the old generation: nothing taken, nothing written.
    old.poll_once();
    assert_eq!(old.bound_state(), Bound::Refused("retired".to_string()));
    assert_eq!(takes_writer_lock(&new), Bound::Active);
    let taken = receipt(&env);
    assert_ne!(taken.run_id, old_run);
    // A newer store: only the new generation applies and records it.
    let mut next = store.clone();
    next.revision += 1;
    commit_next(&env, next);
    old.poll_once();
    assert_ne!(receipt(&env).run_id, old_run);
    new.poll_once();
    let after = receipt(&env);
    assert_eq!(after.run_id, taken.run_id);
    assert_eq!(after.applied.revision, env.loaded().0.revision);
}

/// The old generation's poller ticks keep running on another thread while
/// it is retired: whatever the interleaving, once `retire` returns no tick
/// of it holds or takes the lock (the next generation gets it) and none
/// writes the receipt.
#[test]
fn retirement_is_a_barrier_for_ticks_under_way() {
    use crate::provider_profiles::Bound;
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let claude = env.claude.clone();
    for _ in 0..20 {
        let old = std::sync::Arc::new(runtime(&env));
        let old_run = receipt(&env).run_id;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ticking = {
            let old = std::sync::Arc::clone(&old);
            let stop = std::sync::Arc::clone(&stop);
            let claude = claude.clone();
            std::thread::spawn(move || {
                TEST_CLAUDE_DIR.with(|cell| *cell.borrow_mut() = Some(claude));
                // Each tick republishes a receipt that names another run.
                while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                    old.poll_once();
                }
            })
        };
        std::thread::sleep(std::time::Duration::from_millis(5));
        old.retire();
        let new = ProfileRuntime::started(
            StartupState {
                routes: ActiveRoutes::with_status(StoreStatus::Unknown),
                trusted: None,
                last_refused: None,
                pending_journal: false,
            },
            None,
            Some(StoreSource {
                paths: StoreCtx::for_dir(&env.paths.dir),
                listen: env.listen(),
                settings_path: Some(env.settings_path()),
            }),
        );
        new.bound(LISTEN);
        assert_eq!(takes_writer_lock(&new), Bound::Active);
        let new_run = receipt(&env).run_id;
        assert_ne!(new_run, old_run);
        std::thread::sleep(std::time::Duration::from_millis(5));
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        ticking.join().unwrap();
        assert_eq!(receipt(&env).run_id, new_run);
        drop(new);
    }
}

/// Profiles lawfully not enabled here (no store, no local secret in the
/// settings): bound but `Inactive`, and no receipt is written for it.
#[test]
fn a_never_enabled_environment_is_bound_inactive_without_a_receipt() {
    use crate::provider_profiles::Bound;
    let env = Env::new();
    let runtime = ProfileRuntime::started(
        StartupState {
            routes: ActiveRoutes::with_status(StoreStatus::Inactive),
            trusted: None,
            last_refused: None,
            pending_journal: false,
        },
        None,
        Some(StoreSource {
            paths: StoreCtx::for_dir(&env.paths.dir),
            listen: env.listen(),
            settings_path: Some(env.settings_path()),
        }),
    );
    assert_eq!(runtime.bound(LISTEN), Bound::Inactive);
    runtime.poll_once();
    assert_eq!(runtime.bound_state(), Bound::Inactive);
    assert!(!env.paths.dir.join(APPLIED_FILE).exists());
}

/// Two registered environments (the single service's contexts) driven on
/// one thread, interleaved: store creation, recovery and the startup
/// settings migration of each touch only its own program and product
/// directories. The process's Claude directory holds the same migratable
/// grant; the last step shows it is rewritten as soon as anything falls
/// back to the process's Claude paths, so a fallback fails this test.
#[test]
fn registered_environments_touch_only_their_own_directories() {
    use crate::env_identity::{EnvId, EnvIdentity, Verified};
    // The process's (test) Claude directory, with a grant of the provider.
    let sentinel_env = Env::new();
    sentinel_env.write_settings(KEY_A);
    let sentinel = fs::read(sentinel_env.settings_path()).unwrap();
    let temporary = tempfile::tempdir().unwrap();
    let base = environment_scope::normalize(temporary.path()).unwrap();
    let private_dir = |path: &Path| {
        fs::create_dir_all(path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    };
    let (root, home) = (base.join("root"), base.join("home"));
    private_dir(&root);
    private_dir(&home);
    private_dir(&root.join("environments"));
    let settings = |product: &Path, token: &str| {
        fs::write(
            product.join("settings.json"),
            serde_json::to_vec_pretty(&serde_json::json!({"env": {
                "CLAUDE_CODE_OAUTH_TOKEN": token,
                "https_proxy": format!("http://{LISTEN}"),
                "NODE_EXTRA_CA_CERTS": "/ca/test-ca.crt",
            }}))
            .unwrap(),
        )
        .unwrap();
    };
    let token = |product: &Path| -> String {
        let value: Value =
            serde_json::from_slice(&fs::read(product.join("settings.json")).unwrap()).unwrap();
        value["env"]["CLAUDE_CODE_OAUTH_TOKEN"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let config = app_config(Some((URL_A, KEY_A)), None);
    let environment = |name: &str| -> (StoreCtx, PathBuf) {
        let product = base.join(name);
        private_dir(&product);
        let id = EnvId::parse(&environment_scope::environment_name("claude", &product)).unwrap();
        let dir = id.dir(&root);
        private_dir(&dir);
        private_file::write(
            &dir.join(environment_scope::PRODUCT_DIR_FILENAME),
            product.to_str().unwrap().as_bytes(),
        )
        .unwrap();
        let identity = EnvIdentity::verify(&root, &home, id);
        assert_eq!(identity.verified, Verified::Confirmed);
        let paths = StoreCtx::new(EnvContext::registered(root.clone(), identity)).unwrap();
        private_file::write(&paths.config, &config_bytes(&config).unwrap()).unwrap();
        settings(&product, KEY_A);
        (paths, product)
    };
    let (a, product_a) = environment("project-a");
    let (b, product_b) = environment("project-b");
    let listen = LISTEN.parse().ok();
    let create = |paths: &StoreCtx| {
        let (store, warning) = migrated_store(paths, &config);
        assert!(warning.is_none());
        let store = store.unwrap();
        let mut target = config.clone();
        target.providers.claude = store.projection();
        commit(
            paths,
            None,
            Op::Create,
            store,
            Some(&target),
            SettingsStep::None,
            listen,
        )
        .unwrap();
    };
    let loaded = |paths: &StoreCtx| match load(&paths.store, listen) {
        Loaded::Ok(store, _) => *store,
        other => panic!("{}", other.describe()),
    };
    // Interleaved, one thread.
    create(&a);
    create(&b);
    recover(&b, Caller::Proxy, listen).unwrap();
    recover(&a, Caller::Proxy, listen).unwrap();
    let (store_a, store_b) = (loaded(&a), loaded(&b));
    assert_ne!(store_a.store_id, store_b.store_id);
    assert!(migrate_settings_token(&b, &store_b, &config).unwrap());
    assert!(migrate_settings_token(&a, &store_a, &config).unwrap());
    recover(&a, Caller::Proxy, listen).unwrap();
    // Each environment's own files, and nothing else.
    assert_eq!(
        token(&product_a),
        store_a.local_secret.as_ref().unwrap().expose()
    );
    assert_eq!(
        token(&product_b),
        store_b.local_secret.as_ref().unwrap().expose()
    );
    assert_eq!(fs::read(sentinel_env.settings_path()).unwrap(), sentinel);
    assert!(!root.join(STORE_FILE).exists());
    assert!(!sentinel_env.paths.dir.join(STORE_FILE).exists());
    assert!(a.dir.join(STORE_FILE).is_file() && b.dir.join(STORE_FILE).is_file());
    // Control: the same step through the process's own context (its global
    // Claude paths) reaches the sentinel.
    let process = StoreCtx::for_dir(&a.dir);
    assert!(migrate_settings_token(&process, &store_a, &config).unwrap());
    assert_ne!(fs::read(sentinel_env.settings_path()).unwrap(), sentinel);
}

/// `Active` only once the store is applied and its receipt published:
/// evidence of profiles without a store (Unknown), a store that cannot be
/// applied (Broken) and a receipt that cannot be written are refused.
#[test]
fn only_a_published_apply_is_bound_active() {
    use crate::provider_profiles::Bound;
    let unknown = || StartupState {
        routes: ActiveRoutes::with_status(StoreStatus::Unknown),
        trusted: None,
        last_refused: None,
        pending_journal: false,
    };
    let source = |env: &Env| StoreSource {
        paths: StoreCtx::for_dir(&env.paths.dir),
        listen: env.listen(),
        settings_path: Some(env.settings_path()),
    };
    // Evidence (a local secret in the settings), no store.
    let env = Env::new();
    env.write_settings(new_local_secret().expose());
    let runtime = ProfileRuntime::started(unknown(), None, Some(source(&env)));
    assert!(matches!(runtime.bound(LISTEN), Bound::Refused(_)));
    // A corrupt store.
    fs::write(&env.paths.store, b"{not json").unwrap();
    runtime.poll_once();
    assert!(matches!(runtime.bound_state(), Bound::Refused(_)));
    drop(runtime);
    // A good store whose receipt cannot be written.
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    fs::create_dir_all(env.paths.dir.join(APPLIED_FILE)).unwrap();
    let runtime = ProfileRuntime::started(unknown(), None, Some(source(&env)));
    assert!(matches!(runtime.bound(LISTEN), Bound::Refused(_)));
    // Writable again: the next tick applies, publishes, and is Active.
    fs::remove_dir_all(env.paths.dir.join(APPLIED_FILE)).unwrap();
    assert_eq!(takes_writer_lock(&runtime), Bound::Active);
}

/// A first apply that queued for the environment's blocking limit and was
/// retired meanwhile takes no lock and writes no receipt; a runtime tied to
/// a retirement that has happened refuses the same way.
#[test]
fn a_retired_first_apply_takes_no_lock_and_writes_no_receipt() {
    use crate::local_proxy::generation::{Retire, first_apply};
    use crate::provider_profiles::Bound;
    let env = Env::new();
    let (store, _) = env.migrated();
    env.write_settings(store.local_secret.as_ref().unwrap().expose());
    let runtime = || {
        std::sync::Arc::new(ProfileRuntime::started(
            StartupState {
                routes: ActiveRoutes::with_status(StoreStatus::Unknown),
                trusted: None,
                last_refused: None,
                pending_journal: false,
            },
            None,
            Some(StoreSource {
                paths: StoreCtx::for_dir(&env.paths.dir),
                listen: env.listen(),
                settings_path: Some(env.settings_path()),
            }),
        ))
    };
    let lock_is_free = || {
        private_file::open_lock(&env.paths.dir.join(APPLIED_LOCK_FILE))
            .unwrap()
            .try_lock()
            .is_ok()
    };
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    // Queued behind the limit, retired while queued.
    let profiles = runtime();
    let blocking = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
    let held = tokio
        .block_on(std::sync::Arc::clone(&blocking).acquire_owned())
        .unwrap();
    let retire = Retire::new();
    let queued = {
        let (profiles, blocking, retire) = (
            std::sync::Arc::clone(&profiles),
            std::sync::Arc::clone(&blocking),
            std::sync::Arc::clone(&retire),
        );
        tokio.spawn(
            async move { first_apply(&profiles, &blocking, &retire, LISTEN.to_string()).await },
        )
    };
    std::thread::sleep(std::time::Duration::from_millis(100));
    retire.retire();
    drop(held);
    assert_eq!(tokio.block_on(queued).unwrap().unwrap(), None);
    assert!(lock_is_free());
    assert!(!env.paths.dir.join(APPLIED_FILE).exists());
    // A runtime watching a retirement that already happened.
    let profiles = runtime();
    let gone = Retire::new();
    gone.retire();
    {
        let gone = std::sync::Arc::clone(&gone);
        profiles.watch_retirement(move || gone.is_retired());
    }
    assert!(matches!(profiles.bound(LISTEN), Bound::Refused(_)));
    assert!(lock_is_free());
    assert!(!env.paths.dir.join(APPLIED_FILE).exists());
    // Not retired: it applies and publishes.
    let profiles = runtime();
    let live = Retire::new();
    let applied = tokio
        .block_on(first_apply(&profiles, &blocking, &live, LISTEN.to_string()))
        .unwrap();
    assert_eq!(applied, Some(Bound::Active));
    assert!(env.paths.dir.join(APPLIED_FILE).exists());
}
