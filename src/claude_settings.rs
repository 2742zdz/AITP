//! The Claude Code settings this program writes: managed environment
//! entries, the local proxy entries, and the settings file locations.

use super::*;

pub(crate) fn apply_common_claude_env(env_obj: &mut Map<String, Value>, api_key: &str) {
    env_obj.retain(|key, _| !is_managed_claude_env(key));
    env_obj.insert(
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(),
        Value::String("1".to_string()),
    );
    env_obj.insert(
        "ENABLE_PROMPT_CACHING_1H".to_string(),
        Value::String("1".to_string()),
    );
    env_obj.insert(
        "ENABLE_TOOL_SEARCH".to_string(),
        Value::String("true".to_string()),
    );
    env_obj.insert(
        "CLAUDE_CODE_OAUTH_TOKEN".to_string(),
        Value::String(api_key.to_string()),
    );
    env_obj.insert(
        "CLAUDE_STREAM_IDLE_TIMEOUT_MS".to_string(),
        Value::String(CLAUDE_STREAM_IDLE_TIMEOUT_MS.to_string()),
    );
}

pub(crate) fn migrate_legacy_claude_no_proxy_for_instance(
    env: &crate::env_context::EnvContext,
    listen: &str,
) -> Result<()> {
    // A running init rewrites the settings itself and may be waiting for
    // this service to start, so never wait for it.
    let Some(_initialization_lock) = env.try_lock_initialization()? else {
        return Ok(());
    };
    // The background service does not inherit CLAUDE_CONFIG_DIR; an isolated
    // environment records its Claude directory instead.
    let settings_path = env.no_proxy_settings_path()?;
    migrate_legacy_claude_no_proxy(&settings_path, listen)
}

/// Older clients sent Claude's updater (downloads.claude.ai) around the
/// local proxy. Drop that bypass from settings this listener manages, so
/// existing installations follow the user's network without re-running init.
pub(crate) fn migrate_legacy_claude_no_proxy(settings_path: &Path, listen: &str) -> Result<()> {
    // With provider profiles the settings may hold the local secret: read
    // only a file this user owns, write it privately.
    let private = crate::policy().private_files == crate::PrivateFiles::Strict;
    let read = |path: &Path| -> Result<Option<Vec<u8>>> {
        if private {
            crate::private_file::read_owned(path)
        } else {
            Ok(fs::read(path).ok())
        }
    };
    let original = read(settings_path)?;
    let mut settings = match (private, &original) {
        (true, Some(raw)) => parse_json_object_bytes(settings_path, raw)?,
        (true, None) => Map::new(),
        (false, _) => load_json_object(settings_path)?,
    };
    // Settings another local proxy program manages are not ours to rewrite.
    if coexistence::claude_settings_evidence(&settings).is_some() {
        return Ok(());
    }
    let Some(env) = settings.get_mut("env").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    let proxy = format!("http://{listen}");
    if env.get("no_proxy").and_then(Value::as_str) != Some(LEGACY_DEFAULT_NO_PROXY)
        || env.get("https_proxy").and_then(Value::as_str) != Some(proxy.as_str())
    {
        return Ok(());
    }
    env.insert(
        "no_proxy".to_string(),
        Value::String(DEFAULT_NO_PROXY.to_string()),
    );
    // Claude may have rewritten the file meanwhile; leave its version.
    if read(settings_path).ok().flatten() != original {
        return Ok(());
    }
    let timestamp = Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string();
    // With provider profiles the settings may hold a key: never a backup
    // more readable than the private file it copies.
    if private {
        crate::private_file::backup(settings_path, &timestamp)?;
        let mut bytes = serde_json::to_vec_pretty(&Value::Object(settings))?;
        bytes.push(b'\n');
        crate::private_file::write(settings_path, &bytes)?;
    } else {
        backup_if_exists(settings_path, &timestamp)?;
        write_json_object(settings_path, Value::Object(settings))?;
    }
    svc_log!(
        "Claude updater downloads now follow the {brand_product} upstream proxy ({} updated)",
        settings_path.display(),
        brand_product = BRAND.product_name
    );
    Ok(())
}

pub(crate) fn clean_claude_settings(settings: &mut Map<String, Value>) {
    settings.remove("oauthAccount");
}

pub(crate) fn clean_claude_state(state: &mut Map<String, Value>) {
    state.remove("oauthAccount");
}

pub(crate) fn apply_claude_local_proxy_env(
    env_obj: &mut Map<String, Value>,
    listen: &str,
    ca_path: &Path,
) {
    let proxy_url = format!("http://{listen}");
    env_obj.remove("ANTHROPIC_BASE_URL");
    env_obj.insert("http_proxy".to_string(), Value::String(proxy_url.clone()));
    env_obj.insert("https_proxy".to_string(), Value::String(proxy_url.clone()));
    env_obj.insert("all_proxy".to_string(), Value::String(proxy_url));
    env_obj.insert(
        "no_proxy".to_string(),
        Value::String(DEFAULT_NO_PROXY.to_string()),
    );
    env_obj.insert(
        "NODE_EXTRA_CA_CERTS".to_string(),
        Value::String(ca_path.display().to_string()),
    );
    // Behind this proxy Claude Code sends plain JSON unless asked; the proxy
    // forwards what it sends (decoding only where it reads the body).
    env_obj.insert(
        CLAUDE_GZIP_REQUEST_BODIES_ENV.to_string(),
        Value::String("1".to_string()),
    );
}

pub(crate) struct ClaudeConfigPaths {
    pub(crate) config_dir: PathBuf,
    pub(crate) settings_path: PathBuf,
    pub(crate) state_path: PathBuf,
    pub(crate) credentials_path: PathBuf,
}

pub(crate) fn resolve_claude_config_paths() -> Result<ClaudeConfigPaths> {
    if let Some(config_dir) = env_dir_override("CLAUDE_CONFIG_DIR") {
        return Ok(ClaudeConfigPaths {
            settings_path: config_dir.join("settings.json"),
            state_path: config_dir.join(".claude.json"),
            credentials_path: config_dir.join(".credentials.json"),
            config_dir,
        });
    }

    let home = home_dir().context("failed to resolve home directory")?;
    let config_dir = home.join(".claude");
    Ok(ClaudeConfigPaths {
        settings_path: config_dir.join("settings.json"),
        state_path: home.join(".claude.json"),
        credentials_path: config_dir.join(".credentials.json"),
        config_dir,
    })
}
