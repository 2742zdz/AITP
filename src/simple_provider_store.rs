//! Reusable lightweight multi-provider store (`schema_version: 1`) shared by
//! Codex (`codex-providers.json`) and Antigravity (`agy-providers.json`).
//!
//! Responsibilities:
//! - Strict JSON schema (`deny_unknown_fields`), private-file persistence
//!   (`0600` on Unix / current-user ACL on Windows), and lock serialization.
//! - Multi-account support: multiple providers may share the same `base_url`
//!   as long as their names are distinct (case-insensitively).
//! - Safety invariants: refuses empty/invalid names, invalid URLs or URLs with
//!   userinfo/query/fragment, any `local_secret::issuer(...)` as an upstream
//!   `api_key`, egress pointing at the local proxy, oversized serialized stores,
//!   and removing the currently active provider.
//! - Zero plaintext secret leakage in `Debug`, logs, or error messages.

use crate::brand::BRAND;
use crate::private_file::{self, PrivateRead, Repair};
use crate::provider_profiles::MAX_CREDENTIAL_BYTES;
use crate::provider_store::{
    EgressSetting, Secret, host_name, narrow_own_directories, sha256_hex, valid_name,
};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Current schema version of a lightweight multi-provider store.
pub(crate) const SCHEMA_V1: u64 = 1;
/// Size cap when reading or writing a store file.
pub(crate) const MAX_STORE_BYTES: usize = 1024 * 1024;
/// Size cap when reading an applied receipt file.
pub(crate) const MAX_RECEIPT_BYTES: usize = 64 * 1024;

/// Static coordinates and display labels for one product's simple store.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SimpleProviderStoreSpec {
    pub(crate) store_file: &'static str,
    pub(crate) lock_file: &'static str,
    pub(crate) applied_file: &'static str,
    pub(crate) applied_lock_file: &'static str,
    pub(crate) id_prefix: &'static str,
    pub(crate) product_name: &'static str,
    pub(crate) init_command: &'static str,
    pub(crate) cli_command: &'static str,
}

impl SimpleProviderStoreSpec {
    pub(crate) fn store_path(&self, dir: &Path) -> PathBuf {
        dir.join(self.store_file)
    }

    pub(crate) fn lock_path(&self, dir: &Path) -> PathBuf {
        dir.join(self.lock_file)
    }

    pub(crate) fn applied_path(&self, dir: &Path) -> PathBuf {
        dir.join(self.applied_file)
    }

    pub(crate) fn applied_lock_path(&self, dir: &Path) -> PathBuf {
        dir.join(self.applied_lock_file)
    }

    /// Whether `name` is a file owned by this store in an environment
    /// directory (store, lock, receipt, receipt lock, backups, quarantine
    /// copies, or atomic write temporaries).
    pub(crate) fn is_store_file(&self, name: &str) -> bool {
        let infix = BRAND.config.temp_file_infix;
        [
            self.store_file,
            self.lock_file,
            self.applied_file,
            self.applied_lock_file,
        ]
        .iter()
        .any(|file| {
            name == *file
                || name.starts_with(&format!("{file}.bak-"))
                || name.starts_with(&format!("{file}.corrupt-"))
                || name.starts_with(&format!(".{file}.{infix}-"))
        })
    }
}

/// One saved provider entry.
///
/// `Debug` is safe: `api_key` and `egress.url` are wrapped in [`Secret`],
/// which prints `[redacted]`, and `base_url` is validated to carry no userinfo.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SimpleProvider {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) base_url: String,
    pub(crate) api_key: Secret,
    pub(crate) egress: EgressSetting,
    pub(crate) source: String,
    pub(crate) created_at: String,
    pub(crate) updated_at: String,
}

/// On-disk multi-provider store (`schema_version: 1`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SimpleProviderStore {
    pub(crate) schema_version: u64,
    pub(crate) revision: u64,
    pub(crate) active_id: String,
    pub(crate) providers: Vec<SimpleProvider>,
}

/// Applied receipt written by the running proxy after activating or attempting
/// a store revision.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SimpleAppliedReceipt {
    pub(crate) schema_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) run_id: Option<String>,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) store_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) attempted_revision: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) attempted_digest: Option<String>,
    pub(crate) pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) listen: Option<String>,
    pub(crate) status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) error: Option<String>,
    pub(crate) updated_at: String,
}

/// Classification of a store file on disk.
#[derive(Debug)]
pub(crate) enum SimpleLoadResult {
    Missing,
    Ok(SimpleProviderStore, String),
    FutureSchema(u64),
    Oversized,
    Corrupt(String),
    Unreadable(String),
}

/// Raw load outcome that also preserves the file's SHA-256 and optional
/// revision when the bytes could be read, so reload failures can populate
/// `attempted_revision` / `attempted_digest` in receipts.
#[derive(Debug)]
pub(crate) struct DetailedLoad {
    pub(crate) result: SimpleLoadResult,
    pub(crate) attempted_digest: Option<String>,
    pub(crate) attempted_revision: Option<u64>,
}

/// Input for adding a new provider.
#[derive(Clone, Debug)]
pub(crate) struct SimpleProviderInput {
    pub(crate) name: Option<String>,
    pub(crate) base_url: String,
    pub(crate) api_key: Secret,
    pub(crate) egress: EgressSetting,
    pub(crate) source: String,
}

/// Partial update for editing an existing provider.
#[derive(Clone, Debug, Default)]
pub(crate) struct SimpleProviderPatch {
    pub(crate) name: Option<String>,
    pub(crate) base_url: Option<String>,
    pub(crate) api_key: Option<Secret>,
    pub(crate) egress: Option<EgressSetting>,
}

/// Egress update sent by the WebUI for Codex or Antigravity providers.
#[cfg(feature = "ui")]
pub(crate) enum SimpleEgressEdit {
    Mode(String),
    ProxyKeep,
    ProxyReplace(Secret),
}

/// Computes the 32-char lowercase hex baseline token for a persisted store.
#[cfg(feature = "ui")]
pub(crate) fn baseline_of(revision: u64, digest: &str) -> String {
    let hash = sha256_hex(format!("{revision}\n{digest}").as_bytes());
    hash[..32].to_string()
}

/// Origin `(scheme, lowercase_host, effective_port)` of a URL; `None` if unparseable.
/// Changing scheme (e.g. HTTPS -> HTTP), host, or port changes the origin.
pub(crate) fn url_origin(raw: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    let port = parsed.port_or_known_default()?;
    Some((parsed.scheme().to_string(), host, port))
}

fn now_rfc3339() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn now_rfc3339_millis() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
}

fn quarantine_timestamp() -> String {
    Utc::now().format("%Y%m%d-%H%M%S%.9f").to_string()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_hex_id(prefix: &str) -> String {
    let bytes: [u8; 6] = rand::random();
    format!("{prefix}{}", hex(&bytes))
}

fn is_hex_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn valid_source(source: &str) -> bool {
    matches!(source, "init" | "manual" | "migration")
}

/// Validates a provider API key for persistence (never echoes the value).
pub(crate) fn validate_provider_api_key(api_key: &str) -> Result<()> {
    crate::validate_api_key(api_key)?;
    if api_key.trim() != api_key {
        bail!("The API key must not have leading or trailing whitespace");
    }
    if api_key.len() > MAX_CREDENTIAL_BYTES {
        bail!("The API key is longer than {MAX_CREDENTIAL_BYTES} bytes");
    }
    if let Some(message) = crate::local_secret_key_refusal(api_key) {
        bail!("{message}");
    }
    Ok(())
}

impl SimpleProviderStore {
    /// Empty in-memory store before its first commit (`revision: 0`).
    pub(crate) fn new_empty() -> Self {
        Self {
            schema_version: SCHEMA_V1,
            revision: 0,
            active_id: String::new(),
            providers: Vec::new(),
        }
    }

    pub(crate) fn find_by_id(&self, id: &str) -> Option<&SimpleProvider> {
        self.providers.iter().find(|provider| provider.id == id)
    }

    pub(crate) fn active_provider(&self) -> Option<&SimpleProvider> {
        if self.active_id.is_empty() {
            return None;
        }
        self.find_by_id(&self.active_id)
    }

    /// Looks up a provider by exact ID first, then by case-insensitive name.
    /// Returns matching IDs (empty if none, >1 if ambiguous) on error.
    pub(crate) fn find(&self, reference: &str) -> Result<&SimpleProvider, Vec<String>> {
        if let Some(provider) = self.find_by_id(reference) {
            return Ok(provider);
        }
        let matching: Vec<&SimpleProvider> = self
            .providers
            .iter()
            .filter(|provider| provider.name.eq_ignore_ascii_case(reference))
            .collect();
        match matching.as_slice() {
            [provider] => Ok(*provider),
            many => Err(many.iter().map(|provider| provider.id.clone()).collect()),
        }
    }

    /// Generates a unique case-insensitive name based on `wanted`.
    pub(crate) fn unique_name(&self, wanted: &str, except_id: Option<&str>) -> String {
        let taken = |candidate: &str| {
            self.providers.iter().any(|provider| {
                Some(provider.id.as_str()) != except_id
                    && provider.name.eq_ignore_ascii_case(candidate)
            })
        };
        let cleaned: String = wanted
            .trim()
            .chars()
            .filter(|ch| !ch.is_control())
            .take(56)
            .collect();
        let base = if cleaned.is_empty() {
            "provider".to_string()
        } else {
            cleaned
        };
        if !taken(&base) {
            return base;
        }
        (2..)
            .map(|index| format!("{base} ({index})"))
            .find(|candidate| !taken(candidate))
            .expect("an unused provider name")
    }

    fn next_id(&self, spec: &SimpleProviderStoreSpec) -> String {
        loop {
            let candidate = random_hex_id(spec.id_prefix);
            if self.find_by_id(&candidate).is_none() {
                return candidate;
            }
        }
    }

    fn name_taken(&self, name: &str, except_id: Option<&str>) -> bool {
        self.providers.iter().any(|provider| {
            Some(provider.id.as_str()) != except_id && provider.name.eq_ignore_ascii_case(name)
        })
    }

    /// Validates store structure and invariants. When `reject_local_secret` is
    /// true (all write paths), any `local_secret::issuer(...)` API key is
    /// rejected; read paths may pass `false` so a hand-edited local secret can
    /// be refused at request time without breaking unrelated records.
    pub(crate) fn validate(
        &self,
        spec: &SimpleProviderStoreSpec,
        listen: Option<SocketAddr>,
        reject_local_secret: bool,
    ) -> Result<()> {
        if self.schema_version != SCHEMA_V1 {
            bail!("unsupported schema_version");
        }
        if self.revision < 1 {
            bail!("revision must be at least 1");
        }
        let mut ids = HashSet::new();
        let mut names = HashSet::new();
        for (index, provider) in self.providers.iter().enumerate() {
            let label = format!("providers[{index}]");
            if !is_hex_id(&provider.id, spec.id_prefix) || !ids.insert(provider.id.clone()) {
                bail!("{label}: id is invalid or duplicated");
            }
            if !valid_name(&provider.name) || !names.insert(provider.name.to_lowercase()) {
                bail!("{label}: invalid or duplicated name");
            }
            if crate::normalize_base_url(&provider.base_url)
                .ok()
                .as_deref()
                != Some(provider.base_url.as_str())
            {
                bail!("{label}: base_url is not normalized");
            }
            let key = provider.api_key.expose();
            if crate::validate_api_key(key).is_err()
                || key.trim() != key
                || key.len() > MAX_CREDENTIAL_BYTES
            {
                bail!("{label}: invalid api_key");
            }
            if reject_local_secret && crate::local_secret::issuer(key).is_some() {
                bail!("{label}: api_key must not be a local proxy secret");
            }
            provider
                .egress
                .validate(listen)
                .with_context(|| label.clone())?;
            if !valid_source(&provider.source) {
                bail!("{label}: invalid source");
            }
            if provider.created_at.trim().is_empty() || provider.updated_at.trim().is_empty() {
                bail!("{label}: timestamps must not be empty");
            }
        }
        if self.providers.is_empty() {
            if !self.active_id.is_empty() {
                bail!("active_id must be empty when providers is empty");
            }
        } else if self.find_by_id(&self.active_id).is_none() {
            bail!("active_id does not name an existing provider");
        }
        Ok(())
    }

    /// Adds a provider. Multiple providers may share the same `base_url`.
    /// Returns the newly assigned provider ID.
    pub(crate) fn add(
        &mut self,
        spec: &SimpleProviderStoreSpec,
        input: SimpleProviderInput,
        activate: bool,
        listen: Option<SocketAddr>,
    ) -> Result<String> {
        let base_url = crate::normalize_base_url(&input.base_url)?;
        validate_provider_api_key(input.api_key.expose())?;
        input.egress.validate(listen)?;
        if !valid_source(&input.source) {
            bail!("invalid provider source");
        }
        let name = match input.name {
            Some(explicit) => {
                if !valid_name(&explicit) {
                    bail!(
                        "provider name must be 1..=64 characters with no leading/trailing whitespace or control characters"
                    );
                }
                if self.name_taken(&explicit, None) {
                    bail!(
                        "a {} provider named \"{explicit}\" already exists",
                        spec.product_name.trim()
                    );
                }
                explicit
            }
            None => self.unique_name(&host_name(&base_url), None),
        };
        let next_revision = self
            .revision
            .checked_add(1)
            .context("provider store revision overflow")?;
        let id = self.next_id(spec);
        let at = now_rfc3339();
        let make_active = activate || self.providers.is_empty() || self.active_id.is_empty();
        self.providers.push(SimpleProvider {
            id: id.clone(),
            name,
            base_url,
            api_key: input.api_key,
            egress: input.egress,
            source: input.source,
            created_at: at.clone(),
            updated_at: at,
        });
        if make_active {
            self.active_id = id.clone();
        }
        self.revision = next_revision;
        self.validate(spec, listen, true)?;
        Ok(id)
    }

    /// Edits an existing provider by ID. Returns `true` if the edited provider
    /// is currently active.
    pub(crate) fn edit(
        &mut self,
        spec: &SimpleProviderStoreSpec,
        id: &str,
        patch: SimpleProviderPatch,
        listen: Option<SocketAddr>,
    ) -> Result<bool> {
        if patch.name.is_none()
            && patch.base_url.is_none()
            && patch.api_key.is_none()
            && patch.egress.is_none()
        {
            bail!("nothing to update");
        }
        if self.find_by_id(id).is_none() {
            bail!("no {} provider with id {id}", spec.product_name.trim());
        }
        if let Some(name) = &patch.name {
            if !valid_name(name) {
                bail!(
                    "provider name must be 1..=64 characters with no leading/trailing whitespace or control characters"
                );
            }
            if self.name_taken(name, Some(id)) {
                bail!(
                    "a {} provider named \"{name}\" already exists",
                    spec.product_name.trim()
                );
            }
        }
        let normalized_url = patch
            .base_url
            .as_deref()
            .map(crate::normalize_base_url)
            .transpose()?;
        if let Some(key) = &patch.api_key {
            validate_provider_api_key(key.expose())?;
        }
        if let Some(egress) = &patch.egress {
            egress.validate(listen)?;
        }
        let next_revision = self
            .revision
            .checked_add(1)
            .context("provider store revision overflow")?;
        let provider = self
            .providers
            .iter_mut()
            .find(|provider| provider.id == id)
            .expect("provider existence checked above");
        if let Some(name) = patch.name {
            provider.name = name;
        }
        if let Some(base_url) = normalized_url {
            provider.base_url = base_url;
        }
        if let Some(api_key) = patch.api_key {
            provider.api_key = api_key;
        }
        if let Some(egress) = patch.egress {
            provider.egress = egress;
        }
        provider.updated_at = now_rfc3339();
        self.revision = next_revision;
        self.validate(spec, listen, true)?;
        Ok(self.active_id == id)
    }

    /// Switches `active_id` to `id`.
    pub(crate) fn use_provider(
        &mut self,
        spec: &SimpleProviderStoreSpec,
        id: &str,
        listen: Option<SocketAddr>,
    ) -> Result<()> {
        if self.find_by_id(id).is_none() {
            bail!("no {} provider with id {id}", spec.product_name.trim());
        }
        let next_revision = self
            .revision
            .checked_add(1)
            .context("provider store revision overflow")?;
        self.active_id = id.to_string();
        self.revision = next_revision;
        self.validate(spec, listen, true)
    }

    /// Removes a non-active provider by ID. Refuses removing `active_id`.
    pub(crate) fn remove(
        &mut self,
        spec: &SimpleProviderStoreSpec,
        id: &str,
        listen: Option<SocketAddr>,
    ) -> Result<SimpleProvider> {
        let Some(index) = self.providers.iter().position(|provider| provider.id == id) else {
            bail!("no {} provider with id {id}", spec.product_name.trim());
        };
        if self.active_id == id {
            bail!(
                "cannot remove the active {} provider; switch to another provider with `{} {} use <id|name>` first",
                spec.product_name.trim(),
                BRAND.binary_name,
                spec.cli_command
            );
        }
        let next_revision = self
            .revision
            .checked_add(1)
            .context("provider store revision overflow")?;
        let removed = self.providers.remove(index);
        self.revision = next_revision;
        self.validate(spec, listen, true)?;
        Ok(removed)
    }

    /// Upsert behavior for `init-*` commands:
    /// 1. Exact `(normalized base_url, api_key)` match: activate that account
    ///    without overwriting any other saved account.
    /// 2. No exact key match, and exactly one provider has `base_url`: treat
    ///    as unambiguous key rotation — update its `api_key` and activate it.
    /// 3. Zero matches OR multiple providers share `base_url` with no exact key
    ///    match: add a new provider (deduplicated name, `source = "init"`) and
    ///    activate it without overwriting any existing account.
    ///
    /// Returns `(provider_id, created)`.
    pub(crate) fn upsert_for_init(
        &mut self,
        spec: &SimpleProviderStoreSpec,
        base_url: &str,
        api_key: &str,
        listen: Option<SocketAddr>,
    ) -> Result<(String, bool)> {
        let base_url = crate::normalize_base_url(base_url)?;
        validate_provider_api_key(api_key)?;

        // (1) Exact (base_url, api_key) match first: never overwrite another account.
        if let Some(exact) = self
            .providers
            .iter()
            .find(|provider| provider.base_url == base_url && provider.api_key.expose() == api_key)
        {
            let id = exact.id.clone();
            let next_revision = self
                .revision
                .checked_add(1)
                .context("provider store revision overflow")?;
            self.active_id = id.clone();
            self.revision = next_revision;
            self.validate(spec, listen, true)?;
            return Ok((id, false));
        }

        // (2) Unambiguous single entry for `base_url`: key rotation.
        let matching_indices: Vec<usize> = self
            .providers
            .iter()
            .enumerate()
            .filter(|(_, provider)| provider.base_url == base_url)
            .map(|(index, _)| index)
            .collect();
        if let [only] = matching_indices.as_slice() {
            let next_revision = self
                .revision
                .checked_add(1)
                .context("provider store revision overflow")?;
            let provider = &mut self.providers[*only];
            provider.api_key = Secret::new(api_key);
            provider.updated_at = now_rfc3339();
            let id = provider.id.clone();
            self.active_id = id.clone();
            self.revision = next_revision;
            self.validate(spec, listen, true)?;
            return Ok((id, false));
        }

        // (3) Zero matches or multiple accounts on the same base_url with a new key:
        // create a new account without overwriting any existing entry.
        let id = self.add(
            spec,
            SimpleProviderInput {
                name: None,
                base_url,
                api_key: Secret::new(api_key),
                egress: EgressSetting::inherit(),
                source: "init".to_string(),
            },
            true,
            listen,
        )?;
        Ok((id, true))
    }

    /// Serializes `self` and checks the `MAX_STORE_BYTES` cap before any write.
    pub(crate) fn to_checked_bytes(&self, spec: &SimpleProviderStoreSpec) -> Result<Vec<u8>> {
        let bytes = self.to_bytes()?;
        if bytes.len() > MAX_STORE_BYTES {
            bail!(
                "{} exceeds maximum size of {} bytes",
                spec.store_file,
                MAX_STORE_BYTES
            );
        }
        Ok(bytes)
    }

    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

impl SimpleAppliedReceipt {
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut bytes = serde_json::to_vec_pretty(self)?;
        bytes.push(b'\n');
        Ok(bytes)
    }
}

// ------------------------------------------------------------------ Locking & I/O

/// Acquires an exclusive lock on `<dir>/<spec.lock_file>`.
pub(crate) fn lock(spec: &SimpleProviderStoreSpec, dir: &Path) -> Result<fs::File> {
    private_file::check_directory(dir)?;
    private_file::create_dir_all(dir)?;
    private_file::check_directory(dir)?;
    narrow_own_directories(dir);
    let file = private_file::open_lock(&spec.lock_path(dir))?;
    file.lock()
        .with_context(|| format!("failed to lock {}", spec.lock_file))?;
    Ok(file)
}

/// Non-blocking exclusive lock on `<dir>/<spec.applied_lock_file>`.
/// Returns `Ok(None)` when another process already holds it.
pub(crate) fn try_lock_applied(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
) -> Result<Option<fs::File>> {
    private_file::check_directory(dir)?;
    private_file::create_dir_all(dir)?;
    let file = private_file::open_lock(&spec.applied_lock_path(dir))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(error)) => Err(error.into()),
    }
}

/// Validates (including `MAX_STORE_BYTES`) and atomically writes `store` with
/// private permissions (`0600` / current-user ACL). Returns the lowercase hex
/// SHA-256 of the written bytes.
pub(crate) fn save(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
    store: &SimpleProviderStore,
    listen: Option<SocketAddr>,
) -> Result<String> {
    store.validate(spec, listen, true)?;
    let bytes = store.to_checked_bytes(spec)?;
    private_file::write(&spec.store_path(dir), &bytes)?;
    Ok(sha256_hex(&bytes))
}

/// Reads, decodes, and validates `<dir>/<spec.store_file>`.
pub(crate) fn load(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
    listen: Option<SocketAddr>,
    repair: Repair,
) -> SimpleLoadResult {
    load_detailed(spec, dir, listen, repair).result
}

/// Like [`load`], also returning `attempted_digest` and `attempted_revision`
/// when bytes were read so reload failures can be matched precisely by callers.
pub(crate) fn load_detailed(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
    listen: Option<SocketAddr>,
    repair: Repair,
) -> DetailedLoad {
    let path = spec.store_path(dir);
    let bytes = match private_file::read_with(&path, MAX_STORE_BYTES, repair) {
        PrivateRead::Missing => {
            return DetailedLoad {
                result: SimpleLoadResult::Missing,
                attempted_digest: None,
                attempted_revision: None,
            };
        }
        PrivateRead::Unreadable(reason) => {
            return DetailedLoad {
                result: SimpleLoadResult::Unreadable(reason),
                attempted_digest: None,
                attempted_revision: None,
            };
        }
        PrivateRead::Bytes { bytes, .. } => bytes,
    };
    if bytes.len() > MAX_STORE_BYTES {
        return DetailedLoad {
            result: SimpleLoadResult::Oversized,
            attempted_digest: None,
            attempted_revision: None,
        };
    }
    let digest = sha256_hex(&bytes);
    let attempted_revision = serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value.get("revision").and_then(Value::as_u64));
    let result = classify_bytes(spec, &bytes, listen);
    DetailedLoad {
        result,
        attempted_digest: Some(digest),
        attempted_revision,
    }
}

/// Decodes raw store bytes without repeating any secret values in errors.
pub(crate) fn classify_bytes(
    spec: &SimpleProviderStoreSpec,
    bytes: &[u8],
    listen: Option<SocketAddr>,
) -> SimpleLoadResult {
    if bytes.len() > MAX_STORE_BYTES {
        return SimpleLoadResult::Oversized;
    }
    let value: Value = match serde_json::from_slice(bytes) {
        Ok(value) => value,
        Err(error) => {
            return SimpleLoadResult::Corrupt(format!(
                "json {:?} error at line {} column {}",
                error.classify(),
                error.line(),
                error.column()
            ));
        }
    };
    let Some(schema_version) = value.get("schema_version").and_then(Value::as_u64) else {
        return SimpleLoadResult::Corrupt("missing or invalid schema_version".to_string());
    };
    if schema_version > SCHEMA_V1 {
        return SimpleLoadResult::FutureSchema(schema_version);
    }
    if schema_version != SCHEMA_V1 {
        return SimpleLoadResult::Corrupt(format!("unsupported schema_version {schema_version}"));
    }
    let store: SimpleProviderStore = match serde_json::from_slice(bytes) {
        Ok(store) => store,
        Err(error) => {
            return SimpleLoadResult::Corrupt(format!(
                "shape {:?} error at line {} column {}",
                error.classify(),
                error.line(),
                error.column()
            ));
        }
    };
    if let Err(error) = store.validate(spec, listen, false) {
        return SimpleLoadResult::Corrupt(format!("invalid: {error:#}"));
    }
    SimpleLoadResult::Ok(store, sha256_hex(bytes))
}

/// Moves a corrupt store file aside to `<store_file>.corrupt-<timestamp>`.
pub(crate) fn quarantine(spec: &SimpleProviderStoreSpec, dir: &Path) -> Result<PathBuf> {
    let source = spec.store_path(dir);
    let destination = dir.join(format!(
        "{}.corrupt-{}",
        spec.store_file,
        quarantine_timestamp()
    ));
    fs::rename(&source, &destination).with_context(|| {
        format!(
            "failed to move corrupt {} aside to {}",
            source.display(),
            destination.display()
        )
    })?;
    Ok(destination)
}

/// Reads `<dir>/<spec.applied_file>` if present and valid.
pub(crate) fn read_receipt(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
) -> Result<Option<SimpleAppliedReceipt>> {
    let path = spec.applied_path(dir);
    let bytes = match private_file::read_with(&path, MAX_RECEIPT_BYTES, Repair::Inspect) {
        PrivateRead::Missing => return Ok(None),
        PrivateRead::Unreadable(reason) => {
            bail!("{} is unreadable ({reason})", spec.applied_file)
        }
        PrivateRead::Bytes { bytes, .. } => bytes,
    };
    if bytes.len() > MAX_RECEIPT_BYTES {
        bail!("{} exceeds maximum size", spec.applied_file);
    }
    let receipt: SimpleAppliedReceipt = serde_json::from_slice(&bytes)
        .with_context(|| format!("failed to parse {}", spec.applied_file))?;
    Ok(Some(receipt))
}

/// Atomically writes `<dir>/<spec.applied_file>` with a fresh `updated_at`.
pub(crate) fn write_receipt(
    spec: &SimpleProviderStoreSpec,
    dir: &Path,
    mut receipt: SimpleAppliedReceipt,
) -> Result<()> {
    receipt.updated_at = now_rfc3339_millis();
    let bytes = receipt.to_bytes()?;
    private_file::write(&spec.applied_path(dir), &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    const TEST_SPEC: SimpleProviderStoreSpec = SimpleProviderStoreSpec {
        store_file: "test-providers.json",
        lock_file: "test-providers.lock",
        applied_file: "test-providers.applied.json",
        applied_lock_file: "test-providers.applied.lock",
        id_prefix: "cx_",
        product_name: "Codex",
        init_command: "init-codex",
        cli_command: "codex-provider",
    };

    fn add_input(name: Option<&str>, url: &str, key: &str, egress: &str) -> SimpleProviderInput {
        SimpleProviderInput {
            name: name.map(str::to_string),
            base_url: url.to_string(),
            api_key: Secret::new(key),
            egress: EgressSetting::parse(egress).unwrap(),
            source: "manual".to_string(),
        }
    }

    #[test]
    fn crud_and_multi_account_same_base_url() {
        let mut store = SimpleProviderStore::new_empty();
        let id1 = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("Team A"),
                    "https://gw.example.test/",
                    "sk-acct-11112222",
                    "inherit",
                ),
                true,
                None,
            )
            .unwrap();
        assert!(id1.starts_with("cx_"));
        assert_eq!(store.revision, 1);
        assert_eq!(store.active_id, id1);

        // Same base_url with a different name and key is allowed!
        let id2 = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("Team B"),
                    "https://gw.example.test",
                    "sk-acct-33334444",
                    "http://127.0.0.1:7890",
                ),
                false,
                None,
            )
            .unwrap();
        assert_ne!(id1, id2);
        assert_eq!(store.revision, 2);
        assert_eq!(store.active_id, id1);
        assert_eq!(store.providers.len(), 2);
        assert_eq!(store.providers[0].base_url, store.providers[1].base_url);

        // Duplicate name (case-insensitive) is rejected.
        let err = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("team b"),
                    "https://other.example.test",
                    "sk-acct-55556666",
                    "direct",
                ),
                false,
                None,
            )
            .unwrap_err();
        assert!(err.to_string().contains("already exists"), "{err:#}");

        // Omitting name derives unique name from host.
        let id3 = store
            .add(
                &TEST_SPEC,
                add_input(
                    None,
                    "https://gw.example.test",
                    "sk-acct-77778888",
                    "direct",
                ),
                false,
                None,
            )
            .unwrap();
        assert_eq!(store.find_by_id(&id3).unwrap().name, "gw.example.test");
        let id4 = store
            .add(
                &TEST_SPEC,
                add_input(
                    None,
                    "https://gw.example.test",
                    "sk-acct-99990000",
                    "system",
                ),
                false,
                None,
            )
            .unwrap();
        assert_eq!(store.find_by_id(&id4).unwrap().name, "gw.example.test (2)");

        // Edit inactive provider.
        let was_active = store
            .edit(
                &TEST_SPEC,
                &id2,
                SimpleProviderPatch {
                    name: Some("Team B Prime".to_string()),
                    base_url: None,
                    api_key: Some(Secret::new("sk-acct-updated99")),
                    egress: Some(EgressSetting::parse("direct").unwrap()),
                },
                None,
            )
            .unwrap();
        assert!(!was_active);
        assert_eq!(store.find("team b prime").unwrap().id, id2);
        assert_eq!(
            store.find_by_id(&id2).unwrap().api_key.expose(),
            "sk-acct-updated99"
        );

        // Cannot remove active provider.
        let err = store.remove(&TEST_SPEC, &id1, None).unwrap_err();
        assert!(
            err.to_string().contains("cannot remove the active"),
            "{err:#}"
        );

        // Switch active to id2, then remove id1.
        store.use_provider(&TEST_SPEC, &id2, None).unwrap();
        assert_eq!(store.active_id, id2);
        let removed = store.remove(&TEST_SPEC, &id1, None).unwrap();
        assert_eq!(removed.id, id1);
        assert!(store.find_by_id(&id1).is_none());
    }

    #[test]
    fn rejects_invalid_inputs_and_local_secrets() {
        let mut store = SimpleProviderStore::new_empty();
        // Empty name
        assert!(
            store
                .add(
                    &TEST_SPEC,
                    add_input(
                        Some(""),
                        "https://gw.example.test",
                        "sk-valid-123456",
                        "inherit"
                    ),
                    true,
                    None,
                )
                .is_err()
        );
        // Whitespace-padded name
        assert!(
            store
                .add(
                    &TEST_SPEC,
                    add_input(
                        Some(" bad "),
                        "https://gw.example.test",
                        "sk-valid-123456",
                        "inherit",
                    ),
                    true,
                    None,
                )
                .is_err()
        );
        // URL with userinfo
        let err = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("BadUrl"),
                    "https://user:SECRET_PW@gw.example.test",
                    "sk-valid-123456",
                    "inherit",
                ),
                true,
                None,
            )
            .unwrap_err();
        assert!(!err.to_string().contains("SECRET_PW"), "{err:#}");
        // Own local secret
        let own_secret = crate::local_secret::issue();
        let err = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("OwnSecret"),
                    "https://gw.example.test",
                    &own_secret,
                    "inherit",
                ),
                true,
                None,
            )
            .unwrap_err();
        assert!(!err.to_string().contains(&own_secret), "{err:#}");
        assert!(err.to_string().contains("local secret"), "{err:#}");
        // Foreign local secret
        let foreign_secret = format!("other-local-{}", "A".repeat(43));
        let err = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("ForeignSecret"),
                    "https://gw.example.test",
                    &foreign_secret,
                    "inherit",
                ),
                true,
                None,
            )
            .unwrap_err();
        assert!(!err.to_string().contains(&foreign_secret), "{err:#}");
        assert!(err.to_string().contains("local secret"), "{err:#}");
        // Egress pointing at the local proxy listener itself
        let listen: SocketAddr = "127.0.0.1:19908".parse().unwrap();
        assert!(
            store
                .add(
                    &TEST_SPEC,
                    add_input(
                        Some("Loop"),
                        "https://gw.example.test",
                        "sk-valid-123456",
                        "http://127.0.0.1:19908",
                    ),
                    true,
                    Some(listen),
                )
                .is_err()
        );
    }

    #[test]
    fn debug_never_leaks_api_key_or_proxy_password() {
        let mut store = SimpleProviderStore::new_empty();
        store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("SecretTest"),
                    "https://gw.example.test",
                    "sk-SUPER-SECRET-KEY-9999",
                    "http://proxyuser:PROXY_PASS_9999@127.0.0.1:8888",
                ),
                true,
                None,
            )
            .unwrap();
        let debug = format!("{store:?}");
        assert!(!debug.contains("sk-SUPER-SECRET-KEY-9999"), "{debug}");
        assert!(!debug.contains("PROXY_PASS_9999"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
    }

    #[test]
    fn upsert_for_init_covers_all_three_matching_priorities() {
        let mut store = SimpleProviderStore::new_empty();
        // (3) 0 matches -> creates and activates.
        let (id_a, created) = store
            .upsert_for_init(&TEST_SPEC, "https://shared.example.test", "sk-key-A1", None)
            .unwrap();
        assert!(created);
        assert_eq!(store.active_id, id_a);

        // (2) Single entry for base_url with a new key -> unambiguous key rotation.
        let (rotated_id, created) = store
            .upsert_for_init(&TEST_SPEC, "https://shared.example.test", "sk-key-A2", None)
            .unwrap();
        assert!(!created);
        assert_eq!(rotated_id, id_a);
        assert_eq!(
            store.find_by_id(&id_a).unwrap().api_key.expose(),
            "sk-key-A2"
        );

        // Add a second account B on the same URL while keeping A active.
        let id_b = store
            .add(
                &TEST_SPEC,
                add_input(
                    Some("Account B"),
                    "https://shared.example.test",
                    "sk-key-B1",
                    "inherit",
                ),
                false,
                None,
            )
            .unwrap();
        assert_eq!(store.active_id, id_a);

        // (1) Exact (base_url, api_key) match for B while A is active:
        // activates B WITHOUT overwriting A!
        let (matched_b, created) = store
            .upsert_for_init(&TEST_SPEC, "https://shared.example.test", "sk-key-B1", None)
            .unwrap();
        assert!(!created);
        assert_eq!(matched_b, id_b);
        assert_eq!(store.active_id, id_b);
        assert_eq!(
            store.find_by_id(&id_a).unwrap().api_key.expose(),
            "sk-key-A2"
        );
        assert_eq!(
            store.find_by_id(&id_b).unwrap().api_key.expose(),
            "sk-key-B1"
        );

        // (3) Multiple accounts on same URL and a brand-new key C:
        // creates a 3rd account WITHOUT overwriting A or B!
        let (id_c, created) = store
            .upsert_for_init(&TEST_SPEC, "https://shared.example.test", "sk-key-C1", None)
            .unwrap();
        assert!(created);
        assert_ne!(id_c, id_a);
        assert_ne!(id_c, id_b);
        assert_eq!(store.active_id, id_c);
        assert_eq!(store.providers.len(), 3);
        assert_eq!(
            store.find_by_id(&id_a).unwrap().api_key.expose(),
            "sk-key-A2"
        );
        assert_eq!(
            store.find_by_id(&id_b).unwrap().api_key.expose(),
            "sk-key-B1"
        );
        assert_eq!(
            store.find_by_id(&id_c).unwrap().api_key.expose(),
            "sk-key-C1"
        );
    }

    #[test]
    fn rejects_oversized_save_and_classifies_oversized_read_distinct_from_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        // Build a valid store that exceeds MAX_STORE_BYTES when serialized.
        let mut store = SimpleProviderStore::new_empty();
        let big_key = "k".repeat(MAX_CREDENTIAL_BYTES);
        for index in 0..300 {
            store
                .add(
                    &TEST_SPEC,
                    add_input(
                        Some(&format!("Big-{index}")),
                        "https://gw.example.test",
                        &big_key,
                        "inherit",
                    ),
                    index == 0,
                    None,
                )
                .unwrap();
        }
        assert!(store.to_bytes().unwrap().len() > MAX_STORE_BYTES);
        let err = save(&TEST_SPEC, dir.path(), &store, None).unwrap_err();
        assert!(err.to_string().contains("exceeds maximum size"), "{err:#}");
        assert!(!TEST_SPEC.store_path(dir.path()).exists());

        // Write an oversized file directly and verify load classifies it as Oversized, NOT Corrupt.
        let oversized_bytes = vec![b' '; MAX_STORE_BYTES + 16];
        private_file::write(&TEST_SPEC.store_path(dir.path()), &oversized_bytes).unwrap();
        assert!(matches!(
            load(&TEST_SPEC, dir.path(), None, Repair::Inspect),
            SimpleLoadResult::Oversized
        ));
    }

    #[test]
    fn concurrent_lock_serializes_writers_and_preserves_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let threads = 6usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::new();
        for index in 0..threads {
            let dir_path = dir.path().to_path_buf();
            let barrier = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                barrier.wait();
                let _guard = lock(&TEST_SPEC, &dir_path).unwrap();
                let mut store = match load(&TEST_SPEC, &dir_path, None, Repair::Fix) {
                    SimpleLoadResult::Missing => SimpleProviderStore::new_empty(),
                    SimpleLoadResult::Ok(store, _) => store,
                    other => panic!("unexpected load result: {other:?}"),
                };
                store
                    .add(
                        &TEST_SPEC,
                        add_input(
                            Some(&format!("Worker-{index}")),
                            "https://gw.example.test",
                            &format!("sk-worker-key-{index:04}"),
                            "inherit",
                        ),
                        index == 0,
                        None,
                    )
                    .unwrap();
                save(&TEST_SPEC, &dir_path, &store, None).unwrap();
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
        let SimpleLoadResult::Ok(final_store, _) =
            load(&TEST_SPEC, dir.path(), None, Repair::Inspect)
        else {
            panic!("expected valid store after concurrent writes");
        };
        assert_eq!(final_store.providers.len(), threads);
        assert_eq!(final_store.revision, threads as u64);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(TEST_SPEC.store_path(dir.path()))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn is_store_file_recognizes_owned_files_only() {
        let infix = BRAND.config.temp_file_infix;
        assert!(TEST_SPEC.is_store_file("test-providers.json"));
        assert!(TEST_SPEC.is_store_file("test-providers.lock"));
        assert!(TEST_SPEC.is_store_file("test-providers.applied.json"));
        assert!(TEST_SPEC.is_store_file("test-providers.applied.lock"));
        assert!(TEST_SPEC.is_store_file("test-providers.json.bak-20261230"));
        assert!(TEST_SPEC.is_store_file("test-providers.json.corrupt-20261230"));
        assert!(TEST_SPEC.is_store_file(&format!(".test-providers.json.{infix}-123-abc")));
        assert!(!TEST_SPEC.is_store_file("test-providers.json.notes"));
        assert!(!TEST_SPEC.is_store_file("config.json"));
    }
}
