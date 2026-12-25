//! AITP only (`Cli::Multi`): the agy (Antigravity CLI) credential of the
//! default environment, kept in the program's own private file.
//!
//! agy itself only ever holds a placeholder refresh token; the real one is
//! here, and the local proxy's agy entry (`local_proxy_agy.rs`) refreshes on
//! agy's behalf. The file holds:
//!
//! - `active`: the credential agy's placeholder stands for, with `state`
//!   `active` or `reauth_required` (Google refused it);
//! - `pending`: the credential of a login that agy has not finished yet (the
//!   old `active` stays until the login command promotes it);
//! - `pending_login`: the login window. An authorization code is exchanged
//!   only while one is armed and unexpired.
//!
//! `generation` changes on every promotion and logout: a refresh started for
//! an older generation is discarded (never written, never cached).
//!
//! Every read-modify-write holds `agy-credentials.lock` (its own lock: the
//! service writes on the request path and must not wait for an `init` holding
//! the initialization lock). A write whose result is unclear (the rename
//! happened, the directory sync failed) is read back before it is trusted.
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub(crate) const CREDENTIALS_FILE: &str = "agy-credentials.json";
pub(crate) const LOCK_FILE: &str = "agy-credentials.lock";
/// The "agy entry enabled" switch, independent of the credential: written by
/// the login command, read when a proxy generation starts.
pub(crate) const ENABLED_FILE: &str = "agy-listener.json";
/// The agy listener's address, published by the proxy after the bind.
pub(crate) const ENDPOINT_FILE: &str = "agy-endpoint.json";
/// The outcome of the last token request the proxy answered (no secret).
pub(crate) const LAST_REFRESH_FILE: &str = "agy-last-refresh.json";
const VERSION: u64 = 1;
const MAX_FILE_BYTES: usize = 64 * 1024;
/// The longest refresh token accepted from Google (theirs are about 100
/// bytes); with two credentials the file stays far below its size limit.
pub(crate) const MAX_REFRESH_TOKEN_BYTES: usize = 2048;
const MAX_PLACEHOLDER_BYTES: usize = 256;
/// How many retired placeholders are remembered (newest kept).
pub(crate) const MAX_RETIRED: usize = 8;
/// How long an armed login window accepts an authorization code.
pub(crate) const LOGIN_WINDOW: Duration = Duration::from_secs(10 * 60);

/// Files of this feature in the default environment directory (uninstall
/// owns them).
pub(crate) fn is_agy_file(name: &str) -> bool {
    [
        CREDENTIALS_FILE,
        LOCK_FILE,
        ENABLED_FILE,
        ENDPOINT_FILE,
        LAST_REFRESH_FILE,
        crate::agy_gateway::GATEWAY_FILE,
        crate::agy_gateway::GATEWAY_LOCK_FILE,
        crate::agy_gateway::MODE_LOCK_FILE,
        crate::agy_gateway::ENDPOINT_LOCK_FILE,
        crate::agy_cli::SHELL_STATE_FILE,
        crate::agy_cli::VSCODE_STATE_FILE,
        crate::agy_cli::COMMAND_LOCK,
    ]
    .iter()
    .any(|file| {
        name == *file
            || name.starts_with(&format!(
                ".{file}.{}-",
                crate::brand::BRAND.config.temp_file_infix
            ))
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum CredState {
    /// No active credential yet (a first login may be pending).
    Pending,
    Active,
    /// Google refused the active credential (`invalid_grant`).
    ReauthRequired,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential {
    pub(crate) refresh_token: String,
    pub(crate) placeholder: String,
    pub(crate) created_at: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PendingCredential {
    pub(crate) login_id: String,
    pub(crate) refresh_token: String,
    pub(crate) placeholder: String,
    pub(crate) created_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoginWindow {
    pub(crate) login_id: String,
    /// Unix seconds (wall clock: the login command and the service are
    /// different processes).
    pub(crate) expires_at: i64,
}

impl LoginWindow {
    pub(crate) fn is_open(&self, now_unix: i64) -> bool {
        now_unix < self.expires_at
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialFile {
    pub(crate) version: u64,
    pub(crate) generation: u64,
    pub(crate) state: CredState,
    pub(crate) active: Option<Credential>,
    pub(crate) pending: Option<PendingCredential>,
    pub(crate) pending_login: Option<LoginWindow>,
    /// Placeholders of logins that did not finish and of credentials that
    /// were forgotten: agy's file may still hold one, and only this list
    /// proves it is this root's (to replace or remove). Never accepted as
    /// a sign-in; no token is kept with them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) retired: Vec<String>,
}

// Never print a token, a placeholder or a login id.
impl fmt::Debug for Credential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Credential(<redacted>)")
    }
}

impl fmt::Debug for PendingCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PendingCredential(<redacted>)")
    }
}

impl fmt::Debug for CredentialFile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialFile")
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("active", &self.active.is_some())
            .field("pending", &self.pending.is_some())
            .field("pending_login", &self.pending_login.is_some())
            .field("retired", &self.retired.len())
            .finish()
    }
}

impl CredentialFile {
    pub(crate) fn empty() -> Self {
        Self {
            version: VERSION,
            generation: 0,
            state: CredState::Pending,
            active: None,
            pending: None,
            pending_login: None,
            retired: Vec::new(),
        }
    }

    /// Remembers `placeholder` as retired (the oldest go past
    /// [`MAX_RETIRED`]).
    fn retire(&mut self, placeholder: &str) {
        // Only what this program generates is ever matched against agy's
        // file.
        if !is_placeholder_shape(placeholder) {
            return;
        }
        self.retired.retain(|known| known != placeholder);
        self.retired.push(placeholder.to_string());
        let excess = self.retired.len().saturating_sub(MAX_RETIRED);
        self.retired.drain(..excess);
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.version != VERSION {
            return Err("unsupported_version");
        }
        match (self.state, &self.active) {
            (CredState::Pending, None) => {}
            (CredState::Active | CredState::ReauthRequired, Some(active)) => {
                if active.refresh_token.is_empty() || active.placeholder.is_empty() {
                    return Err("empty_field");
                }
                check_lengths(&active.refresh_token, &active.placeholder)?;
            }
            _ => return Err("inconsistent_state"),
        }
        if let Some(pending) = &self.pending {
            if pending.refresh_token.is_empty()
                || pending.placeholder.is_empty()
                || pending.login_id.is_empty()
            {
                return Err("empty_field");
            }
            check_lengths(&pending.refresh_token, &pending.placeholder)?;
            // A pending credential belongs to the login window it was
            // recorded in (arming a window or promoting clears it).
            if self
                .pending_login
                .as_ref()
                .is_none_or(|window| window.login_id != pending.login_id)
            {
                return Err("inconsistent_state");
            }
            if self
                .active
                .as_ref()
                .is_some_and(|active| active.placeholder == pending.placeholder)
            {
                return Err("inconsistent_state");
            }
        }
        if self
            .pending_login
            .as_ref()
            .is_some_and(|window| window.login_id.is_empty())
        {
            return Err("empty_field");
        }
        if self.retired.len() > MAX_RETIRED
            || !self
                .retired
                .iter()
                .all(|placeholder| is_placeholder_shape(placeholder))
        {
            return Err("invalid_retired");
        }
        Ok(())
    }

    /// The pending credential of the open login window, if any.
    pub(crate) fn open_pending(&self, now_unix: i64) -> Option<&PendingCredential> {
        let window = self.pending_login.as_ref()?;
        let pending = self.pending.as_ref()?;
        (window.is_open(now_unix) && window.login_id == pending.login_id).then_some(pending)
    }
}

/// Why the credential file could not be used (no file content in it).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoadError {
    Unreadable,
    TooLarge,
    Corrupt(&'static str),
}

impl fmt::Display for LoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => formatter.write_str("agy credential file is unreadable"),
            Self::TooLarge => formatter.write_str("agy credential file is too large"),
            Self::Corrupt(why) => write!(formatter, "agy credential file is invalid ({why})"),
        }
    }
}

impl std::error::Error for LoadError {}

/// What a write is known to have done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Persist {
    /// The new content is on disk (possibly not yet durable: the write
    /// reported an error after the rename and the read-back matched).
    Written,
    /// The old content is still there.
    NotWritten,
    /// Neither could be confirmed.
    Unknown,
}

/// Tests: a write failure injected before or after the rename.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteFault {
    BeforeRename,
    AfterRename,
}

pub(crate) struct CredentialStore {
    dir: PathBuf,
    #[cfg(test)]
    pub(crate) fault: std::sync::Mutex<Option<WriteFault>>,
}

impl CredentialStore {
    pub(crate) fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            #[cfg(test)]
            fault: std::sync::Mutex::new(None),
        }
    }

    pub(crate) fn dir(&self) -> &Path {
        &self.dir
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.dir.join(CREDENTIALS_FILE)
    }

    /// The file as it is now; `None` when there is none.
    pub(crate) fn load(&self) -> Result<Option<CredentialFile>, LoadError> {
        Ok(self
            .load_bytes_with(crate::private_file::Repair::Fix)?
            .map(|(file, _)| file))
    }

    /// Read-only inspection (never repairs permissions or writes anything;
    /// used by `uninstall --dry-run`).
    pub(crate) fn load_inspect(&self) -> Result<Option<CredentialFile>, LoadError> {
        Ok(self
            .load_bytes_with(crate::private_file::Repair::Inspect)?
            .map(|(file, _)| file))
    }

    fn load_bytes(&self) -> Result<Option<(CredentialFile, Vec<u8>)>, LoadError> {
        self.load_bytes_with(crate::private_file::Repair::Fix)
    }

    fn load_bytes_with(
        &self,
        repair: crate::private_file::Repair,
    ) -> Result<Option<(CredentialFile, Vec<u8>)>, LoadError> {
        let bytes = match crate::private_file::read_with(&self.path(), MAX_FILE_BYTES, repair) {
            crate::private_file::PrivateRead::Missing => return Ok(None),
            crate::private_file::PrivateRead::Unreadable(_) => return Err(LoadError::Unreadable),
            crate::private_file::PrivateRead::Bytes { bytes, .. } => bytes,
        };
        if bytes.len() > MAX_FILE_BYTES {
            return Err(LoadError::TooLarge);
        }
        let file: CredentialFile =
            serde_json::from_slice(&bytes).map_err(|_| LoadError::Corrupt("parse"))?;
        file.validate().map_err(LoadError::Corrupt)?;
        Ok(Some((file, bytes)))
    }

    /// Read-modify-write under the credential lock. `change` sees the
    /// current file (`None`: there is none) and returns the new content
    /// (`None`: leave the file as it is) and a value for the caller.
    pub(crate) fn update<T>(
        &self,
        change: impl FnOnce(Option<&CredentialFile>) -> Result<(Option<CredentialFile>, T)>,
    ) -> Result<(T, Persist)> {
        crate::private_file::create_state_dir(&self.dir)
            .with_context(|| format!("failed to create {}", self.dir.display()))?;
        let lock = crate::private_file::open_lock(&self.dir.join(LOCK_FILE))?;
        lock.lock()
            .context("failed to lock the agy credential file")?;
        let current = self.load_bytes().map_err(anyhow::Error::new)?;
        let (next, value) = change(current.as_ref().map(|(file, _)| file))?;
        let Some(next) = next else {
            return Ok((value, Persist::Written));
        };
        next.validate().map_err(|why| {
            anyhow::anyhow!("refusing to write an invalid agy credential ({why})")
        })?;
        let bytes = serde_json::to_vec_pretty(&next).context("failed to encode agy credential")?;
        // Never written larger than it can be read back.
        if bytes.len() > MAX_FILE_BYTES {
            bail!("refusing to write an agy credential file over its size limit");
        }
        let persisted = self.persist(current.as_ref().map(|(_, bytes)| bytes.as_slice()), &bytes);
        drop(lock);
        Ok((value, persisted))
    }

    /// Writes `new` and reports what is on disk afterwards. An error from
    /// the private write is never taken to mean "nothing changed": the
    /// rename may have happened before the directory sync failed.
    fn persist(&self, old: Option<&[u8]>, new: &[u8]) -> Persist {
        let path = self.path();
        let written = self.write(&path, new);
        if written.is_ok() {
            return Persist::Written;
        }
        match crate::private_file::read(&path, MAX_FILE_BYTES) {
            crate::private_file::PrivateRead::Bytes { bytes, .. } if bytes == new => {
                Persist::Written
            }
            crate::private_file::PrivateRead::Bytes { bytes, .. } if Some(&bytes[..]) == old => {
                Persist::NotWritten
            }
            crate::private_file::PrivateRead::Missing if old.is_none() => Persist::NotWritten,
            _ => Persist::Unknown,
        }
    }

    fn write(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        #[cfg(test)]
        match *self.fault.lock().unwrap() {
            Some(WriteFault::BeforeRename) => bail!("injected write failure"),
            Some(WriteFault::AfterRename) => {
                crate::private_file::write(path, bytes)?;
                bail!("injected directory sync failure");
            }
            None => {}
        }
        crate::private_file::write(path, bytes)
    }
}

fn check_lengths(refresh_token: &str, placeholder: &str) -> Result<(), &'static str> {
    if refresh_token.len() > MAX_REFRESH_TOKEN_BYTES || placeholder.len() > MAX_PLACEHOLDER_BYTES {
        return Err("field_too_long");
    }
    Ok(())
}

/// A new placeholder refresh token (never a real one): the program name and
/// 32 random bytes.
pub(crate) fn new_placeholder() -> String {
    use base64::Engine;
    let bytes: [u8; 32] = rand::random();
    format!(
        "{}-agy-{}",
        crate::brand::BRAND.binary_name,
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// Whether `token` has the shape of [`new_placeholder`] (this program's
/// name, `-agy-`, 43 base64url characters): a real Google refresh token
/// never does.
pub(crate) fn is_placeholder_shape(token: &str) -> bool {
    token
        .strip_prefix(crate::brand::BRAND.binary_name)
        .and_then(|rest| rest.strip_prefix("-agy-"))
        .is_some_and(|random| {
            random.len() == 43
                && random
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
}

pub(crate) fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn require_written(persisted: Persist) -> Result<()> {
    match persisted {
        Persist::Written => Ok(()),
        Persist::NotWritten => bail!("the agy credential file was not written"),
        Persist::Unknown => bail!("the agy credential file could not be verified after writing"),
    }
}

/// Arms a login window (the login command, before it runs `agy login`);
/// returns its id. A pending credential of an earlier window is dropped.
pub(crate) fn arm_login(store: &CredentialStore) -> Result<String> {
    let login_id = uuid::Uuid::new_v4().simple().to_string();
    let (_, persisted) = store.update(|current| {
        let mut next = current.cloned().unwrap_or_else(CredentialFile::empty);
        // agy may hold the dropped one (an earlier login that did not
        // finish).
        if let Some(pending) = next.pending.take() {
            next.retire(&pending.placeholder);
        }
        next.pending_login = Some(LoginWindow {
            login_id: login_id.clone(),
            expires_at: now_unix() + LOGIN_WINDOW.as_secs() as i64,
        });
        Ok((Some(next), ()))
    })?;
    require_written(persisted)?;
    Ok(login_id)
}

/// Records the refresh token of an authorization code exchanged inside the
/// login window `login_id` as pending (the active credential stays); returns
/// the placeholder agy receives. `Ok(None)`: the window is gone or expired.
pub(crate) fn record_pending(
    store: &CredentialStore,
    login_id: &str,
    refresh_token: &str,
) -> Result<(Option<String>, Persist)> {
    let placeholder = new_placeholder();
    store.update(|current| {
        let Some(current) = current else {
            return Ok((None, None));
        };
        let open = current
            .pending_login
            .as_ref()
            .is_some_and(|window| window.login_id == login_id && window.is_open(now_unix()));
        // One authorization code per window: a second one would reuse the
        // first one's login id for another credential.
        if !open
            || current
                .pending
                .as_ref()
                .is_some_and(|pending| pending.login_id == login_id)
        {
            return Ok((None, None));
        }
        let mut next = current.clone();
        next.pending = Some(PendingCredential {
            login_id: login_id.to_string(),
            refresh_token: refresh_token.to_string(),
            placeholder: placeholder.clone(),
            created_at: now_rfc3339(),
        });
        Ok((Some(next), Some(placeholder.clone())))
    })
}

/// Promotes the pending credential of login `login_id` once agy's own token
/// file proves agy took its placeholder: `agy_refresh_token` is the refresh
/// token read from agy's token file, `session_marker` whether agy's
/// `-session` file exists. Bumps the generation. Anything else is a failed
/// login and leaves the active credential as it was.
pub(crate) fn promote(
    store: &CredentialStore,
    login_id: &str,
    agy_refresh_token: &str,
    session_marker: bool,
) -> Result<()> {
    let (promoted, persisted) = store.update(|current| {
        let Some(current) = current else {
            return Ok((None, false));
        };
        let Some(pending) = current
            .pending
            .as_ref()
            .filter(|pending| pending.login_id == login_id)
        else {
            return Ok((None, false));
        };
        if !session_marker || !constant_time_eq(agy_refresh_token, &pending.placeholder) {
            return Ok((None, false));
        }
        let mut next = current.clone();
        next.active = Some(Credential {
            refresh_token: pending.refresh_token.clone(),
            placeholder: pending.placeholder.clone(),
            created_at: pending.created_at.clone(),
        });
        next.state = CredState::Active;
        next.generation = next_generation(current.generation)?;
        next.pending = None;
        next.pending_login = None;
        Ok((Some(next), true))
    })?;
    if !promoted {
        bail!("agy did not finish the login with this program's placeholder");
    }
    require_written(persisted)
}

/// Closes the login window `login_id` and drops its pending credential
/// (a login that did not finish; its placeholder is retired); a newer login
/// is left alone. The active credential is kept.
pub(crate) fn cancel_login(store: &CredentialStore, login_id: &str) -> Result<()> {
    let (_, persisted) = store.update(|current| {
        let Some(current) = current else {
            return Ok((None, ()));
        };
        let window = current
            .pending_login
            .as_ref()
            .is_some_and(|window| window.login_id == login_id);
        let pending = current
            .pending
            .as_ref()
            .is_some_and(|pending| pending.login_id == login_id);
        if !window && !pending {
            return Ok((None, ()));
        }
        let mut next = current.clone();
        if window {
            next.pending_login = None;
        }
        if pending && let Some(dropped) = next.pending.take() {
            // agy may already hold it (it wrote its file, then failed).
            next.retire(&dropped.placeholder);
        }
        Ok((Some(next), ()))
    })?;
    require_written(persisted)
}

/// Forgets every credential and bumps the generation, so a refresh in
/// flight in a running proxy is discarded (`aitp agy logout`). Their
/// placeholders are retired: agy's file is removed afterwards, and a
/// removal that failed can be retried.
pub(crate) fn forget(store: &CredentialStore) -> Result<()> {
    let (_, persisted) = store.update(|current| {
        let mut next = CredentialFile::empty();
        next.generation = next_generation(current.map_or(0, |file| file.generation))?;
        if let Some(current) = current {
            next.retired = current.retired.clone();
            for placeholder in current
                .active
                .iter()
                .map(|active| &active.placeholder)
                .chain(current.pending.iter().map(|pending| &pending.placeholder))
            {
                next.retire(placeholder);
            }
        }
        Ok((Some(next), ()))
    })?;
    require_written(persisted)
}

fn next_generation(generation: u64) -> Result<u64> {
    generation
        .checked_add(1)
        .context("the agy credential generation is exhausted")
}

/// Marks the active credential of `generation` as refused by Google, when
/// it still holds the refresh token `refused` that Google refused;
/// `Ok(false)` when the file moved on meanwhile (nothing written).
pub(crate) fn mark_reauth_required(
    store: &CredentialStore,
    generation: u64,
    placeholder: &str,
    refused: &str,
) -> Result<(bool, Persist)> {
    store.update(|current| {
        let Some(current) = current else {
            return Ok((None, false));
        };
        let same = current.generation == generation
            && current.state == CredState::Active
            && current.active.as_ref().is_some_and(|active| {
                constant_time_eq(&active.placeholder, placeholder)
                    && constant_time_eq(&active.refresh_token, refused)
            });
        if !same {
            return Ok((None, false));
        }
        let mut next = current.clone();
        next.state = CredState::ReauthRequired;
        Ok((Some(next), true))
    })
}

/// Which credential a rotated refresh token replaces.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Slot {
    Active,
    Pending(String),
}

/// Stores a refresh token Google rotated for `slot` of `generation` in place
/// of `replaces` (the one sent to Google); `Ok(false)` when the file moved on
/// meanwhile (another credential, state or token: nothing written).
pub(crate) fn store_rotated(
    store: &CredentialStore,
    generation: u64,
    slot: &Slot,
    placeholder: &str,
    replaces: &str,
    refresh_token: &str,
) -> Result<(bool, Persist)> {
    store.update(|current| {
        let Some(current) = current else {
            return Ok((None, false));
        };
        if current.generation != generation {
            return Ok((None, false));
        }
        let open = current.open_pending(now_unix()).is_some();
        let state = current.state;
        let mut next = current.clone();
        let replaced = match slot {
            Slot::Active => next
                .active
                .as_mut()
                .filter(|active| {
                    state == CredState::Active
                        && constant_time_eq(&active.placeholder, placeholder)
                        && constant_time_eq(&active.refresh_token, replaces)
                })
                .map(|active| active.refresh_token = refresh_token.to_string())
                .is_some(),
            Slot::Pending(login_id) => next
                .pending
                .as_mut()
                .filter(|pending| {
                    open && &pending.login_id == login_id
                        && constant_time_eq(&pending.placeholder, placeholder)
                        && constant_time_eq(&pending.refresh_token, replaces)
                })
                .map(|pending| pending.refresh_token = refresh_token.to_string())
                .is_some(),
        };
        Ok(if replaced {
            (Some(next), true)
        } else {
            (None, false)
        })
    })
}

/// Constant-time string equality (lengths may leak; contents do not).
pub(crate) fn constant_time_eq(left: &str, right: &str) -> bool {
    use subtle::ConstantTimeEq;
    left.len() == right.len() && bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Enabled {
    version: u64,
    enabled: bool,
}

/// Turns the agy Broker entry on for the default environment via a v2
/// transactional Broker commit (`agy_gateway::commit_broker_mode`).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn enable_listener(dir: &Path) -> Result<()> {
    crate::agy_gateway::commit_broker_mode(dir).map(|_| ())
}

/// Tests only: writes a legacy v1 `agy-listener.json` marker directly to
/// exercise v1 -> v2 compatibility and upgrade paths.
#[cfg(test)]
pub(crate) fn enable_listener_v1_for_test(dir: &Path) -> Result<()> {
    let bytes = serde_json::to_vec(&Enabled {
        version: VERSION,
        enabled: true,
    })?;
    crate::private_file::write(&dir.join(ENABLED_FILE), &bytes)
}

/// Whether the agy Broker entry is on (a missing, corrupt, disabled, or
/// Gateway-mode switch: false).
pub(crate) fn listener_enabled(dir: &Path) -> bool {
    match crate::agy_gateway::read_listener_strict(dir) {
        Ok(crate::agy_gateway::ListenerRead::V1Broker { enabled: true }) => true,
        Ok(crate::agy_gateway::ListenerRead::V2(cfg)) => {
            cfg.mode == crate::agy_gateway::AgyMode::Broker
        }
        _ => false,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Endpoint {
    pub(crate) version: u64,
    pub(crate) listen: std::net::SocketAddr,
    pub(crate) main_listen: String,
}

#[allow(dead_code)] // Dedicated v1 endpoint serialization helper kept for compatibility (B6).
pub(crate) fn endpoint_v1_bytes(
    listen: std::net::SocketAddr,
    main_listen: &str,
) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&Endpoint {
        version: VERSION,
        listen,
        main_listen: main_listen.to_string(),
    })?)
}

#[cfg(test)]
pub(crate) fn endpoint_bytes(listen: std::net::SocketAddr, main_listen: &str) -> Result<Vec<u8>> {
    endpoint_v1_bytes(listen, main_listen)
}

/// Removes `path`; a file that is not there is no error.
pub(crate) fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            Err(error).with_context(|| format!("failed to remove {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// The outcome of the last token request the proxy answered: when, which
/// grant (`refresh_token`, `authorization_code`, or `none` for a request
/// that was refused before its grant was known), the status sent to agy and
/// the enumerated reason. `generation`: the credential generation of the
/// request (an outcome of an earlier sign-in is not this one's); `None` for
/// a request refused before the credential was read.
/// Never a token, a scope or a URL.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LastRefresh {
    pub(crate) version: u64,
    pub(crate) at: String,
    pub(crate) grant: String,
    pub(crate) status: u16,
    pub(crate) reason: String,
    pub(crate) generation: Option<u64>,
}

impl LastRefresh {
    pub(crate) fn new(grant: &str, status: u16, reason: &str, generation: Option<u64>) -> Self {
        Self {
            version: VERSION,
            at: now_rfc3339(),
            grant: grant.to_string(),
            status,
            reason: reason.to_string(),
            generation,
        }
    }
}

pub(crate) fn write_last_refresh(dir: &Path, outcome: &LastRefresh) -> Result<()> {
    crate::private_file::write(&dir.join(LAST_REFRESH_FILE), &serde_json::to_vec(outcome)?)
}

pub(crate) fn read_last_refresh(dir: &Path) -> Option<LastRefresh> {
    match crate::private_file::read(&dir.join(LAST_REFRESH_FILE), 4096) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            serde_json::from_slice::<LastRefresh>(&bytes)
                .ok()
                .filter(|outcome| outcome.version == VERSION)
        }
        _ => None,
    }
}

/// The address published by the last bind (reads both v1 and v2 endpoint
/// files; used for preferred port and proxy-env sanitization).
pub(crate) fn read_endpoint(dir: &Path) -> Option<Endpoint> {
    let endpoint = crate::agy_gateway::read_endpoint_v2(dir)?;
    Some(Endpoint {
        version: endpoint.version,
        listen: endpoint.listen,
        main_listen: endpoint.main_listen,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, CredentialStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = CredentialStore::new(dir.path().to_path_buf());
        (dir, store)
    }

    #[test]
    fn login_window_pending_and_promotion_keep_the_old_active_until_proven() {
        let (_dir, store) = store();
        assert!(store.load().unwrap().is_none());
        // No window: an exchanged code is never recorded.
        assert!(record_pending(&store, "x", "RT1").unwrap().0.is_none());
        let login = arm_login(&store).unwrap();
        let (placeholder, persisted) = record_pending(&store, &login, "RT1").unwrap();
        let placeholder = placeholder.unwrap();
        assert_eq!(persisted, Persist::Written);
        let file = store.load().unwrap().unwrap();
        assert_eq!(file.state, CredState::Pending);
        assert_eq!(file.generation, 0);
        assert!(file.open_pending(now_unix()).is_some());
        // Wrong placeholder or no session marker: a failed login.
        assert!(promote(&store, &login, "other", true).is_err());
        assert!(promote(&store, &login, &placeholder, false).is_err());
        promote(&store, &login, &placeholder, true).unwrap();
        let file = store.load().unwrap().unwrap();
        assert_eq!(file.state, CredState::Active);
        assert_eq!(file.generation, 1);
        assert_eq!(file.active.as_ref().unwrap().refresh_token, "RT1");
        assert!(file.pending.is_none() && file.pending_login.is_none());

        // A second login keeps the first active credential until promoted.
        let second = arm_login(&store).unwrap();
        let (next, _) = record_pending(&store, &second, "RT2").unwrap();
        let file = store.load().unwrap().unwrap();
        assert_eq!(file.active.as_ref().unwrap().refresh_token, "RT1");
        assert_eq!(file.pending.as_ref().unwrap().refresh_token, "RT2");
        promote(&store, &second, &next.unwrap(), true).unwrap();
        assert_eq!(store.load().unwrap().unwrap().generation, 2);
        forget(&store).unwrap();
        let file = store.load().unwrap().unwrap();
        assert_eq!((file.generation, file.state), (3, CredState::Pending));
        assert!(file.active.is_none());
    }

    #[test]
    fn an_expired_window_accepts_nothing() {
        let (_dir, store) = store();
        let login = arm_login(&store).unwrap();
        store
            .update(|current| {
                let mut next = current.unwrap().clone();
                next.pending_login.as_mut().unwrap().expires_at = now_unix() - 1;
                Ok((Some(next), ()))
            })
            .unwrap();
        assert!(record_pending(&store, &login, "RT").unwrap().0.is_none());
    }

    #[test]
    fn a_write_error_after_the_rename_is_read_back_not_assumed_lost() {
        let (_dir, store) = store();
        let login = arm_login(&store).unwrap();
        *store.fault.lock().unwrap() = Some(WriteFault::AfterRename);
        let (placeholder, persisted) = record_pending(&store, &login, "RT").unwrap();
        assert_eq!(persisted, Persist::Written);
        *store.fault.lock().unwrap() = None;
        let file = store.load().unwrap().unwrap();
        assert_eq!(
            file.pending.unwrap().placeholder,
            placeholder.clone().unwrap()
        );
        // One code per window.
        assert!(record_pending(&store, &login, "RT-B").unwrap().0.is_none());
        let again = arm_login(&store).unwrap();
        *store.fault.lock().unwrap() = Some(WriteFault::BeforeRename);
        let (_, persisted) = record_pending(&store, &again, "RT-B").unwrap();
        assert_eq!(persisted, Persist::NotWritten);
        *store.fault.lock().unwrap() = None;
        assert!(store.load().unwrap().unwrap().pending.is_none());
    }

    #[test]
    fn writes_never_exceed_what_can_be_read_and_compare_the_replaced_token() {
        let (_dir, store) = store();
        let login = arm_login(&store).unwrap();
        // Over the field limit: refused, nothing pending.
        let huge = "r".repeat(MAX_REFRESH_TOKEN_BYTES + 1);
        assert!(record_pending(&store, &login, &huge).is_err());
        assert!(store.load().unwrap().unwrap().pending.is_none());
        let (placeholder, _) = record_pending(&store, &login, "RT1").unwrap();
        promote(&store, &login, &placeholder.clone().unwrap(), true).unwrap();
        let placeholder = placeholder.unwrap();
        // A rotation in place of a token that is not the stored one, or of a
        // refused credential, writes nothing.
        let (stored, _) =
            store_rotated(&store, 1, &Slot::Active, &placeholder, "OTHER", "RT2").unwrap();
        assert!(!stored);
        let (stored, _) =
            store_rotated(&store, 1, &Slot::Active, &placeholder, "RT1", "RT2").unwrap();
        assert!(stored);
        let (marked, _) = mark_reauth_required(&store, 1, &placeholder, "RT1").unwrap();
        assert!(!marked);
        let (marked, _) = mark_reauth_required(&store, 1, &placeholder, "RT2").unwrap();
        assert!(marked);
        let (stored, _) =
            store_rotated(&store, 1, &Slot::Active, &placeholder, "RT2", "RT3").unwrap();
        assert!(!stored);
        assert_eq!(
            store.load().unwrap().unwrap().active.unwrap().refresh_token,
            "RT2"
        );
        // The generation never wraps.
        store
            .update(|current| {
                let mut next = current.unwrap().clone();
                next.generation = u64::MAX;
                Ok((Some(next), ()))
            })
            .unwrap();
        assert!(forget(&store).is_err());
    }

    #[test]
    fn invalid_files_are_refused_and_debug_never_prints_secrets() {
        let (dir, store) = store();
        for content in [
            "{",
            r#"{"version":2,"generation":0,"state":"pending","active":null,"pending":null,"pending_login":null}"#,
            r#"{"version":1,"generation":0,"state":"active","active":null,"pending":null,"pending_login":null}"#,
            r#"{"version":1,"generation":0,"state":"pending","active":null,"pending":null,"pending_login":null,"x":1}"#,
            // A pending credential without its login window.
            r#"{"version":1,"generation":0,"state":"pending","active":null,"pending":{"login_id":"a","refresh_token":"r","placeholder":"p","created_at":"t"},"pending_login":null}"#,
        ] {
            crate::private_file::write(&dir.path().join(CREDENTIALS_FILE), content.as_bytes())
                .unwrap();
            assert!(
                matches!(store.load(), Err(LoadError::Corrupt(_))),
                "{content}"
            );
        }
        let mut file = CredentialFile::empty();
        file.state = CredState::Active;
        file.active = Some(Credential {
            refresh_token: "SENTINEL_RT".into(),
            placeholder: "SENTINEL_PH".into(),
            created_at: "t".into(),
        });
        let shown = format!("{file:?} {:?}", file.active);
        assert!(!shown.contains("SENTINEL"), "{shown}");
    }

    #[test]
    fn owned_names_are_exact() {
        for name in [
            CREDENTIALS_FILE,
            LOCK_FILE,
            ENABLED_FILE,
            ENDPOINT_FILE,
            LAST_REFRESH_FILE,
            crate::agy_gateway::GATEWAY_FILE,
            crate::agy_gateway::GATEWAY_LOCK_FILE,
            crate::agy_gateway::MODE_LOCK_FILE,
            crate::agy_gateway::ENDPOINT_LOCK_FILE,
        ] {
            assert!(is_agy_file(name));
        }
        let infix = crate::brand::BRAND.config.temp_file_infix;
        assert!(is_agy_file(&format!(".{CREDENTIALS_FILE}.{infix}-1-abc")));
        assert!(!is_agy_file("agy-credentials.json.mine"));
        assert!(!is_agy_file("agy-other.json"));
        assert!(!is_agy_file("antigravity-oauth-token-unified"));
    }

    #[test]
    fn enable_switch_and_endpoint_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!listener_enabled(dir.path()));
        enable_listener(dir.path()).unwrap();
        assert!(listener_enabled(dir.path()));
        assert!(read_endpoint(dir.path()).is_none());
        let address: std::net::SocketAddr = "127.0.0.1:4321".parse().unwrap();
        crate::private_file::write(
            &dir.path().join(ENDPOINT_FILE),
            &endpoint_bytes(address, "127.0.0.1:1").unwrap(),
        )
        .unwrap();
        assert_eq!(read_endpoint(dir.path()).unwrap().listen, address);
    }
}
