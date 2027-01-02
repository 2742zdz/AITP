//! Files only the current user may read (provider profiles): the provider
//! store, its journal and backups, and, with profiles on, `config.json` and
//! the Claude settings.
//!
//! Unix: created 0600 through an exclusive temporary file and an atomic
//! rename; read through one descriptor opened without following links,
//! whose owner and mode are checked on that same descriptor. The store
//! directory must belong to the user and not be writable by others.
//!
//! Windows (10 1709 or later, refused otherwise): the temporary file is
//! created with a protected DACL granting only the current user (owner =
//! user) and renamed over the target through its own handle, so the file
//! never exists with an inherited DACL. Reads open the file without
//! following a reparse point and check owner and DACL on that handle.

use anyhow::{Context, Result, bail};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// Outcome of a checked read.
pub(crate) enum PrivateRead {
    Missing,
    /// Not readable as a private file of this user (the reason names what).
    Unreadable(String),
    /// At most `cap + 1` bytes; `fixed_mode` when access for others was
    /// removed (also reported as a warning).
    Bytes {
        bytes: Vec<u8>,
        #[cfg_attr(not(test), allow(dead_code))]
        fixed_mode: bool,
    },
}

/// Whether a check may repair what it finds (permissions widened for
/// others). `Inspect` never changes a mode or a DACL: for discovery and
/// planning steps that must leave everything as it was (uninstall before
/// its confirmation, `--dry-run`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Repair {
    Fix,
    Inspect,
}

/// Windows 10 version 1709: same-handle rename with POSIX semantics.
const MIN_WINDOWS_BUILD: u32 = 16299;

/// The Windows build number (`None` elsewhere), for the private-file gate.
pub(crate) fn windows_build() -> Option<u32> {
    #[cfg(windows)]
    return Some(windows::os_build());
    #[cfg(not(windows))]
    None
}

/// Refuses a Windows build older than 1709 (no private write fallback).
pub(crate) fn require_windows_build(build: u32) -> Result<()> {
    if build < MIN_WINDOWS_BUILD {
        bail!(
            "{} needs Windows 10 version 1709 or later to store provider keys safely",
            crate::provider_profiles::bin()
        );
    }
    Ok(())
}

fn temporary_path(parent: &Path, path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("file");
    parent.join(format!(
        ".{name}.{}-{}-{}",
        crate::brand::BRAND.config.temp_file_infix,
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ))
}

/// Tests: a hook on a temporary file's path.
#[cfg(test)]
type CreateHook = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    /// Tests: called with the temporary file's path right after it is
    /// created, before any byte is written.
    pub(crate) static AFTER_CREATE: std::cell::RefCell<Option<CreateHook>> =
        std::cell::RefCell::new(None);
}

fn after_create(_temporary: &Path) {
    #[cfg(test)]
    AFTER_CREATE.with(|hook| {
        if let Some(hook) = hook.borrow().as_ref() {
            hook(_temporary);
        }
    });
}

/// Replaces `path` with `data`, readable by the current user only. Unix:
/// an exclusive temporary file (no link followed) set to 0600 on its own
/// descriptor, flushed, renamed over `path`, then the directory is synced
/// (a failure is returned: the journal order depends on it).
#[cfg(unix)]
pub(crate) fn write(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let parent = path
        .parent()
        .context("failed to resolve the private file's directory")?;
    create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let temporary = temporary_path(parent, path);
    let result = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .with_context(|| format!("failed to create {}", temporary.display()))?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to protect {}", temporary.display()))?;
        after_create(&temporary);
        file.write_all(data)
            .and_then(|_| file.sync_all())
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        drop(file);
        fs::rename(&temporary, path)
            .with_context(|| format!("failed to replace {}", path.display()))
    })();
    if let Err(error) = result {
        return Err(match fs::remove_file(&temporary) {
            Err(cleanup) if cleanup.kind() != ErrorKind::NotFound => error.context(format!(
                "the temporary file {} could not be removed ({cleanup}); delete it",
                temporary.display()
            )),
            _ => error,
        });
    }
    sync_directory(parent)
}

/// Windows: refused before 1709; the temporary file has the private
/// security descriptor from its creation, and the same handle writes,
/// flushes and renames it over `path` (or deletes it on failure).
#[cfg(windows)]
pub(crate) fn write(path: &Path, data: &[u8]) -> Result<()> {
    require_windows_build(windows::os_build())?;
    let parent = path
        .parent()
        .context("failed to resolve the private file's directory")?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let target = std::path::absolute(path)
        .with_context(|| format!("failed to resolve {}", path.display()))?;
    let temporary = temporary_path(parent, path);
    windows::write_private(&temporary, &target, data)
}

/// Creates `directory` and any missing parent. Unix: every directory
/// created here is 0700 (the umask can only narrow it); one that exists
/// is left as it is. Elsewhere `fs::create_dir_all`.
pub(crate) fn create_dir_all(directory: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(directory)
    }
    #[cfg(not(unix))]
    fs::create_dir_all(directory)
}

/// Creates a directory of this program's state (or the Claude
/// configuration directory) and any missing parent, in every distribution.
/// Only a directory created here is protected: one that exists (a link to
/// one included) is left exactly as it is, and the call fails only where
/// `fs::create_dir_all` fails.
///
/// Unix: [`create_dir_all`] (0700; the umask can only narrow it, and the
/// owner bits are those of `fs::create_dir_all`). Windows 10 1709 or later:
/// each missing directory is first created with a DACL granting only this
/// user, inherited by what is created inside; where that does not work (a
/// drive without file permissions, a path `CreateDirectoryW` refuses) what
/// is still missing is created as before. Older Windows: as before.
pub(crate) fn create_state_dir(directory: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if windows::os_build() >= MIN_WINDOWS_BUILD {
            windows::create_state_directories(directory);
        }
        fs::create_dir_all(directory)
    }
    #[cfg(not(windows))]
    create_dir_all(directory)
}

/// The owner of a file as the checks see it: a Unix uid, a Windows SID.
#[cfg(unix)]
pub(crate) type OwnerId = u32;
#[cfg(not(unix))]
pub(crate) type OwnerId = String;

/// [`read_owned`]'s refusal: the file reached belongs to another account,
/// read from the handle that was opened (not looked up again by path).
#[derive(Debug)]
pub(crate) struct NotOwned {
    pub(crate) path: PathBuf,
    pub(crate) owner: OwnerId,
}

impl std::fmt::Display for NotOwned {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} is owned by another user; refusing to use it",
            self.path.display()
        )
    }
}

impl std::error::Error for NotOwned {}

/// [`read_owned`] could not open the file: access was denied. Only this
/// stage is looked into for another owner (by path); a failure after the
/// open keeps its own error. Shown as before (`failed to read <path>:
/// <cause>`).
#[derive(Debug)]
pub(crate) struct OpenDenied {
    pub(crate) path: PathBuf,
    pub(crate) source: std::io::Error,
}

impl std::fmt::Display for OpenDenied {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "failed to read {}", self.path.display())
    }
}

impl std::error::Error for OpenDenied {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// What kind of account owns a file this user cannot use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerKind {
    /// Root (Windows SYSTEM or Administrators), inside this user's home and
    /// (Unix) in a directory of this user's or of root: most likely a run
    /// with sudo or as administrator.
    Privileged,
    /// Another system account (root elsewhere, a Windows service account):
    /// an administrator has to fix it.
    System,
    /// Another user: only that user may use it; nothing hands it over.
    User,
}

/// Who owns a file this user cannot use, for the message that names the
/// manual fix (nothing here changes an owner or a permission).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OtherOwner {
    /// The owning account as shown: `name (uid N)` / `uid N`; Windows
    /// `SYSTEM`, `Administrators`, `LOCAL SERVICE`, `NETWORK SERVICE`,
    /// `TrustedInstaller` or `SID …` (a SID is not looked up: that may wait
    /// on a domain controller).
    pub(crate) owner: String,
    pub(crate) kind: OwnerKind,
    /// The directory holding the file belongs to that account too (Unix).
    pub(crate) directory: bool,
    /// The file's own owner is known (Unix: unknown when the directory
    /// cannot be searched, `owner` is then the directory's).
    pub(crate) file_known: bool,
    /// [`OwnerKind::Privileged`] only: the objects whose owner was
    /// confirmed privileged (the directory first), as canonical paths
    /// inside this user's home that can be written out exactly. `None`:
    /// no command, only manual guidance.
    pub(crate) fix: Option<Vec<String>>,
}

#[cfg(test)]
thread_local! {
    /// Tests: the home directory [`other_owner`] compares with.
    pub(crate) static TEST_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// This user's home directory, canonical, as the operating system knows it
/// (never from the environment: it decides whether an administrator
/// command is offered): Unix the account database's entry, Windows the
/// profile directory of the process token. `None`: no command.
fn home_directory() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(home) = TEST_HOME.with(|home| home.borrow().clone()) {
        return canonical(&home);
    }
    #[cfg(unix)]
    let home = passwd_home(effective_uid());
    #[cfg(windows)]
    let home = windows::profile_directory();
    #[cfg(not(any(unix, windows)))]
    let home: Option<PathBuf> = None;
    home.filter(|home| home.is_absolute())
        .and_then(|home| canonical(&home))
}

fn canonical(path: &Path) -> Option<PathBuf> {
    #[cfg(windows)]
    return dunce::canonicalize(path).ok();
    #[cfg(not(windows))]
    fs::canonicalize(path).ok()
}

/// `path` canonical and strictly inside this user's home (`or_home`: the
/// home itself counts too).
fn inside_home(path: &Path, or_home: bool) -> Option<PathBuf> {
    let home = home_directory()?;
    canonical(path).filter(|path| (or_home || path != &home) && path.starts_with(&home))
}

/// The object at `path` (canonical, as a command would name it) is owned
/// by the privileged account right now: the confirmation a command needs,
/// whatever an earlier check saw at another path.
fn owned_by_privileged(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(path).is_ok_and(|metadata| metadata.uid() == 0)
    }
    #[cfg(windows)]
    {
        windows::other_owner(path)
            .is_some_and(|sid| matches!(sid.as_str(), "S-1-5-18" | "S-1-5-32-544"))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        false
    }
}

/// Windows SYSTEM.
const SYSTEM_SID: &str = "S-1-5-18";
/// Windows BUILTIN\Administrators.
const ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// Windows: whether `sid` may own or write a directory of this program's
/// state, for the process user `user`: this user, SYSTEM or Administrators
/// (the 0.2.1 rule). Administrators can already write anything on the
/// machine, so accepting them adds no exposure, and a directory an
/// elevated process created (an install from "Run as administrator")
/// is owned by them.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn trusted_writer(sid: &str, user: &str) -> bool {
    sid == user || sid == SYSTEM_SID || sid == ADMINISTRATORS_SID
}

/// Windows: a SID as a refusal shows it, with the account's name when it
/// is a well-known one (`S-1-5-32-545 Users`); other SIDs are not looked up
/// here (use [`account_shown_for_user`] when a local-machine SAM lookup is
/// safe).
#[cfg(test)]
pub(crate) fn account_shown(sid: &str) -> String {
    match well_known_sid_name(sid) {
        Some(name) => format!("{sid} {name}"),
        None => sid.to_string(),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn well_known_sid_name(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-3-0" => "CREATOR OWNER",
        "S-1-3-4" => "OWNER RIGHTS",
        "S-1-5-4" => "INTERACTIVE",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-18" => "SYSTEM",
        "S-1-5-19" => "LOCAL SERVICE",
        "S-1-5-20" => "NETWORK SERVICE",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => "TrustedInstaller",
        _ => return None,
    })
}

/// Whether `sid` belongs to the local machine's account authority
/// (`<machine_sid>-<rid>`), never a domain or synthetic authority.
#[cfg_attr(not(windows), allow(dead_code))]
fn sid_in_local_machine_authority(sid: &str, machine_sid: &str) -> bool {
    if !machine_sid.starts_with("S-1-5-21-") {
        return false;
    }
    let Some(rid) = sid
        .strip_prefix(machine_sid)
        .and_then(|rest| rest.strip_prefix('-'))
    else {
        return false;
    };
    !rid.is_empty() && rid.bytes().all(|byte| byte.is_ascii_digit())
}

/// Windows: a SID with its well-known name, or — when `sid` belongs to this
/// local machine's SAM authority — its local account name via
/// `LookupAccountSidW` (never contacting a domain controller).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn account_shown_local(sid: &str) -> String {
    if let Some(name) = well_known_sid_name(sid) {
        return format!("{sid} {name}");
    }
    #[cfg(windows)]
    if let Some(machine_sid) = windows::local_machine_sid()
        && sid_in_local_machine_authority(sid, machine_sid)
        && let Some(name) = windows::lookup_account_name(sid)
    {
        return format!("{sid} {name}");
    }
    sid.to_string()
}

/// Whether `sid` consists solely of standard SID syntax characters (`S-` plus
/// ASCII digits and hyphens), safe to embed in a generated shell command.
#[cfg_attr(not(windows), allow(dead_code))]
fn is_plain_sid(sid: &str) -> bool {
    sid.starts_with("S-")
        && sid.len() > 2
        && sid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte == b'S' || byte == b'-')
}

/// Characters PowerShell interprets as alternate quotation delimiters in
/// addition to ASCII `'` and `"`.
#[cfg(any(windows, test))]
fn is_powershell_quote_char(ch: char) -> bool {
    matches!(
        ch,
        '"' | '\u{2018}'
            | '\u{2019}'
            | '\u{201a}'
            | '\u{201b}'
            | '\u{201c}'
            | '\u{201d}'
            | '\u{201e}'
            | '\u{201f}'
    )
}

/// Windows: copy-pasteable `cmd.exe` command that resets the DACL of a
/// dedicated application state directory `dir` (owned by a trusted account)
/// to only `user`, `SYSTEM` and `Administrators`, removing inherited entries
/// as well as explicit normal and synthetic SIDs (including unmapped sandbox
/// SIDs that `icacls /remove` skips). Never takes ownership (`takeown`) and
/// must NEVER be suggested for user homes or ancestor directories. Returns
/// `None` if `dir` or `user` cannot be safely embedded in the command.
#[cfg(any(windows, test))]
pub(crate) fn windows_directory_fix_command(dir: &Path, user: &str) -> Option<String> {
    if !is_plain_sid(user) {
        return None;
    }
    let text = exact_text(dir)?;
    if text.is_empty() || text.contains('%') || text.chars().any(is_powershell_quote_char) {
        return None;
    }
    let ps_dir = text.replace('\'', "''");
    Some(format!(
        "powershell -NoProfile -Command \"$i=Get-Item -LiteralPath '{ps_dir}' -Force;$a=$i.GetAccessControl('Access');$a.SetAccessRuleProtection($true,$false);foreach($r in @($a.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){{$a.PurgeAccessRules($r.IdentityReference)}};foreach($s in @('{user}','S-1-5-18','S-1-5-32-544')){{$a.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]$s,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))}};$i.SetAccessControl($a)\""
    ))
}

/// A path that can be written into a copyable command exactly: Unicode,
/// without control characters.
fn exact_text(path: &Path) -> Option<String> {
    path.to_str()
        .filter(|text| !text.chars().any(hidden_character))
        .map(str::to_string)
}

/// A control, bidirectional or line/paragraph-separator character: shown
/// escaped (it could reorder or hide text in a terminal), never in a
/// copyable command.
fn hidden_character(ch: char) -> bool {
    ch.is_control()
        || matches!(ch, '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// `text` for display: [`hidden_character`]s escaped.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if hidden_character(ch) {
                ch.escape_unicode().to_string()
            } else {
                ch.to_string()
            }
        })
        .collect()
}

/// Privileged when `location` (the directory when it is the privileged
/// account's too, else the file) is inside this user's home, and so is the
/// directory `path` names (a brand home elsewhere linking into the home
/// does not count); else a system account. `objects` are the paths whose
/// owner was confirmed privileged; the fix names them only when each one,
/// canonical, is inside the home, is still the privileged account's and
/// can be written out exactly.
fn privileged_or_system(
    owner: String,
    path: &Path,
    location: &Path,
    objects: &[&Path],
    directory: bool,
    file_known: bool,
) -> OtherOwner {
    let parent_inside = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .is_some_and(|parent| inside_home(parent, true).is_some());
    let inside = parent_inside && inside_home(location, false).is_some();
    let fix = (inside && !objects.is_empty())
        .then(|| {
            objects
                .iter()
                .map(|object| {
                    inside_home(object, false)
                        .filter(|canonical| owned_by_privileged(canonical))
                        .as_deref()
                        .and_then(exact_text)
                })
                .collect::<Option<Vec<_>>>()
        })
        .flatten();
    OtherOwner {
        owner,
        kind: if inside {
            OwnerKind::Privileged
        } else {
            OwnerKind::System
        },
        directory,
        file_known,
        fix,
    }
}

/// The account owning `path` (a link followed), or the directory holding
/// it, when that is not this user. `known`: the file's owner as read from
/// a handle that was refused; otherwise it is looked up by path. `None`
/// when this user owns the file or the owner cannot be read.
pub(crate) fn other_owner(path: &Path, known: Option<OwnerId>) -> Option<OtherOwner> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = effective_uid();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty());
        let directory = parent.and_then(|parent| fs::metadata(parent).ok().map(|m| m.uid()));
        let file = match known {
            Some(owner) => Ok(owner),
            None => fs::metadata(path)
                .map(|metadata| metadata.uid())
                .map_err(|error| error.kind() == ErrorKind::PermissionDenied),
        };
        let user = |owner: u32, directory: bool, file_known: bool| OtherOwner {
            owner: unix_account(owner),
            kind: OwnerKind::User,
            directory,
            file_known,
            fix: None,
        };
        match file {
            Ok(owner) if owner == uid => None,
            Ok(0) => Some(match (directory, parent) {
                (Some(directory), Some(_)) if directory == uid => {
                    privileged_or_system(unix_account(0), path, path, &[path], false, true)
                }
                (Some(0), Some(parent)) => {
                    privileged_or_system(unix_account(0), path, parent, &[parent, path], true, true)
                }
                // Root's file in a directory that is not this user's (or
                // root's): a system account's, not a sudo run's.
                _ => OtherOwner {
                    owner: unix_account(0),
                    kind: OwnerKind::System,
                    directory: false,
                    file_known: true,
                    fix: None,
                },
            }),
            Ok(owner) => Some(user(owner, false, true)),
            // The file cannot even be inspected: its directory is the
            // other account's; the file's owner stays unknown (no command).
            Err(true) => match (directory, parent) {
                (Some(0), Some(parent)) => Some(privileged_or_system(
                    unix_account(0),
                    path,
                    parent,
                    &[],
                    true,
                    false,
                )),
                (Some(owner), Some(_)) if owner != uid => Some(user(owner, true, false)),
                _ => None,
            },
            Err(false) => None,
        }
    }
    #[cfg(windows)]
    {
        let sid = match known {
            Some(sid) => sid,
            None => windows::other_owner(path)?,
        };
        let shown = |name: &str| name.to_string();
        Some(match sid.as_str() {
            "S-1-5-18" => privileged_or_system(shown("SYSTEM"), path, path, &[path], false, true),
            "S-1-5-32-544" => {
                privileged_or_system(shown("Administrators"), path, path, &[path], false, true)
            }
            // Local, domain and Microsoft Entra users.
            user if user.starts_with("S-1-5-21-") || user.starts_with("S-1-12-1-") => OtherOwner {
                owner: format!("SID {user}"),
                kind: OwnerKind::User,
                directory: false,
                file_known: true,
                fix: None,
            },
            // Service and other system accounts.
            service => OtherOwner {
                owner: match service {
                    "S-1-5-19" => shown("LOCAL SERVICE"),
                    "S-1-5-20" => shown("NETWORK SERVICE"),
                    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" => {
                        shown("TrustedInstaller")
                    }
                    _ => format!("SID {service}"),
                },
                kind: OwnerKind::System,
                directory: false,
                file_known: true,
                fix: None,
            },
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, known);
        None
    }
}

/// `name (uid N)`, or `uid N` without an account name.
#[cfg(unix)]
fn unix_account(uid: u32) -> String {
    match account_name(uid) {
        Some(name) => format!("{name} (uid {uid})"),
        None => format!("uid {uid}"),
    }
}

/// `f` over the account database entry of `uid`, or `None`.
#[cfg(unix)]
fn with_passwd<T>(uid: u32, f: impl FnOnce(&libc::passwd) -> Option<T>) -> Option<T> {
    let mut buffer: Vec<libc::c_char> = vec![0; 4096];
    loop {
        // SAFETY: `entry`, `buffer` and `found` outlive the call, and the
        // strings it sets point into `buffer`.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                &mut entry,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut found,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }
        if status != 0 || found.is_null() {
            return None;
        }
        return f(&entry);
    }
}

/// The home directory of `uid` in the account database.
#[cfg(unix)]
fn passwd_home(uid: u32) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    with_passwd(uid, |entry| {
        if entry.pw_dir.is_null() {
            return None;
        }
        // SAFETY: a NUL-terminated string inside the entry's buffer.
        let home = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) };
        (!home.to_bytes().is_empty())
            .then(|| PathBuf::from(std::ffi::OsStr::from_bytes(home.to_bytes())))
    })
}

/// The account name of `uid` (control and bidirectional formatting
/// characters escaped, at most 64 characters before escaping), or `None`.
#[cfg(unix)]
pub(crate) fn account_name(uid: u32) -> Option<String> {
    with_passwd(uid, |entry| {
        if entry.pw_name.is_null() {
            return None;
        }
        // SAFETY: a NUL-terminated string inside the entry's buffer.
        let name = unsafe { std::ffi::CStr::from_ptr(entry.pw_name) }.to_string_lossy();
        let name = printable(&name.chars().take(64).collect::<String>());
        (!name.is_empty()).then_some(name)
    })
}

/// Unix: removes group and other access from a directory of this
/// program's own state when this user owns it (`mode & 0o7700`: 0755
/// becomes 0700; owner and special bits are kept). Opened once without
/// following a link; owner, mode and the change are on that descriptor.
///
/// Failure semantics (the caller warns and goes on writing; nothing here
/// is a precondition of the write): `Ok` when there is nothing to do (a
/// missing directory, one owned by another user, no group/other bits);
/// `Err` naming the directory when it could not be opened (a link
/// included), inspected or changed. Nothing elsewhere (Windows files carry
/// their own DACL).
#[cfg(unix)]
pub(crate) fn narrow_own_directory(directory: &Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let handle = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)
    {
        Ok(handle) => handle,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "{} was left as it is: it cannot be opened as a directory without following a link",
                    directory.display()
                )
            });
        }
    };
    let metadata = handle
        .metadata()
        .with_context(|| format!("failed to inspect {}", directory.display()))?;
    if !metadata.is_dir() {
        bail!("{} was left as it is: not a directory", directory.display());
    }
    if metadata.uid() != effective_uid() || metadata.mode() & 0o077 == 0 {
        return Ok(());
    }
    handle
        .set_permissions(fs::Permissions::from_mode(metadata.mode() & 0o7700))
        .with_context(|| {
            format!(
                "failed to remove group and other access from {}",
                directory.display()
            )
        })
}

#[cfg(not(unix))]
pub(crate) fn narrow_own_directory(_directory: &Path) -> Result<()> {
    Ok(())
}

/// Flushes a directory entry change (rename, removal) to disk.
#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> Result<()> {
    fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .with_context(|| format!("failed to sync {}", directory.display()))
}

#[cfg(not(unix))]
pub(crate) fn sync_directory(_directory: &Path) -> Result<()> {
    Ok(())
}

/// A private copy of `source` at `destination` (never the source's
/// permissions). A missing source copies nothing. The source is opened
/// without following a link: a symbolic link (reparse point) is not
/// copied (`Ok(false)`); the writers replace the link itself, so its
/// target keeps its contents. Anything but a regular file is an error.
pub(crate) fn copy(source: &Path, destination: &Path) -> Result<bool> {
    let file = match open_no_follow(source) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) if is_link_error(&error) => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", source.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to read {}", source.display()))?;
    if is_link(&metadata) {
        return Ok(false);
    }
    if !metadata.is_file() {
        bail!("{} is not a regular file", source.display());
    }
    let mut bytes = Vec::new();
    (&file)
        .read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", source.display()))?;
    write(destination, &bytes)
        .with_context(|| format!("failed to back up {}", source.display()))?;
    Ok(true)
}

/// `path.bak-<timestamp>`, private, if `path` exists.
pub(crate) fn backup(path: &Path, timestamp: &str) -> Result<()> {
    let backup = PathBuf::from(format!("{}.bak-{timestamp}", path.display()));
    copy(path, &backup).map(|_| ())
}

/// Opens `path` for reading without following a final symbolic link
/// (Unix: `O_NOFOLLOW`, non-blocking so a FIFO cannot hang; Windows: the
/// reparse point itself is opened).
fn open_no_follow(path: &Path) -> std::io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .share_mode(windows::SHARE_ALL)
            .custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    options.open(path)
}

#[cfg(unix)]
fn is_link_error(error: &std::io::Error) -> bool {
    error.raw_os_error() == Some(libc::ELOOP)
}

#[cfg(not(unix))]
fn is_link_error(_error: &std::io::Error) -> bool {
    false
}

/// A handle opened by [`open_no_follow`] on a link (Windows only: Unix
/// fails the open instead).
fn is_link(_metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        _metadata.file_attributes() & windows::FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    false
}

/// Opens (creating) the lock file at `path` without following a link;
/// a link or anything but a regular file is refused.
pub(crate) fn open_lock(path: &Path) -> Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match options.open(path) {
        Err(error) if is_link_error(&error) => {
            bail!("{} is a symbolic link; refusing to use it", path.display())
        }
        result => result.with_context(|| format!("failed to open {}", path.display()))?,
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to open {}", path.display()))?;
    if is_link(&metadata) {
        bail!("{} is a symbolic link; refusing to use it", path.display());
    }
    if !metadata.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    Ok(file)
}

/// The user this process acts for (tests may pretend to be another one).
#[cfg(unix)]
pub(crate) fn effective_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = TEST_OWNER.with(|owner| owner.get()) {
        return uid;
    }
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

#[cfg(all(test, unix))]
thread_local! {
    /// Tests: the uid treated as the current user by the owner checks.
    pub(crate) static TEST_OWNER: std::cell::Cell<Option<u32>> =
        const { std::cell::Cell::new(None) };
}

/// The directory holding private files must be this user's: one owned by
/// another user is refused; write access for group/others is removed
/// (with a warning), as for a private file's mode. A missing directory is
/// fine (it is created by the first writer). The directory is opened once
/// (`O_DIRECTORY|O_NOFOLLOW`: a symbolic link is refused) and owner, mode
/// and the repair are all on that descriptor, so a rename of the path in
/// between cannot redirect the change to another object. Windows: no check
/// here (the files themselves carry a private DACL and are checked on read).
#[cfg(unix)]
pub(crate) fn check_directory(directory: &Path) -> Result<()> {
    check_directory_with(directory, Repair::Fix)
}

/// [`check_directory`]; with `Repair::Inspect` a directory writable by
/// others is accepted as it is (nothing is changed).
#[cfg(unix)]
pub(crate) fn check_directory_with(directory: &Path, repair: Repair) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let handle = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory)
    {
        Ok(handle) => handle,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        // Linux reports a final symbolic link as ENOTDIR under O_DIRECTORY.
        Err(error)
            if is_link_error(&error)
                || fs::symlink_metadata(directory)
                    .is_ok_and(|meta| meta.file_type().is_symlink()) =>
        {
            bail!(
                "{} is a symbolic link; keep provider keys in a real directory",
                directory.display()
            )
        }
        Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => {
            bail!("{} is not a directory", directory.display())
        }
        Err(error) => {
            return Err(error)
                .with_context(|| format!("failed to inspect {}", directory.display()));
        }
    };
    let metadata = handle
        .metadata()
        .with_context(|| format!("failed to inspect {}", directory.display()))?;
    if !metadata.is_dir() {
        bail!("{} is not a directory", directory.display());
    }
    if metadata.uid() != effective_uid() {
        bail!(
            "{} is owned by another user; refusing to keep provider keys there",
            directory.display()
        );
    }
    if metadata.mode() & 0o022 != 0 && repair == Repair::Fix {
        let mode = metadata.mode() & 0o7777 & !0o022;
        // fchmod on the descriptor checked above.
        handle
            .set_permissions(fs::Permissions::from_mode(mode))
            .with_context(|| format!("failed to protect {}", directory.display()))?;
        eprintln!(
            "warning: {} was writable by other users; permissions fixed",
            directory.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn check_directory(_directory: &Path) -> Result<()> {
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn check_directory_with(_directory: &Path, _repair: Repair) -> Result<()> {
    Ok(())
}

/// The checked read (type, owner, no link) with permissions repaired.
pub(crate) fn read(path: &Path, cap: usize) -> PrivateRead {
    read_with(path, cap, Repair::Fix)
}

/// The checked read; `Repair::Inspect` reads a file readable by others
/// without changing its permissions (`fixed_mode` stays false).
#[cfg(unix)]
pub(crate) fn read_with(path: &Path, cap: usize, repair: Repair) -> PrivateRead {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let file = match open_no_follow(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return PrivateRead::Missing,
        Err(error) if is_link_error(&error) => {
            return PrivateRead::Unreadable("symlink".to_string());
        }
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return PrivateRead::Unreadable("permission".to_string());
        }
        Err(error) => return PrivateRead::Unreadable(format!("open: {error}")),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return PrivateRead::Unreadable(format!("stat: {error}")),
    };
    if !metadata.is_file() {
        return PrivateRead::Unreadable("not_a_file".to_string());
    }
    if metadata.uid() != effective_uid() {
        return PrivateRead::Unreadable("foreign_owner".to_string());
    }
    let mut fixed_mode = false;
    if metadata.mode() & 0o077 != 0 && repair == Repair::Fix {
        if let Err(error) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            return PrivateRead::Unreadable(format!("chmod: {error}"));
        }
        fixed_mode = true;
        svc_log!(
            "warning: {} was readable by other users; permissions fixed; consider rotating stored keys",
            path.display()
        );
    }
    read_capped(file, cap, fixed_mode)
}

/// The single service's read of its own state files (the registry, the
/// receipt, `service.pid`, `product-dir`): a regular file of this user,
/// not a link, that nobody else may write (Unix: no group or other write
/// bit); nothing is repaired. `Missing` only when it does not exist.
/// Windows: [`read_with`] without repair (type, owner, no link), the owner
/// this user, this process's default owner, SYSTEM or Administrators: an
/// elevated 0.2.1 wrote `product-dir` without an explicit owner, so it is
/// Administrators' (the directory holding it is checked by
/// [`windows::verify_directory_writers`]).
pub(crate) fn read_strict(path: &Path, cap: usize) -> PrivateRead {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let file = match open_no_follow(path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return PrivateRead::Missing,
            Err(error) if is_link_error(&error) => {
                return PrivateRead::Unreadable("symlink".to_string());
            }
            Err(error) if error.kind() == ErrorKind::PermissionDenied => {
                return PrivateRead::Unreadable("permission".to_string());
            }
            Err(error) => return PrivateRead::Unreadable(format!("open: {error}")),
        };
        let metadata = match file.metadata() {
            Ok(metadata) => metadata,
            Err(error) => return PrivateRead::Unreadable(format!("stat: {error}")),
        };
        if !metadata.is_file() {
            return PrivateRead::Unreadable("not_a_file".to_string());
        }
        if metadata.uid() != effective_uid() {
            return PrivateRead::Unreadable("foreign_owner".to_string());
        }
        if metadata.mode() & 0o022 != 0 {
            return PrivateRead::Unreadable("writable_by_others".to_string());
        }
        read_capped(file, cap, false)
    }
    #[cfg(windows)]
    {
        read_windows(path, cap, Repair::Inspect, OwnerRule::TrustedAccount)
    }
}

/// Windows: which owner a read accepts.
#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnerRule {
    /// This user or this process's default owner
    /// ([`windows::owner_is_user`]).
    User,
    /// Also SYSTEM or Administrators ([`trusted_writer`]).
    TrustedAccount,
}

/// Windows: one handle (the reparse point itself, never its target) is
/// checked for type, owner and DACL, repaired if others have access, and
/// read.
#[cfg(windows)]
pub(crate) fn read_with(path: &Path, cap: usize, repair: Repair) -> PrivateRead {
    read_windows(path, cap, repair, OwnerRule::User)
}

#[cfg(windows)]
fn read_windows(path: &Path, cap: usize, repair: Repair, rule: OwnerRule) -> PrivateRead {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let file = match fs::OpenOptions::new()
        .access_mode(windows::GENERIC_READ | windows::READ_CONTROL | windows::WRITE_DAC)
        .share_mode(windows::SHARE_READ_DELETE)
        .custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return PrivateRead::Missing,
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return PrivateRead::Unreadable("permission".to_string());
        }
        Err(error) => return PrivateRead::Unreadable(format!("open: {error}")),
    };
    let metadata = match file.metadata() {
        Ok(metadata) => metadata,
        Err(error) => return PrivateRead::Unreadable(format!("stat: {error}")),
    };
    if metadata.file_attributes() & windows::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return PrivateRead::Unreadable("reparse".to_string());
    }
    if !metadata.is_file() {
        return PrivateRead::Unreadable("not_a_file".to_string());
    }
    let security = match windows::Security::of(&file) {
        Ok(security) => security,
        Err(error) => return PrivateRead::Unreadable(format!("security: {error}")),
    };
    let user = match windows::current_user_sid() {
        Ok(user) => user,
        Err(error) => return PrivateRead::Unreadable(format!("user: {error}")),
    };
    match security.owner_sid().and_then(|owner| {
        Ok(
            (rule == OwnerRule::TrustedAccount && trusted_writer(&owner, &user))
                || windows::owner_is_user(&owner)?,
        )
    }) {
        Ok(true) => {}
        Ok(false) => return PrivateRead::Unreadable("foreign_owner".to_string()),
        Err(error) => return PrivateRead::Unreadable(format!("owner: {error}")),
    }
    let mut fixed_mode = false;
    if repair == Repair::Fix && !security.is_private(&user) {
        if let Err(error) = windows::make_private(&file) {
            return PrivateRead::Unreadable(format!("acl: {error}"));
        }
        fixed_mode = true;
        svc_log!(
            "warning: {} was readable by other users; permissions fixed; consider rotating stored keys",
            path.display()
        );
    }
    read_capped(file, cap, fixed_mode)
}

fn read_capped(file: fs::File, cap: usize, fixed_mode: bool) -> PrivateRead {
    let mut bytes = Vec::new();
    match file.take(cap as u64 + 1).read_to_end(&mut bytes) {
        Ok(_) => PrivateRead::Bytes { bytes, fixed_mode },
        Err(error) => PrivateRead::Unreadable(format!("read: {error}")),
    }
}

/// Reads a file this user must own (`config.json` and the Claude settings
/// with profiles on): `None` when missing; an error when it is owned by
/// another user or is not a regular file. Links are followed (the owner of
/// the file reached is checked) and the permissions are left as they are:
/// the next private write replaces the file.
pub(crate) fn read_owned(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options
            .access_mode(windows::GENERIC_READ | windows::READ_CONTROL)
            .share_mode(windows::SHARE_ALL);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            return Err(anyhow::Error::new(OpenDenied {
                path: path.to_path_buf(),
                source: error,
            }));
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", path.display()));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to read {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if let Some(owner) = other_owner_of(&file, &metadata)? {
        return Err(anyhow::Error::new(NotOwned {
            path: path.to_path_buf(),
            owner,
        }));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .with_context(|| format!("failed to read {}", path.display()))?;
    Ok(Some(bytes))
}

/// The owner of an open file when it is not this user (`None` when it is).
#[cfg(unix)]
fn other_owner_of(_file: &fs::File, metadata: &fs::Metadata) -> Result<Option<OwnerId>> {
    use std::os::unix::fs::MetadataExt;
    Ok(Some(metadata.uid()).filter(|owner| *owner != effective_uid()))
}

#[cfg(windows)]
fn other_owner_of(file: &fs::File, _metadata: &fs::Metadata) -> Result<Option<OwnerId>> {
    let owner = windows::Security::of(file)?.owner_sid()?;
    Ok((!windows::owner_is_user(&owner)?).then_some(owner))
}

#[cfg(not(any(unix, windows)))]
fn other_owner_of(_file: &fs::File, _metadata: &fs::Metadata) -> Result<Option<OwnerId>> {
    Ok(None)
}

#[cfg(windows)]
pub(crate) mod windows {
    //! Win32 parts of the private files: the user's SID, the private
    //! security descriptor, the same-handle write/rename and the DACL
    //! checks.

    use super::after_create;
    use anyhow::{Context, Result, bail};
    use std::ffi::OsStr;
    use std::fs;
    use std::io::Write;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
    use std::path::Path;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION,
        GetAce, GetAclInformation, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
        GetTokenInformation, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
        TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CREATE_NEW, CreateFileW, DELETE, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL,
        FILE_DISPOSITION_INFO, FILE_FLAG_WRITE_THROUGH, FILE_RENAME_INFO, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, FileRenameInfoEx,
        GetVolumeInformationByHandleW, SetFileInformationByHandle,
    };
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub(crate) use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Foundation::GENERIC_WRITE;
    pub(crate) use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
    };

    pub(crate) const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    pub(crate) const SHARE_READ_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_DELETE;
    const FILE_RENAME_FLAG_REPLACE_IF_EXISTS: u32 = 0x1;
    const FILE_RENAME_FLAG_POSIX_SEMANTICS: u32 = 0x2;
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

    #[cfg(test)]
    thread_local! {
        /// Tests: the build number `RtlGetVersion` reports.
        pub(crate) static TEST_BUILD: std::cell::Cell<Option<u32>> =
            const { std::cell::Cell::new(None) };
        /// Tests: the SID string treated as the current user by the owner
        /// checks.
        pub(crate) static TEST_USER: std::cell::RefCell<Option<String>> =
            const { std::cell::RefCell::new(None) };
    }

    /// The OS build number (`RtlGetVersion`, not subject to manifests).
    pub(crate) fn os_build() -> u32 {
        #[cfg(test)]
        if let Some(build) = TEST_BUILD.with(|build| build.get()) {
            return build;
        }
        let mut info = OSVERSIONINFOW {
            dwOSVersionInfoSize: std::mem::size_of::<OSVERSIONINFOW>() as u32,
            ..Default::default()
        };
        // SAFETY: `info` is a valid OSVERSIONINFOW with its size set.
        let status = unsafe { windows_sys::Wdk::System::SystemServices::RtlGetVersion(&mut info) };
        if status != 0 {
            // Unknown: treat as unsupported (no private write fallback).
            return 0;
        }
        info.dwBuildNumber
    }

    fn wide(value: &OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn last_error(what: &str) -> anyhow::Error {
        anyhow::Error::new(std::io::Error::last_os_error()).context(what.to_string())
    }

    /// Memory owned by `LocalFree`.
    struct Local(HLOCAL);

    impl Drop for Local {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the API that returned it, freed once.
                unsafe { LocalFree(self.0) };
            }
        }
    }

    fn sid_string(sid: PSID) -> Result<String> {
        let mut text = null_mut();
        // SAFETY: `sid` is a valid SID; `text` receives a LocalAlloc'd string.
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(last_error("ConvertSidToStringSidW"));
        }
        let _free = Local(text.cast());
        // SAFETY: a NUL-terminated wide string from the call above.
        let length = (0..).take_while(|&i| unsafe { *text.add(i) } != 0).count();
        // SAFETY: `length` u16s are readable at `text`.
        let slice = unsafe { std::slice::from_raw_parts(text, length) };
        Ok(String::from_utf16_lossy(slice))
    }

    /// The SID string of the user this process runs as (`TokenUser`).
    pub(crate) fn current_user_sid() -> Result<String> {
        #[cfg(test)]
        if let Some(user) = TEST_USER.with(|user| user.borrow().clone()) {
            return Ok(user);
        }
        process_user_sid()
    }

    /// Whether an owner SID is this user's: the user itself, or the default
    /// owner of the objects this process creates (`TokenOwner`; for an
    /// elevated administrator this is the Administrators group, which owns
    /// every file such a process creates without an explicit owner).
    pub(crate) fn owner_is_user(owner: &str) -> Result<bool> {
        #[cfg(test)]
        if let Some(user) = TEST_USER.with(|user| user.borrow().clone()) {
            return Ok(owner == user);
        }
        Ok(owner == process_user_sid()? || owner == process_default_owner_sid()?)
    }

    /// [`super::other_owner`]: the owner's SID when it is neither this user
    /// nor this process's default owner (opened for `READ_CONTROL` only, a
    /// link followed as the readers do).
    pub(crate) fn other_owner(path: &Path) -> Option<String> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(SHARE_ALL)
            .open(path)
            .ok()?;
        let security = Security::of(&file).ok()?;
        let owner = security.owner_sid().ok()?;
        if owner_is_user(&owner).ok()? {
            return None;
        }
        Some(owner)
    }

    /// The profile directory of this process's token
    /// (`GetUserProfileDirectoryW`), not the environment's `USERPROFILE`.
    pub(crate) fn profile_directory() -> Option<std::path::PathBuf> {
        use std::os::windows::ffi::OsStringExt;
        use windows_sys::Win32::UI::Shell::GetUserProfileDirectoryW;
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process; `token` receives a handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return None;
        }
        // SAFETY: a handle just opened, closed once by OwnedHandle.
        let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
        let mut size = 0u32;
        // SAFETY: a size query (null buffer).
        unsafe { GetUserProfileDirectoryW(token.as_raw_handle() as HANDLE, null_mut(), &mut size) };
        if size == 0 || size > 32_768 {
            return None;
        }
        let mut buffer = vec![0u16; size as usize];
        // SAFETY: a buffer of `size` characters.
        if unsafe {
            GetUserProfileDirectoryW(
                token.as_raw_handle() as HANDLE,
                buffer.as_mut_ptr(),
                &mut size,
            )
        } == 0
        {
            return None;
        }
        let length = buffer
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(buffer.len());
        (length > 0).then(|| std::ffi::OsString::from_wide(&buffer[..length]).into())
    }

    pub(crate) fn process_user_sid() -> Result<String> {
        let buffer = token_information(TokenUser)?;
        // SAFETY: the buffer holds a TOKEN_USER whose SID lies inside it.
        let user = unsafe { &*(buffer.as_ptr() as *const TOKEN_USER) };
        sid_string(user.User.Sid)
    }

    fn process_default_owner_sid() -> Result<String> {
        let buffer = token_information(TokenOwner)?;
        // SAFETY: the buffer holds a TOKEN_OWNER whose SID lies inside it.
        let owner = unsafe { &*(buffer.as_ptr() as *const TOKEN_OWNER) };
        sid_string(owner.Owner)
    }

    /// `GetTokenInformation(class)` of this process, in a buffer aligned
    /// for the pointers the structures hold.
    fn token_information(class: TOKEN_INFORMATION_CLASS) -> Result<Vec<u64>> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle of this process; `token` receives a handle.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        // SAFETY: a handle just opened, closed once by OwnedHandle.
        let token = unsafe { OwnedHandle::from_raw_handle(token as RawHandle) };
        let mut length = 0u32;
        // SAFETY: a size query (null buffer, zero length).
        unsafe {
            GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                class,
                null_mut(),
                0,
                &mut length,
            )
        };
        if length == 0 {
            return Err(last_error("GetTokenInformation"));
        }
        let mut buffer = vec![0u64; (length as usize).div_ceil(8)];
        // SAFETY: `buffer` holds at least `length` bytes.
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle() as HANDLE,
                class,
                buffer.as_mut_ptr().cast(),
                length,
                &mut length,
            )
        } == 0
        {
            return Err(last_error("GetTokenInformation"));
        }
        Ok(buffer)
    }

    /// `O:<user>D:P(A;;FA;;;<user>)`: owner = user, a protected DACL with one
    /// full-access ACE for the user.
    struct PrivateDescriptor(Local);

    impl PrivateDescriptor {
        fn new() -> Result<Self> {
            Self::with_ace_flags("")
        }

        /// `O:<user>D:P(A;OICI;FA;;;<user>)`: the same ACE, inherited by the
        /// files and directories created inside, so what is created there
        /// without its own descriptor (by any program, an elevated one of
        /// this user included) gets this user's access rather than the
        /// creating token's default DACL.
        fn inherited() -> Result<Self> {
            Self::with_ace_flags("OICI")
        }

        fn with_ace_flags(flags: &str) -> Result<Self> {
            let user = process_user_sid()?;
            let sddl = wide(OsStr::new(&format!("O:{user}D:P(A;{flags};FA;;;{user})")));
            let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
            // SAFETY: a NUL-terminated SDDL; `descriptor` receives LocalAlloc'd memory.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                )
            } == 0
            {
                return Err(last_error(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                ));
            }
            Ok(Self(Local(descriptor)))
        }

        fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
            self.0.0
        }

        fn dacl(&self) -> Result<*mut ACL> {
            let mut present = 0;
            let mut defaulted = 0;
            let mut dacl = null_mut();
            // SAFETY: a valid descriptor built above.
            if unsafe {
                GetSecurityDescriptorDacl(self.as_ptr(), &mut present, &mut dacl, &mut defaulted)
            } == 0
                || present == 0
                || dacl.is_null()
            {
                bail!("the private security descriptor has no DACL");
            }
            Ok(dacl)
        }
    }

    /// Creates `temporary` with the private descriptor, writes and flushes
    /// `data` through that handle, then renames it over `target` through the
    /// same handle (POSIX semantics, replacing). On failure the temporary
    /// file is deleted through the handle and `target` is untouched.
    pub(crate) fn write_private(temporary: &Path, target: &Path, data: &[u8]) -> Result<()> {
        let descriptor = PrivateDescriptor::new()?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let name = wide(temporary.as_os_str());
        // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE | DELETE | READ_CONTROL,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(last_error("CreateFileW"))
                .with_context(|| format!("failed to create {}", temporary.display()));
        }
        // SAFETY: a handle just opened; the File closes it once.
        let mut file = unsafe { fs::File::from_raw_handle(handle as RawHandle) };
        after_create(temporary);
        let result = (|| -> Result<()> {
            // Before the first byte: the volume keeps ACLs and the file has
            // exactly the descriptor asked for (FAT/exFAT or a redirector
            // may accept the request and drop it).
            verify_private_handle(&file)
                .with_context(|| format!("refusing to write {}", target.display()))?;
            file.write_all(data)
                .and_then(|_| file.sync_all())
                .with_context(|| format!("failed to write {}", temporary.display()))?;
            rename_by_handle(&file, target)
                .with_context(|| format!("failed to replace {}", target.display()))
        })();
        match result {
            Err(error) => Err(match delete_by_handle(&file) {
                Ok(()) => error,
                // The temporary file may hold the data: say where it is.
                Err(cleanup) => error.context(format!(
                    "the temporary file {} could not be removed ({cleanup:#}); delete it",
                    temporary.display()
                )),
            }),
            ok => ok,
        }
    }

    /// FILE_PERSISTENT_ACLS (winnt.h).
    const FILE_PERSISTENT_ACLS: u32 = 0x0000_0008;

    #[cfg(test)]
    thread_local! {
        /// Tests: the volume of a new private file reports no persistent
        /// ACLs (as FAT/exFAT do).
        pub(crate) static TEST_NO_PERSISTENT_ACLS: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        /// Tests: deleting a failed temporary file fails.
        pub(crate) static TEST_DELETE_FAILS: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
    }

    fn volume_flags(file: &fs::File) -> Result<u32> {
        #[cfg(test)]
        if TEST_NO_PERSISTENT_ACLS.with(|flag| flag.get()) {
            return Ok(0);
        }
        let mut flags = 0u32;
        // SAFETY: an open handle; only the flags are requested.
        if unsafe {
            GetVolumeInformationByHandleW(
                file.as_raw_handle() as HANDLE,
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                null_mut(),
                0,
            )
        } == 0
        {
            return Err(last_error("GetVolumeInformationByHandleW"));
        }
        Ok(flags)
    }

    /// The new file's volume keeps ACLs, and its descriptor reads back as
    /// owner = user, protected, one full-access ACE for the user.
    fn verify_private_handle(file: &fs::File) -> Result<()> {
        if volume_flags(file)? & FILE_PERSISTENT_ACLS == 0 {
            bail!(
                "this drive does not keep file permissions (for example FAT or exFAT); keep the {} files on an NTFS drive",
                crate::provider_profiles::bin()
            );
        }
        let user = process_user_sid()?;
        let security = Security::of(file)?;
        if security.owner_sid()? != user
            || !security.protected()
            || security.aces() != Some(vec![(ACCESS_ALLOWED_ACE_TYPE, FILE_ALL_ACCESS, user)])
        {
            bail!("the new file did not get the requested private permissions");
        }
        Ok(())
    }

    fn rename_by_handle(file: &fs::File, target: &Path) -> Result<()> {
        let name: Vec<u16> = target.as_os_str().encode_wide().collect();
        let header = std::mem::offset_of!(FILE_RENAME_INFO, FileName);
        let size = header + (name.len() + 1) * 2;
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let info = buffer.as_mut_ptr() as *mut FILE_RENAME_INFO;
        // SAFETY: `buffer` is zeroed, aligned and large enough for the header
        // and the name plus a NUL.
        unsafe {
            (*info).Anonymous.Flags =
                FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
            (*info).RootDirectory = null_mut();
            (*info).FileNameLength = (name.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                name.len(),
            );
        }
        // SAFETY: an open handle with DELETE access and a valid buffer.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle() as HANDLE,
                FileRenameInfoEx,
                info as *const _,
                size as u32,
            )
        } == 0
        {
            return Err(last_error("SetFileInformationByHandle(FileRenameInfoEx)"));
        }
        Ok(())
    }

    fn delete_by_handle(file: &fs::File) -> Result<()> {
        #[cfg(test)]
        if TEST_DELETE_FAILS.with(|flag| flag.get()) {
            bail!("injected");
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: an open handle with DELETE access and a valid struct.
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle() as HANDLE,
                FileDispositionInfo,
                &info as *const FILE_DISPOSITION_INFO as *const _,
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        } == 0
        {
            return Err(last_error(
                "SetFileInformationByHandle(FileDispositionInfo)",
            ));
        }
        Ok(())
    }

    /// Owner and DACL of an open handle.
    pub(crate) struct Security {
        owner: PSID,
        dacl: *mut ACL,
        descriptor: Local,
    }

    impl Security {
        pub(crate) fn of(file: &fs::File) -> Result<Self> {
            let mut owner = null_mut();
            let mut dacl = null_mut();
            let mut descriptor = null_mut();
            // SAFETY: an open handle with READ_CONTROL; the out pointers point
            // into `descriptor`, which is LocalAlloc'd and freed by `Local`.
            let status = unsafe {
                GetSecurityInfo(
                    file.as_raw_handle() as HANDLE,
                    SE_FILE_OBJECT,
                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                    &mut owner,
                    null_mut(),
                    &mut dacl,
                    null_mut(),
                    &mut descriptor,
                )
            };
            if status != 0 {
                return Err(
                    anyhow::Error::new(std::io::Error::from_raw_os_error(status as i32))
                        .context("GetSecurityInfo"),
                );
            }
            Ok(Self {
                owner,
                dacl,
                descriptor: Local(descriptor),
            })
        }

        pub(crate) fn owner_sid(&self) -> Result<String> {
            if self.owner.is_null() {
                bail!("no owner");
            }
            sid_string(self.owner)
        }

        pub(crate) fn protected(&self) -> bool {
            let mut control = 0u16;
            let mut revision = 0u32;
            // SAFETY: a valid descriptor from GetSecurityInfo.
            let ok = unsafe {
                GetSecurityDescriptorControl(self.descriptor.0, &mut control, &mut revision)
            };
            ok != 0 && control & SE_DACL_PROTECTED != 0
        }

        /// `(type, mask, sid)` of every ACE; `None` for a null DACL.
        pub(crate) fn aces(&self) -> Option<Vec<(u8, u32, String)>> {
            if self.dacl.is_null() {
                return None;
            }
            let mut size = ACL_SIZE_INFORMATION::default();
            // SAFETY: a valid ACL from GetSecurityInfo.
            if unsafe {
                GetAclInformation(
                    self.dacl,
                    (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            } == 0
            {
                return None;
            }
            let mut aces = Vec::new();
            for index in 0..size.AceCount {
                let mut ace = null_mut();
                // SAFETY: `index` < AceCount of a valid ACL.
                if unsafe { GetAce(self.dacl, index, &mut ace) } == 0 {
                    return None;
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { &*(ace as *const ACE_HEADER) };
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
                    aces.push((header.AceType, 0, String::new()));
                    continue;
                }
                // ACCESS_ALLOWED_ACE: header, mask, then the SID.
                // SAFETY: an allowed ACE has a u32 mask after the header and
                // the SID after the mask.
                let (mask, sid) = unsafe {
                    let mask_ptr = (ace as *const u8).add(std::mem::size_of::<ACE_HEADER>());
                    let mask = std::ptr::read_unaligned(mask_ptr as *const u32);
                    (mask, mask_ptr.add(4) as PSID)
                };
                aces.push((header.AceType, mask, sid_string(sid).unwrap_or_default()));
            }
            Some(aces)
        }

        /// Protected, with exactly one ACE: full access for `user`,
        /// inherited by files and directories inside (a state directory).
        pub(crate) fn is_private_inherited(&self, user: &str) -> bool {
            const OBJECT_AND_CONTAINER_INHERIT: u8 = 0x3;
            self.protected()
                && self.ace_entries().is_some_and(|aces| {
                    aces == [(
                        ACCESS_ALLOWED_ACE_TYPE,
                        OBJECT_AND_CONTAINER_INHERIT,
                        FILE_ALL_ACCESS,
                        user.to_string(),
                    )]
                })
        }

        /// Protected, and every ACE allows only `user`.
        pub(crate) fn is_private(&self, user: &str) -> bool {
            self.protected()
                && self.aces().is_some_and(|aces| {
                    aces.iter()
                        .all(|(kind, _, sid)| *kind == ACCESS_ALLOWED_ACE_TYPE && sid == user)
                })
        }
    }

    impl Security {
        /// `(type, flags, mask, sid)` of every ACE; `None` for a null DACL.
        /// Only allowed and denied ACEs carry a mask and a SID.
        pub(crate) fn ace_entries(&self) -> Option<Vec<(u8, u8, u32, String)>> {
            if self.dacl.is_null() {
                return None;
            }
            let mut size = ACL_SIZE_INFORMATION::default();
            // SAFETY: a valid ACL from GetSecurityInfo.
            if unsafe {
                GetAclInformation(
                    self.dacl,
                    (&mut size as *mut ACL_SIZE_INFORMATION).cast(),
                    std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            } == 0
            {
                return None;
            }
            let mut entries = Vec::new();
            for index in 0..size.AceCount {
                let mut ace = null_mut();
                // SAFETY: `index` < AceCount of a valid ACL.
                if unsafe { GetAce(self.dacl, index, &mut ace) } == 0 {
                    return None;
                }
                // SAFETY: every ACE starts with an ACE_HEADER.
                let header = unsafe { &*(ace as *const ACE_HEADER) };
                if header.AceType > ACCESS_DENIED_ACE_TYPE {
                    entries.push((header.AceType, header.AceFlags, 0, String::new()));
                    continue;
                }
                // ACCESS_ALLOWED_ACE / ACCESS_DENIED_ACE: header, mask, SID.
                // SAFETY: as in `aces`.
                let (mask, sid) = unsafe {
                    let mask_ptr = (ace as *const u8).add(std::mem::size_of::<ACE_HEADER>());
                    let mask = std::ptr::read_unaligned(mask_ptr as *const u32);
                    (mask, mask_ptr.add(4) as PSID)
                };
                entries.push((
                    header.AceType,
                    header.AceFlags,
                    mask,
                    sid_string(sid).unwrap_or_default(),
                ));
            }
            Some(entries)
        }
    }

    /// A security descriptor from SDDL (tests).
    #[cfg(test)]
    fn descriptor_from_sddl(sddl: &str) -> Local {
        let text = wide(OsStr::new(sddl));
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: a NUL-terminated SDDL; `descriptor` receives LocalAlloc'd memory.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        assert!(ok != 0, "{sddl}: {}", std::io::Error::last_os_error());
        Local(descriptor)
    }

    #[cfg(test)]
    impl Security {
        /// The owner and DACL of an SDDL string, as `Security::of` reads
        /// them from a handle (tests: any owner, no privilege needed).
        pub(crate) fn from_sddl(sddl: &str) -> Self {
            use windows_sys::Win32::Security::GetSecurityDescriptorOwner;
            let descriptor = descriptor_from_sddl(sddl);
            let mut owner = null_mut();
            let mut dacl = null_mut();
            let mut defaulted = 0;
            let mut present = 0;
            // SAFETY: a valid descriptor; the pointers point into it.
            unsafe {
                assert!(GetSecurityDescriptorOwner(descriptor.0, &mut owner, &mut defaulted) != 0);
                assert!(
                    GetSecurityDescriptorDacl(
                        descriptor.0,
                        &mut present,
                        &mut dacl,
                        &mut defaulted
                    ) != 0
                );
            }
            Self {
                owner,
                dacl,
                descriptor,
            }
        }
    }

    /// Creates `dir` with the security descriptor `sddl`, the way another
    /// program would (tests).
    #[cfg(test)]
    pub(crate) fn create_directory_with_sddl(dir: &Path, sddl: &str) {
        try_create_directory_with_sddl(dir, sddl)
            .unwrap_or_else(|error| panic!("{}: {error}", dir.display()));
    }

    /// [`create_directory_with_sddl`], failing instead of panicking (an
    /// owner the token may not name is `ERROR_INVALID_OWNER`).
    #[cfg(test)]
    pub(crate) fn try_create_directory_with_sddl(dir: &Path, sddl: &str) -> std::io::Result<()> {
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
        let descriptor = descriptor_from_sddl(sddl);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let name = wide(dir.as_os_str());
        // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES.
        if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    /// Creates the file `path` with the security descriptor `sddl` and
    /// writes `data` (tests).
    #[cfg(test)]
    pub(crate) fn try_create_file_with_sddl(
        path: &Path,
        sddl: &str,
        data: &[u8],
    ) -> std::io::Result<()> {
        let descriptor = descriptor_from_sddl(sddl);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let name = wide(path.as_os_str());
        // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES.
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_WRITE,
                0,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: a handle just opened; the File closes it once.
        let mut file = unsafe { fs::File::from_raw_handle(handle as RawHandle) };
        file.write_all(data)
    }

    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;
    use super::{ADMINISTRATORS_SID, SYSTEM_SID};
    /// OWNER RIGHTS: "a group that represents the current owner of the
    /// object" ([MS-DTYP] 2.4.2.4). An effective allow entry for it grants
    /// its rights to the object's owner and to nobody else (it also takes
    /// away the owner's implicit READ_CONTROL and WRITE_DAC). Python 3.12.4+
    /// `os.mkdir(path, 0o700)` gives a directory exactly such an entry.
    const OWNER_RIGHTS_SID: &str = "S-1-3-4";

    /// Who an allow entry for `sid` grants its rights to: the owner for
    /// OWNER RIGHTS (checked by the owner rules; a foreign owner is refused
    /// on its own), otherwise `sid` itself. CREATOR OWNER (S-1-3-0) is not
    /// mapped: it only stands for the creator in an inherit-only entry
    /// (ignored), and is never in a token.
    fn grantee<'a>(sid: &'a str, owner: &'a str) -> &'a str {
        if sid == OWNER_RIGHTS_SID { owner } else { sid }
    }
    /// Rights that let a principal change, rename, replace or delete a
    /// directory or its entries.
    const WRITE_RIGHTS: u32 = 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100 // FILE_WRITE_ATTRIBUTES
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000 // GENERIC_ALL
        | 0x4000_0000; // GENERIC_WRITE

    fn open_directory(dir: &Path) -> Result<fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(dir)
            .with_context(|| format!("failed to open {}", dir.display()))
    }

    /// Only this user, SYSTEM and Administrators may write, rename or
    /// delete in `dir` (its owner too: an owner can change the DACL).
    /// Anything that cannot be read or recognized is a refusal. Does not
    /// suggest a destructive ACL reset (callers may pass user homes or
    /// ancestor directories).
    pub(crate) fn verify_directory_writers(dir: &Path) -> Result<()> {
        verify_directory_writers_mode(dir, false)
    }

    /// Like [`verify_directory_writers`], for a dedicated application state
    /// directory (such as `~/.aitp` or `~/.aitp/environments/<id>`): when
    /// owned by a trusted account with extra writers, includes a copyable
    /// DACL reset command.
    pub(crate) fn verify_state_directory_writers(dir: &Path) -> Result<()> {
        verify_directory_writers_mode(dir, true)
    }

    fn verify_directory_writers_mode(dir: &Path, suggest_reset: bool) -> Result<()> {
        let handle = open_directory(dir)?;
        if !handle.metadata()?.is_dir() {
            bail!("{} is not a directory", dir.display());
        }
        verify_handle_writers(&handle, dir, suggest_reset)
    }

    /// Who besides this user, SYSTEM and Administrators may change a
    /// routing input (read-only).
    #[derive(Debug, PartialEq, Eq)]
    pub(crate) enum WriterCheck {
        /// Not there (only `NotFound` counts).
        Missing,
        Fine,
        Untrusted {
            /// The owner, when it is not a trusted account.
            owner: Option<String>,
            /// The SIDs of allow entries granting write rights to an
            /// untrusted account, as written in the entry (OWNER RIGHTS
            /// stays S-1-3-4: it is here only when `owner` is set, and
            /// the owner, not the entry, is what the user has to fix).
            writers: Vec<String>,
            /// An entry of a kind this check does not read.
            unchecked: bool,
        },
    }

    /// [`WriterCheck`] of a file or directory; an error is "unknown",
    /// never "missing".
    pub(crate) fn writer_check(path: &Path) -> std::io::Result<WriterCheck> {
        let handle = match open_directory_io(path) {
            Ok(handle) => handle,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(WriterCheck::Missing);
            }
            Err(error) => return Err(error),
        };
        let other = |error: anyhow::Error| std::io::Error::other(format!("{error:#}"));
        let security = Security::of(&handle).map_err(other)?;
        let user = process_user_sid().map_err(other)?;
        writers_of(&security, &user).map_err(other)
    }

    /// [`writer_check`] of an owner and DACL, for the process user `user`.
    pub(crate) fn writers_of(security: &Security, user: &str) -> Result<WriterCheck> {
        let trusted = |sid: &str| super::trusted_writer(sid, user);
        let owner = security.owner_sid()?;
        let entries = security.ace_entries().context("no access list")?;
        let mut writers = Vec::new();
        let mut unchecked = false;
        for (kind, flags, mask, sid) in entries {
            match kind {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    if flags & INHERIT_ONLY_ACE == 0
                        && mask & WRITE_RIGHTS != 0
                        && !trusted(grantee(&sid, &owner))
                        && !writers.contains(&sid)
                    {
                        writers.push(sid);
                    }
                }
                _ => unchecked = true,
            }
        }
        let owner = (!trusted(&owner)).then_some(owner);
        Ok(if owner.is_none() && writers.is_empty() && !unchecked {
            WriterCheck::Fine
        } else {
            WriterCheck::Untrusted {
                owner,
                writers,
                unchecked,
            }
        })
    }

    fn open_directory_io(path: &Path) -> std::io::Result<fs::File> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
        fs::OpenOptions::new()
            .access_mode(READ_CONTROL)
            .share_mode(SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
    }

    fn verify_handle_writers(handle: &fs::File, dir: &Path, suggest_reset: bool) -> Result<()> {
        let security = Security::of(handle)?;
        let user = process_user_sid()?;
        check_writers_with_fix(&security, &user, dir, suggest_reset)
    }

    /// Local machine SAM account domain SID (`S-1-5-21-<a>-<b>-<c>`),
    /// resolved once from the local computer name with no domain controller
    /// traffic.
    pub(crate) fn local_machine_sid() -> Option<&'static str> {
        static MACHINE_SID: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        MACHINE_SID
            .get_or_init(|| {
                use windows_sys::Win32::Security::{
                    LookupAccountNameW, SID_NAME_USE, SidTypeDomain,
                };
                use windows_sys::Win32::System::SystemInformation::{
                    ComputerNameNetBIOS, GetComputerNameExW,
                };
                let mut name = [0u16; 256];
                let mut len = name.len() as u32;
                if unsafe { GetComputerNameExW(ComputerNameNetBIOS, name.as_mut_ptr(), &mut len) }
                    == 0
                    || len == 0
                {
                    return None;
                }
                let mut sid_len: u32 = 0;
                let mut domain_len: u32 = 0;
                let mut use_kind: SID_NAME_USE = 0;
                unsafe {
                    LookupAccountNameW(
                        std::ptr::null(),
                        name.as_ptr(),
                        std::ptr::null_mut(),
                        &mut sid_len,
                        std::ptr::null_mut(),
                        &mut domain_len,
                        &mut use_kind,
                    );
                }
                if sid_len == 0 || sid_len > 256 || domain_len > 512 {
                    return None;
                }
                let mut sid_buf = vec![0u8; sid_len as usize];
                let mut domain_buf = vec![0u16; domain_len.max(1) as usize];
                let mut domain_cap = domain_buf.len() as u32;
                let ok = unsafe {
                    LookupAccountNameW(
                        std::ptr::null(),
                        name.as_ptr(),
                        sid_buf.as_mut_ptr().cast(),
                        &mut sid_len,
                        domain_buf.as_mut_ptr(),
                        &mut domain_cap,
                        &mut use_kind,
                    )
                };
                if ok == 0 || use_kind != SidTypeDomain {
                    return None;
                }
                sid_string(sid_buf.as_mut_ptr().cast()).ok()
            })
            .as_deref()
    }

    /// Best-effort local account name lookup for a SID string; returns `None`
    /// on any error or unmapped SID.
    pub(crate) fn lookup_account_name(sid: &str) -> Option<String> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
        let wide: Vec<u16> = sid.encode_utf16().chain(std::iter::once(0)).collect();
        let mut psid: PSID = std::ptr::null_mut();
        if unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut psid) } == 0 || psid.is_null() {
            return None;
        }
        struct SidGuard(PSID);
        impl Drop for SidGuard {
            fn drop(&mut self) {
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
        let _guard = SidGuard(psid);
        let mut name_len: u32 = 0;
        let mut domain_len: u32 = 0;
        let mut use_kind: SID_NAME_USE = 0;
        unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                psid,
                std::ptr::null_mut(),
                &mut name_len,
                std::ptr::null_mut(),
                &mut domain_len,
                &mut use_kind,
            );
        }
        if name_len == 0 || name_len > 512 || domain_len > 512 {
            return None;
        }
        let mut name = vec![0u16; name_len as usize];
        let mut domain = vec![0u16; domain_len.max(1) as usize];
        let mut domain_cap = domain.len() as u32;
        let ok = unsafe {
            LookupAccountSidW(
                std::ptr::null(),
                psid,
                name.as_mut_ptr(),
                &mut name_len,
                domain.as_mut_ptr(),
                &mut domain_cap,
                &mut use_kind,
            )
        };
        if ok == 0 || name_len == 0 {
            return None;
        }
        let raw = String::from_utf16_lossy(&name[..name_len as usize]);
        let trimmed = raw.trim_end_matches('\0');
        (!trimmed.is_empty()).then(|| super::printable(trimmed))
    }

    /// [`verify_directory_writers`] of an owner and DACL, for the process
    /// user `user`.
    #[cfg(test)]
    pub(crate) fn check_writers(security: &Security, user: &str, dir: &Path) -> Result<()> {
        check_writers_with_fix(security, user, dir, false)
    }

    pub(crate) fn check_writers_with_fix(
        security: &Security,
        user: &str,
        dir: &Path,
        suggest_reset: bool,
    ) -> Result<()> {
        let trusted = |sid: &str| super::trusted_writer(sid, user);
        let owner = security.owner_sid()?;
        if !trusted(&owner) {
            bail!(
                "{} is owned by another account ({})",
                dir.display(),
                super::account_shown_local(&owner)
            );
        }
        let entries = security
            .ace_entries()
            .with_context(|| format!("{} has no access list", dir.display()))?;
        let mut writers = Vec::new();
        let mut unchecked = false;
        for (kind, flags, mask, sid) in entries {
            match kind {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    if flags & INHERIT_ONLY_ACE == 0
                        && mask & WRITE_RIGHTS != 0
                        && !trusted(grantee(&sid, &owner))
                        && !writers.contains(&sid)
                    {
                        writers.push(sid);
                    }
                }
                _ => unchecked = true,
            }
        }
        if !writers.is_empty() {
            let shown: Vec<String> = writers
                .iter()
                .map(|sid| super::account_shown_local(sid))
                .collect();
            let base = if shown.len() == 1 {
                format!(
                    "another account ({}) may change {}",
                    shown[0],
                    dir.display()
                )
            } else {
                format!(
                    "other accounts ({}) may change {}",
                    shown.join(", "),
                    dir.display()
                )
            };
            if suggest_reset && let Some(fix) = super::windows_directory_fix_command(dir, user) {
                bail!("{base}; to fix (in cmd.exe), run: {fix}");
            }
            bail!("{base}");
        }
        if unchecked {
            bail!("{} has an access entry that is not checked", dir.display());
        }
        Ok(())
    }

    /// NT SERVICE\\TrustedInstaller (owns the system drive's root).
    const TRUSTED_INSTALLER_SID: &str =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    /// Rights that let a principal delete, rename or re-permission a
    /// directory, or delete or rename its entries.
    const REPLACE_RIGHTS: u32 = 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x1000_0000; // GENERIC_ALL

    /// A directory above the state directory: no account other than this
    /// user, SYSTEM, Administrators and TrustedInstaller may delete,
    /// rename or re-permission it, or delete or rename its entries.
    pub(crate) fn verify_directory_not_replaceable(dir: &Path) -> Result<()> {
        let handle = open_directory(dir)?;
        let security = Security::of(&handle)?;
        let user = process_user_sid()?;
        check_not_replaceable(&security, &user, dir)
    }

    /// [`verify_directory_not_replaceable`] of an owner and DACL, for the
    /// process user `user`.
    pub(crate) fn check_not_replaceable(security: &Security, user: &str, dir: &Path) -> Result<()> {
        let trusted = |sid: &str| {
            sid == user
                || sid == SYSTEM_SID
                || sid == ADMINISTRATORS_SID
                || sid == TRUSTED_INSTALLER_SID
        };
        let owner = security.owner_sid()?;
        if !trusted(&owner) {
            bail!(
                "{} is owned by another account ({})",
                dir.display(),
                super::account_shown_local(&owner)
            );
        }
        let entries = security
            .ace_entries()
            .with_context(|| format!("{} has no access list", dir.display()))?;
        for (kind, flags, mask, sid) in entries {
            match kind {
                ACCESS_DENIED_ACE_TYPE => {}
                ACCESS_ALLOWED_ACE_TYPE => {
                    if flags & INHERIT_ONLY_ACE == 0
                        && mask & REPLACE_RIGHTS != 0
                        && !trusted(grantee(&sid, &owner))
                    {
                        bail!(
                            "another account ({}) may replace {}",
                            super::account_shown_local(&sid),
                            dir.display()
                        );
                    }
                }
                _ => bail!("{} has an access entry that is not checked", dir.display()),
            }
        }
        Ok(())
    }

    /// Creates `dir` with the private descriptor (owner = user, one
    /// full-access ACE for the user, protected) and checks it back.
    pub(crate) fn create_private_directory(dir: &Path) -> Result<()> {
        let created = create_directory_with(dir, PrivateDescriptor::new()?, |security, user| {
            security.is_private(user)
        });
        if created.as_ref().is_err_and(|failure| failure.created) {
            let _ = fs::remove_dir(dir);
        }
        created.map_err(|failure| failure.error)
    }

    /// Best effort ([`super::create_state_dir`]): every missing directory
    /// of `directory`, outermost first, created with the inherited private
    /// descriptor and checked back. Stops at the first one that cannot be
    /// created or confirmed that way; the caller then creates what is still
    /// missing as before. A directory created here whose permissions could
    /// not be confirmed (a drive without file permissions) is kept as it
    /// is: another process may already be using it, and it is no worse than
    /// the plain creation. Never opens a directory that existed before.
    pub(crate) fn create_state_directories(directory: &Path) {
        let mut missing = Vec::new();
        for ancestor in directory.ancestors() {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            match fs::symlink_metadata(ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    missing.push(ancestor);
                }
                Err(_) => return,
            }
        }
        for dir in missing.into_iter().rev() {
            let Ok(descriptor) = PrivateDescriptor::inherited() else {
                return;
            };
            if create_directory_with(dir, descriptor, |security, user| {
                security.is_private_inherited(user)
            })
            .is_err()
            {
                return;
            }
        }
    }

    /// Why [`create_directory_with`] failed; `created` when the directory
    /// was created but its descriptor could not be confirmed.
    struct CreateFailure {
        error: anyhow::Error,
        created: bool,
    }

    /// Creates `dir` with `descriptor`, then checks owner = user, a volume
    /// that keeps permissions and `check` on the result.
    fn create_directory_with(
        dir: &Path,
        descriptor: PrivateDescriptor,
        check: fn(&Security, &str) -> bool,
    ) -> std::result::Result<(), CreateFailure> {
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.as_ptr(),
            bInheritHandle: 0,
        };
        let name = wide(dir.as_os_str());
        // SAFETY: a NUL-terminated path and a valid SECURITY_ATTRIBUTES.
        if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
            return Err(CreateFailure {
                error: last_error("CreateDirectoryW")
                    .context(format!("failed to create {}", dir.display())),
                created: false,
            });
        }
        (|| -> Result<()> {
            let handle = open_directory(dir)?;
            if volume_flags(&handle)? & FILE_PERSISTENT_ACLS == 0 {
                bail!("this drive does not keep file permissions");
            }
            let user = process_user_sid()?;
            let security = Security::of(&handle)?;
            if security.owner_sid()? != user || !check(&security, &user) {
                bail!("{} did not get private permissions", dir.display());
            }
            Ok(())
        })()
        .map_err(|error| CreateFailure {
            error,
            created: true,
        })
    }

    /// `ShellExecuteW("open", path)`: the default handler of the file,
    /// without a command interpreter.
    pub(crate) fn shell_open(path: &Path) -> Result<()> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let verb = wide(OsStr::new("open"));
        let file = wide(path.as_os_str());
        // SAFETY: NUL-terminated strings; no parameters or directory.
        let result = unsafe {
            ShellExecuteW(
                null_mut(),
                verb.as_ptr(),
                file.as_ptr(),
                null(),
                null(),
                1, // SW_SHOWNORMAL
            )
        };
        if (result as isize) <= 32 {
            bail!("ShellExecuteW failed ({})", result as isize);
        }
        Ok(())
    }

    /// Replaces the DACL of an open handle (WRITE_DAC) with the private one.
    pub(crate) fn make_private(file: &fs::File) -> Result<()> {
        let descriptor = PrivateDescriptor::new()?;
        let dacl = descriptor.dacl()?;
        // SAFETY: an open handle with WRITE_DAC and a valid ACL.
        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                dacl,
                null(),
            )
        };
        if status != 0 {
            return Err(
                anyhow::Error::new(std::io::Error::from_raw_os_error(status as i32))
                    .context("SetSecurityInfo"),
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    #[test]
    fn windows_build_gate_threshold() {
        let error = require_windows_build(15063).unwrap_err().to_string();
        assert!(
            error.ends_with("needs Windows 10 version 1709 or later to store provider keys safely"),
            "{error}"
        );
        require_windows_build(16299).unwrap();
        require_windows_build(26100).unwrap();
    }

    /// A refusal names the account: its SID, with the name of a
    /// well-known one; any other SID as it is.
    #[test]
    fn refused_accounts_are_shown_by_sid_and_known_name() {
        assert_eq!(account_shown("S-1-5-32-545"), "S-1-5-32-545 Users");
        assert_eq!(account_shown("S-1-1-0"), "S-1-1-0 Everyone");
        assert_eq!(account_shown("S-1-5-11"), "S-1-5-11 Authenticated Users");
        assert_eq!(account_shown("S-1-5-21-1-2-3-1001"), "S-1-5-21-1-2-3-1001");
    }

    #[test]
    fn sid_in_local_machine_authority_matches_only_local_rids() {
        let machine = "S-1-5-21-3199846150-2332124317-1837830054";
        assert!(sid_in_local_machine_authority(
            "S-1-5-21-3199846150-2332124317-1837830054-1006",
            machine
        ));
        assert!(!sid_in_local_machine_authority(
            "S-1-5-21-562259608-3021853876-1099231182-2676971411",
            machine
        ));
        assert!(!sid_in_local_machine_authority(machine, machine));
        assert!(!sid_in_local_machine_authority(
            "S-1-5-21-3199846150-2332124317-1837830054-1006-1",
            machine
        ));
        assert!(!sid_in_local_machine_authority("S-1-5-32-545", machine));
    }

    #[test]
    fn windows_directory_fix_command_quotes_safely_and_never_takes_ownership() {
        let user = "S-1-5-21-1-2-3-1001";
        let cmd = windows_directory_fix_command(Path::new(r"C:\Users\u\.aitp"), user).unwrap();
        assert!(
            cmd.starts_with("powershell -NoProfile -Command \""),
            "{cmd}"
        );
        assert!(cmd.contains(r"C:\Users\u\.aitp"), "{cmd}");
        assert!(cmd.contains(user), "{cmd}");
        assert!(cmd.contains("S-1-5-18"), "{cmd}");
        assert!(cmd.contains("S-1-5-32-544"), "{cmd}");
        assert!(!cmd.contains("takeown"), "{cmd}");
        assert!(!cmd.contains("%USERNAME%"), "{cmd}");
        // Single quotes in paths are doubled for PowerShell single-quoted strings.
        let quoted =
            windows_directory_fix_command(Path::new(r"C:\Users\o'neil\.aitp"), user).unwrap();
        assert!(quoted.contains(r"C:\Users\o''neil\.aitp"), "{quoted}");
        // PowerShell Unicode smart quotes, `%`, `"`, control chars and invalid SIDs return None.
        assert!(
            windows_directory_fix_command(Path::new("C:\\Users\\O\u{2019}Neil\\.aitp"), user)
                .is_none()
        );
        assert!(
            windows_directory_fix_command(Path::new("C:\\Users\\O\u{2018}Neil\\.aitp"), user)
                .is_none()
        );
        assert!(
            windows_directory_fix_command(Path::new("C:\\Users\\O\u{201c}Neil\\.aitp"), user)
                .is_none()
        );
        assert!(windows_directory_fix_command(Path::new(r"C:\Users\%TEMP%\.aitp"), user).is_none());
        assert!(windows_directory_fix_command(Path::new("C:\\Users\\a\"b\\.aitp"), user).is_none());
        assert!(windows_directory_fix_command(Path::new("C:\\Users\\a\nb\\.aitp"), user).is_none());
        assert!(
            windows_directory_fix_command(Path::new(r"C:\Users\u\.aitp"), "S-1-5'; calc").is_none()
        );
    }

    /// Windows owners and writers of a state directory: this user, SYSTEM
    /// and Administrators (what an elevated install leaves) only, as 0.2.1
    /// accepted them. Pure SID classification, so it runs on every
    /// platform; the descriptor reading around it runs on Windows CI.
    #[test]
    fn trusted_writers_are_this_user_system_and_administrators() {
        let user = "S-1-5-21-1-2-3-1001";
        for sid in [user, "S-1-5-18", "S-1-5-32-544"] {
            assert!(trusted_writer(sid, user), "{sid}");
        }
        for sid in [
            "S-1-5-21-1-2-3-1002",  // another user
            "S-1-5-21-1-2-3-10010", // a prefix of it is not it
            "S-1-5-32-545",         // Users
            "S-1-5-11",             // Authenticated Users
            "S-1-1-0",              // Everyone
            "S-1-3-4",              // OWNER RIGHTS (stands for the owner)
            "S-1-3-0",              // CREATOR OWNER
            "S-1-5-19",             // LOCAL SERVICE
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", // TrustedInstaller
            "",
        ] {
            assert!(!trusted_writer(sid, user), "{sid}");
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_files_are_0600_and_checked_through_one_descriptor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        write(&path, b"{}").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A readable-by-others file is fixed (with a warning) and read.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        match read(&path, 16) {
            PrivateRead::Bytes { bytes, fixed_mode } => {
                assert_eq!(bytes, b"{}");
                assert!(fixed_mode);
            }
            _ => panic!("expected bytes"),
        }
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A symlink and a directory are refused; a missing file is Missing.
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(matches!(read(&link, 16), PrivateRead::Unreadable(reason) if reason == "symlink"));
        assert!(matches!(read(dir.path(), 16), PrivateRead::Unreadable(_)));
        assert!(matches!(
            read(&dir.path().join("absent"), 16),
            PrivateRead::Missing
        ));
        // At most cap + 1 bytes.
        write(&path, &[b'x'; 64]).unwrap();
        match read(&path, 8) {
            PrivateRead::Bytes { bytes, .. } => assert_eq!(bytes.len(), 9),
            _ => panic!("expected bytes"),
        }
        // A private copy is 0600 whatever the source mode.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        backup(&path, "t1").unwrap();
        let copy = dir.path().join("store.json.bak-t1");
        assert_eq!(
            fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Another owner is refused (pretending to be uid 4242).
        TEST_OWNER.with(|owner| owner.set(Some(4242)));
        let foreign = read(&path, 64);
        let owned = read_owned(&path);
        TEST_OWNER.with(|owner| owner.set(None));
        assert!(matches!(foreign, PrivateRead::Unreadable(reason) if reason == "foreign_owner"));
        let error = owned.unwrap_err().to_string();
        assert!(error.contains("owned by another user"), "{error}");
    }

    #[test]
    fn temporary_file_is_private_from_creation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.json");
        let seen = std::rc::Rc::new(std::cell::Cell::new(0u32));
        let record = seen.clone();
        AFTER_CREATE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |temporary: &Path| {
                record.set(fs::metadata(temporary).unwrap().permissions().mode() & 0o777);
            }))
        });
        let result = write(&path, b"{}");
        AFTER_CREATE.with(|hook| *hook.borrow_mut() = None);
        result.unwrap();
        assert_eq!(seen.get(), 0o600);
    }

    #[test]
    fn lock_and_backup_sources_do_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        // providers.lock as a link to a file that does not exist yet: the
        // open refuses and nothing is created at the target.
        let lock = dir.path().join("providers.lock");
        let lock_target = outside.join("created");
        std::os::unix::fs::symlink(&lock_target, &lock).unwrap();
        let error = open_lock(&lock).unwrap_err().to_string();
        assert!(error.contains("symbolic link"), "{error}");
        assert!(!lock_target.exists());
        // A link to an existing file is refused too.
        fs::write(&lock_target, b"").unwrap();
        assert!(open_lock(&lock).is_err());
        // A regular lock file opens.
        let regular = dir.path().join("other.lock");
        open_lock(&regular).unwrap();
        assert_eq!(
            fs::metadata(&regular).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // A backup source that is a link is not followed: no copy, the
        // target unchanged.
        let secret = outside.join("secret");
        fs::write(&secret, b"other").unwrap();
        let settings = dir.path().join("settings.json");
        std::os::unix::fs::symlink(&secret, &settings).unwrap();
        assert!(!copy(&settings, &dir.path().join("copy")).unwrap());
        backup(&settings, "t2").unwrap();
        assert!(!dir.path().join("settings.json.bak-t2").exists());
        assert!(!dir.path().join("copy").exists());
        assert_eq!(fs::read(&secret).unwrap(), b"other");
        // A FIFO is refused without blocking.
        let fifo = dir.path().join("fifo");
        let name = std::ffi::CString::new(fifo.to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        assert!(copy(&fifo, &dir.path().join("copy")).is_err());
        assert!(read_owned(&fifo).is_err());
    }

    #[test]
    fn untrusted_directories() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("store");
        // Missing: fine (created by the first writer).
        check_directory(&store).unwrap();
        fs::create_dir(&store).unwrap();
        // Group/other write access is removed (read access is kept).
        fs::set_permissions(&store, fs::Permissions::from_mode(0o777)).unwrap();
        check_directory(&store).unwrap();
        assert_eq!(
            fs::metadata(&store).unwrap().permissions().mode() & 0o777,
            0o755
        );
        // Owned by another user: refused, nothing changed.
        TEST_OWNER.with(|owner| owner.set(Some(4242)));
        let refused = check_directory(&store);
        TEST_OWNER.with(|owner| owner.set(None));
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("owned by another user"), "{error}");
        // A file is not a directory.
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        assert!(check_directory(&file).is_err());
        // A symbolic link to a directory is refused, and its target is not
        // touched.
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o777)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = check_directory(&link).unwrap_err().to_string();
        assert!(error.contains("symbolic link"), "{error}");
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o777
        );
    }

    #[test]
    fn own_directories_are_created_and_narrowed_to_0700() {
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        // Every directory created is 0700; an existing parent is kept.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let nested = dir.path().join("root").join("environments").join("e");
        create_dir_all(&nested).unwrap();
        assert_eq!(mode(dir.path()), 0o755);
        for path in [
            dir.path().join("root"),
            dir.path().join("root/environments"),
            nested.clone(),
        ] {
            assert_eq!(mode(&path), 0o700, "{}", path.display());
        }
        // A private file's missing directory is created 0700.
        write(&dir.path().join("fresh").join("store.json"), b"{}").unwrap();
        assert_eq!(mode(&dir.path().join("fresh")), 0o700);
        // An existing directory of this user is narrowed.
        let state = dir.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        narrow_own_directory(&state).unwrap();
        assert_eq!(mode(&state), 0o700);
        // Another user's directory and a missing directory: nothing to do.
        fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
        TEST_OWNER.with(|owner| owner.set(Some(4242)));
        let foreign = narrow_own_directory(&state);
        TEST_OWNER.with(|owner| owner.set(None));
        foreign.unwrap();
        assert_eq!(mode(&state), 0o755);
        // A link is left as it is (and its target), with an error naming
        // it (the caller's warning); a file too.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&state, &link).unwrap();
        let error = format!("{:#}", narrow_own_directory(&link).unwrap_err());
        assert!(error.contains(&link.display().to_string()), "{error}");
        assert_eq!(mode(&state), 0o755);
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        let error = format!("{:#}", narrow_own_directory(&file).unwrap_err());
        assert!(error.contains(&file.display().to_string()), "{error}");
        narrow_own_directory(&dir.path().join("absent")).unwrap();
    }

    /// State directories, in every distribution: each one created is 0700,
    /// one that exists (or a link to one) keeps its mode, and the call
    /// fails exactly where `fs::create_dir_all` fails.
    #[test]
    fn state_directories_are_created_0700_and_existing_ones_are_kept() {
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let nested = dir.path().join("home").join("environments").join("e");
        create_state_dir(&nested).unwrap();
        assert_eq!(mode(dir.path()), 0o755);
        for path in [
            dir.path().join("home"),
            dir.path().join("home/environments"),
            nested.clone(),
        ] {
            assert_eq!(mode(&path), 0o700, "{}", path.display());
        }
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
        create_state_dir(&existing).unwrap();
        assert_eq!(mode(&existing), 0o755);
        create_state_dir(&existing.join("new")).unwrap();
        assert_eq!(mode(&existing), 0o755);
        assert_eq!(mode(&existing.join("new")), 0o700);
        // Another user's existing directory is not touched either.
        fs::set_permissions(&existing, fs::Permissions::from_mode(0o775)).unwrap();
        TEST_OWNER.with(|owner| owner.set(Some(4242)));
        let foreign = create_state_dir(&existing);
        TEST_OWNER.with(|owner| owner.set(None));
        foreign.unwrap();
        assert_eq!(mode(&existing), 0o775);
        // A link to a directory is used as it is; its target keeps its mode.
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&existing, &link).unwrap();
        create_state_dir(&link).unwrap();
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(mode(&existing), 0o775);
        // Failures are those of `fs::create_dir_all`: a file in the way,
        // below a file, a dangling link.
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        let dangling = dir.path().join("dangling");
        std::os::unix::fs::symlink(dir.path().join("gone"), &dangling).unwrap();
        for path in [file.clone(), file.join("child"), dangling.clone()] {
            let ours = create_state_dir(&path).unwrap_err().kind();
            let before = fs::create_dir_all(&path).unwrap_err().kind();
            assert_eq!(ours, before, "{}", path.display());
        }
    }

    #[test]
    fn other_owner_kinds_and_confirmed_fixes() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        fs::create_dir(&home).unwrap();
        let path = home.join("config.json");
        fs::write(&path, b"{}").unwrap();
        assert_eq!(other_owner(&path, None), None);
        assert_eq!(other_owner(&home.join("absent"), None), None);
        let real = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&path).unwrap().uid()
        };
        let pretend = |at: &Path, user_home: Option<&Path>, known: Option<u32>| {
            TEST_OWNER.with(|owner| owner.set(Some(4242)));
            TEST_HOME.with(|home| *home.borrow_mut() = user_home.map(Path::to_path_buf));
            let other = other_owner(at, known);
            TEST_HOME.with(|home| *home.borrow_mut() = None);
            TEST_OWNER.with(|owner| owner.set(None));
            other
        };
        let canonical = |path: &Path| {
            fs::canonicalize(path)
                .unwrap()
                .to_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(unix_account(0), "root (uid 0)");
        assert_eq!(unix_account(3_999_999_999), "uid 3999999999");
        // The owner a refused handle reported is used, not a path lookup.
        let other = pretend(&path, None, Some(4343)).unwrap();
        assert_eq!(
            (other.owner.as_str(), other.kind),
            ("uid 4343", OwnerKind::User)
        );
        if real != 0 {
            // Another (non-root) user's file: nothing offered.
            let other = pretend(&path, Some(dir.path()), None).unwrap();
            assert_eq!(other.kind, OwnerKind::User, "{other:?}");
            assert_eq!(other.fix, None);
            return;
        }
        // As root the owners can be arranged.
        let chown =
            |path: &Path, uid: u32| std::os::unix::fs::chown(path, Some(uid), None).unwrap();
        chown(&home, 4242);
        chown(&path, 0);
        // Root's file in this user's directory inside the home: the file,
        // and only the file, is offered back.
        let other = pretend(&path, Some(dir.path()), None).unwrap();
        assert_eq!(
            other,
            OtherOwner {
                owner: "root (uid 0)".to_string(),
                kind: OwnerKind::Privileged,
                directory: false,
                file_known: true,
                fix: Some(vec![canonical(&path)]),
            }
        );
        // Outside the home (a brand home elsewhere): a system account's.
        let other = pretend(&path, Some(&dir.path().join("elsewhere")), None).unwrap();
        assert_eq!((other.kind, other.fix.clone()), (OwnerKind::System, None));
        // Root's directory too: both named, not recursive; the directory
        // must lie strictly inside the home.
        chown(&home, 0);
        let other = pretend(&path, Some(dir.path()), None).unwrap();
        assert_eq!(other.kind, OwnerKind::Privileged);
        assert!(other.directory && other.file_known);
        assert_eq!(other.fix, Some(vec![canonical(&home), canonical(&path)]));
        let other = pretend(&path, Some(&home), None).unwrap();
        assert_eq!((other.kind, other.fix.clone()), (OwnerKind::System, None));
        // Another user's file in that root directory: that user's.
        chown(&path, 4343);
        let other = pretend(&path, Some(dir.path()), None).unwrap();
        assert_eq!(
            (other.owner.as_str(), other.kind),
            ("uid 4343", OwnerKind::User)
        );
        // Root's file in another user's directory: a system account's.
        chown(&home, 4343);
        chown(&path, 0);
        let other = pretend(&path, Some(dir.path()), None).unwrap();
        assert_eq!((other.kind, other.fix.clone()), (OwnerKind::System, None));
        // The owner a refused handle reported was root, but the object at
        // the path is not (any more): named, but no command.
        chown(&home, 4242);
        chown(&path, 4343);
        let other = pretend(&path, Some(dir.path()), Some(0)).unwrap();
        assert_eq!(
            (other.kind, other.fix.clone()),
            (OwnerKind::Privileged, None)
        );
        chown(&path, 0);
        // A brand home outside the home whose config.json links into it:
        // a system account's, no command.
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        chown(&outside, 4242);
        let link = outside.join("config.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let other = pretend(&link, Some(&home), None).unwrap();
        assert_eq!((other.kind, other.fix.clone()), (OwnerKind::System, None));
        // A path with a bidirectional control character: no command.
        let bidi = home.join("a\u{202e}b");
        fs::create_dir(&bidi).unwrap();
        chown(&bidi, 4242);
        let file = bidi.join("config.json");
        fs::write(&file, b"{}").unwrap();
        chown(&file, 0);
        let other = pretend(&file, Some(dir.path()), None).unwrap();
        assert_eq!(
            (other.kind, other.fix.clone()),
            (OwnerKind::Privileged, None)
        );
        assert_eq!(printable("a\u{202e}b\n"), "a\\u{202e}b\\u{a}");
        // A path that cannot be written out exactly: no command.
        use std::os::unix::ffi::OsStrExt;
        let odd = home.join(std::ffi::OsStr::from_bytes(b"\xff"));
        fs::create_dir(&odd).unwrap();
        chown(&odd, 4242);
        let file = odd.join("config.json");
        fs::write(&file, b"{}").unwrap();
        chown(&file, 0);
        let other = pretend(&file, Some(dir.path()), None).unwrap();
        assert_eq!(
            (other.kind, other.fix.clone()),
            (OwnerKind::Privileged, None)
        );
    }
}

#[cfg(all(test, unix))]
mod write_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn private_write_never_follows_or_widens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        // An existing wide file is replaced by a 0600 one (not chmod'ed by
        // path after the rename).
        fs::write(&path, b"old").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        write(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A symlink at the target is replaced, its target untouched.
        let outside = dir.path().join("outside");
        fs::write(&outside, b"keep").unwrap();
        let link = dir.path().join("link.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        write(&link, b"x").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        assert!(
            !fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // No temporary file is left.
        let left: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with('.'))
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }
}

#[cfg(all(test, windows))]
pub(crate) mod windows_tests {
    use super::windows::{Security, TEST_BUILD, TEST_USER, process_user_sid};
    use super::*;

    /// Owner = this user, protected, exactly one full-access ACE for the
    /// user (what `Get-Acl` shows as one FullControl rule).
    pub(crate) fn assert_private(path: &Path) {
        assert_security(path, true);
    }

    /// A protected DACL with one full-access ACE for this user (any owner).
    pub(crate) fn assert_private_dacl(path: &Path) {
        assert_security(path, false);
    }

    /// (owner, protected, ACEs) of `path`, for before/after comparisons.
    pub(crate) fn security_snapshot(path: &Path) -> (String, bool, Vec<(u8, u32, String)>) {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(windows::READ_CONTROL)
            .share_mode(windows::SHARE_ALL)
            .custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .unwrap();
        let security = Security::of(&file).unwrap();
        (
            security.owner_sid().unwrap(),
            security.protected(),
            security.aces().unwrap(),
        )
    }

    fn assert_security(path: &Path, owner: bool) {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(windows::READ_CONTROL)
            .share_mode(windows::SHARE_ALL)
            .custom_flags(windows::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
        let security = Security::of(&file).unwrap();
        let user = process_user_sid().unwrap();
        if owner {
            assert_eq!(security.owner_sid().unwrap(), user, "{}", path.display());
        }
        assert!(security.protected(), "{} not protected", path.display());
        assert_eq!(
            security.aces().unwrap(),
            vec![(0u8, 0x1F01FFu32, user)],
            "{}",
            path.display()
        );
    }

    #[test]
    fn windows_refuses_before_1709() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub").join("providers.json");
        TEST_BUILD.with(|build| build.set(Some(15063)));
        let result = write(&path, b"{}");
        TEST_BUILD.with(|build| build.set(None));
        let error = result.unwrap_err().to_string();
        assert!(
            error.contains("needs Windows 10 version 1709 or later"),
            "{error}"
        );
        // Nothing written: not even the directory or a temporary file.
        assert!(!dir.path().join("sub").exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
        // The real build passes.
        assert!(windows::os_build() >= MIN_WINDOWS_BUILD);
    }

    #[test]
    fn windows_private_file_primitives() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("providers.json");
        // The temporary file has the private DACL before any byte.
        let checked = std::rc::Rc::new(std::cell::Cell::new(false));
        let record = checked.clone();
        AFTER_CREATE.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |temporary: &Path| {
                assert_private(temporary);
                record.set(true);
            }))
        });
        let result = write(&path, b"{}");
        AFTER_CREATE.with(|hook| *hook.borrow_mut() = None);
        result.unwrap();
        assert!(checked.get());
        assert_private(&path);
        // Replacing keeps it private; no temporary file is left.
        write(&path, b"{\"a\":1}").unwrap();
        assert_private(&path);
        assert_eq!(fs::read(&path).unwrap(), b"{\"a\":1}");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        match read(&path, 64) {
            PrivateRead::Bytes { bytes, fixed_mode } => {
                assert_eq!(bytes, b"{\"a\":1}");
                assert!(!fixed_mode);
            }
            _ => panic!("expected bytes"),
        }
        // A file with an inherited (unprotected) DACL is repaired on read.
        let plain = dir.path().join("plain.json");
        fs::write(&plain, b"{}").unwrap();
        match read(&plain, 64) {
            PrivateRead::Bytes { fixed_mode, .. } => assert!(fixed_mode),
            _ => panic!("expected bytes"),
        }
        assert_private_dacl(&plain);
        // A private copy of a non-private source is private.
        let source = dir.path().join("settings.json");
        fs::write(&source, b"{}").unwrap();
        backup(&source, "t1").unwrap();
        assert_private(&dir.path().join("settings.json.bak-t1"));
        // Another owner: refused by the checked and the owner-only reads.
        TEST_USER.with(|user| *user.borrow_mut() = Some("S-1-5-18".to_string()));
        let foreign = read(&path, 64);
        let owned = read_owned(&path);
        TEST_USER.with(|user| *user.borrow_mut() = None);
        assert!(matches!(foreign, PrivateRead::Unreadable(reason) if reason == "foreign_owner"));
        assert!(owned.is_err());
        assert_eq!(read_owned(&path).unwrap().unwrap(), b"{\"a\":1}");
        // Missing and directory.
        assert!(matches!(
            read(&dir.path().join("absent"), 16),
            PrivateRead::Missing
        ));
        assert!(matches!(read(dir.path(), 16), PrivateRead::Unreadable(_)));
        // A reparse point (symbolic link) is refused, never followed, and
        // not copied as a backup source; a lock path that is a link is
        // refused.
        let link = dir.path().join("link.json");
        match std::os::windows::fs::symlink_file(&path, &link) {
            Ok(()) => {
                assert!(
                    matches!(read(&link, 64), PrivateRead::Unreadable(reason) if reason == "reparse")
                );
                assert!(!copy(&link, &dir.path().join("link-copy")).unwrap());
                assert!(!dir.path().join("link-copy").exists());
                assert!(open_lock(&link).is_err());
            }
            Err(error) => {
                // Creating a link needs Developer Mode or the privilege.
                eprintln!("symlink not created ({error}); reparse checks skipped");
            }
        }
        let lock = dir.path().join("providers.lock");
        open_lock(&lock).unwrap();
    }

    #[test]
    fn windows_refuses_volume_without_persistent_acls() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("providers.json");
        write(&path, b"old").unwrap();
        windows::TEST_NO_PERSISTENT_ACLS.with(|flag| flag.set(true));
        let result = write(&path, b"SECRET-NEW");
        windows::TEST_NO_PERSISTENT_ACLS.with(|flag| flag.set(false));
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("does not keep file permissions"), "{error}");
        // The target is untouched and no temporary file is left.
        assert_eq!(fs::read(&path).unwrap(), b"old");
        let names: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from("providers.json")]);

        // A failed cleanup is reported with the temporary file's path.
        windows::TEST_NO_PERSISTENT_ACLS.with(|flag| flag.set(true));
        windows::TEST_DELETE_FAILS.with(|flag| flag.set(true));
        let result = write(&path, b"SECRET-NEW");
        windows::TEST_NO_PERSISTENT_ACLS.with(|flag| flag.set(false));
        windows::TEST_DELETE_FAILS.with(|flag| flag.set(false));
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("the temporary file") && error.contains(".providers.json."),
            "{error}"
        );
        for entry in fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path != dir.path().join("providers.json") {
                fs::remove_file(path).unwrap();
            }
        }
    }

    /// What Python 3.12.4+ `os.mkdir(path, 0o700)` gives a directory
    /// (CPython `Modules/posixmodule.c`); no owner in it, so the owner is
    /// the creating process's default owner.
    pub(crate) const PYTHON_MKDIR_0700: &str =
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)";

    /// OWNER RIGHTS (S-1-3-4) is checked as the owner: accepted when the
    /// owner is this user, SYSTEM or Administrators, refused (as a foreign
    /// owner) otherwise; an inherit-only entry for it is ignored. Others
    /// next to it, and CREATOR OWNER, are checked as before.
    #[test]
    fn owner_rights_is_checked_as_the_owner() {
        use super::windows::{WriterCheck, check_not_replaceable, check_writers, writers_of};
        let user = process_user_sid().unwrap();
        let dir = Path::new(r"C:\Users\u\.aitp");
        let untrusted = |owner: Option<&str>, writers: &[&str]| WriterCheck::Untrusted {
            owner: owner.map(str::to_string),
            writers: writers.iter().map(|sid| sid.to_string()).collect(),
            unchecked: false,
        };
        // Owner = this user, SYSTEM or Administrators.
        for owner in [user.as_str(), "S-1-5-18", "S-1-5-32-544"] {
            let security = Security::from_sddl(&format!("O:{owner}{PYTHON_MKDIR_0700}"));
            assert_eq!(
                writers_of(&security, &user).unwrap(),
                WriterCheck::Fine,
                "{owner}"
            );
            check_writers(&security, &user, dir).unwrap();
            check_not_replaceable(&security, &user, dir).unwrap();
        }
        // Owner = another user, or a group (Users): OWNER RIGHTS grants
        // them full access; refused as before, for the owner.
        for owner in ["S-1-5-21-1-2-3-1001", "S-1-5-32-545"] {
            let security = Security::from_sddl(&format!("O:{owner}{PYTHON_MKDIR_0700}"));
            assert_eq!(
                writers_of(&security, &user).unwrap(),
                untrusted(Some(owner), &["S-1-3-4"]),
                "{owner}"
            );
            for error in [
                check_writers(&security, &user, dir).unwrap_err(),
                check_not_replaceable(&security, &user, dir).unwrap_err(),
            ] {
                assert!(
                    error.to_string().contains("is owned by another account"),
                    "{error}"
                );
            }
        }
        // Inherit-only OWNER RIGHTS: not a writer of the directory itself.
        let foreign = "S-1-5-21-1-2-3-1001";
        let security = Security::from_sddl(&format!("O:{foreign}D:P(A;OICIIO;FA;;;OW)"));
        assert_eq!(
            writers_of(&security, &user).unwrap(),
            untrusted(Some(foreign), &[])
        );
        let security =
            Security::from_sddl(&format!("O:{user}D:P(A;;FA;;;{user})(A;OICIIO;FA;;;OW)"));
        assert_eq!(writers_of(&security, &user).unwrap(), WriterCheck::Fine);
        // Everyone next to OWNER RIGHTS is still another writer.
        let security = Security::from_sddl(&format!("O:{user}D:P(A;OICI;FA;;;OW)(A;;0x2;;;WD)"));
        assert_eq!(
            writers_of(&security, &user).unwrap(),
            untrusted(None, &["S-1-1-0"])
        );
        let error = check_writers(&security, &user, dir).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("another account (S-1-1-0 Everyone) may change"),
            "{error}"
        );
        // CREATOR OWNER is not mapped: inherit-only is ignored, an
        // effective entry stays another writer (as before).
        let security = Security::from_sddl(&format!("O:{user}D:P(A;OICIIO;FA;;;CO)"));
        assert_eq!(writers_of(&security, &user).unwrap(), WriterCheck::Fine);
        let security = Security::from_sddl(&format!("O:{user}D:P(A;;FA;;;CO)"));
        assert_eq!(
            writers_of(&security, &user).unwrap(),
            untrusted(None, &["S-1-3-0"])
        );
        // The two trust sets differ only by TrustedInstaller (directories
        // above the state directory's parent): owned by it, OWNER RIGHTS
        // passes there and nowhere else.
        let ti = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        let security = Security::from_sddl(&format!("O:{ti}{PYTHON_MKDIR_0700}"));
        assert_eq!(
            writers_of(&security, &user).unwrap(),
            untrusted(Some(ti), &["S-1-3-4"])
        );
        assert!(check_writers(&security, &user, dir).is_err());
        check_not_replaceable(&security, &user, dir).unwrap();
        // A trusted owner's OWNER RIGHTS with GENERIC_ALL / GENERIC_WRITE /
        // WRITE_OWNER / WRITE_DAC: fine; the same rights for Everyone next
        // to it are still refused (by the not-replaceable check too, except
        // GENERIC_WRITE, see below).
        for mask in ["GA", "GW", "WO", "WD"] {
            let security =
                Security::from_sddl(&format!("O:{user}D:P(A;OICI;FA;;;OW)(A;;{mask};;;OW)"));
            assert_eq!(
                writers_of(&security, &user).unwrap(),
                WriterCheck::Fine,
                "{mask}"
            );
            let security =
                Security::from_sddl(&format!("O:{user}D:P(A;OICI;FA;;;OW)(A;;{mask};;;WD)"));
            assert_eq!(
                writers_of(&security, &user).unwrap(),
                untrusted(None, &["S-1-1-0"]),
                "{mask}"
            );
            assert!(check_writers(&security, &user, dir).is_err(), "{mask}");
            if mask != "GW" {
                // GENERIC_WRITE alone cannot delete, rename or re-permission.
                assert!(
                    check_not_replaceable(&security, &user, dir).is_err(),
                    "{mask}"
                );
            }
        }
        // A deny entry for OWNER RIGHTS grants nobody anything; it does not
        // cancel another account's allow entry.
        let security = Security::from_sddl(&format!("O:{user}D:P(D;;FA;;;OW)(A;;FA;;;{user})"));
        assert_eq!(writers_of(&security, &user).unwrap(), WriterCheck::Fine);
        let security = Security::from_sddl(&format!("O:{user}D:P(D;;FA;;;OW)(A;;FA;;;WD)"));
        assert_eq!(
            writers_of(&security, &user).unwrap(),
            untrusted(None, &["S-1-1-0"])
        );
        // No owner at all: an error, never "the user".
        let security = Security::from_sddl(PYTHON_MKDIR_0700);
        assert!(writers_of(&security, &user).is_err());
        assert!(check_writers(&security, &user, dir).is_err());
        assert!(check_not_replaceable(&security, &user, dir).is_err());
    }

    /// A directory made the way Python 3.12.4+ makes it (on disk, owner =
    /// this process's default owner) passes the writer checks.
    #[test]
    fn a_python_0700_directory_passes_the_writer_checks() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".aitp");
        windows::create_directory_with_sddl(&dir, PYTHON_MKDIR_0700);
        let handle = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
            fs::OpenOptions::new()
                .access_mode(windows::READ_CONTROL)
                .share_mode(windows::SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&dir)
                .unwrap()
        };
        let security = Security::of(&handle).unwrap();
        assert!(security.protected());
        let aces = security.aces().unwrap();
        assert!(aces.iter().any(|(_, _, sid)| sid == "S-1-3-4"), "{aces:?}");
        assert_eq!(
            windows::writer_check(&dir).unwrap(),
            windows::WriterCheck::Fine
        );
        windows::verify_directory_writers(&dir).unwrap();
        windows::verify_directory_not_replaceable(&dir).unwrap();
    }

    /// (owner, protected, `(type, flags, mask, SID)` ACEs).
    type Entries = (String, bool, Vec<(u8, u8, u32, String)>);

    /// [`Entries`] of a file or a directory, without following a link.
    fn entries(path: &Path) -> Entries {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let handle = fs::OpenOptions::new()
            .access_mode(windows::READ_CONTROL)
            .share_mode(windows::SHARE_ALL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | windows::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .unwrap_or_else(|error| panic!("open {}: {error}", path.display()));
        let security = Security::of(&handle).unwrap();
        (
            security.owner_sid().unwrap(),
            security.protected(),
            security.ace_entries().unwrap(),
        )
    }

    /// From 1709: every directory created is owned by this user with one
    /// protected full-access ACE for the user, inherited by files and
    /// directories inside (what is created there gets only this user);
    /// an existing directory is not changed. Older builds: as before.
    #[test]
    fn windows_new_state_directories_are_private_and_existing_ones_kept() {
        const OBJECT_AND_CONTAINER_INHERIT: u8 = 0x3;
        let user = process_user_sid().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let parent = entries(dir.path());
        let nested = dir.path().join("home").join("e");
        create_state_dir(&nested).unwrap();
        assert_eq!(entries(dir.path()), parent);
        for path in [dir.path().join("home"), nested.clone()] {
            let (owner, protected, aces) = entries(&path);
            assert_eq!(owner, user, "{}", path.display());
            assert!(protected, "{}", path.display());
            assert_eq!(
                aces,
                vec![(0u8, OBJECT_AND_CONTAINER_INHERIT, 0x1F01FFu32, user.clone())],
                "{}",
                path.display()
            );
        }
        fs::write(nested.join("config.json"), b"{}").unwrap();
        let (_, _, aces) = entries(&nested.join("config.json"));
        let aces: Vec<_> = aces
            .into_iter()
            .map(|(kind, _, mask, sid)| (kind, mask, sid))
            .collect();
        assert_eq!(aces, vec![(0u8, 0x1F01FFu32, user.clone())]);
        // An existing directory keeps its descriptor.
        let created = entries(&nested);
        create_state_dir(&nested).unwrap();
        assert_eq!(entries(&nested), created);
        let existing = dir.path().join("existing");
        fs::create_dir(&existing).unwrap();
        let before = entries(&existing);
        create_state_dir(&existing).unwrap();
        assert_eq!(entries(&existing), before);
        // Before 1709 the directories are created as before (inherited,
        // not protected) and the call still succeeds.
        TEST_BUILD.with(|build| build.set(Some(15063)));
        let old = dir.path().join("old").join("e");
        let result = create_state_dir(&old);
        TEST_BUILD.with(|build| build.set(None));
        result.unwrap();
        for path in [dir.path().join("old"), old.clone()] {
            assert!(!entries(&path).1, "{}", path.display());
        }
        // Failures are those of `fs::create_dir_all`.
        let file = dir.path().join("file");
        fs::write(&file, b"").unwrap();
        for path in [file.clone(), file.join("child")] {
            let ours = create_state_dir(&path).unwrap_err().kind();
            let before = fs::create_dir_all(&path).unwrap_err().kind();
            assert_eq!(ours, before, "{}", path.display());
        }
    }

    /// The owner's SID, from the refused handle when given: SYSTEM and
    /// Administrators inside the home are privileged (takeown offered),
    /// service accounts are system accounts, users are only named.
    #[test]
    fn windows_other_owner_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, b"{}").unwrap();
        assert_eq!(other_owner(&path, None), None);
        assert_eq!(other_owner(&dir.path().join("absent"), None), None);
        // Another SID counts as this user, so the file's real owner is
        // "another account" when the command's object is confirmed.
        let classify = |sid: &str, home: Option<&Path>| {
            TEST_HOME.with(|test| *test.borrow_mut() = home.map(Path::to_path_buf));
            TEST_USER.with(|user| *user.borrow_mut() = Some("S-1-5-21-9-9-9-9".to_string()));
            let other = other_owner(&path, Some(sid.to_string())).unwrap();
            TEST_USER.with(|user| *user.borrow_mut() = None);
            TEST_HOME.with(|test| *test.borrow_mut() = None);
            other
        };
        let real = security_snapshot(&path).0;
        let inside = dir.path().parent().unwrap();
        let system = classify("S-1-5-18", Some(inside));
        assert_eq!(
            (system.owner.as_str(), system.kind),
            ("SYSTEM", OwnerKind::Privileged)
        );
        // The command names the file only when its real owner is the
        // privileged account (an elevated test run: Administrators).
        let expected = matches!(real.as_str(), "S-1-5-18" | "S-1-5-32-544").then(|| {
            vec![
                dunce::canonicalize(&path)
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .to_string(),
            ]
        });
        assert_eq!(system.fix, expected);
        let outside = classify("S-1-5-32-544", Some(&dir.path().join("elsewhere")));
        assert_eq!(
            (outside.kind, outside.fix.clone()),
            (OwnerKind::System, None)
        );
        for (sid, shown) in [
            ("S-1-5-19", "LOCAL SERVICE"),
            ("S-1-5-20", "NETWORK SERVICE"),
            (
                "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
                "TrustedInstaller",
            ),
            ("S-1-5-80-1-2-3-4-5", "SID S-1-5-80-1-2-3-4-5"),
        ] {
            let other = classify(sid, Some(inside));
            assert_eq!(
                (other.owner.as_str(), other.kind, other.fix.clone()),
                (shown, OwnerKind::System, None)
            );
        }
        for sid in ["S-1-5-21-1-2-3-1001", "S-1-12-1-1-2-3-4"] {
            let other = classify(sid, Some(inside));
            assert_eq!(other.owner, format!("SID {sid}"));
            assert_eq!((other.kind, other.fix.clone()), (OwnerKind::User, None));
        }
        // Without a refused handle the owner is looked up by path.
        TEST_USER.with(|user| *user.borrow_mut() = Some("S-1-5-18".to_string()));
        let looked_up = other_owner(&path, None);
        TEST_USER.with(|user| *user.borrow_mut() = None);
        let looked_up = looked_up.unwrap();
        if real == "S-1-5-32-544" {
            assert_eq!(looked_up.owner, "Administrators");
        } else {
            assert_eq!(looked_up.owner, format!("SID {real}"));
        }
    }

    #[test]
    fn windows_directory_fix_command_fixes_multiple_and_synthetic_sids() {
        use std::os::windows::process::CommandExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".aitp");
        let user = process_user_sid().unwrap();
        let synthetic = "S-1-5-21-562259608-3021853876-1099231182-2676971411";
        windows::create_directory_with_sddl(
            &dir,
            &format!(
                "O:{user}D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;WD)(A;OICI;0x1301bf;;;{synthetic})"
            ),
        );
        // General (ancestor/non-state) check must NOT suggest a destructive ACL reset.
        let general_error = windows::verify_directory_writers(&dir)
            .unwrap_err()
            .to_string();
        assert!(
            general_error.contains("other accounts ("),
            "{general_error}"
        );
        assert!(
            !general_error.contains("to fix (in cmd.exe)"),
            "{general_error}"
        );
        // Dedicated state directory check includes the copyable reset command.
        let error = windows::verify_state_directory_writers(&dir)
            .unwrap_err()
            .to_string();
        assert!(error.contains("other accounts ("), "{error}");
        assert!(error.contains("S-1-1-0 Everyone"), "{error}");
        assert!(error.contains(synthetic), "{error}");
        assert!(
            error.contains("to fix (in cmd.exe), run: powershell "),
            "{error}"
        );
        let cmd = windows_directory_fix_command(&dir, &user).unwrap();
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(&cmd)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{cmd}");
        windows::verify_state_directory_writers(&dir).unwrap();
    }
}
