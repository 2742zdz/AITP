//! The launch file: the code reaches the browser through a file only this
//! user can read, never through the browser's command line. It lives in
//! a fresh per-launch directory (Unix 0700; Windows an owner-only DACL
//! from creation) inside the private state directory, and is used only
//! when the state directory and its parent cannot be renamed or replaced
//! by other ordinary users. The file holds no script: a meta refresh to
//! `http://127.0.0.1:<port>/#k=<code>`.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// A launch directory and the file in it (removed by [`Launch::remove`]).
pub(crate) struct Launch {
    pub(crate) dir: PathBuf,
    pub(crate) file: PathBuf,
}

impl Launch {
    /// `true` once the file and the directory are gone.
    pub(crate) fn remove(&self) -> bool {
        let gone = |result: std::io::Result<()>| match result {
            Ok(()) => true,
            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
        };
        gone(std::fs::remove_file(&self.file)) && gone(std::fs::remove_dir(&self.dir))
    }
}

fn random_name(prefix: &str) -> String {
    let bytes: [u8; 8] = rand::random();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{prefix}{hex}")
}

/// The resolved state directory and its parent.
fn canonical(state_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    // Windows: without the `\\?\` prefix (the opener gets a plain path).
    #[cfg(windows)]
    let state_dir = dunce::canonicalize(state_dir);
    #[cfg(not(windows))]
    let state_dir = std::fs::canonicalize(state_dir);
    let state_dir = state_dir.context("the state directory is not available")?;
    let parent = state_dir
        .parent()
        .context("the state directory has no parent")?
        .to_path_buf();
    Ok((state_dir, parent))
}

/// The state directory's path (resolved) passes the launch file's walk:
/// nobody else can rename or replace the directory, its parent or any
/// directory above them. Returns the resolved path it checked: the page
/// reads, locks and commits only through it (a raw path with a link in it
/// could lead elsewhere later).
pub(crate) fn verify_state_path(state_dir: &Path) -> Result<PathBuf> {
    let (state_dir, parent) = canonical(state_dir)?;
    verify_not_replaceable(&state_dir, &parent)?;
    Ok(state_dir)
}

/// The paths the page uses for the whole process: the resolved state
/// directory when it exists (so a link on the raw path, such as macOS
/// `/var` → `/private/var`, is resolved once and never followed again),
/// otherwise the raw paths (the page then refuses until restarted, see
/// `state::classify`).
pub(crate) fn resolved_paths(
    paths: crate::provider_store::StorePaths,
) -> crate::provider_store::StorePaths {
    match canonical(&paths.dir) {
        Ok((dir, _)) => crate::provider_store::StorePaths::for_dir(&dir),
        Err(_) => paths,
    }
}

pub(crate) fn html(port: u16, code: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"referrer\" content=\"no-referrer\"><meta http-equiv=\"refresh\" content=\"0;url=http://127.0.0.1:{port}/#k={code}\"><title>AITP</title></head><body><p>正在打开 AITP 管理页…</p></body></html>\n"
    )
}

/// Writes the launch file for `port`/`code` under `state_dir`; an error
/// when the directories cannot be verified (the caller falls back to the
/// address and the terminal code).
pub(crate) fn create(state_dir: &Path, port: u16, code: &str) -> Result<Launch> {
    let (state_dir, parent) = canonical(state_dir)?;
    verify_not_replaceable(&state_dir, &parent)?;
    let dir = state_dir.join(random_name("ui-launch-"));
    create_private_dir(&dir)?;
    let file = dir.join(format!("{}.html", random_name("ui-launch-")));
    let launch = Launch {
        dir: dir.clone(),
        file: file.clone(),
    };
    // macOS: the new directory's effective ACL (inherited entries included)
    // grants nobody else anything, before the code is written; then the
    // file's.
    #[cfg(target_os = "macos")]
    if let Err(error) = macos_acl::refuse(&dir, macos_acl::Rule::AnyAllow) {
        let _ = launch.remove();
        return Err(error);
    }
    if let Err(error) = crate::private_file::write(&file, html(port, code).as_bytes()) {
        let _ = launch.remove();
        return Err(error);
    }
    #[cfg(target_os = "macos")]
    if let Err(error) = macos_acl::refuse(&file, macos_acl::Rule::AnyAllow) {
        let _ = launch.remove();
        return Err(error);
    }
    Ok(launch)
}

// ------------------------------------------------------------------ Unix

/// The state directory and its parent: this user's, closed to others
/// (the parent may be writable by others only with the sticky bit). Every
/// directory above: this user's or root's, and if others may write it, it
/// has the sticky bit and the entry below it is this user's or root's (so
/// nobody else can rename or replace any directory on the path).
#[cfg(unix)]
fn verify_not_replaceable(dir: &Path, parent: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let dir_meta = std::fs::symlink_metadata(dir)?;
    #[cfg(target_os = "macos")]
    {
        macos_acl::refuse(dir, macos_acl::Rule::Writes)?;
        macos_acl::refuse(parent, macos_acl::Rule::Writes)?;
    }
    if !dir_meta.is_dir() || dir_meta.uid() != uid || dir_meta.mode() & 0o022 != 0 {
        anyhow::bail!(
            "{} is not a directory of this user closed to others",
            dir.display()
        );
    }
    let parent_meta = std::fs::symlink_metadata(parent)?;
    let writable_by_others = parent_meta.mode() & 0o022 != 0;
    let sticky = parent_meta.mode() & 0o1000 != 0;
    if !parent_meta.is_dir()
        || parent_meta.uid() != uid
        || (writable_by_others && !(sticky && dir_meta.uid() == uid))
    {
        anyhow::bail!("{} could be changed by another user", parent.display());
    }
    // The path from the parent up: an entry can be renamed or replaced by
    // someone who can write its directory and reach it. A directory of this
    // user that others cannot search shields everything below it, so the
    // walk checks from the highest such directory up to the root.
    let mut chain = Vec::new();
    for path in parent.ancestors() {
        chain.push(std::fs::symlink_metadata(path)?);
    }
    // A shield also grants nobody else anything through an ACL (macOS):
    // the mode bits alone do not show an ACL that allows search.
    let closed = |index: usize, meta: &std::fs::Metadata| {
        if meta.uid() != uid || meta.mode() & 0o011 != 0 {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            let path = parent.ancestors().nth(index).unwrap_or(parent);
            if macos_acl::refuse(path, macos_acl::Rule::AnyAllow).is_err() {
                return false;
            }
        }
        let _ = index;
        true
    };
    let shield = chain
        .iter()
        .enumerate()
        .rev()
        .find(|(index, meta)| closed(*index, meta))
        .map(|(index, _)| index)
        .unwrap_or(0);
    let trusted = |owner: u32| owner == uid || owner == 0;
    for index in shield..chain.len().saturating_sub(1) {
        let (entry, directory) = (&chain[index], &chain[index + 1]);
        let writable = directory.mode() & 0o022 != 0;
        let sticky = directory.mode() & 0o1000 != 0;
        let path = parent.ancestors().nth(index + 1).unwrap_or(parent);
        if !directory.is_dir()
            || !trusted(directory.uid())
            || !trusted(entry.uid())
            || (writable && !sticky)
        {
            anyhow::bail!("{} could be changed by another user", path.display());
        }
        #[cfg(target_os = "macos")]
        macos_acl::refuse(path, macos_acl::Rule::Writes)?;
    }
    Ok(())
}

/// macOS extended ACLs: the mode bits do not show an ALLOW entry for
/// another principal. What is promised (S4): the launch directory and file
/// carry no ALLOW entry for anyone else at all ([`Rule::AnyAllow`]: the
/// private launch directory is what keeps the code secret); the state
/// directory, its parent and the directories above carry none that grants
/// write, delete or permission/owner changes ([`Rule::Writes`]: read or
/// search there is accepted). Deny-only ACLs (the default `everyone deny
/// delete` on a home directory) are fine; an ACL that cannot be read is a
/// refusal.
#[cfg(target_os = "macos")]
pub(crate) mod macos_acl {
    use anyhow::Result;
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    type Acl = *mut c_void;
    type AclEntry = *mut c_void;
    type AclPermset = *mut c_void;

    const ACL_TYPE_EXTENDED: c_int = 0x0000_0100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_ALLOW: c_int = 1;
    // sys/acl.h acl_perm_t
    const ACL_ADD_FILE: c_int = 1 << 2; // also ACL_WRITE_DATA
    const ACL_WRITE_ATTRIBUTES: c_int = 1 << 8;
    const ACL_WRITE_EXTATTRIBUTES: c_int = 1 << 10;
    const ACL_DELETE: c_int = 1 << 4;
    const ACL_ADD_SUBDIRECTORY: c_int = 1 << 5; // also ACL_APPEND_DATA
    const ACL_DELETE_CHILD: c_int = 1 << 6;
    const ACL_WRITE_SECURITY: c_int = 1 << 12;
    const ACL_CHANGE_OWNER: c_int = 1 << 13;

    unsafe extern "C" {
        fn acl_get_link_np(path: *const c_char, kind: c_int) -> Acl;
        fn acl_get_entry(acl: Acl, entry_id: c_int, entry: *mut AclEntry) -> c_int;
        fn acl_get_tag_type(entry: AclEntry, tag: *mut c_int) -> c_int;
        fn acl_get_permset(entry: AclEntry, permset: *mut AclPermset) -> c_int;
        fn acl_get_perm_np(permset: AclPermset, perm: c_int) -> c_int;
        fn acl_get_qualifier(entry: AclEntry) -> *mut c_void;
        fn acl_free(object: *mut c_void) -> c_int;
        fn mbr_uid_to_uuid(uid: u32, uuid: *mut u8) -> c_int;
    }

    /// Frees an ACL object once.
    struct Owned(*mut c_void);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: allocated by the ACL library, freed once.
                unsafe { acl_free(self.0) };
            }
        }
    }

    /// What an ALLOW entry for another principal may not grant.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Rule {
        /// Anything at all (secrecy: read, search, inheritable entries).
        AnyAllow,
        /// Writing, appending, deleting, re-permissioning or re-owning.
        Writes,
    }

    /// What the ACL of a path says.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Verdict {
        /// No ALLOW entry for another principal that the rule counts.
        Clean,
        /// Such an entry exists.
        OtherAllow,
        /// The ACL (or the user's identity) could not be read completely.
        Unknown,
    }

    /// `Ok` only for [`Verdict::Clean`].
    pub(crate) fn refuse(path: &Path, rule: Rule) -> Result<()> {
        match check(path, rule) {
            Verdict::Clean => Ok(()),
            Verdict::OtherAllow => anyhow::bail!(
                "{} has an access list entry for another user",
                path.display()
            ),
            Verdict::Unknown => {
                anyhow::bail!("the access list of {} cannot be read", path.display())
            }
        }
    }

    fn errno() -> Option<i32> {
        std::io::Error::last_os_error().raw_os_error()
    }

    pub(crate) fn check(path: &Path, rule: Rule) -> Verdict {
        let Ok(name) = CString::new(path.as_os_str().as_bytes()) else {
            return Verdict::Unknown;
        };
        let mut user = [0_u8; 16];
        // SAFETY: a 16-byte buffer for the uuid.
        if unsafe { mbr_uid_to_uuid(libc::geteuid(), user.as_mut_ptr()) } != 0 {
            return Verdict::Unknown;
        }
        // SAFETY: a NUL-terminated path; the result is freed by `Owned`.
        let acl = unsafe { acl_get_link_np(name.as_ptr(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            // ENOENT: no extended ACL at all; anything else: unknown.
            return if errno() == Some(libc::ENOENT) {
                Verdict::Clean
            } else {
                Verdict::Unknown
            };
        }
        let acl = Owned(acl);
        let mut which = ACL_FIRST_ENTRY;
        loop {
            let mut entry: AclEntry = std::ptr::null_mut();
            // SAFETY: a valid ACL; `entry` points into it. 0 on success,
            // -1 with EINVAL past the last entry.
            if unsafe { acl_get_entry(acl.0, which, &mut entry) } != 0 {
                return if errno() == Some(libc::EINVAL) {
                    Verdict::Clean
                } else {
                    Verdict::Unknown
                };
            }
            which = ACL_NEXT_ENTRY;
            let mut tag = 0;
            // SAFETY: a valid entry.
            if unsafe { acl_get_tag_type(entry, &mut tag) } != 0 {
                return Verdict::Unknown;
            }
            if tag != ACL_EXTENDED_ALLOW {
                continue;
            }
            let mut permset: AclPermset = std::ptr::null_mut();
            // SAFETY: a valid entry.
            if unsafe { acl_get_permset(entry, &mut permset) } != 0 {
                return Verdict::Unknown;
            }
            let mut writes = false;
            for perm in [
                ACL_ADD_FILE,
                ACL_ADD_SUBDIRECTORY,
                ACL_DELETE,
                ACL_DELETE_CHILD,
                ACL_WRITE_ATTRIBUTES,
                ACL_WRITE_EXTATTRIBUTES,
                ACL_WRITE_SECURITY,
                ACL_CHANGE_OWNER,
            ] {
                // SAFETY: a valid permset; 1 set, 0 not set, -1 error.
                match unsafe { acl_get_perm_np(permset, perm) } {
                    1 => writes = true,
                    0 => {}
                    _ => return Verdict::Unknown,
                }
            }
            if rule == Rule::Writes && !writes {
                continue;
            }
            // SAFETY: a valid entry; the qualifier is a 16-byte guid_t,
            // freed by `Owned`.
            let qualifier = Owned(unsafe { acl_get_qualifier(entry) });
            if qualifier.0.is_null() {
                return Verdict::Unknown;
            }
            // SAFETY: a guid_t is 16 bytes.
            let guid = unsafe { std::slice::from_raw_parts(qualifier.0.cast::<u8>(), 16) };
            if guid != user {
                return Verdict::OtherAllow;
            }
        }
    }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("failed to create {}", dir.display()))?;
    let metadata = std::fs::symlink_metadata(dir)?;
    // SAFETY: geteuid has no preconditions.
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
    {
        let _ = std::fs::remove_dir(dir);
        anyhow::bail!("{} did not get private permissions", dir.display());
    }
    Ok(())
}

// ------------------------------------------------------------------ Windows

/// The state directory and its parent: only this user, SYSTEM and
/// Administrators may write or delete in them. Every directory above:
/// nobody else may delete, rename or re-permission it or its entries.
#[cfg(windows)]
fn verify_not_replaceable(dir: &Path, parent: &Path) -> Result<()> {
    crate::private_file::windows::verify_state_directory_writers(dir)?;
    crate::private_file::windows::verify_directory_writers(parent)?;
    for ancestor in parent.ancestors().skip(1) {
        crate::private_file::windows::verify_directory_not_replaceable(ancestor)?;
    }
    Ok(())
}

#[cfg(windows)]
fn create_private_dir(dir: &Path) -> Result<()> {
    crate::private_file::windows::create_private_directory(dir)
}

#[cfg(not(any(unix, windows)))]
fn verify_not_replaceable(_dir: &Path, _parent: &Path) -> Result<()> {
    anyhow::bail!("the launch file is not supported on this platform")
}

#[cfg(not(any(unix, windows)))]
fn create_private_dir(_dir: &Path) -> Result<()> {
    anyhow::bail!("the launch file is not supported on this platform")
}

// ------------------------------------------------------------------ Opener

/// Opens the launch file's path with the platform opener: `xdg-open`
/// (Linux and other Unix), `open` (macOS), ShellExecuteW (Windows, no
/// `cmd /c start`). Only the path is passed, never the code.
pub(crate) fn open(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        crate::private_file::windows::shell_open(path)
    }
    #[cfg(not(windows))]
    {
        let program = if cfg!(target_os = "macos") {
            "open"
        } else {
            "xdg-open"
        };
        let mut child = std::process::Command::new(program)
            .arg(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .with_context(|| format!("failed to run {program}"))?;
        // An opener that exits at once reports its result; one still
        // running after a moment (waiting for the browser) is reaped in the
        // background and counts as opened.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(status)) => anyhow::bail!("{program} failed ({status})"),
                Ok(None) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Ok(None) => break,
                Err(error) => return Err(error).context("failed to wait for the opener"),
            }
        }
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn creates_a_private_file_in_a_private_directory() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join(".aitp");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        let launch = create(&state, 4321, "ABCD-EFGH-IJKL-MNOP").unwrap();
        let dir_mode = std::fs::metadata(&launch.dir).unwrap().permissions().mode();
        let file_mode = std::fs::metadata(&launch.file)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700);
        assert_eq!(file_mode & 0o777, 0o600);
        let text = std::fs::read_to_string(&launch.file).unwrap();
        assert!(text.contains("url=http://127.0.0.1:4321/#k=ABCD-EFGH-IJKL-MNOP"));
        assert!(!text.contains("<script"));
        assert!(launch.remove());
        assert!(!launch.dir.exists());
    }

    /// Mirrors the walk's pruning: no directory above `path` is this user's
    /// and closed to others' search.
    fn reachable_by_others(path: &Path) -> bool {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        std::fs::canonicalize(path)
            .unwrap()
            .ancestors()
            .skip(1)
            .all(|dir| {
                let meta = std::fs::symlink_metadata(dir).unwrap();
                let closed = meta.uid() == uid && meta.mode() & 0o011 == 0;
                // As the walk: a shield also has no ALLOW entry for others.
                #[cfg(target_os = "macos")]
                let closed = closed
                    && macos_acl::check(dir, macos_acl::Rule::AnyAllow)
                        == macos_acl::Verdict::Clean;
                !closed
            })
    }

    #[test]
    fn refuses_a_state_directory_others_can_replace() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join(".aitp");
        std::fs::create_dir(&state).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        // The parent writable by others (no sticky bit).
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(create(&state, 1, "X").is_err());
        // With the sticky bit and our own entry, it is accepted.
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
        assert!(create(&state, 1, "X").unwrap().remove());
        // A directory above the parent that others may write (no sticky
        // bit): the parent could be renamed away.
        let nested = root.path().join("outer/inner");
        let nested_state = nested.join(".aitp");
        std::fs::create_dir_all(&nested_state).unwrap();
        // Searchable by others, so `outer` is within their reach.
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(
            root.path().join("outer"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested_state, std::fs::Permissions::from_mode(0o700)).unwrap();
        // Whether `outer` is within others' reach depends on where the
        // temporary directory lives: under /tmp (1777) it is, so the walk
        // must refuse; under a private directory of this user (macOS
        // /var/folders/../T, 0700) it is not, and the walk prunes it.
        if reachable_by_others(root.path()) {
            assert!(create(&nested_state, 1, "X").is_err());
        } else {
            assert!(create(&nested_state, 1, "X").unwrap().remove());
        }
        std::fs::set_permissions(
            root.path().join("outer"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert!(create(&nested_state, 1, "X").unwrap().remove());
        // The state directory itself writable by the group.
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(create(&state, 1, "X").is_err());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn creates_a_private_launch_directory_under_the_user_profile() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let launch = create(&state, 4321, "ABCD-EFGH-IJKL-MNOP").unwrap();
        let text = std::fs::read_to_string(&launch.file).unwrap();
        assert!(text.contains("url=http://127.0.0.1:4321/#k=ABCD-EFGH-IJKL-MNOP"));
        assert!(launch.remove());
        assert!(!launch.dir.exists());
    }

    /// A state directory made by Python 3.12.4+ `os.mkdir(path, 0o700)`
    /// (an OWNER RIGHTS entry) gets its launch file.
    #[test]
    fn accepts_a_python_made_state_directory() {
        use crate::private_file::{windows, windows_tests::PYTHON_MKDIR_0700};
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        windows::create_directory_with_sddl(&state, PYTHON_MKDIR_0700);
        assert!(create(&state, 1, "X").unwrap().remove());
    }

    #[test]
    fn refuses_a_state_directory_another_account_may_change() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        // Everyone (S-1-1-0) may modify: refused.
        let status = std::process::Command::new("icacls")
            .arg(&state)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        assert!(create(&state, 1, "X").is_err());
    }
}

#[cfg(all(test, target_os = "macos"))]
mod macos_tests {
    use super::*;

    #[test]
    fn an_allow_acl_for_others_refuses_the_launch_file() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let mode = |path: &Path, mode: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(root.path(), 0o700);
        mode(&state, 0o700);
        assert!(create(&state, 1, "X").unwrap().remove());
        // A deny entry is fine.
        let chmod = |rule: &str, path: &Path| {
            assert!(
                std::process::Command::new("/bin/chmod")
                    .arg(rule.split_once(' ').unwrap().0)
                    .arg(rule.split_once(' ').unwrap().1)
                    .arg(path)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        chmod("+a everyone deny delete", &state);
        assert!(create(&state, 1, "X").unwrap().remove());
        chmod("+a everyone allow add_file,delete_child", &state);
        assert!(create(&state, 1, "X").is_err());
        // A read/search entry that the launch directory would inherit: its
        // effective ACL is checked after creation, before the code is
        // written.
        let secret = root.path().join("secret");
        std::fs::create_dir(&secret).unwrap();
        mode(&secret, 0o700);
        chmod(
            "+a everyone allow list,search,read,file_inherit,directory_inherit",
            &secret,
        );
        assert!(create(&secret, 1, "X").is_err());
        let leftovers = std::fs::read_dir(&secret).unwrap().count();
        assert_eq!(leftovers, 0, "nothing left behind");
    }

    /// S4: an ancestor may grant another user search (not inherited); only
    /// write, delete and permission rights refuse it. The launch directory
    /// itself still grants nobody else anything.
    #[test]
    fn an_ancestor_search_entry_is_accepted_and_the_launch_dir_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let outer = root.path().join("outer");
        let state = outer.join("state");
        std::fs::create_dir_all(&state).unwrap();
        for path in [root.path(), outer.as_path(), state.as_path()] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        assert!(
            std::process::Command::new("/bin/chmod")
                .args(["+a", "nobody allow search"])
                .arg(&outer)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            macos_acl::check(&outer, macos_acl::Rule::AnyAllow),
            macos_acl::Verdict::OtherAllow
        );
        assert_eq!(
            macos_acl::check(&outer, macos_acl::Rule::Writes),
            macos_acl::Verdict::Clean
        );
        let launch = create(&state, 1, "X").unwrap();
        assert_eq!(
            macos_acl::check(&launch.dir, macos_acl::Rule::AnyAllow),
            macos_acl::Verdict::Clean
        );
        assert_eq!(
            macos_acl::check(&launch.file, macos_acl::Rule::AnyAllow),
            macos_acl::Verdict::Clean
        );
        assert!(verify_state_path(&state).is_ok());
        assert!(launch.remove());
    }
}
