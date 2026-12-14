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
    pub(crate) fn remove(&self) {
        let _ = std::fs::remove_file(&self.file);
        let _ = std::fs::remove_dir(&self.dir);
    }
}

fn random_name(prefix: &str) -> String {
    let bytes: [u8; 8] = rand::random();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{prefix}{hex}")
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
    verify_not_replaceable(&state_dir, &parent)?;
    let dir = state_dir.join(random_name("ui-launch-"));
    create_private_dir(&dir)?;
    let file = dir.join(format!("{}.html", random_name("ui-launch-")));
    let launch = Launch {
        dir: dir.clone(),
        file: file.clone(),
    };
    if let Err(error) = crate::private_file::write(&file, html(port, code).as_bytes()) {
        launch.remove();
        return Err(error);
    }
    Ok(launch)
}

// ------------------------------------------------------------------ Unix

#[cfg(unix)]
fn verify_not_replaceable(dir: &Path, parent: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    let dir_meta = std::fs::symlink_metadata(dir)?;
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
    Ok(())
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

#[cfg(windows)]
fn verify_not_replaceable(dir: &Path, parent: &Path) -> Result<()> {
    crate::private_file::windows::verify_directory_writers(dir)?;
    crate::private_file::windows::verify_directory_writers(parent)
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
        // Reaped in the background (the opener may wait for the browser).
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
        launch.remove();
        assert!(!launch.dir.exists());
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
        create(&state, 1, "X").unwrap().remove();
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
        launch.remove();
        assert!(!launch.dir.exists());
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
