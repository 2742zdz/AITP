//! Files only the current user may read (provider profiles): the provider
//! store, its journal and backups, and, with profiles on, `config.json` and
//! the Claude settings.
//!
//! Unix: created 0600 through an exclusive temporary file and an atomic
//! rename; read through one descriptor opened without following links,
//! whose owner and mode are checked on that same descriptor.
//!
//! Windows (interim): written through the same atomic path as today's
//! `config.json` and read without the owner/ACL checks; the security
//! descriptor at creation and the same-handle checks are a later change.

use anyhow::{Context, Result};
use std::fs;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Outcome of a checked read.
pub(crate) enum PrivateRead {
    Missing,
    /// Not readable as a private file of this user (the reason names what).
    Unreadable(String),
    /// At most `cap + 1` bytes; `fixed_mode` when group/other access was
    /// removed (also reported as a warning).
    Bytes {
        bytes: Vec<u8>,
        #[cfg_attr(not(all(test, unix)), allow(dead_code))]
        fixed_mode: bool,
    },
}

/// Replaces `path` with `data`, readable by the current user only.
pub(crate) fn write(path: &Path, data: &[u8]) -> Result<()> {
    crate::write_bytes_atomic(path, data, 0o600)
}

/// A private copy of `source` at `destination` (never the source's
/// permissions). A missing source copies nothing.
pub(crate) fn copy(source: &Path, destination: &Path) -> Result<bool> {
    let bytes = match fs::read(source) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to read {}", source.display()));
        }
    };
    write(destination, &bytes)
        .with_context(|| format!("failed to back up {}", source.display()))?;
    Ok(true)
}

/// `path.bak-<timestamp>`, private, if `path` exists.
pub(crate) fn backup(path: &Path, timestamp: &str) -> Result<()> {
    let backup = std::path::PathBuf::from(format!("{}.bak-{timestamp}", path.display()));
    copy(path, &backup).map(|_| ())
}

#[cfg(unix)]
pub(crate) fn read(path: &Path, cap: usize) -> PrivateRead {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return PrivateRead::Missing,
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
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
    // SAFETY: geteuid has no preconditions.
    if metadata.uid() != unsafe { libc::geteuid() } {
        return PrivateRead::Unreadable("foreign_owner".to_string());
    }
    let mut fixed_mode = false;
    if metadata.mode() & 0o077 != 0 {
        if let Err(error) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            return PrivateRead::Unreadable(format!("chmod: {error}"));
        }
        fixed_mode = true;
        eprintln!(
            "warning: {} was readable by other users; permissions fixed; consider rotating stored keys",
            path.display()
        );
    }
    read_capped(file, cap, fixed_mode)
}

#[cfg(not(unix))]
pub(crate) fn read(path: &Path, cap: usize) -> PrivateRead {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return PrivateRead::Missing,
        Err(error) => return PrivateRead::Unreadable(format!("stat: {error}")),
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return PrivateRead::Unreadable("reparse".to_string());
        }
        Ok(metadata) if !metadata.is_file() => {
            return PrivateRead::Unreadable("not_a_file".to_string());
        }
        Ok(_) => {}
    }
    match fs::File::open(path) {
        Ok(file) => read_capped(file, cap, false),
        Err(error) if error.kind() == ErrorKind::NotFound => PrivateRead::Missing,
        Err(error) if error.kind() == ErrorKind::PermissionDenied => {
            PrivateRead::Unreadable("permission".to_string())
        }
        Err(error) => PrivateRead::Unreadable(format!("open: {error}")),
    }
}

fn read_capped(file: fs::File, cap: usize, fixed_mode: bool) -> PrivateRead {
    let mut bytes = Vec::new();
    match file.take(cap as u64 + 1).read_to_end(&mut bytes) {
        Ok(_) => PrivateRead::Bytes { bytes, fixed_mode },
        Err(error) => PrivateRead::Unreadable(format!("read: {error}")),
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
    }
}
