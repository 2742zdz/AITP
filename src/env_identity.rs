//! Which environment a registered service slot serves, and whether that is
//! confirmed (§2.1 of the single-service design): the environment id, its
//! directory, the product directories of the families it serves, and one
//! verdict. Only a `Confirmed` environment is started, recovered, migrated
//! or written to; an unconfirmed one never falls back to a default product
//! directory.
//!
//! Used by the single service (`ServiceTopology::Single`) only; the
//! per-environment services keep resolving their environment from the
//! process (`environment_scope`).
use crate::environment_scope::{self, PRODUCT_DIR_FILENAME};
use std::fmt;
use std::path::{Path, PathBuf};

/// The largest `product-dir` record read.
const MAX_PRODUCT_DIR_BYTES: usize = 4096;

/// A product family. Gemini is known (an id of it is recognized and shown
/// as not supported) but not served by this build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum FamilyKey {
    Claude,
    Codex,
    Gemini,
}

/// What the program knows about a family (the data the family rules of the
/// design list: its variable, its default directory, whether this build
/// serves it).
#[derive(Debug)]
pub(crate) struct FamilyRule {
    pub(crate) key: FamilyKey,
    pub(crate) name: &'static str,
    /// The variable that selects a product directory of the family.
    #[allow(dead_code)] // read by the command layer (a later change)
    pub(crate) var: &'static str,
    /// The default product directory, relative to the user's home.
    pub(crate) default_dir: &'static str,
    pub(crate) supported: bool,
}

pub(crate) const FAMILIES: [FamilyRule; 3] = [
    FamilyRule {
        key: FamilyKey::Claude,
        name: "claude",
        var: "CLAUDE_CONFIG_DIR",
        default_dir: ".claude",
        supported: true,
    },
    FamilyRule {
        key: FamilyKey::Codex,
        name: "codex",
        var: "CODEX_HOME",
        default_dir: ".codex",
        supported: true,
    },
    // The variable names the parent of `.gemini`; not served yet.
    FamilyRule {
        key: FamilyKey::Gemini,
        name: "gemini",
        var: "GEMINI_CLI_HOME",
        default_dir: ".gemini",
        supported: false,
    },
];

impl FamilyKey {
    pub(crate) fn rule(self) -> &'static FamilyRule {
        FAMILIES
            .iter()
            .find(|rule| rule.key == self)
            .expect("every family has a rule")
    }

    pub(crate) fn name(self) -> &'static str {
        self.rule().name
    }

    pub(crate) fn supported(self) -> bool {
        self.rule().supported
    }

    fn parse(name: &str) -> Option<Self> {
        FAMILIES
            .iter()
            .find(|rule| rule.name == name)
            .map(|rule| rule.key)
    }
}

/// An environment: the default one (the program root itself) or a named
/// one (`environments/<family>-<24 hex>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum EnvId {
    Default,
    Named { family: FamilyKey, hash: [u8; 12] },
}

impl EnvId {
    /// `default`, or `<family>-<24 lowercase hex>` of a known family; any
    /// other text is not an environment id.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text == "default" {
            return Some(Self::Default);
        }
        let (family, hex) = text.split_once('-')?;
        let family = FamilyKey::parse(family)?;
        if hex.len() != 24
            || !hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return None;
        }
        let mut hash = [0_u8; 12];
        for (index, byte) in hash.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
        }
        // The supported families' names are exactly what the environment
        // directories of this program are called.
        debug_assert!(
            !family.supported() || environment_scope::environment_product(text).is_some()
        );
        Some(Self::Named { family, hash })
    }

    /// The families this environment serves: both for the default one, its
    /// own for a named one.
    pub(crate) fn families(self) -> Vec<FamilyKey> {
        match self {
            Self::Default => vec![FamilyKey::Claude, FamilyKey::Codex],
            Self::Named { family, .. } => vec![family],
        }
    }

    /// The directory of this environment under `root`.
    pub(crate) fn dir(self, root: &Path) -> PathBuf {
        match self {
            Self::Default => root.to_path_buf(),
            Self::Named { .. } => root.join("environments").join(self.to_string()),
        }
    }
}

impl fmt::Display for EnvId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => formatter.write_str("default"),
            Self::Named { family, hash } => {
                formatter.write_str(family.name())?;
                formatter.write_str("-")?;
                for byte in hash {
                    write!(formatter, "{byte:02x}")?;
                }
                Ok(())
            }
        }
    }
}

/// The verdict on an environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Verified {
    Confirmed,
    /// No record (no environment directory, no `product-dir`, or for the
    /// default environment no `config.json`).
    Missing,
    /// Unreadable, malformed, a link, owned by someone else, writable by
    /// others, an unsupported family.
    Unusable(String),
    /// The recorded product directory does not hash to this id.
    Mismatch,
}

/// A family's product directory in an environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProductDir {
    Dir(PathBuf),
    /// The environment does not serve the family, or (default environment)
    /// the family's default directory does not exist: nothing of the family
    /// is read or written.
    NotApplicable,
    /// The directory exists but is not this user's alone: nothing of the
    /// family is read or written, and the reason is reported.
    Unusable(String),
}

/// One environment as verified at one moment.
#[derive(Clone, Debug)]
pub(crate) struct EnvIdentity {
    pub(crate) id: EnvId,
    pub(crate) dir: PathBuf,
    /// The user's home (the default Claude state file lives there).
    pub(crate) home: PathBuf,
    pub(crate) product_dirs: Vec<(FamilyKey, ProductDir)>,
    pub(crate) verified: Verified,
}

impl EnvIdentity {
    /// Verifies the existing environment `id` under `root` (`home`: the
    /// user's home, whose default product directories the default
    /// environment serves). Never creates or changes anything.
    pub(crate) fn verify(root: &Path, home: &Path, id: EnvId) -> Self {
        let dir = id.dir(root);
        let mut identity = Self {
            id,
            dir: dir.clone(),
            home: home.to_path_buf(),
            product_dirs: Vec::new(),
            verified: Verified::Missing,
        };
        identity.verified = match id {
            EnvId::Default => identity.verify_default(root),
            EnvId::Named { family, .. } => identity.verify_named(root, family),
        };
        identity
    }

    fn verify_default(&mut self, root: &Path) -> Verified {
        match owned_state_dir(root) {
            Ok(()) => {}
            Err(DirProblem::Missing) => return Verified::Missing,
            Err(DirProblem::Unusable(reason)) => return Verified::Unusable(reason),
        }
        let config = root.join(crate::CONFIG_FILENAME.get());
        match std::fs::symlink_metadata(&config) {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => {
                return Verified::Unusable(format!("{} is not a regular file", config.display()));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Verified::Missing;
            }
            Err(error) => {
                return Verified::Unusable(format!("cannot inspect {}: {error}", config.display()));
            }
        }
        for family in self.id.families() {
            let default = self.home.join(family.rule().default_dir);
            let state = match environment_scope::normalize(&default) {
                Err(error) => ProductDir::Unusable(format!("{error:#}")),
                Ok(directory) => match owned_dir(&directory) {
                    Ok(()) => ProductDir::Dir(directory),
                    Err(DirProblem::Missing) => ProductDir::NotApplicable,
                    Err(DirProblem::Unusable(reason)) => ProductDir::Unusable(reason),
                },
            };
            self.product_dirs.push((family, state));
        }
        Verified::Confirmed
    }

    fn verify_named(&mut self, root: &Path, family: FamilyKey) -> Verified {
        if !family.supported() {
            return Verified::Unusable(format!(
                "this version does not serve {} environments",
                family.name()
            ));
        }
        for directory in [
            root.to_path_buf(),
            root.join("environments"),
            self.dir.clone(),
        ] {
            match owned_state_dir(&directory) {
                Ok(()) => {}
                Err(DirProblem::Missing) => return Verified::Missing,
                Err(DirProblem::Unusable(reason)) => return Verified::Unusable(reason),
            }
        }
        let record = match read_product_dir(&self.dir.join(PRODUCT_DIR_FILENAME)) {
            Ok(Some(record)) => record,
            Ok(None) => return Verified::Missing,
            Err(reason) => return Verified::Unusable(reason),
        };
        let normalized = match environment_scope::normalize(&record) {
            Ok(normalized) => normalized,
            Err(error) => return Verified::Unusable(format!("{error:#}")),
        };
        if environment_scope::environment_name(family.name(), &normalized) != self.id.to_string() {
            return Verified::Mismatch;
        }
        match owned_dir(&normalized) {
            Ok(()) => {}
            Err(DirProblem::Missing) => {
                return Verified::Unusable(format!(
                    "the product directory {} does not exist",
                    normalized.display()
                ));
            }
            Err(DirProblem::Unusable(reason)) => return Verified::Unusable(reason),
        }
        self.product_dirs
            .push((family, ProductDir::Dir(normalized)));
        Verified::Confirmed
    }

    /// The product directory of `family` in this environment.
    pub(crate) fn product_dir(&self, family: FamilyKey) -> &ProductDir {
        self.product_dirs
            .iter()
            .find(|(key, _)| *key == family)
            .map_or(&ProductDir::NotApplicable, |(_, state)| state)
    }
}

/// Why a directory is not one to trust.
#[derive(Debug, PartialEq, Eq)]
enum DirProblem {
    Missing,
    Unusable(String),
}

/// `path` is a real directory (not a link), owned by this user and not
/// writable by others. Unix: not writable by everyone, and writable by its
/// group only when that group is the user's private group
/// ([`private_group`]). Windows: owner and access list read from its
/// security descriptor, the owner and every writer this user, SYSTEM or
/// Administrators ([`crate::private_file::trusted_writer`]); anything
/// unreadable is unusable.
fn owned_dir(path: &Path) -> Result<(), DirProblem> {
    owned_dir_mode(path, false)
}

fn owned_state_dir(path: &Path) -> Result<(), DirProblem> {
    owned_dir_mode(path, true)
}

fn owned_dir_mode(path: &Path, suggest_reset: bool) -> Result<(), DirProblem> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(DirProblem::Missing);
        }
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(DirProblem::Unusable(format!(
                "{} cannot be inspected (permission denied)",
                path.display()
            )));
        }
        Err(error) => {
            return Err(DirProblem::Unusable(format!(
                "cannot inspect {}: {error}",
                path.display()
            )));
        }
    };
    if metadata.file_type().is_symlink() {
        return Err(DirProblem::Unusable(format!(
            "{} is a symbolic link",
            path.display()
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DirProblem::Unusable(format!(
                "{} is a link",
                path.display()
            )));
        }
    }
    if !metadata.is_dir() {
        return Err(DirProblem::Unusable(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != crate::private_file::effective_uid() {
            return Err(DirProblem::Unusable(format!(
                "{} is owned by another user",
                path.display()
            )));
        }
        if metadata.mode() & 0o002 != 0
            || (metadata.mode() & 0o020 != 0 && !private_group(metadata.gid()))
        {
            return Err(DirProblem::Unusable(format!(
                "{} is writable by other users",
                path.display()
            )));
        }
    }
    // Owner and every writer this user, SYSTEM or Administrators, as 0.2.1
    // checked them: an install from an elevated terminal leaves its
    // directories owned by Administrators.
    #[cfg(windows)]
    {
        let check = if suggest_reset {
            crate::private_file::windows::verify_state_directory_writers(path)
        } else {
            crate::private_file::windows::verify_directory_writers(path)
        };
        if let Err(error) = check {
            return Err(DirProblem::Unusable(format!("{error:#}")));
        }
    }
    #[cfg(not(windows))]
    let _ = suggest_reset;
    Ok(())
}

/// `Ok(true)`: `path` is a dedicated application state directory of this user
/// that others cannot write (not a link); `Ok(false)`: it does not exist;
/// otherwise why not.
pub(crate) fn owned_if_present(path: &Path) -> Result<bool, String> {
    match owned_state_dir(path) {
        Ok(()) => Ok(true),
        Err(DirProblem::Missing) => Ok(false),
        Err(DirProblem::Unusable(reason)) => Err(reason),
    }
}

/// Whether `path` may become a new environment's product directory
/// (§2.1 checks before creation, §3.10 add): an existing one is a real
/// directory of this user that others cannot write (`Ok(true)`); a missing
/// one has such a directory as its nearest existing ancestor (`Ok(false)`).
pub(crate) fn creatable_dir(path: &Path) -> Result<bool, String> {
    match owned_dir(path) {
        Ok(()) => return Ok(true),
        Err(DirProblem::Unusable(reason)) => return Err(reason),
        Err(DirProblem::Missing) => {}
    }
    for ancestor in path.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            break;
        }
        match owned_dir(ancestor) {
            Ok(()) => return Ok(false),
            Err(DirProblem::Missing) => {}
            Err(DirProblem::Unusable(reason)) => return Err(reason),
        }
    }
    Err(format!("no parent directory of {} exists", path.display()))
}

/// Whether `gid` is this user's private group: the user's primary group,
/// with no member but the user, and nobody else's primary group. Anything
/// that cannot be read counts as not private.
#[cfg(unix)]
fn private_group(gid: u32) -> bool {
    use std::ffi::CStr;
    let uid = crate::private_file::effective_uid();
    let mut buffer = vec![0_u8; 16 * 1024];
    // SAFETY: the out parameters and the buffer outlive the calls; the
    // results are only read when the calls report an entry.
    unsafe {
        let mut entry: libc::passwd = std::mem::zeroed();
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        if libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut found,
        ) != 0
            || found.is_null()
            || entry.pw_gid != gid
            || entry.pw_name.is_null()
        {
            return false;
        }
        let name = CStr::from_ptr(entry.pw_name).to_owned();
        let mut group_buffer = vec![0_u8; 64 * 1024];
        let mut group: libc::group = std::mem::zeroed();
        let mut found_group: *mut libc::group = std::ptr::null_mut();
        if libc::getgrgid_r(
            gid,
            &mut group,
            group_buffer.as_mut_ptr().cast(),
            group_buffer.len(),
            &mut found_group,
        ) != 0
            || found_group.is_null()
        {
            return false;
        }
        let mut member = group.gr_mem;
        while !member.is_null() && !(*member).is_null() {
            if CStr::from_ptr(*member) != name.as_c_str() {
                return false;
            }
            member = member.add(1);
        }
        // Nobody else has it as their primary group (the user database is
        // walked under a lock: its cursor is process-wide).
        static WALK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _walk = WALK.lock().unwrap_or_else(|error| error.into_inner());
        libc::setpwent();
        let mut private = true;
        loop {
            // NULL is the end only with errno untouched; else an error.
            set_errno(0);
            let next = libc::getpwent();
            if next.is_null() {
                if std::io::Error::last_os_error().raw_os_error() != Some(0) {
                    private = false;
                }
                break;
            }
            if (*next).pw_gid == gid && (*next).pw_uid != uid {
                private = false;
                break;
            }
        }
        libc::endpwent();
        private
    }
}

/// Sets `errno` (to tell a failed user-database read from its end).
#[cfg(unix)]
fn set_errno(value: i32) {
    // SAFETY: the calling thread's errno location.
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            *libc::__errno_location() = value;
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            *libc::__error() = value;
        }
    }
}

/// The `product-dir` record: a private regular file of this user, at most
/// 4 KiB of UTF-8, one line (one trailing newline is dropped, nothing else
/// is trimmed), an absolute path. `Ok(None)` when there is none.
pub(crate) fn read_product_dir(path: &Path) -> Result<Option<PathBuf>, String> {
    let bytes = match crate::private_file::read_strict(path, MAX_PRODUCT_DIR_BYTES) {
        crate::private_file::PrivateRead::Missing => return Ok(None),
        crate::private_file::PrivateRead::Unreadable(reason) => {
            return Err(format!("{} is unreadable ({reason})", path.display()));
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => bytes,
    };
    if bytes.len() > MAX_PRODUCT_DIR_BYTES {
        return Err(format!("{} is too large", path.display()));
    }
    let text = String::from_utf8(bytes).map_err(|_| format!("{} is not UTF-8", path.display()))?;
    let line = text.strip_suffix('\n').unwrap_or(&text);
    if line.is_empty() || line.contains(['\n', '\r', '\0']) {
        return Err(format!("{} is not one path", path.display()));
    }
    let record = PathBuf::from(line);
    if !record.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn named(family: &str, directory: &Path) -> EnvId {
        let normalized = environment_scope::normalize(directory).unwrap();
        EnvId::parse(&environment_scope::environment_name(family, &normalized)).unwrap()
    }

    /// A root with one recorded named environment for `product`.
    struct Fixture {
        _temporary: tempfile::TempDir,
        root: PathBuf,
        home: PathBuf,
        product: PathBuf,
        id: EnvId,
    }

    impl Fixture {
        fn new(family: &str) -> Self {
            let temporary = tempfile::tempdir().unwrap();
            let base = environment_scope::normalize(temporary.path()).unwrap();
            let root = base.join("root");
            let home = base.join("home");
            let product = base.join("project-config");
            for directory in [&root, &home, &product] {
                fs::create_dir_all(directory).unwrap();
            }
            #[cfg(unix)]
            for directory in [&base, &root, &home, &product] {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
            }
            let id = named(family, &product);
            let dir = id.dir(&root);
            crate::private_file::create_state_dir(&root.join("environments")).unwrap();
            crate::private_file::create_state_dir(&dir).unwrap();
            crate::private_file::write(
                &dir.join(PRODUCT_DIR_FILENAME),
                product.to_str().unwrap().as_bytes(),
            )
            .unwrap();
            Self {
                _temporary: temporary,
                root,
                home,
                product,
                id,
            }
        }

        fn verify(&self) -> EnvIdentity {
            EnvIdentity::verify(&self.root, &self.home, self.id)
        }

        fn record(&self, bytes: &[u8]) {
            crate::private_file::write(&self.id.dir(&self.root).join(PRODUCT_DIR_FILENAME), bytes)
                .unwrap();
        }
    }

    #[test]
    fn ids_are_default_or_a_known_family_with_24_lowercase_hex() {
        assert_eq!(EnvId::parse("default"), Some(EnvId::Default));
        for text in [
            "claude-0123456789abcdef01234567",
            "codex-0123456789abcdef01234567",
            "gemini-0123456789abcdef01234567",
        ] {
            let id = EnvId::parse(text).unwrap();
            assert_eq!(id.to_string(), text);
        }
        assert!(
            !EnvId::parse("gemini-0123456789abcdef01234567")
                .unwrap()
                .families()[0]
                .supported()
        );
        for text in [
            "",
            "Default",
            "all",
            "claude",
            "claude-0123456789ABCDEF01234567",
            "claude-0123456789abcdef0123456",
            "claude-0123456789abcdef012345678",
            "other-0123456789abcdef01234567",
            "claude_0123456789abcdef01234567",
            "../claude-0123456789abcdef01234567",
        ] {
            assert_eq!(EnvId::parse(text), None, "{text:?}");
        }
    }

    #[test]
    fn a_recorded_environment_is_confirmed_with_its_product_directory() {
        for family in ["claude", "codex"] {
            let fixture = Fixture::new(family);
            let identity = fixture.verify();
            assert_eq!(identity.verified, Verified::Confirmed, "{family}");
            let key = FamilyKey::parse(family).unwrap();
            assert_eq!(
                identity.product_dir(key),
                &ProductDir::Dir(fixture.product.clone())
            );
            // The other family is not served (never the default directory).
            let other = if key == FamilyKey::Claude {
                FamilyKey::Codex
            } else {
                FamilyKey::Claude
            };
            assert_eq!(identity.product_dir(other), &ProductDir::NotApplicable);
        }
    }

    #[test]
    fn one_trailing_newline_is_dropped_and_nothing_else_is_trimmed() {
        let fixture = Fixture::new("claude");
        let path = fixture.product.to_str().unwrap();
        fixture.record(format!("{path}\n").as_bytes());
        assert_eq!(fixture.verify().verified, Verified::Confirmed);
        // A different directory (a trailing blank is part of the name;
        // Windows drops it from paths).
        #[cfg(unix)]
        {
            fixture.record(format!("{path} ").as_bytes());
            assert!(matches!(
                fixture.verify().verified,
                Verified::Mismatch | Verified::Unusable(_)
            ));
        }
        for bad in [
            format!("{path}\n\n"),
            format!("{path}\r\n"),
            format!("{path}\nmore"),
            String::new(),
            "relative/dir".to_string(),
        ] {
            fixture.record(bad.as_bytes());
            assert!(
                matches!(fixture.verify().verified, Verified::Unusable(_)),
                "{bad:?}"
            );
        }
        fixture.record(&[b'/'; MAX_PRODUCT_DIR_BYTES + 1]);
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
        fixture.record(b"/\xff\xfe");
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
    }

    #[test]
    fn a_record_naming_another_directory_is_a_mismatch() {
        let fixture = Fixture::new("claude");
        let other = fixture.product.parent().unwrap().join("other-config");
        fs::create_dir_all(&other).unwrap();
        fixture.record(other.to_str().unwrap().as_bytes());
        assert_eq!(fixture.verify().verified, Verified::Mismatch);
    }

    #[test]
    fn missing_records_and_directories_are_missing() {
        let fixture = Fixture::new("codex");
        fs::remove_file(fixture.id.dir(&fixture.root).join(PRODUCT_DIR_FILENAME)).unwrap();
        assert_eq!(fixture.verify().verified, Verified::Missing);
        fs::remove_dir_all(fixture.id.dir(&fixture.root)).unwrap();
        assert_eq!(fixture.verify().verified, Verified::Missing);
        // The product directory itself is gone: not a fallback.
        let fixture = Fixture::new("codex");
        fs::remove_dir_all(&fixture.product).unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
    }

    #[test]
    fn an_unsupported_family_is_never_confirmed() {
        let fixture = Fixture::new("claude");
        let gemini = EnvId::parse("gemini-0123456789abcdef01234567").unwrap();
        assert!(matches!(
            EnvIdentity::verify(&fixture.root, &fixture.home, gemini).verified,
            Verified::Unusable(_)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn links_and_directories_others_may_write_are_unusable() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        // The environment directory replaced by a link to a real one.
        let fixture = Fixture::new("claude");
        let dir = fixture.id.dir(&fixture.root);
        let moved = fixture.root.join("moved");
        fs::rename(&dir, &moved).unwrap();
        symlink(&moved, &dir).unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
        // `environments` itself a link.
        let fixture = Fixture::new("claude");
        let environments = fixture.root.join("environments");
        let moved = fixture.root.join("moved-environments");
        fs::rename(&environments, &moved).unwrap();
        symlink(&moved, &environments).unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
        // The record itself a link to a file naming the right directory.
        let fixture = Fixture::new("claude");
        let record = fixture.id.dir(&fixture.root).join(PRODUCT_DIR_FILENAME);
        let elsewhere = fixture.root.join("record-elsewhere");
        fs::rename(&record, &elsewhere).unwrap();
        symlink(&elsewhere, &record).unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
        // A product directory everyone may write.
        let fixture = Fixture::new("claude");
        fs::set_permissions(&fixture.product, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
        // An environment directory everyone may write.
        let fixture = Fixture::new("claude");
        fs::set_permissions(
            fixture.id.dir(&fixture.root),
            fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(matches!(fixture.verify().verified, Verified::Unusable(_)));
    }

    /// Group-writable is accepted only for the user's private group: a
    /// group that is not the user's primary one never is (and one that
    /// cannot be looked up is not).
    #[cfg(unix)]
    #[test]
    fn only_a_private_group_may_write() {
        assert!(!private_group(u32::MAX - 7));
        crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(4_000_000)));
        // SAFETY: getegid has no preconditions.
        let unknown_user = private_group(unsafe { libc::getegid() });
        crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
        assert!(!unknown_user);
    }

    /// What an install from an elevated terminal leaves: 0.2.1 created the
    /// environment directory and wrote `product-dir` without an explicit
    /// owner, so both are owned by Administrators. Confirmed, as 0.2.1
    /// accepted it. Needs a token that may name Administrators as an owner
    /// (an administrator's, as on Windows CI); skipped otherwise.
    #[cfg(windows)]
    #[test]
    fn an_environment_an_elevated_install_created_is_confirmed() {
        use crate::private_file::windows;
        let fixture = Fixture::new("claude");
        let dir = fixture.id.dir(&fixture.root);
        let record = dir.join(PRODUCT_DIR_FILENAME);
        fs::remove_file(&record).unwrap();
        fs::remove_dir(&dir).unwrap();
        let user = windows::process_user_sid().unwrap();
        let access = format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})");
        if let Err(error) = windows::try_create_directory_with_sddl(&dir, &format!("O:BA{access}"))
        {
            // ERROR_INVALID_OWNER: this token may not name Administrators.
            assert_eq!(error.raw_os_error(), Some(1307), "{error}");
            eprintln!("skipped: this token may not make Administrators an owner");
            return;
        }
        windows::try_create_file_with_sddl(
            &record,
            &format!("O:BA{access}"),
            fixture.product.to_str().unwrap().as_bytes(),
        )
        .unwrap();
        // Owner of a file or directory (a directory opens only with
        // FILE_FLAG_BACKUP_SEMANTICS).
        let owner = |path: &Path| {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            let handle = fs::OpenOptions::new()
                .access_mode(windows::READ_CONTROL)
                .share_mode(windows::SHARE_ALL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | windows::FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            windows::Security::of(&handle).unwrap().owner_sid().unwrap()
        };
        assert_eq!(owner(&dir), "S-1-5-32-544");
        assert_eq!(owner(&record), "S-1-5-32-544");
        assert_eq!(owned_if_present(&dir), Ok(true));
        assert_eq!(fixture.verify().verified, Verified::Confirmed);
    }

    #[cfg(unix)]
    #[test]
    fn another_owner_is_unusable() {
        let fixture = Fixture::new("claude");
        crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(4_000_000)));
        let verified = fixture.verify().verified;
        crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
        assert!(matches!(verified, Verified::Unusable(_)), "{verified:?}");
    }

    /// The record names the directory through a link: the normalized
    /// directory decides, so an alias of the recorded directory is the same
    /// environment and a link elsewhere is not.
    #[cfg(unix)]
    #[test]
    fn an_alias_of_the_product_directory_resolves_to_it() {
        let fixture = Fixture::new("claude");
        let alias = fixture.root.parent().unwrap().join("alias");
        std::os::unix::fs::symlink(&fixture.product, &alias).unwrap();
        fixture.record(alias.to_str().unwrap().as_bytes());
        assert_eq!(fixture.verify().verified, Verified::Confirmed);
        let other = fixture.root.parent().unwrap().join("other-product");
        fs::create_dir_all(&other).unwrap();
        fs::remove_file(&alias).unwrap();
        std::os::unix::fs::symlink(&other, &alias).unwrap();
        assert_eq!(fixture.verify().verified, Verified::Mismatch);
    }

    #[test]
    fn the_default_environment_needs_its_config_and_serves_existing_default_directories() {
        let fixture = Fixture::new("claude");
        let identity = EnvIdentity::verify(&fixture.root, &fixture.home, EnvId::Default);
        assert_eq!(identity.verified, Verified::Missing);
        fs::write(fixture.root.join(crate::CONFIG_FILENAME.get()), b"{}").unwrap();
        // Neither default product directory exists: neither applies (not a
        // failure), and nothing falls back to another directory.
        let identity = EnvIdentity::verify(&fixture.root, &fixture.home, EnvId::Default);
        assert_eq!(identity.verified, Verified::Confirmed);
        assert_eq!(
            identity.product_dir(FamilyKey::Claude),
            &ProductDir::NotApplicable
        );
        assert_eq!(
            identity.product_dir(FamilyKey::Codex),
            &ProductDir::NotApplicable
        );
        let codex = fixture.home.join(".codex");
        fs::create_dir_all(&codex).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&codex, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let identity = EnvIdentity::verify(&fixture.root, &fixture.home, EnvId::Default);
        assert_eq!(
            identity.product_dir(FamilyKey::Codex),
            &ProductDir::Dir(environment_scope::normalize(&codex).unwrap())
        );
        assert_eq!(
            identity.product_dir(FamilyKey::Claude),
            &ProductDir::NotApplicable
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&codex, fs::Permissions::from_mode(0o777)).unwrap();
            let identity = EnvIdentity::verify(&fixture.root, &fixture.home, EnvId::Default);
            assert_eq!(identity.verified, Verified::Confirmed);
            assert!(matches!(
                identity.product_dir(FamilyKey::Codex),
                ProductDir::Unusable(_)
            ));
        }
    }
}
