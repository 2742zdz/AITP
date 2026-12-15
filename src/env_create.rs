//! Checks before a Claude directory becomes a new environment of a root
//! that uses the single service (§3.10 "add a directory", B17, RS3). The
//! management page runs them for its preflight; `init --create-only` runs
//! them again once it holds the initialization lock (L2), and once more
//! after it created the product directory.
//!
//! A candidate is refused when it is (or contains, or lies inside) the
//! program root or any family's default product directory, when it is an
//! alias of, contains or lies inside the product directory of any
//! registered or set-up environment (whatever its id), when it (or, when
//! it does not exist, its nearest existing ancestor) is not a directory of
//! this user that others cannot write, and when its environment exists in
//! any form (`<root>/environments/<id>` as anything, or the id in the
//! registry): the page only ever creates a brand-new environment; an
//! unfinished one is finished with `init` in a terminal. The root and
//! `<root>/environments` must be this user's real directories that others
//! cannot write. Whatever cannot be read or decided refuses.
use crate::env_identity::{self, EnvId, FAMILIES};
use crate::environment_scope::{self, PRODUCT_DIR_FILENAME};
use crate::service_registry::{self as registry, RegistryRead};
use std::fmt;
use std::path::{Path, PathBuf};

/// The largest directory text accepted (the `product-dir` record limit).
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // the management page
pub(crate) const MAX_DIR_BYTES: usize = 4096;

/// A directory that may become a new Claude environment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// The normalized product directory (what the environment records).
    pub(crate) dir: PathBuf,
    pub(crate) id: EnvId,
}

/// Why a directory is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// Not one absolute UTF-8 line, or it cannot be resolved.
    Invalid(String),
    /// The program root, inside it, or one of its ancestors.
    InsideRoot(PathBuf),
    /// A family's default product directory, inside one, or an ancestor.
    DefaultDir(PathBuf),
    /// The same directory as another environment's (another spelling, a
    /// link, another case).
    Alias { env: String, dir: PathBuf },
    /// Inside another environment's directory, or containing it.
    Nested { env: String, dir: PathBuf },
    /// Not this user's alone (or its nearest existing ancestor is not).
    NotOwned(String),
    /// Its environment already exists in some form (possibly unfinished).
    Exists { id: String, dir: PathBuf },
    /// The root or `<root>/environments` is a link, not this user's, or
    /// writable by others.
    UnsafeRoot(String),
    /// Something needed to decide could not be read (the registry, another
    /// environment's record): nothing is decided on a guess.
    Unreadable(String),
}

impl Refusal {
    /// A stable code (the page's `error`).
    #[cfg_attr(not(feature = "ui"), allow(dead_code))] // the management page
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Invalid(_) => "dir_invalid",
            Self::InsideRoot(_) => "inside_root",
            Self::DefaultDir(_) => "default_product_dir",
            Self::Alias { .. } => "alias",
            Self::Nested { .. } => "nested",
            Self::NotOwned(_) => "not_owned",
            Self::Exists { .. } => "exists",
            Self::UnsafeRoot(_) => "root_unsafe",
            Self::Unreadable(_) => "unreadable",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid(reason) => write!(formatter, "the directory is not usable: {reason}"),
            Self::InsideRoot(root) => write!(
                formatter,
                "the directory overlaps the program directory {}",
                root.display()
            ),
            Self::DefaultDir(dir) => write!(
                formatter,
                "the directory overlaps the default product directory {}",
                dir.display()
            ),
            Self::Alias { env, dir } => write!(
                formatter,
                "the directory is the same as {} (environment {env})",
                dir.display()
            ),
            Self::Nested { env, dir } => write!(
                formatter,
                "the directory contains or is inside {} (environment {env})",
                dir.display()
            ),
            Self::NotOwned(reason) => write!(formatter, "{reason}"),
            Self::Exists { id, dir } => write!(
                formatter,
                "this directory already has a {} environment ({id}, possibly unfinished); finish it with `{}` in a terminal",
                crate::brand::BRAND.product_name,
                finish_command(dir)
            ),
            Self::UnsafeRoot(reason) => write!(formatter, "{reason}"),
            Self::Unreadable(reason) => write!(formatter, "{reason}"),
        }
    }
}

/// The terminal command that finishes the environment of `dir`.
pub(crate) fn finish_command(dir: &Path) -> String {
    format!(
        "{}={} {} init",
        crate::env_identity::FamilyKey::Claude.rule().var,
        dir.display(),
        crate::brand::BRAND.binary_name
    )
}

/// How two directories relate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Relation {
    Same,
    Inside,
    Contains,
}

/// The components of `path`, case-folded where the file systems usually
/// ignore case (macOS, Windows).
fn folded(path: &Path) -> Vec<String> {
    path.components()
        .map(|component| {
            let text = component.as_os_str().to_string_lossy();
            if cfg!(any(target_os = "macos", windows)) {
                text.to_lowercase()
            } else {
                text.into_owned()
            }
        })
        .collect()
}

/// The device and inode of an existing directory (aliases that the path
/// text does not show, e.g. a bind mount).
#[cfg(unix)]
fn file_key(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path)
        .ok()
        .map(|metadata| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn file_key(_path: &Path) -> Option<(u64, u64)> {
    None
}

fn relation(a: &Path, b: &Path) -> Option<Relation> {
    let (left, right) = (folded(a), folded(b));
    if left == right {
        return Some(Relation::Same);
    }
    if left.len() > right.len() && left.starts_with(&right) {
        return Some(Relation::Inside);
    }
    if right.len() > left.len() && right.starts_with(&left) {
        return Some(Relation::Contains);
    }
    match (file_key(a), file_key(b)) {
        (Some(left), Some(right)) if left == right => Some(Relation::Same),
        _ => None,
    }
}

/// The text of a directory the page or a variable named: one absolute
/// UTF-8 line of at most [`MAX_DIR_BYTES`].
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // the management page
pub(crate) fn parse_dir(text: &str) -> Result<PathBuf, Refusal> {
    if text.is_empty() || text.len() > MAX_DIR_BYTES {
        return Err(Refusal::Invalid("empty or too long".into()));
    }
    if text.contains(['\r', '\n', '\0']) || text.trim() != text {
        return Err(Refusal::Invalid(
            "one line without surrounding spaces is expected".into(),
        ));
    }
    let path = PathBuf::from(text);
    if !path.is_absolute() {
        return Err(Refusal::Invalid("an absolute path is expected".into()));
    }
    Ok(path)
}

/// Every environment other than `except` whose product directory a new one
/// must not overlap: the registered ones and those set up on disk.
fn other_environments(root: &Path, except: EnvId) -> Result<Vec<EnvId>, Refusal> {
    let mut envs = match registry::read_registry(root) {
        // An id that does not parse has no directory that could be
        // compared: not enough evidence, refused.
        RegistryRead::Ok(registry) => registry
            .environments
            .keys()
            .map(|key| {
                EnvId::parse(key).ok_or_else(|| {
                    Refusal::Unreadable(format!(
                        "the registry names an environment {key:?} whose directory cannot be determined; fix it with `{} --environment all status` first",
                        crate::brand::BRAND.binary_name
                    ))
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        RegistryRead::Missing => {
            return Err(Refusal::Unreadable(format!(
                "{} has no {}: it does not use the single background service",
                root.display(),
                registry::REGISTRY_FILENAME
            )));
        }
        other => {
            return Err(Refusal::Unreadable(format!(
                "{} cannot be read ({other:?})",
                registry::registry_path(root).display()
            )));
        }
    };
    let unreadable = |path: &Path, error: std::io::Error| {
        Refusal::Unreadable(format!("cannot list {}: {error}", path.display()))
    };
    let listed = root.join("environments");
    match std::fs::read_dir(&listed) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry.map_err(|error| unreadable(&listed, error))?;
                let Some(id) = entry.file_name().to_str().and_then(EnvId::parse) else {
                    continue;
                };
                let config = entry.path().join(crate::CONFIG_FILENAME.get());
                match std::fs::symlink_metadata(&config) {
                    Ok(_) => envs.push(id),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(Refusal::Unreadable(format!(
                            "cannot inspect {}: {error}",
                            config.display()
                        )));
                    }
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Refusal::Unreadable(format!(
                "cannot list {}: {error}",
                root.join("environments").display()
            )));
        }
    }
    envs.retain(|env| *env != except && *env != EnvId::Default);
    envs.sort();
    envs.dedup();
    Ok(envs)
}

/// The root and `<root>/environments` (when it exists): this user's real
/// directories that others cannot write.
fn check_root(root: &Path) -> Result<(), Refusal> {
    match env_identity::owned_if_present(root) {
        Ok(true) => {}
        Ok(false) => {
            return Err(Refusal::UnsafeRoot(format!(
                "{} does not exist",
                root.display()
            )));
        }
        Err(reason) => return Err(Refusal::UnsafeRoot(reason)),
    }
    env_identity::owned_if_present(&root.join("environments"))
        .map(|_| ())
        .map_err(Refusal::UnsafeRoot)
}

/// The checks of the page's preflight and of `init --create-only` (`dir`
/// as given; `root` and `home` normalized). `fresh`: the environment must
/// not exist in any form (the preflight, and `--create-only` before it
/// writes); `false` only for `--create-only`'s check after it created the
/// environment itself.
pub(crate) fn check(
    root: &Path,
    home: &Path,
    dir: &Path,
    fresh: bool,
) -> Result<Candidate, Refusal> {
    if !dir.is_absolute() {
        return Err(Refusal::Invalid("an absolute path is expected".into()));
    }
    let dir = environment_scope::normalize(dir)
        .map_err(|error| Refusal::Invalid(format!("{error:#}")))?;
    if dir.to_str().is_none() {
        return Err(Refusal::Invalid("the path is not valid UTF-8".into()));
    }
    if relation(&dir, root).is_some() {
        return Err(Refusal::InsideRoot(root.to_path_buf()));
    }
    check_root(root)?;
    for family in &FAMILIES {
        let default = environment_scope::normalize(&home.join(family.default_dir))
            .map_err(|error| Refusal::Unreadable(format!("{error:#}")))?;
        if relation(&dir, &default).is_some() {
            return Err(Refusal::DefaultDir(default));
        }
    }
    let id = EnvId::parse(&environment_scope::environment_name("claude", &dir))
        .ok_or_else(|| Refusal::Invalid("no environment id".into()))?;
    if fresh {
        let exists = || Refusal::Exists {
            id: id.to_string(),
            dir: dir.clone(),
        };
        let env_dir = id.dir(root);
        match std::fs::symlink_metadata(&env_dir) {
            Ok(_) => return Err(exists()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(Refusal::Unreadable(format!(
                    "cannot inspect {}: {error}",
                    env_dir.display()
                )));
            }
        }
        if let RegistryRead::Ok(registry) = registry::read_registry(root)
            && registry.environments.contains_key(&id.to_string())
        {
            return Err(exists());
        }
    }
    for env in other_environments(root, id)? {
        // Without its directory nothing can be compared: refused.
        let record = match env_identity::read_product_dir(&env.dir(root).join(PRODUCT_DIR_FILENAME))
        {
            Ok(Some(record)) => record,
            Ok(None) => {
                return Err(Refusal::Unreadable(format!(
                    "the directory of environment {env} is not recorded; finish or remove that environment first"
                )));
            }
            Err(reason) => {
                return Err(Refusal::Unreadable(format!(
                    "the directory of environment {env} cannot be read ({reason}); fix it or remove that environment first"
                )));
            }
        };
        let other = environment_scope::normalize(&record).map_err(|error| {
            Refusal::Unreadable(format!(
                "the directory of environment {env} cannot be resolved ({error:#})"
            ))
        })?;
        match relation(&dir, &other) {
            Some(Relation::Same) => {
                return Err(Refusal::Alias {
                    env: env.to_string(),
                    dir: other,
                });
            }
            Some(_) => {
                return Err(Refusal::Nested {
                    env: env.to_string(),
                    dir: other,
                });
            }
            None => {}
        }
    }
    env_identity::creatable_dir(&dir).map_err(Refusal::NotOwned)?;
    Ok(Candidate { dir, id })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service_registry::{Entry, Registry};

    struct Fixture {
        _temporary: tempfile::TempDir,
        base: PathBuf,
        root: PathBuf,
        home: PathBuf,
    }

    fn fixture() -> Fixture {
        let temporary = tempfile::tempdir().unwrap();
        // The program's own spelling (on Windows not the `\\?\` form
        // `canonicalize` gives).
        let base = environment_scope::normalize(temporary.path()).unwrap();
        let home = base.join("home");
        let root = home.join(".aitp");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&base, &home, &root] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
        registry::write_registry(&root, &Registry::new()).unwrap();
        Fixture {
            _temporary: temporary,
            base,
            root,
            home,
        }
    }

    /// Sets up `dir` as a registered Claude environment of `root`.
    fn set_up(fixture: &Fixture, dir: &Path) -> EnvId {
        std::fs::create_dir_all(dir).unwrap();
        let dir = environment_scope::normalize(dir).unwrap();
        let id = EnvId::parse(&environment_scope::environment_name("claude", &dir)).unwrap();
        let env_dir = id.dir(&fixture.root);
        std::fs::create_dir_all(&env_dir).unwrap();
        crate::private_file::write(
            &env_dir.join(PRODUCT_DIR_FILENAME),
            dir.to_str().unwrap().as_bytes(),
        )
        .unwrap();
        std::fs::write(env_dir.join(crate::CONFIG_FILENAME.get()), "{}").unwrap();
        let mut registry = match registry::read_registry(&fixture.root) {
            RegistryRead::Ok(registry) => registry,
            other => panic!("{other:?}"),
        };
        registry.environments.insert(
            id.to_string(),
            Entry {
                enabled: true,
                restart: 0,
                origin: None,
                hold: None,
            },
        );
        registry::write_registry(&fixture.root, &registry).unwrap();
        id
    }

    #[test]
    fn a_fresh_directory_gets_the_id_init_would_give_it() {
        let f = fixture();
        let project = f.base.join("work").join("p").join(".claude");
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        let candidate = check(&f.root, &f.home, &project, true).unwrap();
        assert_eq!(candidate.dir, project);
        assert_eq!(
            candidate.id.to_string(),
            environment_scope::environment_name("claude", &project)
        );
        // Another spelling of the same directory: the same candidate.
        let spelled = f.base.join("work").join("p").join(".").join(".claude");
        assert_eq!(check(&f.root, &f.home, &spelled, true).unwrap(), candidate);
    }

    #[test]
    fn the_root_the_defaults_and_relative_paths_are_refused() {
        let f = fixture();
        for (dir, code) in [
            (f.root.clone(), "inside_root"),
            (f.root.join("environments").join("x"), "inside_root"),
            (f.home.clone(), "inside_root"),
            (f.home.join(".claude"), "default_product_dir"),
            (f.home.join(".codex"), "default_product_dir"),
            (f.home.join(".gemini"), "default_product_dir"),
            (f.home.join(".claude").join("sub"), "default_product_dir"),
            (PathBuf::from("relative/.claude"), "dir_invalid"),
        ] {
            let refusal = check(&f.root, &f.home, &dir, true).unwrap_err();
            assert_eq!(refusal.code(), code, "{}: {refusal}", dir.display());
        }
        assert_eq!(parse_dir("relative").unwrap_err().code(), "dir_invalid");
        assert_eq!(parse_dir("/a\n/b").unwrap_err().code(), "dir_invalid");
        assert_eq!(parse_dir(" /a").unwrap_err().code(), "dir_invalid");
        assert_eq!(
            parse_dir(&format!("/{}", "a".repeat(MAX_DIR_BYTES)))
                .unwrap_err()
                .code(),
            "dir_invalid"
        );
    }

    #[test]
    fn aliases_and_nesting_with_any_environment_are_refused() {
        let f = fixture();
        let existing = f.base.join("work").join("a").join(".claude");
        let id = set_up(&f, &existing);
        let same = check(&f.root, &f.home, &existing, true).unwrap_err();
        assert_eq!(
            same,
            Refusal::Exists {
                id: id.to_string(),
                dir: existing.clone()
            }
        );
        let inside = check(&f.root, &f.home, &existing.join("deeper"), true).unwrap_err();
        assert_eq!(inside.code(), "nested", "{inside}");
        let around = check(&f.root, &f.home, existing.parent().unwrap(), true).unwrap_err();
        assert_eq!(around.code(), "nested", "{around}");
        #[cfg(unix)]
        {
            // Through a link: normalized to the same directory, its id.
            let link = f.base.join("link");
            std::os::unix::fs::symlink(&existing, &link).unwrap();
            assert_eq!(
                check(&f.root, &f.home, &link, true).unwrap_err().code(),
                "exists"
            );
        }
        // The registry cannot be read: nothing is decided.
        std::fs::write(registry::registry_path(&f.root), b"{").unwrap();
        let other = f.base.join("work").join("b").join(".claude");
        assert_eq!(
            check(&f.root, &f.home, &other, true).unwrap_err().code(),
            "unreadable"
        );
    }

    #[test]
    fn an_environment_that_exists_in_any_form_is_refused() {
        let f = fixture();
        // Registered, its config.json gone (an unfinished init): refused,
        // never taken over.
        let existing = f.base.join("work").join("a").join(".claude");
        let id = set_up(&f, &existing);
        std::fs::remove_file(id.dir(&f.root).join(crate::CONFIG_FILENAME.get())).unwrap();
        let refusal = check(&f.root, &f.home, &existing, true).unwrap_err();
        assert_eq!(refusal.code(), "exists");
        assert!(refusal.to_string().contains("init"), "{refusal}");
        // Its own check after creating it itself is not a refusal.
        assert_eq!(check(&f.root, &f.home, &existing, false).unwrap().id, id);
        // Inside it: refused (it is registered).
        assert_eq!(
            check(&f.root, &f.home, &existing.join("x"), true)
                .unwrap_err()
                .code(),
            "nested"
        );
        // Only the environment directory, as a directory, a file or a link.
        for (name, make) in [
            ("dir", 0_u8),
            ("file", 1),
            #[cfg(unix)]
            ("link", 2),
        ] {
            let project = f.base.join("work").join(name).join(".claude");
            std::fs::create_dir_all(project.parent().unwrap()).unwrap();
            let id = check(&f.root, &f.home, &project, true).unwrap().id;
            let env_dir = id.dir(&f.root);
            std::fs::create_dir_all(env_dir.parent().unwrap()).unwrap();
            match make {
                0 => std::fs::create_dir(&env_dir).unwrap(),
                1 => std::fs::write(&env_dir, b"").unwrap(),
                #[cfg(unix)]
                _ => std::os::unix::fs::symlink(f.base.join("nowhere"), &env_dir).unwrap(),
                #[cfg(not(unix))]
                _ => unreachable!(),
            }
            assert_eq!(
                check(&f.root, &f.home, &project, true).unwrap_err().code(),
                "exists",
                "{name}"
            );
            let _ = std::fs::remove_dir(&env_dir);
            let _ = std::fs::remove_file(&env_dir);
        }
        // Only the registry entry.
        let project = f.base.join("work").join("registered").join(".claude");
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        let id = check(&f.root, &f.home, &project, true).unwrap().id;
        let mut registry = match registry::read_registry(&f.root) {
            RegistryRead::Ok(registry) => registry,
            other => panic!("{other:?}"),
        };
        registry.environments.insert(
            id.to_string(),
            Entry {
                enabled: false,
                restart: 0,
                origin: None,
                hold: None,
            },
        );
        registry::write_registry(&f.root, &registry).unwrap();
        assert_eq!(
            check(&f.root, &f.home, &project, true).unwrap_err().code(),
            "exists"
        );
    }

    #[test]
    fn a_registered_id_that_does_not_parse_refuses() {
        let f = fixture();
        let path = registry::registry_path(&f.root);
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["environments"]["not-an-id"] = serde_json::json!({"enabled": true, "restart": 0});
        std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
        assert!(matches!(
            registry::read_registry(&f.root),
            RegistryRead::Ok(_)
        ));
        let project = f.base.join("work").join("p").join(".claude");
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        assert_eq!(
            check(&f.root, &f.home, &project, true).unwrap_err().code(),
            "unreadable"
        );
    }

    #[test]
    fn another_environment_without_its_directory_record_refuses() {
        let f = fixture();
        let existing = f.base.join("work").join("a").join(".claude");
        let id = set_up(&f, &existing);
        std::fs::remove_file(id.dir(&f.root).join(PRODUCT_DIR_FILENAME)).unwrap();
        let other = f.base.join("work").join("b").join(".claude");
        assert_eq!(
            check(&f.root, &f.home, &other, true).unwrap_err().code(),
            "unreadable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_root_or_environments_directory_that_is_not_private_refuses() {
        use std::os::unix::fs::PermissionsExt;
        let f = fixture();
        let project = f.base.join("work").join("p").join(".claude");
        std::fs::create_dir_all(project.parent().unwrap()).unwrap();
        let environments = f.root.join("environments");
        // A link.
        let elsewhere = f.base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &environments).unwrap();
        assert_eq!(
            check(&f.root, &f.home, &project, true).unwrap_err().code(),
            "root_unsafe"
        );
        std::fs::remove_file(&environments).unwrap();
        // Writable by others.
        std::fs::create_dir(&environments).unwrap();
        std::fs::set_permissions(&environments, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            check(&f.root, &f.home, &project, true).unwrap_err().code(),
            "root_unsafe"
        );
        std::fs::set_permissions(&environments, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check(&f.root, &f.home, &project, true).is_ok());
        std::fs::set_permissions(&f.root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            check(&f.root, &f.home, &project, true).unwrap_err().code(),
            "root_unsafe"
        );
        std::fs::set_permissions(&f.root, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let f = fixture();
        let shared = f.base.join("shared");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
        // Missing: its nearest existing ancestor decides.
        let refusal = check(&f.root, &f.home, &shared.join("p").join(".claude"), true).unwrap_err();
        assert_eq!(refusal.code(), "not_owned", "{refusal}");
        let refusal = check(&f.root, &f.home, &shared, true).unwrap_err();
        assert_eq!(refusal.code(), "not_owned", "{refusal}");
    }
}
