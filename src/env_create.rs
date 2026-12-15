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
//! this user that others cannot write, and when its environment already
//! has a `config.json`.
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
    /// Its environment is already set up (`config.json` exists).
    Exists(String),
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
            Self::Exists(_) => "exists",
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
            Self::Exists(id) => write!(formatter, "environment {id} is already set up"),
            Self::Unreadable(reason) => write!(formatter, "{reason}"),
        }
    }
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
        RegistryRead::Ok(registry) => registry
            .environments
            .keys()
            .filter_map(|key| EnvId::parse(key))
            .collect::<Vec<_>>(),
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
    match std::fs::read_dir(root.join("environments")) {
        Ok(entries) => {
            for entry in entries.flatten() {
                if let Some(id) = entry.file_name().to_str().and_then(EnvId::parse)
                    && entry.path().join(crate::CONFIG_FILENAME.get()).exists()
                {
                    envs.push(id);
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

/// The checks of the page's preflight and of `init --create-only` (`dir`
/// as given; `root` and `home` normalized).
pub(crate) fn check(root: &Path, home: &Path, dir: &Path) -> Result<Candidate, Refusal> {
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
    for family in &FAMILIES {
        let default = home.join(family.default_dir);
        let default = environment_scope::normalize(&default).unwrap_or(default);
        if relation(&dir, &default).is_some() {
            return Err(Refusal::DefaultDir(default));
        }
    }
    let id = EnvId::parse(&environment_scope::environment_name("claude", &dir))
        .ok_or_else(|| Refusal::Invalid("no environment id".into()))?;
    let config = id.dir(root).join(crate::CONFIG_FILENAME.get());
    match std::fs::symlink_metadata(&config) {
        Ok(_) => return Err(Refusal::Exists(id.to_string())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(Refusal::Unreadable(format!(
                "cannot inspect {}: {error}",
                config.display()
            )));
        }
    }
    for env in other_environments(root, id)? {
        let record = match env_identity::read_product_dir(&env.dir(root).join(PRODUCT_DIR_FILENAME))
        {
            Ok(Some(record)) => record,
            // Set up without a record: nothing to overlap.
            Ok(None) => continue,
            Err(reason) => {
                return Err(Refusal::Unreadable(format!(
                    "the directory of environment {env} cannot be read ({reason}); fix it or remove that environment first"
                )));
            }
        };
        let other = environment_scope::normalize(&record).unwrap_or(record);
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
        let base = std::fs::canonicalize(temporary.path()).unwrap();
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
        let candidate = check(&f.root, &f.home, &project).unwrap();
        assert_eq!(candidate.dir, project);
        assert_eq!(
            candidate.id.to_string(),
            environment_scope::environment_name("claude", &project)
        );
        // Another spelling of the same directory: the same candidate.
        let spelled = f.base.join("work").join("p").join(".").join(".claude");
        assert_eq!(check(&f.root, &f.home, &spelled).unwrap(), candidate);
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
            let refusal = check(&f.root, &f.home, &dir).unwrap_err();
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
        let same = check(&f.root, &f.home, &existing).unwrap_err();
        assert_eq!(same, Refusal::Exists(id.to_string()));
        let inside = check(&f.root, &f.home, &existing.join("deeper")).unwrap_err();
        assert_eq!(inside.code(), "nested", "{inside}");
        let around = check(&f.root, &f.home, existing.parent().unwrap()).unwrap_err();
        assert_eq!(around.code(), "nested", "{around}");
        #[cfg(unix)]
        {
            // Through a link: normalized to the same directory, its id.
            let link = f.base.join("link");
            std::os::unix::fs::symlink(&existing, &link).unwrap();
            assert_eq!(
                check(&f.root, &f.home, &link).unwrap_err(),
                Refusal::Exists(id.to_string())
            );
        }
        // The registry cannot be read: nothing is decided.
        std::fs::write(registry::registry_path(&f.root), b"{").unwrap();
        let other = f.base.join("work").join("b").join(".claude");
        assert_eq!(
            check(&f.root, &f.home, &other).unwrap_err().code(),
            "unreadable"
        );
    }

    #[test]
    fn a_registered_environment_without_its_config_is_still_compared() {
        let f = fixture();
        let existing = f.base.join("work").join("a").join(".claude");
        let id = set_up(&f, &existing);
        std::fs::remove_file(id.dir(&f.root).join(crate::CONFIG_FILENAME.get())).unwrap();
        // Its own directory again (a leftover of a failed add): allowed.
        assert_eq!(check(&f.root, &f.home, &existing).unwrap().id, id);
        // Inside it: refused (it is registered).
        assert_eq!(
            check(&f.root, &f.home, &existing.join("x"))
                .unwrap_err()
                .code(),
            "nested"
        );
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
        let refusal = check(&f.root, &f.home, &shared.join("p").join(".claude")).unwrap_err();
        assert_eq!(refusal.code(), "not_owned", "{refusal}");
        let refusal = check(&f.root, &f.home, &shared).unwrap_err();
        assert_eq!(refusal.code(), "not_owned", "{refusal}");
    }
}
