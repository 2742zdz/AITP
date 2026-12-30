//! Environments on the management page (multi-environment spec §3.10).
//!
//! The page addresses every per-environment route as `/api/env/<id>/…`
//! and lists environments with `GET /api/environments`. In the old layout
//! (rev 6: `<root>/services.json` does not exist) the list holds the one
//! environment this process was started in, marked `layout: "legacy"`
//! with the hint to run `migrate`; `/api/env/<that id>/…` reaches the
//! existing handlers, and every other id, adding a directory and start /
//! stop answer 409 with the same hint. The unprefixed routes stay (older
//! pages and tests).
//!
//! The new layout (`services.json` exists) is served by `single`: the
//! registry, the supervisor's receipt, the service operation layer and
//! `init --create-only`. A root whose `services.json` cannot even be
//! examined is refused, never taken for either layout.

use crate::env_context::EnvContext;
use crate::environment_scope;
use crate::provider_profiles::bin;
use serde::Serialize;
use std::path::{Path, PathBuf};

/// The environment this process serves: the one `aitp ui` was started in.
pub(crate) struct Current {
    /// `default` or `<family>-<24 hex>` (§2.1).
    pub(crate) id: String,
    /// Where `services.json` would be (the root of the environments).
    pub(crate) service_root: PathBuf,
    /// The environment's directory (`config.json`, `providers.json`).
    pub(crate) dir: PathBuf,
}

/// `default`, or a name `environment_product` accepts (§2.1 syntax).
pub(crate) fn valid_id(id: &str) -> bool {
    id == "default" || environment_scope::environment_product(id).is_some()
}

/// The id of `dir` under `root` and the root its layout is read from:
/// `<R>/environments/claude-<24 hex>` is that environment of `R`, whether it was
/// reached from `R` or named directly as the program home (then `root` is
/// the directory itself); any other directory is the default environment
/// of itself (rev 6 §2: a directory that is not a recognised environment
/// is its own root).
pub(crate) fn id_for(root: &Path, dir: &Path) -> (String, PathBuf) {
    if let Some(parent) = dir.parent()
        && parent.file_name().and_then(|name| name.to_str()) == Some("environments")
        && let Some(service_root) = parent.parent()
        && (root == dir || root == service_root)
        && let Some(name) = dir.file_name().and_then(|name| name.to_str())
        // Recognize both Claude and Codex named environments so a legacy UI
        // launched directly inside `environments/codex-*` is never misclassified
        // as `default` (which would falsely unlock Antigravity and Claude routes).
        && matches!(
            environment_scope::environment_product(name),
            Some("claude" | "codex")
        )
    {
        return (name.to_string(), service_root.to_path_buf());
    }
    ("default".to_string(), dir.to_path_buf())
}

/// The current environment, from the scope resolved at start-up (`ui` is a
/// Claude command: the default environment or a `claude-…` one).
pub(crate) fn current(env: &EnvContext, state_dir: &Path) -> Current {
    let (id, service_root) = match env.scope_dirs() {
        Some((root, directory)) => id_for(&root, &directory),
        None => ("default".to_string(), state_dir.to_path_buf()),
    };
    Current {
        id,
        service_root,
        dir: state_dir.to_path_buf(),
    }
}

/// The two layouts of rev 6 §2.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Layout {
    /// `services.json` is exactly `NotFound`.
    Legacy,
    /// It exists (whether it can be read is decided per request).
    Ready,
    /// The root is not a directory, or whether `services.json` exists
    /// could not be examined: neither layout.
    Unsupported,
}

pub(crate) fn layout(service_root: &Path) -> Layout {
    // The root must be a directory: below a regular file Windows reports
    // the missing `services.json` as NotFound too.
    if !std::fs::metadata(service_root).is_ok_and(|metadata| metadata.is_dir()) {
        return Layout::Unsupported;
    }
    match std::fs::symlink_metadata(service_root.join("services.json")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Layout::Legacy,
        Ok(_) => Layout::Ready,
        Err(_) => Layout::Unsupported,
    }
}

/// The one hint of the old layout (list, other ids, add, start / stop).
pub(crate) fn legacy_hint() -> String {
    format!("运行 `{} migrate` 后可管理多个环境", bin())
}

pub(crate) fn unsupported_hint() -> String {
    format!(
        "无法确认服务布局（services.json）；运行 {} status 查看",
        bin()
    )
}

/// `/api/env/<id>/<rest>` with a well-formed id and a non-empty rest;
/// `None` for anything else (a 404 for the caller).
pub(crate) fn split(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("/api/env/")?;
    let (id, rest) = rest.split_once('/')?;
    (valid_id(id) && !rest.is_empty()).then_some((id, rest))
}

#[derive(Serialize)]
pub(crate) struct ProductDto {
    pub(crate) family: &'static str,
    /// The product directory (`null`: no readable record).
    pub(crate) dir: Option<String>,
    /// It exists as a directory (`null` when `dir` is `null` or it could
    /// not be examined).
    pub(crate) present: Option<bool>,
}

#[derive(Serialize)]
pub(crate) struct EnvironmentDto {
    pub(crate) id: String,
    /// `default`, `claude` or `codex`.
    pub(crate) kind: &'static str,
    pub(crate) dir: String,
    pub(crate) products: Vec<ProductDto>,
    /// `confirmed | missing | unusable | mismatch` (§2.1); `legacy` in the
    /// old layout (no registry, nothing verified beyond what the page
    /// itself checks).
    pub(crate) identity: &'static str,
    /// Registered as enabled (`null`: no registry).
    pub(crate) enabled: Option<bool>,
    /// The receipt state (`starting | running | draining | stopped |
    /// failed | held`), or in the old layout what the probe shows;
    /// `null` when unknown.
    pub(crate) state: Option<&'static str>,
    pub(crate) reason: Option<String>,
    pub(crate) listen: Option<String>,
    /// The CA probe of `listen`, in the snapshot's proxy vocabulary.
    pub(crate) probe: &'static str,
    /// Provider / profile routes exist for it (Claude-capable).
    pub(crate) providers: bool,
    /// Codex multi-provider routes exist for it (`default` and `codex-*`).
    pub(crate) codex_providers: bool,
    /// Start / stop through the page.
    pub(crate) service: bool,
}

#[derive(Serialize)]
pub(crate) struct EnvironmentsDto {
    pub(crate) layout: &'static str,
    pub(crate) notice: Option<String>,
    pub(crate) can_add: bool,
    pub(crate) current: String,
    pub(crate) environments: Vec<EnvironmentDto>,
}

/// One line, ≤ 4 KiB, one trailing newline removed, absolute; read as a
/// private file without repairing anything (the page only looks).
pub(super) fn read_product_dir(dir: &Path) -> Option<PathBuf> {
    const CAP: usize = 4096;
    let raw = match crate::private_file::read_with(
        &dir.join(environment_scope::PRODUCT_DIR_FILENAME),
        CAP,
        crate::private_file::Repair::Inspect,
    ) {
        crate::private_file::PrivateRead::Bytes { bytes, .. } => bytes,
        _ => return None,
    };
    if raw.len() > CAP {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    if text.is_empty() || text.contains('\n') {
        return None;
    }
    let path = PathBuf::from(text);
    path.is_absolute().then_some(path)
}

/// `Some(false)` only when nothing is there; `None` when it could not be
/// examined.
fn is_dir(path: &Path) -> Option<bool> {
    match std::fs::metadata(path) {
        Ok(metadata) => Some(metadata.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

pub(super) fn product(family: &'static str, dir: Option<PathBuf>) -> ProductDto {
    ProductDto {
        family,
        present: dir.as_ref().and_then(|dir| is_dir(dir)),
        dir: dir.map(|dir| dir.display().to_string()),
    }
}

/// What the probe of the old layout says about the service.
fn legacy_state(probe: &str) -> Option<&'static str> {
    match probe {
        "applied" | "pending" | "refused" | "running" | "unsupported" => Some("running"),
        "not_running" => Some("stopped"),
        _ => None,
    }
}

/// The list of the old layout: only the current environment.
pub(crate) fn legacy_list(
    current: &Current,
    probe: &'static str,
    listen: Option<String>,
) -> EnvironmentsDto {
    let products = if current.id == "default" {
        let home = environment_scope::layout().ok().map(|(home, _)| home);
        let at = |name: &str| {
            home.as_ref()
                .and_then(|home| environment_scope::normalize(&home.join(name)).ok())
        };
        vec![
            product("claude", at(".claude")),
            product("codex", at(".codex")),
        ]
    } else {
        let family = environment_scope::environment_product(&current.id).unwrap_or("claude");
        vec![product(family, read_product_dir(&current.dir))]
    };
    let kind = match current.id.as_str() {
        "default" => "default",
        id => environment_scope::environment_product(id).unwrap_or("claude"),
    };
    EnvironmentsDto {
        layout: "legacy",
        notice: Some(legacy_hint()),
        can_add: false,
        current: current.id.clone(),
        environments: vec![EnvironmentDto {
            id: current.id.clone(),
            kind,
            dir: current.dir.display().to_string(),
            products,
            identity: "legacy",
            enabled: None,
            state: legacy_state(probe),
            reason: None,
            listen,
            probe,
            // Advertised capabilities match the resolved environment kind.
            providers: kind != "codex",
            codex_providers: kind != "claude",
            service: false,
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "claude-0123456789abcdef01234567";

    #[test]
    fn ids_follow_the_environment_syntax() {
        assert!(valid_id("default"));
        assert!(valid_id(NAME));
        assert!(valid_id("codex-0123456789abcdef01234567"));
        for bad in [
            "",
            "Default",
            "claude",
            "claude-0123",
            "claude-0123456789ABCDEF01234567",
            "gemini-0123456789abcdef01234567",
            "../default",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn split_takes_only_well_formed_environment_paths() {
        assert_eq!(
            split("/api/env/default/snapshot"),
            Some(("default", "snapshot"))
        );
        assert_eq!(
            split(&format!("/api/env/{NAME}/providers/p_0123456789ab/edit")),
            Some((NAME, "providers/p_0123456789ab/edit"))
        );
        assert_eq!(split("/api/env/default/"), None);
        assert_eq!(split("/api/env/default"), None);
        assert_eq!(split("/api/env/claude-12/snapshot"), None);
        assert_eq!(split("/api/env/../snapshot"), None);
        assert_eq!(split("/api/snapshot"), None);
    }

    #[test]
    fn the_id_of_a_directory() {
        let root = Path::new("/home/u/.aitp");
        assert_eq!(id_for(root, root), ("default".into(), root.to_path_buf()));
        let named = root.join("environments").join(NAME);
        assert_eq!(id_for(root, &named), (NAME.into(), root.to_path_buf()));
        // Not a recognised environment: its own root.
        let other = root.join("environments").join("project");
        assert_eq!(id_for(root, &other), ("default".into(), other.clone()));
        let elsewhere = Path::new("/srv/aitp");
        assert_eq!(
            id_for(root, elsewhere),
            ("default".into(), elsewhere.to_path_buf())
        );
        // The environment named directly as the program home
        // (`AITP_HOME=<R>/environments/claude-…`): still that environment
        // of `R`, never a default environment of its own.
        assert_eq!(id_for(&named, &named), (NAME.into(), root.to_path_buf()));
        // A Codex environment directory is recognized as that Codex environment
        // (never `default`), whether reached from `R` or named directly.
        let codex = root
            .join("environments")
            .join("codex-0123456789abcdef01234567");
        assert_eq!(
            id_for(root, &codex),
            ("codex-0123456789abcdef01234567".into(), root.to_path_buf())
        );
        assert_eq!(
            id_for(&codex, &codex),
            ("codex-0123456789abcdef01234567".into(), root.to_path_buf())
        );
        // A directory merely called `environments` elsewhere, under an
        // unrelated root, is not one.
        let unrelated = Path::new("/srv/x/environments").join(NAME);
        assert_eq!(
            id_for(root, &unrelated),
            ("default".into(), unrelated.clone())
        );
    }

    #[test]
    fn a_product_that_cannot_be_examined_is_unknown_not_absent() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(is_dir(temp.path()), Some(true));
        assert_eq!(is_dir(&temp.path().join("missing")), Some(false));
        let file = temp.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        assert_eq!(is_dir(&file), Some(false));
        // Below a regular file: not NotFound (ENOTDIR), so not "absent".
        #[cfg(unix)]
        assert_eq!(is_dir(&file.join("below")), None);
    }

    #[test]
    fn the_product_record_is_read_bounded_and_without_repair() {
        let temp = tempfile::tempdir().unwrap();
        let record = temp.path().join(environment_scope::PRODUCT_DIR_FILENAME);
        assert_eq!(read_product_dir(temp.path()), None);
        let product = temp.path().join("claude");
        let line = format!("{}\n", product.display());
        crate::private_file::write(&record, line.as_bytes()).unwrap();
        assert_eq!(read_product_dir(temp.path()), Some(product.clone()));
        crate::private_file::write(&record, &vec![b'/'; 5000]).unwrap();
        assert_eq!(read_product_dir(temp.path()), None);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            crate::private_file::write(&record, product.display().to_string().as_bytes()).unwrap();
            std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert!(read_product_dir(temp.path()).is_some());
            // Inspect: the mode is left as it was.
            let mode = std::fs::metadata(&record).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
        }
    }

    #[test]
    fn only_a_missing_services_file_is_the_old_layout() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(layout(dir.path()), Layout::Legacy);
        std::fs::write(dir.path().join("services.json"), "{}").unwrap();
        assert_eq!(layout(dir.path()), Layout::Ready);
        // A root that is not a directory cannot prove "NotFound".
        let file = dir.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(layout(&file), Layout::Unsupported);
    }

    #[test]
    fn the_old_layout_lists_only_the_current_environment() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("environments").join(NAME);
        std::fs::create_dir_all(&env).unwrap();
        let product_dir = dir.path().join("project-claude");
        std::fs::create_dir_all(&product_dir).unwrap();
        std::fs::write(
            env.join("product-dir"),
            format!("{}\n", product_dir.display()),
        )
        .unwrap();
        let current = Current {
            id: NAME.into(),
            service_root: dir.path().to_path_buf(),
            dir: env.clone(),
        };
        let list = legacy_list(&current, "not_running", Some("127.0.0.1:1".into()));
        let value = serde_json::to_value(&list).unwrap();
        assert_eq!(value["layout"], "legacy");
        assert_eq!(value["notice"], legacy_hint());
        assert_eq!(value["can_add"], false);
        assert_eq!(value["current"], NAME);
        let envs = value["environments"].as_array().unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0]["id"], NAME);
        assert_eq!(envs[0]["kind"], "claude");
        assert_eq!(envs[0]["state"], "stopped");
        assert_eq!(envs[0]["service"], false);
        assert_eq!(envs[0]["providers"], true);
        assert_eq!(
            envs[0]["products"][0]["dir"],
            product_dir.display().to_string()
        );
        assert_eq!(envs[0]["products"][0]["present"], true);
        // Every key is present (the page never takes a missing key for 0).
        for key in [
            "id",
            "kind",
            "dir",
            "products",
            "identity",
            "enabled",
            "state",
            "reason",
            "listen",
            "probe",
            "providers",
            "service",
        ] {
            assert!(envs[0].get(key).is_some(), "{key}");
        }
    }

    #[test]
    fn the_hint_names_migrate() {
        assert!(legacy_hint().contains("migrate` 后可管理多个环境"));
    }

    #[test]
    fn the_old_layout_codex_directory_advertises_codex_only_not_claude() {
        const CODEX: &str = "codex-0123456789abcdef01234567";
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("environments").join(CODEX);
        std::fs::create_dir_all(&env).unwrap();
        let current = Current {
            id: CODEX.into(),
            service_root: dir.path().to_path_buf(),
            dir: env,
        };
        let list = legacy_list(&current, "not_running", Some("127.0.0.1:1".into()));
        let value = serde_json::to_value(&list).unwrap();
        assert_eq!(value["current"], CODEX);
        assert_eq!(value["environments"][0]["kind"], "codex");
        assert_eq!(value["environments"][0]["providers"], false);
        assert_eq!(value["environments"][0]["codex_providers"], true);
    }
}
