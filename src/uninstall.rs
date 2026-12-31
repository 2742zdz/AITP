//! `uninstall`: a read-only discovery builds the plan; execution removes
//! only files the program created and values exactly equal to what it wrote.
use crate::brand::{BRAND, BrandText, BrandValue};
use crate::{environment_scope, vscode};
use anyhow::{Context, Result, bail};
use serde_json::{Map, Value};
#[cfg(any(target_os = "linux", test))]
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{BufRead, ErrorKind, IsTerminal, Write};
use std::path::{Path, PathBuf};
#[cfg(any(target_os = "macos", windows))]
use std::time::Duration;
use toml_edit::DocumentMut;

mod single;

const PLAN_MARKER: BrandText = BrandText(|| {
    format!(
        "{brand_product} uninstall plan",
        brand_product = BRAND.product_name
    )
});
#[cfg(windows)]
const RELAUNCH_FLAG: &str = "--relaunched-from";
const ENVIRONMENTS_DIR: &str = "environments";
pub(crate) const APP_HOME_FILES: &[BrandValue<&'static str>] = &[
    crate::CONFIG_FILENAME,
    crate::CA_FILENAME,
    crate::CA_KEY_FILENAME,
    BrandValue(|_| "initialization.lock"),
    BrandValue(|brand| brand.service.lock_filename),
    BrandValue(|brand| brand.service.pid_filename),
    BrandValue(|brand| brand.service.log_filename),
    BrandValue(|_| "windows-packaged-proxy-lease.json"),
];
pub(crate) const APP_HOME_DIRS: &[&str] = &["log-followers", "desktop"];
const CLAUDE_GENERIC_ENV: &[&str] = &[
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    "ENABLE_PROMPT_CACHING_1H",
    "ENABLE_TOOL_SEARCH",
    "CLAUDE_STREAM_IDLE_TIMEOUT_MS",
];
const CLAUDE_PROXY_ENV: &[&str] = &["http_proxy", "https_proxy", "all_proxy"];

#[derive(Debug, Default)]
pub(crate) struct Args {
    yes: bool,
    dry_run: bool,
    forget_unknown: bool,
    #[cfg(windows)]
    relaunched_from: Option<PathBuf>,
}

pub(crate) fn parse_args(args: &[String]) -> Result<Args> {
    let mut parsed = Args::default();
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--yes" | "-y" => parsed.yes = true,
            "--dry-run" => parsed.dry_run = true,
            "--forget-unknown-environments" => parsed.forget_unknown = true,
            #[cfg(windows)]
            RELAUNCH_FLAG => {
                index += 1;
                let path = args
                    .get(index)
                    .context("missing value for an internal flag")?;
                parsed.relaunched_from = Some(PathBuf::from(path));
            }
            other => bail!(
                "Unexpected argument for `uninstall`: {other}\n\n{}",
                crate::USAGE
            ),
        }
        index += 1;
    }
    Ok(parsed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Area {
    Services,
    Claude,
    Codex,
    Agy,
    Grok,
    VSCode,
    Certificates,
    Data,
    Program,
}

const AREAS: [Area; 9] = [
    Area::Services,
    Area::Claude,
    Area::Codex,
    Area::Agy,
    Area::Grok,
    Area::VSCode,
    Area::Certificates,
    Area::Data,
    Area::Program,
];

impl Area {
    fn label(self) -> std::borrow::Cow<'static, str> {
        match self {
            Self::Services => "Services".into(),
            Self::Claude => "Claude Code".into(),
            Self::Codex => "Codex".into(),
            Self::Agy => "agy (Google Antigravity CLI)".into(),
            Self::Grok => "grok (Grok CLI)".into(),
            Self::VSCode => "VSCode".into(),
            Self::Certificates => "Certificates".into(),
            Self::Data => {
                format!("{brand_product} data", brand_product = BRAND.product_name).into()
            }
            Self::Program => "Program".into(),
        }
    }

    /// Data and program removal run only after everything else succeeded.
    fn gated(self) -> bool {
        matches!(self, Self::Data | Self::Program)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Pending,
    Done,
    Kept(String),
    Absent,
    Failed(String),
    Skipped,
    Manual(String),
}

impl Outcome {
    fn succeeded(&self) -> bool {
        !matches!(self, Self::Failed(_) | Self::Skipped | Self::Pending)
    }
}

enum Action {
    None,
    Edit {
        path: PathBuf,
        original: Vec<u8>,
        replacement: Option<Vec<u8>>,
        /// A private file (provider profiles: the Claude settings): read only
        /// when this user owns it and replaced through `private_file`.
        private: bool,
    },
    RemoveFile(PathBuf),
    /// A file removed only once the step `after` removed what it belongs
    /// to (agy's `-session` marker after agy's token file).
    RemoveFileAfter {
        path: PathBuf,
        after: usize,
    },
    /// Restores a preserved binary (`from` -> `to`) after optional step `after`
    /// removed our shim occupying `to`.
    RestoreFile {
        from: PathBuf,
        to: PathBuf,
        after: Option<usize>,
    },
    /// Removes a directory tree only once step `after` succeeded (e.g.
    /// `<root>/agy-vscode-real` after restoring the official binary).
    RemoveTreeAfter {
        path: PathBuf,
        after: usize,
    },
    RemoveTree(PathBuf),
    RemoveEmptyDir(PathBuf),
    /// The single service's supervisor (`single`).
    StopSupervisor(single::Supervisor),
    /// The old services of one environment, through `service_migration`
    /// (`single`).
    StopOldServices(single::OldServices),
    /// An earlier `migrate-intent.json`, by path, before the old services
    /// stop (`single`).
    RemoveIntent(PathBuf),
    /// `daemon-reload` after old units were deleted (`single`).
    ReloadOldUnits,
    /// Every configured listen must be free after the stops (`single`).
    CheckListens(single::Listens),
    /// `<root>/services.json`, under L4 through L5 (`single`).
    RemoveRegistry(PathBuf),
    /// Temporary files of the root's atomic writes (`single`).
    RemoveTemporaries(PathBuf),
    /// A root lock file, after its lock is released (`single`).
    RemoveRootLock(PathBuf),
    /// The root, which must be empty by then (`single`).
    RemoveRoot(PathBuf),
    #[cfg(any(target_os = "linux", windows))]
    StopBackground {
        dir: PathBuf,
        isolated: bool,
        #[cfg(windows)]
        executables: Vec<PathBuf>,
    },
    #[cfg(target_os = "linux")]
    SystemdUnit {
        name: String,
        files: Vec<PathBuf>,
        loaded: bool,
    },
    #[cfg(target_os = "linux")]
    SystemdReload,
    #[cfg(target_os = "linux")]
    Nss {
        db: String,
        known: BTreeSet<String>,
    },
    /// Write `<env>/product-dir` once the steps in `after` succeeded.
    RecordProductDir {
        environment: PathBuf,
        product_dir: PathBuf,
        after: std::ops::Range<usize>,
    },
    #[cfg(target_os = "macos")]
    Launchd {
        target: String,
        plist: PathBuf,
    },
    #[cfg(windows)]
    Lease(PathBuf),
    #[cfg(windows)]
    RootCa(String),
    #[cfg(windows)]
    UserPath {
        directory: PathBuf,
        value: String,
        kind: String,
        replacement: String,
    },
}

struct Item {
    area: Area,
    text: String,
    action: Action,
    outcome: Outcome,
}

#[derive(Default)]
struct Plan {
    items: Vec<Item>,
    planned_paths: BTreeSet<PathBuf>,
    /// Per-environment Agy lock files that existed during initial discovery
    /// (used to fail closed if a lock file appears between confirmation and
    /// lock acquisition, B4).
    confirmed_agy_locks: BTreeSet<PathBuf>,
    /// SHA-256 digests of confirmed Agy state files (verified under held
    /// locks in `verify_per_env_agy_unchanged`, `B10`).
    confirmed_agy_digests: std::collections::BTreeMap<PathBuf, Option<String>>,
    /// Whether the plan touches the shared `~/.gemini/antigravity-cli/` token
    /// file (requiring non-blocking `.agy-token.lock`, `B6`, `B10`).
    has_agy_token_action: bool,
    edit_targets: std::collections::BTreeMap<PathBuf, usize>,
    /// Canonical shell startup file paths that `plan_agy` recorded as created
    /// by this program (so a combined agy+grok removal can delete the file when
    /// both blocks are stripped and nothing else remains).
    shell_edit_created: BTreeSet<PathBuf>,
    /// Canonical shell startup file paths where `plan_agy` had inserted a
    /// leading newline before its block (so a combined agy+grok removal can
    /// strip that newline cleanly once trailing blocks are removed too).
    shell_edit_added_newline: BTreeSet<PathBuf>,
    backups: Vec<PathBuf>,
}

impl Plan {
    fn act(&mut self, area: Area, text: impl Into<String>, action: Action) {
        if let Action::Edit {
            path, replacement, ..
        } = &action
        {
            let key = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
            if let Some(&index) = self.edit_targets.get(&key) {
                // Several references share one file: edit it once and keep it
                // when any reference is a symlink (those never delete).
                let item = &mut self.items[index];
                if let Action::Edit {
                    replacement: existing,
                    ..
                } = &mut item.action
                {
                    if existing.is_none() {
                        existing.clone_from(replacement);
                    } else if replacement.is_some() && existing != replacement {
                        item.action = Action::None;
                        item.outcome = Outcome::Failed(format!(
                            "is shared by several {brand_product} configurations that would remove different values; clean it manually",
                            brand_product = BRAND.product_name
                        ));
                    }
                }
                return;
            }
            self.edit_targets.insert(key, self.items.len());
        }
        self.items.push(Item {
            area,
            text: text.into(),
            action,
            outcome: Outcome::Pending,
        });
    }

    fn note(&mut self, area: Area, text: impl Into<String>, outcome: Outcome) {
        self.items.push(Item {
            area,
            text: text.into(),
            action: Action::None,
            outcome,
        });
    }

    fn remove_file(&mut self, area: Area, path: PathBuf) {
        if self.planned_paths.insert(path.clone()) {
            self.act(
                area,
                format!("remove {}", path.display()),
                Action::RemoveFile(path),
            );
        }
    }

    fn remove_tree(&mut self, area: Area, path: PathBuf) {
        if self.planned_paths.insert(path.clone()) {
            self.act(
                area,
                format!("remove directory {}", path.display()),
                Action::RemoveTree(path),
            );
        }
    }

    fn remove_empty_dir(&mut self, area: Area, path: PathBuf) {
        if self.planned_paths.insert(path.clone()) {
            self.act(
                area,
                format!("remove {} if it is empty", path.display()),
                Action::RemoveEmptyDir(path),
            );
        }
    }

    fn pending(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.outcome == Outcome::Pending)
            .count()
    }
}

struct Instance {
    dir: PathBuf,
    isolated: bool,
    env_name: Option<String>,
    product: Option<&'static str>,
    listen: Option<String>,
    ca_cert: Option<String>,
    claude_keys: Vec<String>,
    matched: bool,
    /// config.json exists; `has_config` when it is a configuration of this program.
    config_present: bool,
    has_config: bool,
    product_dir: Option<PathBuf>,
}

struct ProductDir {
    product: &'static str,
    dir: PathBuf,
    default: bool,
    candidates: Vec<usize>,
}

struct Discovery {
    home: PathBuf,
    root: PathBuf,
    home_is_link: bool,
    linked_environments: Vec<PathBuf>,
    instances: Vec<Instance>,
    products: Vec<ProductDir>,
    install_dirs: Vec<PathBuf>,
    default_install_dir: Option<PathBuf>,
    /// Programs and installation directories this run leaves alone, with
    /// the reason (see `removal_scope`).
    kept: Vec<(PathBuf, &'static str)>,
    #[cfg(windows)]
    worker_executables: Vec<PathBuf>,
}

pub(crate) fn run(args: Args) -> Result<()> {
    let single_service = crate::policy().service_topology == crate::ServiceTopology::Single;
    let discovery = discover_layout(&args)?;
    if single_service {
        single::refuse_environment_root(&discovery.root)?;
        single::refuse_linked_root(&discovery)?;
    }
    let mut plan = build_plan(&discovery, &args, single_service)?;
    print_plan(&discovery, &plan);
    if args.dry_run {
        println!();
        println!("Dry run: nothing was changed.");
        return Ok(());
    }
    if plan.pending() == 0 {
        println!();
        println!("Nothing to remove.");
        return finish(&plan);
    }
    // A private settings edit cannot be written on this Windows build:
    // refuse before the confirmation and the first step (stopping the
    // service).
    private_write_gate(&plan, crate::private_file::windows_build())?;
    if !args.yes && !confirm()? {
        bail!("Uninstall cancelled; nothing was changed.");
    }
    let confirmed = if single_service {
        Some(single::confirmed_entries(&plan, &args)?)
    } else {
        None
    };
    #[cfg(windows)]
    if args.relaunched_from.is_none()
        && let Some(code) = relaunch_outside_install_dir(&plan, &args, confirmed.as_ref())?
    {
        std::process::exit(code);
    }
    // No update (or Windows replacement helper) may change an installation
    // directory while this runs; nothing has changed yet if one does.
    let mut locks = match lock_install_dirs(&plan) {
        Ok(locks) => locks,
        Err(error) => {
            #[cfg(windows)]
            if args.relaunched_from.is_some() {
                schedule_temporary_copy_removal();
            }
            return Err(error);
        }
    };
    // The single service: L2 and L4 as well (after L1), held to the end;
    // under them everything is discovered again, and anything the
    // confirmed plan did not show stops the uninstall before any change.
    let mut root_locks = single::RootLocks::default();
    let mut discovery = discovery;
    let mut per_env_agy_locks = PerEnvAgyLocks::default();
    if let Some(confirmed) = &confirmed {
        let locked = single::lock_root(&discovery.root).and_then(|held| {
            let found = discover_layout(&args)?;
            single::refuse_linked_root(&found)?;
            let again = build_plan(&found, &args, single_service)?;
            single::confirm::compare(confirmed, &again)?;
            Ok((held, found, again))
        });
        match locked {
            Ok((held, found, again)) => {
                root_locks = held;
                discovery = found;
                plan = again;
            }
            Err(error) => {
                drop(locks);
                #[cfg(windows)]
                if args.relaunched_from.is_some() {
                    schedule_temporary_copy_removal();
                }
                return Err(error);
            }
        }
    } else if discovery.root.is_dir() && !discovery.home_is_link {
        // Per-environment uninstall: acquire non-blocking agy command and
        // mode locks unconditionally (not gated on pre-existing Agy files)
        // so concurrent first-time init cannot race with removal.
        // Validate against the already-confirmed plan instead of replacing
        // it with an unverified rediscovery (B4).
        let locked = lock_per_env_agy(&discovery.root).and_then(|held| {
            verify_per_env_agy_unchanged(&discovery.root, &plan, &held)?;
            place_per_env_agy_locks_last(&mut plan, &held);
            Ok(held)
        });
        match locked {
            Ok(held) => {
                per_env_agy_locks = held;
            }
            Err(error) => {
                drop(locks);
                #[cfg(windows)]
                if args.relaunched_from.is_some() {
                    schedule_temporary_copy_removal();
                }
                return Err(error);
            }
        }
    }
    // Acquire non-blocking shared home token lock whenever the plan touches
    // `~/.gemini/antigravity-cli/antigravity-oauth-token-unified` (`B6`, `B8`, `B10`).
    // Keep the lock file persistent — never unlink it after dropping the handle!
    let _token_lock = if plan.has_agy_token_action {
        match crate::agy_cli::try_lock_token_file_if_present(&discovery.home) {
            Ok(held) => held,
            Err(error) => {
                per_env_agy_locks.release_all_once();
                drop(root_locks);
                drop(locks);
                #[cfg(windows)]
                if args.relaunched_from.is_some() {
                    schedule_temporary_copy_removal();
                }
                return Err(error);
            }
        }
    } else {
        None
    };
    execute_with_agy_locks(
        &mut plan,
        &args,
        &mut locks,
        &mut root_locks,
        &discovery.root,
        &mut per_env_agy_locks,
    );
    drop(_token_lock);
    per_env_agy_locks.release_all_once();
    drop(root_locks);
    drop(locks);
    if single_service {
        single::check_program_gone(&discovery, &mut plan);
    }
    // The single service tells what to do next only after a complete run.
    let next_steps = !single_service || plan.items.iter().all(|item| item.outcome.succeeded());
    print_summary(&plan, next_steps);
    #[cfg(windows)]
    if args.relaunched_from.is_some() {
        schedule_temporary_copy_removal();
    }
    finish(&plan)
}

/// Refuses a plan that writes a private file on a Windows build without
/// private files (before 1709).
fn private_write_gate(plan: &Plan, windows_build: Option<u32>) -> Result<()> {
    let private_write = plan.items.iter().any(|item| {
        matches!(
            item.action,
            Action::Edit {
                private: true,
                replacement: Some(_),
                ..
            }
        )
    });
    match windows_build {
        Some(build) if private_write => crate::private_file::require_windows_build(build)
            .context("uninstall stopped before changing anything"),
        _ => Ok(()),
    }
}

fn discover_layout(args: &Args) -> Result<Discovery> {
    #[cfg(not(windows))]
    let _ = args;
    let (home, root) = environment_scope::layout()?;
    let mut instances = Vec::new();
    let mut linked_environments = Vec::new();
    if root.is_dir() {
        instances.push(read_instance(root.clone(), false, None, None));
        let environments = root.join(ENVIRONMENTS_DIR);
        match fs::read_dir(&environments) {
            Ok(entries) => {
                let mut found = Vec::new();
                for entry in entries {
                    let entry = entry
                        .with_context(|| format!("failed to list {}", environments.display()))?;
                    let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                        continue;
                    };
                    let Some(product) = environment_scope::environment_product(&name) else {
                        continue;
                    };
                    if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                        found.push((name, product));
                    } else if entry.file_type().is_ok_and(|kind| kind.is_symlink()) {
                        linked_environments.push(entry.path());
                    }
                }
                found.sort();
                for (name, product) in found {
                    let dir = environments.join(&name);
                    instances.push(read_instance(dir, true, Some(name), Some(product)));
                }
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to list {}", environments.display()));
            }
        }
    }

    let mut products = Vec::new();
    for (product, default_name) in [("claude", ".claude"), ("codex", ".codex")] {
        let default_dir = environment_scope::normalize(&home.join(default_name))?;
        products.push(ProductDir {
            product,
            dir: default_dir.clone(),
            default: true,
            candidates: if instances.is_empty() {
                Vec::new()
            } else {
                vec![0]
            },
        });
        if let Some(dir) = environment_scope::product_override(product)?
            && dir != default_dir
        {
            let name = environment_scope::environment_name(product, &dir);
            let candidates = match instances
                .iter()
                .position(|instance| instance.env_name.as_deref() == Some(name.as_str()))
            {
                Some(index) => vec![index],
                // Older clients configured project directories against the
                // shared default proxy before isolated environments existed.
                None if !instances.is_empty() => vec![0],
                None => Vec::new(),
            };
            products.push(ProductDir {
                product,
                dir,
                default: false,
                candidates,
            });
        }
    }
    for (index, instance) in instances.iter().enumerate() {
        let (Some(product), Some(dir)) = (instance.product, &instance.product_dir) else {
            continue;
        };
        if !products
            .iter()
            .any(|known| known.product == product && known.dir == *dir)
        {
            products.push(ProductDir {
                product,
                dir: dir.clone(),
                default: false,
                candidates: vec![index],
            });
        }
    }
    for product in &products {
        for index in &product.candidates {
            instances[*index].matched = true;
        }
    }
    if let Some(default) = instances.first_mut() {
        default.matched = true;
    }

    #[cfg(windows)]
    let exe = match &args.relaunched_from {
        Some(path) => Some(path.clone()),
        None => env::current_exe().ok(),
    };
    #[cfg(not(windows))]
    let exe = env::current_exe().ok();
    let exe_dir = exe.as_ref().and_then(|exe| {
        let name = exe.file_name()?.to_str()?;
        BRAND
            .is_executable_name(name)
            .then(|| exe.parent().map(Path::to_path_buf))
            .flatten()
    });
    let default_install_dir = default_install_dir();
    let install_override = crate::env_dir_override(BRAND.env.install_dir);
    // The explicit directory is trusted as given, so it must name one
    // place: an absolute path without `..` (a relative one would depend on
    // the working directory). Links are still followed as before.
    if let Some(dir) = &install_override
        && !explicit_install_dir_ok(dir)
    {
        bail!(
            "{} must be an absolute path without `..` components, got {}; nothing was removed",
            BRAND.env.install_dir,
            dir.display()
        );
    }
    let homes = resolved_homes();
    let mut kept = Vec::new();
    let mut install_dirs = Vec::new();
    match &install_override {
        // An explicit installation directory is trusted as given.
        Some(dir) => install_dirs.push(dir.clone()),
        // The implicit default only when it is this run's (it may be a link
        // to, or on Windows an inherited LOCALAPPDATA of, the real one);
        // a missing directory holds nothing to remove.
        None => {
            if let Some(dir) = &default_install_dir {
                if fs::symlink_metadata(dir).is_err_and(|error| error.kind() == ErrorKind::NotFound)
                {
                    install_dirs.push(dir.clone());
                } else {
                    match removal_scope(dir, homes.as_ref(), true) {
                        Ok(()) => install_dirs.push(dir.clone()),
                        Err(reason) => kept.push((dir.clone(), reason)),
                    }
                }
            }
        }
    }
    if let Some(dir) = exe_dir
        && !install_dirs.iter().any(|known| same_directory(known, &dir))
    {
        match removal_scope(&dir, homes.as_ref(), install_override.is_none()) {
            Ok(()) => install_dirs.push(dir),
            Err(reason) => {
                if !kept.iter().any(|(known, _)| same_directory(known, &dir))
                    && let Some(exe) = &exe
                {
                    kept.push((exe.clone(), reason));
                }
            }
        }
    }
    // Legacy bare-PID workers are recognized by their exact executable, which
    // is the installed program even when this process runs from a copy.
    #[cfg(windows)]
    let worker_executables = install_dirs
        .iter()
        .map(|dir| dir.join(format!("{}.exe", BRAND.binary_name)))
        .chain(exe)
        .chain(env::current_exe().ok())
        .collect();
    let raw_home = crate::env_dir_override(BRAND.env.home)
        .or_else(|| crate::home_dir().map(|home| home.join(BRAND.home_dir_name)));
    let home_is_link = raw_home.is_some_and(|path| {
        fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink())
    });
    Ok(Discovery {
        home,
        root,
        home_is_link,
        linked_environments,
        instances,
        products,
        install_dirs,
        default_install_dir,
        kept,
        #[cfg(windows)]
        worker_executables,
    })
}

/// This run's HOME/USERPROFILE and the account's own home, both resolved on
/// disk (`canonicalize`: links followed, the final on-disk spelling).
struct Homes {
    run: PathBuf,
    account: PathBuf,
}

fn resolved_homes() -> Option<Homes> {
    Some(Homes {
        run: fs::canonicalize(crate::home_dir()?).ok()?,
        account: fs::canonicalize(account_home()?).ok()?,
    })
}

const UNKNOWN_HOME: &str = "cannot resolve this run's home or the account's home, so it may not be this run's; remove it yourself if you meant to";
const OUTSIDE_HOME: &str = "outside this run's home (HOME/USERPROFILE is not the account's); remove it yourself if you meant to";
const OTHER_INSTALL_DIR: &str =
    "this run uses another install directory; remove it yourself if you meant to";
const UNKNOWN_DIR: &str = "cannot resolve it; remove it yourself if you meant to";

/// Whether this run may remove the programs in `dir`, a directory it did not
/// get from the installation directory variable: the implicit default
/// installation directory, or the running (on Windows: relaunching)
/// program's directory. `Err` is the reason it is left alone.
///
/// - Normal run (this run's home is the account's home): yes, when
///   `normal` (the running program wherever it is, e.g. a manual install
///   elsewhere, unless an installation directory is given).
/// - Isolated run (another HOME/USERPROFILE): only inside that home, and
///   never when that home contains the account's (`HOME=/`).
/// - Either home or `dir` unresolvable: no; unknown never grants removal.
///
/// Paths are compared exactly, component by component, after resolution
/// (no case folding), so a test or sandbox that runs the installed program
/// never removes the real installation.
fn removal_scope(dir: &Path, homes: Option<&Homes>, normal: bool) -> Result<(), &'static str> {
    let homes = homes.ok_or(UNKNOWN_HOME)?;
    if homes.run == homes.account {
        return if normal {
            Ok(())
        } else {
            Err(OTHER_INSTALL_DIR)
        };
    }
    let dir = fs::canonicalize(dir).map_err(|_| UNKNOWN_DIR)?;
    let inside = |path: &Path, ancestor: &Path| path.ancestors().any(|path| path == ancestor);
    if inside(&dir, &homes.run) && !inside(&homes.account, &homes.run) {
        Ok(())
    } else {
        Err(OUTSIDE_HOME)
    }
}

/// The account's own home directory, whatever HOME says.
#[cfg(unix)]
fn account_home() -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let mut buffer: Vec<libc::c_char> = vec![0; 4096];
    loop {
        // SAFETY: `entry`, `buffer` and `found` outlive the call, and the
        // strings it sets point into `buffer`.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                libc::getuid(),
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
        if status != 0 || found.is_null() || entry.pw_dir.is_null() {
            return None;
        }
        // SAFETY: a NUL-terminated string inside `buffer`.
        let dir = unsafe { std::ffi::CStr::from_ptr(entry.pw_dir) }.to_bytes();
        return (!dir.is_empty()).then(|| PathBuf::from(std::ffi::OsStr::from_bytes(dir)));
    }
}

/// The account's own profile directory, whatever USERPROFILE says.
#[cfg(windows)]
fn account_home() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_Profile, KF_FLAG_DEFAULT, SHGetKnownFolderPath};
    let mut raw = std::ptr::null_mut();
    // SAFETY: `raw` receives a buffer this function frees, also on failure.
    let status = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_Profile,
            KF_FLAG_DEFAULT as u32,
            std::ptr::null_mut(),
            &mut raw,
        )
    };
    let path = (status >= 0 && !raw.is_null()).then(|| {
        // SAFETY: a NUL-terminated wide string.
        let length = (0..)
            .take_while(|&index| unsafe { *raw.add(index) } != 0)
            .count();
        let wide = unsafe { std::slice::from_raw_parts(raw, length) };
        PathBuf::from(std::ffi::OsString::from_wide(wide))
    });
    unsafe { CoTaskMemFree(raw.cast()) };
    path.filter(|path| !path.as_os_str().is_empty())
}

fn read_instance(
    dir: PathBuf,
    isolated: bool,
    env_name: Option<String>,
    product: Option<&'static str>,
) -> Instance {
    let mut instance = Instance {
        dir,
        isolated,
        env_name,
        product,
        listen: None,
        ca_cert: None,
        claude_keys: Vec::new(),
        matched: false,
        config_present: false,
        has_config: false,
        product_dir: None,
    };
    if let (Some(product), Some(name)) = (instance.product, &instance.env_name)
        && let Ok(raw) =
            fs::read_to_string(instance.dir.join(environment_scope::PRODUCT_DIR_FILENAME))
    {
        let dir = PathBuf::from(raw.trim_end_matches(['\r', '\n']));
        // Trust the record only when it names exactly this environment.
        if dir.is_absolute() && environment_scope::environment_name(product, &dir) == *name {
            instance.product_dir = Some(dir);
        }
    }
    let raw = match fs::read(instance.dir.join(crate::CONFIG_FILENAME.get())) {
        Ok(raw) => raw,
        Err(error) => {
            instance.config_present = error.kind() != ErrorKind::NotFound;
            return instance;
        }
    };
    instance.config_present = true;
    let Ok(config) = serde_json::from_slice::<Value>(&raw) else {
        return instance;
    };
    instance.has_config = is_app_config(&config);
    if !instance.has_config {
        return instance;
    }
    let text = |value: &Value| {
        value
            .as_str()
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
    };
    instance.listen = text(&config["listen"]);
    instance.ca_cert = text(&config["ca_cert_path"]);
    match config["providers"].get("claude") {
        Some(claude) => instance.claude_keys.extend(text(&claude["api_key"])),
        None => instance.claude_keys.extend(text(&config["api_key"])),
    }
    if crate::policy().claude_routing == crate::ClaudeRouting::Store {
        instance
            .claude_keys
            .extend(crate::provider_cli::instance_claude_keys(&instance.dir));
    }
    instance
}

/// Fields every config.json of this program carries (version 2, or the version-less v1 shape).
fn is_app_config(config: &Value) -> bool {
    let text = |key: &str| config.get(key).is_some_and(Value::is_string);
    config.is_object()
        && text("listen")
        && text("ca_cert_path")
        && match config.get("version") {
            Some(version) => {
                version.as_u64() == Some(u64::from(crate::CONFIG_VERSION.get()))
                    || version.as_u64() == Some(1)
            }
            None => text("base_url") && text("api_key"),
        }
}

/// An `environments/<name>` directory the program created: a real directory
/// holding its config.json, or only the product-dir record.
fn owned_environment(instance: &Instance) -> bool {
    if !fs::symlink_metadata(&instance.dir).is_ok_and(|meta| meta.is_dir()) {
        return false;
    }
    if instance.has_config {
        return true;
    }
    // Without a config, only an environment holding nothing but program files.
    let Ok(entries) = fs::read_dir(&instance.dir) else {
        return false;
    };
    let mut record = false;
    for entry in entries {
        let Ok(entry) = entry else {
            return false;
        };
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return false;
        };
        if name == environment_scope::PRODUCT_DIR_FILENAME {
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                return false;
            }
            record = true;
        } else if name == crate::CONFIG_FILENAME.get()
            || !is_app_home_file(name)
            || !entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            return false;
        }
    }
    record && !instance.config_present
}

/// `single_service`: the single service's plan (`ServiceTopology::Single`, see
/// `single`); otherwise the per-environment one, unchanged.
fn build_plan(discovery: &Discovery, args: &Args, single_service: bool) -> Result<Plan> {
    let mut plan = Plan::default();
    if single_service {
        single::plan_supervisor(&discovery.root, &mut plan)?;
        single::plan_old_services(&discovery.root, &mut plan)?;
    } else {
        plan_services(discovery, &mut plan)?;
    }
    for product in &discovery.products {
        match product.product {
            "claude" => plan_claude(discovery, product, &mut plan),
            _ => plan_codex(discovery, product, &mut plan),
        }
        // A legacy environment mapped through the current variable is recorded,
        // so later runs find it without that variable.
        if let [index] = product.candidates[..]
            && let Some(instance) = discovery.instances.get(index)
            && !product.default
            && instance.env_name.as_deref()
                == Some(environment_scope::environment_name(product.product, &product.dir).as_str())
            && instance.has_config
            && fs::symlink_metadata(instance.dir.join(environment_scope::PRODUCT_DIR_FILENAME))
                .is_err_and(|error| error.kind() == ErrorKind::NotFound)
            && fs::symlink_metadata(&instance.dir).is_ok_and(|meta| meta.is_dir())
        {
            // Every earlier step, including edits shared with another product
            // directory, must have succeeded.
            let after = 0..plan.items.len();
            plan.act(
                if product.product == "claude" {
                    Area::Claude
                } else {
                    Area::Codex
                },
                format!(
                    "record {} as the project directory of {}",
                    product.dir.display(),
                    instance.dir.display()
                ),
                Action::RecordProductDir {
                    environment: instance.dir.clone(),
                    product_dir: product.dir.clone(),
                    after,
                },
            );
        }
    }
    // Its config.json is the only evidence of what the program wrote into that
    // project, so keep it unless the user explicitly gives up on the project.
    for instance in discovery
        .instances
        .iter()
        .filter(|i| !i.matched && i.has_config)
    {
        let (area, variable) = match instance.product {
            Some("claude") => (Area::Claude, "CLAUDE_CONFIG_DIR"),
            _ => (Area::Codex, "CODEX_HOME"),
        };
        let text = format!(
            "environment {}: its project configuration directory is unknown",
            instance.dir.display()
        );
        if args.forget_unknown {
            plan.note(
                area,
                text,
                Outcome::Manual(
                    "not cleaned (--forget-unknown-environments); its service is stopped and its data deleted"
                        .into(),
                ),
            );
        } else {
            plan.note(
                area,
                text,
                Outcome::Failed(format!(
                    "rerun with {variable}=<that project's directory> set to clean it, or add --forget-unknown-environments to leave that project's settings as they are"
                )),
            );
        }
    }
    // Before the program's user PATH entry (Windows): both edit one value.
    plan_agy(discovery, &mut plan)?;
    plan_grok(discovery, &mut plan)?;
    plan_vscode(discovery, &mut plan);
    plan_certificates(discovery, &mut plan)?;
    plan_data(discovery, &mut plan, single_service)?;
    plan_program(discovery, &mut plan)?;
    if single_service {
        single::place_root_after_program(discovery, &mut plan)?;
    }
    Ok(plan)
}

/// Edits go to a symlink's target so the user's link is kept.
fn edit_target(path: &Path, area: Area, plan: &mut Plan) -> Option<(PathBuf, String, bool)> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => match fs::canonicalize(path) {
            Ok(target) => Some((
                target.clone(),
                format!("{} (symlink to {})", path.display(), target.display()),
                true,
            )),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => {
                plan.note(
                    area,
                    path.display().to_string(),
                    Outcome::Failed(format!("cannot resolve symbolic link: {error}")),
                );
                None
            }
        },
        _ => Some((path.to_path_buf(), path.display().to_string(), false)),
    }
}

fn mask_secret(value: &str) -> String {
    let characters = value.chars().collect::<Vec<_>>();
    if characters.len() < 12 {
        return "****".into();
    }
    let tail = characters[characters.len() - 4..]
        .iter()
        .collect::<String>();
    format!("****{tail}")
}

/// [`read_existing`], or for a private file the owner-checked read.
fn read_settings(path: &Path, private: bool) -> Result<Option<Vec<u8>>> {
    if private {
        crate::private_file::read_owned(path)
    } else {
        read_existing(path)
    }
}

fn read_existing(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("failed to read {}", path.display())),
    }
}

fn json_bytes(map: &Map<String, Value>) -> Vec<u8> {
    let mut bytes =
        serde_json::to_vec_pretty(&Value::Object(map.clone())).expect("JSON serialization");
    bytes.push(b'\n');
    bytes
}

fn parse_json_object(bytes: &[u8]) -> Option<Map<String, Value>> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Some(Map::new());
    }
    serde_json::from_slice::<Value>(bytes)
        .ok()
        .and_then(crate::as_object)
}

fn collect_backups(dir: &Path, exclude_app_ca: bool, plan: &mut Plan) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut found = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            (name.contains(".bak-")
                && !(exclude_app_ca && name.starts_with(BRAND.certificates.ca_backup_prefix))
                && entry.file_type().is_ok_and(|kind| kind.is_file()))
            .then(|| entry.path())
        })
        .collect::<Vec<_>>();
    found.sort();
    plan.backups.extend(found);
}

// ---------------------------------------------------------------- Claude

struct ClaudeOwned {
    api_keys: Vec<String>,
    proxies: Vec<String>,
    ca_paths: Vec<String>,
}

#[derive(Debug, PartialEq)]
struct ClaudeRemoval {
    settings: Map<String, Value>,
    removed: Vec<String>,
    modified: Vec<String>,
    generic: Vec<String>,
}

fn claude_settings_removal(settings: &Map<String, Value>, owned: &ClaudeOwned) -> ClaudeRemoval {
    let mut result = ClaudeRemoval {
        settings: settings.clone(),
        removed: Vec::new(),
        modified: Vec::new(),
        generic: Vec::new(),
    };
    let Some(env) = settings.get("env").and_then(Value::as_object) else {
        return result;
    };
    let mut remaining = env.clone();
    let mut check = |key: &str, owned_values: &[String]| {
        let Some(value) = env.get(key) else {
            return;
        };
        if value
            .as_str()
            .is_some_and(|value| owned_values.iter().any(|owned| owned == value))
        {
            remaining.remove(key);
            result.removed.push(key.to_string());
        } else {
            result.modified.push(key.to_string());
        }
    };
    check("CLAUDE_CODE_OAUTH_TOKEN", &owned.api_keys);
    for key in CLAUDE_PROXY_ENV {
        check(key, &owned.proxies);
    }
    check(
        "no_proxy",
        &[
            crate::DEFAULT_NO_PROXY.to_string(),
            crate::LEGACY_DEFAULT_NO_PROXY.to_string(),
        ],
    );
    check("NODE_EXTRA_CA_CERTS", &owned.ca_paths);
    result.generic = CLAUDE_GENERIC_ENV
        .iter()
        .filter(|key| remaining.contains_key(**key))
        .map(|key| key.to_string())
        .collect();
    if remaining.is_empty() {
        result.settings.remove("env");
    } else {
        result
            .settings
            .insert("env".to_string(), Value::Object(remaining));
    }
    result
}

fn plan_claude(discovery: &Discovery, product: &ProductDir, plan: &mut Plan) {
    let candidates = product
        .candidates
        .iter()
        .map(|index| &discovery.instances[*index])
        .collect::<Vec<_>>();
    let owned = ClaudeOwned {
        api_keys: candidates
            .iter()
            .flat_map(|instance| instance.claude_keys.clone())
            .collect(),
        proxies: candidates
            .iter()
            .filter_map(|instance| instance.listen.as_ref())
            .map(|listen| format!("http://{listen}"))
            .collect(),
        ca_paths: candidates
            .iter()
            .filter_map(|instance| instance.ca_cert.clone())
            .collect(),
    };
    collect_backups(&product.dir, true, plan);
    if product.default {
        collect_prefixed_backups(&discovery.home, ".claude.json.bak-", plan);
    }
    let Some((path, label, _)) =
        edit_target(&product.dir.join("settings.json"), Area::Claude, plan)
    else {
        return;
    };
    // With provider profiles the settings may hold the local secret or a
    // provider key: only a file this user owns is read, and it is replaced
    // privately (never with an inherited, wider ACL).
    let private = crate::policy().private_files == crate::PrivateFiles::Strict;
    match read_settings(&path, private) {
        Ok(None) => {}
        Err(error) => plan.note(
            Area::Claude,
            label.clone(),
            Outcome::Failed(format!("{error:#}")),
        ),
        Ok(Some(original)) => match parse_json_object(&original) {
            None => plan.note(
                Area::Claude,
                label.clone(),
                Outcome::Failed("could not be parsed as a JSON object; not changed".into()),
            ),
            Some(settings) => {
                // Another local proxy program manages these settings: none
                // of their values is removed, ours included (they would be
                // indistinguishable from its own, e.g. the same API key).
                if let Some(reason) = crate::coexistence::claude_settings_evidence(&settings) {
                    plan.note(
                        Area::Claude,
                        label.clone(),
                        Outcome::Kept(format!(
                            "managed by another local proxy program ({reason}); not changed. If {brand_product} settings are also in this file (for example its API key or proxy), remove them yourself once the other program no longer needs the file",
                            brand_product = BRAND.product_name
                        )),
                    );
                    return;
                }
                let removal = claude_settings_removal(&settings, &owned);
                let modified_reason = if product.candidates.is_empty() {
                    format!(
                        "no {brand_product} configuration was found to verify that {brand_product} wrote it",
                        brand_product = BRAND.product_name
                    )
                } else {
                    format!(
                        "value differs from what {brand_product} wrote",
                        brand_product = BRAND.product_name
                    )
                };
                if !removal.removed.is_empty() {
                    let described = removal
                        .removed
                        .iter()
                        .map(|key| {
                            if key == "CLAUDE_CODE_OAUTH_TOKEN" {
                                let value = settings["env"][key].as_str().unwrap_or_default();
                                format!(
                                    "env.{key} ({brand_product} API key {})",
                                    mask_secret(value),
                                    brand_product = BRAND.product_name
                                )
                            } else {
                                format!("env.{key}")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ");
                    plan.act(
                        Area::Claude,
                        format!("edit {}: remove {described}", label),
                        Action::Edit {
                            path: path.clone(),
                            original,
                            replacement: Some(json_bytes(&removal.settings)),
                            private,
                        },
                    );
                }
                if !removal.modified.is_empty() {
                    plan.note(
                        Area::Claude,
                        format!("{}: env.{}", label, removal.modified.join(", env.")),
                        Outcome::Kept(modified_reason.clone()),
                    );
                }
                if !removal.generic.is_empty() {
                    plan.note(
                        Area::Claude,
                        format!("{}: env.{}", label, removal.generic.join(", env.")),
                        Outcome::Kept(format!(
                            "generic Claude Code settings; may have been set by {brand_product}",
                            brand_product = BRAND.product_name
                        )),
                    );
                }
            }
        },
    }
}

fn collect_prefixed_backups(dir: &Path, prefix: &str, plan: &mut Plan) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut found = entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(prefix))
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    found.sort();
    plan.backups.extend(found);
}

// ----------------------------------------------------------------- Codex

#[derive(Debug, PartialEq)]
enum AuthRemoval {
    Unchanged {
        foreign_tokens: bool,
    },
    Changed {
        auth: Map<String, Value>,
        removed: Vec<&'static str>,
    },
}

fn is_codex_placeholder_tokens(tokens: &Value) -> bool {
    let Some(tokens) = tokens.as_object() else {
        return false;
    };
    let expected = [
        ("id_token", crate::CODEX_PLACEHOLDER_ID_TOKEN.get()),
        ("access_token", crate::CODEX_PLACEHOLDER_ACCESS_TOKEN.get()),
        ("refresh_token", ""),
        ("account_id", crate::CODEX_PLACEHOLDER_ACCOUNT_ID.get()),
    ];
    tokens.len() == expected.len()
        && expected
            .iter()
            .all(|(key, value)| tokens.get(*key).and_then(Value::as_str) == Some(*value))
}

fn codex_auth_removal(auth: &Map<String, Value>) -> AuthRemoval {
    let Some(tokens) = auth.get("tokens") else {
        return AuthRemoval::Unchanged {
            foreign_tokens: false,
        };
    };
    if !is_codex_placeholder_tokens(tokens) {
        return AuthRemoval::Unchanged {
            foreign_tokens: true,
        };
    }
    let mut updated = auth.clone();
    updated.remove("tokens");
    let mut removed = vec!["tokens"];
    if auth.get("auth_mode").and_then(Value::as_str) == Some("chatgptAuthTokens") {
        updated.remove("auth_mode");
        removed.push("auth_mode");
    }
    if auth.get("OPENAI_API_KEY").is_some_and(Value::is_null) {
        updated.remove("OPENAI_API_KEY");
        removed.push("OPENAI_API_KEY");
    }
    if auth.get("last_refresh").is_some_and(Value::is_string) {
        updated.remove("last_refresh");
        removed.push("last_refresh");
    }
    AuthRemoval::Changed {
        auth: updated,
        removed,
    }
}

fn codex_generic_config(document: &DocumentMut) -> Vec<&'static str> {
    let mut kept = Vec::new();
    if document
        .get("model_provider")
        .and_then(|item| item.as_str())
        == Some("openai")
    {
        kept.push("model_provider");
    }
    if document
        .get(crate::CODEX_ENVIRONMENT_CONTEXT_TIME_KEY)
        .and_then(|item| item.as_bool())
        == Some(false)
    {
        kept.push(crate::CODEX_ENVIRONMENT_CONTEXT_TIME_KEY);
    }
    if document
        .get("features")
        .and_then(|item| item.get("respect_system_proxy"))
        .and_then(|item| item.as_bool())
        == Some(crate::codex_respect_system_proxy_enabled())
    {
        kept.push("features.respect_system_proxy");
    }
    kept
}

fn plan_codex(_discovery: &Discovery, product: &ProductDir, plan: &mut Plan) {
    if let Some((env_path, env_label, env_linked)) =
        edit_target(&product.dir.join(".env"), Area::Codex, plan)
    {
        match read_existing(&env_path) {
            Ok(None) => {}
            Err(error) => plan.note(
                Area::Codex,
                env_label.clone(),
                Outcome::Failed(format!("{error:#}")),
            ),
            Ok(Some(original)) => {
                match String::from_utf8(original.clone()) {
                    Err(_) => plan.note(
                        Area::Codex,
                        env_label.clone(),
                        Outcome::Failed("is not valid UTF-8; not changed".into()),
                    ),
                    Ok(raw) => {
                        let stripped = crate::strip_codex_ide_env_block(&raw);
                        if !stripped.complete {
                            plan.note(
                            Area::Codex,
                            env_label.clone(),
                            Outcome::Failed(
                                format!("the {brand_product} managed block has no END marker; not changed", brand_product = BRAND.product_name),
                            ),
                        );
                        } else if stripped.content != raw {
                            let delete = stripped.content.trim().is_empty() && !env_linked;
                            plan.act(
                            Area::Codex,
                            if delete {
                                format!(
                                    "remove {} (only the {brand_product} managed block remains)",
                                    env_label, brand_product = BRAND.product_name
                                )
                            } else {
                                format!("edit {}: remove the {brand_product} managed block", env_label, brand_product = BRAND.product_name)
                            },
                            Action::Edit {
                                path: env_path.clone(),
                                original,
                                replacement: (!delete).then(|| stripped.content.into_bytes()),
                                private: false,
                            },
                        );
                        }
                    }
                }
            }
        }
    }

    if let Some((auth_path, auth_label, auth_linked)) =
        edit_target(&product.dir.join("auth.json"), Area::Codex, plan)
    {
        match read_existing(&auth_path) {
            Ok(None) => {}
            Err(error) => plan.note(
                Area::Codex,
                auth_label.clone(),
                Outcome::Failed(format!("{error:#}")),
            ),
            Ok(Some(original)) => match parse_json_object(&original) {
                None => plan.note(
                    Area::Codex,
                    auth_label.clone(),
                    Outcome::Failed("could not be parsed as a JSON object; not changed".into()),
                ),
                Some(auth) => match codex_auth_removal(&auth) {
                    AuthRemoval::Changed { auth, removed } => {
                        let delete = auth.is_empty() && !auth_linked;
                        plan.act(
                            Area::Codex,
                            if delete {
                                format!(
                                    "remove {} (only the {brand_product} placeholder login remains)",
                                    auth_label, brand_product = BRAND.product_name
                                )
                            } else {
                                format!("edit {}: remove {}", auth_label, removed.join(", "))
                            },
                            Action::Edit {
                                path: auth_path.clone(),
                                original,
                                replacement: (!delete).then(|| json_bytes(&auth)),
                                private: false,
                            },
                        );
                    }
                    AuthRemoval::Unchanged {
                        foreign_tokens: true,
                    } => plan.note(
                        Area::Codex,
                        format!("{}: tokens", auth_label),
                        Outcome::Kept(format!(
                            "not the {brand_product} placeholder login",
                            brand_product = BRAND.product_name
                        )),
                    ),
                    AuthRemoval::Unchanged { .. } => {}
                },
            },
        }
    }

    if product.dir.is_dir() {
        let configs = crate::managed_codex_config_paths(&product.dir).unwrap_or_default();
        for path in &configs {
            let parsed = fs::read_to_string(path)
                .ok()
                .and_then(|raw| raw.parse::<DocumentMut>().ok());
            match parsed {
                Some(document) => {
                    let kept = codex_generic_config(&document);
                    if !kept.is_empty() {
                        plan.note(
                            Area::Codex,
                            format!("{}: {}", path.display(), kept.join(", ")),
                            Outcome::Kept(format!(
                                "generic Codex settings; may have been set by {brand_product}",
                                brand_product = BRAND.product_name
                            )),
                        );
                    }
                }
                None => plan.note(
                    Area::Codex,
                    path.display().to_string(),
                    Outcome::Kept("could not be parsed; not inspected or changed".into()),
                ),
            }
        }
        if !configs.is_empty() {
            plan.note(
                Area::Codex,
                format!(
                    "{}: keys {brand_product} removed during setup (base_url, openai_base_url, chatgpt_base_url, model_providers, features.responses_websockets[_v2])",
                    product.dir.display(), brand_product = BRAND.product_name
                ),
                Outcome::Kept(
                    "not restored; the config.toml.bak-* backups next to it hold earlier versions"
                        .into(),
                ),
            );
        }
        collect_backups(&product.dir, false, plan);
    }
}

// ---------------------------------------------------------------- VSCode

// --------------------------------------------------------------- agy

/// What `init-antigravity` / `aitp agy login` wrote outside the program
/// root: agy's token file (only while it holds one of this program's Broker
/// or Gateway placeholders), the `agy` entry and the blocks that put it on
/// `PATH` (only as written). Read-only inspection only (`Repair::Inspect`,
/// `B10`); emits zero items when this root has no owned Agy state.
fn plan_agy_token_file(
    token: &Path,
    broker: Option<&crate::agy_credentials::CredentialFile>,
    gw: Option<&crate::agy_gateway::GatewayStoreFile>,
    plan: &mut Plan,
) -> Result<()> {
    use crate::agy_cli::{self, AgyToken};
    let (read, bytes) = agy_cli::read_agy_token_bytes(token);
    match (read, bytes) {
        (AgyToken::Missing, _) => {}
        (AgyToken::NotRegular, _) => plan.note(
            Area::Agy,
            token.display().to_string(),
            Outcome::Kept("not a regular file; nothing is removed through it".into()),
        ),
        (AgyToken::Unusable(why), _) => plan.note(
            Area::Agy,
            token.display().to_string(),
            Outcome::Kept(format!("not checked ({why}); agy's own file")),
        ),
        (AgyToken::RefreshToken(value), Some(original))
            if crate::agy_gateway::is_recorded_any_placeholder(&value, broker, gw) =>
        {
            plan.has_agy_token_action = true;
            let index = plan.items.len();
            plan.act(
                Area::Agy,
                format!(
                    "remove {} (agy's sign-in through {brand_product})",
                    token.display(),
                    brand_product = BRAND.product_name
                ),
                Action::Edit {
                    path: token.to_path_buf(),
                    original,
                    replacement: None,
                    private: false,
                },
            );
            let session = agy_cli::agy_session_path(token);
            match agy_cli::read_session(&session) {
                agy_cli::Session::Missing => {}
                agy_cli::Session::Empty => plan.act(
                    Area::Agy,
                    format!("remove {}", session.display()),
                    Action::RemoveFileAfter {
                        path: session,
                        after: index,
                    },
                ),
                agy_cli::Session::Other => plan.note(
                    Area::Agy,
                    session.display().to_string(),
                    Outcome::Kept("a link, a directory or not empty; not agy's marker".into()),
                ),
            }
        }
        (AgyToken::RefreshToken(_), _) => plan.note(
            Area::Agy,
            token.display().to_string(),
            Outcome::Kept(format!(
                "not this {brand_product} home's sign-in",
                brand_product = BRAND.product_name
            )),
        ),
    }
    Ok(())
}

fn plan_agy(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    use crate::agy_cli::{self, AgyToken};
    let root = &discovery.root;
    if discovery.home_is_link {
        if crate::agy_gateway::has_any_agy_state(root) {
            plan.note(
                Area::Agy,
                format!("agy sign-in and entry of {}", root.display()),
                Outcome::Kept(format!(
                    "{brand_product} home is reached through a symbolic link; kept with it",
                    brand_product = BRAND.product_name
                )),
            );
        }
        return Ok(());
    }
    let has_root_agy_state = crate::agy_gateway::has_any_agy_state(root);
    let broker = crate::agy_credentials::CredentialStore::new(root.clone())
        .load_inspect()
        .ok()
        .flatten();
    let gw = crate::agy_gateway::read_gateway_inspect(root)
        .ok()
        .flatten();
    // Snapshot bounded, no-follow SHA-256 digests of Agy state files for
    // per-env confirmation verification (`B10`, `N5`).
    for name in [
        crate::agy_credentials::ENABLED_FILE,
        crate::agy_gateway::GATEWAY_FILE,
        crate::agy_credentials::CREDENTIALS_FILE,
        agy_cli::SHELL_STATE_FILE,
        agy_cli::VSCODE_STATE_FILE,
    ] {
        let path = root.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            plan.confirmed_agy_digests
                .insert(path.clone(), agy_state_digest_inspect(&path)?);
        }
    }
    let token = agy_cli::agy_token_path(&discovery.home);
    let standalone_token = agy_cli::agy_standalone_token_path(&discovery.home);
    let token_is_ours = matches!(
        agy_cli::read_agy_token_bytes(&token).0,
        AgyToken::RefreshToken(value)
            if crate::agy_gateway::is_recorded_any_placeholder(
                &value,
                broker.as_ref(),
                gw.as_ref(),
            )
    ) || matches!(
        agy_cli::read_agy_token_bytes(&standalone_token).0,
        AgyToken::RefreshToken(value)
            if crate::agy_gateway::is_recorded_any_placeholder(
                &value,
                broker.as_ref(),
                gw.as_ref(),
            )
    );
    // If THIS root has no owned Agy state and neither token is ours, emit
    // ZERO items (keeps `plain_uninstall` golden byte-identical and avoids
    // noisy notes about unrelated native `agy` logins, `B10`).
    if !has_root_agy_state && !token_is_ours {
        return Ok(());
    }
    plan_agy_token_file(&token, broker.as_ref(), gw.as_ref(), plan)?;
    if fs::symlink_metadata(&standalone_token).is_ok() {
        plan_agy_token_file(&standalone_token, broker.as_ref(), gw.as_ref(), plan)?;
    }

    // Managed VS Code backend shim at `~/.gemini/bin/agy(.exe)` and optional
    // preserved official binary under `<root>/agy-vscode-real/`.
    let vscode_state = agy_cli::read_vscode_state_inspect(root);
    let gemini_bin = agy_cli::vscode_bin_dir(&discovery.home);
    let gemini_entry = agy_cli::entry_path(&gemini_bin);
    let real_dir = root.join(agy_cli::VSCODE_REAL_DIR);
    let backup_path = vscode_state
        .real_backup_path
        .clone()
        .filter(|p| p.is_file())
        .or_else(|| {
            let default = agy_cli::vscode_real_backup_path(root);
            default.is_file().then_some(default)
        });
    let mut removed_gemini_index = None;
    if agy_cli::vscode_shim_owned_by_root(&discovery.home, root) {
        let idx = plan.items.len();
        plan.remove_file(Area::Agy, gemini_entry.clone());
        removed_gemini_index = Some(idx);
        let record_path = gemini_bin.join(agy_cli::SHIM_RECORD);
        if fs::symlink_metadata(&record_path).is_ok() {
            plan.remove_file(Area::Agy, record_path);
        }
        let sidecar = agy_cli::vscode_version_sidecar_path(&gemini_bin);
        if agy_cli::is_regular_file(&sidecar) {
            plan.remove_file(Area::Agy, sidecar);
        }
    }
    if let Some(backup) = backup_path {
        let should_restore =
            removed_gemini_index.is_some() || fs::symlink_metadata(&gemini_entry).is_err();
        if should_restore {
            let restore_idx = plan.items.len();
            plan.act(
                Area::Agy,
                format!(
                    "restore official VS Code backend binary {} from {}",
                    gemini_entry.display(),
                    backup.display()
                ),
                Action::RestoreFile {
                    from: backup,
                    to: gemini_entry,
                    after: removed_gemini_index,
                },
            );
            if fs::symlink_metadata(&real_dir).is_ok() {
                plan.act(
                    Area::Agy,
                    format!("remove {}", real_dir.display()),
                    Action::RemoveTreeAfter {
                        path: real_dir,
                        after: restore_idx,
                    },
                );
            }
        } else if fs::symlink_metadata(&real_dir).is_ok() {
            plan.note(
                Area::Agy,
                real_dir.display().to_string(),
                Outcome::Kept(format!(
                    "{} already holds another binary; preserved backup was kept",
                    gemini_entry.display()
                )),
            );
        }
    } else if fs::symlink_metadata(&real_dir).is_ok() {
        plan.act(
            Area::Agy,
            format!("remove {}", real_dir.display()),
            Action::RemoveTree(real_dir),
        );
    }
    let state = agy_cli::read_shell_state_inspect(root);
    for record in &state.files {
        let label = format!("agy entry block in {}", record.path.display());
        match fs::symlink_metadata(&record.path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(meta) if !meta.is_file() => plan.note(
                Area::Agy,
                label,
                Outcome::Manual("no longer a regular file; remove the block yourself".into()),
            ),
            Ok(_) | Err(_) => {
                let Some(original) = read_existing(&record.path)? else {
                    continue;
                };
                let text = String::from_utf8_lossy(&original);
                let rendered = agy_cli::render_shell_block(&root.join(agy_cli::SHIMS_DIR));
                match agy_cli::remove_shell_block(
                    &text,
                    Some((&record.block, record.added_newline)),
                    &rendered,
                ) {
                    Ok(None) => {}
                    // A file this program created for the block, with
                    // nothing else in it: removed (only while unchanged).
                    Ok(Some(next))
                        if record.created
                            && next.is_empty()
                            && String::from_utf8(original.clone()).is_ok() =>
                    {
                        plan.act(
                            Area::Agy,
                            format!(
                                "remove {} ({brand_product} created it for the agy entry block; nothing else is in it)",
                                record.path.display(),
                                brand_product = BRAND.product_name
                            ),
                            Action::Edit {
                                path: record.path.clone(),
                                original,
                                replacement: None,
                                private: false,
                            },
                        )
                    }
                    Ok(Some(next)) if String::from_utf8(original.clone()).is_ok() => {
                        let key = fs::canonicalize(&record.path)
                            .unwrap_or_else(|_| record.path.clone());
                        if record.created {
                            plan.shell_edit_created.insert(key.clone());
                        }
                        if record.added_newline {
                            plan.shell_edit_added_newline.insert(key);
                        }
                        plan.act(
                            Area::Agy,
                            format!("remove the agy entry block from {}", record.path.display()),
                            Action::Edit {
                                path: record.path.clone(),
                                original,
                                replacement: Some(next.into_bytes()),
                                private: false,
                            },
                        )
                    }
                    Ok(Some(_)) => plan.note(
                        Area::Agy,
                        label,
                        Outcome::Manual("the file is not UTF-8; remove the block yourself".into()),
                    ),
                    Err(why) => plan.note(
                        Area::Agy,
                        label,
                        Outcome::Manual(format!("{why}; remove it yourself")),
                    ),
                }
            }
        }
    }
    let shims = root.join(agy_cli::SHIMS_DIR);
    match fs::symlink_metadata(&shims) {
        Ok(meta) if meta.is_dir() => {
            // Only this platform's entry, and only one this program made;
            // the Windows record goes with it, or alone when it is a
            // record for this root and there is no entry.
            let entry = shims.join(if cfg!(windows) { "agy.exe" } else { "agy" });
            match agy_cli::entry_owner(&shims) {
                agy_cli::EntryOwner::Ours => {
                    plan.remove_file(Area::Agy, entry);
                    #[cfg(windows)]
                    if fs::symlink_metadata(shims.join(agy_cli::SHIM_RECORD)).is_ok() {
                        plan.remove_file(Area::Agy, shims.join(agy_cli::SHIM_RECORD));
                    }
                }
                agy_cli::EntryOwner::Absent =>
                {
                    #[cfg(windows)]
                    if agy_cli::record_for(&shims).is_some() {
                        plan.remove_file(Area::Agy, shims.join(agy_cli::SHIM_RECORD));
                    }
                }
                agy_cli::EntryOwner::Foreign => plan.note(
                    Area::Agy,
                    entry.display().to_string(),
                    Outcome::Kept(format!(
                        "not an entry {brand_product} made",
                        brand_product = BRAND.product_name
                    )),
                ),
            }
            // Windows' set-aside copies are Windows' only, and only when the
            // entry (or verified orphan record) is owned by us (`B7`).
            let owner = agy_cli::entry_owner(&shims);
            if owner == agy_cli::EntryOwner::Ours {
                let leftover = |name: &str| {
                    agy_cli::is_entry_leftover(name)
                        && (cfg!(windows) || !name.starts_with(agy_cli::SET_ASIDE_PREFIX))
                };
                for path in matching_files(&shims, leftover)? {
                    plan.remove_file(Area::Agy, path);
                }
            }
            plan.remove_empty_dir(Area::Agy, shims.clone());
        }
        Ok(_) => plan.note(
            Area::Agy,
            shims.display().to_string(),
            Outcome::Kept("not a directory; nothing is removed through it".into()),
        ),
        Err(_) => {}
    }
    // Also when the directory is already gone, so a rerun converges.
    // Only an entry this program added (one that was there is left).
    #[cfg(windows)]
    if state.windows_path_entry.is_some() {
        plan_windows_user_path_in(&shims, Area::Agy, plan)?;
    }
    Ok(())
}

// --------------------------------------------------------------- grok

/// What `init-grok` wrote outside the program root: our placeholder scope in
/// `~/.grok/auth.json` (respecting `$GROK_HOME` / `$GROK_AUTH_PATH`), the
/// `<root>/shims/grok` entry, and the shell blocks recorded in `grok-shell.json`.
/// Read-only inspection only; emits ZERO items when this root has no owned
/// Grok state (keeps `plain_uninstall` golden byte-identical).
fn plan_grok(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    use crate::grok_cli::{self, AuthFileRead};
    use crate::grok_gateway::{self as gw_store, XAI_AUTH_SCOPE};
    let root = &discovery.root;
    if discovery.home_is_link {
        if gw_store::has_any_grok_state(root) {
            plan.note(
                Area::Grok,
                format!("grok sign-in and entry of {}", root.display()),
                Outcome::Kept(format!(
                    "{brand_product} home is reached through a symbolic link; kept with it",
                    brand_product = BRAND.product_name
                )),
            );
        }
        return Ok(());
    }
    let has_root_grok_state = gw_store::has_any_grok_state(root);
    let gw = gw_store::read_gateway_inspect(root).ok().flatten();
    // Snapshot bounded, no-follow SHA-256 digests of Grok state files for
    // per-env confirmation verification.
    for name in [
        gw_store::LISTENER_FILE,
        gw_store::GATEWAY_FILE,
        gw_store::SHELL_STATE_FILE,
    ] {
        let path = root.join(name);
        if fs::symlink_metadata(&path).is_ok() {
            plan.confirmed_agy_digests
                .insert(path.clone(), agy_state_digest_inspect(&path)?);
        }
    }
    let grok_home = grok_cli::resolve_grok_home(&discovery.home);
    let auth_path = grok_cli::resolve_auth_json_path(&grok_home);
    let auth_read = grok_cli::read_auth_file(&auth_path);
    let auth_is_ours = matches!(
        &auth_read,
        AuthFileRead::Map { map, .. }
            if map
                .get(XAI_AUTH_SCOPE)
                .is_some_and(|entry| grok_cli::entry_is_recorded_ours(entry, gw.as_ref()))
    );
    if !has_root_grok_state && !auth_is_ours {
        return Ok(());
    }

    plan_grok_auth_cleanup(&auth_path, auth_read, gw.as_ref(), plan)?;

    let state = grok_cli::read_shell_state_inspect(root);
    for record in &state.files {
        let label = format!("grok entry block in {}", record.path.display());
        match fs::symlink_metadata(&record.path) {
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Ok(meta) if !meta.is_file() => plan.note(
                Area::Grok,
                label,
                Outcome::Manual("no longer a regular file; remove the block yourself".into()),
            ),
            Ok(_) | Err(_) => {
                let Some(original) = read_existing(&record.path)? else {
                    continue;
                };
                if String::from_utf8(original.clone()).is_err() {
                    plan.note(
                        Area::Grok,
                        label,
                        Outcome::Manual("the file is not UTF-8; remove the block yourself".into()),
                    );
                    continue;
                }
                let rendered = grok_cli::render_shell_block(&root.join(crate::agy_cli::SHIMS_DIR));
                let key = fs::canonicalize(&record.path).unwrap_or_else(|_| record.path.clone());
                if let Some(&existing_idx) = plan.edit_targets.get(&key) {
                    // Combine with an already-planned shell edit (e.g. `plan_agy`)
                    // on the same file so `Plan::act` does not treat two separate
                    // replacements of the same file as a conflict.
                    let base_text = match &plan.items[existing_idx].action {
                        Action::Edit {
                            replacement: Some(bytes),
                            private: false,
                            ..
                        } => String::from_utf8(bytes.clone()).ok(),
                        _ => None,
                    };
                    if let Some(current_text) = base_text {
                        match grok_cli::remove_shell_block(
                            &current_text,
                            Some((&record.block, record.added_newline)),
                            &rendered,
                        ) {
                            Ok(None) => {}
                            Ok(Some(mut combined_next)) => {
                                // Only remove the separator newline that Agy
                                // originally added if the Grok block occupied
                                // the end of `current_text`; preserve trailing
                                // user-added commands and their final newline
                                // byte-for-byte.
                                let grok_was_at_end = current_text.ends_with(&record.block)
                                    || current_text.ends_with(&rendered);
                                if grok_was_at_end
                                    && combined_next.ends_with('\n')
                                    && plan.shell_edit_added_newline.contains(&key)
                                {
                                    combined_next.pop();
                                }
                                let created_by_us =
                                    record.created || plan.shell_edit_created.contains(&key);
                                let item = &mut plan.items[existing_idx];
                                if let Action::Edit { replacement, .. } = &mut item.action {
                                    if created_by_us && combined_next.is_empty() {
                                        *replacement = None;
                                        item.text = format!(
                                            "remove {} ({brand_product} created it for the agy and grok entry blocks; nothing else is in it)",
                                            record.path.display(),
                                            brand_product = BRAND.product_name
                                        );
                                    } else {
                                        *replacement = Some(combined_next.into_bytes());
                                        item.text = format!(
                                            "remove the agy and grok entry blocks from {}",
                                            record.path.display()
                                        );
                                    }
                                }
                            }
                            Err(why) => plan.note(
                                Area::Grok,
                                label,
                                Outcome::Manual(format!("{why}; remove it yourself")),
                            ),
                        }
                        continue;
                    }
                }
                let text = String::from_utf8_lossy(&original);
                match grok_cli::remove_shell_block(
                    &text,
                    Some((&record.block, record.added_newline)),
                    &rendered,
                ) {
                    Ok(None) => {}
                    Ok(Some(next)) if record.created && next.is_empty() => plan.act(
                        Area::Grok,
                        format!(
                            "remove {} ({brand_product} created it for the grok entry block; nothing else is in it)",
                            record.path.display(),
                            brand_product = BRAND.product_name
                        ),
                        Action::Edit {
                            path: record.path.clone(),
                            original,
                            replacement: None,
                            private: false,
                        },
                    ),
                    Ok(Some(next)) => plan.act(
                        Area::Grok,
                        format!("remove the grok entry block from {}", record.path.display()),
                        Action::Edit {
                            path: record.path.clone(),
                            original,
                            replacement: Some(next.into_bytes()),
                            private: false,
                        },
                    ),
                    Err(why) => plan.note(
                        Area::Grok,
                        label,
                        Outcome::Manual(format!("{why}; remove it yourself")),
                    ),
                }
            }
        }
    }

    let shims = root.join(crate::agy_cli::SHIMS_DIR);
    match fs::symlink_metadata(&shims) {
        Ok(meta) if meta.is_dir() => {
            let entry = grok_cli::entry_path(&shims);
            let owner = grok_cli::entry_owner(&shims);
            match owner {
                crate::agy_cli::EntryOwner::Ours => {
                    plan.remove_file(Area::Grok, entry);
                    #[cfg(windows)]
                    if fs::symlink_metadata(shims.join(gw_store::SHIM_RECORD_FILE)).is_ok() {
                        plan.remove_file(Area::Grok, shims.join(gw_store::SHIM_RECORD_FILE));
                    }
                    let leftover = |name: &str| {
                        grok_cli::is_entry_leftover(name)
                            && (cfg!(windows) || !name.starts_with(grok_cli::SET_ASIDE_PREFIX))
                    };
                    for path in matching_files(&shims, leftover)? {
                        plan.remove_file(Area::Grok, path);
                    }
                }
                crate::agy_cli::EntryOwner::Absent =>
                {
                    #[cfg(windows)]
                    if grok_cli::record_for(&shims).is_some() {
                        plan.remove_file(Area::Grok, shims.join(gw_store::SHIM_RECORD_FILE));
                    }
                }
                crate::agy_cli::EntryOwner::Foreign => plan.note(
                    Area::Grok,
                    entry.display().to_string(),
                    Outcome::Kept(format!(
                        "not an entry {brand_product} made",
                        brand_product = BRAND.product_name
                    )),
                ),
            }
            // If `plan_agy` already scheduled `RemoveEmptyDir(shims)`, move it
            // after our `shims/grok` removal so `shims/` is actually empty when
            // both `agy` and `grok` were installed.
            plan.items.retain(
                |item| !matches!(&item.action, Action::RemoveEmptyDir(dir) if dir == &shims),
            );
            plan.planned_paths.remove(&shims);
            plan.remove_empty_dir(Area::Grok, shims.clone());
        }
        Ok(_) => plan.note(
            Area::Grok,
            shims.display().to_string(),
            Outcome::Kept("not a directory; nothing is removed through it".into()),
        ),
        Err(_) => {}
    }

    let managed_cli = root.join(grok_cli::MANAGED_GROK_CLI_DIR);
    match fs::symlink_metadata(&managed_cli) {
        Ok(meta) if meta.is_dir() => plan.remove_tree(Area::Grok, managed_cli),
        Ok(_) => plan.note(
            Area::Grok,
            managed_cli.display().to_string(),
            Outcome::Kept("not a directory; nothing is removed through it".into()),
        ),
        Err(_) => {}
    }

    // Isolated GROK_HOME may contain user sessions, config, backups, or
    // unrelated auth scopes: clean only our placeholder scope and remove the
    // directory only if empty afterward.
    let managed_home = root.join(grok_cli::MANAGED_GROK_HOME_DIR);
    match fs::symlink_metadata(&managed_home) {
        Ok(meta) if meta.is_dir() => {
            let unified_auth = managed_home.join(grok_cli::UNIFIED_EMPTY_AUTH_FILE);
            match fs::symlink_metadata(&unified_auth) {
                Ok(m) if m.file_type().is_file() => {
                    if let Ok(raw) = fs::read(&unified_auth)
                        && (raw == b"{}\n" || raw == b"{}")
                    {
                        plan.remove_file(Area::Grok, unified_auth);
                    }
                }
                Ok(_) => plan.note(
                    Area::Grok,
                    unified_auth.display().to_string(),
                    Outcome::Kept("not a regular file; nothing is removed through it".into()),
                ),
                Err(_) => {}
            }
            let managed_auth = managed_home.join("auth.json");
            if managed_auth != auth_path {
                let managed_read = grok_cli::read_auth_file(&managed_auth);
                plan_grok_auth_cleanup(&managed_auth, managed_read, gw.as_ref(), plan)?;
            }
            plan.remove_empty_dir(Area::Grok, managed_home);
        }
        Ok(_) => plan.note(
            Area::Grok,
            managed_home.display().to_string(),
            Outcome::Kept("not a directory; nothing is removed through it".into()),
        ),
        Err(_) => {}
    }

    #[cfg(windows)]
    if state.windows_path_entry.is_some() {
        plan_windows_user_path_in(&shims, Area::Grok, plan)?;
    }
    Ok(())
}

fn plan_grok_auth_cleanup(
    auth_path: &Path,
    auth_read: crate::grok_cli::AuthFileRead,
    gw: Option<&crate::grok_gateway::GrokGatewayStoreFile>,
    plan: &mut Plan,
) -> Result<()> {
    use crate::grok_cli::{self, AuthFileRead};
    use crate::grok_gateway::XAI_AUTH_SCOPE;

    match auth_read {
        AuthFileRead::Missing => {}
        AuthFileRead::NotRegular => plan.note(
            Area::Grok,
            auth_path.display().to_string(),
            Outcome::Kept("not a regular file; nothing is removed through it".into()),
        ),
        AuthFileRead::Unusable(why) => plan.note(
            Area::Grok,
            auth_path.display().to_string(),
            Outcome::Kept(format!("not checked ({why}); grok's own file")),
        ),
        AuthFileRead::Map { mut map, raw } => {
            if let Some(entry) = map.get(XAI_AUTH_SCOPE)
                && grok_cli::entry_is_recorded_ours(entry, gw)
            {
                map.remove(XAI_AUTH_SCOPE);
                let (text, replacement) = if map.is_empty() {
                    (
                        format!(
                            "remove {} (grok's placeholder sign-in through {brand_product})",
                            auth_path.display(),
                            brand_product = BRAND.product_name
                        ),
                        None,
                    )
                } else {
                    let mut next = serde_json::to_vec_pretty(&map)?;
                    next.push(b'\n');
                    (
                        format!(
                            "edit {}: remove {brand_product} Grok placeholder scope",
                            auth_path.display(),
                            brand_product = BRAND.product_name
                        ),
                        Some(next),
                    )
                };
                plan.act(
                    Area::Grok,
                    text,
                    Action::Edit {
                        path: auth_path.to_path_buf(),
                        original: raw,
                        replacement,
                        private: true,
                    },
                );
            } else if map.contains_key(XAI_AUTH_SCOPE) {
                plan.note(
                    Area::Grok,
                    auth_path.display().to_string(),
                    Outcome::Kept(format!(
                        "not this {brand_product} home's sign-in",
                        brand_product = BRAND.product_name
                    )),
                );
            }
        }
    }
    Ok(())
}

fn plan_vscode(discovery: &Discovery, plan: &mut Plan) {
    let Some(home) = crate::home_dir() else {
        return;
    };
    plan_vscode_in(discovery, &home, plan);
}

fn plan_vscode_in(discovery: &Discovery, home: &Path, plan: &mut Plan) {
    let proxies = discovery
        .instances
        .iter()
        .filter_map(|instance| instance.listen.as_deref())
        .filter_map(vscode::managed_proxy_url)
        .collect::<Vec<_>>();
    let skip_updater_guard = crate::agy_cli::vscode_shim_owned_by_other_root(home, &discovery.root);
    for settings in vscode::settings_paths(home) {
        let Some((path, label, _)) = edit_target(&settings, Area::VSCode, plan) else {
            continue;
        };
        let original = match read_existing(&path) {
            Ok(Some(original)) => original,
            Ok(None) => continue,
            Err(error) => {
                plan.note(
                    Area::VSCode,
                    label.clone(),
                    Outcome::Failed(format!("{error:#}")),
                );
                continue;
            }
        };
        let Ok(raw) = String::from_utf8(original.clone()) else {
            continue;
        };
        let mut next_raw = raw.clone();
        let mut edit_parts = Vec::new();
        let mut kept_items: Vec<String> = Vec::new();
        let mut failed_err = None;
        match vscode::remove_managed_proxy(&raw, &proxies) {
            Ok(vscode::ManagedRemoval::NotManaged) => {}
            Ok(vscode::ManagedRemoval::OtherProxy(proxy)) => plan.note(
                Area::VSCode,
                label.clone(),
                Outcome::Kept(format!(
                    "managed for {proxy}, which is not a configured {brand_product} proxy",
                    brand_product = BRAND.product_name
                )),
            ),
            Ok(vscode::ManagedRemoval::Owned {
                content,
                removed,
                kept,
            }) => {
                next_raw = content;
                let mut listed = removed.join(", ");
                if !listed.is_empty() {
                    listed.push_str(" and ");
                }
                edit_parts.push(format!(
                    "remove {listed}the {brand_product} marker",
                    brand_product = BRAND.product_name
                ));
                for k in kept {
                    kept_items.push(k.to_string());
                }
            }
            Err(error) => failed_err = Some(error),
        }
        if skip_updater_guard {
            if vscode::has_managed_antigravity_updater_guard(&next_raw) {
                plan.note(
                    Area::VSCode,
                    format!("{label}: {}", vscode::ANTIGRAVITY_RELEASE_BASE_URL_KEY),
                    Outcome::Kept(format!(
                        "still owned by another {brand_product} root",
                        brand_product = BRAND.product_name
                    )),
                );
            }
        } else {
            match vscode::remove_managed_antigravity_release_base_url(&next_raw) {
                Ok(vscode::AntigravityRemoval::NotManaged) => {}
                Ok(vscode::AntigravityRemoval::Owned {
                    content,
                    removed_key,
                    kept_key,
                }) => {
                    next_raw = content;
                    if removed_key {
                        edit_parts.push(format!(
                            "remove {} and its updater guard marker",
                            vscode::ANTIGRAVITY_RELEASE_BASE_URL_KEY
                        ));
                    } else {
                        edit_parts.push("remove the Antigravity updater guard marker".into());
                    }
                    if kept_key {
                        kept_items.push(vscode::ANTIGRAVITY_RELEASE_BASE_URL_KEY.to_string());
                    }
                }
                Err(error) => {
                    if failed_err.is_none() {
                        failed_err = Some(error);
                    }
                }
            }
        }
        if let Some(error) = failed_err {
            plan.note(
                Area::VSCode,
                label.clone(),
                Outcome::Failed(format!("{error:#}; not changed")),
            );
            continue;
        }
        if !edit_parts.is_empty() {
            plan.act(
                Area::VSCode,
                format!("edit {}: {}", label, edit_parts.join("; ")),
                Action::Edit {
                    path: path.clone(),
                    original,
                    replacement: Some(next_raw.into_bytes()),
                    private: false,
                },
            );
        }
        if !kept_items.is_empty() {
            plan.note(
                Area::VSCode,
                format!("{}: {}", label, kept_items.join(", ")),
                Outcome::Kept(format!(
                    "value differs from what {brand_product} wrote",
                    brand_product = BRAND.product_name
                )),
            );
        }
    }
}

// ---------------------------------------------------------- Certificates

fn ca_backup_paths(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let prefixes = [
        format!("{}.bak-", crate::CA_FILENAME.get()),
        format!("{}.bak-", crate::CA_KEY_FILENAME.get()),
    ];
    let mut paths = entries
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| prefixes.iter().any(|prefix| name.starts_with(prefix)))
        })
        .map(|entry| entry.path())
        .collect::<Vec<_>>();
    paths.sort();
    paths
}

fn claude_dirs(discovery: &Discovery) -> Vec<&Path> {
    discovery
        .products
        .iter()
        .filter(|product| product.product == "claude")
        .map(|product| product.dir.as_path())
        .collect()
}

fn known_ca_files(discovery: &Discovery) -> Vec<PathBuf> {
    let mut files = BTreeSet::new();
    let mut directories = discovery
        .instances
        .iter()
        .map(|instance| instance.dir.as_path())
        .collect::<Vec<_>>();
    directories.extend(claude_dirs(discovery));
    for instance in &discovery.instances {
        if let Some(path) = &instance.ca_cert {
            files.insert(PathBuf::from(path));
        }
    }
    for directory in directories {
        files.insert(directory.join(crate::CA_FILENAME.get()));
        for path in ca_backup_paths(directory) {
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(crate::CA_FILENAME.get()))
            {
                files.insert(path);
            }
        }
    }
    files.into_iter().filter(|path| path.is_file()).collect()
}

#[cfg(any(target_os = "linux", test))]
fn certificate_fingerprints(pem: &[u8]) -> Vec<String> {
    rustls_pemfile::certs(&mut std::io::Cursor::new(pem))
        .filter_map(|certificate| certificate.ok())
        .map(|certificate| format!("{:x}", Sha256::digest(certificate.as_ref())))
        .collect()
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum NssDecision {
    Remove,
    Keep,
}

#[cfg(any(target_os = "linux", test))]
fn nss_decision(exported_pem: &[u8], known: &BTreeSet<String>) -> NssDecision {
    let fingerprints = certificate_fingerprints(exported_pem);
    if !fingerprints.is_empty() && fingerprints.iter().all(|value| known.contains(value)) {
        NssDecision::Remove
    } else {
        NssDecision::Keep
    }
}

fn plan_certificates(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    let files = known_ca_files(discovery);
    #[cfg(target_os = "linux")]
    plan_nss(&files, plan);
    #[cfg(windows)]
    plan_windows_certificates(discovery, &files, plan)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    let _ = (discovery, files, plan);
    Ok(())
}

#[cfg(target_os = "linux")]
/// `Ok(None)` when the nickname is absent; launch failures are errors.
fn certutil_export(db: &str) -> Result<Option<Vec<u8>>> {
    let output = std::process::Command::new("certutil")
        .args([
            "-L",
            "-d",
            db,
            "-n",
            crate::LOCAL_PROXY_NSS_CERT_NICKNAME.get(),
            "-a",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .context("failed to run certutil")?;
    Ok(output.status.success().then_some(output.stdout))
}

#[cfg(target_os = "linux")]
fn plan_nss(files: &[PathBuf], plan: &mut Plan) {
    let Some(home) = crate::home_dir() else {
        return;
    };
    let db_dir = crate::nss_database_dir(&home);
    if !db_dir.is_dir() || !crate::nss_certutil_available() {
        return;
    }
    let db = format!("sql:{}", db_dir.display());
    let exported = match certutil_export(&db) {
        Ok(Some(exported)) => exported,
        Ok(None) => return,
        Err(error) => {
            plan.note(
                Area::Certificates,
                format!("NSS database {}", db_dir.display()),
                Outcome::Failed(format!("{error:#}")),
            );
            return;
        }
    };
    let known = files
        .iter()
        .filter_map(|path| fs::read(path).ok())
        .flat_map(|pem| certificate_fingerprints(&pem))
        .collect::<BTreeSet<_>>();
    let label = format!(
        "NSS certificate {} in {}",
        crate::LOCAL_PROXY_NSS_CERT_NICKNAME.get(),
        db_dir.display()
    );
    match nss_decision(&exported, &known) {
        NssDecision::Remove => plan.act(
            Area::Certificates,
            format!("remove {label}"),
            Action::Nss { db, known },
        ),
        NssDecision::Keep => plan.note(
            Area::Certificates,
            label,
            Outcome::Kept(format!(
                "not a known {brand_product} CA",
                brand_product = BRAND.product_name
            )),
        ),
    }
}

// ------------------------------------------------------------------ Data

struct HeldAgyLock {
    path: PathBuf,
    file: Option<fs::File>,
    pre_existing: bool,
}

/// Held per-environment Agy locks with single release-and-unlink ownership.
/// Always releases locks in strict reverse acquisition order:
/// `grok_endpoint` -> `grok_gateway` -> `grok_command` -> `mode` -> `command`
/// (B3). Once taken (`None`), a lock path is NEVER unlinked again.
#[derive(Default)]
struct PerEnvAgyLocks {
    command: Option<HeldAgyLock>,
    mode: Option<HeldAgyLock>,
    grok_command: Option<HeldAgyLock>,
    grok_gateway: Option<HeldAgyLock>,
    grok_endpoint: Option<HeldAgyLock>,
}

fn release_slot(slot: &mut Option<HeldAgyLock>) -> Result<Outcome> {
    let Some(mut lock) = slot.take() else {
        return Ok(Outcome::Absent);
    };
    #[cfg(unix)]
    let result = execute_remove_lock_file(&lock.path);
    #[cfg(unix)]
    drop(lock.file.take());
    #[cfg(not(unix))]
    let result = {
        drop(lock.file.take());
        execute_remove_lock_file(&lock.path)
    };
    result
}

impl PerEnvAgyLocks {
    fn iter_reverse(&self) -> [Option<&HeldAgyLock>; 5] {
        [
            self.grok_endpoint.as_ref(),
            self.grok_gateway.as_ref(),
            self.grok_command.as_ref(),
            self.mode.as_ref(),
            self.command.as_ref(),
        ]
    }

    fn contains(&self, path: &Path) -> bool {
        self.iter_reverse()
            .into_iter()
            .flatten()
            .any(|lock| lock.path == path)
    }

    fn release_and_remove_by_path(&mut self, path: &Path) -> Result<Outcome> {
        // Strict reverse order: release any inner locks before outer locks.
        if self.grok_endpoint.as_ref().is_some_and(|l| l.path == path) {
            return release_slot(&mut self.grok_endpoint);
        }
        if self.grok_gateway.as_ref().is_some_and(|l| l.path == path) {
            let _ = release_slot(&mut self.grok_endpoint);
            return release_slot(&mut self.grok_gateway);
        }
        if self.grok_command.as_ref().is_some_and(|l| l.path == path) {
            let _ = release_slot(&mut self.grok_endpoint);
            let _ = release_slot(&mut self.grok_gateway);
            return release_slot(&mut self.grok_command);
        }
        if self.mode.as_ref().is_some_and(|l| l.path == path) {
            let _ = release_slot(&mut self.grok_endpoint);
            let _ = release_slot(&mut self.grok_gateway);
            let _ = release_slot(&mut self.grok_command);
            return release_slot(&mut self.mode);
        }
        if self.command.as_ref().is_some_and(|l| l.path == path) {
            let _ = release_slot(&mut self.grok_endpoint);
            let _ = release_slot(&mut self.grok_gateway);
            let _ = release_slot(&mut self.grok_command);
            let _ = release_slot(&mut self.mode);
            return release_slot(&mut self.command);
        }
        Ok(Outcome::Absent)
    }

    fn release_all_once(&mut self) {
        let _ = release_slot(&mut self.grok_endpoint);
        let _ = release_slot(&mut self.grok_gateway);
        let _ = release_slot(&mut self.grok_command);
        let _ = release_slot(&mut self.mode);
        let _ = release_slot(&mut self.command);
    }
}

impl Drop for PerEnvAgyLocks {
    fn drop(&mut self) {
        // On early error / abort before execution, drop handles without
        // unlinking independently pre-existing lock files; remove only locks
        // created solely by this uninstall run. On Unix, unlink while still
        // holding the exclusive flock so a racing process cannot recreate and
        // lock the path first.
        for slot in [
            &mut self.grok_endpoint,
            &mut self.grok_gateway,
            &mut self.grok_command,
            &mut self.mode,
            &mut self.command,
        ] {
            if let Some(mut lock) = slot.take() {
                if !lock.pre_existing {
                    #[cfg(unix)]
                    {
                        let _ = fs::remove_file(&lock.path);
                        drop(lock.file.take());
                    }
                    #[cfg(not(unix))]
                    {
                        drop(lock.file.take());
                        let _ = fs::remove_file(&lock.path);
                    }
                } else {
                    drop(lock.file.take());
                }
            }
        }
    }
}

/// Atomically determines whether `path` existed independently before locking
/// (`create_new(true)` avoids a metadata-then-open TOCTOU window, B4).
fn open_and_try_lock_exclusive(path: &Path, busy_msg: &str) -> Result<HeldAgyLock> {
    let (file, pre_existing) = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
    {
        Ok(file) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            (file, false)
        }
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            (crate::private_file::open_lock(path)?, true)
        }
        Err(error) => {
            return Err(error).with_context(|| format!("failed to open {}", path.display()));
        }
    };
    match file.try_lock() {
        Ok(()) => Ok(HeldAgyLock {
            path: path.to_path_buf(),
            file: Some(file),
            pre_existing,
        }),
        Err(fs::TryLockError::WouldBlock) => {
            // Never unlink on WouldBlock: another process may have just
            // acquired a lock on this path (even if we created it).
            drop(file);
            bail!("{busy_msg}")
        }
        Err(fs::TryLockError::Error(error)) => {
            drop(file);
            if !pre_existing {
                let _ = fs::remove_file(path);
            }
            Err(error).with_context(|| format!("cannot lock {}", path.display()))
        }
    }
}

/// Acquires non-blocking Agy (`agy-command.lock`, `agy-mode.lock`) and Grok
/// (`grok-command.lock`, `grok-gateway.lock`, `grok-endpoint.lock`) locks for
/// a per-environment uninstall (fails closed if any lock is busy).
fn lock_per_env_agy(root: &Path) -> Result<PerEnvAgyLocks> {
    let mut held = PerEnvAgyLocks::default();
    let bin = BRAND.binary_name;
    let command_path = root.join(crate::agy_cli::COMMAND_LOCK);
    let command_msg = format!(
        "an `{bin} agy login` or `{bin} agy logout` is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed"
    );
    held.command = Some(open_and_try_lock_exclusive(&command_path, &command_msg)?);
    let mode_path = root.join(crate::agy_gateway::MODE_LOCK_FILE);
    let mode_msg = format!(
        "an `{bin} agy` mode transition is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed"
    );
    held.mode = Some(open_and_try_lock_exclusive(&mode_path, &mode_msg)?);
    let grok_cmd_path = root.join(crate::grok_gateway::COMMAND_LOCK_FILE);
    let grok_cmd_msg = format!(
        "an `{bin} init-grok` or `{bin} grok logout` is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed"
    );
    held.grok_command = Some(open_and_try_lock_exclusive(&grok_cmd_path, &grok_cmd_msg)?);
    let grok_gw_path = root.join(crate::grok_gateway::GATEWAY_LOCK_FILE);
    let grok_gw_msg = format!(
        "a `{bin} grok` credential update is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed"
    );
    held.grok_gateway = Some(open_and_try_lock_exclusive(&grok_gw_path, &grok_gw_msg)?);
    let grok_ep_path = root.join(crate::grok_gateway::ENDPOINT_LOCK_FILE);
    let grok_ep_msg = format!(
        "a `{bin} grok` listener update is in progress; rerun `{bin} uninstall` after it finishes. Nothing was removed"
    );
    held.grok_endpoint = Some(open_and_try_lock_exclusive(&grok_ep_path, &grok_ep_msg)?);
    Ok(held)
}

/// Verifies under the held Agy locks that no new Agy file (including an
/// independently created lock file!) appeared and the root did not turn into
/// a symlink between confirmation and execution (B4).
/// Bounded, no-follow SHA-256 digest of an Agy state file for uninstall
/// confirmation (`N5`). Refuses symlinks, files over 64 KiB, and unreadable
/// targets.
fn agy_state_digest_inspect(path: &Path) -> Result<Option<String>> {
    use sha2::Digest;
    match crate::private_file::read_with(
        path,
        crate::agy_gateway::MAX_FILE_BYTES,
        crate::private_file::Repair::Inspect,
    ) {
        crate::private_file::PrivateRead::Missing => Ok(None),
        crate::private_file::PrivateRead::Unreadable(reason) => {
            bail!(
                "cannot inspect {} for uninstall confirmation ({reason}); nothing was removed",
                path.display()
            );
        }
        crate::private_file::PrivateRead::Bytes { bytes, .. } => {
            if bytes.len() > crate::agy_gateway::MAX_FILE_BYTES {
                bail!(
                    "{} exceeds the maximum size for uninstall confirmation; nothing was removed",
                    path.display()
                );
            }
            let digest = sha2::Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>();
            Ok(Some(digest))
        }
    }
}

fn verify_per_env_agy_unchanged(
    root: &Path,
    confirmed: &Plan,
    held: &PerEnvAgyLocks,
) -> Result<()> {
    if fs::symlink_metadata(root).is_ok_and(|meta| meta.file_type().is_symlink()) {
        bail!(
            "{} changed into a symbolic link after confirmation; rerun `{bin} uninstall`. Nothing was removed",
            root.display(),
            bin = BRAND.binary_name
        );
    }
    for lock in held.iter_reverse().into_iter().flatten() {
        if lock.pre_existing && !confirmed.confirmed_agy_locks.contains(&lock.path) {
            bail!(
                "{} appeared after confirmation; rerun `{bin} uninstall`. Nothing was removed",
                lock.path.display(),
                bin = BRAND.binary_name
            );
        }
    }
    for (path, expected_digest) in &confirmed.confirmed_agy_digests {
        let current_digest = agy_state_digest_inspect(path)?;
        if &current_digest != expected_digest {
            bail!(
                "{} changed after confirmation; rerun `{bin} uninstall`. Nothing was removed",
                path.display(),
                bin = BRAND.binary_name
            );
        }
    }
    for path in matching_files(root, crate::agy_credentials::is_agy_file)?
        .into_iter()
        .chain(matching_files(root, crate::grok_gateway::is_grok_file)?)
    {
        if held.contains(&path) {
            continue;
        }
        if !confirmed.planned_paths.contains(&path) {
            bail!(
                "{} changed after confirmation; rerun `{bin} uninstall`. Nothing was removed",
                path.display(),
                bin = BRAND.binary_name
            );
        }
    }
    Ok(())
}

/// Ensures pre-existing held Agy & Grok locks are removed LAST in strict
/// reverse acquisition order (`grok-endpoint.lock`, `grok-gateway.lock`,
/// `grok-command.lock`, `agy-mode.lock`, `agy-command.lock`), right before
/// `RemoveEmptyDir(root)` and never inside the sorted data file list (B3).
fn place_per_env_agy_locks_last(plan: &mut Plan, held: &PerEnvAgyLocks) {
    plan.items.retain(|item| match &item.action {
        Action::RemoveFile(path) | Action::RemoveRootLock(path) => !held.contains(path),
        _ => true,
    });
    let root_parent = held.command.as_ref().and_then(|l| l.path.parent());
    let insert_at = plan
        .items
        .iter()
        .position(|item| {
            matches!(&item.action, Action::RemoveEmptyDir(dir) if Some(dir.as_path()) == root_parent)
        })
        .unwrap_or(plan.items.len());
    let mut offset = 0usize;
    for lock in held.iter_reverse().into_iter().flatten() {
        if lock.pre_existing {
            plan.items.insert(
                insert_at + offset,
                Item {
                    area: Area::Data,
                    text: format!("remove {} (after releasing its lock)", lock.path.display()),
                    action: Action::RemoveRootLock(lock.path.clone()),
                    outcome: Outcome::Pending,
                },
            );
            offset += 1;
        }
    }
}

/// The program's own files in an environment directory: its own, and the
/// state files the installed Gateway extension declares.
pub(crate) fn is_app_home_file(name: &str) -> bool {
    let infix = BRAND.config.temp_file_infix;
    APP_HOME_FILES.iter().map(BrandValue::get).any(|file| {
        name == file
            || name.starts_with(&format!("{file}.bak-"))
            || name.starts_with(&format!(".{file}.{infix}-"))
    }) || crate::runtime::gateway()
        .owned_state_files()
        .iter()
        .any(|file| file.owns(name, infix))
        || crate::agy_credentials::is_agy_file(name)
        || crate::grok_gateway::is_grok_file(name)
        || (crate::policy().claude_routing == crate::ClaudeRouting::Store
            && crate::provider_store::is_store_file(name))
}

pub(crate) fn is_claude_ca_file(name: &str) -> bool {
    [crate::CA_FILENAME.get(), crate::CA_KEY_FILENAME.get()]
        .iter()
        .any(|file| name == *file || name.starts_with(&format!("{file}.bak-")))
}

fn matching_files(dir: &Path, filter: fn(&str) -> bool) -> Result<Vec<PathBuf>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to list {}", dir.display()));
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.with_context(|| format!("failed to list {}", dir.display()))?;
        if entry.file_name().to_str().is_some_and(filter)
            && entry.file_type().is_ok_and(|kind| !kind.is_dir())
        {
            paths.push(entry.path());
        }
    }
    paths.sort();
    Ok(paths)
}

fn plan_data(discovery: &Discovery, plan: &mut Plan, single_service: bool) -> Result<()> {
    let root = &discovery.root;
    let is_link =
        |path: &Path| fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink());
    let link_kept = || Outcome::Kept("symbolic link; nothing is removed through it".into());
    if root.is_dir() && discovery.home_is_link {
        plan.note(
            Area::Data,
            root.display().to_string(),
            Outcome::Kept(
                format!("{brand_product} home is reached through a symbolic link; no {brand_product} data inside it is deleted (its services are still stopped), delete it yourself", brand_product = BRAND.product_name),
            ),
        );
    } else if root.is_dir() {
        let app_config = discovery.instances.first().is_some_and(|i| i.has_config);
        for path in matching_files(root, is_app_home_file)? {
            // The lock files held during data removal go last (single service
            // via `single::plan_root`; per-environment via
            // `place_per_env_agy_locks_last`) so they stay locked while every
            // Agy data file is removed (B3).
            if path
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    matches!(
                        name,
                        crate::agy_cli::COMMAND_LOCK | crate::agy_gateway::MODE_LOCK_FILE
                    ) || (!single_service
                        && matches!(
                            name,
                            crate::grok_gateway::COMMAND_LOCK_FILE
                                | crate::grok_gateway::GATEWAY_LOCK_FILE
                                | crate::grok_gateway::ENDPOINT_LOCK_FILE
                        ))
                        || (single_service
                            && (single::is_held_lock_file(name)
                                || single::is_lookalike_temporary(name)))
                })
            {
                continue;
            }
            if path
                .file_name()
                .is_some_and(|name| name == crate::CONFIG_FILENAME.get())
                && !app_config
            {
                plan.note(
                    Area::Data,
                    path.display().to_string(),
                    Outcome::Kept(format!(
                        "not a {brand_product} configuration",
                        brand_product = BRAND.product_name
                    )),
                );
                continue;
            }
            plan.remove_file(Area::Data, path);
        }
        for name in APP_HOME_DIRS {
            let path = root.join(name);
            match fs::symlink_metadata(&path) {
                Ok(meta) if meta.is_dir() => plan.remove_tree(Area::Data, path),
                Ok(_) => plan.note(Area::Data, path.display().to_string(), link_kept()),
                // The single service may create it while this runs.
                Err(_) if single_service && *name == "log-followers" => {
                    plan.remove_tree(Area::Data, path)
                }
                Err(_) => {}
            }
        }
        let environments = root.join(ENVIRONMENTS_DIR);
        let environments_linked = is_link(&environments);
        for instance in discovery.instances.iter().filter(|i| i.isolated) {
            let label = instance.dir.display().to_string();
            if environments_linked {
                plan.note(Area::Data, label, link_kept());
            } else if owned_environment(instance) {
                plan.remove_tree(Area::Data, instance.dir.clone());
            } else {
                plan.note(
                    Area::Data,
                    label,
                    Outcome::Kept(format!(
                        "not a {brand_product} environment (no {brand_product} config.json)",
                        brand_product = BRAND.product_name
                    )),
                );
            }
        }
        for path in &discovery.linked_environments {
            plan.note(Area::Data, path.display().to_string(), link_kept());
        }
        if environments.is_dir() && !environments_linked {
            plan.remove_empty_dir(Area::Data, environments);
        }
        // Re-plan data only after `plan_data`: pre-existing Agy & Grok lock
        // files are excluded from the sorted loop above, so add them after all
        // data removals in strict reverse acquisition order for dry-run
        // visibility in per-environment mode too (B3).
        if !single_service {
            for name in [
                crate::grok_gateway::ENDPOINT_LOCK_FILE,
                crate::grok_gateway::GATEWAY_LOCK_FILE,
                crate::grok_gateway::COMMAND_LOCK_FILE,
                crate::agy_gateway::MODE_LOCK_FILE,
                crate::agy_cli::COMMAND_LOCK,
            ] {
                let path = root.join(name);
                if fs::symlink_metadata(&path).is_ok() && plan.planned_paths.insert(path.clone()) {
                    plan.confirmed_agy_locks.insert(path.clone());
                    plan.act(
                        Area::Data,
                        format!("remove {} (after releasing its lock)", path.display()),
                        Action::RemoveRootLock(path),
                    );
                }
            }
        }
        if single_service {
            single::plan_root(root, plan);
        } else {
            plan.remove_empty_dir(Area::Data, root.clone());
        }
    }
    for dir in claude_dirs(discovery) {
        for path in matching_files(dir, is_claude_ca_file)? {
            plan.remove_file(Area::Data, path);
        }
    }
    #[cfg(windows)]
    if let Some(local) = env::var_os("LOCALAPPDATA") {
        let runtime = PathBuf::from(local)
            .join(BRAND.windows_app_dir_name)
            .join("desktop-runtime");
        if runtime.is_dir() {
            plan.remove_tree(Area::Data, runtime);
        }
    }
    Ok(())
}

// --------------------------------------------------------------- Program

pub(crate) fn is_program_file(name: &str) -> bool {
    let binary = BRAND.binary_name;
    BRAND.is_executable_name(name)
        || name.strip_suffix(".exe").unwrap_or(name) == format!("{binary}-previous")
        || name.starts_with(BRAND.update.backup_prefix)
        || name.starts_with(BRAND.update.candidate_prefix)
        || name.starts_with(&format!(".{binary}.install."))
        || name.starts_with(&format!(".{binary}.replace."))
}

/// An explicit installation directory names one place: absolute (on
/// Windows with a drive or UNC/verbatim prefix) and without `..`.
fn explicit_install_dir_ok(dir: &Path) -> bool {
    dir.is_absolute()
        && !dir
            .components()
            .any(|part| part == std::path::Component::ParentDir)
}

fn default_install_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        env::var_os("LOCALAPPDATA")
            .filter(|value| !value.is_empty())
            .map(|local| {
                PathBuf::from(local)
                    .join(BRAND.windows_app_dir_name)
                    .join("bin")
            })
            .or_else(|| {
                env::var_os("USERPROFILE")
                    .filter(|value| !value.is_empty())
                    .map(|home| {
                        // One component, spelled exactly as before (`/` separators).
                        PathBuf::from(home)
                            .join(format!("AppData/Local/{}/bin", BRAND.windows_app_dir_name))
                    })
            })
    }
    #[cfg(not(windows))]
    {
        crate::home_dir().map(|home| home.join(".local/bin"))
    }
}

fn same_directory(left: &Path, right: &Path) -> bool {
    let canonical = |path: &Path| fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let (left, right) = (canonical(left), canonical(right));
    if cfg!(windows) {
        left.to_string_lossy().to_lowercase() == right.to_string_lossy().to_lowercase()
    } else {
        left == right
    }
}

#[cfg(windows)]
fn same_file(left: &Path, right: &Path) -> bool {
    left.parent()
        .zip(right.parent())
        .is_some_and(|(left, right)| same_directory(left, right))
        && left
            .file_name()
            .map(|name| name.to_string_lossy().to_lowercase())
            == right
                .file_name()
                .map(|name| name.to_string_lossy().to_lowercase())
}

/// The lock files of every existing installation directory, when this brand
/// serializes installation changes (none on Unix, which locks directories).
fn install_lock_files(discovery: &Discovery) -> Vec<PathBuf> {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if crate::serializes_installation_changes() {
        return discovery
            .install_dirs
            .iter()
            .filter(|dir| dir.is_dir())
            .flat_map(|dir| {
                crate::update_candidate::installation_lock_files(dir, BRAND.update.candidate_prefix)
            })
            .collect();
    }
    let _ = discovery;
    Vec::new()
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
type InstallLocks = Vec<crate::InstallationLock>;
#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
type InstallLocks = Vec<()>;

/// Locks, against updates, every installation directory the plan removes
/// program files (and so, on Windows, the lock files) from, when this brand
/// serializes installation changes; fails, before any change, while one is
/// held. The plan names every lock file this creates.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn lock_install_dirs(plan: &Plan) -> Result<InstallLocks> {
    if !crate::serializes_installation_changes() {
        return Ok(Vec::new());
    }
    let mut dirs: Vec<&Path> = Vec::new();
    for item in &plan.items {
        if let (Area::Program, Action::RemoveFile(path)) = (item.area, &item.action)
            && let Some(dir) = path.parent()
            && !dirs.contains(&dir)
        {
            dirs.push(dir);
        }
    }
    dirs.into_iter()
        .map(|dir| {
            crate::lock_installation(dir, BRAND.update.candidate_prefix, BRAND.binary_name).context(
                "uninstall stopped before changing any configuration, service or program file",
            )
        })
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn lock_install_dirs(_plan: &Plan) -> Result<InstallLocks> {
    Ok(Vec::new())
}

fn is_main_program(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| BRAND.is_executable_name(name))
}

/// Auxiliary files go first and the main program last, so any failure keeps
/// a runnable client, its directory and its PATH entry.
fn plan_program(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    let default = &discovery.default_install_dir;
    let mut files = Vec::new();
    for dir in &discovery.install_dirs {
        files.extend(matching_files(dir, is_program_file)?);
    }
    // The installation locks (Windows lock files) are held while the other
    // files go and removed last: planned even when absent, because taking
    // the lock creates them.
    let lock_files = install_lock_files(discovery);
    files.retain(|path| !lock_files.contains(path));
    // Only where there is an installation to lock (a program file or a lock
    // file): all of that directory's lock files, since locking it (see
    // `lock_install_dirs`) creates any that are missing.
    let lock_files: Vec<_> = lock_files
        .iter()
        .filter(|lock| {
            lock_files
                .iter()
                .chain(&files)
                .any(|other| other.parent() == lock.parent() && other.exists())
        })
        .cloned()
        .collect();
    let (main, auxiliary): (Vec<_>, Vec<_>) =
        files.into_iter().partition(|path| is_main_program(path));
    for path in auxiliary.into_iter().chain(main).chain(lock_files) {
        plan.remove_file(Area::Program, path);
    }
    for (path, reason) in &discovery.kept {
        plan.note(
            Area::Program,
            path.display().to_string(),
            Outcome::Kept((*reason).into()),
        );
    }
    for dir in &discovery.install_dirs {
        let windows_default = cfg!(windows)
            && default
                .as_ref()
                .is_some_and(|default| same_directory(default, dir));
        if windows_default && dir.is_dir() {
            plan.remove_empty_dir(Area::Program, dir.clone());
            if let Some(parent) = dir.parent() {
                plan.remove_empty_dir(Area::Program, parent.to_path_buf());
            }
        } else if cfg!(windows) && !windows_default && dir.is_dir() {
            plan.note(
                Area::Program,
                format!("user PATH entry for {}", dir.display()),
                Outcome::Kept("custom install directory; PATH is not changed".into()),
            );
        }
    }
    // Also when the directory is already gone or the install is custom, so
    // a rerun converges.
    #[cfg(windows)]
    if let Some(default) = default {
        plan_windows_user_path(default, plan)?;
    }
    Ok(())
}

// --------------------------------------------------------------- Services

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_service_file_name(name: &str, prefix: &str, suffix: &str) -> bool {
    let Some(middle) = name
        .strip_prefix(prefix)
        .and_then(|rest| rest.strip_suffix(suffix))
    else {
        return false;
    };
    middle.is_empty()
        || middle.strip_prefix('-').is_some_and(|hash| {
            hash.len() == 24
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

#[cfg(target_os = "linux")]
fn systemd_load_state(name: &str) -> Option<String> {
    let output = crate::systemctl_user_command()
        .args(["--user", "show", name, "--property", "LoadState", "--value"])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(target_os = "linux")]
fn plan_services(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    for instance in &discovery.instances {
        match crate::linux_background_state_at(&instance.dir) {
            Ok(Some(state))
                if crate::linux_background_state_matches_at(
                    &state,
                    &instance.dir,
                    instance.isolated,
                )
                .unwrap_or(false) =>
            {
                plan.act(
                    Area::Services,
                    format!(
                        "stop the background proxy of {} (pid {})",
                        instance.dir.display(),
                        state.pid
                    ),
                    Action::StopBackground {
                        dir: instance.dir.clone(),
                        isolated: instance.isolated,
                    },
                );
            }
            Ok(_) => {}
            Err(error) => plan.note(
                Area::Services,
                format!("background proxy state of {}", instance.dir.display()),
                Outcome::Failed(format!(
                    "{error:#}; it cannot identify a process. Stop any remaining {brand_product} proxy, delete the state file, then rerun", brand_product = BRAND.product_name
                )),
            ),
        }
    }

    let systemd = crate::ensure_systemd_user_available().is_ok();
    let unit_dir = crate::user_systemd_dir()?;
    let wants_dir = unit_dir.join("default.target.wants");
    let mut names = discovery
        .instances
        .iter()
        .map(|instance| {
            format!(
                "{}{}.service",
                BRAND.service.systemd_unit_prefix,
                environment_scope::service_suffix_for(&discovery.root, &instance.dir)
            )
        })
        .collect::<BTreeSet<_>>();
    for dir in [&unit_dir, &wants_dir] {
        if let Ok(entries) = fs::read_dir(dir) {
            names.extend(entries.flatten().filter_map(|entry| {
                let name = entry.file_name().to_str()?.to_string();
                is_service_file_name(&name, BRAND.service.systemd_unit_prefix, ".service")
                    .then_some(name)
            }));
        }
    }
    let mut units = 0;
    for name in names {
        let files = [unit_dir.join(&name), wants_dir.join(&name)]
            .into_iter()
            .filter(|path| fs::symlink_metadata(path).is_ok())
            .collect::<Vec<_>>();
        let loaded = if systemd {
            match systemd_load_state(&name) {
                Some(state) => !state.is_empty() && state != "not-found",
                None => {
                    plan.note(
                        Area::Services,
                        format!("systemd user unit {name}"),
                        Outcome::Failed("could not query its state; it was not stopped".into()),
                    );
                    continue;
                }
            }
        } else {
            false
        };
        if !loaded && files.is_empty() {
            continue;
        }
        if !systemd {
            plan.note(
                Area::Services,
                format!("systemd user unit {name}"),
                Outcome::Failed(format!(
                    "systemd --user is not reachable, so it cannot be stopped. Run `systemctl --user disable --now {name}` in a login session, or delete {} if it no longer runs, then rerun",
                    files
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(" and ")
                )),
            );
            continue;
        }
        units += 1;
        plan.act(
            Area::Services,
            format!("stop, disable and delete systemd user unit {name}"),
            Action::SystemdUnit {
                name,
                files,
                loaded,
            },
        );
    }
    if systemd && units > 0 {
        plan.act(
            Area::Services,
            "reload the systemd user manager",
            Action::SystemdReload,
        );
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn plan_services(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    let domain = crate::launchctl_gui_domain()?;
    let agents = crate::launchd_agents_dir()?;
    let mut labels = discovery
        .instances
        .iter()
        .map(|instance| {
            format!(
                "{}{}",
                BRAND.service.launchd_label,
                environment_scope::service_suffix_for(&discovery.root, &instance.dir)
            )
        })
        .collect::<BTreeSet<_>>();
    if let Ok(entries) = fs::read_dir(&agents) {
        labels.extend(entries.flatten().filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            is_service_file_name(&name, BRAND.service.launchd_label, ".plist")
                .then(|| name.trim_end_matches(".plist").to_string())
        }));
    }
    for label in labels {
        let target = format!("{domain}/{label}");
        let plist = agents.join(format!("{label}.plist"));
        let loaded = crate::macos_launchd_loaded(&target);
        if !loaded && fs::symlink_metadata(&plist).is_err() {
            continue;
        }
        plan.act(
            Area::Services,
            format!("stop and delete LaunchAgent {label}"),
            Action::Launchd { target, plist },
        );
    }
    Ok(())
}

#[cfg(windows)]
fn plan_services(discovery: &Discovery, plan: &mut Plan) -> Result<()> {
    for instance in &discovery.instances {
        let followers_dir = instance.dir.join("log-followers");
        if fs::symlink_metadata(&followers_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
            plan.note(
                Area::Services,
                followers_dir.display().to_string(),
                Outcome::Failed(
                    format!("is a symbolic link; {brand_product} does not follow it. Remove the link and rerun", brand_product = BRAND.product_name)
                        .into(),
                ),
            );
            continue;
        }
        let followers =
            fs::read_dir(&followers_dir).is_ok_and(|mut entries| entries.next().is_some());
        match crate::windows_background_process_at(
            &instance.dir,
            instance.isolated,
            false,
            &discovery.worker_executables,
        ) {
            Ok(process) if process.is_some() || followers => {
                let pid = process
                    .map(|process| format!(" (pid {})", process.pid))
                    .unwrap_or_default();
                plan.act(
                    Area::Services,
                    format!(
                        "stop the background proxy and log followers of {}{pid}",
                        instance.dir.display()
                    ),
                    Action::StopBackground {
                        dir: instance.dir.clone(),
                        isolated: instance.isolated,
                        executables: discovery.worker_executables.clone(),
                    },
                );
            }
            Ok(_) => {}
            Err(error) => plan.note(
                Area::Services,
                format!("background proxy state of {}", instance.dir.display()),
                Outcome::Failed(format!(
                    "{error:#}; it cannot identify a process. Close any remaining {brand_product} proxy, delete the state file, then rerun", brand_product = BRAND.product_name
                )),
            ),
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn plan_services(_discovery: &Discovery, _plan: &mut Plan) -> Result<()> {
    Ok(())
}

// ---------------------------------------------------------------- Windows

#[cfg(windows)]
fn powershell(
    script: &str,
    variables: &[(&str, &std::ffi::OsStr)],
    timeout: Duration,
) -> Result<String> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("powershell")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .envs(variables.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to start PowerShell")?;
    let deadline = std::time::Instant::now() + timeout;
    while child.try_wait()?.is_none() {
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "PowerShell did not finish within {} seconds",
                timeout.as_secs()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "PowerShell failed: {}",
            stderr
                .lines()
                .find(|line| !line.trim().is_empty())
                .unwrap_or("unknown error")
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(windows)]
fn plan_windows_certificates(
    discovery: &Discovery,
    files: &[PathBuf],
    plan: &mut Plan,
) -> Result<()> {
    // Certificates a lease lists are decided by its Lease action alone.
    let mut thumbprints = Vec::new();
    for instance in &discovery.instances {
        for lease in [
            instance
                .dir
                .join("desktop")
                .join(crate::WINDOWS_PACKAGED_PROXY_LEASE_FILENAME),
            instance
                .dir
                .join(crate::WINDOWS_PACKAGED_PROXY_LEASE_FILENAME),
        ] {
            // The lease's directories below the program home must not be links.
            if lease
                .ancestors()
                .skip(1)
                .take_while(|parent| {
                    parent.starts_with(&discovery.root) && *parent != discovery.root
                })
                .any(|parent| {
                    fs::symlink_metadata(parent).is_ok_and(|meta| meta.file_type().is_symlink())
                })
            {
                plan.note(
                    Area::Certificates,
                    lease.display().to_string(),
                    Outcome::Failed(
                        format!("its directory is a symbolic link; {brand_product} does not follow it. Remove the link and rerun", brand_product = BRAND.product_name)
                            .into(),
                    ),
                );
                continue;
            }
            match crate::read_legacy_windows_packaged_proxy_lease_marker(&lease) {
                Ok(Some(marker)) => {
                    thumbprints.extend(marker.added_ca_thumbprints.iter().cloned());
                    plan.act(
                        Area::Certificates,
                        format!(
                            "restore the legacy Windows Desktop proxy lease {}",
                            lease.display()
                        ),
                        Action::Lease(lease),
                    );
                }
                Ok(None) => {}
                Err(error) => plan.note(
                    Area::Certificates,
                    lease.display().to_string(),
                    Outcome::Failed(format!("{error:#}")),
                ),
            }
        }
    }
    // Each installed certificate from the instances' CA files, with its own
    // DER (the file's copy), so it is decided by its own identity. A file
    // that exists but cannot be read, or a certificate block that does not
    // decode, is reported (`errors`), never skipped silently.
    const SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$found=@{}
$errors=New-Object System.Collections.Generic.List[string]
foreach($file in ($env:@@ENV@@CA_FILES -split "`n")){
  if([string]::IsNullOrWhiteSpace($file)){continue}
  if(-not (Test-Path -LiteralPath $file -PathType Leaf)){continue}
  try{ $pem=[IO.File]::ReadAllText($file) }catch{ $errors.Add("${file}: $($_.Exception.Message)"); continue }
  # A file with any problem contributes no certificate and is reported
  # (main stopped reading such a file at its first failure but kept what
  # it had collected; dropping the whole file removes at most less).
  $blocks=[regex]::Matches($pem,'-----BEGIN CERTIFICATE-----(?<der>.*?)-----END CERTIFICATE-----',[Text.RegularExpressions.RegexOptions]::Singleline)
  if(([regex]::Matches($pem,'-----BEGIN CERTIFICATE-----')).Count -ne $blocks.Count){ $errors.Add("${file}: unterminated certificate block"); continue }
  $mine=@{}
  try{
    foreach($m in $blocks){
      $raw=[Convert]::FromBase64String($m.Groups['der'].Value)
      $c=[Security.Cryptography.X509Certificates.X509Certificate2]::new($raw)
      $mine[$c.Thumbprint.ToUpperInvariant()]=[Convert]::ToBase64String($raw); $c.Dispose()
    }
  }catch{ $errors.Add("${file}: $($_.Exception.Message)"); continue }
  foreach($k in $mine.Keys){ $found[$k]=$mine[$k] }
}
$present=@($found.Keys | Sort-Object | Where-Object { Test-Path -LiteralPath ('Cert:\CurrentUser\Root\'+$_) } | ForEach-Object { [pscustomobject]@{t=$_;der=$found[$_]} })
ConvertTo-Json -Compress -Depth 3 -InputObject ([pscustomobject]@{present=$present;errors=@($errors)})
"#;
    let files = files
        .iter()
        .map(|path| path.to_string_lossy().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let output = match powershell(
        &crate::script_brand::render(SCRIPT),
        &[(
            crate::script_brand::env("CA_FILES").as_str(),
            std::ffi::OsStr::new(&files),
        )],
        Duration::from_secs(60),
    ) {
        Ok(output) => output,
        Err(error) => {
            plan.note(
                Area::Certificates,
                "Windows CurrentUser\\Root certificates",
                Outcome::Failed(format!("could not inspect: {error:#}")),
            );
            return Ok(());
        }
    };
    plan_root_certificates(&output, &thumbprints, plan);
    Ok(())
}

/// One CurrentUser\Root certificate the inspection found, and its owner.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq)]
enum RootCertificate {
    Remove(String),
    Foreign(String, String),
}

/// Reads the inspection script's output: installed certificates of the
/// instances' CA files (each decided by its own DER; those a lease lists
/// are left to the lease) and the errors met. Output that is not the
/// expected shape is an error.
#[cfg(any(windows, test))]
fn root_certificates(
    output: &str,
    leased: &[String],
) -> std::result::Result<(Vec<RootCertificate>, Vec<String>), String> {
    let leased: std::collections::HashSet<String> = leased
        .iter()
        .map(|thumbprint| thumbprint.to_ascii_uppercase())
        .collect();
    let value: Value = serde_json::from_str(output.trim())
        .map_err(|error| format!("unexpected inspection output: {error}"))?;
    if !value.is_object() {
        return Err(format!("unexpected inspection output: {value}"));
    }
    let list = |key: &str| -> std::result::Result<Vec<Value>, String> {
        match value.get(key) {
            Some(Value::Array(values)) => Ok(values.clone()),
            Some(Value::Null) => Ok(Vec::new()),
            None => Err(format!("inspection output without {key}")),
            Some(single @ (Value::Object(_) | Value::String(_))) => Ok(vec![single.clone()]),
            Some(other) => Err(format!("unexpected inspection {key}: {other}")),
        }
    };
    let errors = list("errors")?
        .iter()
        .map(|error| {
            error
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| error.to_string())
        })
        .collect();
    let mut certificates = Vec::new();
    for item in list("present")? {
        let thumbprint = item
            .get("t")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("inspection entry without a thumbprint: {item}"))?
            .to_string();
        if leased.contains(&thumbprint.to_ascii_uppercase()) {
            continue;
        }
        let owner = item
            .get("der")
            .and_then(Value::as_str)
            .and_then(|der| {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.decode(der).ok()
            })
            .context("certificate data is missing")
            .and_then(|der| crate::coexistence::classify_certificate(&der));
        // Only a confirmed foreign CA is kept; ours, unknown and
        // unidentifiable ones are removed by thumbprint as before.
        certificates.push(match owner {
            Ok(crate::coexistence::CertificateOwner::Foreign(organization)) => {
                RootCertificate::Foreign(thumbprint, organization)
            }
            Ok(_) | Err(_) => RootCertificate::Remove(thumbprint),
        });
    }
    Ok((certificates, errors))
}

#[cfg(windows)]
fn plan_root_certificates(output: &str, leased: &[String], plan: &mut Plan) {
    let (certificates, errors) = match root_certificates(output, leased) {
        Ok(found) => found,
        // Reported, not failed: as before, an inspection that yields no
        // certificate removes none and does not stop the uninstall.
        Err(error) => {
            plan.note(
                Area::Certificates,
                "Windows CurrentUser\\Root certificates",
                Outcome::Kept(format!(
                    "WARN could not read the inspection ({error}); no certificate is removed"
                )),
            );
            return;
        }
    };
    for error in errors {
        plan.note(
            Area::Certificates,
            "CA file",
            Outcome::Kept(format!(
                "WARN could not be read ({error}); certificates it may hold are not removed"
            )),
        );
    }
    for certificate in certificates {
        match certificate {
            RootCertificate::Remove(thumbprint) => plan.act(
                Area::Certificates,
                format!(
                    "remove {brand_product} CA {thumbprint} from Windows CurrentUser\\Root (Windows may ask you to confirm)", brand_product = BRAND.product_name
                ),
                Action::RootCa(thumbprint),
            ),
            RootCertificate::Foreign(thumbprint, organization) => plan.note(
                Area::Certificates,
                format!("CA {thumbprint} in Windows CurrentUser\\Root"),
                Outcome::Kept(format!(
                    "installation CA of \"{organization}\", another local proxy program"
                )),
            ),
        }
    }
}

/// The uninstall outcome of a lease restore: a failed removal fails the
/// step, as before (the gate keeps data and program; the lease keeps the
/// certificates for a rerun); another program's CA kept and a certificate
/// still listed after its removal do not.
#[cfg(any(windows, test))]
fn lease_outcome(settled: &crate::LeaseCertificates) -> Outcome {
    if !settled.pending.is_empty() {
        Outcome::Failed(format!(
            "CA(s) {} could not be removed; they and the lease are kept, rerun uninstall",
            settled.pending.join(", ")
        ))
    } else if !settled.foreign.is_empty() || !settled.lingering.is_empty() {
        let mut notes = Vec::new();
        if !settled.foreign.is_empty() {
            notes.push(format!(
                "CA(s) {} belong to another local proxy program and are kept",
                settled.foreign.join(", ")
            ));
        }
        if !settled.lingering.is_empty() {
            notes.push(format!(
                "CA(s) {} are still listed after their removal; remove them in certmgr.msc if needed",
                settled.lingering.join(", ")
            ));
        }
        Outcome::Kept(format!("lease settled; {}", notes.join("; ")))
    } else {
        Outcome::Done
    }
}

#[cfg(any(windows, test))]
fn remove_path_entries(value: &str, directory: &str) -> Option<String> {
    let target = directory.trim_end_matches('\\').to_uppercase();
    let parts = value.split(';').collect::<Vec<_>>();
    let kept = parts
        .iter()
        .filter(|part| part.trim_end_matches('\\').to_uppercase() != target)
        .copied()
        .collect::<Vec<_>>();
    (kept.len() != parts.len()).then(|| kept.join(";"))
}

/// Whether the user PATH holds `directory` (as one entry).
#[cfg(windows)]
pub(crate) fn user_path_contains(directory: &Path) -> Result<bool> {
    Ok(read_user_path()?.is_some_and(|(value, _)| {
        remove_path_entries(&value, &directory.to_string_lossy()).is_some()
    }))
}

/// The user PATH value and its registry kind (`None`: no value).
#[cfg(windows)]
fn read_user_path() -> Result<Option<(String, String)>> {
    const SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$false)
if($null -eq $k){'{}';exit 0}
try{
  $v=$k.GetValue('Path',$null,'DoNotExpandEnvironmentNames')
  if($null -eq $v){'{}';exit 0}
  [pscustomobject]@{value=[string]$v;kind=[string]$k.GetValueKind('Path')}|ConvertTo-Json -Compress
}finally{$k.Close()}
"#;
    let output = powershell(SCRIPT, &[], Duration::from_secs(30))?;
    let parsed = serde_json::from_str::<Value>(&output).unwrap_or(Value::Null);
    Ok(match (parsed["value"].as_str(), parsed["kind"].as_str()) {
        (Some(value), Some(kind)) => Some((value.to_string(), kind.to_string())),
        _ => None,
    })
}

#[cfg(windows)]
fn plan_windows_user_path(directory: &Path, plan: &mut Plan) -> Result<()> {
    plan_windows_user_path_in(directory, Area::Program, plan)
}

/// Plans removing `directory` from the user PATH. A later entry of the
/// same plan starts from the value an earlier one leaves (they run in
/// plan order).
#[cfg(windows)]
fn plan_windows_user_path_in(directory: &Path, area: Area, plan: &mut Plan) -> Result<()> {
    let read = match read_user_path() {
        Ok(read) => read,
        Err(error) => {
            plan.note(
                area,
                "user PATH",
                Outcome::Failed(format!("could not inspect: {error:#}")),
            );
            return Ok(());
        }
    };
    let Some((value, kind)) = read else {
        return Ok(());
    };
    let value = plan
        .items
        .iter()
        .rev()
        .find_map(|item| match &item.action {
            Action::UserPath { replacement, .. } => Some(replacement.clone()),
            _ => None,
        })
        .unwrap_or(value);
    let value = value.as_str();
    let kind = kind.as_str();
    if let Some(replacement) = remove_path_entries(value, &directory.to_string_lossy()) {
        plan.act(
            area,
            format!(
                "remove {} from the user PATH once the directory is removed",
                directory.display()
            ),
            Action::UserPath {
                directory: directory.to_path_buf(),
                value: value.to_string(),
                kind: kind.to_string(),
                replacement,
            },
        );
    }
    Ok(())
}

/// What `prepend_user_path` (Windows) did.
#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PathChange {
    Added,
    /// It was there already, further back.
    Moved,
    Unchanged,
}

/// Puts `directory` first on the user PATH (the agy entry). A user
/// without a PATH value, or a directory that cannot be one PATH entry
/// (`;`, `%`), is refused (the caller tells them to add it).
#[cfg(windows)]
pub(crate) fn prepend_user_path(directory: &Path) -> Result<PathChange> {
    let entry = directory.to_string_lossy();
    if entry.contains([';', '%', '\n', '\r']) {
        bail!("{} cannot be one PATH entry", directory.display());
    }
    let (value, kind) = read_user_path()?.context("the user has no PATH value")?;
    let rest = remove_path_entries(&value, &entry);
    let change = if rest.is_some() {
        PathChange::Moved
    } else {
        PathChange::Added
    };
    let rest = rest.unwrap_or_else(|| value.clone());
    let next = if rest.is_empty() {
        entry.to_string()
    } else {
        format!("{entry};{rest}")
    };
    if next == value {
        return Ok(PathChange::Unchanged);
    }
    powershell(
        &crate::script_brand::render(USER_PATH_SCRIPT),
        &[
            (
                crate::script_brand::env("PATH_OLD").as_str(),
                std::ffi::OsStr::new(&value),
            ),
            (
                crate::script_brand::env("PATH_NEW").as_str(),
                std::ffi::OsStr::new(&next),
            ),
            (
                crate::script_brand::env("PATH_KIND").as_str(),
                std::ffi::OsStr::new(&kind),
            ),
        ],
        Duration::from_secs(30),
    )?;
    Ok(change)
}

/// Replaces the user PATH value and broadcasts the change (brand template).
#[cfg(any(windows, test, feature = "contract"))]
pub(crate) const USER_PATH_SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$k=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment',$true)
try{
  $current=[string]$k.GetValue('Path',$null,'DoNotExpandEnvironmentNames')
  if($current -cne $env:@@ENV@@PATH_OLD -or [string]$k.GetValueKind('Path') -cne $env:@@ENV@@PATH_KIND){throw 'the user PATH changed since the plan was shown'}
  if([string]::IsNullOrEmpty($env:@@ENV@@PATH_NEW)){$k.DeleteValue('Path',$false)}
  else{$k.SetValue('Path',$env:@@ENV@@PATH_NEW,[Microsoft.Win32.RegistryValueKind]$env:@@ENV@@PATH_KIND)}
}finally{$k.Close()}
Add-Type -Namespace @@ID@@Uninstall -Name Native -MemberDefinition '[DllImport("user32.dll", CharSet = CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);'
$result=[UIntPtr]::Zero
[void][@@ID@@Uninstall.Native]::SendMessageTimeout([IntPtr]0xffff,0x1A,[UIntPtr]::Zero,'Environment',2,5000,[ref]$result)
'updated'
"#;

#[cfg(windows)]
fn execute_user_path(
    directory: &Path,
    value: &str,
    kind: &str,
    replacement: &str,
) -> Result<Outcome> {
    if directory.exists() {
        return Ok(Outcome::Kept(match BRAND.update.windows_setup_command {
            Some(setup) => format!(
                "{} still exists (a running copy is removed a few seconds after this window's command exits). Rerun after a few seconds: `{brand_windows_setup} uninstall` (it downloads a temporary client, since the installed one is gone)",
                directory.display(),
                brand_windows_setup = setup
            ),
            None => format!(
                "{} still exists (a running copy is removed a few seconds after this window's command exits). Rerun after a few seconds with a copy of {brand_binary} downloaded from {page}: `{brand_binary} uninstall` (the installed one is gone)",
                directory.display(),
                page = BRAND.update.release_page.unwrap_or_default(),
                brand_binary = BRAND.binary_name
            ),
        }));
    }
    powershell(
        &crate::script_brand::render(USER_PATH_SCRIPT),
        &[
            (
                crate::script_brand::env("PATH_OLD").as_str(),
                std::ffi::OsStr::new(value),
            ),
            (
                crate::script_brand::env("PATH_NEW").as_str(),
                std::ffi::OsStr::new(replacement),
            ),
            (
                crate::script_brand::env("PATH_KIND").as_str(),
                std::ffi::OsStr::new(kind),
            ),
        ],
        Duration::from_secs(30),
    )?;
    Ok(Outcome::Done)
}

#[cfg(windows)]
fn execute_root_ca(thumbprint: &str) -> Result<()> {
    if thumbprint.len() != 40 || !thumbprint.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("invalid certificate thumbprint");
    }
    const SCRIPT: &str = r#"
$ErrorActionPreference='Stop'
$p='Cert:\CurrentUser\Root\'+$env:@@ENV@@CA_THUMBPRINT
if(Test-Path -LiteralPath $p){ Remove-Item -LiteralPath $p }
if(Test-Path -LiteralPath $p){ throw 'the certificate is still trusted' }
'removed'
"#;
    powershell(
        &crate::script_brand::render(SCRIPT),
        &[(
            crate::script_brand::env("CA_THUMBPRINT").as_str(),
            std::ffi::OsStr::new(thumbprint),
        )],
        Duration::from_secs(120),
    )?;
    Ok(())
}

#[cfg(windows)]
fn relaunch_outside_install_dir(
    plan: &Plan,
    args: &Args,
    confirmed: Option<&Vec<single::confirm::Entry>>,
) -> Result<Option<i32>> {
    let exe = env::current_exe().context("failed to resolve the current executable")?;
    let locked = plan
        .items
        .iter()
        .any(|item| matches!(&item.action, Action::RemoveFile(path) if same_file(path, &exe)));
    if !locked {
        return Ok(None);
    }
    let directory = env::temp_dir().join(format!(
        "{}-uninstall-{}",
        BRAND.binary_name,
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir(&directory)
        .with_context(|| format!("failed to create {}", directory.display()))?;
    let copy = directory.join(format!("{}.exe", BRAND.binary_name));
    fs::copy(&exe, &copy).with_context(|| format!("failed to copy {}", exe.display()))?;
    // The copy compares what it finds under the locks with what was
    // confirmed here (the single service).
    if let Some(confirmed) = confirmed {
        let path = directory.join(single::CONFIRMED_PLAN_FILENAME);
        fs::write(&path, serde_json::to_vec(confirmed)?)
            .with_context(|| format!("failed to write {}", path.display()))?;
    }
    println!();
    println!("Continuing from a temporary copy so the installed program can be removed.");
    let status = std::process::Command::new(&copy)
        .args(["uninstall", "--yes"])
        .args(
            args.forget_unknown
                .then_some("--forget-unknown-environments"),
        )
        .arg(RELAUNCH_FLAG)
        .arg(&exe)
        .status();
    match status {
        Ok(status) => Ok(Some(status.code().unwrap_or(1))),
        Err(error) => {
            let _ = fs::remove_dir_all(&directory);
            Err(error).context("failed to run the temporary uninstall copy")
        }
    }
}

#[cfg(windows)]
/// Parked executables, and whether their (default install) directory may go.
static PARKED: std::sync::Mutex<Vec<(PathBuf, bool)>> = std::sync::Mutex::new(Vec::new());

#[cfg(windows)]
fn schedule_temporary_copy_removal() {
    let Some(directory) = env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(Path::to_path_buf))
        .filter(|dir| {
            dir.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&format!("{}-uninstall-", BRAND.binary_name)))
        })
    else {
        return;
    };
    // Paths travel in the environment, never through command text.
    const SCRIPT: &str = r#"
Start-Sleep -Seconds 3
foreach($file in ($env:@@ENV@@CLEANUP_FILES -split "`n")){
  if([string]::IsNullOrWhiteSpace($file)){continue}
  Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
}
foreach($directory in ($env:@@ENV@@CLEANUP_DIRS -split "`n")){
  if([string]::IsNullOrWhiteSpace($directory)){continue}
  try{[IO.Directory]::Delete($directory)}catch{}
}
Remove-Item -LiteralPath $env:@@ENV@@CLEANUP_DIR -Recurse -Force -ErrorAction SilentlyContinue
"#;
    let parked = PARKED.lock().unwrap();
    let files = parked
        .iter()
        .map(|(path, _)| path.display().to_string())
        .collect::<Vec<_>>()
        .join("\n");
    let directories = parked
        .iter()
        .filter(|(_, remove_parent)| *remove_parent)
        .filter_map(|(path, _)| path.parent().map(|dir| dir.display().to_string()))
        .collect::<Vec<_>>()
        .join("\n");
    let _ = std::process::Command::new("powershell")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            crate::script_brand::render(SCRIPT).as_str(),
        ])
        .env(crate::script_brand::env("CLEANUP_FILES").as_str(), files)
        .env(
            crate::script_brand::env("CLEANUP_DIRS").as_str(),
            directories,
        )
        .env(crate::script_brand::env("CLEANUP_DIR").as_str(), &directory)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

// -------------------------------------------------------------- Execution

fn file_mode(path: &Path) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).map_or(0o600, |meta| meta.permissions().mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        0o600
    }
}

fn execute_edit(
    path: &Path,
    original: &[u8],
    replacement: Option<&[u8]>,
    private: bool,
) -> Result<Outcome> {
    let Some(current) = read_settings(path, private)? else {
        bail!(
            "disappeared since the plan was shown; rerun `{brand_binary} uninstall`",
            brand_binary = BRAND.binary_name
        );
    };
    if current != original {
        bail!(
            "changed since the plan was shown; not modified. Rerun `{brand_binary} uninstall`",
            brand_binary = BRAND.binary_name
        );
    }
    match replacement {
        Some(bytes) if private => crate::private_file::write(path, bytes)?,
        Some(bytes) => crate::write_bytes_atomic(path, bytes, file_mode(path))?,
        None => {
            fs::remove_file(path).with_context(|| format!("failed to remove {}", path.display()))?
        }
    }
    Ok(Outcome::Done)
}

fn execute_remove_file(path: &Path, args: &Args) -> Result<Outcome> {
    #[cfg(not(windows))]
    let _ = args;
    match fs::remove_file(path) {
        Ok(()) => Ok(Outcome::Done),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Outcome::Absent),
        #[cfg(windows)]
        Err(error)
            if args
                .relaunched_from
                .as_ref()
                .is_some_and(|original| same_file(original, path)) =>
        {
            // The waiting parent still runs this image. Windows allows moving
            // it on the same volume; it is deleted after the parent exits.
            let temporary = env::current_exe().ok().and_then(|exe| {
                exe.parent()
                    .map(|dir| dir.join(format!("installed-{}.exe", BRAND.binary_name)))
            });
            let beside = path.with_file_name(format!(
                ".{}.replace.{}.bak",
                BRAND.binary_name,
                uuid::Uuid::new_v4().simple()
            ));
            let remove_parent = default_install_dir()
                .zip(path.parent())
                .is_some_and(|(default, parent)| same_directory(&default, parent));
            for (parked, remove_parent) in temporary
                .map(|parked| (parked, false))
                .into_iter()
                .chain([(beside, remove_parent)])
            {
                if fs::rename(path, &parked).is_ok() {
                    PARKED.lock().unwrap().push((parked, remove_parent));
                    return Ok(Outcome::Done);
                }
            }
            Err(error).with_context(|| format!("failed to remove {}", path.display()))
        }
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

fn execute_remove_empty_dir(path: &Path) -> Result<Outcome> {
    match fs::read_dir(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Outcome::Absent),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()));
        }
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Ok(Outcome::Kept("not empty".into()));
            }
        }
    }
    fs::remove_dir(path).with_context(|| format!("failed to remove {}", path.display()))?;
    Ok(Outcome::Done)
}

#[cfg(target_os = "linux")]
fn execute_nss(db: &str, known: &BTreeSet<String>) -> Result<Outcome> {
    let Some(exported) = certutil_export(db)? else {
        return Ok(Outcome::Absent);
    };
    if nss_decision(&exported, known) != NssDecision::Remove {
        return Ok(Outcome::Kept(format!(
            "changed since the plan was shown; not a known {brand_product} CA",
            brand_product = BRAND.product_name
        )));
    }
    for _ in 0..certificate_fingerprints(&exported).len() {
        let status = std::process::Command::new("certutil")
            .args([
                "-D",
                "-d",
                db,
                "-n",
                crate::LOCAL_PROXY_NSS_CERT_NICKNAME.get(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .context("failed to run certutil")?;
        if !status.success() {
            bail!(
                "certutil could not delete the {brand_product} certificate",
                brand_product = BRAND.product_name
            );
        }
    }
    if certutil_export(db)?.is_some() {
        bail!(
            "the {brand_product} certificate is still present after deletion",
            brand_product = BRAND.product_name
        );
    }
    Ok(Outcome::Done)
}

#[cfg(target_os = "linux")]
fn execute_systemd_unit(name: &str, files: &[PathBuf], loaded: bool) -> Result<Outcome> {
    if loaded {
        crate::run_systemctl(&["disable", "--now", name])?;
    }
    for path in files {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("failed to remove {}", path.display()));
            }
        }
    }
    Ok(Outcome::Done)
}

#[cfg(target_os = "macos")]
fn execute_launchd(target: &str, plist: &Path) -> Result<Outcome> {
    if crate::macos_launchd_loaded(target) {
        let output = std::process::Command::new(crate::macos_launchctl_command())
            .args(["bootout", target])
            .output()
            .context("failed to run launchctl")?;
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while crate::macos_launchd_loaded(target) {
            if std::time::Instant::now() >= deadline {
                bail!(
                    "launchctl bootout {target} did not unload it: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                );
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    match fs::remove_file(plist) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to remove {}", plist.display()));
        }
    }
    Ok(Outcome::Done)
}

fn execute_item(action: &Action, args: &Args) -> Result<Outcome> {
    match action {
        Action::None => Ok(Outcome::Absent),
        Action::Edit {
            path,
            original,
            replacement,
            private,
        } => execute_edit(path, original, replacement.as_deref(), *private),
        Action::RemoveFile(path) | Action::RemoveIntent(path) => execute_remove_file(path, args),
        // agy's session marker: only the empty file agy writes.
        Action::RemoveFileAfter { path, .. } => match crate::agy_cli::read_session(path) {
            crate::agy_cli::Session::Missing => Ok(Outcome::Absent),
            crate::agy_cli::Session::Other => Ok(Outcome::Kept(
                "a link, a directory or not empty; not agy's marker".into(),
            )),
            crate::agy_cli::Session::Empty => execute_remove_file(path, args),
        },
        Action::RestoreFile { from, to, .. } => {
            if !from.is_file() {
                return Ok(Outcome::Absent);
            }
            if fs::symlink_metadata(to).is_ok() {
                return Ok(Outcome::Kept(format!(
                    "{} already exists; backup kept at {}",
                    to.display(),
                    from.display()
                )));
            }
            crate::agy_cli::copy_executable_atomic(from, to)?;
            Ok(Outcome::Done)
        }
        Action::RemoveTree(path) | Action::RemoveTreeAfter { path, .. } => {
            match fs::symlink_metadata(path) {
                Err(error) if error.kind() == ErrorKind::NotFound => Ok(Outcome::Absent),
                Ok(meta) if !meta.is_dir() => {
                    fs::remove_file(path)
                        .with_context(|| format!("failed to remove {}", path.display()))?;
                    Ok(Outcome::Done)
                }
                _ => {
                    fs::remove_dir_all(path)
                        .with_context(|| format!("failed to remove {}", path.display()))?;
                    Ok(Outcome::Done)
                }
            }
        }
        Action::RemoveEmptyDir(path) => execute_remove_empty_dir(path),
        Action::RemoveTemporaries(dir) => single::remove_temporaries(dir),
        Action::RemoveRoot(root) => single::remove_root(root),
        Action::ReloadOldUnits => single::reload_old_units(),
        Action::CheckListens(listens) => single::check_listens(listens),
        // Need the root locks or the run's deadline: run by `execute`
        // itself.
        Action::StopSupervisor(_)
        | Action::StopOldServices(_)
        | Action::RemoveRegistry(_)
        | Action::RemoveRootLock(_) => {
            bail!("internal error: a root lock step ran without the root locks")
        }
        Action::RecordProductDir {
            environment,
            product_dir,
            ..
        } => {
            if !fs::symlink_metadata(environment).is_ok_and(|meta| meta.is_dir()) {
                bail!("{} is not a directory", environment.display());
            }
            let text = product_dir
                .to_str()
                .context("project directory is not valid UTF-8")?;
            let path = environment.join(environment_scope::PRODUCT_DIR_FILENAME);
            let mut options = fs::OpenOptions::new();
            // Never replace a record that appeared since discovery.
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&path)
                .with_context(|| format!("failed to create {}", path.display()))?;
            if let Err(error) = file
                .write_all(text.as_bytes())
                .and_then(|_| file.sync_all())
            {
                // A partial record would never be rewritten; drop the file we created.
                drop(file);
                let _ = fs::remove_file(&path);
                return Err(error).with_context(|| format!("failed to write {}", path.display()));
            }
            Ok(Outcome::Done)
        }
        #[cfg(target_os = "linux")]
        Action::StopBackground { dir, isolated } => {
            let _lock = crate::acquire_linux_service_lock_at(dir)?;
            crate::stop_linux_background_proxy_at(dir, *isolated)?;
            Ok(Outcome::Done)
        }
        #[cfg(windows)]
        Action::StopBackground {
            dir,
            isolated,
            executables,
        } => {
            let _lock = crate::lock_windows_service_at(dir)?;
            crate::stop_windows_background_proxy_at(dir, *isolated, executables)?;
            Ok(Outcome::Done)
        }
        #[cfg(target_os = "linux")]
        Action::SystemdUnit {
            name,
            files,
            loaded,
        } => execute_systemd_unit(name, files, *loaded),
        #[cfg(target_os = "linux")]
        Action::SystemdReload => {
            crate::run_systemctl(&["daemon-reload"])?;
            Ok(Outcome::Done)
        }
        #[cfg(target_os = "linux")]
        Action::Nss { db, known } => execute_nss(db, known),
        #[cfg(target_os = "macos")]
        Action::Launchd { target, plist } => execute_launchd(target, plist),
        #[cfg(windows)]
        Action::Lease(path) => Ok(lease_outcome(
            &crate::restore_legacy_windows_packaged_proxy_lease_at(path)?,
        )),
        #[cfg(windows)]
        Action::RootCa(thumbprint) => {
            execute_root_ca(thumbprint)?;
            Ok(Outcome::Done)
        }
        #[cfg(windows)]
        Action::UserPath {
            directory,
            value,
            kind,
            replacement,
        } => execute_user_path(directory, value, kind, replacement),
    }
}

/// Data and program steps run only while nothing at all has failed or been
/// skipped; the program also needs every data step done.
fn gate_blocked(items: &[Item], area: Area) -> bool {
    items
        .iter()
        .any(|other| other.outcome != Outcome::Pending && !other.outcome.succeeded())
        || (area == Area::Program
            && items
                .iter()
                .any(|other| other.area == Area::Data && !other.outcome.succeeded()))
}

/// Whether `path` is an installation lock file of this brand (Windows,
/// brands that serialize installation changes).
fn is_install_lock_file(path: &Path) -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if crate::serializes_installation_changes() {
        return path.parent().is_some_and(|dir| {
            crate::update_candidate::installation_lock_files(dir, BRAND.update.candidate_prefix)
                .iter()
                .any(|lock| lock == path)
        });
    }
    let _ = path;
    false
}

/// Releases the lock (of one installation directory) that holds `path`;
/// the other directories stay locked.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn release_lock_of(locks: &mut InstallLocks, path: &Path) {
    locks.retain(|lock| !lock.holds(path));
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn release_lock_of(_locks: &mut InstallLocks, _path: &Path) {}

fn serializes_installation_changes() -> bool {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        crate::serializes_installation_changes()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        false
    }
}

/// Like [`execute_remove_empty_dir`], for a directory another process may
/// change between the check and the removal: gone meanwhile is absent, no
/// longer empty is kept.
fn execute_remove_empty_dir_concurrently(path: &Path) -> Result<Outcome> {
    execute_remove_empty_dir(path).or_else(concurrent_removal_outcome)
}

fn concurrent_removal_outcome(error: anyhow::Error) -> Result<Outcome> {
    match error.downcast_ref::<std::io::Error>() {
        Some(io) if io.kind() == ErrorKind::NotFound => Ok(Outcome::Absent),
        Some(io) if io.kind() == ErrorKind::DirectoryNotEmpty => {
            Ok(Outcome::Kept("not empty".into()))
        }
        _ => Err(error),
    }
}

/// Removes a lock file after its lock was released. Another update or
/// uninstall that took it meanwhile keeps it: reported, so a rerun after
/// that one finishes removes it.
fn execute_remove_lock_file(path: &Path) -> Result<Outcome> {
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match fs::remove_file(path) {
        Ok(()) => Ok(Outcome::Done),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Outcome::Absent),
        Err(error) if cfg!(windows) && error.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => {
            Ok(Outcome::Kept(
                "in use by another update or uninstall; run uninstall again after it finishes"
                    .into(),
            ))
        }
        Err(error) => Err(error).with_context(|| format!("failed to remove {}", path.display())),
    }
}

#[cfg(test)]
fn execute(
    plan: &mut Plan,
    args: &Args,
    locks: &mut InstallLocks,
    root_locks: &mut single::RootLocks,
) {
    let mut per_env_agy = PerEnvAgyLocks::default();
    execute_with_agy_locks(
        plan,
        args,
        locks,
        root_locks,
        Path::new(""),
        &mut per_env_agy,
    );
}

fn execute_with_agy_locks(
    plan: &mut Plan,
    args: &Args,
    locks: &mut InstallLocks,
    root_locks: &mut single::RootLocks,
    root: &Path,
    per_env_agy: &mut PerEnvAgyLocks,
) {
    println!();
    // The single service: once a service step failed (a stop, its exit, the
    // intent removal before the stops, the reload, a listen still held),
    // nothing else changes.
    let mut stopped_short = false;
    let mut old_service_deadline = None;
    for gated in [false, true] {
        for index in 0..plan.items.len() {
            let item = &plan.items[index];
            if item.area.gated() != gated || item.outcome != Outcome::Pending {
                continue;
            }
            let dependency_failed = matches!(&item.action, Action::RecordProductDir { after, .. }
                if plan.items[after.clone()].iter().any(|other| !other.outcome.succeeded()))
                || matches!(&item.action, Action::RemoveFileAfter { after, .. }
                    if plan.items[*after].outcome != Outcome::Done)
                || matches!(&item.action, Action::RestoreFile { after: Some(after), .. }
                    if !plan.items[*after].outcome.succeeded())
                || matches!(&item.action, Action::RemoveTreeAfter { after, .. }
                    if !plan.items[*after].outcome.succeeded());
            let outcome = if stopped_short
                || dependency_failed
                || (gated && gate_blocked(&plan.items, item.area))
            {
                Outcome::Skipped
            } else {
                let result = match &item.action {
                    // A directory's lock files go after its program files:
                    // its lock is released just before, and a lock file
                    // that another update or uninstall holds by then is
                    // kept (reported), not a failure.
                    Action::RemoveFile(path) if is_install_lock_file(path) => {
                        release_lock_of(locks, path);
                        execute_remove_lock_file(path)
                    }
                    // Another update or uninstall may change the
                    // directory meanwhile (no lock covers it any more, or
                    // never did).
                    Action::RemoveEmptyDir(path) if serializes_installation_changes() => {
                        if path == root {
                            per_env_agy.release_all_once();
                        }
                        execute_remove_empty_dir_concurrently(path)
                    }
                    Action::RemoveEmptyDir(path) => {
                        if path == root {
                            per_env_agy.release_all_once();
                        }
                        execute_item(&Action::RemoveEmptyDir(path.clone()), args)
                    }
                    // The single service's root locks: released (L7, L5,
                    // L4, L2 in plan order) right before their files go.
                    // Per-env Agy locks go through `PerEnvAgyLocks` (single
                    // release-and-remove, strict mode-then-command order, B3).
                    Action::RemoveRootLock(path) => {
                        if per_env_agy.contains(path) {
                            per_env_agy.release_and_remove_by_path(path)
                        } else {
                            root_locks.release(path);
                            execute_remove_lock_file(path)
                        }
                    }
                    Action::StopSupervisor(supervisor) => {
                        single::stop_supervisor(supervisor, root_locks)
                    }
                    Action::StopOldServices(services) => {
                        single::stop_old_services(services, &mut old_service_deadline)
                    }
                    Action::RemoveRegistry(root) => single::remove_registry(root, root_locks),
                    action => execute_item(action, args),
                };
                match result {
                    Ok(outcome) => outcome,
                    Err(error) => Outcome::Failed(format!("{error:#}")),
                }
            };
            if matches!(
                plan.items[index].action,
                Action::StopSupervisor(_)
                    | Action::RemoveIntent(_)
                    | Action::StopOldServices(_)
                    | Action::ReloadOldUnits
                    | Action::CheckListens(_)
            ) && !outcome.succeeded()
            {
                stopped_short = true;
            }
            plan.items[index].outcome = outcome;
            print_result(&plan.items[index]);
        }
    }
}

// ----------------------------------------------------------------- Output

fn print_result(item: &Item) {
    match &item.outcome {
        Outcome::Done => println!("DONE {}", item.text),
        Outcome::Absent => println!("GONE {} (already absent)", item.text),
        Outcome::Kept(reason) => println!("KEEP {}: {reason}", item.text),
        Outcome::Failed(reason) => println!("FAIL {}: {reason}", item.text),
        Outcome::Skipped => println!("SKIP {} (an earlier step failed)", item.text),
        Outcome::Manual(reason) => println!("NOTE {}: {reason}", item.text),
        Outcome::Pending => {}
    }
}

fn print_plan(discovery: &Discovery, plan: &Plan) {
    println!("{PLAN_MARKER}");
    println!(
        "{brand_product} home: {}",
        discovery.root.display(),
        brand_product = BRAND.product_name
    );
    for area in AREAS {
        let items = plan
            .items
            .iter()
            .filter(|item| item.area == area)
            .collect::<Vec<_>>();
        if items.is_empty() {
            continue;
        }
        println!();
        println!("{}:", area.label());
        for item in items {
            match &item.outcome {
                Outcome::Pending => println!("  - {}", item.text),
                Outcome::Kept(reason) => println!("  = keep {}: {reason}", item.text),
                Outcome::Manual(reason) => println!("  ! manual: {}: {reason}", item.text),
                Outcome::Failed(reason) => println!("  x cannot change {}: {reason}", item.text),
                _ => {}
            }
        }
    }
    if plan
        .items
        .iter()
        .any(|item| item.area.gated() && item.outcome == Outcome::Pending)
    {
        println!();
        println!(
            "{brand_product} data and the program are removed only if every earlier step succeeds.",
            brand_product = BRAND.product_name
        );
    }
}

fn print_summary(plan: &Plan, next_steps: bool) {
    let count = |predicate: fn(&Outcome) -> bool| {
        plan.items
            .iter()
            .filter(|item| predicate(&item.outcome))
            .count()
    };
    println!();
    println!(
        "uninstall summary: {} done, {} kept, {} already absent, {} manual, {} failed, {} skipped",
        count(|o| *o == Outcome::Done),
        count(|o| matches!(o, Outcome::Kept(_))),
        count(|o| *o == Outcome::Absent),
        count(|o| matches!(o, Outcome::Manual(_))),
        count(|o| matches!(o, Outcome::Failed(_))),
        count(|o| *o == Outcome::Skipped),
    );
    let failed = plan
        .items
        .iter()
        .filter(|item| matches!(item.outcome, Outcome::Failed(_)))
        .collect::<Vec<_>>();
    if !failed.is_empty() {
        println!("Failed:");
        for item in failed {
            if let Outcome::Failed(reason) = &item.outcome {
                println!("  - {}: {reason}", item.text);
            }
        }
    }
    let kept = plan
        .items
        .iter()
        .filter(|item| matches!(item.outcome, Outcome::Kept(_) | Outcome::Manual(_)))
        .collect::<Vec<_>>();
    if !kept.is_empty() {
        println!("Kept or needs your attention:");
        for item in kept {
            if let Outcome::Kept(reason) | Outcome::Manual(reason) = &item.outcome {
                println!("  - {}: {reason}", item.text);
            }
        }
    }
    if !plan.backups.is_empty() {
        println!(
            "Backups kept (they may contain old settings or keys; delete them yourself when no longer needed):"
        );
        for path in &plan.backups {
            println!("  - {}", path.display());
        }
    }
    if !next_steps {
        return;
    }
    println!("Next steps:");
    println!(
        "  - Claude Code: log in again (`claude`, then /login). {brand_product} did not change ~/.claude.json, .credentials.json or oauthAccount.",
        brand_product = BRAND.product_name
    );
    println!("  - Codex: run `codex login` to sign in again.");
    println!(
        "  - If you use the Codex app-server daemon, run `codex app-server daemon update`; it may still be pinned to the {brand_product} setup.",
        brand_product = BRAND.product_name
    );
    println!(
        "  - Close and reopen running Claude Code, Codex, Codex Desktop and VSCode windows; they keep the old settings until restarted."
    );
}

fn finish(plan: &Plan) -> Result<()> {
    let failed = plan
        .items
        .iter()
        .filter(|item| !item.outcome.succeeded())
        .count();
    if failed > 0 {
        bail!(
            "{brand_product} uninstall is incomplete: {failed} item(s) failed or were skipped. Fix the failure and rerun `{brand_binary} uninstall`.",
            brand_binary = BRAND.binary_name,
            brand_product = BRAND.product_name
        );
    }
    Ok(())
}

fn confirm() -> Result<bool> {
    const PROMPT: &str = "Remove the items above? Type y or yes to continue: ";
    let mut answer = String::new();
    if std::io::stdin().is_terminal() {
        eprint!("{PROMPT}");
        let _ = std::io::stderr().flush();
        std::io::stdin().lock().read_line(&mut answer)?;
    } else {
        // `curl | bash` gives this process the script as stdin.
        let terminal = open_terminal().context(
            "no terminal is available to confirm the uninstall; nothing was changed. Rerun with --yes to proceed without a prompt",
        )?;
        // CONIN$ is input-only; Windows prompts on stderr instead.
        if cfg!(windows) {
            eprint!("{PROMPT}");
            let _ = std::io::stderr().flush();
        } else {
            let mut writer = terminal.try_clone()?;
            let _ = write!(writer, "{PROMPT}");
            let _ = writer.flush();
        }
        std::io::BufReader::new(terminal).read_line(&mut answer)?;
    }
    Ok(matches!(
        answer.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn open_terminal() -> std::io::Result<fs::File> {
    let name = if cfg!(windows) { "CONIN$" } else { "/dev/tty" };
    fs::OpenOptions::new().read(true).write(true).open(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agy_discovery(home: &Path) -> Discovery {
        Discovery {
            home: home.to_path_buf(),
            root: home.join(".aitp"),
            home_is_link: false,
            linked_environments: Vec::new(),
            instances: Vec::new(),
            products: Vec::new(),
            install_dirs: Vec::new(),
            default_install_dir: None,
            #[cfg(windows)]
            worker_executables: Vec::new(),
            kept: Vec::new(),
        }
    }

    /// Uninstall removes agy's sign-in only while it is this program's
    /// placeholder, the entry, and the PATH blocks only as written.
    #[cfg(unix)]
    #[test]
    fn agy_leftovers_go_only_as_written() {
        use crate::agy_cli;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let discovery = agy_discovery(home);
        let root = &discovery.root;
        let shims = root.join(agy_cli::SHIMS_DIR);
        std::fs::create_dir_all(&shims).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), shims.join("agy")).unwrap();
        let block = agy_cli::render_shell_block(&shims);
        let bashrc = home.join(".bashrc");
        std::fs::write(&bashrc, format!("alias a=b\n{block}export X=1\n")).unwrap();
        let state = agy_cli::ShellState {
            files: vec![agy_cli::ShellRecord {
                path: bashrc.clone(),
                block: block.clone(),
                added_newline: false,
                created: false,
            }],
            windows_path_entry: None,
        };
        crate::private_file::write(
            &root.join(agy_cli::SHELL_STATE_FILE),
            &serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        let token = agy_cli::agy_token_path(home);
        std::fs::create_dir_all(token.parent().unwrap()).unwrap();
        let write_token = |value: &str| {
            std::fs::write(
                &token,
                serde_json::to_vec(&json!({"token": {"refresh_token": value}})).unwrap(),
            )
            .unwrap()
        };
        // A placeholder of another home (or a forged one) is never removed.
        write_token(&crate::agy_credentials::new_placeholder());
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(matches!(plan.items[0].outcome, Outcome::Kept(_)));
        // This root's recorded placeholder.
        let store = crate::agy_credentials::CredentialStore::new(root.clone());
        let login = crate::agy_credentials::arm_login(&store).unwrap();
        let (placeholder, _) =
            crate::agy_credentials::record_pending(&store, &login, "1//0gREAL").unwrap();
        let placeholder = placeholder.unwrap();
        crate::agy_credentials::promote(&store, &login, &placeholder, true).unwrap();
        write_token(&placeholder);
        let session = agy_cli::agy_session_path(&token);
        std::fs::write(&session, b"").unwrap();

        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(plan.items.iter().all(|item| item.area == Area::Agy));
        for item in &plan.items {
            assert_eq!(item.outcome, Outcome::Pending, "{}", item.text);
            let outcome = execute_item(&item.action, &Args::default()).unwrap();
            assert!(outcome.succeeded(), "{}", item.text);
        }
        assert!(!token.exists() && !session.exists());
        assert_eq!(
            std::fs::read_to_string(&bashrc).unwrap(),
            "alias a=b\nexport X=1\n"
        );
        assert!(!shims.exists());

        // The token changed after the plan was made: neither it nor its
        // session marker goes.
        write_token(&placeholder);
        std::fs::write(&session, b"").unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        write_token("1//0gNATIVE");
        let mut items = plan.items;
        for index in 0..items.len() {
            let after_failed = matches!(&items[index].action, Action::RemoveFileAfter { after, .. }
                if items[*after].outcome != Outcome::Done);
            items[index].outcome = if after_failed {
                Outcome::Skipped
            } else {
                execute_item(&items[index].action, &Args::default())
                    .unwrap_or_else(|error| Outcome::Failed(error.to_string()))
            };
        }
        assert!(matches!(items[0].outcome, Outcome::Failed(_)));
        assert_eq!(items[1].outcome, Outcome::Skipped);
        assert!(token.exists() && session.exists());
        write_token(&placeholder);

        // agy's own sign-in and a block changed by hand stay.
        write_token("1//0gREAL");
        std::fs::write(&session, b"").unwrap();
        let edited = block.replace("export PATH ;;", "export PATH; echo mine ;;");
        std::fs::write(&bashrc, &edited).unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert_eq!(
            plan.items.len(),
            2,
            "{:?}",
            plan.items.iter().map(|i| &i.text).collect::<Vec<_>>()
        );
        assert!(matches!(plan.items[0].outcome, Outcome::Kept(_)));
        assert!(matches!(plan.items[1].outcome, Outcome::Manual(_)));
        assert!(
            plan.items
                .iter()
                .all(|item| matches!(item.action, Action::None))
        );
        assert!(token.exists() && session.exists());
        assert_eq!(std::fs::read_to_string(&bashrc).unwrap(), edited);

        // A session marker with content is not agy's: kept.
        write_token(&placeholder);
        std::fs::write(&session, b"x").unwrap();
        std::fs::write(&bashrc, "alias a=b\n").unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(matches!(plan.items[1].outcome, Outcome::Kept(_)));
        std::fs::remove_file(&session).unwrap();
    }

    /// Only this platform's entry name, and only an entry this program
    /// made; Windows names in the entry directory are not touched on Unix.
    #[cfg(unix)]
    #[test]
    fn agy_entries_go_only_when_this_programs() {
        use crate::agy_cli;
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let shims = discovery.root.join(agy_cli::SHIMS_DIR);
        std::fs::create_dir_all(&shims).unwrap();
        let removed = |plan: &Plan| {
            plan.items
                .iter()
                .filter_map(|item| match &item.action {
                    Action::RemoveFile(path) => Some(path.clone()),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        // No entry: a Windows record or copy here is the user's.
        std::fs::write(shims.join(agy_cli::SHIM_RECORD), b"{}").unwrap();
        std::fs::write(shims.join("agy.exe"), b"MZ").unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(removed(&plan).is_empty());
        // A link to another program: kept and reported.
        std::os::unix::fs::symlink("/bin/true", shims.join("agy")).unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(removed(&plan).is_empty());
        assert!(
            plan.items
                .iter()
                .any(|item| matches!(item.outcome, Outcome::Kept(_)))
        );
        // A link to this program: only `agy` goes.
        std::fs::remove_file(shims.join("agy")).unwrap();
        std::os::unix::fs::symlink(std::env::current_exe().unwrap(), shims.join("agy")).unwrap();
        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert_eq!(removed(&plan), vec![shims.join("agy")]);
    }

    /// The shell records are written before the shell files: a change that
    /// failed leaves the earlier record, one that was interrupted after the
    /// file was written is still recorded; either way the uninstall removes
    /// exactly what is in the file, and a file without a final newline
    /// comes back byte for byte.
    /// A shell file this program created for the block goes with the block
    /// when nothing else is in it; one with something of the user's added
    /// stays (without the block). Created counts only once the file was
    /// written (interrupted before: the user's), and only while the recorded
    /// block is still in it (a file the user made again is the user's).
    #[cfg(unix)]
    #[test]
    fn a_shell_file_created_for_the_block_goes_when_empty() {
        use crate::agy_cli;
        for case in ["empty", "user content", "made again", "interrupted"] {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            let discovery = agy_discovery(home);
            let root = &discovery.root;
            std::fs::create_dir_all(root).unwrap();
            let shims = root.join(agy_cli::SHIMS_DIR);
            let rc = home.join(".zshrc");
            let place = |state: &mut agy_cli::ShellState, interrupt: bool| {
                let recorded = state.files.first().cloned();
                let agy_cli::ShellPlan::Write {
                    text,
                    next,
                    mode,
                    create,
                    record,
                } = agy_cli::plan_shell_block(&rc, &shims, recorded.as_ref(), true).unwrap()
                else {
                    panic!("{case}: the block is written");
                };
                // Not yet created by this program: only intended.
                assert!(!record.created, "{case}");
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    agy_cli::record_then_write(root, state, record, create, || {
                        agy_cli::commit_shell_block(&rc, &text, &next, mode, create)?;
                        if interrupt {
                            panic!("interrupted");
                        }
                        Ok(())
                    })
                }))
                .ok()
                .map(Result::unwrap);
            };
            let mut state = agy_cli::ShellState::default();
            place(&mut state, case == "interrupted");
            let recorded = agy_cli::read_shell_state(root).files[0].clone();
            assert_eq!(recorded.created, case != "interrupted", "{case}");
            if case != "interrupted" {
                // Run again: still the file this program created.
                match agy_cli::plan_shell_block(&rc, &shims, Some(&recorded), true).unwrap() {
                    agy_cli::ShellPlan::Unchanged(record) => assert!(record.created, "{case}"),
                    other => panic!("{case}: {other:?}"),
                }
            }
            match case {
                "user content" => {
                    let mut file = std::fs::OpenOptions::new().append(true).open(&rc).unwrap();
                    std::io::Write::write_all(&mut file, b"export EDITOR=vi\n").unwrap();
                }
                "made again" => {
                    // Removed, made again (empty) by the user, login again.
                    std::fs::remove_file(&rc).unwrap();
                    std::fs::write(&rc, "").unwrap();
                    let mut state = agy_cli::read_shell_state(root);
                    place(&mut state, false);
                    assert!(!agy_cli::read_shell_state(root).files[0].created);
                }
                _ => {}
            }
            let mut plan = Plan::default();
            plan_agy(&discovery, &mut plan).unwrap();
            for item in &plan.items {
                assert_eq!(item.outcome, Outcome::Pending, "{case}: {}", item.text);
                execute_item(&item.action, &Args::default()).unwrap();
            }
            match case {
                "empty" => assert!(!rc.exists()),
                "user content" => {
                    assert_eq!(std::fs::read_to_string(&rc).unwrap(), "export EDITOR=vi\n")
                }
                // The user's file: kept, empty again.
                _ => assert_eq!(std::fs::read_to_string(&rc).unwrap(), "", "{case}"),
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn agy_shell_records_come_before_the_shell_files() {
        use crate::agy_cli;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let discovery = agy_discovery(home);
        let root = &discovery.root;
        let shims = root.join(agy_cli::SHIMS_DIR);
        std::fs::create_dir_all(root).unwrap();
        let rc = home.join(".bashrc");
        let original = "alias a=b";
        std::fs::write(&rc, original).unwrap();
        let uninstall = || {
            let mut plan = Plan::default();
            plan_agy(&discovery, &mut plan).unwrap();
            for item in &plan.items {
                assert!(
                    !matches!(item.outcome, Outcome::Manual(_) | Outcome::Failed(_)),
                    "{}",
                    item.text
                );
                if item.outcome == Outcome::Pending {
                    execute_item(&item.action, &Args::default()).unwrap();
                }
            }
        };
        let planned = || match agy_cli::plan_shell_block(&rc, &shims, None, true).unwrap() {
            agy_cli::ShellPlan::Write {
                text,
                next,
                mode,
                create,
                record,
            } => (text, next, mode, create, record),
            other => panic!("{other:?}"),
        };

        // Recorded, then the file write failed: the record is taken back
        // and nothing in the file is touched.
        let (_, _, _, _, record) = planned();
        let mut state = agy_cli::ShellState::default();
        let failed = agy_cli::record_then_write(root, &mut state, record, false, || {
            anyhow::bail!("injected write failure")
        });
        assert!(failed.is_err());
        assert!(agy_cli::read_shell_state(root).files.is_empty());
        uninstall();
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), original);

        // Written, then the process was interrupted: already recorded, so
        // the uninstall takes the block (and the added line break) away.
        let (text, next, mode, create, record) = planned();
        assert!(record.added_newline);
        let mut state = agy_cli::ShellState::default();
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            agy_cli::record_then_write(root, &mut state, record, create, || {
                agy_cli::commit_shell_block(&rc, &text, &next, mode, create).unwrap();
                panic!("interrupted");
            })
        }));
        assert!(interrupted.is_err());
        assert_eq!(agy_cli::read_shell_state(root).files.len(), 1);
        assert_ne!(std::fs::read_to_string(&rc).unwrap(), original);
        uninstall();
        assert_eq!(std::fs::read_to_string(&rc).unwrap(), original);

        // The user PATH record (Windows): checked first (an entry that was
        // there is the user's), recorded before the change, kept by what
        // the user PATH holds afterwards.
        use crate::uninstall::PathChange;
        let entry = "C:\\x";
        let recorded = || agy_cli::read_shell_state(root).windows_path_entry;
        let holds = |held: bool| move || -> anyhow::Result<bool> { Ok(held) };
        // There already: never recorded, only moved.
        let mut state = agy_cli::ShellState::default();
        let (change, _) =
            agy_cli::record_then_prepend(root, &mut state, entry, holds(true), || {
                Ok(PathChange::Moved)
            })
            .unwrap();
        assert_eq!(change, PathChange::Moved);
        assert_eq!(recorded(), None);
        // The change failed and the entry is not there: taken back.
        let failed = agy_cli::record_then_prepend(root, &mut state, entry, holds(false), || {
            anyhow::bail!("injected")
        });
        assert!(failed.is_err());
        assert_eq!(recorded(), None);
        // Written, but telling other programs failed: kept, with a warning.
        let seen = std::cell::Cell::new(0);
        let (change, warning) = agy_cli::record_then_prepend(
            root,
            &mut state,
            entry,
            || {
                seen.set(seen.get() + 1);
                Ok(seen.get() > 1)
            },
            || anyhow::bail!("broadcast failed"),
        )
        .unwrap();
        assert_eq!(change, PathChange::Added);
        assert!(warning.is_some());
        assert_eq!(recorded().as_deref(), Some(entry));
        // Interrupted right after the change: already recorded.
        let mut state = agy_cli::ShellState::default();
        agy_cli::write_shell_state(root, &state).unwrap();
        let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            agy_cli::record_then_prepend(root, &mut state, entry, holds(false), || {
                panic!("interrupted")
            })
        }));
        assert!(interrupted.is_err());
        assert_eq!(recorded().as_deref(), Some(entry));
        // Once this program's, a later login that finds it keeps the record.
        let mut state = agy_cli::read_shell_state(root);
        agy_cli::record_then_prepend(root, &mut state, entry, holds(true), || {
            Ok(PathChange::Unchanged)
        })
        .unwrap();
        assert_eq!(recorded().as_deref(), Some(entry));
    }

    /// The explicit installation directory: absolute and without `..`,
    /// per platform (drive-relative and rooted-without-drive Windows paths
    /// are relative; UNC and verbatim paths are absolute).
    #[test]
    fn explicit_install_dir_must_name_one_place() {
        for (path, ok) in [(".", false), ("bin", false), ("./bin", false), ("", false)] {
            assert_eq!(explicit_install_dir_ok(Path::new(path)), ok, "{path:?}");
        }
        #[cfg(unix)]
        for (path, ok) in [
            ("/opt/aitp/bin", true),
            ("/opt/../bin", false),
            ("/opt/./bin", true),
        ] {
            assert_eq!(explicit_install_dir_ok(Path::new(path)), ok, "{path:?}");
        }
        #[cfg(windows)]
        for (path, ok) in [
            (r"C:\Tools\bin", true),
            (r"C:foo", false),
            (r"\foo", false),
            (r"C:\a\..\bin", false),
            (r"\\server\share\bin", true),
            (r"\\server\share\a\..\bin", false),
            (r"\\?\C:\bin", true),
            (r"\\?\UNC\server\share\bin", true),
        ] {
            assert_eq!(explicit_install_dir_ok(Path::new(path)), ok, "{path:?}");
        }
    }
    use serde_json::json;

    /// A normal run removes the running program wherever it is; an isolated
    /// run (another home) only inside its own home, never inside the
    /// account's; anything unresolvable is never removed.
    #[test]
    fn removal_scope_needs_a_resolved_home_and_containment() {
        let temporary = tempfile::tempdir().unwrap();
        let dir = |name: &str| {
            let dir = temporary.path().join(name);
            fs::create_dir_all(&dir).unwrap();
            fs::canonicalize(dir).unwrap()
        };
        let (users, manual) = (dir("users"), dir("manual"));
        let (account, other) = (dir("users/account"), dir("users/other"));
        let (installed, inside) = (dir("users/account/bin"), dir("users/other/bin"));
        let sibling = dir("users/other-bin");
        let homes = |run: &Path| Homes {
            run: run.to_path_buf(),
            account: account.clone(),
        };
        let scope = |dir: &Path, run: &Path, normal| removal_scope(dir, Some(&homes(run)), normal);
        assert_eq!(scope(&manual, &account, true), Ok(()));
        assert_eq!(scope(&installed, &account, true), Ok(()));
        assert_eq!(scope(&manual, &account, false), Err(OTHER_INSTALL_DIR));
        for normal in [true, false] {
            assert_eq!(scope(&inside, &other, normal), Ok(()));
            assert_eq!(scope(&other, &other, normal), Ok(()));
            for outside in [&manual, &sibling, &installed, &account] {
                assert_eq!(scope(outside, &other, normal), Err(OUTSIDE_HOME));
            }
            // A home that contains the account's home.
            assert_eq!(scope(&installed, &users, normal), Err(OUTSIDE_HOME));
            assert_eq!(scope(&inside, &users, normal), Err(OUTSIDE_HOME));
            // Unresolvable: unknown homes, or a directory that is not there.
            assert_eq!(removal_scope(&inside, None, normal), Err(UNKNOWN_HOME));
            assert_eq!(
                scope(&other.join("missing"), &other, normal),
                Err(UNKNOWN_DIR)
            );
        }
        #[cfg(unix)]
        {
            // A link inside this run's home to a directory outside it.
            let link = other.join("linked");
            std::os::unix::fs::symlink(&installed, &link).unwrap();
            assert_eq!(scope(&link, &other, true), Err(OUTSIDE_HOME));
        }
    }

    /// A plan with a private settings edit is refused on Windows before
    /// 1709 (before anything runs); other plans and builds are not.
    #[test]
    fn private_write_gate_refuses_old_windows_before_execution() {
        let edit = |private: bool| Action::Edit {
            path: PathBuf::from("settings.json"),
            original: b"{}".to_vec(),
            replacement: Some(b"{}".to_vec()),
            private,
        };
        let mut plan = Plan::default();
        plan.act(Area::Claude, "edit", edit(true));
        let error = format!("{:#}", private_write_gate(&plan, Some(15063)).unwrap_err());
        assert!(
            error.contains("uninstall stopped before changing anything")
                && error.contains("needs Windows 10 version 1709 or later"),
            "{error}"
        );
        private_write_gate(&plan, Some(16299)).unwrap();
        private_write_gate(&plan, None).unwrap();
        let mut plain = Plan::default();
        plain.act(Area::Claude, "edit", edit(false));
        private_write_gate(&plain, Some(15063)).unwrap();
    }

    /// With provider profiles the Claude settings edit is private: the
    /// replacement is readable by this user only (also when the original
    /// was wider), and a settings file owned by another user is not edited.
    #[test]
    fn private_settings_edit_stays_private_and_checks_owner() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let original = br#"{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"kept","https_proxy":"x"}}"#;
        let replacement = br#"{"env":{"CLAUDE_CODE_OAUTH_TOKEN":"kept"}}"#;
        fs::write(&path, original).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            // Another owner: refused, unchanged.
            crate::private_file::TEST_OWNER.with(|owner| owner.set(Some(4242)));
            let refused = execute_edit(&path, original, Some(replacement), true);
            crate::private_file::TEST_OWNER.with(|owner| owner.set(None));
            let error = format!("{:#}", refused.unwrap_err());
            assert!(error.contains("owned by another user"), "{error}");
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        #[cfg(windows)]
        {
            crate::private_file::windows::TEST_USER
                .with(|user| *user.borrow_mut() = Some("S-1-5-18".to_string()));
            let refused = execute_edit(&path, original, Some(replacement), true);
            crate::private_file::windows::TEST_USER.with(|user| *user.borrow_mut() = None);
            assert!(refused.is_err());
            assert_eq!(fs::read(&path).unwrap(), original);
        }
        assert!(matches!(
            execute_edit(&path, original, Some(replacement), true).unwrap(),
            Outcome::Done
        ));
        assert_eq!(fs::read(&path).unwrap(), replacement);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        #[cfg(windows)]
        crate::private_file::windows_tests::assert_private(&path);
    }

    fn installation_ca_der(common_name: &str, organization: &str) -> String {
        use base64::Engine;
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair,
        };
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut name = DistinguishedName::new();
        name.push(DnType::CommonName, common_name);
        name.push(DnType::OrganizationName, organization);
        params.distinguished_name = name;
        base64::engine::general_purpose::STANDARD.encode(params.self_signed(&key).unwrap().der())
    }

    #[test]
    fn lease_outcomes_fail_only_on_a_failed_removal() {
        use crate::LeaseCertificates;
        assert_eq!(lease_outcome(&LeaseCertificates::default()), Outcome::Done);
        let kept = lease_outcome(&LeaseCertificates {
            lingering: vec!["AA".to_string()],
            foreign: vec!["BB".to_string()],
            ..LeaseCertificates::default()
        });
        assert!(kept.succeeded(), "{kept:?}");
        assert!(matches!(&kept, Outcome::Kept(text) if text.contains("AA") && text.contains("BB")));
        let failed = lease_outcome(&LeaseCertificates {
            pending: vec!["AA".to_string()],
            lingering: vec!["CC".to_string()],
            ..LeaseCertificates::default()
        });
        assert!(!failed.succeeded());
        assert!(matches!(failed, Outcome::Failed(_)));
    }

    /// The Windows root-certificate inspection: each certificate decided by
    /// its own DER, leased ones (any case) left to the lease, errors and
    /// unexpected output reported instead of read as "nothing installed".
    #[test]
    fn root_certificate_inspection_decides_each_certificate_and_reports_errors() {
        let ours = installation_ca_der("KTEST local installation CA", "KTEST");
        let other = installation_ca_der("OTHER local installation CA", "OTHER");
        let output = json!({
            "present": [
                {"t": "AAAA", "der": ours},
                {"t": "BBBB", "der": other},
                {"t": "CCCC", "der": "bm90IGEgY2VydGlmaWNhdGU="},
                {"t": "DDDD", "der": ours},
            ],
            "errors": ["C:\\x\\ktest-ca.crt: access denied"],
        })
        .to_string();
        let (certificates, errors) = root_certificates(&output, &["dddd".to_string()]).unwrap();
        assert_eq!(errors, ["C:\\x\\ktest-ca.crt: access denied"]);
        assert_eq!(certificates.len(), 3);
        assert_eq!(certificates[0], RootCertificate::Remove("AAAA".to_string()));
        assert_eq!(
            certificates[1],
            RootCertificate::Foreign("BBBB".to_string(), "OTHER".to_string())
        );
        // Not identifiable: removed by thumbprint, as before.
        assert_eq!(certificates[2], RootCertificate::Remove("CCCC".to_string()));
        // PowerShell collapses one-element arrays and empty ones.
        let single = json!({"present": {"t": "AAAA", "der": ours}, "errors": null}).to_string();
        assert_eq!(
            root_certificates(&single, &[]).unwrap(),
            (
                vec![RootCertificate::Remove("AAAA".to_string())],
                Vec::new()
            )
        );
        let empty = json!({"present": [], "errors": []}).to_string();
        assert_eq!(
            root_certificates(&empty, &[]).unwrap(),
            (Vec::new(), Vec::new())
        );
        // Not the expected shape: an error, not "nothing installed".
        for output in [
            "",
            "not json",
            "[]",
            "{}",
            r#"{"unexpected": true}"#,
            r#"{"present": []}"#,
            r#"{"present": 3, "errors": []}"#,
            r#"{"present": [{"der": "x"}], "errors": []}"#,
        ] {
            assert!(root_certificates(output, &[]).is_err(), "{output}");
        }
    }

    fn owned() -> ClaudeOwned {
        ClaudeOwned {
            api_keys: vec!["TEST_ONLY_KTEST_CLAUDE_KEY".into()],
            proxies: vec!["http://127.0.0.1:41000".into()],
            ca_paths: vec!["/home/u/.claude/ktest-ca.crt".into()],
        }
    }

    #[test]
    fn claude_env_removes_only_exact_program_values() {
        let settings = json!({
            "theme": "dark",
            "env": {
                "CLAUDE_CODE_OAUTH_TOKEN": "TEST_ONLY_KTEST_CLAUDE_KEY",
                "http_proxy": "http://127.0.0.1:41000",
                "https_proxy": "http://127.0.0.1:7890",
                "all_proxy": "http://127.0.0.1:41000",
                "no_proxy": crate::DEFAULT_NO_PROXY,
                "NODE_EXTRA_CA_CERTS": "/home/u/.claude/ktest-ca.crt",
                "ENABLE_TOOL_SEARCH": "true",
                "USER_VALUE": "1"
            }
        });
        let removal = claude_settings_removal(settings.as_object().unwrap(), &owned());
        assert_eq!(
            removal.removed,
            [
                "CLAUDE_CODE_OAUTH_TOKEN",
                "http_proxy",
                "all_proxy",
                "no_proxy",
                "NODE_EXTRA_CA_CERTS"
            ]
        );
        assert_eq!(removal.modified, ["https_proxy"]);
        assert_eq!(removal.generic, ["ENABLE_TOOL_SEARCH"]);
        assert_eq!(
            Value::Object(removal.settings),
            json!({
                "theme": "dark",
                "env": {
                    "https_proxy": "http://127.0.0.1:7890",
                    "ENABLE_TOOL_SEARCH": "true",
                    "USER_VALUE": "1"
                }
            })
        );
    }

    #[test]
    fn claude_env_object_is_removed_only_when_empty() {
        let settings = json!({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "TEST_ONLY_KTEST_CLAUDE_KEY"}});
        let removal = claude_settings_removal(settings.as_object().unwrap(), &owned());
        assert_eq!(Value::Object(removal.settings), json!({}));
        let foreign = json!({"env": {"CLAUDE_CODE_OAUTH_TOKEN": "TEST_ONLY_USER_TOKEN"}});
        let removal = claude_settings_removal(foreign.as_object().unwrap(), &owned());
        assert!(removal.removed.is_empty());
        assert_eq!(Value::Object(removal.settings), foreign);
        let no_env = json!({"env": "not an object"});
        let removal = claude_settings_removal(no_env.as_object().unwrap(), &owned());
        assert_eq!(Value::Object(removal.settings), no_env);
    }

    fn placeholder() -> Value {
        json!({
            "id_token": crate::CODEX_PLACEHOLDER_ID_TOKEN.get(),
            "access_token": crate::CODEX_PLACEHOLDER_ACCESS_TOKEN.get(),
            "refresh_token": "",
            "account_id": crate::CODEX_PLACEHOLDER_ACCOUNT_ID.get()
        })
    }

    #[test]
    fn codex_auth_removes_placeholder_fields_only() {
        let auth = json!({
            "auth_mode": "chatgptAuthTokens",
            "tokens": placeholder(),
            "OPENAI_API_KEY": null,
            "last_refresh": "2026-10-30T00:00:00Z",
            "user_field": 1
        });
        let AuthRemoval::Changed { auth, removed } = codex_auth_removal(auth.as_object().unwrap())
        else {
            panic!("placeholder was not removed");
        };
        assert_eq!(
            removed,
            ["tokens", "auth_mode", "OPENAI_API_KEY", "last_refresh"]
        );
        assert_eq!(Value::Object(auth), json!({"user_field": 1}));

        let partial = json!({"tokens": placeholder(), "auth_mode": "chatgpt", "OPENAI_API_KEY": "TEST_ONLY_USER_KEY"});
        let AuthRemoval::Changed { auth, removed } =
            codex_auth_removal(partial.as_object().unwrap())
        else {
            panic!("placeholder was not removed");
        };
        assert_eq!(removed, ["tokens"]);
        assert_eq!(
            Value::Object(auth),
            json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": "TEST_ONLY_USER_KEY"})
        );
    }

    #[test]
    fn codex_auth_keeps_real_or_modified_tokens() {
        let mut extra = placeholder();
        extra["extra"] = json!(true);
        let mut changed = placeholder();
        changed["refresh_token"] = json!("TEST_ONLY_REFRESH");
        for tokens in [extra, changed, json!("text")] {
            let auth =
                json!({"auth_mode": "chatgptAuthTokens", "tokens": tokens, "OPENAI_API_KEY": null});
            assert_eq!(
                codex_auth_removal(auth.as_object().unwrap()),
                AuthRemoval::Unchanged {
                    foreign_tokens: true
                }
            );
        }
        let api_key_only = json!({"OPENAI_API_KEY": null});
        assert_eq!(
            codex_auth_removal(api_key_only.as_object().unwrap()),
            AuthRemoval::Unchanged {
                foreign_tokens: false
            }
        );
    }

    #[test]
    fn codex_env_strip_preserves_user_bytes() {
        let block = crate::merge_codex_ide_env("", "127.0.0.1:41000", "/ca.crt");
        let user = "# user comment\r\nFOO=1\n\n";
        let merged = crate::merge_codex_ide_env(user, "127.0.0.1:41000", "/ca.crt");
        assert_eq!(
            crate::strip_codex_ide_env_block(&merged).content,
            "# user comment\nFOO=1\n"
        );
        let middle = format!("A=1\n\n{block}B=2\r\n");
        let stripped = crate::strip_codex_ide_env_block(&middle);
        assert!(stripped.complete);
        assert_eq!(stripped.content, "A=1\n\nB=2\r\n");
        assert_eq!(crate::strip_codex_ide_env_block(&block).content, "");
        let unterminated = format!("A=1\n{}\nB=2\n", crate::CODEX_IDE_ENV_BEGIN.get());
        assert!(!crate::strip_codex_ide_env_block(&unterminated).complete);
        assert_eq!(
            crate::strip_codex_ide_env_block("A=1\r\nB=2").content,
            "A=1\r\nB=2"
        );
        // Merging remains idempotent on top of the shared helper.
        assert_eq!(
            crate::merge_codex_ide_env(&merged, "127.0.0.1:41000", "/ca.crt"),
            merged
        );
    }

    #[test]
    fn nss_certificate_is_removed_only_when_every_copy_is_known() {
        let (cert_a, _) = crate::generate_installation_ca().unwrap();
        let (cert_b, _) = crate::generate_installation_ca().unwrap();
        let known = certificate_fingerprints(cert_a.as_bytes())
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert_eq!(known.len(), 1);
        assert_eq!(nss_decision(cert_a.as_bytes(), &known), NssDecision::Remove);
        assert_eq!(nss_decision(cert_b.as_bytes(), &known), NssDecision::Keep);
        let both = format!("{cert_a}{cert_b}");
        assert_eq!(nss_decision(both.as_bytes(), &known), NssDecision::Keep);
        assert_eq!(nss_decision(b"", &known), NssDecision::Keep);
        assert_eq!(
            nss_decision(b"garbage", &BTreeSet::new()),
            NssDecision::Keep
        );
    }

    #[test]
    fn user_path_filter_removes_only_the_default_directory() {
        let dir = r"C:\Users\u\AppData\Local\KTEST\bin";
        assert_eq!(
            remove_path_entries(
                r"C:\Tools;c:\users\U\appdata\local\ktest\BIN\;%USERPROFILE%\bin",
                dir
            ),
            Some(r"C:\Tools;%USERPROFILE%\bin".into())
        );
        assert_eq!(remove_path_entries(dir, dir), Some(String::new()));
        assert_eq!(
            remove_path_entries(r"C:\Tools;;C:\Users\u\AppData\Local\KTEST\bin2", dir),
            None
        );
    }

    /// Removing one installation directory's lock file releases that
    /// directory's lock only; the others stay locked.
    #[test]
    fn releasing_one_directorys_lock_keeps_the_others() {
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let lock = |dir: &Path| crate::lock_installation(dir, ".ktest-update-", "ktest");
        let mut locks: InstallLocks = vec![lock(a.path()).unwrap(), lock(b.path()).unwrap()];
        release_lock_of(&mut locks, &a.path().join(".ktest-update-lock"));
        assert!(lock(b.path()).is_err());
        #[cfg(windows)]
        {
            assert_eq!(locks.len(), 1);
            let _a = lock(a.path()).unwrap();
        }
        // Unix locks directories, not files: nothing is released by a path.
        #[cfg(unix)]
        {
            assert_eq!(locks.len(), 2);
            assert!(lock(a.path()).is_err());
        }
    }

    #[test]
    fn a_directory_changed_meanwhile_is_absent_or_kept() {
        let wrapped = |kind| {
            Err::<(), _>(std::io::Error::from(kind))
                .context("failed to remove x")
                .unwrap_err()
        };
        assert_eq!(
            concurrent_removal_outcome(wrapped(ErrorKind::NotFound)).unwrap(),
            Outcome::Absent
        );
        assert_eq!(
            concurrent_removal_outcome(wrapped(ErrorKind::DirectoryNotEmpty)).unwrap(),
            Outcome::Kept("not empty".into())
        );
        assert!(concurrent_removal_outcome(wrapped(ErrorKind::PermissionDenied)).is_err());
        let directory = tempfile::tempdir().unwrap();
        let dir = directory.path().join("bin");
        assert_eq!(
            execute_remove_empty_dir_concurrently(&dir).unwrap(),
            Outcome::Absent
        );
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("other"), b"").unwrap();
        assert!(matches!(
            execute_remove_empty_dir_concurrently(&dir).unwrap(),
            Outcome::Kept(_)
        ));
        fs::remove_file(dir.join("other")).unwrap();
        assert_eq!(
            execute_remove_empty_dir_concurrently(&dir).unwrap(),
            Outcome::Done
        );
    }

    #[cfg(windows)]
    #[test]
    fn a_lock_file_in_use_is_kept_not_failed() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(".ktest-update-lock");
        let held = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert!(matches!(
            execute_remove_lock_file(&path).unwrap(),
            Outcome::Kept(reason) if reason.contains("run uninstall again")
        ));
        drop(held);
        assert_eq!(execute_remove_lock_file(&path).unwrap(), Outcome::Done);
        assert_eq!(execute_remove_lock_file(&path).unwrap(), Outcome::Absent);
    }

    #[test]
    fn install_directory_filter_matches_only_program_files() {
        for name in [
            "ktest",
            "ktest.exe",
            "ktest-previous",
            "ktest-previous.exe",
            "ktest.bak-20261030-010203",
            "ktest.bak-20261030-010203.exe",
            ".ktest-update-1-2.exe",
            ".ktest-update-status.txt",
            ".ktest.install.AbC123",
            ".ktest.replace.0123.bak",
        ] {
            assert!(is_program_file(name), "{name}");
        }
        for name in [
            "claude",
            "ktest-other",
            "ktest.sh",
            "my-ktest",
            ".ktest",
            "ktest.bak",
        ] {
            assert!(!is_program_file(name), "{name}");
        }
    }

    #[test]
    fn program_home_filter_matches_only_known_files() {
        for name in [
            "config.json",
            "config.json.bak-20261030-010203",
            "ktest-ca.key.bak-1",
            "test-gateway-state.json.bak-1",
            ".test-gateway-state.json.ktest-tmp-1-abc",
            ".config.json.ktest-tmp-1-abc",
            "ktest.log",
            "agy-gateway.json",
            "agy-gateway.lock",
            "agy-mode.lock",
            "agy-endpoint.lock",
            "agy-credentials.json",
            "agy-listener.json",
            "agy-endpoint.json",
            "agy-vscode.json",
        ] {
            assert!(is_app_home_file(name), "{name}");
        }
        for name in ["notes.txt", "config.json.orig", "environments", "desktop"] {
            assert!(!is_app_home_file(name), "{name}");
        }
        assert!(is_claude_ca_file("ktest-ca.crt.bak-1"));
        assert!(!is_claude_ca_file("settings.json"));
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn service_file_names_follow_the_program_pattern() {
        assert!(is_service_file_name("ktest.service", "ktest", ".service"));
        assert!(is_service_file_name(
            "ktest-0123456789abcdef01234567.service",
            "ktest",
            ".service"
        ));
        assert!(!is_service_file_name(
            "ktest-other.service",
            "ktest",
            ".service"
        ));
        assert!(!is_service_file_name("ktestx.service", "ktest", ".service"));
        assert!(is_service_file_name(
            "invalid.ktest.local-proxy.plist",
            "invalid.ktest.local-proxy",
            ".plist"
        ));
    }

    #[test]
    fn program_configuration_shapes_are_recognized() {
        for config in [
            json!({"version": 2, "listen": "127.0.0.1:1", "ca_cert_path": "/ca", "base_url": "u", "api_key": "k"}),
            json!({"version": 1, "listen": "127.0.0.1:1", "ca_cert_path": "/ca"}),
            json!({"listen": "127.0.0.1:1", "ca_cert_path": "/ca", "base_url": "u", "api_key": "k"}),
        ] {
            assert!(is_app_config(&config), "{config}");
        }
        for config in [
            json!({"theme": "dark"}),
            json!({"version": 2, "listen": "127.0.0.1:1"}),
            json!({"version": 3, "listen": "127.0.0.1:1", "ca_cert_path": "/ca"}),
            json!({"listen": "127.0.0.1:1", "ca_cert_path": "/ca"}),
            json!([1]),
        ] {
            assert!(!is_app_config(&config), "{config}");
        }
    }

    fn item(area: Area, executed: bool, outcome: Outcome) -> Item {
        Item {
            area,
            text: String::new(),
            action: if executed {
                Action::RemoveFile(PathBuf::from("/unused"))
            } else {
                Action::None
            },
            outcome,
        }
    }

    #[test]
    fn data_and_program_are_gated_on_every_earlier_failure() {
        let done = || item(Area::Claude, true, Outcome::Done);
        assert!(!gate_blocked(
            &[
                done(),
                item(Area::Codex, false, Outcome::Manual("forget".into()))
            ],
            Area::Data
        ));
        for failure in [
            item(Area::Codex, false, Outcome::Failed("plan".into())),
            item(
                Area::Program,
                false,
                Outcome::Failed("PATH inspection".into()),
            ),
            item(Area::Data, true, Outcome::Failed("earlier data".into())),
            item(Area::Data, true, Outcome::Skipped),
        ] {
            assert!(gate_blocked(&[done(), failure], Area::Data));
        }
        // Any failure, including an earlier program step, blocks the rest;
        // an unfinished data step blocks the program.
        let program_failure = item(Area::Program, true, Outcome::Failed("locked".into()));
        assert!(gate_blocked(&[done(), program_failure], Area::Program));
        assert!(gate_blocked(
            &[done(), item(Area::Data, true, Outcome::Pending)],
            Area::Program
        ));
        assert!(!gate_blocked(
            &[
                done(),
                item(Area::Data, true, Outcome::Kept("not empty".into()))
            ],
            Area::Program
        ));
    }

    #[test]
    fn secrets_are_masked() {
        assert_eq!(mask_secret("TEST_ONLY_SECRET_VALUE_1234"), "****1234");
        assert_eq!(mask_secret("short"), "****");
    }

    #[test]
    fn arguments_reject_unknown_flags() {
        let parsed = parse_args(&[
            "--yes".into(),
            "--dry-run".into(),
            "--forget-unknown-environments".into(),
        ])
        .unwrap();
        assert!(parsed.yes && parsed.dry_run && parsed.forget_unknown);
        assert!(parse_args(&["--force".into()]).is_err());
        assert!(parse_args(&["extra".into()]).is_err());
    }

    /// B3 & B4: Per-environment uninstall covers all 4 combinations of
    /// pre-existing `(command_lock, mode_lock)`, verifies strict
    /// `mode`-before-`command` single release-and-remove order after all data
    /// removals, verifies post-confirmation newly-appeared Agy files AND
    /// lock files fail closed, and verifies early abort preserves
    /// pre-existing locks while cleaning newly-created ones.
    #[test]
    fn per_env_uninstall_lock_order_and_post_confirm_change_guard() {
        for (cmd_pre, mode_pre) in [(false, false), (true, false), (false, true), (true, true)] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let gw_file = root.join(crate::agy_gateway::GATEWAY_FILE);
            let cmd_lock = root.join(crate::agy_cli::COMMAND_LOCK);
            let mode_lock = root.join(crate::agy_gateway::MODE_LOCK_FILE);
            std::fs::write(&gw_file, b"{}").unwrap();
            if cmd_pre {
                std::fs::write(&cmd_lock, b"").unwrap();
            }
            if mode_pre {
                std::fs::write(&mode_lock, b"").unwrap();
            }

            let discovery = Discovery {
                home: root.to_path_buf(),
                root: root.to_path_buf(),
                home_is_link: false,
                linked_environments: Vec::new(),
                instances: Vec::new(),
                products: Vec::new(),
                install_dirs: Vec::new(),
                default_install_dir: None,
                kept: Vec::new(),
                #[cfg(windows)]
                worker_executables: Vec::new(),
            };
            let mut plan = Plan::default();
            plan_data(&discovery, &mut plan, false).unwrap();
            // Simulate non-single per-env lock recording matching `plan_data`.
            for (pre, path) in [(mode_pre, &mode_lock), (cmd_pre, &cmd_lock)] {
                if pre {
                    plan.confirmed_agy_locks.insert(path.clone());
                }
            }

            let gw_idx = plan
                .items
                .iter()
                .position(|i| matches!(&i.action, Action::RemoveFile(p) if p == &gw_file))
                .expect("agy-gateway.json must be planned");
            for (pre, lock_path) in [(mode_pre, &mode_lock), (cmd_pre, &cmd_lock)] {
                if let Some(pos) = plan.items.iter().position(|i| {
                    matches!(&i.action, Action::RemoveFile(p) | Action::RemoveRootLock(p) if p == lock_path)
                }) {
                    assert!(pre, "non-pre-existing lock should not appear in plan");
                    assert!(pos > gw_idx, "lock scheduled before agy-gateway.json");
                }
            }

            let mut held = lock_per_env_agy(root).unwrap();
            // Both locks must be busy right now while held.
            assert!(lock_per_env_agy(root).is_err());

            // B4: new Agy data file appearing after confirmation fails closed.
            let late_file = root.join(crate::agy_credentials::LAST_REFRESH_FILE);
            std::fs::write(&late_file, b"{}").unwrap();
            assert!(verify_per_env_agy_unchanged(root, &plan, &held).is_err());
            std::fs::remove_file(&late_file).unwrap();
            verify_per_env_agy_unchanged(root, &plan, &held).unwrap();

            // Place locks in strict mode-then-command order, each AT MOST ONCE.
            place_per_env_agy_locks_last(&mut plan, &held);
            let lock_actions: Vec<PathBuf> = plan
                .items
                .iter()
                .filter_map(|i| match &i.action {
                    Action::RemoveRootLock(p) => Some(p.clone()),
                    _ => None,
                })
                .collect();
            let mut expected = Vec::new();
            if mode_pre {
                expected.push(mode_lock.clone());
            }
            if cmd_pre {
                expected.push(cmd_lock.clone());
            }
            assert_eq!(lock_actions, expected);

            let mut root_locks = single::RootLocks::default();
            let mut install_locks = InstallLocks::default();
            execute_with_agy_locks(
                &mut plan,
                &Args::default(),
                &mut install_locks,
                &mut root_locks,
                root,
                &mut held,
            );
            // Calling release_all_once again is a strict no-op (never re-unlinks).
            held.release_all_once();
            assert!(held.mode.is_none() && held.command.is_none());
            assert!(!gw_file.exists());
            assert!(!cmd_lock.exists(), "command lock leaked");
            assert!(!mode_lock.exists(), "mode lock leaked");
        }

        // B4: lock file appearing between confirmation and acquisition fails closed,
        // and dropping PerEnvAgyLocks preserves the pre-existing lock while removing
        // the newly-created one.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let cmd_lock = root.join(crate::agy_cli::COMMAND_LOCK);
        let mode_lock = root.join(crate::agy_gateway::MODE_LOCK_FILE);
        let empty_confirmed = Plan::default();
        std::fs::write(&mode_lock, b"").unwrap();
        let held = lock_per_env_agy(root).unwrap();
        assert!(verify_per_env_agy_unchanged(root, &empty_confirmed, &held).is_err());
        drop(held);
        assert!(mode_lock.exists(), "abort must preserve pre-existing lock");
        assert!(!cmd_lock.exists(), "abort must remove newly-created lock");
    }

    #[cfg(unix)]
    #[test]
    fn agy_vscode_uninstall_cleans_standalone_token_and_restores_real_binary() {
        use crate::agy_cli;
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        let home = &discovery.home;

        // Commit Gateway creds so standalone token matches this root.
        let act = crate::agy_gateway::commit_gateway_mode(
            root,
            "https://gw.example.com",
            "sk-uninstall-test",
        )
        .unwrap();
        let standalone = agy_cli::agy_standalone_token_path(home);
        let standalone_session = agy_cli::agy_session_path(&standalone);
        std::fs::create_dir_all(standalone.parent().unwrap()).unwrap();
        let payload = serde_json::json!({
            "token": {
                "refresh_token": act.placeholder_refresh.expose(),
                "access_token": act.placeholder_access.expose(),
            },
            "auth_method": "consumer",
            "unified": true,
        });
        std::fs::write(&standalone, serde_json::to_vec(&payload).unwrap()).unwrap();
        std::fs::write(&standalone_session, b"").unwrap();

        // Install fake VS Code shim owned by this root + preserved backup + stale version sidecar.
        let gemini_bin = agy_cli::vscode_bin_dir(home);
        std::fs::create_dir_all(&gemini_bin).unwrap();
        let gemini_entry = agy_cli::entry_path(&gemini_bin);
        let exe = std::env::current_exe().unwrap();
        std::os::unix::fs::symlink(&exe, &gemini_entry).unwrap();
        let rec = agy_cli::ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: std::fs::canonicalize(&exe).unwrap(),
            root: root.clone(),
            sha256: "0".repeat(64),
            previous_sha256: None,
        };
        std::fs::write(
            gemini_bin.join(agy_cli::SHIM_RECORD),
            serde_json::to_vec(&rec).unwrap(),
        )
        .unwrap();
        let sidecar = agy_cli::vscode_version_sidecar_path(&gemini_bin);
        std::fs::write(&sidecar, b"{\"version\":\"1.6.4\"}").unwrap();
        let backup = agy_cli::vscode_real_backup_path(root);
        let real_bytes = b"#!/bin/sh\necho restored-official\n";
        agy_cli::copy_executable_atomic(
            &{
                let src = dir.path().join("src-official");
                std::fs::write(&src, real_bytes).unwrap();
                src
            },
            &backup,
        )
        .unwrap();
        agy_cli::write_vscode_state(
            root,
            &agy_cli::VscodeAgyState {
                shim_path: Some(gemini_entry.clone()),
                real_backup_path: Some(backup.clone()),
                settings_paths: Vec::new(),
            },
        )
        .unwrap();

        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        assert!(plan.has_agy_token_action);
        // Execute plan items (no locks needed in isolated tempdir).
        let args = Args::default();
        for i in 0..plan.items.len() {
            if plan.items[i].outcome == Outcome::Pending {
                plan.items[i].outcome = execute_item(&plan.items[i].action, &args).unwrap();
            }
        }
        assert!(!standalone.exists());
        assert!(!standalone_session.exists());
        assert!(!gemini_bin.join(agy_cli::SHIM_RECORD).exists());
        assert!(!sidecar.exists());
        assert_eq!(std::fs::read(&gemini_entry).unwrap(), real_bytes);
        assert!(!root.join(agy_cli::VSCODE_REAL_DIR).exists());

        // Foreign standalone token is preserved (not deleted).
        let foreign = serde_json::json!({
            "token": { "refresh_token": "1//0gForeignGoogleToken" },
            "auth_method": "consumer",
            "unified": true,
        });
        std::fs::write(&standalone, serde_json::to_vec(&foreign).unwrap()).unwrap();
        let mut plan2 = Plan::default();
        plan_agy(&discovery, &mut plan2).unwrap();
        assert!(!plan2.has_agy_token_action);
        assert!(
            plan2
                .items
                .iter()
                .any(|item| matches!(item.outcome, Outcome::Kept(_))
                    && item.text.contains("jetski-standalone-oauth-token-unified"))
        );
    }

    #[cfg(unix)]
    #[test]
    fn plan_vscode_preserves_updater_guard_owned_by_another_root() {
        use crate::agy_cli;
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let root_a = dir.path().join("root-a");
        let root_b = dir.path().join("root-b");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&root_b).unwrap();
        let vscode_dir = home.join(".vscode-server/data/Machine");
        std::fs::create_dir_all(&vscode_dir).unwrap();
        let settings = vscode_dir.join("settings.json");
        let original = "{\n  \"editor.fontSize\": 14\n}\n";
        std::fs::write(&settings, original).unwrap();
        let updated = match vscode::merge_antigravity_release_base_url(original).unwrap() {
            vscode::AntigravityMerge::Updated(text) => text,
            other => panic!("expected Updated, got {other:?}"),
        };
        std::fs::write(&settings, &updated).unwrap();

        // Root B owns ~/.gemini/bin/agy.
        let gemini_bin = agy_cli::vscode_bin_dir(&home);
        std::fs::create_dir_all(&gemini_bin).unwrap();
        let exe = std::env::current_exe().unwrap();
        let gemini_entry = agy_cli::entry_path(&gemini_bin);
        std::os::unix::fs::symlink(&exe, &gemini_entry).unwrap();
        let rec_b = agy_cli::ShimRecord {
            version: 2,
            brand: Some(BRAND.binary_name.to_string()),
            program: std::fs::canonicalize(&exe).unwrap(),
            root: root_b.clone(),
            sha256: "0".repeat(64),
            previous_sha256: None,
        };
        std::fs::write(
            gemini_bin.join(agy_cli::SHIM_RECORD),
            serde_json::to_vec(&rec_b).unwrap(),
        )
        .unwrap();

        // Uninstalling Root A must NOT remove Root B's updater guard.
        let mut discovery_a = agy_discovery(dir.path());
        discovery_a.root = root_a;
        discovery_a.home = home.clone();
        let mut plan_a = Plan::default();
        // Directly inspect `settings` using the same skip_updater_guard predicate.
        let raw = std::fs::read_to_string(&settings).unwrap();
        assert!(vscode::has_managed_antigravity_updater_guard(&raw));
        assert!(agy_cli::vscode_shim_owned_by_other_root(
            &home,
            &discovery_a.root
        ));
        assert!(!agy_cli::vscode_shim_owned_by_other_root(&home, &root_b));
        // Exercise plan_vscode_in: it MUST visit `settings`, keep Root B's
        // updater guard, and emit zero edits removing it.
        plan_vscode_in(&discovery_a, &home, &mut plan_a);
        assert!(
            plan_a.items.iter().any(|item| {
                matches!(item.outcome, Outcome::Kept(_))
                    && item.text.contains(vscode::ANTIGRAVITY_RELEASE_BASE_URL_KEY)
            }),
            "expected explicit Kept note for Root B's updater guard, got: {:?}",
            plan_a.items.iter().map(|i| &i.text).collect::<Vec<_>>()
        );
        assert!(
            !plan_a.items.iter().any(|item| {
                matches!(&item.action, Action::Edit { path, replacement: Some(bytes), .. }
                    if path == &settings
                        && !vscode::has_managed_antigravity_updater_guard(&String::from_utf8_lossy(bytes)))
            }),
            "plan_a unexpectedly stripped Root B's updater guard: {:?}",
            plan_a.items.iter().map(|i| &i.text).collect::<Vec<_>>()
        );
    }

    #[test]
    fn uninstall_plans_and_removes_isolated_antigravity_desktop_dir() {
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        let desktop_dir = root.join("desktop/antigravity");
        let token = desktop_dir.join("home/.gemini/jetski-standalone-oauth-token-unified");
        let session =
            desktop_dir.join("home/.gemini/jetski-standalone-oauth-token-unified-session");
        let storage = desktop_dir.join("user-data/app_storage.json");
        std::fs::create_dir_all(token.parent().unwrap()).unwrap();
        std::fs::create_dir_all(storage.parent().unwrap()).unwrap();
        std::fs::write(&token, b"{}").unwrap();
        std::fs::write(&session, b"").unwrap();
        std::fs::write(&storage, b"{\"autoCheckForUpdates\":\"false\"}").unwrap();

        let mut plan = Plan::default();
        plan_data(&discovery, &mut plan, false).unwrap();
        assert!(
            plan.items.iter().any(|item| matches!(
                &item.action,
                Action::RemoveTree(path) if path == &root.join("desktop")
            )),
            "expected desktop tree to be planned for removal"
        );
        let args = Args::default();
        for i in 0..plan.items.len() {
            if plan.items[i].outcome == Outcome::Pending {
                plan.items[i].outcome = execute_item(&plan.items[i].action, &args).unwrap();
            }
        }
        assert!(!desktop_dir.exists());
        assert!(!root.join("desktop").exists());
    }

    #[test]
    fn uninstall_grok_emits_zero_items_when_unused_and_cleans_up_when_configured() {
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        let grok_home = discovery.home.join(".grok");
        fs::create_dir_all(&grok_home).unwrap();
        let auth_path = grok_home.join("auth.json");

        // 1. Native user auth.json with NO Grok state in root -> ZERO items emitted!
        let native_auth = serde_json::json!({
            crate::grok_gateway::XAI_AUTH_SCOPE: {
                "key": "real-user-jwt",
                "auth_mode": "oidc",
                "create_time": "2026-01-01T00:00:00Z",
                "user_id": "real-user",
                "email": "real@example.com",
                "refresh_token": "real-refresh"
            }
        });
        fs::write(&auth_path, serde_json::to_vec_pretty(&native_auth).unwrap()).unwrap();
        let mut unused_plan = Plan::default();
        plan_grok(&discovery, &mut unused_plan).unwrap();
        assert!(
            unused_plan.items.is_empty(),
            "expected zero items when Grok is unused, got: {:?}",
            unused_plan
                .items
                .iter()
                .map(|i| &i.text)
                .collect::<Vec<_>>()
        );

        // 2. Configured Grok state with placeholder + unrelated scope + shim + shell block.
        let act =
            crate::grok_gateway::commit_gateway_mode(root, "https://gw.example.com", "sk-grok-key")
                .unwrap();
        let mixed_auth = serde_json::json!({
            crate::grok_gateway::XAI_AUTH_SCOPE: crate::grok_cli::build_placeholder_auth_entry(
                act.placeholder_access.expose(),
                act.placeholder_refresh.expose(),
            ),
            "cursor::session": {
                "api_origin": "https://api2.cursor.sh",
                "auth_mode": "oidc",
                "key": "cursor-token"
            },
            "https://other.idp.example::cid": {
                "key": "other-token",
                "auth_mode": "oidc"
            }
        });
        crate::private_file::write(&auth_path, &serde_json::to_vec_pretty(&mixed_auth).unwrap())
            .unwrap();
        let managed_cli_bin = root
            .join(crate::grok_cli::MANAGED_GROK_CLI_DIR)
            .join("bin")
            .join("grok");
        fs::create_dir_all(managed_cli_bin.parent().unwrap()).unwrap();
        fs::write(&managed_cli_bin, b"#!/bin/sh\necho grok 1.0.122\n").unwrap();
        let managed_home_auth = root
            .join(crate::grok_cli::MANAGED_GROK_HOME_DIR)
            .join("auth.json");
        fs::create_dir_all(managed_home_auth.parent().unwrap()).unwrap();
        let managed_only_placeholder = serde_json::json!({
            crate::grok_gateway::XAI_AUTH_SCOPE: crate::grok_cli::build_placeholder_auth_entry(
                act.placeholder_access.expose(),
                act.placeholder_refresh.expose(),
            ),
        });
        crate::private_file::write(
            &managed_home_auth,
            &serde_json::to_vec_pretty(&managed_only_placeholder).unwrap(),
        )
        .unwrap();
        crate::private_file::write(
            &root
                .join(crate::grok_cli::MANAGED_GROK_HOME_DIR)
                .join(crate::grok_cli::UNIFIED_EMPTY_AUTH_FILE),
            b"{}\n",
        )
        .unwrap();
        let shims = root.join(crate::agy_cli::SHIMS_DIR);
        fs::create_dir_all(&shims).unwrap();
        #[cfg(unix)]
        {
            let exe = std::env::current_exe().unwrap();
            std::os::unix::fs::symlink(&exe, crate::grok_cli::entry_path(&shims)).unwrap();
        }
        let zshrc = discovery.home.join(".zshrc");
        let block = crate::grok_cli::render_shell_block(&shims);
        fs::write(&zshrc, format!("export KEEP=1\n{block}")).unwrap();
        let shell_state = crate::agy_cli::ShellState {
            files: vec![crate::agy_cli::ShellRecord {
                path: zshrc.clone(),
                block: block.clone(),
                added_newline: false,
                created: false,
            }],
            windows_path_entry: None,
        };
        crate::private_file::write(
            &root.join(crate::grok_gateway::SHELL_STATE_FILE),
            &serde_json::to_vec_pretty(&shell_state).unwrap(),
        )
        .unwrap();

        let mut plan = Plan::default();
        plan_grok(&discovery, &mut plan).unwrap();
        plan_data(&discovery, &mut plan, false).unwrap();

        let args = Args::default();
        let mut install_locks: InstallLocks = Vec::new();
        let mut root_locks = single::RootLocks::default();
        let mut per_env_locks = lock_per_env_agy(root).unwrap();
        verify_per_env_agy_unchanged(root, &plan, &per_env_locks).unwrap();
        place_per_env_agy_locks_last(&mut plan, &per_env_locks);
        execute_with_agy_locks(
            &mut plan,
            &args,
            &mut install_locks,
            &mut root_locks,
            root,
            &mut per_env_locks,
        );
        per_env_locks.release_all_once();

        // Grok state files, managed dirs, shim, and shell block are gone; unrelated auth scopes & zshrc content preserved.
        assert!(!root.join(crate::grok_gateway::GATEWAY_FILE).exists());
        assert!(!root.join(crate::grok_gateway::LISTENER_FILE).exists());
        assert!(!root.join(crate::grok_gateway::SHELL_STATE_FILE).exists());
        assert!(!root.join(crate::grok_cli::MANAGED_GROK_CLI_DIR).exists());
        assert!(!root.join(crate::grok_cli::MANAGED_GROK_HOME_DIR).exists());
        assert!(!crate::grok_cli::entry_path(&shims).exists());
        assert!(!shims.exists());
        assert_eq!(fs::read_to_string(&zshrc).unwrap(), "export KEEP=1\n");
        let remaining_auth: serde_json::Value =
            serde_json::from_slice(&fs::read(&auth_path).unwrap()).unwrap();
        assert!(
            remaining_auth
                .get(crate::grok_gateway::XAI_AUTH_SCOPE)
                .is_none()
        );
        assert!(remaining_auth.get("cursor::session").is_some());
        assert!(
            remaining_auth
                .get("https://other.idp.example::cid")
                .is_some()
        );
    }

    #[test]
    fn uninstall_grok_preserves_user_data_in_isolated_grok_home() {
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        fs::create_dir_all(root).unwrap();

        let act =
            crate::grok_gateway::commit_gateway_mode(root, "https://gw.example.com", "sk-grok-key")
                .unwrap();
        let managed_home = root.join(crate::grok_cli::MANAGED_GROK_HOME_DIR);
        fs::create_dir_all(&managed_home).unwrap();
        let managed_auth = managed_home.join("auth.json");
        let auth_with_extra = serde_json::json!({
            crate::grok_gateway::XAI_AUTH_SCOPE: crate::grok_cli::build_placeholder_auth_entry(
                act.placeholder_access.expose(),
                act.placeholder_refresh.expose(),
            ),
            "custom::scope": { "key": "keep-me" }
        });
        crate::private_file::write(
            &managed_auth,
            &serde_json::to_vec_pretty(&auth_with_extra).unwrap(),
        )
        .unwrap();
        let user_cfg = managed_home.join("config.toml");
        fs::write(&user_cfg, "model = \"grok-4\"\n").unwrap();
        let backup = managed_home.join("auth.json.bak");
        fs::write(&backup, "{}").unwrap();

        let mut plan = Plan::default();
        plan_grok(&discovery, &mut plan).unwrap();
        plan_data(&discovery, &mut plan, false).unwrap();

        let args = Args::default();
        let mut install_locks: InstallLocks = Vec::new();
        let mut root_locks = single::RootLocks::default();
        let mut per_env_locks = lock_per_env_agy(root).unwrap();
        verify_per_env_agy_unchanged(root, &plan, &per_env_locks).unwrap();
        place_per_env_agy_locks_last(&mut plan, &per_env_locks);
        execute_with_agy_locks(
            &mut plan,
            &args,
            &mut install_locks,
            &mut root_locks,
            root,
            &mut per_env_locks,
        );
        per_env_locks.release_all_once();

        // Placeholder scope removed, but directory, user config, backup, and unrelated scope remain.
        assert!(managed_home.is_dir());
        assert_eq!(
            fs::read_to_string(&user_cfg).unwrap(),
            "model = \"grok-4\"\n"
        );
        assert!(backup.exists());
        let after: serde_json::Value =
            serde_json::from_slice(&fs::read(&managed_auth).unwrap()).unwrap();
        assert!(after.get(crate::grok_gateway::XAI_AUTH_SCOPE).is_none());
        assert!(after.get("custom::scope").is_some());
    }

    #[test]
    fn uninstall_combines_agy_and_grok_shell_blocks_in_same_rc_file() {
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        let shims = root.join(crate::agy_cli::SHIMS_DIR);
        fs::create_dir_all(&shims).unwrap();

        let _agy_act =
            crate::agy_gateway::commit_gateway_mode(root, "https://agy.example.com", "sk-agy-1")
                .unwrap();
        let _grok_act =
            crate::grok_gateway::commit_gateway_mode(root, "https://grok.example.com", "sk-grok-1")
                .unwrap();

        let agy_block = crate::agy_cli::render_shell_block(&shims);
        let grok_block = crate::grok_cli::render_shell_block(&shims);

        // Case 1: Existing .zshrc with unrelated lines + BOTH agy and grok blocks.
        let zshrc = discovery.home.join(".zshrc");
        fs::write(&zshrc, format!("export KEEP=1\n{agy_block}{grok_block}")).unwrap();

        // Case 2: .bashrc created by agy (`created: true`), then grok appended its block.
        let bashrc = discovery.home.join(".bashrc");
        fs::write(&bashrc, format!("{agy_block}{grok_block}")).unwrap();

        crate::private_file::write(
            &root.join(crate::agy_cli::SHELL_STATE_FILE),
            &serde_json::to_vec_pretty(&crate::agy_cli::ShellState {
                files: vec![
                    crate::agy_cli::ShellRecord {
                        path: zshrc.clone(),
                        block: agy_block.clone(),
                        added_newline: false,
                        created: false,
                    },
                    crate::agy_cli::ShellRecord {
                        path: bashrc.clone(),
                        block: agy_block,
                        added_newline: false,
                        created: true,
                    },
                ],
                windows_path_entry: None,
            })
            .unwrap(),
        )
        .unwrap();
        crate::private_file::write(
            &root.join(crate::grok_gateway::SHELL_STATE_FILE),
            &serde_json::to_vec_pretty(&crate::agy_cli::ShellState {
                files: vec![
                    crate::agy_cli::ShellRecord {
                        path: zshrc.clone(),
                        block: grok_block.clone(),
                        added_newline: false,
                        created: false,
                    },
                    crate::agy_cli::ShellRecord {
                        path: bashrc.clone(),
                        block: grok_block,
                        added_newline: false,
                        created: false,
                    },
                ],
                windows_path_entry: None,
            })
            .unwrap(),
        )
        .unwrap();

        let mut plan = Plan::default();
        plan_agy(&discovery, &mut plan).unwrap();
        plan_grok(&discovery, &mut plan).unwrap();

        // Zero conflict failures must be emitted!
        assert!(
            !plan
                .items
                .iter()
                .any(|item| matches!(item.outcome, Outcome::Failed(_))),
            "unexpected conflict failure in combined shell plan: {:?}",
            plan.items
                .iter()
                .map(|i| (&i.text, &i.outcome))
                .collect::<Vec<_>>()
        );

        let args = Args::default();
        for i in 0..plan.items.len() {
            if plan.items[i].outcome == Outcome::Pending {
                plan.items[i].outcome = execute_item(&plan.items[i].action, &args).unwrap();
            }
        }
        assert_eq!(fs::read_to_string(&zshrc).unwrap(), "export KEEP=1\n");
        assert!(
            !bashrc.exists(),
            "created-by-us .bashrc should be removed once both agy and grok blocks are stripped"
        );
    }

    #[test]
    fn uninstall_per_env_locks_grok_state_and_preserves_mixed_auth_entry() {
        let dir = tempfile::tempdir().unwrap();
        let discovery = agy_discovery(dir.path());
        let root = &discovery.root;
        let grok_home = discovery.home.join(".grok");
        fs::create_dir_all(&grok_home).unwrap();

        let act = crate::grok_gateway::commit_gateway_mode(
            root,
            "https://grok.example.com",
            "sk-grok-lock-test",
        )
        .unwrap();
        // Create all three Grok lock files as pre-existing.
        let cmd_lock = root.join(crate::grok_gateway::COMMAND_LOCK_FILE);
        let gw_lock = root.join(crate::grok_gateway::GATEWAY_LOCK_FILE);
        let ep_lock = root.join(crate::grok_gateway::ENDPOINT_LOCK_FILE);
        let _ = crate::private_file::open_lock(&cmd_lock).unwrap();
        let _ = crate::private_file::open_lock(&gw_lock).unwrap();
        let _ = crate::private_file::open_lock(&ep_lock).unwrap();

        // Seed a mixed auth.json entry (real key + recorded placeholder refresh_token).
        let auth_path = grok_home.join("auth.json");
        let mixed = serde_json::json!({
            crate::grok_gateway::XAI_AUTH_SCOPE: {
                "key": "real-xai-user-jwt",
                "auth_mode": "oidc",
                "refresh_token": act.placeholder_refresh.expose(),
            }
        });
        let mixed_bytes = serde_json::to_vec_pretty(&mixed).unwrap();
        crate::private_file::write(&auth_path, &mixed_bytes).unwrap();

        // 1. Holding `grok-command.lock` causes per-env uninstall locking to fail closed.
        {
            let busy = crate::grok_gateway::lock_command(root).unwrap();
            let err = lock_per_env_agy(root).err().unwrap().to_string();
            assert!(err.contains("init-grok"), "{err}");
            drop(busy);
        }

        // 2. Plan & verify lock ordering + mixed auth preservation.
        let mut plan = Plan::default();
        plan_grok(&discovery, &mut plan).unwrap();
        plan_data(&discovery, &mut plan, false).unwrap();

        // Mixed auth entry must be Kept (no Edit action removing it).
        assert!(
            !plan.items.iter().any(
                |item| matches!(&item.action, Action::Edit { path, .. } if path == &auth_path)
            ),
            "mixed auth.json must not be modified or deleted by uninstall"
        );

        let held = lock_per_env_agy(root).unwrap();
        verify_per_env_agy_unchanged(root, &plan, &held).unwrap();
        place_per_env_agy_locks_last(&mut plan, &held);

        let gw_idx = plan
            .items
            .iter()
            .position(|item| {
                matches!(&item.action, Action::RemoveFile(p) if p == &root.join(crate::grok_gateway::GATEWAY_FILE))
            })
            .expect("grok-gateway.json must be planned");
        let ep_idx = plan
            .items
            .iter()
            .position(|item| matches!(&item.action, Action::RemoveRootLock(p) if p == &ep_lock))
            .expect("grok-endpoint.lock must be scheduled as RemoveRootLock");
        let gw_lock_idx = plan
            .items
            .iter()
            .position(|item| matches!(&item.action, Action::RemoveRootLock(p) if p == &gw_lock))
            .expect("grok-gateway.lock must be scheduled as RemoveRootLock");
        let cmd_idx = plan
            .items
            .iter()
            .position(|item| matches!(&item.action, Action::RemoveRootLock(p) if p == &cmd_lock))
            .expect("grok-command.lock must be scheduled as RemoveRootLock");
        assert!(
            gw_idx < ep_idx && ep_idx < gw_lock_idx && gw_lock_idx < cmd_idx,
            "Grok locks must be released in strict reverse acquisition order after data files"
        );
        drop(held);
        assert_eq!(fs::read(&auth_path).unwrap(), mixed_bytes);
    }
}
