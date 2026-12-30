//! What the page may show and do, read with inspect semantics only: no
//! permission repair, no journal replay, no receipt repair, no import or
//! migration. A state a CLI writer would first have to recover (a pending
//! journal, a reconcile, a store that looks restored, a migration or an
//! import that would run, a corrupt receipt) puts the page in repair mode:
//! the safe reason and the exact command, nothing else.

use crate::env_context::EnvContext;
use crate::provider_profiles::bin;
use crate::provider_store::{
    self as store, FloorCheck, Loaded, ProjectionCheck, Receipt, Store, StoreCtx,
};
use crate::{AppConfig, private_file};
use serde_json::Value;
use std::borrow::Cow;
use std::sync::Arc;

/// Why the page refuses writes and network actions.
#[derive(Clone, Debug)]
pub(crate) struct Repair {
    pub(crate) code: &'static str,
    pub(crate) message: Cow<'static, str>,
    /// The command that fixes it; `None` when a path in it could not be
    /// passed safely (then `manual` says what to do by hand). Both `None`
    /// only for data of another user (`foreign_owner`): nothing for this
    /// user to run.
    pub(crate) command: Option<String>,
    pub(crate) manual: Option<String>,
}

impl Repair {
    /// For the terminal and the diagnostics: the command or the steps.
    pub(crate) fn how(&self) -> String {
        match (&self.command, &self.manual) {
            (Some(command), _) => format!("修复命令：{command}"),
            (None, Some(manual)) => format!("手动处理：{manual}"),
            (None, None) => String::new(),
        }
    }
}

/// The store the page edits.
pub(crate) enum StoreView {
    /// Profiles provably never enabled here: the first add creates it.
    Absent,
    Present(Box<Store>, String),
}

pub(crate) enum ReceiptView {
    Missing,
    Corrupt,
    Present(Box<Receipt>),
}

impl ReceiptView {
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Corrupt => "corrupt",
            Self::Present(_) => "present",
        }
    }
}

pub(crate) struct Classified {
    pub(crate) config: Option<AppConfig>,
    /// `None` exactly when `repair` is set.
    pub(crate) store: Option<StoreView>,
    pub(crate) repair: Option<Repair>,
    /// A change made outside this version (shown, nothing imported).
    pub(crate) notice: Option<String>,
    pub(crate) receipt: ReceiptView,
    /// The environment it was read from (the settings are read through it).
    pub(crate) env: Arc<EnvContext>,
}

impl Classified {
    /// The edit baseline: `absent`, or a hash of (store id, revision,
    /// digest).
    pub(crate) fn baseline(&self) -> Option<String> {
        match self.store.as_ref()? {
            StoreView::Absent => Some("absent".to_string()),
            StoreView::Present(store, digest) => Some(baseline_of(store, digest)),
        }
    }

    pub(crate) fn current(&self) -> Option<(&Store, &str)> {
        match self.store.as_ref()? {
            StoreView::Present(store, digest) => Some((store, digest)),
            StoreView::Absent => None,
        }
    }

    /// The proxy's listen address, only when it passes the ingress rule
    /// (a loopback socket address): nothing else is ever probed.
    pub(crate) fn listen(&self) -> Option<std::net::SocketAddr> {
        self.config
            .as_ref()
            .and_then(|config| config.listen.parse::<std::net::SocketAddr>().ok())
            .filter(|listen| listen.ip().is_loopback())
    }
}

/// A baseline as this process issues them: `absent` or 32 lowercase hex.
pub(crate) fn baseline_shape(baseline: &str) -> bool {
    baseline == "absent"
        || (baseline.len() == 32
            && baseline
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// A baseline for simple Codex / Antigravity stores: `absent`, `pending`,
/// or 32 lowercase hex.
pub(crate) fn simple_baseline_shape(baseline: &str) -> bool {
    baseline == "pending" || baseline_shape(baseline)
}

/// Whether `code` is a directory/ownership/path-level security repair that
/// must block ALL products in this environment (never expose any store data).
pub(crate) fn is_security_repair(code: &str) -> bool {
    matches!(
        code,
        "symlink"
            | "foreign_owner"
            | "root_owned"
            | "permissions"
            | "permissions_unknown"
            | "path_unresolved"
            | "path_replaceable"
    )
}

/// Inspect-only ownership, symlink, writable-by-others, and path-walk check
/// for `dir` plus extra files inside `dir` (used by Codex / Antigravity
/// endpoints so they obey the exact same safety boundary as Claude).
pub(crate) fn check_dir_and_files(
    dir: &std::path::Path,
    files: &[&std::path::Path],
) -> Option<Repair> {
    let mut found: Vec<Repair> = std::iter::once((dir, true, false))
        .chain(files.iter().map(|path| (*path, false, true)))
        .filter_map(|(path, directory, within)| untrusted_writers(path, directory, within))
        .collect();
    if !found.is_empty() {
        let at = if found.iter().any(|repair| repair.code == "symlink") {
            0
        } else {
            found
                .iter()
                .position(|repair| repair.code == "foreign_owner")
                .unwrap_or(0)
        };
        return Some(found.swap_remove(at));
    }
    if present(dir) {
        match super::launch::verify_state_path(dir) {
            Ok(verified) if verified == dir => {}
            Ok(_) => {
                return Some(repair(
                    "path_unresolved",
                    "AITP 数据目录是本次 aitp ui 启动后才出现的，路径里有符号链接；重新运行 aitp ui",
                    command("ui"),
                ));
            }
            Err(error) => {
                return Some(fix(
                    "path_replaceable",
                    "AITP 数据目录所在路径上有其他用户能改名或替换的目录",
                    None,
                    || {
                        format!(
                            "{}。路径上每一级目录只能由你自己或 root（Windows：SYSTEM、Administrators）修改；其他用户可写的上级目录必须带粘滞位",
                            printable(&format!("{error:#}"))
                        )
                    },
                ));
            }
        }
    }
    None
}

pub(crate) fn baseline_of(store: &Store, digest: &str) -> String {
    let hash =
        store::sha256_hex(format!("{}\n{}\n{digest}", store.store_id, store.revision).as_bytes());
    hash[..32].to_string()
}

/// `aitp[ <selector>] <args>`: the command for this environment.
fn command(args: &str) -> String {
    format!(
        "{}{} {args}",
        bin(),
        crate::environment_scope::selector_suffix()
    )
}

fn init_command() -> String {
    command("init --base-url <地址> --api-key <Key>")
}

fn repair(code: &'static str, message: &'static str, command: String) -> Repair {
    Repair {
        code,
        message: Cow::Borrowed(message),
        command: Some(command),
        manual: None,
    }
}

/// A repair whose command holds a path: the command only when every path
/// in it could be quoted safely, otherwise the manual steps.
fn fix(
    code: &'static str,
    message: &'static str,
    command: Option<String>,
    manual: impl FnOnce() -> String,
) -> Repair {
    match command {
        Some(command) => repair(code, message, command),
        None => Repair {
            code,
            message: Cow::Borrowed(message),
            command: None,
            manual: Some(manual()),
        },
    }
}

/// Data at `shown` owned by another account (`owner` as shown): said so,
/// and never a command or steps that would make it this user's (a
/// `chown`, `takeown` or `icacls` grant to the current user would hand
/// someone else's keys to whoever runs it). Only that account can use it.
fn foreign_owner(shown: &str, owner: &str) -> Repair {
    Repair {
        code: "foreign_owner",
        message: Cow::Owned(format!(
            "AITP 数据 {shown} 属于用户 {owner}，不属于当前用户；请以该用户身份运行 {}",
            command("ui")
        )),
        command: None,
        manual: None,
    }
}

/// A path not owned by `uid` (`None` when it is). Owned by root inside a
/// data directory of this user (`parent_ours`): only root could have put
/// it there, most likely an `aitp` run with sudo, so the hint gives it back
/// to this user (`chown`, `-R` for a directory, then `chmod go-w` when
/// others may write). Anything else (another account's, or the data
/// directory itself owned by root, as with HOME pointing at another
/// account's home): [`foreign_owner`], no command.
#[cfg(unix)]
fn owner_repair(
    shown: &str,
    quoted: Option<&str>,
    directory: bool,
    owner: u32,
    uid: u32,
    parent_ours: bool,
    mode: u32,
) -> Option<Repair> {
    if owner == uid {
        return None;
    }
    if owner != 0 || !parent_ours {
        return Some(foreign_owner(shown, &unix_owner(owner)));
    }
    let recursive = if directory { " -R" } else { "" };
    let narrow = mode & 0o022 != 0;
    Some(fix(
        "root_owned",
        "AITP 的数据目录里有属于 root 的文件或目录（可能是误用 sudo 运行 aitp 造成）",
        quoted.map(|q| {
            let chmod = if narrow {
                format!(" && chmod{recursive} go-w {q}")
            } else {
                String::new()
            };
            format!("sudo chown{recursive} \"$(id -un)\" {q}{chmod}")
        }),
        || {
            format!(
                "用 sudo 把 {shown} 的所有者改回你自己{}",
                if narrow {
                    "，并去掉组和其他用户的写权限"
                } else {
                    ""
                }
            )
        },
    ))
}

/// The uid the page's owner check compares with. Only a debug build (as
/// `cargo test` builds the program) takes `<prefix>TEST_EUID` when set, so
/// the tests can show the page as another user would see it without root;
/// it changes nothing but this classification (every file check keeps the
/// real uid), and a release build never reads it.
#[cfg(unix)]
fn owner_check_uid() -> u32 {
    #[cfg(debug_assertions)]
    if let Some(uid) = std::env::var(format!(
        "{}TEST_EUID",
        crate::brand::BRAND.scripts.env_prefix
    ))
    .ok()
    .and_then(|uid| uid.parse().ok())
    {
        return uid;
    }
    private_file::effective_uid()
}

/// The owner of a Unix file as shown: the account name when there is one
/// (control and bidirectional formatting characters escaped, at most 64
/// characters before escaping), always the uid.
#[cfg(unix)]
fn unix_owner(uid: u32) -> String {
    match account_name(uid) {
        Some(name) => format!("{name}（uid {uid}）"),
        None => format!("uid {uid}"),
    }
}

#[cfg(unix)]
use crate::private_file::account_name;

/// A path as shown in manual steps: never interpreted by a shell; control
/// characters escaped (the text also reaches the terminal).
fn printable(text: &str) -> String {
    text.chars()
        .map(|ch| {
            if ch.is_control() {
                ch.escape_unicode().to_string()
            } else {
                ch.to_string()
            }
        })
        .collect()
}

fn printable_path(path: &std::path::Path) -> String {
    printable(&path.to_string_lossy())
}

/// A path for a POSIX shell: single-quoted, or `None` (no command) when it
/// is not UTF-8 or holds a control character or a `'`.
#[cfg(any(unix, test))]
fn sh_quoted(path: &std::path::Path) -> Option<String> {
    let text = path.to_str()?;
    (!text.chars().any(|ch| ch.is_control() || ch == '\'')).then(|| format!("'{text}'"))
}

/// A path for cmd.exe: double-quoted, or `None` (no command) when it is not
/// Unicode or holds a character cmd may still interpret inside double
/// quotes (`% " ^ ! & | < > ( )`) or a control character.
#[cfg(any(windows, test))]
fn cmd_quoted(path: &std::path::Path) -> Option<String> {
    let text = path.to_str()?;
    (!text
        .chars()
        .any(|ch| ch.is_control() || "%\"^!&|<>()".contains(ch)))
    .then(|| format!("\"{text}\""))
}

/// The platform's quoting for repair commands.
fn quoted(path: &std::path::Path) -> Option<String> {
    #[cfg(windows)]
    {
        cmd_quoted(path)
    }
    #[cfg(not(windows))]
    {
        sh_quoted(path)
    }
}

/// An entry exists (a link is not followed).
fn present(path: &std::path::Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// The Claude settings object (`None` when missing or unreadable).
fn settings_object(store_paths: &StoreCtx) -> Option<serde_json::Map<String, Value>> {
    let paths = store_paths.claude_paths().ok()?;
    let raw = private_file::read_owned(&paths.settings_path).ok()??;
    match serde_json::from_slice::<Value>(&raw).ok()? {
        Value::Object(settings) => Some(settings),
        _ => None,
    }
}

/// The store, config, receipt and their repair state, read once.
pub(crate) fn classify(paths: &StoreCtx) -> Classified {
    let receipt = match store::read_receipt_with(paths, private_file::Repair::Inspect) {
        Ok(None) => ReceiptView::Missing,
        Ok(Some(receipt)) => ReceiptView::Present(Box::new(receipt)),
        Err(_) => ReceiptView::Corrupt,
    };
    let refuse = |config: Option<AppConfig>, receipt: ReceiptView, repair: Repair| Classified {
        config,
        store: None,
        repair: Some(repair),
        notice: None,
        receipt,
        env: Arc::clone(paths.env()),
    };
    // Routing inputs others could change (the state directory,
    // config.json, providers.json), checked before any of them is read:
    // refused, read-only (the page never changes a permission), with the
    // command that fixes it.
    // Another account's data first (no link among them): a wider mode on
    // this user's own directory must not hide that a file in it is someone
    // else's.
    let mut found: Vec<Repair> = [
        (&paths.dir, true, false),
        (&paths.config, false, true),
        (&paths.store, false, true),
    ]
    .into_iter()
    .filter_map(|(path, directory, within)| untrusted_writers(path, directory, within))
    .collect();
    if !found.is_empty() {
        let at = if found.iter().any(|repair| repair.code == "symlink") {
            0
        } else {
            found
                .iter()
                .position(|repair| repair.code == "foreign_owner")
                .unwrap_or(0)
        };
        return refuse(None, receipt, found.swap_remove(at));
    }
    // The checks above and the reads below go by path: they see the same
    // files only when nobody else can rename or replace a directory on the
    // way to them. The same rule as the launch file's walk (S3), on the
    // resolved path, which must be the one this process uses (it resolves
    // the state directory once at start; one that appeared later through a
    // link is refused until `aitp ui` runs again).
    if present(&paths.dir) {
        match super::launch::verify_state_path(&paths.dir) {
            Ok(verified) if verified == paths.dir => {}
            Ok(_) => {
                return refuse(
                    None,
                    receipt,
                    repair(
                        "path_unresolved",
                        "AITP 数据目录是本次 aitp ui 启动后才出现的，路径里有符号链接；重新运行 aitp ui",
                        command("ui"),
                    ),
                );
            }
            Err(error) => {
                return refuse(
                    None,
                    receipt,
                    fix(
                        "path_replaceable",
                        "AITP 数据目录所在路径上有其他用户能改名或替换的目录",
                        None,
                        || {
                            format!(
                                "{}。路径上每一级目录只能由你自己或 root（Windows：SYSTEM、Administrators）修改；其他用户可写的上级目录必须带粘滞位",
                                printable(&format!("{error:#}"))
                            )
                        },
                    ),
                );
            }
        }
    }
    let config = match store::read_config(paths) {
        Ok(Some(config)) => config,
        Ok(None) => {
            return refuse(
                None,
                receipt,
                repair(
                    "not_initialized",
                    "尚未初始化：先运行一键命令或 aitp init",
                    init_command(),
                ),
            );
        }
        Err(_) => {
            return refuse(
                None,
                receipt,
                repair("config_unreadable", "config.json 无法读取", init_command()),
            );
        }
    };
    let listen = match config.listen.parse::<std::net::SocketAddr>() {
        Ok(listen) if listen.ip().is_loopback() => Some(listen),
        _ => {
            return refuse(
                Some(config),
                receipt,
                repair(
                    "listen_invalid",
                    "config.json 里的代理监听地址无效（必须是本机回环地址）",
                    init_command(),
                ),
            );
        }
    };
    let loaded = store::inspect(&paths.store, listen);
    let floor = match &receipt {
        ReceiptView::Present(receipt) => receipt.trusted.clone(),
        _ => None,
    };
    let settings_secret = paths
        .claude_paths()
        .ok()
        .and_then(|claude| store::settings_secret_sha256(&claude.settings_path));
    // A store that looks restored first: its pending journal (if any) is
    // never replayed; only adoption accepts it.
    if let Loaded::Ok(store, digest) = &loaded
        && let FloorCheck::Restored(_) =
            store::check_floor(store, digest, floor.as_ref(), settings_secret.as_deref())
    {
        return refuse(
            Some(config),
            receipt,
            repair(
                "restored",
                "providers.json 看起来是从备份恢复的",
                command("profile use <名称> --adopt-restored"),
            ),
        );
    }
    // A CLI writer on the selected profile runs the recovery; with no
    // selected profile only init does (a writer must not select one).
    let writer = match loaded
        .store()
        .and_then(|(store, _)| store.active.claude.clone())
    {
        Some(profile) => command(&format!("profile use {profile}")),
        None => init_command(),
    };
    if present(&paths.journal) {
        return refuse(
            Some(config),
            receipt,
            repair(
                "journal_pending",
                "上一次修改被中断，尚未完成；网页不会替你恢复",
                writer,
            ),
        );
    }
    if present(&paths.dir.join(store::RECONCILE_FILE)) {
        return refuse(
            Some(config),
            receipt,
            repair(
                "reconcile_needed",
                "服务商存储与 config.json 不一致，需要重新初始化",
                init_command(),
            ),
        );
    }
    let (store_box, digest) = match loaded {
        Loaded::Ok(store, digest) => (store, digest),
        Loaded::Missing if store::never_enabled(paths) => {
            if store::migrated_store(paths, &config).0.is_some() {
                return refuse(
                    Some(config),
                    receipt,
                    repair(
                        "migration_pending",
                        "旧版本的配置还没有迁移到服务商存储",
                        init_command(),
                    ),
                );
            }
            if matches!(receipt, ReceiptView::Corrupt) {
                return refuse(Some(config), receipt, receipt_repair());
            }
            return Classified {
                config: Some(config),
                store: Some(StoreView::Absent),
                repair: None,
                notice: None,
                receipt,
                env: Arc::clone(paths.env()),
            };
        }
        Loaded::Missing => {
            return refuse(
                Some(config),
                receipt,
                repair(
                    "store_missing",
                    "providers.json 缺失，但这里曾经启用过服务商",
                    init_command(),
                ),
            );
        }
        Loaded::Unreadable(_) => {
            return refuse(
                Some(config),
                receipt,
                repair(
                    "store_unreadable",
                    "providers.json 无法读取（所有者或权限不对）；doctor 会指出原因",
                    command("doctor claude"),
                ),
            );
        }
        Loaded::FutureSchema(_) => {
            return refuse(
                Some(config),
                receipt,
                repair(
                    "store_future",
                    "providers.json 由更新版本写入",
                    command("update"),
                ),
            );
        }
        Loaded::Corrupt(_) => {
            return refuse(
                Some(config),
                receipt,
                repair("store_corrupt", "providers.json 已损坏", init_command()),
            );
        }
    };
    if matches!(receipt, ReceiptView::Corrupt) {
        return refuse(Some(config), receipt, receipt_repair());
    }
    // The same secret check an ordinary commit makes: a local secret other
    // than the trusted one, without an adoption from exactly that floor.
    if let Some(floor) = &floor
        && floor.store_id == store_box.store_id
        && let Some(expected) = &floor.secret_sha256
        && store_box
            .local_secret
            .as_ref()
            .map(store::secret_digest)
            .as_ref()
            != Some(expected)
        && store_box.adopted_from.as_ref() != Some(&floor.adopted_from())
    {
        return refuse(
            Some(config),
            receipt,
            repair(
                "secret_untrusted",
                "providers.json 的本机密钥与代理记录的不一致",
                command("profile use <名称> --adopt-restored"),
            ),
        );
    }
    // Claude settings still holding a migrated provider key (one with a
    // legacy grant): editing it would drop the grant. `restart` fixes it
    // only when the proxy's startup migration would take it (the same
    // predicate); otherwise init rewrites the settings.
    let settings = settings_object(paths);
    if let Some(token) = settings
        .as_ref()
        .and_then(|settings| settings.get("env"))
        .and_then(|env| env.get("CLAUDE_CODE_OAUTH_TOKEN"))
        .and_then(Value::as_str)
        && store_box
            .local_secret
            .as_ref()
            .is_none_or(|secret| secret.expose() != token)
        && store_box
            .unambiguous_grants()
            .iter()
            .any(|(granted, _)| *granted == store::sha256_bytes(token.as_bytes()))
    {
        let migrates = settings.as_ref().is_some_and(|settings| {
            matches!(
                store::settings_token_migratable(
                    &store_box,
                    &config,
                    settings,
                    store::TokenRule::GrantOfActive
                ),
                Ok(true)
            )
        });
        return refuse(
            Some(config),
            receipt,
            repair(
                "settings_migration_pending",
                "Claude Code 设置里还是旧版本的 Key，需要换成本机密钥",
                if migrates {
                    command("restart")
                } else {
                    init_command()
                },
            ),
        );
    }
    let mut notice = None;
    match store::projection_check(&store_box, &config) {
        ProjectionCheck::Same => {}
        ProjectionCheck::Importable => {
            return refuse(
                Some(config),
                receipt,
                repair(
                    "import_pending",
                    "config.json 里有本版本之外改过的 Key，尚未导入",
                    writer,
                ),
            );
        }
        ProjectionCheck::Notice(text) => notice = Some(text),
    }
    Classified {
        config: Some(config),
        store: Some(StoreView::Present(store_box, digest)),
        repair: None,
        notice,
        receipt,
        env: Arc::clone(paths.env()),
    }
}

const UNTRUSTED: &str = "AITP 的数据目录或文件可被其他用户修改";

/// A routing input (the state directory, config.json, providers.json)
/// others could change: the repair with the command that fixes it (or the
/// manual steps when the path cannot be quoted safely). Read-only. Only a
/// missing path is fine without a check; any other error is "cannot be
/// checked", never "missing". A link is never followed by the advice (it
/// is to be replaced, not re-permissioned).
fn untrusted_writers(path: &std::path::Path, directory: bool, within: bool) -> Option<Repair> {
    let shown = printable_path(path);
    let quoted = quoted(path);
    let inspect = || {
        quoted.as_ref().map(|q| {
            if cfg!(windows) {
                format!("icacls {q}")
            } else if cfg!(target_os = "macos") {
                format!("ls -led {q}")
            } else {
                format!("ls -ld {q}")
            }
        })
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => {
            return Some(fix(
                "permissions_unknown",
                "无法检查 AITP 的数据目录或文件的权限",
                inspect(),
                || format!("检查 {shown} 的权限"),
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Some(fix(
            "symlink",
            "AITP 的数据目录或文件是符号链接：请删除这个链接，换成从可信副本恢复的普通文件或目录",
            quoted.as_deref().map(|q| link_removal(&meta, q)),
            || format!("删除符号链接 {shown}（只删链接，不删它指向的目标），再从可信副本恢复"),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = owner_check_uid();
        // Inside the data directory, and that directory (not a link) is
        // this user's.
        let parent_ours = within
            && path
                .parent()
                .and_then(|parent| std::fs::symlink_metadata(parent).ok())
                .is_some_and(|parent| parent.is_dir() && parent.uid() == uid);
        if let Some(repair) = owner_repair(
            &shown,
            quoted.as_deref(),
            directory,
            meta.uid(),
            uid,
            parent_ours,
            meta.mode(),
        ) {
            return Some(repair);
        }
        if meta.mode() & 0o022 != 0 {
            return Some(fix(
                "permissions",
                UNTRUSTED,
                quoted.as_ref().map(|q| format!("chmod go-w {q}")),
                || format!("去掉 {shown} 的组和其他用户的写权限"),
            ));
        }
        // macOS: an ALLOW entry granting another principal write, delete or
        // permission/owner changes.
        #[cfg(target_os = "macos")]
        {
            use super::launch::macos_acl::{Rule, Verdict, check};
            match check(path, Rule::Writes) {
                Verdict::Clean => {}
                Verdict::OtherAllow => {
                    return Some(fix(
                        "permissions",
                        UNTRUSTED,
                        quoted.as_ref().map(|q| {
                            format!(
                                "ls -led {q}  # 然后对每个其他用户的 allow 项运行 chmod -a# <序号> {q}"
                            )
                        }),
                        || format!("删除 {shown} 上授予其他用户写入、删除或修改权限的访问控制项"),
                    ));
                }
                Verdict::Unknown => {
                    return Some(fix(
                        "permissions_unknown",
                        "无法检查 AITP 的数据目录或文件的访问控制列表",
                        inspect(),
                        || format!("检查 {shown} 的访问控制列表"),
                    ));
                }
            }
        }
        None
    }
    #[cfg(windows)]
    {
        use crate::private_file::windows::{WriterCheck, writer_check};
        let _ = within;
        match writer_check(path) {
            Ok(WriterCheck::Missing) | Ok(WriterCheck::Fine) => None,
            // Owned by another account (not this user, SYSTEM or
            // Administrators): no takeown or grant to this user.
            Ok(WriterCheck::Untrusted {
                owner: Some(owner), ..
            }) => Some(foreign_owner(&shown, &format!("SID {}", printable(&owner)))),
            Ok(WriterCheck::Untrusted {
                unchecked: true, ..
            }) => Some(fix(
                "permissions_unknown",
                "AITP 的数据目录或文件有无法检查的访问项，需要手动处理",
                inspect(),
                || format!("检查 {shown} 的访问项（属性 > 安全）"),
            )),
            Ok(WriterCheck::Untrusted { writers, .. }) => Some(fix(
                "permissions",
                UNTRUSTED,
                quoted
                    .as_deref()
                    .map(|q| icacls_hint(q, directory, &writers)),
                || {
                    format!(
                        "在 {shown} 的属性 > 安全里，只保留你、SYSTEM 和 Administrators 的写入权限"
                    )
                },
            )),
            Err(_) => Some(fix(
                "permissions_unknown",
                "无法检查 AITP 的数据目录或文件的权限",
                inspect(),
                || format!("检查 {shown} 的访问项（属性 > 安全）"),
            )),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (directory, within, meta);
        None
    }
}

/// The command that removes a link (never its target) at the quoted path:
/// `rmdir` for a Windows directory link, `del` for a file link, `rm`
/// elsewhere.
fn link_removal(meta: &std::fs::Metadata, quoted: &str) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if meta.file_type().is_symlink_dir() {
            format!("rmdir {quoted}")
        } else {
            format!("del {quoted}")
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        format!("rm {quoted}")
    }
}

/// Windows, at the quoted path this user (or SYSTEM, Administrators) owns:
/// drop inherited entries, grant only this user, SYSTEM and
/// Administrators, and remove every other account that may write (explicit
/// entries survive `/inheritance:r`). Never for another account's data
/// (no `takeown`: see [`foreign_owner`]).
#[cfg(any(windows, test))]
fn icacls_hint(quoted: &str, directory: bool, writers: &[String]) -> String {
    let rights = if directory { "(OI)(CI)F" } else { "F" };
    let grant = format!(
        "icacls {quoted} /inheritance:r /grant:r \"%USERNAME%:{rights}\" \"*S-1-5-18:{rights}\" \"*S-1-5-32-544:{rights}\""
    );
    if writers.is_empty() {
        return grant;
    }
    let sids: Vec<String> = writers.iter().map(|sid| format!("*{sid}")).collect();
    format!("{grant} && icacls {quoted} /remove {}", sids.join(" "))
}

pub(crate) fn receipt_repair() -> Repair {
    repair(
        "receipt_corrupt",
        "代理的生效记录（providers.applied.json）已损坏",
        command("restart"),
    )
}

/// Settings keys (from the routing keys `init` manages) that send Claude
/// Code to another backend or credential than this proxy and its local
/// secret.
const ROUTING_DIVERTERS: &[&str] = &[
    "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_API_KEY",
    "CLAUDE_CODE_API_KEY_FILE_DESCRIPTOR",
    "CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR",
    "CLAUDE_CODE_USE_BEDROCK",
    "ANTHROPIC_BEDROCK_BASE_URL",
    "CLAUDE_CODE_USE_VERTEX",
    "ANTHROPIC_VERTEX_BASE_URL",
    "CLAUDE_CODE_USE_FOUNDRY",
    "ANTHROPIC_FOUNDRY_BASE_URL",
];

/// Whether the Claude Code settings point at this instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settings {
    /// The proxy address of this environment and its local secret.
    ThisInstance,
    /// This proxy address, but not the local secret.
    MissingToken,
    /// Managed by another program built on this kernel.
    TakenOver,
    /// Another proxy address.
    Foreign,
    /// No proxy configured (no settings, or no proxy entry).
    NotConnected,
    Unknown,
}

impl Settings {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::ThisInstance => "this_instance",
            Self::MissingToken => "missing_token",
            Self::TakenOver => "taken_over",
            Self::Foreign => "foreign",
            Self::NotConnected => "not_connected",
            Self::Unknown => "unknown",
        }
    }
}

pub(crate) fn settings_status(classified: &Classified) -> Settings {
    settings_read(classified).0
}

/// The settings status and the settings `env` object (for the model
/// hints), from one read of the settings file (nothing repaired).
pub(crate) fn settings_read(
    classified: &Classified,
) -> (Settings, Option<serde_json::Map<String, Value>>) {
    let Some(config) = &classified.config else {
        return (Settings::Unknown, None);
    };
    let Ok(paths) = classified.env.claude_paths() else {
        return (Settings::Unknown, None);
    };
    let settings = match private_file::read_owned(&paths.settings_path) {
        Ok(Some(raw)) => match serde_json::from_slice::<Value>(&raw) {
            Ok(Value::Object(settings)) => settings,
            _ => return (Settings::Unknown, None),
        },
        Ok(None) => return (Settings::NotConnected, None),
        Err(_) => return (Settings::Unknown, None),
    };
    let env = match settings.get("env") {
        Some(Value::Object(env)) => Some(env.clone()),
        _ => None,
    };
    (settings_status_of(classified, config, &settings), env)
}

/// The status of settings already read.
fn settings_status_of(
    classified: &Classified,
    config: &AppConfig,
    settings: &serde_json::Map<String, Value>,
) -> Settings {
    if crate::coexistence::claude_settings_evidence(settings).is_some() {
        return Settings::TakenOver;
    }
    let empty = serde_json::Map::new();
    let env = match settings.get("env") {
        None => &empty,
        Some(Value::Object(env)) => env,
        // Not an object: Claude Code's reading of it is unknown.
        Some(_) => return Settings::Unknown,
    };
    // A routing-relevant key with a value that is not a string: how Claude
    // Code reads it is unknown.
    let relevant = |name: &str| {
        ROUTING_DIVERTERS
            .iter()
            .chain(&[
                "https_proxy",
                "all_proxy",
                "no_proxy",
                "ANTHROPIC_BASE_URL",
                "NODE_EXTRA_CA_CERTS",
                "CLAUDE_CODE_OAUTH_TOKEN",
            ])
            .any(|key| key.eq_ignore_ascii_case(name))
    };
    if env
        .iter()
        .any(|(name, value)| relevant(name) && !value.is_string())
    {
        return Settings::Unknown;
    }
    // Every value of a key, any case (as the startup migration reads them).
    let values = |key: &str| -> Vec<&str> {
        env.iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .filter_map(|(_, value)| value.as_str())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .collect()
    };
    let ours = format!("http://{}", config.listen);
    let proxies = values("https_proxy");
    if proxies.is_empty() {
        return Settings::NotConnected;
    }
    // Requests must reach this proxy as api.anthropic.com: no other API
    // origin, no bypass, no second proxy, this environment's CA.
    // Another backend or credential source would take the request
    // elsewhere (or not carry the local secret).
    let diverted = ROUTING_DIVERTERS.iter().any(|key| {
        values(key)
            .iter()
            .any(|value| !(key.starts_with("CLAUDE_CODE_USE_") && matches!(*value, "0" | "false")))
    });
    let routed = !diverted
        && proxies.iter().all(|proxy| *proxy == ours)
        && values("all_proxy").iter().all(|proxy| *proxy == ours)
        && env.get("https_proxy").and_then(Value::as_str) == Some(ours.as_str())
        && values("ANTHROPIC_BASE_URL").is_empty()
        && !values("no_proxy").iter().any(|list| {
            list.split(',').any(store::bypasses_anthropic)
                || crate::upstream_proxy::no_proxy_matches(list, "api.anthropic.com", 443)
        })
        && env.get("NODE_EXTRA_CA_CERTS").and_then(Value::as_str)
            == Some(config.ca_cert_path.as_str());
    if !routed {
        return Settings::Foreign;
    }
    let token = env.get("CLAUDE_CODE_OAUTH_TOKEN").and_then(Value::as_str);
    let secret = classified
        .current()
        .and_then(|(store, _)| store.local_secret.as_ref())
        .map(|secret| secret.expose());
    match (token, secret) {
        (Some(token), Some(secret))
            if subtle::ConstantTimeEq::ct_eq(token.as_bytes(), secret.as_bytes()).into() =>
        {
            Settings::ThisInstance
        }
        _ => Settings::MissingToken,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_icacls_hint_removes_other_writers_and_never_takes_ownership() {
        let hint = super::icacls_hint(
            r#""C:\Users\u\.aitp\config.json""#,
            false,
            &["S-1-1-0".to_string(), "S-1-5-32-545".to_string()],
        );
        assert!(hint.starts_with("icacls "), "{hint}");
        assert!(!hint.contains("takeown"), "{hint}");
        assert!(hint.contains("&& icacls"), "{hint}");
        assert!(hint.contains("/inheritance:r"), "{hint}");
        assert!(hint.contains("/remove *S-1-1-0 *S-1-5-32-545"), "{hint}");
        assert!(!hint.contains("(OI)(CI)"), "{hint}");
        let directory = super::icacls_hint(r#""C:\Users\u\.aitp""#, true, &[]);
        assert!(directory.starts_with("icacls "), "{directory}");
        assert!(directory.contains("(OI)(CI)F"), "{directory}");
        assert!(!directory.contains("/remove"), "{directory}");
    }

    /// Another user's data directory or file: the hint names the owner and
    /// has no command or steps (no chown to this user); data this user owns
    /// with permissions too wide keeps its chmod hint.
    #[cfg(unix)]
    #[test]
    fn another_users_data_names_the_owner_and_gives_no_command() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".aitp");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let file = dir.join("config.json");
        std::fs::write(&file, b"{}").unwrap();
        let owner = std::fs::metadata(&dir).unwrap().uid();
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(Some(owner + 4242)));
        let refused = [
            super::untrusted_writers(&dir, true, false),
            super::untrusted_writers(&file, false, true),
        ];
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(None));
        for repair in refused {
            let repair = repair.expect("refused");
            assert_eq!(repair.code, "foreign_owner");
            assert_eq!(repair.command, None);
            assert_eq!(repair.manual, None);
            assert_eq!(repair.how(), "");
            let message = repair.message.to_string();
            assert!(message.contains(&format!("uid {owner}")), "{message}");
            assert!(message.contains("请以该用户身份运行"), "{message}");
            assert!(!message.contains("chown"), "{message}");
            if let Some(name) = super::account_name(owner) {
                assert!(message.contains(&name), "{message}");
            }
        }
        // The current user's own directory, writable by others: chmod only.
        let own = super::untrusted_writers(&dir, true, false).expect("refused");
        assert_eq!(own.code, "permissions");
        let command = own.command.unwrap();
        assert!(command.starts_with("chmod go-w '"), "{command}");
        assert!(!command.contains("chown"), "{command}");
    }

    /// Unix owners: a root-owned file or directory inside this user's own
    /// data directory gets a chown back to this user (likely sudo); the data
    /// directory itself owned by root, or anything owned by another
    /// account, gets no command.
    #[cfg(unix)]
    #[test]
    fn root_inside_own_data_is_given_back_and_nothing_else_is() {
        let file = super::owner_repair(
            "/h/.aitp/config.json",
            Some("'/h/.aitp/config.json'"),
            false,
            0,
            1000,
            true,
            0o600,
        )
        .expect("refused");
        assert_eq!(file.code, "root_owned");
        assert!(
            file.message.contains("root") && file.message.contains("sudo"),
            "{}",
            file.message
        );
        assert_eq!(
            file.command.as_deref(),
            Some(r#"sudo chown "$(id -un)" '/h/.aitp/config.json'"#)
        );
        let dir = super::owner_repair(
            "/h/.aitp/x",
            Some("'/h/.aitp/x'"),
            true,
            0,
            1000,
            true,
            0o777,
        )
        .expect("refused");
        assert_eq!(
            dir.command.as_deref(),
            Some(r#"sudo chown -R "$(id -un)" '/h/.aitp/x' && chmod -R go-w '/h/.aitp/x'"#)
        );
        let unquotable = super::owner_repair("/h/it's", None, false, 0, 1000, true, 0o600).unwrap();
        assert_eq!(unquotable.command, None);
        assert!(unquotable.manual.unwrap().contains("所有者改回你自己"));
        // The data directory itself owned by root (HOME pointing at another
        // account's home), or a root file whose directory is not this
        // user's: no command.
        for (directory, parent_ours) in [(true, false), (false, false)] {
            let repair = super::owner_repair(
                "/root/.aitp",
                Some("'/root/.aitp'"),
                directory,
                0,
                1000,
                parent_ours,
                0o700,
            )
            .expect("refused");
            assert_eq!(repair.code, "foreign_owner");
            assert!(repair.command.is_none() && repair.manual.is_none());
            assert!(repair.message.contains("uid 0"), "{}", repair.message);
        }
        // Another ordinary account, even inside this user's directory.
        let other = super::owner_repair(
            "/h/.aitp/config.json",
            Some("'/h/.aitp/config.json'"),
            false,
            1001,
            1000,
            true,
            0o600,
        )
        .expect("refused");
        assert_eq!(other.code, "foreign_owner");
        assert!(other.command.is_none() && other.manual.is_none());
        assert!(!other.message.contains("chown"));
        assert!(super::owner_repair("/h/.aitp", None, true, 1000, 1000, false, 0o700).is_none());
    }

    /// As root: a file really owned by root inside a directory of another
    /// (pretended current) user gets the chown back; the directory itself
    /// owned by root does not.
    #[cfg(unix)]
    #[test]
    fn a_real_root_file_inside_own_data_gets_a_chown() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".aitp");
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.join("config.json");
        std::fs::write(&file, b"{}").unwrap();
        std::os::unix::fs::chown(&dir, Some(4242), None).unwrap();
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(Some(4242)));
        let refused = super::untrusted_writers(&file, false, true);
        let fine = super::untrusted_writers(&dir, true, false);
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(None));
        let refused = refused.expect("refused");
        assert_eq!(refused.code, "root_owned");
        assert!(
            refused
                .command
                .unwrap()
                .starts_with("sudo chown \"$(id -un)\" '")
        );
        assert!(fine.is_none());
        std::os::unix::fs::chown(&dir, Some(0), None).unwrap();
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(Some(4242)));
        let foreign = super::untrusted_writers(&dir, true, false);
        crate::private_file::TEST_OWNER.with(|pretend| pretend.set(None));
        assert_eq!(foreign.expect("refused").code, "foreign_owner");
    }

    /// Windows shows the owner's SID (looking a SID up may wait on a
    /// domain controller); never a takeown or grant.
    #[test]
    fn a_foreign_owner_hint_has_no_command() {
        let repair = super::foreign_owner(r"C:\Users\a\.aitp", "SID S-1-5-21-1-2-3-1001");
        assert_eq!(repair.code, "foreign_owner");
        assert!(repair.message.contains("S-1-5-21-1-2-3-1001"));
        assert!(repair.command.is_none() && repair.manual.is_none());
        for word in ["chown", "takeown", "icacls"] {
            assert!(!repair.message.contains(word), "{}", repair.message);
        }
    }

    /// The suggested link removal never follows the link.
    #[cfg(unix)]
    #[test]
    fn a_link_is_removed_not_followed() {
        let root = tempfile::tempdir().unwrap();
        let link = root.path().join("config.json");
        std::os::unix::fs::symlink(root.path().join("elsewhere"), &link).unwrap();
        let meta = std::fs::symlink_metadata(&link).unwrap();
        let quoted = super::sh_quoted(&link).unwrap();
        assert_eq!(
            super::link_removal(&meta, &quoted),
            format!("rm '{}'", link.display())
        );
    }

    /// S5: a path goes into a command only when it can be quoted safely.
    #[test]
    fn unsafe_paths_get_no_command() {
        use std::path::Path;
        assert_eq!(
            super::cmd_quoted(Path::new(r"C:\Users\u\.aitp")).as_deref(),
            Some(r#""C:\Users\u\.aitp""#)
        );
        for bad in [
            r"C:\Users\%USERNAME%\.aitp",
            r#"C:\a"b"#,
            r"C:\a^b",
            r"C:\a!b",
            r"C:\a&b",
            r"C:\a|b",
            r"C:\a<b",
            r"C:\a>b",
            r"C:\a(b)",
            "C:\\a\nb",
        ] {
            assert_eq!(super::cmd_quoted(Path::new(bad)), None, "{bad:?}");
        }
        assert_eq!(
            super::sh_quoted(Path::new("/home/u/%USERNAME% $x")).as_deref(),
            Some("'/home/u/%USERNAME% $x'")
        );
        for bad in ["/home/it's", "/home/a\nb", "/home/a\u{1b}[2J"] {
            assert_eq!(super::sh_quoted(Path::new(bad)), None, "{bad:?}");
        }
        assert_eq!(super::printable("a\u{1b}[2Jb\n"), "a\\u{1b}[2Jb\\u{a}");
    }

    /// S5: a directory others may write whose name cannot be quoted safely
    /// (not UTF-8; a quote): manual steps, no command.
    #[cfg(unix)]
    #[test]
    fn an_unquotable_directory_gets_manual_steps_only() {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let mut names = vec![std::ffi::OsStr::new("it's").to_os_string()];
        names.push(std::ffi::OsStr::from_bytes(b"bad-\xff-name").to_os_string());
        let mut checked = 0;
        for name in names {
            let dir = root.path().join(&name);
            // APFS refuses names that are not UTF-8.
            if std::fs::create_dir(&dir).is_err() {
                continue;
            }
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            let repair = super::untrusted_writers(&dir, true, false).expect("refused");
            assert_eq!(repair.code, "permissions");
            assert_eq!(repair.command, None, "{name:?}");
            assert!(repair.how().starts_with("手动处理："));
            let manual = repair.manual.unwrap();
            assert!(manual.contains("写权限"), "{manual}");
            checked += 1;
        }
        assert!(checked >= 1);
    }

    /// S5 on Windows: a `%USERNAME%` directory others may write: manual
    /// steps, no command (cmd would expand it inside double quotes).
    #[cfg(windows)]
    #[test]
    fn a_percent_directory_gets_manual_steps_only() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("%USERNAME%");
        std::fs::create_dir(&dir).unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&dir)
            .args(["/grant", "*S-1-1-0:(OI)(CI)M"])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let repair = super::untrusted_writers(&dir, true, false).expect("refused");
        assert_eq!(repair.command, None);
        assert!(repair.manual.unwrap().contains("%USERNAME%"));
    }

    /// Windows: the hint, run, makes the check pass (two explicit writers,
    /// both removed).
    #[cfg(windows)]
    #[test]
    fn the_icacls_hint_fixes_what_it_reports() {
        use crate::private_file::windows::{WriterCheck, writer_check};
        use std::os::windows::process::CommandExt;
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("config.json");
        std::fs::write(&file, b"{}").unwrap();
        for grant in ["*S-1-1-0:M", "*S-1-5-32-545:W"] {
            let status = std::process::Command::new("icacls")
                .arg(&file)
                .args(["/grant", grant])
                .stdout(std::process::Stdio::null())
                .status()
                .unwrap();
            assert!(status.success(), "{grant}");
        }
        let WriterCheck::Untrusted {
            owner,
            writers,
            unchecked,
        } = writer_check(&file).unwrap()
        else {
            panic!("Everyone and Users may write");
        };
        assert!(writers.iter().any(|sid| sid == "S-1-1-0"), "{writers:?}");
        assert!(
            writers.iter().any(|sid| sid == "S-1-5-32-545"),
            "{writers:?}"
        );
        assert!(!unchecked);
        assert_eq!(owner, None, "the user's own file");
        let hint = super::icacls_hint(&super::cmd_quoted(&file).unwrap(), false, &writers);
        let status = std::process::Command::new("cmd")
            .arg("/C")
            .raw_arg(&hint)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "{hint}");
        assert_eq!(writer_check(&file).unwrap(), WriterCheck::Fine, "{hint}");
        assert_eq!(
            writer_check(&root.path().join("missing")).unwrap(),
            WriterCheck::Missing
        );
    }

    /// Windows: a data directory made by Python 3.12.4+ `os.mkdir(path,
    /// 0o700)` (an OWNER RIGHTS entry; owner = this process's default
    /// owner) is not refused for its permissions: the page goes on to the
    /// next check.
    #[cfg(windows)]
    #[test]
    fn a_python_made_data_directory_is_not_a_permission_repair() {
        use crate::private_file::{windows, windows_tests::PYTHON_MKDIR_0700};
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join(".aitp");
        windows::create_directory_with_sddl(&dir, PYTHON_MKDIR_0700);
        assert!(super::untrusted_writers(&dir, true, false).is_none());
        let paths = crate::provider_store::StoreCtx::at(
            crate::env_context::EnvContext::process(),
            super::super::launch::resolved_paths(crate::provider_store::StorePaths::for_dir(&dir)),
        );
        let repair = super::classify(&paths).repair.expect("nothing initialized");
        assert_eq!(repair.code, "not_initialized", "{}", repair.message);
    }

    /// Windows: a directory link is removed with rmdir, a file link with del.
    #[cfg(windows)]
    #[test]
    fn a_windows_link_is_removed_with_the_matching_command() {
        let root = tempfile::tempdir().unwrap();
        let target = root.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = root.path().join(".aitp");
        if std::os::windows::fs::symlink_dir(&target, &link).is_err() {
            // Creating links needs developer mode or the privilege.
            return;
        }
        let meta = std::fs::symlink_metadata(&link).unwrap();
        let quoted = super::cmd_quoted(&link).unwrap();
        assert_eq!(
            super::link_removal(&meta, &quoted),
            format!("rmdir {quoted}")
        );
    }

    /// The diverting keys are among the routing keys `init` manages.
    #[test]
    fn diverters_come_from_the_managed_routing_keys() {
        for key in super::ROUTING_DIVERTERS {
            assert!(crate::CLAUDE_MANAGED_ROUTING_ENV.contains(key), "{key}");
        }
    }
}
