//! What the page may show and do, read with inspect semantics only: no
//! permission repair, no journal replay, no receipt repair, no import or
//! migration. A state a CLI writer would first have to recover (a pending
//! journal, a reconcile, a store that looks restored, a migration or an
//! import that would run, a corrupt receipt) puts the page in repair mode:
//! the safe reason and the exact command, nothing else.

use crate::provider_profiles::bin;
use crate::provider_store::{
    self as store, FloorCheck, Loaded, ProjectionCheck, Receipt, Store, StorePaths,
};
use crate::{AppConfig, private_file};
use serde_json::Value;

/// Why the page refuses writes and network actions.
#[derive(Clone, Debug)]
pub(crate) struct Repair {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    /// The command that fixes it; `None` when a path in it could not be
    /// passed safely (then `manual` says what to do by hand).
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
        message,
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
            message,
            command: None,
            manual: Some(manual()),
        },
    }
}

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
fn settings_object() -> Option<serde_json::Map<String, Value>> {
    let paths = store::claude_paths().ok()?;
    let raw = private_file::read_owned(&paths.settings_path).ok()??;
    match serde_json::from_slice::<Value>(&raw).ok()? {
        Value::Object(settings) => Some(settings),
        _ => None,
    }
}

/// The store, config, receipt and their repair state, read once.
pub(crate) fn classify(paths: &StorePaths) -> Classified {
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
    };
    // Routing inputs others could change (the state directory,
    // config.json, providers.json), checked before any of them is read:
    // refused, read-only (the page never changes a permission), with the
    // command that fixes it.
    for (path, directory) in [
        (&paths.dir, true),
        (&paths.config, false),
        (&paths.store, false),
    ] {
        if let Some(repair) = untrusted_writers(path, directory) {
            return refuse(None, receipt, repair);
        }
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
    let settings_secret = store::claude_paths()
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
            if store::migrated_store(&config).0.is_some() {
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
    let settings = settings_object();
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
    }
}

const UNTRUSTED: &str = "AITP 的数据目录或文件可被其他用户修改（或不属于你）";

/// A routing input (the state directory, config.json, providers.json)
/// others could change: the repair with the command that fixes it (or the
/// manual steps when the path cannot be quoted safely). Read-only. Only a
/// missing path is fine without a check; any other error is "cannot be
/// checked", never "missing". A link is never followed by the advice (it
/// is to be replaced, not re-permissioned).
fn untrusted_writers(path: &std::path::Path, directory: bool) -> Option<Repair> {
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
        let _ = directory;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        if meta.uid() != uid {
            return Some(fix(
                "permissions",
                UNTRUSTED,
                quoted
                    .as_ref()
                    .map(|q| format!("sudo chown \"$(id -un)\" {q} && chmod go-w {q}")),
                || format!("把 {shown} 的所有者改为你自己，并去掉组和其他用户的写权限"),
            ));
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
        match writer_check(path) {
            Ok(WriterCheck::Missing) | Ok(WriterCheck::Fine) => None,
            Ok(WriterCheck::Untrusted {
                unchecked: true, ..
            }) => Some(fix(
                "permissions_unknown",
                "AITP 的数据目录或文件有无法检查的访问项，需要手动处理",
                inspect(),
                || format!("检查 {shown} 的访问项（属性 > 安全）"),
            )),
            Ok(WriterCheck::Untrusted { owner, writers, .. }) => Some(fix(
                "permissions",
                UNTRUSTED,
                quoted
                    .as_deref()
                    .map(|q| icacls_hint(q, directory, owner.is_some(), &writers)),
                || {
                    format!(
                        "在 {shown} 的属性 > 安全里，把所有者改为你自己，只保留你、SYSTEM 和 Administrators 的写入权限"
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
        let _ = (directory, meta);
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

/// Windows, at the quoted path: take the ownership back first (granting
/// needs it), then drop inherited entries, grant only this user, SYSTEM and
/// Administrators, and remove every other account that may write (explicit
/// entries survive `/inheritance:r`).
#[cfg(any(windows, test))]
fn icacls_hint(quoted: &str, directory: bool, owner: bool, writers: &[String]) -> String {
    let grant = if directory { "(OI)(CI)F" } else { "F" };
    let mut steps = Vec::new();
    if owner {
        steps.push(format!("takeown /f {quoted}"));
    }
    steps.push(format!(
        "icacls {quoted} /inheritance:r /grant:r \"%USERNAME%:{grant}\" \"*S-1-5-18:{grant}\" \"*S-1-5-32-544:{grant}\""
    ));
    if !writers.is_empty() {
        let sids: Vec<String> = writers.iter().map(|sid| format!("*{sid}")).collect();
        steps.push(format!("icacls {quoted} /remove {}", sids.join(" ")));
    }
    steps.join(" && ")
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
    let Ok(paths) = store::claude_paths() else {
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
    if crate::coexistence::claude_settings_evidence(&settings).is_some() {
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
    fn the_icacls_hint_takes_ownership_first_and_removes_other_writers() {
        let hint = super::icacls_hint(
            r#""C:\Users\u\.aitp\config.json""#,
            false,
            true,
            &["S-1-1-0".to_string(), "S-1-5-32-545".to_string()],
        );
        assert!(hint.starts_with("takeown /f "), "{hint}");
        assert!(hint.contains("&& icacls"), "{hint}");
        assert!(hint.contains("/inheritance:r"), "{hint}");
        assert!(hint.contains("/remove *S-1-1-0 *S-1-5-32-545"), "{hint}");
        assert!(!hint.contains("(OI)(CI)"), "{hint}");
        let directory = super::icacls_hint(r#""C:\Users\u\.aitp""#, true, false, &[]);
        assert!(directory.starts_with("icacls "), "{directory}");
        assert!(directory.contains("(OI)(CI)F"), "{directory}");
        assert!(!directory.contains("/remove"), "{directory}");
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
            let repair = super::untrusted_writers(&dir, true).expect("refused");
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
        let repair = super::untrusted_writers(&dir, true).expect("refused");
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
        let hint = super::icacls_hint(
            &super::cmd_quoted(&file).unwrap(),
            false,
            owner.is_some(),
            &writers,
        );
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
