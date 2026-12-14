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
    pub(crate) command: String,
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

    pub(crate) fn listen(&self) -> Option<std::net::SocketAddr> {
        self.config
            .as_ref()
            .and_then(|config| config.listen.parse().ok())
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
        command,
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

fn untrusted(command: String) -> Option<Repair> {
    Some(repair(
        "permissions",
        "AITP 的数据目录或文件可被其他用户修改（或不属于你）",
        command,
    ))
}

/// A routing input (the state directory, config.json, providers.json)
/// others could change: the repair with the command that fixes it.
/// Read-only. Only a missing path is fine without a check; any other error
/// is "cannot be checked", never "missing". A link is never followed by
/// the advice (it is to be replaced, not re-permissioned).
fn untrusted_writers(path: &std::path::Path, directory: bool) -> Option<Repair> {
    let shown = path.display().to_string();
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => {
            return Some(repair(
                "permissions_unknown",
                "无法检查 AITP 的数据目录或文件的权限",
                if cfg!(windows) {
                    format!("icacls \"{shown}\"")
                } else {
                    format!("ls -ld '{}'", shown.replace('\'', "'\\''"))
                },
            ));
        }
    };
    if meta.file_type().is_symlink() {
        return Some(repair(
            "symlink",
            "AITP 的数据目录或文件是符号链接：请删除这个链接，换成从可信副本恢复的普通文件或目录",
            link_removal(&meta, &shown),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let _ = directory;
        // SAFETY: geteuid has no preconditions.
        let uid = unsafe { libc::geteuid() };
        let quoted = format!("'{}'", shown.replace('\'', "'\\''"));
        if meta.uid() != uid {
            return untrusted(format!(
                "sudo chown \"$(id -un)\" {quoted} && chmod go-w {quoted}"
            ));
        }
        if meta.mode() & 0o022 != 0 {
            return untrusted(format!("chmod go-w {quoted}"));
        }
        // macOS: an ALLOW entry granting another principal write rights.
        #[cfg(target_os = "macos")]
        {
            use super::launch::macos_acl::{Rule, Verdict, check};
            match check(path, Rule::Writes) {
                Verdict::Clean => {}
                Verdict::OtherAllow => {
                    return untrusted(format!(
                        "ls -led {quoted}  # 然后对每个其他用户的 allow 项运行 chmod -a# <序号> {quoted}"
                    ));
                }
                Verdict::Unknown => {
                    return Some(repair(
                        "permissions_unknown",
                        "无法检查 AITP 的数据目录或文件的访问控制列表",
                        format!("ls -led {quoted}"),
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
            }) => Some(repair(
                "permissions_unknown",
                "AITP 的数据目录或文件有无法检查的访问项，需要手动处理",
                format!("icacls \"{shown}\""),
            )),
            Ok(WriterCheck::Untrusted { owner, writers, .. }) => {
                untrusted(icacls_hint(&shown, directory, owner.is_some(), &writers))
            }
            Err(_) => Some(repair(
                "permissions_unknown",
                "无法检查 AITP 的数据目录或文件的权限",
                format!("icacls \"{shown}\""),
            )),
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (directory, meta);
        None
    }
}

/// The command that removes a link (never its target): `rmdir` for a
/// Windows directory link, `del` for a file link, `rm` elsewhere.
fn link_removal(meta: &std::fs::Metadata, shown: &str) -> String {
    #[cfg(windows)]
    {
        use std::os::windows::fs::FileTypeExt;
        if meta.file_type().is_symlink_dir() {
            format!("rmdir \"{shown}\"")
        } else {
            format!("del \"{shown}\"")
        }
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        format!("rm '{}'", shown.replace('\'', "'\\''"))
    }
}

/// Windows: take the ownership back first (granting needs it), then drop
/// inherited entries, grant only this user, SYSTEM and Administrators, and
/// remove every other account that may write (explicit entries survive
/// `/inheritance:r`).
#[cfg(any(windows, test))]
fn icacls_hint(path: &str, directory: bool, owner: bool, writers: &[String]) -> String {
    let grant = if directory { "(OI)(CI)F" } else { "F" };
    let mut steps = Vec::new();
    if owner {
        steps.push(format!("takeown /f \"{path}\""));
    }
    steps.push(format!(
        "icacls \"{path}\" /inheritance:r /grant:r \"%USERNAME%:{grant}\" \"*S-1-5-18:{grant}\" \"*S-1-5-32-544:{grant}\""
    ));
    if !writers.is_empty() {
        let sids: Vec<String> = writers.iter().map(|sid| format!("*{sid}")).collect();
        steps.push(format!("icacls \"{path}\" /remove {}", sids.join(" ")));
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
    let Some(config) = &classified.config else {
        return Settings::Unknown;
    };
    let Ok(paths) = store::claude_paths() else {
        return Settings::Unknown;
    };
    let settings = match private_file::read_owned(&paths.settings_path) {
        Ok(Some(raw)) => match serde_json::from_slice::<Value>(&raw) {
            Ok(Value::Object(settings)) => settings,
            _ => return Settings::Unknown,
        },
        Ok(None) => return Settings::NotConnected,
        Err(_) => return Settings::Unknown,
    };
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
            r"C:\Users\u\.aitp\config.json",
            false,
            true,
            &["S-1-1-0".to_string(), "S-1-5-32-545".to_string()],
        );
        assert!(hint.starts_with("takeown /f "), "{hint}");
        assert!(hint.contains("&& icacls"), "{hint}");
        assert!(hint.contains("/inheritance:r"), "{hint}");
        assert!(hint.contains("/remove *S-1-1-0 *S-1-5-32-545"), "{hint}");
        assert!(!hint.contains("(OI)(CI)"), "{hint}");
        let directory = super::icacls_hint(r"C:\Users\u\.aitp", true, false, &[]);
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
        let shown = link.display().to_string();
        assert_eq!(super::link_removal(&meta, &shown), format!("rm '{shown}'"));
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
            &file.display().to_string(),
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
        let shown = link.display().to_string();
        assert_eq!(
            super::link_removal(&meta, &shown),
            format!("rmdir \"{shown}\"")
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
