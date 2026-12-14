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

pub(crate) fn baseline_of(store: &Store, digest: &str) -> String {
    let hash =
        store::sha256_hex(format!("{}\n{}\n{digest}", store.store_id, store.revision).as_bytes());
    hash[..32].to_string()
}

fn init_command() -> String {
    format!("{} init --base-url <地址> --api-key <Key>", bin())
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
    let listen = config.listen.parse().ok();
    let loaded = store::inspect(&paths.store, listen);
    // The command that runs a CLI writer (its recovery) on this store.
    let writer = match loaded.store() {
        Some((store, _)) => match store
            .active
            .claude
            .as_deref()
            .or_else(|| store.profiles.first().map(|profile| profile.id.as_str()))
        {
            Some(profile) => format!("{} profile use {profile}", bin()),
            None => init_command(),
        },
        None => init_command(),
    };
    if present(&paths.journal) {
        let command = writer.clone();
        return refuse(
            Some(config),
            receipt,
            repair(
                "journal_pending",
                "上一次修改被中断，尚未完成；网页不会替你恢复",
                command,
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
                    "providers.json 无法读取（所有者或权限不对）",
                    format!("{} doctor", bin()),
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
                    format!("{} update", bin()),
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
    let floor = match &receipt {
        ReceiptView::Present(receipt) => receipt.trusted.clone(),
        _ => None,
    };
    let settings = store::claude_paths()
        .ok()
        .and_then(|claude| store::settings_secret_sha256(&claude.settings_path));
    if let FloorCheck::Restored(_) =
        store::check_floor(&store_box, &digest, floor.as_ref(), settings.as_deref())
    {
        return refuse(
            Some(config),
            receipt,
            repair(
                "restored",
                "providers.json 看起来是从备份恢复的",
                format!("{} profile use <名称> --adopt-restored", bin()),
            ),
        );
    }
    let mut notice = None;
    match store::projection_check(&store_box, &config) {
        ProjectionCheck::Same => {}
        ProjectionCheck::Importable => {
            let command = writer;
            return refuse(
                Some(config),
                receipt,
                repair(
                    "import_pending",
                    "config.json 里有本版本之外改过的 Key，尚未导入",
                    command,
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

fn receipt_repair() -> Repair {
    repair(
        "receipt_corrupt",
        "代理的生效记录（providers.applied.json）已损坏",
        format!("{} restart", bin()),
    )
}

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
    let env = settings.get("env").and_then(Value::as_object);
    let proxy = env
        .and_then(|env| env.get("https_proxy"))
        .and_then(Value::as_str);
    match proxy {
        None | Some("") => Settings::NotConnected,
        Some(proxy) if proxy == format!("http://{}", config.listen) => {
            let token = env
                .and_then(|env| env.get("CLAUDE_CODE_OAUTH_TOKEN"))
                .and_then(Value::as_str);
            let secret = classified
                .current()
                .and_then(|(store, _)| store.local_secret.as_ref())
                .map(|secret| secret.expose());
            match (token, secret) {
                (Some(token), Some(secret))
                    if subtle::ConstantTimeEq::ct_eq(token.as_bytes(), secret.as_bytes())
                        .into() =>
                {
                    Settings::ThisInstance
                }
                _ => Settings::MissingToken,
            }
        }
        Some(_) => Settings::Foreign,
    }
}
