//! What the page receives: whitelist structures built field by field.
//! No store type is serialized here, and no field holds a secret type
//! (`dto_never_names_a_secret_type` reads this file and fails if one
//! appears); credentials appear only as their masked tail.

use super::state::{Classified, ReceiptView, Repair, Settings, StoreView};
use crate::provider_cli::Probe;
use crate::provider_store::{Store, Template};
use crate::redact;
use serde::Serialize;

#[derive(Serialize)]
pub(crate) struct RepairDto {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    /// `null` when the path could not be put in a command safely.
    pub(crate) command: Option<String>,
    /// The manual steps instead (`null` when there is a command).
    pub(crate) manual: Option<String>,
}

impl From<&Repair> for RepairDto {
    fn from(repair: &Repair) -> Self {
        Self {
            code: repair.code,
            message: repair.message,
            command: repair.command.clone(),
            manual: repair.manual.clone(),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct EgressDto {
    pub(crate) mode: String,
    /// `http://host:port`, marked when credentials are set; never the
    /// credentials.
    pub(crate) proxy: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct ProviderDto {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) template: &'static str,
    pub(crate) protocol: String,
    pub(crate) base_url: String,
    pub(crate) auth: &'static str,
    pub(crate) credential: String,
    pub(crate) egress: EgressDto,
    pub(crate) source: &'static str,
    pub(crate) active: bool,
    /// Plain HTTP to a host that is not this machine (warned before a
    /// test).
    pub(crate) plain_http_remote: bool,
}

#[derive(Serialize)]
pub(crate) struct ProfileDto {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) provider_id: String,
    /// Always `null` in schema 1: sent as Claude Code chose it.
    pub(crate) model: Option<String>,
    pub(crate) active: bool,
    pub(crate) source: &'static str,
}

#[derive(Serialize)]
pub(crate) struct ReceiptDto {
    pub(crate) status: &'static str,
    pub(crate) applied_active: Option<String>,
    pub(crate) applied_revision: Option<u64>,
}

#[derive(Serialize)]
pub(crate) struct ProxyDto {
    /// applied | pending | refused | running | not_running | foreign |
    /// unsupported | user_mismatch | unknown
    pub(crate) state: &'static str,
    pub(crate) observed_at: String,
    pub(crate) applied_revision: Option<u64>,
    pub(crate) applied_profile: Option<String>,
}

#[derive(Serialize)]
pub(crate) struct SnapshotDto {
    pub(crate) mode: &'static str,
    pub(crate) repair: Option<RepairDto>,
    pub(crate) baseline: Option<String>,
    pub(crate) revision: Option<u64>,
    pub(crate) saved_active: Option<String>,
    pub(crate) providers: Vec<ProviderDto>,
    pub(crate) profiles: Vec<ProfileDto>,
    pub(crate) settings: &'static str,
    pub(crate) receipt: ReceiptDto,
    pub(crate) proxy: ProxyDto,
    pub(crate) listen: Option<String>,
    pub(crate) notice: Option<String>,
    pub(crate) version: &'static str,
}

fn plain_http_remote(base_url: &str) -> bool {
    let Ok(url) = url::Url::parse(base_url) else {
        return false;
    };
    if url.scheme() != "http" {
        return false;
    }
    match url.host() {
        Some(url::Host::Ipv4(ip)) => !ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => !ip.is_loopback(),
        Some(url::Host::Domain(host)) => {
            let host = host.trim_end_matches('.').to_ascii_lowercase();
            host != "localhost" && !host.ends_with(".localhost")
        }
        None => true,
    }
}

pub(crate) fn providers(store: &Store) -> Vec<ProviderDto> {
    let active = store.active_provider_id();
    store
        .providers
        .iter()
        .map(|provider| ProviderDto {
            id: provider.id.clone(),
            name: provider.name.clone(),
            template: match provider.template {
                Template::Official => "official",
                Template::Custom => "custom",
            },
            protocol: provider.protocol.clone(),
            base_url: redact::url(&provider.base_url),
            auth: provider.auth_style.label(),
            credential: redact::last4(provider.credential.expose()),
            egress: EgressDto {
                mode: provider.egress.mode.clone(),
                proxy: (provider.egress.mode == "proxy").then(|| redact::egress(&provider.egress)),
            },
            source: if provider.source.slot().is_some() {
                "one_click"
            } else {
                "manual"
            },
            active: active == Some(provider.id.as_str()),
            plain_http_remote: plain_http_remote(&provider.base_url),
        })
        .collect()
}

pub(crate) fn profiles(store: &Store) -> Vec<ProfileDto> {
    store
        .profiles
        .iter()
        .map(|profile| ProfileDto {
            id: profile.id.clone(),
            name: profile.name.clone(),
            provider_id: profile.tiers.default.provider.clone(),
            model: None,
            active: store.active.claude.as_deref() == Some(profile.id.as_str()),
            source: if profile.source.slot().is_some() {
                "one_click"
            } else {
                "manual"
            },
        })
        .collect()
}

/// The proxy observation compared with the saved store.
pub(crate) fn proxy(
    probe: Option<&Probe>,
    classified: &Classified,
    observed_at: String,
) -> ProxyDto {
    let saved = classified.current();
    let (state, applied_revision, applied_profile) = match probe {
        None => ("unknown", None, None),
        Some(Probe::NotRunning) => ("not_running", None, None),
        Some(Probe::Foreign(_)) => ("foreign", None, None),
        Some(Probe::Unsupported) => ("unsupported", None, None),
        Some(Probe::Error(_)) => ("unknown", None, None),
        Some(Probe::State(receipt)) => {
            let user = crate::provider_store::current_user();
            let applied = &receipt.applied;
            let state = if receipt.user != user && receipt.user != "unknown" && user != "unknown" {
                "user_mismatch"
            } else {
                match saved {
                    None => "running",
                    Some((store, digest)) => {
                        let same = applied.store_id.as_deref() == Some(store.store_id.as_str())
                            && applied.revision == store.revision
                            && applied.store_sha256.as_deref() == Some(digest);
                        let refused = receipt
                            .last_refused
                            .as_ref()
                            .is_some_and(|refused| refused.store_sha256.as_deref() == Some(digest));
                        if same {
                            "applied"
                        } else if refused {
                            "refused"
                        } else {
                            "pending"
                        }
                    }
                }
            };
            (
                state,
                Some(applied.revision),
                applied.active_profile.clone(),
            )
        }
    };
    ProxyDto {
        state,
        observed_at,
        applied_revision,
        applied_profile,
    }
}

pub(crate) fn snapshot(
    classified: &Classified,
    settings: Settings,
    proxy: ProxyDto,
) -> SnapshotDto {
    let receipt = match &classified.receipt {
        ReceiptView::Present(receipt) => ReceiptDto {
            status: "present",
            applied_active: receipt.applied.active_profile.clone(),
            applied_revision: Some(receipt.applied.revision),
        },
        other => ReceiptDto {
            status: other.code(),
            applied_active: None,
            applied_revision: None,
        },
    };
    let (revision, saved_active, providers, profiles) = match &classified.store {
        Some(StoreView::Present(store, _)) => (
            Some(store.revision),
            store.active.claude.clone(),
            self::providers(store),
            self::profiles(store),
        ),
        _ => (None, None, Vec::new(), Vec::new()),
    };
    SnapshotDto {
        mode: if classified.repair.is_some() {
            "repair"
        } else {
            "ok"
        },
        repair: classified.repair.as_ref().map(RepairDto::from),
        baseline: classified.baseline(),
        revision,
        saved_active,
        providers,
        profiles,
        settings: settings.code(),
        receipt,
        proxy,
        listen: classified
            .config
            .as_ref()
            .map(|config| config.listen.clone()),
        notice: classified.notice.clone(),
        version: crate::runtime::version(),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn dto_never_names_a_secret_type() {
        let source = include_str!("dto.rs");
        let code = source.split("#[cfg(test)]").next().unwrap();
        for word in [
            "Secret",
            "Zeroizing",
            "Provider {",
            "&Provider",
            ": Store",
            "Vec<Provider>",
        ] {
            let hits = code
                .lines()
                .filter(|line| line.contains("pub(crate)") && line.contains(word))
                .count();
            assert_eq!(hits, 0, "a DTO field names {word}");
        }
        assert!(
            !code.contains("Secret"),
            "dto.rs must not use the Secret type"
        );
    }
}
