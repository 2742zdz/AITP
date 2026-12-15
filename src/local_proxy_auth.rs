//! Outbound credentials and header rules: which caller headers reach the
//! Gateway, the credential policy, the Bearer token and the device proof cookie.

use super::*;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum CredentialPolicy {
    Preserve,
    Replace,
    DesktopPlaceholder,
}

pub(super) fn bearer_token(authorization: &str) -> Option<&str> {
    let (scheme, token) = authorization.trim().split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

pub(super) fn is_chatgpt_device_cookie_target(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or_default();
    let path = path.strip_prefix("/chatgpt").unwrap_or(path);
    matches!(
        path,
        "/backend-api/devicecheck"
            | "/backend-api/models"
            | "/backend-api/ios/attestation_challenge"
            | "/backend-api/f/conversation"
            | "/backend-api/f/conversation/prepare"
            | "/backend-api/f/conversation/resume"
            | "/backend-api/conversation/init"
            | "/backend-api/sentinel/chat-requirements/prepare"
    )
}

pub(super) fn chatgpt_device_cookie(
    headers: &[(String, String)],
    rejected: &[&str],
) -> Result<Option<String>> {
    let mut proof = None;
    let mut seen = false;
    for (_, raw) in headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
    {
        for part in raw.split(';') {
            let Some((name, value)) = part.trim().split_once('=') else {
                continue;
            };
            if name != "_devicecheck" {
                continue;
            }
            if seen
                || value.is_empty()
                || value.len() > 16 * 1024
                || value
                    .bytes()
                    .any(|ch| !(0x21..=0x7e).contains(&ch) || b"\";,\\".contains(&ch))
            {
                bail!("invalid native Chat device proof");
            }
            seen = true;
            // Never replay a local placeholder (the Gateway's rejected
            // values) or any program's local secret as a provider proof.
            if !rejected.contains(&value) && crate::local_secret::issuer(value).is_none() {
                proof = Some(format!("_devicecheck={value}"));
            }
        }
    }
    Ok(proof)
}

pub(super) fn should_forward_request_header(name: &str, extension: &dyn GatewayExtension) -> bool {
    // Only the proxy itself may attach Gateway signatures or other reserved
    // headers (brand policy and the running extension's declarations).
    !is_hop_by_hop_header(name)
        && !gateway::is_reserved_inbound_header(extension, name)
        && !name.eq_ignore_ascii_case("host")
        && !name.eq_ignore_ascii_case("content-length")
        && !name.eq_ignore_ascii_case("transfer-encoding")
        && !name.eq_ignore_ascii_case("proxy-authorization")
        && !name.eq_ignore_ascii_case("proxy-connection")
}

/// Request headers that carry a caller credential. Paths that substitute the
/// caller's credential (any policy but Preserve, the Codex WebSocket
/// handshake, provider routes) and cleartext requests to managed hosts drop
/// all of them, so a stray one (for example a Claude `x-api-key` on a Codex
/// request) never travels next to the substituted credential. Trace output
/// redacts them by value.
pub(super) fn is_credential_header(name: &str) -> bool {
    [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
    ]
    .iter()
    .any(|credential| name.eq_ignore_ascii_case(credential))
}

pub(super) fn connection_nominated_headers(
    headers: &[(String, String)],
) -> std::collections::HashSet<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect()
}

pub(super) fn should_forward_request_header_to_gateway(
    name: &str,
    replace_authorization: bool,
    extension: &dyn GatewayExtension,
) -> bool {
    should_forward_request_header(name, extension)
        && !(replace_authorization && is_credential_header(name))
}

// Plain HTTP proxy requests to unmanaged origins are relayed unmodified apart
// from hop-by-hop/proxy framing headers and the internal client proof: the
// proxy must not change requests that are not ours (including the caller's
// own Authorization and Cookie).  Managed hosts must never receive any
// credential header (OAuth, API key, cookie) over cleartext, so those stay
// stripped there.
pub(super) fn should_forward_http_proxy_header(
    name: &str,
    managed_host: bool,
    extension: &dyn GatewayExtension,
) -> bool {
    should_forward_request_header(name, extension)
        && !name
            .get(..6)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("proxy-"))
        && !(managed_host && is_credential_header(name))
}

pub(super) fn should_forward_response_header(name: &str) -> bool {
    !is_hop_by_hop_header(name)
        && !name.eq_ignore_ascii_case("content-length")
        && !name.eq_ignore_ascii_case("transfer-encoding")
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
