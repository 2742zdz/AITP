//! Redaction, in one place: the local management page (its API and its
//! diagnostics text), `doctor` and the page's standard error use these
//! rules. Credentials show the last four characters (a short key shows
//! nothing), proxy URLs lose their user information, and free text is
//! scrubbed of every known secret value.

use crate::provider_store::EgressSetting;
use zeroize::Zeroizing;

/// `****` and the last four characters; a key shorter than 12 characters
/// is masked completely (as uninstall masks keys).
pub(crate) fn last4(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() < 12 {
        return "****".to_string();
    }
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("****{tail}")
}

/// An egress setting without its proxy credentials (`inherit`, `system`,
/// `direct` or `http://host:port`, marked when credentials are set).
pub(crate) fn egress(setting: &EgressSetting) -> String {
    setting.describe()
}

/// A base URL without user information, query or fragment.
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) fn url(raw: &str) -> String {
    crate::provider_store::display_url(raw)
}

/// Removes every known secret value from text (diagnostics, standard
/// error). Values shorter than four characters are not scrubbed (they
/// would erase ordinary text); such keys are never printed whole anyway.
#[derive(Default)]
#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
pub(crate) struct Scrubber {
    values: Vec<Zeroizing<String>>,
}

#[cfg_attr(not(feature = "ui"), allow(dead_code))] // used by the management page
impl Scrubber {
    pub(crate) fn add(&mut self, value: &str) {
        if value.chars().count() >= 4 && !self.values.iter().any(|known| **known == value) {
            self.values.push(Zeroizing::new(value.to_string()));
            // Longer values first: a value that contains another is
            // replaced whole.
            self.values
                .sort_by_key(|value| std::cmp::Reverse(value.len()));
        }
    }

    pub(crate) fn scrub(&self, text: &str) -> String {
        let mut text = text.to_string();
        for value in &self.values {
            if text.contains(value.as_str()) {
                text = text.replace(value.as_str(), "[redacted]");
            }
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last4_masks_short_keys_completely() {
        assert_eq!(last4("kq7z"), "****");
        assert_eq!(last4("sk-0123456789"), "****6789");
        assert_eq!(last4("ééééééééééé1234"), "****1234");
    }

    #[test]
    fn egress_drops_proxy_credentials() {
        let setting = EgressSetting::parse("http://user:SENTINEL_PROXY_PW@127.0.0.1:7890").unwrap();
        let text = egress(&setting);
        assert!(!text.contains("SENTINEL_PROXY_PW"), "{text}");
        assert!(!text.contains("user"), "{text}");
        assert!(text.contains("127.0.0.1:7890"), "{text}");
    }

    #[test]
    fn scrubber_removes_every_known_value() {
        let mut scrubber = Scrubber::default();
        scrubber.add("SECRET-ONE-1234");
        scrubber.add("SECRET-ONE");
        scrubber.add("ab");
        let text = scrubber.scrub("x SECRET-ONE-1234 y SECRET-ONE z ab");
        assert_eq!(text, "x [redacted] y [redacted] z ab");
    }
}
