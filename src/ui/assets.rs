//! The page, embedded: a fixed route table, no file system access. The
//! fonts are the site's Geist and JetBrains Mono (SIL Open Font License,
//! texts next to them in `site/public/fonts`).

pub(crate) struct Asset {
    pub(crate) path: &'static str,
    pub(crate) content_type: &'static str,
    pub(crate) body: &'static [u8],
}

pub(crate) const ASSETS: &[Asset] = &[
    Asset {
        path: "/",
        content_type: "text/html; charset=utf-8",
        body: include_bytes!("assets/index.html"),
    },
    Asset {
        path: "/app.js",
        content_type: "text/javascript; charset=utf-8",
        body: include_bytes!("assets/app.js"),
    },
    Asset {
        path: "/style.css",
        content_type: "text/css; charset=utf-8",
        body: include_bytes!("assets/style.css"),
    },
    Asset {
        path: "/favicon.svg",
        content_type: "image/svg+xml",
        body: include_bytes!("../../site/public/favicon.svg"),
    },
    Asset {
        path: "/fonts/geist.woff2",
        content_type: "font/woff2",
        body: include_bytes!("../../site/public/fonts/Geist-Variable.woff2"),
    },
    Asset {
        path: "/fonts/jetbrains-mono.woff2",
        content_type: "font/woff2",
        body: include_bytes!("../../site/public/fonts/JetBrainsMono-Variable-latin.woff2"),
    },
];

/// The page's placeholder for the proof key.
const PROOF_PLACEHOLDER: &str = r#"<meta name="aitp-proof" content="">"#;

/// The page with this process's proof key (empty when already served).
pub(crate) fn index_with_proof(key: &str) -> Vec<u8> {
    let html = std::str::from_utf8(include_bytes!("assets/index.html")).expect("UTF-8 page");
    debug_assert!(
        key.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    html.replacen(
        PROOF_PLACEHOLDER,
        &format!(r#"<meta name="aitp-proof" content="{key}">"#),
        1,
    )
    .into_bytes()
}

pub(crate) fn find(path: &str) -> Option<&'static Asset> {
    let path = if path == "/index.html" { "/" } else { path };
    ASSETS.iter().find(|asset| asset.path == path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assets_fit_the_budget_and_carry_no_inline_script_or_style() {
        let total: usize = ASSETS.iter().map(|asset| asset.body.len()).sum();
        assert!(total <= 600 * 1024, "assets are {total} bytes");
        let html = std::str::from_utf8(find("/").unwrap().body).unwrap();
        assert_eq!(html.matches(PROOF_PLACEHOLDER).count(), 1);
        let served = String::from_utf8(index_with_proof("abc_-1")).unwrap();
        assert!(served.contains(r#"<meta name="aitp-proof" content="abc_-1">"#));
        assert!(!html.contains("style=\""), "no style attributes");
        let scripts: Vec<&str> = html.split("<script").skip(1).collect();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].trim_start().starts_with("src=\"/app.js\""));
        let handler = html.split(" on").skip(1).any(|rest| {
            let name: String = rest.chars().take_while(char::is_ascii_lowercase).collect();
            !name.is_empty() && rest[name.len()..].starts_with('=')
        });
        assert!(!handler, "no inline event handlers");
        let js = std::str::from_utf8(find("/app.js").unwrap().body).unwrap();
        assert!(!js.contains("innerHTML"), "no innerHTML");
        assert!(!js.contains("insertAdjacentHTML"));
        assert!(!js.contains("eval("));
        assert!(!js.contains(".style."), "no inline styles from script");
        let css = std::str::from_utf8(find("/style.css").unwrap().body).unwrap();
        assert!(css.contains("/fonts/geist.woff2"));
        assert!(!css.contains("http://") && !css.contains("https://"));
    }
}
