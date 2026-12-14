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

/// The page's placeholder for the server's public key.
const KEY_PLACEHOLDER: &str = r#"<meta name="aitp-key" content="">"#;
const SCRIPT_TAG: &str = r#"<script src="/app.js"></script>"#;
const STYLE_TAG: &str = r#"<link rel="stylesheet" href="/style.css">"#;

/// `sha256-<base64>` of an asset (Subresource Integrity).
fn integrity(path: &str) -> String {
    use base64::Engine;
    use sha2::Digest;
    let body = find(path).expect("a compiled-in asset").body;
    format!(
        "sha256-{}",
        base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(body))
    )
}

/// The page as served: this process's public key in every copy, and the
/// script and stylesheet pinned by their digests (a program that takes
/// the port between the page and its script cannot substitute either).
pub(crate) fn index(public_key: &str) -> Vec<u8> {
    static PINNED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let pinned = PINNED.get_or_init(|| {
        let html = std::str::from_utf8(include_bytes!("assets/index.html")).expect("UTF-8 page");
        html.replacen(
            SCRIPT_TAG,
            &format!(
                r#"<script src="/app.js" integrity="{}"></script>"#,
                integrity("/app.js")
            ),
            1,
        )
        .replacen(
            STYLE_TAG,
            &format!(
                r#"<link rel="stylesheet" href="/style.css" integrity="{}">"#,
                integrity("/style.css")
            ),
            1,
        )
    });
    debug_assert!(
        public_key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    pinned
        .replacen(
            KEY_PLACEHOLDER,
            &format!(r#"<meta name="aitp-key" content="{public_key}">"#),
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
        assert_eq!(html.matches(KEY_PLACEHOLDER).count(), 1);
        assert_eq!(html.matches(SCRIPT_TAG).count(), 1);
        assert_eq!(html.matches(STYLE_TAG).count(), 1);
        let served = String::from_utf8(index("abc_-1")).unwrap();
        assert!(served.contains(r#"<meta name="aitp-key" content="abc_-1">"#));
        assert!(!html.contains("style=\""), "no style attributes");
        let scripts: Vec<&str> = html.split("<script").skip(1).collect();
        assert_eq!(scripts.len(), 1);
        assert!(scripts[0].trim_start().starts_with("src=\"/app.js\""));
        // Subresource Integrity: the digests in the served page are the
        // digests of the compiled-in bytes.
        use base64::Engine;
        use sha2::Digest;
        for (path, tag) in [
            ("/app.js", "<script src=\"/app.js\" integrity=\""),
            (
                "/style.css",
                "<link rel=\"stylesheet\" href=\"/style.css\" integrity=\"",
            ),
        ] {
            let digest = base64::engine::general_purpose::STANDARD
                .encode(sha2::Sha256::digest(find(path).unwrap().body));
            assert!(
                served.contains(&format!("{tag}sha256-{digest}\"")),
                "{path}"
            );
        }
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
