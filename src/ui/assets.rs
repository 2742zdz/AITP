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
