use anyhow::{Result, bail};

/// Product-level Desktop identity. The process/profile/proxy lifecycle is
/// shared, while each product gets its own adapter as it is implemented.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum DesktopProduct {
    Codex,
    ChatGPT,
    Claude,
    Gemini,
    Antigravity,
}

impl DesktopProduct {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "codex" => Ok(Self::Codex),
            "chatgpt" | "openai" => Ok(Self::ChatGPT),
            "claude" | "anthropic" => Ok(Self::Claude),
            "gemini" | "google" => Ok(Self::Gemini),
            "antigravity" | "agy" => Ok(Self::Antigravity),
            other => {
                bail!(
                    "unknown Desktop product {other}; expected codex, chatgpt, claude, gemini, or antigravity"
                )
            }
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Codex => "Codex",
            Self::ChatGPT => "ChatGPT",
            Self::Claude => "Claude",
            Self::Gemini => "Gemini",
            Self::Antigravity => "Antigravity",
        }
    }

    pub const fn has_adapter(self) -> bool {
        // The official Desktop executable remains branded ChatGPT, but the
        // OpenAI Desktop contract of this program covers only its Codex surface.
        // Ordinary Chat has a distinct account/history/settings protocol and
        // must not be implied by a working Codex launcher.
        matches!(self, Self::Codex | Self::Claude | Self::Antigravity)
    }
}

#[cfg(test)]
mod tests {
    use super::DesktopProduct;

    #[test]
    fn codex_claude_and_antigravity_have_desktop_adapters() {
        assert!(DesktopProduct::Codex.has_adapter());
        assert!(!DesktopProduct::ChatGPT.has_adapter());
        assert!(DesktopProduct::Claude.has_adapter());
        assert!(!DesktopProduct::Gemini.has_adapter());
        assert!(DesktopProduct::Antigravity.has_adapter());
    }

    #[test]
    fn parses_antigravity_and_agy_aliases() {
        assert_eq!(
            DesktopProduct::parse("antigravity").unwrap(),
            DesktopProduct::Antigravity
        );
        assert_eq!(
            DesktopProduct::parse("AGY").unwrap(),
            DesktopProduct::Antigravity
        );
        assert_eq!(DesktopProduct::Antigravity.label(), "Antigravity");
        let err = DesktopProduct::parse("unknown").unwrap_err().to_string();
        assert!(err.contains("antigravity"), "{err}");
    }
}
