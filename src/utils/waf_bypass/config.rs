use std::time::Duration;

use super::techniques::Technique;

#[derive(Debug, Clone)]
pub(crate) struct WafBypassConfig {
    pub enabled: bool,
    pub mode: BypassMode,
    pub max_retries: u32,
    pub timeout: Duration,
    pub techniques: Vec<Technique>,
    pub stop_on_success: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BypassMode {
    Off,
    Incremental,
    Adaptive,
    Exhaustive,
}

impl Default for WafBypassConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: BypassMode::Incremental,
            max_retries: 5,
            timeout: Duration::from_secs(10),
            techniques: Technique::all().to_vec(),
            stop_on_success: true,
        }
    }
}

impl WafBypassConfig {
    pub(crate) async fn from_global_options() -> Self {
        let tenant = crate::tenant::resolve();
        let opts = tenant.global_options();

        let enabled = opts
            .get("waf_bypass")
            .await
            .map(|v| {
                matches!(
                    v.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "y" | "yes" | "on"
                )
            })
            .unwrap_or(false);

        let mode = match opts
            .get("waf_bypass_mode")
            .await
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("adaptive") => BypassMode::Adaptive,
            Some("exhaustive") => BypassMode::Exhaustive,
            Some("incremental") | None => BypassMode::Incremental,
            Some("off") => BypassMode::Off,
            Some(other) => {
                tracing::warn!("Unknown waf_bypass_mode '{other}', defaulting to incremental");
                BypassMode::Incremental
            }
        };

        let max_retries = opts
            .get("waf_bypass_retries")
            .await
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(5);

        let timeout = opts
            .get("waf_bypass_timeout")
            .await
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&secs| secs > 0)
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(10));

        let techniques = match opts.get("waf_bypass_techniques").await.as_deref() {
            Some(s) if s.trim().is_empty() || s.trim().eq_ignore_ascii_case("all") => {
                Technique::all().to_vec()
            }
            None => Technique::all().to_vec(),
            Some(s) => {
                let mut techs: Vec<Technique> = Vec::new();
                let mut push_unique = |t: Technique| {
                    if !techs.contains(&t) {
                        techs.push(t);
                    }
                };
                for part in s.split(',') {
                    match part.trim().to_ascii_lowercase().as_str() {
                        "" => {}
                        "get_body" => push_unique(Technique::GetBodySmuggle),
                        "encoding" | "url_encode" => {
                            push_unique(Technique::UrlEncodeSpecials);
                            push_unique(Technique::DoubleUrlEncode);
                            push_unique(Technique::UnicodeNormalize);
                        }
                        "url_encode_specials" => push_unique(Technique::UrlEncodeSpecials),
                        "double_url_encode" => push_unique(Technique::DoubleUrlEncode),
                        "unicode_normalize" => push_unique(Technique::UnicodeNormalize),
                        "method_override" => push_unique(Technique::MethodOverride),
                        "content_type" => push_unique(Technique::ContentTypeSpoof),
                        "header_smuggle" => push_unique(Technique::HeaderSmuggle),
                        "chunked" => push_unique(Technique::ChunkedTe),
                        "desync" => push_unique(Technique::Desync),
                        "http10" => push_unique(Technique::Http10Downgrade),
                        "websocket" => push_unique(Technique::WebSocketUpgrade),
                        "param_pollution" => push_unique(Technique::ParamPollution),
                        "case_whitespace" => push_unique(Technique::CaseWhitespace),
                        other => {
                            tracing::warn!("Unknown waf_bypass_techniques entry '{other}' ignored");
                        }
                    }
                }
                if techs.is_empty() {
                    Technique::all().to_vec()
                } else {
                    techs
                }
            }
        };

        Self {
            enabled,
            mode,
            max_retries,
            timeout,
            techniques,
            stop_on_success: true,
        }
    }
}
