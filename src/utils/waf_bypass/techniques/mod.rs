pub(crate) mod case_whitespace;
pub(crate) mod chunked;
pub(crate) mod content_type;
pub(crate) mod encoding;
pub(crate) mod get_body;
pub(crate) mod header_smuggle;
pub(crate) mod method_override;
pub(crate) mod origin_bypass;
pub(crate) mod param_pollution;
pub(crate) mod protocol;
pub(crate) mod websocket;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Technique {
    GetBodySmuggle,
    UrlEncodeSpecials,
    DoubleUrlEncode,
    UnicodeNormalize,
    MethodOverride,
    ContentTypeSpoof,
    HeaderSmuggle,
    ChunkedTe,
    Desync,
    Http10Downgrade,
    WebSocketUpgrade,
    ParamPollution,
    CaseWhitespace,
}

impl Technique {
    pub(crate) fn all() -> &'static [Technique] {
        &[
            Technique::GetBodySmuggle,
            Technique::UrlEncodeSpecials,
            Technique::DoubleUrlEncode,
            Technique::UnicodeNormalize,
            Technique::MethodOverride,
            Technique::ContentTypeSpoof,
            Technique::HeaderSmuggle,
            Technique::ChunkedTe,
            Technique::Desync,
            Technique::Http10Downgrade,
            Technique::WebSocketUpgrade,
            Technique::ParamPollution,
            Technique::CaseWhitespace,
        ]
    }

    pub(crate) fn name(&self) -> &'static str {
        match self {
            Technique::GetBodySmuggle => "GET body smuggle",
            Technique::UrlEncodeSpecials => "URL-encode specials",
            Technique::DoubleUrlEncode => "double URL-encode",
            Technique::UnicodeNormalize => "unicode normalize",
            Technique::MethodOverride => "HTTP method override",
            Technique::ContentTypeSpoof => "content-type spoofing",
            Technique::HeaderSmuggle => "header smuggling",
            Technique::ChunkedTe => "chunked transfer-encoding",
            Technique::Desync => "CL.TE/TE.CL desync",
            Technique::Http10Downgrade => "HTTP/1.0 downgrade",
            Technique::WebSocketUpgrade => "WebSocket upgrade tunnel",
            Technique::ParamPollution => "parameter pollution",
            Technique::CaseWhitespace => "case/whitespace manipulation",
        }
    }
}
