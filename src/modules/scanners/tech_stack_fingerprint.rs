use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::build_http_client;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Tech Stack Fingerprinter".into(),
        description: "Multi-signature technology detection: Wappalyzer-style \
            header/body/cookie fingerprinting for CMS, frameworks, JS libraries, \
            CDNs, analytics, and server software."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://www.wappalyzer.com/".into()],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(443),
    }
}

const TECH_SIGNATURES: &[(&str, &str, &[&str])] = &[
    (
        "WordPress",
        "wordpress",
        &[
            "wp-content",
            "wp-includes",
            "wp-json",
            "content=\"wordpress",
        ],
    ),
    (
        "Drupal",
        "drupal",
        &[
            "drupal.settings",
            "drupal.js",
            "x-drupal-cache:",
            "x-generator: drupal",
        ],
    ),
    (
        "Joomla",
        "joomla",
        &["com_content", "joomla!", "/media/jui/", "content=\"joomla"],
    ),
    (
        "React",
        "",
        &[
            "react-dom",
            "react.production.min.js",
            "react.development.js",
            "data-reactroot",
            "data-reactid",
            "__reactfiber",
        ],
    ),
    (
        "Vue.js",
        "",
        &["vue.js", "vue.min.js", "vue.runtime", "data-v-", "__vue__"],
    ),
    (
        "Angular",
        "",
        &[
            "ng-version",
            "angular.js",
            "angular.min.js",
            "ng-app=",
            "ng-controller=",
        ],
    ),
    (
        "jQuery",
        "",
        &["jquery.js", "jquery.min.js", "jquery-", "window.jquery"],
    ),
    (
        "Bootstrap",
        "",
        &[
            "bootstrap.min.css",
            "bootstrap.css",
            "bootstrap.min.js",
            "bootstrap.bundle",
        ],
    ),
    (
        "Laravel",
        "laravel_session",
        &["laravel_session", "laravel"],
    ),
    ("Django", "csrftoken", &["csrfmiddlewaretoken", "django"]),
    (
        "Ruby on Rails",
        "_rails_session",
        &[
            "x-powered-by: phusion passenger",
            "authenticity_token",
            "rails-ujs",
            "actioncable",
        ],
    ),
    (
        "ASP.NET",
        "ASP.NET_SessionId",
        &[
            "x-powered-by: asp.net",
            "x-aspnet-version:",
            "__viewstate",
            "__eventvalidation",
        ],
    ),
    ("PHP", "PHPSESSID", &["x-powered-by: php"]),
    ("Nginx", "", &["server: nginx"]),
    ("Apache", "", &["server: apache"]),
    (
        "Cloudflare",
        "__cf_bm",
        &["cf-ray:", "server: cloudflare", "cf-cache-status:"],
    ),
    (
        "Google Analytics",
        "_ga=",
        &[
            "google-analytics.com",
            "googletagmanager.com/gtag",
            "gtag('config'",
        ],
    ),
    (
        "Stripe",
        "__stripe_mid",
        &["js.stripe.com", "checkout.stripe.com"],
    ),
    (
        "Shopify",
        "_shopify_",
        &["cdn.shopify.com", "myshopify.com", "shopify.theme"],
    ),
];

fn build_candidate_urls(target: &str) -> Vec<String> {
    let trimmed = target.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return vec![trimmed.to_string()];
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return vec![
            crate::utils::sanitize::build_base_url("https", trimmed, 443),
            crate::utils::sanitize::build_base_url("http", trimmed, 80),
        ];
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':') {
            match port_str.parse::<u16>() {
                Ok(port) => {
                    let primary = crate::utils::exploit_helper::scheme_for(port);
                    let fallback = if primary == "https" { "http" } else { "https" };
                    return vec![
                        crate::utils::sanitize::build_base_url(primary, host, port),
                        crate::utils::sanitize::build_base_url(fallback, host, port),
                    ];
                }
                Err(e) => {
                    tracing::trace!("ignoring non-numeric bracketed port '{}': {}", port_str, e);
                }
            }
        }
        return vec![
            crate::utils::sanitize::build_base_url("https", host, 443),
            crate::utils::sanitize::build_base_url("http", host, 80),
        ];
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        match port_str.parse::<u16>() {
            Ok(port) => {
                let primary = crate::utils::exploit_helper::scheme_for(port);
                let fallback = if primary == "https" { "http" } else { "https" };
                return vec![
                    crate::utils::sanitize::build_base_url(primary, host, port),
                    crate::utils::sanitize::build_base_url(fallback, host, port),
                ];
            }
            Err(e) => {
                tracing::trace!("ignoring non-numeric port '{}': {}", port_str, e);
            }
        }
    }
    vec![
        crate::utils::sanitize::build_base_url("https", trimmed, 443),
        crate::utils::sanitize::build_base_url("http", trimmed, 80),
    ]
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let timeout = Duration::from_secs(10);
    let client = build_http_client(timeout).context("build http client")?;
    let candidates = build_candidate_urls(target);
    let mut outcome = ModuleOutcome::ok();

    let mut response_and_url: Option<(reqwest::Response, String)> = None;
    let mut last_err: Option<String> = None;
    for url in &candidates {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            return Ok(outcome);
        }
        crate::mprintln!(
            "{}",
            format!("[*] Tech Stack Fingerprint: {}", url).cyan().bold()
        );
        ctx.rate_limit(target).await;
        match tokio::time::timeout(timeout, client.get(url).send()).await {
            Ok(Ok(resp)) => {
                response_and_url = Some((resp, url.clone()));
                break;
            }
            Ok(Err(e)) => {
                tracing::debug!("tech_stack_fingerprint GET {} failed: {}", url, e);
                last_err = Some(e.to_string());
            }
            Err(e) => {
                tracing::debug!("tech_stack_fingerprint GET {} timed out: {}", url, e);
                last_err = Some(format!("request timed out: {}", e));
            }
        }
    }

    let Some((resp, base_url)) = response_and_url else {
        crate::meprintln!(
            "[-] Could not reach target ({})",
            last_err.unwrap_or_else(|| "no response".to_string())
        );
        return Ok(outcome);
    };

    let headers = resp.headers().clone();
    let headers_lower: String = headers
        .iter()
        .map(|(k, v)| {
            let val = match v.to_str() {
                Ok(s) => s,
                Err(e) => {
                    tracing::trace!("non-UTF-8 header value for {}: {}", k, e);
                    ""
                }
            };
            format!("{}: {}", k.as_str().to_lowercase(), val.to_lowercase())
        })
        .collect::<Vec<_>>()
        .join("\n");
    let cookies = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| match v.to_str() {
            Ok(s) => Some(s),
            Err(e) => {
                tracing::trace!("non-UTF-8 set-cookie header: {e}");
                None
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase();
    let body = match crate::utils::network::read_http_body_text_capped(
        resp,
        crate::utils::safe_io::DEFAULT_BODY_CAP,
    )
    .await
    {
        Ok(b) => b,
        Err(e) => {
            tracing::trace!("body read failed: {}", e);
            String::new()
        }
    };
    let body_lower = body.to_lowercase();

    for (name, cookie_sig, body_sigs) in TECH_SIGNATURES {
        let mut matched = false;
        if !cookie_sig.is_empty() && cookies.contains(&cookie_sig.to_lowercase()) {
            matched = true;
        }
        if !matched {
            for sig in *body_sigs {
                if body_lower.contains(sig) || headers_lower.contains(sig) {
                    matched = true;
                    break;
                }
            }
        }
        if matched {
            crate::mprintln!("{}", format!("[+] Detected: {}", name).green());
            outcome.findings.push(Finding {
                target: target.to_string(),
                kind: FindingKind::Banner,
                message: format!("Tech stack: {} detected on {}", name, target),
                data: Some(serde_json::json!({
                    "host": target,
                    "url": base_url,
                    "tech": name,
                })),
            });
        }
    }
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "tech_stack_fingerprint",
    native
);
