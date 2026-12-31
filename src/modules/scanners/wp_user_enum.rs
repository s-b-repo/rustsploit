//! WordPress user enumeration scanner.
//!
//! Probes three independent enum primitives that produced 6 findings + 11
//! commands across the corpus (Canterbury, Pureplesier, Tasteofcannabis):
//!   1. `/wp-json/wp/v2/users` — REST API listing
//!   2. `/?author=N` — author archive 301 redirect leaks slug
//!   3. `/wp-json/oembed/1.0/embed?url=<post>` — author URL/slug disclosure

use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::network::{HttpClientOpts, build_http_client_with};
use crate::utils::{
    build_http_client, cfg_prompt_default, cfg_prompt_int_range, is_batch_mode, url_encode,
};

fn banner() {
    if is_batch_mode() {
        return;
    }
    crate::mprintln!(
        "{}",
        "╔══════════════════════════════════════════════════════════════╗".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   WordPress User Enumeration                                 ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "║   wp-json/users + ?author=N + oembed disclosure              ║".cyan()
    );
    crate::mprintln!(
        "{}",
        "╚══════════════════════════════════════════════════════════════╝".cyan()
    );
    crate::mprintln!();
}

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "WordPress User Enumeration".to_string(),
        description: "Three-vector WordPress user enumeration: /wp-json/wp/v2/users, ?author=N \
                      slug-leak via redirect, and /wp-json/oembed/1.0/embed author disclosure."
            .to_string(),
        authors: vec!["RustSploit Contributors".to_string()],
        references: vec![
            "https://hackerone.com/reports/138146".to_string(),
            "https://wpscan.com/".to_string(),
        ],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

fn url_with_scheme(t: &str) -> String {
    let trimmed = t.trim().trim_end_matches('/');
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
        return crate::utils::sanitize::build_base_url("https", trimmed, 443);
    }
    if let Some(rest) = trimmed.strip_prefix('[')
        && let Some((host, after)) = rest.split_once(']')
    {
        if let Some(port_str) = after.strip_prefix(':') {
            match port_str.parse::<u16>() {
                Ok(port) => {
                    let scheme = crate::utils::exploit_helper::scheme_for(port);
                    return crate::utils::sanitize::build_base_url(scheme, host, port);
                }
                Err(e) => {
                    tracing::trace!("ignoring non-numeric bracketed port '{}': {}", port_str, e);
                }
            }
        }
        return crate::utils::sanitize::build_base_url("https", host, 443);
    }
    if let Some((host, port_str)) = trimmed.rsplit_once(':')
        && !host.contains(':')
    {
        match port_str.parse::<u16>() {
            Ok(port) => {
                let scheme = crate::utils::exploit_helper::scheme_for(port);
                return crate::utils::sanitize::build_base_url(scheme, host, port);
            }
            Err(e) => {
                tracing::trace!("ignoring non-numeric port '{}': {}", port_str, e);
            }
        }
    }
    crate::utils::sanitize::build_base_url("https", trimmed, 443)
}

fn extract_author_slug(url_or_path: &str) -> Option<String> {
    let raw = url_or_path
        .split("/author/")
        .nth(1)?
        .split(['/', '?', '#'])
        .next()?;
    let safe = crate::utils::sanitize::scrub_stored_text(raw.trim());
    if safe.is_empty() { None } else { Some(safe) }
}

/// Parse top-level WordPress user objects from `/wp-json/wp/v2/users`.
fn parse_wp_json_users(body: &str) -> Vec<(String, String, String)> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!(
                "wp_user_enum: /wp-json/wp/v2/users body was not JSON: {}",
                e
            );
            return Vec::new();
        }
    };
    let Some(items) = parsed.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let id = match item.get("id") {
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::String(s)) if !s.is_empty() => {
                crate::utils::sanitize::scrub_stored_text(s)
            }
            _ => continue,
        };
        let slug = match item.get("slug").and_then(|v| v.as_str()) {
            Some(s) => crate::utils::sanitize::scrub_stored_text(s),
            None => String::new(),
        };
        let name = match item.get("name").and_then(|v| v.as_str()) {
            Some(s) => crate::utils::sanitize::scrub_stored_text(s),
            None => String::new(),
        };
        if !id.is_empty() && !slug.is_empty() {
            out.push((id, slug, name));
        }
    }
    out
}

/// Parse `author_name`, `author_url`, and derived slug from `/wp-json/oembed/1.0/embed`.
/// Using `serde_json` unescapes PHP's `\/` slashes in `author_url` so `/author/<slug>` matches.
fn parse_oembed_author(body: &str) -> Option<(String, String, String)> {
    let parsed = match serde_json::from_str::<serde_json::Value>(body) {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("wp_user_enum: oembed body was not JSON: {}", e);
            return None;
        }
    };
    let author_name = parsed
        .get("author_name")
        .and_then(|v| v.as_str())
        .map(crate::utils::sanitize::scrub_stored_text)
        .filter(|s| !s.is_empty())?;
    let author_url = match parsed.get("author_url").and_then(|v| v.as_str()) {
        Some(s) => crate::utils::sanitize::scrub_stored_text(s),
        None => String::new(),
    };
    let slug = match extract_author_slug(&author_url) {
        Some(s) => s,
        None => String::new(),
    };
    Some((author_name, author_url, slug))
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("wp_user_enum requires a single-host target")?;

    banner();
    let base = cfg_prompt_default("url", "Target base URL", &url_with_scheme(target)).await?;
    let max_author_id = cfg_prompt_int_range(
        "max_author_id",
        "Max author ID for ?author=N probe",
        10,
        1,
        200,
    )
    .await?;

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let base = base.trim().trim_end_matches('/').to_string();

    let client = build_http_client(Duration::from_secs(10))?;
    let mut users: Vec<(String, String, String)> = Vec::new(); // (id/source, slug, name)
    let mut outcome = ModuleOutcome::ok();

    // 1) wp-json/wp/v2/users
    let url = format!("{}/wp-json/wp/v2/users", base);
    crate::mprintln!("{}", format!("[*] GET {}", url).cyan());
    ctx.rate_limit(target).await;
    match client.get(&url).send().await {
        Ok(r) => {
            let s = r.status().as_u16();
            let body = match crate::utils::network::read_http_body_text_capped(
                r,
                crate::utils::safe_io::DEFAULT_BODY_CAP,
            )
            .await
            {
                Ok(t) => t,
                Err(e) => {
                    tracing::warn!("Failed to read response body: {}", e);
                    String::new()
                }
            };
            let parsed_users = if s == 200 {
                parse_wp_json_users(&body)
            } else {
                Vec::new()
            };
            if s == 200 && !parsed_users.is_empty() {
                crate::mprintln!(
                    "{}",
                    "[+] /wp-json/wp/v2/users returned user objects"
                        .green()
                        .bold()
                );
                for (id, slug, name) in parsed_users {
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: format!(
                            "WP user disclosed via /wp-json/wp/v2/users id={} slug={} name={}",
                            id, slug, name
                        ),
                        data: Some(serde_json::json!({
                            "vector": "wp_json_users",
                            "id": id,
                            "slug": slug,
                            "name": name,
                        })),
                    });
                    users.push((format!("wp-json id={}", id), slug, name));
                }
            } else {
                let preview = crate::utils::sanitize::scrub_stored_text(
                    &body.chars().take(80).collect::<String>(),
                );
                crate::mprintln!(
                    "{}",
                    format!("[~] /wp-json/wp/v2/users -> {} ({})", s, preview).dimmed()
                );
            }
        }
        Err(e) => tracing::warn!("wp-json users probe failed on {}: {}", url, e),
    }

    // 2) ?author=N redirect — use the framework client with redirects OFF so we
    //    can read the Location header. build_http_client already sets follow_redirects=false
    //    *and* honours --strict-tls; rolling our own would bypass both.
    crate::mprintln!(
        "{}",
        format!("[*] Probing ?author=1..{}", max_author_id).cyan()
    );
    let redir_client = build_http_client_with(
        Duration::from_secs(10),
        HttpClientOpts {
            follow_redirects: false,
            ..HttpClientOpts::permissive()
        },
    )?;
    for n in 1..=max_author_id {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let url = format!("{}/?author={}", base, n);
        match redir_client.get(&url).send().await {
            Ok(r) => {
                if r.status().is_redirection() {
                    let loc = match r.headers().get("location") {
                        Some(v) => match v.to_str() {
                            Ok(l) => l,
                            Err(e) => {
                                tracing::warn!("?author={} Location header is non-ASCII: {}", n, e);
                                continue;
                            }
                        },
                        None => {
                            tracing::warn!("?author={} redirect has no Location header", n);
                            continue;
                        }
                    };
                    if let Some(slug) = extract_author_slug(loc) {
                        crate::mprintln!(
                            "{}",
                            format!("[+] ?author={} -> /author/{} (slug)", n, slug).green()
                        );
                        users.push((format!("?author={}", n), slug.clone(), String::new()));
                        outcome.findings.push(Finding {
                            target: target.to_string(),
                            kind: FindingKind::Note,
                            message: format!(
                                "WP user slug leak: ?author={} -> /author/{}",
                                n, slug
                            ),
                            data: Some(serde_json::json!({
                                "vector": "author_redirect",
                                "author_id": n,
                                "slug": slug,
                            })),
                        });
                    }
                }
            }
            Err(e) => tracing::warn!("?author={} probe failed on {}: {}", n, url, e),
        }
    }

    // 3) oembed author disclosure (needs a known post URL — try /?p=1)
    if !ctx.cancel.is_cancelled() && !crate::context::is_cancelled() {
        ctx.rate_limit(target).await;
        let probe = format!("{}/?p=1", base);
        let oembed_url = format!(
            "{}/wp-json/oembed/1.0/embed?url={}",
            base,
            url_encode(&probe)
        );
        match client.get(&oembed_url).send().await {
            Ok(r) => {
                let s = r.status().as_u16();
                let body = match crate::utils::network::read_http_body_text_capped(
                    r,
                    crate::utils::safe_io::DEFAULT_BODY_CAP,
                )
                .await
                {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!("Failed to read response body: {}", e);
                        String::new()
                    }
                };
                if s == 200
                    && let Some((author_name, author_url, slug)) = parse_oembed_author(&body)
                {
                    crate::mprintln!(
                        "{}",
                        format!(
                            "[+] oembed disclosed author for {}: name='{}' url='{}'",
                            probe, author_name, author_url
                        )
                        .green()
                    );
                    users.push(("oembed".to_string(), slug.clone(), author_name.clone()));
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: format!(
                            "WP author disclosed via oembed: name={} url={}",
                            author_name, author_url
                        ),
                        data: Some(serde_json::json!({
                            "vector": "oembed",
                            "author_name": author_name,
                            "author_url": author_url,
                            "slug": slug,
                        })),
                    });
                }
            }
            Err(e) => tracing::warn!("oembed author probe failed on {}: {}", oembed_url, e),
        }
    }

    crate::mprintln!();
    crate::mprintln!("{}", "=== Discovered users ===".bold());
    if users.is_empty() {
        crate::mprintln!("{}", "  None.".green());
    } else {
        for (src, slug, name) in &users {
            crate::mprintln!("  - [{}] slug='{}' name='{}'", src, slug, name);
        }
    }

    Ok(outcome)
}

crate::register_native_module!(crate::module::Category::Scanners, "wp_user_enum", native);

#[cfg(test)]
mod tests {
    use super::{extract_author_slug, parse_oembed_author, parse_wp_json_users};

    #[test]
    fn parses_wp_json_and_oembed_escaped_slashes() {
        let users = parse_wp_json_users(
            r#"[{"id": 1, "name": "Site Admin", "slug": "admin", "meta": {"id": 99}}]"#,
        );
        assert_eq!(users.len(), 1); // audit-allow: test
        let expected_user = (
            "1".to_string(),
            "admin".to_string(),
            "Site Admin".to_string(),
        );
        assert_eq!(users.first(), Some(&expected_user)); // audit-allow: test

        let oembed =
            r#"{"author_name":"Jane Doe","author_url":"https:\/\/example.com\/author\/jdoe\/"}"#;
        let parsed = parse_oembed_author(oembed);
        let expected_oembed = (
            "Jane Doe".to_string(),
            "https://example.com/author/jdoe/".to_string(),
            "jdoe".to_string(),
        );
        assert_eq!(parsed, Some(expected_oembed)); // audit-allow: test

        let bob = extract_author_slug("https://example.com/author/bob?lang=en");
        assert_eq!(bob, Some("bob".to_string())); // audit-allow: test
        assert_eq!(extract_author_slug("https://example.com/author/"), None); // audit-allow: test
    }
}
