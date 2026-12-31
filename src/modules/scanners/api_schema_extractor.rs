use anyhow::{Context, Result};
use colored::Colorize;
use std::time::Duration;

use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{build_http_client, cfg_prompt_int_range};

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "API Schema Extractor".into(),
        description: "Parses OpenAPI/Swagger/GraphQL schemas from discovered endpoints \
            and auto-generates test requests for every documented path."
            .into(),
        authors: vec!["rustsploit contributors".into()],
        references: vec!["https://swagger.io/specification/".into()],
        disclosure_date: None,
        rank: ModuleRank::Great,
        default_port: Some(443),
    }
}

const API_SCHEMA_PATHS: &[&str] = &[
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/swagger-ui.html",
    "/api/swagger.json",
    "/api/openapi.json",
    "/docs/api",
    "/.well-known/openid-configuration",
];

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("requires single-host target")?;
    let timeout_secs = cfg_prompt_int_range("timeout", "Timeout (seconds)", 10, 1, 30).await?;
    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }
    let timeout = Duration::from_secs(u64::try_from(timeout_secs).unwrap_or(10));
    let client = build_http_client(timeout).context("build http client")?;
    let lowered = target.trim().to_ascii_lowercase();
    let base_url = if lowered.starts_with("http://") || lowered.starts_with("https://") {
        target.trim().trim_end_matches('/').to_string()
    } else {
        let (host, port) = crate::utils::creds_helper::parse_host_port(target, 443)?;
        let scheme = crate::utils::exploit_helper::scheme_for(port);
        crate::utils::sanitize::build_base_url(scheme, &host, port)
    };
    let mut outcome = ModuleOutcome::ok();
    let mut found_schemas: Vec<String> = Vec::new();

    crate::mprintln!(
        "{}",
        format!("[*] API Schema Discovery: {}", base_url)
            .cyan()
            .bold()
    );

    for path in API_SCHEMA_PATHS {
        if ctx.is_cancelled() {
            break;
        }
        ctx.rate_limit(target).await;
        let url = format!("{}{}", base_url, path);
        match tokio::time::timeout(timeout, client.get(&url).send()).await {
            Ok(Ok(resp)) => {
                if !resp.status().is_success() {
                    continue;
                }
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
                if body.contains("\"swagger\"")
                    || body.contains("\"openapi\"")
                    || body.contains("\"paths\"")
                {
                    crate::mprintln!(
                        "{}",
                        format!("[+] API schema found at {} ({} bytes)", path, body.len())
                            .green()
                            .bold()
                    );
                    found_schemas.push(path.to_string());
                    // Extract endpoint paths from JSON
                    match serde_json::from_str::<serde_json::Value>(&body) {
                        Ok(json) => {
                            if let Some(paths) = json.get("paths")
                                && let Some(paths_obj) = paths.as_object()
                            {
                                crate::mprintln!(
                                    "{}",
                                    format!("  [*] {} documented endpoints:", paths_obj.len())
                                        .cyan()
                                );
                                for (endpoint, _) in paths_obj.iter().take(20) {
                                    let safe_endpoint =
                                        crate::utils::sanitize::scrub_stored_text(endpoint);
                                    crate::mprintln!("    - {}", safe_endpoint);
                                }
                            }
                        }
                        Err(e) => {
                            tracing::trace!(
                                "API schema at {} is not JSON (may be YAML): {e}",
                                path
                            );
                        }
                    }
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: format!("API schema at {} ({} bytes)", url, body.len()),
                        data: Some(
                            serde_json::json!({"host": target, "path": path, "bytes": body.len()}),
                        ),
                    });
                } else if body.contains("openid-configuration")
                    || (*path == "/.well-known/openid-configuration"
                        && body.contains("\"issuer\"")
                        && (body.contains("\"authorization_endpoint\"")
                            || body.contains("\"jwks_uri\"")
                            || body.contains("\"token_endpoint\"")))
                {
                    crate::mprintln!("{}", format!("[+] OIDC discovery at {}", path).green());
                    found_schemas.push(url.clone());
                    outcome.findings.push(Finding {
                        target: target.to_string(),
                        kind: FindingKind::Note,
                        message: format!("OIDC discovery at {}", url),
                        data: Some(serde_json::json!({"host": target, "type": "oidc"})),
                    });
                }
            }
            e => {
                tracing::trace!("probe timed out or connection failed: {:?}", e);
            }
        }
    }
    crate::mprintln!(
        "{}",
        format!("  Found {} schema(s).", found_schemas.len()).green()
    );
    Ok(outcome)
}
crate::register_native_module!(
    crate::module::Category::Scanners,
    "api_schema_extractor",
    native
);
