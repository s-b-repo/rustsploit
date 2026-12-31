use serde_json::{Value, json};

use super::types::{Resource, ResourceContent, ResourceTemplate};

/// Return the list of all resources exposed by this MCP server.
pub fn all_resources() -> Vec<Resource> {
    vec![
        Resource {
            uri: "rustsploit:///modules".into(),
            name: "Module Catalog".into(),
            description: "Full list of available modules with info() metadata where available"
                .into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///workspace".into(),
            name: "Current Workspace".into(),
            description: "Current workspace data including tracked hosts and services".into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///credentials".into(),
            name: "Credentials".into(),
            description:
                "Credential list with secrets fully masked — no prefix is exposed, and this \
                 resource has no reveal gate"
                    .into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///loot".into(),
            name: "Loot Catalog".into(),
            description: "Loot entry metadata (no file content, just index data)".into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///options".into(),
            name: "Global Options".into(),
            description: "Persistent global options (setg key-value pairs)".into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///target".into(),
            name: "Current Target".into(),
            description: "Current global target, size, and subnet status".into(),
            mime_type: "application/json".into(),
        },
        Resource {
            uri: "rustsploit:///status".into(),
            name: "Framework Status".into(),
            description:
                "Summary: module count, workspace name, host count, credential count, loot count"
                    .into(),
            mime_type: "application/json".into(),
        },
    ]
}

/// Return the resource templates exposed by this server. Templates let a
/// client address one module/host without first downloading the whole
/// catalog/workspace — the static `rustsploit:///modules` list is ~700
/// entries and a poor default read for an agent's context budget.
pub fn all_resource_templates() -> Vec<ResourceTemplate> {
    vec![
        ResourceTemplate {
            uri_template: "rustsploit:///module/{path}".into(),
            name: "Module Info".into(),
            description: "Full info for one module by path (category/name): metadata, \
                          capabilities (target_kind), and option keys — same payload as \
                          the module_info tool"
                .into(),
            mime_type: "application/json".into(),
        },
        ResourceTemplate {
            uri_template: "rustsploit:///modules/{category}".into(),
            name: "Modules by Category".into(),
            description: "Module catalog filtered to one category \
                          (exploits, scanners, creds, osint, plugins, post)"
                .into(),
            mime_type: "application/json".into(),
        },
        ResourceTemplate {
            uri_template: "rustsploit:///host/{ip}".into(),
            name: "Workspace Host".into(),
            description: "One tracked host and its services from the current workspace".into(),
            mime_type: "application/json".into(),
        },
    ]
}

/// Read a resource by URI.
///
/// Returns `Ok(None)` for a URI this server does not expose, so the caller can
/// answer with a JSON-RPC `-32002` (resource not found) instead of a successful
/// payload, and `Err` when the resource exists but could not be produced — a
/// serialization failure used to be folded into an empty `"[]"`/`"{}"` and
/// reported as SUCCESS, which is indistinguishable from a store that really is
/// empty.
pub async fn read_resource(uri: &str) -> anyhow::Result<Option<ResourceContent>> {
    let content = match uri {
        "rustsploit:///modules" => Some(read_modules().await?),
        "rustsploit:///workspace" => Some(read_workspace().await?),
        "rustsploit:///credentials" => Some(read_credentials().await?),
        "rustsploit:///loot" => Some(read_loot().await?),
        "rustsploit:///options" => Some(read_options().await?),
        "rustsploit:///target" => Some(read_target().await?),
        "rustsploit:///status" => Some(read_status().await?),
        _ => match read_templated_resource(uri).await? {
            Some(content) => Some(content),
            None => None,
        },
    };
    Ok(content)
}

/// Resolve a `resources/templates/list` URI. Returns `Ok(None)` when the URI
/// matches a template shape but the addressed object does not exist (unknown
/// module/category/host), so the caller still answers `-32002` rather than
/// an empty success payload.
async fn read_templated_resource(uri: &str) -> anyhow::Result<Option<ResourceContent>> {
    if let Some(raw_path) = uri.strip_prefix("rustsploit:///module/") {
        let decoded = percent_decode_segment(raw_path);
        let path = decoded.as_str();
        if path.is_empty() {
            return Ok(None);
        }
        return match super::tools::module_info_value(path) {
            Some(value) => Ok(Some(content_of(uri, &value)?)),
            None => Ok(None),
        };
    }
    if let Some(category) = uri.strip_prefix("rustsploit:///modules/") {
        if !crate::commands::categories().contains(&category) {
            return Ok(None);
        }
        let prefix = format!("{category}/");
        let modules = crate::commands::discover_modules_cached();
        let refs: Vec<&String> = modules.iter().filter(|m| m.starts_with(&prefix)).collect();
        return Ok(Some(content_of(uri, &catalog_value(&refs))?));
    }
    if let Some(raw_ip) = uri.strip_prefix("rustsploit:///host/") {
        let decoded = percent_decode_segment(raw_ip);
        let ip = decoded.trim();
        if ip.is_empty() || ip.contains('/') {
            return Ok(None);
        }
        let normalized = match ip.parse::<std::net::IpAddr>() {
            Ok(addr) => addr.to_string(),
            Err(e) => {
                tracing::trace!("host resource key '{}' is not an IP literal: {e}", ip);
                ip.to_ascii_lowercase()
            }
        };
        let stores = crate::tenant::resolve();
        let data = stores.workspace().get_data().await;
        let host = data.hosts.iter().find(|h| h.ip == normalized);
        return match host {
            Some(host) => {
                let services: Vec<&crate::workspace::ServiceEntry> = data
                    .services
                    .iter()
                    .filter(|s| s.host == normalized)
                    .collect();
                Ok(Some(content_of(
                    uri,
                    &json!({ "host": host, "services": services }),
                )?))
            }
            None => Ok(None),
        };
    }
    Ok(None)
}

/// Percent-decode a resource-template path variable (e.g. `scanners%2Fport_scanner`).
fn percent_decode_segment(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%'
            && let (Some(&b1), Some(&b2)) = (bytes.get(i + 1), bytes.get(i + 2))
            && let (Ok(hi), Ok(lo)) = (hex_digit(b1), hex_digit(b2))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    match String::from_utf8(out) {
        Ok(s) => s,
        Err(e) => {
            tracing::trace!("percent-decoded segment is not valid UTF-8: {e}");
            raw.to_string()
        }
    }
}

fn hex_digit(b: u8) -> Result<u8, ()> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(()),
    }
}

/// Serialize a templated-resource payload under the requested URI (the
/// concrete URI, with the template variable substituted, is what MCP
/// expects back in `ResourceContents.uri`).
fn content_of(uri: &str, value: &Value) -> anyhow::Result<ResourceContent> {
    Ok(ResourceContent {
        uri: uri.to_string(),
        mime_type: "application/json".into(),
        text: serialize_resource(uri, value)?,
    })
}

/// Lean catalog entries for a set of module paths — the shape the static
/// module resources have always returned, plus `default_port`.
fn catalog_value(paths: &[&String]) -> Value {
    let catalog: Vec<Value> = paths
        .iter()
        .map(|path| {
            let info = crate::commands::module_info(path);
            match info {
                Some(i) => json!({
                    "path": path,
                    "name": i.name,
                    "description": i.description,
                    "authors": i.authors,
                    "references": i.references,
                    "disclosure_date": i.disclosure_date,
                    "rank": format!("{}", i.rank),
                    "default_port": i.default_port,
                }),
                None => json!({
                    "path": path,
                }),
            }
        })
        .collect();
    Value::Array(catalog)
}

/// Serialize a resource payload, naming the resource on failure.
///
/// The previous `unwrap_or_else(|e| { "[]".into() })` conversion reported a
/// broken payload as a valid, empty one: an MCP client saw `{"data": []}` with
/// no error and concluded the engagement had no hosts/credentials/modules,
/// while the true cause (a serialization failure) was only a debug log.
fn serialize_resource(uri: &str, value: &impl serde::Serialize) -> anyhow::Result<String> {
    match serde_json::to_string_pretty(value) {
        Ok(text) => Ok(text),
        Err(e) => {
            tracing::warn!("resource {} serialization failed: {}", uri, e);
            Err(anyhow::anyhow!(
                "resource {} could not be serialized: {}",
                uri,
                e
            ))
        }
    }
}

// ===========================================================================
// Individual resource readers
// ===========================================================================

async fn read_modules() -> anyhow::Result<ResourceContent> {
    let modules = crate::commands::discover_modules_cached();
    let refs: Vec<&String> = modules.iter().collect();
    let catalog = catalog_value(&refs);

    let text = serialize_resource("rustsploit:///modules", &catalog)?;

    Ok(ResourceContent {
        uri: "rustsploit:///modules".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_workspace() -> anyhow::Result<ResourceContent> {
    let stores = crate::tenant::resolve();
    let name = stores.workspace().current_name().await;
    let data = stores.workspace().get_data().await;

    let text = serialize_resource(
        "rustsploit:///workspace",
        &json!({
            "workspace": name,
            "hosts": data.hosts,
            "services": data.services,
        }),
    )?;

    Ok(ResourceContent {
        uri: "rustsploit:///workspace".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_credentials() -> anyhow::Result<ResourceContent> {
    let creds = crate::tenant::resolve().cred_store().list().await;

    // Redact secrets exactly like the WS `list_creds` RPC: no prefix at all.
    // The old "first 3 chars + ***" leaked up to 50% of a short password and
    // turned this resource into a credential-stuffing oracle; the WS path masks
    // with a constant and gates the real value behind `reveal=true`, and an MCP
    // client has no reveal channel at all, so nothing is exposed.
    let redacted: Vec<serde_json::Value> = creds
        .iter()
        .map(|c| {
            json!({
                "id": c.id,
                "host": c.host,
                "port": c.port,
                "service": c.service,
                "username": c.username,
                "secret": "********",
                "cred_type": format!("{}", c.cred_type),
                "source_module": c.source_module,
                "timestamp": c.timestamp,
                "valid": c.valid,
            })
        })
        .collect();

    let text = serialize_resource("rustsploit:///credentials", &redacted)?;

    Ok(ResourceContent {
        uri: "rustsploit:///credentials".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_loot() -> anyhow::Result<ResourceContent> {
    let loot = crate::tenant::resolve().loot_store().list().await;

    // Return metadata only (no file content)
    let entries: Vec<serde_json::Value> = loot
        .iter()
        .map(|l| {
            json!({
                "id": l.id,
                "host": l.host,
                "loot_type": l.loot_type,
                "filename": l.filename,
                "description": l.description,
                "source_module": l.source_module,
                "timestamp": l.timestamp,
            })
        })
        .collect();

    let text = serialize_resource("rustsploit:///loot", &entries)?;

    Ok(ResourceContent {
        uri: "rustsploit:///loot".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_options() -> anyhow::Result<ResourceContent> {
    let opts = crate::tenant::resolve().global_options().all().await;

    let text = serialize_resource("rustsploit:///options", &opts)?;

    Ok(ResourceContent {
        uri: "rustsploit:///options".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_target() -> anyhow::Result<ResourceContent> {
    let (target, size, is_subnet) = super::tools::tenant_target_snapshot().await;

    let text = serialize_resource(
        "rustsploit:///target",
        &json!({
            "target": target,
            "size": size,
            "is_subnet": is_subnet,
        }),
    )?;

    Ok(ResourceContent {
        uri: "rustsploit:///target".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_status() -> anyhow::Result<ResourceContent> {
    // Use get_data() for a single lock acquisition instead of separate hosts()/services() calls
    let stores = crate::tenant::resolve();
    let workspace_name = stores.workspace().current_name().await;
    let ws_data = stores.workspace().get_data().await;
    let cred_count = stores.cred_store().list().await.len();
    let loot_count = stores.loot_store().list().await.len();
    let module_count = crate::commands::discover_modules_cached().len();
    let target = stores
        .global_options()
        .get("__target")
        .await
        .filter(|t| !t.trim().is_empty());
    let job_count = stores.job_manager().running_count();

    let text = serialize_resource(
        "rustsploit:///status",
        &json!({
            "module_count": module_count,
            "workspace": workspace_name,
            "host_count": ws_data.hosts.len(),
            "service_count": ws_data.services.len(),
            "credential_count": cred_count,
            "loot_count": loot_count,
            "active_jobs": job_count,
            "target": target,
        }),
    )?;

    Ok(ResourceContent {
        uri: "rustsploit:///status".into(),
        mime_type: "application/json".into(),
        text,
    })
}
