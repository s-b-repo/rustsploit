use serde_json::json;

use super::types::{Resource, ResourceContent};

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

/// Read a resource by URI.
///
/// Returns `Ok(None)` for a URI this server does not expose, so the caller can
/// answer with a JSON-RPC `-32002` (resource not found) instead of a successful
/// payload, and `Err` when the resource exists but could not be produced — a
/// serialization failure used to be folded into an empty `"[]"`/`"{}"` and
/// reported as SUCCESS, which is indistinguishable from a store that really is
/// empty.
pub async fn read_resource(uri: &str) -> Result<Option<ResourceContent>, String> {
    let content = match uri {
        "rustsploit:///modules" => Some(read_modules().await?),
        "rustsploit:///workspace" => Some(read_workspace().await?),
        "rustsploit:///credentials" => Some(read_credentials().await?),
        "rustsploit:///loot" => Some(read_loot().await?),
        "rustsploit:///options" => Some(read_options().await?),
        "rustsploit:///target" => Some(read_target()?),
        "rustsploit:///status" => Some(read_status().await?),
        _ => None,
    };
    Ok(content)
}

/// Serialize a resource payload, naming the resource on failure.
///
/// The previous `unwrap_or_else(|e| { "[]".into() })` conversion reported a
/// broken payload as a valid, empty one: an MCP client saw `{"data": []}` with
/// no error and concluded the engagement had no hosts/credentials/modules,
/// while the true cause (a serialization failure) was only a debug log.
fn serialize_resource(uri: &str, value: &impl serde::Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|e| {
        tracing::warn!("resource {} serialization failed: {}", uri, e);
        format!("resource {} could not be serialized: {}", uri, e)
    })
}

// ===========================================================================
// Individual resource readers
// ===========================================================================

async fn read_modules() -> Result<ResourceContent, String> {
    let modules = crate::commands::discover_modules();

    // Build a catalog entry for each module, including info() metadata when available
    let catalog: Vec<serde_json::Value> = modules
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
                }),
                None => json!({
                    "path": path,
                }),
            }
        })
        .collect();

    let text = serialize_resource("rustsploit:///modules", &catalog)?;

    Ok(ResourceContent {
        uri: "rustsploit:///modules".into(),
        mime_type: "application/json".into(),
        text,
    })
}

async fn read_workspace() -> Result<ResourceContent, String> {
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

async fn read_credentials() -> Result<ResourceContent, String> {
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

async fn read_loot() -> Result<ResourceContent, String> {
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

async fn read_options() -> Result<ResourceContent, String> {
    let opts = crate::tenant::resolve().global_options().all().await;

    let text = serialize_resource("rustsploit:///options", &opts)?;

    Ok(ResourceContent {
        uri: "rustsploit:///options".into(),
        mime_type: "application/json".into(),
        text,
    })
}

fn read_target() -> Result<ResourceContent, String> {
    let target = crate::config::GLOBAL_CONFIG.get_target();
    let size = crate::config::GLOBAL_CONFIG.get_target_size();
    let is_subnet = crate::config::GLOBAL_CONFIG.is_subnet();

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

async fn read_status() -> Result<ResourceContent, String> {
    // Use get_data() for a single lock acquisition instead of separate hosts()/services() calls
    let stores = crate::tenant::resolve();
    let workspace_name = stores.workspace().current_name().await;
    let ws_data = stores.workspace().get_data().await;
    let cred_count = stores.cred_store().list().await.len();
    let loot_count = stores.loot_store().list().await.len();
    let module_count = crate::commands::discover_modules().len();
    let target = crate::config::GLOBAL_CONFIG.get_target();
    let job_count = stores.job_manager().list().len();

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
