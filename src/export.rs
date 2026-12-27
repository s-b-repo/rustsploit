use std::io::Write;

use anyhow::{Context, Result};
use colored::Colorize;
use serde::Serialize;

/// Write data to a file, rejecting symlinks atomically with O_NOFOLLOW.
fn safe_write(path: &str, data: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Owner-only (0o600): the export aggregates every credential secret in
        // cleartext plus hosts/loot, so it must never be created world-readable
        // — matching the cred/loot/workspace stores which all write 0o600.
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .context(format!("Failed to open '{}' (symlinks not allowed)", path))?;
        file.write_all(data)
            .context(format!("Failed to write to '{}'", path))?;
        file.flush()?;
        // `mode(0o600)` above only applies at CREATION: a pre-existing 0644
        // export kept its world-readable mode, leaving every exported
        // credential readable by any local user. Tighten explicitly.
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
                crate::meprintln!(
                    "[!] Could not tighten permissions on '{}' to 0600: {e}",
                    path
                );
            }
        }
        file.sync_all()?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data).context(format!("Failed to write to '{}'", path))?;
        Ok(())
    }
}

/// Full engagement data for export.
#[derive(Serialize)]
struct EngagementExport {
    workspace: String,
    exported_at: String,
    hosts: Vec<crate::workspace::HostEntry>,
    services: Vec<crate::workspace::ServiceEntry>,
    credentials: Vec<crate::cred_store::CredEntry>,
    loot: Vec<crate::loot::LootEntry>,
}

/// Gather all engagement data atomically.
/// Workspace data is snapshotted in a single read to avoid mixing data
/// across concurrent workspace switches.
async fn gather_data() -> EngagementExport {
    let s = crate::tenant::resolve();
    let workspace_name = s.workspace().current_name().await;
    let workspace_data = s.workspace().get_data().await;
    EngagementExport {
        workspace: workspace_name,
        exported_at: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        hosts: workspace_data.hosts,
        services: workspace_data.services,
        credentials: s.cred_store().list().await,
        loot: s.loot_store().list().await,
    }
}

/// Return engagement data as a JSON string.
pub async fn export_json_string() -> Result<String> {
    let data = gather_data().await;
    serde_json::to_string_pretty(&data).context("Failed to serialize engagement data")
}

/// Export all engagement data to a JSON file.
pub async fn export_json(path: &str) -> Result<()> {
    validate_export_path(path)?;
    let json = export_json_string().await?;
    safe_write(path, json.as_bytes())?;
    crate::mprintln!("{}", format!("[+] Exported JSON to '{}'", path).green());
    Ok(())
}

/// Return engagement data as a CSV string.
pub async fn export_csv_string() -> Result<String> {
    let data = gather_data().await;
    let mut output = String::new();

    output.push_str("# Hosts\n");
    output.push_str("ip,hostname,os_guess,first_seen,last_seen,notes_count\n");
    for h in &data.hosts {
        output.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_escape(&h.ip),
            csv_escape(h.hostname.as_deref().unwrap_or("")),
            csv_escape(h.os_guess.as_deref().unwrap_or("")),
            csv_escape(&h.first_seen),
            csv_escape(&h.last_seen),
            h.notes.len()
        ));
    }
    output.push('\n');

    output.push_str("# Services\n");
    output.push_str("host,port,protocol,service,version\n");
    for s in &data.services {
        output.push_str(&format!(
            "{},{},{},{},{}\n",
            csv_escape(&s.host),
            s.port,
            csv_escape(&s.protocol),
            csv_escape(&s.service_name),
            csv_escape(s.version.as_deref().unwrap_or(""))
        ));
    }
    output.push('\n');

    output.push_str("# Credentials\n");
    output.push_str("id,host,port,service,username,secret,type,source,valid\n");
    for c in &data.credentials {
        output.push_str(&format!(
            "{},{},{},{},{},{},{},{},{}\n",
            csv_escape(&c.id),
            csv_escape(&c.host),
            c.port,
            csv_escape(&c.service),
            csv_escape(&c.username),
            csv_escape(&c.secret),
            c.cred_type,
            csv_escape(&c.source_module),
            c.valid
        ));
    }
    output.push('\n');

    output.push_str("# Loot\n");
    output.push_str("id,host,type,description,filename,source\n");
    for l in &data.loot {
        output.push_str(&format!(
            "{},{},{},{},{},{}\n",
            csv_escape(&l.id),
            csv_escape(&l.host),
            csv_escape(&l.loot_type),
            csv_escape(&l.description),
            csv_escape(&l.filename),
            csv_escape(&l.source_module)
        ));
    }

    Ok(output)
}

/// Export engagement data to a CSV file.
pub async fn export_csv(path: &str) -> Result<()> {
    validate_export_path(path)?;
    let output = export_csv_string().await?;
    safe_write(path, output.as_bytes())?;
    crate::mprintln!("{}", format!("[+] Exported CSV to '{}'", path).green());
    Ok(())
}

/// Return a human-readable summary report as a string.
pub async fn export_summary_string() -> Result<String> {
    let data = gather_data().await;
    let mut report = String::new();

    report.push_str("============================================================\n");
    report.push_str("                 RustSploit Engagement Report\n");
    report.push_str("============================================================\n\n");
    report.push_str(&format!("Workspace: {}\n", data.workspace));
    report.push_str(&format!("Generated: {}\n\n", data.exported_at));

    report.push_str("--- Summary ---\n");
    report.push_str(&format!("Hosts discovered:     {}\n", data.hosts.len()));
    report.push_str(&format!("Services found:       {}\n", data.services.len()));
    report.push_str(&format!(
        "Credentials obtained: {}\n",
        data.credentials.len()
    ));
    report.push_str(&format!("Loot collected:       {}\n\n", data.loot.len()));

    if !data.hosts.is_empty() {
        report.push_str("--- Hosts ---\n");
        for h in &data.hosts {
            report.push_str(&format!(
                "  {} ({})\n",
                h.ip,
                h.hostname.as_deref().unwrap_or("unknown")
            ));
            if let Some(ref os) = h.os_guess {
                report.push_str(&format!("    OS: {}\n", os));
            }
            if !h.notes.is_empty() {
                report.push_str("    Notes:\n");
                for note in &h.notes {
                    report.push_str(&format!("      - {}\n", note));
                }
            }
        }
        report.push('\n');
    }
    if !data.services.is_empty() {
        report.push_str("--- Services ---\n");
        for s in &data.services {
            report.push_str(&format!(
                "  {}:{}/{} - {} {}\n",
                s.host,
                s.port,
                s.protocol,
                s.service_name,
                s.version.as_deref().unwrap_or("")
            ));
        }
        report.push('\n');
    }
    if !data.credentials.is_empty() {
        report.push_str("--- Credentials ---\n");
        for c in &data.credentials {
            report.push_str(&format!(
                "  {}@{}:{} ({}) - {} [{}]\n",
                c.username,
                c.host,
                c.port,
                c.service,
                c.cred_type,
                if c.valid { "valid" } else { "invalid" }
            ));
        }
        report.push('\n');
    }
    if !data.loot.is_empty() {
        report.push_str("--- Loot ---\n");
        for l in &data.loot {
            report.push_str(&format!(
                "  [{}] {} from {} - {}\n",
                l.loot_type, l.filename, l.host, l.description
            ));
        }
        report.push('\n');
    }
    report.push_str("============================================================\n");
    report.push_str("Generated by RustSploit (https://github.com/thekiaboys/rustsploit)\n");
    Ok(report)
}

/// Export a human-readable summary report to a file.
pub async fn export_summary(path: &str) -> Result<()> {
    validate_export_path(path)?;
    let report = export_summary_string().await?;
    safe_write(path, report.as_bytes())?;
    crate::mprintln!(
        "{}",
        format!("[+] Exported summary report to '{}'", path).green()
    );
    Ok(())
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Split a host note shaped like `"[module/path] message"` into
/// `(Some("module/path"), "message")`, falling back to `(None, note)`.
fn split_note_module(note: &str) -> (Option<&str>, &str) {
    if let Some(after_open) = note.strip_prefix('[')
        && let Some((module, rest)) = after_open.split_once(']')
    {
        let module = module.trim();
        let message = rest.trim();
        if !module.is_empty() && !message.is_empty() {
            return (Some(module), message);
        }
    }
    (None, note)
}

fn render_html(data: &EngagementExport) -> String {
    let total_notes: usize = data.hosts.iter().map(|h| h.notes.len()).sum();
    let mut out = String::new();
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\n");
    out.push_str("<title>RustSploit Engagement Report — ");
    out.push_str(&html_escape(&data.workspace));
    out.push_str("</title>\n");
    out.push_str("<style>\n");
    out.push_str(":root{--bg:#f8fafc;--card:#fff;--fg:#0f172a;--muted:#475569;--border:#e2e8f0;--accent:#2563eb;--warn:#b45309;--ok:#15803d;--err:#b91c1c}\n");
    out.push_str("@media(prefers-color-scheme:dark){:root{--bg:#0f172a;--card:#1e293b;--fg:#f1f5f9;--muted:#94a3b8;--border:#334155;--accent:#60a5fa;--warn:#fbbf24;--ok:#4ade80;--err:#f87171}}\n");
    out.push_str("body{font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:var(--fg);margin:0;padding:24px;line-height:1.5}\n");
    out.push_str(".wrap{max-width:1120px;margin:0 auto}h1{margin:0 0 4px}h2{margin:28px 0 10px;border-bottom:1px solid var(--border);padding-bottom:6px}\n");
    out.push_str(".meta{color:var(--muted);font-size:.9rem;margin-bottom:20px}\n");
    out.push_str(".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin:16px 0 24px}\n");
    out.push_str(".card{background:var(--card);border:1px solid var(--border);border-radius:8px;padding:14px}\n");
    out.push_str(".card .num{font-size:1.75rem;font-weight:700;color:var(--accent)}.card .lbl{font-size:.85rem;color:var(--muted)}\n");
    out.push_str("table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--border);border-radius:8px;overflow:hidden;font-size:.92rem}\n");
    out.push_str("th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top;word-break:break-word}\n");
    out.push_str("th{font-weight:600;color:var(--muted);font-size:.82rem;text-transform:uppercase;letter-spacing:.03em}\n");
    out.push_str("tr:last-child td{border-bottom:none}ul{margin:4px 0;padding-left:18px}\n");
    out.push_str(".badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.78rem;font-weight:600;border:1px solid var(--border)}\n");
    out.push_str(".valid{color:var(--ok)}.invalid{color:var(--err)}.note{color:var(--muted);font-size:.85rem}\n");
    out.push_str("footer{margin-top:32px;color:var(--muted);font-size:.82rem}\n");
    out.push_str("</style>\n</head>\n<body>\n<div class=\"wrap\">\n");
    out.push_str("<h1>RustSploit Engagement Report</h1>\n<div class=\"meta\">Workspace: <strong>");
    out.push_str(&html_escape(&data.workspace));
    out.push_str("</strong> &middot; Generated: ");
    out.push_str(&html_escape(&data.exported_at));
    out.push_str("</div>\n");

    out.push_str("<div class=\"cards\">");
    for (lbl, count) in [
        ("Hosts", data.hosts.len()),
        ("Services", data.services.len()),
        ("Credentials (redacted)", data.credentials.len()),
        ("Notes / Findings", total_notes),
        ("Loot Items", data.loot.len()),
    ] {
        out.push_str(&format!(
            "<div class=\"card\"><div class=\"num\">{count}</div><div class=\"lbl\">{}</div></div>",
            html_escape(lbl)
        ));
    }
    out.push_str("</div>\n");

    out.push_str("<h2>Hosts</h2>\n");
    if data.hosts.is_empty() {
        out.push_str("<p class=\"note\">No hosts recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>IP</th><th>Hostname</th><th>OS Guess</th><th>First / Last Seen</th><th>Notes / Findings</th></tr></thead><tbody>\n");
        for h in &data.hosts {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}<br><span class=\"note\">{}</span></td><td>",
                html_escape(&h.ip),
                html_escape(h.hostname.as_deref().unwrap_or("—")),
                html_escape(h.os_guess.as_deref().unwrap_or("—")),
                html_escape(&h.first_seen),
                html_escape(&h.last_seen),
            ));
            if h.notes.is_empty() {
                out.push('—');
            } else {
                out.push_str("<ul>");
                for note in &h.notes {
                    let (module, msg) = split_note_module(note);
                    if let Some(m) = module {
                        out.push_str(&format!(
                            "<li><span class=\"badge\">{}</span> {}</li>",
                            html_escape(m),
                            html_escape(msg)
                        ));
                    } else {
                        out.push_str(&format!("<li>{}</li>", html_escape(note)));
                    }
                }
                out.push_str("</ul>");
            }
            out.push_str("</td></tr>\n");
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Services</h2>\n");
    if data.services.is_empty() {
        out.push_str("<p class=\"note\">No services recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Host</th><th>Port</th><th>Protocol</th><th>Service</th><th>Version</th></tr></thead><tbody>\n");
        for s in &data.services {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                html_escape(&s.host),
                s.port,
                html_escape(&s.protocol),
                html_escape(&s.service_name),
                html_escape(s.version.as_deref().unwrap_or("—")),
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Credentials</h2>\n<p class=\"note\">Secrets are intentionally redacted from HTML reports.</p>\n");
    if data.credentials.is_empty() {
        out.push_str("<p class=\"note\">No credentials recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Host</th><th>Service</th><th>Username</th><th>Type</th><th>Source</th><th>Status</th></tr></thead><tbody>\n");
        for c in &data.credentials {
            let status_cls = if c.valid { "valid" } else { "invalid" };
            let status_txt = if c.valid { "valid" } else { "invalid" };
            out.push_str(&format!(
                "<tr><td><code>{}:{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><span class=\"badge {status_cls}\">{status_txt}</span></td></tr>\n",
                html_escape(&c.host),
                c.port,
                html_escape(&c.service),
                html_escape(&c.username),
                html_escape(&c.cred_type.to_string()),
                html_escape(&c.source_module),
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str("<h2>Loot</h2>\n");
    if data.loot.is_empty() {
        out.push_str("<p class=\"note\">No loot recorded.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Host</th><th>Type</th><th>Filename</th><th>Description</th><th>Source</th></tr></thead><tbody>\n");
        for l in &data.loot {
            out.push_str(&format!(
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                html_escape(&l.host),
                html_escape(&l.loot_type),
                html_escape(&l.filename),
                html_escape(&l.description),
                html_escape(&l.source_module),
            ));
        }
        out.push_str("</tbody></table>\n");
    }

    out.push_str(&format!(
        "<footer>Generated by RustSploit v{}</footer>\n</div>\n</body>\n</html>\n",
        html_escape(env!("CARGO_PKG_VERSION"))
    ));
    out
}

/// Return engagement data as a self-contained HTML report (secrets redacted).
pub async fn export_html_string() -> Result<String> {
    let data = gather_data().await;
    Ok(render_html(&data))
}

/// Export engagement data as a self-contained HTML report (secrets redacted).
pub async fn export_html(path: &str) -> Result<()> {
    validate_export_path(path)?;
    let html = export_html_string().await?;
    safe_write(path, html.as_bytes())?;
    crate::mprintln!("{}", format!("[+] Exported HTML report to '{}'", path).green());
    Ok(())
}

fn render_sarif(data: &EngagementExport) -> Result<String> {
    let mut results: Vec<serde_json::Value> = Vec::new();

    for h in &data.hosts {
        for note in &h.notes {
            let (module, message) = split_note_module(note);
            let mut props = serde_json::Map::new();
            props.insert(
                "workspace".to_string(),
                serde_json::Value::String(data.workspace.clone()),
            );
            props.insert("host".to_string(), serde_json::Value::String(h.ip.clone()));
            if let Some(m) = module {
                props.insert(
                    "module".to_string(),
                    serde_json::Value::String(m.to_string()),
                );
            }
            if let Some(ref hostname) = h.hostname {
                props.insert(
                    "hostname".to_string(),
                    serde_json::Value::String(hostname.clone()),
                );
            }
            results.push(serde_json::json!({
                "ruleId": "RSF-NOTE-001",
                "level": "note",
                "message": { "text": message },
                "locations": [{
                    "logicalLocations": [{
                        "name": h.ip,
                        "fullyQualifiedName": match module {
                            Some(m) => format!("{}:{}", h.ip, m),
                            None => h.ip.clone(),
                        },
                        "kind": "host"
                    }]
                }],
                "properties": props
            }));
        }
    }

    for s in &data.services {
        let ver = s.version.as_deref().unwrap_or("");
        let msg = if ver.is_empty() {
            format!(
                "Service {}/{}: {}",
                s.port, s.protocol, s.service_name
            )
        } else {
            format!(
                "Service {}/{}: {} ({})",
                s.port, s.protocol, s.service_name, ver
            )
        };
        results.push(serde_json::json!({
            "ruleId": "RSF-SVC-001",
            "level": "note",
            "message": { "text": msg },
            "locations": [{
                "logicalLocations": [{
                    "name": format!("{}:{}/{}", s.host, s.port, s.protocol),
                    "kind": "service"
                }]
            }],
            "properties": {
                "workspace": data.workspace,
                "host": s.host,
                "port": s.port,
                "protocol": s.protocol,
                "service": s.service_name,
                "version": s.version,
                "first_seen": s.first_seen
            }
        }));
    }

    // Secrets are intentionally omitted from SARIF output because SARIF files
    // are routinely uploaded to CI / code-scanning dashboards.
    for c in &data.credentials {
        let status = if c.valid { "valid" } else { "invalid" };
        results.push(serde_json::json!({
            "ruleId": "RSF-CRED-001",
            "level": "warning",
            "message": {
                "text": format!(
                    "Credential recorded for {}@{}:{} ({}, {}, {}; secret redacted)",
                    c.username, c.host, c.port, c.service, c.cred_type, status
                )
            },
            "locations": [{
                "logicalLocations": [{
                    "name": format!("{}:{}", c.host, c.port),
                    "fullyQualifiedName": format!("{}:{}:{}", c.host, c.port, c.service),
                    "kind": "credential"
                }]
            }],
            "properties": {
                "workspace": data.workspace,
                "id": c.id,
                "host": c.host,
                "port": c.port,
                "service": c.service,
                "username": c.username,
                "cred_type": c.cred_type.to_string(),
                "source_module": c.source_module,
                "timestamp": c.timestamp,
                "valid": c.valid,
                "secret_redacted": true
            }
        }));
    }

    for l in &data.loot {
        results.push(serde_json::json!({
            "ruleId": "RSF-LOOT-001",
            "level": "note",
            "message": {
                "text": format!("[{}] {} from {} — {}", l.loot_type, l.filename, l.host, l.description)
            },
            "locations": [{
                "logicalLocations": [{
                    "name": l.host,
                    "fullyQualifiedName": format!("{}:{}", l.host, l.filename),
                    "kind": "loot"
                }]
            }],
            "properties": {
                "workspace": data.workspace,
                "id": l.id,
                "host": l.host,
                "loot_type": l.loot_type,
                "filename": l.filename,
                "source_module": l.source_module,
                "timestamp": l.timestamp
            }
        }));
    }

    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "RustSploit",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/thekiaboys/rustsploit",
                    "rules": [
                        {
                            "id": "RSF-NOTE-001",
                            "name": "HostObservation",
                            "shortDescription": { "text": "Host note or module finding" },
                            "defaultConfiguration": { "level": "note" }
                        },
                        {
                            "id": "RSF-SVC-001",
                            "name": "DiscoveredService",
                            "shortDescription": { "text": "Discovered network service" },
                            "defaultConfiguration": { "level": "note" }
                        },
                        {
                            "id": "RSF-CRED-001",
                            "name": "RecordedCredential",
                            "shortDescription": { "text": "Recorded credential entry (secret redacted)" },
                            "defaultConfiguration": { "level": "warning" }
                        },
                        {
                            "id": "RSF-LOOT-001",
                            "name": "CollectedLoot",
                            "shortDescription": { "text": "Collected engagement loot metadata" },
                            "defaultConfiguration": { "level": "note" }
                        }
                    ]
                }
            },
            "properties": {
                "workspace": data.workspace,
                "exported_at": data.exported_at
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).context("Failed to serialize SARIF report")
}

/// Return engagement data as a SARIF v2.1.0 JSON report (secrets redacted).
pub async fn export_sarif_string() -> Result<String> {
    let data = gather_data().await;
    render_sarif(&data)
}

/// Export engagement data as a SARIF v2.1.0 JSON report (secrets redacted).
pub async fn export_sarif(path: &str) -> Result<()> {
    validate_export_path(path)?;
    let sarif = export_sarif_string().await?;
    safe_write(path, sarif.as_bytes())?;
    crate::mprintln!(
        "{}",
        format!("[+] Exported SARIF report to '{}'", path).green()
    );
    Ok(())
}

fn csv_escape(s: &str) -> String {
    let mut val = s.to_string();
    // Spreadsheets trim leading whitespace before evaluating a cell, so check
    // the first *non-whitespace* char — otherwise " =cmd|'/c calc'!A1" (note
    // the leading space) slips past a naive `starts_with('=')` guard.
    let needs_formula_guard = val
        .trim_start()
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '@' | '-' | '\t' | '\r'));
    if needs_formula_guard {
        val = format!("'{}", val);
    }
    // CR must force quoting too: a bare `\r` (or `\r\n`) inside a field is
    // treated as a row terminator by many CSV readers, letting a crafted
    // field inject a whole extra row (row injection) into the export.
    if needs_formula_guard
        || val.contains(',')
        || val.contains('"')
        || val.contains('\n')
        || val.contains('\r')
    {
        format!("\"{}\"", val.replace('"', "\"\""))
    } else {
        val
    }
}

#[cfg(test)]
mod tests {
    use super::{EngagementExport, csv_escape, html_escape, render_html, render_sarif, split_note_module};

    fn check(cond: bool, what: &str) -> anyhow::Result<()> {
        if cond {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", what))
        }
    }

    fn sample_export() -> EngagementExport {
        EngagementExport {
            workspace: "ws-<test>".to_string(),
            exported_at: "2026-12-22 12:00:00".to_string(),
            hosts: vec![crate::workspace::HostEntry {
                ip: "10.0.0.5".to_string(),
                hostname: Some("box<script>.local".to_string()),
                os_guess: Some("Linux".to_string()),
                first_seen: "2026-12-22 11:00:00".to_string(),
                last_seen: "2026-12-22 11:30:00".to_string(),
                notes: vec!["[scanners/port_scanner] Open port 22".to_string()],
            }],
            services: vec![crate::workspace::ServiceEntry {
                host: "10.0.0.5".to_string(),
                port: 22,
                protocol: "tcp".to_string(),
                service_name: "ssh".to_string(),
                version: Some("OpenSSH 9.6".to_string()),
                first_seen: "2026-12-22 11:05:00".to_string(),
            }],
            credentials: vec![crate::cred_store::CredEntry {
                id: "c1".to_string(),
                host: "10.0.0.5".to_string(),
                port: 22,
                service: "ssh".to_string(),
                username: "admin".to_string(),
                secret: "SUPER_SECRET_SHOULD_NOT_APPEAR".to_string(),
                cred_type: crate::cred_store::CredType::Password,
                source_module: "test".to_string(),
                timestamp: "2026-12-22 11:10:00".to_string(),
                valid: true,
            }],
            loot: vec![crate::loot::LootEntry {
                id: "l1".to_string(),
                host: "10.0.0.5".to_string(),
                loot_type: "note".to_string(),
                filename: "info.txt".to_string(),
                description: "banner dump".to_string(),
                source_module: "scanners/port_scanner".to_string(),
                timestamp: "2026-12-22 11:15:00".to_string(),
            }],
        }
    }

    #[test]
    fn html_escape_blocks_markup_and_quotes() -> anyhow::Result<()> {
        let escaped = html_escape("<img src=\"x\" onerror='alert(1)'>&");
        check(
            escaped == "&lt;img src=&quot;x&quot; onerror=&#39;alert(1)&#39;&gt;&amp;",
            &format!("unexpected html escape: {escaped}"),
        )
    }

    #[test]
    fn split_note_module_parses_prefix() -> anyhow::Result<()> {
        let (m, msg) = split_note_module("[scanners/http] title=ok");
        check(
            m == Some("scanners/http") && msg == "title=ok",
            "expected module prefix split",
        )?;
        let (m2, msg2) = split_note_module("plain note");
        check(m2.is_none() && msg2 == "plain note", "expected plain fallback")
    }

    #[test]
    fn render_html_escapes_and_redacts_secrets() -> anyhow::Result<()> {
        let html = render_html(&sample_export());
        check(html.contains("ws-&lt;test&gt;"), "workspace should be escaped")?;
        check(
            !html.contains("<script>"),
            "raw script tag must never appear in HTML report",
        )?;
        check(
            !html.contains("SUPER_SECRET_SHOULD_NOT_APPEAR"),
            "credential secret must be redacted from HTML report",
        )
    }

    #[test]
    fn render_sarif_emits_v210_and_redacts_secrets() -> anyhow::Result<()> {
        let sarif_str = render_sarif(&sample_export())?;
        check(
            !sarif_str.contains("SUPER_SECRET_SHOULD_NOT_APPEAR"),
            "credential secret must be redacted from SARIF report",
        )?;
        let parsed: serde_json::Value = serde_json::from_str(&sarif_str)?;
        check(
            parsed.get("version").and_then(|v| v.as_str()) == Some("2.1.0"),
            "SARIF version must be 2.1.0",
        )?;
        let count = parsed
            .get("runs")
            .and_then(|v| v.as_array())
            .and_then(|r| r.first())
            .and_then(|r| r.get("results"))
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(0);
        check(count == 4, &format!("expected 4 SARIF results, got {count}"))
    }

    /// A field carrying CR (alone or as CRLF) is a row-injection vector
    /// unless quoted — most CSV readers treat CR as a line terminator.
    #[test]
    fn csv_escape_quotes_carriage_returns() {
        assert_eq!(csv_escape("a\rb"), "\"a\rb\""); // audit-allow: test
        assert_eq!(csv_escape("a\r\nb"), "\"a\r\nb\""); // audit-allow: test
        assert_eq!(csv_escape("a\nb"), "\"a\nb\""); // audit-allow: test
        // A CR-terminated fake header row must not survive unquoted.
        let escaped = csv_escape("x\r# Credentials\rid,host");
        assert!(escaped.starts_with('"') && escaped.ends_with('"')); // audit-allow: test
    }

    #[test]
    fn csv_escape_existing_behaviour_intact() {
        assert_eq!(csv_escape("plain"), "plain"); // audit-allow: test
        assert_eq!(csv_escape("a,b"), "\"a,b\""); // audit-allow: test
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\""); // audit-allow: test
        // Formula guard: leading whitespace before '=' is still guarded.
        assert_eq!(csv_escape(" =cmd"), "\"' =cmd\""); // audit-allow: test
        assert_eq!(csv_escape("\r=cmd"), "\"'\r=cmd\""); // audit-allow: test
    }
}

pub fn validate_export_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 255 {
        return Err(anyhow::anyhow!(
            "Invalid export path length (max 255 chars)"
        ));
    }
    if path.contains("..") || path.contains('\0') {
        return Err(anyhow::anyhow!("Path traversal not allowed in export path"));
    }
    if path.starts_with('/') || path.starts_with('\\') || path.contains('/') || path.contains('\\')
    {
        return Err(anyhow::anyhow!(
            "Only filenames are allowed for export (no directory separators). Use a relative filename like 'report.json'."
        ));
    }
    if path.starts_with('.') {
        return Err(anyhow::anyhow!("Hidden files not allowed for export"));
    }
    Ok(())
}
