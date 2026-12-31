use crate::module::{Finding, FindingKind, ModuleCtx, ModuleOutcome};
use crate::module_info::{ModuleInfo, ModuleRank};
use crate::utils::{cfg_prompt_default, cfg_prompt_required, normalize_target};
use anyhow::Context;
use anyhow::Result;
use colored::Colorize;
use std::time::Duration;

pub(crate) fn info() -> ModuleInfo {
    ModuleInfo {
        name: "Vulnerability Checker".to_string(),
        description:
            "Runs fingerprint probes against a target to identify vulnerable products/services.\n\
                       Covers all exploit modules with built-in detection signatures.\n\
                       Usage: use scanners/vuln_checker → set target → run"
                .to_string(),
        authors: vec!["RustSploit Team".to_string()],
        references: vec![],
        disclosure_date: None,
        rank: ModuleRank::Excellent,
        default_port: None,
    }
}

pub(crate) async fn run(ctx: &ModuleCtx) -> Result<ModuleOutcome> {
    let target = ctx
        .target
        .as_single()
        .context("module requires a single-host target")?;
    if !crate::utils::is_batch_mode() {
        print_banner();
    }

    let raw = if target.is_empty() {
        cfg_prompt_required("target", "Target IP/hostname").await?
    } else {
        target.to_string()
    };

    let filter = cfg_prompt_default("filter", "Module filter (blank = all)", "").await?;
    let show_all_str = cfg_prompt_default("show_all", "Show not-vulnerable results? (y/n)", "n")
        .await?
        .to_lowercase();

    if ctx.prompt_only {
        return Ok(ModuleOutcome::ok());
    }

    let target = normalize_target(&raw)?;
    let show_all = matches!(show_all_str.as_str(), "y" | "yes" | "true");

    let probes = build_probe_registry();
    let filter_lower = filter.to_lowercase();
    let filtered: Vec<&Probe> = probes
        .iter()
        .filter(|p| filter_lower.is_empty() || p.module.to_lowercase().contains(&filter_lower))
        .collect();

    let total = filtered.len();
    crate::mprintln!(
        "{} Running {} probes against {}...",
        "[*]".cyan(),
        total,
        target
    );
    crate::mprintln!();

    let mut outcome = ModuleOutcome::ok();
    let mut unknown = Vec::new();
    let mut not_vulnerable = 0u32;
    let mut errors = 0u32;
    // Open-port and banner results are collapsed per port instead of emitting
    // one note per CVE probe that shares the port (dozens of low-signal
    // findings for any host with 443/80/5900 open).
    let mut open_ports: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    let mut open_port_modules: std::collections::BTreeMap<u16, Vec<&'static str>> =
        std::collections::BTreeMap::new();
    let mut banner_hits: std::collections::BTreeMap<(u16, &'static str), Vec<&'static str>> =
        std::collections::BTreeMap::new();
    let mut banner_samples: std::collections::BTreeMap<(u16, &'static str), String> =
        std::collections::BTreeMap::new();

    let http_client = match crate::utils::build_http_client(Duration::from_secs(5)) {
        Ok(c) => Some(c),
        Err(e) => {
            tracing::debug!("failed to build HTTP client for vuln checks: {e}");
            None
        }
    };

    for (i, probe) in filtered.iter().enumerate() {
        if ctx.cancel.is_cancelled() || crate::context::is_cancelled() {
            break;
        }
        if (i + 1) % 10 == 0 || i + 1 == total {
            crate::mprintln!("{} [{}/{}] ...", "[*]".blue(), i + 1, total);
        }

        // Throttle the ~200-probe burst per host through the framework's
        // hierarchical rate limiter (global → per-module → per-target).
        ctx.rate_limit(&target).await;
        let result = run_probe(probe, &target, http_client.as_ref()).await;

        match &result {
            ProbeResult::OpenPort(port) => {
                open_ports.insert(*port);
                open_port_modules
                    .entry(*port)
                    .or_default()
                    .push(probe.module);
            }
            ProbeResult::BannerMatch {
                port,
                marker,
                banner,
            } => {
                banner_hits
                    .entry((*port, *marker))
                    .or_default()
                    .push(probe.module);
                // Keep the banner for the (single) aggregated note below.
                banner_samples.insert((*port, *marker), banner.clone());
            }
            ProbeResult::Unknown(msg) => {
                crate::mprintln!("{} {} — {}", "[?]".yellow(), probe.module, msg);
                // The vuln-checker doesn't know which port/service the probe
                // hit (probes are CVE-grouped), so we surface the finding as a
                // ServiceDetected with port 0 and the module path as service.
                crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
                    host: target.to_string(),
                    port: 0,
                    service: format!("vuln:{}", probe.module),
                    version: Some(msg.clone()),
                });
                unknown.push((probe.module.to_string(), msg.clone()));
                outcome = outcome.with(Finding {
                    target: target.to_string(),
                    kind: FindingKind::Note,
                    message: format!("{} — {}", probe.module, msg),
                    data: Some(serde_json::json!({
                        "module": probe.module,
                        "status": "detected/possible",
                        "detail": msg,
                    })),
                });
            }
            ProbeResult::NotVulnerable(msg) => {
                not_vulnerable += 1;
                if show_all {
                    crate::mprintln!("{} {} — {}", "[-]".dimmed(), probe.module, msg);
                }
            }
            ProbeResult::Error(msg) => {
                errors += 1;
                if show_all {
                    crate::mprintln!("{} {} — {}", "[!]".red(), probe.module, msg);
                }
            }
        }
    }

    // One aggregated note per bare open port (positive: TCP connect succeeded;
    // explicitly NOT a service/version confirmation).
    if !open_ports.is_empty() {
        let ports_csv: Vec<String> = open_ports.iter().map(|p| p.to_string()).collect();
        let module_count: usize = open_port_modules.values().map(|v| v.len()).sum();
        crate::mprintln!(
            "{} Open TCP port(s) at {}: {} ({} probe(s) matched port-open only)",
            "[?]".yellow(),
            target,
            ports_csv.join(", "),
            module_count
        );
        crate::events::emit(crate::events::ModuleEvent::ServiceDetected {
            host: target.to_string(),
            port: 0,
            service: "vuln:open-tcp-ports".to_string(),
            version: Some(ports_csv.join(",")),
        });
        outcome = outcome.with(Finding {
            target: target.to_string(),
            kind: FindingKind::Note,
            message: format!(
                "Open TCP port(s) detected at {}: {} — port-open only, NO service/version confirmation ({} port-open probes collapsed); run the individual exploit modules to verify",
                target,
                ports_csv.join(", "),
                module_count
            ),
            data: Some(serde_json::json!({
                "open_ports": ports_csv,
                "probes_by_port": open_port_modules,
                "status": "port-open-only",
            })),
        });
    }

    // One aggregated note per (port, banner-marker) fingerprint: the banner is
    // positive evidence the SERVICE is present; the list records which CVE
    // probes matched it.
    for ((port, marker), modules) in &banner_hits {
        let sample = match banner_samples.get(&(*port, *marker)) {
            Some(s) => s.clone(),
            None => String::new(),
        };
        let host_port = crate::utils::network::format_host_port(&target, *port);
        crate::mprintln!(
            "{} '{}' banner at {} — {} probe module(s) fingerprinted",
            "[?]".yellow(),
            marker,
            host_port,
            modules.len()
        );
        outcome = outcome.with(Finding {
            target: target.to_string(),
            kind: FindingKind::Note,
            message: format!(
                "Service '{}' banner observed at {} (fingerprint only; {} matching probe modules)",
                marker,
                host_port,
                modules.len()
            ),
            data: Some(serde_json::json!({
                "port": port,
                "marker": marker,
                "banner": sample,
                "modules": modules,
                "status": "service-fingerprint",
            })),
        });
    }

    crate::mprintln!();
    crate::mprintln!("{}", "═══════════════════════════════════════════".cyan());
    crate::mprintln!("{} Scan Summary for {}", "[*]".cyan(), target);
    crate::mprintln!("{}", "═══════════════════════════════════════════".cyan());
    crate::mprintln!();

    if !unknown.is_empty() {
        crate::mprintln!("{} Detected / Possible ({})", "[?]".yellow(), unknown.len());
        for (path, msg) in &unknown {
            crate::mprintln!("    {} — {}", path.yellow(), msg);
        }
        crate::mprintln!();
    }

    crate::mprintln!("  {} not vulnerable, {} errors", not_vulnerable, errors);
    crate::mprintln!();

    Ok(outcome)
}

// ─── Probe types ───────────────────────────────────────────────────────────

enum ProbeType {
    Http {
        scheme: &'static str,
        port: u16,
        path: &'static str,
        markers: &'static [&'static str],
    },
    Tcp {
        port: u16,
    },
    TcpBanner {
        port: u16,
        marker: &'static str,
    },
    Skip,
}

struct Probe {
    module: &'static str,
    probe: ProbeType,
}

/// Per-probe classification used only to build this scanner's summary. The
/// framework-wide `check` verdict type was removed (this is an exploitation
/// framework, not a check-results one); the vuln-checker keeps its own local
/// four-way classification purely for its report.
enum ProbeResult {
    /// A product/service fingerprint matched. This scanner only fingerprints,
    /// so a match is "present / possibly affected" — never a confirmed
    /// exploit. Confirmation is the job of the corresponding exploit module.
    Unknown(String),
    /// A bare TCP connect succeeded — the port is open, nothing more is known.
    /// Collapsed per port by the caller instead of one note per CVE probe.
    OpenPort(u16),
    /// A service banner was read and matched the probe's marker (positive
    /// service fingerprint). Collapsed per (port, marker) by the caller.
    BannerMatch {
        port: u16,
        marker: &'static str,
        banner: String,
    },
    NotVulnerable(String),
    Error(String),
}

async fn run_probe(probe: &Probe, target: &str, client: Option<&reqwest::Client>) -> ProbeResult {
    match &probe.probe {
        ProbeType::Http {
            scheme,
            port,
            path,
            markers,
        } => {
            let client = match client {
                Some(c) => c,
                None => return ProbeResult::Error("no HTTP client".into()),
            };
            let base = crate::utils::sanitize::build_base_url(scheme, target, *port);
            let url = format!("{}{}", base, path);
            match client.get(&url).send().await {
                Ok(resp) => {
                    let server = crate::utils::network::header_string(resp.headers(), "server")
                        .to_lowercase();
                    let powered_by =
                        crate::utils::network::header_string(resp.headers(), "x-powered-by")
                            .to_lowercase();
                    let set_cookies = resp
                        .headers()
                        .get_all("set-cookie")
                        .iter()
                        .filter_map(|v| match v.to_str() {
                            Ok(s) => Some(s),
                            Err(e) => {
                                tracing::trace!("non-UTF-8 set-cookie header at {}: {}", base, e);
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
                        Ok(b) => b.to_lowercase(),
                        // A body-read failure must not be indistinguishable from
                        // "no markers present" — report it as a probe error.
                        Err(e) => {
                            return ProbeResult::Error(format!(
                                "body decode failed at {}: {e}",
                                base
                            ));
                        }
                    };
                    for &m in *markers {
                        let ml = m.to_lowercase();
                        if body.contains(&ml)
                            || server.contains(&ml)
                            || powered_by.contains(&ml)
                            || set_cookies.contains(&ml)
                        {
                            return ProbeResult::Unknown(format!(
                                "'{}' detected at {} ({})",
                                m, base, probe.module
                            ));
                        }
                    }
                    ProbeResult::NotVulnerable(format!("no markers at {}", base))
                }
                Err(e) => ProbeResult::NotVulnerable(format!("{} not reachable: {e}", base)),
            }
        }
        ProbeType::Tcp { port } => {
            let addr = crate::utils::network::format_host_port(target, *port);
            match crate::utils::network::tcp_connect(&addr, Duration::from_secs(3)).await {
                Ok(_) => ProbeResult::OpenPort(*port),
                Err(e) => ProbeResult::NotVulnerable(format!("{} closed/unreachable: {e}", addr)),
            }
        }
        ProbeType::TcpBanner { port, marker } => {
            let addr = crate::utils::network::format_host_port(target, *port);
            match crate::utils::network::tcp_connect(&addr, Duration::from_secs(3)).await {
                Ok(mut stream) => {
                    let mut buf = [0u8; 512];
                    match tokio::time::timeout(
                        Duration::from_secs(3),
                        tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) if n > 0 => {
                            let banner = match buf.get(..n) {
                                Some(slice) => String::from_utf8_lossy(slice).to_lowercase(),
                                None => String::new(),
                            };
                            if banner.contains(&marker.to_lowercase()) {
                                ProbeResult::BannerMatch {
                                    port: *port,
                                    marker: *marker,
                                    banner: crate::utils::sanitize::scrub_stored_text(
                                        banner.trim(),
                                    ),
                                }
                            } else {
                                ProbeResult::NotVulnerable(format!(
                                    "non-{} service at {}",
                                    marker, addr
                                ))
                            }
                        }
                        Ok(Ok(_)) => ProbeResult::NotVulnerable(format!("no banner at {}", addr)),
                        Ok(Err(e)) => {
                            ProbeResult::Error(format!("banner read failed at {}: {e}", addr))
                        }
                        Err(e) => {
                            ProbeResult::Error(format!("banner read timed out at {}: {e}", addr))
                        }
                    }
                }
                Err(e) => ProbeResult::NotVulnerable(format!("{} closed: {e}", addr)),
            }
        }
        ProbeType::Skip => {
            ProbeResult::NotVulnerable(format!("{}: local-only / payload generator", probe.module))
        }
    }
}

// ─── Probe registry ────────────────────────────────────────────────────────

fn build_probe_registry() -> Vec<Probe> {
    vec![
        // ── SSH ──
        p(
            "exploits/ssh/libssh_auth_bypass_cve_2018_10933",
            tcp_banner(22, "SSH"),
        ),
        p(
            "exploits/ssh/openssh_regresshion_cve_2024_6387",
            tcp_banner(22, "OpenSSH"),
        ),
        p(
            "exploits/ssh/opensshserver_9_8p1race_condition",
            tcp_banner(22, "SSH"),
        ),
        p(
            "exploits/ssh/erlang_otp_ssh_rce_cve_2025_32433",
            tcp_banner(22, "SSH"),
        ),
        p("exploits/ssh/asyncssh_beginauthpass", tcp_banner(22, "SSH")),
        p("exploits/ssh/paramiko_authnonepass", tcp_banner(22, "SSH")),
        p(
            "exploits/ssh/paramiko_unknown_method",
            tcp_banner(22, "SSH"),
        ),
        p("exploits/ssh/sshpwn_auth_passwd", tcp_banner(22, "SSH")),
        p("exploits/ssh/sshpwn_pam", tcp_banner(22, "SSH")),
        p("exploits/ssh/sshpwn_scp_attacks", tcp_banner(22, "SSH")),
        p("exploits/ssh/sshpwn_session", tcp_banner(22, "SSH")),
        p("exploits/ssh/sshpwn_sftp_attacks", tcp_banner(22, "SSH")),
        p("exploits/ssh/libssh2_rogue_server", tcp_banner(22, "SSH")),
        // ── Telnet ──
        p(
            "exploits/telnet/telnet_auth_bypass_cve_2026_24061",
            tcp_banner(23, "login"),
        ),
        // ── FTP ──
        p("exploits/ftp/ftp_bounce_test", tcp_banner(21, "FTP")),
        p(
            "exploits/ftp/pachev_ftp_path_traversal_1_0",
            tcp_banner(21, "FTP"),
        ),
        // ── Crypto ──
        p("exploits/crypto/heartbleed", tcp(443)),
        p("exploits/crypto/geth_dos_cve_2026_22862", tcp(30303)),
        // ── Fortinet ──
        p(
            "exploits/network_infra/fortinet/fortigate_rce_cve_2024_21762",
            https("/remote/login", &["Fortinet", "SVPNCOOKIE", "sslvpn"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortimanager_rce_cve_2024_47575",
            https("/", &["FortiManager", "Fortinet"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortios_heap_overflow_cve_2023_27997",
            https("/remote/login", &["Fortinet", "SVPNCOOKIE"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortios_auth_bypass_cve_2022_40684",
            https("/login", &["FortiGate", "FortiOS", "Fortinet"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortios_ssl_vpn_cve_2018_13379",
            https("/remote/login", &["Fortinet", "SVPNCOOKIE", "sslvpn"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortiweb_rce_cve_2021_22123",
            https("/", &["FortiWeb", "Fortinet"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortiweb_sqli_rce_cve_2025_25257",
            https("/fwb/login", &["FortiWeb", "Fortinet"]),
        ),
        p(
            "exploits/network_infra/fortinet/fortisiem_rce_cve_2025_64155",
            tcp(443),
        ),
        p(
            "exploits/network_infra/fortinet/forticloud_sso_auth_bypass_cve_2026_24858",
            https("/", &["FortiCloud", "Fortinet"]),
        ),
        // ── Ivanti ──
        p(
            "exploits/network_infra/ivanti/ivanti_neurons_rce_cve_2025_22460",
            https("/api/now/", &["Ivanti", "Neurons", "ITSM"]),
        ),
        p(
            "exploits/network_infra/ivanti/cve_2025_0282_ivanti_preauth_rce",
            https(
                "/dana-na/auth/url_default/welcome.cgi",
                &["Ivanti", "Pulse Secure"],
            ),
        ),
        p(
            "exploits/network_infra/ivanti/cve_2025_22457_ivanti_ics_rce",
            https(
                "/dana-na/auth/url_default/welcome.cgi",
                &["Ivanti", "Connect Secure"],
            ),
        ),
        p(
            "exploits/network_infra/ivanti/ivanti_epmm_cve_2023_35082",
            https("/mifs/login.jsp", &["MobileIron", "Ivanti"]),
        ),
        p(
            "exploits/network_infra/ivanti/ivanti_ics_auth_bypass_cve_2024_46352",
            https(
                "/dana-na/auth/url_default/welcome.cgi",
                &["Ivanti", "Pulse Secure"],
            ),
        ),
        p(
            "exploits/network_infra/ivanti/ivanti_connect_secure_stack_based_buffer_overflow",
            https(
                "/dana-na/auth/url_default/welcome.cgi",
                &["Ivanti", "Connect Secure"],
            ),
        ),
        // ── VMware ──
        p(
            "exploits/network_infra/vmware/vcenter_rce_cve_2024_37079",
            https("/ui", &["vSphere", "vCenter", "vmware"]),
        ),
        p(
            "exploits/network_infra/vmware/esxi_auth_bypass_cve_2024_37085",
            https("/ui", &["vSphere", "ESXi"]),
        ),
        p(
            "exploits/network_infra/vmware/vcenter_backup_rce",
            https("/ui", &["vSphere", "vCenter"]),
        ),
        p(
            "exploits/network_infra/vmware/vcenter_file_read",
            https("/ui", &["vSphere", "vCenter"]),
        ),
        p(
            "exploits/network_infra/vmware/esxi_vm_escape_check",
            https("/ui", &["vSphere", "ESXi"]),
        ),
        p(
            "exploits/network_infra/vmware/esxi_vsock_client",
            ProbeType::Skip,
        ),
        // ── Palo Alto ──
        p(
            "exploits/routers/palo_alto/panos_authbypass_cve_2025_0108",
            https("/php/login.php", &["Palo Alto", "PAN-OS"]),
        ),
        p(
            "exploits/routers/palo_alto/panos_expedition_rce_cve_2024_9463",
            https("/os/login", &["Expedition", "Palo Alto"]),
        ),
        p(
            "exploits/routers/palo_alto/panos_globalprotect_rce_cve_2024_3400",
            https("/ssl-vpn/hipreport.esp", &["PAN-OS", "GlobalProtect"]),
        ),
        // ── Citrix / SonicWall / HPE / QNAP / Commvault / Kubernetes ──
        p(
            "exploits/network_infra/citrix/cve_2025_5777_citrixbleed2",
            https("/", &["Citrix", "NetScaler"]),
        ),
        p(
            "exploits/network_infra/sonicwall/sonicwall_sslvpn_rce_cve_2025_32820",
            https("/", &["SonicWall", "SonicOS"]),
        ),
        p(
            "exploits/network_infra/hpe/cve_2025_37164_hpe_oneview_rce",
            https("/", &["HPE OneView", "Hewlett"]),
        ),
        p(
            "exploits/network_infra/qnap/qnap_qts_rce_cve_2024_27130",
            https("/", &["QNAP", "QTS"]),
        ),
        p(
            "exploits/network_infra/commvault/cve_2025_34028_commvault_rce",
            https("/", &["Commvault"]),
        ),
        p(
            "exploits/network_infra/kubernetes/cve_2025_1974_ingress_nginx_rce",
            https("/", &["nginx", "ingress"]),
        ),
        // ── Trend Micro ──
        p("exploits/network_infra/trend_micro/cve_2025_5777", tcp(443)),
        p(
            "exploits/network_infra/trend_micro/cve_2025_69258",
            tcp(20001),
        ),
        p(
            "exploits/network_infra/trend_micro/cve_2025_69259",
            tcp(20001),
        ),
        p(
            "exploits/network_infra/trend_micro/cve_2025_69260",
            tcp(20001),
        ),
        // ── Frameworks ──
        p(
            "exploits/frameworks/apache_tomcat/cve_2025_24813_tomcat_put_rce",
            http("/", &["Apache Tomcat", "tomcat"]),
        ),
        p(
            "exploits/frameworks/apache_tomcat/catkiller_cve_2025_31650",
            http("/", &["Apache Tomcat", "tomcat"]),
        ),
        p(
            "exploits/frameworks/apache_camel/cve_2025_27636_camel_header_injection",
            http("/", &["Camel", "Apache"]),
        ),
        p(
            "exploits/frameworks/jenkins/jenkins_cli_rce_cve_2024_23897",
            http_port(8080, "/login", &["Jenkins"]),
        ),
        p(
            "exploits/frameworks/jenkins/jenkins_args4j_rce_cve_2024_23897",
            http_port(8080, "/login", &["Jenkins"]),
        ),
        p(
            "exploits/frameworks/jenkins/jenkins_2_441_lfi",
            http_port(8080, "/login", &["Jenkins"]),
        ),
        p(
            "exploits/frameworks/nginx/nginx_pwner",
            http("/", &["nginx"]),
        ),
        p("exploits/frameworks/mongo/mongobleed", tcp(27017)),
        p(
            "exploits/frameworks/http2/cve_2023_44487_http2_rapid_reset",
            tcp(443),
        ),
        p(
            "exploits/frameworks/php/cve_2024_4577",
            http("/", &["PHP", "php"]),
        ),
        p(
            "exploits/frameworks/php/cve_2025_51373_php_rce",
            http("/", &["PHP", "php"]),
        ),
        p(
            "exploits/frameworks/exim/exim_etrn_sqli_cve_2025_26794",
            tcp_banner(25, "Exim"),
        ),
        p("exploits/frameworks/wsus/wsus_mitm", tcp(8530)),
        // ── Webapps ──
        p(
            "exploits/webapps/craftcms_rce_cve_2025_47726",
            https("/", &["Craft CMS", "craft"]),
        ),
        p(
            "exploits/webapps/craftcms_key_rce_cve_2025_23209",
            https("/", &["Craft CMS", "craft"]),
        ),
        p(
            "exploits/webapps/langflow_rce_cve_2025_3248",
            http_port(7860, "/", &["Langflow"]),
        ),
        p(
            "exploits/webapps/laravel_livewire_rce_cve_2025_47949",
            http("/", &["Laravel", "livewire"]),
        ),
        p(
            "exploits/webapps/sap_netweaver_rce_cve_2025_31324",
            https("/", &["SAP NetWeaver", "SAP"]),
        ),
        p(
            "exploits/webapps/misp_rce_cve_2025_27364",
            https("/", &["MISP"]),
        ),
        p(
            "exploits/webapps/zimbra_sqli_auth_bypass_cve_2025_25064",
            https("/", &["Zimbra"]),
        ),
        p(
            "exploits/webapps/vite_path_traversal_cve_2025_30208",
            http("/", &["Vite"]),
        ),
        p(
            "exploits/webapps/nextjs_middleware_bypass_cve_2025_29927",
            http("/", &["Next.js", "__next"]),
        ),
        p(
            "exploits/webapps/xwiki/cve_2025_24893_xwiki_rce",
            http("/", &["XWiki"]),
        ),
        p(
            "exploits/webapps/flowise/cve_2024_31621",
            http_port(3000, "/", &["Flowise"]),
        ),
        p(
            "exploits/webapps/flowise/cve_2025_59528_flowise_rce",
            http_port(3000, "/", &["Flowise"]),
        ),
        p(
            "exploits/webapps/n8n/n8n_rce_cve_2025_68613",
            http_port(5678, "/", &["n8n"]),
        ),
        p(
            "exploits/webapps/roundcube/roundcube_postauth_rce",
            http("/", &["Roundcube"]),
        ),
        p(
            "exploits/webapps/react/react2shell",
            http("/", &["React", "react"]),
        ),
        p("exploits/webapps/spotube/spotube", http("/", &["Spotube"])),
        p(
            "exploits/webapps/termix/termix_xss_cve_2026_22804",
            http("/", &["Termix"]),
        ),
        p(
            "exploits/webapps/zabbix/zabbix_7_0_0_sql_injection",
            http("/", &["Zabbix"]),
        ),
        p(
            "exploits/webapps/sharepoint/cve_2024_38094",
            https("/", &["SharePoint", "Microsoft"]),
        ),
        p(
            "exploits/webapps/sharepoint/cve_2025_53770_sharepoint_toolpane_rce",
            https("/", &["SharePoint", "Microsoft"]),
        ),
        p(
            "exploits/webapps/wordpress/vitepos_file_upload_cve_2025_13156",
            http("/", &["WordPress", "wp-content"]),
        ),
        p(
            "exploits/webapps/wordpress/wp_bricks_rce_cve_2024_25600",
            http("/", &["WordPress", "wp-content"]),
        ),
        p(
            "exploits/webapps/wordpress/wp_litespeed_rce_cve_2024_28000",
            http("/", &["WordPress", "wp-content"]),
        ),
        p(
            "exploits/webapps/wordpress/wp_royal_elementor_rce_cve_2024_32suspended",
            http("/", &["WordPress", "wp-content"]),
        ),
        p(
            "exploits/webapps/dify/cve_2025_56157_dify_default_creds",
            http_port(3000, "/", &["Dify"]),
        ),
        p(
            "exploits/webapps/mcpjam/mcpjam_prompt_injection_cve_2026_10293",
            http("/", &["MCPJam"]),
        ),
        // ── Routers ──
        p(
            "exploits/routers/ruijie/ruijie_auth_bypass_rce_cve_2023_34644",
            http("/", &["Ruijie"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_reyee_ssrf_cve_2024_48874",
            http("/", &["Ruijie", "Reyee"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_rg_ew_login_bypass_cve_2023_4415",
            http("/login.htm", &["Ruijie"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_rg_ew_password_reset_cve_2023_4169",
            http("/login.htm", &["Ruijie"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_rg_ew_update_version_rce_cve_2021_43164",
            http("/login.htm", &["Ruijie"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_rg_uac_ci_cve_2024_4508",
            http("/", &["Ruijie"]),
        ),
        p(
            "exploits/routers/ruijie/ruijie_rsr_router_ci_cve_2024_31616",
            http("/login.htm", &["Ruijie"]),
        ),
        p(
            "exploits/routers/tplink/tapo_c200_vulns",
            http("/", &["TP-Link", "Tapo"]),
        ),
        p(
            "exploits/routers/tplink/tplink_archer_c2_c20i_rce",
            http("/", &["TP-Link", "Archer"]),
        ),
        p(
            "exploits/routers/tplink/tplink_archer_c9_password_reset",
            http("/", &["TP-Link", "Archer"]),
        ),
        p(
            "exploits/routers/tplink/tplink_archer_rce_cve_2024_53375",
            http("/", &["TP-Link", "Archer"]),
        ),
        p(
            "exploits/routers/tplink/tplink_ax1800_rce_cve_2024_53375",
            http("/", &["TP-Link"]),
        ),
        p(
            "exploits/routers/tplink/tplink_deco_m4_rce",
            http("/", &["TP-Link", "Deco"]),
        ),
        p(
            "exploits/routers/tplink/tplink_tapo_c200",
            https("/", &["TP-Link", "Tapo"]),
        ),
        p(
            "exploits/routers/tplink/tplink_vigi_c385_rce_cve_2026_1457",
            http("/", &["TP-Link", "VIGI"]),
        ),
        p(
            "exploits/routers/tplink/tp_link_vn020_dos",
            http_port(5431, "/", &["TP-Link"]),
        ),
        p(
            "exploits/routers/tplink/tplink_wdr740n_backdoor",
            http("/", &["TP-Link", "WDR740"]),
        ),
        p(
            "exploits/routers/tplink/tplink_wdr740n_path_traversal",
            http("/", &["TP-Link", "WDR740"]),
        ),
        p(
            "exploits/routers/tplink/tplink_wdr842n_configure_disclosure",
            http("/", &["TP-Link", "WDR842"]),
        ),
        p(
            "exploits/routers/tplink/tplink_wr740n_dos",
            http("/", &["TP-Link", "WR740"]),
        ),
        p(
            "exploits/routers/dlink/dlink_dcs_930l_auth_bypass",
            http_port(8080, "/", &["D-Link", "DCS"]),
        ),
        p(
            "exploits/routers/ubiquiti/ubiquiti_edgerouter_ci_cve_2023_2376",
            https("/", &["Ubiquiti", "EdgeOS"]),
        ),
        p(
            "exploits/routers/zte/zte_zxv10_h201l_rce_authenticationbypass",
            http("/", &["ZTE", "ZXV10"]),
        ),
        p(
            "exploits/routers/zyxel/zyxel_cpe_ci_cve_2024_40890",
            http("/", &["Zyxel"]),
        ),
        p(
            "exploits/routers/netgear/netgear_r6700v3_rce_cve_2022_27646",
            http("/", &["NETGEAR"]),
        ),
        p(
            "exploits/routers/tenda/tenda_cp3_rce_cve_2023_30353",
            http("/", &["Tenda"]),
        ),
        // ── Cameras ──
        p(
            "exploits/cameras/reolink/reolink_rce_cve_2019_11001",
            http("/", &["Reolink"]),
        ),
        p(
            "exploits/cameras/abus/abussecurity_camera_cve202326609variant1",
            http("/", &["ABUS"]),
        ),
        p(
            "exploits/cameras/avtech/cve_2024_7029_avtech_camera",
            http("/", &["AVTECH"]),
        ),
        p(
            "exploits/cameras/hikvision/hikvision_rce_cve_2021_36260",
            http("/", &["Hikvision", "DNVRS-Webs"]),
        ),
        p("exploits/cameras/acti/acm_5611_rce", http("/", &["ACTi"])),
        p(
            "exploits/cameras/uniview/uniview_nvr_pwd_disclosure",
            http("/", &["Uniview", "NVR"]),
        ),
        // ── DoS (port-open check only) ──
        p("exploits/dos/http_flood", tcp(80)),
        p("exploits/dos/slowloris", tcp(80)),
        p("exploits/dos/rudy", tcp(80)),
        p("exploits/dos/connection_exhaustion_flood", tcp(80)),
        p("exploits/dos/tcp_connection_flood", tcp(80)),
        p("exploits/dos/udp_flood", ProbeType::Skip),
        p("exploits/dos/icmp_flood", ProbeType::Skip),
        p("exploits/dos/syn_ack_flood", ProbeType::Skip),
        p("exploits/dos/null_syn_exhaustion", ProbeType::Skip),
        p("exploits/dos/dns_amplification", ProbeType::Skip),
        p("exploits/dos/ntp_amplification", ProbeType::Skip),
        p("exploits/dos/ssdp_amplification", ProbeType::Skip),
        p("exploits/dos/memcached_amplification", ProbeType::Skip),
        // ── IPMI ──
        p("exploits/ipmi/ipmi_enum_exploit", tcp(623)),
        // ── Windows ──
        p(
            "exploits/windows/windows_dwm_cve_2026_20805",
            ProbeType::Skip,
        ),
        // ── Payload generators (no target) ──
        // Unified suite — modes: bat, lnk, narutto, polymorph, encode, menu.
        p("exploits/payloadgens/payloadgen", ProbeType::Skip),
        // ── Honeytrap / Snare / Cowrie / Dionaea / SafeLine ──
        p("exploits/honeytrap/ftp_panic", tcp_banner(21, "FTP")),
        p("exploits/honeytrap/docker_panic", tcp(2375)),
        p("exploits/snare/cookie_dos", tcp(80)),
        p("exploits/snare/tanner_version_mitm", tcp(8090)),
        p(
            "exploits/cowrie/llm_prompt_injection",
            tcp_banner(22, "SSH"),
        ),
        p("exploits/cowrie/ansi_log_injection", tcp_banner(22, "SSH")),
        p("exploits/dionaea/mysql_sqli", tcp(3306)),
        p("exploits/dionaea/mssql_dos", tcp(1433)),
        p("exploits/dionaea/mqtt_underflow", tcp(1883)),
        p("exploits/dionaea/tftp_crash", tcp(69)),
        // ── VNC ──
        p("exploits/vnc/libvnc_checkrect_overflow", tcp(5900)),
        p("exploits/vnc/libvnc_tight_filtergradient", tcp(5900)),
        p("exploits/vnc/libvnc_ultrazip", tcp(5900)),
        p("exploits/vnc/libvnc_websocket_overflow", tcp(5900)),
        p("exploits/vnc/libvnc_zrle_tile", tcp(5900)),
        p("exploits/vnc/tigervnc_rre_overflow", tcp(5900)),
        p("exploits/vnc/tigervnc_timing_oracle", tcp(5900)),
        p("exploits/vnc/tightvnc_decompression_bomb", tcp(5900)),
        p("exploits/vnc/tightvnc_des_hardcoded_key", tcp(5900)),
        p("exploits/vnc/tightvnc_ft_path_traversal", tcp(5900)),
        p("exploits/vnc/tightvnc_predictable_challenge", tcp(5900)),
        p("exploits/vnc/tightvnc_rect_overflow", tcp(5900)),
        p("exploits/vnc/x11vnc_dns_injection", tcp(5900)),
        p("exploits/vnc/x11vnc_env_injection", tcp(5900)),
        p("exploits/vnc/x11vnc_unixpw_inject", tcp(5900)),
        // ── SafeLine ──
        p(
            "exploits/safeline/cookie_attributes",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
        p(
            "exploits/safeline/no_auth_probe",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
        p(
            "exploits/safeline/session_secret_entropy",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
        p(
            "exploits/safeline/unauth_writes",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
        p(
            "exploits/safeline/nginx_injection",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
        p(
            "exploits/safeline/pre_auth_tfa",
            http_port(9443, "/", &["SafeLine", "safeline"]),
        ),
    ]
}

// ─── Builder helpers ───────────────────────────────────────────────────────

fn p(module: &'static str, probe: ProbeType) -> Probe {
    Probe { module, probe }
}

fn http(path: &'static str, markers: &'static [&'static str]) -> ProbeType {
    ProbeType::Http {
        scheme: "http",
        port: 80,
        path,
        markers,
    }
}

fn https(path: &'static str, markers: &'static [&'static str]) -> ProbeType {
    ProbeType::Http {
        scheme: "https",
        port: 443,
        path,
        markers,
    }
}

fn http_port(port: u16, path: &'static str, markers: &'static [&'static str]) -> ProbeType {
    ProbeType::Http {
        scheme: "http",
        port,
        path,
        markers,
    }
}

fn tcp(port: u16) -> ProbeType {
    ProbeType::Tcp { port }
}

fn tcp_banner(port: u16, marker: &'static str) -> ProbeType {
    ProbeType::TcpBanner { port, marker }
}

fn print_banner() {
    if crate::utils::is_batch_mode() {
        return;
    }
    crate::mprintln_block!(
        format!(
            "{}",
            "╔═══════════════════════════════════════════════════════════╗".cyan()
        ),
        format!(
            "{}",
            "║              Vulnerability Checker                         ║".cyan()
        ),
        format!(
            "{}",
            "║   Fingerprints target against all exploit module signatures ║".cyan()
        ),
        format!(
            "{}",
            "╚═══════════════════════════════════════════════════════════╝".cyan()
        )
    );
}

crate::register_native_module!(crate::module::Category::Scanners, "vuln_checker", native);
