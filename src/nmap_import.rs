use std::path::Path;

use anyhow::{Context, Result};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Hard upper bound on an imported nmap XML file (64 MiB) so an oversized or
/// malicious file cannot OOM the process.
const MAX_NMAP_XML_BYTES: u64 = 64 * 1024 * 1024;

/// Read a bounded UTF-8 file refusing symlinks (`O_NOFOLLOW` on Unix).
async fn read_xml_bounded(path: &Path) -> Result<String> {
    use tokio::io::AsyncReadExt;

    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(crate::native::io::O_NOFOLLOW);

    let file = opts
        .open(path)
        .await
        .with_context(|| format!("Failed to open nmap XML '{}'", path.display()))?;
    let mut raw = Vec::new();
    file.take(MAX_NMAP_XML_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .await
        .with_context(|| format!("Failed to read nmap XML '{}'", path.display()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_NMAP_XML_BYTES {
        anyhow::bail!(
            "nmap XML '{}' exceeds the {} MiB import cap",
            path.display(),
            MAX_NMAP_XML_BYTES / (1024 * 1024)
        );
    }
    String::from_utf8(raw)
        .with_context(|| format!("nmap XML '{}' is not valid UTF-8", path.display()))
}

/// Import hosts/services from an nmap XML scan into the active workspace.
///
/// Real nmap output writes `<address addr="1.2.3.4" addrtype="ipv4"/>` and
/// `<service name="http" product="Apache" version="2.4"/>` as SELF-CLOSING
/// (empty) elements. Ports close before `</host>`, so ports are buffered per
/// `<host>` and flushed *after* `track_host()` (otherwise `add_service()`
/// rejects every port for an untracked host). Hosts marked `<status state="down"/>`
/// are skipped, and `<hostname name="..."/>` is recorded with the host.
///
/// Counts: one host per active `<host>` element that carried an IP address and
/// landed in the workspace; one service per open `<port>` that landed in the
/// workspace.
pub async fn import_nmap_xml(path: &Path) -> Result<(usize, usize)> {
    let content = read_xml_bounded(path).await?;

    let mut reader = Reader::from_str(&content);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = false;

    let mut hosts = 0usize;
    let mut services = 0usize;
    let mut buf = Vec::new();

    // Open-<port> state (a Start port's children follow until its End).
    struct OpenPort {
        portid: u16,
        protocol: String,
        service_name: String,
        version: Option<String>,
        is_open: Option<bool>,
    }

    let mut current_host: Option<String> = None;
    let mut current_hostname: Option<String> = None;
    let mut host_is_down = false;
    let mut pending_ports: Vec<OpenPort> = Vec::new();
    let mut open_port: Option<OpenPort> = None;

    fn attr_str(e: &BytesStart<'_>, key: &[u8]) -> Option<String> {
        e.attributes().flatten().find_map(|attr| {
            if attr.key.as_ref() == key {
                String::from_utf8(attr.value.to_vec()).ok()
            } else {
                None
            }
        })
    }

    fn handle_address(e: &BytesStart<'_>, current_host: &mut Option<String>) {
        let addrtype = attr_str(e, b"addrtype").unwrap_or_else(String::new);
        // Only IP address elements name the host; a MAC element must not
        // overwrite the IP key (every host carries one address per type).
        if !addrtype.is_empty() && addrtype != "ipv4" && addrtype != "ipv6" {
            return;
        }
        if let Some(addr) = attr_str(e, b"addr")
            && addr.parse::<std::net::IpAddr>().is_ok()
        {
            *current_host = Some(addr);
        }
    }

    fn handle_hostname(e: &BytesStart<'_>, current_hostname: &mut Option<String>) {
        if current_hostname.is_some() {
            return;
        }
        if let Some(name) = attr_str(e, b"name") {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                *current_hostname = Some(trimmed.to_string());
            }
        }
    }

    fn handle_status(e: &BytesStart<'_>, host_is_down: &mut bool) {
        if let Some(state) = attr_str(e, b"state") {
            *host_is_down = state.eq_ignore_ascii_case("down");
        }
    }

    fn handle_service_attrs(
        e: &BytesStart<'_>,
        service_name: &mut String,
        version: &mut Option<String>,
    ) {
        if let Some(name) = attr_str(e, b"name") {
            *service_name = name;
        }
        if let Some(product) = attr_str(e, b"product")
            && !product.is_empty()
        {
            *version = Some(product);
        }
        if let Some(ver) = attr_str(e, b"version")
            && !ver.is_empty()
        {
            match version {
                Some(v) => {
                    v.push(' ');
                    v.push_str(&ver);
                }
                None => *version = Some(ver),
            }
        }
    }

    async fn flush_host(
        current_host: &mut Option<String>,
        current_hostname: &mut Option<String>,
        host_is_down: &mut bool,
        pending_ports: &mut Vec<OpenPort>,
        open_port: &mut Option<OpenPort>,
        hosts: &mut usize,
        services: &mut usize,
    ) {
        if let Some(p) = open_port.take()
            && p.portid > 0
            && !p.protocol.is_empty()
            && p.is_open != Some(false)
        {
            pending_ports.push(p);
        }
        let host = current_host.take();
        let hostname = current_hostname.take();
        let down = *host_is_down;
        *host_is_down = false;
        let ports = std::mem::take(pending_ports);

        if down {
            return;
        }
        if let Some(host) = host {
            if crate::workspace::track_host(&host, hostname.as_deref(), None).await {
                *hosts += 1;
                for p in ports {
                    if crate::workspace::track_service(
                        &host,
                        p.portid,
                        &p.protocol,
                        &p.service_name,
                        p.version.as_deref(),
                    )
                    .await
                    {
                        *services += 1;
                    }
                }
            }
        }
    }

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.name().as_ref() {
                b"host" => {
                    current_host = None;
                    current_hostname = None;
                    host_is_down = false;
                    pending_ports.clear();
                    open_port = None;
                }
                b"status" => handle_status(e, &mut host_is_down),
                b"address" => handle_address(e, &mut current_host),
                b"hostname" => handle_hostname(e, &mut current_hostname),
                b"port" => {
                    let portid = attr_str(e, b"portid")
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(0);
                    open_port = Some(OpenPort {
                        portid,
                        protocol: attr_str(e, b"protocol").unwrap_or_else(String::new),
                        service_name: String::new(),
                        version: None,
                        is_open: None,
                    });
                }
                b"service" => {
                    if let Some(ref mut p) = open_port {
                        handle_service_attrs(e, &mut p.service_name, &mut p.version);
                    }
                }
                b"state" => {
                    if let Some(ref mut p) = open_port {
                        p.is_open =
                            Some(attr_str(e, b"state").map(|s| s == "open").unwrap_or(true));
                    }
                }
                _ => {}
            },
            Ok(Event::Empty(ref e)) => match e.name().as_ref() {
                b"status" => handle_status(e, &mut host_is_down),
                b"address" => handle_address(e, &mut current_host),
                b"hostname" => handle_hostname(e, &mut current_hostname),
                b"service" => {
                    if let Some(ref mut p) = open_port {
                        handle_service_attrs(e, &mut p.service_name, &mut p.version);
                    }
                }
                b"state" => {
                    if let Some(ref mut p) = open_port {
                        p.is_open =
                            Some(attr_str(e, b"state").map(|s| s == "open").unwrap_or(true));
                    }
                }
                b"port" => {
                    if let Some(portid) = attr_str(e, b"portid").and_then(|s| s.parse::<u16>().ok())
                    {
                        let protocol = attr_str(e, b"protocol").unwrap_or_else(String::new);
                        if portid > 0 && !protocol.is_empty() {
                            pending_ports.push(OpenPort {
                                portid,
                                protocol,
                                service_name: String::new(),
                                version: None,
                                is_open: None,
                            });
                        }
                    }
                }
                _ => {}
            },
            Ok(Event::End(ref e)) => match e.name().as_ref() {
                b"port" => {
                    if let Some(p) = open_port.take()
                        && p.portid > 0
                        && !p.protocol.is_empty()
                        && p.is_open != Some(false)
                    {
                        pending_ports.push(p);
                    }
                }
                b"host" => {
                    flush_host(
                        &mut current_host,
                        &mut current_hostname,
                        &mut host_is_down,
                        &mut pending_ports,
                        &mut open_port,
                        &mut hosts,
                        &mut services,
                    )
                    .await;
                }
                _ => {}
            },
            Ok(Event::Eof) => break,
            Err(e) => {
                anyhow::bail!(
                    "XML parse error at position {}: {}",
                    reader.buffer_position(),
                    e
                );
            }
            _ => {}
        }
        buf.clear();
    }

    // A truncated file (no closing </host>) still yields its last host.
    flush_host(
        &mut current_host,
        &mut current_hostname,
        &mut host_is_down,
        &mut pending_ports,
        &mut open_port,
        &mut hosts,
        &mut services,
    )
    .await;

    Ok((hosts, services))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real nmap XML: self-closing `<address/>` and `<service/>`, with a MAC
    /// address element that must NOT replace the IP host key.
    const REAL_NMAP: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV -oX - 10.0.0.1" start="1730000000">
 <host starttime="1730000001" endtime="1730000005">
  <status state="up" reason="echo-reply"/>
  <address addr="10.0.0.1" addrtype="ipv4"/>
  <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>
  <hostnames><hostname name="router.local" type="PTR"/></hostnames>
  <ports>
   <port protocol="tcp" portid="22">
    <state state="open" reason="syn-ack"/>
    <service name="ssh" product="OpenSSH" version="8.9"/>
   </port>
   <port protocol="tcp" portid="80">
    <state state="open" reason="syn-ack"/>
    <service name="http" product="Apache httpd" version="2.4.58"/>
   </port>
   <port protocol="tcp" portid="23">
    <state state="closed" reason="reset"/>
    <service name="telnet"/>
   </port>
  </ports>
 </host>
 <host starttime="1730000001" endtime="1730000005">
  <address addr="10.0.0.2" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="443">
    <state state="open"/>
    <service name="https"/>
   </port>
  </ports>
 </host>
</nmaprun>"#;

    #[tokio::test]
    async fn imports_real_nmap_xml() {
        let dir = std::env::temp_dir().join(format!("rs-nmap-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir"); // audit-allow: test
        let path = dir.join("scan.xml");
        std::fs::write(&path, REAL_NMAP).expect("write"); // audit-allow: test
        let (hosts, services) = import_nmap_xml(&path).await.expect("import"); // audit-allow: test
        assert_eq!(hosts, 2, "two <host> elements with IPs"); // audit-allow: test
        assert_eq!(services, 3, "open ports only (22, 80, 443)"); // audit-allow: test
        if let Err(e) = std::fs::remove_dir_all(&dir) {
            tracing::trace!("cleanup {dir:?}: {e}");
        }
    }
}
