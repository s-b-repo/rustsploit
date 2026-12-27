use std::path::Path;

use anyhow::{Context, Result};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

/// Import hosts/services from an nmap XML scan into the active workspace.
///
/// Real nmap output writes `<address addr="1.2.3.4" addrtype="ipv4"/>` and
/// `<service name="http" product="Apache" version="2.4"/>` as SELF-CLOSING
/// (empty) elements. The old parser only matched `Event::Start`, so a real
/// scan imported as (0, 0) — silently. It also ignored `addrtype`, letting a
/// MAC address overwrite the IP host key, and miscounted hosts.
///
/// Counts: one host per `<host>` element that carried an IP address; one
/// service per `<port>` with a parseable portid, protocol, and a `<state>`
/// of `open` (when a state element is present).
pub async fn import_nmap_xml(path: &Path) -> Result<(usize, usize)> {
    let content = tokio::fs::read_to_string(path)
        .await
        .with_context(|| format!("Failed to read nmap XML '{}'", path.display()))?;

    let mut reader = Reader::from_str(&content);
    reader.config_mut().trim_text(true);
    reader.config_mut().check_end_names = false;

    let mut hosts = 0usize;
    let mut services = 0usize;
    let mut buf = Vec::new();

    let mut current_host: Option<String> = None;
    let mut host_imported = false;

    // Open-<port> state (a Start port's children follow until its End).
    struct OpenPort {
        host: String,
        portid: u16,
        protocol: String,
        service_name: String,
        version: Option<String>,
        is_open: Option<bool>,
    }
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

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(ref e)) => match e.name().as_ref() {
                b"address" => handle_address(e, &mut current_host),
                b"port" => {
                    if let Some(ref host) = current_host {
                        let portid = attr_str(e, b"portid")
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(0);
                        open_port = Some(OpenPort {
                            host: host.clone(),
                            portid,
                            protocol: attr_str(e, b"protocol").unwrap_or_else(String::new),
                            service_name: String::new(),
                            version: None,
                            is_open: None,
                        });
                    }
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
                b"address" => handle_address(e, &mut current_host),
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
                    // A self-closing <port/> carries no service child; record
                    // what we can (it still counts as a seen service if open
                    // is unknown — nmap only emits this shape for bare ports).
                    if let (Some(ref host), Some(portid)) = (
                        current_host.as_ref(),
                        attr_str(e, b"portid").and_then(|s| s.parse::<u16>().ok()),
                    ) {
                        let protocol = attr_str(e, b"protocol").unwrap_or_else(String::new);
                        if portid > 0 && !protocol.is_empty() {
                            crate::workspace::track_service(host, portid, &protocol, "", None)
                                .await;
                            services += 1;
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
                        crate::workspace::track_service(
                            &p.host,
                            p.portid,
                            &p.protocol,
                            &p.service_name,
                            p.version.as_deref(),
                        )
                        .await;
                        services += 1;
                    }
                }
                b"host" => {
                    if let Some(ref host) = current_host
                        && !host_imported
                    {
                        crate::workspace::track_host(host, None, None).await;
                        hosts += 1;
                    }
                    current_host = None;
                    host_imported = false;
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
    if let Some(ref host) = current_host
        && !host_imported
    {
        crate::workspace::track_host(host, None, None).await;
        hosts += 1;
    }
    if let Some(p) = open_port.take()
        && p.portid > 0
        && !p.protocol.is_empty()
        && p.is_open != Some(false)
    {
        crate::workspace::track_service(
            &p.host,
            p.portid,
            &p.protocol,
            &p.service_name,
            p.version.as_deref(),
        )
        .await;
        services += 1;
    }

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
