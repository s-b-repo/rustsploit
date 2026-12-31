// src/exclusions.rs
//
// Pluggable IP exclusion lists for mass-scan operations. Replaces the
// hard-coded `utils::bruteforce::EXCLUDED_RANGES` global.
//
// Layered resolution (later overrides earlier):
//   1. Built-in defaults (`DEFAULT_EXCLUSIONS`) — bogons, RFC1918, multicast.
//   2. Tenant config — `~/.rustsploit/<tenant>/exclusions.txt` or the
//      `exclusions` global option (comma-separated CIDRs or `@/path/to/file`).
//   3. Per-scheduler-invocation override via `SchedulerLimits::exclusions`.
//
// Format: one CIDR or IP per line. `#` and `//` introduce comments. Empty
// lines ignored.

use std::path::PathBuf;
use std::sync::Arc;

use ipnetwork::IpNetwork;

/// RFC1918 / internal private ranges that operators routinely target on their
/// own LANs. Excluded by default on full-internet sweeps, stripped when
/// `setg block_internal off` is set or when an operator explicitly targets a
/// local LAN CIDR/file in non-API mode.
pub const INTERNAL_EXCLUSIONS: &[&str] = &[
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "100.64.0.0/10",
    "fc00::/7",
];

/// Built-in exclusions: bogons, RFC1918, multicast, link-local, transition
/// prefixes, and public DNS/CDN anycast. Operators running internal-only
/// sweeps can override via `setg block_internal off` (strips RFC1918 while
/// keeping custom exclusions) or `setg exclusions internal` (shell-only).
pub const DEFAULT_EXCLUSIONS: &[&str] = &[
    // RFC1918 + reserved
    "10.0.0.0/8",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "0.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "255.255.255.255/32",
    // Cloudflare anycast
    "1.0.0.1/32",
    "1.1.1.1/32",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "108.162.192.0/18",
    "131.0.72.0/22",
    "141.101.64.0/18",
    "162.158.0.0/15",
    "172.64.0.0/13",
    "173.245.48.0/20",
    "188.114.96.0/20",
    "190.93.240.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    // IPv6 reserved / loopback / ULA / link-local / multicast / transition prefixes
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
    // Google public DNS
    "8.8.8.8/32",
    "8.8.4.4/32",
];

/// Resolved exclusion list for one scheduler invocation.
#[derive(Debug, Clone)]
pub struct ExclusionSet {
    nets: Vec<IpNetwork>,
}

impl ExclusionSet {
    /// Parse a slice of CIDR strings, warning on invalid entries.
    ///
    /// The warning goes through `crate::meprintln!`, not raw `eprintln!`, so
    /// it is captured by an active spool transcript and by API/job output like
    /// every other diagnostic (bug 2.67).
    pub fn from_strs<I, S>(strs: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut nets = Vec::new();
        for s in strs {
            let raw = s.as_ref();
            match raw.parse::<IpNetwork>() {
                Ok(net) => nets.push(net),
                Err(e) => crate::meprintln!("[!] Invalid exclusion entry '{}': {}", raw, e),
            }
        }
        Self { nets }
    }

    /// The standard built-in default list.
    pub fn defaults() -> Self {
        Self::from_strs(DEFAULT_EXCLUSIONS.iter().copied())
    }

    /// Built-in defaults minus RFC1918/internal ranges, preserving loopback,
    /// link-local, bogons, multicast, and public DNS/CDN exclusions.
    pub fn defaults_without_internal() -> Self {
        Self::from_strs(
            DEFAULT_EXCLUSIONS
                .iter()
                .copied()
                .filter(|cidr| !INTERNAL_EXCLUSIONS.contains(cidr)),
        )
    }

    /// Empty set — for "I really mean it, don't filter anything" operators.
    pub fn empty() -> Self {
        Self { nets: Vec::new() }
    }

    /// The resolved networks in this exclusion set (used by prescan tools to
    /// pass `--excludefile` / `-b` so excluded ranges are never SYN-probed).
    pub fn networks(&self) -> &[IpNetwork] {
        &self.nets
    }

    /// True when executing in a remote/multi-tenant context (API, MCP, or
    /// tenant-scoped job) where disabling default exclusions or reading
    /// arbitrary host files via `@file` is forbidden.
    fn is_restricted_context() -> bool {
        crate::config::get_module_config().api_mode || crate::tenant::current_tenant_id().is_some()
    }

    /// Resolve the active set with full error reporting so a broken `@file`
    /// fails closed instead of silently scanning ranges the operator meant to
    /// exclude.
    ///
    /// - `include_internal_defaults`: when `false` (explicit LAN CIDR/file in
    ///   local CLI/shell, or `setg block_internal off`), RFC1918/internal
    ///   defaults are omitted while custom `setg exclusions` entries are still
    ///   preserved and applied. In API/multi-tenant mode internal defaults are
    ///   always enforced.
    pub fn resolve_checked(include_internal_defaults: bool) -> anyhow::Result<Self> {
        let restricted = Self::is_restricted_context();
        let scope = crate::tenant::resolve();
        let opts = scope.global_options();
        let raw = match opts.try_get("exclusions") {
            Some(v) => v,
            None => String::new(),
        };
        let trimmed = raw.trim();
        let base_fn = || {
            if restricted || include_internal_defaults {
                Self::defaults()
            } else {
                Self::defaults_without_internal()
            }
        };
        if trimmed.is_empty() {
            return Ok(base_fn());
        }
        if trimmed.eq_ignore_ascii_case("internal") || trimmed.eq_ignore_ascii_case("none") {
            if restricted {
                anyhow::bail!(
                    "exclusions='{}' is forbidden in API/MCP/multi-tenant contexts",
                    trimmed
                );
            }
            return Ok(Self::empty());
        }
        let mut set = base_fn();
        if let Some(path) = trimmed.strip_prefix('@') {
            if restricted {
                anyhow::bail!(
                    "file-backed exclusions (@file) are forbidden in API/MCP/multi-tenant contexts"
                );
            }
            let path = path.trim();
            let extra = read_exclusion_file(PathBuf::from(path)).map_err(|e| {
                anyhow::anyhow!(
                    "failed to load exclusions file '{}': {e} — refusing to scan without configured exclusions",
                    path
                )
            })?;
            set.nets.extend(extra.nets);
        } else {
            for s in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match s.parse::<IpNetwork>() {
                    Ok(net) => set.nets.push(net),
                    Err(e) => {
                        crate::meprintln!("[!] Ignoring invalid exclusion CIDR '{}': {}", s, e);
                    }
                }
            }
        }
        Ok(set)
    }

    /// Resolve the active set: tenant config overlays the defaults.
    /// `setg exclusions ""`            → defaults
    /// `setg exclusions internal`      → empty (shell-only; defaults in API/tenant)
    /// `setg exclusions a.b.c.d/8,..`  → defaults + comma-separated CIDRs
    /// `setg exclusions @/path/to/file`→ defaults + lines from file (shell-only)
    pub fn from_global_options() -> Self {
        match Self::resolve_checked(true) {
            Ok(set) => set,
            Err(e) => {
                crate::meprintln!(
                    "[!] Exclusions error ({e:#}) — falling back to built-in defaults"
                );
                Self::defaults()
            }
        }
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        if self.nets.iter().any(|n| n.contains(ip)) {
            return true;
        }
        if let std::net::IpAddr::V6(v6) = ip {
            // Unwrap IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d),
            // NAT64 (64:ff9b::/96), SIIT (::ffff:0:0/96), and 6to4 (2002::/16)
            // embedded IPv4 addresses so none can bypass IPv4 exclusion ranges.
            if let Some(v4) = v6.to_ipv4().or_else(|| extract_embedded_ipv4(v6)) {
                return self
                    .nets
                    .iter()
                    .any(|n| n.contains(std::net::IpAddr::V4(v4)));
            }
        }
        false
    }

    pub fn len(&self) -> usize {
        self.nets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

/// Extract an embedded IPv4 address from NAT64 (`64:ff9b::/96`), SIIT
/// (`::ffff:0:0/96`), or 6to4 (`2002::/16`) IPv6 addresses.
fn extract_embedded_ipv4(v6: std::net::Ipv6Addr) -> Option<std::net::Ipv4Addr> {
    let segs = v6.segments();
    // NAT64 well-known prefix: 64:ff9b::/96 -> last 32 bits
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let hi = segs[6].to_be_bytes();
        let lo = segs[7].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]));
    }
    // SIIT IPv4-translated: ::ffff:0:0/96 -> last 32 bits
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let hi = segs[6].to_be_bytes();
        let lo = segs[7].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]));
    }
    // 6to4: 2002::/16 -> bits 16..48 (segs[1], segs[2])
    if segs[0] == 0x2002 {
        let hi = segs[1].to_be_bytes();
        let lo = segs[2].to_be_bytes();
        return Some(std::net::Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]));
    }
    None
}

/// Hard cap on the size of an `@file` exclusion list. An operator who points
/// `setg exclusions @/path` at a directory, a device node or a runaway log
/// must not hang the scan or exhaust memory reading it.
const MAX_EXCLUSION_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Read an exclusion list file, rejecting symlinks and anything that is not a
/// bounded regular file. Never echoes raw file lines in diagnostics so a
/// misconfigured path cannot leak file contents through output capture.
fn read_exclusion_file(path: PathBuf) -> std::io::Result<ExclusionSet> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let mut file = opts.open(&path)?;
    let md = file.metadata()?;
    if !md.is_file() {
        return Err(std::io::Error::other(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if md.len() > MAX_EXCLUSION_FILE_BYTES {
        return Err(std::io::Error::other(format!(
            "'{}' is {} bytes, over the {} MiB limit",
            path.display(),
            md.len(),
            MAX_EXCLUSION_FILE_BYTES / (1024 * 1024)
        )));
    }
    let cap = usize::try_from(MAX_EXCLUSION_FILE_BYTES).unwrap_or(usize::MAX);
    let bytes = crate::utils::safe_io::read_sync_capped(&mut file, cap)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let raw = String::from_utf8(bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut nets = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let l = match line.split_once('#') {
            Some((before, _)) => before,
            None => line,
        };
        let l = match l.split_once("//") {
            Some((before, _)) => before,
            None => l,
        };
        let trimmed = l.trim();
        if trimmed.is_empty() {
            continue;
        }
        match trimmed.parse::<IpNetwork>() {
            Ok(net) => nets.push(net),
            Err(e) => crate::meprintln!(
                "[!] Invalid exclusion entry on line {} of '{}': {}",
                idx + 1,
                path.display(),
                e
            ),
        }
    }
    Ok(ExclusionSet { nets })
}

/// Convenience: shared `Arc` of the resolved set for the active tenant.
pub fn shared() -> Arc<ExclusionSet> {
    Arc::new(ExclusionSet::from_global_options())
}

/// Checked shared `Arc` resolving exclusions for a sweep or explicit target.
pub fn resolve_shared(include_internal_defaults: bool) -> anyhow::Result<Arc<ExclusionSet>> {
    ExclusionSet::resolve_checked(include_internal_defaults).map(Arc::new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn defaults_exclude_ipv6_and_ipv4_mapped_loopback() {
        let set = ExclusionSet::defaults();
        for addr in [
            "127.0.0.1",
            "10.0.0.5",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.5",
            "::127.0.0.1",
        ] {
            let ip: IpAddr = addr
                .parse()
                .unwrap_or_else(|e| panic!("bad test ip {addr}: {e}")); // audit-allow: test
            assert!(set.contains(ip), "{addr} must be excluded by defaults"); // audit-allow: test
        }
        let public_v4: IpAddr = "93.184.216.34".parse().unwrap_or_else(|e| panic!("{e}")); // audit-allow: test
        assert!(!set.contains(public_v4)); // audit-allow: test
    }
}
