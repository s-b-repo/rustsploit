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

/// Built-in exclusions: bogons, RFC1918, multicast, link-local. Operators
/// running internal-only scans can override via `setg exclusions internal`
/// to disable these (the literal string `internal` selects an empty list
/// for operators who want to scan their own infrastructure).
pub const DEFAULT_EXCLUSIONS: &[&str] = &[
    // RFC1918 + reserved
    "10.0.0.0/8",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "0.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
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
    // IPv6 reserved / loopback / ULA / link-local / multicast
    "::/128",
    "::1/128",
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

    /// Empty set — for "I really mean it, don't filter anything" operators.
    pub fn empty() -> Self {
        Self { nets: Vec::new() }
    }

    /// Resolve the active set: tenant config overlays the defaults.
    /// `setg exclusions ""`            → defaults
    /// `setg exclusions internal`      → empty (no filtering)
    /// `setg exclusions a.b.c.d/8,..`  → defaults + comma-separated CIDRs
    /// `setg exclusions @/path/to/file`→ defaults + lines from file
    pub fn from_global_options() -> Self {
        let scope = crate::tenant::resolve();
        let opts = scope.global_options();
        let raw = match opts.try_get("exclusions") {
            Some(v) => v,
            None => String::new(),
        };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Self::defaults();
        }
        if trimmed.eq_ignore_ascii_case("internal") || trimmed.eq_ignore_ascii_case("none") {
            return Self::empty();
        }
        let mut set = Self::defaults();
        if let Some(path) = trimmed.strip_prefix('@') {
            let path = path.trim();
            match read_exclusion_file(PathBuf::from(path)) {
                Ok(extra) => set.nets.extend(extra.nets),
                // Fail LOUD: an operator who pointed at a file expects their
                // custom exclusions applied. Silently falling back to defaults
                // would scan ranges they meant to exclude.
                Err(e) => tracing::warn!(
                    "exclusions: could not read '{}': {e}. Custom exclusions NOT applied — using defaults only.",
                    path
                ),
            }
        } else {
            for s in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                match s.parse::<IpNetwork>() {
                    Ok(net) => set.nets.push(net),
                    Err(e) => tracing::warn!("exclusions: ignoring invalid CIDR '{}': {e}", s),
                }
            }
        }
        set
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        if self.nets.iter().any(|n| n.contains(ip)) {
            return true;
        }
        // Unwrap IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
        // IPv6 addresses so they cannot bypass IPv4 exclusion ranges.
        if let std::net::IpAddr::V6(v6) = ip
            && let Some(v4) = v6.to_ipv4()
        {
            return self
                .nets
                .iter()
                .any(|n| n.contains(std::net::IpAddr::V4(v4)));
        }
        false
    }

    pub fn networks(&self) -> &[IpNetwork] {
        &self.nets
    }

    pub fn len(&self) -> usize {
        self.nets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }
}

/// Hard cap on the size of an `@file` exclusion list. An operator who points
/// `setg exclusions @/path` at a directory, a device node or a runaway log
/// must not hang the scan or exhaust memory reading it.
const MAX_EXCLUSION_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Read an exclusion list file, rejecting anything that is not a bounded
/// regular file.
///
/// The metadata check first matters for more than tidiness: `read_to_string`
/// on a FIFO or a device node blocks until a writer shows up, so
/// `setg exclusions @/dev/…` used to wedge the whole run. The size cap keeps a
/// pathological list from exhausting memory.
fn read_exclusion_file(path: PathBuf) -> std::io::Result<ExclusionSet> {
    let md = std::fs::metadata(&path)?;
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
    let raw = std::fs::read_to_string(&path)?;
    let lines = raw.lines().map(|l| {
        // `split('#')`/`split("//")` always yield a first element, but binding
        // it through `next()` + `unwrap_or` hides that reasoning behind a
        // banned fallback; an explicit match keeps the intent readable.
        let l = match l.split_once('#') {
            Some((before, _)) => before,
            None => l,
        };
        let l = match l.split_once("//") {
            Some((before, _)) => before,
            None => l,
        };
        l.trim().to_string()
    });
    Ok(ExclusionSet::from_strs(lines.filter(|s| !s.is_empty())))
}

/// Convenience: shared `Arc` of the resolved set for the active tenant.
pub fn shared() -> Arc<ExclusionSet> {
    Arc::new(ExclusionSet::from_global_options())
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
            let ip: IpAddr = addr.parse().unwrap_or_else(|e| panic!("bad test ip {addr}: {e}")); // audit-allow: test
            assert!(set.contains(ip), "{addr} must be excluded by defaults"); // audit-allow: test
        }
        let public_v4: IpAddr = "93.184.216.34".parse().unwrap_or_else(|e| panic!("{e}")); // audit-allow: test
        assert!(!set.contains(public_v4)); // audit-allow: test
    }
}
