// src/options.rs
//
// Typed registry of framework (global) options.
//
// `GlobalOptions` is a flat string map shared by every module: a framework key
// (`port`, `concurrency`, `honeypot_detection`) and a module-scoped prompt key
// (`username_wordlist`, `rtsp_path`, …) live in the same namespace. That is
// deliberate — modules read their options through `cfg_prompt_*`, which
// consults globals before stdin — but it meant framework keys were stored
// unvalidated and under whatever spelling the caller used. A live
// `global_options.json` was found holding both `"PORT"` and `"port"`, and a
// typo'd `setg prot` silently did nothing.
//
// This registry adds the missing schema *without* restricting the module
// namespace:
//   * framework keys are typed (port / uint / bool / choice / str) and
//     validated on every set path (shell `setg`, API/MCP `set_option`, WS RPC);
//   * keys are canonicalised (case-folded + alias-folded) so `PORT`, `RPORT`
//     and `port` can never diverge again, including on load of a legacy file;
//   * a typo on a *framework* key is rejected with a "did you mean" suggestion
//     instead of silently storing a dead option;
//   * module-scoped keys remain free-form — only the module that declared them
//     knows their shape.

use std::sync::LazyLock;

/// Value shape accepted by a framework option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionKind {
    /// TCP/UDP port: integer 1..=65535.
    Port,
    /// Comma-separated list of TCP/UDP ports in 1..=65535 (e.g. `80,443`).
    PortList,
    /// Non-negative integer. `0` is meaningful (unlimited / disabled) where the
    /// description says so.
    UInt,
    /// Boolean. Accepts y/yes/true/1/on and n/no/false/0/off.
    Bool,
    /// Free-form string.
    Str,
    /// Free-form string restricted to a fixed set of literals.
    Choice(&'static [&'static str]),
}

/// One framework option: canonical key, meaning, value shape, Metasploit alias.
#[derive(Debug, Clone, Copy)]
pub struct OptionSpec {
    pub key: &'static str,
    pub description: &'static str,
    pub kind: OptionKind,
    /// Metasploit-style alias (`RPORT` → `port`). Empty when none.
    pub alias: &'static str,
}

impl OptionSpec {
    /// Parse the stored string into the canonical bool representation.
    pub fn parse_bool(value: &str) -> bool {
        matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "y" | "yes" | "true" | "1" | "on" | "enabled"
        )
    }
}

/// Every framework option known to the runtime. Module-scoped keys are NOT
/// listed here — they are free-form by design.
pub const KNOWN_OPTIONS: &[OptionSpec] = &[
    OptionSpec {
        key: "target",
        description: "Default target for all modules (RHOST)",
        kind: OptionKind::Str,
        alias: "RHOST",
    },
    OptionSpec {
        key: "subnet",
        description: "Default subnet/CIDR target (RHOSTS)",
        kind: OptionKind::Str,
        alias: "RHOSTS",
    },
    OptionSpec {
        key: "port",
        description: "Default service port for all modules (RPORT)",
        kind: OptionKind::Port,
        alias: "RPORT",
    },
    OptionSpec {
        key: "source_port",
        description: "Outgoing source port binding; 0/empty clears it (LPORT)",
        kind: OptionKind::Port,
        alias: "LPORT",
    },
    OptionSpec {
        key: "source_ip",
        description: "Outgoing source IP binding (LHOST)",
        kind: OptionKind::Str,
        alias: "LHOST",
    },
    OptionSpec {
        key: "concurrency",
        description: "Max concurrent tasks in a mass scan (THREADS)",
        kind: OptionKind::UInt,
        alias: "THREADS",
    },
    OptionSpec {
        key: "timeout",
        description: "Per-module/per-host timeout in seconds",
        kind: OptionKind::UInt,
        alias: "",
    },
    // `module_timeout` is the historical, operator-facing spelling of the
    // per-target deadline (`set module_timeout 60`, documented in
    // docs/Interactive-Shell.md and read first by the scheduler). It used to
    // be folded onto `timeout` in `ALIASES`, which made this spec
    // unreachable dead code — `find`/`is_framework_key`/`validate` could
    // never see it. It is now its own canonical key, so the documented knob
    // is validated again; the scheduler reads `module_timeout` before
    // `timeout`, so both spellings keep working.
    OptionSpec {
        key: "module_timeout",
        description: "Per-module/per-host timeout in seconds (legacy spelling)",
        kind: OptionKind::UInt,
        alias: "MODULE_TIMEOUT",
    },
    OptionSpec {
        key: "max_random_hosts",
        description: "Host cap for a random/full-internet sweep",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "wordlist",
        description: "Default wordlist path",
        kind: OptionKind::Str,
        alias: "",
    },
    OptionSpec {
        key: "verbose",
        description: "Verbose output (y/n)",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "honeypot_detection",
        description: "Skip probable honeypot hosts in mass scans (y/n)",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "honeypot_mode",
        description: "Honeypot precheck depth: full (port+banner) or ports",
        kind: OptionKind::Choice(&["full", "ports"]),
        alias: "",
    },
    OptionSpec {
        key: "prescan",
        description: "Pre-scan tool (auto/masscan/zmap/none)",
        kind: OptionKind::Choice(&["auto", "masscan", "zmap", "none"]),
        alias: "",
    },
    OptionSpec {
        key: "scan_order",
        description: "Full-sweep order (random/sequential)",
        kind: OptionKind::Choice(&["random", "sequential"]),
        alias: "",
    },
    OptionSpec {
        key: "exclusions",
        description: "Extra networks to skip in mass scans (CIDR,CIDR,... or @file)",
        kind: OptionKind::Str,
        alias: "",
    },
    OptionSpec {
        key: "block_internal",
        description: "Block RFC1918/internal IPs in mass scans (on/off)",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "target_rps",
        description: "Per-target rate limit (req/s, 0 = unlimited)",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "module_rps",
        description: "Global module rate limit (req/s, 0 = unlimited)",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "prescan_rate",
        description: "Pre-scan packet rate cap (pps, 0 = unlimited)",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "prescan_port",
        description: "Port(s) the pre-scan probes (e.g. 80 or 80,443)",
        kind: OptionKind::PortList,
        alias: "",
    },
    OptionSpec {
        key: "bruteforce_retries",
        description: "Default retries per credential attempt in the bruteforce engine",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "bruteforce_resume",
        description: "Reuse the last per-host bruteforce checkpoint (y/n)",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "politeness",
        description: "Global probe-rate ceiling for sweeps (pps, 0 = unlimited)",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "allow_internet_sweep",
        description: "Permit full-internet (0.0.0.0/0) sweeps from API/piped runs (y/n)",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "scan_secs",
        description: "Per-host mass-scan time budget in seconds",
        kind: OptionKind::UInt,
        alias: "",
    },
    OptionSpec {
        key: "strict_tls",
        description: "Reject invalid certificates/hostnames instead of accepting them",
        kind: OptionKind::Bool,
        alias: "",
    },
    OptionSpec {
        key: "https",
        description: "Default scheme for HTTP modules (https/http)",
        kind: OptionKind::Choice(&["https", "http"]),
        alias: "",
    },
];

/// Alias table used for canonicalisation. Metasploit spellings fold onto the
/// canonical key; `set`/`setg`/`unset`/API/MCP all go through here so the four
/// surfaces cannot disagree.
const ALIASES: &[(&str, &str)] = &[
    ("rhost", "target"),
    ("rhosts", "subnet"),
    ("rport", "port"),
    ("lport", "source_port"),
    ("lhost", "source_ip"),
    ("threads", "concurrency"),
];

static KEY_INDEX: LazyLock<std::collections::HashMap<&'static str, &'static OptionSpec>> =
    LazyLock::new(|| KNOWN_OPTIONS.iter().map(|spec| (spec.key, spec)).collect());

/// Canonicalise an option key: case-fold, then fold any known alias onto its
/// canonical spelling. Unknown keys pass through lower-cased so a module key
/// keeps working under any case the operator typed.
pub fn canonical_key(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some((_, canonical)) = ALIASES.iter().find(|(alias, _)| *alias == lower) {
        return (*canonical).to_string();
    }
    lower
}

/// Look up a framework option spec by any spelling of its key.
pub fn find(raw: &str) -> Option<&'static OptionSpec> {
    KEY_INDEX.get(canonical_key(raw).as_str()).copied()
}

/// True when `raw` names a framework option (after alias folding).
pub fn is_framework_key(raw: &str) -> bool {
    find(raw).is_some()
}

/// Validate a value against the spec's shape. Returns a human-readable error.
pub fn validate(spec: &OptionSpec, value: &str) -> anyhow::Result<()> {
    let trimmed = value.trim();
    match spec.kind {
        OptionKind::Port => {
            if spec.key == "source_port" && (trimmed.is_empty() || trimmed == "0") {
                return Ok(());
            }
            match trimmed.parse::<u16>() {
                Ok(0) => Err(anyhow::anyhow!(
                    "'{}' must be a port 1-65535 (0 clears only source_port)",
                    spec.key
                )),
                Ok(_) => Ok(()),
                Err(e) => Err(anyhow::anyhow!(
                    "'{}' expects a port 1-65535, got '{}' ({e})",
                    spec.key,
                    value
                )),
            }
        }
        OptionKind::PortList => {
            let mut count = 0usize;
            for part in trimmed.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    return Err(anyhow::anyhow!(
                        "'{}' contains an empty port entry (expected e.g. '80,443')",
                        spec.key
                    ));
                }
                match p.parse::<u16>() {
                    Ok(0) => {
                        return Err(anyhow::anyhow!(
                            "'{}' port '{}' must be 1-65535 (port 0 is invalid)",
                            spec.key,
                            p
                        ));
                    }
                    Ok(_) => count += 1,
                    Err(e) => {
                        return Err(anyhow::anyhow!(
                            "'{}' contains invalid port '{}' ({}; expected 1-65535)",
                            spec.key,
                            p,
                            e
                        ));
                    }
                }
            }
            if count == 0 {
                return Err(anyhow::anyhow!(
                    "'{}' must specify at least one port 1-65535",
                    spec.key
                ));
            }
            Ok(())
        }
        OptionKind::UInt => match trimmed.parse::<u64>() {
            Ok(_) => Ok(()),
            Err(e) => Err(anyhow::anyhow!(
                "'{}' expects a non-negative integer, got '{}' ({e})",
                spec.key,
                value
            )),
        },
        OptionKind::Bool => {
            if is_bool_literal(trimmed) {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "'{}' expects y/n, got '{}'",
                    spec.key,
                    value
                ))
            }
        }
        OptionKind::Choice(choices) => {
            let lower = trimmed.to_ascii_lowercase();
            if choices.iter().any(|c| *c == lower) {
                Ok(())
            } else {
                Err(anyhow::anyhow!(
                    "'{}' expects one of [{}], got '{}'",
                    spec.key,
                    choices.join(", "),
                    value
                ))
            }
        }
        OptionKind::Str => Ok(()),
    }
}

/// True for the accepted boolean spellings.
pub fn is_bool_literal(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
            | "true"
            | "1"
            | "on"
            | "n"
            | "no"
            | "false"
            | "0"
            | "off"
            | "enabled"
            | "disabled"
    )
}

/// Nearest framework key to `typo` (prefix or edit distance ≤ 2), for the
/// "did you mean" message. `setg` used to accept any key silently, so the only
/// signal an operator got for a typo was a module quietly using its default.
pub fn suggest(typo: &str) -> Option<&'static str> {
    let lower = typo.trim().to_ascii_lowercase();
    // `key.starts_with(&lower)` is trivially true for the empty string (and
    // true of every option for a single letter), so a 0- or 1-character
    // input "suggested" whatever happened to iterate first. Suggest nothing
    // instead of noise.
    if lower.chars().count() < 2 {
        return None;
    }
    let mut best: Option<(usize, &'static str)> = None;
    for spec in KNOWN_OPTIONS {
        let key = spec.key;
        let dist = if key.starts_with(&lower) {
            0
        } else {
            edit_distance(&lower, key)
        };
        if dist <= 2 && best.map(|(d, _)| dist < d).unwrap_or(true) {
            best = Some((dist, key));
        }
    }
    best.map(|(_, key)| key)
}

/// Bounded Levenshtein distance (inputs are short option keys).
fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_key_folds_case_and_aliases() {
        assert_eq!(canonical_key("PORT"), "port"); // audit-allow: test
        assert_eq!(canonical_key("RPORT"), "port"); // audit-allow: test
        assert_eq!(canonical_key("  Port "), "port"); // audit-allow: test
        assert_eq!(canonical_key("THREADS"), "concurrency"); // audit-allow: test
        // `module_timeout` is its own canonical key, not a fold onto
        // `timeout` — the scheduler reads it explicitly.
        assert_eq!(canonical_key("module_timeout"), "module_timeout"); // audit-allow: test
        // The Metasploit spelling folds onto it (case-folded).
        assert_eq!(canonical_key("MODULE_TIMEOUT"), "module_timeout"); // audit-allow: test
        // Module-scoped keys keep working (lower-cased, no alias folding).
        assert_eq!(canonical_key("RTSP_Path"), "rtsp_path"); // audit-allow: test
    }

    #[test]
    fn module_timeout_is_a_live_framework_key() {
        // Regression: the spec used to be unreachable (canonical_key folded
        // it to `timeout`), so `set module_timeout` was never validated.
        let spec = find("module_timeout").expect("module_timeout is known"); // audit-allow: test
        assert_eq!(spec.key, "module_timeout"); // audit-allow: test
        assert_eq!(spec.kind, OptionKind::UInt); // audit-allow: test
        assert!(validate(spec, "60").is_ok()); // audit-allow: test
        assert!(validate(spec, "abc").is_err()); // audit-allow: test
        // Both documented spellings remain distinct keys (the scheduler
        // prefers `module_timeout`, falling back to `timeout`).
        assert!(is_framework_key("timeout")); // audit-allow: test
        assert!(is_framework_key("module_timeout")); // audit-allow: test
        let k_timeout = find("timeout").map(|s| s.key);
        let k_mod_timeout = find("module_timeout").map(|s| s.key);
        assert_ne!(k_timeout, k_mod_timeout); // audit-allow: test
    }

    #[test]
    fn framework_keys_are_typed() {
        let port = find("RPORT").expect("alias resolves"); // audit-allow: test
        assert_eq!(port.key, "port"); // audit-allow: test
        assert_eq!(port.kind, OptionKind::Port); // audit-allow: test
        assert!(validate(port, "9090").is_ok()); // audit-allow: test
        assert!(validate(port, "0").is_err()); // audit-allow: test
        assert!(validate(port, "abc").is_err()); // audit-allow: test

        let bool_opt = find("honeypot_detection").expect("known"); // audit-allow: test
        assert!(validate(bool_opt, "y").is_ok()); // audit-allow: test
        assert!(validate(bool_opt, "maybe").is_err()); // audit-allow: test

        let choice = find("honeypot_mode").expect("known"); // audit-allow: test
        assert!(validate(choice, "ports").is_ok()); // audit-allow: test
        assert!(validate(choice, "deep").is_err()); // audit-allow: test
    }

    #[test]
    fn unknown_keys_are_module_scoped_not_errors() {
        assert!(find("username_wordlist").is_none()); // audit-allow: test
        assert!(!is_framework_key("rtsp_path")); // audit-allow: test
    }

    #[test]
    fn suggest_catches_typos() {
        assert_eq!(suggest("prot"), Some("port")); // audit-allow: test
        assert_eq!(suggest("concurency"), Some("concurrency")); // audit-allow: test
        assert_eq!(suggest("honeypot"), Some("honeypot_detection")); // audit-allow: test
        assert!(suggest("zzzzzzz").is_none()); // audit-allow: test
        // Empty / single-character inputs used to return `Some("target")`
        // via `starts_with("")` — they must suggest nothing at all.
        assert!(suggest("").is_none()); // audit-allow: test
        assert!(suggest("   ").is_none()); // audit-allow: test
        assert!(suggest("p").is_none()); // audit-allow: test
        assert!(suggest("t").is_none()); // audit-allow: test
    }
}
