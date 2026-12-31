use std::collections::HashMap;
use std::path::Path;

use anyhow::{Context, Result};

/// Reserved key under which the selected module path is recorded.
///
/// The `__` prefix keeps it out of the global-options namespace: a real option
/// can never legitimately be named this, and `apply_profile` skips it when
/// applying options.
const MODULE_KEY: &str = "__module";
/// Reserved key under which the target is recorded. Absent means "the profile
/// was saved with no target set", which deliberately leaves the current target
/// alone rather than clearing something the operator set in the meantime.
const TARGET_KEY: &str = "__target";

/// Full profile contents: global options plus the shell's session state.
///
/// Both halves are reported back to the shell so `load_profile` can restore the
/// module and the target too, not just the options.
#[derive(Debug, Default, Clone)]
pub struct ProfileContents {
    /// Global options recorded in the profile.
    pub options: HashMap<String, String>,
    /// The module path that was selected when the profile was saved.
    pub module: Option<String>,
    /// The target that was set when the profile was saved.
    pub target: Option<String>,
    /// Profile keys whose value is not a string/number/bool (e.g. a TOML
    /// array or table). They cannot become a global-option value, so they are
    /// listed here instead of being dropped without a trace (bug 2.54).
    pub skipped: Vec<String>,
}

/// Maximum size of a TOML profile file (1 MiB).
const MAX_PROFILE_BYTES: u64 = 1024 * 1024;

fn parse_profile_str(content: &str, path: &Path) -> Result<ProfileContents> {
    let table: toml::Table =
        toml::from_str(content).with_context(|| format!("Invalid TOML in '{}'", path.display()))?;

    let mut contents = ProfileContents::default();
    for (key, value) in &table {
        // Support instant config profiles structured with `[options]` or
        // `[prompts]` sections while remaining 100% compatible with flat
        // `save_profile`/`load_profile` TOML files.
        if matches!(key.as_str(), "options" | "prompts")
            && let toml::Value::Table(sub) = value
        {
            for (sub_key, sub_val) in sub {
                if sub_key.trim().starts_with("__") {
                    anyhow::bail!(
                        "Reserved key '{}.{}' is not allowed inside [{}] in '{}'",
                        key,
                        sub_key,
                        key,
                        path.display()
                    );
                }
                if let Some(val_str) = toml_scalar_to_string(sub_val) {
                    contents.options.insert(sub_key.clone(), val_str);
                } else {
                    let full_key = format!("{key}.{sub_key}");
                    contents.skipped.push(full_key.clone());
                    tracing::debug!(
                        "profile '{}': key '{}' holds a non-scalar value ({:?}) and was skipped",
                        path.display(),
                        full_key,
                        sub_val
                    );
                }
            }
            continue;
        }
        let Some(val_str) = toml_scalar_to_string(value) else {
            // Non-scalar values cannot be a global option. Record the key
            // so the caller can TELL the operator which entry was skipped
            // instead of silently converging profile and live state.
            contents.skipped.push(key.clone());
            tracing::debug!(
                "profile '{}': key '{}' holds a non-scalar value ({:?}) and was skipped",
                path.display(),
                key,
                value
            );
            continue;
        };
        // Reserved session-state keys are split out; any other `__*` key is
        // rejected so a profile cannot inject internal transport state.
        match key.as_str() {
            MODULE_KEY => contents.module = Some(val_str),
            TARGET_KEY => contents.target = Some(val_str),
            other if other.trim().starts_with("__") => {
                anyhow::bail!(
                    "Reserved key '{}' is not allowed in profile '{}'",
                    other,
                    path.display()
                );
            }
            _ => {
                contents.options.insert(key.clone(), val_str);
            }
        }
    }
    Ok(contents)
}

pub fn load_profile(path: &Path) -> Result<ProfileContents> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(crate::native::io::O_NOFOLLOW);
    }
    let file = opts
        .open(path)
        .with_context(|| format!("Failed to read profile '{}'", path.display()))?;
    let mut raw = Vec::new();
    file.take(MAX_PROFILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .with_context(|| format!("Failed to read profile '{}'", path.display()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PROFILE_BYTES {
        anyhow::bail!(
            "Profile '{}' exceeds {} byte limit",
            path.display(),
            MAX_PROFILE_BYTES
        );
    }
    let content = String::from_utf8(raw)
        .with_context(|| format!("Profile '{}' is not valid UTF-8", path.display()))?;
    parse_profile_str(&content, path)
}

pub async fn load_profile_async(path: &Path) -> Result<ProfileContents> {
    use tokio::io::AsyncReadExt;
    let mut opts = tokio::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(crate::native::io::O_NOFOLLOW);
    let file = opts
        .open(path)
        .await
        .with_context(|| format!("Failed to read profile '{}'", path.display()))?;
    let mut raw = Vec::new();
    file.take(MAX_PROFILE_BYTES.saturating_add(1))
        .read_to_end(&mut raw)
        .await
        .with_context(|| format!("Failed to read profile '{}'", path.display()))?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PROFILE_BYTES {
        anyhow::bail!(
            "Profile '{}' exceeds {} byte limit",
            path.display(),
            MAX_PROFILE_BYTES
        );
    }
    let content = String::from_utf8(raw)
        .with_context(|| format!("Profile '{}' is not valid UTF-8", path.display()))?;
    parse_profile_str(&content, path)
}

fn toml_scalar_to_string(value: &toml::Value) -> Option<String> {
    match value {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Integer(i) => Some(i.to_string()),
        toml::Value::Float(f) => Some(f.to_string()),
        toml::Value::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Convert a parsed profile into an ephemeral [`crate::config::ModuleConfig`]
/// overlay without touching `~/.rustsploit/global_options.json`.
///
/// Framework option keys are canonicalised (`RPORT` -> `port`, `THREADS` ->
/// `concurrency`) and validated against [`crate::options`] so typos or bad
/// values fail loudly before any module runs.
pub fn profile_to_module_config(
    contents: &ProfileContents,
    mut base: crate::config::ModuleConfig,
) -> Result<crate::config::ModuleConfig> {
    let mut explicit_module_timeout: Option<u64> = None;
    let mut explicit_timeout: Option<u64> = None;

    for (raw_key, raw_value) in &contents.options {
        let key = crate::options::canonical_key(raw_key);
        if key.is_empty() || key.starts_with("__") {
            return Err(anyhow::anyhow!(
                "invalid option key '{}' in config profile",
                raw_key
            ));
        }
        let value = raw_value.trim();
        if let Some(spec) = crate::options::find(&key) {
            // `source_port = 0` explicitly clears the source port binding.
            if !(key == "source_port" && value == "0") {
                crate::options::validate(spec, value)
                    .with_context(|| format!("invalid config profile option '{raw_key}'"))?;
            }
            if key == "module_timeout"
                && let Ok(n) = value.parse::<u64>()
            {
                explicit_module_timeout = Some(n.clamp(1, 86_400));
            } else if key == "timeout"
                && let Ok(n) = value.parse::<u64>()
            {
                explicit_timeout = Some(n.clamp(1, 86_400));
            }
        }
        base.custom_prompts.insert(key, value.to_string());
    }

    if let Some(secs) = explicit_module_timeout.or(explicit_timeout) {
        base.timeout_secs = Some(secs);
    }
    Ok(base)
}

/// Load a TOML config profile for a single run (CLI `--config`, shell
/// `run --config <file>`, or `set config <file>`) without modifying persisted
/// global options.
pub fn load_run_config(
    path: &Path,
    base: crate::config::ModuleConfig,
) -> Result<(ProfileContents, crate::config::ModuleConfig)> {
    let contents = load_profile(path)?;
    if !contents.skipped.is_empty() {
        crate::meprintln!(
            "[!] Config profile '{}': {} entr{} skipped (not a string/number/bool): {}.",
            path.display(),
            contents.skipped.len(),
            if contents.skipped.len() == 1 {
                "y"
            } else {
                "ies"
            },
            contents.skipped.join(", ")
        );
    }
    let cfg = profile_to_module_config(&contents, base)
        .with_context(|| format!("Invalid config profile '{}'", path.display()))?;
    Ok((contents, cfg))
}

/// Put every global option back to `snapshot` (set the ones that were there,
/// remove the ones the profile added).
///
/// Used to roll a half-applied profile back: the documented contract is that a
/// profile is never half-applied, so a failure part-way through must undo the
/// options that already landed (bug 2.53).
async fn restore_options(snapshot: &HashMap<String, String>) -> Result<()> {
    let scope = crate::tenant::resolve();
    let go = scope.global_options();
    let current = go.all().await;
    let mut failures: Vec<String> = Vec::new();
    for (key, value) in snapshot {
        if !go.set(key, value).await {
            failures.push(format!("{key} = {value}"));
        }
    }
    // Keys the profile created that the snapshot did not have must be removed,
    // or they survive the rollback and leak into the next run.
    for key in current.keys() {
        if !snapshot.contains_key(key) && !go.unset(key).await {
            failures.push(format!("{key} could not be removed"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(anyhow::anyhow!(
            "could not restore global options: {}",
            failures.join(", ")
        ))
    }
}

/// Apply a profile's global options and report the rest to the caller.
///
/// Returns the parsed contents so the shell can also restore the selected
/// module and the target; the option count is `contents.options.len()`.
///
/// Parse-first means a corrupt profile fails before any option is touched. If
/// an option cannot be applied part-way through, the options already applied
/// are rolled back to the pre-profile snapshot before the error is returned —
/// a half-applied profile used to look like a success while the shell ran with
/// a mixture of old and new options (bug 2.53).
pub async fn apply_profile(path: &Path) -> Result<ProfileContents> {
    let contents = load_profile_async(path).await?;
    // Report the keys that could not be applied at all, with a count, so an
    // operator who pointed at a profile knows their entries were not all used
    // (bug 2.54).
    if !contents.skipped.is_empty() {
        crate::meprintln!(
            "[!] Profile '{}': {} entr{} skipped (not a string/number/bool): {}.",
            path.display(),
            contents.skipped.len(),
            if contents.skipped.len() == 1 {
                "y"
            } else {
                "ies"
            },
            contents.skipped.join(", ")
        );
    }
    let scope = crate::tenant::resolve();
    let go = scope.global_options();
    let before = go.all().await;
    let mut applied = 0usize;
    for (key, value) in &contents.options {
        let canonical = crate::options::canonical_key(key);
        if canonical.is_empty() || canonical.starts_with("__") {
            if applied > 0 {
                if let Err(restore_err) = restore_options(&before).await {
                    crate::meprintln!("[!] Profile rollback incomplete: {restore_err}");
                }
            }
            return Err(anyhow::anyhow!(
                "profile '{}' contains reserved or empty option key '{}'",
                path.display(),
                key
            ));
        }
        match go.set_checked(key, value).await {
            Ok(()) => {
                applied += 1;
            }
            Err(err) => {
                crate::meprintln!(
                    "[!] Profile '{}': could not apply option '{}' ({}) — rolled back the {} option(s) already applied.",
                    path.display(),
                    key,
                    err,
                    applied
                );
                if let Err(restore_err) = restore_options(&before).await {
                    // A failed rollback must be loud: the state is now neither the old
                    // one nor the profile's.
                    crate::meprintln!("[!] Profile rollback incomplete: {restore_err}");
                }
                return Err(anyhow::anyhow!(
                    "could not apply profile option '{}': {} \
                     ({} of {} options had been applied; rolled back)",
                    key,
                    err,
                    applied,
                    contents.options.len()
                ));
            }
        }
    }
    Ok(contents)
}

#[derive(Debug, Default, Clone)]
pub struct SaveProfileState<'a> {
    /// The selected module path, if any.
    pub module: Option<&'a str>,
    /// The current target, if any.
    pub target: Option<&'a str>,
}

pub async fn save_profile(path: &Path, state: &SaveProfileState<'_>) -> Result<()> {
    let opts = crate::tenant::resolve().global_options().all().await;
    let mut table = toml::Table::new();
    for (key, value) in &opts {
        table.insert(key.clone(), toml::Value::String(value.clone()));
    }
    // Session state, recorded under reserved keys so it never collides with a
    // real option and is skipped when the profile is applied.
    if let Some(module) = state.module {
        if !module.trim().is_empty() {
            table.insert(
                MODULE_KEY.to_string(),
                toml::Value::String(module.to_string()),
            );
        }
    }
    if let Some(target) = state.target {
        if !target.trim().is_empty() {
            table.insert(
                TARGET_KEY.to_string(),
                toml::Value::String(target.to_string()),
            );
        }
    }
    let content = toml::to_string_pretty(&table).context("Failed to serialize profile")?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        tokio::fs::create_dir_all(parent)
            .await
            .with_context(|| format!("Failed to create directory '{}'", parent.display()))?;
    }
    // Atomic write: a unique O_EXCL temp file created 0600, then rename. A
    // profile records the operator's session (target, options) and can carry
    // secrets, so it must never sit world-readable, and a crash mid-write must
    // not leave a half-written profile that the next load rejects as corrupt.
    crate::utils::persistence::atomic_write(path, content.as_bytes())
        .await
        .with_context(|| format!("Failed to write profile '{}'", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Panic-free check helpers: `#[test]` fns may return `Result`, so every
    /// assertion reports through `?` rather than the banned `assert!`.
    fn check_eq<T, E>(actual: T, expected: E, what: &str) -> Result<()>
    where
        T: PartialEq<E> + std::fmt::Debug,
        E: std::fmt::Debug,
    {
        if actual == expected {
            Ok(())
        } else {
            Err(anyhow::anyhow!(
                "{what}: expected {expected:?}, got {actual:?}"
            ))
        }
    }

    fn check(cond: bool, what: &str) -> Result<()> {
        if cond {
            Ok(())
        } else {
            Err(anyhow::anyhow!("{}", what))
        }
    }

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "rustsploit-profile-test-{}-{name}",
            std::process::id()
        ));
        p
    }

    /// A profile must round-trip the module and the target, not just the
    /// options. Before this was wired the file held options only, so
    /// `save_profile` / `load_profile` silently dropped the session state the
    /// command palette promises to restore.
    #[test]
    fn profile_round_trips_module_and_scope() -> Result<()> {
        let path = temp_path("state.toml");
        let tokio = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime")?;

        let state = SaveProfileState {
            module: Some("scanners/proxy_scanner"),
            target: Some("10.0.0.0/24"),
        };
        tokio
            .block_on(save_profile(&path, &state))
            .context("save")?;

        let contents = load_profile(&path).context("load")?;
        check_eq(
            contents.module.as_deref(),
            Some("scanners/proxy_scanner"),
            "module",
        )?;
        check_eq(contents.target.as_deref(), Some("10.0.0.0/24"), "target")?;
        // The reserved keys must be split out, never applied as options.
        check(
            !contents.options.contains_key(MODULE_KEY),
            "reserved module key must not leak into the option set",
        )?;
        check(
            !contents.options.contains_key(TARGET_KEY),
            "reserved target key must not leak into the option set",
        )?;

        check(
            std::fs::remove_file(&path).is_ok(),
            "temp profile should be removable",
        )?;
        Ok(())
    }

    /// A profile saved with no target must not silently clear one later.
    #[test]
    fn profile_without_scope_leaves_it_absent() -> Result<()> {
        let path = temp_path("notarget.toml");
        let tokio = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime")?;

        tokio
            .block_on(save_profile(&path, &SaveProfileState::default()))
            .context("save")?;

        let contents = load_profile(&path).context("load")?;
        check(contents.target.is_none(), "no target should be recorded")?;
        check(contents.module.is_none(), "no module should be recorded")?;

        check(
            std::fs::remove_file(&path).is_ok(),
            "temp profile should be removable",
        )?;
        Ok(())
    }

    /// A corrupt profile must be reported, not silently treated as empty.
    #[test]
    fn corrupt_profile_is_an_error_not_an_empty_load() -> Result<()> {
        let path = temp_path("corrupt.toml");
        std::fs::write(&path, "this is { not [ valid toml").context("write corrupt file")?;
        match load_profile(&path) {
            Ok(_) => Err(anyhow::anyhow!(
                "a corrupt profile must fail, not load as empty"
            )),
            Err(e) => {
                check(
                    e.to_string().contains("Invalid TOML"),
                    &format!("unexpected error: {e}"),
                )?;
                Ok(())
            }
        }
    }

    /// A missing profile must fail with a surfaced read error.
    #[test]
    fn missing_profile_is_an_error() -> Result<()> {
        let path = temp_path("does-not-exist.toml");
        match load_profile(&path) {
            Ok(_) => Err(anyhow::anyhow!(
                "a missing profile must fail, not load as empty"
            )),
            Err(e) => {
                check(
                    e.to_string().contains("Failed to read profile"),
                    &format!("unexpected error: {e}"),
                )?;
                Ok(())
            }
        }
    }

    #[test]
    fn run_config_supports_sections_and_canonicalizes_keys() -> Result<()> {
        let path = temp_path("run-config.toml");
        let toml_src = "\
__module = \"scanners/port_scanner\"
__target = \"10.0.0.1\"
timeout = 25

[options]
RPORT = 8443
THREADS = 12
source_port = 0

[prompts]
custom_key = \"hello\"
bad_nested = [1, 2]
";
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .context("build runtime")?;
        rt.block_on(crate::utils::persistence::atomic_write(
            &path,
            toml_src.as_bytes(),
        ))
        .context("write run-config")?;
        let (contents, cfg) = load_run_config(&path, crate::config::ModuleConfig::default())?;
        check_eq(
            contents.module.as_deref(),
            Some("scanners/port_scanner"),
            "module",
        )?;
        check_eq(contents.target.as_deref(), Some("10.0.0.1"), "target")?;
        check_eq(cfg.timeout_secs, Some(25), "timeout_secs")?;
        check_eq(
            cfg.custom_prompts.get("port").map(String::as_str),
            Some("8443"),
            "RPORT canonicalized to port",
        )?;
        check_eq(
            cfg.custom_prompts.get("concurrency").map(String::as_str),
            Some("12"),
            "THREADS canonicalized to concurrency",
        )?;
        check_eq(
            cfg.custom_prompts.get("source_port").map(String::as_str),
            Some("0"),
            "source_port=0 allowed",
        )?;
        check_eq(
            cfg.custom_prompts.get("custom_key").map(String::as_str),
            Some("hello"),
            "prompt key preserved",
        )?;
        check_eq(
            contents.skipped,
            vec!["prompts.bad_nested".to_string()],
            "non-scalar section entry recorded",
        )?;
        check(
            std::fs::remove_file(&path).is_ok(),
            "temp run-config should be removable",
        )?;
        Ok(())
    }

    #[test]
    fn run_config_rejects_invalid_framework_option() -> Result<()> {
        let mut contents = ProfileContents::default();
        contents
            .options
            .insert("port".to_string(), "not-a-port".to_string());
        match profile_to_module_config(&contents, crate::config::ModuleConfig::default()) {
            Ok(_) => Err(anyhow::anyhow!("invalid port should be rejected")),
            Err(e) => check(
                e.to_string().contains("port"),
                &format!("unexpected error: {e}"),
            ),
        }
    }
}
