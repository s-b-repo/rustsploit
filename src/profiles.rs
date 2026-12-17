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

pub fn load_profile(path: &Path) -> Result<ProfileContents> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read profile '{}'", path.display()))?;

    let table: toml::Table = toml::from_str(&content)
        .with_context(|| format!("Invalid TOML in '{}'", path.display()))?;

    let mut contents = ProfileContents::default();
    for (key, value) in &table {
        let val_str = match value {
            toml::Value::String(s) => s.clone(),
            toml::Value::Integer(i) => i.to_string(),
            toml::Value::Float(f) => f.to_string(),
            toml::Value::Boolean(b) => b.to_string(),
            other => {
                // Non-scalar values cannot be a global option. Record the key
                // so the caller can TELL the operator which entry was skipped
                // instead of silently converging profile and live state.
                contents.skipped.push(key.clone());
                tracing::debug!(
                    "profile '{}': key '{}' holds a non-scalar value ({:?}) and was skipped",
                    path.display(),
                    key,
                    other
                );
                continue;
            }
        };
        // Reserved session-state keys are split out; everything else is an
        // option.
        match key.as_str() {
            MODULE_KEY => contents.module = Some(val_str),
            TARGET_KEY => contents.target = Some(val_str),
            _ => {
                contents.options.insert(key.clone(), val_str);
            }
        }
    }
    Ok(contents)
}

/// Put every global option back to `snapshot` (set the ones that were there,
/// remove the ones the profile added).
///
/// Used to roll a half-applied profile back: the documented contract is that a
/// profile is never half-applied, so a failure part-way through must undo the
/// options that already landed (bug 2.53).
async fn restore_options(snapshot: &HashMap<String, String>) -> Result<()> {
    let go = &crate::global_options::GLOBAL_OPTIONS;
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
    let contents = load_profile(path)?;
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
    let go = &crate::global_options::GLOBAL_OPTIONS;
    let before = go.all().await;
    let mut applied = 0usize;
    for (key, value) in &contents.options {
        // `set` returns false when the key/value is too long or the store is
        // full; roll back and surface it instead of dropping the bool, so a
        // profile that cannot be applied is not reported as a success.
        if go.set(key, value).await {
            applied += 1;
            continue;
        }
        crate::meprintln!(
            "[!] Profile '{}': could not apply option '{}' — rolled back the {} option(s) already applied.",
            path.display(),
            key,
            applied
        );
        if let Err(restore_err) = restore_options(&before).await {
            // A failed rollback must be loud: the state is now neither the old
            // one nor the profile's.
            crate::meprintln!("[!] Profile rollback incomplete: {restore_err}");
        }
        return Err(anyhow::anyhow!(
            "could not apply profile option '{}': the value is too long or the option store is full \
             ({} of {} options had been applied; rolled back)",
            key,
            applied,
            contents.options.len()
        ));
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
    let opts = crate::global_options::GLOBAL_OPTIONS.all().await;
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
    if let Some(parent) = path.parent() {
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
}
