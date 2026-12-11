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
            _ => continue,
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

/// Apply a profile's global options and report the rest to the caller.
///
/// Returns the parsed contents so the shell can also restore the selected
/// module and the target; the option count is `contents.options.len()`.
pub async fn read_profile(path: &Path) -> Result<ProfileContents> {
    load_profile(path)
}

pub async fn apply_profile(path: &Path) -> Result<ProfileContents> {
    // Parse everything first, so a corrupt profile fails before any option is
    // touched — never half-applied.
    let contents = load_profile(path)?;
    let go = &crate::global_options::GLOBAL_OPTIONS;
    for (key, value) in &contents.options {
        // `set` returns false when the key/value is too long or the store is
        // full; surface it instead of dropping the bool, so a profile that
        // cannot be applied is not reported as a success.
        if !go.set(key, value).await {
            return Err(anyhow::anyhow!(
                "Could not apply profile option '{}': value is too long or the                  option store is full",
                key
            ));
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
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory '{}'", parent.display()))?;
    }
    std::fs::write(path, content)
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
    fn profile_round_trips_module_and_target() -> Result<()> {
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
    fn profile_without_target_leaves_it_absent() -> Result<()> {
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
