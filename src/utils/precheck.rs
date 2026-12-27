// src/utils/precheck.rs
//
// Shared pre-flight validation for bulk (subnet/mass-scan) modules.
//
// The `Module::pre_check` hook the scheduler calls before fan-out used to be
// adopted by zero of the ~690 modules: a bad option (a mistyped port, a
// wordlist path that does not exist) was discovered once PER HOST, so a
// 65k-host subnet scan emitted 65k identical errors, or worse silently fell
// back to a default and the operator never learned their value was ignored.
//
// This helper is the one implementation shared by the bulk modules. It only
// validates values that are ALREADY resolved (global options / API-supplied
// `custom_prompts`) — it never prompts, so it cannot double-prompt in
// single-target mode, where answers are collected inside `run()`.

use anyhow::Result;

/// Option keys whose value must be an existing file when set.
const FILE_OPTION_KEYS: &[&str] = &[
    "username_wordlist",
    "password_wordlist",
    "wordlist",
    "credential_file",
    "cred_file_path",
    "target_file",
    "host_file",
];

/// Option keys whose value must be a valid port when set.
const PORT_OPTION_KEYS: &[&str] = &["port", "target_port"];

/// Validate the common bulk-module options carried by `ctx.options`.
///
/// Called from a module's `pre_check`. Errors carry the offending key and
/// value so the failure names the fix, not just the symptom.
pub(crate) async fn validate_common(ctx: &crate::module::ModuleCtx) -> Result<()> {
    for key in PORT_OPTION_KEYS {
        validate_port_key(ctx, key).await?;
    }

    for key in FILE_OPTION_KEYS {
        let Some(raw) = ctx.options.get(key) else {
            continue;
        };
        let value = raw.trim();
        if value.is_empty() {
            continue;
        }
        // A bare wordlist name may resolve to a built-in catalogue entry.
        if crate::utils::wordlist::catalogue().contains(&value) {
            continue;
        }
        let safe = crate::utils::sanitize::validate_safe_file_path(value).map_err(|e| {
            anyhow::anyhow!("option '{}' has invalid file path '{value}': {e}", key)
        })?;
        if std::path::Path::new(&safe).is_file() {
            continue;
        }
        anyhow::bail!(
            "option '{}' points at '{value}', which does not exist as a regular file (and is not a built-in wordlist name)",
            key
        );
    }
    Ok(())
}

/// Validate plus a module-specific numeric range check, for the modules that
/// prompt for their own bounded values (concurrency, timeout).
pub(crate) async fn validate_common_with(
    ctx: &crate::module::ModuleCtx,
    numeric_keys: &[(&str, u64, u64)],
) -> Result<()> {
    validate_common(ctx).await?;
    for (key, min, max) in numeric_keys {
        if let Some(raw) = ctx.options.get(key) {
            let value = raw.trim();
            if value.is_empty() {
                continue;
            }
            match value.parse::<u64>() {
                Ok(n) if n >= *min && n <= *max => {}
                _ => anyhow::bail!(
                    "option '{}' must be an integer {}..={} (got '{}')",
                    key,
                    min,
                    max,
                    value
                ),
            }
        }
    }
    Ok(())
}

/// Port-range validation for modules that prompt for their own service port
/// (the value may arrive via API `custom_prompts` without any prompting).
pub(crate) async fn validate_port_key(ctx: &crate::module::ModuleCtx, key: &str) -> Result<()> {
    let Some(raw) = ctx.options.get(key) else {
        return Ok(());
    };
    let value = raw.trim();
    if value.is_empty() {
        return Ok(());
    }
    match value.parse::<u16>() {
        Ok(0) => {
            anyhow::bail!("option '{}' must be a port 1-65535 (got '{value}')", key)
        }
        Ok(_) => Ok(()),
        Err(e) => {
            anyhow::bail!(
                "option '{}' must be a port 1-65535 (got '{value}': {e})",
                key
            )
        }
    }
}

#[cfg(test)]
mod tests {
    /// A missing wordlist path must fail the pre-flight with the key named,
    /// so the operator learns their option was ignored instead of the module
    /// silently using its default on every host.
    #[tokio::test]
    async fn missing_wordlist_fails_named() {
        let mut ctx = crate::module::ModuleCtx::new(crate::module::Target::Single(
            "203.0.113.10".to_string(),
        ));
        ctx.options
            .set("password_wordlist", "/definitely/not/here/rockyou.txt");
        let err = super::validate_common(&ctx)
            .await
            .expect_err("missing file must fail"); // audit-allow: test
        let msg = err.to_string();
        let has_key = msg.contains("password_wordlist");
        assert!(has_key, "error names the key: {msg}"); // audit-allow: test
    }

    /// A built-in wordlist name is accepted even though it is not a path.
    #[tokio::test]
    async fn builtin_wordlist_name_accepted() {
        let names = crate::utils::wordlist::catalogue();
        let Some(&first) = names.first() else {
            return;
        };
        let mut ctx = crate::module::ModuleCtx::new(crate::module::Target::Single(
            "203.0.113.10".to_string(),
        ));
        ctx.options.set("wordlist", first);
        super::validate_common(&ctx)
            .await
            .expect("built-in wordlist name must validate"); // audit-allow: test
    }

    /// A valid port and an invalid one.
    #[tokio::test]
    async fn port_validation() {
        let mut ctx = crate::module::ModuleCtx::new(crate::module::Target::Single(
            "203.0.113.10".to_string(),
        ));
        ctx.options.set("port", "9090");
        super::validate_common(&ctx).await.expect("9090 is a port"); // audit-allow: test
        ctx.options.set("port", "not-a-port");
        let err = super::validate_common(&ctx).await.expect_err("must fail"); // audit-allow: test
        assert!(err.to_string().contains("port")); // audit-allow: test
    }
}
