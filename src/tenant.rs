// src/tenant.rs
//
// Multi-tenant isolation for API mode. Each PQ session's `client_name`
// maps to a separate set of data stores (workspace, credentials, loot,
// options, jobs) so tenants cannot see or mutate each other's data.
//
// Shell mode does not set a tenant context and falls back to the
// process-global singletons, preserving backwards compatibility.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Context;
use once_cell::sync::Lazy;

use crate::cred_store::CredStore;
use crate::global_options::GlobalOptions;
use crate::jobs::JobManager;
use crate::loot::LootStore;
use crate::sessions::SessionStore;
use crate::socks::SocksProxy;
use crate::workspace::Workspace;

const MAX_TENANTS: usize = 256;

pub struct TenantData {
    pub workspace: Workspace,
    pub cred_store: CredStore,
    pub loot_store: LootStore,
    pub global_options: GlobalOptions,
    pub job_manager: JobManager,
    pub session_store: Arc<tokio::sync::Mutex<SessionStore>>,
    pub socks_proxy: SocksProxy,
    /// The tenant's on-disk root. Retained so shared utilities (the sweep
    /// accountability log) can place their files next to the stores they
    /// describe without re-deriving the path.
    pub base_dir: PathBuf,
}

impl TenantData {
    /// Build a tenant's stores under `base_dir`, creating the directory
    /// (0700) first. A creation failure is PROPAGATED (with context) instead
    /// of `eprintln!`-and-continue: constructing stores under a path that
    /// could not be produced made every later save fail opaquely while the
    /// tenant looked healthy.
    fn new(base_dir: PathBuf) -> anyhow::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&base_dir)
                .with_context(|| format!("creating tenant directory {}", base_dir.display()))?;
        }
        #[cfg(not(unix))]
        std::fs::create_dir_all(&base_dir)
            .with_context(|| format!("creating tenant directory {}", base_dir.display()))?;
        Ok(Self {
            workspace: Workspace::with_base_dir(base_dir.clone()),
            cred_store: CredStore::with_base_dir(base_dir.clone()),
            loot_store: LootStore::with_base_dir(base_dir.clone()),
            base_dir: base_dir.clone(),
            global_options: GlobalOptions::with_base_dir(base_dir),
            job_manager: JobManager::new(),
            session_store: Arc::new(tokio::sync::Mutex::new(SessionStore::new())),
            socks_proxy: SocksProxy::new(),
        })
    }

    /// A throwaway, isolated store for a tenant whose registration was
    /// REJECTED (name invalid after sanitization, or server at capacity).
    /// Keyed by full SHA-256 hex of raw `tenant_id` so distinct rejected names
    /// (e.g. `"a.b"` vs `"a/b"`) never collide on one shared store.
    fn ephemeral_rejected(tenant_id: &str) -> Arc<Self> {
        static EPHEMERAL: std::sync::LazyLock<std::sync::Mutex<HashMap<String, Arc<TenantData>>>> =
            std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
        let key = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(tenant_id.as_bytes()))
        };
        {
            let guard = EPHEMERAL.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.get(&key) {
                return existing.clone();
            }
        }
        let dir = ephemeral_rejected_dir(&key);
        tracing::warn!(
            "tenant '{}' rejected by registry — using isolated ephemeral store at {} \
             (writes will NOT persist to the real tenant store)",
            tenant_id,
            dir.display()
        );
        let data = Arc::new(Self::new(dir.clone()).unwrap_or_else(|e| {
            // Already in the degraded rejected-tenant path (no Result channel
            // out of `resolve()`); log and build anyway — writes will fail
            // loudly per-store rather than silently vanishing.
            tracing::error!("ephemeral tenant store creation failed: {e:#}");
            Self {
                workspace: Workspace::with_base_dir(dir.clone()),
                cred_store: CredStore::with_base_dir(dir.clone()),
                loot_store: LootStore::with_base_dir(dir.clone()),
                base_dir: dir.clone(),
                global_options: GlobalOptions::with_base_dir(dir),
                job_manager: JobManager::new(),
                session_store: Arc::new(tokio::sync::Mutex::new(SessionStore::new())),
                socks_proxy: SocksProxy::new(),
            }
        }));
        let mut guard = EPHEMERAL.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_TENANTS {
            // Drop idle entries so a flapping rejected tenant cannot grow the
            // memo without bound.
            guard.retain(|_, v| Arc::strong_count(v) > 1);
        }
        guard.entry(key).or_insert_with(|| data.clone()).clone()
    }
}

/// Directory for a rejected tenant's ephemeral store.
///
/// Placed inside a private `0700` directory under `$HOME/.rustsploit` (or a
/// unique random per-process `0700` temp directory when `$HOME` is unset),
/// keyed by the full SHA-256 hex of `tenant_id`, eliminating predictable `/tmp`
/// pre-creation / symlink TOCTOU attacks.
fn ephemeral_rejected_dir(hash_hex: &str) -> PathBuf {
    match crate::config::rustsploit_home_dir() {
        Ok(home) => {
            let root = home.join("rejected-tenants");
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                if let Err(e) = std::fs::DirBuilder::new()
                    .mode(0o700)
                    .recursive(true)
                    .create(&root)
                {
                    tracing::debug!("creating {}: {e}", root.display());
                }
            }
            return root.join(hash_hex);
        }
        Err(e) => {
            tracing::debug!("rustsploit home dir unavailable ({e}); using unique temp dir");
        }
    }
    let unique_parent = std::env::temp_dir().join(format!(
        "rustsploit-rejected-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4().simple()
    ));
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Err(e) = std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&unique_parent)
        {
            tracing::debug!("creating {}: {e}", unique_parent.display());
        }
    }
    unique_parent.join(hash_hex)
}

struct TenantRegistry {
    tenants: std::sync::RwLock<HashMap<String, Arc<TenantData>>>,
}

impl TenantRegistry {
    fn new() -> Self {
        Self {
            tenants: std::sync::RwLock::new(HashMap::new()),
        }
    }

    fn get_or_create(&self, tenant_id: &str) -> anyhow::Result<Arc<TenantData>> {
        let sanitized = sanitize_tenant_name(tenant_id);
        if sanitized.is_empty() {
            anyhow::bail!("tenant name is empty after sanitization");
        }
        // Defence-in-depth against the sanitiser's lossiness: it DROPS
        // characters, so two distinct client names ("alice.east" and
        // "aliceeast", or a >64-char name) would otherwise collapse onto one
        // registry key and one store — tenants reading each other's data.
        // Enrollment validates the charset upstream; enforcing canonicity
        // here means a name that survives to the registry is guaranteed to
        // sanitize to itself, so the mapping is injective.
        if sanitized != tenant_id {
            tracing::error!(
                "tenant id '{}' is not canonical (sanitizes to '{}') — refusing registration",
                tenant_id,
                sanitized
            );
            anyhow::bail!("tenant name must be 1-64 [a-zA-Z0-9_-] (got '{tenant_id}')");
        }
        {
            let tenants = self.tenants.read().unwrap_or_else(|e| e.into_inner());
            if let Some(data) = tenants.get(&sanitized) {
                return Ok(data.clone());
            }
        }
        // Capacity check + idle eviction happen under the write lock, but the
        // DISK I/O (creating the tenant's directories) must NOT: holding the
        // registry write lock across `TenantData::new` made a slow first
        // registration stall every other tenant's `resolve()`. The lock is
        // released here and re-acquired to insert.
        {
            let mut tenants = self.tenants.write().unwrap_or_else(|e| e.into_inner());
            if let Some(data) = tenants.get(&sanitized) {
                return Ok(data.clone());
            }
            // Evict tenants with no active references (Arc strong_count == 1 means only the registry holds it)
            if tenants.len() >= MAX_TENANTS {
                let before = tenants.len();
                tenants.retain(|name, data| {
                    // Keep a tenant that still has a live reference OR a running
                    // background job. Without the job check, a tenant whose WS
                    // connection has dropped (Arc count back to 1) but whose
                    // detached job is still running would be evicted — orphaning the
                    // job (invisible to list()/kill()) and re-routing its loot/
                    // findings into a freshly-created store on the next resolve().
                    let active =
                        Arc::strong_count(data) > 1 || data.job_manager.running_count() > 0;
                    if !active {
                        tracing::info!("Evicting idle tenant '{}' to make room", name);
                    }
                    active
                });
                let evicted = before - tenants.len();
                if evicted > 0 {
                    tracing::info!(
                        "Evicted {} idle tenant(s), {} remaining",
                        evicted,
                        tenants.len()
                    );
                }
            }
            if tenants.len() >= MAX_TENANTS {
                tracing::error!(
                    "Tenant cap ({}) reached — rejecting new tenant '{}' (all tenants active)",
                    MAX_TENANTS,
                    tenant_id
                );
                anyhow::bail!(
                    "server at capacity ({} active tenants) — connection refused",
                    MAX_TENANTS
                );
            }
        }
        // Disk I/O outside the registry write lock; a failure here propagates to the
        // caller (the PQ handshake layer refuses the connection) instead of
        // silently building a tenant over a directory that does not exist.
        let base_dir = tenant_base_dir_sanitized(&sanitized)?;
        let data = Arc::new(TenantData::new(base_dir)?);
        let mut tenants = self.tenants.write().unwrap_or_else(|e| e.into_inner());
        // Prefer a racing winner's Arc so every caller shares ONE store; our
        // freshly-created directories simply go unused.
        if let Some(existing) = tenants.get(&sanitized) {
            return Ok(existing.clone());
        }
        // Re-check MAX_TENANTS after re-acquiring the write lock (two concurrent
        // registrations that both passed the pre-I/O check would otherwise push
        // the map past MAX_TENANTS).
        if tenants.len() >= MAX_TENANTS {
            tenants.retain(|name, d| {
                let active = Arc::strong_count(d) > 1 || d.job_manager.running_count() > 0;
                if !active {
                    tracing::info!("Evicting idle tenant '{}' to make room", name);
                }
                active
            });
        }
        if tenants.len() >= MAX_TENANTS {
            anyhow::bail!(
                "server at capacity ({} active tenants) — connection refused",
                MAX_TENANTS
            );
        }
        tenants.insert(sanitized, data.clone());
        tracing::info!("Created tenant store for '{}'", tenant_id);
        Ok(data)
    }
}

static REGISTRY: Lazy<TenantRegistry> = Lazy::new(TenantRegistry::new);

tokio::task_local! {
    /// Task-local tenant identity. Set by the API dispatcher and WebSocket
    /// handler before invoking RPC handlers. Shell mode does not set this.
    pub static CURRENT_TENANT: String;
}

/// Reduce a tenant id to a filesystem-safe key.
///
/// Case is deliberately PRESERVED. Case-folding collapsed two distinct
/// enrolled clients ("Alice" and "alice") onto one registry key and one
/// on-disk directory, so they shared a single `TenantData` — the same loot,
/// credentials, workspace, options and jobs. That silently broke the
/// multi-tenant isolation guarantee.
///
/// Only ASCII alphanumerics, '-' and '_' survive; everything else is
/// dropped. Callers that accept an operator-supplied name must validate
/// the charset upstream (see `pq_middleware`'s registration check) because
/// dropping characters can map two distinct names onto the same key.
fn sanitize_tenant_name(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(64)
        .collect::<String>()
}

fn tenant_base_dir_sanitized(sanitized_name: &str) -> anyhow::Result<PathBuf> {
    Ok(crate::config::rustsploit_home_dir()?
        .join("tenants")
        .join(sanitized_name))
}

/// Resolved store references for the current request. Holds the Arc alive
/// so callers can borrow the per-tenant stores for the duration of the
/// RPC handler. When no tenant context is active (shell mode), accessors
/// return the process-global singletons.
pub struct Stores {
    tenant: Option<Arc<TenantData>>,
}

impl Stores {
    pub fn workspace(&self) -> &Workspace {
        match &self.tenant {
            Some(t) => &t.workspace,
            None => &crate::workspace::WORKSPACE,
        }
    }

    pub fn cred_store(&self) -> &CredStore {
        match &self.tenant {
            Some(t) => &t.cred_store,
            None => &crate::cred_store::CRED_STORE,
        }
    }

    pub fn loot_store(&self) -> &LootStore {
        match &self.tenant {
            Some(t) => &t.loot_store,
            None => &crate::loot::LOOT_STORE,
        }
    }

    pub fn global_options(&self) -> &GlobalOptions {
        match &self.tenant {
            Some(t) => &t.global_options,
            None => &crate::global_options::GLOBAL_OPTIONS,
        }
    }

    /// The active tenant's on-disk root (or the process-global `~/.rustsploit`
    /// in shell mode). Fails closed when `$HOME` is unset rather than falling
    /// back to `.`.
    pub fn base_dir(&self) -> anyhow::Result<PathBuf> {
        match &self.tenant {
            Some(t) => Ok(t.base_dir.clone()),
            None => crate::config::rustsploit_home_dir(),
        }
    }

    pub fn job_manager(&self) -> &JobManager {
        match &self.tenant {
            Some(t) => &t.job_manager,
            None => &crate::jobs::JOB_MANAGER,
        }
    }

    pub fn session_store(&self) -> Arc<tokio::sync::Mutex<SessionStore>> {
        match &self.tenant {
            Some(t) => t.session_store.clone(),
            None => crate::sessions::SESSION_STORE.clone(),
        }
    }

    pub fn socks_proxy(&self) -> &SocksProxy {
        match &self.tenant {
            Some(t) => &t.socks_proxy,
            None => crate::socks::global_proxy(),
        }
    }
}

/// Current tenant identity, checking the task-local `CURRENT_TENANT` first and
/// falling back to `RunContext::tenant_id` (matching `resolve()`).
pub(crate) fn current_tenant_id() -> Option<String> {
    CURRENT_TENANT
        .try_with(|t| t.clone())
        .ok()
        .or_else(crate::context::current_tenant_id)
}

/// Resolve the current tenant context and return store references.
///
/// Checks (in order):
/// 1. The task-local `CURRENT_TENANT` (set by API/WS dispatchers)
/// 2. The `RunContext::tenant_id` (set for module execution)
/// 3. Falls back to global singletons (shell mode)
///
/// If a tenant ID is present but the registry rejects it (cap reached,
/// invalid name), the caller gets an ISOLATED EPHEMERAL store rather than
/// the process-global singletons: silently routing a rejected tenant's
/// writes into shared storage would break multi-tenant isolation. The PQ
/// handshake layer is responsible for rejecting connections before they
/// get this far, so this path is defence-in-depth.
pub fn resolve() -> Stores {
    let tenant_id = current_tenant_id();
    let tenant = tenant_id.map(|id| match REGISTRY.get_or_create(&id) {
        Ok(data) => data,
        Err(e) => {
            tracing::error!(
                "tenant resolve failed for '{}': {} — isolating into an ephemeral store",
                id,
                e
            );
            TenantData::ephemeral_rejected(&id)
        }
    });
    Stores { tenant }
}

/// Resolve stores for a specific tenant by name. Returns `Err` if the
/// tenant cannot be created (cap reached, invalid name after sanitization).
pub fn resolve_for(tenant_id: &str) -> anyhow::Result<Stores> {
    let data = REGISTRY
        .get_or_create(tenant_id)
        .with_context(|| format!("resolving tenant '{tenant_id}'"))?;
    Ok(Stores { tenant: Some(data) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two enrolled clients whose names differ only in case must be TWO
    /// different tenants.
    ///
    /// The sanitiser used to case-fold, which collapsed "Alice" and "alice"
    /// onto one registry key and one on-disk directory — so they shared the
    /// same loot, credentials, workspace, options and jobs, breaking the
    /// multi-tenant isolation guarantee.
    #[test]
    fn tenant_names_preserve_case() {
        let a = sanitize_tenant_name("Alice");
        let b = sanitize_tenant_name("alice");
        assert_ne!(a, b, "tenant names must not be case-folded"); // audit-allow: test
        assert_eq!(a, "Alice"); // audit-allow: test
        assert_eq!(b, "alice"); // audit-allow: test
    }

    #[test]
    fn tenant_name_is_filesystem_safe() {
        assert_eq!(sanitize_tenant_name("acme-corp_1"), "acme-corp_1"); // audit-allow: test
        // Path separators and traversal must be stripped, not passed through.
        assert_eq!(sanitize_tenant_name("../../etc"), "etc"); // audit-allow: test
        assert_eq!(sanitize_tenant_name("a/b"), "ab"); // audit-allow: test
        // Over-long names are truncated.
        let long = "x".repeat(200);
        assert_eq!(sanitize_tenant_name(&long).len(), 64); // audit-allow: test
    }

    /// The sanitiser drops characters, so two distinct names can map to the
    /// same key. Registration validates the charset upstream AND the registry
    /// refuses non-canonical names, so the mapping is injective in practice.
    #[test]
    fn tenant_name_charset_is_validated_upstream_not_here() {
        // "a.b" -> "ab" and "ab" -> "ab" collide under the sanitiser alone.
        assert_eq!(sanitize_tenant_name("a.b"), sanitize_tenant_name("ab")); // audit-allow: test
    }

    /// A non-canonical tenant name must be REFUSED by the registry rather
    /// than silently merged onto another tenant's store.
    #[test]
    fn registry_rejects_non_canonical_tenant_names() {
        let registry = TenantRegistry::new();
        // "a.b" sanitises to "ab": registering it would merge it with "ab".
        assert!(registry.get_or_create("a.b").is_err()); // audit-allow: test
        // A canonical name registers fine and keeps its exact identity.
        let data = match registry.get_or_create("alice-east_1") {
            Ok(d) => d,
            Err(e) => panic!("canonical tenant name rejected: {e}"), // audit-allow: test
        };
        assert_eq!(data.base_dir.ends_with("alice-east_1"), true); // audit-allow: test
        // A second resolve returns the SAME store (one Arc), not a fresh one.
        let again = match registry.get_or_create("alice-east_1") {
            Ok(d) => d,
            Err(e) => panic!("canonical tenant name rejected on re-resolve: {e}"), // audit-allow: test
        };
        assert!(Arc::ptr_eq(&data, &again)); // audit-allow: test
    }
}
