// src/utils/spawn.rs
//
// `spawn_scoped` — spawn a future that inherits the caller's tokio
// task-locals.
//
// Tokio task-locals (`RUN_CONTEXT`, `CURRENT_TENANT`, `OUTPUT_BUFFER`) are
// NOT inherited across `tokio::spawn`. The framework depends on all three
// inside per-host tasks: without them a spawned task silently reverts to the
// process-global config (losing `api_mode` and API-supplied `custom_prompts`),
// loses the tenant's stores, and writes console output to the real stdout
// instead of the capturing buffer. That produced real incidents — background
// jobs whose captured output contained only framing lines, and an auto-save
// firing for an API run that had disabled it — and the workaround spread to
// ~18 hand-written re-scoping sites, each with a comment explaining the
// incident that taught us.
//
// This helper is the single, tested implementation. NEW code must use it;
// existing sites are being migrated onto it.

use std::future::Future;
use std::sync::Arc;

/// Snapshot of the three task-locals a spawned task must inherit.
#[derive(Clone)]
struct TaskScope {
    run_context: Option<Arc<crate::context::RunContext>>,
    tenant: Option<String>,
    output_buffer: Option<crate::output::OutputBuffer>,
}

impl TaskScope {
    fn capture() -> Self {
        Self {
            run_context: crate::context::RUN_CONTEXT.try_with(|c| c.clone()).ok(),
            tenant: crate::tenant::CURRENT_TENANT.try_with(|t| t.clone()).ok(),
            output_buffer: crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).ok(),
        }
    }

    /// Wrap `future` so it observes exactly the values captured above. Each
    /// `scope` is applied only when the corresponding task-local was set, so
    /// a task spawned from the shell (no context) behaves exactly as before.
    async fn run<F: Future + Send>(self, future: F) -> F::Output {
        let inner = async move {
            match self.run_context {
                Some(ctx) => {
                    crate::context::RUN_CONTEXT
                        .scope(ctx, async move {
                            match self.tenant {
                                Some(tenant) => {
                                    crate::tenant::CURRENT_TENANT
                                        .scope(tenant, async move {
                                            match self.output_buffer {
                                                Some(buf) => {
                                                    crate::output::OUTPUT_BUFFER
                                                        .scope(buf, future)
                                                        .await
                                                }
                                                None => future.await,
                                            }
                                        })
                                        .await
                                }
                                None => match self.output_buffer {
                                    Some(buf) => {
                                        crate::output::OUTPUT_BUFFER.scope(buf, future).await
                                    }
                                    None => future.await,
                                },
                            }
                        })
                        .await
                }
                None => match self.tenant {
                    Some(tenant) => {
                        crate::tenant::CURRENT_TENANT
                            .scope(tenant, async move {
                                match self.output_buffer {
                                    Some(buf) => {
                                        crate::output::OUTPUT_BUFFER.scope(buf, future).await
                                    }
                                    None => future.await,
                                }
                            })
                            .await
                    }
                    None => match self.output_buffer {
                        Some(buf) => crate::output::OUTPUT_BUFFER.scope(buf, future).await,
                        None => future.await,
                    },
                },
            }
        };
        inner.await
    }
}

/// Spawn a task that inherits the caller's run context, tenant identity and
/// output buffer. Semantically `tokio::spawn`, minus the task-local trap.
pub fn spawn_scoped<F>(future: F) -> tokio::task::JoinHandle<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    let scope = TaskScope::capture();
    tokio::spawn(async move { scope.run(future).await })
}

/// Spawn a task with an explicit cancellation race, inheriting task-locals
/// like [`spawn_scoped`]. The task is joined by the caller, so a panic is
/// surfaced as a `JoinError` instead of being absorbed by a dropped handle.
pub fn spawn_scoped_joinset<F>(joinset: &mut tokio::task::JoinSet<()>, future: F)
where
    F: Future<Output = ()> + Send + 'static,
{
    let scope = TaskScope::capture();
    joinset.spawn(async move { scope.run(future).await });
}

#[cfg(test)]
mod tests {
    /// A future spawned via `spawn_scoped` must observe the caller's
    /// `OUTPUT_BUFFER`; the same future under a bare `tokio::spawn` must not.
    /// Losing that task-local is the regression that made background jobs lose
    /// their findings to the real stdout.
    #[tokio::test]
    async fn output_buffer_is_inherited_by_spawn_scoped_only() {
        use crate::output::OutputBuffer;
        let buf = OutputBuffer::new();
        let inside_scoped = crate::output::OUTPUT_BUFFER
            .scope(buf, async {
                let handle = super::spawn_scoped(async {
                    crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).is_ok()
                });
                match handle.await {
                    Ok(inside) => inside,
                    Err(e) => panic!("spawn_scoped task failed: {e}"), // audit-allow: test
                }
            })
            .await;
        assert!(
            // audit-allow: test
            inside_scoped,
            "spawn_scoped dropped the OUTPUT_BUFFER task-local"
        );

        let inside_bare =
            tokio::spawn(async { crate::output::OUTPUT_BUFFER.try_with(|b| b.clone()).is_ok() })
                .await
                .expect("bare spawn failed"); // audit-allow: test
        assert!(
            // audit-allow: test
            !inside_bare,
            "control: a bare tokio::spawn unexpectedly saw the task-local"
        );
    }
}
