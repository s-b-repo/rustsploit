use std::process::Stdio;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Wall-clock budget for a single request/response round trip.
///
/// Only `call_tool` used to be bounded: `initialize`, `list_tools`,
/// `list_resources` and `read_resource` awaited `send_request` with no timeout,
/// so a server that accepted the write but never answered wedged the caller
/// forever. `connect` still has no timeout because a slow `Command::spawn` is a
/// different failure (reported with context), not a protocol hang.
const DEFAULT_CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// MCP client that communicates with an external MCP server over stdio JSON-RPC.
pub struct McpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl Drop for McpClient {
    /// Reap the spawned subprocess even when a caller abandons the client.
    ///
    /// `close()` consumes `self`, so every call site that returns an `Err`
    /// after `connect()` (a failed `initialize`, `list_tools`,
    /// `call_tool`, …) left the struct to be dropped without `kill()`, and
    /// tokio's `Child` drop only detaches — the MCP server kept running with
    /// its stdio pipes still held.
    fn drop(&mut self) {
        // `start_kill` is non-blocking and won't leave an un-awaited future;
        // a child that already exited is a no-op. Drop cannot propagate an
        // error, so the outcome is surfaced through tracing rather than
        // discarded.
        if let Err(e) = self.child.start_kill() {
            tracing::warn!("failed to terminate MCP server subprocess: {e}");
        }
    }
}

impl McpClient {
    /// Spawn an MCP server subprocess and prepare for JSON-RPC communication.
    pub async fn connect(command: &str, args: &[&str]) -> Result<Self> {
        let mut child = Command::new(command)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .with_context(|| format!("Failed to spawn MCP server: {} {:?}", command, args))?;

        let stdin = child
            .stdin
            .take()
            .context("Failed to capture child stdin")?;
        let stdout_raw = child
            .stdout
            .take()
            .context("Failed to capture child stdout")?;
        let stdout = BufReader::new(stdout_raw);

        Ok(Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        })
    }

    /// Send the `initialize` handshake, follow up with the required
    /// `notifications/initialized` notification, and return the server
    /// capabilities.
    pub async fn initialize(&mut self) -> Result<Value> {
        let result = self
            .call_rpc(
                "initialize",
                Some(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "rustsploit-mcp-client",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                })),
            )
            .await?;

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        let send_res = {
            let stdin = self.stdin.as_mut().context("stdin unavailable")?;
            let notif_fut = async move {
                let line = serde_json::to_string(&notif)
                    .context("Failed to serialize notifications/initialized")?;
                stdin
                    .write_all(line.as_bytes())
                    .await
                    .context("Failed to write notifications/initialized")?;
                stdin
                    .write_all(b"\n")
                    .await
                    .context("Failed to write newline")?;
                stdin
                    .flush()
                    .await
                    .context("Failed to flush notifications/initialized")?;
                Ok::<Value, anyhow::Error>(Value::Null)
            };
            Self::timed(notif_fut, "notifications/initialized").await
        };
        if let Err(e) = send_res {
            drop(self.stdin.take());
            return Err(e);
        }
        Ok(result)
    }

    /// List all tools offered by the remote server.
    pub async fn list_tools(&mut self) -> Result<Vec<Value>> {
        let result = self.call_rpc("tools/list", None).await?;
        // A response with no `tools` array is a protocol violation, not "the
        // server has no tools": returning an empty Vec here made a broken
        // server indistinguishable from a working one with nothing to offer.
        let tools = result
            .get("tools")
            .ok_or_else(|| anyhow::anyhow!("MCP tools/list response carries no 'tools' array"))?;
        let tools = tools
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("MCP tools/list 'tools' is not an array"))?;
        Ok(tools.clone())
    }

    /// Call a tool on the remote server (30s timeout).
    pub async fn call_tool(&mut self, name: &str, args: Value) -> Result<Value> {
        self.call_rpc(
            "tools/call",
            Some(json!({
                "name": name,
                "arguments": args
            })),
        )
        .await
    }

    /// List all resources offered by the remote server.
    pub async fn list_resources(&mut self) -> Result<Vec<Value>> {
        let result = self.call_rpc("resources/list", None).await?;
        let resources = result.get("resources").ok_or_else(|| {
            anyhow::anyhow!("MCP resources/list response carries no 'resources' array")
        })?;
        let resources = resources
            .as_array()
            .ok_or_else(|| anyhow::anyhow!("MCP resources/list 'resources' is not an array"))?;
        Ok(resources.clone())
    }

    /// Read a resource by URI from the remote server.
    pub async fn read_resource(&mut self, uri: &str) -> Result<Value> {
        self.call_rpc("resources/read", Some(json!({ "uri": uri })))
            .await
    }

    /// Execute one JSON-RPC request/response cycle under `DEFAULT_CALL_TIMEOUT`.
    /// Poisons the stdio transport on timeout or framing/I/O errors so a
    /// partially written request or unread oversized line cannot desynchronize
    /// subsequent calls.
    async fn call_rpc(&mut self, method: &str, params: Option<Value>) -> Result<Value> {
        let id = self.next_id();
        let stdin = self
            .stdin
            .as_mut()
            .context("MCP client transport closed or poisoned after an earlier error")?;
        match tokio::time::timeout(
            DEFAULT_CALL_TIMEOUT,
            send_request(stdin, &mut self.stdout, id, method, params),
        )
        .await
        {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(SendError::ServerError(e))) => Err(e),
            Ok(Err(SendError::Transport(e))) => {
                drop(self.stdin.take());
                Err(e)
            }
            Err(elapsed) => {
                drop(self.stdin.take());
                Err(anyhow::anyhow!(
                    "MCP {} timed out after {}s ({})",
                    method,
                    DEFAULT_CALL_TIMEOUT.as_secs_f64(),
                    elapsed
                ))
            }
        }
    }

    /// Await one request/response round trip under the per-call budget.
    ///
    /// Every method goes through here so no transport call can hang the client
    /// forever: `initialize`, `list_tools`, `list_resources` and `read_resource`
    /// were previously unbounded while `call_tool` alone had a 30s cap.
    async fn timed<F>(fut: F, method: &str) -> Result<Value>
    where
        F: std::future::Future<Output = Result<Value>>,
    {
        Self::timed_with(fut, method, DEFAULT_CALL_TIMEOUT).await
    }

    /// `timed` with an explicit budget — the seam the timeout unit test drives.
    async fn timed_with<F>(fut: F, method: &str, budget: std::time::Duration) -> Result<Value>
    where
        F: std::future::Future<Output = Result<Value>>,
    {
        match tokio::time::timeout(budget, fut).await {
            Ok(res) => res,
            Err(elapsed) => Err(anyhow::anyhow!(
                "MCP {} timed out after {}s ({})",
                method,
                budget.as_secs_f64(),
                elapsed
            )),
        }
    }

    /// Shut down the MCP server subprocess gracefully.
    pub async fn close(mut self) -> Result<()> {
        // `Option::take` drops the write end of the pipe inside this method.
        // A bound `Drop` impl forbids moving a field out of `self`, and the
        // dropped stdin is what makes a pipe-coupled server see EOF and exit,
        // so the Option is the mechanism rather than a compile-error workaround.
        drop(self.stdin.take());
        match tokio::time::timeout(std::time::Duration::from_secs(5), self.child.wait()).await {
            Ok(Ok(status)) => {
                tracing::trace!("MCP server exited: {status}");
                return Ok(());
            }
            Ok(Err(e)) => {
                tracing::warn!("MCP server wait error: {}", e);
            }
            Err(e) => {
                tracing::warn!("MCP server did not exit within 5s ({e}), killing");
            }
        }
        if let Err(e) = self.child.kill().await {
            tracing::warn!("Failed to kill MCP server: {}", e);
        }
        Ok(())
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

//// Turn a matched JSON-RPC response into the client's result value.
///
/// A response that carries neither `error` nor `result` is malformed; answering
/// with `Value::Null` here made a broken server look like one that returned an
/// empty payload, which callers then reported as "no data" instead of a
/// protocol failure.
fn matched_result(response: &Value, id: u64) -> Result<Value> {
    if let Some(error) = response.get("error") {
        let msg = error
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("Unknown error");
        let code = error.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        anyhow::bail!("MCP server error (code {}): {}", code, msg);
    }
    match response.get("result") {
        Some(v) => Ok(v.clone()),
        None => anyhow::bail!(
            "MCP server response {} carries neither 'result' nor 'error'",
            id
        ),
    }
}

enum SendError {
    /// Server returned a well-formed JSON-RPC error object; framing is intact.
    ServerError(anyhow::Error),
    /// I/O, framing, UTF-8, JSON, or size-limit error; stream may be desynced.
    Transport(anyhow::Error),
}

/// Send a JSON-RPC 2.0 request and read the response.
async fn send_request(
    stdin: &mut ChildStdin,
    stdout: &mut BufReader<ChildStdout>,
    id: u64,
    method: &str,
    params: Option<Value>,
) -> std::result::Result<Value, SendError> {
    // Build the JSON-RPC request object
    let mut request = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
    });
    if let Some(p) = params
        && let Some(obj) = request.as_object_mut()
    {
        obj.insert("params".to_string(), p);
    }

    // Serialize and send as a single line
    let line = serde_json::to_string(&request)
        .context("Failed to serialize JSON-RPC request")
        .map_err(SendError::Transport)?;
    stdin
        .write_all(line.as_bytes())
        .await
        .context("Failed to write to child stdin")
        .map_err(SendError::Transport)?;
    stdin
        .write_all(b"\n")
        .await
        .context("Failed to write newline")
        .map_err(SendError::Transport)?;
    stdin
        .flush()
        .await
        .context("Failed to flush child stdin")
        .map_err(SendError::Transport)?;

    // Read response lines until we get one with a matching id.
    // Servers may emit notifications (no id) or server-initiated requests
    // (both "method" and "id") interleaved with responses.
    // Bounded read: a malicious/buggy MCP server could otherwise stream an
    // unterminated multi-GB line and force the client to buffer it all into
    // memory (OOM). Cap each line like the server side does, and surface
    // non-UTF-8 instead of lossy-decoding it.
    const MAX_RESP_BYTES: usize = 16 * 1024 * 1024;
    const MAX_RESP_BYTES_U64: u64 = 16 * 1024 * 1024;
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        let n = (&mut *stdout)
            .take(MAX_RESP_BYTES_U64 + 1)
            .read_until(b'\n', &mut raw)
            .await
            .context("Failed to read from child stdout")
            .map_err(SendError::Transport)?;
        if n == 0 {
            return Err(SendError::Transport(anyhow::anyhow!(
                "MCP server closed stdout before responding to request {}",
                id
            )));
        }
        if raw.len() > MAX_RESP_BYTES {
            return Err(SendError::Transport(anyhow::anyhow!(
                "MCP server response exceeded {} byte line limit",
                MAX_RESP_BYTES
            )));
        }

        let trimmed = match std::str::from_utf8(&raw) {
            Ok(s) => s.trim(),
            Err(e) => {
                return Err(SendError::Transport(anyhow::anyhow!(
                    "MCP server sent a non-UTF-8 response: {e}"
                )));
            }
        };
        if trimmed.is_empty() {
            continue;
        }

        let response: Value = serde_json::from_str(trimmed)
            .context("Failed to parse JSON-RPC response")
            .map_err(SendError::Transport)?;

        // Messages carrying "method" are notifications or server-initiated
        // requests — never responses to our pending call, even if their id
        // happens to match ours.
        if response.get("method").is_some() {
            if let Some(req_id) = response.get("id") {
                let reply = json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": "Method not supported by client"
                    }
                });
                let reply_line = serde_json::to_string(&reply)
                    .context("Failed to serialize server-request error reply")
                    .map_err(SendError::Transport)?;
                stdin
                    .write_all(reply_line.as_bytes())
                    .await
                    .context("Failed to write error reply to child stdin")
                    .map_err(SendError::Transport)?;
                stdin
                    .write_all(b"\n")
                    .await
                    .context("Failed to write newline")
                    .map_err(SendError::Transport)?;
                stdin
                    .flush()
                    .await
                    .context("Failed to flush child stdin")
                    .map_err(SendError::Transport)?;
            }
            continue;
        }

        // Check if this is a response (no "method", has "id") matching our request
        if let Some(resp_id) = response.get("id")
            && resp_id.as_u64() == Some(id)
        {
            return matched_result(&response, id).map_err(SendError::ServerError);
        }
        // Different response id -- skip and keep reading
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A round trip that never completes must surface as a timeout error, not a
    /// hang. Only `call_tool` used to be bounded, so this pins the bound the
    /// other four methods now share.
    #[tokio::test]
    async fn hung_server_times_out() {
        let fut = std::future::pending::<Result<Value>>();
        let err = McpClient::timed_with(fut, "test/method", std::time::Duration::from_millis(50))
            .await
            .expect_err("a pending round trip must not be reported as success"); // audit-allow: test
        assert!(err.to_string().contains("timed out")); // audit-allow: test
    }

    /// A malformed response (neither `result` nor `error`) must be an error:
    /// `Value::Null` here read as "the server returned nothing".
    #[test]
    fn malformed_response_is_not_null() {
        let body = json!({"jsonrpc": "2.0", "id": 7});
        let err = matched_result(&body, 7).expect_err("a result-less response must fail"); // audit-allow: test
        assert!(err.to_string().contains("neither 'result' nor 'error'")); // audit-allow: test
    }

    /// A well-formed `result` (including a legitimate JSON `null`) passes
    /// through untouched, and a JSON-RPC `error` is reported with its code.
    #[test]
    fn wellformed_response_round_trips() {
        let ok = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}});
        let got_ok = matched_result(&ok, 1).unwrap_or(Value::Null);
        assert_eq!(got_ok, json!({"tools": []})); // audit-allow: test
        let explicit_null = json!({"jsonrpc": "2.0", "id": 2, "result": null});
        let got_null = matched_result(&explicit_null, 2).unwrap_or(json!("x"));
        assert_eq!(got_null, Value::Null); // audit-allow: test
        let failed =
            json!({"jsonrpc": "2.0", "id": 3, "error": {"code": -32601, "message": "nope"}});
        let err = matched_result(&failed, 3).expect_err("an error response must fail"); // audit-allow: test
        assert!(err.to_string().contains("-32601")); // audit-allow: test
        assert!(err.to_string().contains("nope")); // audit-allow: test
    }
}
