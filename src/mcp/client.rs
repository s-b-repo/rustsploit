use std::process::Stdio;

use anyhow::{Context, Result};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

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

    /// Send the `initialize` handshake and return the server capabilities.
    pub async fn initialize(&mut self) -> Result<Value> {
        let id = self.next_id();
        send_request(
            self.stdin.as_mut().context("stdin unavailable")?,
            &mut self.stdout,
            id,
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
        .await
    }

    /// List all tools offered by the remote server.
    pub async fn list_tools(&mut self) -> Result<Vec<Value>> {
        let id = self.next_id();
        let stdin = self.stdin.as_mut().context("stdin unavailable")?;
        let result = send_request(stdin, &mut self.stdout, id, "tools/list", None).await?;
        let tools = result
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(tools)
    }

    /// Call a tool on the remote server (30s timeout).
    pub async fn call_tool(&mut self, name: &str, args: Value) -> Result<Value> {
        let id = self.next_id();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            send_request(
                self.stdin.as_mut().context("stdin unavailable")?,
                &mut self.stdout,
                id,
                "tools/call",
                Some(json!({
                    "name": name,
                    "arguments": args
                })),
            ),
        )
        .await
        .context("MCP tool call timed out after 30s")?
    }

    /// List all resources offered by the remote server.
    pub async fn list_resources(&mut self) -> Result<Vec<Value>> {
        let id = self.next_id();
        let result = send_request(
            self.stdin.as_mut().context("stdin unavailable")?,
            &mut self.stdout,
            id,
            "resources/list",
            None,
        )
        .await?;
        let resources = result
            .get("resources")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(resources)
    }

    /// Read a resource by URI from the remote server.
    pub async fn read_resource(&mut self, uri: &str) -> Result<Value> {
        let id = self.next_id();
        send_request(
            self.stdin.as_mut().context("stdin unavailable")?,
            &mut self.stdout,
            id,
            "resources/read",
            Some(json!({ "uri": uri })),
        )
        .await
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
                eprintln!("[!] MCP server wait error: {}", e);
            }
            Err(e) => {
                eprintln!("[!] MCP server did not exit within 5s ({e}), killing");
            }
        }
        if let Err(e) = self.child.kill().await {
            eprintln!("[!] Failed to kill MCP server: {}", e);
        }
        Ok(())
    }

    fn next_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        id
    }
}

/// Send a JSON-RPC 2.0 request and read the response.
async fn send_request(
    stdin: &mut ChildStdin,
    stdout: &mut BufReader<ChildStdout>,
    id: u64,
    method: &str,
    params: Option<Value>,
) -> Result<Value> {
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
    let line = serde_json::to_string(&request).context("Failed to serialize JSON-RPC request")?;
    stdin
        .write_all(line.as_bytes())
        .await
        .context("Failed to write to child stdin")?;
    stdin
        .write_all(b"\n")
        .await
        .context("Failed to write newline")?;
    stdin.flush().await.context("Failed to flush child stdin")?;

    // Read response lines until we get one with a matching id.
    // Servers may emit notifications (no id) interleaved with responses.
    // Bounded read: a malicious/buggy MCP server could otherwise stream an
    // unterminated multi-GB line and force the client to buffer it all into
    // memory (OOM). Cap each line like the server side does, and surface
    // non-UTF-8 instead of lossy-decoding it.
    const MAX_RESP_BYTES: usize = 16 * 1024 * 1024;
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        let n = (&mut *stdout)
            .take(MAX_RESP_BYTES as u64 + 1)
            .read_until(b'\n', &mut raw)
            .await
            .context("Failed to read from child stdout")?;
        if n == 0 {
            anyhow::bail!(
                "MCP server closed stdout before responding to request {}",
                id
            );
        }
        if raw.len() > MAX_RESP_BYTES {
            anyhow::bail!(
                "MCP server response exceeded {} byte line limit",
                MAX_RESP_BYTES
            );
        }

        let trimmed = match std::str::from_utf8(&raw) {
            Ok(s) => s.trim(),
            Err(e) => anyhow::bail!("MCP server sent a non-UTF-8 response: {e}"),
        };
        if trimmed.is_empty() {
            continue;
        }

        let response: Value =
            serde_json::from_str(trimmed).context("Failed to parse JSON-RPC response")?;

        // Check if this is a response (has "id") matching our request
        if let Some(resp_id) = response.get("id")
            && resp_id.as_u64() == Some(id)
        {
            // Check for error
            if let Some(error) = response.get("error") {
                let msg = error
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Unknown error");
                let code = error.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
                anyhow::bail!("MCP server error (code {}): {}", code, msg);
            }
            // Return the result field
            return Ok(response.get("result").cloned().unwrap_or(Value::Null));
        }
        // Not our response (notification or different id) -- skip and keep reading
    }
}
