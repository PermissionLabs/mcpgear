//! Isolated stdio MCP child session with scrubbed minimal environment,
//! dedicated process group (`setpgid`), and bounded graceful -> hard reap.

use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, McpCallResult, McpPrompt, McpResource, McpResourceContent,
    McpTool, initialize_params,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("failed to spawn upstream stdio command '{command}': {source}")]
    Spawn {
        command: String,
        #[source]
        source: std::io::Error,
    },
    #[error("upstream pipe closed unexpectedly")]
    Closed,
    #[error("upstream request timed out after {0}ms")]
    Timeout(u64),
    #[error("JSON-RPC protocol error ({code})")]
    Rpc { code: i64 },
    #[error("HTTP authentication rejected ({status})")]
    AuthRejected { status: u16 },
    #[error("gateway policy denied ({status})")]
    PolicyDenied { status: u16 },
    #[error("gateway rejected invalid arguments ({status})")]
    InvalidArguments { status: u16 },
    #[error("HTTP response body exceeded safety limit ({0} bytes)")]
    BodyTooLarge(usize),
    #[error("HTTP response body read failed before completion")]
    BodyReadFailed,
    #[error("HTTP response body was not valid UTF-8")]
    InvalidUtf8,
    #[error("HTTP transport error: {0}")]
    Http(String),
    #[error("upstream JSON-RPC line exceeded safety limit ({0} bytes)")]
    LineTooLarge(usize),
    #[error("JSON error{location}", location = json_location(*.line, *.column))]
    Serde { line: usize, column: usize },
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

fn json_location(line: usize, column: usize) -> String {
    // Deserialization from a Value has no source position.
    if line == 0 {
        String::new()
    } else {
        format!(" at line {line}, column {column}")
    }
}

// Serde data errors can quote untrusted field values, including credentials.
impl From<serde_json::Error> for TransportError {
    fn from(error: serde_json::Error) -> Self {
        Self::Serde {
            line: error.line(),
            column: error.column(),
        }
    }
}

pub struct StdioSession {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: AtomicI64,
    last_used: Instant,
    pgid: Option<i32>,
    server_instructions: Option<String>,
    server_info: Option<Value>,
}

impl StdioSession {
    /// Spawns a stdio MCP server with a strictly minimal scrubbed environment
    /// (`PATH`, `HOME`, `LANG`, `TMPDIR`) plus ONLY `extra_env` bound to this server.
    pub async fn spawn_and_initialize(
        command: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
        startup_timeout: Duration,
    ) -> Result<Self, TransportError> {
        Self::spawn_and_initialize_in(command, args, extra_env, startup_timeout, None).await
    }

    /// Launch relative to the checkout pinned by the machine, never the caller's arbitrary cwd.
    pub async fn spawn_and_initialize_in(
        command: &str,
        args: &[String],
        extra_env: &BTreeMap<String, String>,
        startup_timeout: Duration,
        checkout: Option<&std::path::Path>,
    ) -> Result<Self, TransportError> {
        let mut cmd = Command::new(command);
        if let Some(root) = checkout {
            cmd.current_dir(root);
        }
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .env_clear();

        for keep in ["PATH", "HOME", "LANG", "TMPDIR"] {
            if let Ok(v) = std::env::var(keep) {
                cmd.env(keep, v);
            }
        }
        for (k, v) in extra_env {
            cmd.env(k, v);
        }

        #[cfg(unix)]
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|source| TransportError::Spawn {
            command: command.to_string(),
            source,
        })?;
        let pgid = child.id().map(|pid| pid as i32);
        let stdin = child.stdin.take().ok_or(TransportError::Closed)?;
        let stdout = BufReader::new(child.stdout.take().ok_or(TransportError::Closed)?);

        let mut session = Self {
            child,
            stdin,
            stdout,
            next_id: AtomicI64::new(1),
            last_used: Instant::now(),
            pgid,
            server_instructions: None,
            server_info: None,
        };

        let init_res = session
            .request("initialize", Some(initialize_params()), startup_timeout)
            .await;
        match init_res {
            Ok(val) => {
                session.server_instructions = val
                    .get("instructions")
                    .and_then(Value::as_str)
                    .map(ToString::to_string);
                session.server_info = val.get("serverInfo").cloned();
            }
            Err(err) => {
                session.shutdown().await;
                return Err(err);
            }
        }
        let _ = session
            .notify("notifications/initialized", Some(json!({})))
            .await;

        Ok(session)
    }

    pub fn server_instructions(&self) -> Option<&str> {
        self.server_instructions.as_deref()
    }

    pub fn server_info(&self) -> Option<&Value> {
        self.server_info.as_ref()
    }

    pub fn last_used(&self) -> Instant {
        self.last_used
    }

    pub fn is_exited(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(Some(_)))
    }

    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<Value>,
    ) -> Result<(), TransportError> {
        self.last_used = Instant::now();
        let req = JsonRpcRequest::notification(method, params);
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await?;
        self.stdin.flush().await?;
        Ok(())
    }

    pub async fn request(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, TransportError> {
        self.last_used = Instant::now();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req = JsonRpcRequest::request(json!(id), method, params);
        let mut line = serde_json::to_string(&req)?;
        line.push('\n');

        let fut = async {
            self.stdin.write_all(line.as_bytes()).await?;
            self.stdin.flush().await?;

            const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;
            loop {
                let mut raw = Vec::new();
                let mut total = 0usize;
                loop {
                    let avail = self.stdout.fill_buf().await?;
                    if avail.is_empty() {
                        if total == 0 {
                            return Err(TransportError::Closed);
                        }
                        break;
                    }
                    if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                        total += pos + 1;
                        if total > MAX_LINE_BYTES {
                            return Err(TransportError::LineTooLarge(total));
                        }
                        raw.extend_from_slice(&avail[..=pos]);
                        self.stdout.consume(pos + 1);
                        break;
                    } else {
                        let len = avail.len();
                        total += len;
                        if total > MAX_LINE_BYTES {
                            return Err(TransportError::LineTooLarge(total));
                        }
                        raw.extend_from_slice(avail);
                        self.stdout.consume(len);
                    }
                }
                let resp_line = String::from_utf8_lossy(&raw);
                let trimmed = resp_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let raw_val: Value = match serde_json::from_str(trimmed) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                // Never mistake a server-to-client reverse request (`method` present) for our response!
                if raw_val.get("method").is_some() {
                    continue;
                }
                let msg: JsonRpcResponse = match serde_json::from_value(raw_val) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if msg.id.as_ref() != Some(&json!(id)) {
                    continue;
                }
                if let Some(err) = msg.error {
                    return Err(TransportError::Rpc { code: err.code });
                }
                return Ok(msg.result.unwrap_or(Value::Null));
            }
        };

        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| TransportError::Timeout(timeout.as_millis() as u64))?
    }

    pub async fn list_tools(&mut self, timeout: Duration) -> Result<Vec<McpTool>, TransportError> {
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("tools/list", params, timeout).await?;
            if let Some(arr) = res.get("tools").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(tool) = serde_json::from_value::<McpTool>(item.clone()) {
                        tools.push(tool);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<McpCallResult, TransportError> {
        let res = self
            .request(
                "tools/call",
                Some(json!({ "name": name, "arguments": arguments })),
                timeout,
            )
            .await?;
        serde_json::from_value(res).map_err(TransportError::from)
    }

    pub async fn list_resources(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<McpResource>, TransportError> {
        let mut resources = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("resources/list", params, timeout).await?;
            if let Some(arr) = res.get("resources").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(r) = serde_json::from_value::<McpResource>(item.clone()) {
                        resources.push(r);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(resources)
    }

    pub async fn read_resource(
        &mut self,
        uri: &str,
        timeout: Duration,
    ) -> Result<Vec<McpResourceContent>, TransportError> {
        let res = self
            .request("resources/read", Some(json!({ "uri": uri })), timeout)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("contents").and_then(Value::as_array) {
            for item in arr {
                if let Ok(c) = serde_json::from_value::<McpResourceContent>(item.clone()) {
                    out.push(c);
                }
            }
        }
        Ok(out)
    }

    pub async fn list_prompts(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<McpPrompt>, TransportError> {
        let mut prompts = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("prompts/list", params, timeout).await?;
            if let Some(arr) = res.get("prompts").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(p) = serde_json::from_value::<McpPrompt>(item.clone()) {
                        prompts.push(p);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(prompts)
    }

    /// Graceful SIGTERM to process group -> bounded grace -> SIGKILL escalation,
    /// then clears `pgid` so `Drop` never signals a recycled PID.
    pub async fn shutdown(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGTERM);
            }
        }
        let _ = tokio::time::timeout(Duration::from_millis(500), self.child.wait()).await;
        #[cfg(unix)]
        if let Some(pgid) = self.pgid.take() {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for StdioSession {
    fn drop(&mut self) {
        #[cfg(unix)]
        if let Some(pgid) = self.pgid {
            unsafe {
                libc::kill(-pgid, libc::SIGKILL);
            }
        }
        let _ = self.child.start_kill();
    }
}
