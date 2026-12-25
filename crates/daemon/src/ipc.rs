//! Length-prefixed JSON framing over `data.sock` and `control.sock` (`0600` + peer UID check).

use mcpgear_core::config::AgentKind;
use mcpgear_core::shaping::BlobSpillRef;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const MAX_IPC_FRAME_BYTES: usize = 16 * 1024 * 1024; // 16 MiB cap

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DaemonRequest {
    Ping,
    Status {
        cwd: Option<String>,
    },
    Brief {
        cwd: Option<String>,
        for_agent: Option<AgentKind>,
        server: Option<String>,
        markdown: bool,
    },
    CallTool {
        server: String,
        tool: String,
        arguments: Value,
        cwd: Option<String>,
        #[serde(default)]
        ticket: Option<String>,
    },
    ListResources {
        server: String,
        cwd: Option<String>,
    },
    ReadResource {
        server: String,
        uri: String,
        cwd: Option<String>,
    },
    SnapshotCatalog {
        server: String,
        cwd: Option<String>,
    },
    /// Upgrades the UDS connection to a raw line-delimited MCP 2025-11-25 proxy stream
    /// dedicated to a single downstream client session.
    ProxyAttach {
        cwd: Option<String>,
        server: String,
    },
}

/// Human-gated control operations served strictly on `control.sock` (`mcpgear.v1.*`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlRequest {
    ApprovalTrigger { ticket_id: String },
    ServerToggle { server: String, enable: bool, cwd: Option<String> },
    AuthStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong {
        version: String,
        machine_id: String,
    },
    Status {
        data: Value,
    },
    Brief {
        content: String,
        data: Value,
    },
    ToolResult {
        exit_code: i32,
        structured_content: Option<Value>,
        text_items: Vec<String>,
        #[serde(default)]
        blobs: Vec<BlobSpillRef>,
        #[serde(default)]
        raw_content: Vec<Value>,
        stderr_hint: Option<String>,
    },
    ConfirmRequired {
        ticket_id: String,
        server: String,
        tool: String,
        args_sha256: String,
        expires_at: String,
        hint: String,
    },
    Resources {
        resources: Value,
    },
    ResourceContents {
        contents: Value,
        #[serde(default)]
        blobs: Vec<BlobSpillRef>,
    },
    CatalogSnapshot {
        snapshot: Value,
    },
    ControlOk {
        data: Value,
    },
    ProxyReady {
        server: String,
    },
    Error {
        exit_code: i32,
        message: String,
        hint: Option<String>,
    },
}

pub async fn write_frame<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(msg).map_err(std::io::Error::other)?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame exceeds max size",
        ));
    }
    writer.write_u32(bytes.len() as u32).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_frame<R: AsyncReadExt + Unpin, T: for<'de> Deserialize<'de>>(
    reader: &mut R,
) -> std::io::Result<T> {
    let len = reader.read_u32().await? as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC frame exceeds max size",
        ));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(std::io::Error::other)
}

/// Verifies that the connecting Unix peer has the exact same effective UID as the daemon.
pub fn verify_peer_uid(stream: &UnixStream) -> std::io::Result<Option<i32>> {
    let cred = stream.peer_cred()?;
    #[cfg(unix)]
    {
        let my_uid = unsafe { libc::geteuid() };
        if cred.uid() != my_uid {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("peer uid {} != daemon uid {my_uid}", cred.uid()),
            ));
        }
    }
    Ok(cred.pid())
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("failed to connect to mcpgeard socket: {0}")]
    ConnectFailed(std::io::Error),
    #[error("IPC transport error after connecting (execution outcome unknown): {0}")]
    PostConnect(std::io::Error),
}

pub async fn send_daemon_request_checked(
    socket_path: &Path,
    req: &DaemonRequest,
) -> Result<DaemonResponse, IpcError> {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .map_err(IpcError::ConnectFailed)?;
    write_frame(&mut stream, req)
        .await
        .map_err(IpcError::PostConnect)?;
    read_frame(&mut stream)
        .await
        .map_err(IpcError::PostConnect)
}

pub async fn send_daemon_request(
    socket_path: &Path,
    req: &DaemonRequest,
) -> std::io::Result<DaemonResponse> {
    let mut stream = UnixStream::connect(socket_path).await?;
    write_frame(&mut stream, req).await?;
    read_frame(&mut stream).await
}

pub async fn send_control_request(
    control_socket_path: &Path,
    req: &ControlRequest,
) -> std::io::Result<DaemonResponse> {
    let mut stream = UnixStream::connect(control_socket_path).await?;
    write_frame(&mut stream, req).await?;
    read_frame(&mut stream).await
}
