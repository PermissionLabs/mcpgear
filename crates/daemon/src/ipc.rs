//! Length-prefixed JSON framing over `data.sock` (`0600` + peer UID check).

use mcpgear_core::config::AgentKind;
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
    Status,
    Brief {
        for_agent: Option<AgentKind>,
        server: Option<String>,
        markdown: bool,
    },
    CallTool {
        server: String,
        tool: String,
        arguments: Value,
        cwd: Option<String>,
    },
    /// Upgrades the UDS connection to a raw line-delimited MCP 2025-11-25 proxy stream
    /// dedicated to a single downstream client session.
    ProxyAttach {
        server: String,
    },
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
        stderr_hint: Option<String>,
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

pub async fn send_daemon_request(
    socket_path: &Path,
    req: &DaemonRequest,
) -> std::io::Result<DaemonResponse> {
    let mut stream = UnixStream::connect(socket_path).await?;
    write_frame(&mut stream, req).await?;
    read_frame(&mut stream).await
}
