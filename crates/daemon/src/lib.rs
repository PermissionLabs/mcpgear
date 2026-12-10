//! `mcpgeard` — Local Rust daemon over sandbox-safe `data.sock` (`0600` + peer UID).
//!
//! Owns per-connection native MCP sessions, circuit-breaker degraded-mode serving,
//! Mode B stateless stdio session pool + idle reaper, allowlist & binding enforcement,
//! egress `core::redact` Secret Scrubber, and redacted `audit.jsonl`.

pub mod audit;
pub mod breaker;
pub mod confirm;
#[cfg(feature = "tailnet-gateway")]
pub mod gateway;
pub mod ipc;
pub mod pool;
pub mod server;

pub use ipc::{
    ControlRequest, DaemonRequest, DaemonResponse, IpcError, send_control_request,
    send_daemon_request, send_daemon_request_checked,
};
pub use server::{DaemonConfig, run_daemon};
