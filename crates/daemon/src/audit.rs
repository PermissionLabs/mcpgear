//! Redacted JSONL audit logger (`~/.local/state/mcpgear/audit.jsonl`).
//! Records peer PID, caller CWD, server, tool, decision, and latency — NEVER raw secrets.

use chrono::Utc;
use mcpgear_core::redact::{RedactChannel, SecretScrubber};
use serde::Serialize;
use std::io::Write;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct AuditEvent<'a> {
    pub ts: String,
    pub peer_pid: Option<i32>,
    pub cwd: Option<&'a str>,
    pub channel: &'a str,
    pub server: &'a str,
    pub tool: &'a str,
    pub decision: &'a str,
    pub exit_code: i32,
    pub latency_ms: u128,
}

#[allow(clippy::too_many_arguments)]
pub fn append_audit_event(
    path: &Path,
    scrubber: &SecretScrubber,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    channel: &str,
    server: &str,
    tool: &str,
    decision: &str,
    exit_code: i32,
    latency_ms: u128,
) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let event = AuditEvent {
        ts: Utc::now().to_rfc3339(),
        peer_pid,
        cwd,
        channel,
        server,
        tool,
        decision,
        exit_code,
        latency_ms,
    };
    if let Ok(raw) = serde_json::to_string(&event) {
        let safe = scrubber.scrub_payload(&raw, RedactChannel::Diagnostic);
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            let _ = writeln!(f, "{safe}");
        }
    }
}
