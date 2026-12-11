//! Option B Tailnet / Shared Dev Gateway ingress server (`--features tailnet-gateway`).
//!
//! Hardened invariants (from Codex & Claude security cross-reviews):
//! 1. Hub's own `machine.toml` ceiling MUST be `<= Dev` (`personal`/`prod` structurally unexportable).
//! 2. Concurrency is strictly capped via `Semaphore` before spawning, and `ActiveConnGuard` +
//!    `touch_activity` prevent `idle_exit_secs` from terminating an active gateway hub.
//! 3. Peer identity is authenticated strictly from the actual TCP `peer_addr` via Tailscale
//!    LocalAPI `WhoIs` (`/localapi/v0/whois?addr=...`) BEFORE reading ANY request bytes,
//!    never trusting HTTP headers and never leaking internal `machine.toml` / `WhoIs` errors.
//! 4. Strict bounded CRLF HTTP parser + CSRF defense: rejects `Origin`/`Referer`/`Sec-Fetch-Site`,
//!    requires a single `Content-Type: application/json`, rejects `Transfer-Encoding` and
//!    duplicate `Content-Length`, and bounds header/body read timeouts separately from dispatch.
//! 5. Narrow export surface ONLY: `POST /v1/gateway/tools/list` and `POST /v1/gateway/tools/call`
//!    — zero reverse RPCs, zero control operations, zero credential material.
//! 6. Non-Git machine-local per-peer allowlists (with optional stable `node_key` pin), read-only
//!    by default (`allow_write = false`), live verified lockfile required (no drifted annotations),
//!    `confirm`-tier tools NEVER exported remotely, and live peer grant re-checked immediately
//!    before `call_tool` dispatch.

use crate::audit::append_audit_event;
use crate::server::{ActiveConnGuard, DaemonState, GatewayToolDispatch};
use mcpgear_core::config::{CredentialClass, GatewayHubConfig, GatewayPeerPolicy};
use mcpgear_core::locks::{ToolRiskTier, classify_tool_risk};
use mcpgear_core::policy::{is_safe_tool_name, validate_gateway_hub_config};
use mcpgear_core::redact::RedactChannel;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
#[cfg(any(target_os = "macos", test))]
use std::path::Path;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{Mutex, Semaphore};

const MAX_CONCURRENT_GATEWAY_CONNS: usize = 64;
const MAX_HEADER_BLOCK_BYTES: usize = 32 * 1024; // 32 KiB max request line + headers
const MAX_HEADER_LINES: usize = 64;
const MAX_GATEWAY_REQ_BYTES: usize = 512 * 1024; // 512 KiB max request body
const GATEWAY_WHOIS_TIMEOUT: Duration = Duration::from_secs(5);
const GATEWAY_READ_TIMEOUT: Duration = Duration::from_secs(10);
const GATEWAY_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Authenticated Tailscale peer identity resolved strictly from the transport peer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    pub node_name: String,
    pub tailnet: String,
    pub node_key: Option<String>,
    pub user_login: Option<String>,
}

/// Pluggable peer authenticator: production queries Tailscale LocalAPI `WhoIs` over the
/// local Unix socket; tests inject a deterministic mock authenticator.
pub trait TailscalePeerAuthenticator: Send + Sync {
    fn whois<'a>(
        &'a self,
        peer_addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPeer, String>> + Send + 'a>>;
}

/// Production Tailscale LocalAPI `WhoIs` client over `tailscaled.sock` / `tailscaled.socket`,
/// with a fixed-path macOS `Tailscale.app` CLI fallback (`whois --json <peer_addr>`) when no
/// Unix socket exists (macOS App Store / NetworkExtension builds do not expose `tailscaled.sock`).
pub struct TailscaleLocalApiWhoIs {
    explicit_socket: Option<PathBuf>,
}

const FIXED_LOCALAPI_SOCKETS: &[&str] = &[
    "/var/run/tailscale/tailscaled.sock",
    "/run/tailscale/tailscaled.sock",
    "/var/run/tailscaled.socket",
];

#[cfg(target_os = "macos")]
const MACOS_TAILSCALE_BINS: &[&str] = &["/Applications/Tailscale.app/Contents/MacOS/Tailscale"];

#[cfg(target_os = "macos")]
const TAILSCALE_CODESIGN_REQUIREMENT: &str =
    r#"anchor apple generic and certificate leaf[subject.OU] = "W5364U7YZB" and (identifier "io.tailscale.ipn.macsys" or identifier "io.tailscale.ipn.macos")"#;

#[cfg(target_os = "macos")]
fn has_no_extended_acl(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
    unsafe extern "C" {
        fn acl_get_file(path: *const libc::c_char, acl_type: libc::c_int) -> *mut libc::c_void;
        fn acl_free(obj: *mut libc::c_void) -> libc::c_int;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let acl = unsafe { acl_get_file(cpath.as_ptr(), ACL_TYPE_EXTENDED) };
    if !acl.is_null() {
        unsafe { acl_free(acl) };
        return false;
    }
    true
}

#[cfg(any(target_os = "macos", test))]
fn is_trusted_ancestor_dir(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || (meta.mode() & 0o002) != 0 {
            return false;
        }
        #[cfg(target_os = "macos")]
        {
            // Standard macOS `/Applications` is `root:admin` mode 0775 (`gid == 80`).
            let is_macos_apps = path == Path::new("/Applications") && meta.gid() == 80;
            if !is_macos_apps && (meta.mode() & 0o020) != 0 {
                return false;
            }
        }
        #[cfg(not(target_os = "macos"))]
        if (meta.mode() & 0o020) != 0 {
            return false;
        }
    }
    #[cfg(target_os = "macos")]
    {
        has_no_extended_acl(path)
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

#[cfg(any(target_os = "macos", test))]
fn validate_candidate_path_trust(path: &Path, require_trusted_ancestors: bool) -> bool {
    use std::path::Component;
    if !path.is_absolute() {
        return false;
    }
    let components: Vec<Component<'_>> = path.components().collect();
    if components.len() < 2 || !matches!(components[0], Component::RootDir) {
        return false;
    }
    if components[1..]
        .iter()
        .any(|c| !matches!(c, Component::Normal(_)))
    {
        return false;
    }

    let mut cur = PathBuf::from("/");
    if require_trusted_ancestors {
        if !is_trusted_ancestor_dir(&cur) {
            return false;
        }
    } else {
        let Ok(root_meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return false;
        }
    }

    let normals = &components[1..];
    for (idx, comp) in normals.iter().enumerate() {
        cur.push(comp.as_os_str());
        let is_last = idx + 1 == normals.len();
        let Ok(meta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if !is_last {
            if require_trusted_ancestors {
                if !is_trusted_ancestor_dir(&cur) {
                    return false;
                }
            } else if !meta.is_dir() {
                return false;
            }
        } else {
            if !meta.is_file() {
                return false;
            }
            #[cfg(unix)]
            if require_trusted_ancestors {
                use std::os::unix::fs::MetadataExt;
                if meta.uid() != 0 || (meta.mode() & 0o022) != 0 || (meta.mode() & 0o111) == 0 {
                    return false;
                }
            }
            #[cfg(target_os = "macos")]
            if require_trusted_ancestors && !has_no_extended_acl(&cur) {
                return false;
            }
        }
    }
    true
}

/// Resolves the first existing regular absolute executable path from a fixed root-owned
/// candidate list (NEVER searches untrusted `$PATH` or follows intermediate/final symlinks).
#[cfg(any(target_os = "macos", test))]
pub(crate) fn resolve_fixed_tailscale_bin(candidates: &[&str]) -> Option<PathBuf> {
    resolve_fixed_tailscale_bin_checked(candidates, true)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn resolve_fixed_tailscale_bin_checked(
    candidates: &[&str],
    require_trusted_ancestors: bool,
) -> Option<PathBuf> {
    for raw in candidates {
        let p = Path::new(raw);
        if validate_candidate_path_trust(p, require_trusted_ancestors) {
            return Some(p.to_path_buf());
        }
    }
    None
}

impl TailscaleLocalApiWhoIs {
    pub fn discover(explicit: Option<PathBuf>) -> Self {
        Self {
            explicit_socket: explicit,
        }
    }
}

fn percent_encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() * 3);
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parses an HTTP/1.0 or HTTP/1.1 response from Tailscale LocalAPI (including chunked bodies!).
pub(crate) fn parse_localapi_whois_http_response(raw: &[u8]) -> Result<AuthenticatedPeer, String> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response from Tailscale LocalAPI".to_string())?;
    let head_str = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "non-UTF-8 HTTP headers from Tailscale LocalAPI".to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty HTTP status line from Tailscale LocalAPI".to_string())?;
    let mut sp = status_line.split_whitespace();
    let proto = sp.next().unwrap_or("");
    let code = sp.next().unwrap_or("");
    if (proto != "HTTP/1.0" && proto != "HTTP/1.1") || code != "200" {
        return Err(format!("Tailscale LocalAPI WhoIs returned status '{code}'"));
    }

    let mut is_chunked = false;
    for hline in lines {
        if let Some((k, v)) = hline.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            is_chunked = true;
        }
    }

    let body_raw = &raw[sep + 4..];
    let decoded_body: Vec<u8> = if is_chunked {
        decode_http_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };

    parse_localapi_whois_json(&decoded_body)
}

/// Parses a Tailscale `WhoIs` JSON payload (shared by Unix LocalAPI HTTP and macOS `Tailscale.app` CLI).
pub(crate) fn parse_localapi_whois_json(decoded_body: &[u8]) -> Result<AuthenticatedPeer, String> {
    let val: Value = serde_json::from_slice(decoded_body)
        .map_err(|e| format!("invalid WhoIs JSON: {e}"))?;
    let dns_name = val
        .pointer("/Node/Name")
        .and_then(Value::as_str)
        .map(|s| s.trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "WhoIs response missing Node.Name".to_string())?;
    let tailnet = dns_name
        .split_once('.')
        .map(|(_, suffix)| suffix.to_string())
        .unwrap_or_default();
    let node_key = val
        .pointer("/Node/Key")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let user_login = val
        .pointer("/UserProfile/LoginName")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    Ok(AuthenticatedPeer {
        node_name: dns_name,
        tailnet,
        node_key,
        user_login,
    })
}

fn decode_http_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "truncated chunked size line".to_string())?;
        let size_line = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "invalid UTF-8 in chunk size".to_string())?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid chunk size '{hex}'"))?;
        input = &input[crlf + 2..];
        if len == 0 {
            break;
        }
        if input.len() < len + 2 || &input[len..len + 2] != b"\r\n" {
            return Err("truncated chunked body".into());
        }
        out.extend_from_slice(&input[..len]);
        input = &input[len + 2..];
        if out.len() > 256 * 1024 {
            return Err("chunked WhoIs response exceeded limit".into());
        }
    }
    Ok(out)
}

const MAX_WHOIS_RESPONSE_BYTES: usize = 256 * 1024;

#[cfg(any(target_os = "macos", test))]
pub(crate) fn build_macos_tailscale_whois_command(
    bin: &Path,
    peer_addr: SocketAddr,
) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(bin);
    cmd.env_clear()
        .env("TAILSCALE_BE_CLI", "1")
        .args(["whois", "--json", &peer_addr.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    cmd
}

#[cfg(target_os = "macos")]
async fn query_macos_tailscale_cli_whois(peer_addr: SocketAddr) -> Result<AuthenticatedPeer, String> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let bin = resolve_fixed_tailscale_bin(MACOS_TAILSCALE_BINS).ok_or_else(|| {
        "Tailscale LocalAPI Unix socket not found and no fixed trusted macOS Tailscale binary available"
            .to_string()
    })?;

    // Open the binary directly without following symlinks and pin its (dev, ino) across codesign & exec.
    let expected_id = {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&bin)
            .map_err(|e| format!("failed to open macOS Tailscale binary safely: {e}"))?;
        let meta = f
            .metadata()
            .map_err(|e| format!("failed to inspect macOS Tailscale binary: {e}"))?;
        if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return Err("macOS Tailscale binary failed object trust check".to_string());
        }
        (meta.dev(), meta.ino())
    };

    // Verify Apple Developer ID signature of Tailscale before trusting CLI WhoIs output.
    let bin_str = bin
        .to_str()
        .ok_or_else(|| "non-UTF-8 macOS Tailscale binary path".to_string())?;
    let req_arg = format!("-R={TAILSCALE_CODESIGN_REQUIREMENT}");
    let mut cs_child = tokio::process::Command::new("/usr/bin/codesign")
        .env_clear()
        .args(["--verify", "--strict", &req_arg, bin_str])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("failed to invoke /usr/bin/codesign on macOS Tailscale: {e}"))?;
    let cs_status = tokio::time::timeout(GATEWAY_WHOIS_TIMEOUT, cs_child.wait())
        .await
        .map_err(|_| "macOS Tailscale signature verification timed out".to_string())?
        .map_err(|e| format!("macOS Tailscale signature verification failed: {e}"))?;
    if !cs_status.success() {
        return Err("macOS Tailscale signature verification failed".to_string());
    }

    // Re-verify path trust & object identity immediately before spawning `whois`.
    if !validate_candidate_path_trust(&bin, true) {
        return Err("macOS Tailscale binary path failed re-verification before exec".to_string());
    }
    let post_meta = std::fs::symlink_metadata(&bin)
        .map_err(|e| format!("failed to re-stat macOS Tailscale binary: {e}"))?;
    if post_meta.file_type().is_symlink()
        || !post_meta.is_file()
        || (post_meta.dev(), post_meta.ino()) != expected_id
    {
        return Err("macOS Tailscale binary changed between verification and spawn".to_string());
    }

    let mut child = build_macos_tailscale_whois_command(&bin, peer_addr)
        .spawn()
        .map_err(|e| format!("failed to spawn macOS Tailscale CLI whois: {e}"))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "macOS Tailscale CLI whois missing stdout".to_string())?;
    let mut raw = Vec::new();
    let read_res = tokio::time::timeout(GATEWAY_WHOIS_TIMEOUT, async {
        stdout
            .take((MAX_WHOIS_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("failed to read macOS Tailscale CLI whois output: {e}"))?;
        if raw.len() > MAX_WHOIS_RESPONSE_BYTES {
            let _ = child.kill().await;
            return Err("macOS Tailscale CLI whois output exceeded 256 KiB limit".to_string());
        }
        let status = child
            .wait()
            .await
            .map_err(|e| format!("failed to wait for macOS Tailscale CLI whois: {e}"))?;
        if !status.success() {
            return Err(format!(
                "macOS Tailscale CLI whois exited with status {}",
                status
                    .code()
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".to_string())
            ));
        }
        Ok(())
    })
    .await;

    match read_res {
        Ok(Ok(())) => parse_localapi_whois_json(&raw),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            let _ = child.kill().await;
            Err("macOS Tailscale CLI whois timed out".to_string())
        }
    }
}

impl TailscalePeerAuthenticator for TailscaleLocalApiWhoIs {
    fn whois<'a>(
        &'a self,
        peer_addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPeer, String>> + Send + 'a>> {
        Box::pin(async move {
            let sock_to_use: Option<PathBuf> = if let Some(explicit) = &self.explicit_socket {
                Some(explicit.clone())
            } else {
                let mut found = None;
                for candidate in FIXED_LOCALAPI_SOCKETS {
                    match std::fs::symlink_metadata(candidate) {
                        Ok(_) => {
                            found = Some(PathBuf::from(candidate));
                            break;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(e) => {
                            return Err(format!(
                                "cannot inspect Tailscale LocalAPI socket '{candidate}': {e}"
                            ));
                        }
                    }
                }
                found
            };

            if let Some(socket_path) = sock_to_use {
                let mut stream = UnixStream::connect(&socket_path)
                    .await
                    .map_err(|e| format!("cannot connect to Tailscale LocalAPI: {e}"))?;
                let encoded_addr = percent_encode_query_component(&peer_addr.to_string());
                // Use HTTP/1.0 so Go's net/http omits Transfer-Encoding: chunked, while our parser
                // also decodes chunked responses defensively if present.
                let req = format!(
                    "GET /localapi/v0/whois?addr={encoded_addr} HTTP/1.0\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
                );
                stream
                    .write_all(req.as_bytes())
                    .await
                    .map_err(|e| format!("failed to write LocalAPI WhoIs request: {e}"))?;
                let mut raw = Vec::new();
                stream
                    .take(MAX_WHOIS_RESPONSE_BYTES as u64)
                    .read_to_end(&mut raw)
                    .await
                    .map_err(|e| format!("failed to read LocalAPI WhoIs response: {e}"))?;
                return parse_localapi_whois_http_response(&raw);
            }

            #[cfg(target_os = "macos")]
            {
                query_macos_tailscale_cli_whois(peer_addr).await
            }
            #[cfg(not(target_os = "macos"))]
            {
                Err("Tailscale LocalAPI Unix socket not found".to_string())
            }
        })
    }
}

/// Sliding-window per-peer rate limiter (requests per 60 seconds) with stale-window pruning.
#[derive(Default)]
struct PeerRateLimiter {
    windows: BTreeMap<String, VecDeque<Instant>>,
}

impl PeerRateLimiter {
    fn check_and_record(&mut self, peer_key: &str, max_per_min: u32) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        // Reclaim stale windows across peers to prevent unbounded map growth
        self.windows.retain(|_, q| {
            while q.front().is_some_and(|t| *t < cutoff) {
                q.pop_front();
            }
            !q.is_empty()
        });
        let q = self.windows.entry(peer_key.to_string()).or_default();
        if q.len() >= max_per_min as usize {
            return false;
        }
        q.push_back(now);
        true
    }
}

/// Resolves an authenticated peer against a live `GatewayHubConfig`, enforcing exact tailnet,
/// unique normalized `node_name`, `enabled == true`, and optional pinned `node_key`.
pub(crate) fn match_enrolled_peer<'a>(
    gw: &'a GatewayHubConfig,
    peer: &AuthenticatedPeer,
) -> Result<(&'a str, &'a GatewayPeerPolicy), &'static str> {
    if let Some(req_tn) = &gw.required_tailnet {
        let norm_req = req_tn.trim().trim_end_matches('.').to_ascii_lowercase();
        let norm_peer_tn = peer.tailnet.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm_peer_tn != norm_req {
            return Err("peer tailnet mismatch");
        }
    }

    let norm_peer = peer.node_name.trim_end_matches('.').to_ascii_lowercase();
    let matching: Vec<(&String, &GatewayPeerPolicy)> = gw
        .peers
        .iter()
        .filter(|(_, p)| p.node_name.trim().trim_end_matches('.').to_ascii_lowercase() == norm_peer)
        .collect();
    if matching.len() != 1 {
        return Err("peer is not uniquely enrolled");
    }
    let (label, policy) = matching[0];
    if !policy.enabled {
        return Err("peer is revoked/disabled");
    }
    if let Some(expected_key) = &policy.node_key {
        let actual = peer.node_key.as_deref().unwrap_or("");
        if actual != expected_key.trim() {
            return Err("peer node_key mismatch");
        }
    }
    Ok((label.as_str(), policy))
}

#[derive(Debug, Deserialize)]
struct GatewayListRequest {
    server: String,
}

#[derive(Debug, Deserialize)]
struct GatewayCallRequest {
    server: String,
    tool: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Serialize)]
struct GatewayErrorBody {
    error: String,
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

/// Reads and strictly validates a single bounded HTTP/1.0 or HTTP/1.1 request:
/// - Hard cap on header block (32 KiB) and header count (64)
/// - Strict CRLF framing and 3-token request line
/// - Rejects `Origin`, `Referer`, `Sec-Fetch-Site` (browser CSRF defense)
/// - Requires a single `Content-Type: application/json` (blocks `text/plain` simple CORS POST)
/// - Rejects `Transfer-Encoding` and duplicate/malformed `Content-Length`
async fn read_bounded_http_request(stream: &mut TcpStream) -> Result<ParsedHttpRequest, (u16, &'static str)> {
    let mut header_buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = header_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if header_buf.len() >= MAX_HEADER_BLOCK_BYTES {
            return Err((431, "request headers exceeded safety limit"));
        }
        let max_read = (MAX_HEADER_BLOCK_BYTES - header_buf.len()).min(tmp.len());
        let n = stream
            .read(&mut tmp[..max_read])
            .await
            .map_err(|_| (400, "connection read error"))?;
        if n == 0 {
            return Err((400, "unexpected EOF before request headers completed"));
        }
        header_buf.extend_from_slice(&tmp[..n]);
    };

    let head_bytes = &header_buf[..header_end];
    let leftover = &header_buf[header_end + 4..];

    let head_str = std::str::from_utf8(head_bytes)
        .map_err(|_| (400, "request headers must be valid UTF-8"))?;
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next().ok_or((400, "missing HTTP request line"))?;
    // Reject bare LF smuggling inside header block
    if head_str.bytes().enumerate().any(|(i, b)| {
        b == b'\n' && (i == 0 || head_str.as_bytes()[i - 1] != b'\r')
    }) {
        return Err((400, "strict CRLF framing required"));
    }

    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || (parts[2] != "HTTP/1.1" && parts[2] != "HTTP/1.0") {
        return Err((400, "malformed HTTP request line"));
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut content_length: Option<usize> = None;
    let mut content_type_count: usize = 0;
    let mut content_type_is_json = false;
    let mut header_count: usize = 0;

    for hline in lines {
        header_count += 1;
        if header_count > MAX_HEADER_LINES {
            return Err((431, "too many HTTP headers"));
        }
        let Some((k, v)) = hline.split_once(':') else {
            return Err((400, "malformed HTTP header"));
        };
        let key = k.trim();
        let val = v.trim();
        if key.is_empty() {
            return Err((400, "empty HTTP header name"));
        }

        // Strict browser CSRF protection: reject cross-origin / browser-initiated headers
        if key.eq_ignore_ascii_case("origin")
            || key.eq_ignore_ascii_case("referer")
            || key.eq_ignore_ascii_case("sec-fetch-site")
        {
            return Err((403, "browser-originated requests are forbidden on Tailnet Gateway"));
        }

        if key.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "Transfer-Encoding is not permitted on Tailnet Gateway"));
        }

        if key.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "duplicate Content-Length header"));
            }
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err((400, "invalid Content-Length header"));
            }
            let n = val
                .parse::<usize>()
                .map_err(|_| (400, "Content-Length overflow"))?;
            if n > MAX_GATEWAY_REQ_BYTES {
                return Err((413, "request body too large"));
            }
            content_length = Some(n);
        }

        if key.eq_ignore_ascii_case("content-type") {
            content_type_count += 1;
            let media = val.split(';').next().unwrap_or("").trim();
            content_type_is_json = media.eq_ignore_ascii_case("application/json");
        }
    }

    // Check narrow endpoint surface BEFORE requiring Content-Type so wrong paths still yield 404
    if method != "POST" || (path != "/v1/gateway/tools/list" && path != "/v1/gateway/tools/call") {
        return Err((
            404,
            "unsupported gateway endpoint (only POST /v1/gateway/tools/list and /v1/gateway/tools/call are exported)",
        ));
    }

    if content_type_count != 1 || !content_type_is_json {
        return Err((415, "Content-Type must be a single application/json header"));
    }

    let expected_len = content_length.ok_or((411, "Content-Length required"))?;
    if leftover.len() > expected_len {
        return Err((400, "unexpected extra bytes past Content-Length"));
    }

    let mut body = Vec::with_capacity(expected_len);
    body.extend_from_slice(leftover);
    if body.len() < expected_len {
        let remaining = expected_len - body.len();
        let mut rest = vec![0u8; remaining];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|_| (400, "truncated request body"))?;
        body.extend_from_slice(&rest);
    }

    Ok(ParsedHttpRequest { method, path, body })
}

/// Starts the hardened Option B Tailnet Dev Gateway listener.
/// Refuses to start unless `validate_gateway_hub_config` passes (`max_credential_classes <= Dev`).
pub(crate) async fn run_gateway_server(
    state: Arc<DaemonState>,
    gw_cfg: GatewayHubConfig,
    authenticator: Arc<dyn TailscalePeerAuthenticator>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> Result<SocketAddr, Box<dyn std::error::Error + Send + Sync>> {
    validate_gateway_hub_config(&state.machine, &gw_cfg)?;
    let listener = TcpListener::bind(&gw_cfg.listen_addr).await?;
    let bound_addr = listener.local_addr()?;
    let rate_limiter = Arc::new(Mutex::new(PeerRateLimiter::default()));
    let conn_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_GATEWAY_CONNS));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    if let Ok((mut stream, peer_addr)) = accept_res {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                send_http_json(&mut stream, 503, &GatewayErrorBody { error: "gateway busy".into() }),
                            ).await;
                            continue;
                        };
                        let st = Arc::clone(&state);
                        let auth = Arc::clone(&authenticator);
                        let rl = Arc::clone(&rate_limiter);
                        let active_guard = ActiveConnGuard::enter(Arc::clone(&state));
                        tokio::spawn(async move {
                            let _permit = permit;
                            let _active_guard = active_guard;
                            st.touch_activity().await;
                            let _ = handle_gateway_conn(stream, peer_addr, st, auth, rl).await;
                        });
                    }
                }
                _ = &mut shutdown_rx => {
                    break;
                }
            }
        }
    });

    Ok(bound_addr)
}

async fn handle_gateway_conn(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<DaemonState>,
    authenticator: Arc<dyn TailscalePeerAuthenticator>,
    rate_limiter: Arc<Mutex<PeerRateLimiter>>,
) -> std::io::Result<()> {
    let started = Instant::now();

    // 1. Authenticate peer via Tailscale LocalAPI WhoIs + live narrow-only machine.toml
    //    IMMEDIATELY AFTER ACCEPT, BEFORE READING ANY REQUEST BYTES!
    //    (Prevents pre-auth memory DoS and never leaks internal errors to unenrolled callers.)
    let auth_peer = match tokio::time::timeout(GATEWAY_WHOIS_TIMEOUT, authenticator.whois(peer_addr))
        .await
    {
        Ok(Ok(p)) => p,
        _ => {
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: "Tailscale peer authentication failed".into(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
    };

    let live_gw = match state.reload_gateway_config() {
        Ok(cfg) => cfg,
        Err(_internal_err) => {
            // Do NOT leak machine.toml paths or contents to remote callers!
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: "gateway policy unavailable".into(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
    };

    let (peer_label, peer_policy) = match match_enrolled_peer(&live_gw, &auth_peer) {
        Ok(pair) => pair,
        Err(reason) => {
            let tag = format!(
                "gateway_peer=unverified({})",
                auth_peer.node_name.trim_end_matches('.')
            );
            {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&tag),
                    "tailnet_gateway",
                    "_gateway",
                    "auth",
                    "peer_denied",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: reason.into(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
    };

    let norm_peer = auth_peer.node_name.trim_end_matches('.').to_ascii_lowercase();
    let peer_audit_tag = format!("gateway_peer={peer_label}({norm_peer})");

    // 2. Per-peer rate limiting (before buffering request body!)
    if !rate_limiter
        .lock()
        .await
        .check_and_record(&norm_peer, peer_policy.max_requests_per_minute)
    {
        {
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                None,
                Some(&peer_audit_tag),
                "tailnet_gateway",
                "_gateway",
                "rate_limit",
                "rate_limited",
                3,
                started.elapsed().as_millis(),
            );
        }
        let _ = tokio::time::timeout(
            GATEWAY_WRITE_TIMEOUT,
            send_http_json(
                &mut stream,
                429,
                &GatewayErrorBody {
                    error: "per-peer gateway rate limit exceeded".into(),
                },
            ),
        )
        .await;
        return Ok(());
    }

    // 3. Read bounded HTTP request under a dedicated INGRESS timeout (separate from tool dispatch!)
    let parsed_req = match tokio::time::timeout(
        GATEWAY_READ_TIMEOUT,
        read_bounded_http_request(&mut stream),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err((status, msg))) => {
            if status == 403 {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&peer_audit_tag),
                    "tailnet_gateway",
                    "_gateway",
                    "http_guard",
                    "csrf_or_header_blocked",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(&mut stream, status, &GatewayErrorBody { error: msg.into() }),
            )
            .await;
            return Ok(());
        }
        Err(_) => {
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    408,
                    &GatewayErrorBody {
                        error: "request read timed out".into(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
    };

    let _ = &parsed_req.method;

    if parsed_req.path == "/v1/gateway/tools/list" {
        let req: GatewayListRequest = match serde_json::from_slice(&parsed_req.body) {
            Ok(r) => r,
            Err(_) => {
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(
                        &mut stream,
                        400,
                        &GatewayErrorBody {
                            error: "invalid JSON request body".into(),
                        },
                    ),
                )
                .await;
                return Ok(());
            }
        };
        let Some(peer_allowed_tools) = peer_policy.allowed_servers.get(&req.server) else {
            {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&peer_audit_tag),
                    "tailnet_gateway",
                    &req.server,
                    "tools/list",
                    "server_not_exported",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: format!(
                            "server '{}' is not exported to peer '{peer_label}'",
                            req.server
                        ),
                    },
                ),
            )
            .await;
            return Ok(());
        };

        match state
            .gateway_list_tools(&req.server, peer_allowed_tools, peer_policy.allow_write)
            .await
        {
            Ok(tools) => {
                let mut val = json!({ "tools": tools });
                // Hold scrubber read lock ONLY for scrubbing + audit, NEVER across network write!
                {
                    let scrubber = state.scrubber.read().await;
                    scrubber.scrub_json(&mut val, RedactChannel::ToolResult);
                    append_audit_event(
                        &state.cfg.paths.audit_log_path(),
                        &scrubber,
                        None,
                        Some(&peer_audit_tag),
                        "tailnet_gateway",
                        &req.server,
                        "tools/list",
                        "ok",
                        0,
                        started.elapsed().as_millis(),
                    );
                }
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(&mut stream, 200, &val),
                )
                .await;
                Ok(())
            }
            Err((status, msg)) => {
                let safe = {
                    let scrubber = state.scrubber.read().await;
                    let s = scrubber.scrub_text(&msg, RedactChannel::Diagnostic);
                    append_audit_event(
                        &state.cfg.paths.audit_log_path(),
                        &scrubber,
                        None,
                        Some(&peer_audit_tag),
                        "tailnet_gateway",
                        &req.server,
                        "tools/list",
                        "denied_or_error",
                        3,
                        started.elapsed().as_millis(),
                    );
                    s
                };
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(&mut stream, status, &GatewayErrorBody { error: safe }),
                )
                .await;
                Ok(())
            }
        }
    } else {
        // POST /v1/gateway/tools/call
        let req: GatewayCallRequest = match serde_json::from_slice(&parsed_req.body) {
            Ok(r) => r,
            Err(_) => {
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(
                        &mut stream,
                        400,
                        &GatewayErrorBody {
                            error: "invalid JSON request body".into(),
                        },
                    ),
                )
                .await;
                return Ok(());
            }
        };
        if !is_safe_tool_name(&req.tool) || req.tool.starts_with("mcpgear_") {
            {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&peer_audit_tag),
                    "tailnet_gateway",
                    &req.server,
                    &req.tool,
                    "invalid_tool_name",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: "invalid or reserved tool name".into(),
                    },
                ),
            )
            .await;
            return Ok(());
        }
        let Some(peer_allowed_tools) = peer_policy.allowed_servers.get(&req.server) else {
            {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&peer_audit_tag),
                    "tailnet_gateway",
                    &req.server,
                    &req.tool,
                    "server_not_exported",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: format!(
                            "server '{}' is not exported to peer '{peer_label}'",
                            req.server
                        ),
                    },
                ),
            )
            .await;
            return Ok(());
        };
        if !peer_allowed_tools.contains(&req.tool) {
            {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(&peer_audit_tag),
                    "tailnet_gateway",
                    &req.server,
                    &req.tool,
                    "tool_not_allowlisted_for_peer",
                    3,
                    started.elapsed().as_millis(),
                );
            }
            let _ = tokio::time::timeout(
                GATEWAY_WRITE_TIMEOUT,
                send_http_json(
                    &mut stream,
                    403,
                    &GatewayErrorBody {
                        error: format!(
                            "tool '{}' on '{}' is not allowlisted for peer '{peer_label}'",
                            req.tool, req.server
                        ),
                    },
                ),
            )
            .await;
            return Ok(());
        }

        // Dispatch is bounded by `state.cfg.call_timeout` inside `gateway_dispatch_tool`
        // (never dropped mid-write without an audit entry!) and re-checks live peer grant right
        // before calling upstream!
        match state
            .gateway_dispatch_tool(GatewayToolDispatch {
                server_id: &req.server,
                tool_name: &req.tool,
                arguments: req.arguments,
                peer: &auth_peer,
                peer_audit_tag: &peer_audit_tag,
                started,
            })
            .await
        {
            Ok(call_result) => {
                let val = serde_json::to_value(&call_result).unwrap_or(Value::Null);
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(&mut stream, 200, &val),
                )
                .await;
                Ok(())
            }
            Err((status, msg)) => {
                let safe = {
                    let scrubber = state.scrubber.read().await;
                    scrubber.scrub_text(&msg, RedactChannel::Diagnostic)
                };
                let _ = tokio::time::timeout(
                    GATEWAY_WRITE_TIMEOUT,
                    send_http_json(&mut stream, status, &GatewayErrorBody { error: safe }),
                )
                .await;
                Ok(())
            }
        }
    }
}

/// Shared helper verifying a gateway tool call is allowed under dev-only, non-confirm,
/// and read-only-by-default constraints.
///
/// Security invariants:
/// - `verified_locked_tool` MUST come from a live-matching verified lock (`IntegrityVerdict::Verified`),
///   NEVER from a drifted fallback snapshot!
/// - Live `destructiveHint: true` (even unsigned) ALWAYS tightens the tool to `Confirm` (blocked).
#[allow(clippy::too_many_arguments)]
pub(crate) fn check_gateway_tool_eligibility(
    credential_class: CredentialClass,
    tool_name: &str,
    allow_tools: &std::collections::BTreeSet<String>,
    confirm_tools: &std::collections::BTreeSet<String>,
    deny_tools: &std::collections::BTreeSet<String>,
    verified_locked_tool: Option<&mcpgear_core::locks::LockedTool>,
    live_destructive_hint: bool,
    peer_allow_write: bool,
) -> Result<(), String> {
    if credential_class > CredentialClass::Dev {
        return Err("gateway structurally blocks personal/prod credential classes".into());
    }
    if live_destructive_hint {
        return Err(format!(
            "tool '{tool_name}' declares destructiveHint and can NEVER be exported over Tailnet Gateway"
        ));
    }
    let tier = classify_tool_risk(
        tool_name,
        allow_tools,
        confirm_tools,
        deny_tools,
        verified_locked_tool,
    );
    match tier {
        ToolRiskTier::Deny => Err(format!("tool '{tool_name}' is denied by server policy")),
        ToolRiskTier::Confirm => Err(format!(
            "confirm-tier tool '{tool_name}' can NEVER be exported over Tailnet Gateway"
        )),
        ToolRiskTier::Write if !peer_allow_write => Err(format!(
            "tool '{tool_name}' requires write permission (peer is read-only by default; set allow_write = true in machine.toml)"
        )),
        ToolRiskTier::ReadOnly | ToolRiskTier::Write => Ok(()),
    }
}

async fn send_http_json<W: AsyncWriteExt + Unpin, T: Serialize>(
    writer: &mut W,
    status: u16,
    body: &T,
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let json_bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_bytes.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&json_bytes).await?;
    writer.flush().await?;
    let _ = writer.shutdown().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_chunked_tailscale_whois_and_extracts_node_key() {
        let json_body = r#"{"Node":{"Name":"worker-1.example.ts.net.","Key":"nodekey:abcdef123456"},"UserProfile":{"LoginName":"ci@example.com"}}"#;
        let chunked = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            json_body.len(),
            json_body
        );
        let peer = parse_localapi_whois_http_response(chunked.as_bytes()).unwrap();
        assert_eq!(peer.node_name, "worker-1.example.ts.net");
        assert_eq!(peer.tailnet, "example.ts.net");
        assert_eq!(peer.node_key.as_deref(), Some("nodekey:abcdef123456"));
        assert_eq!(peer.user_login.as_deref(), Some("ci@example.com"));

        // Non-200 status (including 2000!) MUST fail
        let bad = b"HTTP/1.1 2000 Weird\r\n\r\n{}";
        assert!(parse_localapi_whois_http_response(bad).is_err());
    }

    #[test]
    fn parses_macos_cli_whois_json_and_resolves_fixed_paths() {
        let cli_json = br#"{"Node":{"Name":"MacBook-Pro.Tail4d8031.ts.net.","Key":"nodekey:deadbeef"},"UserProfile":{"LoginName":"dev@example.com"}}"#;
        let peer = parse_localapi_whois_json(cli_json).unwrap();
        assert_eq!(peer.node_name, "macbook-pro.tail4d8031.ts.net");
        assert_eq!(peer.tailnet, "tail4d8031.ts.net");
        assert_eq!(peer.node_key.as_deref(), Some("nodekey:deadbeef"));
        assert_eq!(peer.user_login.as_deref(), Some("dev@example.com"));

        // Missing Node.Name must fail closed
        assert!(parse_localapi_whois_json(br#"{"Node":{"Key":"nodekey:x"}}"#).is_err());

        // Fixed binary resolver rejects relative paths, intermediate/final symlinks, and non-root files
        let dir = tempfile::tempdir().unwrap();
        let root_canon = std::fs::canonicalize(dir.path()).unwrap();
        let sub_dir = root_canon.join("sub");
        std::fs::create_dir(&sub_dir).unwrap();
        let fake_bin = sub_dir.join("Tailscale");
        std::fs::write(&fake_bin, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let fake_str = fake_bin.to_str().unwrap();
        let resolved = resolve_fixed_tailscale_bin_checked(
            &[
                "relative/tailscale",
                "/nonexistent/mcpgear/tailscale",
                fake_str,
            ],
            false,
        );
        assert_eq!(resolved, Some(fake_bin.clone()));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Final symlink MUST be rejected even without root checks
            let final_sym = sub_dir.join("TailscaleLink");
            std::os::unix::fs::symlink(&fake_bin, &final_sym).unwrap();
            assert_eq!(
                resolve_fixed_tailscale_bin_checked(&[final_sym.to_str().unwrap()], false),
                None
            );

            // Intermediate directory symlink MUST be rejected even without root checks
            let sym_dir = root_canon.join("sym_dir");
            std::os::unix::fs::symlink(&sub_dir, &sym_dir).unwrap();
            let via_sym_dir = sym_dir.join("Tailscale");
            assert_eq!(
                resolve_fixed_tailscale_bin_checked(&[via_sym_dir.to_str().unwrap()], false),
                None
            );

            // Unless running as root, non-root temp file / user-owned ancestors MUST fail trusted check
            let is_root = unsafe { libc::geteuid() } == 0;
            if !is_root {
                assert_eq!(resolve_fixed_tailscale_bin(&[fake_str]), None);
            }

            // World-writable directory MUST fail ancestor trust check unconditionally
            std::fs::set_permissions(&sub_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
            assert_eq!(resolve_fixed_tailscale_bin(&[fake_str]), None);
            std::fs::set_permissions(&sub_dir, std::fs::Permissions::from_mode(0o755)).unwrap();

            // Non-executable file MUST fail executable check when trusted
            std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(resolve_fixed_tailscale_bin(&[fake_str]), None);
        }

        // Verify spawned macOS Tailscale CLI command clears inherited env and sets TAILSCALE_BE_CLI=1
        let cmd = build_macos_tailscale_whois_command(
            Path::new("/Applications/Tailscale.app/Contents/MacOS/Tailscale"),
            "100.64.238.58:54321".parse().unwrap(),
        );
        let std_cmd = cmd.as_std();
        let envs: Vec<_> = std_cmd.get_envs().collect();
        assert_eq!(
            envs,
            vec![(
                std::ffi::OsStr::new("TAILSCALE_BE_CLI"),
                Some(std::ffi::OsStr::new("1"))
            )]
        );
        let args: Vec<_> = std_cmd.get_args().collect();
        assert_eq!(
            args,
            vec![
                std::ffi::OsStr::new("whois"),
                std::ffi::OsStr::new("--json"),
                std::ffi::OsStr::new("100.64.238.58:54321"),
            ]
        );
    }
}
