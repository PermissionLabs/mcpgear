//! Option B Tailnet / Shared Dev Gateway ingress server (`--features tailnet-gateway`).
//!
//! Hardened invariants (from architecture cross-reviews):
//! 1. Hub's own `machine.toml` ceiling MUST be `<= Dev` (`personal`/`prod` structurally unexportable).
//! 2. Peer identity is authenticated strictly from the actual TCP connection via Tailscale
//!    LocalAPI `WhoIs` (`/localapi/v0/whois?addr=...`) — NEVER trusting caller-supplied headers
//!    or source IP alone; failed or ambiguous lookup denies immediately.
//! 3. Narrow export surface ONLY: `POST /v1/gateway/tools/list` and `POST /v1/gateway/tools/call`
//!    — zero reverse RPCs, zero control operations, zero credential material.
//! 4. Non-Git machine-local per-peer allowlists, read-only by default (`allow_write = false`),
//!    and `confirm`-tier tools are NEVER exported remotely.
//! 5. Dispatch-time reauthorization (live peer revocation) + per-peer sliding-window rate limiter
//!    + `core::redact` egress Secret Scrubber + per-peer audit attribution (`peer=<node_name>`).

use crate::audit::append_audit_event;
use crate::server::{DaemonState, GatewayToolDispatch};
use mcpgear_core::config::{CredentialClass, GatewayHubConfig, GatewayPeerPolicy};
use mcpgear_core::locks::{ToolRiskTier, classify_tool_risk};
use mcpgear_core::policy::{is_safe_tool_name, validate_gateway_hub_config};
use mcpgear_core::redact::RedactChannel;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::Mutex;

const MAX_GATEWAY_REQ_BYTES: usize = 512 * 1024; // 512 KiB max request body
const GATEWAY_CONN_TIMEOUT: Duration = Duration::from_secs(30);

/// Authenticated Tailscale peer identity resolved strictly from the transport peer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    pub node_name: String,
    pub tailnet: String,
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

/// Production Tailscale LocalAPI `WhoIs` client over `tailscaled.sock`.
pub struct TailscaleLocalApiWhoIs {
    socket_path: PathBuf,
}

impl TailscaleLocalApiWhoIs {
    pub fn discover(explicit: Option<PathBuf>) -> Self {
        let socket_path = explicit.unwrap_or_else(|| {
            for candidate in [
                "/var/run/tailscale/tailscaled.sock",
                "/run/tailscale/tailscaled.sock",
            ] {
                if Path::new(candidate).exists() {
                    return PathBuf::from(candidate);
                }
            }
            PathBuf::from("/var/run/tailscale/tailscaled.sock")
        });
        Self { socket_path }
    }
}

impl TailscalePeerAuthenticator for TailscaleLocalApiWhoIs {
    fn whois<'a>(
        &'a self,
        peer_addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPeer, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut stream = UnixStream::connect(&self.socket_path)
                .await
                .map_err(|e| {
                    format!(
                        "cannot connect to Tailscale LocalAPI at {}: {e}",
                        self.socket_path.display()
                    )
                })?;
            let req = format!(
                "GET /localapi/v0/whois?addr={peer_addr} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(req.as_bytes())
                .await
                .map_err(|e| format!("failed to write LocalAPI WhoIs request: {e}"))?;
            let mut raw = Vec::new();
            stream
                .take(128 * 1024)
                .read_to_end(&mut raw)
                .await
                .map_err(|e| format!("failed to read LocalAPI WhoIs response: {e}"))?;
            let text = String::from_utf8_lossy(&raw);
            let (head, body) = text
                .split_once("\r\n\r\n")
                .ok_or_else(|| "malformed HTTP response from Tailscale LocalAPI".to_string())?;
            if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
                return Err(format!(
                    "Tailscale LocalAPI WhoIs rejected peer {peer_addr}"
                ));
            }
            let val: Value = serde_json::from_str(body)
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
            let user_login = val
                .pointer("/UserProfile/LoginName")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            Ok(AuthenticatedPeer {
                node_name: dns_name,
                tailnet,
                user_login,
            })
        })
    }
}

/// Sliding-window per-peer rate limiter (requests per 60 seconds).
#[derive(Default)]
struct PeerRateLimiter {
    windows: BTreeMap<String, VecDeque<Instant>>,
}

impl PeerRateLimiter {
    fn check_and_record(&mut self, peer_key: &str, max_per_min: u32) -> bool {
        let now = Instant::now();
        let cutoff = now - Duration::from_secs(60);
        let q = self.windows.entry(peer_key.to_string()).or_default();
        while q.front().is_some_and(|t| *t < cutoff) {
            q.pop_front();
        }
        if q.len() >= max_per_min as usize {
            return false;
        }
        q.push_back(now);
        true
    }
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

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accept_res = listener.accept() => {
                    if let Ok((stream, peer_addr)) = accept_res {
                        let st = Arc::clone(&state);
                        let cfg = gw_cfg.clone();
                        let auth = Arc::clone(&authenticator);
                        let rl = Arc::clone(&rate_limiter);
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                GATEWAY_CONN_TIMEOUT,
                                handle_gateway_conn(stream, peer_addr, st, cfg, auth, rl),
                            )
                            .await;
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
    gw_cfg: GatewayHubConfig,
    authenticator: Arc<dyn TailscalePeerAuthenticator>,
    rate_limiter: Arc<Mutex<PeerRateLimiter>>,
) -> std::io::Result<()> {
    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);

    // 1. Parse HTTP/1.1 request line + headers (intentionally ignoring ALL caller identity headers!)
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).await? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return send_http_json(&mut write_half, 400, &json!({"error": "bad request"})).await;
    }
    let method = parts[0];
    let path = parts[1];

    let mut content_len: usize = 0;
    loop {
        let mut hline = String::new();
        if reader.read_line(&mut hline).await? == 0 {
            break;
        }
        let trimmed = hline.trim();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            content_len = n;
        }
    }

    if content_len > MAX_GATEWAY_REQ_BYTES {
        return send_http_json(&mut write_half, 413, &json!({"error": "request too large"})).await;
    }
    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_bytes).await?;
    }

    // 2. Narrow export surface ONLY: POST /v1/gateway/tools/list and POST /v1/gateway/tools/call
    if method != "POST" || (path != "/v1/gateway/tools/list" && path != "/v1/gateway/tools/call") {
        return send_http_json(
            &mut write_half,
            404,
            &GatewayErrorBody {
                error: "unsupported gateway endpoint (only /v1/gateway/tools/list and /v1/gateway/tools/call are exported)".into(),
            },
        )
        .await;
    }

    // 3. Authenticate peer strictly via Tailscale LocalAPI WhoIs on `peer_addr`!
    let auth_peer = match authenticator.whois(peer_addr).await {
        Ok(p) => p,
        Err(reason) => {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: format!("Tailscale peer authentication failed: {reason}"),
                },
            )
            .await;
        }
    };

    // Verify required_tailnet suffix if pinned
    if let Some(req_tn) = &gw_cfg.required_tailnet {
        let norm_req = req_tn.trim_end_matches('.').to_ascii_lowercase();
        let norm_node = auth_peer.node_name.trim_end_matches('.').to_ascii_lowercase();
        if !norm_node.ends_with(&format!(".{norm_req}")) && auth_peer.tailnet != norm_req {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: "peer tailnet mismatch".into(),
                },
            )
            .await;
        }
    }

    // Re-read live peer policy (narrow-only live revocation without restarting hub; fails closed on error!)
    let live_gw = match state.reload_gateway_config() {
        Ok(cfg) => cfg,
        Err(reason) => {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: format!("gateway policy reload failed closed: {reason}"),
                },
            )
            .await;
        }
    };
    let norm_peer = auth_peer.node_name.trim_end_matches('.').to_ascii_lowercase();
    let matching_peers: Vec<(&String, &GatewayPeerPolicy)> = live_gw
        .peers
        .iter()
        .filter(|(_, p)| p.node_name.trim_end_matches('.').to_ascii_lowercase() == norm_peer)
        .collect();
    if matching_peers.len() != 1 {
        return send_http_json(
            &mut write_half,
            403,
            &GatewayErrorBody {
                error: "peer is not uniquely enrolled in machine.toml [gateway.peers]".into(),
            },
        )
        .await;
    }
    let (peer_label, peer_policy) = matching_peers[0];
    if !peer_policy.enabled {
        return send_http_json(
            &mut write_half,
            403,
            &GatewayErrorBody {
                error: format!("peer '{peer_label}' is revoked/disabled"),
            },
        )
        .await;
    }

    // 4. Per-peer rate limiting
    if !rate_limiter
        .lock()
        .await
        .check_and_record(&norm_peer, peer_policy.max_requests_per_minute)
    {
        return send_http_json(
            &mut write_half,
            429,
            &GatewayErrorBody {
                error: "per-peer gateway rate limit exceeded".into(),
            },
        )
        .await;
    }

    let started = Instant::now();
    let peer_audit_tag = format!("gateway_peer={peer_label}({norm_peer})");

    if path == "/v1/gateway/tools/list" {
        let req: GatewayListRequest = match serde_json::from_slice(&body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return send_http_json(
                    &mut write_half,
                    400,
                    &GatewayErrorBody {
                        error: format!("invalid JSON request: {e}"),
                    },
                )
                .await;
            }
        };
        let Some(peer_allowed_tools) = peer_policy.allowed_servers.get(&req.server) else {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: format!("server '{}' is not exported to peer '{peer_label}'", req.server),
                },
            )
            .await;
        };

        match state
            .gateway_list_tools(&req.server, peer_allowed_tools, peer_policy.allow_write)
            .await
        {
            Ok(tools) => {
                let mut val = json!({ "tools": tools });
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
                send_http_json(&mut write_half, 200, &val).await
            }
            Err((status, msg)) => {
                let scrubber = state.scrubber.read().await;
                let safe = scrubber.scrub_text(&msg, RedactChannel::Diagnostic);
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
                send_http_json(&mut write_half, status, &GatewayErrorBody { error: safe }).await
            }
        }
    } else {
        // POST /v1/gateway/tools/call
        let req: GatewayCallRequest = match serde_json::from_slice(&body_bytes) {
            Ok(r) => r,
            Err(e) => {
                return send_http_json(
                    &mut write_half,
                    400,
                    &GatewayErrorBody {
                        error: format!("invalid JSON request: {e}"),
                    },
                )
                .await;
            }
        };
        if !is_safe_tool_name(&req.tool) || req.tool.starts_with("mcpgear_") {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: "invalid or reserved tool name".into(),
                },
            )
            .await;
        }
        let Some(peer_allowed_tools) = peer_policy.allowed_servers.get(&req.server) else {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: format!("server '{}' is not exported to peer '{peer_label}'", req.server),
                },
            )
            .await;
        };
        if !peer_allowed_tools.contains(&req.tool) {
            return send_http_json(
                &mut write_half,
                403,
                &GatewayErrorBody {
                    error: format!(
                        "tool '{}' on '{}' is not allowlisted for peer '{peer_label}'",
                        req.tool, req.server
                    ),
                },
            )
            .await;
        }

        // Enforce server credential_class <= Dev, live catalog integrity, no confirm-tier export,
        // read-only default unless peer.allow_write == true, and egress secret scrubbing!
        match state
            .gateway_dispatch_tool(GatewayToolDispatch {
                server_id: &req.server,
                tool_name: &req.tool,
                arguments: req.arguments,
                allow_write: peer_policy.allow_write,
                peer_audit_tag: &peer_audit_tag,
                started,
            })
            .await
        {
            Ok(call_result) => {
                let val = serde_json::to_value(&call_result).unwrap_or(Value::Null);
                send_http_json(&mut write_half, 200, &val).await
            }
            Err((status, msg)) => {
                let scrubber = state.scrubber.read().await;
                let safe = scrubber.scrub_text(&msg, RedactChannel::Diagnostic);
                send_http_json(&mut write_half, status, &GatewayErrorBody { error: safe }).await
            }
        }
    }
}

/// Shared helper verifying a gateway tool call is allowed under dev-only, non-confirm,
/// and read-only-by-default constraints.
pub(crate) fn check_gateway_tool_eligibility(
    credential_class: CredentialClass,
    tool_name: &str,
    allow_tools: &std::collections::BTreeSet<String>,
    confirm_tools: &std::collections::BTreeSet<String>,
    deny_tools: &std::collections::BTreeSet<String>,
    verified_locked_tool: Option<&mcpgear_core::locks::LockedTool>,
    peer_allow_write: bool,
) -> Result<(), String> {
    if credential_class > CredentialClass::Dev {
        return Err("gateway structurally blocks personal/prod credential classes".into());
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
        ToolRiskTier::Confirm => {
            Err(format!("confirm-tier tool '{tool_name}' can NEVER be exported over Tailnet Gateway"))
        }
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
        413 => "Payload Too Large",
        429 => "Too Many Requests",
        502 => "Bad Gateway",
        _ => "Error",
    };
    let json_bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        json_bytes.len()
    );
    writer.write_all(head.as_bytes()).await?;
    writer.write_all(&json_bytes).await?;
    writer.flush().await
}
