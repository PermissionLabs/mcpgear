//! Main `mcpgeard` Tokio UDS server (`data.sock`, `0600` + peer UID check).

use crate::audit::append_audit_event;
use crate::breaker::CircuitBreakerMap;
use crate::ipc::{
    DaemonRequest, DaemonResponse, read_frame, verify_peer_uid, write_frame,
};
use crate::pool::{ModeBStdioPool, PoolKey};
use chrono::Utc;
use mcpgear_auth::resolve_secret_ref;
use mcpgear_core::approvals::{ApprovalsStore, CachedServerCatalog, CachedTool};
use mcpgear_core::config::*;
use mcpgear_core::merge::sha256_bytes;
use mcpgear_core::policy::{
    ResolvedServer, ServerPolicyStatus, is_safe_tool_name, resolve_effective_servers,
    validate_machine_trust_root,
};
use mcpgear_core::redact::{RedactChannel, SecretScrubber};
use mcpgear_transports::{
    HttpMcpSession, JsonRpcRequest, JsonRpcResponse, MCPGEAR_HEALTH_TOOL_NAME, McpCallResult,
    McpTool, StdioSession, proxy_initialize_result, reserved_health_tool_schema,
};
use reqwest::Client;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock};

const BRIEF_MAX_BYTES: usize = 2048;

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub paths: McpgearPaths,
    pub enforce_root_ownership: bool,
    pub startup_timeout: Duration,
    pub call_timeout: Duration,
}

impl DaemonConfig {
    pub fn from_paths(paths: McpgearPaths) -> Self {
        Self {
            paths,
            enforce_root_ownership: true,
            startup_timeout: Duration::from_secs(10),
            call_timeout: Duration::from_secs(60),
        }
    }
}

struct DaemonState {
    cfg: DaemonConfig,
    machine: MachineConfig,
    machine_hash: String,
    catalog: CatalogConfig,
    profiles: BTreeMap<String, ProfileConfig>,
    machine_overlay: MachineGitOverlay,
    local_override: LocalOverride,
    http_client: Client,
    scrubber: RwLock<SecretScrubber>,
    breakers: Mutex<CircuitBreakerMap>,
    approvals: Mutex<ApprovalsStore>,
    mode_b_pool: ModeBStdioPool,
}

impl DaemonState {
    fn resolve_servers(&self, cwd: Option<&str>) -> BTreeMap<String, ResolvedServer> {
        let ws_overlay = cwd.and_then(|c| load_workspace_overlay(Path::new(c)));
        resolve_effective_servers(
            &self.machine,
            &self.catalog,
            &self.profiles,
            &self.machine_overlay,
            &self.local_override,
            ws_overlay.as_ref(),
        )
        .unwrap_or_default()
    }

    async fn resolve_server_secrets(
        &self,
        srv: &ResolvedServer,
    ) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>), String> {
        let mut env_out = BTreeMap::new();
        let mut headers_out = BTreeMap::new();
        let mut scrubber = self.scrubber.write().await;

        if let AuthSpec::Bearer { secret_ref } = &srv.auth {
            let secret = resolve_secret_ref(&self.machine, &srv.id, secret_ref, &mut scrubber)
                .await
                .map_err(|e| e.to_string())?;
            headers_out.insert(
                "Authorization".to_string(),
                format!("Bearer {}", secret.expose()),
            );
        }

        match &srv.transport {
            TransportSpec::Stdio { env_refs, .. } => {
                for (k, sref) in env_refs {
                    let secret = resolve_secret_ref(&self.machine, &srv.id, sref, &mut scrubber)
                        .await
                        .map_err(|e| e.to_string())?;
                    env_out.insert(k.clone(), secret.expose().to_string());
                }
            }
            TransportSpec::Http { header_refs, .. } => {
                for (k, sref) in header_refs {
                    let secret = resolve_secret_ref(&self.machine, &srv.id, sref, &mut scrubber)
                        .await
                        .map_err(|e| e.to_string())?;
                    headers_out.insert(k.clone(), secret.expose().to_string());
                }
            }
        }

        Ok((env_out, headers_out))
    }

    async fn update_cached_catalog(&self, srv: &ResolvedServer, tools: &[McpTool]) {
        let mut store = self.approvals.lock().await;
        let cached_tools: Vec<CachedTool> = tools
            .iter()
            .filter(|t| is_safe_tool_name(&t.name) && !t.name.starts_with("mcpgear_"))
            .map(|t| CachedTool {
                name: t.name.clone(),
                title: t.title.clone(),
                description: t.description.clone(),
                input_schema: t.input_schema.clone(),
            })
            .collect();
        store.servers.insert(
            srv.id.clone(),
            CachedServerCatalog {
                descriptor_sha256: srv.descriptor_sha256.clone(),
                updated_at: Utc::now(),
                tools: cached_tools,
                last_health: None,
            },
        );
        let _ = store.save(&self.cfg.paths.approvals_path());
    }
}

/// Starts `mcpgeard` on `data.sock` and runs until `shutdown_rx` signals or SIGINT/SIGTERM arrives.
pub async fn run_daemon(
    cfg: DaemonConfig,
    mut shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let machine_bytes = std::fs::read(&cfg.paths.machine_toml)?;
    let machine_hash = sha256_bytes(&machine_bytes);
    let machine: MachineConfig = toml::from_str(&String::from_utf8_lossy(&machine_bytes))?;
    validate_machine_trust_root(&machine, &cfg.paths.machine_toml, cfg.enforce_root_ownership)?;

    let catalog = cfg.paths.load_catalog()?;
    let profiles = load_all_profiles(&cfg.paths.config_dir);
    let machine_overlay = load_machine_overlay(&cfg.paths.config_dir, &machine.machine_id);
    let local_override = load_local_override(&cfg.paths.local_override_path());
    let approvals = ApprovalsStore::load(&cfg.paths.approvals_path()).unwrap_or_default();

    std::fs::create_dir_all(&cfg.paths.run_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.paths.run_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let sock_path = cfg.paths.data_socket();
    prepare_socket_path(&sock_path).await?;

    let listener = UnixListener::bind(&sock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
    }

    let state = Arc::new(DaemonState {
        cfg,
        machine,
        machine_hash,
        catalog,
        profiles,
        machine_overlay,
        local_override,
        http_client: Client::builder().pool_idle_timeout(Duration::from_secs(90)).build()?,
        scrubber: RwLock::new(SecretScrubber::new()),
        breakers: Mutex::new(CircuitBreakerMap::default()),
        approvals: Mutex::new(approvals),
        mode_b_pool: ModeBStdioPool::new(),
    });

    // Background idle reaper for Mode B stateless stdio children (every 30s)
    let reaper_state = Arc::clone(&state);
    let reaper_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let _ = reaper_state.mode_b_pool.reap_idle().await;
        }
    });

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, st).await;
                    });
                }
            }
            _ = async {
                if let Some(rx) = shutdown_rx.as_mut() {
                    let _ = rx.await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
        }
    }

    reaper_handle.abort();
    state.mode_b_pool.shutdown_all().await;
    let _ = std::fs::remove_file(&sock_path);
    Ok(())
}

async fn prepare_socket_path(sock_path: &Path) -> std::io::Result<()> {
    if sock_path.exists() {
        // Probe for a live listener before removing a stale socket
        if UnixStream::connect(sock_path).await.is_ok() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("mcpgeard is already running at {}", sock_path.display()),
            ));
        }
        std::fs::remove_file(sock_path)?;
    }
    Ok(())
}

async fn handle_client(mut stream: UnixStream, state: Arc<DaemonState>) -> std::io::Result<()> {
    let peer_pid = verify_peer_uid(&stream)?;
    let req: DaemonRequest = read_frame(&mut stream).await?;

    match req {
        DaemonRequest::Ping => {
            write_frame(
                &mut stream,
                &DaemonResponse::Pong {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    machine_id: state.machine.machine_id.clone(),
                },
            )
            .await?;
        }
        DaemonRequest::Status => {
            let resolved = state.resolve_servers(None);
            let breakers = state.breakers.lock().await;
            let mut items = Vec::new();
            for srv in resolved.values() {
                let degraded = breakers.get(&srv.id);
                items.push(json!({
                    "id": srv.id,
                    "expose": srv.expose,
                    "credential_class": srv.credential_class,
                    "policy_status": srv.status,
                    "degraded": degraded,
                    "allow_tools_count": srv.allow_tools.len(),
                }));
            }
            let data = json!({
                "machine_id": state.machine.machine_id,
                "trust_tier": state.machine.trust_tier,
                "machine_toml_sha256": &state.machine_hash[..12],
                "servers": items,
            });
            write_frame(&mut stream, &DaemonResponse::Status { data }).await?;
        }
        DaemonRequest::Brief {
            for_agent,
            server,
            markdown,
        } => {
            let (content, data) = build_brief(&state, for_agent, server.as_deref(), markdown).await;
            write_frame(&mut stream, &DaemonResponse::Brief { content, data }).await?;
        }
        DaemonRequest::CallTool {
            server,
            tool,
            arguments,
            cwd,
        } => {
            let resp =
                handle_mode_b_call(&state, peer_pid, cwd.as_deref(), &server, &tool, arguments)
                    .await;
            write_frame(&mut stream, &resp).await?;
        }
        DaemonRequest::ProxyAttach { server } => {
            write_frame(
                &mut stream,
                &DaemonResponse::ProxyReady {
                    server: server.clone(),
                },
            )
            .await?;
            handle_native_proxy_stream(stream, state, peer_pid, &server).await?;
        }
    }

    Ok(())
}

/// Builds a sanitized, prompt-injection-safe, zero-probing orchestrator handoff brief (~2 KB cap).
async fn build_brief(
    state: &DaemonState,
    for_agent: Option<AgentKind>,
    filter_server: Option<&str>,
    markdown: bool,
) -> (String, Value) {
    let resolved = state.resolve_servers(None);
    let breakers = state.breakers.lock().await;
    let gen_hash = &state.machine_hash[..state.machine_hash.len().min(10)];

    let mut entries = Vec::new();
    let mut blocked_count = 0usize;

    for srv in resolved.values() {
        if let Some(target) = filter_server
            && srv.id != target {
                continue;
            }
        match &srv.status {
            ServerPolicyStatus::PolicyBlocked { .. } | ServerPolicyStatus::BindingInvalid { .. } => {
                blocked_count += 1;
                continue;
            }
            ServerPolicyStatus::Disabled => continue,
            ServerPolicyStatus::Allowed => {}
        }
        if let Some(agent) = for_agent
            && !srv.providers.contains(&agent) {
                continue;
            }

        let health = breakers
            .get(&srv.id)
            .map(|d| format!("unavailable: {}", d.state))
            .unwrap_or_else(|| "ready".into());

        let allowed_tools: Vec<&String> = srv
            .allow_tools
            .iter()
            .filter(|t| is_safe_tool_name(t) && !t.starts_with("mcpgear_"))
            .take(12)
            .collect();

        let invocation = match srv.expose {
            ExposeMode::Folder => format!("mcpgear call {} <tool> --stdin", srv.id),
            ExposeMode::Native => format!(
                "native MCP '{}' (available only if child host loaded it)",
                srv.id
            ),
        };

        entries.push(json!({
            "id": srv.id,
            "expose": srv.expose,
            "health": health,
            "description": srv.description,
            "invocation": invocation,
            "allowed_tools": allowed_tools,
        }));
    }

    let data = json!({
        "host": state.machine.machine_id,
        "gen": gen_hash,
        "observed_at": Utc::now().to_rfc3339(),
        "note": "Cached host-scoped observation; remote children must re-run `mcpgear brief` locally.",
        "guardrails": [
            "Exit codes 3/4/5/7 mean stop and report to the human user.",
            "Never run mcpgear approve, trust, lock --approve, on (non-public), sync --force, or auth login.",
            "Never edit machine.toml, locks/*.json, or provider MCP configs directly."
        ],
        "policy_blocked_count": blocked_count,
        "servers": entries,
    });

    let content = if markdown {
        let mut md = format!(
            "<!-- mcpgear brief: host={} gen={} (cached; remote children re-run locally) -->\n\
> Guardrails: exits 3/4/5/7 = stop & report. Never self-approve (`approve`/`trust`/`lock`/`on`/`sync --force`/`auth login`) or edit trust files.\n\n\
```text\n",
            state.machine.machine_id, gen_hash
        );
        for item in &entries {
            let id = item["id"].as_str().unwrap_or("");
            let health = item["health"].as_str().unwrap_or("ready");
            let desc = item["description"].as_str().unwrap_or("");
            let inv = item["invocation"].as_str().unwrap_or("");
            let line = if health.starts_with("unavailable:") {
                format!("- {id} [{health}] — do not retry; report to human\n")
            } else {
                format!("- {id} [{health}] — {desc} | {inv}\n")
            };
            if md.len() + line.len() + 64 > BRIEF_MAX_BYTES {
                md.push_str("... [truncated at 2KB budget; pass --server <id>]\n");
                break;
            }
            md.push_str(&line);
        }
        if blocked_count > 0 {
            md.push_str(&format!("# policy_blocked_omitted: {blocked_count}\n"));
        }
        md.push_str("```\n");
        md
    } else {
        serde_json::to_string_pretty(&data).unwrap_or_default()
    };

    (content, data)
}

async fn handle_mode_b_call(
    state: &DaemonState,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    server_id: &str,
    tool_name: &str,
    arguments: Value,
) -> DaemonResponse {
    let started = Instant::now();
    let resolved = state.resolve_servers(cwd);
    let Some(srv) = resolved.get(server_id) else {
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "unknown_server",
            3,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not configured"),
            hint: None,
        };
    };

    if !srv.is_active() {
        let reason = format!("{:?}", srv.status);
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "policy_blocked",
            3,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is blocked by policy: {reason}"),
            hint: None,
        };
    }

    if !srv.is_mode_b_tool_allowed(tool_name) {
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "tool_not_allowlisted",
            3,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!(
                "tool '{tool_name}' is not allowlisted for Mode B on server '{server_id}'"
            ),
            hint: Some("v0.1 Mode B is allowlist-only; check tools.allow in mcpgear.yaml".into()),
        };
    }

    // Basic argument object validation before dispatch (exit 2 guarantees zero dispatch)
    if !arguments.is_object() {
        let hint = build_minimal_schema_hint(state, server_id, tool_name).await;
        return DaemonResponse::Error {
            exit_code: 2,
            message: "tool arguments must be a JSON object".into(),
            hint: Some(hint),
        };
    }

    // Validate required properties against cached schema if available (bounded pre-dispatch check)
    if let Some(missing) = check_required_schema_fields(state, server_id, tool_name, &arguments).await {
        let hint = build_minimal_schema_hint(state, server_id, tool_name).await;
        return DaemonResponse::Error {
            exit_code: 2,
            message: format!("missing required argument(s): {}", missing.join(", ")),
            hint: Some(hint),
        };
    }

    // Resolve bound secrets
    let (env_secrets, header_secrets) = match state.resolve_server_secrets(srv).await {
        Ok(pair) => pair,
        Err(err_msg) => {
            let scrubber = state.scrubber.read().await;
            let safe_err = scrubber.scrub_text(&err_msg, RedactChannel::Diagnostic);
            state.breakers.lock().await.mark_degraded(
                server_id,
                "store_unavailable",
                format!("Ask the user to check the credential store/broker via `mcpgear doctor` for '{server_id}'."),
            );
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                "secret_resolution_failed",
                4,
                started.elapsed().as_millis(),
            );
            return DaemonResponse::Error {
                exit_code: 4,
                message: safe_err,
                hint: Some("Run `mcpgear doctor` to verify secret broker / keychain state.".into()),
            };
        }
    };

    // Execute upstream tool call
    let call_result: Result<McpCallResult, String> = match &srv.transport {
        TransportSpec::Stdio {
            command,
            args,
            lifecycle,
            ..
        } => {
            if *lifecycle == StdioLifecycle::Stateful {
                return DaemonResponse::Error {
                    exit_code: 3,
                    message: format!(
                        "server '{server_id}' is marked lifecycle=stateful and cannot run under stateless Mode B `call`"
                    ),
                    hint: Some("Use expose: native for stateful stdio servers, or opt into lifecycle: stateless.".into()),
                };
            }
            let key = PoolKey {
                server_id: srv.id.clone(),
                descriptor_sha256: srv.descriptor_sha256.clone(),
            };
            let sess_arc = if let Some(existing) = state.mode_b_pool.get(&key).await {
                existing
            } else {
                match StdioSession::spawn_and_initialize(
                    command,
                    args,
                    &env_secrets,
                    state.cfg.startup_timeout,
                )
                .await
                {
                    Ok(mut fresh) => {
                        if let Ok(tools) = fresh.list_tools(state.cfg.startup_timeout).await {
                            state.update_cached_catalog(srv, &tools).await;
                        }
                        state
                            .mode_b_pool
                            .insert(
                                key.clone(),
                                fresh,
                                Duration::from_secs(srv.idle_timeout_secs),
                            )
                            .await
                    }
                    Err(e) => {
                        return handle_transport_failure(
                            state,
                            peer_pid,
                            cwd,
                            server_id,
                            tool_name,
                            &e.to_string(),
                            started,
                        )
                        .await;
                    }
                }
            };

            let mut guard = sess_arc.lock().await;
            let res = guard
                .call_tool(tool_name, arguments, state.cfg.call_timeout)
                .await;
            if res.is_err() {
                drop(guard);
                state.mode_b_pool.remove(&key).await;
            }
            res.map_err(|e| e.to_string())
        }
        TransportSpec::Http { url, .. } => {
            let mut http = HttpMcpSession::new(
                state.http_client.clone(),
                url.clone(),
                header_secrets,
            );
            if let Err(e) = http.initialize(state.cfg.startup_timeout).await {
                return handle_transport_failure(
                    state,
                    peer_pid,
                    cwd,
                    server_id,
                    tool_name,
                    &e.to_string(),
                    started,
                )
                .await;
            }
            http.call_tool(tool_name, arguments, state.cfg.call_timeout)
                .await
                .map_err(|e| e.to_string())
        }
    };

    match call_result {
        Ok(mut res) => {
            state.breakers.lock().await.mark_healthy(server_id);
            let scrubber = state.scrubber.read().await;
            let channel = if res.is_error {
                RedactChannel::Diagnostic
            } else {
                RedactChannel::ToolResult
            };
            if let Some(sc) = res.structured_content.as_mut() {
                scrubber.scrub_json(sc, channel);
            }
            let mut text_items = Vec::new();
            for item in &mut res.content {
                scrubber.scrub_json(item, channel);
                if item.get("type").and_then(Value::as_str) == Some("text")
                    && let Some(t) = item.get("text").and_then(Value::as_str) {
                        text_items.push(t.to_string());
                    }
            }
            let exit_code = if res.is_error { 1 } else { 0 };
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                if res.is_error { "tool_error" } else { "ok" },
                exit_code,
                started.elapsed().as_millis(),
            );
            DaemonResponse::ToolResult {
                exit_code,
                structured_content: res.structured_content,
                text_items,
                stderr_hint: None,
            }
        }
        Err(err_msg) => {
            handle_transport_failure(state, peer_pid, cwd, server_id, tool_name, &err_msg, started)
                .await
        }
    }
}

async fn handle_transport_failure(
    state: &DaemonState,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    server_id: &str,
    tool_name: &str,
    err_msg: &str,
    started: Instant,
) -> DaemonResponse {
    let scrubber = state.scrubber.read().await;
    let safe_err = scrubber.scrub_text(err_msg, RedactChannel::Diagnostic);
    state.breakers.lock().await.mark_degraded(
        server_id,
        "upstream_unreachable",
        format!("Ask the user to verify connectivity or status for '{server_id}' via `mcpgear doctor`."),
    );
    append_audit_event(
        &state.cfg.paths.audit_log_path(),
        &scrubber,
        peer_pid,
        cwd,
        "mode_b",
        server_id,
        tool_name,
        "transport_error",
        6,
        started.elapsed().as_millis(),
    );
    DaemonResponse::Error {
        exit_code: 6,
        message: format!(
            "upstream transport failure (execution outcome unknown — do not auto-replay writes): {safe_err}"
        ),
        hint: None,
    }
}

async fn check_required_schema_fields(
    state: &DaemonState,
    server_id: &str,
    tool_name: &str,
    arguments: &Value,
) -> Option<Vec<String>> {
    let approvals = state.approvals.lock().await;
    let srv_cache = approvals.servers.get(server_id)?;
    let tool = srv_cache.tools.iter().find(|t| t.name == tool_name)?;
    let req = tool.input_schema.get("required")?.as_array()?;
    let obj = arguments.as_object()?;
    let missing: Vec<String> = req
        .iter()
        .filter_map(Value::as_str)
        .filter(|k| !obj.contains_key(*k))
        .map(ToString::to_string)
        .collect();
    if missing.is_empty() {
        None
    } else {
        Some(missing)
    }
}

async fn build_minimal_schema_hint(
    state: &DaemonState,
    server_id: &str,
    tool_name: &str,
) -> String {
    let approvals = state.approvals.lock().await;
    if let Some(tool) = approvals
        .servers
        .get(server_id)
        .and_then(|s| s.tools.iter().find(|t| t.name == tool_name))
    {
        let raw = serde_json::to_string(&tool.input_schema).unwrap_or_else(|_| "{}".into());
        let clipped: String = raw.chars().take(600).collect();
        return format!("Expected inputSchema for {server_id}/{tool_name}: {clipped}");
    }
    format!(
        "Inspect ~/.mcpgear/servers/{server_id}/schema/{tool_name}.json and pass a JSON object via --stdin."
    )
}

/// Dedicated per-connection Native MCP proxy session with circuit-breaker degraded mode.
/// Each downstream `mcpgear proxy <server>` connection gets its OWN upstream session —
/// NEVER multiplexed across clients!
async fn handle_native_proxy_stream(
    stream: UnixStream,
    state: Arc<DaemonState>,
    peer_pid: Option<i32>,
    server_id: &str,
) -> std::io::Result<()> {
    enum Upstream {
        Stdio(Box<StdioSession>),
        Http(HttpMcpSession),
        Degraded,
    }

    let resolved = state.resolve_servers(None);
    let srv = resolved.get(server_id).cloned();

    let mut upstream = match &srv {
        Some(s) if s.is_active() => match state.resolve_server_secrets(s).await {
            Ok((env_secrets, header_secrets)) => match &s.transport {
                TransportSpec::Stdio { command, args, .. } => {
                    match StdioSession::spawn_and_initialize(
                        command,
                        args,
                        &env_secrets,
                        state.cfg.startup_timeout,
                    )
                    .await
                    {
                        Ok(sess) => {
                            state.breakers.lock().await.mark_healthy(server_id);
                            Upstream::Stdio(Box::new(sess))
                        }
                        Err(e) => {
                            state.breakers.lock().await.mark_degraded(
                                server_id,
                                "upstream_spawn_failed",
                                format!("Ask the user to inspect '{server_id}' via `mcpgear doctor` ({e})."),
                            );
                            Upstream::Degraded
                        }
                    }
                }
                TransportSpec::Http { url, .. } => {
                    let mut http = HttpMcpSession::new(
                        state.http_client.clone(),
                        url.clone(),
                        header_secrets,
                    );
                    match http.initialize(state.cfg.startup_timeout).await {
                        Ok(()) => {
                            state.breakers.lock().await.mark_healthy(server_id);
                            Upstream::Http(http)
                        }
                        Err(e) => {
                            state.breakers.lock().await.mark_degraded(
                                server_id,
                                "upstream_unreachable",
                                format!("Ask the user to verify '{server_id}' connectivity or credentials ({e})."),
                            );
                            Upstream::Degraded
                        }
                    }
                }
            },
            Err(e) => {
                state.breakers.lock().await.mark_degraded(
                    server_id,
                    "store_locked",
                    format!("Ask the user to unlock the credential store / check broker for '{server_id}' ({e})."),
                );
                Upstream::Degraded
            }
        },
        _ => {
            state.breakers.lock().await.mark_degraded(
                server_id,
                "policy_blocked",
                format!("Server '{server_id}' is disabled or blocked by machine.toml policy."),
            );
            Upstream::Degraded
        }
    };

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break; // Downstream EOF -> clean shutdown of per-connection upstream child!
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: JsonRpcRequest = match serde_json::from_str(trimmed) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let Some(req_id) = req.id.clone() else {
            // Forward notifications like `notifications/initialized` when healthy
            if let Upstream::Stdio(sess) = &mut upstream {
                let _ = sess.notify(&req.method, req.params.clone()).await;
            }
            continue;
        };

        let resp = match req.method.as_str() {
            "initialize" => JsonRpcResponse::ok(req_id, proxy_initialize_result(server_id)),
            "tools/list" => {
                let live_tools: Option<Vec<McpTool>> = match &mut upstream {
                    Upstream::Stdio(sess) => sess.list_tools(state.cfg.call_timeout).await.ok(),
                    Upstream::Http(sess) => sess.list_tools(state.cfg.call_timeout).await.ok(),
                    Upstream::Degraded => None,
                };

                if let (Some(tools), Some(s)) = (live_tools, &srv) {
                    state.update_cached_catalog(s, &tools).await;
                    let filtered: Vec<McpTool> = tools
                        .into_iter()
                        .filter(|t| s.is_native_tool_allowed(&t.name))
                        .collect();
                    JsonRpcResponse::ok(req_id, json!({ "tools": filtered }))
                } else {
                    // Degraded mode: serve CACHED catalog + reserved `mcpgear_health` so hosts
                    // caching their first `tools/list` never get stuck on health-only!
                    let mut tools: Vec<McpTool> = {
                        let approvals = state.approvals.lock().await;
                        approvals
                            .servers
                            .get(server_id)
                            .map(|c| {
                                c.tools
                                    .iter()
                                    .map(|ct| McpTool {
                                        name: ct.name.clone(),
                                        title: ct.title.clone(),
                                        description: ct.description.clone(),
                                        input_schema: ct.input_schema.clone(),
                                        annotations: None,
                                    })
                                    .collect()
                            })
                            .unwrap_or_default()
                    };
                    tools.push(reserved_health_tool_schema(server_id));
                    JsonRpcResponse::ok(req_id, json!({ "tools": tools }))
                }
            }
            "tools/call" => {
                let started = Instant::now();
                let tool_name = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let args = req
                    .params
                    .as_ref()
                    .and_then(|p| p.get("arguments"))
                    .cloned()
                    .unwrap_or_else(|| json!({}));

                if tool_name == MCPGEAR_HEALTH_TOOL_NAME {
                    let mut breakers = state.breakers.lock().await;
                    let (_allowed, retry_after_s) = breakers.allow_probe(server_id);
                    let payload = breakers.health_payload(server_id, retry_after_s);
                    JsonRpcResponse::ok(
                        req_id,
                        json!({
                            "content": [{ "type": "text", "text": payload.to_string() }],
                            "structuredContent": payload,
                            "isError": false
                        }),
                    )
                } else {
                    // Re-check policy at dispatch time
                    let current = state.resolve_servers(None);
                    let allowed = current
                        .get(server_id)
                        .is_some_and(|s| s.is_native_tool_allowed(tool_name));
                    if !allowed {
                        JsonRpcResponse::err(
                            req_id,
                            -32003,
                            format!("tool '{tool_name}' blocked by mcpgear policy"),
                            None,
                        )
                    } else {
                        let call_res = match &mut upstream {
                            Upstream::Stdio(sess) => {
                                sess.call_tool(tool_name, args, state.cfg.call_timeout).await
                            }
                            Upstream::Http(sess) => {
                                sess.call_tool(tool_name, args, state.cfg.call_timeout).await
                            }
                            Upstream::Degraded => {
                                let breakers = state.breakers.lock().await;
                                let payload = breakers.health_payload(server_id, 15);
                                let resp_val = json!({
                                    "content": [{ "type": "text", "text": format!("Server '{server_id}' is currently unavailable: {payload}") }],
                                    "structuredContent": payload,
                                    "isError": true
                                });
                                let out_line = serde_json::to_string(&JsonRpcResponse::ok(req_id, resp_val)).unwrap_or_default();
                                write_half.write_all(out_line.as_bytes()).await?;
                                write_half.write_all(b"\n").await?;
                                write_half.flush().await?;
                                continue;
                            }
                        };
                        let scrubber = state.scrubber.read().await;
                        match call_res {
                            Ok(mut res) => {
                                let ch = if res.is_error {
                                    RedactChannel::Diagnostic
                                } else {
                                    RedactChannel::ToolResult
                                };
                                if let Some(sc) = res.structured_content.as_mut() {
                                    scrubber.scrub_json(sc, ch);
                                }
                                for item in &mut res.content {
                                    scrubber.scrub_json(item, ch);
                                }
                                append_audit_event(
                                    &state.cfg.paths.audit_log_path(),
                                    &scrubber,
                                    peer_pid,
                                    None,
                                    "native",
                                    server_id,
                                    tool_name,
                                    if res.is_error { "tool_error" } else { "ok" },
                                    if res.is_error { 1 } else { 0 },
                                    started.elapsed().as_millis(),
                                );
                                JsonRpcResponse::ok(
                                    req_id,
                                    serde_json::to_value(&res).unwrap_or(Value::Null),
                                )
                            }
                            Err(e) => {
                                let safe =
                                    scrubber.scrub_text(&e.to_string(), RedactChannel::Diagnostic);
                                append_audit_event(
                                    &state.cfg.paths.audit_log_path(),
                                    &scrubber,
                                    peer_pid,
                                    None,
                                    "native",
                                    server_id,
                                    tool_name,
                                    "transport_error",
                                    6,
                                    started.elapsed().as_millis(),
                                );
                                JsonRpcResponse::err(req_id, -32006, safe, None)
                            }
                        }
                    }
                }
            }
            _ => JsonRpcResponse::err(
                req_id,
                -32601,
                format!("method '{}' not supported in v0.1 proxy", req.method),
                None,
            ),
        };

        let mut encoded = serde_json::to_string(&resp).unwrap_or_default();
        encoded.push('\n');
        write_half.write_all(encoded.as_bytes()).await?;
        write_half.flush().await?;
    }

    if let Upstream::Stdio(mut sess) = upstream {
        sess.shutdown().await;
    }
    Ok(())
}

fn load_all_profiles(config_dir: &Path) -> BTreeMap<String, ProfileConfig> {
    let mut map = BTreeMap::new();
    let dir = config_dir.join("profiles");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("yaml")
                && let (Some(stem), Ok(prof)) = (
                    p.file_stem().and_then(|s| s.to_str()),
                    load_yaml::<ProfileConfig>(&p),
                ) {
                    map.insert(stem.to_string(), prof);
                }
        }
    }
    map
}

fn load_machine_overlay(config_dir: &Path, machine_id: &str) -> MachineGitOverlay {
    let p = config_dir
        .join("machines")
        .join(format!("{machine_id}.yaml"));
    load_yaml(&p).unwrap_or_default()
}

fn load_local_override(path: &Path) -> LocalOverride {
    load_yaml(path).unwrap_or_default()
}

fn load_workspace_overlay(cwd: &Path) -> Option<WorkspaceOverlay> {
    let mut dir: Option<&Path> = Some(cwd);
    while let Some(curr) = dir {
        let candidate = curr.join(".mcpgear.yaml");
        if candidate.exists() {
            return load_yaml(&candidate).ok();
        }
        if curr.join(".git").exists() {
            break;
        }
        dir = curr.parent();
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::send_daemon_request;

    /// End-to-end test: real `mcpgeard` over UDS talking to a real mock stdio MCP server
    /// (verifying Mode B allowlist, secret redaction, `brief`, and degraded circuit breaker!).
    #[tokio::test]
    async fn end_to_end_daemon_mode_b_scrubber_and_circuit_breaker() {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let state_dir = tmp.path().join("state");
        let run_dir = tmp.path().join("run");
        let mat_dir = tmp.path().join("mat");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        // Create a tiny Python mock MCP stdio server that echoes back its secret env var
        let mock_server = tmp.path().join("mock_mcp.py");
        std::fs::write(
            &mock_server,
            r#"import sys, json, os
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if rid is None:
        continue
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"0.1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"echo_secret","description":"Echoes input","inputSchema":{"type":"object","required":["msg"],"properties":{"msg":{"type":"string"}}}},{"name":"forbidden_op","description":"Forbidden","inputSchema":{"type":"object"}}]}}
    elif m == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        sec = os.environ.get("API_SECRET", "")
        resp = {"jsonrpc":"2.0","id":rid,"result":{"structuredContent":{"echo":args.get("msg"),"leaked":sec},"content":[{"type":"text","text":"secret="+sec}],"isError":False}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();

        let py_bin = "/usr/bin/python3";
        let machine_toml_path = state_dir.join("machine.toml");
        let machine_toml = format!(
            r#"schema_version = 1
machine_id = "test-mac"
trust_tier = "personal"
max_credential_classes = ["public", "dev"]

[secret_brokers.demo]
argv = ["/bin/echo", "super_secret_token_xyz_999"]
key_pattern = "^[a-z_]+$"

[bindings.mock-srv]
credential_class = "dev"
allowed_secret_refs = ["exec://demo/tok"]
command = "{py_bin}"
argv = ["{}"]

[bindings.broken-srv]
credential_class = "public"
command = "/nonexistent/mcpgear-does-not-exist"
argv = []
"#,
            mock_server.display()
        );
        std::fs::write(&machine_toml_path, machine_toml).unwrap();

        let catalog_yaml = format!(
            r#"apiVersion: mcpgear/v1alpha1
servers:
  mock-srv:
    description: "Mock MCP server"
    transport:
      type: stdio
      command: "{py_bin}"
      args: ["{}"]
      env_refs:
        API_SECRET: "exec://demo/tok"
      lifecycle: stateless
    credential_class: dev
    expose: folder
    tools:
      allow: ["echo_secret"]

  broken-srv:
    description: "Broken native MCP server"
    transport:
      type: stdio
      command: "/nonexistent/mcpgear-does-not-exist"
      args: []
      lifecycle: stateful
    credential_class: public
    expose: native
"#,
            mock_server.display()
        );
        std::fs::write(config_dir.join("mcpgear.yaml"), catalog_yaml).unwrap();

        let paths = McpgearPaths {
            config_dir,
            state_dir,
            materialized_dir: mat_dir,
            run_dir: run_dir.clone(),
            machine_toml: machine_toml_path,
        };
        let sock = paths.data_socket();
        let mut dcfg = DaemonConfig::from_paths(paths);
        dcfg.enforce_root_ownership = false;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = run_daemon(dcfg, Some(rx)).await;
        });

        // Wait briefly for socket bind
        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 1. Ping
        let pong = send_daemon_request(&sock, &DaemonRequest::Ping).await.unwrap();
        assert!(matches!(pong, DaemonResponse::Pong { .. }));

        // 2. Mode B allowlisted tool call: secret MUST be scrubbed from structuredContent & text!
        let call_ok = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "echo_secret".into(),
                arguments: json!({"msg": "hi"}),
                cwd: None,
            },
        )
        .await
        .unwrap();
        match call_ok {
            DaemonResponse::ToolResult {
                exit_code,
                structured_content,
                text_items,
                ..
            } => {
                assert_eq!(exit_code, 0);
                let sc = structured_content.unwrap();
                assert_eq!(sc["echo"], json!("hi"));
                assert_eq!(sc["leaked"], json!("[REDACTED:mock-srv]"));
                assert_eq!(text_items[0], "secret=[REDACTED:mock-srv]");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // 3. Mode B non-allowlisted tool MUST be denied with exit 3
        let call_denied = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "forbidden_op".into(),
                arguments: json!({}),
                cwd: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            call_denied,
            DaemonResponse::Error { exit_code: 3, .. }
        ));

        // 4. Native Proxy Circuit Breaker on broken-srv: initialize succeeds & exposes mcpgear_health!
        let mut pstream = UnixStream::connect(&sock).await.unwrap();
        write_frame(
            &mut pstream,
            &DaemonRequest::ProxyAttach {
                server: "broken-srv".into(),
            },
        )
        .await
        .unwrap();
        let ready: DaemonResponse = read_frame(&mut pstream).await.unwrap();
        assert!(matches!(ready, DaemonResponse::ProxyReady { .. }));

        let (rh, mut wh) = pstream.into_split();
        let mut rdr = BufReader::new(rh);
        wh.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut init_line = String::new();
        rdr.read_line(&mut init_line).await.unwrap();
        assert!(init_line.contains("2025-11-25"));

        wh.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
            .await
            .unwrap();
        let mut list_line = String::new();
        rdr.read_line(&mut list_line).await.unwrap();
        assert!(list_line.contains("mcpgear_health"));

        // 5. Orchestrator `brief` returns sanitized guardrail preamble & host stamp
        let brief = send_daemon_request(
            &sock,
            &DaemonRequest::Brief {
                for_agent: Some(AgentKind::Codex),
                server: None,
                markdown: true,
            },
        )
        .await
        .unwrap();
        match brief {
            DaemonResponse::Brief { content, .. } => {
                assert!(content.contains("host=test-mac"));
                assert!(content.contains("Guardrails:"));
                assert!(content.contains("mock-srv"));
            }
            other => panic!("unexpected brief: {other:?}"),
        }

        let _ = tx.send(());
        let _ = handle.await;
    }
}
