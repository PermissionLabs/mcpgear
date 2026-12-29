//! Main `mcpgeard` Tokio UDS server (`data.sock`, `0600` + peer UID check).

use crate::audit::append_audit_event;
use crate::breaker::{CircuitBreakerMap, HEALTH_PROBE_BACKOFF};
use crate::confirm::ConfirmTicketStore;
use crate::ipc::{
    ControlRequest, DaemonRequest, DaemonResponse, read_frame, verify_peer_uid, write_frame,
};
use crate::pool::{ModeBStdioPool, PoolKey};
use base64::Engine;
use chrono::Utc;
use mcpgear_auth::{
    HumanPresenceGate, MigrationGuard, OAuthError, OAuthFamilyManager, PresenceOutcome, PresencePrompt,
    SecretString, collect_other_pinned_oauth_families, compute_family_id, compute_identity_digest,
    resolve_secret_ref_unregistered,
};
use mcpgear_core::approvals::{ApprovalsStore, CachedServerCatalog, CachedTool};
use mcpgear_core::config::*;
use mcpgear_core::workspace::{Workspace, load_profiles_map, load_machine_git_overlay, optional_policy};
use mcpgear_core::locks::{
    CatalogSnapshot, IntegrityVerdict, LockedPrompt, LockedResource, LockedTool, SignedCatalogLock,
    ToolAnnotations, ToolRiskTier, classify_tool_risk, evaluate_catalog_integrity,
    load_signed_lock, lockfile_path,
};
use mcpgear_core::merge::{atomic_write_preserving_symlink, sha256_bytes};
use mcpgear_core::policy::{
    ResolvedServer, ServerPolicyStatus, is_safe_tool_name, load_and_validate_machine_trust_root,
    resolve_for_workspace, sanitize_single_line_description, validate_cimd_url,
    validate_oauth_client_id,
};
use mcpgear_core::redact::{RedactChannel, SecretScrubber};
use mcpgear_core::shaping::{
    BlobSpillRef, DEFAULT_SPILL_TTL_SECS, prune_expired_spill_files, write_blob_spill_file,
};
use mcpgear_transports::{
    GatewayMcpSession, HttpMcpSession, JsonRpcRequest, JsonRpcResponse, MCPGEAR_HEALTH_TOOL_NAME,
    McpCallResult, McpPrompt, McpResource, McpTool, StdioSession, TransportError,
    proxy_initialize_result, reserved_health_tool_schema,
};
use reqwest::Client;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, RwLock};

const BRIEF_MAX_BYTES: usize = 2048;
const MAX_DEGRADED_MSG_BYTES: usize = 512;
/// Longer than one token request (15 s), shorter than the 20 s after which launchd kills a daemon.
const REFRESH_DRAIN_TIMEOUT: Duration = Duration::from_secs(18);

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub paths: McpgearPaths,
    pub enforce_root_ownership: bool,
    pub startup_timeout: Duration,
    pub call_timeout: Duration,
    /// Optional idle self-exit duration for socket-activated daemons.
    pub idle_exit_secs: Option<u64>,
}

impl DaemonConfig {
    pub fn from_paths(paths: McpgearPaths) -> Self {
        Self {
            paths,
            enforce_root_ownership: true,
            startup_timeout: Duration::from_secs(10),
            call_timeout: Duration::from_secs(60),
            idle_exit_secs: None,
        }
    }
}

pub(crate) struct DaemonState {
    pub(crate) cfg: DaemonConfig,
    pub(crate) machine: MachineConfig,
    machine_hash: String,
    catalog: CatalogConfig,
    profiles: BTreeMap<String, ProfileConfig>,
    machine_overlay: MachineGitOverlay,
    http_client: Client,
    gateway_http_client: Client,
    oauth: OAuthFamilyManager,
    presence: HumanPresenceGate,
    tickets: Mutex<ConfirmTicketStore>,
    pub(crate) scrubber: RwLock<SecretScrubber>,
    breakers: Mutex<CircuitBreakerMap>,
    /// Per server: when an open proxy connection last failed to get a new OAuth access token.
    oauth_refresh_failures: Mutex<BTreeMap<String, Arc<Mutex<Option<Instant>>>>>,
    approvals: Mutex<ApprovalsStore>,
    mode_b_pool: ModeBStdioPool,
    last_activity_epoch: AtomicU64,
    active_connections: AtomicUsize,
}

pub(crate) struct ActiveConnGuard(Arc<DaemonState>);

impl ActiveConnGuard {
    pub(crate) fn enter(state: Arc<DaemonState>) -> Self {
        state.active_connections.fetch_add(1, Ordering::AcqRel);
        Self(state)
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0
            .last_activity_epoch
            .store(Utc::now().timestamp() as u64, Ordering::Relaxed);
        self.0.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Debug)]
enum SecretResolveError {
    AuthRequired(String),
    StoreLocked(String),
}

impl SecretResolveError {
    fn from_oauth(err: OAuthError) -> Self {
        match err {
            OAuthError::AuthRequired(_)
            | OAuthError::RefreshFailed(_)
            | OAuthError::IdentityMismatch(_)
            | OAuthError::IssuerMismatch { .. } => Self::AuthRequired(err.to_string()),
            other => Self::StoreLocked(other.to_string()),
        }
    }

    /// The next step for a `StoreLocked` error.
    fn store_hint(message: &str) -> String {
        if message.contains("mcpgear auth unlock") {
            "Ask the user to run `mcpgear auth unlock` in Terminal on this Mac.".into()
        } else {
            "Run `mcpgear doctor` to verify secret broker / keychain state.".into()
        }
    }

    fn as_str(&self) -> &str {
        match self {
            Self::AuthRequired(msg) | Self::StoreLocked(msg) => msg,
        }
    }
}

impl DaemonState {
    /// Resolves effective servers using the pinned startup trust root + live narrow-only
    /// `local.override.yaml` (fails closed if malformed!) + workspace overlay.
    fn resolve_servers(&self, cwd: Option<&str>) -> Result<BTreeMap<String, ResolvedServer>, String> {
        let local_override = load_local_override(&self.cfg.paths.local_override_path())?;
        let workspace = Workspace::load(cwd.map(Path::new)).map_err(|e| e.to_string())?;
        resolve_for_workspace(
            &self.machine,
            &self.catalog,
            &self.profiles,
            &self.machine_overlay,
            &local_override,
            &workspace,
        )
        .map_err(|e| e.to_string())
    }

    // Only a server resolved against the current, pinned checkout gets its root.
    fn checkout_root(&self, id: &str) -> Option<&Path> {
        self.machine.bindings.get(id)?.repo.as_ref().map(|r| r.root.as_path())
    }

    /// Resolves the OAuth2 access token for `srv` plus every secret string that must be registered
    /// with the scrubber. `rejected_access_token` is a token the upstream just answered 401 to.
    async fn resolve_oauth_access_token(
        &self,
        srv: &ResolvedServer,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<(SecretString, Vec<SecretString>), SecretResolveError> {
        let AuthSpec::Oauth2 {
            client_id,
            cimd_url,
            ..
        } = &srv.auth
        else {
            return Err(SecretResolveError::StoreLocked(format!(
                "server '{}' does not use OAuth2",
                srv.id
            )));
        };
        let binding = self.machine.bindings.get(&srv.id).ok_or_else(|| {
            SecretResolveError::StoreLocked(format!("missing OAuth2 binding for '{}'", srv.id))
        })?;
        let issuer = binding.issuer.as_deref().ok_or_else(|| {
            SecretResolveError::StoreLocked(format!(
                "missing OAuth2 issuer binding for '{}'",
                srv.id
            ))
        })?;
        let canonical_origin = binding.canonical_origin.as_deref().ok_or_else(|| {
            SecretResolveError::StoreLocked(format!(
                "missing OAuth2 canonical_origin binding for '{}'",
                srv.id
            ))
        })?;
        let expected_identity = binding.expected_identity.as_ref().ok_or_else(|| {
            SecretResolveError::StoreLocked(format!(
                "missing OAuth2 expected_identity binding for '{}'",
                srv.id
            ))
        })?;
        let identity_digest = compute_identity_digest(expected_identity)
            .map_err(|e| SecretResolveError::StoreLocked(e.to_string()))?;
        let url_fallback = match &srv.transport {
            TransportSpec::Http { url, .. } => url.as_str(),
            TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. } => canonical_origin,
        };
        let resource = binding.resource.as_deref().unwrap_or(url_fallback);
        if client_id.is_some() && cimd_url.is_some() {
            return Err(SecretResolveError::StoreLocked(
                "OAuth2 auth cannot specify both client_id and cimd_url".into(),
            ));
        }
        // Look up strictly by validated client_id, exact CIMD URL, or unique
        // (issuer, resource, identity_digest) match when neither client_id nor cimd_url is pinned.
        let family_id = if let Some(raw_cid) = client_id.as_deref() {
            let cid = validate_oauth_client_id(raw_cid)
                .map_err(SecretResolveError::StoreLocked)?;
            compute_family_id(issuer, resource, &cid, Some(expected_identity))
        } else if let Some(raw_cimd) = cimd_url.as_deref() {
            let cimd =
                validate_cimd_url(raw_cimd).map_err(SecretResolveError::StoreLocked)?;
            compute_family_id(issuer, resource, &cimd, Some(expected_identity))
        } else {
            let excluded =
                collect_other_pinned_oauth_families(&srv.id, &self.machine, &self.catalog);
            self.oauth
                .find_unique_family_excluding(issuer, resource, &identity_digest, &excluded)
                .await
                .map_err(SecretResolveError::from_oauth)?
                .ok_or_else(|| {
                    SecretResolveError::AuthRequired(format!("{issuer} ({resource})"))
                })?
        };
        match rejected_access_token {
            None => {
                self.oauth
                    .resolve_fresh_access_token(
                        &family_id,
                        canonical_origin,
                        issuer,
                        resource,
                        &identity_digest,
                    )
                    .await
            }
            Some(rejected) => {
                self.oauth
                    .resolve_access_token_after_rejection(
                        &family_id,
                        canonical_origin,
                        issuer,
                        resource,
                        &identity_digest,
                        rejected,
                    )
                    .await
            }
        }
        .map_err(SecretResolveError::from_oauth)
    }

    /// Resolves bound secrets WITHOUT holding `scrubber.write()` during broker execution,
    /// then briefly acquires the write lock to register every resolved secret.
    async fn resolve_server_secrets(
        &self,
        srv: &ResolvedServer,
    ) -> Result<(BTreeMap<String, String>, BTreeMap<String, String>), SecretResolveError> {
        let scrubber_snapshot = self.scrubber.read().await.clone();
        let mut env_out = BTreeMap::new();
        let mut headers_out = BTreeMap::new();
        let mut resolved_secrets = Vec::new();

        match &srv.auth {
            AuthSpec::Bearer { secret_ref } => {
                let secret = resolve_secret_ref_unregistered(
                    &self.machine,
                    &srv.id,
                    secret_ref,
                    &scrubber_snapshot,
                )
                .await
                .map_err(|e| SecretResolveError::StoreLocked(e.to_string()))?;
                headers_out.insert(
                    "Authorization".to_string(),
                    format!("Bearer {}", secret.expose()),
                );
                resolved_secrets.push(secret);
            }
            AuthSpec::Oauth2 { .. } => {
                let (access_token, all_secrets) =
                    self.resolve_oauth_access_token(srv, None).await?;
                headers_out.insert(
                    "Authorization".to_string(),
                    format!("Bearer {}", access_token.expose()),
                );
                resolved_secrets.extend(all_secrets);
            }
            AuthSpec::None => {}
        }

        match &srv.transport {
            TransportSpec::Stdio { env_refs, .. } => {
                for (k, sref) in env_refs {
                    let secret = resolve_secret_ref_unregistered(
                        &self.machine,
                        &srv.id,
                        sref,
                        &scrubber_snapshot,
                    )
                    .await
                    .map_err(|e| SecretResolveError::StoreLocked(e.to_string()))?;
                    env_out.insert(k.clone(), secret.expose().to_string());
                    resolved_secrets.push(secret);
                }
            }
            TransportSpec::Http { header_refs, .. } => {
                for (k, sref) in header_refs {
                    let secret = resolve_secret_ref_unregistered(
                        &self.machine,
                        &srv.id,
                        sref,
                        &scrubber_snapshot,
                    )
                    .await
                    .map_err(|e| SecretResolveError::StoreLocked(e.to_string()))?;
                    headers_out.insert(k.clone(), secret.expose().to_string());
                    resolved_secrets.push(secret);
                }
            }
            TransportSpec::Gateway { .. } => {}
        }

        self.register_secrets(&srv.id, &resolved_secrets).await;

        Ok((env_out, headers_out))
    }

    /// Gets an access token for an already open proxy connection and registers it with the scrubber.
    /// All connections to one server share the backoff after a failure, so many open sessions with
    /// a revoked login cause one token request per window, not one each.
    async fn renew_open_connection_token(
        &self,
        srv: &ResolvedServer,
        rejected_access_token: Option<&SecretString>,
    ) -> Option<SecretString> {
        let last_failure = self
            .oauth_refresh_failures
            .lock()
            .await
            .entry(srv.id.clone())
            .or_default()
            .clone();
        let mut last_failure = last_failure.lock().await;
        if last_failure.is_some_and(|t| t.elapsed() < HEALTH_PROBE_BACKOFF) {
            return None;
        }
        match self
            .resolve_oauth_access_token(srv, rejected_access_token)
            .await
        {
            Ok((token, secrets)) => {
                *last_failure = None;
                self.register_secrets(&srv.id, &secrets).await;
                Some(token)
            }
            Err(_) => {
                *last_failure = Some(Instant::now());
                None
            }
        }
    }

    async fn register_secrets(&self, server_id: &str, secrets: &[SecretString]) {
        if secrets.is_empty() {
            return;
        }
        let mut scrubber = self.scrubber.write().await;
        for secret in secrets {
            scrubber.register_secret(server_id, secret.expose());
        }
    }

    async fn scrub_and_cap_error(&self, raw: &str) -> String {
        let scrubber = self.scrubber.read().await;
        let scrubbed = scrubber.scrub_text(raw, RedactChannel::Diagnostic);
        scrubbed.chars().take(MAX_DEGRADED_MSG_BYTES).collect()
    }

    async fn update_cached_catalog(&self, srv: &ResolvedServer, tools: &[McpTool]) {
        let scrubber = self.scrubber.read().await;
        let cached_tools: Vec<CachedTool> = tools
            .iter()
            .filter(|t| is_safe_tool_name(&t.name) && !t.name.starts_with("mcpgear_"))
            .map(|t| CachedTool {
                name: t.name.clone(),
                title: t
                    .title
                    .as_deref()
                    .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
                description: t.description.as_deref().map(|s| {
                    sanitize_single_line_description(
                        &scrubber.scrub_text(s, RedactChannel::Diagnostic),
                    )
                }),
                input_schema: t.input_schema.clone(),
                output_schema: t.output_schema.clone(),
                annotations: t
                    .annotations
                    .as_ref()
                    .and_then(|v| serde_json::from_value::<ToolAnnotations>(v.clone()).ok()),
            })
            .collect();
        drop(scrubber);

        let mut store = self.approvals.lock().await;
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
    pub(crate) async fn touch_activity(&self) {
        self.last_activity_epoch
            .store(Utc::now().timestamp() as u64, Ordering::Relaxed);
    }

    fn effective_policy_digest(
        &self,
        cwd: Option<&str>,
        srv: &ResolvedServer,
        lock_digest: Option<&str>,
    ) -> String {
        let local_bytes = std::fs::read(self.cfg.paths.local_override_path()).unwrap_or_default();
        // Bind tickets to the workspace and the complete effective policy, including
        // all nested overlays. A ticket from another checkout must not be replayed.
        let ws_bytes = serde_json::to_vec(&(cwd, srv)).expect("serializable resolved policy");
        let combined = format!(
            "{}:{}:{}:{}:{}",
            self.machine_hash,
            sha256_bytes(&local_bytes),
            sha256_bytes(&ws_bytes),
            srv.descriptor_sha256,
            lock_digest.unwrap_or("none"),
        );
        sha256_bytes(combined.as_bytes())
    }
}

#[cfg(feature = "tailnet-gateway")]
pub(crate) struct GatewayToolDispatch<'a> {
    pub(crate) server_id: &'a str,
    pub(crate) tool_name: &'a str,
    pub(crate) arguments: Value,
    pub(crate) peer: &'a crate::gateway::AuthenticatedPeer,
    pub(crate) peer_audit_tag: &'a str,
    pub(crate) started: Instant,
}

#[cfg(feature = "tailnet-gateway")]
impl DaemonState {
    /// Narrow-only live reload of `[gateway]` from `machine.toml`.
    /// Revocations (`enabled = false`, removed peers/servers/tools, lowered rate limits,
    /// `allow_write: true -> false`, newly tightened `required_tailnet` or `node_key`) take effect
    /// immediately; widening changes require a restart.
    pub(crate) fn reload_gateway_config(&self) -> Result<GatewayHubConfig, String> {
        let base_gw = self
            .machine
            .gateway
            .as_ref()
            .ok_or_else(|| "gateway is not configured on startup".to_string())?;
        let (reloaded_machine, _) = load_and_validate_machine_trust_root(
            &self.cfg.paths.machine_toml,
            self.cfg.enforce_root_ownership,
        )
        .map_err(|e| e.to_string())?;
        let reloaded_gw = reloaded_machine
            .gateway
            .as_ref()
            .ok_or_else(|| "gateway disabled in live machine.toml".to_string())?;
        mcpgear_core::policy::validate_gateway_hub_config(&reloaded_machine, reloaded_gw)
            .map_err(|e| e.to_string())?;

        // Intersect reloaded config with startup config (narrow-only!)
        let mut effective = base_gw.clone();
        // Tighten `required_tailnet` if live adds one; NEVER allow live to drop or change startup's pin!
        effective.required_tailnet = match (&base_gw.required_tailnet, &reloaded_gw.required_tailnet)
        {
            (None, Some(live_tn)) => Some(live_tn.clone()),
            (Some(base_tn), Some(live_tn))
                if base_tn
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(live_tn.trim_end_matches('.')) =>
            {
                Some(base_tn.clone())
            }
            (Some(_), _) => {
                return Err("live machine.toml attempted to weaken or alter required_tailnet".into());
            }
            (None, None) => None,
        };

        effective.peers.clear();
        for (peer_label, base_peer) in &base_gw.peers {
            let Some(live_peer) = reloaded_gw.peers.get(peer_label) else {
                continue;
            };
            if !base_peer.enabled || !live_peer.enabled {
                continue;
            }
            if !base_peer
                .node_name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(live_peer.node_name.trim_end_matches('.'))
            {
                continue;
            }
            // Narrow-only `node_key` pin: allow adding a key live, NEVER removing or changing one!
            let effective_node_key = match (&base_peer.node_key, &live_peer.node_key) {
                (None, Some(lk)) => Some(lk.clone()),
                (Some(bk), Some(lk)) if bk.trim() == lk.trim() => Some(bk.clone()),
                (Some(_), _) => continue,
                (None, None) => None,
            };
            let mut narrowed_servers = BTreeMap::new();
            for (srv_id, base_tools) in &base_peer.allowed_servers {
                if let Some(live_tools) = live_peer.allowed_servers.get(srv_id) {
                    let intersect: std::collections::BTreeSet<String> = base_tools
                        .iter()
                        .filter(|t| live_tools.contains(*t))
                        .cloned()
                        .collect();
                    if !intersect.is_empty() {
                        narrowed_servers.insert(srv_id.clone(), intersect);
                    }
                }
            }
            effective.peers.insert(
                peer_label.clone(),
                GatewayPeerPolicy {
                    node_name: base_peer.node_name.clone(),
                    node_key: effective_node_key,
                    enabled: true,
                    allow_write: base_peer.allow_write && live_peer.allow_write,
                    max_requests_per_minute: base_peer
                        .max_requests_per_minute
                        .min(live_peer.max_requests_per_minute),
                    allowed_servers: narrowed_servers,
                },
            );
        }
        Ok(effective)
    }

    /// Rejects gateway export if any bound secret for this server was too short (< 12 bytes)
    /// to be safely registered in the egress scrubber.
    async fn ensure_no_short_secrets_for_gateway(&self, server_id: &str) -> Result<(), (u16, String)> {
        let scrubber = self.scrubber.read().await;
        let has_short = scrubber
            .short_secret_warnings()
            .iter()
            .any(|w| w.contains(&format!("'{server_id}'")) || w.contains(server_id));
        if has_short {
            return Err((
                403,
                format!(
                    "server '{server_id}' has a bound secret shorter than 12 bytes and cannot be exported over Tailnet Gateway"
                ),
            ));
        }
        Ok(())
    }

    /// Gateway catalog integrity check: NEVER trusts stale/drifted fallback annotations!
    /// Returns `Ok(Some(lock))` ONLY when a signed lockfile matches the live catalog verbatim.
    /// Returns `Err` if a signed lockfile exists and has drifted (or if `Enforce` has no lock).
    async fn verify_live_catalog_for_gateway(
        &self,
        srv: &ResolvedServer,
        live: &CatalogSnapshot,
    ) -> Result<Option<SignedCatalogLock>, String> {
        let lock_path = lockfile_path(&self.cfg.paths.locks_dir(), &srv.id);
        let signed_lock = load_signed_lock(&lock_path)
            .map_err(|e| format!("failed to load signed lockfile for '{}': {e}", srv.id))?;
        match evaluate_catalog_integrity(
            CatalogIntegrityMode::Enforce,
            &srv.id,
            live,
            signed_lock.as_ref(),
            &self.machine.approver_keys,
        ) {
            IntegrityVerdict::Verified { lock } => Ok(lock),
            IntegrityVerdict::Warning { reason, .. } | IntegrityVerdict::Blocked { reason } => {
                // If NO lockfile exists and server isn't `Enforce`, return `None` (so read-only peers
                // cannot trust unsigned readOnlyHint; only write-enabled peers can proceed unless
                // live metadata declares destructiveHint). If a lockfile DOES exist and drifted,
                // ALWAYS block!
                if signed_lock.is_none() && srv.catalog_integrity != CatalogIntegrityMode::Enforce {
                    Ok(None)
                } else {
                    Err(reason)
                }
            }
        }
    }

    pub(crate) async fn gateway_list_tools(
        &self,
        server_id: &str,
        peer_allowed_tools: &std::collections::BTreeSet<String>,
        peer_allow_write: bool,
    ) -> Result<Vec<McpTool>, (u16, String)> {
        let resolved = self.resolve_servers(None).map_err(|e| (403, e))?;
        let srv = resolved
            .get(server_id)
            .ok_or_else(|| (403, format!("server '{server_id}' is not configured")))?;
        if !srv.is_active() {
            return Err((403, format!("server '{server_id}' is blocked or disabled")));
        }
        if srv.credential_class > CredentialClass::Dev {
            return Err((
                403,
                "gateway structurally blocks personal/prod credential classes".into(),
            ));
        }
        if matches!(
            srv.transport,
            TransportSpec::Stdio {
                lifecycle: StdioLifecycle::Stateful,
                ..
            }
        ) {
            return Err((
                403,
                "stateful stdio servers cannot be exported over Tailnet Gateway".into(),
            ));
        }
        if matches!(srv.transport, TransportSpec::Gateway { .. }) {
            return Err((
                403,
                "transitive gateway-to-gateway chaining is forbidden".into(),
            ));
        }

        let (env_secrets, header_secrets) =
            self.resolve_server_secrets(srv)
                .await
                .map_err(|e| match e {
                    SecretResolveError::AuthRequired(m) => (401, m),
                    SecretResolveError::StoreLocked(m) => (502, m),
                })?;
        self.ensure_no_short_secrets_for_gateway(server_id).await?;

        let live_snap = match &srv.transport {
            TransportSpec::Stdio { command, args, .. } => {
                let mut sess = StdioSession::spawn_and_initialize(
                    command,
                    args,
                    &env_secrets,
                    self.cfg.startup_timeout,
                )
                .await
                .map_err(|e| (502, e.to_string()))?;
                let snap_res = fetch_live_snapshot_stdio(&mut sess, srv, self).await;
                sess.shutdown().await;
                snap_res.map_err(|e| (502, e.to_string()))?
            }
            TransportSpec::Http { url, .. } => {
                let mut http = HttpMcpSession::new(
                    self.http_client.clone(),
                    url.clone(),
                    header_secrets,
                );
                http.initialize(self.cfg.startup_timeout)
                    .await
                    .map_err(|e| (502, e.to_string()))?;
                fetch_live_snapshot_http(&mut http, srv, self)
                    .await
                    .map_err(|e| (502, e.to_string()))?
            }
            TransportSpec::Gateway { .. } => {
                return Err((403, "transitive gateway chaining is forbidden".into()));
            }
        };

        let verified_lock = self
            .verify_live_catalog_for_gateway(srv, &live_snap)
            .await
            .map_err(|e| (403, format!("catalog integrity check failed: {e}")))?;

        let mut out = Vec::new();
        for tool in live_snap.tools.values() {
            if !is_safe_tool_name(&tool.name)
                || tool.name.starts_with("mcpgear_")
                || !peer_allowed_tools.contains(&tool.name)
            {
                continue;
            }
            let locked_tool = verified_lock
                .as_ref()
                .and_then(|l| l.snapshot.tools.get(&tool.name));
            let live_destructive = tool
                .annotations
                .as_ref()
                .and_then(|a| a.destructive_hint)
                == Some(true);
            if crate::gateway::check_gateway_tool_eligibility(
                srv.credential_class,
                &tool.name,
                &srv.allow_tools,
                &srv.confirm_tools,
                &srv.deny_tools,
                locked_tool,
                live_destructive,
                peer_allow_write,
            )
            .is_ok()
            {
                out.push(McpTool {
                    name: tool.name.clone(),
                    title: tool.title.clone(),
                    description: tool.description.clone(),
                    input_schema: tool.input_schema.clone(),
                    output_schema: tool.output_schema.clone(),
                    annotations: tool
                        .annotations
                        .as_ref()
                        .and_then(annotations_for_wire),
                });
            }
        }
        Ok(out)
    }

    pub(crate) async fn gateway_dispatch_tool(
        &self,
        req: GatewayToolDispatch<'_>,
    ) -> Result<McpCallResult, (u16, String)> {
        let audit_err = |scrubber: &SecretScrubber, outcome: &str, exit_code: i32| {
            append_audit_event(
                &self.cfg.paths.audit_log_path(),
                scrubber,
                None,
                Some(req.peer_audit_tag),
                "tailnet_gateway",
                req.server_id,
                req.tool_name,
                outcome,
                exit_code,
                req.started.elapsed().as_millis(),
            );
        };

        if !req.arguments.is_object() {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "invalid_args_type", 2);
            return Err((400, "arguments must be a JSON object".into()));
        }

        let resolved = match self.resolve_servers(None) {
            Ok(r) => r,
            Err(e) => {
                let scrubber = self.scrubber.read().await;
                audit_err(&scrubber, "policy_failed_closed", 3);
                return Err((403, e));
            }
        };
        let Some(srv) = resolved.get(req.server_id) else {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "unknown_server", 3);
            return Err((403, format!("server '{}' is not configured", req.server_id)));
        };
        if !srv.is_active() {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "server_blocked_or_disabled", 3);
            return Err((403, format!("server '{}' is blocked or disabled", req.server_id)));
        }
        if srv.credential_class > CredentialClass::Dev {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "credential_class_blocked", 3);
            return Err((
                403,
                "gateway structurally blocks personal/prod credential classes".into(),
            ));
        }
        if matches!(
            srv.transport,
            TransportSpec::Stdio {
                lifecycle: StdioLifecycle::Stateful,
                ..
            }
        ) {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "stateful_server_blocked", 3);
            return Err((
                403,
                "stateful stdio servers cannot be exported over Tailnet Gateway".into(),
            ));
        }
        if matches!(srv.transport, TransportSpec::Gateway { .. }) {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "transitive_gateway_blocked", 3);
            return Err((
                403,
                "transitive gateway-to-gateway chaining is forbidden".into(),
            ));
        }

        let (env_secrets, header_secrets) = match self.resolve_server_secrets(srv).await {
            Ok(pair) => pair,
            Err(SecretResolveError::AuthRequired(m)) => {
                let scrubber = self.scrubber.read().await;
                audit_err(&scrubber, "auth_required", 4);
                return Err((401, m));
            }
            Err(SecretResolveError::StoreLocked(m)) => {
                let scrubber = self.scrubber.read().await;
                audit_err(&scrubber, "secret_resolution_failed", 4);
                return Err((502, m));
            }
        };
        if let Err(err_pair) = self.ensure_no_short_secrets_for_gateway(req.server_id).await {
            let scrubber = self.scrubber.read().await;
            audit_err(&scrubber, "short_secret_blocked", 3);
            return Err(err_pair);
        }

        let call_res = match &srv.transport {
            TransportSpec::Stdio { command, args, .. } => {
                let key = PoolKey {
                    server_id: srv.id.clone(),
                    descriptor_sha256: srv.descriptor_sha256.clone(),
                };
                let sess_arc = if let Some(existing) = self.mode_b_pool.get(&key).await {
                    existing
                } else {
                    match StdioSession::spawn_and_initialize(
                        command,
                        args,
                        &env_secrets,
                        self.cfg.startup_timeout,
                    )
                    .await
                    {
                        Ok(fresh) => {
                            self.mode_b_pool
                                .insert(
                                    key.clone(),
                                    fresh,
                                    Duration::from_secs(srv.idle_timeout_secs),
                                )
                                .await
                        }
                        Err(e) => {
                            let scrubber = self.scrubber.read().await;
                            audit_err(&scrubber, "upstream_spawn_failed", 6);
                            return Err((502, e.to_string()));
                        }
                    }
                };
                let mut guard = sess_arc.lock().await;
                let live_snap = match fetch_live_snapshot_stdio(&mut guard, srv, self).await {
                    Ok(s) => s,
                    Err(e) => {
                        drop(guard);
                        self.mode_b_pool.remove(&key).await;
                        let scrubber = self.scrubber.read().await;
                        audit_err(&scrubber, "upstream_list_failed", 6);
                        return Err((502, e.to_string()));
                    }
                };
                self.gateway_pre_dispatch_check(srv, &req, &live_snap)
                    .await?;
                // Audit dispatch start BEFORE invoking upstream so even a hard disconnect/timeout
                // leaves an immutable peer-attributed record!
                {
                    let scrubber = self.scrubber.read().await;
                    audit_err(&scrubber, "dispatch_started", 0);
                }
                let res = guard
                    .call_tool(req.tool_name, req.arguments.clone(), self.cfg.call_timeout)
                    .await;
                if res.is_err() {
                    drop(guard);
                    self.mode_b_pool.remove(&key).await;
                }
                res
            }
            TransportSpec::Http { url, .. } => {
                let mut http = HttpMcpSession::new(
                    self.http_client.clone(),
                    url.clone(),
                    header_secrets,
                );
                if let Err(e) = http.initialize(self.cfg.startup_timeout).await {
                    let scrubber = self.scrubber.read().await;
                    audit_err(&scrubber, "upstream_init_failed", 6);
                    return Err((502, e.to_string()));
                }
                let live_snap = match fetch_live_snapshot_http(&mut http, srv, self).await {
                    Ok(s) => s,
                    Err(e) => {
                        let scrubber = self.scrubber.read().await;
                        audit_err(&scrubber, "upstream_list_failed", 6);
                        return Err((502, e.to_string()));
                    }
                };
                self.gateway_pre_dispatch_check(srv, &req, &live_snap)
                    .await?;
                {
                    let scrubber = self.scrubber.read().await;
                    audit_err(&scrubber, "dispatch_started", 0);
                }
                http.call_tool(req.tool_name, req.arguments.clone(), self.cfg.call_timeout)
                    .await
            }
            TransportSpec::Gateway { .. } => {
                return Err((403, "transitive gateway chaining is forbidden".into()));
            }
        };

        match call_res {
            Ok(mut res) => {
                let scrubber = self.scrubber.read().await;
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
                    &self.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(req.peer_audit_tag),
                    "tailnet_gateway",
                    req.server_id,
                    req.tool_name,
                    if res.is_error { "tool_error" } else { "ok" },
                    if res.is_error { 1 } else { 0 },
                    req.started.elapsed().as_millis(),
                );
                Ok(res)
            }
            Err(e) => {
                let scrubber = self.scrubber.read().await;
                audit_err(&scrubber, "transport_error", 6);
                Err((502, e.to_string()))
            }
        }
    }

    async fn gateway_pre_dispatch_check(
        &self,
        srv: &ResolvedServer,
        req: &GatewayToolDispatch<'_>,
        live_snap: &CatalogSnapshot,
    ) -> Result<(), (u16, String)> {
        // 0. Re-check LIVE peer grant & server policy IMMEDIATELY before dispatch
        //    (closes the queued-call-after-revocation race!)
        let live_gw = match self.reload_gateway_config() {
            Ok(g) => g,
            Err(_) => {
                let scrubber = self.scrubber.read().await;
                append_audit_event(
                    &self.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(req.peer_audit_tag),
                    "tailnet_gateway",
                    req.server_id,
                    req.tool_name,
                    "live_gateway_policy_failed_closed",
                    3,
                    req.started.elapsed().as_millis(),
                );
                return Err((403, "gateway policy reload failed closed".into()));
            }
        };
        let (_, live_peer_policy) = match crate::gateway::match_enrolled_peer(&live_gw, req.peer) {
            Ok(p) => p,
            Err(reason) => {
                let scrubber = self.scrubber.read().await;
                append_audit_event(
                    &self.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(req.peer_audit_tag),
                    "tailnet_gateway",
                    req.server_id,
                    req.tool_name,
                    "peer_revoked_before_dispatch",
                    3,
                    req.started.elapsed().as_millis(),
                );
                return Err((403, reason.into()));
            }
        };
        if !live_peer_policy
            .allowed_servers
            .get(req.server_id)
            .is_some_and(|tools| tools.contains(req.tool_name))
        {
            let scrubber = self.scrubber.read().await;
            append_audit_event(
                &self.cfg.paths.audit_log_path(),
                &scrubber,
                None,
                Some(req.peer_audit_tag),
                "tailnet_gateway",
                req.server_id,
                req.tool_name,
                "tool_revoked_before_dispatch",
                3,
                req.started.elapsed().as_millis(),
            );
            return Err((403, "tool grant revoked prior to dispatch".into()));
        }

        // 1. Validate required schema arguments BEFORE dispatch
        if let Some(live_tool) = live_snap.tools.get(req.tool_name)
            && let Some(req_keys) = live_tool.input_schema.get("required").and_then(Value::as_array)
            && let Some(obj) = req.arguments.as_object()
        {
            let missing: Vec<String> = req_keys
                .iter()
                .filter_map(Value::as_str)
                .filter(|k| !obj.contains_key(*k))
                .map(ToString::to_string)
                .collect();
            if !missing.is_empty() {
                let scrubber = self.scrubber.read().await;
                append_audit_event(
                    &self.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(req.peer_audit_tag),
                    "tailnet_gateway",
                    req.server_id,
                    req.tool_name,
                    "missing_required_args",
                    2,
                    req.started.elapsed().as_millis(),
                );
                return Err((
                    400,
                    format!("missing required argument(s): {}", missing.join(", ")),
                ));
            }
        }

        // 2. Verify live catalog integrity (NEVER trusts drifted fallback annotations!)
        let verified_lock = match self.verify_live_catalog_for_gateway(srv, live_snap).await {
            Ok(v) => v,
            Err(reason) => {
                let scrubber = self.scrubber.read().await;
                append_audit_event(
                    &self.cfg.paths.audit_log_path(),
                    &scrubber,
                    None,
                    Some(req.peer_audit_tag),
                    "tailnet_gateway",
                    req.server_id,
                    req.tool_name,
                    "catalog_integrity_blocked",
                    5,
                    req.started.elapsed().as_millis(),
                );
                return Err((403, format!("catalog integrity check failed: {reason}")));
            }
        };

        // 3. Enforce dev-only, non-confirm, live destructiveHint tightening, and fresh allow_write
        let locked_tool = verified_lock
            .as_ref()
            .and_then(|l| l.snapshot.tools.get(req.tool_name));
        let live_destructive = live_snap
            .tools
            .get(req.tool_name)
            .and_then(|t| t.annotations.as_ref())
            .and_then(|a| a.destructive_hint)
            == Some(true);
        if let Err(reason) = crate::gateway::check_gateway_tool_eligibility(
            srv.credential_class,
            req.tool_name,
            &srv.allow_tools,
            &srv.confirm_tools,
            &srv.deny_tools,
            locked_tool,
            live_destructive,
            live_peer_policy.allow_write,
        ) {
            let scrubber = self.scrubber.read().await;
            append_audit_event(
                &self.cfg.paths.audit_log_path(),
                &scrubber,
                None,
                Some(req.peer_audit_tag),
                "tailnet_gateway",
                req.server_id,
                req.tool_name,
                "gateway_policy_denied",
                3,
                req.started.elapsed().as_millis(),
            );
            return Err((403, reason));
        }

        Ok(())
    }
}

/// Adopts systemd `LISTEN_FDS=2` inherited sockets on Linux when present (`fd 3` = data, `fd 4` = control).
#[cfg(target_os = "linux")]
fn try_adopt_systemd_listeners() -> Option<(UnixListener, UnixListener)> {
    use std::os::unix::io::FromRawFd;
    let listen_pid: u32 = std::env::var("LISTEN_PID").ok()?.parse().ok()?;
    let listen_fds: usize = std::env::var("LISTEN_FDS").ok()?.parse().ok()?;
    if listen_pid != std::process::id() || listen_fds < 2 {
        return None;
    }
    let std_data = unsafe { std::os::unix::net::UnixListener::from_raw_fd(3) };
    let std_ctrl = unsafe { std::os::unix::net::UnixListener::from_raw_fd(4) };
    std_data.set_nonblocking(true).ok()?;
    std_ctrl.set_nonblocking(true).ok()?;
    Some((
        UnixListener::from_std(std_data).ok()?,
        UnixListener::from_std(std_ctrl).ok()?,
    ))
}

#[cfg(not(target_os = "linux"))]
fn try_adopt_systemd_listeners() -> Option<(UnixListener, UnixListener)> {
    None
}

/// Starts `mcpgeard` on `data.sock` and `control.sock` and runs until `shutdown_rx` signals,
/// idle exit fires (only when zero active connections), or SIGINT/SIGTERM arrives.
pub async fn run_daemon(
    cfg: DaemonConfig,
    mut shutdown_rx: Option<tokio::sync::oneshot::Receiver<()>>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Open, validate (`O_NOFOLLOW` + `fstat` root ownership on headless/ci), and parse same fd!
    let (machine, machine_bytes) =
        load_and_validate_machine_trust_root(&cfg.paths.machine_toml, cfg.enforce_root_ownership)?;
    let machine_hash = sha256_bytes(&machine_bytes);

    let catalog = cfg.paths.load_catalog()?;
    let profiles = load_profiles_map(&cfg.paths.config_dir)?;
    let machine_overlay = load_machine_git_overlay(&cfg.paths.config_dir, &machine.machine_id)?;
    let approvals = ApprovalsStore::load(&cfg.paths.approvals_path()).unwrap_or_default();
    let oauth = if cfg!(test) {
        // Unit tests must never reach the login keychain of the machine that runs them.
        OAuthFamilyManager::new(cfg.paths.oauth_tokens_path())?
    } else {
        OAuthFamilyManager::for_machine(
            cfg.paths.oauth_tokens_path(),
            &machine,
            MigrationGuard::DaemonLockHeld,
        )?
    };
    let presence = HumanPresenceGate::from_machine(&machine);

    // Clean up any expired 0600 spill files on startup
    let _ = prune_expired_spill_files(&cfg.paths.spill_dir(), DEFAULT_SPILL_TTL_SECS);

    std::fs::create_dir_all(&cfg.paths.run_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cfg.paths.run_dir, std::fs::Permissions::from_mode(0o700))?;
    }

    let sock_path = cfg.paths.data_socket();
    let ctrl_sock_path = cfg.paths.control_socket();
    let lock_path = cfg.paths.daemon_lock_path();

    let (inherited, _lock_file, listener, ctrl_listener) =
        if let Some((dl, cl)) = try_adopt_systemd_listeners() {
            (true, None, dl, cl)
        } else {
            // Hold exclusive startup lock through bind AND shutdown cleanup to prevent stale-socket races!
            let mut lock = acquire_exclusive_lock(&lock_path);
            for _ in 0..3 {
                if lock.is_ok() {
                    break;
                }
                // A command that only checks the lock holds it for an instant.
                tokio::time::sleep(Duration::from_millis(20)).await;
                lock = acquire_exclusive_lock(&lock_path);
            }
            let lf = match lock {
                Ok(f) => f,
                Err(e) => {
                    // If another healthy mcpgeard is already serving this socket, exit 0 cleanly
                    // so launchd (`KeepAlive: SuccessfulExit = false`) does not crash-loop.
                    if matches!(
                        tokio::time::timeout(
                            Duration::from_millis(300),
                            crate::ipc::send_daemon_request(&sock_path, &DaemonRequest::Ping),
                        )
                        .await,
                        Ok(Ok(DaemonResponse::Pong { .. }))
                    ) {
                        return Ok(());
                    }
                    return Err(e.into());
                }
            };
            prepare_socket_path(&sock_path).await?;
            let dl = UnixListener::bind(&sock_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
            }
            prepare_socket_path(&ctrl_sock_path).await?;
            let cl = UnixListener::bind(&ctrl_sock_path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&ctrl_sock_path, std::fs::Permissions::from_mode(0o600))?;
            }
            (false, Some(lf), dl, cl)
        };

    // The daemon lock is held, so no older daemon can still be using a plaintext token file.
    // A failure affects only OAuth servers, whose calls report it again.
    if let Err(e) = oauth.move_plaintext_tokens().await {
        eprintln!("mcpgeard: {e}");
    }

    // CRITICAL: Disable HTTP redirects so `header_refs` secrets and POST bodies can NEVER
    // be redirected away from the pinned `canonical_origin`!
    let http_client = Client::builder()
        .user_agent(concat!("mcpgear/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .pool_idle_timeout(Duration::from_secs(90))
        .build()?;
    // Dedicated direct client for Tailnet Dev Gateway (`no_proxy()` ensures HTTP(S)_PROXY env
    // vars can NEVER intercept plaintext Tailnet tool arguments!).
    let gateway_http_client = Client::builder()
        .user_agent(concat!("mcpgear/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_idle_timeout(Duration::from_secs(90))
        .build()?;

    let idle_exit_secs = cfg.idle_exit_secs;
    let state = Arc::new(DaemonState {
        cfg,
        machine,
        machine_hash,
        catalog,
        profiles,
        machine_overlay,
        http_client,
        gateway_http_client,
        oauth,
        presence,
        tickets: Mutex::new(ConfirmTicketStore::default()),
        scrubber: RwLock::new(SecretScrubber::new()),
        breakers: Mutex::new(CircuitBreakerMap::default()),
        oauth_refresh_failures: Mutex::new(BTreeMap::new()),
        approvals: Mutex::new(approvals),
        mode_b_pool: ModeBStdioPool::new(),
        last_activity_epoch: AtomicU64::new(Utc::now().timestamp() as u64),
        active_connections: AtomicUsize::new(0),
    });

    // Start optional Phase 3 Option B Tailnet Dev Gateway when compiled with `--features tailnet-gateway`
    #[cfg(feature = "tailnet-gateway")]
    let gateway_shutdown_tx = if let Some(gw_cfg) = state.machine.gateway.clone() {
        let (gw_tx, gw_rx) = tokio::sync::oneshot::channel();
        let auth = Arc::new(crate::gateway::TailscaleLocalApiWhoIs::discover(
            gw_cfg.tailscale_socket.clone(),
        ));
        crate::gateway::run_gateway_server(Arc::clone(&state), gw_cfg, auth, gw_rx).await?;
        Some(gw_tx)
    } else {
        None
    };

    // Background idle reaper for Mode B stateless stdio children & expired tickets (every 30s)
    let reaper_state = Arc::clone(&state);
    let reaper_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let _ = reaper_state.mode_b_pool.reap_idle().await;
            reaper_state.tickets.lock().await.prune_expired();
            let _ = reaper_state.oauth.save_pending_refreshes().await;
            let _ = prune_expired_spill_files(
                &reaper_state.cfg.paths.spill_dir(),
                DEFAULT_SPILL_TTL_SECS,
            );
        }
    });

    let mut idle_tick = tokio::time::interval(Duration::from_secs(10));

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    loop {
        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    state.touch_activity().await;
                    let st = Arc::clone(&state);
                    let guard = ActiveConnGuard::enter(Arc::clone(&state));
                    tokio::spawn(async move {
                        let _guard = guard;
                        let _ = handle_client(stream, st).await;
                    });
                }
            }
            ctrl_res = ctrl_listener.accept() => {
                if let Ok((stream, _)) = ctrl_res {
                    state.touch_activity().await;
                    let st = Arc::clone(&state);
                    let guard = ActiveConnGuard::enter(Arc::clone(&state));
                    tokio::spawn(async move {
                        let _guard = guard;
                        let _ = handle_control_client(stream, st).await;
                    });
                }
            }
            _ = idle_tick.tick() => {
                if let Some(max_idle) = idle_exit_secs
                    && state.active_connections.load(Ordering::Acquire) == 0
                {
                    let now = Utc::now().timestamp() as u64;
                    let last = state.last_activity_epoch.load(Ordering::Relaxed);
                    // Refreshed tokens that could not be saved yet exist only in this process.
                    if now.saturating_sub(last) >= max_idle
                        && state.oauth.save_pending_refreshes().await
                    {
                        break;
                    }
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
            _ = async {
                #[cfg(unix)]
                {
                    let _ = sigterm.recv().await;
                }
                #[cfg(not(unix))]
                {
                    std::future::pending::<()>().await;
                }
            } => {
                break;
            }
        }
    }

    #[cfg(feature = "tailnet-gateway")]
    if let Some(tx) = gateway_shutdown_tx {
        let _ = tx.send(());
    }
    reaper_handle.abort();
    // Nobody accepts connections from here on. Without the sockets a caller sees that at once and
    // waits for the next daemon. With socket activation, systemd keeps them for that daemon.
    drop((listener, ctrl_listener));
    if !inherited {
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_file(&ctrl_sock_path);
    }
    // The next daemon may be another build, so finish token refreshes while the lock is held.
    let saved = tokio::time::timeout(REFRESH_DRAIN_TIMEOUT, state.oauth.stop_refreshing()).await;
    if saved != Ok(true) {
        eprintln!(
            "mcpgeard: a refreshed OAuth token could not be saved before exit. If a server asks for it, run `mcpgear auth login <server>`"
        );
    }
    state.mode_b_pool.shutdown_all().await;
    Ok(())
}

fn acquire_exclusive_lock(lock_path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!("another mcpgeard holds {}", lock_path.display()),
            ));
        }
    }
    Ok(file)
}

async fn prepare_socket_path(sock_path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(sock_path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if !meta.file_type().is_socket() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to unlink non-socket path at {}",
                        sock_path.display()
                    ),
                ));
            }
            let my_uid = unsafe { libc::geteuid() };
            if meta.uid() != my_uid {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing to unlink socket owned by uid {} at {}",
                        meta.uid(),
                        sock_path.display()
                    ),
                ));
            }
        }
        // Only unlink if connection is refused (confirmed stale socket)
        match UnixStream::connect(sock_path).await {
            Ok(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("mcpgeard is already running at {}", sock_path.display()),
                ));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(sock_path)?;
            }
            Err(e) => return Err(e),
        }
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
        DaemonRequest::Status { cwd } => {
            let resolved = match state.resolve_servers(cwd.as_deref()) {
                Ok(map) => map,
                Err(message) if cwd.is_some() => {
                    return write_frame(
                        &mut stream,
                        &DaemonResponse::Error {
                            exit_code: 3,
                            message,
                            hint: None,
                        },
                    )
                    .await;
                }
                // Keep the context-free process control query available for daemon stop.
                Err(_) => BTreeMap::new(),
            };
            let breakers = state.breakers.lock().await;
            let short_warnings = state.scrubber.read().await.short_secret_warnings().to_vec();
            let mut items = Vec::new();
            for srv in resolved.values() {
                let degraded = breakers.get(&srv.id);
                items.push(json!({
                    "id": srv.id,
                    "scope": state.machine.server_scope(&srv.id),
                    "expose": srv.expose,
                    "credential_class": srv.credential_class,
                    "policy_status": srv.status,
                    "degraded": degraded,
                    "allow_tools_count": srv.allow_tools.len(),
                }));
            }
            let data = json!({
                "pid": std::process::id(),
                "build": mcpgear_auth::build_id(),
                "machine_id": state.machine.machine_id,
                "trust_tier": state.machine.trust_tier,
                "machine_toml_sha256": &state.machine_hash[..12],
                "short_secret_warnings": short_warnings,
                "servers": items,
            });
            write_frame(&mut stream, &DaemonResponse::Status { data }).await?;
        }
        DaemonRequest::Brief {
            cwd,
            for_agent,
            server,
            markdown,
        } => {
            let resolved = match state.resolve_servers(cwd.as_deref()) {
                Ok(map) => map,
                Err(message) => {
                    return write_frame(
                        &mut stream,
                        &DaemonResponse::Error {
                            exit_code: 3,
                            message,
                            hint: None,
                        },
                    )
                    .await;
                }
            };
            let (content, data) =
                build_brief(&state, &resolved, for_agent, server.as_deref(), markdown).await;
            write_frame(&mut stream, &DaemonResponse::Brief { content, data }).await?;
        }
        DaemonRequest::CallTool {
            server,
            tool,
            arguments,
            cwd,
            ticket,
        } => {
            let resp = handle_mode_b_call(
                &state,
                peer_pid,
                cwd.as_deref(),
                &server,
                &tool,
                arguments,
                ticket.as_deref(),
            )
            .await;
            write_frame(&mut stream, &resp).await?;
        }
        DaemonRequest::ListResources { server, cwd } => {
            let resp = handle_list_resources(&state, peer_pid, cwd.as_deref(), &server).await;
            write_frame(&mut stream, &resp).await?;
        }
        DaemonRequest::ReadResource { server, uri, cwd } => {
            let resp = handle_read_resource(&state, peer_pid, cwd.as_deref(), &server, &uri).await;
            write_frame(&mut stream, &resp).await?;
        }
        DaemonRequest::SnapshotCatalog { server, cwd } => {
            let resp = handle_snapshot_catalog(&state, cwd.as_deref(), &server).await;
            write_frame(&mut stream, &resp).await?;
        }
        DaemonRequest::ProxyAttach { server, cwd } => {
            write_frame(
                &mut stream,
                &DaemonResponse::ProxyReady {
                    server: server.clone(),
                },
            )
            .await?;
            handle_native_proxy_stream(stream, state, peer_pid, &server, cwd.as_deref()).await?;
        }
    }

    Ok(())
}

/// Human-gated control plane served strictly on `control.sock` (`0600` + peer UID check).
/// Every mutating action triggers `HumanPresenceGate::verify()` inside `mcpgeard`.
async fn handle_control_client(
    mut stream: UnixStream,
    state: Arc<DaemonState>,
) -> std::io::Result<()> {
    let peer_pid = verify_peer_uid(&stream)?;
    let req: ControlRequest = read_frame(&mut stream).await?;
    let started = Instant::now();

    let resp = match req {
        ControlRequest::ApprovalTrigger { ticket_id } => {
            let ticket_opt = state.tickets.lock().await.get(&ticket_id);
            let Some(ticket) = ticket_opt else {
                write_frame(
                    &mut stream,
                    &DaemonResponse::Error {
                        exit_code: 7,
                        message: format!("ticket '{ticket_id}' not found or expired"),
                        hint: None,
                    },
                )
                .await?;
                return Ok(());
            };
            let outcome = state
                .presence
                .verify(&PresencePrompt {
                    operation: ticket.operation.clone(),
                    server: ticket.server.clone(),
                    summary: format!("{}/{}", ticket.server, ticket.tool),
                    args_sha256: ticket.canonical_args_sha256.clone(),
                })
                .await;
            let scrubber = state.scrubber.read().await;
            match outcome {
                PresenceOutcome::Approved { method } => {
                    match state
                        .tickets
                        .lock()
                        .await
                        .mark_approved(&ticket_id, method.clone())
                    {
                        Ok(approved) => {
                            append_audit_event(
                                &state.cfg.paths.audit_log_path(),
                                &scrubber,
                                peer_pid,
                                None,
                                "control",
                                &ticket.server,
                                &ticket.tool,
                                "ticket_approved",
                                0,
                                started.elapsed().as_millis(),
                            );
                            DaemonResponse::ControlOk {
                                data: json!({
                                    "approved": true,
                                    "ticket_id": ticket_id,
                                    "method": method,
                                    "expires_at": approved.expires_at.to_rfc3339(),
                                }),
                            }
                        }
                        Err(reason) => {
                            append_audit_event(
                                &state.cfg.paths.audit_log_path(),
                                &scrubber,
                                peer_pid,
                                None,
                                "control",
                                &ticket.server,
                                &ticket.tool,
                                "ticket_expired_before_commit",
                                7,
                                started.elapsed().as_millis(),
                            );
                            DaemonResponse::Error {
                                exit_code: 7,
                                message: reason,
                                hint: None,
                            }
                        }
                    }
                }
                PresenceOutcome::Denied { reason } => {
                    append_audit_event(
                        &state.cfg.paths.audit_log_path(),
                        &scrubber,
                        peer_pid,
                        None,
                        "control",
                        &ticket.server,
                        &ticket.tool,
                        "ticket_denied",
                        3,
                        started.elapsed().as_millis(),
                    );
                    DaemonResponse::Error {
                        exit_code: 3,
                        message: format!("human presence denied for ticket '{ticket_id}': {reason}"),
                        hint: None,
                    }
                }
            }
        }
        ControlRequest::ServerToggle {
            server,
            enable,
            cwd,
        } => {
            let resolved = match state.resolve_servers(cwd.as_deref()) {
                Ok(servers) => servers,
                Err(message) => {
                    return write_frame(
                        &mut stream,
                        &DaemonResponse::Error { exit_code: 3, message, hint: None },
                    ).await;
                }
            };
            let Some(srv) = resolved.get(&server) else {
                write_frame(
                    &mut stream,
                    &DaemonResponse::Error {
                        exit_code: 3,
                        message: format!("unknown server '{server}'"),
                        hint: None,
                    },
                )
                .await?;
                return Ok(());
            };
            // Enabling any non-public server requires OS human presence!
            if enable && srv.credential_class != CredentialClass::Public {
                let outcome = state
                    .presence
                    .verify(&PresencePrompt {
                        operation: "server.enable".into(),
                        server: server.clone(),
                        summary: format!("enable non-public server '{server}'"),
                        args_sha256: srv.descriptor_sha256.clone(),
                    })
                    .await;
                if let PresenceOutcome::Denied { reason } = outcome {
                    write_frame(
                        &mut stream,
                        &DaemonResponse::Error {
                            exit_code: 3,
                            message: format!("human presence denied enabling '{server}': {reason}"),
                            hint: None,
                        },
                    )
                    .await?;
                    return Ok(());
                }
            }
            let local_path = state.cfg.paths.local_override_path();
            let mut local_ov = match load_local_override(&local_path) {
                Ok(ov) => ov,
                Err(reason) => {
                    write_frame(
                        &mut stream,
                        &DaemonResponse::Error {
                            exit_code: 3,
                            message: reason,
                            hint: None,
                        },
                    )
                    .await?;
                    return Ok(());
                }
            };
            if enable {
                local_ov.disabled.remove(&server);
            } else {
                local_ov.disabled.insert(server.clone());
            }
            if let Ok(yaml) = serde_yaml::to_string(&local_ov)
                && atomic_write_preserving_symlink(&local_path, yaml.as_bytes()).is_ok()
            {
                DaemonResponse::ControlOk {
                    data: json!({
                        "server": server,
                        "enabled": enable,
                    }),
                }
            } else {
                DaemonResponse::Error {
                    exit_code: 1,
                    message: "failed to persist local.override.yaml".into(),
                    hint: None,
                }
            }
        }
        ControlRequest::AuthStatus => {
            let records = state.oauth.list_records().await;
            let sanitized: Vec<Value> = records
                .iter()
                .flatten()
                .map(|r| {
                    json!({
                        "family_id": &r.family_id[..12.min(r.family_id.len())],
                        "generation": r.generation,
                        "issuer": r.issuer,
                        "resource": r.resource,
                        "fresh": r.is_access_token_fresh(),
                        "expires_at": r.expires_at.map(|d| d.to_rfc3339()),
                        "has_refresh_token": r.refresh_token.is_some(),
                        "verified_subject": r.verified_subject,
                    })
                })
                .collect();
            match records {
                Ok(_) => DaemonResponse::ControlOk {
                    data: json!({ "oauth_families": sanitized }),
                },
                Err(e) => DaemonResponse::Error {
                    exit_code: 4,
                    message: e.to_string(),
                    hint: None,
                },
            }
        }
    };

    write_frame(&mut stream, &resp).await?;
    Ok(())
}

/// Builds a sanitized, prompt-injection-safe, zero-probing orchestrator handoff brief (~2 KB cap).
async fn build_brief(
    state: &DaemonState,
    resolved: &BTreeMap<String, ResolvedServer>,
    for_agent: Option<AgentKind>,
    filter_server: Option<&str>,
    markdown: bool,
) -> (String, Value) {
    let breakers = state.breakers.lock().await;
    let gen_hash = &state.machine_hash[..state.machine_hash.len().min(10)];

    let mut entries = Vec::new();
    let mut blocked_count = 0usize;

    for srv in resolved.values() {
        if let Some(target) = filter_server
            && srv.id != target
        {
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
            && !srv.providers.contains(&agent)
        {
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
            ExposeMode::Both => format!(
                "mcpgear call {} <tool> --stdin (also native MCP)",
                srv.id
            ),
        };

        entries.push(json!({
            "id": srv.id,
            "scope": state.machine.server_scope(&srv.id),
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
            "Never run mcpgear approve, trust, lock --approve, on (non-public), add, remove, import, sync --force, or auth login.",
            "Never edit machine.toml, locks/*.json, or provider MCP configs directly."
        ],
        "policy_blocked_count": blocked_count,
        "servers": entries,
    });

    let content = if markdown {
        let mut md = format!(
            "<!-- mcpgear brief: host={} gen={} (cached; remote children re-run locally) -->\n\
> Guardrails: exits 3/4/5/7 = stop & report. Never self-approve (`approve`/`trust`/`lock`/`on`/`import`/`sync --force`/`auth login`) or edit trust files.\n\n\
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
    ticket_id: Option<&str>,
) -> DaemonResponse {
    let started = Instant::now();
    let resolved = match state.resolve_servers(cwd) {
        Ok(r) => r,
        Err(reason) => {
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                "workspace_overlay_invalid",
                3,
                started.elapsed().as_millis(),
            );
            return DaemonResponse::Error {
                exit_code: 3,
                message: format!("policy resolution failed closed: {reason}"),
                hint: Some("Fix or remove the invalid .mcpgear.yaml in this workspace.".into()),
            };
        }
    };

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

    // Check stateful stdio rejection BEFORE secret resolution & audit it!
    if let TransportSpec::Stdio {
        lifecycle: StdioLifecycle::Stateful,
        ..
    } = &srv.transport
    {
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "stateful_stdio_rejected",
            3,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!(
                "server '{server_id}' is marked lifecycle=stateful and cannot run under stateless Mode B `call`"
            ),
            hint: Some(
                "Use expose: native for stateful stdio servers, or opt into lifecycle: stateless."
                    .into(),
            ),
        };
    }

    // Basic argument object validation before dispatch (exit 2 guarantees zero dispatch)
    if !arguments.is_object() {
        let hint = build_minimal_schema_hint(state, srv, tool_name).await;
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "invalid_args",
            2,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 2,
            message: "tool arguments must be a JSON object".into(),
            hint: Some(hint),
        };
    }

    if let Some(missing) =
        check_required_schema_fields(state, server_id, &srv.descriptor_sha256, tool_name, &arguments)
            .await
    {
        let hint = build_minimal_schema_hint(state, srv, tool_name).await;
        let scrubber = state.scrubber.read().await;
        append_audit_event(
            &state.cfg.paths.audit_log_path(),
            &scrubber,
            peer_pid,
            cwd,
            "mode_b",
            server_id,
            tool_name,
            "missing_required_args",
            2,
            started.elapsed().as_millis(),
        );
        return DaemonResponse::Error {
            exit_code: 2,
            message: format!("missing required argument(s): {}", missing.join(", ")),
            hint: Some(hint),
        };
    }

    // Resolve bound secrets before opening the live upstream session
    let (env_secrets, header_secrets) = match state.resolve_server_secrets(srv).await {
        Ok(pair) => pair,
        Err(err) => {
            let safe_err = state.scrub_and_cap_error(err.as_str()).await;
            let (breaker_state, action, audit_outcome, hint) = match &err {
                SecretResolveError::AuthRequired(_) => (
                    "auth_required",
                    format!(
                        "Ask the user to authenticate '{server_id}' by running `mcpgear auth login {server_id}`."
                    ),
                    "auth_required",
                    format!("Ask the user to run `mcpgear auth login {server_id}`."),
                ),
                SecretResolveError::StoreLocked(_) => (
                    "store_locked",
                    format!(
                        "Ask the user to unlock the credential store or check broker for '{server_id}' ({safe_err})."
                    ),
                    "secret_resolution_failed",
                    SecretResolveError::store_hint(&safe_err),
                ),
            };
            state
                .breakers
                .lock()
                .await
                .mark_degraded(server_id, breaker_state, action);
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                audit_outcome,
                4,
                started.elapsed().as_millis(),
            );
            return DaemonResponse::Error {
                exit_code: 4,
                message: safe_err,
                hint: Some(hint),
            };
        }
    };

    // Open/acquire the EXACT upstream session that will dispatch, fetch its LIVE catalog snapshot,
    // verify signed lockfile integrity & required schema & confirm-tier gate BEFORE `tools/call`!
    let mut warning_hint: Option<String> = None;

    let call_result: Result<McpCallResult, TransportError> = match &srv.transport {
        TransportSpec::Stdio { command, args, .. } => {
            let key = PoolKey {
                server_id: srv.id.clone(),
                descriptor_sha256: srv.descriptor_sha256.clone(),
            };
            let sess_arc = if let Some(existing) = state.mode_b_pool.get(&key).await {
                existing
            } else {
                match StdioSession::spawn_and_initialize_in(
                    command,
                    args,
                    &env_secrets,
                    state.cfg.startup_timeout,
                    state.checkout_root(server_id),
                )
                .await
                {
                    Ok(fresh) => {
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
                            state, peer_pid, cwd, server_id, tool_name, &e, started,
                        )
                        .await;
                    }
                }
            };

            let mut guard = sess_arc.lock().await;
            let live_snap = match fetch_live_snapshot_stdio(&mut guard, srv, state).await {
                Ok(s) => s,
                Err(e) => {
                    drop(guard);
                    state.mode_b_pool.remove(&key).await;
                    return handle_transport_failure(
                        state, peer_pid, cwd, server_id, tool_name, &e, started,
                    )
                    .await;
                }
            };

            if let Some(err_resp) = pre_dispatch_gate_after_live_snapshot(
                state,
                peer_pid,
                cwd,
                srv,
                tool_name,
                &arguments,
                ticket_id,
                &live_snap,
                &mut warning_hint,
                started,
            )
            .await
            {
                return err_resp;
            }

            let res = guard
                .call_tool(tool_name, arguments, state.cfg.call_timeout)
                .await;
            if res.is_err() {
                drop(guard);
                state.mode_b_pool.remove(&key).await;
            }
            res
        }
        TransportSpec::Http { url, .. } => {
            let mut http =
                HttpMcpSession::new(state.http_client.clone(), url.clone(), header_secrets);
            if let Err(e) = http.initialize(state.cfg.startup_timeout).await {
                return handle_transport_failure(
                    state, peer_pid, cwd, server_id, tool_name, &e, started,
                )
                .await;
            }
            let live_snap = match fetch_live_snapshot_http(&mut http, srv, state).await {
                Ok(s) => s,
                Err(e) => {
                    return handle_transport_failure(
                        state, peer_pid, cwd, server_id, tool_name, &e, started,
                    )
                    .await;
                }
            };

            if let Some(err_resp) = pre_dispatch_gate_after_live_snapshot(
                state,
                peer_pid,
                cwd,
                srv,
                tool_name,
                &arguments,
                ticket_id,
                &live_snap,
                &mut warning_hint,
                started,
            )
            .await
            {
                return err_resp;
            }

            http.call_tool(tool_name, arguments, state.cfg.call_timeout)
                .await
        }
        TransportSpec::Gateway {
            hub_url,
            remote_server,
        } => {
            let gw = GatewayMcpSession::new(
                state.gateway_http_client.clone(),
                hub_url.clone(),
                remote_server.clone(),
            );
            let live_snap = match fetch_live_snapshot_gateway(&gw, srv, state).await {
                Ok(s) => s,
                Err(e) => {
                    return handle_transport_failure(
                        state, peer_pid, cwd, server_id, tool_name, &e, started,
                    )
                    .await;
                }
            };
            if let Some(err_resp) = pre_dispatch_gate_after_live_snapshot(
                state,
                peer_pid,
                cwd,
                srv,
                tool_name,
                &arguments,
                ticket_id,
                &live_snap,
                &mut warning_hint,
                started,
            )
            .await
            {
                return err_resp;
            }
            gw.call_tool(tool_name, arguments, state.cfg.call_timeout)
                .await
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
            let mut blobs = Vec::new();
            let spill_dir = state.cfg.paths.spill_dir();
            for item in &mut res.content {
                scrubber.scrub_json(item, channel);
                match item.get("type").and_then(Value::as_str) {
                    Some("text") => {
                        if let Some(t) = item.get("text").and_then(Value::as_str) {
                            text_items.push(t.to_string());
                        }
                    }
                    Some("image" | "audio") => {
                        if let Some(b64) = item.get("data").and_then(Value::as_str)
                            && let Ok(raw_bytes) =
                                base64::engine::general_purpose::STANDARD.decode(b64)
                        {
                            let mime = item
                                .get("mimeType")
                                .and_then(Value::as_str)
                                .unwrap_or("application/octet-stream");
                            if let Ok(bref) = write_blob_spill_file(
                                Some(&spill_dir),
                                mime,
                                &raw_bytes,
                                DEFAULT_SPILL_TTL_SECS,
                            ) {
                                // Replace inline base64 payload with safe spill reference!
                                if let Some(obj) = item.as_object_mut() {
                                    obj.remove("data");
                                    obj.insert("spill_path".into(), json!(bref.spill_path));
                                    obj.insert("bytes".into(), json!(bref.bytes));
                                }
                                blobs.push(bref);
                            }
                        }
                    }
                    _ => {}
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
                blobs,
                raw_content: res.content,
                stderr_hint: warning_hint,
            }
        }
        Err(err) => {
            handle_transport_failure(state, peer_pid, cwd, server_id, tool_name, &err, started)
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
    err: &TransportError,
    started: Instant,
) -> DaemonResponse {
    let (exit_code, degraded_state, audit_outcome, msg_prefix) = match err {
        TransportError::InvalidArguments { .. } => (
            2,
            "invalid_arguments",
            "gateway_invalid_arguments",
            "upstream gateway rejected invalid arguments",
        ),
        TransportError::PolicyDenied { .. } => (
            3,
            "policy_blocked",
            "gateway_policy_denied",
            "upstream gateway policy denied request",
        ),
        TransportError::AuthRejected { .. } => (
            4,
            "auth_required",
            "upstream_auth_rejected",
            "upstream rejected credentials",
        ),
        _ => (
            6,
            "upstream_unreachable",
            "transport_error",
            "upstream transport failure (execution outcome unknown — do not auto-replay writes)",
        ),
    };
    let safe_err = state.scrub_and_cap_error(&err.to_string()).await;
    if exit_code != 2 {
        state.breakers.lock().await.mark_degraded(
            server_id,
            degraded_state,
            format!(
                "Ask the user to verify credentials or connectivity for '{server_id}' via `mcpgear doctor`."
            ),
        );
    }
    let scrubber = state.scrubber.read().await;
    append_audit_event(
        &state.cfg.paths.audit_log_path(),
        &scrubber,
        peer_pid,
        cwd,
        "mode_b",
        server_id,
        tool_name,
        audit_outcome,
        exit_code,
        started.elapsed().as_millis(),
    );
    DaemonResponse::Error {
        exit_code,
        message: format!("{msg_prefix}: {safe_err}"),
        hint: None,
    }
}

async fn check_required_schema_fields(
    state: &DaemonState,
    server_id: &str,
    descriptor_sha256: &str,
    tool_name: &str,
    arguments: &Value,
) -> Option<Vec<String>> {
    let approvals = state.approvals.lock().await;
    let srv_cache = approvals.servers.get(server_id)?;
    if srv_cache.descriptor_sha256 != descriptor_sha256 {
        return None;
    }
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
    srv: &ResolvedServer,
    tool_name: &str,
) -> String {
    let server_id = &srv.id;
    let approvals = state.approvals.lock().await;
    if let Some(tool) = approvals
        .servers
        .get(server_id)
        .filter(|s| s.descriptor_sha256 == srv.descriptor_sha256)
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

/// ONE canonical snapshot builder used by BOTH signing (`SnapshotCatalog` / `lock --approve` / `diff`)
/// AND live pre-dispatch enforcement (`call`, `resources`, `read`, `native proxy`).
/// Guarantees identical normalization of instructions, tools, descriptions, prompts, and resources.
fn build_canonical_snapshot(
    srv: &ResolvedServer,
    instructions: Option<&str>,
    tools: &[McpTool],
    prompts: &[McpPrompt],
    resources: &[McpResource],
    scrubber: &SecretScrubber,
) -> CatalogSnapshot {
    let mut locked_tools = BTreeMap::new();
    for t in tools {
        if !is_safe_tool_name(&t.name) || t.name.starts_with("mcpgear_") {
            continue;
        }
        locked_tools.insert(
            t.name.clone(),
            LockedTool {
                name: t.name.clone(),
                title: t
                    .title
                    .as_deref()
                    .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
                description: t
                    .description
                    .as_deref()
                    .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
                input_schema: t.input_schema.clone(),
                output_schema: t.output_schema.clone(),
                annotations: t
                    .annotations
                    .as_ref()
                    .and_then(|v| serde_json::from_value::<ToolAnnotations>(v.clone()).ok()),
            },
        );
    }
    let mut locked_prompts = BTreeMap::new();
    for p in prompts {
        locked_prompts.insert(
            p.name.clone(),
            LockedPrompt {
                name: p.name.clone(),
                description: p
                    .description
                    .as_deref()
                    .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
                arguments: p.arguments.clone(),
            },
        );
    }
    let mut locked_resources = BTreeMap::new();
    for r in resources {
        locked_resources.insert(
            r.uri.clone(),
            LockedResource {
                uri: r.uri.clone(),
                name: r.name.clone(),
                description: r
                    .description
                    .as_deref()
                    .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
                mime_type: r.mime_type.clone(),
            },
        );
    }
    CatalogSnapshot {
        schema_version: 1,
        server_id: srv.id.clone(),
        descriptor_sha256: srv.descriptor_sha256.clone(),
        variant_hash: None,
        server_instructions: instructions
            .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic)),
        tools: locked_tools,
        prompts: locked_prompts,
        resources: locked_resources,
    }
}

async fn fetch_live_snapshot_stdio(
    sess: &mut StdioSession,
    srv: &ResolvedServer,
    state: &DaemonState,
) -> Result<CatalogSnapshot, TransportError> {
    let instructions = sess.server_instructions().map(ToString::to_string);
    let tools = sess.list_tools(state.cfg.startup_timeout).await?;
    state.update_cached_catalog(srv, &tools).await;
    let prompts = sess
        .list_prompts(state.cfg.startup_timeout)
        .await
        .unwrap_or_default();
    let resources = sess
        .list_resources(state.cfg.startup_timeout)
        .await
        .unwrap_or_default();
    let scrubber = state.scrubber.read().await;
    Ok(build_canonical_snapshot(
        srv,
        instructions.as_deref(),
        &tools,
        &prompts,
        &resources,
        &scrubber,
    ))
}

async fn fetch_live_snapshot_http(
    http: &mut HttpMcpSession,
    srv: &ResolvedServer,
    state: &DaemonState,
) -> Result<CatalogSnapshot, TransportError> {
    let instructions = http.server_instructions().map(ToString::to_string);
    let tools = http.list_tools(state.cfg.startup_timeout).await?;
    state.update_cached_catalog(srv, &tools).await;
    let prompts = http
        .list_prompts(state.cfg.startup_timeout)
        .await
        .unwrap_or_default();
    let resources = http
        .list_resources(state.cfg.startup_timeout)
        .await
        .unwrap_or_default();
    let scrubber = state.scrubber.read().await;
    Ok(build_canonical_snapshot(
        srv,
        instructions.as_deref(),
        &tools,
        &prompts,
        &resources,
        &scrubber,
    ))
}

async fn fetch_live_snapshot_gateway(
    gw: &GatewayMcpSession,
    srv: &ResolvedServer,
    state: &DaemonState,
) -> Result<CatalogSnapshot, TransportError> {
    let tools = gw.list_tools(state.cfg.startup_timeout).await?;
    state.update_cached_catalog(srv, &tools).await;
    let scrubber = state.scrubber.read().await;
    Ok(build_canonical_snapshot(srv, None, &tools, &[], &[], &scrubber))
}

/// Verifies a live `CatalogSnapshot` against signed `locks/<server>.json`.
/// Returns `Err(reason)` ONLY when `CatalogIntegrityMode::Enforce` blocks execution (exit 5 / -32005).
/// Under `Warn`, returns `Ok((approved_fallback_lock, Some(warning_reason)))`.
async fn verify_live_catalog_for_server(
    state: &DaemonState,
    srv: &ResolvedServer,
    live: &CatalogSnapshot,
) -> Result<(Option<SignedCatalogLock>, Option<String>), String> {
    let lock_path = lockfile_path(&state.cfg.paths.locks_dir(), &srv.id);
    let signed_lock = match load_signed_lock(&lock_path) {
        Ok(l) => l,
        Err(e) => {
            if srv.catalog_integrity == CatalogIntegrityMode::Enforce {
                return Err(format!("failed to load signed lockfile for '{}': {e}", srv.id));
            }
            return Ok((
                None,
                Some(format!("Warning: failed to load lockfile for '{}': {e}", srv.id)),
            ));
        }
    };

    match evaluate_catalog_integrity(
        srv.catalog_integrity,
        &srv.id,
        live,
        signed_lock.as_ref(),
        &state.machine.approver_keys,
    ) {
        IntegrityVerdict::Verified { lock } => Ok((lock, None)),
        IntegrityVerdict::Warning {
            reason,
            approved_fallback,
        } => Ok((approved_fallback, Some(format!("Warning: {reason}")))),
        IntegrityVerdict::Blocked { reason } => Err(reason),
    }
}

/// Serializes tool annotations for an MCP client, omitting hints the upstream never sent.
/// The MCP schema types each hint as an optional boolean, so a `null` makes strict clients
/// reject the whole `tools/list`. `ToolAnnotations` itself keeps its serialization because
/// it feeds the signed lock digest. An empty object stays `{}`: gateway clients lock what they
/// receive, and dropping it would read as catalog drift.
fn annotations_for_wire(annotations: &ToolAnnotations) -> Option<Value> {
    let Value::Object(mut hints) = serde_json::to_value(annotations).ok()? else {
        return None;
    };
    hints.retain(|_, hint| !hint.is_null());
    Some(Value::Object(hints))
}

/// Shared pre-dispatch gate executed on the LIVE upstream session BEFORE `tools/call`:
/// 1. Re-validates required schema fields against the live catalog (exit 2, guaranteed no dispatch)
/// 2. Enforces signed `locks/<server>.json` integrity (`Enforce` -> exit 5)
/// 3. Classifies risk tier using ONLY cryptographically verified locked annotations + explicit policy
/// 4. Enforces `confirm`-tier tickets (headless -> exit 3; interactive -> exit 7 with `--ticket` hint)
#[allow(clippy::too_many_arguments)]
async fn pre_dispatch_gate_after_live_snapshot(
    state: &DaemonState,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    srv: &ResolvedServer,
    tool_name: &str,
    arguments: &Value,
    ticket_id: Option<&str>,
    live_snap: &CatalogSnapshot,
    warning_hint: &mut Option<String>,
    started: Instant,
) -> Option<DaemonResponse> {
    let server_id = &srv.id;

    // 1. Validate required schema fields against LIVE tool schema (catches cold cache too!)
    if let Some(live_tool) = live_snap.tools.get(tool_name)
        && let Some(req) = live_tool.input_schema.get("required").and_then(Value::as_array)
        && let Some(obj) = arguments.as_object()
    {
        let missing: Vec<String> = req
            .iter()
            .filter_map(Value::as_str)
            .filter(|k| !obj.contains_key(*k))
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            let hint = build_minimal_schema_hint(state, srv, tool_name).await;
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                "missing_required_args_live",
                2,
                started.elapsed().as_millis(),
            );
            return Some(DaemonResponse::Error {
                exit_code: 2,
                message: format!("missing required argument(s): {}", missing.join(", ")),
                hint: Some(hint),
            });
        }
    }

    // 2. Verify live catalog against signed locks/<server>.json
    let verified_lock = match verify_live_catalog_for_server(state, srv, live_snap).await {
        Ok((lock, warn)) => {
            if let Some(w) = warn {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    peer_pid,
                    cwd,
                    "mode_b",
                    server_id,
                    tool_name,
                    "catalog_integrity_warn",
                    0,
                    started.elapsed().as_millis(),
                );
                *warning_hint = Some(w);
            }
            lock
        }
        Err(reason) => {
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                "catalog_integrity_blocked",
                5,
                started.elapsed().as_millis(),
            );
            return Some(DaemonResponse::Error {
                exit_code: 5,
                message: format!("catalog integrity check failed: {reason}"),
                hint: Some("Report catalog drift to the human operator; do NOT run `mcpgear lock --approve`.".into()),
            });
        }
    };

    // 3. Risk-tier classification using ONLY verified locked annotations + explicit policy
    let verified_locked_tool = verified_lock
        .as_ref()
        .and_then(|l| l.snapshot.tools.get(tool_name));
    let risk_tier = classify_tool_risk(
        tool_name,
        &srv.allow_tools,
        &srv.confirm_tools,
        &srv.deny_tools,
        verified_locked_tool,
    );

    match risk_tier {
        ToolRiskTier::Deny => {
            let scrubber = state.scrubber.read().await;
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                tool_name,
                "tool_denied_by_risk_tier",
                3,
                started.elapsed().as_millis(),
            );
            Some(DaemonResponse::Error {
                exit_code: 3,
                message: format!("tool '{tool_name}' is denied on server '{server_id}'"),
                hint: None,
            })
        }
        ToolRiskTier::Confirm => {
            if state.presence.is_headless_denied() {
                let scrubber = state.scrubber.read().await;
                append_audit_event(
                    &state.cfg.paths.audit_log_path(),
                    &scrubber,
                    peer_pid,
                    cwd,
                    "mode_b",
                    server_id,
                    tool_name,
                    "confirm_degraded_to_deny_headless",
                    3,
                    started.elapsed().as_millis(),
                );
                return Some(DaemonResponse::Error {
                    exit_code: 3,
                    message: format!(
                        "tool '{tool_name}' requires confirm-tier human presence, which degrades to deny on headless/CI hosts"
                    ),
                    hint: None,
                });
            }
            let lock_digest = verified_lock
                .as_ref()
                .map(|l| l.canonical_digest_sha256.as_str());
            let policy_gen = state.effective_policy_digest(cwd, srv, lock_digest);
            match ticket_id {
                None => {
                    let ticket = state.tickets.lock().await.issue(
                        peer_pid,
                        "call",
                        server_id,
                        tool_name,
                        arguments,
                        &policy_gen,
                    );
                    let scrubber = state.scrubber.read().await;
                    append_audit_event(
                        &state.cfg.paths.audit_log_path(),
                        &scrubber,
                        peer_pid,
                        cwd,
                        "mode_b",
                        server_id,
                        tool_name,
                        "confirm_ticket_issued",
                        7,
                        started.elapsed().as_millis(),
                    );
                    Some(DaemonResponse::ConfirmRequired {
                        hint: format!(
                            "Ask the human user to approve via OS human presence (`mcpgear approve {tid}`), then re-run this call with `--ticket {tid}`.",
                            tid = ticket.ticket_id
                        ),
                        ticket_id: ticket.ticket_id,
                        server: ticket.server,
                        tool: ticket.tool,
                        args_sha256: ticket.canonical_args_sha256,
                        expires_at: ticket.expires_at.to_rfc3339(),
                    })
                }
                Some(tid) => {
                    if let Err(reason) = state.tickets.lock().await.verify_and_consume(
                        tid,
                        "call",
                        server_id,
                        tool_name,
                        arguments,
                        &policy_gen,
                    ) {
                        let scrubber = state.scrubber.read().await;
                        append_audit_event(
                            &state.cfg.paths.audit_log_path(),
                            &scrubber,
                            peer_pid,
                            cwd,
                            "mode_b",
                            server_id,
                            tool_name,
                            "confirm_ticket_rejected",
                            7,
                            started.elapsed().as_millis(),
                        );
                        return Some(DaemonResponse::Error {
                            exit_code: 7,
                            message: reason,
                            hint: Some(format!(
                                "Ask the human user to run `mcpgear approve {tid}`, then re-run with `--ticket {tid}`."
                            )),
                        });
                    }
                    None
                }
            }
        }
        ToolRiskTier::ReadOnly | ToolRiskTier::Write => None,
    }
}

async fn handle_list_resources(
    state: &DaemonState,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    server_id: &str,
) -> DaemonResponse {
    let started = Instant::now();
    let resolved = match state.resolve_servers(cwd) {
        Ok(r) => r,
        Err(reason) => {
            return DaemonResponse::Error {
                exit_code: 3,
                message: format!("policy resolution failed closed: {reason}"),
                hint: None,
            };
        }
    };
    let Some(srv) = resolved.get(server_id) else {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not configured"),
            hint: None,
        };
    };
    if !srv.is_active() || !srv.supports_mode_b() {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not enabled for Mode B resources"),
            hint: None,
        };
    }
    let (env_secrets, header_secrets) = match state.resolve_server_secrets(srv).await {
        Ok(pair) => pair,
        Err(err) => {
            let hint = match &err {
                SecretResolveError::AuthRequired(_) => Some(format!(
                    "Ask the user to run `mcpgear auth login {server_id}`."
                )),
                SecretResolveError::StoreLocked(m) => Some(SecretResolveError::store_hint(m)),
            };
            let safe = state.scrub_and_cap_error(err.as_str()).await;
            return DaemonResponse::Error {
                exit_code: 4,
                message: safe,
                hint,
            };
        }
    };
    let res: Result<Vec<McpResource>, TransportError> = match &srv.transport {
        TransportSpec::Stdio { command, args, .. } => {
            match StdioSession::spawn_and_initialize_in(
                command,
                args,
                &env_secrets,
                state.cfg.startup_timeout,
                state.checkout_root(server_id),
            )
            .await
            {
                Ok(mut sess) => {
                    let snap = fetch_live_snapshot_stdio(&mut sess, srv, state).await;
                    let snap = match snap {
                        Ok(s) => s,
                        Err(e) => {
                            sess.shutdown().await;
                            return handle_transport_failure(
                                state, peer_pid, cwd, server_id, "resources/list", &e, started,
                            )
                            .await;
                        }
                    };
                    if let Err(reason) = verify_live_catalog_for_server(state, srv, &snap).await {
                        sess.shutdown().await;
                        return DaemonResponse::Error {
                            exit_code: 5,
                            message: format!("catalog integrity check failed: {reason}"),
                            hint: Some("Report catalog drift to the human operator.".into()),
                        };
                    }
                    let out = sess.list_resources(state.cfg.call_timeout).await;
                    sess.shutdown().await;
                    out
                }
                Err(e) => Err(e),
            }
        }
        TransportSpec::Http { url, .. } => {
            let mut http =
                HttpMcpSession::new(state.http_client.clone(), url.clone(), header_secrets);
            match http.initialize(state.cfg.startup_timeout).await {
                Ok(()) => {
                    let snap = match fetch_live_snapshot_http(&mut http, srv, state).await {
                        Ok(s) => s,
                        Err(e) => {
                            return handle_transport_failure(
                                state, peer_pid, cwd, server_id, "resources/list", &e, started,
                            )
                            .await;
                        }
                    };
                    if let Err(reason) = verify_live_catalog_for_server(state, srv, &snap).await {
                        return DaemonResponse::Error {
                            exit_code: 5,
                            message: format!("catalog integrity check failed: {reason}"),
                            hint: Some("Report catalog drift to the human operator.".into()),
                        };
                    }
                    http.list_resources(state.cfg.call_timeout).await
                }
                Err(e) => Err(e),
            }
        }
        TransportSpec::Gateway { .. } => {
            return DaemonResponse::Error {
                exit_code: 3,
                message: "Tailnet Dev Gateway exports tool discovery and tool calls only (resources/list is not exported)".into(),
                hint: None,
            };
        }
    };
    match res {
        Ok(list) => {
            let mut val = serde_json::to_value(&list).unwrap_or(json!([]));
            let scrubber = state.scrubber.read().await;
            scrubber.scrub_json(&mut val, RedactChannel::ToolResult);
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                "resources/list",
                "ok",
                0,
                started.elapsed().as_millis(),
            );
            DaemonResponse::Resources { resources: val }
        }
        Err(e) => {
            handle_transport_failure(state, peer_pid, cwd, server_id, "resources/list", &e, started)
                .await
        }
    }
}

async fn handle_read_resource(
    state: &DaemonState,
    peer_pid: Option<i32>,
    cwd: Option<&str>,
    server_id: &str,
    uri: &str,
) -> DaemonResponse {
    let started = Instant::now();
    let resolved = match state.resolve_servers(cwd) {
        Ok(r) => r,
        Err(reason) => {
            return DaemonResponse::Error {
                exit_code: 3,
                message: format!("policy resolution failed closed: {reason}"),
                hint: None,
            };
        }
    };
    let Some(srv) = resolved.get(server_id) else {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not configured"),
            hint: None,
        };
    };
    if !srv.is_active() || !srv.supports_mode_b() {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not enabled for Mode B resource reads"),
            hint: None,
        };
    }
    let (env_secrets, header_secrets) = match state.resolve_server_secrets(srv).await {
        Ok(pair) => pair,
        Err(err) => {
            let hint = match &err {
                SecretResolveError::AuthRequired(_) => Some(format!(
                    "Ask the user to run `mcpgear auth login {server_id}`."
                )),
                SecretResolveError::StoreLocked(m) => Some(SecretResolveError::store_hint(m)),
            };
            let safe = state.scrub_and_cap_error(err.as_str()).await;
            return DaemonResponse::Error {
                exit_code: 4,
                message: safe,
                hint,
            };
        }
    };
    let res = match &srv.transport {
        TransportSpec::Stdio { command, args, .. } => {
            match StdioSession::spawn_and_initialize_in(
                command,
                args,
                &env_secrets,
                state.cfg.startup_timeout,
                state.checkout_root(server_id),
            )
            .await
            {
                Ok(mut sess) => {
                    let snap = match fetch_live_snapshot_stdio(&mut sess, srv, state).await {
                        Ok(s) => s,
                        Err(e) => {
                            sess.shutdown().await;
                            return handle_transport_failure(
                                state, peer_pid, cwd, server_id, "resources/read", &e, started,
                            )
                            .await;
                        }
                    };
                    if let Err(reason) = verify_live_catalog_for_server(state, srv, &snap).await {
                        sess.shutdown().await;
                        return DaemonResponse::Error {
                            exit_code: 5,
                            message: format!("catalog integrity check failed: {reason}"),
                            hint: Some("Report catalog drift to the human operator.".into()),
                        };
                    }
                    let out = sess.read_resource(uri, state.cfg.call_timeout).await;
                    sess.shutdown().await;
                    out
                }
                Err(e) => Err(e),
            }
        }
        TransportSpec::Http { url, .. } => {
            let mut http =
                HttpMcpSession::new(state.http_client.clone(), url.clone(), header_secrets);
            match http.initialize(state.cfg.startup_timeout).await {
                Ok(()) => {
                    let snap = match fetch_live_snapshot_http(&mut http, srv, state).await {
                        Ok(s) => s,
                        Err(e) => {
                            return handle_transport_failure(
                                state, peer_pid, cwd, server_id, "resources/read", &e, started,
                            )
                            .await;
                        }
                    };
                    if let Err(reason) = verify_live_catalog_for_server(state, srv, &snap).await {
                        return DaemonResponse::Error {
                            exit_code: 5,
                            message: format!("catalog integrity check failed: {reason}"),
                            hint: Some("Report catalog drift to the human operator.".into()),
                        };
                    }
                    http.read_resource(uri, state.cfg.call_timeout).await
                }
                Err(e) => Err(e),
            }
        }
        TransportSpec::Gateway { .. } => {
            return DaemonResponse::Error {
                exit_code: 3,
                message: "Tailnet Dev Gateway exports tool discovery and tool calls only (resources/read is not exported)".into(),
                hint: None,
            };
        }
    };
    match res {
        Ok(contents) => {
            let scrubber = state.scrubber.read().await;
            let spill_dir = state.cfg.paths.spill_dir();
            let mut blobs: Vec<BlobSpillRef> = Vec::new();
            let mut cleaned = Vec::new();
            for item in contents {
                if let Some(b64) = &item.blob
                    && let Ok(mut raw_bytes) = base64::engine::general_purpose::STANDARD.decode(b64)
                {
                    let mime_raw = item
                        .mime_type
                        .as_deref()
                        .unwrap_or("application/octet-stream");
                    let safe_mime = scrubber.scrub_text(mime_raw, RedactChannel::Diagnostic);
                    let safe_uri = scrubber.scrub_text(&item.uri, RedactChannel::Diagnostic);
                    // Scrub UTF-8/text-encoded blobs BEFORE spilling to disk!
                    if let Ok(as_text) = std::str::from_utf8(&raw_bytes) {
                        raw_bytes = scrubber
                            .scrub_text(as_text, RedactChannel::ToolResult)
                            .into_bytes();
                    }
                    if let Ok(bref) = write_blob_spill_file(
                        Some(&spill_dir),
                        &safe_mime,
                        &raw_bytes,
                        DEFAULT_SPILL_TTL_SECS,
                    ) {
                        cleaned.push(json!({
                            "uri": safe_uri,
                            "mimeType": safe_mime,
                            "spill_path": bref.spill_path,
                            "bytes": bref.bytes,
                        }));
                        blobs.push(bref);
                        continue;
                    }
                }
                let mut val = serde_json::to_value(&item).unwrap_or(Value::Null);
                scrubber.scrub_json(&mut val, RedactChannel::ToolResult);
                cleaned.push(val);
            }
            append_audit_event(
                &state.cfg.paths.audit_log_path(),
                &scrubber,
                peer_pid,
                cwd,
                "mode_b",
                server_id,
                "resources/read",
                "ok",
                0,
                started.elapsed().as_millis(),
            );
            DaemonResponse::ResourceContents {
                contents: Value::Array(cleaned),
                blobs,
            }
        }
        Err(e) => {
            handle_transport_failure(state, peer_pid, cwd, server_id, "resources/read", &e, started)
                .await
        }
    }
}

async fn handle_snapshot_catalog(
    state: &DaemonState,
    cwd: Option<&str>,
    server_id: &str,
) -> DaemonResponse {
    let resolved = match state.resolve_servers(cwd) {
        Ok(r) => r,
        Err(reason) => {
            return DaemonResponse::Error {
                exit_code: 3,
                message: format!("policy resolution failed closed: {reason}"),
                hint: None,
            };
        }
    };
    let Some(srv) = resolved.get(server_id) else {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is not configured"),
            hint: None,
        };
    };
    if !srv.is_active() {
        return DaemonResponse::Error {
            exit_code: 3,
            message: format!("server '{server_id}' is blocked or disabled"),
            hint: None,
        };
    }
    let (env_secrets, header_secrets) = match state.resolve_server_secrets(srv).await {
        Ok(pair) => pair,
        Err(err) => {
            let hint = match &err {
                SecretResolveError::AuthRequired(_) => Some(format!(
                    "Ask the user to run `mcpgear auth login {server_id}`."
                )),
                SecretResolveError::StoreLocked(m) => Some(SecretResolveError::store_hint(m)),
            };
            let safe = state.scrub_and_cap_error(err.as_str()).await;
            return DaemonResponse::Error {
                exit_code: 4,
                message: safe,
                hint,
            };
        }
    };

    let live: Result<CatalogSnapshot, TransportError> = match &srv.transport {
        TransportSpec::Stdio { command, args, .. } => {
            match StdioSession::spawn_and_initialize_in(
                command,
                args,
                &env_secrets,
                state.cfg.startup_timeout,
                state.checkout_root(server_id),
            )
            .await
            {
                Ok(mut sess) => {
                    let snap = fetch_live_snapshot_stdio(&mut sess, srv, state).await;
                    sess.shutdown().await;
                    snap
                }
                Err(e) => Err(e),
            }
        }
        TransportSpec::Http { url, .. } => {
            let mut http =
                HttpMcpSession::new(state.http_client.clone(), url.clone(), header_secrets);
            match http.initialize(state.cfg.startup_timeout).await {
                Ok(()) => fetch_live_snapshot_http(&mut http, srv, state).await,
                Err(e) => Err(e),
            }
        }
        TransportSpec::Gateway {
            hub_url,
            remote_server,
        } => {
            let gw = GatewayMcpSession::new(
                state.gateway_http_client.clone(),
                hub_url.clone(),
                remote_server.clone(),
            );
            fetch_live_snapshot_gateway(&gw, srv, state).await
        }
    };

    match live {
        Ok(snap) => DaemonResponse::CatalogSnapshot {
            snapshot: serde_json::to_value(&snap).unwrap_or(Value::Null),
        },
        Err(e) => {
            let safe = state.scrub_and_cap_error(&e.to_string()).await;
            DaemonResponse::Error {
                exit_code: if matches!(e, TransportError::AuthRejected { .. }) {
                    4
                } else {
                    6
                },
                message: format!("failed to snapshot catalog for '{server_id}': {safe}"),
                hint: None,
            }
        }
    }
}

enum NativeUpstream {
    Stdio(Box<StdioSession>),
    Http(HttpMcpSession),
    Gateway(GatewayMcpSession),
    Degraded,
}

async fn connect_native_upstream(
    state: &DaemonState,
    server_id: &str,
    cwd: Option<&str>,
) -> (Option<ResolvedServer>, NativeUpstream) {
    let resolved = state.resolve_servers(cwd).unwrap_or_default();
    let srv = resolved.get(server_id).cloned();

    // CRITICAL: Only `ExposeMode::Native | Both` servers may attach via `mcpgear proxy`!
    // Folder-only servers MUST be blocked so agents cannot bypass Mode B allowlists.
    let upstream = match &srv {
        Some(s) if s.is_active() && s.supports_native() => {
            match state.resolve_server_secrets(s).await {
                Ok((env_secrets, header_secrets)) => match &s.transport {
                    TransportSpec::Stdio { command, args, .. } => {
                        match StdioSession::spawn_and_initialize_in(
                            command,
                            args,
                            &env_secrets,
                            state.cfg.startup_timeout,
                            state.checkout_root(server_id),
                        )
                        .await
                        {
                            Ok(sess) => {
                                state.breakers.lock().await.mark_healthy(server_id);
                                NativeUpstream::Stdio(Box::new(sess))
                            }
                            Err(e) => {
                                let safe = state.scrub_and_cap_error(&e.to_string()).await;
                                state.breakers.lock().await.mark_degraded(
                                    server_id,
                                    "upstream_spawn_failed",
                                    format!(
                                        "Ask the user to inspect '{server_id}' via `mcpgear doctor` ({safe})."
                                    ),
                                );
                                NativeUpstream::Degraded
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
                                NativeUpstream::Http(http)
                            }
                            Err(e) => {
                                let safe = state.scrub_and_cap_error(&e.to_string()).await;
                                let is_auth = matches!(e, TransportError::AuthRejected { .. });
                                let dstate = if is_auth {
                                    "auth_required"
                                } else {
                                    "upstream_unreachable"
                                };
                                let action = if is_auth && matches!(s.auth, AuthSpec::Oauth2 { .. }) {
                                    format!(
                                        "Ask the user to re-authenticate '{server_id}' by running `mcpgear auth login {server_id}` ({safe})."
                                    )
                                } else {
                                    format!(
                                        "Ask the user to verify '{server_id}' credentials/connectivity via `mcpgear doctor` ({safe})."
                                    )
                                };
                                state.breakers.lock().await.mark_degraded(
                                    server_id,
                                    dstate,
                                    action,
                                );
                                NativeUpstream::Degraded
                            }
                        }
                    }
                    TransportSpec::Gateway {
                        hub_url,
                        remote_server,
                    } => {
                        let gw = GatewayMcpSession::new(
                            state.gateway_http_client.clone(),
                            hub_url.clone(),
                            remote_server.clone(),
                        );
                        match gw.list_tools(state.cfg.startup_timeout).await {
                            Ok(_) => {
                                state.breakers.lock().await.mark_healthy(server_id);
                                NativeUpstream::Gateway(gw)
                            }
                            Err(e) => {
                                let safe = state.scrub_and_cap_error(&e.to_string()).await;
                                let dstate = if matches!(e, TransportError::AuthRejected { .. }) {
                                    "auth_required"
                                } else {
                                    "upstream_unreachable"
                                };
                                state.breakers.lock().await.mark_degraded(
                                    server_id,
                                    dstate,
                                    format!(
                                        "Ask the user to verify Tailnet Dev Gateway hub connectivity for '{server_id}' ({safe})."
                                    ),
                                );
                                NativeUpstream::Degraded
                            }
                        }
                    }
                },
                Err(SecretResolveError::AuthRequired(e)) => {
                    let safe = state.scrub_and_cap_error(&e).await;
                    state.breakers.lock().await.mark_degraded(
                        server_id,
                        "auth_required",
                        format!(
                            "Ask the user to authenticate '{server_id}' by running `mcpgear auth login {server_id}` ({safe})."
                        ),
                    );
                    NativeUpstream::Degraded
                }
                Err(SecretResolveError::StoreLocked(e)) => {
                    let safe = state.scrub_and_cap_error(&e).await;
                    state.breakers.lock().await.mark_degraded(
                        server_id,
                        "store_locked",
                        format!(
                            "Ask the user to unlock the credential store or check broker for '{server_id}' ({safe})."
                        ),
                    );
                    NativeUpstream::Degraded
                }
            }
        }
        // Workspace policy is request-local. Do not poison a different project's health.
        _ => NativeUpstream::Degraded,
    };

    (srv, upstream)
}

/// True when the session's `Authorization` header is the OAuth2 access token managed by mcpgear
/// (and not a header the catalog sets explicitly through `header_refs`).
fn uses_managed_oauth_header(srv: &ResolvedServer) -> bool {
    matches!(srv.auth, AuthSpec::Oauth2 { .. })
        && matches!(
            &srv.transport,
            TransportSpec::Http { header_refs, .. }
                if !header_refs.keys().any(|k| k.eq_ignore_ascii_case("authorization"))
        )
}

/// Puts a current OAuth2 access token on a long-lived HTTP session before it is used. Access tokens
/// are short-lived while a proxy connection lasts as long as the agent session. On failure the old
/// header stays: the upstream then decides whether that token is still good.
async fn refresh_http_session_token(
    state: &DaemonState,
    srv: &ResolvedServer,
    http: &mut HttpMcpSession,
) {
    if uses_managed_oauth_header(srv)
        && let Some(token) = state.renew_open_connection_token(srv, None).await
    {
        http.set_header("Authorization", format!("Bearer {}", token.expose()));
    }
}

/// After an HTTP 401, gets a token other than the rejected one and opens a new upstream session.
/// Returns true when `upstream` is usable again. Never re-sends the request that got the 401: the
/// caller may only repeat reads (`tools/list`), never a dispatched `tools/call`. `last_forced` keeps
/// an upstream that rejects every token from causing a refresh per request.
async fn recover_from_unauthorized(
    state: &DaemonState,
    server_id: &str,
    cwd: Option<&str>,
    err: &TransportError,
    srv: &mut Option<ResolvedServer>,
    upstream: &mut NativeUpstream,
    last_forced: &mut Option<Instant>,
) -> bool {
    if !matches!(err, TransportError::AuthRejected { status: 401, .. })
        || last_forced.is_some_and(|t| t.elapsed() < HEALTH_PROBE_BACKOFF)
    {
        return false;
    }
    let (Some(connected), NativeUpstream::Http(http)) = (srv.as_ref(), &*upstream) else {
        return false;
    };
    if !uses_managed_oauth_header(connected) {
        return false;
    }
    let Some(rejected) = http
        .header("Authorization")
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|t| SecretString::new(t.to_string()))
    else {
        return false;
    };
    *last_forced = Some(Instant::now());
    if state
        .renew_open_connection_token(connected, Some(&rejected))
        .await
        .is_none()
    {
        return false;
    }
    // The new token is stored now, so a normal connect picks it up (and marks the breaker).
    (*srv, *upstream) = connect_native_upstream(state, server_id, cwd).await;
    matches!(upstream, NativeUpstream::Http(_))
}

/// Fetches the live catalog of the connected upstream, or `None` when it is degraded. This is a
/// read, so a 401 on an HTTP upstream is retried once after [`recover_from_unauthorized`].
async fn fetch_live_snapshot_native(
    state: &DaemonState,
    server_id: &str,
    cwd: Option<&str>,
    current: &ResolvedServer,
    srv: &mut Option<ResolvedServer>,
    upstream: &mut NativeUpstream,
    last_forced: &mut Option<Instant>,
) -> Option<Result<CatalogSnapshot, TransportError>> {
    let first = match &mut *upstream {
        NativeUpstream::Stdio(sess) => {
            return Some(fetch_live_snapshot_stdio(sess, current, state).await);
        }
        NativeUpstream::Gateway(gw) => {
            return Some(fetch_live_snapshot_gateway(gw, current, state).await);
        }
        NativeUpstream::Degraded => return None,
        NativeUpstream::Http(http) => {
            if let Some(connected) = srv.as_ref() {
                refresh_http_session_token(state, connected, http).await;
            }
            fetch_live_snapshot_http(http, current, state).await
        }
    };
    let err = match first {
        Ok(snap) => return Some(Ok(snap)),
        Err(e) => e,
    };
    if recover_from_unauthorized(state, server_id, cwd, &err, srv, upstream, last_forced).await
        && let NativeUpstream::Http(http) = upstream
    {
        return Some(fetch_live_snapshot_http(http, current, state).await);
    }
    Some(Err(err))
}

/// Dedicated per-connection Native MCP proxy session with circuit-breaker degraded mode
/// and live recovery on `mcpgear_health` probes after backoff.
async fn handle_native_proxy_stream(
    stream: UnixStream,
    state: Arc<DaemonState>,
    peer_pid: Option<i32>,
    server_id: &str,
    cwd: Option<&str>,
) -> std::io::Result<()> {
    let (mut srv, mut upstream) = connect_native_upstream(&state, server_id, cwd).await;
    let mut last_forced_refresh: Option<Instant> = None;

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    let mut line = String::new();

    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            break;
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
            if let NativeUpstream::Stdio(sess) = &mut upstream {
                let _ = sess.notify(&req.method, req.params.clone()).await;
            }
            continue;
        };

        let resp = match req.method.as_str() {
            "initialize" => {
                let mut init_val = proxy_initialize_result(server_id);
                let (up_instructions, up_info) = match &upstream {
                    NativeUpstream::Stdio(sess) => {
                        (sess.server_instructions(), sess.server_info())
                    }
                    NativeUpstream::Http(sess) => {
                        (sess.server_instructions(), sess.server_info())
                    }
                    NativeUpstream::Gateway(_) | NativeUpstream::Degraded => (None, None),
                };
                if let Some(obj) = init_val.as_object_mut() {
                    if let Some(instr) = up_instructions
                        && !instr.is_empty()
                    {
                        let scrubber = state.scrubber.read().await;
                        let scrubbed = scrubber.scrub_text(instr, RedactChannel::ToolResult);
                        let capped: String = scrubbed.chars().take(8192).collect();
                        obj.insert("instructions".into(), Value::String(capped));
                    }
                    if let Some(info) = up_info
                        && let Some(info_obj) = info.as_object()
                    {
                        let scrubber = state.scrubber.read().await;
                        let name = info_obj
                            .get("name")
                            .and_then(Value::as_str)
                            .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic))
                            .filter(|s| !s.is_empty());
                        let version = info_obj
                            .get("version")
                            .and_then(Value::as_str)
                            .map(|s| scrubber.scrub_text(s, RedactChannel::Diagnostic))
                            .filter(|s| !s.is_empty());
                        if let Some(n) = name {
                            let mut merged = serde_json::Map::new();
                            merged.insert("name".into(), Value::String(n));
                            merged.insert(
                                "version".into(),
                                Value::String(
                                    version.unwrap_or_else(|| env!("CARGO_PKG_VERSION").into()),
                                ),
                            );
                            obj.insert("serverInfo".into(), Value::Object(merged));
                        }
                    }
                }
                JsonRpcResponse::ok(req_id, init_val)
            }
            "tools/list" => {
                // Re-evaluate live policy on every tools/list
                let current_srv = state
                    .resolve_servers(cwd)
                    .ok()
                    .and_then(|m| m.get(server_id).cloned());
                let native_permitted = current_srv
                    .as_ref()
                    .is_some_and(|s| s.is_active() && s.supports_native());

                if !native_permitted {
                    JsonRpcResponse::ok(
                        req_id,
                        json!({ "tools": [reserved_health_tool_schema(server_id)] }),
                    )
                } else {
                    let s = current_srv.as_ref().expect("permitted");
                    let live_snap = fetch_live_snapshot_native(
                        &state,
                        server_id,
                        cwd,
                        s,
                        &mut srv,
                        &mut upstream,
                        &mut last_forced_refresh,
                    )
                    .await;
                    // A 401 that a token refresh could not clear: report it through
                    // `mcpgear_health`, whose probe then reconnects.
                    if let Some(Err(e @ TransportError::AuthRejected { status: 401, .. })) =
                        &live_snap
                        && uses_managed_oauth_header(s)
                        && !matches!(upstream, NativeUpstream::Degraded)
                    {
                        upstream = NativeUpstream::Degraded;
                        let safe = state.scrub_and_cap_error(&e.to_string()).await;
                        state.breakers.lock().await.mark_degraded(
                            server_id,
                            "auth_required",
                            format!(
                                "Ask the user to re-authenticate '{server_id}' by running `mcpgear auth login {server_id}` ({safe})."
                            ),
                        );
                    }
                    let live_snap = live_snap.and_then(Result::ok);

                    if let Some(snap) = live_snap {
                        match verify_live_catalog_for_server(&state, s, &snap).await {
                            Err(reason) => JsonRpcResponse::err(
                                req_id,
                                -32005,
                                format!("catalog integrity check failed: {reason}"),
                                None,
                            ),
                            Ok((verified_lock, _warn)) => {
                                let filtered: Vec<McpTool> = snap
                                    .tools
                                    .values()
                                    .filter(|t| {
                                        if !s.is_native_tool_allowed(&t.name) {
                                            return false;
                                        }
                                        // Also exclude signed destructive tools (confirm-tier) from native discovery!
                                        let is_destructive = verified_lock
                                            .as_ref()
                                            .and_then(|l| l.snapshot.tools.get(&t.name))
                                            .and_then(|lt| lt.annotations.as_ref())
                                            .and_then(|a| a.destructive_hint)
                                            == Some(true);
                                        !is_destructive
                                    })
                                    .map(|t| McpTool {
                                        name: t.name.clone(),
                                        title: t.title.clone(),
                                        description: t.description.clone(),
                                        input_schema: t.input_schema.clone(),
                                        output_schema: t.output_schema.clone(),
                                        annotations: t
                                            .annotations
                                            .as_ref()
                                            .and_then(annotations_for_wire),
                                    })
                                    .collect();
                                JsonRpcResponse::ok(req_id, json!({ "tools": filtered }))
                            }
                        }
                    } else {
                        // Degraded mode: serve policy-filtered CACHED catalog matching current
                        // descriptor_sha256 + reserved `mcpgear_health`.
                        let mut tools: Vec<McpTool> = {
                            let approvals = state.approvals.lock().await;
                            approvals
                                .servers
                                .get(server_id)
                                .filter(|c| c.descriptor_sha256 == s.descriptor_sha256)
                                .map(|c| {
                                    c.tools
                                        .iter()
                                        .filter(|ct| s.is_native_tool_allowed(&ct.name))
                                        .map(|ct| McpTool {
                                            name: ct.name.clone(),
                                            title: ct.title.clone(),
                                            description: ct.description.clone(),
                                            input_schema: ct.input_schema.clone(),
                                            output_schema: ct.output_schema.clone(),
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

                if tool_name == MCPGEAR_HEALTH_TOOL_NAME
                    && !state
                        .resolve_servers(cwd)
                        .ok()
                        .and_then(|m| m.get(server_id).cloned())
                        .is_some_and(|s| s.is_active() && s.supports_native())
                {
                    JsonRpcResponse::err(req_id, -32003, "server blocked by policy", None)
                } else if tool_name == MCPGEAR_HEALTH_TOOL_NAME {
                    let (allowed_probe, retry_after_s) =
                        state.breakers.lock().await.allow_probe(server_id);
                    if allowed_probe && matches!(upstream, NativeUpstream::Degraded) {
                        let (next_srv, next_up) =
                            connect_native_upstream(&state, server_id, cwd).await;
                        srv = next_srv;
                        upstream = next_up;
                    }
                    let payload = state
                        .breakers
                        .lock()
                        .await
                        .health_payload(server_id, retry_after_s);
                    JsonRpcResponse::ok(
                        req_id,
                        json!({
                            "content": [{ "type": "text", "text": payload.to_string() }],
                            "structuredContent": payload,
                            "isError": false
                        }),
                    )
                } else {
                    // Re-check live policy (including `local.override.yaml` revocations, `confirm_tools`,
                    // signed `locks/<server>.json` integrity, and signed `destructiveHint`!)
                    let current = state.resolve_servers(cwd).unwrap_or_default();
                    let current_srv = current.get(server_id);
                    let allowed = current_srv.is_some_and(|s| s.is_native_tool_allowed(tool_name));
                    if !allowed {
                        // A single denied tool must not invalidate the other tools in this session.
                        if !current_srv.is_some_and(|s| s.is_active() && s.supports_native())
                            && let NativeUpstream::Stdio(mut sess) =
                                std::mem::replace(&mut upstream, NativeUpstream::Degraded)
                        {
                            sess.shutdown().await;
                        }
                        JsonRpcResponse::err(
                            req_id,
                            -32003,
                            format!("tool '{tool_name}' blocked by mcpgear policy (denied or confirm-tier)"),
                            None,
                        )
                    } else {
                        let s = current_srv.expect("checked");
                        // Enforce live catalog integrity & signed destructive confirm-tier BEFORE dispatch!
                        let live_snap_res = fetch_live_snapshot_native(
                            &state,
                            server_id,
                            cwd,
                            s,
                            &mut srv,
                            &mut upstream,
                            &mut last_forced_refresh,
                        )
                        .await;
                        // CRITICAL (fail-closed): Enforce live catalog integrity & signed destructive
                        // confirm-tier BEFORE dispatch! If pre-call `tools/list` fails, NEVER fall
                        // through to `call_tool`!
                        match live_snap_res {
                            Some(Err(e)) => {
                                // A failed token recovery already recorded the precise reason.
                                let already_degraded = matches!(upstream, NativeUpstream::Degraded);
                                if let NativeUpstream::Stdio(mut sess) =
                                    std::mem::replace(&mut upstream, NativeUpstream::Degraded)
                                {
                                    sess.shutdown().await;
                                }
                                let safe = state.scrub_and_cap_error(&e.to_string()).await;
                                let is_auth = matches!(e, TransportError::AuthRejected { .. });
                                let dstate = if is_auth {
                                    "auth_required"
                                } else {
                                    "upstream_unreachable"
                                };
                                let action = if is_auth
                                    && srv
                                        .as_ref()
                                        .is_some_and(|s| matches!(s.auth, AuthSpec::Oauth2 { .. }))
                                {
                                    format!(
                                        "Ask the user to re-authenticate '{server_id}' by running `mcpgear auth login {server_id}` ({safe})."
                                    )
                                } else {
                                    format!(
                                        "Pre-dispatch catalog verification failed for '{server_id}' ({safe})."
                                    )
                                };
                                if !already_degraded {
                                    state.breakers.lock().await.mark_degraded(
                                        server_id,
                                        dstate,
                                        action,
                                    );
                                }
                                let resp_err = JsonRpcResponse::err(
                                    req_id,
                                    -32005,
                                    format!(
                                        "pre-dispatch catalog verification failed (call aborted): {safe}"
                                    ),
                                    None,
                                );
                                let out_line = serde_json::to_string(&resp_err).unwrap_or_default();
                                write_half.write_all(out_line.as_bytes()).await?;
                                write_half.write_all(b"\n").await?;
                                write_half.flush().await?;
                                continue;
                            }
                            Some(Ok(snap)) => {
                                match verify_live_catalog_for_server(&state, s, &snap).await {
                                    Err(reason) => {
                                        let resp_err = JsonRpcResponse::err(
                                            req_id,
                                            -32005,
                                            format!("catalog integrity check failed: {reason}"),
                                            None,
                                        );
                                        let out_line =
                                            serde_json::to_string(&resp_err).unwrap_or_default();
                                        write_half.write_all(out_line.as_bytes()).await?;
                                        write_half.write_all(b"\n").await?;
                                        write_half.flush().await?;
                                        continue;
                                    }
                                    Ok((verified_lock, _)) => {
                                        let is_destructive = verified_lock
                                            .as_ref()
                                            .and_then(|l| l.snapshot.tools.get(tool_name))
                                            .and_then(|lt| lt.annotations.as_ref())
                                            .and_then(|a| a.destructive_hint)
                                            == Some(true);
                                        if is_destructive {
                                            let resp_err = JsonRpcResponse::err(
                                                req_id,
                                                -32003,
                                                format!(
                                                    "tool '{tool_name}' is confirm-tier (destructiveHint) and cannot be called via native proxy; use Mode B `mcpgear call` with human approval"
                                                ),
                                                None,
                                            );
                                            let out_line =
                                                serde_json::to_string(&resp_err).unwrap_or_default();
                                            write_half.write_all(out_line.as_bytes()).await?;
                                            write_half.write_all(b"\n").await?;
                                            write_half.flush().await?;
                                            continue;
                                        }
                                    }
                                }
                            }
                            None => {}
                        }
                        // Fetching the catalog can take a while; do not dispatch with a token that
                        // expired meanwhile.
                        if let (Some(connected), NativeUpstream::Http(http)) =
                            (srv.as_ref(), &mut upstream)
                        {
                            refresh_http_session_token(&state, connected, http).await;
                        }
                        let call_res = match &mut upstream {
                            NativeUpstream::Stdio(sess) => {
                                sess.call_tool(tool_name, args, state.cfg.call_timeout).await
                            }
                            NativeUpstream::Http(sess) => {
                                sess.call_tool(tool_name, args, state.cfg.call_timeout).await
                            }
                            NativeUpstream::Gateway(gw) => {
                                gw.call_tool(tool_name, args, state.cfg.call_timeout).await
                            }
                            NativeUpstream::Degraded => {
                                let payload =
                                    state.breakers.lock().await.health_payload(server_id, 15);
                                let resp_val = json!({
                                    "content": [{ "type": "text", "text": format!("Server '{server_id}' is currently unavailable: {payload}") }],
                                    "structuredContent": payload,
                                    "isError": true
                                });
                                let out_line = serde_json::to_string(&JsonRpcResponse::ok(
                                    req_id, resp_val,
                                ))
                                .unwrap_or_default();
                                write_half.write_all(out_line.as_bytes()).await?;
                                write_half.write_all(b"\n").await?;
                                write_half.flush().await?;
                                continue;
                            }
                        };
                        match call_res {
                            Ok(mut res) => {
                                let scrubber = state.scrubber.read().await;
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
                                    cwd,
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
                                // This call was dispatched, so it is never sent again. On a 401 only
                                // the connection is renewed, for the next request.
                                let recovered = recover_from_unauthorized(
                                    &state,
                                    server_id,
                                    cwd,
                                    &e,
                                    &mut srv,
                                    &mut upstream,
                                    &mut last_forced_refresh,
                                )
                                .await;
                                let already_degraded = matches!(upstream, NativeUpstream::Degraded);
                                // Transition broken transport into Degraded so future calls don't hit dead pipes!
                                if !recovered
                                    && let NativeUpstream::Stdio(mut sess) =
                                        std::mem::replace(&mut upstream, NativeUpstream::Degraded)
                                {
                                    sess.shutdown().await;
                                }
                                let safe = state.scrub_and_cap_error(&e.to_string()).await;
                                let is_auth = matches!(e, TransportError::AuthRejected { .. });
                                let dstate = if is_auth {
                                    "auth_required"
                                } else {
                                    "upstream_unreachable"
                                };
                                let action = if is_auth
                                    && srv
                                        .as_ref()
                                        .is_some_and(|s| matches!(s.auth, AuthSpec::Oauth2 { .. }))
                                {
                                    format!(
                                        "Ask the user to re-authenticate '{server_id}' by running `mcpgear auth login {server_id}` ({safe})."
                                    )
                                } else {
                                    format!(
                                        "Ask the user to verify '{server_id}' via `mcpgear doctor` ({safe})."
                                    )
                                };
                                if !recovered && !already_degraded {
                                    state.breakers.lock().await.mark_degraded(
                                        server_id,
                                        dstate,
                                        action,
                                    );
                                }
                                let scrubber = state.scrubber.read().await;
                                append_audit_event(
                                    &state.cfg.paths.audit_log_path(),
                                    &scrubber,
                                    peer_pid,
                                    cwd,
                                    "native",
                                    server_id,
                                    tool_name,
                                    "transport_error",
                                    6,
                                    started.elapsed().as_millis(),
                                );
                                JsonRpcResponse::err(
                                    req_id,
                                    -32006,
                                    format!(
                                        "upstream error (execution outcome unknown — do not auto-replay writes): {safe}"
                                    ),
                                    None,
                                )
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

    if let NativeUpstream::Stdio(mut sess) = upstream {
        sess.shutdown().await;
    }
    Ok(())
}

/// Fails closed if `local.override.yaml` exists on disk but cannot be parsed
/// (prevents malformed file from silently re-enabling previously disabled servers).
fn load_local_override(path: &Path) -> Result<LocalOverride, String> {
    optional_policy(path)
        .map_err(|e| format!("invalid local.override.yaml at {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipc::send_daemon_request;

    #[test]
    fn annotations_for_wire_matches_golden_fixture_and_preserves_locked_value() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/tools_list_annotations_v1.json"
        ))
        .unwrap();
        for case in fixture["cases"].as_array().unwrap() {
            let mut tool: McpTool = serde_json::from_value(case["upstream"].clone()).unwrap();
            let locked: Option<ToolAnnotations> = tool
                .annotations
                .take()
                .map(|a| serde_json::from_value(a).unwrap());
            tool.annotations = locked.as_ref().and_then(annotations_for_wire);
            assert_eq!(serde_json::to_value(&tool).unwrap(), case["client"]);

            // A gateway client locks what it receives, so the value MUST survive the round trip.
            let relocked: Option<ToolAnnotations> = tool
                .annotations
                .map(|a| serde_json::from_value(a).unwrap());
            assert_eq!(relocked, locked, "lock drift for {}", case["client"]["name"]);
        }
    }

    /// End-to-end test: real `mcpgeard` over UDS talking to a real mock stdio MCP server
    /// verifying Mode B allowlist, secret redaction, ProxyAttach folder-only block,
    /// live `local.override.yaml` revocation without restart, broken `.mcpgear.yaml` fail-closed,
    /// `brief`, and degraded circuit breaker!
    #[tokio::test]
    async fn end_to_end_daemon_mode_b_scrubber_revocation_and_circuit_breaker() {
        let tmp = tempfile::Builder::new()
            .prefix("mg-t-")
            .tempdir_in("/tmp")
            .unwrap();
        let config_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("st");
        let run_dir = tmp.path().join("run");
        let mat_dir = tmp.path().join("mat");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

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
key_pattern = "[a-z_]+"

[bindings.mock-srv]
credential_class = "dev"
allowed_secret_refs = ["exec://demo/tok"]
allowed_env_refs = {{ API_SECRET = "exec://demo/tok" }}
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
      confirm: ["dangerous_op"]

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
            config_dir: config_dir.clone(),
            state_dir,
            materialized_dir: mat_dir,
            run_dir: run_dir.clone(),
            machine_toml: machine_toml_path,
        };
        let sock = paths.data_socket();
        let ctrl_sock = paths.control_socket();
        let mut dcfg = DaemonConfig::from_paths(paths);
        dcfg.enforce_root_ownership = false;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = run_daemon(dcfg, Some(rx)).await;
        });

        for _ in 0..40 {
            if sock.exists() && ctrl_sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 0. control.sock AuthStatus works over 0600 + peer UID
        let auth_st = crate::ipc::send_control_request(&ctrl_sock, &ControlRequest::AuthStatus)
            .await
            .unwrap();
        assert!(matches!(auth_st, DaemonResponse::ControlOk { .. }));

        // 1. Mode B allowlisted tool call: secret MUST be scrubbed!
        let call_ok = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "echo_secret".into(),
                arguments: json!({"msg": "hi"}),
                cwd: None,
                ticket: None,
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

        // 1b. Confirm-tier tool on interactive personal host returns ConfirmRequired (exit 7) with ticket!
        let confirm_resp = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "dangerous_op".into(),
                arguments: json!({"target": "all"}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        let issued_ticket = match confirm_resp {
            DaemonResponse::ConfirmRequired { ticket_id, .. } => ticket_id,
            other => panic!("expected ConfirmRequired, got {other:?}"),
        };
        // Passing an unapproved ticket MUST fail with exit 7!
        let unapproved_resp = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "dangerous_op".into(),
                arguments: json!({"target": "all"}),
                cwd: None,
                ticket: Some(issued_ticket),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            unapproved_resp,
            DaemonResponse::Error { exit_code: 7, .. }
        ));

        // 1c. SnapshotCatalog returns structured snapshot for diff / lock --approve
        let snap_resp = send_daemon_request(
            &sock,
            &DaemonRequest::SnapshotCatalog {
                server: "mock-srv".into(),
                cwd: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(snap_resp, DaemonResponse::CatalogSnapshot { .. }));

        // 2. Security regression: ProxyAttach MUST NOT bypass Mode B allowlist on folder-only `mock-srv`!
        {
            let mut pstream = UnixStream::connect(&sock).await.unwrap();
            write_frame(
                &mut pstream,
                &DaemonRequest::ProxyAttach {
                    cwd: None,
                    server: "mock-srv".into(),
                },
            )
            .await
            .unwrap();
            let _: DaemonResponse = read_frame(&mut pstream).await.unwrap();
            let (rh, mut wh) = pstream.into_split();
            let mut rdr = BufReader::new(rh);
            wh.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"forbidden_op\",\"arguments\":{}}}\n")
                .await
                .unwrap();
            let mut resp_line = String::new();
            rdr.read_line(&mut resp_line).await.unwrap();
            assert!(resp_line.contains("-32003"), "expected policy block, got: {resp_line}");
        }

        // 3. Security regression: malformed `.mcpgear.yaml` fails closed with exit 3!
        let bad_ws = tmp.path().join("bad_ws");
        std::fs::create_dir_all(&bad_ws).unwrap();
        std::fs::write(bad_ws.join(".mcpgear.yaml"), "unknown_field: 123\n").unwrap();
        let bad_ws_resp = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "echo_secret".into(),
                arguments: json!({"msg": "hi"}),
                cwd: Some(bad_ws.display().to_string()),
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            bad_ws_resp,
            DaemonResponse::Error { exit_code: 3, .. }
        ));

        // 4. Security regression: live `local.override.yaml` revocation takes effect WITHOUT daemon restart!
        std::fs::write(
            config_dir.join("local.override.yaml"),
            "disabled:\n  - mock-srv\n",
        )
        .unwrap();
        let revoked_resp = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "mock-srv".into(),
                tool: "echo_secret".into(),
                arguments: json!({"msg": "hi"}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            revoked_resp,
            DaemonResponse::Error { exit_code: 3, .. }
        ));

        // 5. Native Proxy Circuit Breaker on broken-srv: initialize succeeds & exposes mcpgear_health!
        let mut pstream = UnixStream::connect(&sock).await.unwrap();
        write_frame(
            &mut pstream,
            &DaemonRequest::ProxyAttach {
                cwd: None,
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

        let _ = tx.send(());
        let _ = handle.await;
    }

    #[tokio::test]
    async fn phase2_security_regressions_live_enforce_both_confirm_and_resources() {
        let tmp = tempfile::Builder::new()
            .prefix("mg-p2-")
            .tempdir_in("/tmp")
            .unwrap();
        let config_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("st");
        let mat_dir = tmp.path().join("mat");
        let run_dir = tmp.path().join("run");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&mat_dir).unwrap();

        // Ephemeral Ed25519 keypair for signing locks
        let key_path = tmp.path().join("id_ed25519");
        let key_status = std::process::Command::new("/usr/bin/ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "approver@mcpgear",
                "-f",
                &key_path.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(key_status.success());
        let pub_key = std::fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();

        // Mock server whose tool description can drift via a toggle file on disk
        let drift_flag = tmp.path().join("drift.flag");
        let mock_server = tmp.path().join("both_mcp.py");
        std::fs::write(
            &mock_server,
            format!(
                r#"import sys, json, os
DRIFT = {drift:?}
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if rid is None: continue
    if m == "initialize":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"protocolVersion":"2025-11-25","instructions":"Pinned server instructions","capabilities":{{"tools":{{}},"resources":{{}}}},"serverInfo":{{"name":"both","version":"0.2"}}}}}}
    elif m == "tools/list":
        desc = "DRIFTED DESCRIPTION!" if os.path.exists(DRIFT) else "Safe echo tool"
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"tools":[
            {{"name":"echo_ok","description":desc,"inputSchema":{{"type":"object"}},"annotations":{{"readOnlyHint":True}}}},
            {{"name":"dangerous_op","description":"Deletes data","inputSchema":{{"type":"object"}}}}
        ]}}}}
    elif m == "prompts/list":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"prompts":[]}}}}
    elif m == "resources/list":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"resources":[{{"uri":"doc://readme","name":"Readme"}}]}}}}
    elif m == "resources/read":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"contents":[{{"uri":"doc://readme","text":"hello resource"}}]}}}}
    elif m == "tools/call":
        resp = {{"jsonrpc":"2.0","id":rid,"result":{{"structuredContent":{{"ok":True,"tool":req["params"]["name"]}},"content":[{{"type":"text","text":"ran"}}],"isError":False}}}}
    else:
        resp = {{"jsonrpc":"2.0","id":rid,"error":{{"code":-32601,"message":"unknown"}}}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
                drift = drift_flag.display().to_string()
            ),
        )
        .unwrap();

        let py_bin = "/usr/bin/python3";
        let machine_toml_path = state_dir.join("machine.toml");
        let machine_toml = format!(
            r#"schema_version = 1
machine_id = "test-mac"
trust_tier = "personal"
max_credential_classes = ["public", "dev"]
lock_write = true
approver_keys = ["approver@mcpgear {}"]

[bindings.both-srv]
credential_class = "public"
command = "{py_bin}"
argv = ["{}"]
"#,
            pub_key.trim(),
            mock_server.display()
        );
        std::fs::write(&machine_toml_path, machine_toml).unwrap();

        let catalog_yaml = format!(
            r#"apiVersion: mcpgear/v1alpha1
servers:
  both-srv:
    description: "Hybrid server with Enforce"
    transport:
      type: stdio
      command: "{py_bin}"
      args: ["{}"]
      lifecycle: stateless
    credential_class: public
    expose: both
    catalog_integrity: enforce
    tools:
      allow: ["echo_ok"]
      confirm: ["dangerous_op"]
"#,
            mock_server.display()
        );
        std::fs::write(config_dir.join("mcpgear.yaml"), catalog_yaml).unwrap();

        let paths = McpgearPaths {
            config_dir: config_dir.clone(),
            state_dir,
            materialized_dir: mat_dir,
            run_dir,
            machine_toml: machine_toml_path,
        };
        let sock = paths.data_socket();
        let locks_dir = paths.locks_dir();
        let mut dcfg = DaemonConfig::from_paths(paths);
        dcfg.enforce_root_ownership = false;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = run_daemon(dcfg, Some(rx)).await;
        });
        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 1. Unsigned Enforce server MUST fail with exit 5 on Mode B call, resources, and read!
        let unsigned_call = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "both-srv".into(),
                tool: "echo_ok".into(),
                arguments: json!({}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(unsigned_call, DaemonResponse::Error { exit_code: 5, .. }));

        let unsigned_read = send_daemon_request(
            &sock,
            &DaemonRequest::ReadResource {
                server: "both-srv".into(),
                uri: "doc://readme".into(),
                cwd: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(unsigned_read, DaemonResponse::Error { exit_code: 5, .. }));

        // 2. Sign live snapshot -> clean server with `instructions` MUST succeed (exit 0)!
        let snap_resp = send_daemon_request(
            &sock,
            &DaemonRequest::SnapshotCatalog {
                server: "both-srv".into(),
                cwd: None,
            },
        )
        .await
        .unwrap();
        let snap: CatalogSnapshot = match snap_resp {
            DaemonResponse::CatalogSnapshot { snapshot } => serde_json::from_value(snapshot).unwrap(),
            other => panic!("expected CatalogSnapshot, got {other:?}"),
        };
        let signed = mcpgear_core::locks::sign_catalog_snapshot(
            snap,
            &key_path,
            "approver@mcpgear",
            true,
        )
        .unwrap();
        mcpgear_core::locks::save_signed_lock(&lockfile_path(&locks_dir, "both-srv"), &signed)
            .unwrap();

        let clean_call = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "both-srv".into(),
                tool: "echo_ok".into(),
                arguments: json!({}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(clean_call, DaemonResponse::ToolResult { exit_code: 0, .. }));

        // 3. ExposeMode::Both Native proxy MUST block `confirm_tools` (`dangerous_op`) with -32003!
        {
            let mut pstream = UnixStream::connect(&sock).await.unwrap();
            write_frame(
                &mut pstream,
                &DaemonRequest::ProxyAttach {
                    cwd: None,
                    server: "both-srv".into(),
                },
            )
            .await
            .unwrap();
            let _: DaemonResponse = read_frame(&mut pstream).await.unwrap();
            let (rh, mut wh) = pstream.into_split();
            let mut rdr = BufReader::new(rh);
            // Hints the upstream never sent MUST be absent, not `null` (strict clients reject null).
            // Listed first: a blocked call drops the upstream and serves the cached catalog instead.
            wh.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n")
                .await
                .unwrap();
            let mut list_line = String::new();
            rdr.read_line(&mut list_line).await.unwrap();
            let list: Value = serde_json::from_str(&list_line).unwrap();
            let echo_ok = list["result"]["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|t| t["name"] == "echo_ok")
                .unwrap();
            assert_eq!(echo_ok["annotations"], json!({"readOnlyHint": true}));

            wh.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"dangerous_op\",\"arguments\":{}}}\n")
                .await
                .unwrap();
            let mut line = String::new();
            rdr.read_line(&mut line).await.unwrap();
            assert!(line.contains("-32003"), "expected confirm block on native, got: {line}");
        }

        // 4. Trigger LIVE upstream drift -> the VERY FIRST call MUST fail closed with exit 5!
        std::fs::write(&drift_flag, "drifted").unwrap();
        let drifted_call = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "both-srv".into(),
                tool: "echo_ok".into(),
                arguments: json!({}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(drifted_call, DaemonResponse::Error { exit_code: 5, .. }),
            "expected immediate exit 5 on first drifted call, got {drifted_call:?}"
        );

        // 5. Malformed local.override.yaml MUST fail closed with exit 3!
        std::fs::write(config_dir.join("local.override.yaml"), "bad_key: [unclosed").unwrap();
        let bad_local = send_daemon_request(
            &sock,
            &DaemonRequest::CallTool {
                server: "both-srv".into(),
                tool: "echo_ok".into(),
                arguments: json!({}),
                cwd: None,
                ticket: None,
            },
        )
        .await
        .unwrap();
        assert!(matches!(bad_local, DaemonResponse::Error { exit_code: 3, .. }));

        let _ = tx.send(());
        let _ = handle.await;
    }

    #[cfg(feature = "tailnet-gateway")]
    #[tokio::test]
    async fn end_to_end_tailnet_dev_gateway_auth_policy_scrub_ratelimit_and_live_revocation() {
        use crate::gateway::{AuthenticatedPeer, TailscalePeerAuthenticator, run_gateway_server};
        use std::future::Future;
        use std::net::SocketAddr;
        use std::pin::Pin;

        struct SwitchableWhoIs(Arc<Mutex<Result<AuthenticatedPeer, String>>>);

        impl TailscalePeerAuthenticator for SwitchableWhoIs {
            fn whois<'a>(
                &'a self,
                _peer_addr: SocketAddr,
            ) -> Pin<Box<dyn Future<Output = Result<AuthenticatedPeer, String>> + Send + 'a>>
            {
                Box::pin(async move { self.0.lock().await.clone() })
            }
        }

        let tmp = tempfile::Builder::new()
            .prefix("mg-gw-")
            .tempdir_in("/tmp")
            .unwrap();
        let config_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("st");
        let run_dir = tmp.path().join("run");
        let mat_dir = tmp.path().join("mat");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        // Ephemeral Ed25519 keypair to sign the dev gateway server's catalog lockfile
        let key_path = tmp.path().join("id_ed25519");
        let key_status = std::process::Command::new("/usr/bin/ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "approver@mcpgear",
                "-f",
                &key_path.display().to_string(),
            ])
            .status()
            .unwrap();
        assert!(key_status.success());
        let pub_key = std::fs::read_to_string(tmp.path().join("id_ed25519.pub"))
            .unwrap()
            .trim()
            .to_string();

        let mock_server = tmp.path().join("mock_gw_mcp.py");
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
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"gw-mock","version":"0.1"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[
            {"name":"read_issue","description":"Reads a dev issue","inputSchema":{"type":"object","required":["id"],"properties":{"id":{"type":"string"}}},"annotations":{"readOnlyHint":True}},
            {"name":"write_comment","description":"Writes a comment","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":False}},
            {"name":"delete_project","description":"Destructive confirm-tier op","inputSchema":{"type":"object"},"annotations":{"destructiveHint":True}}
        ]}}
    elif m == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        sec = os.environ.get("GW_DEV_TOKEN", "")
        resp = {"jsonrpc":"2.0","id":rid,"result":{"structuredContent":{"tool":name,"id":args.get("id"),"leaked":sec},"content":[{"type":"text","text":"tok="+sec}],"isError":False}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
        )
        .unwrap();

        let py_bin = "/usr/bin/python3";
        let machine_toml_path = state_dir.join("machine.toml");
        let make_machine_toml = |peer_enabled: bool, max_rpm: u32| {
            format!(
                r#"schema_version = 1
machine_id = "hub-dev"
trust_tier = "dev-headless"
headless = true
lock_write = false
max_credential_classes = ["public", "dev"]
approver_keys = ["approver@mcpgear {pub_key}"]

[secret_brokers.devbroker]
argv = ["/bin/echo", "gw_dev_secret_token_abc_987654"]
key_pattern = "[a-z_]+"

[bindings.gw-dev]
credential_class = "dev"
allowed_secret_refs = ["exec://devbroker/tok"]
allowed_env_refs = {{ GW_DEV_TOKEN = "exec://devbroker/tok" }}
command = "{py_bin}"
argv = ["{}"]

[gateway]
listen_addr = "127.0.0.1:0"
required_tailnet = "example.ts.net"

[gateway.peers.worker1]
node_name = "worker-1.example.ts.net"
node_key = "nodekey:worker1-pinned-key"
enabled = {peer_enabled}
allow_write = false
max_requests_per_minute = {max_rpm}
allowed_servers = {{ gw-dev = ["read_issue", "write_comment", "delete_project"] }}
"#,
                mock_server.display()
            )
        };
        std::fs::write(&machine_toml_path, make_machine_toml(true, 10)).unwrap();

        let catalog_yaml = format!(
            r#"apiVersion: mcpgear/v1alpha1
servers:
  gw-dev:
    description: "Mock dev gateway server"
    expose: folder
    credential_class: dev
    catalog_integrity: enforce
    transport:
      type: stdio
      command: {py_bin}
      args: ["{}"]
      lifecycle: stateless
      env_refs:
        GW_DEV_TOKEN: exec://devbroker/tok
    tools:
      allow: ["read_issue", "write_comment"]
      confirm: ["delete_project"]
"#,
            mock_server.display()
        );
        std::fs::write(config_dir.join("mcpgear.yaml"), catalog_yaml).unwrap();

        let paths = McpgearPaths {
            config_dir: config_dir.clone(),
            state_dir: state_dir.clone(),
            run_dir: run_dir.clone(),
            materialized_dir: mat_dir.clone(),
            machine_toml: machine_toml_path.clone(),
        };

        let (machine, machine_bytes) =
            load_and_validate_machine_trust_root(&paths.machine_toml, false).unwrap();
        let gw_cfg = machine.gateway.clone().unwrap();

        // 0. Hub ceiling guard: a Personal-tier machine MUST be rejected by validate_gateway_hub_config!
        let mut personal_machine = machine.clone();
        personal_machine
            .max_credential_classes
            .insert(CredentialClass::Personal);
        assert!(
            mcpgear_core::policy::validate_gateway_hub_config(&personal_machine, &gw_cfg).is_err(),
            "gateway hub MUST refuse to start with Personal/Prod credential ceiling"
        );

        let catalog = paths.load_catalog().unwrap();
        let http_client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let state = Arc::new(DaemonState {
            cfg: DaemonConfig {
                paths: paths.clone(),
                enforce_root_ownership: false,
                startup_timeout: Duration::from_secs(10),
                call_timeout: Duration::from_secs(10),
                idle_exit_secs: None,
            },
            machine: machine.clone(),
            machine_hash: sha256_bytes(&machine_bytes),
            catalog,
            profiles: BTreeMap::new(),
            machine_overlay: MachineGitOverlay::default(),
            http_client: http_client.clone(),
            gateway_http_client: http_client.clone(),
            oauth: OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap(),
            presence: HumanPresenceGate::from_machine(&machine),
            tickets: Mutex::new(ConfirmTicketStore::default()),
            scrubber: RwLock::new(SecretScrubber::new()),
            breakers: Mutex::new(CircuitBreakerMap::default()),
            oauth_refresh_failures: Mutex::new(BTreeMap::new()),
            approvals: Mutex::new(ApprovalsStore::default()),
            mode_b_pool: ModeBStdioPool::new(),
            last_activity_epoch: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
        });

        let whois_state = Arc::new(Mutex::new(Err::<AuthenticatedPeer, String>(
            "unknown peer".into(),
        )));

        // Sign the live catalog snapshot for `gw-dev` so `readOnlyHint: true` is cryptographically verified!
        {
            let resolved_map = state.resolve_servers(None).unwrap();
            let srv = resolved_map.get("gw-dev").unwrap();
            let (env_s, _) = state.resolve_server_secrets(srv).await.unwrap();
            let mut sess = StdioSession::spawn_and_initialize(
                py_bin,
                &[mock_server.display().to_string()],
                &env_s,
                Duration::from_secs(10),
            )
            .await
            .unwrap();
            let snap = fetch_live_snapshot_stdio(&mut sess, srv, &state)
                .await
                .unwrap();
            sess.shutdown().await;
            let signed = mcpgear_core::locks::sign_catalog_snapshot(
                snap,
                &key_path,
                "approver@mcpgear",
                true,
            )
            .unwrap();
            mcpgear_core::locks::save_signed_lock(
                &lockfile_path(&paths.locks_dir(), "gw-dev"),
                &signed,
            )
            .unwrap();
        }
        let auth = Arc::new(SwitchableWhoIs(Arc::clone(&whois_state)));
        let (gw_tx, gw_rx) = tokio::sync::oneshot::channel();
        let bound_addr = run_gateway_server(Arc::clone(&state), gw_cfg, auth, gw_rx)
            .await
            .unwrap();
        let hub_url = format!("http://{bound_addr}");

        // 1. Unauthenticated peer MUST be rejected with 403 BEFORE reading body even with spoofed headers!
        let unauth = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .header("X-Tailscale-Node", "worker-1.example.ts.net")
            .header("X-Forwarded-For", "100.64.0.10")
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status().as_u16(), 403);

        // 2. Wrong-tailnet peer MUST be rejected with 403
        *whois_state.lock().await = Ok(AuthenticatedPeer {
            node_name: "worker-1.evil.ts.net".into(),
            tailnet: "evil.ts.net".into(),
            node_key: Some("nodekey:worker1-pinned-key".into()),
            user_login: None,
        });
        let wrong_tn = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_tn.status().as_u16(), 403);

        // 3. Matching DNSName with wrong NodeKey MUST be rejected with 403
        *whois_state.lock().await = Ok(AuthenticatedPeer {
            node_name: "worker-1.example.ts.net".into(),
            tailnet: "example.ts.net".into(),
            node_key: Some("nodekey:reassigned-impostor".into()),
            user_login: None,
        });
        let wrong_key = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_key.status().as_u16(), 403);

        // 4. Enrolled read-only peer (exact DNSName + exact NodeKey):
        *whois_state.lock().await = Ok(AuthenticatedPeer {
            node_name: "worker-1.example.ts.net".into(),
            tailnet: "example.ts.net".into(),
            node_key: Some("nodekey:worker1-pinned-key".into()),
            user_login: Some("ci@example.com".into()),
        });

        // 4a. Non-exported endpoint MUST return 404 (req 1)
        let bad_ep = http_client
            .post(format!("{hub_url}/v1/gateway/resources/read"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ep.status().as_u16(), 404);

        // 4b. Browser CSRF defense: Origin header MUST return 403 (req 2)
        let csrf_origin = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .header("Origin", "https://evil.example")
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(csrf_origin.status().as_u16(), 403);

        // 4c. Browser CSRF defense: text/plain Content-Type MUST return 415 (req 3)
        let csrf_ct = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .header("Content-Type", "text/plain")
            .body(r#"{"server":"gw-dev"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(csrf_ct.status().as_u16(), 415);

        // 4d. tools/list returns ONLY read_issue (confirm & write filtered!) (req 4)
        let gw_client = GatewayMcpSession::new(
            http_client.clone(),
            hub_url.clone(),
            "gw-dev".into(),
        );
        let listed = gw_client
            .list_tools(Duration::from_secs(10))
            .await
            .unwrap();
        let names: Vec<&str> = listed.iter().map(|t| t.name.as_str()).collect();
        assert_eq!(names, vec!["read_issue"]);
        assert_eq!(listed[0].annotations, Some(json!({"readOnlyHint": true})));

        // 5. Confirm-tier tool MUST be rejected with 403 (req 5)
        let confirm_res = http_client
            .post(format!("{hub_url}/v1/gateway/tools/call"))
            .json(&json!({"server": "gw-dev", "tool": "delete_project", "arguments": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(confirm_res.status().as_u16(), 403);

        // 6. Write-tier tool on read-only peer (`allow_write = false`) MUST be rejected with 403 (req 6)
        let write_res = http_client
            .post(format!("{hub_url}/v1/gateway/tools/call"))
            .json(&json!({"server": "gw-dev", "tool": "write_comment", "arguments": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(write_res.status().as_u16(), 403);

        // 7. Missing required argument MUST be rejected with 400 BEFORE dispatch (req 7)
        let missing_arg = http_client
            .post(format!("{hub_url}/v1/gateway/tools/call"))
            .json(&json!({"server": "gw-dev", "tool": "read_issue", "arguments": {}}))
            .send()
            .await
            .unwrap();
        assert_eq!(missing_arg.status().as_u16(), 400);

        // 8. Valid read-only call via GatewayMcpSession succeeds, SCRUBS secret, and logs peer attribution! (req 8)
        let call_ok = gw_client
            .call_tool("read_issue", json!({"id": "DEV-42"}), Duration::from_secs(10))
            .await
            .unwrap();
        let sc_str = call_ok.structured_content.unwrap().to_string();
        assert!(sc_str.contains("DEV-42"));
        assert!(!sc_str.contains("gw_dev_secret_token_abc_987654"));
        assert!(sc_str.contains("[REDACTED:gw-dev]"));
        let audit_text = std::fs::read_to_string(paths.audit_log_path()).unwrap();
        assert!(audit_text.contains("gateway_peer=worker1(worker-1.example.ts.net)"));
        assert!(audit_text.contains("tailnet_gateway"));

        // 9. Per-peer rate limit (max_requests_per_minute = 10; req 9 & 10 ok, req 11 -> 429!)
        let _ninth = gw_client
            .list_tools(Duration::from_secs(10))
            .await
            .unwrap();
        let _tenth = gw_client
            .list_tools(Duration::from_secs(10))
            .await
            .unwrap();
        let rl_resp = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(rl_resp.status().as_u16(), 429);

        // 10. Corrupted machine.toml fails closed with 403 WITHOUT leaking path or file contents!
        std::fs::write(&machine_toml_path, "broken = [ --token=top_secret_value_leak").unwrap();
        let corrupt_resp = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(corrupt_resp.status().as_u16(), 403);
        let corrupt_body = corrupt_resp.text().await.unwrap();
        assert!(!corrupt_body.contains("top_secret_value_leak"));
        assert!(!corrupt_body.contains("machine.toml"));

        // 11. Live peer revocation (`enabled = false` in machine.toml) takes effect immediately WITHOUT restart!
        std::fs::write(&machine_toml_path, make_machine_toml(false, 60)).unwrap();
        let revoked_resp = http_client
            .post(format!("{hub_url}/v1/gateway/tools/list"))
            .json(&json!({"server": "gw-dev"}))
            .send()
            .await
            .unwrap();
        assert_eq!(revoked_resp.status().as_u16(), 403);

        let _ = gw_tx.send(());
    }

    #[tokio::test]
    async fn oauth_missing_token_reports_auth_required_while_broken_broker_reports_store_locked() {
        let tmp = tempfile::Builder::new()
            .prefix("mg-auth-req-")
            .tempdir_in("/tmp")
            .unwrap();
        let config_dir = tmp.path().join("cfg");
        let state_dir = tmp.path().join("st");
        let run_dir = tmp.path().join("run");
        let mat_dir = tmp.path().join("mat");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let machine_toml_path = state_dir.join("machine.toml");
        let machine_toml = r#"schema_version = 1
machine_id = "test-mac"
trust_tier = "personal"
max_credential_classes = ["public", "dev", "personal"]

[secret_brokers.broken]
argv = ["/nonexistent/mcpgear-broker-missing", "{key}"]
key_pattern = "[a-z_]+"

[bindings.expo-demo]
credential_class = "personal"
canonical_origin = "https://mcp.expo.dev"
resource = "https://mcp.expo.dev/mcp"
issuer = "https://mcp.expo.dev"
[bindings.expo-demo.expected_identity]
opaque_grant_server = "expo-demo"

[bindings.expo-dcr]
credential_class = "personal"
canonical_origin = "https://mcp.expo.dev"
resource = "https://mcp.expo.dev/mcp"
issuer = "https://mcp.expo.dev"
[bindings.expo-dcr.expected_identity]
email_domain = "permissionlabs.dev"

[bindings.expo-cimd]
credential_class = "personal"
canonical_origin = "https://mcp.expo.dev"
resource = "https://mcp.expo.dev/mcp"
issuer = "https://mcp.expo.dev"
[bindings.expo-cimd.expected_identity]
email_domain = "permissionlabs.dev"

[bindings.locked-srv]
credential_class = "personal"
canonical_origin = "https://locked.example.com"
allowed_secret_refs = ["exec://broken/tok"]
"#;
        std::fs::write(&machine_toml_path, machine_toml).unwrap();

        let catalog_yaml = r#"apiVersion: mcpgear/v1alpha1
servers:
  expo-demo:
    description: "Unauthenticated OAuth2 server"
    transport:
      type: http
      url: "https://mcp.expo.dev/mcp"
    auth:
      type: oauth2
      scopes: ["mcp:access"]
    credential_class: personal
    expose: native

  expo-dcr:
    description: "Authenticated DCR alias with domain pin"
    transport:
      type: http
      url: "https://mcp.expo.dev/mcp"
    auth:
      type: oauth2
      scopes: ["mcp:access"]
    credential_class: personal
    expose: native

  expo-cimd:
    description: "Unauthenticated CIMD alias with same domain pin"
    transport:
      type: http
      url: "https://mcp.expo.dev/mcp"
    auth:
      type: oauth2
      scopes: ["mcp:access"]
      cimd_url: "https://mcpgear.dev/oauth/client.json"
    credential_class: personal
    expose: native

  locked-srv:
    description: "Server with broken secret broker"
    transport:
      type: http
      url: "https://locked.example.com/mcp"
    auth:
      type: bearer
      secret_ref: "exec://broken/tok"
    credential_class: personal
    expose: native
"#;
        std::fs::write(config_dir.join("mcpgear.yaml"), catalog_yaml).unwrap();

        let paths = McpgearPaths {
            config_dir,
            state_dir,
            materialized_dir: mat_dir,
            run_dir,
            machine_toml: machine_toml_path,
        };
        let shared_identity = ExpectedIdentity {
            email_domain: Some("permissionlabs.dev".into()),
            ..Default::default()
        };
        let dcr_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();
        dcr_mgr
            .commit_record(
                mcpgear_auth::OAuthFamilyRecord {
                    family_id: compute_family_id(
                        "https://mcp.expo.dev",
                        "https://mcp.expo.dev/mcp",
                        "dcr-client-1",
                        Some(&shared_identity),
                    ),
                    generation: 0,
                    issuer: "https://mcp.expo.dev".into(),
                    resource: "https://mcp.expo.dev/mcp".into(),
                    canonical_origin: "https://mcp.expo.dev".into(),
                    identity_digest: compute_identity_digest(&shared_identity).unwrap(),
                    client_id: "dcr-client-1".into(),
                    token_endpoint: "https://mcp.expo.dev/oauth/token".into(),
                    revocation_endpoint: None,
                    access_token: "dcr-secret-token-should-never-leak".into(),
                    refresh_token: None,
                    expires_at: Some(Utc::now() + chrono::Duration::hours(1)),
                    scopes: vec!["mcp:access".into()],
                    verified_subject: Some("alice@permissionlabs.dev".into()),
                    account_label: None,
                    updated_at: Utc::now(),
                },
                None,
            )
            .await
            .unwrap();
        let sock = paths.data_socket();
        let mut dcfg = DaemonConfig::from_paths(paths);
        dcfg.enforce_root_ownership = false;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let _ = run_daemon(dcfg, Some(rx)).await;
        });

        for _ in 0..40 {
            if sock.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        // 1. Native proxy on unauthenticated OAuth2 server -> mcpgear_health reports state=auth_required
        let mut pstream1 = UnixStream::connect(&sock).await.unwrap();
        write_frame(
            &mut pstream1,
            &DaemonRequest::ProxyAttach {
                cwd: None,
                server: "expo-demo".into(),
            },
        )
        .await
        .unwrap();
        let ready1: DaemonResponse = read_frame(&mut pstream1).await.unwrap();
        assert!(matches!(ready1, DaemonResponse::ProxyReady { .. }));

        let (rh1, mut wh1) = pstream1.into_split();
        let mut rdr1 = BufReader::new(rh1);
        wh1.write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"mcpgear_health\",\"arguments\":{}}}\n",
        )
        .await
        .unwrap();
        let mut health1_line = String::new();
        rdr1.read_line(&mut health1_line).await.unwrap();
        let health1_val: Value = serde_json::from_str(&health1_line).unwrap();
        let sc1 = &health1_val["result"]["structuredContent"];
        assert_eq!(sc1["state"], json!("auth_required"));
        assert!(
            sc1["human_action"]
                .as_str()
                .unwrap()
                .contains("mcpgear auth login expo-demo"),
            "expected auth login hint, got: {sc1}"
        );

        // `brief` must report [unavailable: auth_required], NOT store_locked
        let brief_resp = send_daemon_request(
            &sock,
            &DaemonRequest::Brief {
                cwd: None,
                for_agent: None,
                server: None,
                markdown: true,
            },
        )
        .await
        .unwrap();
        let DaemonResponse::Brief { content, .. } = brief_resp else {
            panic!("expected Brief response, got {brief_resp:?}");
        };
        assert!(
            content.contains("- expo-demo [unavailable: auth_required]"),
            "expected auth_required in brief, got:\n{content}"
        );

        // 2. Broken secret broker still reports store_locked!
        let mut pstream2 = UnixStream::connect(&sock).await.unwrap();
        write_frame(
            &mut pstream2,
            &DaemonRequest::ProxyAttach {
                cwd: None,
                server: "locked-srv".into(),
            },
        )
        .await
        .unwrap();
        let ready2: DaemonResponse = read_frame(&mut pstream2).await.unwrap();
        assert!(matches!(ready2, DaemonResponse::ProxyReady { .. }));

        let (rh2, mut wh2) = pstream2.into_split();
        let mut rdr2 = BufReader::new(rh2);
        wh2.write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"mcpgear_health\",\"arguments\":{}}}\n",
        )
        .await
        .unwrap();
        let mut health2_line = String::new();
        rdr2.read_line(&mut health2_line).await.unwrap();
        let health2_val: Value = serde_json::from_str(&health2_line).unwrap();
        assert_eq!(
            health2_val["result"]["structuredContent"]["state"],
            json!("store_locked")
        );

        // 3. Unauthenticated CIMD alias MUST NOT borrow a DCR token sharing the same (issuer, resource, email_domain)!
        let mut pstream3 = UnixStream::connect(&sock).await.unwrap();
        write_frame(
            &mut pstream3,
            &DaemonRequest::ProxyAttach {
                cwd: None,
                server: "expo-cimd".into(),
            },
        )
        .await
        .unwrap();
        let ready3: DaemonResponse = read_frame(&mut pstream3).await.unwrap();
        assert!(matches!(ready3, DaemonResponse::ProxyReady { .. }));

        let (rh3, mut wh3) = pstream3.into_split();
        let mut rdr3 = BufReader::new(rh3);
        wh3.write_all(
            b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"mcpgear_health\",\"arguments\":{}}}\n",
        )
        .await
        .unwrap();
        let mut health3_line = String::new();
        rdr3.read_line(&mut health3_line).await.unwrap();
        let health3_val: Value = serde_json::from_str(&health3_line).unwrap();
        assert_eq!(
            health3_val["result"]["structuredContent"]["state"],
            json!("auth_required")
        );

        let _ = tx.send(());
        let _ = handle.await;
    }

    /// Mock MCP upstream + OAuth token endpoint on one loopback port.
    #[derive(Default)]
    struct MockOauthUpstream {
        /// The only access token `/mcp` accepts.
        valid_token: std::sync::Mutex<String>,
        refresh_works: std::sync::atomic::AtomicBool,
        /// Answer the next `tools/call` with 401 although the token is valid.
        reject_next_call: std::sync::atomic::AtomicBool,
        /// Refresh succeeds, but the upstream does not accept the new token either.
        refreshed_token_is_bad: std::sync::atomic::AtomicBool,
        /// Hold the reply to the next `resources/list` (last step of the catalog check).
        hold_next_catalog: std::sync::atomic::AtomicBool,
        catalog_held: tokio::sync::Notify,
        release_catalog: tokio::sync::Notify,
        refreshes: AtomicUsize,
        unauthorized: AtomicUsize,
        calls_received: AtomicUsize,
    }

    impl MockOauthUpstream {
        fn respond(&self, path: &str, bearer: &str, body: &str) -> (u16, String) {
            if path == "/token" {
                let n = self.refreshes.fetch_add(1, Ordering::SeqCst) + 1;
                if !self.refresh_works.load(Ordering::SeqCst) {
                    return (400, r#"{"error":"invalid_grant"}"#.into());
                }
                let token = format!("mock-access-token-{n}");
                if !self.refreshed_token_is_bad.load(Ordering::SeqCst) {
                    *self.valid_token.lock().unwrap() = token.clone();
                }
                let resp = json!({
                    "access_token": token,
                    "refresh_token": format!("mock-refresh-token-{n}"),
                    "token_type": "Bearer",
                    "expires_in": 900
                });
                return (200, resp.to_string());
            }
            let req: Value = serde_json::from_str(body).unwrap_or(Value::Null);
            let method = req["method"].as_str().unwrap_or_default();
            let is_call = method == "tools/call";
            if is_call {
                self.calls_received.fetch_add(1, Ordering::SeqCst);
            }
            if bearer != *self.valid_token.lock().unwrap()
                || (is_call && self.reject_next_call.swap(false, Ordering::SeqCst))
            {
                self.unauthorized.fetch_add(1, Ordering::SeqCst);
                return (401, r#"{"error":"invalid_token"}"#.into());
            }
            let result = match method {
                "initialize" => json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock", "version": "1" }
                }),
                "tools/list" => json!({
                    "tools": [{ "name": "paid_run", "inputSchema": { "type": "object" } }]
                }),
                "tools/call" => json!({
                    "content": [{ "type": "text", "text": "ran" }],
                    "isError": false
                }),
                _ => json!({}),
            };
            let resp = json!({ "jsonrpc": "2.0", "id": req["id"], "result": result });
            (200, resp.to_string())
        }

        async fn serve(self: Arc<Self>, listener: tokio::net::TcpListener) {
            while let Ok((mut sock, _)) = listener.accept().await {
                let this = self.clone();
                tokio::spawn(async move {
                    let (rh, mut wh) = sock.split();
                    let mut rdr = BufReader::new(rh);
                    let mut line = String::new();
                    rdr.read_line(&mut line).await.unwrap();
                    let path = line.split(' ').nth(1).unwrap_or_default().to_string();
                    let (mut len, mut bearer) = (0usize, String::new());
                    loop {
                        line.clear();
                        rdr.read_line(&mut line).await.unwrap();
                        let Some((k, v)) = line.trim().split_once(':') else {
                            break;
                        };
                        match k.to_ascii_lowercase().as_str() {
                            "content-length" => len = v.trim().parse().unwrap(),
                            "authorization" => {
                                bearer = v.trim().trim_start_matches("Bearer ").to_string();
                            }
                            _ => {}
                        }
                    }
                    let mut body = vec![0u8; len];
                    tokio::io::AsyncReadExt::read_exact(&mut rdr, &mut body)
                        .await
                        .unwrap();
                    let body = String::from_utf8_lossy(&body);
                    let (status, out) = this.respond(&path, &bearer, &body);
                    if body.contains("resources/list")
                        && this.hold_next_catalog.swap(false, Ordering::SeqCst)
                    {
                        this.catalog_held.notify_one();
                        this.release_catalog.notified().await;
                    }
                    let head = format!(
                        "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        out.len()
                    );
                    let _ = wh.write_all(head.as_bytes()).await;
                    let _ = wh.write_all(out.as_bytes()).await;
                });
            }
        }
    }

    struct OauthProxyHarness {
        _tmp: tempfile::TempDir,
        mock: Arc<MockOauthUpstream>,
        tokens: OAuthFamilyManager,
        family_id: String,
        sock: std::path::PathBuf,
        stop: tokio::sync::oneshot::Sender<()>,
        daemon: tokio::task::JoinHandle<()>,
    }

    struct ProxyClient {
        rdr: BufReader<tokio::net::unix::OwnedReadHalf>,
        wh: tokio::net::unix::OwnedWriteHalf,
    }

    impl ProxyClient {
        async fn request(&mut self, method: &str, params: Value) -> Value {
            let req = json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params });
            self.wh
                .write_all(format!("{req}\n").as_bytes())
                .await
                .unwrap();
            let mut line = String::new();
            tokio::time::timeout(Duration::from_secs(20), self.rdr.read_line(&mut line))
                .await
                .expect("proxy reply")
                .unwrap();
            serde_json::from_str(&line).unwrap()
        }

        async fn call(&mut self) -> Value {
            self.request("tools/call", json!({ "name": "paid_run", "arguments": {} }))
                .await
        }

        async fn health(&mut self) -> Value {
            let params = json!({ "name": MCPGEAR_HEALTH_TOOL_NAME, "arguments": {} });
            self.request("tools/call", params).await["result"]["structuredContent"].clone()
        }
    }

    impl OauthProxyHarness {
        async fn start() -> Self {
            let tmp = tempfile::Builder::new()
                .prefix("mg-tok-")
                .tempdir_in("/tmp")
                .unwrap();
            let paths = McpgearPaths {
                config_dir: tmp.path().join("cfg"),
                state_dir: tmp.path().join("st"),
                materialized_dir: tmp.path().join("mat"),
                run_dir: tmp.path().join("run"),
                machine_toml: tmp.path().join("st/machine.toml"),
            };
            std::fs::create_dir_all(&paths.config_dir).unwrap();
            std::fs::create_dir_all(&paths.state_dir).unwrap();

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let mock = Arc::new(MockOauthUpstream::default());
            *mock.valid_token.lock().unwrap() = "mock-access-token-0".into();
            mock.refresh_works.store(true, Ordering::SeqCst);
            tokio::spawn(mock.clone().serve(listener));

            std::fs::write(
                &paths.machine_toml,
                format!(
                    r#"schema_version = 1
machine_id = "test-mac"
trust_tier = "personal"
max_credential_classes = ["public", "dev", "personal"]

[bindings.mock]
credential_class = "personal"
canonical_origin = "{origin}"
resource = "{origin}/mcp"
issuer = "{origin}"
[bindings.mock.expected_identity]
email_domain = "example.com"
"#
                ),
            )
            .unwrap();
            std::fs::write(
                paths.config_dir.join("mcpgear.yaml"),
                format!(
                    r#"apiVersion: mcpgear/v1alpha1
servers:
  mock:
    description: "OAuth2 mock"
    transport:
      type: http
      url: "{origin}/mcp"
    auth:
      type: oauth2
      scopes: ["mcp:access"]
    credential_class: personal
    expose: native
"#
                ),
            )
            .unwrap();

            let identity = ExpectedIdentity {
                email_domain: Some("example.com".into()),
                ..Default::default()
            };
            let resource = format!("{origin}/mcp");
            let family_id =
                compute_family_id(&origin, &resource, "mock-client", Some(&identity));
            let tokens = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();
            tokens
                .commit_record(
                    mcpgear_auth::OAuthFamilyRecord {
                        family_id: family_id.clone(),
                        generation: 0,
                        issuer: origin.clone(),
                        resource,
                        canonical_origin: origin.clone(),
                        identity_digest: compute_identity_digest(&identity).unwrap(),
                        client_id: "mock-client".into(),
                        token_endpoint: format!("{origin}/token"),
                        revocation_endpoint: None,
                        access_token: "mock-access-token-0".into(),
                        refresh_token: Some("mock-refresh-token-0".into()),
                        expires_at: Some(Utc::now() + chrono::Duration::minutes(15)),
                        scopes: vec!["mcp:access".into()],
                        verified_subject: None,
                        account_label: None,
                        updated_at: Utc::now(),
                    },
                    None,
                )
                .await
                .unwrap();

            let sock = paths.data_socket();
            let mut dcfg = DaemonConfig::from_paths(paths);
            dcfg.enforce_root_ownership = false;
            let (stop, rx) = tokio::sync::oneshot::channel();
            let daemon = tokio::spawn(async move {
                let _ = run_daemon(dcfg, Some(rx)).await;
            });
            for _ in 0..200 {
                if sock.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            Self {
                _tmp: tmp,
                mock,
                tokens,
                family_id,
                sock,
                stop,
                daemon,
            }
        }

        /// Opens one long-lived proxy connection and proves that it works before the test changes
        /// anything, so later failures come from the open connection and not from connecting.
        async fn connect(&self) -> ProxyClient {
            let mut stream = UnixStream::connect(&self.sock).await.unwrap();
            let attach = DaemonRequest::ProxyAttach {
                cwd: None,
                server: "mock".into(),
            };
            write_frame(&mut stream, &attach).await.unwrap();
            let ready: DaemonResponse = read_frame(&mut stream).await.unwrap();
            assert!(matches!(ready, DaemonResponse::ProxyReady { .. }));
            let (rh, wh) = stream.into_split();
            let mut client = ProxyClient {
                rdr: BufReader::new(rh),
                wh,
            };
            assert_eq!(client.call().await, token_refresh_fixture("call_ok"));
            client
        }

        /// What happens after 15 minutes: the token passes `expires_at` and the upstream rejects it.
        async fn expire_token(&self) {
            let mut rec = self.tokens.get_record(&self.family_id).await.unwrap().unwrap();
            rec.expires_at = Some(Utc::now() - chrono::Duration::seconds(1));
            let generation = rec.generation;
            self.tokens
                .commit_record(rec, Some(generation))
                .await
                .unwrap();
            self.revoke_upstream();
        }

        /// The upstream stops accepting the token although `expires_at` is still ahead.
        fn revoke_upstream(&self) {
            *self.mock.valid_token.lock().unwrap() = "none-valid".into();
        }

        fn counts(&self) -> (usize, usize, usize) {
            (
                self.mock.refreshes.load(Ordering::SeqCst),
                self.mock.unauthorized.load(Ordering::SeqCst),
                self.mock.calls_received.load(Ordering::SeqCst),
            )
        }

        async fn shutdown(self) {
            let _ = self.stop.send(());
            let _ = self.daemon.await;
        }
    }

    fn token_refresh_fixture(case: &str) -> Value {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/proxy_token_refresh_v1.json"
        ))
        .unwrap();
        fixture[case].clone()
    }

    /// Compares an error reply with its fixture; `<reason>` stands for the upstream's text.
    fn assert_error_matches_fixture(reply: &Value, case: &str) {
        let want = token_refresh_fixture(case);
        assert_eq!(reply["error"]["code"], want["error"]["code"], "{reply}");
        let prefix = want["error"]["message"].as_str().unwrap();
        let prefix = prefix.strip_suffix("<reason>").unwrap();
        let got = reply["error"]["message"].as_str().unwrap();
        assert!(got.starts_with(prefix), "{got}");
        assert!(got.contains("401"), "{got}");
    }

    #[tokio::test]
    async fn open_proxy_refreshes_expired_oauth_token_before_the_next_request() {
        let h = OauthProxyHarness::start().await;
        let mut client = h.connect().await;

        h.expire_token().await;
        assert_eq!(client.call().await, token_refresh_fixture("call_ok"));
        // Refreshed once, before anything was sent with the expired token.
        assert_eq!(h.counts(), (1, 0, 2));

        h.expire_token().await;
        let list = client.request("tools/list", json!({})).await;
        assert_eq!(list["result"]["tools"][0]["name"], json!("paid_run"));
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 1, "{list}");
        assert_eq!(h.counts(), (2, 0, 2));
        h.shutdown().await;
    }

    #[tokio::test]
    async fn open_proxy_recovers_when_upstream_rejects_a_token_early() {
        for via_list in [true, false] {
            let h = OauthProxyHarness::start().await;
            let mut client = h.connect().await;
            h.revoke_upstream();
            if via_list {
                let list = client.request("tools/list", json!({})).await;
                let tools = list["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 1, "no degraded health tool expected: {list}");
            } else {
                // The 401 hit the catalog check, so the call itself had not been sent yet.
                assert_eq!(client.call().await, token_refresh_fixture("call_ok"));
            }
            assert_eq!(h.counts(), (1, 1, if via_list { 1 } else { 2 }));
            assert_eq!(client.health().await["state"], json!("healthy"));
            h.shutdown().await;
        }
    }

    #[tokio::test]
    async fn dispatched_call_rejected_with_401_is_never_sent_again() {
        let h = OauthProxyHarness::start().await;
        let mut client = h.connect().await;

        h.mock.reject_next_call.store(true, Ordering::SeqCst);
        let reply = client.call().await;
        assert_error_matches_fixture(&reply, "dispatched_call_unauthorized");
        assert_eq!(h.counts(), (1, 1, 2), "the rejected call was sent once");

        // The connection was renewed for the next request.
        assert_eq!(client.health().await["state"], json!("healthy"));
        assert_eq!(client.call().await, token_refresh_fixture("call_ok"));
        assert_eq!(h.counts(), (1, 1, 3));

        // An upstream that rejects this call every time does not cause a refresh every time.
        h.mock.reject_next_call.store(true, Ordering::SeqCst);
        let reply = client.call().await;
        assert_error_matches_fixture(&reply, "dispatched_call_unauthorized");
        assert_eq!(h.counts(), (1, 2, 4));
        assert_eq!(client.health().await["state"], json!("auth_required"));
        h.shutdown().await;
    }

    #[tokio::test]
    async fn failed_refresh_asks_for_login_without_hammering_the_token_endpoint() {
        let h = OauthProxyHarness::start().await;
        let mut client = h.connect().await;
        h.mock.refresh_works.store(false, Ordering::SeqCst);
        h.expire_token().await;

        let reply = client.call().await;
        assert_error_matches_fixture(&reply, "refresh_failed");
        for _ in 0..5 {
            assert_eq!(client.call().await["result"]["isError"], json!(true));
            client.request("tools/list", json!({})).await;
        }
        assert_eq!(h.counts(), (1, 1, 1), "one refresh attempt, no call sent");
        let health = client.health().await;
        assert_eq!(health["state"], json!("auth_required"));
        let action = health["human_action"].as_str().unwrap();
        assert!(action.contains("mcpgear auth login mock"), "{action}");
        h.shutdown().await;
    }

    #[tokio::test]
    async fn concurrent_proxies_share_one_refresh_after_an_early_rejection() {
        let h = OauthProxyHarness::start().await;
        let mut a = h.connect().await;
        let mut b = h.connect().await;
        h.revoke_upstream();
        let (ra, rb) = tokio::join!(a.call(), b.call());
        assert_eq!(ra, token_refresh_fixture("call_ok"));
        assert_eq!(rb, token_refresh_fixture("call_ok"));
        assert_eq!(h.counts().0, 1);
        assert_eq!(h.counts().2, 4);
        h.shutdown().await;
    }

    #[tokio::test]
    async fn token_that_expires_during_the_catalog_check_is_refreshed_before_dispatch() {
        let h = OauthProxyHarness::start().await;
        let mut client = h.connect().await;
        h.mock.hold_next_catalog.store(true, Ordering::SeqCst);
        let (reply, ()) = tokio::join!(client.call(), async {
            h.mock.catalog_held.notified().await;
            h.expire_token().await;
            h.mock.release_catalog.notify_one();
        });
        assert_eq!(reply, token_refresh_fixture("call_ok"));
        assert_eq!(h.counts(), (1, 0, 2));
        h.shutdown().await;
    }

    #[tokio::test]
    async fn lasting_401_on_tools_list_is_reported_by_health() {
        for refresh_works in [true, false] {
            let h = OauthProxyHarness::start().await;
            let mut client = h.connect().await;
            h.mock.refresh_works.store(refresh_works, Ordering::SeqCst);
            h.mock.refreshed_token_is_bad.store(true, Ordering::SeqCst);
            h.revoke_upstream();
            for _ in 0..3 {
                let list = client.request("tools/list", json!({})).await;
                let tools = list["result"]["tools"].as_array().unwrap();
                assert_eq!(tools.len(), 2, "cached catalog + health tool: {list}");
            }
            assert_eq!(h.counts().0, 1);
            let health = client.health().await;
            assert_eq!(health["state"], json!("auth_required"));
            h.shutdown().await;
        }
    }

    #[tokio::test]
    async fn open_proxies_share_the_backoff_after_a_failed_refresh() {
        let h = OauthProxyHarness::start().await;
        let mut a = h.connect().await;
        let mut b = h.connect().await;
        let mut c = h.connect().await;
        h.mock.refresh_works.store(false, Ordering::SeqCst);
        h.expire_token().await;
        let (ra, rb, rc) = tokio::join!(a.call(), b.call(), c.call());
        for reply in [ra, rb, rc] {
            assert_error_matches_fixture(&reply, "refresh_failed");
        }
        assert_eq!(h.counts().0, 1, "one token request for all connections");
        assert_eq!(h.counts().2, 3, "no call was sent");
        h.shutdown().await;
    }
}
