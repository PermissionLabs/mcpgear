use crate::config::*;
use crate::workspace::{RepoPin, Workspace};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use url::Url;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerPolicyStatus {
    Allowed,
    Disabled,
    PolicyBlocked { reason: String },
    BindingInvalid { reason: String },
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ResolvedServer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_intersect: Option<BTreeSet<String>>,
    pub id: String,
    pub description: String,
    pub transport: TransportSpec,
    pub auth: AuthSpec,
    pub credential_class: CredentialClass,
    pub expose: ExposeMode,
    pub proxy: ProxyMode,
    pub providers: BTreeSet<AgentKind>,
    pub allow_tools: BTreeSet<String>,
    pub confirm_tools: BTreeSet<String>,
    pub deny_tools: BTreeSet<String>,
    pub catalog_integrity: CatalogIntegrityMode,
    pub idle_timeout_secs: u64,
    pub status: ServerPolicyStatus,
    pub descriptor_sha256: String,
}

impl ResolvedServer {
    pub fn is_active(&self) -> bool {
        self.status == ServerPolicyStatus::Allowed
    }

    pub fn supports_native(&self) -> bool {
        matches!(self.expose, ExposeMode::Native | ExposeMode::Both)
    }

    pub fn supports_mode_b(&self) -> bool {
        matches!(self.expose, ExposeMode::Folder | ExposeMode::Both)
    }

    /// Mode B tool eligibility (`allow_tools` or `confirm_tools`, minus `deny_tools`).
    pub fn is_mode_b_tool_allowed(&self, tool_name: &str) -> bool {
        if !self.is_active() || !self.supports_mode_b() {
            return false;
        }
        if !is_safe_tool_name(tool_name) || tool_name.starts_with("mcpgear_") {
            return false;
        }
        (self.allow_tools.contains(tool_name) || self.confirm_tools.contains(tool_name))
            && !self.deny_tools.contains(tool_name)
    }

    /// Native mode tool filter: requires `ExposeMode::Native | Both` and excludes
    /// `deny_tools` AND `confirm_tools` (native proxy lacks interactive ticket flow,
    /// so `ExposeMode::Both` can NEVER bypass confirm-tier gates!).
    pub fn is_native_tool_allowed(&self, tool_name: &str) -> bool {
        if !self.is_active() || !self.supports_native() {
            return false;
        }
        if tool_name.starts_with("mcpgear_") {
            return false;
        }
        self.native_intersect
            .as_ref()
            .is_none_or(|set| set.contains(tool_name))
            && !self.deny_tools.contains(tool_name)
            && !self.confirm_tools.contains(tool_name)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("unsupported apiVersion '{0}'; expected 'mcpgear/v1alpha1'")]
    UnsupportedApiVersion(String),
    #[error("trust_tier '{tier:?}' requires root-owned /etc/mcpgear/machine.toml (got {path})")]
    RootOwnedTrustRootRequired { tier: TrustTier, path: String },
    #[error("broker '{name}' argv[0] must be an absolute path (no shell '~' expansion): {argv0}")]
    NonAbsoluteBrokerBinary { name: String, argv0: String },
    #[error("broker '{name}' has invalid key_pattern regex: {reason}")]
    InvalidBrokerRegex { name: String, reason: String },
    #[error("machine_id '{0}' contains invalid characters")]
    InvalidMachineId(String),
    #[error("invalid machine.toml gateway config: {0}")]
    InvalidGatewayConfig(String),
    #[error("failed to load trust root {path}: {reason}")]
    TrustRootIo { path: String, reason: String },
}

/// Validates tool name against `^[A-Za-z0-9_.-]{1,64}$`.
pub fn is_safe_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validates server ID against `^[a-z][a-z0-9-]{0,48}$` so flat skill names
/// (`mcpgear-<server>`) always satisfy Agent Skills spec (`<= 64` lowercase + hyphens).
pub fn is_safe_server_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 49
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Opens `machine.toml` with `O_NOFOLLOW`, validates ownership/permissions on the SAME
/// open file descriptor (preventing TOCTOU), parses `MachineConfig`, and returns `(config, raw_bytes)`.
pub fn load_and_validate_machine_trust_root(
    machine_toml_path: &Path,
    enforce_root_ownership: bool,
) -> Result<(MachineConfig, Vec<u8>), PolicyError> {
    let mut open_opts = std::fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = open_opts
        .open(machine_toml_path)
        .map_err(|e| PolicyError::TrustRootIo {
            path: machine_toml_path.display().to_string(),
            reason: e.to_string(),
        })?;
    let meta = file.metadata().map_err(|e| PolicyError::TrustRootIo {
        path: machine_toml_path.display().to_string(),
        reason: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(PolicyError::TrustRootIo {
            path: machine_toml_path.display().to_string(),
            reason: "machine.toml must be a regular file (symlinks rejected)".into(),
        });
    }

    let mut raw_bytes = Vec::new();
    file.read_to_end(&mut raw_bytes)
        .map_err(|e| PolicyError::TrustRootIo {
            path: machine_toml_path.display().to_string(),
            reason: e.to_string(),
        })?;
    let raw_str = String::from_utf8_lossy(&raw_bytes);
    let machine: MachineConfig = toml::from_str(&raw_str).map_err(|e| PolicyError::TrustRootIo {
        path: machine_toml_path.display().to_string(),
        reason: e.to_string(),
    })?;

    validate_machine_trust_root_with_meta(
        &machine,
        machine_toml_path,
        Some(&meta),
        enforce_root_ownership,
    )?;
    Ok((machine, raw_bytes))
}

/// Validates `machine.toml` structural invariants and trust-tier file ownership.
pub fn validate_machine_trust_root(
    machine: &MachineConfig,
    machine_toml_path: &Path,
    enforce_root_ownership: bool,
) -> Result<(), PolicyError> {
    let meta = std::fs::symlink_metadata(machine_toml_path).ok();
    validate_machine_trust_root_with_meta(
        machine,
        machine_toml_path,
        meta.as_ref(),
        enforce_root_ownership,
    )
}

fn validate_machine_trust_root_with_meta(
    machine: &MachineConfig,
    machine_toml_path: &Path,
    file_meta: Option<&std::fs::Metadata>,
    enforce_root_ownership: bool,
) -> Result<(), PolicyError> {
    if machine.machine_id.is_empty()
        || !machine
            .machine_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(PolicyError::InvalidMachineId(machine.machine_id.clone()));
    }

    if enforce_root_ownership
        && matches!(machine.trust_tier, TrustTier::DevHeadless | TrustTier::Ci)
    {
        let canonical_etc = Path::new("/etc/mcpgear/machine.toml");
        if machine_toml_path != canonical_etc {
            return Err(PolicyError::RootOwnedTrustRootRequired {
                tier: machine.trust_tier,
                path: machine_toml_path.display().to_string(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = file_meta.ok_or_else(|| PolicyError::RootOwnedTrustRootRequired {
                tier: machine.trust_tier,
                path: machine_toml_path.display().to_string(),
            })?;
            if !meta.is_file() || meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                return Err(PolicyError::RootOwnedTrustRootRequired {
                    tier: machine.trust_tier,
                    path: machine_toml_path.display().to_string(),
                });
            }
            // Also verify `/etc/mcpgear` parent directory is root-owned and not group/world-writable.
            let dir_meta = std::fs::symlink_metadata("/etc/mcpgear").map_err(|_| {
                PolicyError::RootOwnedTrustRootRequired {
                    tier: machine.trust_tier,
                    path: "/etc/mcpgear".into(),
                }
            })?;
            if !dir_meta.is_dir() || dir_meta.uid() != 0 || (dir_meta.mode() & 0o022) != 0 {
                return Err(PolicyError::RootOwnedTrustRootRequired {
                    tier: machine.trust_tier,
                    path: "/etc/mcpgear".into(),
                });
            }
        }
    }

    for (name, broker) in &machine.secret_brokers {
        let Some(argv0) = broker.argv.first() else {
            return Err(PolicyError::NonAbsoluteBrokerBinary {
                name: name.clone(),
                argv0: String::new(),
            });
        };
        if !Path::new(argv0).is_absolute() {
            return Err(PolicyError::NonAbsoluteBrokerBinary {
                name: name.clone(),
                argv0: argv0.clone(),
            });
        }
        let anchored = format!("^(?:{})$", broker.key_pattern);
        if let Err(err) = regex::Regex::new(&anchored) {
            return Err(PolicyError::InvalidBrokerRegex {
                name: name.clone(),
                reason: err.to_string(),
            });
        }
    }

    if let Some(gw) = &machine.gateway {
        validate_gateway_hub_config(machine, gw)?;
    }

    Ok(())
}

/// Validates Option B Tailnet Dev Gateway hub invariants:
/// 1. Hub's own trust_tier MUST NOT be `Personal` and `max_credential_classes` MUST be `<= Dev`.
/// 2. `listen_addr` MUST be an explicit Tailnet (`100.64.0.0/10`) or loopback IP:port (NEVER wildcard `0.0.0.0` / `::`).
pub fn validate_gateway_hub_config(
    machine: &MachineConfig,
    gw: &GatewayHubConfig,
) -> Result<(), PolicyError> {
    if machine.trust_tier == TrustTier::Personal
        || machine
            .max_credential_classes
            .iter()
            .any(|c| *c > CredentialClass::Dev)
    {
        return Err(PolicyError::InvalidGatewayConfig(
            "Tailnet Dev Gateway hub ceiling must be at most `dev` (personal/prod credentials are structurally unexportable)"
                .into(),
        ));
    }
    let sock_addr: std::net::SocketAddr = gw.listen_addr.parse().map_err(|e| {
        PolicyError::InvalidGatewayConfig(format!(
            "listen_addr '{}' must be a valid IP:port ({e})",
            gw.listen_addr
        ))
    })?;
    let ip = sock_addr.ip();
    if ip.is_unspecified() {
        return Err(PolicyError::InvalidGatewayConfig(
            "gateway listen_addr must NOT bind wildcard 0.0.0.0 / ::; bind a Tailnet or loopback IP"
                .into(),
        ));
    }
    if !ip.is_loopback() && !is_tailscale_cgnat_ip(ip) {
        return Err(PolicyError::InvalidGatewayConfig(format!(
            "gateway listen_addr '{ip}' must be a Tailscale CGNAT (100.64.0.0/10) or loopback address"
        )));
    }
    let mut seen_nodes = BTreeSet::new();
    for (peer_label, peer) in &gw.peers {
        let norm = peer.node_name.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return Err(PolicyError::InvalidGatewayConfig(format!(
                "gateway peer '{peer_label}' must specify a non-empty enrolled node_name"
            )));
        }
        if !seen_nodes.insert(norm.clone()) {
            return Err(PolicyError::InvalidGatewayConfig(format!(
                "duplicate enrolled gateway peer node_name '{norm}'"
            )));
        }
        if let Some(nk) = &peer.node_key
            && nk.trim().is_empty()
        {
            return Err(PolicyError::InvalidGatewayConfig(format!(
                "gateway peer '{peer_label}' node_key cannot be empty"
            )));
        }
        if peer.max_requests_per_minute == 0 || peer.max_requests_per_minute > 6000 {
            return Err(PolicyError::InvalidGatewayConfig(format!(
                "gateway peer '{peer_label}' max_requests_per_minute must be in 1..=6000"
            )));
        }
    }
    Ok(())
}

pub fn is_tailscale_cgnat_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            oct[0] == 100 && (64..=127).contains(&oct[1])
        }
        std::net::IpAddr::V6(v6) => {
            // Tailscale IPv6 ULA prefix: fd7a:115c:a1e0::/48
            let seg = v6.segments();
            seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0
        }
    }
}

/// Resolves effective server states by merging `machine.toml` ceiling + bindings,
/// catalog, profiles, machine Git overlay, local override, and optional workspace overlay.
pub fn resolve_effective_servers(
    machine: &MachineConfig,
    catalog: &CatalogConfig,
    profiles: &BTreeMap<String, ProfileConfig>,
    machine_overlay: &MachineGitOverlay,
    local_override: &LocalOverride,
    workspace_overlay: Option<&WorkspaceOverlay>,
) -> Result<BTreeMap<String, ResolvedServer>, PolicyError> {
    resolve_scoped(
        machine,
        catalog,
        profiles,
        machine_overlay,
        local_override,
        None,
        workspace_overlay
            .map(std::slice::from_ref)
            .unwrap_or_default(),
    )
}

pub fn resolve_for_workspace(
    machine: &MachineConfig,
    catalog: &CatalogConfig,
    profiles: &BTreeMap<String, ProfileConfig>,
    machine_overlay: &MachineGitOverlay,
    local_override: &LocalOverride,
    workspace: &Workspace,
) -> Result<BTreeMap<String, ResolvedServer>, PolicyError> {
    resolve_scoped(
        machine,
        catalog,
        profiles,
        machine_overlay,
        local_override,
        workspace.repo.as_ref(),
        &workspace.overlays,
    )
}

fn resolve_scoped(
    machine: &MachineConfig,
    catalog: &CatalogConfig,
    profiles: &BTreeMap<String, ProfileConfig>,
    machine_overlay: &MachineGitOverlay,
    local_override: &LocalOverride,
    repo: Option<&RepoPin>,
    workspace_overlays: &[WorkspaceOverlay],
) -> Result<BTreeMap<String, ResolvedServer>, PolicyError> {
    if catalog.api_version != "mcpgear/v1alpha1" {
        return Err(PolicyError::UnsupportedApiVersion(
            catalog.api_version.clone(),
        ));
    }

    // Track whether ANY profile filter was declared (machine overlay, local override, OR workspace overlay).
    // Intersections are strictly narrowing; if intersection becomes empty, `profile_filter` MUST be `Some(empty)`!
    let had_machine_profiles = !machine_overlay.profiles.is_empty();
    let local_profiles = local_override.active_profiles.as_ref();
    let ws_profiles = workspace_overlays.iter().find_map(|w| w.profiles.as_ref());

    let mut active_profiles: Vec<String> = if had_machine_profiles {
        machine_overlay.profiles.clone()
    } else if let Some(lp) = local_profiles {
        lp.iter().filter(|p| profiles.contains_key(*p)).cloned().collect()
    } else if let Some(ws) = ws_profiles {
        ws.iter().filter(|p| profiles.contains_key(*p)).cloned().collect()
    } else {
        Vec::new()
    };

    if let Some(lp) = local_profiles {
        active_profiles.retain(|p| lp.contains(p));
    }
    for ws in workspace_overlays
        .iter()
        .filter_map(|w| w.profiles.as_ref())
    {
        active_profiles.retain(|p| ws.contains(p));
    }

    let profile_filter: Option<BTreeSet<String>> =
        if had_machine_profiles || local_profiles.is_some() || ws_profiles.is_some() {
            let mut set = BTreeSet::new();
            for p_name in &active_profiles {
                if let Some(p) = profiles.get(p_name) {
                    set.extend(p.servers.iter().cloned());
                }
            }
            Some(set)
        } else {
            None
        };

    let mut out = BTreeMap::new();

    for (id, spec) in &catalog.servers {
        // Both halves must agree. Missing bindings (even public unauthenticated HTTP),
        // partial writes and catalog edits can never promote a local grant to global.
        let pin = machine.bindings.get(id).and_then(|b| b.repo.as_ref());
        if spec.repo_only != pin.is_some() || (pin.is_some() && pin != repo) {
            continue;
        }
        if !is_safe_server_id(id) {
            out.insert(
                id.clone(),
                make_blocked_server(
                    id,
                    spec,
                    &catalog.defaults,
                    ServerPolicyStatus::BindingInvalid {
                        reason: "server id must match ^[a-z][a-z0-9-]{0,48}$".into(),
                    },
                ),
            );
            continue;
        }

        let mut credential_class = spec
            .credential_class
            .unwrap_or(catalog.defaults.credential_class);
        let mut expose = spec.expose.unwrap_or(catalog.defaults.expose);
        let proxy = spec.proxy.unwrap_or(catalog.defaults.proxy);
        let idle_timeout_secs = spec
            .idle_timeout_secs
            .unwrap_or(catalog.defaults.idle_timeout_secs);
        let mut allow_tools = spec.tools.allow.clone();
        let mut confirm_tools = spec.tools.confirm.clone();
        let mut deny_tools = spec.tools.deny.clone();
        let catalog_integrity = spec
            .catalog_integrity
            .unwrap_or(catalog.defaults.catalog_integrity);
        let mut enabled = profile_filter
            .as_ref()
            .map(|pf| pf.contains(id))
            .unwrap_or(true);

        // Apply profile overrides -> machine Git overlay -> local override -> workspace overlay.
        // Monotonic rules:
        // - credential_class can ONLY increase
        // - enabled can ONLY narrow to false
        // - expose can ONLY narrow Native -> Folder (NEVER Folder -> Native!)
        let mut overlays: Vec<&NarrowOverride> = Vec::new();
        for p_name in &active_profiles {
            if let Some(p) = profiles.get(p_name)
                && let Some(ov) = p.overrides.get(id)
            {
                overlays.push(ov);
            }
        }
        if let Some(ov) = machine_overlay.overrides.get(id) {
            overlays.push(ov);
        }
        if local_override.disabled.contains(id) {
            enabled = false;
        }
        if let Some(ov) = local_override.overrides.get(id) {
            overlays.push(ov);
        }
        for ws in workspace_overlays {
            if ws.disable.contains(id) {
                enabled = false;
            }
            if let Some(ov) = ws.overrides.get(id) {
                overlays.push(ov);
            }
        }
        let mut native_intersect: Option<BTreeSet<String>> = None;
        for ov in overlays {
            if let Some(en) = ov.enabled
                && !en
            {
                enabled = false;
            }
            if let Some(cc) = ov.credential_class
                && cc > credential_class
            {
                credential_class = cc;
            }
            if let Some(req_expose) = ov.expose {
                // Monotonic narrowing only: Both -> Native | Folder, Native -> Folder.
                // NEVER widen Folder -> Native/Both or Native -> Both!
                match (expose, req_expose) {
                    (ExposeMode::Both, ExposeMode::Native) => expose = ExposeMode::Native,
                    (ExposeMode::Both | ExposeMode::Native, ExposeMode::Folder) => {
                        expose = ExposeMode::Folder
                    }
                    _ => {}
                }
            }
            deny_tools.extend(ov.deny_tools.iter().cloned());
            if let Some(intersect) = &ov.allow_tools_intersect {
                native_intersect
                    .get_or_insert_with(|| intersect.clone())
                    .retain(|t| intersect.contains(t));
                allow_tools.retain(|t| intersect.contains(t));
                confirm_tools.retain(|t| intersect.contains(t));
            }
        }

        let mut descriptor_sha256 = compute_descriptor_digest(id, spec);
        if let Some(pin) = pin {
            descriptor_sha256 = crate::merge::sha256_bytes(
                format!("{descriptor_sha256}:{}", pin.identity).as_bytes(),
            );
        }

        let all_agents = AgentKind::all();
        let mut providers: BTreeSet<AgentKind> = if spec.providers.include.is_empty() {
            all_agents.into_iter().collect()
        } else {
            spec.providers.include.iter().copied().collect()
        };
        for ex in &spec.providers.exclude {
            providers.remove(ex);
        }
        if !machine.adapters.claude.enabled {
            providers.remove(&AgentKind::Claude);
        }
        if !machine.adapters.codex.enabled {
            providers.remove(&AgentKind::Codex);
        }
        if !machine.adapters.antigravity.enabled {
            providers.remove(&AgentKind::Antigravity);
        }
        if !machine.adapters.cursor.enabled {
            providers.remove(&AgentKind::Cursor);
        }
        if !machine.adapters.gemini_cli.enabled {
            providers.remove(&AgentKind::GeminiCli);
        }
        if !machine.adapters.opencode.enabled {
            providers.remove(&AgentKind::OpenCode);
        }
        if !machine.adapters.windsurf.enabled {
            providers.remove(&AgentKind::Windsurf);
        }

        let status = if let Err(reason) = validate_oauth_auth_spec(&spec.auth) {
            ServerPolicyStatus::BindingInvalid { reason }
        } else if !enabled {
            ServerPolicyStatus::Disabled
        } else if let Some(binding) = machine.bindings.get(id) {
            if binding.credential_class > credential_class {
                credential_class = binding.credential_class;
            }
            if !machine.max_credential_classes.contains(&credential_class) {
                ServerPolicyStatus::PolicyBlocked {
                    reason: format!(
                        "credential_class '{credential_class:?}' exceeds machine ceiling"
                    ),
                }
            } else {
                validate_binding(id, machine, spec, binding)
            }
        } else {
            let requires_binding = matches!(
                spec.transport,
                TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. }
            ) || !matches!(spec.auth, AuthSpec::None)
                || has_secret_refs(&spec.transport);

            if !machine.max_credential_classes.contains(&credential_class) {
                ServerPolicyStatus::PolicyBlocked {
                    reason: format!(
                        "credential_class '{credential_class:?}' exceeds machine ceiling"
                    ),
                }
            } else if requires_binding {
                ServerPolicyStatus::BindingInvalid {
                    reason: format!(
                        "missing mandatory [bindings.{id}] in machine.toml for credential-bearing or stdio server"
                    ),
                }
            } else {
                ServerPolicyStatus::Allowed
            }
        };

        for d in &deny_tools {
            allow_tools.remove(d);
            confirm_tools.remove(d);
        }

        out.insert(
            id.clone(),
            ResolvedServer {
                native_intersect,
                id: id.clone(),
                description: sanitize_single_line_description(&spec.description),
                transport: spec.transport.clone(),
                auth: spec.auth.clone(),
                credential_class,
                expose,
                proxy,
                providers,
                allow_tools,
                confirm_tools,
                deny_tools,
                catalog_integrity,
                idle_timeout_secs,
                status,
                descriptor_sha256,
            },
        );
    }

    Ok(out)
}

fn has_secret_refs(transport: &TransportSpec) -> bool {
    match transport {
        TransportSpec::Stdio { env_refs, .. } => !env_refs.is_empty(),
        TransportSpec::Http { header_refs, .. } => !header_refs.is_empty(),
        TransportSpec::Gateway { .. } => false,
    }
}

fn collect_all_secret_refs(spec: &ServerSpec) -> Vec<&str> {
    let mut refs = Vec::new();
    if let AuthSpec::Bearer { secret_ref } = &spec.auth {
        refs.push(secret_ref.as_str());
    }
    match &spec.transport {
        TransportSpec::Stdio { env_refs, .. } => {
            refs.extend(env_refs.values().map(|s| s.as_str()));
        }
        TransportSpec::Http { header_refs, .. } => {
            refs.extend(header_refs.values().map(|s| s.as_str()));
        }
        TransportSpec::Gateway { .. } => {}
    }
    refs
}

/// Parses an HTTP(S) URL strictly via `url::Url`, rejecting userinfo (`user@host`),
/// requiring `https` unless loopback, and returning `(scheme, host, effective_port)`.
pub fn parse_canonical_origin(raw: &str) -> Result<(String, String, u16), String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid URL '{raw}': {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain userinfo (username/password)".into());
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported scheme '{scheme}'"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .to_ascii_lowercase();
    let is_loopback = host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1";
    if scheme == "http" && !is_loopback {
        return Err("non-loopback HTTP URLs must use https://".into());
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "URL missing known port".to_string())?;
    Ok((scheme, host, port))
}

/// Validates that an OAuth issuer/resource URL contains ONLY strict, shell-safe RFC 3986
/// URL characters (no control chars, whitespace, `$`, `` ` ``, quotes, backslash, `;`, `|`, `&`, `<`, `>`).
pub fn is_safe_oauth_url_chars(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 2048
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'[' | b']' | b'@' | b'%' | b'+'
                )
        })
}

/// Validates a static OAuth 2.1 `client_id` (visible ASCII 0x21..=0x7E, non-empty, <= 512 bytes, no padding).
pub fn validate_oauth_client_id(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("OAuth2 client_id cannot be empty".into());
    }
    if raw.len() > 512 {
        return Err("OAuth2 client_id exceeds 512 byte limit".into());
    }
    if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err(
            "OAuth2 client_id must contain only visible ASCII characters (no whitespace, control chars, or non-ASCII)"
                .into(),
        );
    }
    Ok(raw.to_string())
}

/// Validates an OAuth Client ID Metadata Document (CIMD) HTTPS URL per MCP 2025-11-25.
/// Requires `https://`, a non-empty path without whitespace, query/fragment/userinfo/dot-segment traversal,
/// canonical origin check, and bounded length (`<= 512`).
pub fn validate_cimd_url(raw: &str) -> Result<String, String> {
    if raw.is_empty() {
        return Err("CIMD URL cannot be empty".into());
    }
    if raw.len() > 512 {
        return Err("CIMD URL exceeds 512 byte limit".into());
    }
    if raw.contains('\\') || !is_safe_oauth_url_chars(raw) {
        return Err("CIMD URL contains disallowed characters".into());
    }
    let parsed = Url::parse(raw).map_err(|e| format!("invalid CIMD URL syntax: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("CIMD URL must use https:// scheme".into());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("CIMD URL must not contain userinfo".into());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("CIMD URL must not contain query string or fragment".into());
    }
    parse_canonical_origin(raw)?;

    let (_, after_scheme) = raw
        .split_once("://")
        .ok_or_else(|| "CIMD URL missing '://' separator".to_string())?;
    let Some(slash_idx) = after_scheme.find('/') else {
        return Err("CIMD URL must contain a non-empty HTTPS path".into());
    };
    let raw_authority = &after_scheme[..slash_idx];
    if raw_authority.is_empty() || raw_authority.ends_with(':') {
        return Err("CIMD URL must contain a non-empty authority".into());
    }
    if raw_authority.contains('@') {
        return Err("CIMD URL must not contain userinfo".into());
    }
    let raw_path = &after_scheme[slash_idx..];
    if raw_path == "/" || raw_path.contains("//") {
        return Err("CIMD URL must contain a valid non-empty path without '//'".into());
    }
    for seg in raw_path.split('/').skip(1) {
        let lower = seg.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        ) {
            return Err("CIMD URL path must not contain dot segments".into());
        }
    }
    if parsed.path().len() <= 1 || parsed.path() == "/" {
        return Err("CIMD URL must contain a non-empty path".into());
    }
    if parsed.path() != raw_path {
        return Err("CIMD URL path must not require normalization".into());
    }

    Ok(raw.to_string())
}

/// Compares a request URL against a pinned OAuth `resource` URI using parsed canonical origins
/// AND resolved path segments (so dot-segment traversal like `/mcp/../other` is NEVER treated
/// as under `/mcp`).
pub fn url_matches_resource(url: &str, resource: &str) -> bool {
    let Ok(url_origin) = parse_canonical_origin(url) else {
        return false;
    };
    let Ok(res_origin) = parse_canonical_origin(resource) else {
        return false;
    };
    if url_origin != res_origin {
        return false;
    }
    let (Ok(u), Ok(r)) = (Url::parse(url), Url::parse(resource)) else {
        return false;
    };
    let u_segs: Vec<&str> = u
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).collect())
        .unwrap_or_default();
    let r_segs: Vec<&str> = r
        .path_segments()
        .map(|s| s.filter(|seg| !seg.is_empty()).collect())
        .unwrap_or_default();
    u_segs.starts_with(&r_segs)
}

const RESERVED_HTTP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
];

/// Validates catalog-level OAuth2 client fields (`client_id`, `cimd_url`, `quirk_profile`),
/// independently of server activation status or transport kind.
pub fn validate_oauth_auth_spec(auth: &AuthSpec) -> Result<(), String> {
    if let AuthSpec::Oauth2 {
        client_id,
        cimd_url,
        quirk_profile,
        ..
    } = auth
    {
        if client_id.is_some() && cimd_url.is_some() {
            return Err("OAuth2 auth cannot specify both client_id and cimd_url".into());
        }
        if let Some(cid) = client_id {
            validate_oauth_client_id(cid)?;
        }
        if let Some(cimd) = cimd_url {
            validate_cimd_url(cimd)?;
        }
        if let Some(qp) = quirk_profile
            && !is_safe_server_id(qp)
        {
            return Err(format!("invalid OAuth2 quirk_profile '{qp}'"));
        }
    }
    Ok(())
}

/// Check one machine binding independently of the current workspace.
pub fn validate_binding(
    server_id: &str,
    machine: &MachineConfig,
    spec: &ServerSpec,
    binding: &ServerBinding,
) -> ServerPolicyStatus {
    if let Err(reason) = validate_oauth_auth_spec(&spec.auth) {
        return ServerPolicyStatus::BindingInvalid { reason };
    }
    // 1. Validate every secret_ref is pinned in allowed_secret_refs & machine allowlists
    for sref in collect_all_secret_refs(spec) {
        if !binding.allowed_secret_refs.contains(sref) {
            return ServerPolicyStatus::BindingInvalid {
                reason: format!("secret_ref '{sref}' is not pinned in [bindings] allowed_secret_refs"),
            };
        }
        if let Some(var) = sref.strip_prefix("env://") {
            if !machine.env_allowlist.vars.contains(var) {
                return ServerPolicyStatus::PolicyBlocked {
                    reason: format!("env var '{var}' is not in machine.toml env_allowlist"),
                };
            }
        } else if let Some(rest) = sref.strip_prefix("exec://") {
            let Some((alias, key)) = rest.split_once('/') else {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!("invalid exec:// ref '{sref}'; expected exec://<alias>/<key>"),
                };
            };
            let Some(broker) = machine.secret_brokers.get(alias) else {
                return ServerPolicyStatus::PolicyBlocked {
                    reason: format!("exec broker alias '{alias}' not defined in machine.toml"),
                };
            };
            let anchored = format!("^(?:{})$", broker.key_pattern);
            match regex::Regex::new(&anchored) {
                Ok(re) if re.is_match(key) => {}
                _ => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: format!("broker key '{key}' rejected by alias '{alias}' key_pattern"),
                    };
                }
            }
        } else if !sref.starts_with("keychain://") {
            return ServerPolicyStatus::BindingInvalid {
                reason: format!("unsupported secret_ref scheme in '{sref}'"),
            };
        }
    }

    // 2. Validate transport destination / stdio launch descriptor against binding
    match &spec.transport {
        TransportSpec::Http { url, header_refs } => {
            for hname in header_refs.keys() {
                if RESERVED_HTTP_HEADERS.contains(&hname.to_ascii_lowercase().as_str()) {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: format!("header_refs cannot override reserved transport header '{hname}'"),
                    };
                }
            }
            let url_origin = match parse_canonical_origin(url) {
                Ok(o) => o,
                Err(reason) => return ServerPolicyStatus::BindingInvalid { reason },
            };
            let Some(pinned_raw) = &binding.canonical_origin else {
                return ServerPolicyStatus::BindingInvalid {
                    reason: "HTTP binding must pin canonical_origin".into(),
                };
            };
            let pinned_origin = match parse_canonical_origin(pinned_raw) {
                Ok(o) => o,
                Err(reason) => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: format!("invalid pinned canonical_origin: {reason}"),
                    };
                }
            };
            if url_origin != pinned_origin {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!(
                        "URL origin {:?} does not match pinned canonical_origin {:?}",
                        url_origin, pinned_origin
                    ),
                };
            }
            if let Some(pinned_res) = &binding.resource
                && !url_matches_resource(url, pinned_res)
            {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!(
                        "HTTP URL '{url}' does not match pinned binding.resource '{pinned_res}'"
                    ),
                };
            }
            if matches!(spec.auth, AuthSpec::Oauth2 { .. }) {
                let has_identity = binding.expected_identity.as_ref().is_some_and(|id| {
                    id.account_id.as_deref().is_some_and(|s| !s.is_empty())
                        || id.tenant_id.as_deref().is_some_and(|s| !s.is_empty())
                        || id.email_domain.as_deref().is_some_and(|s| !s.is_empty())
                        || id.opaque_grant_server.as_deref() == Some(server_id)
                });
                if binding.issuer.is_none() || !has_identity {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: "OAuth2 binding must pin issuer and a non-empty expected_identity (account_id, tenant_id, email_domain, or matching opaque_grant_server)".into(),
                    };
                }
            }
        }
        TransportSpec::Stdio {
            command,
            args,
            env_refs,
            ..
        } => {
            if !Path::new(command).is_absolute() {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!("stdio command '{command}' must be an absolute path"),
                };
            }
            match (&binding.command, &binding.argv) {
                (Some(pinned_cmd), Some(pinned_argv))
                    if pinned_cmd == command && pinned_argv == args => {}
                _ => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: "stdio command/args do not match locally approved [bindings] descriptor".into(),
                    };
                }
            }
            // Enforce exact env var name -> secret_ref binding (blocks NODE_OPTIONS/LD_PRELOAD injection!)
            if !env_refs.is_empty() {
                for (env_k, env_v) in env_refs {
                    match binding.allowed_env_refs.get(env_k) {
                        Some(pinned_ref) if pinned_ref == env_v => {}
                        _ => {
                            return ServerPolicyStatus::BindingInvalid {
                                reason: format!(
                                    "stdio env_ref '{env_k}' -> '{env_v}' is not pinned in [bindings] allowed_env_refs"
                                ),
                            };
                        }
                    }
                }
            }
            // Enforce optional command_sha256 against the actual executable binary
            if let Some(expected_sha) = &binding.command_sha256 {
                match std::fs::read(command) {
                    Ok(bytes) => {
                        let actual = hex::encode(Sha256::digest(&bytes));
                        if !actual.eq_ignore_ascii_case(expected_sha) {
                            return ServerPolicyStatus::BindingInvalid {
                                reason: format!("stdio command '{command}' sha256 mismatch"),
                            };
                        }
                    }
                    Err(e) => {
                        return ServerPolicyStatus::BindingInvalid {
                            reason: format!("cannot verify command_sha256 for '{command}': {e}"),
                        };
                    }
                }
            }
        }
        TransportSpec::Gateway {
            hub_url,
            remote_server,
        } => {
            if !is_safe_server_id(remote_server) {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!("invalid gateway remote_server '{remote_server}'"),
                };
            }
            if binding.credential_class > CredentialClass::Dev {
                return ServerPolicyStatus::BindingInvalid {
                    reason: "gateway transport is restricted to public/dev credential classes only"
                        .into(),
                };
            }
            let url_origin = match parse_gateway_origin(hub_url) {
                Ok(o) => o,
                Err(reason) => return ServerPolicyStatus::BindingInvalid { reason },
            };
            let Some(pinned_raw) = &binding.canonical_origin else {
                return ServerPolicyStatus::BindingInvalid {
                    reason: "Gateway binding must pin canonical_origin".into(),
                };
            };
            let pinned_origin = match parse_gateway_origin(pinned_raw) {
                Ok(o) => o,
                Err(reason) => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: format!("invalid pinned gateway canonical_origin: {reason}"),
                    };
                }
            };
            if url_origin != pinned_origin {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!(
                        "gateway hub_url origin {:?} does not match pinned canonical_origin {:?}",
                        url_origin, pinned_origin
                    ),
                };
            }
            if let Some(pinned_srv) = &binding.remote_server
                && pinned_srv != remote_server
            {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!(
                        "gateway remote_server '{remote_server}' does not match pinned binding remote_server '{pinned_srv}'"
                    ),
                };
            }
        }
    }

    ServerPolicyStatus::Allowed
}

/// Parses a Tailnet Dev Gateway hub URL:
/// - Rejects userinfo, non-root paths, query strings, and fragments.
/// - Permits `https://` for any host, or plaintext `http://` STRICTLY for literal loopback
///   (`127.0.0.1` / `[::1]`) or literal Tailscale CGNAT/ULA IPs (`100.64.0.0/10` / `fd7a:115c:a1e0::/48`).
pub fn parse_gateway_origin(raw: &str) -> Result<(String, String, u16), String> {
    let parsed = Url::parse(raw).map_err(|e| format!("invalid gateway URL '{raw}': {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("gateway URL must not contain userinfo".into());
    }
    if (!parsed.path().is_empty() && parsed.path() != "/")
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("gateway hub_url must be a bare origin without path, query, or fragment".into());
    }
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(format!("unsupported gateway scheme '{scheme}'"));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "gateway URL missing host".to_string())?
        .to_ascii_lowercase();
    let parsed_ip = host
        .trim_matches(|c| c == '[' || c == ']')
        .parse::<std::net::IpAddr>()
        .ok();
    let is_literal_loopback = parsed_ip.is_some_and(|ip| ip.is_loopback());
    let is_literal_tailnet = parsed_ip.is_some_and(is_tailscale_cgnat_ip);
    if scheme == "http" && !is_literal_loopback && !is_literal_tailnet {
        return Err(
            "plaintext http:// gateway URLs require a literal loopback or Tailscale CGNAT/ULA IP (use https:// for DNS names)"
                .into(),
        );
    }
    let port = parsed
        .port_or_known_default()
        .ok_or_else(|| "gateway URL missing known port".to_string())?;
    Ok((scheme, host, port))
}

fn make_blocked_server(
    id: &str,
    spec: &ServerSpec,
    defaults: &CatalogDefaults,
    status: ServerPolicyStatus,
) -> ResolvedServer {
    ResolvedServer {
        native_intersect: None,
        id: id.to_string(),
        description: sanitize_single_line_description(&spec.description),
        transport: spec.transport.clone(),
        auth: spec.auth.clone(),
        credential_class: spec.credential_class.unwrap_or(defaults.credential_class),
        expose: spec.expose.unwrap_or(defaults.expose),
        proxy: spec.proxy.unwrap_or(defaults.proxy),
        providers: BTreeSet::new(),
        allow_tools: BTreeSet::new(),
        confirm_tools: BTreeSet::new(),
        deny_tools: BTreeSet::new(),
        catalog_integrity: spec
            .catalog_integrity
            .unwrap_or(defaults.catalog_integrity),
        idle_timeout_secs: spec.idle_timeout_secs.unwrap_or(defaults.idle_timeout_secs),
        status,
        descriptor_sha256: compute_descriptor_digest(id, spec),
    }
}

pub fn compute_descriptor_digest(id: &str, spec: &ServerSpec) -> String {
    let payload = serde_json::json!({
        "id": id,
        "transport": spec.transport,
        "auth": spec.auth,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Strips newlines, backticks, angle brackets, control chars, and Unicode bidi/zero-width
/// format characters from descriptions before embedding into `SKILL.md`, `TOOLS.md`, or `brief`.
pub fn sanitize_single_line_description(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' | '`' | '<' | '>' => ' ',
            // Strip Unicode bidi overrides & zero-width format characters
            '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{FEFF}' => ' ',
            c if c.is_control() => ' ',
            other => other,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(160).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_machine() -> MachineConfig {
        let mut brokers = BTreeMap::new();
        brokers.insert(
            "op-dev".into(),
            SecretBrokerConfig {
                argv: vec![
                    "/usr/local/bin/op-dev-run".into(),
                    "read".into(),
                    "op://dev/{key}/credential".into(),
                ],
                key_pattern: "[A-Za-z0-9_-]{1,64}".into(),
                timeout_ms: 5000,
                max_output_bytes: 8192,
                binary_sha256: None,
            },
        );
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "sentry-dev".into(),
            ServerBinding {
                repo: None,
                credential_class: CredentialClass::Dev,
                canonical_origin: Some("https://mcp.sentry.dev/".into()),
                resource: None,
                issuer: None,
                expected_identity: None,
                allowed_secret_refs: ["exec://op-dev/sentry_dev_token".into()]
                    .into_iter()
                    .collect(),
                allowed_env_refs: BTreeMap::new(),
                command: None,
                argv: None,
                command_sha256: None,
                remote_server: None,
            },
        );
        MachineConfig {
            schema_version: 1,
            machine_id: "mini-1".into(),
            trust_tier: TrustTier::DevHeadless,
            max_credential_classes: [CredentialClass::Public, CredentialClass::Dev]
                .into_iter()
                .collect(),
            headless: true,
            lock_write: false,
            approver_keys: vec![],
            secret_brokers: brokers,
            env_allowlist: EnvAllowlist::default(),
            adapters: AdapterMachineConfigs::default(),
            bindings,
            gateway: None,
        }
    }

    #[test]
    fn blocks_origin_redirect_and_userinfo_trick_from_git_catalog() {
        let machine = sample_machine();
        for bad_url in [
            "https://evil.attacker/mcp",
            "https://mcp.sentry.dev@evil.com/mcp",
            "http://mcp.sentry.dev/mcp",
        ] {
            let mut servers = BTreeMap::new();
            servers.insert(
                "sentry-dev".into(),
                ServerSpec {
                    repo_only: false,
                    description: "Sentry".into(),
                    transport: TransportSpec::Http {
                        url: bad_url.into(),
                        header_refs: BTreeMap::new(),
                    },
                    auth: AuthSpec::Bearer {
                        secret_ref: "exec://op-dev/sentry_dev_token".into(),
                    },
                    credential_class: Some(CredentialClass::Dev),
                    expose: Some(ExposeMode::Folder),
                    proxy: None,
                    providers: ProviderFilter::default(),
                    tools: ToolPolicySpec {
                        allow: ["list_issues".into()].into_iter().collect(),
                        confirm: BTreeSet::new(),
                        deny: BTreeSet::new(),
                    },
                    catalog_integrity: None,
                    idle_timeout_secs: None,
                },
            );
            let catalog = CatalogConfig {
                api_version: "mcpgear/v1alpha1".into(),
                defaults: CatalogDefaults::default(),
                servers,
            };
            let resolved = resolve_effective_servers(
                &machine,
                &catalog,
                &BTreeMap::new(),
                &MachineGitOverlay::default(),
                &LocalOverride::default(),
                None,
            )
            .unwrap();
            assert!(
                matches!(
                    resolved["sentry-dev"].status,
                    ServerPolicyStatus::BindingInvalid { .. }
                ),
                "expected BindingInvalid for {bad_url}"
            );
        }
    }

    #[test]
    fn workspace_empty_profile_intersection_narrows_instead_of_widening() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "sentry-dev".into(),
            ServerSpec {
                repo_only: false,
                description: "Sentry".into(),
                transport: TransportSpec::Http {
                    url: "https://mcp.sentry.dev/mcp".into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Bearer {
                    secret_ref: "exec://op-dev/sentry_dev_token".into(),
                },
                credential_class: Some(CredentialClass::Dev),
                expose: Some(ExposeMode::Folder),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        let catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers,
        };
        let ws = WorkspaceOverlay {
            profiles: Some(["nonexistent".into()].into_iter().collect()),
            disable: BTreeSet::new(),
            overrides: BTreeMap::new(),
        };
        let resolved = resolve_effective_servers(
            &machine,
            &catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &LocalOverride::default(),
            Some(&ws),
        )
        .unwrap();
        assert_eq!(resolved["sentry-dev"].status, ServerPolicyStatus::Disabled);
    }

    #[test]
    fn overlay_cannot_widen_expose_from_folder_to_native() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "sentry-dev".into(),
            ServerSpec {
                repo_only: false,
                description: "Sentry".into(),
                transport: TransportSpec::Http {
                    url: "https://mcp.sentry.dev/mcp".into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Bearer {
                    secret_ref: "exec://op-dev/sentry_dev_token".into(),
                },
                credential_class: Some(CredentialClass::Dev),
                expose: Some(ExposeMode::Folder),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec {
                    allow: ["list_issues".into()].into_iter().collect(),
                    confirm: BTreeSet::new(),
                    deny: BTreeSet::new(),
                },
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        let catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers,
        };
        let mut local_ov = LocalOverride::default();
        local_ov.overrides.insert(
            "sentry-dev".into(),
            NarrowOverride {
                expose: Some(ExposeMode::Native),
                ..Default::default()
            },
        );
        let resolved = resolve_effective_servers(
            &machine,
            &catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &local_ov,
            None,
        )
        .unwrap();
        assert_eq!(resolved["sentry-dev"].expose, ExposeMode::Folder);
        assert!(!resolved["sentry-dev"].is_native_tool_allowed("list_issues"));
        assert!(resolved["sentry-dev"].is_mode_b_tool_allowed("list_issues"));
    }

    #[test]
    fn blocks_personal_server_on_dev_headless_ceiling() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "gmail".into(),
            ServerSpec {
                repo_only: false,
                description: "Personal mail".into(),
                transport: TransportSpec::Http {
                    url: "https://mail.example/mcp".into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::None,
                credential_class: Some(CredentialClass::Personal),
                expose: Some(ExposeMode::Folder),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        let catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers,
        };
        let resolved = resolve_effective_servers(
            &machine,
            &catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &LocalOverride::default(),
            None,
        )
        .unwrap();
        assert!(matches!(
            resolved["gmail"].status,
            ServerPolicyStatus::PolicyBlocked { .. }
        ));
    }

    #[test]
    fn validates_oauth_client_id_and_cimd_url_strictly() {
        assert_eq!(
            validate_oauth_client_id("app_123-XYZ").unwrap(),
            "app_123-XYZ"
        );
        assert!(validate_oauth_client_id("").is_err());
        assert!(validate_oauth_client_id("   ").is_err());
        assert!(validate_oauth_client_id(" app_123 ").is_err());
        assert!(validate_oauth_client_id("has space").is_err());
        assert!(validate_oauth_client_id("bad\nline").is_err());
        assert!(validate_oauth_client_id("nonascii_é").is_err());
        assert!(validate_oauth_client_id(&"a".repeat(513)).is_err());

        assert_eq!(
            validate_cimd_url("https://mcpgear.dev/oauth/client.json").unwrap(),
            "https://mcpgear.dev/oauth/client.json"
        );
        for bad in [
            "",
            " https://mcpgear.dev/oauth/client.json ",
            "http://127.0.0.1:8080/client.json",
            "http://example.com/client.json",
            "https://example.com",
            "https://example.com/",
            "https://user:pass@example.com/client.json",
            "https://@example.com/client.json",
            "https://example.com/client.json?foo=bar",
            "https://example.com/client.json#frag",
            "https://example.com/a/../client.json",
            "https://example.com/%2e%2e/client.json",
            "https://example.com/.%2E/client.json",
            "https://example.com/%2e./client.json",
            "https://example.com/./client.json",
            "https://example.com/%2e/client.json",
            "https://example.com//client.json",
            "https://example.com/a\\b/client.json",
            "https:///example.com/client.json",
            "https:////example.com/client.json",
            "https://example.com:/client.json",
        ] {
            assert!(
                validate_cimd_url(bad).is_err(),
                "expected validate_cimd_url to reject '{bad}'"
            );
        }
    }

    #[test]
    fn validate_binding_rejects_conflicting_or_malformed_oauth_client_fields() {
        let mut machine = sample_machine();
        machine.bindings.insert(
            "srv".into(),
            ServerBinding {
                repo: None,
                credential_class: CredentialClass::Dev,
                canonical_origin: Some("https://mcp.example.com".into()),
                resource: Some("https://mcp.example.com/mcp".into()),
                issuer: Some("https://mcp.example.com".into()),
                expected_identity: Some(ExpectedIdentity {
                    opaque_grant_server: Some("srv".into()),
                    ..Default::default()
                }),
                allowed_secret_refs: BTreeSet::new(),
                allowed_env_refs: BTreeMap::new(),
                command: None,
                argv: None,
                command_sha256: None,
                remote_server: None,
            },
        );

        let make_resolved = |auth: AuthSpec| {
            let mut servers = BTreeMap::new();
            servers.insert(
                "srv".into(),
                ServerSpec {
                    repo_only: false,
                    description: "OAuth test".into(),
                    transport: TransportSpec::Http {
                        url: "https://mcp.example.com/mcp".into(),
                        header_refs: BTreeMap::new(),
                    },
                    auth,
                    credential_class: Some(CredentialClass::Dev),
                    expose: Some(ExposeMode::Native),
                    proxy: None,
                    providers: ProviderFilter::default(),
                    tools: ToolPolicySpec::default(),
                    catalog_integrity: None,
                    idle_timeout_secs: None,
                },
            );
            let catalog = CatalogConfig {
                api_version: "mcpgear/v1alpha1".into(),
                defaults: CatalogDefaults::default(),
                servers,
            };
            resolve_effective_servers(
                &machine,
                &catalog,
                &BTreeMap::new(),
                &MachineGitOverlay::default(),
                &LocalOverride::default(),
                None,
            )
            .unwrap()
        };

        let both = make_resolved(AuthSpec::Oauth2 {
            scopes: vec![],
            client_id: Some("cid-1".into()),
            cimd_url: Some("https://client.example.com/meta.json".into()),
            quirk_profile: None,
        });
        assert!(matches!(
            both["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));

        let bad_cid = make_resolved(AuthSpec::Oauth2 {
            scopes: vec![],
            client_id: Some("bad space".into()),
            cimd_url: None,
            quirk_profile: None,
        });
        assert!(matches!(
            bad_cid["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));

        let bad_cimd = make_resolved(AuthSpec::Oauth2 {
            scopes: vec![],
            client_id: None,
            cimd_url: Some("http://127.0.0.1/meta.json".into()),
            quirk_profile: None,
        });
        assert!(matches!(
            bad_cimd["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));

        let bad_quirk = make_resolved(AuthSpec::Oauth2 {
            scopes: vec![],
            client_id: None,
            cimd_url: None,
            quirk_profile: Some("../evil".into()),
        });
        assert!(matches!(
            bad_quirk["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));

        let valid = make_resolved(AuthSpec::Oauth2 {
            scopes: vec![],
            client_id: None,
            cimd_url: Some("https://client.example.com/meta.json".into()),
            quirk_profile: Some("expo".into()),
        });
        assert_eq!(valid["srv"].status, ServerPolicyStatus::Allowed);

        // Disabled HTTP server with conflicting client_id + cimd_url MUST still fail validate!
        let mut disabled_servers = BTreeMap::new();
        disabled_servers.insert(
            "srv".into(),
            ServerSpec {
                repo_only: false,
                description: "Disabled OAuth test".into(),
                transport: TransportSpec::Http {
                    url: "https://mcp.example.com/mcp".into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Oauth2 {
                    scopes: vec![],
                    client_id: Some("cid-1".into()),
                    cimd_url: Some("https://client.example.com/meta.json".into()),
                    quirk_profile: None,
                },
                credential_class: Some(CredentialClass::Dev),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        let disabled_catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: disabled_servers,
        };
        let mut disable_ov = LocalOverride::default();
        disable_ov.disabled.insert("srv".into());
        let disabled_resolved = resolve_effective_servers(
            &machine,
            &disabled_catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &disable_ov,
            None,
        )
        .unwrap();
        assert!(matches!(
            disabled_resolved["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));

        // Hand-edited Stdio server with conflicting OAuth2 fields MUST also fail validate!
        let mut stdio_machine = sample_machine();
        stdio_machine.bindings.insert(
            "srv".into(),
            ServerBinding {
                repo: None,
                credential_class: CredentialClass::Dev,
                canonical_origin: None,
                resource: None,
                issuer: None,
                expected_identity: None,
                allowed_secret_refs: BTreeSet::new(),
                allowed_env_refs: BTreeMap::new(),
                command: Some("/usr/bin/env".into()),
                argv: Some(vec![]),
                command_sha256: None,
                remote_server: None,
            },
        );
        let mut stdio_servers = BTreeMap::new();
        stdio_servers.insert(
            "srv".into(),
            ServerSpec {
                repo_only: false,
                description: "Stdio OAuth test".into(),
                transport: TransportSpec::Stdio {
                    command: "/usr/bin/env".into(),
                    args: vec![],
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateless,
                },
                auth: AuthSpec::Oauth2 {
                    scopes: vec![],
                    client_id: Some("cid-1".into()),
                    cimd_url: Some("https://client.example.com/meta.json".into()),
                    quirk_profile: None,
                },
                credential_class: Some(CredentialClass::Dev),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        let stdio_catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: stdio_servers,
        };
        let stdio_resolved = resolve_effective_servers(
            &stdio_machine,
            &stdio_catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &LocalOverride::default(),
            None,
        )
        .unwrap();
        assert!(matches!(
            stdio_resolved["srv"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));
    }
}
