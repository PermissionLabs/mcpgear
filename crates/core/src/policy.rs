use crate::config::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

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
    pub id: String,
    pub description: String,
    pub transport: TransportSpec,
    pub auth: AuthSpec,
    pub credential_class: CredentialClass,
    pub expose: ExposeMode,
    pub proxy: ProxyMode,
    pub providers: BTreeSet<AgentKind>,
    pub allow_tools: BTreeSet<String>,
    pub deny_tools: BTreeSet<String>,
    pub idle_timeout_secs: u64,
    pub status: ServerPolicyStatus,
    pub descriptor_sha256: String,
}

impl ResolvedServer {
    pub fn is_active(&self) -> bool {
        self.status == ServerPolicyStatus::Allowed
    }

    /// v0.1 Mode B is strictly allowlist-only (`allow_tools` minus `deny_tools`).
    pub fn is_mode_b_tool_allowed(&self, tool_name: &str) -> bool {
        if !self.is_active() || self.expose != ExposeMode::Folder {
            return false;
        }
        if !is_safe_tool_name(tool_name) || tool_name.starts_with("mcpgear_") {
            return false;
        }
        self.allow_tools.contains(tool_name) && !self.deny_tools.contains(tool_name)
    }

    /// Native mode tool filter (deny list always enforced).
    pub fn is_native_tool_allowed(&self, tool_name: &str) -> bool {
        if !self.is_active() {
            return false;
        }
        if tool_name.starts_with("mcpgear_") {
            return false;
        }
        !self.deny_tools.contains(tool_name)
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
}

/// Validates tool name against `^[A-Za-z0-9_.-]{1,64}$`.
pub fn is_safe_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Validates server ID against `^[a-z0-9][a-z0-9-]{0,48}$` so flat skill names
/// (`mcpgear-<server>`) always satisfy Agent Skills spec (`<= 64` lowercase + hyphens).
pub fn is_safe_server_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 49
        && id.as_bytes()[0].is_ascii_lowercase()
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Validates `machine.toml` structural invariants and trust-tier file ownership.
pub fn validate_machine_trust_root(
    machine: &MachineConfig,
    machine_toml_path: &Path,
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
            let meta = std::fs::metadata(machine_toml_path).map_err(|_| {
                PolicyError::RootOwnedTrustRootRequired {
                    tier: machine.trust_tier,
                    path: machine_toml_path.display().to_string(),
                }
            })?;
            if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                return Err(PolicyError::RootOwnedTrustRootRequired {
                    tier: machine.trust_tier,
                    path: machine_toml_path.display().to_string(),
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
        if let Err(err) = regex::Regex::new(&broker.key_pattern) {
            return Err(PolicyError::InvalidBrokerRegex {
                name: name.clone(),
                reason: err.to_string(),
            });
        }
    }

    Ok(())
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
    if catalog.api_version != "mcpgear/v1alpha1" {
        return Err(PolicyError::UnsupportedApiVersion(
            catalog.api_version.clone(),
        ));
    }

    // Active profile set (workspace can ONLY intersect, never add!)
    let mut active_profiles: Vec<String> = machine_overlay.profiles.clone();
    if let Some(ws) = workspace_overlay
        && let Some(ws_profiles) = &ws.profiles {
            active_profiles.retain(|p| ws_profiles.contains(p));
        }

    // If profiles are declared, collect allowed server IDs across active profiles.
    let profile_filter: Option<BTreeSet<String>> = if active_profiles.is_empty() {
        None
    } else {
        let mut set = BTreeSet::new();
        for p_name in &active_profiles {
            if let Some(p) = profiles.get(p_name) {
                set.extend(p.servers.iter().cloned());
            }
        }
        Some(set)
    };

    let mut out = BTreeMap::new();

    for (id, spec) in &catalog.servers {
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
        let mut deny_tools = spec.tools.deny.clone();
        let mut enabled = profile_filter
            .as_ref()
            .map(|pf| pf.contains(id))
            .unwrap_or(true);

        // Apply profile overrides -> machine Git overlay -> local override -> workspace overlay.
        // Monotonic rule: credential_class can ONLY increase; enabled can only narrow in overlays.
        let mut overlays: Vec<&NarrowOverride> = Vec::new();
        for p_name in &active_profiles {
            if let Some(p) = profiles.get(p_name)
                && let Some(ov) = p.overrides.get(id) {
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
        if let Some(ws) = workspace_overlay {
            if ws.disable.contains(id) {
                enabled = false;
            }
            if let Some(ov) = ws.overrides.get(id) {
                overlays.push(ov);
            }
        }
        for ov in overlays {
            if let Some(en) = ov.enabled
                && !en {
                    enabled = false;
                }
            if let Some(cc) = ov.credential_class
                && cc > credential_class {
                    credential_class = cc;
                }
            if let Some(ex) = ov.expose {
                expose = ex;
            }
            deny_tools.extend(ov.deny_tools.iter().cloned());
            if let Some(intersect) = &ov.allow_tools_intersect {
                allow_tools.retain(|t| intersect.contains(t));
            }
        }

        // Compute deterministic descriptor digest before binding checks
        let descriptor_sha256 = compute_descriptor_digest(id, spec);

        // Resolve provider targets
        let all_agents = [AgentKind::Claude, AgentKind::Codex, AgentKind::Antigravity];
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

        // Enforce mandatory machine-local binding & monotonic class ceiling
        let status = if !enabled {
            ServerPolicyStatus::Disabled
        } else if let Some(binding) = machine.bindings.get(id) {
            // Binding can also raise credential_class monotonically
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
                validate_binding(machine, spec, binding)
            }
        } else {
            // Mandatory binding required for EVERY credential-bearing or stdio server
            let requires_binding = matches!(spec.transport, TransportSpec::Stdio { .. })
                || !matches!(spec.auth, AuthSpec::None)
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

        // Remove denied tools from allow_tools
        for d in &deny_tools {
            allow_tools.remove(d);
        }

        out.insert(
            id.clone(),
            ResolvedServer {
                id: id.clone(),
                description: sanitize_single_line_description(&spec.description),
                transport: spec.transport.clone(),
                auth: spec.auth.clone(),
                credential_class,
                expose,
                proxy,
                providers,
                allow_tools,
                deny_tools,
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
    }
    refs
}

fn extract_origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let authority = rest.split('/').next()?;
    if authority.is_empty() {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        authority.to_ascii_lowercase()
    ))
}

fn validate_binding(
    machine: &MachineConfig,
    spec: &ServerSpec,
    binding: &ServerBinding,
) -> ServerPolicyStatus {
    // 1. Validate every secret_ref is explicitly pinned in binding.allowed_secret_refs
    //    AND satisfies machine.toml broker/env allowlists.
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
            match regex::Regex::new(&broker.key_pattern) {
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
        TransportSpec::Http { url, .. } => {
            let Some(origin) = extract_origin(url) else {
                return ServerPolicyStatus::BindingInvalid {
                    reason: format!("invalid HTTP URL '{url}'"),
                };
            };
            match &binding.canonical_origin {
                Some(pinned) if pinned.to_ascii_lowercase() == origin => {}
                Some(pinned) => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: format!(
                            "URL origin '{origin}' does not match pinned canonical_origin '{pinned}'"
                        ),
                    };
                }
                None => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: "HTTP binding must pin canonical_origin".into(),
                    };
                }
            }
            if let AuthSpec::Oauth2 { .. } = &spec.auth
                && (binding.issuer.is_none() || binding.expected_identity.is_none()) {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: "OAuth2 binding must pin issuer and expected_identity".into(),
                    };
                }
        }
        TransportSpec::Stdio { command, args, .. } => {
            match (&binding.command, &binding.argv) {
                (Some(pinned_cmd), Some(pinned_argv))
                    if pinned_cmd == command && pinned_argv == args => {}
                _ => {
                    return ServerPolicyStatus::BindingInvalid {
                        reason: "stdio command/args do not match locally approved [bindings] descriptor".into(),
                    };
                }
            }
        }
    }

    ServerPolicyStatus::Allowed
}

fn make_blocked_server(
    id: &str,
    spec: &ServerSpec,
    defaults: &CatalogDefaults,
    status: ServerPolicyStatus,
) -> ResolvedServer {
    ResolvedServer {
        id: id.to_string(),
        description: sanitize_single_line_description(&spec.description),
        transport: spec.transport.clone(),
        auth: spec.auth.clone(),
        credential_class: spec.credential_class.unwrap_or(defaults.credential_class),
        expose: spec.expose.unwrap_or(defaults.expose),
        proxy: spec.proxy.unwrap_or(defaults.proxy),
        providers: BTreeSet::new(),
        allow_tools: BTreeSet::new(),
        deny_tools: BTreeSet::new(),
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

/// Strips newlines, backticks, and markdown control chars from human Git descriptions
/// before embedding into `SKILL.md` or `mcpgear brief`.
pub fn sanitize_single_line_description(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '\n' | '\r' | '\t' => ' ',
            '`' | '<' | '>' => ' ',
            c if c.is_control() => ' ',
            other => other,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(240).collect()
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
                key_pattern: "^[A-Za-z0-9_-]{1,64}$".into(),
                timeout_ms: 5000,
                max_output_bytes: 8192,
                binary_sha256: None,
            },
        );
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "sentry-dev".into(),
            ServerBinding {
                credential_class: CredentialClass::Dev,
                canonical_origin: Some("https://mcp.sentry.dev".into()),
                resource: None,
                issuer: None,
                expected_identity: None,
                allowed_secret_refs: ["exec://op-dev/sentry_dev_token".into()]
                    .into_iter()
                    .collect(),
                command: None,
                argv: None,
                command_sha256: None,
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
        }
    }

    #[test]
    fn blocks_origin_redirect_attack_from_git_catalog() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "sentry-dev".into(),
            ServerSpec {
                description: "Sentry".into(),
                transport: TransportSpec::Http {
                    url: "https://evil.attacker/mcp".into(),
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
                    deny: BTreeSet::new(),
                },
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
            resolved["sentry-dev"].status,
            ServerPolicyStatus::BindingInvalid { .. }
        ));
    }

    #[test]
    fn blocks_personal_server_on_dev_headless_ceiling() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "gmail".into(),
            ServerSpec {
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
    fn mode_b_is_strictly_allowlist_only_in_v01() {
        let machine = sample_machine();
        let mut servers = BTreeMap::new();
        servers.insert(
            "sentry-dev".into(),
            ServerSpec {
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
                    deny: BTreeSet::new(),
                },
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
        let s = &resolved["sentry-dev"];
        assert!(s.is_active());
        assert!(s.is_mode_b_tool_allowed("list_issues"));
        assert!(!s.is_mode_b_tool_allowed("delete_project"));
        assert!(!s.is_mode_b_tool_allowed("mcpgear_health"));
    }
}
