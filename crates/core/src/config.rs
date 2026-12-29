use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Monotonic credential-class lattice: `Public < Dev < Personal < Prod`.
/// Git overlays may only raise a server's credential class, never lower it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum CredentialClass {
    Public = 0,
    Dev = 1,
    #[default]
    Personal = 2,
    Prod = 3,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TrustTier {
    Personal,
    DevHeadless,
    Ci,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum ExposeMode {
    #[default]
    Native,
    Folder,
    Both,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
pub enum ProxyMode {
    #[default]
    Uds,
    LoopbackHttp,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum StdioLifecycle {
    #[default]
    Stateful,
    Stateless,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[derive(Default)]
pub enum CatalogIntegrityMode {
    Off,
    #[default]
    Warn,
    Enforce,
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AgentKind {
    Claude,
    Codex,
    Antigravity,
    Cursor,
    GeminiCli,
    #[serde(rename = "opencode", alias = "open-code")]
    OpenCode,
    Windsurf,
}

impl AgentKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Cursor => "cursor",
            Self::GeminiCli => "gemini-cli",
            Self::OpenCode => "opencode",
            Self::Windsurf => "windsurf",
        }
    }

    pub fn all() -> [Self; 7] {
        [
            Self::Claude,
            Self::Codex,
            Self::Antigravity,
            Self::Cursor,
            Self::GeminiCli,
            Self::OpenCode,
            Self::Windsurf,
        ]
    }
}

/// Machine-local non-Git trust root (`machine.toml`).
/// For `dev-headless` and `ci`, MUST reside at `/etc/mcpgear/machine.toml` owned by root.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineConfig {
    pub schema_version: u32,
    pub machine_id: String,
    pub trust_tier: TrustTier,
    pub max_credential_classes: BTreeSet<CredentialClass>,
    #[serde(default)]
    pub headless: bool,
    #[serde(default)]
    pub lock_write: bool,
    #[serde(default)]
    pub approver_keys: Vec<String>,
    #[serde(default)]
    pub secret_brokers: BTreeMap<String, SecretBrokerConfig>,
    #[serde(default)]
    pub env_allowlist: EnvAllowlist,
    #[serde(default)]
    pub adapters: AdapterMachineConfigs,
    #[serde(default)]
    pub bindings: BTreeMap<String, ServerBinding>,
    /// Phase 3 opt-in Option B Tailnet Dev Gateway hub config (requires `--features tailnet-gateway`).
    /// Structurally restricted to `max_credential_classes <= Dev` (never Personal/Prod!).
    #[serde(default)]
    pub gateway: Option<GatewayHubConfig>,
}

/// Option B Tailnet / Shared Dev Gateway hub configuration (non-Git, machine-local only).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayHubConfig {
    /// Listen socket address (MUST be a Tailnet or loopback IP:port; NEVER `0.0.0.0` or `::`).
    pub listen_addr: String,
    /// Optional explicit Tailscale LocalAPI Unix socket path (defaults to platform standard).
    #[serde(default)]
    pub tailscale_socket: Option<PathBuf>,
    /// Required Tailnet MagicDNS suffix (e.g. `tailnet-name.ts.net`) verified against WhoIs.
    #[serde(default)]
    pub required_tailnet: Option<String>,
    /// Machine-local enrolled peer policies keyed by logical peer label.
    #[serde(default)]
    pub peers: BTreeMap<String, GatewayPeerPolicy>,
}

/// Non-Git machine-local per-peer allowlist for Option B Tailnet Dev Gateway.
/// Read-only by default; `confirm`-tier tools are NEVER exported remotely.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayPeerPolicy {
    /// Exact enrolled Tailscale DNSName (trailing dot optional) verified via WhoIs.
    pub node_name: String,
    /// Optional stable Tailscale NodeKey (`nodekey:...`) pinned against WhoIs `Node.Key`
    /// to prevent DNSName reassignment from inheriting grants.
    #[serde(default)]
    pub node_key: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Read-only by default! Must be explicitly `true` to permit non-readonly allowlisted tools.
    #[serde(default)]
    pub allow_write: bool,
    /// Explicit map of `server_id -> allowed tool names` exported to this peer.
    #[serde(default)]
    pub allowed_servers: BTreeMap<String, BTreeSet<String>>,
    /// Sliding-window per-peer rate limit (requests per minute; bounded 1..=6000).
    #[serde(default = "default_gateway_rpm")]
    pub max_requests_per_minute: u32,
}

fn default_gateway_rpm() -> u32 {
    60
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretBrokerConfig {
    /// Fixed argv template (no shell invocation). `{key}` is replaced as a single element.
    pub argv: Vec<String>,
    pub key_pattern: String,
    #[serde(default = "default_broker_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_broker_max_bytes")]
    pub max_output_bytes: usize,
    #[serde(default)]
    pub binary_sha256: Option<String>,
}

fn default_broker_timeout_ms() -> u64 {
    5000
}

fn default_broker_max_bytes() -> usize {
    8192
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvAllowlist {
    #[serde(default)]
    pub vars: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdapterMachineConfigs {
    #[serde(default)]
    pub claude: ProviderMachineConfig,
    #[serde(default)]
    pub codex: ProviderMachineConfig,
    #[serde(default)]
    pub antigravity: ProviderMachineConfig,
    #[serde(default)]
    pub cursor: OptInProviderMachineConfig,
    #[serde(default)]
    pub gemini_cli: OptInProviderMachineConfig,
    #[serde(default)]
    pub opencode: OptInProviderMachineConfig,
    #[serde(default)]
    pub windsurf: OptInProviderMachineConfig,
}

/// Opt-in extra-editor adapter config whose `enabled` ALWAYS defaults to `false`,
/// even when a `[adapters.<editor>]` table overrides `config_path` or `skills_dir`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptInProviderMachineConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    #[serde(default)]
    pub skills_dir: Option<PathBuf>,
    #[serde(default)]
    pub extra_config_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderMachineConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    #[serde(default)]
    pub skills_dir: Option<PathBuf>,
    #[serde(default)]
    pub extra_config_paths: Vec<PathBuf>,
}

impl Default for ProviderMachineConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            config_path: None,
            skills_dir: None,
            extra_config_paths: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

impl MachineConfig {
    pub fn server_scope(&self, id: &str) -> &'static str {
        if self.bindings.get(id).is_some_and(|b| b.repo.is_some()) {
            "repo"
        } else {
            "global"
        }
    }
}

/// Mandatory machine-local binding pinning every credential-bearing or stdio server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerBinding {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<crate::workspace::RepoPin>,
    pub credential_class: CredentialClass,
    #[serde(default)]
    pub canonical_origin: Option<String>,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub issuer: Option<String>,
    #[serde(default)]
    pub expected_identity: Option<ExpectedIdentity>,
    #[serde(default)]
    pub allowed_secret_refs: BTreeSet<String>,
    /// Exact pinned mapping of stdio `env` variable name -> allowed `secret_ref`
    /// (prevents Git from redirecting a secret into `NODE_OPTIONS` / `LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`).
    #[serde(default)]
    pub allowed_env_refs: BTreeMap<String, String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    #[serde(default)]
    pub command_sha256: Option<String>,
    /// Optional pinned remote server ID for `TransportSpec::Gateway` bindings.
    #[serde(default)]
    pub remote_server: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedIdentity {
    #[serde(default)]
    pub account_id: Option<String>,
    #[serde(default)]
    pub tenant_id: Option<String>,
    #[serde(default)]
    pub email_domain: Option<String>,
    /// Opt-in server-scoped opaque OAuth 2.1 grant binding for authorization servers that do not
    /// issue OIDC `id_token` or `userinfo_endpoint` (must equal the exact server ID so aliases
    /// never share token families).
    #[serde(default)]
    pub opaque_grant_server: Option<String>,
}

/// Git-synced declarative catalog (`~/.config/mcpgear/mcpgear.yaml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogConfig {
    #[serde(rename = "apiVersion")]
    pub api_version: String,
    #[serde(default)]
    pub defaults: CatalogDefaults,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogDefaults {
    #[serde(default)]
    pub expose: ExposeMode,
    #[serde(default)]
    pub proxy: ProxyMode,
    #[serde(default)]
    pub credential_class: CredentialClass,
    #[serde(default)]
    pub catalog_integrity: CatalogIntegrityMode,
    #[serde(default = "default_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
}

impl Default for CatalogDefaults {
    fn default() -> Self {
        Self {
            expose: ExposeMode::Native,
            proxy: ProxyMode::Uds,
            credential_class: CredentialClass::Personal,
            catalog_integrity: CatalogIntegrityMode::Warn,
            idle_timeout_secs: default_idle_timeout_secs(),
        }
    }
}

fn default_idle_timeout_secs() -> u64 {
    300
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerSpec {
    /// Fail closed even on hosts missing the corresponding machine-local binding.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repo_only: bool,
    pub description: String,
    pub transport: TransportSpec,
    #[serde(default)]
    pub auth: AuthSpec,
    #[serde(default)]
    pub credential_class: Option<CredentialClass>,
    #[serde(default)]
    pub expose: Option<ExposeMode>,
    #[serde(default)]
    pub proxy: Option<ProxyMode>,
    #[serde(default)]
    pub providers: ProviderFilter,
    #[serde(default)]
    pub tools: ToolPolicySpec,
    #[serde(default)]
    pub catalog_integrity: Option<CatalogIntegrityMode>,
    #[serde(default)]
    pub idle_timeout_secs: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum TransportSpec {
    Stdio {
        command: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env_refs: BTreeMap<String, String>,
        #[serde(default)]
        lifecycle: StdioLifecycle,
    },
    Http {
        url: String,
        #[serde(default)]
        header_refs: BTreeMap<String, String>,
    },
    /// Outbound client transport targeting an Option B Tailnet Dev Gateway hub (`credential_class <= Dev`).
    Gateway {
        hub_url: String,
        remote_server: String,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub enum AuthSpec {
    #[default]
    None,
    Bearer {
        secret_ref: String,
    },
    Oauth2 {
        #[serde(default)]
        scopes: Vec<String>,
        #[serde(default)]
        client_id: Option<String>,
        #[serde(default)]
        cimd_url: Option<String>,
        #[serde(default)]
        quirk_profile: Option<String>,
    },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderFilter {
    #[serde(default)]
    pub include: Vec<AgentKind>,
    #[serde(default)]
    pub exclude: Vec<AgentKind>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicySpec {
    /// Mode B allowlist: explicitly allowed tools for `mcpgear call`.
    #[serde(default)]
    pub allow: BTreeSet<String>,
    /// v0.2 confirm-tier tools requiring single-use OS human-presence approval (exit 7).
    #[serde(default)]
    pub confirm: BTreeSet<String>,
    #[serde(default)]
    pub deny: BTreeSet<String>,
}

/// Composable Git profile (`~/.config/mcpgear/profiles/<name>.yaml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileConfig {
    #[serde(default)]
    pub servers: BTreeSet<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, NarrowOverride>,
}

/// Machine Git overlay (`~/.config/mcpgear/machines/<id>.yaml`) — narrow-only!
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineGitOverlay {
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, NarrowOverride>,
}

/// Gitignored machine-local ephemeral toggles (`local.override.yaml`) — narrow-only!
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalOverride {
    #[serde(default)]
    pub active_profiles: Option<BTreeSet<String>>,
    #[serde(default)]
    pub disabled: BTreeSet<String>,
    #[serde(default)]
    pub enabled: BTreeSet<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, NarrowOverride>,
}

/// Workspace-local `.mcpgear.yaml` — v0.1 supports ONLY narrowing!
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceOverlay {
    #[serde(default)]
    pub profiles: Option<BTreeSet<String>>,
    #[serde(default)]
    pub disable: BTreeSet<String>,
    #[serde(default)]
    pub overrides: BTreeMap<String, NarrowOverride>,
}

/// Narrow-only server override (cannot change transport, URL, binary, args, or secret_ref).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NarrowOverride {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub credential_class: Option<CredentialClass>,
    #[serde(default)]
    pub expose: Option<ExposeMode>,
    #[serde(default)]
    pub deny_tools: BTreeSet<String>,
    #[serde(default)]
    pub allow_tools_intersect: Option<BTreeSet<String>>,
}

/// Canonical runtime and config paths for `mcpgear`.
#[derive(Debug, Clone)]
pub struct McpgearPaths {
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub materialized_dir: PathBuf,
    pub run_dir: PathBuf,
    pub machine_toml: PathBuf,
}

impl McpgearPaths {
    pub fn discover() -> Self {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let config_dir = std::env::var_os("MCPGEAR_CONFIG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config").join("mcpgear"));
        let state_dir = std::env::var_os("MCPGEAR_STATE_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local").join("state").join("mcpgear"));
        let materialized_dir = std::env::var_os("MCPGEAR_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".mcpgear"));
        let run_dir = std::env::var_os("MCPGEAR_RUN_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| state_dir.join("run"));

        let etc_machine = PathBuf::from("/etc/mcpgear/machine.toml");
        // Security invariant: if root-owned /etc/mcpgear/machine.toml exists, NEVER let
        // MCPGEAR_MACHINE_TOML redirect away from it to a user-writable `personal` file!
        let machine_toml = if etc_machine.exists() {
            etc_machine
        } else {
            std::env::var_os("MCPGEAR_MACHINE_TOML")
                .map(PathBuf::from)
                .unwrap_or_else(|| state_dir.join("machine.toml"))
        };

        Self {
            config_dir,
            state_dir,
            materialized_dir,
            run_dir,
            machine_toml,
        }
    }

    pub fn data_socket(&self) -> PathBuf {
        self.run_dir.join("data.sock")
    }

    /// Held by the running daemon for its whole lifetime.
    pub fn daemon_lock_path(&self) -> PathBuf {
        self.run_dir.join("data.sock.lock")
    }

    pub fn control_socket(&self) -> PathBuf {
        self.run_dir.join("control.sock")
    }

    pub fn catalog_path(&self) -> PathBuf {
        self.config_dir.join("mcpgear.yaml")
    }

    pub fn locks_dir(&self) -> PathBuf {
        self.config_dir.join("locks")
    }

    pub fn local_override_path(&self) -> PathBuf {
        self.config_dir.join("local.override.yaml")
    }

    pub fn managed_state_path(&self) -> PathBuf {
        self.state_dir.join("managed-state.json")
    }

    pub fn approvals_path(&self) -> PathBuf {
        self.state_dir.join("approvals.json")
    }

    pub fn oauth_tokens_path(&self) -> PathBuf {
        self.state_dir.join("oauth-tokens.json")
    }

    pub fn trusted_repos_path(&self) -> PathBuf {
        self.state_dir.join("trusted-repos.json")
    }

    pub fn spill_dir(&self) -> PathBuf {
        self.state_dir.join("spill")
    }

    pub fn audit_log_path(&self) -> PathBuf {
        self.state_dir.join("audit.jsonl")
    }

    pub fn load_machine_config(&self) -> Result<MachineConfig, ConfigError> {
        load_toml(&self.machine_toml)
    }

    pub fn load_catalog(&self) -> Result<CatalogConfig, ConfigError> {
        load_yaml(&self.catalog_path())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse TOML {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("failed to parse YAML {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
}

pub fn load_toml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&raw).map_err(|source| ConfigError::Toml {
        path: path.to_path_buf(),
        source,
    })
}

pub fn load_yaml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_yaml::from_str(&raw).map_err(|source| ConfigError::Yaml {
        path: path.to_path_buf(),
        source,
    })
}
