mod project;
mod proxy;

use project::cmd_project;

use crate::proxy::cmd_proxy;
use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use mcpgear_agent_adapters::claude::ClaudeAdapter;
use mcpgear_agent_adapters::codegen::{CodegenLang, generate_sdk_wrappers};
use mcpgear_agent_adapters::{default_adapters, expand_tilde};
use mcpgear_agent_adapters::hooks::{
    export_permissions_for_agent, render_launchd_plist, render_pretool_guard_script,
    render_systemd_units,
};
use mcpgear_agent_adapters::import::{
    AddServerInput, AddTransportInput, ImportAuthConfig, ImportOptions, ImportSummary,
    ImportedServerPlan, apply_import_plans, apply_import_plans_locked, compute_import_plan_digest,
    lock_config_files, lock_config_files_if_writable, plan_add_server,
    plan_import_from_file_with_options, remove_server_from_configs,
    remove_server_from_configs_locked,
};
use mcpgear_agent_adapters::skills::{
    MaterializeReport, detect_foreign_host_skills, materialize_mode_b,
};
use mcpgear_auth::{
    GateAvailability, HumanPresenceGate, OAuthError, OAuthFamilyManager, OAuthQuirkRegistry,
    PresenceOutcome, PresencePrompt, build_oauth_http_client,
    collect_other_pinned_oauth_families, compute_family_id, compute_identity_digest,
    execute_oauth_login_record, is_valid_oauth_scope_token, probe_oauth_discovery,
    sanitize_account_label, sanitize_remote_display,
};
use mcpgear_core::approvals::{ApprovalsStore, TrustedReposStore};
use mcpgear_core::config::*;
use mcpgear_core::workspace::{
    RepoPin, Workspace, load_profiles_map, load_machine_git_overlay, optional_policy,
};
use mcpgear_core::policy::{load_and_validate_machine_trust_root, resolve_for_workspace};
use mcpgear_core::locks::{
    CatalogSnapshot, diff_catalogs, load_signed_lock, lockfile_path, save_signed_lock,
    sign_catalog_snapshot, verify_signed_lock,
};
use mcpgear_core::merge::{
    ManagedState, MergeChange, MergeConflict, atomic_write_preserving_symlink, sha256_bytes,
};
use mcpgear_core::policy::{
    ServerPolicyStatus, is_safe_oauth_url_chars, parse_canonical_origin, resolve_effective_servers,
    validate_cimd_url, validate_machine_trust_root, validate_oauth_client_id,
};
use mcpgear_core::shaping::{
    CALL_ENVELOPE_SCHEMA, CallEnvelope, ExecutionOutcome, ShapingOptions, shape_envelope,
    shape_json, shape_text,
};
use mcpgear_daemon::{
    ControlRequest, DaemonConfig, DaemonRequest, DaemonResponse, IpcError, run_daemon,
    send_control_request, send_daemon_request, send_daemon_request_checked,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "mcpgear",
    version = env!("MCPGEAR_BUILD_VERSION"),
    about = "Ultra-lightweight Rust switchgear for MCP across Claude Code, Codex CLI, and Antigravity"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliTrustTier {
    Personal,
    DevHeadless,
    Ci,
}

impl From<CliTrustTier> for TrustTier {
    fn from(v: CliTrustTier) -> Self {
        match v {
            CliTrustTier::Personal => TrustTier::Personal,
            CliTrustTier::DevHeadless => TrustTier::DevHeadless,
            CliTrustTier::Ci => TrustTier::Ci,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAgent {
    Claude,
    Codex,
    Antigravity,
    Cursor,
    GeminiCli,
    #[value(name = "opencode")]
    OpenCode,
    Windsurf,
}

impl From<CliAgent> for AgentKind {
    fn from(v: CliAgent) -> Self {
        match v {
            CliAgent::Claude => AgentKind::Claude,
            CliAgent::Codex => AgentKind::Codex,
            CliAgent::Antigravity => AgentKind::Antigravity,
            CliAgent::Cursor => AgentKind::Cursor,
            CliAgent::GeminiCli => AgentKind::GeminiCli,
            CliAgent::OpenCode => AgentKind::OpenCode,
            CliAgent::Windsurf => AgentKind::Windsurf,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliAdoptAgent {
    All,
    Claude,
    Codex,
    Antigravity,
    Cursor,
    GeminiCli,
    #[value(name = "opencode")]
    OpenCode,
    Windsurf,
}

impl CliAdoptAgent {
    fn into_single(self) -> Option<AgentKind> {
        match self {
            CliAdoptAgent::All => None,
            CliAdoptAgent::Claude => Some(AgentKind::Claude),
            CliAdoptAgent::Codex => Some(AgentKind::Codex),
            CliAdoptAgent::Antigravity => Some(AgentKind::Antigravity),
            CliAdoptAgent::Cursor => Some(AgentKind::Cursor),
            CliAdoptAgent::GeminiCli => Some(AgentKind::GeminiCli),
            CliAdoptAgent::OpenCode => Some(AgentKind::OpenCode),
            CliAdoptAgent::Windsurf => Some(AgentKind::Windsurf),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliCodegenLang {
    #[value(alias = "python")]
    Py,
    #[value(alias = "typescript")]
    Ts,
    All,
}

impl From<CliCodegenLang> for CodegenLang {
    fn from(v: CliCodegenLang) -> Self {
        match v {
            CliCodegenLang::Py => CodegenLang::Python,
            CliCodegenLang::Ts => CodegenLang::TypeScript,
            CliCodegenLang::All => CodegenLang::All,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliCredentialClass {
    Public,
    Dev,
    Personal,
}

impl From<CliCredentialClass> for CredentialClass {
    fn from(v: CliCredentialClass) -> Self {
        match v {
            CliCredentialClass::Public => CredentialClass::Public,
            CliCredentialClass::Dev => CredentialClass::Dev,
            CliCredentialClass::Personal => CredentialClass::Personal,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum CliExposeMode {
    Native,
    Folder,
    Both,
}

impl From<CliExposeMode> for ExposeMode {
    fn from(v: CliExposeMode) -> Self {
        match v {
            CliExposeMode::Native => ExposeMode::Native,
            CliExposeMode::Folder => ExposeMode::Folder,
            CliExposeMode::Both => ExposeMode::Both,
        }
    }
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum CliImportAuth {
    None,
    Oauth2,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
enum CliAddAuth {
    Auto,
    None,
    Oauth2,
}

#[derive(Subcommand)]
enum Commands {
    /// Bootstrap machine-local machine.toml trust root and ~/.config/mcpgear catalog
    Init {
        #[arg(long)]
        machine: String,
        #[arg(long, value_enum, default_value = "personal")]
        trust_tier: CliTrustTier,
        #[arg(long)]
        force: bool,
    },
    /// Add a new HTTP/OAuth2 or stdio MCP server in one step (auto-discovers OAuth 2.1; human-gated)
    Add {
        /// Bind only to the Git checkout containing PATH (requires human approval)
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Server ID (^[a-z][a-z0-9-]{0,48}$, e.g. linear, playwright)
        server: String,
        /// Remote HTTPS/loopback URL, or stdio command + args after `--` (e.g. `mcpgear add linear https://mcp.linear.app/mcp` or `mcpgear add playwright -- npx -y @playwright/mcp@0.0.42`)
        target: Vec<String>,
        /// Credential class (defaults to mcpgear.yaml defaults.credential_class)
        #[arg(long, value_enum)]
        credential_class: Option<CliCredentialClass>,
        /// Exposure mode (`native`, `folder`, or `both`; defaults to `native`)
        #[arg(long, value_enum, default_value = "native")]
        expose: CliExposeMode,
        /// Restrict to specific provider(s) (repeatable; defaults to all enabled providers)
        #[arg(long = "provider", value_enum)]
        providers: Vec<CliAgent>,
        /// Authentication mode for HTTP servers (`auto` discovers OAuth 2.1, `none`, or `oauth2`)
        #[arg(long, value_enum, default_value = "auto")]
        auth: CliAddAuth,
        /// Explicit OAuth2 issuer URL (optional; auto-discovered when omitted)
        #[arg(long)]
        oauth_issuer: Option<String>,
        /// Optional pinned OAuth2 resource URL (defaults to discovered PRM resource or server URL)
        #[arg(long)]
        oauth_resource: Option<String>,
        /// OAuth2 scope(s) to request (repeatable)
        #[arg(long = "oauth-scope")]
        oauth_scopes: Vec<String>,
        /// Optional static pre-registered OAuth2 client_id (mutually exclusive with --oauth-cimd-url)
        #[arg(long)]
        oauth_client_id: Option<String>,
        /// Optional HTTPS Client ID Metadata Document URL for OAuth2 (mutually exclusive with --oauth-client-id)
        #[arg(long)]
        oauth_cimd_url: Option<String>,
        /// Optional built-in OAuth2 quirk profile name (e.g. linear, github, notion, expo)
        #[arg(long)]
        oauth_quirk: Option<String>,
        /// Optional pinned expected OAuth2 email domain (e.g. permissionlabs.dev)
        #[arg(long)]
        expected_email_domain: Option<String>,
        /// Optional pinned expected OAuth2 account/subject ID
        #[arg(long)]
        expected_account_id: Option<String>,
        /// Optional pinned expected OAuth2 tenant/org ID
        #[arg(long)]
        expected_tenant_id: Option<String>,
        /// Optional human-friendly non-secret account label (e.g. work, personal)
        #[arg(long)]
        label: Option<String>,
        /// Skip immediate browser OAuth login after adding an OAuth2 server
        #[arg(long)]
        no_login: bool,
        /// Preview what would be added without modifying machine.toml or mcpgear.yaml
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Remove an MCP server cleanly from mcpgear.yaml and machine.toml bindings (human-gated)
    Remove {
        /// Remove a checkout binding, never a global server
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        /// Server ID to remove
        server: String,
        /// Also revoke (RFC 7009) and delete stored OAuth tokens for this server
        #[arg(long)]
        revoke: bool,
        /// Preview removal without modifying files
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Safely migrate existing MCP servers from Claude/Codex/Antigravity/etc. (skips secret-bearing args/URLs; strips env/header values)
    Import {
        #[arg(long = "from", value_enum)]
        from_agent: CliAgent,
        /// Optional explicit config file path (defaults to the agent's standard config path)
        #[arg(long)]
        path: Option<PathBuf>,
        /// Import only specific server ID(s) (repeatable; matches raw or normalized ID)
        #[arg(long = "only")]
        only: Vec<String>,
        /// Normalize camelCase/snake_case source IDs (e.g. openaiDeveloperDocs -> openai-developer-docs)
        #[arg(long)]
        normalize_ids: bool,
        /// Credential class assigned to imported servers (defaults to mcpgear.yaml defaults.credential_class)
        #[arg(long, value_enum)]
        credential_class: Option<CliCredentialClass>,
        /// Exposure mode assigned to imported servers (defaults to native)
        #[arg(long, value_enum, default_value = "native")]
        expose: CliExposeMode,
        /// Restrict imported servers to specific provider(s) (repeatable; defaults to all enabled providers)
        #[arg(long = "provider", value_enum)]
        providers: Vec<CliAgent>,
        /// Authentication mode assigned to imported HTTP servers (`none` or `oauth2`)
        #[arg(long, value_enum, default_value = "none")]
        auth: CliImportAuth,
        /// Pinned OAuth2 issuer URL (required with --auth oauth2; discover via `mcpgear auth discover <url>`)
        #[arg(long)]
        oauth_issuer: Option<String>,
        /// Optional pinned OAuth2 resource URL (defaults to the imported HTTP server URL)
        #[arg(long)]
        oauth_resource: Option<String>,
        /// OAuth2 scope(s) to request (repeatable; valid only with --auth oauth2)
        #[arg(long = "oauth-scope")]
        oauth_scopes: Vec<String>,
        /// Optional static pre-registered OAuth2 client_id (valid only with --auth oauth2; mutually exclusive with --oauth-cimd-url)
        #[arg(long)]
        oauth_client_id: Option<String>,
        /// Optional HTTPS Client ID Metadata Document URL for OAuth2 (valid only with --auth oauth2; mutually exclusive with --oauth-client-id)
        #[arg(long)]
        oauth_cimd_url: Option<String>,
        /// Optional built-in OAuth2 quirk profile name (valid only with --auth oauth2; e.g. linear, github, notion, expo)
        #[arg(long)]
        oauth_quirk: Option<String>,
        /// Pinned expected OAuth2 email domain (e.g. example.com)
        #[arg(long)]
        expected_email_domain: Option<String>,
        /// Pinned expected OAuth2 account/subject ID
        #[arg(long)]
        expected_account_id: Option<String>,
        /// Pinned expected OAuth2 tenant/org ID
        #[arg(long)]
        expected_tenant_id: Option<String>,
        /// Preview the import plan without modifying machine.toml or mcpgear.yaml
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Validate machine.toml trust root, mandatory bindings, and catalog schema
    Validate {
        #[arg(long)]
        json: bool,
    },
    /// Manage the local mcpgeard daemon
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Native MCP stdio bridge invoked by Claude Code, Codex CLI, and Antigravity
    Proxy { server: String },
    /// Enforce bindings/policy, 3-way merge native configs, and materialize Mode B skills
    Sync {
        /// Sync only project entries in the Git checkout containing PATH
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Target specific already-managed server IDs to resolve 3-way conflicts
        #[arg(long = "force")]
        force_ids: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Explicitly adopt a pre-existing unmanaged provider entry into mcpgear ownership
    Adopt {
        server: String,
        #[arg(long, value_enum)]
        agent: CliAdoptAgent,
    },
    /// Show server exposure mode, policy status, and daemon health
    Status {
        /// Inspect this Git checkout instead of the current working directory
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Emit sanitized, bounded orchestrator handoff brief (~2 KB cap, zero probing)
    Brief {
        #[arg(long = "for", value_enum)]
        for_agent: Option<CliAgent>,
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        markdown: bool,
    },
    /// Enable a disabled server locally (non-public servers require OS human presence via control.sock)
    On { server: String },
    /// Disable a server locally in gitignored local.override.yaml
    Off { server: String },
    /// Invoke a Mode B allowlisted or confirm-tier tool via mcpgeard (exit codes 0-7)
    Call {
        server: String,
        tool: String,
        /// JSON object arguments (prefer --stdin for sensitive values; argv is visible in `ps`)
        #[arg(long)]
        json: Option<String>,
        /// Read JSON object arguments from stdin
        #[arg(long)]
        stdin: bool,
        /// Scalar key=value argument sugar (repeatable; avoid for sensitive values)
        #[arg(long = "arg")]
        scalar_args: Vec<String>,
        /// Comma-separated field names to project from structured JSON output
        #[arg(long, value_delimiter = ',')]
        fields: Option<Vec<String>>,
        /// Truncate output to at most N bytes (minimum 256) with 0600 redacted spill file
        #[arg(long)]
        max_bytes: Option<usize>,
        /// Compact JSON output
        #[arg(long)]
        compact: bool,
        /// Emit guaranteed-valid versioned JSON envelope (`mcpgear.call.v1`) even on overflow
        #[arg(long)]
        envelope: bool,
        /// Emit raw redacted MCP content items as JSON
        #[arg(long)]
        raw: bool,
        /// Approved single-use confirmation ticket ID (for confirm-tier tools)
        #[arg(long)]
        ticket: Option<String>,
    },
    /// List Mode B MCP resources for an enabled server
    Resources {
        server: String,
        #[arg(long)]
        json: bool,
    },
    /// Read a Mode B MCP resource URI (binary blobs spilled to 0600 files)
    Read {
        server: String,
        uri: String,
        #[arg(long)]
        max_bytes: Option<usize>,
        #[arg(long)]
        raw: bool,
        #[arg(long)]
        envelope: bool,
    },
    /// Generate thin Python/TypeScript Mode B SDK wrappers (`mcpgear call --stdin --envelope`)
    Codegen {
        /// Language target (`py`, `ts`, or `all`)
        #[arg(long, value_enum, default_value = "all")]
        lang: CliCodegenLang,
        /// Optional single server ID to generate wrappers for
        #[arg(long)]
        server: Option<String>,
        /// Output directory (defaults to `~/.mcpgear/sdk`)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Unified OAuth 2.1 PKCE login, status, and revocation (human-gated)
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Diff live server catalog against SSH-signed locks/<server>.json
    Diff {
        server: String,
        #[arg(long)]
        json: bool,
    },
    /// Manage SSH-signed per-server catalog integrity lockfiles (`locks/<server>.json`)
    Lock {
        /// Approve and sign the live catalog for `<server>` (requires lock_write = true)
        #[arg(long)]
        approve: String,
        /// Path to SSH private key for `ssh-keygen -Y sign`
        #[arg(long)]
        key: PathBuf,
        /// Signer principal identity (defaults to `$USER@mcpgear`)
        #[arg(long)]
        principal: Option<String>,
    },
    /// Trigger OS human-presence approval for a pending confirm-tier ticket via control.sock
    Approve { ticket_id: String },
    /// Export least-privilege agent permission rules & PreToolUse / Codex hooks
    Permissions {
        #[command(subcommand)]
        action: PermissionsAction,
    },
    /// Narrow active profiles locally in gitignored local.override.yaml
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Mark a repository root as trusted in machine-local trusted-repos.json (human-gated)
    Trust { repo_path: PathBuf },
    /// Cleanly remove all mcpgear-owned provider entries without touching unmanaged entries
    Rollback {
        /// Remove only managed project entries in the checkout containing PATH
        #[arg(long, value_name = "PATH")]
        repo: Option<PathBuf>,
        #[arg(long)]
        dry_run: bool,
        /// Report project rollback results as JSON
        #[arg(long, requires = "repo")]
        json: bool,
    },
    /// Remove all mcpgear-owned provider configs and generated SKILL.md copies
    Uninstall {
        #[arg(long)]
        dry_run: bool,
    },
    /// Diagnose daemon health, trust root, .mcp.json shadows, foreign skills, and sandbox socket path
    Doctor {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DaemonAction {
    /// Run mcpgeard in the foreground on data.sock and control.sock
    Start {
        /// Self-exit after N idle seconds (for systemd socket activation or auto-start)
        #[arg(long)]
        idle_exit_secs: Option<u64>,
        /// Skip root-ownership check on /etc/mcpgear/machine.toml (debug builds only)
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        allow_non_root_headless: bool,
    },
    /// Gracefully stop a running local mcpgeard daemon
    Stop,
    /// Print launchd or systemd --user service unit templates
    ServiceUnit {
        #[arg(long, default_value = "launchd")]
        platform: String,
        #[arg(long, default_value_t = 300)]
        idle_exit_secs: u64,
    },
}

#[derive(Subcommand)]
enum AuthAction {
    /// Read-only OAuth 2.1 PRM/AS metadata discovery for an HTTP MCP server URL (sends zero credentials)
    Discover {
        /// HTTPS (or loopback HTTP) MCP server URL to probe
        url: String,
        #[arg(long)]
        json: bool,
    },
    /// Run unified OAuth 2.1 PKCE login (with Headless Relay when --headless)
    Login {
        /// Server ID to authenticate (or pass --all)
        server: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        headless: bool,
        /// Optional human-friendly non-secret account label (e.g. work, personal)
        #[arg(long)]
        label: Option<String>,
    },
    /// Show OAuth refresh-token family status (never prints tokens)
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Revoke (RFC 7009) and delete stored OAuth tokens for a server
    Revoke { server: String },
}

#[derive(Subcommand)]
enum PermissionsAction {
    /// Export Claude Code PreToolUse / Codex hooks.json and allow/deny snippets
    Export {
        #[arg(long = "for", value_enum)]
        for_agent: CliAgent,
        /// Optional path to write the standalone POSIX PreToolUse guard script (chmod 0755)
        #[arg(long)]
        write_hook: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProfileAction {
    /// Narrow active profiles locally (never widens machine.yaml profiles)
    Use { profiles: Vec<String> },
    /// Clear local profile narrowing from local.override.yaml
    Clear,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("mcpgear error: {err:#}");
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let paths = McpgearPaths::discover();

    match cli.command {
        Commands::Init {
            machine,
            trust_tier,
            force,
        } => cmd_init(&paths, &machine, trust_tier.into(), force).await,
        Commands::Add {
            repo,
            server,
            target,
            credential_class,
            expose,
            providers,
            auth,
            oauth_issuer,
            oauth_resource,
            oauth_scopes,
            oauth_client_id,
            oauth_cimd_url,
            oauth_quirk,
            expected_email_domain,
            expected_account_id,
            expected_tenant_id,
            label,
            no_login,
            dry_run,
            json: as_json,
        } => {
            let mut dedup_providers = Vec::new();
            for p in providers {
                let kind: AgentKind = p.into();
                if !dedup_providers.contains(&kind) {
                    dedup_providers.push(kind);
                }
            }
            cmd_add(
                &paths,
                repo.as_deref(),
                &server,
                &target,
                credential_class.map(Into::into),
                expose.into(),
                dedup_providers,
                auth,
                oauth_issuer,
                oauth_resource,
                oauth_scopes,
                oauth_client_id,
                oauth_cimd_url,
                oauth_quirk,
                ExpectedIdentity {
                    account_id: expected_account_id,
                    tenant_id: expected_tenant_id,
                    email_domain: expected_email_domain,
                    opaque_grant_server: None,
                },
                label,
                no_login,
                dry_run,
                as_json,
            )
            .await
        }
        Commands::Remove {
            repo,
            server,
            revoke,
            dry_run,
            json: as_json,
        } => cmd_remove(&paths, &server, repo.as_deref(), revoke, dry_run, as_json).await,
        Commands::Import {
            from_agent,
            path,
            only,
            normalize_ids,
            credential_class,
            expose,
            providers,
            auth,
            oauth_issuer,
            oauth_resource,
            oauth_scopes,
            oauth_client_id,
            oauth_cimd_url,
            oauth_quirk,
            expected_email_domain,
            expected_account_id,
            expected_tenant_id,
            dry_run,
            json: as_json,
        } => {
            let has_oauth_flags = oauth_issuer.is_some()
                || oauth_resource.is_some()
                || !oauth_scopes.is_empty()
                || oauth_client_id.is_some()
                || oauth_cimd_url.is_some()
                || oauth_quirk.is_some()
                || expected_email_domain.is_some()
                || expected_account_id.is_some()
                || expected_tenant_id.is_some();
            let import_auth = match auth {
                CliImportAuth::None => {
                    if has_oauth_flags {
                        bail!("--oauth-* and --expected-* flags require `--auth oauth2`");
                    }
                    ImportAuthConfig::None
                }
                CliImportAuth::Oauth2 => {
                    let issuer = oauth_issuer.context(
                        "`--auth oauth2` requires `--oauth-issuer <url>` (run `mcpgear auth discover <server-url>` to inspect public OAuth metadata)",
                    )?;
                    let client_flags = validate_cli_oauth_client_flags(
                        oauth_client_id.as_deref(),
                        oauth_cimd_url.as_deref(),
                        oauth_quirk.as_deref(),
                    )?;
                    ImportAuthConfig::Oauth2 {
                        issuer,
                        resource: oauth_resource,
                        scopes: oauth_scopes,
                        expected_identity: ExpectedIdentity {
                            account_id: expected_account_id,
                            tenant_id: expected_tenant_id,
                            email_domain: expected_email_domain,
                            opaque_grant_server: None,
                        },
                        client_id: client_flags.client_id,
                        cimd_url: client_flags.cimd_url,
                        quirk_profile: client_flags.quirk_profile,
                    }
                }
            };
            let mut dedup_providers = Vec::new();
            for p in providers {
                let kind: AgentKind = p.into();
                if !dedup_providers.contains(&kind) {
                    dedup_providers.push(kind);
                }
            }
            cmd_import(
                &paths,
                from_agent.into(),
                path.as_deref(),
                credential_class.map(Into::into),
                only.into_iter().collect(),
                normalize_ids,
                expose.into(),
                dedup_providers,
                import_auth,
                dry_run,
                as_json,
            )
            .await
        }
        Commands::Validate { json: as_json } => cmd_validate(&paths, as_json),
        Commands::Daemon { action } => match action {
            DaemonAction::Start {
                idle_exit_secs,
                #[cfg(debug_assertions)]
                allow_non_root_headless,
            } => {
                let mut dcfg = DaemonConfig::from_paths(paths);
                dcfg.idle_exit_secs = idle_exit_secs;
                #[cfg(debug_assertions)]
                if allow_non_root_headless {
                    dcfg.enforce_root_ownership = false;
                }
                eprintln!(
                    "mcpgeard listening on {} (control: {})",
                    dcfg.paths.data_socket().display(),
                    dcfg.paths.control_socket().display()
                );
                run_daemon(dcfg, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(ExitCode::SUCCESS)
            }
            DaemonAction::Stop => {
                if stop_daemon_if_running(&paths).await? {
                    println!("Stopped mcpgeard.");
                } else {
                    println!("mcpgeard is not running.");
                }
                Ok(ExitCode::SUCCESS)
            }
            DaemonAction::ServiceUnit {
                platform,
                idle_exit_secs,
            } => {
                let bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mcpgear"));
                match platform.as_str() {
                    "launchd" | "macos" => {
                        println!("{}", render_launchd_plist(&bin, &paths, idle_exit_secs));
                    }
                    "systemd" | "linux" => {
                        let (sock_u, svc_u) = render_systemd_units(&bin, &paths, idle_exit_secs);
                        println!("# ~/.config/systemd/user/mcpgeard.socket\n{sock_u}");
                        println!("# ~/.config/systemd/user/mcpgeard.service\n{svc_u}");
                    }
                    other => bail!("unsupported platform '{other}' (expected 'launchd' or 'systemd')"),
                }
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Proxy { server } => cmd_proxy(&paths, &server).await,
        Commands::Sync {
            repo,
            dry_run,
            force_ids,
            json: as_json,
        } => match repo {
            Some(path) => cmd_project(&paths, &path, dry_run, false, force_ids, as_json).await,
            None => cmd_sync(&paths, dry_run, force_ids, as_json).await,
        },
        Commands::Adopt { server, agent } => cmd_adopt(&paths, &server, agent),
        Commands::Status {
            repo,
            json: as_json,
        } => cmd_status(&paths, repo.as_deref(), as_json).await,
        Commands::Brief {
            for_agent,
            server,
            json: as_json,
            markdown,
        } => cmd_brief(&paths, for_agent.map(Into::into), server, as_json, markdown).await,
        Commands::On { server } => cmd_toggle(&paths, &server, true).await,
        Commands::Off { server } => cmd_toggle(&paths, &server, false).await,
        Commands::Call {
            server,
            tool,
            json: json_arg,
            stdin,
            scalar_args,
            fields,
            max_bytes,
            compact,
            envelope,
            raw,
            ticket,
        } => {
            cmd_call(
                &paths,
                &server,
                &tool,
                json_arg,
                stdin,
                scalar_args,
                fields,
                max_bytes,
                compact,
                envelope,
                raw,
                ticket,
            )
            .await
        }
        Commands::Resources {
            server,
            json: as_json,
        } => cmd_resources(&paths, &server, as_json).await,
        Commands::Read {
            server,
            uri,
            max_bytes,
            raw,
            envelope,
        } => cmd_read(&paths, &server, &uri, max_bytes, raw, envelope).await,
        Commands::Codegen {
            lang,
            server,
            out,
            json: as_json,
        } => cmd_codegen(&paths, lang.into(), server.as_deref(), out.as_deref(), as_json),
        Commands::Auth { action } => cmd_auth(&paths, action).await,
        Commands::Diff {
            server,
            json: as_json,
        } => cmd_diff(&paths, &server, as_json).await,
        Commands::Lock {
            approve,
            key,
            principal,
        } => cmd_lock_approve(&paths, &approve, &key, principal.as_deref()).await,
        Commands::Approve { ticket_id } => cmd_approve(&paths, &ticket_id).await,
        Commands::Permissions { action } => match action {
            PermissionsAction::Export {
                for_agent,
                write_hook,
            } => cmd_permissions_export(&paths, for_agent.into(), write_hook.as_deref()),
        },
        Commands::Profile { action } => cmd_profile(&paths, action).await,
        Commands::Trust { repo_path } => cmd_trust(&paths, &repo_path).await,
        Commands::Rollback { repo, dry_run, json } => match repo {
            Some(path) => cmd_project(&paths, &path, dry_run, true, vec![], json).await,
            None => cmd_rollback(&paths, dry_run, false).await,
        },
        Commands::Uninstall { dry_run } => cmd_rollback(&paths, dry_run, true).await,
        Commands::Doctor { json: as_json } => cmd_doctor(&paths, as_json).await,
    }
}

async fn verify_human_presence(
    gate: &HumanPresenceGate,
    prompt: &PresencePrompt,
    quiet: bool,
) -> PresenceOutcome {
    if !quiet && !gate.is_headless_denied() {
        let method = if cfg!(target_os = "macos") {
            "macOS Touch ID / password"
        } else {
            "OS authorization prompt"
        };
        eprintln!("Waiting for OS human-presence approval ({method})...");
    }
    gate.verify(prompt).await
}

fn format_agent_target_label(
    counts: &mut BTreeMap<&'static str, usize>,
    agent: AgentKind,
) -> String {
    let n = counts.entry(agent.as_str()).or_insert(0);
    *n += 1;
    if *n == 1 {
        format!("{agent:?}")
    } else {
        format!("{agent:?} (extra #{})", *n - 1)
    }
}

fn print_merge_conflict(
    target_label: &str,
    agent: AgentKind,
    c: &MergeConflict,
    is_rollback: bool,
) {
    let agent_flag = agent.as_str();
    let _ = std::io::stdout().flush();
    match c {
        MergeConflict::UnmanagedCollision { id } => {
            eprintln!(
                "  CONFLICT [{target_label}] unmanaged entry '{id}' already exists — run `mcpgear adopt {id} --agent {agent_flag}` (or `--agent all`) then `mcpgear sync --dry-run --force {id}`"
            );
        }
        MergeConflict::ThreeWayConflict { id } => {
            if is_rollback {
                eprintln!(
                    "  CONFLICT [{target_label}] managed entry '{id}' was modified externally since last sync; inspect or remove it manually in the provider config"
                );
            } else {
                eprintln!(
                    "  CONFLICT [{target_label}] three-way config drift on '{id}' — run `mcpgear sync --dry-run --force {id}` to preview overwrite"
                );
            }
        }
    }
}

async fn cmd_init(
    paths: &McpgearPaths,
    machine_id: &str,
    tier: TrustTier,
    force: bool,
) -> Result<ExitCode> {
    let catalog_path = paths.catalog_path();
    let overwriting_existing = force && (paths.machine_toml.exists() || catalog_path.exists());
    if overwriting_existing {
        // Security invariant: overwriting an existing trust root or catalog requires OS human presence!
        let gate = if let Ok(existing_machine) = paths.load_machine_config() {
            HumanPresenceGate::from_machine(&existing_machine)
        } else {
            HumanPresenceGate::new(false)
        };
        let digest = sha256_bytes(
            format!(
                "init-force:{}:{}:{:?}",
                paths.machine_toml.display(),
                machine_id,
                tier
            )
            .as_bytes(),
        );
        let outcome = verify_human_presence(
            &gate,
            &PresencePrompt {
                operation: "init --force".into(),
                server: machine_id.to_string(),
                summary: format!(
                    "OVERWRITE existing trust root {} & catalog {} (machine={}, tier={:?})",
                    paths.machine_toml.display(),
                    catalog_path.display(),
                    machine_id,
                    tier
                ),
                args_sha256: digest,
            },
            false,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied `mcpgear init --force`: {reason}");
            return Ok(ExitCode::from(3));
        }
    }

    std::fs::create_dir_all(&paths.config_dir)?;
    std::fs::create_dir_all(paths.config_dir.join("profiles"))?;
    std::fs::create_dir_all(paths.config_dir.join("machines"))?;
    std::fs::create_dir_all(&paths.state_dir)?;
    std::fs::create_dir_all(&paths.run_dir)?;

    let max_classes = match tier {
        TrustTier::Personal => r#"["public", "dev", "personal"]"#,
        TrustTier::DevHeadless | TrustTier::Ci => r#"["public", "dev"]"#,
    };
    let tier_str = match tier {
        TrustTier::Personal => "personal",
        TrustTier::DevHeadless => "dev-headless",
        TrustTier::Ci => "ci",
    };
    let headless = matches!(tier, TrustTier::DevHeadless | TrustTier::Ci);
    let lock_write = !headless;

    let machine_toml = format!(
        r#"# Machine-local trust root — NEVER commit to Git!
# For dev-headless / ci tiers, install this file as root-owned /etc/mcpgear/machine.toml.
schema_version = 1
machine_id = "{machine_id}"
trust_tier = "{tier_str}"
max_credential_classes = {max_classes}
headless = {headless}
lock_write = {lock_write}

[env_allowlist]
vars = []

# Example secret broker alias (absolute argv[0], no shell expansion):
# [secret_brokers.op-dev]
# argv = ["/usr/local/bin/op-dev-run", "read", "op://dev/{{key}}/credential"]
# key_pattern = "^[A-Za-z0-9_-]{{1,64}}$"

# Mandatory local bindings for every credential-bearing or stdio server:
# [bindings.example]
# credential_class = "dev"
# canonical_origin = "https://mcp.example.com"
# allowed_secret_refs = ["exec://op-dev/example_token"]
"#
    );

    if !paths.machine_toml.exists() || force {
        atomic_write_preserving_symlink(&paths.machine_toml, machine_toml.as_bytes())?;
        println!("Created trust root: {}", paths.machine_toml.display());
    } else {
        println!(
            "Trust root already exists (use --force to overwrite): {}",
            paths.machine_toml.display()
        );
    }

    let catalog_path = paths.catalog_path();
    if !catalog_path.exists() || force {
        let starter = r#"apiVersion: mcpgear/v1alpha1
defaults:
  expose: native
  proxy: uds
  credential_class: personal
  catalog_integrity: warn
  idle_timeout_secs: 300

servers: {}
"#;
        atomic_write_preserving_symlink(&catalog_path, starter.as_bytes())?;
        println!("Created catalog: {}", catalog_path.display());
    }

    let gitignore_path = paths.config_dir.join(".gitignore");
    if !gitignore_path.exists() {
        atomic_write_preserving_symlink(&gitignore_path, b"local.override.yaml\n")?;
    }

    if headless {
        println!(
            "NOTE: For `{tier_str}` machines, move {} to root-owned `/etc/mcpgear/machine.toml` (chmod 0644, chown root:wheel/root).",
            paths.machine_toml.display()
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn cmd_validate(paths: &McpgearPaths, as_json: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let trust_res = validate_machine_trust_root(&machine, &paths.machine_toml, true);
    let catalog = paths.load_catalog()?;
    let quirks_ok = OAuthQuirkRegistry::load_builtin().is_ok();
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;

    let resolved =
        resolve_for_workspace(&machine, &catalog, &profiles, &machine_ov, &local_ov, &current_workspace()?)?;

    let mut binding_errors = Vec::new();
    // A catalog may be shared. Only this machine can establish a checkout grant.
    let mut unbound = Vec::new();
    for (id, spec) in &catalog.servers {
        if spec.repo_only && !machine.bindings.contains_key(id) {
            unbound.push(id);
        }
    }
    for (id, binding) in &machine.bindings {
        let Some(pin) = &binding.repo else {
            if catalog.servers.get(id).is_some_and(|s| s.repo_only) {
                binding_errors.push(format!("{id}: inconsistent checkout binding"));
            }
            continue;
        };
        let Some(spec) = catalog.servers.get(id).filter(|s| s.repo_only) else {
            binding_errors.push(format!("{id}: missing repo-only catalog entry"));
            continue;
        };
        if RepoPin::find(&pin.root).ok().flatten().as_ref() != Some(pin) {
            binding_errors.push(format!("{id}: checkout has moved or been replaced"));
        }
        if let mcpgear_core::policy::ServerPolicyStatus::BindingInvalid { reason } =
            mcpgear_core::policy::validate_binding(id, &machine, spec, binding)
        {
            binding_errors.push(format!("{id}: {reason}"));
        }
    }
    if let Some(gw) = &machine.gateway
        && let Err(e) = mcpgear_core::policy::validate_gateway_hub_config(&machine, gw)
    {
        binding_errors.push(format!("gateway: {e}"));
    }
    for srv in resolved.values() {
        if let mcpgear_core::policy::ServerPolicyStatus::BindingInvalid { reason } = &srv.status {
            binding_errors.push(format!("{}: {reason}", srv.id));
        }
    }

    binding_errors.sort();
    binding_errors.dedup();
    if !as_json {
        for id in &unbound {
            eprintln!("Skipped '{id}': repo-only catalog entry without a local binding.");
        }
    }
    let ok = trust_res.is_ok() && quirks_ok && binding_errors.is_empty();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": ok,
                "machine_id": machine.machine_id,
                "trust_root_error": trust_res.as_ref().err().map(ToString::to_string),
                "oauth_quirks_registry_ok": quirks_ok,
                "servers_total": resolved.len(),
                "binding_errors": binding_errors,
                "unbound_repo_servers": unbound,
            }))?
        );
    } else if ok {
        println!(
            "OK: machine='{}', servers={}, bindings verified.",
            machine.machine_id,
            resolved.len()
        );
    } else {
        if let Err(e) = &trust_res {
            eprintln!("Trust root violation: {e}");
        }
        for be in &binding_errors {
            eprintln!("Binding violation: {be}");
        }
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    })
}

async fn ping_daemon_bounded(sock: &Path) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_millis(500),
            send_daemon_request(sock, &DaemonRequest::Ping),
        )
        .await,
        Ok(Ok(DaemonResponse::Pong { .. }))
    )
}

async fn stop_daemon_if_running(paths: &McpgearPaths) -> Result<bool> {
    let sock = paths.data_socket();
    let status_res = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        send_daemon_request(&sock, &DaemonRequest::Status { cwd: None }),
    )
    .await;
    let Ok(Ok(DaemonResponse::Status { data })) = status_res else {
        return Ok(false);
    };
    let Some(pid) = data["pid"].as_u64().and_then(|p| i32::try_from(p).ok()) else {
        return Ok(false);
    };
    if pid <= 1 {
        return Ok(false);
    }
    #[cfg(unix)]
    {
        unsafe {
            let _ = libc::kill(pid, libc::SIGTERM);
        }
        for _ in 0..40 {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            if !ping_daemon_bounded(&sock).await {
                return Ok(true);
            }
        }
    }
    Ok(true)
}

fn autostart_disabled_by_env() -> bool {
    std::env::var("MCPGEAR_NO_AUTOSTART")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn open_private_daemon_log(log_path: &Path) -> Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts
        .open(log_path)
        .with_context(|| format!("failed to open private daemon log {}", log_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let meta = file.metadata()?;
        let my_uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != my_uid {
            bail!(
                "refusing unsafe daemon log target {} (not a regular file owned by current UID)",
                log_path.display()
            );
        }
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Ensures `mcpgeard` is running on `data.sock`, auto-starting a detached, clean-env background
/// daemon with `--idle-exit-secs 300` when absent (unless `MCPGEAR_NO_AUTOSTART=1`).
async fn ensure_daemon_running(paths: &McpgearPaths) -> Result<()> {
    let sock = paths.data_socket();
    if ping_daemon_bounded(&sock).await {
        return Ok(());
    }
    if autostart_disabled_by_env() {
        bail!(
            "cannot reach mcpgeard at {} (auto-start disabled by MCPGEAR_NO_AUTOSTART)",
            sock.display()
        );
    }
    let exe = std::env::current_exe().context("failed to locate mcpgear executable")?;
    std::fs::create_dir_all(&paths.state_dir)?;
    let log_path = paths.state_dir.join("mcpgeard.log");
    let log_file = open_private_daemon_log(&log_path)?;
    let log_err = log_file.try_clone()?;

    // Clean environment: NEVER inherit HTTP(S)_PROXY, DYLD_*, LD_PRELOAD, or caller-tainted vars!
    let mut cmd = std::process::Command::new(exe);
    cmd.args(["daemon", "start", "--idle-exit-secs", "300"])
        .current_dir("/")
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_file))
        .stderr(std::process::Stdio::from(log_err));

    for var in [
        "HOME",
        "PATH",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "XDG_CONFIG_HOME",
        "XDG_STATE_HOME",
        "XDG_RUNTIME_DIR",
        "MCPGEAR_CONFIG_DIR",
        "MCPGEAR_STATE_DIR",
        "MCPGEAR_HOME",
        "MCPGEAR_RUN_DIR",
    ] {
        if let Some(val) = std::env::var_os(var) {
            cmd.env(var, val);
        }
    }
    if !Path::new("/etc/mcpgear/machine.toml").exists()
        && let Some(val) = std::env::var_os("MCPGEAR_MACHINE_TOML")
    {
        cmd.env("MCPGEAR_MACHINE_TOML", val);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                // `setsid` alone keeps the daemon a child of this process, and agent hosts end a
                // session by killing its process tree. Fork again and let the middle process exit,
                // so the daemon is re-parented and outlives the session that started it.
                match libc::fork() {
                    -1 => return Err(std::io::Error::last_os_error()),
                    0 => {}
                    _ => libc::_exit(0),
                }
                Ok(())
            });
        }
    }
    // Reap the middle process right away; the daemon itself is no longer our child.
    cmd.status().context("failed to auto-start mcpgeard")?;

    for _ in 0..60 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if ping_daemon_bounded(&sock).await {
            return Ok(());
        }
    }
    bail!(
        "auto-started mcpgeard did not become ready at {} within 3s (check {})",
        sock.display(),
        log_path.display()
    );
}

async fn cmd_sync(
    paths: &McpgearPaths,
    dry_run: bool,
    force_ids: Vec<String>,
    as_json: bool,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    validate_machine_trust_root(&machine, &paths.machine_toml, true)?;
    project::check_global_targets(&machine)?;
    if !dry_run && !force_ids.is_empty() {
        let gate = HumanPresenceGate::from_machine(&machine);
        let outcome = verify_human_presence(
            &gate,
            &PresencePrompt {
                operation: "sync.force".into(),
                server: force_ids.join(","),
                summary: format!("force 3-way merge overwrite for {:?}", force_ids),
                args_sha256: force_ids.join(","),
            },
            as_json,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied `sync --force`: {reason}");
            return Ok(ExitCode::from(3));
        }
    }
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;

    let resolved =
        resolve_effective_servers(&machine, &catalog, &profiles, &machine_ov, &local_ov, None)?;
    let mcpgear_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mcpgear"));
    let force_set: BTreeSet<String> = force_ids.into_iter().collect();

    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let approvals = ApprovalsStore::load(&paths.approvals_path()).unwrap_or_default();

    let adapters = default_adapters();
    let mut reports = Vec::new();
    let mut provider_skill_dirs = Vec::new();
    let mut mat = MaterializeReport::default();
    let mut has_conflicts = false;

    for adapter in &adapters {
        if !adapter.is_enabled(&machine) {
            // If this adapter was previously enabled and later disabled, cleanly roll back
            // any recorded managed targets and prune its mcpgear-* skills!
            for target in adapter.configured_paths(&machine) {
                let key = target.display().to_string();
                let had_managed = state
                    .targets
                    .get(&key)
                    .is_some_and(|t| !t.owned_entries.is_empty());
                if had_managed && target.exists() {
                    let rep = adapter.rollback_target(&target, &mut state, dry_run)?;
                    if !rep.conflicts.is_empty() {
                        has_conflicts = true;
                    }
                    if !dry_run && rep.wrote {
                        state.save(&paths.managed_state_path())?;
                    }
                    reports.push(rep);
                }
            }
            let sdir = adapter.skills_dir(&machine);
            if sdir.try_exists().unwrap_or(true) {
                let disabled_mat = materialize_mode_b(
                    &machine,
                    &paths.materialized_dir,
                    &[(adapter.kind(), sdir)],
                    &BTreeMap::new(),
                    &ApprovalsStore::default(),
                    dry_run,
                )?;
                mat.extend(disabled_mat);
            }
            continue;
        }
        provider_skill_dirs.push((adapter.kind(), adapter.skills_dir(&machine)));
        for target in adapter.target_paths(&machine) {
            let rep = adapter.sync_target(
                &target,
                &mcpgear_bin,
                &resolved,
                &mut state,
                &force_set,
                dry_run,
            )?;
            if !rep.conflicts.is_empty() {
                has_conflicts = true;
            }
            // Persist ownership immediately after each target write so a later failure
            // cannot orphan installed entries!
            if !dry_run && rep.wrote {
                state.save(&paths.managed_state_path())?;
            }
            reports.push(rep);
        }
    }

    let enabled_mat = materialize_mode_b(
        &machine,
        &paths.materialized_dir,
        &provider_skill_dirs,
        &resolved,
        &approvals,
        dry_run,
    )?;
    mat.extend(enabled_mat);
    let has_skill_removal_failures = mat.has_failures();

    if !dry_run {
        state.save(&paths.managed_state_path())?;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "dry_run": dry_run,
                "has_conflicts": has_conflicts,
                "targets": reports,
                "skills_written": mat.written_skills,
                "skills_removed": mat.removed_skills,
                "skills_planned_removals": mat.planned_removals,
                "skills_failed_removals": mat.failed_removals,
                "skills_skipped_user_owned": mat.skipped_user_owned,
            }))?
        );
    } else {
        let mut label_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
        for rep in &reports {
            let target_label = format_agent_target_label(&mut label_counts, rep.agent);
            println!(
                "[{target_label}] {} (wrote={}, changes={}, conflicts={})",
                rep.target_path.display(),
                rep.wrote,
                rep.changes.len(),
                rep.conflicts.len()
            );
            for ch in &rep.changes {
                match ch {
                    MergeChange::Insert { id } => println!("  + insert {id}"),
                    MergeChange::Update { id } => println!("  ~ update {id}"),
                    MergeChange::Delete { id } => println!("  - delete {id}"),
                    MergeChange::PreserveExternalEdit { id } => {
                        println!("  = preserve external edit {id}")
                    }
                    MergeChange::PreserveExternalDelete { id } => {
                        println!("  = preserve external delete {id}")
                    }
                    MergeChange::Noop { .. } => {}
                }
            }
            for c in &rep.conflicts {
                print_merge_conflict(&target_label, rep.agent, c, false);
            }
        }
        if dry_run {
            println!(
                "Mode B skills (dry-run): written={}, removed={}, planned_removals={}, skipped_user_owned={}",
                mat.written_skills.len(),
                mat.removed_skills.len(),
                mat.planned_removals.len(),
                mat.skipped_user_owned.len()
            );
        } else if mat.failed_removals.is_empty() {
            println!(
                "Mode B skills: written={}, removed={}, skipped_user_owned={}",
                mat.written_skills.len(),
                mat.removed_skills.len(),
                mat.skipped_user_owned.len()
            );
        } else {
            println!(
                "Mode B skills: written={}, removed={}, skipped_user_owned={}, failed_removals={}",
                mat.written_skills.len(),
                mat.removed_skills.len(),
                mat.skipped_user_owned.len(),
                mat.failed_removals.len()
            );
        }
        if mat.has_failures() {
            let _ = std::io::stdout().flush();
            for fail in &mat.failed_removals {
                eprintln!(
                    "  ERROR skill cleanup failed for {}: {}",
                    fail.path.display(),
                    fail.error
                );
            }
        }
    }

    Ok(if has_conflicts || has_skill_removal_failures {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_adopt(paths: &McpgearPaths, server: &str, agent: CliAdoptAgent) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    validate_machine_trust_root(&machine, &paths.machine_toml, true)?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;
    let resolved =
        resolve_effective_servers(&machine, &catalog, &profiles, &machine_ov, &local_ov, None)?;

    let Some(srv) = resolved.get(server) else {
        bail!(
            "server '{server}' is not enrolled in mcpgear catalog (add or import it first; adopting an unmanaged ID risks deleting it on `sync --force`)"
        );
    };
    if !srv.is_active() {
        bail!(
            "server '{server}' is not currently allowed/active on this host; refusing to adopt before activation"
        );
    }
    if !srv.supports_native() {
        bail!(
            "server '{server}' has expose=folder (Mode B only), so native provider entries should not be adopted"
        );
    }

    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let adapters = default_adapters();
    let selected_agents: Vec<AgentKind> = match agent.into_single() {
        Some(single) => {
            let adapter = adapters
                .iter()
                .find(|a| a.kind() == single)
                .context("unsupported agent")?;
            if !adapter.is_enabled(&machine) {
                bail!(
                    "adapter '{:?}' is disabled in machine.toml (enable `[adapters.{}]` first)",
                    single,
                    single.as_str().replace('-', "_")
                );
            }
            if !srv.providers.contains(&single) {
                bail!(
                    "server '{server}' does not target provider '{:?}' (refusing to adopt because `sync --force` would remove it there)",
                    single
                );
            }
            vec![single]
        }
        None => {
            let matching: Vec<AgentKind> = adapters
                .iter()
                .filter(|a| a.is_enabled(&machine) && srv.providers.contains(&a.kind()))
                .map(|a| a.kind())
                .collect();
            if matching.is_empty() {
                bail!(
                    "server '{server}' has no enabled matching providers in machine.toml to adopt"
                );
            }
            matching
        }
    };

    // Preflight all selected target configs with native parsers BEFORE mutating ManagedState
    // so targets that do NOT have an unmanaged entry stay unowned (and ordinary `sync` installs them).
    let mut targets_with_entry: Vec<(AgentKind, PathBuf)> = Vec::new();
    let mut absent_targets: Vec<(AgentKind, PathBuf)> = Vec::new();
    for kind in &selected_agents {
        let adapter = adapters
            .iter()
            .find(|a| a.kind() == *kind)
            .expect("selected adapter");
        for target in adapter.target_paths(&machine) {
            if adapter.has_server_entry(&target, server)? {
                targets_with_entry.push((*kind, target));
            } else {
                absent_targets.push((*kind, target));
            }
        }
    }

    if targets_with_entry.is_empty() {
        bail!(
            "no existing entry for '{server}' found in selected provider config(s); run `mcpgear sync` to install cleanly instead of adopting"
        );
    }

    let mut newly_adopted = 0usize;
    let mut adopted_labels = Vec::new();
    for (kind, target) in &targets_with_entry {
        let key = target.display().to_string();
        let entry = state.targets.entry(key).or_default();
        if !adopted_labels.contains(&kind.as_str()) {
            adopted_labels.push(kind.as_str());
        }
        // Idempotent: preserve existing managed baseline if already owned!
        if !entry.owned_entries.contains_key(server) {
            // Record placeholder base without copying potential credentials into managed-state.json
            entry
                .owned_entries
                .insert(server.to_string(), json!({"__adopted__": true}));
            newly_adopted += 1;
        }
    }
    state.save(&paths.managed_state_path())?;
    if newly_adopted == 0 {
        println!(
            "'{server}' is already owned by mcpgear for [{}] (no change).",
            adopted_labels.join(", ")
        );
    } else {
        println!(
            "Adopted '{server}' across [{}] ({newly_adopted} target path(s)).",
            adopted_labels.join(", ")
        );
    }
    if !absent_targets.is_empty() {
        let absent_desc: Vec<String> = absent_targets
            .iter()
            .map(|(k, p)| format!("{} ({})", k.as_str(), p.display()))
            .collect();
        println!(
            "Skipped absent target(s) without an existing entry (left for normal `mcpgear sync` insert): {}",
            absent_desc.join(", ")
        );
    }
    println!(
        "Next: run `mcpgear sync --dry-run --force {server}` to preview, then `mcpgear sync --force {server}` to apply."
    );
    Ok(ExitCode::SUCCESS)
}

fn format_policy_status(val: &Value) -> String {
    if let Some(s) = val.as_str() {
        return s.to_string();
    }
    if let Some(obj) = val.as_object()
        && let Some((k, v)) = obj.iter().next()
    {
        if let Some(reason) = v.get("reason").and_then(Value::as_str) {
            return format!("{k} ({reason})");
        }
        return k.clone();
    }
    val.to_string()
}

fn request_cwd() -> Result<Option<String>> {
    let cwd = std::env::current_dir()?.into_os_string().into_string()
        .map_err(|_| anyhow::anyhow!("non-UTF-8 cwd"))?;
    Ok(Some(cwd))
}

fn current_workspace() -> Result<Workspace> {
    Ok(Workspace::load(Some(&std::env::current_dir()?))?)
}

async fn cmd_status(paths: &McpgearPaths, repo: Option<&Path>, as_json: bool) -> Result<ExitCode> {
    let cwd = match repo {
        Some(path) => {
            RepoPin::require(path)?;
            Some(
                path.canonicalize()?
                    .to_str()
                    .context("non-UTF-8 cwd")?
                    .to_owned(),
            )
        }
        None => request_cwd()?,
    };
    let sock = paths.data_socket();
    let response = send_daemon_request(&sock, &DaemonRequest::Status { cwd: cwd.clone() }).await;
    if let Ok(DaemonResponse::Error { exit_code, message, hint }) = &response {
        if as_json {
            println!("{}", json!({"error": message, "hint": hint, "exit_code": exit_code}));
        } else {
            eprintln!("{message}");
        }
        return Ok(ExitCode::from(*exit_code as u8));
    }
    if let Ok(DaemonResponse::Status { data }) = response {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&data)?);
        } else {
            println!(
                "mcpgeard: running ({})\nmachine: {} ({})",
                sock.display(),
                data["machine_id"].as_str().unwrap_or("?"),
                data["trust_tier"].as_str().unwrap_or("?")
            );
            if let Some(arr) = data["servers"].as_array() {
                for s in arr {
                    println!(
                        "  - {:<16} scope={:<6} expose={:<6} class={:<8} status={}",
                        s["id"].as_str().unwrap_or(""),
                        s["scope"].as_str().unwrap_or("global"),
                        s["expose"].as_str().unwrap_or(""),
                        s["credential_class"].as_str().unwrap_or(""),
                        format_policy_status(&s["policy_status"])
                    );
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Fallback offline static status
    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;
    let workspace = match Workspace::load(cwd.as_deref().map(Path::new)) {
        Ok(workspace) => workspace,
        Err(error) => {
            if as_json {
                println!("{}", json!({"error": error.to_string(), "exit_code": 3, "hint": null}));
            } else {
                eprintln!("{error}");
            }
            return Ok(ExitCode::from(3));
        }
    };
    let resolved = resolve_for_workspace(
        &machine, &catalog, &profiles, &machine_ov, &local_ov, &workspace,
    )?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "daemon": "stopped",
                "machine_id": machine.machine_id,
                "servers": resolved.values().map(|s| {
                    let mut item = json!(s);
                    item["scope"] = json!(machine.server_scope(&s.id));
                    item
                }).collect::<Vec<_>>(),
            }))?
        );
    } else {
        let tier_str = serde_json::to_value(machine.trust_tier)
            .ok()
            .and_then(|v| v.as_str().map(ToString::to_string))
            .unwrap_or_else(|| format!("{:?}", machine.trust_tier).to_ascii_lowercase());
        println!(
            "mcpgeard: stopped (auto-starts on proxy/call; or run `mcpgear daemon start`)\nmachine: {} ({tier_str})",
            machine.machine_id
        );
        for s in resolved.values() {
            let expose_str = serde_json::to_value(s.expose)
                .ok()
                .and_then(|v| v.as_str().map(ToString::to_string))
                .unwrap_or_else(|| format!("{:?}", s.expose).to_ascii_lowercase());
            let class_str = serde_json::to_value(s.credential_class)
                .ok()
                .and_then(|v| v.as_str().map(ToString::to_string))
                .unwrap_or_else(|| format!("{:?}", s.credential_class).to_ascii_lowercase());
            let status_val = serde_json::to_value(&s.status).unwrap_or(Value::Null);
            println!(
                "  - {:<16} scope={:<6} expose={:<6} class={:<8} status={}",
                s.id,
                machine.server_scope(&s.id),
                expose_str,
                class_str,
                format_policy_status(&status_val)
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_brief(
    paths: &McpgearPaths,
    for_agent: Option<AgentKind>,
    server: Option<String>,
    as_json: bool,
    markdown: bool,
) -> Result<ExitCode> {
    let want_md = markdown || !as_json;
    let _ = ensure_daemon_running(paths).await;
    let sock = paths.data_socket();
    match send_daemon_request(
        &sock,
        &DaemonRequest::Brief {
            cwd: request_cwd()?,
            for_agent,
            server,
            markdown: want_md,
        },
    )
    .await
    {
        Ok(DaemonResponse::Brief { content, data }) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&data)?);
            } else {
                print!("{content}");
            }
            Ok(ExitCode::SUCCESS)
        }
        Ok(DaemonResponse::Error {
            exit_code, message, ..
        }) => {
            eprintln!("{message}");
            Ok(ExitCode::from(exit_code as u8))
        }
        Ok(other) => bail!("unexpected daemon response: {other:?}"),
        Err(e) => {
            eprintln!(
                "mcpgeard is not running at {} ({e}); start it with `mcpgear daemon start`",
                sock.display()
            );
            Ok(ExitCode::from(6))
        }
    }
}

async fn cmd_toggle(paths: &McpgearPaths, server: &str, enable: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let mut local_ov = load_local_override_strict(&paths.local_override_path())?;
    let workspace = current_workspace()?;
    let sync = if machine.bindings.get(server).is_some_and(|b| b.repo.is_some()) {
        "mcpgear sync --repo ."
    } else {
        "mcpgear sync"
    };
    if !resolve_for_workspace(
        &machine,
        &catalog,
        &profiles,
        &machine_ov,
        &local_ov,
        &workspace,
    )?
    .contains_key(server)
    {
        bail!("unknown server '{server}' in this workspace");
    }

    if enable {
        // Compute EFFECTIVE credential class (incorporating machine.toml [bindings] & overlays,
        // NOT raw Git catalog!) so a `public` Git entry bound as `dev` NEVER skips OS human presence!
        let mut probe_ov = local_ov.clone();
        probe_ov.disabled.remove(server);
        let resolved =
            resolve_for_workspace(&machine, &catalog, &profiles, &machine_ov, &probe_ov, &workspace)?;
        let effective_cc = resolved
            .get(server)
            .map(|s| s.credential_class)
            .unwrap_or(CredentialClass::Personal);
        if effective_cc != CredentialClass::Public {
            // Non-public server enable MUST go through control.sock + OS human presence!
            let ctrl = paths.control_socket();
            match send_control_request(
                &ctrl,
                &ControlRequest::ServerToggle {
                    cwd: request_cwd()?,
                    server: server.to_string(),
                    enable: true,
                },
            )
            .await
            {
                Ok(DaemonResponse::ControlOk { data }) => {
                    println!(
                        "Enabled '{}' via OS human presence ({}). Run `{sync}` to apply.",
                        server, data
                    );
                    return Ok(ExitCode::SUCCESS);
                }
                Ok(DaemonResponse::Error {
                    exit_code, message, ..
                }) => {
                    eprintln!("{message}");
                    return Ok(ExitCode::from(exit_code as u8));
                }
                Err(e) => {
                    eprintln!(
                        "Cannot reach mcpgeard control socket at {} ({e}). Enabling non-public server '{server}' ({effective_cc:?}) requires a running daemon with OS human presence.",
                        ctrl.display()
                    );
                    return Ok(ExitCode::from(3));
                }
                other => {
                    eprintln!("Unexpected control response: {other:?}");
                    return Ok(ExitCode::from(6));
                }
            }
        }
    }

    if enable {
        local_ov.disabled.remove(server);
        local_ov.enabled.insert(server.to_string());
    } else {
        local_ov.enabled.remove(server);
        local_ov.disabled.insert(server.to_string());
    }

    let rendered = serde_yaml::to_string(&local_ov)?;
    atomic_write_preserving_symlink(&paths.local_override_path(), rendered.as_bytes())?;
    println!(
        "{} '{}' in {} (machine '{}'). Run `{sync}` to apply.",
        if enable { "Enabled" } else { "Disabled" },
        server,
        paths.local_override_path().display(),
        machine.machine_id
    );
    Ok(ExitCode::SUCCESS)
}

fn parse_scalar_value(raw: &str) -> Value {
    if raw == "true" {
        Value::Bool(true)
    } else if raw == "false" {
        Value::Bool(false)
    } else if raw == "null" {
        Value::Null
    } else if !raw.starts_with('0') || raw == "0" {
        // Avoid stripping leading zeros (e.g. "0012") or rounding >i64 integers via f64!
        if let Ok(i) = raw.parse::<i64>() {
            Value::Number(i.into())
        } else if (raw.contains('.') || raw.contains('e') || raw.contains('E'))
            && let Ok(f) = raw.parse::<f64>()
            && let Some(n) = serde_json::Number::from_f64(f)
        {
            Value::Number(n)
        } else {
            Value::String(raw.to_string())
        }
    } else {
        Value::String(raw.to_string())
    }
}

fn emit_call_error(
    envelope: bool,
    exit_code: i32,
    server: &str,
    tool: &str,
    outcome: ExecutionOutcome,
    message: String,
    hint: Option<String>,
) -> ExitCode {
    if envelope {
        let env = CallEnvelope {
            schema_version: CALL_ENVELOPE_SCHEMA.into(),
            ok: false,
            exit_code,
            server: server.into(),
            tool: tool.into(),
            execution_outcome: outcome,
            truncated: false,
            original_bytes: None,
            spill_path: None,
            data: None,
            text: None,
            blobs: Vec::new(),
            error: Some(message),
            hint,
        };
        println!("{}", serde_json::to_string(&env).unwrap_or_default());
    } else {
        eprintln!("{message}");
        if let Some(h) = hint {
            eprintln!("Hint: {h}");
        }
    }
    ExitCode::from(exit_code as u8)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_call(
    paths: &McpgearPaths,
    server: &str,
    tool: &str,
    json_arg: Option<String>,
    use_stdin: bool,
    scalar_args: Vec<String>,
    fields: Option<Vec<String>>,
    max_bytes: Option<usize>,
    compact: bool,
    envelope: bool,
    raw_mode: bool,
    ticket: Option<String>,
) -> Result<ExitCode> {
    if json_arg.is_some() && use_stdin {
        return Ok(emit_call_error(
            envelope,
            2,
            server,
            tool,
            ExecutionOutcome::NotExecuted,
            "Invalid arguments (exit 2, no dispatch): --json and --stdin are mutually exclusive"
                .into(),
            None,
        ));
    }
    if !scalar_args.is_empty() && (json_arg.is_some() || use_stdin) {
        return Ok(emit_call_error(
            envelope,
            2,
            server,
            tool,
            ExecutionOutcome::NotExecuted,
            "Invalid arguments (exit 2, no dispatch): --arg cannot be combined with --json or --stdin"
                .into(),
            None,
        ));
    }
    if let Some(mb) = max_bytes
        && mb < mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
    {
        return Ok(emit_call_error(
            envelope,
            2,
            server,
            tool,
            ExecutionOutcome::NotExecuted,
            format!(
                "Invalid arguments (exit 2, no dispatch): --max-bytes must be at least {} bytes (got {mb})",
                mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
            ),
            None,
        ));
    }

    let arguments: Value = if !scalar_args.is_empty() {
        let mut map = serde_json::Map::new();
        for kv in scalar_args {
            let Some((k, v)) = kv.split_once('=') else {
                return Ok(emit_call_error(
                    envelope,
                    2,
                    server,
                    tool,
                    ExecutionOutcome::NotExecuted,
                    format!("Invalid --arg '{kv}' (exit 2, no dispatch): expected key=value"),
                    None,
                ));
            };
            if k.is_empty() {
                return Ok(emit_call_error(
                    envelope,
                    2,
                    server,
                    tool,
                    ExecutionOutcome::NotExecuted,
                    "Invalid --arg (exit 2, no dispatch): argument key cannot be empty".into(),
                    None,
                ));
            }
            if map.contains_key(k) {
                return Ok(emit_call_error(
                    envelope,
                    2,
                    server,
                    tool,
                    ExecutionOutcome::NotExecuted,
                    format!("Duplicate --arg key '{k}' (exit 2, no dispatch)"),
                    None,
                ));
            }
            map.insert(k.to_string(), parse_scalar_value(v));
        }
        Value::Object(map)
    } else {
        let raw_args = if use_stdin {
            let mut bytes = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut bytes) {
                return Ok(emit_call_error(
                    envelope,
                    2,
                    server,
                    tool,
                    ExecutionOutcome::NotExecuted,
                    format!("Failed to read --stdin (exit 2, no dispatch): {e}"),
                    None,
                ));
            }
            let buf = match String::from_utf8(bytes) {
                Ok(s) => s,
                Err(e) => {
                    return Ok(emit_call_error(
                        envelope,
                        2,
                        server,
                        tool,
                        ExecutionOutcome::NotExecuted,
                        format!("Invalid UTF-8 on --stdin (exit 2, no dispatch): {e}"),
                        None,
                    ));
                }
            };
            if buf.trim().is_empty() {
                "{}".to_string()
            } else {
                buf
            }
        } else if let Some(j) = json_arg {
            j
        } else {
            "{}".to_string()
        };

        match serde_json::from_str(&raw_args) {
            Ok(v) => v,
            Err(e) => {
                return Ok(emit_call_error(
                    envelope,
                    2,
                    server,
                    tool,
                    ExecutionOutcome::NotExecuted,
                    format!("Invalid JSON arguments (exit 2, no dispatch): {e}"),
                    None,
                ));
            }
        }
    };

    if let Err(e) = ensure_daemon_running(paths).await {
        return Ok(emit_call_error(
            envelope,
            6,
            server,
            tool,
            ExecutionOutcome::NotExecuted,
            format!("Cannot reach or auto-start mcpgeard: {e}"),
            Some("Run `mcpgear doctor` or start the daemon manually with `mcpgear daemon start`.".into()),
        ));
    }
    let cwd = request_cwd()?;
    let sock = paths.data_socket();
    let resp = match send_daemon_request_checked(
        &sock,
        &DaemonRequest::CallTool {
            server: server.to_string(),
            tool: tool.to_string(),
            arguments,
            cwd,
            ticket,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(IpcError::ConnectFailed(e)) => {
            return Ok(emit_call_error(
                envelope,
                6,
                server,
                tool,
                ExecutionOutcome::NotExecuted,
                format!("Cannot reach mcpgeard at {}: {e}", sock.display()),
                Some("Start daemon with `mcpgear daemon start`.".into()),
            ));
        }
        Err(IpcError::PostConnect(e)) => {
            return Ok(emit_call_error(
                envelope,
                6,
                server,
                tool,
                ExecutionOutcome::Unknown,
                format!(
                    "IPC error after sending request to mcpgeard (execution outcome unknown — do not blindly replay writes): {e}"
                ),
                None,
            ));
        }
    };

    let shape_opts = ShapingOptions {
        fields,
        max_bytes,
        compact,
        spill_dir: Some(paths.spill_dir()),
        spill_ttl_secs: None,
    };

    match resp {
        DaemonResponse::ToolResult {
            exit_code,
            structured_content,
            text_items,
            blobs,
            raw_content,
            stderr_hint,
        } => {
            if let Some(h) = &stderr_hint {
                eprintln!("{h}");
            }
            if envelope {
                let env = CallEnvelope {
                    schema_version: CALL_ENVELOPE_SCHEMA.into(),
                    ok: exit_code == 0,
                    exit_code,
                    server: server.into(),
                    tool: tool.into(),
                    execution_outcome: ExecutionOutcome::Executed,
                    truncated: false,
                    original_bytes: None,
                    spill_path: None,
                    data: if raw_mode {
                        Some(Value::Array(raw_content))
                    } else {
                        structured_content
                    },
                    text: if raw_mode || text_items.is_empty() {
                        None
                    } else {
                        Some(text_items.join("\n"))
                    },
                    blobs,
                    error: None,
                    hint: stderr_hint,
                };
                match shape_envelope(env.clone(), &shape_opts) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        // ALWAYS emit valid versioned JSON envelope even if spill I/O fails!
                        eprintln!("Warning: envelope shaping failed after execution ({e})");
                        let fallback = CallEnvelope {
                            truncated: true,
                            data: None,
                            text: None,
                            error: Some(format!("shaping/spill failed after execution: {e}")),
                            ..env
                        };
                        println!("{}", serde_json::to_string(&fallback).unwrap_or_default());
                    }
                }
            } else if raw_mode {
                let raw_val = json!({
                    "structuredContent": structured_content,
                    "content": raw_content,
                    "blobs": blobs,
                });
                match shape_json(&raw_val, &shape_opts) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        eprintln!("Warning: output shaping failed after tool execution ({e}); emitting unshaped redacted JSON");
                        println!("{}", serde_json::to_string(&raw_val).unwrap_or_default());
                    }
                }
            } else if let Some(sc) = structured_content {
                match shape_json(&sc, &shape_opts) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        // NEVER return exit 2 after dispatch (prevents duplicate write retries!)
                        eprintln!("Warning: output shaping failed after tool execution ({e}); emitting unshaped redacted JSON");
                        println!("{}", serde_json::to_string(&sc).unwrap_or_default());
                    }
                }
            } else {
                let mut joined = text_items.join("\n");
                for b in &blobs {
                    if !joined.is_empty() {
                        joined.push('\n');
                    }
                    joined.push_str(&format!(
                        "[binary {} ({} bytes) saved 0600: {}]",
                        b.mime_type, b.bytes, b.spill_path
                    ));
                }
                match shape_text(&joined, &shape_opts) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        eprintln!("Warning: output shaping failed after tool execution ({e}); emitting unshaped redacted text");
                        println!("{}", mcpgear_core::shaping::strip_ansi_osc(&joined));
                    }
                }
            }
            Ok(ExitCode::from(exit_code as u8))
        }
        DaemonResponse::ConfirmRequired {
            ticket_id,
            server: srv_id,
            tool: t_name,
            args_sha256,
            expires_at,
            hint,
        } => {
            let ticket_data = json!({
                "confirm_required": true,
                "ticket_id": ticket_id,
                "server": srv_id,
                "tool": t_name,
                "args_sha256": args_sha256,
                "expires_at": expires_at,
            });
            if envelope {
                let env = CallEnvelope {
                    schema_version: CALL_ENVELOPE_SCHEMA.into(),
                    ok: false,
                    exit_code: 7,
                    server: server.into(),
                    tool: tool.into(),
                    execution_outcome: ExecutionOutcome::NotExecuted,
                    truncated: false,
                    original_bytes: None,
                    spill_path: None,
                    data: Some(ticket_data),
                    text: None,
                    blobs: Vec::new(),
                    error: Some("human confirmation required".into()),
                    hint: Some(hint),
                };
                println!("{}", serde_json::to_string(&env).unwrap_or_default());
            } else {
                let payload = json!({
                    "confirm_required": true,
                    "exit_code": 7,
                    "ticket_id": ticket_id,
                    "server": srv_id,
                    "tool": t_name,
                    "args_sha256": args_sha256,
                    "expires_at": expires_at,
                    "hint": hint,
                });
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
            Ok(ExitCode::from(7))
        }
        DaemonResponse::Error {
            exit_code,
            message,
            hint,
        } => {
            let outcome = match exit_code {
                2 | 3 | 4 | 5 | 7 => ExecutionOutcome::NotExecuted,
                _ => ExecutionOutcome::Unknown,
            };
            Ok(emit_call_error(
                envelope, exit_code, server, tool, outcome, message, hint,
            ))
        }
        other => Ok(emit_call_error(
            envelope,
            6,
            server,
            tool,
            ExecutionOutcome::Unknown,
            format!("Unexpected daemon response: {other:?}"),
            None,
        )),
    }
}

async fn cmd_resources(paths: &McpgearPaths, server: &str, as_json: bool) -> Result<ExitCode> {
    let _ = ensure_daemon_running(paths).await;
    let cwd = request_cwd()?;
    match send_daemon_request(
        &paths.data_socket(),
        &DaemonRequest::ListResources {
            server: server.to_string(),
            cwd,
        },
    )
    .await
    {
        Ok(DaemonResponse::Resources { resources }) => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&resources)?);
            } else if let Some(arr) = resources.as_array() {
                for r in arr {
                    println!(
                        "{}\t{}",
                        r["uri"].as_str().unwrap_or(""),
                        r["name"].as_str().unwrap_or("")
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Ok(DaemonResponse::Error {
            exit_code, message, ..
        }) => {
            eprintln!("{message}");
            Ok(ExitCode::from(exit_code as u8))
        }
        Err(e) => {
            eprintln!("Cannot reach mcpgeard ({e})");
            Ok(ExitCode::from(6))
        }
        other => {
            eprintln!("Unexpected response: {other:?}");
            Ok(ExitCode::from(6))
        }
    }
}

async fn cmd_read(
    paths: &McpgearPaths,
    server: &str,
    uri: &str,
    max_bytes: Option<usize>,
    raw_mode: bool,
    envelope: bool,
) -> Result<ExitCode> {
    let tool_label = format!("resources/read:{uri}");
    if let Some(mb) = max_bytes
        && mb < mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
    {
        return Ok(emit_call_error(
            envelope,
            2,
            server,
            &tool_label,
            ExecutionOutcome::NotExecuted,
            format!(
                "Invalid arguments (exit 2, no dispatch): --max-bytes must be at least {}",
                mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
            ),
            None,
        ));
    }
    let _ = ensure_daemon_running(paths).await;
    let cwd = request_cwd()?;
    let shape_opts = ShapingOptions {
        fields: None,
        max_bytes,
        compact: false,
        spill_dir: Some(paths.spill_dir()),
        spill_ttl_secs: None,
    };
    match send_daemon_request_checked(
        &paths.data_socket(),
        &DaemonRequest::ReadResource {
            server: server.to_string(),
            uri: uri.to_string(),
            cwd,
        },
    )
    .await
    {
        Ok(DaemonResponse::ResourceContents { contents, blobs }) => {
            if envelope {
                let env = CallEnvelope {
                    schema_version: CALL_ENVELOPE_SCHEMA.into(),
                    ok: true,
                    exit_code: 0,
                    server: server.into(),
                    tool: tool_label,
                    execution_outcome: ExecutionOutcome::Executed,
                    truncated: false,
                    original_bytes: None,
                    spill_path: None,
                    data: Some(contents),
                    text: None,
                    blobs,
                    error: None,
                    hint: None,
                };
                println!("{}", shape_envelope(env, &shape_opts)?);
            } else if raw_mode {
                println!("{}", shape_json(&contents, &shape_opts)?);
            } else if let Some(arr) = contents.as_array() {
                let mut parts = Vec::new();
                for item in arr {
                    if let Some(t) = item.get("text").and_then(Value::as_str) {
                        parts.push(t.to_string());
                    } else if let Some(sp) = item.get("spill_path").and_then(Value::as_str) {
                        parts.push(format!("[binary resource saved 0600: {sp}]"));
                    }
                }
                println!("{}", shape_text(&parts.join("\n"), &shape_opts)?);
            }
            Ok(ExitCode::SUCCESS)
        }
        Ok(DaemonResponse::Error {
            exit_code,
            message,
            hint,
        }) => {
            let outcome = match exit_code {
                2 | 3 | 4 | 5 | 7 => ExecutionOutcome::NotExecuted,
                _ => ExecutionOutcome::Unknown,
            };
            Ok(emit_call_error(
                envelope, exit_code, server, &tool_label, outcome, message, hint,
            ))
        }
        Err(IpcError::ConnectFailed(e)) => Ok(emit_call_error(
            envelope,
            6,
            server,
            &tool_label,
            ExecutionOutcome::NotExecuted,
            format!("Cannot reach mcpgeard ({e})"),
            None,
        )),
        Err(IpcError::PostConnect(e)) => Ok(emit_call_error(
            envelope,
            6,
            server,
            &tool_label,
            ExecutionOutcome::Unknown,
            format!("IPC error reading resource ({e})"),
            None,
        )),
        other => Ok(emit_call_error(
            envelope,
            6,
            server,
            &tool_label,
            ExecutionOutcome::Unknown,
            format!("Unexpected response: {other:?}"),
            None,
        )),
    }
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

async fn cmd_auth(paths: &McpgearPaths, action: AuthAction) -> Result<ExitCode> {
    if let AuthAction::Discover { url, json: as_json } = action {
        let http = build_oauth_http_client().map_err(|e| anyhow::anyhow!("{e}"))?;
        let report = probe_oauth_discovery(&http, &url)
            .await
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        if as_json {
            println!("{}", serde_json::to_string_pretty(&report)?);
        } else {
            println!(
                "OAuth 2.1 Discovery ({}):",
                sanitize_remote_display(&report.resource_url)
            );
            println!("  RFC 9728 PRM found:  {}", report.prm_found);
            if let Some(res) = &report.prm_resource {
                println!("  PRM resource:        {}", sanitize_remote_display(res));
            }
            if !report.authorization_servers.is_empty() {
                let clean_as: Vec<String> = report
                    .authorization_servers
                    .iter()
                    .map(|s| sanitize_remote_display(s))
                    .collect();
                println!("  Auth servers:        {clean_as:?}");
            }
            if let Some(iss) = &report.primary_issuer {
                println!("  Primary issuer:      {}", sanitize_remote_display(iss));
            }
            if let Some(ep) = &report.authorization_endpoint {
                println!("  Authorize endpoint:  {}", sanitize_remote_display(ep));
            }
            if let Some(ep) = &report.token_endpoint {
                println!("  Token endpoint:      {}", sanitize_remote_display(ep));
            }
            if let Some(ep) = &report.registration_endpoint {
                println!("  DCR endpoint:        {}", sanitize_remote_display(ep));
            }
            if !report.scopes_supported.is_empty() {
                let clean_scopes: Vec<String> = report
                    .scopes_supported
                    .iter()
                    .map(|s| sanitize_remote_display(s))
                    .collect();
                println!("  Scopes supported:    {clean_scopes:?}");
            }
            let pkce_str = match report.pkce_s256_supported {
                Some(true) => "yes",
                Some(false) => "no",
                None => "not advertised",
            };
            println!("  PKCE S256 supported: {pkce_str}");
            if let Some(cimd) = report.cimd_supported {
                println!("  CIMD supported:      {cimd}");
            }
            for w in &report.warnings {
                println!("  WARNING: {}", sanitize_remote_display(w));
            }
            if let Some(iss) = &report.primary_issuer
                && is_safe_oauth_url_chars(iss)
            {
                let res_flag = report
                    .prm_resource
                    .as_deref()
                    .filter(|r| *r != report.resource_url && is_safe_oauth_url_chars(r))
                    .map(|r| format!(" --oauth-resource {}", shell_single_quote(r)))
                    .unwrap_or_default();
                let safe_url = is_safe_oauth_url_chars(&report.resource_url)
                    .then(|| shell_single_quote(&report.resource_url));
                if let Some(u) = safe_url {
                    println!("\nRecommended 1-line setup (OAuth 2.1 explicit mode):");
                    println!("  mcpgear add <server-id> {u} --auth oauth2");
                }
                println!("\nOr import an existing entry with pinned issuer:");
                println!(
                    "  mcpgear import --from <agent> --only <server-id> --auth oauth2 --oauth-issuer {}{res_flag} --expected-email-domain <your-domain>",
                    shell_single_quote(iss)
                );
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let resolved_map = resolve_for_workspace(
        &machine,
        &catalog,
        &load_profiles_map(&paths.config_dir)?,
        &load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?,
        &load_local_override_strict(&paths.local_override_path())?,
        &current_workspace()?,
    )?;
    let quirks = OAuthQuirkRegistry::load_builtin()?;
    let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path())?;

    match action {
        AuthAction::Discover { .. } => unreachable!("handled before config load"),
        AuthAction::Status { json: as_json } => {
            let records = oauth_mgr.list_records().await?;
            let items: Vec<Value> = records
                .iter()
                .filter_map(|r| {
                    let mut matched_servers =
                        matched_servers_for_oauth_record(r, &records, &machine, &catalog);
                    let orphan = matched_servers.is_empty();
                    matched_servers.retain(|id| resolved_map.contains_key(id));
                    if !orphan && matched_servers.is_empty() {
                        return None;
                    }
                    Some(json!({
                        "servers": matched_servers,
                        "family_id": &r.family_id[..12.min(r.family_id.len())],
                        "generation": r.generation,
                        "issuer": r.issuer,
                        "resource": r.resource,
                        "fresh": r.is_access_token_fresh(),
                        "expires_at": r.expires_at.map(|d| d.to_rfc3339()),
                        "expires_short": r.expires_at_short(),
                        "has_refresh_token": r.refresh_token.is_some(),
                        "verified_subject": r.verified_subject,
                        "account_label": r.account_label,
                    }))
                })
                .collect();
            if as_json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No OAuth 2.1 token families stored.");
            } else {
                for it in &items {
                    let srvs = it["servers"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(",")
                        })
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "-".into());
                    let label_part = it["account_label"]
                        .as_str()
                        .map(|l| format!("  label={l}"))
                        .unwrap_or_default();
                    let expires_part = it["expires_short"]
                        .as_str()
                        .map(|s| format!("  expires={s}"))
                        .unwrap_or_default();
                    println!(
                        "{:<16} fam={}  issuer={}  fresh={}  subject={}{}{}",
                        srvs,
                        it["family_id"].as_str().unwrap_or(""),
                        it["issuer"].as_str().unwrap_or(""),
                        it["fresh"],
                        it["verified_subject"].as_str().unwrap_or("-"),
                        label_part,
                        expires_part
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        AuthAction::Login {
            server,
            all,
            headless,
            label,
        } => {
            if let Some(lbl) = &label {
                if all {
                    bail!("--label cannot be combined with `--all` (specify one `<server>` ID)");
                }
                sanitize_account_label(lbl).map_err(|e| anyhow::anyhow!("{e}"))?;
            }
            // Security invariant: ONLY `machine.headless` affects OS human-presence gating!
            // Caller-supplied `--headless` ONLY selects the relay transport and NEVER skips the gate!
            if !machine.headless {
                let gate = HumanPresenceGate::from_machine(&machine);
                let outcome = verify_human_presence(
                    &gate,
                    &PresencePrompt {
                        operation: "auth.login".into(),
                        server: server.clone().unwrap_or_else(|| "all".into()),
                        summary: "OAuth 2.1 login enrollment".into(),
                        args_sha256: "oauth-login".into(),
                    },
                    false,
                )
                .await;
                if let PresenceOutcome::Denied { reason } = outcome {
                    eprintln!("OS human presence denied auth login: {reason}");
                    return Ok(ExitCode::from(3));
                }
            }
            let use_headless_relay = headless || machine.headless;

            let targets: Vec<String> = if all {
                catalog
                    .servers
                    .iter()
                    .filter(|(id, s)| {
                        resolved_map.contains_key(*id) && matches!(s.auth, AuthSpec::Oauth2 { .. })
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            } else if let Some(s) = server {
                vec![s]
            } else {
                bail!("pass a <server> ID or --all");
            };

            for srv_id in targets {
                if !resolved_map.contains_key(&srv_id) {
                    bail!("unknown server '{srv_id}' in this workspace");
                }
                let Some(spec) = catalog.servers.get(&srv_id) else {
                    bail!("unknown server '{srv_id}'");
                };
                if let Some(res) = resolved_map.get(&srv_id) {
                    match &res.status {
                        ServerPolicyStatus::BindingInvalid { reason }
                        | ServerPolicyStatus::PolicyBlocked { reason } => {
                            bail!("cannot authenticate '{srv_id}': {reason}");
                        }
                        ServerPolicyStatus::Allowed | ServerPolicyStatus::Disabled => {}
                    }
                }
                let AuthSpec::Oauth2 {
                    scopes,
                    client_id,
                    cimd_url,
                    quirk_profile,
                } = &spec.auth
                else {
                    bail!("server '{srv_id}' is not configured with auth.type = oauth2");
                };
                let client_flags = validate_cli_oauth_client_flags(
                    client_id.as_deref(),
                    cimd_url.as_deref(),
                    quirk_profile.as_deref(),
                )?;
                let Some(binding) = machine.bindings.get(&srv_id) else {
                    bail!("missing mandatory [bindings.{srv_id}] in machine.toml");
                };
                let url = match &spec.transport {
                    TransportSpec::Http { url, .. } => url.as_str(),
                    TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. } => binding
                        .canonical_origin
                        .as_deref()
                        .unwrap_or("https://localhost"),
                };
                let quirk = quirks
                    .resolve(
                        client_flags.quirk_profile.as_deref(),
                        &srv_id,
                        binding.issuer.as_deref(),
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let pre_login_target = resolve_server_oauth_target(&srv_id, &machine, &catalog)?;
                let pre_login_record =
                    preview_server_oauth_target(&oauth_mgr, &pre_login_target)
                        .await
                        .ok()
                        .flatten();
                let uncommitted = execute_oauth_login_record(
                    &oauth_mgr,
                    binding,
                    url,
                    scopes,
                    client_flags.client_id.as_deref(),
                    client_flags.cimd_url.as_deref(),
                    quirk,
                    use_headless_relay,
                    &machine.machine_id,
                    label.as_deref(),
                )
                .await?;
                let rec = commit_login_record_under_config_lock(
                    paths,
                    &oauth_mgr,
                    &srv_id,
                    uncommitted,
                    pre_login_record.as_ref(),
                    true,
                )
                .await?;
                let label_suffix = rec
                    .account_label
                    .as_deref()
                    .map(|l| format!(" label={l}"))
                    .unwrap_or_default();
                println!(
                    "Authenticated '{}' (family={} gen={} subject={}{})",
                    srv_id,
                    &rec.family_id[..12],
                    rec.generation,
                    rec.verified_subject.as_deref().unwrap_or("-"),
                    label_suffix
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        AuthAction::Revoke { server } => {
            if !resolved_map.contains_key(&server) {
                bail!("unknown server '{server}' in this workspace");
            }
            let revoked =
                revoke_server_oauth_tokens_locked(paths, &oauth_mgr, &server, true).await?;
            println!(
                "{}",
                if revoked {
                    format!("Revoked and deleted OAuth tokens for '{server}'.")
                } else {
                    format!("No stored OAuth tokens found for '{server}'.")
                }
            );
            Ok(ExitCode::SUCCESS)
        }
    }
}

async fn cmd_diff(paths: &McpgearPaths, server: &str, as_json: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let _ = ensure_daemon_running(paths).await;
    let cwd = request_cwd()?;
    let snap_resp = send_daemon_request(
        &paths.data_socket(),
        &DaemonRequest::SnapshotCatalog {
            server: server.to_string(),
            cwd,
        },
    )
    .await
    .context("failed to snapshot live catalog via mcpgeard (is daemon running?)")?;

    let live: CatalogSnapshot = match snap_resp {
        DaemonResponse::CatalogSnapshot { snapshot } => serde_json::from_value(snapshot)?,
        DaemonResponse::Error {
            exit_code, message, ..
        } => {
            eprintln!("{message}");
            return Ok(ExitCode::from(exit_code as u8));
        }
        other => bail!("unexpected daemon response: {other:?}"),
    };

    let lpath = lockfile_path(&paths.locks_dir(), server);
    let existing = load_signed_lock(&lpath)?;
    let (sig_ok, sig_err, diff) = match &existing {
        None => (false, Some("missing lockfile".to_string()), None),
        Some(signed) => match verify_signed_lock(signed, &machine.approver_keys) {
            Ok(()) => (true, None, Some(diff_catalogs(&signed.snapshot, &live))),
            Err(e) => (
                false,
                Some(e.to_string()),
                Some(diff_catalogs(&signed.snapshot, &live)),
            ),
        },
    };

    let clean = sig_ok && diff.as_ref().is_some_and(|d| d.is_empty());
    let report = json!({
        "server": server,
        "lock_path": lpath.display().to_string(),
        "signature_valid": sig_ok,
        "signature_error": sig_err,
        "live_digest_sha256": live.canonical_digest_sha256(),
        "diff": diff,
        "clean": clean,
    });
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("Catalog diff for '{server}': {}", if clean { "CLEAN" } else { "DRIFT / UNSIGNED" });
        println!("  lockfile:  {}", lpath.display());
        println!("  signature: {}", if sig_ok { "VALID" } else { sig_err.as_deref().unwrap_or("INVALID") });
        if let Some(d) = &report["diff"].as_object() {
            println!("  diff:      {}", serde_json::to_string(d)?);
        }
    }
    Ok(if clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(5)
    })
}

async fn cmd_lock_approve(
    paths: &McpgearPaths,
    server: &str,
    key_path: &Path,
    principal: Option<&str>,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    if !machine.lock_write || machine.headless {
        eprintln!(
            "Lock write refused (exit 3): machine '{}' has lock_write={} headless={}. Sign locks on a personal host and sync via Git.",
            machine.machine_id, machine.lock_write, machine.headless
        );
        return Ok(ExitCode::from(3));
    }
    if machine.approver_keys.is_empty() {
        eprintln!(
            "Lock write refused (exit 3): configure at least one public key in machine.toml `approver_keys` before signing locks."
        );
        return Ok(ExitCode::from(3));
    }

    let cwd = request_cwd()?;
    let snap_resp = send_daemon_request(
        &paths.data_socket(),
        &DaemonRequest::SnapshotCatalog {
            server: server.to_string(),
            cwd,
        },
    )
    .await
    .context("failed to snapshot live catalog via mcpgeard")?;
    let live: CatalogSnapshot = match snap_resp {
        DaemonResponse::CatalogSnapshot { snapshot } => serde_json::from_value(snapshot)?,
        DaemonResponse::Error {
            exit_code, message, ..
        } => {
            eprintln!("{message}");
            return Ok(ExitCode::from(exit_code as u8));
        }
        other => bail!("unexpected daemon response: {other:?}"),
    };

    let lpath = lockfile_path(&paths.locks_dir(), server);
    if let Ok(Some(prev)) = load_signed_lock(&lpath) {
        let diff = diff_catalogs(&prev.snapshot, &live);
        eprintln!("Catalog diff before signing '{server}': {}", serde_json::to_string(&diff)?);
    } else {
        eprintln!("Creating initial signed lockfile for '{server}' ({} tools, {} prompts, {} resources)", live.tools.len(), live.prompts.len(), live.resources.len());
    }

    let live_digest = live.canonical_digest_sha256();
    let gate = HumanPresenceGate::from_machine(&machine);
    let outcome = verify_human_presence(
        &gate,
        &PresencePrompt {
            operation: "lock.approve".into(),
            server: server.to_string(),
            summary: format!("sign catalog lock ({} tools)", live.tools.len()),
            args_sha256: live_digest,
        },
        false,
    )
    .await;
    if let PresenceOutcome::Denied { reason } = outcome {
        eprintln!("OS human presence denied `lock --approve`: {reason}");
        return Ok(ExitCode::from(3));
    }

    let signer = principal
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("{}@mcpgear", std::env::var("USER").unwrap_or_else(|_| "operator".into())));
    let signed = sign_catalog_snapshot(live, key_path, &signer, machine.lock_write)?;
    verify_signed_lock(&signed, &machine.approver_keys)
        .context("newly signed lock did not verify against machine.toml approver_keys")?;
    save_signed_lock(&lpath, &signed)?;
    println!(
        "Signed and wrote {} (digest={}, signer={})",
        lpath.display(),
        &signed.canonical_digest_sha256[..16],
        signed.signer_principal
    );
    Ok(ExitCode::SUCCESS)
}

async fn cmd_approve(paths: &McpgearPaths, ticket_id: &str) -> Result<ExitCode> {
    let ctrl = paths.control_socket();
    match send_control_request(
        &ctrl,
        &ControlRequest::ApprovalTrigger {
            ticket_id: ticket_id.to_string(),
        },
    )
    .await
    {
        Ok(DaemonResponse::ControlOk { data }) => {
            println!("{}", serde_json::to_string_pretty(&data)?);
            Ok(ExitCode::SUCCESS)
        }
        Ok(DaemonResponse::Error {
            exit_code, message, ..
        }) => {
            eprintln!("{message}");
            Ok(ExitCode::from(exit_code as u8))
        }
        Err(e) => {
            eprintln!("Cannot reach mcpgeard control socket at {} ({e})", ctrl.display());
            Ok(ExitCode::from(6))
        }
        other => {
            eprintln!("Unexpected control response: {other:?}");
            Ok(ExitCode::from(6))
        }
    }
}

fn cmd_permissions_export(
    paths: &McpgearPaths,
    agent: AgentKind,
    write_hook: Option<&Path>,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;
    let servers =
        resolve_for_workspace(&machine, &catalog, &profiles, &machine_ov, &local_ov, &current_workspace()?)?;

    let hook_path = write_hook
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.materialized_dir.join("hooks").join("pretool-guard.sh"));

    if let Some(dest) = write_hook {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let script = render_pretool_guard_script();
        atomic_write_preserving_symlink(dest, script.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o755))?;
        }
    } else if !hook_path.exists() {
        eprintln!(
            "Note: guard script {} does not exist yet; re-run with `--write-hook {}` to materialize it (hooks are advisory; mcpgeard enforces all gates authoritatively).",
            hook_path.display(),
            hook_path.display()
        );
    }

    let exported = export_permissions_for_agent(agent, &servers, paths, &hook_path);
    println!("{}", serde_json::to_string_pretty(&exported)?);
    Ok(ExitCode::SUCCESS)
}

async fn cmd_profile(paths: &McpgearPaths, action: ProfileAction) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let gate = HumanPresenceGate::from_machine(&machine);
    let summary = match &action {
        ProfileAction::Use { profiles } => format!("set local active_profiles={profiles:?}"),
        ProfileAction::Clear => "clear local active_profiles narrowing".into(),
    };
    let outcome = verify_human_presence(
        &gate,
        &PresencePrompt {
            operation: "profile.update".into(),
            server: "local.override".into(),
            summary: summary.clone(),
            args_sha256: summary,
        },
        false,
    )
    .await;
    if let PresenceOutcome::Denied { reason } = outcome {
        eprintln!("OS human presence denied profile update: {reason}");
        return Ok(ExitCode::from(3));
    }

    let mut local_ov = load_local_override_strict(&paths.local_override_path())?;
    match action {
        ProfileAction::Use { profiles } => {
            local_ov.active_profiles = Some(profiles.into_iter().collect());
            let yaml = serde_yaml::to_string(&local_ov)?;
            atomic_write_preserving_symlink(&paths.local_override_path(), yaml.as_bytes())?;
            println!("Updated local profile narrowing in {}", paths.local_override_path().display());
        }
        ProfileAction::Clear => {
            local_ov.active_profiles = None;
            let yaml = serde_yaml::to_string(&local_ov)?;
            atomic_write_preserving_symlink(&paths.local_override_path(), yaml.as_bytes())?;
            println!("Cleared local profile narrowing in {}", paths.local_override_path().display());
        }
    }
    Ok(ExitCode::SUCCESS)
}

async fn cmd_trust(paths: &McpgearPaths, repo_path: &Path) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let gate = HumanPresenceGate::from_machine(&machine);
    let canon = std::fs::canonicalize(repo_path)
        .with_context(|| format!("failed to resolve repo path {}", repo_path.display()))?;
    let outcome = verify_human_presence(
        &gate,
        &PresencePrompt {
            operation: "repo.trust".into(),
            server: "workspace".into(),
            summary: format!("trust repo {}", canon.display()),
            args_sha256: canon.display().to_string(),
        },
        false,
    )
    .await;
    if let PresenceOutcome::Denied { reason } = outcome {
        eprintln!("Human presence denied trusting repository: {reason}");
        return Ok(ExitCode::from(3));
    }
    let mut store = TrustedReposStore::load(&paths.trusted_repos_path())?;
    store.repos.insert(canon.display().to_string());
    store.save(&paths.trusted_repos_path())?;
    println!("Trusted repository recorded: {}", canon.display());
    Ok(ExitCode::SUCCESS)
}

async fn cmd_rollback(paths: &McpgearPaths, dry_run: bool, remove_skills: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let adapters = default_adapters();
    let mut has_conflicts = false;
    let mut has_skill_removal_failures = false;

    let mut rollback_label_counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for adapter in &adapters {
        let enabled = adapter.is_enabled(&machine);
        // Inspect configured_paths even when disabled so previously managed entries are still rolled back!
        for target in adapter.configured_paths(&machine) {
            let key = target.display().to_string();
            let has_state = state
                .targets
                .get(&key)
                .is_some_and(|t| !t.owned_entries.is_empty());
            if !enabled && !has_state {
                continue;
            }
            if target.exists() {
                let rep = adapter.rollback_target(&target, &mut state, dry_run)?;
                if !rep.conflicts.is_empty() {
                    has_conflicts = true;
                }
                if !dry_run && rep.wrote {
                    state.save(&paths.managed_state_path())?;
                }
                let target_label = format_agent_target_label(&mut rollback_label_counts, rep.agent);
                println!(
                    "Rollback [{target_label}] {} (wrote={}, changes={}, conflicts={})",
                    rep.target_path.display(),
                    rep.wrote,
                    rep.changes.len(),
                    rep.conflicts.len()
                );
                for c in &rep.conflicts {
                    print_merge_conflict(&target_label, rep.agent, c, true);
                }
            }
        }
        if remove_skills {
            let sdir = adapter.skills_dir(&machine);
            if enabled || sdir.try_exists().unwrap_or(true) {
                let mat = materialize_mode_b(
                    &machine,
                    &paths.materialized_dir,
                    &[(adapter.kind(), sdir)],
                    &BTreeMap::new(),
                    &ApprovalsStore::default(),
                    dry_run,
                )?;
                if dry_run {
                    println!(
                        "Would remove {} mcpgear skills for {:?} (dry-run)",
                        mat.planned_removals.len(),
                        adapter.kind()
                    );
                } else if mat.failed_removals.is_empty() {
                    println!(
                        "Removed {} mcpgear skills for {:?}",
                        mat.removed_skills.len(),
                        adapter.kind()
                    );
                } else {
                    println!(
                        "Removed {} mcpgear skills for {:?} ({} failed)",
                        mat.removed_skills.len(),
                        adapter.kind(),
                        mat.failed_removals.len()
                    );
                }
                if mat.has_failures() {
                    has_skill_removal_failures = true;
                    let _ = std::io::stdout().flush();
                    for fail in &mat.failed_removals {
                        eprintln!(
                            "  ERROR [{:?}] skill cleanup failed for {}: {}",
                            adapter.kind(),
                            fail.path.display(),
                            fail.error
                        );
                    }
                }
            }
        }
    }

    if !dry_run {
        state.save(&paths.managed_state_path())?;
        if remove_skills && stop_daemon_if_running(paths).await? {
            println!("Stopped running mcpgeard daemon.");
        }
    }
    Ok(if has_conflicts || has_skill_removal_failures {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

async fn cmd_doctor(paths: &McpgearPaths, as_json: bool) -> Result<ExitCode> {
    let sock = paths.data_socket();
    let daemon_ping = send_daemon_request(&sock, &DaemonRequest::Ping).await;
    let daemon_running = matches!(daemon_ping, Ok(DaemonResponse::Pong { .. }));

    let machine_res = paths.load_machine_config();
    let mut trust_ok = false;
    let mut trust_err = None;
    let mut foreign_skills = Vec::new();
    let mut mcpjson_shadows = Vec::new();
    let mut workspace_error = None;
    let mut gate_status = "unknown".to_string();
    let mut gate_detail: Option<String> = None;

    if let Ok(machine) = &machine_res {
        match validate_machine_trust_root(machine, &paths.machine_toml, true) {
            Ok(()) => trust_ok = true,
            Err(e) => trust_err = Some(e.to_string()),
        }
        match HumanPresenceGate::from_machine(machine).probe_availability() {
            GateAvailability::Available { method } => {
                gate_status = "ok".into();
                gate_detail = Some(method);
            }
            GateAvailability::HeadlessDisabled => {
                gate_status = "headless_disabled".into();
                gate_detail = Some("confirm/human-gated writes disabled on headless host".into());
            }
            GateAvailability::Unavailable { reason } => {
                gate_status = "unavailable".into();
                gate_detail = Some(reason);
            }
        }
        for adapter in default_adapters() {
            if !adapter.is_enabled(machine) {
                continue;
            }
            let sdir = adapter.skills_dir(machine);
            foreign_skills.extend(detect_foreign_host_skills(&sdir, &machine.machine_id));
        }
        if let Ok(cwd) = std::env::current_dir()
            && let Ok(cat) = paths.load_catalog() {
                let ids = cat.servers.iter().filter(|(id, s)| {
                    !s.repo_only && !machine.bindings.get(*id).is_some_and(|b| b.repo.is_some())
                }).map(|(id, _)| id.clone()).collect();
                match RepoPin::find(&cwd) {
                    Ok(pin) => {
                        let root = pin.map_or(cwd, |r| r.root);
                        mcpjson_shadows = ClaudeAdapter::detect_mcpjson_shadows(&root, &ids);
                    }
                    Err(e) => workspace_error = Some(e.to_string()),
                }
            }
    }

    let report = json!({
        "daemon_running": daemon_running,
        "data_socket": sock.display().to_string(),
        "sandbox_allow_unix_sockets_entry": sock.display().to_string(),
        "machine_toml": paths.machine_toml.display().to_string(),
        "trust_root_ok": trust_ok,
        "trust_root_error": trust_err,
        "human_presence_gate": gate_status,
        "human_presence_detail": gate_detail,
        "workspace_error": workspace_error,
        "mcpjson_shadows_in_cwd": mcpjson_shadows,
        "foreign_host_skills": foreign_skills.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
    });

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("mcpgear doctor:");
        println!("  daemon:       {}", if daemon_running { "running" } else { "stopped" });
        println!("  data.sock:    {}", sock.display());
        println!("  sandbox hint: add `{}` to allowUnixSockets if running Mode B inside a sandbox", sock.display());
        println!("  trust root:   {} ({})", paths.machine_toml.display(), if trust_ok { "OK" } else { "ERROR" });
        if let Some(e) = &trust_err {
            println!("    detail:     {e}");
        }
        match gate_status.as_str() {
            "ok" => println!(
                "  human gate:   OK ({})",
                gate_detail.as_deref().unwrap_or("native")
            ),
            "headless_disabled" => println!("  human gate:   headless (interactive confirm disabled)"),
            "unavailable" => println!(
                "  human gate:   WARNING: unavailable ({})",
                gate_detail.as_deref().unwrap_or("unknown")
            ),
            _ => {}
        }
        if let Some(error) = &workspace_error {
            println!("  Workspace error: {error}");
        }
        if !mcpjson_shadows.is_empty() {
            println!("  WARNING: .mcp.json in CWD shadows managed servers: {:?}", mcpjson_shadows);
        }
        if !foreign_skills.is_empty() {
            println!("  WARNING: foreign-host mcpgear SKILL.md detected (check synced skills): {:?}", foreign_skills);
        }
    }

    Ok(if trust_ok && workspace_error.is_none() && mcpjson_shadows.is_empty() && foreign_skills.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn cmd_codegen(
    paths: &McpgearPaths,
    lang: CodegenLang,
    filter_server: Option<&str>,
    out_override: Option<&Path>,
    as_json: bool,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    validate_machine_trust_root(&machine, &paths.machine_toml, true)?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir)?;
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?;
    let local_ov = load_local_override_strict(&paths.local_override_path())?;
    let workspace = current_workspace()?;
    let resolved = resolve_for_workspace(
        &machine,
        &catalog,
        &profiles,
        &machine_ov,
        &local_ov,
        &workspace,
    )?;
    let approvals = ApprovalsStore::load(&paths.approvals_path()).unwrap_or_default();
    if workspace.repo.is_none() && workspace.has_overlays() && out_override.is_none() {
        bail!("use --out for codegen with a workspace policy outside a Git checkout");
    }
    let mut out_dir = paths.materialized_dir.join("sdk");
    if let Some(repo) = &workspace.repo {
        let scoped = paths
            .materialized_dir
            .join("repos")
            .join(&repo.identity)
            .join("sdk");
        if workspace.has_overlays() || scoped.exists()
            || machine
                .bindings
                .values()
                .any(|b| b.repo.as_ref() == Some(repo))
        {
            out_dir = scoped;
        }
    }
    if let Some(dest) = out_override {
        out_dir = dest.to_owned();
    }

    let report = generate_sdk_wrappers(&resolved, &approvals, &out_dir, lang, filter_server)?;
    let missing_filter = filter_server.is_some() && report.written_files.is_empty();
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "out_dir": out_dir.display().to_string(),
                "written_files": report
                    .written_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>(),
                "removed_files": report
                    .removed_files
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>(),
            }))?
        );
    } else if missing_filter {
        eprintln!(
            "No active Mode B server matched --server '{}'.",
            filter_server.unwrap_or("")
        );
    } else if report.written_files.is_empty() {
        println!(
            "No active Mode B servers matched for codegen (out: {}, removed: {}).",
            out_dir.display(),
            report.removed_files.len()
        );
    } else {
        println!(
            "Generated {} Mode B SDK wrapper file(s) in {} (removed: {}):",
            report.written_files.len(),
            out_dir.display(),
            report.removed_files.len()
        );
        for f in &report.written_files {
            println!("  - {}", f.display());
        }
    }
    Ok(if missing_filter {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn load_local_override_strict(path: &Path) -> Result<LocalOverride> {
    optional_policy(path)
        .with_context(|| format!("invalid local.override.yaml at {}", path.display()))
}

fn format_server_plan_detail(p: &ImportedServerPlan) -> String {
    let rename = p
        .original_id
        .as_deref()
        .map(|o| format!(" [from {o}]"))
        .unwrap_or_default();
    let class = p
        .binding
        .as_ref()
        .map(|b| format!("{:?}", b.credential_class).to_ascii_lowercase())
        .unwrap_or_else(|| "?".into());
    let expose_tag = p
        .expose
        .map(|e| format!("{e:?}").to_ascii_lowercase())
        .unwrap_or_else(|| "native".into());
    let prov_tag = if p.providers_include.is_empty() {
        "all".to_string()
    } else {
        p.providers_include
            .iter()
            .map(|a| a.as_str())
            .collect::<Vec<_>>()
            .join(",")
    };
    let target = match p.transport.as_ref() {
        Some(TransportSpec::Stdio { command, args, .. }) => {
            if args.is_empty() {
                command.clone()
            } else {
                let joined: String = args.join(" ").chars().take(120).collect();
                format!("{command} {joined}")
            }
        }
        Some(TransportSpec::Http { url, .. }) => url.clone(),
        _ => p
            .binding
            .as_ref()
            .and_then(|b| b.command.as_deref().or(b.canonical_origin.as_deref()))
            .unwrap_or("?")
            .to_string(),
    };
    let auth_tag = match (p.auth.as_ref(), p.binding.as_ref()) {
        (
            Some(AuthSpec::Oauth2 {
                scopes,
                client_id,
                cimd_url,
                quirk_profile,
            }),
            Some(b),
        ) => {
            let mut parts = Vec::new();
            if let Some(iss) = &b.issuer {
                parts.push(format!("issuer={iss}"));
            }
            if let Some(res) = &b.resource {
                parts.push(format!("resource={res}"));
            }
            if !scopes.is_empty() {
                parts.push(format!("scopes={}", scopes.join(",")));
            }
            if let Some(cid) = client_id {
                parts.push(format!("client_id={cid}"));
            }
            if let Some(cimd) = cimd_url {
                parts.push(format!("cimd={cimd}"));
            }
            if let Some(quirk) = quirk_profile {
                parts.push(format!("quirk={quirk}"));
            }
            if let Some(id) = &b.expected_identity {
                let mut id_parts = Vec::new();
                if let Some(d) = &id.email_domain {
                    id_parts.push(format!("domain={d}"));
                }
                if let Some(a) = &id.account_id {
                    id_parts.push(format!("account={a}"));
                }
                if let Some(t) = &id.tenant_id {
                    id_parts.push(format!("tenant={t}"));
                }
                if let Some(op) = &id.opaque_grant_server {
                    id_parts.push(format!("opaque-grant={op}"));
                }
                if !id_parts.is_empty() {
                    parts.push(format!("identity={}", id_parts.join("+")));
                }
            }
            format!(", oauth2({})", parts.join("; "))
        }
        (Some(AuthSpec::None), _) => ", auth=none".to_string(),
        _ => String::new(),
    };
    format!(
        "{}{rename} (class={class}, expose={expose_tag}, providers={prov_tag}, target={target}{auth_tag})",
        p.id
    )
}

struct CliOAuthClientFlags {
    client_id: Option<String>,
    cimd_url: Option<String>,
    quirk_profile: Option<String>,
}

fn validate_cli_oauth_client_flags(
    oauth_client_id: Option<&str>,
    oauth_cimd_url: Option<&str>,
    oauth_quirk: Option<&str>,
) -> Result<CliOAuthClientFlags> {
    if oauth_client_id.is_some() && oauth_cimd_url.is_some() {
        bail!("--oauth-client-id and --oauth-cimd-url cannot be used together");
    }
    let cid = oauth_client_id
        .map(validate_oauth_client_id)
        .transpose()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let cimd = oauth_cimd_url
        .map(validate_cimd_url)
        .transpose()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let quirk = if let Some(raw_q) = oauth_quirk {
        let reg = OAuthQuirkRegistry::load_builtin()?;
        if !reg.providers.contains_key(raw_q) {
            let known: Vec<&str> = reg.providers.keys().map(String::as_str).collect();
            bail!(
                "unknown --oauth-quirk profile '{}'; known profiles: {}",
                raw_q,
                known.join(", ")
            );
        }
        Some(raw_q.to_string())
    } else {
        None
    };
    Ok(CliOAuthClientFlags {
        client_id: cid,
        cimd_url: cimd,
        quirk_profile: quirk,
    })
}

fn matched_servers_for_oauth_record(
    record: &mcpgear_auth::OAuthFamilyRecord,
    all_records: &[mcpgear_auth::OAuthFamilyRecord],
    machine: &MachineConfig,
    catalog: &CatalogConfig,
) -> Vec<String> {
    machine
        .bindings
        .iter()
        .filter_map(|(srv_id, b)| {
            let spec = catalog.servers.get(srv_id)?;
            let AuthSpec::Oauth2 {
                client_id,
                cimd_url,
                ..
            } = &spec.auth
            else {
                return None;
            };
            if client_id.is_some() && cimd_url.is_some() {
                return None;
            }
            let b_origin = parse_canonical_origin(b.canonical_origin.as_deref()?).ok()?;
            let rec_origin = parse_canonical_origin(&record.canonical_origin).ok()?;
            if b_origin != rec_origin {
                return None;
            }
            let b_iss = b.issuer.as_deref()?;
            let b_id = b.expected_identity.as_ref()?;
            let b_digest = compute_identity_digest(b_id).ok()?;
            let url_fb = match &spec.transport {
                TransportSpec::Http { url, .. } => Some(url.as_str()),
                TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. } => None,
            };
            let b_res = b
                .resource
                .as_deref()
                .or(url_fb)
                .or(b.canonical_origin.as_deref())?;
            if let Some(raw_cid) = client_id.as_deref() {
                let cid = validate_oauth_client_id(raw_cid).ok()?;
                (compute_family_id(b_iss, b_res, &cid, Some(b_id)) == record.family_id)
                    .then(|| srv_id.clone())
            } else if let Some(raw_cimd) = cimd_url.as_deref() {
                let cimd = validate_cimd_url(raw_cimd).ok()?;
                (compute_family_id(b_iss, b_res, &cimd, Some(b_id)) == record.family_id)
                    .then(|| srv_id.clone())
            } else {
                let excluded = collect_other_pinned_oauth_families(srv_id, machine, catalog);
                let mut eligible = all_records.iter().filter(|c| {
                    !excluded.contains(&c.family_id)
                        && c.issuer.trim_end_matches('/') == b_iss.trim_end_matches('/')
                        && c.resource.trim_end_matches('/') == b_res.trim_end_matches('/')
                        && c.identity_digest == b_digest
                });
                match (eligible.next(), eligible.next()) {
                    (Some(only), None) if only.family_id == record.family_id => Some(srv_id.clone()),
                    _ => None,
                }
            }
        })
        .collect()
}

enum ServerOAuthTarget {
    ExactFamily(String),
    UnpinnedUnique {
        issuer: String,
        resource: String,
        identity_digest: String,
        excluded: BTreeSet<String>,
    },
}

fn resolve_server_oauth_target(
    server: &str,
    machine: &MachineConfig,
    catalog: &CatalogConfig,
) -> Result<ServerOAuthTarget> {
    let Some(spec) = catalog.servers.get(server) else {
        bail!("server '{server}' not found in mcpgear.yaml; refusing ambiguous OAuth revocation");
    };
    let AuthSpec::Oauth2 {
        client_id,
        cimd_url,
        ..
    } = &spec.auth
    else {
        bail!("server '{server}' does not use oauth2 auth in mcpgear.yaml");
    };
    let Some(binding) = machine.bindings.get(server) else {
        bail!("no binding for '{server}'");
    };
    let issuer = binding
        .issuer
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("binding missing issuer"))?;
    let expected_identity = binding
        .expected_identity
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("binding missing expected_identity"))?;
    let identity_digest = compute_identity_digest(expected_identity)?;
    // Use the EXACT same resource fallback as `auth login`: binding.resource -> HTTP url -> canonical_origin!
    let url_fallback = match &spec.transport {
        TransportSpec::Http { url, .. } => Some(url.as_str()),
        TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. } => None,
    };
    let resource = binding
        .resource
        .as_deref()
        .or(url_fallback)
        .or(binding.canonical_origin.as_deref())
        .ok_or_else(|| anyhow::anyhow!("binding missing resource/url/canonical_origin"))?;

    if client_id.is_some() && cimd_url.is_some() {
        bail!("OAuth2 auth for '{server}' cannot specify both client_id and cimd_url");
    }
    if let Some(raw_cid) = client_id.as_deref() {
        let cid = validate_oauth_client_id(raw_cid).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(ServerOAuthTarget::ExactFamily(compute_family_id(
            issuer,
            resource,
            &cid,
            Some(expected_identity),
        )));
    }
    if let Some(raw_cimd) = cimd_url.as_deref() {
        let cimd = validate_cimd_url(raw_cimd).map_err(|e| anyhow::anyhow!("{e}"))?;
        return Ok(ServerOAuthTarget::ExactFamily(compute_family_id(
            issuer,
            resource,
            &cimd,
            Some(expected_identity),
        )));
    }

    Ok(ServerOAuthTarget::UnpinnedUnique {
        issuer: issuer.to_string(),
        resource: resource.to_string(),
        identity_digest,
        excluded: collect_other_pinned_oauth_families(server, machine, catalog),
    })
}

async fn preview_server_oauth_target(
    oauth_mgr: &OAuthFamilyManager,
    target: &ServerOAuthTarget,
) -> Result<Option<mcpgear_auth::OAuthFamilyRecord>> {
    match target {
        ServerOAuthTarget::ExactFamily(fid) => Ok(oauth_mgr.get_record(fid).await?),
        ServerOAuthTarget::UnpinnedUnique {
            issuer,
            resource,
            identity_digest,
            excluded,
        } => {
            if let Some(fid) = oauth_mgr
                .find_unique_family_excluding(issuer, resource, identity_digest, excluded)
                .await?
            {
                Ok(oauth_mgr.get_record(&fid).await?)
            } else {
                Ok(None)
            }
        }
    }
}

async fn delete_server_oauth_target(
    oauth_mgr: &OAuthFamilyManager,
    target: &ServerOAuthTarget,
) -> Result<Option<mcpgear_auth::OAuthFamilyRecord>> {
    match target {
        ServerOAuthTarget::ExactFamily(fid) => Ok(oauth_mgr.delete_family_record(fid).await?),
        ServerOAuthTarget::UnpinnedUnique {
            issuer,
            resource,
            identity_digest,
            excluded,
        } => Ok(oauth_mgr
            .delete_unique_family_excluding(issuer, resource, identity_digest, excluded)
            .await?),
    }
}

async fn revoke_server_oauth_tokens(
    oauth_mgr: &OAuthFamilyManager,
    server: &str,
    machine: &MachineConfig,
    catalog: &CatalogConfig,
) -> Result<bool> {
    let target = resolve_server_oauth_target(server, machine, catalog)?;
    if let Some(rec) = delete_server_oauth_target(oauth_mgr, &target).await? {
        oauth_mgr.best_effort_revoke_record(&rec).await;
        Ok(true)
    } else {
        Ok(false)
    }
}

async fn revoke_server_oauth_tokens_locked(
    paths: &McpgearPaths,
    oauth_mgr: &OAuthFamilyManager,
    server: &str,
    enforce_root_ownership: bool,
) -> Result<bool> {
    let config_lock =
        lock_config_files_if_writable(&paths.machine_toml).map_err(|e| anyhow::anyhow!("{e}"))?;
    let fresh_machine = paths.load_machine_config()?;
    validate_machine_trust_root(&fresh_machine, &paths.machine_toml, enforce_root_ownership)?;
    let fresh_catalog = paths.load_catalog()?;
    let revoked =
        revoke_server_oauth_tokens(oauth_mgr, server, &fresh_machine, &fresh_catalog).await?;
    drop(config_lock);
    Ok(revoked)
}

async fn commit_login_record_under_config_lock(
    paths: &McpgearPaths,
    oauth_mgr: &OAuthFamilyManager,
    server: &str,
    record: mcpgear_auth::OAuthFamilyRecord,
    expected_prev: Option<&mcpgear_auth::OAuthFamilyRecord>,
    enforce_root_ownership: bool,
) -> Result<mcpgear_auth::OAuthFamilyRecord> {
    let config_lock =
        lock_config_files_if_writable(&paths.machine_toml).map_err(|e| anyhow::anyhow!("{e}"))?;
    let fresh_machine = paths.load_machine_config().map_err(|e| {
        anyhow::anyhow!(
            "cannot save OAuth token for '{server}' because its configuration changed or was removed concurrently ({e})"
        )
    })?;
    validate_machine_trust_root(&fresh_machine, &paths.machine_toml, enforce_root_ownership)
        .map_err(|e| {
            anyhow::anyhow!(
                "cannot save OAuth token for '{server}' because its configuration changed or was removed concurrently ({e})"
            )
        })?;
    let fresh_catalog = paths.load_catalog().map_err(|e| {
        anyhow::anyhow!(
            "cannot save OAuth token for '{server}' because its configuration changed or was removed concurrently ({e})"
        )
    })?;
    let target = resolve_server_oauth_target(server, &fresh_machine, &fresh_catalog).map_err(|e| {
        anyhow::anyhow!(
            "cannot save OAuth token for '{server}' because its configuration changed or was removed concurrently ({e})"
        )
    })?;
    let matches_target = match &target {
        ServerOAuthTarget::ExactFamily(fid) => *fid == record.family_id,
        ServerOAuthTarget::UnpinnedUnique {
            issuer,
            resource,
            identity_digest,
            excluded,
        } => {
            !excluded.contains(&record.family_id)
                && record.issuer.trim_end_matches('/') == issuer.trim_end_matches('/')
                && record.resource.trim_end_matches('/') == resource.trim_end_matches('/')
                && record.identity_digest == *identity_digest
        }
    };
    let binding_origin = fresh_machine
        .bindings
        .get(server)
        .and_then(|b| b.canonical_origin.as_deref())
        .and_then(|o| parse_canonical_origin(o).ok());
    let rec_origin = parse_canonical_origin(&record.canonical_origin).ok();
    let origin_matches = binding_origin.is_some() && binding_origin == rec_origin;
    if !matches_target || !origin_matches {
        drop(config_lock);
        bail!(
            "cannot save OAuth token for '{server}' because its configuration changed concurrently (token binding mismatch)"
        );
    }
    if matches!(target, ServerOAuthTarget::UnpinnedUnique { .. }) {
        let current_for_target = preview_server_oauth_target(oauth_mgr, &target)
            .await
            .map_err(|_| {
                anyhow::anyhow!(
                    "cannot save OAuth token for '{server}' because its stored token changed concurrently (re-run `mcpgear auth login {server}`)"
                )
            })?;
        let unchanged = match (&current_for_target, expected_prev) {
            (None, None) => true,
            (Some(cur), Some(exp)) => {
                cur.family_id == exp.family_id
                    && cur.generation == exp.generation
                    && cur.access_token == exp.access_token
                    && cur.refresh_token == exp.refresh_token
                    && cur.updated_at == exp.updated_at
            }
            _ => false,
        };
        if !unchanged {
            drop(config_lock);
            bail!(
                "cannot save OAuth token for '{server}' because its stored token changed concurrently (re-run `mcpgear auth login {server}`)"
            );
        }
    }
    let expected_for_family = expected_prev.filter(|p| p.family_id == record.family_id);
    let committed = oauth_mgr
        .commit_record_if_unchanged(record, expected_for_family)
        .await
        .map_err(|e| match e {
            OAuthError::GenerationConflict => anyhow::anyhow!(
                "cannot save OAuth token for '{server}' because its stored token changed concurrently (re-run `mcpgear auth login {server}`)"
            ),
            other => anyhow::anyhow!("{other}"),
        })?;
    drop(config_lock);
    Ok(committed)
}

struct FinalizedAddOutcome {
    added: Vec<ImportedServerPlan>,
    wrote: bool,
    token_commit: std::result::Result<mcpgear_auth::OAuthFamilyRecord, OAuthError>,
}

async fn finalize_add_after_oauth_login(
    plans: &[ImportedServerPlan],
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    oauth_mgr: &OAuthFamilyManager,
    record: mcpgear_auth::OAuthFamilyRecord,
) -> Result<FinalizedAddOutcome> {
    let config_lock = lock_config_files(machine_toml_path).map_err(|e| anyhow::anyhow!("{e}"))?;
    match apply_import_plans_locked(plans, machine_toml_path, catalog_yaml_path, &config_lock) {
        Ok((added, _skipped, true)) => {
            let token_commit = oauth_mgr.commit_record(record, None).await;
            drop(config_lock);
            Ok(FinalizedAddOutcome {
                added,
                wrote: true,
                token_commit,
            })
        }
        Ok((_, skipped, false)) => {
            drop(config_lock);
            let reason = skipped
                .first()
                .and_then(|p| p.skipped_reason.as_deref())
                .unwrap_or("server already exists concurrently");
            bail!(
                "could not finalize server addition after OAuth login ({reason}; oauth_store_modified=false)"
            );
        }
        Err(write_err) => {
            drop(config_lock);
            bail!(
                "OAuth login succeeded, but writing mcpgear.yaml/machine.toml failed ({write_err}; oauth_store_modified=false)"
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_add(
    paths: &McpgearPaths,
    repo: Option<&Path>,
    server: &str,
    target: &[String],
    explicit_class: Option<CredentialClass>,
    expose: ExposeMode,
    providers_include: Vec<AgentKind>,
    auth_mode: CliAddAuth,
    oauth_issuer: Option<String>,
    oauth_resource: Option<String>,
    oauth_scopes: Vec<String>,
    oauth_client_id: Option<String>,
    oauth_cimd_url: Option<String>,
    oauth_quirk: Option<String>,
    mut expected_identity: ExpectedIdentity,
    account_label: Option<String>,
    no_login: bool,
    dry_run: bool,
    as_json: bool,
) -> Result<ExitCode> {
    if target.is_empty() {
        bail!(
            "missing target URL or stdio command.\nExamples:\n  mcpgear add linear https://mcp.linear.app/mcp\n  mcpgear add playwright -- npx -y @playwright/mcp@0.0.42"
        );
    }

    let sanitized_label = account_label
        .as_deref()
        .map(sanitize_account_label)
        .transpose()
        .map_err(|e| anyhow::anyhow!("{e}"))?;

    let (machine, _) = load_and_validate_machine_trust_root(&paths.machine_toml, true)?;
    let catalog = paths.load_catalog()?;
    let repo = repo.map(RepoPin::require).transpose()?;
    if let Some(pin) = &repo {
        Workspace::load(Some(&pin.root))?;
    }
    if catalog.servers.contains_key(server) || machine.bindings.contains_key(server) {
        bail!("server '{server}' already exists. IDs must be unique across all scopes");
    }

    if sanitized_label.is_some() && (no_login || machine.headless) {
        bail!(
            "--label requires immediate interactive login; omit --no-login (or pass `--label` later to `mcpgear auth login <server>`)"
        );
    }
    let credential_class = explicit_class.unwrap_or(catalog.defaults.credential_class);

    let is_http = target.len() == 1
        && (target[0].starts_with("https://") || target[0].starts_with("http://"));
    let has_claim_pins = expected_identity
        .account_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        || expected_identity
            .tenant_id
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        || expected_identity
            .email_domain
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let has_oauth_flags = oauth_issuer.is_some()
        || oauth_resource.is_some()
        || !oauth_scopes.is_empty()
        || oauth_client_id.is_some()
        || oauth_cimd_url.is_some()
        || oauth_quirk.is_some()
        || has_claim_pins;

    let quirks = OAuthQuirkRegistry::load_builtin()?;
    let compute_effective_scopes = |explicit: Vec<String>,
                                    resolved_quirk: Option<&mcpgear_auth::OAuthProviderQuirk>,
                                    as_supported: &[String],
                                    prm_scopes: &[String]|
     -> (Vec<String>, Option<String>) {
        if !explicit.is_empty() {
            return (explicit, None);
        }
        let mut out = resolved_quirk
            .map(|q| q.default_scopes.clone())
            .unwrap_or_default();
        let mut scope_notice = None;
        if out.is_empty() {
            let raw_discovered: &[String] = if !prm_scopes.is_empty() {
                prm_scopes
            } else {
                as_supported
            };
            let valid_discovered: Vec<&String> = raw_discovered
                .iter()
                .filter(|s| is_valid_oauth_scope_token(s))
                .collect();
            if valid_discovered.len() == 1 {
                let chosen = valid_discovered[0].clone();
                out.push(chosen.clone());
                scope_notice = Some(format!(
                    "Auto-selected single advertised OAuth scope '{chosen}' (override with --oauth-scope)"
                ));
            } else if valid_discovered.len() > 1 {
                let joined: Vec<&str> = valid_discovered.iter().map(|s| s.as_str()).collect();
                scope_notice = Some(format!(
                    "OAuth server advertises scopes [{}]; pass --oauth-scope <scope> if required",
                    joined.join(", ")
                ));
            }
        }
        let mut added_oidc_extras: Vec<&'static str> = Vec::new();
        if as_supported.iter().any(|s| s == "openid") && as_supported.iter().any(|s| s == "email") {
            for extra in ["openid", "email"] {
                if !out.iter().any(|s| s == extra) {
                    out.push(extra.to_string());
                    added_oidc_extras.push(extra);
                }
            }
        }
        if !added_oidc_extras.is_empty() && !out.is_empty() {
            scope_notice = Some(format!(
                "Auto-selected OAuth scopes '{}' (+ {} for OIDC identity; override with --oauth-scope)",
                out.join(","),
                added_oidc_extras.join(", ")
            ));
        }
        (out, scope_notice)
    };

    let (transport_input, import_auth, auto_discovered_oauth, extra_notices) = if is_http {
        let url = target[0].clone();
        match auth_mode {
            CliAddAuth::None => {
                if has_oauth_flags {
                    bail!("--oauth-* and --expected-* flags cannot be combined with `--auth none`");
                }
                if sanitized_label.is_some() {
                    bail!("--label is only valid for OAuth2 servers");
                }
                (AddTransportInput::Http { url }, ImportAuthConfig::None, false, Vec::new())
            }
            CliAddAuth::Oauth2 => {
                let client_flags = validate_cli_oauth_client_flags(
                    oauth_client_id.as_deref(),
                    oauth_cimd_url.as_deref(),
                    oauth_quirk.as_deref(),
                )?;
                let (issuer, discovered_res, as_supported, prm_scopes, disc_cimd_supported) =
                    if let Some(iss) = oauth_issuer {
                        (iss, None, Vec::new(), Vec::new(), None)
                    } else {
                        let http = build_oauth_http_client().map_err(|e| anyhow::anyhow!("{e}"))?;
                        let report = probe_oauth_discovery(&http, &url)
                            .await
                            .map_err(|e| anyhow::anyhow!("OAuth 2.1 auto-discovery failed: {e}"))?;
                        let iss = report.primary_issuer.context(
                            "OAuth 2.1 discovery found no valid authorization server issuer; pass --oauth-issuer explicitly",
                        )?;
                        (
                            iss,
                            report.prm_resource,
                            report.as_scopes_supported,
                            report.scopes_supported,
                            Some(report.cimd_supported),
                        )
                    };
                if client_flags.cimd_url.is_some()
                    && let Some(cimd_sup) = disc_cimd_supported
                    && cimd_sup != Some(true)
                {
                    bail!(
                        "authorization server does not advertise client_id_metadata_document_supported=true; omit --oauth-cimd-url to use DCR or pass --oauth-client-id <id>"
                    );
                }
                if !has_claim_pins {
                    expected_identity.opaque_grant_server = Some(server.to_string());
                }
                let resolved_quirk = quirks
                    .resolve(
                        client_flags.quirk_profile.as_deref(),
                        server,
                        Some(&issuer),
                    )
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                let mut notices = Vec::new();
                let (eff_scopes, scope_notice) = compute_effective_scopes(
                    oauth_scopes,
                    resolved_quirk,
                    &as_supported,
                    &prm_scopes,
                );
                if let Some(n) = scope_notice {
                    notices.push(n);
                }
                (
                    AddTransportInput::Http { url },
                    ImportAuthConfig::Oauth2 {
                        issuer,
                        resource: oauth_resource.or(discovered_res),
                        scopes: eff_scopes,
                        expected_identity,
                        client_id: client_flags.client_id,
                        cimd_url: client_flags.cimd_url,
                        quirk_profile: client_flags.quirk_profile,
                    },
                    true,
                    notices,
                )
            }
            CliAddAuth::Auto => {
                if let Some(iss) = oauth_issuer {
                    let client_flags = validate_cli_oauth_client_flags(
                        oauth_client_id.as_deref(),
                        oauth_cimd_url.as_deref(),
                        oauth_quirk.as_deref(),
                    )?;
                    if !has_claim_pins {
                        expected_identity.opaque_grant_server = Some(server.to_string());
                    }
                    let resolved_quirk = quirks
                        .resolve(
                            client_flags.quirk_profile.as_deref(),
                            server,
                            Some(&iss),
                        )
                        .map_err(|e| anyhow::anyhow!("{e}"))?;
                    let (eff_scopes, scope_notice) =
                        compute_effective_scopes(oauth_scopes, resolved_quirk, &[], &[]);
                    let mut notices = Vec::new();
                    if let Some(n) = scope_notice {
                        notices.push(n);
                    }
                    (
                        AddTransportInput::Http { url },
                        ImportAuthConfig::Oauth2 {
                            issuer: iss,
                            resource: oauth_resource,
                            scopes: eff_scopes,
                            expected_identity,
                            client_id: client_flags.client_id,
                            cimd_url: client_flags.cimd_url,
                            quirk_profile: client_flags.quirk_profile,
                        },
                        false,
                        notices,
                    )
                } else {
                    if has_oauth_flags {
                        let _ = validate_cli_oauth_client_flags(
                            oauth_client_id.as_deref(),
                            oauth_cimd_url.as_deref(),
                            oauth_quirk.as_deref(),
                        )?;
                    }
                    let http = build_oauth_http_client().map_err(|e| anyhow::anyhow!("{e}"))?;
                    match probe_oauth_discovery(&http, &url).await {
                        Ok(report) if report.primary_issuer.is_some() => {
                            let client_flags = validate_cli_oauth_client_flags(
                                oauth_client_id.as_deref(),
                                oauth_cimd_url.as_deref(),
                                oauth_quirk.as_deref(),
                            )?;
                            let iss = report.primary_issuer.expect("checked");
                            let mut notices = Vec::new();
                            if client_flags.cimd_url.is_some()
                                && report.cimd_supported != Some(true)
                            {
                                bail!(
                                    "authorization server does not advertise client_id_metadata_document_supported=true; omit --oauth-cimd-url to use DCR or pass --oauth-client-id <id>"
                                );
                            }
                            if !has_claim_pins {
                                expected_identity.opaque_grant_server = Some(server.to_string());
                            }
                            let resolved_quirk = quirks
                                .resolve(
                                    client_flags.quirk_profile.as_deref(),
                                    server,
                                    Some(&iss),
                                )
                                .map_err(|e| anyhow::anyhow!("{e}"))?;
                            let (eff_scopes, scope_notice) = compute_effective_scopes(
                                oauth_scopes,
                                resolved_quirk,
                                &report.as_scopes_supported,
                                &report.scopes_supported,
                            );
                            if let Some(n) = scope_notice {
                                notices.push(n);
                            }
                            (
                                AddTransportInput::Http { url },
                                ImportAuthConfig::Oauth2 {
                                    issuer: iss,
                                    resource: oauth_resource.or(report.prm_resource),
                                    scopes: eff_scopes,
                                    expected_identity,
                                    client_id: client_flags.client_id,
                                    cimd_url: client_flags.cimd_url,
                                    quirk_profile: client_flags.quirk_profile,
                                },
                                true,
                                notices,
                            )
                        }
                        Ok(report) => {
                            let warn_suffix = if report.warnings.is_empty() {
                                String::new()
                            } else {
                                format!(" ({})", report.warnings.join("; "))
                            };
                            bail!(
                                "OAuth 2.1 metadata was partially detected (prm_found={}, http_401={}), but no valid authorization server issuer passed validation{warn_suffix}; pass --auth oauth2 --oauth-issuer <url> or explicitly pass --auth none",
                                report.prm_found,
                                report.http_401_observed
                            );
                        }
                        Err(OAuthError::NoMetadataAdvertised) => {
                            if has_oauth_flags || sanitized_label.is_some() {
                                bail!(
                                    "OAuth 2.1 auto-discovery found no authorization server for this URL, but OAuth flags were provided; pass --oauth-issuer explicitly or pass --auth none"
                                );
                            }
                            eprintln!(
                                "Note: OAuth 2.1 auto-discovery found no authorization server advertised; defaulting to auth=none. Pass `--auth oauth2 --oauth-issuer <url>` if this server requires OAuth."
                            );
                            (
                                AddTransportInput::Http { url },
                                ImportAuthConfig::None,
                                false,
                                vec![
                                    "OAuth 2.1 auto-discovery fell back to auth=none (no OAuth metadata advertised)"
                                        .into(),
                                ],
                            )
                        }
                        Err(e) => {
                            bail!(
                                "OAuth 2.1 auto-discovery failed ({e}); refusing to fall back to auth=none automatically. Pass --auth none if unauthenticated, or --auth oauth2 --oauth-issuer <url>."
                            );
                        }
                    }
                }
            }
        }
    } else {
        if matches!(auth_mode, CliAddAuth::Oauth2) || has_oauth_flags || sanitized_label.is_some() {
            bail!("--auth oauth2 / --oauth-* / --expected-* / --label flags are only valid for HTTP servers");
        }
        (
            AddTransportInput::Stdio {
                command: target[0].clone(),
                args: target[1..].to_vec(),
            },
            ImportAuthConfig::None,
            false,
            Vec::new(),
        )
    };

    let input = AddServerInput {
        id: server.to_string(),
        transport: transport_input,
        credential_class,
        expose,
        providers_include: providers_include.clone(),
        auth: import_auth,
    };
    let mut plan =
        plan_add_server(&input, &catalog, &machine).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(pin) = &repo {
        plan.binding
            .as_mut()
            .context("missing server binding")?
            .repo = Some(pin.clone());
    }
    plan.notices.extend(extra_notices);
    let plans = vec![plan.clone()];

    // Warn if --provider specifies an adapter currently disabled in machine.toml
    let disabled_requested_providers: Vec<&'static str> = if !providers_include.is_empty() {
        let adapters = default_adapters();
        providers_include
            .iter()
            .filter(|kind| {
                adapters
                    .iter()
                    .find(|a| a.kind() == **kind)
                    .is_some_and(|a| !a.is_enabled(&machine))
            })
            .map(|k| k.as_str())
            .collect()
    } else {
        Vec::new()
    };

    let mut detail = format_server_plan_detail(&plan);
    if let Some(pin) = &repo {
        detail = format!("checkout {} only, {detail}", pin.root.display());
    }
    if !dry_run {
        if !as_json {
            if auto_discovered_oauth {
                println!("Auto-discovered OAuth 2.1 metadata for '{server}'.");
            }
            println!("Planned server addition:");
            println!("  + {detail}");
            for n in &plan.notices {
                println!("  NOTICE: {n}");
            }
            if !disabled_requested_providers.is_empty() {
                println!(
                    "  WARNING: requested --provider(s) {:?} are currently disabled in machine.toml",
                    disabled_requested_providers
                );
            }
        }
        let digest = compute_import_plan_digest(&plans);
        let gate = HumanPresenceGate::from_machine(&machine);
        let outcome = verify_human_presence(
            &gate,
            &PresencePrompt {
                operation: "add".into(),
                server: server.to_string(),
                summary: format!("add to machine.toml & mcpgear.yaml: {detail}"),
                args_sha256: digest,
            },
            as_json,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied `mcpgear add`: {reason}");
            return Ok(ExitCode::from(3));
        }
    }

    let mut login_completed = false;
    let mut login_subject: Option<String> = None;
    let is_oauth = matches!(plan.auth, Some(AuthSpec::Oauth2 { .. }));
    let (added, wrote) = if !dry_run && is_oauth && !no_login && !machine.headless {
        let binding = plan.binding.as_ref().expect("checked");
        let resource_url = match plan.transport.as_ref() {
            Some(TransportSpec::Http { url, .. }) => url.as_str(),
            _ => "",
        };
        let (scopes, client_id, cimd_url, quirk_profile) = match plan.auth.as_ref() {
            Some(AuthSpec::Oauth2 {
                scopes,
                client_id,
                cimd_url,
                quirk_profile,
            }) => (
                scopes.clone(),
                client_id.as_deref(),
                cimd_url.as_deref(),
                quirk_profile.as_deref(),
            ),
            _ => (Vec::new(), None, None, None),
        };
        let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path())?;
        let quirks = OAuthQuirkRegistry::load_builtin()?;
        let quirk = quirks
            .resolve(quirk_profile, server, binding.issuer.as_deref())
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let uncommitted_rec = execute_oauth_login_record(
            &oauth_mgr,
            binding,
            resource_url,
            &scopes,
            client_id,
            cimd_url,
            quirk,
            false,
            &machine.machine_id,
            sanitized_label.as_deref(),
        )
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "OAuth login failed for '{server}' ({e}); mcpgear.yaml and machine.toml were not modified (pass --no-login to add without immediate login)"
            )
        })?;
        let finalized = finalize_add_after_oauth_login(
            &plans,
            &paths.machine_toml,
            &paths.catalog_path(),
            &oauth_mgr,
            uncommitted_rec,
        )
        .await?;
        match finalized.token_commit {
            Ok(committed) => {
                login_completed = true;
                login_subject = committed.verified_subject.clone();
                (finalized.added, finalized.wrote)
            }
            Err(commit_err) => {
                if finalized.wrote {
                    let _ = stop_daemon_if_running(paths).await;
                }
                bail!(
                    "server '{server}' was added, but persisting OAuth token failed ({commit_err}); retry with `mcpgear auth login {server}`"
                );
            }
        }
    } else {
        let (added, _skipped, wrote) = apply_import_plans(
            &plans,
            &paths.machine_toml,
            &paths.catalog_path(),
            dry_run,
        )
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        if wrote && is_oauth && !no_login && machine.headless && !as_json {
            println!(
                "Headless host detected: run `mcpgear auth login {server} --headless` to complete OAuth login."
            );
        }
        (added, wrote)
    };

    if !dry_run && added.is_empty() {
        bail!("server '{server}' was registered concurrently. No changes applied");
    }
    if wrote {
        let _ = stop_daemon_if_running(paths).await;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "server": added.first(),
                "wrote": wrote,
                "auto_discovered_oauth": auto_discovered_oauth,
                "login_completed": login_completed,
                "verified_subject": login_subject,
                "account_label": if login_completed { sanitized_label } else { None },
                "notices": plan.notices,
            }))?
        );
    } else if dry_run {
        println!("Dry run — no files modified:");
        println!("  + {detail}");
        if !disabled_requested_providers.is_empty() {
            println!(
                "  WARNING: requested --provider(s) {:?} are currently disabled in machine.toml",
                disabled_requested_providers
            );
        }
        for n in &plan.notices {
            println!("      NOTICE: {n}");
        }
        println!("Run again without --dry-run to apply.");
    } else {
        println!("Added '{server}' cleanly (wrote={wrote}).");
        if login_completed {
            println!(
                "OAuth 2.1 login succeeded (subject={}).",
                login_subject.as_deref().unwrap_or("verified")
            );
        } else if is_oauth && no_login {
            if let Some(pin) = &repo {
                println!("Authenticate from {}: `mcpgear auth login {server}`", pin.root.display());
            } else {
                println!("Authenticate when ready: `mcpgear auth login {server}`");
            }
        }
        if let Some(repo) = repo {
            println!(
                "From {}, preview with `mcpgear sync --repo . --dry-run`, then run `mcpgear sync --repo .`.",
                repo.root.display()
            );
            return Ok(ExitCode::SUCCESS);
        }
        println!("Next steps:");
        println!("  1. `mcpgear sync --dry-run` (preview editor changes)");
        println!("  2. `mcpgear sync` (wire into enabled editors; if an unmanaged '{server}' already exists in an editor, run `mcpgear adopt {server} --agent all` first)");
    }

    Ok(ExitCode::SUCCESS)
}

fn check_removal_scope(
    machine: &MachineConfig,
    server: &str,
    selected: Option<&RepoPin>,
) -> Result<()> {
    let pinned = machine.bindings.get(server).and_then(|b| b.repo.as_ref());
    if pinned != selected {
        bail!(
            "server '{server}' does not belong to the requested scope. Use --repo for a checkout binding"
        );
    }
    Ok(())
}

async fn remove_server_and_revoke_oauth_locked(
    paths: &McpgearPaths,
    repo: Option<&RepoPin>,
    unbound: bool,
    server: &str,
    revoke: bool,
    enforce_root_ownership: bool,
) -> Result<(mcpgear_agent_adapters::import::RemoveServerReport, bool)> {
    let config_lock = lock_config_files(&paths.machine_toml).map_err(|e| anyhow::anyhow!("{e}"))?;
    let (fresh_machine, _) =
        load_and_validate_machine_trust_root(&paths.machine_toml, enforce_root_ownership)?;
    let fresh_catalog = paths.load_catalog()?;
    check_removal_scope(&fresh_machine, server, repo)?;
    if repo.is_none() && unbound != fresh_catalog.servers.get(server).is_some_and(|s| s.repo_only) {
        bail!("scope of '{server}' changed during approval. Preview removal again");
    }

    if !fresh_catalog.servers.contains_key(server) && !fresh_machine.bindings.contains_key(server) {
        drop(config_lock);
        bail!("server '{server}' not found in mcpgear.yaml or machine.toml");
    }

    // Step A: Stop any running daemon before previewing/revoking so it cannot rotate refresh tokens
    // mid-flight, then preview any target OAuth record WITHOUT mutating config or token store.
    let pending_oauth = if revoke {
        let has_oauth_binding = fresh_machine
            .bindings
            .get(server)
            .is_some_and(|b| b.issuer.is_some() && b.expected_identity.is_some());
        match fresh_catalog.servers.get(server) {
            Some(spec) if matches!(spec.auth, AuthSpec::Oauth2 { .. }) && has_oauth_binding => {
                let target = resolve_server_oauth_target(server, &fresh_machine, &fresh_catalog)?;
                let _ = stop_daemon_if_running(paths).await;
                let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path())?;
                preview_server_oauth_target(&oauth_mgr, &target)
                    .await?
                    .map(|rec| (oauth_mgr, rec))
            }
            Some(_) => None,
            None if has_oauth_binding => {
                drop(config_lock);
                bail!(
                    "cannot safely revoke OAuth tokens for '{server}' because its catalog entry is missing from mcpgear.yaml; re-run without --revoke or inspect `mcpgear auth status`"
                );
            }
            None => None,
        }
    } else {
        None
    };

    // Step B: Perform bounded RFC 7009 provider revocation WHILE `config_lock` is held and BEFORE
    // deleting config or the local token record (zero `oauth-tokens.lock` held). Because daemon
    // was stopped above and `add`/`auth login` commit under `config_lock`, nothing can rotate or
    // re-obtain tokens mid-flight, and config write errors preserve the local token for retry.
    if let Some((ref oauth_mgr, ref rec)) = pending_oauth {
        oauth_mgr.best_effort_revoke_record(rec).await;
    }

    // Step C: Snapshot prior config files and atomically remove server from `mcpgear.yaml` & `machine.toml`.
    let prev_yaml = std::fs::read(paths.catalog_path())?;
    let prev_toml = std::fs::read(&paths.machine_toml)?;
    let report = remove_server_from_configs_locked(
        server,
        &paths.machine_toml,
        &paths.catalog_path(),
        &config_lock,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    // Step D: Durably delete the previewed local token record only after config removal succeeded;
    // on failure, restore `mcpgear.yaml` and `machine.toml` under `config_lock` so retry remains possible.
    let revoked = if let Some((oauth_mgr, rec)) = pending_oauth {
        if let Err(del_err) = oauth_mgr.delete_family_record(&rec.family_id).await {
            let rb_yaml = atomic_write_preserving_symlink(&paths.catalog_path(), &prev_yaml);
            let rb_toml = atomic_write_preserving_symlink(&paths.machine_toml, &prev_toml);
            drop(config_lock);
            let rb_note = match (rb_yaml, rb_toml) {
                (Ok(_), Ok(_)) => "configs restored so retry remains possible".to_string(),
                (y, t) => format!("config rollback incomplete (yaml={y:?}, toml={t:?})"),
            };
            bail!("removed '{server}', but deleting OAuth token failed ({del_err}; {rb_note})");
        }
        true
    } else {
        false
    };

    drop(config_lock);
    Ok((report, revoked))
}

async fn cmd_remove(
    paths: &McpgearPaths,
    server: &str,
    repo: Option<&Path>,
    revoke: bool,
    dry_run: bool,
    as_json: bool,
) -> Result<ExitCode> {
    let (machine, _) = load_and_validate_machine_trust_root(&paths.machine_toml, true)?;

    // A moved/deleted checkout can still be unregistered using its original absolute
    // pathname. This only removes the old grant and never transfers it.
    let repo = repo
        .map(|path| {
            if let Some(pin) = machine.bindings.get(server).and_then(|b| b.repo.as_ref())
                && path == pin.root
            {
                return Ok(pin.clone());
            }
            RepoPin::require(path)
        })
        .transpose()?;
    check_removal_scope(&machine, server, repo.as_ref())?;
    let unbound = repo.is_none() && paths.load_catalog()?.servers.get(server).is_some_and(|s| s.repo_only);
    let scope = if let Some(pin) = &repo {
        pin.root.display().to_string()
    } else if unbound {
        "unbound repo-only entry in shared catalog".to_owned()
    } else {
        "global".to_owned()
    };

    // Dry-run check first so non-existent server fails closed before prompting Touch ID.
    let preview = remove_server_from_configs(
        server,
        &paths.machine_toml,
        &paths.catalog_path(),
        true,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    if !dry_run {
        if !as_json {
            println!(
                "Planned removal of '{server}' (catalog={}, binding={}, revoke_oauth={revoke}).",
                preview.removed_from_catalog, preview.removed_from_bindings
            );
        }
        let digest = sha256_bytes(format!("remove:{server}:revoke={revoke}:{repo:?}:unbound={unbound}").as_bytes());
        let gate = HumanPresenceGate::from_machine(&machine);
        let outcome = verify_human_presence(
            &gate,
            &PresencePrompt {
                operation: "remove".into(),
                server: server.to_string(),
                summary: format!(
                    "remove '{server}' ({scope}) from machine.toml & mcpgear.yaml (revoke_oauth={revoke})"
                ),
                args_sha256: digest,
            },
            as_json,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied `mcpgear remove`: {reason}");
            return Ok(ExitCode::from(3));
        }
    }

    let (report, revoked) = if dry_run {
        (
            remove_server_from_configs(
                server,
                &paths.machine_toml,
                &paths.catalog_path(),
                true,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?,
            false,
        )
    } else {
        remove_server_and_revoke_oauth_locked(paths, repo.as_ref(), unbound, server, revoke, true).await?
    };

    if report.wrote {
        let _ = stop_daemon_if_running(paths).await;
    }

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": report.id,
                "scope": scope,
                "removed_from_catalog": report.removed_from_catalog,
                "removed_from_bindings": report.removed_from_bindings,
                "revoked_oauth": revoked,
                "wrote": report.wrote,
            }))?
        );
    } else if dry_run {
        println!(
            "Dry run — would remove '{server}' ({scope}, catalog={}, binding={}, revoke_oauth={revoke}).",
            report.removed_from_catalog, report.removed_from_bindings
        );
    } else {
        println!(
            "Removed '{server}' (catalog={}, binding={}, revoked_oauth={revoked}).",
            report.removed_from_catalog, report.removed_from_bindings
        );
        if unbound {
            println!("The shared catalog changed. Check other machines that use this entry.");
        } else if repo.is_some() {
            println!(
                "Run `mcpgear sync --repo .` from the original checkout to remove managed entries."
            );
        } else {
            println!(
                "Next step: run `mcpgear sync` to remove managed proxy entries from your editors."
            );
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_import(
    paths: &McpgearPaths,
    from_agent: AgentKind,
    explicit_path: Option<&Path>,
    explicit_class: Option<CredentialClass>,
    only: BTreeSet<String>,
    normalize_ids: bool,
    expose: ExposeMode,
    providers_include: Vec<AgentKind>,
    auth: ImportAuthConfig,
    dry_run: bool,
    as_json: bool,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    validate_machine_trust_root(&machine, &paths.machine_toml, true)?;
    let catalog = paths.load_catalog()?;
    // Never silently downgrade to `dev`: default to catalog's `defaults.credential_class` (`personal`)!
    let default_class = explicit_class.unwrap_or(catalog.defaults.credential_class);

    let source_path = if let Some(p) = explicit_path {
        expand_tilde(p)
    } else {
        let adapters = default_adapters();
        let adapter = adapters
            .iter()
            .find(|a| a.kind() == from_agent)
            .context("unsupported source agent")?;
        adapter
            .configured_paths(&machine)
            .into_iter()
            .next()
            .context("no default config path for source agent")?
    };

    if !source_path.exists() {
        bail!("source config file not found: {}", source_path.display());
    }

    let import_opts = ImportOptions {
        default_class,
        only,
        normalize_ids,
        expose,
        providers_include,
        auth,
    };
    let plan_res = plan_import_from_file_with_options(
        from_agent,
        &source_path,
        &catalog,
        &machine,
        &import_opts,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    if !plan_res.missing_only.is_empty() {
        bail!(
            "requested --only server(s) not found in {:?} config ({}): {:?}",
            from_agent,
            source_path.display(),
            plan_res.missing_only
        );
    }

    let plans = plan_res.plans;
    let eligible: Vec<_> = plans
        .iter()
        .filter(|p| p.skipped_reason.is_none() && !p.already_exists)
        .collect();

    // Warn if --provider specifies an adapter currently disabled in machine.toml
    let disabled_requested_providers: Vec<&'static str> = if !import_opts.providers_include.is_empty() {
        let adapters = default_adapters();
        import_opts
            .providers_include
            .iter()
            .filter(|kind| {
                adapters
                    .iter()
                    .find(|a| a.kind() == **kind)
                    .is_some_and(|a| !a.is_enabled(&machine))
            })
            .map(|k| k.as_str())
            .collect()
    } else {
        Vec::new()
    };

    if !dry_run && !eligible.is_empty() {
        // Security invariant: show full security-relevant plan in terminal AND in OS human-presence prompt!
        if !as_json {
            println!("Planned import ({} server(s)):", eligible.len());
            for p in &eligible {
                println!("  + {}", format_server_plan_detail(p));
            }
        }
        let plan_summary = eligible
            .iter()
            .map(|p| format_server_plan_detail(p))
            .collect::<Vec<_>>()
            .join("; ");
        let plan_digest = compute_import_plan_digest(&plans);

        let gate = HumanPresenceGate::from_machine(&machine);
        let outcome = verify_human_presence(
            &gate,
            &PresencePrompt {
                operation: "import".into(),
                server: from_agent.as_str().to_string(),
                summary: format!("import into machine.toml & mcpgear.yaml: {plan_summary}"),
                args_sha256: plan_digest,
            },
            as_json,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied `mcpgear import`: {reason}");
            return Ok(ExitCode::from(3));
        }
    }

    let (imported, skipped, wrote) = apply_import_plans(
        &plans,
        &paths.machine_toml,
        &paths.catalog_path(),
        dry_run,
    )
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let summary = ImportSummary {
        source_agent: from_agent,
        source_path: source_path.clone(),
        imported: imported.clone(),
        skipped: skipped.clone(),
        wrote,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&summary)?);
    } else {
        println!(
            "Import from {:?} ({}) — {} eligible, {} skipped (wrote={}):",
            from_agent,
            source_path.display(),
            imported.len(),
            skipped.len(),
            wrote
        );
        if !disabled_requested_providers.is_empty() {
            println!(
                "  WARNING: requested --provider(s) {:?} are currently disabled in machine.toml (enable [adapters.<name>] enabled = true to sync them)",
                disabled_requested_providers
            );
        }
        for p in &imported {
            println!("  + {}", format_server_plan_detail(p));
            if !p.stripped_secret_keys.is_empty() {
                println!(
                    "      NOTE: stripped literal secret values for keys {:?} — wire them via exec:// or keychain:// in machine.toml & mcpgear.yaml",
                    p.stripped_secret_keys
                );
            }
            for n in &p.notices {
                println!("      NOTICE: {n}");
            }
        }
        for p in &skipped {
            let rename_str = p
                .original_id
                .as_deref()
                .map(|o| format!(" [from {o}]"))
                .unwrap_or_default();
            println!(
                "  - {}{rename_str} (skipped: {})",
                p.id,
                p.skipped_reason.as_deref().unwrap_or("already exists")
            );
        }
        if dry_run && !imported.is_empty() {
            println!("Run again without --dry-run to apply.");
        } else if wrote {
            println!(
                "Imported cleanly (env/header secrets stripped; review URL paths before committing mcpgear.yaml)."
            );
            println!("Next steps:");
            println!("  1. `mcpgear validate && mcpgear daemon stop` (reload bindings on next call)");
            let oauth_ids: Vec<&str> = imported
                .iter()
                .filter(|p| matches!(p.auth, Some(AuthSpec::Oauth2 { .. })))
                .map(|p| p.id.as_str())
                .collect();
            for id in &oauth_ids {
                println!("  - Authenticate OAuth2 server: `mcpgear auth login {id}`");
            }
            // Only suggest `adopt --agent <from_agent>` + `sync --force` when the imported server
            // will actually receive a native proxy on `from_agent`; otherwise adopting + forced sync
            // would DELETE the legacy entry in `from_agent` without replacing it!
            let native_handoff_ids: Vec<&str> = imported
                .iter()
                .filter(|p| {
                    let targets_source = p.providers_include.is_empty()
                        || p.providers_include.contains(&from_agent);
                    p.original_id.is_none()
                        && targets_source
                        && matches!(p.expose, Some(ExposeMode::Native | ExposeMode::Both) | None)
                })
                .map(|p| p.id.as_str())
                .collect();
            let non_native_or_scoped_ids: Vec<&str> = imported
                .iter()
                .filter(|p| !native_handoff_ids.contains(&p.id.as_str()))
                .map(|p| p.id.as_str())
                .collect();
            if !native_handoff_ids.is_empty() {
                for id in &native_handoff_ids {
                    println!(
                        "  - Hand over native ownership from {:?}: `mcpgear adopt {id} --agent {}`",
                        from_agent,
                        from_agent.as_str()
                    );
                }
                println!(
                    "  - Preview & sync: `mcpgear sync --dry-run` then `mcpgear sync --force {}`",
                    native_handoff_ids.join(" --force ")
                );
            } else {
                println!("  - Preview & sync: `mcpgear sync --dry-run` then `mcpgear sync`");
            }
            if !non_native_or_scoped_ids.is_empty() {
                println!(
                    "  - NOTE for {:?}: do NOT run `mcpgear adopt ... --agent {}` unless you want `mcpgear sync --force` to remove the legacy native entry from {:?} (for expose=folder or provider-excluded servers, the legacy entry stays untouched until you remove it manually).",
                    non_native_or_scoped_ids,
                    from_agent.as_str(),
                    from_agent
                );
            }
        }
    }

    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn finalize_add_after_oauth_login_preserves_concurrent_entry_and_cleans_fresh_token() {
        let tmp = tempfile::tempdir().unwrap();
        let machine_toml_path = tmp.path().join("machine.toml");
        let catalog_yaml_path = tmp.path().join("mcpgear.yaml");
        let oauth_store_path = tmp.path().join("oauth-tokens.json");
        let init_machine = "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n";
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&machine_toml_path, init_machine).unwrap();
        std::fs::write(
            &catalog_yaml_path,
            serde_yaml::to_string(&empty_cat).unwrap(),
        )
        .unwrap();

        let machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_toml_path).unwrap()).unwrap();
        let plan = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.expo.dev/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();

        // Simulate a concurrent writer adding a different `expo` server while browser OAuth ran.
        let concurrent_plan = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://other.example.com/mcp".into(),
                },
                credential_class: CredentialClass::Public,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::None,
            },
            &empty_cat,
            &machine,
        )
        .unwrap();
        let (_, _, wrote_concurrent) = apply_import_plans(
            &[concurrent_plan],
            &machine_toml_path,
            &catalog_yaml_path,
            false,
        )
        .unwrap();
        assert!(wrote_concurrent);

        let oauth_mgr = OAuthFamilyManager::new(oauth_store_path).unwrap();
        let rec: mcpgear_auth::OAuthFamilyRecord = serde_json::from_value(json!({
            "family_id": "fam-fresh-expo",
            "generation": 0,
            "issuer": "https://mcp.expo.dev",
            "resource": "https://mcp.expo.dev/mcp",
            "canonical_origin": "https://mcp.expo.dev",
            "identity_digest": "id-expo",
            "client_id": "https://mcpgear.dev/oauth/client.json",
            "token_endpoint": "https://mcp.expo.dev/oauth/token",
            "access_token": "fresh-access-tok",
            "scopes": ["mcp:access"],
            "verified_subject": "opaque:expo",
            "updated_at": "2026-12-10T00:00:00Z"
        }))
        .unwrap();

        let err = finalize_add_after_oauth_login(
            &[plan],
            &machine_toml_path,
            &catalog_yaml_path,
            &oauth_mgr,
            rec,
        )
        .await
        .err()
        .expect("concurrent entry must block finalize_add_after_oauth_login");
        assert!(
            err.to_string().contains("oauth_store_modified=false"),
            "expected oauth_store_modified=false, got: {err}"
        );

        // Concurrent entry MUST remain intact, and the token store MUST remain untouched (empty)!
        let after_cat: CatalogConfig = load_yaml(&catalog_yaml_path).unwrap();
        assert!(matches!(
            &after_cat.servers["expo"].transport,
            TransportSpec::Http { url, .. } if url == "https://other.example.com/mcp"
        ));
        assert!(oauth_mgr.get_record("fam-fresh-expo").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn finalize_add_after_oauth_login_preserves_concurrent_winner_token() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = tempfile::tempdir().unwrap();
        let machine_toml_path = tmp.path().join("machine.toml");
        let catalog_yaml_path = tmp.path().join("mcpgear.yaml");
        let oauth_store_path = tmp.path().join("oauth-tokens.json");
        let init_machine = "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n";
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&machine_toml_path, init_machine).unwrap();
        std::fs::write(
            &catalog_yaml_path,
            serde_yaml::to_string(&empty_cat).unwrap(),
        )
        .unwrap();

        let rev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_port = rev_listener.local_addr().unwrap().port();
        let revoke_hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = revoke_hits.clone();
        let rev_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = rev_listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let revoke_ep = format!("http://127.0.0.1:{rev_port}/revoke");

        let machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_toml_path).unwrap()).unwrap();
        let plan_a = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.expo.dev/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();

        let plan_b = plan_a.clone();
        let oauth_mgr = OAuthFamilyManager::new(oauth_store_path).unwrap();
        let rec_b: mcpgear_auth::OAuthFamilyRecord = serde_json::from_value(json!({
            "family_id": "fam-expo-shared",
            "generation": 0,
            "issuer": "https://mcp.expo.dev",
            "resource": "https://mcp.expo.dev/mcp",
            "canonical_origin": "https://mcp.expo.dev",
            "identity_digest": "id-expo",
            "client_id": "https://mcpgear.dev/oauth/client.json",
            "token_endpoint": "https://mcp.expo.dev/oauth/token",
            "revocation_endpoint": revoke_ep,
            "access_token": "winner-access-tok",
            "refresh_token": "shared-refresh-tok",
            "scopes": ["mcp:access"],
            "verified_subject": "winner@permissionlabs.dev",
            "updated_at": "2026-12-10T00:00:00Z"
        }))
        .unwrap();
        let winner_finalized = finalize_add_after_oauth_login(
            &[plan_b],
            &machine_toml_path,
            &catalog_yaml_path,
            &oauth_mgr,
            rec_b,
        )
        .await
        .unwrap();
        assert!(winner_finalized.wrote);
        let committed_winner = winner_finalized.token_commit.unwrap();
        assert_eq!(committed_winner.generation, 1);

        // Now losing add A finishes browser login later with the SAME refresh_token on the same grant.
        let rec_a: mcpgear_auth::OAuthFamilyRecord = serde_json::from_value(json!({
            "family_id": "fam-expo-shared",
            "generation": 0,
            "issuer": "https://mcp.expo.dev",
            "resource": "https://mcp.expo.dev/mcp",
            "canonical_origin": "https://mcp.expo.dev",
            "identity_digest": "id-expo",
            "client_id": "https://mcpgear.dev/oauth/client.json",
            "token_endpoint": "https://mcp.expo.dev/oauth/token",
            "revocation_endpoint": revoke_ep,
            "access_token": "loser-access-tok",
            "refresh_token": "shared-refresh-tok",
            "scopes": ["mcp:access"],
            "verified_subject": "loser@permissionlabs.dev",
            "updated_at": "2026-12-10T00:01:00Z"
        }))
        .unwrap();

        let err = finalize_add_after_oauth_login(
            &[plan_a],
            &machine_toml_path,
            &catalog_yaml_path,
            &oauth_mgr,
            rec_a,
        )
        .await
        .err()
        .expect("losing add must fail after concurrent winner");
        assert!(
            err.to_string().contains("oauth_store_modified=false"),
            "expected oauth_store_modified=false, got: {err}"
        );

        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        rev_srv.abort();
        assert_eq!(
            revoke_hits.load(Ordering::SeqCst),
            0,
            "losing add MUST NOT send RFC 7009 revocation request"
        );

        let kept = oauth_mgr
            .get_record("fam-expo-shared")
            .await
            .unwrap()
            .expect("winner generation=1 record must remain intact in store");
        assert_eq!(kept.generation, 1);
        assert_eq!(kept.access_token, "winner-access-tok");
        assert_eq!(kept.refresh_token.as_deref(), Some("shared-refresh-tok"));
        assert_eq!(
            kept.verified_subject.as_deref(),
            Some("winner@permissionlabs.dev")
        );
    }

    #[tokio::test]
    async fn revoke_server_oauth_tokens_isolates_pinned_siblings_and_fails_closed_on_ambiguity() {
        let tmp = tempfile::tempdir().unwrap();
        let oauth_mgr = OAuthFamilyManager::new(tmp.path().join("oauth-tokens.json")).unwrap();
        let issuer = "https://mcp.expo.dev";
        let resource = "https://mcp.expo.dev/mcp";
        let shared_identity = ExpectedIdentity {
            email_domain: Some("permissionlabs.dev".into()),
            ..ExpectedIdentity::default()
        };
        let identity_digest = compute_identity_digest(&shared_identity).unwrap();

        let mut bindings = BTreeMap::new();
        for name in ["srv-dcr", "srv-cimd"] {
            bindings.insert(
                name.into(),
                ServerBinding {
                    repo: None,
                    credential_class: CredentialClass::Personal,
                    canonical_origin: Some("https://mcp.expo.dev".into()),
                    resource: Some(resource.into()),
                    issuer: Some(issuer.into()),
                    expected_identity: Some(shared_identity.clone()),
                    allowed_secret_refs: BTreeSet::new(),
                    allowed_env_refs: BTreeMap::new(),
                    command: None,
                    argv: None,
                    command_sha256: None,
                    remote_server: None,
                },
            );
        }
        bindings.insert(
            "srv-stdio".into(),
            ServerBinding {
                repo: None,
                credential_class: CredentialClass::Dev,
                canonical_origin: None,
                resource: None,
                issuer: Some(issuer.into()),
                expected_identity: Some(shared_identity.clone()),
                allowed_secret_refs: BTreeSet::new(),
                allowed_env_refs: BTreeMap::new(),
                command: Some("/bin/echo".into()),
                argv: Some(vec![]),
                command_sha256: None,
                remote_server: None,
            },
        );
        let machine = MachineConfig {
            schema_version: 1,
            machine_id: "mac".into(),
            trust_tier: TrustTier::Personal,
            headless: false,
            lock_write: false,
            max_credential_classes: [
                CredentialClass::Public,
                CredentialClass::Dev,
                CredentialClass::Personal,
            ]
            .into_iter()
            .collect(),
            approver_keys: Vec::new(),
            env_allowlist: EnvAllowlist::default(),
            secret_brokers: BTreeMap::new(),
            adapters: AdapterMachineConfigs::default(),
            gateway: None,
            bindings,
        };

        let mut servers = BTreeMap::new();
        servers.insert(
            "srv-dcr".into(),
            ServerSpec {
                repo_only: false,
                description: "Unpinned DCR".into(),
                transport: TransportSpec::Http {
                    url: resource.into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Oauth2 {
                    scopes: vec!["mcp:access".into()],
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
                credential_class: Some(CredentialClass::Personal),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        servers.insert(
            "srv-cimd".into(),
            ServerSpec {
                repo_only: false,
                description: "Pinned CIMD".into(),
                transport: TransportSpec::Http {
                    url: resource.into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Oauth2 {
                    scopes: vec!["mcp:access".into()],
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: None,
                },
                credential_class: Some(CredentialClass::Personal),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        servers.insert(
            "srv-stdio".into(),
            ServerSpec {
                repo_only: false,
                description: "Non-OAuth stdio".into(),
                transport: TransportSpec::Stdio {
                    command: "/bin/echo".into(),
                    args: vec![],
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateless,
                },
                auth: AuthSpec::None,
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

        let cimd_cid = "https://mcpgear.dev/oauth/client.json";
        let fid_cimd = compute_family_id(issuer, resource, cimd_cid, Some(&shared_identity));
        let make_rec = |fid: String, cid: &str, tok: &str| {
            serde_json::from_value::<mcpgear_auth::OAuthFamilyRecord>(json!({
                "family_id": fid,
                "generation": 0,
                "issuer": issuer,
                "resource": resource,
                "canonical_origin": "https://mcp.expo.dev",
                "identity_digest": identity_digest,
                "client_id": cid,
                "token_endpoint": "https://mcp.expo.dev/oauth/token",
                "access_token": tok,
                "expires_at": "2099-01-01T00:00:00Z",
                "scopes": ["mcp:access"],
                "verified_subject": "alice@permissionlabs.dev",
                "updated_at": "2026-12-10T00:00:00Z"
            }))
            .unwrap()
        };
        oauth_mgr
            .commit_record(make_rec(fid_cimd.clone(), cimd_cid, "cimd-tok"), None)
            .await
            .unwrap();

        // 1a. When only pinned sibling `srv-cimd` has a token, revoking unpinned `srv-dcr` MUST NOT touch it.
        let revoked_none = revoke_server_oauth_tokens(&oauth_mgr, "srv-dcr", &machine, &catalog)
            .await
            .unwrap();
        assert!(!revoked_none);
        assert!(oauth_mgr.get_record(&fid_cimd).await.unwrap().is_some());

        // 1b. When `srv-dcr` also has its own DCR family, revoking `srv-dcr` deletes ONLY its own family.
        let fid_dcr_a = compute_family_id(issuer, resource, "dcr-client-a", Some(&shared_identity));
        oauth_mgr
            .commit_record(
                make_rec(fid_dcr_a.clone(), "dcr-client-a", "dcr-tok-a"),
                None,
            )
            .await
            .unwrap();
        let revoked_dcr = revoke_server_oauth_tokens(&oauth_mgr, "srv-dcr", &machine, &catalog)
            .await
            .unwrap();
        assert!(revoked_dcr);
        assert!(oauth_mgr.get_record(&fid_dcr_a).await.unwrap().is_none());
        assert!(oauth_mgr.get_record(&fid_cimd).await.unwrap().is_some());

        // 2. Ambiguous unpinned DCR families MUST fail closed and preserve BOTH families!
        let fid_dcr_b = compute_family_id(issuer, resource, "dcr-client-b", Some(&shared_identity));
        oauth_mgr
            .commit_record(
                make_rec(fid_dcr_a.clone(), "dcr-client-a", "dcr-tok-a"),
                None,
            )
            .await
            .unwrap();
        oauth_mgr
            .commit_record(
                make_rec(fid_dcr_b.clone(), "dcr-client-b", "dcr-tok-b"),
                None,
            )
            .await
            .unwrap();
        assert!(
            revoke_server_oauth_tokens(&oauth_mgr, "srv-dcr", &machine, &catalog)
                .await
                .is_err()
        );
        assert!(oauth_mgr.get_record(&fid_dcr_a).await.unwrap().is_some());
        assert!(oauth_mgr.get_record(&fid_dcr_b).await.unwrap().is_some());
        assert!(oauth_mgr.get_record(&fid_cimd).await.unwrap().is_some());

        // 3. Non-OAuth or missing catalog entry MUST fail closed and leave tokens untouched.
        assert!(
            revoke_server_oauth_tokens(&oauth_mgr, "srv-stdio", &machine, &catalog)
                .await
                .is_err()
        );
        assert!(
            revoke_server_oauth_tokens(&oauth_mgr, "missing-srv", &machine, &catalog)
                .await
                .is_err()
        );
        assert!(oauth_mgr.get_record(&fid_cimd).await.unwrap().is_some());

        // 4. auth status attribution MUST match daemon policy (never attribute pinned grant or ambiguous DCR grants)
        let records = oauth_mgr.list_records().await.unwrap();
        let cimd_rec = records
            .iter()
            .find(|r| r.family_id == fid_cimd)
            .expect("fid_cimd present");
        assert_eq!(
            matched_servers_for_oauth_record(cimd_rec, &records, &machine, &catalog),
            vec!["srv-cimd".to_string()]
        );
        let dcr_a_rec = records
            .iter()
            .find(|r| r.family_id == fid_dcr_a)
            .expect("fid_dcr_a present");
        assert!(matched_servers_for_oauth_record(dcr_a_rec, &records, &machine, &catalog).is_empty());

        // Clear ambiguous DCR tokens and test with ONLY pinned families remaining
        assert!(oauth_mgr.revoke_and_delete(&fid_dcr_a).await.unwrap());
        assert!(oauth_mgr.revoke_and_delete(&fid_dcr_b).await.unwrap());

        // 5. Conflicting sibling entry (`client_id` + `cimd_url` both set) MUST STILL exclude its pinned families
        //    so unpinned `srv-dcr` can neither revoke them nor get attributed in `auth status`!
        assert!(oauth_mgr.revoke_and_delete(&fid_cimd).await.unwrap());
        let mut conflicting_catalog = catalog.clone();
        let static_cid = "static-cid-prev";
        let fid_static = compute_family_id(issuer, resource, static_cid, Some(&shared_identity));
        oauth_mgr
            .commit_record(
                make_rec(fid_static.clone(), static_cid, "static-prev-tok"),
                None,
            )
            .await
            .unwrap();
        conflicting_catalog.servers.insert(
            "srv-cimd".into(),
            ServerSpec {
                repo_only: false,
                description: "Conflicting sibling".into(),
                transport: TransportSpec::Http {
                    url: resource.into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::Oauth2 {
                    scopes: vec!["mcp:access".into()],
                    client_id: Some(static_cid.into()),
                    cimd_url: Some(cimd_cid.into()),
                    quirk_profile: None,
                },
                credential_class: Some(CredentialClass::Personal),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
                tools: ToolPolicySpec::default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        // Only `fid_static` exists in store -> unpinned `srv-dcr` MUST NOT see it as sole match!
        let revoked_conflict_static =
            revoke_server_oauth_tokens(&oauth_mgr, "srv-dcr", &machine, &conflicting_catalog)
                .await
                .unwrap();
        assert!(!revoked_conflict_static);
        assert!(oauth_mgr.get_record(&fid_static).await.unwrap().is_some());

        // Add `fid_cimd` as well -> BOTH previously pinned families stay excluded and preserved!
        oauth_mgr
            .commit_record(make_rec(fid_cimd.clone(), cimd_cid, "cimd-tok"), None)
            .await
            .unwrap();
        let revoked_conflict =
            revoke_server_oauth_tokens(&oauth_mgr, "srv-dcr", &machine, &conflicting_catalog)
                .await
                .unwrap();
        assert!(!revoked_conflict);
        assert!(oauth_mgr.get_record(&fid_static).await.unwrap().is_some());
        assert!(oauth_mgr.get_record(&fid_cimd).await.unwrap().is_some());

        let all_after_conflict = oauth_mgr.list_records().await.unwrap();
        let static_rec = all_after_conflict
            .iter()
            .find(|r| r.family_id == fid_static)
            .unwrap();
        let cimd_rec2 = all_after_conflict
            .iter()
            .find(|r| r.family_id == fid_cimd)
            .unwrap();
        assert!(matched_servers_for_oauth_record(
            static_rec,
            &all_after_conflict,
            &machine,
            &conflicting_catalog
        )
        .is_empty());
        assert!(matched_servers_for_oauth_record(
            cimd_rec2,
            &all_after_conflict,
            &machine,
            &conflicting_catalog
        )
        .is_empty());

        // 6. auth status MUST enforce matching canonical_origin (parity with daemon server.rs)
        let mut no_origin_machine = machine.clone();
        no_origin_machine
            .bindings
            .get_mut("srv-cimd")
            .unwrap()
            .canonical_origin = None;
        assert!(
            matched_servers_for_oauth_record(cimd_rec2, &all_after_conflict, &no_origin_machine, &catalog)
                .is_empty()
        );
        let mut bad_origin_rec = cimd_rec2.clone();
        bad_origin_rec.canonical_origin = "https://other.example.com".into();
        assert!(
            matched_servers_for_oauth_record(&bad_origin_rec, &all_after_conflict, &machine, &catalog)
                .is_empty()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn finalize_add_and_locked_remove_serialize_config_and_token_store() {
        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let state_dir = tmp.path().join("state");
        let mat_dir = tmp.path().join("mat");
        let run_dir = tmp.path().join("run");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&mat_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let paths = McpgearPaths {
            config_dir: config_dir.clone(),
            state_dir: state_dir.clone(),
            materialized_dir: mat_dir,
            run_dir,
            machine_toml: state_dir.join("machine.toml"),
        };
        let init_machine = "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n";
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&paths.machine_toml, init_machine).unwrap();
        std::fs::write(
            paths.catalog_path(),
            serde_yaml::to_string(&empty_cat).unwrap(),
        )
        .unwrap();

        let machine = paths.load_machine_config().unwrap();
        let plan = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.expo.dev/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();

        let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();
        let rec: mcpgear_auth::OAuthFamilyRecord = serde_json::from_value(json!({
            "family_id": compute_family_id(
                "https://mcp.expo.dev",
                "https://mcp.expo.dev/mcp",
                "https://mcpgear.dev/oauth/client.json",
                Some(&ExpectedIdentity {
                    opaque_grant_server: Some("expo".into()),
                    ..ExpectedIdentity::default()
                })
            ),
            "generation": 0,
            "issuer": "https://mcp.expo.dev",
            "resource": "https://mcp.expo.dev/mcp",
            "canonical_origin": "https://mcp.expo.dev",
            "identity_digest": compute_identity_digest(&ExpectedIdentity {
                opaque_grant_server: Some("expo".into()),
                ..ExpectedIdentity::default()
            }).unwrap(),
            "client_id": "https://mcpgear.dev/oauth/client.json",
            "token_endpoint": "https://mcp.expo.dev/oauth/token",
            "access_token": "expo-access-tok",
            "scopes": ["mcp:access"],
            "verified_subject": "opaque:expo",
            "updated_at": "2026-12-10T00:00:00Z"
        }))
        .unwrap();

        // Hold config_lock across config write AND a pause before commit_record (simulating the
        // pre-commit window in `finalize_add_after_oauth_login`), while concurrent remove --revoke starts.
        let lock = lock_config_files(&paths.machine_toml).unwrap();
        let (added, _, wrote) =
            apply_import_plans_locked(&[plan], &paths.machine_toml, &paths.catalog_path(), &lock)
                .unwrap();
        assert!(wrote && added.len() == 1);

        let paths_rem = paths.clone();
        let rem_handle = tokio::spawn(async move {
            remove_server_and_revoke_oauth_locked(&paths_rem, None, false, "expo", true, false).await
        });

        tokio::time::sleep(std::time::Duration::from_millis(60)).await;
        // Concurrent remove MUST still be blocked waiting on `config_lock` until commit completes!
        assert!(!rem_handle.is_finished());

        let committed = oauth_mgr.commit_record(rec, None).await.unwrap();
        assert_eq!(committed.generation, 1);
        drop(lock);

        let (rem_report, revoked) = rem_handle.await.unwrap().unwrap();
        assert!(rem_report.wrote);
        assert!(rem_report.removed_from_catalog);
        assert!(rem_report.removed_from_bindings);
        assert!(revoked);
        assert!(oauth_mgr.list_records().await.unwrap().is_empty());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 3)]
    async fn remove_revoke_completes_provider_revoke_under_lock_and_preserves_token_on_config_write_error()
    {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let tmp = tempfile::tempdir().unwrap();
        let config_dir = tmp.path().join("config");
        let state_dir = tmp.path().join("state");
        let mat_dir = tmp.path().join("mat");
        let run_dir = tmp.path().join("run");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&mat_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let paths = McpgearPaths {
            config_dir: config_dir.clone(),
            state_dir: state_dir.clone(),
            materialized_dir: mat_dir,
            run_dir,
            machine_toml: state_dir.join("machine.toml"),
        };
        let init_machine = "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n";
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&paths.machine_toml, init_machine).unwrap();
        std::fs::write(
            paths.catalog_path(),
            serde_yaml::to_string(&empty_cat).unwrap(),
        )
        .unwrap();

        let (revoke_started_tx, mut revoke_started_rx) = tokio::sync::watch::channel(false);
        let (release_revoke_tx, release_revoke_rx) = tokio::sync::watch::channel(false);
        let revoke_done = Arc::new(AtomicBool::new(false));
        let revoke_hits = Arc::new(AtomicUsize::new(0));
        let rev_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rev_port = rev_listener.local_addr().unwrap().port();
        let done_srv = revoke_done.clone();
        let hits_srv = revoke_hits.clone();
        let rev_srv = tokio::spawn(async move {
            while let Ok((mut sock, _)) = rev_listener.accept().await {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let _ = revoke_started_tx.send(true);
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let mut gate = release_revoke_rx.clone();
                let _ = gate.wait_for(|v| *v).await;
                done_srv.store(true, Ordering::SeqCst);
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let revoke_ep = format!("http://127.0.0.1:{rev_port}/revoke");

        let machine = paths.load_machine_config().unwrap();
        let plan = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.expo.dev/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();
        let oid = ExpectedIdentity {
            opaque_grant_server: Some("expo".into()),
            ..ExpectedIdentity::default()
        };
        let fid = compute_family_id(
            "https://mcp.expo.dev",
            "https://mcp.expo.dev/mcp",
            "https://mcpgear.dev/oauth/client.json",
            Some(&oid),
        );
        let id_digest = compute_identity_digest(&oid).unwrap();
        let make_rec = |tok: &str| {
            serde_json::from_value::<mcpgear_auth::OAuthFamilyRecord>(json!({
                "family_id": fid,
                "generation": 0,
                "issuer": "https://mcp.expo.dev",
                "resource": "https://mcp.expo.dev/mcp",
                "canonical_origin": "https://mcp.expo.dev",
                "identity_digest": id_digest,
                "client_id": "https://mcpgear.dev/oauth/client.json",
                "token_endpoint": "https://mcp.expo.dev/oauth/token",
                "revocation_endpoint": revoke_ep,
                "access_token": tok,
                "refresh_token": format!("rt-{tok}"),
                "scopes": ["mcp:access"],
                "verified_subject": "opaque:expo",
                "updated_at": "2026-12-10T00:00:00Z"
            }))
            .unwrap()
        };

        let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();
        let initial = finalize_add_after_oauth_login(
            std::slice::from_ref(&plan),
            &paths.machine_toml,
            &paths.catalog_path(),
            &oauth_mgr,
            make_rec("initial-tok"),
        )
        .await
        .unwrap();
        assert!(initial.wrote);
        initial.token_commit.unwrap();

        // Part 1: Concurrent re-add MUST block until in-flight RFC 7009 provider revoke finishes under `config_lock`.
        let paths_rem = paths.clone();
        let rem_handle = tokio::spawn(async move {
            remove_server_and_revoke_oauth_locked(&paths_rem, None, false, "expo", true, false).await
        });
        revoke_started_rx.wait_for(|v| *v).await.unwrap();
        assert!(
            !revoke_done.load(Ordering::SeqCst),
            "mock provider revoke should still be in flight"
        );

        let readd_plan = plan.clone();
        let readd_machine_toml = paths.machine_toml.clone();
        let readd_catalog_path = paths.catalog_path();
        let readd_oauth = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();
        let readd_rec = make_rec("readd-tok");
        let done_reader = revoke_done.clone();
        let (readd_entered_tx, readd_entered_rx) = tokio::sync::oneshot::channel::<()>();
        let add_handle = tokio::spawn(async move {
            let _ = readd_entered_tx.send(());
            let outcome = finalize_add_after_oauth_login(
                &[readd_plan],
                &readd_machine_toml,
                &readd_catalog_path,
                &readd_oauth,
                readd_rec,
            )
            .await;
            let revoke_already_done = done_reader.load(Ordering::SeqCst);
            (outcome, revoke_already_done)
        });

        readd_entered_rx.await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        // Re-add MUST remain blocked while provider revocation gate is closed!
        assert!(!revoke_done.load(Ordering::SeqCst));
        assert!(!add_handle.is_finished());
        release_revoke_tx.send(true).unwrap();

        let (rem_report, revoked) = rem_handle.await.unwrap().unwrap();
        assert!(rem_report.wrote && revoked);
        let (readd_outcome_res, revoke_already_done) = add_handle.await.unwrap();
        assert!(
            revoke_already_done,
            "concurrent re-add completed before provider revocation finished"
        );
        let readd_outcome = readd_outcome_res.unwrap();
        assert!(readd_outcome.wrote);
        let committed_readd = readd_outcome.token_commit.unwrap();
        assert_eq!(committed_readd.access_token, "readd-tok");

        // Part 2: Config write failure during remove --revoke MUST preserve local token so retry revokes & cleans up.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let orig_mode = std::fs::metadata(&config_dir).unwrap().permissions();
            std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let err_res =
                remove_server_and_revoke_oauth_locked(&paths, None, false, "expo", true, false).await;
            std::fs::set_permissions(&config_dir, orig_mode).unwrap();
            assert!(
                err_res.is_err(),
                "expected config write failure when config_dir is read-only"
            );

            // Local token record MUST still exist so a retry of `remove --revoke` can finish cleanly.
            let preserved = oauth_mgr
                .get_record(&fid)
                .await
                .unwrap()
                .expect("token record must be preserved when config write fails");
            assert_eq!(preserved.access_token, "readd-tok");
            assert!(paths.load_catalog().unwrap().servers.contains_key("expo"));

            let hits_before_retry = revoke_hits.load(Ordering::SeqCst);
            let (retry_report, retry_revoked) =
                remove_server_and_revoke_oauth_locked(&paths, None, false, "expo", true, false)
                    .await
                    .unwrap();
            assert!(
                retry_report.wrote
                    && retry_report.removed_from_catalog
                    && retry_report.removed_from_bindings
                    && retry_revoked
            );
            assert!(revoke_hits.load(Ordering::SeqCst) > hits_before_retry);
            assert!(oauth_mgr.list_records().await.unwrap().is_empty());

            // Stale `auth login` finishing after server removal MUST NOT recreate a token record!
            let stale_login = commit_login_record_under_config_lock(
                &paths,
                &oauth_mgr,
                "expo",
                make_rec("stale-login-tok"),
                None,
                false,
            )
            .await;
            assert!(
                stale_login.is_err(),
                "stale auth login finishing after remove MUST fail without saving a token"
            );
            assert!(oauth_mgr.list_records().await.unwrap().is_empty());
        }

        rev_srv.abort();
    }

    #[tokio::test]
    async fn auth_login_commit_works_on_readonly_trust_root_and_rejects_stale_readd_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let etc_dir = tmp.path().join("etc-mcpgear");
        let config_dir = tmp.path().join("config");
        let state_dir = tmp.path().join("state");
        let mat_dir = tmp.path().join("mat");
        let run_dir = tmp.path().join("run");
        for d in [&etc_dir, &config_dir, &state_dir, &mat_dir, &run_dir] {
            std::fs::create_dir_all(d).unwrap();
        }
        let paths = McpgearPaths {
            config_dir: config_dir.clone(),
            state_dir: state_dir.clone(),
            materialized_dir: mat_dir,
            run_dir,
            machine_toml: etc_dir.join("machine.toml"),
        };
        let init_machine = "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n";
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&paths.machine_toml, init_machine).unwrap();
        std::fs::write(
            paths.catalog_path(),
            serde_yaml::to_string(&empty_cat).unwrap(),
        )
        .unwrap();

        let machine = paths.load_machine_config().unwrap();
        let plan = plan_add_server(
            &AddServerInput {
                id: "expo".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.expo.dev/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();
        let (_, _, wrote) = apply_import_plans(
            std::slice::from_ref(&plan),
            &paths.machine_toml,
            &paths.catalog_path(),
            false,
        )
        .unwrap();
        assert!(wrote);

        let oid = ExpectedIdentity {
            opaque_grant_server: Some("expo".into()),
            ..ExpectedIdentity::default()
        };
        let fid = compute_family_id(
            "https://mcp.expo.dev",
            "https://mcp.expo.dev/mcp",
            "https://mcpgear.dev/oauth/client.json",
            Some(&oid),
        );
        let id_digest = compute_identity_digest(&oid).unwrap();
        let make_rec = |tok: &str, updated_at: &str| {
            serde_json::from_value::<mcpgear_auth::OAuthFamilyRecord>(json!({
                "family_id": fid,
                "generation": 0,
                "issuer": "https://mcp.expo.dev",
                "resource": "https://mcp.expo.dev/mcp",
                "canonical_origin": "https://mcp.expo.dev",
                "identity_digest": id_digest,
                "client_id": "https://mcpgear.dev/oauth/client.json",
                "token_endpoint": "https://mcp.expo.dev/oauth/token",
                "access_token": tok,
                "refresh_token": format!("rt-{tok}"),
                "scopes": ["mcp:access"],
                "verified_subject": "opaque:expo",
                "updated_at": updated_at
            }))
            .unwrap()
        };
        let oauth_mgr = OAuthFamilyManager::new(paths.oauth_tokens_path()).unwrap();

        // 1. Read-only trust-root directory (`0o555`, simulating root-owned `/etc/mcpgear`) MUST NOT break
        //    `auth login` commit or `auth revoke`!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let lock_path = paths.machine_toml.with_extension("toml.lock");
            if lock_path.exists() {
                std::fs::remove_file(&lock_path).unwrap();
            }
            let orig_etc_mode = std::fs::metadata(&etc_dir).unwrap().permissions();
            std::fs::set_permissions(&etc_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
            let lock_attempt = lock_config_files_if_writable(&paths.machine_toml);
            let login_ro = commit_login_record_under_config_lock(
                &paths,
                &oauth_mgr,
                "expo",
                make_rec("ro-tok", "2026-12-10T00:00:00Z"),
                None,
                false,
            )
            .await;
            let revoke_ro = revoke_server_oauth_tokens_locked(&paths, &oauth_mgr, "expo", false)
                .await;
            let lock_exists_after = lock_path.exists();
            std::fs::set_permissions(&etc_dir, orig_etc_mode).unwrap();
            assert!(
                lock_attempt.unwrap().is_none(),
                "read-only trust-root dir must trigger PermissionDenied fallback (Ok(None))"
            );
            assert!(!lock_exists_after);
            assert_eq!(login_ro.unwrap().generation, 1);
            assert!(revoke_ro.unwrap());
            assert!(oauth_mgr.list_records().await.unwrap().is_empty());
        }

        // 2. Stale `auth login` finishing AFTER `remove` + `re-add` (same binding & family_id at generation=1)
        //    MUST fail CAS instead of overwriting the re-add's fresh token!
        let committed_pre = commit_login_record_under_config_lock(
            &paths,
            &oauth_mgr,
            "expo",
            make_rec("pre-login-tok", "2026-12-10T00:00:00Z"),
            None,
            false,
        )
        .await
        .unwrap();
        assert_eq!(committed_pre.generation, 1);

        let (rem_rep, rem_rev) = remove_server_and_revoke_oauth_locked(&paths, None, false, "expo", true, false)
            .await
            .unwrap();
        assert!(rem_rep.wrote && rem_rev);

        let readd = finalize_add_after_oauth_login(
            &[plan],
            &paths.machine_toml,
            &paths.catalog_path(),
            &oauth_mgr,
            make_rec("readd-winner-tok", "2026-12-10T00:01:00Z"),
        )
        .await
        .unwrap();
        assert!(readd.wrote);
        let winner = readd.token_commit.unwrap();
        assert_eq!(winner.generation, 1);

        let stale_readd_err = commit_login_record_under_config_lock(
            &paths,
            &oauth_mgr,
            "expo",
            make_rec("stale-overwrite-tok", "2026-12-10T00:02:00Z"),
            Some(&committed_pre),
            false,
        )
        .await;
        assert!(
            stale_readd_err.is_err(),
            "stale auth login after remove + re-add MUST NOT overwrite winner's token"
        );
        let kept = oauth_mgr.get_record(&fid).await.unwrap().unwrap();
        assert_eq!(kept.generation, 1);
        assert_eq!(kept.access_token, "readd-winner-tok");

        // 3. Unpinned DCR stale `auth login` finishing AFTER `remove` + `re-add` with a DIFFERENT
        //    DCR client_id/family_id MUST fail instead of inserting a second ambiguous family.
        let cur_cat = paths.load_catalog().unwrap();
        let cur_machine = paths.load_machine_config().unwrap();
        let dcr_oid = ExpectedIdentity {
            opaque_grant_server: Some("dcr-srv".into()),
            ..ExpectedIdentity::default()
        };
        let dcr_plan = plan_add_server(
            &AddServerInput {
                id: "dcr-srv".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.example.com/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://auth.example.com".into(),
                    resource: Some("https://mcp.example.com/mcp".into()),
                    scopes: vec!["read".into()],
                    expected_identity: dcr_oid.clone(),
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
            },
            &cur_cat,
            &cur_machine,
        )
        .unwrap();
        let (_, _, dcr_wrote) = apply_import_plans(
            std::slice::from_ref(&dcr_plan),
            &paths.machine_toml,
            &paths.catalog_path(),
            false,
        )
        .unwrap();
        assert!(dcr_wrote);
        let dcr_digest = compute_identity_digest(&dcr_oid).unwrap();
        let make_dcr_rec = |client_id: &str, tok: &str, updated_at: &str| {
            let f = compute_family_id(
                "https://auth.example.com",
                "https://mcp.example.com/mcp",
                client_id,
                Some(&dcr_oid),
            );
            (
                f.clone(),
                serde_json::from_value::<mcpgear_auth::OAuthFamilyRecord>(json!({
                    "family_id": f,
                    "generation": 0,
                    "issuer": "https://auth.example.com",
                    "resource": "https://mcp.example.com/mcp",
                    "canonical_origin": "https://mcp.example.com",
                    "identity_digest": dcr_digest,
                    "client_id": client_id,
                    "token_endpoint": "https://auth.example.com/oauth/token",
                    "access_token": tok,
                    "refresh_token": format!("rt-{tok}"),
                    "scopes": ["read"],
                    "verified_subject": "opaque:dcr-srv",
                    "updated_at": updated_at
                }))
                .unwrap(),
            )
        };
        let (_fid_old, rec_old) = make_dcr_rec("dcr-client-old", "dcr-pre-tok", "2026-12-10T00:00:00Z");
        let pre_dcr = commit_login_record_under_config_lock(
            &paths,
            &oauth_mgr,
            "dcr-srv",
            rec_old,
            None,
            false,
        )
        .await
        .unwrap();
        let (dcr_rem_rep, dcr_rem_rev) =
            remove_server_and_revoke_oauth_locked(&paths, None, false, "dcr-srv", true, false)
                .await
                .unwrap();
        assert!(dcr_rem_rep.wrote && dcr_rem_rev);

        let (fid_winner, rec_winner) =
            make_dcr_rec("dcr-client-winner", "dcr-winner-tok", "2026-12-10T00:01:00Z");
        let dcr_readd = finalize_add_after_oauth_login(
            std::slice::from_ref(&dcr_plan),
            &paths.machine_toml,
            &paths.catalog_path(),
            &oauth_mgr,
            rec_winner,
        )
        .await
        .unwrap();
        assert!(dcr_readd.wrote && dcr_readd.token_commit.is_ok());

        let (fid_stale, rec_stale) =
            make_dcr_rec("dcr-client-stale", "dcr-stale-tok", "2026-12-10T00:02:00Z");
        let dcr_stale_err = commit_login_record_under_config_lock(
            &paths,
            &oauth_mgr,
            "dcr-srv",
            rec_stale,
            Some(&pre_dcr),
            false,
        )
        .await;
        assert!(
            dcr_stale_err.is_err(),
            "stale unpinned DCR login MUST NOT insert a second family after re-add"
        );
        assert!(oauth_mgr.get_record(&fid_stale).await.unwrap().is_none());
        let kept_dcr = oauth_mgr.get_record(&fid_winner).await.unwrap().unwrap();
        assert_eq!(kept_dcr.access_token, "dcr-winner-tok");
    }
}
