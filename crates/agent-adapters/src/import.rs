//! Safe, zero-secret-copy migration importer (`mcpgear import --from <agent>`).
//!
//! Reads an existing Claude Code, Codex CLI, Antigravity, Cursor, Gemini CLI, OpenCode, or
//! Windsurf configuration and plans clean `mcpgear.yaml` server entries + `machine.toml`
//! mandatory local bindings WITHOUT ever copying literal secrets from env, headers, CLI args,
//! URL query/fragment/userinfo, or parse-error snippets!

use mcpgear_core::config::*;
use mcpgear_core::merge::{atomic_write_preserving_symlink, sha256_bytes};
use mcpgear_core::policy::{
    is_safe_oauth_url_chars, is_safe_server_id, is_safe_tool_name, parse_canonical_origin,
    url_matches_resource, validate_cimd_url, validate_oauth_client_id,
};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
#[allow(clippy::large_enum_variant)]
pub enum ImportAuthConfig {
    #[default]
    None,
    Oauth2 {
        issuer: String,
        resource: Option<String>,
        scopes: Vec<String>,
        expected_identity: ExpectedIdentity,
        client_id: Option<String>,
        cimd_url: Option<String>,
        quirk_profile: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct ImportOptions {
    pub default_class: CredentialClass,
    /// Optional server ID filter (matches either raw source ID or normalized ID).
    pub only: BTreeSet<String>,
    /// Convert camelCase / snake_case / dotted source IDs into safe `[a-z0-9-]` IDs.
    pub normalize_ids: bool,
    /// Exposure mode for imported servers (defaults to `ExposeMode::Native`).
    pub expose: ExposeMode,
    /// Optional provider allowlist (`providers.include` in `mcpgear.yaml`; empty = all enabled providers).
    pub providers_include: Vec<AgentKind>,
    /// Authentication mode assigned to imported HTTP servers.
    pub auth: ImportAuthConfig,
}

impl Default for ImportOptions {
    fn default() -> Self {
        Self {
            default_class: CredentialClass::Personal,
            only: BTreeSet::new(),
            normalize_ids: false,
            expose: ExposeMode::Native,
            providers_include: Vec::new(),
            auth: ImportAuthConfig::None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImportPlanResult {
    pub plans: Vec<ImportedServerPlan>,
    /// Requested `--only` server names that matched NO entry in the source config.
    pub missing_only: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportedServerPlan {
    pub id: String,
    /// Present when `--normalize-ids` renamed a non-conforming source ID.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_id: Option<String>,
    /// Present ONLY for eligible (non-skipped) plans so rejected URLs/args NEVER leak in JSON output!
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expose: Option<ExposeMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers_include: Vec<AgentKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binding: Option<ServerBinding>,
    /// Preserved tool restrictions from the source config (e.g. Codex `enabled_tools` / `disabled_tools`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tools: Option<ToolPolicySpec>,
    /// Names of env vars or HTTP headers whose literal values were intentionally STRIPPED
    /// and must be wired via `exec://` broker or `keychain://` by the operator.
    pub stripped_secret_keys: Vec<String>,
    /// Advisory notices (e.g. non-fatal dropped source fields like `cwd` or path-token reminder).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<String>,
    pub already_exists: bool,
    pub skipped_reason: Option<String>,
}

/// Safely normalizes camelCase / snake_case / dotted / spaced provider IDs
/// (e.g. `openaiDeveloperDocs` -> `openai-developer-docs`, `node_repl` -> `node-repl`)
/// into `mcpgear`'s strict `^[a-z][a-z0-9-]{0,48}$` format.
/// Rejects strings containing path separators, control chars, or arbitrary punctuation.
pub fn normalize_server_id(raw: &str) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let bytes = raw.as_bytes();
    if !bytes.iter().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b' ')
    }) {
        return None;
    }
    let mut out = String::with_capacity(raw.len() + 8);
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(b, b'-' | b'_' | b'.' | b' ') {
            if !out.ends_with('-') && !out.is_empty() {
                out.push('-');
            }
            continue;
        }
        if b.is_ascii_uppercase() && i > 0 {
            let prev = bytes[i - 1];
            let next_is_lower = bytes.get(i + 1).is_some_and(u8::is_ascii_lowercase);
            if (prev.is_ascii_lowercase() || prev.is_ascii_digit() || (prev.is_ascii_uppercase() && next_is_lower))
                && !out.ends_with('-')
                && !out.is_empty()
            {
                out.push('-');
            }
        }
        out.push((b as char).to_ascii_lowercase());
    }
    let trimmed = out.trim_matches('-').to_string();
    if is_safe_server_id(&trimmed) {
        Some(trimmed)
    } else {
        None
    }
}

fn validate_oauth_url(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if !is_safe_oauth_url_chars(trimmed) {
        return Err(format!("{label} URL contains disallowed characters"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| format!("invalid {label} URL syntax (value redacted)"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{label} URL must not contain userinfo"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!("{label} URL must not contain query string or fragment"));
    }
    parse_canonical_origin(trimmed).map_err(|e| format!("invalid {label} URL: {e}"))?;
    Ok(trimmed.to_string())
}

fn normalize_expected_identity(id: &ExpectedIdentity) -> Result<ExpectedIdentity, String> {
    let norm = |opt: &Option<String>| -> Option<String> {
        opt.as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
    };
    let normalized = ExpectedIdentity {
        account_id: norm(&id.account_id),
        tenant_id: norm(&id.tenant_id),
        email_domain: norm(&id.email_domain),
        opaque_grant_server: norm(&id.opaque_grant_server),
    };
    if normalized.account_id.is_none()
        && normalized.tenant_id.is_none()
        && normalized.email_domain.is_none()
        && normalized.opaque_grant_server.is_none()
    {
        return Err(
            "--auth oauth2 requires at least one of --expected-email-domain, --expected-account-id, or --expected-tenant-id"
                .into(),
        );
    }
    Ok(normalized)
}

struct NormalizedOauthClientOptions {
    client_id: Option<String>,
    cimd_url: Option<String>,
    quirk_profile: Option<String>,
}

fn normalize_oauth_client_options(
    client_id: &Option<String>,
    cimd_url: &Option<String>,
    quirk_profile: &Option<String>,
) -> Result<NormalizedOauthClientOptions, String> {
    let norm_cid = client_id
        .as_deref()
        .map(validate_oauth_client_id)
        .transpose()?;
    let norm_cimd = cimd_url.as_deref().map(validate_cimd_url).transpose()?;
    if norm_cid.is_some() && norm_cimd.is_some() {
        return Err("--oauth-client-id and --oauth-cimd-url are mutually exclusive".into());
    }
    let norm_quirk = quirk_profile
        .as_deref()
        .map(|raw| {
            if !is_safe_server_id(raw) {
                return Err(format!(
                    "invalid --oauth-quirk profile '{raw}' (must match ^[a-z][a-z0-9-]{{0,48}}$)"
                ));
            }
            Ok(raw.to_string())
        })
        .transpose()?;
    Ok(NormalizedOauthClientOptions {
        client_id: norm_cid,
        cimd_url: norm_cimd,
        quirk_profile: norm_quirk,
    })
}

#[derive(Debug, Clone)]
pub enum AddTransportInput {
    Http { url: String },
    Stdio { command: String, args: Vec<String> },
}

#[derive(Debug, Clone)]
pub struct AddServerInput {
    pub id: String,
    pub transport: AddTransportInput,
    pub credential_class: CredentialClass,
    pub expose: ExposeMode,
    pub providers_include: Vec<AgentKind>,
    pub auth: ImportAuthConfig,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoveServerReport {
    pub id: String,
    pub removed_from_catalog: bool,
    pub removed_from_bindings: bool,
    pub wrote: bool,
}

/// Plans a single new server addition (`mcpgear add`) using the exact same validation,
/// secret-argument scanning, URL/origin pinning, and OAuth2 rules as `mcpgear import`.
pub fn plan_add_server(
    input: &AddServerInput,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
) -> Result<ImportedServerPlan, String> {
    if !is_safe_server_id(&input.id) {
        if let Some(sug) = normalize_server_id(&input.id) {
            return Err(format!(
                "invalid server ID '{}' (must match ^[a-z][a-z0-9-]{{0,48}}$; try '{sug}')",
                input.id
            ));
        }
        return Err(format!(
            "invalid server ID '{}' (must match ^[a-z][a-z0-9-]{{0,48}}$)",
            input.id
        ));
    }
    if existing_catalog.servers.contains_key(&input.id)
        || existing_machine.bindings.contains_key(&input.id)
    {
        return Err(format!(
            "server '{}' already exists in mcpgear.yaml or machine.toml (run `mcpgear remove {}` first to replace it)",
            input.id, input.id
        ));
    }
    if !existing_machine
        .max_credential_classes
        .contains(&input.credential_class)
    {
        return Err(format!(
            "credential_class '{:?}' exceeds machine.toml max_credential_classes",
            input.credential_class
        ));
    }

    let mut notices = Vec::new();
    if matches!(input.expose, ExposeMode::Folder) {
        notices.push(
            "expose=folder: add allowed tool names to tools.allow in mcpgear.yaml before calling via `mcpgear call`"
                .into(),
        );
    }

    match &input.transport {
        AddTransportInput::Http { url } => {
            let trimmed = url.trim();
            if !is_safe_oauth_url_chars(trimmed) {
                return Err("HTTP server URL contains disallowed characters".into());
            }
            let parsed = url::Url::parse(trimmed)
                .map_err(|_| "invalid HTTP URL syntax (value redacted)".to_string())?;
            if !parsed.username().is_empty() || parsed.password().is_some() {
                return Err("URL contains embedded userinfo credentials (rejected)".into());
            }
            if parsed.query().is_some() || parsed.fragment().is_some() {
                return Err("URL contains query string or fragment that may carry credentials (rejected)".into());
            }
            let (scheme, host, port) = parse_canonical_origin(trimmed)
                .map_err(|e| format!("URL violates HTTPS/loopback origin policy: {e}"))?;
            let origin = format!("{scheme}://{host}:{port}");
            let mut binding = empty_binding(input.credential_class);
            binding.canonical_origin = Some(origin);
            if parsed.path().len() > 1 && parsed.path() != "/mcp" {
                notices.push(
                    "verify URL path contains no embedded API token before committing mcpgear.yaml"
                        .into(),
                );
            }

            let auth_spec = match &input.auth {
                ImportAuthConfig::None => AuthSpec::None,
                ImportAuthConfig::Oauth2 {
                    issuer,
                    resource,
                    scopes,
                    expected_identity,
                    client_id,
                    cimd_url,
                    quirk_profile,
                } => {
                    let norm_issuer = validate_oauth_url(issuer, "--oauth-issuer")?;
                    let norm_resource = match resource {
                        Some(r) => validate_oauth_url(r, "--oauth-resource")?,
                        None => trimmed.to_string(),
                    };
                    if !url_matches_resource(trimmed, &norm_resource) {
                        return Err(
                            "HTTP server URL does not match --oauth-resource origin/path subtree"
                                .into(),
                        );
                    }
                    let norm_id = normalize_expected_identity(expected_identity)?;
                    if let Some(op) = &norm_id.opaque_grant_server
                        && op != &input.id
                    {
                        return Err(
                            "opaque_grant_server must match the exact server ID being added".into(),
                        );
                    }
                    let client_opts =
                        normalize_oauth_client_options(client_id, cimd_url, quirk_profile)?;
                    binding.issuer = Some(norm_issuer);
                    binding.resource = Some(norm_resource);
                    binding.expected_identity = Some(norm_id);
                    AuthSpec::Oauth2 {
                        scopes: scopes.clone(),
                        client_id: client_opts.client_id,
                        cimd_url: client_opts.cimd_url,
                        quirk_profile: client_opts.quirk_profile,
                    }
                }
            };

            Ok(ImportedServerPlan {
                id: input.id.clone(),
                original_id: None,
                transport: Some(TransportSpec::Http {
                    url: trimmed.to_string(),
                    header_refs: BTreeMap::new(),
                }),
                auth: Some(auth_spec),
                expose: Some(input.expose),
                providers_include: input.providers_include.clone(),
                binding: Some(binding),
                tools: Some(ToolPolicySpec::default()),
                stripped_secret_keys: Vec::new(),
                notices,
                already_exists: false,
                skipped_reason: None,
            })
        }
        AddTransportInput::Stdio { command, args } => {
            if matches!(input.auth, ImportAuthConfig::Oauth2 { .. }) {
                return Err("--auth oauth2 is only supported for HTTP servers".into());
            }
            if is_already_mcpgear_proxy(command, args) {
                return Err("cannot add an `mcpgear proxy` command as an upstream server".into());
            }
            let mut prev_cred = false;
            for (idx, a) in args.iter().enumerate() {
                let (secret_reason, next_cred) = detect_secret_in_arg(a, prev_cred);
                if let Some(reason) = secret_reason {
                    return Err(format!("arg[{idx}] {reason}"));
                }
                prev_cred = next_cred;
            }
            let abs_cmd = resolve_absolute_executable(command)?;
            let mut binding = empty_binding(input.credential_class);
            binding.command = Some(abs_cmd.clone());
            binding.argv = Some(args.clone());
            Ok(ImportedServerPlan {
                id: input.id.clone(),
                original_id: None,
                transport: Some(TransportSpec::Stdio {
                    command: abs_cmd,
                    args: args.clone(),
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateful,
                }),
                auth: Some(AuthSpec::None),
                expose: Some(input.expose),
                providers_include: input.providers_include.clone(),
                binding: Some(binding),
                tools: Some(ToolPolicySpec::default()),
                stripped_secret_keys: Vec::new(),
                notices,
                already_exists: false,
                skipped_reason: None,
            })
        }
    }
}

/// Acquires the exclusive advisory config lock (`machine.toml.lock`) shared by
/// `add`/`import`, `remove`, and atomic OAuth token commit/delete paths.
pub fn lock_config_files(machine_toml_path: &Path) -> Result<std::fs::File, String> {
    let lock_path = machine_toml_path.with_extension("toml.lock");
    let f = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed to open lock {}: {e}", lock_path.display()))?;
    f.lock()
        .map_err(|e| format!("failed to acquire lock {}: {e}", lock_path.display()))?;
    Ok(f)
}

/// Acquires [`lock_config_files`] when `machine_toml_path`'s directory is writable,
/// returning `Ok(None)` when the trust-root directory is read-only / permission-denied
/// (e.g., unprivileged `auth login` / `auth revoke` against `/etc/mcpgear/machine.toml`).
pub fn lock_config_files_if_writable(
    machine_toml_path: &Path,
) -> Result<Option<std::fs::File>, String> {
    let lock_path = machine_toml_path.with_extension("toml.lock");
    let f = match std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
    {
        Ok(f) => f,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::ReadOnlyFilesystem
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(format!("failed to open lock {}: {e}", lock_path.display())),
    };
    f.lock()
        .map_err(|e| format!("failed to acquire lock {}: {e}", lock_path.display()))?;
    Ok(Some(f))
}

/// Removes a server cleanly from `mcpgear.yaml` and `machine.toml` `[bindings]` under an
/// exclusive lock with rollback protection.
pub fn remove_server_from_configs(
    server_id: &str,
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    dry_run: bool,
) -> Result<RemoveServerReport, String> {
    if dry_run {
        if !is_safe_server_id(server_id) {
            return Err(format!("invalid server ID '{server_id}'"));
        }
        let raw_toml = std::fs::read_to_string(machine_toml_path)
            .map_err(|e| format!("failed to read {}: {e}", machine_toml_path.display()))?;
        let doc: toml_edit::DocumentMut = raw_toml
            .parse()
            .map_err(|_| format!("failed to parse {}", machine_toml_path.display()))?;
        let catalog: CatalogConfig = load_yaml(catalog_yaml_path)
            .map_err(|e| format!("failed to read {}: {e}", catalog_yaml_path.display()))?;
        let in_catalog = catalog.servers.contains_key(server_id);
        let in_bindings = doc
            .get("bindings")
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|t| t.contains_key(server_id));
        if !in_catalog && !in_bindings {
            return Err(format!(
                "server '{server_id}' not found in mcpgear.yaml or machine.toml"
            ));
        }
        return Ok(RemoveServerReport {
            id: server_id.to_string(),
            removed_from_catalog: in_catalog,
            removed_from_bindings: in_bindings,
            wrote: false,
        });
    }

    let config_lock = lock_config_files(machine_toml_path)?;
    remove_server_from_configs_locked(server_id, machine_toml_path, catalog_yaml_path, &config_lock)
}

/// Removes a server cleanly from `mcpgear.yaml` and `machine.toml` `[bindings]` while the
/// caller already holds [`lock_config_files`].
pub fn remove_server_from_configs_locked(
    server_id: &str,
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    _config_lock: &std::fs::File,
) -> Result<RemoveServerReport, String> {
    if !is_safe_server_id(server_id) {
        return Err(format!("invalid server ID '{server_id}'"));
    }

    let raw_toml = std::fs::read_to_string(machine_toml_path)
        .map_err(|e| format!("failed to read {}: {e}", machine_toml_path.display()))?;
    let mut doc: toml_edit::DocumentMut = raw_toml
        .parse()
        .map_err(|_| format!("failed to parse {}", machine_toml_path.display()))?;
    let mut catalog: CatalogConfig = load_yaml(catalog_yaml_path)
        .map_err(|e| format!("failed to read {}: {e}", catalog_yaml_path.display()))?;

    let in_catalog = catalog.servers.contains_key(server_id);
    let in_bindings = doc
        .get("bindings")
        .and_then(toml_edit::Item::as_table)
        .is_some_and(|t| t.contains_key(server_id));

    if !in_catalog && !in_bindings {
        return Err(format!(
            "server '{server_id}' not found in mcpgear.yaml or machine.toml"
        ));
    }

    if in_catalog {
        catalog.servers.remove(server_id);
    }
    if in_bindings
        && let Some(tbl) = doc
            .get_mut("bindings")
            .and_then(toml_edit::Item::as_table_mut)
    {
        tbl.remove(server_id);
    }

    let yaml_out = serde_yaml::to_string(&catalog)
        .map_err(|e| format!("failed to serialize mcpgear.yaml: {e}"))?;
    let toml_out = doc.to_string();
    let prev_yaml = std::fs::read(catalog_yaml_path)
        .map_err(|e| format!("failed to snapshot {} before write: {e}", catalog_yaml_path.display()))?;
    atomic_write_preserving_symlink(catalog_yaml_path, yaml_out.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", catalog_yaml_path.display()))?;
    if let Err(e) = atomic_write_preserving_symlink(machine_toml_path, toml_out.as_bytes()) {
        if let Err(rb_err) = atomic_write_preserving_symlink(catalog_yaml_path, &prev_yaml) {
            return Err(format!(
                "failed to write {}: {e}; AND rollback of {} failed: {rb_err}",
                machine_toml_path.display(),
                catalog_yaml_path.display()
            ));
        }
        return Err(format!("failed to write {}: {e}", machine_toml_path.display()));
    }

    Ok(RemoveServerReport {
        id: server_id.to_string(),
        removed_from_catalog: in_catalog,
        removed_from_bindings: in_bindings,
        wrote: true,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ImportSummary {
    pub source_agent: AgentKind,
    pub source_path: PathBuf,
    pub imported: Vec<ImportedServerPlan>,
    pub skipped: Vec<ImportedServerPlan>,
    pub wrote: bool,
}

const CREDENTIAL_FLAG_NAMES: &[&str] = &[
    "api-key",
    "apikey",
    "api_key",
    "token",
    "access-token",
    "access_token",
    "auth-token",
    "auth_token",
    "secret",
    "client-secret",
    "client_secret",
    "password",
    "passwd",
    "pass",
    "pwd",
    "auth",
    "authorization",
    "bearer",
    "credential",
    "credentials",
    "header",
    "private-key",
    "private_key",
    "key",
];

const KNOWN_SECRET_PREFIXES: &[&str] = &[
    "sk_",
    "sk-",
    "pk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "sntrys_",
    "sntryu_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "aiza",
    "akia",
    "asia",
    "glpat-",
    "lin_api_",
    "tskey-",
    "eyj", // base64url JWT header `{"`
    "npm_",
    "hf_",
];

/// Returns `Some(safe_reason)` (NEVER containing the secret value!) if a CLI argument
/// appears to embed a literal credential, auth header, URL userinfo, or inline env assignment.
fn detect_secret_in_arg(arg: &str, prev_was_cred_flag: bool) -> (Option<String>, bool) {
    let lower = arg.to_ascii_lowercase();
    if prev_was_cred_flag {
        return (
            Some("skipped: credential-bearing CLI flag value detected (move to exec:// or keychain://)".into()),
            false,
        );
    }

    // 1. Check `-H` or `--header` / `--api-key` / `--token` flags
    if arg == "-H" {
        return (
            Some("skipped: HTTP header flag (-H) in stdio args may contain credentials".into()),
            true,
        );
    }
    if let Some(stripped) = lower.strip_prefix("--") {
        let flag_name = stripped.split('=').next().unwrap_or(stripped);
        if CREDENTIAL_FLAG_NAMES.contains(&flag_name) {
            if stripped.contains('=') {
                return (
                    Some(format!(
                        "skipped: credential-like CLI flag '--{flag_name}=...' detected (move to exec:// or keychain://)"
                    )),
                    false,
                );
            }
            return (
                Some(format!(
                    "skipped: credential-like CLI flag '--{flag_name}' detected (move to exec:// or keychain://)"
                )),
                true,
            );
        }
    }

    // 2. Embedded URL userinfo (`scheme://user:pass@host`) or URL query/fragment (`https://x?apiKey=...`)
    if let Some(scheme_pos) = arg.find("://") {
        let after = &arg[scheme_pos + 3..];
        let authority = after.split('/').next().unwrap_or(after);
        if authority.contains('@') {
            return (
                Some("skipped: URL with embedded userinfo detected in stdio args".into()),
                false,
            );
        }
        if let Ok(parsed) = url::Url::parse(arg)
            && (parsed.query().is_some() || parsed.fragment().is_some())
        {
            return (
                Some(
                    "skipped: URL with query string or fragment in stdio args may carry credentials"
                        .into(),
                ),
                false,
            );
        }
    }

    // 3. Inline `KEY=VALUE` env assignment (e.g. `env API_KEY=...`)
    if let Some((k, v)) = arg.split_once('=')
        && !k.starts_with('-')
        && !k.is_empty()
        && !v.is_empty()
        && k.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return (
            Some(format!(
                "skipped: inline env assignment '{k}=...' in stdio args (move to env_refs + exec://)"
            )),
            false,
        );
    }

    // 4. Bearer / Authorization header strings
    if lower.contains("bearer ") || lower.contains("authorization:") {
        return (
            Some("skipped: Authorization/Bearer header value detected in stdio args".into()),
            false,
        );
    }

    // 5. Known token prefixes anywhere in arg (including after `=` or `:`)
    for token_part in lower.split(['=', ':', ' ', '"', '\'']) {
        if KNOWN_SECRET_PREFIXES
            .iter()
            .any(|p| token_part.starts_with(p))
            && token_part.len() >= 12
        {
            return (
                Some("skipped: known token prefix detected in stdio args (move to exec:// or keychain://)".into()),
                false,
            );
        }
    }

    (None, false)
}

fn skipped_plan(
    id: &str,
    original_id: Option<String>,
    stripped_secret_keys: Vec<String>,
    already_exists: bool,
    reason: String,
) -> ImportedServerPlan {
    ImportedServerPlan {
        id: id.to_string(),
        original_id,
        transport: None,
        auth: None,
        expose: None,
        providers_include: Vec::new(),
        binding: None,
        tools: None,
        stripped_secret_keys,
        notices: Vec::new(),
        already_exists,
        skipped_reason: Some(reason),
    }
}

fn resolve_absolute_executable(cmd: &str) -> Result<String, String> {
    let p = Path::new(cmd);
    if p.is_absolute() {
        return Ok(cmd.to_string());
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(cmd);
            if cand.is_file() {
                return Ok(cand.display().to_string());
            }
        }
    }
    Err("stdio executable is relative and was not found on PATH (provide an absolute path)".into())
}

fn is_already_mcpgear_proxy(cmd: &str, args: &[String]) -> bool {
    let base = Path::new(cmd)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(cmd);
    base == "mcpgear" && args.first().map(String::as_str) == Some("proxy")
}

#[allow(clippy::too_many_arguments)]
fn plan_from_json_entry(
    raw_id: &str,
    target_id: &str,
    original_id: Option<String>,
    normalized_collision: bool,
    explicitly_selected: bool,
    agent: AgentKind,
    obj: &serde_json::Map<String, Value>,
    is_opencode: bool,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
    options: &ImportOptions,
) -> Option<ImportedServerPlan> {
    let already_exists = existing_catalog.servers.contains_key(target_id)
        || existing_machine.bindings.contains_key(target_id);

    if normalized_collision {
        return Some(skipped_plan(
            target_id,
            original_id,
            Vec::new(),
            already_exists,
            format!(
                "normalized ID '{target_id}' (from '{raw_id}') collides with another entry in source config"
            ),
        ));
    }

    if !is_safe_server_id(target_id) {
        let hint = if !options.normalize_ids {
            if let Some(sug) = normalize_server_id(raw_id) {
                format!(
                    "server ID contains unsupported characters for mcpgear (re-run with --normalize-ids to import as '{sug}')"
                )
            } else {
                "server ID contains unsupported characters for mcpgear".into()
            }
        } else {
            "server ID could not be normalized into a valid mcpgear ID (^[a-z][a-z0-9-]{0,48}$)"
                .into()
        };
        return Some(skipped_plan(target_id, original_id, Vec::new(), already_exists, hint));
    }

    // Respect disabled entries in Codex (`enabled = false`), OpenCode (`enabled = false`),
    // and Antigravity/Cursor (`disabled = true`) — NEVER silently reactivate disabled servers!
    if obj.get("enabled").and_then(Value::as_bool) == Some(false)
        || obj.get("disabled").and_then(Value::as_bool) == Some(true)
    {
        return Some(skipped_plan(
            target_id,
            original_id,
            Vec::new(),
            already_exists,
            "server is disabled in source config (skipped to avoid reactivating it)".into(),
        ));
    }

    // Collect ONLY key names from env / environment / headers / Codex http_headers & bearer_token_env_var
    let mut stripped_keys = BTreeSet::new();
    for map_key in ["env", "environment", "headers", "http_headers", "env_http_headers"] {
        if let Some(map) = obj.get(map_key).and_then(Value::as_object) {
            for k in map.keys() {
                stripped_keys.insert(k.clone());
            }
        }
    }
    if let Some(bearer_env) = obj.get("bearer_token_env_var").and_then(Value::as_str)
        && !bearer_env.trim().is_empty()
    {
        stripped_keys.insert(bearer_env.trim().to_string());
    }
    let stripped_secret_keys: Vec<String> = stripped_keys.into_iter().collect();

    if already_exists {
        return Some(skipped_plan(
            target_id,
            original_id,
            stripped_secret_keys,
            true,
            "already exists in mcpgear.yaml or machine.toml".into(),
        ));
    }

    if !existing_machine
        .max_credential_classes
        .contains(&options.default_class)
    {
        return Some(skipped_plan(
            target_id,
            original_id,
            stripped_secret_keys,
            false,
            format!(
                "credential_class '{:?}' exceeds machine.toml max_credential_classes",
                options.default_class
            ),
        ));
    }

    let mut notices = Vec::new();
    if let Some(orig) = &original_id {
        notices.push(format!(
            "normalized from source ID '{orig}' — remove or rename the legacy entry in {} config if handing over ownership",
            agent.as_str()
        ));
    }
    if obj.get("cwd").and_then(Value::as_str).is_some() {
        notices.push("source 'cwd' field is not carried over by mcpgear stdio bindings".into());
    }
    if obj.get("type").and_then(Value::as_str) == Some("sse") {
        notices.push("source used legacy SSE transport; verify Streamable HTTP support".into());
    }
    if matches!(options.expose, ExposeMode::Folder) {
        notices.push(
            "expose=folder: add allowed tool names to tools.allow in mcpgear.yaml before calling via `mcpgear call`"
                .into(),
        );
    }

    // Preserve Codex `enabled_tools` / `disabled_tools` restrictions when present!
    let mut tools_spec = ToolPolicySpec::default();
    if let Some(arr) = obj.get("enabled_tools").and_then(Value::as_array) {
        for v in arr {
            if let Some(t) = v.as_str()
                && is_safe_tool_name(t)
            {
                tools_spec.allow.insert(t.to_string());
            }
        }
    }
    if let Some(arr) = obj.get("disabled_tools").and_then(Value::as_array) {
        for v in arr {
            if let Some(t) = v.as_str()
                && is_safe_tool_name(t)
            {
                tools_spec.deny.insert(t.to_string());
            }
        }
    }

    // Check URL-based HTTP server (`url` or Antigravity's `serverUrl`)
    if let Some(url_str) = obj
        .get("url")
        .or_else(|| obj.get("serverUrl"))
        .and_then(Value::as_str)
    {
        let Ok(parsed_url) = url::Url::parse(url_str) else {
            return Some(skipped_plan(
                target_id,
                original_id,
                stripped_secret_keys,
                false,
                "invalid HTTP URL syntax (value redacted)".into(),
            ));
        };
        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            return Some(skipped_plan(
                target_id,
                original_id,
                stripped_secret_keys,
                false,
                "URL contains embedded userinfo credentials (skipped; value redacted)".into(),
            ));
        }
        if parsed_url.query().is_some() || parsed_url.fragment().is_some() {
            return Some(skipped_plan(
                target_id,
                original_id,
                stripped_secret_keys,
                false,
                "URL contains query string or fragment that may carry credentials (skipped; value redacted)".into(),
            ));
        }
        match parse_canonical_origin(url_str) {
            Ok((scheme, host, port)) => {
                let origin = format!("{scheme}://{host}:{port}");
                let mut binding = empty_binding(options.default_class);
                binding.canonical_origin = Some(origin);
                if parsed_url.path().len() > 1 && parsed_url.path() != "/mcp" {
                    notices.push(
                        "verify URL path contains no embedded API token before committing mcpgear.yaml"
                            .into(),
                    );
                }

                let auth_spec = match &options.auth {
                    ImportAuthConfig::None => AuthSpec::None,
                    ImportAuthConfig::Oauth2 {
                        issuer,
                        resource,
                        scopes,
                        expected_identity,
                        client_id,
                        cimd_url,
                        quirk_profile,
                    } => {
                        let chosen_resource = resource
                            .clone()
                            .unwrap_or_else(|| url_str.to_string());
                        if !url_matches_resource(url_str, &chosen_resource) {
                            return Some(skipped_plan(
                                target_id,
                                original_id,
                                stripped_secret_keys,
                                false,
                                "HTTP server URL does not match --oauth-resource origin/path subtree"
                                    .into(),
                            ));
                        }
                        binding.issuer = Some(issuer.clone());
                        binding.resource = Some(chosen_resource);
                        binding.expected_identity = Some(expected_identity.clone());
                        AuthSpec::Oauth2 {
                            scopes: scopes.clone(),
                            client_id: client_id.clone(),
                            cimd_url: cimd_url.clone(),
                            quirk_profile: quirk_profile.clone(),
                        }
                    }
                };

                return Some(ImportedServerPlan {
                    id: target_id.to_string(),
                    original_id,
                    transport: Some(TransportSpec::Http {
                        url: url_str.to_string(),
                        header_refs: BTreeMap::new(),
                    }),
                    auth: Some(auth_spec),
                    expose: Some(options.expose),
                    providers_include: options.providers_include.clone(),
                    binding: Some(binding),
                    tools: Some(tools_spec),
                    stripped_secret_keys,
                    notices,
                    already_exists: false,
                    skipped_reason: None,
                });
            }
            Err(_) => {
                return Some(skipped_plan(
                    target_id,
                    original_id,
                    stripped_secret_keys,
                    false,
                    "URL violates HTTPS/loopback origin policy (value redacted)".into(),
                ));
            }
        }
    }

    // Stdio entry: OpenCode uses `command: [bin, arg1, ...]`; others use `command: str` + `args: [...]`
    let (raw_cmd, args): (String, Vec<String>) = if is_opencode
        && let Some(arr) = obj.get("command").and_then(Value::as_array)
    {
        let strs: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
        if strs.is_empty() {
            if explicitly_selected {
                return Some(skipped_plan(
                    target_id,
                    original_id,
                    stripped_secret_keys,
                    false,
                    "entry has an empty stdio command array".into(),
                ));
            }
            return None;
        }
        (strs[0].clone(), strs[1..].to_vec())
    } else {
        let Some(cmd_str) = obj.get("command").and_then(Value::as_str) else {
            if explicitly_selected {
                return Some(skipped_plan(
                    target_id,
                    original_id,
                    stripped_secret_keys,
                    false,
                    "entry has neither HTTP url nor stdio command".into(),
                ));
            }
            return None;
        };
        let args_vec = obj
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(ToString::to_string)
                    .collect()
            })
            .unwrap_or_default();
        (cmd_str.to_string(), args_vec)
    };

    if is_already_mcpgear_proxy(&raw_cmd, &args) {
        if explicitly_selected {
            return Some(skipped_plan(
                target_id,
                original_id,
                stripped_secret_keys,
                true,
                "already managed by mcpgear proxy".into(),
            ));
        }
        return None;
    }

    if matches!(options.auth, ImportAuthConfig::Oauth2 { .. }) {
        return Some(skipped_plan(
            target_id,
            original_id,
            stripped_secret_keys,
            false,
            "--auth oauth2 is only supported for HTTP servers".into(),
        ));
    }

    // Scan EVERY stdio argument for embedded secrets BEFORE accepting!
    let mut prev_cred = false;
    for (idx, a) in args.iter().enumerate() {
        let (secret_reason, next_cred) = detect_secret_in_arg(a, prev_cred);
        if let Some(reason) = secret_reason {
            return Some(skipped_plan(
                target_id,
                original_id,
                stripped_secret_keys,
                false,
                format!("arg[{idx}] {reason}"),
            ));
        }
        prev_cred = next_cred;
    }

    match resolve_absolute_executable(&raw_cmd) {
        Ok(abs_cmd) => {
            let mut binding = empty_binding(options.default_class);
            binding.command = Some(abs_cmd.clone());
            binding.argv = Some(args.clone());
            Some(ImportedServerPlan {
                id: target_id.to_string(),
                original_id,
                transport: Some(TransportSpec::Stdio {
                    command: abs_cmd,
                    args,
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateful,
                }),
                auth: Some(AuthSpec::None),
                expose: Some(options.expose),
                providers_include: options.providers_include.clone(),
                binding: Some(binding),
                tools: Some(tools_spec),
                stripped_secret_keys,
                notices,
                already_exists: false,
                skipped_reason: None,
            })
        }
        Err(reason) => Some(skipped_plan(
            target_id,
            original_id,
            stripped_secret_keys,
            false,
            reason,
        )),
    }
}

fn empty_binding(class: CredentialClass) -> ServerBinding {
    ServerBinding {
        repo: None,
        credential_class: class,
        canonical_origin: None,
        resource: None,
        issuer: None,
        expected_identity: None,
        allowed_secret_refs: BTreeSet::new(),
        allowed_env_refs: BTreeMap::new(),
        command: None,
        argv: None,
        command_sha256: None,
        remote_server: None,
    }
}

/// Computes a stable SHA-256 digest of eligible import plans for human-presence approval binding.
pub fn compute_import_plan_digest(plans: &[ImportedServerPlan]) -> String {
    let eligible: Vec<&ImportedServerPlan> = plans
        .iter()
        .filter(|p| p.skipped_reason.is_none() && !p.already_exists)
        .collect();
    let bytes = serde_json::to_vec(&eligible).unwrap_or_default();
    sha256_bytes(&bytes)
}

/// Parses an existing provider config into a zero-secret-copy import plan using default options.
pub fn plan_import_from_file(
    agent: AgentKind,
    source_path: &Path,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
    default_class: CredentialClass,
) -> Result<Vec<ImportedServerPlan>, String> {
    let opts = ImportOptions {
        default_class,
        ..ImportOptions::default()
    };
    plan_import_from_file_with_options(
        agent,
        source_path,
        existing_catalog,
        existing_machine,
        &opts,
    )
    .map(|r| r.plans)
}

/// Parses an existing provider config into a zero-secret-copy import plan with optional
/// `--only` selection, `--normalize-ids`, `--auth oauth2`, `--expose`, and `--provider` scoping.
/// Parse errors are intentionally redacted to avoid echoing lines containing literal secrets.
pub fn plan_import_from_file_with_options(
    agent: AgentKind,
    source_path: &Path,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
    options: &ImportOptions,
) -> Result<ImportPlanResult, String> {
    // Validate OAuth2 options up front (fail closed before reading/planning)
    let validated_options = match &options.auth {
        ImportAuthConfig::None => options.clone(),
        ImportAuthConfig::Oauth2 {
            issuer,
            resource,
            scopes,
            expected_identity,
            client_id,
            cimd_url,
            quirk_profile,
        } => {
            if options.only.len() != 1 {
                return Err(
                    "--auth oauth2 requires selecting exactly one HTTP server via --only <server-id> (prevents pinning one issuer to unrelated servers)"
                        .into(),
                );
            }
            let norm_issuer = validate_oauth_url(issuer, "--oauth-issuer")?;
            let norm_resource = match resource {
                Some(r) => Some(validate_oauth_url(r, "--oauth-resource")?),
                None => None,
            };
            let norm_identity = normalize_expected_identity(expected_identity)?;
            let client_opts =
                normalize_oauth_client_options(client_id, cimd_url, quirk_profile)?;
            let mut next = options.clone();
            next.auth = ImportAuthConfig::Oauth2 {
                issuer: norm_issuer,
                resource: norm_resource,
                scopes: scopes.clone(),
                expected_identity: norm_identity,
                client_id: client_opts.client_id,
                cimd_url: client_opts.cimd_url,
                quirk_profile: client_opts.quirk_profile,
            };
            next
        }
    };

    let raw = std::fs::read_to_string(source_path)
        .map_err(|e| format!("failed to read {}: {e}", source_path.display()))?;

    let mut entries: Vec<(String, serde_json::Map<String, Value>)> = Vec::new();
    let is_opencode = matches!(agent, AgentKind::OpenCode);
    match agent {
        AgentKind::Codex => {
            let doc: toml::Value = toml::from_str(&raw).map_err(|_| {
                format!(
                    "invalid TOML syntax in {} (parse detail redacted to prevent leaking secrets)",
                    source_path.display()
                )
            })?;
            if let Some(tbl) = doc.get("mcp_servers").and_then(toml::Value::as_table) {
                for (id, entry) in tbl {
                    let json_val = serde_json::to_value(entry)
                        .map_err(|_| format!("failed to normalize TOML entry '{id}'"))?;
                    if let Some(obj) = json_val.as_object() {
                        entries.push((id.clone(), obj.clone()));
                    }
                }
            }
        }
        AgentKind::OpenCode => {
            let doc: Value = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "invalid JSON in {} at line {}, col {}",
                    source_path.display(),
                    e.line(),
                    e.column()
                )
            })?;
            // Support both OpenCode V2 (`mcp.servers.<id>`) and V1 (`mcp.<id>`)
            let map_opt = doc
                .pointer("/mcp/servers")
                .and_then(Value::as_object)
                .or_else(|| doc.get("mcp").and_then(Value::as_object));
            if let Some(map) = map_opt {
                for (id, entry) in map {
                    if let Some(obj) = entry.as_object() {
                        entries.push((id.clone(), obj.clone()));
                    }
                }
            }
        }
        AgentKind::Claude
        | AgentKind::Antigravity
        | AgentKind::Cursor
        | AgentKind::GeminiCli
        | AgentKind::Windsurf => {
            let doc: Value = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "invalid JSON in {} at line {}, col {}",
                    source_path.display(),
                    e.line(),
                    e.column()
                )
            })?;
            if let Some(map) = doc.get("mcpServers").and_then(Value::as_object) {
                for (id, entry) in map {
                    if let Some(obj) = entry.as_object() {
                        entries.push((id.clone(), obj.clone()));
                    }
                }
            }
        }
    }

    // Resolve target IDs and detect intra-file normalization collisions BEFORE planning.
    let mut target_counts: BTreeMap<String, usize> = BTreeMap::new();
    let resolved_ids: Vec<(String, Option<String>)> = entries
        .iter()
        .map(|(raw_id, _)| {
            if !is_safe_server_id(raw_id)
                && validated_options.normalize_ids
                && let Some(norm) = normalize_server_id(raw_id)
            {
                *target_counts.entry(norm.clone()).or_insert(0) += 1;
                return (norm, Some(raw_id.clone()));
            }
            *target_counts.entry(raw_id.clone()).or_insert(0) += 1;
            (raw_id.clone(), None)
        })
        .collect();

    let mut matched_only: BTreeSet<String> = BTreeSet::new();
    let mut plans = Vec::new();
    for ((raw_id, obj), (target_id, original_id)) in entries.iter().zip(resolved_ids) {
        let explicitly_selected = if validated_options.only.is_empty() {
            false
        } else {
            let mut matched = false;
            if validated_options.only.contains(raw_id) {
                matched_only.insert(raw_id.clone());
                matched = true;
            }
            if validated_options.only.contains(&target_id) {
                matched_only.insert(target_id.clone());
                matched = true;
            }
            if !matched {
                continue;
            }
            true
        };

        // Fail closed on intra-file normalization collisions: any renamed entry whose target ID
        // appears more than once in the source config is skipped (never silently overwrites).
        let normalized_collision = original_id.is_some()
            && target_counts.get(&target_id).copied().unwrap_or(0) > 1;

        if let Some(plan) = plan_from_json_entry(
            raw_id,
            &target_id,
            original_id,
            normalized_collision,
            explicitly_selected,
            agent,
            obj,
            is_opencode,
            existing_catalog,
            existing_machine,
            &validated_options,
        ) {
            plans.push(plan);
        }
    }

    let missing_only: Vec<String> = validated_options
        .only
        .iter()
        .filter(|req| !matched_only.contains(*req))
        .map(|req| {
            if !validated_options.normalize_ids
                && let Some((orig, _)) = entries
                    .iter()
                    .find(|(raw, _)| normalize_server_id(raw).as_deref() == Some(req.as_str()))
            {
                return format!(
                    "{req} (found '{orig}'; re-run with --normalize-ids)"
                );
            }
            req.clone()
        })
        .collect();

    Ok(ImportPlanResult {
        plans,
        missing_only,
    })
}

/// Applies eligible (non-skipped) import plans into `mcpgear.yaml` and `machine.toml`
/// (re-reading fresh disk state to avoid clobbering concurrent edits during human approval,
/// writing `mcpgear.yaml` first so a failed write never strands an orphaned binding!).
fn partition_import_plans(
    plans: &[ImportedServerPlan],
) -> (Vec<ImportedServerPlan>, Vec<ImportedServerPlan>) {
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    for p in plans {
        if p.skipped_reason.is_some()
            || p.already_exists
            || p.transport.is_none()
            || p.binding.is_none()
        {
            skipped.push(p.clone());
        } else {
            imported.push(p.clone());
        }
    }
    (imported, skipped)
}

pub fn apply_import_plans(
    plans: &[ImportedServerPlan],
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    dry_run: bool,
) -> Result<(Vec<ImportedServerPlan>, Vec<ImportedServerPlan>, bool), String> {
    let (imported, skipped) = partition_import_plans(plans);
    if dry_run || imported.is_empty() {
        return Ok((imported, skipped, false));
    }

    let config_lock = lock_config_files(machine_toml_path)?;
    apply_import_plans_locked(plans, machine_toml_path, catalog_yaml_path, &config_lock)
}

/// Atomically applies non-skipped import plans to `mcpgear.yaml` and `machine.toml` while the
/// caller already holds [`lock_config_files`].
pub fn apply_import_plans_locked(
    plans: &[ImportedServerPlan],
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    _config_lock: &std::fs::File,
) -> Result<(Vec<ImportedServerPlan>, Vec<ImportedServerPlan>, bool), String> {
    let (imported, mut skipped) = partition_import_plans(plans);
    if imported.is_empty() {
        return Ok((imported, skipped, false));
    }

    // Re-read fresh disk state AFTER approval & lock acquisition so concurrent edits are never dropped!
    let raw_toml = std::fs::read_to_string(machine_toml_path)
        .map_err(|e| format!("failed to read {}: {e}", machine_toml_path.display()))?;
    let mut doc: toml_edit::DocumentMut = raw_toml
        .parse()
        .map_err(|_| format!("failed to parse {}", machine_toml_path.display()))?;
    let mut next_catalog: CatalogConfig = load_yaml(catalog_yaml_path)
        .map_err(|e| format!("failed to reload {}: {e}", catalog_yaml_path.display()))?;

    if !doc.contains_key("bindings") {
        let mut t = toml_edit::Table::new();
        t.set_implicit(true);
        doc["bindings"] = toml_edit::Item::Table(t);
    }
    let bindings_tbl = doc["bindings"]
        .as_table_mut()
        .ok_or_else(|| "machine.toml [bindings] is not a table".to_string())?;

    let mut actually_imported = Vec::new();
    for p in imported {
        if next_catalog.servers.contains_key(&p.id) || bindings_tbl.contains_key(&p.id) {
            skipped.push(skipped_plan(
                &p.id,
                p.original_id.clone(),
                p.stripped_secret_keys,
                true,
                "added concurrently before apply".into(),
            ));
            continue;
        }
        let binding = p.binding.as_ref().expect("checked");
        let transport = p.transport.as_ref().expect("checked");

        let mut bt = toml_edit::Table::new();
        let class_str = match binding.credential_class {
            CredentialClass::Public => "public",
            CredentialClass::Dev => "dev",
            CredentialClass::Personal => "personal",
            CredentialClass::Prod => "prod",
        };
        bt["credential_class"] = toml_edit::value(class_str);
        if let Some(repo) = &binding.repo {
            let mut pin = toml_edit::Table::new();
            pin["root"] = toml_edit::value(repo.root.to_str().ok_or("invalid repository path")?);
            pin["identity"] = toml_edit::value(repo.identity.as_str());
            bt["repo"] = toml_edit::Item::Table(pin);
        }
        if let Some(origin) = &binding.canonical_origin {
            bt["canonical_origin"] = toml_edit::value(origin.as_str());
        }
        if let Some(res) = &binding.resource {
            bt["resource"] = toml_edit::value(res.as_str());
        }
        if let Some(issuer) = &binding.issuer {
            bt["issuer"] = toml_edit::value(issuer.as_str());
        }
        if let Some(eid) = &binding.expected_identity {
            let mut eid_tbl = toml_edit::Table::new();
            if let Some(a) = &eid.account_id {
                eid_tbl["account_id"] = toml_edit::value(a.as_str());
            }
            if let Some(t) = &eid.tenant_id {
                eid_tbl["tenant_id"] = toml_edit::value(t.as_str());
            }
            if let Some(d) = &eid.email_domain {
                eid_tbl["email_domain"] = toml_edit::value(d.as_str());
            }
            if let Some(op) = &eid.opaque_grant_server {
                eid_tbl["opaque_grant_server"] = toml_edit::value(op.as_str());
            }
            if !eid_tbl.is_empty() {
                bt["expected_identity"] = toml_edit::Item::Table(eid_tbl);
            }
        }
        if let Some(cmd) = &binding.command {
            bt["command"] = toml_edit::value(cmd.as_str());
        }
        if let Some(argv) = &binding.argv {
            let mut arr = toml_edit::Array::new();
            for a in argv {
                arr.push(a.as_str());
            }
            bt["argv"] = toml_edit::value(arr);
        }
        bindings_tbl.insert(&p.id, toml_edit::Item::Table(bt));

        next_catalog.servers.insert(
            p.id.clone(),
            ServerSpec {
                repo_only: binding.repo.is_some(),
                description: format!("Imported MCP server '{}'", p.id),
                transport: transport.clone(),
                auth: p.auth.clone().unwrap_or(AuthSpec::None),
                credential_class: Some(binding.credential_class),
                expose: Some(p.expose.unwrap_or(ExposeMode::Native)),
                proxy: None,
                providers: ProviderFilter {
                    include: p.providers_include.clone(),
                    exclude: Vec::new(),
                },
                tools: p.tools.clone().unwrap_or_default(),
                catalog_integrity: None,
                idle_timeout_secs: None,
            },
        );
        actually_imported.push(p);
    }

    if actually_imported.is_empty() {
        return Ok((actually_imported, skipped, false));
    }

    let yaml_out = serde_yaml::to_string(&next_catalog)
        .map_err(|e| format!("failed to serialize mcpgear.yaml: {e}"))?;
    let toml_out = doc.to_string();
    // Snapshot prior mcpgear.yaml strictly before writing; surface rollback errors explicitly!
    let prev_yaml = std::fs::read(catalog_yaml_path)
        .map_err(|e| format!("failed to snapshot {} before write: {e}", catalog_yaml_path.display()))?;
    atomic_write_preserving_symlink(catalog_yaml_path, yaml_out.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", catalog_yaml_path.display()))?;
    if let Err(e) = atomic_write_preserving_symlink(machine_toml_path, toml_out.as_bytes()) {
        if let Err(rb_err) = atomic_write_preserving_symlink(catalog_yaml_path, &prev_yaml) {
            return Err(format!(
                "failed to write {}: {e}; AND rollback of {} failed: {rb_err} (manual recovery required)",
                machine_toml_path.display(),
                catalog_yaml_path.display()
            ));
        }
        return Err(format!("failed to write {}: {e}", machine_toml_path.display()));
    }

    Ok((actually_imported, skipped, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_claude_and_codex_without_ever_copying_literal_secrets() {
        let tmp = tempfile::tempdir().unwrap();
        let claude_path = tmp.path().join("claude.json");
        std::fs::write(
            &claude_path,
            r#"{
              "mcpServers": {
                "existing-demo": {
                  "command": "/usr/bin/python3",
                  "args": ["-c", "print(1)"],
                  "env": {
                    "SECRET_API_KEY": "sk_live_MUST_NEVER_BE_COPIED_999"
                  }
                },
                "already-proxied": {
                  "command": "/Users/test/.local/bin/mcpgear",
                  "args": ["proxy", "foo"]
                },
                "remote-dev": {
                  "url": "https://mcp.example.com/mcp",
                  "headers": {
                    "Authorization": "Bearer super_secret_header_value_888"
                  }
                },
                "secret-in-arg": {
                  "command": "/usr/bin/python3",
                  "args": ["--api-key=sk_live_ARG_SECRET_777"]
                },
                "secret-in-db-url": {
                  "command": "/usr/bin/python3",
                  "args": ["postgresql://admin:db_secret_pw_666@db.local/app"]
                },
                "secret-in-query": {
                  "url": "https://mcp.example.com/mcp?api_key=query_secret_555"
                },
                "secret-in-userinfo": {
                  "url": "https://user:userinfo_secret_444@mcp.example.com/mcp"
                },
                "disabled-srv": {
                  "disabled": true,
                  "command": "/usr/bin/python3",
                  "args": ["-V"]
                }
              }
            }"#,
        )
        .unwrap();

        let machine_path = tmp.path().join("machine.toml");
        std::fs::write(
            &machine_path,
            "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n",
        )
        .unwrap();
        let catalog_path = tmp.path().join("mcpgear.yaml");
        let existing_catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(
            &catalog_path,
            serde_yaml::to_string(&existing_catalog).unwrap(),
        )
        .unwrap();
        let existing_machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();

        let plans = plan_import_from_file(
            AgentKind::Claude,
            &claude_path,
            &existing_catalog,
            &existing_machine,
            CredentialClass::Personal,
        )
        .unwrap();

        // Serialize plans to JSON and verify ZERO secret values appear anywhere (even in skipped entries!)
        let plans_json = serde_json::to_string(&plans).unwrap();
        for secret in [
            "sk_live_MUST_NEVER_BE_COPIED_999",
            "super_secret_header_value_888",
            "sk_live_ARG_SECRET_777",
            "db_secret_pw_666",
            "query_secret_555",
            "userinfo_secret_444",
        ] {
            assert!(!plans_json.contains(secret), "secret leaked in plans JSON: {secret}");
        }

        let (imported, skipped, wrote) =
            apply_import_plans(&plans, &machine_path, &catalog_path, false).unwrap();
        assert!(wrote);
        assert_eq!(imported.len(), 2);
        assert_eq!(skipped.len(), 5);
        assert!(skipped.iter().any(|s| s.id == "disabled-srv"));
        assert!(skipped.iter().any(|s| s.id == "secret-in-arg"));
        assert!(skipped.iter().any(|s| s.id == "secret-in-db-url"));
        assert!(skipped.iter().any(|s| s.id == "secret-in-query"));
        assert!(skipped.iter().any(|s| s.id == "secret-in-userinfo"));

        let mt = std::fs::read_to_string(&machine_path).unwrap();
        let cy = std::fs::read_to_string(&catalog_path).unwrap();
        for secret in [
            "sk_live_MUST_NEVER_BE_COPIED_999",
            "super_secret_header_value_888",
            "sk_live_ARG_SECRET_777",
            "db_secret_pw_666",
            "query_secret_555",
            "userinfo_secret_444",
        ] {
            assert!(!mt.contains(secret));
            assert!(!cy.contains(secret));
        }

        // Verify Codex disabled server + enabled_tools/disabled_tools + bearer_token_env_var
        let codex_path = tmp.path().join("codex.toml");
        std::fs::write(
            &codex_path,
            r#"
[mcp_servers.codex-active]
url = "https://mcp.codex.example/mcp"
bearer_token_env_var = "CODEX_SECRET_VAR"
enabled_tools = ["read_only"]
disabled_tools = ["drop_db"]

[mcp_servers.codex-off]
enabled = false
url = "https://mcp.codex.example/off"
"#,
        )
        .unwrap();
        let codex_plans = plan_import_from_file(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            CredentialClass::Dev,
        )
        .unwrap();
        let active = codex_plans.iter().find(|p| p.id == "codex-active").unwrap();
        assert!(active.skipped_reason.is_none());
        assert_eq!(active.stripped_secret_keys, vec!["CODEX_SECRET_VAR"]);
        assert!(active.tools.as_ref().unwrap().allow.contains("read_only"));
        assert!(active.tools.as_ref().unwrap().deny.contains("drop_db"));
        let off = codex_plans.iter().find(|p| p.id == "codex-off").unwrap();
        assert!(off.skipped_reason.is_some());

        // Malformed Codex TOML MUST NOT echo secret lines in error!
        let bad_codex = tmp.path().join("bad_codex.toml");
        std::fs::write(&bad_codex, "API_KEY = sk_live_BROKEN_TOML_SECRET_333 [").unwrap();
        let err = plan_import_from_file(
            AgentKind::Codex,
            &bad_codex,
            &existing_catalog,
            &existing_machine,
            CredentialClass::Dev,
        )
        .unwrap_err();
        assert!(!err.contains("sk_live_BROKEN_TOML_SECRET_333"));
    }

    #[test]
    fn normalize_server_id_handles_camel_snake_and_rejects_unsafe() {
        assert_eq!(
            normalize_server_id("openaiDeveloperDocs").as_deref(),
            Some("openai-developer-docs")
        );
        assert_eq!(normalize_server_id("node_repl").as_deref(), Some("node-repl"));
        assert_eq!(
            normalize_server_id("HTTPServer_v2").as_deref(),
            Some("http-server-v2")
        );
        assert_eq!(normalize_server_id("already-ok-1").as_deref(), Some("already-ok-1"));
        assert!(normalize_server_id("../escape").is_none());
        assert!(normalize_server_id("user@host").is_none());
        assert!(normalize_server_id("123-starts-with-digit").is_none());
        assert!(normalize_server_id("").is_none());
    }

    #[test]
    fn import_only_normalize_collision_oauth2_and_policy_validation() {
        let tmp = tempfile::tempdir().unwrap();
        let codex_path = tmp.path().join("codex.toml");
        std::fs::write(
            &codex_path,
            r#"
[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"

[mcp_servers.openaiDeveloperDocs]
url = "https://developers.openai.com/mcp"

[mcp_servers.node_repl]
command = "/usr/bin/python3"
args = ["-V"]

[mcp_servers.dup_srv]
url = "https://dup1.example.com/mcp"

[mcp_servers.dupSrv]
url = "https://dup2.example.com/mcp"
"#,
        )
        .unwrap();

        let machine_path = tmp.path().join("machine.toml");
        std::fs::write(
            &machine_path,
            "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n",
        )
        .unwrap();
        let catalog_path = tmp.path().join("mcpgear.yaml");
        let existing_catalog = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(
            &catalog_path,
            serde_yaml::to_string(&existing_catalog).unwrap(),
        )
        .unwrap();
        let existing_machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();

        // 1. Without --normalize-ids, openaiDeveloperDocs skip message suggests the normalized slug
        let raw_res = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["openaiDeveloperDocs".to_string()]),
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(raw_res.missing_only.is_empty());
        assert_eq!(raw_res.plans.len(), 1);
        assert!(
            raw_res.plans[0]
                .skipped_reason
                .as_deref()
                .unwrap()
                .contains("openai-developer-docs")
        );

        // 2. Missing --only reports missing_only so CLI fails closed
        let miss_res = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["does-not-exist".to_string()]),
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(miss_res.missing_only, vec!["does-not-exist"]);

        // 3. Intra-file collision (`dup_srv` + `dupSrv` -> `dup-srv`) fails closed
        let col_res = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["dup-srv".to_string()]),
                normalize_ids: true,
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert_eq!(col_res.plans.len(), 2);
        assert!(col_res.plans.iter().all(|p| {
            p.skipped_reason
                .as_deref()
                .is_some_and(|r| r.contains("collides"))
        }));

        // 4. --only + --normalize-ids + --expose folder + --provider codex imports cleanly
        let norm_res = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Public,
                only: BTreeSet::from(["openaiDeveloperDocs".to_string()]),
                normalize_ids: true,
                expose: ExposeMode::Folder,
                providers_include: vec![AgentKind::Codex],
                auth: ImportAuthConfig::None,
            },
        )
        .unwrap();
        assert!(norm_res.missing_only.is_empty());
        assert_eq!(norm_res.plans.len(), 1);
        assert_eq!(norm_res.plans[0].id, "openai-developer-docs");
        assert_eq!(
            norm_res.plans[0].original_id.as_deref(),
            Some("openaiDeveloperDocs")
        );
        let (imp1, _sk1, wrote1) =
            apply_import_plans(&norm_res.plans, &machine_path, &catalog_path, false).unwrap();
        assert!(wrote1);
        assert_eq!(imp1.len(), 1);

        // 5. --auth oauth2 requires non-empty identity and pins issuer/resource/expected_identity that PASS policy!
        let bad_oauth = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["linear".to_string()]),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.linear.app".into(),
                    resource: None,
                    scopes: vec![],
                    expected_identity: ExpectedIdentity::default(),
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
                ..ImportOptions::default()
            },
        );
        assert!(bad_oauth.is_err());

        // --auth oauth2 on stdio server skips cleanly
        let stdio_oauth = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &existing_catalog,
            &existing_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["node_repl".to_string()]),
                normalize_ids: true,
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://auth.example.com".into(),
                    resource: None,
                    scopes: vec![],
                    expected_identity: ExpectedIdentity {
                        email_domain: Some("example.com".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
                ..ImportOptions::default()
            },
        )
        .unwrap();
        assert!(
            stdio_oauth.plans[0]
                .skipped_reason
                .as_deref()
                .unwrap()
                .contains("only supported for HTTP")
        );

        let cur_catalog: CatalogConfig = load_yaml(&catalog_path).unwrap();
        let cur_machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();
        let oauth_res = plan_import_from_file_with_options(
            AgentKind::Codex,
            &codex_path,
            &cur_catalog,
            &cur_machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                only: BTreeSet::from(["linear".to_string()]),
                expose: ExposeMode::Native,
                providers_include: vec![AgentKind::Claude, AgentKind::Codex],
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.linear.app".into(),
                    resource: None,
                    scopes: vec!["read".into()],
                    expected_identity: ExpectedIdentity {
                        email_domain: Some("permissionlabs.dev".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
                ..ImportOptions::default()
            },
        )
        .unwrap();
        let (imp2, _sk2, wrote2) =
            apply_import_plans(&oauth_res.plans, &machine_path, &catalog_path, false).unwrap();
        assert!(wrote2);
        assert_eq!(imp2.len(), 1);

        // Reload and verify BOTH imported servers pass full policy + binding validation!
        let final_catalog: CatalogConfig = load_yaml(&catalog_path).unwrap();
        let final_machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();
        let resolved = mcpgear_core::policy::resolve_effective_servers(
            &final_machine,
            &final_catalog,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &LocalOverride::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved["openai-developer-docs"].status,
            mcpgear_core::policy::ServerPolicyStatus::Allowed
        );
        assert_eq!(
            resolved["openai-developer-docs"].expose,
            ExposeMode::Folder
        );
        assert_eq!(
            resolved["openai-developer-docs"].providers,
            BTreeSet::from([AgentKind::Codex])
        );
        assert_eq!(
            resolved["linear"].status,
            mcpgear_core::policy::ServerPolicyStatus::Allowed
        );
        assert!(matches!(resolved["linear"].auth, AuthSpec::Oauth2 { .. }));
        assert_eq!(
            resolved["linear"].providers,
            BTreeSet::from([AgentKind::Claude, AgentKind::Codex])
        );

        // 6. Verify dot-segment URL resource traversal is blocked and stdio URL query secrets are skipped
        assert!(!url_matches_resource(
            "https://mcp.example.com/mcp/../other",
            "https://mcp.example.com/mcp"
        ));
        assert!(url_matches_resource(
            "https://mcp.example.com/mcp/v1",
            "https://mcp.example.com/mcp"
        ));
        let (stdio_q_reason, _) =
            detect_secret_in_arg("https://mcp.example.com/mcp?apiKey=secret123", false);
        assert!(stdio_q_reason.is_some());
    }

    #[test]
    fn add_and_remove_server_enforces_bindings_policy_and_secret_scan() {
        let tmp = tempfile::tempdir().unwrap();
        let machine_path = tmp.path().join("machine.toml");
        std::fs::write(
            &machine_path,
            "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n",
        )
        .unwrap();
        let catalog_path = tmp.path().join("mcpgear.yaml");
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&catalog_path, serde_yaml::to_string(&empty_cat).unwrap()).unwrap();
        let machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();

        // 1. Secret in stdio args is rejected before planning
        let bad_stdio = plan_add_server(
            &AddServerInput {
                id: "bad-srv".into(),
                transport: AddTransportInput::Stdio {
                    command: "/usr/bin/python3".into(),
                    args: vec!["--api-key=sk_live_NEVER_ADD_123456".into()],
                },
                credential_class: CredentialClass::Public,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::None,
            },
            &empty_cat,
            &machine,
        );
        assert!(bad_stdio.is_err());

        // 2. OAuth2 HTTP server with server-scoped opaque_grant_server passes policy validation
        let oauth_plan = plan_add_server(
            &AddServerInput {
                id: "notion".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.notion.com/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.notion.com".into(),
                    resource: Some("https://mcp.notion.com/mcp".into()),
                    scopes: Vec::new(),
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("notion".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: None,
                    quirk_profile: None,
                },
            },
            &empty_cat,
            &machine,
        )
        .unwrap();
        let (added, _, wrote) =
            apply_import_plans(&[oauth_plan], &machine_path, &catalog_path, false).unwrap();
        assert!(wrote);
        assert_eq!(added.len(), 1);

        let cat1: CatalogConfig = load_yaml(&catalog_path).unwrap();
        let m1: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();
        let resolved = mcpgear_core::policy::resolve_effective_servers(
            &m1,
            &cat1,
            &BTreeMap::new(),
            &MachineGitOverlay::default(),
            &LocalOverride::default(),
            None,
        )
        .unwrap();
        assert_eq!(
            resolved["notion"].status,
            mcpgear_core::policy::ServerPolicyStatus::Allowed
        );

        // 3. Removing server cleans both mcpgear.yaml and machine.toml [bindings]
        let dry = remove_server_from_configs("notion", &machine_path, &catalog_path, true).unwrap();
        assert!(!dry.wrote);
        assert!(dry.removed_from_catalog && dry.removed_from_bindings);

        let rem =
            remove_server_from_configs("notion", &machine_path, &catalog_path, false).unwrap();
        assert!(rem.wrote);
        assert!(rem.removed_from_catalog && rem.removed_from_bindings);

        let cat2: CatalogConfig = load_yaml(&catalog_path).unwrap();
        let m2: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();
        assert!(!cat2.servers.contains_key("notion"));
        assert!(!m2.bindings.contains_key("notion"));

        // Removing again fails closed
        assert!(remove_server_from_configs("notion", &machine_path, &catalog_path, false).is_err());

        // 4. OAuth2 client_id / cimd_url / quirk_profile propagation and validation
        let cimd_plan = plan_add_server(
            &AddServerInput {
                id: "expo-work".into(),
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
                        opaque_grant_server: Some("expo-work".into()),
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
        assert!(matches!(
            cimd_plan.auth,
            Some(AuthSpec::Oauth2 {
                client_id: None,
                cimd_url: Some(ref u),
                quirk_profile: Some(ref q),
                ..
            }) if u == "https://mcpgear.dev/oauth/client.json" && q == "expo"
        ));

        let both_err = plan_add_server(
            &AddServerInput {
                id: "rc".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.revenuecat.ai/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.revenuecat.ai".into(),
                    resource: None,
                    scopes: vec![],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("rc".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: Some("cid-1".into()),
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: None,
                },
            },
            &empty_cat,
            &machine,
        );
        assert!(both_err.is_err());

        let bad_cimd_err = plan_add_server(
            &AddServerInput {
                id: "rc".into(),
                transport: AddTransportInput::Http {
                    url: "https://mcp.revenuecat.ai/mcp".into(),
                },
                credential_class: CredentialClass::Personal,
                expose: ExposeMode::Native,
                providers_include: Vec::new(),
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.revenuecat.ai".into(),
                    resource: None,
                    scopes: vec![],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("rc".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("http://127.0.0.1/client.json".into()),
                    quirk_profile: None,
                },
            },
            &empty_cat,
            &machine,
        );
        assert!(bad_cimd_err.is_err());
    }

    #[test]
    fn golden_import_oauth_fixture_and_locked_config_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let src_path = tmp.path().join("import_oauth_source_v1.json");
        std::fs::write(
            &src_path,
            include_str!("../../../tests/fixtures/import_oauth_source_v1.json"),
        )
        .unwrap();

        let machine_path = tmp.path().join("machine.toml");
        std::fs::write(
            &machine_path,
            "schema_version = 1\nmachine_id = \"mac\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\", \"dev\", \"personal\"]\n",
        )
        .unwrap();
        let catalog_path = tmp.path().join("mcpgear.yaml");
        let empty_cat = CatalogConfig {
            api_version: "mcpgear/v1alpha1".into(),
            defaults: CatalogDefaults::default(),
            servers: BTreeMap::new(),
        };
        std::fs::write(&catalog_path, serde_yaml::to_string(&empty_cat).unwrap()).unwrap();
        let machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();

        let plan_res = plan_import_from_file_with_options(
            AgentKind::Claude,
            &src_path,
            &empty_cat,
            &machine,
            &ImportOptions {
                default_class: CredentialClass::Personal,
                normalize_ids: true,
                only: BTreeSet::from(["expo-docs".to_string()]),
                expose: ExposeMode::Native,
                providers_include: vec![AgentKind::Claude],
                auth: ImportAuthConfig::Oauth2 {
                    issuer: "https://mcp.expo.dev".into(),
                    resource: Some("https://mcp.expo.dev/mcp".into()),
                    scopes: vec!["mcp:access".into()],
                    expected_identity: ExpectedIdentity {
                        opaque_grant_server: Some("expo-docs".into()),
                        ..ExpectedIdentity::default()
                    },
                    client_id: None,
                    cimd_url: Some("https://mcpgear.dev/oauth/client.json".into()),
                    quirk_profile: Some("expo".into()),
                },
            },
        )
        .unwrap();
        assert!(plan_res.missing_only.is_empty());
        assert_eq!(plan_res.plans.len(), 1);
        assert_eq!(plan_res.plans[0].id, "expo-docs");
        assert_eq!(plan_res.plans[0].original_id.as_deref(), Some("expoDocs"));

        let lock = lock_config_files(&machine_path).unwrap();
        let (added, skipped, wrote) =
            apply_import_plans_locked(&plan_res.plans, &machine_path, &catalog_path, &lock)
                .unwrap();
        assert!(wrote);
        assert_eq!(added.len(), 1);
        assert!(skipped.is_empty());

        let persisted_cat: CatalogConfig = load_yaml(&catalog_path).unwrap();
        assert!(matches!(
            persisted_cat.servers.get("expo-docs").map(|s| &s.auth),
            Some(AuthSpec::Oauth2 {
                client_id: None,
                cimd_url: Some(u),
                quirk_profile: Some(q),
                ..
            }) if u == "https://mcpgear.dev/oauth/client.json" && q == "expo"
        ));
        let persisted_machine: MachineConfig =
            toml::from_str(&std::fs::read_to_string(&machine_path).unwrap()).unwrap();
        assert!(persisted_machine.bindings.contains_key("expo-docs"));

        let rem =
            remove_server_from_configs_locked("expo-docs", &machine_path, &catalog_path, &lock)
                .unwrap();
        assert!(rem.wrote);
        assert!(rem.removed_from_catalog);
        assert!(rem.removed_from_bindings);
        drop(lock);

        let after_cat: CatalogConfig = load_yaml(&catalog_path).unwrap();
        assert!(!after_cat.servers.contains_key("expo-docs"));
    }
}
