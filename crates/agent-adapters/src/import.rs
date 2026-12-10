//! Safe, zero-secret-copy migration importer (`mcpgear import --from <agent>`).
//!
//! Reads an existing Claude Code, Codex CLI, Antigravity, Cursor, Gemini CLI, OpenCode, or
//! Windsurf configuration and plans clean `mcpgear.yaml` server entries + `machine.toml`
//! mandatory local bindings WITHOUT ever copying literal secrets from env, headers, CLI args,
//! URL query/fragment/userinfo, or parse-error snippets!

use mcpgear_core::config::*;
use mcpgear_core::merge::{atomic_write_preserving_symlink, sha256_bytes};
use mcpgear_core::policy::{is_safe_server_id, is_safe_tool_name, parse_canonical_origin};
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct ImportedServerPlan {
    pub id: String,
    /// Present ONLY for eligible (non-skipped) plans so rejected URLs/args NEVER leak in JSON output!
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport: Option<TransportSpec>,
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

    // 2. Embedded URL userinfo (`scheme://user:pass@host`)
    if let Some(scheme_pos) = arg.find("://") {
        let after = &arg[scheme_pos + 3..];
        let authority = after.split('/').next().unwrap_or(after);
        if authority.contains('@') {
            return (
                Some("skipped: URL with embedded userinfo detected in stdio args".into()),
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
    stripped_secret_keys: Vec<String>,
    already_exists: bool,
    reason: String,
) -> ImportedServerPlan {
    ImportedServerPlan {
        id: id.to_string(),
        transport: None,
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

fn plan_from_json_entry(
    id: &str,
    obj: &serde_json::Map<String, Value>,
    is_opencode: bool,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
    default_class: CredentialClass,
) -> Option<ImportedServerPlan> {
    let already_exists =
        existing_catalog.servers.contains_key(id) || existing_machine.bindings.contains_key(id);

    if !is_safe_server_id(id) {
        return Some(skipped_plan(
            id,
            Vec::new(),
            already_exists,
            "server ID contains unsupported characters for mcpgear".into(),
        ));
    }

    // Respect disabled entries in Codex (`enabled = false`), OpenCode (`enabled = false`),
    // and Antigravity/Cursor (`disabled = true`) — NEVER silently reactivate disabled servers!
    if obj.get("enabled").and_then(Value::as_bool) == Some(false)
        || obj.get("disabled").and_then(Value::as_bool) == Some(true)
    {
        return Some(skipped_plan(
            id,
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
            id,
            stripped_secret_keys,
            true,
            "already exists in mcpgear.yaml or machine.toml".into(),
        ));
    }

    if !existing_machine
        .max_credential_classes
        .contains(&default_class)
    {
        return Some(skipped_plan(
            id,
            stripped_secret_keys,
            false,
            format!(
                "credential_class '{default_class:?}' exceeds machine.toml max_credential_classes"
            ),
        ));
    }

    let mut notices = Vec::new();
    if obj.get("cwd").and_then(Value::as_str).is_some() {
        notices.push("source 'cwd' field is not carried over by mcpgear stdio bindings".into());
    }
    if obj.get("type").and_then(Value::as_str) == Some("sse") {
        notices.push("source used legacy SSE transport; verify Streamable HTTP support".into());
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
                id,
                stripped_secret_keys,
                false,
                "invalid HTTP URL syntax (value redacted)".into(),
            ));
        };
        if !parsed_url.username().is_empty() || parsed_url.password().is_some() {
            return Some(skipped_plan(
                id,
                stripped_secret_keys,
                false,
                "URL contains embedded userinfo credentials (skipped; value redacted)".into(),
            ));
        }
        if parsed_url.query().is_some() || parsed_url.fragment().is_some() {
            return Some(skipped_plan(
                id,
                stripped_secret_keys,
                false,
                "URL contains query string or fragment that may carry credentials (skipped; value redacted)".into(),
            ));
        }
        match parse_canonical_origin(url_str) {
            Ok((scheme, host, port)) => {
                let origin = format!("{scheme}://{host}:{port}");
                let mut binding = empty_binding(default_class);
                binding.canonical_origin = Some(origin);
                if parsed_url.path().len() > 1 && parsed_url.path() != "/mcp" {
                    notices.push(
                        "verify URL path contains no embedded API token before committing mcpgear.yaml"
                            .into(),
                    );
                }
                return Some(ImportedServerPlan {
                    id: id.to_string(),
                    transport: Some(TransportSpec::Http {
                        url: url_str.to_string(),
                        header_refs: BTreeMap::new(),
                    }),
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
                    id,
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
            return None;
        }
        (strs[0].clone(), strs[1..].to_vec())
    } else {
        let cmd_str = obj.get("command").and_then(Value::as_str)?;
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
        return None;
    }

    // Scan EVERY stdio argument for embedded secrets BEFORE accepting!
    let mut prev_cred = false;
    for (idx, a) in args.iter().enumerate() {
        let (secret_reason, next_cred) = detect_secret_in_arg(a, prev_cred);
        if let Some(reason) = secret_reason {
            return Some(skipped_plan(
                id,
                stripped_secret_keys,
                false,
                format!("arg[{idx}] {reason}"),
            ));
        }
        prev_cred = next_cred;
    }

    match resolve_absolute_executable(&raw_cmd) {
        Ok(abs_cmd) => {
            let mut binding = empty_binding(default_class);
            binding.command = Some(abs_cmd.clone());
            binding.argv = Some(args.clone());
            Some(ImportedServerPlan {
                id: id.to_string(),
                transport: Some(TransportSpec::Stdio {
                    command: abs_cmd,
                    args,
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateful,
                }),
                binding: Some(binding),
                tools: Some(tools_spec),
                stripped_secret_keys,
                notices,
                already_exists: false,
                skipped_reason: None,
            })
        }
        Err(reason) => Some(skipped_plan(id, stripped_secret_keys, false, reason)),
    }
}

fn empty_binding(class: CredentialClass) -> ServerBinding {
    ServerBinding {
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

/// Parses an existing provider config into a zero-secret-copy import plan.
/// Parse errors are intentionally redacted to avoid echoing lines containing literal secrets.
pub fn plan_import_from_file(
    agent: AgentKind,
    source_path: &Path,
    existing_catalog: &CatalogConfig,
    existing_machine: &MachineConfig,
    default_class: CredentialClass,
) -> Result<Vec<ImportedServerPlan>, String> {
    let raw = std::fs::read_to_string(source_path)
        .map_err(|e| format!("failed to read {}: {e}", source_path.display()))?;

    let mut plans = Vec::new();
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
                    if let Some(obj) = json_val.as_object()
                        && let Some(plan) = plan_from_json_entry(
                            id,
                            obj,
                            false,
                            existing_catalog,
                            existing_machine,
                            default_class,
                        )
                    {
                        plans.push(plan);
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
                    if let Some(obj) = entry.as_object()
                        && let Some(plan) = plan_from_json_entry(
                            id,
                            obj,
                            true,
                            existing_catalog,
                            existing_machine,
                            default_class,
                        )
                    {
                        plans.push(plan);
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
                    if let Some(obj) = entry.as_object()
                        && let Some(plan) = plan_from_json_entry(
                            id,
                            obj,
                            false,
                            existing_catalog,
                            existing_machine,
                            default_class,
                        )
                    {
                        plans.push(plan);
                    }
                }
            }
        }
    }
    Ok(plans)
}

/// Applies eligible (non-skipped) import plans into `mcpgear.yaml` and `machine.toml`
/// (re-reading fresh disk state to avoid clobbering concurrent edits during human approval,
/// writing `mcpgear.yaml` first so a failed write never strands an orphaned binding!).
pub fn apply_import_plans(
    plans: &[ImportedServerPlan],
    machine_toml_path: &Path,
    catalog_yaml_path: &Path,
    dry_run: bool,
) -> Result<(Vec<ImportedServerPlan>, Vec<ImportedServerPlan>, bool), String> {
    let mut imported = Vec::new();
    let mut skipped = Vec::new();
    for p in plans {
        if p.skipped_reason.is_some() || p.already_exists || p.transport.is_none() || p.binding.is_none() {
            skipped.push(p.clone());
        } else {
            imported.push(p.clone());
        }
    }

    if dry_run || imported.is_empty() {
        return Ok((imported, skipped, false));
    }

    // Re-read fresh disk state AFTER approval so concurrent edits are never dropped or overwritten!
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
        if let Some(origin) = &binding.canonical_origin {
            bt["canonical_origin"] = toml_edit::value(origin.as_str());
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
                description: format!("Imported MCP server '{}'", p.id),
                transport: transport.clone(),
                auth: AuthSpec::None,
                credential_class: Some(binding.credential_class),
                expose: Some(ExposeMode::Native),
                proxy: None,
                providers: ProviderFilter::default(),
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
    // Write `mcpgear.yaml` first, then `machine.toml` (if machine.toml fails, restore catalog)
    let prev_yaml = std::fs::read(catalog_yaml_path).ok();
    atomic_write_preserving_symlink(catalog_yaml_path, yaml_out.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", catalog_yaml_path.display()))?;
    if let Err(e) = atomic_write_preserving_symlink(machine_toml_path, toml_out.as_bytes()) {
        if let Some(orig) = prev_yaml {
            let _ = atomic_write_preserving_symlink(catalog_yaml_path, &orig);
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
}
