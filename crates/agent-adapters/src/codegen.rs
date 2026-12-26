//! `mcpgear codegen --lang py|ts` — Anthropic "Code Execution with MCP" typed wrapper generator.
//!
//! Generates thin, zero-dependency Python and TypeScript wrappers over `mcpgear call <server> <tool> --stdin --envelope`.
//! Security invariants:
//! - Wrappers NEVER touch secrets, OAuth tokens, or upstream endpoints directly.
//! - Every invocation spawns `mcpgear` via argv array (no shell!) with JSON passed via stdin
//!   (never CLI argv, keeping sensitive arguments out of `ps`).
//! - Server IDs and tool names are strictly validated against `is_safe_server_id` / `is_safe_tool_name`.
//! - Upstream descriptions are single-line sanitized, backslash-escaped, and stripped of docstring/comment delimiters.

use mcpgear_core::approvals::ApprovalsStore;
use mcpgear_core::merge::atomic_write_preserving_symlink;
use mcpgear_core::policy::{
    ResolvedServer, is_safe_server_id, is_safe_tool_name, sanitize_single_line_description,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodegenLang {
    Python,
    TypeScript,
    All,
}

#[derive(Debug, Clone)]
pub struct CodegenReport {
    pub written_files: Vec<PathBuf>,
    pub removed_files: Vec<PathBuf>,
}

const PY_RESERVED_IDENTS: &[&str] = &[
    // Python 3 keywords + soft keywords
    "false", "none", "true", "and", "as", "assert", "async", "await", "break", "class",
    "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
    "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
    "try", "while", "with", "yield", "match", "case", "type",
    // Module-internal bindings in generated Python wrapper
    "annotations", "json", "subprocess", "any", "dict", "list", "optional",
    "mcpgearerror", "_invoke",
];

const TS_RESERVED_IDENTS: &[&str] = &[
    // JS/TS keywords & strict-mode reserved words
    "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete",
    "do", "else", "enum", "export", "extends", "false", "finally", "for", "function", "if",
    "import", "in", "instanceof", "new", "null", "return", "super", "switch", "this", "throw",
    "true", "try", "typeof", "var", "void", "while", "with", "yield", "let", "static",
    "implements", "interface", "package", "private", "protected", "public", "await", "async",
    "arguments", "eval", "type",
    // Module-internal bindings in generated TS wrapper
    "spawn", "invoke", "mcpgearcalloptions", "mcpgearenvelope", "mcpgearerror",
];

fn to_snake_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if PY_RESERVED_IDENTS.contains(&out.to_ascii_lowercase().as_str()) {
        out.push('_');
    }
    out
}

fn to_camel_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut upper_next = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if out.is_empty() {
                out.push(ch.to_ascii_lowercase());
                upper_next = false;
            } else if upper_next {
                out.push(ch.to_ascii_uppercase());
                upper_next = false;
            } else {
                out.push(ch);
            }
        } else {
            upper_next = true;
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if TS_RESERVED_IDENTS.contains(&out.to_ascii_lowercase().as_str()) {
        out.push('_');
    }
    out
}

fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut upper_next = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            if upper_next {
                out.push(ch.to_ascii_uppercase());
                upper_next = false;
            } else {
                out.push(ch);
            }
        } else {
            upper_next = true;
        }
    }
    if out.is_empty() || out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, 'T');
    }
    out
}

fn safe_doc_comment(raw: Option<&str>) -> String {
    let base = raw
        .map(sanitize_single_line_description)
        .unwrap_or_else(|| "MCP tool wrapper (inspect schema on demand)".into());
    base.replace('\\', "\\\\")
        .replace("\"\"\"", "'''")
        .replace("*/", "* /")
}

fn single_json_type_to_ts(ty: &str) -> &'static str {
    match ty {
        "string" => "string",
        "integer" | "number" => "number",
        "boolean" => "boolean",
        "null" => "null",
        "array" => "unknown[]",
        "object" => "Record<string, unknown>",
        _ => "unknown",
    }
}

fn json_schema_to_ts_type(schema: &Value) -> String {
    match schema.get("type") {
        Some(Value::String(s)) => single_json_type_to_ts(s).to_string(),
        Some(Value::Array(arr)) => {
            let mut parts: Vec<&'static str> = Vec::new();
            for item in arr {
                if let Some(s) = item.as_str() {
                    let ts = single_json_type_to_ts(s);
                    if !parts.contains(&ts) {
                        parts.push(ts);
                    }
                }
            }
            if parts.is_empty() {
                "unknown".into()
            } else {
                parts.join(" | ")
            }
        }
        _ => "unknown".into(),
    }
}

/// Renders a zero-dependency Python wrapper module for one Mode B server.
pub fn render_python_module(srv: &ResolvedServer, approvals: &ApprovalsStore) -> Option<String> {
    if !is_safe_server_id(&srv.id) || !srv.supports_mode_b() {
        return None;
    }

    let cached_map: BTreeMap<&str, (&Option<String>, &Value)> = approvals
        .servers
        .get(&srv.id)
        .filter(|c| c.descriptor_sha256 == srv.descriptor_sha256)
        .map(|c| {
            c.tools
                .iter()
                .map(|t| (t.name.as_str(), (&t.description, &t.input_schema)))
                .collect()
        })
        .unwrap_or_default();

    let mut all_tools: Vec<(&String, bool)> = Vec::new();
    for t in &srv.allow_tools {
        if is_safe_tool_name(t) && !t.starts_with("mcpgear_") && !srv.deny_tools.contains(t) {
            all_tools.push((t, false));
        }
    }
    for t in &srv.confirm_tools {
        if is_safe_tool_name(t)
            && !t.starts_with("mcpgear_")
            && !srv.deny_tools.contains(t)
            && !srv.allow_tools.contains(t)
        {
            all_tools.push((t, true));
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    let mut out = format!(
        r#""""Generated by mcpgear codegen (v{version}) for server '{server}'.
Thin wrapper over `mcpgear call {server} <tool> --stdin --envelope`.
All credentials, policy ceilings, confirm tickets, and secret scrubbing remain enforced by mcpgeard.
"""

from __future__ import annotations

import json
import subprocess
from typing import Any, Dict, List, Optional


class McpgearError(RuntimeError):
    def __init__(
        self,
        exit_code: int,
        message: str,
        hint: Optional[str] = None,
        envelope: Optional[Dict[str, Any]] = None,
        stderr: str = "",
    ) -> None:
        super().__init__(f"mcpgear exit {{exit_code}}: {{message}}")
        self.exit_code = exit_code
        self.hint = hint
        self.envelope = envelope or {{}}
        self.stderr = stderr


def _invoke(
    tool: str,
    arguments: Optional[Dict[str, Any]] = None,
    *,
    fields: Optional[List[str]] = None,
    max_bytes: Optional[int] = None,
    ticket: Optional[str] = None,
) -> Dict[str, Any]:
    cmd = ["mcpgear", "call", "{server}", tool, "--stdin", "--envelope", "--compact"]
    if fields:
        cmd.extend(["--fields", ",".join(fields)])
    if max_bytes is not None:
        cmd.extend(["--max-bytes", str(max_bytes)])
    if ticket:
        cmd.extend(["--ticket", ticket])
    proc = subprocess.run(
        cmd,
        input=json.dumps(arguments or {{}}).encode("utf-8"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    raw = proc.stdout.decode("utf-8", errors="replace").strip()
    err_text = proc.stderr.decode("utf-8", errors="replace").strip()
    env: Optional[Dict[str, Any]] = None
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                env = parsed
        except json.JSONDecodeError:
            env = None
    if proc.returncode != 0:
        msg = (
            (env.get("error") if isinstance(env, dict) else None)
            or err_text
            or "call failed"
        )
        hint = env.get("hint") if isinstance(env, dict) else None
        raise McpgearError(proc.returncode, str(msg), hint, env, err_text)
    if not isinstance(env, dict) or env.get("schema_version") != "mcpgear.call.v1":
        raise McpgearError(
            6,
            "invalid or missing mcpgear.call.v1 envelope on stdout",
            None,
            env,
            err_text,
        )
    return env
"#,
        server = srv.id
    );

    let mut used_idents: BTreeSet<String> = PY_RESERVED_IDENTS
        .iter()
        .map(|s| s.to_string())
        .collect();
    for (tool, is_confirm) in all_tools {
        let mut fn_name = to_snake_ident(tool);
        while !used_idents.insert(fn_name.to_ascii_lowercase()) {
            fn_name.push('_');
        }
        let doc = cached_map
            .get(tool.as_str())
            .map(|(d, _)| safe_doc_comment(d.as_deref()))
            .unwrap_or_else(|| "MCP tool wrapper".into());
        let tier_note = if is_confirm {
            " [confirm-tier: returns exit 7 ticket unless approved --ticket is passed]"
        } else {
            ""
        };
        let tool_lit = serde_json::to_string(tool).unwrap_or_else(|_| format!("\"{tool}\""));
        out.push_str(&format!(
            r#"

def {fn_name}(
    arguments: Optional[Dict[str, Any]] = None,
    *,
    fields: Optional[List[str]] = None,
    max_bytes: Optional[int] = None,
    ticket: Optional[str] = None,
) -> Dict[str, Any]:
    """{doc}{tier_note} (untrusted upstream summary)."""
    return _invoke({tool_lit}, arguments, fields=fields, max_bytes=max_bytes, ticket=ticket)
"#
        ));
    }

    Some(out)
}

/// Renders a zero-dependency TypeScript wrapper module for one Mode B server
/// (compatible with `tsc --strict` AND Node 22 built-in type stripping).
pub fn render_typescript_module(
    srv: &ResolvedServer,
    approvals: &ApprovalsStore,
) -> Option<String> {
    if !is_safe_server_id(&srv.id) || !srv.supports_mode_b() {
        return None;
    }

    let cached_map: BTreeMap<&str, (&Option<String>, &Value)> = approvals
        .servers
        .get(&srv.id)
        .filter(|c| c.descriptor_sha256 == srv.descriptor_sha256)
        .map(|c| {
            c.tools
                .iter()
                .map(|t| (t.name.as_str(), (&t.description, &t.input_schema)))
                .collect()
        })
        .unwrap_or_default();

    let mut all_tools: Vec<(&String, bool)> = Vec::new();
    for t in &srv.allow_tools {
        if is_safe_tool_name(t) && !t.starts_with("mcpgear_") && !srv.deny_tools.contains(t) {
            all_tools.push((t, false));
        }
    }
    for t in &srv.confirm_tools {
        if is_safe_tool_name(t)
            && !t.starts_with("mcpgear_")
            && !srv.deny_tools.contains(t)
            && !srv.allow_tools.contains(t)
        {
            all_tools.push((t, true));
        }
    }

    let version = env!("CARGO_PKG_VERSION");
    let mut out = format!(
        r#"// Generated by mcpgear codegen (v{version}) for server '{server}'.
// Thin wrapper over `mcpgear call {server} <tool> --stdin --envelope`.
// All credentials, policy ceilings, confirm tickets, and secret scrubbing remain enforced by mcpgeard.

import {{ spawn }} from "node:child_process";

export interface McpgearCallOptions {{
  fields?: string[];
  maxBytes?: number;
  ticket?: string;
}}

export interface McpgearEnvelope {{
  schema_version: string;
  ok: boolean;
  exit_code: number;
  server: string;
  tool: string;
  execution_outcome: "executed" | "not_executed" | "unknown";
  truncated: boolean;
  spill_path?: string;
  data?: unknown;
  text?: string;
  error?: string;
  hint?: string;
}}

export class McpgearError extends Error {{
  readonly exitCode: number;
  readonly envelope?: McpgearEnvelope;
  readonly stderr: string;

  constructor(
    exitCode: number,
    message: string,
    envelope?: McpgearEnvelope,
    stderr = "",
  ) {{
    super(`mcpgear exit ${{exitCode}}: ${{message}}`);
    this.name = "McpgearError";
    this.exitCode = exitCode;
    this.envelope = envelope;
    this.stderr = stderr;
  }}
}}

async function invoke(
  tool: string,
  args: Record<string, unknown> = {{}},
  opts: McpgearCallOptions = {{}},
): Promise<McpgearEnvelope> {{
  const argv = ["call", "{server}", tool, "--stdin", "--envelope", "--compact"];
  if (opts.fields && opts.fields.length > 0) argv.push("--fields", opts.fields.join(","));
  if (opts.maxBytes !== undefined) argv.push("--max-bytes", String(opts.maxBytes));
  if (opts.ticket) argv.push("--ticket", opts.ticket);

  return new Promise((resolve, reject) => {{
    const child = spawn("mcpgear", argv, {{ stdio: ["pipe", "pipe", "pipe"] }});
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    let settled = false;
    const fail = (err: Error) => {{
      if (!settled) {{
        settled = true;
        reject(err);
      }}
    }};
    child.stdout.on("data", (d: Buffer) => {{ outChunks.push(d); }});
    child.stderr.on("data", (d: Buffer) => {{ errChunks.push(d); }});
    child.stdin.on("error", () => {{ /* handled by child close/error */ }});
    child.on("error", fail);
    child.on("close", (code) => {{
      if (settled) return;
      settled = true;
      const exitCode = code ?? 1;
      const stdout = Buffer.concat(outChunks).toString("utf8").trim();
      const stderr = Buffer.concat(errChunks).toString("utf8").trim();
      let env: McpgearEnvelope | undefined;
      try {{
        const parsed: unknown = stdout ? JSON.parse(stdout) : undefined;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {{
          env = parsed as McpgearEnvelope;
        }}
      }} catch {{}}
      if (exitCode !== 0) {{
        reject(new McpgearError(exitCode, env?.error ?? (stderr || "call failed"), env, stderr));
        return;
      }}
      if (!env || env.schema_version !== "mcpgear.call.v1") {{
        reject(new McpgearError(6, "invalid or missing mcpgear.call.v1 envelope on stdout", env, stderr));
        return;
      }}
      resolve(env);
    }});
    child.stdin.end(JSON.stringify(args));
  }});
}}
"#,
        server = srv.id
    );

    let mut used_fn_idents: BTreeSet<String> = TS_RESERVED_IDENTS
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut used_iface_idents: BTreeSet<String> = [
        "McpgearCallOptions",
        "McpgearEnvelope",
        "McpgearError",
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect();

    for (tool, is_confirm) in all_tools {
        let mut fn_name = to_camel_ident(tool);
        while !used_fn_idents.insert(fn_name.to_ascii_lowercase()) {
            fn_name.push('_');
        }
        let mut iface_name = format!("{}Args", to_pascal_ident(tool));
        let mut iface_idx = 2usize;
        while !used_iface_idents.insert(iface_name.clone()) {
            iface_name = format!("{}Args{}", to_pascal_ident(tool), iface_idx);
            iface_idx += 1;
        }
        let (doc, schema_opt) = cached_map
            .get(tool.as_str())
            .map(|(d, s)| (safe_doc_comment(d.as_deref()), Some(*s)))
            .unwrap_or_else(|| ("MCP tool wrapper".into(), None));

        // Generate typed interface fields preserving ALL valid JSON property keys!
        out.push_str(&format!("\nexport interface {iface_name} {{\n"));
        let required: BTreeSet<&str> = schema_opt
            .and_then(|s| s.get("required"))
            .and_then(Value::as_array)
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let mut has_required_prop = false;
        if let Some(props) = schema_opt
            .and_then(|s| s.get("properties"))
            .and_then(Value::as_object)
        {
            for (k, v) in props {
                let is_req = required.contains(k.as_str());
                if is_req {
                    has_required_prop = true;
                }
                let opt = if is_req { "" } else { "?" };
                let ts_ty = json_schema_to_ts_type(v);
                let key_lit = serde_json::to_string(k).unwrap_or_else(|_| format!("\"{k}\""));
                out.push_str(&format!("  {key_lit}{opt}: {ts_ty};\n"));
            }
        }
        out.push_str("  [key: string]: unknown;\n}\n");

        let tier_note = if is_confirm {
            " [confirm-tier: returns exit 7 ticket unless approved opts.ticket is passed]"
        } else {
            ""
        };
        let args_param = if has_required_prop {
            format!("args: {iface_name}")
        } else {
            format!("args: {iface_name} = {{}}")
        };
        let tool_lit = serde_json::to_string(tool).unwrap_or_else(|_| format!("\"{tool}\""));
        out.push_str(&format!(
            r#"
/** {doc}{tier_note} (untrusted upstream summary). */
export async function {fn_name}(
  {args_param},
  opts: McpgearCallOptions = {{}},
): Promise<McpgearEnvelope> {{
  return invoke({tool_lit}, args, opts);
}}
"#
        ));
    }

    Some(out)
}

/// Materializes Python and/or TypeScript Mode B wrappers into `out_dir`.
/// When `filter_server` is `None`, stale wrapper files for disabled/removed servers are pruned.
pub fn generate_sdk_wrappers(
    servers: &BTreeMap<String, ResolvedServer>,
    approvals: &ApprovalsStore,
    out_dir: &Path,
    lang: CodegenLang,
    filter_server: Option<&str>,
) -> std::io::Result<CodegenReport> {
    let mut written = Vec::new();
    let mut removed = Vec::new();
    let mut expected_py = BTreeSet::new();
    let mut expected_ts = BTreeSet::new();

    for (id, srv) in servers {
        if let Some(only) = filter_server
            && id != only
        {
            continue;
        }
        if !srv.is_active() || !srv.supports_mode_b() || !is_safe_server_id(id) {
            continue;
        }
        if matches!(lang, CodegenLang::Python | CodegenLang::All)
            && let Some(py_src) = render_python_module(srv, approvals)
        {
            let py_dir = out_dir.join("py");
            std::fs::create_dir_all(&py_dir)?;
            let mod_name = format!("mcpgear_{}.py", to_snake_ident(id));
            let path = py_dir.join(&mod_name);
            atomic_write_preserving_symlink(&path, py_src.as_bytes())?;
            expected_py.insert(mod_name);
            written.push(path);
        }
        if matches!(lang, CodegenLang::TypeScript | CodegenLang::All)
            && let Some(ts_src) = render_typescript_module(srv, approvals)
        {
            let ts_dir = out_dir.join("ts");
            std::fs::create_dir_all(&ts_dir)?;
            let fname = format!("{id}.ts");
            let path = ts_dir.join(&fname);
            atomic_write_preserving_symlink(&path, ts_src.as_bytes())?;
            expected_ts.insert(fname);
            written.push(path);
        }
    }

    if filter_server.is_none() {
        if matches!(lang, CodegenLang::Python | CodegenLang::All) {
            let py_dir = out_dir.join("py");
            if let Ok(entries) = std::fs::read_dir(&py_dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if fname.starts_with("mcpgear_")
                        && fname.ends_with(".py")
                        && !expected_py.contains(&fname)
                        && std::fs::remove_file(entry.path()).is_ok()
                    {
                        removed.push(entry.path());
                    }
                }
            }
        }
        if matches!(lang, CodegenLang::TypeScript | CodegenLang::All) {
            let ts_dir = out_dir.join("ts");
            if let Ok(entries) = std::fs::read_dir(&ts_dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().to_string();
                    if fname.ends_with(".ts")
                        && !expected_ts.contains(&fname)
                        && std::fs::remove_file(entry.path()).is_ok()
                    {
                        removed.push(entry.path());
                    }
                }
            }
        }
    }

    Ok(CodegenReport {
        written_files: written,
        removed_files: removed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::approvals::{CachedServerCatalog, CachedTool};
    use mcpgear_core::config::*;
    use mcpgear_core::policy::ServerPolicyStatus;
    use serde_json::json;

    #[test]
    fn generates_safe_python_and_typescript_wrappers_via_stdin_envelope() {
        let mut servers = BTreeMap::new();
        servers.insert(
            "linear-dev".into(),
            ResolvedServer {
                native_intersect: None,
                id: "linear-dev".into(),
                description: "Linear dev tracker".into(),
                transport: TransportSpec::Http {
                    url: "https://mcp.linear.app/mcp".into(),
                    header_refs: BTreeMap::new(),
                },
                auth: AuthSpec::None,
                credential_class: CredentialClass::Dev,
                expose: ExposeMode::Folder,
                proxy: ProxyMode::Uds,
                providers: [AgentKind::Claude].into_iter().collect(),
                allow_tools: [
                    "list_issues".into(),
                    "continue".into(),
                    "json".into(),
                    "invoke".into(),
                    "_invoke".into(),
                ]
                .into_iter()
                .collect(),
                confirm_tools: ["delete_issue".into()].into_iter().collect(),
                deny_tools: BTreeSet::new(),
                catalog_integrity: CatalogIntegrityMode::Warn,
                idle_timeout_secs: 300,
                status: ServerPolicyStatus::Allowed,
                descriptor_sha256: "abc".into(),
            },
        );
        let mut approvals = ApprovalsStore::default();
        approvals.servers.insert(
            "linear-dev".into(),
            CachedServerCatalog {
                descriptor_sha256: "abc".into(),
                updated_at: Default::default(),
                tools: vec![CachedTool {
                    name: "list_issues".into(),
                    title: None,
                    description: Some(r#"Lists issues C:\users """ */ injected"#.into()),
                    input_schema: json!({
                        "type": "object",
                        "required": ["team", "filter:name"],
                        "properties": {
                            "team": {"type": "string"},
                            "filter:name": {"type": ["string", "null"]},
                            "limit": {"type": "integer"}
                        }
                    }),
                    output_schema: None,
                    annotations: None,
                }],
                last_health: None,
            },
        );

        let tmp = tempfile::tempdir().unwrap();
        let rep =
            generate_sdk_wrappers(&servers, &approvals, tmp.path(), CodegenLang::All, None).unwrap();
        assert_eq!(rep.written_files.len(), 2);

        let py_path = tmp.path().join("py/mcpgear_linear_dev.py");
        let py = std::fs::read_to_string(&py_path).unwrap();
        let headers: Value = serde_json::from_str(include_str!(
            "../../../tests/fixtures/generated_headers_v1.json"
        ))
        .unwrap();
        assert_eq!(py.lines().next(), headers["python"].as_str());
        assert!(py.contains("def list_issues("));
        assert!(py.contains("def delete_issue("));
        assert!(py.contains("def continue_("));
        assert!(py.contains("def json_("));
        assert!(py.contains("def _invoke_("));
        assert!(py.contains(r#"C:\\users"#));
        assert!(!py.contains("Lists issues C:\\users \"\"\""));

        // Verify generated Python actually compiles with python3 py_compile!
        if Path::new("/usr/bin/python3").exists() {
            let status = std::process::Command::new("/usr/bin/python3")
                .args(["-m", "py_compile", &py_path.display().to_string()])
                .status()
                .unwrap();
            assert!(status.success(), "generated Python failed py_compile!");
        }

        let ts = std::fs::read_to_string(tmp.path().join("ts/linear-dev.ts")).unwrap();
        assert_eq!(ts.lines().next(), headers["typescript"].as_str());
        assert!(ts.contains("export interface ListIssuesArgs"));
        assert!(ts.contains("\"team\": string;"));
        assert!(ts.contains("\"filter:name\": string | null;"));
        assert!(ts.contains("\"limit\"?: number;"));
        // Required args MUST NOT have `= {}` default!
        assert!(ts.contains("export async function listIssues(\n  args: ListIssuesArgs,"));
        // Optional-only args keep `= {}` default
        assert!(ts.contains("export async function deleteIssue(\n  args: DeleteIssueArgs = {},"));
        // Keywords & internal `invoke` escaped
        assert!(ts.contains("export async function continue_("));
        assert!(ts.contains("export async function invoke_("));
        // Node 22 compatible class fields (no constructor parameter properties!)
        assert!(!ts.contains("public readonly exitCode"));
        assert!(ts.contains("readonly exitCode: number;"));
        assert!(ts.contains("Buffer.concat(outChunks)"));
        assert!(!ts.contains("*/ injected"));

        // Disabling server & regenerating prunes stale wrappers
        servers.clear();
        let rep2 =
            generate_sdk_wrappers(&servers, &approvals, tmp.path(), CodegenLang::All, None).unwrap();
        assert_eq!(rep2.removed_files.len(), 2);
        assert!(!py_path.exists());
    }
}
