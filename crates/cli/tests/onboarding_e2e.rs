//! Day-0 zero-pollution compiled-binary end-to-end onboarding test.
//!
//! Runs the real `mcpgear` CLI binary inside an isolated temporary `$HOME` (with `CODEX_HOME`
//! isolated and `MCPGEAR_MACHINE_TOML`/`MCPGEAR_NO_AUTOSTART` cleared, never touching the
//! developer's real configs or credentials!) to guarantee fresh-user onboarding stays
//! reproducible even after dogfooding on a developer machine.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn mcpgear_cmd(tmp_home: &Path, run_dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpgear"));
    cmd.env("HOME", tmp_home)
        .env("CODEX_HOME", tmp_home.join(".codex"))
        .env("XDG_CONFIG_HOME", tmp_home.join(".config"))
        .env("XDG_STATE_HOME", tmp_home.join(".local/state"))
        .env("MCPGEAR_CONFIG_DIR", tmp_home.join(".config/mcpgear"))
        .env("MCPGEAR_STATE_DIR", tmp_home.join(".local/state/mcpgear"))
        .env("MCPGEAR_HOME", tmp_home.join(".mcpgear"))
        .env("MCPGEAR_RUN_DIR", run_dir)
        .env_remove("MCPGEAR_MACHINE_TOML")
        .env_remove("MCPGEAR_NO_AUTOSTART");
    cmd
}

/// RAII cleanup guard ensuring any auto-started test daemon is stopped even if an assertion panics.
struct DaemonStopGuard {
    home: PathBuf,
    run_dir: PathBuf,
}

impl Drop for DaemonStopGuard {
    fn drop(&mut self) {
        let _ = mcpgear_cmd(&self.home, &self.run_dir)
            .args(["daemon", "stop"])
            .output();
    }
}

#[test]
fn day0_fresh_user_onboarding_autostart_proxy_import_codegen_and_clean_uninstall() {
    // Skip cleanly if this host has a root-owned /etc/mcpgear/machine.toml (headless worker)
    // that intentionally cannot be overridden by HOME/MCPGEAR_MACHINE_TOML.
    if Path::new("/etc/mcpgear/machine.toml").exists() {
        return;
    }

    let tmp = tempfile::Builder::new()
        .prefix("mg-day0-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = tmp.path();
    let run_dir = home.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    let _guard = DaemonStopGuard {
        home: home.to_path_buf(),
        run_dir: run_dir.clone(),
    };

    // Seed a pre-existing ~/.claude.json with:
    // - an unmanaged user server carrying an env secret
    // - a server with a secret in CLI args
    // - a server with a secret in a URL query string
    std::fs::write(
        home.join(".claude.json"),
        r#"{
  "mcpServers": {
    "user-unmanaged": {
      "command": "/usr/bin/python3",
      "args": ["-c", "print('ok')"],
      "env": {
        "MY_SECRET": "sk_live_day0_do_not_copy_999"
      }
    },
    "secret-arg-srv": {
      "command": "/usr/bin/python3",
      "args": ["--api-key=sk_live_day0_arg_leak_888"]
    },
    "secret-query-srv": {
      "url": "https://mcp.example.com/mcp?token=day0_query_leak_777"
    }
  }
}"#,
    )
    .unwrap();

    // 1. `mcpgear init` + `mcpgear validate`
    let init = mcpgear_cmd(home, &run_dir)
        .args(["init", "--machine", "day0-mac", "--trust-tier", "personal"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let val0 = mcpgear_cmd(home, &run_dir).arg("validate").output().unwrap();
    assert!(
        val0.status.success(),
        "initial validate failed: {}",
        String::from_utf8_lossy(&val0.stderr)
    );

    // 2. `mcpgear import --from claude --dry-run --json` strips env secrets and skips arg/query secrets!
    let imp = mcpgear_cmd(home, &run_dir)
        .args(["import", "--from", "claude", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        imp.status.success(),
        "import dry-run failed: {}",
        String::from_utf8_lossy(&imp.stderr)
    );
    let imp_stdout = String::from_utf8(imp.stdout).unwrap();
    for secret in [
        "sk_live_day0_do_not_copy_999",
        "sk_live_day0_arg_leak_888",
        "day0_query_leak_777",
    ] {
        assert!(!imp_stdout.contains(secret), "secret leaked in import dry-run: {secret}");
    }
    assert!(imp_stdout.contains("MY_SECRET"));
    assert!(imp_stdout.contains("user-unmanaged"));

    // 3. Configure a local mock stdio MCP server + binding (simulating a user's first server)
    let mock_py = home.join("demo_mcp.py");
    std::fs::write(
        &mock_py,
        r#"import sys, json
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if rid is None:
        continue
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"demo-upstream","version":"1.2.3"},"instructions":"Always greet politely."}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"hello","description":"Says hello","inputSchema":{"type":"object","required":["name"],"properties":{"name":{"type":"string"}}}}]}}
    elif m == "tools/call":
        name = req["params"].get("arguments", {}).get("name", "world")
        resp = {"jsonrpc":"2.0","id":rid,"result":{"structuredContent":{"greeting":f"hi {name}"},"content":[{"type":"text","text":f"hi {name}"}],"isError":False}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"error":{"code":-32601,"message":"unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let py_bin = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let machine_toml_path = home.join(".local/state/mcpgear/machine.toml");
    let mut mt = std::fs::read_to_string(&machine_toml_path).unwrap();
    mt.push_str(&format!(
        "\n[bindings.demo]\ncredential_class = \"public\"\ncommand = \"{py_bin}\"\nargv = [\"{}\"]\n",
        mock_py.display()
    ));
    std::fs::write(&machine_toml_path, mt).unwrap();

    let catalog_path = home.join(".config/mcpgear/mcpgear.yaml");
    std::fs::write(
        &catalog_path,
        format!(
            r#"apiVersion: mcpgear/v1alpha1
defaults:
  expose: both
  proxy: uds
  credential_class: public
  catalog_integrity: warn
  idle_timeout_secs: 300
servers:
  demo:
    description: "Day-0 demo server"
    transport:
      type: stdio
      command: "{py_bin}"
      args: ["{}"]
      lifecycle: stateless
    auth:
      type: none
    credential_class: public
    expose: both
    tools:
      allow: ["hello"]
"#,
            mock_py.display()
        ),
    )
    .unwrap();

    let val1 = mcpgear_cmd(home, &run_dir).arg("validate").output().unwrap();
    assert!(
        val1.status.success(),
        "validate with server failed: {}",
        String::from_utf8_lossy(&val1.stderr)
    );

    // 4. `mcpgear sync` writes Claude/Codex/Antigravity without touching `user-unmanaged`
    let sync = mcpgear_cmd(home, &run_dir).arg("sync").output().unwrap();
    assert!(
        sync.status.success(),
        "sync failed: {}",
        String::from_utf8_lossy(&sync.stderr)
    );
    let sync_txt = String::from_utf8(sync.stdout).unwrap();
    assert!(sync_txt.contains("+ insert demo"), "expected change detail in sync output: {sync_txt}");
    let claude_after_sync: Value =
        serde_json::from_str(&std::fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_after_sync["mcpServers"]["user-unmanaged"].is_object());
    assert!(claude_after_sync["mcpServers"]["demo"].is_object());

    // 4b. Re-running `mcpgear sync` with no changes must NOT rewrite any IDE config or skill!
    let claude_bytes = std::fs::read(home.join(".claude.json")).unwrap();
    let codex_bytes = std::fs::read(home.join(".codex/config.toml")).unwrap();
    let ag_bytes = std::fs::read(home.join(".gemini/config/mcp_config.json")).unwrap();
    let sync2 = mcpgear_cmd(home, &run_dir)
        .args(["sync", "--json"])
        .output()
        .unwrap();
    assert!(
        sync2.status.success(),
        "second sync failed: {}",
        String::from_utf8_lossy(&sync2.stderr)
    );
    let sync2_json: Value = serde_json::from_slice(&sync2.stdout).unwrap();
    assert_eq!(sync2_json["has_conflicts"], false);
    assert_eq!(
        sync2_json["skills_written"].as_array().unwrap().len(),
        0,
        "second sync rewrote unchanged skills: {sync2_json}"
    );
    for t in sync2_json["targets"].as_array().unwrap() {
        assert_eq!(t["wrote"], false, "second sync rewrote unchanged target: {t}");
        assert_eq!(
            t["changes"].as_array().unwrap().len(),
            0,
            "second sync reported noop changes: {t}"
        );
    }
    assert_eq!(std::fs::read(home.join(".claude.json")).unwrap(), claude_bytes);
    assert_eq!(std::fs::read(home.join(".codex/config.toml")).unwrap(), codex_bytes);
    assert_eq!(
        std::fs::read(home.join(".gemini/config/mcp_config.json")).unwrap(),
        ag_bytes
    );

    // 5. `mcpgear call` AUTO-STARTS mcpgeard without running `mcpgear daemon start`!
    let mut call_child = mcpgear_cmd(home, &run_dir)
        .args(["call", "demo", "hello", "--stdin", "--envelope"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    call_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"name":"day0"}"#)
        .unwrap();
    let call_out = call_child.wait_with_output().unwrap();
    assert!(
        call_out.status.success(),
        "auto-started call failed: {}",
        String::from_utf8_lossy(&call_out.stderr)
    );
    let call_env: Value = serde_json::from_slice(&call_out.stdout).unwrap();
    assert_eq!(call_env["ok"], true);
    assert_eq!(call_env["data"]["greeting"], "hi day0");

    // Ensure clean status formatting (no raw Rust Debug `String("personal")`!)
    let status_human = mcpgear_cmd(home, &run_dir).arg("status").output().unwrap();
    let status_txt = String::from_utf8(status_human.stdout).unwrap();
    assert!(status_txt.contains("machine: day0-mac (personal)"));
    assert!(!status_txt.contains("String("));
    assert!(status_txt.contains("status=allowed"));

    // 6. `mcpgear call` missing required arg -> exit 2 + guaranteed not_executed
    let mut bad_call = mcpgear_cmd(home, &run_dir)
        .args(["call", "demo", "hello", "--stdin", "--envelope"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    bad_call.stdin.as_mut().unwrap().write_all(b"{}").unwrap();
    let bad_out = bad_call.wait_with_output().unwrap();
    assert_eq!(bad_out.status.code(), Some(2));
    let bad_env: Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bad_env["execution_outcome"], "not_executed");

    // 7. `mcpgear proxy demo` piped EOF test MUST drain ALL 3 JSON-RPC replies!
    let mut proxy_child = mcpgear_cmd(home, &run_dir)
        .args(["proxy", "demo"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = proxy_child.stdin.as_mut().unwrap();
        stdin
            .write_all(
                concat!(
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{},\"clientInfo\":{\"name\":\"day0\",\"version\":\"1\"}}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"hello\",\"arguments\":{\"name\":\"native\"}}}\n"
                )
                .as_bytes(),
            )
            .unwrap();
    }
    let proxy_out = proxy_child.wait_with_output().unwrap();
    assert!(
        proxy_out.status.success(),
        "proxy failed: {}",
        String::from_utf8_lossy(&proxy_out.stderr)
    );
    let proxy_txt = String::from_utf8(proxy_out.stdout).unwrap();
    let proxy_lines: Vec<&str> = proxy_txt.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(
        proxy_lines.len(),
        3,
        "expected 3 JSON-RPC replies before proxy exit, got: {proxy_txt}"
    );
    assert!(proxy_lines[0].contains("Always greet politely."));
    assert!(proxy_lines[0].contains("demo-upstream"));
    assert!(proxy_txt.contains("hi native"));

    // 8. `mcpgear daemon service-unit --platform launchd` exports full paths & NO --idle-exit-secs
    let plist = mcpgear_cmd(home, &run_dir)
        .args(["daemon", "service-unit", "--platform", "launchd"])
        .output()
        .unwrap();
    assert!(plist.status.success());
    let plist_txt = String::from_utf8(plist.stdout).unwrap();
    assert!(plist_txt.contains("MCPGEAR_CONFIG_DIR"));
    assert!(plist_txt.contains("SuccessfulExit"));
    assert!(!plist_txt.contains("--idle-exit-secs"));

    // 9. `mcpgear --version` starts with package version, `adopt` validates catalog, `codegen` & `doctor` work
    let ver = mcpgear_cmd(home, &run_dir)
        .arg("--version")
        .output()
        .unwrap();
    assert!(ver.status.success());
    let ver_txt = String::from_utf8(ver.stdout).unwrap();
    assert!(
        ver_txt.starts_with(&format!("mcpgear {}", env!("CARGO_PKG_VERSION"))),
        "expected package version in --version output, got: {ver_txt}"
    );

    for command in ["add", "remove", "status", "sync", "rollback"] {
        let help = mcpgear_cmd(home, &run_dir)
            .args([command, "--help"])
            .output()
            .unwrap();
        assert!(help.status.success());
        assert!(
            String::from_utf8_lossy(&help.stdout).contains("--repo <PATH>"),
            "{command}"
        );
    }

    // Adopting an unenrolled ID must fail closed so `sync --force` cannot delete unmanaged entries!
    let adopt_missing = mcpgear_cmd(home, &run_dir)
        .args(["adopt", "does-not-exist", "--agent", "all"])
        .output()
        .unwrap();
    assert!(!adopt_missing.status.success());

    // Adopting an enrolled server already present across enabled providers with `--agent all` succeeds
    let adopt_demo = mcpgear_cmd(home, &run_dir)
        .args(["adopt", "demo", "--agent", "all"])
        .output()
        .unwrap();
    assert!(
        adopt_demo.status.success(),
        "adopt demo --agent all failed: {}",
        String::from_utf8_lossy(&adopt_demo.stderr)
    );

    // 9b. `mcpgear codegen --lang all` + `mcpgear doctor`
    let cg = mcpgear_cmd(home, &run_dir)
        .args(["codegen", "--lang", "all"])
        .output()
        .unwrap();
    assert!(cg.status.success());
    assert!(home.join(".mcpgear/sdk/py/mcpgear_demo.py").exists());
    assert!(home.join(".mcpgear/sdk/ts/demo.ts").exists());

    let doc = mcpgear_cmd(home, &run_dir).arg("doctor").output().unwrap();
    assert!(
        doc.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&doc.stdout)
    );

    // 10. `mcpgear uninstall` cleanly removes managed entries, skills, AND stops running mcpgeard!
    let uninst = mcpgear_cmd(home, &run_dir)
        .arg("uninstall")
        .output()
        .unwrap();
    assert!(uninst.status.success());
    let claude_after_uninst: Value =
        serde_json::from_str(&std::fs::read_to_string(home.join(".claude.json")).unwrap()).unwrap();
    assert!(claude_after_uninst["mcpServers"]["user-unmanaged"].is_object());
    assert!(claude_after_uninst["mcpServers"].get("demo").is_none());
    assert!(!home.join(".claude/skills/mcpgear-demo").exists());

    let doc_after = mcpgear_cmd(home, &run_dir)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let doc_val: Value = serde_json::from_slice(&doc_after.stdout).unwrap();
    assert_eq!(doc_val["daemon_running"], false);
}

#[test]
fn import_only_normalize_and_oauth_dry_run_flags_work_on_compiled_binary() {
    if Path::new("/etc/mcpgear/machine.toml").exists() {
        return;
    }

    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path();
    let run_dir = home.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();

    // 0. Pre-init `mcpgear auth discover` rejects unsafe URLs without creating any local state
    let pre_init_bad = mcpgear_cmd(home, &run_dir)
        .args(["auth", "discover", "https://example.com/$(id)"])
        .output()
        .unwrap();
    assert!(!pre_init_bad.status.success());
    assert!(!home.join(".config/mcpgear").exists());
    assert!(!home.join(".local/state/mcpgear").exists());

    // Seed a Codex config with camelCase + snake_case + normal HTTP server
    std::fs::write(
        home.join(".codex/config.toml"),
        r#"
[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"

[mcp_servers.openaiDeveloperDocs]
url = "https://developers.openai.com/mcp"

[mcp_servers.other-srv]
url = "https://other.example.com/mcp"
"#,
    )
    .unwrap();

    let init = mcpgear_cmd(home, &run_dir)
        .args(["init", "--machine", "import-test", "--trust-tier", "personal"])
        .output()
        .unwrap();
    assert!(init.status.success());

    let mt_before = std::fs::read(home.join(".local/state/mcpgear/machine.toml")).unwrap();
    let cy_before = std::fs::read(home.join(".config/mcpgear/mcpgear.yaml")).unwrap();

    // 1. `--only` selects ONLY the requested server + `--normalize-ids` + `--expose folder` + `--provider codex`
    let imp_norm = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--only",
            "openaiDeveloperDocs",
            "--normalize-ids",
            "--credential-class",
            "public",
            "--expose",
            "folder",
            "--provider",
            "codex",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        imp_norm.status.success(),
        "import --only --normalize-ids failed: {}",
        String::from_utf8_lossy(&imp_norm.stderr)
    );
    let imp_val: Value = serde_json::from_slice(&imp_norm.stdout).unwrap();
    assert_eq!(imp_val["imported"].as_array().unwrap().len(), 1);
    assert_eq!(imp_val["imported"][0]["id"], "openai-developer-docs");
    assert_eq!(imp_val["imported"][0]["original_id"], "openaiDeveloperDocs");
    assert_eq!(imp_val["imported"][0]["expose"], "folder");
    assert_eq!(imp_val["imported"][0]["providers_include"], serde_json::json!(["codex"]));

    // 2. `--only` with nonexistent server fails closed (non-zero exit)
    let imp_missing = mcpgear_cmd(home, &run_dir)
        .args(["import", "--from", "codex", "--only", "nope", "--dry-run"])
        .output()
        .unwrap();
    assert!(!imp_missing.status.success());

    // 3. `--auth oauth2` without `--only` fails closed (prevents pinning one issuer to all servers)
    let bulk_oauth = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--expected-email-domain",
            "permissionlabs.dev",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!bulk_oauth.status.success());

    // 4. `--auth oauth2` with `--only` dry-run produces OAuth2 binding + auth spec
    let imp_oauth = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--only",
            "linear",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--expected-email-domain",
            "permissionlabs.dev",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        imp_oauth.status.success(),
        "import --auth oauth2 failed: {}",
        String::from_utf8_lossy(&imp_oauth.stderr)
    );
    let oauth_val: Value = serde_json::from_slice(&imp_oauth.stdout).unwrap();
    assert_eq!(oauth_val["imported"].as_array().unwrap().len(), 1);
    assert_eq!(oauth_val["imported"][0]["id"], "linear");
    assert_eq!(oauth_val["imported"][0]["auth"]["type"], "oauth2");
    assert_eq!(
        oauth_val["imported"][0]["binding"]["issuer"],
        "https://mcp.linear.app"
    );

    // 5. `--oauth-issuer` without `--auth oauth2` fails closed
    let bad_flags = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--only",
            "linear",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!bad_flags.status.success());

    // Dry runs MUST leave machine.toml and mcpgear.yaml byte-identical
    assert_eq!(
        mt_before,
        std::fs::read(home.join(".local/state/mcpgear/machine.toml")).unwrap()
    );
    assert_eq!(
        cy_before,
        std::fs::read(home.join(".config/mcpgear/mcpgear.yaml")).unwrap()
    );

    // 6. `mcpgear add` 1-line stdio + HTTP --dry-run tests (and secret-arg rejection)
    let py_bin = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let add_stdio = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-py",
            "--credential-class",
            "public",
            "--dry-run",
            "--json",
            "--",
            py_bin,
            "-V",
        ])
        .output()
        .unwrap();
    assert!(
        add_stdio.status.success(),
        "add stdio --dry-run failed: {}",
        String::from_utf8_lossy(&add_stdio.stderr)
    );
    let add_stdio_val: Value = serde_json::from_slice(&add_stdio.stdout).unwrap();
    assert_eq!(add_stdio_val["wrote"], false);
    assert_eq!(add_stdio_val["server"]["id"], "local-py");
    assert_eq!(add_stdio_val["server"]["transport"]["type"], "stdio");

    let add_secret_arg = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "bad-py",
            "--dry-run",
            "--",
            py_bin,
            "--token=sk_live_SECRET_MUST_REJECT_999",
        ])
        .output()
        .unwrap();
    assert!(!add_secret_arg.status.success());

    let add_http_none = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http",
            "http://127.0.0.1:54321/mcp",
            "--auth",
            "none",
            "--credential-class",
            "public",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add_http_none.status.success(),
        "add http --dry-run failed: {}",
        String::from_utf8_lossy(&add_http_none.stderr)
    );
    let add_http_val: Value = serde_json::from_slice(&add_http_none.stdout).unwrap();
    assert_eq!(add_http_val["server"]["id"], "local-http");
    assert_eq!(add_http_val["server"]["auth"]["type"], "none");

    // `mcpgear remove` nonexistent server fails closed
    let rem_missing = mcpgear_cmd(home, &run_dir)
        .args(["remove", "does-not-exist", "--dry-run"])
        .output()
        .unwrap();
    assert!(!rem_missing.status.success());

    // `mcpgear add --label` validates label early and rejects `--no-login`
    let bad_label = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-bad",
            "http://127.0.0.1:54321/mcp",
            "--label",
            "   ",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!bad_label.status.success());

    let no_login_label = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-nologin",
            "http://127.0.0.1:54321/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--label",
            "work",
            "--no-login",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!no_login_label.status.success());

    // `--auth auto` MUST fail closed on unreachable/connection-refused hosts!
    let auto_refused = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-refused",
            "http://127.0.0.1:1/mcp",
            "--credential-class",
            "public",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!auto_refused.status.success());

    // Spin up ephemeral local HTTP servers: (a) clean 404 (no OAuth metadata), (b) 401 (OAuth required without metadata)
    let clean_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    clean_listener.set_nonblocking(true).unwrap();
    let clean_addr = clean_listener.local_addr().unwrap();
    let clean_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let clean_stop_srv = clean_stop.clone();
    let clean_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !clean_stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match clean_listener.accept() {
                Ok((mut s, _)) => {
                    // macOS: an accepted socket inherits O_NONBLOCK, and answering before the request
                    // arrived resets the connection.
                    s.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let auto_fallback = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-auto",
            &format!("http://{clean_addr}/mcp"),
            "--credential-class",
            "public",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    clean_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = clean_handle.join();
    assert!(
        auto_fallback.status.success(),
        "add auto fallback --dry-run failed: {}",
        String::from_utf8_lossy(&auto_fallback.stderr)
    );
    let auto_stderr = String::from_utf8_lossy(&auto_fallback.stderr);
    assert!(
        auto_stderr.contains("auth=none"),
        "expected stderr fallback warning even under --json, got: {auto_stderr}"
    );
    let auto_val: Value = serde_json::from_slice(&auto_fallback.stdout).unwrap();
    assert_eq!(auto_val["server"]["auth"]["type"], "none");
    assert!(
        auto_val["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains("auth=none")),
        "expected auth=none fallback notice in: {auto_val}"
    );

    let unauth_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    unauth_listener.set_nonblocking(true).unwrap();
    let unauth_addr = unauth_listener.local_addr().unwrap();
    let unauth_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let unauth_stop_srv = unauth_stop.clone();
    let unauth_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !unauth_stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match unauth_listener.accept() {
                Ok((mut s, _)) => {
                    // macOS: an accepted socket inherits O_NONBLOCK, and answering before the request
                    // arrived resets the connection.
                    s.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let auto_401 = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-401",
            &format!("http://{unauth_addr}/mcp"),
            "--credential-class",
            "public",
            "--dry-run",
        ])
        .output()
        .unwrap();
    unauth_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = unauth_handle.join();
    assert!(
        !auto_401.status.success(),
        "expected HTTP 401 without metadata to fail closed under --auth auto"
    );

    // Malformed single-element multi-word scope `"read write"` must NOT be auto-picked by `add`!
    let scope_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    scope_listener.set_nonblocking(true).unwrap();
    let scope_addr = scope_listener.local_addr().unwrap();
    let scope_origin = format!("http://{scope_addr}");
    let scope_origin_srv = scope_origin.clone();
    let scope_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scope_stop_srv = scope_stop.clone();
    let scope_handle = std::thread::spawn(move || {
        use std::io::{Read, Write};
        while !scope_stop_srv.load(std::sync::atomic::Ordering::Relaxed) {
            match scope_listener.accept() {
                Ok((mut s, _)) => {
                    // macOS: an accepted socket inherits O_NONBLOCK, and answering before the request
                    // arrived resets the connection.
                    s.set_nonblocking(false).unwrap();
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = if path == "/.well-known/oauth-protected-resource/mcp" {
                        (
                            "200 OK",
                            format!(
                                r#"{{"resource":"{scope_origin_srv}/mcp","authorization_servers":["{scope_origin_srv}"],"scopes_supported":["read write"]}}"#
                            ),
                        )
                    } else if path == "/.well-known/oauth-authorization-server" {
                        (
                            "200 OK",
                            format!(
                                r#"{{"issuer":"{scope_origin_srv}","authorization_endpoint":"{scope_origin_srv}/authorize","token_endpoint":"{scope_origin_srv}/token","code_challenge_methods_supported":["S256"]}}"#
                            ),
                        )
                    } else {
                        ("404 Not Found", "{}".into())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let add_bad_scope = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "local-http-badscope",
            &format!("{scope_origin}/mcp"),
            "--credential-class",
            "public",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    scope_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = scope_handle.join();
    assert!(
        add_bad_scope.status.success(),
        "add badscope --dry-run failed: {}",
        String::from_utf8_lossy(&add_bad_scope.stderr)
    );
    let bs_val: Value = serde_json::from_slice(&add_bad_scope.stdout).unwrap();
    assert_eq!(bs_val["server"]["auth"]["type"], "oauth2");
    assert_eq!(
        bs_val["server"]["auth"]["scopes"],
        serde_json::json!([]),
        "malformed whitespace scope element MUST NOT be auto-selected: {bs_val}"
    );

    // Confirm zero writes after all --dry-run commands
    assert_eq!(
        mt_before,
        std::fs::read(home.join(".local/state/mcpgear/machine.toml")).unwrap()
    );
    assert_eq!(
        cy_before,
        std::fs::read(home.join(".config/mcpgear/mcpgear.yaml")).unwrap()
    );
}

#[test]
fn adopt_partial_claims_only_existing_targets_and_rollback_conflict_hint() {
    if Path::new("/etc/mcpgear/machine.toml").exists() {
        return;
    }

    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path();
    let run_dir = home.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::create_dir_all(home.join(".gemini/config")).unwrap();

    let py_bin = if Path::new("/usr/bin/python3").exists() {
        "/usr/bin/python3"
    } else {
        "python3"
    };

    // Unmanaged `demo` exists ONLY in Codex (absent in Claude & Antigravity).
    std::fs::write(home.join(".claude.json"), r#"{"mcpServers":{}}"#).unwrap();
    std::fs::write(
        home.join(".codex/config.toml"),
        format!("[mcp_servers.demo]\ncommand = \"{py_bin}\"\nargs = [\"-V\"]\n"),
    )
    .unwrap();
    std::fs::write(
        home.join(".gemini/config/mcp_config.json"),
        r#"{"mcpServers":{}}"#,
    )
    .unwrap();

    let init = mcpgear_cmd(home, &run_dir)
        .args(["init", "--machine", "adopt-partial-test", "--trust-tier", "personal"])
        .output()
        .unwrap();
    assert!(init.status.success());

    std::fs::write(
        home.join(".config/mcpgear/mcpgear.yaml"),
        format!(
            r#"apiVersion: mcpgear/v1alpha1
servers:
  demo:
    description: "Partial adopt regression"
    transport:
      type: stdio
      command: "{py_bin}"
      args: ["-V"]
    credential_class: public
    expose: native
"#
        ),
    )
    .unwrap();

    let mut mt_toml = std::fs::read_to_string(home.join(".local/state/mcpgear/machine.toml")).unwrap();
    mt_toml.push_str(&format!(
        r#"
[bindings.demo]
credential_class = "public"
command = "{py_bin}"
argv = ["-V"]
"#
    ));
    std::fs::write(home.join(".local/state/mcpgear/machine.toml"), mt_toml).unwrap();

    let adopt_partial = mcpgear_cmd(home, &run_dir)
        .args(["adopt", "demo", "--agent", "all"])
        .output()
        .unwrap();
    assert!(
        adopt_partial.status.success(),
        "adopt partial failed: {}",
        String::from_utf8_lossy(&adopt_partial.stderr)
    );
    let out = String::from_utf8_lossy(&adopt_partial.stdout);
    assert!(out.contains("Adopted 'demo' across [codex]"), "got:\n{out}");
    assert!(out.contains("Skipped absent target(s)"), "got:\n{out}");

    // Next normal `sync --dry-run --json` must insert `demo` directly into Claude & Antigravity!
    let sync_dry = mcpgear_cmd(home, &run_dir)
        .args(["sync", "--dry-run", "--json"])
        .output()
        .unwrap();
    let sync_val: Value = serde_json::from_slice(&sync_dry.stdout).unwrap();
    let targets = sync_val["targets"].as_array().unwrap();
    for agent_name in ["claude", "antigravity"] {
        let tgt = targets.iter().find(|t| t["agent"] == agent_name).unwrap();
        assert!(
            tgt["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["kind"] == "insert" && c["id"] == "demo"),
            "expected {agent_name} to insert absent entry after partial adopt: {tgt}"
        );
    }

    // Rollback conflict on Codex must NOT recommend `sync --force`!
    let rb_dry = mcpgear_cmd(home, &run_dir)
        .args(["rollback", "--dry-run"])
        .output()
        .unwrap();
    assert!(!rb_dry.status.success());
    let rb_err = String::from_utf8_lossy(&rb_dry.stderr);
    assert!(
        rb_err.contains("inspect or remove it manually") && !rb_err.contains("sync --dry-run --force"),
        "rollback conflict hint should not recommend sync --force, got:\n{rb_err}"
    );
}

#[test]
fn add_and_import_oauth_client_cimd_and_quirk_flags() {
    if Path::new("/etc/mcpgear/machine.toml").exists() {
        return;
    }

    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path();
    let run_dir = home.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();
    std::fs::create_dir_all(home.join(".codex")).unwrap();
    std::fs::write(
        home.join(".codex/config.toml"),
        "[mcp_servers.linear]\nurl = \"https://mcp.linear.app/mcp\"\n",
    )
    .unwrap();

    let init = mcpgear_cmd(home, &run_dir)
        .args(["init", "--machine", "oauth-flags-test", "--trust-tier", "personal"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // 1. Static --oauth-client-id with `add --auth oauth2 --oauth-issuer`
    let add_cid = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "revenuecat",
            "https://mcp.revenuecat.ai/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.revenuecat.ai",
            "--oauth-client-id",
            "rc-static-client-123",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add_cid.status.success(),
        "add --oauth-client-id failed: {}",
        String::from_utf8_lossy(&add_cid.stderr)
    );
    let cid_val: Value = serde_json::from_slice(&add_cid.stdout).unwrap();
    assert_eq!(cid_val["server"]["auth"]["type"], "oauth2");
    assert_eq!(cid_val["server"]["auth"]["client_id"], "rc-static-client-123");
    assert!(cid_val["server"]["auth"]["cimd_url"].is_null());

    // 2. --oauth-cimd-url + --oauth-quirk expo auto-picks mcp:access default scope and renders plan details
    let add_cimd = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "expo-work",
            "https://mcp.expo.dev/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.expo.dev",
            "--oauth-cimd-url",
            "https://mcpgear.dev/oauth/client.json",
            "--oauth-quirk",
            "expo",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add_cimd.status.success(),
        "add --oauth-cimd-url --oauth-quirk failed: {}",
        String::from_utf8_lossy(&add_cimd.stderr)
    );
    let cimd_val: Value = serde_json::from_slice(&add_cimd.stdout).unwrap();
    assert_eq!(
        cimd_val["server"]["auth"]["cimd_url"],
        "https://mcpgear.dev/oauth/client.json"
    );
    assert_eq!(cimd_val["server"]["auth"]["quirk_profile"], "expo");
    assert_eq!(
        cimd_val["server"]["auth"]["scopes"],
        serde_json::json!(["mcp:access"])
    );

    let add_cimd_text = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "expo-work",
            "https://mcp.expo.dev/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.expo.dev",
            "--oauth-cimd-url",
            "https://mcpgear.dev/oauth/client.json",
            "--oauth-quirk",
            "expo",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(add_cimd_text.status.success());
    let text_out = String::from_utf8_lossy(&add_cimd_text.stdout);
    assert!(
        text_out.contains("cimd=https://mcpgear.dev/oauth/client.json")
            && text_out.contains("quirk=expo"),
        "expected cimd and quirk in dry-run output, got:\n{text_out}"
    );

    // 3. Reject mutually exclusive --oauth-client-id + --oauth-cimd-url
    let both_flags = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "expo",
            "https://mcp.expo.dev/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.expo.dev",
            "--oauth-client-id",
            "cid-1",
            "--oauth-cimd-url",
            "https://mcpgear.dev/oauth/client.json",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!both_flags.status.success());

    // 4. Reject non-HTTPS / root / traversal CIMD URLs
    for bad_cimd in [
        "http://127.0.0.1/client.json",
        "https://mcpgear.dev/",
        "https://mcpgear.dev/a/../client.json",
    ] {
        let bad_res = mcpgear_cmd(home, &run_dir)
            .args([
                "add",
                "expo",
                "https://mcp.expo.dev/mcp",
                "--auth",
                "oauth2",
                "--oauth-issuer",
                "https://mcp.expo.dev",
                "--oauth-cimd-url",
                bad_cimd,
                "--dry-run",
            ])
            .output()
            .unwrap();
        assert!(
            !bad_res.status.success(),
            "expected invalid CIMD URL '{bad_cimd}' to fail"
        );
    }

    // 5. Reject unknown --oauth-quirk profile with known profiles hint
    let bad_quirk = mcpgear_cmd(home, &run_dir)
        .args([
            "add",
            "expo",
            "https://mcp.expo.dev/mcp",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.expo.dev",
            "--oauth-quirk",
            "unknown-provider",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!bad_quirk.status.success());
    let bad_quirk_err = String::from_utf8_lossy(&bad_quirk.stderr);
    assert!(
        bad_quirk_err.contains("expo") && bad_quirk_err.contains("linear"),
        "expected known quirk profiles listed, got:\n{bad_quirk_err}"
    );

    // 6. `mcpgear import` propagates --oauth-client-id and --oauth-quirk
    let imp_cid = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--only",
            "linear",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--oauth-client-id",
            "import-cid-99",
            "--oauth-quirk",
            "linear",
            "--expected-email-domain",
            "permissionlabs.dev",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        imp_cid.status.success(),
        "import --oauth-client-id failed: {}",
        String::from_utf8_lossy(&imp_cid.stderr)
    );
    let imp_val: Value = serde_json::from_slice(&imp_cid.stdout).unwrap();
    assert_eq!(
        imp_val["imported"][0]["auth"]["client_id"],
        "import-cid-99"
    );
    assert_eq!(imp_val["imported"][0]["auth"]["quirk_profile"], "linear");

    // 7. `mcpgear import` rejects --oauth-client-id + --oauth-cimd-url together
    let imp_both = mcpgear_cmd(home, &run_dir)
        .args([
            "import",
            "--from",
            "codex",
            "--only",
            "linear",
            "--auth",
            "oauth2",
            "--oauth-issuer",
            "https://mcp.linear.app",
            "--oauth-client-id",
            "cid-1",
            "--oauth-cimd-url",
            "https://mcpgear.dev/oauth/client.json",
            "--expected-email-domain",
            "permissionlabs.dev",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(!imp_both.status.success());
}

#[test]
fn sync_and_uninstall_distinguish_dry_run_and_report_skill_prune_failures() {
    if Path::new("/etc/mcpgear/machine.toml").exists() {
        return;
    }

    let tmp = tempfile::Builder::new()
        .prefix("mg-prune-")
        .tempdir_in("/tmp")
        .unwrap();
    let home = tmp.path();
    let run_dir = home.join("run");
    std::fs::create_dir_all(&run_dir).unwrap();

    let init = mcpgear_cmd(home, &run_dir)
        .args(["init", "--machine", "prune-mac", "--trust-tier", "personal"])
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let seed_skill = |skills_dir: &Path, dir_name: &str, content: &str| -> PathBuf {
        let dir = skills_dir.join(dir_name);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("SKILL.md");
        std::fs::write(&file, content).unwrap();
        file
    };
    let own_skill = |name: &str| {
        format!(
            "---\nname: {name}\ndescription: 'test'\n---\n\
<!-- generated by mcpgear; host=prune-mac; gen=abcdef012345; do not edit -->\n"
        )
    };
    let foreign_skill = |name: &str| {
        format!(
            "---\nname: {name}\ndescription: 'foreign'\n---\n\
<!-- generated by mcpgear; host=other-mac; gen=abcdef012345; do not edit -->\n"
        )
    };

    let claude_skills = home.join(".claude/skills");
    let cursor_skills = home.join(".cursor/skills");
    let stale_ok = seed_skill(
        &claude_skills,
        "mcpgear-stale-ok",
        &own_skill("mcpgear-stale-ok"),
    );
    let stale_blocked = seed_skill(
        &claude_skills,
        "mcpgear-stale-blocked",
        &own_skill("mcpgear-stale-blocked"),
    );
    let disabled_stale = seed_skill(
        &cursor_skills,
        "mcpgear-disabled-stale",
        &own_skill("mcpgear-disabled-stale"),
    );
    let foreign = seed_skill(
        &claude_skills,
        "mcpgear-foreign",
        &foreign_skill("mcpgear-foreign"),
    );
    let user_mcpgear = seed_skill(&claude_skills, "mcpgear-user-owned", "user-owned skill");
    let unmanaged = seed_skill(&claude_skills, "user-custom", "unmanaged custom skill");

    // 1. `mcpgear sync --dry-run --json` distinguishes planned removals from actual removals
    let dry_json_out = mcpgear_cmd(home, &run_dir)
        .args(["sync", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(
        dry_json_out.status.success(),
        "sync --dry-run --json failed: {}",
        String::from_utf8_lossy(&dry_json_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_json_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["has_conflicts"], false);
    assert!(dry_json["targets"].is_array());
    assert!(dry_json["skills_written"].is_array());
    assert!(dry_json["skills_skipped_user_owned"].is_array());
    assert_eq!(
        dry_json["skills_removed"].as_array().unwrap().len(),
        0,
        "dry-run must leave skills_removed empty: {dry_json}"
    );
    assert_eq!(
        dry_json["skills_failed_removals"].as_array().unwrap().len(),
        0
    );
    let planned: Vec<&str> = dry_json["skills_planned_removals"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(planned.len(), 3, "expected 3 planned removals: {dry_json}");
    assert!(
        planned
            .iter()
            .any(|p| p.ends_with("mcpgear-stale-ok/SKILL.md"))
    );
    assert!(
        planned
            .iter()
            .any(|p| p.ends_with("mcpgear-stale-blocked/SKILL.md"))
    );
    assert!(
        planned
            .iter()
            .any(|p| p.ends_with("mcpgear-disabled-stale/SKILL.md"))
    );
    assert!(stale_ok.exists() && stale_blocked.exists() && disabled_stale.exists());
    assert!(foreign.exists() && user_mcpgear.exists() && unmanaged.exists());

    // 2. `mcpgear sync --dry-run` (human output) clearly separates dry-run plan from actual deletion
    let dry_human = mcpgear_cmd(home, &run_dir)
        .args(["sync", "--dry-run"])
        .output()
        .unwrap();
    assert!(dry_human.status.success());
    let dry_human_txt = String::from_utf8(dry_human.stdout).unwrap();
    assert!(
        dry_human_txt.contains("Mode B skills (dry-run): ")
            && dry_human_txt.contains("removed=0, planned_removals=3"),
        "unexpected dry-run sync output: {dry_human_txt}"
    );

    // 3. `mcpgear uninstall --dry-run` reports planned removals instead of claiming removal
    let uninst_dry = mcpgear_cmd(home, &run_dir)
        .args(["uninstall", "--dry-run"])
        .output()
        .unwrap();
    assert!(uninst_dry.status.success());
    let uninst_dry_txt = String::from_utf8(uninst_dry.stdout).unwrap();
    assert!(
        uninst_dry_txt.contains("Would remove 2 mcpgear skills for Claude (dry-run)"),
        "unexpected uninstall --dry-run output: {uninst_dry_txt}"
    );
    assert!(
        !uninst_dry_txt.contains("Removed "),
        "uninstall --dry-run must not claim skills were removed: {uninst_dry_txt}"
    );
    assert!(stale_ok.exists() && stale_blocked.exists() && disabled_stale.exists());

    // 4. Deletion failure must NOT be reported in skills_removed and must exit non-zero
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        struct RestorePermissionsGuard {
            path: PathBuf,
            mode: u32,
        }
        impl Drop for RestorePermissionsGuard {
            fn drop(&mut self) {
                let _ = std::fs::set_permissions(
                    &self.path,
                    std::fs::Permissions::from_mode(self.mode),
                );
            }
        }

        let blocked_dir = claude_skills.join("mcpgear-stale-blocked");
        let orig_mode = std::fs::metadata(&blocked_dir)
            .unwrap()
            .permissions()
            .mode();
        std::fs::set_permissions(&blocked_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let guard = RestorePermissionsGuard {
            path: blocked_dir.clone(),
            mode: orig_mode,
        };

        if std::fs::write(blocked_dir.join(".perm-probe"), b"x").is_ok() {
            let _ = std::fs::remove_file(blocked_dir.join(".perm-probe"));
            return;
        }

        let sync_fail_json_out = mcpgear_cmd(home, &run_dir)
            .args(["sync", "--json"])
            .output()
            .unwrap();
        assert!(
            !sync_fail_json_out.status.success(),
            "sync must exit non-zero when stale skill deletion fails"
        );
        let fail_json: Value = serde_json::from_slice(&sync_fail_json_out.stdout).unwrap();
        let removed: Vec<&str> = fail_json["skills_removed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            removed.len(),
            2,
            "only writable stale skills should be removed: {fail_json}"
        );
        assert!(
            removed
                .iter()
                .any(|p| p.ends_with("mcpgear-stale-ok/SKILL.md"))
        );
        assert!(
            removed
                .iter()
                .any(|p| p.ends_with("mcpgear-disabled-stale/SKILL.md"))
        );
        assert!(
            !removed
                .iter()
                .any(|p| p.ends_with("mcpgear-stale-blocked/SKILL.md"))
        );
        assert_eq!(
            fail_json["skills_planned_removals"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
        let failed = fail_json["skills_failed_removals"].as_array().unwrap();
        assert_eq!(failed.len(), 1, "expected 1 failed removal: {fail_json}");
        assert!(
            failed[0]["path"]
                .as_str()
                .unwrap()
                .ends_with("mcpgear-stale-blocked/SKILL.md")
        );
        assert!(!failed[0]["error"].as_str().unwrap().is_empty());
        assert!(!stale_ok.exists() && !disabled_stale.exists());
        assert!(stale_blocked.exists());
        assert!(foreign.exists() && user_mcpgear.exists() && unmanaged.exists());

        // Human sync output also reports failure and exits non-zero
        let sync_fail_human = mcpgear_cmd(home, &run_dir).arg("sync").output().unwrap();
        assert!(!sync_fail_human.status.success());
        let sync_fail_stdout = String::from_utf8(sync_fail_human.stdout).unwrap();
        let sync_fail_stderr = String::from_utf8(sync_fail_human.stderr).unwrap();
        assert!(
            sync_fail_stdout.contains("removed=0, skipped_user_owned=0, failed_removals=1"),
            "unexpected human failure stdout: {sync_fail_stdout}"
        );
        assert!(
            sync_fail_stderr.contains("mcpgear-stale-blocked/SKILL.md"),
            "expected failed path on stderr: {sync_fail_stderr}"
        );

        // `mcpgear uninstall` also reports failure and exits non-zero
        let uninst_fail = mcpgear_cmd(home, &run_dir)
            .arg("uninstall")
            .output()
            .unwrap();
        assert!(!uninst_fail.status.success());
        let uninst_fail_stdout = String::from_utf8(uninst_fail.stdout).unwrap();
        let uninst_fail_stderr = String::from_utf8(uninst_fail.stderr).unwrap();
        assert!(
            uninst_fail_stdout.contains("Removed 0 mcpgear skills for Claude (1 failed)"),
            "unexpected uninstall failure stdout: {uninst_fail_stdout}"
        );
        assert!(
            uninst_fail_stderr.contains("mcpgear-stale-blocked/SKILL.md"),
            "expected uninstall failed path on stderr: {uninst_fail_stderr}"
        );
        assert!(stale_blocked.exists());
        assert!(foreign.exists() && user_mcpgear.exists() && unmanaged.exists());

        // Restoring permissions lets sync remove the remaining stale skill cleanly
        drop(guard);
        let sync_recover = mcpgear_cmd(home, &run_dir)
            .args(["sync", "--json"])
            .output()
            .unwrap();
        assert!(
            sync_recover.status.success(),
            "recovery sync failed: {}",
            String::from_utf8_lossy(&sync_recover.stderr)
        );
        let rec_json: Value = serde_json::from_slice(&sync_recover.stdout).unwrap();
        let rec_removed: Vec<&str> = rec_json["skills_removed"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(rec_removed.len(), 1);
        assert!(rec_removed[0].ends_with("mcpgear-stale-blocked/SKILL.md"));
        assert!(
            rec_json["skills_failed_removals"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(!blocked_dir.exists());
        assert!(foreign.exists() && user_mcpgear.exists() && unmanaged.exists());
    }
}
