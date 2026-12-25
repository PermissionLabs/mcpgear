//! Real CLI, shared daemon, offline stdio mock and independent temporary Git checkouts.
//! Seed approved plans through the config writer, never the OS presence prompt.
use mcpgear_agent_adapters::import::{
    AddServerInput, AddTransportInput, ImportAuthConfig, apply_import_plans, plan_add_server,
    remove_server_from_configs,
};
use mcpgear_core::config::*;
use mcpgear_core::workspace::RepoPin;
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const MOCK: &str = include_str!("../../../tests/fixtures/project_stdio_v1.py");

struct Sandbox {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    a: PathBuf,
    b: PathBuf,
    machine: PathBuf,
    catalog: PathBuf,
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.cmd(&self.home).args(["daemon", "stop"]).output();
    }
}

impl Sandbox {
    fn new() -> Option<Self> {
        if Path::new("/etc/mcpgear/machine.toml").exists() {
            eprintln!("Skipping isolated repo tests: host has a system machine configuration");
            assert!(std::env::var_os("CI").is_none(), "CI requires an isolated host");
            return None;
        }
        let tmp = tempfile::tempdir_in("/tmp").unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let s = Self {
            _tmp: tmp,
            a: home.join("a"),
            b: home.join("b"),
            machine: home.join(".local/state/mcpgear/machine.toml"),
            catalog: home.join(".config/mcpgear/mcpgear.yaml"),
            home,
        };
        s.run(&s.home, &["init", "--machine", "fixture"]);
        fs::write(s.home.join("mock.py"), MOCK).unwrap();
        let mut mt = fs::read_to_string(&s.machine).unwrap();
        for editor in ["cursor", "gemini_cli", "opencode", "windsurf"] {
            mt.push_str(&format!("\n[adapters.{editor}]\nenabled = true\n"));
        }
        fs::write(&s.machine, mt).unwrap();
        // A regular checkout, a worktree file, and an independent nested repository.
        fs::create_dir_all(s.a.join(".git")).unwrap();
        fs::create_dir_all(s.a.join("src/nested/.git")).unwrap();
        fs::create_dir_all(s.b.join("src")).unwrap();
        fs::write(s.b.join(".git"), "gitdir: ../a/.git/worktrees/b\n").unwrap();
        for (id, root) in [
            ("github", None),
            ("alpha", Some(&s.a)),
            ("beta", Some(&s.b)),
        ] {
            let mut plan = plan_add_server(
                &AddServerInput {
                    id: id.into(),
                    transport: AddTransportInput::Stdio {
                        command: "/usr/bin/python3".into(),
                        args: vec![s.home.join("mock.py").display().to_string(), id.into()],
                    },
                    credential_class: CredentialClass::Public,
                    expose: ExposeMode::Both,
                    providers_include: vec![],
                    auth: ImportAuthConfig::None,
                },
                &load_yaml(&s.catalog).unwrap(),
                &load_toml(&s.machine).unwrap(),
            )
            .unwrap();
            plan.binding.as_mut().unwrap().repo = root.map(|r| RepoPin::require(r).unwrap());
            if let Some(TransportSpec::Stdio { lifecycle, .. }) = &mut plan.transport {
                *lifecycle = StdioLifecycle::Stateless;
            }
            let tools = plan.tools.as_mut().unwrap();
            tools.allow = ["hello".into(), "blocked".into(), "extra".into()].into();
            tools.confirm.insert("confirm".into());
            assert!(
                apply_import_plans(&[plan], &s.machine, &s.catalog, false)
                    .unwrap()
                    .2
            );
        }
        fs::write(s.a.join(".mcpgear.yaml"),
            "overrides:\n  alpha:\n    deny_tools: [blocked]\n    allow_tools_intersect: [hello, blocked, confirm]\n").unwrap();
        fs::write(
            s.a.join("src/.mcpgear.yaml"),
            "overrides:\n  alpha:\n    enabled: true\n",
        )
        .unwrap();
        Some(s)
    }

    fn cmd(&self, cwd: &Path) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcpgear"));
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("CODEX_HOME", self.home.join(".codex"))
            .env("MCPGEAR_RUN_DIR", self.home.join("run"))
            .current_dir(cwd);
        cmd
    }
    fn output(&self, cwd: &Path, args: &[&str]) -> Output {
        self.cmd(cwd).args(args).output().unwrap()
    }
    fn run(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.output(cwd, args);
        assert!(out.status.success(), "{args:?} failed: {out:?}");
        String::from_utf8(out.stdout).unwrap()
    }
    fn json(&self, cwd: &Path, args: &[&str]) -> Value {
        serde_json::from_str(&self.run(cwd, args)).unwrap()
    }
    fn ids(&self, cwd: &Path, cmd: &str) -> Vec<String> {
        self.json(cwd, &[cmd, "--json"])["servers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_str().unwrap().to_owned())
            .collect()
    }
    fn proxy(&self, cwd: &Path, id: &str) -> Vec<Value> {
        let mut proxy = self
            .cmd(cwd)
            .args(["proxy", id])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = proxy.stdin.take().unwrap();
        for (i, method, params) in [
            (1, "tools/list", json!({})),
            (2, "tools/call", json!({"name":"hello","arguments":{}})),
            (3, "tools/call", json!({"name":"blocked","arguments":{}})),
            (4, "tools/call", json!({"name":"extra","arguments":{}})),
            (5, "tools/call", json!({"name":"confirm","arguments":{}})),
            (6, "tools/call", json!({"name":"hello","arguments":{}})),
        ] {
            writeln!(
                input,
                "{}",
                json!({"jsonrpc":"2.0","id":i,"method":method,"params":params})
            )
            .unwrap();
        }
        drop(input);
        let out = proxy.wait_with_output().unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
}

#[test]
fn shared_daemon_enforces_workspace_across_cli_native_and_sdk() {
    let Some(s) = Sandbox::new() else { return };
    let src = s.a.join("src");
    assert_eq!(s.ids(&src, "status"), ["alpha", "github"]); // offline
    assert_eq!(s.ids(&s.home, "status"), ["github"]);
    assert_eq!(s.ids(&src, "brief"), ["alpha", "github"]);
    for cmd in ["brief", "status"] {
        assert_eq!(s.ids(&src, cmd), ["alpha", "github"]);
        assert_eq!(s.ids(&s.b.join("src"), cmd), ["beta", "github"]);
        assert_eq!(s.ids(&src.join("nested"), cmd), ["github"]);
        assert_eq!(s.ids(&s.home, cmd), ["github"]);
    }
    assert_eq!(
        s.json(&s.home, &["status", "--repo", "a/src", "--json"])["servers"][0]["id"],
        "alpha"
    );
    for (cwd, id) in [(&src, "alpha"), (&s.b, "beta"), (&s.home, "github")] {
        assert_eq!(s.run(cwd, &["call", id, "hello"]).trim(), id);
    }
    for (cwd, id, tool) in [
        (&src, "alpha", "blocked"),
        (&src, "alpha", "extra"),
        (&s.b, "alpha", "hello"),
        (&s.home, "beta", "hello"),
    ] {
        assert_eq!(s.output(cwd, &["call", id, tool]).status.code(), Some(3));
    }
    assert_eq!(
        s.output(&s.b, &["resources", "alpha"]).status.code(),
        Some(3)
    );
    let good = s.proxy(&src, "alpha");
    assert_eq!(
        good[0]["result"]["tools"].as_array().unwrap().len(),
        1,
        "{good:?}"
    );
    assert_eq!(good[0]["result"]["tools"][0]["name"], "hello");
    assert_eq!(good[1]["result"]["content"][0]["text"], "alpha");
    assert_eq!(good[5]["result"]["content"][0]["text"], "alpha");
    for reply in &good[2..5] {
        assert_eq!(reply["error"]["code"], -32003);
    }
    for cwd in [&s.b, &s.home] {
        let bad = s.proxy(cwd, "alpha");
        assert!(!bad[0].to_string().contains("hello"));
        assert_eq!(bad[1]["error"]["code"], -32003);
    }
    let mut outputs = Vec::new();
    for cwd in [&src, &s.b, &s.home] {
        let sdk = s.json(cwd, &["codegen", "--lang", "all", "--json"]);
        outputs.push(PathBuf::from(sdk["out_dir"].as_str().unwrap()));
    }
    for (index, out) in outputs.iter().enumerate() {
        assert!(out.join("ts/github.ts").exists());
        assert_eq!(out.join("ts/alpha.ts").exists(), index == 0);
        assert_eq!(out.join("ts/beta.ts").exists(), index == 1);
    }
    let code = fs::read_to_string(outputs[0].join("py/mcpgear_alpha.py")).unwrap();
    assert!(!code.contains("def blocked(") && !code.contains("def extra("));
    fs::write(
        src.join(".mcpgear.yaml"),
        "servers: {rogue: {command: whoami}}",
    )
    .unwrap();
    assert_eq!(
        s.output(&src, &["call", "alpha", "hello"]).status.code(),
        Some(3)
    );
    let status = s.output(&src, &["status", "--json"]);
    assert_eq!(status.status.code(), Some(3));
    let error: Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(error["exit_code"], 3);
    assert!(!s.output(&src, &["brief"]).status.success());
    assert_eq!(s.proxy(&src, "alpha")[1]["error"]["code"], -32003);
    assert_eq!(s.ids(&s.b, "brief"), ["beta", "github"]);
}

#[test]
fn registration_preview_identity_and_scope_safe_removal() {
    let Some(s) = Sandbox::new() else { return };
    let before = fs::read(&s.machine).unwrap();
    let preview = s.json(
        &s.home,
        &[
            "add",
            "other",
            "--repo",
            "b/src",
            "--dry-run",
            "--json",
            "--",
            "/usr/bin/python3",
        ],
    );
    assert_eq!(
        preview["server"]["binding"]["repo"]["root"],
        s.b.to_str().unwrap()
    );
    for id in ["github", "alpha", "beta"] {
        assert!(
            !s.output(
                &s.b,
                &[
                    "add",
                    id,
                    "--repo",
                    ".",
                    "--dry-run",
                    "--",
                    "/usr/bin/python3"
                ]
            )
            .status
            .success()
        );
    }
    for args in [
        vec!["remove", "alpha", "--dry-run"],
        vec!["remove", "alpha", "--repo", "b", "--dry-run"],
        vec!["remove", "github", "--repo", "a", "--dry-run"],
        vec!["sync", "--repo", ".", "--dry-run"],
    ] {
        assert!(!s.output(&s.home, &args).status.success());
    }
    s.run(
        &s.home,
        &["remove", "alpha", "--repo", "a/src", "--dry-run"],
    );
    assert_eq!(fs::read(&s.machine).unwrap(), before);
    let alias = s.home.join("alias");
    symlink(&s.a, &alias).unwrap();
    assert_eq!(s.ids(&alias, "status"), ["alpha", "github"]);
    let moved = s.home.join("moved");
    fs::rename(&s.a, &moved).unwrap();
    fs::create_dir_all(s.a.join(".git")).unwrap();
    assert_eq!(s.ids(&s.a, "status"), ["github"]);
    assert_eq!(s.ids(&moved, "status"), ["github"]);
    // Validate from outside the stale checkout, even though status hides it.
    let validation = s.output(&s.home, &["validate", "--json"]);
    assert_eq!(validation.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&validation.stdout).contains("alpha: checkout"));
    s.run(
        &s.home,
        &[
            "remove",
            "alpha",
            "--repo",
            s.a.to_str().unwrap(),
            "--dry-run",
        ],
    );
    // Never promote an unbound repo-only public HTTP catalog entry on a second host.
    let mut cat: CatalogConfig = load_yaml(&s.catalog).unwrap();
    let mut orphan = cat.servers["alpha"].clone();
    orphan.transport = TransportSpec::Http {
        url: "https://example.invalid/mcp".into(),
        header_refs: Default::default(),
    };
    cat.servers.insert("orphan".into(), orphan);
    cat.servers.get_mut("beta").unwrap().repo_only = false;
    fs::write(&s.catalog, serde_yaml::to_string(&cat).unwrap()).unwrap();
    assert_eq!(s.ids(&s.home, "status"), ["github"]);
    assert_eq!(s.ids(&s.b, "status"), ["github"]);
    assert!(!s.output(&s.b, &["validate"]).status.success());
}

#[test]
fn project_sync_isolated_idempotent_and_reversible() {
    let Some(s) = Sandbox::new() else { return };
    let src = s.a.join("src");
    let dry = s.json(&src, &["sync", "--repo", ".", "--dry-run", "--json"]);
    assert_eq!(dry["unsupported_providers"], json!(["windsurf"]));
    assert_eq!(dry["targets"].as_array().unwrap().len(), 6);
    assert!(!s.a.join(".mcp.json").exists() && !s.a.join(".codex").exists());
    assert!(!s.home.join(".claude.json").exists());
    assert!(
        !fs::read_dir(s.machine.parent().unwrap()).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("project-"))
    );
    s.run(&src, &["sync"]);
    let global = fs::read_to_string(s.home.join(".claude.json")).unwrap();
    assert!(global.contains("github") && !global.contains("alpha") && !global.contains("beta"));
    assert!(
        s.home
            .join(".claude/skills/mcpgear-github/SKILL.md")
            .exists()
    );
    assert!(!s.home.join(".claude/skills/mcpgear-alpha").exists());
    assert!(!s.home.join(".mcpgear/servers/alpha").exists());
    let global_state = s.machine.parent().unwrap().join("managed-state.json");
    let before = fs::read(&global_state).unwrap();
    s.run(&src, &["sync", "--repo", "."]);
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/project_native_v1.json"
    ))
    .unwrap();
    for (path, expected) in fixture.as_object().unwrap() {
        let raw = fs::read_to_string(s.a.join(path)).unwrap();
        assert!(!raw.contains(s.home.to_str().unwrap()) && !raw.contains("mock.py"));
        let actual: Value = if path.ends_with(".toml") {
            toml::from_str(&raw).unwrap()
        } else {
            serde_json::from_str(&raw).unwrap()
        };
        assert_eq!(&actual, expected, "{path}");
        assert!(!s.b.join(path).exists());
    }
    let again = s.json(&s.home, &["sync", "--repo", "a", "--json"]);
    assert!(
        again["targets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|t| t["wrote"] == false && t["changes"] == json!([]))
    );
    s.run(&s.home, &["sync", "--repo", "b"]);
    let b = fs::read_to_string(s.b.join(".mcp.json")).unwrap();
    assert!(b.contains("beta") && !b.contains("alpha") && !b.contains("github"));
    let a = s.a.join(".mcp.json");
    s.run(&src, &["rollback", "--repo", ".", "--dry-run"]);
    assert!(fs::read_to_string(&a).unwrap().contains("alpha"));
    s.run(&src, &["rollback", "--repo", "."]);
    assert!(!fs::read_to_string(&a).unwrap().contains("alpha"));
    assert_eq!(fs::read_to_string(s.b.join(".mcp.json")).unwrap(), b);
    assert_eq!(
        fs::read_to_string(s.home.join(".claude.json")).unwrap(),
        global
    );
    assert_eq!(fs::read(&global_state).unwrap(), before);
    remove_server_from_configs("beta", &s.machine, &s.catalog, false).unwrap();
    s.run(&s.b, &["sync", "--repo", "."]);
    assert!(
        !fs::read_to_string(s.b.join(".mcp.json"))
            .unwrap()
            .contains("beta")
    );
}

#[test]
fn project_preflight_rejects_links_and_conflicts_and_preserves_unrelated_keys() {
    let Some(s) = Sandbox::new() else { return };
    let claude = s.a.join(".mcp.json");
    let codex = s.a.join(".codex/config.toml");
    let external = s.home.join("outside.json");
    fs::write(&external, "{}").unwrap();
    symlink(&external, &claude).unwrap();
    let sync = ["sync", "--repo", "."];
    assert!(!s.output(&s.a, &sync).status.success());
    assert_eq!(fs::read_to_string(&external).unwrap(), "{}");
    fs::remove_file(&claude).unwrap();
    symlink(&s.home, s.a.join(".codex")).unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    assert!(!claude.exists() && !s.home.join("config.toml").exists());
    fs::remove_file(s.a.join(".codex")).unwrap();
    fs::create_dir(s.a.join(".codex")).unwrap();
    symlink(s.home.join("missing"), &codex).unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    fs::remove_file(&codex).unwrap();
    fs::write(&codex, "mcp_servers = false\n").unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    assert!(!claude.exists());
    let user_toml = "# keep this comment\nmodel = 'custom'\n[mcp_servers.mine]\ncommand = 'user'\n";
    fs::write(&codex, user_toml).unwrap();
    let collision = r#"{"mcpServers":{"alpha":{"command":"user"}}}"#;
    fs::write(&claude, collision).unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    assert_eq!(fs::read_to_string(&claude).unwrap(), collision);
    assert_eq!(fs::read_to_string(&codex).unwrap(), user_toml);
    fs::write(
        &claude,
        r#"{"custom":42,"mcpServers":{"mine":{"command":"user"}}}"#,
    )
    .unwrap();
    s.run(&s.a, &sync);
    assert!(fs::read_to_string(&codex).unwrap().starts_with(user_toml));
    let original = fs::read_to_string(&claude).unwrap();
    let mut edited: Value = serde_json::from_str(&original).unwrap();
    assert_eq!(edited["custom"], 42);
    assert_eq!(edited["mcpServers"]["mine"]["command"], "user");
    edited["mcpServers"]["alpha"]["command"] = json!("my-edit");
    fs::write(&claude, edited.to_string()).unwrap();
    assert!(
        !s.output(&s.a, &["rollback", "--repo", "."])
            .status
            .success()
    );
    assert_eq!(fs::read_to_string(&claude).unwrap(), edited.to_string());
    assert!(fs::read_to_string(&codex).unwrap().contains("alpha"));
    fs::write(&claude, original).unwrap();
    let overlay = s.a.join(".mcpgear.yaml");
    fs::write(&overlay, "invalid: [").unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    fs::remove_file(&overlay).unwrap();
    symlink(&external, &overlay).unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    // Cleanup depends on the checkout ledger alone, even when overlays are broken.
    s.run(&s.a, &["rollback", "--repo", "."]);
    assert!(
        fs::read_to_string(&codex)
            .unwrap()
            .contains("command = 'user'")
    );
    assert!(!fs::read_to_string(&codex).unwrap().contains("alpha"));
}

#[test]
fn legacy_ipc_without_cwd_is_global_and_open_native_sessions_recheck_policy() {
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let Some(s) = Sandbox::new() else { return };
    s.run(&s.a, &["brief", "--json"]);
    let request = |op: Value| {
        let mut conn = UnixStream::connect(s.home.join("run/data.sock")).unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let frame = serde_json::to_vec(&op).unwrap();
        conn.write_all(&(frame.len() as u32).to_be_bytes()).unwrap();
        conn.write_all(&frame).unwrap();
        let mut len = [0; 4];
        conn.read_exact(&mut len).unwrap();
        let mut data = vec![0; u32::from_be_bytes(len) as usize];
        conn.read_exact(&mut data).unwrap();
        (conn, serde_json::from_slice::<Value>(&data).unwrap())
    };
    let (_, status) = request(json!({"op":"status"}));
    assert_eq!(status["data"]["servers"].as_array().unwrap().len(), 1);
    assert_eq!(status["data"]["servers"][0]["scope"], "global");
    let (_, denied) =
        request(json!({"op":"call_tool","server":"alpha","tool":"hello","arguments":{}}));
    assert_eq!(denied["exit_code"], 3);
    let (conn, _) = request(json!({"op":"proxy_attach","server":"alpha","cwd":s.a}));
    let mut io = BufReader::new(conn);
    let mut rpc = |method: &str| {
        let msg = json!({"id":1,"jsonrpc":"2.0","method":method,"params":{"name":"hello","arguments":{}}});
        writeln!(io.get_mut(), "{msg}").unwrap();
        let mut reply = String::new();
        io.read_line(&mut reply).unwrap();
        serde_json::from_str::<Value>(&reply).unwrap()
    };
    assert_eq!(rpc("tools/list")["result"]["tools"][0]["name"], "hello");
    fs::write(s.a.join(".mcpgear.yaml"), "disable: [alpha]\n").unwrap();
    assert!(!rpc("tools/list").to_string().contains("hello"));
    assert_eq!(rpc("tools/call")["error"]["code"], -32003);
    assert_eq!(s.ids(&s.b, "brief"), ["beta", "github"]);
}

#[test]
fn provider_disable_and_malformed_machine_policy_never_broaden_sync() {
    let Some(s) = Sandbox::new() else { return };
    let sync = ["sync", "--repo", "."];
    s.run(&s.a, &sync);
    let machine_dir = s.catalog.parent().unwrap().join("machines");
    fs::write(machine_dir.join("fixture.yaml"), "overrides: [").unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    fs::remove_file(machine_dir.join("fixture.yaml")).unwrap();
    let mt = fs::read_to_string(&s.machine).unwrap();
    fs::write(
        &s.machine,
        mt.replace(
            "[adapters.cursor]\nenabled = true",
            "[adapters.cursor]\nenabled = false",
        ),
    )
    .unwrap();
    s.run(&s.a, &sync);
    assert!(
        !fs::read_to_string(s.a.join(".cursor/mcp.json"))
            .unwrap()
            .contains("alpha")
    );
    assert!(
        fs::read_to_string(s.a.join(".mcp.json"))
            .unwrap()
            .contains("alpha")
    );
}

#[test]
fn repeated_sync_respects_deletions_ui_disables_and_global_path_overlap() {
    let Some(s) = Sandbox::new() else { return };
    let sync = ["sync", "--repo", "."];
    s.run(&s.a, &sync);
    let claude = s.a.join(".mcp.json");
    fs::write(&claude, "{}").unwrap();
    let codex = s.a.join(".codex/config.toml");
    let disabled = fs::read_to_string(&codex)
        .unwrap()
        .replace("enabled = true", "enabled = false");
    fs::write(&codex, &disabled).unwrap();
    for _ in 0..2 {
        s.run(&s.a, &sync);
        assert_eq!(fs::read_to_string(&codex).unwrap(), disabled);
        assert_eq!(fs::read_to_string(&claude).unwrap(), "{}");
    }
    let mut mt = fs::read_to_string(&s.machine).unwrap();
    mt.push_str(&format!(
        "\n[adapters.claude]\nenabled = false\nconfig_path = {:?}\n",
        claude
    ));
    fs::write(&s.machine, mt).unwrap();
    assert!(!s.output(&s.a, &sync).status.success());
    assert!(!s.output(&s.a, &["sync"]).status.success());
    assert_eq!(fs::read_to_string(&claude).unwrap(), "{}");
}

#[test]
fn shared_catalog_without_a_local_grant_is_inert_and_removable() {
    let Some(s) = Sandbox::new() else { return };
    let mut cat: CatalogConfig = load_yaml(&s.catalog).unwrap();
    cat.servers.insert("foreign".into(), cat.servers["beta"].clone());
    fs::write(&s.catalog, serde_yaml::to_string(&cat).unwrap()).unwrap();
    let before = fs::read(&s.catalog).unwrap();
    let validation = s.json(&s.home, &["validate", "--json"]);
    assert_eq!(validation["unbound_repo_servers"], json!(["foreign"]));
    assert_eq!(s.ids(&s.b, "status"), ["beta", "github"]);
    let preview = s.json(&s.home, &["remove", "foreign", "--dry-run", "--json"]);
    assert_eq!(preview["removed_from_catalog"], true);
    assert_eq!(preview["removed_from_bindings"], false);
    assert_eq!(fs::read(&s.catalog).unwrap(), before);
    cat.servers.remove("beta");
    fs::write(&s.catalog, serde_yaml::to_string(&cat).unwrap()).unwrap();
    let result = s.output(&s.home, &["validate", "--json"]);
    assert_eq!(result.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&result.stdout).contains("beta: missing repo-only"));
}

#[test]
fn local_policy_in_unregistered_checkout_cannot_prune_global_sdk() {
    let Some(s) = Sandbox::new() else { return };
    let dir = s.a.join("src/nested");
    let sdk = s.json(&s.home, &["codegen", "--lang", "all", "--json"]);
    let global = Path::new(sdk["out_dir"].as_str().unwrap()).join("ts/github.ts");
    let before = fs::read(&global).unwrap();
    fs::write(dir.join(".mcpgear.yaml"), "disable: [github]\n").unwrap();
    let local = s.json(&dir, &["codegen", "--lang", "all", "--json"]);
    assert_ne!(local["out_dir"], sdk["out_dir"]);
    assert_eq!(fs::read(&global).unwrap(), before);
    let bad = s.home.join("bad");
    fs::create_dir(&bad).unwrap();
    fs::write(bad.join(".git"), "broken").unwrap();
    let report = s.output(&bad, &["doctor", "--json"]);
    assert_eq!(report.status.code(), Some(1));
    let data: Value = serde_json::from_slice(&report.stdout).unwrap();
    assert!(data["workspace_error"].as_str().unwrap().contains(".git"));
}
