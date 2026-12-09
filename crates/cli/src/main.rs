use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use mcpgear_agent_adapters::claude::ClaudeAdapter;
use mcpgear_agent_adapters::default_adapters;
use mcpgear_agent_adapters::skills::{detect_foreign_host_skills, materialize_mode_b};
use mcpgear_auth::OAuthQuirkRegistry;
use mcpgear_core::approvals::ApprovalsStore;
use mcpgear_core::config::*;
use mcpgear_core::merge::{ManagedState, atomic_write_preserving_symlink};
use mcpgear_core::policy::{
    resolve_effective_servers, validate_machine_trust_root,
};
use mcpgear_core::shaping::{ShapingOptions, shape_json, shape_text};
use mcpgear_daemon::ipc::{read_frame, write_frame};
use mcpgear_daemon::{DaemonConfig, DaemonRequest, DaemonResponse, run_daemon, send_daemon_request};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

#[derive(Parser)]
#[command(
    name = "mcpgear",
    version,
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
}

impl From<CliAgent> for AgentKind {
    fn from(v: CliAgent) -> Self {
        match v {
            CliAgent::Claude => AgentKind::Claude,
            CliAgent::Codex => AgentKind::Codex,
            CliAgent::Antigravity => AgentKind::Antigravity,
        }
    }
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
        agent: CliAgent,
    },
    /// Show server exposure mode, policy status, and daemon health
    Status {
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
    /// Enable a disabled public server locally (non-public servers require v0.2 human presence)
    On { server: String },
    /// Disable a server locally in gitignored local.override.yaml
    Off { server: String },
    /// Invoke a Mode B allowlisted tool via mcpgeard (exit codes 0-7)
    Call {
        server: String,
        tool: String,
        /// JSON object arguments (prefer --stdin for sensitive values; argv is visible in `ps`)
        #[arg(long)]
        json: Option<String>,
        /// Read JSON object arguments from stdin
        #[arg(long)]
        stdin: bool,
        /// Comma-separated field names to project from structured JSON output
        #[arg(long, value_delimiter = ',')]
        fields: Option<Vec<String>>,
        /// Truncate output to at most N bytes (minimum 256) with 0600 redacted spill file
        #[arg(long)]
        max_bytes: Option<usize>,
        /// Compact JSON output
        #[arg(long)]
        compact: bool,
    },
    /// Cleanly remove all mcpgear-owned provider entries without touching unmanaged entries
    Rollback {
        #[arg(long)]
        dry_run: bool,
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
    /// Run mcpgeard in the foreground on ~/.local/state/mcpgear/run/data.sock
    Start {
        /// Skip root-ownership check on /etc/mcpgear/machine.toml (debug builds only)
        #[cfg(debug_assertions)]
        #[arg(long, hide = true)]
        allow_non_root_headless: bool,
    },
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
        } => {
            cmd_init(&paths, &machine, trust_tier.into(), force)?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::Validate { json: as_json } => cmd_validate(&paths, as_json),
        Commands::Daemon { action } => match action {
            DaemonAction::Start {
                #[cfg(debug_assertions)]
                allow_non_root_headless,
            } => {
                let mut dcfg = DaemonConfig::from_paths(paths);
                #[cfg(debug_assertions)]
                if allow_non_root_headless {
                    dcfg.enforce_root_ownership = false;
                }
                eprintln!(
                    "mcpgeard listening on {}",
                    dcfg.paths.data_socket().display()
                );
                run_daemon(dcfg, None)
                    .await
                    .map_err(|e| anyhow::anyhow!("{e}"))?;
                Ok(ExitCode::SUCCESS)
            }
        },
        Commands::Proxy { server } => cmd_proxy(&paths, &server).await,
        Commands::Sync {
            dry_run,
            force_ids,
            json: as_json,
        } => cmd_sync(&paths, dry_run, force_ids, as_json),
        Commands::Adopt { server, agent } => cmd_adopt(&paths, &server, agent.into()),
        Commands::Status { json: as_json } => cmd_status(&paths, as_json).await,
        Commands::Brief {
            for_agent,
            server,
            json: as_json,
            markdown,
        } => cmd_brief(&paths, for_agent.map(Into::into), server, as_json, markdown).await,
        Commands::On { server } => cmd_toggle(&paths, &server, true),
        Commands::Off { server } => cmd_toggle(&paths, &server, false),
        Commands::Call {
            server,
            tool,
            json: json_arg,
            stdin,
            fields,
            max_bytes,
            compact,
        } => {
            cmd_call(
                &paths, &server, &tool, json_arg, stdin, fields, max_bytes, compact,
            )
            .await
        }
        Commands::Rollback { dry_run } => cmd_rollback(&paths, dry_run, false),
        Commands::Uninstall { dry_run } => cmd_rollback(&paths, dry_run, true),
        Commands::Doctor { json: as_json } => cmd_doctor(&paths, as_json).await,
    }
}

fn cmd_init(paths: &McpgearPaths, machine_id: &str, tier: TrustTier, force: bool) -> Result<()> {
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
    Ok(())
}

fn cmd_validate(paths: &McpgearPaths, as_json: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let trust_res = validate_machine_trust_root(&machine, &paths.machine_toml, true);
    let catalog = paths.load_catalog()?;
    let quirks_ok = OAuthQuirkRegistry::load_builtin().is_ok();
    let profiles = load_profiles_map(&paths.config_dir);
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id);
    let local_ov = load_yaml::<LocalOverride>(&paths.local_override_path()).unwrap_or_default();

    let resolved =
        resolve_effective_servers(&machine, &catalog, &profiles, &machine_ov, &local_ov, None)?;

    let mut binding_errors = Vec::new();
    for srv in resolved.values() {
        if let mcpgear_core::policy::ServerPolicyStatus::BindingInvalid { reason } = &srv.status {
            binding_errors.push(format!("{}: {reason}", srv.id));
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

async fn cmd_proxy(paths: &McpgearPaths, server: &str) -> Result<ExitCode> {
    let sock = paths.data_socket();
    let mut stream = UnixStream::connect(&sock).await.with_context(|| {
        format!(
            "cannot connect to mcpgeard at {} — start it with `mcpgear daemon start`",
            sock.display()
        )
    })?;

    write_frame(
        &mut stream,
        &DaemonRequest::ProxyAttach {
            server: server.to_string(),
        },
    )
    .await?;

    let resp: DaemonResponse = read_frame(&mut stream).await?;
    if !matches!(resp, DaemonResponse::ProxyReady { .. }) {
        bail!("unexpected proxy handshake response: {resp:?}");
    }

    let (sock_read, mut sock_write) = stream.into_split();
    let mut sock_lines = BufReader::new(sock_read);
    let mut stdin_lines = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();

    let to_daemon = async {
        let mut line = String::new();
        loop {
            line.clear();
            let n = stdin_lines.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            sock_write.write_all(line.as_bytes()).await?;
            sock_write.flush().await?;
        }
        Ok::<_, std::io::Error>(())
    };

    let from_daemon = async {
        let mut line = String::new();
        loop {
            line.clear();
            let n = sock_lines.read_line(&mut line).await?;
            if n == 0 {
                break;
            }
            stdout.write_all(line.as_bytes()).await?;
            stdout.flush().await?;
        }
        Ok::<_, std::io::Error>(())
    };

    tokio::select! {
        _ = to_daemon => {}
        _ = from_daemon => {}
    }

    Ok(ExitCode::SUCCESS)
}

fn cmd_sync(
    paths: &McpgearPaths,
    dry_run: bool,
    force_ids: Vec<String>,
    as_json: bool,
) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    validate_machine_trust_root(&machine, &paths.machine_toml, true)?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir);
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id);
    let local_ov = load_yaml::<LocalOverride>(&paths.local_override_path()).unwrap_or_default();

    let resolved =
        resolve_effective_servers(&machine, &catalog, &profiles, &machine_ov, &local_ov, None)?;
    let mcpgear_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("mcpgear"));
    let force_set: BTreeSet<String> = force_ids.into_iter().collect();

    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let approvals = ApprovalsStore::load(&paths.approvals_path()).unwrap_or_default();

    let adapters = default_adapters();
    let mut reports = Vec::new();
    let mut provider_skill_dirs = Vec::new();
    let mut has_conflicts = false;

    for adapter in &adapters {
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
            reports.push(rep);
        }
    }

    let mat = materialize_mode_b(
        &machine,
        &paths.materialized_dir,
        &provider_skill_dirs,
        &resolved,
        &approvals,
        dry_run,
    )?;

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
                "skills_skipped_user_owned": mat.skipped_user_owned,
            }))?
        );
    } else {
        for rep in &reports {
            println!(
                "[{:?}] {} (wrote={}, changes={}, conflicts={})",
                rep.agent,
                rep.target_path.display(),
                rep.wrote,
                rep.changes.len(),
                rep.conflicts.len()
            );
            for c in &rep.conflicts {
                eprintln!("  CONFLICT: {c:?}");
            }
        }
        println!(
            "Mode B skills: written={}, removed={}, skipped_user_owned={}",
            mat.written_skills.len(),
            mat.removed_skills.len(),
            mat.skipped_user_owned.len()
        );
    }

    Ok(if has_conflicts {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn cmd_adopt(paths: &McpgearPaths, server: &str, agent: AgentKind) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let adapters = default_adapters();
    let adapter = adapters
        .iter()
        .find(|a| a.kind() == agent)
        .context("unsupported agent")?;

    for target in adapter.target_paths(&machine) {
        let key = target.display().to_string();
        let entry = state.targets.entry(key).or_default();
        // Record placeholder base without copying potential credentials into managed-state.json
        entry
            .owned_entries
            .insert(server.to_string(), json!({"__adopted__": true}));
    }
    state.save(&paths.managed_state_path())?;
    println!(
        "Adopted '{server}' for {:?}. Run `mcpgear sync --force {server}` to replace with mcpgear proxy entry.",
        agent
    );
    Ok(ExitCode::SUCCESS)
}

async fn cmd_status(paths: &McpgearPaths, as_json: bool) -> Result<ExitCode> {
    let sock = paths.data_socket();
    if let Ok(DaemonResponse::Status { data }) =
        send_daemon_request(&sock, &DaemonRequest::Status).await
    {
        if as_json {
            println!("{}", serde_json::to_string_pretty(&data)?);
        } else {
            println!(
                "mcpgeard: running ({})\nmachine: {} ({:?})",
                sock.display(),
                data["machine_id"].as_str().unwrap_or("?"),
                data["trust_tier"]
            );
            if let Some(arr) = data["servers"].as_array() {
                for s in arr {
                    println!(
                        "  - {:<16} expose={:<6} class={:<8} status={}",
                        s["id"].as_str().unwrap_or(""),
                        s["expose"].as_str().unwrap_or(""),
                        s["credential_class"].as_str().unwrap_or(""),
                        s["policy_status"]
                    );
                }
            }
        }
        return Ok(ExitCode::SUCCESS);
    }

    // Fallback offline static status
    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let profiles = load_profiles_map(&paths.config_dir);
    let machine_ov = load_machine_git_overlay(&paths.config_dir, &machine.machine_id);
    let local_ov = load_yaml::<LocalOverride>(&paths.local_override_path()).unwrap_or_default();
    let resolved =
        resolve_effective_servers(&machine, &catalog, &profiles, &machine_ov, &local_ov, None)?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "daemon": "stopped",
                "machine_id": machine.machine_id,
                "servers": resolved.values().collect::<Vec<_>>(),
            }))?
        );
    } else {
        println!(
            "mcpgeard: stopped (run `mcpgear daemon start`)\nmachine: {}",
            machine.machine_id
        );
        for s in resolved.values() {
            println!(
                "  - {:<16} expose={:?} class={:?} status={:?}",
                s.id, s.expose, s.credential_class, s.status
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
    let sock = paths.data_socket();
    match send_daemon_request(
        &sock,
        &DaemonRequest::Brief {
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

fn cmd_toggle(paths: &McpgearPaths, server: &str, enable: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let catalog = paths.load_catalog()?;
    let mut local_ov = load_yaml::<LocalOverride>(&paths.local_override_path()).unwrap_or_default();

    if enable {
        let cc = catalog
            .servers
            .get(server)
            .and_then(|s| s.credential_class)
            .unwrap_or(catalog.defaults.credential_class);
        if cc != CredentialClass::Public {
            eprintln!(
                "Policy blocked (exit 3): `mcpgear on` for non-public server '{server}' ({cc:?}) requires v0.2 OS human-presence approval. Ask the human operator to update the machine policy."
            );
            return Ok(ExitCode::from(3));
        }
        local_ov.disabled.remove(server);
        local_ov.enabled.insert(server.to_string());
    } else {
        local_ov.enabled.remove(server);
        local_ov.disabled.insert(server.to_string());
    }

    let rendered = serde_yaml::to_string(&local_ov)?;
    atomic_write_preserving_symlink(&paths.local_override_path(), rendered.as_bytes())?;
    println!(
        "{} '{}' in {} (machine '{}'). Run `mcpgear sync` to apply.",
        if enable { "Enabled" } else { "Disabled" },
        server,
        paths.local_override_path().display(),
        machine.machine_id
    );
    Ok(ExitCode::SUCCESS)
}

#[allow(clippy::too_many_arguments)]
async fn cmd_call(
    paths: &McpgearPaths,
    server: &str,
    tool: &str,
    json_arg: Option<String>,
    use_stdin: bool,
    fields: Option<Vec<String>>,
    max_bytes: Option<usize>,
    compact: bool,
) -> Result<ExitCode> {
    if json_arg.is_some() && use_stdin {
        eprintln!("Invalid arguments (exit 2, no dispatch): --json and --stdin are mutually exclusive");
        return Ok(ExitCode::from(2));
    }
    if let Some(mb) = max_bytes
        && mb < mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
    {
        eprintln!(
            "Invalid arguments (exit 2, no dispatch): --max-bytes must be at least {} bytes (got {mb})",
            mcpgear_core::shaping::MIN_MAX_BYTES_BUDGET
        );
        return Ok(ExitCode::from(2));
    }

    let raw_args = if use_stdin {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf)?;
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

    let arguments: Value = match serde_json::from_str(&raw_args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Invalid JSON arguments (exit 2, no dispatch): {e}");
            return Ok(ExitCode::from(2));
        }
    };

    let cwd = std::env::current_dir()
        .ok()
        .map(|p| p.display().to_string());
    let sock = paths.data_socket();
    let resp = match send_daemon_request(
        &sock,
        &DaemonRequest::CallTool {
            server: server.to_string(),
            tool: tool.to_string(),
            arguments,
            cwd,
        },
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "Cannot reach mcpgeard at {} ({e}). Start with `mcpgear daemon start`.",
                sock.display()
            );
            return Ok(ExitCode::from(6));
        }
    };

    let shape_opts = ShapingOptions {
        fields,
        max_bytes,
        compact,
        spill_dir: Some(paths.state_dir.join("spill")),
    };

    match resp {
        DaemonResponse::ToolResult {
            exit_code,
            structured_content,
            text_items,
            stderr_hint,
        } => {
            if let Some(h) = stderr_hint {
                eprintln!("{h}");
            }
            if let Some(sc) = structured_content {
                match shape_json(&sc, &shape_opts) {
                    Ok(out) => println!("{out}"),
                    Err(e) => {
                        // NEVER return exit 2 after dispatch (prevents duplicate write retries!)
                        eprintln!("Warning: output shaping failed after tool execution ({e}); emitting unshaped redacted JSON");
                        println!("{}", serde_json::to_string(&sc).unwrap_or_default());
                    }
                }
            } else {
                let joined = text_items.join("\n");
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
        DaemonResponse::Error {
            exit_code,
            message,
            hint,
        } => {
            eprintln!("{message}");
            if let Some(h) = hint {
                eprintln!("Hint: {h}");
            }
            Ok(ExitCode::from(exit_code as u8))
        }
        other => {
            eprintln!("Unexpected daemon response: {other:?}");
            Ok(ExitCode::from(6))
        }
    }
}

fn cmd_rollback(paths: &McpgearPaths, dry_run: bool, remove_skills: bool) -> Result<ExitCode> {
    let machine = paths.load_machine_config()?;
    let mut state = ManagedState::load(&paths.managed_state_path())?;
    let adapters = default_adapters();

    for adapter in &adapters {
        for target in adapter.target_paths(&machine) {
            if target.exists() {
                let rep = adapter.rollback_target(&target, &mut state, dry_run)?;
                println!(
                    "Rollback [{:?}] {} (wrote={}, changes={})",
                    rep.agent,
                    rep.target_path.display(),
                    rep.wrote,
                    rep.changes.len()
                );
            }
        }
        if remove_skills {
            let sdir = adapter.skills_dir(&machine);
            let mat = materialize_mode_b(
                &machine,
                &paths.materialized_dir,
                &[(adapter.kind(), sdir)],
                &BTreeMap::new(),
                &ApprovalsStore::default(),
                dry_run,
            )?;
            println!(
                "Removed {} mcpgear skills for {:?}",
                mat.removed_skills.len(),
                adapter.kind()
            );
        }
    }

    if !dry_run {
        state.save(&paths.managed_state_path())?;
    }
    Ok(ExitCode::SUCCESS)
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

    if let Ok(machine) = &machine_res {
        match validate_machine_trust_root(machine, &paths.machine_toml, true) {
            Ok(()) => trust_ok = true,
            Err(e) => trust_err = Some(e.to_string()),
        }
        for adapter in default_adapters() {
            let sdir = adapter.skills_dir(machine);
            foreign_skills.extend(detect_foreign_host_skills(&sdir, &machine.machine_id));
        }
        if let Ok(cwd) = std::env::current_dir()
            && let Ok(cat) = paths.load_catalog() {
                let ids: BTreeSet<String> = cat.servers.keys().cloned().collect();
                mcpjson_shadows = ClaudeAdapter::detect_mcpjson_shadows(&cwd, &ids);
            }
    }

    let report = json!({
        "daemon_running": daemon_running,
        "data_socket": sock.display().to_string(),
        "sandbox_allow_unix_sockets_entry": sock.display().to_string(),
        "machine_toml": paths.machine_toml.display().to_string(),
        "trust_root_ok": trust_ok,
        "trust_root_error": trust_err,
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
        if !mcpjson_shadows.is_empty() {
            println!("  WARNING: .mcp.json in CWD shadows managed servers: {:?}", mcpjson_shadows);
        }
        if !foreign_skills.is_empty() {
            println!("  WARNING: foreign-host mcpgear SKILL.md detected (check synced skills): {:?}", foreign_skills);
        }
    }

    Ok(if trust_ok && mcpjson_shadows.is_empty() && foreign_skills.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn load_profiles_map(config_dir: &Path) -> BTreeMap<String, ProfileConfig> {
    let mut map = BTreeMap::new();
    let dir = config_dir.join("profiles");
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) == Some("yaml")
                && let (Some(stem), Ok(prof)) = (
                    p.file_stem().and_then(|s| s.to_str()),
                    load_yaml::<ProfileConfig>(&p),
                ) {
                    map.insert(stem.to_string(), prof);
                }
        }
    }
    map
}

fn load_machine_git_overlay(config_dir: &Path, machine_id: &str) -> MachineGitOverlay {
    let p = config_dir
        .join("machines")
        .join(format!("{machine_id}.yaml"));
    load_yaml(&p).unwrap_or_default()
}
