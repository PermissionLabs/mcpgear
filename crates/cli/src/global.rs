//! Global provider configuration and ownership. Checkout targets live in project.
use super::{
    CliAdoptAgent, load_local_override_strict, project, stop_daemon_if_running,
    verify_human_presence,
};
use anyhow::{Context, Result, bail};
use mcpgear_agent_adapters::default_adapters;
use mcpgear_agent_adapters::skills::{MaterializeReport, materialize_mode_b};
use mcpgear_auth::{HumanPresenceGate, PresenceOutcome, PresencePrompt};
use mcpgear_core::approvals::ApprovalsStore;
use mcpgear_core::config::{AgentKind, McpgearPaths};
use mcpgear_core::merge::{ManagedState, MergeChange, MergeConflict};
use mcpgear_core::policy::{resolve_effective_servers, validate_machine_trust_root};
use mcpgear_core::workspace::{load_machine_git_overlay, load_profiles_map};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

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

pub(super) async fn cmd_sync(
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

pub(super) fn cmd_adopt(
    paths: &McpgearPaths,
    server: &str,
    agent: CliAdoptAgent,
) -> Result<ExitCode> {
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

pub(super) async fn cmd_rollback(
    paths: &McpgearPaths,
    dry_run: bool,
    remove_skills: bool,
) -> Result<ExitCode> {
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
