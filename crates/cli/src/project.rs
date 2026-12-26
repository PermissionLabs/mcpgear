//! Explicit, checkout-only provider sync. No project skills, hooks or global writes.
use super::*;
use mcpgear_agent_adapters::project::{project_path, sync_project_target};
use mcpgear_agent_adapters::{AdapterError, TargetSyncReport};
use serde::Serialize;
use std::os::unix::fs::OpenOptionsExt;

fn same_path(a: &Path, b: &Path) -> bool {
    fn normalize(p: &Path) -> PathBuf {
        if let Ok(path) = p.canonicalize() {
            return path;
        }
        match (p.parent(), p.file_name()) {
            (Some(parent), Some(name)) => normalize(parent).join(name),
            _ => p.to_owned(),
        }
    }
    normalize(a) == normalize(b)
}

/// Refuse custom global targets that would write an absolute executable or a
/// global server list into a checkout with an enrolled project.
pub(super) fn check_global_targets(machine: &MachineConfig) -> Result<()> {
    let roots: BTreeSet<_> = machine
        .bindings
        .values()
        .filter_map(|b| b.repo.as_ref().map(|r| &r.root))
        .collect();
    if roots.is_empty() {
        return Ok(());
    }
    let globals: Vec<_> = default_adapters()
        .iter()
        .flat_map(|a| a.configured_paths(machine))
        .collect();
    for root in roots {
        for relative in AgentKind::all().into_iter().filter_map(project_path) {
            let file = root.join(relative);
            if globals.iter().any(|p| same_path(p, &file)) {
                bail!(
                    "global provider path overlaps project target {}",
                    file.display()
                );
            }
        }
    }
    Ok(())
}

pub(super) async fn cmd_project(
    paths: &McpgearPaths,
    path: &Path,
    dry_run: bool,
    rollback: bool,
    force_ids: Vec<String>,
    as_json: bool,
) -> Result<ExitCode> {
    let repo = RepoPin::require(path)?;
    let (machine, _) = load_and_validate_machine_trust_root(&paths.machine_toml, true)?;
    if !dry_run && !force_ids.is_empty() {
        let outcome = verify_human_presence(
            &HumanPresenceGate::from_machine(&machine),
            &PresencePrompt {
                operation: "sync.force".into(),
                server: force_ids.join(","),
                summary: format!(
                    "force project merge in {} for {:?}",
                    repo.root.display(),
                    force_ids
                ),
                args_sha256: sha256_bytes(&serde_json::to_vec(&(&repo, &force_ids))?),
            },
            as_json,
        )
        .await;
        if let PresenceOutcome::Denied { reason } = outcome {
            eprintln!("OS human presence denied project overwrite: {reason}");
            return Ok(ExitCode::from(3));
        }
    }

    let ledger = paths
        .state_dir
        .join(format!("project-{}.json", repo.identity));
    let _lock = if dry_run {
        None
    } else {
        std::fs::create_dir_all(&paths.state_dir)?;
        let file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(ledger.with_extension("lock"))?;
        file.lock()?;
        Some(file)
    };
    if ledger.symlink_metadata().is_ok_and(|m| !m.is_file()) {
        bail!("invalid project ownership file");
    }
    let mut state = ManagedState::load(&ledger)?;
    let servers = if rollback {
        BTreeMap::new()
    } else {
        let workspace = Workspace::load(Some(&repo.root))?;
        if workspace.repo.as_ref() != Some(&repo) {
            bail!("checkout changed during sync");
        }
        let mut resolved = resolve_for_workspace(
            &machine,
            &paths.load_catalog()?,
            &load_profiles_map(&paths.config_dir)?,
            &load_machine_git_overlay(&paths.config_dir, &machine.machine_id)?,
            &load_local_override_strict(&paths.local_override_path())?,
            &workspace,
        )?;
        resolved
            .retain(|id, _| machine.bindings.get(id).and_then(|b| b.repo.as_ref()) == Some(&repo));
        resolved
    };

    let force = force_ids.into_iter().collect();
    let mut targets = Vec::new();
    let mut unsupported = Vec::new();
    let adapters = default_adapters();
    let global_paths: Vec<_> = adapters
        .iter()
        .flat_map(|a| a.configured_paths(&machine))
        .collect();
    for adapter in &adapters {
        let kind = adapter.kind();
        let Some(rel) = project_path(kind) else {
            if adapter.is_enabled(&machine) {
                unsupported.push(kind);
            }
            continue;
        };
        let target = repo.root.join(rel);
        let owned = state
            .targets
            .get(&target.display().to_string())
            .is_some_and(|t| !t.owned_entries.is_empty());
        let desired = servers
            .values()
            .any(|s| s.is_active() && s.supports_native() && s.providers.contains(&kind));
        if !owned && !desired {
            continue;
        }
        targets.push((kind, target));
    }

    let mut reports = Vec::new();
    let mut completed = 0;
    let mut saved = false;
    // Preview every target before writing. On apply, re-read each file and
    // retain its report even if the subsequent ownership save fails.
    let mut run_pass = |preview: bool| -> Result<bool, ProjectError> {
        reports.clear();
        let mut conflicts = false;
        for (kind, path) in &targets {
            let failure = |message| ProjectError {
                stage: if preview { "preflight" } else { "apply" },
                agent: *kind,
                path: path.clone(),
                message,
            };
            if global_paths.iter().any(|p| same_path(p, path)) {
                return Err(failure(
                    "project target overlaps a global provider path".into(),
                ));
            }
            // Adapters can drop stale ownership without writing the provider file.
            let key = path.display().to_string();
            let prior = if preview {
                None
            } else {
                state.targets.get(&key).cloned()
            };
            let report = sync_project_target(*kind, &repo, &servers, &mut state, &force, preview)
                .map_err(|e| failure(describe_error(e)))?;
            conflicts |= !report.conflicts.is_empty();
            let changed = report.wrote || (!preview && prior.as_ref() != state.targets.get(&key));
            reports.push(report);
            if preview {
                continue;
            }
            if conflicts {
                break;
            }
            if changed {
                state.save(&ledger).map_err(|e| ProjectError {
                    stage: "ledger",
                    agent: *kind,
                    path: ledger.clone(),
                    message: e.to_string(),
                })?;
                saved = true;
            }
            completed += 1;
        }
        Ok(conflicts)
    };

    let preview = run_pass(true);
    let blocked = !matches!(preview, Ok(false));
    let error = if dry_run || blocked {
        preview.err()
    } else {
        run_pass(false).err()
    };
    // A parser error may follow a conflict on another file.
    let conflicts = reports.iter().any(|r| !r.conflicts.is_empty());
    let failed = conflicts || error.is_some();
    let wrote = reports.iter().any(|r| r.wrote);
    let status = if blocked {
        "preflight_blocked"
    } else if failed {
        if saved || wrote { "partial" } else { "failed" }
    } else if dry_run {
        "dry_run"
    } else {
        "applied"
    };
    let unprocessed: Vec<_> = if failed {
        targets[completed..].iter().map(|(kind, _)| *kind).collect()
    } else {
        Vec::new()
    };
    let operation = if rollback { "rollback" } else { "sync" };
    let recovery = failed.then(|| {
        let advice = if error.as_ref().is_some_and(|e| e.stage == "ledger") {
            if !reports.last().is_some_and(|r| r.wrote) {
                "Ownership was not saved. This provider file stayed unchanged. Repair state storage and retry the ownership update."
            } else if rollback {
                "Ownership was not saved after removal. Check the provider file for removed entries. Repair state storage and retry rollback to clear stale ownership."
            } else {
                "Ownership was not saved after a file change. Check this provider's changes. New entries may be unmanaged and edits or deletions may leave stale ownership. Repair state storage before retrying."
            }
        } else if blocked {
            "No project files were changed. Inspect the reported files and resolve errors or conflicting IDs without overwriting user edits."
        } else if wrote {
            "Earlier writes remain in place. Inspect the reported files and resolve the failure before retrying."
        } else if saved {
            "Earlier ownership updates remain saved. No project files were written. Inspect the reported failure before retrying."
        } else {
            "No project files were written. Inspect the reported failure before retrying."
        };
        format!("{advice} From the checkout, preview with `mcpgear {operation} --repo . --dry-run`.")
    });

    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "repo": repo.root,
                "operation": operation,
                "status": status,
                "dry_run": dry_run,
                "has_conflicts": conflicts,
                "targets": reports,
                "unsupported_providers": unsupported,
                "unprocessed_providers": unprocessed,
                "error": error,
                "recovery": recovery,
            }))?
        );
    } else {
        println!(
            "Project {operation} {} (dry-run={dry_run}, status={status})",
            repo.root.display()
        );
        for kind in unsupported {
            eprintln!("{} does not support project {operation}", kind.as_str());
        }
        for report in reports {
            print_target(&report);
        }
        if let Some(e) = error {
            eprintln!(
                "ERROR [{}] {} {}: {}",
                e.agent.as_str(),
                e.stage,
                e.path.display(),
                e.message
            );
        }
        if !blocked {
            for kind in unprocessed {
                eprintln!("{} did not complete", kind.as_str());
            }
        }
        if let Some(hint) = recovery {
            eprintln!("{hint}");
        }
    }
    Ok(if failed {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

#[derive(Serialize)]
struct ProjectError {
    stage: &'static str,
    agent: AgentKind,
    path: PathBuf,
    message: String,
}

// Parser diagnostics can quote arbitrary lines of a provider configuration.
fn describe_error(error: AdapterError) -> String {
    match error {
        AdapterError::Io { source, .. } => source.to_string(),
        AdapterError::Json { source, .. } => format!(
            "invalid JSON at line {}, column {}",
            source.line(),
            source.column()
        ),
        AdapterError::Toml { .. } => "invalid TOML".into(),
        AdapterError::InvalidStructure { reason, .. } => reason,
    }
}

fn print_target(report: &TargetSyncReport) {
    let plan_only = report.dry_run || !report.conflicts.is_empty();
    let label = if plan_only {
        "plan only"
    } else if report.wrote {
        "written"
    } else {
        "unchanged"
    };
    println!(
        "[{}] {} ({label}, wrote={})",
        report.agent.as_str(),
        report.target_path.display(),
        report.wrote
    );
    for change in &report.changes {
        let prefix = if plan_only { "plan only: " } else { "" };
        println!("  {prefix}{change:?}");
    }
    for conflict in &report.conflicts {
        eprintln!(
            "  CONFLICT [{}] {}: {conflict:?}",
            report.agent.as_str(),
            report.target_path.display()
        );
    }
}
