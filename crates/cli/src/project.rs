//! Explicit, checkout-only provider sync. No project skills, hooks or global writes.
use super::*;
use mcpgear_agent_adapters::project::{project_path, sync_project_target};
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
        if global_paths.iter().any(|p| same_path(p, &target)) {
            bail!(
                "project target {} overlaps a global provider path",
                target.display()
            );
        }
        targets.push(kind);
    }

    // Preflight every participating file before the first write. Re-read on apply
    // and persist per target so a later I/O failure does not orphan prior writes.
    let mut reports = Vec::new();
    for kind in &targets {
        reports.push(sync_project_target(
            *kind, &repo, &servers, &mut state, &force, true,
        )?);
    }
    let mut conflicts = reports.iter().any(|r| !r.conflicts.is_empty());
    let mut unprocessed = Vec::new();
    if !dry_run && !conflicts {
        reports.clear();
        for &kind in &targets {
            let report = sync_project_target(kind, &repo, &servers, &mut state, &force, false)?;
            conflicts |= !report.conflicts.is_empty();
            reports.push(report);
            state.save(&ledger)?;
            if conflicts {
                unprocessed.extend_from_slice(&targets[reports.len()..]);
                break;
            }
        }
    }
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "repo": repo.root,
                "dry_run": dry_run,
                "has_conflicts": conflicts,
                "targets": reports,
                "unsupported_providers": unsupported,
                "unprocessed_providers": unprocessed,
            }))?
        );
    } else {
        println!("Project {} (dry-run={dry_run})", repo.root.display());
        for kind in unprocessed {
            eprintln!("{} was not applied due to an earlier conflict", kind.as_str());
        }
        for kind in unsupported {
            eprintln!("{} does not support project sync", kind.as_str());
        }
        for report in reports {
            println!(
                "[{}] {} (wrote={})",
                report.agent.as_str(),
                report.target_path.display(),
                report.wrote
            );
            for change in report.changes {
                println!("  {change:?}");
            }
            for conflict in report.conflicts {
                eprintln!("  CONFLICT {conflict:?}. Inspect the project file before retrying.");
            }
        }
    }
    Ok(if conflicts {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}
