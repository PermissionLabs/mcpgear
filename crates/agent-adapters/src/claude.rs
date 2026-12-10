//! Claude Code adapter (`~/.claude.json`, `.mcp.json` shadow detection, `~/.claude/skills`).

use crate::{AdapterError, AgentAdapter, TargetSyncReport};
use mcpgear_core::config::{AgentKind, MachineConfig};
use mcpgear_core::merge::{
    ManagedState, MergeChange, PendingWriteIntent, TargetLedger, atomic_write_preserving_symlink,
    sha256_bytes, three_way_merge_map,
};
use mcpgear_core::policy::ResolvedServer;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct ClaudeAdapter;

impl ClaudeAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "type": "stdio",
            "command": mcpgear_bin.display().to_string(),
            "args": ["proxy", server_id]
        })
    }

    /// Detects whether a workspace `.mcp.json` defines server IDs that shadow
    /// `mcpgear`-managed user-scope entries in `~/.claude.json`.
    pub fn detect_mcpjson_shadows(
        workspace_root: &Path,
        managed_ids: &BTreeSet<String>,
    ) -> Vec<String> {
        let mcp_json = workspace_root.join(".mcp.json");
        let Ok(raw) = std::fs::read_to_string(&mcp_json) else {
            return Vec::new();
        };
        let Ok(val) = serde_json::from_str::<Value>(&raw) else {
            return Vec::new();
        };
        let Some(map) = val.get("mcpServers").and_then(Value::as_object) else {
            return Vec::new();
        };
        map.keys()
            .filter(|k| managed_ids.contains(*k))
            .cloned()
            .collect()
    }
}

impl AgentAdapter for ClaudeAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Claude
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.claude.enabled {
            return Vec::new();
        }
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .claude
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".claude.json"));
        let mut paths = vec![primary];
        paths.extend(
            machine
                .adapters
                .claude
                .extra_config_paths
                .iter()
                .map(|p| crate::expand_tilde(p)),
        );
        paths
    }

    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        machine
            .adapters
            .claude
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".claude").join("skills"))
    }

    fn has_server_entry(&self, target_path: &Path, server_id: &str) -> Result<bool, AdapterError> {
        json_key_has_server_entry("mcpServers", target_path, server_id)
    }

    fn sync_target(
        &self,
        target_path: &Path,
        mcpgear_bin: &Path,
        servers: &BTreeMap<String, ResolvedServer>,
        state: &mut ManagedState,
        force_ids: &BTreeSet<String>,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError> {
        let mut ours = BTreeMap::new();
        for (id, srv) in servers {
            if srv.is_active()
                && srv.supports_native()
                && srv.providers.contains(&AgentKind::Claude)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_mcp_servers(
            AgentKind::Claude,
            target_path,
            &ours,
            state,
            force_ids,
            dry_run,
        )
    }

    fn rollback_target(
        &self,
        target_path: &Path,
        state: &mut ManagedState,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError> {
        sync_json_mcp_servers(
            AgentKind::Claude,
            target_path,
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

pub(crate) fn json_key_has_server_entry(
    json_key: &str,
    target_path: &Path,
    server_id: &str,
) -> Result<bool, AdapterError> {
    if !target_path.exists() {
        return Ok(false);
    }
    let bytes = std::fs::read(target_path).map_err(|source| AdapterError::Io {
        path: target_path.to_path_buf(),
        source,
    })?;
    let val: Value = serde_json::from_slice(&bytes).map_err(|source| AdapterError::Json {
        path: target_path.to_path_buf(),
        source,
    })?;
    let root_obj = val.as_object().ok_or_else(|| AdapterError::InvalidStructure {
        path: target_path.to_path_buf(),
        reason: "root JSON must be an object".into(),
    })?;
    match root_obj.get(json_key) {
        None => Ok(false),
        Some(Value::Object(m)) => Ok(m.contains_key(server_id)),
        Some(_) => Err(AdapterError::InvalidStructure {
            path: target_path.to_path_buf(),
            reason: format!("'{json_key}' field must be a JSON object"),
        }),
    }
}

pub(crate) fn sync_json_mcp_servers(
    agent: AgentKind,
    target_path: &Path,
    ours: &BTreeMap<String, Value>,
    state: &mut ManagedState,
    force_ids: &BTreeSet<String>,
    dry_run: bool,
) -> Result<TargetSyncReport, AdapterError> {
    sync_json_key(
        agent,
        "mcpServers",
        target_path,
        ours,
        state,
        force_ids,
        dry_run,
    )
}

pub(crate) fn sync_json_key(
    agent: AgentKind,
    json_key: &str,
    target_path: &Path,
    ours: &BTreeMap<String, Value>,
    state: &mut ManagedState,
    force_ids: &BTreeSet<String>,
    dry_run: bool,
) -> Result<TargetSyncReport, AdapterError> {
    let key = target_path.display().to_string();
    let (mut root, prev_sha) = if target_path.exists() {
        let bytes = std::fs::read(target_path).map_err(|source| AdapterError::Io {
            path: target_path.to_path_buf(),
            source,
        })?;
        let sha = Some(sha256_bytes(&bytes));
        let val: Value = serde_json::from_slice(&bytes).map_err(|source| AdapterError::Json {
            path: target_path.to_path_buf(),
            source,
        })?;
        (val, sha)
    } else {
        (json!({ json_key: {} }), None)
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| AdapterError::InvalidStructure {
            path: target_path.to_path_buf(),
            reason: "root JSON must be an object".into(),
        })?;

    let theirs = match root_obj.get(json_key) {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            return Err(AdapterError::InvalidStructure {
                path: target_path.to_path_buf(),
                reason: format!("'{json_key}' field must be a JSON object"),
            });
        }
    };

    let ledger = state.targets.get(&key).cloned().unwrap_or_default();
    let outcome = three_way_merge_map(&ledger.owned_entries, &theirs, ours, force_ids);
    let has_file_mutations = outcome.changes.iter().any(MergeChange::mutates_target);
    let visible_changes: Vec<MergeChange> = outcome
        .changes
        .into_iter()
        .filter(|c| !c.is_noop())
        .collect();

    if !outcome.conflicts.is_empty() || dry_run {
        return Ok(TargetSyncReport {
            agent,
            target_path: target_path.to_path_buf(),
            dry_run,
            changes: visible_changes,
            conflicts: outcome.conflicts,
            wrote: false,
        });
    }

    if !has_file_mutations {
        // Update ownership ledger only if ownership metadata changed (e.g., dropping
        // externally deleted entries), without rewriting or creating the IDE config file.
        if outcome.next_owned != ledger.owned_entries {
            if outcome.next_owned.is_empty() && !target_path.exists() {
                state.targets.remove(&key);
            } else {
                state.targets.insert(
                    key,
                    TargetLedger {
                        owned_entries: outcome.next_owned,
                        last_target_sha256: prev_sha,
                    },
                );
            }
        }
        return Ok(TargetSyncReport {
            agent,
            target_path: target_path.to_path_buf(),
            dry_run: false,
            changes: visible_changes,
            conflicts: Vec::new(),
            wrote: false,
        });
    }

    root_obj.insert(json_key.into(), Value::Object(outcome.merged_map));
    let rendered =
        serde_json::to_vec_pretty(&root).map_err(|source| AdapterError::Json {
            path: target_path.to_path_buf(),
            source,
        })?;

    // Journal durable intent before atomic replacement
    state.pending_journal.insert(
        key.clone(),
        PendingWriteIntent {
            target_path: key.clone(),
            prev_target_sha256: prev_sha,
            old_owned_entries: ledger.owned_entries,
            new_owned_entries: outcome.next_owned.clone(),
        },
    );

    atomic_write_preserving_symlink(target_path, &rendered).map_err(|source| AdapterError::Io {
        path: target_path.to_path_buf(),
        source,
    })?;

    let next_sha = Some(sha256_bytes(&rendered));
    state.pending_journal.remove(&key);
    state.targets.insert(
        key,
        TargetLedger {
            owned_entries: outcome.next_owned,
            last_target_sha256: next_sha,
        },
    );

    Ok(TargetSyncReport {
        agent,
        target_path: target_path.to_path_buf(),
        dry_run: false,
        changes: visible_changes,
        conflicts: Vec::new(),
        wrote: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::config::*;
    use mcpgear_core::policy::ServerPolicyStatus;

    #[test]
    fn golden_claude_fixture_preserves_unmanaged_and_non_mcp_state() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join(".claude.json");
        let fixture = include_str!("../../../tests/fixtures/claude_user_config.json");
        std::fs::write(&target, fixture).unwrap();

        let mut servers = BTreeMap::new();
        servers.insert(
            "playwright".into(),
            ResolvedServer {
                id: "playwright".into(),
                description: "Browser".into(),
                transport: TransportSpec::Stdio {
                    command: "/opt/homebrew/bin/npx".into(),
                    args: vec!["-y".into(), "@playwright/mcp@0.0.42".into()],
                    env_refs: BTreeMap::new(),
                    lifecycle: StdioLifecycle::Stateful,
                },
                auth: AuthSpec::None,
                credential_class: CredentialClass::Public,
                expose: ExposeMode::Native,
                proxy: ProxyMode::Uds,
                providers: [AgentKind::Claude].into_iter().collect(),
                allow_tools: BTreeSet::new(),
                confirm_tools: BTreeSet::new(),
                deny_tools: BTreeSet::new(),
                catalog_integrity: CatalogIntegrityMode::Warn,
                idle_timeout_secs: 300,
                status: ServerPolicyStatus::Allowed,
                descriptor_sha256: "abc".into(),
            },
        );

        let mut state = ManagedState::default();
        let report = ClaudeAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(report.wrote);
        assert!(report.conflicts.is_empty());

        let updated: Value = serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        // Non-MCP state preserved
        assert_eq!(updated["numStartups"], json!(42));
        assert!(updated["projects"]["/example/workspace"].is_object());
        // Unmanaged t3-code preserved
        assert_eq!(updated["mcpServers"]["t3-code"]["command"], json!("/usr/local/bin/t3-mcp"));
        // Managed playwright added with absolute binary path
        assert_eq!(
            updated["mcpServers"]["playwright"]["command"],
            json!("/opt/homebrew/bin/mcpgear")
        );

        // Second sync with no changes must be a true no-op: no rewrite, no reported changes
        let bytes_before = std::fs::read(&target).unwrap();
        let noop_rep = ClaudeAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!noop_rep.wrote);
        assert!(noop_rep.changes.is_empty());
        assert!(noop_rep.conflicts.is_empty());
        assert_eq!(std::fs::read(&target).unwrap(), bytes_before);

        // External edit to managed entry is preserved without rewriting the file
        let edited_json = r#"{ "z_last": true, "numStartups": 42, "mcpServers": { "t3-code": { "command": "/usr/local/bin/t3-mcp" }, "playwright": { "type": "stdio", "command": "/custom/bin/mcpgear", "args": ["proxy", "playwright"] } } }"#;
        std::fs::write(&target, edited_json).unwrap();
        let preserve_rep = ClaudeAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!preserve_rep.wrote);
        assert_eq!(
            preserve_rep.changes,
            vec![MergeChange::PreserveExternalEdit {
                id: "playwright".into()
            }]
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), edited_json);

        // Re-sync with --force restores managed entry cleanly
        let forced_rep = ClaudeAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &["playwright".to_string()].into_iter().collect(),
                false,
            )
            .unwrap();
        assert!(forced_rep.wrote);

        // Rollback removes playwright while leaving t3-code & non-MCP state intact
        let rb = ClaudeAdapter
            .rollback_target(&target, &mut state, false)
            .unwrap();
        assert!(rb.wrote);
        let rolled: Value = serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert!(rolled["mcpServers"].get("playwright").is_none());
        assert!(rolled["mcpServers"].get("t3-code").is_some());
        assert_eq!(rolled["numStartups"], json!(42));

        // Empty desired servers must not create a missing config file
        let missing_target = dir.path().join("never_created.json");
        let empty_rep = ClaudeAdapter
            .sync_target(
                &missing_target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &BTreeMap::new(),
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!empty_rep.wrote);
        assert!(empty_rep.changes.is_empty());
        assert!(!missing_target.exists());
    }
}
