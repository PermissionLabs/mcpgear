//! Codex CLI adapter (`$CODEX_HOME/config.toml` via format-preserving `toml_edit` CST,
//! `~/.agents/skills`, defense-in-depth `disabled_tools`).

use crate::{AdapterError, AgentAdapter, TargetSyncReport};
use mcpgear_core::config::{AgentKind, MachineConfig};
use mcpgear_core::merge::{
    ManagedState, MergeChange, PendingWriteIntent, TargetLedger,
    sha256_bytes, three_way_merge_map,
};
use mcpgear_core::policy::ResolvedServer;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use toml_edit::{Array, DocumentMut, Item, Table, value};

pub struct CodexAdapter;

impl CodexAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, srv: &ResolvedServer) -> Value {
        let mut obj = Map::new();
        obj.insert("command".into(), json!(mcpgear_bin.display().to_string()));
        obj.insert("args".into(), json!(["proxy", srv.id]));
        obj.insert("enabled".into(), json!(true));
        if !srv.deny_tools.is_empty() {
            let denied: Vec<&String> = srv.deny_tools.iter().collect();
            obj.insert("disabled_tools".into(), json!(denied));
        }
        Value::Object(obj)
    }
}

impl AgentAdapter for CodexAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Codex
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.codex.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let primary = machine
            .adapters
            .codex
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| {
                if let Some(codex_home) = std::env::var_os("CODEX_HOME") {
                    PathBuf::from(codex_home).join("config.toml")
                } else {
                    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
                    home.join(".codex").join("config.toml")
                }
            });
        let mut paths = vec![primary];
        paths.extend(
            machine
                .adapters
                .codex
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
            .codex
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".agents").join("skills"))
    }

    fn has_server_entry(&self, target_path: &Path, server_id: &str) -> Result<bool, AdapterError> {
        if !target_path.exists() {
            return Ok(false);
        }
        let bytes = std::fs::read(target_path).map_err(|source| AdapterError::Io {
            path: target_path.to_path_buf(),
            source,
        })?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let doc: DocumentMut = text.parse().map_err(|source| AdapterError::Toml {
            path: target_path.to_path_buf(),
            source,
        })?;
        Ok(doc
            .get("mcp_servers")
            .and_then(Item::as_table_like)
            .is_some_and(|tbl| tbl.contains_key(server_id)))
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
                && srv.providers.contains(&AgentKind::Codex)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, srv));
            }
        }
        sync_codex_toml(target_path.into(), &ours, state, force_ids, dry_run)
    }

    fn rollback_target(
        &self,
        target_path: &Path,
        state: &mut ManagedState,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError> {
        sync_codex_toml(
            target_path.into(),
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

pub(crate) fn sync_codex_toml(
    target: crate::project::SyncFile<'_>,
    ours: &BTreeMap<String, Value>,
    state: &mut ManagedState,
    force_ids: &BTreeSet<String>,
    dry_run: bool,
) -> Result<TargetSyncReport, AdapterError> {
    let target_path = target.path;
    let key = target_path.display().to_string();
    let (raw, prev_sha) = if let Some(bytes) = target.read()? {
        let sha = Some(sha256_bytes(&bytes));
        let text = String::from_utf8(bytes).map_err(|_| AdapterError::InvalidStructure {
            path: target_path.to_owned(),
            reason: "config must contain valid UTF-8".into(),
        })?;
        (text, sha)
    } else {
        (String::new(), None)
    };

    let mut doc: DocumentMut = raw.parse().map_err(|source| AdapterError::Toml {
        path: target_path.to_path_buf(),
        source,
    })?;

    if let Some(table) = doc.get("mcp_servers")
        && !table.is_table()
    {
        return Err(AdapterError::InvalidStructure {
            path: target_path.to_owned(),
            reason: "mcp_servers must be a standard table".into(),
        });
    }

    // Extract current `[mcp_servers.*]` into semantic JSON map for 3-way merge
    let mut theirs = Map::new();
    if let Some(mcp_table) = doc.get("mcp_servers").and_then(Item::as_table_like) {
        for (srv_id, item) in mcp_table.iter() {
            if let Some(val) = toml_item_to_json(item) {
                theirs.insert(srv_id.to_string(), val);
            } else {
                return Err(AdapterError::InvalidStructure {
                    path: target_path.to_owned(),
                    reason: "unsupported mcp_servers entry".into(),
                });
            }
        }
    }

    // Respect Codex UI `enabled = false` flips on managed entries by adopting `enabled` state
    let mut adjusted_ours = ours.clone();
    let ledger = state.targets.get(&key).cloned().unwrap_or_default();
    for (srv_id, base_val) in &ledger.owned_entries {
        if let (Some(t_val), Some(o_val)) = (theirs.get(srv_id), adjusted_ours.get_mut(srv_id))
            && t_val.get("enabled") == Some(&json!(false))
                && base_val.get("enabled").is_some_and(Value::is_boolean)
                && !force_ids.contains(srv_id)
                && let Some(obj) = o_val.as_object_mut() {
                    obj.insert("enabled".into(), json!(false));
                }
    }

    let outcome = three_way_merge_map(&ledger.owned_entries, &theirs, &adjusted_ours, force_ids);
    let has_file_mutations = outcome.changes.iter().any(MergeChange::mutates_target);
    let visible_changes: Vec<MergeChange> = outcome
        .changes
        .iter()
        .filter(|c| !c.is_noop())
        .cloned()
        .collect();

    if !outcome.conflicts.is_empty() || dry_run {
        return Ok(TargetSyncReport {
            agent: AgentKind::Codex,
            target_path: target_path.to_path_buf(),
            dry_run,
            changes: visible_changes,
            conflicts: outcome.conflicts,
            wrote: false,
        });
    }

    if !has_file_mutations {
        // Persist ownership updates (e.g., adopted Codex `enabled = false` or externally
        // deleted entries) without rewriting or creating `config.toml`.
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
            agent: AgentKind::Codex,
            target_path: target_path.to_path_buf(),
            dry_run: false,
            changes: visible_changes,
            conflicts: Vec::new(),
            wrote: false,
        });
    }

    // Apply ONLY explicit Insert/Update/Delete changes to the TOML CST so preserved
    // external edits, comments, and unrelated tables remain intact!
    if !outcome.merged_map.is_empty() && doc.get("mcp_servers").is_none() {
        let mut tbl = Table::new();
        tbl.set_implicit(true);
        doc["mcp_servers"] = Item::Table(tbl);
    }

    if let Some(mcp_tbl) = doc.get_mut("mcp_servers").and_then(Item::as_table_mut) {
        for ch in &outcome.changes {
            match ch {
                MergeChange::Delete { id } => {
                    mcp_tbl.remove(id);
                }
                MergeChange::Insert { id } | MergeChange::Update { id } => {
                    if let Some(val) = outcome.next_owned.get(id)
                        && let Some(t) = json_object_to_toml_table(val)
                    {
                        mcp_tbl.insert(id, Item::Table(t));
                    }
                }
                MergeChange::PreserveExternalEdit { .. }
                | MergeChange::PreserveExternalDelete { .. }
                | MergeChange::Noop { .. } => {}
            }
        }
    }

    let rendered = doc.to_string().into_bytes();

    state.pending_journal.insert(
        key.clone(),
        PendingWriteIntent {
            target_path: key.clone(),
            prev_target_sha256: prev_sha.clone(),
            old_owned_entries: ledger.owned_entries,
            new_owned_entries: outcome.next_owned.clone(),
        },
    );

    target.write(&rendered, prev_sha.as_deref())?;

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
        agent: AgentKind::Codex,
        target_path: target_path.to_path_buf(),
        dry_run: false,
        changes: visible_changes,
        conflicts: Vec::new(),
        wrote: true,
    })
}

fn toml_item_to_json(item: &Item) -> Option<Value> {
    match item {
        Item::Value(v) => toml_value_to_json(v),
        Item::Table(t) => {
            let mut map = Map::new();
            for (k, v) in t.iter() {
                if let Some(jv) = toml_item_to_json(v) {
                    map.insert(k.to_string(), jv);
                }
            }
            Some(Value::Object(map))
        }
        _ => None,
    }
}

fn toml_value_to_json(v: &toml_edit::Value) -> Option<Value> {
    match v {
        toml_edit::Value::String(s) => Some(json!(s.value())),
        toml_edit::Value::Integer(i) => Some(json!(i.value())),
        toml_edit::Value::Float(f) => Some(json!(f.value())),
        toml_edit::Value::Boolean(b) => Some(json!(b.value())),
        toml_edit::Value::Array(arr) => Some(Value::Array(
            arr.iter().filter_map(toml_value_to_json).collect(),
        )),
        toml_edit::Value::InlineTable(it) => {
            let mut map = Map::new();
            for (k, val) in it.iter() {
                if let Some(jv) = toml_value_to_json(val) {
                    map.insert(k.to_string(), jv);
                }
            }
            Some(Value::Object(map))
        }
        _ => None,
    }
}

fn json_object_to_toml_table(val: &Value) -> Option<Table> {
    let obj = val.as_object()?;
    let mut table = Table::new();
    for (k, v) in obj {
        match v {
            Value::String(s) => {
                table.insert(k, value(s.as_str()));
            }
            Value::Bool(b) => {
                table.insert(k, value(*b));
            }
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    table.insert(k, value(i));
                }
            }
            Value::Array(arr) => {
                let mut tarr = Array::new();
                for item in arr {
                    if let Some(s) = item.as_str() {
                        tarr.push(s);
                    }
                }
                table.insert(k, value(tarr));
            }
            _ => {}
        }
    }
    Some(table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::config::*;
    use mcpgear_core::policy::ServerPolicyStatus;

    #[test]
    fn golden_codex_fixture_preserves_comments_and_unmanaged_servers() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("config.toml");
        let fixture = include_str!("../../../tests/fixtures/codex_config.toml");
        std::fs::write(&target, fixture).unwrap();

        let mut servers = BTreeMap::new();
        servers.insert(
            "playwright".into(),
            ResolvedServer {
                native_intersect: None,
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
                providers: [AgentKind::Codex].into_iter().collect(),
                allow_tools: BTreeSet::new(),
                confirm_tools: BTreeSet::new(),
                deny_tools: ["browser_evaluate".into()].into_iter().collect(),
                catalog_integrity: CatalogIntegrityMode::Warn,
                idle_timeout_secs: 300,
                status: ServerPolicyStatus::Allowed,
                descriptor_sha256: "abc".into(),
            },
        );

        let mut state = ManagedState::default();
        let report = CodexAdapter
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

        let after = std::fs::read_to_string(&target).unwrap();
        // User comment & unrelated keys preserved!
        assert!(after.contains("# User Codex CLI configuration"));
        assert!(after.contains("model = \"gpt-5.4\""));
        // Unmanaged t3-code preserved!
        assert!(after.contains("[mcp_servers.t3-code]"));
        // Managed playwright added with disabled_tools defense-in-depth!
        assert!(after.contains("[mcp_servers.playwright]"));
        assert!(after.contains("disabled_tools = [\"browser_evaluate\"]"));

        // Second sync with no changes must not rewrite config.toml or report changes
        let bytes_before = std::fs::read(&target).unwrap();
        let noop_rep = CodexAdapter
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

        // Adopting Codex UI `enabled = false` updates ledger without rewriting config.toml
        let disabled_toml = after.replace("enabled = true", "enabled = false");
        std::fs::write(&target, &disabled_toml).unwrap();
        let adopt_disabled = CodexAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!adopt_disabled.wrote);
        assert!(adopt_disabled.changes.is_empty());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), disabled_toml);
        assert_eq!(
            state.targets[&target.display().to_string()].owned_entries["playwright"]["enabled"],
            json!(false)
        );

        // Rollback removes playwright while keeping comment & t3-code intact
        let rb = CodexAdapter
            .rollback_target(&target, &mut state, false)
            .unwrap();
        assert!(rb.wrote);
        let rolled = std::fs::read_to_string(&target).unwrap();
        assert!(rolled.contains("# User Codex CLI configuration"));
        assert!(rolled.contains("[mcp_servers.t3-code]"));
        assert!(!rolled.contains("[mcp_servers.playwright]"));

        // Empty desired servers must not create a missing config.toml
        let missing = dir.path().join("missing_config.toml");
        let empty_rep = CodexAdapter
            .sync_target(
                &missing,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &BTreeMap::new(),
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!empty_rep.wrote);
        assert!(empty_rep.changes.is_empty());
        assert!(!missing.exists());
    }
}
