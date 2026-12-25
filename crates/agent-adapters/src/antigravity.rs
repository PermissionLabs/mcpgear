//! Antigravity adapter (`~/.gemini/config/mcp_config.json`, opt-in T3 `extra_config_paths`,
//! `~/.gemini/config/skills`).

use crate::claude::sync_json_mcp_servers;
use crate::{AdapterError, AgentAdapter, TargetSyncReport};
use mcpgear_core::config::{AgentKind, MachineConfig};
use mcpgear_core::merge::ManagedState;
use mcpgear_core::policy::ResolvedServer;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub struct AntigravityAdapter;

impl AntigravityAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "command": mcpgear_bin.display().to_string(),
            "args": ["proxy", server_id],
            "disabled": false
        })
    }
}

impl AgentAdapter for AntigravityAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Antigravity
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.antigravity.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .antigravity
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".gemini").join("config").join("mcp_config.json"));
        let mut paths = vec![primary];
        // T3-managed Antigravity config paths stay strictly opt-in via machine.toml!
        paths.extend(
            machine
                .adapters
                .antigravity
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
            .antigravity
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".gemini").join("config").join("skills"))
    }

    fn has_server_entry(&self, target_path: &Path, server_id: &str) -> Result<bool, AdapterError> {
        crate::claude::json_key_has_server_entry("mcpServers", target_path, server_id)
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
                && srv.providers.contains(&AgentKind::Antigravity)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_mcp_servers(
            AgentKind::Antigravity,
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
            AgentKind::Antigravity,
            target_path,
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::config::*;
    use mcpgear_core::policy::ServerPolicyStatus;

    #[test]
    fn golden_antigravity_fixture_sync_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("mcp_config.json");
        let fixture = include_str!("../../../tests/fixtures/antigravity_mcp_config.json");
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
                providers: [AgentKind::Antigravity].into_iter().collect(),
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
        let rep = AntigravityAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(rep.wrote);
        assert_eq!(rep.changes.len(), 1);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&target).unwrap()).unwrap();
        assert!(parsed["mcpServers"].get("t3-code").is_some());
        assert_eq!(parsed["mcpServers"]["playwright"]["disabled"], json!(false));

        // Second sync must be a strict no-op (wrote=false, changes=0, bytes unchanged)
        let bytes_before = std::fs::read(&target).unwrap();
        let rep2 = AntigravityAdapter
            .sync_target(
                &target,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!rep2.wrote);
        assert!(rep2.changes.is_empty());
        assert_eq!(std::fs::read(&target).unwrap(), bytes_before);

        // Opt-in extra_config_paths (e.g. T3-managed Antigravity profile) is included in target_paths
        let extra = dir.path().join("t3-antigravity").join("mcp_config.json");
        let mut machine: MachineConfig = toml::from_str(
            "schema_version = 1\nmachine_id = \"test-host\"\ntrust_tier = \"personal\"\nmax_credential_classes = [\"public\"]\n",
        )
        .unwrap();
        machine.adapters.antigravity.config_path = Some(target.clone());
        machine.adapters.antigravity.extra_config_paths = vec![extra.clone()];
        assert_eq!(
            AntigravityAdapter.target_paths(&machine),
            vec![target.clone(), extra.clone()]
        );
        let extra_rep = AntigravityAdapter
            .sync_target(
                &extra,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(extra_rep.wrote);
        let extra_rep2 = AntigravityAdapter
            .sync_target(
                &extra,
                Path::new("/opt/homebrew/bin/mcpgear"),
                &servers,
                &mut state,
                &BTreeSet::new(),
                false,
            )
            .unwrap();
        assert!(!extra_rep2.wrote);
        assert!(extra_rep2.changes.is_empty());
    }
}
