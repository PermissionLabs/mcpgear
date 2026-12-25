//! Phase 3 opt-in agent adapters for Cursor, Gemini CLI, OpenCode, and Windsurf.
//!
//! All four adapters are opt-in (`enabled = false` by default in `machine.toml`)
//! so `mcpgear sync` never creates stray config files for editors not installed on a host.
//! Every adapter uses the same semantic 3-way merge, symlink-safe atomic writes, and
//! ownership journaling as Claude Code / Antigravity.

use crate::claude::{json_key_has_server_entry, sync_json_key, sync_json_mcp_servers};
use crate::{AdapterError, AgentAdapter, TargetSyncReport};
use mcpgear_core::config::{AgentKind, MachineConfig};
use mcpgear_core::merge::ManagedState;
use mcpgear_core::policy::ResolvedServer;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// ---------------------------------------------------------------------------
// Cursor (`~/.cursor/mcp.json`, `~/.cursor/skills`)
// ---------------------------------------------------------------------------
pub struct CursorAdapter;

impl CursorAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "command": mcpgear_bin.display().to_string(),
            "args": ["proxy", server_id]
        })
    }
}

impl AgentAdapter for CursorAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Cursor
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.cursor.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .cursor
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".cursor").join("mcp.json"));
        let mut out = vec![primary];
        out.extend(
            machine
                .adapters
                .cursor
                .extra_config_paths
                .iter()
                .map(|p| crate::expand_tilde(p)),
        );
        out
    }

    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        machine
            .adapters
            .cursor
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".cursor").join("skills"))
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
            if srv.is_active() && srv.supports_native() && srv.providers.contains(&AgentKind::Cursor)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_mcp_servers(AgentKind::Cursor, target_path, &ours, state, force_ids, dry_run)
    }

    fn rollback_target(
        &self,
        target_path: &Path,
        state: &mut ManagedState,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError> {
        sync_json_mcp_servers(
            AgentKind::Cursor,
            target_path,
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

// ---------------------------------------------------------------------------
// Gemini CLI (`~/.gemini/settings.json`, `~/.gemini/skills`)
// ---------------------------------------------------------------------------
pub struct GeminiCliAdapter;

impl GeminiCliAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "command": mcpgear_bin.display().to_string(),
            "args": ["proxy", server_id]
        })
    }
}

impl AgentAdapter for GeminiCliAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::GeminiCli
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.gemini_cli.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .gemini_cli
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".gemini").join("settings.json"));
        let mut out = vec![primary];
        out.extend(
            machine
                .adapters
                .gemini_cli
                .extra_config_paths
                .iter()
                .map(|p| crate::expand_tilde(p)),
        );
        out
    }

    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        machine
            .adapters
            .gemini_cli
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".gemini").join("skills"))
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
                && srv.providers.contains(&AgentKind::GeminiCli)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_mcp_servers(
            AgentKind::GeminiCli,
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
            AgentKind::GeminiCli,
            target_path,
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

// ---------------------------------------------------------------------------
// OpenCode (`~/.config/opencode/opencode.json` -> `"mcp"`, `~/.config/opencode/skills`)
// ---------------------------------------------------------------------------
pub struct OpenCodeAdapter;

impl OpenCodeAdapter {
    /// OpenCode expects `type: "local"` + `command: [bin, "proxy", server_id]`.
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "type": "local",
            "command": [mcpgear_bin.display().to_string(), "proxy", server_id],
            "enabled": true
        })
    }
}

impl AgentAdapter for OpenCodeAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::OpenCode
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.opencode.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .opencode
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".config").join("opencode").join("opencode.json"));
        let mut out = vec![primary];
        out.extend(
            machine
                .adapters
                .opencode
                .extra_config_paths
                .iter()
                .map(|p| crate::expand_tilde(p)),
        );
        out
    }

    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        machine
            .adapters
            .opencode
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".config").join("opencode").join("skills"))
    }

    fn has_server_entry(&self, target_path: &Path, server_id: &str) -> Result<bool, AdapterError> {
        json_key_has_server_entry("mcp", target_path, server_id)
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
                && srv.providers.contains(&AgentKind::OpenCode)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_key(
            AgentKind::OpenCode,
            "mcp",
            target_path.into(),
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
        sync_json_key(
            AgentKind::OpenCode,
            "mcp",
            target_path.into(),
            &BTreeMap::new(),
            state,
            &BTreeSet::new(),
            dry_run,
        )
    }
}

// ---------------------------------------------------------------------------
// Windsurf (`~/.codeium/windsurf/mcp_config.json`, `~/.codeium/windsurf/skills`)
// ---------------------------------------------------------------------------
pub struct WindsurfAdapter;

impl WindsurfAdapter {
    pub fn render_native_entry(mcpgear_bin: &Path, server_id: &str) -> Value {
        json!({
            "command": mcpgear_bin.display().to_string(),
            "args": ["proxy", server_id]
        })
    }
}

impl AgentAdapter for WindsurfAdapter {
    fn kind(&self) -> AgentKind {
        AgentKind::Windsurf
    }

    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        if !machine.adapters.windsurf.enabled {
            return Vec::new();
        }
        self.configured_paths(machine)
    }

    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        let primary = machine
            .adapters
            .windsurf
            .config_path
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".codeium").join("windsurf").join("mcp_config.json"));
        let mut out = vec![primary];
        out.extend(
            machine
                .adapters
                .windsurf
                .extra_config_paths
                .iter()
                .map(|p| crate::expand_tilde(p)),
        );
        out
    }

    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf {
        let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
        machine
            .adapters
            .windsurf
            .skills_dir
            .as_deref()
            .map(crate::expand_tilde)
            .unwrap_or_else(|| home.join(".codeium").join("windsurf").join("skills"))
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
                && srv.providers.contains(&AgentKind::Windsurf)
            {
                ours.insert(id.clone(), Self::render_native_entry(mcpgear_bin, id));
            }
        }
        sync_json_mcp_servers(
            AgentKind::Windsurf,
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
            AgentKind::Windsurf,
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

    fn sample_servers(agent: AgentKind) -> BTreeMap<String, ResolvedServer> {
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
                providers: [agent].into_iter().collect(),
                allow_tools: BTreeSet::new(),
                confirm_tools: BTreeSet::new(),
                deny_tools: BTreeSet::new(),
                catalog_integrity: CatalogIntegrityMode::Warn,
                idle_timeout_secs: 300,
                status: ServerPolicyStatus::Allowed,
                descriptor_sha256: "abc".into(),
            },
        );
        servers
    }

    #[test]
    fn golden_cursor_gemini_opencode_windsurf_sync_and_rollback() {
        let dir = tempfile::tempdir().unwrap();
        let bin = Path::new("/opt/homebrew/bin/mcpgear");

        // 1. Cursor
        let cursor_path = dir.path().join("cursor_mcp.json");
        std::fs::write(&cursor_path, include_str!("../../../tests/fixtures/cursor_mcp.json")).unwrap();
        let mut st = ManagedState::default();
        let rep = CursorAdapter
            .sync_target(&cursor_path, bin, &sample_servers(AgentKind::Cursor), &mut st, &BTreeSet::new(), false)
            .unwrap();
        assert!(rep.wrote);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert!(parsed["mcpServers"]["user-custom-cursor"].is_object());
        assert_eq!(parsed["mcpServers"]["playwright"]["args"], json!(["proxy", "playwright"]));
        CursorAdapter.rollback_target(&cursor_path, &mut st, false).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&cursor_path).unwrap()).unwrap();
        assert!(after["mcpServers"]["user-custom-cursor"].is_object());
        assert!(after["mcpServers"].get("playwright").is_none());

        // 2. Gemini CLI (preserves theme & selectedAuthType)
        let gemini_path = dir.path().join("gemini_settings.json");
        std::fs::write(&gemini_path, include_str!("../../../tests/fixtures/gemini_cli_settings.json")).unwrap();
        let rep = GeminiCliAdapter
            .sync_target(&gemini_path, bin, &sample_servers(AgentKind::GeminiCli), &mut st, &BTreeSet::new(), false)
            .unwrap();
        assert!(rep.wrote);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&gemini_path).unwrap()).unwrap();
        assert_eq!(parsed["theme"], json!("Default"));
        assert!(parsed["mcpServers"]["user-gemini-tool"].is_object());
        assert!(parsed["mcpServers"]["playwright"].is_object());
        GeminiCliAdapter.rollback_target(&gemini_path, &mut st, false).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&gemini_path).unwrap()).unwrap();
        assert!(after["mcpServers"]["user-gemini-tool"].is_object());
        assert!(after["mcpServers"].get("playwright").is_none());

        // 3. OpenCode (uses `"mcp"` key and `type: "local"` + `command` array!)
        let oc_path = dir.path().join("opencode.json");
        std::fs::write(&oc_path, include_str!("../../../tests/fixtures/opencode_config.json")).unwrap();
        let rep = OpenCodeAdapter
            .sync_target(&oc_path, bin, &sample_servers(AgentKind::OpenCode), &mut st, &BTreeSet::new(), false)
            .unwrap();
        assert!(rep.wrote);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&oc_path).unwrap()).unwrap();
        assert_eq!(parsed["theme"], json!("opencode"));
        assert!(parsed["mcp"]["user-opencode-local"].is_object());
        assert_eq!(parsed["mcp"]["playwright"]["type"], json!("local"));
        assert_eq!(
            parsed["mcp"]["playwright"]["command"],
            json!(["/opt/homebrew/bin/mcpgear", "proxy", "playwright"])
        );
        OpenCodeAdapter.rollback_target(&oc_path, &mut st, false).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&oc_path).unwrap()).unwrap();
        assert!(after["mcp"]["user-opencode-local"].is_object());
        assert!(after["mcp"].get("playwright").is_none());

        // 4. Windsurf
        let ws_path = dir.path().join("windsurf_mcp.json");
        std::fs::write(&ws_path, include_str!("../../../tests/fixtures/windsurf_mcp_config.json")).unwrap();
        let rep = WindsurfAdapter
            .sync_target(&ws_path, bin, &sample_servers(AgentKind::Windsurf), &mut st, &BTreeSet::new(), false)
            .unwrap();
        assert!(rep.wrote);
        let parsed: Value = serde_json::from_str(&std::fs::read_to_string(&ws_path).unwrap()).unwrap();
        assert!(parsed["mcpServers"]["user-windsurf-tool"].is_object());
        assert!(parsed["mcpServers"]["playwright"].is_object());
        WindsurfAdapter.rollback_target(&ws_path, &mut st, false).unwrap();
        let after: Value = serde_json::from_str(&std::fs::read_to_string(&ws_path).unwrap()).unwrap();
        assert!(after["mcpServers"]["user-windsurf-tool"].is_object());
        assert!(after["mcpServers"].get("playwright").is_none());

        // 5. Opt-in adapters remain disabled even when config_path is overridden without `enabled = true`,
        //    and `"opencode"` deserializes cleanly to `AgentKind::OpenCode`!
        let parsed_kind: AgentKind = serde_json::from_str("\"opencode\"").unwrap();
        assert_eq!(parsed_kind, AgentKind::OpenCode);
        let mc: MachineConfig = serde_json::from_value(json!({
            "schema_version": 1,
            "machine_id": "test",
            "trust_tier": "personal",
            "max_credential_classes": ["public"],
            "adapters": {
                "cursor": {
                    "config_path": "/tmp/custom-cursor.json"
                }
            }
        }))
        .unwrap();
        assert!(!mc.adapters.cursor.enabled);
        assert!(CursorAdapter.target_paths(&mc).is_empty());
        assert_eq!(
            CursorAdapter.configured_paths(&mc),
            vec![PathBuf::from("/tmp/custom-cursor.json")]
        );
    }
}
