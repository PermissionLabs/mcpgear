//! Modular per-agent adapters (`AgentAdapter` trait) for Claude Code, Codex CLI,
//! and Antigravity, plus flat per-server `SKILL.md` / `TOOLS.md` materialization.

pub mod antigravity;
pub mod claude;
pub mod codegen;
pub mod codex;
pub mod extra_adapters;
pub mod hooks;
pub mod import;
pub mod project;
pub mod skills;

use mcpgear_core::config::{AgentKind, MachineConfig};
use mcpgear_core::merge::{ManagedState, MergeChange, MergeConflict};
use mcpgear_core::policy::ResolvedServer;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSyncReport {
    pub agent: AgentKind,
    pub target_path: PathBuf,
    pub dry_run: bool,
    pub changes: Vec<MergeChange>,
    pub conflicts: Vec<MergeConflict>,
    pub wrote: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AdapterError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON parse error on {path}: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("TOML parse error on {path}: {source}")]
    Toml {
        path: PathBuf,
        #[source]
        source: toml_edit::TomlError,
    },
    #[error("invalid target file structure in {path}: {reason}")]
    InvalidStructure { path: PathBuf, reason: String },
}

pub trait AgentAdapter {
    fn kind(&self) -> AgentKind;

    /// Whether this adapter is enabled on the current host (opt-in editors default to `false`).
    fn is_enabled(&self, machine: &MachineConfig) -> bool {
        !self.target_paths(machine).is_empty()
    }

    /// Primary and optional extra config paths for this agent on the current host
    /// (empty when the adapter is disabled).
    fn target_paths(&self, machine: &MachineConfig) -> Vec<PathBuf>;

    /// Primary and optional extra config paths regardless of `enabled`, used to cleanly
    /// roll back previously managed entries if an adapter is later disabled.
    fn configured_paths(&self, machine: &MachineConfig) -> Vec<PathBuf> {
        self.target_paths(machine)
    }

    /// Directory where flat `mcpgear-<server>/SKILL.md` directories are copied.
    fn skills_dir(&self, machine: &MachineConfig) -> PathBuf;

    /// Returns whether `server_id` already has a native entry in `target_path`
    /// using this adapter's native config parser (`Ok(false)` when missing).
    fn has_server_entry(&self, target_path: &Path, server_id: &str) -> Result<bool, AdapterError>;

    /// Syncs enabled Native servers into the given config file using semantic 3-way merge.
    fn sync_target(
        &self,
        target_path: &Path,
        mcpgear_bin: &Path,
        servers: &BTreeMap<String, ResolvedServer>,
        state: &mut ManagedState,
        force_ids: &BTreeSet<String>,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError>;

    /// v0.1 rollback: cleanly removes all `mcpgear`-owned entries from `target_path`
    /// without touching unmanaged user or orchestrator entries.
    fn rollback_target(
        &self,
        target_path: &Path,
        state: &mut ManagedState,
        dry_run: bool,
    ) -> Result<TargetSyncReport, AdapterError>;
}

/// Expands a leading standalone `~` path component using the current user's home directory.
/// Repeated slashes (`~//config.json`) expand to `<home>/config.json`, while `~otheruser/...`
/// and non-tilde paths are preserved untouched.
pub fn expand_tilde(path: &Path) -> PathBuf {
    use std::ffi::OsStr;
    use std::path::Component;

    let mut comps = path.components();
    let Some(Component::Normal(first)) = comps.next() else {
        return path.to_path_buf();
    };
    if first != OsStr::new("~") {
        return path.to_path_buf();
    }
    let Some(home) = dirs::home_dir() else {
        return path.to_path_buf();
    };
    let mut out = home;
    for comp in comps {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir | Component::ParentDir => out.push(comp.as_os_str()),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    out
}

pub fn default_adapters() -> Vec<Box<dyn AgentAdapter>> {
    vec![
        Box::new(claude::ClaudeAdapter),
        Box::new(codex::CodexAdapter),
        Box::new(antigravity::AntigravityAdapter),
        Box::new(extra_adapters::CursorAdapter),
        Box::new(extra_adapters::GeminiCliAdapter),
        Box::new(extra_adapters::OpenCodeAdapter),
        Box::new(extra_adapters::WindsurfAdapter),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_tilde_expands_home_and_leaves_absolute_paths_untouched() {
        let abs = Path::new("/tmp/custom/mcp_config.json");
        assert_eq!(expand_tilde(abs), abs);
        let rel = Path::new("relative/path.json");
        assert_eq!(expand_tilde(rel), rel);
        let foreign_user = Path::new("~otheruser/.claude.json");
        assert_eq!(expand_tilde(foreign_user), foreign_user);
        if let Some(home) = dirs::home_dir() {
            assert_eq!(expand_tilde(Path::new("~")), home);
            assert_eq!(
                expand_tilde(Path::new("~/.gemini/config/mcp_config.json")),
                home.join(".gemini/config/mcp_config.json")
            );
            assert_eq!(
                expand_tilde(Path::new("~//config.json")),
                home.join("config.json")
            );
            assert_eq!(
                expand_tilde(Path::new("~///a//b.json")),
                home.join("a/b.json")
            );
        }
    }
}
