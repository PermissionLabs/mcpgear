//! Machine-local catalog cache & approved descriptor hash store (`~/.local/state/mcpgear/approvals.json`).
//!
//! Used in v0.1 to serve cached tool catalogs during circuit-breaker degraded mode
//! and to track locally approved server descriptors outside Git.

use crate::locks::ToolAnnotations;
use crate::merge::atomic_write_preserving_symlink;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApprovalsStore {
    pub schema_version: u32,
    pub servers: BTreeMap<String, CachedServerCatalog>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedServerCatalog {
    pub descriptor_sha256: String,
    pub updated_at: DateTime<Utc>,
    pub tools: Vec<CachedTool>,
    #[serde(default)]
    pub last_health: Option<CachedHealth>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedTool {
    pub name: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedHealth {
    pub state: String,
    pub since: DateTime<Utc>,
    pub message: String,
}

impl ApprovalsStore {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        if !path.exists() {
            return Ok(Self {
                schema_version: 1,
                servers: BTreeMap::new(),
            });
        }
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(std::io::Error::other)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        atomic_write_preserving_symlink(path, &bytes)?;
        Ok(())
    }
}

/// Machine-local list of explicitly trusted repository roots (`~/.local/state/mcpgear/trusted-repos.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrustedReposStore {
    pub schema_version: u32,
    #[serde(default)]
    pub repos: BTreeSet<String>,
}

impl TrustedReposStore {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        if !path.exists() {
            return Ok(Self {
                schema_version: 1,
                repos: BTreeSet::new(),
            });
        }
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(std::io::Error::other)
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(std::io::Error::other)?;
        atomic_write_preserving_symlink(path, &bytes)?;
        Ok(())
    }
}
