use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Ownership ledger & crash-safe write journal (`~/.local/state/mcpgear/managed-state.json`).
/// Never stores whole-file backups of provider configs (prevents copying unrelated secrets).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManagedState {
    pub schema_version: u32,
    pub targets: BTreeMap<String, TargetLedger>,
    #[serde(default)]
    pub pending_journal: BTreeMap<String, PendingWriteIntent>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetLedger {
    /// Exact semantically normalized map of `server_id -> rendered JSON entry` last written by mcpgear.
    pub owned_entries: BTreeMap<String, Value>,
    pub last_target_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingWriteIntent {
    pub target_path: String,
    pub prev_target_sha256: Option<String>,
    pub old_owned_entries: BTreeMap<String, Value>,
    pub new_owned_entries: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MergeChange {
    Insert { id: String },
    Update { id: String },
    Delete { id: String },
    PreserveExternalEdit { id: String },
    PreserveExternalDelete { id: String },
    Noop { id: String },
}

impl MergeChange {
    /// Returns `true` if applying this change actually mutates the target provider config file.
    pub fn mutates_target(&self) -> bool {
        matches!(
            self,
            MergeChange::Insert { .. } | MergeChange::Update { .. } | MergeChange::Delete { .. }
        )
    }

    /// Returns `true` if this entry represents an unchanged no-op.
    pub fn is_noop(&self) -> bool {
        matches!(self, MergeChange::Noop { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MergeConflict {
    UnmanagedCollision { id: String },
    ThreeWayConflict { id: String },
}

#[derive(Debug, Clone)]
pub struct MergeOutcome {
    pub merged_map: Map<String, Value>,
    pub next_owned: BTreeMap<String, Value>,
    pub changes: Vec<MergeChange>,
    pub conflicts: Vec<MergeConflict>,
}

/// Complete semantic 3-way merge over a key-value map (`mcpServers` / `mcp_servers`).
///
/// - Unmanaged entries (absent from `base` and present in `theirs`) are NEVER overwritten,
///   even if `force_ids` includes them.
/// - `force_ids` targets ONLY specific already-managed entries to resolve drift/conflicts.
pub fn three_way_merge_map(
    base: &BTreeMap<String, Value>,
    theirs: &Map<String, Value>,
    ours: &BTreeMap<String, Value>,
    force_ids: &BTreeSet<String>,
) -> MergeOutcome {
    let mut merged = theirs.clone();
    let mut next_owned = BTreeMap::new();
    let mut changes = Vec::new();
    let mut conflicts = Vec::new();

    let mut all_keys: BTreeSet<&str> = BTreeSet::new();
    all_keys.extend(base.keys().map(String::as_str));
    all_keys.extend(ours.keys().map(String::as_str));

    for key in all_keys {
        let b = base.get(key);
        let t = theirs.get(key);
        let o = ours.get(key);
        let forced = force_ids.contains(key);

        match (b, t, o) {
            (None, None, None) => {}
            (None, None, Some(o_val)) => {
                merged.insert(key.to_string(), o_val.clone());
                next_owned.insert(key.to_string(), o_val.clone());
                changes.push(MergeChange::Insert {
                    id: key.to_string(),
                });
            }
            (None, Some(_), None) => {
                // Unmanaged entry; untouched.
            }
            (None, Some(_), Some(_)) => {
                // Pre-existing unmanaged ID — NEVER overwrite (even with --force).
                conflicts.push(MergeConflict::UnmanagedCollision {
                    id: key.to_string(),
                });
            }
            (Some(_), None, None) => {
                // Already deleted externally and not desired; drop ownership.
                changes.push(MergeChange::Noop {
                    id: key.to_string(),
                });
            }
            (Some(b_val), None, Some(o_val)) => {
                if forced {
                    merged.insert(key.to_string(), o_val.clone());
                    next_owned.insert(key.to_string(), o_val.clone());
                    changes.push(MergeChange::Insert {
                        id: key.to_string(),
                    });
                } else {
                    // Keep the base so the next sync still recognizes a user deletion.
                    next_owned.insert(key.to_string(), b_val.clone());
                    changes.push(MergeChange::PreserveExternalDelete {
                        id: key.to_string(),
                    });
                }
            }
            (Some(b_val), Some(t_val), None) => {
                if semantic_eq(b_val, t_val) || forced {
                    merged.remove(key);
                    changes.push(MergeChange::Delete {
                        id: key.to_string(),
                    });
                } else {
                    // External edit to a managed entry that ours wants to delete
                    next_owned.insert(key.to_string(), b_val.clone());
                    conflicts.push(MergeConflict::ThreeWayConflict {
                        id: key.to_string(),
                    });
                }
            }
            (Some(b_val), Some(t_val), Some(o_val)) => {
                if semantic_eq(t_val, o_val) {
                    next_owned.insert(key.to_string(), o_val.clone());
                    changes.push(MergeChange::Noop {
                        id: key.to_string(),
                    });
                } else if semantic_eq(b_val, t_val) {
                    merged.insert(key.to_string(), o_val.clone());
                    next_owned.insert(key.to_string(), o_val.clone());
                    changes.push(MergeChange::Update {
                        id: key.to_string(),
                    });
                } else if semantic_eq(b_val, o_val) {
                    if forced {
                        merged.insert(key.to_string(), o_val.clone());
                        next_owned.insert(key.to_string(), o_val.clone());
                        changes.push(MergeChange::Update {
                            id: key.to_string(),
                        });
                    } else {
                        next_owned.insert(key.to_string(), b_val.clone());
                        changes.push(MergeChange::PreserveExternalEdit {
                            id: key.to_string(),
                        });
                    }
                } else if forced {
                    merged.insert(key.to_string(), o_val.clone());
                    next_owned.insert(key.to_string(), o_val.clone());
                    changes.push(MergeChange::Update {
                        id: key.to_string(),
                    });
                } else {
                    next_owned.insert(key.to_string(), b_val.clone());
                    conflicts.push(MergeConflict::ThreeWayConflict {
                        id: key.to_string(),
                    });
                }
            }
        }
    }

    MergeOutcome {
        merged_map: merged,
        next_owned,
        changes,
        conflicts,
    }
}

/// Canonical semantic equality for JSON values (order-independent object keys).
pub fn semantic_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(oa), Value::Object(ob)) => {
            if oa.len() != ob.len() {
                return false;
            }
            oa.iter()
                .all(|(k, va)| ob.get(k).is_some_and(|vb| semantic_eq(va, vb)))
        }
        (Value::Array(aa), Value::Array(ab)) => {
            aa.len() == ab.len() && aa.iter().zip(ab.iter()).all(|(x, y)| semantic_eq(x, y))
        }
        _ => a == b,
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Resolves symlinks (`realpath`, including dangling symlinks) so dotfile symlinks
/// are never replaced by `rename(2)`, uses exclusive `create_new(true)` temp file creation
/// (immune to symlink squatting / PID collisions), preserves existing file permissions,
/// and fsyncs both the file and parent directory.
pub fn atomic_write_preserving_symlink(target: &Path, content: &[u8]) -> std::io::Result<PathBuf> {
    let resolved = if target.exists() {
        std::fs::canonicalize(target)?
    } else if target
        .symlink_metadata()
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        // Preserve dangling symlink target path rather than replacing the symlink itself
        let link_dest = std::fs::read_link(target)?;
        if link_dest.is_absolute() {
            link_dest
        } else {
            target
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(link_dest)
        }
    } else {
        target.to_path_buf()
    };

    if let Some(parent) = resolved.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let existing_perms = std::fs::metadata(&resolved).ok().map(|m| m.permissions());
    let parent = resolved
        .parent()
        .ok_or_else(|| std::io::Error::other("target path has no parent directory"))?;
    let file_name = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("config");

    let mut tmp_path = None;
    let mut created_file = None;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for attempt in 0..16u32 {
        let candidate = parent.join(format!(
            ".{file_name}.mcpgear-tmp-{}-{nanos}-{attempt}",
            std::process::id()
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&candidate) {
            Ok(f) => {
                tmp_path = Some(candidate);
                created_file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| std::io::Error::other("failed to allocate temp file"))?;
    let mut file = created_file.expect("file opened");

    {
        use std::io::Write;
        #[cfg(unix)]
        if let Some(perms) = existing_perms {
            file.set_permissions(perms)?;
        }
        if let Err(e) = file.write_all(content).and_then(|_| file.sync_all()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
    }

    if let Err(e) = std::fs::rename(&tmp_path, &resolved) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Ok(dir) = std::fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(resolved)
}

impl ManagedState {
    pub fn load(path: &Path) -> std::io::Result<Self> {
        if !path.exists() {
            return Ok(Self {
                schema_version: 1,
                targets: BTreeMap::new(),
                pending_journal: BTreeMap::new(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn preserves_unmanaged_and_flags_collision_even_with_force() {
        let base = BTreeMap::new();
        let mut theirs = Map::new();
        theirs.insert("t3-code".into(), json!({"command": "/usr/local/bin/t3-mcp"}));
        let mut ours = BTreeMap::new();
        ours.insert("t3-code".into(), json!({"command": "/opt/homebrew/bin/mcpgear"}));
        ours.insert("playwright".into(), json!({"command": "/opt/homebrew/bin/mcpgear"}));
        let force: BTreeSet<String> = ["t3-code".into()].into_iter().collect();

        let res = three_way_merge_map(&base, &theirs, &ours, &force);
        assert_eq!(
            res.conflicts,
            vec![MergeConflict::UnmanagedCollision {
                id: "t3-code".into()
            }]
        );
        // Unmanaged entry must remain untouched
        assert_eq!(res.merged_map["t3-code"], json!({"command": "/usr/local/bin/t3-mcp"}));
        assert!(res.merged_map.contains_key("playwright"));
    }

    #[test]
    fn detects_three_way_conflict_and_allows_targeted_force() {
        let mut base = BTreeMap::new();
        base.insert("linear".into(), json!({"command": "old"}));
        let mut theirs = Map::new();
        theirs.insert("linear".into(), json!({"command": "user-edited"}));
        let mut ours = BTreeMap::new();
        ours.insert("linear".into(), json!({"command": "new-compiled"}));

        let res_no_force = three_way_merge_map(&base, &theirs, &ours, &BTreeSet::new());
        assert_eq!(
            res_no_force.conflicts,
            vec![MergeConflict::ThreeWayConflict {
                id: "linear".into()
            }]
        );
        assert_eq!(res_no_force.merged_map["linear"], json!({"command": "user-edited"}));

        let force: BTreeSet<String> = ["linear".into()].into_iter().collect();
        let res_forced = three_way_merge_map(&base, &theirs, &ours, &force);
        assert!(res_forced.conflicts.is_empty());
        assert_eq!(res_forced.merged_map["linear"], json!({"command": "new-compiled"}));
    }

    #[test]
    fn preserves_symlink_on_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        std::fs::write(&real, b"{}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();

        atomic_write_preserving_symlink(&link, b"{\"ok\":true}").unwrap();
        assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "{\"ok\":true}");
    }
}
