//! Checkout identity is a machine-local grant. Git metadata is only a boundary:
//! never run Git, load repository code, or follow a worktree's gitdir pointer.
use crate::config::WorkspaceOverlay;
use crate::merge::sha256_bytes;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoPin {
    pub root: PathBuf,
    pub identity: String,
}

fn metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match path.symlink_metadata() {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn read_regular(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::geteuid() } {
        return Err(io::Error::other(format!(
            "untrusted file {}",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(io::Error::other(format!(
            "oversized file {}",
            path.display()
        )));
    }
    Ok(bytes)
}

// Do not inherit workspace state from filesystem roots or shared temp directories.
fn discovery_boundary(dir: &Path) -> io::Result<bool> {
    Ok(dir.parent().is_none() || dir.metadata()?.mode() & 0o1002 == 0o1002)
}

impl RepoPin {
    pub fn find(path: &Path) -> io::Result<Option<Self>> {
        let cwd = path.canonicalize()?;
        if !cwd.is_dir() {
            return Err(io::Error::other("expected a directory"));
        }
        let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
        for root in cwd.ancestors() {
            if discovery_boundary(root)? {
                break;
            }
            let git = root.join(".git");
            let Some(marker) = metadata(&git)? else {
                if home.as_deref() == Some(root) {
                    break;
                }
                continue;
            };
            let mut input = Vec::new();
            if marker.is_file() {
                input = read_regular(&git, 8192)?;
                if !input.starts_with(b"gitdir: ") || input.len() <= 8 {
                    return Err(io::Error::other("invalid .git worktree file"));
                }
            } else if !marker.is_dir() {
                return Err(io::Error::other("invalid .git marker (symlinks refused)"));
            }
            let root_str = root
                .to_str()
                .ok_or_else(|| io::Error::other("non-UTF-8 repository path"))?;
            if root_str.chars().any(char::is_control) {
                return Err(io::Error::other("control character in repository path"));
            }
            // Neither a move nor a new clone at the old pathname inherits the grant.
            let dir = root.metadata()?;
            let identity = sha256_bytes(
                format!(
                    "{root_str}\0{}:{}:{}:{}:{}",
                    dir.dev(),
                    dir.ino(),
                    marker.dev(),
                    marker.ino(),
                    sha256_bytes(&input)
                )
                .as_bytes(),
            );
            return Ok(Some(Self {
                root: root.to_owned(),
                identity,
            }));
        }
        Ok(None)
    }

    pub fn require(path: &Path) -> io::Result<Self> {
        Self::find(path)?.ok_or_else(|| io::Error::other("expected a Git checkout or worktree"))
    }
}

#[derive(Default)]
pub struct Workspace {
    pub repo: Option<RepoPin>,
    pub(crate) overlays: Vec<WorkspaceOverlay>,
}

impl Workspace {
    pub fn has_overlays(&self) -> bool {
        !self.overlays.is_empty()
    }

    /// An absent context is deliberately global, independent of the daemon's cwd.
    pub fn load(cwd: Option<&Path>) -> io::Result<Self> {
        let Some(path) = cwd else {
            return Ok(Self::default());
        };
        if !path.is_absolute() {
            return Err(io::Error::other("workspace cwd must be absolute"));
        }
        let cwd = path.canonicalize()?;
        let repo = RepoPin::find(&cwd)?;
        let home = dirs::home_dir().and_then(|h| h.canonicalize().ok());
        let mut overlays = Vec::new();
        for dir in cwd.ancestors() {
            if discovery_boundary(dir)? {
                break;
            }
            let file = dir.join(".mcpgear.yaml");
            if metadata(&file)?.is_some() {
                let bytes = read_regular(&file, 1024 * 1024)?;
                let overlay = serde_yaml::from_slice(&bytes).map_err(|e| {
                    io::Error::other(format!("invalid workspace overlay {}: {e}", file.display()))
                })?;
                overlays.push(overlay);
            }
            if repo.as_ref().is_some_and(|r| r.root == dir)
                || (repo.is_none() && home.as_deref() == Some(dir))
            {
                break;
            }
        }
        overlays.reverse();
        Ok(Self { repo, overlays })
    }
}

/// A missing optional policy is empty. A present, broken policy must not widen access.
pub fn optional_policy<T: Default + serde::de::DeserializeOwned>(path: &Path) -> io::Result<T> {
    if metadata(path)?.is_none() {
        return Ok(T::default());
    }
    crate::config::load_yaml(path).map_err(io::Error::other)
}

pub fn load_machine_git_overlay(
    config_dir: &Path,
    machine_id: &str,
) -> io::Result<crate::config::MachineGitOverlay> {
    optional_policy(
        &config_dir
            .join("machines")
            .join(format!("{machine_id}.yaml")),
    )
}

pub fn load_profiles_map(
    config_dir: &Path,
) -> io::Result<std::collections::BTreeMap<String, crate::config::ProfileConfig>> {
    let mut profiles = std::collections::BTreeMap::new();
    let dir = config_dir.join("profiles");
    if metadata(&dir)?.is_some() {
        for entry in fs::read_dir(dir)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "yaml") {
                let name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .ok_or_else(|| io::Error::other("non-UTF-8 profile filename"))?;
                let profile = crate::config::load_yaml(&path).map_err(io::Error::other)?;
                profiles.insert(name.to_owned(), profile);
            }
        }
    }
    Ok(profiles)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn discovery_stops_before_shared_scratch_area() {
        let temp = tempfile::tempdir().unwrap();
        let shared = temp.path().join("shared");
        let child = shared.join("child");
        fs::create_dir_all(&child).unwrap();
        fs::create_dir(shared.join(".git")).unwrap();
        fs::write(shared.join(".mcpgear.yaml"), "invalid: [").unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o1777)).unwrap();
        let workspace = Workspace::load(Some(&child)).unwrap();
        assert!(workspace.repo.is_none());
        assert!(!workspace.has_overlays());
    }
}
