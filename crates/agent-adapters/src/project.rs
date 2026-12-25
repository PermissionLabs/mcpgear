//! Project native entries use PATH and a fixed relative target per provider.
//! Keep the ordinary user dotfile symlink behavior out of untrusted checkouts.
use crate::antigravity::AntigravityAdapter;
use crate::claude::{ClaudeAdapter, sync_json_key};
use crate::codex::{CodexAdapter, sync_codex_toml};
use crate::extra_adapters::{CursorAdapter, GeminiCliAdapter, OpenCodeAdapter};
use crate::{AdapterError, TargetSyncReport};
use mcpgear_core::config::AgentKind;
use mcpgear_core::merge::{ManagedState, atomic_write_preserving_symlink, sha256_bytes};
use mcpgear_core::policy::ResolvedServer;
use mcpgear_core::workspace::RepoPin;
use rustix::fs::{AtFlags, Mode, OFlags, mkdirat, open, openat, renameat, unlinkat};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub fn project_path(kind: AgentKind) -> Option<&'static str> {
    Some(match kind {
        AgentKind::Claude => ".mcp.json",
        AgentKind::Codex => ".codex/config.toml",
        AgentKind::Antigravity => ".agents/mcp_config.json",
        AgentKind::Cursor => ".cursor/mcp.json",
        AgentKind::GeminiCli => ".gemini/settings.json",
        AgentKind::OpenCode => "opencode.json",
        AgentKind::Windsurf => return None,
    })
}

pub fn sync_project_target(
    kind: AgentKind,
    repo: &RepoPin,
    servers: &BTreeMap<String, ResolvedServer>,
    state: &mut ManagedState,
    force: &BTreeSet<String>,
    dry_run: bool,
) -> Result<TargetSyncReport, AdapterError> {
    let path =
        repo.root.join(
            project_path(kind).ok_or_else(|| AdapterError::InvalidStructure {
                path: repo.root.clone(),
                reason: "no project target for this provider".into(),
            })?,
        );
    let target = SyncFile {
        path: &path,
        repo: Some(repo),
    };
    let bin = Path::new("mcpgear");
    let mut entries = BTreeMap::new();
    for (id, srv) in servers {
        if !srv.is_active() || !srv.supports_native() || !srv.providers.contains(&kind) {
            continue;
        }
        let entry = match kind {
            AgentKind::Claude => ClaudeAdapter::render_native_entry(bin, id),
            AgentKind::Codex => {
                if !srv
                    .deny_tools
                    .iter()
                    .all(|name| mcpgear_core::policy::is_safe_tool_name(name))
                {
                    return Err(AdapterError::InvalidStructure {
                        path: path.clone(),
                        reason: "invalid disabled tool name for project output".into(),
                    });
                }
                CodexAdapter::render_native_entry(bin, srv)
            }
            AgentKind::Antigravity => AntigravityAdapter::render_native_entry(bin, id),
            AgentKind::Cursor => CursorAdapter::render_native_entry(bin, id),
            AgentKind::GeminiCli => GeminiCliAdapter::render_native_entry(bin, id),
            AgentKind::OpenCode => OpenCodeAdapter::render_native_entry(bin, id),
            AgentKind::Windsurf => unreachable!(),
        };
        entries.insert(id.clone(), entry);
    }
    if kind == AgentKind::Codex {
        sync_codex_toml(target, &entries, state, force, dry_run)
    } else {
        let key = if kind == AgentKind::OpenCode {
            "mcp"
        } else {
            "mcpServers"
        };
        sync_json_key(kind, key, target, &entries, state, force, dry_run)
    }
}

pub(crate) struct SyncFile<'a> {
    pub path: &'a Path,
    repo: Option<&'a RepoPin>,
}

impl<'a> From<&'a Path> for SyncFile<'a> {
    fn from(path: &'a Path) -> Self {
        Self { path, repo: None }
    }
}

impl SyncFile<'_> {
    fn error(&self, source: io::Error) -> AdapterError {
        AdapterError::Io {
            path: self.path.to_owned(),
            source,
        }
    }

    pub fn read(&self) -> Result<Option<Vec<u8>>, AdapterError> {
        if let Some(repo) = self.repo {
            let Some(dir) = self.parent(repo, false).map_err(|e| self.error(e))? else {
                return Ok(None);
            };
            return self
                .read_at(&dir)
                .map(|v| v.map(|(bytes, _)| bytes))
                .map_err(|e| self.error(e));
        }
        if self.path.exists() {
            std::fs::read(self.path)
                .map(Some)
                .map_err(|e| self.error(e))
        } else {
            Ok(None)
        }
    }

    pub fn write(&self, bytes: &[u8], expected: Option<&str>) -> Result<(), AdapterError> {
        match self.repo {
            Some(repo) => self.write_at(repo, bytes, expected),
            None => atomic_write_preserving_symlink(self.path, bytes).map(|_| ()),
        }
        .map_err(|e| self.error(e))
    }

    // All supported targets are directly under the root or one fixed subdirectory.
    // Hold the directory descriptor across read/check/rename, including on macOS.
    fn parent(&self, repo: &RepoPin, create: bool) -> io::Result<Option<File>> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let root = File::from(open(&repo.root, flags, Mode::empty())?);
        let held = root.metadata()?;
        let live = repo.root.symlink_metadata()?;
        if held.dev() != live.dev()
            || held.ino() != live.ino()
            || RepoPin::require(&repo.root)? != *repo
        {
            return Err(io::Error::other("checkout identity changed"));
        }
        let parent = self.path.parent().unwrap();
        if parent == repo.root {
            return Ok(Some(root));
        }
        if parent.parent() != Some(&repo.root) {
            return Err(io::Error::other("invalid project target"));
        }
        let subdir = parent.file_name().unwrap();
        let fd = match openat(&root, subdir, flags, Mode::empty()) {
            Err(Errno::NOENT) if create => {
                mkdirat(&root, subdir, Mode::RWXU)?;
                openat(&root, subdir, flags, Mode::empty())?
            }
            Err(Errno::NOENT) => return Ok(None),
            result => result?,
        };
        Ok(Some(fd.into()))
    }

    fn read_at(&self, dir: &File) -> io::Result<Option<(Vec<u8>, std::fs::Permissions)>> {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let file = match openat(dir, self.path.file_name().unwrap(), flags, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(None),
            result => File::from(result?),
        };
        let meta = file.metadata()?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(io::Error::other(
                "expected a regular project file without links",
            ));
        }
        let mut bytes = Vec::new();
        const LIMIT: u64 = 16 * 1024 * 1024;
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(io::Error::other("oversized project configuration"));
        }
        Ok(Some((bytes, meta.permissions())))
    }

    fn write_at(&self, repo: &RepoPin, bytes: &[u8], expected: Option<&str>) -> io::Result<()> {
        let dir = self.parent(repo, true)?.expect("created");
        let name = self.path.file_name().unwrap();
        let tmp = format!(
            ".mcpgear-{}-{}.tmp",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let flags =
            OFlags::WRONLY | OFlags::CLOEXEC | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW;
        let mut file = File::from(openat(&dir, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR)?);
        let result = (|| {
            file.write_all(bytes)?;
            let current = self.read_at(&dir)?;
            if current
                .as_ref()
                .map(|(data, _)| sha256_bytes(data))
                .as_deref()
                != expected
            {
                return Err(io::Error::other("project file changed during sync"));
            }
            if let Some((_, permissions)) = current {
                file.set_permissions(permissions)?;
            }
            file.sync_all()?;
            renameat(&dir, tmp.as_str(), &dir, name)?;
            let _ = dir.sync_all();
            Ok(())
        })();
        if result.is_err() {
            let _ = unlinkat(&dir, tmp.as_str(), AtFlags::empty());
        }
        result
    }
}
