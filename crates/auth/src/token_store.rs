//! Where OAuth token families are kept: the macOS keychain on interactive Macs, the `0600`
//! `oauth-tokens.json` file everywhere else. See `docs/TOKEN_STORAGE.md`.
//!
//! Every function here runs while the caller holds the `oauth-tokens.lock` flock.
//!
//! With the keychain, all families live in one item and each save creates a new item:
//! - Another process of the same user may overwrite or delete a keychain item without a prompt, but
//!   cannot read it. Creating a fresh item means tokens never land in an item somebody else made
//!   readable.
//! - The previous item stays until the new one has been read back, so a crash loses nothing.
//! - One item means one approval dialog after a binary update, not one per login.
//!
//! `oauth-tokens.json` stays as a marker without tokens. It must never regain them.

// Other platforms compile the keychain logic for its tests but never construct it.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use crate::oauth::{OAuthError, OAuthFamilyRecord, OAuthTokenStoreFile, random_url_safe_token};
use mcpgear_core::config::{MachineConfig, TrustTier};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeroize::Zeroizing;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultError {
    Locked,
    /// The item exists, but the OS does not let this build of mcpgear decrypt it silently.
    NeedsApproval,
    NotFound,
    Unavailable(String),
}

impl From<VaultError> for OAuthError {
    fn from(err: VaultError) -> Self {
        OAuthError::StoreUnavailable(match err {
            VaultError::Locked => {
                "the macOS login keychain is locked. Ask the user to run `mcpgear auth unlock` in Terminal on this Mac, or `security unlock-keychain login.keychain-db` in an SSH session"
                    .into()
            }
            VaultError::NeedsApproval => {
                "macOS has not approved this mcpgear build to read its tokens (expected once after an update). Ask the user to run `mcpgear auth unlock` in Terminal on this Mac"
                    .into()
            }
            VaultError::NotFound => "the token item disappeared from the macOS keychain".into(),
            VaultError::Unavailable(detail) => {
                format!("macOS has no usable login keychain for this user ({detail}). Ask the user to check it in Keychain Access, or to set `headless = true` in machine.toml if nobody uses the desktop of this Mac")
            }
        })
    }
}

/// Encrypted per-user storage that only this program may read. Methods whose name does not end in
/// `with_prompt` must fail instead of showing a dialog.
pub trait TokenVault: Send + Sync {
    fn check_writable(&self) -> Result<(), VaultError>;
    fn list(&self) -> Result<Vec<String>, VaultError>;
    fn read(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>;
    fn read_with_prompt(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>;
    /// Lets the OS ask for the keychain password.
    fn unlock_with_prompt(&self) -> Result<(), VaultError>;
    fn create(&self, account: &str, data: &[u8]) -> Result<(), VaultError>;
    fn delete(&self, account: &str) -> Result<(), VaultError>;
}

/// Left in `oauth-tokens.json` once the tokens are in the keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeychainMarker {
    /// An item older than this is a leftover whose refresh token may already be spent.
    pub revision: u64,
    /// Whether an item must exist. If it does not, the keychain was replaced or restored, and
    /// saving would drop every login in it.
    pub has_item: bool,
}

/// How to make sure that no older mcpgear daemon is still using the stored tokens. Such a daemon may
/// be waiting for a token response, and would lose the new refresh token if its store changed.
#[derive(Debug, Clone)]
pub enum MigrationGuard {
    /// This process is the daemon and holds the daemon lock.
    DaemonLockHeld,
    /// Take this daemon lock while migrating.
    TakeDaemonLock(PathBuf),
}

/// Proof that no other daemon runs, for as long as it lives.
pub(crate) struct DaemonStopped {
    _lock: Option<std::fs::File>,
}

impl MigrationGuard {
    pub(crate) fn acquire(&self) -> Result<DaemonStopped, OAuthError> {
        let Self::TakeDaemonLock(path) = self else {
            return Ok(DaemonStopped { _lock: None });
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(OAuthError::DaemonRunning);
            }
        }
        Ok(DaemonStopped { _lock: Some(file) })
    }
}

/// Non-secret state for `mcpgear doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenStoreReport {
    pub backend: &'static str,
    /// `ready`, `empty`, `migration_pending`, `locked`, `needs_approval`, or `unavailable`
    /// (missing or damaged data included).
    pub state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Whether another process can load code into this binary, which the keychain trusts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub binary_protection: Option<&'static str>,
}

pub(crate) enum TokenStore {
    File,
    Vault(VaultStore),
}

impl TokenStore {
    /// Interactive personal Macs use the keychain. A Mac that already moved its tokens keeps using
    /// the keychain whatever `machine.toml` says. An unreadable file is reported when tokens are
    /// needed, so it cannot keep the daemon from serving servers without OAuth.
    pub(crate) fn for_machine(path: &Path, machine: &MachineConfig, guard: MigrationGuard) -> Self {
        #[cfg(target_os = "macos")]
        {
            let moved = OAuthTokenStoreFile::load_if_present(path)
                .is_ok_and(|file| file.is_some_and(|f| f.keychain.is_some()));
            if moved || wants_keychain(machine) {
                let vault = Arc::new(crate::macos_keychain::MacKeychain::login());
                return Self::Vault(VaultStore::new(vault, guard));
            }
        }
        let _ = (path, machine, guard);
        Self::File
    }

    pub(crate) fn load(&self, path: &Path) -> Result<OAuthTokenStoreFile, OAuthError> {
        match self {
            Self::File => {
                let file = OAuthTokenStoreFile::load(path)?;
                // A Mac with this marker uses the keychain, so it appeared after this process started.
                if file.keychain.is_some() && cfg!(target_os = "macos") {
                    return Err(OAuthError::StoreUnavailable(
                        "the tokens were moved to the macOS keychain while this daemon was running. Ask the user to run `mcpgear auth unlock` in Terminal on this Mac, which restarts it"
                            .into(),
                    ));
                }
                if file.keychain.is_some() {
                    return Err(OAuthError::StoreUnavailable(format!(
                        "the tokens were moved to the macOS keychain and will not be written to a file again. To start over with a file, delete {} and log in again",
                        path.display()
                    )));
                }
                Ok(file)
            }
            Self::Vault(v) => v.load(path),
        }
    }

    pub(crate) fn save(&self, path: &Path, store: &OAuthTokenStoreFile) -> Result<(), OAuthError> {
        match self {
            Self::File => store.save_0600(path),
            Self::Vault(v) => v.save(path, &store.families),
        }
    }

    pub(crate) fn report(&self, path: &Path) -> TokenStoreReport {
        match self {
            Self::File => {
                let (state, detail) = match self.load(path) {
                    Ok(file) if file.families.is_empty() => ("empty", None),
                    Ok(_) => ("ready", None),
                    Err(e) => ("unavailable", Some(e.to_string())),
                };
                TokenStoreReport {
                    backend: "file",
                    state,
                    detail,
                    binary_protection: None,
                }
            }
            Self::Vault(v) => v.report(path),
        }
    }
}

/// Differs whenever the keychain may treat two mcpgear binaries as different programs.
pub fn build_id() -> String {
    #[cfg(target_os = "macos")]
    let code_hash = crate::macos_keychain::code_hash().unwrap_or_default();
    #[cfg(not(target_os = "macos"))]
    let code_hash = "";
    format!("{}+{code_hash}", env!("CARGO_PKG_VERSION"))
}

/// Whether a machine without stored tokens should put them in the keychain.
fn wants_keychain(machine: &MachineConfig) -> bool {
    machine.trust_tier == TrustTier::Personal && !machine.headless
}

pub(crate) struct VaultStore {
    vault: Arc<dyn TokenVault>,
    pub(crate) guard: MigrationGuard,
}

struct CurrentItem {
    account: String,
    revision: u64,
}

type Families = BTreeMap<String, OAuthFamilyRecord>;

/// Separates state directories, so a test home never touches the real tokens.
fn account_prefix(path: &Path) -> String {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let resolved = match (absolute.parent(), absolute.file_name()) {
        (Some(dir), Some(name)) => dir.canonicalize().unwrap_or_else(|_| dir.into()).join(name),
        _ => absolute,
    };
    let digest = hex::encode(Sha256::digest(resolved.as_os_str().as_encoded_bytes()));
    format!("{}.", &digest[..16])
}

impl VaultStore {
    pub(crate) fn new(vault: Arc<dyn TokenVault>, guard: MigrationGuard) -> Self {
        Self { vault, guard }
    }

    /// The file with the marker or with an older version's tokens.
    fn read_file(&self, path: &Path) -> Result<Option<OAuthTokenStoreFile>, OAuthError> {
        OAuthTokenStoreFile::load_if_present(path).map_err(|e| {
            // Deleting a damaged file would give up tokens that the keychain still has.
            let damaged = matches!(e, OAuthError::StoreUnavailable(_));
            if !damaged || !self.items(path).is_ok_and(|items| !items.is_empty()) {
                return e;
            }
            OAuthError::StoreUnavailable(
                r#"oauth-tokens.json in the mcpgear state directory is damaged, but the tokens are still in the login keychain. Ask the user not to delete the file and to replace its content with `{"schema_version":2,"families":{},"keychain":{"revision":0,"has_item":true}}`"#
                    .into(),
            )
        })
    }

    /// Our items as `(account, revision)`. The random suffix keeps a new item from colliding with
    /// one that somebody else planted.
    fn items(&self, path: &Path) -> Result<Vec<CurrentItem>, OAuthError> {
        let prefix = account_prefix(path);
        Ok(self
            .vault
            .list()?
            .into_iter()
            .filter_map(|account| {
                let rest = account.strip_prefix(&prefix)?;
                let revision = rest.split_once('.')?.0.parse().ok()?;
                Some(CurrentItem { account, revision })
            })
            .collect())
    }

    fn current_item(
        &self,
        path: &Path,
        file: &OAuthTokenStoreFile,
    ) -> Result<Option<CurrentItem>, OAuthError> {
        let marker = file.keychain.as_ref();
        let oldest_valid = marker.map_or(0, |m| m.revision);
        let item = self
            .items(path)?
            .into_iter()
            .filter(|i| i.revision >= oldest_valid)
            .max_by_key(|i| i.revision);
        if item.is_none() && marker.is_some_and(|m| m.has_item) {
            let prefix = account_prefix(path);
            if self.vault.list()?.iter().any(|a| !a.starts_with(&prefix)) {
                return Err(OAuthError::StoreUnavailable(
                    "the login keychain has no tokens for this mcpgear state directory, but it has some for another state directory. If the user moved or renamed the directory, ask them to move it back. Otherwise ask them to restore the keychain, or to delete oauth-tokens.json in the state directory and log in to every server again"
                        .into(),
                ));
            }
            return Err(OAuthError::StoreUnavailable(
                "the login keychain no longer has the tokens that mcpgear saved there. Ask the user to restore the keychain, or to delete oauth-tokens.json in the mcpgear state directory and log in to every server again"
                    .into(),
            ));
        }
        Ok(item)
    }

    /// Takes the daemon lock only when there is something to move.
    fn load(&self, path: &Path) -> Result<OAuthTokenStoreFile, OAuthError> {
        self.load_with(path, None)
    }

    pub(crate) fn load_with(
        &self,
        path: &Path,
        stopped: Option<&DaemonStopped>,
    ) -> Result<OAuthTokenStoreFile, OAuthError> {
        // No file: nothing was ever stored here, or the user deleted it to start over.
        let mut families = Families::new();
        if let Some(file) = self.read_file(path)? {
            if let Some(item) = self.current_item(path, &file)? {
                families = parse_families(&self.vault.read(&item.account)?)?;
            }
            if !file.families.is_empty() {
                families = match stopped {
                    Some(stopped) => self.save_merged(path, families, file, stopped)?,
                    None => self.save_merged(path, families, file, &self.guard.acquire()?)?,
                };
            }
        }
        remove_interrupted_writes(path);
        Ok(OAuthTokenStoreFile::with_families(families))
    }

    /// Saves keychain records together with the plaintext ones an older version left in `file`.
    /// Those leave the file before any of them is used, so a refresh can never start from a token
    /// that also exists elsewhere.
    fn save_merged(
        &self,
        path: &Path,
        mut families: Families,
        file: OAuthTokenStoreFile,
        _stopped: &DaemonStopped,
    ) -> Result<Families, OAuthError> {
        for (id, from_file) in file.families {
            let newer = families
                .get(&id)
                .is_none_or(|stored| from_file.updated_at > stored.updated_at);
            if newer {
                families.insert(id, from_file);
            }
        }
        self.save(path, &families)?;
        Ok(families)
    }

    fn save(&self, path: &Path, families: &Families) -> Result<(), OAuthError> {
        let marker = self
            .read_file(path)?
            .and_then(|f| f.keychain)
            .map_or(0, |m| m.revision);
        let old = self.items(path)?;
        let newest = old.iter().map(|i| i.revision).max().unwrap_or(0);
        let revision = newest.max(marker).saturating_add(1);

        if families.is_empty() {
            OAuthTokenStoreFile::keychain_marker(revision, false).save_0600(path)?;
        } else {
            let account = format!(
                "{}{revision:020}.{}",
                account_prefix(path),
                random_url_safe_token(9)?
            );
            let bytes =
                Zeroizing::new(serde_json::to_vec(families).map_err(|e| OAuthError::Io(e.into()))?);
            let written = self
                .vault
                .create(&account, &bytes)
                .and_then(|()| self.vault.read(&account))
                .map_err(OAuthError::from)
                .and_then(|back| {
                    if *back == *bytes {
                        Ok(())
                    } else {
                        Err(OAuthError::StoreUnavailable(
                            "the macOS keychain returned different data than was written".into(),
                        ))
                    }
                })
                .and_then(|()| {
                    OAuthTokenStoreFile::keychain_marker(revision, true).save_0600(path)
                });
            if let Err(err) = written {
                // Not committed: leave the previous item (or the plaintext file) in charge.
                let _ = self.vault.delete(&account);
                return Err(err);
            }
        }
        // The new state is durable, so a failure here must not look like a failed save. The next
        // save tries again, and `mcpgear doctor` keeps reporting it.
        for item in old {
            if let Err(e) = self.vault.delete(&item.account)
                && e != VaultError::NotFound
            {
                eprintln!(
                    "mcpgear: warning: an outdated token item could not be deleted from the login keychain ({e:?})"
                );
            }
        }
        Ok(())
    }

    /// The item that only another build of mcpgear can read, if any.
    pub(crate) fn unapproved_account(&self, path: &Path) -> Result<Option<String>, OAuthError> {
        let Some(file) = self.read_file(path)? else {
            return Ok(None);
        };
        let Some(item) = self.current_item(path, &file)? else {
            return Ok(None);
        };
        match self.vault.read(&item.account) {
            Ok(_) => Ok(None),
            Err(VaultError::NeedsApproval) => Ok(Some(item.account)),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether tokens would change hands: from another build, or from the plaintext file.
    pub(crate) fn takeover_pending(&self, path: &Path) -> Result<bool, OAuthError> {
        let plaintext = self
            .read_file(path)?
            .is_some_and(|file| !file.families.is_empty());
        Ok(plaintext || self.unapproved_account(path)?.is_some())
    }

    /// Blocks on the OS dialog, so the caller must not hold the store lock.
    pub(crate) fn read_with_prompt(&self, account: &str) -> Result<Families, OAuthError> {
        parse_families(&self.vault.read_with_prompt(account)?)
    }

    /// Re-creates the item under this build, so its approval is needed once and not on every read.
    pub(crate) fn adopt(
        &self,
        path: &Path,
        account: &str,
        families: Families,
        stopped: &DaemonStopped,
    ) -> Result<(), OAuthError> {
        if self.unapproved_account(path)?.as_deref() == Some(account) {
            let file = OAuthTokenStoreFile::load(path)?;
            self.save_merged(path, families, file, stopped)?;
        }
        Ok(())
    }

    pub(crate) fn check_writable(&self) -> Result<(), OAuthError> {
        Ok(self.vault.check_writable()?)
    }

    pub(crate) fn unlock_with_prompt(&self) -> Result<(), OAuthError> {
        match self.vault.check_writable() {
            Err(VaultError::Locked) => Ok(self.vault.unlock_with_prompt()?),
            other => Ok(other?),
        }
    }

    fn probe(&self, path: &Path) -> Result<(&'static str, Option<String>), OAuthError> {
        match self.vault.check_writable() {
            Err(VaultError::Locked) => {
                let detail = OAuthError::from(VaultError::Locked).to_string();
                return Ok(("locked", Some(detail)));
            }
            other => other?,
        }
        let Some(file) = self.read_file(path)? else {
            return Ok(("empty", None));
        };
        let current = self.current_item(path, &file)?;
        if let Some(item) = &current {
            match self.vault.read(&item.account) {
                Err(e @ VaultError::NeedsApproval) => {
                    return Ok(("needs_approval", Some(OAuthError::from(e).to_string())));
                }
                read => parse_families(&read?)?,
            };
        }
        if !file.families.is_empty() {
            return Ok(("migration_pending", None));
        }
        let leftovers = self.items(path)?.len() - usize::from(current.is_some());
        let detail = (leftovers > 0)
            .then(|| format!("{leftovers} outdated token item(s) still in the login keychain"));
        Ok((if current.is_some() { "ready" } else { "empty" }, detail))
    }

    fn report(&self, path: &Path) -> TokenStoreReport {
        let (state, detail) = self
            .probe(path)
            .unwrap_or_else(|e| ("unavailable", Some(e.to_string())));
        #[cfg(target_os = "macos")]
        let binary_protection = Some(crate::macos_keychain::binary_protection());
        #[cfg(not(target_os = "macos"))]
        let binary_protection = None;
        TokenStoreReport {
            backend: "keychain",
            state,
            detail,
            binary_protection,
        }
    }
}

fn parse_families(bytes: &[u8]) -> Result<BTreeMap<String, OAuthFamilyRecord>, OAuthError> {
    // A serde_json message may quote the value it rejects, so only the position is reported.
    serde_json::from_slice(bytes).map_err(|e| {
        OAuthError::StoreUnavailable(format!(
            "the token item in the macOS keychain is damaged (line {}, column {}). Ask the user to delete oauth-tokens.json in the mcpgear state directory and log in again",
            e.line(),
            e.column()
        ))
    })
}

/// An older version that crashed inside `save_0600` leaves a temporary file with tokens. Every writer
/// holds the store lock, so while we hold it no such file is in use.
fn remove_interrupted_writes(path: &Path) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else {
        return;
    };
    let prefix = format!(".{name}.tmp.");
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::OAuthFamilyManager;
    use chrono::{Duration, Utc};
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Default)]
    struct FakeState {
        /// `(account, data, readable by this build)`
        items: Vec<(String, Vec<u8>, bool)>,
        locked: bool,
        /// How many creates still fail, as if the keychain had just been locked.
        fail_creates: usize,
        corrupt_creates: bool,
        /// Replaces all items while the approval dialog is open.
        replaced_during_prompt: Option<(String, Vec<u8>, bool)>,
        fail_deletes: bool,
        prompts: usize,
        creates: usize,
    }

    #[derive(Default)]
    struct FakeVault(Mutex<FakeState>);

    impl FakeVault {
        fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.0.lock().unwrap()
        }

        fn families(&self) -> Vec<BTreeMap<String, OAuthFamilyRecord>> {
            let state = self.state();
            state
                .items
                .iter()
                .map(|(_, data, _)| serde_json::from_slice(data).unwrap())
                .collect()
        }
    }

    impl TokenVault for FakeVault {
        fn check_writable(&self) -> Result<(), VaultError> {
            if self.state().locked {
                return Err(VaultError::Locked);
            }
            Ok(())
        }

        fn list(&self) -> Result<Vec<String>, VaultError> {
            Ok(self.state().items.iter().map(|i| i.0.clone()).collect())
        }

        fn read(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let state = self.state();
            let item = state.items.iter().find(|i| i.0 == account);
            let (_, data, readable) = item.ok_or(VaultError::NotFound)?;
            if state.locked {
                return Err(VaultError::Locked);
            }
            if !readable {
                return Err(VaultError::NeedsApproval);
            }
            Ok(Zeroizing::new(data.clone()))
        }

        fn read_with_prompt(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
            let mut state = self.state();
            state.prompts += 1;
            state.locked = false;
            let item = state.items.iter().find(|i| i.0 == account).cloned();
            if let Some(other) = state.replaced_during_prompt.take() {
                state.items = vec![other];
            }
            item.map(|i| Zeroizing::new(i.1))
                .ok_or(VaultError::NotFound)
        }

        fn unlock_with_prompt(&self) -> Result<(), VaultError> {
            let mut state = self.state();
            state.prompts += 1;
            state.locked = false;
            Ok(())
        }

        fn create(&self, account: &str, data: &[u8]) -> Result<(), VaultError> {
            let mut state = self.state();
            state.creates += 1;
            if state.fail_creates > 0 {
                state.fail_creates -= 1;
                return Err(VaultError::Locked);
            }
            if state.locked {
                return Err(VaultError::Locked);
            }
            let mut data = data.to_vec();
            if state.corrupt_creates {
                data.pop();
            }
            state.items.push((account.into(), data, true));
            Ok(())
        }

        fn delete(&self, account: &str) -> Result<(), VaultError> {
            if self.state().fail_deletes {
                return Err(VaultError::Unavailable("fake".into()));
            }
            self.state().items.retain(|i| i.0 != account);
            Ok(())
        }
    }

    struct Home {
        dir: tempfile::TempDir,
        vault: Arc<FakeVault>,
    }

    impl Home {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                vault: Arc::default(),
            }
        }

        fn path(&self) -> PathBuf {
            self.dir.path().join("oauth-tokens.json")
        }

        fn daemon_lock(&self) -> PathBuf {
            self.dir.path().join("run").join("data.sock.lock")
        }

        /// A new process: the same keychain and file, no memory of earlier calls.
        fn process(&self) -> OAuthFamilyManager {
            let guard = MigrationGuard::TakeDaemonLock(self.daemon_lock());
            let store = VaultStore::new(self.vault.clone(), guard);
            OAuthFamilyManager::with_store(self.path(), TokenStore::Vault(store)).unwrap()
        }

        /// The version before the keychain, which knows only the file.
        fn old_version(&self) -> OldVersion {
            OldVersion(self.path())
        }

        fn file_text(&self) -> String {
            std::fs::read_to_string(self.path()).unwrap()
        }

        fn assert_no_plaintext(&self) {
            for entry in std::fs::read_dir(self.dir.path()).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    let text = std::fs::read_to_string(&path).unwrap();
                    assert!(!text.contains("fake-"), "token left in {}", path.display());
                }
            }
        }
    }

    /// Reads and writes exactly the fields that 0.3.3 knows.
    struct OldVersion(PathBuf);

    #[derive(Serialize, Deserialize)]
    struct OldFile {
        schema_version: u32,
        families: BTreeMap<String, OAuthFamilyRecord>,
    }

    impl OldVersion {
        fn load(&self) -> OldFile {
            serde_json::from_slice(&std::fs::read(&self.0).unwrap()).unwrap()
        }

        fn login(&self, record: OAuthFamilyRecord) {
            let mut file = if self.0.exists() {
                self.load()
            } else {
                OldFile {
                    schema_version: 1,
                    families: BTreeMap::new(),
                }
            };
            file.families.insert(record.family_id.clone(), record);
            std::fs::write(&self.0, serde_json::to_vec_pretty(&file).unwrap()).unwrap();
        }
    }

    fn record(family: &str, token: &str) -> OAuthFamilyRecord {
        OAuthFamilyRecord {
            family_id: family.into(),
            generation: 1,
            issuer: "https://auth.example.com".into(),
            resource: "https://mcp.example.com/mcp".into(),
            canonical_origin: "https://mcp.example.com".into(),
            identity_digest: "digest".into(),
            client_id: "client".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            access_token: format!("fake-access-{token}"),
            refresh_token: Some(format!("fake-refresh-{token}")),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            scopes: vec![],
            verified_subject: None,
            account_label: None,
            updated_at: Utc::now(),
        }
    }

    fn refresh_token(rec: Option<OAuthFamilyRecord>) -> String {
        rec.expect("record").refresh_token.expect("refresh token")
    }

    /// A token endpoint that rotates refresh tokens and rejects any token it has already seen.
    struct Issuer {
        origin: String,
        requests: Arc<AtomicUsize>,
        reused: Arc<AtomicUsize>,
        delay_ms: Arc<AtomicUsize>,
    }

    impl Issuer {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let (requests, reused) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let delay_ms = Arc::new(AtomicUsize::new(0));
            let (count, bad, delay) = (requests.clone(), reused.clone(), delay_ms.clone());
            tokio::spawn(async move {
                let mut seen = std::collections::BTreeSet::new();
                loop {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let mut raw = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body = loop {
                        let n = sock.read(&mut buf).await.unwrap();
                        raw.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&raw).into_owned();
                        if let Some((_, body)) = text.split_once("\r\n\r\n")
                            && body.contains("resource=")
                        {
                            break body.to_string();
                        }
                        assert!(n > 0, "request ended early");
                    };
                    let token = body
                        .split('&')
                        .find_map(|kv| kv.strip_prefix("refresh_token="))
                        .unwrap()
                        .to_string();
                    let n = count.fetch_add(1, Ordering::SeqCst) + 1;
                    let delay = delay.load(Ordering::SeqCst) as u64;
                    tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                    let (status, reply) = if seen.insert(token) {
                        let reply = format!(
                            r#"{{"access_token":"fake-access-r{n}","refresh_token":"fake-refresh-r{n}","expires_in":3600}}"#
                        );
                        ("200 OK", reply)
                    } else {
                        bad.fetch_add(1, Ordering::SeqCst);
                        (
                            "400 Bad Request",
                            r#"{"error":"invalid_grant"}"#.to_string(),
                        )
                    };
                    let _ = sock
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{reply}",
                                reply.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                }
            });
            Self {
                origin,
                requests,
                reused,
                delay_ms,
            }
        }

        fn expired_record(&self, family: &str) -> OAuthFamilyRecord {
            let mut rec = record(family, "v0");
            rec.canonical_origin = self.origin.clone();
            rec.token_endpoint = format!("{}/token", self.origin);
            rec.expires_at = Some(Utc::now() - Duration::minutes(1));
            rec
        }

        async fn resolve(
            &self,
            mgr: &OAuthFamilyManager,
            family: &str,
        ) -> Result<String, OAuthError> {
            mgr.resolve_fresh_access_token(
                family,
                &self.origin,
                "https://auth.example.com",
                "https://mcp.example.com/mcp",
                "digest",
            )
            .await
            .map(|(token, _)| token.expose().to_string())
        }

        fn counts(&self) -> (usize, usize) {
            (
                self.requests.load(Ordering::SeqCst),
                self.reused.load(Ordering::SeqCst),
            )
        }
    }

    #[tokio::test]
    async fn tokens_are_saved_and_read_across_processes_without_touching_the_file() {
        let home = Home::new();
        let saved = home
            .process()
            .commit_record(record("fam", "a"), None)
            .await
            .unwrap();
        home.assert_no_plaintext();

        let read = home.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(read), "fake-refresh-a");

        let mut next = record("fam", "b");
        next.generation = saved.generation;
        home.process().commit_record(next, Some(1)).await.unwrap();
        // One item, not a history of refresh tokens.
        assert_eq!(home.vault.families().len(), 1);
        home.assert_no_plaintext();

        assert!(
            home.process()
                .delete_family_record("fam")
                .await
                .unwrap()
                .is_some()
        );
        assert!(home.vault.families().is_empty());
        assert!(home.process().list_records().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_untouched_home_needs_no_keychain_and_gets_no_files() {
        let home = Home::new();
        let report = home.process().store_report().await.unwrap();
        assert_eq!((report.backend, report.state), ("keychain", "empty"));
        home.process().move_plaintext_tokens().await.unwrap();
        assert_eq!(std::fs::read_dir(home.dir.path()).unwrap().count(), 0);
        home.vault.state().locked = true;
        assert!(home.process().list_records().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn concurrent_refresh_spends_each_refresh_token_once() {
        let (home, issuer) = (Home::new(), Issuer::start().await);
        let mgr = home.process();
        mgr.commit_record(issuer.expired_record("fam"), None)
            .await
            .unwrap();

        let results = tokio::join!(
            issuer.resolve(&mgr, "fam"),
            issuer.resolve(&mgr, "fam"),
            issuer.resolve(&mgr, "fam"),
            issuer.resolve(&mgr, "fam"),
        );
        for token in [results.0, results.1, results.2, results.3] {
            assert_eq!(token.unwrap(), "fake-access-r1");
        }
        assert_eq!(issuer.counts(), (1, 0));
        let stored = home.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(stored), "fake-refresh-r1");
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn a_refresh_that_could_not_be_saved_is_saved_before_the_next_use() {
        let (home, issuer) = (Home::new(), Issuer::start().await);
        let mgr = home.process();
        mgr.commit_record(issuer.expired_record("fam"), None)
            .await
            .unwrap();

        // The keychain locks while the token request is in flight, and stays unwritable once more.
        home.vault.state().fail_creates = 2;
        for _ in 0..2 {
            let err = issuer.resolve(&mgr, "fam").await.unwrap_err();
            assert!(matches!(err, OAuthError::StoreUnavailable(_)), "{err}");
            home.assert_no_plaintext();
        }
        assert_eq!(issuer.resolve(&mgr, "fam").await.unwrap(), "fake-access-r1");
        assert_eq!(issuer.counts(), (1, 0));
        let stored = home.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(stored), "fake-refresh-r1");
    }

    #[tokio::test]
    async fn an_unsaved_refresh_does_not_overwrite_a_newer_login() {
        let (home, issuer) = (Home::new(), Issuer::start().await);
        let mgr = home.process();
        mgr.commit_record(issuer.expired_record("fam"), None)
            .await
            .unwrap();
        home.vault.state().fail_creates = 1;
        issuer.resolve(&mgr, "fam").await.unwrap_err();

        let mut login = record("fam", "login");
        login.canonical_origin = issuer.origin.clone();
        home.process().commit_record(login, None).await.unwrap();
        assert_eq!(
            issuer.resolve(&mgr, "fam").await.unwrap(),
            "fake-access-login"
        );
    }

    #[tokio::test]
    async fn plaintext_tokens_move_without_a_login() {
        let home = Home::new();
        home.old_version().login(record("one", "1"));
        home.old_version().login(record("two", "2"));
        std::fs::write(
            home.dir.path().join(".oauth-tokens.json.tmp.1.2"),
            "fake-refresh-of-a-crashed-write",
        )
        .unwrap();

        let mgr = home.process();
        assert_eq!(
            refresh_token(mgr.get_record("one").await.unwrap()),
            "fake-refresh-1"
        );
        assert_eq!(
            refresh_token(mgr.get_record("two").await.unwrap()),
            "fake-refresh-2"
        );
        home.assert_no_plaintext();
        assert_eq!(home.vault.state().creates, 1);
    }

    #[tokio::test]
    async fn a_failed_move_keeps_the_file_and_does_not_use_its_tokens() {
        for corrupt in [false, true] {
            let (home, issuer) = (Home::new(), Issuer::start().await);
            home.old_version().login(issuer.expired_record("fam"));
            let before = home.file_text();
            home.vault.state().locked = !corrupt;
            home.vault.state().corrupt_creates = corrupt;

            let err = issuer.resolve(&home.process(), "fam").await.unwrap_err();
            assert!(matches!(err, OAuthError::StoreUnavailable(_)), "{err}");
            assert_eq!(home.file_text(), before);
            assert!(home.vault.state().items.is_empty());
            assert_eq!(issuer.counts(), (0, 0));

            home.vault.state().locked = false;
            home.vault.state().corrupt_creates = false;
            assert_eq!(
                issuer.resolve(&home.process(), "fam").await.unwrap(),
                "fake-access-r1"
            );
            assert_eq!(issuer.counts(), (1, 0));
            home.assert_no_plaintext();
        }
    }

    #[tokio::test]
    async fn a_move_interrupted_after_the_keychain_write_finishes_later() {
        let (home, issuer) = (Home::new(), Issuer::start().await);
        home.old_version().login(issuer.expired_record("fam"));
        let plaintext = home.file_text();
        home.process().ensure_ready().await.unwrap();
        // As if the process died before it emptied the file.
        std::fs::write(home.path(), plaintext).unwrap();

        assert_eq!(
            issuer.resolve(&home.process(), "fam").await.unwrap(),
            "fake-access-r1"
        );
        assert_eq!(issuer.counts(), (1, 0));
        assert_eq!(home.vault.families().len(), 1);
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn a_crash_between_item_and_marker_keeps_the_newest_tokens() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "old"), None).await.unwrap();
        let (old_marker, old_item) = (home.file_text(), home.vault.state().items[0].clone());
        mgr.commit_record(record("fam", "new"), None).await.unwrap();
        // Neither the marker nor the cleanup of the previous item happened.
        std::fs::write(home.path(), old_marker).unwrap();
        home.vault.state().items.push(old_item.clone());

        let read = home.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(read), "fake-refresh-new");

        // An item older than the marker holds a spent refresh token and is not used.
        mgr.commit_record(record("fam", "newer"), None)
            .await
            .unwrap();
        home.vault.state().items = vec![old_item];
        let err = home.process().get_record("fam").await.unwrap_err();
        assert!(matches!(err, OAuthError::StoreUnavailable(_)), "{err}");
    }

    #[tokio::test]
    async fn a_running_older_daemon_blocks_the_move() {
        let home = Home::new();
        home.old_version().login(record("fam", "a"));
        let before = home.file_text();
        let lock = MigrationGuard::TakeDaemonLock(home.daemon_lock());
        let held = lock.acquire().unwrap();

        let err = home.process().get_record("fam").await.unwrap_err();
        assert!(matches!(err, OAuthError::DaemonRunning), "{err}");
        assert!(err.to_string().contains("mcpgear auth unlock"), "{err}");
        assert_eq!(home.file_text(), before);
        assert!(home.vault.state().items.is_empty());

        drop(held);
        assert!(home.process().get_record("fam").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn going_back_to_an_older_version_and_forward_again() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("kept", "kept"), None)
            .await
            .unwrap();
        mgr.commit_record(record("relogged", "before"), None)
            .await
            .unwrap();

        // The older version reads the marker as an empty store and logs in again.
        let old = home.old_version();
        assert!(old.load().families.is_empty());
        old.login(record("relogged", "after"));

        let mgr = home.process();
        let relogged = mgr.get_record("relogged").await.unwrap();
        assert_eq!(refresh_token(relogged), "fake-refresh-after");
        assert_eq!(
            refresh_token(mgr.get_record("kept").await.unwrap()),
            "fake-refresh-kept"
        );
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn a_locked_keychain_is_an_error_and_never_a_file() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        home.vault.state().locked = true;

        for err in [
            mgr.get_record("fam").await.unwrap_err(),
            mgr.commit_record(record("fam", "b"), None)
                .await
                .unwrap_err(),
            mgr.ensure_ready().await.unwrap_err(),
        ] {
            assert!(err.to_string().contains("unlock-keychain"), "{err}");
        }
        home.assert_no_plaintext();
        assert_eq!(mgr.store_report().await.unwrap().state, "locked");
        assert_eq!(home.vault.state().prompts, 0);

        // The plain file store refuses this directory too.
        let file_store = OAuthFamilyManager::new(home.path()).unwrap();
        assert!(file_store.list_records().await.is_err());
        assert!(
            file_store
                .commit_record(record("x", "x"), None)
                .await
                .is_err()
        );
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn an_updated_binary_needs_one_approval_and_only_on_request() {
        let home = Home::new();
        home.process()
            .commit_record(record("fam", "a"), None)
            .await
            .unwrap();
        home.vault.state().items[0].2 = false;

        let mgr = home.process();
        let err = mgr.get_record("fam").await.unwrap_err();
        assert!(err.to_string().contains("mcpgear auth unlock"), "{err}");
        assert_eq!(mgr.store_report().await.unwrap().state, "needs_approval");
        assert_eq!(home.vault.state().prompts, 0);

        assert_eq!(mgr.unlock_with_prompt().await.unwrap().state, "ready");
        assert_eq!(
            refresh_token(mgr.get_record("fam").await.unwrap()),
            "fake-refresh-a"
        );
        assert_eq!(mgr.unlock_with_prompt().await.unwrap().state, "ready");
        assert_eq!(home.vault.state().prompts, 1);
    }

    #[tokio::test]
    async fn a_missing_item_is_an_error_and_blocks_saving() {
        let home = Home::new();
        let mgr = home.process();
        for family in ["one", "two"] {
            mgr.commit_record(record(family, family), None)
                .await
                .unwrap();
        }
        let hidden = std::mem::take(&mut home.vault.state().items);

        let err = mgr.list_records().await.unwrap_err();
        assert!(
            err.to_string().contains("delete oauth-tokens.json"),
            "{err}"
        );
        mgr.commit_record(record("one", "again"), None)
            .await
            .unwrap_err();
        mgr.delete_family_record("one").await.unwrap_err();
        assert_ne!(mgr.store_report().await.unwrap().state, "empty");

        home.vault.state().items = hidden;
        assert_eq!(mgr.list_records().await.unwrap().len(), 2);

        // The way out when the user really deleted the item.
        home.vault.state().items.clear();
        std::fs::remove_file(home.path()).unwrap();
        mgr.commit_record(record("one", "again"), None)
            .await
            .unwrap();
        assert_eq!(mgr.list_records().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn taking_over_an_item_waits_until_the_daemon_has_stopped() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        home.vault.state().items[0].2 = false;
        let before = home.vault.state().items.clone();
        let lock = MigrationGuard::TakeDaemonLock(home.daemon_lock());
        let held = lock.acquire().unwrap();

        mgr.unlock_with_prompt().await.unwrap_err();
        assert_eq!(home.vault.state().items, before);
        assert_eq!(home.vault.state().prompts, 0);

        drop(held);
        assert_eq!(mgr.unlock_with_prompt().await.unwrap().state, "ready");
    }

    #[tokio::test]
    async fn an_updated_binary_keeps_logins_made_with_an_older_version() {
        let home = Home::new();
        let mgr = home.process();
        for family in ["kept", "relogged"] {
            mgr.commit_record(record(family, "before"), None)
                .await
                .unwrap();
        }
        home.old_version().login(record("relogged", "after"));
        home.old_version().login(record("added", "added"));
        home.vault.state().items[0].2 = false;

        let mgr = home.process();
        assert_eq!(mgr.unlock_with_prompt().await.unwrap().state, "ready");
        for (family, token) in [
            ("kept", "before"),
            ("relogged", "after"),
            ("added", "added"),
        ] {
            let read = mgr.get_record(family).await.unwrap();
            assert_eq!(refresh_token(read), format!("fake-refresh-{token}"));
        }
        assert_eq!(home.vault.state().prompts, 1);
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn unlock_opens_a_locked_keychain_in_every_state() {
        for state in ["empty", "logged_out", "migration_pending", "ready"] {
            let home = Home::new();
            match state {
                "empty" => {}
                "migration_pending" => home.old_version().login(record("fam", "a")),
                _ => {
                    let mgr = home.process();
                    mgr.commit_record(record("fam", "a"), None).await.unwrap();
                    if state == "logged_out" {
                        mgr.delete_family_record("fam").await.unwrap();
                    }
                }
            }
            home.vault.state().locked = true;
            let mgr = home.process();
            assert_eq!(mgr.store_report().await.unwrap().state, "locked", "{state}");

            let report = mgr.unlock_with_prompt().await.unwrap();
            let logged_in = matches!(state, "migration_pending" | "ready");
            assert_eq!(report.state, if logged_in { "ready" } else { "empty" });
            assert_eq!(home.vault.state().prompts, 1, "{state}");
            assert_eq!(
                mgr.list_records().await.unwrap().len(),
                usize::from(logged_in)
            );
        }
    }

    #[tokio::test]
    async fn an_unsaved_refresh_does_not_replace_a_login_after_revocation() {
        let (home, issuer) = (Home::new(), Issuer::start().await);
        let mgr = home.process();
        mgr.commit_record(issuer.expired_record("fam"), None)
            .await
            .unwrap();
        home.vault.state().fail_creates = 1;
        issuer.resolve(&mgr, "fam").await.unwrap_err();

        // Revocation removes the record, so the new login starts at generation 1 again.
        let other = home.process();
        other.delete_family_record("fam").await.unwrap();
        let mut login = record("fam", "login");
        login.canonical_origin = issuer.origin.clone();
        let login = other.commit_record(login, None).await.unwrap();
        assert_eq!(login.generation, 1);

        assert_eq!(
            issuer.resolve(&mgr, "fam").await.unwrap(),
            "fake-access-login"
        );
        let stored = home.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(stored), "fake-refresh-login");
    }

    #[tokio::test]
    async fn a_stopping_daemon_saves_the_refresh_in_flight() {
        for (failing_saves, saved) in [(0, true), (1, true), (2, false)] {
            let (home, issuer) = (Home::new(), Issuer::start().await);
            let mgr = home.process();
            for family in ["fam", "other"] {
                mgr.commit_record(issuer.expired_record(family), None)
                    .await
                    .unwrap();
            }
            issuer.delay_ms.store(200, Ordering::SeqCst);
            home.vault.state().fail_creates = failing_saves;
            let stop = async {
                while issuer.counts().0 == 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
                mgr.stop_refreshing().await
            };
            let (_, stopped) = tokio::join!(issuer.resolve(&mgr, "fam"), stop);
            assert_eq!(stopped, saved, "{failing_saves}");

            // No refresh starts that the next daemon would not know about.
            issuer.resolve(&mgr, "other").await.unwrap_err();
            assert_eq!(issuer.counts(), (1, 0));
            if saved {
                let stored = home.process().get_record("fam").await.unwrap();
                assert_eq!(refresh_token(stored), "fake-refresh-r1");
            }
        }
    }

    #[tokio::test]
    async fn an_item_replaced_during_the_dialog_is_not_overwritten() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        let first = home.vault.state().items[0].clone();
        mgr.commit_record(record("fam", "b"), None).await.unwrap();
        let mut newer = std::mem::replace(&mut home.vault.state().items[0], first);
        let marker = home
            .file_text()
            .replace("\"revision\": 2", "\"revision\": 1");
        std::fs::write(home.path(), marker).unwrap();
        home.vault.state().items[0].2 = false;
        newer.2 = false;
        home.vault.state().replaced_during_prompt = Some(newer);

        mgr.unlock_with_prompt().await.unwrap_err();
        assert_eq!(mgr.unlock_with_prompt().await.unwrap().state, "ready");
        let read = mgr.get_record("fam").await.unwrap();
        assert_eq!(refresh_token(read), "fake-refresh-b");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn processes_that_move_and_save_at_once_lose_nothing() {
        let home = Home::new();
        home.old_version().login(record("old", "old"));
        let tasks: Vec<_> = (0..8)
            .map(|i| {
                let mgr = home.process();
                tokio::spawn(async move {
                    let family = format!("fam-{i}");
                    // Another process may be moving the file right now, which is a clear error.
                    while let Err(e) = mgr.commit_record(record(&family, &family), None).await {
                        assert!(matches!(e, OAuthError::DaemonRunning), "{e}");
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                })
            })
            .collect();
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(home.process().list_records().await.unwrap().len(), 9);
        assert_eq!(home.vault.families().len(), 1);
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn an_item_that_cannot_be_deleted_is_reported() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        home.vault.state().fail_deletes = true;
        // The login is gone for mcpgear, so its token is still revoked at the server.
        assert!(mgr.delete_family_record("fam").await.unwrap().is_some());
        assert!(mgr.list_records().await.unwrap().is_empty());
        let report = mgr.store_report().await.unwrap();
        assert_eq!(report.state, "empty");
        assert!(report.detail.unwrap().starts_with("1 outdated"));
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn an_edit_to_machine_toml_does_not_bring_the_file_back() {
        let home = Home::new();
        home.process()
            .commit_record(record("fam", "a"), None)
            .await
            .unwrap();
        // This reads the file only. The keychain of the machine that runs the test is not opened.
        let guard = MigrationGuard::DaemonLockHeld;
        let store = TokenStore::for_machine(&home.path(), &machine("personal", true), guard);
        assert!(matches!(store, TokenStore::Vault(_)));
    }

    #[tokio::test]
    async fn a_damaged_file_is_reported_without_its_content() {
        for headless in [false, true] {
            let home = Home::new();
            let text = r#"{"schema_version":1,"families":"fake-secret-in-a-damaged-file"}"#;
            std::fs::write(home.path(), text).unwrap();
            let guard = MigrationGuard::TakeDaemonLock(home.daemon_lock());
            // The daemon must start for servers without OAuth.
            let mut mgr =
                OAuthFamilyManager::for_machine(home.path(), &machine("personal", headless), guard)
                    .unwrap();
            if !headless {
                // Not the keychain of the machine that runs the test.
                mgr = home.process();
            }
            let err = mgr.list_records().await.unwrap_err().to_string();
            assert!(!err.contains("fake-secret"), "{err}");
            let report = mgr.store_report().await.unwrap();
            assert_eq!(report.state, "unavailable");
            assert!(!format!("{report:?}").contains("fake-secret"));
            assert_eq!(home.file_text(), text);
        }
    }

    #[tokio::test]
    async fn a_damaged_marker_does_not_send_the_user_to_a_new_login() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        std::fs::write(home.path(), "{").unwrap();

        let err = mgr.list_records().await.unwrap_err().to_string();
        assert!(err.contains("still in the login keychain"), "{err}");
        assert!(!err.contains("log in again"), "{err}");
        // The content that the message names brings the tokens back.
        let content = err.split('`').nth(1).unwrap();
        std::fs::write(home.path(), content).unwrap();
        assert_eq!(mgr.list_records().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_moved_state_directory_does_not_send_the_user_to_a_new_login() {
        let (home, mut moved) = (Home::new(), Home::new());
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        std::fs::copy(home.path(), moved.path()).unwrap();
        moved.vault = home.vault.clone();

        let err = moved
            .process()
            .list_records()
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("another state directory"), "{err}");
        assert!(err.contains("move it back"), "{err}");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn a_daemon_started_with_headless_only_needs_a_restart() {
        let home = Home::new();
        let guard = MigrationGuard::DaemonLockHeld;
        let daemon =
            OAuthFamilyManager::for_machine(home.path(), &machine("personal", true), guard)
                .unwrap();
        // `headless` was turned off since, and another process logged in.
        home.process()
            .commit_record(record("fam", "a"), None)
            .await
            .unwrap();
        let err = daemon.list_records().await.unwrap_err().to_string();
        assert!(err.contains("mcpgear auth unlock"), "{err}");
        assert!(!err.contains("delete"), "{err}");
    }

    #[tokio::test]
    async fn a_damaged_item_is_not_reported_as_ready() {
        let home = Home::new();
        let mgr = home.process();
        mgr.commit_record(record("fam", "a"), None).await.unwrap();
        home.vault.state().items[0].1 = br#"{"fam":"fake-secret"}"#.to_vec();
        let report = mgr.store_report().await.unwrap();
        assert_eq!(report.state, "unavailable");
        assert!(!format!("{report:?}").contains("fake-secret"));
    }

    #[tokio::test]
    async fn leftover_plaintext_files_are_removed_after_a_finished_move() {
        let home = Home::new();
        home.old_version().login(record("fam", "a"));
        home.process().ensure_ready().await.unwrap();
        // As if the process died after it wrote the marker and before the cleanup.
        let left = home.dir.path().join(".oauth-tokens.json.tmp.1.2");
        std::fs::write(&left, "fake-refresh-of-a-crashed-write").unwrap();
        home.process().ensure_ready().await.unwrap();
        home.assert_no_plaintext();
    }

    #[tokio::test]
    async fn state_directories_do_not_share_tokens() {
        let (real, mut other) = (Home::new(), Home::new());
        other.vault = real.vault.clone();
        real.process()
            .commit_record(record("fam", "real"), None)
            .await
            .unwrap();
        other
            .process()
            .commit_record(record("fam", "other"), None)
            .await
            .unwrap();
        other.process().delete_family_record("fam").await.unwrap();
        let kept = real.process().get_record("fam").await.unwrap();
        assert_eq!(refresh_token(kept), "fake-refresh-real");
    }

    fn machine(tier: &str, headless: bool) -> MachineConfig {
        toml::from_str(&format!(
            "schema_version = 1\nmachine_id = \"m\"\ntrust_tier = \"{tier}\"\nmax_credential_classes = [\"dev\"]\nheadless = {headless}\n"
        ))
        .unwrap()
    }

    #[test]
    fn only_interactive_personal_machines_want_the_keychain() {
        assert!(wants_keychain(&machine("personal", false)));
        assert!(!wants_keychain(&machine("personal", true)));
        assert!(!wants_keychain(&machine("dev-headless", false)));
        assert!(!wants_keychain(&machine("ci", false)));
    }
}
