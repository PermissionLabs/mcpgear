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
                "macOS keychain is locked. Ask the user to log in on this Mac or run `security unlock-keychain`, then retry"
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

/// Encrypted per-user storage that only this program may read. Methods other than
/// `read_with_prompt` must fail instead of showing a dialog.
pub trait TokenVault: Send + Sync {
    fn check_writable(&self) -> Result<(), VaultError>;
    fn list(&self) -> Result<Vec<String>, VaultError>;
    fn read(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>;
    fn read_with_prompt(&self, account: &str) -> Result<Zeroizing<Vec<u8>>, VaultError>;
    fn create(&self, account: &str, data: &[u8]) -> Result<(), VaultError>;
    fn delete(&self, account: &str) -> Result<(), VaultError>;
}

/// Left in `oauth-tokens.json` once the tokens are in the keychain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeychainMarker {
    /// An item older than this is a leftover whose refresh token may already be spent.
    pub revision: u64,
}

/// Proof that no older mcpgear daemon is still using the plaintext file. Such a daemon may be
/// waiting for a token response, and would lose the new refresh token if the file were emptied.
#[derive(Debug, Clone)]
pub enum MigrationGuard {
    /// This process is the daemon and holds the daemon lock.
    DaemonLockHeld,
    /// Take this daemon lock while migrating.
    TakeDaemonLock(PathBuf),
}

impl MigrationGuard {
    fn acquire(&self) -> Result<Option<std::fs::File>, OAuthError> {
        let Self::TakeDaemonLock(path) = self else {
            return Ok(None);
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
                return Err(OAuthError::StoreUnavailable(
                    "oauth-tokens.json still holds tokens and an mcpgear daemon started before the update may be using them. Restart the daemon, or run `mcpgear daemon stop` and retry"
                        .into(),
                ));
            }
        }
        Ok(Some(file))
    }
}

/// Non-secret state for `mcpgear doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TokenStoreReport {
    pub backend: &'static str,
    /// `ready`, `empty`, `migration_pending`, `locked`, `needs_approval`, or `unavailable`.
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
    /// the keychain whatever `machine.toml` says, so an edit there cannot bring back the file.
    pub(crate) fn for_machine(
        path: &Path,
        machine: &MachineConfig,
        guard: MigrationGuard,
    ) -> Result<Self, OAuthError> {
        #[cfg(target_os = "macos")]
        {
            let moved = OAuthTokenStoreFile::load_if_present(path)?
                .is_some_and(|file| file.keychain.is_some());
            if moved || wants_keychain(machine) {
                let vault = Arc::new(crate::macos_keychain::MacKeychain::login());
                return Ok(Self::Vault(VaultStore::new(path, vault, guard)));
            }
        }
        let _ = (path, machine, guard);
        Ok(Self::File)
    }

    pub(crate) fn load(&self, path: &Path) -> Result<OAuthTokenStoreFile, OAuthError> {
        match self {
            Self::File => {
                let file = OAuthTokenStoreFile::load(path)?;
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
            Self::File => TokenStoreReport {
                backend: "file",
                state: "ready",
                detail: None,
                binary_protection: None,
            },
            Self::Vault(v) => v.report(path),
        }
    }
}

/// Whether a machine without stored tokens should put them in the keychain.
fn wants_keychain(machine: &MachineConfig) -> bool {
    machine.trust_tier == TrustTier::Personal && !machine.headless
}

pub(crate) struct VaultStore {
    vault: Arc<dyn TokenVault>,
    /// Separates state directories, so a test home never touches the real tokens.
    account_prefix: String,
    guard: MigrationGuard,
}

struct CurrentItem {
    account: String,
    revision: u64,
}

impl VaultStore {
    pub(crate) fn new(path: &Path, vault: Arc<dyn TokenVault>, guard: MigrationGuard) -> Self {
        let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let resolved = match (absolute.parent(), absolute.file_name()) {
            (Some(dir), Some(name)) => {
                let _ = std::fs::create_dir_all(dir);
                dir.canonicalize().unwrap_or_else(|_| dir.into()).join(name)
            }
            _ => absolute,
        };
        let digest = hex::encode(Sha256::digest(resolved.as_os_str().as_encoded_bytes()));
        Self {
            vault,
            account_prefix: format!("{}.", &digest[..16]),
            guard,
        }
    }

    /// Our items as `(account, revision)`. The random suffix keeps a new item from colliding with
    /// one that somebody else planted.
    fn items(&self) -> Result<Vec<CurrentItem>, OAuthError> {
        Ok(self
            .vault
            .list()?
            .into_iter()
            .filter_map(|account| {
                let rest = account.strip_prefix(&self.account_prefix)?;
                let revision = rest.split_once('.')?.0.parse().ok()?;
                Some(CurrentItem { account, revision })
            })
            .collect())
    }

    fn current_item(&self, file: &OAuthTokenStoreFile) -> Result<Option<CurrentItem>, OAuthError> {
        let oldest_valid = file.keychain.as_ref().map_or(0, |m| m.revision);
        Ok(self
            .items()?
            .into_iter()
            .filter(|i| i.revision >= oldest_valid)
            .max_by_key(|i| i.revision))
    }

    fn load(&self, path: &Path) -> Result<OAuthTokenStoreFile, OAuthError> {
        // No file: nothing was ever stored here, or the user deleted it to log out.
        let Some(file) = OAuthTokenStoreFile::load_if_present(path)? else {
            return Ok(OAuthTokenStoreFile::with_families(BTreeMap::new()));
        };
        let mut families = match self.current_item(&file)? {
            Some(item) => parse_families(&self.vault.read(&item.account)?)?,
            None => BTreeMap::new(),
        };
        if !file.families.is_empty() {
            // Plaintext tokens from an older version. They leave the file before any of them is
            // used, so a refresh can never start from a token that also exists elsewhere.
            let _daemon_lock = self.guard.acquire()?;
            for (id, from_file) in file.families {
                let newer = families
                    .get(&id)
                    .is_none_or(|stored| from_file.updated_at > stored.updated_at);
                if newer {
                    families.insert(id, from_file);
                }
            }
            self.save(path, &families)?;
            remove_interrupted_writes(path);
        }
        Ok(OAuthTokenStoreFile::with_families(families))
    }

    fn save(
        &self,
        path: &Path,
        families: &BTreeMap<String, OAuthFamilyRecord>,
    ) -> Result<(), OAuthError> {
        let marker = OAuthTokenStoreFile::load_if_present(path)?
            .and_then(|f| f.keychain)
            .map_or(0, |m| m.revision);
        let old = self.items()?;
        let newest = old.iter().map(|i| i.revision).max().unwrap_or(0);
        let revision = newest.max(marker).saturating_add(1);

        if families.is_empty() {
            OAuthTokenStoreFile::keychain_marker(revision).save_0600(path)?;
        } else {
            let account = format!(
                "{}{revision:020}.{}",
                self.account_prefix,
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
                .and_then(|()| OAuthTokenStoreFile::keychain_marker(revision).save_0600(path));
            if let Err(err) = written {
                // Not committed: leave the previous item (or the plaintext file) in charge.
                let _ = self.vault.delete(&account);
                return Err(err);
            }
        }
        // The new state is durable. A leftover older item is ignored and removed by the next save.
        for item in old {
            let _ = self.vault.delete(&item.account);
        }
        Ok(())
    }

    /// The item that needs the user's approval, if any.
    pub(crate) fn unapproved_account(&self, path: &Path) -> Result<Option<String>, OAuthError> {
        let Some(file) = OAuthTokenStoreFile::load_if_present(path)? else {
            return Ok(None);
        };
        let Some(item) = self.current_item(&file)? else {
            return Ok(None);
        };
        match self.vault.read(&item.account) {
            Ok(_) => Ok(None),
            Err(VaultError::NeedsApproval | VaultError::Locked) => Ok(Some(item.account)),
            Err(e) => Err(e.into()),
        }
    }

    /// Blocks on the OS dialog, so the caller must not hold the store lock.
    pub(crate) fn read_with_prompt(
        &self,
        account: &str,
    ) -> Result<BTreeMap<String, OAuthFamilyRecord>, OAuthError> {
        parse_families(&self.vault.read_with_prompt(account)?)
    }

    /// Re-creates the item under this build, so its approval is needed once and not on every read.
    pub(crate) fn adopt(
        &self,
        path: &Path,
        account: &str,
        families: &BTreeMap<String, OAuthFamilyRecord>,
    ) -> Result<(), OAuthError> {
        if self.unapproved_account(path)?.as_deref() == Some(account) {
            self.save(path, families)?;
        }
        Ok(())
    }

    pub(crate) fn check_writable(&self) -> Result<(), OAuthError> {
        Ok(self.vault.check_writable()?)
    }

    fn report(&self, path: &Path) -> TokenStoreReport {
        let probe = || -> Result<&'static str, OAuthError> {
            let Some(file) = OAuthTokenStoreFile::load_if_present(path)? else {
                return Ok("empty");
            };
            let item = self.current_item(&file)?;
            if let Some(item) = &item {
                match self.vault.read(&item.account) {
                    Ok(_) => {}
                    Err(VaultError::Locked) => return Ok("locked"),
                    Err(VaultError::NeedsApproval) => return Ok("needs_approval"),
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(if !file.families.is_empty() {
                "migration_pending"
            } else if item.is_some() {
                "ready"
            } else {
                "empty"
            })
        };
        let (state, detail) = match probe() {
            Ok("locked") => (
                "locked",
                Some(OAuthError::from(VaultError::Locked).to_string()),
            ),
            Ok("needs_approval") => (
                "needs_approval",
                Some(OAuthError::from(VaultError::NeedsApproval).to_string()),
            ),
            Ok(state) => (state, None),
            Err(e) => ("unavailable", Some(e.to_string())),
        };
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

/// An older version that crashed inside `save_0600` leaves a temporary file with tokens.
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
            let item = state.items.iter().find(|i| i.0 == account);
            item.map(|i| Zeroizing::new(i.1.clone()))
                .ok_or(VaultError::NotFound)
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
            let store = VaultStore::new(&self.path(), self.vault.clone(), guard);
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
    }

    impl Issuer {
        async fn start() -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let (requests, reused) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
            let (count, bad) = (requests.clone(), reused.clone());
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
    async fn an_untouched_home_never_reaches_the_keychain() {
        let home = Home::new();
        home.vault.state().locked = true;
        assert!(home.process().list_records().await.unwrap().is_empty());
        let report = home.process().store_report().await.unwrap();
        assert_eq!((report.backend, report.state), ("keychain", "empty"));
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
        assert!(home.process().get_record("fam").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_running_older_daemon_blocks_the_move() {
        let home = Home::new();
        home.old_version().login(record("fam", "a"));
        let before = home.file_text();
        let lock = MigrationGuard::TakeDaemonLock(home.daemon_lock());
        let held = lock.acquire().unwrap();

        let err = home.process().get_record("fam").await.unwrap_err();
        assert!(err.to_string().contains("daemon stop"), "{err}");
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

    #[test]
    fn only_interactive_personal_machines_want_the_keychain() {
        let machine = |tier: &str, headless: bool| -> MachineConfig {
            toml::from_str(&format!(
                "schema_version = 1\nmachine_id = \"m\"\ntrust_tier = \"{tier}\"\nmax_credential_classes = [\"dev\"]\nheadless = {headless}\n"
            ))
            .unwrap()
        };
        assert!(wants_keychain(&machine("personal", false)));
        assert!(!wants_keychain(&machine("personal", true)));
        assert!(!wants_keychain(&machine("dev-headless", false)));
        assert!(!wants_keychain(&machine("ci", false)));
    }
}
