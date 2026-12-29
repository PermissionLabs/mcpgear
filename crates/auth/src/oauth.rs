//! Unified OAuth 2.1 PKCE Engine, Refresh-Token Family Locking, Identity Verification,
//! and Headless OAuth Relay (`v0.2`).
//!
//! Security invariants:
//! - Mandatory PKCE (`S256`) with CSPRNG verifier from OS entropy (`/dev/urandom`).
//! - HTTP redirects strictly disabled (`reqwest::redirect::Policy::none()`).
//! - Issuer, `canonical_origin`, RFC 8707 `resource`, and non-empty `expected_identity`
//!   pinned against `machine.toml`.
//! - Interprocess `flock` (`oauth-tokens.lock`) + per-family async mutex + monotonic
//!   generation CAS on durable writes to the macOS keychain or a `0600` `O_NOFOLLOW` file
//!   (`token_store`).
//! - Post-login exact `expected_identity` verification (JWT `iss`/`aud`/`exp` or HTTP 2xx
//!   UserInfo; `email_verified == true` required for `email_domain`): mismatches trigger
//!   immediate RFC 7009 revocation and deletion.
//! - Headless relay order: (1) RFC 8628 Device Auth -> (2) loopback / SSH `-L` forward
//!   (binding callback before printing instructions, keeping `code_verifier` strictly local)
//!   -> (3) interactive stdin paste-back (NEVER CLI `argv`).

use crate::quirks::{OAuthProviderQuirk, RegistrationMode};
use crate::secret::SecretString;
use crate::token_store::{KeychainMarker, MigrationGuard, TokenStore, TokenStoreReport};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use mcpgear_core::config::{
    AuthSpec, CatalogConfig, ExpectedIdentity, MachineConfig, ServerBinding, TransportSpec,
};
use mcpgear_core::policy::{
    is_safe_oauth_url_chars, parse_canonical_origin, url_matches_resource, validate_cimd_url,
    validate_oauth_client_id,
};
use mcpgear_core::shaping::strip_ansi_osc;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use url::Url;

const MAX_OAUTH_BODY_BYTES: usize = 64 * 1024;
const OAUTH_HTTP_TIMEOUT_SECS: u64 = 15;
const TRANSACTION_TTL_SECS: i64 = 300;
const REFRESH_SKEW_SECS: i64 = 60;

#[derive(Debug, thiserror::Error)]
pub enum OAuthError {
    #[error("OAuth binding invalid: {0}")]
    InvalidBinding(String),
    #[error("OAuth metadata discovery failed: {0}")]
    DiscoveryFailed(String),
    #[error("no OAuth 2.1 metadata advertised by resource URL")]
    NoMetadataAdvertised,
    #[error("OAuth issuer mismatch: expected '{expected}', got '{actual}'")]
    IssuerMismatch { expected: String, actual: String },
    #[error("OAuth client registration failed: {0}")]
    RegistrationFailed(String),
    #[error("OAuth authorization transaction failed: {0}")]
    TransactionFailed(String),
    #[error("OAuth token exchange failed: {0}")]
    TokenExchangeFailed(String),
    #[error("OAuth refresh failed (reauthorization required): {0}")]
    RefreshFailed(String),
    #[error("OAuth token family generation conflict (concurrent update detected)")]
    GenerationConflict,
    #[error("OAuth post-login identity mismatch: {0} (token revoked and deleted)")]
    IdentityMismatch(String),
    #[error("OAuth token missing, ambiguous, or expired for '{0}' — ask the user to run `mcpgear auth login`")]
    AuthRequired(String),
    #[error("OS CSPRNG error: {0}")]
    Rng(String),
    #[error("OAuth token store unavailable: {0}")]
    StoreUnavailable(String),
    #[error("an mcpgear daemon is running and may still be using the stored tokens. Ask the user to run `mcpgear auth unlock` in Terminal on this machine, which restarts it safely")]
    DaemonRunning,
    #[error("OAuth store I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Cryptographically random bytes from OS entropy (`/dev/urandom`).
pub fn random_url_safe_token(num_bytes: usize) -> Result<String, OAuthError> {
    let mut buf = vec![0u8; num_bytes];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| OAuthError::Rng(format!("failed to open /dev/urandom: {e}")))?;
    f.read_exact(&mut buf)
        .map_err(|e| OAuthError::Rng(format!("failed to read OS entropy: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(&buf))
}

/// Computes RFC 7636 PKCE `S256` code challenge from `code_verifier`.
pub fn pkce_s256_challenge(code_verifier: &str) -> String {
    let digest = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

/// Computes a deterministic SHA-256 digest of a non-empty `ExpectedIdentity`.
/// Rejects empty `ExpectedIdentity` pins (fail-closed).
pub fn compute_identity_digest(expected: &ExpectedIdentity) -> Result<String, OAuthError> {
    let acct = expected.account_id.as_deref().filter(|s| !s.is_empty());
    let tenant = expected.tenant_id.as_deref().filter(|s| !s.is_empty());
    let dom = expected.email_domain.as_deref().filter(|s| !s.is_empty());
    let opaque = expected
        .opaque_grant_server
        .as_deref()
        .filter(|s| !s.is_empty());
    if acct.is_none() && tenant.is_none() && dom.is_none() && opaque.is_none() {
        return Err(OAuthError::InvalidBinding(
            "expected_identity must specify at least one of account_id, tenant_id, email_domain, or opaque_grant_server"
                .into(),
        ));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"mcpgear-identity-v1\0");
    if let Some(a) = acct {
        hasher.update(b"acct=");
        hasher.update(a.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(t) = tenant {
        hasher.update(b"tenant=");
        hasher.update(t.as_bytes());
    }
    hasher.update(b"\0");
    if let Some(d) = dom {
        hasher.update(b"dom=");
        hasher.update(d.to_ascii_lowercase().as_bytes());
    }
    if let Some(op) = opaque {
        hasher.update(b"\0opaque=");
        hasher.update(op.as_bytes());
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Computes the stable refresh-token family ID shared across server aliases
/// pointing at the same `(issuer, resource, client_id, expected_identity)`.
pub fn compute_family_id(
    issuer: &str,
    resource: &str,
    client_id: &str,
    expected_identity: Option<&ExpectedIdentity>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"mcpgear-oauth-family-v1\0");
    hasher.update(issuer.trim_end_matches('/').as_bytes());
    hasher.update(b"\0");
    hasher.update(resource.trim_end_matches('/').as_bytes());
    hasher.update(b"\0");
    hasher.update(client_id.as_bytes());
    hasher.update(b"\0");
    if let Some(id) = expected_identity
        && let Ok(id_digest) = compute_identity_digest(id)
    {
        hasher.update(id_digest.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Builds RFC 9728 Protected Resource Metadata discovery URLs (path-bearing first, then root).
pub fn protected_resource_metadata_urls(resource_url: &str) -> Result<Vec<String>, OAuthError> {
    let parsed = Url::parse(resource_url)
        .map_err(|e| OAuthError::InvalidBinding(format!("invalid resource URL: {e}")))?;
    parse_canonical_origin(resource_url).map_err(OAuthError::InvalidBinding)?;
    let origin = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or_default(),
        parsed
            .port()
            .map(|p| format!(":{p}"))
            .unwrap_or_default()
    );
    let path = parsed.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() && path != "/" {
        urls.push(format!("{origin}/.well-known/oauth-protected-resource{path}"));
    }
    urls.push(format!("{origin}/.well-known/oauth-protected-resource"));
    Ok(urls)
}

/// Builds RFC 8414 Authorization Server Metadata discovery URLs for `issuer`.
pub fn auth_server_metadata_urls(issuer: &str) -> Result<Vec<String>, OAuthError> {
    let parsed = Url::parse(issuer)
        .map_err(|e| OAuthError::InvalidBinding(format!("invalid issuer URL: {e}")))?;
    parse_canonical_origin(issuer).map_err(OAuthError::InvalidBinding)?;
    let origin = format!(
        "{}://{}{}",
        parsed.scheme(),
        parsed.host_str().unwrap_or_default(),
        parsed
            .port()
            .map(|p| format!(":{p}"))
            .unwrap_or_default()
    );
    let path = parsed.path().trim_end_matches('/');
    let mut urls = Vec::new();
    if !path.is_empty() && path != "/" {
        urls.push(format!(
            "{origin}/.well-known/oauth-authorization-server{path}"
        ));
        urls.push(format!("{origin}/.well-known/openid-configuration{path}"));
        urls.push(format!("{origin}{path}/.well-known/openid-configuration"));
    }
    urls.push(format!("{origin}/.well-known/oauth-authorization-server"));
    urls.push(format!("{origin}/.well-known/openid-configuration"));
    Ok(urls)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    pub resource: String,
    #[serde(default)]
    pub authorization_servers: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthServerMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub registration_endpoint: Option<String>,
    #[serde(default)]
    pub revocation_endpoint: Option<String>,
    #[serde(default)]
    pub device_authorization_endpoint: Option<String>,
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
    #[serde(default)]
    pub scopes_supported: Vec<String>,
    #[serde(default)]
    pub grant_types_supported: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub client_id_metadata_document_supported: Option<bool>,
}

/// Single-use, short-lived OAuth authorization transaction bound to exact parameters.
#[derive(Debug, Clone)]
pub struct OAuthTransaction {
    pub state: String,
    pub code_verifier: SecretString,
    pub code_challenge: String,
    pub issuer: String,
    pub client_id: String,
    pub resource: String,
    pub exact_redirect_uri: String,
    pub daemon_instance: String,
    pub expires_at: DateTime<Utc>,
}

impl OAuthTransaction {
    pub fn new(
        issuer: String,
        client_id: String,
        resource: String,
        exact_redirect_uri: String,
        daemon_instance: String,
    ) -> Result<Self, OAuthError> {
        let state = random_url_safe_token(24)?;
        let verifier = random_url_safe_token(32)?;
        let code_challenge = pkce_s256_challenge(&verifier);
        Ok(Self {
            state,
            code_verifier: SecretString::new(verifier),
            code_challenge,
            issuer,
            client_id,
            resource,
            exact_redirect_uri,
            daemon_instance,
            expires_at: Utc::now() + Duration::seconds(TRANSACTION_TTL_SECS),
        })
    }

    pub fn build_authorize_url(
        &self,
        authorization_endpoint: &str,
        scopes: &[String],
        select_account: bool,
    ) -> Result<String, OAuthError> {
        parse_canonical_origin(authorization_endpoint).map_err(OAuthError::DiscoveryFailed)?;
        let mut url = Url::parse(authorization_endpoint)
            .map_err(|e| OAuthError::DiscoveryFailed(format!("invalid authorization_endpoint: {e}")))?;
        {
            let mut qp = url.query_pairs_mut();
            qp.append_pair("response_type", "code");
            qp.append_pair("client_id", &self.client_id);
            qp.append_pair("redirect_uri", &self.exact_redirect_uri);
            qp.append_pair("state", &self.state);
            qp.append_pair("code_challenge", &self.code_challenge);
            qp.append_pair("code_challenge_method", "S256");
            qp.append_pair("resource", &self.resource);
            if !scopes.is_empty() {
                qp.append_pair("scope", &scopes.join(" "));
            }
            if select_account {
                qp.append_pair("prompt", "select_account");
            }
        }
        Ok(url.to_string())
    }

    /// Validates an incoming callback URL against this transaction.
    pub fn extract_and_verify_code(&self, pasted_or_callback: &str) -> Result<String, OAuthError> {
        if Utc::now() > self.expires_at {
            return Err(OAuthError::TransactionFailed(
                "OAuth transaction expired; restart `mcpgear auth login`".into(),
            ));
        }
        let trimmed = pasted_or_callback.trim();
        let parsed = Url::parse(trimmed).map_err(|_| {
            OAuthError::TransactionFailed(
                "expected full callback URL containing code and state parameters".into(),
            )
        })?;
        let expected = Url::parse(&self.exact_redirect_uri)
            .map_err(|e| OAuthError::TransactionFailed(e.to_string()))?;
        if parsed.scheme() != expected.scheme()
            || parsed.host_str() != expected.host_str()
            || parsed.port_or_known_default() != expected.port_or_known_default()
            || parsed.path() != expected.path()
        {
            return Err(OAuthError::TransactionFailed(
                "callback URL does not match exact_redirect_uri".into(),
            ));
        }
        let params: BTreeMap<String, String> = parsed.query_pairs().into_owned().collect();
        if let Some(err) = params.get("error") {
            let desc = params.get("error_description").cloned().unwrap_or_default();
            return Err(OAuthError::TransactionFailed(format!(
                "authorization server returned error '{err}': {desc}"
            )));
        }
        let state = params
            .get("state")
            .ok_or_else(|| OAuthError::TransactionFailed("callback missing state".into()))?;
        if state != &self.state {
            return Err(OAuthError::TransactionFailed(
                "callback state mismatch (possible CSRF or stale login)".into(),
            ));
        }
        let code = params
            .get("code")
            .filter(|c| !c.is_empty())
            .ok_or_else(|| OAuthError::TransactionFailed("callback missing code".into()))?;
        Ok(code.clone())
    }
}

/// Durable refresh-token family record, stored in the macOS keychain or `0600` `oauth-tokens.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthFamilyRecord {
    pub family_id: String,
    pub generation: u64,
    pub issuer: String,
    pub resource: String,
    pub canonical_origin: String,
    /// SHA-256 digest of the `ExpectedIdentity` bound at enrollment (prevents cross-account token reuse!).
    pub identity_digest: String,
    pub client_id: String,
    pub token_endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revocation_endpoint: Option<String>,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_label: Option<String>,
    pub updated_at: DateTime<Utc>,
}

/// Checks RFC 6749 §3.3 `scope-token` (`NQCHAR`: %x21 / %x23-5B / %x5D-7E) with bounded length.
/// Strictly rejects whitespace, quotes, backslashes, control chars, and non-ASCII/bidi chars.
pub fn is_valid_oauth_scope_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E))
}

fn is_disallowed_format_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

/// Validates and normalizes an optional human-friendly OAuth account label (non-secret metadata).
pub fn sanitize_account_label(raw: &str) -> Result<String, OAuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OAuthError::InvalidBinding(
            "account label cannot be empty".into(),
        ));
    }
    if trimmed.chars().count() > 64 {
        return Err(OAuthError::InvalidBinding(
            "account label exceeds 64 character limit".into(),
        ));
    }
    if trimmed.chars().any(is_disallowed_format_char) {
        return Err(OAuthError::InvalidBinding(
            "account label contains control, zero-width, or bidi characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

impl OAuthFamilyRecord {
    pub fn is_access_token_fresh(&self) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() + Duration::seconds(REFRESH_SKEW_SECS) < exp,
            None => true,
        }
    }

    pub fn expires_at_short(&self) -> Option<String> {
        self.expires_at
            .map(|d| d.format("%Y-%m-%dT%H:%MZ").to_string())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthTokenStoreFile {
    pub schema_version: u32,
    pub families: BTreeMap<String, OAuthFamilyRecord>,
    /// Set once the families live in the macOS keychain. Versions that predate it ignore it, see
    /// no families, and ask for a login.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain: Option<KeychainMarker>,
}

impl OAuthTokenStoreFile {
    pub(crate) fn with_families(families: BTreeMap<String, OAuthFamilyRecord>) -> Self {
        Self {
            schema_version: 1,
            families,
            keychain: None,
        }
    }

    pub(crate) fn keychain_marker(revision: u64, has_item: bool) -> Self {
        Self {
            schema_version: 2,
            families: BTreeMap::new(),
            keychain: Some(KeychainMarker { revision, has_item }),
        }
    }

    pub fn load(path: &Path) -> Result<Self, OAuthError> {
        Ok(Self::load_if_present(path)?.unwrap_or_else(|| Self::with_families(BTreeMap::new())))
    }

    pub(crate) fn load_if_present(path: &Path) -> Result<Option<Self>, OAuthError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(None);
            }
            Err(e) => return Err(OAuthError::Io(e)),
        };
        let mut raw = String::new();
        f.read_to_string(&mut raw)?;
        serde_json::from_str(&raw)
            .map(Some)
            // A serde_json message may quote the value it rejects, so only the position is reported.
            .map_err(|e| {
                OAuthError::StoreUnavailable(format!(
                    "oauth-tokens.json in the mcpgear state directory is damaged (line {}, column {}). Ask the user to restore it, or to delete it and log in again",
                    e.line(),
                    e.column()
                ))
            })
    }

    /// Atomically writes `oauth-tokens.json` with `0600` permissions from creation,
    /// rejecting symlinks at the target path and syncing both file and parent directory.
    pub fn save_0600(&self, path: &Path) -> Result<(), OAuthError> {
        let parent = path
            .parent()
            .ok_or_else(|| std::io::Error::other("oauth store path missing parent"))?;
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(OAuthError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "refusing to write OAuth token store through a symlink",
            )));
        }

        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| OAuthError::Io(std::io::Error::other(e)))?;
        let fname = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("oauth-tokens.json");
        let tmp_path = parent.join(format!(
            ".{fname}.tmp.{}.{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        if let Ok(dir_f) = std::fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
        Ok(())
    }
}

/// Acquires an interprocess blocking exclusive `flock` on `<store>.lock` so CLI and
/// `mcpgeard` share one atomic transaction boundary across processes.
fn lock_oauth_store_file(store_path: &Path) -> Result<std::fs::File, OAuthError> {
    if let Some(parent) = store_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let lock_path = store_path.with_extension("lock");
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::io::AsRawFd;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(OAuthError::Io(std::io::Error::last_os_error()));
        }
    }
    Ok(file)
}

#[derive(Clone)]
struct RefreshedRecord {
    record: OAuthFamilyRecord,
    replaces: OAuthFamilyRecord,
}

/// Serializes refresh, reauthorization, and revocation per refresh-token family
/// with cross-process `flock` and generation compare-and-swap on durable commit.
pub struct OAuthFamilyManager {
    store_path: PathBuf,
    store: TokenStore,
    /// Refreshed records whose commit failed, with the record they replace. The previous refresh
    /// token is already spent, so losing one of these would force a new login.
    uncommitted: Mutex<BTreeMap<String, RefreshedRecord>>,
    /// Set once the daemon stops. No refresh may start after that.
    stopping: AtomicBool,
    http: reqwest::Client,
    family_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    file_lock: Mutex<()>,
}

impl OAuthFamilyManager {
    /// Keeps tokens in the `0600` file at `store_path`.
    pub fn new(store_path: PathBuf) -> Result<Self, OAuthError> {
        Self::with_store(store_path, TokenStore::File)
    }

    /// Keeps tokens where this machine should: the macOS keychain on an interactive personal Mac,
    /// the `0600` file elsewhere. Existing plaintext tokens move on first use.
    pub fn for_machine(
        store_path: PathBuf,
        machine: &MachineConfig,
        guard: MigrationGuard,
    ) -> Result<Self, OAuthError> {
        let store = TokenStore::for_machine(&store_path, machine, guard);
        Self::with_store(store_path, store)
    }

    pub(crate) fn with_store(store_path: PathBuf, store: TokenStore) -> Result<Self, OAuthError> {
        let http = build_oauth_http_client()?;
        Ok(Self {
            store_path,
            store,
            uncommitted: Mutex::new(BTreeMap::new()),
            stopping: AtomicBool::new(false),
            http,
            family_locks: Mutex::new(BTreeMap::new()),
            file_lock: Mutex::new(()),
        })
    }

    /// Moves plaintext tokens if needed and checks that a new token could be saved right now.
    pub async fn ensure_ready(&self) -> Result<(), OAuthError> {
        self.list_records().await?;
        match &self.store {
            TokenStore::File => Ok(()),
            TokenStore::Vault(v) => v.check_writable(),
        }
    }

    /// Moves plaintext tokens into the keychain, if this machine uses it and there are any.
    pub async fn move_plaintext_tokens(&self) -> Result<(), OAuthError> {
        if matches!(self.store, TokenStore::Vault(_)) && self.store_path.exists() {
            self.list_records().await?;
        }
        Ok(())
    }

    pub async fn store_report(&self) -> Result<TokenStoreReport, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        // Nothing to protect without a file, and a report should not create one.
        let _flock = if self.store_path.exists() {
            Some(lock_oauth_store_file(&self.store_path)?)
        } else {
            None
        };
        Ok(self.store.report(&self.store_path))
    }

    /// Lets the OS ask for the keychain password if the keychain is locked. A running daemon can
    /// save its pending tokens again after this.
    pub async fn unlock_keychain_with_prompt(&self) -> Result<(), OAuthError> {
        match &self.store {
            TokenStore::File => Ok(()),
            TokenStore::Vault(vault) => vault.unlock_with_prompt(),
        }
    }

    /// Whether [`Self::unlock_with_prompt`] will take tokens over from another build or from the
    /// plaintext file, and therefore needs the daemon to be stopped.
    pub async fn takeover_pending(&self) -> Result<bool, OAuthError> {
        let TokenStore::Vault(vault) = &self.store else {
            return Ok(false);
        };
        let _file_guard = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        vault.takeover_pending(&self.store_path)
    }

    /// Lets the OS ask the user to unlock the keychain or approve this build. Only for commands
    /// that a person runs. The store lock is not held while the dialog is open. The daemon lock is,
    /// because a daemon of the previous build could otherwise refresh a token during the takeover.
    pub async fn unlock_with_prompt(&self) -> Result<TokenStoreReport, OAuthError> {
        if let TokenStore::Vault(vault) = &self.store {
            self.unlock_keychain_with_prompt().await?;
            if self.takeover_pending().await? {
                let stopped = vault.guard.acquire()?;
                let unapproved = {
                    let _file_guard = self.file_lock.lock().await;
                    let _flock = lock_oauth_store_file(&self.store_path)?;
                    vault.unapproved_account(&self.store_path)?
                };
                let approved = match unapproved {
                    Some(account) => {
                        let families = vault.read_with_prompt(&account)?;
                        Some((account, families))
                    }
                    None => None,
                };
                let _file_guard = self.file_lock.lock().await;
                let _flock = lock_oauth_store_file(&self.store_path)?;
                if let Some((account, families)) = approved {
                    vault.adopt(&self.store_path, &account, families, &stopped)?;
                }
                vault.load_with(&self.store_path, Some(&stopped))?;
            }
            self.ensure_ready().await?;
        }
        self.store_report().await
    }

    /// Tries again to save refreshed tokens whose commit failed. Returns whether all are saved.
    pub async fn save_pending_refreshes(&self) -> bool {
        let families: Vec<String> = self.uncommitted.lock().await.keys().cloned().collect();
        let mut all_saved = true;
        for family_id in families {
            let fam_lock = self.lock_for_family(&family_id).await;
            let _guard = fam_lock.lock().await;
            all_saved &= self.commit_pending_refresh(&family_id).await.is_ok();
        }
        all_saved
    }

    /// Refuses new refreshes, waits for those in flight and saves their tokens. Called by a daemon
    /// before it gives up its lock. Returns whether every token is saved.
    pub async fn stop_refreshing(&self) -> bool {
        self.stopping.store(true, Ordering::SeqCst);
        let locks: Vec<_> = self.family_locks.lock().await.values().cloned().collect();
        for lock in locks {
            let _finished = lock.lock().await;
        }
        self.save_pending_refreshes().await
    }

    async fn lock_for_family(&self, family_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.family_locks.lock().await;
        map.entry(family_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    async fn commit_record_with_check<F>(
        &self,
        mut record: OAuthFamilyRecord,
        check: F,
    ) -> Result<OAuthFamilyRecord, OAuthError>
    where
        F: FnOnce(Option<&OAuthFamilyRecord>) -> bool,
    {
        let _file_guard = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        let mut store = self.store.load(&self.store_path)?;
        let existing = store.families.get(&record.family_id);
        if !check(existing) {
            return Err(OAuthError::GenerationConflict);
        }
        let current_gen = existing.map(|r| r.generation);
        if record.account_label.is_none() {
            record.account_label = existing.and_then(|r| r.account_label.clone());
        }
        record.generation = current_gen.unwrap_or(0) + 1;
        record.updated_at = Utc::now();
        store
            .families
            .insert(record.family_id.clone(), record.clone());
        self.store.save(&self.store_path, &store)?;
        Ok(record)
    }

    /// Commits a record under interprocess `flock` using generation compare-and-swap.
    pub async fn commit_record(
        &self,
        record: OAuthFamilyRecord,
        expected_prev_generation: Option<u64>,
    ) -> Result<OAuthFamilyRecord, OAuthError> {
        self.commit_record_with_check(record, |existing| {
            let current_gen = existing.map(|r| r.generation);
            expected_prev_generation.is_none_or(|expected| current_gen == Some(expected))
        })
        .await
    }

    /// Commits a record under interprocess `flock` ONLY if the currently stored record
    /// still matches `expected_prev` (`None` requires the family to be absent).
    pub async fn commit_record_if_unchanged(
        &self,
        record: OAuthFamilyRecord,
        expected_prev: Option<&OAuthFamilyRecord>,
    ) -> Result<OAuthFamilyRecord, OAuthError> {
        self.commit_record_with_check(record, |existing| match (existing, expected_prev) {
            (None, None) => true,
            (Some(cur), Some(prev)) => {
                cur.generation == prev.generation
                    && cur.access_token == prev.access_token
                    && cur.refresh_token == prev.refresh_token
                    && cur.updated_at == prev.updated_at
            }
            _ => false,
        })
        .await
    }

    pub async fn get_record(&self, family_id: &str) -> Result<Option<OAuthFamilyRecord>, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        let store = self.store.load(&self.store_path)?;
        Ok(store.families.get(family_id).cloned())
    }

    pub async fn list_records(&self) -> Result<Vec<OAuthFamilyRecord>, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        let store = self.store.load(&self.store_path)?;
        Ok(store.families.into_values().collect())
    }

    /// Finds the unique stored family matching `(issuer, resource, identity_digest)`,
    /// excluding any `family_id` explicitly pinned by another server.
    /// Returns `Ok(None)` when zero candidates match, `Ok(Some(fid))` when unique,
    /// and `Err(OAuthError::AuthRequired)` when multiple ambiguous families match.
    pub async fn find_unique_family_excluding(
        &self,
        issuer: &str,
        resource: &str,
        identity_digest: &str,
        excluded_family_ids: &BTreeSet<String>,
    ) -> Result<Option<String>, OAuthError> {
        let records = self.list_records().await?;
        let matches: Vec<OAuthFamilyRecord> = records
            .into_iter()
            .filter(|r| {
                !excluded_family_ids.contains(&r.family_id)
                    && r.issuer.trim_end_matches('/') == issuer.trim_end_matches('/')
                    && r.resource.trim_end_matches('/') == resource.trim_end_matches('/')
                    && r.identity_digest == identity_digest
            })
            .collect();
        match matches.len() {
            0 => Ok(None),
            1 => Ok(Some(matches[0].family_id.clone())),
            n => Err(OAuthError::AuthRequired(format!(
                "ambiguous OAuth binding ({n} families matched {issuer}/{resource}); specify explicit client_id"
            ))),
        }
    }

    /// Finds the unique stored family matching `(issuer, resource, identity_digest)`.
    /// Fails closed if zero OR multiple ambiguous records match (prevents cross-account reuse!).
    pub async fn find_unique_family_for_binding(
        &self,
        issuer: &str,
        resource: &str,
        identity_digest: &str,
    ) -> Result<String, OAuthError> {
        self.find_unique_family_excluding(issuer, resource, identity_digest, &BTreeSet::new())
            .await?
            .ok_or_else(|| OAuthError::AuthRequired(format!("{issuer} ({resource})")))
    }

    /// Returns a fresh access token + all active/rotated secret strings that MUST be
    /// registered with `SecretScrubber`. Enforces exact `canonical_origin`, `issuer`,
    /// `resource`, and `identity_digest` before ever returning a token!
    pub async fn resolve_fresh_access_token(
        &self,
        family_id: &str,
        expected_canonical_origin: &str,
        expected_issuer: &str,
        expected_resource: &str,
        expected_identity_digest: &str,
    ) -> Result<(SecretString, Vec<SecretString>), OAuthError> {
        self.resolve_access_token(
            family_id,
            expected_canonical_origin,
            expected_issuer,
            expected_resource,
            expected_identity_digest,
            None,
        )
        .await
    }

    /// Same checks as [`Self::resolve_fresh_access_token`], for a caller whose upstream answered
    /// HTTP 401 to `rejected_access_token`. A stored token equal to the rejected one is refreshed
    /// even when it has not reached `expires_at`; a different stored token means another session
    /// already refreshed the family, so it is returned without a second refresh.
    pub async fn resolve_access_token_after_rejection(
        &self,
        family_id: &str,
        expected_canonical_origin: &str,
        expected_issuer: &str,
        expected_resource: &str,
        expected_identity_digest: &str,
        rejected_access_token: &SecretString,
    ) -> Result<(SecretString, Vec<SecretString>), OAuthError> {
        self.resolve_access_token(
            family_id,
            expected_canonical_origin,
            expected_issuer,
            expected_resource,
            expected_identity_digest,
            Some(rejected_access_token),
        )
        .await
    }

    async fn resolve_access_token(
        &self,
        family_id: &str,
        expected_canonical_origin: &str,
        expected_issuer: &str,
        expected_resource: &str,
        expected_identity_digest: &str,
        rejected_access_token: Option<&SecretString>,
    ) -> Result<(SecretString, Vec<SecretString>), OAuthError> {
        let fam_lock = self.lock_for_family(family_id).await;
        let _guard = fam_lock.lock().await;
        self.commit_pending_refresh(family_id).await?;

        let Some(rec) = self.get_record(family_id).await? else {
            return Err(OAuthError::AuthRequired(family_id.to_string()));
        };

        // Strict destination, issuer, resource, AND identity binding checks!
        if parse_canonical_origin(&rec.canonical_origin).ok()
            != parse_canonical_origin(expected_canonical_origin).ok()
        {
            return Err(OAuthError::InvalidBinding(format!(
                "stored token origin '{}' does not match approved destination '{}'",
                rec.canonical_origin, expected_canonical_origin
            )));
        }
        if rec.issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
            return Err(OAuthError::IssuerMismatch {
                expected: expected_issuer.to_string(),
                actual: rec.issuer.clone(),
            });
        }
        if rec.resource.trim_end_matches('/') != expected_resource.trim_end_matches('/') {
            return Err(OAuthError::InvalidBinding(format!(
                "stored token resource '{}' does not match pinned resource '{}'",
                rec.resource, expected_resource
            )));
        }
        if rec.identity_digest != expected_identity_digest {
            return Err(OAuthError::IdentityMismatch(
                "stored token identity_digest does not match server's expected_identity".into(),
            ));
        }

        let rejected = rejected_access_token.is_some_and(|t| t.expose() == rec.access_token);
        if rec.is_access_token_fresh() && !rejected {
            let mut secrets = vec![SecretString::new(rec.access_token.clone())];
            if let Some(rt) = &rec.refresh_token {
                secrets.push(SecretString::new(rt.clone()));
            }
            return Ok((SecretString::new(rec.access_token), secrets));
        }

        let Some(refresh_token) = rec.refresh_token.clone() else {
            return Err(OAuthError::AuthRequired(family_id.to_string()));
        };

        if self.stopping.load(Ordering::SeqCst) {
            return Err(OAuthError::StoreUnavailable(
                "the mcpgear daemon is stopping. Retry the call".into(),
            ));
        }

        let replaces = rec.clone();
        let mut secrets_to_scrub = vec![
            SecretString::new(rec.access_token.clone()),
            SecretString::new(refresh_token.clone()),
        ];

        parse_canonical_origin(&rec.token_endpoint).map_err(OAuthError::InvalidBinding)?;
        let resp = self
            .http
            .post(&rec.token_endpoint)
            .form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token.as_str()),
                ("client_id", rec.client_id.as_str()),
                ("resource", rec.resource.as_str()),
            ])
            .send()
            .await
            .map_err(|e| OAuthError::RefreshFailed(e.to_string()))?;

        let status = resp.status();
        let body = read_bounded_text(resp).await?;
        if !status.is_success() {
            return Err(OAuthError::RefreshFailed(format!(
                "HTTP {}: {}",
                status.as_u16(),
                truncate_diag(&body)
            )));
        }

        let tok: TokenResponse = serde_json::from_str(&body)
            .map_err(|e| OAuthError::RefreshFailed(format!("invalid token JSON: {e}")))?;
        let new_expires = tok
            .expires_in
            .map(|secs| Utc::now() + Duration::seconds(secs as i64));
        let new_refresh = tok.refresh_token.or(Some(refresh_token));
        secrets_to_scrub.push(SecretString::new(tok.access_token.clone()));
        if let Some(rt) = &new_refresh {
            secrets_to_scrub.push(SecretString::new(rt.clone()));
        }

        let mut updated = rec;
        updated.access_token = tok.access_token.clone();
        updated.refresh_token = new_refresh;
        updated.expires_at = new_expires;
        let refreshed = RefreshedRecord {
            record: updated,
            replaces,
        };
        self.uncommitted
            .lock()
            .await
            .insert(family_id.to_string(), refreshed.clone());
        match self.commit_refresh(refreshed).await {
            Err(e) if !matches!(e, OAuthError::GenerationConflict) => return Err(e),
            done => {
                self.uncommitted.lock().await.remove(family_id);
                done?;
            }
        }

        Ok((SecretString::new(tok.access_token), secrets_to_scrub))
    }

    /// Compares the whole replaced record, because a new login after a revocation starts at the same
    /// generation again.
    async fn commit_refresh(&self, refreshed: RefreshedRecord) -> Result<(), OAuthError> {
        self.commit_record_if_unchanged(refreshed.record, Some(&refreshed.replaces))
            .await
            .map(|_| ())
    }

    /// Saves a refresh result whose commit failed earlier, before anything reads the stored (spent)
    /// refresh token. A conflict means a login or a removal has replaced the record since. The
    /// caller holds the family lock.
    async fn commit_pending_refresh(&self, family_id: &str) -> Result<(), OAuthError> {
        let pending = self.uncommitted.lock().await.get(family_id).cloned();
        let Some(refreshed) = pending else {
            return Ok(());
        };
        match self.commit_refresh(refreshed).await {
            Ok(()) | Err(OAuthError::GenerationConflict) => {
                self.uncommitted.lock().await.remove(family_id);
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    pub async fn best_effort_revoke_record(&self, r: &OAuthFamilyRecord) {
        if let Some(rev_ep) = &r.revocation_endpoint
            && parse_canonical_origin(rev_ep).is_ok()
        {
            let token_to_revoke = r.refresh_token.as_deref().unwrap_or(&r.access_token);
            let _ = self
                .http
                .post(rev_ep)
                .form(&[
                    ("token", token_to_revoke),
                    ("client_id", r.client_id.as_str()),
                ])
                .send()
                .await;
        }
    }

    /// Durably deletes an exact refresh-token family record under locks without performing network I/O.
    pub async fn delete_family_record(
        &self,
        family_id: &str,
    ) -> Result<Option<OAuthFamilyRecord>, OAuthError> {
        let fam_lock = self.lock_for_family(family_id).await;
        let _guard = fam_lock.lock().await;

        let _fg = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        let mut store = self.store.load(&self.store_path)?;
        let removed = store.families.remove(family_id);
        if removed.is_some() {
            self.store.save(&self.store_path, &store)?;
        }
        Ok(removed)
    }

    /// Revokes (best-effort RFC 7009) and durably deletes an exact refresh-token family record.
    pub async fn revoke_and_delete(&self, family_id: &str) -> Result<bool, OAuthError> {
        if let Some(r) = self.delete_family_record(family_id).await? {
            self.best_effort_revoke_record(&r).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Atomically checks under `file_lock` + interprocess `flock` that at most ONE non-excluded
    /// family matches `(issuer, resource, identity_digest)`, removes & persists it if unique
    /// (without network I/O), and fails closed with `OAuthError::AuthRequired` if multiple match.
    pub async fn delete_unique_family_excluding(
        &self,
        issuer: &str,
        resource: &str,
        identity_digest: &str,
        excluded_family_ids: &BTreeSet<String>,
    ) -> Result<Option<OAuthFamilyRecord>, OAuthError> {
        let _fg = self.file_lock.lock().await;
        let _flock = lock_oauth_store_file(&self.store_path)?;
        let mut store = self.store.load(&self.store_path)?;
        let matching_ids: Vec<String> = store
            .families
            .values()
            .filter(|r| {
                !excluded_family_ids.contains(&r.family_id)
                    && r.issuer.trim_end_matches('/') == issuer.trim_end_matches('/')
                    && r.resource.trim_end_matches('/') == resource.trim_end_matches('/')
                    && r.identity_digest == identity_digest
            })
            .map(|r| r.family_id.clone())
            .collect();
        match matching_ids.len() {
            0 => Ok(None),
            1 => {
                let removed = store.families.remove(&matching_ids[0]);
                if removed.is_some() {
                    self.store.save(&self.store_path, &store)?;
                }
                Ok(removed)
            }
            n => Err(OAuthError::AuthRequired(format!(
                "ambiguous OAuth binding ({n} families matched {issuer}/{resource}); specify explicit client_id"
            ))),
        }
    }

    /// Atomically checks uniqueness and deletes under lock, then invokes best-effort RFC 7009
    /// revocation only after releasing the file locks.
    pub async fn revoke_unique_family_excluding(
        &self,
        issuer: &str,
        resource: &str,
        identity_digest: &str,
        excluded_family_ids: &BTreeSet<String>,
    ) -> Result<bool, OAuthError> {
        if let Some(r) = self
            .delete_unique_family_excluding(issuer, resource, identity_digest, excluded_family_ids)
            .await?
        {
            self.best_effort_revoke_record(&r).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Atomically revokes and deletes `expected.family_id` ONLY if the stored record under lock
    /// still matches `expected` (`generation`, `access_token`, `refresh_token`, `updated_at`),
    /// so rolling back a failed `add` never deletes a concurrent winner's token.
    pub async fn revoke_and_delete_if_matches(
        &self,
        expected: &OAuthFamilyRecord,
    ) -> Result<bool, OAuthError> {
        let fam_lock = self.lock_for_family(&expected.family_id).await;
        let _guard = fam_lock.lock().await;

        let rec = {
            let _fg = self.file_lock.lock().await;
            let _flock = lock_oauth_store_file(&self.store_path)?;
            let mut store = self.store.load(&self.store_path)?;
            let matches = store.families.get(&expected.family_id).is_some_and(|cur| {
                cur.generation == expected.generation
                    && cur.access_token == expected.access_token
                    && cur.refresh_token == expected.refresh_token
                    && cur.updated_at == expected.updated_at
            });
            if matches {
                let removed = store.families.remove(&expected.family_id);
                if removed.is_some() {
                    self.store.save(&self.store_path, &store)?;
                }
                removed
            } else {
                None
            }
        };

        if let Some(r) = rec {
            self.best_effort_revoke_record(&r).await;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Computes the exact `family_id`s explicitly pinned via static `client_id` or `cimd_url`
/// by every OTHER configured OAuth2 server (`other_id != exclude_server`).
/// Used by both daemon lookup and CLI revocation so unpinned DCR servers never borrow
/// or delete a sibling server's pinned OAuth family.
pub fn collect_other_pinned_oauth_families(
    exclude_server: &str,
    machine: &MachineConfig,
    catalog: &CatalogConfig,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for (other_id, other_spec) in &catalog.servers {
        if other_id == exclude_server {
            continue;
        }
        let AuthSpec::Oauth2 {
            client_id,
            cimd_url,
            ..
        } = &other_spec.auth
        else {
            continue;
        };
        let Some(other_binding) = machine.bindings.get(other_id) else {
            continue;
        };
        let (Some(other_issuer), Some(other_identity)) = (
            other_binding.issuer.as_deref(),
            other_binding.expected_identity.as_ref(),
        ) else {
            continue;
        };
        let other_url = match &other_spec.transport {
            TransportSpec::Http { url, .. } => Some(url.as_str()),
            TransportSpec::Stdio { .. } | TransportSpec::Gateway { .. } => None,
        };
        let Some(other_resource) = other_binding
            .resource
            .as_deref()
            .or(other_url)
            .or(other_binding.canonical_origin.as_deref())
        else {
            continue;
        };
        if let Some(raw_cid) = client_id.as_deref()
            && let Ok(cid) = validate_oauth_client_id(raw_cid)
        {
            out.insert(compute_family_id(
                other_issuer,
                other_resource,
                &cid,
                Some(other_identity),
            ));
        }
        if let Some(raw_cimd) = cimd_url.as_deref()
            && let Ok(cimd) = validate_cimd_url(raw_cimd)
        {
            out.insert(compute_family_id(
                other_issuer,
                other_resource,
                &cimd,
                Some(other_identity),
            ));
        }
    }
    out
}

#[derive(Debug, Clone, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeviceAuthResponse {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    #[serde(default = "default_device_interval")]
    pub interval: u64,
}

fn default_device_interval() -> u64 {
    5
}

const MCPGEAR_USER_AGENT: &str = concat!("mcpgear/", env!("CARGO_PKG_VERSION"));

pub fn build_oauth_http_client() -> Result<reqwest::Client, OAuthError> {
    reqwest::Client::builder()
        .user_agent(MCPGEAR_USER_AGENT)
        .timeout(std::time::Duration::from_secs(OAUTH_HTTP_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| OAuthError::DiscoveryFailed(e.to_string()))
}

async fn read_bounded_text(mut resp: reqwest::Response) -> Result<String, OAuthError> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| OAuthError::DiscoveryFailed(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_OAUTH_BODY_BYTES {
            return Err(OAuthError::DiscoveryFailed(format!(
                "OAuth metadata response exceeded {MAX_OAUTH_BODY_BYTES} byte limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn truncate_diag(s: &str) -> String {
    let clean: String = s.chars().take(240).collect();
    clean.replace(['\n', '\r'], " ")
}

/// Discovers RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata,
/// validating PRM `resource`, exact `issuer` match, and PKCE `S256` support.
pub async fn discover_oauth_metadata(
    http: &reqwest::Client,
    resource_url: &str,
    expected_issuer: &str,
) -> Result<(Option<ProtectedResourceMetadata>, AuthServerMetadata), OAuthError> {
    let mut prm: Option<ProtectedResourceMetadata> = None;
    for url in protected_resource_metadata_urls(resource_url)? {
        if let Ok(resp) = http.get(&url).send().await
            && resp.status().is_success()
            && let Ok(body) = read_bounded_text(resp).await
            && let Ok(parsed) = serde_json::from_str::<ProtectedResourceMetadata>(&body)
        {
            if parsed.resource.trim_end_matches('/') != resource_url.trim_end_matches('/') {
                return Err(OAuthError::DiscoveryFailed(format!(
                    "RFC 9728 resource '{}' does not match expected '{resource_url}'",
                    parsed.resource
                )));
            }
            prm = Some(parsed);
            break;
        }
    }

    if let Some(ref p) = prm
        && !p.authorization_servers.is_empty()
        && !p
            .authorization_servers
            .iter()
            .any(|s| s.trim_end_matches('/') == expected_issuer.trim_end_matches('/'))
    {
        return Err(OAuthError::IssuerMismatch {
            expected: expected_issuer.to_string(),
            actual: p.authorization_servers.join(", "),
        });
    }

    for url in auth_server_metadata_urls(expected_issuer)? {
        if let Ok(resp) = http.get(&url).send().await
            && resp.status().is_success()
            && let Ok(body) = read_bounded_text(resp).await
            && let Ok(as_meta) = serde_json::from_str::<AuthServerMetadata>(&body)
        {
            if as_meta.issuer != expected_issuer {
                return Err(OAuthError::IssuerMismatch {
                    expected: expected_issuer.to_string(),
                    actual: as_meta.issuer,
                });
            }
            if !as_meta.code_challenge_methods_supported.is_empty()
                && !as_meta
                    .code_challenge_methods_supported
                    .iter()
                    .any(|m| m == "S256")
            {
                return Err(OAuthError::DiscoveryFailed(
                    "authorization server does not advertise PKCE S256 support".into(),
                ));
            }
            parse_canonical_origin(&as_meta.authorization_endpoint)
                .map_err(OAuthError::DiscoveryFailed)?;
            parse_canonical_origin(&as_meta.token_endpoint)
                .map_err(OAuthError::DiscoveryFailed)?;
            return Ok((prm, as_meta));
        }
    }

    Err(OAuthError::DiscoveryFailed(format!(
        "could not discover RFC 8414 metadata for issuer '{expected_issuer}'"
    )))
}

/// Public read-only OAuth 2.1 discovery report returned by `mcpgear auth discover <url>`.
/// Sends ZERO credentials and mutates ZERO files; helps operators pin `--oauth-issuer` safely.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthDiscoveryReport {
    pub resource_url: String,
    pub prm_found: bool,
    #[serde(default)]
    pub http_401_observed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prm_resource: Option<String>,
    pub authorization_servers: Vec<String>,
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub as_scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub grant_types_supported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    /// `Some(true)` ONLY when the AS explicitly advertises `"S256"` in `code_challenge_methods_supported`;
    /// `Some(false)` when non-empty without `"S256"`; `None` when omitted/empty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pkce_s256_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cimd_supported: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

const MAX_DISCOVERY_CANDIDATES: usize = 3;
const DISCOVERY_OVERALL_TIMEOUT_SECS: u64 = 20;
const DISCOVERY_PER_REQ_TIMEOUT_SECS: u64 = 8;

fn is_loopback_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost" || h == "127.0.0.1" || h == "[::1]" || h == "::1"
}

fn is_private_or_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // CGNAT 100.64.0.0/10
                || o[0] >= 240
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private_or_local_ip(std::net::IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Strips ANSI/OSC escapes and ASCII/Unicode control characters from remote metadata strings.
pub fn sanitize_remote_display(raw: &str) -> String {
    let no_ansi = strip_ansi_osc(raw);
    no_ansi
        .chars()
        .filter(|c| !c.is_control())
        .take(512)
        .collect()
}

fn validate_strict_discovery_url(raw: &str, label: &str) -> Result<(String, String, u16), String> {
    if !is_safe_oauth_url_chars(raw) {
        return Err(format!("{label} contains disallowed characters"));
    }
    let parsed = Url::parse(raw).map_err(|_| format!("invalid {label} URL syntax"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{label} URL must not contain userinfo"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!("{label} URL must not contain query string or fragment"));
    }
    parse_canonical_origin(raw)
}

async fn build_pinned_discovery_client(
    url: &str,
    allow_loopback: bool,
) -> Result<reqwest::Client, String> {
    let (_scheme, host, port) = validate_strict_discovery_url(url, "discovery target")?;
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if is_loopback_host(&host) {
        if !allow_loopback {
            return Err("refused loopback discovery target from non-loopback resource".into());
        }
        return reqwest::Client::builder()
            .user_agent(MCPGEAR_USER_AGENT)
            .timeout(std::time::Duration::from_secs(DISCOVERY_PER_REQ_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| e.to_string());
    }
    // Check IP literals directly before DNS lookup
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>()
        && is_private_or_local_ip(ip)
    {
        return Err("refused private/local IP discovery target".into());
    }
    let resolved: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((host_unbracketed, port))
            .await
            .map_err(|e| format!("DNS resolution failed for discovery host: {e}"))?
            .collect();
    if resolved.is_empty() {
        return Err("DNS resolution returned no addresses".into());
    }
    for addr in &resolved {
        if is_private_or_local_ip(addr.ip()) {
            return Err("refused discovery host resolving to private/local/loopback IP".into());
        }
    }
    reqwest::Client::builder()
        .user_agent(MCPGEAR_USER_AGENT)
        .timeout(std::time::Duration::from_secs(DISCOVERY_PER_REQ_TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host_unbracketed, &resolved)
        .build()
        .map_err(|e| e.to_string())
}

fn extract_www_authenticate_resource_metadata(header_val: &str) -> Option<String> {
    // Parse `resource_metadata="..."` parameter from WWW-Authenticate header (case-insensitive key)
    let lower = header_val.to_ascii_lowercase();
    let idx = lower.find("resource_metadata=")?;
    let rest = &header_val[idx + "resource_metadata=".len()..];
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        Some(after_quote[..end].to_string())
    } else {
        let token = rest
            .split([',', ' ', '\t'])
            .next()
            .unwrap_or("")
            .trim();
        if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        }
    }
}

/// Read-only RFC 9728 + RFC 8414 probe for an MCP HTTP server URL.
/// Rejects userinfo/query/fragment, shell-unsafe characters, private/local SSRF targets,
/// and mismatched metadata identifiers; follows NO redirects and enforces an overall deadline.
pub async fn probe_oauth_discovery(
    _http: &reqwest::Client,
    resource_url: &str,
) -> Result<OAuthDiscoveryReport, OAuthError> {
    tokio::time::timeout(
        std::time::Duration::from_secs(DISCOVERY_OVERALL_TIMEOUT_SECS),
        probe_oauth_discovery_inner(resource_url),
    )
    .await
    .map_err(|_| {
        OAuthError::DiscoveryFailed(format!(
            "OAuth discovery timed out after {DISCOVERY_OVERALL_TIMEOUT_SECS}s"
        ))
    })?
}

async fn probe_oauth_discovery_inner(
    resource_url: &str,
) -> Result<OAuthDiscoveryReport, OAuthError> {
    let (scheme, host, port) =
        validate_strict_discovery_url(resource_url, "resource").map_err(OAuthError::DiscoveryFailed)?;
    let allow_loopback = is_loopback_host(&host);
    let default_port = (scheme == "https" && port == 443) || (scheme == "http" && port == 80);
    let origin = if default_port {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    };

    let resource_client = build_pinned_discovery_client(resource_url, allow_loopback)
        .await
        .map_err(OAuthError::DiscoveryFailed)?;

    let mut warnings = Vec::new();
    let mut prm: Option<ProtectedResourceMetadata> = None;
    let mut http_401_observed = false;
    let mut had_transport_error = false;

    // 1. Try RFC 9728 well-known URLs (path-bearing expects exact resource_url; root accepts resource_url or origin)
    let prm_urls = protected_resource_metadata_urls(resource_url)?;
    let mut candidate_prm_urls: Vec<(String, bool)> = prm_urls
        .into_iter()
        .map(|u| {
            let is_root = u.ends_with("/.well-known/oauth-protected-resource");
            (u, is_root)
        })
        .collect();

    // 2. Also probe unauthenticated GET on resource_url for RFC 9728 WWW-Authenticate resource_metadata="..."
    match resource_client.get(resource_url).send().await {
        Ok(resp) if resp.status() == reqwest::StatusCode::UNAUTHORIZED => {
            http_401_observed = true;
            for hval in resp.headers().get_all(reqwest::header::WWW_AUTHENTICATE) {
                if let Ok(hstr) = hval.to_str()
                    && let Some(rm_url) = extract_www_authenticate_resource_metadata(hstr)
                {
                    if validate_strict_discovery_url(&rm_url, "WWW-Authenticate resource_metadata")
                        .is_ok()
                    {
                        // Prepend server-advertised PRM URL first per MCP Authorization spec
                        candidate_prm_urls.insert(0, (rm_url, false));
                    } else {
                        warnings.push(
                            "ignored invalid WWW-Authenticate resource_metadata URL".into(),
                        );
                    }
                }
            }
        }
        Ok(_) => {}
        Err(e) => {
            had_transport_error = true;
            warnings.push(format!("resource endpoint unreachable ({})", truncate_diag(&e.to_string())));
        }
    }

    for (url, is_root_fallback) in candidate_prm_urls {
        let Ok(client) = build_pinned_discovery_client(&url, allow_loopback).await else {
            warnings.push(format!(
                "skipped PRM URL '{}' blocked by destination policy",
                sanitize_remote_display(&url)
            ));
            continue;
        };
        match client.get(&url).send().await {
            Ok(resp) => {
                if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                    http_401_observed = true;
                }
                if resp.status().is_success()
                    && let Ok(body) = read_bounded_text(resp).await
                    && let Ok(meta) = serde_json::from_str::<ProtectedResourceMetadata>(&body)
                {
                    if validate_strict_discovery_url(&meta.resource, "PRM resource").is_err() {
                        warnings.push("discarded PRM with invalid or unsafe resource identifier".into());
                        continue;
                    }
                    let exact_match = meta.resource == resource_url;
                    let root_origin_match = is_root_fallback
                        && (meta.resource == origin || meta.resource == format!("{origin}/"))
                        && url_matches_resource(resource_url, &meta.resource);
                    if !exact_match && !root_origin_match {
                        warnings.push(format!(
                            "discarded PRM whose resource '{}' did not match requested URL '{}'",
                            sanitize_remote_display(&meta.resource),
                            sanitize_remote_display(resource_url)
                        ));
                        continue;
                    }
                    prm = Some(meta);
                    break;
                }
            }
            Err(_) => {
                had_transport_error = true;
            }
        }
    }

    let mut auth_servers: Vec<String> = Vec::new();
    let mut seen_as = std::collections::BTreeSet::new();
    let mut scopes_supported = Vec::new();
    let mut prm_resource = None;
    if let Some(ref p) = prm {
        prm_resource = Some(p.resource.clone());
        for raw_scope in p.scopes_supported.iter().take(64) {
            if is_valid_oauth_scope_token(raw_scope) {
                scopes_supported.push(raw_scope.clone());
            } else {
                warnings.push(format!(
                    "discarded invalid PRM scope token '{}'",
                    sanitize_remote_display(raw_scope)
                ));
            }
        }
        for s in &p.authorization_servers {
            if !seen_as.insert(s.clone()) {
                continue;
            }
            if validate_strict_discovery_url(s, "authorization_server").is_err() {
                warnings.push(format!(
                    "ignored authorization_server '{}' failing strict URL/origin validation",
                    sanitize_remote_display(s)
                ));
                continue;
            }
            if auth_servers.len() >= MAX_DISCOVERY_CANDIDATES {
                warnings.push(format!(
                    "truncated authorization_servers probe list to {MAX_DISCOVERY_CANDIDATES} candidates"
                ));
                break;
            }
            auth_servers.push(s.clone());
        }
    }

    let candidate_issuers: Vec<String> = if auth_servers.is_empty() {
        vec![origin]
    } else {
        auth_servers.clone()
    };

    let mut primary_meta: Option<AuthServerMetadata> = None;
    'outer: for candidate in candidate_issuers.iter().take(MAX_DISCOVERY_CANDIDATES) {
        let Ok(client) = build_pinned_discovery_client(candidate, allow_loopback).await else {
            warnings.push(format!(
                "skipped authorization_server '{}' blocked by private/loopback destination policy",
                sanitize_remote_display(candidate)
            ));
            continue;
        };
        let Ok(urls) = auth_server_metadata_urls(candidate) else {
            continue;
        };
        for url in urls {
            match client.get(&url).send().await {
                Ok(resp) => {
                    if resp.status().is_success()
                        && let Ok(body) = read_bounded_text(resp).await
                        && let Ok(as_meta) = serde_json::from_str::<AuthServerMetadata>(&body)
                    {
                        if validate_strict_discovery_url(&as_meta.issuer, "AS issuer").is_err() {
                            warnings.push("discarded AS metadata with invalid/unsafe issuer URL".into());
                            continue;
                        }
                        if as_meta.issuer != *candidate {
                            warnings.push(format!(
                                "discarded AS metadata whose issuer '{}' did not exactly match candidate '{}'",
                                sanitize_remote_display(&as_meta.issuer),
                                sanitize_remote_display(candidate)
                            ));
                            continue;
                        }
                        if validate_strict_discovery_url(
                            &as_meta.authorization_endpoint,
                            "authorization_endpoint",
                        )
                        .is_err()
                            || validate_strict_discovery_url(&as_meta.token_endpoint, "token_endpoint")
                                .is_err()
                        {
                            warnings.push(format!(
                                "discarded AS metadata for '{}' with invalid/unsafe endpoints",
                                sanitize_remote_display(&as_meta.issuer)
                            ));
                            continue;
                        }
                        primary_meta = Some(as_meta);
                        break 'outer;
                    }
                }
                Err(_) => {
                    had_transport_error = true;
                }
            }
        }
    }

    if prm.is_none() && primary_meta.is_none() {
        if !http_401_observed && !had_transport_error && warnings.is_empty() {
            return Err(OAuthError::NoMetadataAdvertised);
        }
        let mut detail = if http_401_observed {
            "resource returned HTTP 401 Unauthorized without valid OAuth 2.1 metadata".to_string()
        } else if had_transport_error {
            "OAuth discovery transport/network probe failed".to_string()
        } else {
            "no valid RFC 9728 Protected Resource Metadata or RFC 8414 Authorization Server Metadata found".to_string()
        };
        if !warnings.is_empty() {
            detail.push_str(&format!(" ({})", warnings.join("; ")));
        }
        return Err(OAuthError::DiscoveryFailed(detail));
    }

    let pkce_s256_supported = primary_meta.as_ref().and_then(|m| {
        if m.code_challenge_methods_supported.is_empty() {
            None
        } else {
            Some(m.code_challenge_methods_supported.iter().any(|s| s == "S256"))
        }
    });
    if primary_meta.is_some() && pkce_s256_supported == Some(false) {
        warnings.push("authorization server does not advertise PKCE S256 support".into());
    }

    let registration_endpoint = primary_meta.as_ref().and_then(|m| {
        m.registration_endpoint
            .as_deref()
            .filter(|ep| validate_strict_discovery_url(ep, "registration_endpoint").is_ok())
            .map(ToString::to_string)
    });

    let mut as_scopes_supported = Vec::new();
    let mut grant_types_supported = Vec::new();
    if let Some(m) = primary_meta.as_ref() {
        for raw_scope in m.scopes_supported.iter().take(64) {
            if is_valid_oauth_scope_token(raw_scope) {
                as_scopes_supported.push(raw_scope.clone());
            } else {
                warnings.push(format!(
                    "discarded invalid AS scope token '{}'",
                    sanitize_remote_display(raw_scope)
                ));
            }
        }
        for raw_gt in m.grant_types_supported.as_deref().unwrap_or(&[]).iter().take(16) {
            if is_valid_oauth_scope_token(raw_gt) {
                grant_types_supported.push(raw_gt.clone());
            } else {
                warnings.push(format!(
                    "discarded invalid AS grant_type token '{}'",
                    sanitize_remote_display(raw_gt)
                ));
            }
        }
    }

    Ok(OAuthDiscoveryReport {
        resource_url: resource_url.to_string(),
        prm_found: prm.is_some(),
        http_401_observed,
        prm_resource,
        authorization_servers: auth_servers,
        scopes_supported,
        as_scopes_supported,
        grant_types_supported,
        primary_issuer: primary_meta.as_ref().map(|m| m.issuer.clone()),
        authorization_endpoint: primary_meta
            .as_ref()
            .map(|m| m.authorization_endpoint.clone()),
        token_endpoint: primary_meta.as_ref().map(|m| m.token_endpoint.clone()),
        registration_endpoint,
        pkce_s256_supported,
        cimd_supported: primary_meta
            .as_ref()
            .and_then(|m| m.client_id_metadata_document_supported),
        warnings,
    })
}

/// Resolves client_id via StaticClient, CIMD HTTPS URL (requiring AS support), or RFC 7591 DCR.
pub async fn resolve_client_id(
    http: &reqwest::Client,
    as_meta: &AuthServerMetadata,
    quirk: Option<&OAuthProviderQuirk>,
    configured_client_id: Option<&str>,
    cimd_url: Option<&str>,
    redirect_uri: &str,
) -> Result<String, OAuthError> {
    if configured_client_id.is_some() && cimd_url.is_some() {
        return Err(OAuthError::RegistrationFailed(
            "OAuth2 auth cannot specify both client_id and cimd_url".into(),
        ));
    }
    if let Some(raw_cid) = configured_client_id {
        return validate_oauth_client_id(raw_cid).map_err(OAuthError::RegistrationFailed);
    }
    let mode = quirk
        .map(|q| q.registration)
        .unwrap_or(RegistrationMode::CimdOrDcr);

    if let Some(raw_cimd) = cimd_url {
        let validated_cimd =
            validate_cimd_url(raw_cimd).map_err(OAuthError::RegistrationFailed)?;
        if as_meta.client_id_metadata_document_supported == Some(true) {
            return Ok(validated_cimd);
        }
        return Err(OAuthError::RegistrationFailed(
            "authorization server does not advertise client_id_metadata_document_supported=true; omit --oauth-cimd-url to use DCR or pass --oauth-client-id <id>"
                .into(),
        ));
    }

    if matches!(mode, RegistrationMode::Dcr | RegistrationMode::CimdOrDcr)
        && let Some(reg_ep) = &as_meta.registration_endpoint
    {
        parse_canonical_origin(reg_ep).map_err(OAuthError::RegistrationFailed)?;
        let public_auth_supported = as_meta
            .token_endpoint_auth_methods_supported
            .as_deref()
            .is_some_and(|methods| methods.iter().any(|m| m == "none"));
        if !public_auth_supported {
            return Err(OAuthError::RegistrationFailed(
                "authorization server does not advertise public client auth method 'none' (RFC 8414 default is 'client_secret_basic')"
                    .into(),
            ));
        }
        let grant_types: Vec<&str> = match as_meta.grant_types_supported.as_deref() {
            // RFC 8414 §2 defaults omitted grant_types_supported to ["authorization_code", "implicit"] (no refresh_token).
            None => vec!["authorization_code"],
            Some(list) => {
                if !list.iter().any(|g| g == "authorization_code") {
                    return Err(OAuthError::RegistrationFailed(
                        "authorization server does not advertise 'authorization_code' in grant_types_supported"
                            .into(),
                    ));
                }
                let mut gt = vec!["authorization_code"];
                if list.iter().any(|g| g == "refresh_token") {
                    gt.push("refresh_token");
                }
                gt
            }
        };

        let payload = serde_json::json!({
            "client_name": "mcpgear",
            "redirect_uris": [redirect_uri],
            "grant_types": grant_types,
            "response_types": ["code"],
            "token_endpoint_auth_method": "none"
        });
        let resp = http
            .post(reg_ep)
            .json(&payload)
            .send()
            .await
            .map_err(|e| OAuthError::RegistrationFailed(e.to_string()))?;
        let status = resp.status();
        let body = read_bounded_text(resp).await?;
        if !status.is_success() {
            let hint = if as_meta.client_id_metadata_document_supported == Some(true)
                && cimd_url.is_none()
            {
                "; retry with --oauth-cimd-url <https-url> or --oauth-client-id <id>"
            } else {
                "; retry with --oauth-client-id <id>"
            };
            return Err(OAuthError::RegistrationFailed(format!(
                "DCR HTTP {}: {}{hint}",
                status.as_u16(),
                truncate_diag(&body)
            )));
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|e| OAuthError::RegistrationFailed(e.to_string()))?;
        match val.get("token_endpoint_auth_method") {
            Some(Value::String(method)) if method == "none" => {}
            Some(Value::String(method)) => {
                return Err(OAuthError::RegistrationFailed(format!(
                    "DCR server assigned unsupported token_endpoint_auth_method '{method}' (expected 'none')"
                )));
            }
            Some(_) => {
                return Err(OAuthError::RegistrationFailed(
                    "DCR server returned non-string token_endpoint_auth_method (expected 'none')"
                        .into(),
                ));
            }
            None => {
                return Err(OAuthError::RegistrationFailed(
                    "DCR server response omitted token_endpoint_auth_method (RFC 7591 defaults to client_secret_basic; expected 'none')"
                        .into(),
                ));
            }
        }
        if val.get("client_secret").is_some() {
            return Err(OAuthError::RegistrationFailed(
                "DCR server returned client_secret field for a public PKCE client".into(),
            ));
        }
        if let Some(gt_val) = val.get("grant_types") {
            let Some(arr) = gt_val.as_array() else {
                return Err(OAuthError::RegistrationFailed(
                    "DCR server returned non-array grant_types".into(),
                ));
            };
            if !arr.iter().all(|v| v.as_str().is_some()) {
                return Err(OAuthError::RegistrationFailed(
                    "DCR server returned non-string entry in grant_types".into(),
                ));
            }
            if !arr.iter().any(|v| v.as_str() == Some("authorization_code")) {
                return Err(OAuthError::RegistrationFailed(
                    "DCR server response omitted 'authorization_code' from grant_types".into(),
                ));
            }
        }
        let raw_cid = val.get("client_id").and_then(|v| v.as_str()).ok_or_else(|| {
            OAuthError::RegistrationFailed("DCR response missing 'client_id' field".into())
        })?;
        return validate_oauth_client_id(raw_cid).map_err(OAuthError::RegistrationFailed);
    }

    Err(OAuthError::RegistrationFailed(
        "no static client_id, supported CIMD URL, or working DCR registration_endpoint available"
            .into(),
    ))
}

/// Decodes JWT payload claims and validates `iss`, `aud`, and `exp` against the
/// pinned issuer and client_id before allowing identity claims to be trusted.
pub fn decode_and_validate_id_token_claims(
    jwt: &str,
    expected_issuer: &str,
    expected_client_id: &str,
) -> Result<Value, OAuthError> {
    let mut parts = jwt.split('.');
    let _header = parts
        .next()
        .ok_or_else(|| OAuthError::IdentityMismatch("malformed JWT id_token".into()))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| OAuthError::IdentityMismatch("malformed JWT id_token".into()))?;
    let _sig = parts
        .next()
        .ok_or_else(|| OAuthError::IdentityMismatch("malformed JWT id_token".into()))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|_| OAuthError::IdentityMismatch("invalid base64url JWT payload".into()))?;
    let claims: Value = serde_json::from_slice(&bytes)
        .map_err(|_| OAuthError::IdentityMismatch("invalid JSON JWT payload".into()))?;

    let iss = claims
        .get("iss")
        .and_then(Value::as_str)
        .ok_or_else(|| OAuthError::IdentityMismatch("id_token missing 'iss' claim".into()))?;
    if iss.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(OAuthError::IdentityMismatch(format!(
            "id_token iss '{iss}' != expected '{expected_issuer}'"
        )));
    }

    let aud_ok = match claims.get("aud") {
        Some(Value::String(s)) => s == expected_client_id,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(expected_client_id)),
        _ => false,
    };
    if !aud_ok {
        return Err(OAuthError::IdentityMismatch(format!(
            "id_token aud does not match client_id '{expected_client_id}'"
        )));
    }

    let exp = claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| OAuthError::IdentityMismatch("id_token missing 'exp' claim".into()))?;
    if Utc::now().timestamp() >= exp {
        return Err(OAuthError::IdentityMismatch(
            "id_token is already expired".into(),
        ));
    }

    Ok(claims)
}

/// Verifies post-login identity claims against `ServerBinding.expected_identity`.
/// Rejects empty `ExpectedIdentity` pins and requires `email_verified == true` for `email_domain`.
pub fn verify_expected_identity(
    expected: &ExpectedIdentity,
    claims: &Value,
) -> Result<Option<String>, OAuthError> {
    // Reject empty identity pin!
    let _ = compute_identity_digest(expected)?;

    let sub = claims
        .get("sub")
        .or_else(|| claims.get("account_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if let Some(req_acct) = expected.account_id.as_deref().filter(|s| !s.is_empty()) {
        let actual = claims
            .get("account_id")
            .or_else(|| claims.get("sub"))
            .and_then(|v| v.as_str());
        if actual != Some(req_acct) {
            return Err(OAuthError::IdentityMismatch(format!(
                "account_id mismatch (expected '{req_acct}', got '{actual:?}')"
            )));
        }
    }

    if let Some(req_tenant) = expected.tenant_id.as_deref().filter(|s| !s.is_empty()) {
        let actual = claims
            .get("tenant_id")
            .or_else(|| claims.get("tid"))
            .or_else(|| claims.get("org_id"))
            .and_then(|v| v.as_str());
        if actual != Some(req_tenant) {
            return Err(OAuthError::IdentityMismatch(format!(
                "tenant_id mismatch (expected '{req_tenant}', got '{actual:?}')"
            )));
        }
    }

    if let Some(req_domain) = expected.email_domain.as_deref().filter(|s| !s.is_empty()) {
        if claims.get("email_verified").and_then(Value::as_bool) != Some(true) {
            return Err(OAuthError::IdentityMismatch(
                "email_domain check requires 'email_verified: true' claim".into(),
            ));
        }
        let email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                OAuthError::IdentityMismatch(
                    "expected email_domain verification but token/userinfo lacked 'email' claim"
                        .into(),
                )
            })?;
        let actual_dom = email.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase());
        if actual_dom.as_deref() != Some(req_domain.to_ascii_lowercase().as_str()) {
            return Err(OAuthError::IdentityMismatch(format!(
                "email domain mismatch (expected '{req_domain}', got '{actual_dom:?}')"
            )));
        }
    }

    Ok(sub)
}

/// Interactive/Headless OAuth 2.1 login orchestrator that exchanges tokens and verifies
/// `expected_identity`, returning the uncommitted `OAuthFamilyRecord` without storing it.
/// Checks first that the token store is usable, so nobody finishes a login that cannot be saved.
#[allow(clippy::too_many_arguments)]
pub async fn execute_oauth_login_record(
    manager: &OAuthFamilyManager,
    binding: &ServerBinding,
    resource_url: &str,
    scopes: &[String],
    configured_client_id: Option<&str>,
    cimd_url: Option<&str>,
    quirk: Option<&OAuthProviderQuirk>,
    headless_relay: bool,
    daemon_instance: &str,
    account_label: Option<&str>,
) -> Result<OAuthFamilyRecord, OAuthError> {
    let sanitized_label = account_label.map(sanitize_account_label).transpose()?;
    manager.ensure_ready().await?;
    let expected_issuer = binding
        .issuer
        .as_deref()
        .ok_or_else(|| OAuthError::InvalidBinding("binding missing issuer".into()))?;
    let expected_origin = binding
        .canonical_origin
        .as_deref()
        .ok_or_else(|| OAuthError::InvalidBinding("binding missing canonical_origin".into()))?;
    let expected_identity = binding
        .expected_identity
        .as_ref()
        .ok_or_else(|| OAuthError::InvalidBinding("binding missing expected_identity".into()))?;
    let identity_digest = compute_identity_digest(expected_identity)?;
    let resource = binding.resource.as_deref().unwrap_or(resource_url);

    let (_prm, as_meta) =
        discover_oauth_metadata(&manager.http, resource, expected_issuer).await?;

    let effective_scopes: Vec<String> = if !scopes.is_empty() {
        scopes.to_vec()
    } else {
        quirk
            .map(|q| q.default_scopes.clone())
            .unwrap_or_default()
    };

    // Relay Step 1: RFC 8628 Device Auth when using headless relay and supported
    let allow_device = quirk.map(|q| q.supports_device_flow).unwrap_or(false);
    let (client_id, tok_resp) = if headless_relay
        && allow_device
        && let Some(dev_ep) = &as_meta.device_authorization_endpoint
    {
        parse_canonical_origin(dev_ep).map_err(OAuthError::DiscoveryFailed)?;
        let cid = resolve_client_id(
            &manager.http,
            &as_meta,
            quirk,
            configured_client_id,
            cimd_url,
            "http://127.0.0.1/callback",
        )
        .await?;
        let resp = manager
            .http
            .post(dev_ep)
            .form(&[
                ("client_id", cid.as_str()),
                ("scope", &effective_scopes.join(" ")),
                ("resource", resource),
            ])
            .send()
            .await
            .map_err(|e| OAuthError::TransactionFailed(e.to_string()))?;
        let status = resp.status();
        let body = read_bounded_text(resp).await?;
        if !status.is_success() {
            return Err(OAuthError::TransactionFailed(format!(
                "device auth HTTP {}: {}",
                status.as_u16(),
                truncate_diag(&body)
            )));
        }
        let dev: DeviceAuthResponse = serde_json::from_str(&body)
            .map_err(|e| OAuthError::TransactionFailed(e.to_string()))?;
        eprintln!("Device Authorization (RFC 8628):");
        eprintln!(
            "  Visit: {}",
            dev.verification_uri_complete
                .as_deref()
                .unwrap_or(&dev.verification_uri)
        );
        eprintln!("  Code:  {}", dev.user_code);

        let deadline = Utc::now() + Duration::seconds(dev.expires_in.min(300) as i64);
        let mut interval_secs = dev.interval.clamp(2, 15);
        let mut acquired: Option<TokenResponse> = None;
        while Utc::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
            let poll = manager
                .http
                .post(&as_meta.token_endpoint)
                .form(&[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", dev.device_code.as_str()),
                    ("client_id", cid.as_str()),
                    ("resource", resource),
                ])
                .send()
                .await
                .map_err(|e| OAuthError::TokenExchangeFailed(e.to_string()))?;
            let st = poll.status();
            let txt = read_bounded_text(poll).await?;
            if st.is_success() {
                acquired = Some(
                    serde_json::from_str(&txt)
                        .map_err(|e| OAuthError::TokenExchangeFailed(e.to_string()))?,
                );
                break;
            }
            if txt.contains("slow_down") {
                // RFC 8628 §3.5: increase polling interval by 5 seconds on slow_down
                interval_secs = interval_secs.saturating_add(5).min(60);
                continue;
            }
            if !txt.contains("authorization_pending") {
                return Err(OAuthError::TokenExchangeFailed(truncate_diag(&txt)));
            }
        }
        let tok = acquired.ok_or_else(|| {
            OAuthError::TransactionFailed("device authorization timed out".into())
        })?;
        (cid, tok)
    } else {
        // Relay Step 2 & 3: Bind loopback listener FIRST (keeps PKCE code_verifier strictly local),
        // then accept either loopback HTTP callback (including via `ssh -L`) OR interactive stdin paste-back.
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let cid = resolve_client_id(
            &manager.http,
            &as_meta,
            quirk,
            configured_client_id,
            cimd_url,
            &redirect_uri,
        )
        .await?;
        let tx = OAuthTransaction::new(
            as_meta.issuer.clone(),
            cid.clone(),
            resource.to_string(),
            redirect_uri.clone(),
            daemon_instance.to_string(),
        )?;
        let select_account = quirk.map(|q| q.supports_select_account).unwrap_or(true);
        let auth_url = tx.build_authorize_url(
            &as_meta.authorization_endpoint,
            &effective_scopes,
            select_account,
        )?;

        eprintln!("OAuth 2.1 PKCE login ready (listener bound on 127.0.0.1:{port}):");
        if headless_relay {
            eprintln!("  Option A (SSH forward): ssh -L {port}:127.0.0.1:{port} <this-host>");
            eprintln!("  Option B (paste-back):  open URL below, then paste the final callback URL into stdin");
        } else if open_browser_url(&auth_url) {
            eprintln!("  Opened authorization URL in your default browser.");
        }
        eprintln!("  Authorize URL: {auth_url}");

        let code = await_callback_or_stdin(listener, &tx).await?;
        let resp = manager
            .http
            .post(&as_meta.token_endpoint)
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code.as_str()),
                ("redirect_uri", tx.exact_redirect_uri.as_str()),
                ("client_id", tx.client_id.as_str()),
                ("code_verifier", tx.code_verifier.expose()),
                ("resource", tx.resource.as_str()),
            ])
            .send()
            .await
            .map_err(|e| OAuthError::TokenExchangeFailed(e.to_string()))?;
        let status = resp.status();
        let body = read_bounded_text(resp).await?;
        if !status.is_success() {
            return Err(OAuthError::TokenExchangeFailed(format!(
                "token exchange HTTP {}: {}",
                status.as_u16(),
                truncate_diag(&body)
            )));
        }
        let tok: TokenResponse = serde_json::from_str(&body)
            .map_err(|e| OAuthError::TokenExchangeFailed(e.to_string()))?;
        (cid, tok)
    };

    // Post-login exact `expected_identity` verification (validated id_token or HTTP 2xx userinfo).
    let has_claim_pins = expected_identity
        .account_id
        .as_deref()
        .is_some_and(|s| !s.is_empty())
        || expected_identity
            .tenant_id
            .as_deref()
            .is_some_and(|s| !s.is_empty())
        || expected_identity
            .email_domain
            .as_deref()
            .is_some_and(|s| !s.is_empty());

    let verified_subject_res: Result<Option<String>, OAuthError> = if has_claim_pins {
        let claims_result: Result<Value, OAuthError> = if let Some(id_tok) = &tok_resp.id_token {
            decode_and_validate_id_token_claims(id_tok, &as_meta.issuer, &client_id)
        } else if let Some(ui_ep) = &as_meta.userinfo_endpoint {
            parse_canonical_origin(ui_ep).map_err(OAuthError::DiscoveryFailed)?;
            let resp = manager
                .http
                .get(ui_ep)
                .bearer_auth(&tok_resp.access_token)
                .send()
                .await
                .map_err(|e| OAuthError::IdentityMismatch(format!("userinfo fetch failed: {e}")))?;
            if !resp.status().is_success() {
                Err(OAuthError::IdentityMismatch(format!(
                    "userinfo endpoint returned HTTP {}",
                    resp.status().as_u16()
                )))
            } else {
                let body = read_bounded_text(resp).await?;
                serde_json::from_str(&body).map_err(|e| {
                    OAuthError::IdentityMismatch(format!("invalid userinfo JSON: {e}"))
                })
            }
        } else {
            Err(OAuthError::IdentityMismatch(
                "no id_token or userinfo_endpoint available to verify expected_identity".into(),
            ))
        };
        claims_result.and_then(|c| verify_expected_identity(expected_identity, &c))
    } else if let Some(srv) = expected_identity
        .opaque_grant_server
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        // Pure OAuth 2.1 server-scoped opaque grant (pinned to this exact server ID by human Touch ID):
        // validate id_token if present and display verified email/sub; otherwise record opaque server-scoped subject.
        if let Some(id_tok) = &tok_resp.id_token {
            match decode_and_validate_id_token_claims(id_tok, &as_meta.issuer, &client_id) {
                Ok(claims) => {
                    let verified_email = claims
                        .get("email")
                        .and_then(Value::as_str)
                        .filter(|_| claims.get("email_verified").and_then(Value::as_bool) == Some(true));
                    let sub = claims.get("sub").and_then(Value::as_str);
                    let display = match (verified_email, sub) {
                        (Some(e), _) => Some(e.to_string()),
                        (None, Some(s)) => Some(s.to_string()),
                        (None, None) => Some(format!("opaque:{srv}")),
                    };
                    Ok(display)
                }
                Err(e) => Err(e),
            }
        } else {
            Ok(Some(format!("opaque:{srv}")))
        }
    } else {
        Err(OAuthError::InvalidBinding(
            "expected_identity must specify at least one identity pin".into(),
        ))
    };

    let verified_subject = match verified_subject_res {
        Ok(sub) => sub,
        Err(err) => {
            // Best-effort RFC 7009 revocation before failing!
            if let Some(rev_ep) = &as_meta.revocation_endpoint
                && parse_canonical_origin(rev_ep).is_ok()
            {
                let _ = manager
                    .http
                    .post(rev_ep)
                    .form(&[
                        (
                            "token",
                            tok_resp
                                .refresh_token
                                .as_deref()
                                .unwrap_or(&tok_resp.access_token),
                        ),
                        ("client_id", client_id.as_str()),
                    ])
                    .send()
                    .await;
            }
            return Err(err);
        }
    };

    let family_id = compute_family_id(
        &as_meta.issuer,
        resource,
        &client_id,
        Some(expected_identity),
    );
    let record = OAuthFamilyRecord {
        family_id,
        generation: 0,
        issuer: as_meta.issuer,
        resource: resource.to_string(),
        canonical_origin: expected_origin.to_string(),
        identity_digest,
        client_id,
        token_endpoint: as_meta.token_endpoint,
        revocation_endpoint: as_meta.revocation_endpoint,
        access_token: tok_resp.access_token,
        refresh_token: tok_resp.refresh_token,
        expires_at: tok_resp
            .expires_in
            .map(|s| Utc::now() + Duration::seconds(s as i64)),
        scopes: tok_resp
            .scope
            .map(|s| s.split_whitespace().map(|x| x.to_string()).collect())
            .unwrap_or(effective_scopes),
        verified_subject,
        account_label: sanitized_label,
        updated_at: Utc::now(),
    };

    Ok(record)
}

/// Interactive/Headless OAuth 2.1 login orchestrator that executes login and commits the
/// resulting token family to `oauth-tokens.json`.
#[allow(clippy::too_many_arguments)]
pub async fn run_oauth_login(
    manager: &OAuthFamilyManager,
    binding: &ServerBinding,
    resource_url: &str,
    scopes: &[String],
    configured_client_id: Option<&str>,
    cimd_url: Option<&str>,
    quirk: Option<&OAuthProviderQuirk>,
    headless_relay: bool,
    daemon_instance: &str,
    account_label: Option<&str>,
) -> Result<OAuthFamilyRecord, OAuthError> {
    let record = execute_oauth_login_record(
        manager,
        binding,
        resource_url,
        scopes,
        configured_client_id,
        cimd_url,
        quirk,
        headless_relay,
        daemon_instance,
        account_label,
    )
    .await?;
    manager.commit_record(record, None).await
}

/// Best-effort launch of the OS default browser for an HTTPS/loopback OAuth authorize URL.
/// Never invokes a shell and never fails login if unavailable.
fn open_browser_url(url: &str) -> bool {
    if parse_canonical_origin(url).is_err() {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if crate::human_presence::is_ssh_non_gui_session() {
            return false;
        }
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .is_ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = url;
        false
    }
}

async fn await_callback_or_stdin(
    listener: TcpListener,
    tx: &OAuthTransaction,
) -> Result<String, OAuthError> {
    // Read stdin paste-backs on a detached OS thread rather than `tokio::io::stdin()`
    // so `Runtime::drop` never stalls waiting for fd 0 EOF once the browser callback succeeds.
    let (stdin_tx, mut stdin_rx) = tokio::sync::mpsc::channel::<String>(4);
    let _ = std::thread::Builder::new()
        .name("mcpgear-oauth-stdin".into())
        .spawn(move || {
            use std::io::BufRead;
            let stdin = std::io::stdin();
            let mut reader = stdin.lock();
            let mut buf = String::new();
            loop {
                buf.clear();
                match reader.read_line(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if stdin_tx.blocking_send(buf.clone()).is_err() {
                            break;
                        }
                    }
                }
            }
        });
    let mut stdin_open = true;
    let timeout = tokio::time::sleep(std::time::Duration::from_secs(TRANSACTION_TTL_SECS as u64));
    tokio::pin!(timeout);

    loop {
        tokio::select! {
            _ = &mut timeout => {
                return Err(OAuthError::TransactionFailed("OAuth callback timed out".into()));
            }
            accept_res = listener.accept() => {
                let (mut stream, _) = accept_res?;
                let mut reader = BufReader::new(&mut stream);
                let mut request_line = String::new();
                // Bound read so idle browser preconnects cannot stall past the deadline!
                let read_res = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    reader.read_line(&mut request_line),
                )
                .await;
                let Ok(Ok(n)) = read_res else {
                    continue;
                };
                if n == 0 {
                    continue;
                }
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
                // Ignore stray browser requests (e.g. /favicon.ico) without aborting login!
                if !path.starts_with("/callback") {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    continue;
                }
                let full_url = format!("http://127.0.0.1:{}{path}", listener.local_addr()?.port());
                match tx.extract_and_verify_code(&full_url) {
                    Ok(code) => {
                        let body = "<html><body><h3>mcpgear OAuth login received. You may close this tab.</h3></body></html>";
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return Ok(code);
                    }
                    Err(e) => {
                        let body = "OAuth callback rejected by mcpgear.";
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                        return Err(e);
                    }
                }
            }
            line_opt = stdin_rx.recv(), if stdin_open => {
                match line_opt {
                    Some(line) if !line.trim().is_empty() => {
                        return tx.extract_and_verify_code(&line);
                    }
                    Some(_) => {}
                    None => {
                        // Disable stdin branch on EOF to avoid busy looping!
                        stdin_open = false;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pkce_s256_matches_rfc7636_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = pkce_s256_challenge(verifier);
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn rfc9728_path_bearing_discovery_urls_are_ordered() {
        let urls = protected_resource_metadata_urls("https://mcp.linear.app/v1/mcp").unwrap();
        assert_eq!(
            urls,
            vec![
                "https://mcp.linear.app/.well-known/oauth-protected-resource/v1/mcp",
                "https://mcp.linear.app/.well-known/oauth-protected-resource"
            ]
        );
    }

    #[test]
    fn expected_identity_requires_exact_account_tenant_verified_email_and_non_empty() {
        // Empty expected_identity MUST fail closed!
        let empty = ExpectedIdentity::default();
        assert!(verify_expected_identity(&empty, &json!({})).is_err());

        let expected = ExpectedIdentity {
            account_id: Some("usr_dev_123".into()),
            tenant_id: Some("org_dev".into()),
            email_domain: Some("dev.example.com".into()),
            opaque_grant_server: None,
        };
        let good = json!({
            "sub": "usr_dev_123",
            "tenant_id": "org_dev",
            "email": "bot@dev.example.com",
            "email_verified": true
        });
        assert_eq!(
            verify_expected_identity(&expected, &good).unwrap(),
            Some("usr_dev_123".into())
        );

        // Unverified email MUST fail!
        let unverified = json!({
            "sub": "usr_dev_123",
            "tenant_id": "org_dev",
            "email": "bot@dev.example.com",
            "email_verified": false
        });
        assert!(matches!(
            verify_expected_identity(&expected, &unverified),
            Err(OAuthError::IdentityMismatch(_))
        ));
    }

    #[test]
    fn oauth_transaction_validates_state_and_exact_redirect_uri() {
        let tx = OAuthTransaction::new(
            "https://auth.example.com".into(),
            "cid-1".into(),
            "https://mcp.example.com".into(),
            "http://127.0.0.1:43210/callback".into(),
            "inst-1".into(),
        )
        .unwrap();

        let good_cb = format!(
            "http://127.0.0.1:43210/callback?code=abc123&state={}",
            tx.state
        );
        assert_eq!(tx.extract_and_verify_code(&good_cb).unwrap(), "abc123");
        assert!(
            tx.extract_and_verify_code("http://127.0.0.1:43210/callback?code=abc123&state=wrong")
                .is_err()
        );
    }

    #[tokio::test]
    async fn family_lookup_never_returns_another_identitys_token() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = OAuthFamilyManager::new(dir.path().join("oauth-tokens.json")).unwrap();
        let prod_id = ExpectedIdentity {
            account_id: Some("acct-prod".into()),
            ..ExpectedIdentity::default()
        };
        let dev_id = ExpectedIdentity {
            account_id: Some("acct-dev".into()),
            ..ExpectedIdentity::default()
        };
        let prod_digest = compute_identity_digest(&prod_id).unwrap();
        let dev_digest = compute_identity_digest(&dev_id).unwrap();

        let rec = OAuthFamilyRecord {
            family_id: "fam-prod".into(),
            generation: 0,
            issuer: "https://auth.example.com".into(),
            resource: "https://mcp.example.com/mcp".into(),
            canonical_origin: "https://mcp.example.com".into(),
            identity_digest: prod_digest.clone(),
            client_id: "dcr-1".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            access_token: "prod-secret-token-123456".into(),
            refresh_token: Some("ref-prod-123456".into()),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            scopes: vec!["read".into()],
            verified_subject: Some("acct-prod".into()),
            account_label: None,
            updated_at: Utc::now(),
        };
        mgr.commit_record(rec, None).await.unwrap();

        // Dev binding lookup MUST fail closed instead of picking prod's token!
        assert!(
            mgr.find_unique_family_for_binding(
                "https://auth.example.com",
                "https://mcp.example.com/mcp",
                &dev_digest
            )
            .await
            .is_err()
        );
        // Direct resolve with wrong identity_digest MUST fail with IdentityMismatch!
        assert!(matches!(
            mgr.resolve_fresh_access_token(
                "fam-prod",
                "https://mcp.example.com",
                "https://auth.example.com",
                "https://mcp.example.com/mcp",
                &dev_digest
            )
            .await,
            Err(OAuthError::IdentityMismatch(_))
        ));
    }

    #[tokio::test]
    async fn family_commit_enforces_generation_cas() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = OAuthFamilyManager::new(dir.path().join("oauth-tokens.json")).unwrap();
        let rec = OAuthFamilyRecord {
            family_id: "fam-1".into(),
            generation: 0,
            issuer: "https://auth.example.com".into(),
            resource: "https://mcp.example.com".into(),
            canonical_origin: "https://mcp.example.com".into(),
            identity_digest: "id-digest-1".into(),
            client_id: "cid-1".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            access_token: "tok-v1".into(),
            refresh_token: Some("ref-v1".into()),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            scopes: vec!["read".into()],
            verified_subject: Some("dev-1".into()),
            account_label: None,
            updated_at: Utc::now(),
        };
        let saved1 = mgr.commit_record(rec, None).await.unwrap();
        assert_eq!(saved1.generation, 1);

        let mut rec2 = saved1.clone();
        rec2.access_token = "tok-v2".into();
        let saved2 = mgr.commit_record(rec2, Some(1)).await.unwrap();
        assert_eq!(saved2.generation, 2);

        let mut stale = saved1;
        stale.access_token = "stale-tok".into();
        assert!(matches!(
            mgr.commit_record(stale, Some(1)).await,
            Err(OAuthError::GenerationConflict)
        ));
    }

    #[tokio::test]
    async fn probe_oauth_discovery_reads_prm_and_as_metadata_and_rejects_unsafe_urls() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let http = build_oauth_http_client().unwrap();
        // Reject userinfo, query, fragment, shell metachars, private IPs, and non-loopback HTTP
        assert!(
            probe_oauth_discovery(&http, "https://u:p@example.com/mcp")
                .await
                .is_err()
        );
        assert!(
            probe_oauth_discovery(&http, "https://example.com/mcp?token=abc")
                .await
                .is_err()
        );
        assert!(
            probe_oauth_discovery(&http, "http://evil.example.com/mcp")
                .await
                .is_err()
        );
        assert!(
            probe_oauth_discovery(&http, "https://example.com/$(id)")
                .await
                .is_err()
        );
        assert!(
            probe_oauth_discovery(&http, "https://169.254.169.254/latest/meta-data")
                .await
                .is_err()
        );
        assert!(
            probe_oauth_discovery(&http, "https://10.0.0.1/mcp")
                .await
                .is_err()
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let origin = format!("http://127.0.0.1:{}", addr.port());
        let origin_srv = origin.clone();

        let srv = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                assert!(
                    req.lines()
                        .any(|l| l.to_ascii_lowercase().starts_with("user-agent: mcpgear/")),
                    "expected explicit User-Agent header, got:\n{req}"
                );
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = if path == "/.well-known/oauth-protected-resource/mcp" {
                    (
                        "200 OK",
                        format!(
                            r#"{{"resource":"{origin_srv}/mcp","authorization_servers":["{origin_srv}"],"scopes_supported":["read","write"]}}"#
                        ),
                    )
                } else if path == "/.well-known/oauth-authorization-server" {
                    (
                        "200 OK",
                        format!(
                            r#"{{"issuer":"{origin_srv}","authorization_endpoint":"{origin_srv}/authorize","token_endpoint":"{origin_srv}/token","registration_endpoint":"{origin_srv}/register","code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true}}"#
                        ),
                    )
                } else {
                    ("404 Not Found", "{}".into())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let report = probe_oauth_discovery(&http, &format!("{origin}/mcp"))
            .await
            .unwrap();
        assert!(report.prm_found);
        assert_eq!(report.primary_issuer.as_deref(), Some(origin.as_str()));
        assert_eq!(report.scopes_supported, vec!["read", "write"]);
        assert_eq!(report.pkce_s256_supported, Some(true));
        assert_eq!(report.cimd_supported, Some(true));
        assert!(report.warnings.is_empty());

        srv.abort();
    }

    #[test]
    fn sanitize_account_label_and_scope_tokens_reject_unsafe_chars() {
        assert_eq!(
            sanitize_account_label("  work-linear  ").unwrap(),
            "work-linear"
        );
        assert!(sanitize_account_label("   ").is_err());
        assert!(sanitize_account_label("bad\nlabel").is_err());
        assert!(sanitize_account_label("bad\u{202E}bidi").is_err());
        assert!(sanitize_account_label("bad\u{200B}zw").is_err());
        assert!(sanitize_account_label(&"a".repeat(65)).is_err());

        assert!(is_valid_oauth_scope_token("read"));
        assert!(is_valid_oauth_scope_token("repo:status"));
        assert!(is_valid_oauth_scope_token("*:*:read"));
        assert!(!is_valid_oauth_scope_token("read write"));
        assert!(!is_valid_oauth_scope_token(""));
        assert!(!is_valid_oauth_scope_token("bad\"quote"));
        assert!(!is_valid_oauth_scope_token("bad\u{202E}scope"));
    }

    #[tokio::test]
    async fn commit_record_preserves_existing_label_when_none_passed() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = OAuthFamilyManager::new(dir.path().join("oauth.json")).unwrap();
        let rec = OAuthFamilyRecord {
            family_id: "fam-label".into(),
            generation: 0,
            issuer: "https://auth.example.com".into(),
            resource: "https://mcp.example.com/mcp".into(),
            canonical_origin: "https://mcp.example.com".into(),
            identity_digest: "id".into(),
            client_id: "cid".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            access_token: "tok-1".into(),
            refresh_token: None,
            expires_at: None,
            scopes: vec!["read".into()],
            verified_subject: Some("u@example.com".into()),
            account_label: Some("work".into()),
            updated_at: Utc::now(),
        };
        let saved = mgr.commit_record(rec, None).await.unwrap();
        assert_eq!(saved.account_label.as_deref(), Some("work"));

        let mut relogin = saved.clone();
        relogin.access_token = "tok-2".into();
        relogin.account_label = None;
        let saved2 = mgr.commit_record(relogin, Some(1)).await.unwrap();
        assert_eq!(saved2.account_label.as_deref(), Some("work"));
    }

    #[test]
    fn await_callback_exits_promptly_without_blocking_tokio_shutdown() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let code = rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let redirect_uri = format!("http://127.0.0.1:{port}/callback");
            let tx = OAuthTransaction::new(
                "https://auth.example.com".into(),
                "cid".into(),
                "https://mcp.example.com/mcp".into(),
                redirect_uri,
                "daemon-1".into(),
            )
            .unwrap();
            let state = tx.state.clone();
            tokio::spawn(async move {
                let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .unwrap();
                let req = format!(
                    "GET /callback?code=authcode-1&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(req.as_bytes()).await.unwrap();
            });
            await_callback_or_stdin(listener, &tx).await.unwrap()
        });
        assert_eq!(code, "authcode-1");

        let drop_start = std::time::Instant::now();
        drop(rt);
        assert!(
            drop_start.elapsed() < std::time::Duration::from_secs(2),
            "Tokio runtime shutdown stalled waiting on stdin"
        );
    }

    fn base_as_meta(origin: &str) -> AuthServerMetadata {
        AuthServerMetadata {
            issuer: origin.into(),
            authorization_endpoint: format!("{origin}/authorize"),
            token_endpoint: format!("{origin}/token"),
            registration_endpoint: Some(format!("{origin}/register")),
            revocation_endpoint: None,
            device_authorization_endpoint: None,
            userinfo_endpoint: None,
            code_challenge_methods_supported: vec!["S256".into()],
            scopes_supported: vec![],
            grant_types_supported: None,
            token_endpoint_auth_methods_supported: Some(vec!["none".into()]),
            client_id_metadata_document_supported: None,
        }
    }

    #[tokio::test]
    async fn resolve_client_id_negotiates_dcr_grant_types_and_validates_auth_method() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let http = build_oauth_http_client().unwrap();

        // 1. Authorization-code only / omitted grant_types_supported / full grant_types
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let recorded = Arc::new(Mutex::new(Vec::<Value>::new()));
        let recorded_srv = recorded.clone();
        let srv = tokio::spawn(async move {
            for idx in 0..11 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, body_str)) = req.split_once("\r\n\r\n")
                    && let Ok(val) = serde_json::from_str::<Value>(body_str)
                {
                    recorded_srv.lock().await.push(val);
                }
                let body = match idx {
                    0 => r#"{"client_id":"dcr-auth-only","token_endpoint_auth_method":"none"}"#.to_string(),
                    1 => r#"{"client_id":"dcr-both","token_endpoint_auth_method":"none"}"#.to_string(),
                    2 => r#"{"client_id":"dcr-omitted-gt","token_endpoint_auth_method":"none"}"#.to_string(),
                    3 => r#"{"client_id":"dcr-bad-auth","token_endpoint_auth_method":"client_secret_basic"}"#.to_string(),
                    4 => r#"{"client_id":"dcr-missing-auth"}"#.to_string(),
                    5 => r#"{"client_id":"dcr-num-auth","token_endpoint_auth_method":123}"#.to_string(),
                    6 => r#"{"client_id":"dcr-has-secret","token_endpoint_auth_method":"none","client_secret":"top-secret"}"#.to_string(),
                    7 => r#"{"client_id":"dcr-empty-secret","token_endpoint_auth_method":"none","client_secret":""}"#.to_string(),
                    8 => r#"{"client_id":"dcr-num-secret","token_endpoint_auth_method":"none","client_secret":123}"#.to_string(),
                    9 => r#"{"client_id":"dcr-mixed-gt","token_endpoint_auth_method":"none","grant_types":["authorization_code",123]}"#.to_string(),
                    _ => r#"{"client_id":"dcr-nonarr-gt","token_endpoint_auth_method":"none","grant_types":"authorization_code"}"#.to_string(),
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let mut meta_auth_only = base_as_meta(&origin);
        meta_auth_only.grant_types_supported = Some(vec!["authorization_code".into()]);
        let cid1 = resolve_client_id(
            &http,
            &meta_auth_only,
            None,
            None,
            None,
            "http://127.0.0.1:1234/callback",
        )
        .await
        .unwrap();
        assert_eq!(cid1, "dcr-auth-only");

        let mut meta_both = base_as_meta(&origin);
        meta_both.grant_types_supported =
            Some(vec!["authorization_code".into(), "refresh_token".into()]);
        let cid2 = resolve_client_id(
            &http,
            &meta_both,
            None,
            None,
            None,
            "http://127.0.0.1:1234/callback",
        )
        .await
        .unwrap();
        assert_eq!(cid2, "dcr-both");

        // Omitted grant_types_supported -> RFC 8414 §2 default does NOT include refresh_token!
        let meta_omitted_gt = base_as_meta(&origin);
        let cid3 = resolve_client_id(
            &http,
            &meta_omitted_gt,
            None,
            None,
            None,
            "http://127.0.0.1:1234/callback",
        )
        .await
        .unwrap();
        assert_eq!(cid3, "dcr-omitted-gt");

        // Responses with confidential/missing/non-string auth method, any client_secret field, or invalid/mixed grant_types MUST fail closed!
        for _ in 3..11 {
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_both,
                    None,
                    None,
                    None,
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }
        srv.await.unwrap();

        let payloads = recorded.lock().await;
        assert_eq!(payloads.len(), 11);
        assert_eq!(payloads[0]["grant_types"], json!(["authorization_code"]));
        assert_eq!(
            payloads[1]["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(payloads[2]["grant_types"], json!(["authorization_code"]));

        // 2. Fail closed when grant_types_supported excludes authorization_code or is explicit []
        for gt in [Some(vec!["client_credentials".into()]), Some(vec![])] {
            let mut meta_no_auth_code = base_as_meta(&origin);
            meta_no_auth_code.grant_types_supported = gt;
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_no_auth_code,
                    None,
                    None,
                    None,
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }

        // 3. Fail closed when token_endpoint_auth_methods_supported omits "none", is None (RFC 8414 default), or []
        for methods in [None, Some(vec![]), Some(vec!["client_secret_basic".into()])] {
            let mut meta_no_none = base_as_meta(&origin);
            meta_no_none.token_endpoint_auth_methods_supported = methods;
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_no_none,
                    None,
                    None,
                    None,
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }
    }

    #[tokio::test]
    async fn resolve_client_id_enforces_strict_static_cimd_and_non_fallback() {
        let http = build_oauth_http_client().unwrap();

        // 1. Static client_id skips CIMD and DCR completely
        let meta_unreachable = base_as_meta("http://127.0.0.1:1");
        let cid = resolve_client_id(
            &http,
            &meta_unreachable,
            None,
            Some("static-cid-1"),
            None,
            "http://127.0.0.1:1234/callback",
        )
        .await
        .unwrap();
        assert_eq!(cid, "static-cid-1");

        // 2. Simultaneous client_id + cimd_url and empty/padded values fail closed (never fall through to DCR)
        assert!(matches!(
            resolve_client_id(
                &http,
                &meta_unreachable,
                None,
                Some("static-cid-1"),
                Some("https://mcpgear.dev/oauth/client.json"),
                "http://127.0.0.1:1234/callback",
            )
            .await,
            Err(OAuthError::RegistrationFailed(_))
        ));
        for bad_cid in ["", "   ", " padded "] {
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_unreachable,
                    None,
                    Some(bad_cid),
                    None,
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }
        for bad_cimd in ["", "   ", " https://mcpgear.dev/oauth/client.json "] {
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_unreachable,
                    None,
                    None,
                    Some(bad_cimd),
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }

        // 3. CIMD returns URL directly ONLY when client_id_metadata_document_supported == Some(true)
        let mut meta_cimd = base_as_meta("http://127.0.0.1:1");
        meta_cimd.client_id_metadata_document_supported = Some(true);
        let cimd_cid = resolve_client_id(
            &http,
            &meta_cimd,
            None,
            None,
            Some("https://mcpgear.dev/oauth/client.json"),
            "http://127.0.0.1:1234/callback",
        )
        .await
        .unwrap();
        assert_eq!(cimd_cid, "https://mcpgear.dev/oauth/client.json");

        // 4. CIMD with None or Some(false) MUST fail closed (no silent fallback to DCR)
        for supported in [None, Some(false)] {
            let mut meta_unsupported = base_as_meta("https://as.example.com");
            meta_unsupported.client_id_metadata_document_supported = supported;
            assert!(matches!(
                resolve_client_id(
                    &http,
                    &meta_unsupported,
                    None,
                    None,
                    Some("https://mcpgear.dev/oauth/client.json"),
                    "http://127.0.0.1:1234/callback",
                )
                .await,
                Err(OAuthError::RegistrationFailed(_))
            ));
        }
    }

    #[cfg(unix)]
    #[test]
    fn oauth_token_store_load_does_not_mask_symlink_io_error_as_missing() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real-target.json");
        let symlink_path = dir.path().join("oauth-tokens.json");
        // Even a dangling symlink must fail closed with OAuthError::Io rather than returning empty!
        std::os::unix::fs::symlink(&target, &symlink_path).unwrap();
        assert!(matches!(
            OAuthTokenStoreFile::load(&symlink_path),
            Err(OAuthError::Io(_))
        ));
    }

    #[test]
    fn build_authorize_url_honors_select_account_flag() {
        let tx = OAuthTransaction::new(
            "https://mcp.expo.dev".into(),
            "cid-1".into(),
            "https://mcp.expo.dev/mcp".into(),
            "http://127.0.0.1:43210/callback".into(),
            "inst-1".into(),
        )
        .unwrap();
        let without_prompt = tx
            .build_authorize_url(
                "https://mcp.expo.dev/oauth/authorize",
                &["mcp:access".into()],
                false,
            )
            .unwrap();
        assert!(!without_prompt.contains("prompt=select_account"));

        let with_prompt = tx
            .build_authorize_url(
                "https://mcp.expo.dev/oauth/authorize",
                &["mcp:access".into()],
                true,
            )
            .unwrap();
        assert!(with_prompt.contains("prompt=select_account"));
    }
}
