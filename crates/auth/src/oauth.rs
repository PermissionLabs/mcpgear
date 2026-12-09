//! Unified OAuth 2.1 PKCE Engine, Refresh-Token Family Locking, Identity Verification,
//! and Headless OAuth Relay (`v0.2`).
//!
//! Security invariants:
//! - Mandatory PKCE (`S256`) with CSPRNG verifier from OS entropy (`/dev/urandom`).
//! - HTTP redirects strictly disabled (`reqwest::redirect::Policy::none()`).
//! - Issuer, `canonical_origin`, and RFC 8707 `resource` pinned against `machine.toml`.
//! - One stable stored record per refresh-token family (shared across server aliases),
//!   serialized by per-family async mutex + monotonic generation CAS on durable commit.
//! - Post-login exact `expected_identity` verification (`account_id`, `tenant_id`,
//!   `email_domain`): mismatches trigger immediate RFC 7009 revocation and deletion.
//! - Headless relay order: (1) RFC 8628 Device Auth -> (2) loopback / SSH `-L` forward
//!   (binding callback before printing instructions, keeping `code_verifier` strictly local)
//!   -> (3) interactive stdin paste-back (NEVER CLI `argv`).

use crate::quirks::{OAuthProviderQuirk, RegistrationMode};
use crate::secret::SecretString;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use mcpgear_core::config::{ExpectedIdentity, ServerBinding};
use mcpgear_core::merge::atomic_write_preserving_symlink;
use mcpgear_core::policy::parse_canonical_origin;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
    #[error("OAuth token missing or expired for family '{0}' — ask the user to run `mcpgear auth login`")]
    AuthRequired(String),
    #[error("OS CSPRNG error: {0}")]
    Rng(String),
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
    if let Some(id) = expected_identity {
        if let Some(a) = &id.account_id {
            hasher.update(b"acct=");
            hasher.update(a.as_bytes());
        }
        if let Some(t) = &id.tenant_id {
            hasher.update(b";tenant=");
            hasher.update(t.as_bytes());
        }
        if let Some(d) = &id.email_domain {
            hasher.update(b";dom=");
            hasher.update(d.to_ascii_lowercase().as_bytes());
        }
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

    /// Validates an incoming callback URL or pasted query/URL string against this transaction.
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
        // Verify redirect URI origin & path match exact_redirect_uri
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

/// Durable refresh-token family record stored in `0600` `oauth-tokens.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OAuthFamilyRecord {
    pub family_id: String,
    pub generation: u64,
    pub issuer: String,
    pub resource: String,
    pub canonical_origin: String,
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
    pub updated_at: DateTime<Utc>,
}

impl OAuthFamilyRecord {
    pub fn is_access_token_fresh(&self) -> bool {
        match self.expires_at {
            Some(exp) => Utc::now() + Duration::seconds(REFRESH_SKEW_SECS) < exp,
            None => true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthTokenStoreFile {
    pub schema_version: u32,
    pub families: BTreeMap<String, OAuthFamilyRecord>,
}

impl OAuthTokenStoreFile {
    pub fn load(path: &Path) -> Result<Self, OAuthError> {
        if !path.exists() {
            return Ok(Self {
                schema_version: 1,
                families: BTreeMap::new(),
            });
        }
        let raw = std::fs::read_to_string(path)?;
        serde_json::from_str(&raw).map_err(|e| OAuthError::Io(std::io::Error::other(e)))
    }

    pub fn save_0600(&self, path: &Path) -> Result<(), OAuthError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let bytes =
            serde_json::to_vec_pretty(self).map_err(|e| OAuthError::Io(std::io::Error::other(e)))?;
        atomic_write_preserving_symlink(path, &bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
    }
}

/// Serializes refresh, reauthorization, and revocation per refresh-token family
/// with generation compare-and-swap on durable commit.
pub struct OAuthFamilyManager {
    store_path: PathBuf,
    http: reqwest::Client,
    family_locks: Mutex<BTreeMap<String, Arc<Mutex<()>>>>,
    file_lock: Mutex<()>,
}

impl OAuthFamilyManager {
    pub fn new(store_path: PathBuf) -> Result<Self, OAuthError> {
        let http = build_oauth_http_client()?;
        Ok(Self {
            store_path,
            http,
            family_locks: Mutex::new(BTreeMap::new()),
            file_lock: Mutex::new(()),
        })
    }

    async fn lock_for_family(&self, family_id: &str) -> Arc<Mutex<()>> {
        let mut map = self.family_locks.lock().await;
        map.entry(family_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    /// Commits a record using generation compare-and-swap (prevents late refreshes
    /// from overwriting newer grants).
    pub async fn commit_record(
        &self,
        mut record: OAuthFamilyRecord,
        expected_prev_generation: Option<u64>,
    ) -> Result<OAuthFamilyRecord, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        let mut store = OAuthTokenStoreFile::load(&self.store_path)?;
        let current_gen = store.families.get(&record.family_id).map(|r| r.generation);
        if let Some(expected) = expected_prev_generation
            && current_gen != Some(expected)
        {
            return Err(OAuthError::GenerationConflict);
        }
        record.generation = current_gen.unwrap_or(0) + 1;
        record.updated_at = Utc::now();
        store
            .families
            .insert(record.family_id.clone(), record.clone());
        store.save_0600(&self.store_path)?;
        Ok(record)
    }

    pub async fn get_record(&self, family_id: &str) -> Result<Option<OAuthFamilyRecord>, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        let store = OAuthTokenStoreFile::load(&self.store_path)?;
        Ok(store.families.get(family_id).cloned())
    }

    pub async fn list_records(&self) -> Result<Vec<OAuthFamilyRecord>, OAuthError> {
        let _file_guard = self.file_lock.lock().await;
        let store = OAuthTokenStoreFile::load(&self.store_path)?;
        Ok(store.families.into_values().collect())
    }

    /// Returns a fresh access token + any rotated/active secret strings that MUST be
    /// registered with `SecretScrubber`. Serializes refresh per refresh-token family!
    pub async fn resolve_fresh_access_token(
        &self,
        family_id: &str,
        expected_canonical_origin: &str,
        expected_issuer: &str,
    ) -> Result<(SecretString, Vec<SecretString>), OAuthError> {
        let fam_lock = self.lock_for_family(family_id).await;
        let _guard = fam_lock.lock().await;

        let Some(rec) = self.get_record(family_id).await? else {
            return Err(OAuthError::AuthRequired(family_id.to_string()));
        };

        // Strict destination & issuer binding check before ever emitting a token!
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

        if rec.is_access_token_fresh() {
            let mut secrets = vec![SecretString::new(rec.access_token.clone())];
            if let Some(rt) = &rec.refresh_token {
                secrets.push(SecretString::new(rt.clone()));
            }
            return Ok((SecretString::new(rec.access_token), secrets));
        }

        let Some(refresh_token) = rec.refresh_token.clone() else {
            return Err(OAuthError::AuthRequired(family_id.to_string()));
        };

        // Refresh serialized under family mutex, committed by generation CAS!
        let prev_gen = rec.generation;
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
        self.commit_record(updated, Some(prev_gen)).await?;

        Ok((SecretString::new(tok.access_token), secrets_to_scrub))
    }

    /// Revokes (best-effort RFC 7009) and durably deletes a refresh-token family record.
    pub async fn revoke_and_delete(&self, family_id: &str) -> Result<bool, OAuthError> {
        let fam_lock = self.lock_for_family(family_id).await;
        let _guard = fam_lock.lock().await;

        let rec = {
            let _fg = self.file_lock.lock().await;
            let mut store = OAuthTokenStoreFile::load(&self.store_path)?;
            let removed = store.families.remove(family_id);
            if removed.is_some() {
                store.save_0600(&self.store_path)?;
            }
            removed
        };

        if let Some(r) = rec {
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
            Ok(true)
        } else {
            Ok(false)
        }
    }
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

pub fn build_oauth_http_client() -> Result<reqwest::Client, OAuthError> {
    reqwest::Client::builder()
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
        let remaining = MAX_OAUTH_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn truncate_diag(s: &str) -> String {
    let clean: String = s.chars().take(240).collect();
    clean.replace(['\n', '\r'], " ")
}

/// Discovers RFC 9728 Protected Resource Metadata + RFC 8414 Authorization Server Metadata,
/// verifying that `as_meta.issuer` matches the machine-pinned `expected_issuer`.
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
            prm = Some(parsed);
            break;
        }
    }

    // Machine-pinned issuer is authoritative; if PRM advertises authorization_servers,
    // verify expected_issuer is listed (when non-empty).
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
            if as_meta.issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
                return Err(OAuthError::IssuerMismatch {
                    expected: expected_issuer.to_string(),
                    actual: as_meta.issuer,
                });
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

/// Resolves client_id via StaticClient, CIMD HTTPS URL, or RFC 7591 DCR according to quirks.
pub async fn resolve_client_id(
    http: &reqwest::Client,
    as_meta: &AuthServerMetadata,
    quirk: Option<&OAuthProviderQuirk>,
    configured_client_id: Option<&str>,
    cimd_url: Option<&str>,
    redirect_uri: &str,
) -> Result<String, OAuthError> {
    if let Some(cid) = configured_client_id.filter(|s| !s.is_empty()) {
        return Ok(cid.to_string());
    }
    let mode = quirk
        .map(|q| q.registration)
        .unwrap_or(RegistrationMode::CimdOrDcr);

    if matches!(mode, RegistrationMode::CimdOrDcr)
        && let Some(cimd) = cimd_url.filter(|s| !s.is_empty())
    {
        parse_canonical_origin(cimd).map_err(OAuthError::RegistrationFailed)?;
        return Ok(cimd.to_string());
    }

    if matches!(mode, RegistrationMode::Dcr | RegistrationMode::CimdOrDcr)
        && let Some(reg_ep) = &as_meta.registration_endpoint
    {
        parse_canonical_origin(reg_ep).map_err(OAuthError::RegistrationFailed)?;
        let payload = serde_json::json!({
            "client_name": "mcpgear",
            "redirect_uris": [redirect_uri],
            "grant_types": ["authorization_code", "refresh_token"],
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
            return Err(OAuthError::RegistrationFailed(format!(
                "DCR HTTP {}: {}",
                status.as_u16(),
                truncate_diag(&body)
            )));
        }
        let val: Value = serde_json::from_str(&body)
            .map_err(|e| OAuthError::RegistrationFailed(e.to_string()))?;
        if let Some(cid) = val.get("client_id").and_then(|v| v.as_str()) {
            return Ok(cid.to_string());
        }
    }

    Err(OAuthError::RegistrationFailed(
        "no static client_id, CIMD URL, or working DCR registration_endpoint available".into(),
    ))
}

/// Decodes unverified JWT payload claims strictly for post-login `expected_identity` inspection
/// (the token itself was received directly over TLS from the pinned `token_endpoint`).
pub fn decode_jwt_payload_claims(jwt: &str) -> Option<Value> {
    let mut parts = jwt.split('.');
    let _header = parts.next()?;
    let payload_b64 = parts.next()?;
    let _sig = parts.next()?;
    let bytes = URL_SAFE_NO_PAD.decode(payload_b64).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Verifies post-login identity claims against `ServerBinding.expected_identity`.
/// Requires exact `account_id` / `tenant_id` / `email_domain` match when configured.
pub fn verify_expected_identity(
    expected: &ExpectedIdentity,
    claims: &Value,
) -> Result<Option<String>, OAuthError> {
    let sub = claims
        .get("sub")
        .or_else(|| claims.get("account_id"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    if let Some(req_acct) = &expected.account_id {
        let actual = claims
            .get("account_id")
            .or_else(|| claims.get("sub"))
            .and_then(|v| v.as_str());
        if actual != Some(req_acct.as_str()) {
            return Err(OAuthError::IdentityMismatch(format!(
                "account_id mismatch (expected '{req_acct}', got '{actual:?}')"
            )));
        }
    }

    if let Some(req_tenant) = &expected.tenant_id {
        let actual = claims
            .get("tenant_id")
            .or_else(|| claims.get("tid"))
            .or_else(|| claims.get("org_id"))
            .and_then(|v| v.as_str());
        if actual != Some(req_tenant.as_str()) {
            return Err(OAuthError::IdentityMismatch(format!(
                "tenant_id mismatch (expected '{req_tenant}', got '{actual:?}')"
            )));
        }
    }

    if let Some(req_domain) = &expected.email_domain {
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

/// Interactive/Headless OAuth 2.1 login orchestrator.
///
/// Headless relay order:
/// 1. RFC 8628 Device Authorization Grant (if `headless` and AS advertises `device_authorization_endpoint` and quirk allows it)
/// 2. Loopback HTTP listener (`127.0.0.1:<ephemeral>/callback`), printing exact `ssh -L` command when `headless`
/// 3. Interactive stdin paste-back of callback URL (never CLI `argv`!)
#[allow(clippy::too_many_arguments)]
pub async fn run_oauth_login(
    manager: &OAuthFamilyManager,
    binding: &ServerBinding,
    resource_url: &str,
    scopes: &[String],
    configured_client_id: Option<&str>,
    cimd_url: Option<&str>,
    quirk: Option<&OAuthProviderQuirk>,
    headless: bool,
    daemon_instance: &str,
) -> Result<OAuthFamilyRecord, OAuthError> {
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

    // Relay Step 1: RFC 8628 Device Auth on headless hosts when supported
    let allow_device = quirk.map(|q| q.supports_device_flow).unwrap_or(false);
    let (client_id, tok_resp) = if headless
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
        eprintln!("  Visit: {}", dev.verification_uri_complete.as_deref().unwrap_or(&dev.verification_uri));
        eprintln!("  Code:  {}", dev.user_code);

        let deadline = Utc::now() + Duration::seconds(dev.expires_in.min(300) as i64);
        let interval = std::time::Duration::from_secs(dev.interval.clamp(2, 15));
        let mut acquired: Option<TokenResponse> = None;
        while Utc::now() < deadline {
            tokio::time::sleep(interval).await;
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
            if !txt.contains("authorization_pending") && !txt.contains("slow_down") {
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
        let auth_url =
            tx.build_authorize_url(&as_meta.authorization_endpoint, &effective_scopes, select_account)?;

        eprintln!("OAuth 2.1 PKCE login ready (listener bound on 127.0.0.1:{port}):");
        if headless {
            eprintln!("  Option A (SSH forward): ssh -L {port}:127.0.0.1:{port} <this-host>");
            eprintln!("  Option B (paste-back):  open URL below, then paste the final callback URL into stdin");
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

    // Post-login exact `expected_identity` verification (JWT id_token or userinfo_endpoint).
    let claims = if let Some(id_tok) = &tok_resp.id_token
        && let Some(c) = decode_jwt_payload_claims(id_tok)
    {
        c
    } else if let Some(ui_ep) = &as_meta.userinfo_endpoint {
        parse_canonical_origin(ui_ep).map_err(OAuthError::DiscoveryFailed)?;
        let resp = manager
            .http
            .get(ui_ep)
            .bearer_auth(&tok_resp.access_token)
            .send()
            .await
            .map_err(|e| OAuthError::IdentityMismatch(format!("userinfo fetch failed: {e}")))?;
        let body = read_bounded_text(resp).await?;
        serde_json::from_str(&body).unwrap_or(Value::Null)
    } else {
        Value::Null
    };

    let verified_subject = match verify_expected_identity(expected_identity, &claims) {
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
        updated_at: Utc::now(),
    };

    manager.commit_record(record, None).await
}

async fn await_callback_or_stdin(
    listener: TcpListener,
    tx: &OAuthTransaction,
) -> Result<String, OAuthError> {
    let mut stdin_lines = BufReader::new(tokio::io::stdin()).lines();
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
                reader.read_line(&mut request_line).await?;
                let path = request_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("/");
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
            line_res = stdin_lines.next_line() => {
                if let Ok(Some(line)) = line_res
                    && !line.trim().is_empty()
                {
                    return tx.extract_and_verify_code(&line);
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
        // RFC 7636 Appendix B test vector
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
    fn expected_identity_requires_exact_account_and_tenant() {
        let expected = ExpectedIdentity {
            account_id: Some("usr_dev_123".into()),
            tenant_id: Some("org_dev".into()),
            email_domain: Some("dev.example.com".into()),
        };
        let good = json!({
            "sub": "usr_dev_123",
            "tenant_id": "org_dev",
            "email": "bot@dev.example.com"
        });
        assert_eq!(
            verify_expected_identity(&expected, &good).unwrap(),
            Some("usr_dev_123".into())
        );

        let wrong_acct = json!({
            "sub": "usr_personal_999",
            "tenant_id": "org_dev",
            "email": "me@dev.example.com"
        });
        assert!(matches!(
            verify_expected_identity(&expected, &wrong_acct),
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

        let bad_state = "http://127.0.0.1:43210/callback?code=abc123&state=wrong";
        assert!(tx.extract_and_verify_code(bad_state).is_err());

        let bad_port = format!(
            "http://127.0.0.1:9999/callback?code=abc123&state={}",
            tx.state
        );
        assert!(tx.extract_and_verify_code(&bad_port).is_err());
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
            client_id: "cid-1".into(),
            token_endpoint: "https://auth.example.com/token".into(),
            revocation_endpoint: None,
            access_token: "tok-v1".into(),
            refresh_token: Some("ref-v1".into()),
            expires_at: Some(Utc::now() + Duration::hours(1)),
            scopes: vec!["read".into()],
            verified_subject: Some("dev-1".into()),
            updated_at: Utc::now(),
        };
        let saved1 = mgr.commit_record(rec.clone(), None).await.unwrap();
        assert_eq!(saved1.generation, 1);

        let mut rec2 = saved1.clone();
        rec2.access_token = "tok-v2".into();
        let saved2 = mgr.commit_record(rec2, Some(1)).await.unwrap();
        assert_eq!(saved2.generation, 2);

        // Stale generation 1 commit MUST fail with GenerationConflict!
        let mut stale = saved1;
        stale.access_token = "stale-tok".into();
        assert!(matches!(
            mgr.commit_record(stale, Some(1)).await,
            Err(OAuthError::GenerationConflict)
        ));
    }
}
