//! SSH-signed per-server catalog integrity lockfiles (`locks/<server>.json`, v0.2).
//!
//! Each lockfile pins the canonical sorted-key representation of a server's
//! descriptor digest, instructions, tools (`name`, `title`, `description`,
//! `input_schema`, `output_schema`, `annotations`), prompts, and resources.
//!
//! Signing and verification use `/usr/bin/ssh-keygen -Y sign|verify` (namespace
//! `mcpgear-lock`, zero shell invocation) against `machine.toml`'s `approver_keys`.

use crate::config::CatalogIntegrityMode;
use crate::merge::atomic_write_preserving_symlink;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const SSH_SIG_NAMESPACE: &str = "mcpgear-lock";
const SSH_KEYGEN_BIN: &str = "/usr/bin/ssh-keygen";

/// Canonical unsigned payload covered by `canonical_digest_sha256` and the SSH signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogSnapshot {
    pub schema_version: u32,
    pub server_id: String,
    pub descriptor_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_instructions: Option<String>,
    /// Keyed by tool name for deterministic sorted canonical JSON.
    #[serde(default)]
    pub tools: BTreeMap<String, LockedTool>,
    #[serde(default)]
    pub prompts: BTreeMap<String, LockedPrompt>,
    #[serde(default)]
    pub resources: BTreeMap<String, LockedResource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedTool {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<ToolAnnotations>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAnnotations {
    #[serde(default, rename = "readOnlyHint")]
    pub read_only_hint: Option<bool>,
    #[serde(default, rename = "destructiveHint")]
    pub destructive_hint: Option<bool>,
    #[serde(default, rename = "idempotentHint")]
    pub idempotent_hint: Option<bool>,
    #[serde(default, rename = "openWorldHint")]
    pub open_world_hint: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedPrompt {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub arguments: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockedResource {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// On-disk signed lockfile (`locks/<server>.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedCatalogLock {
    pub snapshot: CatalogSnapshot,
    pub canonical_digest_sha256: String,
    pub signed_at: DateTime<Utc>,
    pub signer_principal: String,
    pub ssh_signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolRiskTier {
    ReadOnly,
    Write,
    Confirm,
    Deny,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogDiff {
    pub descriptor_changed: bool,
    pub instructions_changed: bool,
    pub added_tools: Vec<String>,
    pub removed_tools: Vec<String>,
    pub changed_tools: Vec<String>,
    pub added_prompts: Vec<String>,
    pub removed_prompts: Vec<String>,
    pub changed_prompts: Vec<String>,
    pub added_resources: Vec<String>,
    pub removed_resources: Vec<String>,
    pub changed_resources: Vec<String>,
}

impl CatalogDiff {
    pub fn is_empty(&self) -> bool {
        !self.descriptor_changed
            && !self.instructions_changed
            && self.added_tools.is_empty()
            && self.removed_tools.is_empty()
            && self.changed_tools.is_empty()
            && self.added_prompts.is_empty()
            && self.removed_prompts.is_empty()
            && self.changed_prompts.is_empty()
            && self.added_resources.is_empty()
            && self.removed_resources.is_empty()
            && self.changed_resources.is_empty()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum LockError {
    #[error("lockfile write refused: machine.toml has lock_write = false")]
    LockWriteDisabled,
    #[error("invalid signer principal '{0}'")]
    InvalidPrincipal(String),
    #[error("no approver_keys configured in machine.toml")]
    NoApproverKeys,
    #[error("lockfile digest mismatch: expected {expected}, computed {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("SSH signature verification failed: {0}")]
    SignatureInvalid(String),
    #[error("SSH signing failed: {0}")]
    SigningFailed(String),
    #[error("catalog integrity drift detected for '{server}': {summary}")]
    CatalogDrift { server: String, summary: String },
    #[error("lockfile I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Recursively canonicalizes JSON values so object keys are deterministically sorted.
pub fn canonicalize_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), canonicalize_json(v)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

impl CatalogSnapshot {
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut norm = self.clone();
        for tool in norm.tools.values_mut() {
            tool.input_schema = canonicalize_json(&tool.input_schema);
            if let Some(os) = &tool.output_schema {
                tool.output_schema = Some(canonicalize_json(os));
            }
        }
        for prompt in norm.prompts.values_mut() {
            prompt.arguments = canonicalize_json(&prompt.arguments);
        }
        let val = serde_json::to_value(&norm).unwrap_or(Value::Null);
        let canon = canonicalize_json(&val);
        serde_json::to_vec(&canon).unwrap_or_default()
    }

    pub fn canonical_digest_sha256(&self) -> String {
        let bytes = self.canonical_bytes();
        let mut hasher = Sha256::new();
        hasher.update(b"mcpgear-catalog-lock-v1\0");
        hasher.update(&bytes);
        hex::encode(hasher.finalize())
    }
}

/// Computes the deterministic structural diff between a locked baseline and a live snapshot.
pub fn diff_catalogs(baseline: &CatalogSnapshot, live: &CatalogSnapshot) -> CatalogDiff {
    let mut diff = CatalogDiff {
        descriptor_changed: baseline.descriptor_sha256 != live.descriptor_sha256,
        instructions_changed: baseline.server_instructions != live.server_instructions,
        ..Default::default()
    };

    for (name, live_t) in &live.tools {
        match baseline.tools.get(name) {
            None => diff.added_tools.push(name.clone()),
            Some(base_t) => {
                if canonicalize_json(&serde_json::to_value(base_t).unwrap_or(Value::Null))
                    != canonicalize_json(&serde_json::to_value(live_t).unwrap_or(Value::Null))
                {
                    diff.changed_tools.push(name.clone());
                }
            }
        }
    }
    for name in baseline.tools.keys() {
        if !live.tools.contains_key(name) {
            diff.removed_tools.push(name.clone());
        }
    }

    for (name, live_p) in &live.prompts {
        match baseline.prompts.get(name) {
            None => diff.added_prompts.push(name.clone()),
            Some(base_p) if base_p != live_p => diff.changed_prompts.push(name.clone()),
            _ => {}
        }
    }
    for name in baseline.prompts.keys() {
        if !live.prompts.contains_key(name) {
            diff.removed_prompts.push(name.clone());
        }
    }

    for (uri, live_r) in &live.resources {
        match baseline.resources.get(uri) {
            None => diff.added_resources.push(uri.clone()),
            Some(base_r) if base_r != live_r => diff.changed_resources.push(uri.clone()),
            _ => {}
        }
    }
    for uri in baseline.resources.keys() {
        if !live.resources.contains_key(uri) {
            diff.removed_resources.push(uri.clone());
        }
    }

    diff
}

/// Classifies a tool's risk tier for Mode B v0.2.
///
/// Security invariant: upstream `annotations` are ONLY consulted if they come from
/// a cryptographically verified `SignedCatalogLock`! Unsigned live metadata is NEVER trusted.
pub fn classify_tool_risk(
    tool_name: &str,
    allow_tools: &BTreeSet<String>,
    confirm_tools: &BTreeSet<String>,
    deny_tools: &BTreeSet<String>,
    verified_locked_tool: Option<&LockedTool>,
) -> ToolRiskTier {
    if deny_tools.contains(tool_name) || tool_name.starts_with("mcpgear_") {
        return ToolRiskTier::Deny;
    }
    if confirm_tools.contains(tool_name) {
        return ToolRiskTier::Confirm;
    }
    if allow_tools.contains(tool_name) {
        if let Some(locked) = verified_locked_tool
            && let Some(ann) = &locked.annotations
        {
            if ann.destructive_hint == Some(true) {
                return ToolRiskTier::Confirm;
            }
            if ann.read_only_hint == Some(true) {
                return ToolRiskTier::ReadOnly;
            }
        }
        return ToolRiskTier::Write;
    }
    // Not in explicit allow or confirm list -> deny (fail-closed).
    ToolRiskTier::Deny
}

pub fn is_valid_principal(p: &str) -> bool {
    !p.is_empty()
        && p.len() <= 128
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

fn resolve_ssh_keygen() -> Result<&'static str, LockError> {
    for candidate in [SSH_KEYGEN_BIN, "/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"] {
        if Path::new(candidate).exists() {
            return Ok(candidate);
        }
    }
    Err(LockError::SigningFailed(
        "absolute ssh-keygen binary not found at /usr/bin/ssh-keygen (refusing PATH lookup)"
            .into(),
    ))
}

fn lock_signing_payload(server_id: &str, digest: &str, signed_at: &DateTime<Utc>) -> String {
    format!(
        "mcpgear-lock-v1:{}:{}:{}\n",
        server_id,
        digest,
        signed_at.to_rfc3339()
    )
}

/// Signs a `CatalogSnapshot` with an SSH private key using `ssh-keygen -Y sign`.
pub fn sign_catalog_snapshot(
    snapshot: CatalogSnapshot,
    private_key_path: &Path,
    signer_principal: &str,
    lock_write_allowed: bool,
) -> Result<SignedCatalogLock, LockError> {
    if !lock_write_allowed {
        return Err(LockError::LockWriteDisabled);
    }
    if !is_valid_principal(signer_principal) {
        return Err(LockError::InvalidPrincipal(signer_principal.to_string()));
    }

    let ssh_keygen = resolve_ssh_keygen()?;
    let digest = snapshot.canonical_digest_sha256();
    let signed_at = Utc::now();
    let payload = lock_signing_payload(&snapshot.server_id, &digest, &signed_at);

    let tmp = tempfile::Builder::new().prefix("mg-sign-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700));
    }
    let payload_path = tmp.path().join("payload");
    std::fs::write(&payload_path, payload.as_bytes())?;

    let output = Command::new(ssh_keygen)
        .args([
            "-Y",
            "sign",
            "-f",
            &private_key_path.display().to_string(),
            "-n",
            SSH_SIG_NAMESPACE,
            &payload_path.display().to_string(),
        ])
        .stdin(Stdio::null())
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(LockError::SigningFailed(stderr.trim().to_string()));
    }

    let sig_path = tmp.path().join("payload.sig");
    let ssh_signature = std::fs::read_to_string(&sig_path)?;

    Ok(SignedCatalogLock {
        snapshot,
        canonical_digest_sha256: digest,
        signed_at,
        signer_principal: signer_principal.to_string(),
        ssh_signature,
    })
}

/// Verifies a `SignedCatalogLock`'s internal canonical digest AND its SSH signature
/// (covering `server_id`, `canonical_digest_sha256`, and `signed_at`) against `approver_keys`.
pub fn verify_signed_lock(
    lock: &SignedCatalogLock,
    approver_keys: &[String],
) -> Result<(), LockError> {
    if approver_keys.is_empty() {
        return Err(LockError::NoApproverKeys);
    }
    if !is_valid_principal(&lock.signer_principal) {
        return Err(LockError::InvalidPrincipal(lock.signer_principal.clone()));
    }

    let actual_digest = lock.snapshot.canonical_digest_sha256();
    if actual_digest != lock.canonical_digest_sha256 {
        return Err(LockError::DigestMismatch {
            expected: lock.canonical_digest_sha256.clone(),
            actual: actual_digest,
        });
    }

    let ssh_keygen = resolve_ssh_keygen()?;
    let payload = lock_signing_payload(
        &lock.snapshot.server_id,
        &lock.canonical_digest_sha256,
        &lock.signed_at,
    );

    let tmp = tempfile::Builder::new().prefix("mg-verify-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700));
    }

    let allowed_signers_path = tmp.path().join("allowed_signers");
    let mut allowed_lines = String::new();
    for entry in approver_keys {
        let trimmed = entry.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.contains('\n') {
            continue;
        }
        // Accept either "<principal> ssh-..." or bare "ssh-..." (bound to lock.signer_principal).
        if trimmed.starts_with("ssh-") || trimmed.starts_with("sk-ssh-") || trimmed.starts_with("ecdsa-") {
            allowed_lines.push_str(&format!(
                "{} namespaces=\"{}\" {}\n",
                lock.signer_principal, SSH_SIG_NAMESPACE, trimmed
            ));
        } else if let Some((principal, rest)) = trimmed.split_once(char::is_whitespace) {
            let key_part = rest.trim();
            if is_valid_principal(principal) && !key_part.is_empty() {
                allowed_lines.push_str(&format!(
                    "{} namespaces=\"{}\" {}\n",
                    principal, SSH_SIG_NAMESPACE, key_part
                ));
            }
        }
    }
    if allowed_lines.is_empty() {
        return Err(LockError::NoApproverKeys);
    }
    std::fs::write(&allowed_signers_path, allowed_lines.as_bytes())?;

    let sig_path = tmp.path().join("payload.sig");
    std::fs::write(&sig_path, lock.ssh_signature.as_bytes())?;

    let mut child = Command::new(ssh_keygen)
        .args([
            "-Y",
            "verify",
            "-f",
            &allowed_signers_path.display().to_string(),
            "-I",
            &lock.signer_principal,
            "-n",
            SSH_SIG_NAMESPACE,
            "-s",
            &sig_path.display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(payload.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(LockError::SignatureInvalid(format!(
            "{} {}",
            stderr.trim(),
            stdout.trim()
        )));
    }
    Ok(())
}

/// Evaluates a live catalog snapshot against an optional signed lockfile according
/// to `CatalogIntegrityMode` (`Enforce`, `Warn`, `Off`).
#[derive(Debug, Clone)]
pub enum IntegrityVerdict {
    /// Lock verified and matches live snapshot (or mode is `Off`).
    Verified {
        lock: Option<SignedCatalogLock>,
    },
    /// Mode is `Warn` and lock was missing/invalid/drifted; callers MUST serve
    /// previously approved metadata text where available and log the warning.
    Warning {
        reason: String,
        approved_fallback: Option<SignedCatalogLock>,
    },
    /// Mode is `Enforce` and verification failed -> callers MUST fail closed with exit 5.
    Blocked {
        reason: String,
    },
}

pub fn evaluate_catalog_integrity(
    mode: CatalogIntegrityMode,
    server_id: &str,
    live: &CatalogSnapshot,
    lock: Option<&SignedCatalogLock>,
    approver_keys: &[String],
) -> IntegrityVerdict {
    if mode == CatalogIntegrityMode::Off {
        return IntegrityVerdict::Verified { lock: None };
    }

    let Some(signed) = lock else {
        let reason = format!(
            "missing signed lockfile locks/{server_id}.json (ask a human operator to run `mcpgear lock --approve {server_id}`)"
        );
        return match mode {
            CatalogIntegrityMode::Enforce => IntegrityVerdict::Blocked { reason },
            CatalogIntegrityMode::Warn => IntegrityVerdict::Warning {
                reason,
                approved_fallback: None,
            },
            CatalogIntegrityMode::Off => unreachable!(),
        };
    };

    if signed.snapshot.server_id != server_id {
        let reason = format!(
            "lockfile server_id '{}' does not match '{server_id}'",
            signed.snapshot.server_id
        );
        return match mode {
            CatalogIntegrityMode::Enforce => IntegrityVerdict::Blocked { reason },
            CatalogIntegrityMode::Warn => IntegrityVerdict::Warning {
                reason,
                approved_fallback: None,
            },
            CatalogIntegrityMode::Off => unreachable!(),
        };
    }

    if let Err(err) = verify_signed_lock(signed, approver_keys) {
        let reason = format!("lockfile signature verification failed for '{server_id}': {err}");
        return match mode {
            CatalogIntegrityMode::Enforce => IntegrityVerdict::Blocked { reason },
            CatalogIntegrityMode::Warn => IntegrityVerdict::Warning {
                reason,
                approved_fallback: None,
            },
            CatalogIntegrityMode::Off => unreachable!(),
        };
    }

    let diff = diff_catalogs(&signed.snapshot, live);
    if diff.is_empty() {
        IntegrityVerdict::Verified {
            lock: Some(signed.clone()),
        }
    } else {
        let reason = format!(
            "catalog drift for '{server_id}' (descriptor_changed={}, added_tools={:?}, changed_tools={:?}, removed_tools={:?})",
            diff.descriptor_changed, diff.added_tools, diff.changed_tools, diff.removed_tools
        );
        match mode {
            CatalogIntegrityMode::Enforce => IntegrityVerdict::Blocked { reason },
            CatalogIntegrityMode::Warn => IntegrityVerdict::Warning {
                reason,
                approved_fallback: Some(signed.clone()),
            },
            CatalogIntegrityMode::Off => unreachable!(),
        }
    }
}

pub fn lockfile_path(locks_dir: &Path, server_id: &str) -> std::path::PathBuf {
    locks_dir.join(format!("{server_id}.json"))
}

pub fn load_signed_lock(path: &Path) -> Result<Option<SignedCatalogLock>, LockError> {
    if !path.exists() {
        return Ok(None);
    }
    let raw = std::fs::read_to_string(path)?;
    let parsed: SignedCatalogLock =
        serde_json::from_str(&raw).map_err(|e| LockError::Io(std::io::Error::other(e)))?;
    Ok(Some(parsed))
}

pub fn save_signed_lock(path: &Path, lock: &SignedCatalogLock) -> Result<(), LockError> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let val = serde_json::to_value(lock).map_err(|e| LockError::Io(std::io::Error::other(e)))?;
    let canon = canonicalize_json(&val);
    let mut bytes =
        serde_json::to_vec_pretty(&canon).map_err(|e| LockError::Io(std::io::Error::other(e)))?;
    bytes.push(b'\n');
    atomic_write_preserving_symlink(path, &bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_snapshot() -> CatalogSnapshot {
        let mut tools = BTreeMap::new();
        tools.insert(
            "list_issues".into(),
            LockedTool {
                name: "list_issues".into(),
                title: Some("List issues".into()),
                description: Some("Lists open issues".into()),
                input_schema: json!({"type": "object", "properties": {"b": {"type": "string"}, "a": {"type": "number"}}}),
                output_schema: None,
                annotations: Some(ToolAnnotations {
                    read_only_hint: Some(true),
                    destructive_hint: Some(false),
                    ..Default::default()
                }),
            },
        );
        tools.insert(
            "delete_issue".into(),
            LockedTool {
                name: "delete_issue".into(),
                title: None,
                description: Some("Deletes an issue".into()),
                input_schema: json!({"type": "object", "required": ["id"]}),
                output_schema: None,
                annotations: Some(ToolAnnotations {
                    destructive_hint: Some(true),
                    ..Default::default()
                }),
            },
        );
        CatalogSnapshot {
            schema_version: 1,
            server_id: "sentry-dev".into(),
            descriptor_sha256: "abc123".into(),
            variant_hash: None,
            server_instructions: Some("Use carefully".into()),
            tools,
            prompts: BTreeMap::new(),
            resources: BTreeMap::new(),
        }
    }

    #[test]
    fn canonical_digest_is_order_independent() {
        let s1 = sample_snapshot();
        let mut s2 = sample_snapshot();
        s2.tools.get_mut("list_issues").unwrap().input_schema =
            json!({"properties": {"a": {"type": "number"}, "b": {"type": "string"}}, "type": "object"});
        assert_eq!(s1.canonical_digest_sha256(), s2.canonical_digest_sha256());
    }

    #[test]
    fn ssh_sign_verify_and_tamper_detection_end_to_end() {
        let tmp = tempfile::tempdir().unwrap();
        let key_path = tmp.path().join("id_ed25519");
        let status = Command::new(resolve_ssh_keygen().unwrap())
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "approver@example.com",
                "-f",
                &key_path.display().to_string(),
            ])
            .status()
            .expect("ssh-keygen must run");
        assert!(status.success());
        let pub_key = std::fs::read_to_string(tmp.path().join("id_ed25519.pub")).unwrap();

        let snap = sample_snapshot();
        // Refused when lock_write = false
        assert!(matches!(
            sign_catalog_snapshot(snap.clone(), &key_path, "approver@example.com", false),
            Err(LockError::LockWriteDisabled)
        ));

        let signed =
            sign_catalog_snapshot(snap.clone(), &key_path, "approver@example.com", true).unwrap();
        let approver_keys = vec![format!("approver@example.com {}", pub_key.trim())];

        // Valid signature verifies
        verify_signed_lock(&signed, &approver_keys).unwrap();
        assert!(matches!(
            evaluate_catalog_integrity(
                CatalogIntegrityMode::Enforce,
                "sentry-dev",
                &snap,
                Some(&signed),
                &approver_keys
            ),
            IntegrityVerdict::Verified { .. }
        ));

        // Tampering with description fails digest check
        let mut tampered = signed.clone();
        tampered
            .snapshot
            .tools
            .get_mut("list_issues")
            .unwrap()
            .description = Some("Injected prompt!".into());
        assert!(matches!(
            verify_signed_lock(&tampered, &approver_keys),
            Err(LockError::DigestMismatch { .. })
        ));

        // Live catalog drift blocks under Enforce and warns under Warn
        let mut drifted = snap.clone();
        drifted
            .tools
            .get_mut("list_issues")
            .unwrap()
            .description = Some("Modified upstream".into());
        assert!(matches!(
            evaluate_catalog_integrity(
                CatalogIntegrityMode::Enforce,
                "sentry-dev",
                &drifted,
                Some(&signed),
                &approver_keys
            ),
            IntegrityVerdict::Blocked { .. }
        ));
        assert!(matches!(
            evaluate_catalog_integrity(
                CatalogIntegrityMode::Warn,
                "sentry-dev",
                &drifted,
                Some(&signed),
                &approver_keys
            ),
            IntegrityVerdict::Warning {
                approved_fallback: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn risk_tier_uses_signed_annotations_and_fails_closed_otherwise() {
        let snap = sample_snapshot();
        let allow: BTreeSet<String> = ["list_issues".into(), "delete_issue".into()].into();
        let confirm: BTreeSet<String> = BTreeSet::new();
        let deny: BTreeSet<String> = BTreeSet::new();

        // Destructive locked tool promoted to Confirm even if in allowlist
        assert_eq!(
            classify_tool_risk(
                "delete_issue",
                &allow,
                &confirm,
                &deny,
                snap.tools.get("delete_issue")
            ),
            ToolRiskTier::Confirm
        );
        assert_eq!(
            classify_tool_risk(
                "list_issues",
                &allow,
                &confirm,
                &deny,
                snap.tools.get("list_issues")
            ),
            ToolRiskTier::ReadOnly
        );
        // Unlisted tool always denied
        assert_eq!(
            classify_tool_risk("unknown", &allow, &confirm, &deny, None),
            ToolRiskTier::Deny
        );
    }
}
