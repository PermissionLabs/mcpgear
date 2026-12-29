use mcpgear_core::config::{MachineConfig, SecretBrokerConfig};
use mcpgear_core::redact::{RedactChannel, SecretScrubber};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Owned secret string zeroized on drop.
/// Note: third-party HTTP library copies and OS crash dumps remain outside `zeroize` coverage.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(val: String) -> Self {
        Self(val)
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

/// Keeps secrets in memory out of crash dumps. Only the soft limit changes, so a child process can
/// raise it again for itself.
pub fn disable_core_dumps() {
    #[cfg(unix)]
    unsafe {
        let mut limit: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) == 0 {
            limit.rlim_cur = 0;
            libc::setrlimit(libc::RLIMIT_CORE, &limit);
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("secret_ref '{0}' is not allowed by machine binding")]
    NotBound(String),
    #[error("env var '{0}' is not in machine.toml env_allowlist")]
    EnvNotAllowlisted(String),
    #[error("env var '{0}' is unset")]
    EnvUnset(String),
    #[error("unknown exec broker alias '{0}'")]
    UnknownBroker(String),
    #[error("broker key '{key}' rejected by alias '{alias}' pattern")]
    InvalidBrokerKey { alias: String, key: String },
    #[error("broker binary '{path}' sha256 mismatch")]
    BrokerHashMismatch { path: String },
    #[error("broker '{alias}' timed out after {timeout_ms}ms")]
    BrokerTimeout { alias: String, timeout_ms: u64 },
    #[error("broker '{alias}' output exceeded max_output_bytes ({max_bytes})")]
    BrokerOutputTooLarge { alias: String, max_bytes: usize },
    #[error("broker '{alias}' failed (exit {code:?}): {stderr}")]
    BrokerFailed {
        alias: String,
        code: Option<i32>,
        stderr: String,
    },
    #[error("keychain store unavailable or locked: {0}")]
    StoreLockedOrUnavailable(String),
    #[error("invalid secret_ref format: {0}")]
    InvalidRef(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Resolves a bound `secret_ref` (`exec://<alias>/<key>`, `env://<VAR>`, `keychain://<item>`)
/// strictly against `machine.toml` allowlists without holding a write lock during broker execution.
/// Caller MUST register the returned `SecretString` in `SecretScrubber` immediately.
pub async fn resolve_secret_ref_unregistered(
    machine: &MachineConfig,
    server_id: &str,
    secret_ref: &str,
    scrubber_snapshot: &SecretScrubber,
) -> Result<SecretString, AuthError> {
    let binding = machine
        .bindings
        .get(server_id)
        .ok_or_else(|| AuthError::NotBound(secret_ref.to_string()))?;
    if !binding.allowed_secret_refs.contains(secret_ref) {
        return Err(AuthError::NotBound(secret_ref.to_string()));
    }

    if let Some(var) = secret_ref.strip_prefix("env://") {
        if !machine.env_allowlist.vars.contains(var) {
            return Err(AuthError::EnvNotAllowlisted(var.to_string()));
        }
        let val = std::env::var(var).map_err(|_| AuthError::EnvUnset(var.to_string()))?;
        Ok(SecretString::new(val))
    } else if let Some(rest) = secret_ref.strip_prefix("exec://") {
        let (alias, key) = rest
            .split_once('/')
            .ok_or_else(|| AuthError::InvalidRef(secret_ref.to_string()))?;
        let broker = machine
            .secret_brokers
            .get(alias)
            .ok_or_else(|| AuthError::UnknownBroker(alias.to_string()))?;
        run_exec_broker(alias, broker, key, scrubber_snapshot).await
    } else if let Some(item) = secret_ref.strip_prefix("keychain://") {
        resolve_keychain_item(&machine.machine_id, item).await
    } else {
        Err(AuthError::InvalidRef(secret_ref.to_string()))
    }
}

/// Convenience helper for tests/single-threaded callers that resolves and registers in one step.
pub async fn resolve_secret_ref(
    machine: &MachineConfig,
    server_id: &str,
    secret_ref: &str,
    scrubber: &mut SecretScrubber,
) -> Result<SecretString, AuthError> {
    let secret = resolve_secret_ref_unregistered(machine, server_id, secret_ref, scrubber).await?;
    scrubber.register_secret(server_id, secret.expose());
    Ok(secret)
}

async fn run_exec_broker(
    alias: &str,
    broker: &SecretBrokerConfig,
    key: &str,
    scrubber: &SecretScrubber,
) -> Result<SecretString, AuthError> {
    let anchored = format!("^(?:{})$", broker.key_pattern);
    let re = regex::Regex::new(&anchored).map_err(|_| AuthError::InvalidBrokerKey {
        alias: alias.to_string(),
        key: key.to_string(),
    })?;
    if !re.is_match(key) {
        return Err(AuthError::InvalidBrokerKey {
            alias: alias.to_string(),
            key: key.to_string(),
        });
    }

    let argv0 = broker
        .argv
        .first()
        .ok_or_else(|| AuthError::InvalidRef(format!("empty argv for broker {alias}")))?;

    if let Some(expected_sha) = &broker.binary_sha256 {
        let bin_bytes = std::fs::read(Path::new(argv0))?;
        let mut hasher = Sha256::new();
        hasher.update(&bin_bytes);
        let actual = hex::encode(hasher.finalize());
        if !actual.eq_ignore_ascii_case(expected_sha) {
            return Err(AuthError::BrokerHashMismatch {
                path: argv0.clone(),
            });
        }
    }

    // Substitute `{key}` inside individual argv elements — NEVER invoke a shell!
    let args: Vec<String> = broker.argv[1..]
        .iter()
        .map(|arg| arg.replace("{key}", key))
        .collect();

    let mut cmd = Command::new(argv0);
    cmd.args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .env_clear();

    // Minimal scrubbed environment for broker process
    for keep in ["PATH", "HOME", "LANG", "TMPDIR", "USER"] {
        if let Ok(v) = std::env::var(keep) {
            cmd.env(keep, v);
        }
    }

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take().expect("piped stdout");
    let stderr_pipe = child.stderr.take().expect("piped stderr");
    let max_bytes = broker.max_output_bytes;

    let read_fut = async move {
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let mut limited_out = stdout_pipe.take((max_bytes + 1) as u64);
        let mut limited_err = stderr_pipe.take(4096);
        let (r1, r2, status) = tokio::join!(
            limited_out.read_to_end(&mut out_buf),
            limited_err.read_to_end(&mut err_buf),
            child.wait()
        );
        r1?;
        r2?;
        Ok::<_, std::io::Error>((out_buf, err_buf, status?))
    };

    let (out_buf, err_buf, status) =
        tokio::time::timeout(Duration::from_millis(broker.timeout_ms), read_fut)
            .await
            .map_err(|_| AuthError::BrokerTimeout {
                alias: alias.to_string(),
                timeout_ms: broker.timeout_ms,
            })??;

    if out_buf.len() > max_bytes {
        return Err(AuthError::BrokerOutputTooLarge {
            alias: alias.to_string(),
            max_bytes,
        });
    }

    if !status.success() {
        let raw_err = String::from_utf8_lossy(&err_buf);
        let safe_err = scrubber.scrub_text(raw_err.trim(), RedactChannel::Diagnostic);
        return Err(AuthError::BrokerFailed {
            alias: alias.to_string(),
            code: status.code(),
            stderr: safe_err,
        });
    }

    let value = String::from_utf8_lossy(&out_buf)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    Ok(SecretString::new(value))
}

#[cfg(target_os = "macos")]
async fn resolve_keychain_item(machine_id: &str, item: &str) -> Result<SecretString, AuthError> {
    if item.is_empty()
        || !item
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(AuthError::InvalidRef(format!("keychain://{item}")));
    }
    let service = format!("io.permissionlabs.mcpgear.{machine_id}");
    let out = Command::new("/usr/bin/security")
        .args(["find-generic-password", "-s", &service, "-a", item, "-w"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(AuthError::StoreLockedOrUnavailable(err.trim().to_string()));
    }
    let val = String::from_utf8_lossy(&out.stdout)
        .trim_end_matches(&['\r', '\n'][..])
        .to_string();
    Ok(SecretString::new(val))
}

#[cfg(not(target_os = "macos"))]
async fn resolve_keychain_item(_machine_id: &str, _item: &str) -> Result<SecretString, AuthError> {
    Err(AuthError::StoreLockedOrUnavailable(
        "keychain:// is supported on macOS in v0.1; use exec:// or allowlisted env:// on Linux"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::config::*;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn resolves_exec_broker_without_shell_and_registers_scrubber() {
        let mut brokers = BTreeMap::new();
        brokers.insert(
            "echo-broker".into(),
            SecretBrokerConfig {
                argv: vec!["/bin/echo".into(), "tok_{key}_secretvalue".into()],
                key_pattern: "^[a-z0-9_]+$".into(),
                timeout_ms: 2000,
                max_output_bytes: 1024,
                binary_sha256: None,
            },
        );
        let mut bindings = BTreeMap::new();
        bindings.insert(
            "demo".into(),
            ServerBinding {
                repo: None,
                credential_class: CredentialClass::Dev,
                canonical_origin: Some("https://demo.example".into()),
                resource: None,
                issuer: None,
                expected_identity: None,
                allowed_secret_refs: ["exec://echo-broker/api_key".into()].into_iter().collect(),
                allowed_env_refs: BTreeMap::new(),
                command: None,
                argv: None,
                command_sha256: None,
                remote_server: None,
            },
        );
        let machine = MachineConfig {
            schema_version: 1,
            machine_id: "test-host".into(),
            trust_tier: TrustTier::Personal,
            max_credential_classes: [CredentialClass::Dev].into_iter().collect(),
            headless: false,
            lock_write: true,
            approver_keys: vec![],
            secret_brokers: brokers,
            env_allowlist: EnvAllowlist::default(),
            adapters: AdapterMachineConfigs::default(),
            bindings,
            gateway: None,
        };
        let mut scrubber = SecretScrubber::new();
        let secret = resolve_secret_ref(&machine, "demo", "exec://echo-broker/api_key", &mut scrubber)
            .await
            .unwrap();
        assert_eq!(secret.expose(), "tok_api_key_secretvalue");
        assert_eq!(
            scrubber.scrub_text("leak tok_api_key_secretvalue here", RedactChannel::ToolResult),
            "leak [REDACTED:demo] here"
        );
    }
}
