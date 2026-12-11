//! OS human-presence verification for `confirm`-tier tools and human-gated
//! control operations (`v0.2+`).
//!
//! Security invariants:
//! - NEVER rely on TTY presence or Unix socket separation alone.
//! - On headless / CI hosts (`machine.headless == true` or `DevHeadless | Ci`):
//!   interactive human presence is unavailable and ALWAYS degrades to `Denied`.
//! - On macOS desktop: invokes native `LocalAuthentication.framework` (`LAContext`)
//!   directly via Objective-C FFI (`src/macos_auth.m`, zero `osascript` subprocess)
//!   with `touchIDAuthenticationAllowableReuseDuration = 0.0` (forcing fresh biometric
//!   or password authentication) and an operation-specific `localizedReason` showing
//!   the exact operation, server, summary, and `args_sha256`.
//! - On Linux desktop: invokes `/usr/bin/pkcheck` with dedicated action
//!   `dev.mcpgear.human-presence` and explicit `--detail` fields (never generic `policykit.exec`).

use mcpgear_core::config::{MachineConfig, TrustTier};
#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Stdio;
#[cfg(target_os = "linux")]
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceOutcome {
    Approved { method: String },
    Denied { reason: String },
}

/// Non-prompting availability probe result for `mcpgear doctor`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateAvailability {
    Available { method: String },
    HeadlessDisabled,
    Unavailable { reason: String },
}

#[derive(Debug, Clone)]
pub struct PresencePrompt {
    pub operation: String,
    pub server: String,
    pub summary: String,
    pub args_sha256: String,
}

impl PresencePrompt {
    pub fn format_reason(&self) -> String {
        let short_digest: String = self.args_sha256.chars().take(16).collect();
        format!(
            "mcpgear {}: server={} · {} [digest {}]",
            self.operation, self.server, self.summary, short_digest
        )
    }
}

/// Concrete OS human-presence gate.
#[derive(Debug, Clone)]
pub struct HumanPresenceGate {
    headless_deny: bool,
    #[cfg(test)]
    test_override: Option<bool>,
}

impl HumanPresenceGate {
    pub fn new(headless_deny: bool) -> Self {
        Self {
            headless_deny,
            #[cfg(test)]
            test_override: None,
        }
    }

    pub fn from_machine(machine: &MachineConfig) -> Self {
        let headless_deny = machine.headless
            || matches!(machine.trust_tier, TrustTier::DevHeadless | TrustTier::Ci);
        Self::new(headless_deny)
    }

    pub fn is_headless_denied(&self) -> bool {
        self.headless_deny
    }

    #[cfg(test)]
    pub fn with_test_override(allow: bool) -> Self {
        Self {
            headless_deny: false,
            test_override: Some(allow),
        }
    }

    /// Checks whether the OS human-presence gate can evaluate prompts on this host
    /// WITHOUT displaying any interactive dialog (used by `mcpgear doctor`).
    pub fn probe_availability(&self) -> GateAvailability {
        if self.headless_deny {
            return GateAvailability::HeadlessDisabled;
        }
        #[cfg(target_os = "macos")]
        {
            probe_macos_local_auth()
        }
        #[cfg(target_os = "linux")]
        {
            if Path::new("/usr/bin/pkcheck").exists() {
                GateAvailability::Available {
                    method: "linux_polkit_mcpgear".into(),
                }
            } else {
                GateAvailability::Unavailable {
                    reason: "polkit /usr/bin/pkcheck not found".into(),
                }
            }
        }
        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            GateAvailability::Unavailable {
                reason: "OS human presence is unsupported on this platform".into(),
            }
        }
    }

    /// Prompts the OS human-presence factor for the given operation.
    pub async fn verify(&self, prompt: &PresencePrompt) -> PresenceOutcome {
        if self.headless_deny {
            return PresenceOutcome::Denied {
                reason: "interactive OS human presence is disabled on headless/CI hosts; confirm degrades to deny".into(),
            };
        }

        #[cfg(test)]
        if let Some(allow) = self.test_override {
            return if allow {
                PresenceOutcome::Approved {
                    method: "test_mock".into(),
                }
            } else {
                PresenceOutcome::Denied {
                    reason: "denied by test mock".into(),
                }
            };
        }

        #[cfg(target_os = "macos")]
        {
            verify_macos(prompt).await
        }

        #[cfg(target_os = "linux")]
        {
            verify_linux(prompt).await
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = prompt;
            PresenceOutcome::Denied {
                reason: "OS human presence is unsupported on this platform".into(),
            }
        }
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn mcpgear_macos_can_evaluate_auth(err_buf: *mut std::ffi::c_char, err_buf_len: usize) -> i32;
    fn mcpgear_macos_evaluate_auth(
        reason_utf8: *const std::ffi::c_char,
        timeout_secs: u64,
        err_buf: *mut std::ffi::c_char,
        err_buf_len: usize,
    ) -> i32;
}

#[cfg(target_os = "macos")]
fn read_c_err_buf(buf: &[u8]) -> String {
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..nul_pos]).trim().to_string()
}

#[cfg(any(target_os = "macos", test))]
fn is_real_ssh_connection_value(val: &str) -> bool {
    let parts: Vec<&str> = val.split_whitespace().collect();
    !(parts.len() == 4
        && matches!(parts[0], "127.0.0.1" | "::1")
        && matches!(parts[2], "127.0.0.1" | "::1")
        && parts[1] == "0"
        && parts[3] == "0")
}

#[cfg(target_os = "macos")]
pub(crate) fn is_ssh_non_gui_session() -> bool {
    if std::env::var_os("TERM_PROGRAM").is_some() {
        return false;
    }
    match std::env::var_os("SSH_CONNECTION") {
        Some(raw) => is_real_ssh_connection_value(&raw.to_string_lossy()),
        None => false,
    }
}

#[cfg(target_os = "macos")]
pub fn probe_macos_local_auth() -> GateAvailability {
    if is_ssh_non_gui_session() {
        return GateAvailability::Unavailable {
            reason: "macOS LocalAuthentication requires an interactive desktop session (SSH detected)".into(),
        };
    }
    let mut err_buf = [0u8; 512];
    // SAFETY: `err_buf` is valid writable memory of length `err_buf.len()`; the Objective-C
    // function writes a NUL-terminated UTF-8 error description within bounds.
    let rc = unsafe {
        mcpgear_macos_can_evaluate_auth(err_buf.as_mut_ptr() as *mut std::ffi::c_char, err_buf.len())
    };
    if rc == 0 {
        GateAvailability::Available {
            method: "macos_local_authentication".into(),
        }
    } else {
        let detail = read_c_err_buf(&err_buf);
        GateAvailability::Unavailable {
            reason: if detail.is_empty() {
                "macOS LocalAuthentication policy unavailable".into()
            } else {
                format!("macOS LocalAuthentication unavailable: {detail}")
            },
        }
    }
}

#[cfg(target_os = "macos")]
async fn verify_macos(prompt: &PresencePrompt) -> PresenceOutcome {
    if is_ssh_non_gui_session() {
        return PresenceOutcome::Denied {
            reason: "macOS LocalAuthentication requires an interactive desktop session (SSH detected)".into(),
        };
    }

    let sanitized_reason = prompt.format_reason().replace('\0', " ");
    let Ok(c_reason) = std::ffi::CString::new(sanitized_reason) else {
        return PresenceOutcome::Denied {
            reason: "invalid prompt text for macOS LocalAuthentication".into(),
        };
    };

    let eval_fut = tokio::task::spawn_blocking(move || {
        let mut err_buf = [0u8; 512];
        // SAFETY: `c_reason` is a valid NUL-terminated C string and `err_buf` is valid
        // writable memory of length `err_buf.len()`.
        let rc = unsafe {
            mcpgear_macos_evaluate_auth(
                c_reason.as_ptr(),
                60,
                err_buf.as_mut_ptr() as *mut std::ffi::c_char,
                err_buf.len(),
            )
        };
        (rc, read_c_err_buf(&err_buf))
    });

    match tokio::time::timeout(std::time::Duration::from_secs(65), eval_fut).await {
        Ok(Ok((0, _))) => PresenceOutcome::Approved {
            method: "macos_local_authentication".into(),
        },
        Ok(Ok((1, detail))) => PresenceOutcome::Denied {
            reason: if detail.is_empty() {
                "macOS LocalAuthentication cancelled or rejected by user".into()
            } else {
                format!("macOS LocalAuthentication rejected: {detail}")
            },
        },
        Ok(Ok((2, detail))) => PresenceOutcome::Denied {
            reason: if detail.is_empty() {
                "macOS LocalAuthentication unavailable on this session".into()
            } else {
                format!("macOS LocalAuthentication unavailable: {detail}")
            },
        },
        Ok(Ok((3, _))) => PresenceOutcome::Denied {
            reason: "macOS LocalAuthentication prompt timed out after 60s".into(),
        },
        Ok(Ok((code, detail))) => PresenceOutcome::Denied {
            reason: if detail.is_empty() {
                format!("macOS LocalAuthentication error (code {code})")
            } else {
                format!("macOS LocalAuthentication error (code {code}): {detail}")
            },
        },
        Ok(Err(e)) => PresenceOutcome::Denied {
            reason: format!("macOS LocalAuthentication worker failed: {e}"),
        },
        Err(_) => PresenceOutcome::Denied {
            reason: "macOS LocalAuthentication prompt timed out".into(),
        },
    }
}

#[cfg(target_os = "linux")]
async fn verify_linux(prompt: &PresencePrompt) -> PresenceOutcome {
    let pkcheck = "/usr/bin/pkcheck";
    if !Path::new(pkcheck).exists() {
        return PresenceOutcome::Denied {
            reason: "polkit /usr/bin/pkcheck unavailable on this host".into(),
        };
    }
    let pid = std::process::id().to_string();
    let mut cmd = Command::new(pkcheck);
    cmd.args([
        "--action-id",
        "dev.mcpgear.human-presence",
        "--process",
        &pid,
        "--allow-user-interaction",
        "--detail",
        "operation",
        &prompt.operation,
        "--detail",
        "server",
        &prompt.server,
        "--detail",
        "summary",
        &prompt.summary,
        "--detail",
        "args_sha256",
        &prompt.args_sha256,
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    match tokio::time::timeout(std::time::Duration::from_secs(60), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => PresenceOutcome::Approved {
            method: "linux_polkit_mcpgear".into(),
        },
        Ok(Ok(_)) => PresenceOutcome::Denied {
            reason: "polkit dev.mcpgear.human-presence check denied".into(),
        },
        Ok(Err(e)) => PresenceOutcome::Denied {
            reason: format!("failed to invoke pkcheck: {e}"),
        },
        Err(_) => PresenceOutcome::Denied {
            reason: "polkit human-presence prompt timed out".into(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpgear_core::config::MachineConfig;
    use std::collections::{BTreeMap, BTreeSet};

    #[tokio::test]
    async fn headless_machine_always_degrades_confirm_to_deny() {
        let machine = MachineConfig {
            schema_version: 1,
            machine_id: "mini-1".into(),
            trust_tier: TrustTier::DevHeadless,
            max_credential_classes: BTreeSet::new(),
            headless: true,
            lock_write: false,
            approver_keys: Vec::new(),
            secret_brokers: BTreeMap::new(),
            env_allowlist: Default::default(),
            adapters: Default::default(),
            bindings: BTreeMap::new(),
            gateway: None,
        };
        let gate = HumanPresenceGate::from_machine(&machine);
        assert!(gate.is_headless_denied());
        assert_eq!(gate.probe_availability(), GateAvailability::HeadlessDisabled);
        let prompt = PresencePrompt {
            operation: "call".into(),
            server: "sentry-dev".into(),
            summary: "delete_issue".into(),
            args_sha256: "abcdef0123456789".into(),
        };
        assert!(prompt.format_reason().contains("sentry-dev"));
        assert!(prompt.format_reason().contains("delete_issue"));
        assert!(prompt.format_reason().contains("abcdef0123456789"));
        let res = gate.verify(&prompt).await;
        assert!(matches!(res, PresenceOutcome::Denied { .. }));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_native_local_auth_probe_links_and_runs_without_prompting() {
        // Non-prompting native LAContext::canEvaluatePolicy check: verifies Objective-C FFI
        // compiles, links LocalAuthentication.framework, and returns a structured result
        // (either Available on desktop Macs or Unavailable on headless/CI macOS runners).
        let res = probe_macos_local_auth();
        match res {
            GateAvailability::Available { method } => {
                assert_eq!(method, "macos_local_authentication");
            }
            GateAvailability::Unavailable { reason } => {
                assert!(!reason.is_empty());
            }
            GateAvailability::HeadlessDisabled => panic!("unexpected HeadlessDisabled"),
        }
    }

    #[test]
    fn ssh_connection_helper_filters_synthetic_harness_only() {
        assert!(!is_real_ssh_connection_value("127.0.0.1 0 127.0.0.1 0"));
        assert!(!is_real_ssh_connection_value(" ::1 0 ::1 0 "));
        assert!(is_real_ssh_connection_value("100.68.181.76 54321 100.64.238.58 22"));
        assert!(is_real_ssh_connection_value("127.0.0.1 54321 127.0.0.1 22"));
        assert!(is_real_ssh_connection_value("127.0.0.1 0 10.0.0.1 22"));
        assert!(is_real_ssh_connection_value(""));
        assert!(is_real_ssh_connection_value("malformed"));
    }
}
