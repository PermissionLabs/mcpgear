//! OS human-presence verification for `confirm`-tier tools and human-gated
//! control operations (`v0.2`).
//!
//! Security invariant: NEVER rely on TTY presence or Unix socket separation alone.
//! - On headless / CI hosts (`machine.headless == true` or `DevHeadless | Ci`):
//!   interactive human presence is unavailable and ALWAYS degrades to `Denied`.
//! - On macOS desktop: invokes native OS SecurityAgent (`security authorize -u`)
//!   which triggers Touch ID / system password outside the agent's PTY.
//! - On Linux desktop: invokes `pkcheck` (polkit) if present, else fails closed.

use mcpgear_core::config::{MachineConfig, TrustTier};
use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PresenceOutcome {
    Approved { method: String },
    Denied { reason: String },
}

#[derive(Debug, Clone)]
pub struct PresencePrompt {
    pub operation: String,
    pub server: String,
    pub summary: String,
    pub args_sha256: String,
}

/// Concrete OS human-presence gate.
#[derive(Debug, Clone)]
pub struct HumanPresenceGate {
    headless_deny: bool,
    #[cfg(test)]
    test_override: Option<bool>,
}

impl HumanPresenceGate {
    pub fn from_machine(machine: &MachineConfig) -> Self {
        let headless_deny = machine.headless
            || matches!(machine.trust_tier, TrustTier::DevHeadless | TrustTier::Ci);
        Self {
            headless_deny,
            #[cfg(test)]
            test_override: None,
        }
    }

    pub fn is_headless_denied(&self) -> bool {
        self.headless_deny
    }

    #[cfg(test)]
    pub fn for_test(allow: bool) -> Self {
        Self {
            headless_deny: false,
            test_override: Some(allow),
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
async fn verify_macos(prompt: &PresencePrompt) -> PresenceOutcome {
    // Reject if running outside an interactive Aqua GUI session (e.g., SSH/launchd daemon).
    if std::env::var_os("SSH_CONNECTION").is_some() && std::env::var_os("TERM_PROGRAM").is_none() {
        return PresenceOutcome::Denied {
            reason: "macOS LocalAuthentication requires an interactive desktop session (SSH detected)".into(),
        };
    }

    // Use macOS SecurityAgent (`/usr/bin/security authorize -u`) for real OS-backed
    // authentication (system password / Touch ID) that a same-UID PTY cannot spoof.
    let security_bin = "/usr/bin/security";
    if !Path::new(security_bin).exists() {
        return PresenceOutcome::Denied {
            reason: "macOS /usr/bin/security binary unavailable".into(),
        };
    }

    let _summary = format!(
        "mcpgear {}: {} ({})",
        prompt.operation, prompt.server, prompt.args_sha256
    );
    let mut cmd = Command::new(security_bin);
    cmd.args(["authorize", "-u", "system.login.console"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    match tokio::time::timeout(std::time::Duration::from_secs(60), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => PresenceOutcome::Approved {
            method: "macos_security_agent".into(),
        },
        Ok(Ok(out)) => PresenceOutcome::Denied {
            reason: format!(
                "OS authentication failed (exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Ok(Err(e)) => PresenceOutcome::Denied {
            reason: format!("failed to launch macOS security dialog: {e}"),
        },
        Err(_) => PresenceOutcome::Denied {
            reason: "OS human-presence prompt timed out".into(),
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
        "org.freedesktop.policykit.exec",
        "--process",
        &pid,
        "--allow-user-interaction",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped())
    .kill_on_drop(true);

    let _ = prompt;
    match tokio::time::timeout(std::time::Duration::from_secs(60), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => PresenceOutcome::Approved {
            method: "linux_polkit".into(),
        },
        Ok(Ok(_)) => PresenceOutcome::Denied {
            reason: "polkit human-presence check denied".into(),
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
        };
        let gate = HumanPresenceGate::from_machine(&machine);
        assert!(gate.is_headless_denied());
        let res = gate
            .verify(&PresencePrompt {
                operation: "call".into(),
                server: "sentry-dev".into(),
                summary: "delete_issue".into(),
                args_sha256: "abc".into(),
            })
            .await;
        assert!(matches!(res, PresenceOutcome::Denied { .. }));
    }
}
