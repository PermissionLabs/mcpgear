//! OS human-presence verification for `confirm`-tier tools and human-gated
//! control operations (`v0.2`).
//!
//! Security invariants:
//! - NEVER rely on TTY presence or Unix socket separation alone.
//! - On headless / CI hosts (`machine.headless == true` or `DevHeadless | Ci`):
//!   interactive human presence is unavailable and ALWAYS degrades to `Denied`.
//! - On macOS desktop: invokes native `LocalAuthentication` (`LAContext`) via
//!   `/usr/bin/osascript -l JavaScript` with `touchIDAuthenticationAllowableReuseDuration = 0`
//!   (forcing fresh biometric/password authentication) and an operation-specific
//!   `localizedReason` showing the exact operation, server, summary, and `args_sha256`
//!   (passed via environment variable to prevent any script injection).
//! - On Linux desktop: invokes `/usr/bin/pkcheck` with dedicated action
//!   `dev.mcpgear.human-presence` and explicit `--detail` fields (never generic `policykit.exec`).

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

impl PresencePrompt {
    pub fn format_reason(&self) -> String {
        let short_hash: String = self.args_sha256.chars().take(16).collect();
        format!(
            "mcpgear approve {} on '{}' — {} (digest: {})",
            self.operation, self.server, self.summary, short_hash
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

    let osascript_bin = "/usr/bin/osascript";
    if !Path::new(osascript_bin).exists() {
        return PresenceOutcome::Denied {
            reason: "macOS /usr/bin/osascript unavailable for LocalAuthentication".into(),
        };
    }

    // Native macOS LocalAuthentication (`LAContext`) via JXA:
    // - `touchIDAuthenticationAllowableReuseDuration = 0` forces FRESH auth every time!
    // - Displays exact operation-specific `localizedReason` read from env (no string interpolation).
    const JXA_LOCAL_AUTH: &str = r#"
ObjC.import('Foundation');
ObjC.import('LocalAuthentication');
ObjC.import('stdlib');

var reason = $.NSProcessInfo.processInfo.environment.objectForKey('MCPGEAR_AUTH_REASON');
if (!reason || reason.isNil()) { $.exit(2); }

var ctx = $.LAContext.alloc.init;
ctx.touchIDAuthenticationAllowableReuseDuration = 0;

var policy = 2; // LAPolicyDeviceOwnerAuthentication (Touch ID / system password)
var canErr = Ref();
if (!ctx.canEvaluatePolicyError(policy, canErr)) {
    $.exit(3);
}

var sem = $.dispatch_semaphore_create(0);
var approved = false;
ctx.evaluatePolicyLocalizedReasonReply(policy, reason, function(success, err) {
    approved = Boolean(success);
    $.dispatch_semaphore_signal(sem);
});
$.dispatch_semaphore_wait(sem, $.dispatch_time(0, 60 * 1000000000));
$.exit(approved ? 0 : 1);
"#;

    let reason = prompt.format_reason();
    let mut cmd = Command::new(osascript_bin);
    cmd.args(["-l", "JavaScript", "-e", JXA_LOCAL_AUTH])
        .env("MCPGEAR_AUTH_REASON", reason)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    match tokio::time::timeout(std::time::Duration::from_secs(65), cmd.output()).await {
        Ok(Ok(out)) if out.status.success() => PresenceOutcome::Approved {
            method: "macos_local_authentication".into(),
        },
        Ok(Ok(out)) => PresenceOutcome::Denied {
            reason: format!(
                "macOS LocalAuthentication rejected (exit {:?}): {}",
                out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        },
        Ok(Err(e)) => PresenceOutcome::Denied {
            reason: format!("failed to invoke LocalAuthentication: {e}"),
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
}
