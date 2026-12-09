//! Single-use, TTL-bounded, cryptographically bound confirmation tickets (`confirm`-tier, exit 7).
//!
//! Every ticket is bound to `(ticket_id, operation, server, tool, canonical_args_sha256, policy_generation)`
//! and can ONLY be marked approved after `HumanPresenceGate::verify()` succeeds on `control.sock`.

use chrono::{DateTime, Duration, Utc};
use mcpgear_core::locks::canonicalize_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const DEFAULT_TICKET_TTL_SECS: i64 = 120;
static TICKET_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfirmTicket {
    pub ticket_id: String,
    pub caller_pid: Option<i32>,
    pub operation: String,
    pub server: String,
    pub tool: String,
    pub canonical_args_sha256: String,
    pub policy_generation: String,
    pub expires_at: DateTime<Utc>,
    pub approved: bool,
    pub approval_method: Option<String>,
}

pub fn hash_canonical_args(args: &Value) -> String {
    let canon = canonicalize_json(args);
    let bytes = serde_json::to_vec(&canon).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"mcpgear-confirm-args-v1\0");
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

#[derive(Default)]
pub struct ConfirmTicketStore {
    tickets: BTreeMap<String, ConfirmTicket>,
}

impl ConfirmTicketStore {
    pub fn prune_expired(&mut self) {
        let now = Utc::now();
        self.tickets.retain(|_, t| t.expires_at > now);
    }

    pub fn issue(
        &mut self,
        caller_pid: Option<i32>,
        operation: &str,
        server: &str,
        tool: &str,
        args: &Value,
        policy_generation: &str,
    ) -> ConfirmTicket {
        self.prune_expired();
        let seq = TICKET_SEQ.fetch_add(1, Ordering::Relaxed);
        let args_sha = hash_canonical_args(args);
        let mut h = Sha256::new();
        h.update(seq.to_le_bytes());
        h.update(Utc::now().timestamp_nanos_opt().unwrap_or(0).to_le_bytes());
        h.update(server.as_bytes());
        h.update(b":");
        h.update(tool.as_bytes());
        h.update(b":");
        h.update(args_sha.as_bytes());
        let id_hex = hex::encode(h.finalize());
        let ticket_id = format!("tkt_{}", &id_hex[..16]);

        let ticket = ConfirmTicket {
            ticket_id: ticket_id.clone(),
            caller_pid,
            operation: operation.to_string(),
            server: server.to_string(),
            tool: tool.to_string(),
            canonical_args_sha256: args_sha,
            policy_generation: policy_generation.to_string(),
            expires_at: Utc::now() + Duration::seconds(DEFAULT_TICKET_TTL_SECS),
            approved: false,
            approval_method: None,
        };
        self.tickets.insert(ticket_id, ticket.clone());
        ticket
    }

    pub fn get(&mut self, ticket_id: &str) -> Option<ConfirmTicket> {
        self.prune_expired();
        self.tickets.get(ticket_id).cloned()
    }

    pub fn mark_approved(
        &mut self,
        ticket_id: &str,
        method: String,
    ) -> Result<ConfirmTicket, String> {
        self.prune_expired();
        let Some(t) = self.tickets.get_mut(ticket_id) else {
            return Err(format!(
                "ticket '{ticket_id}' expired or was already consumed before approval committed"
            ));
        };
        t.approved = true;
        t.approval_method = Some(method);
        Ok(t.clone())
    }

    /// Atomically verifies exact binding `(operation, server, tool, canonical_args_sha256, policy_generation)`
    /// and consumes the single-use ticket.
    pub fn verify_and_consume(
        &mut self,
        ticket_id: &str,
        operation: &str,
        server: &str,
        tool: &str,
        args: &Value,
        policy_generation: &str,
    ) -> Result<ConfirmTicket, String> {
        self.prune_expired();
        let Some(t) = self.tickets.get(ticket_id) else {
            return Err("confirmation ticket not found or expired".into());
        };
        if !t.approved {
            return Err(format!(
                "ticket '{ticket_id}' has not been approved via OS human presence yet"
            ));
        }
        let args_sha = hash_canonical_args(args);
        if t.operation != operation
            || t.server != server
            || t.tool != tool
            || t.canonical_args_sha256 != args_sha
            || t.policy_generation != policy_generation
        {
            return Err("ticket binding mismatch (operation, server, tool, arguments, or policy changed)".into());
        }
        Ok(self.tickets.remove(ticket_id).expect("checked present"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn ticket_is_single_use_and_bound_to_exact_args_and_policy() {
        let mut store = ConfirmTicketStore::default();
        let args = json!({"id": "ENG-1", "force": true});
        let t = store.issue(Some(100), "call", "sentry-dev", "delete_issue", &args, "gen1");

        // Unapproved ticket fails
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "call", "sentry-dev", "delete_issue", &args, "gen1")
                .is_err()
        );

        store.mark_approved(&t.ticket_id, "test_mock".into()).unwrap();

        // Wrong operation fails
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "read", "sentry-dev", "delete_issue", &args, "gen1")
                .is_err()
        );

        // Tampered args fail
        let bad_args = json!({"id": "ENG-2", "force": true});
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "call", "sentry-dev", "delete_issue", &bad_args, "gen1")
                .is_err()
        );

        // Changed policy generation fails
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "call", "sentry-dev", "delete_issue", &args, "gen2")
                .is_err()
        );

        // Exact match succeeds once
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "call", "sentry-dev", "delete_issue", &args, "gen1")
                .is_ok()
        );

        // Replay fails (single-use)
        assert!(
            store
                .verify_and_consume(&t.ticket_id, "call", "sentry-dev", "delete_issue", &args, "gen1")
                .is_err()
        );
    }
}
