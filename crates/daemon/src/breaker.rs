//! Circuit-breaker state machine & reserved `mcpgear_health` diagnostic tool.
//!
//! - Trips immediately only on definite failures (`auth_required`, `store_locked`,
//!   `policy_blocked`, connection refused, child exit).
//! - Serves cached tool catalogs during degraded mode so hosts caching their first
//!   `tools/list` never get stuck on health-only mode.
//! - Rate-limits upstream probes on `mcpgear_health` calls (at most 1 probe per backoff window).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

pub const HEALTH_PROBE_BACKOFF: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DegradedInfo {
    pub state: String,
    pub since: DateTime<Utc>,
    pub human_action: String,
}

#[derive(Debug, Default)]
pub struct CircuitBreakerMap {
    states: BTreeMap<String, DegradedEntry>,
}

#[derive(Debug)]
struct DegradedEntry {
    info: DegradedInfo,
    last_probe: Option<Instant>,
}

impl CircuitBreakerMap {
    pub fn mark_healthy(&mut self, server_id: &str) {
        self.states.remove(server_id);
    }

    pub fn mark_degraded(
        &mut self,
        server_id: &str,
        state: impl Into<String>,
        human_action: impl Into<String>,
    ) {
        let state_str = state.into();
        let action_str = human_action.into();
        self.states
            .entry(server_id.to_string())
            .and_modify(|e| {
                e.info.state = state_str.clone();
                e.info.human_action = action_str.clone();
            })
            .or_insert_with(|| DegradedEntry {
                info: DegradedInfo {
                    state: state_str,
                    since: Utc::now(),
                    human_action: action_str,
                },
                last_probe: Some(Instant::now()),
            });
    }

    pub fn get(&self, server_id: &str) -> Option<&DegradedInfo> {
        self.states.get(server_id).map(|e| &e.info)
    }

    /// Returns true if enough time has elapsed since the last probe to allow one upstream retry.
    pub fn allow_probe(&mut self, server_id: &str) -> (bool, u64) {
        let Some(entry) = self.states.get_mut(server_id) else {
            return (true, 0);
        };
        if let Some(last) = entry.last_probe {
            let elapsed = last.elapsed();
            if elapsed < HEALTH_PROBE_BACKOFF {
                let remaining = (HEALTH_PROBE_BACKOFF - elapsed).as_secs().max(1);
                return (false, remaining);
            }
        }
        entry.last_probe = Some(Instant::now());
        (true, HEALTH_PROBE_BACKOFF.as_secs())
    }

    /// Structured payload returned by the reserved `mcpgear_health` tool.
    pub fn health_payload(&self, server_id: &str, retry_after_s: u64) -> Value {
        if let Some(info) = self.get(server_id) {
            json!({
                "server": server_id,
                "state": info.state,
                "since": info.since.to_rfc3339(),
                "retry_after_s": retry_after_s,
                "human_action": info.human_action
            })
        } else {
            json!({
                "server": server_id,
                "state": "healthy",
                "since": Utc::now().to_rfc3339(),
                "retry_after_s": 0,
                "human_action": null
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_probe_backoff_for_degraded_server() {
        let mut cb = CircuitBreakerMap::default();
        cb.mark_degraded(
            "sentry-dev",
            "store_locked",
            "Ask the user to unlock the credential store or verify the broker via `mcpgear doctor`.",
        );
        let (allowed, retry) = cb.allow_probe("sentry-dev");
        assert!(!allowed);
        assert!(retry > 0);
        let payload = cb.health_payload("sentry-dev", retry);
        assert_eq!(payload["state"], json!("store_locked"));
        assert!(
            payload["human_action"]
                .as_str()
                .unwrap()
                .starts_with("Ask the user")
        );
    }
}
