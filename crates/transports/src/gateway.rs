//! Outbound client transport for Option B Tailnet / Shared Dev Gateway (`TransportSpec::Gateway`).
//!
//! Communicates ONLY with the narrow gateway surface (`/v1/gateway/tools/list` and
//! `/v1/gateway/tools/call`), with HTTP redirects strictly disabled and bounded error reads.

use crate::protocol::{McpCallResult, McpTool};
use crate::stdio::TransportError;
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;

const MAX_GATEWAY_ERROR_BYTES: usize = 64 * 1024;
const MAX_GATEWAY_BODY_BYTES: usize = 16 * 1024 * 1024;

pub struct GatewayMcpSession {
    client: Client,
    hub_url: String,
    remote_server: String,
}

impl GatewayMcpSession {
    pub fn new(client: Client, hub_url: String, remote_server: String) -> Self {
        Self {
            client,
            hub_url: hub_url.trim_end_matches('/').to_string(),
            remote_server,
        }
    }

    pub async fn list_tools(&self, timeout: Duration) -> Result<Vec<McpTool>, TransportError> {
        let endpoint = format!("{}/v1/gateway/tools/list", self.hub_url);
        let resp = self
            .client
            .post(&endpoint)
            .timeout(timeout)
            .json(&json!({ "server": self.remote_server }))
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(TransportError::Http(format!(
                "refused gateway redirect ({status}) to protect pinned hub_url"
            )));
        }
        if !status.is_success() {
            let body = read_bounded(resp, MAX_GATEWAY_ERROR_BYTES).await;
            if status.as_u16() == 401 || status.as_u16() == 403 {
                return Err(TransportError::AuthRejected {
                    status: status.as_u16(),
                    body,
                });
            }
            return Err(TransportError::Http(format!(
                "gateway HTTP {status}: {body}"
            )));
        }

        let body = read_bounded(resp, MAX_GATEWAY_BODY_BYTES).await;
        let val: Value = serde_json::from_str(&body)?;
        let mut tools = Vec::new();
        if let Some(arr) = val.get("tools").and_then(Value::as_array) {
            for item in arr {
                if let Ok(t) = serde_json::from_value::<McpTool>(item.clone()) {
                    tools.push(t);
                }
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<McpCallResult, TransportError> {
        let endpoint = format!("{}/v1/gateway/tools/call", self.hub_url);
        let resp = self
            .client
            .post(&endpoint)
            .timeout(timeout)
            .json(&json!({
                "server": self.remote_server,
                "tool": name,
                "arguments": arguments,
            }))
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(TransportError::Http(format!(
                "refused gateway redirect ({status}) to protect pinned hub_url"
            )));
        }
        if !status.is_success() {
            let body = read_bounded(resp, MAX_GATEWAY_ERROR_BYTES).await;
            if status.as_u16() == 401 || status.as_u16() == 403 {
                return Err(TransportError::AuthRejected {
                    status: status.as_u16(),
                    body,
                });
            }
            return Err(TransportError::Http(format!(
                "gateway HTTP {status}: {body}"
            )));
        }

        let body = read_bounded(resp, MAX_GATEWAY_BODY_BYTES).await;
        let val: Value = serde_json::from_str(&body)?;
        serde_json::from_value(val).map_err(TransportError::from)
    }
}

async fn read_bounded(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let rem = max_bytes.saturating_sub(buf.len());
        if rem == 0 {
            break;
        }
        let take = chunk.len().min(rem);
        buf.extend_from_slice(&chunk[..take]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}
