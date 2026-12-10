//! Outbound client transport for Option B Tailnet / Shared Dev Gateway (`TransportSpec::Gateway`).
//!
//! Communicates ONLY with the narrow gateway surface (`/v1/gateway/tools/list` and
//! `/v1/gateway/tools/call`), with HTTP redirects and proxies strictly disabled,
//! exact URL validation, and strict bounded UTF-8 response decoding.

use crate::protocol::{McpCallResult, McpTool};
use crate::stdio::TransportError;
use reqwest::{Client, Url};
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
            hub_url,
            remote_server,
        }
    }

    fn build_endpoint(&self, fixed_path: &str) -> Result<Url, TransportError> {
        let mut base = Url::parse(&self.hub_url)
            .map_err(|e| TransportError::Http(format!("invalid gateway hub_url: {e}")))?;
        if !base.username().is_empty()
            || base.password().is_some()
            || (!base.path().is_empty() && base.path() != "/")
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(TransportError::Http(
                "gateway hub_url must be a bare origin without userinfo, path, query, or fragment"
                    .into(),
            ));
        }
        base.set_path(fixed_path);
        Ok(base)
    }

    fn classify_error_status(status: reqwest::StatusCode, body: String) -> TransportError {
        match status.as_u16() {
            400 => TransportError::InvalidArguments { status: 400, body },
            401 => TransportError::AuthRejected { status: 401, body },
            403 => TransportError::PolicyDenied { status: 403, body },
            _ => TransportError::Http(format!("gateway HTTP {status}: {body}")),
        }
    }

    pub async fn list_tools(&self, timeout: Duration) -> Result<Vec<McpTool>, TransportError> {
        let endpoint = self.build_endpoint("/v1/gateway/tools/list")?;
        let resp = self
            .client
            .post(endpoint)
            .timeout(timeout)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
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
            let body = read_error_bounded(resp, MAX_GATEWAY_ERROR_BYTES).await;
            return Err(Self::classify_error_status(status, body));
        }

        let body = read_strict_utf8_bounded(resp, MAX_GATEWAY_BODY_BYTES).await?;
        let val: Value = serde_json::from_str(&body)?;
        let Some(arr) = val.get("tools").and_then(Value::as_array) else {
            return Err(TransportError::Http(
                "malformed gateway tools/list response: missing 'tools' array".into(),
            ));
        };
        let mut tools = Vec::with_capacity(arr.len());
        for item in arr {
            let t = serde_json::from_value::<McpTool>(item.clone()).map_err(|e| {
                TransportError::Http(format!("malformed tool entry in gateway tools/list: {e}"))
            })?;
            tools.push(t);
        }
        Ok(tools)
    }

    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<McpCallResult, TransportError> {
        let endpoint = self.build_endpoint("/v1/gateway/tools/call")?;
        let resp = self
            .client
            .post(endpoint)
            .timeout(timeout)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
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
            let body = read_error_bounded(resp, MAX_GATEWAY_ERROR_BYTES).await;
            return Err(Self::classify_error_status(status, body));
        }

        let body = read_strict_utf8_bounded(resp, MAX_GATEWAY_BODY_BYTES).await?;
        let val: Value = serde_json::from_str(&body)?;
        let obj = val.as_object().ok_or_else(|| {
            TransportError::Http("malformed gateway tools/call response: expected JSON object".into())
        })?;
        if !obj.contains_key("content") && !obj.contains_key("structuredContent") {
            return Err(TransportError::Http(
                "malformed gateway tools/call response: missing content/structuredContent".into(),
            ));
        }
        serde_json::from_value(val).map_err(TransportError::from)
    }
}

async fn read_error_bounded(mut resp: reqwest::Response, max_bytes: usize) -> String {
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

async fn read_strict_utf8_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, TransportError> {
    let mut buf = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(TransportError::Http(format!(
                        "gateway response exceeded safety limit ({max_bytes} bytes)"
                    )));
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return Err(TransportError::Http(format!(
                    "gateway response body read failed: {e}"
                )));
            }
        }
    }
    String::from_utf8(buf)
        .map_err(|e| TransportError::Http(format!("gateway response was not valid UTF-8: {e}")))
}
