//! Streamable HTTP MCP transport (`2025-11-25`) with per-connection `Mcp-Session-Id`
//! and a narrow header-decorator callback (keeping `transports` decoupled from `auth`).

use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION_2025_11_25, McpCallResult, McpTool,
    initialize_params,
};
use crate::stdio::TransportError;
use reqwest::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

pub struct HttpMcpSession {
    client: Client,
    url: String,
    headers: BTreeMap<String, String>,
    session_id: Option<String>,
    next_id: AtomicI64,
}

impl HttpMcpSession {
    pub fn new(client: Client, url: String, headers: BTreeMap<String, String>) -> Self {
        Self {
            client,
            url,
            headers,
            session_id: None,
            next_id: AtomicI64::new(1),
        }
    }

    pub async fn initialize(&mut self, timeout: Duration) -> Result<(), TransportError> {
        let _ = self
            .request("initialize", Some(initialize_params()), timeout)
            .await?;
        Ok(())
    }

    pub async fn request(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, TransportError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let req_body = JsonRpcRequest::request(json!(id), method, params);

        let mut header_map = HeaderMap::new();
        header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        header_map.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        header_map.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_static(MCP_PROTOCOL_VERSION_2025_11_25),
        );
        if let Some(sid) = &self.session_id
            && let Ok(val) = HeaderValue::from_str(sid) {
                header_map.insert(HeaderName::from_static("mcp-session-id"), val);
            }
        for (k, v) in &self.headers {
            if let (Ok(hk), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                header_map.insert(hk, hv);
            }
        }

        let resp = self
            .client
            .post(&self.url)
            .headers(header_map)
            .timeout(timeout)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.session_id = Some(sid.to_string());
        }

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = resp
            .text()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        if !status.is_success() {
            return Err(TransportError::Http(format!("HTTP {status}: {text}")));
        }

        let rpc_resp: JsonRpcResponse = if content_type.contains("text/event-stream") {
            extract_sse_jsonrpc(&text)?
        } else {
            serde_json::from_str(&text)?
        };

        if let Some(err) = rpc_resp.error {
            return Err(TransportError::Rpc {
                code: err.code,
                message: err.message,
            });
        }
        Ok(rpc_resp.result.unwrap_or(Value::Null))
    }

    pub async fn list_tools(&mut self, timeout: Duration) -> Result<Vec<McpTool>, TransportError> {
        let res = self.request("tools/list", None, timeout).await?;
        let mut tools = Vec::new();
        if let Some(arr) = res.get("tools").and_then(Value::as_array) {
            for item in arr {
                if let Ok(tool) = serde_json::from_value::<McpTool>(item.clone()) {
                    tools.push(tool);
                }
            }
        }
        Ok(tools)
    }

    pub async fn call_tool(
        &mut self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<McpCallResult, TransportError> {
        let res = self
            .request(
                "tools/call",
                Some(json!({ "name": name, "arguments": arguments })),
                timeout,
            )
            .await?;
        serde_json::from_value(res).map_err(TransportError::from)
    }
}

fn extract_sse_jsonrpc(body: &str) -> Result<JsonRpcResponse, TransportError> {
    let mut last_err = None;
    for line in body.lines() {
        if let Some(data) = line.strip_prefix("data:") {
            let trimmed = data.trim();
            if trimmed.is_empty() || trimmed == "[DONE]" {
                continue;
            }
            match serde_json::from_str::<JsonRpcResponse>(trimmed) {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = Some(e),
            }
        }
    }
    Err(TransportError::Http(format!(
        "no JSON-RPC event found in SSE stream: {last_err:?}"
    )))
}
