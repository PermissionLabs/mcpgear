//! Streamable HTTP MCP transport (`2025-11-25`) with per-connection `Mcp-Session-Id`,
//! zero redirect following, reserved transport header protection, bounded error reads,
//! `notifications/initialized`, and ID-matched multi-line SSE event parsing.

use crate::protocol::{
    JsonRpcRequest, JsonRpcResponse, MCP_PROTOCOL_VERSION_2025_11_25, McpCallResult, McpPrompt,
    McpResource, McpResourceContent, McpTool, initialize_params,
};
use crate::stdio::TransportError;
use reqwest::Client;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
const RESERVED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "mcp-session-id",
    "mcp-protocol-version",
];

pub struct HttpMcpSession {
    client: Client,
    url: String,
    headers: BTreeMap<String, String>,
    session_id: Option<String>,
    protocol_version: String,
    server_instructions: Option<String>,
    server_info: Option<Value>,
    next_id: AtomicI64,
}

impl HttpMcpSession {
    pub fn new(client: Client, url: String, headers: BTreeMap<String, String>) -> Self {
        Self {
            client,
            url,
            headers,
            session_id: None,
            protocol_version: MCP_PROTOCOL_VERSION_2025_11_25.to_string(),
            server_instructions: None,
            server_info: None,
            next_id: AtomicI64::new(1),
        }
    }

    pub fn server_instructions(&self) -> Option<&str> {
        self.server_instructions.as_deref()
    }

    pub fn server_info(&self) -> Option<&Value> {
        self.server_info.as_ref()
    }

    /// Replaces one request header for all later requests, keeping the MCP session.
    pub fn set_header(&mut self, name: &str, value: String) {
        self.headers.insert(name.to_string(), value);
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(String::as_str)
    }

    pub async fn initialize(&mut self, timeout: Duration) -> Result<(), TransportError> {
        let init_res = self
            .request("initialize", Some(initialize_params()), timeout)
            .await?;
        if let Some(ver) = init_res.get("protocolVersion").and_then(Value::as_str) {
            self.protocol_version = ver.to_string();
        }
        self.server_instructions = init_res
            .get("instructions")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        self.server_info = init_res.get("serverInfo").cloned();
        // Complete MCP lifecycle handshake with `notifications/initialized`
        let _ = self
            .notify("notifications/initialized", Some(json!({})), timeout)
            .await;
        Ok(())
    }

    fn build_headers(&self) -> HeaderMap {
        let mut header_map = HeaderMap::new();
        header_map.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        header_map.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Ok(pv) = HeaderValue::from_str(&self.protocol_version) {
            header_map.insert(HeaderName::from_static("mcp-protocol-version"), pv);
        }
        if let Some(sid) = &self.session_id
            && let Ok(val) = HeaderValue::from_str(sid)
        {
            header_map.insert(HeaderName::from_static("mcp-session-id"), val);
        }
        for (k, v) in &self.headers {
            if RESERVED_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
                continue;
            }
            if let (Ok(hk), Ok(hv)) = (
                HeaderName::from_bytes(k.as_bytes()),
                HeaderValue::from_str(v),
            ) {
                header_map.insert(hk, hv);
            }
        }
        header_map
    }

    pub async fn notify(
        &mut self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<(), TransportError> {
        let req_body = JsonRpcRequest::notification(method, params);
        let resp = self
            .client
            .post(&self.url)
            .headers(self.build_headers())
            .timeout(timeout)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;
        if resp.status().is_redirection() {
            return Err(TransportError::Http(format!(
                "refused HTTP redirect ({}) to protect pinned origin",
                resp.status()
            )));
        }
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

        let resp = self
            .client
            .post(&self.url)
            .headers(self.build_headers())
            .timeout(timeout)
            .json(&req_body)
            .send()
            .await
            .map_err(|e| TransportError::Http(e.to_string()))?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(TransportError::Http(format!(
                "refused HTTP redirect ({status}) to protect pinned canonical_origin"
            )));
        }
        if status.as_u16() == 404 {
            // MCP Streamable HTTP: 404 invalidates Mcp-Session-Id
            self.session_id = None;
        }
        if let Some(sid) = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
        {
            self.session_id = Some(sid.to_string());
        }

        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        if !status.is_success() {
            let text = read_bounded_text(resp, MAX_ERROR_BODY_BYTES).await;
            if status.as_u16() == 401 || status.as_u16() == 403 {
                return Err(TransportError::AuthRejected {
                    status: status.as_u16(),
                    body: text,
                });
            }
            return Err(TransportError::Http(format!("HTTP {status}: {text}")));
        }

        let text = read_bounded_text(resp, 16 * 1024 * 1024).await;
        let rpc_resp: JsonRpcResponse = if content_type.contains("text/event-stream") {
            extract_sse_jsonrpc_for_id(&text, &json!(id))?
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
        let mut tools = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("tools/list", params, timeout).await?;
            if let Some(arr) = res.get("tools").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(tool) = serde_json::from_value::<McpTool>(item.clone()) {
                        tools.push(tool);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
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

    pub async fn list_resources(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<McpResource>, TransportError> {
        let mut resources = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("resources/list", params, timeout).await?;
            if let Some(arr) = res.get("resources").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(r) = serde_json::from_value::<McpResource>(item.clone()) {
                        resources.push(r);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(resources)
    }

    pub async fn read_resource(
        &mut self,
        uri: &str,
        timeout: Duration,
    ) -> Result<Vec<McpResourceContent>, TransportError> {
        let res = self
            .request("resources/read", Some(json!({ "uri": uri })), timeout)
            .await?;
        let mut out = Vec::new();
        if let Some(arr) = res.get("contents").and_then(Value::as_array) {
            for item in arr {
                if let Ok(c) = serde_json::from_value::<McpResourceContent>(item.clone()) {
                    out.push(c);
                }
            }
        }
        Ok(out)
    }

    pub async fn list_prompts(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<McpPrompt>, TransportError> {
        let mut prompts = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..32 {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let res = self.request("prompts/list", params, timeout).await?;
            if let Some(arr) = res.get("prompts").and_then(Value::as_array) {
                for item in arr {
                    if let Ok(p) = serde_json::from_value::<McpPrompt>(item.clone()) {
                        prompts.push(p);
                    }
                }
            }
            cursor = res
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(prompts)
    }
}

async fn read_bounded_text(mut resp: reqwest::Response, max_bytes: usize) -> String {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// Joins multi-line SSE `data:` fields per event block and returns ONLY the JSON-RPC
/// response matching `expected_id` (ignoring progress/log notifications).
fn extract_sse_jsonrpc_for_id(
    body: &str,
    expected_id: &Value,
) -> Result<JsonRpcResponse, TransportError> {
    let mut data_lines: Vec<&str> = Vec::new();
    let flush_event = |lines: &mut Vec<&str>| -> Option<JsonRpcResponse> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        lines.clear();
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return None;
        }
        let val: Value = serde_json::from_str(trimmed).ok()?;
        if val.get("method").is_some() {
            return None;
        }
        let resp: JsonRpcResponse = serde_json::from_value(val).ok()?;
        if resp.id.as_ref() == Some(expected_id) {
            Some(resp)
        } else {
            None
        }
    };

    for raw_line in body.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if let Some(matched) = flush_event(&mut data_lines) {
                return Ok(matched);
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            data_lines.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if let Some(matched) = flush_event(&mut data_lines) {
        return Ok(matched);
    }

    Err(TransportError::Http(format!(
        "no matching JSON-RPC response for id {expected_id} in SSE stream"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_parser_ignores_notifications_and_joins_multiline_data() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"progress\":1}}\n\n\
event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\ndata: \"result\":{\"ok\":true}}\n\n";
        let resp = extract_sse_jsonrpc_for_id(sse, &json!(7)).unwrap();
        assert_eq!(resp.id, Some(json!(7)));
        assert_eq!(resp.result, Some(json!({"ok": true})));
    }
}
