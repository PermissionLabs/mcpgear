//! `mcpgear proxy <server>`: relays newline-delimited JSON-RPC between an agent host (stdio) and
//! `mcpgeard` (UDS).
//!
//! Hosts keep one proxy process for a whole session and do not restart it, so losing the daemon
//! (upgrade, stop, crash) must not end the session:
//! - The proxy reconnects when the next request arrives. `mcpgeard` runs the upstream
//!   `initialize` per connection, so nothing has to be replayed.
//! - A request already handed to the lost daemon is answered with an error and NEVER re-sent,
//!   because the tool call may have had side effects.

use crate::ensure_daemon_running;
use anyhow::{Context, Result, bail};
use mcpgear_core::config::McpgearPaths;
use mcpgear_daemon::ipc::{read_frame, write_frame};
use mcpgear_daemon::{DaemonRequest, DaemonResponse};
use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::{Value, json};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Stdout};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::task::JoinHandle;

/// JSON-RPC implementation-defined server error: the daemon connection was lost.
const DAEMON_CONNECTION_LOST: i64 = -32010;

type HostOutput = Arc<tokio::sync::Mutex<Stdout>>;

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    id: Option<Value>,
    #[serde(default)]
    method: Option<IgnoredAny>,
}

/// Returns the id of a message that expects a reply (`None` for notifications and responses).
fn request_id(line: &str) -> Option<Value> {
    let msg: Envelope = serde_json::from_str(line).ok()?;
    msg.method.and(msg.id)
}

/// Returns the id a response answers (`None` for requests and notifications).
fn response_id(line: &str) -> Option<Value> {
    let msg: Envelope = serde_json::from_str(line).ok()?;
    if msg.method.is_some() { None } else { msg.id }
}

/// Request ids the daemon has not answered yet; `None` once the connection is gone.
#[derive(Clone)]
struct InFlight(Arc<Mutex<Option<Vec<Value>>>>);

impl InFlight {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Some(Vec::new()))))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Option<Vec<Value>>) -> T) -> T {
        f(&mut self.0.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn is_open(&self) -> bool {
        self.with(|ids| ids.is_some())
    }

    /// Returns false when the connection is already gone.
    fn insert(&self, id: &Value) -> bool {
        self.with(|ids| ids.as_mut().map(|ids| ids.push(id.clone())).is_some())
    }

    /// Returns false when the id was already answered.
    fn remove(&self, id: &Value) -> bool {
        self.with(|ids| {
            let Some(ids) = ids else { return false };
            let pos = ids.iter().position(|known| known == id);
            pos.map(|p| ids.swap_remove(p)).is_some()
        })
    }

    /// Marks the connection as gone and returns every unanswered id.
    fn close(&self) -> Vec<Value> {
        self.with(|ids| ids.take().unwrap_or_default())
    }
}

struct DaemonLink {
    writer: OwnedWriteHalf,
    in_flight: InFlight,
    relay: JoinHandle<std::io::Result<()>>,
}

impl DaemonLink {
    async fn connect(paths: &McpgearPaths, server: &str, host: &HostOutput) -> Result<Self> {
        ensure_daemon_running(paths).await?;
        let sock = paths.data_socket();
        let mut stream = UnixStream::connect(&sock).await.with_context(|| {
            format!(
                "cannot connect to mcpgeard at {} — start it with `mcpgear daemon start`",
                sock.display()
            )
        })?;
        write_frame(
            &mut stream,
            &DaemonRequest::ProxyAttach {
                server: server.to_string(),
            },
        )
        .await?;
        let resp: DaemonResponse = read_frame(&mut stream).await?;
        if !matches!(resp, DaemonResponse::ProxyReady { .. }) {
            bail!("unexpected proxy handshake response: {resp:?}");
        }
        let (reader, writer) = stream.into_split();
        let in_flight = InFlight::new();
        // The relay runs on its own so a large reply can drain while a large request is written.
        let relay = tokio::spawn(relay_replies(reader, in_flight.clone(), host.clone()));
        Ok(Self {
            writer,
            in_flight,
            relay,
        })
    }

    async fn send(&mut self, line: &str) -> std::io::Result<()> {
        self.writer.write_all(format!("{line}\n").as_bytes()).await?;
        self.writer.flush().await
    }

    /// Half-closes the request side and waits until every remaining reply reached the host.
    async fn finish(mut self) -> Result<()> {
        let _ = self.writer.shutdown().await;
        self.relay.await.context("proxy relay task failed")??;
        Ok(())
    }
}

async fn relay_replies(
    reader: OwnedReadHalf,
    in_flight: InFlight,
    host: HostOutput,
) -> std::io::Result<()> {
    let mut lines = BufReader::new(reader).lines();
    let result = loop {
        // A read error means the same as EOF here: the daemon connection is gone.
        let Ok(Some(line)) = lines.next_line().await else {
            break Ok(());
        };
        if let Err(e) = write_line(&host, &line).await {
            break Err(e);
        }
        if let Some(id) = response_id(&line) {
            in_flight.remove(&id);
        }
    };
    let unanswered = in_flight.close();
    result?;
    for id in unanswered {
        reply_error(
            &host,
            &id,
            "lost the connection to mcpgeard before it replied. The request may or may not have run; check its effect before retrying.",
        )
        .await?;
    }
    Ok(())
}

async fn write_line(host: &HostOutput, line: &str) -> std::io::Result<()> {
    let mut out = host.lock().await;
    out.write_all(format!("{line}\n").as_bytes()).await?;
    out.flush().await
}

async fn reply_error(host: &HostOutput, id: &Value, message: &str) -> std::io::Result<()> {
    let reply = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": DAEMON_CONNECTION_LOST, "message": message }
    });
    write_line(host, &reply.to_string()).await
}

pub(crate) async fn cmd_proxy(paths: &McpgearPaths, server: &str) -> Result<ExitCode> {
    let host: HostOutput = Arc::new(tokio::sync::Mutex::new(tokio::io::stdout()));
    let mut link = Some(DaemonLink::connect(paths, server, &host).await?);
    let mut input = BufReader::new(tokio::io::stdin()).lines();

    let read_result = loop {
        let line = match input.next_line().await {
            Ok(Some(line)) => line,
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        };
        if line.trim().is_empty() {
            continue;
        }
        let id = request_id(&line);

        // Second pass only when the first connection turned out to be dead before delivery.
        for attempt in 0..2 {
            if let Some(dead) = link.take_if(|l| !l.in_flight.is_open()) {
                dead.finish().await?;
            }
            if link.is_none() {
                // Notifications alone never wake the daemon up again.
                let Some(id) = &id else { break };
                match DaemonLink::connect(paths, server, &host).await {
                    Ok(new) => link = Some(new),
                    Err(e) => {
                        reply_error(
                            &host,
                            id,
                            &format!("cannot reach mcpgeard, so the request was not sent: {e:#}"),
                        )
                        .await?;
                        break;
                    }
                }
            }
            let Some(active) = link.as_mut() else { break };
            if let Some(id) = &id
                && !active.in_flight.insert(id)
            {
                continue;
            }
            if active.send(&line).await.is_ok() {
                break;
            }
            // The terminating newline never left, so the daemon cannot have run this request.
            // `remove` is false when the relay already answered it with an error.
            let undelivered = id.as_ref().filter(|id| active.in_flight.remove(id));
            if let Some(dead) = link.take() {
                dead.finish().await?;
            }
            let Some(id) = undelivered else { break };
            if attempt == 1 {
                reply_error(&host, id, "mcpgeard keeps closing the connection, so the request was not sent.")
                    .await?;
            }
        }
    };

    // Also drain after a stdin read error so every reply the daemon still owes reaches the host.
    if let Some(link) = link {
        link.finish().await?;
    }
    read_result?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_requests_expect_a_reply_and_only_responses_answer_one() {
        let request = r#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#;
        let notification = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
        let response = r#"{"jsonrpc":"2.0","id":7,"result":{}}"#;
        assert_eq!(request_id(request), Some(json!("a")));
        assert_eq!(request_id(notification), None);
        assert_eq!(request_id(response), None);
        assert_eq!(response_id(response), Some(json!(7)));
        assert_eq!(response_id(request), None);
        assert_eq!(request_id("not json"), None);
    }

    #[test]
    fn closing_hands_back_each_unanswered_id_exactly_once() {
        let ids = InFlight::new();
        assert!(ids.insert(&json!(1)));
        assert!(ids.insert(&json!(2)));
        assert!(ids.remove(&json!(1)));
        assert!(!ids.remove(&json!(1)));
        assert_eq!(ids.close(), vec![json!(2)]);
        assert!(!ids.is_open());
        assert!(!ids.insert(&json!(3)));
        assert!(ids.close().is_empty());
    }
}
