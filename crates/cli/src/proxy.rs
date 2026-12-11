//! `mcpgear proxy <server>`: relays newline-delimited JSON-RPC between an agent host (stdio) and
//! `mcpgeard` (UDS).
//!
//! Hosts keep one proxy process for a whole session and do not restart it, so losing the daemon
//! (upgrade, stop, crash) must not end the session:
//! - The proxy reconnects when the next request arrives. `mcpgeard` runs the upstream
//!   `initialize` per connection, so nothing has to be replayed.
//! - A request of which the lost daemon may have received ANY byte is answered with an error and
//!   NEVER re-sent, because the tool call may have had side effects.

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
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Stdout};
use tokio::net::UnixStream;
use tokio::net::unix::OwnedWriteHalf;
use tokio::task::JoinHandle;

/// JSON-RPC implementation-defined server error: the daemon connection was lost.
const DAEMON_CONNECTION_LOST: i64 = -32010;

const OUTCOME_UNKNOWN: &str = "lost the connection to mcpgeard before it replied. The request may or may not have run; check its effect before retrying.";

type Shared<W> = Arc<tokio::sync::Mutex<W>>;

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
    async fn connect(paths: &McpgearPaths, server: &str, host: &Shared<Stdout>) -> Result<Self> {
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

    /// Half-closes the request side and waits until every remaining reply reached the host.
    async fn finish(mut self) -> Result<()> {
        let _ = self.writer.shutdown().await;
        self.relay.await.context("proxy relay task failed")??;
        Ok(())
    }
}

/// Why a request could not be written completely.
#[derive(Debug, PartialEq)]
enum SendFailure {
    /// The daemon got nothing, so sending again on another connection cannot run it twice.
    NothingSent,
    /// The daemon got part of it. `mcpgeard` also parses a final line without a newline, so even
    /// a request that only lacks its terminator may run.
    PartlySent,
}

async fn send_line<W: AsyncWrite + Unpin>(writer: &mut W, line: &str) -> Result<(), SendFailure> {
    let frame = format!("{line}\n");
    let first = match writer.write(frame.as_bytes()).await {
        Ok(n) if n > 0 => n,
        _ => return Err(SendFailure::NothingSent),
    };
    let rest = async {
        writer.write_all(&frame.as_bytes()[first..]).await?;
        writer.flush().await
    };
    rest.await.map_err(|_| SendFailure::PartlySent)
}

/// Copies replies to the host until the daemon connection ends, then answers whatever is still
/// in flight. Returns an error only when the host stopped reading.
async fn relay_replies<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    in_flight: InFlight,
    host: Shared<W>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(reader);
    let mut line = String::new();
    let result = loop {
        line.clear();
        // A read error means the same as EOF here: the daemon connection is gone. A last line
        // without its newline is a truncated reply and must not reach the host.
        match reader.read_line(&mut line).await {
            Ok(_) if line.ends_with('\n') => {}
            _ => break Ok(()),
        }
        let reply = line.trim_end();
        if let Err(e) = write_line(&host, reply).await {
            break Err(e);
        }
        if let Some(id) = response_id(reply) {
            in_flight.remove(&id);
        }
    };
    let unanswered = in_flight.close();
    result?;
    for id in unanswered {
        reply_error(&host, &id, OUTCOME_UNKNOWN).await?;
    }
    Ok(())
}

async fn write_line<W: AsyncWrite + Unpin>(host: &Shared<W>, line: &str) -> std::io::Result<()> {
    let mut out = host.lock().await;
    out.write_all(format!("{line}\n").as_bytes()).await?;
    out.flush().await
}

async fn reply_error<W: AsyncWrite + Unpin>(
    host: &Shared<W>,
    id: &Value,
    message: &str,
) -> std::io::Result<()> {
    let reply = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": DAEMON_CONNECTION_LOST, "message": message }
    });
    write_line(host, &reply.to_string()).await
}

fn not_sent(reason: &str) -> String {
    format!("cannot reach mcpgeard, so the request was not sent: {reason}")
}

pub(crate) async fn cmd_proxy(paths: &McpgearPaths, server: &str) -> Result<ExitCode> {
    let host: Shared<Stdout> = Arc::new(tokio::sync::Mutex::new(tokio::io::stdout()));
    let link = DaemonLink::connect(paths, server, &host).await?;
    if let Err(e) = relay_session(paths, server, &host, link).await {
        // Returning would hang: the runtime waits for the pending blocking stdin read.
        eprintln!("mcpgear error: {e:#}");
        std::process::exit(1);
    }
    Ok(ExitCode::SUCCESS)
}

async fn relay_session(
    paths: &McpgearPaths,
    server: &str,
    host: &Shared<Stdout>,
    link: DaemonLink,
) -> Result<()> {
    let mut link = Some(link);
    let mut input = BufReader::new(tokio::io::stdin()).lines();

    let read_result = loop {
        let next = match link.as_mut() {
            // Watch the relay as well: it fails when the host stopped reading our replies.
            Some(active) => tokio::select! {
                next = input.next_line() => next,
                ended = &mut active.relay => {
                    link = None;
                    ended.context("proxy relay task failed")??;
                    continue;
                }
            },
            None => input.next_line().await,
        };
        let line = match next {
            Ok(Some(line)) => line,
            Ok(None) => break Ok(()),
            Err(e) => break Err(e),
        };
        if line.trim().is_empty() {
            continue;
        }
        forward(paths, server, host, &mut link, &line).await?;
    };

    // Also drain after a stdin read error so every reply the daemon still owes reaches the host.
    if let Some(link) = link {
        link.finish().await?;
    }
    read_result?;
    Ok(())
}

/// Hands one host message to the daemon, reconnecting when the connection is gone. Every request
/// either ends up in flight (the relay answers it) or is answered here as not sent.
async fn forward(
    paths: &McpgearPaths,
    server: &str,
    host: &Shared<Stdout>,
    link: &mut Option<DaemonLink>,
    line: &str,
) -> Result<()> {
    let Some(id) = request_id(line) else {
        // A notification alone never wakes the daemon up again.
        if let Some(active) = link.as_mut()
            && send_line(&mut active.writer, line).await.is_err()
            && let Some(dead) = link.take()
        {
            dead.finish().await?;
        }
        return Ok(());
    };

    // Second pass only when the first connection turned out to be dead before it took any byte.
    for _ in 0..2 {
        if let Some(dead) = link.take_if(|l| !l.in_flight.is_open()) {
            dead.finish().await?;
        }
        let active = match link {
            Some(active) => active,
            None => match DaemonLink::connect(paths, server, host).await {
                Ok(new) => link.insert(new),
                Err(e) => {
                    reply_error(host, &id, &not_sent(&format!("{e:#}"))).await?;
                    return Ok(());
                }
            },
        };
        if !active.in_flight.insert(&id) {
            continue;
        }
        let Err(failure) = send_line(&mut active.writer, line).await else {
            return Ok(());
        };
        // A partly sent request stays in flight, so the relay reports its outcome as unknown.
        // `remove` is false when the relay already did that.
        let send_again = failure == SendFailure::NothingSent && active.in_flight.remove(&id);
        if let Some(dead) = link.take() {
            dead.finish().await?;
        }
        if !send_again {
            return Ok(());
        }
    }
    reply_error(host, &id, &not_sent("mcpgeard keeps closing the connection")).await?;
    Ok(())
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

    fn fixture() -> Value {
        serde_json::from_str(include_str!(
            "../../../tests/fixtures/proxy_daemon_loss_v1.json"
        ))
        .unwrap()
    }

    async fn host_lines(host: &Shared<Vec<u8>>) -> Vec<Value> {
        String::from_utf8(host.lock().await.clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}")))
            .collect()
    }

    #[tokio::test]
    async fn truncated_reply_is_dropped_and_its_request_reported_as_unknown() {
        let (mut daemon, reader) = tokio::io::duplex(1024);
        let host = Shared::<Vec<u8>>::default();
        let in_flight = InFlight::new();
        assert!(in_flight.insert(&json!(1)) && in_flight.insert(&json!(2)));
        let complete = json!({"jsonrpc": "2.0", "id": 1, "result": {}});
        daemon
            .write_all(format!("{complete}\n{{\"jsonrpc\":\"2.0\",\"id\":2,\"res").as_bytes())
            .await
            .unwrap();
        drop(daemon);

        relay_replies(reader, in_flight, host.clone()).await.unwrap();
        assert_eq!(
            host_lines(&host).await,
            [complete, fixture()["outcome_unknown"].clone()]
        );
    }

    #[tokio::test]
    async fn not_sent_reply_matches_golden_fixture() {
        let host = Shared::<Vec<u8>>::default();
        reply_error(&host, &json!(2), &not_sent("<reason>")).await.unwrap();
        assert_eq!(host_lines(&host).await, [fixture()["not_sent"].clone()]);
    }

    /// Only a request of which no byte left may be sent again.
    #[tokio::test]
    async fn partial_write_is_never_reported_as_unsent() {
        let request = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#;

        let (mut writer, daemon) = tokio::io::duplex(1024);
        drop(daemon);
        assert_eq!(send_line(&mut writer, request).await, Err(SendFailure::NothingSent));

        // Room for the whole JSON but not for its newline: the daemon could still run it.
        let (mut writer, daemon) = tokio::io::duplex(request.len());
        let (sent, ()) = tokio::join!(send_line(&mut writer, request), async {
            tokio::task::yield_now().await;
            drop(daemon);
        });
        assert_eq!(sent, Err(SendFailure::PartlySent));
    }
}
