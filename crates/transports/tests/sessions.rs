//! Exercise real framing over loopback and child pipes with no external services.
use mcpgear_transports::{GatewayMcpSession, HttpMcpSession, StdioSession, TransportError};
use reqwest::Client;
use serde_json::{Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

const INTERLEAVED: &str = include_str!("../../../tests/fixtures/transport_interleaved_v1.jsonl");
const TIMEOUT: Duration = Duration::from_secs(5);
const LIMIT: usize = 16 * 1024 * 1024;
const JSON: &str = "application/json";
const SSE: &str = "text/event-stream";
const REPLY: &str = r#"{"jsonrpc":"2.0","id":1,"result":"private-marker"}"#;

fn client() -> Client {
    Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

enum Ending {
    Complete,
    Interrupted,
    ShortContentLength,
    Stall,
}

// Consume the complete POST before closing the socket. A missing final chunk
// simulates an interrupted transfer even if the payload already parses.
async fn mock(status: u16, mime: &str, body: &[u8], ending: Ending) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let framing = match ending {
        Ending::ShortContentLength => format!("Content-Length: {}", body.len() + 1),
        _ => "Transfer-Encoding: chunked".into(),
    };
    let headers = format!(
        "HTTP/1.1 {status} Mock\r\nContent-Type: {mime}\r\n{framing}\r\nConnection: close\r\n\r\n"
    );
    let body = body.to_vec();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut len = None;
        loop {
            let mut line = String::new();
            assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_lowercase().strip_prefix("content-length:") {
                len = Some(n.trim().parse::<usize>().unwrap());
            }
        }
        let mut request = vec![0; len.unwrap()];
        stream.read_exact(&mut request).await.unwrap();
        let mut socket = stream.into_inner();
        socket.write_all(headers.as_bytes()).await.unwrap();
        if matches!(ending, Ending::ShortContentLength) {
            socket.write_all(&body).await.unwrap();
            return;
        }
        for part in body.chunks(32 * 1024) {
            let framing = format!("{:x}\r\n", part.len());
            if socket.write_all(framing.as_bytes()).await.is_err()
                || socket.write_all(part).await.is_err()
                || socket.write_all(b"\r\n").await.is_err()
            {
                return; // The client may close early on a size limit.
            }
        }
        match ending {
            Ending::Complete => {
                let _ = socket.write_all(b"0\r\n\r\n").await;
            }
            Ending::Interrupted | Ending::ShortContentLength => (),
            Ending::Stall => std::future::pending().await,
        }
    });
    url
}

async fn request(
    status: u16,
    mime: &str,
    body: &[u8],
    ending: Ending,
) -> Result<Value, TransportError> {
    let url = mock(status, mime, body, ending).await;
    HttpMcpSession::new(client(), url, Default::default())
        .request("initialize", None, TIMEOUT)
        .await
}

fn assert_private(err: &TransportError) {
    assert!(!format!("{err} {err:?}").contains("private-marker"));
}

#[tokio::test]
async fn complete_json_and_multiline_sse_select_the_expected_response() {
    assert_eq!(
        request(200, JSON, REPLY.as_bytes(), Ending::Complete)
            .await
            .unwrap(),
        "private-marker"
    );
    let mut events = String::new();
    for line in INTERLEAVED.lines() {
        events.push_str("data: ");
        events.push_str(&line.replace(",\"result\"", ",\r\ndata: \"result\""));
        events.push_str("\r\n\r\n");
    }
    let result = request(200, SSE, events.as_bytes(), Ending::Complete)
        .await
        .unwrap();
    assert_eq!(result["instructions"], "matched");
}

#[tokio::test]
async fn exact_limit_is_valid_but_one_more_byte_rejects_even_a_valid_prefix() {
    for (mime, prefix) in [
        (JSON, REPLY.to_owned()),
        (SSE, format!("data: {REPLY}\n\n")),
    ] {
        let mut body = prefix.into_bytes();
        body.resize(LIMIT, b' ');
        assert_eq!(
            request(200, mime, &body, Ending::Complete).await.unwrap(),
            "private-marker"
        );
        assert!(matches!(
            request(200, mime, &body, Ending::Interrupted).await,
            Err(TransportError::BodyReadFailed)
        ));
        body.push(b' ');
        let error = request(200, mime, &body, Ending::Complete)
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::BodyTooLarge(LIMIT)));
        assert_private(&error);
    }
}

#[tokio::test]
async fn read_failure_takes_precedence_over_json_or_sse_parsing() {
    for (mime, prefix) in [
        (JSON, REPLY.to_owned()),
        (JSON, REPLY[..30].to_owned()),
        (SSE, format!("data: {REPLY}\n\n")),
    ] {
        let error = request(200, mime, prefix.as_bytes(), Ending::Interrupted)
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::BodyReadFailed), "{error}");
        assert_private(&error);
    }
}

#[tokio::test]
async fn short_content_and_stalled_bodies_have_distinct_results() {
    let incomplete = request(200, JSON, REPLY.as_bytes(), Ending::ShortContentLength).await;
    assert!(matches!(incomplete, Err(TransportError::BodyReadFailed)));
    let url = mock(200, JSON, REPLY.as_bytes(), Ending::Stall).await;
    let err = HttpMcpSession::new(client(), url, Default::default())
        .request("initialize", None, Duration::from_millis(500))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::Timeout(500)), "{err}");
    assert_private(&err);

    let url = mock(403, JSON, REPLY.as_bytes(), Ending::Stall).await;
    let gateway = GatewayMcpSession::new(client(), url, "demo".into());
    let err = tokio::time::timeout(TIMEOUT / 2, gateway.list_tools(TIMEOUT))
        .await
        .expect("a small stalled error body delayed status reporting")
        .unwrap_err();
    assert!(matches!(err, TransportError::PolicyDenied { status: 403 }));
    assert_private(&err);
}

#[tokio::test]
async fn error_drain_stops_at_64_kib_without_waiting_for_eof() {
    let body = vec![b'x'; 64 * 1024];
    let error = tokio::time::timeout(TIMEOUT / 2, request(401, JSON, &body, Ending::Stall))
        .await
        .expect("read past the error body limit")
        .unwrap_err();
    assert!(matches!(
        error,
        TransportError::AuthRejected { status: 401 }
    ));
}

#[tokio::test]
async fn malformed_and_error_bodies_never_appear_in_diagnostics() {
    let mut body = REPLY.as_bytes().to_vec();
    body.resize(70 * 1024, b'x');
    for status in [401, 403, 500] {
        let error = request(status, JSON, &body, Ending::Interrupted)
            .await
            .unwrap_err();
        assert_private(&error);
        assert!(error.to_string().contains(&status.to_string()));
        assert_eq!(
            matches!(error, TransportError::AuthRejected { .. }),
            status != 500
        );
    }
    let malformed = br#"{"jsonrpc":"2.0","error":{"code":"private-marker"}}"#;
    let error = request(200, JSON, malformed, Ending::Complete)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Serde { .. }));
    assert_private(&error);
    let rpc = br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"private-marker"}}"#;
    let event = format!("data: {}\n\n", std::str::from_utf8(rpc).unwrap());
    let error = request(200, SSE, event.as_bytes(), Ending::Complete)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Rpc { code: -32000 }));
    assert_private(&error);
    let error =
        TransportError::from(serde_json::from_value::<u64>(json!("private-marker")).unwrap_err());
    assert_eq!(error.to_string(), "JSON error");
    assert_private(&error);
    let error = request(200, JSON, rpc, Ending::Complete).await.unwrap_err();
    assert!(matches!(error, TransportError::Rpc { code: -32000 }));
    assert_private(&error);
    let error = request(200, JSON, b"private-marker\xff", Ending::Complete)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::InvalidUtf8));
    assert_private(&error);
}

#[tokio::test]
async fn gateway_keeps_status_classification_and_requires_a_complete_body() {
    for status in [200, 400, 401, 403, 500] {
        let url = mock(
            status,
            JSON,
            br#"{"tools":[],"info":"private-marker"}"#,
            Ending::Interrupted,
        )
        .await;
        let session = GatewayMcpSession::new(client(), url, "demo".into());
        let error = session.list_tools(TIMEOUT).await.unwrap_err();
        assert_private(&error);
        assert!(matches!(
            (status, error),
            (200, TransportError::BodyReadFailed)
                | (400, TransportError::InvalidArguments { .. })
                | (401, TransportError::AuthRejected { .. })
                | (403, TransportError::PolicyDenied { .. })
                | (500, TransportError::Http(_))
        ));
    }
}

#[tokio::test]
async fn stdio_skips_reverse_requests_notifications_and_unrelated_responses() {
    let script = r#"
import json, sys
def read():
    return json.loads(sys.stdin.readline())
assert read()['method'] == 'initialize'
print('private-marker', file=sys.stderr)
print(sys.argv[1], flush=True)
assert read()['method'] == 'notifications/initialized'
req = read()
assert req['method'] == 'tools/list'
print(json.dumps({'jsonrpc':'2.0','id':req['id'],'result':{'tools':[{'name':'hello'}]}}), flush=True)
req = read()
print(json.dumps({'jsonrpc':'2.0','id':req['id'],'error':{'code':-32000,'message':'private-marker'}}), flush=True)
read()
sys.stdout.write('{"jsonrpc":"2.0","id":')
"#;
    let args = ["-c".into(), script.into(), INTERLEAVED.into()];
    let mut session =
        StdioSession::spawn_and_initialize("python3", &args, &Default::default(), TIMEOUT)
            .await
            .unwrap();
    assert_eq!(session.server_instructions(), Some("matched"));
    assert_eq!(session.list_tools(TIMEOUT).await.unwrap()[0].name, "hello");
    let error = session
        .request("ping", Some(json!({})), TIMEOUT)
        .await
        .unwrap_err();
    assert!(matches!(error, TransportError::Rpc { code: -32000 }));
    assert_private(&error);
    let error = session.request("ping", None, TIMEOUT).await.unwrap_err();
    assert!(matches!(error, TransportError::Closed));
    assert_private(&error);
    session.shutdown().await;
}
