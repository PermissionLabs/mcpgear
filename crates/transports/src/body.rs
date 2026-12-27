//! Shared response limits for Streamable HTTP and the gateway.
use crate::TransportError;
use reqwest::Response;
use std::time::Duration;

const MAX_SUCCESS_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;

const ERROR_DRAIN_TIMEOUT: Duration = Duration::from_millis(250);

pub(crate) fn send_error(error: reqwest::Error, timeout: Duration) -> TransportError {
    if error.is_timeout() {
        TransportError::Timeout(timeout.as_millis() as u64)
    } else {
        TransportError::Http(error.without_url().to_string())
    }
}

/// Require a clean EOF, even after an exact-limit chunk or a complete SSE event.
/// A valid prefix of a broken response must never be reported as a success.
pub(crate) async fn read_success(
    mut response: Response,
    timeout: Duration,
) -> Result<String, TransportError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        if error.is_timeout() {
            TransportError::Timeout(timeout.as_millis() as u64)
        } else {
            TransportError::BodyReadFailed
        }
    })? {
        if chunk.len() > MAX_SUCCESS_BYTES - bytes.len() {
            return Err(TransportError::BodyTooLarge(MAX_SUCCESS_BYTES));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| TransportError::InvalidUtf8)
}

/// Drain small error responses for connection reuse. Never store or display
/// upstream diagnostics, and preserve the HTTP status even on a broken stream.
pub(crate) async fn discard_error(mut response: Response) {
    // Bound total drain time even if the server trickles a byte at a time.
    let _ = tokio::time::timeout(ERROR_DRAIN_TIMEOUT, async {
        let mut remaining = MAX_ERROR_BYTES;
        while remaining > 0 {
            let Ok(Some(chunk)) = response.chunk().await else {
                break;
            };
            remaining = remaining.saturating_sub(chunk.len());
        }
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body::{Body, Frame};
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};

    struct Chunks {
        sizes: std::vec::IntoIter<usize>,
        polls: Arc<AtomicUsize>,
    }

    impl Body for Chunks {
        type Data = &'static [u8];
        type Error = Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            let size = self.sizes.next().expect("read past the 64 KiB limit");
            self.polls.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Some(Ok(Frame::data(&[0; 32768][..size]))))
        }
    }

    #[tokio::test]
    async fn error_drain_stops_on_the_chunk_reaching_or_crossing_64_kib() {
        // Every frame is ready. At 65535 bytes we must poll once more, then
        // stop without even probing for EOF, independently of the timer.
        let cases: Vec<Vec<usize>> = serde_json::from_str(include_str!(
            "../../../tests/fixtures/transport_error_drain_v1.json"
        ))
        .unwrap();
        for sizes in cases {
            let polls = Arc::new(AtomicUsize::new(0));
            let body = reqwest::Body::wrap(Chunks {
                sizes: sizes.into_iter(),
                polls: polls.clone(),
            });
            discard_error(http::Response::new(body).into()).await;
            assert_eq!(polls.load(Ordering::Relaxed), 3);
        }
    }
}
