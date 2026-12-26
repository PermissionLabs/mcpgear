//! Shared response limits for Streamable HTTP and the gateway.
use crate::TransportError;
use reqwest::Response;

const MAX_SUCCESS_BYTES: usize = 16 * 1024 * 1024;
const MAX_ERROR_BYTES: usize = 64 * 1024;

/// Require a clean EOF, even after an exact-limit chunk or a complete SSE event.
/// A valid prefix of a broken response must never be reported as a success.
pub(crate) async fn read_success(mut response: Response) -> Result<String, TransportError> {
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| TransportError::BodyReadFailed)?
    {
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
    let mut remaining = MAX_ERROR_BYTES;
    while remaining > 0 {
        let Ok(Some(chunk)) = response.chunk().await else {
            break;
        };
        remaining = remaining.saturating_sub(chunk.len());
    }
}
