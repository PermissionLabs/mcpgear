//! `core::redact` — Daemon egress Output Secret Scrubber.
//!
//! - Exact-match scrubbing (raw, base64 all 3 alignments, URL-encoded, hex) applies to ALL
//!   daemon outputs: tool success results, errors, logs, spill files, `brief`, `status`.
//! - Heuristic `Bearer`/JWT regexes apply ONLY to errors, logs, and audit entries (never to
//!   successful tool results, preventing corruption of legitimate code/docs).
//! - JSON-aware: parses JSON and scrubs decoded string values in place so JSON stays valid
//!   and `\/` / `\uXXXX` escapes cannot bypass matching.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

pub const MIN_SCRUBBABLE_SECRET_LEN: usize = 12;
const MAX_PATTERNS: usize = 512;

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}").expect("valid bearer regex")
});

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("valid jwt regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactChannel {
    /// Successful tool output / structured content: exact secret matches ONLY (no heuristic JWT/Bearer regex).
    ToolResult,
    /// Errors, child stderr, audit logs, doctor output: exact matches + Bearer/JWT heuristics.
    Diagnostic,
}

#[derive(Debug, Clone)]
struct SecretPattern {
    needle: String,
    replacement: String,
}

#[derive(Debug, Clone, Default)]
pub struct SecretScrubber {
    patterns: Vec<SecretPattern>,
    max_needle_len: usize,
    short_secret_warnings: Vec<String>,
}

impl SecretScrubber {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret value associated with `server_id`.
    /// Returns `false` if shorter than `MIN_SCRUBBABLE_SECRET_LEN` (12 chars) and records a warning.
    pub fn register_secret(&mut self, server_id: &str, secret: &str) -> bool {
        if secret.len() < MIN_SCRUBBABLE_SECRET_LEN {
            self.short_secret_warnings.push(format!(
                "server '{server_id}' has a secret shorter than {MIN_SCRUBBABLE_SECRET_LEN} chars; exact-match scrubbing skipped to prevent output corruption"
            ));
            return false;
        }

        let replacement = format!("[REDACTED:{server_id}]");
        let mut variants = Vec::new();
        variants.push(secret.to_string());
        variants.push(percent_encode(secret));
        variants.push(hex::encode(secret.as_bytes()));

        // Base64 at all 3 byte alignments (catches e.g. `Basic base64(user:secret)`).
        variants.extend(base64_three_alignments(secret.as_bytes()));
        variants.push(URL_SAFE_NO_PAD.encode(secret.as_bytes()));

        for needle in variants {
            if needle.len() < MIN_SCRUBBABLE_SECRET_LEN {
                continue;
            }
            if self.patterns.len() >= MAX_PATTERNS {
                break;
            }
            if !self.patterns.iter().any(|p| p.needle == needle) {
                self.max_needle_len = self.max_needle_len.max(needle.len());
                self.patterns.push(SecretPattern {
                    needle,
                    replacement: replacement.clone(),
                });
            }
        }
        // Sort longest-first so longer encoded forms match before substrings.
        self.patterns
            .sort_by_key(|a| std::cmp::Reverse(a.needle.len()));
        true
    }

    pub fn short_secret_warnings(&self) -> &[String] {
        &self.short_secret_warnings
    }

    /// Overlap size required for streaming chunk scrubbers (`max_needle_len - 1`).
    pub fn stream_overlap_bytes(&self) -> usize {
        self.max_needle_len.saturating_sub(1)
    }

    /// Scrubs a plain text string on the specified channel.
    pub fn scrub_text(&self, input: &str, channel: RedactChannel) -> String {
        let mut out = input.to_string();
        for pat in &self.patterns {
            if out.contains(&pat.needle) {
                out = out.replace(&pat.needle, &pat.replacement);
            }
        }
        if channel == RedactChannel::Diagnostic {
            out = BEARER_RE
                .replace_all(&out, "${1}[REDACTED:bearer]")
                .into_owned();
            out = JWT_RE.replace_all(&out, "[REDACTED:jwt]").into_owned();
        }
        out
    }

    /// Scrubs a parsed JSON value in place across all decoded string values (catches `\/` and `\uXXXX` escapes)
    /// while preserving valid JSON structure.
    pub fn scrub_json(&self, value: &mut Value, channel: RedactChannel) {
        match value {
            Value::String(s) => {
                *s = self.scrub_text(s, channel);
            }
            Value::Array(arr) => {
                for item in arr {
                    self.scrub_json(item, channel);
                }
            }
            Value::Object(map) => {
                for v in map.values_mut() {
                    self.scrub_json(v, channel);
                }
            }
            _ => {}
        }
    }

    /// Parses JSON if valid and scrubs decoded strings; otherwise scrubs raw text.
    pub fn scrub_payload(&self, raw: &str, channel: RedactChannel) -> String {
        if let Ok(mut parsed) = serde_json::from_str::<Value>(raw) {
            self.scrub_json(&mut parsed, channel);
            serde_json::to_string(&parsed).unwrap_or_else(|_| self.scrub_text(raw, channel))
        } else {
            self.scrub_text(raw, channel)
        }
    }
}

/// Streaming scrubber that holds back `overlap` bytes across chunk boundaries so a secret
/// split across two SSE/pipe chunks is still caught cleanly.
pub struct StreamScrubber<'a> {
    scrubber: &'a SecretScrubber,
    channel: RedactChannel,
    pending: String,
}

impl<'a> StreamScrubber<'a> {
    pub fn new(scrubber: &'a SecretScrubber, channel: RedactChannel) -> Self {
        Self {
            scrubber,
            channel,
            pending: String::new(),
        }
    }

    pub fn push_chunk(&mut self, chunk: &str) -> String {
        self.pending.push_str(chunk);
        let scrubbed = self.scrubber.scrub_text(&self.pending, self.channel);
        let overlap = self.scrubber.stream_overlap_bytes();
        if scrubbed.len() <= overlap {
            self.pending = scrubbed;
            return String::new();
        }
        let mut split_at = scrubbed.len() - overlap;
        while split_at > 0 && !scrubbed.is_char_boundary(split_at) {
            split_at -= 1;
        }
        let emit = scrubbed[..split_at].to_string();
        self.pending = scrubbed[split_at..].to_string();
        emit
    }

    pub fn finish(self) -> String {
        self.scrubber.scrub_text(&self.pending, self.channel)
    }
}

/// Computes interior base64 substrings for offsets 0, 1, and 2 (skipping boundary chars
/// affected by neighboring bytes in e.g. `user:secret`).
fn base64_three_alignments(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    out.push(STANDARD.encode(bytes));
    for pad in [1usize, 2usize] {
        let mut buf = vec![0u8; pad];
        buf.extend_from_slice(bytes);
        let encoded = STANDARD.encode(&buf);
        // Strip leading 2 or 3 chars affected by prefix padding and trailing '=' padding.
        let trim_start = if pad == 1 { 2 } else { 3 };
        let trimmed = encoded.trim_end_matches('=');
        if trimmed.len() > trim_start + 2 {
            // Also trim last char which may depend on trailing byte
            let core = &trimmed[trim_start..trimmed.len() - 1];
            if core.len() >= MIN_SCRUBBABLE_SECRET_LEN {
                out.push(core.to_string());
            }
        }
    }
    out
}

fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_json_escaped_and_base64_aligned_secrets() {
        let mut scrubber = SecretScrubber::new();
        let secret = "sntrys_super_secret_token_987654321";
        assert!(scrubber.register_secret("sentry-dev", secret));

        // JSON with unicode escape for 's' (\u0073)
        let raw_json = r#"{"msg":"failed with \u0073ntrys_super_secret_token_987654321"}"#;
        let scrubbed = scrubber.scrub_payload(raw_json, RedactChannel::ToolResult);
        assert!(scrubbed.contains("[REDACTED:sentry-dev]"));
        assert!(!scrubbed.contains("super_secret_token"));

        // Basic auth base64 alignment test (`user:secret`)
        let basic = STANDARD.encode(format!("u:{secret}"));
        let scrubbed_basic = scrubber.scrub_text(&basic, RedactChannel::ToolResult);
        assert!(scrubbed_basic.contains("[REDACTED:sentry-dev]"));
    }

    #[test]
    fn does_not_corrupt_jwt_in_tool_result_but_redacts_in_diagnostic() {
        let scrubber = SecretScrubber::new();
        let sample_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        assert_eq!(
            scrubber.scrub_text(sample_jwt, RedactChannel::ToolResult),
            sample_jwt
        );
        assert_eq!(
            scrubber.scrub_text(sample_jwt, RedactChannel::Diagnostic),
            "[REDACTED:jwt]"
        );
    }

    #[test]
    fn stream_scrubber_catches_secret_split_across_chunks() {
        let mut scrubber = SecretScrubber::new();
        assert!(scrubber.register_secret("linear", "lin_api_secret_value_123456"));
        let mut stream = StreamScrubber::new(&scrubber, RedactChannel::ToolResult);
        let mut collected = String::new();
        collected.push_str(&stream.push_chunk("hello lin_api_sec"));
        collected.push_str(&stream.push_chunk("ret_value_123456 world"));
        collected.push_str(&stream.finish());
        assert_eq!(collected, "hello [REDACTED:linear] world");
    }

    #[test]
    fn skips_short_secret_with_warning() {
        let mut scrubber = SecretScrubber::new();
        assert!(!scrubber.register_secret("foo", "short123"));
        assert_eq!(scrubber.short_secret_warnings().len(), 1);
    }
}
