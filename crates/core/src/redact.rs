//! `core::redact` — Daemon egress Output Secret Scrubber.
//!
//! - Exact-match scrubbing (raw, base64 all 3 alignments including unpadded full groups +
//!   URL-safe base64, URL-encoded upper/lower/form `+`, hex lower/upper) applies to ALL
//!   daemon outputs: tool success results, errors, logs, spill files, `brief`, `status`.
//! - Heuristic `Bearer`/`Basic`/JWT/query-token regexes apply ONLY to errors, logs, and
//!   audit entries (never to successful tool results).
//! - JSON-aware: parses JSON and scrubs both object keys and decoded string values in place.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use regex::Regex;
use serde_json::{Map, Value};
use std::sync::LazyLock;

pub const MIN_SCRUBBABLE_SECRET_LEN: usize = 12;
const MAX_PATTERNS: usize = 512;

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)((?:Bearer|Basic)\s+)[A-Za-z0-9._~+/=-]{12,}").expect("valid auth regex")
});

static JWT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
        .expect("valid jwt regex")
});

static QUERY_TOKEN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:access_token|token|api_key|apikey|key|secret)=)[^&\s#]{8,}")
        .expect("valid query token regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedactChannel {
    /// Successful tool output / structured content: exact secret matches ONLY.
    ToolResult,
    /// Errors, child stderr, audit logs, doctor output: exact matches + heuristic auth patterns.
    Diagnostic,
}

#[derive(Debug, Clone)]
struct SecretPattern {
    needle: String,
    replacement: String,
    generation: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SecretScrubber {
    patterns: Vec<SecretPattern>,
    next_generation: u64,
    max_needle_len: usize,
    short_secret_warnings: Vec<String>,
}

impl SecretScrubber {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a secret value associated with `server_id`.
    /// Evicts oldest rotated patterns when hitting `MAX_PATTERNS` so active tokens
    /// are NEVER silently dropped after repeated OAuth rotations.
    /// Returns `false` if shorter than `MIN_SCRUBBABLE_SECRET_LEN` (12 chars) and records a warning.
    pub fn register_secret(&mut self, server_id: &str, secret: &str) -> bool {
        if secret.len() < MIN_SCRUBBABLE_SECRET_LEN {
            let msg = format!(
                "server '{server_id}' has a secret shorter than {MIN_SCRUBBABLE_SECRET_LEN} chars; exact-match scrubbing skipped"
            );
            if !self.short_secret_warnings.contains(&msg) {
                self.short_secret_warnings.push(msg);
            }
            return false;
        }

        self.next_generation = self.next_generation.saturating_add(1);
        let gen_seq = self.next_generation;
        let replacement = format!("[REDACTED:{server_id}]");
        let mut variants = Vec::new();
        variants.push(secret.to_string());
        variants.push(percent_encode(secret, true));
        variants.push(percent_encode(secret, false));
        if secret.contains(' ') {
            variants.push(secret.replace(' ', "+"));
        }
        let hex_lower = hex::encode(secret.as_bytes());
        variants.push(hex_lower.to_ascii_uppercase());
        variants.push(hex_lower);

        // Base64 (standard & URL-safe) at all 3 byte alignments including unpadded full groups
        // so both `base64(secret + ":")` and `base64("user:" + secret)` are caught!
        variants.extend(base64_three_alignments(secret.as_bytes(), false));
        variants.extend(base64_three_alignments(secret.as_bytes(), true));

        for needle in variants {
            if needle.len() < MIN_SCRUBBABLE_SECRET_LEN {
                continue;
            }
            if let Some(existing) = self.patterns.iter_mut().find(|p| p.needle == needle) {
                existing.generation = gen_seq;
                continue;
            }
            if self.patterns.len() >= MAX_PATTERNS
                && let Some((oldest_idx, _)) = self
                    .patterns
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, p)| p.generation)
            {
                self.patterns.swap_remove(oldest_idx);
            }
            self.patterns.push(SecretPattern {
                needle,
                replacement: replacement.clone(),
                generation: gen_seq,
            });
        }
        self.max_needle_len = self
            .patterns
            .iter()
            .map(|p| p.needle.len())
            .max()
            .unwrap_or(0);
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

    pub fn scrub_text(&self, input: &str, channel: RedactChannel) -> String {
        let mut out = input.to_string();
        for pat in &self.patterns {
            if out.contains(&pat.needle) {
                out = out.replace(&pat.needle, &pat.replacement);
            }
        }
        if channel == RedactChannel::Diagnostic {
            out = BEARER_RE
                .replace_all(&out, "${1}[REDACTED:auth]")
                .into_owned();
            out = JWT_RE.replace_all(&out, "[REDACTED:jwt]").into_owned();
            out = QUERY_TOKEN_RE
                .replace_all(&out, "${1}[REDACTED:param]")
                .into_owned();
        }
        out
    }

    /// Scrubs a parsed JSON value in place across all object keys and decoded string values.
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
                let old = std::mem::take(map);
                let mut rebuilt = Map::with_capacity(old.len());
                for (k, mut v) in old {
                    let clean_k = self.scrub_text(&k, channel);
                    self.scrub_json(&mut v, channel);
                    rebuilt.insert(clean_k, v);
                }
                *map = rebuilt;
            }
            _ => {}
        }
    }

    pub fn scrub_payload(&self, raw: &str, channel: RedactChannel) -> String {
        if let Ok(mut parsed) = serde_json::from_str::<Value>(raw) {
            self.scrub_json(&mut parsed, channel);
            serde_json::to_string(&parsed).unwrap_or_else(|_| self.scrub_text(raw, channel))
        } else {
            self.scrub_text(raw, channel)
        }
    }
}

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

/// Computes base64 interior substrings for offsets 0, 1, and 2 (both standard and URL-safe),
/// including unpadded full 3-byte groups at offset 0 so `base64(secret + ":")` matches even when `len % 3 != 0`.
fn base64_three_alignments(bytes: &[u8], url_safe: bool) -> Vec<String> {
    let encode = |b: &[u8]| -> String {
        if url_safe {
            URL_SAFE_NO_PAD.encode(b)
        } else {
            STANDARD.encode(b)
        }
    };
    let mut out = Vec::new();
    out.push(encode(bytes));
    let full_len = bytes.len() - (bytes.len() % 3);
    if full_len > 0 && full_len < bytes.len() {
        let prefix = encode(&bytes[..full_len]);
        if prefix.len() >= MIN_SCRUBBABLE_SECRET_LEN {
            out.push(prefix);
        }
    }
    for pad in [1usize, 2usize] {
        let mut buf = vec![0u8; pad];
        buf.extend_from_slice(bytes);
        let encoded = encode(&buf);
        let trim_start = if pad == 1 { 2 } else { 3 };
        let trimmed = encoded.trim_end_matches('=');
        if trimmed.len() > trim_start + 2 {
            let core = &trimmed[trim_start..trimmed.len() - 1];
            if core.len() >= MIN_SCRUBBABLE_SECRET_LEN {
                out.push(core.to_string());
            }
        }
    }
    out
}

fn percent_encode(s: &str, uppercase: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if uppercase {
            out.push_str(&format!("%{b:02X}"));
        } else {
            out.push_str(&format!("%{b:02x}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_json_escaped_keys_and_base64_basic_forms() {
        let mut scrubber = SecretScrubber::new();
        // Length 34 (`34 % 3 == 1`) tests alignment-0 trailing byte (`secret:`)!
        let secret = "sk_live_super_secret_token_9876543";
        assert!(scrubber.register_secret("stripe", secret));

        let raw_json = format!(r#"{{"{secret}":"failed with \u0073k_live_super_secret_token_9876543"}}"#);
        let scrubbed = scrubber.scrub_payload(&raw_json, RedactChannel::ToolResult);
        assert!(!scrubbed.contains("super_secret_token"));
        assert!(scrubbed.contains("[REDACTED:stripe]"));

        // Both `Basic base64("secret:")` and `Basic base64("u:secret")` MUST match!
        let basic_user_only = STANDARD.encode(format!("{secret}:"));
        assert!(
            scrubber
                .scrub_text(&basic_user_only, RedactChannel::ToolResult)
                .contains("[REDACTED:stripe]")
        );
        let basic_pass = STANDARD.encode(format!("u:{secret}"));
        assert!(
            scrubber
                .scrub_text(&basic_pass, RedactChannel::ToolResult)
                .contains("[REDACTED:stripe]")
        );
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

    #[test]
    fn fifo_eviction_keeps_active_secret_scrubbed_after_many_rotations() {
        let mut scrubber = SecretScrubber::new();
        for i in 0..60 {
            let tok = format!("oauth_rotated_token_generation_{i:04}_abcdef");
            assert!(scrubber.register_secret("linear", &tok));
        }
        let latest = "oauth_rotated_token_generation_0059_abcdef";
        assert_eq!(
            scrubber.scrub_text(&format!("leak={latest}"), RedactChannel::ToolResult),
            "leak=[REDACTED:linear]"
        );
    }
}
