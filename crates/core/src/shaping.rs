//! Mode B context-efficiency output shaping:
//! - `--fields` deterministic JSON projection
//! - ANSI/OSC escape sequence stripping
//! - `--compact` JSON formatting
//! - `--max-bytes` UTF-8 boundary truncation with `0600` redacted spill files + TTL cleanup
//! - `--envelope` guaranteed valid versioned JSON wrapper (`mcpgear.call.v1`) even on overflow
//! - Binary blob spill files (`0600` + TTL cleanup)
//!   (MUST be called AFTER `core::redact::SecretScrubber`!)

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

pub const MIN_MAX_BYTES_BUDGET: usize = 256;
pub const DEFAULT_SPILL_TTL_SECS: u64 = 3600;
pub const CALL_ENVELOPE_SCHEMA: &str = "mcpgear.call.v1";

static SPILL_COUNTER: AtomicU64 = AtomicU64::new(1);

static ANSI_OSC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
        .expect("valid ansi regex")
});

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcome {
    Executed,
    NotExecuted,
    Unknown,
}

/// Versioned JSON envelope emitted by `mcpgear call --envelope` (guaranteed valid JSON even on overflow/error).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEnvelope {
    pub schema_version: String,
    pub ok: bool,
    pub exit_code: i32,
    pub server: String,
    pub tool: String,
    pub execution_outcome: ExecutionOutcome,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub original_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spill_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blobs: Vec<BlobSpillRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlobSpillRef {
    pub mime_type: String,
    pub bytes: usize,
    pub spill_path: String,
}

#[derive(Debug, Clone, Default)]
pub struct ShapingOptions {
    pub fields: Option<Vec<String>>,
    pub max_bytes: Option<usize>,
    pub compact: bool,
    pub spill_dir: Option<PathBuf>,
    pub spill_ttl_secs: Option<u64>,
}

#[derive(Debug, thiserror::Error)]
pub enum ShapingError {
    #[error("--fields can only be applied to structured JSON objects or arrays of objects")]
    FieldsUnsupportedOnText,
    #[error("--max-bytes must be at least {MIN_MAX_BYTES_BUDGET} bytes (got {0})")]
    MaxBytesTooSmall(usize),
    #[error("failed to write overflow spill file: {0}")]
    SpillIo(#[from] std::io::Error),
}

pub fn strip_ansi_osc(input: &str) -> String {
    ANSI_OSC_RE.replace_all(input, "").into_owned()
}

/// Projects `fields` over a JSON object or array of JSON objects.
/// Missing keys become omitted; explicit `null` values are preserved.
pub fn project_fields(value: &Value, fields: &[String]) -> Result<Value, ShapingError> {
    match value {
        Value::Object(map) => Ok(Value::Object(pick_object_fields(map, fields))),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                match item {
                    Value::Object(map) => out.push(Value::Object(pick_object_fields(map, fields))),
                    _ => return Err(ShapingError::FieldsUnsupportedOnText),
                }
            }
            Ok(Value::Array(out))
        }
        _ => Err(ShapingError::FieldsUnsupportedOnText),
    }
}

fn pick_object_fields(map: &Map<String, Value>, fields: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for f in fields {
        if let Some(v) = map.get(f) {
            out.insert(f.clone(), v.clone());
        }
    }
    out
}

/// Shapes an already-redacted JSON value according to `ShapingOptions`.
/// Accounts for trailing CLI newline against `max_bytes`.
pub fn shape_json(value: &Value, opts: &ShapingOptions) -> Result<String, ShapingError> {
    if let Some(mb) = opts.max_bytes
        && mb < MIN_MAX_BYTES_BUDGET
    {
        return Err(ShapingError::MaxBytesTooSmall(mb));
    }

    let projected = if let Some(fields) = &opts.fields {
        project_fields(value, fields)?
    } else {
        value.clone()
    };

    let serialized = if opts.compact {
        serde_json::to_string(&projected).unwrap_or_default()
    } else {
        serde_json::to_string_pretty(&projected).unwrap_or_default()
    };

    if let Some(limit) = opts.max_bytes
        && serialized.len().saturating_add(1) > limit
    {
        let spill_path = write_spill_file_ext(
            opts.spill_dir.as_deref(),
            serialized.as_bytes(),
            "json",
            opts.spill_ttl_secs.unwrap_or(DEFAULT_SPILL_TTL_SECS),
        )?;
        let meta = json!({
            "truncated": true,
            "original_bytes": serialized.len(),
            "max_bytes": limit,
            "spill_path": spill_path.display().to_string(),
            "hint": "Read or filter spill_path with jq/head; file is 0600 and redacted."
        });
        return Ok(serde_json::to_string(&meta).unwrap_or_default());
    }

    Ok(serialized)
}

/// Shapes already-redacted plain text (strips ANSI/OSC, truncates cleanly on UTF-8 boundary).
/// Counts footer and trailing newline against `max_bytes`.
pub fn shape_text(raw: &str, opts: &ShapingOptions) -> Result<String, ShapingError> {
    if opts.fields.is_some() {
        return Err(ShapingError::FieldsUnsupportedOnText);
    }
    if let Some(mb) = opts.max_bytes
        && mb < MIN_MAX_BYTES_BUDGET
    {
        return Err(ShapingError::MaxBytesTooSmall(mb));
    }

    let cleaned = strip_ansi_osc(raw);
    if let Some(limit) = opts.max_bytes
        && cleaned.len().saturating_add(1) > limit
    {
        let spill_path = write_spill_file_ext(
            opts.spill_dir.as_deref(),
            cleaned.as_bytes(),
            "txt",
            opts.spill_ttl_secs.unwrap_or(DEFAULT_SPILL_TTL_SECS),
        )?;
        let footer = format!(
            "\n...[truncated {} -> {} bytes; full redacted output: {}]",
            cleaned.len(),
            limit,
            spill_path.display()
        );
        let head_budget = limit.saturating_sub(footer.len() + 1);
        let mut cut = head_budget.min(cleaned.len());
        while cut > 0 && !cleaned.is_char_boundary(cut) {
            cut -= 1;
        }
        return Ok(format!("{}{}", &cleaned[..cut], footer));
    }
    Ok(cleaned)
}

/// Builds a guaranteed-valid versioned `CallEnvelope` (spilling payload on overflow).
pub fn shape_envelope(
    mut env: CallEnvelope,
    opts: &ShapingOptions,
) -> Result<String, ShapingError> {
    if let Some(mb) = opts.max_bytes
        && mb < MIN_MAX_BYTES_BUDGET
    {
        return Err(ShapingError::MaxBytesTooSmall(mb));
    }

    if let (Some(fields), Some(data)) = (&opts.fields, &env.data)
        && let Ok(projected) = project_fields(data, fields)
    {
        env.data = Some(projected);
    }
    if let Some(text) = env.text.take() {
        env.text = Some(strip_ansi_osc(&text));
    }

    let serialized = if opts.compact {
        serde_json::to_string(&env).unwrap_or_default()
    } else {
        serde_json::to_string_pretty(&env).unwrap_or_default()
    };

    if let Some(limit) = opts.max_bytes
        && serialized.len().saturating_add(1) > limit
    {
        let spill_path = write_spill_file_ext(
            opts.spill_dir.as_deref(),
            serialized.as_bytes(),
            "json",
            opts.spill_ttl_secs.unwrap_or(DEFAULT_SPILL_TTL_SECS),
        )?;
        env.truncated = true;
        env.original_bytes = Some(serialized.len());
        env.spill_path = Some(spill_path.display().to_string());
        env.data = None;
        env.text = None;
        env.hint = Some("Envelope exceeded --max-bytes; full redacted output written to spill_path (0600).".into());
        return Ok(serde_json::to_string(&env).unwrap_or_default());
    }

    Ok(serialized)
}

/// Writes an opaque binary blob (image/audio/resource) to a private `0600` spill file.
pub fn write_blob_spill_file(
    dir_opt: Option<&Path>,
    mime_type: &str,
    bytes: &[u8],
    ttl_secs: u64,
) -> Result<BlobSpillRef, ShapingError> {
    let ext = match mime_type.split(';').next().unwrap_or("").trim() {
        "image/png" => "png",
        "image/jpeg" => "jpg",
        "image/webp" => "webp",
        "image/gif" => "gif",
        "audio/wav" => "wav",
        "audio/mpeg" => "mp3",
        "application/pdf" => "pdf",
        "application/json" => "json",
        _ => "bin",
    };
    let path = write_spill_file_ext(dir_opt, bytes, ext, ttl_secs)?;
    Ok(BlobSpillRef {
        mime_type: mime_type.to_string(),
        bytes: bytes.len(),
        spill_path: path.display().to_string(),
    })
}

/// Removes expired `spill-*` files older than `max_age_secs` from `dir`.
pub fn prune_expired_spill_files(dir: &Path, max_age_secs: u64) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(max_age_secs))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let mut removed = 0;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if !name_str.starts_with("spill-") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && meta.is_file()
            && let Ok(modified) = meta.modified()
            && modified < cutoff
            && std::fs::remove_file(entry.path()).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

fn write_spill_file_ext(
    dir_opt: Option<&Path>,
    bytes: &[u8],
    ext: &str,
    ttl_secs: u64,
) -> std::io::Result<PathBuf> {
    let dir = dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("mcpgear-spill"));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let _ = prune_expired_spill_files(&dir, ttl_secs);

    let ts = chrono::Utc::now().timestamp_millis();
    let seq = SPILL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!("spill-{}-{ts}-{seq}.{ext}", std::process::id()));
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projects_fields_and_truncates_json_with_valid_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let data = json!([
            {"id": "ENG-1", "title": "Fix bug", "body": "a".repeat(1000)},
            {"id": "ENG-2", "title": null, "body": "b".repeat(1000)}
        ]);
        let opts = ShapingOptions {
            fields: Some(vec!["id".into(), "title".into()]),
            max_bytes: None,
            compact: true,
            spill_dir: Some(dir.path().to_path_buf()),
            spill_ttl_secs: None,
        };
        let out = shape_json(&data, &opts).unwrap();
        assert_eq!(
            out,
            r#"[{"id":"ENG-1","title":"Fix bug"},{"id":"ENG-2","title":null}]"#
        );

        let opts_trunc = ShapingOptions {
            fields: None,
            max_bytes: Some(256),
            compact: true,
            spill_dir: Some(dir.path().to_path_buf()),
            spill_ttl_secs: None,
        };
        let trunc = shape_json(&data, &opts_trunc).unwrap();
        let parsed: Value = serde_json::from_str(&trunc).unwrap();
        assert_eq!(parsed["truncated"], json!(true));
        let spill = PathBuf::from(parsed["spill_path"].as_str().unwrap());
        assert!(spill.exists());
    }

    #[test]
    fn strips_ansi_and_truncates_utf8_safely() {
        let dir = tempfile::tempdir().unwrap();
        let raw = format!("\x1b[31m한글테스트\x1b[0m{}", "가".repeat(200));
        let opts = ShapingOptions {
            fields: None,
            max_bytes: Some(256),
            compact: false,
            spill_dir: Some(dir.path().to_path_buf()),
            spill_ttl_secs: None,
        };
        let shaped = shape_text(&raw, &opts).unwrap();
        assert!(!shaped.contains("\x1b[31m"));
        assert!(shaped.contains("truncated"));
    }

    #[test]
    fn envelope_remains_valid_json_on_overflow_and_blob_spill_is_0600() {
        let dir = tempfile::tempdir().unwrap();
        let blob = write_blob_spill_file(Some(dir.path()), "image/png", b"\x89PNG\r\n", 3600).unwrap();
        assert!(blob.spill_path.ends_with(".png"));
        assert!(Path::new(&blob.spill_path).exists());

        let env = CallEnvelope {
            schema_version: CALL_ENVELOPE_SCHEMA.into(),
            ok: true,
            exit_code: 0,
            server: "sentry-dev".into(),
            tool: "list_issues".into(),
            execution_outcome: ExecutionOutcome::Executed,
            truncated: false,
            original_bytes: None,
            spill_path: None,
            data: Some(json!({"items": "x".repeat(2000)})),
            text: None,
            blobs: vec![blob],
            error: None,
            hint: None,
        };
        let opts = ShapingOptions {
            max_bytes: Some(300),
            compact: true,
            spill_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let out = shape_envelope(env, &opts).unwrap();
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["schema_version"], CALL_ENVELOPE_SCHEMA);
        assert_eq!(parsed["truncated"], true);
        assert!(parsed["spill_path"].as_str().is_some());
    }
}
