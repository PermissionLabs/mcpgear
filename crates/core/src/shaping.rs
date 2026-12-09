//! Mode B context-efficiency output shaping:
//! - `--fields` deterministic JSON projection
//! - ANSI/OSC escape sequence stripping
//! - `--compact` JSON formatting
//! - `--max-bytes` UTF-8 boundary truncation with `0600` redacted spill file metadata
//!   (MUST be called AFTER `core::redact::SecretScrubber`!)

use regex::Regex;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const MIN_MAX_BYTES_BUDGET: usize = 256;

static ANSI_OSC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))")
        .expect("valid ansi regex")
});

#[derive(Debug, Clone, Default)]
pub struct ShapingOptions {
    pub fields: Option<Vec<String>>,
    pub max_bytes: Option<usize>,
    pub compact: bool,
    pub spill_dir: Option<PathBuf>,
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
pub fn shape_json(value: &Value, opts: &ShapingOptions) -> Result<String, ShapingError> {
    if let Some(mb) = opts.max_bytes
        && mb < MIN_MAX_BYTES_BUDGET {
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
        && serialized.len() > limit {
            let spill_path = write_spill_file(opts.spill_dir.as_deref(), serialized.as_bytes())?;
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
pub fn shape_text(raw: &str, opts: &ShapingOptions) -> Result<String, ShapingError> {
    if opts.fields.is_some() {
        return Err(ShapingError::FieldsUnsupportedOnText);
    }
    if let Some(mb) = opts.max_bytes
        && mb < MIN_MAX_BYTES_BUDGET {
            return Err(ShapingError::MaxBytesTooSmall(mb));
        }

    let cleaned = strip_ansi_osc(raw);
    if let Some(limit) = opts.max_bytes
        && cleaned.len() > limit {
            let spill_path = write_spill_file(opts.spill_dir.as_deref(), cleaned.as_bytes())?;
            let footer = format!(
                "\n...[truncated {} -> {} bytes; full redacted output: {}]",
                cleaned.len(),
                limit,
                spill_path.display()
            );
            let head_budget = limit.saturating_sub(footer.len());
            let mut cut = head_budget.min(cleaned.len());
            while cut > 0 && !cleaned.is_char_boundary(cut) {
                cut -= 1;
            }
            return Ok(format!("{}{}", &cleaned[..cut], footer));
        }
    Ok(cleaned)
}

fn write_spill_file(dir_opt: Option<&Path>, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let dir = dir_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("mcpgear-spill"));
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    let ts = chrono::Utc::now().timestamp_millis();
    let path = dir.join(format!("spill-{}-{ts}.txt", std::process::id()));
    use std::io::Write;
    let mut f = std::fs::File::create(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)?;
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
        };
        let shaped = shape_text(&raw, &opts).unwrap();
        assert!(!shaped.contains("\x1b[31m"));
        assert!(shaped.contains("truncated"));
    }
}
