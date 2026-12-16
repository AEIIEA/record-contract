//! From a record to the inventory (contract §7.6), and the inventory's own grammar (§7.2).

use crate::bundle::read_line;
use crate::datetime;
use crate::json::{obj, Value};
use crate::sha256::{seal, sha256_hex};

pub const STEPS: [&str; 9] = [
    "line_parsed",
    "record_digest",
    "archive_path",
    "inventory_parsed",
    "path_listed",
    "manifest_available",
    "manifest_version",
    "manifest_digest",
    "line_present",
];

pub struct Listed {
    pub path: String,
    /// the store's version identity, decoded from base64url
    pub version: String,
    pub hex: String,
}

fn b64url_value(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a') as u32 + 26),
        b'0'..=b'9' => Some((c - b'0') as u32 + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// base64url (RFC 4648 §5) with no padding, canonical: the text must re-encode to itself.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let b = text.as_bytes();
    if b.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in b {
        acc = (acc << 6) | b64url_value(*c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    // canonical: the bits left over are zero
    if acc != 0 {
        return None;
    }
    Some(out)
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `^manifest/[a-z0-9_-]+/\d{4}-\d{2}-\d{2}\.jsonl$`
fn is_day_file_path(p: &str) -> bool {
    let rest = match p.strip_prefix("manifest/") {
        Some(r) => r,
        None => return false,
    };
    let (kind, file) = match rest.split_once('/') {
        Some(x) => x,
        None => return false,
    };
    if kind.is_empty() || !kind.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-') {
        return false;
    }
    let f = file.as_bytes();
    f.len() == 16
        && f[..4].iter().all(|c| c.is_ascii_digit())
        && f[4] == b'-'
        && f[5..7].iter().all(|c| c.is_ascii_digit())
        && f[7] == b'-'
        && f[8..10].iter().all(|c| c.is_ascii_digit())
        && &f[10..] == b".jsonl"
}

/// Read an inventory strictly (§7.2).
pub fn parse_inventory(bytes: &[u8]) -> Result<Vec<Listed>, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the inventory is not valid UTF-8".to_string())?;
    let body = text.strip_suffix('\n').ok_or("the inventory does not end in LF")?;
    let mut out: Vec<Listed> = Vec::new();
    for line in body.split('\n') {
        if line.is_empty() {
            return Err("the inventory holds a blank line".to_string());
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 3 {
            return Err("an inventory line is not `<path> <version> sha256:<hex>`".to_string());
        }
        let (path, version, digest) = (parts[0], parts[1], parts[2]);
        if !is_day_file_path(path) {
            return Err(format!("an inventory path is not a day file's: {}", path));
        }
        let decoded = b64url_decode(version).ok_or("an inventory version is not canonical base64url")?;
        if decoded.is_empty() || decoded.len() > 1024 {
            return Err("an inventory version does not decode to 1 to 1,024 bytes".to_string());
        }
        let version = String::from_utf8(decoded).map_err(|_| "an inventory version does not decode to valid UTF-8".to_string())?;
        let hex = match digest.strip_prefix("sha256:") {
            Some(h) if is_lower_hex64(h) => h,
            _ => return Err("an inventory digest is not sha256: and 64 lowercase hex".to_string()),
        };
        if let Some(prev) = out.last() {
            // sorted strictly by path, in code-unit order; no path twice
            if prev.path.encode_utf16().cmp(path.encode_utf16()) != std::cmp::Ordering::Less {
                return Err("the inventory's paths are not sorted strictly".to_string());
            }
        }
        out.push(Listed { path: path.to_string(), version, hex: hex.to_string() });
    }
    if out.is_empty() {
        return Err("the inventory holds no line".to_string());
    }
    Ok(out)
}

/// `^[a-z][a-z0-9_]*$`
fn is_type_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

pub struct Walk {
    pub outcome: &'static str,
    pub code: &'static str,
    pub path: Option<String>,
    /// how many steps passed before the walk ended
    pub passed: usize,
    pub ended_status: Option<&'static str>,
    pub reason: String,
}

fn end(outcome: &'static str, code: &'static str, passed: usize, path: Option<String>, reason: impl Into<String>) -> Walk {
    Walk { outcome, code, path, passed, ended_status: Some(outcome), reason: reason.into() }
}

/// The walk of nine steps, made with bytes only and no clock.
pub fn walk(
    record: Option<&[u8]>,
    line: Option<&[u8]>,
    inventory: Option<&[u8]>,
    day_file: Option<&[u8]>,
    version_label: Option<&str>,
) -> Walk {
    // 1. line_parsed
    let line_bytes = match line {
        Some(b) => b,
        None => return end("refused", "line_malformed", 0, None, "the line was not given"),
    };
    let l = match read_line(line_bytes) {
        Ok(l) => l,
        Err(e) => return end("refused", "line_malformed", 0, None, format!("the line is unreadable: {}", e.words())),
    };
    let artifact_type = match l.get("artifactType") {
        Some(Value::Str(t)) if is_type_name(t) => t.as_str(),
        _ => return end("refused", "line_malformed", 0, None, "the line's artifactType is not a type name"),
    };
    let day = match l.get("timestamp") {
        Some(Value::Str(ts)) if datetime::timestamp_names_real_day(ts) => &ts[..10],
        _ => return end("refused", "line_malformed", 0, None, "the line's timestamp names no real day"),
    };
    let sealed = match l.get("sha256") {
        Some(Value::Str(s)) if s.strip_prefix("sha256:").map_or(false, is_lower_hex64) => s.as_str(),
        _ => return end("refused", "line_malformed", 0, None, "the line's sha256 is not sha256: and 64 hex"),
    };
    if !matches!(l.get("key"), Some(Value::Str(k)) if !k.is_empty()) {
        return end("refused", "line_malformed", 0, None, "the line's key is not a non-empty string");
    }
    // 2. record_digest
    match record {
        Some(bytes) if seal(bytes) == sealed => {}
        _ => return end("refused", "record_digest_mismatch", 1, None, "the record's seal is not the line's sha256"),
    }
    // 3. archive_path: from the line, never from a file's name
    let path = format!("manifest/{}/{}.jsonl", artifact_type, day);
    // 4. inventory_parsed
    let listed = match inventory.ok_or_else(|| "the inventory was not given".to_string()).and_then(parse_inventory) {
        Ok(l) => l,
        Err(why) => return end("refused", "inventory_malformed", 3, Some(path), why),
    };
    // 5. path_listed
    let entry = match listed.iter().find(|e| e.path == path) {
        Some(e) => e,
        None => return end("not_covered", "path_not_listed", 4, Some(path), "the inventory does not list the line's day file"),
    };
    // 6. manifest_available
    let day_bytes = match day_file {
        Some(b) => b,
        None => return end("not_checked", "manifest_unavailable", 5, Some(path), "the day file at the listed version was not given"),
    };
    // 7. manifest_version: the label the file was given with, against the inventory's, as text
    if version_label != Some(entry.version.as_str()) {
        return end("refused", "manifest_version_mismatch", 6, Some(path), "the day file was given with another version label than the inventory lists");
    }
    // 8. manifest_digest
    if sha256_hex(day_bytes) != entry.hex {
        return end("refused", "manifest_digest_mismatch", 7, Some(path), "the day file's SHA-256 is not the listed one");
    }
    // 9. line_present: the file must end in LF; the line, with one final LF removed, is a whole line
    let wanted = line_bytes.strip_suffix(b"\n").unwrap_or(line_bytes);
    let body = match day_bytes.strip_suffix(b"\n") {
        Some(b) => b,
        None => {
            if day_bytes.is_empty() {
                return end("not_covered", "line_absent", 8, Some(path), "the day file is empty");
            }
            return end("refused", "manifest_incomplete", 8, Some(path), "the day file does not end in LF");
        }
    };
    if body.split(|c| *c == b'\n').any(|row| row == wanted) {
        Walk { outcome: "covered", code: "covered", path: Some(path), passed: 9, ended_status: None, reason: "the line is a whole line of the listed day file".to_string() }
    } else {
        end("not_covered", "line_absent", 8, Some(path), "the line is not a line of the day file")
    }
}

pub fn answer(w: &Walk) -> Value {
    let mut steps = Vec::new();
    for (i, code) in STEPS.iter().enumerate() {
        let status = if i < w.passed {
            "ok"
        } else if i == w.passed {
            w.ended_status.unwrap_or("ok")
        } else {
            "not_checked"
        };
        steps.push(obj(vec![("code", Value::str(code)), ("status", Value::str(status))]));
    }
    obj(vec![
        ("outcome", Value::str(w.outcome)),
        ("code", Value::str(w.code)),
        ("path", match &w.path {
            Some(p) => Value::Str(p.clone()),
            None => Value::Null,
        }),
        ("steps", Value::Arr(steps)),
        ("reason", Value::Str(w.reason.clone())),
    ])
}
