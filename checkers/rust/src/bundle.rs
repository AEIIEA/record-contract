//! The bundle and its checks (contract §6): how the folder is read (§6.2), the derived object
//! (§6.3), the nine core checks and the `profile` check (§6.4), and the verdict (§6.7).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use crate::datetime;
use crate::json::{self, deep_eq, first_difference, obj, own_key_order, Unreadable, Value};
use crate::kinds::{self, Kind, NameRule};
use crate::profile::{self, CommitMap, Resolution, Snapshot};
use crate::schema;
use crate::sha256::{seal, sha256_hex};

pub struct Check {
    pub id: &'static str,
    pub status: &'static str,
    pub code: &'static str,
    pub reason: String,
}

type Outcome = (&'static str, &'static str, String);

fn pass(reason: &str) -> Outcome {
    ("pass", "ok", reason.to_string())
}
fn fail(code: &'static str, reason: impl Into<String>) -> Outcome {
    ("fail", code, reason.into())
}
fn not_checked(code: &'static str, reason: impl Into<String>) -> Outcome {
    ("not_checked", code, reason.into())
}

pub const KNOWN_FORMATS: [&str; 3] = ["0.1", "0.2", "0.3"];
pub const KNOWN_CONTRACTS: [&str; 2] = ["0.2.0", "0.3.0"];
const CORE_CAPABILITIES: [&str; 5] =
    ["contentCommitment", "publisherSignature", "trustedTimestamp", "externalWitness", "custodyIntegrity"];
const IDENTITY_FIELDS: [&str; 7] = ["artifactType", "schemaVersion", "sessionId", "source", "origin", "intent", "createdBy"];

// ---------------------------------------------------------------------------------------------
// §6.2 How a checker reads the folder

/// Before reading anything: a URL (any `scheme://`), a path that does not exist, and a path that
/// is not a folder are refused.
pub fn refusal(target: &str) -> Option<String> {
    if looks_like_url(target) {
        return Some("a URL is refused: a checker reads a folder and makes no network request".to_string());
    }
    let p = Path::new(target);
    match std::fs::metadata(p) {
        Err(_) => Some("the path does not exist".to_string()),
        Ok(m) if !m.is_dir() => Some("the path is not a folder".to_string()),
        Ok(_) => None,
    }
}

/// `scheme://`, the scheme as RFC 3986 writes one.
fn looks_like_url(s: &str) -> bool {
    match s.find("://") {
        Some(i) if i > 0 => {
            let scheme = &s.as_bytes()[..i];
            scheme[0].is_ascii_alphabetic()
                && scheme.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'+' || *c == b'-' || *c == b'.')
        }
        _ => false,
    }
}

/// A bundle folder as read: every regular file under it, by its path relative to the folder with
/// `/` as the separator.
pub struct Folder {
    pub files: BTreeMap<String, Vec<u8>>,
    /// The paths, as shown, of files whose name is not valid UTF-8 (§6.2, 22 Nov). Such a file is
    /// carried, and the checksum list, whose bytes are UTF-8, cannot name it: a line of the list
    /// that spells the name with U+FFFD in place of the bad bytes does not name it either.
    pub unnameable: BTreeSet<String>,
}

/// Every regular file under the folder. Folders are descended into; everything else, such as a
/// symbolic link, is ignored.
pub fn read_folder(root: &Path) -> std::io::Result<Folder> {
    let mut out = Folder { files: BTreeMap::new(), unnameable: BTreeSet::new() };
    walk(root, "", true, &mut out)?;
    Ok(out)
}

fn walk(dir: &Path, prefix: &str, nameable: bool, out: &mut Folder) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let os_name = entry.file_name();
        // a name that is not valid UTF-8 is shown with U+FFFD, and remembered as one no list can name
        let (name, nameable) = match os_name.to_str() {
            Some(n) => (n.to_string(), nameable),
            None => (os_name.to_string_lossy().into_owned(), false),
        };
        let rel = if prefix.is_empty() { name.clone() } else { format!("{}/{}", prefix, name) };
        // the entry's own type, never what a link points at
        let ft = std::fs::symlink_metadata(entry.path())?.file_type();
        if ft.is_dir() {
            walk(&entry.path(), &rel, nameable, out)?;
        } else if ft.is_file() {
            let mut key = rel;
            if !nameable {
                // two names may be shown alike; each file is still one file
                while out.files.contains_key(&key) {
                    key.push('\u{FFFD}');
                }
                out.unnameable.insert(key.clone());
            } else if out.unnameable.contains(&key) {
                // a file rightly named as another is shown: move the one that is only shown so
                let bytes = out.files.remove(&key).unwrap_or_default();
                out.unnameable.remove(&key);
                let mut moved = key.clone();
                while moved == key || out.files.contains_key(&moved) {
                    moved.push('\u{FFFD}');
                }
                out.unnameable.insert(moved.clone());
                out.files.insert(moved, bytes);
            }
            out.files.insert(key, std::fs::read(entry.path())?);
        }
    }
    Ok(())
}

fn is_record_path(p: &str) -> bool {
    // ^record/[^/]+$
    match p.strip_prefix("record/") {
        Some(rest) => !rest.is_empty() && !rest.contains('/'),
        None => false,
    }
}

fn is_index_path(p: &str) -> bool {
    // ^index/[^/]+\.line\.jsonl$
    match p.strip_prefix("index/") {
        Some(rest) => !rest.contains('/') && rest.len() > ".line.jsonl".len() && rest.ends_with(".line.jsonl"),
        None => false,
    }
}

fn read_strict(bytes: Option<&Vec<u8>>) -> Result<Value, Unreadable> {
    match bytes {
        None => Err(Unreadable::Absent),
        Some(b) => json::parse_object(b),
    }
}

/// The index line, read as check 3 reads it (§6.4, Inputs): decoded as UTF-8 strictly, one final
/// LF removed, refused if nothing but whitespace is left or another LF remains, then read strictly
/// as a JSON object.
pub fn read_line(bytes: &[u8]) -> Result<Value, Unreadable> {
    let text = std::str::from_utf8(bytes).map_err(|_| Unreadable::NotUtf8)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    if text.trim().is_empty() || text.contains('\n') {
        return Err(Unreadable::NoParse);
    }
    json::parse_object_text(text)
}

// ---------------------------------------------------------------------------------------------
// §6.2 checksums.sha256, read strictly

/// The list's entries (hex, path) in its order, or why it is malformed.
pub fn parse_checksums(bytes: &[u8]) -> Result<Vec<(String, String)>, String> {
    // G32: bytes that are not valid UTF-8 are refused, never decoded with U+FFFD in their place
    let text = std::str::from_utf8(bytes).map_err(|_| "its bytes are not valid UTF-8".to_string())?;
    if text.is_empty() {
        return Err("it is empty".to_string());
    }
    let body = text.strip_suffix('\n').ok_or("it does not end with LF")?;
    let mut entries: Vec<(String, String)> = Vec::new();
    for piece in body.split('\n') {
        // ^([0-9a-f]{64}) [ *](.+)$ with ECMAScript's `.`: no LF, CR, U+2028 or U+2029
        let b = piece.as_bytes();
        let shaped = b.len() >= 67
            && b[..64].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
            && b[64] == b' '
            && (b[65] == b' ' || b[65] == b'*');
        if !shaped {
            return Err("a line is not of the form `<64 lowercase hex> <space or *><path>`".to_string());
        }
        let path = &piece[66..];
        if path.is_empty() || path.chars().any(|c| c == '\n' || c == '\r' || c == '\u{2028}' || c == '\u{2029}') {
            return Err("a line's path holds a line break".to_string());
        }
        if let Some((_, before)) = entries.last() {
            // UTF-16 code-unit order
            match before.encode_utf16().cmp(path.encode_utf16()) {
                std::cmp::Ordering::Less => {}
                std::cmp::Ordering::Equal => return Err(format!("{} is named twice", path)),
                std::cmp::Ordering::Greater => return Err("the paths are not sorted".to_string()),
            }
        }
        entries.push((piece[..64].to_string(), path.to_string()));
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------------------------
// The inputs, prepared before the first check (§6.4)

struct Inputs<'a> {
    files: &'a BTreeMap<String, Vec<u8>>,
    unnameable: &'a BTreeSet<String>,
    b: Result<Value, Unreadable>,
    record_paths: Vec<&'a String>,
    index_paths: Vec<&'a String>,
    r: Result<Value, Unreadable>,
    l: Result<Value, Unreadable>,
    c: Result<Value, Unreadable>,
    kind: Option<&'static Kind>,
    /// the debate's profile, selected from `R.artifactType` alone
    profile_selected: bool,
    by_design: bool,
    profile_missing: bool,
    s: Option<Value>,
    res: Option<Resolution>,
}

impl<'a> Inputs<'a> {
    fn record_file(&self) -> Option<(&'a String, &'a Vec<u8>)> {
        if self.record_paths.len() == 1 {
            let p = self.record_paths[0];
            Some((p, &self.files[p]))
        } else {
            None
        }
    }

    fn format(&self) -> Option<&str> {
        match self.b.as_ref().ok()?.get("bundleVersion") {
            Some(Value::Str(s)) if KNOWN_FORMATS.contains(&s.as_str()) => Some(s.as_str()),
            _ => None,
        }
    }
}

fn prepare<'a>(folder: &'a Folder, map: Option<&CommitMap>) -> Inputs<'a> {
    let files = &folder.files;
    let unnameable = &folder.unnameable;
    let b = read_strict(files.get("bundle.json"));
    let record_paths: Vec<&String> = files.keys().filter(|p| is_record_path(p)).collect();
    let index_paths: Vec<&String> = files.keys().filter(|p| is_index_path(p)).collect();
    let r = if record_paths.len() == 1 { json::parse_object(&files[record_paths[0]]) } else { Err(Unreadable::Absent) };
    let l = if index_paths.len() == 1 { read_line(&files[index_paths[0]]) } else { Err(Unreadable::Absent) };
    let c = read_strict(files.get("provenance/custody.json"));
    let kind = r.as_ref().ok().and_then(|r| kinds::kind_of(r.get("artifactType")));
    // The checker's own registry holds a kind's profile only where it implements exactly that
    // profile, at exactly the version the kind's row names (§6.5).
    let profile_selected = kind.map_or(false, |k| k.profile == Some((profile::NAME, profile::VERSION)));
    let by_design = r.is_ok() && !profile_selected && kind.map_or(false, |k| k.profile.is_none());
    let profile_missing = r.is_ok() && !profile_selected && !by_design;
    let snapshot_bytes = files.get(profile::MATERIAL).map(|v| v.as_slice());
    let (s, res) = if profile_selected {
        let s = snapshot_bytes.and_then(|bytes| json::parse_object(bytes).ok());
        let res = profile::resolve(r.as_ref().unwrap(), &Snapshot { bytes: snapshot_bytes, read: s.as_ref() }, map);
        (s, Some(res))
    } else {
        (None, None)
    };
    Inputs { files, unnameable, b, record_paths, index_paths, r, l, c, kind, profile_selected, by_design, profile_missing, s, res }
}

// ---------------------------------------------------------------------------------------------
// Check 1, bundle-integrity

fn check_integrity(x: &Inputs) -> Outcome {
    if x.files.is_empty() {
        return fail("folder_empty", "the folder holds no files");
    }
    // 1. the debate profile 0.2.0 requires no file
    // 2.
    match &x.b {
        Err(e) => return fail("bundle_json_unreadable", format!("bundle.json is {}", e.words())),
        Ok(_) => {
            if x.format().is_none() {
                return fail("bundle_version_unknown", "bundleVersion is not \"0.1\", \"0.2\" or \"0.3\"");
            }
        }
    }
    // 3.
    let entries = match x.files.get("checksums.sha256") {
        None => return fail("checksums_unreadable", "checksums.sha256 is absent"),
        Some(bytes) => match parse_checksums(bytes) {
            Err(why) => return fail("checksums_unreadable", format!("checksums.sha256 is malformed: {}", why)),
            Ok(e) => e,
        },
    };
    for (hex, path) in &entries {
        if path == "checksums.sha256" {
            return fail("checksums_unreadable", "checksums.sha256 names itself");
        }
        // a file whose name is not valid UTF-8 is a file the list cannot name (§6.2)
        match x.files.get(path).filter(|_| !x.unnameable.contains(path)) {
            None => return fail("checksums_mismatch", format!("checksums.sha256 names {}, which is absent", path)),
            Some(bytes) => {
                if &sha256_hex(bytes) != hex {
                    return fail("checksums_mismatch", format!("checksums.sha256 does not match {}", path));
                }
            }
        }
    }
    // 4.
    for path in x.files.keys() {
        if x.unnameable.contains(path) {
            return fail("checksums_mismatch", format!("{} is carried under a name that is not valid UTF-8, which checksums.sha256 cannot name", path));
        }
        if path != "checksums.sha256" && !entries.iter().any(|(_, p)| p == path) {
            return fail("checksums_mismatch", format!("{} is carried and checksums.sha256 does not name it", path));
        }
    }
    pass("every file in the folder is the one the list names")
}

// ---------------------------------------------------------------------------------------------
// Check 2, record-bytes

fn check_record_bytes(x: &Inputs) -> Outcome {
    if x.record_paths.is_empty() {
        return fail("record_file_missing", "no file under record/");
    }
    if x.record_paths.len() > 1 {
        return fail("record_file_ambiguous", "more than one file under record/");
    }
    let (_, bytes) = x.record_file().unwrap();
    if let Ok(b) = &x.b {
        let stated = b.path(&["record", "bytes"]);
        let is_length = matches!(stated, Some(Value::Num(n)) if *n == bytes.len() as f64);
        if !is_length {
            return fail("record_size_mismatch", "bundle.json's record.bytes is not the record file's length");
        }
    }
    pass("exactly one record file, of the size bundle.json says")
}

// ---------------------------------------------------------------------------------------------
// Check 3, commitment

fn check_commitment(x: &Inputs) -> Outcome {
    // 1.
    let (_, record) = match x.record_file() {
        Some(f) => f,
        None => return not_checked("inputs_unavailable", "there is not exactly one record file"),
    };
    // 2, 3.
    if x.index_paths.is_empty() {
        return fail("index_line_missing", "no index line file under index/");
    }
    if x.index_paths.len() > 1 {
        return fail("index_line_ambiguous", "more than one index line file under index/");
    }
    // 4.
    let l = match &x.l {
        Err(e) => return fail("index_line_unparseable", format!("the index line is unreadable: {}", e.words())),
        Ok(l) => l,
    };
    // 5. misfiled, when the timestamp names a real day
    if let Some(Value::Str(ts)) = l.get("timestamp") {
        if datetime::timestamp_names_real_day(ts) {
            let want = format!("index/{}.line.jsonl", &ts[..10]);
            if x.index_paths[0] != &want {
                return fail("index_line_misfiled", format!("the line's day is {}, and it is carried as {}", &ts[..10], x.index_paths[0]));
            }
        }
    }
    // 6.
    let computed = seal(record);
    match l.get("sha256") {
        Some(Value::Str(s)) if *s == computed => pass("the record's bytes have the fingerprint the index line seals"),
        _ => fail("commitment_mismatch", format!("the record's bytes hash to {}, and the line does not say so", computed)),
    }
}

// ---------------------------------------------------------------------------------------------
// Check 4, identity

fn check_identity(x: &Inputs) -> Outcome {
    let (r, l) = match (&x.r, &x.l) {
        (Ok(r), Ok(l)) => (r, l),
        _ => return not_checked("inputs_unavailable", "the record or the index line is unreadable"),
    };
    for f in IDENTITY_FIELDS {
        match r.get(f) {
            Some(Value::Str(s)) if !s.is_empty() => {
                if !matches!(l.get(f), Some(Value::Str(t)) if t == s) {
                    return fail("identity_mismatch", format!("the line's {} is not the record's", f));
                }
            }
            Some(_) => return fail("identity_mismatch", format!("the record's {} is not a non-empty string", f)),
            None => return fail("identity_mismatch", format!("the record has no {}", f)),
        }
    }
    pass("the record and its line agree on the seven identity fields")
}

// ---------------------------------------------------------------------------------------------
// Check 5, key

fn check_key(x: &Inputs) -> Outcome {
    let (r, l, name, bytes) = match (&x.r, &x.l, x.record_file()) {
        (Ok(r), Ok(l), Some((p, bytes))) => (r, l, &p["record/".len()..], bytes),
        _ => return not_checked("inputs_unavailable", "the record or the index line is unreadable, or there is not exactly one record file"),
    };
    // 1.
    let prefix = match x.c.as_ref().ok().and_then(|c| c.get("keyPrefix")) {
        Some(Value::Str(p)) => p.as_str(),
        _ => "",
    };
    // 2.
    let (t, v, run) = match (r.get("artifactType"), r.get("schemaVersion"), l.get("runType")) {
        (Some(Value::Str(t)), Some(Value::Str(v)), Some(Value::Str(run))) => (t, v, run),
        _ => return fail("key_mismatch", "the key cannot be reconstructed: a part of it is not text"),
    };
    // 3.
    let want = format!("{}{}/{}/{}/{}", prefix, t, v, run, name);
    if !matches!(l.get("key"), Some(Value::Str(k)) if *k == want) {
        return fail("key_mismatch", format!("the line's key is not {}", want));
    }
    // 4. by the record's own rule
    match kinds::name_rule(x.kind, r.get("schemaVersion")) {
        NameRule::Neither | NameRule::Session => pass("the line names the record by the key its parts give"),
        NameRule::Sealed => {
            let kind = x.kind.expect("a sealed rule has a kind");
            let (_, sealed_at) = kind.sealed_keys.expect("a sealed rule has its field");
            let sealed_time = match r.get(sealed_at) {
                Some(Value::Str(s)) if datetime::real_instant_exact(s) => s,
                _ => return fail("key_mismatch", format!("the record's {} is not a real instant in exact form", sealed_at)),
            };
            let slug = match kinds::slug(kinds::slug_value(kind, r)) {
                Ok(s) => s,
                Err(()) => return fail("key_mismatch", "the record's slug field is neither text nor nothing"),
            };
            // the seal is computed from the bytes, never read from the line
            let seal16 = &sha256_hex(bytes)[..16];
            let rebuilt = format!("{}-{}-{}-{}.json", kind.filename_prefix, slug, seal16, kinds::strip_time(sealed_time));
            if name != rebuilt {
                return fail("key_mismatch", format!("the record's sealed name is {}, and it is carried as {}", rebuilt, name));
            }
            pass("the line names the record by its key, and the name is the one its own bytes give")
        }
    }
}

// ---------------------------------------------------------------------------------------------
// §6.3 The derived object

fn or_null(v: Option<&Value>) -> Value {
    v.cloned().unwrap_or(Value::Null)
}

/// Derive `bundle.json` from the carried files by the frozen projection of one format; `Err` is a
/// derivation that cannot be made (`kernel_underivable`).
fn derive(x: &Inputs, format: &str) -> Result<Value, String> {
    let r = x.r.as_ref().map_err(|e| format!("the record is unreadable: {}", e.words()))?;
    let l = x.l.as_ref().map_err(|e| format!("the index line is unreadable: {}", e.words()))?;
    let (name, bytes) = match x.record_file() {
        Some((p, b)) => (&p["record/".len()..], b),
        None => return Err("there is not exactly one record file".to_string()),
    };
    let day = match l.get("timestamp") {
        Some(Value::Str(ts)) if datetime::timestamp_names_real_day(ts) => &ts[..10],
        _ => return Err("the line's timestamp does not name a real day".to_string()),
    };
    let is_debate = r.get("artifactType").and_then(|v| v.as_str()) == Some("symposium_session");
    let s = x.s.as_ref();

    let record = obj(vec![
        ("id", or_null(r.get("sessionId"))),
        ("artifactType", or_null(r.get("artifactType"))),
        ("schemaVersion", or_null(r.get("schemaVersion"))),
        ("source", or_null(r.get("source"))),
        ("origin", or_null(r.get("origin"))),
        ("intent", or_null(r.get("intent"))),
        ("createdBy", or_null(r.get("createdBy"))),
        ("runType", or_null(l.get("runType"))),
        ("key", or_null(l.get("key"))),
        ("file", Value::Str(format!("record/{}", name))),
        ("bytes", Value::Num(bytes.len() as f64)),
    ]);
    let commitment = obj(vec![
        ("algorithm", Value::str("sha256")),
        ("value", or_null(l.get("sha256"))),
        ("over", Value::str("the exact bytes of record.file")),
        ("carriedIn", Value::Str(format!("index/{}.line.jsonl", day))),
    ]);
    let committed = matches!(l.get("sha256"), Some(Value::Str(v)) if is_seal(v));
    let mut assurance = vec![
        ("contentCommitment", Value::Bool(committed)),
        ("publisherSignature", Value::Bool(false)),
        ("trustedTimestamp", Value::Bool(false)),
        ("externalWitness", Value::Bool(false)),
        ("custodyIntegrity", Value::Bool(false)),
    ];
    let repository = match x.c.as_ref().ok().and_then(|c| c.get("repository")) {
        Some(Value::Str(s)) => Value::Str(s.clone()),
        _ => Value::Null,
    };
    let disclosure = match r.get("accessPolicy") {
        Some(Value::Str(s)) => Value::Str(s.clone()),
        _ => Value::str("public"),
    };

    let commit;
    let instrument;
    let relations;
    let mut verification = vec![("procedure", Value::str("VERIFY.md"))];
    if format == "0.1" {
        // the frozen 0.1.0 derivation, never the profile that runs (A.7)
        if is_debate {
            assurance.push(("instrumentMatch", Value::Bool(profile::instrument_match_frozen_010(r, s))));
            commit = profile::locate_commit(r);
            instrument = profile::instrument_member_frozen_010(s);
            verification.push(("profile", Value::str(profile::NAME)));
            verification.push(("profileVersion", Value::str(profile::FROZEN_010_VERSION)));
        } else {
            commit = Value::Null;
            instrument = Value::Null;
            verification.push(("profile", Value::Null));
            verification.push(("profileVersion", Value::Null));
        }
        relations = Value::Arr(Vec::new());
    } else {
        let (verdict, codes);
        if x.profile_selected {
            let res = x.res.as_ref().expect("a selected profile resolves");
            assurance.push(("instrumentMatch", Value::Bool(profile::instrument_match(r, s, res))));
            commit = profile::locate_commit(r);
            instrument = profile::instrument_member(s, res);
            verification.push(("profile", Value::str(profile::NAME)));
            verification.push(("profileVersion", Value::str(profile::VERSION)));
            let (v, c) = profile::expected_verdict(res);
            verdict = v;
            codes = c;
        } else {
            commit = Value::Null;
            instrument = Value::Null;
            verification.push(("profile", Value::Null));
            verification.push(("profileVersion", Value::Null));
            if x.by_design {
                verdict = Value::str("pass");
                codes = Value::Arr(Vec::new());
            } else {
                verdict = Value::str("partial");
                codes = Value::Arr(vec![Value::str("profile_missing")]);
            }
        }
        verification.push(("verdict", verdict));
        verification.push(("codes", codes));
        relations = if format == "0.3" {
            // The record's links as a list (§6.3, 22 Nov): `R.relations` when it is a list, in its
            // order; `[]` where the record has none. A `relations` that is not a list, `null`
            // included, also derives `[]`, and check 8 fails it.
            match r.get("relations") {
                Some(Value::Arr(a)) => Value::Arr(a.clone()),
                _ => Value::Arr(Vec::new()),
            }
        } else {
            Value::Arr(Vec::new())
        };
    }

    let provenance = obj(vec![
        ("producer", obj(vec![("source", or_null(r.get("source"))), ("createdBy", or_null(r.get("createdBy")))])),
        ("code", obj(vec![("repository", repository), ("commit", commit), ("carried", Value::Bool(false))])),
        ("instrument", instrument),
        ("custody", obj(vec![("file", Value::str("provenance/custody.json"))])),
    ]);
    Ok(obj(vec![
        ("bundleVersion", Value::str(format)),
        ("record", record),
        ("commitment", commitment),
        ("assurance", obj(assurance)),
        ("provenance", provenance),
        ("relations", relations),
        ("disclosure", disclosure),
        ("verification", obj(verification)),
    ]))
}

fn is_seal(v: &str) -> bool {
    // ^sha256:[0-9a-f]{64}$
    match v.strip_prefix("sha256:") {
        Some(h) => h.len() == 64 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        None => false,
    }
}

/// A copy of an object without one member of one of its members (or without a top-level member
/// when `inner` is none). Anything that is not an object is left as it is.
fn without(v: &Value, outer: &str, inner: Option<&str>) -> Value {
    match v {
        Value::Obj(m) => Value::Obj(
            m.iter()
                .filter_map(|(k, val)| {
                    if k == outer {
                        match inner {
                            None => None,
                            Some(i) => Some((k.clone(), without(val, i, None))),
                        }
                    } else {
                        Some((k.clone(), val.clone()))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Check 6, projection-consistency

fn check_projection(x: &Inputs) -> Outcome {
    // 1. A record file that exists counts even when it is not JSON.
    let b = match (&x.b, x.record_file(), &x.l) {
        (Ok(b), Some(_), Ok(_)) => b,
        _ => return not_checked("inputs_unavailable", "bundle.json or the index line is unreadable, or there is not exactly one record file"),
    };
    // 2. the generator's metadata
    match b.get("generatedAt") {
        Some(Value::Str(s)) if datetime::generated_at_valid(s) => {}
        _ => return fail("generator_metadata_invalid", "generatedAt is not a date-time naming a real day and time, with a time and an offset"),
    }
    match b.get("generatedBy") {
        Some(Value::Obj(m)) => {
            if let Some((k, _)) = m.iter().find(|(k, _)| !["tool", "toolVersion", "codeCommit"].contains(&k.as_str())) {
                return fail("generator_metadata_invalid", format!("generatedBy has a member it may not hold: {}", k));
            }
        }
        _ => return fail("generator_metadata_invalid", "generatedBy is absent or not an object"),
    }
    // 3.
    let format = match x.format() {
        Some(f) => f.to_string(),
        None => return not_checked("inputs_unavailable", "the bundle's format is unknown; check 1 names it"),
    };
    // 4.
    let derived = match derive(x, &format) {
        Ok(d) => d,
        Err(why) => return fail("kernel_underivable", format!("bundle.json cannot be derived: {}", why)),
    };
    // What is not derived is left out of the comparison (§6.3).
    let mut stated = without(b, "generatedAt", None);
    stated = without(&stated, "generatedBy", None);
    stated = without(&stated, "verification", Some("verifier"));
    if format == "0.3" {
        stated = without(&stated, "notCarried", None);
    }
    let mut derived = derived;
    // 5. members resting on a resolution this checker cannot make (G27 removed at 0.3.0)
    let uncovered = x.profile_selected
        && (format == "0.2" || format == "0.3")
        && x.res.as_ref().map_or(false, |r| r.state == "not-covered")
        && b.path(&["provenance", "instrument", "resolution"]).and_then(|v| v.as_str()) != Some("not-covered");
    if uncovered {
        for (outer, inner) in [("assurance", "instrumentMatch"), ("provenance", "instrument"), ("verification", "verdict"), ("verification", "codes")] {
            stated = without(&stated, outer, Some(inner));
            derived = without(&derived, outer, Some(inner));
        }
    }
    // 6. compare
    let same = deep_eq(&stated, &derived);
    // 7. Held derivations: for format 0.2 and this profile's type, those whose version is not the
    // running profile's own. The running profile is 0.2.0; its own frozen copy has the running
    // version and 0.1.0's is for format 0.1, so there is none to try.
    if !same {
        // 8.
        let at = first_difference(&stated, &derived, "").unwrap_or_default();
        return fail("projection_mismatch", format!("bundle.json and its derivation differ at {}", at));
    }
    if uncovered {
        return not_checked(
            "resolution_not_covered",
            "this checker's map does not cover the record's commit: the members resting on the resolution were left out and not read, and every other member agrees",
        );
    }
    // 9.
    pass("bundle.json says only what the carried files say")
}

// ---------------------------------------------------------------------------------------------
// Check 7, schema

fn check_schema(x: &Inputs) -> Result<Outcome, String> {
    let (r, l) = match (&x.r, &x.l) {
        (Ok(r), Ok(l)) => (r, l),
        _ => return Ok(not_checked("inputs_unavailable", "the record or the index line is unreadable")),
    };
    // 1. the schemas that apply
    let (envelope, line) = match x.kind {
        None => kinds::CORE_PAIR,
        Some(k) => {
            let version = r.get("schemaVersion").and_then(|v| v.as_str());
            match version.and_then(|v| k.schema_versions.iter().find(|p| p.version == v)) {
                Some(pair) => (pair.envelope, pair.line),
                None => return Ok(fail("schema_version_unlisted", format!("the kind {} lists no such schemaVersion", k.type_name))),
            }
        }
    };
    // 2. the carried copies are the published bytes
    for (path, hex) in [("schemas/envelope.schema.json", envelope), ("schemas/index-line.schema.json", line)] {
        let published = schema::published(hex)?;
        match x.files.get(path) {
            None => return Ok(fail("schema_copy_differs", format!("{} is absent", path))),
            Some(bytes) => {
                if bytes.as_slice() != published {
                    let what = match schema::which_published(bytes) {
                        Some(other) => format!("{} is another published schema, {}", path, other),
                        None => format!("{} is not the published schema {}", path, hex),
                    };
                    return Ok(fail("schema_copy_differs", what));
                }
            }
        }
    }
    // 3. validate
    for (hex, value, what) in [(envelope, r, "the record"), (line, l, "the index line")] {
        let s = schema::load(hex)?;
        let mut errors = Vec::new();
        schema::validate(&s, value, what, &mut errors)?;
        if let Some(first) = errors.first() {
            return Ok(fail("schema_rejected", first.clone()));
        }
    }
    Ok(pass("the record and its line have the shape their kind's schemas give"))
}

// ---------------------------------------------------------------------------------------------
// Check 8, references

fn exact_members(v: &Value, names: &[&str]) -> bool {
    match v {
        Value::Obj(m) => m.len() == names.len() && names.iter().all(|n| v.get(n).is_some()),
        _ => false,
    }
}

/// "At or after 0.3.0" (§1.4): three parts of decimal digits in full, each compared as a number.
fn contract_at_or_after_030(v: Option<&Value>) -> bool {
    match v.and_then(|v| v.as_str()).and_then(kinds::digit_triple) {
        Some(t) => kinds::at_or_after(t, ["0", "3", "0"]),
        None => false,
    }
}

/// Whether the record declares a contract version this checker does not know: a declared value
/// that is not exactly one of the known strings. No member at all is undeclared.
fn contract_unknown(r: &Value) -> bool {
    match r.get("contractVersion") {
        None => false,
        Some(Value::Str(s)) => !KNOWN_CONTRACTS.contains(&s.as_str()),
        Some(_) => true,
    }
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn check_references(x: &Inputs) -> Outcome {
    let b = match &x.b {
        Ok(b) => b,
        Err(_) => return not_checked("inputs_unavailable", "bundle.json is unreadable"),
    };
    let r = x.r.as_ref().ok();
    // 1. the commit bundle.json names
    let stated_commit = b.path(&["provenance", "code", "commit"]);
    match stated_commit {
        Some(Value::Null) => {}
        Some(Value::Str(s)) if profile::is_commit(s) => {}
        _ => return fail("commit_malformed", "bundle.json's provenance.code.commit is neither null nor 40 lowercase hex"),
    }
    // 2. the record's commit
    if let (true, Some(r)) = (x.profile_selected, r) {
        if !profile::commit_rule_holds(r) {
            return fail("commit_malformed", "the record's stated commit is neither null nor 40 lowercase hex");
        }
        if !deep_eq(&profile::locate_commit(r), stated_commit.unwrap()) {
            return fail("commit_mismatch", "bundle.json names another commit than the record");
        }
    }
    // 3. the links' shape
    let carries_links = match r.and_then(|r| r.get("relations")) {
        None => false,
        Some(Value::Arr(a)) if a.is_empty() => false,
        Some(_) => true,
    };
    let mut links: Vec<(&str, &str)> = Vec::new();
    if carries_links {
        let list = match r.and_then(|r| r.get("relations")) {
            Some(Value::Arr(a)) => a,
            _ => return fail("relations_malformed", "relations is not a list"),
        };
        for link in list {
            if !exact_members(link, &["type", "target"]) {
                return fail("relations_malformed", "a link is not an object with exactly type and target");
            }
            let t = match link.get("type") {
                Some(Value::Str(t)) if t == "derivedFrom" || t == "partOf" => t.as_str(),
                _ => return fail("relations_malformed", "a link's type is neither derivedFrom nor partOf"),
            };
            let target = link.get("target").unwrap();
            let fp = match target.get("sha256") {
                Some(Value::Str(s)) if exact_members(target, &["sha256"]) && is_seal(s) => s.as_str(),
                _ => return fail("relations_malformed", "a link's target is not an object with exactly one member, sha256, a fingerprint"),
            };
            if links.contains(&(t, fp)) {
                return fail("relations_malformed", "the same link, type and target, appears twice");
            }
            links.push((t, fp));
        }
    }
    // 4. the contract
    if !links.is_empty() && !contract_at_or_after_030(r.and_then(|r| r.get("contractVersion"))) {
        return fail("relations_need_newer_contract", "the record carries links and does not declare a contract version at or after 0.3.0");
    }
    let linked: Vec<&String> = x.files.keys().filter(|p| p.starts_with("linked/")).collect();
    let mut any_not_checked = false;
    // 5. the format
    if b.get("bundleVersion").and_then(|v| v.as_str()) != Some("0.3") {
        if !links.is_empty() {
            return fail("relations_need_newer_format", "the record carries links and the bundle's format is not 0.3");
        }
        if !linked.is_empty() {
            return fail("linked_unnamed", "a file is carried under linked/ in a bundle whose format is not 0.3");
        }
    } else {
        // 6. format 0.3 holds a record with links
        if links.is_empty() {
            return fail("relations_absent", "the bundle's format is 0.3 and the record carries no links");
        }
        // 7. the carried targets
        for path in &linked {
            let hex = &path["linked/".len()..];
            if !is_lower_hex64(hex) {
                return fail("linked_unnamed", format!("{} is not linked/ and 64 lowercase hex", path));
            }
            if !links.iter().any(|(_, fp)| &fp["sha256:".len()..] == hex) {
                return fail("linked_unnamed", format!("{} is the target of no link", path));
            }
        }
        let carried = |fp: &str| x.files.get(&format!("linked/{}", &fp["sha256:".len()..]));
        // 8. the statement of what is not carried
        if let Some(nc) = b.get("notCarried") {
            let entries = match nc {
                Value::Arr(a) => a,
                _ => return fail("not_carried_malformed", "notCarried is not a list"),
            };
            let mut stated: Vec<&str> = Vec::new();
            for e in entries {
                if !exact_members(e, &["target", "reason"]) {
                    return fail("not_carried_malformed", "a statement is not an object with exactly target and reason");
                }
                let target = e.get("target").unwrap();
                let fp = match target.get("sha256") {
                    Some(Value::Str(s)) if exact_members(target, &["sha256"]) => s.as_str(),
                    _ => return fail("not_carried_malformed", "a statement's target is not an object with exactly one member, sha256, a string"),
                };
                if !matches!(e.get("reason"), Some(Value::Str(why)) if why == "not_servable" || why == "too_large") {
                    return fail("not_carried_malformed", "a statement's reason is neither not_servable nor too_large");
                }
                if !is_seal(fp) || !links.iter().any(|(_, l)| *l == fp) {
                    return fail("not_carried_malformed", "a statement names a target no link names");
                }
                if carried(fp).is_some() {
                    return fail("not_carried_malformed", "a statement names a target the bundle carries");
                }
                if stated.contains(&fp) {
                    return fail("not_carried_malformed", "a target is stated twice");
                }
                stated.push(fp);
            }
        }
        // 9. each link, in the record's order
        for (_, fp) in &links {
            match carried(fp) {
                Some(bytes) => {
                    if seal(bytes) != *fp {
                        return fail("relation_target_mismatch", format!("the bytes carried for {} do not hash to it", fp));
                    }
                }
                None => any_not_checked = true,
            }
        }
    }
    // 10. then, with no failure
    if r.map_or(false, contract_unknown) {
        return not_checked("contract_unknown", "the record declares a contract version this checker does not know");
    }
    if any_not_checked {
        return not_checked("link_not_carried", "a link's target is not carried, so that link is not checked");
    }
    pass("the commit is well formed, and each link is well formed and its carried target has its fingerprint")
}

// ---------------------------------------------------------------------------------------------
// Check 9, claims

fn check_claims(x: &Inputs, commitment_passed: bool) -> Outcome {
    let b = match &x.b {
        Ok(b) => b,
        Err(_) => return not_checked("inputs_unavailable", "bundle.json is unreadable"),
    };
    let flags = match b.get("assurance") {
        Some(Value::Obj(m)) => m,
        _ => return fail("assurance_flags_absent", "bundle.json's assurance is absent or not an object"),
    };
    // 1.
    for cap in CORE_CAPABILITIES {
        if !flags.iter().any(|(k, _)| k == cap) {
            return fail("assurance_flags_malformed", format!("assurance lacks {}", cap));
        }
    }
    // 2. each member, in ECMAScript's own-key order
    for (name, value) in own_key_order(flags) {
        let truth = match value {
            Value::Bool(t) => *t,
            _ => return fail("assurance_flags_malformed", format!("assurance.{} is not a boolean", name)),
        };
        let core = CORE_CAPABILITIES.contains(&name.as_str());
        if name == "contentCommitment" {
            if truth && !commitment_passed {
                return fail("claim_unsupported", "the bundle claims contentCommitment and the commitment check did not pass");
            }
        } else if core {
            if truth {
                return fail("claim_unsupported", format!("the bundle claims {}, and no material for it is carried in this version", name));
            }
        } else if !(x.profile_selected && name == "instrumentMatch") {
            return fail("claim_unsupported", format!("assurance.{} is no capability this checker knows", name));
        }
    }
    pass("bundle.json claims no assurance the folder cannot back")
}

// ---------------------------------------------------------------------------------------------
// All the checks, and the verdict

fn guarded(id: &'static str, f: impl FnOnce() -> Outcome + std::panic::UnwindSafe) -> Check {
    // A check that cannot run to its end because of a defect in the checker is fail, check_threw.
    let (status, code, reason) = match std::panic::catch_unwind(f) {
        Ok(o) => o,
        Err(_) => ("fail", "check_threw", "the check could not run to its end".to_string()),
    };
    Check { id, status, code, reason }
}

pub fn check_files(folder: &Folder, map: Option<&CommitMap>) -> Vec<Check> {
    let x = prepare(folder, map);
    let x = std::panic::AssertUnwindSafe(&x);
    let mut checks = Vec::new();
    checks.push(guarded("bundle-integrity", || check_integrity(&x)));
    checks.push(guarded("record-bytes", || check_record_bytes(&x)));
    checks.push(guarded("commitment", || check_commitment(&x)));
    checks.push(guarded("identity", || check_identity(&x)));
    checks.push(guarded("key", || check_key(&x)));
    checks.push(guarded("projection-consistency", || check_projection(&x)));
    checks.push(guarded("schema", || match check_schema(&x) {
        Ok(o) => o,
        Err(why) => ("fail", "check_threw", why),
    }));
    checks.push(guarded("references", || check_references(&x)));
    let commitment_passed = checks[2].status == "pass";
    checks.push(guarded("claims", || check_claims(&x, commitment_passed)));

    // The `profile` check, after the nine. A record that is unreadable gets none, and no profile.
    if x.profile_missing {
        checks.push(Check {
            id: "profile",
            status: "not_checked",
            code: "profile_missing",
            reason: "this checker holds no profile for the record's type".to_string(),
        });
    } else if x.by_design {
        checks.push(Check {
            id: "profile",
            status: "pass",
            code: "core_by_design",
            reason: "the kind is checked by the core alone, by design: the nine are every check its records are held to".to_string(),
        });
    } else if x.profile_selected {
        let r = x.r.as_ref().expect("a selected profile has a readable record");
        let res = x.res.as_ref().expect("a selected profile resolves");
        let s = x.s.as_ref();
        let l = x.l.as_ref().ok();
        checks.push(guarded("source", || {
            let ((status, code), _) = profile::outcome_of(res.state);
            (status, code, format!("the resolution is {}", res.state))
        }));
        checks.push(guarded("instrument", || {
            let ((status, code), reason) = profile::check_instrument(r, s, res);
            (status, code, reason)
        }));
        checks.push(guarded("run", || {
            let ((status, code), reason) = profile::check_run(r, l);
            (status, code, reason)
        }));
        checks.push(guarded("invariants", || {
            let ((status, code), reason) = profile::check_invariants(r, s, res);
            (status, code, reason)
        }));
    }
    checks
}

pub fn verdict(checks: &[Check]) -> &'static str {
    let statuses: Vec<&str> = checks.iter().map(|c| c.status).collect();
    profile::verdict_of(&statuses)
}
