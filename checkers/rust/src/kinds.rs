//! The registry of record kinds (contract §2.3), the two filename rules and the slug (§4.2).

use crate::json::Value;

pub struct SchemaPair {
    pub version: &'static str,
    pub envelope: &'static str,
    pub line: &'static str,
}

pub struct Kind {
    pub type_name: &'static str,
    pub live: bool,
    pub filename_prefix: &'static str,
    pub slug_from: Option<&'static [&'static str]>,
    pub run_types: &'static [&'static str],
    /// The profile the kind is checked under and its version; `None` is the row's `none`, in so
    /// many words: checked by the core alone, by design.
    pub profile: Option<(&'static str, &'static str)>,
    pub schema_versions: &'static [SchemaPair],
    /// `sealedKeys`: the version from which records are named from themselves, and the field
    /// holding the sealed time.
    pub sealed_keys: Option<(&'static str, &'static str)>,
}

const ENV_CORE: &str = "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b";
const LINE_CORE: &str = "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41";

/// The core pair, for a record whose type no kind is registered for (§6.4, check 7).
pub const CORE_PAIR: (&str, &str) = (ENV_CORE, LINE_CORE);

pub const REGISTRY: [Kind; 4] = [
    Kind {
        type_name: "symposium_session",
        live: true,
        filename_prefix: "symposium",
        slug_from: Some(&["metadata", "topic"]),
        run_types: &["runtime", "calibration", "canonical"],
        profile: Some(("symposium-session-assurance", "0.2.0")),
        schema_versions: &[
            SchemaPair { version: "1.3.0", envelope: ENV_CORE, line: LINE_CORE },
            SchemaPair {
                version: "1.4.0",
                envelope: "adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43",
                line: LINE_CORE,
            },
        ],
        sealed_keys: Some(("1.4.0", "exportedAt")),
    },
    Kind {
        type_name: "source_capture",
        live: false,
        filename_prefix: "source-capture",
        slug_from: Some(&["capturedFrom", "publisher", "label"]),
        run_types: &["capture"],
        profile: None,
        schema_versions: &[SchemaPair {
            version: "0.1.0",
            envelope: "80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec",
            line: "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86",
        }],
        sealed_keys: None,
    },
    Kind {
        type_name: "reading",
        live: false,
        filename_prefix: "reading",
        slug_from: None,
        run_types: &["reading"],
        profile: None,
        schema_versions: &[SchemaPair {
            version: "0.1.0",
            envelope: "96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2",
            line: "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44",
        }],
        sealed_keys: None,
    },
    Kind {
        type_name: "model_snapshot",
        live: false,
        filename_prefix: "model-snapshot",
        slug_from: Some(&["capturedFrom", "repository"]),
        run_types: &["capture"],
        profile: None,
        schema_versions: &[SchemaPair {
            version: "0.1.0",
            envelope: "18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754",
            line: "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa",
        }],
        sealed_keys: None,
    },
];

/// The kind registered for a type: own rows only, and only for a type that is text.
pub fn kind_of(artifact_type: Option<&Value>) -> Option<&'static Kind> {
    let t = artifact_type?.as_str()?;
    REGISTRY.iter().find(|k| k.type_name == t)
}

/// `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`: the three parts, or none (§4.2).
pub fn canonical_triple(v: &str) -> Option<[&str; 3]> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for p in &parts {
        let b = p.as_bytes();
        if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) || (b.len() > 1 && b[0] == b'0') {
            return None;
        }
    }
    Some([parts[0], parts[1], parts[2]])
}

/// `^([0-9]+)\.([0-9]+)\.([0-9]+)$` in full: three parts of decimal digits (§1.4).
pub fn digit_triple(v: &str) -> Option<[&str; 3]> {
    let parts: Vec<&str> = v.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for p in &parts {
        let b = p.as_bytes();
        if b.is_empty() || !b.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    Some([parts[0], parts[1], parts[2]])
}

/// Compare two runs of decimal digits as numbers, however long.
fn cmp_digits(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// "At or after": each part compared as a number, most significant first.
pub fn at_or_after(v: [&str; 3], floor: [&str; 3]) -> bool {
    for i in 0..3 {
        match cmp_digits(v[i], floor[i]) {
            std::cmp::Ordering::Greater => return true,
            std::cmp::Ordering::Less => return false,
            std::cmp::Ordering::Equal => {}
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum NameRule {
    Sealed,
    Session,
    Neither,
}

/// Which filename rule a record takes, by its kind and its own version (§4.2).
pub fn name_rule(kind: Option<&Kind>, schema_version: Option<&Value>) -> NameRule {
    let kind = match kind {
        Some(k) => k,
        None => return NameRule::Neither,
    };
    let v = match schema_version.and_then(|v| v.as_str()).and_then(canonical_triple) {
        Some(v) => v,
        None => return NameRule::Neither,
    };
    if let Some((from, _)) = kind.sealed_keys {
        let floor = canonical_triple(from).expect("the registry's own version");
        if at_or_after(v, floor) {
            return NameRule::Sealed;
        }
    }
    NameRule::Session
}

/// The slug (§4.2), from the value of the row's `slugFrom` field: `None` (absent), or the value
/// found. `Err` is a value that refuses the save: a non-zero number, `true`, an object, a list.
pub fn slug(value: Option<&Value>) -> Result<String, ()> {
    let source: &str = match value {
        None | Some(Value::Null) | Some(Value::Bool(false)) => "session",
        Some(Value::Num(x)) if *x == 0.0 => "session",
        Some(Value::Str(s)) if s.is_empty() => "session",
        Some(Value::Str(s)) => s,
        _ => return Err(()),
    };
    // every maximal run of characters that are not among the 62 ASCII letters and digits: one `-`
    let mut out = String::new();
    let mut in_run = false;
    for ch in source.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            in_run = false;
        } else if !in_run {
            out.push('-');
            in_run = true;
        }
    }
    // the first 40 characters, then lower-cased (all are ASCII by then)
    let cut: String = out.chars().take(40).collect();
    Ok(cut.to_ascii_lowercase())
}

/// The value the row's `slugFrom` names in a record: a dotted path of own members.
pub fn slug_value<'a>(kind: &Kind, record: &'a Value) -> Option<&'a Value> {
    match kind.slug_from {
        Some(path) => record.path(path),
        None => None,
    }
}

/// A time with every `:` and `.` removed, as a filename carries it.
pub fn strip_time(t: &str) -> String {
    t.chars().filter(|c| *c != ':' && *c != '.').collect()
}

/// A safe name (§4.2): at most 200 characters, no `..`, `^[A-Za-z0-9][A-Za-z0-9._-]*\.json$`.
pub fn safe_name(name: &str) -> bool {
    if name.chars().count() > 200 || name.contains("..") {
        return false;
    }
    let b = name.as_bytes();
    if b.is_empty() || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    if !b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'.' || *c == b'_' || *c == b'-') {
        return false;
    }
    name.ends_with(".json")
}
