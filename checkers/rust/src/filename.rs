//! The filename vectors (contract §8.3 step 7, as written on 22 Nov): the filename, the key and
//! the day file from a save's inputs, by the historical helper's rule (§4.2: the session rule,
//! with the older kinds' prefix for a type no kind registers), §4.1 and §5.2. The helper refuses
//! a slug field that is not text (f06). What a writer of contract 0.3.0 would refuse besides
//! (§5.4) is said beside the name, never in place of it: the vectors follow the helper.

use crate::datetime;
use crate::json::{obj, Value};
use crate::kinds::{self, NameRule};

fn refused(why: &str) -> Value {
    obj(vec![("refused", Value::Bool(true)), ("reason", Value::str(why))])
}

/// The older kinds' prefix (§4.2, the historical helper): the type with one trailing `_session`
/// removed, then every `_` made `-`.
pub fn older_prefix(artifact_type: &str) -> String {
    let stem = artifact_type.strip_suffix("_session").unwrap_or(artifact_type);
    stem.replace('_', "-")
}

pub fn answer(inputs: &Value) -> Value {
    let mut writer: Vec<String> = Vec::new();

    // The prefix: the kind's own where a kind is registered; the older kinds' for a type no kind
    // registers; `artifact` for a type that is absent or empty.
    let kind = kinds::kind_of(inputs.get("artifactType"));
    let (prefix, artifact_type): (String, Option<&str>) = match inputs.get("artifactType") {
        Some(Value::Str(t)) if !t.is_empty() => match kind {
            Some(k) => (k.filename_prefix.to_string(), Some(t.as_str())),
            None => {
                writer.push("kind_unknown: a writer of contract 0.3.0 names only registered kinds and refuses this type before naming it (§4.2, §5.4 step 3)".to_string());
                (older_prefix(t), Some(t.as_str()))
            }
        },
        None | Some(Value::Str(_)) => {
            writer.push("identity_field_missing: a writer refuses a record with no artifactType (§5.4 step 3)".to_string());
            ("artifact".to_string(), None)
        }
        Some(_) => return refused("artifactType is not text"),
    };
    let session_id = match inputs.get("sessionId") {
        Some(Value::Str(s)) if !s.is_empty() => s.as_str(),
        _ => return refused("sessionId is not a non-empty string, so it has no idTail"),
    };
    // `time` is the admission time (§2.7): a real instant in exact form.
    let save_time = match inputs.get("saveTime") {
        Some(Value::Str(t)) if datetime::real_instant_exact(t) => t.as_str(),
        _ => return refused("the admission time is not a real instant in exact form"),
    };
    // The slug (§4.2), from the field the row's slugFrom names; the vectors give it as `topic`.
    // A value that is neither text nor nothing refuses the save (f06).
    let slug = match kinds::slug(inputs.get("topic")) {
        Ok(s) => s,
        Err(()) => return refused("slug_not_text: the slug field is neither text nor nothing, which refuses the save"),
    };
    // idTail: the part of sessionId after its last `_`, the whole id when it holds no `_`; when
    // that part is empty, the last 16 characters of sessionId.
    let after = match session_id.rfind('_') {
        Some(i) => &session_id[i + 1..],
        None => session_id,
    };
    let id_tail: String = if after.is_empty() {
        let chars: Vec<char> = session_id.chars().collect();
        chars[chars.len().saturating_sub(16)..].iter().collect()
    } else {
        after.to_string()
    };
    let filename = format!("{}-{}-{}-{}.json", prefix, slug, id_tail, kinds::strip_time(save_time));

    // What a writer of contract 0.3.0 would say of this save, beside the helper's name.
    if let Some(k) = kind {
        if !k.live {
            writer.push("kind_not_live: a writer stores only the live kinds (§2.3 rule 6, §5.4 step 3)".to_string());
        }
        match inputs.get("runType") {
            Some(Value::Str(r)) if k.run_types.contains(&r.as_str()) => {}
            _ => writer.push("run_type_refused: the run type is not one the kind names (§4.3, §5.4 step 2)".to_string()),
        }
        match kinds::name_rule(Some(k), inputs.get("schemaVersion")) {
            NameRule::Session => {}
            NameRule::Sealed => writer.push(
                "a writer names this record by the sealed rule, from its own seal and sealed time (§4.2); the name here is the session rule's, as the helper makes it".to_string(),
            ),
            NameRule::Neither => writer.push("neither rule applies to this schemaVersion (§4.2)".to_string()),
        }
    }
    if !kinds::safe_name(&filename) {
        writer.push("key_unsafe: a writer refuses a name that is not safe (§4.2, §5.4 step 8)".to_string());
    }

    // The key (§4.1) and the day file (§5.2) need the type, the version and the run type as text.
    let (key, day_file) = match (artifact_type, inputs.get("schemaVersion"), inputs.get("runType")) {
        (Some(t), Some(Value::Str(v)), Some(Value::Str(r))) => (
            Value::Str(format!("{}/{}/{}/{}", t, v, r, filename)),
            Value::Str(format!("manifest/{}/{}.jsonl", t, &save_time[..10])),
        ),
        (Some(t), _, _) => (Value::Null, Value::Str(format!("manifest/{}/{}.jsonl", t, &save_time[..10]))),
        (None, _, _) => (Value::Null, Value::Null),
    };
    obj(vec![
        ("filename", Value::Str(filename)),
        ("key", key),
        ("dayFile", day_file),
        ("rule", Value::str("the historical helper's: the session rule")),
        ("writer", Value::Arr(writer.into_iter().map(Value::Str).collect())),
    ])
}
