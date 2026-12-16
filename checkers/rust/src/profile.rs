//! Annex A: the registered profile `symposium-session-assurance` 0.2.0, the debate's own.

use crate::json::{deep_eq, obj, opt_eq, stringify, truthy_opt, Unreadable, Value};
use crate::sha256::{seal, sha256_hex};

pub const NAME: &str = "symposium-session-assurance";
pub const VERSION: &str = "0.2.0";
pub const FROZEN_010_VERSION: &str = "0.1.0";
pub const MATERIAL: &str = "instrument/snapshot.json";

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub fn is_commit(s: &str) -> bool {
    is_hex(s, 40)
}

// ---------------------------------------------------------------------------------------------
// A.3 The map

pub struct CommitMap {
    /// commit -> 64 lowercase hex, or "absent"
    commits: Vec<(String, String)>,
}

impl CommitMap {
    pub fn lookup(&self, commit: &str) -> Option<&str> {
        self.commits.iter().find(|(k, _)| k == commit).map(|(_, v)| v.as_str())
    }
}

/// Read the commit-to-snapshot map (A.3, as written on 22 Nov). Four of its members are read, and
/// each must hold; every other member, at any level, is allowed and not read. What refuses the
/// whole map, exactly: bytes that do not parse as JSON; a value that is not an object; or any of
/// the four rules failing.
pub fn read_map(bytes: &[u8]) -> Result<CommitMap, String> {
    let v = crate::json::parse_object_as_the_map_is_read(bytes).map_err(|e: Unreadable| format!("the map is refused: it {}", match e {
        Unreadable::NotObject => "is not a JSON object",
        _ => "does not parse as JSON",
    }))?;
    if v.get("mapVersion").and_then(|x| x.as_str()) != Some("0.1") {
        return Err("the map's mapVersion is not \"0.1\"".to_string());
    }
    if v.get("path").and_then(|x| x.as_str()) != Some("symposium/src/instrument-fingerprints.json") {
        return Err("the map's path is not symposium/src/instrument-fingerprints.json".to_string());
    }
    // `scope`: an object whose `heads` is a non-empty list of commits
    let heads = v.path(&["scope", "heads"]).and_then(|x| x.as_arr()).ok_or("the map's scope is not an object whose heads is a list")?;
    if heads.is_empty() || !heads.iter().all(|h| h.as_str().map_or(false, is_commit)) {
        return Err("the map's scope.heads is not a non-empty list of commits".to_string());
    }
    // `commits`: an object, not a list
    let commits = v.get("commits").and_then(|x| x.members()).ok_or("the map's commits is not an object")?;
    let mut out = Vec::new();
    for (k, val) in commits {
        if !is_commit(k) {
            return Err("the map names something that is not a commit".to_string());
        }
        match val.as_str() {
            Some(s) if s == "absent" || is_hex(s, 64) => out.push((k.clone(), s.to_string())),
            _ => return Err("a map entry is neither 64 lowercase hex nor \"absent\"".to_string()),
        }
    }
    Ok(CommitMap { commits: out })
}

// ---------------------------------------------------------------------------------------------
// A.2 The record's commit

/// The commit "as stated": `R.instrumentVersion.codeCommit`; absent when `instrumentVersion` is
/// absent, is not an object, or has no own `codeCommit` member.
pub fn stated_commit(r: &Value) -> Option<&Value> {
    let iv = r.get("instrumentVersion")?;
    if !iv.is_obj() {
        return None;
    }
    iv.get("codeCommit")
}

/// The commit rule (check 8, step 2): the stated commit is null or 40 lowercase hex.
pub fn commit_rule_holds(r: &Value) -> bool {
    match stated_commit(r) {
        Some(Value::Null) => true,
        Some(Value::Str(s)) => is_commit(s),
        _ => false,
    }
}

/// `locateCommit(R)`: the stated commit when it is a string, and null otherwise.
pub fn locate_commit(r: &Value) -> Value {
    match stated_commit(r) {
        Some(Value::Str(s)) => Value::Str(s.clone()),
        _ => Value::Null,
    }
}

// ---------------------------------------------------------------------------------------------
// A.3 The resolution

#[derive(Clone, Debug)]
pub struct Resolution {
    pub state: &'static str,
    /// null, "absent", or the map's hex
    pub expected: Value,
}

pub struct Snapshot<'a> {
    pub bytes: Option<&'a [u8]>,
    /// `S`: the carried snapshot as read strictly, or none
    pub read: Option<&'a Value>,
}

pub fn resolve(r: &Value, snap: &Snapshot, map: Option<&CommitMap>) -> Resolution {
    let carried = snap.bytes.is_some();
    let res = |state: &'static str, expected: Value| Resolution { state, expected };
    let commit = match stated_commit(r) {
        // 1. the commit is null
        Some(Value::Null) => {
            return if carried { res("not-expected", Value::Null) } else { res("commit-unknown", Value::Null) };
        }
        // 2. absent
        None => return res("commit-malformed", Value::Null),
        // 3. not 40 lowercase hex
        Some(Value::Str(s)) if is_commit(s) => s.as_str(),
        Some(_) => return res("commit-malformed", Value::Null),
    };
    // 4. no map
    let map = match map {
        Some(m) => m,
        None => return res("not-covered", Value::Null),
    };
    // 5. the map does not name the commit
    let entry = match map.lookup(commit) {
        Some(e) => e,
        None => return res("not-covered", Value::Null),
    };
    // 6. the map says "absent"
    if entry == "absent" {
        return if carried { res("not-expected", Value::str("absent")) } else { res("absent-proven", Value::str("absent")) };
    }
    let expected = Value::str(entry);
    // 7. nothing carried
    let bytes = match snap.bytes {
        Some(b) => b,
        None => return res("required-missing", expected),
    };
    // 8. the carried bytes are unreadable
    if snap.read.is_none() {
        return res("unreadable", expected);
    }
    // 9. the carried bytes are not the map's
    if sha256_hex(bytes) != entry {
        return res("mismatch", expected);
    }
    res("present", expected)
}

pub type Outcome = (&'static str, &'static str);

/// `outcomeOf`: the `source` check's result, and the result `instrument` and `invariants` take
/// instead of running (none means they run).
pub fn outcome_of(state: &str) -> (Outcome, Option<Outcome>) {
    match state {
        "present" => (("pass", "ok"), None),
        "absent-proven" => (
            ("pass", "historical_snapshot_not_committed"),
            Some(("not_checked", "historical_snapshot_not_committed")),
        ),
        "commit-malformed" => (("fail", "commit_malformed"), Some(("not_checked", "commit_malformed"))),
        "commit-unknown" => (("not_checked", "producer_commit_unknown"), Some(("not_checked", "producer_commit_unknown"))),
        "not-covered" => (
            ("unresolved", "archive_coverage_unresolved"),
            Some(("unresolved", "archive_coverage_unresolved")),
        ),
        "required-missing" => (("fail", "snapshot_missing_required"), Some(("not_checked", "snapshot_missing_required"))),
        "unreadable" => (("fail", "snapshot_unreadable"), Some(("not_checked", "snapshot_unreadable"))),
        "mismatch" => (("fail", "snapshot_mismatch"), Some(("not_checked", "snapshot_mismatch"))),
        "not-expected" => (("fail", "snapshot_not_expected"), Some(("not_checked", "snapshot_not_expected"))),
        other => panic!("a resolution state this profile does not have: {}", other),
    }
}

/// The verdict (§6.7) over a list of statuses.
pub fn verdict_of(statuses: &[&str]) -> &'static str {
    if statuses.iter().any(|s| *s == "fail") {
        "fail"
    } else if statuses.iter().any(|s| *s == "unresolved") {
        "unresolved"
    } else if statuses.iter().any(|s| *s == "not_checked") {
        "partial"
    } else {
        "pass"
    }
}

/// §6.3, the expected verdict where the profile resolves material: the verdict over the source
/// result and the material result, and the distinct codes other than `ok`, the source's first.
pub fn expected_verdict(res: &Resolution) -> (Value, Value) {
    let (source, material) = outcome_of(res.state);
    let mut statuses = vec![source.0];
    let mut codes: Vec<&str> = Vec::new();
    if source.1 != "ok" {
        codes.push(source.1);
    }
    if let Some(m) = material {
        statuses.push(m.0);
        if m.1 != "ok" && !codes.contains(&m.1) {
            codes.push(m.1);
        }
    }
    (Value::str(verdict_of(&statuses)), Value::Arr(codes.into_iter().map(Value::str).collect()))
}

/// The capability `instrumentMatch` (A.1): true exactly when the resolution is `present`, `S` is
/// non-null with a truthy `fingerprints`, and `R.instrumentVersion` is truthy.
pub fn instrument_match(r: &Value, s: Option<&Value>, res: &Resolution) -> bool {
    res.state == "present" && s.map_or(false, |s| truthy_opt(s.get("fingerprints"))) && truthy_opt(r.get("instrumentVersion"))
}

/// The frozen 0.1.0 rule (A.7): true exactly when `S` has a truthy `fingerprints` and
/// `R.instrumentVersion` is truthy.
pub fn instrument_match_frozen_010(r: &Value, s: Option<&Value>) -> bool {
    s.map_or(false, |s| truthy_opt(s.get("fingerprints"))) && truthy_opt(r.get("instrumentVersion"))
}

fn note_of(s: Option<&Value>) -> Value {
    match s.and_then(|s| s.get("note")) {
        Some(Value::Str(n)) => Value::Str(n.clone()),
        _ => Value::Null,
    }
}

/// `provenance.instrument` in formats 0.2 and 0.3 (§6.3).
pub fn instrument_member(s: Option<&Value>, res: &Resolution) -> Value {
    obj(vec![
        ("resolution", Value::str(res.state)),
        ("snapshot", res.expected.clone()),
        ("file", if s.is_some() { Value::str(MATERIAL) } else { Value::Null }),
        ("note", note_of(s)),
    ])
}

/// `provenance.instrument` in format 0.1 (§6.3, A.7): the file is kept even with no snapshot.
pub fn instrument_member_frozen_010(s: Option<&Value>) -> Value {
    obj(vec![("file", Value::str(MATERIAL)), ("note", note_of(s))])
}

// ---------------------------------------------------------------------------------------------
// A.4 The `instrument` check

fn at<'a>(v: Option<&'a Value>, names: &[&str]) -> Option<&'a Value> {
    v.and_then(|x| x.path(names))
}

/// Null when there is none, or its value is null or absent (A.4 h).
fn or_null(v: Option<&Value>) -> Value {
    match v {
        Some(x) => x.clone(),
        None => Value::Null,
    }
}

/// The participating models' keys (A.4 h).
fn model_keys(r: &Value, iv: &Value) -> Vec<String> {
    if let Some(Value::Arr(list)) = iv.path(&["dialogue", "conditions", "structuralGuidance"]) {
        // an empty list passes "every entry": no keys, and no falling back
        if list.iter().all(|e| e.is_obj() && e.get("key").map_or(false, |k| k.as_str().is_some())) {
            return list.iter().map(|e| e.get("key").and_then(|k| k.as_str()).unwrap().to_string()).collect();
        }
    }
    match r.path(&["metadata", "models"]) {
        Some(Value::Arr(ms)) => ms
            .iter()
            .filter_map(|e| if e.is_obj() { e.get("key").and_then(|k| k.as_str()).map(|s| s.to_string()) } else { None })
            .collect(),
        _ => Vec::new(),
    }
}

/// The first difference between the record's instrument block and the snapshot's fingerprints,
/// in the order of A.4's table; none when every pair agrees.
fn instrument_difference(r: &Value, iv: &Value, fp: &Value) -> Option<String> {
    let iv_ = Some(iv);
    let fp_ = Some(fp);
    let mut pairs: Vec<(String, Option<Value>, Option<Value>)> = Vec::new();
    let c = |v: Option<&Value>| v.cloned();

    // a. the auditor, by its key: every lookup into fp is of own members only
    let entry = match at(iv_, &["auditor", "key"]) {
        Some(Value::Str(k)) => at(fp_, &["auditors", "byKey"]).and_then(|by| by.get(k)),
        _ => None,
    };
    let entry = match entry {
        Some(e) => e,
        None => return Some("auditor.key".to_string()),
    };
    pairs.push(("auditor.modelId".into(), c(at(iv_, &["auditor", "modelId"])), c(entry.get("modelId"))));
    pairs.push(("auditor.provider".into(), c(at(iv_, &["auditor", "provider"])), c(entry.get("provider"))));
    pairs.push(("auditor.samplingParams".into(), c(at(iv_, &["auditor", "samplingParams"])), c(entry.get("sampling"))));
    // b.
    for m in ["system", "assessmentTemplate"] {
        pairs.push((
            format!("auditor.promptHashes.{}", m),
            c(at(iv_, &["auditor", "promptHashes", m])),
            c(at(fp_, &["auditor", "promptHashes", m])),
        ));
    }
    // c.
    for m in ["validationHash", "completeness"] {
        pairs.push((format!("auditor.{}", m), c(at(iv_, &["auditor", m])), c(at(fp_, &["auditor", m]))));
    }
    // d.
    for m in ["engineVersion", "sourceHash"] {
        pairs.push((format!("heuristics.{}", m), c(at(iv_, &["heuristics", m])), c(at(fp_, &["heuristics", m]))));
    }
    // e.
    pairs.push((
        "dialogue.systemPromptHash".into(),
        c(at(iv_, &["dialogue", "systemPromptHash"])),
        c(at(fp_, &["dialogue", "systemPromptHash"])),
    ));
    // f.
    for m in ["turnPromptHash", "tokenPolicy", "contextTurns"] {
        pairs.push((
            format!("dialogue.conditions.{}", m),
            c(at(iv_, &["dialogue", "conditions", m])),
            c(at(fp_, &["dialogue", m])),
        ));
    }
    for (name, a, b) in pairs.drain(..) {
        if !opt_eq(a.as_ref(), b.as_ref()) {
            return Some(name);
        }
    }

    // g. the conditions' own hash, recomputed
    let conditions = at(iv_, &["dialogue", "conditions"]);
    if let Some(Value::Obj(members)) = conditions {
        let without: Vec<(String, Value)> = members.iter().filter(|(k, _)| k != "conditionHash").cloned().collect();
        let mut text = String::new();
        stringify(&Value::Obj(without), &mut text);
        let computed = Value::Str(seal(text.as_bytes()));
        if !opt_eq(conditions.and_then(|x| x.get("conditionHash")), Some(&computed)) {
            return Some("dialogue.conditions.conditionHash".to_string());
        }
    }

    // h. the participating models
    let keys = model_keys(r, iv);
    let empty: Vec<Value> = Vec::new();
    let models: &Vec<Value> = match at(iv_, &["dialogue", "models"]) {
        Some(Value::Arr(a)) => a,
        _ => &empty,
    };
    if keys.is_empty() || keys.len() != models.len() {
        return Some("dialogue.models".to_string());
    }
    let guidance_list = match at(iv_, &["dialogue", "conditions", "structuralGuidance"]) {
        Some(Value::Arr(a)) => Some(a),
        _ => None,
    };
    for (i, k) in keys.iter().enumerate() {
        let rec = &models[i];
        let snap = match at(fp_, &["dialogue", "models"]).and_then(|ms| ms.get(k)) {
            Some(s) => s,
            None => return Some(format!("dialogue.models[{}]", i)),
        };
        for m in ["modelId", "provider", "temperature", "requestProfile"] {
            if !opt_eq(rec.get(m), snap.get(m)) {
                return Some(format!("dialogue.models[{}].{}", i, m));
            }
        }
        let rec_guidance = match guidance_list
            .and_then(|l| l.iter().find(|e| e.get("key").and_then(|x| x.as_str()) == Some(k.as_str())))
        {
            Some(e) => or_null(e.get("structuralGuidance")),
            None => Value::Null,
        };
        let snap_guidance = or_null(snap.get("structuralGuidance"));
        if !deep_eq(&rec_guidance, &snap_guidance) {
            return Some(format!("dialogue.models[{}].structuralGuidance", i));
        }
    }

    // i. the preset, when its key is a string
    if let Some(Value::Str(key)) = at(iv_, &["dialogue", "conditions", "preset", "key"]) {
        let preset = match at(fp_, &["presets"]).and_then(|p| p.get(key)) {
            Some(p) => p,
            None => return Some("dialogue.conditions.preset.key".to_string()),
        };
        for m in ["turns", "auditMinTurns", "auditInterval"] {
            if !opt_eq(at(iv_, &["dialogue", "conditions", "preset", m]), preset.get(m)) {
                return Some(format!("dialogue.conditions.preset.{}", m));
            }
        }
    }

    // j.
    if !opt_eq(at(iv_, &["narrator", "systemPromptHash"]), at(fp_, &["narrator", "systemPromptHash"])) {
        return Some("narrator.systemPromptHash".to_string());
    }

    // k. the final audit's policy, when the record has that block
    if let Some(fa) = r.path(&["diagnostics", "finalAudit"]) {
        if fa.is_obj() && !opt_eq(fa.get("policy"), at(fp_, &["policies", "auditSchedule", "final"])) {
            return Some("diagnostics.finalAudit.policy".to_string());
        }
    }
    None
}

pub fn check_instrument(r: &Value, s: Option<&Value>, res: &Resolution) -> (Outcome, String) {
    // 1.
    let iv = match r.get("instrumentVersion") {
        Some(iv) if iv.is_obj() => iv,
        _ => return (("fail", "instrument_block_absent"), "the record has no instrumentVersion object".to_string()),
    };
    // 2.
    if let (_, Some(material)) = outcome_of(res.state) {
        return (material, format!("the resolution is {}", res.state));
    }
    // 3.
    let s = match s {
        Some(s) => s,
        None => return (("not_checked", "snapshot_absent"), "no snapshot is carried".to_string()),
    };
    // 4.
    let fp = match s.get("fingerprints") {
        Some(fp) if fp.is_obj() => fp,
        _ => return (("fail", "snapshot_malformed"), "the snapshot has no fingerprints object".to_string()),
    };
    // 5.
    match instrument_difference(r, iv, fp) {
        Some(at) => (("fail", "instrument_mismatch"), format!("the record and the snapshot differ at {}", at)),
        None => (("pass", "ok"), "the record's instrument block agrees with the snapshot".to_string()),
    }
}

// ---------------------------------------------------------------------------------------------
// A.5 The `run` check

pub fn check_run(r: &Value, l: Option<&Value>) -> (Outcome, String) {
    // 1.
    let stop = match r.get("stopReason") {
        Some(Value::Str(s)) if !s.is_empty() => s.as_str(),
        _ => return (("fail", "stop_reason_absent"), "stopReason is not a non-empty string".to_string()),
    };
    // 2.
    if l.and_then(|l| l.get("runType")).and_then(|x| x.as_str()) != Some("canonical") {
        return (("pass", "ok"), "the run is not canonical".to_string());
    }
    // 3.
    if stop == "run_timeout" || stop == "force_stopped" {
        return (("fail", "canonical_abnormal_ending"), format!("a canonical run ended with {}", stop));
    }
    // 4.
    let is_false = |v: Option<&Value>| matches!(v, Some(Value::Bool(false)));
    let is_zero = |v: Option<&Value>| matches!(v, Some(Value::Num(x)) if *x == 0.0);
    if !is_false(r.path(&["summary", "isRunning"]))
        || !is_false(r.path(&["summary", "auditor", "auditInProgress"]))
        || !is_zero(r.path(&["summary", "narrator", "inFlight"]))
    {
        return (("fail", "canonical_unsettled"), "a canonical run was not settled when sealed".to_string());
    }
    (("pass", "ok"), "a settled canonical run".to_string())
}

// ---------------------------------------------------------------------------------------------
// A.6 The `invariants` check

/// A `modelKey` as text, as ECMAScript makes a member name of it.
fn as_text(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        Value::Num(x) => crate::json::number_to_string(*x),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::Arr(a) => a
            .iter()
            .map(|x| if matches!(x, Value::Null) { String::new() } else { as_text(x) })
            .collect::<Vec<_>>()
            .join(","),
        Value::Obj(_) => "[object Object]".to_string(),
    }
}

fn invariant_problem(r: &Value, fp: Option<&Value>) -> Option<String> {
    // final-audit-note
    if at(fp, &["policies", "auditSchedule", "final"]).and_then(|x| x.as_str()) == Some("terminal") {
        let ok = match r.path(&["diagnostics", "finalAudit"]) {
            Some(fa) if fa.is_obj() => {
                fa.get("policy").and_then(|x| x.as_str()) == Some("terminal")
                    && matches!(fa.get("ran"), Some(Value::Bool(_)))
                    && fa.get("reason").is_some()
            }
            _ => false,
        };
        if !ok {
            return Some("final-audit-note".to_string());
        }
    }
    // request-fallbacks
    if let Some(declared) = r.path(&["diagnostics", "requestFallbacks"]) {
        if !matches!(declared, Value::Null) {
            let turns = match r.get("transcript") {
                Some(Value::Arr(t)) => t,
                _ => return Some("request-fallbacks: the transcript is not a list".to_string()),
            };
            let mut counted: Vec<(String, Value)> = Vec::new();
            for turn in turns {
                let fallback = match turn.get("requestFallback") {
                    Some(Value::Null) => None,
                    Some(Value::Str(s)) => Some(s),
                    _ => return Some("request-fallbacks: a turn's requestFallback is neither null nor a string".to_string()),
                };
                let set = turn.get("modelKey").map_or(false, |k| k.truthy());
                if let (Some(f), true) = (fallback, set) {
                    if !f.is_empty() {
                        let name = as_text(turn.get("modelKey").unwrap());
                        match counted.iter_mut().find(|(k, _)| *k == name) {
                            Some((_, Value::Num(n))) => *n += 1.0,
                            _ => counted.push((name, Value::Num(1.0))),
                        }
                    }
                }
            }
            if !declared.is_obj() || !deep_eq(declared, &Value::Obj(counted)) {
                return Some("request-fallbacks: the declared counts are not the transcript's".to_string());
            }
        }
    }
    // opener
    if let Some(policy) = at(fp, &["policies", "startOrder", "defaultOpenerPolicy"]) {
        if !matches!(policy, Value::Null) {
            let ok = match r.path(&["metadata", "opener"]) {
                Some(o) if o.is_obj() => matches!(o.get("policy"), Some(Value::Str(_))),
                _ => false,
            };
            if !ok {
                return Some("opener".to_string());
            }
        }
    }
    None
}

pub fn check_invariants(r: &Value, s: Option<&Value>, res: &Resolution) -> (Outcome, String) {
    // 1.
    if let (_, Some(material)) = outcome_of(res.state) {
        return (material, format!("the resolution is {}", res.state));
    }
    // 2.
    let s = match s {
        Some(s) => s,
        None => return (("not_checked", "snapshot_absent"), "no snapshot is carried".to_string()),
    };
    // 3.
    match invariant_problem(r, s.get("fingerprints")) {
        Some(which) => (("fail", "invariant_violated"), format!("the invariant {} does not hold", which)),
        None => (("pass", "ok"), "every invariant whose marker is on holds".to_string()),
    }
}
