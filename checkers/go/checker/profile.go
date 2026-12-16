// SPDX-License-Identifier: Apache-2.0
//
// Annex A: the registered profile symposium-session-assurance 0.2.0, the debate's own checks.
package main

import (
	"regexp"
	"strings"
)

var reHex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
var reSeal = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// check is one check's result: exactly one status and one code (§6.4), with a reason that is never
// compared.
type check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Code   string `json:"code"`
	Reason string `json:"reason,omitempty"`
	Detail any    `json:"detail,omitempty"`
}

func pass(reason string) check             { return check{Status: "pass", Code: "ok", Reason: reason} }
func fail(code, reason string) check       { return check{Status: "fail", Code: code, Reason: reason} }
func notChecked(code, reason string) check { return check{Status: "not_checked", Code: code, Reason: reason} }

// ---------------------------------------------------------------------------------------------------
// A.2 The record's commit
// ---------------------------------------------------------------------------------------------------

// statedCommit is the commit "as stated": R.instrumentVersion.codeCommit, absent when instrumentVersion
// is absent, is not an object, or has no own codeCommit member.
func statedCommit(r *Value) *Value {
	return get(r, "instrumentVersion", "codeCommit")
}

// commitRuleHolds is the commit rule: the stated commit is null or 40 lowercase hex.
func commitRuleHolds(c *Value) bool {
	return isNull(c) || (isStr(c) && reHex40.MatchString(c.S))
}

// locateCommit is the stated commit when it is a string, and null otherwise.
func locateCommit(r *Value) *Value {
	if c := statedCommit(r); isStr(c) {
		return c
	}
	return vNull()
}

// ---------------------------------------------------------------------------------------------------
// A.3 The resolution
// ---------------------------------------------------------------------------------------------------

// commitMap is the commit-to-snapshot map, once it has been read and found whole.
type commitMap struct {
	commits *Value
}

// readMap reads a map and holds it to its form (Annex A.3, as written on 22 Nov). What refuses the whole
// map, exactly: bytes that do not parse as JSON; a value that is not an object; or any of the four rules
// failing. Every other member, at any level, is allowed and not read.
//
// Bytes that are not valid UTF-8 are not JSON (RFC 8259), so they refuse the map here; a member named
// twice does parse, so it keeps its last value and refuses nothing (G36 is open on both).
func readMap(data []byte) (*commitMap, string) {
	v, why := parseJSONKeepingLast(data)
	if why != "" {
		return nil, "the map does not parse as JSON: " + why
	}
	if !isObj(v) {
		return nil, "the map is not a JSON object"
	}
	if !isStrEq(get(v, "mapVersion"), "0.1") {
		return nil, `the map's mapVersion is not "0.1"`
	}
	if !isStrEq(get(v, "path"), "symposium/src/instrument-fingerprints.json") {
		return nil, "the map's path is not the instrument fingerprints' path"
	}
	if !isObj(get(v, "scope")) {
		return nil, "the map's scope is not an object"
	}
	heads := get(v, "scope", "heads")
	if !isArr(heads) || len(heads.A) == 0 {
		return nil, "the map's scope.heads is not a non-empty list"
	}
	for _, h := range heads.A {
		if !isStr(h) || !reHex40.MatchString(h.S) {
			return nil, "the map's scope.heads holds something that is not a commit"
		}
	}
	commits := get(v, "commits")
	if !isObj(commits) {
		return nil, "the map's commits is not an object"
	}
	for _, k := range commits.Keys {
		if !reHex40.MatchString(k) {
			return nil, "the map names something that is not a commit"
		}
		x := commits.M[k]
		if !isStr(x) || !(x.S == "absent" || reHex64.MatchString(x.S)) {
			return nil, "the map gives a commit something that is neither a snapshot's digest nor \"absent\""
		}
	}
	return &commitMap{commits: commits}, ""
}

// resolution is `res`: which instrument the record was made with.
type resolution struct {
	State    string
	Expected *Value // null, "absent", or the map's hex
}

// resolve is A.3's table, in its order. carried says whether a snapshot file is in the bundle,
// carriedHex is its SHA-256, and readable whether it reads strictly (§2.1).
func resolve(r *Value, m *commitMap, carried bool, carriedHex string, readable bool) *resolution {
	c := statedCommit(r)
	if isNull(c) {
		if carried {
			return &resolution{"not-expected", vNull()}
		}
		return &resolution{"commit-unknown", vNull()}
	}
	if c == nil {
		return &resolution{"commit-malformed", vNull()}
	}
	if !isStr(c) || !reHex40.MatchString(c.S) {
		return &resolution{"commit-malformed", vNull()}
	}
	if m == nil {
		return &resolution{"not-covered", vNull()}
	}
	entry, named := m.commits.M[c.S]
	if !named {
		return &resolution{"not-covered", vNull()}
	}
	if entry.S == "absent" {
		if carried {
			return &resolution{"not-expected", vStr("absent")}
		}
		return &resolution{"absent-proven", vStr("absent")}
	}
	exp := vStr(entry.S)
	if !carried {
		return &resolution{"required-missing", exp}
	}
	if !readable {
		return &resolution{"unreadable", exp}
	}
	if carriedHex != entry.S {
		return &resolution{"mismatch", exp}
	}
	return &resolution{"present", exp}
}

// outcomeOf gives the source check's result, and the result that instrument and invariants take
// instead of running (the "material" result; nil means they run).
func outcomeOf(state string) (source check, material *check) {
	both := func(sStatus, mStatus, code string) (check, *check) {
		return check{Status: sStatus, Code: code}, &check{Status: mStatus, Code: code}
	}
	switch state {
	case "present":
		return check{Status: "pass", Code: "ok"}, nil
	case "absent-proven":
		return both("pass", "not_checked", "historical_snapshot_not_committed")
	case "commit-malformed":
		return both("fail", "not_checked", "commit_malformed")
	case "commit-unknown":
		return both("not_checked", "not_checked", "producer_commit_unknown")
	case "not-covered":
		return both("unresolved", "unresolved", "archive_coverage_unresolved")
	case "required-missing":
		return both("fail", "not_checked", "snapshot_missing_required")
	case "unreadable":
		return both("fail", "not_checked", "snapshot_unreadable")
	case "mismatch":
		return both("fail", "not_checked", "snapshot_mismatch")
	case "not-expected":
		return both("fail", "not_checked", "snapshot_not_expected")
	}
	panic("a resolution state this checker does not know: " + state)
}

// verdictOf is §6.7's rule over a list of statuses.
func verdictOf(statuses []string) string {
	has := func(s string) bool {
		for _, x := range statuses {
			if x == s {
				return true
			}
		}
		return false
	}
	switch {
	case has("fail"):
		return "fail"
	case has("unresolved"):
		return "unresolved"
	case has("not_checked"):
		return "partial"
	}
	return "pass"
}

// expectedVerdict is the verdict over the source result and the material result of a resolution, and
// the distinct codes other than ok, the source's first (§6.3).
func expectedVerdict(res *resolution) (string, []string) {
	src, mat := outcomeOf(res.State)
	statuses := []string{src.Status}
	codes := []string{}
	if src.Code != "ok" {
		codes = append(codes, src.Code)
	}
	if mat != nil {
		statuses = append(statuses, mat.Status)
		if mat.Code != "ok" && (len(codes) == 0 || codes[0] != mat.Code) {
			codes = append(codes, mat.Code)
		}
	}
	return verdictOf(statuses), codes
}

// ---------------------------------------------------------------------------------------------------
// The profile's checks
// ---------------------------------------------------------------------------------------------------

type profileInputs struct {
	R   *Value
	L   *Value
	S   *Value // the snapshot as read, or nil
	res *resolution
	map_ *commitMap
}

func (p *profileInputs) source() check {
	if p.res == nil {
		return notChecked("inputs_unavailable", "there is no resolution")
	}
	src, _ := outcomeOf(p.res.State)
	src.Reason = "the record's instrument resolves as " + p.res.State
	if p.map_ == nil {
		src.Reason += "; this checker was given no commit-to-snapshot map"
	} else {
		src.Reason += "; resolved with the map the caller gave"
	}
	return src
}

func (p *profileInputs) material() *check {
	if p.res == nil {
		return nil
	}
	_, mat := outcomeOf(p.res.State)
	if mat != nil {
		mat.Reason = "not run: the record's instrument resolves as " + p.res.State
	}
	return mat
}

// instrument is A.4.
func (p *profileInputs) instrument() check {
	iv := get(p.R, "instrumentVersion")
	if !isObj(iv) {
		return fail("instrument_block_absent", "the record has no instrumentVersion object")
	}
	if m := p.material(); m != nil {
		return *m
	}
	if p.S == nil {
		return notChecked("snapshot_absent", "no snapshot is carried")
	}
	fp := get(p.S, "fingerprints")
	if !isObj(fp) {
		return fail("snapshot_malformed", "the snapshot has no fingerprints object")
	}
	if at := instrumentDifference(p.R, iv, fp); at != "" {
		return fail("instrument_mismatch", "the record and the snapshot differ at "+at)
	}
	return pass("the record's instrument block is the snapshot's")
}

// instrumentDifference compares the pairs of A.4 step 5 in order and names the first difference, or "".
func instrumentDifference(r, iv, fp *Value) string {
	same := func(name string, a, b *Value) string {
		if deepEqual(a, b) {
			return ""
		}
		return name
	}
	first := func(ds ...string) string {
		for _, d := range ds {
			if d != "" {
				return d
			}
		}
		return ""
	}

	// a. the auditor, by its key; an absent key is a difference, and the lookup is of own members only.
	akey := get(iv, "auditor", "key")
	var entry *Value
	if isStr(akey) {
		entry = get(fp, "auditors", "byKey", akey.S)
	}
	if entry == nil {
		return "auditor.key"
	}
	if d := first(
		same("auditor.modelId", get(iv, "auditor", "modelId"), get(entry, "modelId")),
		same("auditor.provider", get(iv, "auditor", "provider"), get(entry, "provider")),
		same("auditor.samplingParams", get(iv, "auditor", "samplingParams"), get(entry, "sampling")),
		// b
		same("auditor.promptHashes.system", get(iv, "auditor", "promptHashes", "system"), get(fp, "auditor", "promptHashes", "system")),
		same("auditor.promptHashes.assessmentTemplate", get(iv, "auditor", "promptHashes", "assessmentTemplate"), get(fp, "auditor", "promptHashes", "assessmentTemplate")),
		// c
		same("auditor.validationHash", get(iv, "auditor", "validationHash"), get(fp, "auditor", "validationHash")),
		same("auditor.completeness", get(iv, "auditor", "completeness"), get(fp, "auditor", "completeness")),
		// d
		same("heuristics.engineVersion", get(iv, "heuristics", "engineVersion"), get(fp, "heuristics", "engineVersion")),
		same("heuristics.sourceHash", get(iv, "heuristics", "sourceHash"), get(fp, "heuristics", "sourceHash")),
		// e
		same("dialogue.systemPromptHash", get(iv, "dialogue", "systemPromptHash"), get(fp, "dialogue", "systemPromptHash")),
		// f
		same("dialogue.conditions.turnPromptHash", get(iv, "dialogue", "conditions", "turnPromptHash"), get(fp, "dialogue", "turnPromptHash")),
		same("dialogue.conditions.tokenPolicy", get(iv, "dialogue", "conditions", "tokenPolicy"), get(fp, "dialogue", "tokenPolicy")),
		same("dialogue.conditions.contextTurns", get(iv, "dialogue", "conditions", "contextTurns"), get(fp, "dialogue", "contextTurns")),
	); d != "" {
		return d
	}

	// g. the condition hash, recomputed with ECMA-262's JSON.stringify (G9).
	cond := get(iv, "dialogue", "conditions")
	if isObj(cond) {
		without := cond.clone()
		without.del("conditionHash")
		var sb strings.Builder
		jsStringify(&sb, without)
		want := vStr("sha256:" + sha256Hex([]byte(sb.String())))
		if !deepEqual(get(cond, "conditionHash"), want) {
			return "dialogue.conditions.conditionHash"
		}
	}

	// h. the participating models.
	var keys []string
	sg := get(cond, "structuralGuidance")
	fromGuidance := isArr(sg)
	if fromGuidance {
		for _, e := range sg.A {
			if !isObj(e) || !isStr(e.M["key"]) {
				fromGuidance = false
				break
			}
		}
	}
	if fromGuidance {
		for _, e := range sg.A {
			keys = append(keys, e.M["key"].S)
		}
	} else if mm := get(r, "metadata", "models"); isArr(mm) {
		for _, e := range mm.A {
			if k := get(e, "key"); isStr(k) {
				keys = append(keys, k.S)
			}
		}
	}
	var models []*Value
	if ms := get(iv, "dialogue", "models"); isArr(ms) {
		models = ms.A
	}
	if len(keys) == 0 || len(keys) != len(models) {
		return "dialogue.models"
	}
	for i, k := range keys {
		ref := get(fp, "dialogue", "models", k)
		if ref == nil {
			return "dialogue.models[" + k + "]"
		}
		seat := models[i]
		for _, member := range []string{"modelId", "provider", "temperature", "requestProfile"} {
			if !deepEqual(get(seat, member), get(ref, member)) {
				return "dialogue.models[" + k + "]." + member
			}
		}
		// The structural guidance of the first conditions entry whose key is k: null when there is none,
		// or its value is null or absent. The snapshot's: null when null or absent.
		recG := vNull()
		if isArr(sg) {
			for _, e := range sg.A {
				if isStrEq(get(e, "key"), k) {
					if g := get(e, "structuralGuidance"); g != nil {
						recG = g
					}
					break
				}
			}
		}
		if !deepEqual(recG, orNull(get(ref, "structuralGuidance"))) {
			return "dialogue.models[" + k + "].structuralGuidance"
		}
	}

	// i. the preset, when the record names one by a string key.
	if pk := get(cond, "preset", "key"); isStr(pk) {
		preset := get(fp, "presets", pk.S)
		if preset == nil {
			return "dialogue.conditions.preset.key"
		}
		for _, member := range []string{"turns", "auditMinTurns", "auditInterval"} {
			if !deepEqual(get(cond, "preset", member), get(preset, member)) {
				return "dialogue.conditions.preset." + member
			}
		}
	}

	// j
	if d := same("narrator.systemPromptHash", get(iv, "narrator", "systemPromptHash"), get(fp, "narrator", "systemPromptHash")); d != "" {
		return d
	}

	// k. the final audit's policy, when the record carries a final audit.
	if fa := get(r, "diagnostics", "finalAudit"); isObj(fa) {
		if d := same("diagnostics.finalAudit.policy", get(fa, "policy"), get(fp, "policies", "auditSchedule", "final")); d != "" {
			return d
		}
	}
	return ""
}

// runCheck is A.5, the record-alone rule.
func runCheck(r, l *Value) check {
	stop := get(r, "stopReason")
	if !isStr(stop) || stop.S == "" {
		return fail("stop_reason_absent", "the record's stopReason is not a non-empty string")
	}
	if !isStrEq(get(l, "runType"), "canonical") {
		return pass("the run is not canonical, and it names why it stopped")
	}
	if stop.S == "run_timeout" || stop.S == "force_stopped" {
		return fail("canonical_abnormal_ending", "a canonical run ended by "+stop.S)
	}
	isFalse := func(v *Value) bool { return isBool(v) && !v.B }
	inFlight := get(r, "summary", "narrator", "inFlight")
	if !isFalse(get(r, "summary", "isRunning")) ||
		!isFalse(get(r, "summary", "auditor", "auditInProgress")) ||
		!(isNum(inFlight) && inFlight.N == 0) {
		return fail("canonical_unsettled", "a canonical run was sealed before it settled")
	}
	return pass("the canonical run ended normally and was settled")
}

// isSet says whether a modelKey is "set": anything but absent, null, false, 0 or "".
func isSet(v *Value) bool { return truthy(v) }

// invariants is A.6.
func (p *profileInputs) invariants() check {
	if m := p.material(); m != nil {
		return *m
	}
	if p.S == nil {
		return notChecked("snapshot_absent", "no snapshot is carried")
	}
	fp := get(p.S, "fingerprints")
	r := p.R

	// final-audit-note
	if isStrEq(get(fp, "policies", "auditSchedule", "final"), "terminal") {
		fa := get(r, "diagnostics", "finalAudit")
		hasReason := false
		if isObj(fa) {
			_, hasReason = fa.M["reason"]
		}
		if !isObj(fa) || !isStrEq(get(fa, "policy"), "terminal") || !isBool(get(fa, "ran")) || !hasReason {
			return fail("invariant_violated", "final-audit-note: the record's final audit note is not whole")
		}
	}

	// request-fallbacks
	if rf := get(r, "diagnostics", "requestFallbacks"); rf != nil && !isNull(rf) {
		tr := get(r, "transcript")
		if !isArr(tr) {
			return fail("invariant_violated", "request-fallbacks: the record's transcript is not a list")
		}
		count := vObj()
		for _, turn := range tr.A {
			if !isObj(turn) {
				return fail("invariant_violated", "request-fallbacks: a turn has no requestFallback member")
			}
			f, has := turn.M["requestFallback"]
			if !has || !(isNull(f) || isStr(f)) {
				return fail("invariant_violated", "request-fallbacks: a turn's requestFallback is neither null nor a string")
			}
			mk := turn.M["modelKey"]
			if isStr(f) && f.S != "" && isSet(mk) {
				name := jsToString(mk)
				n := 0.0
				if c, ok := count.M[name]; ok {
					n = c.N
				}
				count.set(name, vNum(n+1))
			}
		}
		if !isObj(rf) || !deepEqual(rf, count) {
			return fail("invariant_violated", "request-fallbacks: the declared counts are not the transcript's")
		}
	}

	// opener
	if dp := get(fp, "policies", "startOrder", "defaultOpenerPolicy"); dp != nil && !isNull(dp) {
		op := get(r, "metadata", "opener")
		if !isObj(op) || !isStr(get(op, "policy")) {
			return fail("invariant_violated", "opener: the record names no opener policy")
		}
	}
	return pass("every invariant the snapshot switches on holds")
}
