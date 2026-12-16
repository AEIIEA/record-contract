package main

import (
	"os"
	"strings"
)

type CommitMap struct{ Commits map[string]string }

func readCommitMap(path string) (*CommitMap, error) {
	b, e := os.ReadFile(path)
	if e != nil {
		return nil, e
	}
	v, e := parseMapJSON(b)
	if e != nil {
		return nil, e
	}
	o := v.(*Object)
	mv, mok := o.Get("mapVersion")
	p, pok := o.Get("path")
	mvs, m1 := mv.(string)
	ps, p1 := p.(string)
	if !mok || !pok || !m1 || !p1 || mvs != "0.1" || ps != "symposium/src/instrument-fingerprints.json" {
		return nil, os.ErrInvalid
	}
	sv, sok := o.Get("scope")
	scope, s1 := sv.(*Object)
	hv, hok := scope.Get("heads")
	heads, h1 := hv.([]any)
	if !sok || !s1 || !hok || !h1 || len(heads) == 0 {
		return nil, os.ErrInvalid
	}
	for _, h := range heads {
		str, ok := h.(string)
		if !ok || !hex40.MatchString(str) {
			return nil, os.ErrInvalid
		}
	}
	cv, cok := o.Get("commits")
	co, c1 := cv.(*Object)
	if !cok || !c1 {
		return nil, os.ErrInvalid
	}
	m := map[string]string{}
	for k, v := range co.Vals {
		if !hex40.MatchString(k) {
			return nil, os.ErrInvalid
		}
		str, ok := v.(string)
		if !ok || str != "absent" && !isHex(str, 64, true) {
			return nil, os.ErrInvalid
		}
		m[k] = str
	}
	return &CommitMap{m}, nil
}
func statedCommit(R *Object) (any, bool) {
	iv, ok := R.Get("instrumentVersion")
	if !ok {
		return nil, false
	}
	o, ok := iv.(*Object)
	if !ok {
		return nil, false
	}
	return o.Get("codeCommit")
}
func locateCommit(R *Object) any {
	v, ok := statedCommit(R)
	if !ok {
		return nil
	}
	if s, yes := v.(string); yes {
		return s
	}
	return nil
}

type Resolution struct {
	State    string
	Expected any
}

func resolveInstrument(s *bundleState) *Resolution {
	stated, present := statedCommit(s.R)
	carriedBytes, hasFile := s.Files["instrument/snapshot.json"]
	carriedHash := ""
	if hasFile {
		carriedHash = shaBytes(carriedBytes)
	}
	if present && stated == nil {
		if hasFile {
			return &Resolution{"not-expected", nil}
		}
		return &Resolution{"commit-unknown", nil}
	}
	if !present {
		return &Resolution{"commit-malformed", nil}
	}
	commit, ok := stated.(string)
	if !ok || !hex40.MatchString(commit) {
		return &Resolution{"commit-malformed", nil}
	}
	if s.Map == nil {
		return &Resolution{"not-covered", nil}
	}
	expected, covered := s.Map.Commits[commit]
	if !covered {
		return &Resolution{"not-covered", nil}
	}
	if expected == "absent" {
		if hasFile {
			return &Resolution{"not-expected", "absent"}
		}
		return &Resolution{"absent-proven", "absent"}
	}
	if !hasFile {
		return &Resolution{"required-missing", expected}
	}
	if !s.SRead {
		return &Resolution{"unreadable", expected}
	}
	if carriedHash != expected {
		return &Resolution{"mismatch", expected}
	}
	return &Resolution{"present", expected}
}
func resolutionOutcomes(state string) (string, string, string, string) {
	switch state {
	case "present":
		return "pass", "ok", "", ""
	case "absent-proven":
		return "pass", "historical_snapshot_not_committed", "not_checked", "historical_snapshot_not_committed"
	case "commit-malformed":
		return "fail", "commit_malformed", "not_checked", "commit_malformed"
	case "commit-unknown":
		return "not_checked", "producer_commit_unknown", "not_checked", "producer_commit_unknown"
	case "not-covered":
		return "unresolved", "archive_coverage_unresolved", "unresolved", "archive_coverage_unresolved"
	case "required-missing":
		return "fail", "snapshot_missing_required", "not_checked", "snapshot_missing_required"
	case "unreadable":
		return "fail", "snapshot_unreadable", "not_checked", "snapshot_unreadable"
	case "mismatch":
		return "fail", "snapshot_mismatch", "not_checked", "snapshot_mismatch"
	case "not-expected":
		return "fail", "snapshot_not_expected", "not_checked", "snapshot_not_expected"
	}
	return "not_checked", "inputs_unavailable", "not_checked", "inputs_unavailable"
}
func profileChecks(s *bundleState) []Check {
	src := result("source", "not_checked", "inputs_unavailable")
	if s.Res != nil {
		a, b, _, _ := resolutionOutcomes(s.Res.State)
		src = result("source", a, b)
	}
	return []Check{src, checkInstrument(s), checkRun(s), checkInvariants(s)}
}
func cmpPaths(a any, aPath []string, b any, bPath []string) bool {
	av, aok := getPath(a, aPath...)
	bv, bok := getPath(b, bPath...)
	if !aok && !bok {
		return true
	}
	return aok == bok && deepEqual(av, bv)
}
func checkInstrument(s *bundleState) Check {
	id := "instrument"
	ivv, ok := s.R.Get("instrumentVersion")
	iv, yes := ivv.(*Object)
	if !ok || !yes {
		return result(id, "fail", "instrument_block_absent")
	}
	if s.Res != nil {
		_, _, ms, mc := resolutionOutcomes(s.Res.State)
		if ms != "" {
			return result(id, ms, mc)
		}
	}
	if !s.SRead {
		return result(id, "not_checked", "snapshot_absent")
	}
	fpv, fok := s.S.Get("fingerprints")
	fp, f1 := fpv.(*Object)
	if !fok || !f1 {
		return result(id, "fail", "snapshot_malformed")
	}
	av, aok := getPath(iv, "auditor", "key")
	key, k1 := av.(string)
	entry, eok := getPath(fp, "auditors", "byKey", key)
	if !aok || !k1 || !eok {
		return result(id, "fail", "instrument_mismatch")
	}
	for _, p := range []string{"modelId", "provider"} {
		if !cmpPaths(iv, []string{"auditor", p}, entry, []string{p}) {
			return result(id, "fail", "instrument_mismatch")
		}
	}
	if !cmpPaths(iv, []string{"auditor", "samplingParams"}, entry, []string{"sampling"}) {
		return result(id, "fail", "instrument_mismatch")
	}
	pairs := [][2][]string{
		{{"auditor", "promptHashes", "system"}, {"auditor", "promptHashes", "system"}}, {{"auditor", "promptHashes", "assessmentTemplate"}, {"auditor", "promptHashes", "assessmentTemplate"}},
		{{"auditor", "validationHash"}, {"auditor", "validationHash"}}, {{"auditor", "completeness"}, {"auditor", "completeness"}},
		{{"heuristics", "engineVersion"}, {"heuristics", "engineVersion"}}, {{"heuristics", "sourceHash"}, {"heuristics", "sourceHash"}},
		{{"dialogue", "systemPromptHash"}, {"dialogue", "systemPromptHash"}},
		{{"dialogue", "conditions", "turnPromptHash"}, {"dialogue", "turnPromptHash"}}, {{"dialogue", "conditions", "tokenPolicy"}, {"dialogue", "tokenPolicy"}}, {{"dialogue", "conditions", "contextTurns"}, {"dialogue", "contextTurns"}},
	}
	for _, p := range pairs {
		if !cmpPaths(iv, p[0], fp, p[1]) {
			return result(id, "fail", "instrument_mismatch")
		}
	}
	if cv, ok := getPath(iv, "dialogue", "conditions"); ok {
		if conditions, yes := cv.(*Object); yes {
			without := clone(conditions).(*Object)
			deletePath(without, "conditionHash")
			computed := "sha256:" + shaBytes([]byte(jsStringify(without)))
			actual, aok := conditions.Get("conditionHash")
			if !aok || !deepEqual(actual, computed) {
				return result(id, "fail", "instrument_mismatch")
			}
		}
	}
	keys := []string{}
	sgv, sgok := getPath(iv, "dialogue", "conditions", "structuralGuidance")
	sg, sglist := sgv.([]any)
	all := sgok && sglist
	if all {
		for _, e := range sg {
			o, ok := e.(*Object)
			if !ok {
				all = false
				break
			}
			kv, ok := o.Get("key")
			k, yes := kv.(string)
			if !ok || !yes {
				all = false
				break
			}
			keys = append(keys, k)
		}
	}
	if !all {
		keys = []string{}
		if mv, ok := s.R.Get("metadata"); ok {
			if mo, yes := mv.(*Object); yes {
				if ml, ok := mo.Get("models"); ok {
					if a, yes := ml.([]any); yes {
						for _, m := range a {
							if mo, yes := m.(*Object); yes {
								if kv, ok := mo.Get("key"); ok {
									if k, yes := kv.(string); yes {
										keys = append(keys, k)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	modelsv, mok := getPath(iv, "dialogue", "models")
	models, mlist := modelsv.([]any)
	if !mlist {
		models = []any{}
	}
	if len(keys) == 0 || !mok || len(keys) != len(models) {
		return result(id, "fail", "instrument_mismatch")
	}
	for i, k := range keys {
		entry, ok := getPath(fp, "dialogue", "models", k)
		if !ok {
			return result(id, "fail", "instrument_mismatch")
		}
		for _, p := range []string{"modelId", "provider", "temperature", "requestProfile"} {
			if !cmpPaths(models[i], []string{p}, entry, []string{p}) {
				return result(id, "fail", "instrument_mismatch")
			}
		}
		var expected any
		var exists bool
		if sgok && sglist {
			for _, e := range sg {
				if o, yes := e.(*Object); yes {
					if kv, _ := o.Get("key"); kv == k {
						v, ok := o.Get("structuralGuidance")
						if ok && v != nil {
							expected = v
							exists = true
						}
						break
					}
				}
			}
		}
		actual, aok := getPath(entry, "structuralGuidance")
		if !aok || actual == nil {
			actual = nil
			aok = true
		}
		if !exists {
			expected = nil
		}
		if !aok || !deepEqual(expected, actual) {
			return result(id, "fail", "instrument_mismatch")
		}
	}
	if pk, ok := getPath(iv, "dialogue", "conditions", "preset", "key"); ok {
		if key, yes := pk.(string); yes {
			preset, pok := getPath(fp, "presets", key)
			if !pok {
				return result(id, "fail", "instrument_mismatch")
			}
			for _, p := range []string{"turns", "auditMinTurns", "auditInterval"} {
				if !cmpPaths(iv, []string{"dialogue", "conditions", "preset", p}, preset, []string{p}) {
					return result(id, "fail", "instrument_mismatch")
				}
			}
		}
	}
	if !cmpPaths(iv, []string{"narrator", "systemPromptHash"}, fp, []string{"narrator", "systemPromptHash"}) {
		return result(id, "fail", "instrument_mismatch")
	}
	if fa, ok := getPath(s.R, "diagnostics", "finalAudit"); ok {
		if _, yes := fa.(*Object); yes && !cmpPaths(fa, []string{"policy"}, fp, []string{"policies", "auditSchedule", "final"}) {
			return result(id, "fail", "instrument_mismatch")
		}
	}
	return pass(id)
}
func checkRun(s *bundleState) Check {
	id := "run"
	v, ok := s.R.Get("stopReason")
	str, yes := v.(string)
	if !ok || !yes || str == "" {
		return result(id, "fail", "stop_reason_absent")
	}
	rt, _ := s.L.Get("runType")
	if rt != "canonical" {
		return pass(id)
	}
	if str == "run_timeout" || str == "force_stopped" {
		return result(id, "fail", "canonical_abnormal_ending")
	}
	running, _ := getPath(s.R, "summary", "isRunning")
	progress, _ := getPath(s.R, "summary", "auditor", "auditInProgress")
	flight, _ := getPath(s.R, "summary", "narrator", "inFlight")
	f, fok := flight.(float64)
	if running != false || progress != false || !fok || f != 0 {
		return result(id, "fail", "canonical_unsettled")
	}
	return pass(id)
}
func modelProperty(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case float64:
		return jsNumber(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case nil:
		return "null"
	case []any:
		parts := make([]string, len(x))
		for i, item := range x {
			if item != nil {
				parts[i] = modelProperty(item)
			}
		}
		return strings.Join(parts, ",")
	default:
		return "[object Object]"
	}
}
func checkInvariants(s *bundleState) Check {
	id := "invariants"
	if s.Res != nil {
		_, _, ms, mc := resolutionOutcomes(s.Res.State)
		if ms != "" {
			return result(id, ms, mc)
		}
	}
	if !s.SRead {
		return result(id, "not_checked", "snapshot_absent")
	}
	fpv, _ := s.S.Get("fingerprints")
	fp, _ := fpv.(*Object)
	if v, ok := getPath(fp, "policies", "auditSchedule", "final"); ok && v == "terminal" {
		fa, ok := getPath(s.R, "diagnostics", "finalAudit")
		o, yes := fa.(*Object)
		if !ok || !yes {
			return result(id, "fail", "invariant_violated")
		}
		p, _ := o.Get("policy")
		ran, rok := o.Get("ran")
		_, b := ran.(bool)
		_, reason := o.Get("reason")
		if p != "terminal" || !rok || !b || !reason {
			return result(id, "fail", "invariant_violated")
		}
	}
	if rf, ok := getPath(s.R, "diagnostics", "requestFallbacks"); ok && rf != nil {
		tr, tok := s.R.Get("transcript")
		turns, yes := tr.([]any)
		rfo, robj := rf.(*Object)
		if !tok || !yes || !robj {
			return result(id, "fail", "invariant_violated")
		}
		counts := newObject()
		for _, t := range turns {
			o, yes := t.(*Object)
			if !yes {
				return result(id, "fail", "invariant_violated")
			}
			v, ok := o.Get("requestFallback")
			str, isString := v.(string)
			if !ok || v != nil && !isString {
				return result(id, "fail", "invariant_violated")
			}
			if isString && str != "" {
				if mk, ok := o.Get("modelKey"); ok && truthy(mk, true) {
					k := modelProperty(mk)
					n := float64(0)
					if old, yes := counts.Get(k); yes {
						n = old.(float64)
					}
					counts.Set(k, n+1)
				}
			}
		}
		if !deepEqual(rfo, counts) {
			return result(id, "fail", "invariant_violated")
		}
	}
	if v, ok := getPath(fp, "policies", "startOrder", "defaultOpenerPolicy"); ok && v != nil {
		op, ok := getPath(s.R, "metadata", "opener")
		o, yes := op.(*Object)
		if !ok || !yes {
			return result(id, "fail", "invariant_violated")
		}
		p, pok := o.Get("policy")
		str, s := p.(string)
		if !pok || !s || str == "" {
			return result(id, "fail", "invariant_violated")
		}
	}
	return pass(id)
}
