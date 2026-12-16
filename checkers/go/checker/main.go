// SPDX-License-Identifier: Apache-2.0
//
// A checker for the AEIIEA record contract 0.3.0, written from the contract's text
// (assurance/CONTRACT_SPEC_V0_3.md) and the conformance package alone. Go, standard library only.
//
// It answers the conformance runner's interface (INTERFACE.md): the last argument is the path of a case
// file, { "case", "kind", "inputs" }; one JSON object is printed on standard output, and the exit is 0.
//
// It can also be run by hand:
//
//	checker bundle <folder> [<map file>]
//
// which prints the same object and exits as §6.7 says: 0 pass, 1 fail, 2 partial, 3 unresolved, 64 for
// a refused argument or an unreadable map.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

func emit(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		fmt.Fprintln(os.Stderr, "cannot print the answer:", err)
		os.Exit(70)
	}
}

// loadMap reads the commit-to-snapshot map a caller gives (Annex A.3). info says which map was used.
func loadMap(path string) (*commitMap, map[string]any, string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, "the map cannot be read: " + err.Error()
	}
	m, why := readMap(data)
	if why != "" {
		return nil, nil, why
	}
	sum := sha256.Sum256(data)
	return m, map[string]any{"source": "given by the caller", "loaded": true, "sha256": "sha256:" + hex.EncodeToString(sum[:])}, ""
}

func bundleAnswer(target string, mapPath *string) *result {
	var cmap *commitMap
	var info any = map[string]any{"source": "none", "loaded": false}
	if mapPath != nil {
		m, i, why := loadMap(*mapPath)
		if why != "" {
			// An unreadable map is refused, as a refused argument is (§6.7); no check runs.
			return refused(target, why)
		}
		cmap, info = m, i
	}
	return checkBundle(target, cmap, info)
}

// filenameCase names a record as the historical helper of the session rule does (§4.2, "The historical
// helper, and the older kinds' prefix"; §8.3 step 7): <prefix>-<slug>-<idTail>-<time>.json, with the key
// of §4.1 and the day file of §5.2. The prefix is a registered kind's own, or, for a type no kind
// registers, the older kinds' prefix. A slug field that is not text is refused (f06).
//
// This is the helper alone, as §8.3 step 7 asks. A writer of contract 0.3.0 names only registered kinds
// and refuses more at admission (§5.4); none of that is the helper's.
func filenameCase(inputs *Value) any {
	refuse := func(why string) any { return map[string]any{"refused": true, "why": why} }
	at, sv, rt := get(inputs, "artifactType"), get(inputs, "schemaVersion"), get(inputs, "runType")
	sid, when := get(inputs, "sessionId"), get(inputs, "saveTime")
	if !isStr(sid) || !isStr(when) {
		return refuse("the name cannot be made: the sessionId or the time is not text")
	}
	k := kindOf(at)
	if nameRule(k, sv) == ruleSealed {
		return refuse("the sealed rule names a record from its own bytes and sealed time, which this case does not give")
	}
	// The slug field's value: the case gives it as `topic`. A kind whose row names no slug field has none.
	topic := get(inputs, "topic")
	if k != nil && k.SlugFrom == nil {
		topic = nil
	}
	slug, ok := slugFromValue(topic)
	if !ok {
		return refuse("slug_not_text: the slug field is neither text nor nothing")
	}
	name := historicalPrefix(at) + "-" + slug + "-" + idTail(sid.S) + "-" + stripTime(when.S) + ".json"
	out := map[string]any{"filename": name, "key": nil, "dayFile": nil, "rule": "the session rule, by the historical helper"}
	if k == nil {
		out["note"] = "no kind is registered for the type: the older kinds' prefix; a writer of contract 0.3.0 refuses it, kind_unknown"
	}
	// The key (§4.1) and the day file (§5.2) need the type as text.
	if isStr(at) && at.S != "" {
		if isStr(sv) && isStr(rt) {
			out["key"] = at.S + "/" + sv.S + "/" + rt.S + "/" + name
		}
		if len(when.S) >= 10 {
			out["dayFile"] = "manifest/" + at.S + "/" + when.S[:10] + ".jsonl"
		}
	}
	return out
}

func main() {
	args := os.Args[1:]
	if len(args) >= 2 && args[0] == "bundle" {
		var mp *string
		if len(args) >= 3 {
			mp = &args[2]
		}
		res := bundleAnswer(args[1], mp)
		emit(res)
		switch res.Verdict {
		case "pass":
			os.Exit(0)
		case "fail":
			os.Exit(1)
		case "partial":
			os.Exit(2)
		case "unresolved":
			os.Exit(3)
		}
		os.Exit(64)
	}
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: checker <case.json>   |   checker bundle <folder> [<map file>]")
		os.Exit(64)
	}
	data, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "the case file cannot be read:", err)
		os.Exit(66)
	}
	c, why := readObject(data, true)
	if why != "" {
		fmt.Fprintln(os.Stderr, "the case file is unreadable:", why)
		os.Exit(65)
	}
	kind, inputs := get(c, "kind"), get(c, "inputs")
	if !isStr(kind) || !isObj(inputs) {
		fmt.Fprintln(os.Stderr, "the case file has no kind or no inputs")
		os.Exit(65)
	}
	switch kind.S {
	case "bundle":
		folder := get(inputs, "bundle")
		if !isStr(folder) {
			fmt.Fprintln(os.Stderr, "the case names no bundle")
			os.Exit(65)
		}
		var mp *string
		if m := get(inputs, "map"); isStr(m) {
			mp = &m.S
		}
		emit(bundleAnswer(folder.S, mp))
	case "refusal":
		target := get(inputs, "target")
		if !isStr(target) {
			fmt.Fprintln(os.Stderr, "the case names no target")
			os.Exit(65)
		}
		emit(bundleAnswer(target.S, nil))
	case "coverage":
		res, err := coverageCase(inputs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "the coverage case cannot be run:", err)
			os.Exit(66)
		}
		emit(res)
	case "witness":
		res, err := witnessCase(inputs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "the witness case cannot be run:", err)
			os.Exit(66)
		}
		emit(res)
	case "filename":
		emit(filenameCase(inputs))
	default:
		emit(map[string]any{"notRun": "a kind this checker does not know: " + kind.S})
	}
}
