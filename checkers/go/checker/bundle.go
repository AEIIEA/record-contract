// SPDX-License-Identifier: Apache-2.0
//
// §6: the bundle, its nine core checks, the `profile` check, and the verdict.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

var reURL = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)
var reRecordFile = regexp.MustCompile(`^record/[^/]+$`)
var reIndexFile = regexp.MustCompile(`^index/[^/]+\.line\.jsonl$`)
var reLinkedFile = regexp.MustCompile(`^linked/[0-9a-f]{64}$`)

var coreCapabilities = []string{"contentCommitment", "publisherSignature", "trustedTimestamp", "externalWitness", "custodyIntegrity"}
var profileCapabilities = []string{"instrumentMatch"}

func oneOf(s string, list ...string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// result is what this checker prints for a bundle. Only verdict and checks are compared (§6.7).
type result struct {
	Verifier       map[string]string `json:"verifier"`
	Bundle         string            `json:"bundle"`
	Verdict        string            `json:"verdict"`
	Profile        any               `json:"profile"`
	ProfileMissing bool              `json:"profileMissing"`
	Map            any               `json:"map"`
	Contract       any               `json:"contract"`
	History        any               `json:"history"`
	Checks         []check           `json:"checks"`
	Refused        string            `json:"refused,omitempty"`
}

var verifierID = map[string]string{"name": "aeiiea-cleanroom-go", "version": "0.1.0", "contract": "0.3.0"}

// refused is the answer to input that is not a folder: no checks, and its own history entry (§6.2, §6.7).
func refused(target, why string) *result {
	return &result{
		Verifier: verifierID, Bundle: filepath.Base(target), Verdict: "refused", Checks: []check{}, Refused: why,
		History: map[string]any{"stated": nil, "ran": nil, "made": "not_established", "sentence": "No rules were reached: the input was refused before anything was read."},
	}
}

// readFolder reads every regular file under a folder, by its path relative to the folder with '/' as
// the separator. It descends into folders and ignores everything else, such as symbolic links.
func readFolder(root string) (map[string][]byte, error) {
	files := map[string][]byte{}
	var walk func(dir, rel string) error
	walk = func(dir, rel string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range entries {
			t := e.Type()
			switch {
			case t.IsDir():
				if err := walk(filepath.Join(dir, e.Name()), rel+e.Name()+"/"); err != nil {
					return err
				}
			case t.IsRegular():
				b, err := os.ReadFile(filepath.Join(dir, e.Name()))
				if err != nil {
					return err
				}
				files[rel+e.Name()] = b
			}
		}
		return nil
	}
	if err := walk(root, ""); err != nil {
		return nil, err
	}
	return files, nil
}

// readLine reads an index line as check 3 reads it (§6.4, the inputs): decode as UTF-8, strictly; remove
// one final LF if present; refuse it if nothing but whitespace is left, or if another LF remains; read it
// strictly as a JSON object.
func readLine(data []byte) (*Value, string) {
	if !utf8.Valid(data) {
		return nil, whyNotUTF8
	}
	if n := len(data); n > 0 && data[n-1] == '\n' {
		data = data[:n-1]
	}
	if strings.TrimSpace(string(data)) == "" {
		return nil, "nothing but whitespace"
	}
	if strings.IndexByte(string(data), '\n') >= 0 {
		return nil, "more than one line"
	}
	return readObject(data, true)
}

// sumEntry is one line of a checksum list.
type sumEntry struct {
	hex  string
	path string
}

// parseChecksums reads checksums.sha256 strictly, as the writer writes it (§6.2).
func parseChecksums(data []byte) ([]sumEntry, string) {
	if !utf8.Valid(data) {
		return nil, "its bytes are not valid UTF-8"
	}
	if len(data) == 0 {
		return nil, "it is empty"
	}
	if data[len(data)-1] != '\n' {
		return nil, "it does not end with LF"
	}
	var out []sumEntry
	for i, piece := range strings.Split(string(data[:len(data)-1]), "\n") {
		// ^([0-9a-f]{64}) [ *](.+)$, with ECMAScript's '.': anything but LF, CR, U+2028 and U+2029.
		if len(piece) < 67 || !reHex64.MatchString(piece[:64]) || piece[64] != ' ' || (piece[65] != ' ' && piece[65] != '*') {
			return nil, fmt.Sprintf("line %d is not of the form", i+1)
		}
		path := piece[66:]
		if strings.ContainsAny(path, "\r  ") {
			return nil, fmt.Sprintf("line %d is not of the form", i+1)
		}
		if len(out) > 0 {
			switch c := compareUTF16(path, out[len(out)-1].path); {
			case c == 0:
				return nil, fmt.Sprintf("line %d names a path twice", i+1)
			case c < 0:
				return nil, fmt.Sprintf("line %d is not sorted", i+1)
			}
		}
		out = append(out, sumEntry{piece[:64], path})
	}
	return out, ""
}

// bundle holds a folder's files and the inputs prepared before the first check (§6.4).
type bundle struct {
	files map[string][]byte
	paths []string // every carried path, sorted
	cmap  *commitMap

	B    *Value
	Bwhy string

	recFiles []string
	recName  string // the carried record file's name, when there is exactly one
	recBytes []byte
	R        *Value
	Rwhy     string

	idxFiles []string
	L        *Value
	Lwhy     string

	C *Value

	K              *kindRow
	P              bool // the debate's profile is selected
	byDesign       bool
	profileMissing bool

	snapCarried bool
	S           *Value
	res         *resolution

	commitment check // check 3's result, which check 9 reads
}

func prepare(files map[string][]byte, cmap *commitMap) *bundle {
	b := &bundle{files: files, cmap: cmap}
	for p := range files {
		b.paths = append(b.paths, p)
		if reRecordFile.MatchString(p) {
			b.recFiles = append(b.recFiles, p)
		}
		if reIndexFile.MatchString(p) {
			b.idxFiles = append(b.idxFiles, p)
		}
	}
	sort.Strings(b.paths)
	sort.Strings(b.recFiles)
	sort.Strings(b.idxFiles)

	data, present := files["bundle.json"]
	b.B, b.Bwhy = readObject(data, present)

	switch len(b.recFiles) {
	case 1:
		b.recName = strings.TrimPrefix(b.recFiles[0], "record/")
		b.recBytes = files[b.recFiles[0]]
		b.R, b.Rwhy = readObject(b.recBytes, true)
	case 0:
		b.Rwhy = "no record file"
	default:
		b.Rwhy = "more than one record file"
	}

	switch len(b.idxFiles) {
	case 1:
		b.L, b.Lwhy = readLine(files[b.idxFiles[0]])
	case 0:
		b.Lwhy = "no index file"
	default:
		b.Lwhy = "more than one index file"
	}

	data, present = files["provenance/custody.json"]
	b.C, _ = readObject(data, present)

	if b.R != nil {
		b.K = kindOf(b.R.M["artifactType"])
		// The profile is selected from R.artifactType, and only from this checker's own registry, which
		// holds a kind's profile only where the checker implements exactly that profile at exactly the
		// version the kind's row names (§6.5).
		b.P = b.K != nil && b.K.Profile == profileName && b.K.ProfileVersion == profileVersion
		b.byDesign = !b.P && b.K != nil && b.K.Profile == ""
		b.profileMissing = !b.P && !b.byDesign
	}

	if b.P {
		snap, carried := files["instrument/snapshot.json"]
		b.snapCarried = carried
		readable := false
		hex := ""
		if carried {
			hex = sha256Hex(snap)
			var why string
			b.S, why = readObject(snap, true)
			readable = why == ""
		}
		b.res = resolve(b.R, cmap, carried, hex, readable)
	}
	return b
}

// run makes every check, in order, and the verdict.
func (b *bundle) run() []check {
	guard := func(id string, f func() check) (c check) {
		defer func() {
			if r := recover(); r != nil {
				c = check{ID: id, Status: "fail", Code: "check_threw", Reason: fmt.Sprint(r)}
			}
		}()
		c = f()
		c.ID = id
		return c
	}
	var out []check
	out = append(out, guard("bundle-integrity", b.integrity))
	out = append(out, guard("record-bytes", b.recordBytes))
	b.commitment = guard("commitment", b.commit)
	out = append(out, b.commitment)
	out = append(out, guard("identity", b.identity))
	out = append(out, guard("key", b.key))
	out = append(out, guard("projection-consistency", b.projection))
	out = append(out, guard("schema", b.schema))
	out = append(out, guard("references", b.references))
	out = append(out, guard("claims", b.claims))

	// The `profile` check, and then the selected profile's own checks. A record that is unreadable gets
	// no `profile` check and no profile.
	switch {
	case b.profileMissing:
		out = append(out, check{ID: "profile", Status: "not_checked", Code: "profile_missing", Reason: "this checker holds no profile for the record's type"})
	case b.byDesign:
		out = append(out, check{ID: "profile", Status: "pass", Code: "core_by_design", Reason: "the kind is checked by the core alone, by design"})
	}
	if b.P {
		pi := &profileInputs{R: b.R, L: b.L, S: b.S, res: b.res, map_: b.cmap}
		out = append(out, guard("source", pi.source))
		out = append(out, guard("instrument", pi.instrument))
		out = append(out, guard("run", func() check { return runCheck(b.R, b.L) }))
		out = append(out, guard("invariants", pi.invariants))
	}
	return out
}

// ---------------------------------------------------------------------------------------------------
// Check 1, bundle-integrity
// ---------------------------------------------------------------------------------------------------

func (b *bundle) integrity() check {
	if len(b.files) == 0 {
		return fail("folder_empty", "the folder holds no files")
	}
	// 1. The files the profile requires: the debate profile 0.2.0 requires none.
	// 2. bundle.json and its format.
	if b.B == nil {
		return fail("bundle_json_unreadable", "bundle.json is unreadable: "+b.Bwhy)
	}
	bv := get(b.B, "bundleVersion")
	if !isStr(bv) || !oneOf(bv.S, "0.1", "0.2", "0.3") {
		return fail("bundle_version_unknown", "bundle.json's bundleVersion is not one this checker knows")
	}
	// 3. The checksum list, and each entry in its order.
	data, present := b.files["checksums.sha256"]
	if !present {
		return fail("checksums_unreadable", "checksums.sha256 is absent")
	}
	entries, why := parseChecksums(data)
	if why != "" {
		return fail("checksums_unreadable", "checksums.sha256 is malformed: "+why)
	}
	named := map[string]bool{}
	for _, e := range entries {
		if e.path == "checksums.sha256" {
			return fail("checksums_unreadable", "checksums.sha256 names itself")
		}
		file, ok := b.files[e.path]
		if !ok {
			return fail("checksums_mismatch", "the list names a file that is absent: "+e.path)
		}
		if sha256Hex(file) != e.hex {
			return fail("checksums_mismatch", "a file's SHA-256 differs from the list's: "+e.path)
		}
		named[e.path] = true
	}
	// 4. Each carried file the list does not name. A file whose name is not valid UTF-8 is a file the
	// list cannot name, since the list itself is read strictly (§6.2, 22 Nov).
	for _, p := range b.paths {
		if p != "checksums.sha256" && !named[p] {
			if !utf8.ValidString(p) {
				return fail("checksums_mismatch", "a carried file's name is not valid UTF-8, so the list cannot name it")
			}
			return fail("checksums_mismatch", "a carried file is not named by the list: "+p)
		}
	}
	return pass("every carried file is the one the checksum list names")
}

// ---------------------------------------------------------------------------------------------------
// Check 2, record-bytes
// ---------------------------------------------------------------------------------------------------

func (b *bundle) recordBytes() check {
	switch {
	case len(b.recFiles) == 0:
		return fail("record_file_missing", "no file under record/")
	case len(b.recFiles) > 1:
		return fail("record_file_ambiguous", "more than one file under record/")
	}
	if b.B != nil {
		n := get(b.B, "record", "bytes")
		if !isNum(n) || n.N != float64(len(b.recBytes)) {
			return fail("record_size_mismatch", "bundle.json's record.bytes is not the record file's length")
		}
	}
	return pass("exactly one record file, of the size bundle.json says")
}

// ---------------------------------------------------------------------------------------------------
// Check 3, commitment
// ---------------------------------------------------------------------------------------------------

func (b *bundle) commit() check {
	if len(b.recFiles) != 1 {
		return notChecked("inputs_unavailable", "there is not exactly one record file")
	}
	switch {
	case len(b.idxFiles) == 0:
		return fail("index_line_missing", "no index line file")
	case len(b.idxFiles) > 1:
		return fail("index_line_ambiguous", "more than one index line file")
	}
	if b.L == nil {
		return fail("index_line_unparseable", "the index line is unreadable: "+b.Lwhy)
	}
	// The line is misfiled (G7): when its timestamp names a real day, the index file is that day's.
	if ts := b.L.M["timestamp"]; namesRealDay(ts) {
		if b.idxFiles[0] != "index/"+ts.S[:10]+".line.jsonl" {
			return fail("index_line_misfiled", "the index line is not filed under its own day")
		}
	}
	if !isStrEq(b.L.M["sha256"], "sha256:"+sha256Hex(b.recBytes)) {
		return fail("commitment_mismatch", "the record's bytes do not have the fingerprint its line seals")
	}
	return pass("the record's bytes have the fingerprint its index line seals")
}

// ---------------------------------------------------------------------------------------------------
// Check 4, identity
// ---------------------------------------------------------------------------------------------------

var identityFields = []string{"artifactType", "schemaVersion", "sessionId", "source", "origin", "intent", "createdBy"}

func (b *bundle) identity() check {
	if b.R == nil || b.L == nil {
		return notChecked("inputs_unavailable", "the record or its line is unreadable")
	}
	for _, f := range identityFields {
		rv := b.R.M[f]
		if !isStr(rv) || rv.S == "" {
			return fail("identity_mismatch", "the record's "+f+" is absent, empty or not a string")
		}
		if !deepEqual(rv, b.L.M[f]) {
			return fail("identity_mismatch", "the record and its line differ on "+f)
		}
	}
	return pass("the record and its line agree on the seven identity fields")
}

// ---------------------------------------------------------------------------------------------------
// Check 5, key
// ---------------------------------------------------------------------------------------------------

func (b *bundle) key() check {
	if b.R == nil || b.L == nil || len(b.recFiles) != 1 {
		return notChecked("inputs_unavailable", "the record or its line is unreadable")
	}
	prefix := ""
	if kp := get(b.C, "keyPrefix"); isStr(kp) {
		prefix = kp.S
	}
	at, sv, rt := b.R.M["artifactType"], b.R.M["schemaVersion"], b.L.M["runType"]
	if !isStr(at) || !isStr(sv) || !isStr(rt) {
		return fail("key_mismatch", "the key cannot be reconstructed: a part of it is not text")
	}
	want := prefix + at.S + "/" + sv.S + "/" + rt.S + "/" + b.recName
	if !isStrEq(b.L.M["key"], want) {
		return fail("key_mismatch", "the line's key is not the key the archive's rules give")
	}
	// By the record's own rule (§4.2).
	if nameRule(b.K, sv) == ruleSealed {
		name, ok := sealedName(b.K, b.R, b.recBytes)
		if !ok {
			return fail("key_mismatch", "the sealed name cannot be made: the sealed time is not a real instant in exact form, or the slug field is not text")
		}
		if name != b.recName {
			return fail("key_mismatch", "the carried filename is not the name the record's own bytes give")
		}
	}
	return pass("the line names the record by the name the archive's rules give it")
}

// ---------------------------------------------------------------------------------------------------
// Check 6, projection-consistency
// ---------------------------------------------------------------------------------------------------

// derive makes the object of §6.3 from the carried files, by the frozen projection of one format.
func (b *bundle) derive(format string) *Value {
	R, L := b.R, b.L
	sealOK := isStr(L.M["sha256"]) && reSeal.MatchString(L.M["sha256"].S)

	assurance := vObj(
		"contentCommitment", vBool(sealOK),
		"publisherSignature", vBool(false),
		"trustedTimestamp", vBool(false),
		"externalWitness", vBool(false),
		"custodyIntegrity", vBool(false),
	)
	repository := vNull()
	if r := get(b.C, "repository"); isStr(r) {
		repository = r
	}
	commit := vNull()
	instrument := vNull()
	verification := vObj("procedure", vStr("VERIFY.md"))

	snapshot := b.files["instrument/snapshot.json"]
	_, snapCarried := b.files["instrument/snapshot.json"]
	note := func(s *Value) *Value {
		if n := get(s, "note"); isStr(n) {
			return n
		}
		return vNull()
	}

	if format == "0.1" {
		// The 0.1 projection reads the derivation frozen with format 0.1, never the profile that runs
		// (Annex A.7).
		if isStrEq(R.M["artifactType"], "symposium_session") {
			var S *Value
			if snapCarried {
				S, _ = readObject(snapshot, true)
			}
			assurance.set("instrumentMatch", vBool(truthy(get(S, "fingerprints")) && truthy(R.M["instrumentVersion"])))
			commit = locateCommit(R)
			instrument = vObj("file", vStr("instrument/snapshot.json"), "note", note(S))
			verification.set("profile", vStr(profileName))
			verification.set("profileVersion", vStr("0.1.0"))
		} else {
			verification.set("profile", vNull())
			verification.set("profileVersion", vNull())
		}
	} else {
		verdict, codes := "pass", []string{}
		switch {
		case b.P:
			res := b.res
			assurance.set("instrumentMatch", vBool(res.State == "present" && b.S != nil && truthy(get(b.S, "fingerprints")) && truthy(R.M["instrumentVersion"])))
			commit = locateCommit(R)
			file := vNull()
			if b.S != nil {
				file = vStr("instrument/snapshot.json")
			}
			instrument = vObj("resolution", vStr(res.State), "snapshot", res.Expected, "file", file, "note", note(b.S))
			verification.set("profile", vStr(profileName))
			verification.set("profileVersion", vStr(profileVersion))
			verdict, codes = expectedVerdict(res)
		case b.byDesign:
			verification.set("profile", vNull())
			verification.set("profileVersion", vNull())
		default:
			verification.set("profile", vNull())
			verification.set("profileVersion", vNull())
			verdict, codes = "partial", []string{"profile_missing"}
		}
		verification.set("verdict", vStr(verdict))
		cl := vArr()
		cl.A = []*Value{}
		for _, c := range codes {
			cl.A = append(cl.A, vStr(c))
		}
		verification.set("codes", cl)
	}

	// The record's links as a list (§6.3, 22 Nov): in 0.3, R.relations when it is a list, in its order;
	// [] where the record has none. A relations that is not a list, null included, also derives [], and
	// check 8 fails it.
	relations := vArr()
	relations.A = []*Value{}
	if rel := R.M["relations"]; format == "0.3" && isArr(rel) {
		relations = rel
	}
	disclosure := vStr("public")
	if ap := R.M["accessPolicy"]; isStr(ap) {
		disclosure = ap
	}

	return vObj(
		"bundleVersion", vStr(format),
		"record", vObj(
			"id", orNull(R.M["sessionId"]),
			"artifactType", orNull(R.M["artifactType"]),
			"schemaVersion", orNull(R.M["schemaVersion"]),
			"source", orNull(R.M["source"]),
			"origin", orNull(R.M["origin"]),
			"intent", orNull(R.M["intent"]),
			"createdBy", orNull(R.M["createdBy"]),
			"runType", orNull(L.M["runType"]),
			"key", orNull(L.M["key"]),
			"file", vStr("record/"+b.recName),
			"bytes", vNum(float64(len(b.recBytes))),
		),
		"commitment", vObj(
			"algorithm", vStr("sha256"),
			"value", orNull(L.M["sha256"]),
			"over", vStr("the exact bytes of record.file"),
			"carriedIn", vStr("index/"+L.M["timestamp"].S[:10]+".line.jsonl"),
		),
		"assurance", assurance,
		"provenance", vObj(
			"producer", vObj("source", orNull(R.M["source"]), "createdBy", orNull(R.M["createdBy"])),
			"code", vObj("repository", repository, "commit", commit, "carried", vBool(false)),
			"instrument", instrument,
			"custody", vObj("file", vStr("provenance/custody.json")),
		),
		"relations", relations,
		"disclosure", disclosure,
		"verification", verification,
	)
}

func (b *bundle) projection() check {
	if b.B == nil || len(b.recFiles) != 1 || b.L == nil {
		return notChecked("inputs_unavailable", "bundle.json, the record file or the index line is unavailable")
	}
	// 2. The generator's metadata.
	if !validGeneratedAt(b.B.M["generatedAt"]) {
		return fail("generator_metadata_invalid", "generatedAt is not a date-time naming a real day and time, with an offset")
	}
	gb := b.B.M["generatedBy"]
	if !isObj(gb) {
		return fail("generator_metadata_invalid", "generatedBy is absent or not an object")
	}
	for _, k := range gb.Keys {
		if !oneOf(k, "tool", "toolVersion", "codeCommit") {
			return fail("generator_metadata_invalid", "generatedBy has a member it may not hold: "+k)
		}
	}
	// 3. The format.
	bv := b.B.M["bundleVersion"]
	if !isStr(bv) || !oneOf(bv.S, "0.1", "0.2", "0.3") {
		return notChecked("inputs_unavailable", "bundleVersion is unknown; check 1 names it")
	}
	format := bv.S
	// 4. Derive.
	if b.R == nil {
		return fail("kernel_underivable", "the record is unreadable: "+b.Rwhy)
	}
	if !namesRealDay(b.L.M["timestamp"]) {
		return fail("kernel_underivable", "the line's timestamp does not name a real day")
	}
	derived := b.derive(format)

	// What is not derived is left out of the comparison (§6.3).
	stated := b.B.clone()
	stated.del("generatedAt")
	stated.del("generatedBy")
	if v := stated.M["verification"]; isObj(v) {
		v.del("verifier")
	}
	if format == "0.3" {
		stated.del("notCarried")
	}

	// 5. Members resting on a resolution this checker cannot make (G27, removed at 0.3.0).
	if b.P && (format == "0.2" || format == "0.3") && b.res.State == "not-covered" &&
		!isStrEq(get(b.B, "provenance", "instrument", "resolution"), "not-covered") {
		for _, side := range []*Value{stated, derived} {
			if a := side.M["assurance"]; isObj(a) {
				for _, c := range profileCapabilities {
					a.del(c)
				}
			}
			if p := side.M["provenance"]; isObj(p) {
				p.del("instrument")
			}
			if v := side.M["verification"]; isObj(v) {
				v.del("verdict")
				v.del("codes")
			}
		}
		// Step 7 would try the derivations the profile was released with for the bundle's own format,
		// over the same members. While the profile is 0.2.0 none applies: for format 0.2 the one held
		// frozen is 0.2.0's own, the running version; 0.1.0's is for format 0.1; and 0.2.0's derivation
		// for format 0.3 is frozen only with the profile's next version (G35).
		if d := firstDifference("", stated, derived); d != "" {
			return fail("projection_mismatch", "bundle.json differs from its derivation at "+d)
		}
		return notChecked("resolution_not_covered", "this checker's map does not cover the record's commit: the members resting on the resolution were left out and not read, and every other member agrees")
	}

	// 6 to 9. Compare. No held derivation applies while the running profile is 0.2.0 (step 7; G35).
	if d := firstDifference("", stated, derived); d != "" {
		return fail("projection_mismatch", "bundle.json differs from its derivation at "+d)
	}
	return pass("bundle.json says only what the carried files say")
}

// ---------------------------------------------------------------------------------------------------
// Check 7, schema
// ---------------------------------------------------------------------------------------------------

func (b *bundle) schema() check {
	if b.R == nil || b.L == nil {
		return notChecked("inputs_unavailable", "the record or its line is unreadable")
	}
	// 1. The schemas that apply.
	envFP, lineFP := fpEnvelopeCore, fpLineCore
	if b.K != nil {
		var pair *schemaPair
		if sv := b.R.M["schemaVersion"]; isStr(sv) {
			pair = b.K.pair(sv.S)
		}
		if pair == nil {
			return fail("schema_version_unlisted", "the record's schemaVersion is not one its kind lists")
		}
		envFP, lineFP = pair.Envelope, pair.Line
	}
	env, err := publishedSchema(envFP)
	if err != nil {
		panic(err)
	}
	line, err := publishedSchema(lineFP)
	if err != nil {
		panic(err)
	}
	// 2. The carried copies are the published bytes.
	for _, c := range []struct {
		path string
		pub  *published
	}{{"schemas/envelope.schema.json", env}, {"schemas/index-line.schema.json", line}} {
		carried, ok := b.files[c.path]
		if !ok {
			return fail("schema_copy_differs", "the carried copy is absent: "+c.path)
		}
		if string(carried) != string(c.pub.bytes) {
			why := "the carried copy is not the published bytes: " + c.path
			if t := publishedTitle(carried); t != "" {
				why += " (it is another published schema: " + t + ")"
			}
			return fail("schema_copy_differs", why)
		}
	}
	// 3. The record against the envelope, then the line against the index-line schema.
	errs, err := validate(env.schema, b.R, "record")
	if err != nil {
		panic(err)
	}
	if len(errs) > 0 {
		return fail("schema_rejected", errs[0])
	}
	errs, err = validate(line.schema, b.L, "line")
	if err != nil {
		panic(err)
	}
	if len(errs) > 0 {
		return fail("schema_rejected", errs[0])
	}
	return pass("the record and its line have the shape their kind's schemas give")
}

// ---------------------------------------------------------------------------------------------------
// Check 8, references
// ---------------------------------------------------------------------------------------------------

// exactly says whether a value is an object with exactly the given own members and nothing else.
func exactly(v *Value, names ...string) bool {
	if !isObj(v) || len(v.M) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := v.M[n]; !ok {
			return false
		}
	}
	return true
}

func (b *bundle) references() check {
	if b.B == nil {
		return notChecked("inputs_unavailable", "bundle.json is unreadable")
	}
	// 1. The commit bundle.json names.
	bc := get(b.B, "provenance", "code", "commit")
	if !commitRuleHolds(bc) {
		return fail("commit_malformed", "bundle.json's provenance.code.commit is neither null nor 40 lowercase hex")
	}
	// 2. The record's commit.
	if b.P && b.R != nil {
		if !commitRuleHolds(statedCommit(b.R)) {
			return fail("commit_malformed", "the record's commit is neither null nor 40 lowercase hex")
		}
		if !deepEqual(locateCommit(b.R), bc) {
			return fail("commit_mismatch", "bundle.json does not name the record's commit")
		}
	}
	// 3. The links' shape.
	var links []*Value
	if b.R != nil {
		if rel, has := b.R.M["relations"]; has && !(isArr(rel) && len(rel.A) == 0) {
			if !isArr(rel) {
				return fail("relations_malformed", "the record's relations is not a list")
			}
			links = rel.A
		}
	}
	type link struct {
		typ, sha string
		checked  bool
		stated   string
	}
	var parsed []*link
	seen := map[string]bool{}
	targets := map[string]bool{}
	for i, l := range links {
		if !exactly(l, "type", "target") {
			return fail("relations_malformed", fmt.Sprintf("link %d is not an object with exactly type and target", i+1))
		}
		t := l.M["type"]
		if !isStr(t) || !oneOf(t.S, "derivedFrom", "partOf") {
			return fail("relations_malformed", fmt.Sprintf("link %d's type is neither derivedFrom nor partOf", i+1))
		}
		tg := l.M["target"]
		if !exactly(tg, "sha256") || !isStr(tg.M["sha256"]) || !reSeal.MatchString(tg.M["sha256"].S) {
			return fail("relations_malformed", fmt.Sprintf("link %d's target is not an object with exactly sha256, a fingerprint", i+1))
		}
		sha := tg.M["sha256"].S
		if seen[t.S+" "+sha] {
			return fail("relations_malformed", fmt.Sprintf("link %d repeats a pair of type and target", i+1))
		}
		seen[t.S+" "+sha] = true
		targets[sha] = true
		parsed = append(parsed, &link{typ: t.S, sha: sha})
	}
	// 4. The contract.
	if len(parsed) > 0 && !contractAtOrAfter030(b.R.M["contractVersion"]) {
		return fail("relations_need_newer_contract", "a record carrying a link must declare a contract version at or after 0.3.0")
	}
	// 5. The format.
	var linked []string
	for _, p := range b.paths {
		if strings.HasPrefix(p, "linked/") {
			linked = append(linked, p)
		}
	}
	carried := map[string]bool{}
	if !isStrEq(b.B.M["bundleVersion"], "0.3") {
		if len(parsed) > 0 {
			return fail("relations_need_newer_format", "a record with links is bundled in format 0.3")
		}
		if len(linked) > 0 {
			return fail("linked_unnamed", "a file is carried under linked/ in a format that has none")
		}
	} else {
		// 6. Format 0.3 holds a record with links.
		if len(parsed) == 0 {
			return fail("relations_absent", "a format 0.3 bundle's record carries no links")
		}
		// 7. The carried targets.
		for _, p := range linked {
			if !reLinkedFile.MatchString(p) {
				return fail("linked_unnamed", "a carried file under linked/ is not named by 64 lowercase hex: "+p)
			}
			if !targets["sha256:"+strings.TrimPrefix(p, "linked/")] {
				return fail("linked_unnamed", "a carried file under linked/ is the target of no link: "+p)
			}
			carried["sha256:"+strings.TrimPrefix(p, "linked/")] = true
		}
		// 8. The statement of what is not carried.
		statements := map[string]string{}
		if nc, has := b.B.M["notCarried"]; has {
			if !isArr(nc) {
				return fail("not_carried_malformed", "notCarried is not a list")
			}
			for i, e := range nc.A {
				bad := func(why string) check {
					return fail("not_carried_malformed", fmt.Sprintf("notCarried entry %d %s", i+1, why))
				}
				if !exactly(e, "target", "reason") {
					return bad("is not an object with exactly target and reason")
				}
				tg := e.M["target"]
				if !exactly(tg, "sha256") || !isStr(tg.M["sha256"]) {
					return bad("has a target that is not an object with exactly sha256, a string")
				}
				reason := e.M["reason"]
				if !isStr(reason) || !oneOf(reason.S, "not_servable", "too_large") {
					return bad("has a reason that is neither not_servable nor too_large")
				}
				sha := tg.M["sha256"].S
				if !reSeal.MatchString(sha) || !targets[sha] {
					return bad("names a target no link names")
				}
				if carried[sha] {
					return bad("states a target the bundle carries")
				}
				if _, already := statements[sha]; already {
					return bad("states a target already stated")
				}
				statements[sha] = reason.S
			}
		}
		// 9. Each link, in the record's order.
		for i, l := range parsed {
			if carried[l.sha] {
				if "sha256:"+sha256Hex(b.files["linked/"+strings.TrimPrefix(l.sha, "sha256:")]) != l.sha {
					return fail("relation_target_mismatch", fmt.Sprintf("link %d's carried target does not hash to its name", i+1))
				}
				l.checked = true
			} else {
				l.stated = statements[l.sha]
			}
		}
	}
	// 10. Then, with no failure.
	detail := []map[string]any{}
	anyNotChecked := false
	for _, l := range parsed {
		d := map[string]any{"type": l.typ, "target": l.sha, "checked": l.checked}
		if !l.checked {
			anyNotChecked = true
			if l.stated != "" {
				d["statement"] = "the bundle maker states, unchecked: " + l.stated
			} else {
				d["statement"] = "not checked, with no reason stated"
			}
		}
		detail = append(detail, d)
	}
	out := pass("the commit is well formed and every link was checked against the bytes carried")
	if b.R != nil {
		if cv, declared := b.R.M["contractVersion"]; declared && !contractKnown(cv) {
			out = notChecked("contract_unknown", "the record declares a contract version this checker does not know")
		} else if anyNotChecked {
			out = notChecked("link_not_carried", "a link's target is not carried, so that link is not checked")
		}
	}
	if len(detail) > 0 {
		out.Detail = map[string]any{"links": detail}
	}
	return out
}

// ---------------------------------------------------------------------------------------------------
// Check 9, claims
// ---------------------------------------------------------------------------------------------------

func (b *bundle) claims() check {
	if b.B == nil {
		return notChecked("inputs_unavailable", "bundle.json is unreadable")
	}
	a := b.B.M["assurance"]
	if !isObj(a) {
		return fail("assurance_flags_absent", "bundle.json's assurance is absent or not an object")
	}
	// 1. Each core capability that is not a member.
	for _, c := range coreCapabilities {
		if _, has := a.M[c]; !has {
			return fail("assurance_flags_malformed", "assurance lacks the core capability "+c)
		}
	}
	// 2. Each member, in ECMAScript's own-key order.
	for _, name := range ownKeyOrder(a.Keys) {
		v := a.M[name]
		isCore := oneOf(name, coreCapabilities...)
		isProfile := b.P && oneOf(name, profileCapabilities...)
		switch {
		case !isBool(v):
			return fail("assurance_flags_malformed", "assurance."+name+" is not a boolean")
		case name == "contentCommitment" && v.B && b.commitment.Status != "pass":
			return fail("claim_unsupported", "contentCommitment is claimed while the commitment check did not pass")
		case isCore && name != "contentCommitment" && v.B:
			return fail("claim_unsupported", name+" is claimed, and no material for it is carried in this version")
		case !isCore && !isProfile:
			return fail("claim_unsupported", "assurance."+name+" is no capability this checker knows, whatever its value")
		}
	}
	return pass("bundle.json claims no assurance the folder cannot back")
}

// ---------------------------------------------------------------------------------------------------
// The whole of it
// ---------------------------------------------------------------------------------------------------

// checkBundle checks the bundle in a folder with a map, or with none.
func checkBundle(target string, cmap *commitMap, mapInfo any) *result {
	// Before reading anything: a URL, a path that does not exist, and a path that is not a folder are
	// refused (§6.2).
	if reURL.MatchString(target) {
		return refused(target, "a URL is refused: a bundle is checked offline, from a folder")
	}
	st, err := os.Stat(target)
	if err != nil {
		return refused(target, "the path does not exist")
	}
	if !st.IsDir() {
		return refused(target, "the path is not a folder")
	}
	files, err := readFolder(target)
	if err != nil {
		return refused(target, "the folder cannot be read: "+err.Error())
	}
	b := prepare(files, cmap)
	checks := b.run()
	statuses := make([]string, len(checks))
	for i, c := range checks {
		statuses[i] = c.Status
	}
	res := &result{
		Verifier: verifierID, Bundle: filepath.Base(target), Verdict: verdictOf(statuses), Checks: checks,
		ProfileMissing: b.profileMissing, Map: mapInfo,
	}
	var ran any
	if b.P {
		ran = map[string]string{"name": profileName, "version": profileVersion}
	}
	res.Profile = ran
	// The contract the record declares (§6.7).
	if b.R != nil {
		c := map[string]any{"declared": nil, "status": "undeclared"}
		if cv, has := b.R.M["contractVersion"]; has {
			c["status"] = "unknown"
			if isStr(cv) {
				c["declared"] = strings.ToValidUTF8(cv.S, "�")
			}
			if contractKnown(cv) {
				c["status"] = "known"
			}
		}
		res.Contract = c
	}
	// The record's history, beside the verdict and never changing it (§6.7).
	var statedBy any
	if b.B != nil {
		statedBy = map[string]any{
			"by": "bundle.json", "checked": false,
			"bundleVersion":  toGo(b.B.M["bundleVersion"]),
			"profile":        toGo(get(b.B, "verification", "profile")),
			"profileVersion": toGo(get(b.B, "verification", "profileVersion")),
		}
	}
	res.History = map[string]any{
		"stated": statedBy, "ran": ran, "made": "not_established",
		"sentence":    "When the record was made, and which rules it was entitled to, are not established.",
		"differences": []any{}, "claims": []any{},
	}
	return res
}
