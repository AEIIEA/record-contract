package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type Kind struct {
	Type, Prefix, SlugFrom, SealedFrom, SealedAt string
	Sources                                      map[string]string
	Versions                                     map[string][2]string
	CoreOnly                                     bool
}

var registry = map[string]Kind{
	"symposium_session": {Type: "symposium_session", Prefix: "symposium", SlugFrom: "metadata.topic", SealedFrom: "1.4.0", SealedAt: "exportedAt", Sources: map[string]string{"symposium": "synthetic"}, Versions: map[string][2]string{"1.3.0": {"bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b", "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41"}, "1.4.0": {"adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43", "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41"}}},
	"source_capture":    {Type: "source_capture", Prefix: "source-capture", SlugFrom: "capturedFrom.publisher.label", Sources: map[string]string{"agora": "organic"}, Versions: map[string][2]string{"0.1.0": {"80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec", "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86"}}, CoreOnly: true},
	"reading":           {Type: "reading", Prefix: "reading", Sources: map[string]string{"atlas": "synthetic"}, Versions: map[string][2]string{"0.1.0": {"96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2", "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44"}}, CoreOnly: true},
	"model_snapshot":    {Type: "model_snapshot", Prefix: "model-snapshot", SlugFrom: "capturedFrom.repository", Sources: map[string]string{"agora": "organic"}, Versions: map[string][2]string{"0.1.0": {"18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754", "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa"}}, CoreOnly: true},
}

const coreEnvelope = "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b"
const coreLine = "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41"

var recordPathPattern = regexp.MustCompile(`^record/[^/]+$`)
var indexPathPattern = regexp.MustCompile(`^index/[^/]+\.line\.jsonl$`)
var hex40 = regexp.MustCompile(`^[0-9a-f]{40}$`)
var sealPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
var linkedPathPattern = regexp.MustCompile(`^linked/[0-9a-f]{64}$`)

type bundleState struct {
	Root                              string
	Files                             map[string][]byte
	Paths                             []string
	B, R, L, C, S                     *Object
	BRead, RRead, LRead, CRead, SRead bool
	RecordPaths, IndexPaths           []string
	RecordName                        string
	RecordBytes                       []byte
	Kind                              *Kind
	Profile                           bool
	ProfileMissing                    bool
	Res                               *Resolution
	Map                               *CommitMap
}

func readBundle(root string) (*bundleState, error) {
	s := &bundleState{Root: root, Files: map[string][]byte{}}
	e := filepath.WalkDir(root, func(p string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if p == root {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, e := filepath.Rel(root, p)
		if e != nil {
			return e
		}
		rel = filepath.ToSlash(rel)
		b, e := os.ReadFile(p)
		if e != nil {
			return e
		}
		s.Files[rel] = b
		s.Paths = append(s.Paths, rel)
		return nil
	})
	sort.Strings(s.Paths)
	for _, p := range s.Paths {
		if recordPathPattern.MatchString(p) {
			s.RecordPaths = append(s.RecordPaths, p)
		}
		if indexPathPattern.MatchString(p) {
			s.IndexPaths = append(s.IndexPaths, p)
		}
	}
	if b, ok := s.Files["bundle.json"]; ok {
		if v, e := parseJSON(b, true); e == nil {
			s.B = v.(*Object)
			s.BRead = true
		}
	}
	if len(s.RecordPaths) == 1 {
		s.RecordName = filepath.Base(s.RecordPaths[0])
		s.RecordBytes = s.Files[s.RecordPaths[0]]
		if v, e := parseJSON(s.RecordBytes, true); e == nil {
			s.R = v.(*Object)
			s.RRead = true
		}
	}
	if len(s.IndexPaths) == 1 {
		if v, _, e := readIndexLine(s.Files[s.IndexPaths[0]]); e == nil {
			s.L = v
			s.LRead = true
		}
	}
	if b, ok := s.Files["provenance/custody.json"]; ok {
		if v, e := parseJSON(b, true); e == nil {
			s.C = v.(*Object)
			s.CRead = true
		}
	}
	if b, ok := s.Files["instrument/snapshot.json"]; ok {
		if v, e := parseJSON(b, true); e == nil {
			s.S = v.(*Object)
			s.SRead = true
		}
	}
	if s.RRead {
		if v, ok := s.R.Get("artifactType"); ok {
			if name, yes := v.(string); yes {
				if k, yes := registry[name]; yes {
					s.Kind = &k
					if name == "symposium_session" {
						s.Profile = true
					} else {
						s.ProfileMissing = false
					}
				} else {
					s.ProfileMissing = true
				}
			}
		}
	}
	return s, e
}
func readChecksums(data []byte) ([]string, map[string]string, bool) {
	if len(data) == 0 || data[len(data)-1] != '\n' || !utf8Valid(data) {
		return nil, nil, false
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	paths := []string{}
	m := map[string]string{}
	prev := ""
	re := regexp.MustCompile(`^([0-9a-f]{64}) [ *]([^\n\r\x{2028}\x{2029}]+)$`)
	for i, line := range lines {
		match := re.FindStringSubmatch(line)
		if match == nil {
			return nil, nil, false
		}
		p := match[2]
		if i > 0 && (p == prev || utf16Less(p, prev)) {
			return nil, nil, false
		}
		paths = append(paths, p)
		m[p] = match[1]
		prev = p
	}
	return paths, m, true
}
func utf8Valid(b []byte) bool { return utf8.Valid(b) }

func checkBundle(in map[string]any) map[string]any {
	folder, _ := inputString(in, "bundle")
	root, ok := base(folder)
	for attempt := 0; !ok && attempt < 3; attempt++ {
		time.Sleep(10 * time.Millisecond)
		root, ok = base(folder)
	}
	if !ok {
		return map[string]any{"verdict": "refused", "checks": []Check{}}
	}
	s, e := readBundle(root)
	for attempt := 0; e != nil && attempt < 3; attempt++ {
		time.Sleep(10 * time.Millisecond)
		s, e = readBundle(root)
	}
	if e != nil {
		return map[string]any{"verdict": "refused", "checks": []Check{}}
	}
	if mapPath, has := inputString(in, "map"); has {
		m, mapError := readCommitMap(mapPath)
		if mapError != nil {
			return map[string]any{"notRun": "the commit-to-snapshot map was refused"}
		}
		s.Map = m
	}
	if s.Profile {
		s.Res = resolveInstrument(s)
	}
	checks := []Check{checkIntegrity(s), checkRecordBytes(s), checkCommitment(s), checkIdentity(s), checkKey(s), checkProjection(s), checkSchema(s), checkReferences(s), checkClaims(s)}
	if s.RRead {
		if s.ProfileMissing {
			checks = append(checks, result("profile", "not_checked", "profile_missing"))
		} else if s.Kind != nil && s.Kind.CoreOnly {
			checks = append(checks, result("profile", "pass", "core_by_design"))
		} else if s.Profile {
			checks = append(checks, profileChecks(s)...)
		}
	}
	verdict := "pass"
	for _, c := range checks {
		if c.Status == "fail" {
			verdict = "fail"
			break
		}
	}
	if verdict == "pass" {
		for _, c := range checks {
			if c.Status == "unresolved" {
				verdict = "unresolved"
				break
			}
		}
	}
	if verdict == "pass" {
		for _, c := range checks {
			if c.Status == "not_checked" {
				verdict = "partial"
				break
			}
		}
	}
	return map[string]any{"verdict": verdict, "checks": checks}
}
func checkIntegrity(s *bundleState) Check {
	id := "bundle-integrity"
	if len(s.Files) == 0 {
		return result(id, "fail", "folder_empty")
	}
	if !s.BRead {
		return result(id, "fail", "bundle_json_unreadable")
	}
	bv, _ := s.B.Get("bundleVersion")
	v, yes := bv.(string)
	if !yes || v != "0.1" && v != "0.2" && v != "0.3" {
		return result(id, "fail", "bundle_version_unknown")
	}
	data, ok := s.Files["checksums.sha256"]
	if !ok {
		return result(id, "fail", "checksums_unreadable")
	}
	paths, m, valid := readChecksums(data)
	if !valid {
		return result(id, "fail", "checksums_unreadable")
	}
	for _, p := range paths {
		if p == "checksums.sha256" {
			return result(id, "fail", "checksums_unreadable")
		}
		b, ok := s.Files[p]
		if !ok || shaBytes(b) != m[p] {
			return result(id, "fail", "checksums_mismatch")
		}
	}
	for _, p := range s.Paths {
		if p != "checksums.sha256" {
			if _, ok := m[p]; !ok {
				return result(id, "fail", "checksums_mismatch")
			}
		}
	}
	return pass(id)
}
func checkRecordBytes(s *bundleState) Check {
	id := "record-bytes"
	if len(s.RecordPaths) == 0 {
		return result(id, "fail", "record_file_missing")
	}
	if len(s.RecordPaths) > 1 {
		return result(id, "fail", "record_file_ambiguous")
	}
	if s.BRead {
		if v, ok := getPath(s.B, "record", "bytes"); ok {
			if f, yes := v.(float64); !yes || f != float64(len(s.RecordBytes)) {
				return result(id, "fail", "record_size_mismatch")
			}
		} else {
			return result(id, "fail", "record_size_mismatch")
		}
	}
	return pass(id)
}
func checkCommitment(s *bundleState) Check {
	id := "commitment"
	if len(s.RecordPaths) != 1 {
		return result(id, "not_checked", "inputs_unavailable")
	}
	if len(s.IndexPaths) == 0 {
		return result(id, "fail", "index_line_missing")
	}
	if len(s.IndexPaths) > 1 {
		return result(id, "fail", "index_line_ambiguous")
	}
	if !s.LRead {
		return result(id, "fail", "index_line_unparseable")
	}
	if v, ok := s.L.Get("timestamp"); ok {
		if t, yes := v.(string); yes && realTimestamp(t) {
			want := "index/" + t[:10] + ".line.jsonl"
			if s.IndexPaths[0] != want {
				return result(id, "fail", "index_line_misfiled")
			}
		}
	}
	if v, ok := s.L.Get("sha256"); !ok {
		return result(id, "fail", "commitment_mismatch")
	} else if seal, yes := v.(string); !yes || seal != "sha256:"+shaBytes(s.RecordBytes) {
		return result(id, "fail", "commitment_mismatch")
	}
	return pass(id)
}

var identityFields = []string{"artifactType", "schemaVersion", "sessionId", "source", "origin", "intent", "createdBy"}

func checkIdentity(s *bundleState) Check {
	id := "identity"
	if !s.RRead || !s.LRead {
		return result(id, "not_checked", "inputs_unavailable")
	}
	for _, f := range identityFields {
		v, ok := s.R.Get(f)
		str, yes := v.(string)
		lv, lok := s.L.Get(f)
		if !ok || !yes || str == "" || !lok || !deepEqual(v, lv) {
			return result(id, "fail", "identity_mismatch")
		}
	}
	return pass(id)
}
func checkKey(s *bundleState) Check {
	id := "key"
	if !s.RRead || !s.LRead || len(s.RecordPaths) != 1 {
		return result(id, "not_checked", "inputs_unavailable")
	}
	prefix := ""
	if s.CRead {
		if v, ok := s.C.Get("keyPrefix"); ok {
			prefix, _ = v.(string)
		}
	}
	a, aok := s.R.Get("artifactType")
	v, vok := s.R.Get("schemaVersion")
	r, rok := s.L.Get("runType")
	as, a1 := a.(string)
	vs, a2 := v.(string)
	rs, a3 := r.(string)
	if !aok || !vok || !rok || !a1 || !a2 || !a3 {
		return result(id, "fail", "key_mismatch")
	}
	lv, lok := s.L.Get("key")
	ls, l1 := lv.(string)
	want := prefix + as + "/" + vs + "/" + rs + "/" + s.RecordName
	if !lok || !l1 || ls != want {
		return result(id, "fail", "key_mismatch")
	}
	if s.Kind != nil && s.Kind.SealedFrom != "" && semverStrict.MatchString(vs) && semverAtLeast(vs, 1, 4, 0) {
		tv, tok := s.R.Get(s.Kind.SealedAt)
		ts, t1 := tv.(string)
		if !tok || !t1 || !realSealed(ts) {
			return result(id, "fail", "key_mismatch")
		}
		sv, sok := getPath(s.R, strings.Split(s.Kind.SlugFrom, ".")...)
		slug, good := slugify(sv, sok)
		if !good {
			return result(id, "fail", "key_mismatch")
		}
		sealed := s.Kind.Prefix + "-" + slug + "-" + shaBytes(s.RecordBytes)[:16] + "-" + cleanName(ts) + ".json"
		if sealed != s.RecordName {
			return result(id, "fail", "key_mismatch")
		}
	}
	return pass(id)
}
func obj(entries ...any) *Object {
	o := newObject()
	for i := 0; i < len(entries); i += 2 {
		o.Set(entries[i].(string), entries[i+1])
	}
	return o
}
func deriveProjection(s *bundleState) (*Object, error) {
	if !s.RRead {
		return nil, fmt.Errorf("record")
	}
	tv, tok := s.L.Get("timestamp")
	ts, t1 := tv.(string)
	if !tok || !t1 || !realTimestamp(ts) {
		return nil, fmt.Errorf("timestamp")
	}
	bv, _ := s.B.Get("bundleVersion")
	version, _ := bv.(string)
	rec := obj()
	for _, k := range []string{"id", "artifactType", "schemaVersion", "source", "origin", "intent", "createdBy"} {
		rk := k
		if k == "id" {
			rk = "sessionId"
		}
		v, ok := s.R.Get(rk)
		rec.Set(k, valueOrNull(v, ok))
	}
	for _, k := range []string{"runType", "key"} {
		v, ok := s.L.Get(k)
		rec.Set(k, valueOrNull(v, ok))
	}
	rec.Set("file", "record/"+s.RecordName)
	rec.Set("bytes", float64(len(s.RecordBytes)))
	lv, _ := s.L.Get("sha256")
	commitment := obj("algorithm", "sha256", "value", valueOrNull(lv, lok(s.L, "sha256")), "over", "the exact bytes of record.file", "carriedIn", "index/"+ts[:10]+".line.jsonl")
	assurance := obj("contentCommitment", false)
	if seal, yes := lv.(string); yes {
		assurance.Set("contentCommitment", sealPattern.MatchString(seal))
	}
	for _, k := range []string{"publisherSignature", "trustedTimestamp", "externalWitness", "custodyIntegrity"} {
		assurance.Set(k, false)
	}
	var profileName, profileVersion any = nil, nil
	var commit any
	if s.Profile {
		profileName = "symposium-session-assurance"
		if version == "0.1" {
			profileVersion = "0.1.0"
		} else {
			profileVersion = "0.2.0"
		}
		commit = locateCommit(s.R)
	}
	var repo any = nil
	if s.CRead {
		if v, ok := s.C.Get("repository"); ok {
			if str, yes := v.(string); yes {
				repo = str
			}
		}
	}
	producer := obj("source", valueOrNull(get(s.R, "source")), "createdBy", valueOrNull(get(s.R, "createdBy")))
	code := obj("repository", repo, "commit", commit, "carried", false)
	var instrument any
	if s.Profile {
		if version == "0.1" {
			var note any
			if s.SRead {
				if v, ok := s.S.Get("note"); ok {
					if str, yes := v.(string); yes {
						note = str
					}
				}
			}
			instrument = obj("file", "instrument/snapshot.json", "note", note)
			iv, iok := s.R.Get("instrumentVersion")
			fv, fok := get(s.S, "fingerprints")
			assurance.Set("instrumentMatch", truthy(fv, fok) && truthy(iv, iok))
		} else if s.Res != nil {
			assurance.Set("instrumentMatch", s.Res.State == "present" && s.SRead && truthy(get(s.S, "fingerprints")) && truthy(get(s.R, "instrumentVersion")))
			var note any
			if s.SRead {
				if v, ok := s.S.Get("note"); ok {
					if str, yes := v.(string); yes {
						note = str
					}
				}
			}
			var file any
			if s.SRead {
				file = "instrument/snapshot.json"
			}
			instrument = obj("resolution", s.Res.State, "snapshot", s.Res.Expected, "file", file, "note", note)
		}
	}
	custody := obj("file", "provenance/custody.json")
	prov := obj("producer", producer, "code", code, "instrument", instrument, "custody", custody)
	var relations any = []any{}
	if version == "0.3" {
		if a, ok := s.R.Get("relations"); ok {
			if list, yes := a.([]any); yes {
				relations = list
			}
		}
	}
	disclosure := "public"
	if v, ok := s.R.Get("accessPolicy"); ok {
		if str, yes := v.(string); yes {
			disclosure = str
		}
	}
	verification := obj("procedure", "VERIFY.md", "profile", profileName, "profileVersion", profileVersion)
	if version != "0.1" {
		verd, codes := projectionVerdict(s)
		verification.Set("verdict", verd)
		verification.Set("codes", codes)
	}
	return obj("bundleVersion", version, "record", rec, "commitment", commitment, "assurance", assurance, "provenance", prov, "relations", relations, "disclosure", disclosure, "verification", verification), nil
}
func lok(o *Object, k string) bool { _, ok := o.Get(k); return ok }
func get(o *Object, k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	return o.Get(k)
}
func projectionVerdict(s *bundleState) (string, []any) {
	if s.Kind != nil && s.Kind.CoreOnly {
		return "pass", []any{}
	}
	if !s.Profile {
		return "partial", []any{"profile_missing"}
	}
	if s.Res == nil {
		return "pass", []any{}
	}
	srcStatus, srcCode, matStatus, matCode := resolutionOutcomes(s.Res.State)
	statuses := []string{srcStatus}
	codes := []any{}
	if srcCode != "ok" {
		codes = append(codes, srcCode)
	}
	if matStatus != "" {
		statuses = append(statuses, matStatus)
		if matCode != "ok" && (len(codes) == 0 || codes[0] != matCode) {
			codes = append(codes, matCode)
		}
	}
	for _, x := range statuses {
		if x == "fail" {
			return "fail", codes
		}
	}
	for _, x := range statuses {
		if x == "unresolved" {
			return "unresolved", codes
		}
	}
	for _, x := range statuses {
		if x == "not_checked" {
			return "partial", codes
		}
	}
	return "pass", codes
}
func checkProjection(s *bundleState) Check {
	id := "projection-consistency"
	if !s.BRead || len(s.RecordPaths) != 1 || !s.LRead {
		return result(id, "not_checked", "inputs_unavailable")
	}
	ga, gok := s.B.Get("generatedAt")
	gas, g1 := ga.(string)
	gb, gbok := s.B.Get("generatedBy")
	gbo, g2 := gb.(*Object)
	if !gok || !g1 || !realGenerated(gas) || !gbok || !g2 {
		return result(id, "fail", "generator_metadata_invalid")
	}
	for _, k := range gbo.Keys {
		if k != "tool" && k != "toolVersion" && k != "codeCommit" {
			return result(id, "fail", "generator_metadata_invalid")
		}
	}
	bv, _ := s.B.Get("bundleVersion")
	version, yes := bv.(string)
	if !yes || version != "0.1" && version != "0.2" && version != "0.3" {
		return result(id, "not_checked", "inputs_unavailable")
	}
	derived, e := deriveProjection(s)
	if e != nil {
		return result(id, "fail", "kernel_underivable")
	}
	left := clone(s.B).(*Object)
	right := clone(derived).(*Object)
	deletePath(left, "generatedAt")
	deletePath(left, "generatedBy")
	deletePath(left, "verification", "verifier")
	if version == "0.3" {
		deletePath(left, "notCarried")
	}
	notCovered := false
	if s.Profile && (version == "0.2" || version == "0.3") && s.Res != nil && s.Res.State == "not-covered" {
		v, ok := getPath(s.B, "provenance", "instrument", "resolution")
		str, yes := v.(string)
		if !ok || !yes || str != "not-covered" {
			notCovered = true
			for _, p := range [][]string{{"assurance", "instrumentMatch"}, {"provenance", "instrument"}, {"verification", "verdict"}, {"verification", "codes"}} {
				deletePath(left, p...)
				deletePath(right, p...)
			}
		}
	}
	equal := deepEqual(left, right)
	if notCovered {
		if !equal {
			return result(id, "fail", "projection_mismatch")
		}
		return result(id, "not_checked", "resolution_not_covered")
	}
	if !equal {
		return result(id, "fail", "projection_mismatch")
	}
	return pass(id)
}
func checkSchema(s *bundleState) Check {
	id := "schema"
	if !s.RRead || !s.LRead {
		return result(id, "not_checked", "inputs_unavailable")
	}
	pair := [2]string{coreEnvelope, coreLine}
	if s.Kind != nil {
		v, ok := s.R.Get("schemaVersion")
		vs, yes := v.(string)
		if !ok || !yes {
			return result(id, "fail", "schema_version_unlisted")
		}
		p, ok := s.Kind.Versions[vs]
		if !ok {
			return result(id, "fail", "schema_version_unlisted")
		}
		pair = p
	}
	env, ebytes, e := publishedSchema(pair[0])
	if e != nil {
		return result(id, "fail", "schema_copy_differs")
	}
	line, lbytes, e := publishedSchema(pair[1])
	if e != nil {
		return result(id, "fail", "schema_copy_differs")
	}
	if b, ok := s.Files["schemas/envelope.schema.json"]; !ok || !bytes.Equal(b, ebytes) {
		return result(id, "fail", "schema_copy_differs")
	}
	if b, ok := s.Files["schemas/index-line.schema.json"]; !ok || !bytes.Equal(b, lbytes) {
		return result(id, "fail", "schema_copy_differs")
	}
	if !schemaValid(env, s.R) || !schemaValid(line, s.L) {
		return result(id, "fail", "schema_rejected")
	}
	return pass(id)
}
func checkReferences(s *bundleState) Check {
	id := "references"
	if !s.BRead {
		return result(id, "not_checked", "inputs_unavailable")
	}
	bc, bok := getPath(s.B, "provenance", "code", "commit")
	if !bok || bc != nil {
		str, yes := bc.(string)
		if !yes || !hex40.MatchString(str) {
			return result(id, "fail", "commit_malformed")
		}
	}
	if s.Profile && s.RRead {
		stated, present := statedCommit(s.R)
		if !present || stated != nil {
			str, yes := stated.(string)
			if !yes || !hex40.MatchString(str) {
				return result(id, "fail", "commit_malformed")
			}
		}
		if !deepEqual(bc, locateCommit(s.R)) {
			return result(id, "fail", "commit_mismatch")
		}
	}
	var links []any
	if s.RRead {
		if v, ok := s.R.Get("relations"); ok {
			if a, yes := v.([]any); yes {
				links = a
			} else {
				return result(id, "fail", "relations_malformed")
			}
		}
	}
	seen := map[string]bool{}
	targets := map[string]bool{}
	for _, lv := range links {
		o, ok := lv.(*Object)
		if !ok || len(o.Vals) != 2 {
			return result(id, "fail", "relations_malformed")
		}
		tv, tok := o.Get("type")
		tar, taok := o.Get("target")
		typ, t1 := tv.(string)
		to, t2 := tar.(*Object)
		if !tok || !taok || !t1 || !t2 || typ != "derivedFrom" && typ != "partOf" || len(to.Vals) != 1 {
			return result(id, "fail", "relations_malformed")
		}
		sv, sok := to.Get("sha256")
		seal, s1 := sv.(string)
		if !sok || !s1 || !sealPattern.MatchString(seal) {
			return result(id, "fail", "relations_malformed")
		}
		pair := typ + "\x00" + seal
		if seen[pair] {
			return result(id, "fail", "relations_malformed")
		}
		seen[pair] = true
		targets[seal[7:]] = true
	}
	if len(links) > 0 {
		cv, cok := s.R.Get("contractVersion")
		cs, c1 := cv.(string)
		if !cok || !c1 || !semverAtLeast(cs, 0, 3, 0) {
			return result(id, "fail", "relations_need_newer_contract")
		}
	}
	bv, _ := s.B.Get("bundleVersion")
	version, _ := bv.(string)
	linked := []string{}
	for p := range s.Files {
		if strings.HasPrefix(p, "linked/") {
			linked = append(linked, p)
		}
	}
	sort.Strings(linked)
	if version != "0.3" {
		if len(links) > 0 {
			return result(id, "fail", "relations_need_newer_format")
		}
		if len(linked) > 0 {
			return result(id, "fail", "linked_unnamed")
		}
		return referenceFinish(s, links, false)
	}
	if len(links) == 0 {
		return result(id, "fail", "relations_absent")
	}
	for _, p := range linked {
		h := strings.TrimPrefix(p, "linked/")
		if !linkedPathPattern.MatchString(p) || !targets[h] {
			return result(id, "fail", "linked_unnamed")
		}
	}
	carried := map[string]bool{}
	for _, p := range linked {
		carried[strings.TrimPrefix(p, "linked/")] = true
	}
	statements := map[string]bool{}
	if nv, ok := s.B.Get("notCarried"); ok {
		a, yes := nv.([]any)
		if !yes {
			return result(id, "fail", "not_carried_malformed")
		}
		for _, entry := range a {
			o, yes := entry.(*Object)
			if !yes || len(o.Vals) != 2 {
				return result(id, "fail", "not_carried_malformed")
			}
			tv, tok := o.Get("target")
			rv, rok := o.Get("reason")
			to, t1 := tv.(*Object)
			reason, r1 := rv.(string)
			if !tok || !rok || !t1 || !r1 || len(to.Vals) != 1 || reason != "not_servable" && reason != "too_large" {
				return result(id, "fail", "not_carried_malformed")
			}
			sv, sok := to.Get("sha256")
			seal, s1 := sv.(string)
			if !sok || !s1 || !sealPattern.MatchString(seal) || !targets[seal[7:]] || carried[seal[7:]] || statements[seal] {
				return result(id, "fail", "not_carried_malformed")
			}
			statements[seal] = true
		}
	}
	anyNotCarried := false
	for _, lv := range links {
		o := lv.(*Object)
		to := o.Vals["target"].(*Object)
		seal := to.Vals["sha256"].(string)[7:]
		p := "linked/" + seal
		if b, ok := s.Files[p]; ok {
			if shaBytes(b) != seal {
				return result(id, "fail", "relation_target_mismatch")
			}
		} else {
			anyNotCarried = true
		}
	}
	return referenceFinish(s, links, anyNotCarried)
}
func referenceFinish(s *bundleState, links []any, notCarried bool) Check {
	if s.RRead {
		cv, ok := s.R.Get("contractVersion")
		cs, yes := cv.(string)
		if ok && (!yes || cs != "0.2.0" && cs != "0.3.0") {
			return result("references", "not_checked", "contract_unknown")
		}
	}
	if notCarried {
		return result("references", "not_checked", "link_not_carried")
	}
	return pass("references")
}

var coreCaps = []string{"contentCommitment", "publisherSignature", "trustedTimestamp", "externalWitness", "custodyIntegrity"}

func ownKeyOrder(o *Object) []string {
	type indexed struct {
		k string
		n uint64
	}
	idx := []indexed{}
	other := []string{}
	for _, k := range o.Keys {
		n, e := strconv.ParseUint(k, 10, 32)
		canonical := strconv.FormatUint(n, 10) == k && n <= 4294967294
		if e == nil && canonical {
			idx = append(idx, indexed{k, n})
		} else {
			other = append(other, k)
		}
	}
	sort.Slice(idx, func(i, j int) bool { return idx[i].n < idx[j].n })
	out := []string{}
	for _, x := range idx {
		out = append(out, x.k)
	}
	return append(out, other...)
}
func checkClaims(s *bundleState) Check {
	id := "claims"
	if !s.BRead {
		return result(id, "not_checked", "inputs_unavailable")
	}
	v, ok := s.B.Get("assurance")
	a, yes := v.(*Object)
	if !ok || !yes {
		return result(id, "fail", "assurance_flags_absent")
	}
	for _, k := range coreCaps {
		if _, ok := a.Get(k); !ok {
			return result(id, "fail", "assurance_flags_malformed")
		}
	}
	commitment := checkCommitment(s)
	for _, k := range ownKeyOrder(a) {
		v := a.Vals[k]
		b, ok := v.(bool)
		if !ok {
			return result(id, "fail", "assurance_flags_malformed")
		}
		core := false
		for _, c := range coreCaps {
			if k == c {
				core = true
				break
			}
		}
		if k == "contentCommitment" && b && commitment.Status != "pass" {
			return result(id, "fail", "claim_unsupported")
		}
		if core && k != "contentCommitment" && b {
			return result(id, "fail", "claim_unsupported")
		}
		if !core && !(s.Profile && k == "instrumentMatch") {
			return result(id, "fail", "claim_unsupported")
		}
	}
	return pass(id)
}
