// SPDX-License-Identifier: Apache-2.0
//
// The registry of record kinds (§2.3), the two filename rules and the slug (§4.2), and the dates the
// contract calls real (§4.2, §5.1, §6.4 check 6).
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
)

// schemaPair is one published version of a kind: its envelope and its index-line schema, by fingerprint.
type schemaPair struct {
	Version  string
	Envelope string
	Line     string
}

// kindRow is one row of the registry (§2.3).
type kindRow struct {
	Type           string
	Live           bool
	FilenamePrefix string
	SlugFrom       []string // the dotted path, or nil for none
	RunTypes       []string
	Sources        map[string]string
	Profile        string // "" is "none", in so many words
	ProfileVersion string
	Versions       []schemaPair
	SealedFrom     string // "" when the kind has no sealedKeys
	SealedAt       string
	Registered     string
}

const (
	fpEnvelopeCore   = "bcef5b907712bb6ec2879f1440937d4ccf085402ebffc57b016f1b2f9bd5d06b"
	fpLineCore       = "bdb07eb7d51afac028e3571c0d681f846cc504e387ac3b379705025357585e41"
	fpEnvelopeDebate = "adc721c04d21b2833b0bbf6b3d3674cac15603af5e368ad78e0f4eeb17dbff43"
	fpEnvelopeCap    = "80aa1deee9b81ff160ade98bfee18ba9d50dc6b6652f00b571732122ff958dec"
	fpLineCap        = "e933fed8d1f64c24a3d38fc806227a0d040efec0a876e160e235b3ad5e621d86"
	fpEnvelopeRead   = "96e6ac72f434308c64553055914161ba774d2d1ce09a2345ba5d987fc6ee49a2"
	fpLineRead       = "2a00ddfdda009d650d342cdfa15e47d2c434d973aed795bb05326d0a8171dc44"
	fpEnvelopeModel  = "18e3b827e66a14605591fc345eb82192544a1bfd06f6c7f10efab140914b1754"
	fpLineModel      = "bad850a6dcb1761726998eaf54889b620bf882cf6eb3a2a3cc5dd19b56df52aa"
)

// The debate's profile, the one profile this checker holds (Annex A.1).
const (
	profileName    = "symposium-session-assurance"
	profileVersion = "0.2.0"
)

// registry is the table of §2.3, at this draft.
var registry = []*kindRow{
	{
		Type: "symposium_session", Live: true, FilenamePrefix: "symposium",
		SlugFrom: []string{"metadata", "topic"},
		RunTypes: []string{"runtime", "calibration", "canonical"},
		Sources:  map[string]string{"symposium": "synthetic"},
		Profile:  profileName, ProfileVersion: profileVersion,
		Versions: []schemaPair{
			{"1.3.0", fpEnvelopeCore, fpLineCore},
			{"1.4.0", fpEnvelopeDebate, fpLineCore},
		},
		SealedFrom: "1.4.0", SealedAt: "exportedAt", Registered: "2026-03-13",
	},
	{
		Type: "source_capture", Live: false, FilenamePrefix: "source-capture",
		SlugFrom: []string{"capturedFrom", "publisher", "label"},
		RunTypes: []string{"capture"},
		Sources:  map[string]string{"agora": "organic"},
		Versions: []schemaPair{{"0.1.0", fpEnvelopeCap, fpLineCap}},
		Registered: "2026-11-14",
	},
	{
		Type: "reading", Live: false, FilenamePrefix: "reading",
		SlugFrom: nil,
		RunTypes: []string{"reading"},
		Sources:  map[string]string{"atlas": "synthetic"},
		Versions: []schemaPair{{"0.1.0", fpEnvelopeRead, fpLineRead}},
		Registered: "2026-11-14",
	},
	{
		Type: "model_snapshot", Live: false, FilenamePrefix: "model-snapshot",
		SlugFrom: []string{"capturedFrom", "repository"},
		RunTypes: []string{"capture"},
		Sources:  map[string]string{"agora": "organic"},
		Versions: []schemaPair{{"0.1.0", fpEnvelopeModel, fpLineModel}},
		Registered: "2026-11-14",
	},
}

// kindOf finds the row registered for a type; own entries only, and only for a type that is text.
func kindOf(artifactType *Value) *kindRow {
	if !isStr(artifactType) {
		return nil
	}
	for _, k := range registry {
		if k.Type == artifactType.S {
			return k
		}
	}
	return nil
}

func (k *kindRow) pair(version string) *schemaPair {
	for i := range k.Versions {
		if k.Versions[i].Version == version {
			return &k.Versions[i]
		}
	}
	return nil
}

func (k *kindRow) hasRunType(rt string) bool {
	for _, x := range k.RunTypes {
		if x == rt {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------------------------------

func leap(y int) bool { return y%4 == 0 && (y%100 != 0 || y%400 == 0) }

// realDayTime says whether the numbers name a real day and time of the proleptic Gregorian calendar:
// month 01 to 12, a day that exists in that month, hour 00 to 23, minute and second 00 to 59 (§4.2).
func realDayTime(y, mo, d, h, mi, s int) bool {
	if mo < 1 || mo > 12 || d < 1 || h > 23 || mi > 59 || s > 59 {
		return false
	}
	days := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}[mo-1]
	if mo == 2 && leap(y) {
		days = 29
	}
	return d <= days
}

var reNineteen = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})$`)

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// The line schema's form for a timestamp (§5.1).
var reLineTimestamp = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`)

// namesRealDay is §5.1's rule for an index line's timestamp, decided strict on 22 Nov: a timestamp names
// a real day only when the whole of it has the line schema's form, and its first nineteen characters,
// YYYY-MM-DDTHH:MM:SS, are a real day and time. Otherwise it names no day.
func namesRealDay(ts *Value) bool {
	if !isStr(ts) || !reLineTimestamp.MatchString(ts.S) {
		return false
	}
	m := reNineteen.FindStringSubmatch(ts.S[:19])
	if m == nil {
		return false
	}
	return realDayTime(atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), atoi(m[5]), atoi(m[6]))
}

var reExact = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.[0-9]{3}Z$`)

// realInstantExact is §4.2's "real instant in exact form": YYYY-MM-DDTHH:MM:SS.sssZ, naming a real day
// and time. Hour 24 and a leap second are not real instants; year 0000 is.
func realInstantExact(v *Value) bool {
	if !isStr(v) {
		return false
	}
	m := reExact.FindStringSubmatch(v.S)
	if m == nil {
		return false
	}
	return realDayTime(atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), atoi(m[5]), atoi(m[6]))
}

var reGeneratedAt = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{3})?)?(?:Z|[+-](\d{2}):(\d{2}))$`)

// validGeneratedAt is check 6's rule for generatedAt: the ECMAScript date-time string format with a time
// and an offset, naming a real day and time (seconds 00 when absent), the offset at most 23:59 (G11).
func validGeneratedAt(v *Value) bool {
	if !isStr(v) {
		return false
	}
	m := reGeneratedAt.FindStringSubmatch(v.S)
	if m == nil {
		return false
	}
	sec := 0
	if m[6] != "" {
		sec = atoi(m[6])
	}
	if !realDayTime(atoi(m[1]), atoi(m[2]), atoi(m[3]), atoi(m[4]), atoi(m[5]), sec) {
		return false
	}
	if m[7] != "" && (atoi(m[7]) > 23 || atoi(m[8]) > 59) {
		return false
	}
	return true
}

// ---------------------------------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------------------------------

// cmpDecimal compares two strings of decimal digits as numbers, however long they are.
func cmpDecimal(a, b string) int {
	a = strings.TrimLeft(a, "0")
	b = strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func cmpTriple(a, b [3]string) int {
	for i := 0; i < 3; i++ {
		if c := cmpDecimal(a[i], b[i]); c != 0 {
			return c
		}
	}
	return 0
}

var reContract = regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)$`)

// contractAtOrAfter030 is §1.4's "at or after 0.3.0": three parts of decimal digits, in full, each
// compared as a number. A value that is absent, not a string, or not of that form is not at or after
// anything.
func contractAtOrAfter030(v *Value) bool {
	if !isStr(v) {
		return false
	}
	m := reContract.FindStringSubmatch(v.S)
	if m == nil {
		return false
	}
	return cmpTriple([3]string{m[1], m[2], m[3]}, [3]string{"0", "3", "0"}) >= 0
}

// knownContracts are the contract versions this checker knows (§1.4): the string is compared exactly.
var knownContracts = []string{"0.2.0", "0.3.0"}

func contractKnown(v *Value) bool {
	if !isStr(v) {
		return false
	}
	for _, k := range knownContracts {
		if v.S == k {
			return true
		}
	}
	return false
}

var reStrictVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// The three answers of §4.2's "two rules, chosen by the record's kind and its own version".
const (
	ruleNeither = iota
	ruleSession
	ruleSealed
)

// nameRule chooses the filename rule for a record of a kind at a version.
func nameRule(k *kindRow, schemaVersion *Value) int {
	if k == nil || !isStr(schemaVersion) {
		return ruleNeither
	}
	m := reStrictVersion.FindStringSubmatch(schemaVersion.S)
	if m == nil {
		return ruleNeither
	}
	if k.SealedFrom != "" {
		f := reStrictVersion.FindStringSubmatch(k.SealedFrom)
		if cmpTriple([3]string{m[1], m[2], m[3]}, [3]string{f[1], f[2], f[3]}) >= 0 {
			return ruleSealed
		}
	}
	return ruleSession
}

// ---------------------------------------------------------------------------------------------------
// The slug and the names
// ---------------------------------------------------------------------------------------------------

var reNotAlnum = regexp.MustCompile(`[^A-Za-z0-9]+`)

// slugOf builds the slug (§4.2). ok is false when the slug field is neither text nor nothing: such a
// record is refused by a writer, and a checker fails its sealed name.
func slugOf(k *kindRow, body *Value) (slug string, ok bool) {
	var v *Value
	if k.SlugFrom != nil {
		v = get(body, k.SlugFrom...)
	}
	return slugFromValue(v)
}

func slugFromValue(v *Value) (string, bool) {
	text := ""
	switch {
	case v == nil, v.K == KNull, v.K == KBool && !v.B, v.K == KNum && v.N == 0, v.K == KStr && v.S == "":
		text = "session"
	case v.K == KStr:
		text = v.S
	default:
		return "", false
	}
	s := reNotAlnum.ReplaceAllString(text, "-")
	if len(s) > 40 {
		s = s[:40]
	}
	return strings.ToLower(s), true
}

// stripTime removes every ':' and '.' from a time.
func stripTime(t string) string {
	return strings.NewReplacer(":", "", ".", "").Replace(t)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// sealedName rebuilds a sealed-rule record's whole filename from its bytes (§4.2, §6.4 check 5).
func sealedName(k *kindRow, record *Value, bytes []byte) (string, bool) {
	at := get(record, k.SealedAt)
	if !realInstantExact(at) {
		return "", false
	}
	slug, ok := slugOf(k, record)
	if !ok {
		return "", false
	}
	return k.FilenamePrefix + "-" + slug + "-" + sha256Hex(bytes)[:16] + "-" + stripTime(at.S) + ".json", true
}

// historicalPrefix is the filename's first part as the historical helper of the session rule makes it
// (§4.2, written 22 Nov): a registered kind's own filenamePrefix; for a type no kind registers, the type
// with one trailing "_session" removed, then every '_' made '-'; "artifact" for a type that is absent or
// empty. No writer of contract 0.3.0 uses the older prefix, since it names only registered kinds.
func historicalPrefix(artifactType *Value) string {
	if k := kindOf(artifactType); k != nil {
		return k.FilenamePrefix
	}
	if !isStr(artifactType) || artifactType.S == "" {
		return "artifact"
	}
	return strings.ReplaceAll(strings.TrimSuffix(artifactType.S, "_session"), "_", "-")
}

// idTail is the part of a sessionId after its last '_', the whole id when it holds no '_'; when that
// part is empty, the last 16 characters.
func idTail(sessionID string) string {
	tail := sessionID
	if i := strings.LastIndex(sessionID, "_"); i >= 0 {
		tail = sessionID[i+1:]
	}
	if tail == "" {
		u := utf16Units(sessionID)
		if len(u) <= 16 {
			return sessionID
		}
		// The last sixteen characters, counted as ECMAScript counts them.
		n := 0
		i := len(sessionID)
		for i > 0 && n < 16 {
			j := i - 1
			for j > 0 && sessionID[j]&0xC0 == 0x80 {
				j--
			}
			w := 1
			if i-j == 4 {
				w = 2
			}
			if n+w > 16 {
				break
			}
			n += w
			i = j
		}
		return sessionID[i:]
	}
	return tail
}

var reSafeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*\.json$`)

// safeName is the writer's rule for a filename under either rule (§4.2).
func safeName(name string) bool {
	return len(utf16Units(name)) <= 200 && !strings.Contains(name, "..") && reSafeName.MatchString(name)
}
