package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

type Case struct {
	ID     string         `json:"case"`
	Kind   string         `json:"kind"`
	Inputs map[string]any `json:"inputs"`
}
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Code   string `json:"code"`
}

func pass(id string) Check                 { return Check{id, "pass", "ok"} }
func result(id, status, code string) Check { return Check{id, status, code} }

func inputString(in map[string]any, k string) (string, bool) {
	v, ok := in[k]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
func shaBytes(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func shaFile(p string) (string, error) {
	b, e := os.ReadFile(p)
	if e != nil {
		return "", e
	}
	return shaBytes(b), nil
}
func isHex(s string, n int, lower bool) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if c >= '0' && c <= '9' || c >= 'a' && c <= 'f' {
			continue
		}
		if !lower && c >= 'A' && c <= 'F' {
			continue
		}
		return false
	}
	return true
}

var semverLoose = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
var semverStrict = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

func semverAtLeast(s string, maj, min, patch int) bool {
	if !semverLoose.MatchString(s) {
		return false
	}
	var a, b, c uint64
	if _, e := fmt.Sscanf(s, "%d.%d.%d", &a, &b, &c); e != nil {
		return false
	}
	if a != uint64(maj) {
		return a > uint64(maj)
	}
	if b != uint64(min) {
		return b > uint64(min)
	}
	return c >= uint64(patch)
}
func realYMD(y, m, d int) bool {
	if m < 1 || m > 12 || d < 1 {
		return false
	}
	days := []int{31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	if m == 2 && (y%400 == 0 || y%4 == 0 && y%100 != 0) {
		return d <= 29
	}
	return d <= days[m-1]
}
func validHMS(h, m, s int) bool { return h >= 0 && h <= 23 && m >= 0 && m <= 59 && s >= 0 && s <= 59 }

var timestampPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`)

func realTimestamp(s string) bool {
	if !timestampPattern.MatchString(s) {
		return false
	}
	var y, mo, d, h, mi, se int
	fmt.Sscanf(s[:19], "%04d-%02d-%02dT%02d:%02d:%02d", &y, &mo, &d, &h, &mi, &se)
	return realYMD(y, mo, d) && validHMS(h, mi, se)
}

var sealedPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$`)

func realSealed(s string) bool { return sealedPattern.MatchString(s) && realTimestamp(s) }

var generatedPattern = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{3})?)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$`)

func realGenerated(s string) bool {
	m := generatedPattern.FindStringSubmatch(s)
	if m == nil {
		return false
	}
	n := func(i int) int { v, _ := strconv.Atoi(m[i]); return v }
	sec := 0
	if m[6] != "" {
		sec = n(6)
	}
	if !realYMD(n(1), n(2), n(3)) || !validHMS(n(4), n(5), sec) {
		return false
	}
	return n(7) <= 23 && n(8) <= 59
}

func writeAnswer(v any) {
	b, e := json.Marshal(v)
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	os.Stdout.Write(append(b, '\n'))
}
func main() {
	if len(os.Args) != 2 {
		writeAnswer(map[string]any{"notRun": "one case file is required"})
		return
	}
	b, e := os.ReadFile(os.Args[1])
	if e != nil {
		writeAnswer(map[string]any{"notRun": e.Error()})
		return
	}
	var c Case
	if e = json.Unmarshal(b, &c); e != nil {
		writeAnswer(map[string]any{"notRun": e.Error()})
		return
	}
	switch c.Kind {
	case "bundle":
		writeAnswer(checkBundle(c.Inputs))
	case "refusal":
		writeAnswer(checkRefusal(c.Inputs))
	case "coverage":
		writeAnswer(checkCoverage(c.Inputs))
	case "witness":
		writeAnswer(checkWitness(c.Inputs))
	case "filename":
		writeAnswer(checkFilename(c.Inputs))
	default:
		writeAnswer(map[string]any{"notRun": "unknown kind"})
	}
}
func checkRefusal(in map[string]any) map[string]any {
	return map[string]any{"verdict": "refused", "checks": []Check{}}
}
func base(bundle string) (string, bool) {
	if regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`).MatchString(bundle) {
		return "", false
	}
	st, e := os.Stat(bundle)
	if e != nil || !st.IsDir() {
		return "", false
	}
	abs, e := filepath.Abs(bundle)
	return abs, e == nil
}
func cleanName(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, ":", ""), ".", "") }
