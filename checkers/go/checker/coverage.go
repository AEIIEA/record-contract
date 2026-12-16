// SPDX-License-Identifier: Apache-2.0
//
// §7.2 and §7.6: the inventory, and the walk from a record to the inventory.
package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

var reInventoryPath = regexp.MustCompile(`^manifest/[a-z0-9_-]+/\d{4}-\d{2}-\d{2}\.jsonl$`)
var reArtifactType = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// inventoryLine is one line of an inventory: an index file at one stored version.
type inventoryLine struct {
	Path    string
	Version string // the store's version identity, decoded
	Hex     string
}

// parseInventory reads an inventory strictly (§7.2).
func parseInventory(data []byte) ([]inventoryLine, string) {
	if !utf8.Valid(data) {
		return nil, "its bytes are not valid UTF-8"
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, "it does not end in LF, or holds no line"
	}
	var out []inventoryLine
	for _, line := range strings.Split(string(data[:len(data)-1]), "\n") {
		parts := strings.Split(line, " ")
		if len(parts) != 3 {
			return nil, "a line is not <path> <version> sha256:<hex>"
		}
		if !reInventoryPath.MatchString(parts[0]) {
			return nil, "a line's path is not a day file's"
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
		if err != nil || base64.RawURLEncoding.EncodeToString(raw) != parts[1] {
			return nil, "a line's version is not canonical base64url"
		}
		if len(raw) < 1 || len(raw) > 1024 || !utf8.Valid(raw) {
			return nil, "a line's version does not decode to 1 to 1,024 bytes of UTF-8"
		}
		if !reSeal.MatchString(parts[2]) {
			return nil, "a line's digest is not sha256: and 64 lowercase hex"
		}
		if len(out) > 0 && compareUTF16(parts[0], out[len(out)-1].Path) <= 0 {
			return nil, "the lines are not sorted strictly by path"
		}
		out = append(out, inventoryLine{parts[0], string(raw), strings.TrimPrefix(parts[2], "sha256:")})
	}
	return out, ""
}

type walkStep struct {
	Code   string `json:"code"`
	Status string `json:"status"`
}

// walkResult is the walk's answer. Path is the archive path of step 3, or null where the walk ended
// before step 3 (§7.6).
type walkResult struct {
	Outcome string     `json:"outcome"`
	Code    string     `json:"code"`
	Path    *string    `json:"path"`
	Steps   []walkStep `json:"steps"`
	Reason  string     `json:"reason,omitempty"`
}

// walkInputs are what a walk is given. An input that is not given, or not readable, is nil.
type walkInputs struct {
	record         []byte
	line           []byte
	inventory      []byte
	dayFile        []byte
	dayFileVersion *string
}

var walkSteps = []string{"line_parsed", "record_digest", "archive_path", "inventory_parsed", "path_listed", "manifest_available", "manifest_version", "manifest_digest", "line_present"}

// coverage is the walk of nine steps (§7.6), made with bytes only and no clock. A step that passes has
// the status ok; the step that ends the walk has its outcome's word as its status; every step after it
// is not_checked.
//
// An input missing (§7.6, 22 Nov): a line, record or inventory not given, or not readable, refuses the
// walk at its own step, with that step's code; a day file not given, missing or unreadable is step 6's
// not_checked, manifest_unavailable.
func coverage(in walkInputs) *walkResult {
	res := &walkResult{}
	done := 0
	ok := func() { res.Steps = append(res.Steps, walkStep{walkSteps[done], "ok"}); done++ }
	end := func(outcome, code, reason string) *walkResult {
		res.Steps = append(res.Steps, walkStep{walkSteps[done], outcome})
		for i := done + 1; i < len(walkSteps); i++ {
			res.Steps = append(res.Steps, walkStep{walkSteps[i], "not_checked"})
		}
		res.Outcome, res.Code, res.Reason = outcome, code, reason
		return res
	}

	// 1. line_parsed
	if in.line == nil {
		return end("refused", "line_malformed", "the line is not given, or cannot be read")
	}
	L, why := readLine(in.line)
	if L == nil {
		return end("refused", "line_malformed", "the line is unreadable: "+why)
	}
	at, ts, seal, key := L.M["artifactType"], L.M["timestamp"], L.M["sha256"], L.M["key"]
	switch {
	case !isStr(at) || !reArtifactType.MatchString(at.S):
		return end("refused", "line_malformed", "the line's artifactType is not a type's name")
	case !namesRealDay(ts):
		return end("refused", "line_malformed", "the line's timestamp does not name a real day")
	case !isStr(seal) || !reSeal.MatchString(seal.S):
		return end("refused", "line_malformed", "the line's sha256 is not sha256: and 64 hex")
	case !isStr(key) || key.S == "":
		return end("refused", "line_malformed", "the line's key is not a non-empty string")
	}
	ok()

	// 2. record_digest
	if in.record == nil {
		return end("refused", "record_digest_mismatch", "the record is not given, or cannot be read")
	}
	if "sha256:"+sha256Hex(in.record) != seal.S {
		return end("refused", "record_digest_mismatch", "the record's seal is not the line's sha256")
	}
	ok()

	// 3. archive_path: from the line, never from a file's name.
	path := "manifest/" + at.S + "/" + ts.S[:10] + ".jsonl"
	res.Path = &path
	ok()

	// 4. inventory_parsed
	if in.inventory == nil {
		return end("refused", "inventory_malformed", "the inventory is not given, or cannot be read")
	}
	inv, why := parseInventory(in.inventory)
	if why != "" {
		return end("refused", "inventory_malformed", "the inventory is malformed: "+why)
	}
	ok()

	// 5. path_listed
	var listed *inventoryLine
	for i := range inv {
		if inv[i].Path == path {
			listed = &inv[i]
		}
	}
	if listed == nil {
		return end("not_covered", "path_not_listed", "the inventory does not list the line's day file")
	}
	ok()

	// 6. manifest_available: the day file at the listed version is given, and read. Unread is not
	// mismatched.
	if in.dayFile == nil {
		return end("not_checked", "manifest_unavailable", "the day file at the listed version is not given, or cannot be read")
	}
	ok()

	// 7. manifest_version: the label the file was given with equals, as text, the inventory's version.
	if in.dayFileVersion == nil || *in.dayFileVersion != listed.Version {
		return end("refused", "manifest_version_mismatch", "the day file was given as another version than the one listed")
	}
	ok()

	// 8. manifest_digest
	if sha256Hex(in.dayFile) != listed.Hex {
		return end("refused", "manifest_digest_mismatch", "the day file's SHA-256 is not the listed one")
	}
	ok()

	// 9. line_present: the line, with one final LF removed if it has one, is a whole line of the file,
	// compared as bytes after splitting the file on LF bytes; the file must end in LF.
	if len(in.dayFile) > 0 && in.dayFile[len(in.dayFile)-1] != '\n' {
		return end("refused", "manifest_incomplete", "the day file does not end in LF")
	}
	want := in.line
	if n := len(want); n > 0 && want[n-1] == '\n' {
		want = want[:n-1]
	}
	if len(in.dayFile) > 0 {
		for _, row := range bytes.Split(in.dayFile[:len(in.dayFile)-1], []byte{'\n'}) {
			if bytes.Equal(row, want) {
				ok()
				res.Outcome, res.Code = "covered", "covered"
				return res
			}
		}
	}
	return end("not_covered", "line_absent", "the day file does not hold the line")
}

// coverageCase runs one coverage case of the interface. An input the case does not give, or names where
// no file is, or that cannot be read, is not given (INTERFACE.md; §7.6, "An input missing").
func coverageCase(inputs *Value) (any, error) {
	read := func(name string) []byte {
		p := get(inputs, name)
		if !isStr(p) {
			return nil
		}
		b, err := os.ReadFile(p.S)
		if err != nil {
			return nil
		}
		if b == nil {
			b = []byte{}
		}
		return b
	}
	in := walkInputs{record: read("record"), line: read("line"), inventory: read("inventory"), dayFile: read("dayFile")}
	if v := get(inputs, "dayFileVersion"); isStr(v) {
		in.dayFileVersion = &v.S
	}
	return coverage(in), nil
}
