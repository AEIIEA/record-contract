package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"
)

type Step struct {
	Code   string `json:"code"`
	Status string `json:"status"`
}
type inventoryEntry struct{ Path, Version, Digest string }

var inventoryPath = regexp.MustCompile(`^manifest/[a-z0-9_-]+/[0-9]{4}-[0-9]{2}-[0-9]{2}\.jsonl$`)
var coverageLineType = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

func readIndexLine(data []byte) (*Object, []byte, error) {
	raw := data
	if len(raw) > 0 && raw[len(raw)-1] == '\n' {
		raw = raw[:len(raw)-1]
	}
	if len(bytes.Trim(raw, " \t\r\n")) == 0 || bytes.Contains(raw, []byte{'\n'}) {
		return nil, nil, os.ErrInvalid
	}
	v, e := parseJSON(raw, true)
	if e != nil {
		return nil, nil, e
	}
	return v.(*Object), raw, nil
}
func parseInventory(data []byte) (map[string]inventoryEntry, error) {
	if !utf8.Valid(data) || len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, os.ErrInvalid
	}
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	m := map[string]inventoryEntry{}
	prev := ""
	for i, line := range lines {
		parts := strings.Split(line, " ")
		if len(parts) != 3 || !inventoryPath.MatchString(parts[0]) || len(parts[2]) != 71 || parts[2][:7] != "sha256:" || !isHex(parts[2][7:], 64, true) {
			return nil, os.ErrInvalid
		}
		dec, e := base64.RawURLEncoding.DecodeString(parts[1])
		if e != nil || len(dec) < 1 || len(dec) > 1024 || !utf8.Valid(dec) || base64.RawURLEncoding.EncodeToString(dec) != parts[1] {
			return nil, os.ErrInvalid
		}
		if i > 0 && !utf16Less(prev, parts[0]) {
			return nil, os.ErrInvalid
		}
		prev = parts[0]
		m[parts[0]] = inventoryEntry{parts[0], string(dec), parts[2][7:]}
	}
	return m, nil
}
func checkCoverage(in map[string]any) map[string]any {
	codes := []string{"line_parsed", "record_digest", "archive_path", "inventory_parsed", "path_listed", "manifest_available", "manifest_version", "manifest_digest", "line_present"}
	steps := make([]Step, 9)
	for i := range steps {
		steps[i] = Step{codes[i], "not_checked"}
	}
	outcome, code := "refused", "line_malformed"
	var path any
	linePath, _ := inputString(in, "line")
	lineBytes, e := os.ReadFile(linePath)
	if e != nil {
		steps[0].Status = "refused"
	}
	if e == nil {
		L, raw, e2 := readIndexLine(lineBytes)
		if e2 != nil {
			steps[0].Status = "refused"
		}
		if e2 == nil {
			typ, tok := L.Get("artifactType")
			ts, tsok := L.Get("timestamp")
			seal, sok := L.Get("sha256")
			key, kok := L.Get("key")
			typs, t1 := typ.(string)
			tss, t2 := ts.(string)
			seals, t3 := seal.(string)
			keys, t4 := key.(string)
			if tok && tsok && sok && kok && t1 && t2 && t3 && t4 && coverageLineType.MatchString(typs) && realTimestamp(tss) && len(seals) == 71 && seals[:7] == "sha256:" && isHex(seals[7:], 64, true) && keys != "" {
				steps[0].Status = "ok"
				recordPath, _ := inputString(in, "record")
				rb, re := os.ReadFile(recordPath)
				if re == nil && "sha256:"+shaBytes(rb) == seals {
					steps[1].Status = "ok"
					path = "manifest/" + typs + "/" + tss[:10] + ".jsonl"
					steps[2].Status = "ok"
					invPath, _ := inputString(in, "inventory")
					ib, ie := os.ReadFile(invPath)
					entries, ipe := parseInventory(ib)
					if ie == nil && ipe == nil {
						steps[3].Status = "ok"
						entry, listed := entries[path.(string)]
						if !listed {
							outcome, code = "not_covered", "path_not_listed"
							steps[4].Status = "not_covered"
						} else {
							steps[4].Status = "ok"
							dayPath, hasDay := inputString(in, "dayFile")
							db, dayReadError := os.ReadFile(dayPath)
							if !hasDay || dayReadError != nil {
								outcome, code = "not_checked", "manifest_unavailable"
								steps[5].Status = "not_checked"
							} else {
								steps[5].Status = "ok"
								version, _ := inputString(in, "dayFileVersion")
								if version != entry.Version {
									outcome, code = "refused", "manifest_version_mismatch"
									steps[6].Status = "refused"
								} else {
									steps[6].Status = "ok"
									if shaBytes(db) != entry.Digest {
										outcome, code = "refused", "manifest_digest_mismatch"
										steps[7].Status = "refused"
									} else {
										steps[7].Status = "ok"
										if len(db) == 0 || db[len(db)-1] != '\n' {
											outcome, code = "refused", "manifest_incomplete"
											steps[8].Status = "refused"
										} else {
											found := false
											for _, row := range bytes.Split(db[:len(db)-1], []byte{'\n'}) {
												if bytes.Equal(row, raw) {
													found = true
													break
												}
											}
											if found {
												outcome, code = "covered", "covered"
												steps[8].Status = "ok"
											} else {
												outcome, code = "not_covered", "line_absent"
												steps[8].Status = "not_covered"
											}
										}
									}
								}
							}
						}
					} else {
						steps[3].Status = "refused"
						outcome, code = "refused", "inventory_malformed"
					}
				} else {
					steps[1].Status = "refused"
					outcome, code = "refused", "record_digest_mismatch"
				}
			} else {
				steps[0].Status = "refused"
			}
		}
	}
	return map[string]any{"outcome": outcome, "code": code, "path": path, "steps": steps}
}
