// SPDX-License-Identifier: Apache-2.0
package main

import (
	"strings"
	"testing"
)

func TestJSNumber(t *testing.T) {
	cases := map[float64]string{
		0: "0", 1: "1", -1.5: "-1.5", 1e21: "1e+21", 1e20: "100000000000000000000", 1e-6: "0.000001",
		1e-7: "1e-7", 1.5e-7: "1.5e-7", 123456789012345680000: "123456789012345680000",
		9007199254740993: "9007199254740992", 0.1: "0.1", 1.25e25: "1.25e+25", 5e-324: "5e-324",
	}
	for f, want := range cases {
		if got := jsNumber(f); got != want {
			t.Errorf("jsNumber(%v) = %s, want %s", f, got, want)
		}
	}
}

func TestStrictJSON(t *testing.T) {
	bad := map[string]string{
		"\xef\xbb\xbf{}":         whyNoParse,
		"{\"a\":1,\"\\u0061\":2}": whyTwice,
		"{\"a\":\"\xff\"}":       whyNotUTF8,
		"[]":                     whyNotObject,
		"null":                   whyNotObject,
		"{\"a\":01}":             whyNoParse,
		"{\"a\":1,}":             whyNoParse,
		"{\"a\":{\"b\":1,\"b\":2}}": whyTwice,
	}
	for text, want := range bad {
		if _, why := readObject([]byte(text), true); why != want {
			t.Errorf("%q: %q, want %q", text, why, want)
		}
	}
	v, why := readObject([]byte(`{"a":"\ud83d\ude00","b":"\ud83d","2":1,"x":9007199254740993}`), true)
	if why != "" {
		t.Fatal(why)
	}
	var sb strings.Builder
	jsStringify(&sb, v)
	if got, want := sb.String(), "{\"2\":1,\"a\":\"\U0001F600\",\"b\":\"\\ud83d\",\"x\":9007199254740992}"; got != want {
		t.Errorf("stringify: %s, want %s", got, want)
	}
}

func TestOrders(t *testing.T) {
	if compareUTF16("\U00010000", "\uFFFF") >= 0 {
		t.Error("U+10000 must sort before U+FFFF in UTF-16 code units")
	}
	got := strings.Join(ownKeyOrder([]string{"x", "10", "2", "02", "4294967295", "0"}), ",")
	if got != "0,2,10,x,02,4294967295" {
		t.Error("own-key order:", got)
	}
}

func TestDatesAndNames(t *testing.T) {
	for s, want := range map[string]bool{
		"2026-11-18T09:30:00.000Z": true, "2026-02-29T00:00:00.000Z": false, "2028-02-29T00:00:00.000Z": true,
		"2026-11-18T24:00:00.000Z": false, "2026-11-18T23:59:60.000Z": false, "0000-01-01T00:00:00.000Z": true,
		"2026-11-18T09:30:00Z": false,
	} {
		if realInstantExact(vStr(s)) != want {
			t.Error("realInstantExact", s)
		}
	}
	for s, want := range map[string]bool{
		"2026-10-11T18:40:00.000Z": true, "2026-10-11T18:40Z": true, "2026-10-11T18:40:00+23:59": true,
		"2026-10-11T18:40:00+24:00": false, "2026-10-11": false, "2026-02-30T18:40:00Z": false,
		"2026-10-11T18:40:00.00Z": false, "2026-10-11T18:40:00": false,
	} {
		if validGeneratedAt(vStr(s)) != want {
			t.Error("validGeneratedAt", s)
		}
	}
	if s, _ := slugFromValue(vStr("K\u212Aſé — Topic: 50%")); s != "k-topic-50-" {
		t.Error("slug:", s)
	}
	if idTail("sym_x_") != "sym_x_" || idTail("nounderscore") != "nounderscore" || idTail("a_b") != "b" {
		t.Error("idTail")
	}
	for v, want := range map[string]bool{"0.3.0": true, "0.03.0": true, "0.2.9": false, "1.0.0": true, "v0.3.0": false, "0.3": false} {
		if contractAtOrAfter030(vStr(v)) != want {
			t.Error("contractAtOrAfter030", v)
		}
	}
}

// Round two: the rules the text of 22 Nov decides.

func TestNamesRealDayWholeForm(t *testing.T) {
	for s, want := range map[string]bool{
		"2026-10-11T15:13:06.561Z": true, "2026-10-11T15:13:06Z": true, "2026-10-11T15:13:06.5Z": true,
		"2026-10-11T15:13:06.561Zjunk": false, "2026-10-11T15:13:06+00:00": false, "2026-10-11T15:13:06": false,
		"2026-02-30T15:13:06Z": false, "2026-10-11T25:61:61Z": false, "2026-10-11T15:13:06.Z": false,
		"2026-10-11T15:13:06Z\n": false,
	} {
		if namesRealDay(vStr(s)) != want {
			t.Error("namesRealDay", s)
		}
	}
	if namesRealDay(vNum(5)) || namesRealDay(nil) {
		t.Error("a timestamp that is not text names no day")
	}
}

func TestHistoricalPrefix(t *testing.T) {
	for typ, want := range map[string]string{
		"web_crawl_session": "web-crawl", "ocr_document": "ocr-document", "symposium_session": "symposium",
		"source_capture": "source-capture", "reading": "reading", "model_snapshot": "model-snapshot",
		"x_session_session": "x-session", "": "artifact", "_session": "",
	} {
		if got := historicalPrefix(vStr(typ)); got != want {
			t.Errorf("historicalPrefix(%q) = %q, want %q", typ, got, want)
		}
	}
	if historicalPrefix(nil) != "artifact" || historicalPrefix(vNull()) != "artifact" {
		t.Error("an absent type gives artifact")
	}
}

func TestMap(t *testing.T) {
	c := strings.Repeat("a", 40)
	h := strings.Repeat("b", 64)
	good := `{"mapVersion":"0.1","path":"symposium/src/instrument-fingerprints.json","scope":{"heads":["` + c + `"],"rule":"x"},"commits":{"` + c + `":"` + h + `"},"more":[1]}`
	if _, why := readMap([]byte(good)); why != "" {
		t.Error("a whole map is refused:", why)
	}
	twice := strings.Replace(good, `"more":[1]`, `"mapVersion":"0.1"`, 1)
	if _, why := readMap([]byte(twice)); why != "" {
		t.Error("a repeated member refuses the map:", why)
	}
	for name, bad := range map[string]string{
		"not JSON":          good[:len(good)-1],
		"a list":            "[" + good + "]",
		"mapVersion":        strings.Replace(good, `"0.1"`, `"0.2"`, 1),
		"scope not object":  strings.Replace(good, `{"heads":["`+c+`"],"rule":"x"}`, `[]`, 1),
		"heads empty":       strings.Replace(good, `["`+c+`"]`, `[]`, 1),
		"commits a list":    strings.Replace(good, `{"`+c+`":"`+h+`"}`, `[]`, 1),
		"a value not a hex": strings.Replace(good, h, "absentx", 1),
		"a byte-order mark": "\xef\xbb\xbf" + good,
		"not UTF-8":         strings.Replace(good, `"x"`, "\"\xff\"", 1),
	} {
		if _, why := readMap([]byte(bad)); why == "" {
			t.Error("a map is not refused:", name)
		}
	}
}
