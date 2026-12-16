// SPDX-License-Identifier: Apache-2.0
//
// Strict JSON, as the contract's §2.1 reads it, and the value model every check works on.
//
// A value is kept as JSON gives it: numbers as IEEE 754 doubles, strings as sequences of UTF-16 code
// units (held here in a "generalised UTF-8" form, so that a lone surrogate written as an escape survives),
// objects with their members in the file's order.
package main

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Kind is the JSON type of a value.
type Kind int

const (
	KNull Kind = iota
	KBool
	KNum
	KStr
	KArr
	KObj
)

// Value is one JSON value. A nil *Value means "absent" everywhere in this program; JSON null is a value.
type Value struct {
	K    Kind
	B    bool
	N    float64
	S    string
	A    []*Value
	Keys []string // an object's member names, in the file's order
	M    map[string]*Value
}

func vNull() *Value            { return &Value{K: KNull} }
func vBool(b bool) *Value      { return &Value{K: KBool, B: b} }
func vNum(n float64) *Value    { return &Value{K: KNum, N: n} }
func vStr(s string) *Value     { return &Value{K: KStr, S: s} }
func vArr(a ...*Value) *Value  { return &Value{K: KArr, A: a} }
func vObj(kv ...any) *Value {
	o := &Value{K: KObj, M: map[string]*Value{}}
	for i := 0; i+1 < len(kv); i += 2 {
		o.set(kv[i].(string), kv[i+1].(*Value))
	}
	return o
}

// orNull turns an absent value into JSON null ("only an absent value becomes null", §6.3).
func orNull(v *Value) *Value {
	if v == nil {
		return vNull()
	}
	return v
}

func (v *Value) set(k string, x *Value) {
	if _, ok := v.M[k]; !ok {
		v.Keys = append(v.Keys, k)
	}
	v.M[k] = x
}

func (v *Value) del(k string) {
	if v == nil || v.K != KObj {
		return
	}
	if _, ok := v.M[k]; !ok {
		return
	}
	delete(v.M, k)
	for i, x := range v.Keys {
		if x == k {
			v.Keys = append(v.Keys[:i:i], v.Keys[i+1:]...)
			break
		}
	}
}

// clone makes a deep copy, so that members can be left out of a comparison without touching what was read.
func (v *Value) clone() *Value {
	if v == nil {
		return nil
	}
	c := &Value{K: v.K, B: v.B, N: v.N, S: v.S}
	if v.K == KArr {
		c.A = make([]*Value, len(v.A))
		for i, x := range v.A {
			c.A[i] = x.clone()
		}
	}
	if v.K == KObj {
		c.M = make(map[string]*Value, len(v.M))
		c.Keys = append([]string(nil), v.Keys...)
		for k, x := range v.M {
			c.M[k] = x.clone()
		}
	}
	return c
}

func isObj(v *Value) bool  { return v != nil && v.K == KObj }
func isArr(v *Value) bool  { return v != nil && v.K == KArr }
func isStr(v *Value) bool  { return v != nil && v.K == KStr }
func isNull(v *Value) bool { return v != nil && v.K == KNull }
func isBool(v *Value) bool { return v != nil && v.K == KBool }
func isNum(v *Value) bool  { return v != nil && v.K == KNum }

func isStrEq(v *Value, s string) bool { return v != nil && v.K == KStr && v.S == s }

// get walks a path of own members. Any step that is not an object, or lacks the member, gives absent.
func get(v *Value, path ...string) *Value {
	for _, p := range path {
		if v == nil || v.K != KObj {
			return nil
		}
		v = v.M[p]
	}
	return v
}

// truthy is ECMAScript's ToBoolean, for the two places the text says "truthy" (Annex A.1, A.7).
func truthy(v *Value) bool {
	if v == nil {
		return false
	}
	switch v.K {
	case KNull:
		return false
	case KBool:
		return v.B
	case KNum:
		return v.N != 0 && !math.IsNaN(v.N)
	case KStr:
		return v.S != ""
	}
	return true
}

// deepEqual is the comparison of §6.3: the same own member names with equal values, whatever the member
// order; lists element by element; strings and numbers by value. Absent equals only absent.
func deepEqual(a, b *Value) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if a.K != b.K {
		return false
	}
	switch a.K {
	case KNull:
		return true
	case KBool:
		return a.B == b.B
	case KNum:
		return a.N == b.N
	case KStr:
		return a.S == b.S
	case KArr:
		if len(a.A) != len(b.A) {
			return false
		}
		for i := range a.A {
			if !deepEqual(a.A[i], b.A[i]) {
				return false
			}
		}
		return true
	case KObj:
		if len(a.M) != len(b.M) {
			return false
		}
		for k, x := range a.M {
			y, ok := b.M[k]
			if !ok || !deepEqual(x, y) {
				return false
			}
		}
		return true
	}
	return false
}

// firstDifference names where two values first differ, walking member names in sorted order (§6.3). It
// is for the reason sentence only; no code depends on it.
func firstDifference(path string, a, b *Value) string {
	if deepEqual(a, b) {
		return ""
	}
	if isObj(a) && isObj(b) {
		names := map[string]bool{}
		for k := range a.M {
			names[k] = true
		}
		for k := range b.M {
			names[k] = true
		}
		var all []string
		for k := range names {
			all = append(all, k)
		}
		sort.Strings(all)
		for _, k := range all {
			if d := firstDifference(path+"."+k, a.M[k], b.M[k]); d != "" {
				return d
			}
		}
	}
	if isArr(a) && isArr(b) && len(a.A) == len(b.A) {
		for i := range a.A {
			if d := firstDifference(path+"["+strconv.Itoa(i)+"]", a.A[i], b.A[i]); d != "" {
				return d
			}
		}
	}
	return strings.TrimPrefix(path, ".")
}

// ---------------------------------------------------------------------------------------------------
// Reading
// ---------------------------------------------------------------------------------------------------

// The reasons a file is unreadable (§2.1).
const (
	whyAbsent    = "absent"
	whyNotUTF8   = "not valid UTF-8"
	whyNoParse   = "does not parse"
	whyNotObject = "not a JSON object"
	whyTwice     = "names a member twice"
)

type parser struct {
	d     []byte
	i     int
	twice bool
	depth int
}

// parseJSON reads one JSON text strictly (RFC 8259): the bytes must be valid UTF-8, with no byte-order
// mark (U+FEFF is not JSON whitespace), and no object may name a member twice, at any depth. It returns
// the value, or the reason it is unreadable.
func parseJSON(data []byte) (*Value, string) {
	if !utf8.Valid(data) {
		return nil, whyNotUTF8
	}
	p := &parser{d: data}
	p.ws()
	v, ok := p.value()
	if !ok {
		return nil, whyNoParse
	}
	p.ws()
	if p.i != len(p.d) {
		return nil, whyNoParse
	}
	if p.twice {
		return nil, whyTwice
	}
	return v, ""
}

// parseJSONKeepingLast reads one JSON text as parseJSON does, but a member named twice keeps its last
// value and refuses nothing. It is for the commit-to-snapshot map alone (Annex A.3, G36): what refuses
// a map is listed exactly there, and a repeated member is not on the list.
func parseJSONKeepingLast(data []byte) (*Value, string) {
	if !utf8.Valid(data) {
		return nil, whyNotUTF8
	}
	p := &parser{d: data}
	p.ws()
	v, ok := p.value()
	if !ok {
		return nil, whyNoParse
	}
	p.ws()
	if p.i != len(p.d) {
		return nil, whyNoParse
	}
	return v, ""
}

// readObject reads a file that the contract means as an object. present is false when the file is absent.
func readObject(data []byte, present bool) (*Value, string) {
	if !present {
		return nil, whyAbsent
	}
	v, why := parseJSON(data)
	if why != "" {
		return nil, why
	}
	if v.K != KObj {
		return nil, whyNotObject
	}
	return v, ""
}

func (p *parser) ws() {
	for p.i < len(p.d) {
		switch p.d[p.i] {
		case ' ', '\t', '\n', '\r':
			p.i++
		default:
			return
		}
	}
}

func (p *parser) lit(s string) bool {
	if strings.HasPrefix(string(p.d[p.i:min(len(p.d), p.i+len(s))]), s) {
		p.i += len(s)
		return true
	}
	return false
}

func (p *parser) value() (*Value, bool) {
	if p.i >= len(p.d) {
		return nil, false
	}
	p.depth++
	defer func() { p.depth-- }()
	if p.depth > 10000 {
		return nil, false
	}
	switch c := p.d[p.i]; {
	case c == '{':
		p.i++
		o := &Value{K: KObj, M: map[string]*Value{}}
		p.ws()
		if p.i < len(p.d) && p.d[p.i] == '}' {
			p.i++
			return o, true
		}
		for {
			p.ws()
			if p.i >= len(p.d) || p.d[p.i] != '"' {
				return nil, false
			}
			k, ok := p.str()
			if !ok {
				return nil, false
			}
			p.ws()
			if p.i >= len(p.d) || p.d[p.i] != ':' {
				return nil, false
			}
			p.i++
			p.ws()
			v, ok := p.value()
			if !ok {
				return nil, false
			}
			if _, dup := o.M[k]; dup {
				p.twice = true
			}
			o.set(k, v)
			p.ws()
			if p.i >= len(p.d) {
				return nil, false
			}
			if p.d[p.i] == ',' {
				p.i++
				continue
			}
			if p.d[p.i] == '}' {
				p.i++
				return o, true
			}
			return nil, false
		}
	case c == '[':
		p.i++
		a := &Value{K: KArr, A: []*Value{}}
		p.ws()
		if p.i < len(p.d) && p.d[p.i] == ']' {
			p.i++
			return a, true
		}
		for {
			p.ws()
			v, ok := p.value()
			if !ok {
				return nil, false
			}
			a.A = append(a.A, v)
			p.ws()
			if p.i >= len(p.d) {
				return nil, false
			}
			if p.d[p.i] == ',' {
				p.i++
				continue
			}
			if p.d[p.i] == ']' {
				p.i++
				return a, true
			}
			return nil, false
		}
	case c == '"':
		s, ok := p.str()
		if !ok {
			return nil, false
		}
		return vStr(s), true
	case c == 't':
		if p.lit("true") {
			return vBool(true), true
		}
		return nil, false
	case c == 'f':
		if p.lit("false") {
			return vBool(false), true
		}
		return nil, false
	case c == 'n':
		if p.lit("null") {
			return vNull(), true
		}
		return nil, false
	case c == '-' || (c >= '0' && c <= '9'):
		return p.num()
	}
	return nil, false
}

func (p *parser) num() (*Value, bool) {
	start := p.i
	digits := func() int {
		n := 0
		for p.i < len(p.d) && p.d[p.i] >= '0' && p.d[p.i] <= '9' {
			p.i++
			n++
		}
		return n
	}
	if p.i < len(p.d) && p.d[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.d) {
		return nil, false
	}
	if p.d[p.i] == '0' {
		p.i++
	} else if p.d[p.i] >= '1' && p.d[p.i] <= '9' {
		digits()
	} else {
		return nil, false
	}
	if p.i < len(p.d) && p.d[p.i] == '.' {
		p.i++
		if digits() == 0 {
			return nil, false
		}
	}
	if p.i < len(p.d) && (p.d[p.i] == 'e' || p.d[p.i] == 'E') {
		p.i++
		if p.i < len(p.d) && (p.d[p.i] == '+' || p.d[p.i] == '-') {
			p.i++
		}
		if digits() == 0 {
			return nil, false
		}
	}
	// The nearest double, as IEEE 754 round-to-nearest-even gives it; out of range is an infinity, as in
	// ECMAScript's JSON.parse.
	f, _ := strconv.ParseFloat(string(p.d[start:p.i]), 64)
	return vNum(f), true
}

func hexVal(c byte) (uint16, bool) {
	switch {
	case c >= '0' && c <= '9':
		return uint16(c - '0'), true
	case c >= 'a' && c <= 'f':
		return uint16(c-'a') + 10, true
	case c >= 'A' && c <= 'F':
		return uint16(c-'A') + 10, true
	}
	return 0, false
}

// appendUnit writes one UTF-16 code unit that stands alone (a basic-plane character or a lone surrogate)
// in the three-byte form.
func appendUnit(out []byte, u uint16) []byte {
	switch {
	case u < 0x80:
		return append(out, byte(u))
	case u < 0x800:
		return append(out, 0xC0|byte(u>>6), 0x80|byte(u&0x3F))
	}
	return append(out, 0xE0|byte(u>>12), 0x80|byte((u>>6)&0x3F), 0x80|byte(u&0x3F))
}

// str reads a JSON string. Escapes are undone, so "a" and "a" are the same name. A surrogate pair
// written as two escapes becomes its one character; a surrogate written alone is kept as it is.
func (p *parser) str() (string, bool) {
	p.i++ // the opening quote
	var out []byte
	var pending uint16 // a high surrogate waiting for its low one
	flush := func() {
		if pending != 0 {
			out = appendUnit(out, pending)
			pending = 0
		}
	}
	for {
		if p.i >= len(p.d) {
			return "", false
		}
		c := p.d[p.i]
		switch {
		case c == '"':
			p.i++
			flush()
			return string(out), true
		case c < 0x20:
			return "", false
		case c == '\\':
			p.i++
			if p.i >= len(p.d) {
				return "", false
			}
			e := p.d[p.i]
			p.i++
			var unit uint16
			switch e {
			case '"':
				unit = '"'
			case '\\':
				unit = '\\'
			case '/':
				unit = '/'
			case 'b':
				unit = 8
			case 'f':
				unit = 12
			case 'n':
				unit = 10
			case 'r':
				unit = 13
			case 't':
				unit = 9
			case 'u':
				if p.i+4 > len(p.d) {
					return "", false
				}
				for k := 0; k < 4; k++ {
					h, ok := hexVal(p.d[p.i+k])
					if !ok {
						return "", false
					}
					unit = unit<<4 | h
				}
				p.i += 4
			default:
				return "", false
			}
			switch {
			case unit >= 0xDC00 && unit <= 0xDFFF && pending != 0:
				r := 0x10000 + (rune(pending)-0xD800)<<10 + (rune(unit) - 0xDC00)
				pending = 0
				out = utf8.AppendRune(out, r)
			case unit >= 0xD800 && unit <= 0xDBFF:
				flush()
				pending = unit
			default:
				flush()
				out = appendUnit(out, unit)
			}
		default:
			flush()
			out = append(out, c)
			p.i++
		}
	}
}

// ---------------------------------------------------------------------------------------------------
// Strings as ECMAScript sees them
// ---------------------------------------------------------------------------------------------------

// nextPoint reads one code point of a string held as above: a Unicode scalar value, or a lone surrogate.
func nextPoint(s string, i int) (rune, int) {
	r, size := utf8.DecodeRuneInString(s[i:])
	if r == utf8.RuneError && size == 1 {
		if i+2 < len(s) && s[i] == 0xED && s[i+1] >= 0xA0 && s[i+1] <= 0xBF && s[i+2] >= 0x80 && s[i+2] <= 0xBF {
			return rune(s[i]&0x0F)<<12 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F), 3
		}
	}
	return r, size
}

// codePoints counts code points, as the schemas' minLength does (§2.2).
func codePoints(s string) int {
	n := 0
	for i := 0; i < len(s); {
		_, size := nextPoint(s, i)
		i += size
		n++
	}
	return n
}

// utf16Units gives a string's UTF-16 code units, for the one order the text defines in them (§6.2).
func utf16Units(s string) []uint16 {
	var out []uint16
	for i := 0; i < len(s); {
		r, size := nextPoint(s, i)
		i += size
		if r >= 0x10000 {
			r -= 0x10000
			out = append(out, uint16(0xD800+(r>>10)), uint16(0xDC00+(r&0x3FF)))
		} else {
			out = append(out, uint16(r))
		}
	}
	return out
}

// compareUTF16 orders two strings as sequences of UTF-16 code units.
func compareUTF16(a, b string) int {
	x, y := utf16Units(a), utf16Units(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			if x[i] < y[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(x) < len(y):
		return -1
	case len(x) > len(y):
		return 1
	}
	return 0
}

// arrayIndex says whether a member name is an ECMAScript array index: the canonical decimal form of an
// integer from 0 to 2^32 - 2.
func arrayIndex(s string) (uint64, bool) {
	if s == "" || len(s) > 10 {
		return 0, false
	}
	if s[0] == '0' && len(s) > 1 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil || n > 4294967294 {
		return 0, false
	}
	return n, true
}

// ownKeyOrder is ECMAScript's own-key order: array-index names first, in increasing numeric order, then
// every other name in the file's order (§6.4, check 9; G33).
func ownKeyOrder(keys []string) []string {
	type ix struct {
		n uint64
		k string
	}
	var idx []ix
	var rest []string
	for _, k := range keys {
		if n, ok := arrayIndex(k); ok {
			idx = append(idx, ix{n, k})
		} else {
			rest = append(rest, k)
		}
	}
	sort.SliceStable(idx, func(i, j int) bool { return idx[i].n < idx[j].n })
	out := make([]string, 0, len(keys))
	for _, x := range idx {
		out = append(out, x.k)
	}
	return append(out, rest...)
}

// jsNumber is ECMA-262's Number::toString, radix 10.
func jsNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case f == 0:
		return "0"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	sign := ""
	if f < 0 {
		sign = "-"
		f = -f
	}
	// The shortest digits that read back as the same double, and their decimal exponent.
	e := strconv.FormatFloat(f, 'e', -1, 64)
	mant, expS, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expS)
	digits := strings.Replace(mant, ".", "", 1)
	k := len(digits)
	n := exp + 1
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k)
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:]
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits
	}
	es := strconv.Itoa(n - 1)
	if n-1 > 0 {
		es = "+" + es
	}
	if k == 1 {
		return sign + digits + "e" + es
	}
	return sign + digits[:1] + "." + digits[1:] + "e" + es
}

const hexDigits = "0123456789abcdef"

// jsQuote is ECMA-262's QuoteJSONString.
func jsQuote(sb *strings.Builder, s string) {
	sb.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := nextPoint(s, i)
		switch {
		case r == '"':
			sb.WriteString(`\"`)
		case r == '\\':
			sb.WriteString(`\\`)
		case r == 8:
			sb.WriteString(`\b`)
		case r == 12:
			sb.WriteString(`\f`)
		case r == 10:
			sb.WriteString(`\n`)
		case r == 13:
			sb.WriteString(`\r`)
		case r == 9:
			sb.WriteString(`\t`)
		case r < 0x20 || (r >= 0xD800 && r <= 0xDFFF):
			sb.WriteString(`\u`)
			sb.WriteByte(hexDigits[(r>>12)&0xF])
			sb.WriteByte(hexDigits[(r>>8)&0xF])
			sb.WriteByte(hexDigits[(r>>4)&0xF])
			sb.WriteByte(hexDigits[r&0xF])
		default:
			sb.WriteString(s[i : i+size])
		}
		i += size
	}
	sb.WriteByte('"')
}

// jsStringify is ECMA-262's JSON.stringify(value) with no indent, over a value read from JSON: members
// in ECMAScript's own-key order (the order the file carries them, array-index names first).
func jsStringify(sb *strings.Builder, v *Value) {
	switch v.K {
	case KNull:
		sb.WriteString("null")
	case KBool:
		if v.B {
			sb.WriteString("true")
		} else {
			sb.WriteString("false")
		}
	case KNum:
		if math.IsInf(v.N, 0) || math.IsNaN(v.N) {
			sb.WriteString("null")
		} else {
			sb.WriteString(jsNumber(v.N))
		}
	case KStr:
		jsQuote(sb, v.S)
	case KArr:
		sb.WriteByte('[')
		for i, x := range v.A {
			if i > 0 {
				sb.WriteByte(',')
			}
			jsStringify(sb, x)
		}
		sb.WriteByte(']')
	case KObj:
		sb.WriteByte('{')
		for i, k := range ownKeyOrder(v.Keys) {
			if i > 0 {
				sb.WriteByte(',')
			}
			jsQuote(sb, k)
			sb.WriteByte(':')
			jsStringify(sb, v.M[k])
		}
		sb.WriteByte('}')
	}
}

// jsToString is ECMAScript's ToString of a JSON value, used where the text says "as text" (Annex A.6).
func jsToString(v *Value) string {
	switch v.K {
	case KNull:
		return "null"
	case KBool:
		if v.B {
			return "true"
		}
		return "false"
	case KNum:
		return jsNumber(v.N)
	case KStr:
		return v.S
	case KArr:
		parts := make([]string, len(v.A))
		for i, x := range v.A {
			if x.K != KNull {
				parts[i] = jsToString(x)
			}
		}
		return strings.Join(parts, ",")
	}
	return "[object Object]"
}

// toGo turns a value into what encoding/json prints, for this program's own output only.
func toGo(v *Value) any {
	if v == nil {
		return nil
	}
	switch v.K {
	case KBool:
		return v.B
	case KNum:
		if math.IsInf(v.N, 0) || math.IsNaN(v.N) {
			return nil
		}
		return v.N
	case KStr:
		return strings.ToValidUTF8(v.S, "�")
	case KArr:
		out := make([]any, len(v.A))
		for i, x := range v.A {
			out[i] = toGo(x)
		}
		return out
	case KObj:
		out := map[string]any{}
		for k, x := range v.M {
			out[strings.ToValidUTF8(k, "�")] = toGo(x)
		}
		return out
	}
	return nil
}
