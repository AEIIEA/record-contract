package main

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Object preserves JSON member order as well as values. Strings may contain WTF-8
// internally so that an escaped, unpaired UTF-16 surrogate is not lost.
type Object struct {
	Keys []string
	Vals map[string]any
}

func newObject() *Object { return &Object{Vals: make(map[string]any)} }
func (o *Object) Set(k string, v any) {
	if _, ok := o.Vals[k]; !ok {
		o.Keys = append(o.Keys, k)
	}
	o.Vals[k] = v
}
func (o *Object) Get(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.Vals[k]
	return v, ok
}
func asObject(v any) (*Object, bool) { o, ok := v.(*Object); return o, ok }
func asArray(v any) ([]any, bool)    { a, ok := v.([]any); return a, ok }
func asString(v any) (string, bool)  { s, ok := v.(string); return s, ok }

func getPath(v any, path ...string) (any, bool) {
	cur := v
	for _, p := range path {
		o, ok := cur.(*Object)
		if !ok {
			return nil, false
		}
		cur, ok = o.Get(p)
		if !ok {
			return nil, false
		}
	}
	return cur, true
}
func valueOrNull(v any, ok bool) any {
	if !ok {
		return nil
	}
	return v
}

type jsonParser struct {
	b              []byte
	i              int
	allowDuplicate bool
}

func parseJSON(data []byte, objectRequired bool) (any, error) {
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("not valid UTF-8")
	}
	if len(data) >= 3 && bytes.Equal(data[:3], []byte{0xef, 0xbb, 0xbf}) {
		return nil, fmt.Errorf("byte-order mark")
	}
	p := &jsonParser{b: data}
	p.ws()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fmt.Errorf("trailing JSON")
	}
	if objectRequired {
		if _, ok := v.(*Object); !ok {
			return nil, fmt.Errorf("not a JSON object")
		}
	}
	return v, nil
}

// parseMapJSON follows Annex A.3/G36: the commit map uses JSON.parse
// semantics, so invalid UTF-8 is replaced and a repeated member keeps its last value.
func parseMapJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		data = bytes.ToValidUTF8(data, []byte("\uFFFD"))
	}
	if len(data) >= 3 && bytes.Equal(data[:3], []byte{0xef, 0xbb, 0xbf}) {
		return nil, fmt.Errorf("byte-order mark")
	}
	p := &jsonParser{b: data, allowDuplicate: true}
	p.ws()
	v, err := p.value()
	if err != nil {
		return nil, err
	}
	p.ws()
	if p.i != len(p.b) {
		return nil, fmt.Errorf("trailing JSON")
	}
	if _, ok := v.(*Object); !ok {
		return nil, fmt.Errorf("not a JSON object")
	}
	return v, nil
}
func (p *jsonParser) ws() {
	for p.i < len(p.b) {
		switch p.b[p.i] {
		case ' ', '\t', '\r', '\n':
			p.i++
		default:
			return
		}
	}
}
func (p *jsonParser) value() (any, error) {
	if p.i >= len(p.b) {
		return nil, fmt.Errorf("value absent")
	}
	switch p.b[p.i] {
	case '{':
		return p.object()
	case '[':
		return p.array()
	case '"':
		return p.str()
	case 't':
		if p.literal("true") {
			return true, nil
		}
	case 'f':
		if p.literal("false") {
			return false, nil
		}
	case 'n':
		if p.literal("null") {
			return nil, nil
		}
	default:
		if p.b[p.i] == '-' || (p.b[p.i] >= '0' && p.b[p.i] <= '9') {
			return p.number()
		}
	}
	return nil, fmt.Errorf("invalid JSON at byte %d", p.i)
}
func (p *jsonParser) literal(s string) bool {
	if len(p.b)-p.i >= len(s) && string(p.b[p.i:p.i+len(s)]) == s {
		p.i += len(s)
		return true
	}
	return false
}
func (p *jsonParser) object() (any, error) {
	p.i++
	o := newObject()
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == '}' {
		p.i++
		return o, nil
	}
	for {
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != '"' {
			return nil, fmt.Errorf("object name expected")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, exists := o.Vals[k.(string)]; exists && !p.allowDuplicate {
			return nil, fmt.Errorf("member named twice")
		}
		p.ws()
		if p.i >= len(p.b) || p.b[p.i] != ':' {
			return nil, fmt.Errorf("colon expected")
		}
		p.i++
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		o.Set(k.(string), v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, fmt.Errorf("object unterminated")
		}
		if p.b[p.i] == '}' {
			p.i++
			return o, nil
		}
		if p.b[p.i] != ',' {
			return nil, fmt.Errorf("comma expected")
		}
		p.i++
	}
}
func (p *jsonParser) array() (any, error) {
	p.i++
	a := []any{}
	p.ws()
	if p.i < len(p.b) && p.b[p.i] == ']' {
		p.i++
		return a, nil
	}
	for {
		p.ws()
		v, err := p.value()
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.ws()
		if p.i >= len(p.b) {
			return nil, fmt.Errorf("array unterminated")
		}
		if p.b[p.i] == ']' {
			p.i++
			return a, nil
		}
		if p.b[p.i] != ',' {
			return nil, fmt.Errorf("comma expected")
		}
		p.i++
	}
}
func appendWTF8(buf []byte, u uint16) []byte {
	return append(buf, byte(0xe0|(u>>12)), byte(0x80|((u>>6)&0x3f)), byte(0x80|(u&0x3f)))
}
func (p *jsonParser) str() (any, error) {
	p.i++
	out := []byte{}
	for p.i < len(p.b) {
		c := p.b[p.i]
		if c == '"' {
			p.i++
			return string(out), nil
		}
		if c < 0x20 {
			return nil, fmt.Errorf("control in string")
		}
		if c == '\\' {
			p.i++
			if p.i >= len(p.b) {
				return nil, fmt.Errorf("escape unterminated")
			}
			e := p.b[p.i]
			p.i++
			switch e {
			case '"', '\\', '/':
				out = append(out, e)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				u, err := p.hex4()
				if err != nil {
					return nil, err
				}
				paired := false
				if u >= 0xd800 && u <= 0xdbff && p.i+6 <= len(p.b) && p.b[p.i] == '\\' && p.b[p.i+1] == 'u' {
					save := p.i
					p.i += 2
					u2, e2 := p.hex4()
					if e2 == nil && u2 >= 0xdc00 && u2 <= 0xdfff {
						r := utf16.DecodeRune(rune(u), rune(u2))
						var tmp [4]byte
						n := utf8.EncodeRune(tmp[:], r)
						out = append(out, tmp[:n]...)
						paired = true
					} else {
						p.i = save
					}
				}
				if !paired {
					if u >= 0xd800 && u <= 0xdfff {
						out = appendWTF8(out, u)
					} else {
						var tmp [4]byte
						n := utf8.EncodeRune(tmp[:], rune(u))
						out = append(out, tmp[:n]...)
					}
				}
			default:
				return nil, fmt.Errorf("unknown escape")
			}
		} else {
			r, n := utf8.DecodeRune(p.b[p.i:])
			if r == utf8.RuneError && n == 1 {
				return nil, fmt.Errorf("UTF-8")
			}
			out = append(out, p.b[p.i:p.i+n]...)
			p.i += n
		}
	}
	return nil, fmt.Errorf("string unterminated")
}
func (p *jsonParser) hex4() (uint16, error) {
	if p.i+4 > len(p.b) {
		return 0, fmt.Errorf("short unicode escape")
	}
	var u uint16
	for j := 0; j < 4; j++ {
		c := p.b[p.i+j]
		u <<= 4
		switch {
		case c >= '0' && c <= '9':
			u |= uint16(c - '0')
		case c >= 'a' && c <= 'f':
			u |= uint16(c - 'a' + 10)
		case c >= 'A' && c <= 'F':
			u |= uint16(c - 'A' + 10)
		default:
			return 0, fmt.Errorf("bad unicode escape")
		}
	}
	p.i += 4
	return u, nil
}
func (p *jsonParser) number() (any, error) {
	start := p.i
	if p.b[p.i] == '-' {
		p.i++
	}
	if p.i >= len(p.b) {
		return nil, fmt.Errorf("number")
	}
	if p.b[p.i] == '0' {
		p.i++
	} else if p.b[p.i] >= '1' && p.b[p.i] <= '9' {
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
	} else {
		return nil, fmt.Errorf("number")
	}
	if p.i < len(p.b) && p.b[p.i] == '.' {
		p.i++
		n := p.i
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
		if n == p.i {
			return nil, fmt.Errorf("fraction")
		}
	}
	if p.i < len(p.b) && (p.b[p.i] == 'e' || p.b[p.i] == 'E') {
		p.i++
		if p.i < len(p.b) && (p.b[p.i] == '+' || p.b[p.i] == '-') {
			p.i++
		}
		n := p.i
		for p.i < len(p.b) && p.b[p.i] >= '0' && p.b[p.i] <= '9' {
			p.i++
		}
		if n == p.i {
			return nil, fmt.Errorf("exponent")
		}
	}
	f, err := strconv.ParseFloat(string(p.b[start:p.i]), 64)
	if err != nil && !math.IsInf(f, 0) {
		return nil, err
	}
	return f, nil
}

// stringUnits decodes ordinary UTF-8 and the parser's WTF-8 surrogate encoding.
func stringUnits(s string) []uint16 {
	out := []uint16{}
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] >= 0xed && s[i] <= 0xed && s[i+1] >= 0xa0 && s[i+1] <= 0xbf {
			u := uint16(s[i]&0x0f)<<12 | uint16(s[i+1]&0x3f)<<6 | uint16(s[i+2]&0x3f)
			out = append(out, u)
			i += 3
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			out = append(out, 0xfffd)
			i++
		} else if r > 0xffff {
			u1, u2 := utf16.EncodeRune(r)
			out = append(out, uint16(u1), uint16(u2))
			i += n
		} else {
			out = append(out, uint16(r))
			i += n
		}
	}
	return out
}
func utf16Less(a, b string) bool {
	aa, bb := stringUnits(a), stringUnits(b)
	for i := 0; i < len(aa) && i < len(bb); i++ {
		if aa[i] != bb[i] {
			return aa[i] < bb[i]
		}
	}
	return len(aa) < len(bb)
}
func codePointLength(s string) int {
	n := 0
	u := stringUnits(s)
	for i := 0; i < len(u); i++ {
		n++
		if u[i] >= 0xd800 && u[i] <= 0xdbff && i+1 < len(u) && u[i+1] >= 0xdc00 && u[i+1] <= 0xdfff {
			i++
		}
	}
	return n
}

func deepEqual(a, b any) bool {
	switch x := a.(type) {
	case nil:
		return b == nil
	case string:
		y, ok := b.(string)
		return ok && x == y
	case bool:
		y, ok := b.(bool)
		return ok && x == y
	case float64:
		y, ok := b.(float64)
		return ok && x == y
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !deepEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	case *Object:
		y, ok := b.(*Object)
		if !ok || len(x.Vals) != len(y.Vals) {
			return false
		}
		for k, v := range x.Vals {
			w, ok := y.Vals[k]
			if !ok || !deepEqual(v, w) {
				return false
			}
		}
		return true
	default:
		return false
	}
}
func clone(v any) any {
	switch x := v.(type) {
	case *Object:
		o := newObject()
		for _, k := range x.Keys {
			o.Set(k, clone(x.Vals[k]))
		}
		return o
	case []any:
		a := make([]any, len(x))
		for i := range x {
			a[i] = clone(x[i])
		}
		return a
	default:
		return x
	}
}
func deletePath(v any, path ...string) {
	if len(path) == 0 {
		return
	}
	o, ok := v.(*Object)
	if !ok {
		return
	}
	if len(path) == 1 {
		delete(o.Vals, path[0])
		for i, k := range o.Keys {
			if k == path[0] {
				o.Keys = append(o.Keys[:i], o.Keys[i+1:]...)
				break
			}
		}
		return
	}
	if child, ok := o.Vals[path[0]]; ok {
		deletePath(child, path[1:]...)
	}
}

func jsStringify(v any) string {
	var b strings.Builder
	var write func(any)
	quote := func(s string) {
		b.WriteByte('"')
		u := stringUnits(s)
		for i := 0; i < len(u); i++ {
			c := u[i]
			switch c {
			case '"':
				b.WriteString("\\\"")
			case '\\':
				b.WriteString("\\\\")
			case 8:
				b.WriteString("\\b")
			case 9:
				b.WriteString("\\t")
			case 10:
				b.WriteString("\\n")
			case 12:
				b.WriteString("\\f")
			case 13:
				b.WriteString("\\r")
			default:
				if c < 0x20 || c >= 0xd800 && c <= 0xdfff {
					if c >= 0xd800 && c <= 0xdbff && i+1 < len(u) && u[i+1] >= 0xdc00 && u[i+1] <= 0xdfff {
						r := utf16.DecodeRune(rune(c), rune(u[i+1]))
						b.WriteRune(r)
						i++
					} else {
						fmt.Fprintf(&b, "\\u%04x", c)
					}
				} else {
					b.WriteRune(rune(c))
				}
			}
		}
		b.WriteByte('"')
	}
	write = func(v any) {
		switch x := v.(type) {
		case nil:
			b.WriteString("null")
		case string:
			quote(x)
		case bool:
			if x {
				b.WriteString("true")
			} else {
				b.WriteString("false")
			}
		case float64:
			b.WriteString(jsNumber(x))
		case []any:
			b.WriteByte('[')
			for i, e := range x {
				if i > 0 {
					b.WriteByte(',')
				}
				write(e)
			}
			b.WriteByte(']')
		case *Object:
			b.WriteByte('{')
			n := 0
			for _, k := range x.Keys {
				if n > 0 {
					b.WriteByte(',')
				}
				n++
				quote(k)
				b.WriteByte(':')
				write(x.Vals[k])
			}
			b.WriteByte('}')
		}
	}
	write(v)
	return b.String()
}
func jsNumber(f float64) string {
	if f == 0 {
		return "0"
	}
	neg := f < 0
	if neg {
		f = -f
	}
	s := strconv.FormatFloat(f, 'e', -1, 64)
	parts := strings.Split(s, "e")
	mant := parts[0]
	exp, _ := strconv.Atoi(parts[1])
	digits := strings.ReplaceAll(mant, ".", "")
	var out string
	if exp >= -6 && exp < 21 {
		if exp >= 0 {
			if exp+1 >= len(digits) {
				out = digits + strings.Repeat("0", exp+1-len(digits))
			} else {
				out = digits[:exp+1] + "." + digits[exp+1:]
			}
		} else {
			out = "0." + strings.Repeat("0", -exp-1) + digits
		}
	} else {
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		if exp >= 0 {
			out += fmt.Sprintf("e+%d", exp)
		} else {
			out += fmt.Sprintf("e-%d", -exp)
		}
	}
	if neg {
		return "-" + out
	}
	return out
}
func truthy(v any, ok bool) bool {
	if !ok || v == nil {
		return false
	}
	switch x := v.(type) {
	case bool:
		return x
	case float64:
		return x != 0 && !math.IsNaN(x)
	case string:
		return x != ""
	default:
		return true
	}
}
