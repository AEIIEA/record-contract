// SPDX-License-Identifier: Apache-2.0
//
// The checker's own copies of the published schemas (§6.5), and the subset of JSON Schema they use.
package main

import (
	"embed"
	"fmt"
	"math"
	"regexp"
)

// The published schemas, each named by the SHA-256 of its exact bytes: this checker's own copies, checked
// against their names before use (§6.5).
//
//go:embed published/*.json
var publishedFS embed.FS

type published struct {
	bytes  []byte
	schema *Value
}

var publishedCache = map[string]*published{}

// publishedSchema gives this checker's copy of a published schema, after checking it hashes to its name.
func publishedSchema(fp string) (*published, error) {
	if p, ok := publishedCache[fp]; ok {
		return p, nil
	}
	b, err := publishedFS.ReadFile("published/" + fp + ".json")
	if err != nil {
		return nil, fmt.Errorf("the checker holds no published schema %s", fp)
	}
	if sha256Hex(b) != fp {
		return nil, fmt.Errorf("the checker's copy of schema %s does not hash to its name", fp)
	}
	v, why := readObject(b, true)
	if why != "" {
		return nil, fmt.Errorf("the checker's copy of schema %s is unreadable: %s", fp, why)
	}
	p := &published{bytes: b, schema: v}
	publishedCache[fp] = p
	return p, nil
}

// publishedTitle names a published schema that some bytes are a copy of, or "" when they are none.
func publishedTitle(b []byte) string {
	fp := sha256Hex(b)
	if p, err := publishedSchema(fp); err == nil {
		if t := get(p.schema, "title"); isStr(t) {
			return t.S
		}
		return fp
	}
	return ""
}

// schemaRefused is a keyword this evaluator does not evaluate: a defect, surfacing as check_threw.
type schemaRefused struct{ keyword string }

func (e schemaRefused) Error() string {
	return "the schema uses a keyword this checker does not evaluate: " + e.keyword
}

var annotations = map[string]bool{
	"$schema": true, "$id": true, "$comment": true, "title": true, "description": true, "examples": true,
}

var patternCache = map[string]*regexp.Regexp{}

func compilePattern(p string) (*regexp.Regexp, error) {
	if re, ok := patternCache[p]; ok {
		return re, nil
	}
	// The published patterns are ECMAScript regular expressions that RE2 reads the same way: character
	// classes, counted repetition, groups and anchors. Without the multi-line flag, '$' matches only at
	// the very end of the text, never before a final newline (§2.2).
	re, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	patternCache[p] = re
	return re, nil
}

func typeIs(name string, v *Value) bool {
	switch name {
	case "object":
		return v.K == KObj
	case "array":
		return v.K == KArr
	case "string":
		return v.K == KStr
	case "number":
		return v.K == KNum
	case "integer":
		// An integer is a number with no fractional part, so 1.0 is an integer (§6.5).
		return v.K == KNum && !math.IsInf(v.N, 0) && v.N == math.Trunc(v.N)
	case "boolean":
		return v.K == KBool
	case "null":
		return v.K == KNull
	}
	return false
}

// validate evaluates a schema against a value. It returns the errors found, each a short sentence; an
// empty list is a valid value. The second result is a defect in the schema (an unknown keyword).
func validate(schema, v *Value, at string) ([]string, error) {
	if isBool(schema) {
		if schema.B {
			return nil, nil
		}
		return []string{at + ": nothing is allowed here"}, nil
	}
	if !isObj(schema) {
		return nil, schemaRefused{"a schema that is not an object"}
	}
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, at+": "+fmt.Sprintf(format, a...)) }
	for _, kw := range schema.Keys {
		sv := schema.M[kw]
		switch kw {
		case "type":
			ok := false
			if isStr(sv) {
				ok = typeIs(sv.S, v)
			} else if isArr(sv) {
				for _, t := range sv.A {
					if isStr(t) && typeIs(t.S, v) {
						ok = true
					}
				}
			} else {
				return nil, schemaRefused{"type of another shape"}
			}
			if !ok {
				add("is not of type %s", jsToString(sv))
			}
		case "required":
			if v.K == KObj && isArr(sv) {
				for _, name := range sv.A {
					if isStr(name) {
						if _, has := v.M[name.S]; !has {
							add("lacks the required member %q", name.S)
						}
					}
				}
			}
		case "properties":
			if v.K == KObj && isObj(sv) {
				for _, name := range sv.Keys {
					if x, has := v.M[name]; has {
						sub, err := validate(sv.M[name], x, at+"."+name)
						if err != nil {
							return nil, err
						}
						errs = append(errs, sub...)
					}
				}
			}
		case "additionalProperties":
			if v.K == KObj {
				props := get(schema, "properties")
				for _, name := range v.Keys {
					if isObj(props) {
						if _, declared := props.M[name]; declared {
							continue
						}
					}
					sub, err := validate(sv, v.M[name], at+"."+name)
					if err != nil {
						return nil, err
					}
					errs = append(errs, sub...)
				}
			}
		case "enum":
			if isArr(sv) {
				found := false
				for _, e := range sv.A {
					if deepEqual(e, v) {
						found = true
					}
				}
				if !found {
					add("is not one of the values allowed")
				}
			}
		case "const":
			if !deepEqual(sv, v) {
				add("is not the one value allowed")
			}
		case "pattern":
			if v.K == KStr && isStr(sv) {
				re, err := compilePattern(sv.S)
				if err != nil {
					return nil, schemaRefused{"pattern " + sv.S}
				}
				if !re.MatchString(v.S) {
					add("does not match %s", sv.S)
				}
			}
		case "minLength":
			if v.K == KStr && isNum(sv) && float64(codePoints(v.S)) < sv.N {
				add("is shorter than %s", jsNumber(sv.N))
			}
		case "maxLength":
			if v.K == KStr && isNum(sv) && float64(codePoints(v.S)) > sv.N {
				add("is longer than %s", jsNumber(sv.N))
			}
		case "items":
			if v.K == KArr {
				for i, x := range v.A {
					sub, err := validate(sv, x, fmt.Sprintf("%s[%d]", at, i))
					if err != nil {
						return nil, err
					}
					errs = append(errs, sub...)
				}
			}
		case "minItems":
			if v.K == KArr && isNum(sv) && float64(len(v.A)) < sv.N {
				add("has fewer than %s items", jsNumber(sv.N))
			}
		case "allOf":
			if isArr(sv) {
				for _, s := range sv.A {
					sub, err := validate(s, v, at)
					if err != nil {
						return nil, err
					}
					errs = append(errs, sub...)
				}
			}
		case "if":
			cond, err := validate(sv, v, at)
			if err != nil {
				return nil, err
			}
			branch := "then"
			if len(cond) > 0 {
				branch = "else"
			}
			if b, has := schema.M[branch]; has {
				sub, err := validate(b, v, at)
				if err != nil {
					return nil, err
				}
				errs = append(errs, sub...)
			}
		case "then", "else":
			// read with "if"
		default:
			if !annotations[kw] {
				return nil, schemaRefused{kw}
			}
		}
	}
	return errs, nil
}
