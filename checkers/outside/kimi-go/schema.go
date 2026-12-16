package main

import (
	"fmt"
	"os"
	"regexp"
)

const publishedRoot = "shared/assurance/schemas/published/"

var schemaCache = map[string]any{}

func publishedSchema(hash string) (any, []byte, error) {
	p := publishedRoot + hash + ".json"
	b, e := os.ReadFile(p)
	if e != nil {
		return nil, nil, e
	}
	if shaBytes(b) != hash {
		return nil, nil, fmt.Errorf("published schema hash mismatch")
	}
	v, e := parseJSON(b, true)
	if e != nil {
		return nil, nil, e
	}
	return v, b, nil
}
func schemaValid(schema, instance any) bool {
	s, ok := schema.(*Object)
	if !ok {
		return false
	}
	if t, ok := s.Get("type"); ok {
		ts, _ := t.(string)
		good := false
		switch ts {
		case "object":
			_, good = instance.(*Object)
		case "array":
			_, good = instance.([]any)
		case "string":
			_, good = instance.(string)
		case "boolean":
			_, good = instance.(bool)
		case "null":
			good = instance == nil
		case "number":
			_, good = instance.(float64)
		case "integer":
			f, yes := instance.(float64)
			good = yes && f == float64(int64(f))
		}
		if !good {
			return false
		}
	}
	if req, ok := s.Get("required"); ok {
		a, ok := req.([]any)
		if !ok {
			return false
		}
		o, ok := instance.(*Object)
		if !ok {
			return false
		}
		for _, r := range a {
			k, ok := r.(string)
			if !ok {
				return false
			}
			if _, yes := o.Get(k); !yes {
				return false
			}
		}
	}
	if c, ok := s.Get("const"); ok && !deepEqual(c, instance) {
		return false
	}
	if e, ok := s.Get("enum"); ok {
		a, ok := e.([]any)
		if !ok {
			return false
		}
		found := false
		for _, v := range a {
			if deepEqual(v, instance) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if p, ok := s.Get("pattern"); ok {
		ps, pok := p.(string)
		is, iok := instance.(string)
		if !pok || !iok {
			return false
		}
		r, e := regexp.Compile(ps)
		if e != nil || !r.MatchString(is) {
			return false
		}
	}
	if m, ok := s.Get("minLength"); ok {
		mf, mok := m.(float64)
		is, iok := instance.(string)
		if !mok || !iok || float64(codePointLength(is)) < mf {
			return false
		}
	}
	if m, ok := s.Get("maxLength"); ok {
		mf, mok := m.(float64)
		is, iok := instance.(string)
		if !mok || !iok || float64(codePointLength(is)) > mf {
			return false
		}
	}
	if props, ok := s.Get("properties"); ok {
		po, ok := props.(*Object)
		if !ok {
			return false
		}
		if io, yes := instance.(*Object); yes {
			for k, sub := range po.Vals {
				if v, present := io.Get(k); present && !schemaValid(sub, v) {
					return false
				}
			}
		}
	}
	if ap, ok := s.Get("additionalProperties"); ok {
		if ab, yes := ap.(bool); yes && !ab {
			io, ok := instance.(*Object)
			if !ok {
				return false
			}
			var props *Object
			if p, yes := s.Get("properties"); yes {
				props, _ = p.(*Object)
			}
			for k := range io.Vals {
				if props == nil {
					return false
				}
				if _, yes := props.Get(k); !yes {
					return false
				}
			}
		}
	}
	if items, ok := s.Get("items"); ok {
		a, ok := instance.([]any)
		if !ok {
			return false
		}
		for _, v := range a {
			if !schemaValid(items, v) {
				return false
			}
		}
	}
	if m, ok := s.Get("minItems"); ok {
		mf, mok := m.(float64)
		a, iok := instance.([]any)
		if !mok || !iok || float64(len(a)) < mf {
			return false
		}
	}
	if all, ok := s.Get("allOf"); ok {
		a, ok := all.([]any)
		if !ok {
			return false
		}
		for _, sub := range a {
			if !schemaValid(sub, instance) {
				return false
			}
		}
	}
	if cond, ok := s.Get("if"); ok {
		if schemaValid(cond, instance) {
			if then, yes := s.Get("then"); yes && !schemaValid(then, instance) {
				return false
			}
		} else {
			if els, yes := s.Get("else"); yes && !schemaValid(els, instance) {
				return false
			}
		}
	}
	return true
}
