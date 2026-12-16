package main

import (
	"strings"
)

func slugify(v any, ok bool) (string, bool) {
	if !truthy(v, ok) {
		return "session", true
	}
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	var b strings.Builder
	dash := false
	n := 0
	for _, r := range s {
		ascii := r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9'
		if ascii {
			if n >= 40 {
				break
			}
			b.WriteRune(r)
			n++
			dash = false
		} else if !dash {
			b.WriteByte('-')
			n++
			dash = true
			if n >= 40 {
				break
			}
		}
	}
	return strings.ToLower(b.String()), true
}
func checkFilename(in map[string]any) map[string]any {
	topic, ok := in["topic"]
	slug, good := slugify(topic, ok)
	if !good {
		return map[string]any{"refused": true}
	}
	session, _ := in["sessionId"].(string)
	save, _ := in["saveTime"].(string)
	typ, _ := in["artifactType"].(string)
	schema, _ := in["schemaVersion"].(string)
	run, _ := in["runType"].(string)
	prefix := strings.ReplaceAll(strings.TrimSuffix(typ, "_session"), "_", "-")
	if prefix == "" {
		prefix = "artifact"
	}
	tail := session
	if i := strings.LastIndex(session, "_"); i >= 0 {
		tail = session[i+1:]
		if tail == "" {
			if len(session) > 16 {
				tail = session[len(session)-16:]
			} else {
				tail = session
			}
		}
	}
	filename := prefix + "-" + slug + "-" + tail + "-" + cleanName(save) + ".json"
	day := ""
	if len(save) >= 10 {
		day = save[:10]
	}
	return map[string]any{"filename": filename, "key": typ + "/" + schema + "/" + run + "/" + filename, "dayFile": "manifest/" + typ + "/" + day + ".jsonl"}
}
