//go:build js && wasm

// The browser and Node form of the native reading: one function offered to
// the page, aeieaNativeRead(request, response, trustPem, untrustedPem,
// snapshotDigest, at), returning the reading's JSON. The program then
// waits so the function stays callable. syscall/js is used here and
// nowhere else; nothing of the reading reads a file, the network, a clock
// or the environment.
package main

import (
	"encoding/json"
	"syscall/js"

	"aeiiea/witnessnative/reading"
)

func bytesOf(v js.Value) []byte {
	if v.IsUndefined() || v.IsNull() {
		return nil
	}
	b := make([]byte, v.Get("byteLength").Int())
	js.CopyBytesToGo(b, v)
	return b
}

func stringOf(v js.Value) string {
	if v.IsUndefined() || v.IsNull() {
		return ""
	}
	return v.String()
}

func main() {
	js.Global().Set("aeieaNativeRead", js.FuncOf(func(this js.Value, args []js.Value) any {
		if len(args) != 6 {
			return `{"ok":false,"steps":[{"code":"arguments","status":"refused","detail":"aeieaNativeRead takes request, response, trustPem, untrustedPem, snapshotDigest, at"}]}`
		}
		r := reading.Read(reading.Input{Request: bytesOf(args[0]), Response: bytesOf(args[1]), TrustPEM: []byte(stringOf(args[2])), UntrustedPEM: []byte(stringOf(args[3])), SnapshotDigest: stringOf(args[4]), At: stringOf(args[5])})
		enc, err := json.Marshal(r)
		if err != nil {
			return `{"ok":false,"steps":[{"code":"encoding","status":"refused","detail":"the result could not be encoded"}]}`
		}
		return string(enc)
	}))
	select {}
}
