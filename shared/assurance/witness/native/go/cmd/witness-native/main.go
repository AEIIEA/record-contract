// The native reading from the command line, for the lab's own use while
// building and for a rebuild check; not what the equivalence harness
// measures, which is the committed module's bytes in Node.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"aeiiea/witnessnative/reading"
)

func read(path string) []byte {
	if path == "" {
		return nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	return b
}

func main() {
	tsq := flag.String("request", "", "the request file")
	tsr := flag.String("response", "", "the response file")
	trust := flag.String("trust", "", "the trust file (one certificate)")
	untrusted := flag.String("untrusted", "", "the intermediates file")
	digest := flag.String("snapshot-digest", "", "the snapshot's digest, 64 hex")
	at := flag.String("at", "", "the verification time, RFC 3339")
	flag.Parse()
	r := reading.Read(reading.Input{Request: read(*tsq), Response: read(*tsr), TrustPEM: read(*trust), UntrustedPEM: read(*untrusted), SnapshotDigest: *digest, At: *at})
	enc, _ := json.MarshalIndent(r, "", "  ")
	fmt.Println(string(enc))
	if !r.OK {
		os.Exit(1)
	}
}
