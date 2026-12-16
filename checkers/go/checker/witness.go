// SPDX-License-Identifier: Apache-2.0
//
// §7.4 and §7.5: checking a timestamp with OpenSSL alone. Every step that judges the token is the
// command the text gives, run as a child process; this file reads what OpenSSL prints. A certificate's
// name is the one OpenSSL prints with -nameopt utf8,sep_comma_plus_space (§7.5, "A certificate's name").
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The trust, pinned in the text (§7.4). A checker decides by this table, never by a package or a token.
const (
	pinnedRootFingerprint = "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988"
	pinnedRootSerial      = "059B1B579E8E2132E23907BDA777755C"
)

var approvedPolicies = []string{"2.16.840.1.114412.7.1"}
var acceptedDigests = []string{"sha256"}
var acceptedSignatures = []string{"sha256WithRSAEncryption"}
var acceptedKeys = []string{"rsaEncryption"}

const minRSABits = 2048

// Refused whatever a policy says.
var refusedAlgorithms = []string{"sha1", "md5", "sha1WithRSAEncryption", "ecdsa-with-SHA1", "md5WithRSAEncryption"}

const insidePackage = " (inside the package)"

// The form of a certificate's name (§7.5): short field names, in the certificate's own order, each
// name=value with no space around '=', joined by ", ", and nothing quoted or escaped.
const nameOption = "utf8,sep_comma_plus_space"

// openssl runs one OpenSSL command and gives what it printed on standard output and on standard error.
func openssl(args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command("openssl", args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

// packageMembers lists the names of an evidence package's regular files.
func packageMembers(pkg string) ([]string, error) {
	f, err := os.Open(pkg)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg {
			names = append(names, h.Name)
		}
	}
}

// fromPackage reads one member of the evidence package, a gzipped tar file.
func fromPackage(pkg, member string) ([]byte, error) {
	f, err := os.Open(pkg)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, fmt.Errorf("the package holds no %s", member)
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && h.Name == member {
			return io.ReadAll(io.LimitReader(tr, 16<<20))
		}
	}
}

var reDumpLine = regexp.MustCompile(`^\s+[0-9a-f]{4} - (.*)$`)
var reHexPair = regexp.MustCompile(`[0-9a-f]{2}`)

// tsText is what `openssl ts ... -text` prints, read field by field.
type tsText struct {
	fields  map[string]string
	message string // the "Message data" bytes, as lowercase hex
}

// readTSText reads the fields of a block of OpenSSL's text. from is a heading to start after ("" for the
// whole text), so that the token's own fields are read from under "TST info".
func readTSText(text, from string) *tsText {
	t := &tsText{fields: map[string]string{}}
	lines := strings.Split(text, "\n")
	start := 0
	if from != "" {
		start = len(lines)
		for i, l := range lines {
			if strings.TrimSpace(l) == from {
				start = i + 1
				break
			}
		}
	}
	inDump := false
	for _, l := range lines[start:] {
		if inDump {
			if m := reDumpLine.FindStringSubmatch(l); m != nil {
				hexPart := m[1]
				if len(hexPart) > 48 {
					hexPart = hexPart[:48]
				}
				t.message += strings.Join(reHexPair.FindAllString(hexPart, -1), "")
				continue
			}
			inDump = false
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if name == "Message data" {
			inDump = true
			continue
		}
		if _, seen := t.fields[name]; !seen {
			t.fields[name] = value
		}
	}
	return t
}

// tokenTime turns OpenSSL's "Oct 14 22:24:41 2026 GMT" into 2026-10-14T22:24:41Z: in UTC, to the second.
func tokenTime(s string) (string, bool) {
	for _, layout := range []string{"Jan _2 15:04:05 2006 MST", "Jan _2 15:04:05.999999999 2006 MST"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05Z"), true
		}
	}
	return "", false
}

var shortNames = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
	"2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title", "2.5.4.17": "postalCode",
	"2.5.4.42": "GN", "2.5.4.97": "organizationIdentifier", "1.2.840.113549.1.9.1": "emailAddress",
	"0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
}

// nameOf writes a certificate name in the same form from the certificate's own attributes. It is used
// only for what is shown and never compared, and where the tool's own print cannot be had.
func nameOf(raw []byte) string {
	var rdns pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &rdns); err != nil {
		return ""
	}
	var parts []string
	for _, rdn := range rdns {
		var multi []string
		for _, atv := range rdn {
			name := atv.Type.String()
			if s, ok := shortNames[name]; ok {
				name = s
			}
			multi = append(multi, name+"="+fmt.Sprint(atv.Value))
		}
		parts = append(parts, strings.Join(multi, " + "))
	}
	return strings.Join(parts, ", ")
}

// pemCertificates reads every PEM block of a file: how many blocks begin, and the certificates among them.
func pemCertificates(data []byte) (begins int, certs []*x509.Certificate, others int) {
	begins = strings.Count(string(data), "-----BEGIN")
	rest := data
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			others++
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			others++
			continue
		}
		certs = append(certs, c)
	}
	return begins, certs, others
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

var reSigAlg = regexp.MustCompile(`(?m)^\s*Signature Algorithm:\s*(\S+)\s*$`)
var reKeyAlg = regexp.MustCompile(`(?m)^\s*Public Key Algorithm:\s*(\S+)\s*$`)
var reKeyBits = regexp.MustCompile(`(?m)^\s*Public-Key:\s*\((\d+) bit\)`)
var reDepth = regexp.MustCompile(`(?m)^depth=(\d+): (.*)$`)
var reAlgorithm = regexp.MustCompile(`algorithm:\s*(\S+)`)
var reInventoryName = regexp.MustCompile(`^[0-9a-f]{64}\.txt$`)

func distinct(list []string) []string {
	var out []string
	for _, x := range list {
		if !oneOf(x, out...) {
			out = append(out, x)
		}
	}
	return out
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// witnessCase runs §7.5 on one case of the interface. A timestamp check has three outcomes:
// established only when every step holds; not_established when any step fails, whatever else is
// missing; not_checked when no step failed and one cannot be completed because a tool, a file or the
// request is missing.
func witnessCase(inputs *Value) (any, error) {
	out := map[string]any{}
	var failed []string     // every step that did not hold, in order
	var incomplete []string // every step that could not be completed: a tool, a file or the request missing
	stepFails := func(format string, a ...any) { failed = append(failed, fmt.Sprintf(format, a...)) }
	cannot := func(format string, a ...any) { incomplete = append(incomplete, fmt.Sprintf(format, a...)) }
	finish := func() (any, error) {
		switch {
		case len(failed) > 0:
			out["outcome"] = "not_established"
		case len(incomplete) > 0:
			out["outcome"] = "not_checked"
		default:
			out["outcome"] = "established"
		}
		if len(failed) > 0 {
			out["failed"] = failed
		}
		if len(incomplete) > 0 {
			out["notCompleted"] = incomplete
		}
		return out, nil
	}
	str := func(name string) (string, bool) {
		v := get(inputs, name)
		if isStr(v) {
			return v.S, true
		}
		return "", false
	}
	abs := func(p string) string { a, _ := filepath.Abs(p); return a }

	_, toolErr := exec.LookPath("openssl")
	haveTool := toolErr == nil
	if !haveTool {
		cannot("the tool is missing: openssl")
	}
	tmp, err := os.MkdirTemp("", "aeiiea-witness-")
	if err != nil {
		cannot("no working folder: %v", err)
		return finish()
	}
	defer os.RemoveAll(tmp)

	// The time the check is made at: the vector's own, in seconds since 1970-01-01T00:00:00Z.
	attime := ""
	if s, ok := str("attime"); ok {
		if at, err := time.Parse(time.RFC3339, s); err == nil {
			attime = strconv.FormatInt(at.Unix(), 10)
			out["attime"] = s
			out["attimeSeconds"] = at.Unix()
		}
	}
	if attime == "" {
		cannot("the case names no time to check at, so steps 5 and 8 cannot be made")
	}

	// The policy file is compared with the text's table; the table decides (§7.4).
	if p, ok := str("policy"); ok {
		if data, err := os.ReadFile(p); err == nil {
			if pol, why := readObject(data, true); why == "" {
				agrees := true
				anchors := get(pol, "trustAnchors")
				if !isArr(anchors) || len(anchors.A) != 1 || !isStrEq(get(anchors.A[0], "fingerprint"), "sha256:"+pinnedRootFingerprint) {
					agrees = false
				}
				pols := get(pol, "acceptedPolicies")
				if !isArr(pols) || len(pols.A) != len(approvedPolicies) {
					agrees = false
				} else {
					for i, x := range pols.A {
						if !isStrEq(x, approvedPolicies[i]) {
							agrees = false
						}
					}
				}
				out["policyFileAgreesWithTheText"] = agrees
			}
		}
	}

	// 1. The inventory's digest.
	digest := "" // the digest the token must be over: the one given, else the inventory's
	var inventory []byte
	if invPath, ok := str("inventory"); !ok {
		cannot("step 1: no inventory is given")
	} else if data, err := os.ReadFile(invPath); err != nil {
		cannot("step 1: the inventory file is missing")
	} else {
		inventory = data
		digest = sha256Hex(data)
		out["inventoryDigest"] = "sha256:" + digest
		if base := filepath.Base(invPath); reInventoryName.MatchString(base) && base != digest+".txt" {
			stepFails("step 1: the inventory's digest is not the hex in its file's name")
		}
	}
	givenDigest, digestGiven := str("digest")
	if digestGiven {
		out["digestGiven"] = givenDigest
		if digest != "" && givenDigest != digest {
			stepFails("step 1: the digest given is not the inventory's")
		}
		digest = givenDigest
	}

	// 2. The request is over it. A digest given in place of the request is not a request: step 2 cannot
	// be completed with it.
	reqPath, haveReq := str("request")
	reqRead := false
	var reqNonce string
	switch {
	case !haveReq && digestGiven:
		cannot("step 2: a digest is given in place of the request, and it is not a request: the token's binding to a request cannot be checked")
	case !haveReq:
		cannot("step 2: no request is given")
	case !fileExists(reqPath):
		haveReq = false
		cannot("step 2: the request file is missing")
	case !haveTool:
		// already said
	default:
		text, _, err := openssl("ts", "-query", "-in", abs(reqPath), "-text")
		if err != nil {
			stepFails("step 2: the request does not read")
		} else {
			reqRead = true
			q := readTSText(text, "")
			out["requestImprint"] = q.message
			out["imprintAlgorithm"] = q.fields["Hash Algorithm"]
			reqNonce = q.fields["Nonce"]
			if q.fields["Hash Algorithm"] != "sha256" {
				stepFails("step 2: the request's hash algorithm is not sha256")
			}
			if digest != "" && q.message != digest {
				stepFails("step 2: the request's message data is not the inventory's digest")
			}
		}
	}

	// 3. The response is granted, and its token says what it should.
	tokPath, haveTok := str("token")
	tokenDER := filepath.Join(tmp, "token.der")
	tokenOK := false
	var tstAlg, policyOid string
	switch {
	case !haveTok || !fileExists(tokPath):
		haveTok = false
		cannot("step 3: the response file is missing")
	case !haveTool:
		// already said
	default:
		if text, _, err := openssl("ts", "-reply", "-in", abs(tokPath), "-text"); err != nil {
			stepFails("step 3: the response does not read")
		} else {
			r := readTSText(text, "")
			out["status"] = r.fields["Status"]
			if r.fields["Status"] != "Granted." {
				stepFails("step 3: the response's status is not Granted.")
			}
			// The token's own fields, from the signed token alone.
			if _, _, err := openssl("ts", "-reply", "-in", abs(tokPath), "-token_out", "-out", tokenDER); err != nil {
				stepFails("step 3: the token cannot be taken out of the response")
			} else if text, _, err := openssl("ts", "-reply", "-in", tokenDER, "-token_in", "-text"); err != nil {
				stepFails("step 3: the token does not read")
			} else {
				tokenOK = true
				t := readTSText(text, "TST info:")
				tstAlg = t.fields["Hash Algorithm"]
				policyOid = t.fields["Policy OID"]
				out["tokenImprint"] = t.message
				out["nonce"] = t.fields["Nonce"]
				out["policyOid"] = policyOid
				if _, said := out["imprintAlgorithm"]; !said {
					out["imprintAlgorithm"] = tstAlg
				}
				if ts, ok := tokenTime(t.fields["Time stamp"]); ok {
					out["time"] = ts
				} else {
					stepFails("step 3: the token's time does not read")
				}
				if tstAlg != "sha256" {
					stepFails("step 3: the token's hash algorithm is not sha256")
				}
				if digest != "" && t.message != digest {
					stepFails("step 3: the token's message data is not the digest")
				}
				if reqRead && t.fields["Nonce"] != reqNonce {
					stepFails("step 3: the token's nonce is not the request's")
				}
			}
		}
	}

	// 4. The trust file holds exactly one certificate, the pinned root, and no other PEM block.
	pkg, _ := str("package")
	resolveFile := func(name string) (data []byte, given bool, err error) {
		spec, ok := str(name)
		if !ok {
			return nil, false, nil
		}
		if strings.HasSuffix(spec, insidePackage) {
			b, err := fromPackage(pkg, strings.TrimSuffix(spec, insidePackage))
			return b, true, err
		}
		b, err := os.ReadFile(spec)
		return b, true, err
	}
	var rootBytes, chainBytes []byte
	haveRoot, haveChain := false, false
	if rootSpec, _ := str("root"); strings.HasPrefix(rootSpec, "two.pem") {
		// Made by the reader as described: the root and the chain files from the package, joined in that
		// order (cat root-2026-10-14.pem chain-2026-10-14.pem > two.pem).
		var rootName, chainName string
		names, _ := packageMembers(pkg)
		for _, n := range names {
			base := filepath.Base(n)
			if strings.HasPrefix(base, "root-") && strings.HasSuffix(base, ".pem") {
				rootName = n
			}
			if strings.HasPrefix(base, "chain-") && strings.HasSuffix(base, ".pem") {
				chainName = n
			}
		}
		r, err1 := fromPackage(pkg, rootName)
		c, err2 := fromPackage(pkg, chainName)
		if rootName == "" || chainName == "" || err1 != nil || err2 != nil {
			cannot("step 4: the evidence package's root or chain file is missing")
		} else {
			rootBytes, haveRoot = append(append([]byte{}, r...), c...), true
		}
	} else if b, given, err := resolveFile("root"); !given || err != nil {
		cannot("step 4: the trust file is missing")
	} else {
		rootBytes, haveRoot = b, true
	}
	chainMissing := false
	if b, given, err := resolveFile("chain"); given {
		if err != nil {
			chainMissing = true
			cannot("step 8: the chain file is missing")
		} else {
			chainBytes, haveChain = b, true
		}
	}
	rootPEM := filepath.Join(tmp, "root.pem")
	chainPEM := filepath.Join(tmp, "chain.pem")
	if haveRoot {
		if err := os.WriteFile(rootPEM, rootBytes, 0o600); err != nil {
			cannot("no working folder: %v", err)
			return finish()
		}
	}
	if haveChain {
		if err := os.WriteFile(chainPEM, chainBytes, 0o600); err != nil {
			cannot("no working folder: %v", err)
			return finish()
		}
	}

	var rootCert *x509.Certificate
	if haveRoot {
		begins, rootCerts, others := pemCertificates(rootBytes)
		// How many certificates the trust file holds: its CERTIFICATE blocks (§7.5, the fields).
		out["trustFileCertificates"] = strings.Count(string(rootBytes), "-----BEGIN CERTIFICATE-----")
		if begins != 1 || len(rootCerts) != 1 || others != 0 {
			out["refusedBeforeTheTool"] = true
			stepFails("step 4: the trust file holds %d PEM blocks; it must hold exactly one certificate, the pinned root, and no other PEM block", begins)
			return finish()
		}
		rootCert = rootCerts[0]
		sum := sha256.Sum256(rootCert.Raw)
		fp := hex.EncodeToString(sum[:])
		out["rootFingerprint"] = "sha256:" + fp
		// The same fingerprint, as the tool prints it.
		if haveTool {
			if text, _, err := openssl("x509", "-in", rootPEM, "-noout", "-fingerprint", "-sha256"); err == nil {
				_, v, _ := strings.Cut(strings.TrimSpace(text), "=")
				if strings.ToLower(strings.ReplaceAll(v, ":", "")) != fp {
					stepFails("step 4: the tool and this checker read different fingerprints from the trust file")
					return finish()
				}
			}
		}
		pinned := fp == pinnedRootFingerprint
		out["rootFingerprintPinned"] = pinned
		if !pinned {
			// The tool trusts every certificate in the trust file it is given, so a file that is not the
			// pinned root is never given to it.
			out["refusedBeforeTheTool"] = true
			stepFails("step 4: the trust file's one certificate is not the pinned root")
			return finish()
		}
	}

	// 5. The token checks out against the request and the anchor.
	if haveTool && haveTok && haveRoot && attime != "" && (haveReq || digestGiven) {
		args := []string{"ts", "-verify", "-attime", attime}
		if haveReq {
			args = append(args, "-queryfile", abs(reqPath))
		} else {
			args = append(args, "-digest", givenDigest)
		}
		args = append(args, "-in", abs(tokPath), "-CAfile", rootPEM)
		if haveChain {
			args = append(args, "-untrusted", chainPEM)
		}
		so, se, err := openssl(args...)
		verified := err == nil && strings.Contains(so+se, "Verification: OK")
		out["verification"] = verified
		if !verified {
			stepFails("step 5: openssl ts -verify does not print Verification: OK")
		}
	}

	// 6. The policy identifier is approved.
	if tokenOK && !oneOf(policyOid, approvedPolicies...) {
		stepFails("step 6: the token's policy identifier is not approved")
	}

	if !tokenOK {
		return finish()
	}

	// 7. The signer's certificate, taken out of the token.
	tokenCerts := filepath.Join(tmp, "token-certs.pem")
	signerPEM := filepath.Join(tmp, "signer.pem")
	var carried []*x509.Certificate
	var carriedPEM []byte
	if _, _, err := openssl("pkcs7", "-inform", "DER", "-in", tokenDER, "-print_certs", "-out", tokenCerts); err != nil {
		stepFails("step 7: the token's certificates cannot be written out")
	} else if data, err := os.ReadFile(tokenCerts); err == nil {
		carriedPEM = data
		_, carried, _ = pemCertificates(data)
		out["tokenCertificates"] = len(carried)
	}
	var signer *x509.Certificate
	if _, _, err := openssl("cms", "-verify", "-inform", "DER", "-in", tokenDER, "-noverify", "-signer", signerPEM, "-out", os.DevNull); err != nil {
		stepFails("step 7: the token's signature does not hold, so it names no signer")
	} else if data, err := os.ReadFile(signerPEM); err == nil {
		if _, cs, _ := pemCertificates(data); len(cs) == 1 {
			signer = cs[0]
		} else {
			stepFails("step 7: the token names no one signer")
		}
	}
	if signer == nil {
		return finish()
	}
	// The signer's name, as the tool prints it with the name option.
	if text, _, err := openssl("x509", "-in", signerPEM, "-noout", "-subject", "-nameopt", nameOption); err == nil {
		out["signer"] = strings.TrimPrefix(strings.TrimSpace(text), "subject=")
	} else {
		out["signer"] = nameOf(signer.RawSubject)
	}

	// 8. The signer's path reaches the pinned root. The candidates for the path are the chain file and
	// the token's own certificates, together: cat token-certs.pem chain.pem > pool.pem.
	var path []*x509.Certificate
	if haveRoot && attime != "" && !chainMissing {
		pool := append(append([]byte{}, carriedPEM...), chainBytes...)
		poolPEM := filepath.Join(tmp, "pool.pem")
		if err := os.WriteFile(poolPEM, pool, 0o600); err != nil {
			cannot("no working folder: %v", err)
			return finish()
		}
		args := []string{"verify", "-attime", attime, "-purpose", "timestampsign", "-show_chain", "-nameopt", nameOption, "-CAfile", rootPEM}
		if _, poolCerts, _ := pemCertificates(pool); len(poolCerts) > 0 {
			args = append(args, "-untrusted", poolPEM)
		}
		args = append(args, signerPEM)
		so, _, err := openssl(args...)
		if err != nil || !strings.Contains(so, signerPEM+": OK") {
			stepFails("step 8: openssl verify does not find the signer's path to the pinned root")
		} else {
			// The names of the path, as the tool printed them, from the signer to the anchor.
			var names []string
			for _, m := range reDepth.FindAllStringSubmatch(so, -1) {
				names = append(names, strings.TrimSuffix(m[2], " (untrusted)"))
			}
			out["path"] = names
			// The certificates of that path, for step 9: from the signer, each one's issuer among the
			// candidates, to the pinned root.
			_, chainCerts, _ := pemCertificates(chainBytes)
			candidates := append(append([]*x509.Certificate{}, carried...), chainCerts...)
			path = []*x509.Certificate{signer}
			cur := signer
			for len(path) < len(names) {
				var next *x509.Certificate
				if bytes.Equal(cur.RawIssuer, rootCert.RawSubject) && cur.CheckSignatureFrom(rootCert) == nil {
					next = rootCert
				} else {
					for _, c := range candidates {
						if bytes.Equal(cur.RawIssuer, c.RawSubject) && !bytes.Equal(c.Raw, cur.Raw) && cur.CheckSignatureFrom(c) == nil {
							next = c
							break
						}
					}
				}
				if next == nil {
					break
				}
				path = append(path, next)
				cur = next
				if bytes.Equal(next.Raw, rootCert.Raw) {
					break
				}
			}
			if len(path) != len(names) || !bytes.Equal(path[len(path)-1].Raw, rootCert.Raw) {
				path = nil
				cannot("step 9: this checker could not read the certificates of the path the tool printed")
			} else {
				// Reported and left out: what the token carries that is not on the path.
				var left []string
				for _, c := range carried {
					on := false
					for _, p := range path {
						if bytes.Equal(p.Raw, c.Raw) {
							on = true
						}
					}
					if !on {
						left = append(left, nameOf(c.RawSubject)+" (issuer "+nameOf(c.RawIssuer)+")")
					}
				}
				if len(left) > 0 {
					out["leftOut"] = strings.Join(left, "; ")
				}
			}
		}
	}

	// 9. The algorithms are accepted.
	algs := map[string]any{"imprint": tstAlg}
	if !oneOf(tstAlg, acceptedDigests...) || oneOf(tstAlg, refusedAlgorithms...) {
		stepFails("step 9: the imprint's digest is not accepted")
	}
	if text, _, err := openssl("cms", "-cmsout", "-print", "-noout", "-inform", "DER", "-in", tokenDER); err != nil {
		stepFails("step 9: the token's signer algorithms cannot be read")
	} else {
		after := func(text, heading string) string {
			i := strings.Index(text, heading)
			if i < 0 {
				return ""
			}
			m := reAlgorithm.FindStringSubmatch(text[i:])
			if m == nil {
				return ""
			}
			return m[1]
		}
		si := ""
		if i := strings.Index(text, "signerInfos:"); i >= 0 {
			si = text[i:]
		}
		dig := after(si, "digestAlgorithm:")
		sig := after(si, "signatureAlgorithm:")
		tokenSig := sig
		if sig == "rsaEncryption" {
			tokenSig = dig + "WithRSAEncryption"
		}
		algs["signerDigest"] = dig
		algs["tokenSignature"] = tokenSig
		if !oneOf(dig, acceptedDigests...) || oneOf(dig, refusedAlgorithms...) {
			stepFails("step 9: the signer's digest algorithm is not accepted")
		}
		if !oneOf(tokenSig, acceptedSignatures...) || oneOf(tokenSig, refusedAlgorithms...) {
			stepFails("step 9: the token's signature algorithm is not accepted")
		}
	}
	if path != nil {
		var sigs, keys []string
		for i, c := range path {
			f := filepath.Join(tmp, fmt.Sprintf("path-%d.pem", i))
			if err := os.WriteFile(f, certPEM(c), 0o600); err != nil {
				cannot("no working folder: %v", err)
				return finish()
			}
			text, _, err := openssl("x509", "-in", f, "-noout", "-text")
			if err != nil {
				stepFails("step 9: a certificate on the path cannot be read")
				continue
			}
			sig, keyAlg, bits := "", "", 0
			if m := reSigAlg.FindStringSubmatch(text); m != nil {
				sig = m[1]
			}
			if m := reKeyAlg.FindStringSubmatch(text); m != nil {
				keyAlg = m[1]
			}
			if m := reKeyBits.FindStringSubmatch(text); m != nil {
				bits, _ = strconv.Atoi(m[1])
			}
			// The anchor's own signature is not on the path and is not judged.
			if i < len(path)-1 {
				sigs = append(sigs, sig)
				if !oneOf(sig, acceptedSignatures...) || oneOf(sig, refusedAlgorithms...) {
					stepFails("step 9: a certificate on the path is signed with an algorithm that is not accepted")
				}
			}
			keys = append(keys, fmt.Sprintf("%s, %d bits", keyAlg, bits))
			if !oneOf(keyAlg, acceptedKeys...) || bits < minRSABits {
				stepFails("step 9: a public key on the path is not RSA of at least 2,048 bits")
			}
		}
		// signatures: the distinct names sorted and joined by ", "; keys: the distinct ones in path order
		// joined by "; " (§7.5, "The fields, and their forms").
		sigNames := distinct(sigs)
		sort.Strings(sigNames)
		algs["path"] = map[string]any{
			"signatures": strings.Join(sigNames, ", "),
			"keys":       strings.Join(distinct(keys), "; "),
		}
	}
	out["algorithms"] = algs

	// listed: the inventory line for the day file given, the one whose path the day file's path ends with.
	if df, ok := str("dayFile"); ok && inventory != nil {
		if data, err := os.ReadFile(df); err == nil {
			if inv, why := parseInventory(inventory); why == "" {
				for _, l := range inv {
					if strings.HasSuffix(filepath.ToSlash(df), "/"+l.Path) || filepath.ToSlash(df) == l.Path {
						out["listed"] = map[string]any{"path": l.Path, "versionId": l.Version, "sha256": l.Hex, "dayFileSha256": sha256Hex(data)}
					}
				}
			}
		}
	}
	return finish()
}
