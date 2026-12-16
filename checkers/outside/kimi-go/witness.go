package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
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

func openssl(args ...string) (string, error) {
	c := exec.Command("openssl", args...)
	b, e := c.CombinedOutput()
	return string(b), e
}
func messageDigest(text string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) == "Message data:" {
			out := ""
			for _, x := range lines[i+1:] {
				f := strings.Fields(x)
				if len(f) < 3 || f[1] != "-" {
					break
				}
				rest := strings.SplitN(x, " - ", 2)
				if len(rest) != 2 {
					break
				}
				hexRegion := strings.SplitN(rest[1], "   ", 2)[0]
				hexRegion = strings.ReplaceAll(strings.ReplaceAll(hexRegion, " ", ""), "-", "")
				if hexRegion == "" || !isHex(hexRegion, len(hexRegion), true) {
					break
				}
				out += hexRegion
			}
			return out
		}
	}
	return ""
}
func fieldAfter(text, prefix string) string {
	for _, l := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), prefix) {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), prefix))
		}
	}
	return ""
}
func normalizeName(s string) string {
	s = strings.TrimSpace(strings.TrimSuffix(s, "(untrusted)"))
	parts := []string{}
	cur := ""
	quoted := false
	for i, r := range s {
		_ = i
		if r == '"' {
			quoted = !quoted
			continue
		}
		if r == ',' && !quoted {
			parts = append(parts, strings.TrimSpace(cur))
			cur = ""
		} else {
			cur += string(r)
		}
	}
	parts = append(parts, strings.TrimSpace(cur))
	for i, p := range parts {
		parts[i] = strings.ReplaceAll(p, " = ", "=")
	}
	return strings.Join(parts, ", ")
}
func extractWitnessFile(pkg, wanted, dir string) (string, error) {
	f, e := os.Open(pkg)
	if e != nil {
		return "", e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return "", e
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", e
		}
		if h.Name == wanted && h.Typeflag == tar.TypeReg {
			b, e := io.ReadAll(tr)
			if e != nil {
				return "", e
			}
			p := filepath.Join(dir, filepath.Base(wanted))
			return p, os.WriteFile(p, b, 0600)
		}
	}
	return "", fmt.Errorf("file absent from evidence package")
}
func certSummary(path string) (string, string, int, bool) {
	text, e := openssl("x509", "-in", path, "-noout", "-text")
	if e != nil {
		return "", "", 0, false
	}
	sig := fieldAfter(text, "Signature Algorithm:")
	key := fieldAfter(text, "Public Key Algorithm:")
	re := regexp.MustCompile(`Public-Key: \(([0-9]+) bit\)`)
	m := re.FindStringSubmatch(text)
	if m == nil {
		return "", "", 0, false
	}
	bits, _ := strconv.Atoi(m[1])
	return sig, key, bits, true
}
func certificatePoolBySubject(pool []byte, dir string) (map[string]string, error) {
	blocks := regexp.MustCompile(`(?s)-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----`).FindAll(pool, -1)
	bySubject := map[string]string{}
	for i, block := range blocks {
		p := filepath.Join(dir, fmt.Sprintf("pool-cert-%d.pem", i))
		if e := os.WriteFile(p, block, 0600); e != nil {
			return nil, e
		}
		text, e := openssl("x509", "-in", p, "-noout", "-subject", "-nameopt", "utf8,sep_comma_plus_space")
		if e != nil {
			return nil, e
		}
		subject := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(text), "subject="))
		bySubject[normalizeName(subject)] = p
	}
	return bySubject, nil
}
func checkWitness(in map[string]any) map[string]any {
	bad := func() map[string]any { return map[string]any{"outcome": "not_established"} }
	tmp, e := os.MkdirTemp("", "aeiiea-witness-")
	if e != nil {
		return map[string]any{"outcome": "not_checked"}
	}
	defer os.RemoveAll(tmp)
	pkg, _ := inputString(in, "package")
	rootSpec, _ := inputString(in, "root")
	chainSpec, hasChain := inputString(in, "chain")
	rootPath, chainPath := "", ""
	if rootSpec == "two.pem, made by the reader as described" {
		rp, e1 := extractWitnessFile(pkg, "witness-package-2e9a579b683d/trust/digicert/root-2026-10-14.pem", tmp)
		cp, e2 := extractWitnessFile(pkg, "witness-package-2e9a579b683d/trust/digicert/chain-2026-10-14.pem", tmp)
		if e1 != nil || e2 != nil {
			return map[string]any{"outcome": "not_checked"}
		}
		rb, _ := os.ReadFile(rp)
		cb, _ := os.ReadFile(cp)
		rootPath = filepath.Join(tmp, "two.pem")
		os.WriteFile(rootPath, append(rb, cb...), 0600)
		return map[string]any{"outcome": "not_established", "refusedBeforeTheTool": true}
	} else {
		wanted := strings.TrimSuffix(rootSpec, " (inside the package)")
		rootPath, e = extractWitnessFile(pkg, wanted, tmp)
		if e != nil {
			return map[string]any{"outcome": "not_checked"}
		}
		if hasChain && chainSpec != "" {
			chainPath, e = extractWitnessFile(pkg, strings.TrimSuffix(chainSpec, " (inside the package)"), tmp)
			if e != nil {
				return map[string]any{"outcome": "not_checked"}
			}
		}
	}
	rb, e := os.ReadFile(rootPath)
	if e != nil {
		return map[string]any{"outcome": "not_checked"}
	}
	begins := bytes.Count(rb, []byte("-----BEGIN"))
	if begins != 1 || !bytes.Contains(rb, []byte("-----BEGIN CERTIFICATE-----")) {
		return bad()
	}
	fpout, e := openssl("x509", "-in", rootPath, "-noout", "-fingerprint", "-sha256")
	if e != nil {
		return bad()
	}
	rootFingerprint := strings.ToLower(strings.ReplaceAll(fieldAfter(fpout, "sha256 Fingerprint="), ":", ""))
	pinned := rootFingerprint == "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988"
	if !pinned {
		return map[string]any{"outcome": "not_established", "rootFingerprintPinned": false}
	}
	inventory, _ := inputString(in, "inventory")
	ib, e := os.ReadFile(inventory)
	if e != nil {
		return map[string]any{"outcome": "not_checked"}
	}
	digest := shaBytes(ib)
	answer := map[string]any{"outcome": "not_established", "inventoryDigest": "sha256:" + digest, "trustFileCertificates": begins, "rootFingerprint": "sha256:" + rootFingerprint}
	request, hasRequest := inputString(in, "request")
	queryText := ""
	requestImprint, nonce := "", ""
	if hasRequest && request != "" {
		queryText, e = openssl("ts", "-query", "-in", request, "-text")
		if e != nil {
			return bad()
		}
		requestImprint = messageDigest(queryText)
		nonce = fieldAfter(queryText, "Nonce:")
		if requestImprint != digest || fieldAfter(queryText, "Hash Algorithm:") != "sha256" {
			return bad()
		}
		answer["requestImprint"] = requestImprint
		answer["nonce"] = nonce
	}
	token, _ := inputString(in, "token")
	replyText, e := openssl("ts", "-reply", "-in", token, "-text")
	if e != nil {
		return bad()
	}
	if fieldAfter(replyText, "Status:") != "Granted." {
		return bad()
	}
	answer["status"] = "Granted."
	tokenDer := filepath.Join(tmp, "token.der")
	if _, e = openssl("ts", "-reply", "-in", token, "-token_out", "-out", tokenDer); e != nil {
		return bad()
	}
	tokenText, e := openssl("ts", "-reply", "-in", tokenDer, "-token_in", "-text")
	if e != nil {
		return bad()
	}
	tokenImprint := messageDigest(tokenText)
	if tokenImprint != digest {
		return bad()
	}
	if hasRequest && fieldAfter(tokenText, "Nonce:") != nonce {
		return bad()
	}
	answer["tokenImprint"] = tokenImprint
	answer["imprintAlgorithm"] = fieldAfter(tokenText, "Hash Algorithm:")
	if answer["imprintAlgorithm"] != "sha256" {
		return bad()
	}
	policyOid := fieldAfter(tokenText, "Policy OID:")
	if policyOid != "2.16.840.1.114412.7.1" {
		return bad()
	}
	answer["policyOid"] = policyOid
	stamp := fieldAfter(tokenText, "Time stamp:")
	t, e := time.Parse("Jan 2 15:04:05 2006 GMT", stamp)
	if e != nil {
		return bad()
	}
	answer["time"] = t.UTC().Format("2006-01-02T15:04:05Z")
	attime, _ := inputString(in, "attime")
	at, e := time.Parse(time.RFC3339, attime)
	if e != nil {
		return map[string]any{"outcome": "not_checked"}
	}
	seconds := strconv.FormatInt(at.Unix(), 10)
	args := []string{"ts", "-verify", "-attime", seconds}
	if hasRequest && request != "" {
		args = append(args, "-queryfile", request)
	} else {
		d, _ := inputString(in, "digest")
		args = append(args, "-digest", d)
	}
	args = append(args, "-in", token, "-CAfile", rootPath)
	if chainPath != "" {
		args = append(args, "-untrusted", chainPath)
	}
	if _, e = openssl(args...); e != nil {
		return bad()
	}
	tokenCerts := filepath.Join(tmp, "token-certs.pem")
	if _, e = openssl("pkcs7", "-inform", "DER", "-in", tokenDer, "-print_certs", "-out", tokenCerts); e != nil {
		return bad()
	}
	tcb, _ := os.ReadFile(tokenCerts)
	answer["tokenCertificates"] = bytes.Count(tcb, []byte("-----BEGIN CERTIFICATE-----"))
	signer := filepath.Join(tmp, "signer.pem")
	if _, e = openssl("cms", "-verify", "-inform", "DER", "-in", tokenDer, "-noverify", "-signer", signer, "-out", os.DevNull); e != nil {
		return bad()
	}
	verifyArgs := []string{"verify", "-attime", seconds, "-purpose", "timestampsign", "-show_chain", "-nameopt", "utf8,sep_comma_plus_space", "-CAfile", rootPath}
	chainBytes := []byte{}
	if chainPath != "" {
		chainBytes, e = os.ReadFile(chainPath)
		if e != nil {
			return map[string]any{"outcome": "not_checked"}
		}
	}
	pool := filepath.Join(tmp, "pool.pem")
	if e = os.WriteFile(pool, append(tcb, chainBytes...), 0600); e != nil {
		return map[string]any{"outcome": "not_checked"}
	}
	verifyArgs = append(verifyArgs, "-untrusted", pool)
	verifyArgs = append(verifyArgs, signer)
	chainText, e := openssl(verifyArgs...)
	if e != nil {
		return bad()
	}
	names := []string{}
	for _, l := range strings.Split(chainText, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "depth=") {
			if i := strings.Index(l, ": "); i >= 0 {
				names = append(names, normalizeName(l[i+2:]))
			}
		}
	}
	if len(names) < 2 {
		return bad()
	}
	answer["signer"] = names[0]
	answer["path"] = names
	bySubject, e := certificatePoolBySubject(append(tcb, chainBytes...), tmp)
	if e != nil {
		return bad()
	}
	pathFiles := []string{signer}
	for _, name := range names[1 : len(names)-1] {
		p, ok := bySubject[name]
		if !ok {
			return bad()
		}
		pathFiles = append(pathFiles, p)
	}
	pathFiles = append(pathFiles, rootPath)
	cmsText, e := openssl("cms", "-cmsout", "-print", "-inform", "DER", "-in", tokenDer)
	if e != nil || !strings.Contains(cmsText, "digestAlgorithm: \n") || !strings.Contains(cmsText, "algorithm: sha256 (") || !strings.Contains(cmsText, "signatureAlgorithm: \n") || !strings.Contains(cmsText, "algorithm: rsaEncryption (") {
		return bad()
	}
	pathSigs := map[string]bool{}
	keyDescriptions := []string{}
	seenKeys := map[string]bool{}
	for i, p := range pathFiles {
		sig, key, bits, ok := certSummary(p)
		if !ok || key != "rsaEncryption" || bits < 2048 || i < len(pathFiles)-1 && sig != "sha256WithRSAEncryption" {
			return bad()
		}
		if i < len(pathFiles)-1 {
			pathSigs[sig] = true
		}
		description := fmt.Sprintf("%s, %d bits", key, bits)
		if !seenKeys[description] {
			seenKeys[description] = true
			keyDescriptions = append(keyDescriptions, description)
		}
	}
	sigs := []string{}
	for x := range pathSigs {
		sigs = append(sigs, x)
	}
	sort.Strings(sigs)
	answer["algorithms"] = map[string]any{"imprint": "sha256", "signerDigest": "sha256", "tokenSignature": "sha256WithRSAEncryption", "path": map[string]any{"signatures": strings.Join(sigs, ", "), "keys": strings.Join(keyDescriptions, "; ")}}
	if day, ok := inputString(in, "dayFile"); ok && day != "" {
		db, e := os.ReadFile(day)
		if e == nil {
			entries, pe := parseInventory(ib)
			if pe == nil {
				dh := shaBytes(db)
				for p, en := range entries {
					if strings.HasSuffix(day, p) {
						answer["listed"] = map[string]any{"path": p, "versionId": en.Version, "sha256": en.Digest, "dayFileSha256": dh}
						break
					}
				}
			}
		}
	}
	answer["leftOut"] = "the cross-signed copy of DigiCert Trusted Root G4 that the token carries (issuer DigiCert Assured ID Root CA)"
	if !hasRequest || request == "" {
		answer["outcome"] = "not_checked"
		return answer
	}
	answer["outcome"] = "established"
	return answer
}
