// The negative fixtures for the native reading (the specification's draft
// 3, §2 and §5): a throwaway authority made here with the standard
// library, never trusted by anything of ours, and a table of tokens each
// wrong in exactly one named way, built by a minimal CMS writer of this
// program's own so that every byte is under control (the attributes'
// order, the ESS attribute, the content type, the carried certificates).
// Test tooling, run once; the outputs are committed and the tests read
// them. Nothing here is the verifier.
//
//	go run ./cmd/fixtures -digest <64 hex> -out <dir>
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

var (
	oidSHA256         = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA1           = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidUnknownDigest  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 99}
	oidECDSASHA256    = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	oidECDSASHA1      = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}
	oidSHA256RSA      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	oidSignedData     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidData           = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	oidTSTInfo        = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType    = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest  = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidESSV2          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidExtKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidKPTimeStamping = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
	oidKPServerAuth   = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}
	oidPolicy         = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
)

// DER helpers: a TLV with a definite length.
func tlv(tag byte, content []byte) []byte {
	n := len(content)
	var hdr []byte
	switch {
	case n < 0x80:
		hdr = []byte{tag, byte(n)}
	case n < 0x100:
		hdr = []byte{tag, 0x81, byte(n)}
	case n < 0x10000:
		hdr = []byte{tag, 0x82, byte(n >> 8), byte(n)}
	default:
		hdr = []byte{tag, 0x83, byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, content...)
}
func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
func marshal(v any) []byte { return must(asn1.Marshal(v)) }

type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}

var nullParams = asn1.RawValue{Tag: asn1.TagNull}

func digestAlg(oid asn1.ObjectIdentifier) algorithmIdentifier {
	return algorithmIdentifier{Algorithm: oid, Parameters: nullParams}
}

type messageImprint struct {
	HashAlgorithm algorithmIdentifier
	HashedMessage []byte
}
type timeStampReq struct {
	Version        int64
	MessageImprint messageImprint
	Nonce          *big.Int `asn1:"optional"`
	CertReq        bool     `asn1:"optional"`
}
type accuracy struct {
	Seconds int64 `asn1:"optional"`
}
type tstInfo struct {
	Version        int64
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        asn1.RawValue
	Accuracy       accuracy `asn1:"optional"`
	Nonce          *big.Int `asn1:"optional"`
}
type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}
type essCertIDv2 struct {
	CertHash []byte
}
type signingCertificateV2 struct {
	Certs []essCertIDv2
}
type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}
type signerInfo struct {
	Version            int64
	SID                asn1.RawValue
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
}
type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,tag:0"`
}
type signedData struct {
	Version          int64
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue `asn1:"optional"`
	SignerInfos      asn1.RawValue
}

// The content is wrapped in its [0] EXPLICIT tag by hand (tlv), since a
// RawValue with FullBytes is written verbatim.
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue
}
type pkiStatusInfo struct {
	Status int64
}
type timeStampResp struct {
	Status pkiStatusInfo
	Token  asn1.RawValue `asn1:"optional"`
}

func genTime(s string) asn1.RawValue {
	return asn1.RawValue{Tag: asn1.TagGeneralizedTime, Bytes: []byte(s)}
}

// The authority: a root, a middle, a signer, each with the knobs a case needs.
type certSpec struct {
	cn              string
	ca              bool
	pathLen         int // -1 none
	keyUsage        x509.KeyUsage
	eku             []asn1.ObjectIdentifier
	ekuCritical     bool
	criticalUnknown bool
	notBefore       time.Time
	notAfter        time.Time
	rsaBits         int // 0: P-256
}

type made struct {
	cert *x509.Certificate
	key  crypto.Signer
	der  []byte
}

var serialCounter = int64(1000)

func makeCert(spec certSpec, issuer *made) made {
	var key crypto.Signer
	var err error
	if spec.rsaBits > 0 {
		key, err = rsa.GenerateKey(rand.Reader, spec.rsaBits)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		panic(err)
	}
	serialCounter++
	pubDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		panic(err)
	}
	ski := sha1.Sum(pubDER)
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serialCounter),
		SubjectKeyId:          ski[:],
		Subject:               pkix.Name{CommonName: spec.cn},
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		KeyUsage:              spec.keyUsage,
		BasicConstraintsValid: true,
		IsCA:                  spec.ca,
	}
	if spec.ca && spec.pathLen >= 0 {
		tpl.MaxPathLen = spec.pathLen
		tpl.MaxPathLenZero = spec.pathLen == 0
	}
	if len(spec.eku) > 0 {
		var seq []asn1.ObjectIdentifier
		seq = append(seq, spec.eku...)
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, pkix.Extension{Id: oidExtKeyUsage, Critical: spec.ekuCritical, Value: marshal(seq)})
	}
	if spec.criticalUnknown {
		tpl.ExtraExtensions = append(tpl.ExtraExtensions, pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7}, Critical: true, Value: []byte{0x05, 0x00}})
	}
	parent := tpl
	var parentKey crypto.Signer = key
	if issuer != nil {
		parent = issuer.cert
		parentKey = issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, key.Public(), parentKey)
	if err != nil {
		panic(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	return made{cert, key, der}
}

func pemOf(certs ...made) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.der})...)
	}
	return out
}

// A token, every byte under control.
type tokenSpec struct {
	status       int64
	version      int64
	imprintOID   asn1.ObjectIdentifier
	imprint      []byte
	nonce        *big.Int
	genTime      string
	digestOID    asn1.ObjectIdentifier // the signer's digest
	sigOID       asn1.ObjectIdentifier
	hash         crypto.Hash
	contentType  asn1.ObjectIdentifier
	ess          string // "v2" | "none" | "other"
	essOther     *made
	dupAttribute bool
	unordered    bool
	noAttributes bool
	carry        []made // certificates carried
	signer       made
	sidBySKI     bool
}

func hashWith(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA1:
		s := sha1.Sum(b)
		return s[:]
	}
	panic("hash")
}

func makeToken(t tokenSpec) []byte {
	info := tstInfo{Version: t.version, Policy: oidPolicy, MessageImprint: messageImprint{digestAlg(t.imprintOID), t.imprint}, SerialNumber: big.NewInt(77), GenTime: genTime(t.genTime), Accuracy: accuracy{Seconds: 1}, Nonce: t.nonce}
	content := marshal(info)
	// The signed attributes, each marshalled alone, then placed in the order the case wants.
	attr := func(oid asn1.ObjectIdentifier, value []byte) []byte {
		return marshal(attribute{Type: oid, Values: asn1.RawValue{FullBytes: tlv(0x31, value)}})
	}
	var attrs [][]byte
	attrs = append(attrs, attr(oidContentType, marshal(t.contentType)))
	md := hashWith(t.hash, content)
	attrs = append(attrs, attr(oidMessageDigest, marshal(md)))
	if t.dupAttribute {
		attrs = append(attrs, attr(oidMessageDigest, marshal(md)))
	}
	switch t.ess {
	case "v2":
		attrs = append(attrs, attr(oidESSV2, marshal(signingCertificateV2{[]essCertIDv2{{hashWith(crypto.SHA256, t.signer.der)}}})))
	case "other":
		attrs = append(attrs, attr(oidESSV2, marshal(signingCertificateV2{[]essCertIDv2{{hashWith(crypto.SHA256, t.essOther.der)}}})))
	}
	// Canonical DER order: by the encodings as octet strings.
	less := func(a, b []byte) bool {
		n := len(a)
		if len(b) > n {
			n = len(b)
		}
		for i := 0; i < n; i++ {
			var x, y byte
			if i < len(a) {
				x = a[i]
			}
			if i < len(b) {
				y = b[i]
			}
			if x != y {
				return x < y
			}
		}
		return false
	}
	for i := 0; i < len(attrs); i++ {
		for j := i + 1; j < len(attrs); j++ {
			if less(attrs[j], attrs[i]) {
				attrs[i], attrs[j] = attrs[j], attrs[i]
			}
		}
	}
	if t.unordered && len(attrs) >= 2 {
		attrs[0], attrs[len(attrs)-1] = attrs[len(attrs)-1], attrs[0]
	}
	var attrBytes []byte
	for _, a := range attrs {
		attrBytes = append(attrBytes, a...)
	}
	var signedAttrs asn1.RawValue
	var toSign []byte
	if t.noAttributes {
		toSign = content
	} else {
		signedAttrs = asn1.RawValue{FullBytes: tlv(0xA0, attrBytes)}
		toSign = tlv(0x31, attrBytes)
	}
	sig, err := t.signer.key.Sign(rand.Reader, hashWith(t.hash, toSign), t.hash)
	if err != nil {
		panic(err)
	}
	var sid asn1.RawValue
	if t.sidBySKI {
		sid = asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, Bytes: t.signer.cert.SubjectKeyId}
	} else {
		sid = asn1.RawValue{FullBytes: marshal(issuerAndSerial{asn1.RawValue{FullBytes: t.signer.cert.RawIssuer}, t.signer.cert.SerialNumber})}
	}
	version := int64(1)
	if t.sidBySKI {
		version = 3
	}
	var siDER []byte
	if t.noAttributes {
		siDER = marshal(struct {
			Version            int64
			SID                asn1.RawValue
			DigestAlgorithm    algorithmIdentifier
			SignatureAlgorithm algorithmIdentifier
			Signature          []byte
		}{version, sid, digestAlg(t.digestOID), algorithmIdentifier{Algorithm: t.sigOID}, sig})
	} else {
		siDER = marshal(signerInfo{Version: version, SID: sid, DigestAlgorithm: digestAlg(t.digestOID), SignedAttrs: signedAttrs, SignatureAlgorithm: algorithmIdentifier{Algorithm: t.sigOID}, Signature: sig})
	}
	var certBytes []byte
	for _, c := range t.carry {
		certBytes = append(certBytes, c.der...)
	}
	sd := signedData{Version: 3, DigestAlgorithms: asn1.RawValue{FullBytes: tlv(0x31, marshal(digestAlg(t.digestOID)))}, EncapContentInfo: encapContentInfo{oidTSTInfo, content}, SignerInfos: asn1.RawValue{FullBytes: tlv(0x31, siDER)}}
	if len(t.carry) > 0 {
		sd.Certificates = asn1.RawValue{FullBytes: tlv(0xA0, certBytes)}
	}
	ci := contentInfo{ContentType: oidSignedData, Content: asn1.RawValue{FullBytes: tlv(0xA0, marshal(sd))}}
	resp := timeStampResp{Status: pkiStatusInfo{t.status}}
	if t.status == 0 || t.status == 1 {
		resp.Token = asn1.RawValue{FullBytes: marshal(ci)}
	}
	return marshal(resp)
}

type fixture struct {
	Name     string `json:"name"`
	Response string `json:"response"`
	Request  string `json:"request"`
	Root     string `json:"root"`
	Chain    string `json:"chain,omitempty"`
	Expect   string `json:"expect"`
	Note     string `json:"note"`
}

func main() {
	digestHex := flag.String("digest", "", "the snapshot's digest, 64 hex")
	out := flag.String("out", "", "the output directory")
	flag.Parse()
	digest, err := hex.DecodeString(*digestHex)
	if err != nil || len(digest) != 32 || *out == "" {
		fmt.Fprintln(os.Stderr, "usage: fixtures -digest <64 hex> -out <dir>")
		os.Exit(2)
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		panic(err)
	}
	write := func(name string, b []byte) string {
		if err := os.WriteFile(filepath.Join(*out, name), b, 0o644); err != nil {
			panic(err)
		}
		return name
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2046, 1, 1, 0, 0, 0, 0, time.UTC)
	caUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	root := makeCert(certSpec{cn: "Fixture Root (never trusted)", ca: true, pathLen: -1, keyUsage: caUsage, notBefore: from, notAfter: until}, nil)
	middle := makeCert(certSpec{cn: "Fixture Middle (never trusted)", ca: true, pathLen: 0, keyUsage: caUsage, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, notBefore: from, notAfter: until}, &root)
	signerOf := func(s certSpec) made {
		if s.cn == "" {
			s.cn = "Fixture TSA (never trusted)"
		}
		if s.notBefore.IsZero() {
			s.notBefore, s.notAfter = from, until
		}
		return makeCert(s, &middle)
	}
	properSigner := signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true})
	nonce := new(big.Int).SetBytes([]byte{0x5a, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77})
	req := marshal(timeStampReq{Version: 1, MessageImprint: messageImprint{digestAlg(oidSHA256), digest}, Nonce: nonce, CertReq: true})
	reqV2 := marshal(timeStampReq{Version: 2, MessageImprint: messageImprint{digestAlg(oidSHA256), digest}, Nonce: nonce, CertReq: true})
	otherDigest := sha256.Sum256([]byte("another snapshot"))

	base := func() tokenSpec {
		return tokenSpec{status: 0, version: 1, imprintOID: oidSHA256, imprint: digest, nonce: nonce, genTime: "20261014120000Z", digestOID: oidSHA256, sigOID: oidECDSASHA256, hash: crypto.SHA256, contentType: oidTSTInfo, ess: "v2", carry: []made{properSigner, middle}, signer: properSigner}
	}
	rootPem := write("root.pem", pemOf(root))
	chainPem := write("chain.pem", pemOf(middle))
	reqFile := write("req.tsq", req)
	write("req-version-2.tsq", reqV2)
	write("other-root.pem", pemOf(makeCert(certSpec{cn: "Some Other Root", ca: true, pathLen: -1, keyUsage: caUsage, notBefore: from, notAfter: until}, nil)))
	write("two-roots.pem", append(pemOf(root), pemOf(makeCert(certSpec{cn: "A Second Root", ca: true, pathLen: -1, keyUsage: caUsage, notBefore: from, notAfter: until}, nil))...))

	var list []fixture
	add := func(name, expect, note string, t tokenSpec, rootFile, chainFile, reqF string) {
		list = append(list, fixture{Name: name, Response: write(name+".tsr", makeToken(t)), Request: reqF, Root: rootFile, Chain: chainFile, Expect: expect, Note: note})
	}
	add("proper", "established", "the control: a proper token from the throwaway authority, every step passing", base(), rootPem, chainPem, reqFile)
	t := base()
	t.sidBySKI = true
	add("signer-by-ski", "module_parse", "the signer identified by subject key identifier, which CMS allows: the tool's own timestamp reader refuses it (its PKCS #7 structures know only issuer and serial), the pinned module refuses it too, and the native reading refuses it at the module's parse, failing closed; outside the profile, recorded as such", t, rootPem, chainPem, reqFile)
	t = base()
	t.status = 1
	add("granted-with-mods", "status_granted_with_mods_refused", "status grantedWithMods (1), which the tool accepts; refused by the lab's status rule as a policy difference", t, rootPem, chainPem, reqFile)
	t = base()
	t.status = 2
	add("rejected", "status_not_granted", "status rejection (2), no token", t, rootPem, chainPem, reqFile)
	t = base()
	t.digestOID, t.sigOID, t.hash = oidSHA1, oidECDSASHA1, crypto.SHA1
	add("sha1-signing-digest", "policy", "the token signed with SHA-1 over a SHA-256 imprint (P3-S2-01): the tool accepts; the policy refuses; the standard library refuses to verify a SHA-1 signature", t, rootPem, chainPem, reqFile)
	t = base()
	t.digestOID = oidUnknownDigest
	add("digest-algorithm-unknown", "token_digest_algorithm", "the signer's digest algorithm identifier is not in the table; refused by name before anything is verified", t, rootPem, chainPem, reqFile)
	t = base()
	t.nonce = big.NewInt(12345)
	add("nonce-other", "binding_nonce", "the token's nonce is not the request's", t, rootPem, chainPem, reqFile)
	t = base()
	t.imprint = otherDigest[:]
	add("imprint-other", "binding_imprint_snapshot", "the token's imprint is another digest than the snapshot's and the request's", t, rootPem, chainPem, reqFile)
	t = base()
	t.version = 2
	add("tstinfo-version-2", "tstinfo_version", "a TSTInfo of version 2", t, rootPem, chainPem, reqFile)
	t = base()
	t.genTime = "20261014120000.000Z"
	add("gentime-trailing-zeros", "tstinfo_gentime_canonical", "genTime with fractional seconds of zeros, which RFC 3161 forbids", t, rootPem, chainPem, reqFile)
	t = base()
	t.genTime = "20261014120000.5Z"
	add("gentime-fraction", "established", "a third control: genTime with a non-zero fraction, which RFC 3161 allows (S3-02)", t, rootPem, chainPem, reqFile)
	t = base()
	t.contentType = oidData
	add("content-type-wrong", "content_type", "the content-type attribute names id-data, not id-ct-TSTInfo", t, rootPem, chainPem, reqFile)
	t = base()
	t.dupAttribute = true
	add("attribute-duplicate", "attribute_duplicate", "the message-digest attribute appears twice", t, rootPem, chainPem, reqFile)
	t = base()
	t.unordered = true
	add("attributes-unordered", "attributes_order", "the signed attributes out of canonical DER order, the signature valid over the bytes as they stand", t, rootPem, chainPem, reqFile)
	t = base()
	t.noAttributes = true
	add("attributes-absent", "attributes_present", "no signed attributes at all", t, rootPem, chainPem, reqFile)
	t = base()
	t.ess = "none"
	add("ess-absent", "ess_attribute_missing", "no ESS signing-certificate attribute", t, rootPem, chainPem, reqFile)
	t = base()
	t.ess, t.essOther = "other", &middle
	add("ess-other-certificate", "signer_identity_mismatch", "the ESS hash names the middle certificate, not the signer the identifier names", t, rootPem, chainPem, reqFile)
	t = base()
	t.carry = []made{middle}
	add("signer-not-carried", "signer_not_carried", "the token carries the middle certificate only; the signer identifier names no carried certificate", t, rootPem, chainPem, reqFile)
	t = base()
	t.carry = []made{properSigner, middle, root}
	add("root-carried", "established", "a fourth control: the token carries the root too, which must change nothing", t, rootPem, chainPem, reqFile)

	// Signers wrong in their own profile.
	s := signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("purpose-absent", "signer_purpose", "the signer carries no extended key usage", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: false})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("purpose-not-critical", "signer_purpose", "the time-stamping purpose present but not marked critical", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping, oidKPServerAuth}, ekuCritical: true})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("purpose-extra", "signer_purpose", "another purpose beside time-stamping", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageKeyAgreement, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("keyusage-no-digital-signature", "signer_key_usage", "the signer's key usage lacks digitalSignature", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, criticalUnknown: true})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("critical-unknown-extension-signer", "path_validated", "an unknown critical extension on the signer; the library refuses the path", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, notBefore: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC), notAfter: time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC)})
	t = base()
	t.signer, t.carry = s, []made{s, middle}
	add("signer-expired", "path_validated", "the signer's validity ended before the recorded verification time", t, rootPem, chainPem, reqFile)
	s = signerOf(certSpec{keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, rsaBits: 1024})
	t = base()
	t.signer, t.carry, t.sigOID = s, []made{s, middle}, oidSHA256RSA
	add("rsa-1024-signer", "policy", "a signer with a 1024-bit RSA key: below the table's minimum; the tool's answer recorded", t, rootPem, chainPem, reqFile)

	// Paths wrong in their own shape: their own roots and chains.
	leafMiddle := makeCert(certSpec{cn: "Fixture Middle That Is Not A CA (never trusted)", ca: false, pathLen: -1, keyUsage: x509.KeyUsageDigitalSignature, notBefore: from, notAfter: until}, &root)
	s = makeCert(certSpec{cn: "Fixture TSA (never trusted)", keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, notBefore: from, notAfter: until}, &leafMiddle)
	t = base()
	t.signer, t.carry = s, []made{s, leafMiddle}
	add("middle-not-ca", "path_validated", "the middle certificate is not a CA", t, rootPem, write("chain-middle-not-ca.pem", pemOf(leafMiddle)), reqFile)
	root0 := makeCert(certSpec{cn: "Fixture Root With Path Length 0 (never trusted)", ca: true, pathLen: 0, keyUsage: caUsage, notBefore: from, notAfter: until}, nil)
	mid0 := makeCert(certSpec{cn: "Fixture Middle Under Path Length 0 (never trusted)", ca: true, pathLen: -1, keyUsage: caUsage, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, notBefore: from, notAfter: until}, &root0)
	s = makeCert(certSpec{cn: "Fixture TSA (never trusted)", keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, notBefore: from, notAfter: until}, &mid0)
	t = base()
	t.signer, t.carry = s, []made{s, mid0}
	add("pathlen-violated", "path_validated", "the root allows no intermediate; one is on the path", t, write("root-pathlen-0.pem", pemOf(root0)), write("chain-pathlen-0.pem", pemOf(mid0)), reqFile)
	middle2 := makeCert(certSpec{cn: "Fixture Middle (never trusted)", ca: true, pathLen: 0, keyUsage: caUsage, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, notBefore: from, notAfter: until}, &root)
	t = base()
	t.carry = []made{properSigner, middle, middle2}
	add("two-certificates-one-subject", "path_ambiguous", "two different certificates share the middle's subject among the candidates: the library builds the chain through the one that signed the signer, and the reading then refuses the set as ambiguous rather than guessed, as the reference wrapper does (P3-S2-02); the tool verifies it", t, rootPem, chainPem, reqFile)
	midNoEKU := makeCert(certSpec{cn: "Fixture Middle Without Purpose (never trusted)", ca: true, pathLen: 0, keyUsage: caUsage, notBefore: from, notAfter: until}, &root)
	s = makeCert(certSpec{cn: "Fixture TSA (never trusted)", keyUsage: x509.KeyUsageDigitalSignature, eku: []asn1.ObjectIdentifier{oidKPTimeStamping}, ekuCritical: true, notBefore: from, notAfter: until}, &midNoEKU)
	t = base()
	t.signer, t.carry = s, []made{s, midNoEKU}
	add("middle-without-purpose", "established", "a fifth control: the middle carries no extended key usage, which RFC 5280 reads as unrestricted; the tool and the library agree", t, rootPem, write("chain-middle-without-purpose.pem", pemOf(midNoEKU)), reqFile)

	// The request wrong in itself.
	add("request-version-2", "request_version", "a request of version 2 (the token is proper)", base(), rootPem, chainPem, "req-version-2.tsq")

	enc, _ := json.MarshalIndent(list, "", "  ")
	write("fixtures.json", append(enc, '\n'))
	fmt.Printf("fixtures: %d cases written to %s\n", len(list), *out)
}
