// Package reading is the native reading of an RFC 3161 timestamp over the
// preserved files (the witness, Stage 3 step 3, the specification's draft
// 3, §1 steps 2 to 9 and the lab's checks of §3c). Every check is a named
// step with a stable code; nothing is thrown on malformed input, a result
// is returned; an unknown or unsupported thing is refused by name, never
// guessed. The structures are read with the standard library's
// encoding/asn1 and by the pinned timestamp module, and the two must
// agree; the signature over the signed attributes is verified over the
// bytes as they stand by the standard library (x509.CheckSignature); the
// certificate path is validated by crypto/x509 at the explicit time the
// caller gives, with the pinned anchor alone in the roots; the lab's own
// checks run over the signer and the token only, never over the path.
// Hashing and signature verification are the standard library's; nothing
// here computes a digest, a signature or a modular operation. No file,
// network, clock or environment is read here.
package reading

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/digitorus/timestamp"
)

// Input is what the reading takes: bytes and one explicit time. The
// snapshot's digest comes from the snapshot step, made outside this
// package (witness/snapshot.js, step 1 of the specification).
type Input struct {
	Request        []byte
	Response       []byte
	TrustPEM       []byte
	UntrustedPEM   []byte
	SnapshotDigest string
	At             string
}

// Step is one named check. Status is "ok", "refused" or "not_checked"; a
// check that could not run because an earlier one failed is not_checked,
// never a pass.
type Step struct {
	Code   string `json:"code"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

type RequestFacts struct {
	Version          int64  `json:"version"`
	ImprintAlgorithm string `json:"imprintAlgorithm"`
	Imprint          string `json:"imprint"`
	Nonce            string `json:"nonce,omitempty"`
	CertRequested    bool   `json:"certRequested"`
}

type TokenFacts struct {
	Status           int64    `json:"status"`
	Policy           string   `json:"policy"`
	ImprintAlgorithm string   `json:"imprintAlgorithm"`
	Imprint          string   `json:"imprint"`
	Serial           string   `json:"serial"`
	GenTime          string   `json:"genTime"`
	GenTimeRaw       string   `json:"genTimeRaw"`
	Nonce            string   `json:"nonce,omitempty"`
	Accuracy         string   `json:"accuracy,omitempty"`
	Ordering         bool     `json:"ordering"`
	TSA              string   `json:"tsa,omitempty"`
	Carried          int      `json:"carried"`
	SignedAttributes []string `json:"signedAttributes"`
}

type SignerFacts struct {
	Subject         string   `json:"subject"`
	Fingerprint     string   `json:"fingerprint"`
	Purposes        []string `json:"purposes"`
	PurposeCritical bool     `json:"purposeCritical"`
	KeyUsage        []string `json:"keyUsage"`
}

type PathFacts struct {
	Result    string   `json:"result"`
	Chains    int      `json:"chains,omitempty"`
	Subjects  []string `json:"subjects,omitempty"`
	Error     string   `json:"error,omitempty"`
	ErrorType string   `json:"errorType,omitempty"`
}

// Algorithms has the shape receipts.checkPolicy takes.
type Algorithms struct {
	Imprint      string        `json:"imprint"`
	Signing      *Signing      `json:"signing"`
	Signatures   []string      `json:"signatures"`
	PublicKeys   []PublicKey   `json:"publicKeys"`
	Path         []string      `json:"path"`
	Certificates []Certificate `json:"certificates"`
}
type Signing struct {
	Digest    string `json:"digest"`
	Signature string `json:"signature"`
	Effective string `json:"effective"`
}
type PublicKey struct {
	Algorithm string `json:"algorithm"`
	Bits      int    `json:"bits"`
}
type Certificate struct {
	Subject            string `json:"subject"`
	Where              string `json:"where"`
	SelfSigned         bool   `json:"selfSigned"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	PublicKeyAlgorithm string `json:"publicKeyAlgorithm"`
	Bits               int    `json:"bits"`
	Fingerprint        string `json:"fingerprint"`
}

type Result struct {
	OK         bool          `json:"ok"`
	At         string        `json:"at"`
	Steps      []Step        `json:"steps"`
	Request    *RequestFacts `json:"request"`
	Token      *TokenFacts   `json:"token"`
	Signer     *SignerFacts  `json:"signer"`
	Path       *PathFacts    `json:"path"`
	Algorithms *Algorithms   `json:"algorithms"`
	Root       string        `json:"root"`
	Revocation string        `json:"revocation"`
}

// The names, as the tool prints them (the specification's §1 item 2): a
// fixed table from object identifiers; an identifier not here is refused
// by name, never guessed.
var (
	oidSHA256              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	oidSHA384              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	oidSHA512              = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
	oidSHA1                = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
	oidMD5                 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 5}
	oidRSA                 = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	oidECPublic            = asn1.ObjectIdentifier{1, 2, 840, 10045, 2, 1}
	oidSignedData          = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	oidTSTInfo             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidContentType         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	oidMessageDigest       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}
	oidSigningTime         = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 5}
	oidESSV1               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 12}
	oidESSV2               = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 2, 47}
	oidExtKeyUsage         = asn1.ObjectIdentifier{2, 5, 29, 37}
	oidKeyUsage            = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidNameConstraints     = asn1.ObjectIdentifier{2, 5, 29, 30}
	oidCertificatePolicies = asn1.ObjectIdentifier{2, 5, 29, 32}
	oidKPTimeStamping      = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 8}
)

type algRow struct {
	name   string
	role   string // digest | signature | publicKey
	hash   crypto.Hash
	x509   x509.SignatureAlgorithm
	params string // "absent-or-null" | "absent" | "null"
}

var algorithmTable = []struct {
	oid asn1.ObjectIdentifier
	row algRow
}{
	{oidSHA256, algRow{"sha256", "digest", crypto.SHA256, 0, "absent-or-null"}},
	{oidSHA384, algRow{"sha384", "digest", crypto.SHA384, 0, "absent-or-null"}},
	{oidSHA512, algRow{"sha512", "digest", crypto.SHA512, 0, "absent-or-null"}},
	{oidSHA1, algRow{"sha1", "digest", crypto.SHA1, 0, "absent-or-null"}},
	{oidMD5, algRow{"md5", "digest", crypto.MD5, 0, "absent-or-null"}},
	// RSA PKCS #1 v1.5 signatures: RFC 4055 §5 says the parameters MUST be
	// NULL and that implementations MUST accept them absent as well.
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}, algRow{"sha256WithRSAEncryption", "signature", crypto.SHA256, x509.SHA256WithRSA, "absent-or-null"}},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}, algRow{"sha384WithRSAEncryption", "signature", crypto.SHA384, x509.SHA384WithRSA, "absent-or-null"}},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}, algRow{"sha512WithRSAEncryption", "signature", crypto.SHA512, x509.SHA512WithRSA, "absent-or-null"}},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 5}, algRow{"sha1WithRSAEncryption", "signature", crypto.SHA1, x509.SHA1WithRSA, "absent-or-null"}},
	{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 4}, algRow{"md5WithRSAEncryption", "signature", crypto.MD5, x509.MD5WithRSA, "absent-or-null"}},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}, algRow{"ecdsa-with-SHA256", "signature", crypto.SHA256, x509.ECDSAWithSHA256, "absent"}},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}, algRow{"ecdsa-with-SHA384", "signature", crypto.SHA384, x509.ECDSAWithSHA384, "absent"}},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}, algRow{"ecdsa-with-SHA512", "signature", crypto.SHA512, x509.ECDSAWithSHA512, "absent"}},
	{asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 1}, algRow{"ecdsa-with-SHA1", "signature", crypto.SHA1, x509.ECDSAWithSHA1, "absent"}},
	{oidRSA, algRow{"rsaEncryption", "publicKey", 0, 0, "absent-or-null"}},
	{oidECPublic, algRow{"id-ecPublicKey", "publicKey", 0, 0, "present"}},
}

func lookup(oid asn1.ObjectIdentifier) (algRow, bool) {
	for _, e := range algorithmTable {
		if e.oid.Equal(oid) {
			return e.row, true
		}
	}
	return algRow{}, false
}

// The RSA signature named in CMS as the bare key algorithm composes with
// the digest into the table's form, as the reference wrapper does.
func effectiveSignature(digest, signature string) string {
	if signature == "rsaEncryption" {
		return digest + "WithRSAEncryption"
	}
	return signature
}

func paramsAre(p asn1.RawValue, rule string) (bool, string) {
	absent := len(p.FullBytes) == 0
	isNull := len(p.FullBytes) == 2 && p.FullBytes[0] == 0x05 && p.FullBytes[1] == 0x00
	switch rule {
	case "absent-or-null":
		return absent || isNull, "absent or NULL"
	case "absent":
		return absent, "absent"
	case "null":
		return isNull, "NULL"
	case "present":
		return !absent, "present"
	}
	return false, rule
}

// The structures, read with encoding/asn1 as the specifications lay them
// out; RawValues where the bytes themselves matter.
type algorithmIdentifier struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters asn1.RawValue `asn1:"optional"`
}
type messageImprint struct {
	HashAlgorithm algorithmIdentifier
	HashedMessage []byte
}
type timeStampReq struct {
	Version        int64
	MessageImprint messageImprint
	ReqPolicy      asn1.ObjectIdentifier `asn1:"optional"`
	Nonce          *big.Int              `asn1:"optional"`
	CertReq        bool                  `asn1:"optional,default:false"`
	Extensions     asn1.RawValue         `asn1:"optional,tag:0"`
}
type pkiStatusInfo struct {
	Status       int64
	StatusString []string       `asn1:"optional,utf8"`
	FailInfo     asn1.BitString `asn1:"optional"`
}
type timeStampResp struct {
	Status         pkiStatusInfo
	TimeStampToken asn1.RawValue `asn1:"optional"`
}
type contentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}
type encapContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,optional,tag:0"`
}
type signedData struct {
	Version          int64
	DigestAlgorithms asn1.RawValue
	EncapContentInfo encapContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      asn1.RawValue
}
type signerInfo struct {
	Version            int64
	SID                asn1.RawValue
	DigestAlgorithm    algorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm algorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}
type issuerAndSerial struct {
	Issuer asn1.RawValue
	Serial *big.Int
}
type attribute struct {
	Type   asn1.ObjectIdentifier
	Values asn1.RawValue
}

// Accuracy ::= SEQUENCE { seconds INTEGER OPTIONAL, millis [0] INTEGER
// OPTIONAL, micros [1] INTEGER OPTIONAL }; typed so that an absent accuracy
// never lets the nonce be read as the accuracy.
type accuracy struct {
	Seconds int64 `asn1:"optional"`
	Millis  int64 `asn1:"optional,tag:0"`
	Micros  int64 `asn1:"optional,tag:1"`
}
type tstInfo struct {
	Version        int64
	Policy         asn1.ObjectIdentifier
	MessageImprint messageImprint
	SerialNumber   *big.Int
	GenTime        asn1.RawValue
	Accuracy       accuracy      `asn1:"optional"`
	Ordering       bool          `asn1:"optional,default:false"`
	Nonce          *big.Int      `asn1:"optional"`
	TSA            asn1.RawValue `asn1:"optional,tag:0"`
	Extensions     asn1.RawValue `asn1:"optional,tag:1"`
}
type extension struct {
	ID       asn1.ObjectIdentifier
	Critical bool `asn1:"optional"`
	Value    []byte
}
type essCertID struct {
	CertHash     []byte
	IssuerSerial asn1.RawValue `asn1:"optional"`
}
type essCertIDv2 struct {
	HashAlgorithm algorithmIdentifier `asn1:"optional"`
	CertHash      []byte
	IssuerSerial  asn1.RawValue `asn1:"optional"`
}
type signingCertificateV1 struct {
	Certs    []essCertID
	Policies asn1.RawValue `asn1:"optional"`
}
type signingCertificateV2 struct {
	Certs    []essCertIDv2
	Policies asn1.RawValue `asn1:"optional"`
}
type outerCertificate struct {
	TBS       asn1.RawValue
	Algorithm algorithmIdentifier
	Signature asn1.BitString
}

var genTimeCanonical = regexp.MustCompile(`^[0-9]{14}(\.[0-9]*[1-9])?Z$`)

func unmarshalWhole(b []byte, v any) error {
	rest, err := asn1.Unmarshal(b, v)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("%d trailing byte(s) after the structure", len(rest))
	}
	return nil
}

// An optional RawValue field matches whatever element stands in its place
// (the standard library does not check the tag for it), so every such
// field is checked here: absent, or exactly the class and tag its
// specification gives, and compound where it must be. Found by the
// mutations of the equivalence harness: a request whose certReq boolean
// had its tag flipped was read as "extensions" and accepted, where the
// tool refuses it.
func optionalIs(rv asn1.RawValue, class, tag int, compound bool) bool {
	if len(rv.FullBytes) == 0 {
		return true
	}
	return rv.Class == class && rv.Tag == tag && rv.IsCompound == compound
}

// The bytes as they stand must be what the standard library encodes from
// what it read: canonical DER, with nothing swallowed by an optional field.
func roundTrips(original []byte, v any) bool {
	again, err := asn1.Marshal(v)
	return err == nil && bytes.Equal(again, original)
}

func hexUpper(b *big.Int) string {
	if b == nil {
		return ""
	}
	return "0x" + strings.ToUpper(b.Text(16))
}

func fingerprintOf(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func digestWith(h crypto.Hash, b []byte) []byte {
	switch h {
	case crypto.SHA256:
		s := sha256.Sum256(b)
		return s[:]
	case crypto.SHA384:
		s := sha512.Sum384(b)
		return s[:]
	case crypto.SHA512:
		s := sha512.Sum512(b)
		return s[:]
	case crypto.SHA1:
		s := sha1.Sum(b)
		return s[:]
	case crypto.MD5:
		s := md5.Sum(b)
		return s[:]
	}
	return nil
}

func publicKeyOf(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "rsaEncryption", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "id-ecPublicKey", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "ED25519", 256
	}
	return "unknown public key algorithm " + c.PublicKeyAlgorithm.String(), 0
}

func signatureAlgorithmOf(c *x509.Certificate) (string, bool) {
	var outer outerCertificate
	if err := unmarshalWhole(c.Raw, &outer); err != nil {
		return "unreadable", false
	}
	row, ok := lookup(outer.Algorithm.Algorithm)
	if !ok || row.role != "signature" {
		return outer.Algorithm.Algorithm.String(), false
	}
	return row.name, true
}

func hasExtension(c *x509.Certificate, oid asn1.ObjectIdentifier) (pkix.Extension, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e, true
		}
	}
	return pkix.Extension{}, false
}

func keyUsageNames(c *x509.Certificate) []string {
	names := []string{}
	pairs := []struct {
		u x509.KeyUsage
		n string
	}{{x509.KeyUsageDigitalSignature, "digitalSignature"}, {x509.KeyUsageContentCommitment, "nonRepudiation"}, {x509.KeyUsageKeyEncipherment, "keyEncipherment"}, {x509.KeyUsageDataEncipherment, "dataEncipherment"}, {x509.KeyUsageKeyAgreement, "keyAgreement"}, {x509.KeyUsageCertSign, "keyCertSign"}, {x509.KeyUsageCRLSign, "cRLSign"}, {x509.KeyUsageEncipherOnly, "encipherOnly"}, {x509.KeyUsageDecipherOnly, "decipherOnly"}}
	for _, p := range pairs {
		if c.KeyUsage&p.u != 0 {
			names = append(names, p.n)
		}
	}
	return names
}

// The trust file: exactly one CERTIFICATE block and no other PEM block
// (the reference wrapper's invariant); the anchor.
func anchorOf(pemBytes []byte) (*x509.Certificate, error) {
	var found *x509.Certificate
	rest := pemBytes
	count := 0
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("the trust file carries a %s block; only one certificate is allowed", blk.Type)
		}
		count++
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("the trust file's certificate does not parse: %v", err)
		}
		found = c
	}
	if count != 1 {
		return nil, fmt.Errorf("the trust file holds %d certificate(s); exactly one, the anchor, is required", count)
	}
	return found, nil
}

func certsOfPEM(pemBytes []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := pemBytes
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// reader carries the steps and the facts as the reading proceeds.
type reader struct {
	r      Result
	halted bool
}

func (rd *reader) ok(code, detail string) {
	rd.r.Steps = append(rd.r.Steps, Step{code, "ok", detail})
}
func (rd *reader) refuse(code, detail string) bool {
	rd.r.Steps = append(rd.r.Steps, Step{code, "refused", detail})
	return false
}
func (rd *reader) check(code string, cond bool, okDetail, badDetail string) bool {
	if cond {
		rd.ok(code, okDetail)
		return true
	}
	return rd.refuse(code, badDetail)
}
func (rd *reader) notChecked(code, why string) {
	rd.r.Steps = append(rd.r.Steps, Step{code, "not_checked", "not checked: " + why})
}

// Read runs the reading. It never panics out: a panic inside becomes a
// refused step, as nothing thrown on malformed input requires.
func Read(in Input) (result Result) {
	rd := &reader{r: Result{Revocation: "revocation not checked: no revocation list or responder is consulted, as the reference procedure consults none; the path is validated without revocation information, and this sentence comes from the reading's own rule"}}
	defer func() {
		if p := recover(); p != nil {
			rd.refuse("reading_panicked", fmt.Sprintf("the reading stopped on malformed input: %v", p))
			rd.r.OK = false
			result = rd.r
		}
	}()
	rd.run(in)
	rd.r.OK = true
	for _, s := range rd.r.Steps {
		if s.Status != "ok" {
			rd.r.OK = false
			break
		}
	}
	return rd.r
}

func (rd *reader) run(in Input) {
	// The explicit verification time, first: nothing proceeds without it.
	at, err := time.Parse(time.RFC3339, in.At)
	if err != nil || in.At == "" {
		rd.refuse("verification_time", "the verification time must be given as an RFC 3339 date-time; the reading never reads a clock")
		return
	}
	rd.r.At = at.UTC().Format(time.RFC3339)
	rd.ok("verification_time", "the explicit time "+rd.r.At+", given by the caller and used for the path and recorded; never a clock read here")
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(in.SnapshotDigest) {
		rd.refuse("snapshot_digest", "the snapshot's digest must be given as 64 lowercase hex characters by the snapshot step")
		return
	}
	rd.ok("snapshot_digest", "sha256:"+in.SnapshotDigest+", from the snapshot step")

	// 2. The request.
	var req timeStampReq
	if err := unmarshalWhole(in.Request, &req); err != nil {
		rd.refuse("request_read", "the request does not parse as a TimeStampReq: "+err.Error())
		return
	}
	if !optionalIs(req.Extensions, asn1.ClassContextSpecific, 0, true) {
		rd.refuse("request_read", "the request carries an element where its extensions would be that is not the extensions; refused")
		return
	}
	if len(req.Extensions.FullBytes) > 0 {
		rd.refuse("request_read", "the request carries extensions, which are outside the profile; refused")
		return
	}
	if !roundTrips(in.Request, req) {
		rd.refuse("request_read", "the request's bytes are not the canonical DER of what was read; refused")
		return
	}
	rd.ok("request_read", "TimeStampReq read, canonical")
	if !rd.check("request_version", req.Version == 1, "version 1", fmt.Sprintf("version %d; only version 1 is read", req.Version)) {
		return
	}
	reqAlg, known := lookup(req.MessageImprint.HashAlgorithm.Algorithm)
	if !known || reqAlg.role != "digest" {
		rd.refuse("request_imprint_algorithm", "algorithm_unknown: the request's imprint algorithm "+req.MessageImprint.HashAlgorithm.Algorithm.String()+" is not in the table; an unknown algorithm is refused by name")
		return
	}
	rd.ok("request_imprint_algorithm", reqAlg.name)
	if pok, want := paramsAre(req.MessageImprint.HashAlgorithm.Parameters, reqAlg.params); !pok {
		rd.refuse("request_algorithm_parameters", "the request's imprint algorithm parameters are not what "+reqAlg.name+" requires ("+want+")")
		return
	}
	rd.ok("request_algorithm_parameters", "as "+reqAlg.name+" requires")
	rd.r.Request = &RequestFacts{Version: req.Version, ImprintAlgorithm: reqAlg.name, Imprint: hex.EncodeToString(req.MessageImprint.HashedMessage), Nonce: hexUpper(req.Nonce), CertRequested: req.CertReq}

	// 3. The response and its status.
	var resp timeStampResp
	if err := unmarshalWhole(in.Response, &resp); err != nil {
		rd.refuse("response_read", "the response does not parse as a TimeStampResp: "+err.Error())
		return
	}
	rd.ok("response_read", "TimeStampResp read")
	switch resp.Status.Status {
	case 0:
		rd.ok("response_status_granted", "granted (0)")
	case 1:
		rd.refuse("status_granted_with_mods_refused", "the status is grantedWithMods (1), which the tool accepts and RFC 3161 permits; refused by the lab's policy, as a policy difference and never a cryptographic failure")
		return
	default:
		rd.refuse("status_not_granted", fmt.Sprintf("the status is %d, not granted", resp.Status.Status))
		return
	}
	if len(resp.TimeStampToken.FullBytes) == 0 {
		rd.refuse("token_structure", "a granted response carries no token")
		return
	}

	// 4. The token's structure.
	var ci contentInfo
	if err := unmarshalWhole(resp.TimeStampToken.FullBytes, &ci); err != nil {
		rd.refuse("token_structure", "the token does not parse as a ContentInfo: "+err.Error())
		return
	}
	if !ci.ContentType.Equal(oidSignedData) {
		rd.refuse("token_structure", "the token's content type is "+ci.ContentType.String()+", not id-signedData")
		return
	}
	var sd signedData
	if err := unmarshalWhole(ci.Content.Bytes, &sd); err != nil {
		rd.refuse("token_structure", "the token's SignedData does not parse: "+err.Error())
		return
	}
	if !optionalIs(sd.Certificates, asn1.ClassContextSpecific, 0, true) || !optionalIs(sd.CRLs, asn1.ClassContextSpecific, 1, true) {
		rd.refuse("token_structure", "the SignedData carries an element where its certificates or CRLs would be that is neither; refused")
		return
	}
	if sd.SignerInfos.Class != asn1.ClassUniversal || sd.SignerInfos.Tag != asn1.TagSet || sd.DigestAlgorithms.Class != asn1.ClassUniversal || sd.DigestAlgorithms.Tag != asn1.TagSet {
		rd.refuse("token_structure", "the SignedData's digestAlgorithms or signerInfos is not a SET; refused")
		return
	}
	if !sd.EncapContentInfo.EContentType.Equal(oidTSTInfo) {
		rd.refuse("token_structure", "the encapsulated content type is "+sd.EncapContentInfo.EContentType.String()+", not id-ct-TSTInfo")
		return
	}
	if len(sd.EncapContentInfo.EContent) == 0 {
		rd.refuse("token_structure", "the token carries no encapsulated TSTInfo")
		return
	}
	// Exactly one SignerInfo.
	var signers []asn1.RawValue
	rest := sd.SignerInfos.Bytes
	for len(rest) > 0 {
		var one asn1.RawValue
		r2, err := asn1.Unmarshal(rest, &one)
		if err != nil {
			rd.refuse("token_structure", "the signerInfos do not parse: "+err.Error())
			return
		}
		signers = append(signers, one)
		rest = r2
	}
	if len(signers) != 1 {
		rd.refuse("token_structure", fmt.Sprintf("the token carries %d signer(s); exactly one is expected", len(signers)))
		return
	}
	var si signerInfo
	if err := unmarshalWhole(signers[0].FullBytes, &si); err != nil {
		rd.refuse("token_structure", "the SignerInfo does not parse: "+err.Error())
		return
	}
	if !optionalIs(si.SignedAttrs, asn1.ClassContextSpecific, 0, true) || !optionalIs(si.UnsignedAttrs, asn1.ClassContextSpecific, 1, true) {
		rd.refuse("token_structure", "the SignerInfo carries an element where its signed or unsigned attributes would be that is neither; refused")
		return
	}
	// The carried certificates: each a Certificate, no other choice.
	var carried []*x509.Certificate
	rest = sd.Certificates.Bytes
	for len(rest) > 0 {
		var one asn1.RawValue
		r2, err := asn1.Unmarshal(rest, &one)
		if err != nil {
			rd.refuse("token_structure", "the carried certificates do not parse: "+err.Error())
			return
		}
		if one.Class != asn1.ClassUniversal || one.Tag != asn1.TagSequence {
			rd.refuse("token_structure", "a carried certificate choice is not a certificate; refused")
			return
		}
		// A carried certificate the standard library cannot parse refuses the
		// token, fail closed, whether or not the path would need it: the
		// tool's parser reads some of what the standard library's refuses,
		// so the reference may establish where this refuses; the equivalence
		// record names that class (parser strictness on carried material)
		// for the reader rather than loosening the reading to match.
		c, err := x509.ParseCertificate(one.FullBytes)
		if err != nil {
			rd.refuse("token_structure", "a carried certificate does not parse: "+err.Error())
			return
		}
		carried = append(carried, c)
		rest = r2
	}
	rd.ok("token_structure", fmt.Sprintf("SignedData version %d, one SignerInfo, %d carried certificate(s), the TSTInfo encapsulated", sd.Version, len(carried)))

	// The signer identifier.
	var sidIssuer []byte
	var sidSerial *big.Int
	var sidSKI []byte
	switch {
	case si.SID.Class == asn1.ClassUniversal && si.SID.Tag == asn1.TagSequence:
		var ias issuerAndSerial
		if err := unmarshalWhole(si.SID.FullBytes, &ias); err != nil {
			rd.refuse("token_signer_identifier", "the issuer and serial number do not parse: "+err.Error())
			return
		}
		sidIssuer = ias.Issuer.FullBytes
		sidSerial = ias.Serial
		rd.ok("token_signer_identifier", "issuer and serial number "+hexUpper(sidSerial))
	case si.SID.Class == asn1.ClassContextSpecific && si.SID.Tag == 0:
		sidSKI = si.SID.Bytes
		rd.ok("token_signer_identifier", "subject key identifier "+hex.EncodeToString(sidSKI))
	default:
		rd.refuse("token_signer_identifier", "the signer identifier is neither an issuer and serial number nor a subject key identifier")
		return
	}

	// The token's own algorithms, named.
	digAlg, known := lookup(si.DigestAlgorithm.Algorithm)
	if !known || digAlg.role != "digest" {
		rd.refuse("token_digest_algorithm", "algorithm_unknown: the signer's digest algorithm "+si.DigestAlgorithm.Algorithm.String()+" is not in the table; refused by name")
		return
	}
	rd.ok("token_digest_algorithm", digAlg.name)
	sigAlg, known := lookup(si.SignatureAlgorithm.Algorithm)
	if !known || (sigAlg.role != "signature" && !(sigAlg.role == "publicKey" && sigAlg.name == "rsaEncryption")) {
		rd.refuse("token_signature_algorithm", "algorithm_unknown: the signer's signature algorithm "+si.SignatureAlgorithm.Algorithm.String()+" is not in the table; refused by name")
		return
	}
	effective := effectiveSignature(digAlg.name, sigAlg.name)
	rd.ok("token_signature_algorithm", sigAlg.name+func() string {
		if effective != sigAlg.name {
			return " (" + effective + ")"
		}
		return ""
	}())
	if pok, want := paramsAre(si.DigestAlgorithm.Parameters, digAlg.params); !pok {
		rd.refuse("token_algorithm_parameters", "the signer's digest algorithm parameters are not what "+digAlg.name+" requires ("+want+")")
		return
	}
	if pok, want := paramsAre(si.SignatureAlgorithm.Parameters, sigAlg.params); !pok {
		rd.refuse("token_algorithm_parameters", "the signer's signature algorithm parameters are not what "+sigAlg.name+" requires ("+want+")")
		return
	}
	rd.ok("token_algorithm_parameters", "as the algorithms require")
	// The SignedData's digestAlgorithms must list the signer's digest
	// algorithm, each entry a digest the table knows with the parameters it
	// requires (CMS §5.1); the tool refuses a token whose set does not.
	var digestSet []algorithmIdentifier
	rest = sd.DigestAlgorithms.Bytes
	for len(rest) > 0 {
		var one algorithmIdentifier
		r2, err := asn1.Unmarshal(rest, &one)
		if err != nil {
			rd.refuse("token_digest_algorithms_set", "the SignedData's digestAlgorithms do not parse: "+err.Error())
			return
		}
		digestSet = append(digestSet, one)
		rest = r2
	}
	listed := false
	for _, d := range digestSet {
		row, known := lookup(d.Algorithm)
		if !known || row.role != "digest" {
			rd.refuse("token_digest_algorithms_set", "the SignedData's digestAlgorithms name "+d.Algorithm.String()+", which is not a digest the table knows; refused")
			return
		}
		if pok, _ := paramsAre(d.Parameters, row.params); !pok {
			rd.refuse("token_digest_algorithms_set", "the SignedData's digestAlgorithms carry parameters "+row.name+" does not allow; refused")
			return
		}
		if d.Algorithm.Equal(si.DigestAlgorithm.Algorithm) {
			listed = true
		}
	}
	if !listed {
		rd.refuse("token_digest_algorithms_set", "the SignedData's digestAlgorithms do not list the signer's digest algorithm; refused")
		return
	}
	rd.ok("token_digest_algorithms_set", "the SignedData's digestAlgorithms list the signer's digest algorithm, each entry a digest the table knows")
	// The effective signature algorithm must itself be a table row for the verifier.
	effRow, known := func() (algRow, bool) {
		for _, e := range algorithmTable {
			if e.row.name == effective && e.row.role == "signature" {
				return e.row, true
			}
		}
		return algRow{}, false
	}()
	if !known {
		rd.refuse("token_signature_algorithm", "algorithm_unknown: "+effective+" is not a signature the table names")
		return
	}

	// The signed attributes: present, each at most once, in canonical order,
	// the content type, the message digest and the ESS attribute present.
	if len(si.SignedAttrs.FullBytes) == 0 {
		rd.refuse("attributes_present", "the token carries no signed attributes; RFC 3161 requires them")
		return
	}
	rd.ok("attributes_present", "signed attributes present")
	type attrRead struct {
		oid    asn1.ObjectIdentifier
		raw    []byte
		values asn1.RawValue
	}
	var attrs []attrRead
	rest = si.SignedAttrs.Bytes
	for len(rest) > 0 {
		var one asn1.RawValue
		r2, err := asn1.Unmarshal(rest, &one)
		if err != nil {
			rd.refuse("attributes_present", "the signed attributes do not parse: "+err.Error())
			return
		}
		var a attribute
		if err := unmarshalWhole(one.FullBytes, &a); err != nil {
			rd.refuse("attributes_present", "a signed attribute does not parse: "+err.Error())
			return
		}
		attrs = append(attrs, attrRead{a.Type, one.FullBytes, a.Values})
		rest = r2
	}
	names := []string{}
	seen := map[string]bool{}
	dup := ""
	for _, a := range attrs {
		n := a.oid.String()
		switch {
		case a.oid.Equal(oidContentType):
			n = "contentType"
		case a.oid.Equal(oidMessageDigest):
			n = "messageDigest"
		case a.oid.Equal(oidSigningTime):
			n = "signingTime"
		case a.oid.Equal(oidESSV1):
			n = "signingCertificate"
		case a.oid.Equal(oidESSV2):
			n = "signingCertificateV2"
		}
		names = append(names, n)
		if seen[a.oid.String()] && dup == "" {
			dup = n
		}
		seen[a.oid.String()] = true
	}
	if !rd.check("attribute_duplicate", dup == "", "each attribute at most once", "the attribute "+dup+" appears more than once; refused") {
		return
	}
	// Canonical DER order of a SET OF: the encodings compared as octet
	// strings, the shorter padded at its end with zeros (X.690 11.6).
	ordered := true
	for i := 1; i < len(attrs); i++ {
		if derLess(attrs[i].raw, attrs[i-1].raw) {
			ordered = false
			break
		}
	}
	if !rd.check("attributes_order", ordered, "in canonical DER order; the bytes signed are the bytes as they stand", "the signed attributes are not in canonical DER order; a reading that re-ordered them would verify something other than what was signed; refused") {
		return
	}
	singleValue := func(oid asn1.ObjectIdentifier) ([]byte, bool) {
		for _, a := range attrs {
			if a.oid.Equal(oid) {
				var v asn1.RawValue
				r2, err := asn1.Unmarshal(a.values.Bytes, &v)
				if err != nil || len(r2) != 0 {
					return nil, false
				}
				return v.FullBytes, true
			}
		}
		return nil, false
	}
	ctRaw, has := singleValue(oidContentType)
	if !has {
		rd.refuse("content_type", "the content-type attribute is absent or not a single value; refused")
		return
	}
	var ct asn1.ObjectIdentifier
	if err := unmarshalWhole(ctRaw, &ct); err != nil || !ct.Equal(oidTSTInfo) {
		rd.refuse("content_type", "the content-type attribute does not name id-ct-TSTInfo; refused")
		return
	}
	rd.ok("content_type", "id-ct-TSTInfo")
	mdRaw, has := singleValue(oidMessageDigest)
	if !has {
		rd.refuse("message_digest_present", "the message-digest attribute is absent or not a single value; refused")
		return
	}
	var md []byte
	if err := unmarshalWhole(mdRaw, &md); err != nil {
		rd.refuse("message_digest_present", "the message-digest attribute does not parse as an octet string")
		return
	}
	rd.ok("message_digest_present", "present")
	essV1Raw, hasV1 := singleValue(oidESSV1)
	essV2Raw, hasV2 := singleValue(oidESSV2)
	if !hasV1 && !hasV2 {
		rd.refuse("ess_attribute_missing", "the token carries no ESS signing-certificate attribute (SigningCertificate or SigningCertificateV2), which RFC 3161 requires; refused whether or not the tool would accept it")
		return
	}
	rd.ok("ess_attribute", func() string {
		if hasV1 && hasV2 {
			return "signingCertificate and signingCertificateV2"
		} else if hasV2 {
			return "signingCertificateV2"
		}
		return "signingCertificate"
	}())

	// 5. The TSTInfo.
	var tst tstInfo
	if err := unmarshalWhole(sd.EncapContentInfo.EContent, &tst); err != nil {
		rd.refuse("tstinfo_read", "the TSTInfo does not parse: "+err.Error())
		return
	}
	if !optionalIs(tst.TSA, asn1.ClassContextSpecific, 0, true) || !optionalIs(tst.Extensions, asn1.ClassContextSpecific, 1, true) {
		rd.refuse("tstinfo_read", "the TSTInfo carries an element where its tsa or extensions would be that is neither; refused")
		return
	}
	if tst.GenTime.Class != asn1.ClassUniversal {
		rd.refuse("tstinfo_read", "the TSTInfo's genTime is not a universal time type; refused")
		return
	}
	if !roundTrips(sd.EncapContentInfo.EContent, tst) {
		rd.refuse("tstinfo_read", "the TSTInfo's bytes are not the canonical DER of what was read; refused")
		return
	}
	rd.ok("tstinfo_read", "TSTInfo read, canonical")
	if !rd.check("tstinfo_version", tst.Version == 1, "version 1", fmt.Sprintf("version %d; only version 1 is read", tst.Version)) {
		return
	}
	tokAlg, known := lookup(tst.MessageImprint.HashAlgorithm.Algorithm)
	if !known || tokAlg.role != "digest" {
		rd.refuse("tstinfo_imprint_algorithm", "algorithm_unknown: the token's imprint algorithm "+tst.MessageImprint.HashAlgorithm.Algorithm.String()+" is not in the table; refused by name")
		return
	}
	if pok, want := paramsAre(tst.MessageImprint.HashAlgorithm.Parameters, tokAlg.params); !pok {
		rd.refuse("tstinfo_imprint_algorithm", "the token's imprint algorithm parameters are not what "+tokAlg.name+" requires ("+want+")")
		return
	}
	rd.ok("tstinfo_imprint_algorithm", tokAlg.name)
	genRaw := string(tst.GenTime.Bytes)
	if tst.GenTime.Tag != asn1.TagGeneralizedTime || !genTimeCanonical.MatchString(genRaw) {
		rd.refuse("tstinfo_gentime_canonical", "genTime is not a GeneralizedTime in the canonical form RFC 3161 requires (YYYYMMDDHHMMSS[.fraction]Z, no trailing zeros): "+genRaw)
		return
	}
	genTime, err := time.ParseInLocation("20060102150405", genRaw[:14], time.UTC)
	if err != nil {
		rd.refuse("tstinfo_gentime_canonical", "genTime does not read as a time: "+genRaw)
		return
	}
	rd.ok("tstinfo_gentime_canonical", genRaw)
	// Extensions: a critical one is refused by name.
	if len(tst.Extensions.Bytes) > 0 {
		rest = tst.Extensions.Bytes
		for len(rest) > 0 {
			var one asn1.RawValue
			r2, err := asn1.Unmarshal(rest, &one)
			if err != nil {
				rd.refuse("tstinfo_critical_extension", "the TSTInfo extensions do not parse: "+err.Error())
				return
			}
			var e extension
			if err := unmarshalWhole(one.FullBytes, &e); err != nil {
				rd.refuse("tstinfo_critical_extension", "a TSTInfo extension does not parse: "+err.Error())
				return
			}
			if e.Critical {
				rd.refuse("tstinfo_critical_extension", "the TSTInfo carries a critical extension "+e.ID.String()+" this reading does not process; refused by name")
				return
			}
			rest = r2
		}
	}
	rd.ok("tstinfo_critical_extension", "no critical extension")
	tsaName := ""
	if len(tst.TSA.FullBytes) > 0 {
		tsaName = "named (" + fmt.Sprintf("%d bytes", len(tst.TSA.FullBytes)) + ")"
	}
	acc := ""
	if tst.Accuracy.Seconds != 0 || tst.Accuracy.Millis != 0 || tst.Accuracy.Micros != 0 {
		acc = fmt.Sprintf("%ds %dms %dus", tst.Accuracy.Seconds, tst.Accuracy.Millis, tst.Accuracy.Micros)
	}
	rd.r.Token = &TokenFacts{Status: resp.Status.Status, Policy: tst.Policy.String(), ImprintAlgorithm: tokAlg.name, Imprint: hex.EncodeToString(tst.MessageImprint.HashedMessage), Serial: hexUpper(tst.SerialNumber), GenTime: genTime.UTC().Format(time.RFC3339), GenTimeRaw: genRaw, Nonce: hexUpper(tst.Nonce), Accuracy: acc, Ordering: tst.Ordering, TSA: tsaName, Carried: len(carried), SignedAttributes: names}

	// 6. The bindings.
	if !rd.check("binding_imprint_algorithm", reqAlg.name == tokAlg.name, reqAlg.name, "the request's imprint algorithm ("+reqAlg.name+") and the token's ("+tokAlg.name+") differ") {
		return
	}
	imprintHex := rd.r.Token.Imprint
	if !rd.check("binding_imprint_snapshot", imprintHex == in.SnapshotDigest && rd.r.Request.Imprint == in.SnapshotDigest, "the token's imprint and the request's are the snapshot's digest", "the imprint is not the snapshot's digest (token "+imprintHex+", request "+rd.r.Request.Imprint+", snapshot "+in.SnapshotDigest+")") {
		return
	}
	nonceOK := rd.r.Request.Nonce == rd.r.Token.Nonce
	if !rd.check("binding_nonce", nonceOK, func() string {
		if rd.r.Token.Nonce == "" {
			return "neither the request nor the token carries a nonce"
		}
		return "the token's nonce is the request's"
	}(), "the token's nonce ("+rd.r.Token.Nonce+") is not the request's ("+rd.r.Request.Nonce+")") {
		return
	}
	computed := digestWith(digAlg.hash, sd.EncapContentInfo.EContent)
	if !rd.check("binding_message_digest", computed != nil && bytes.Equal(computed, md), "the signed message digest is the digest of the encapsulated content under "+digAlg.name, "the signed message digest is not the digest of the encapsulated content under "+digAlg.name) {
		return
	}

	// 8. The signer: carried, named by the identifier, named by the ESS hash.
	var signer *x509.Certificate
	matches := 0
	for _, c := range carried {
		if sidSerial != nil {
			if bytes.Equal(c.RawIssuer, sidIssuer) && c.SerialNumber.Cmp(sidSerial) == 0 {
				signer = c
				matches++
			}
		} else if sidSKI != nil && bytes.Equal(c.SubjectKeyId, sidSKI) {
			signer = c
			matches++
		}
	}
	if matches != 1 {
		rd.refuse("signer_not_carried", fmt.Sprintf("the signer identifier names %d carried certificate(s); exactly one is required", matches))
		return
	}
	rd.ok("signer_carried", signer.Subject.String())
	rd.r.Signer = &SignerFacts{Subject: signer.Subject.String(), Fingerprint: fingerprintOf(signer.Raw), KeyUsage: keyUsageNames(signer), Purposes: []string{}}
	// The ESS attribute's hash names the signer, in whichever form it comes.
	essOK := true
	essDetail := []string{}
	if hasV1 {
		var v1 signingCertificateV1
		if err := unmarshalWhole(essV1Raw, &v1); err != nil || len(v1.Certs) == 0 {
			essOK = false
			essDetail = append(essDetail, "signingCertificate does not parse or names no certificate")
		} else if !bytes.Equal(v1.Certs[0].CertHash, digestWith(crypto.SHA1, signer.Raw)) {
			essOK = false
			essDetail = append(essDetail, "signingCertificate's SHA-1 hash names another certificate than the signer identifier does")
		} else {
			essDetail = append(essDetail, "signingCertificate (SHA-1, used to identify the certificate, not to trust it) names the signer")
		}
	}
	if hasV2 {
		var v2 signingCertificateV2
		if err := unmarshalWhole(essV2Raw, &v2); err != nil || len(v2.Certs) == 0 {
			essOK = false
			essDetail = append(essDetail, "signingCertificateV2 does not parse or names no certificate")
		} else {
			h := crypto.SHA256
			hname := "sha256"
			if len(v2.Certs[0].HashAlgorithm.Algorithm) > 0 {
				row, known := lookup(v2.Certs[0].HashAlgorithm.Algorithm)
				if !known || row.role != "digest" {
					essOK = false
					essDetail = append(essDetail, "signingCertificateV2 names a hash algorithm not in the table")
					h = 0
				} else {
					h = row.hash
					hname = row.name
				}
			}
			if h != 0 {
				if !bytes.Equal(v2.Certs[0].CertHash, digestWith(h, signer.Raw)) {
					essOK = false
					essDetail = append(essDetail, "signingCertificateV2's "+hname+" hash names another certificate than the signer identifier does")
				} else {
					essDetail = append(essDetail, "signingCertificateV2 ("+hname+") names the signer")
				}
			}
		}
	}
	if !essOK {
		rd.refuse("signer_identity_mismatch", strings.Join(essDetail, "; "))
		return
	}
	rd.ok("signer_identity", strings.Join(essDetail, "; "))

	// 7. The signature, over the signed attributes' bytes as they stand with
	// the outer tag read as a SET, by the standard library's verifier.
	signed := make([]byte, len(si.SignedAttrs.FullBytes))
	copy(signed, si.SignedAttrs.FullBytes)
	signed[0] = 0x31
	if err := signer.CheckSignature(effRow.x509, signed, si.Signature); err != nil {
		rd.refuse("signature_verified", "the signature over the signed attributes does not verify with the signer's key under "+effective+": "+err.Error())
		return
	}
	rd.ok("signature_verified", "verified with the signer's key under "+effective+" by the standard library")

	// The pinned module's own reading must agree with the raw one: the
	// structure, the imprint, the signature over the signed attributes and
	// the message digest, as it checks them. After the lab's own named
	// refusals, so that a token wrong in a named way is refused by that
	// name and the module's reading confirms what passed.
	mod, merr := timestamp.ParseResponse(in.Response)
	if merr != nil {
		rd.refuse("module_parse", "the pinned timestamp module refuses the response: "+merr.Error())
		return
	}
	rd.ok("module_parse", "the pinned timestamp module reads the response and verifies the signature and the message digest for itself")
	modImprint := hex.EncodeToString(mod.HashedMessage)
	modNonce := hexUpper(mod.Nonce)
	disagreements := []string{}
	compare := func(what, module, raw string) {
		if module != raw {
			disagreements = append(disagreements, what+" (module "+module+", raw "+raw+")")
		}
	}
	compare("imprint", modImprint, rd.r.Token.Imprint)
	compare("policy", mod.Policy.String(), rd.r.Token.Policy)
	compare("nonce", modNonce, rd.r.Token.Nonce)
	compare("genTime", mod.Time.UTC().Format(time.RFC3339), rd.r.Token.GenTime)
	compare("carried certificates", fmt.Sprintf("%d", len(mod.Certificates)), fmt.Sprintf("%d", len(carried)))
	if !rd.check("module_agrees", len(disagreements) == 0, "the pinned module's reading of the token agrees with the raw reading (imprint, policy, nonce, genTime, certificates), and its own check of the message digest and the signature passed", "the pinned module's reading of the token disagrees with the raw reading: "+strings.Join(disagreements, "; ")+"; refused") {
		return
	}

	// The lab's checks over the signer alone (§3c).
	ekuExt, hasEKU := hasExtension(signer, oidExtKeyUsage)
	purposes := []string{}
	for _, u := range signer.ExtKeyUsage {
		purposes = append(purposes, fmt.Sprintf("%d", u))
	}
	for _, u := range signer.UnknownExtKeyUsage {
		purposes = append(purposes, u.String())
	}
	rd.r.Signer.Purposes = purposes
	rd.r.Signer.PurposeCritical = hasEKU && ekuExt.Critical
	onlyTS := len(signer.ExtKeyUsage) == 1 && signer.ExtKeyUsage[0] == x509.ExtKeyUsageTimeStamping && len(signer.UnknownExtKeyUsage) == 0
	switch {
	case !hasEKU:
		rd.refuse("signer_purpose", "the signer carries no extended key usage; RFC 3161 requires id-kp-timeStamping, critical; refused")
		return
	case !onlyTS:
		rd.refuse("signer_purpose", "the signer's extended key usage is not id-kp-timeStamping alone; refused")
		return
	case !ekuExt.Critical:
		rd.refuse("signer_purpose", "the signer's extended key usage is not marked critical; RFC 3161 requires it critical; refused")
		return
	}
	rd.ok("signer_purpose", "id-kp-timeStamping alone, marked critical")
	if _, hasKU := hasExtension(signer, oidKeyUsage); !hasKU || signer.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		rd.refuse("signer_key_usage", "the signer's key usage does not include digitalSignature; refused")
		return
	}
	rd.ok("signer_key_usage", "digitalSignature present")

	// The anchor and the path (9), by crypto/x509 at the explicit time.
	anchor, err := anchorOf(in.TrustPEM)
	if err != nil {
		rd.refuse("trust_file", err.Error())
		return
	}
	rd.r.Root = fingerprintOf(anchor.Raw)
	rd.ok("trust_file", "exactly one certificate, the anchor "+rd.r.Root)
	roots := x509.NewCertPool()
	roots.AddCert(anchor)
	inters := x509.NewCertPool()
	for _, c := range carried {
		if !c.Equal(signer) {
			inters.AddCert(c)
		}
	}
	if len(in.UntrustedPEM) > 0 {
		extra, err := certsOfPEM(in.UntrustedPEM)
		if err != nil {
			rd.refuse("path_validated", "the untrusted file's certificates do not parse: "+err.Error())
			return
		}
		for _, c := range extra {
			inters.AddCert(c)
		}
	}
	chains, err := signer.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inters, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}})
	if err != nil {
		rd.r.Path = &PathFacts{Result: "refused", Error: err.Error(), ErrorType: fmt.Sprintf("%T", err)}
		rd.refuse("path_validated", "crypto/x509 refuses the path at "+rd.r.At+": "+err.Error()+" ("+fmt.Sprintf("%T", err)+")")
		return
	}
	chain := chains[0]
	subjects := []string{}
	for _, c := range chain {
		subjects = append(subjects, c.Subject.String())
	}
	rd.r.Path = &PathFacts{Result: "ok", Chains: len(chains), Subjects: subjects}
	rd.ok("path_validated", fmt.Sprintf("crypto/x509 validated %d chain(s) at %s with the time-stamping purpose; the first: %s", len(chains), rd.r.At, strings.Join(subjects, " > ")))
	endsAtAnchor := true
	for _, ch := range chains {
		if len(ch) == 0 || !bytes.Equal(ch[len(ch)-1].Raw, anchor.Raw) {
			endsAtAnchor = false
		}
	}
	if !rd.check("path_anchor", endsAtAnchor, "every chain ends at the pinned anchor", "a chain does not end at the pinned anchor; refused") {
		return
	}
	// A candidate set that leaves two different certificates for one place
	// on the path (the same subject, another fingerprint, the anchor's place
	// aside) is refused as ambiguous rather than resolved, as the reference
	// wrapper refuses it (the reader's P3-S2-02): the two readings agree on
	// what they will not guess.
	candidates := map[string]*x509.Certificate{}
	for _, c := range carried {
		candidates[fingerprintOf(c.Raw)] = c
	}
	if len(in.UntrustedPEM) > 0 {
		extra, _ := certsOfPEM(in.UntrustedPEM)
		for _, c := range extra {
			candidates[fingerprintOf(c.Raw)] = c
		}
	}
	for i, c := range chain {
		if i == 0 || i == len(chain)-1 {
			continue
		}
		n := 0
		for _, k := range candidates {
			if bytes.Equal(k.RawSubject, c.RawSubject) {
				n++
			}
		}
		if n > 1 {
			rd.refuse("path_ambiguous", fmt.Sprintf("%d different candidate certificates share the subject of a certificate on the path (%s); the path is ambiguous and is refused rather than guessed", n, c.Subject.String()))
			return
		}
	}
	rd.ok("path_ambiguous", "one candidate certificate for each place on the path")
	// The profile's refusals over the path's certificates (name constraints;
	// a critical certificate-policies extension), which the library applies
	// rather than refuses.
	for _, c := range chain {
		if _, has := hasExtension(c, oidNameConstraints); has {
			rd.refuse("path_profile", "a certificate on the path ("+c.Subject.String()+") carries name constraints, which are outside the profile; refused")
			return
		}
		if e, has := hasExtension(c, oidCertificatePolicies); has && e.Critical {
			rd.refuse("path_profile", "a certificate on the path ("+c.Subject.String()+") carries a critical certificate-policies extension, which the profile does not judge; refused")
			return
		}
	}
	rd.ok("path_profile", "no name constraints, no critical certificate-policies extension on the path")

	// The algorithms along the path, named for the policy: read here, judged
	// there. A name the table does not know is passed through as the
	// identifier it was read as, for the policy to refuse by name
	// (algorithm_unknown), as the reference does; a name that could not be
	// read at all refuses here. Certificates left out of the path are
	// described and never judged, as the reference describes them.
	algs := &Algorithms{Imprint: tokAlg.name, Signing: &Signing{Digest: digAlg.name, Signature: sigAlg.name, Effective: effective}, Path: subjects}
	sigSet := map[string]bool{}
	problems := []string{}
	describe := func(c *x509.Certificate, where string) Certificate {
		sa, _ := signatureAlgorithmOf(c)
		if sa == "unreadable" && where == "path" {
			problems = append(problems, "algorithm_not_read: the signature algorithm of "+c.Subject.String()+" could not be read")
		}
		pk, bits := publicKeyOf(c)
		if pk == "" && where != "left out" {
			problems = append(problems, "algorithm_not_read: the public key algorithm of "+c.Subject.String()+" could not be read")
		}
		return Certificate{Subject: c.Subject.String(), Where: where, SelfSigned: bytes.Equal(c.RawSubject, c.RawIssuer), SignatureAlgorithm: sa, PublicKeyAlgorithm: pk, Bits: bits, Fingerprint: fingerprintOf(c.Raw)}
	}
	keys := []PublicKey{}
	addKey := func(k PublicKey) {
		for _, x := range keys {
			if x == k {
				return
			}
		}
		keys = append(keys, k)
	}
	for _, c := range chain[:len(chain)-1] {
		d := describe(c, "path")
		sigSet[d.SignatureAlgorithm] = true
		addKey(PublicKey{d.PublicKeyAlgorithm, d.Bits})
		algs.Certificates = append(algs.Certificates, d)
	}
	a := describe(anchor, "anchor")
	addKey(PublicKey{a.PublicKeyAlgorithm, a.Bits})
	algs.Certificates = append(algs.Certificates, a)
	onPath := map[string]bool{}
	for _, c := range chain {
		onPath[fingerprintOf(c.Raw)] = true
	}
	for _, c := range carried {
		if !onPath[fingerprintOf(c.Raw)] {
			algs.Certificates = append(algs.Certificates, describe(c, "left out"))
		}
	}
	for s := range sigSet {
		algs.Signatures = append(algs.Signatures, s)
	}
	sort.Strings(algs.Signatures)
	algs.PublicKeys = keys
	if len(problems) > 0 {
		rd.refuse("algorithms_named", strings.Join(problems, "; "))
		return
	}
	rd.r.Algorithms = algs
	rd.ok("algorithms_named", fmt.Sprintf("imprint %s; the token signed with %s and %s; certificate signatures %s; keys %s", algs.Imprint, digAlg.name, sigAlg.name, strings.Join(algs.Signatures, ", "), func() string {
		parts := []string{}
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d bit", k.Algorithm, k.Bits))
		}
		return strings.Join(parts, ", ")
	}()))
	rd.ok("revocation_not_checked", rd.r.Revocation)
}

// derLess reports whether a sorts before b as DER SET OF components do.
func derLess(a, b []byte) bool {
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
