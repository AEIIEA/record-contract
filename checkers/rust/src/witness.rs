//! Checking a timestamp with OpenSSL alone (contract §7.5), under the trust pinned in the
//! contract's own text (§7.4). This module runs `openssl` and `tar`, the tools §8.1 names, and
//! reads what they print; OpenSSL's words are never part of the answer's compared fields.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::coverage;
use crate::datetime;
use crate::json::{obj, Value};
use crate::sha256::sha256_hex;

// §7.4, the trust pinned in the text: this checker's own copy of the policy.
const PINNED_ROOT: &str = "552f7bdcf1a7af9e6ce672017f4f12abf77240c78e761ac203d1d9d20ac89988";
const APPROVED_POLICIES: [&str; 1] = ["2.16.840.1.114412.7.1"];
const ACCEPTED_DIGESTS: [&str; 1] = ["sha256"];
const ACCEPTED_SIGNATURES: [&str; 1] = ["sha256WithRSAEncryption"];
const ACCEPTED_KEYS: [&str; 1] = ["rsaEncryption"];
const MIN_RSA_BITS: u32 = 2048;
const REFUSED_DIGESTS: [&str; 2] = ["sha1", "md5"];
const REFUSED_SIGNATURES: [&str; 3] = ["sha1WithRSAEncryption", "ecdsa-with-SHA1", "md5WithRSAEncryption"];

/// A certificate's name in the vectors' form (§7.5, 22 Nov): short field names in the
/// certificate's own order, `name=value` with no space around `=`, joined by `, `, nothing quoted
/// or escaped: `C=US, O=DigiCert, Inc., CN=...`. Given to every command that prints a name.
const NAMEOPT: &str = "utf8,sep_comma_plus_space";

struct Tool {
    ok: bool,
    stdout: String,
    #[allow(dead_code)]
    stderr: String,
}

/// Run a tool; `None` when it cannot be started (a tool missing).
fn run(program: &str, args: &[&str]) -> Option<Tool> {
    let out = Command::new(program).args(args).output().ok()?;
    Some(Tool {
        ok: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

fn temp_dir() -> Option<PathBuf> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_nanos();
    let dir = std::env::temp_dir().join(format!("aeiiea-witness-{}-{}", std::process::id(), nanos));
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&dir).ok()?;
    Some(dir)
}

fn field<'a>(text: &'a str, label: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.trim_start().strip_prefix(label)).map(|v| v.trim())
}

/// The bytes of a `Message data:` dump, as lowercase hex.
fn message_data(text: &str) -> Option<String> {
    let mut lines = text.lines().skip_while(|l| l.trim() != "Message data:");
    lines.next()?;
    let mut hex = String::new();
    for l in lines {
        // `    0000 - 2e 9a ... e1-68 7b ...   <ascii>`
        let rest = match l.trim_start().split_once(" - ") {
            Some((offset, rest)) if offset.len() == 4 && offset.bytes().all(|c| c.is_ascii_hexdigit()) => rest,
            _ => break,
        };
        let b = rest.as_bytes();
        let mut i = 0;
        while i + 2 <= b.len() && b[i].is_ascii_hexdigit() && b[i + 1].is_ascii_hexdigit() {
            hex.push(b[i].to_ascii_lowercase() as char);
            hex.push(b[i + 1].to_ascii_lowercase() as char);
            i += 2;
            if i < b.len() && (b[i] == b' ' || b[i] == b'-') {
                i += 1;
            } else {
                break;
            }
        }
    }
    if hex.is_empty() {
        None
    } else {
        Some(hex)
    }
}

/// `Oct 14 22:24:41 2026 GMT` as `2026-10-14T22:24:41Z`.
fn iso_time(openssl: &str) -> Option<String> {
    let parts: Vec<&str> = openssl.split_whitespace().collect();
    if parts.len() != 5 || parts[4] != "GMT" {
        return None;
    }
    let month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"].iter().position(|m| *m == parts[0])? + 1;
    let day: u32 = parts[1].parse().ok()?;
    let year: u32 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[2].split(':').collect();
    if hms.len() != 3 {
        return None;
    }
    let (h, mi): (u32, u32) = (hms[0].parse().ok()?, hms[1].parse().ok()?);
    // seconds may carry a fraction; the form given is to the second
    let s: u32 = hms[2].split('.').next()?.parse().ok()?;
    Some(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", year, month, day, h, mi, s))
}

fn pem_blocks(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur: Option<String> = None;
    for l in text.lines() {
        if l.starts_with("-----BEGIN CERTIFICATE-----") {
            cur = Some(String::new());
        }
        if let Some(c) = cur.as_mut() {
            c.push_str(l);
            c.push('\n');
        }
        if l.starts_with("-----END CERTIFICATE-----") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
        }
    }
    out
}

struct CertFacts {
    subject: String,
    issuer: String,
    signature: String,
    key_algorithm: String,
    key_bits: u32,
}

fn cert_facts(path: &Path) -> Option<CertFacts> {
    let p = path.to_str()?;
    let names = run("openssl", &["x509", "-in", p, "-noout", "-subject", "-issuer", "-nameopt", NAMEOPT])?;
    if !names.ok {
        return None;
    }
    let subject = field(&names.stdout, "subject=")?.to_string();
    let issuer = field(&names.stdout, "issuer=")?.to_string();
    let text = run("openssl", &["x509", "-in", p, "-noout", "-text"])?;
    if !text.ok {
        return None;
    }
    let signature = field(&text.stdout, "Signature Algorithm:")?.to_string();
    let key_algorithm = field(&text.stdout, "Public Key Algorithm:")?.to_string();
    // `Public-Key: (4096 bit)`
    let bits = field(&text.stdout, "Public-Key:")?;
    let key_bits: u32 = bits.trim_start_matches('(').split_whitespace().next()?.parse().ok()?;
    Some(CertFacts { subject, issuer, signature, key_algorithm, key_bits })
}

/// The first `algorithm:` after a label, within the signer's block of `openssl cms -cmsout -print`.
fn cms_algorithm(text: &str, label: &str) -> Option<String> {
    let mut lines = text.lines().skip_while(|l| !l.trim_start().starts_with("signerInfos:"));
    lines.next()?;
    let mut lines = lines.skip_while(|l| !l.trim_start().starts_with(label));
    lines.next()?;
    let l = lines.next()?;
    let v = l.trim_start().strip_prefix("algorithm:")?.trim();
    Some(v.split_whitespace().next()?.to_string())
}

fn find_files(dir: &Path, wanted: &dyn Fn(&Path) -> bool, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            match std::fs::symlink_metadata(&p) {
                Ok(m) if m.is_dir() => find_files(&p, wanted, out),
                Ok(m) if m.is_file() => {
                    if wanted(&p) {
                        out.push(p)
                    }
                }
                _ => {}
            }
        }
    }
}

/// A path written `… (inside the package)` names a file inside the unpacked evidence package.
fn inside_package(written: &str, unpacked: Option<&Path>) -> Option<PathBuf> {
    let rel = written.strip_suffix(" (inside the package)")?;
    let rel = Path::new(rel);
    if rel.is_absolute() || rel.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        return None;
    }
    Some(unpacked?.join(rel))
}

struct Run {
    failed: Vec<String>,
    incomplete: Vec<String>,
    out: Vec<(&'static str, Value)>,
}

impl Run {
    fn fail(&mut self, why: impl Into<String>) {
        self.failed.push(why.into());
    }
    fn cannot(&mut self, why: impl Into<String>) {
        self.incomplete.push(why.into());
    }
    fn set(&mut self, k: &'static str, v: Value) {
        self.out.push((k, v));
    }
    /// Run OpenSSL, or note that the step could not be completed.
    fn openssl(&mut self, args: &[&str]) -> Option<Tool> {
        let t = run("openssl", args);
        if t.is_none() {
            self.cannot("openssl could not be run");
        }
        t
    }
}

fn s(v: &str) -> Value {
    Value::str(v)
}

fn check(inputs: &Value, dir: &Path, r: &mut Run) -> Option<()> {
    let text = |name: &str| inputs.get(name).and_then(|v| v.as_str());
    let p = |path: &Path| path.to_str().map(|x| x.to_string());

    // The time the check is made at: a vector's own `attime`, the present time for a live check.
    let attime: i64 = match text("attime") {
        Some(t) => match datetime::epoch_seconds(t) {
            Some(n) => n,
            None => {
                r.cannot("the time to check at is not of the form YYYY-MM-DDTHH:MM:SSZ");
                return None;
            }
        },
        None => std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0),
    };
    let attime = attime.to_string();

    // The evidence package, unpacked where a path names a file inside it.
    let unpacked: Option<PathBuf> = match text("package") {
        Some(pkg) => {
            let to = dir.join("package");
            let made = std::fs::create_dir(&to).is_ok();
            match (made, run("tar", &["xzf", pkg, "-C", to.to_str()?])) {
                (true, Some(t)) if t.ok => Some(to),
                _ => None,
            }
        }
        None => None,
    };

    // 1. The inventory's digest: the hex in the file's name.
    let inventory_path = text("inventory");
    let inventory = inventory_path.and_then(|p| std::fs::read(p).ok());
    let digest = match &inventory {
        Some(bytes) => sha256_hex(bytes),
        None => {
            r.cannot("the inventory is missing");
            return None;
        }
    };
    r.set("inventoryDigest", Value::Str(format!("sha256:{}", digest)));
    let named = Path::new(inventory_path.unwrap()).file_name().and_then(|n| n.to_str()).map(|n| n == format!("{}.txt", digest));
    if named != Some(true) {
        r.fail("step 1: the inventory's file is not named by the SHA-256 of its bytes");
    }
    // A digest given in place of the request (w04's form) is not a request (§7.5, 22 Nov).
    let given_digest = text("digest");

    // 2. The request is over it. A request named and not there is a request missing: the step
    // cannot be completed, and the steps after go on as with none.
    let request = match text("request") {
        Some(req) if !Path::new(req).is_file() => {
            r.cannot("step 2: the request is missing");
            None
        }
        other => other,
    };
    let request_named = text("request").is_some();
    let mut request_nonce: Option<String> = None;
    match request {
        Some(req) => {
            if let Some(t) = r.openssl(&["ts", "-query", "-in", req, "-text"]) {
                let imprint = message_data(&t.stdout);
                let alg = field(&t.stdout, "Hash Algorithm:").map(|x| x.to_string());
                request_nonce = field(&t.stdout, "Nonce:").map(|x| x.to_string());
                if !t.ok || imprint.is_none() {
                    r.fail("step 2: the request does not read as a timestamp request");
                } else {
                    r.set("requestImprint", Value::Str(imprint.clone().unwrap()));
                    if alg.as_deref() != Some("sha256") {
                        r.fail("step 2: the request's hash algorithm is not sha256");
                    }
                    if imprint.as_deref() != Some(digest.as_str()) {
                        r.fail("step 2: the request is not over the inventory's digest");
                    }
                }
            }
        }
        None => {
            // Step 2 cannot be completed without the request: the token's binding to a request,
            // its nonce, cannot be checked. Where no step fails the outcome is `not_checked`.
            if !request_named {
                r.cannot(if given_digest.is_some() {
                    "step 2: a digest was given in place of the request, and a digest is not a request"
                } else {
                    "step 2: the request is missing"
                });
            }
        }
    }

    // 3. The response is granted, and its token says what it should.
    let token_path = match text("token") {
        Some(t) if Path::new(t).is_file() => t,
        _ => {
            r.cannot("step 3: the response is missing");
            return None;
        }
    };
    let reply = r.openssl(&["ts", "-reply", "-in", token_path, "-text"])?;
    match field(&reply.stdout, "Status:") {
        Some(st) => {
            r.set("status", s(st));
            if st != "Granted." {
                r.fail("step 3: the response's status is not Granted.");
            }
        }
        None => r.fail("step 3: the response does not read as a timestamp response"),
    }
    let token_der = dir.join("token.der");
    let token_der_s = p(&token_der)?;
    let took = r.openssl(&["ts", "-reply", "-in", token_path, "-token_out", "-out", &token_der_s])?;
    let mut have_token = took.ok && token_der.is_file();
    let mut imprint_algorithm: Option<String> = None;
    let mut policy_oid: Option<String> = None;
    if !have_token {
        r.fail("step 3: the response carries no token");
    } else {
        // the token's own fields, from the signed token alone
        let tst = r.openssl(&["ts", "-reply", "-in", &token_der_s, "-token_in", "-text"])?;
        let info = match tst.stdout.find("TST info:") {
            Some(i) if tst.ok => &tst.stdout[i..],
            _ => {
                r.fail("step 3: the token does not read");
                have_token = false;
                ""
            }
        };
        if have_token {
            let imprint = message_data(info);
            match &imprint {
                Some(h) => {
                    r.set("tokenImprint", Value::Str(h.clone()));
                    if *h != digest {
                        r.fail("step 3: the token's message data is not the inventory's digest");
                    }
                    // with a digest given in place of the request, the digest given must be the token's
                    if let Some(d) = given_digest {
                        if d != h.as_str() {
                            r.fail("step 3: the digest given is not the token's");
                        }
                    }
                }
                None => r.fail("step 3: the token names no message data"),
            }
            imprint_algorithm = field(info, "Hash Algorithm:").map(|x| x.to_string());
            if let Some(a) = &imprint_algorithm {
                r.set("imprintAlgorithm", Value::Str(a.clone()));
            }
            let nonce = field(info, "Nonce:").map(|x| x.to_string());
            if let Some(n) = &nonce {
                r.set("nonce", Value::Str(n.clone()));
            }
            if request.is_some() && (nonce.is_none() || nonce != request_nonce) {
                r.fail("step 3: the token's nonce is not the request's");
            }
            policy_oid = field(info, "Policy OID:").map(|x| x.to_string());
            if let Some(o) = &policy_oid {
                r.set("policyOid", Value::Str(o.clone()));
            }
            match field(info, "Time stamp:").and_then(iso_time) {
                Some(t) => r.set("time", Value::Str(t)),
                None => r.fail("step 3: the token's time does not read"),
            }
        }
    }

    // 4. The trust file holds exactly one certificate, the pinned root, and no other PEM block.
    let root_written = text("root");
    let trust_file: Option<PathBuf> = match root_written {
        None => None,
        Some(w) if w.ends_with(" (inside the package)") => inside_package(w, unpacked.as_deref()),
        Some(w) if w.ends_with(", made by the reader as described") => {
            // the root and the chain files from the package, joined in that order
            let mut roots = Vec::new();
            let mut chains = Vec::new();
            if let Some(u) = unpacked.as_deref() {
                let in_trust = |p: &Path| p.components().any(|c| c.as_os_str() == "trust");
                let named = |p: &Path, start: &str| {
                    p.file_name().and_then(|n| n.to_str()).map_or(false, |n| n.starts_with(start) && n.ends_with(".pem"))
                };
                find_files(u, &|p| in_trust(p) && named(p, "root-"), &mut roots);
                find_files(u, &|p| in_trust(p) && named(p, "chain-"), &mut chains);
            }
            if roots.len() == 1 && chains.len() == 1 {
                let name = w.split(',').next().unwrap_or("joined.pem");
                let safe: String = name.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_').collect();
                let joined = dir.join(if safe.is_empty() { "joined.pem".to_string() } else { safe });
                match (std::fs::read(&roots[0]), std::fs::read(&chains[0])) {
                    (Ok(mut a), Ok(b)) => {
                        a.extend_from_slice(&b);
                        if std::fs::write(&joined, a).is_ok() {
                            Some(joined)
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        }
        Some(w) => Some(PathBuf::from(w)),
    };
    let chain_file: Option<PathBuf> = match text("chain") {
        None => None,
        Some(w) if w.ends_with(" (inside the package)") => {
            let f = inside_package(w, unpacked.as_deref());
            if f.is_none() {
                r.cannot("the untrusted file could not be found inside the package");
            }
            f
        }
        Some(w) => Some(PathBuf::from(w)),
    };
    let trust_text = trust_file.as_ref().and_then(|f| std::fs::read(f).ok()).map(|b| String::from_utf8_lossy(&b).into_owned());
    let mut trust_ok = false;
    match (&trust_file, &trust_text) {
        (Some(f), Some(t)) => {
            let begins = t.matches("-----BEGIN").count();
            let certificates = t.matches("-----BEGIN CERTIFICATE-----").count();
            r.set("trustFileCertificates", Value::Num(certificates as f64));
            let mut pinned = false;
            if begins == 1 && certificates == 1 {
                if let Some(fp) = r.openssl(&["x509", "-in", &p(f)?, "-noout", "-fingerprint", "-sha256"]) {
                    match fp.stdout.lines().find_map(|l| l.split_once("Fingerprint=")).map(|(_, v)| v.trim().replace(':', "").to_ascii_lowercase()) {
                        Some(hex) if fp.ok => {
                            r.set("rootFingerprint", Value::Str(format!("sha256:{}", hex)));
                            pinned = hex == PINNED_ROOT;
                            if !pinned {
                                r.fail("step 4: the trust file's certificate is not the pinned root");
                            }
                        }
                        _ => r.fail("step 4: the trust file's one block does not read as a certificate"),
                    }
                }
            } else {
                r.fail(format!(
                    "step 4: the trust file holds {} PEM block(s), {} of them certificates; it must hold exactly one certificate, the pinned root, and no other PEM block",
                    begins, certificates
                ));
            }
            r.set("rootFingerprintPinned", Value::Bool(pinned));
            trust_ok = pinned;
            if !pinned {
                // refused here, before any verification of the token ran
                r.set("refusedBeforeTheTool", Value::Bool(true));
            }
        }
        _ => r.cannot("step 4: the trust file is missing"),
    }

    // 6. The policy identifier is approved (a reading of step 3's field; no tool).
    match &policy_oid {
        Some(o) if APPROVED_POLICIES.contains(&o.as_str()) => {}
        Some(_) => r.fail("step 6: the token's policy identifier is not approved"),
        None => {}
    }
    // 9, in part: the imprint is sha256 (steps 2 and 3).
    if let Some(a) = &imprint_algorithm {
        if REFUSED_DIGESTS.contains(&a.as_str()) || !ACCEPTED_DIGESTS.contains(&a.as_str()) {
            r.fail("step 9: the imprint's digest is not an accepted algorithm");
        }
    }

    if !trust_ok || !have_token {
        return Some(());
    }
    let trust_s = p(trust_file.as_ref()?)?;
    // A chain file named and not there is a file missing: the steps go on without it.
    let chain_text: Option<String> = match &chain_file {
        Some(f) => match std::fs::read(f) {
            Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            Err(_) => {
                r.cannot("the chain file is missing");
                None
            }
        },
        None => None,
    };
    let chain_s: Option<String> = match (&chain_file, &chain_text) {
        (Some(f), Some(_)) => Some(p(f)?),
        _ => None,
    };

    // 5. The token checks out against the request and the anchor.
    {
        let mut args: Vec<&str> = vec!["ts", "-verify", "-attime", &attime];
        match (request, given_digest) {
            (Some(req), _) => args.extend(["-queryfile", req]),
            // with no request, the token is still checked in what needs none: against the digest
            // given, or the inventory's own
            (None, Some(d)) => args.extend(["-digest", d]),
            (None, None) => args.extend(["-digest", digest.as_str()]),
        }
        args.extend(["-in", token_path, "-CAfile", &trust_s]);
        if let Some(c) = &chain_s {
            args.extend(["-untrusted", c]);
        }
        let v = r.openssl(&args)?;
        if !(v.ok && v.stdout.lines().any(|l| l.trim() == "Verification: OK")) {
            r.fail("step 5: the token does not check out against the request (or the digest) and the anchor");
        }
    }

    // 7. The signer's certificate, taken out of the token.
    let token_certs = dir.join("token-certs.pem");
    let token_certs_s = p(&token_certs)?;
    let listed = r.openssl(&["pkcs7", "-inform", "DER", "-in", &token_der_s, "-print_certs", "-out", &token_certs_s])?;
    let carried: Vec<String> = if listed.ok { std::fs::read_to_string(&token_certs).map(|t| pem_blocks(&t)).unwrap_or_default() } else { Vec::new() };
    r.set("tokenCertificates", Value::Num(carried.len() as f64));
    let signer = dir.join("signer.pem");
    let signer_s = p(&signer)?;
    let made = r.openssl(&["cms", "-verify", "-inform", "DER", "-in", &token_der_s, "-noverify", "-signer", &signer_s, "-out", "/dev/null"])?;
    let signer_blocks = std::fs::read_to_string(&signer).map(|t| pem_blocks(&t)).unwrap_or_default();
    if !made.ok || signer_blocks.len() != 1 {
        // a token whose signature does not hold names no signer
        r.fail("step 7: the token's signature does not hold, so it names no signer");
        return Some(());
    }
    let signer_facts = match cert_facts(&signer) {
        Some(f) => f,
        None => {
            r.cannot("step 7: the signer's certificate could not be read");
            return Some(());
        }
    };
    r.set("signer", Value::Str(signer_facts.subject.clone()));

    // 8. The signer's path reaches the pinned root. The candidates for the path are the chain
    // file and the token's own certificates, together (22 Nov):
    // `cat token-certs.pem chain.pem > pool.pem`, given as the untrusted file.
    let candidates = dir.join("pool.pem");
    let mut candidate_text = std::fs::read_to_string(&token_certs).unwrap_or_default();
    if let Some(c) = &chain_text {
        if !candidate_text.is_empty() && !candidate_text.ends_with('\n') {
            candidate_text.push('\n');
        }
        candidate_text.push_str(c);
    }
    std::fs::write(&candidates, &candidate_text).ok()?;
    let untrusted_s = p(&candidates)?;
    let path = r.openssl(&[
        "verify", "-attime", &attime, "-purpose", "timestampsign", "-show_chain", "-nameopt", NAMEOPT, "-CAfile", &trust_s, "-untrusted",
        &untrusted_s, &signer_s,
    ])?;
    let reached = path.ok && path.stdout.lines().any(|l| l.trim_end().ends_with(": OK"));
    let names: Vec<String> = path
        .stdout
        .lines()
        .filter_map(|l| l.strip_prefix("depth="))
        .filter_map(|l| l.split_once(": ").map(|(_, n)| n.strip_suffix(" (untrusted)").unwrap_or(n).to_string()))
        .collect();
    if !reached || names.is_empty() {
        r.fail("step 8: the signer's path does not reach the pinned root at the time the check is made at");
        return Some(());
    }
    r.set("path", Value::Arr(names.iter().map(|n| Value::Str(n.clone())).collect()));

    // 9. The algorithms are accepted.
    let printed = r.openssl(&["cms", "-cmsout", "-print", "-inform", "DER", "-in", &token_der_s])?;
    let signer_digest = cms_algorithm(&printed.stdout, "digestAlgorithm:");
    let signer_signature = cms_algorithm(&printed.stdout, "signatureAlgorithm:");
    let token_signature = match (&signer_digest, &signer_signature) {
        // the signer's digest and `rsaEncryption` together are `<digest>WithRSAEncryption`
        (Some(d), Some(sig)) if sig == "rsaEncryption" => Some(format!("{}WithRSAEncryption", d)),
        (_, Some(sig)) => Some(sig.clone()),
        _ => None,
    };
    match &signer_digest {
        Some(d) if ACCEPTED_DIGESTS.contains(&d.as_str()) && !REFUSED_DIGESTS.contains(&d.as_str()) => {}
        Some(_) => r.fail("step 9: the signer's digest is not an accepted algorithm"),
        None => r.cannot("step 9: the signer's digest algorithm could not be read"),
    }
    match &token_signature {
        Some(t) if ACCEPTED_SIGNATURES.contains(&t.as_str()) && !REFUSED_SIGNATURES.contains(&t.as_str()) => {}
        Some(_) => r.fail("step 9: the token's signature is not an accepted algorithm"),
        None => r.cannot("step 9: the token's signature algorithm could not be read"),
    }
    // each certificate on the path of step 8: the signer, the intermediates, the anchor
    let mut on_path: Vec<CertFacts> = vec![signer_facts];
    let mut pool: Vec<CertFacts> = Vec::new();
    for (i, block) in pem_blocks(&candidate_text).iter().enumerate() {
        let f = dir.join(format!("candidate-{}.pem", i));
        if std::fs::write(&f, block).is_ok() {
            if let Some(facts) = cert_facts(&f) {
                pool.push(facts);
            }
        }
    }
    let mut complete = true;
    for i in 1..names.len().saturating_sub(1) {
        match pool.iter().position(|c| c.subject == names[i] && c.issuer == names[i + 1]) {
            Some(at) => on_path.push(pool.swap_remove(at)),
            None => complete = false,
        }
    }
    let mut signatures: Vec<String> = Vec::new();
    for c in &on_path {
        // the signer's and the intermediates' signatures; the anchor's own is not on the path
        if !ACCEPTED_SIGNATURES.contains(&c.signature.as_str()) || REFUSED_SIGNATURES.contains(&c.signature.as_str()) {
            r.fail(format!("step 9: a certificate on the path is signed with {}", c.signature));
        }
        if !signatures.contains(&c.signature) {
            signatures.push(c.signature.clone());
        }
    }
    if names.len() > 1 {
        match cert_facts(Path::new(&trust_s)) {
            Some(anchor) => on_path.push(anchor),
            None => complete = false,
        }
    }
    if !complete {
        r.cannot("step 9: a certificate on the path could not be read");
    }
    // the distinct names of the path's signatures, sorted (§7.5, the fields and their forms)
    signatures.sort();
    // what is carried or given and is not on the path, for the sentence `leftOut`
    let mut left_out: Vec<String> = pool
        .iter()
        .filter(|c| !on_path.iter().any(|o| o.subject == c.subject && o.issuer == c.issuer))
        .map(|c| format!("{} (issuer {})", c.subject, c.issuer))
        .collect();
    left_out.sort();
    left_out.dedup();
    let mut keys: Vec<String> = Vec::new();
    for c in &on_path {
        if !ACCEPTED_KEYS.contains(&c.key_algorithm.as_str()) || c.key_bits < MIN_RSA_BITS {
            r.fail(format!("step 9: a key on the path is {} of {} bits", c.key_algorithm, c.key_bits));
        }
        let k = format!("{}, {} bits", c.key_algorithm, c.key_bits);
        if !keys.contains(&k) {
            keys.push(k);
        }
    }
    r.set(
        "algorithms",
        obj(vec![
            ("imprint", imprint_algorithm.as_deref().map_or(Value::Null, s)),
            ("signerDigest", signer_digest.as_deref().map_or(Value::Null, s)),
            ("tokenSignature", token_signature.as_deref().map_or(Value::Null, s)),
            ("path", obj(vec![("signatures", Value::Str(signatures.join(", "))), ("keys", Value::Str(keys.join("; ")))])),
        ]),
    );
    if !left_out.is_empty() {
        r.set("leftOut", Value::Str(format!("carried and not on the path: {}", left_out.join("; "))));
    }
    Some(())
}

/// The inventory's entry for a day file given beside it, and that file's own SHA-256 (w02).
fn listed(inputs: &Value) -> Option<Value> {
    let day_path = inputs.get("dayFile")?.as_str()?;
    let day = std::fs::read(day_path).ok()?;
    let inventory = std::fs::read(inputs.get("inventory")?.as_str()?).ok()?;
    let entries = coverage::parse_inventory(&inventory).ok()?;
    let day_hex = sha256_hex(&day);
    // the inventory line for the day file given: the one whose path the day file's path ends with
    let entry = entries.iter().find(|e| day_path.ends_with(e.path.as_str()))?;
    Some(obj(vec![
        ("path", Value::Str(entry.path.clone())),
        ("versionId", Value::Str(entry.version.clone())),
        ("sha256", Value::Str(entry.hex.clone())),
        ("dayFileSha256", Value::Str(day_hex)),
    ]))
}

/// §7.4: a policy file records the lab's decisions; a checker compares it with the table pinned
/// in the text and decides by the table. This is the comparison, reported and never decided by.
fn policy_file(inputs: &Value) -> Option<Value> {
    let path = inputs.get("policy")?.as_str()?;
    let agrees = match std::fs::read(path).ok().and_then(|b| crate::json::parse_object(&b).ok()) {
        None => None,
        Some(v) => {
            let texts = |x: Option<&Value>| -> Option<Vec<String>> {
                x?.as_arr()?.iter().map(|e| e.as_str().map(|t| t.to_string())).collect()
            };
            let anchors: Option<Vec<String>> = v
                .get("trustAnchors")
                .and_then(|a| a.as_arr())
                .and_then(|a| a.iter().map(|e| e.get("fingerprint").and_then(|f| f.as_str()).map(|t| t.to_string())).collect());
            let same = |got: Option<Vec<String>>, want: &[&str]| got.map_or(false, |g| g.iter().map(|x| x.as_str()).collect::<Vec<_>>() == want);
            Some(
                anchors.map_or(false, |a| a == vec![format!("sha256:{}", PINNED_ROOT)])
                    && same(texts(v.get("acceptedPolicies")), &APPROVED_POLICIES)
                    && same(texts(v.path(&["acceptedAlgorithms", "digest"])), &ACCEPTED_DIGESTS)
                    && same(texts(v.path(&["acceptedAlgorithms", "signature"])), &ACCEPTED_SIGNATURES)
                    && same(texts(v.path(&["acceptedAlgorithms", "publicKey"])), &ACCEPTED_KEYS),
            )
        }
    };
    Some(obj(vec![
        ("file", s(path)),
        ("read", Value::Bool(agrees.is_some())),
        ("agreesWithTheTextsTable", agrees.map_or(Value::Null, Value::Bool)),
        ("decidedBy", s("the table of the contract's §7.4, never this file")),
    ]))
}

pub fn answer(inputs: &Value) -> Value {
    let dir = match temp_dir() {
        Some(d) => d,
        None => return obj(vec![("notRun", s("no temporary folder could be made for OpenSSL's files"))]),
    };
    let mut r = Run { failed: Vec::new(), incomplete: Vec::new(), out: Vec::new() };
    if check(inputs, &dir, &mut r).is_none() && r.failed.is_empty() && r.incomplete.is_empty() {
        r.cannot("a step could not be completed");
    }
    let _ = std::fs::remove_dir_all(&dir);
    // Established only when every step holds; any step that fails makes it not_established; a
    // step that cannot be completed, with none failing, makes it not_checked.
    let outcome = if !r.failed.is_empty() {
        "not_established"
    } else if !r.incomplete.is_empty() {
        "not_checked"
    } else {
        "established"
    };
    let mut members: Vec<(&str, Value)> = vec![("outcome", s(outcome))];
    members.extend(r.out);
    if let Some(l) = listed(inputs) {
        members.push(("listed", l));
    }
    members.push(("failed", Value::Arr(r.failed.iter().map(|x| Value::Str(x.clone())).collect())));
    members.push(("notCompleted", Value::Arr(r.incomplete.iter().map(|x| Value::Str(x.clone())).collect())));
    members.push(("trust", s("the contract's §7.4, pinned in this checker; revocation is not consulted")));
    if let Some(pf) = policy_file(inputs) {
        members.push(("policyFile", pf));
    }
    obj(members)
}
