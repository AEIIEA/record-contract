'use strict';
// The portable evidence package (Stage 3, first step; assurance/PLAN-2026-10-15-witness-stage-3.md
// draft 2): the preserved files of one witnessed snapshot assembled into
// one folder that mirrors the witness layout, with a checksum manifest in
// sha256sum's format, a PACKAGE.json inventory, and VERIFY.md, the
// procedure a recipient follows with OpenSSL, Node and a copy of the
// verifier obtained apart from the package.
//
// Two rules above all others (HOW_WE_BUILD §2 rule 12; the reader's
// refinements of 2026-10-15). First, the package never appoints its own
// trust: the root and the policy it carries are evidence of the lab's
// decisions and material for building the certificate path, and the
// recipient verifies under the pinned policy of their own copy of the
// verifier, so a package whose root the recipient's policy does not pin
// fails root_not_pinned however self-consistent it is; the repository
// commit named in PACKAGE.json is provenance, which verifier produced the
// package, never which verifier to trust. Second, check() is integrity and
// structure relative to the package's own manifest, which anyone who
// controls the package could regenerate; it establishes nothing about
// authenticity, trust or time, and says so every time.
//
// Pure over Maps of posix path -> bytes, apart from assemble(), which
// reads the repository's witness directory; nothing here writes, sends or
// reads the environment.
const fs = require('node:fs');
const path = require('node:path');
const { sha256Hex, buildChecksums, parseChecksums, CHECKSUMS_FILE } = require('../lib/hash');
const { parseSnapshot } = require('./snapshot');
const { validateProof, validatePolicy, buildReceiptSet } = require('./receipts');

// Format 2 (2026-10-16): the same files; VERIFY.md's step 4b reads the
// token's fields from the signed token alone (the outside agent's V1).
// Format 1, the package built on 2026-10-15, is read as before and its
// procedure renders in its own words.
const FORMAT_VERSION = 2;
const KNOWN_FORMATS = Object.freeze([1, 2]);
const META_FILES = Object.freeze(['PACKAGE.json', 'VERIFY.md', CHECKSUMS_FILE]);
const HEX64 = /^[0-9a-f]{64}$/;
const LIMITS = 'The current versions the snapshot names were listed and read one after another, not at one instant; the timestamp attests that the snapshot existed no later than the time the token carries, under the named authority\'s policy and the recipient\'s own trust; it attests nothing about the archive\'s completeness, its history, any record\'s content or any evaluation\'s validity, and implies no endorsement by the authority.';

// A path a package may contain: posix, relative, no empty or dot-dot
// segment, no backslash, no control character.
function safePath(p) {
  if (typeof p !== 'string' || p.length === 0 || p.length > 512) return false;
  if (p.startsWith('/') || p.includes('\\') || /[\u0000-\u001f\u007f]/.test(p)) return false;
  const segs = p.split('/');
  return segs.every((s) => s !== '' && s !== '.' && s !== '..');
}

function readWitnessFile(witnessDir, rel) {
  const full = path.join(witnessDir, rel);
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) throw new Error(`missing in the witness directory: ${rel}`);
  return fs.readFileSync(full);
}

// assemble({ witnessDir, snapshotDigest, commit }) -> { files: Map<path, Buffer>, meta }
// Every source is checked against its own name before it enters the
// package; a source that fails refuses the whole package.
function assemble({ witnessDir, snapshotDigest, commit = null }) {
  if (!HEX64.test(snapshotDigest)) throw new Error('the snapshot digest is 64 lowercase hex characters');
  const files = new Map();
  const put = (rel, bytes) => { if (!safePath(rel)) throw new Error(`unsafe path: ${rel}`); if (files.has(rel)) throw new Error(`duplicate path: ${rel}`); files.set(rel, Buffer.from(bytes)); };

  const snapRel = `snapshots/${snapshotDigest}.txt`;
  const snapBytes = readWitnessFile(witnessDir, snapRel);
  const snap = parseSnapshot(snapBytes);
  if (snap.digest !== `sha256:${snapshotDigest}`) throw new Error(`${snapRel}: the bytes are not the ones the name commits to`);
  put(snapRel, snapBytes);

  const setRel = `receipts/${snapshotDigest}.json`;
  const setBytes = readWitnessFile(witnessDir, setRel);
  const set = JSON.parse(setBytes.toString('utf8'));
  if (!set || typeof set !== 'object' || !Array.isArray(set.proofs) || !set.proofs.every((d) => HEX64.test(d))) throw new Error(`${setRel}: not a receipt set`);
  if (set.snapshot !== `sha256:${snapshotDigest}`) throw new Error(`${setRel}: the set is over another snapshot`);
  if (!set.proofs.length) throw new Error(`${setRel}: the snapshot has no proof to package`);
  put(setRel, setBytes);

  const proofs = []; const authorities = new Set(); const requests = new Set();
  for (const d of set.proofs) {
    const tsrRel = `proofs/${d}.tsr`; const bytes = readWitnessFile(witnessDir, tsrRel);
    if (sha256Hex(bytes) !== d) throw new Error(`${tsrRel}: the bytes are not the ones the name commits to`);
    const sidecarBytes = readWitnessFile(witnessDir, `proofs/${d}.json`);
    const sidecar = JSON.parse(sidecarBytes.toString('utf8'));
    const reqRel = `proofs/req-${sidecar.request}.tsq`; const request = readWitnessFile(witnessDir, reqRel);
    if (sha256Hex(request) !== sidecar.request) throw new Error(`${reqRel}: the bytes are not the ones the name commits to`);
    const pv = validateProof({ digest: d, bytes, sidecar, request });
    if (!pv.ok) throw new Error(`proofs/${d}: ${pv.errors.join('; ')}`);
    if (sidecar.snapshot !== `sha256:${snapshotDigest}`) throw new Error(`proofs/${d}: the proof is over another snapshot`);
    put(tsrRel, bytes); put(`proofs/${d}.json`, sidecarBytes);
    if (!requests.has(reqRel)) { put(reqRel, request); requests.add(reqRel); }
    proofs.push({ digest: d, authority: sidecar.authority, request: sidecar.request });
    authorities.add(sidecar.authority);
  }
  // The regenerated set must be the committed one (never hand-edited).
  const regenerated = buildReceiptSet(set.snapshot, proofs.map((p) => ({ digest: p.digest, snapshot: set.snapshot })));
  if (JSON.stringify(regenerated) !== JSON.stringify({ snapshot: set.snapshot, proofs: [...set.proofs].sort() })) throw new Error(`${setRel}: the set is not the regeneration of its proofs`);

  for (const a of [...authorities].sort()) {
    const polRel = `policy/${a}.json`; const polBytes = readWitnessFile(witnessDir, polRel);
    const policy = JSON.parse(polBytes.toString('utf8'));
    const v = validatePolicy(policy);
    if (!v.ok) throw new Error(`${polRel}: ${v.errors.join('; ')}`);
    if (policy.authority !== a) throw new Error(`${polRel}: the policy names another authority`);
    put(polRel, polBytes);
    const trustDir = path.join(witnessDir, 'trust', a);
    if (!fs.existsSync(trustDir)) throw new Error(`missing in the witness directory: trust/${a}`);
    const names = fs.readdirSync(trustDir).filter((n) => /^(root|chain)-\d{4}-\d{2}-\d{2}\.pem$|^CAPTURE-\d{4}-\d{2}-\d{2}\.txt$/.test(n)).sort();
    if (!names.some((n) => n.startsWith('root-'))) throw new Error(`trust/${a}: no root as published`);
    for (const n of names) put(`trust/${a}/${n}`, readWitnessFile(witnessDir, `trust/${a}/${n}`));
  }

  const inventory = [...files.keys()].sort().map((p) => ({ path: p, sha256: sha256Hex(files.get(p)), bytes: files.get(p).length }));
  const meta = {
    formatVersion: FORMAT_VERSION,
    snapshot: `sha256:${snapshotDigest}`,
    manifests: snap.manifests,
    authorities: [...authorities].sort(),
    proofs,
    builtFrom: { repositoryCommit: commit, note: 'provenance only: which verifier produced this package, never which verifier to trust; select and authenticate your verifier and its pinned policy yourself (VERIFY.md step 1)' },
    files: inventory,
    limits: LIMITS,
  };
  files.set('PACKAGE.json', Buffer.from(JSON.stringify(meta, null, 2) + '\n', 'utf8'));
  files.set('VERIFY.md', Buffer.from(renderVerify(meta, files), 'utf8'));
  files.set(CHECKSUMS_FILE, buildChecksums(files));
  return { files, meta };
}

// The procedure, in plain words, with the package's own file names.
function renderVerify(meta, files) {
  const snapRel = `snapshots/${meta.snapshot.slice('sha256:'.length)}.txt`;
  const lines = [];
  lines.push(`# How to verify this package`, '',
    `This folder holds the preserved evidence of one witnessed inventory snapshot of the AEIIEA archive and the timestamp authority's native response to a request over it. It was built from a copy of the verifier at repository commit \`${meta.builtFrom.repositoryCommit || '(not recorded)'}\`. **That commit is provenance, a statement of which verifier produced this package. It is never a statement of which verifier you should trust**: a forger could write any commit there.`, '',
    `## 1. Get the verifier apart from this package, and choose it yourself`, '',
    `Obtain a copy of the AEIIEA verifier through your own access to its repository at a commit you have confirmed yourself, or, when one exists, a tagged release with a published digest. Your copy carries, at \`assurance/witness/policy/<authority>.json\`, the trust policy you will verify under: the root fingerprint it pins and the timestamp-policy identifiers it approves. Do not take the verifier, the root fingerprint or the approved identifiers from this folder. The \`policy/\` folder here shows what the lab decided; it is evidence, not your trust.`, '',
    `## 2. Integrity, with sha256sum alone`, '', '```', `sha256sum -c ${CHECKSUMS_FILE}`, '```', '',
    `Every line \`OK\`, or stop. This establishes that the files are the ones this package's own manifest names, and nothing more: whoever controls a package can regenerate its checksums. Authenticity comes from steps 3 and 4 under your own trust.`, '');
  for (const p of meta.proofs) {
    const trustFiles = [...files.keys()].filter((k) => k.startsWith(`trust/${p.authority}/`)).sort();
    const root = trustFiles.find((k) => /\/root-/.test(k)); const chain = trustFiles.find((k) => /\/chain-/.test(k));
    // How to read the token by hand: format 1 (the package built 2026-10-15)
    // keeps its own words, so it still rebuilds byte for byte; from format 2
    // the fields come from the signed token alone (the outside agent's V1).
    const readToken = meta.formatVersion === 1
      ? `Read the token, \`openssl ts -reply -in proofs/${p.digest}.tsr -text\`, and compare its \`Policy OID\` with the identifiers your policy approves,`
      : `Read the signed token alone, never the whole reply: the reply's status text is outside the authority's signature and the tool prints it first, so it can carry lines that look like the token's. Take the token out, \`openssl ts -reply -in proofs/${p.digest}.tsr -token_out -out token.der\`, read it, \`openssl ts -reply -in token.der -token_in -text\`, and under \`TST info\` compare its \`Policy OID\` with the identifiers your policy approves,`;
    lines.push(`## 3. The reference tool, for the proof from \`${p.authority}\``, '', '```',
      `openssl ts -verify -queryfile proofs/req-${p.request}.tsq -in proofs/${p.digest}.tsr -CAfile ${root}${chain ? ` -untrusted ${chain}` : ''}`, '```', '',
      `Expect \`Verification: OK\`. This is OpenSSL's result under the root in this folder; step 4 decides whether that root is trusted.`, '',
      `## 4. The decision, under your trust`, '', '```',
      `node <your verifier>/shared/assurance/bin/witness-establish.js \\`,
      `  --snapshot ${snapRel} --request proofs/req-${p.request}.tsq --response proofs/${p.digest}.tsr \\`,
      `  --trust ${root}${chain ? ` --untrusted ${chain}` : ''} \\`,
      `  --policy <your verifier>/assurance/witness/policy/${p.authority}.json`, '```', '',
      `The policy is yours, from your copy of the verifier. Expect every step \`ok\` and \`decision: established\`. A root your policy does not pin is refused as \`root_not_pinned\`; an identifier it does not approve is refused as \`policy_identifier_not_approved\`. That refusal is the point: a package cannot appoint its own trust.`, '',
      `## 4b. By hand, with OpenSSL alone`, '',
      `If you cannot run Node, the decision in step 4 is four comparisons you can make by eye. Read the root's fingerprint, \`openssl x509 -in ${root} -noout -fingerprint -sha256\`, and compare it with the fingerprint pinned in your policy. ${readToken} its message imprint (the two hex rows under \`Message data\`) with the snapshot's digest, \`sha256sum ${snapRel}\`, and its \`Nonce\` with the request's, \`openssl ts -query -in proofs/req-${p.request}.tsq -text\`. With step 3's \`Verification: OK\` under that same root, those comparisons are the whole of the decision.`, '');
  }
  lines.push(`## 5. What this means, and what it does not`, '', meta.limits, '',
    `If every step holds under your own policy: the snapshot named here, \`${meta.snapshot}\`, which lists the current version and digest of each of ${meta.manifests} manifests as the archive listed them on the day, existed no later than the time the token carries, as attested by the named authority's RFC 3161 timestamp. Nothing else.`, '',
    `## What \`witness-package.js check\` does and does not do`, '',
    `\`node <your verifier>/shared/assurance/bin/witness-package.js check <this folder or its .tar.gz>\` recomputes the checksums, reads PACKAGE.json, and confirms that every file the inventory names is present, that nothing else is, that every path is safe and that the format version is one it knows. That is integrity and structure relative to this package's own manifest. It is not authenticity, trust or time; those are steps 3 and 4.`, '');
  return lines.join('\n');
}

// The files the package's own claims need (the reader's P3-02,
// 2026-10-15): a package that declares a snapshot, proofs and authorities
// must carry, for each proof, the response, its sidecar and the request
// the sidecar names; for the snapshot, the receipt set, listing exactly
// the declared proofs; for each authority, its policy and a root as
// published. A reduced but self-consistent package, its inventory and
// checksums regenerated around what was left, is refused here as
// incomplete. This is completeness of structure, read from the
// package's own words; it is not authenticity or time, which no
// agreement among these files can establish.
const AUTHORITY_NAME = /^[a-z0-9][a-z0-9-]*$/;
function parseJsonOf(files, rel) {
  try { return { value: JSON.parse(Buffer.from(files.get(rel)).toString('utf8')), error: null }; } catch (e) { return { value: null, error: e.message }; }
}
function checkClaims(meta, files, say) {
  const snapshotOk = typeof meta.snapshot === 'string' && /^sha256:[0-9a-f]{64}$/.test(meta.snapshot);
  const proofs = Array.isArray(meta.proofs) ? meta.proofs : null;
  const authorities = Array.isArray(meta.authorities) ? meta.authorities : null;
  if (!proofs || !proofs.length) say('claims_no_proof: PACKAGE.json declares no proof, so nothing in this package could establish a time');
  if (!authorities || !authorities.length) say('claims_no_authority: PACKAGE.json declares no authority');
  const declared = new Set();
  for (const p of proofs || []) {
    if (!p || typeof p !== 'object' || !HEX64.test(p.digest) || !HEX64.test(p.request) || typeof p.authority !== 'string' || !AUTHORITY_NAME.test(p.authority)) { say(`claim_malformed: ${JSON.stringify(p)}`); continue; }
    declared.add(p.digest);
    for (const rel of [`proofs/${p.digest}.tsr`, `proofs/${p.digest}.json`, `proofs/req-${p.request}.tsq`]) if (!files.has(rel)) say(`claim_needs_file_missing: ${rel}`);
    if (files.has(`proofs/${p.digest}.json`)) {
      const sc = parseJsonOf(files, `proofs/${p.digest}.json`);
      if (sc.error) say(`claim_sidecar_malformed: proofs/${p.digest}.json: ${sc.error}`);
      else if (!sc.value || sc.value.request !== p.request || sc.value.authority !== p.authority || (snapshotOk && sc.value.snapshot !== meta.snapshot)) say(`claim_sidecar_disagrees: proofs/${p.digest}.json`);
    }
    if (authorities && !authorities.includes(p.authority)) say(`claim_authority_not_declared: ${p.authority}`);
  }
  for (const a of authorities || []) {
    if (typeof a !== 'string' || !AUTHORITY_NAME.test(a)) { say(`authority_malformed: ${JSON.stringify(a)}`); continue; }
    const polRel = `policy/${a}.json`;
    if (!files.has(polRel)) say(`claim_needs_file_missing: ${polRel}`);
    else {
      const pol = parseJsonOf(files, polRel);
      if (pol.error) say(`policy_malformed: ${polRel}: ${pol.error}`);
      else if (!pol.value || pol.value.authority !== a) say(`policy_names_other_authority: ${polRel}`);
    }
    if (![...files.keys()].some((k) => k.startsWith(`trust/${a}/`) && /^trust\/[^/]+\/root-\d{4}-\d{2}-\d{2}\.pem$/.test(k))) say(`claim_needs_file_missing: trust/${a}/root-<date>.pem`);
  }
  if (snapshotOk) {
    const setRel = `receipts/${meta.snapshot.slice('sha256:'.length)}.json`;
    if (!files.has(setRel)) say(`claim_needs_file_missing: ${setRel}`);
    else {
      const set = parseJsonOf(files, setRel);
      if (set.error) say(`receipt_set_malformed: ${setRel}: ${set.error}`);
      else {
        const v = set.value;
        const listed = v && Array.isArray(v.proofs) && v.proofs.every((d) => HEX64.test(d)) ? [...v.proofs].sort() : null;
        if (!listed || v.snapshot !== meta.snapshot || JSON.stringify(listed) !== JSON.stringify([...declared].sort())) say(`receipt_set_disagrees: ${setRel}`);
      }
    }
  }
}

// check(files: Map<path, bytes>) -> { ok, errors, notes, inventory }
// Integrity and structure relative to the package's own manifest,
// including the presence of the files its own claims need; never
// authenticity. Every refusal is named.
function check(files) {
  const errors = []; const notes = [];
  const say = (e) => errors.push(e);
  if (!(files instanceof Map)) return { ok: false, errors: ['not a package: a map of paths to bytes is expected'], notes, inventory: null };
  for (const p of files.keys()) if (!safePath(p)) say(`unsafe_path: ${JSON.stringify(p)}`);
  if (!files.has('PACKAGE.json')) say('package_json_missing');
  let meta = null;
  if (files.has('PACKAGE.json')) {
    try { meta = JSON.parse(Buffer.from(files.get('PACKAGE.json')).toString('utf8')); } catch (e) { say(`package_json_malformed: ${e.message}`); }
  }
  if (meta) {
    if (!KNOWN_FORMATS.includes(meta.formatVersion)) say(`format_version_unknown: ${JSON.stringify(meta.formatVersion)} (this checker knows ${KNOWN_FORMATS.join(' and ')})`);
    if (typeof meta.snapshot !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(meta.snapshot)) say('snapshot_malformed');
    if (!Array.isArray(meta.files)) say('inventory_missing');
    else {
      const seen = new Set();
      for (const f of meta.files) {
        if (!f || typeof f.path !== 'string' || !safePath(f.path)) { say(`inventory_unsafe_path: ${JSON.stringify(f && f.path)}`); continue; }
        if (seen.has(f.path)) say(`inventory_duplicate: ${f.path}`);
        seen.add(f.path);
        if (META_FILES.includes(f.path)) say(`inventory_names_meta_file: ${f.path}`);
        if (!files.has(f.path)) { say(`inventory_file_missing: ${f.path}`); continue; }
        const actual = sha256Hex(Buffer.from(files.get(f.path)));
        if (f.sha256 !== actual) say(`inventory_digest_mismatch: ${f.path}`);
        if (typeof f.bytes === 'number' && f.bytes !== files.get(f.path).length) say(`inventory_length_mismatch: ${f.path}`);
      }
      for (const p of files.keys()) if (!META_FILES.includes(p) && !seen.has(p)) say(`file_not_in_inventory: ${p}`);
      // The structure the layout promises: a snapshot named by its digest, proofs named by theirs.
      if (typeof meta.snapshot === 'string' && /^sha256:[0-9a-f]{64}$/.test(meta.snapshot)) {
        const snapRel = `snapshots/${meta.snapshot.slice('sha256:'.length)}.txt`;
        if (!files.has(snapRel)) say(`snapshot_file_missing: ${snapRel}`);
        else if (sha256Hex(Buffer.from(files.get(snapRel))) !== meta.snapshot.slice('sha256:'.length)) say(`snapshot_not_named_by_its_digest: ${snapRel}`);
      }
      for (const p of files.keys()) {
        const m = /^proofs\/([0-9a-f]{64})\.tsr$/.exec(p); if (m && sha256Hex(Buffer.from(files.get(p))) !== m[1]) say(`proof_not_named_by_its_digest: ${p}`);
        const r = /^proofs\/req-([0-9a-f]{64})\.tsq$/.exec(p); if (r && sha256Hex(Buffer.from(files.get(p))) !== r[1]) say(`request_not_named_by_its_digest: ${p}`);
      }
      checkClaims(meta, files, say);
    }
  }
  if (!files.has(CHECKSUMS_FILE)) say('checksums_missing');
  else {
    let entries = null;
    try { entries = parseChecksums(Buffer.from(files.get(CHECKSUMS_FILE)).toString('utf8')); } catch (e) { say(`checksums_malformed: ${e.message}`); }
    if (entries) {
      const named = new Set();
      for (const e of entries) {
        if (named.has(e.path)) say(`checksums_duplicate: ${e.path}`);
        named.add(e.path);
        if (!files.has(e.path)) { say(`checksums_file_missing: ${e.path}`); continue; }
        if (sha256Hex(Buffer.from(files.get(e.path))) !== e.hex) say(`checksums_mismatch: ${e.path}`);
      }
      for (const p of files.keys()) if (p !== CHECKSUMS_FILE && !named.has(p)) say(`checksums_omit: ${p}`);
    }
  }
  if (!files.has('VERIFY.md')) say('verify_md_missing');
  notes.push('checked: integrity and structure relative to this package\'s own manifest (which anyone who controls the package could regenerate), the inventory\'s exactness, the safety of every path, the format version, and that the files the package\'s own claims need are present (for each proof its response, sidecar and request; the receipt set listing exactly the declared proofs; for each authority its policy and a root)');
  notes.push('not checked: authenticity, trust or time; those are VERIFY.md steps 3 and 4, under a policy from your own copy of the verifier');
  return { ok: errors.length === 0, errors, notes, inventory: meta && Array.isArray(meta.files) ? meta.files : null };
}

module.exports = { FORMAT_VERSION, KNOWN_FORMATS, META_FILES, LIMITS, safePath, assemble, renderVerify, check };
