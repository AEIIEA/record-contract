'use strict';
// The portable-bundle generator, writing bundle version 0.2
// (assurance/PORTABLE_BUNDLE_V0_1.md §2 to §5; IMPLEMENTATION_GATES.md step
// A; HISTORICAL_INSTRUMENTS.md §6, §12.4, §12.5). Explicit local inputs
// only: the record's bytes and filename, its index line, the instrument
// snapshot's bytes when the record's commit had one, a custody description,
// and the commit-to-snapshot map to resolve the record's instrument with
// (by default the one this module was released with). It writes the
// folder; it reads no storage, no S3 and no process value. Its own metadata
// is an allowlist: generatedAt, the tool's name and version, and the
// generator's commit when the caller gives one. The evidence is never
// scanned or edited. Version 0.1 bundles are never rewritten.

const fs = require('node:fs');
const path = require('node:path');
const { deriveKernel, parseIndexLine, BUNDLE_VERSION, NOT_CARRIED_REASONS, carriesRelations } = require('./kernel');
const { sha256Hex } = require('./lib/hash');
const { loadPinnedMap } = require('./resolve');
const { selectProfile } = require('./profiles/registry');
const { kindOf, isCoreOnlyByDesign } = require('./kinds');
const { buildChecksums, CHECKSUMS_FILE } = require('./lib/hash');
const { ROLES: SCHEMA_ROLES, pinsFor, readPublished } = require('./schemas/store');
const { isDateTime } = require('./lib/datetime');
const { parseObject } = require('./lib/json');

const GENERATOR = Object.freeze({ tool: 'aeiiea-bundle', toolVersion: '0.2.0' });
// The checker that gave the verdict bundle.json records: the checker's own name and number, one home.
const { VERIFIER } = require('./verify');
const CORE_CHECK_COUNT = 9;

const json = (value) => Buffer.from(JSON.stringify(value, null, 2) + '\n', 'utf8');

// A JSON object, or a refusal naming what it is (G30): lib/json.js.
function parseJsonBytes(bytes, what) {
  try {
    return parseObject(bytes);
  } catch (e) {
    throw new Error(/^(is |names )/.test(e.message) ? `${what} ${e.message}` : `${what} is not JSON: ${e.message}`);
  }
}

// buildBundle(inputs) -> { folderName, files: Map<path, Buffer>, kernel, bundleJson }
//
//   recordBytes      Buffer   the record's exact stored bytes
//   recordFilename   string   its stored filename (the last segment of its key)
//   indexLineBytes   Buffer   its one index line, verbatim
//   snapshotBytes    Buffer   the repository's instrument snapshot at the
//                             record's commit; null when that commit had none
//                             (the resolution says which, and the verifier
//                             fails a bundle that carries the wrong one)
//   custody          object   where and when the bytes were fetched (§5)
//   generatedAt      string   ISO date-time, given explicitly
//   generatorCommit  string   40 hex of the generator's own commit, or null
//   includeLocator   boolean  keep custody.locator (default false: dropped)
//   force            boolean  pack a line whose sessionId is not the record's
//   pinned           object   a commit-to-snapshot map (resolve.js parseMap);
//                             default: the one this module was released with
//   linked           Map      the targets the record's links name, carried by
//                             their SHA-256 (hex -> exact bytes); only for a
//                             record with links, bundled in format 0.3 (stop 4)
//   notCarried       Map      why each target the record's links name and the
//                             bundle doesn't carry is not carried (hex -> one of
//                             NOT_CARRIED_REASONS), one for every such target:
//                             written to bundle.json as the maker's statement,
//                             which the checker shows and never checks
// A sessionId the bundle can name its folder by: text, not empty, no separator, no NUL and no "..". The
// writer holds every record to the same rule before storing it (stop 5a's fix round, Codex 9; NUL since
// the re-read), so a record the archive admits is one the bundle maker can pack and write.
function isFolderSafeId(id) {
  return typeof id === 'string' && id !== '' && !/[/\\\u0000]|\.\./.test(id);
}

function buildBundle(inputs) {
  const {
    recordBytes, recordFilename, indexLineBytes, snapshotBytes = null, custody,
    generatedAt, generatorCommit = null, includeLocator = false, force = false, linked = new Map(), notCarried = new Map(),
  } = inputs || {};
  const pinned = (inputs && inputs.pinned) || loadPinnedMap();

  if (!Buffer.isBuffer(recordBytes)) throw new TypeError('recordBytes must be a Buffer: the record travels as exact bytes');
  if (typeof recordFilename !== 'string' || !/^[^/\\\x00-\x1f\x7f]+\.json$/.test(recordFilename)) {
    throw new Error('recordFilename must be a bare filename ending in .json, with no line break or other control character (G24)');
  }
  if (!Buffer.isBuffer(indexLineBytes)) throw new TypeError('indexLineBytes must be a Buffer: the line travels verbatim');
  if (snapshotBytes !== null && !Buffer.isBuffer(snapshotBytes)) throw new TypeError('snapshotBytes must be a Buffer or null');
  if (!custody || typeof custody !== 'object' || Array.isArray(custody)) {
    throw new Error('custody must be an object (PORTABLE_BUNDLE_V0_1.md §5)');
  }
  if (!isDateTime(generatedAt)) {
    throw new Error('generatedAt must be a date-time in the ECMAScript date-time format, a real day and time, given explicitly');
  }
  if (generatorCommit !== null && !/^[0-9a-f]{40}$/.test(generatorCommit)) {
    throw new Error('generatorCommit must be 40 lowercase hex characters or null');
  }

  const record = parseJsonBytes(recordBytes, 'the record');
  const line = parseIndexLine(indexLineBytes);
  if (record.sessionId !== line.sessionId && !force) {
    throw new Error(`the index line is for ${JSON.stringify(line.sessionId)} and the record is ${JSON.stringify(record.sessionId)}; pass force: true to pack them anyway`);
  }
  const profile = selectProfile(record.artifactType);
  const snapshot = snapshotBytes ? parseJsonBytes(snapshotBytes, 'the snapshot') : null;
  const resolution = profile && typeof profile.resolveMaterial === 'function'
    ? profile.resolveMaterial({ record, snapshotBytes, pinned })
    : null;

  // The locator (a bucket name, a path) is evidence about the export and
  // never enters a committed bundle; it is dropped unless asked for.
  const custodyOut = { ...custody, locator: includeLocator ? (custody.locator === undefined ? null : custody.locator) : null };

  // A record with links is bundled in format 0.3, with the targets given carried under linked/ by
  // their SHA-256, each checked here: named by a link of the record, its bytes hashing to its name. A
  // record without links is bundled in 0.2, byte for byte as before (every debate record).
  const bundleVersion03 = carriesRelations(record);
  if (!(linked instanceof Map)) throw new TypeError('linked must be a Map of SHA-256 hex to the target\'s exact bytes');
  if (!bundleVersion03 && linked.size) throw new Error('the record carries no links, so it is bundled in format 0.2, which carries no linked file: nothing packed');
  // The targets the record's well-formed links name, by hex; a malformed one is the checker's to fail.
  const named = new Set(Array.isArray(record.relations) ? record.relations.map((r) => { const m = r && r.target && typeof r.target.sha256 === 'string' ? /^sha256:([0-9a-f]{64})$/.exec(r.target.sha256) : null; return m ? m[1] : null; }) : []);
  for (const [hex, bytes] of linked) {
    if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error(`a linked target is named ${JSON.stringify(hex)}, not a SHA-256 in hex: nothing packed`);
    if (!Buffer.isBuffer(bytes)) throw new TypeError(`the linked target ${hex.slice(0, 8)} must be a Buffer: it travels as exact bytes`);
    if (sha256Hex(bytes) !== hex) throw new Error(`the linked target named ${hex.slice(0, 8)} has bytes whose SHA-256 is ${sha256Hex(bytes).slice(0, 8)}: nothing packed`);
    if (!named.has(hex)) throw new Error(`the linked target ${hex.slice(0, 8)} is named by no link of the record: nothing packed`);
  }
  // Why each target not carried is not carried, stated for every one, and only for those (the design
  // session, 14 Nov, item 5): the checker shows the statement, never checks it, and never passes the link.
  if (!(notCarried instanceof Map)) throw new TypeError('notCarried must be a Map of SHA-256 hex to the reason its target is not carried');
  if (!bundleVersion03 && notCarried.size) throw new Error('the record carries no links, so nothing is left out: nothing packed');
  for (const [hex, reason] of notCarried) {
    if (!named.has(hex)) throw new Error(`a reason is given for ${String(hex).slice(0, 8)}, which no link of the record names: nothing packed`);
    if (linked.has(hex)) throw new Error(`a reason is given for ${hex.slice(0, 8)} not being carried, and it is carried: nothing packed`);
    if (!Object.prototype.hasOwnProperty.call(NOT_CARRIED_REASONS, reason)) throw new Error(`the reason for ${hex.slice(0, 8)} is ${JSON.stringify(reason)}, not one of ${Object.keys(NOT_CARRIED_REASONS).join(', ')}: nothing packed`);
  }
  for (const hex of named) if (hex && !linked.has(hex) && !notCarried.has(hex)) throw new Error(`the target ${hex.slice(0, 8)} is neither carried nor given a reason it is not: nothing packed`);
  const kernel = deriveKernel({ bundleVersion: bundleVersion03 ? '0.3' : BUNDLE_VERSION, recordBytes, recordFilename, line, snapshot, custody: custodyOut, profile, resolution });
  if (!isFolderSafeId(kernel.record.id)) {
    throw new Error(`the record's sessionId cannot name a folder: ${JSON.stringify(kernel.record.id)}`);
  }

  const { bundleVersion, verification, ...derived } = kernel;
  // The maker's statement of why a target is not carried, beside the links, in the links' order: never
  // derived, in format 0.3 only. One entry per target, at its first link: two links of different types
  // may name one target, and the checker fails a target stated twice (the outside read of stop 4, Codex
  // F1).
  const omitted = new Set();
  const stated = bundleVersion03 && notCarried.size
    ? { notCarried: kernel.relations.filter((r) => { const hex = r.target.sha256.slice(7); if (!notCarried.has(hex) || omitted.has(hex)) return false; omitted.add(hex); return true; }).map((r) => ({ target: { sha256: r.target.sha256 }, reason: notCarried.get(r.target.sha256.slice(7)) })) }
    : {};
  const bundleJson = {
    bundleVersion,
    generatedAt,
    generatedBy: { tool: GENERATOR.tool, toolVersion: GENERATOR.toolVersion, codeCommit: generatorCommit },
    ...derived,
    ...stated,
    verification: {
      procedure: verification.procedure,
      verifier: { name: VERIFIER.name, version: VERIFIER.version },
      profile: verification.profile,
      profileVersion: verification.profileVersion,
      verdict: verification.verdict,
      codes: verification.codes,
    },
  };

  const files = new Map();
  files.set('bundle.json', json(bundleJson));
  files.set(kernel.record.file, recordBytes);
  // The line verbatim; the newline is the file's delimiter, added only when
  // the input stopped short of it.
  files.set(kernel.commitment.carriedIn, indexLineBytes[indexLineBytes.length - 1] === 0x0a
    ? indexLineBytes
    : Buffer.concat([indexLineBytes, Buffer.from('\n')]));
  if (snapshot) files.set('instrument/snapshot.json', snapshotBytes);
  for (const [hex, bytes] of [...linked].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) files.set(`linked/${hex}`, bytes);
  // The published schemas the record's own schemaVersion names in its kind's list (schemas/store.js;
  // stop 3), exactly the bytes the verifier will hold the copies to; a version the list doesn't hold
  // is not packed, as the verifier wouldn't read it.
  const pins = pinsFor(kindOf(record.artifactType), record.schemaVersion);
  if (!pins) throw new Error(`the record's schemaVersion ${JSON.stringify(record.schemaVersion)} is not one its kind ${record.artifactType} has published: nothing packed`);
  for (const f of SCHEMA_ROLES) files.set(`schemas/${f}`, readPublished(pins[f]));
  files.set('provenance/custody.json', json(custodyOut));
  files.set('VERIFY.md', Buffer.from(verifyText(kernel, profile, resolution), 'utf8'));
  files.set(CHECKSUMS_FILE, buildChecksums(files));

  return { folderName: `aeiiea-bundle-${kernel.record.id}`, files, kernel, bundleJson, resolution };
}

// The hand procedure, in plain words, derived from the kernel so the
// commands name this bundle's files (§6.3, "By hand"), with the verdict
// the bundle was made with and the resolution of its instrument.
const NUMBER_WORDS = Object.freeze({ 9: 'nine', 12: 'twelve', 13: 'thirteen' });
const RESOLUTION_WORDS = Object.freeze({
  present: 'the snapshot committed with the record\'s code, carried at `instrument/snapshot.json`',
  'absent-proven': 'none: the repository\'s history shows the record\'s code had no instrument snapshot, so the instrument cannot be checked and the verdict is at most partial',
  'commit-unknown': 'not identified: the record does not name the code that made it',
  'not-covered': 'not resolved: the record\'s commit was outside the commit-to-snapshot map this bundle was made with',
  'required-missing': 'missing: the record\'s code had a snapshot and this bundle does not carry it',
  unreadable: 'unreadable: the carried snapshot does not parse',
  mismatch: 'wrong: the carried snapshot is not the one committed with the record\'s code',
  'not-expected': 'wrong: a snapshot is carried for code that had none',
});
function verifyText(kernel, profile, resolution) {
  const rec = kernel.record.file;
  const idx = kernel.commitment.carriedIn;
  const total = CORE_CHECK_COUNT + (profile ? profile.checkIds.length : 0);
  const totalWord = NUMBER_WORDS[total] || String(total);
  const profileLine = profile
    ? `| The verification profile | \`${profile.name}\` ${profile.version} |`
    : isCoreOnlyByDesign(kernel.record.artifactType)
      ? `| The verification profile | none, by design: a \`${kernel.record.artifactType}\` record is checked by the nine core checks alone |`
      : '| The verification profile | none registered for this artifact type; the nine core checks apply |';
  const instrumentLine = resolution
    ? `\n| The instrument the record was made with | ${RESOLUTION_WORDS[resolution.state] || resolution.state}${resolution.expected && resolution.expected !== 'absent' ? ` (\`sha256:${resolution.expected}\`)` : ''} |`
    : '';
  const links = kernel.bundleVersion === '0.3' ? kernel.relations : null;
  const linkedLine = links
    ? `\n| The targets its ${links.length} link(s) name, each by its SHA-256 | under \`linked/\`, the file named by that fingerprint, where carried; why any is not carried, in \`bundle.json\`'s \`notCarried\`, a statement not checked |`
    : '';
  const v = kernel.verification;
  const verdictLine = `\n| The verdict it was made with | \`${v.verdict}\`${v.codes.length ? `, ${v.codes.map((c) => `\`${c}\``).join(', ')}` : ''}; the verifier recomputes it and never takes it from here |`;
  return `# Verify this bundle

This folder carries one AEIIEA record, the index line that seals it, and what a verifier needs to check them. Nothing here needs a network, an AWS account or a page of ours.

| What | Where |
|---|---|
| The record, its exact stored bytes | \`${rec}\` |
| The index line that seals it, verbatim | \`${idx}\` |
| The commitment the line carries | \`${kernel.commitment.value}\` |
${profileLine}${instrumentLine}${linkedLine}${verdictLine}

## By hand, with \`sha256sum\` alone

These commands independently reproduce the central evidence behind three of the ${totalWord} verifier checks (bundle-integrity, commitment and identity), with no software of ours. They do not execute those checks in their full programmatic form: the verifier also checks the bundle version, that the manifest names every file and nothing else, and that the line parses and its fields are well formed.

1. The files carried agree with the checksum manifest carried beside them: every file hashes to what \`checksums.sha256\` says. The manifest lives in this same folder, so this guards against accident and damage in transit, not against someone who edits a file and regenerates the manifest; the record's own commitment, next, is carried apart from the record, in the index line.

\`\`\`sh
sha256sum -c checksums.sha256
\`\`\`

2. The record's bytes match the carried commitment: the two hex strings these print must be the same.

\`\`\`sh
sha256sum ${rec}
grep -o '"sha256":"sha256:[0-9a-f]*"' ${idx}
\`\`\`

3. The identity fields agree: open both files and compare \`artifactType\`, \`schemaVersion\`, \`sessionId\`, \`source\`, \`origin\`, \`intent\` and \`createdBy\`.
${links ? `
4. Each target carried under \`linked/\` is the one its link names: each file's SHA-256 is its own name, and the record's \`relations\` name it.

\`\`\`sh
for f in linked/*; do echo "$(sha256sum "$f" | cut -c1-64)  $f"; done
\`\`\`
` : ''}
## What the hand check establishes, and what it does not

A match establishes two things, each exactly: that the files currently carried agree with the checksum manifest currently carried; and that these record bytes are the bytes the index line committed to. Neither is proof against whoever could rewrite the folder: the manifest lives in the same folder, and the record and the line were kept by AEIIEA in one custody, so a match shows that they agree with each other. It does not establish who wrote the record, when it existed, or that the record and the line were not rewritten together. The hand check reproduces the evidence behind three checks without their full programmatic form, and does not run the key reconstruction, the projection check of \`bundle.json\`, the schemas, the resolution of the record's instrument, the instrument comparison, or the claims check. \`bundle.json\` is a derived view for readers; the verifier recomputes it and never trusts it.

## With the verifier (all ${totalWord} checks)

Obtain the verifier separately, before disconnecting: the files of \`shared/assurance/\` in the AEIIEA repository at a commit of its \`deploy\` branch, with their checksums. Only a deploy commit carries the map of commits to instrument snapshots (\`shared/assurance/history/commits.json\`), which the verifier resolves the record's instrument with; a verifier taken from elsewhere reports the record \`unresolved\`. The map is generated by the promotion script and can be regenerated from the repository's history by anyone; it shows which snapshot the record's commit had, not that the process that made the record ran that commit. Then, with the network off:

\`\`\`sh
node <path to shared/assurance>/bin/aeiiea-verify.js <this folder>
\`\`\`

It prints one JSON object: \`verdict\` (pass, partial, unresolved or fail), every check with its code and reason, what is established and what is not. It refuses a URL: offline only.
`;
}

// Is a path inside a git work tree? (A custody locator never enters one.)
function insideGitWorkTree(dir) {
  let cur = path.resolve(dir);
  for (;;) {
    if (fs.existsSync(path.join(cur, '.git'))) return true;
    const parent = path.dirname(cur);
    if (parent === cur) return false;
    cur = parent;
  }
}

// writeBundle(inputs, outRoot) -> the folder path written. Refuses to
// overwrite an existing non-empty folder and to write a locator into a
// repository.
function writeBundle(inputs, outRoot) {
  const built = buildBundle(inputs);
  if (inputs.includeLocator && insideGitWorkTree(outRoot)) {
    throw new Error('a custody locator never enters the repository: write this bundle outside the work tree, or drop includeLocator');
  }
  const folder = path.join(outRoot, built.folderName);
  if (fs.existsSync(folder) && fs.readdirSync(folder).length > 0) {
    throw new Error(`${folder} exists and is not empty; a bundle is never written over another`);
  }
  for (const [rel, bytes] of built.files) {
    const target = path.join(folder, rel);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, bytes);
  }
  return folder;
}

module.exports = { GENERATOR, VERIFIER, SCHEMA_FILES: SCHEMA_ROLES, CORE_CHECK_COUNT, buildBundle, writeBundle, verifyText, insideGitWorkTree, isFolderSafeId };
