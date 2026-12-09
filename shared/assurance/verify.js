'use strict';
// The offline verifier (assurance/PORTABLE_BUNDLE_V0_1.md §6, §7;
// IMPLEMENTATION_GATES.md step B; HISTORICAL_INSTRUMENTS.md §12). It reads
// one folder and its own files (its published schemas, schemas/published/,
// and what the record's profile reads: the debate kind's pinned
// commit-to-snapshot map, history/commits.json, which only a verifier taken
// from a deploy commit carries) and nothing else: no network, no storage,
// no process value. Nine core checks run for every record; the profile
// selected from the record's artifactType adds its own, and everything that
// rests on a kind's own material is the profile's (stop 2, unit 2; G18, G25). Every value it reports is recomputed from the carried files and its
// own map; bundle.json is compared, never trusted, against the projection
// frozen for the version it declares (0.1 or 0.2), and where today's profile
// derives it otherwise, against the derivations that profile was released
// with, held frozen: one that reproduces it exactly excuses the difference,
// said in the result's history, never chosen by bundle.json (F-28 step 1b).
// Every check result
// carries a status and a stable code from lib/result.js; the verdict is
// fail, unresolved, partial or pass, from the statuses alone (assurance/
// HISTORICAL_INSTRUMENTS.md §12.3). What is established and what is not is
// rendered here, from the results, never copied from the bundle.

const fs = require('node:fs');
const path = require('node:path');
const { deriveKernel, parseIndexLine, indexFileName, reconstructKey, IDENTITY_FIELDS, BUNDLE_VERSIONS, RELATION_TYPES, NOT_CARRIED_REASONS, carriesRelations } = require('./kernel');
const { selectProfile } = require('./profiles/registry');
const { kindOf, isCoreOnlyByDesign, keyRuleOf, slugOf, sealedFilename, isSealedTime } = require('./kinds');
const { sha256Hex, sha256Prefixed, parseChecksums, CHECKSUMS_FILE } = require('./lib/hash');
const { firstDiff, allDiffs, show, getPath } = require('./lib/compare');
const { validate } = require('./lib/json-schema-subset');
const { isDateTime } = require('./lib/datetime');
const { readObject, isPlainObject, said, decodeUtf8 } = require('./lib/json');
const { nameText, shown: shownName, withNamesNotUtf8, namesNotUtf8 } = require('./lib/names');
const { pass, passAs, fail, notChecked, verdictOf, CODES } = require('./lib/result');
const { ROLES: SCHEMA_ROLES, pinsFor, readPublished, isPublished } = require('./schemas/store');

// The checker's release number (the owner, 30 Oct): a new minor at each stop of the core sitting
// that changes what a check accepts or refuses, a patch where no result changes; 1.0 when the spec is
// public and an outside verifier agrees. Each release is in releases.json, beside this file. It is
// the checker's number, not the verification profile's, whose version moves only with the profile.
const VERIFIER = Object.freeze({ name: 'aeiiea-verify', version: '0.7.0' });
const KNOWN_BUNDLE_VERSIONS = BUNDLE_VERSIONS;
const CORE_CAPABILITIES = Object.freeze(['contentCommitment', 'publisherSignature', 'trustedTimestamp', 'externalWitness', 'custodyIntegrity']);
const CORE_CHECK_IDS = Object.freeze(['bundle-integrity', 'record-bytes', 'commitment', 'identity', 'key', 'projection-consistency', 'schema', 'references', 'claims']);
const GENERATED_BY_ALLOWLIST = Object.freeze(['tool', 'toolVersion', 'codeCommit']);

// The versions of the written contract this checker knows (G4; the design session, 9 Nov). A record
// names the version it was made under in its own `contractVersion`, MAJOR.MINOR.PATCH: draft 0.2 is
// 0.2.0, and 1.0.0 comes once an outside checker written from the spec alone agrees. releases.json
// names, for each release, the versions it knows. It is reported, never inferred: a record that names
// none is `undeclared` (every debate record until its next envelope version, at stop 5), and one this
// checker doesn't know is `unknown`. No verdict turns on it in stop 2.
// 0.3.0 is 0.2.0 plus a record's links (`relations`, the two types, by fingerprint; the design session,
// 15 Nov, design branch 6f6bb96d): a number means one shape to every checker, so a checker written from
// 0.2.0's words, which has no links, never reads a record with links as one of its own. From 0.3.0 the
// one place a verdict turns on the number is check 8: it fails a record carrying links that doesn't
// declare 0.3.0 or later (linksOf); and a record declaring a version this checker doesn't know is at
// most partial there, never a pass, what that version adds not checked (the design session, 15 Nov,
// design branch 23d18d24: a checker that doesn't know a number's shape can't say all of it was
// checked). The debate's records declare none and carry none: no debate result moves.
const KNOWN_CONTRACT_VERSIONS = Object.freeze(['0.2.0', '0.3.0']);
const LINKS_FROM_CONTRACT = '0.3.0';
// Whether a record's own contractVersion is LINKS_FROM_CONTRACT or later: MAJOR.MINOR.PATCH, each part
// digits, compared as numbers. Undeclared, not text, or not in that form is not.
function contractHasLinks(record) {
  const v = isPlainObject(record) ? record.contractVersion : undefined;
  const m = typeof v === 'string' ? /^([0-9]+)\.([0-9]+)\.([0-9]+)$/.exec(v) : null;
  if (!m) return false;
  const from = LINKS_FROM_CONTRACT.split('.').map(Number);
  for (let i = 0; i < 3; i++) { const n = Number(m[i + 1]); if (n !== from[i]) return n > from[i]; }
  return true;
}

// What the record says of its contract version, from the sealed bytes as read, with the line in plain
// words (the design session, 9 Nov); null when the record wasn't read as an object. A value that isn't
// one this checker knows is shown as the record gives it, cut at 64 characters.
function contractOf(record) {
  if (!isPlainObject(record)) return null;
  if (!Object.prototype.hasOwnProperty.call(record, 'contractVersion')) return { declared: null, status: 'undeclared', text: 'Contract version: not stated in the record' };
  const v = record.contractVersion;
  if (typeof v === 'string' && KNOWN_CONTRACT_VERSIONS.includes(v)) return { declared: v, status: 'known', text: `Contract version ${v}` };
  // Printable text as it is; anything else (empty, a line break, not text) as JSON, so the line stays one line.
  const given = typeof v === 'string' && /^[\x21-\x7e](?:[\x20-\x7e]*[\x21-\x7e])?$/.test(v) ? v : show(v);
  const shown = given.length > 64 ? `${given.slice(0, 63)}…` : given;
  return { declared: typeof v === 'string' ? v : null, status: 'unknown', text: `Contract version ${shown}: not one this checker knows` };
}

function isUrl(s) { return /^[a-z][a-z0-9+.-]*:\/\//i.test(String(s)); }

// The kernel's inputs from what the record's profile prepared (the debate kind's: its carried
// snapshot and its instrument's resolution); none without a profile that prepares any.
function materialOf(prepared) {
  return { snapshot: prepared && prepared.snapshot !== undefined ? prepared.snapshot : null, resolution: prepared && prepared.resolution !== undefined ? prepared.resolution : null };
}

// Every regular file under the folder, by posix relative path. Names are read as the bytes they are: a
// file whose path is not UTF-8 is kept beside the Map by its bytes (lib/names.js), never decoded with
// U+FFFD in place of a byte, and never opened by a name it does not have (before stop 5b's outside read
// such a file stopped the checker with an error).
function readTree(dir) {
  const out = new Map();
  const odd = [];
  const SEP = Buffer.from(path.sep); const SLASH = Buffer.from('/');
  const order = (a, b) => { const x = a.name.toString('utf8'); const y = b.name.toString('utf8'); return x < y ? -1 : x > y ? 1 : Buffer.compare(a.name, b.name); };
  const walk = (d, rel) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true, encoding: 'buffer' }).sort(order)) {
      const p = Buffer.concat([d, SEP, ent.name]);
      const parts = rel.length ? [...rel, SLASH, ent.name] : [ent.name];
      if (ent.isDirectory()) walk(p, parts);
      else if (ent.isFile()) {
        const relBytes = Buffer.concat(parts);
        const text = nameText(relBytes);
        if (text === null) odd.push(relBytes); else out.set(text, fs.readFileSync(p));
      }
    }
  };
  walk(Buffer.from(dir), []);
  return withNamesNotUtf8(out, odd);
}

// Each JSON file of the bundle is an object, read strictly, or it is unreadable (G30, G10): lib/json.js.
const tryJson = readObject;

// A refusal reaches no rules (stop 4, unit 1; the outside read of stop 3, fresh Codex 4 and ChatGPT
// S3-01): nothing stated, nothing ran, and the entry says so, as every other result's does.
const HISTORY_REFUSED = 'Refused before any check ran: no rules were reached. When the record was made, and which rules it was entitled to, are not established.';
function refusal(reason) {
  return { verifier: { ...VERIFIER }, verdict: 'refused', reason, checks: [], established: [], notEstablished: [], history: { stated: null, ran: null, made: 'not_established', sentence: HISTORY_REFUSED, differences: [], claims: [] } };
}

// ---- the nine core checks -------------------------------------------------

function checkBundleIntegrity(ctx) {
  const { files, profile } = ctx;
  const oddNames = namesNotUtf8(files);
  if (files.size === 0 && oddNames.length === 0) return fail('folder_empty', 'the folder is empty');
  const problems = [];
  const codes = [];
  const problem = (code, text) => { codes.push(code); problems.push(text); };
  // What the profile requires comes first, so a missing file of its material
  // is named as such and not only as a checksum entry without a file.
  if (profile) for (const f of profile.requires) if (!files.has(f)) problem('profile_material_absent', `the profile requires \`${f}\` and it is absent`);
  if (ctx.bundle.error === 'absent') problem('bundle_json_unreadable', '`bundle.json` is absent');
  else if (ctx.bundle.error) problem('bundle_json_unreadable', `\`bundle.json\` ${said(ctx.bundle.error)}`);
  else if (!KNOWN_BUNDLE_VERSIONS.includes(ctx.bundle.value.bundleVersion)) {
    problem('bundle_version_unknown', `\`bundleVersion\` ${show(ctx.bundle.value.bundleVersion)} is not known to this verifier (knows ${KNOWN_BUNDLE_VERSIONS.join(', ')})`);
  }
  const sums = files.get(CHECKSUMS_FILE);
  if (!sums) problem('checksums_unreadable', `\`${CHECKSUMS_FILE}\` is absent`);
  else {
    let entries = [];
    // Its bytes read as strictly as the JSON files are (G32; the owner, 18 Nov; stop 5b): bytes that are
    // not UTF-8 are refused, never decoded with U+FFFD in their place (lib/json.js, decodeUtf8).
    let text = null;
    try { text = decodeUtf8(sums); } catch (e) { problem('checksums_unreadable', `\`${CHECKSUMS_FILE}\` ${e.message}`); }
    if (text !== null) try { entries = parseChecksums(text); } catch (e) { problem('checksums_unreadable', `\`${CHECKSUMS_FILE}\`: ${e.message}`); }
    const named = new Set();
    for (const e of entries) {
      named.add(e.path);
      if (e.path === CHECKSUMS_FILE) { problem('checksums_unreadable', `\`${CHECKSUMS_FILE}\` names itself`); continue; }
      const bytes = files.get(e.path);
      if (!bytes) problem('checksums_mismatch', `\`${e.path}\` is named but missing`);
      else if (sha256Hex(bytes) !== e.hex) problem('checksums_mismatch', `${CHECKSUMS_FILE} does not match \`${e.path}\``);
    }
    for (const p of files.keys()) if (p !== CHECKSUMS_FILE && !named.has(p)) problem('checksums_mismatch', `\`${p}\` is not named in ${CHECKSUMS_FILE}`);
    // A file whose name is not UTF-8 can't be named by a list whose bytes are (G32), so it is not named
    // (stop 5b's outside read; the design session, 22 Nov).
    for (const n of oddNames) problem('checksums_mismatch', `a file whose name is not UTF-8, \`${shownName(n)}\`, is not named in ${CHECKSUMS_FILE}, which can't name it`);
  }
  if (problems.length) return fail(codes[0], problems[0], { problems });
  return pass(`${files.size - 1} files named in ${CHECKSUMS_FILE} and each matches; bundleVersion ${ctx.bundle.value.bundleVersion}`);
}

function checkRecordBytes(ctx) {
  if (ctx.recordPaths.length === 0) return fail('record_file_missing', 'no file under `record/`');
  if (ctx.recordPaths.length > 1) return fail('record_file_ambiguous', `more than one file under \`record/\`: ${ctx.recordPaths.join(', ')}`);
  const bytes = ctx.recordBytes.length;
  const declared = getPath(ctx.bundle.value, 'record.bytes');
  if (ctx.bundle.value && declared !== bytes) return fail('record_size_mismatch', `the record file is ${bytes} bytes; bundle.json says ${show(declared)}`);
  return pass(`\`${ctx.recordPath}\`, ${bytes} bytes`);
}

function checkCommitment(ctx) {
  if (!ctx.recordBytes) return notChecked('inputs_unavailable', 'no record file to hash');
  if (ctx.indexPaths.length === 0) return fail('index_line_missing', 'no index line under `index/`');
  if (ctx.indexPaths.length > 1) return fail('index_line_ambiguous', `more than one index line: ${ctx.indexPaths.join(', ')}`);
  if (ctx.line.error) return fail('index_line_unparseable', `the index line cannot be read: ${ctx.line.error}`);
  // The line is carried in its own day's file, index/<the UTC date of its timestamp>.line.jsonl, as
  // the generator names it (the spec's G7, the core sitting, step 3). A timestamp naming no real day
  // names no file; the derived values say so (kernel_underivable).
  let filed = null;
  try { filed = indexFileName(ctx.line.value); } catch { /* no real day */ }
  if (filed !== null && ctx.indexPath !== filed) return fail('index_line_misfiled', `the index line is dated ${filed.slice(6, 16)} and carried as \`${ctx.indexPath}\`, not \`${filed}\``);
  const computed = sha256Prefixed(ctx.recordBytes);
  const carried = ctx.line.value.sha256;
  if (computed !== carried) return fail('commitment_mismatch', `record bytes hash to \`${computed}\`, the carried commitment is \`${typeof carried === 'string' ? carried : show(carried)}\``);
  return pass(`the record's bytes hash to ${computed}, as the index line commits`);
}

function checkIdentity(ctx) {
  const record = ctx.record.value;
  const line = ctx.line.value;
  if (!record) return notChecked('inputs_unavailable', 'the record is not readable as JSON');
  if (!line) return notChecked('inputs_unavailable', 'the index line is not readable as JSON');
  const problems = [];
  for (const f of IDENTITY_FIELDS) {
    if (!(f in record)) problems.push(`\`${f}\` is absent from the record`);
    else if (typeof record[f] !== 'string' || record[f] === '') problems.push(`\`${f}\` is empty`);
    else if (line[f] !== record[f]) problems.push(`\`${f}\` differs: record ${show(record[f])}, index line ${show(line[f])}`);
  }
  if (problems.length) return fail('identity_mismatch', problems[0], { problems });
  return pass(`the seven identity fields are present, non-empty and equal in the record and the index line (${record.artifactType} ${record.schemaVersion}, ${record.sessionId})`);
}

function checkKey(ctx) {
  const record = ctx.record.value;
  const line = ctx.line.value;
  if (!record || !line || !ctx.recordPath) return notChecked('inputs_unavailable', 'the record, its filename or the index line is not available');
  const custody = ctx.custody.value;
  const keyPrefix = custody && typeof custody.keyPrefix === 'string' ? custody.keyPrefix : '';
  const expected = reconstructKey({ record, runType: line.runType, recordFilename: path.posix.basename(ctx.recordPath), keyPrefix });
  if (expected === null) return fail('key_mismatch', `the key cannot be reconstructed: a part of it is not text (the record's artifactType ${show(record.artifactType)}, schemaVersion ${show(record.schemaVersion)}, the line's runType ${show(line.runType)})`);
  if (line.key !== expected) return fail('key_mismatch', `the index line's key is \`${show(line.key)}\`, the record reconstructs to \`${expected}\``);
  const said = `the index line's key equals the reconstruction ${expected}${keyPrefix ? ` (custody prefix ${show(keyPrefix)})` : ''}`;
  // By the record's own version (stop 5a, unit 3; the design session's answer 2, 17 Nov): from the version
  // its kind's row names (the sealed rule), the filename too is rebuilt from the record's bytes, its slug,
  // the first 16 hex of its seal and its own sealed time, with the writer's very function (kinds.js);
  // before it (the session rule, every 1.3.0 record), the filename is as carried, its time the save's.
  const rule = keyRuleOf(record.artifactType, record.schemaVersion);
  if (!rule || rule.rule !== 'sealed') return pass(said);
  const name = path.posix.basename(ctx.recordPath);
  const sealedAt = record[rule.sealedAt];
  if (!isSealedTime(sealedAt)) return fail('key_mismatch', `the record's \`${rule.sealedAt}\` is ${show(sealedAt)}, not a real instant in the form 2026-11-17T09:30:00.000Z; its ${record.schemaVersion} filename is made from it, so it can't be rebuilt`);
  let topic;
  try { topic = slugOf(record) || 'session'; } catch { return fail('key_mismatch', `the record's slug field is not text, so its ${record.schemaVersion} filename can't be rebuilt`); }
  const rebuilt = sealedFilename(topic, sha256Hex(ctx.recordBytes), sealedAt, record.artifactType);
  if (name !== rebuilt) return fail('key_mismatch', `the record's filename is \`${show(name)}\`; rebuilt from its bytes by its ${record.schemaVersion} rule (its slug, the first 16 hex of its seal, its \`${rule.sealedAt}\`), it is \`${rebuilt}\``);
  return pass(`${said}, and its filename is the one its bytes rebuild to by its ${record.schemaVersion} rule (the seal's first 16 hex, its \`${rule.sealedAt}\`)`);
}

function stripUnderived(bundle) {
  const copy = JSON.parse(JSON.stringify(bundle));
  delete copy.generatedAt;
  delete copy.generatedBy;
  // A format 0.3 bundle's statement of why a link's target is not carried is the bundle maker's, never
  // derived: check 8 reads it as a statement, not checked (the design session, 14 Nov, item 5). In any
  // other format the member is not 0.3's, so it stays, and differs from the derivation.
  if (copy.bundleVersion === '0.3') delete copy.notCarried;
  if (copy.verification && typeof copy.verification === 'object') delete copy.verification.verifier;
  return copy;
}

// The members of bundle.json only a kind's profile derives, in both formats: the profile's own
// assurance flags, the record's commit, the instrument member, and the profile's name and version and
// the verdict it labels a bundle with. A checker implementing only the core compares every other
// member, and names these as not recomputed (the spec's Q1, G18; the design session, 9 Nov).
const PROFILE_MEMBERS = Object.freeze(['assurance (the profile\'s own flags)', 'provenance.code.commit', 'provenance.instrument', 'verification.profile', 'verification.profileVersion', 'verification.verdict', 'verification.codes']);
function withoutProfileMembers(b) {
  const c = JSON.parse(JSON.stringify(b));
  if (isPlainObject(c.assurance)) for (const k of Object.keys(c.assurance)) if (!CORE_CAPABILITIES.includes(k)) delete c.assurance[k];
  if (isPlainObject(c.provenance)) {
    delete c.provenance.instrument;
    if (isPlainObject(c.provenance.code)) delete c.provenance.code.commit;
  }
  if (isPlainObject(c.verification)) for (const k of ['profile', 'profileVersion', 'verdict', 'codes']) delete c.verification[k];
  return c;
}

// bundle.json without the members named (paths such as `provenance.instrument`), each removed where its
// parent is an object; nothing else touched, nothing of the removed ones read (check 6, step 5).
function withoutMembers(b, paths) {
  const c = JSON.parse(JSON.stringify(b));
  for (const p of paths) {
    const parts = p.split('.');
    let parent = c;
    for (const k of parts.slice(0, -1)) parent = isPlainObject(parent) && Object.prototype.hasOwnProperty.call(parent, k) ? parent[k] : null;
    if (isPlainObject(parent)) delete parent[parts[parts.length - 1]];
  }
  return c;
}

// Step 7, the held derivations: a bundle judged against its own format (F-28 step 1b; stop 3). Where
// today's profile derives bundle.json otherwise, the derivations the profile was released with, frozen
// and pinned (profiles/frozen/), are tried for the bundle's format, in the profile's order, by a checker
// that is not core-only, for format 0.2. A difference is excused only where one of them reproduces `b`
// exactly over the members `keep` leaves (every member, or in step 5's case the members step 5 compares;
// the spec's ad5299b7, 22 Nov), never because bundle.json names a version; each of those members that
// one and today's derive differently is said in the result's history. Returns the derivation, or null.
// The verdict is today's checks', whatever the bundle states.
function heldReproducing(ctx, version, b, keep, today) {
  if (!ctx.profile || version !== '0.2') return null;
  const material = materialOf(ctx.prepared);
  for (const held of (Array.isArray(ctx.profile.frozen) ? ctx.profile.frozen : [])) {
    if (held.bundleVersion !== version || held.appliesTo !== ctx.profile.appliesTo || held.version === ctx.profile.version) continue;
    let then;
    try {
      then = keep(deriveKernel({ bundleVersion: version, recordBytes: ctx.recordBytes, recordFilename: path.posix.basename(ctx.recordPath), line: ctx.line.value, ...material, custody: ctx.custody.value, profile: held }));
    } catch (e) { continue; }
    if (firstDiff(b, then)) continue;
    ctx.differences = allDiffs(then, today).map((x) => ({
      member: x.path, reproduces: { profile: held.name, version: held.version, value: x.a === undefined ? null : x.a }, today: { profile: ctx.profile.name, version: ctx.profile.version, value: x.b === undefined ? null : x.b },
      sentence: `bundle.json equals the derivation of ${held.name} ${held.version}, which derives \`${x.path}\` ${show(x.a)}; ${ctx.profile.version} derives ${show(x.b)}.`,
    }));
    return held;
  }
  return null;
}

function checkProjectionConsistency(ctx) {
  if (!ctx.bundle.value) return notChecked('inputs_unavailable', '`bundle.json` is not readable');
  if (!ctx.recordBytes || !ctx.line.value) return notChecked('inputs_unavailable', 'the record or the index line is not available');
  const bundle = ctx.bundle.value;
  // The generator's own metadata cannot be re-derived; its shape is held to the allowlist, and
  // generatedAt to the ECMAScript date-time format, a real day and time (G11), never what an
  // engine's own parser makes of a string.
  if (!isDateTime(bundle.generatedAt)) {
    return fail('generator_metadata_invalid', `bundle.json's \`generatedAt\` is ${show(bundle.generatedAt)}, not a date-time in the ECMAScript date-time format (YYYY-MM-DDTHH:mm:ss.sssZ) naming a real day and time`);
  }
  const gb = bundle.generatedBy;
  if (!isPlainObject(gb)) return fail('generator_metadata_invalid', 'bundle.json has no `generatedBy` object');
  for (const k of Object.keys(gb)) {
    if (!GENERATED_BY_ALLOWLIST.includes(k)) return fail('generator_metadata_invalid', `bundle.json's \`generatedBy\` carries \`${k}\`, which is not in the allowlist (${GENERATED_BY_ALLOWLIST.join(', ')})`);
  }
  const version = bundle.bundleVersion;
  if (!KNOWN_BUNDLE_VERSIONS.includes(version)) return notChecked('inputs_unavailable', 'bundle.json declares a version this verifier has no projection for; bundle-integrity names it');
  let expected;
  try {
    expected = deriveKernel({
      bundleVersion: version,
      recordBytes: ctx.recordBytes, recordFilename: path.posix.basename(ctx.recordPath), line: ctx.line.value,
      ...materialOf(ctx.prepared), custody: ctx.custody.value, profile: ctx.profile,
    });
  } catch (e) {
    return fail('kernel_underivable', `the kernel cannot be derived from the carried files: ${e.message}`);
  }
  const coreOnly = Boolean(ctx.coreOnly && ctx.skipped);
  // Step 5: the members resting on a resolution this checker cannot make (G27 removed at contract 0.3.0;
  // the owner, 18 Nov; stop 5b; the spec's §6.4, check 6, step 5, and Annex A.3a). Where this checker's
  // map does not cover the record's commit, the members the profile derives from the resolution cannot be
  // derived, and bundle.json's own word for them is never taken: they are left out on both sides, unread,
  // and every other member compared, the commit and the profile's name and version among them. Step 9
  // does not apply. Step 7 does, over the members this step compares (the spec's ad5299b7; the design
  // session, 22 Nov): where one differs, a held derivation that reproduces the compared members leaves
  // the result not_checked, resolution_not_covered, each compared member it and today's derive
  // differently said in the result's history; otherwise it fails. Before 0.7.0 a format 0.2 bundle was
  // compared under bundle.json's own claim of the snapshot, and a format 0.3 bundle compared in full, so
  // a right one failed (s49 without the list, now s57).
  const unmade = !coreOnly && ctx.profile && typeof ctx.profile.resolutionUnmade === 'function' && (version === '0.2' || version === '0.3')
    ? ctx.profile.resolutionUnmade({ bundle, prepared: ctx.prepared }) : null;
  if (unmade) {
    const left = ctx.profile.resolutionMembers;
    const without = (b) => withoutMembers(b, left);
    const d5 = firstDiff(without(stripUnderived(bundle)), without(expected));
    const commit = typeof unmade.commit === 'string' ? unmade.commit.slice(0, 8) : show(unmade.commit);
    const unread = `not recomputed, and not read: ${left.join(', ')}, which rest on resolving commit ${commit}, which this checker's map does not cover (see source); nothing of them is taken from bundle.json`;
    const held = d5 ? heldReproducing(ctx, version, without(stripUnderived(bundle)), without, without(expected)) : null;
    if (held) return notChecked('resolution_not_covered', `every member of bundle.json that does not rest on the resolution equals the derivation of ${held.name} ${held.version}, the profile and format the bundle states, released ${held.released} and held frozen by this checker; ${ctx.differences.length} member(s) ${ctx.profile.version} derives otherwise, said in the result's history; ${unread}`);
    if (d5) return fail('projection_mismatch', `bundle.json says \`${d5.path}\` is ${show(d5.a)}; the carried files say ${show(d5.b)} (compared without the members resting on the resolution, which this checker's map cannot make for commit ${commit}: ${left.join(', ')})`);
    return notChecked('resolution_not_covered', `every member of bundle.json that does not rest on the resolution equals its recomputation from the carried files under the projection of bundle ${version}; ${unread}`);
  }
  const d = coreOnly ? firstDiff(withoutProfileMembers(stripUnderived(bundle)), withoutProfileMembers(expected)) : firstDiff(stripUnderived(bundle), expected);
  const held = d && !coreOnly ? heldReproducing(ctx, version, stripUnderived(bundle), (b) => b, expected) : null;
  if (held) return pass(`every value in bundle.json equals the derivation of ${held.name} ${held.version}, the profile and format the bundle states, released ${held.released} and held frozen by this checker; ${ctx.differences.length} member(s) ${ctx.profile.version} derives otherwise, said in the result's history; the verdict is today's checks'`);
  if (d) return fail('projection_mismatch', `bundle.json says \`${d.path}\` is ${show(d.a)}; the carried files say ${show(d.b)}`);
  // A checker implementing only the core compares every member the core derives; where they agree,
  // the members only the profile derives are left, so the check is not checked, with its own code,
  // never passed (the design session, 9 Nov: on every check it runs, its status is the full checker's).
  if (coreOnly) return notChecked('core_only', `every member the core derives equals its recomputation from the carried files under the projection of bundle ${version}; not recomputed: this checker implements the core only (the members only the ${ctx.skipped.name} ${ctx.skipped.version} profile derives: ${PROFILE_MEMBERS.join(', ')})`);
  const declaredProfile = getPath(bundle, 'verification.profileVersion');
  const notes = [`bundle ${version}`];
  if (ctx.profile && declaredProfile !== ctx.profile.version) notes.push(`declared profile ${declaredProfile}, verified under ${ctx.profile.version}`);
  return pass(`every derived value in bundle.json equals its recomputation from the carried files under the projection of ${notes.join('; ')}; profile selected from the record's type: ${ctx.profile ? `${ctx.profile.name} ${ctx.profile.version}` : 'none'}`);
}

// The record's history, as far as this verifier states it (F-28 step 1a; stop 3): the rules
// bundle.json says the record was made under, its statement, never checked as true; the rules these
// checks ran under; and that when the record was made, and which rules it was entitled to, are not
// established. Beside the verdict, never changing it: the checks come from today's profile alone.
// `claims` is empty from 0.7.0 (contract 0.3.0, G27 removed: check 6 no longer compares under a claim of
// bundle.json's), kept so the entry's shape does not change (the spec's §6.7).
const HISTORY_NOT_ESTABLISHED = 'When the record was made, and which rules it was entitled to, are not established.';
function historyOf(ctx) {
  const b = ctx.bundle.value;
  const claimed = (p) => { const v = getPath(b, p); return v === undefined ? null : v; };
  return {
    stated: b ? { by: 'bundle.json', checked: false, bundleVersion: b.bundleVersion ?? null, profile: claimed('verification.profile'), profileVersion: claimed('verification.profileVersion') } : null,
    ran: ctx.profile ? { name: ctx.profile.name, version: ctx.profile.version } : null,
    made: 'not_established',
    sentence: HISTORY_NOT_ESTABLISHED,
    // Where check 6 found bundle.json equal to the derivation of the profile and format it states (F-28
    // step 1b): each member that derivation and today's derive differently, the key `reproduces` naming
    // the derivation bundle.json equals, never a claim of what the record was made under (the outside
    // read of stop 3, review 3). Said, never failed; the verdict is today's.
    differences: (ctx.differences || []).map((x) => ({ ...x })),
    claims: (ctx.claims || []).map((c) => ({ ...c })),
  };
}

function wordEnvelopeError(e, record) {
  const field = e.path.replace(/^\$\./, '');
  if (field === 'artifactType' && e.keyword === 'enum') return `artifactType ${show(record.artifactType)} is not registered`;
  if (e.keyword === 'minLength') return `\`${field}\` is empty`;
  if (e.keyword === 'required') return `\`${field}\` is absent`;
  if (field === 'origin' && e.keyword === 'const') return `origin ${show(record.origin)} does not match source ${show(record.source)}`;
  return `\`${field}\`: ${e.message}`;
}

function checkSchema(ctx) {
  const record = ctx.record.value;
  const line = ctx.line.value;
  if (!record || !line) return notChecked('inputs_unavailable', 'the record or the index line is not readable as JSON');
  const problems = [];
  const codes = [];
  const problem = (code, text) => { codes.push(code); problems.push(text); };
  // The verifier applies the published schemas the record's own sealed schemaVersion names in its
  // kind's list (kinds.js; stop 3, F-28 step 1c), the full checker and the core-only checker alike, or
  // the core's pair when no kind is registered for its type; a version the list doesn't hold is
  // refused, with its own code, and the record isn't read. The version chooses only the shape the
  // record is read in: the checks come from the profile alone. The carried copies exist for a
  // reader's hand check and must be those exact bytes, or the bundle has been altered or made for
  // another verifier. A copy that is another published version is named as such and fails the same
  // way: a bundle never chooses the schema it is held to.
  const pins = pinsFor(ctx.kind, record.schemaVersion);
  if (!pins) return fail('schema_version_unlisted', `the record's schemaVersion is ${show(record.schemaVersion)}, which its kind ${ctx.kind.type} has not published (its versions: ${Object.keys(ctx.kind.schemaVersions).join(', ')}); a record is read only in a shape its kind lists`);
  const own = {};
  for (const f of SCHEMA_ROLES) {
    const mine = readPublished(pins[f]);
    own[f] = JSON.parse(mine.toString('utf8'));
    const carried = ctx.files.get(`schemas/${f}`);
    if (!carried) problem('schema_copy_differs', `\`schemas/${f}\` is absent`);
    else if (!carried.equals(mine)) {
      const fingerprint = sha256Prefixed(carried);
      problem('schema_copy_differs', isPublished(fingerprint)
        ? `the carried \`schemas/${f}\` is the published schema ${fingerprint}, not the ${pins[f]} that ${ctx.kind ? `the record's schemaVersion ${record.schemaVersion} names in its kind's list` : 'the core, with no kind for the record\'s type,'} applies`
        : `the carried \`schemas/${f}\` is not the schema this verifier applies`);
    }
  }
  const env = validate(own['envelope.schema.json'], record);
  for (const e of env.errors) problem('schema_rejected', wordEnvelopeError(e, record));
  const idx = validate(own['index-line.schema.json'], line);
  for (const e of idx.errors) problem('schema_rejected', `index line \`${e.path.replace(/^\$\./, '')}\`: ${e.message}`);
  if (problems.length) return fail(codes[0], problems[0], { problems });
  return pass('the envelope schema accepts the record and the index-line schema accepts the line; the carried schemas are the verifier\'s own');
}

// A record's own links, checked (G23; stop 4, units 2 and 3; the design session's answers 2 and 3, 14
// Nov, revised the same day). Each is `{ type, target: { sha256 } }` and nothing else, its type one of the
// two, derivedFrom and partOf, its target the
// SHA-256 of the target's exact bytes, `sha256:` prefixed. A bundle carries a target under `linked/`,
// named by that fingerprint, only in format 0.3: there each carried target's bytes must hash to its
// name, and every file under `linked/` must be named by a link; a link whose target is not carried is
// not checked, never passed, with bundle.json's statement of why shown as a statement, not checked. A
// 0.2 bundle can't hold a record's links (0.2 derives none), nor a `linked/` file. A record with no
// `relations` member, or an empty list, every debate record, reads exactly as before.
const LINKED = /^linked\/([0-9a-f]{64})$/;
function linksOf(ctx) {
  const record = ctx.record.value;
  const version = ctx.bundle.value ? ctx.bundle.value.bundleVersion : null;
  const linkedFiles = [...ctx.files.keys()].filter((p) => p.startsWith('linked/'));
  const rel = record && carriesRelations(record) ? record.relations : [];
  const malformed = (text) => ({ fail: ['relations_malformed', text] });
  if (!Array.isArray(rel)) return malformed(`the record's \`relations\` is ${show(rel)}, not a list`);
  const seen = new Set();
  for (const [i, r] of rel.entries()) {
    if (!isPlainObject(r) || Object.keys(r).sort().join(',') !== 'target,type') return malformed(`link ${i} of the record is not \`{ type, target }\` and nothing else`);
    if (!RELATION_TYPES.includes(r.type)) return malformed(`link ${i} of the record has type ${show(r.type)}, not one of ${RELATION_TYPES.join(', ')}`);
    if (!isPlainObject(r.target) || Object.keys(r.target).join(',') !== 'sha256' || typeof r.target.sha256 !== 'string' || !/^sha256:[0-9a-f]{64}$/.test(r.target.sha256)) return malformed(`link ${i} of the record has a target that is not \`{ sha256 }\`, "sha256:" and 64 hex characters, and nothing else`);
    const k = `${r.type} ${r.target.sha256}`;
    if (seen.has(k)) return malformed(`link ${i} of the record repeats \`${k}\``);
    seen.add(k);
  }
  // Links are a record's from contract 0.3.0 (the design session, 15 Nov): a record carrying any that
  // declares an earlier version, or none, fails, before anything of the bundle is read. An empty list
  // carries none, the same as no member.
  if (rel.length && !contractHasLinks(record)) {
    const v = record.contractVersion;
    const said = Object.prototype.hasOwnProperty.call(record, 'contractVersion') ? `declares contract version ${show(v)}` : 'declares no contract version';
    return { fail: ['relations_need_newer_contract', `the record carries ${rel.length} link(s) and ${said}: a record's links are the contract's from ${LINKS_FROM_CONTRACT}`] };
  }
  if (version !== '0.3') {
    if (rel.length) return { fail: ['relations_need_newer_format', `the record carries ${rel.length} link(s), and a format ${show(version)} bundle holds none: links are bundled in format 0.3`] };
    if (linkedFiles.length) return { fail: ['linked_unnamed', `\`${linkedFiles[0]}\` is carried, and a format ${show(version)} bundle carries no linked file`] };
    return { words: null };
  }
  // A 0.3 bundle holds a record with links, the one shape 0.3 has: a record with no `relations` member
  // is bundled in 0.2 (the design session's answer 3: a format number means one shape to every checker).
  if (!record || !carriesRelations(record)) return { fail: ['relations_absent', 'a format 0.3 bundle holds a record that carries links, and this record has no `relations`: a record without links is bundled in format 0.2'] };
  const carried = new Map();
  for (const p of linkedFiles) {
    const m = LINKED.exec(p);
    if (!m) return { fail: ['linked_unnamed', `\`${p}\` is under linked/ and not named by a SHA-256 alone`] };
    carried.set(m[1], p);
  }
  const named = new Set(rel.map((r) => r.target.sha256.slice(7)));
  for (const [hex, p] of carried) if (!named.has(hex)) return { fail: ['linked_unnamed', `\`${p}\` is carried, and no link of the record names it`] };
  // Why a target is not carried, as bundle.json states it (`notCarried`, format 0.3): the bundle
  // maker's statement, shown as such, never checked; a target not carried is never a pass of its link
  // (the design session, 14 Nov, item 5). Each entry names a link of the record whose target is not
  // carried, once, with one of the stated reasons.
  const stated = new Map();
  const nc = ctx.bundle.value ? ctx.bundle.value.notCarried : undefined;
  if (nc !== undefined) {
    const bad = (text) => ({ fail: ['not_carried_malformed', text] });
    if (!Array.isArray(nc)) return bad(`bundle.json's \`notCarried\` is ${show(nc)}, not a list`);
    for (const [i, e] of nc.entries()) {
      if (!isPlainObject(e) || Object.keys(e).sort().join(',') !== 'reason,target' || !isPlainObject(e.target) || Object.keys(e.target).join(',') !== 'sha256' || typeof e.target.sha256 !== 'string') return bad(`entry ${i} of bundle.json's \`notCarried\` is not \`{ target: { sha256 }, reason }\` and nothing else`);
      if (!Object.prototype.hasOwnProperty.call(NOT_CARRIED_REASONS, e.reason)) return bad(`entry ${i} of bundle.json's \`notCarried\` gives the reason ${show(e.reason)}, not one of ${Object.keys(NOT_CARRIED_REASONS).join(', ')}`);
      const hex = /^sha256:([0-9a-f]{64})$/.exec(e.target.sha256);
      if (!hex || !named.has(hex[1])) return bad(`entry ${i} of bundle.json's \`notCarried\` names ${show(e.target.sha256)}, which no link of the record names`);
      if (carried.has(hex[1])) return bad(`entry ${i} of bundle.json's \`notCarried\` says ${e.target.sha256} is not carried, and the bundle carries it`);
      if (stated.has(hex[1])) return bad(`entry ${i} of bundle.json's \`notCarried\` names ${e.target.sha256} again`);
      stated.set(hex[1], e.reason);
    }
  }
  let checked = 0;
  const notCarried = [];
  const links = [];
  for (const r of rel) {
    const hex = r.target.sha256.slice(7);
    const p = carried.get(hex);
    if (!p) {
      const reason = stated.has(hex) ? stated.get(hex) : null;
      notCarried.push(`${r.type} ${r.target.sha256}, ${reason ? `bundle.json states it is ${NOT_CARRIED_REASONS[reason]}, a statement not checked` : 'with no reason stated'}`);
      links.push({ type: r.type, target: { sha256: r.target.sha256 }, checked: false, statement: reason ? { by: 'bundle.json', checked: false, reason } : null });
      continue;
    }
    const got = sha256Hex(ctx.files.get(p));
    if (got !== hex) return { fail: ['relation_target_mismatch', `the record's ${r.type} link names ${r.target.sha256}, and \`${p}\` carries bytes whose SHA-256 is sha256:${got}`] };
    links.push({ type: r.type, target: { sha256: r.target.sha256 }, checked: true, statement: null });
    checked++;
  }
  const words = `the record's ${rel.length} link(s): ${checked} checked, the target carried under its fingerprint and its bytes hashing to it`;
  if (notCarried.length) return { notCarried: `${words}; ${notCarried.length} not checked, the target not carried: ${notCarried.join('; ')}`, links };
  return { words, links };
}

function checkReferences(ctx) {
  const bundle = ctx.bundle.value;
  const record = ctx.record.value;
  if (!bundle) return notChecked('inputs_unavailable', '`bundle.json` is not readable');
  const commit = getPath(bundle, 'provenance.code.commit');
  if (commit !== null && !(typeof commit === 'string' && /^[0-9a-f]{40}$/.test(commit))) {
    return fail('commit_malformed', `\`provenance.code.commit\` is ${show(commit)}, not 40 hex characters or null`);
  }
  if (ctx.profile && record) {
    // The record's own value, not only its normalized form (the outside
    // reader's code read, F-01): an absent or malformed commit fails here.
    if (typeof ctx.profile.commitProblem === 'function') {
      const problem = ctx.profile.commitProblem(record);
      if (problem) return fail('commit_malformed', problem);
    }
    const located = ctx.profile.locateCommit(record);
    if (located !== commit) return fail('commit_mismatch', `bundle.json names commit ${show(commit)}; the record carries ${show(located)}`);
  }
  const links = linksOf(ctx);
  if (links.fail) return fail(...links.fail);
  const linkDetail = links.links ? { links: links.links } : undefined;
  const repo = getPath(bundle, 'provenance.code.repository');
  const indexPath = getPath(ctx.custody.value, 'index.path');
  const refs = [];
  refs.push(commit ? `the code at commit ${commit}${repo ? ` of ${repo}` : ''}` : 'the code commit (null: a provenance gap the record carries)');
  if (indexPath) refs.push(`the day's index ${indexPath}`);
  if (links.words) refs.push(links.words);
  // A contract version this checker doesn't know is said, never passed (the design session, 15 Nov):
  // whatever it adds is not checked, so the check is not checked, before anything else not checked; a
  // failure above still fails it.
  const contract = contractOf(record);
  if (contract && contract.status === 'unknown') {
    const extra = links.notCarried ? [links.notCarried] : [];
    return notChecked('contract_unknown', `referenced, not carried: ${[...refs, ...extra].join('; ')}; the record declares a contract version this checker doesn't know (${contract.text.replace(/^Contract version /, '').replace(/: not one this checker knows$/, '')}; it knows ${KNOWN_CONTRACT_VERSIONS.join(' and ')}): whatever that version adds is not checked`, linkDetail);
  }
  // A link whose target the bundle doesn't carry is not checked, never passed (the design session, 14
  // Nov, item 5): the check is not checked, and says which, with what bundle.json states of each.
  if (links.notCarried) return notChecked('link_not_carried', `referenced, not carried: ${[...refs, links.notCarried].join('; ')}`, linkDetail);
  // Which commit the record itself carries is the profile's to read; a checker implementing only the
  // core leaves it, so the check is not checked, never passed.
  if (ctx.coreOnly && ctx.skipped && record) return notChecked('core_only', `referenced, not carried: ${refs.join('; ')}; not recomputed: this checker implements the core only (that the record carries the commit bundle.json names is the ${ctx.skipped.name} ${ctx.skipped.version} profile's to read)`, linkDetail);
  return pass(`referenced, not carried: ${refs.join('; ')}`, linkDetail);
}

function checkClaims(ctx) {
  const bundle = ctx.bundle.value;
  if (!bundle) return notChecked('inputs_unavailable', '`bundle.json` is not readable');
  const flags = bundle.assurance;
  if (!isPlainObject(flags)) return fail('assurance_flags_absent', 'bundle.json has no `assurance` flags: no object of them');
  const commitmentPassed = ctx.checks.find((c) => c.id === 'commitment')?.status === 'pass';
  const problems = [];
  const codes = [];
  const problem = (code, text) => { codes.push(code); problems.push(text); };
  for (const cap of CORE_CAPABILITIES) if (!(cap in flags)) problem('assurance_flags_malformed', `the bundle does not state \`${cap}\``);
  const profileCaps = ctx.profile ? ctx.profile.capabilities : ctx.coreOnly && ctx.skipped ? ctx.skipped.capabilities : [];
  for (const [cap, value] of Object.entries(flags)) {
    if (typeof value !== 'boolean') { problem('assurance_flags_malformed', `\`${cap}\` is ${show(value)}, not a boolean`); continue; }
    if (CORE_CAPABILITIES.includes(cap)) {
      if (value && cap === 'contentCommitment' && !commitmentPassed) problem('claim_unsupported', 'the bundle claims `contentCommitment` and the commitment check did not pass');
      else if (value && cap !== 'contentCommitment') problem('claim_unsupported', `the bundle claims \`${cap}\` and the verifier has no material for it`);
    } else if (!profileCaps.includes(cap)) {
      problem('claim_unsupported', `the bundle claims \`${cap}\`, which no verifier of this profile can establish`);
    }
  }
  if (problems.length) return fail(codes[0], problems[0], { problems });
  const stated = CORE_CAPABILITIES.map((c) => `${c} ${flags[c]}`).join(', ');
  return pass(`core capabilities consistent with the carried material: ${stated}${profileCaps.length ? `; ${profileCaps.join(', ')} left to the profile${ctx.profile ? '' : ', not run here: this checker implements the core only'}` : ''}`);
}

const CORE_CHECKS = [
  ['bundle-integrity', checkBundleIntegrity],
  ['record-bytes', checkRecordBytes],
  ['commitment', checkCommitment],
  ['identity', checkIdentity],
  ['key', checkKey],
  ['projection-consistency', checkProjectionConsistency],
  ['schema', checkSchema],
  ['references', checkReferences],
  ['claims', checkClaims],
];

function runCheck(ctx, id, fn) {
  let result;
  try {
    result = fn(ctx);
  } catch (e) {
    // A verifier bug is a failure of the check, never a pass.
    result = fail('check_threw', `the check threw: ${e.message}`);
  }
  ctx.checks.push({ id, ...result });
}

// ---- rendering --------------------------------------------------------------

// Each line not established carries its kind (notEstablishedKinds, the same
// order), so a reader such as the Readout can mark it without matching its
// words: `failed`, a check failed; `not-checked`, it could not be checked
// here (why a verdict is partial or unresolved); `limit`, a standing limit
// of every bundle, true of a perfect pass as well.
function render(ctx) {
  const status = (id) => ctx.checks.find((c) => c.id === id)?.status;
  const established = [];
  const notEstablished = [];
  const kinds = [];
  const not = (kind, text) => { notEstablished.push(text); kinds.push(kind); };
  if (status('commitment') === 'pass') established.push(`the record's bytes match the carried commitment ${ctx.line.value.sha256}`);
  else not(status('commitment') === 'fail' ? 'failed' : 'not-checked', 'that the record\'s bytes match the carried commitment');
  if (ctx.coreOnly && ctx.skipped) not('not-checked', `what the ${ctx.skipped.name} ${ctx.skipped.version} profile checks: this checker implements the core only`);
  // What a pass of a kind checked by the core alone establishes (the design session's answer 1): the
  // bytes, the seal, the identity, the schema, the links; and, below, what it doesn't.
  const byDesign = ctx.byDesign ? ctx.record.value.artifactType : null;
  if (byDesign && CORE_CHECK_IDS.every((id) => status(id) === 'pass')) established.push(`every check a ${byDesign} record is held to, the core's alone by its kind's design: the bundle's files as its manifest lists them; the record's bytes and the index line that seals them; its identity fields and its storage key; bundle.json as derived from them; its envelope and index line against its kind's own schemas; its links well formed, and each target carried the very bytes its link names`);
  // What the profile's own checks establish, in its own words (G25): the core names no kind's material.
  if (ctx.profile && typeof ctx.profile.render === 'function') {
    for (const [kind, text] of ctx.profile.render({ checks: ctx.checks, prepared: ctx.prepared || {} })) {
      if (kind === 'established') established.push(text); else not(kind, text);
    }
  }
  for (const text of [
    'who published the record: no publisher signature is carried',
    'when the record existed: no trusted timestamp is carried',
    'that the record and the index line were not rewritten together: no custody-integrity material is carried; both were kept by AEIIEA in one custody, and a match shows that they agree with each other',
    'an external witness to the record: none is carried',
    // Where a body names a file by its fingerprint (a locator, a capture's originals), that it names
    // one the record links to, directly or through a receipt it links to, reads two records' bodies: a
    // kind's profile's work, never the core's (the design session, 14 Nov, its follow-up 3b).
    ...(byDesign ? [`that every file the record's body names by its fingerprint (where in an original a value was read, the originals a capture kept) is one the record links to, directly or through a receipt it links to: that reads two records' bodies, a profile's work, and no profile reads a ${byDesign} record`] : []),
    byDesign
      ? `that anything the record says is true, about its source or anything else: a ${byDesign} record is checked by the core alone, by its kind's design, and no check reads what it says`
      : 'that the auditor was right, or that anything the record says is true',
  ]) not('limit', text);
  const evaluated = {
    contentCommitment: status('commitment') === 'pass',
    publisherSignature: false,
    trustedTimestamp: false,
    externalWitness: false,
    custodyIntegrity: false,
  };
  if (ctx.profile) for (const cap of ctx.profile.capabilities) evaluated[cap] = typeof ctx.profile.evaluate === 'function' ? ctx.profile.evaluate(cap, { checks: ctx.checks }) === true : false;
  return { established, notEstablished, notEstablishedKinds: kinds, evaluated };
}

// ---- the entry point --------------------------------------------------------

// verifyBundle(folder, { pinned? }) -> { verifier, bundle, verdict, profile,
//   declared, profileMissing, map, contract: { declared, status, text } | null,
//   checks: [{ id, status, code, reason, detail? }], established, notEstablished,
//   notEstablishedKinds, assurance: { declared, evaluated }, custody }
// `pinned` is a commit-to-snapshot map as resolve.js's parseMap returns it,
// handed to the record's profile (the debate kind's resolves its commit with
// it); by default the profile's own (none, on a working branch).
function verifyBundle(target, options = {}) {
  if (typeof target !== 'string' || target === '') return refusal('give me a folder');
  if (isUrl(target)) return refusal('offline only: give me a folder');
  let stat;
  try { stat = fs.statSync(target); } catch { return refusal(`no folder at ${target}`); }
  if (!stat.isDirectory()) return refusal(`${target} is not a folder; a bundle is a folder`);
  return verifyFiles(readTree(target), { name: path.basename(path.resolve(target)), pinned: options.pinned, coreOnly: options.coreOnly === true });
}

// verifyFiles(files, { name }) -> the same result for a bundle held in memory
// as Map<posix path, Buffer>, which is how the exporter checks what it
// built before handing it out. The folder form reads the folder and calls
// this; nothing else differs.
// `coreOnly`: run as a checker implementing only the core (the spec's Q1, G18; the design session,
// 9 Nov): the nine core checks, the kind's schemas from its registry row, and each check of the
// kind's profile reported not checked, code core_only, so the verdict is never pass.
function verifyFiles(files, { name = 'bundle', pinned, coreOnly = false } = {}) {
  if (!(files instanceof Map)) return refusal('give me a folder');
  const ctx = { folder: name, files, checks: [] };
  ctx.bundle = tryJson(files.get('bundle.json'));
  ctx.recordPaths = [...files.keys()].filter((p) => /^record\/[^/]+$/.test(p));
  ctx.recordPath = ctx.recordPaths.length === 1 ? ctx.recordPaths[0] : null;
  ctx.recordBytes = ctx.recordPath ? files.get(ctx.recordPath) : null;
  ctx.record = ctx.recordBytes ? tryJson(ctx.recordBytes) : { value: null, error: 'absent' };
  ctx.indexPaths = [...files.keys()].filter((p) => /^index\/[^/]+\.line\.jsonl$/.test(p));
  ctx.indexPath = ctx.indexPaths.length === 1 ? ctx.indexPaths[0] : null;
  if (ctx.indexPath) {
    try { ctx.line = { value: parseIndexLine(files.get(ctx.indexPath)), error: null }; } catch (e) { ctx.line = { value: null, error: e.message }; }
  } else ctx.line = { value: null, error: 'absent' };
  ctx.custody = tryJson(files.get('provenance/custody.json'));
  // The profile is selected from the record's own type, inside the sealed bytes; a checker
  // implementing only the core keeps it aside, unrun.
  const selected = ctx.record.value ? selectProfile(ctx.record.value.artifactType) : null;
  ctx.coreOnly = coreOnly === true;
  ctx.profile = ctx.coreOnly ? null : selected;
  ctx.skipped = ctx.coreOnly ? selected : null;
  ctx.kind = ctx.record.value ? kindOf(ctx.record.value.artifactType) : null;
  // A kind checked by the core alone, by its row's design (stop 4; the design session's answer 1, 14
  // Nov): no profile is missing, so none is reported missing; its own check says so, and passes. A row
  // naming a profile this checker doesn't hold is reported missing, as before.
  ctx.byDesign = Boolean(ctx.record.value && !selected && isCoreOnlyByDesign(ctx.record.value.artifactType));
  ctx.profileMissing = ctx.record.value && !selected && !ctx.byDesign
    ? `no verification profile is registered for artifactType ${show(ctx.record.value.artifactType)}; the nine core checks ran alone`
    : null;
  // What the profile reads of the bundle and resolves for its checks (the debate kind's: its carried
  // snapshot, and which instrument the record was made with, from its commit and the map;
  // HISTORICAL_INSTRUMENTS §3). The core keeps it and hands it on, never reading it.
  ctx.prepared = ctx.profile && typeof ctx.profile.prepare === 'function'
    ? ctx.profile.prepare({ files, record: ctx.record.value, pinned })
    : null;

  for (const [id, fn] of CORE_CHECKS) runCheck(ctx, id, fn);
  // A record whose type has no profile is never an unqualified pass: the
  // missing profile is a check of its own, not_checked (§4, §12.3).
  if (ctx.profileMissing) runCheck(ctx, 'profile', () => notChecked('profile_missing', ctx.profileMissing));
  if (ctx.byDesign) runCheck(ctx, 'profile', () => passAs('core_by_design', `a ${ctx.record.value.artifactType} record is checked by the core alone: its kind's row in the registry of record kinds names no profile, by design, so the nine checks above are every check its records are held to`));
  if (ctx.skipped) for (const id of ctx.skipped.checkIds) runCheck(ctx, id, () => notChecked('core_only', `not recomputed: this checker implements the core only (the ${ctx.skipped.name} ${ctx.skipped.version} profile's \`${id}\` check)`));
  if (ctx.profile) {
    const profileCtx = {
      ...(ctx.prepared || {}), record: ctx.record.value, line: ctx.line.value, bundle: ctx.bundle.value, custody: ctx.custody.value, checks: ctx.checks,
    };
    for (const check of ctx.profile.checks) runCheck(profileCtx, check.id, check.run);
  }

  const { established, notEstablished, notEstablishedKinds, evaluated } = render(ctx);
  return {
    verifier: { ...VERIFIER },
    bundle: name,
    verdict: verdictOf(ctx.checks),
    profile: ctx.profile ? { name: ctx.profile.name, version: ctx.profile.version } : null,
    // What bundle.json declares, reported beside what was used (§12.4).
    declared: ctx.bundle.value ? {
      bundleVersion: ctx.bundle.value.bundleVersion ?? null,
      profile: getPath(ctx.bundle.value, 'verification.profile'),
      profileVersion: getPath(ctx.bundle.value, 'verification.profileVersion'),
    } : null,
    // The record's history, as far as this verifier states it (F-28 step 1a): beside the verdict,
    // never changing it.
    history: historyOf(ctx),
    profileMissing: ctx.profileMissing,
    // Which commit-to-snapshot map the profile resolved with (F-02); null when no profile used one.
    map: ctx.prepared && ctx.prepared.mapUsed ? ctx.prepared.mapUsed : null,
    // The written contract's version the record names (G4): reported, never inferred, no verdict on it.
    contract: contractOf(ctx.record.value),
    checks: ctx.checks,
    established,
    notEstablished,
    notEstablishedKinds,
    assurance: { declared: ctx.bundle.value ? ctx.bundle.value.assurance ?? null : null, evaluated },
    custody: ctx.custody.value,
    ...(ctx.coreOnly ? { coreOnly: true, profileNotRun: ctx.skipped ? { name: ctx.skipped.name, version: ctx.skipped.version } : null } : {}),
  };
}

module.exports = { VERIFIER, HISTORY_NOT_ESTABLISHED, HISTORY_REFUSED, CORE_CHECK_IDS, CORE_CAPABILITIES, KNOWN_BUNDLE_VERSIONS, KNOWN_CONTRACT_VERSIONS, LINKS_FROM_CONTRACT, contractHasLinks, contractOf, verifyBundle, verifyFiles, verdictOf, readTree };
