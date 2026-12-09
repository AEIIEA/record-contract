#!/usr/bin/env node
'use strict';
// The package for the two outside checkers (stop 5b, unit 3; the design session's answers 4 and 6 and the
// four additions, 21 Nov): what the contract's §8.1 says to hand over, kept at its paths, and what makes the
// run easy. That is the contract's text at a named commit of the spec's branch, `assurance/fixtures/` and
// `shared/assurance/schemas/published/`, as tracked here; the witness policy the vectors were checked under
// (a copy beside this file); the licences; every case of
// §8.3 with its newest expected result; and a runner. It is packed as one .tar.gz whose bytes depend only on
// the files: names sorted, one fixed time, no owner. So `--check` can make it again and compare.
//
//   node assurance/outside-checkers/build.js           write aeiiea-conformance-0.3.0.tar.gz and its .sha256
//   node assurance/outside-checkers/build.js --check   exit 1 unless the committed package is what the tree makes now
//   node assurance/outside-checkers/build.js --list    print the package's files
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawnSync } = require('node:child_process');
const { isDeepStrictEqual } = require('node:util');

const ROOT = path.resolve(__dirname, '..', '..');
const HERE = __dirname;
const NAME = 'aeiiea-conformance-0.3.0';
const OUT = path.join(HERE, `${NAME}.tar.gz`);
// The contract's text, as the spec's branch held it at this commit (fetched 21 Nov; the copy beside this
// file is held to the digest).
const SPEC = Object.freeze({ branch: 'claude/spec-v0-1', commit: '556b18edfd8aa25e370a45b8a38214e94dcf2ec1', path: 'assurance/CONTRACT_SPEC_V0_3.md', sha256: '5c87fa47419d4b60df9257fecb63350d973788725dedc5398d3dc36301f6cc88' });
// The witness policy the witness vectors were checked under, as the lab's policy file was from stop 5a's
// witness records (bea5bca4) to stop 5b's (3c58d07e), the candidate 6cc72e53 among them; the copy beside
// this file is held to the digest, and goes into the package at the lab's path. Every sitting adds its
// closing's decision to the lab's file (the only file the package is made from that a sitting writes), so
// the package is made from the copy, and the lab's file is held to it (policyDrift): a closing timestamp
// run added never moves the package; anything else changed, the pinned root and the accepted OID among
// them, stops the build and so fails --check. (Found red by GitHub's run 2096, on stop 5b's witness
// commits, 23 Nov, when the package read the lab's file.)
const POLICY = Object.freeze({ path: 'assurance/witness/policy/digicert.json', copy: 'policy/digicert.json', sha256: '1705808b6afa079e57541c18273ecbc5249fdba369a5d3cb9a215365594e2186' });

// What differs between the policy the package carries (was) and the lab's (now), as sentences; none when
// the lab's is the same in every field (trustAnchors, acceptedPolicies, acceptedAlgorithms and the rest),
// its first decisions the package's, unchanged and in order, and every decision after them a closing
// timestamp run, dated from the package's last decision on. The checker checks a decision's shape and
// copies it into a receipt; it never judges a token by one, so one added moves no witness case.
function policyDrift(was, now) {
  const out = [];
  const { decisions: before, ...wasRest } = was || {};
  const { decisions: after, ...nowRest } = now || {};
  for (const k of [...new Set([...Object.keys(wasRest), ...Object.keys(nowRest)])].sort()) if (!isDeepStrictEqual(wasRest[k], nowRest[k])) out.push(`${k} changed`);
  if (!Array.isArray(before) || !before.length || !Array.isArray(after)) return [...out, 'decisions not a list'];
  before.forEach((d, i) => { if (!isDeepStrictEqual(d, after[i])) out.push(`decision ${i + 1} (${d.date}, ${d.decision}) changed or gone`); });
  const last = before[before.length - 1].date;
  for (const d of after.slice(before.length)) {
    if (!d || d.decision !== 'closing timestamp run') out.push(`a decision of another kind added: ${d && d.date}, ${d && d.decision}`);
    else if (typeof d.date !== 'string' || !(d.date >= last)) out.push(`a closing timestamp run dated before the package's last decision: ${d.date}`);
  }
  return out;
}
const MTIME = Date.UTC(2026, 10, 21) / 1000; // every entry's time: 21 Nov 2026, 00:00 UTC
const DURHAM = 'b87471c4abee2acf437f7d7bd20c45eb19dfa6ad5ad5ef906eaffc33e20f9157';
const NO_MAP_NOTE = 'no map at all: a checker with no commit-to-snapshot map (§8.3 step 3)';

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const read = (rel) => fs.readFileSync(path.join(ROOT, rel));
const readJson = (rel) => JSON.parse(read(rel).toString('utf8'));
const tracked = (...paths) => spawnSync('git', ['ls-files', '-z', '--', ...paths], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }).stdout.split('\0').filter(Boolean);

// Every case §8.3 asks for, steps 3 to 7, each at the newest result the vectors hold it to (§8.2,
// "Supersession"), as shared/assurance/test/conformance-vectors.test.js holds the lab's checker.
function casesOf() {
  const V = readJson('assurance/fixtures/conformance-v0.1/vectors.json');
  const S = readJson('assurance/fixtures/conformance-sitting/vectors.json');
  const SUP = new Map(S.bundles.filter((s) => s.supersedes).map((s) => [s.supersedes, s]));
  const cases = [];
  const bundle = (folder, v, expected, map, extra) => cases.push({ id: map ? v.id : `${v.id}#no-map`, vector: v.id, folder, kind: 'bundle', inputs: v.archive ? { archive: v.archive, map: map || null } : { bundle: v.path, map: map || null }, expected, ...(map ? {} : { note: NO_MAP_NOTE }), ...extra });
  for (const v of V.bundles) {
    const by = SUP.get(v.id);
    const extra = by ? { supersededBy: by.id } : {};
    bundle('conformance-v0.1', v, by ? by.expected : v.expected, v.map, extra);
    const without = by ? by.expectedWithoutMap : v.expectedWithoutMap;
    if (without) bundle('conformance-v0.1', v, without, null, extra);
  }
  for (const v of S.bundles) {
    const by = SUP.get(v.id);
    bundle('conformance-sitting', v, by ? by.supersededNow.expected : v.expected, v.map, by ? { supersededBy: by.id } : {});
    if (v.expectedWithoutMap) bundle('conformance-sitting', v, v.expectedWithoutMap, null, {});
  }
  const REFUSED = { verdict: 'refused', checks: [] };
  cases.push({ id: 'r01-a-url', vector: 'r01-a-url', folder: null, kind: 'refusal', inputs: { target: 'https://example.org/aeiiea-bundle-not-here' }, expected: REFUSED, note: '§8.3 step 4: a URL is refused before anything is read' });
  cases.push({ id: 'r02-a-file-not-a-folder', vector: 'r02-a-file-not-a-folder', folder: null, kind: 'refusal', inputs: { target: 'assurance/fixtures/conformance-v0.1/vectors.json' }, expected: REFUSED, note: '§8.3 step 4: a path to a file is refused before anything is read' });
  for (const [folder, list] of [['conformance-v0.1', V.coverage], ['conformance-sitting', S.coverage]]) for (const v of list) cases.push({ id: v.id, vector: v.id, folder, kind: 'coverage', inputs: v.inputs, ...(v.absent ? { absent: v.absent } : {}), expected: v.expected });
  for (const [folder, list] of [['conformance-v0.1', V.witness], ['conformance-sitting', S.witness || []]]) for (const v of list) cases.push({ id: v.id, vector: v.id, folder, kind: 'witness', inputs: { ...v.inputs, attime: v.attime, policy: 'assurance/witness/policy/digicert.json' }, expected: v.expected, note: v.what });
  for (const v of V.filenames) cases.push({ id: v.id, vector: v.id, folder: 'conformance-v0.1', kind: 'filename', inputs: v.inputs, expected: v.expected });
  const ids = new Set();
  for (const c of cases) { if (ids.has(c.id)) throw new Error(`a case named twice: ${c.id}`); ids.add(c.id); }
  return cases;
}

// The files not the lab's (NOT-OURS.md), found in the tree by what they are, never listed by hand.
function notOurs(files) {
  const list = (paths) => paths.map((p) => `- \`${p}\``).join('\n');
  const digicert = files.filter((f) => /\.tsr$/.test(f.path));
  const tgz = files.filter((f) => /\.tar\.gz$/.test(f.path) && f.path.startsWith('assurance/fixtures/'));
  const inside = [];
  for (const t of tgz) for (const name of untarNames(zlib.gunzipSync(t.bytes))) if (/\/trust\/digicert\/[^/]+\.pem$|\.tsr$/.test(name)) inside.push(`${t.path}, inside it: ${name}`);
  const durham = files.filter((f) => f.path.endsWith(`/${DURHAM}`)).map((f) => f.path);
  const quoting = files.filter((f) => /\/record\/[^/]+$/.test(f.path) && f.bytes.toString('utf8').includes('one and one half miles')).map((f) => f.path);
  const records = files.filter((f) => /(^|\/)symposium-[^/]+\.json$/.test(f.path) && (/\/record\//.test(f.path) || /^assurance\/fixtures\/(historical|proving-ground)\/[^/]+$/.test(f.path))).map((f) => f.path);
  return {
    DIGICERT: `Timestamp responses DigiCert issued to the lab, and the certificates it publishes:\n\n${list([...digicert.map((f) => f.path), ...inside])}`,
    DURHAM: `${list(durham)}\n\nThe statute's words are quoted in these records of the lab's, the Durham reading:\n\n${list(quoting)}`,
    RECORDS: `Every file named as a debate record is named \`symposium-….json\`, under \`record/\` in a bundle, or loose under \`historical/\` and \`proving-ground/\`. Some negative vectors replace a record's bytes; their files are listed all the same. Their words are not the lab's to license either, wherever another file repeats them.\n\n${list(records)}`,
    counts: { digicert: digicert.length + inside.length, durham: durham.length, quoting: quoting.length, records: records.length },
  };
}

// A tar's file names, PAX paths included.
function untarNames(tar) {
  const names = []; let pax = null;
  for (let o = 0; o + 512 <= tar.length;) {
    const h = tar.subarray(o, o + 512);
    if (h.every((b) => b === 0)) break;
    const field = (s, n) => h.subarray(s, s + n).toString('utf8').replace(/\0.*$/s, '');
    const size = parseInt(field(124, 12).trim() || '0', 8); const type = field(156, 1);
    const body = tar.subarray(o + 512, o + 512 + size);
    if (type === 'x') { const m = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8')); pax = m ? m[1] : null; }
    else { if (type === '0' || type === '') names.push(pax || ((field(345, 155) ? `${field(345, 155)}/` : '') + field(0, 100))); pax = null; }
    o += 512 + Math.ceil(size / 512) * 512;
  }
  return names;
}

// A deterministic tar: ustar headers, a PAX header before any path ustar can't hold, every entry at MTIME,
// owned by 0, files 0644 and folders 0755, then two empty blocks.
function header(name, size, type) {
  const h = Buffer.alloc(512, 0);
  const put = (s, n, str) => h.write(str, s, Math.min(n, Buffer.byteLength(str)), 'utf8');
  const octal = (s, n, v) => put(s, n, `${v.toString(8).padStart(n - 1, '0')}\0`);
  const bytes = Buffer.from(name, 'utf8');
  let base = name; let prefix = '';
  if (bytes.length > 100) {
    for (let i = name.indexOf('/'); i !== -1; i = name.indexOf('/', i + 1)) {
      if (Buffer.byteLength(name.slice(0, i)) <= 155 && Buffer.byteLength(name.slice(i + 1)) <= 100) { prefix = name.slice(0, i); base = name.slice(i + 1); break; }
    }
    if (!prefix) throw new Error(`no ustar split for ${name}`);
  }
  put(0, 100, base); octal(100, 8, type === '5' ? 0o755 : 0o644); octal(108, 8, 0); octal(116, 8, 0);
  octal(124, 12, size); octal(136, 12, MTIME); h.fill(0x20, 148, 156); put(156, 1, type);
  put(257, 6, 'ustar\0'); put(263, 2, '00'); put(345, 155, prefix);
  let sum = 0; for (const b of h) sum += b;
  put(148, 8, `${sum.toString(8).padStart(6, '0')}\0 `);
  return h;
}
const needsPax = (name) => !/^[\x20-\x7e]*$/.test(name) || (Buffer.byteLength(name) > 100 && ![...name].some((ch, i) => ch === '/' && Buffer.byteLength(name.slice(0, i)) <= 155 && Buffer.byteLength(name.slice(i + 1)) <= 100));
function paxRecord(key, value) {
  const body = ` ${key}=${value}\n`;
  let n = Buffer.byteLength(body) + 1;
  while (String(n).length + Buffer.byteLength(body) !== n) n = String(n).length + Buffer.byteLength(body);
  return Buffer.from(`${n}${body}`, 'utf8');
}
const pad = (b) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512, 0)]);
function tarOf(entries) {
  const out = []; const dirs = new Set();
  const entry = (name, bytes, type) => {
    if (needsPax(name)) {
      const rec = paxRecord('path', name);
      out.push(header(`PaxHeaders/${sha(Buffer.from(name)).slice(0, 32)}`, rec.length, 'x'), pad(rec));
      name = `${type === '5' ? 'dir' : 'file'}-${sha(Buffer.from(name)).slice(0, 32)}`;
    }
    out.push(header(name, bytes ? bytes.length : 0, type));
    if (bytes) out.push(pad(bytes));
  };
  for (const { path: p, bytes } of entries) {
    const parts = p.split('/');
    for (let i = 1; i < parts.length; i++) {
      const d = `${parts.slice(0, i).join('/')}/`;
      if (!dirs.has(d)) { dirs.add(d); entry(d, null, '5'); }
    }
    entry(p, bytes, '0');
  }
  out.push(Buffer.alloc(1024, 0));
  return Buffer.concat(out);
}

// The package's files, in order, each { path, bytes }, under the package's own folder.
function build() {
  const spec = fs.readFileSync(path.join(HERE, 'spec', 'CONTRACT_SPEC_V0_3.md'));
  if (sha(spec) !== SPEC.sha256) throw new Error('the spec copy is not the text at the commit named: nothing built');
  const policy = fs.readFileSync(path.join(HERE, POLICY.copy));
  if (sha(policy) !== POLICY.sha256) throw new Error('the witness policy\'s copy is not the policy the vectors were checked under: nothing built');
  const drift = policyDrift(JSON.parse(policy.toString('utf8')), readJson(POLICY.path));
  if (drift.length) throw new Error(`the lab's witness policy is no longer the one the package carries (${drift.join('; ')}): nothing built; a new package, with a new copy, for its next handover`);
  const tree = [...tracked('assurance/fixtures', 'shared/assurance/schemas/published').map((p) => ({ path: p, bytes: read(p) })), { path: POLICY.path, bytes: policy }];
  const T = (f) => fs.readFileSync(path.join(HERE, 'template', f));
  const L = (f) => read(`assurance/licences/${f}`);
  const no = notOurs(tree);
  const fill = (text) => text.replace(/\{\{(DIGICERT|DURHAM|RECORDS)\}\}/g, (_, k) => no[k]);
  const cases = casesOf();
  const lic = { 'CC-BY-4.0.txt': L('CC-BY-4.0.txt'), 'CC0-1.0.txt': L('CC0-1.0.txt'), 'Apache-2.0.txt': L('Apache-2.0.txt') };
  const sources = {
    package: NAME,
    contract: '0.3.0',
    spec: SPEC,
    licences: Object.fromEntries(Object.entries(lic).map(([f, b]) => [f, { sha256: sha(b), from: { 'CC-BY-4.0.txt': 'https://creativecommons.org/licenses/by/4.0/legalcode.txt', 'CC0-1.0.txt': 'https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt', 'Apache-2.0.txt': 'https://www.apache.org/licenses/LICENSE-2.0.txt' }[f] }])),
    folders: Object.fromEntries(['assurance/fixtures/', 'shared/assurance/schemas/published/'].map((d) => [d, { files: tree.filter((f) => f.path.startsWith(d)).length }])),
    cases: Object.fromEntries(['bundle', 'refusal', 'coverage', 'witness', 'filename'].map((k) => [k, cases.filter((c) => c.kind === k).length])),
    notOurs: no.counts,
    made: 'by assurance/outside-checkers/build.js in the lab\'s repository, from its tracked files; the handover names the commit',
  };
  const files = [
    ...tree,
    { path: SPEC.path, bytes: spec },
    { path: 'README.md', bytes: T('README.md') },
    { path: 'INTERFACE.md', bytes: T('INTERFACE.md') },
    { path: 'NOT-OURS.md', bytes: Buffer.from(fill(T('NOT-OURS.md').toString('utf8')), 'utf8') },
    { path: 'LICENSES/README.md', bytes: T('LICENSES-README.md') },
    ...Object.entries(lic).map(([f, b]) => ({ path: `LICENSES/${f}`, bytes: b })),
    { path: 'runner/run.py', bytes: T('runner/run.py') },
    { path: 'cases.json', bytes: Buffer.from(`${JSON.stringify({ package: NAME, contract: '0.3.0', agreement: 'README.md, "What agreement is"; INTERFACE.md for each kind', cases }, null, 2)}\n`, 'utf8') },
    { path: 'SOURCES.json', bytes: Buffer.from(`${JSON.stringify(sources, null, 2)}\n`, 'utf8') },
  ].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (let i = 1; i < files.length; i++) if (files[i].path === files[i - 1].path) throw new Error(`a path twice: ${files[i].path}`);
  const manifest = Buffer.from(files.map((f) => `${sha(f.bytes)}  ${f.path}\n`).join(''), 'utf8');
  const all = [...files, { path: 'MANIFEST.sha256', bytes: manifest }].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return { files: all.map((f) => ({ path: `${NAME}/${f.path}`, bytes: f.bytes })), sources };
}

function main() {
  const { files, sources } = build();
  const tar = tarOf(files);
  if (process.argv.includes('--list')) { for (const f of files) console.log(`${sha(f.bytes)}  ${f.path}`); return; }
  if (process.argv.includes('--check')) {
    if (!fs.existsSync(OUT)) { console.log(`${path.basename(OUT)}: not made yet`); process.exitCode = 1; return; }
    const kept = fs.readFileSync(OUT);
    const same = zlib.gunzipSync(kept).equals(tar);
    const sumOk = fs.readFileSync(`${OUT}.sha256`, 'utf8') === `${sha(kept)}  ${path.basename(OUT)}\n`;
    console.log(`${path.basename(OUT)}: ${same ? 'the tree makes the same tar' : 'the tree makes another tar: build it again'}; its .sha256 ${sumOk ? 'holds' : 'does not hold'}`);
    if (!same || !sumOk) process.exitCode = 1;
    return;
  }
  const gz = zlib.gzipSync(tar, { level: 9 });
  fs.writeFileSync(OUT, gz);
  fs.writeFileSync(`${OUT}.sha256`, `${sha(gz)}  ${path.basename(OUT)}\n`);
  console.log(`${path.basename(OUT)}: ${files.length} files, ${tar.length} bytes as tar, ${gz.length} gzipped, sha256:${sha(gz)}; cases ${JSON.stringify(sources.cases)}; not ours ${JSON.stringify(sources.notOurs)}`);
}

if (require.main === module) main();

module.exports = { NAME, OUT, SPEC, POLICY, build, casesOf, policyDrift, tarOf, untarNames };
