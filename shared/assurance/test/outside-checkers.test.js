'use strict';
// The package for the two outside checkers (stop 5b, unit 3; the design session's answers 4 and 6 and the
// four additions, 21 Nov). These hold it to what it promises, as it leaves:
// - it is what the tree makes now, byte for byte;
// - it is held to what it was built from: a sitting's decision entry in the lab's witness policy never
//   moves it; the policy's pinned root or accepted OID, a vector or the spec changed still fires the check;
// - unpacked into an empty folder, it holds exactly its manifest, every checksum list in it holds, and
//   every path a case names is in it;
// - it names no bucket, no account, no key and nothing personal, but the contract's licensor in the text's
//   own §10, and the repository's address in the vectors' custody facts;
// - its runner, run from the unpacked folder with no network, asks the lab's own checker every case and
//   finds each one agreeing; and a checker that reads one rule otherwise is caught, check by check;
// - every file in it that is not the lab's is listed in NOT-OURS.md, and no other.
const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const HERE = path.join(ROOT, 'assurance', 'outside-checkers');
const { NAME, OUT, SPEC, POLICY, build, policyDrift, tarOf } = require(path.join(HERE, 'build.js'));
const zlib = require('node:zlib');
const ADAPTER = path.join(HERE, 'reference-adapter.js');
const reference = require('../witness/reference');
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const walk = (d, rel = '') => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name), `${rel}${e.name}/`) : [`${rel}${e.name}`]));
const PYTHON = spawnSync('python3', ['--version']).status === 0;
const OFFLINE = { ...process.env, HTTPS_PROXY: 'http://127.0.0.1:9', HTTP_PROXY: 'http://127.0.0.1:9', https_proxy: 'http://127.0.0.1:9', http_proxy: 'http://127.0.0.1:9', NO_PROXY: '', no_proxy: '' };

describe('the package for the two outside checkers (stop 5b, unit 3)', () => {
  let tmp; let pkg;
  before(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'outside-checkers-'));
    const r = spawnSync('tar', ['-xzf', OUT, '-C', tmp], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    pkg = path.join(tmp, NAME);
  });
  after(() => { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); });

  it('is what the tree makes now, byte for byte, and its .sha256 holds (build.js --check)', () => {
    const r = spawnSync(process.execPath, [path.join(HERE, 'build.js'), '--check'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    assert.match(r.stdout, /the tree makes the same tar; its \.sha256 holds/);
  });

  // Held to what it was built from (the design session, 23 Nov, design branch 9a02a090, after GitHub's run
  // 2096 on stop 5b's witness commits: the package read the lab's policy file, and the sitting added its
  // decision to it). Of the files the package is made from, the policy is the only one a sitting writes
  // (every sitting's commits, stop 1 to 5b, and the sitting tools' writes, read 23 Nov). So the package
  // carries the policy its witness vectors were checked under, a copy beside build.js held to its digest,
  // and build.js holds the lab's file to it. Both ways, through build.js itself, the lab's files read as
  // given: a closing timestamp run added never moves the package; the pinned root, the accepted OID, a
  // vector or the spec's copy changed still fires the check.
  const kept = () => zlib.gunzipSync(fs.readFileSync(OUT));
  const readAs = (given, fn) => {
    const real = fs.readFileSync;
    fs.readFileSync = function readFileSync(p, ...rest) { const k = path.relative(ROOT, String(p)); return Object.hasOwn(given, k) ? given[k](real.call(fs, p, ...rest)) : real.call(fs, p, ...rest); };
    try { return fn(); } finally { fs.readFileSync = real; }
  };
  const policyWith = (change) => (bytes) => { const j = JSON.parse(bytes.toString('utf8')); change(j); return Buffer.from(`${JSON.stringify(j, null, 2)}\n`, 'utf8'); };
  const later = { date: '2027-01-15', decision: 'closing timestamp run', subject: 'request sha256:00 over the archive snapshot sha256:00 (1 day file); a planted later sitting', basis: 'planted' };

  it('carries the witness policy its vectors were checked under, at the lab\'s path, and the lab\'s policy holds to it today', () => {
    const copy = fs.readFileSync(path.join(HERE, POLICY.copy));
    assert.equal(sha(copy), POLICY.sha256);
    assert.ok(fs.readFileSync(path.join(pkg, POLICY.path)).equals(copy), 'the package holds the copy, at the lab\'s path');
    assert.deepEqual(policyDrift(JSON.parse(copy.toString('utf8')), JSON.parse(fs.readFileSync(path.join(ROOT, POLICY.path), 'utf8'))), []);
  });

  it('a sitting\'s decision entry never moves it: with another closing timestamp run in the lab\'s policy, build.js makes the same tar', () => {
    const tar = readAs({ [POLICY.path]: policyWith((j) => j.decisions.push(later)) }, () => tarOf(build().files));
    assert.ok(tar.equals(kept()));
  });

  it('the policy\'s pinned root, its accepted OID, a vector or the spec\'s copy changed: the check still fires', () => {
    const anchor = policyWith((j) => { j.trustAnchors[0].fingerprint = `sha256:${'0'.repeat(64)}`; });
    assert.throws(() => readAs({ [POLICY.path]: anchor }, () => build()), /no longer the one the package carries \(trustAnchors changed\)/);
    const oid = policyWith((j) => { j.acceptedPolicies = ['2.16.840.1.114412.7.2']; });
    assert.throws(() => readAs({ [POLICY.path]: oid }, () => build()), /no longer the one the package carries \(acceptedPolicies changed\)/);
    const vector = build().files.map((f) => f.path.slice(NAME.length + 1)).find((p) => p.startsWith('assurance/fixtures/conformance-sitting/') && p.endsWith('.json'));
    assert.ok(vector);
    const tar = readAs({ [vector]: (b) => Buffer.concat([b, Buffer.from(' ')]) }, () => tarOf(build().files));
    assert.ok(!tar.equals(kept()), `a vector changed (${vector}), the tree makes another tar`);
    const spec = path.relative(ROOT, path.join(HERE, 'spec', 'CONTRACT_SPEC_V0_3.md'));
    assert.throws(() => readAs({ [spec]: (b) => Buffer.concat([b, Buffer.from('\n')]) }, () => build()), /the spec copy is not the text at the commit named/);
    assert.throws(() => readAs({ [path.relative(ROOT, path.join(HERE, POLICY.copy))]: anchor }, () => build()), /the witness policy's copy is not the policy the vectors were checked under/);
  });

  it('the lab\'s policy held to the package\'s: what moves it and what doesn\'t', () => {
    const was = JSON.parse(fs.readFileSync(path.join(HERE, POLICY.copy), 'utf8'));
    const now = (change) => { const j = structuredClone(was); change(j); return j; };
    assert.deepEqual(policyDrift(was, was), []);
    assert.deepEqual(policyDrift(was, now((j) => j.decisions.push(later, { ...later, date: '2027-02-01' }))), []);
    assert.deepEqual(policyDrift(was, now((j) => { j.acceptedAlgorithms.digest.push('sha384'); })), ['acceptedAlgorithms changed']);
    assert.deepEqual(policyDrift(was, now((j) => { j.notes += ' '; })), ['notes changed']);
    assert.deepEqual(policyDrift(was, now((j) => { j.decisions[0].basis += ' '; })), [`decision 1 (${was.decisions[0].date}, ${was.decisions[0].decision}) changed or gone`]);
    assert.match(policyDrift(was, now((j) => { j.decisions.pop(); })).join(), /changed or gone/);
    assert.deepEqual(policyDrift(was, now((j) => j.decisions.push({ ...later, decision: 'trust anchor pinned' }))), ['a decision of another kind added: 2027-01-15, trust anchor pinned']);
    assert.deepEqual(policyDrift(was, now((j) => j.decisions.push({ ...later, date: '2026-01-01' }))), ['a closing timestamp run dated before the package\'s last decision: 2026-01-01']);
  });

  // Frozen while outside checkers run it (the design session, 22 Nov, design branch 8d93d551): nothing that
  // goes into the package changes until their reports are back. The check above holds the package to the
  // tree; this one holds the tree to the package as handed over, so a changed vector, fixture, schema or
  // spec copy fails the gate, even rebuilt. Between handovers (HANDED_OVER null) the round's one set of
  // changes is made and the package built again; at the next handover the pin closes on the new package.
  // The first handover, 22 Nov: 4a15b285…, from the spec at ad5299b7. Its reports all back the same day, the
  // round opened (design branch 20d6db83, 53). The second, 22 Nov: the package of that round's one set of
  // changes, from the spec at 5a4d32cf (f8491479 with the design session's correction of relations: null,
  // design branch c7dbbb09; a package built from f8491479 was never handed over), for all five outside
  // checkers to run again from their sources: 49e2e9d1…, all agreeing on its 231 cases (design branch
  // 1a7295b4, 53). The third, 22 Nov: the same vectors and code, with the spec's second round of words
  // (556b18ed) and INTERFACE.md's two sentences, for the design session to run the checkers it holds on.
  const HANDED_OVER = Object.freeze({ sha256: 'd2149e577e64d17506ef4eee898397b9af62b2a3beb47b529cd4303e01de7194', spec: '556b18edfd8aa25e370a45b8a38214e94dcf2ec1', by: 'design branch 1a7295b4: the checkers it holds run on it' });
  it('is the package as handed to the outside checkers, frozen until they report', { skip: HANDED_OVER ? false : 'between handovers: stop 5b\'s one round after the outside read is open (design branch 20d6db83); the pin closes on the package built from the spec\'s next commit' }, () => {
    assert.equal(sha(fs.readFileSync(OUT)), HANDED_OVER.sha256, `the package moved while outside checkers run it: put the change back, or wait for their reports (${HANDED_OVER.by})`);
    assert.equal(fs.readFileSync(`${OUT}.sha256`, 'utf8'), `${HANDED_OVER.sha256}  ${path.basename(OUT)}\n`);
    assert.equal(SPEC.commit, HANDED_OVER.spec);
  });

  it('unpacked into an empty folder by tar, it holds exactly the files its manifest names, each with its digest', () => {
    assert.deepEqual(fs.readdirSync(tmp), [NAME], 'one folder, the package\'s');
    const lines = fs.readFileSync(path.join(pkg, 'MANIFEST.sha256'), 'utf8').split('\n').filter(Boolean);
    const listed = lines.map((l) => { const m = /^([0-9a-f]{64}) {2}(.+)$/.exec(l); assert.ok(m, l); assert.equal(sha(fs.readFileSync(path.join(pkg, m[2]))), m[1], m[2]); return m[2]; });
    assert.deepEqual(walk(pkg).filter((f) => f !== 'MANIFEST.sha256').sort(), [...listed].sort(), 'nothing missing, nothing more');
    assert.ok(listed.length > 1400, `${listed.length} files`);
  });

  it('holds what §8.1 says to hand over, at its paths, and the vectors\' own checksum lists hold there', () => {
    for (const p of ['assurance/fixtures/conformance-v0.1/vectors.json', 'assurance/fixtures/conformance-sitting/vectors.json', 'assurance/fixtures/durham/README.md', 'assurance/fixtures/durham/.gitattributes', 'assurance/fixtures/historical/commits-excerpt.json', 'shared/assurance/schemas/published', SPEC.path]) assert.ok(fs.existsSync(path.join(pkg, p)), p);
    for (const [dir, list] of [['assurance/fixtures/conformance-v0.1', 'checksums.sha256'], ['assurance/fixtures/conformance-v0.1', 'checksums-fixtures.sha256'], ['assurance/fixtures/conformance-sitting', 'checksums.sha256']]) {
      const r = spawnSync('sha256sum', ['-c', '--quiet', list], { cwd: path.join(pkg, dir), encoding: 'utf8' });
      assert.equal(r.status, 0, `${dir}/${list}: ${r.stdout}${r.stderr}`);
    }
    assert.equal(sha(fs.readFileSync(path.join(pkg, SPEC.path))), SPEC.sha256, 'the text at the commit named');
    const sources = JSON.parse(fs.readFileSync(path.join(pkg, 'SOURCES.json'), 'utf8'));
    assert.deepEqual(sources.spec, SPEC);
    for (const [f, s] of Object.entries(sources.licences)) assert.equal(sha(fs.readFileSync(path.join(pkg, 'LICENSES', f))), s.sha256, f);
  });

  it('every path a case names is in the package, and every case §8.3 asks for is there: each bundle with its map and, where a vector gives one, without; two refusals; every coverage, witness and filename vector', () => {
    const { cases } = JSON.parse(fs.readFileSync(path.join(pkg, 'cases.json'), 'utf8'));
    const V = JSON.parse(fs.readFileSync(path.join(ROOT, 'assurance/fixtures/conformance-v0.1/vectors.json'), 'utf8'));
    const S = JSON.parse(fs.readFileSync(path.join(ROOT, 'assurance/fixtures/conformance-sitting/vectors.json'), 'utf8'));
    const count = (k) => cases.filter((c) => c.kind === k).length;
    const noMap = V.bundles.filter((b) => b.expectedWithoutMap).length + S.bundles.filter((b) => b.expectedWithoutMap).length;
    assert.deepEqual([count('bundle'), count('refusal'), count('coverage'), count('witness'), count('filename')], [V.bundles.length + S.bundles.length + noMap, 2, V.coverage.length + S.coverage.length, V.witness.length + (S.witness || []).length, V.filenames.length]);
    for (const c of cases) {
      // An input a coverage case names as absent is a path where no file is, on purpose (stop 5b's outside
      // read): it is not in the package, and the walk is given none.
      const absent = new Set((c.absent || []).map((k) => c.inputs[k]));
      for (const v of Object.values(c.inputs)) {
        if (typeof v !== 'string' || !/^(assurance|shared)\//.test(v) || / \(inside the package\)$/.test(v)) continue;
        assert.equal(fs.existsSync(path.join(pkg, v)), !absent.has(v), `${c.id}: ${v}${absent.has(v) ? ' is meant to be absent' : ''}`);
      }
    }
    // The newest result, as the gate holds the lab's checker: p14 without the map is s52's.
    const p14 = cases.find((c) => c.id === 'p14-historical-2026-10-10#no-map');
    assert.equal(p14.supersededBy, 's52-g27-p14-map-not-covering-its-commit');
    assert.deepEqual(p14.expected.checks.find((x) => x.id === 'projection-consistency'), { id: 'projection-consistency', status: 'not_checked', code: 'resolution_not_covered' });
  });

  it('names no bucket, no account, no key, no email address and no home folder; the only person named is the licensor, where a licence names it; the account on GitHub only in the repository\'s address', () => {
    const SHAPES = {
      'an ARN with an account number': /arn:aws:[a-z0-9-]*:[a-z0-9-]*:\d{12}:/,
      'a bucket named outright': /(?:s3:\/\/|arn:aws:s3:::)[A-Za-z0-9]/,
      // An account number standing alone, wherever it is (no pattern of any one name; the design session,
      // 8 Dec, for the public repository).
      'an account number': /(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])/,
      'a storage host': /amazonaws\.com/,
      'an access key': /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
      'a private key': /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      'an email address': /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/,
      'a home folder': /\/(?:home|Users)\/[A-Za-z]|\/root\//,
    };
    const LICENSOR_IN = [SPEC.path, 'LICENSES/README.md', 'assurance/fixtures/conformance-v0.1/LICENSE-SCOPE.md', 'assurance/fixtures/conformance-sitting/LICENSE-SCOPE.md', 'runner/run.py'];
    const found = []; const licensor = new Set();
    for (const f of walk(pkg)) {
      const t = fs.readFileSync(path.join(pkg, f)).toString('latin1');
      for (const [what, re] of Object.entries(SHAPES)) if (re.test(t)) found.push(`${f}: ${what}`);
      // The one person named is the licensor, always as "DeMar Pitman (AEIIEA)", and only where a licence
      // names it: the text's §10, the package's licence page, each vector folder's scope, the runner's
      // header (the owner, 22 Nov, via the design session).
      for (const m of t.matchAll(/Pitman/g)) {
        if (LICENSOR_IN.includes(f) && t.slice(m.index - 6, m.index + 15) === 'DeMar Pitman (AEIIEA)') licensor.add(f);
        else found.push(`${f}: a person named at ${m.index}`);
      }
      for (const m of t.matchAll(/DeMEdPit/g)) if (t.slice(m.index - 19, m.index + 21) !== 'https://github.com/DeMEdPit/personal-lab') found.push(`${f}: the account named outside the repository's address`);
    }
    assert.deepEqual(found, []);
    assert.deepEqual([...licensor].sort(), [...LICENSOR_IN].sort(), 'the licensor, in each place a licence names it');
    assert.match(fs.readFileSync(path.join(pkg, SPEC.path), 'utf8'), /Attribute it as "The AEIIEA record contract, 0\.3\.0, © 2026 DeMar Pitman \(AEIIEA\)"/);
  });

  it('every file not the lab\'s is in NOT-OURS.md, and nothing else is: DigiCert\'s responses and certificates, the Durham original, the debate records', () => {
    const doc = fs.readFileSync(path.join(pkg, 'NOT-OURS.md'), 'utf8');
    const named = new Set([...doc.matchAll(/^- `([^`]+)`$/gm)].map((m) => m[1]));
    const files = walk(pkg);
    const tsr = files.filter((f) => f.endsWith('.tsr'));
    const durham = files.filter((f) => f.endsWith('/b87471c4abee2acf437f7d7bd20c45eb19dfa6ad5ad5ef906eaffc33e20f9157'));
    const records = files.filter((f) => /(^|\/)symposium-[^/]+\.json$/.test(f) && (/\/record\//.test(f) || /^assurance\/fixtures\/(historical|proving-ground)\/[^/]+$/.test(f)));
    const quoting = files.filter((f) => /\/record\/[^/]+$/.test(f) && fs.readFileSync(path.join(pkg, f), 'utf8').includes('one and one half miles'));
    const inside = ['root-2026-10-14.pem', 'chain-2026-10-14.pem', '39c521c8987ef54d0afd3478c168d923cf669947f1d5a72f5f598befd3c85c16.tsr'];
    const tgz = 'assurance/fixtures/conformance-v0.1/witness/archive/2e9a579b683d45e1687badea672696beebe76a5d606183a99cf52d9629e2b440.tar.gz';
    const want = [...tsr, ...durham, ...records, ...quoting, ...inside.map((n) => `${tgz}, inside it: witness-package-2e9a579b683d/${n.endsWith('.tsr') ? 'proofs' : 'trust/digicert'}/${n}`)];
    assert.deepEqual([...named].sort(), [...new Set(want)].sort());
    assert.deepEqual([tsr.length, durham.length, quoting.length], [3, 5, 6]);
    assert.ok(records.length > 100, `${records.length} record files`);
    assert.match(doc, /not yet made \(the owner, 18 Nov\)/);
    assert.match(doc, /`https:\/\/github\.com\/DeMEdPit\/personal-lab`/, 'what else names the lab, said');
  });

  it('its runner, from the unpacked folder with no network, asks the lab\'s own checker every case: each runs and agrees', { skip: !PYTHON ? 'no python3 here' : !reference.available() ? 'no OpenSSL here: the witness cases need it' : false, timeout: 600000 }, () => {
    const report = path.join(tmp, 'report.json');
    const r = spawnSync('python3', ['runner/run.py', '--checker', `${process.execPath} ${ADAPTER}`, '--report', report], { cwd: pkg, encoding: 'utf8', env: OFFLINE, maxBuffer: 64 * 1024 * 1024 });
    assert.equal(r.status, 0, r.stdout.split('\n').filter((l) => /DIFFERS|not run|^ {4}/.test(l)).slice(0, 20).join('\n') + r.stderr);
    const rep = JSON.parse(fs.readFileSync(report, 'utf8'));
    assert.equal(rep.summary.cases.required, rep.summary.cases.ran);
    assert.equal(rep.summary.cases.ran, rep.summary.cases.agree);
    assert.ok(rep.summary.cases.required > 200, JSON.stringify(rep.summary));
    assert.match(r.stdout, /^cases: \d+ required, \d+ ran, \d+ agree; vectors: (\d+) of \1 agree$/m);
  });

  it('a checker that reads one rule otherwise is caught, on that vector alone, check by check; one that does not run a case is never counted as agreeing', { skip: !PYTHON ? 'no python3 here' : false, timeout: 120000 }, () => {
    const wrong = path.join(tmp, 'wrong-adapter.js');
    fs.writeFileSync(wrong, [
      `const { answer } = require(${JSON.stringify(ADAPTER)});`,
      'const c = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));',
      'if (c.case === "s60-g23-link-type-unknown") { console.log(JSON.stringify({ notRun: "this one is not run" })); process.exit(0); }',
      'const a = answer(c);',
      // A reading of check 8 that lets an unknown link type pass.
      'if (c.case === "s59-g23-link-a-third-member") { const x = a.checks.find((k) => k.id === "references"); x.status = "pass"; x.code = "ok"; a.verdict = "pass"; }',
      'console.log(JSON.stringify(a));',
    ].join('\n'));
    const report = path.join(tmp, 'report-wrong.json');
    const r = spawnSync('python3', ['runner/run.py', '--checker', `${process.execPath} ${wrong}`, '--kind', 'bundle', '--case', 's59-g23-link-a-third-member', '--case', 's60-g23-link-type-unknown', '--case', 's61-g23-link-target-a-second-member', '--report', report], { cwd: pkg, encoding: 'utf8', env: OFFLINE });
    assert.equal(r.status, 1, r.stdout);
    assert.match(r.stdout, /^s59-g23-link-a-third-member\s+DIFFERS\s+required 1, ran 1, agree 0$/m);
    assert.match(r.stdout, /s59-g23-link-a-third-member: verdict: expected fail, got "pass"/);
    assert.match(r.stdout, /s59-g23-link-a-third-member: check 8: expected references fail relations_malformed, got references pass ok/);
    assert.match(r.stdout, /^s60-g23-link-type-unknown\s+DIFFERS\s+required 1, ran 0, agree 0$/m);
    assert.match(r.stdout, /s60-g23-link-type-unknown: not run: this one is not run/);
    assert.match(r.stdout, /^s61-g23-link-target-a-second-member\s+agrees\s+required 1, ran 1, agree 1$/m);
    const rep = JSON.parse(fs.readFileSync(report, 'utf8'));
    assert.deepEqual(rep.summary.cases, { required: 3, ran: 2, agree: 1 });
  });
});
