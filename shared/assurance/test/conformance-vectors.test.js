'use strict';
// The record contract's conformance vectors, run by the gate (the core sitting, step 1:
// explorer/docs/build-2026-10/core-sitting/PLAN.md). They are the spec's, draft 0.2
// (assurance/CONTRACT_SPEC_V0_1.md on claude/spec-v0-1, 26dd4e4b; its §8), copied byte for byte into
// assurance/fixtures/conformance-v0.1/: 88 bundles, 8 coverage, 8 witness and 6 filename vectors.
// Every vector runs through today's code and must agree as vectors.json's own rule says: a bundle on
// its verdict and, for every check in order, its id, status and code (the reason sentences never
// compared), and where it gives one, again with no map against its expectedWithoutMap (the spec's §8,
// step 3; six do); a coverage vector on its outcome, code and every step's status; a witness vector on its
// outcome and, where established, every field; a filename vector on every field. Their expected
// results are the reference's, defects included (the spec's G22), so this pins today: a change in
// the sitting that moves one shows here, and a vector marked with a known gap (G10, G30) pins what
// the reference does now, until the sitting decides, when a changed result is a new vector, never an
// edit (vectors.json, "gaps"). The folder's own checksums, and those of the fixtures it names, hold
// first.
//
// Two fields of a witness vector are written in the spec's forms, not OpenSSL's: a certificate's
// name ("C=US, O=DigiCert, Inc., CN=…", where OpenSSL prints `C = US, O = "DigiCert, Inc.", CN = …`)
// and a time ("2026-10-14T22:24:41Z", where it prints "Oct 14 22:24:41 2026 GMT"); each is put in the
// spec's form before it is compared. "leftOut" is a sentence; it is compared by its facts: the one
// certificate the token carries that is on no path and isn't the anchor, by its name and its issuer.
//
// The sitting's own vectors (assurance/fixtures/conformance-sitting/, from step 2) run beside them, in
// the same form: each tests a known gap's fix, its expected result the rule's as the sitting decided.
// One that "supersedes" a v0.1 vector gives that vector's new result, on the same bundle, and the v0.1
// vector, kept as made, is held to its replacement's result here. From stop 4 (the design session, 15
// Nov), one may supersede a vector of the sitting's own: s32 to s43 are s20 to s31 made again, their
// records declaring contract 0.3.0, each on its own bundle with its predecessor's result; the
// predecessor, kept as made, is held to the result its bundle gives now (its successor's
// "supersededNow"). From stop 5b (G27 removed), one may give a v0.1 vector's result without the map
// alone, its result with the map the same: s52 to s55, for p14, p11, p13 and p15.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const { spawnSync } = require('child_process');
const { isDeepStrictEqual } = require('util');
const { verifyBundle, verifyFiles } = require('../verify');
const { parseMap } = require('../resolve');
const { coverage } = require('../witness/coverage');
const { coverageInputs } = require('../witness/coverage-files');
const reference = require('../witness/reference');
const { establish, establishDigest } = require('../witness/establish');
const { artifactFilename, artifactKey, manifestPath } = require('../../storage/layout');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const DIR = path.join(ROOT, 'assurance', 'fixtures', 'conformance-v0.1');
const V = JSON.parse(fs.readFileSync(path.join(DIR, 'vectors.json'), 'utf8'));
const SITTING = path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting');
const S = JSON.parse(fs.readFileSync(path.join(SITTING, 'vectors.json'), 'utf8'));
const SUPERSEDED = new Map(S.bundles.filter((s) => s.supersedes).map((s) => [s.supersedes, s]));
const inSitting = (id) => S.bundles.some((b) => b.id === id);
// A bundle's result with the map the vector names, or, for its expectedWithoutMap, with no map at all
// (the spec's §8, step 3: "run again with no map"), as a verifier with no map file reads it.
const NO_MAP = { map: null, error: 'absent' };
const checksOf = (r) => ({ verdict: r.verdict, checks: (r.checks || []).map((c) => ({ id: c.id, status: c.status, code: c.code })) });
// A bundle kept as a tar archive (a file whose name a checkout can't hold everywhere; stop 5b's outside
// read): unpacked by tar into an empty folder, and the folder checked; the archive, read by the page's own
// reader (lib/untar.js), is checked too, and the two must agree.
const NAMES_NOT_UTF8 = Symbol.for('aeiiea.namesNotUtf8');
const asBuffers = (files) => { const m = new Map([...files].map(([k, b]) => [k, Buffer.from(b)])); if (files[NAMES_NOT_UTF8]) Object.defineProperty(m, NAMES_NOT_UTF8, { value: files[NAMES_NOT_UTF8] }); return m; };
const resultOf = (v, { withoutMap = false } = {}) => {
  const pinned = withoutMap ? NO_MAP : parseMap(read(v.map));
  if (!v.archive) return checksOf(verifyBundle(at(v.path), { pinned }));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'conformance-archive-'));
  try {
    const t = spawnSync('tar', ['-xf', at(v.archive), '-C', dir], { encoding: 'utf8' });
    assert.equal(t.status, 0, `tar unpacks ${v.archive}: ${t.stderr}`);
    const roots = fs.readdirSync(dir);
    assert.equal(roots.length, 1, 'the archive holds one folder');
    const folder = checksOf(verifyBundle(path.join(dir, roots[0]), { pinned }));
    const { readArchive } = require('../lib/untar');
    assert.deepEqual(checksOf(verifyFiles(asBuffers(readArchive(new Uint8Array(read(v.archive)))), { name: v.id, pinned })), folder, `${v.id}: the archive, read as the page reads it, gives the folder's result`);
    return folder;
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
};
const at = (p) => path.join(ROOT, p);
const read = (p) => fs.readFileSync(at(p));
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');
const SKIP_WITNESS = reference.available() ? false : 'no OpenSSL here: the witness vectors need the reference tool';

// A tar.gz's files, by name: the evidence package carries the trust files a witness vector names.
function untar(file) {
  const tar = zlib.gunzipSync(fs.readFileSync(file)); const out = new Map();
  for (let o = 0; o + 512 <= tar.length;) {
    const h = tar.subarray(o, o + 512);
    if (h.every((b) => b === 0)) break;
    const field = (s, n) => h.subarray(s, s + n).toString('latin1').replace(/\0.*$/s, '');
    const name = (field(345, 155) ? `${field(345, 155)}/` : '') + field(0, 100);
    const size = parseInt(field(124, 12).trim() || '0', 8); const type = field(156, 1);
    if (type === '0' || type === '') out.set(name, tar.subarray(o + 512, o + 512 + size));
    o += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}
// A certificate's name in the spec's form; a time in ISO form.
const nameOf = (s) => String(s).replace(/(\w+) = ("([^"]*)"|[^,]*)/g, (_, k, v, q) => `${k}=${q !== undefined ? q : v}`);
const timeOf = (s) => { const d = new Date(String(s).replace(/ GMT$/, ' UTC')); return Number.isNaN(d.getTime()) ? null : d.toISOString().replace(/\.000Z$/, 'Z'); };

describe('the record contract\'s conformance vectors (the spec\'s draft 0.2, §8), run by the gate', () => {
  it('the folder is as the spec branch made it, and so are the fixtures it names: both checksum files hold', () => {
    for (const [list, base] of [['checksums.sha256', DIR], ['checksums-fixtures.sha256', DIR]]) {
      const lines = fs.readFileSync(path.join(DIR, list), 'utf8').split('\n').filter(Boolean);
      assert.ok(lines.length > 10, `${list}: ${lines.length} files`);
      for (const l of lines) {
        const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(l); assert.ok(m, `${list}: a line in sha256sum's form: ${l}`);
        assert.equal(sha256(fs.readFileSync(path.resolve(base, m[2]))), m[1], `${list}: ${m[2]}`);
      }
    }
    assert.deepEqual([V.bundles.length, V.coverage.length, V.witness.length, V.filenames.length], [88, 8, 8, 6], 'every vector of draft 0.2');
    // Six bundles also say what a verifier with no map gives: each run a second time, so the bundle
    // runs are 94, not 88 (Codex, 29 Oct).
    assert.deepEqual(V.bundles.filter((b) => b.expectedWithoutMap).map((b) => b.id), ['p10-reference-v0.1', 'p11-reference-v0.2', 'p12-historical-2026-07-15', 'p13-historical-2026-10-05', 'p14-historical-2026-10-10', 'p15-historical-2026-10-11'], 'the six with a result without a map');
    assert.deepEqual([...V.bundles, ...V.coverage, ...V.witness, ...V.filenames].filter((x) => x.gap).map((x) => `${x.id} ${x.gap}`), ['n64-shape-bundle-json-null G30', 'n69-shape-line-null G30', 'p07-json-repeated-member-last-kept G10', 'p08-json-invalid-utf8-replaced G10'], 'the four that pin a known gap');
  });

  describe('bundles: the verdict, and every check\'s id, status and code, in order', () => {
    for (const v of V.bundles) {
      const by = SUPERSEDED.get(v.id);
      it(`${v.id}${by ? `, superseded by ${by.id} (${by.decided}, the core sitting)` : v.gap ? ` (pins today, gap ${v.gap})` : ''}`, () => {
        if (by) {
          assert.equal(by.path, v.path, 'its replacement names the same bundle');
          // and gives another result: with the map, or, from stop 5b (s52 to s55, G27 removed), without it
          // alone, its result with the map the same
          const moved = !isDeepStrictEqual(by.expected, v.expected) || (v.expectedWithoutMap && by.expectedWithoutMap && !isDeepStrictEqual(by.expectedWithoutMap, v.expectedWithoutMap));
          assert.ok(moved, 'and gives another result, with the map or without it');
        }
        assert.deepEqual(resultOf(v), by ? by.expected : v.expected, by ? by.rule : v.mutation);
      });
      const without = by ? by.expectedWithoutMap : v.expectedWithoutMap;
      if (without) {
        it(`${v.id}, again with no map`, () => {
          assert.deepEqual(resultOf(v, { withoutMap: true }), without, 'the result the vector gives with no map');
        });
      }
    }
  });

  describe('the core sitting\'s vectors (conformance-sitting/): each known gap\'s fix, as the rule decides', () => {
    it('the folder\'s checksums hold, and every vector names its gap and its rule', () => {
      const lines = fs.readFileSync(path.join(SITTING, 'checksums.sha256'), 'utf8').split('\n').filter(Boolean);
      const listed = new Set();
      for (const l of lines) {
        const m = /^([0-9a-f]{64}) [ *](.+)$/.exec(l); assert.ok(m, `a line in sha256sum's form: ${l}`);
        assert.equal(sha256(fs.readFileSync(path.join(SITTING, m[2]))), m[1], m[2]);
        listed.add(m[2]);
      }
      const walk = (d, rel = '') => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name), `${rel}${e.name}/`) : [`${rel}${e.name}`]));
      assert.deepEqual(walk(SITTING).filter((f) => f !== 'checksums.sha256').sort(), [...listed].sort(), 'every file of the folder is listed, and nothing else');
      for (const x of [...S.bundles, ...S.coverage]) {
        assert.match(x.decided, /^(G\d+|F-28)$/, `${x.id}: the gap it tests, or F-28, the core sitting's step 5`);
        assert.ok(typeof x.rule === 'string' && x.rule.length > 20, `${x.id}: its rule`);
        assert.ok(!V.bundles.some((v) => v.id === x.id) && !V.coverage.some((v) => v.id === x.id), `${x.id}: a new id`);
      }
      for (const x of S.bundles.filter((b) => b.supersedes && !inSitting(b.supersedes))) assert.ok(V.bundles.some((v) => v.id === x.supersedes), `${x.id} supersedes a v0.1 vector: ${x.supersedes}`);
    });
    it('a vector superseded within this folder: made again on its own bundle, the same result, and the result its own bundle gives now stated', () => {
      const within = S.bundles.filter((b) => b.supersedes && inSitting(b.supersedes));
      assert.deepEqual(within.map((b) => `${b.supersedes.slice(0, 3)}>${b.id.slice(0, 3)}`), Array.from({ length: 12 }, (_, k) => `s${20 + k}>s${32 + k}`), 's20 to s31, each by the vector twelve after it');
      for (const by of within) {
        const was = S.bundles.find((b) => b.id === by.supersedes);
        assert.ok(S.bundles.indexOf(was) < S.bundles.indexOf(by), `${by.id} comes after ${was.id}`);
        assert.notEqual(by.path, was.path, `${by.id} is a bundle of its own`);
        assert.equal(by.id.slice(3), was.id.slice(3), `${by.id} tests what ${was.id} did`);
        assert.deepEqual(by.expected, was.expected, `${by.id}: ${was.id}'s result, on the bundle made again`);
        assert.ok(by.supersededNow && typeof by.supersededNow.rule === 'string' && by.supersededNow.rule.length > 20 && by.supersededNow.expected, `${by.id} states what ${was.id}'s bundle gives now`);
        assert.ok(!SUPERSEDED.has(by.id), `${by.id} is not superseded itself`);
      }
    });
    for (const v of S.bundles) {
      const by = SUPERSEDED.get(v.id);
      it(`${v.id} (${v.decided}${v.supersedes ? `, supersedes ${v.supersedes}` : ''}${by ? `, superseded by ${by.id}` : ''})`, () => {
        assert.deepEqual(resultOf(v), by ? by.supersededNow.expected : v.expected, by ? by.supersededNow.rule : v.rule);
      });
      if (v.expectedWithoutMap) it(`${v.id}, again with no map`, () => assert.deepEqual(resultOf(v, { withoutMap: true }), v.expectedWithoutMap, v.rule));
    }
    for (const v of S.coverage) {
      it(`${v.id} (${v.decided})`, () => {
        const i = v.inputs;
        // An input a vector names as absent is not in the folder, so that the walk is given none.
        for (const k of v.absent || []) assert.ok(!fs.existsSync(at(i[k])), `${v.id}: ${k} is meant to be absent`);
        const r = coverage(coverageInputs(i, read));
        const got = { outcome: r.outcome, code: r.code, steps: r.steps.map((s) => ({ code: s.code, status: s.status })) };
        if ('path' in v.expected) got.path = r.path;
        assert.deepEqual(got, v.expected, v.rule);
      });
    }
  });

  describe('coverage: from a record to an inventory, its outcome, code and every step', () => {
    for (const v of V.coverage) {
      it(v.id, () => {
        const i = v.inputs;
        const r = coverage(coverageInputs(i, read));
        const got = { outcome: r.outcome, code: r.code, steps: r.steps.map((s) => ({ code: s.code, status: s.status })) };
        if ('path' in v.expected) got.path = r.facts ? r.facts.path : r.path;
        assert.deepEqual(got, v.expected, v.what);
      });
    }
  });

  // Both folders' witness vectors: the sitting's from stop 5b's outside read (the design session, 22 Nov).
  describe('witness: a timestamp over an inventory, as at each vector\'s own time', () => {
    for (const v of [...V.witness, ...(S.witness || [])]) {
      it(v.id, { skip: SKIP_WITNESS }, () => {
        const i = v.inputs; const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'conformance-witness-'));
        try {
          const pkg = untar(at(i.package));
          const file = (inside) => { if (!inside) return null; const name = inside.replace(/ \(inside the package\)$/, ''); const out = path.join(tmp, path.basename(name)); fs.writeFileSync(out, pkg.get(name)); return out; };
          let caFile;
          if (/^two\.pem/.test(i.root)) { caFile = path.join(tmp, 'two.pem'); fs.writeFileSync(caFile, Buffer.concat([pkg.get('witness-package-2e9a579b683d/trust/digicert/root-2026-10-14.pem'), pkg.get('witness-package-2e9a579b683d/trust/digicert/chain-2026-10-14.pem')])); } else caFile = file(i.root);
          // The verifier's own pinned policy, never the one a package carries (the package's is as it was
          // on 14 Oct, before the accepted algorithms were written into it, Stage 3 step 2).
          const untrusted = file(i.chain); const policy = JSON.parse(read('assurance/witness/policy/digicert.json').toString('utf8'));
          let outcome; let r = null;
          // A digest given in place of a request (§7.5): at most not_checked, its binding to a request
          // unchecked (stop 5b's outside read; the design session, 22 Nov). Before, this test asked the
          // tool alone and called a token that verified established.
          if (!i.request && i.digest) outcome = establishDigest({ digest: i.digest, tsr: at(i.token), caFile, untrusted: untrusted || undefined, policy, at: v.attime }).outcome;
          else { r = establish({ snapshot: at(i.inventory), tsq: at(i.request), tsr: at(i.token), caFile, untrusted: untrusted || undefined, policy, at: v.attime }); outcome = r.outcome; }
          assert.equal(outcome, v.expected.outcome, v.what);
          // Two facts a refusal's vector lists beyond the agreement rule (the design session's read
          // of 29 Oct): whether the anchor given is the policy's pinned root, and whether the trust
          // file was refused before the tool was asked.
          if ('rootFingerprintPinned' in v.expected) {
            const anchor = reference.rootFingerprint(caFile);
            const pinned = anchor.ok && policy.trustAnchors.some((t) => t.fingerprint === anchor.fingerprint);
            assert.equal(pinned, v.expected.rootFingerprintPinned, `the anchor given, ${anchor.fingerprint || anchor.error}, is${pinned ? '' : ' not'} the pinned root`);
          }
          if ('refusedBeforeTheTool' in v.expected) {
            const t = reference.trustFile(caFile);
            assert.equal(t.certificates, 2, `${v.expected.refusedBeforeTheTool}: two certificates`);
            assert.equal(t.ok, false, 'refused as a trust file');
            assert.ok(r && !r.chain.steps.some((x) => x.ok && /verifies against the request and the trust anchor/.test(x.step)), 'and the tool\'s own verification never ran on it');
          }
          if (outcome !== 'established') return;
          const req = reference.inspectRequest(at(i.request)); const tok = reference.inspectToken(at(i.token)); const alg = r.chain.algorithms;
          const certs = reference.tokenCertificates(at(i.token)).certificates;
          const left = alg.certificates.filter((c) => c.where === 'left out');
          const facts = {
            outcome,
            inventoryDigest: `sha256:${sha256(read(i.inventory))}`,
            requestImprint: req.imprint, tokenImprint: tok.imprint, imprintAlgorithm: tok.hash, nonce: tok.nonce, status: tok.status, policyOid: tok.policy, time: timeOf(tok.time),
            trustFileCertificates: reference.trustFile(caFile).certificates, rootFingerprint: r.root,
            algorithms: { imprint: alg.imprint, signerDigest: alg.signing.digest, tokenSignature: alg.signing.effective, path: { signatures: alg.signatures.join(', '), keys: alg.publicKeys.map((k) => `${k.algorithm}, ${k.bits} bits`).join('; ') } },
            signer: nameOf(alg.path[0]), path: alg.path.map(nameOf), tokenCertificates: certs.length,
          };
          // A day file the vector gives: its line in the inventory, and its own fingerprint.
          if (i.dayFile) {
            const rel = path.relative(at(path.dirname(i.inventory)), at(i.dayFile)).split(path.sep).join('/');
            const line = read(i.inventory).toString('utf8').split('\n').find((l) => l.startsWith(`${rel} `));
            const [p, version, digest] = String(line).split(' ');
            facts.listed = { path: p, versionId: Buffer.from(version || '', 'base64url').toString('utf8'), sha256: String(digest).replace(/^sha256:/, ''), dayFileSha256: sha256(read(i.dayFile)) };
          }
          // Every field the vector lists, each a fact of today's code; the two written as sentences are
          // checked by their facts below.
          const PROSE = ['leftOut', 'note'];
          const keys = Object.keys(v.expected).filter((k) => !PROSE.includes(k));
          for (const k of keys) assert.ok(k in facts, `a field this test knows how to read: ${k}`);
          assert.deepEqual(Object.fromEntries(keys.map((k) => [k, facts[k]])), Object.fromEntries(keys.map((k) => [k, v.expected[k]])), v.what);
          const { leftOut, note } = v.expected;
          if (leftOut !== undefined) {
            assert.equal(left.length, 1, 'one certificate the token carries is on no path and is not the anchor');
            const c = certs.find((x) => nameOf(x.subject) === nameOf(left[0].subject) && !x.selfSigned);
            assert.ok(c, 'and the token carries it');
            const cn = (x) => (/CN=([^,]+)/.exec(nameOf(x)) || [])[1];
            assert.ok(leftOut.includes(cn(left[0].subject)), `"${leftOut}" names it: ${cn(left[0].subject)}`);
            assert.ok(leftOut.includes(`issuer ${cn(c.issuer)}`), `"${leftOut}" names its issuer: ${cn(c.issuer)}`);
          }
          if (note !== undefined) {
            // "not an index line of a record": no line of the day file names a record's key and seal.
            const lines = read(i.dayFile).toString('utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
            assert.ok(lines.length && lines.every((l) => !('key' in l) && !('sha256' in l)), `${note}: its lines name no record`);
          }
        } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
      });
    }
  });

  describe('filenames: a record\'s filename, key and day file, or a refusal', () => {
    for (const v of V.filenames) {
      it(v.id, () => {
        const i = v.inputs;
        let got;
        try {
          const filename = artifactFilename(i.topic, i.sessionId, i.saveTime, i.artifactType);
          got = { filename, key: artifactKey(i.artifactType, i.schemaVersion, i.runType, filename), dayFile: manifestPath(i.artifactType, i.saveTime.slice(0, 10)) };
        } catch (e) { got = { refused: true }; }
        const want = v.expected.refused ? { refused: true } : v.expected;
        assert.deepEqual(got, want, v.expected.note || '');
      });
    }
  });
});
