'use strict';
// The equivalence harness (witness/equivalence.js; the specification's
// draft 3, §2) and its run record (assurance/WITNESS-EQUIVALENCE-2026-10-15.md):
// the harness runs the three columns over every targeted case at the
// recorded time and the seeded mutations and truncations, the gate holds
// (no disagreement between the reference decision and the native
// decision; every stricter row named by a rule the harness knows; every
// accepted mutation in material the path leaves out, and the sampled ones
// read the same by the reference), the preserved evidence agrees as
// established at 2026 and refused at 2040, and the committed record is
// exactly what the harness renders now (the environment line aside), so
// the record is the run and not a transcription. Skipped, and said so,
// where openssl is absent.
const { describe, it, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const reference = require('../witness/reference');
const { loadNativeModule } = require('../witness/native/load-node');
const { runEquivalence, renderRecord, STRICTER, STRICTER_PARSER, PARSER_SCOPE, classify, certReqOctet, regionOfRefused, refusedKind, MUTATED_PROOF, NOW } = require('../witness/equivalence');
const { nativeRead } = require('../witness/native/reading');
const { establish } = require('../witness/establish');
const os = require('node:os');

const RECORD = path.join(__dirname, '..', '..', '..', 'assurance', 'WITNESS-EQUIVALENCE-2026-10-15.md');
const WITNESS = path.join(__dirname, '..', '..', '..', 'assurance', 'witness');
const skip = reference.available() ? false : 'openssl is not available here; the equivalence harness runs where it is';
const stripEnvironment = (text) => text.split('\n').filter((l) => !/^Environment: /.test(l)).join('\n');

describe('the equivalence harness and its record', { skip }, () => {
  let result;
  before(async () => { const { read } = await loadNativeModule(); result = runEquivalence({ read, mutations: true }); });

  it('the gate holds: no disagreement between the reference decision and the native decision on any targeted case; every stricter row is one of the named rules; the policy differences are the tool\'s acceptances the policy refuses', () => {
    assert.equal(result.summary.disagreements, 0, result.rows.filter((r) => r.kind === 'disagreement').map((r) => `${r.name}: ${r.cause}`).join('\n'));
    assert.ok(result.rows.length >= 38);
    for (const r of result.rows.filter((x) => x.kind === 'c_stricter')) assert.ok(STRICTER[r.c.code], `${r.name}: ${r.c.code} is a named rule`);
    for (const r of result.rows.filter((x) => x.policyDifference)) { assert.match(r.a, /^OK/); assert.notEqual(r.b.outcome, 'established'); }
    assert.equal(result.holds, true);
  });

  it('the preserved DigiCert evidence: all three columns agree at 2026 (OK, established, established) and refuse at 2040 at the path, the same cause', () => {
    const digicert = result.rows.filter((r) => /preserved DigiCert/.test(r.name));
    assert.ok(digicert.length >= 2);
    for (const r of digicert.filter((x) => x.at.startsWith('2026'))) { assert.equal(r.a, 'OK'); assert.equal(r.b.outcome, 'established'); assert.equal(r.c.outcome, 'established'); assert.equal(r.kind, 'agree'); }
    for (const r of digicert.filter((x) => x.at.startsWith('2040'))) { assert.match(r.a, /^FAILED/); assert.equal(r.b.outcome, 'not_established'); assert.equal(r.c.outcome, 'not_established'); assert.equal(r.c.code, 'path_validated'); assert.equal(r.kind, 'agree'); }
  });

  it('every expected refusal refuses and every expected establishment establishes, in C and in B alike or by a named stricter rule', () => {
    for (const r of result.rows) {
      if (r.expect === 'established') { assert.equal(r.c.outcome, 'established', r.name); assert.equal(r.b.outcome, 'established', r.name); }
      else assert.notEqual(r.c.outcome, 'established', r.name);
    }
  });

  it('the mutations and truncations: the native reading never throws; every accepted mutation fell in material the path leaves out and was established by the reference too, all of them compared; a seeded sample of the refused ones is refused by the reference too; every truncation is refused', () => {
    assert.ok(result.mutations);
    for (const g of result.mutations.groups) {
      assert.equal(g.threw, 0, g.label);
      for (const [region, n] of Object.entries(g.byRegion)) assert.ok(/left out of the path of that reading/.test(region) && n > 0, `${g.label}: ${n} accepted in ${region}`);
      assert.equal(g.compared.length, g.acceptedCount, `${g.label}: every accepted mutation is compared with the reference, not a sample`);
      for (const s of g.compared) assert.equal(s.agree, true, `${g.label}: ${s.where} (${s.region}): reference ${s.reference}`);
      assert.ok(g.refusedSampled.length > 0 && g.refusedSampled.length <= result.mutations.refusedSample, `${g.label}: a sample of the refused ones`);
      for (const s of g.refusedSampled) assert.equal(s.agree, true, `${g.label}: ${s.where}: the reference ${s.reference} what the native refused (${s.code})`);
      for (const s of g.refusedSampled.filter((x) => x.kind !== 'agree')) assert.ok(STRICTER[s.code] || STRICTER_PARSER[s.code], `${g.label}: ${s.where}: a named stricter rule or parser class (${s.code})`);
      // Each parser class is counted only within its scope: a carried certificate the preserved reading left out of the path (token_structure, module_parse), or the request's certReq flag set to a value DER forbids (request_read), named.
      for (const s of g.refusedSampled.filter((x) => x.kind === 'c_stricter_parser')) {
        const re = PARSER_SCOPE[s.code] === 'certreq-octet' ? /^the request's certReq flag, its content octet set to 0x[0-9a-f]{2}, which DER forbids$/ : /^the carried certificate ".+", left out of the path of the preserved reading$/;
        assert.match(s.region, re, `${g.label}: ${s.where} (${s.code}) in ${s.region}`);
      }
      for (const s of g.refusedSampled) assert.equal(typeof s.region, 'string', 'every sampled refusal names the region its byte fell in');
      if (/truncated/.test(g.label)) assert.equal(g.acceptedCount, 0, g.label);
    }
    assert.ok(result.mutations.regions.some((r) => !r.onPath), 'the token carries a certificate the path leaves out, which is where accepted mutations may fall');
    // The proof the mutations run over is named, not the first file name in order (10 Nov: an answer whose name sorts first moved it).
    assert.equal(result.mutations.proof, MUTATED_PROOF.slice(0, 12));
    assert.ok(fs.readdirSync(path.join(WITNESS, 'proofs')).filter((x) => /^[0-9a-f]{64}\.tsr$/.test(x)).length >= 1);
  });

  it('the committed record is exactly what the harness renders now, the environment line aside (else run node shared/assurance/bin/witness-equivalence.js --out assurance/WITNESS-EQUIVALENCE-2026-10-15.md and commit it with the change)', (t) => {
    const committed = fs.readFileSync(RECORD, 'utf8');
    const rendered = renderRecord(result);
    // Column A is the tool's own words, as the OpenSSL the record's environment line names printed
    // them (11 Nov: GitHub's runner moved past 3.0, and 3.6 words two fixtures' failures otherwise).
    // Under that OpenSSL the record is compared exactly. Under another, exactly but for A's words in
    // parentheses: A's verdict (OK, FAILED) and every other column are compared all the same, and each
    // word that differs is printed here, never passed over in silence.
    const opensslOf = (text) => (/^Environment: (OpenSSL \S+)/m.exec(text) || [])[1] || null;
    if (opensslOf(rendered) === opensslOf(committed)) {
      assert.equal(stripEnvironment(rendered), stripEnvironment(committed), 'the record is stale');
    } else {
      const toolWords = /\| (OK|FAILED) \(([^|]*)\) \|/g;
      const bare = (text) => stripEnvironment(text).replace(toolWords, '| $1 (the tool\'s words) |');
      assert.equal(bare(rendered), bare(committed), `the record is stale, column A's words aside (${opensslOf(rendered)} here, ${opensslOf(committed)} in the record)`);
      const words = (text) => [...stripEnvironment(text).matchAll(toolWords)].map((m) => m[0]);
      const [a, b] = [words(rendered), words(committed)];
      assert.equal(a.length, b.length);
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) t.diagnostic(`column A's words under ${opensslOf(rendered)}: ${a[i]}, where the record's ${opensslOf(committed)} printed ${b[i]}`);
    }
    assert.match(committed, /^\*\*Equivalence holds\*\*/m);
  });

  it('classify: the same outcome with the same stage agrees; the native establishing what the reference refuses is a disagreement; the native refusing what the reference establishes is stricter only by a named rule', () => {
    const b = (outcome, step, policyErrors = []) => ({ outcome, chain: step ? { steps: [{ step, ok: false, detail: '' }] } : null, policy: policyErrors.length ? { ok: false, errors: policyErrors } : { ok: true, errors: [] } });
    const c = (outcome, code, policyErrors = []) => ({ outcome, steps: code ? [{ code, status: 'refused', detail: '' }] : [], policy: policyErrors.length ? { ok: false, errors: policyErrors } : { ok: true, errors: [] } });
    assert.equal(classify(b('established'), c('established')).kind, 'agree');
    assert.equal(classify(b('not_established', "the token's nonce is the request's"), c('not_established', 'binding_nonce')).kind, 'agree');
    assert.equal(classify(b('not_established', 'the token verifies against the request and the trust anchor given'), c('not_established', 'path_validated')).kind, 'agree');
    assert.equal(classify(b('not_established', null, ['root_not_pinned: x']), c('not_established', 'policy', ['root_not_pinned: y'])).kind, 'agree');
    assert.equal(classify(b('not_established', null, ['root_not_pinned: x']), c('not_established', 'policy', ['key_too_short: y'])).kind, 'disagreement');
    assert.equal(classify(b('not_established', "the token's nonce is the request's"), c('established', null)).kind, 'disagreement');
    assert.equal(classify(b('established'), c('not_established', 'content_type')).kind, 'c_stricter');
    assert.equal(classify(b('established'), c('not_established', 'path_validated')).kind, 'disagreement');
    // The reader's S3-R02: a refusal on both sides is never "stricter"; it agrees when the causes meet and disagrees otherwise.
    assert.equal(classify(b('not_established', 'the token verifies against the request and the trust anchor given'), c('not_established', 'tstinfo_version')).kind, 'agree', 'the TSTInfo version, refused by both, meets at the tool\'s verification');
    assert.equal(classify(b('not_established', "the token's nonce is the request's"), c('not_established', 'content_type')).kind, 'disagreement', 'both refuse for causes that do not meet: a disagreement, not stricter');
  });

  it('the stricter rules are exactly the four the reader provisionally accepted, and every stricter row in the run is one of them with the reference established', () => {
    assert.deepEqual(Object.keys(STRICTER).sort(), ['attributes_order', 'content_type', 'request_version', 'tstinfo_gentime_canonical']);
    for (const r of result.rows.filter((x) => x.kind === 'c_stricter')) { assert.equal(r.b.outcome, 'established', r.name); assert.notEqual(r.c.outcome, 'established', r.name); }
    const versionRow = result.rows.find((r) => /fixture tstinfo-version-2/.test(r.name));
    assert.equal(versionRow.kind, 'agree', 'the TSTInfo version case is a shared refusal');
    for (const r of result.rows.filter((x) => x.policyDifference)) assert.ok(typeof r.difference === 'string' && r.difference.length > 0, `${r.name}: the kind of the difference is named`);
  });
});

// The request's certReq flag, a parser class named on 10 Nov (the design session, after stop 2's
// closing met it in §5's sample): not left to the sample. In every preserved request, its one
// content octet set to values DER forbids is refused by the native reading's parser (request_read)
// and established by the reference, and counted as that class; the preserved octet, 0xFF, is
// established both ways. The class's scope: that octet, flipped, to a value DER forbids, and nothing
// else.
describe('the request\'s certReq flag: a parser class, tested on every preserved request', { skip }, () => {
  let read;
  before(async () => { ({ read } = await loadNativeModule()); });
  const caFile = path.join(WITNESS, 'trust', 'digicert', 'root-2026-10-14.pem');
  const untrusted = path.join(WITNESS, 'trust', 'digicert', 'chain-2026-10-14.pem');
  const answers = fs.readdirSync(path.join(WITNESS, 'proofs')).filter((x) => /^[0-9a-f]{64}\.tsr$/.test(x)).sort();

  it('every preserved request carries the flag, its octet 0xFF, found by the request\'s own DER', () => {
    assert.ok(answers.length >= 4, 'the preserved answers, 10 Nov\'s among them');
    for (const f of answers) {
      const side = JSON.parse(fs.readFileSync(path.join(WITNESS, 'proofs', f.replace(/\.tsr$/, '.json')), 'utf8'));
      const request = fs.readFileSync(path.join(WITNESS, 'proofs', `req-${side.request}.tsq`));
      const at = certReqOctet(request);
      assert.ok(at > 2, `${f}: the flag found`);
      assert.deepEqual([request[at - 2], request[at - 1], request[at]], [0x01, 0x01, 0xff], `${f}: a BOOLEAN of one octet, TRUE`);
    }
    assert.equal(certReqOctet(Buffer.from([0x30, 0x03, 0x02, 0x01, 0x01])), -1, 'a request without the flag has none');
    assert.equal(certReqOctet(Buffer.from([0x04, 0x00])), -1, 'not a SEQUENCE');
  });

  it('in every preserved request, the octet set to a value DER forbids: the native parser refuses (request_read), the reference establishes, counted as the class; 0xFF established both ways', () => {
    const policy = JSON.parse(fs.readFileSync(path.join(WITNESS, 'policy', 'digicert.json'), 'utf8'));
    const trustPem = fs.readFileSync(caFile, 'utf8'); const untrustedPem = fs.readFileSync(untrusted, 'utf8');
    for (const f of answers) {
      const side = JSON.parse(fs.readFileSync(path.join(WITNESS, 'proofs', f.replace(/\.tsr$/, '.json')), 'utf8'));
      const snapFile = path.join(WITNESS, 'snapshots', side.snapshot.slice(7) + '.txt');
      const request = fs.readFileSync(path.join(WITNESS, 'proofs', `req-${side.request}.tsq`));
      const response = fs.readFileSync(path.join(WITNESS, 'proofs', f));
      const at = certReqOctet(request);
      for (const v of [0xff, 0xef, 0xfb, 0x7f, 0x01]) {
        const req = Buffer.from(request); req[at] = v;
        const n = nativeRead({ read, snapshot: fs.readFileSync(snapFile), request: req, response, trustPem, untrustedPem, policy, at: NOW });
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certreq-'));
        let reference;
        try {
          fs.writeFileSync(path.join(dir, 'q.tsq'), req); fs.writeFileSync(path.join(dir, 'r.tsr'), response);
          reference = establish({ snapshot: snapFile, tsq: path.join(dir, 'q.tsq'), tsr: path.join(dir, 'r.tsr'), caFile, untrusted, policy, at: NOW }).outcome;
        } finally { fs.rmSync(dir, { recursive: true, force: true }); }
        const label = `${f.slice(0, 12)}…, the octet 0x${v.toString(16)}`;
        assert.equal(reference, 'established', `${label}: the reference`);
        if (v === 0xff) { assert.equal(n.outcome, 'established', `${label}: the native reading`); continue; }
        const code = (n.steps.find((x) => x.status === 'refused') || {}).code;
        assert.equal(n.outcome, 'not_established', label); assert.equal(code, 'request_read', label);
        const region = regionOfRefused({ which: 'request', pos: at, req, resp: response }, { request, regions: [] });
        assert.equal(refusedKind({ code, reference, region }), 'c_stricter_parser', label);
      }
    }
  });

  it('its scope, and no wider: elsewhere in the request, a truncation at that octet, another code there, the class in the token, or a reference that refuses', () => {
    const side = JSON.parse(fs.readFileSync(path.join(WITNESS, 'proofs', `${MUTATED_PROOF}.json`), 'utf8'));
    const request = fs.readFileSync(path.join(WITNESS, 'proofs', `req-${side.request}.tsq`));
    const at = certReqOctet(request);
    const flipped = (pos, v) => { const req = Buffer.from(request); req[pos] = v; return { which: 'request', pos, req, resp: Buffer.alloc(0) }; };
    const kindOf = (input, code, reference = 'established', regions = []) => refusedKind({ code, reference, region: regionOfRefused(input, { request, regions }) });
    assert.equal(kindOf(flipped(at, 0xef), 'request_read'), 'c_stricter_parser');
    assert.equal(kindOf(flipped(at - 1, 0x03), 'request_read'), 'disagreement', 'the flag\'s length octet: not the class');
    assert.equal(kindOf(flipped(at - 3, request[at - 3] ^ 0x10), 'request_read'), 'disagreement', 'the nonce: not the class');
    assert.equal(kindOf(flipped(5, request[5] ^ 0x01), 'request_read'), 'disagreement', 'the imprint\'s algorithm: not the class');
    assert.equal(kindOf({ which: 'request', pos: at, req: request.subarray(0, at), resp: Buffer.alloc(0) }, 'request_read'), 'disagreement', 'a truncation at that octet: not the class');
    assert.equal(kindOf(flipped(at, 0xef), 'binding_nonce'), 'disagreement', 'another code at that octet: not the class');
    assert.equal(kindOf(flipped(at, 0xef), 'token_structure'), 'disagreement', 'a token class at that octet: not in its scope');
    assert.equal(kindOf(flipped(at, 0xef), 'request_read', 'not_established'), 'agree', 'refused by both');
    assert.equal(kindOf(flipped(at, 0xef), 'request_version'), 'c_stricter', 'a named rule of the lab\'s stays one');
    const token = { which: 'response', pos: 10, req: request, resp: Buffer.alloc(20) };
    const left = [{ start: 0, end: 20, name: 'a carried certificate', where: 'unplaced' }];
    assert.equal(kindOf(token, 'request_read', 'established', left), 'disagreement', 'the request class in the token: not in its scope');
    assert.equal(kindOf(token, 'token_structure', 'established', left), 'c_stricter_parser', 'the token class stays as it was');
    assert.equal(kindOf(token, 'token_structure', 'established', [{ ...left[0], where: 'path' }]), 'disagreement', 'on the path: a disagreement, as it was');
    assert.deepEqual(Object.keys(STRICTER_PARSER).sort(), ['module_parse', 'request_read', 'token_structure']);
    assert.deepEqual(Object.keys(PARSER_SCOPE).sort(), Object.keys(STRICTER_PARSER).sort());
  });
});
