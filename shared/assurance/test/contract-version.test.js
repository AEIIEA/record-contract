'use strict';
// The written contract's version a record names (G4; the design session, 9 Nov): the record's own
// contractVersion, MAJOR.MINOR.PATCH, where draft 0.2 is 0.2.0. Reported, never inferred: a record
// that names none is undeclared ("Contract version: not stated in the record"); one the checker
// doesn't know is unknown ("Contract version 9.9.9: not one this checker knows").
// No verdict turns on it in stop 2. The two Atlas/Agora kinds carry it from birth, required in their
// own envelopes (test/second-kind.test.js); the debate kind gets it with its next envelope version, at
// stop 5 (G4), so every debate record reads undeclared until then. From stop 4 the checker knows 0.3.0
// too, 0.2.0 plus a record's links (the design session, 15 Nov), and one check reads the number: check 8
// fails a record carrying links that declares none or one before 0.3.0 (test/links.test.js).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { verifyBundle, contractOf, KNOWN_CONTRACT_VERSIONS } = require('../verify');
const { verdictOf } = require('../lib/result');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const folders = [];
const walk = (d) => { const names = fs.readdirSync(d, { withFileTypes: true }); if (names.some((n) => n.isFile() && n.name === 'bundle.json')) { folders.push(d); return; } for (const n of names) if (n.isDirectory()) walk(path.join(d, n.name)); };
walk(path.join(ROOT, 'assurance', 'fixtures'));

describe('the contract version a record names (G4)', () => {
  it('the checker knows two versions: draft 0.2\'s, 0.2.0, and 0.3.0, 0.2.0 plus a record\'s links', () => {
    assert.deepEqual([...KNOWN_CONTRACT_VERSIONS], ['0.2.0', '0.3.0']);
    assert.ok(Object.isFrozen(KNOWN_CONTRACT_VERSIONS));
  });

  it('undeclared, known or unknown, from the record\'s own member; never inferred from anything else', () => {
    assert.deepEqual(contractOf({ artifactType: 'symposium_session', schemaVersion: '1.3.0' }), { declared: null, status: 'undeclared', text: 'Contract version: not stated in the record' });
    assert.deepEqual(contractOf({ contractVersion: '0.2.0' }), { declared: '0.2.0', status: 'known', text: 'Contract version 0.2.0' });
    assert.deepEqual(contractOf({ contractVersion: '0.3.0' }), { declared: '0.3.0', status: 'known', text: 'Contract version 0.3.0' });
    assert.deepEqual(contractOf({ contractVersion: '1.0.0' }), { declared: '1.0.0', status: 'unknown', text: 'Contract version 1.0.0: not one this checker knows' });
    for (const v of [null, 2, '0.2', ' 0.2.0', '', ['0.2.0'], { v: '0.2.0' }]) {
      const c = contractOf({ contractVersion: v });
      assert.equal(c.status, 'unknown', JSON.stringify(v));
      assert.equal(c.declared, typeof v === 'string' ? v : null, JSON.stringify(v));
    }
    assert.match(contractOf({ contractVersion: 'x'.repeat(500) }).text, /^Contract version x{63}…: not one this checker knows$/, 'a long value is cut, never echoed whole');
    assert.equal(contractOf({ contractVersion: '0.2.0\n' }).text, 'Contract version "0.2.0\\n": not one this checker knows', 'anything but printable text as JSON, on one line');
    assert.equal(contractOf({ contractVersion: 2 }).text, 'Contract version 2: not one this checker knows');
    // An inherited name is not the record's own (G31); nor is a schema version or a date a contract version.
    assert.equal(contractOf(Object.create({ contractVersion: '0.2.0' })).status, 'undeclared');
    assert.equal(contractOf({ schemaVersion: '0.2.0', verificationProfile: 'source_capture/1' }).status, 'undeclared');
    for (const v of [null, undefined, [], 'text', 7]) assert.equal(contractOf(v), null, 'no record read, nothing to report');
  });

  // Since stop 4 the sitting's vectors s20 to s43 hold records of the kinds checked by the core alone,
  // which carry the contract's version from their first record (G4): s20 to s31's read 0.2.0, as made,
  // and s32 to s43's, made again, 0.3.0 (the design session, 15 Nov); both known; s44 and s45's 0.4.0 and
  // 1.0.0, unknown, and so partial. The one check that reads it is check 8: relations_need_newer_contract
  // for a record carrying links that declares too early a version, contract_unknown for one it doesn't know.
  it('over every fixture: each debate record read reads undeclared, but s46 and the 1.4.0 debates (s47 to s51, s48 declaring none), 0.3.0; each record of a kind registered at stop 4 reads 0.2.0 or 0.3.0, known, or, in s44 and s45, a version not known, partial; none read reports nothing; and only check 8 reads it', () => {
    assert.ok(folders.length > 80);
    const counts = { undeclared: 0, known: 0, unknown: 0, none: 0, '0.2.0': 0, '0.3.0': 0, debates140: 0, debate140At020: 0 };
    const LATER = new Set(['source_capture', 'reading', 'model_snapshot']);
    for (const f of folders) {
      const r = verifyBundle(f);
      const rel = path.relative(ROOT, f);
      const type = r.declared === null ? null : (JSON.parse(fs.readFileSync(path.join(f, 'bundle.json'), 'utf8')).record || {}).artifactType;
      if (r.contract === null) counts.none++;
      else if (/\/s46-/.test(rel) || (/\/s(4[7-9]|5[01]|8[0-4])-/.test(rel) && !/\/s48-/.test(rel))) {
        // s46 (stop 5a): the debate's base record with two links, declaring 0.3.0, the contract that has them;
        // s47 to s51 (stop 5a, unit 3, G4), the debate sealed at 1.4.0, declaring 0.3.0, but s48, which doesn't;
        // s80 to s84 (stop 5b, unit 2), s47's debate with one change each, declaring 0.3.0.
        assert.deepEqual(r.contract, { declared: '0.3.0', status: 'known', text: 'Contract version 0.3.0' }, rel); counts.known++;
        if (!/\/s46-/.test(rel)) counts.debates140++;
      } else if (/\/s85-/.test(rel)) {
        // s85 (stop 5b, unit 2): a 1.4.0 debate with no links declaring 0.2.0, known (the design session, 19 Nov).
        assert.deepEqual(r.contract, { declared: '0.2.0', status: 'known', text: 'Contract version 0.2.0' }, rel); counts.known++; counts.debate140At020++;
      } else if (LATER.has(type)) {
        // s44 and s45 (stop 4), and from stop 5b s73 to s76: a version this checker doesn't know, said and
        // never passed; s75's a JSON number, said as written and declared as none.
        const k = (/\/(s4[45]|s7[3-6])-/.exec(rel) || [])[1];
        const later = { s44: '0.4.0', s45: '1.0.0', s73: '0.4.0', s74: '0.03.0', s75: 0.3, s76: 'v0.3.0' }[k];
        if (later !== undefined) {
          assert.deepEqual(r.contract, { declared: typeof later === 'string' ? later : null, status: 'unknown', text: `Contract version ${later}: not one this checker knows` }, rel); counts.unknown++;
          // a record with links declaring a version not at or after 0.3.0 fails check 8 (s75, s76); the rest are partial
          assert.equal(r.verdict, ['s75', 's76'].includes(k) ? 'fail' : 'partial', `${rel}: never a pass`);
        } else {
          const v = /\/s(2[0-9]|3[01])-/.test(rel) ? '0.2.0' : '0.3.0';
          assert.deepEqual(r.contract, { declared: v, status: 'known', text: `Contract version ${v}` }, rel); counts.known++; counts[v]++;
        }
      }
      else { assert.deepEqual(r.contract, { declared: null, status: 'undeclared', text: 'Contract version: not stated in the record' }, rel); counts.undeclared++; }
      assert.equal(r.verdict, verdictOf(r.checks), `${rel}: the verdict is the checks' alone`);
      for (const c of r.checks.filter((x) => /contract version/.test(x.reason || ''))) assert.ok(c.id === 'references' && ['relations_need_newer_contract', 'contract_unknown'].includes(c.code), `${rel}: only check 8 reads it`);
    }
    assert.ok(counts.undeclared > 80 && counts.none > 0, JSON.stringify(counts));
    assert.deepEqual([counts['0.2.0'], counts['0.3.0'], counts.unknown, counts.debates140, counts.debate140At020], [12, 28, 6, 9, 1], 's20 to s31 as made; s32 to s43 made again, s59 to s72, s87 and s105 (stop 5b); s44, s45 and s73 to s76 versions not known; s47, s49 to s51 and s80 to s84 the 1.4.0 debates declaring 0.3.0 (s48 declares none: undeclared, and its schema fails); s85 a 1.4.0 debate declaring 0.2.0');
  });
});
