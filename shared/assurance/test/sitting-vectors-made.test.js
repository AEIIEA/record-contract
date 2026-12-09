'use strict';
// The core sitting's vectors are made by code, and today's code makes each one's bytes again (the
// outside read of stop 4, F-02 and Codex F4): `make.js --check` fails on any byte that differs or any
// vector not made, and this test runs it. Each maker stamps the checker its vector was made under
// (bundle.json's verification.verifier), so a new checker release doesn't move a kept vector's bytes.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const SITTING = path.join(ROOT, 'assurance', 'fixtures', 'conformance-sitting');
const MAKE = path.join(SITTING, 'make.js');
const { MAKERS, COVERAGE, ARCHIVES, MAPS, check } = require(MAKE);

describe('the sitting\'s vectors, made again by today\'s code (make.js --check)', () => {
  it('every vector, coverage file, archive and map here is made again byte for byte; the command exits 0', () => {
    const r = spawnSync(process.execPath, [MAKE, '--check'], { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
    assert.equal(r.status, 0, r.stdout + r.stderr);
    const lines = r.stdout.trim().split('\n');
    assert.equal(lines.length, Object.keys(MAKERS).length + Object.keys(COVERAGE).length + Object.keys(ARCHIVES).length + Object.keys(MAPS).length);
    assert.deepEqual(lines.filter((l) => !/: today's code makes the same bytes$/.test(l)), []);
  });

  it('a byte that differs, or a vector not here, is counted, and the command says so and exits 1', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sitting-vectors-'));
    try {
      fs.cpSync(SITTING, tmp, { recursive: true });
      const changed = path.join(tmp, 'bundles', 's02-g11-generated-at-not-iso', 'VERIFY.md');
      fs.appendFileSync(changed, ' ');
      fs.rmSync(path.join(tmp, 'bundles', 's46-g23-two-links-one-target-not-carried'), { recursive: true });
      const r = check(tmp);
      assert.equal(r.differs, 2);
      assert.ok(r.lines.includes('s02-g11-generated-at-not-iso: today\'s code makes other bytes; the kept ones stand'));
      assert.ok(r.lines.includes('s46-g23-two-links-one-target-not-carried: not made yet'));
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
    const src = fs.readFileSync(MAKE, 'utf8');
    assert.match(src, /if \(r\.differs\) \{ console\.log\(`\$\{r\.differs\} differ or are missing`\); process\.exitCode = 1; \}/, 'the command exits 1 when any differs');
  });

  it('each bundle carries the checker its vector was made under: s01 0.2.0 (step 2), s20 to s45 0.5.0 (stop 4), s46 0.6.0 (stop 5a); s56 and s58 (stop 5b) the base\'s own, 0.2.0, their bundle.json not made again; s59 to s85 0.7.0 (stop 5b, unit 2)', () => {
    const stamp = (id) => JSON.parse(fs.readFileSync(path.join(SITTING, 'bundles', id, 'bundle.json'), 'utf8')).verification.verifier.version;
    assert.equal(stamp('s01-g29-key-part-not-text'), '0.2.0');
    for (const id of Object.keys(MAKERS).filter((k) => /^s(2[0-9]|3[0-9]|4[0-5])-/.test(k))) assert.equal(stamp(id), '0.5.0', id);
    assert.equal(stamp('s46-g23-two-links-one-target-not-carried'), '0.6.0');
    for (const id of ['s56-g27-compared-member-edited', 's58-g32-checksums-not-utf-8']) assert.equal(stamp(id), '0.2.0', id);
    // s59 to s85 that the generator made again; s70 to s72's and s73's files changed after keep the stamp
    const unit2 = Object.keys(MAKERS).filter((k) => /^s(59|6[0-9]|7[0-9]|8[0-5])-/.test(k));
    assert.equal(unit2.length, 27);
    for (const id of unit2.filter((k) => !/^s(77|78|79)-/.test(k))) assert.equal(stamp(id), '0.7.0', id);
    for (const id of unit2.filter((k) => /^s(77|78|79)-/.test(k))) assert.equal(stamp(id), '0.2.0', `${id}: the base's own bundle.json`);
    // s86 and s87 (stop 5b, unit 5, kept from the fuzz test): the base's own bundle.json, laid out again; and a
    // receipt bundled again by the generator of 0.7.0.
    assert.equal(stamp('s86-g26-bundle-json-another-layout'), '0.2.0');
    assert.equal(stamp('s87-g23-receipt-words-changed-sealed-again'), '0.7.0');
  });
});
