'use strict';
// The checker's releases (releases.json; the owner, 30 Oct, item 4): the list names the code as it
// is. Its newest release is the checker's own number, its fingerprint the SHA-256 of the one-file
// build served to the browser, and its schemas the ones the checker applies; numbers rise; a release
// is either not live yet (no effective time, map or code commit) or live with all three, and only the
// newest may be not live yet. A change to the checker that isn't in the list fails here.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { VERIFIER, KNOWN_CONTRACT_VERSIONS } = require('../verify');
const { CORE_PINS } = require('../schemas/store');
const { selectProfile } = require('../profiles/registry');

const HERE = path.join(__dirname, '..');
const LIST = JSON.parse(fs.readFileSync(path.join(HERE, 'releases.json'), 'utf8'));
const sha = (b) => `sha256:${crypto.createHash('sha256').update(b).digest('hex')}`;
const semver = (v) => v.split('.').map(Number);
const later = (a, b) => { const [x, y] = [semver(a), semver(b)]; for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i]; return false; };

describe('the checker\'s releases (releases.json): the list names the code as it is', () => {
  const newest = LIST.releases[LIST.releases.length - 1];

  it('its newest release is the checker\'s own number', () => {
    assert.equal(VERIFIER.name, 'aeiiea-verify');
    assert.equal(newest.version, VERIFIER.version);
  });
  it('its fingerprint is the SHA-256 of the one-file build the browser is served', () => {
    assert.equal(newest.fingerprint, sha(fs.readFileSync(path.join(HERE, 'browser', 'aeiiea-verify.browser.js'))), 'the checker changed: rebuild the browser copy and name it in releases.json');
  });
  it('its schemas are the ones the checker applies with no kind, and to the debate kind\'s 1.3.0 records (each read by its own version; 1.4.0\'s pair, listed from 0.6.0, is the kind\'s row\'s)', () => {
    assert.deepEqual(newest.schemas, { ...CORE_PINS });
    assert.deepEqual(newest.schemas, { ...require('../kinds').schemasFor('symposium_session', '1.3.0') });
  });
  it('its witness reader is the native module the repository ships, by its toolchain and digests (HASHES.json)', () => {
    const h = JSON.parse(fs.readFileSync(path.join(HERE, 'witness', 'native', 'HASHES.json'), 'utf8'));
    assert.deepEqual(newest.witnessReader, { toolchain: h.toolchain, module: `sha256:${h.module.sha256}`, runtime: `sha256:${h.runtime.sha256}` });
  });
  it('it names the versions of the written contract the checker knows, and every release from 0.3.1 names its own (G4)', () => {
    assert.deepEqual(newest.contracts, [...KNOWN_CONTRACT_VERSIONS]);
    for (const r of LIST.releases) {
      if (!later(r.version, '0.3.0')) { assert.equal(r.contracts, undefined, `${r.version} read no contract version`); continue; }
      assert.ok(Array.isArray(r.contracts) && r.contracts.length && r.contracts.every((v) => /^\d+\.\d+\.\d+$/.test(v)), `${r.version}: the contract versions it knows`);
    }
  });
  it('numbers rise; each says what changed; a release is live with its time, map and commit, or not yet, and only the newest may be not yet', () => {
    for (let i = 1; i < LIST.releases.length; i++) assert.ok(later(LIST.releases[i].version, LIST.releases[i - 1].version), `${LIST.releases[i].version} after ${LIST.releases[i - 1].version}`);
    LIST.releases.forEach((r, i) => {
      assert.match(r.version, /^\d+\.\d+\.\d+$/);
      assert.match(r.fingerprint, /^sha256:[0-9a-f]{64}$/);
      assert.ok(Array.isArray(r.changes) && r.changes.length && r.changes.every((c) => typeof c === 'string' && c.length > 10), `${r.version}: what changed`);
      const live = [r.effectiveAt, r.map, r.codeCommit];
      if (live.every((x) => x === null)) { assert.equal(i, LIST.releases.length - 1, `${r.version}: only the newest may be not live yet`); return; }
      assert.match(r.effectiveAt, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/, `${r.version}: its effective time`);
      assert.match(r.map, /^sha256:[0-9a-f]{64}$/, `${r.version}: its map`);
      assert.match(r.codeCommit, /^[0-9a-f]{40}$/, `${r.version}: its code commit`);
    });
  });
});
