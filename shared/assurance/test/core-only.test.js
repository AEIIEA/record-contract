'use strict';
// A checker implementing only the core (the contract spec's open question Q1 and gap G18; the core
// sitting's stop 2, unit 2b; the design session's answers of 9 Nov): the nine core checks, the kind's
// schemas from its registry row, and each check of the kind's profile reported not checked with its
// own code, core_only ("not recomputed: this checker implements the core only"), never the code for
// evidence not kept. Checks 6 and 8, where the core's part agrees, leave the profile's part (the
// members only the profile derives; the commit only it reads) and say so with the same code. The rule,
// as the design session holds it, over every fixture:
// - it never passes a record whose kind has a profile;
// - on every check it runs, its status is the full checker's;
// - where the two verdicts differ, every failing check in the full result is one it skipped.
// The fixtures where the full checker fails and it doesn't are named below (and in NOTE.md).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { verifyBundle } = require('../verify');
const { parseMap } = require('../resolve');
const { PROFILE_REGISTRY } = require('../profiles/registry');
const { CODES } = require('../lib/result');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const EXCERPT = parseMap(fs.readFileSync(path.join(ROOT, 'assurance', 'fixtures', 'historical', 'commits-excerpt.json')));
// The profile module a full result ran under, by its name.
const profileOf = (r) => (r.profile ? Object.values(PROFILE_REGISTRY).map((e) => e.versions[e.current]).find((p) => p.name === r.profile.name) : null);

const folders = [];
const walk = (d) => { const names = fs.readdirSync(d, { withFileTypes: true }); if (names.some((n) => n.isFile() && n.name === 'bundle.json')) { folders.push(d); return; } for (const n of names) if (n.isDirectory()) walk(path.join(d, n.name)); };
walk(path.join(ROOT, 'assurance', 'fixtures'));
folders.sort();

// Where the full checker fails and the core-only checker says partial: each failure the profile's.
const FAIL_ONLY_ON_THE_PROFILE = Object.freeze([
  'n25-projection-verdict-label-raised', 'n26-projection-profile-version-lowered',
  'n41-profile-snapshot-of-another-commit', 'n42-profile-snapshot-missing', 'n43-profile-instrument-field-differs',
  'n44-profile-condition-hash-differs', 'n45-profile-canonical-abnormal-ending', 'n46-profile-canonical-unsettled',
  'n47-profile-invariant-final-audit-note-missing', 'n56-profile-commit-absent', 'n57-profile-instrument-block-absent',
  'n58-profile-structural-guidance-empty', 'n59-profile-auditor-key-absent', 'n60-profile-request-fallbacks-zero-entry',
  'n61-v0.1-snapshot-removed-projection-kept', 'n72-g9-numbers-hashed-by-a-careless-port', 'n73-g9-text-hashed-by-a-careless-port',
  // Stop 5b's outside read (22 Nov): the codes no case expected, each raised by a check resting on the profile.
  's100-g34-commit-mismatch', 's101-g34-snapshot-unreadable', 's102-g34-snapshot-not-expected', 's103-g34-snapshot-malformed', 's104-g34-stop-reason-absent',
]);

describe('a checker implementing only the core (--core-only)', () => {
  it('its code is its own: not recomputed, never evidence not kept', () => {
    assert.equal(CODES.core_only.text, 'not recomputed: this checker implements the core only');
    assert.deepEqual(CODES.core_only.statuses, ['not_checked']);
  });

  it('over every fixture: never a pass; on every check it runs, the full checker\'s status; where the verdicts differ, every failing check in the full result is one it skipped', () => {
    assert.ok(folders.length > 80);
    const failOnlyOnTheProfile = [];
    for (const f of folders) {
      const full = verifyBundle(f, { pinned: EXCERPT });
      const core = verifyBundle(f, { pinned: EXCERPT, coreOnly: true });
      const rel = path.relative(ROOT, f);
      assert.equal(core.coreOnly, true, rel);
      assert.equal(core.profile, null, `${rel}: no profile is run`);
      if (full.profile) {
        const profile = profileOf(full);
        assert.notEqual(core.verdict, 'pass', `${rel}: a kind with a profile is never passed by the core alone`);
        assert.deepEqual(core.profileNotRun, { name: profile.name, version: profile.version }, rel);
        for (const id of profile.checkIds) {
          const c = core.checks.find((x) => x.id === id);
          assert.deepEqual([c.status, c.code], ['not_checked', 'core_only'], `${rel}: ${id}`);
        }
        // Checks 6 and 8 never pass while the profile's part is left.
        for (const id of ['projection-consistency', 'references']) assert.notEqual(core.checks.find((x) => x.id === id).status, 'pass', `${rel}: ${id}`);
      } else assert.ok(!core.checks.some((c) => c.code === 'core_only'), `${rel}: with no profile, nothing is left to one`);
      const skipped = new Set(core.checks.filter((c) => c.code === 'core_only').map((c) => c.id));
      for (const c of core.checks) {
        if (skipped.has(c.id)) continue;
        assert.equal(c.status, full.checks.find((x) => x.id === c.id).status, `${rel}: ${c.id}, run by the core-only checker, has the full checker's status`);
      }
      assert.deepEqual(core.checks.map((c) => c.id), full.checks.map((c) => c.id), `${rel}: the same checks, in the same order`);
      if (core.verdict !== full.verdict) {
        for (const c of full.checks.filter((x) => x.status === 'fail')) assert.ok(skipped.has(c.id), `${rel}: the full checker fails ${c.id} (${c.code}), which the core-only checker ran`);
        if (full.verdict === 'fail') failOnlyOnTheProfile.push(path.basename(f));
      }
    }
    assert.deepEqual(failOnlyOnTheProfile.sort(), [...FAIL_ONLY_ON_THE_PROFILE]);
  });

  it('every core check that doesn\'t rest on the profile gives the full checker\'s very status and code', () => {
    for (const f of folders) {
      const full = verifyBundle(f, { pinned: EXCERPT });
      const core = verifyBundle(f, { pinned: EXCERPT, coreOnly: true });
      for (const c of full.checks.filter((x) => ['bundle-integrity', 'record-bytes', 'commitment', 'identity', 'key', 'schema'].includes(x.id))) {
        const o = core.checks.find((x) => x.id === c.id);
        assert.deepEqual([o.status, o.code], [c.status, c.code], `${path.relative(ROOT, f)}: ${c.id}`);
      }
    }
  });

  it('the command line takes --core-only', () => {
    const fixture = folders.find((f) => f.includes(path.join('proving-ground', 'bundle-v0.2')));
    const r = spawnSync(process.execPath, [path.join(__dirname, '..', 'bin', 'aeiiea-verify.js'), '--core-only', fixture], { encoding: 'utf8' });
    const out = JSON.parse(r.stdout);
    assert.equal(out.coreOnly, true);
    assert.equal(out.verdict, 'partial');
    assert.equal(r.status, 2, 'partial');
  });
});
