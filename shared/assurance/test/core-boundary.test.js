'use strict';
// The core names no kind's material (the core sitting's stop 2, unit 2; the contract spec's G18 and
// G25). Everything that rests on the debate kind's instrument (its commit-to-snapshot map, its
// carried snapshot, check 6's one claim taken as a hypothesis, the sentences and the capability) is
// its profile's (profiles/symposium-session-assurance.js); the core's files read and render only
// what every kind has, and hand a profile's prepared material on without reading it.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const HERE = path.join(__dirname, '..');
// A file's code with its comments removed, so a comment may still name what the profile does.
const code = (f) => fs.readFileSync(path.join(HERE, f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`\\])\/\/[^\n]*/g, '$1');

describe('the core names no kind\'s material', () => {
  for (const f of ['verify.js', 'kernel.js']) {
    it(`${f} reads no commit map, no snapshot file, no instrument sentence or capability of its own`, () => {
      const c = code(f);
      assert.doesNotMatch(c, /require\(['"]\.\/resolve['"]\)/, 'the map and the resolution are the profile\'s');
      assert.doesNotMatch(c, /instrument\/snapshot\.json/, 'the snapshot file is the profile\'s');
      assert.doesNotMatch(c, /instrumentMatch/, 'the capability is the profile\'s');
      assert.doesNotMatch(c, /the instrument material|commit-to-snapshot map used/, 'the sentences are the profile\'s (G25)');
      // The core may name the bundle format's members only a profile derives, to leave them uncompared
      // when it runs alone (--core-only, unit 2b); it never reads the instrument member's own fields, as
      // check 6's step 5 asks of them (whether bundle.json states a resolution this checker cannot make),
      // which is the profile's.
      assert.doesNotMatch(c, /provenance\.instrument\.(resolution|snapshot|file|note)/, 'check 6\'s step 5 asks the profile');
      assert.doesNotMatch(c, /symposium_session|symposium-session/, 'no kind is named');
    });
  }
  it('the debate kind\'s profile supplies what the core asks of it', () => {
    const p = require('../profiles/symposium-session-assurance');
    for (const hook of ['prepare', 'resolutionUnmade', 'render', 'evaluate', 'instrument02', 'expectedResults']) assert.equal(typeof p[hook], 'function', hook);
    // Its frozen derivations, one per released (format, profile version), are its own (F-28 step 1b):
    // format 0.1's is the profile as frozen in 0.1 (Annex A.7).
    assert.deepEqual(p.frozen.map((f) => [f.bundleVersion, f.version]), [['0.1', '0.1.0'], ['0.2', '0.2.0']]);
    assert.ok(Object.isFrozen(p.frozen));
    for (const f of p.frozen) assert.ok(Object.isFrozen(f), f.version);
  });
});
