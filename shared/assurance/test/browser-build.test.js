'use strict';
// The verifier's browser copy (browser/aeiiea-verify.browser.js) is current,
// is a function of the sources alone, wraps the sources unchanged, and needs
// nothing of Node: it loads in a bare context with only TextEncoder and
// TextDecoder, and exposes the api the page uses (roadmap Phase 1B, step 2).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { build, OUT, GLOBAL_NAME, VIRTUAL_ROOT } = require('../browser/build');
const { PUBLISHED, CORE_PINS, storeFile, readPublished } = require('../schemas/store');
const { VERIFIER, CORE_CHECK_IDS } = require('../verify');

const ROOT = path.resolve(__dirname, '..');

function loadBare(source) {
  const sandbox = { TextEncoder, TextDecoder };
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox, { filename: 'aeiiea-verify.browser.js' });
  return sandbox;
}

describe('the verifier\'s browser copy', () => {
  it('is current: regenerating it from the sources changes nothing (else run node shared/assurance/browser/build.js)', () => {
    const committed = fs.readFileSync(OUT, 'utf8');
    assert.equal(build(), committed, 'shared/assurance/browser/aeiiea-verify.browser.js is stale; regenerate with node shared/assurance/browser/build.js and commit it with the change');
  });

  it('is deterministic: two builds are identical', () => {
    assert.equal(build(), build());
  });

  it('wraps every source it names unchanged, byte for byte', () => {
    const text = fs.readFileSync(OUT, 'utf8');
    const named = /^\/\/ Sources: (.+)\.$/m.exec(text);
    assert.ok(named, 'the header names its sources');
    const sources = named[1].split(', ');
    for (const must of ['verify.js', 'kernel.js', 'resolve.js', 'profiles/registry.js', 'profiles/symposium-session-assurance.js', 'lib/hash.js', 'lib/result.js', 'lib/compare.js', 'lib/json-schema-subset.js', 'lib/sha256.js', 'lib/untar.js', 'witness/native/reading.js', 'witness/coverage.js', 'witness/snapshot.js', 'witness/receipts.js']) {
      assert.ok(sources.includes(must), `${must} is bundled`);
    }
    for (const rel of sources) {
      const src = fs.readFileSync(path.join(ROOT, rel), 'utf8');
      assert.ok(text.includes(`\n${src}\n};`), `${rel} appears unchanged`);
    }
    // Every published schema, and nothing but them, by the store's own list (U2).
    const embedded = [...text.matchAll(/^FILES\["([^"]+)"\] = /gm)].map((m) => m[1]);
    assert.deepEqual(embedded, Object.keys(PUBLISHED).sort().map((fp) => `${VIRTUAL_ROOT}/schemas/${storeFile(fp)}`));
    for (const fingerprint of Object.keys(PUBLISHED)) {
      const rel = `schemas/${storeFile(fingerprint)}`;
      assert.ok(text.includes(JSON.stringify(fs.readFileSync(path.join(ROOT, rel), 'utf8'))), `${rel} is embedded as its exact text`);
    }
  });

  it('needs nothing of Node: loads in a bare context with TextEncoder and TextDecoder only, and never touches process, require or fs', () => {
    const text = fs.readFileSync(OUT, 'utf8');
    const sandbox = loadBare(text);
    const api = sandbox[GLOBAL_NAME];
    assert.ok(api, `exposes globalThis.${GLOBAL_NAME}`);
    assert.deepEqual(JSON.parse(JSON.stringify(api.verifier)), VERIFIER);
    assert.deepEqual([...api.CORE_CHECK_IDS], [...CORE_CHECK_IDS]);
    assert.equal(typeof api.verifyFiles, 'function');
    assert.equal(typeof api.installPinnedMap, 'function');
    assert.equal(typeof api.parseMap, 'function');
    assert.equal(typeof api.sha256Hex, 'function');
    assert.equal(typeof api.readArchive, 'function');
    assert.equal(sandbox.Buffer, undefined, 'the Buffer shim does not leak into the page');
    assert.equal(sandbox.require, undefined);
    assert.equal(sandbox.process, undefined);
    // Outside the wrapped sources, the prelude and api name no Node global.
    const prelude = text.slice(0, text.indexOf('var MODULES'));
    const epilogue = text.slice(text.lastIndexOf('// ---- require'));
    for (const part of [prelude, epilogue]) {
      assert.doesNotMatch(part, /\bprocess\b/);
      assert.doesNotMatch(part, /\brequire\(['"]node:/);
    }
  });

  it('its Buffer behaves as Node\'s for what the verifier uses', () => {
    const api = loadBare(fs.readFileSync(OUT, 'utf8'))[GLOBAL_NAME];
    const B = api.Buffer;
    const text = 'Λ Ξ I I Ξ Λ — “quotes”, ünïcödé, 日本';
    const b = B.from(text);
    assert.equal(b.toString('utf8'), text);
    assert.equal(b.toString(), text);
    assert.equal(b.length, Buffer.byteLength(text));
    assert.equal(B.byteLength(text), Buffer.byteLength(text));
    assert.ok(B.isBuffer(b));
    assert.ok(!B.isBuffer(new Uint8Array(3)));
    assert.ok(b.equals(B.from(Buffer.from(text))));
    assert.ok(!b.equals(B.from(text + ' ')));
    assert.equal(B.alloc(3, 0).length, 3);
    assert.equal(B.from(new Uint8Array([0, 255, 16])).toString('hex'), '00ff10');
    assert.ok(B.isBuffer(b.subarray(1, 4)), 'a view stays a Buffer');
    // base64url both ways, as Node gives and takes it (the witnessed inventory's version identities).
    for (const s of ['', 'f', 'fo', 'foo', 'foob', 'fooba', 'foobar', text, '\u0000ÿþ']) assert.equal(B.from(s).toString('base64url'), Buffer.from(s).toString('base64url'), JSON.stringify(s));
    for (const e of ['', 'Zg', 'Zm8', 'Zm9v', 'Zm9vYg', 'Zm9vYmE', 'Zm9vYmFy', 'QR', 'QUE', 'Q', 'QQ==', '_-', 'Pz8_Pw', '4pyT', 'wA', '-A', 'QQ-']) assert.equal(B.from(e, 'base64url').toString('hex'), Buffer.from(e, 'base64url').toString('hex'), e);
    // An ArrayBuffer window, as Buffer.from(arrayBuffer, byteOffset, length) takes it.
    const ab = new Uint8Array([1, 2, 3, 4, 5]).buffer;
    assert.equal(B.from(ab, 1, 3).toString('hex'), '020304');
    assert.equal(B.from(ab).toString('hex'), '0102030405');
    const sample = readPublished(CORE_PINS['envelope.schema.json']);
    assert.equal(api.sha256Hex(new Uint8Array(sample)), require('../lib/hash').sha256Hex(sample), 'the hash shim equals node:crypto');
  });
});
