'use strict';
// The browser copy and the command-line verifier give the same result
// (roadmap Phase 1B, step 2): every fixture bundle, under the same map, runs
// through verifyBundle under Node and through verifyFiles in the browser
// copy loaded in a bare context, and the two results are equal in every
// field: verdict, profile, declared, map, each check's id, status, code and
// reason, established and notEstablished with their kinds, the flags and
// the custody. Then the same for mutated copies held in memory (an altered
// byte, a missing file, an edited bundle.json, a false flag, no map), and
// for the pinned-release path, which only the browser copy can take here
// (a working branch carries no map).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const F = require('./_fixture');
const { verifyBundle, verifyFiles, readTree } = require('../verify');
const { parseMap } = require('../resolve');
const { sha256Hex, buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
const { OUT, GLOBAL_NAME } = require('../browser/build');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const BUNDLES = [
  'assurance/fixtures/proving-ground/bundle',
  'assurance/fixtures/proving-ground/bundle-v0.2',
  'assurance/fixtures/historical/bundle-v0.2',
].flatMap((d) => fs.readdirSync(path.join(ROOT, d)).filter((n) => n.startsWith('aeiiea-bundle-')).map((n) => path.join(ROOT, d, n)));

function loadBrowserCopy() {
  const sandbox = { TextEncoder, TextDecoder };
  vm.createContext(sandbox);
  vm.runInContext(fs.readFileSync(OUT, 'utf8'), sandbox, { filename: 'aeiiea-verify.browser.js' });
  return sandbox[GLOBAL_NAME];
}
const plain = (x) => JSON.parse(JSON.stringify(x));
const EXCERPT = fs.readFileSync(F.EXCERPT_FILE);

// Under Node, the excerpt as an explicit map; in the browser copy, the same
// bytes parsed there. The results must then agree in every field.
function both(api, files, name) {
  const node = verifyFiles(files, { name, pinned: parseMap(EXCERPT) });
  const browser = api.verifyFiles(files, { name, pinned: api.parseMap(new Uint8Array(EXCERPT)) });
  return { node: plain(node), browser: plain(browser) };
}

describe('the browser copy equals the command-line verifier', () => {
  const api = loadBrowserCopy();
  assert.ok(BUNDLES.length >= 6, `the fixture bundles are there (${BUNDLES.length})`);

  for (const dir of BUNDLES) {
    it(`on ${path.relative(ROOT, dir)}`, () => {
      const node = plain(verifyBundle(dir, { pinned: parseMap(EXCERPT) }));
      const browser = plain(api.verifyFiles(readTree(dir), { name: path.basename(dir), pinned: api.parseMap(new Uint8Array(EXCERPT)) }));
      assert.deepEqual(browser, node);
      assert.ok(['pass', 'partial'].includes(node.verdict), `the fixture verifies (${node.verdict})`);
    });
  }

  it('on mutated copies in memory: an altered byte, a missing file, an edited bundle.json, a false flag, an unknown type', () => {
    const base = readTree(F.BUNDLE_V02_DIR);
    const recordPath = [...base.keys()].find((p) => p.startsWith('record/'));
    const mutate = (fn) => { const m = new Map(base); fn(m); return m; };
    const regen = (m) => { m.delete(CHECKSUMS_FILE); m.set(CHECKSUMS_FILE, buildChecksums(m)); return m; };
    const editJson = (m, p, fn) => { const o = JSON.parse(m.get(p).toString('utf8')); fn(o); m.set(p, Buffer.from(JSON.stringify(o, null, 2) + '\n')); };
    const cases = {
      'one byte of the record changed, checksums regenerated': regen(mutate((m) => { const b = Buffer.from(m.get(recordPath)); b[b.indexOf('"') + 1] ^= 1; m.set(recordPath, b); })),
      'one byte of the record changed, checksums left': mutate((m) => { const b = Buffer.from(m.get(recordPath)); b[b.length - 2] ^= 1; m.set(recordPath, b); }),
      'the snapshot removed': mutate((m) => m.delete('instrument/snapshot.json')),
      'the index line removed': mutate((m) => { for (const p of [...m.keys()]) if (p.startsWith('index/')) m.delete(p); }),
      'bundle.json\'s verdict edited': regen(mutate((m) => editJson(m, 'bundle.json', (o) => { o.verification.verdict = 'fail'; }))),
      'bundle.json claims a signature': regen(mutate((m) => editJson(m, 'bundle.json', (o) => { o.assurance.publisherSignature = true; }))),
      'bundle.json picks another profile': regen(mutate((m) => editJson(m, 'bundle.json', (o) => { o.verification.profile = 'another'; }))),
      'the record\'s type is unknown': regen(mutate((m) => { const o = JSON.parse(m.get(recordPath).toString('utf8')); o.artifactType = 'unknown_type'; m.set(recordPath, Buffer.from(JSON.stringify(o))); })),
      'bundle.json unreadable': regen(mutate((m) => m.set('bundle.json', Buffer.from('{ not json')))),
      'the folder empty': new Map(),
    };
    for (const [name, files] of Object.entries(cases)) {
      const { node, browser } = both(api, files, name);
      assert.deepEqual(browser, node, name);
      assert.notEqual(node.verdict, 'pass', `${name}: not a pass (${node.verdict})`);
    }
  });

  it('with no map, and with a map in which the commit is not covered', () => {
    const files = readTree(F.BUNDLE_V02_DIR);
    for (const pinnedBytes of [null, Buffer.from(JSON.stringify({ mapVersion: '0.1', path: 'symposium/src/instrument-fingerprints.json', scope: { heads: ['a'.repeat(40)] }, commits: { ['a'.repeat(40)]: 'absent' } }))]) {
      const nodePinned = pinnedBytes ? parseMap(pinnedBytes) : { map: null, error: 'absent' };
      const browserPinned = pinnedBytes ? api.parseMap(new Uint8Array(pinnedBytes)) : { map: null, error: 'absent' };
      const node = plain(verifyFiles(files, { name: 'x', pinned: nodePinned }));
      const browser = plain(api.verifyFiles(files, { name: 'x', pinned: browserPinned }));
      assert.deepEqual(browser, node);
      assert.equal(node.verdict, 'unresolved');
    }
  });

  it('the pinned-release path: the map installed before the first verification is the one a result names, with its digest', () => {
    // A fresh copy, since the verifier reads its pinned map once.
    const fresh = loadBrowserCopy();
    const files = readTree(F.BUNDLE_V02_DIR);
    const installed = fresh.installPinnedMap(new Uint8Array(EXCERPT));
    assert.equal(installed.error, null);
    assert.equal(installed.digest, sha256Hex(EXCERPT));
    const browser = plain(fresh.verifyFiles(files, { name: 'x' }));
    assert.equal(browser.map.origin, 'pinned-release');
    assert.equal(browser.map.status, 'loaded');
    assert.equal(browser.map.digest, sha256Hex(EXCERPT));
    // Everything else equals Node's explicit-override result, less the three
    // marks an explicit map adds: the map's origin, the not-established line
    // that says the map was supplied by the caller, and the source check's
    // note of it in its reason and detail.
    const node = plain(verifyFiles(files, { name: 'x', pinned: parseMap(EXCERPT) }));
    assert.equal(node.map.origin, 'explicit-override');
    node.map.origin = 'pinned-release';
    const i = node.notEstablished.findIndex((t) => t.startsWith('that the commit-to-snapshot map used is the repository\'s own history'));
    assert.ok(i >= 0);
    node.notEstablished.splice(i, 1); node.notEstablishedKinds.splice(i, 1);
    const source = node.checks.find((c) => c.id === 'source');
    const suffix = /; resolved with a commit-to-snapshot map supplied by the caller \(sha256:[0-9a-f]{8}\), not this verifier's own$/;
    assert.match(source.reason, suffix);
    source.reason = source.reason.replace(suffix, '');
    assert.equal(source.detail.map, 'explicit-override'); delete source.detail.map;
    assert.deepEqual(browser, node);
    assert.equal(browser.verdict, 'pass');
  });

  it('a copy with no map installed names pinned-release, absent, and reports the record unresolved', () => {
    const fresh = loadBrowserCopy();
    const r = plain(fresh.verifyFiles(readTree(F.BUNDLE_V02_DIR), { name: 'x' }));
    assert.deepEqual(r.map, { origin: 'pinned-release', status: 'absent', digest: null, heads: null, commits: 0 });
    assert.equal(r.verdict, 'unresolved');
  });

  it('the whole browser path: the downloaded .tar.gz, gunzipped, read by the copy\'s own archive reader, verified; the same result as the folder', () => {
    const files = readTree(F.BUNDLE_V02_DIR);
    const gz = require('../lib/tar').tarGz(files, { root: 'aeiiea-bundle-x', mtime: 0 });
    const unpacked = api.readArchive(new Uint8Array(require('node:zlib').gunzipSync(gz)));
    assert.deepEqual([...unpacked.keys()].sort(), [...files.keys()].sort());
    const browser = plain(api.verifyFiles(unpacked, { name: 'x', pinned: api.parseMap(new Uint8Array(EXCERPT)) }));
    // The same bytes, as Node's own Map of Buffers, through the command line's verifier.
    const node = plain(verifyFiles(new Map([...unpacked].map(([p, b]) => [p, Buffer.from(b)])), { name: 'x', pinned: parseMap(EXCERPT) }));
    const folder = plain(verifyFiles(files, { name: 'x', pinned: parseMap(EXCERPT) }));
    assert.deepEqual(browser, node);
    assert.deepEqual(browser, folder);
    assert.equal(browser.verdict, 'pass');
    assert.throws(() => api.readArchive(new Uint8Array(1024).fill(1)), /not a tar header/);
  });

  it('raw Uint8Arrays from a page are accepted as file bytes and as a map', () => {
    const raw = new Map([...readTree(F.BUNDLE_V02_DIR)].map(([p, b]) => [p, new Uint8Array(b)]));
    const r = plain(api.verifyFiles(raw, { name: 'x', pinned: api.parseMap(new Uint8Array(EXCERPT)) }));
    assert.equal(r.verdict, 'pass');
    assert.equal(r.map.digest, sha256Hex(EXCERPT));
  });
});
