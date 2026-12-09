'use strict';
// The licence files (stop 5b, unit 4; the spec's §10, G20; the owner's decisions of 22 Oct, confirmed 18
// Nov; the design session's answer 5, 21 Nov): the text CC BY 4.0, the vectors CC0 1.0, the checker's code
// Apache 2.0, each its licensor's own text unchanged, and each covering only what is the lab's. These hold
// each text to its digest, every copy in the tree to the same bytes, and each scope's exclusions to what
// the tree carries: a new vendored module, or a new bundle carrying the Durham original, fails here until
// its scope names it.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const at = (...p) => path.join(ROOT, ...p);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const text = (...p) => fs.readFileSync(at(...p), 'utf8');
// A scope's words with its line breaks read as spaces, as Markdown reads them.
const prose = (...p) => text(...p).replace(/\s+/g, ' ');

// Each licensor's text, by its file in assurance/licences/, its size and its SHA-256, as downloaded on 21
// Nov 2026 (the three licences) or taken from the Go 1.27.3 distribution (Go's).
const TEXTS = Object.freeze({
  'CC-BY-4.0.txt': { bytes: 18657, sha256: '9ba9550ad48438d0836ddab3da480b3b69ffa0aac7b7878b5a0039e7ab429411', first: 'Attribution 4.0 International' },
  'CC0-1.0.txt': { bytes: 7048, sha256: 'a2010f343487d3f7618affe54f789f5487602331c0a8d03f49e9a7c547cf0499', first: 'Creative Commons Legal Code' },
  'Apache-2.0.txt': { bytes: 11358, sha256: 'cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30', first: 'Apache License' },
  'Go-LICENSE.txt': { bytes: 1453, sha256: '911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad', first: 'Copyright 2009 The Go Authors.' },
});
// Every copy in the tree, and the text it must be byte for byte.
const COPIES = Object.freeze({
  'shared/assurance/LICENSE': 'Apache-2.0.txt',
  'shared/assurance/witness/native/LICENSE-go.txt': 'Go-LICENSE.txt',
  'assurance/fixtures/conformance-v0.1/LICENSE': 'CC0-1.0.txt',
  'assurance/fixtures/conformance-sitting/LICENSE': 'CC0-1.0.txt',
});
const DURHAM = 'b87471c4abee2acf437f7d7bd20c45eb19dfa6ad5ad5ef906eaffc33e20f9157';
const SITTING = at('assurance', 'fixtures', 'conformance-sitting', 'bundles');
const bundlesWhere = (test) => fs.readdirSync(SITTING).filter((id) => test(path.join(SITTING, id))).map((id) => id.slice(0, 3)).sort();

describe('the licence texts, as their licensors publish them (stop 5b, unit 4)', () => {
  it('each is its licensor\'s text, unchanged: its size and SHA-256 as downloaded, and nothing else in the folder but the README', () => {
    const dir = at('assurance', 'licences');
    assert.deepEqual(fs.readdirSync(dir).sort(), [...Object.keys(TEXTS), 'README.md'].sort());
    for (const [file, want] of Object.entries(TEXTS)) {
      const b = fs.readFileSync(path.join(dir, file));
      assert.deepEqual([b.length, sha(b)], [want.bytes, want.sha256], file);
      assert.ok(b.toString('utf8').trimStart().startsWith(want.first), `${file} begins as its licensor's does`);
    }
  });
  it('the README states each one\'s source, size and digest as the test pins them', () => {
    const md = text('assurance', 'licences', 'README.md');
    for (const [file, want] of Object.entries(TEXTS)) {
      const row = md.split('\n').find((l) => l.startsWith(`| \`${file}\` |`));
      assert.ok(row, file);
      assert.ok(row.includes(`\`${want.sha256}\``) && row.includes(want.bytes.toLocaleString('en-US')), `${file}: ${row}`);
    }
    for (const host of ['https://creativecommons.org/licenses/by/4.0/legalcode.txt', 'https://creativecommons.org/publicdomain/zero/1.0/legalcode.txt', 'https://www.apache.org/licenses/LICENSE-2.0.txt']) assert.ok(md.includes(host), host);
  });
  it('every copy in the tree is its text byte for byte', () => {
    for (const [copy, file] of Object.entries(COPIES)) assert.ok(fs.readFileSync(at(copy)).equals(fs.readFileSync(at('assurance', 'licences', file))), copy);
  });
  it('the checker\'s package says Apache-2.0, where it said UNLICENSED (G20)', () => {
    assert.equal(JSON.parse(text('shared', 'assurance', 'package.json')).license, 'Apache-2.0');
  });
});

describe('each licence covers only what is the lab\'s: its scope names what it does not cover, and the tree agrees', () => {
  it('the code: every vendored Go module carries its own licence and is named; the Go distribution\'s loader and the compiled reader are named', () => {
    const scope = prose('shared', 'assurance', 'LICENSE-SCOPE.md');
    const vendor = at('shared', 'assurance', 'witness', 'native', 'go', 'vendor');
    const modules = [];
    for (const host of fs.readdirSync(vendor, { withFileTypes: true }).filter((e) => e.isDirectory())) {
      for (const owner of fs.readdirSync(path.join(vendor, host.name), { withFileTypes: true }).filter((e) => e.isDirectory())) {
        for (const mod of fs.readdirSync(path.join(vendor, host.name, owner.name), { withFileTypes: true }).filter((e) => e.isDirectory())) modules.push(`${host.name}/${owner.name}/${mod.name}`);
      }
    }
    assert.deepEqual(modules.sort(), ['github.com/digitorus/pkcs7', 'github.com/digitorus/timestamp']);
    for (const m of modules) {
      assert.ok(fs.existsSync(path.join(vendor, m, 'LICENSE')), `${m} carries its own licence`);
      assert.ok(scope.includes(`witness/native/go/vendor/${m}/`), `the scope names ${m}`);
    }
    for (const f of ['witness/native/wasm_exec.js', 'witness/native/verify.wasm', 'witness/native/LICENSE-go.txt']) {
      assert.ok(fs.existsSync(at('shared', 'assurance', f)), f);
      assert.ok(scope.includes(`\`${f}\``), `the scope names ${f}`);
    }
    assert.match(fs.readFileSync(at('shared', 'assurance', 'witness', 'native', 'wasm_exec.js'), 'utf8'), /^\/\/ Copyright 2018 The Go Authors\./, 'the loader is the Go project\'s');
  });
  it('the v0.1 vectors: DigiCert\'s responses and the certificates in the evidence package are named, and are there', () => {
    const scope = prose('assurance', 'fixtures', 'conformance-v0.1', 'LICENSE-SCOPE.md');
    const W = at('assurance', 'fixtures', 'conformance-v0.1', 'witness');
    const walk = (d) => fs.readdirSync(d, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]));
    assert.ok(walk(W).filter((f) => f.endsWith('.tsr')).length >= 3, 'the responses the scope names as DigiCert\'s');
    const tgz = walk(W).find((f) => f.endsWith('.tar.gz'));
    const tar = zlib.gunzipSync(fs.readFileSync(tgz)).toString('latin1');
    for (const inside of ['trust/digicert/root-2026-10-14.pem', 'trust/digicert/chain-2026-10-14.pem', 'proofs/39c521c8987ef54d0afd3478c168d923cf669947f1d5a72f5f598befd3c85c16.tsr']) {
      assert.ok(tar.includes(inside), `the package carries ${inside}`);
      assert.ok(scope.includes(`\`${inside.replace(/39c521c8987ef54d0afd3478c168d923cf669947f1d5a72f5f598befd3c85c16/, '39c521c8…5c16')}\``), `the scope names ${inside}`);
    }
    assert.match(scope, /The debate records/); assert.match(scope, /not yet made \(the owner, 18 Nov\)/);
  });
  it('the sitting\'s vectors: every bundle carrying the Durham original, or quoting the statute, is named, and no other', () => {
    const scope = prose('assurance', 'fixtures', 'conformance-sitting', 'LICENSE-SCOPE.md');
    const carries = bundlesWhere((d) => fs.existsSync(path.join(d, 'linked', DURHAM)));
    assert.deepEqual(carries, ['s27', 's30', 's39', 's42']);
    const quoting = bundlesWhere((d) => fs.existsSync(path.join(d, 'record')) && fs.readdirSync(path.join(d, 'record')).some((f) => fs.readFileSync(path.join(d, 'record', f), 'utf8').includes('one and one half miles')));
    assert.deepEqual(quoting, ['s28', 's29', 's31', 's40', 's41', 's43']);
    assert.ok(scope.includes(`\`linked/${DURHAM}\` in s27 and s39`) && scope.includes('in s30 and s42'));
    assert.ok(scope.includes(`(${quoting.join(', ')})`), 'the reading bundles quoting it, by name');
    assert.ok(fs.existsSync(at('assurance', 'fixtures', 'durham', 'sha256', DURHAM.slice(0, 2), DURHAM)));
    assert.match(scope, /The debate records/); assert.match(scope, /not yet made \(the owner, 18 Nov\)/);
  });
});
