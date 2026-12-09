'use strict';
// The built-in SHA-256 (lib/sha256.js) is node:crypto's SHA-256, byte for
// byte: on the standard vectors, on every length across the padding
// boundaries, on large and offset inputs, and on every fixture file the
// verifier is tested against (roadmap Phase 1B, step 1).
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { sha256HexPure } = require('../lib/sha256');
const { sha256Hex } = require('../lib/hash');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const node = (b) => crypto.createHash('sha256').update(b).digest('hex');
const utf8 = (s) => Buffer.from(s, 'utf8');

function filesUnder(dir) {
  const out = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...filesUnder(p));
    else if (ent.isFile()) out.push(p);
  }
  return out;
}

describe('the built-in SHA-256', () => {
  it('matches the FIPS 180-4 / NIST test vectors', () => {
    const vectors = [
      ['', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'],
      ['abc', 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'],
      ['abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq', '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'],
      ['abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu', 'cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1'],
    ];
    for (const [text, hex] of vectors) assert.equal(sha256HexPure(utf8(text)), hex, JSON.stringify(text));
    assert.equal(sha256HexPure(Buffer.alloc(1000000, 'a')), 'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0', 'one million "a"');
  });

  it('equals node:crypto at every length from 0 to 300 bytes (every padding case)', () => {
    const bytes = crypto.randomBytes(300);
    for (let n = 0; n <= 300; n++) assert.equal(sha256HexPure(bytes.subarray(0, n)), node(bytes.subarray(0, n)), `length ${n}`);
  });

  it('equals node:crypto on large inputs and on a view that starts inside a larger buffer', () => {
    for (const n of [4095, 4096, 65536 + 7, 3 * 1024 * 1024 + 55]) {
      const b = crypto.randomBytes(n);
      assert.equal(sha256HexPure(b), node(b), `length ${n}`);
    }
    const big = crypto.randomBytes(5000);
    const view = new Uint8Array(big.buffer, big.byteOffset + 13, 4000);
    assert.equal(sha256HexPure(view), node(view));
    assert.equal(sha256HexPure(new Uint8Array(view)), node(view), 'a plain Uint8Array, not a Buffer');
  });

  it('equals the verifier\'s own hash (lib/hash.js) on every fixture file', () => {
    const files = filesUnder(path.join(ROOT, 'assurance', 'fixtures'));
    assert.ok(files.length >= 50, `the fixtures are there (${files.length})`);
    for (const f of files) {
      const b = fs.readFileSync(f);
      assert.equal(sha256HexPure(b), sha256Hex(b), path.relative(ROOT, f));
    }
  });

  it('refuses what is not bytes, and imports nothing (it must run in a browser)', () => {
    for (const bad of ['abc', null, undefined, [1, 2, 3], new ArrayBuffer(3)]) assert.throws(() => sha256HexPure(bad), TypeError);
    const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'sha256.js'), 'utf8');
    assert.doesNotMatch(src.replace(/^\s*\/\/.*$/gm, ''), /\brequire\s*\(|\bimport\b/);
  });
});
