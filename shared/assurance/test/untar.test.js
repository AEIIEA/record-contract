'use strict';
// lib/untar.js reads what lib/tar.js writes, byte for byte back, and what
// a visitor's own tar writes around a bundle; refuses what is not a tar;
// and needs nothing of Node, so the browser copy can carry it.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { spawnSync } = require('node:child_process');
const { tar, tarGz } = require('../lib/tar');
const { untar, stripRoot, readArchive } = require('../lib/untar');
const F = require('./_fixture');

const same = (a, b) => { assert.deepEqual([...a.keys()].sort(), [...b.keys()].sort()); for (const [p, x] of a) assert.ok(Buffer.from(x).equals(b.get(p)), p); };

describe('lib/untar.js', () => {
  it('reads back what tar.js writes: a real bundle, through gzip, with its root folder stripped', () => {
    const files = F.readTree(F.BUNDLE_V02_DIR);
    const gz = tarGz(files, { root: 'aeiiea-bundle-x', mtime: 0 });
    const raw = untar(new Uint8Array(zlib.gunzipSync(gz)));
    assert.ok([...raw.keys()].every((p) => p.startsWith('aeiiea-bundle-x/')));
    same(readArchive(new Uint8Array(zlib.gunzipSync(gz))), files);
  });

  it('handles the edge cases of the format: an empty file, a file of exactly one block, a name over 100 bytes (the ustar prefix), unicode', () => {
    const files = new Map([
      ['a/empty.txt', Buffer.alloc(0)],
      ['a/block.bin', Buffer.alloc(512, 7)],
      ['a/block-plus-one.bin', Buffer.alloc(513, 9)],
      [`record/${'x'.repeat(60)}/${'y'.repeat(90)}.json`, Buffer.from('{}')],   // over 100 bytes: tar.js splits it into the ustar prefix and name
      ['ünïcödé/日本.txt', Buffer.from('hello')],
    ]);
    same(untar(new Uint8Array(tar(files))), files);
    same(readArchive(new Uint8Array(tar(files, { root: 'r' }))), files);
  });

  it('stripRoot only strips when every path shares one top folder', () => {
    const one = new Map([['r/a', Buffer.from('a')], ['r/b/c', Buffer.from('c')]]);
    assert.deepEqual([...stripRoot(one).keys()], ['a', 'b/c']);
    const two = new Map([['r/a', Buffer.from('a')], ['s/b', Buffer.from('b')]]);
    assert.equal(stripRoot(two), two);
    const flat = new Map([['a', Buffer.from('a')], ['r/b', Buffer.from('b')]]);
    assert.equal(stripRoot(flat), flat);
    assert.equal(stripRoot(new Map()).size, 0);
  });

  it('reads an archive the system tar writes around a bundle folder (directory entries, long names) when tar is available', () => {
    const which = spawnSync('tar', ['--version'], { encoding: 'utf8' });
    if (which.status !== 0) return;
    const dir = F.tmpDir();
    const root = path.join(dir, 'aeiiea-bundle-sys');
    F.writeTree(root, F.readTree(F.BUNDLE_V02_DIR));
    const out = path.join(dir, 'b.tar');
    const r = spawnSync('tar', ['-cf', out, '-C', dir, 'aeiiea-bundle-sys'], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    same(readArchive(new Uint8Array(fs.readFileSync(out))), F.readTree(F.BUNDLE_V02_DIR));
    // pax (POSIX 2001) and GNU long-name forms of the same archive
    for (const fmt of ['pax', 'gnu']) {
      const o = path.join(dir, `b-${fmt}.tar`);
      const rr = spawnSync('tar', [`--format=${fmt}`, '-cf', o, '-C', dir, 'aeiiea-bundle-sys'], { encoding: 'utf8' });
      if (rr.status !== 0) continue;
      same(readArchive(new Uint8Array(fs.readFileSync(o))), F.readTree(F.BUNDLE_V02_DIR));
    }
  });

  it('refuses what is not a tar, a truncated archive, a bad checksum and a duplicate name, naming the reason', () => {
    assert.throws(() => untar(Buffer.from('not a tar archive at all, but longer than one block '.repeat(12))), /not a tar header at byte 0/);
    const good = new Uint8Array(tar(new Map([['a.txt', Buffer.from('hello')]])));
    assert.throws(() => untar(good.subarray(0, 514)), /ends inside an entry \(/);
    assert.throws(() => untar(good.subarray(0, 600)), /ends inside an entry's padding/);
    assert.throws(() => untar(good.subarray(0, 1100)), /ends inside a header/);
    const bad = new Uint8Array(good); bad[0] ^= 1;
    assert.throws(() => untar(bad), /checksum does not match/);
    const dup = Buffer.concat([Buffer.from(tar(new Map([['a', Buffer.from('1')]]))).subarray(0, 1024), Buffer.from(tar(new Map([['a', Buffer.from('2')]])))]);
    assert.throws(() => untar(new Uint8Array(dup)), /names a twice/);
    assert.throws(() => untar('a string'), TypeError);
    assert.equal(untar(new Uint8Array(0)).size, 0, 'nothing in, nothing out');
    assert.equal(untar(new Uint8Array(1024)).size, 0, 'two zero blocks: an empty archive');
  });

  it('stops at the limits, with the reason: too many entries, or more file data than a bundle could hold (V-02)', () => {
    const { LIMITS } = require('../lib/untar');
    assert.equal(LIMITS.entries, 512); assert.equal(LIMITS.bytes, 64 * 1024 * 1024);
    const many = new Map(); for (let i = 0; i < LIMITS.entries + 1; i++) many.set(`f/${i}.txt`, Buffer.from('x'));
    assert.throws(() => untar(new Uint8Array(tar(many))), /more than 512 entries/);
    const some = new Map(); for (let i = 0; i < 10; i++) some.set(`f/${i}.txt`, Buffer.from('x'));
    assert.equal(untar(new Uint8Array(tar(some))).size, 10, 'under the limit, every file');
    const big = new Map([['a.bin', Buffer.alloc(3000, 1)], ['b.bin', Buffer.alloc(3000, 2)]]);
    assert.throws(() => untar(new Uint8Array(tar(big)), { maxBytes: 4096 }), /exceed 0 MB/);
    assert.equal(untar(new Uint8Array(tar(big)), { maxBytes: 8192 }).size, 2);
    // The declared size is what counts, before any byte of the entry is read.
    const declared = new Uint8Array(tar(new Map([['a.bin', Buffer.alloc(600, 1)]])));
    assert.throws(() => untar(declared, { maxBytes: 100 }), /exceed/);
  });

  it('needs nothing of Node: no require, no Buffer, no process in its source', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'lib', 'untar.js'), 'utf8').replace(/^\s*\/\/.*$/gm, '');
    assert.doesNotMatch(src, /\brequire\s*\(|\bBuffer\b|\bprocess\b/);
  });
});
