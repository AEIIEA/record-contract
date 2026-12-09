'use strict';
// The tar writer: the system's tar unpacks what it writes, byte for byte,
// into a folder the verifier passes; long paths use the ustar prefix; the
// same bundle gives the same bytes.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('node:child_process');
const F = require('./_fixture');
const { tar, tarGz, splitName } = require('../lib/tar');
const { buildBundle } = require('../bundle');
const { verifyBundle } = require('../verify');

describe('the tar writer', () => {
  it('writes a tar.gz the system tar unpacks byte for byte, and the unpacked folder verifies', () => {
    const built = buildBundle(F.inputs());
    const gz = tarGz(built.files, { root: built.folderName, mtime: 1791745200 });
    const dir = F.tmpDir();
    fs.writeFileSync(path.join(dir, 'b.tar.gz'), gz);
    const r = spawnSync('tar', ['xzf', 'b.tar.gz'], { cwd: dir, encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    const out = F.readTree(path.join(dir, built.folderName));
    assert.deepEqual([...out.keys()].sort(), [...built.files.keys()].sort());
    for (const [rel, bytes] of built.files) assert.ok(out.get(rel).equals(bytes), rel);
    assert.equal(verifyBundle(path.join(dir, built.folderName), { pinned: F.pinned() }).verdict, 'pass');
  });
  it('is deterministic for the same files and time', () => {
    const built = buildBundle(F.inputs());
    assert.ok(tar(built.files, { root: 'x', mtime: 1 }).equals(tar(built.files, { root: 'x', mtime: 1 })));
    assert.ok(!tar(built.files, { root: 'x', mtime: 1 }).equals(tar(built.files, { root: 'x', mtime: 2 })));
  });
  it('splits a long path into prefix and name at a slash, and refuses one that cannot be split', () => {
    const long = `aeiiea-bundle-${F.RECORD_ID}/record/${F.RECORD_FILE}`;
    assert.ok(long.length > 100);
    const s = splitName(long);
    assert.equal(`${s.prefix}/${s.name}`, long);
    assert.ok(s.name.length <= 100 && s.prefix.length <= 155);
    assert.deepEqual(splitName('short.json'), { prefix: '', name: 'short.json' });
    assert.throws(() => splitName('a'.repeat(120)), /too long/);
  });
  it('refuses a file that is not bytes', () => {
    assert.throws(() => tar(new Map([['a', 'text']])), TypeError);
  });
});
