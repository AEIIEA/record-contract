'use strict';
// Stage 1 of the witness: the print-only preview shows exactly what would
// be submitted (the snapshot's bytes, its digest, the scope) and sends
// nothing: the command and the witness modules require no network module,
// read no environment variable, and the package still has no dependency.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');
const { buildSnapshot } = require('../witness/snapshot');

const BIN = path.join(__dirname, '..', 'bin', 'witness-preview.js');
const line = (key) => JSON.stringify({ key, sha256: `sha256:${'1'.repeat(64)}` });

function fixtureDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'witness-preview-'));
  fs.mkdirSync(path.join(dir, 'versions'));
  const d1 = Buffer.from(line('a') + '\n' + line('b') + '\n');
  const d2 = Buffer.from(line('c') + '\n');
  fs.writeFileSync(path.join(dir, 'versions', 'd1.jsonl'), d1);
  fs.writeFileSync(path.join(dir, 'versions', 'd2.jsonl'), d2);
  fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify([
    { path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: 'v-two', file: 'versions/d2.jsonl' },
    { path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: 'v-one', file: 'versions/d1.jsonl' },
  ]));
  return { dir, d1, d2 };
}

describe('the print-only preview', () => {
  it('prints the snapshot bytes, the digest the builder gives, and the scope, and says nothing is submitted', () => {
    const { dir, d1, d2 } = fixtureDir();
    const out = execFileSync(process.execPath, [BIN, '--index', path.join(dir, 'index.json')], { encoding: 'utf8' });
    const snap = buildSnapshot([
      { path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: 'v-one', bytes: d1 },
      { path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: 'v-two', bytes: d2 },
    ]);
    assert.match(out, /^witness preview: nothing is submitted by this command; it has no network capability\n/);
    assert.match(out, /manifests: 2 \(2026-10-01 to 2026-10-02\); index lines: 3; manifest bytes: \d+\n/);
    assert.ok(out.includes(`----8<----\n${snap.text.replace(/\n$/, '')}\n---->8----\n`), 'the exact bytes the digest is computed over');
    assert.ok(out.includes(`snapshot digest: ${snap.digest}\n`));
    assert.match(out, /the 32 bytes of that digest as the message imprint, and nothing else/);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  // The reader's S1-02: a readable but truncated manifest is refused, never previewed.
  it('refuses a readable but truncated manifest (no trailing newline) with exit 2, no digest and no output', () => {
    const { dir, d2 } = fixtureDir();
    fs.writeFileSync(path.join(dir, 'versions', 'd2.jsonl'), d2.subarray(0, d2.length - 1));
    const r = spawnSync(process.execPath, [BIN, '--index', path.join(dir, 'index.json')], { encoding: 'utf8' });
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.doesNotMatch(r.stderr, /sha256:/, 'no digest is shown over incomplete material');
    assert.match(r.stderr, /2026-10-02\.jsonl: the manifest does not end with a newline/);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  // The reader's S1-03: an identity in the form S3 gives is carried exactly, encoded in the line.
  it('carries an S3-form version identity ("/" and "+", or "null") exactly: the line shows the encoding, the parse gives the original', () => {
    const { dir, d1, d2 } = fixtureDir();
    const raw = '3/L4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY+MTRCxf3vjVBH40Nr8X8gdRQBpUMLUo';
    fs.writeFileSync(path.join(dir, 'index.json'), JSON.stringify([
      { path: 'manifest/symposium_session/2026-10-01.jsonl', versionId: raw, file: 'versions/d1.jsonl' },
      { path: 'manifest/symposium_session/2026-10-02.jsonl', versionId: 'null', file: 'versions/d2.jsonl' },
    ]));
    const out = execFileSync(process.execPath, [BIN, '--index', path.join(dir, 'index.json')], { encoding: 'utf8' });
    const { encodeVersionId, parseSnapshot } = require('../witness/snapshot');
    assert.ok(out.includes(` ${encodeVersionId(raw)} sha256:`), 'the encoded identity in the line');
    assert.ok(!out.includes(raw), 'the raw identity never appears in the snapshot bytes');
    const text = out.split('----8<----\n')[1].split('\n---->8----')[0] + '\n';
    assert.deepEqual(parseSnapshot(text).lines.map((l) => l.versionId), [raw, 'null']);
    void d1; void d2;
    fs.rmSync(dir, { recursive: true, force: true });
  });
  it('refuses an unreadable file as an incomplete read, with exit 2 and no output', () => {
    const { dir } = fixtureDir();
    fs.unlinkSync(path.join(dir, 'versions', 'd2.jsonl'));
    const r = spawnSync(process.execPath, [BIN, '--index', path.join(dir, 'index.json')], { encoding: 'utf8' });
    assert.equal(r.status, 2);
    assert.equal(r.stdout, '');
    assert.match(r.stderr, /2026-10-02\.jsonl: the file could not be read .*incomplete read/);
    const u = spawnSync(process.execPath, [BIN, '--nope'], { encoding: 'utf8' });
    assert.equal(u.status, 2);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  it('has no network capability and reads no environment variable; the witness modules the same; the package has no dependency', () => {
    const files = ['bin/witness-preview.js', 'witness/snapshot.js', 'witness/continuity.js', 'witness/receipts.js'];
    for (const f of files) {
      const src = fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
      assert.doesNotMatch(src, /require\(['"](node:)?(http|https|net|dns|tls|dgram|child_process)['"]\)/, `${f}: no network or process module`);
      assert.doesNotMatch(src, /@aws-sdk|fetch\(|XMLHttpRequest|WebSocket/, `${f}: no network call`);
      assert.doesNotMatch(src, /process\.env/, `${f}: no environment variable`);
    }
    const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
    assert.equal(pkg.dependencies, undefined);
    assert.equal(pkg.devDependencies, undefined);
    // The modules require only Node's own and the package's hash helper.
    for (const f of files.slice(1)) {
      const src = fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
      const reqs = [...src.matchAll(/require\(['"]([^'"]+)['"]\)/g)].map((m) => m[1]);
      for (const r of reqs) assert.ok(r.startsWith('node:') || r === '../lib/hash' || r === './snapshot', `${f} requires ${r}`);
    }
  });
});
