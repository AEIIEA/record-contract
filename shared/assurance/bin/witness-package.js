#!/usr/bin/env node
'use strict';
// The portable evidence package, built and checked (Stage 3, first step;
// assurance/PLAN-2026-10-15-witness-stage-3.md; witness/package.js):
//
//   node shared/assurance/bin/witness-package.js build --snapshot <hex> --out <dir> [--witness assurance/witness] [--tar <file.tar.gz>] [--commit <sha>]
//   node shared/assurance/bin/witness-package.js check <dir | file.tar.gz>
//
// build assembles the preserved files of one witnessed snapshot into a new
// folder (never an existing one), each source checked against its own name
// first, with PACKAGE.json, VERIFY.md and checksums.sha256; --tar also
// writes the same folder as a reproducible .tar.gz (the layer's own writer,
// sorted entries, a fixed time) and prints its digest; --commit records
// the repository commit as provenance in PACKAGE.json, never as trust.
// check reads a folder or a .tar.gz back and reports integrity and
// structure relative to the package's own manifest, and says what it did
// not check. Reads no environment variable; writes only under --out and
// --tar; sends nothing. Exit 0 ok; 3 check refused; 2 usage or build refused.
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const { assemble, check, safePath } = require('../witness/package');
const { tarGz } = require('../lib/tar');
const { readArchive } = require('../lib/untar');
const { sha256Hex } = require('../lib/hash');

function parseArgs(argv) {
  const [mode, ...rest] = argv;
  const out = { mode };
  if (mode === 'build') {
    const keys = { '--snapshot': 'snapshot', '--out': 'out', '--witness': 'witness', '--tar': 'tar', '--commit': 'commit' };
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (!(a in keys)) throw new Error(`unknown argument: ${a}`);
      if (i + 1 >= rest.length) throw new Error(`${a} needs a value`);
      out[keys[a]] = rest[++i];
    }
    if (!out.snapshot || !out.out) throw new Error('usage: witness-package.js build --snapshot <hex> --out <dir> [--witness <dir>] [--tar <file.tar.gz>] [--commit <sha>]');
    if (!/^[0-9a-f]{64}$/.test(out.snapshot)) throw new Error('the snapshot digest is 64 lowercase hex characters');
    if (out.commit !== undefined && !/^[0-9a-f]{7,40}$/.test(out.commit)) throw new Error('the commit is hex');
    out.witness = out.witness || 'assurance/witness';
    return out;
  }
  if (mode === 'check') {
    if (rest.length !== 1) throw new Error('usage: witness-package.js check <dir | file.tar.gz>');
    out.target = rest[0];
    return out;
  }
  throw new Error('usage: witness-package.js build ... | check <dir | file.tar.gz>');
}

// A folder read back as a package: every regular file under it, by its
// posix path; a symbolic link, an unsafe name or anything that is not a
// file refuses the read.
function readDir(dir) {
  const files = new Map();
  const walk = (rel) => {
    for (const ent of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
      const p = rel ? `${rel}/${ent.name}` : ent.name;
      if (ent.isSymbolicLink()) throw new Error(`refused: a symbolic link in the package: ${p}`);
      if (ent.isDirectory()) walk(p);
      else if (ent.isFile()) { if (!safePath(p)) throw new Error(`refused: unsafe path: ${p}`); files.set(p, fs.readFileSync(path.join(dir, p))); }
      else throw new Error(`refused: not a regular file: ${p}`);
    }
  };
  walk('');
  return files;
}

// The names in a tar, header by header, so a duplicate entry is seen even
// though a map would collapse it; only plain files, as the layer's writer
// makes them.
function tarNames(tar) {
  const names = []; let off = 0;
  const str = (o, l) => { const s = tar.subarray(o, o + l); const z = s.indexOf(0); return Buffer.from(z < 0 ? s : s.subarray(0, z)).toString('utf8'); };
  while (off + 512 <= tar.length) {
    const block = tar.subarray(off, off + 512);
    if (block.every((b) => b === 0)) break;
    const name = str(off, 100); const prefix = str(off + 345, 155); const type = String.fromCharCode(tar[off + 156] || 48);
    const size = parseInt(str(off + 124, 12).trim() || '0', 8);
    if (type !== '0' && type !== '\0') throw new Error(`refused: a tar entry that is not a plain file (type ${JSON.stringify(type)}): ${prefix ? prefix + '/' : ''}${name}`);
    names.push(prefix ? `${prefix}/${name}` : name);
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return names;
}

// The ceilings on an untrusted archive, applied before anything is parsed
// (the reader's P3-01, 2026-10-15): the file as given and the bytes it
// unpacks to, each far above a package (about 20 KB) and under the tar
// reader's own limit on what it will read (lib/untar LIMITS.bytes), so a
// small file that unpacks to a great deal is refused by zlib itself, not
// after the fact.
const ARCHIVE_CEILINGS = Object.freeze({ compressed: 8 * 1024 * 1024, unpacked: 32 * 1024 * 1024 });

function readTarGz(file) {
  const size = fs.statSync(file).size;
  if (size > ARCHIVE_CEILINGS.compressed) throw new Error(`refused: the archive is ${size} bytes, more than ${ARCHIVE_CEILINGS.compressed}; a witness package is well under a megabyte`);
  let tar;
  try {
    tar = zlib.gunzipSync(fs.readFileSync(file), { maxOutputLength: ARCHIVE_CEILINGS.unpacked });
  } catch (e) {
    if (e && e.code === 'ERR_BUFFER_TOO_LARGE') throw new Error(`refused: the archive unpacks to more than ${ARCHIVE_CEILINGS.unpacked} bytes; a witness package is well under a megabyte`);
    throw e;
  }
  const names = tarNames(tar);
  const seen = new Set(); const dup = names.find((n) => (seen.has(n) ? true : (seen.add(n), false)));
  if (dup) throw new Error(`refused: duplicate entry in the archive: ${dup}`);
  const files = readArchive(new Uint8Array(tar));
  const out = new Map();
  for (const [p, bytes] of files) { if (!safePath(p)) throw new Error(`refused: unsafe path: ${p}`); out.set(p, Buffer.from(bytes)); }
  return out;
}

function main(argv) {
  const a = parseArgs(argv);
  const lines = [];
  if (a.mode === 'build') {
    const outDir = path.resolve(a.out);
    if (fs.existsSync(outDir)) throw new Error(`${a.out} exists; a package is never written over anything`);
    if (a.tar && fs.existsSync(a.tar)) throw new Error(`${a.tar} exists; a package is never written over anything`);
    const { files, meta } = assemble({ witnessDir: path.resolve(a.witness), snapshotDigest: a.snapshot, commit: a.commit || null });
    fs.mkdirSync(outDir, { recursive: true });
    for (const [p, bytes] of files) { fs.mkdirSync(path.dirname(path.join(outDir, p)), { recursive: true }); fs.writeFileSync(path.join(outDir, p), bytes, { flag: 'wx' }); }
    lines.push(`witness package: built, print-and-copy only; nothing sent; the recipient's trust is their own (VERIFY.md step 1)`);
    lines.push(`snapshot ${meta.snapshot} (${meta.manifests} manifests); authorities ${meta.authorities.join(', ')}; ${meta.proofs.length} proof(s)`);
    lines.push(`built from repository commit ${meta.builtFrom.repositoryCommit || '(not recorded)'}: provenance, never a trust anchor`);
    lines.push(`folder: ${outDir} (${files.size} files)`);
    for (const f of meta.files) lines.push(`  ${f.path} | ${f.bytes} | sha256:${f.sha256}`);
    if (a.tar) {
      const bytes = tarGz(files, { root: `witness-package-${a.snapshot.slice(0, 12)}`, mtime: 0 });
      fs.writeFileSync(a.tar, bytes, { flag: 'wx' });
      lines.push(`archive: ${a.tar} (${bytes.length} bytes; sha256:${sha256Hex(bytes)}; reproducible: sorted entries, a fixed time)`);
    }
    return { lines, exit: 0 };
  }
  const target = path.resolve(a.target);
  const files = fs.statSync(target).isDirectory() ? readDir(target) : readTarGz(target);
  const r = check(files);
  lines.push(`witness package check: ${r.ok ? 'ok' : 'REFUSED'}; ${files.size} file(s)`);
  for (const e of r.errors) lines.push(`  refused: ${e}`);
  for (const n of r.notes) lines.push(`  ${n}`);
  return { lines, exit: r.ok ? 0 : 3 };
}

if (require.main === module) {
  let r;
  try { r = main(process.argv.slice(2)); }
  catch (e) { process.stderr.write(`witness-package: ${e.message}\n`); process.exit(2); }
  process.stdout.write(r.lines.join('\n') + '\n');
  process.exit(r.exit);
}

module.exports = { main, parseArgs, readDir, readTarGz, tarNames, ARCHIVE_CEILINGS };
