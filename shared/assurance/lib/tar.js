'use strict';
// A tar writer with no dependency, for handing a bundle over as one file
// (the Readout's `export bundle`, registry Q56). POSIX ustar headers, 512
// byte blocks, a fixed modification time so the same bundle gives the
// same bytes; `tar xzf` on any machine unpacks it. Only regular files;
// the folders are implied by the paths, as tar creates them on extraction.
const zlib = require('node:zlib');

const BLOCK = 512;

function octal(n, width) {
  // width includes the trailing NUL
  return n.toString(8).padStart(width - 1, '0') + '\0';
}

function splitName(name) {
  if (Buffer.byteLength(name) <= 100) return { prefix: '', name };
  // ustar: up to 155 bytes of prefix, a slash implied, up to 100 of name.
  let i = name.length - 1;
  while (i > 0) {
    i = name.lastIndexOf('/', i - 1);
    if (i < 0) break;
    const prefix = name.slice(0, i); const rest = name.slice(i + 1);
    if (Buffer.byteLength(prefix) <= 155 && Buffer.byteLength(rest) <= 100) return { prefix, name: rest };
  }
  throw new Error(`a path too long for a ustar header: ${name}`);
}

function header(name, size, mtime) {
  const h = Buffer.alloc(BLOCK, 0);
  const { prefix, name: base } = splitName(name);
  h.write(base, 0, 100, 'utf8');
  h.write(octal(0o644, 8), 100, 8, 'ascii');
  h.write(octal(0, 8), 108, 8, 'ascii');     // uid
  h.write(octal(0, 8), 116, 8, 'ascii');     // gid
  h.write(octal(size, 12), 124, 12, 'ascii');
  h.write(octal(mtime, 12), 136, 12, 'ascii');
  h.write('        ', 148, 8, 'ascii');      // checksum placeholder
  h.write('0', 156, 1, 'ascii');             // regular file
  h.write('ustar\0', 257, 6, 'ascii');
  h.write('00', 263, 2, 'ascii');
  h.write('aeiiea', 265, 32, 'ascii');
  h.write('aeiiea', 297, 32, 'ascii');
  h.write(octal(0, 8), 329, 8, 'ascii');
  h.write(octal(0, 8), 337, 8, 'ascii');
  h.write(prefix, 345, 155, 'utf8');
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
  return h;
}

// tar(files, { root, mtime }) -> Buffer. files: Map<path, Buffer> (posix
// paths); root: a folder name every path is placed under; mtime: seconds.
function tar(files, { root = '', mtime = 0 } = {}) {
  const parts = [];
  const names = [...files.keys()].sort();
  for (const name of names) {
    const bytes = files.get(name);
    if (!Buffer.isBuffer(bytes)) throw new TypeError(`${name}: not a Buffer`);
    const full = root ? `${root}/${name}` : name;
    parts.push(header(full, bytes.length, mtime));
    parts.push(bytes);
    const pad = (BLOCK - (bytes.length % BLOCK)) % BLOCK;
    if (pad) parts.push(Buffer.alloc(pad, 0));
  }
  parts.push(Buffer.alloc(BLOCK * 2, 0));
  return Buffer.concat(parts);
}

function tarGz(files, options) {
  return zlib.gzipSync(tar(files, options), { level: 6 });
}

module.exports = { tar, tarGz, splitName, BLOCK };
