'use strict';
// SHA-256 (FIPS 180-4) in plain JavaScript, synchronous, with no imports.
// For the copy of the verifier that runs in a visitor's browser (roadmap
// Phase 1B; registry Q58): the browser's own SHA-256 (crypto.subtle.digest)
// is asynchronous and the verifier is not. The verifier under Node keeps
// node:crypto (lib/hash.js); test/sha256.test.js holds the two equal on the
// standard test vectors, on every length across the padding boundaries and
// on every fixture file.
//
//   sha256HexPure(bytes)   bytes: a Uint8Array (a Node Buffer is one) -> 64 lowercase hex

const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);
const H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

const ror = (x, n) => (x >>> n) | (x << (32 - n));

// One 64-byte block of `view` at `off` into the state H, with W as scratch.
function block(H, W, view, off) {
  for (let i = 0; i < 16; i++) W[i] = view.getUint32(off + i * 4);
  for (let i = 16; i < 64; i++) {
    const w15 = W[i - 15]; const w2 = W[i - 2];
    const s0 = ror(w15, 7) ^ ror(w15, 18) ^ (w15 >>> 3);
    const s1 = ror(w2, 17) ^ ror(w2, 19) ^ (w2 >>> 10);
    W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
  }
  let a = H[0]; let b = H[1]; let c = H[2]; let d = H[3];
  let e = H[4]; let f = H[5]; let g = H[6]; let h = H[7];
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const t2 = ((ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
}

function sha256HexPure(bytes) {
  if (!(bytes instanceof Uint8Array)) throw new TypeError('sha256HexPure: bytes must be a Uint8Array');
  const H = new Uint32Array(H0);
  const W = new Uint32Array(64);
  const len = bytes.length;
  // The whole blocks, read in place.
  const whole = len - (len % 64);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let off = 0; off < whole; off += 64) block(H, W, view, off);
  // The tail, the 0x80 marker and the message length in bits (big-endian,
  // 64 bits), in one or two more blocks.
  const rest = len - whole;
  const tail = new Uint8Array(rest < 56 ? 64 : 128);
  tail.set(bytes.subarray(whole));
  tail[rest] = 0x80;
  const tv = new DataView(tail.buffer);
  tv.setUint32(tail.length - 8, Math.floor(len / 0x20000000));
  tv.setUint32(tail.length - 4, (len * 8) >>> 0);
  for (let off = 0; off < tail.length; off += 64) block(H, W, tv, off);
  let hex = '';
  for (let i = 0; i < 8; i++) hex += H[i].toString(16).padStart(8, '0');
  return hex;
}

module.exports = { sha256HexPure };
