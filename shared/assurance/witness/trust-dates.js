'use strict';
// The trust material's dates, read from the certificates themselves, and
// the watch on them (HOW_WE_BUILD §4, "every outside trust a check rests on
// carries a watched date"; PROCEDURE.md §11). Both readings of a timestamp
// validate the certificate path at the verification time, so the preserved
// tokens stop establishing once a certificate on that path has expired; the
// remedy is renewal, which takes years to arrange. This module lists, for
// every authority the preserved witnesses use, the certificates on the path
// (the pinned root and the intermediate from the trust directory, and the
// timestamp signer carried in each preserved response) with their dates,
// and says from when the watch fails: WATCH_YEARS before the earliest end.
//
// It decides nothing about acceptance: no signature is checked here, and
// nothing here is read by either reading. The dates come from Node's own
// X.509 reader; the only structure walked here is the timestamp response's,
// to reach the certificates it carries, and a response it cannot walk is
// an error by name, never an empty list. No date is ever typed in.
const fs = require('node:fs');
const path = require('node:path');
const { X509Certificate, createHash } = require('node:crypto');

const WATCH_YEARS = 3;
const TIME_STAMPING = '1.3.6.1.5.5.7.3.8';

// One DER element at `off`: its tag, where its content starts and ends.
// Definite lengths only (DER), at most four length bytes.
function tlv(buf, off, limit) {
  if (off + 2 > limit) throw new Error('truncated element');
  const tag = buf[off];
  let len = buf[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new Error('unsupported length form');
    if (start + n > limit) throw new Error('truncated length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[start + i];
    start += n;
  }
  const end = start + len;
  if (end > limit) throw new Error('element runs past its container');
  return { tag, off, start, end };
}
function childrenOf(buf, el) {
  const out = [];
  for (let p = el.start; p < el.end;) { const c = tlv(buf, p, el.end); out.push(c); p = c.end; }
  return out;
}

// The certificates a timestamp response carries, as DER, in order:
// TimeStampResp { status, timeStampToken ContentInfo { contentType,
// [0] SignedData { version, digestAlgorithms, encapContentInfo,
// [0] IMPLICIT certificates, ... } } }.
function carriedCertificates(responseBytes) {
  const buf = Buffer.from(responseBytes);
  const resp = tlv(buf, 0, buf.length);
  if (resp.tag !== 0x30 || resp.end !== buf.length) throw new Error('the response is not one DER sequence');
  const [status, token] = childrenOf(buf, resp);
  if (!status || status.tag !== 0x30 || !token || token.tag !== 0x30) throw new Error('the response carries no token');
  const [contentType, explicit] = childrenOf(buf, token);
  if (!contentType || contentType.tag !== 0x06 || !explicit || explicit.tag !== 0xa0) throw new Error('the token is not a ContentInfo');
  const [signedData] = childrenOf(buf, explicit);
  if (!signedData || signedData.tag !== 0x30) throw new Error('the token carries no SignedData');
  const certs = childrenOf(buf, signedData).find((c) => c.tag === 0xa0);
  if (!certs) return [];
  return childrenOf(buf, certs).filter((c) => c.tag === 0x30).map((c) => buf.subarray(c.off, c.end));
}

function factsOf(cert, extra) {
  const x = new X509Certificate(cert);
  const cn = (/(?:^|\n)CN=([^\n]+)/.exec(x.subject) || [null, x.subject.replace(/\n/g, ', ')])[1];
  return { subject: cn, notBefore: new Date(x.validFrom).toISOString(), notAfter: new Date(x.validTo).toISOString(), fingerprint: 'sha256:' + createHash('sha256').update(x.raw).digest('hex'), ca: x.ca, timeStamping: Array.isArray(x.keyUsage) && x.keyUsage.includes(TIME_STAMPING), ...extra };
}
const pemBlocks = (text) => (String(text).match(/-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g) || []);

// trustDates({ witnessDir }) -> { items: [{ authority, role, subject, notBefore, notAfter, fingerprint, source }], earliest }
// role: 'pinned root' | 'intermediate' | 'timestamp signer'. Each
// certificate once, by fingerprint, with every source it was read from.
function trustDates({ witnessDir }) {
  const byFp = new Map();
  const add = (f) => { const have = byFp.get(f.fingerprint); if (have) { if (!have.sources.includes(f.source)) have.sources.push(f.source); return; } byFp.set(f.fingerprint, { ...f, sources: [f.source] }); };
  const list = (dir, re) => { try { return fs.readdirSync(dir).filter((n) => re.test(n)).sort(); } catch { return []; } };
  const authorities = new Set();
  for (const name of list(path.join(witnessDir, 'proofs'), /^[0-9a-f]{64}\.json$/)) {
    let sidecar;
    try { sidecar = JSON.parse(fs.readFileSync(path.join(witnessDir, 'proofs', name), 'utf8')); } catch { continue; }
    if (!sidecar || typeof sidecar.authority !== 'string' || !/^[a-z0-9-]+$/.test(sidecar.authority)) continue;
    authorities.add(sidecar.authority);
    const rel = `proofs/${name.replace(/\.json$/, '.tsr')}`;
    let response;
    try { response = fs.readFileSync(path.join(witnessDir, rel)); } catch { continue; }
    let carried;
    try { carried = carriedCertificates(response); } catch (e) { throw new Error(`${rel}: ${e.message}`); }
    // The signer: the carried certificate for time-stamping that is not a CA.
    for (const der of carried) { const f = factsOf(der, { authority: sidecar.authority, source: rel }); if (f.timeStamping && !f.ca) add({ ...f, role: 'timestamp signer' }); }
  }
  for (const a of [...authorities].sort()) {
    for (const file of list(path.join(witnessDir, 'trust', a), /\.pem$/)) {
      const rel = `trust/${a}/${file}`;
      for (const block of pemBlocks(fs.readFileSync(path.join(witnessDir, 'trust', a, file), 'utf8'))) {
        add({ ...factsOf(block, { authority: a, source: rel }), role: /^root-/.test(file) ? 'pinned root' : 'intermediate' });
      }
    }
  }
  const items = [...byFp.values()].map(({ ca, timeStamping, source, ...rest }) => rest).sort((x, y) => x.notAfter.localeCompare(y.notAfter) || x.subject.localeCompare(y.subject));
  return { items, earliest: items[0] || null };
}

// watch({ items, now, years }) -> { ok, earliest, watchFrom, reason }
// Fails from `years` before the earliest end date among the items: the
// time a renewal needs. With nothing to watch it holds, and says so.
function watch({ items, now = new Date(), years = WATCH_YEARS } = {}) {
  const sorted = (items || []).slice().sort((x, y) => x.notAfter.localeCompare(y.notAfter));
  const earliest = sorted[0] || null;
  if (!earliest) return { ok: true, earliest: null, watchFrom: null, reason: 'no trust material to watch' };
  const end = new Date(earliest.notAfter);
  const from = new Date(Date.UTC(end.getUTCFullYear() - years, end.getUTCMonth(), end.getUTCDate(), end.getUTCHours(), end.getUTCMinutes(), end.getUTCSeconds()));
  const t = now instanceof Date ? now : new Date(now);
  const ok = t.getTime() < from.getTime();
  return { ok, earliest, watchFrom: from.toISOString(), reason: ok ? `the earliest end, ${earliest.notAfter.slice(0, 10)} (${earliest.role}, ${earliest.subject}), is more than ${years} years away` : `${earliest.role} "${earliest.subject}" ends ${earliest.notAfter.slice(0, 10)}; renewal is due (the watch fails from ${from.toISOString().slice(0, 10)})` };
}

module.exports = { trustDates, watch, carriedCertificates, WATCH_YEARS };
