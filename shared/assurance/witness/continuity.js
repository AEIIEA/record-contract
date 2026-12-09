'use strict';
// Continuity between two inventory snapshots (plan §4d; the reader's
// W2-01): checked over the preserved bytes of the manifest versions the
// snapshots name, never over version identities, which are opaque labels
// and carry no order. For each manifest the earlier snapshot lists, the
// later must list a version whose bytes begin with the earlier version's
// complete bytes, every earlier line unchanged and in its order, with new
// lines only appended after; the same bytes under the same or a new
// identity is the trivial case. A removed, altered or reordered earlier
// line, a manifest present earlier and absent later, the same identity
// naming different bytes, or bytes not preserved, is reported by name with
// the first differing line. The result applies only to the two snapshots
// compared: it says "continuity holds between these two snapshots" and
// never "the archive was never rewritten", which no sequence of snapshots
// can establish on its own. Pure: the bytes come from the caller
// (resolveBytes(path, versionId) -> Buffer | null), never from the archive.
const { sha256Hex } = require('../lib/hash');
const { manifestLineBytes } = require('./snapshot');

// compareVersions(earlierBytes, laterBytes) -> { result: 'same' | 'appended' | 'break', appended?, reason?, line? }
// Lines are compared as bytes, never decoded (the reader's recheck).
function compareVersions(earlierBytes, laterBytes) {
  const e = manifestLineBytes(earlierBytes);
  if (!e.complete) return { result: 'break', reason: 'the earlier version does not end with a newline (an incomplete manifest)', line: e.lines.length };
  if (laterBytes.length >= earlierBytes.length && laterBytes.subarray(0, earlierBytes.length).equals(earlierBytes)) {
    const l = manifestLineBytes(laterBytes);
    if (!l.complete) return { result: 'break', reason: 'the later version does not end with a newline (an incomplete manifest)', line: l.lines.length };
    const appended = l.lines.length - e.lines.length;
    return appended === 0 ? { result: 'same' } : { result: 'appended', appended };
  }
  // Not a prefix: name the first earlier line the later version does not keep in place.
  const l = manifestLineBytes(laterBytes);
  for (let i = 0; i < e.lines.length; i++) {
    if (i >= l.lines.length) return { result: 'break', reason: `line ${i + 1} of the earlier version is missing from the later`, line: i + 1 };
    if (!l.lines[i].equals(e.lines[i])) {
      const elsewhere = l.lines.findIndex((b) => b.equals(e.lines[i]));
      return elsewhere >= 0
        ? { result: 'break', reason: `line ${i + 1} of the earlier version is out of order in the later (found at line ${elsewhere + 1})`, line: i + 1 }
        : { result: 'break', reason: `line ${i + 1} of the earlier version is altered or removed in the later`, line: i + 1 };
    }
  }
  return { result: 'break', reason: 'the later version does not begin with the earlier version\'s bytes', line: e.lines.length + 1 };
}

// checkContinuity(earlier, later, resolveBytes) -> { holds, manifests: [...], sentence }
function checkContinuity(earlier, later, resolveBytes) {
  if (typeof resolveBytes !== 'function') throw new TypeError('resolveBytes(path, versionId) must be a function');
  const laterByPath = new Map(later.lines.map((l) => [l.path, l]));
  const manifests = [];
  for (const e of earlier.lines) {
    const l = laterByPath.get(e.path);
    if (!l) { manifests.push({ path: e.path, result: 'break', reason: 'a manifest listed in the earlier snapshot is absent from the later' }); continue; }
    if (l.versionId === e.versionId && l.sha256 !== e.sha256) { manifests.push({ path: e.path, result: 'break', reason: 'the same version identity names different bytes in the two snapshots' }); continue; }
    // The preserved bytes of both named versions are required in every
    // case, the unchanged one included (the reader's S1-01): a pair whose
    // evidence is not held, or held wrong, is unverifiable, never held.
    const eb = resolveBytes(e.path, e.versionId);
    const lb = l.versionId === e.versionId ? eb : resolveBytes(l.path, l.versionId);
    if (!Buffer.isBuffer(eb) || !Buffer.isBuffer(lb)) { manifests.push({ path: e.path, result: 'unverifiable', reason: 'the bytes of a named version are not preserved, so the two versions cannot be compared' }); continue; }
    if (sha256Hex(eb) !== e.sha256 || sha256Hex(lb) !== l.sha256) { manifests.push({ path: e.path, result: 'unverifiable', reason: 'the preserved bytes are not the ones the snapshot commits to' }); continue; }
    if (l.sha256 === e.sha256) { manifests.push({ path: e.path, result: 'same', note: l.versionId === e.versionId ? 'the same version' : 'the same bytes under a new version identity' }); continue; }
    const cmp = compareVersions(eb, lb);
    if (cmp.result === 'break') manifests.push({ path: e.path, result: 'break', reason: cmp.reason, firstDifferingLine: cmp.line });
    else if (cmp.result === 'appended') manifests.push({ path: e.path, result: 'appended', appended: cmp.appended });
    else manifests.push({ path: e.path, result: 'same', note: 'the same bytes under a new version identity' });
  }
  const earlierPaths = new Set(earlier.lines.map((l) => l.path));
  for (const l of later.lines) if (!earlierPaths.has(l.path)) manifests.push({ path: l.path, result: 'new' });
  const first = manifests.find((m) => m.result === 'break' || m.result === 'unverifiable');
  const holds = !first;
  const sentence = holds
    ? 'continuity holds between these two snapshots'
    : `continuity is ${first.result === 'break' ? 'broken' : 'not verifiable'} between these two snapshots at ${first.path}: ${first.reason}`;
  return { holds, manifests, sentence };
}

module.exports = { checkContinuity, compareVersions };
