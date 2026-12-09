'use strict';
// A record's own links (G23) and the bundle that carries what they name, format 0.3 (stop 4, units 2
// and 3; the design session's answers 2 and 3, 14 Nov, revised the same day). A link is `{ type,
// target: { sha256 } }` inside the sealed record, its type one of the two, derivedFrom and partOf, its
// target the SHA-256 of the target's exact bytes, `sha256:` prefixed, nothing else. Format 0.3 is 0.2
// plus the record's links, derived into bundle.json's relations, and the targets carried under
// linked/, each named by its SHA-256; why any target is not carried, bundle.json's `notCarried`, the
// maker's statement. Check 8 (references) holds them: a malformed link fails; a carried target whose
// bytes don't hash to its name fails (wrong source bytes); a carried file no link names fails (a broken
// link); a target not carried leaves the check not checked, never passed, the stated reason shown as a
// statement not checked; a 0.2 bundle holds no link and no linked file; a 0.3 bundle holds a record
// with links. A record without links, or with an empty list of them, is bundled in 0.2, as before.
// Here on a debate record given links, its line resealed over the new bytes: the one change, for the
// test; the kinds the chain uses come in unit 4.
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const vm = require('node:vm');
const F = require('./_fixture');
const { buildBundle } = require('../bundle');
const { verifyFiles } = require('../verify');
const { deriveKernel, parseIndexLine, RELATION_TYPES, NOT_CARRIED_REASONS } = require('../kernel');
const { parseMap } = require('../resolve');
const { buildChecksums, CHECKSUMS_FILE } = require('../lib/hash');
const { OUT, GLOBAL_NAME } = require('../browser/build');

const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const TARGET = Buffer.from('the bytes a capture kept, here a stand-in original\n');
const OTHER = `sha256:${'b'.repeat(64)}`;

// The fixture's debate record with these links, its index line resealed over the new bytes; declaring
// contract 0.3.0, the contract that has links (the design session, 15 Nov), or `contract` as given (a
// value, or NO_CONTRACT for no member).
const NO_CONTRACT = Symbol('no contractVersion member');
function withLinks(relations, contract = '0.3.0') {
  const base = F.inputs();
  const record = JSON.parse(base.recordBytes.toString('utf8'));
  record.relations = relations;
  if (contract !== NO_CONTRACT) record.contractVersion = contract;
  const recordBytes = Buffer.from(JSON.stringify(record));
  const line = JSON.parse(base.indexLineBytes.toString('utf8'));
  line.sha256 = `sha256:${sha(recordBytes)}`;
  return { ...base, recordBytes, indexLineBytes: Buffer.from(`${JSON.stringify(line)}\n`) };
}
const TWO = [{ type: 'derivedFrom', target: { sha256: `sha256:${sha(TARGET)}` } }, { type: 'partOf', target: { sha256: OTHER } }];
const NOT_SERVABLE = new Map([[OTHER.slice(7), 'not_servable']]);
const built = () => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), TARGET]]), notCarried: NOT_SERVABLE });
const ONE = [TWO[0]];
const allCarried = () => buildBundle({ ...withLinks(ONE), linked: new Map([[sha(TARGET), TARGET]]) });
// bundle.json changed after the bundle was made (its checksums written again).
const restate = (files, apply) => edit(files, (m) => { const j = JSON.parse(m.get('bundle.json')); apply(j); m.set('bundle.json', Buffer.from(`${JSON.stringify(j, null, 2)}\n`)); });
const check = (files) => verifyFiles(files, { name: 'linked', pinned: F.pinned() });
const byId = (r, id) => r.checks.find((c) => c.id === id);
// A file changed after the bundle was made, its checksums written again, so only the change counts.
function edit(files, apply) {
  const out = new Map(files); apply(out); out.delete(CHECKSUMS_FILE); out.set(CHECKSUMS_FILE, buildChecksums(out)); return out;
}

describe('a record\'s own links, and the bundle that carries what they name (format 0.3)', () => {
  it('a record without links is bundled in 0.2, as before, and one with an empty list of links the same; the 0.3 derivation is 0.2\'s, every member in its place, the record\'s links its relations', () => {
    const plain = buildBundle(F.inputs());
    assert.equal(plain.bundleJson.bundleVersion, '0.2');
    assert.deepEqual(plain.bundleJson.relations, []);
    assert.ok(![...plain.files.keys()].some((p) => p.startsWith('linked/')));
    // An empty list and no member mean the same (the design session, 14 Nov, item 6): 0.2, and it passes.
    const empty = buildBundle(withLinks([]));
    assert.equal(empty.bundleJson.bundleVersion, '0.2');
    assert.deepEqual(Object.keys(empty.bundleJson), Object.keys(plain.bundleJson));
    assert.deepEqual(empty.bundleJson.relations, []);
    const e = check(empty.files);
    assert.deepEqual(e.checks.map((c) => [c.id, c.status]), check(plain.files).checks.map((c) => [c.id, c.status]));
    assert.equal(e.verdict, check(plain.files).verdict);
    const i = withLinks(TWO);
    const at = (bundleVersion) => deriveKernel({ bundleVersion, recordBytes: i.recordBytes, recordFilename: i.recordFilename, line: parseIndexLine(i.indexLineBytes), snapshot: JSON.parse(i.snapshotBytes), custody: i.custody, profile: null, resolution: null });
    const k2 = at('0.2'); const k3 = at('0.3');
    assert.deepEqual(Object.keys(k3), Object.keys(k2), 'the same members, in the same order');
    assert.deepEqual({ ...k3, bundleVersion: '0.2', relations: [] }, k2);
    assert.deepEqual(k3.relations, TWO);
    assert.deepEqual(RELATION_TYPES, ['derivedFrom', 'partOf'], 'two core types, both provenance (the design session, 14 Nov, revised)');
  });

  it('every target carried and hashing to its name: format 0.3, check 8 passes, each link checked, and every other check as for the record without links', () => {
    const b = allCarried();
    assert.equal(b.bundleJson.bundleVersion, '0.3'); assert.equal(b.bundleJson.notCarried, undefined, 'nothing left out, nothing stated');
    const r = check(b.files);
    const refs = byId(r, 'references');
    assert.deepEqual([refs.status, refs.code], ['pass', 'ok']);
    assert.match(refs.reason, /the record's 1 link\(s\): 1 checked, the target carried under its fingerprint and its bytes hashing to it$/);
    assert.deepEqual(refs.detail, { links: [{ type: 'derivedFrom', target: { sha256: `sha256:${sha(TARGET)}` }, checked: true, statement: null }] });
    const without = check(buildBundle(F.inputs()).files);
    assert.deepEqual(r.checks.map((c) => [c.id, c.status, c.code]), without.checks.map((c) => [c.id, c.status, c.code]));
    assert.equal(r.verdict, without.verdict);
  });

  it('with two links, one target carried and one not, its reason stated: check 8 not checked, never passed, the stated reason shown as a statement not checked; the verdict partial; every other check as for the record without links', () => {
    const b = built();
    assert.equal(b.bundleJson.bundleVersion, '0.3');
    assert.deepEqual(b.bundleJson.relations, TWO);
    assert.deepEqual(b.bundleJson.notCarried, [{ target: { sha256: OTHER }, reason: 'not_servable' }], 'the maker\'s statement, beside the links');
    assert.deepEqual([...b.files.keys()].filter((p) => p.startsWith('linked/')), [`linked/${sha(TARGET)}`]);
    assert.match(b.files.get('VERIFY.md').toString('utf8'), /The targets its 2 link\(s\) name, each by its SHA-256 \| under `linked\/`, the file named by that fingerprint, where carried; why any is not carried, in `bundle.json`'s `notCarried`, a statement not checked \|/);
    const r = check(b.files);
    const refs = byId(r, 'references');
    assert.deepEqual([refs.status, refs.code], ['not_checked', 'link_not_carried']);
    assert.match(refs.reason, /the record's 2 link\(s\): 1 checked, the target carried under its fingerprint and its bytes hashing to it; 1 not checked, the target not carried: partOf sha256:b{64}, bundle.json states it is not servable, a statement not checked$/);
    assert.deepEqual(refs.detail.links.map((l) => [l.type, l.checked, l.statement]), [['derivedFrom', true, null], ['partOf', false, { by: 'bundle.json', checked: false, reason: 'not_servable' }]]);
    assert.equal(byId(r, 'projection-consistency').status, 'pass', 'the statement is not derived, and not compared');
    assert.equal(r.verdict, 'partial');
    const without = check(buildBundle(F.inputs()).files);
    assert.deepEqual(r.checks.filter((c) => c.id !== 'references').map((c) => [c.id, c.status, c.code]), without.checks.filter((c) => c.id !== 'references').map((c) => [c.id, c.status, c.code]));
    // No reason stated: still not checked, and said so.
    const silent = check(restate(b.files, (j) => { delete j.notCarried; }));
    assert.deepEqual([byId(silent, 'references').status, byId(silent, 'references').code], ['not_checked', 'link_not_carried']);
    assert.match(byId(silent, 'references').reason, /partOf sha256:b{64}, with no reason stated$/);
    assert.match(byId(check(restate(b.files, (j) => { j.notCarried[0].reason = 'too_large'; })), 'references').reason, /states it is too large to carry, a statement not checked$/);
    // Two reasons only: a link names a fingerprint, so its target existed (the design session, 14 Nov).
    assert.deepEqual(Object.keys(NOT_CARRIED_REASONS), ['not_servable', 'too_large']);
    const never = check(restate(b.files, (j) => { j.notCarried[0].reason = 'never_existed'; }));
    assert.deepEqual([byId(never, 'references').status, byId(never, 'references').code], ['fail', 'not_carried_malformed']);
  });

  it('bundle.json\'s statement of what is not carried, malformed, fails check 8: not a list, a member more, a reason not one of the three, a target no link names, a target carried, an entry twice', () => {
    const b = built();
    const entry = { target: { sha256: OTHER }, reason: 'not_servable' };
    for (const nc of ['none', [{ ...entry, note: 'x' }], [{ ...entry, reason: 'lost' }], [{ ...entry, reason: 'constructor' }], [{ target: { sha256: `sha256:${'c'.repeat(64)}` }, reason: 'not_servable' }], [{ target: { sha256: `sha256:${sha(TARGET)}` }, reason: 'too_large' }], [entry, entry]]) {
      const r = check(restate(b.files, (j) => { j.notCarried = nc; }));
      assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['fail', 'not_carried_malformed'], JSON.stringify(nc));
    }
    // In a format 0.2 bundle the member is not the format's: check 6 finds it, as any member more.
    const r = check(restate(buildBundle(F.inputs()).files, (j) => { j.notCarried = [entry]; }));
    assert.equal(byId(r, 'projection-consistency').status, 'fail');
  });

  it('wrong source bytes: a carried target whose bytes don\'t hash to its name fails check 8, relation_target_mismatch', () => {
    const files = edit(built().files, (m) => m.set(`linked/${sha(TARGET)}`, Buffer.from('other bytes, the same name\n')));
    const r = check(files);
    assert.deepEqual([byId(r, 'bundle-integrity').status, byId(r, 'references').status, byId(r, 'references').code], ['pass', 'fail', 'relation_target_mismatch']);
    assert.equal(r.verdict, 'fail');
  });

  it('a broken link: a carried file no link names fails check 8, linked_unnamed; and one not named by a SHA-256 alone', () => {
    for (const p of [`linked/${'c'.repeat(64)}`, 'linked/original.pdf']) {
      const r = check(edit(built().files, (m) => m.set(p, TARGET)));
      assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['fail', 'linked_unnamed'], p);
    }
  });

  it('a malformed link fails check 8, relations_malformed, each way: not a list, a member more, a type not one of the two (about and cites among them, since the revision), a target that is not one SHA-256, a link twice', () => {
    const bad = [
      'not a list',
      [{ type: 'derivedFrom', target: { sha256: OTHER }, note: 'x' }],
      [{ type: 'quotes', target: { sha256: OTHER } }],
      [{ type: 'about', target: { sha256: OTHER } }],
      [{ type: 'cites', target: { sha256: OTHER } }],
      [{ type: 'derivedFrom', target: { sha256: OTHER, key: 'capture/x.json' } }],
      [{ type: 'derivedFrom', target: { sha256: 'b'.repeat(64) } }],
      [{ type: 'derivedFrom', target: { sha256: `sha256:${'B'.repeat(64)}` } }],
      [{ type: 'derivedFrom', target: { sha256: OTHER } }, { type: 'derivedFrom', target: { sha256: OTHER } }],
    ];
    for (const relations of bad) {
      const names = Array.isArray(relations) ? [...new Set(relations.map((x) => x && x.target && x.target.sha256).filter((t) => /^sha256:[0-9a-f]{64}$/.test(String(t))).map((t) => t.slice(7)))] : [];
      const r = check(buildBundle({ ...withLinks(relations), notCarried: new Map(names.map((h) => [h, 'not_servable'])) }).files);
      assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['fail', 'relations_malformed'], JSON.stringify(relations));
    }
  });

  // Links are the contract's from 0.3.0 (the design session, 15 Nov, design branch 6f6bb96d): a number
  // means one shape to every checker, and contract 0.2.0 has no links.
  it('a record carrying links that declares a contract version before 0.3.0, or none, fails check 8, relations_need_newer_contract, before anything of the bundle is read; 0.3.0 passes it; a later one this checker doesn\'t know is at most partial; an empty list asks nothing', () => {
    const carried = (contract) => check(buildBundle({ ...withLinks(ONE, contract), linked: new Map([[sha(TARGET), TARGET]]) }).files);
    for (const v of [NO_CONTRACT, '0.2.0', '0.2.9', '0.1.0', '0.3', 'v0.3.0', '', 3, null, ['0.3.0']]) {
      const r = check(buildBundle({ ...withLinks(ONE, v), linked: new Map([[sha(TARGET), TARGET]]) }).files);
      const refs = byId(r, 'references');
      assert.deepEqual([refs.status, refs.code, r.verdict], ['fail', 'relations_need_newer_contract', 'fail'], String(v));
      assert.match(refs.reason, v === NO_CONTRACT ? /^the record carries 1 link\(s\) and declares no contract version: a record's links are the contract's from 0\.3\.0$/ : /^the record carries 1 link\(s\) and declares contract version .+: a record's links are the contract's from 0\.3\.0$/, String(v));
    }
    assert.deepEqual([byId(carried('0.3.0'), 'references').status, byId(carried('0.3.0'), 'references').code, carried('0.3.0').verdict], ['pass', 'ok', 'pass']);
    // A later version, which this checker doesn't know: its links checked and holding, and still never a
    // pass, what that version adds named as not checked (the design session, 15 Nov, 23d18d24).
    for (const v of ['0.3.1', '0.4.0', '0.10.0', '1.0.0']) {
      const r = carried(v);
      const refs = byId(r, 'references');
      assert.deepEqual([refs.status, refs.code, r.verdict, r.contract.status], ['not_checked', 'contract_unknown', 'partial', 'unknown'], v);
      assert.match(refs.reason, new RegExp(`the record's 1 link\\(s\\): 1 checked.*; the record declares a contract version this checker doesn't know \\(${v.replace(/\./g, '\\.')}; it knows 0\\.2\\.0 and 0\\.3\\.0\\): whatever that version adds is not checked$`), v);
    }
    // A failure still fails: a later version's target with other bytes is relation_target_mismatch.
    const later = check(edit(buildBundle({ ...withLinks(ONE, '0.4.0'), linked: new Map([[sha(TARGET), TARGET]]) }).files, (m) => m.set(`linked/${sha(TARGET)}`, Buffer.from('other bytes\n'))));
    assert.deepEqual([byId(later, 'references').code, later.verdict], ['relation_target_mismatch', 'fail']);
    // Not checked comes first over a target not carried, both said.
    const both = byId(check(buildBundle({ ...withLinks(TWO, '0.4.0'), linked: new Map([[sha(TARGET), TARGET]]), notCarried: NOT_SERVABLE }).files), 'references');
    assert.deepEqual([both.status, both.code], ['not_checked', 'contract_unknown']);
    assert.match(both.reason, /1 not checked, the target not carried: partOf sha256:b{64}, bundle\.json states it is not servable, a statement not checked; the record declares a contract version this checker doesn't know/);
    // Without links too: a later version is never a pass.
    const bare = check(buildBundle(withLinks([], '9.9.9')).files);
    assert.deepEqual([byId(bare, 'references').code, bare.verdict], ['contract_unknown', 'partial']);
    // Before anything of the bundle: a target with other bytes, at 0.2.0, is the contract's failure first.
    const wrong = check(edit(buildBundle({ ...withLinks(ONE, '0.2.0'), linked: new Map([[sha(TARGET), TARGET]]) }).files, (m) => m.set(`linked/${sha(TARGET)}`, Buffer.from('other bytes\n'))));
    assert.equal(byId(wrong, 'references').code, 'relations_need_newer_contract');
    // A malformed link is malformed whatever the record declares.
    assert.equal(byId(check(buildBundle({ ...withLinks('not a list', '0.2.0') }).files), 'references').code, 'relations_malformed');
    // An empty list carries no link: nothing to hold to the contract, at 0.2.0 or none, bundled in 0.2.
    for (const v of [NO_CONTRACT, '0.2.0']) {
      const r = check(buildBundle(withLinks([], v)).files);
      assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['pass', 'ok'], String(v));
    }
    // The debate's records declare nothing and carry no link: their results don't move.
    const debate = check(buildBundle(F.inputs()).files);
    assert.equal(debate.contract.status, 'undeclared');
    assert.deepEqual([byId(debate, 'references').status, byId(debate, 'references').code], ['pass', 'ok']);
  });

  // Two links of different types may name one target; the maker states a target not carried once, at
  // its first link (the outside read of stop 4, Codex F1: the maker of stop 4 stated it twice, which the
  // checker fails as not_carried_malformed).
  it('two links of different types to one target not carried: the maker states it once, and the checker reads the bundle partial, link_not_carried', () => {
    const both = [{ type: 'derivedFrom', target: { sha256: OTHER } }, { type: 'partOf', target: { sha256: OTHER } }];
    const b = buildBundle({ ...withLinks(both), notCarried: NOT_SERVABLE });
    assert.deepEqual(b.bundleJson.notCarried, [{ target: { sha256: OTHER }, reason: 'not_servable' }]);
    const r = check(b.files);
    assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code, r.verdict], ['not_checked', 'link_not_carried', 'partial']);
    // The same bundle with the target stated twice, as the maker of stop 4 wrote it: malformed.
    const twice = check(restate(b.files, (j) => { j.notCarried = [j.notCarried[0], j.notCarried[0]]; }));
    assert.deepEqual([byId(twice, 'references').status, byId(twice, 'references').code], ['fail', 'not_carried_malformed']);
  });

  it('a 0.2 bundle holds no link and no linked file; a 0.3 bundle holds a record with links', () => {
    // The record's links in a bundle relabelled 0.2, its relations derived empty as 0.2 does.
    const as02 = edit(built().files, (m) => { const j = JSON.parse(m.get('bundle.json')); j.bundleVersion = '0.2'; j.relations = []; delete j.notCarried; m.set('bundle.json', Buffer.from(JSON.stringify(j, null, 2) + '\n')); m.delete(`linked/${sha(TARGET)}`); });
    let r = check(as02);
    assert.equal(byId(r, 'projection-consistency').status, 'pass', 'a 0.2 derivation holds');
    assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['fail', 'relations_need_newer_format']);
    r = check(edit(buildBundle(F.inputs()).files, (m) => m.set(`linked/${sha(TARGET)}`, TARGET)));
    assert.deepEqual([byId(r, 'references').status, byId(r, 'references').code], ['fail', 'linked_unnamed']);
  });

  it('the builder refuses what the checker would fail, and a target left out unexplained: a linked target whose bytes don\'t hash to its name, one no link names, a linked file for a record without links; a target neither carried nor given a reason, a reason for one carried or for one no link names, a reason not one of the three', () => {
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), Buffer.from('other')]]), notCarried: NOT_SERVABLE }), /has bytes whose SHA-256 is/);
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(Buffer.from('x')), Buffer.from('x')]]), notCarried: NOT_SERVABLE }), /is named by no link of the record/);
    assert.throws(() => buildBundle({ ...F.inputs(), linked: new Map([[sha(TARGET), TARGET]]) }), /carries no links, so it is bundled in format 0\.2/);
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), TARGET]]) }), /the target b{8} is neither carried nor given a reason it is not/);
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), TARGET]]), notCarried: new Map([...NOT_SERVABLE, [sha(TARGET), 'too_large']]) }), /is carried: nothing packed/);
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), TARGET]]), notCarried: new Map([...NOT_SERVABLE, ['c'.repeat(64), 'too_large']]) }), /which no link of the record names/);
    assert.throws(() => buildBundle({ ...withLinks(TWO), linked: new Map([[sha(TARGET), TARGET]]), notCarried: new Map([[OTHER.slice(7), 'lost']]) }), /not one of not_servable, too_large: nothing packed/);
    assert.throws(() => buildBundle({ ...F.inputs(), notCarried: NOT_SERVABLE }), /carries no links, so nothing is left out/);
  });

  it('the core-only checker holds the links as the full one does: they are the core\'s', () => {
    const coreOf = (files) => byId(verifyFiles(files, { name: 'linked', pinned: F.pinned(), coreOnly: true }), 'references');
    const all = coreOf(allCarried().files);
    assert.equal(all.code, 'core_only', 'every link checked; the record\'s commit is the profile\'s to read, as before');
    assert.match(all.reason, /the record's 1 link\(s\): 1 checked/);
    assert.deepEqual([coreOf(built().files).status, coreOf(built().files).code], ['not_checked', 'link_not_carried'], 'a target not carried, as the full checker says');
    const wrong = edit(built().files, (m) => m.set(`linked/${sha(TARGET)}`, Buffer.from('other')));
    assert.equal(coreOf(wrong).code, 'relation_target_mismatch');
    assert.equal(byId(check(allCarried().files), 'references').code, 'ok');
  });

  it('the browser copy gives the same result over a 0.3 bundle, and over each link failure', () => {
    const sandbox = { TextEncoder, TextDecoder }; vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(OUT, 'utf8'), sandbox, { filename: 'aeiiea-verify.browser.js' });
    const api = sandbox[GLOBAL_NAME];
    const EXCERPT = fs.readFileSync(F.EXCERPT_FILE);
    const plain = (x) => JSON.parse(JSON.stringify(x));
    const b = built();
    for (const files of [b.files, allCarried().files, edit(b.files, (m) => m.set(`linked/${sha(TARGET)}`, Buffer.from('other'))), edit(b.files, (m) => m.set(`linked/${'c'.repeat(64)}`, TARGET)), restate(b.files, (j) => { j.notCarried[0].reason = 'lost'; })]) {
      const node = plain(verifyFiles(files, { name: 'linked', pinned: parseMap(EXCERPT) }));
      const browser = plain(api.verifyFiles(files, { name: 'linked', pinned: api.parseMap(new Uint8Array(EXCERPT)) }));
      assert.deepEqual(browser, node);
    }
  });
});
