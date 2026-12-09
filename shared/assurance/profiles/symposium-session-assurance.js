'use strict';
// The verification profile for Symposium records: symposium-session-assurance
// 0.2.0 (assurance/PORTABLE_BUNDLE_V0_1.md §6.2; assurance/
// HISTORICAL_INSTRUMENTS.md §3, §12). A profile is what one artifact type
// adds to the generic core: the material it may carry, the assurance
// capabilities it can establish, where it finds the producer's code commit
// inside the record, how it resolves the record's instrument, and its own
// checks. Its name and version are its own, apart from the record's
// schemaVersion.
//
// 0.2.0 against 0.1.0 (which stays as released, at the deploy commits
// before this one; legacy replay is that verifier, pinned, never a mode of
// this one): a record is verified against the instrument it was made with.
// The `source` check resolves the snapshot from the record's commit and the
// verifier's pinned map; instrument and invariants run only against a
// snapshot resolved `present`, and otherwise report the resolution's code.
// The opener comparison and invariant key on
// policies.startOrder.defaultOpenerPolicy, which arrived with the opener
// field (§12.7). Every invariant declares the marker that switches it on,
// the field it requires and the producer that writes it, so the history
// check (scripts/assurance-history.js invariants) can hold each marker to
// the code at every committed commit.
//
// Selected from the record's artifactType by profiles/registry.js, never
// from a label in bundle.json.

const { firstDiff, show, getPath, own, isObject } = require('../lib/compare');
const { sha256Prefixed } = require('../lib/hash');
const { pass, fail, notChecked, CODES } = require('../lib/result');
const { resolve, outcomeOf, loadPinnedMap, MAP_VERSION, SNAPSHOT_PATH } = require('../resolve');
const { readObject } = require('../lib/json');

const NAME = 'symposium-session-assurance';
const VERSION = '0.2.0';
const APPLIES_TO = 'symposium_session';
const SNAPSHOT_FILE = 'instrument/snapshot.json';
const ABNORMAL_ENDINGS = Object.freeze(['run_timeout', 'force_stopped']);

// The model keys that took part, in seat order: the conditions block names
// them beside the models array (built from the same list); metadata is the
// fallback for an older record.
function participatingKeys(record) {
  const sg = getPath(record, 'instrumentVersion.dialogue.conditions.structuralGuidance');
  if (Array.isArray(sg) && sg.every((s) => s && typeof s.key === 'string')) return sg.map((s) => s.key);
  const meta = getPath(record, 'metadata.models');
  if (Array.isArray(meta)) return meta.map((m) => m && m.key).filter((k) => typeof k === 'string');
  return [];
}

// Check 11. Every record field the snapshot provides an expected value for,
// for the participating models only; what the snapshot does not hold is
// reported, not compared.
function instrumentCheck({ record, snapshot, resolution }) {
  const iv = record.instrumentVersion;
  if (!isObject(iv)) return fail('instrument_block_absent', 'the record has no `instrumentVersion` block');
  const gate = materialGate(resolution);
  if (gate) return gate;
  if (!snapshot) return notChecked('snapshot_absent', `\`${SNAPSHOT_FILE}\` is absent`);
  const fp = snapshot.fingerprints;
  if (!isObject(fp)) return fail('snapshot_malformed', 'the snapshot has no `fingerprints`');

  const diffs = [];
  const compared = [];
  const reported = [];
  const cmp = (field, recordValue, snapshotValue) => {
    compared.push(field);
    const d = firstDiff(recordValue, snapshotValue);
    if (d) diffs.push({ field: d.path ? `${field}.${d.path}` : field, record: d.a, snapshot: d.b });
  };

  // The auditor: identity and sampling by its key, prompts, validator, completeness.
  const auditorKey = getPath(iv, 'auditor.key');
  const byKey = getPath(fp, 'auditors.byKey') || {};
  const aud = own(byKey, auditorKey) ? byKey[auditorKey] : undefined;
  if (!aud) diffs.push({ field: 'auditor.key', record: auditorKey, snapshot: Object.keys(byKey) });
  else {
    cmp('auditor.modelId', getPath(iv, 'auditor.modelId'), aud.modelId);
    cmp('auditor.provider', getPath(iv, 'auditor.provider'), aud.provider);
    cmp('auditor.samplingParams', getPath(iv, 'auditor.samplingParams'), aud.sampling);
    reported.push(`auditor ${auditorKey}${auditorKey === getPath(fp, 'auditors.defaultKey') ? ' (the snapshot\'s default)' : ` (the snapshot's default is ${show(getPath(fp, 'auditors.defaultKey'))})`}`);
  }
  cmp('auditor.promptHashes.system', getPath(iv, 'auditor.promptHashes.system'), getPath(fp, 'auditor.promptHashes.system'));
  cmp('auditor.promptHashes.assessmentTemplate', getPath(iv, 'auditor.promptHashes.assessmentTemplate'), getPath(fp, 'auditor.promptHashes.assessmentTemplate'));
  cmp('auditor.validationHash', getPath(iv, 'auditor.validationHash'), getPath(fp, 'auditor.validationHash'));
  cmp('auditor.completeness', getPath(iv, 'auditor.completeness'), getPath(fp, 'auditor.completeness'));

  // The heuristic engine.
  cmp('heuristics.engineVersion', getPath(iv, 'heuristics.engineVersion'), getPath(fp, 'heuristics.engineVersion'));
  cmp('heuristics.sourceHash', getPath(iv, 'heuristics.sourceHash'), getPath(fp, 'heuristics.sourceHash'));

  // The dialogue prompts, the token policy, the debaters' window.
  cmp('dialogue.systemPromptHash', getPath(iv, 'dialogue.systemPromptHash'), getPath(fp, 'dialogue.systemPromptHash'));
  cmp('dialogue.turnPromptHash', getPath(iv, 'dialogue.conditions.turnPromptHash'), getPath(fp, 'dialogue.turnPromptHash'));
  cmp('dialogue.tokenPolicy', getPath(iv, 'dialogue.conditions.tokenPolicy'), getPath(fp, 'dialogue.tokenPolicy'));
  cmp('dialogue.contextTurns', getPath(iv, 'dialogue.conditions.contextTurns'), getPath(fp, 'dialogue.contextTurns'));

  // The conditions block's own fingerprint, recomputed by the producer's rule
  // (symposium/src/server/instrument-version.js, dialogueConditions: the
  // sha256 of JSON.stringify over the block without conditionHash, in the
  // key order the record carries) and required to equal the carried value,
  // so an instrument-identity field altered alone cannot pass (the outside
  // reader's cold read of 4da931de, repair 3).
  const conditions = getPath(iv, 'dialogue.conditions');
  if (isObject(conditions)) {
    const { conditionHash, ...rest } = conditions;
    const recomputed = sha256Prefixed(Buffer.from(JSON.stringify(rest), 'utf8'));
    compared.push('dialogue.conditions.conditionHash');
    if (conditionHash !== recomputed) diffs.push({ field: 'dialogue.conditions.conditionHash', record: conditionHash, snapshot: recomputed, against: 'recomputed' });
  }

  // Each participating model, against the snapshot's entry for its key.
  const keys = participatingKeys(record);
  const models = Array.isArray(getPath(iv, 'dialogue.models')) ? iv.dialogue.models : [];
  if (keys.length === 0) diffs.push({ field: 'dialogue.models', record: 'no participating model keys named in the record', snapshot: Object.keys(getPath(fp, 'dialogue.models') || {}) });
  else if (keys.length !== models.length) diffs.push({ field: 'dialogue.models.length', record: models.length, snapshot: `${keys.length} keys named in the record's conditions` });
  else {
    keys.forEach((k, i) => {
      const sm = getPath(fp, `dialogue.models.${k}`);
      const rm = models[i] || {};
      if (!sm) { diffs.push({ field: `dialogue.models.${k}`, record: rm.modelId, snapshot: undefined }); return; }
      cmp(`dialogue.models.${k}.modelId`, rm.modelId, sm.modelId);
      cmp(`dialogue.models.${k}.provider`, rm.provider, sm.provider);
      cmp(`dialogue.models.${k}.temperature`, rm.temperature, sm.temperature);
      cmp(`dialogue.models.${k}.requestProfile`, rm.requestProfile, sm.requestProfile);
      const sg = (getPath(iv, 'dialogue.conditions.structuralGuidance') || []).find((s) => s && s.key === k);
      cmp(`dialogue.models.${k}.structuralGuidance`, sg ? (sg.structuralGuidance == null ? null : sg.structuralGuidance) : null, sm.structuralGuidance == null ? null : sm.structuralGuidance);
    });
  }

  // The preset: its length and cadence are compared; its switches are the
  // preset's defaults, which the operator may override per run, so the
  // run's switches are reported beside them, not compared.
  const preset = getPath(iv, 'dialogue.conditions.preset');
  if (preset && typeof preset.key === 'string') {
    const sp = getPath(fp, `presets.${preset.key}`);
    if (!sp) diffs.push({ field: `presets.${preset.key}`, record: preset, snapshot: undefined });
    else {
      cmp(`presets.${preset.key}.turns`, preset.turns, sp.turns);
      cmp(`presets.${preset.key}.auditMinTurns`, preset.auditMinTurns, sp.auditMinTurns);
      cmp(`presets.${preset.key}.auditInterval`, preset.auditInterval, sp.auditInterval);
      reported.push(`preset ${preset.key}: defaults auditEnabled ${show(sp.auditEnabled)}, narratorEnabled ${show(sp.narratorEnabled)}, heuristicsEnabled ${show(sp.heuristicsEnabled)}; this run auditorEnabled ${show(record.auditorEnabled)}, narratorEnabled ${show(record.narratorEnabled)}, heuristicsEnabled ${show(record.heuristicsEnabled)} (operator switches, reported not compared)`);
    }
  } else reported.push('no preset in the record (an interactive run); length and cadence not compared');

  // The narrator: its prompt is compared; the model it used is reported
  // beside the snapshot's default order.
  cmp('narrator.systemPromptHash', getPath(iv, 'narrator.systemPromptHash'), getPath(fp, 'narrator.systemPromptHash'));
  reported.push(`narrator model ${show(getPath(iv, 'narrator.modelId'))}; the snapshot's default order ${show(getPath(fp, 'narrator.defaultOrder'))}`);

  // The final-audit policy the run recorded, against the snapshot's.
  const finalAudit = getPath(record, 'diagnostics.finalAudit');
  if (isObject(finalAudit)) cmp('policies.auditSchedule.final', finalAudit.policy, getPath(fp, 'policies.auditSchedule.final'));

  // The opener: the snapshot carries the default policy and the code's
  // hashes, not a list, so a non-default policy is reported. Keyed on the
  // default policy itself, which arrived with the record's opener field;
  // `startOrder` existed before either (§12.7).
  const defaultOpener = getPath(fp, 'policies.startOrder.defaultOpenerPolicy');
  const openerPolicy = getPath(record, 'metadata.opener.policy');
  if (defaultOpener !== undefined) {
    if (openerPolicy === defaultOpener) compared.push('policies.startOrder.defaultOpenerPolicy');
    else reported.push(`metadata.opener.policy ${show(openerPolicy)} is not the snapshot's default ${show(defaultOpener)}; the snapshot carries no list of policies, so this is reported, not compared`);
  }

  if (diffs.length) {
    const d = diffs[0];
    const against = d.against === 'recomputed' ? 'recomputed from the record\'s own conditions block' : 'snapshot';
    return fail('instrument_mismatch', `\`${d.field}\` differs: record ${show(d.record)}, ${against} ${show(d.snapshot)}`, { diffs, compared, reported });
  }
  return pass(
    `the instrument material of this run matches the snapshot the repository called ${show(snapshot.note)}, for every field the snapshot speaks to (${compared.length} fields; models ${keys.join(', ')})`,
    { compared, reported, note: snapshot.note == null ? null : snapshot.note },
  );
}

// Check 12. stopReason present; a canonical record consistent with D-026 as
// the code has it, and no stricter.
function runCheck({ record, line }) {
  const stop = record.stopReason;
  if (typeof stop !== 'string' || stop === '') return fail('stop_reason_absent', '`stopReason` is absent');
  const runType = line ? line.runType : undefined;
  if (runType !== 'canonical') return pass(`runType ${show(runType)}: the canonical rule (D-026) does not apply; stopReason ${stop}`);
  if (ABNORMAL_ENDINGS.includes(stop)) return fail('canonical_abnormal_ending', `canonical but \`stopReason\` is \`${stop}\`, which the batch runner never seals canonical (D-026)`);
  const problems = [];
  if (getPath(record, 'summary.isRunning') !== false) problems.push(`summary.isRunning is ${show(getPath(record, 'summary.isRunning'))}`);
  if (getPath(record, 'summary.auditor.auditInProgress') !== false) problems.push(`summary.auditor.auditInProgress is ${show(getPath(record, 'summary.auditor.auditInProgress'))}`);
  if (getPath(record, 'summary.narrator.inFlight') !== 0) problems.push(`summary.narrator.inFlight is ${show(getPath(record, 'summary.narrator.inFlight'))}`);
  if (problems.length) return fail('canonical_unsettled', `canonical but not settled as exported: ${problems.join('; ')}`, { problems });
  return pass(`canonical with stopReason ${stop}, settled as exported (isRunning false, auditInProgress false, narrator inFlight 0); the producer's settled state at the instant of sealing cannot be reconstructed from the record beyond these exported snapshots`);
}

// The invariants, as data (§12.9, condition 3). Each names the marker that
// switches it on (in the snapshot, or in the record itself), the field it
// requires, and the producer code that writes both: a file and the patterns
// that write them. scripts/assurance-history.js holds every marker to the
// producer at every committed commit and refuses a promotion where a marker
// is on and the producer does not write the field, which is how the opener
// defect (§12.7) would have been caught for every version.
//
// request-fallbacks is keyed on the record's own `diagnostics.requestFallbacks`,
// not on the snapshot's request profiles: the history shows thirteen
// commits, none deployed, where the snapshot already carried request
// profiles and the producer did not yet write requestFallback (it began at
// 08c2aaaf with the snapshot unchanged), so the snapshot cannot switch it
// on; the record field arrived in the same commit as the per-turn field.
const PRODUCER = 'symposium/src/server/orchestrator.js';
const INVARIANTS = Object.freeze([
  Object.freeze({
    id: 'final-audit-note',
    marker: Object.freeze({ in: 'snapshot', path: 'policies.auditSchedule.final', equals: 'terminal' }),
    requires: 'diagnostics.finalAudit',
    producer: Object.freeze({ file: PRODUCER, writes: Object.freeze(['\\bfinalAudit\\s*:\\s*state\\.finalAudit']) }),
    check(record) {
      const fa = getPath(record, 'diagnostics.finalAudit');
      if (!isObject(fa)) return { problem: 'the snapshot\'s final-audit policy is `terminal` and the record has no final-audit note' };
      if (fa.policy !== 'terminal') return { problem: `the final-audit note's policy is ${show(fa.policy)}; the snapshot's is terminal` };
      if (typeof fa.ran !== 'boolean' || !('reason' in fa)) return { problem: 'the final-audit note lacks its `ran`/`reason` pair' };
      return { held: `final audit: note present (ran ${fa.ran}${fa.reason ? `, ${fa.reason}` : ''})` };
    },
  }),
  Object.freeze({
    id: 'request-fallbacks',
    marker: Object.freeze({ in: 'record', path: 'diagnostics.requestFallbacks', producerWrites: '\\brequestFallbacks\\s*:' }),
    requires: 'transcript[].requestFallback',
    producer: Object.freeze({ file: PRODUCER, writes: Object.freeze(['\\brequestFallback\\s*:', '\\brequestFallbacks\\s*:']) }),
    check(record) {
      const transcript = record.transcript;
      if (!Array.isArray(transcript)) return { problem: 'the record has no transcript to carry `requestFallback` on' };
      const lacking = transcript.filter((t) => !t || !('requestFallback' in t) || !(t.requestFallback === null || typeof t.requestFallback === 'string'));
      if (lacking.length) return { problem: `${lacking.length} turn(s) lack \`requestFallback\` (null or a field name)` };
      const declared = getPath(record, 'diagnostics.requestFallbacks');
      if (!isObject(declared)) return { problem: '`diagnostics.requestFallbacks` is not an object' };
      // Counted on an object with no inherited members, so a model key such as "constructor" counts from 0 (G31).
      const counted = Object.create(null);
      for (const t of transcript) if (t && typeof t.requestFallback === 'string' && t.requestFallback && t.modelKey) counted[t.modelKey] = (counted[t.modelKey] || 0) + 1;
      if (firstDiff(declared, counted)) return { problem: `\`diagnostics.requestFallbacks\` does not count the transcript's fallbacks: ${show(declared)} against ${show(counted)}` };
      return { held: `request fallbacks: every turn carries requestFallback; diagnostics count ${show(counted)}` };
    },
  }),
  Object.freeze({
    id: 'opener',
    marker: Object.freeze({ in: 'snapshot', path: 'policies.startOrder.defaultOpenerPolicy' }),
    requires: 'metadata.opener',
    producer: Object.freeze({ file: PRODUCER, writes: Object.freeze(['\\bopener\\s*:\\s*\\{\\s*policy']) }),
    check(record) {
      const opener = getPath(record, 'metadata.opener');
      if (!isObject(opener) || typeof opener.policy !== 'string') return { problem: 'the snapshot carries a default opener policy and the record has no `metadata.opener`' };
      return { held: `opener: policy ${opener.policy}, start ${show(opener.startModel)}` };
    },
  }),
]);

// Whether an invariant's marker is on, for a record and its snapshot's
// fingerprints.
function markerOn(inv, { record, fingerprints }) {
  const m = inv.marker;
  const value = getPath(m.in === 'record' ? record : fingerprints, m.path);
  return 'equals' in m ? value === m.equals : value !== undefined && value !== null;
}

// When the resolution does not let the material checks run, the result
// they take instead (§12.3); null when they run.
function materialGate(resolution) {
  if (!resolution) return null;
  const o = outcomeOf(resolution);
  return o.material ? { ...o.material } : null;
}

// Check 13. The invariants of the instrument this record was made with,
// each switched on by its declared marker, never by a date.
function invariantsCheck({ record, snapshot, resolution }) {
  const gate = materialGate(resolution);
  if (gate) return gate;
  if (!snapshot) return notChecked('snapshot_absent', `\`${SNAPSHOT_FILE}\` is absent`);
  const fingerprints = snapshot.fingerprints || {};
  const problems = [];
  const held = [];
  for (const inv of INVARIANTS) {
    if (!markerOn(inv, { record, fingerprints })) continue;
    const r = inv.check(record);
    if (r.problem) problems.push(r.problem);
    else held.push(r.held);
  }
  if (problems.length) return fail('invariant_violated', problems[0], { problems, held });
  return pass(held.length ? `the snapshot's policies hold in the record: ${held.join('; ')}` : 'the snapshot names no policy this record is held to', { held });
}

// Check 10. Which instrument the record was made with: the resolution of
// its commit against the verifier's pinned map and the carried snapshot.
function sourceCheck({ resolution, mapUsed }) {
  if (!resolution) return notChecked('inputs_unavailable', 'the record is not readable, so its commit cannot be resolved');
  const r = outcomeOf(resolution).source;
  // A map the caller supplied is said so, beside the result it produced
  // (the outside reader's code read, F-02).
  if (mapUsed && mapUsed.origin === 'explicit-override') {
    return { ...r, reason: `${r.reason}; resolved with a commit-to-snapshot map supplied by the caller${mapUsed.digest ? ` (sha256:${mapUsed.digest.slice(0, 8)})` : ''}, not this verifier's own`, detail: { ...r.detail, map: 'explicit-override' } };
  }
  return r;
}

// ---- What the core asks of this profile (stop 2, unit 2: the debate kind's rules out of the core;
// the contract spec's G18 and G25). The core reads a bundle's own files, runs its nine checks and
// renders what they establish; everything that rests on the debate harness's instrument (the
// commit-to-snapshot map, the carried snapshot, the resolution, the sentences and the capability) is
// this profile's, below. Check 6 takes no claim of bundle.json's from 0.7.0 (G27 removed; stop 5b).

// The map this profile resolves a record's commit with: the one this verifier was released with,
// read once (it does not change under a running process), unless the caller supplies one.
let pinnedOnce = null;
function pinnedDefault() {
  if (!pinnedOnce) pinnedOnce = loadPinnedMap();
  return pinnedOnce;
}

// Which map a result was resolved with (the outside reader's code read, F-02): the one this
// verifier was released with, or one the caller supplied; whether it loaded; the SHA-256 of its
// exact bytes; its heads.
function mapIdentity(pinned, explicit) {
  return {
    origin: explicit ? 'explicit-override' : 'pinned-release',
    status: pinned && pinned.map ? 'loaded' : pinned && pinned.error === 'absent' ? 'absent' : 'unreadable',
    digest: pinned && typeof pinned.digest === 'string' ? pinned.digest : null,
    heads: pinned && pinned.map ? pinned.map.scope.heads : null,
    commits: pinned && pinned.map ? Object.keys(pinned.map.commits).length : 0,
  };
}

// The codes of the instrument check that say the instrument could not be resolved, not that it differs.
const RESOLUTION_CODES = Object.freeze(['historical_snapshot_not_committed', 'producer_commit_unknown', 'archive_coverage_unresolved', 'snapshot_missing_required', 'snapshot_unreadable', 'snapshot_mismatch', 'snapshot_not_expected']);

module.exports = {
  name: NAME,
  version: VERSION,
  appliesTo: APPLIES_TO,
  // Required whatever the resolution: nothing. The snapshot is required
  // exactly when the resolution says the record's commit had one, and the
  // source check reports its absence (§3).
  requires: Object.freeze([]),
  // The material a bundle of this type may carry; the exporter asks for it.
  materials: Object.freeze([SNAPSHOT_FILE]),
  // The schemas a record of this type is read by are its kind's (kinds.js, schemaVersions), the pair
  // its own sealed schemaVersion names, no longer the profile's (stop 3; F-28 step 1c): the checks come
  // from here, the shape from the record's own version, so no record's claim chooses a check.
  // The assurance flags this profile registers and validates with its own checks.
  capabilities: Object.freeze(['instrumentMatch']),
  // The checks it adds after the nine core checks, in order.
  checkIds: Object.freeze(['source', 'instrument', 'run', 'invariants']),
  checks: Object.freeze([
    Object.freeze({ id: 'source', run: sourceCheck }),
    Object.freeze({ id: 'instrument', run: instrumentCheck }),
    Object.freeze({ id: 'run', run: runCheck }),
    Object.freeze({ id: 'invariants', run: invariantsCheck }),
  ]),
  invariants: INVARIANTS,
  markerOn,

  // The record's instrument, resolved from its commit exactly as the record
  // states it, the verifier's pinned map and the carried snapshot bytes
  // (null when none is carried).
  resolveMaterial({ record, snapshotBytes, pinned }) {
    return resolve({ commit: this.commitAsStated(record), pinned, snapshotBytes: snapshotBytes || null });
  },

  // The commit exactly as the record states it: the value of
  // instrumentVersion.codeCommit, or undefined when the field (or the block)
  // is absent. locateCommit below normalizes it for display; this does not.
  commitAsStated(record) {
    const iv = record && record.instrumentVersion;
    if (!iv || typeof iv !== 'object' || !Object.prototype.hasOwnProperty.call(iv, 'codeCommit')) return undefined;
    return iv.codeCommit;
  },

  // Whether the record's own commit field keeps the contract (resolve.js):
  // null, or 40 lowercase hexadecimal characters. Returns null when it does,
  // or the reason when it does not, for the core's references check.
  commitProblem(record) {
    const c = this.commitAsStated(record);
    if (c === null || (typeof c === 'string' && /^[0-9a-f]{40}$/.test(c))) return null;
    if (c === undefined) return 'the record carries no `instrumentVersion.codeCommit`; its producer has written one, a commit or null, in every record since 2026-02-25';
    return `the record's \`instrumentVersion.codeCommit\` is ${JSON.stringify(c)}, neither 40 lowercase hexadecimal characters nor null`;
  },

  // Whether the bundle carries the material for a profile capability: the
  // claim the generator may write, which the profile's checks then test.
  // From 0.2.0, only a snapshot resolved `present` carries instrumentMatch.
  capabilityCarried(capability, { record, snapshot, resolution }) {
    if (capability === 'instrumentMatch') {
      return Boolean(resolution && resolution.state === 'present' && snapshot && snapshot.fingerprints && record && record.instrumentVersion);
    }
    return false;
  },

  // Where a Symposium record names the code that produced it. Returned as
  // found (the core's references check validates the form).
  locateCommit(record) {
    const c = record && record.instrumentVersion ? record.instrumentVersion.codeCommit : undefined;
    return typeof c === 'string' ? c : null;
  },

  participatingKeys,

  // The profile's own material from the bundle (the carried snapshot, read strictly as an object or
  // unreadable), and the record's instrument resolved with the map: the caller's, or this verifier's.
  // What the core keeps for this profile and hands to its checks, as they have always read it.
  prepare({ files, record, pinned }) {
    const explicit = pinned !== undefined && pinned !== null;
    const map = explicit ? pinned : pinnedDefault();
    const snapshotBytes = (files && files.get(SNAPSHOT_FILE)) || null;
    const snapshotRead = readObject(snapshotBytes || undefined);
    const resolution = record ? this.resolveMaterial({ record, snapshotBytes, pinned: map }) : null;
    return { pinned: map, mapUsed: mapIdentity(map, explicit), snapshotBytes, snapshotRead, snapshot: snapshotRead.value, resolution };
  },

  // Check 6, step 5 (G27 removed at contract 0.3.0; the owner, 18 Nov; stop 5b; the spec's Annex A.3a):
  // the members of bundle.json this profile derives from the resolution, and whether a bundle states a
  // resolution this checker cannot make: the record's commit not covered by the map used, and
  // bundle.json's own `provenance.instrument.resolution` not itself `not-covered`. The core then leaves
  // those members out on both sides, unread, and compares the rest; it takes none of them from bundle.json.
  resolutionMembers: Object.freeze(['assurance.instrumentMatch', 'provenance.instrument', 'verification.verdict', 'verification.codes']),
  resolutionUnmade({ bundle, prepared }) {
    if (!prepared || !prepared.resolution || prepared.resolution.state !== 'not-covered') return null;
    if (getPath(bundle, 'provenance.instrument.resolution') === 'not-covered') return null;
    return { commit: prepared.resolution.commit };
  },

  // What this profile's checks establish and do not, in its own words (G25): each as
  // ['established', text] or [kind, text], kind 'failed' or 'not-checked', in the order rendered.
  render({ checks, prepared }) {
    const status = (id) => checks.find((c) => c.id === id)?.status;
    const out = [];
    const inst = checks.find((c) => c.id === 'instrument');
    if (inst && inst.status === 'pass') {
      out.push(['established', `the instrument material of this run matches the snapshot the repository called ${show(getPath(prepared.snapshot, 'note'))}, for every field the snapshot speaks to`]);
    } else {
      // Not checked because the source failed (the wrong material) is a failure; not checked
      // because it could not be resolved is not.
      const kind = !inst || inst.status === 'fail' || status('source') === 'fail' ? 'failed' : 'not-checked';
      if (inst && RESOLUTION_CODES.includes(inst.code)) out.push([kind, `that the instrument material of this run matches the instrument it was made with: ${CODES[inst.code].text}`]);
      else out.push([kind, 'that the instrument material of this run matches the carried snapshot']);
    }
    if (prepared.mapUsed.origin === 'explicit-override' && prepared.resolution) {
      out.push(['not-checked', `that the commit-to-snapshot map used is the repository's own history: it was supplied by the caller${prepared.mapUsed.digest ? ` (sha256:${prepared.mapUsed.digest})` : ''}, not the one this verifier was released with, so the source result holds only as far as that map does`]);
    }
    return out;
  },

  // A capability of this profile, as its own checks evaluated it.
  evaluate(capability, { checks }) {
    return capability === 'instrumentMatch' && checks.find((c) => c.id === 'instrument')?.status === 'pass';
  },

  // The 0.2 projection's instrument member, from the resolution and the carried snapshot.
  instrument02({ snapshot, resolution }) {
    return {
      resolution: resolution ? resolution.state : null,
      snapshot: resolution ? resolution.expected : null,
      file: snapshot ? SNAPSHOT_FILE : null,
      note: snapshot && typeof snapshot.note === 'string' ? snapshot.note : null,
    };
  },

  // The results the resolution alone gives, which the 0.2 projection labels a bundle with.
  expectedResults(resolution) {
    const o = outcomeOf(resolution);
    return [o.source, ...(o.material ? [o.material] : [])];
  },

  // Every derivation this profile was released with, frozen and never edited (profiles/frozen/; stop 3,
  // F-28 step 1b): what each released version put in bundle.json, by the bundle format it wrote. The
  // 0.1 projection reads 0.1.0's; check 6 holds a bundle to another only where today's derivation
  // differs and that one reproduces bundle.json exactly; the verdict is today's checks'.
  frozen: Object.freeze([
    require('./frozen/symposium-session-assurance-0.1.0'),
    require('./frozen/symposium-session-assurance-0.2.0'),
  ]),
};
