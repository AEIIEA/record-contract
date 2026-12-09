'use strict';
// Check results and their codes (assurance/HISTORICAL_INSTRUMENTS.md §12.3).
// Every result is { status, code, reason, detail? }: the status is one of
// four, the code is a stable name from the fixed vocabulary below, and the
// reason is the human sentence. The verdict reads statuses only; a reader
// such as the Readout words a result from its code, never by matching the
// reason's words. Each code names the statuses it may carry, and a helper
// refuses any other pairing, so a code cannot drift in meaning.

const STATUSES = Object.freeze(['pass', 'fail', 'not_checked', 'unresolved']);

const P = ['pass'];
const F = ['fail'];
const N = ['not_checked'];

const CODES = Object.freeze({
  ok: { statuses: P, text: 'the check passed' },
  check_threw: { statuses: F, text: 'the check could not run to completion; a defect in the verifier, counted as a failure' },
  inputs_unavailable: { statuses: N, text: 'an input this check needs is absent or unreadable; another check names which' },

  // bundle-integrity
  folder_empty: { statuses: F, text: 'the folder is empty' },
  profile_material_absent: { statuses: F, text: 'a file the verification profile requires is absent' },
  bundle_json_unreadable: { statuses: F, text: '`bundle.json` is absent or does not parse' },
  bundle_version_unknown: { statuses: F, text: 'the bundle declares a version this verifier does not know' },
  checksums_unreadable: { statuses: F, text: 'the checksum manifest is absent or malformed' },
  checksums_mismatch: { statuses: F, text: 'the files carried do not agree with the checksum manifest carried' },
  // record-bytes
  record_file_missing: { statuses: F, text: 'no record file is carried' },
  record_file_ambiguous: { statuses: F, text: 'more than one record file is carried' },
  record_size_mismatch: { statuses: F, text: 'the record file\'s size is not what `bundle.json` says' },
  // commitment
  index_line_missing: { statuses: F, text: 'no index line is carried' },
  index_line_ambiguous: { statuses: F, text: 'more than one index line is carried' },
  index_line_unparseable: { statuses: F, text: 'the index line does not parse' },
  index_line_misfiled: { statuses: F, text: 'the index line is carried under another day than its own date' },
  commitment_mismatch: { statuses: F, text: 'the record\'s bytes do not hash to the carried commitment' },
  // identity, key
  identity_mismatch: { statuses: F, text: 'an identity field is absent, empty, or differs between the record and its index line' },
  key_mismatch: { statuses: F, text: 'the index line\'s storage key is not the one the record reconstructs to' },
  // projection-consistency
  generator_metadata_invalid: { statuses: F, text: 'the generator\'s own metadata in `bundle.json` is malformed or outside the allowlist' },
  kernel_underivable: { statuses: F, text: 'the derived values cannot be computed from the carried files' },
  projection_mismatch: { statuses: F, text: 'a value in `bundle.json` differs from its recomputation from the carried files' },
  // from 0.7.0 (contract 0.3.0; G27 removed; stop 5b): check 6 where this checker's map does not cover the
  // record's commit, every other member equal (the spec's §6.4, check 6, step 5)
  resolution_not_covered: { statuses: N, text: 'the members of `bundle.json` that rest on resolving the record\'s code were not recomputed: this checker\'s commit-to-snapshot map does not cover it, and nothing of them is taken from `bundle.json`' },
  // schema
  schema_copy_differs: { statuses: F, text: 'a carried schema is absent or is not the schema this verifier applies' },
  schema_rejected: { statuses: F, text: 'the record or its index line does not satisfy its schema' },
  schema_version_unlisted: { statuses: F, text: 'the record names a schemaVersion its kind has not published, so it is not read' },
  // references
  commit_malformed: { statuses: ['fail', 'not_checked'], text: 'the record\'s code commit is absent or malformed: neither 40 lowercase hexadecimal characters nor null' },
  commit_mismatch: { statuses: F, text: '`bundle.json` names a different code commit from the record' },
  // A record's own links (G23; stop 4, units 2 and 3): check 8, references.
  relations_malformed: { statuses: F, text: 'a link of the record is not `{ type, target: { sha256 } }`, one of the two types, its target a SHA-256, and nothing else' },
  // links are the contract's from 0.3.0 (the design session, 15 Nov)
  relations_need_newer_contract: { statuses: F, text: 'the record carries links, and declares a contract version before 0.3.0, or none: a record\'s links are the contract\'s from 0.3.0' },
  // a contract version the checker doesn't know: said, never passed (the design session, 15 Nov)
  contract_unknown: { statuses: N, text: 'the record declares a contract version this checker doesn\'t know: whatever that version adds is not checked' },
  relations_need_newer_format: { statuses: F, text: 'the record carries links, and a format 0.2 bundle holds none: links are bundled in format 0.3' },
  relations_absent: { statuses: F, text: 'a format 0.3 bundle holds a record with links, and this record has none' },
  linked_unnamed: { statuses: F, text: 'a file is carried under `linked/` that no link of the record names by its SHA-256' },
  relation_target_mismatch: { statuses: F, text: 'a link names a target by its SHA-256, and the bytes carried under that name hash to another' },
  // a link whose target the bundle doesn't carry: not checked, never passed; and bundle.json's statement
  // of why, malformed (the design session, 14 Nov, item 5)
  link_not_carried: { statuses: N, text: 'a link\'s target is not carried, so that link is not checked; bundle.json\'s reason, if it states one, is a statement not checked' },
  not_carried_malformed: { statuses: F, text: 'bundle.json\'s `notCarried` is not a list of a link\'s target not carried and one of the stated reasons, each once' },
  // claims
  assurance_flags_absent: { statuses: F, text: '`bundle.json` states no assurance flags' },
  assurance_flags_malformed: { statuses: F, text: 'an assurance flag is missing or is not true or false' },
  claim_unsupported: { statuses: F, text: 'the bundle claims an assurance the carried material does not support' },
  // the profile, when none is registered for the record's type
  profile_missing: { statuses: N, text: 'no verification profile is registered for this record\'s type; only the core checks ran' },
  // the profile, when the record's kind is checked by the core alone, by its row's design (stop 4; the
  // design session's answer 1): a pass, and the only code that check passes with
  core_by_design: { statuses: P, text: 'this record\'s kind is checked by the core alone, by design: its row in the registry of record kinds names no profile' },
  // a profile check a checker implementing only the core skips (the spec's Q1, G18; stop 2): never the
  // code for evidence not kept
  core_only: { statuses: N, text: 'not recomputed: this checker implements the core only' },

  // source: the resolution of the instrument material (§3, §12.3)
  historical_snapshot_not_committed: { statuses: ['pass', 'not_checked'], text: 'the repository\'s history proves the record\'s code had no instrument snapshot, so the instrument could not be checked' },
  producer_commit_unknown: { statuses: N, text: 'the record does not name the code that made it, so attribution to code could not be established' },
  archive_coverage_unresolved: { statuses: ['unresolved'], text: 'the record\'s code commit is not covered by this verifier\'s commit-to-snapshot map, so which instrument applies could not be resolved' },
  snapshot_missing_required: { statuses: ['fail', 'not_checked'], text: 'the record\'s code had an instrument snapshot and the bundle does not carry it' },
  snapshot_unreadable: { statuses: ['fail', 'not_checked'], text: 'the carried instrument snapshot does not parse' },
  snapshot_mismatch: { statuses: ['fail', 'not_checked'], text: 'the carried instrument snapshot is not the one committed with the record\'s code' },
  snapshot_not_expected: { statuses: ['fail', 'not_checked'], text: 'the bundle carries an instrument snapshot where none can belong: the record\'s code had none, or the record names no code to tie one to' },

  // instrument, run, invariants
  snapshot_absent: { statuses: N, text: 'no instrument snapshot is carried' },
  instrument_block_absent: { statuses: F, text: 'the record has no instrument block' },
  snapshot_malformed: { statuses: F, text: 'the carried snapshot has no fingerprints' },
  instrument_mismatch: { statuses: F, text: 'the record\'s instrument differs from the snapshot in a field the snapshot speaks to' },
  stop_reason_absent: { statuses: F, text: 'the record does not say why the run stopped' },
  canonical_abnormal_ending: { statuses: F, text: 'a canonical record ended in a way the batch runner never seals canonical' },
  canonical_unsettled: { statuses: F, text: 'a canonical record was not settled as exported' },
  invariant_violated: { statuses: F, text: 'a policy the instrument names does not hold in the record' },
});

function make(status, code, reason, detail) {
  const entry = CODES[code];
  if (!entry) throw new Error(`unknown result code ${JSON.stringify(code)}`);
  if (!entry.statuses.includes(status)) throw new Error(`result code ${code} is not used with status ${status}`);
  return { status, code, reason, ...(detail ? { detail } : {}) };
}

const pass = (reason, detail) => make('pass', 'ok', reason, detail);
const passAs = (code, reason, detail) => make('pass', code, reason, detail);
const fail = (code, reason, detail) => make('fail', code, reason, detail);
const notChecked = (code, reason, detail) => make('not_checked', code, reason, detail);
const unresolved = (code, reason, detail) => make('unresolved', code, reason, detail);

// The verdict from the checks' statuses alone: any fail gives fail; else any
// unresolved gives unresolved; else any not_checked gives partial; else pass.
// `refused` is an input outcome, never a verdict of this rule.
function verdictOf(checks) {
  if (checks.some((c) => c.status === 'fail')) return 'fail';
  if (checks.some((c) => c.status === 'unresolved')) return 'unresolved';
  if (checks.some((c) => c.status === 'not_checked')) return 'partial';
  return 'pass';
}

module.exports = { STATUSES, CODES, pass, passAs, fail, notChecked, unresolved, verdictOf };
