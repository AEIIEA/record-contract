#!/usr/bin/env node
'use strict';
// Verify a portable bundle, offline.
//
//   node shared/assurance/bin/aeiiea-verify.js [--core-only] [--map <commits.json>] <bundle folder>
//
// --core-only: check as a checker implementing only the core (the spec's Q1; stop 2): the nine core
// checks, the kind's schemas from its registry row, and the kind's profile checks reported not
// checked (core_only), so the verdict is at most partial.
//
// The record's instrument is resolved with the commit-to-snapshot map this
// verifier carries (shared/assurance/history/commits.json, present only in a
// deploy commit), or with the map given by --map: for instance one you
// regenerated from the repository's history with
// scripts/assurance-history.js map. Without either, a record that names a
// commit is reported unresolved.
//
// Prints one JSON object (verdict, checks with reasons, what is established
// and what is not). Exit 0 for pass, 2 for partial, 3 for unresolved, 1
// for fail, 64 when the argument is refused (a URL, a missing folder).
// Reads only the folder and the verifier's own files.
const fs = require('node:fs');
const { verifyBundle } = require('../verify');
const { parseMap } = require('../resolve');

const args = process.argv.slice(2);
let pinned;
let coreOnly = false;
if (args[0] === '--core-only') { coreOnly = true; args.shift(); }
if (args[0] === '--map') {
  let bytes;
  try { bytes = fs.readFileSync(args[1]); } catch { process.stderr.write(`aeiiea-verify: no map at ${args[1]}\n`); process.exit(64); }
  pinned = parseMap(bytes);
  if (pinned.error) { process.stderr.write(`aeiiea-verify: the map ${pinned.error}\n`); process.exit(64); }
  args.splice(0, 2);
}
if (args.length !== 1) {
  process.stderr.write('aeiiea-verify: give me one bundle folder\n');
  process.exit(64);
}
const result = verifyBundle(args[0], { pinned, coreOnly });
process.stdout.write(JSON.stringify(result, null, 2) + '\n');
process.exit({ pass: 0, partial: 2, unresolved: 3, fail: 1, refused: 64 }[result.verdict] ?? 1);
