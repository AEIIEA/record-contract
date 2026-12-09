#!/usr/bin/env node
'use strict';
// Write a portable bundle for one record from explicit local files.
//
//   node shared/assurance/bin/aeiiea-bundle.js \
//     --record <record.json> --index <line.jsonl> --snapshot <instrument-fingerprints.json> \
//     --custody <custody.json> --out <directory> \
//     [--generated-at <ISO date-time>] [--generator-commit <40 hex>] [--include-locator] [--map <commits.json>]
//
// Give --snapshot only when the record's commit had one. The record's
// instrument is resolved with the commit-to-snapshot map shared/assurance
// carries in a deploy commit, or with --map.
// Reads only the files named; no environment variable, no storage, no network.
const fs = require('node:fs');
const path = require('node:path');
const { writeBundle } = require('../bundle');
const { parseMap } = require('../resolve');

function parseArgs(argv) {
  const out = { includeLocator: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    switch (a) {
      case '--record': out.record = next(); break;
      case '--index': out.index = next(); break;
      case '--snapshot': out.snapshot = next(); break;
      case '--custody': out.custody = next(); break;
      case '--out': out.out = next(); break;
      case '--generated-at': out.generatedAt = next(); break;
      case '--generator-commit': out.generatorCommit = next(); break;
      case '--include-locator': out.includeLocator = true; break;
      case '--force': out.force = true; break;
      case '--map': out.map = next(); break;
      default: throw new Error(`unknown argument ${a}`);
    }
  }
  for (const k of ['record', 'index', 'custody', 'out']) if (!out[k]) throw new Error(`--${k} is required`);
  return out;
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    process.stderr.write(`aeiiea-bundle: ${e.message}\n`);
    process.exit(64);
  }
  let pinned;
  if (args.map) {
    pinned = parseMap(fs.readFileSync(args.map));
    if (pinned.error) { process.stderr.write(`aeiiea-bundle: the map ${pinned.error}\n`); process.exit(64); }
  }
  const folder = writeBundle({
    recordBytes: fs.readFileSync(args.record),
    recordFilename: path.basename(args.record),
    indexLineBytes: fs.readFileSync(args.index),
    snapshotBytes: args.snapshot ? fs.readFileSync(args.snapshot) : null,
    custody: JSON.parse(fs.readFileSync(args.custody, 'utf8')),
    generatedAt: args.generatedAt || new Date().toISOString(),
    generatorCommit: args.generatorCommit || null,
    includeLocator: args.includeLocator,
    force: Boolean(args.force),
    pinned,
  }, args.out);
  process.stdout.write(`${folder}\n`);
}

main();
