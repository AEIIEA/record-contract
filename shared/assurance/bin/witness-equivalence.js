#!/usr/bin/env node
'use strict';
// The equivalence record (witness/equivalence.js), written to a file:
//
//   node shared/assurance/bin/witness-equivalence.js --out assurance/WITNESS-EQUIVALENCE-2026-10-15.md [--no-mutations]
//
// Exit 0 when equivalence holds, 1 when it does not, 2 on usage or when
// the reference tool is absent. Reads no environment variable; the only
// process it starts is openssl, through the reference wrapper.
const fs = require('node:fs');
const { loadNativeModule } = require('../witness/native/load-node');
const { runEquivalence, renderRecord } = require('../witness/equivalence');

async function main(argv) {
  let out = null; let mutations = true;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--out') out = argv[++i];
    else if (argv[i] === '--no-mutations') mutations = false;
    else throw new Error(`unknown argument: ${argv[i]}`);
  }
  if (!out) throw new Error('usage: witness-equivalence.js --out <record.md> [--no-mutations]');
  const { read } = await loadNativeModule();
  const result = runEquivalence({ read, mutations });
  fs.writeFileSync(out, renderRecord(result));
  return { exit: result.holds ? 0 : 1, result };
}

if (require.main === module) {
  main(process.argv.slice(2)).then((r) => {
    const s = r.result.summary;
    process.stdout.write(`witness equivalence: ${r.result.holds ? 'holds' : 'DOES NOT HOLD'}; ${r.result.rows.length} cases, ${s.agree} agree, ${s.stricter} native stricter (named), ${s.disagreements} disagreements\n`);
    process.exit(r.exit);
  }).catch((e) => { process.stderr.write(`witness-equivalence: ${e.message}\n`); process.exit(2); });
}

module.exports = { main };
