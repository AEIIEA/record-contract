#!/usr/bin/env node
'use strict';
// The one acceptance decision, run offline over preserved files
// (witness/establish.js; witness/PROCEDURE.md §6): the snapshot, the
// request, the response, the trust file (exactly one certificate, the
// pinned root), the intermediates apart, and the authority's reviewed
// policy. Prints every step of the chain, the root's fingerprint, the
// policy's answer and the decision. Established only when the chain holds
// in every step and the policy approves the root and the token's
// identifier; otherwise not established, with every failing part named;
// not checked when a check could not be completed.
//
//   node shared/assurance/bin/witness-establish.js --snapshot <snapshot.txt> --request <req-*.tsq> \
//     --response <proof>.tsr --trust <root.pem> [--untrusted <chain.pem>] --policy <policy.json> [--at <ISO date-time>]
//
// --at (Stage 3 step 3, the reader's S3-R02): the explicit verification
// time handed to the tool for the timestamp and the path alike, recorded
// in the output; absent, the tool's own clock decides.
//
// Reads no environment variable, contacts nothing; the only process it
// causes to start is openssl, through the reference wrapper. Exit 0:
// established. Exit 1: not established. Exit 2: not checked, or usage.
const fs = require('node:fs');
const { establish } = require('../witness/establish');

function parseArgs(argv) {
  const out = {};
  const keys = { '--snapshot': 'snapshot', '--request': 'tsq', '--response': 'tsr', '--trust': 'caFile', '--untrusted': 'untrusted', '--policy': 'policyFile', '--at': 'at' };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!(a in keys)) throw new Error(`unknown argument: ${a}`);
    if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
    out[keys[a]] = argv[++i];
  }
  for (const k of ['snapshot', 'tsq', 'tsr', 'caFile', 'policyFile']) if (!out[k]) throw new Error('usage: witness-establish.js --snapshot <snapshot.txt> --request <req-*.tsq> --response <proof>.tsr --trust <root.pem> [--untrusted <chain.pem>] --policy <policy.json> [--at <ISO date-time>]');
  if (out.at !== undefined && !Number.isFinite(Date.parse(out.at))) throw new Error('--at is an ISO date-time, such as 2026-10-15T00:00:00Z');
  return out;
}

function main(argv) {
  const a = parseArgs(argv);
  let policy;
  try { policy = JSON.parse(fs.readFileSync(a.policyFile, 'utf8')); } catch (e) { throw new Error(`the policy could not be read: ${e.message}`); }
  const r = establish({ snapshot: a.snapshot, tsq: a.tsq, tsr: a.tsr, caFile: a.caFile, untrusted: a.untrusted, policy, at: a.at });
  const lines = ['witness establish: the one acceptance decision, offline, over preserved files'];
  lines.push(`  verification time: ${r.at ? `${r.at}, given explicitly and handed to the tool for the timestamp and the path alike` : 'the tool\'s own clock (none given)'}`);
  if (r.chain) {
    for (const s of r.chain.steps) lines.push(`  ${s.ok ? 'ok ' : 'NOT'} ${s.step}: ${s.detail}`);
    if (r.chain.token) lines.push(`  token: policy ${r.chain.token.policy}; time ${r.chain.token.time}; serial ${r.chain.token.serial}; TSA ${r.chain.token.tsa || 'not named'}`);
    if (r.chain.algorithms && r.chain.algorithms.ok) { const a = r.chain.algorithms; lines.push(`  algorithms: imprint ${a.imprint}; the token signed with ${a.signing.digest} and ${a.signing.signature}${a.signing.effective !== a.signing.signature ? ` (${a.signing.effective})` : ''}; certificate signatures ${a.signatures.join(', ')}; keys ${a.publicKeys.map((k) => `${k.algorithm} ${k.bits} bit`).join(', ')}; the path the tool verified: ${a.path.join(' -> ')}`); }
  }
  if (r.root) lines.push(`  root: ${r.root}`);
  if (r.policy) lines.push(`  policy (${policy && policy.authority ? policy.authority : 'unnamed'}, format ${policy && policy.formatVersion !== undefined ? policy.formatVersion : 'unversioned'}): ${r.policy.ok ? 'the root is pinned, the identifier approved and every algorithm met accepted' : r.policy.errors.join('; ')}`);
  for (const reason of r.reasons) lines.push(`  reason: ${reason}`);
  lines.push(`decision: ${r.outcome.replace(/_/g, ' ')}${r.established ? ': the token binds this snapshot\'s digest and this request\'s nonce, was signed under the pinned root with algorithms the policy accepts, and carries the time shown, under the approved policy; nothing more' : ''}`);
  return { lines, exit: r.established ? 0 : r.outcome === 'not_checked' ? 2 : 1, result: r };
}

if (require.main === module) {
  let r;
  try { r = main(process.argv.slice(2)); }
  catch (e) { process.stderr.write(`witness-establish: ${e.message}\n`); process.exit(2); }
  process.stdout.write(r.lines.join('\n') + '\n');
  process.exit(r.exit);
}

module.exports = { main, parseArgs };
