#!/usr/bin/env bash
# Stage 2B of the witness, on the owner's word of 2026-10-14: one submission
# of the preserved synthetic request to DigiCert's RFC 3161 timestamp
# service, run by hand in the owner's Codespace (assurance/PLAN-2026-10-14-witness-step-2.md
# §6; shared/assurance/witness/PROCEDURE.md §3). Everything it sends and
# fetches is written here, in the open:
#   - fetches DigiCert's published root and timestamping intermediate from
#     DigiCert's own certificate repository (cacerts.digicert.com), recorded
#     with their digests as served, into assurance/witness/trust/digicert/;
#   - sends the one request below, exactly once, to http://timestamp.digicert.com,
#     and keeps the response under its own digest in assurance/witness/proofs/
#     (a failed attempt under assurance/witness/proofs/failed/, never as a proof).
# The request carries the snapshot's 32-byte digest and a nonce and nothing
# else; the snapshot is over one synthetic line (assurance/witness/synthetic/),
# not a record of the archive. The run reads no credential and no archive.
# What it prints is pasted back for the write-up; the files it writes are
# committed from the Codespace. Nothing it does is establishment: the root
# is pinned and the observed identifier approved by reviewed decisions
# afterwards, and bin/witness-establish.js decides offline.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
curl --version | head -n 1
openssl version
node shared/assurance/bin/witness-submit.js \
  --request assurance/witness/proofs/req-a7dd7152a6745f7b3f200ca15b98ddcc3fe6ab577c58ecb5fc6644c0d3a67b8f.tsq \
  --snapshot assurance/witness/snapshots/60d98ca15975bfbf02b0914da446fa220e205849dee927f97de445aaa507b550.txt \
  --authority digicert \
  --url http://timestamp.digicert.com \
  --out assurance/witness/proofs \
  --trust assurance/witness/trust/digicert \
  --root-url https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem \
  --chain-url https://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt
echo
echo "files to commit from the Codespace:"
git status --short assurance/witness
