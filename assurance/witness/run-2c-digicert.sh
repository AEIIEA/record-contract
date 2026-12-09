#!/usr/bin/env bash
# Stage 2C of the witness, on the owner's word of 2026-10-14 given after the
# outside reader's pre-submission inspection: one submission of the already
# preserved request over the archive's first snapshot to DigiCert's RFC 3161
# timestamp service, run by hand in the owner's Codespace
# (assurance/PLAN-2026-10-14-witness-step-2.md §6; shared/assurance/witness/PROCEDURE.md §3;
# the record assurance/WITNESS-INVENTORY-2026-10-14.md). Everything it sends
# and fetches is written here, in the open:
#   - fetches DigiCert's published root and timestamping intermediate from
#     DigiCert's own certificate repository, recorded with their digests as
#     served, into assurance/witness/trust/digicert/ (a file already present
#     with identical bytes is left as it is; different bytes stop the run);
#   - sends the one request below, exactly once, to http://timestamp.digicert.com,
#     and keeps the response under its own digest in assurance/witness/proofs/
#     (a failed attempt under assurance/witness/proofs/failed/, never as a proof).
# The request carries the snapshot's 32-byte digest and a nonce and nothing
# else: no manifest content, no version identity, no record. The snapshot
# is the archive's current manifests as listed on 2026-10-14, preserved at
# assurance/witness/snapshots/2e9a579b….txt and inspected by the reader. The
# run reads no credential beyond what curl needs for nothing (the authority
# takes no credential) and touches no archive. What it prints is pasted back
# for the record; the files it writes are committed from the Codespace.
# Nothing it does is establishment: bin/witness-establish.js decides offline
# afterwards under the pinned policy.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
curl --version | head -n 1
openssl version
node shared/assurance/bin/witness-submit.js \
  --request assurance/witness/proofs/req-8c5d1b0792c7ce04078d751e311a8a58fd5767ab1ac48e427457a178a04198ac.tsq \
  --snapshot assurance/witness/snapshots/2e9a579b683d45e1687badea672696beebe76a5d606183a99cf52d9629e2b440.txt \
  --authority digicert \
  --url http://timestamp.digicert.com \
  --out assurance/witness/proofs \
  --trust assurance/witness/trust/digicert \
  --root-url https://cacerts.digicert.com/DigiCertTrustedRootG4.crt.pem \
  --chain-url https://cacerts.digicert.com/DigiCertTrustedG4TimeStampingRSA4096SHA2562025CA1.crt
echo
echo "files to commit from the Codespace:"
git status --short assurance/witness
