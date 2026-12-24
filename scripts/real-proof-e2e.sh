#!/usr/bin/env bash
# Section 13.3 of the paper with real zero-knowledge proofs, on a complete
# local network. Takes tens of minutes to hours without a GPU.
#   scripts/real-proof-e2e.sh <ordns built with --features prove> <empty dir>
set -euo pipefail
ordns=$(realpath "$1"); dir=$2
unset ORDNS_INSECURE_LAB_PROOFS
mkdir -p "$dir"; cd "$dir"
step() { echo "[$(date -u +%T)] $*"; }
export ORDNS_DIRECTORY=$PWD/net/directory.json
"$ordns" devnet init --dir net --base-port "${PORT:-9400}"
"$ordns" devnet run --dir net > net.log 2>&1 &
trap 'kill $!' EXIT
sleep 12
"$ordns" status
"$ordns" opaque init zone.json empresa.opaque
"$ordns" registrar issue zone.json.request --out grant.json --registrar net/registrar.json
"$ordns" opaque install zone.json grant.json
step "publishing with a real proof"
"$ordns" opaque set zone.json api.empresa.opaque "A 300 192.0.2.10"
step "resolving"
"$ordns" resolve api.empresa.opaque A | tee answer
grep -q 192.0.2.10 answer
"$ordns" resolve nada.empresa.opaque A | grep NXDOMAIN
step "revoking with a real proof"
"$ordns" registrar revoke empresa.opaque --registrar net/registrar.json
if "$ordns" resolve api.empresa.opaque A 2> err; then echo "still resolves"; exit 1; fi
grep REVOKED err
step "PASSED"
