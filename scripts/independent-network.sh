#!/usr/bin/env bash
# Founds a network the way independent operators would, then reshares the
# evaluators' key and recovers a stolen zone. Uses laboratory proofs.
#
#   scripts/independent-network.sh path/to/ordns [work-dir] [base-port]
set -euo pipefail
ordns=$(realpath "$1") dir=${2:-$(mktemp -d)} port=${3:-10400}
mkdir -p "$dir" && cd "$dir"
export ORDNS_DIRECTORY=directory.json ORDNS_INSECURE_LAB_PROOFS=true RUST_LOG=${RUST_LOG:-warn}
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT
say() { printf '\n== %s\n' "$*"; }
next() { port=$((port + 1)); addr=127.0.0.1:$port; }

say "each operator creates its own node; only .public files are exchanged"
nodes=()
create() {
  next
  "$ordns" node-init "$1" "$2.json" --listen "$addr" "${@:3}" >/dev/null
  nodes+=(--node "$2.json.public")
}
for i in 1 2 3 4; do create evaluator "evaluator-$i"; done
for i in 1 2 3 4; do create validator "validator-$i"; done
create replica replica-1
create gateway gateway-1
create relay relay-1 --gateway gateway-1.json.public

ceremony() { # plan-name plan-options...
  local seats=() i
  for i in 1 2 3 4; do
    next
    "$ordns" ceremony seat "$1-seat-$i" --listen "$addr" >/dev/null
    seats+=("$1-seat-$i.public")
  done
  "$ordns" ceremony plan "$1.plan" "${seats[@]}" --network-id demo --threshold 3 "${@:2}"
  local runs=()
  for i in 1 2 3 4; do
    "$ordns" ceremony run "$1.plan" "$1-seat-$i" "evaluator-$i.json" "$1.set.$i" >/dev/null &
    runs+=($!)
  done
  for i in "${runs[@]}"; do wait "$i"; done
  # Everyone derived the same public set.
  for i in 2 3 4; do cmp "$1.set.1" "$1.set.$i"; done
}
say "distributed key generation"
ceremony dkg

say "governance (2 of 3), registration authority, genesis"
gov=()
for i in 1 2 3; do gov+=(--governance-key "$("$ordns" keygen "gov-$i.key")"); done
ar=$("$ordns" registrar init registrar.json --network-id demo)
"$ordns" found directory.json --network-id demo --evaluators dkg.set.1 "${nodes[@]}" \
  --issuer "$ar:example" "${gov[@]}" --governance-threshold 2 --insecure-lab-proofs
for f in evaluator-{1..4} validator-{1..4} replica-1 gateway-1 relay-1; do
  "$ordns" node "$f.json" 2>"$f.log" &
  pids+=($!)
done
for _ in $(seq 60); do "$ordns" status >/dev/null 2>&1 && break; sleep 0.5; done
"$ordns" status

say "publishing and resolving through the relay"
"$ordns" opaque init zone.json empresa.example --recovery recovery.json
"$ordns" registrar issue zone.json.request --out grant.json --registrar registrar.json
"$ordns" opaque install zone.json grant.json
"$ordns" opaque set zone.json api.empresa.example "A 300 192.0.2.10" --oblivious
"$ordns" resolve api.empresa.example A --oblivious | tee answer
grep -q 192.0.2.10 answer

say "proactive resharing, put in force by two governance keys"
ceremony reshare --reshare dkg.set.1
"$ordns" governance set-evaluators reshare.set.1 --key gov-1.key --out proposal.json
"$ordns" governance show proposal.json
"$ordns" governance sign proposal.json --key gov-3.key
shares() { grep -c '"sharing_epoch"' "$1" || true; }
for _ in $(seq 40); do [ "$(shares evaluator-1.json)" = 1 ] && break; sleep 0.5; done
[ "$(shares evaluator-1.json)" = 1 ] || { echo "old share not erased"; exit 1; }
echo "superseded shares erased"
"$ordns" resolve api.empresa.example A --fresh --no-cache | grep -q 192.0.2.10

say "recovering the zone with the offline key"
"$ordns" opaque recover recovery.json zone2.json
"$ordns" registrar recover zone2.json.request --out grant2.json --registrar registrar.json
"$ordns" opaque install zone2.json grant2.json
"$ordns" opaque set zone2.json api.empresa.example "A 300 192.0.2.20"
"$ordns" resolve api.empresa.example A --fresh | grep -q 192.0.2.20
echo PASSED
