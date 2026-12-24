#!/usr/bin/env bash
# Adoption end to end, with the real servers people run today: BIND stays the
# place where a zone is edited, ORDNS carries it, and existing resolvers
# reach it with the configuration that `ordns connect` prints.
#   scripts/existing-dns.sh <ordns> <empty dir> [coredns with the plugin]
# Servers that are not installed are skipped, and reported as such.
set -euo pipefail
ordns=$(realpath "$1"); coredns=${3:+$(realpath "$3")}
mkdir -p "$2"; cd "$2"
export ORDNS_INSECURE_LAB_PROOFS=true ORDNS_DIRECTORY=$PWD/net/directory.json RUST_LOG=warn
export PATH=$PATH:/usr/sbin
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true' EXIT
start() { local log=$1; shift; "$@" > "$log" 2>&1 & pids+=($!); last=$!; }
ask() { dig +time=2 +tries=1 -p "$1" @127.0.0.1 "$2" "${3:-A}" 2>&1; }
short() { ask "$@" | awk '!/^;/ && NF>4 {print $5}' | sort | tr '\n' ' '; }
code() { ask "$@" | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
until_is() { # what, expected, command...
  local what=$1 want=$2 got=; shift 2
  for _ in $(seq 100); do got=$("$@") || true; [ "$got" = "$want" ] && return; sleep 0.2; done
  echo "FAILED: $what: expected '$want', got '$got'"; exit 1
}
ANCHOR='. IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D'

"$ordns" devnet init --dir net --base-port 9600 --insecure-lab-proofs > /dev/null
start net.log "$ordns" devnet run --dir net; net=$last
# The holder of `empresa.example` has a server of their own, and asks the
# holder of `example` to delegate to it.
"$ordns" node-init zones own.json --listen 127.0.0.1:9690 --directory net/directory.json > /dev/null
"$ordns" zone init zone.json empresa.example --server own.json.public > /dev/null
"$ordns" server admit own.json zone.json.request > /dev/null
start own.log "$ordns" node own.json

# The authoritative server of today, with a zone to migrate and another one.
SECRET=$(head -c 32 /dev/urandom | base64)
echo "hmac-sha256:xfer:$SECRET" > xfer.key
zone() { printf '$TTL 60\n@ SOA ns admin %s 60 60 600 60\n@ NS ns\nns A 192.0.2.53\nwww A %s\nmail A 192.0.2.25\n@ MX 10 mail\n%s\n' "$1" "$2" "${3:-}"; }
# An ALIAS of www.empresa.example at the apex, in the notation for types that
# BIND does not know (RFC 3597). Only ORDNS makes addresses of it.
ALIAS='@ TYPE65401 \# 21 0377777707656d7072657361076578616d706c6500'
zone 1 192.0.2.10 "velho A 192.0.2.99"$'\n'"$ALIAS" > empresa.zone; zone 1 192.0.2.77 > legado.zone
cat > primary.conf <<C
options { directory "$PWD"; listen-on port 5399 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none;
  session-keyfile "$PWD/session.key"; recursion no; dnssec-validation no; notify explicit; notify-delay 0; };
controls { };
key xfer { algorithm hmac-sha256; secret "$SECRET"; };
zone "empresa.example" { type primary; file "empresa.zone"; allow-transfer { key xfer; }; also-notify { 127.0.0.1 port 5398; }; };
zone "legado.corp" { type primary; file "legado.zone"; };
C
start primary.log named -g -c "$PWD/primary.conf"; primary=$last
until_is "primary" "192.0.2.10 " short 5399 www.empresa.example
until "$ordns" status > /dev/null 2>&1; do sleep 0.3; done
"$ordns" zone delegate net/example.json zone.json.request > /dev/null

if "$ordns" zone sync zone.json --from 127.0.0.1:5399 2> err; then echo "FAILED: transfer without the key"; exit 1; fi
start sync.log "$ordns" zone sync zone.json --from 127.0.0.1:5399 --tsig xfer.key \
  --every 3600 --notify 127.0.0.1:5398
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=dns.test \
  -addext subjectAltName=DNS:dns.test -keyout tls.key -out tls.pem 2> /dev/null
start bridge.log "$ordns" bridge --dns --dot 127.0.0.1:5408 --doh 127.0.0.1:5409 --doh-proxy \
  --cert tls.pem --key tls.key --db bridge.redb --max-ttl 2 --state bridge.state; bridge=$last
until_is "bridge" "192.0.2.10 " short 5853 www.empresa.example
encrypted() { dig +time=5 +tries=1 @127.0.0.1 "$@" www.empresa.example A +short 2>&1; }
until_is "DNS over TLS" 192.0.2.10 encrypted -p 5408 +tls +tls-ca="$PWD/tls.pem" +tls-hostname=dns.test
until_is "DNS over HTTPS" 192.0.2.10 encrypted -p 5409 +https +tls-ca="$PWD/tls.pem" +tls-hostname=dns.test
until_is "DNS over HTTP, as from a proxy" 192.0.2.10 encrypted -p 7853 +http-plain
echo "one bridge, in the clear and encrypted: ok"

ran=() skipped=()
have() { if command -v "$1" > /dev/null; then return 0; fi; skipped+=("$1"); return 1; }
if have unbound; then
  { cat <<C
server:
    interface: 127.0.0.1@5401
    username: ""
    chroot: ""
    directory: "$PWD"
    pidfile: ""
    use-syslog: no
    module-config: "validator iterator"
    trust-anchor: "$ANCHOR"
    domain-insecure: "corp."
    do-not-query-localhost: no
forward-zone:
    name: "legado.corp."
    forward-addr: 127.0.0.1@5399
C
  "$ordns" connect unbound; } > unbound.conf
  start unbound.log unbound -d -c "$PWD/unbound.conf"; ran+=(unbound:5401)
fi
if have named; then
  "$ordns" connect bind > bind.snippet
  { echo "options { directory \"$PWD\"; listen-on port 5402 { 127.0.0.1; }; listen-on-v6 { none; }; pid-file none;"
    echo "  session-keyfile \"$PWD/session2.key\"; managed-keys-directory \"$PWD\"; recursion yes; dnssec-validation auto;"
    sed -n 's,^// *\(validate-except.*\)example"; };,\1example"; "corp"; };,p' bind.snippet
    echo "}; controls { };"
    grep -v '^//' bind.snippet
    echo 'zone "legado.corp" { type forward; forward only; forwarders { 127.0.0.1 port 5399; }; };'; } > bind.conf
  start bind.log named -g -c "$PWD/bind.conf"; ran+=(bind:5402)
fi
if have pdns_recursor; then
  mkdir -p pdns/include; version=$(pdns_recursor --version 2>&1 | grep -o 'Recursor [0-9]*\.[0-9]*' | head -1)
  case $version in
    "Recursor 4."*|"Recursor 5.0")
      "$ordns" connect powerdns4 > pdns.snippet
      { echo "local-address=127.0.0.1"; echo "local-port=5403"; echo "socket-dir=$PWD/pdns"; echo "dnssec=validate"
        echo "lua-config-file=$PWD/pdns/nta.lua"; echo "forward-zones=legado.corp=127.0.0.1:5399"
        cat pdns.snippet; } > pdns/recursor.conf
      { sed -n 's/^# \(addNTA\)/\1/p' pdns.snippet; echo 'addNTA("corp", "test")'; } > pdns/nta.lua ;;
    *)
      "$ordns" connect powerdns > pdns/include/ordns.yml
      cat > pdns/recursor.yml <<C
incoming:
  listen: ['127.0.0.1:5403']
recursor:
  socket_dir: $PWD/pdns
  include_dir: $PWD/pdns/include
  forward_zones:
    - zone: legado.corp
      forwarders: ['127.0.0.1:5399']
dnssec:
  validation: validate
  negative_trustanchors:
    - name: corp
C
  esac
  start pdns.log pdns_recursor --config-dir="$PWD/pdns" --daemon=no; ran+=(powerdns:5403)
fi
if have kresd; then
  { echo "net.listen('127.0.0.1', 5404, { kind = 'dns' })"; echo "cache.size = 10 * MB"
    "$ordns" connect knot
    echo "policy.add(policy.suffix(policy.STUB('127.0.0.1@5399'), policy.todnames({'legado.corp.'})))"; } > kresd.conf
  mkdir -p kresd; start kresd.log kresd -n -c "$PWD/kresd.conf" "$PWD/kresd"; ran+=(knot:5404)
fi
if have dnsmasq; then
  { echo "port=5405"; echo "listen-address=127.0.0.1"; echo "bind-interfaces"; echo "no-resolv"; echo "no-hosts"
    echo "user="; echo "server=/legado.corp/127.0.0.1#5399"; "$ordns" connect dnsmasq; } > dnsmasq.conf
  start dnsmasq.log dnsmasq -k -C "$PWD/dnsmasq.conf" --pid-file; ran+=(dnsmasq:5405)
fi
if [ -n "${coredns:-}" ]; then
  { "$ordns" connect coredns | sed 's/:53 {/:5406 {/'
    printf 'legado.corp:5406 {\n    forward . 127.0.0.1:5399\n}\n'; } > Corefile
  start coredns.log "$coredns" -conf Corefile; ran+=(coredns:5406)
  printf '.:5407 {\n    cache\n    ordns 127.0.0.1:5853\n    forward . 127.0.0.1:5399\n}\n' > Corefile.plugin
  start coredns-plugin.log "$coredns" -conf Corefile.plugin; ran+=(coredns-plugin:5407)
else skipped+=(coredns); fi

for r in "${ran[@]}"; do
  p=${r#*:}
  until_is "$r: migrated name" "192.0.2.10 " short "$p" www.empresa.example
  until_is "$r: ALIAS at the apex" "192.0.2.10 " short "$p" empresa.example
  until_is "$r: MX beside it" "10 " short "$p" empresa.example MX
  until_is "$r: absence" NXDOMAIN code "$p" nada.empresa.example
  until_is "$r: name about to go" "192.0.2.99 " short "$p" velho.empresa.example
  until_is "$r: other zone" "192.0.2.77 " short "$p" www.legado.corp
done
echo "resolution: ok"

# Edited where it always was; NOTIFY does the rest.
zone 2 192.0.2.11 "$ALIAS" > empresa.zone; kill -HUP "$primary"
for r in "${ran[@]}"; do
  p=${r#*:}
  until_is "$r: changed name" "192.0.2.11 " short "$p" www.empresa.example
  until_is "$r: changed target of an ALIAS" "192.0.2.11 " short "$p" empresa.example
  until_is "$r: deleted name" NXDOMAIN code "$p" velho.empresa.example
done
echo "update and deletion through NOTIFY: ok"

# The root and the servers of `example` fall silent. What they delegated
# stands, for names seen and unseen, and after a restart of the bridge.
kill "$net"; wait "$net" 2>/dev/null || true
kill "$bridge"; wait "$bridge" 2>/dev/null || true
start bridge2.log "$ordns" bridge --dns --db bridge.redb --max-ttl 2 --state bridge.state; bridge=$last
zone 3 192.0.2.12 'tarde A 192.0.2.44' > empresa.zone; kill -HUP "$primary"
for r in "${ran[@]}"; do
  p=${r#*:}
  until_is "$r: change without root and TLD" "192.0.2.12 " short "$p" www.empresa.example
  until_is "$r: new name without root and TLD" "192.0.2.44 " short "$p" tarde.empresa.example
done
echo "without the servers of the root and of the top-level domain: ok"

# The conventional server still has the zone, but nobody may fall back to it.
# An error and silence are both fine; what counts is the very first answer.
kill "$bridge"; sleep 3
for r in "${ran[@]}"; do
  p=${r#*:}
  for n in "x$RANDOM.empresa.example" www.empresa.example; do
    got=$(code "$p" "$n") || true
    case "$got" in
      NOERROR|NXDOMAIN) echo "FAILED: $r: answered $got for $n without the bridge"; exit 1 ;;
      *) echo "  $r without the bridge: ${got:-no answer}" ;;
    esac
  done
  until_is "$r: other zone without the bridge" "192.0.2.77 " short "$p" www.legado.corp
done
echo "failing closed: ok"
echo "PASSED: ${ran[*]}"
[ ${#skipped[@]} = 0 ] || echo "SKIPPED, not installed: ${skipped[*]}"
