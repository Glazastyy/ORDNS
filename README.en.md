# ORDNS

[![CI](https://github.com/Glazastyy/ORDNS/actions/workflows/ci.yml/badge.svg)](https://github.com/Glazastyy/ORDNS/actions/workflows/ci.yml)

[Website](https://ordns.org/en) · [Português](README.md)

ORDNS (Oblivious Replicated Domain Name System) is a domain name system written in Rust. Authority is delegated as in
the DNS: the root authorizes the TLDs, each TLD authorizes the holders of its domains, and each holder runs its own. The
difference is in what servers receive: zones encrypted and signed by their holder, which they deliver but cannot alter.
The client verifies the chain of signatures from the root down.

> **Version 0.1, experimental.** The code has not been audited and there is no public network in operation. Do not use it
> in production.

## What it does

- **Keeps resolving without the root and the TLD.** The client keeps the delegations it has verified, and the holder goes
  on publishing changes.
- **Publishes in one round trip** to the servers of the zone. Resolvers in use notice a change within about 2 seconds,
  without waiting for the TTL ([measurements](docs/avaliacao.md#hierarquia), on an emulated network).
- **Allows public resolvers** in the role of 1.1.1.1: they copy and deliver what others signed, with the proofs.
- **Understands 88 record types**, wildcards, unknown types (RFC 3597), and ALIAS, which can sit at the apex of a domain.
- **Works with the DNS you already have:** a bridge for Unbound, BIND, PowerDNS, Knot, dnsmasq and CoreDNS,
  synchronization from the current authoritative server, and service over plain DNS, DoT, DoH and DoQ.
- **Can hide the query from the servers**, with OHTTP and homomorphic reads.

## Try it

You need a recent stable Rust and a C compiler. Everything below runs on one computer, on Linux.

```sh
git clone https://github.com/Glazastyy/ORDNS && cd ORDNS
cargo build --release -p ordns-node
export PATH="$PWD/target/release:$PATH"
export ORDNS_INSECURE_LAB_PROOFS=true          # test proofs, which can be forged

ordns devnet init --insecure-lab-proofs        # root (4 validators), TLD `example` with 2 servers, and the rest
ordns devnet run &

# 1. The holder of the TLD `net` creates its key and asks for authorization. The root grants it.
ordns node-init zones tld.node --listen 127.0.0.1:4901 --directory devnet/directory.json
ordns zone init net.json net --server tld.node.public
ordns server admit tld.node net.json.request
ordns node tld.node &
ordns root delegate net.json.request
ordns zone publish net.json

# 2. The holder of `glazastov.net` does the same with the TLD
ordns node-init zones my.node --listen 127.0.0.1:4902 --directory devnet/directory.json
ordns zone init glazastov.json glazastov.net --server my.node.public
ordns server admit my.node glazastov.json.request
ordns node my.node &
ordns zone delegate net.json glazastov.json.request

# 3. From then on it publishes alone, straight to its own servers
ordns zone set glazastov.json www.glazastov.net "A 300 192.0.2.7" "HTTPS 300 1 . alpn=h2"

ordns resolve www.glazastov.net A
ordns zone show glazastov.net                  # who has the authority, verified from the root

# 4. Conventional DNS resolves it too
ordns stub &
dig @127.0.0.1 -p 5853 www.glazastov.net
```

A subdomain is delegated in the same way, from the holder of the domain to somebody else: `ordns zone init shop.json
shop.glazastov.net ...` and `ordns zone delegate glazastov.json shop.json.request`.

## Documentation

The [website](https://ordns.org/en) is the reference in English: [hierarchy](https://ordns.org/en/hierarchy),
[ports and encrypted DNS](https://ordns.org/en/ports), [integration with existing DNS](https://ordns.org/en/dns-integration),
[commands](https://ordns.org/en/commands), [security](https://ordns.org/en/security) and
[performance](https://ordns.org/en/performance). The files in [`docs`](docs) go into more detail, in Portuguese. Code and
comments are in English.

## Limits

- **No audit and no formal proof.** The threshold pseudorandom function and the proven relation have no security reduction
  yet, and the homomorphic encryption library has not been audited either.
- **No real use.** Everything was tested on one machine, on a local or emulated network.
- **Servers can guess names.** By default, whoever knows the domain can test likely names, such as `www`, and read the
  records of those that exist. Zones created with evaluators (`--evaluator`) prevent this, at the cost of one more round
  trip in the first lookup of each name. A server always knows how many objects it holds and when they change.
- **There is no consensus below the root.** The holder of a zone can sign two versions and show each to a different
  audience. The client detects a return to an old version and an expired signature, but not this divergence.
- **First use depends on somebody being up.** Without a root, a TLD or a public resolver, a client without memory has
  nowhere to start.
- **The bridge sees the queries** of those who use it over DNS, encrypted or not, and does not yet limit their rate.
- **Publishing in the opaque mode is slow:** about 1 h 36 min per proof, on 4 cores. The hierarchy does not use these
  proofs.

## Layout

| Path | Contents |
|---|---|
| `crates/ordns-core` | Deterministic core: names, strict CBOR, threshold VOPRF, DKG, records, authenticated trees, hierarchy, manifest and the proven relation |
| `crates/ordns-node` | State, consensus, storage, QUIC, zones, resolver, client, bridge and the `ordns` program |
| `crates/ordns-zkp`, `guest` | Zero-knowledge provers and verifiers, and the program they prove |
| `crates/ordns-eval` | Measurements on an emulated wide area network |
| `plugins/coredns` | CoreDNS plugin |
| `vectors` | Test vectors for other implementations |

## Development

```sh
cargo test --workspace                         # includes complete networks over QUIC
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
scripts/existing-dns.sh target/release/ordns /tmp/rehearsal     # with the real BIND, Unbound, PowerDNS…
scripts/independent-network.sh target/release/ordns /tmp/network    # operators who do not trust each other
```

## Contributing

Issues and pull requests are welcome, in English or Portuguese. Most useful now: criticism of the security model and of
the threshold construction, analysis of the metadata still exposed, and the opinion of people who run DNS. Security
flaws follow [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
