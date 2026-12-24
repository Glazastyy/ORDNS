//! Measurements asked for by sections 12.2 and 15 of the specification:
//! ORDNS against validating DNSSEC and DoH resolvers under the same emulated
//! wide-area conditions, losses and outages, propagation, dictionaries and
//! what observers can link.
//!
//! `cargo run --release -p ordns-eval -- [hierarchy|latency|faults|propagation|privacy|private-reads|all] [--samples N]`
//!
//! Prints Markdown. Publications use laboratory proofs, whose cost is nil:
//! proving time is measured by `prove_bench` and `scripts/real-proof-e2e.sh`.

mod dns;
mod hierarchy;
mod private_reads;
mod stats;
mod wan;

use anyhow::{Context, Result};
use futures_util::future::{join_all, try_join_all};
use ordns_core::manifest::Params;
use ordns_core::name::Name;
use ordns_core::publish::Change;
use ordns_core::types::*;
use ordns_node::client::{Answer, Client, Options, Privacy};
use ordns_node::config::*;
use ordns_node::devnet::{self, Plan, Running};
use ordns_node::net::Peer;
use ordns_node::node::now;
use ordns_node::zone::{Registrar, Zone};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};
use wan::Path;

/// Round-trip times in milliseconds: one node nearby, the rest on other
/// continents. The DNS baseline sits at the nearest distance of all.
const EVALUATORS: [u64; 7] = [15, 35, 60, 90, 130, 170, 220];
const VALIDATORS: [u64; 4] = [30, 90, 150, 210];
const REPLICAS: [u64; 2] = [20, 120];
const RELAY: u64 = 20;
const GATEWAY: u64 = 40;
const DNS: u64 = 20;

struct Net {
    tmp: tempfile::TempDir,
    /// Real addresses, bypassing every proxy.
    dir: Directory,
    nodes: Vec<(String, Option<Running>)>,
    /// Links between nodes.
    core: Arc<Path>,
    registrar: std::sync::Mutex<Registrar>,
}

/// The same directory, seen through links of a wide-area network.
async fn through(dir: &Directory, path: &Arc<Path>) -> Result<Directory> {
    let link = |p: &Peer, rtt: u64| {
        let (p, path) = (p.clone(), path.clone());
        async move {
            let addr = wan::udp(p.addr, Duration::from_millis(rtt), path).await?;
            Ok::<_, anyhow::Error>(Peer { addr, ..p })
        }
    };
    let all = |v: &[Peer], rtt: &[u64]| {
        let links: Vec<_> = v.iter().zip(rtt).map(|(p, r)| link(p, *r)).collect();
        try_join_all(links)
    };
    let mut d = dir.clone();
    d.evaluators = all(&dir.evaluators, &EVALUATORS).await?;
    d.validators = all(&dir.validators, &VALIDATORS).await?;
    d.replicas = all(&dir.replicas, &REPLICAS).await?;
    d.relays = all(&dir.relays, &[RELAY]).await?;
    d.gateways[0].peer = link(&dir.gateways[0].peer, GATEWAY).await?;
    Ok(d)
}

impl Net {
    async fn start(base_port: u16, interval: u64) -> Result<Net> {
        let tmp = tempfile::tempdir()?;
        let params = Params { checkpoint_interval: interval, ..Params::default() };
        let plan = Plan { base_port, lab_proofs: true, params, ..Plan::default() };
        devnet::init(tmp.path(), &plan)?;
        let file = tmp.path().join("directory.json");
        let dir: Directory = read_json(&file)?;
        // Nodes, too, reach each other through the wide area.
        let core = Path::new(0);
        let far = through(&dir, &core).await?;
        write_json(&file, &far, false)?;
        let mut nodes = vec![];
        for f in devnet::node_files(tmp.path())? {
            let mut cfg = NodeConfig::load(&f)?;
            if let Role::Relay { gateway } = &mut cfg.role {
                *gateway = far.gateways[0].peer.clone();
            }
            // Peers would otherwise learn the short way.
            cfg.advertise = None;
            let name = f.file_stem().context("node file")?.to_string_lossy().into_owned();
            nodes.push((name, Some(devnet::start(&cfg).await?)));
        }
        let registrar = std::sync::Mutex::new(read_json(&tmp.path().join("registrar.json"))?);
        let net = Net { tmp, dir, nodes, core, registrar };
        let c = net.near();
        for _ in 0..100 {
            if c.status().await.is_ok() {
                return Ok(net);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        anyhow::bail!("the network does not start")
    }

    /// A client next to every node, for preparations.
    fn near(&self) -> Client {
        client(&self.dir, Options { fresh: true, ..Options::default() }).expect("valid directory")
    }

    fn zone(&self, apex: &str) -> Result<Zone> {
        let mut z = Zone::create(&self.tmp.path().join(format!("{apex}.json")), &Name::parse(apex)?)?;
        let g = self.registrar.lock().unwrap().issue(&z.request()?, 30 * DAY, 1000)?;
        z.install(g)?;
        Ok(z)
    }

    /// Publishes names `h{i}.{apex}`, all at the same time.
    async fn fill(&self, apex: &str, n: usize) -> Result<Vec<String>> {
        let z = self.zone(apex)?;
        let cred = z.credential()?;
        let one = |i: usize| {
            let (c, cred) = (self.near(), &cred);
            async move {
                let name = format!("h{i}.{}", cred.grant.zone_apex);
                c.publish(cred, |t| change(&name, i as u64, t, 1)).await?;
                Ok::<_, anyhow::Error>(name)
            }
        };
        let mut names = vec![];
        for chunk in (0..n).collect::<Vec<_>>().chunks(16) {
            names.extend(try_join_all(chunk.iter().map(|i| one(*i))).await?);
        }
        Ok(names)
    }

    async fn stop(self) {
        join_all(self.nodes.into_iter().filter_map(|n| n.1).map(Running::stop)).await;
    }
}

fn client(dir: &Directory, o: Options) -> Result<Client> {
    Client::new(dir.clone(), Options { insecure_lab_proofs: true, ..o })
}

fn change(name: &str, quota_index: u64, t: u64, last: u8) -> Change {
    Change {
        name: Name::parse(name).expect("valid name"),
        rrsets: vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::a([192, 0, 2, last])] }],
        expires_at: t + DAY,
        quota_epoch: t / DAY,
        quota_index,
        min_class: 0,
    }
}

async fn resolve(c: &Client, name: &str) -> Result<()> {
    match c.resolve(&Name::parse(name)?, RrType::A).await?.answer {
        Answer::Found { .. } => Ok(()),
        a => anyhow::bail!("unexpected answer {a:?}"),
    }
}

#[derive(Default)]
struct Series {
    ms: Vec<f64>,
    failures: usize,
    bytes: u64,
}

/// Runs `n` samples of `f(i)` on `workers` concurrent tasks.
async fn sample<F, Fut>(n: usize, workers: usize, path: &Path, f: F) -> Series
where
    F: Fn(usize, usize) -> Fut,
    Fut: std::future::Future<Output = Result<Duration>>,
{
    let next = AtomicUsize::new(0);
    let before = path.bytes.load(Relaxed);
    let worker = |w: usize| {
        let (next, f) = (&next, &f);
        async move {
            let mut out = vec![];
            loop {
                let i = next.fetch_add(1, Relaxed);
                if i >= n {
                    return out;
                }
                out.push(f(w, i).await);
            }
        }
    };
    let all: Vec<_> = join_all((0..workers).map(worker)).await.into_iter().flatten().collect();
    let mut s = Series { bytes: (path.bytes.load(Relaxed) - before) / n as u64, ..Series::default() };
    for r in all {
        match r {
            Ok(d) => s.ms.push(d.as_secs_f64() * 1e3),
            Err(e) => {
                s.failures += 1;
                if s.failures == 1 {
                    eprintln!("first failure: {e:#}");
                }
            }
        }
    }
    s.ms.sort_by(f64::total_cmp);
    s
}

fn row(what: &str, s: &Series) {
    let p = |q| stats::percentile(&s.ms, q);
    let (_, lo, hi) = stats::bootstrap(&s.ms, |v| {
        let mut v = v.to_vec();
        v.sort_by(f64::total_cmp);
        stats::percentile(&v, 0.5)
    });
    let n = s.ms.len() + s.failures;
    if s.ms.is_empty() {
        return println!("| {what} | {n} | — | — | — | {} | 100.0 % |", s.bytes);
    }
    println!(
        "| {what} | {n} | {:.1} [{lo:.1}; {hi:.1}] | {:.1} | {:.1} | {} | {:.1} % |",
        p(0.5),
        p(0.95),
        p(0.99),
        s.bytes,
        100.0 * s.failures as f64 / n as f64
    );
}

fn header() {
    println!("| Cenário | n | p50 ms [IC 95 %] | p95 ms | p99 ms | octetos/consulta | falhas |");
    println!("|---|---|---|---|---|---|---|");
}

async fn timed<T>(f: impl std::future::Future<Output = Result<T>>) -> Result<Duration> {
    let t = Instant::now();
    f.await?;
    Ok(t.elapsed())
}

/// What a cold, a connected and a warm client experience.
#[derive(Clone, Copy, PartialEq)]
enum Temp {
    /// New process: no connections, no state.
    Cold,
    /// Established client, name never asked before.
    NewName,
    /// Index material known; a fresh answer still fetched and verified.
    Material,
    /// Answer verified within the freshness window (or the TTL).
    Cached,
}

async fn ordns_series(
    net: &Net,
    names: &[String],
    n: usize,
    temp: Temp,
    o: Options,
    loss: u32,
) -> Result<Series> {
    const WORKERS: usize = 8;
    let path = Path::new(100);
    let dir = through(&net.dir, &path).await?;
    let opts = Options { fresh: temp == Temp::Material, ..o };
    let warm: Vec<Client> = (0..WORKERS).map(|_| client(&dir, opts.clone())).collect::<Result<_>>()?;
    // Worker `w` owns the names congruent to it, so none repeats.
    let own = |w: usize| names.iter().skip(w).step_by(WORKERS).collect::<Vec<_>>();
    if temp != Temp::Cold {
        try_join_all(warm.iter().enumerate().map(|(w, c)| async move {
            let v = own(w);
            let known = if temp == Temp::NewName { &v[v.len() - 1..] } else { &v[..1] };
            resolve(c, known[0]).await
        }))
        .await?;
    }
    path.loss.store(loss, Relaxed);
    let used: Vec<AtomicUsize> = (0..WORKERS).map(|_| AtomicUsize::new(0)).collect();
    let (warm, dir, opts, used, own) = (&warm, &dir, &opts, &used, &own);
    Ok(sample(n, WORKERS, &path, |w, i| async move {
        let mine = own(w);
        match temp {
            Temp::Cold => {
                timed(async { resolve(&client(dir, opts.clone())?, &names[i % names.len()]).await }).await
            }
            Temp::NewName => {
                let k = used[w].fetch_add(1, Relaxed);
                // Once out of names, a second established client starts over.
                if k + 1 < mine.len() {
                    return timed(resolve(&warm[w], mine[k])).await;
                }
                let c = client(dir, opts.clone())?;
                resolve(&c, mine[0]).await?;
                timed(resolve(&c, mine[1 + k % (mine.len() - 1)])).await
            }
            _ => timed(resolve(&warm[w], mine[0])).await,
        }
    })
    .await)
}

async fn dns_series(
    b: &dns::Baseline,
    names: &[String],
    n: usize,
    temp: Temp,
    https: bool,
    loss: u32,
) -> Result<Series> {
    let path = Path::new(100);
    let rtt = Duration::from_millis(DNS);
    let at = if https {
        wan::tcp(b.https, rtt, path.clone()).await?
    } else {
        wan::udp(b.udp, rtt, path.clone()).await?
    };
    let warm = b.resolver(at, https)?;
    // Same zone keys cached; the name itself is new.
    let connected = join_all((0..n).map(|i| {
        let warm = b.resolver(at, https);
        async move {
            if temp != Temp::NewName {
                return warm;
            }
            let warm = warm?;
            let zone = names[i % names.len()].split_once('.').context("name")?.1;
            dns::lookup(&warm, &format!("h0.{zone}")).await?;
            Ok(warm)
        }
    }))
    .await;
    if temp == Temp::Cached {
        dns::lookup(&warm, &names[1]).await?;
    }
    path.loss.store(loss, Relaxed);
    let (warm, connected) = (&warm, &connected);
    Ok(sample(n, 8, &path, |_, i| async move {
        match temp {
            Temp::Cold => {
                timed(async { dns::lookup(&b.resolver(at, https)?, &names[i % names.len()]).await }).await
            }
            Temp::NewName => {
                let r = connected[i].as_ref().map_err(|e| anyhow::anyhow!("setup: {e:#}"))?;
                timed(dns::lookup(r, &names[i % names.len()])).await
            }
            _ => timed(dns::lookup(warm, &names[1])).await,
        }
    })
    .await)
}

struct Prepared {
    net: Net,
    names: Vec<String>,
    baseline: dns::Baseline,
    /// `names` without `h0`, which warms the baseline up.
    fresh: Vec<String>,
}

async fn prepare(port: u16) -> Result<Prepared> {
    let net = Net::start(port, 1).await?;
    let apexes: Vec<String> = (0..8).map(|i| format!("zona{i}.example")).collect();
    let filled = try_join_all(apexes.iter().map(|a| net.fill(a, 32))).await?;
    let names: Vec<String> = filled.into_iter().flatten().collect();
    let baseline = dns::Baseline::start(&apexes, &names).await?;
    let fresh = names.iter().filter(|n| !n.starts_with("h0.")).cloned().collect();
    net.core.scale.store(100, Relaxed);
    tokio::time::sleep(Duration::from_secs(3)).await;
    Ok(Prepared { net, names, baseline, fresh })
}

async fn latency(n: usize) -> Result<()> {
    let Prepared { net, names, baseline, fresh } = prepare(31_000).await?;
    let private = |privacy| Options { privacy, ..Options::default() };
    let (plain, obl, pir, he) = (
        Options::default(),
        Options { oblivious: true, ..Options::default() },
        private(Privacy::TwoServer),
        private(Privacy::Homomorphic),
    );
    // Groups of a few series: interference stays small, and equal for all.
    let o = |t, opt: &Options, k| ordns_series(&net, &names, k, t, opt.clone(), 0);
    let d = |t, https| dns_series(&baseline, &fresh, n, t, https, 0);
    let (a, b, c) = tokio::try_join!(o(Temp::Cold, &plain, n), d(Temp::Cold, false), d(Temp::Cold, true))?;
    let (e, f, g) =
        tokio::try_join!(o(Temp::NewName, &plain, n), d(Temp::NewName, false), d(Temp::NewName, true))?;
    let (h, i, j) =
        tokio::try_join!(o(Temp::Cold, &obl, n), o(Temp::NewName, &obl, n), o(Temp::Material, &plain, n))?;
    let (k, l) = tokio::try_join!(o(Temp::Cold, &pir, n / 2), o(Temp::NewName, &pir, n / 2))?;
    // One after the other: each read occupies several cores.
    let r = o(Temp::Cold, &he, n / 2).await?;
    let s = o(Temp::NewName, &he, n / 2).await?;
    let (m, p, q) =
        tokio::try_join!(o(Temp::Cached, &plain, n), d(Temp::Cached, false), d(Temp::Cached, true))?;
    println!("\n### Latência\n");
    header();
    for (what, s) in [
        ("DNSSEC/UDP, a frio", &b),
        ("DoH + DNSSEC, a frio", &c),
        ("ORDNS, a frio", &a),
        ("ORDNS oblíquo, a frio", &h),
        ("ORDNS privado, dois servidores, a frio", &k),
        ("ORDNS privado, homomórfico, a frio", &r),
        ("DNSSEC/UDP, nome novo", &f),
        ("DoH + DNSSEC, nome novo", &g),
        ("ORDNS, nome novo", &e),
        ("ORDNS oblíquo, nome novo", &i),
        ("ORDNS privado, dois servidores, nome novo", &l),
        ("ORDNS privado, homomórfico, nome novo", &s),
        ("ORDNS, índice em cache", &j),
        ("DNSSEC/UDP, resposta em cache", &p),
        ("DoH + DNSSEC, resposta em cache", &q),
        ("ORDNS, resposta em cache", &m),
    ] {
        row(what, s);
    }
    net.stop().await;
    Ok(())
}

async fn faults(n: usize) -> Result<()> {
    let Prepared { mut net, names, baseline, fresh } = prepare(31_100).await?;
    let plain = Options::default();
    println!("\n### Perdas e indisponibilidade (consultas a frio)\n");
    header();
    for pct in [1, 5] {
        let ppm = pct * 10_000;
        let (a, b) = tokio::try_join!(
            ordns_series(&net, &names, n, Temp::Cold, plain.clone(), ppm),
            dns_series(&baseline, &fresh, n, Temp::Cold, false, ppm),
        )?;
        row(&format!("DNSSEC/UDP, {pct} % de perda por sentido"), &b);
        row(&format!("ORDNS, {pct} % de perda por sentido"), &a);
    }
    for (what, dead) in [
        ("ORDNS sem os 3 avaliadores mais próximos", &["evaluator-1", "evaluator-2", "evaluator-3"][..]),
        ("ORDNS, também sem 1 validador e 1 réplica", &["validator-0", "replica-0"][..]),
        ("ORDNS com 3 de 7 avaliadores (< t)", &["evaluator-4"][..]),
    ] {
        for d in dead {
            let slot = net.nodes.iter_mut().find(|x| x.0 == *d).with_context(|| d.to_string())?;
            slot.1.take().context("already stopped")?.stop().await;
        }
        // Certain failures: a few samples show them, and how long they take.
        let k = if dead[0] == "evaluator-4" { 16 } else { n };
        row(what, &ordns_series(&net, &names, k, Temp::Cold, plain.clone(), 0).await?);
    }
    net.stop().await;
    Ok(())
}

/// Publication latency, and how a height spreads over the network.
async fn propagation(interval: u64, port: u16) -> Result<()> {
    let net = Net::start(port, interval).await?;
    net.core.scale.store(100, Relaxed);
    let path = Path::new(100);
    let dir = through(&net.dir, &path).await?;
    let nodes: Vec<_> =
        net.nodes.iter().filter_map(|(n, r)| Some((n.clone(), r.as_ref()?.node.clone()?))).collect();
    let watch = tokio::spawn({
        let nodes = nodes.clone();
        async move {
            let mut seen: BTreeMap<u64, BTreeMap<String, Instant>> = BTreeMap::new();
            let end = Instant::now() + Duration::from_secs(50);
            while Instant::now() < end {
                for (name, n) in &nodes {
                    let h = n.state().height();
                    seen.entry(h).or_default().entry(name.clone()).or_insert_with(Instant::now);
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            seen
        }
    });
    let zones: Vec<Zone> =
        (0..8).map(|i| net.zone(&format!("p{interval}z{i}.example"))).collect::<Result<_>>()?;
    let dir = &dir;
    let end = Instant::now() + Duration::from_secs(42);
    let submitted = join_all(zones.iter().map(|z| async move {
        let (mut ms, mut failures) = (vec![], 0);
        let (Ok(c), Ok(cred)) = (client(dir, Options::default()), z.credential()) else { return (ms, 1) };
        for i in 0.. {
            if Instant::now() > end {
                break;
            }
            let name = format!("h{i}.{}", cred.grant.zone_apex);
            match timed(async { Ok(c.publish(&cred, |t| change(&name, i, t, 1)).await?) }).await {
                Ok(d) => ms.push(d.as_secs_f64() * 1e3),
                Err(_) => failures += 1,
            }
            // Unaligned with the rhythm of the checkpoints.
            tokio::time::sleep(Duration::from_millis(stats::below(1000 * interval as usize) as u64)).await;
        }
        (ms, failures)
    }))
    .await;
    let seen = watch.await?;
    let mut pub_ms: Vec<f64> = submitted.iter().flat_map(|x| x.0.clone()).collect();
    pub_ms.sort_by(f64::total_cmp);
    let failures: usize = submitted.iter().map(|x| x.1).sum();
    let (mut to_all_validators, mut to_replicas, mut gaps, mut last) = (vec![], vec![], vec![], None);
    // The first and last heights are only partly observed.
    for at in seen.values().skip(2).filter(|m| m.len() == nodes.len()) {
        let first = *at.values().min().expect("not empty");
        for (name, t) in at {
            let d = t.duration_since(first).as_secs_f64() * 1e3;
            if name.starts_with("replica") { &mut to_replicas } else { &mut to_all_validators }.push(d);
        }
        if let Some(l) = last.replace(first) {
            gaps.push(first.duration_since(l).as_secs_f64() * 1e3);
        }
    }
    println!("\n### Finalidade e propagação, checkpoint a cada {interval} s\n");
    println!("| Medida | n | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|");
    for (what, v) in [
        ("publicação, do envio ao recibo de finalidade", &mut pub_ms),
        ("intervalo entre alturas consecutivas", &mut gaps),
        ("altura finalizada: do 1º nó a cada validador", &mut to_all_validators),
        ("altura finalizada: do 1º nó a cada réplica", &mut to_replicas),
    ] {
        v.sort_by(f64::total_cmp);
        let p = |q| stats::percentile(v, q);
        println!("| {what} | {} | {:.0} | {:.0} | {:.0} |", v.len(), p(0.5), p(0.95), p(0.99));
    }
    println!("\nPublicações sem sucesso: {failures}.");
    net.stop().await;
    Ok(())
}

/// A copy of the database plus a dictionary holding every published name.
async fn dictionary(net: &Net, names: &[String]) -> Result<()> {
    use ordns_core::hash::{hmac_sha256, sha256};
    use ordns_core::tvoprf::{encode_point, finalize_unblinded, hash_to_group};
    let node =
        net.nodes.iter().find_map(|(n, r)| r.as_ref()?.node.clone().filter(|_| n.starts_with("replica")));
    let state = node.context("replica")?.state();
    let index: std::collections::HashSet<_> = state.records.iter().map(|(k, _, _)| *k).collect();
    let m = state.manifest.clone();
    let guess = |x: &[u8]| -> Vec<[u8; 32]> {
        // Everything computable from public data: hashes of the name, and the
        // protocol's own derivation with public points in place of k*P.
        let p = encode_point(&hash_to_group(x));
        let mut v = vec![sha256(x), hmac_sha256(m.network_id.as_bytes(), x), p];
        for u in [p, m.evaluators.public_key] {
            let y = finalize_unblinded(x, &u);
            v.extend([sha256(&y), y[..32].try_into().expect("32"), y[32..].try_into().expect("32")]);
        }
        v
    };
    let t = Instant::now();
    let hits = names.iter().filter(|n| guess(n.as_bytes()).iter().any(|g| index.contains(g))).count();
    let offline = names.len() as f64 / t.elapsed().as_secs_f64();
    // Control: whoever can ask the evaluators does confirm the guesses.
    let c = net.near();
    let t = Instant::now();
    let mut online = 0;
    for n in names.iter().take(64) {
        online += resolve(&c, n).await.is_ok() as usize;
    }
    let online_ms = t.elapsed().as_secs_f64() * 1e3 / 64.0;
    // NSEC3 with the parameters of RFC 9276: the chain alone is enough.
    use hickory_resolver::proto::{dnssec::Nsec3HashAlgorithm, rr};
    let nsec3 = |n: &String| -> Result<Vec<u8>> {
        Ok(Nsec3HashAlgorithm::SHA1.hash(&[], &rr::Name::from_ascii(format!("{n}."))?, 0)?.as_ref().to_vec())
    };
    let chain: std::collections::HashSet<_> = names.iter().map(nsec3).collect::<Result<_>>()?;
    let t = Instant::now();
    let mut cracked = 0;
    for _ in 0..200 {
        cracked = names.iter().filter(|n| nsec3(n).is_ok_and(|h| chain.contains(&h))).count();
    }
    let rate = 200.0 * names.len() as f64 / t.elapsed().as_secs_f64();
    println!("\n### Dicionário contra uma cópia integral da base\n");
    println!("O dicionário contém todos os {} nomes publicados (pior caso).\n", names.len());
    println!("| Ataque | nomes confirmados | ritmo |\n|---|---|---|");
    println!(
        "| ORDNS offline, só dados públicos | {hits} de {} | {offline:.0} nomes/s (inúteis) |",
        names.len()
    );
    println!("| ORDNS online, com os avaliadores (controle) | {online} de 64 | {online_ms:.1} ms por nome, sujeito a quota |");
    println!(
        "| NSEC3 offline (SHA-1, 0 iterações) | {cracked} de {} | {rate:.0} nomes/s por núcleo |",
        names.len()
    );
    Ok(())
}

/// Can someone watching the public log tell which objects share a zone?
async fn linkage(net: &Net) -> Result<()> {
    const ZONES: usize = 24;
    const NAMES: u64 = 4;
    const WINDOW: u64 = 20;
    let run = |tag: &'static str, delay: u64| async move {
        let zone = |z: usize| async move {
            let zone = net.zone(&format!("{tag}{z}.example"))?;
            let cred = zone.credential()?;
            let start = Duration::from_millis(stats::below(WINDOW as usize * 1000) as u64);
            tokio::time::sleep(start).await;
            // Each name on its own client, as a scheduler would do.
            let times = (0..NAMES).map(|i| {
                let max_delay = Duration::from_secs(delay);
                let c = client(&net.dir, Options { max_delay, ..Options::default() });
                let (cred, name) = (&cred, format!("h{i}.{tag}{z}.example"));
                async move {
                    let r = c?.publish(cred, |t| change(&name, i, t, 1)).await?;
                    Ok::<_, anyhow::Error>(r.checkpoint.height() as f64)
                }
            });
            try_join_all(times).await
        };
        try_join_all((0..ZONES).map(zone)).await
    };
    let (direct, spread) = tokio::try_join!(run("d", 0), run("s", 40))?;
    println!("\n### Correlação temporal entre objetos da mesma zona\n");
    println!(
        "{ZONES} zonas, {NAMES} nomes cada, início uniforme numa janela de {WINDOW} s. O observador vê o log \
         público e pontua cada par de objetos pela proximidade das alturas.\n"
    );
    println!("| Publicação | AUC [IC 95 %] | vantagem (máx. TPR−FPR) [IC 95 %] |\n|---|---|---|");
    let pairs = |z: &[Vec<f64>]| {
        let (mut same, mut other) = (vec![], vec![]);
        for (i, a) in z.iter().enumerate() {
            for (k, x) in a.iter().enumerate() {
                same.extend(a[k + 1..].iter().map(|y| -(x - y).abs()));
                // Copies drawn by the bootstrap are not different zones.
                let rest = z[i + 1..].iter().filter(|b| *b != a);
                other.extend(rest.flatten().map(|y| -(x - y).abs()));
            }
        }
        (same, other)
    };
    for (what, z) in [("imediata", &direct), ("com atraso aleatório de até 40 s", &spread)] {
        let auc = stats::bootstrap(z, |z| {
            let (p, n) = pairs(z);
            stats::auc(&p, &n)
        });
        let adv = stats::bootstrap(z, |z| {
            let (p, n) = pairs(z);
            stats::advantage(&p, &n)
        });
        println!(
            "| {what} | {:.2} [{:.2}; {:.2}] | {:.2} [{:.2}; {:.2}] |",
            auc.0, auc.1, auc.2, adv.0, adv.1, adv.2
        );
    }
    Ok(())
}

/// Does the traffic a relay carries tell existing names from missing ones?
async fn sizes(net: &Net, names: &[String]) -> Result<()> {
    const N: usize = 60;
    let one = |i: usize| async move {
        let path = Path::new(0);
        let mut dir = net.dir.clone();
        dir.relays[0].addr = wan::udp(dir.relays[0].addr, Duration::ZERO, path.clone()).await?;
        let c = client(&dir, Options { oblivious: true, ..Options::default() })?;
        resolve(&c, &names[2 * i]).await?;
        let mut out = [0.0; 2];
        // Alternating order, so that neither kind always goes first.
        for k in [i % 2, 1 - i % 2] {
            let name = if k == 0 { names[2 * i + 1].clone() } else { format!("falta{i}.zona1.example") };
            let before = path.bytes.load(Relaxed);
            let r = c.resolve(&Name::parse(&name)?, RrType::A).await?;
            anyhow::ensure!(matches!(r.answer, Answer::Found { .. }) == (k == 0));
            tokio::time::sleep(Duration::from_millis(100)).await;
            out[k] = (path.bytes.load(Relaxed) - before) as f64;
        }
        Ok::<_, anyhow::Error>(out)
    };
    let mut v = vec![];
    for chunk in (0..N).collect::<Vec<_>>().chunks(6) {
        v.extend(try_join_all(chunk.iter().map(|i| one(*i))).await?);
    }
    let split = |v: &[[f64; 2]]| {
        (v.iter().map(|x| x[0]).collect::<Vec<_>>(), v.iter().map(|x| x[1]).collect::<Vec<_>>())
    };
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let (hit, miss) = split(&v);
    let auc = stats::bootstrap(&v, |v| {
        let (h, m) = split(v);
        stats::auc(&h, &m)
    });
    println!("\n### O que o relay distingue pelo volume\n");
    println!("| Consulta oblíqua | n | octetos no relay, média | mín. | máx. |\n|---|---|---|---|---|");
    for (what, v) in [("nome existente", &hit), ("nome inexistente", &miss)] {
        let (lo, hi) = (v.iter().copied().fold(f64::MAX, f64::min), v.iter().copied().fold(0.0, f64::max));
        println!("| {what} | {N} | {:.0} | {lo:.0} | {hi:.0} |", mean(v));
    }
    println!(
        "\nAUC de \"existe\" contra \"não existe\": {:.2} [{:.2}; {:.2}] (0,50 = nenhuma informação).",
        auc.0, auc.1, auc.2
    );
    Ok(())
}

async fn privacy() -> Result<()> {
    let net = Net::start(31_300, 1).await?;
    let filled = try_join_all(
        (0..4).map(|i| net.fill(["zona0.example", "zona1.example", "zona2.example", "zona3.example"][i], 32)),
    )
    .await?;
    let names: Vec<String> = filled.into_iter().flatten().collect();
    dictionary(&net, &names).await?;
    sizes(&net, &names).await?;
    linkage(&net).await?;
    net.stop().await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let n = match args.iter().position(|a| a == "--samples") {
        Some(i) => args.get(i + 1).context("--samples N")?.parse()?,
        None => 200,
    };
    let what = args.first().filter(|a| !a.starts_with("--")).map_or("all", |s| s.as_str());
    let t = now();
    if matches!(what, "hierarchy" | "all") {
        hierarchy::wide_area(31_100).await?;
        hierarchy::large_zones()?;
    }
    if matches!(what, "latency" | "all") {
        latency(n).await?;
    }
    if matches!(what, "faults" | "all") {
        faults(n).await?;
    }
    if matches!(what, "propagation" | "all") {
        propagation(1, 31_500).await?;
        propagation(5, 31_600).await?;
    }
    if matches!(what, "privacy" | "all") {
        privacy().await?;
    }
    if matches!(what, "private-reads" | "all") {
        private_reads::run()?;
    }
    eprintln!("done in {} s", now() - t);
    Ok(())
}
