//! The hierarchy: how long it takes to publish, to be noticed and to
//! resolve, with every link between machines on the emulated wide area; what
//! remains without the servers above; and what a large zone costs.

use crate::stats::percentile;
use crate::wan::{self, Path};
use crate::Net;
use anyhow::{ensure, Context, Result};
use ed25519_dalek::SigningKey;
use ordns_core::hierarchy::{RootChange, SignedRootChange, TopLevel};
use ordns_core::name::Name;
use ordns_core::types::*;
use ordns_node::client::{Cache, Client, Options};
use ordns_node::config::*;
use ordns_node::devnet::{self, Running};
use ordns_node::domain::{initial, Domain, Edit};
use ordns_node::net::Peer;
use ordns_node::resolver::{Resolver, Seen};
use ordns_node::setup::create_node;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Round-trip times of the two servers that each zone has.
const SERVERS: [u64; 2] = [20, 120];
const DOMAINS: usize = 40;

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1e3
}
fn row(what: &str, mut v: Vec<f64>) {
    v.sort_by(f64::total_cmp);
    let p = |q| percentile(&v, q);
    println!("| {what} | {} | {:.1} | {:.1} | {:.1} |", v.len(), p(0.5), p(0.95), p(0.99));
}
fn a(last: usize) -> Vec<RRset> {
    vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::a([192, 0, 2, last as u8])] }]
}

/// Two servers for some zones, both far away.
async fn servers(net: &Net, name: &str, port: u16, path: &Arc<Path>) -> Result<(Vec<Running>, Vec<Peer>)> {
    let (mut running, mut peers) = (vec![], vec![]);
    for (i, rtt) in SERVERS.iter().enumerate() {
        let addr: SocketAddr = ([127, 0, 0, 1], port + i as u16).into();
        let file = net.tmp.path().join(format!("{name}-{i}.json"));
        let directory = net.tmp.path().join("directory.json");
        let node = create_node("zones", &file, addr, addr, &directory, None)?;
        NodeConfig::update(&file, |c| {
            c.insecure_lab_proofs = true;
            let Role::Zones(r) = &mut c.role else { anyhow::bail!("role") };
            (r.open, r.rate_per_second) = (true, 1_000_000);
            Ok(true)
        })?;
        running.push(devnet::start(&NodeConfig::load(&file)?).await?);
        let addr = wan::udp(addr, Duration::from_millis(*rtt), path.clone()).await?;
        peers.push(Peer { addr, ..node.peer });
    }
    Ok((running, peers))
}

async fn asked(r: &Resolver, name: &str) -> Result<(f64, Vec<RData>, Vec<Seen>)> {
    let t = Instant::now();
    let o = r.resolve(&Name::parse(name)?, RrType::A).await?;
    let v = o.answer.into_iter().next_back().map(|x| x.1.values);
    Ok((ms(t.elapsed()), v.with_context(|| format!("{name} has no address"))?, o.seen))
}

pub async fn wide_area(port: u16) -> Result<()> {
    let net = Net::start(port, 1).await?;
    let path = Path::new(100);
    net.core.scale.store(100, Relaxed);
    let far = crate::through(&net.dir, &path).await?;
    let options = || Options { insecure_lab_proofs: true, ..Options::default() };
    let client = || Client::new(far.clone(), options()).map(Arc::new);
    let resolver = || Resolver::new(client()?, None);
    let (tld_nodes, tld_peers) = servers(&net, "tld", port + 50, &path).await?;
    let (own_nodes, own_peers) = servers(&net, "own", port + 60, &path).await?;
    let file = |n: &str| net.tmp.path().join(format!("{n}.json"));
    let (tld, id) = (Name::parse("net")?, "orns-lab");
    println!("| Operação | n | p50 ms | p95 ms | p99 ms |\n|---|---|---|---|---|");

    let mut parent = Domain::create(&file("net"), id, &tld, tld_peers, None)?.0;
    let key = SigningKey::from_bytes(&hex32(&read_json::<String>(&file("governance"))?)?);
    let mut times = vec![];
    for serial in 1..=12 {
        let changes = vec![TopLevel { name: tld.clone(), delegation: Some(parent.delegation()?) }];
        let change = RootChange { network_id: id.into(), serial, changes };
        let signatures = vec![(0, change.sign(&key))];
        let (c, t) = (client()?, Instant::now());
        c.change_root(SignedRootChange { change, signatures }).await?;
        times.push(ms(t.elapsed()));
    }
    row("raiz autoriza um TLD, até a finalidade", times);

    // Everybody's domain, each with its own key.
    let r = resolver()?;
    parent.commit(vec![(tld.clone(), Edit::Records(initial(&tld, &[])?))])?;
    let mut domains = vec![];
    for i in 0..DOMAINS {
        let apex = Name::parse(&format!("dono{i}.net"))?;
        let mut d = Domain::create(&file(&format!("dono{i}")), id, &apex, own_peers.clone(), None)?.0;
        let mut edits = vec![(apex.clone(), Edit::Records(initial(&apex, &[])?))];
        for h in ["www", "mail", "api"] {
            edits.push((apex.child(h.as_bytes())?, Edit::Records(a(1))));
        }
        d.commit(edits)?;
        domains.push(d);
    }
    r.publish(&parent, None).await?;
    let mut times = vec![];
    for d in &domains {
        let edit = vec![(d.apex().clone(), Edit::Delegation(Some(d.delegation()?)))];
        let t = Instant::now();
        let c = parent.commit(edit)?;
        let all = r.publish(&parent, Some(&c)).await?;
        ensure!(all.iter().all(|x| x.1.is_ok()), "a server of the TLD refused");
        times.push(ms(t.elapsed()));
    }
    row("TLD autoriza um domínio, em todos os servidores dele", times);
    let mut times = vec![];
    for d in &domains {
        let t = Instant::now();
        r.publish(d, None).await?;
        times.push(ms(t.elapsed()));
    }
    row("dono publica a zona pela primeira vez, em todos", times);
    let mut times = vec![];
    for (i, d) in domains.iter_mut().enumerate() {
        let t = Instant::now();
        let c = d.commit(vec![(Name::parse(&format!("novo.dono{i}.net"))?, Edit::Records(a(2)))])?;
        r.publish(d, Some(&c)).await?;
        times.push(ms(t.elapsed()));
    }
    row("dono publica um registro, em todos", times);

    // Who watches notices a change by itself.
    let watcher = Arc::new(resolver()?);
    let task = tokio::spawn(Resolver::watch(Arc::downgrade(&watcher)));
    let mut times = vec![];
    for (i, d) in domains.iter_mut().enumerate().take(20) {
        let name = format!("api.dono{i}.net");
        let (_, _, seen) = asked(&watcher, &name).await?;
        tokio::time::sleep(Duration::from_millis(137 * (i as u64 % 15))).await;
        let c = d.commit(vec![(Name::parse(&name)?, Edit::Records(a(3)))])?;
        r.publish(d, Some(&c)).await?;
        let t = Instant::now();
        while seen.iter().all(|s| s.current(ordns_node::node::now())) {
            ensure!(t.elapsed() < Duration::from_secs(20), "the change goes unnoticed");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        times.push(ms(t.elapsed()));
        ensure!(asked(&watcher, &name).await?.1 == a(3)[0].values, "old answer");
    }
    task.abort();
    row("resolvedor em uso percebe a mudança (TTL 300 s)", times);

    let mut times = vec![];
    for i in 0..DOMAINS {
        times.push(asked(&resolver()?, &format!("www.dono{i}.net")).await?.0);
    }
    row("consulta, cliente recém-iniciado e sem memória", times);
    let cache = Cache { file: file("me").with_extension("cache"), key: file("me").with_extension("key") };
    let lasting = || -> Result<Resolver> {
        let state_file = Some(file("me").with_extension("state"));
        let o = Options { cache: Some(cache.clone()), state_file, ..options() };
        Resolver::new(Arc::new(Client::new(far.clone(), o)?), None)
    };
    let me = lasting()?;
    asked(&me, "www.dono0.net").await?;
    let mut by: HashMap<&str, Vec<f64>> = HashMap::new();
    for i in 1..DOMAINS {
        for (what, host) in [("domain", "www"), ("name", "mail"), ("again", "mail")] {
            by.entry(what).or_default().push(asked(&me, &format!("{host}.dono{i}.net")).await?.0);
        }
    }
    row("consulta, domínio nunca visto", by.remove("domain").unwrap_or_default());
    row("consulta, outro nome de um domínio visto", by.remove("name").unwrap_or_default());
    row("consulta repetida", by.remove("again").unwrap_or_default());
    drop(me);

    // The root and the TLD go dark; this one starts again from its memory.
    let stops = net.nodes.into_iter().filter_map(|n| n.1).chain(tld_nodes);
    futures_util::future::join_all(stops.map(Running::stop)).await;
    let me = lasting()?;
    let first = asked(&me, "novo.dono1.net").await?.0;
    row("sem raiz nem TLD: primeira consulta após reiniciar", vec![first]);
    let mut times = vec![];
    for i in 2..DOMAINS {
        times.push(asked(&me, &format!("novo.dono{i}.net")).await?.0);
    }
    row("sem raiz nem TLD: nome nunca visto de domínio visto", times);
    futures_util::future::join_all(own_nodes.into_iter().map(Running::stop)).await;
    Ok(())
}

/// The work itself, without any network.
pub fn large_zones() -> Result<()> {
    println!("\n| Nomes na zona | criar e assinar tudo, s | mudar um nome, ms | servidor confere e grava a mudança, ms | envio da mudança, octetos |");
    println!("|---|---|---|---|---|");
    for n in [1_000usize, 10_000, 100_000] {
        let tmp = tempfile::tempdir()?;
        let apex = Name::parse("grande.net")?;
        let p = Peer { addr: "192.0.2.1:1".parse()?, cert_sha256: "00".repeat(32) };
        let mut d = Domain::create(&tmp.path().join("z.json"), "t", &apex, vec![p], None)?.0;
        let host = |i: usize| Name::parse(&format!("h{i}.grande.net"));
        let edits: Vec<_> = (0..n).map(|i| Ok((host(i)?, Edit::Records(a(i))))).collect::<Result<_>>()?;
        let t = Instant::now();
        d.commit(edits)?;
        let all = t.elapsed();
        let role = ZonesRole { db: tmp.path().join("s.db"), ..ZonesRole::default() };
        let server = ordns_node::zones::ZoneServer::open(role, None, "t".into(), 0)?;
        let mut whole = Resolver::update(&d, d.head().context("signed")?, &[], None);
        let mut after = None;
        loop {
            let (part, more) = d.whole(after)?;
            after = part.last().map(|o| o.index);
            whole.objects.extend(part);
            if !more {
                break;
            }
        }
        server.install(&whole)?;
        let (mut owner, mut other, mut size) = (vec![], vec![], 0);
        for i in 0..20 {
            let t = Instant::now();
            let c = d.commit(vec![(host(i * 7)?, Edit::Records(a(i + 100)))])?;
            owner.push(ms(t.elapsed()));
            let mut u = Resolver::update(&d, &c.heads[0], &[], c.base);
            (u.objects, u.removed) = (c.objects, c.removed);
            size = ordns_core::cbor::Cbor::to_cbor(&u).len();
            let t = Instant::now();
            server.install(&u)?;
            other.push(ms(t.elapsed()));
        }
        owner.sort_by(f64::total_cmp);
        other.sort_by(f64::total_cmp);
        let (x, y) = (percentile(&owner, 0.5), percentile(&other, 0.5));
        println!("| {n} | {:.2} | {x:.1} | {y:.1} | {size} |", all.as_secs_f64());
    }
    Ok(())
}
