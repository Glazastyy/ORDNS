//! The hierarchy end to end, over real QUIC sockets: the root authorizes the
//! servers of a top-level domain, those authorize the servers of a domain,
//! and so on; and what still works when those above fall silent.
use ed25519_dalek::SigningKey;
use ordns_core::hierarchy::*;
use ordns_core::name::Name;
use ordns_core::rdata::parse_zone;
use ordns_core::types::*;
use ordns_node::client::*;
use ordns_node::config::*;
use ordns_node::devnet::{self, Plan, Running};
use ordns_node::domain::*;
use ordns_node::net::Peer;
use ordns_node::resolver::{Outcome, Resolver};
use ordns_node::setup::create_node;
use ordns_node::stub::{Front, FrontOptions};
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

static PORT: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(devnet::test_ports()));

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}
fn a(last: u8) -> RData {
    RData::a([192, 0, 2, last])
}
fn port() -> u16 {
    PORT.fetch_add(1, Ordering::Relaxed)
}

struct Lab {
    tmp: tempfile::TempDir,
    nodes: Vec<(String, Option<Running>)>,
    dir: Directory,
    tld: Domain,
}

impl Lab {
    async fn new() -> Lab {
        // Silent unless RUST_LOG asks for more.
        let filter = tracing_subscriber::EnvFilter::from_default_env();
        let _ = tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).try_init();
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = Plan {
            base_port: PORT.fetch_add(40, Ordering::Relaxed),
            lab_proofs: true,
            tld: Some(n("net")),
            ..Plan::default()
        };
        plan.params.checkpoint_interval = 1;
        devnet::init(tmp.path(), &plan).unwrap();
        let dir = read_json(&tmp.path().join("directory.json")).unwrap();
        let tld = Domain::load(&tmp.path().join("net.json")).unwrap();
        let mut lab = Lab { tmp, nodes: vec![], dir, tld };
        for f in devnet::node_files(lab.tmp.path()).unwrap() {
            lab.start(f.file_stem().unwrap().to_str().unwrap()).await;
        }
        for i in 0.. {
            if lab.client(Options::default()).status().await.is_ok() {
                break;
            }
            assert!(i < 100, "no checkpoint");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        lab
    }
    fn path(&self, f: &str) -> PathBuf {
        self.tmp.path().join(f)
    }
    async fn start(&mut self, name: &str) {
        let cfg = NodeConfig::load(&self.path(&format!("nodes/{name}.json"))).unwrap();
        let mut tries = 0;
        let r = loop {
            match devnet::start(&cfg).await {
                Ok(r) => break r,
                Err(_) if tries < 50 => tries += 1,
                Err(e) => panic!("{name}: {e:#}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        match self.nodes.iter_mut().find(|x| x.0 == name) {
            Some(x) => x.1 = Some(r),
            None => self.nodes.push((name.into(), Some(r))),
        }
    }
    /// Stops all nodes whose name begins like this.
    async fn stop(&mut self, prefix: &str) {
        let of = self.nodes.iter_mut().filter(|x| x.0.starts_with(prefix));
        futures_util::future::join_all(of.filter_map(|x| x.1.take()).map(Running::stop)).await;
    }
    /// Everything that keeps the root zone.
    async fn stop_root(&mut self) {
        for p in ["validator", "replica", "evaluator", "gateway", "relay"] {
            self.stop(p).await;
        }
    }
    /// A server of somebody's zones, unknown to the directory.
    async fn server(&mut self, name: &str, edit: impl FnOnce(&mut ZonesRole)) -> Peer {
        let addr: SocketAddr = ([127, 0, 0, 1], port()).into();
        let file = self.path(&format!("nodes/{name}.json"));
        let p = create_node("zones", &file, addr, addr, &self.path("directory.json"), None).unwrap();
        let mut edit = Some(edit);
        NodeConfig::update(&file, |c| {
            c.insecure_lab_proofs = true;
            let Role::Zones(r) = &mut c.role else { panic!() };
            edit.take().unwrap()(r);
            Ok(true)
        })
        .unwrap();
        self.start(name).await;
        p.peer
    }
    fn client(&self, o: Options) -> Client {
        Client::new(self.dir.clone(), Options { insecure_lab_proofs: true, ..o }).unwrap()
    }
    fn resolver(&self, o: Options) -> Resolver {
        Resolver::new(Arc::new(self.client(o)), None).unwrap()
    }
    /// One that remembers across restarts.
    fn lasting(&self, name: &str) -> Resolver {
        let cache =
            Cache { file: self.path(&format!("{name}.cache")), key: self.path(&format!("{name}.key")) };
        let state_file = Some(self.path(&format!("{name}.state")));
        self.resolver(Options { cache: Some(cache), state_file, ..Options::default() })
    }
    fn domain(&self, apex: &str, servers: Vec<Peer>, text: &str) -> Domain {
        let (mut d, _) =
            Domain::create(&self.path(&format!("{apex}.json")), "orns-lab", &n(apex), servers, None).unwrap();
        load(&mut d, text);
        d
    }
    /// The holder of the domain asks, that of the top-level domain agrees.
    async fn delegate(&mut self, d: &Domain) {
        let (name, x) = d.request().unwrap().verify().unwrap();
        let c = self.tld.commit(vec![(name, Edit::Delegation(Some(x)))]).unwrap();
        all_ok(self.resolver(Options::default()).publish(&self.tld, Some(&c)).await);
    }
    fn governance(&self) -> SigningKey {
        SigningKey::from_bytes(&hex32(&read_json::<String>(&self.path("governance.json")).unwrap()).unwrap())
    }
}

fn load(d: &mut Domain, text: &str) -> Commit {
    let c = contents(d.apex(), parse_zone(&format!("$TTL 60\n{text}"), d.apex()).unwrap());
    assert!(c.skipped.is_empty(), "{:?}", c.skipped);
    let edits = d.replacement(c.names).unwrap();
    d.commit(edits).unwrap()
}
fn all_ok(r: anyhow::Result<Vec<(Peer, ordns_core::Result<()>)>>) {
    r.unwrap().into_iter().for_each(|(p, r)| r.unwrap_or_else(|e| panic!("{}: {e}", p.addr)));
}
fn set(d: &mut Domain, name: &str, v: RData) -> Commit {
    let s = RRset { rtype: v.rtype(), ttl: 1, values: vec![v] };
    d.commit(vec![(n(name), Edit::Records(vec![s]))]).unwrap()
}
async fn ask(r: &Resolver, name: &str, t: RrType) -> Outcome {
    r.resolve(&n(name), t).await.unwrap_or_else(|e| panic!("{name} {t}: {e}"))
}
async fn addr(r: &Resolver, name: &str) -> Vec<RData> {
    ask(r, name, RrType::A).await.answer.last().map(|x| x.1.values.clone()).unwrap_or_default()
}

const ZONE: &str =
    "@ SOA ns1 hostmaster 7 3600 600 86400 30\n@ NS ns1\n@ MX 10 mail\n@ CAA 0 issue \"ca.test\"\n\
    ns1 A 192.0.2.53\nmail A 192.0.2.25\nwww CNAME @\n@ A 192.0.2.1\n*.apps A 192.0.2.80\n\
    _sip._tcp SRV 1 2 5060 mail\nold DNAME new\nx.new A 192.0.2.9\next CNAME www.example.org.\n\
    legacy NS ns.legacy.org.\n";

#[tokio::test(flavor = "multi_thread")]
async fn authority_flows_down_from_the_root() {
    let mut lab = Lab::new().await;
    let mine = lab.server("mine", |r| r.open = true).await;
    let mut d = lab.domain("glazastov.net", vec![mine.clone()], ZONE);
    let r = lab.resolver(Options::default());

    // Without the consent of the holder of `net`, nobody serves it.
    assert!(r.publish(&d, None).await.is_err());
    assert!(ask(&r, "glazastov.net", RrType::A).await.nxdomain);
    lab.delegate(&d).await;
    let start = Instant::now();
    all_ok(r.publish(&d, None).await);
    let r = lab.resolver(Options::default());
    assert_eq!(addr(&r, "glazastov.net").await, [a(1)]);
    println!("published and read by a stranger in {:?}", start.elapsed());
    let start = Instant::now();
    let c = set(&mut d, "novo.glazastov.net", a(2));
    all_ok(r.publish(&d, Some(&c)).await);
    println!("one more name published in {:?}", start.elapsed());
    assert_eq!(addr(&r, "novo.glazastov.net").await, [a(2)]);

    // Every kind of answer.
    assert_eq!(addr(&r, "www.glazastov.net").await, [a(1)], "alias");
    assert_eq!(addr(&r, "any.thing.apps.glazastov.net").await, [a(80)], "wildcard");
    let o = ask(&r, "x.old.glazastov.net", RrType::A).await;
    assert_eq!((o.answer.len(), &o.answer[2].1.values[0]), (3, &a(9)), "DNAME, CNAME, A");
    assert!(ask(&r, "glazastov.net", RrType::MX).await.found);
    assert!(ask(&r, "glazastov.net", RrType::CAA).await.found);
    assert!(ask(&r, "_sip._tcp.glazastov.net", RrType::SRV).await.found);
    assert_eq!(ask(&r, "glazastov.net", RrType::ANY).await.answer.len(), 5);
    let o = ask(&r, "nada.glazastov.net", RrType::A).await;
    assert!(o.nxdomain && o.soa.is_some() && o.zone == Some(n("glazastov.net")));
    let o = ask(&r, "_tcp.glazastov.net", RrType::A).await;
    assert!(!o.nxdomain && !o.found, "exists for what is below it");
    assert_eq!(ask(&r, "a.legacy.glazastov.net", RrType::A).await.legacy, Some(n("a.legacy.glazastov.net")));
    let o = ask(&r, "ext.glazastov.net", RrType::A).await;
    assert_eq!((o.legacy, o.answer.len()), (Some(n("www.example.org")), 1));
    assert!(ask(&r, "example.org", RrType::A).await.legacy.is_some());

    // The holder of the domain does the same for a subdomain, whose names
    // are hidden from its server.
    let other = lab.server("other", |r| r.open = true).await;
    let mut evaluators = vec![];
    for i in 0..3 {
        evaluators.push(lab.server(&format!("eval-{i}"), |_| {}).await);
    }
    let file = lab.path("lab.json");
    let (mut sub, shares) =
        Domain::create(&file, "orns-lab", &n("lab.glazastov.net"), vec![other], Some((2, evaluators)))
            .unwrap();
    for (i, share) in shares.into_iter().enumerate() {
        let s = ZoneShare { zone_id: sub.file.zone_id.clone(), share };
        NodeConfig::update(&lab.path(&format!("nodes/eval-{i}.json")), |c| {
            let Role::Zones(r) = &mut c.role else { panic!() };
            r.shares.push(s.clone());
            Ok(true)
        })
        .unwrap();
    }
    load(&mut sub, "@ A 192.0.2.30\nwww A 192.0.2.31\n");
    let (name, x) = sub.request().unwrap().verify().unwrap();
    let c = d.commit(vec![(name, Edit::Delegation(Some(x)))]).unwrap();
    all_ok(r.publish(&d, Some(&c)).await);
    let r = lab.resolver(Options::default());
    all_ok(r.publish(&sub, None).await);
    assert_eq!(addr(&r, "www.lab.glazastov.net").await, [a(31)]);
    assert!(ask(&r, "nada.lab.glazastov.net", RrType::A).await.nxdomain);
    let (_, links) = r.delegation(&n("lab.glazastov.net")).await.unwrap();
    assert_eq!(links.len(), 2);

    // Each server has its own zone and no other.
    let tag = |d: &Domain| d.delegation().unwrap().tag();
    let holds = |s: &str, d: &Domain| {
        let x = lab.nodes.iter().find(|x| x.0 == s).unwrap().1.as_ref().unwrap();
        x.zones.as_ref().unwrap().zone(&tag(d)).is_some()
    };
    for (s, want) in
        [("tld-0", [true, false, false]), ("mine", [false, true, false]), ("other", [false, false, true])]
    {
        assert_eq!([&lab.tld, &d, &sub].map(|d| holds(s, d)), want, "{s}");
    }

    // The same answers whoever does the work and however much is hidden.
    for (via, oblivious, privacy) in
        [(true, false, Privacy::Direct), (false, true, Privacy::Direct), (false, false, Privacy::Homomorphic)]
    {
        let r = lab.resolver(Options { via, oblivious, privacy, ..Options::default() });
        let what = format!("{via} {oblivious} {privacy:?}");
        assert_eq!(addr(&r, "www.lab.glazastov.net").await, [a(31)], "{what}");
        assert_eq!(addr(&r, "www.glazastov.net").await, [a(1)], "{what}");
        assert!(ask(&r, "nada.glazastov.net", RrType::A).await.nxdomain, "{what}");
    }

    // The holder of `net` withdraws the authorization.
    let c = lab.tld.commit(vec![(n("glazastov.net"), Edit::Delegation(None))]).unwrap();
    all_ok(r.publish(&lab.tld, Some(&c)).await);
    let r = lab.resolver(Options::default());
    assert!(ask(&r, "www.glazastov.net", RrType::A).await.nxdomain);
}

/// The servers of the root and of the top-level domain go away for good:
/// their last word stands, and whoever is below goes on, updates included.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_below_depends_on_the_servers_above_being_there() {
    let mut lab = Lab::new().await;
    let mine = lab.server("mine", |r| r.open = true).await;
    // Like a public resolver: of nobody's zones, for everybody.
    let public = lab.server("public", |r| r.resolve = true).await;
    lab.dir.resolvers = vec![public];
    let mut d = lab.domain("glazastov.net", vec![mine], ZONE);
    lab.delegate(&d).await;
    all_ok(lab.resolver(Options::default()).publish(&d, None).await);
    let r = lab.lasting("me");
    assert_eq!(addr(&r, "www.glazastov.net").await, [a(1)]);
    let via = lab.resolver(Options { via: true, ..Options::default() });
    assert_eq!(addr(&via, "mail.glazastov.net").await, [a(25)]);
    // One that will die without a farewell, a moment after learning.
    let dying = Arc::new(lab.lasting("dying"));
    let watch = tokio::spawn(Resolver::watch(Arc::downgrade(&dying)));
    assert_eq!(addr(&dying, "www.glazastov.net").await, [a(1)]);
    tokio::time::sleep(Duration::from_secs(1)).await;
    watch.abort();
    std::mem::forget(dying);

    lab.stop_root().await;
    lab.stop("tld").await;

    // Names never asked for before, new ones, and changes.
    assert_eq!(addr(&r, "mail.glazastov.net").await, [a(25)]);
    let c = set(&mut d, "novo.glazastov.net", a(77));
    all_ok(r.publish(&d, Some(&c)).await);
    assert_eq!(addr(&r, "novo.glazastov.net").await, [a(77)]);
    let c = set(&mut d, "novo.glazastov.net", a(78));
    all_ok(r.publish(&d, Some(&c)).await);
    assert_eq!(addr(&r, "novo.glazastov.net").await, [a(78)]);

    // After a restart as well.
    drop(r);
    let r = lab.lasting("me");
    let start = Instant::now();
    assert_eq!(addr(&r, "ns1.glazastov.net").await, [a(53)]);
    println!("first answer without root and TLD: {:?}", start.elapsed());
    let start = Instant::now();
    assert_eq!(addr(&r, "x.new.glazastov.net").await, [a(9)]);
    assert!(start.elapsed() < Duration::from_secs(1), "silence above must not slow down what follows");

    // Nor does it take the public resolver.
    let public = std::mem::take(&mut lab.dir.resolvers);
    assert_eq!(addr(&lab.lasting("dying"), "ns1.glazastov.net").await, [a(53)]);
    lab.dir.resolvers = public;

    // The public resolver restarts too, and serves somebody who has never
    // spoken to the root: what it proves stands on its own.
    lab.stop("public").await;
    lab.start("public").await;
    let stranger = lab.resolver(Options { via: true, ..Options::default() });
    assert_eq!(addr(&stranger, "ns1.glazastov.net").await, [a(53)]);
    // Not even that person needs to choose it: it is the last resort.
    let stranger = lab.resolver(Options::default());
    assert_eq!(addr(&stranger, "ns1.glazastov.net").await, [a(53)]);

    // Conventional DNS too, over UDP.
    let listen: SocketAddr = ([127, 0, 0, 1], port()).into();
    tokio::spawn(Arc::new(Front::new(lab.lasting("me2"), FrontOptions::default())).serve(listen));
    let front = Arc::new(Front::new(r, FrontOptions::default()));
    let listen: SocketAddr = ([127, 0, 0, 1], port()).into();
    tokio::spawn(front.serve(listen));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let reply = tokio::task::spawn_blocking(move || {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03www\x09glazastov\x03net\x00\x00\x01\x00\x01";
        s.send_to(q, listen).unwrap();
        let mut b = [0; 1500];
        let k = s.recv(&mut b).unwrap();
        b[..k].to_vec()
    });
    let reply = reply.await.unwrap();
    assert_eq!((reply[3] & 15, reply[7]), (0, 2), "NOERROR with the alias and the address");
    assert!(reply.ends_with(&[192, 0, 2, 1]));
}

/// Delegations hold even when the zone that made them is not signed again;
/// ordinary records do not.
#[tokio::test(flavor = "multi_thread")]
async fn expiry_ends_records_but_not_delegations() {
    let mut lab = Lab::new().await;
    let mine = lab.server("mine", |r| r.open = true).await;
    let mut d = lab.domain("glazastov.net", vec![mine], ZONE);
    lab.tld.file.validity = 3;
    lab.delegate(&d).await;
    let r = lab.resolver(Options::default());
    all_ok(r.publish(&d, None).await);
    assert!(ask(&r, "net", RrType::SOA).await.found);
    tokio::time::sleep(Duration::from_secs(4)).await;
    // With and without earlier knowledge.
    for r in [r, lab.resolver(Options::default())] {
        let o = ask(&r, "www.glazastov.net", RrType::A).await;
        assert!(o.found && o.stale);
        assert!(r.resolve(&n("net"), RrType::SOA).await.is_err());
        assert!(r.resolve(&n("other.net"), RrType::A).await.is_err(), "absence needs a current signature");
    }
    d.file.validity = 1;
    let r = lab.resolver(Options::default());
    let c = d.commit(vec![]).unwrap();
    all_ok(r.publish(&d, Some(&c)).await);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(r.resolve(&n("www.glazastov.net"), RrType::A).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn only_holders_change_what_is_theirs() {
    let mut lab = Lab::new().await;
    let mine = lab.server("mine", |r| r.open = true).await;
    let mut d = lab.domain("glazastov.net", vec![mine.clone()], ZONE);
    lab.delegate(&d).await;
    let r = lab.resolver(Options::default());
    all_ok(r.publish(&d, None).await);

    // Another key for the same name, on the same server.
    let thief =
        Domain::create(&lab.path("t.json"), "orns-lab", &n("glazastov.net"), vec![mine.clone()], None);
    let mut thief = thief.unwrap().0;
    load(&mut thief, "@ A 192.0.2.66\n");
    let e = r.publish(&thief, None).await.unwrap_err();
    println!("thief: {e}");
    assert_eq!(addr(&r, "glazastov.net").await, [a(1)]);
    // A request is only valid if whoever asks has the key.
    let mut q = d.request().unwrap();
    q.delegation = thief.request().unwrap().delegation;
    assert!(q.verify().is_err());

    // A server that goes back to an earlier version is not believed.
    let file = lab.path("nodes/mine.db");
    lab.stop("mine").await;
    std::fs::copy(&file, lab.path("old.db")).unwrap();
    lab.start("mine").await;
    let c = set(&mut d, "mail.glazastov.net", a(26));
    all_ok(r.publish(&d, Some(&c)).await);
    assert_eq!(addr(&r, "mail.glazastov.net").await, [a(26)]);
    lab.stop("mine").await;
    std::fs::copy(lab.path("old.db"), &file).unwrap();
    lab.start("mine").await;
    let e = r.resolve(&n("ns1.glazastov.net"), RrType::A).await.unwrap_err();
    assert!(matches!(e, ordns_core::Error::StaleCheckpoint(_)), "{e}");
    // It catches up by being given everything.
    all_ok(r.publish(&d, None).await);
    assert_eq!(addr(&r, "ns1.glazastov.net").await, [a(53)]);

    // A change of key: before, during and after the parent learns of it.
    d.rotate().unwrap();
    let c = d.commit(vec![]).unwrap();
    all_ok(r.publish(&d, Some(&c)).await);
    assert_eq!(addr(&lab.resolver(Options::default()), "www.glazastov.net").await, [a(1)]);
    lab.delegate(&d).await;
    assert_eq!(addr(&lab.resolver(Options::default()), "www.glazastov.net").await, [a(1)]);
    d.retire().unwrap();
    let c = set(&mut d, "mail.glazastov.net", a(27));
    all_ok(lab.resolver(Options::default()).publish(&d, Some(&c)).await);
    // Whoever still has the old delegation finds the new one by itself.
    let start = Instant::now();
    while addr(&r, "mail.glazastov.net").await != [a(27)] {
        assert!(start.elapsed() < Duration::from_secs(70));
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    // The root: new top-level domains need the governance keys.
    let br = lab.server("br", |r| r.open = true).await;
    let mut tld = lab.domain("br", vec![br], "@ A 192.0.2.55\n");
    let (name, x) = tld.request().unwrap().verify().unwrap();
    let client = lab.client(Options::default());
    let change = |serial, name: &Name, delegation, key: &SigningKey| {
        let changes = vec![TopLevel { name: name.clone(), delegation }];
        let change = RootChange { network_id: "orns-lab".into(), serial, changes };
        SignedRootChange { signatures: vec![(0, change.sign(key))], change }
    };
    let (good, bad) = (lab.governance(), SigningKey::from_bytes(&[7; 32]));
    assert!(client.change_root(change(1, &name, Some(x.clone()), &bad)).await.is_err());
    assert!(client.change_root(change(2, &name, Some(x.clone()), &good)).await.is_err());
    client.change_root(change(1, &name, Some(x), &good)).await.unwrap();
    let r = lab.resolver(Options::default());
    let c = tld.commit(vec![]).unwrap();
    all_ok(r.publish(&tld, Some(&c)).await);
    assert_eq!(addr(&r, "br").await, [a(55)]);
    client.change_root(change(2, &name, None, &good)).await.unwrap();
    assert!(ask(&lab.resolver(Options::default()), "br", RrType::A).await.legacy.is_some());
}

/// Servers of one zone bring each other up to date, and others may copy it.
#[tokio::test(flavor = "multi_thread")]
async fn copies_follow_their_zone() {
    let mut lab = Lab::new().await;
    let one = lab.server("one", |r| r.open = true).await;
    let p = one.clone();
    let two = lab.server("two", |r| (r.open, r.poll, r.peers) = (true, 1, vec![p])).await;
    lab.server("copy", |r| (r.poll, r.follow) = (1, vec!["glazastov.net".into()])).await;
    let mut d = lab.domain("glazastov.net", vec![one, two], ZONE);
    lab.delegate(&d).await;
    let r = lab.resolver(Options::default());
    all_ok(r.publish(&d, None).await);
    lab.stop("two").await;
    let c = set(&mut d, "mail.glazastov.net", a(26));
    assert_eq!(r.publish(&d, Some(&c)).await.unwrap().iter().filter(|x| x.1.is_ok()).count(), 1);
    assert!(d.pending().unwrap());
    assert_eq!(addr(&r, "mail.glazastov.net").await, [a(26)], "one server is enough");
    lab.start("two").await;
    let (tag, want) = (d.delegation().unwrap().tag(), d.head().unwrap().head.serial);
    let start = Instant::now();
    for s in ["two", "copy"] {
        let x = lab.nodes.iter().find(|x| x.0 == s).unwrap().1.as_ref().unwrap();
        while x.zones.as_ref().unwrap().zone(&tag).is_none_or(|z| z.head.head.serial < want) {
            assert!(start.elapsed() < Duration::from_secs(30), "{s} does not catch up");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    all_ok(r.publish(&d, None).await);
    assert!(!d.pending().unwrap());
}
