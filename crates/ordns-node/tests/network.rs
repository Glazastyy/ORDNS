//! End-to-end scenarios over real QUIC sockets: a complete network runs in
//! this process, with laboratory proofs so that tests take seconds.
use ed25519_dalek::SigningKey;
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::types::*;
use ordns_core::{Error, Result};
use ordns_node::client::*;
use ordns_node::config::*;
use ordns_node::devnet::{self, Plan, Running};
use ordns_node::msg::*;
use ordns_node::net::{serve, Caller, Identity, Peer, Service};
use ordns_node::stub::{Front, FrontOptions};
use ordns_node::zone::*;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::LazyLock;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static PORT: LazyLock<AtomicU16> = LazyLock::new(|| AtomicU16::new(devnet::test_ports()));

struct Lab {
    tmp: tempfile::TempDir,
    nodes: Vec<(String, Option<Running>)>,
    dir: Directory,
}

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}
fn a(last: u8) -> Vec<RRset> {
    vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::a([192, 0, 2, last])] }]
}

impl Lab {
    async fn new() -> Lab {
        Lab::with(|_| {}).await
    }
    async fn with(tweak: impl FnOnce(&mut Plan)) -> Lab {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan =
            Plan { base_port: PORT.fetch_add(40, Ordering::Relaxed), lab_proofs: true, ..Plan::default() };
        plan.params.checkpoint_interval = 1;
        tweak(&mut plan);
        devnet::init(tmp.path(), &plan).unwrap();
        let mut lab = Lab { dir: read_json(&tmp.path().join("directory.json")).unwrap(), nodes: vec![], tmp };
        for f in devnet::node_files(lab.tmp.path()).unwrap() {
            let name = f.file_stem().unwrap().to_str().unwrap().to_owned();
            lab.nodes.push((name.clone(), None));
            lab.start(&name).await;
        }
        let c = lab.client();
        lab.eventually("first checkpoint", || async { c.status().await.is_ok() }).await;
        lab
    }
    fn path(&self, f: &str) -> PathBuf {
        self.tmp.path().join(f)
    }
    async fn start(&mut self, name: &str) {
        let cfg = NodeConfig::load(&self.path(&format!("nodes/{name}.json"))).unwrap();
        let mut tries = 0;
        let r = loop {
            // The previous instance may still be releasing port or database.
            match devnet::start(&cfg).await {
                Ok(r) => break r,
                Err(_) if tries < 50 => tries += 1,
                Err(e) => panic!("{name}: {e:#}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        self.nodes.iter_mut().find(|x| x.0 == name).unwrap().1 = Some(r);
    }
    async fn stop(&mut self, name: &str) {
        let r = self.nodes.iter_mut().find(|x| x.0 == name).unwrap().1.take().unwrap();
        r.stop().await;
    }
    fn height(&self, name: &str) -> u64 {
        let r = self.nodes.iter().find(|x| x.0 == name).unwrap().1.as_ref().unwrap();
        r.node.as_ref().unwrap().state().height()
    }
    fn client_with(&self, dir: Directory, opts: Options) -> Client {
        Client::new(dir, Options { insecure_lab_proofs: true, fresh: true, ..opts }).unwrap()
    }
    fn client(&self) -> Client {
        self.client_with(self.dir.clone(), Options::default())
    }
    async fn eventually<F: std::future::Future<Output = bool>>(&self, what: &str, f: impl Fn() -> F) {
        for _ in 0..150 {
            if f().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        panic!("timed out waiting for {what}");
    }
    fn zone(&self, apex: &str) -> Zone {
        self.zone_with_quota(apex, 50)
    }
    fn zone_with_quota(&self, apex: &str, quota: u64) -> Zone {
        let file = self.path(&format!("zone-{}.json", PORT.fetch_add(1, Ordering::Relaxed)));
        let mut z = Zone::create(&file, &n(apex)).unwrap();
        let mut r: Registrar = read_json(&self.path("registrar.json")).unwrap();
        z.install(r.issue(&z.request().unwrap(), 365 * DAY, quota).unwrap()).unwrap();
        write_json(&self.path("registrar.json"), &r, true).unwrap();
        z
    }
    fn governance_key(&self) -> SigningKey {
        SigningKey::from_bytes(&hex32(&read_json::<String>(&self.path("governance.json")).unwrap()).unwrap())
    }
}

fn found(r: Resolution) -> Vec<RData> {
    match r.answer {
        Answer::Found { rrsets } => rrsets.last().unwrap().1.values.clone(),
        x => panic!("expected records, got {x:?}"),
    }
}

/// Section 13.3 of the paper, plus aliases and all privacy profiles.
#[tokio::test(flavor = "multi_thread")]
async fn publish_resolve_update_delete() {
    let lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone("empresa.example"));
    let api = n("api.empresa.example");
    z.publish(&c, &api, a(10), 7 * DAY).await.unwrap();
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::a([192, 0, 2, 10])]);
    // Update: serial 2 on the same index.
    z.publish(&c, &api, a(11), 7 * DAY).await.unwrap();
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::a([192, 0, 2, 11])]);
    // NODATA and NXDOMAIN are different answers.
    assert!(matches!(c.resolve(&api, RrType::MX).await.unwrap().answer, Answer::NoData { .. }));
    let absent = c.resolve(&n("nada.empresa.example"), RrType::A).await.unwrap();
    assert!(matches!(absent.answer, Answer::NxDomain { .. }));

    let cname = |t: &str| vec![RRset { rtype: RrType::CNAME, ttl: 60, values: vec![RData::cname(&n(t))] }];
    z.publish(&c, &n("www.empresa.example"), cname("api.empresa.example"), DAY).await.unwrap();
    z.publish(&c, &n("l1.empresa.example"), cname("l2.empresa.example"), DAY).await.unwrap();
    z.publish(&c, &n("l2.empresa.example"), cname("l1.empresa.example"), DAY).await.unwrap();
    use Privacy::*;
    let modes = [Direct, TwoServer, Homomorphic].map(|p| [(false, p), (true, p)]);
    for (oblivious, privacy) in modes.into_iter().flatten() {
        let c = lab.client_with(lab.dir.clone(), Options { oblivious, privacy, ..Options::default() });
        let r = c.resolve(&n("www.empresa.example"), RrType::A).await;
        assert_eq!(
            found(r.unwrap_or_else(|e| panic!("{oblivious} {privacy:?}: {e}"))),
            [RData::a([192, 0, 2, 11])]
        );
        let r = c.resolve(&n("nada.empresa.example"), RrType::A).await.unwrap();
        assert!(matches!(r.answer, Answer::NxDomain { .. }));
    }
    assert!(matches!(c.resolve(&n("l1.empresa.example"), RrType::A).await, Err(Error::CorruptRecord(_))));

    // Tombstone.
    z.publish(&c, &api, vec![], DAY).await.unwrap();
    assert!(matches!(c.resolve(&api, RrType::A).await.unwrap().answer, Answer::NxDomain { .. }));
}

#[tokio::test(flavor = "multi_thread")]
async fn revocation_and_transfer_of_a_zone() {
    let lab = Lab::new().await;
    let (c, mut old) = (lab.client(), lab.zone("empresa.example"));
    let mut other = lab.zone("outra.example");
    let api = n("api.empresa.example");
    old.publish(&c, &api, a(1), DAY).await.unwrap();
    other.publish(&c, &n("outra.example"), a(9), DAY).await.unwrap();

    // While a grant is live, the authority refuses overlapping ones.
    let mut r: Registrar = read_json(&lab.path("registrar.json")).unwrap();
    let thief = Zone::create(&lab.path("t.json"), &n("api.empresa.example")).unwrap();
    assert!(r.issue(&thief.request().unwrap(), DAY, 1).is_err());

    let (g, sig) = r.issued[0].file.parse().unwrap();
    let key = r.key().unwrap();
    let pk = key.verifying_key().to_bytes();
    c.revoke(&key, pk, &g, sig).await.unwrap();
    r.issued[0].revoked = true;
    write_json(&lab.path("registrar.json"), &r, true).unwrap();
    // Revoked is neither an answer nor NXDOMAIN; other zones are unaffected.
    assert_eq!(c.resolve(&api, RrType::A).await.unwrap_err(), Error::Revoked);
    found(c.resolve(&n("outra.example"), RrType::A).await.unwrap());
    let e = old.publish(&c, &api, a(2), DAY).await.unwrap_err();
    assert_eq!(e.downcast::<Error>().unwrap(), Error::Revoked);

    // The new holder takes over the same index, continuing its versions.
    let mut new = lab.zone("empresa.example");
    new.publish(&c, &api, a(3), DAY).await.unwrap();
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::a([192, 0, 2, 3])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn hostile_submissions_are_rejected() {
    let lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone_with_quota("empresa.example", 2));
    let name = n("empresa.example");
    z.publish(&c, &name, a(1), DAY).await.unwrap();
    let net = Caller::new().unwrap();
    let state = || {
        lab.nodes
            .iter()
            .find(|x| x.0 == "validator-0")
            .unwrap()
            .1
            .as_ref()
            .unwrap()
            .node
            .clone()
            .unwrap()
            .state()
    };
    lab.eventually("commit", || async { state().records.len() == 1 }).await;
    let env = (**state().records.iter().next().unwrap().2).clone();
    // Reads return no proof, but the log keeps it for anyone to check again.
    let log = Request::Delta { from: 1, to: state().height() };
    let r = net.call(&lab.dir.validators[0], &log, Duration::from_secs(20)).await.unwrap();
    let Response::Deltas { deltas } = r else { panic!("{r:?}") };
    let proof = deltas.iter().flat_map(|(_, d)| &d.txs).find_map(|t| match t {
        Tx::Put { envelope, proof } if *envelope == env => Some(proof.clone()),
        _ => None,
    });
    let proof = proof.expect("logged");
    assert_eq!(ordns_core::hash::sha256(&proof.0), env.proof_hash);
    let put = |e: Envelope| {
        let net = &net;
        let (v, proof) = (lab.dir.validators[0].clone(), proof.clone());
        async move {
            net.call(&v, &Request::Put { envelope: e, proof }, Duration::from_secs(20)).await.unwrap_err()
        }
    };
    // Replay of a committed envelope once it is no longer the latest tx:
    // its nullifier is spent. (An identical resubmission is idempotent.)
    let mut e = env.clone();
    e.anchor_height += 1;
    assert_eq!(put(e.clone()).await, Error::QuotaExhausted);
    e.nullifier = [1; 32];
    assert!(matches!(put(e.clone()).await, Error::Conflict(_)));
    // First write to a free index, with a proof made for something else.
    e = env.clone();
    (e.index, e.nullifier) = ([7; 32], [2; 32]);
    assert!(matches!(put(e.clone()).await, Error::InvalidProof(_)));
    e.anchor_height = 1 << 40;
    assert!(matches!(put(e.clone()).await, Error::StaleCheckpoint(_)));
    e = env.clone();
    (e.index, e.nullifier, e.proof_hash) = ([7; 32], [2; 32], [0; 32]);
    assert!(matches!(put(e).await, Error::Malformed(_)));
    e = env.clone();
    e.suite_id = 2;
    assert_eq!(put(e).await, Error::UnsupportedSuite);
    e = env.clone();
    (e.nullifier, e.ciphertext) = ([3; 32], Bytes(vec![0; 77]));
    assert!(matches!(put(e).await, Error::Malformed(_)));
    e = env.clone();
    (e.nullifier, e.quota_epoch) = ([3; 32], env.quota_epoch + 1);
    assert!(matches!(put(e).await, Error::Expired(_)));

    // Local quota accounting.
    z.publish(&c, &name, a(2), DAY).await.unwrap();
    assert!(z.publish(&c, &name, a(3), DAY).await.unwrap_err().to_string().contains("quota"));
    // Without the holder's bookkeeping, the network itself refuses a third
    // operation: unit 0 is spent and unit 2 does not exist.
    z.file.quota_next = 0;
    let e = z.publish(&c, &name, a(3), DAY).await.unwrap_err();
    assert_eq!(e.downcast::<Error>().unwrap(), Error::QuotaExhausted);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_updates_serialize() {
    let lab = Lab::new().await;
    let z = lab.zone("empresa.example");
    let cred = Arc::new(z.credential().unwrap());
    let clients: Vec<_> = (0..4).map(|_| Arc::new(lab.client())).collect();
    let tasks: Vec<_> = clients
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let (c, cred) = (c.clone(), cred.clone());
            tokio::spawn(async move {
                c.publish(&cred, |t| ordns_core::publish::Change {
                    name: n("empresa.example"),
                    rrsets: a(i as u8),
                    expires_at: t + DAY,
                    quota_epoch: t / DAY,
                    quota_index: i as u64,
                    min_class: 0,
                })
                .await
            })
        })
        .collect();
    let mut committed = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => committed += 1,
            // Losing three races in a row is legitimate.
            Err(Error::Conflict(_) | Error::StaleCheckpoint(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }
    assert!(committed >= 1);
    let node =
        lab.nodes.iter().find(|x| x.0 == "validator-1").unwrap().1.as_ref().unwrap().node.clone().unwrap();
    lab.eventually("serial to match commits", || async {
        let s = node.state();
        let e = s.records.iter().next().map(|(_, _, e)| e.serial);
        e == Some(committed)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn availability_thresholds() {
    let mut lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone("empresa.example"));
    let name = n("empresa.example");
    // f = 1 validator and n - t = 3 evaluators down: everything still works.
    lab.stop("validator-2").await;
    for i in [1, 4, 7] {
        lab.stop(&format!("evaluator-{i}")).await;
    }
    z.publish(&c, &name, a(1), DAY).await.unwrap();
    found(lab.client().resolve(&name, RrType::A).await.unwrap());

    // The restarted validator catches up and is needed again for the quorum.
    lab.start("validator-2").await;
    lab.stop("validator-3").await;
    z.publish(&c, &name, a(2), DAY).await.unwrap();
    let h = lab.height("validator-0");
    lab.eventually("validator-2 to catch up", || async { lab.height("validator-2") >= h }).await;

    // Below t evaluators: honest failure, never NXDOMAIN. A client that has
    // the derived material in its cache goes on.
    found(c.resolve(&name, RrType::A).await.unwrap());
    lab.stop("evaluator-2").await;
    assert!(matches!(lab.client().resolve(&name, RrType::A).await, Err(Error::Unavailable(_))));
    found(c.resolve(&name, RrType::A).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn replicas_recover_from_disk_and_from_snapshot() {
    let mut lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone("empresa.example"));
    for i in 0..3 {
        z.publish(&c, &n(&format!("h{i}.empresa.example")), a(i), DAY).await.unwrap();
    }
    // Restart from the database.
    lab.eventually("sync", || async { lab.height("replica-0") >= lab.height("validator-0") }).await;
    let before = lab.height("replica-0");
    lab.stop("replica-0").await;
    lab.start("replica-0").await;
    assert!(lab.height("replica-0") >= before);

    // Verified snapshot into an empty node.
    let v = &lab.dir.validators[0];
    let fresh = ordns_node::node::Node::open(&lab.path("fresh.db"), &lab.dir, None, true, 0).unwrap();
    fresh.bootstrap(std::slice::from_ref(v)).await.unwrap();
    let s = fresh.state();
    assert_eq!(s.records.len(), 3);
    // It then follows ordinary deltas, and survives a reopen.
    let reader = tokio::spawn(fresh.clone().sync_loop(vec![v.clone()]));
    lab.eventually("deltas", || async { fresh.state().height() > s.height() + 1 }).await;
    reader.abort();
    let _ = reader.await;
    let h = fresh.state().height();
    drop(fresh);
    let again = ordns_node::node::Node::open(&lab.path("fresh.db"), &lab.dir, None, true, 0).unwrap();
    assert_eq!(again.state().height(), h);

    // One liar among several sources neither blocks nor corrupts.
    let evil = Liar::spawn(v.clone(), Lie::DropObject).await;
    let mixed = ordns_node::node::Node::open(&lab.path("mixed.db"), &lab.dir, None, true, 0).unwrap();
    mixed.bootstrap(&[evil, v.clone(), lab.dir.replicas[1].clone()]).await.unwrap();
    assert_eq!(mixed.state().records.len(), 3);

    // Adulterated snapshots are refused.
    for mode in [Lie::DropObject, Lie::DropPartitionEntry, Lie::EditSpent] {
        let evil = Liar::spawn(v.clone(), mode).await;
        let victim =
            ordns_node::node::Node::open(&lab.path(&format!("{mode:?}.db")), &lab.dir, None, true, 0)
                .unwrap();
        assert!(victim.bootstrap(&[evil]).await.is_err(), "{mode:?}");
        assert_eq!(victim.state().height(), 0);
    }
}

/// How a malicious replica or evaluator distorts the honest answer.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lie {
    Absence,
    Rollback,
    FlipCiphertext,
    ForgeCheckpoint,
    PirGarbage,
    BadShare,
    DropObject,
    DropPartitionEntry,
    EditSpent,
}

struct Liar {
    upstream: Peer,
    caller: Caller,
    lie: Lie,
    first: Mutex<Option<Response>>,
}

impl Liar {
    async fn spawn(upstream: Peer, lie: Lie) -> Peer {
        let id = Identity::generate().unwrap();
        let s = Liar { upstream, caller: Caller::new().unwrap(), lie, first: Mutex::new(None) };
        let ep = serve(([127, 0, 0, 1], 0).into(), &id, Arc::new(s)).unwrap();
        Peer { addr: ep.local_addr().unwrap(), cert_sha256: id.fingerprint().unwrap() }
    }
}

#[async_trait::async_trait]
impl Service for Liar {
    async fn handle(&self, _: SocketAddr, req: Request) -> Result<Response> {
        let is_get = matches!(req, Request::Get { .. });
        let mut r = self.caller.call(&self.upstream, &req, Duration::from_secs(10)).await?;
        match (self.lie, &mut r) {
            (Lie::Absence, Response::Object { envelope, .. }) => *envelope = None,
            (Lie::FlipCiphertext, Response::Object { envelope: Some(e), .. }) => e.ciphertext.0[3] ^= 1,
            (Lie::ForgeCheckpoint, Response::Object { envelope, path, checkpoint }) => {
                // A consistent empty map, but without the quorum's signature.
                let empty = ordns_core::smt::Smt::<()>::new(&ordns_core::smt::RECORDS);
                *envelope = None;
                *path = empty.prove(&[0; 32]);
                checkpoint.body.record_root = empty.root();
            }
            (Lie::Rollback, _) if is_get => {
                // Forever repeat the first genuine answer.
                return Ok(self.first.lock().unwrap().get_or_insert(r).clone());
            }
            (Lie::PirGarbage, Response::PirAnswer { xor }) => xor.0[10] ^= 1,
            (Lie::PirGarbage, Response::HePirAnswer { columns }) => {
                let n = columns[0].0.len();
                columns[0].0[n / 2] ^= 1;
            }
            (Lie::BadShare, Response::Evaluated { batch }) => {
                batch.elements[0] = curve_point();
            }
            (Lie::DropObject, Response::Partition { objects }) => objects.clear(),
            (Lie::DropPartitionEntry, Response::SnapshotIndex { index }) => {
                // Hide a whole partition, consistently with its digest.
                index.partitions.fill(partition_digest(&vec![]));
            }
            (Lie::EditSpent, Response::SnapshotIndex { index }) => {
                index.spent.pop();
            }
            _ => {}
        }
        Ok(r)
    }
}

fn curve_point() -> [u8; 32] {
    ordns_core::tvoprf::encode_point(&ordns_core::tvoprf::hash_to_group(b"garbage"))
}

/// Table 7: no lie may become an answer; honest nodes still provide one.
#[tokio::test(flavor = "multi_thread")]
async fn lying_nodes_cannot_deceive_a_client() {
    let lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone("empresa.example"));
    let name = n("empresa.example");
    z.publish(&c, &name, a(1), DAY).await.unwrap();
    let honest = lab.dir.validators[0].clone();
    for lie in [Lie::Absence, Lie::Rollback, Lie::FlipCiphertext, Lie::ForgeCheckpoint] {
        let evil = Liar::spawn(honest.clone(), lie).await;
        let mut dir = lab.dir.clone();
        (dir.replicas, dir.validators) = (vec![evil.clone()], vec![]);
        let c = lab.client_with(dir.clone(), Options::default());
        if lie == Lie::Rollback {
            // The first answer is genuine; after an update it is a replay.
            found(c.resolve(&name, RrType::A).await.unwrap());
            z.publish(&lab.client(), &name, a(2), DAY).await.unwrap();
        }
        let r = c.resolve(&name, RrType::A).await;
        assert!(r.is_err(), "{lie:?} produced {r:?}");
        dir.validators = vec![honest.clone()];
        let r = lab.client_with(dir, Options::default()).resolve(&name, RrType::A).await;
        found(r.unwrap_or_else(|e| panic!("{lie:?} with an honest alternative: {e}")));
    }

    // Three lying evaluators of seven are outvoted; four are detected.
    let mut dir = lab.dir.clone();
    for e in &mut dir.evaluators[..3] {
        *e = Liar::spawn(e.clone(), Lie::BadShare).await;
    }
    found(lab.client_with(dir.clone(), Options::default()).resolve(&name, RrType::A).await.unwrap());
    dir.evaluators[3] = Liar::spawn(dir.evaluators[3].clone(), Lie::BadShare).await;
    let r = lab.client_with(dir, Options::default()).resolve(&name, RrType::A).await;
    assert!(matches!(r, Err(Error::Unavailable(_))));

    // One corrupt PIR server spoils the read, detectably.
    let mut dir = lab.dir.clone();
    let evil = Liar::spawn(honest.clone(), Lie::PirGarbage).await;
    dir.replicas = vec![evil.clone(), honest];
    dir.validators.clear();
    let c = lab.client_with(dir.clone(), Options { privacy: Privacy::TwoServer, ..Options::default() });
    assert!(matches!(c.resolve(&name, RrType::A).await, Err(Error::InvalidProof(_))));

    // So does a homomorphic server that computes something else, present
    // names or not. One honest replica suffices, without any other.
    let he = Options { privacy: Privacy::Homomorphic, ..Options::default() };
    let real = lab.dir.replicas[0].clone();
    dir.replicas = vec![Liar::spawn(real.clone(), Lie::PirGarbage).await];
    let c = lab.client_with(dir.clone(), he.clone());
    for who in [name.clone(), n("nada.empresa.example")] {
        assert!(matches!(c.resolve(&who, RrType::A).await, Err(Error::InvalidProof(_))));
    }
    dir.replicas.push(real.clone());
    found(lab.client_with(dir.clone(), he.clone()).resolve(&name, RrType::A).await.unwrap());
    dir.replicas = vec![real];
    found(lab.client_with(dir.clone(), he.clone()).resolve(&name, RrType::A).await.unwrap());
    // Validators do not offer them by default, and nothing less private is
    // tried instead.
    (dir.replicas, dir.validators) = (vec![], lab.dir.validators.clone());
    let r = lab.client_with(dir, he).resolve(&name, RrType::A).await;
    assert!(matches!(r, Err(Error::Unavailable(_))));
}

#[tokio::test(flavor = "multi_thread")]
async fn governance_and_key_generation_rotation() {
    let mut lab = Lab::new().await;
    let (c, mut z) = (lab.client(), lab.zone("empresa.example"));
    let (name, late) = (n("empresa.example"), n("late.empresa.example"));
    z.publish(&c, &name, a(1), DAY).await.unwrap();
    z.publish(&c, &late, a(2), DAY).await.unwrap();

    // New global key: every index changes (section 10.2).
    let (_, m) = c.status().await.unwrap();
    let s = ordns_core::dkg::Session {
        network_id: m.network_id.clone(),
        generation: 2,
        sharing_epoch: 0,
        n: 7,
        t: 4,
    };
    let (set, shares) = ordns_core::dkg::run_local(&s, None).unwrap();
    for k in &shares {
        let file = lab.path(&format!("nodes/evaluator-{}.json", k.index));
        let mut cfg: NodeConfig = read_json(&file).unwrap();
        if let Role::Evaluator { shares, .. } = &mut cfg.role {
            shares.push(ShareFile::new(k));
        }
        write_json(&file, &cfg, true).unwrap();
        lab.stop(&format!("evaluator-{}", k.index)).await;
        lab.start(&format!("evaluator-{}", k.index)).await;
    }
    let mut next = m.clone();
    (next.sequence, next.previous_manifest) = (1, m.digest());
    next.previous_generation = Some(PreviousGeneration {
        evaluators: m.evaluators.clone(),
        readable_until: ordns_node::node::now() + DAY,
    });
    next.evaluators = set;
    // Not without governance.
    let forged = SignedManifest::sign(next.clone(), &[(0, &SigningKey::from_bytes(&[1; 32]))]);
    assert!(c.govern(forged).await.is_err());
    c.govern(SignedManifest::sign(next, &[(0, &lab.governance_key())])).await.unwrap();

    let generation = || async { c.status().await.is_ok_and(|(cp, _)| cp.body.generation == 2) };
    lab.eventually("generation 2", generation).await;
    // Not yet republished: still readable through the previous generation.
    found(c.resolve(&name, RrType::A).await.unwrap());
    z.publish(&c, &name, a(3), DAY).await.unwrap();
    assert_eq!(found(c.resolve(&name, RrType::A).await.unwrap()), [RData::a([192, 0, 2, 3])]);
    assert_eq!(found(c.resolve(&late, RrType::A).await.unwrap()), [RData::a([192, 0, 2, 2])]);
    // A newcomer follows the governance chain from genesis on its own.
    found(lab.client().resolve(&name, RrType::A).await.unwrap());
    let fresh = ordns_node::node::Node::open(&lab.path("g.db"), &lab.dir, None, true, 0).unwrap();
    fresh.bootstrap(&lab.dir.validators).await.unwrap();
    assert_eq!(fresh.state().records.len(), 3);
}

/// Conflicting finalized checkpoints need `f + 1` traitors; here all four
/// validators sign. The client must stop for good and keep the evidence.
#[tokio::test(flavor = "multi_thread")]
async fn equivocation_halts_the_client() {
    let lab = Lab::new().await;
    let state = lab.path("client.cbor");
    let opts = || Options { state_file: Some(state.clone()), ..Options::default() };
    let (cp, m) = lab.client_with(lab.dir.clone(), opts()).status().await.unwrap();
    let last = Trust::from_cbor(&std::fs::read(&state).unwrap()).unwrap().last.unwrap();
    assert_eq!(cp, last);
    let mut body = last.body.clone();
    body.record_root = [9; 32];
    let msg = vote_bytes(&m.network_id, PRECOMMIT, body.height, 0, Some(&body.digest()));
    let signatures = (0..4)
        .map(|i| {
            let cfg: NodeConfig = read_json(&lab.path(&format!("nodes/validator-{i}.json"))).unwrap();
            let Role::Validator { signing_key, .. } = cfg.role else { panic!() };
            let k = SigningKey::from_bytes(&hex32(&signing_key).unwrap());
            (i, ed25519_dalek::Signer::sign(&k, &msg).to_bytes())
        })
        .collect();
    let twin = Checkpoint { body, quorum_certificate: QuorumCertificate { round: 0, signatures } };
    twin.verify(&m).unwrap();

    struct Fixed(Response);
    #[async_trait::async_trait]
    impl Service for Fixed {
        async fn handle(&self, _: SocketAddr, _: Request) -> Result<Response> {
            Ok(self.0.clone())
        }
    }
    let id = Identity::generate().unwrap();
    let manifest = lab.dir.genesis().unwrap();
    let ep = serve(
        ([127, 0, 0, 1], 0).into(),
        &id,
        Arc::new(Fixed(Response::Root { checkpoint: twin, manifest, extends: None })),
    )
    .unwrap();
    let mut dir = lab.dir.clone();
    dir.replicas = vec![Peer { addr: ep.local_addr().unwrap(), cert_sha256: id.fingerprint().unwrap() }];
    dir.validators.clear();
    let e = lab.client_with(dir, opts()).status().await.unwrap_err();
    assert_eq!(e, Error::Equivocation(cp.height()));
    // Permanent, even with an honest directory and a new process.
    let e = lab.client_with(lab.dir.clone(), opts()).status().await.unwrap_err();
    assert_eq!(e, Error::Equivocation(cp.height()));
}

#[tokio::test(flavor = "multi_thread")]
async fn stub_speaks_dns_and_never_downgrades() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::RecordType;
    let mut lab = Lab::new().await;
    let mut z = lab.zone("empresa.example");
    let c = lab.client();
    z.publish(&c, &n("empresa.example"), a(5), DAY).await.unwrap();
    let txt = vec![RRset { rtype: RrType::TXT, ttl: 60, values: vec![RData::txt(&vec![b'x'; 2000])] }];
    z.publish(&c, &n("big.empresa.example"), txt, DAY).await.unwrap();

    // A legacy resolver that records whatever leaks to it.
    let legacy = UdpSocket::bind("127.0.0.1:0").unwrap();
    legacy.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let port = PORT.fetch_add(40, Ordering::Relaxed);
    let listen: SocketAddr = ([127, 0, 0, 1], port).into();
    let stub = Arc::new(Front::new(
        ordns_node::resolver::Resolver::new(Arc::new(lab.client()), None).unwrap(),
        FrontOptions { legacy: Some(legacy.local_addr().unwrap()), ..FrontOptions::default() },
    ));
    assert!(stub.clone().serve(([0, 0, 0, 0], port).into()).await.is_err(), "must refuse non-loopback");
    tokio::spawn(stub.serve(listen));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let query = |name: &str, t: RecordType| {
        let mut m = Message::new(77, MessageType::Query, OpCode::Query);
        m.add_query(Query::query(hickory_proto::rr::Name::from_ascii(name).unwrap(), t));
        m.to_vec().unwrap()
    };
    let ask = |name: &'static str, t: RecordType| {
        let q = query(name, t);
        async move {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.send_to(&q, listen).await.unwrap();
            let mut b = [0; 4096];
            let r = tokio::time::timeout(Duration::from_secs(40), s.recv(&mut b)).await.unwrap().unwrap();
            Message::from_vec(&b[..r]).unwrap()
        }
    };
    let r = ask("Empresa.Example.", RecordType::A).await;
    assert_eq!((r.id, r.response_code, r.answers.len()), (77, ResponseCode::NoError, 1));
    assert_eq!(r.answers[0].data.to_string(), "192.0.2.5");
    let r = ask("empresa.example.", RecordType::AAAA).await;
    assert_eq!((r.response_code, r.answers.len()), (ResponseCode::NoError, 0));
    let r = ask("empresa.example.", RecordType::SRV).await;
    assert_eq!((r.response_code, r.answers.len()), (ResponseCode::NoError, 0));
    assert_eq!(ask("no.empresa.example.", RecordType::A).await.response_code, ResponseCode::NXDomain);

    // Too big for UDP: truncated there, complete over TCP.
    assert!(ask("big.empresa.example.", RecordType::TXT).await.truncation);
    let big = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut m = Message::query();
        let q = hickory_proto::rr::Name::from_ascii("big.empresa.example.").unwrap();
        m.add_query(Query::query(q, RecordType::TXT));
        let (q, mut s) = (m.to_vec().unwrap(), std::net::TcpStream::connect(listen).unwrap());
        s.write_all(&(q.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&q).unwrap();
        let mut len = [0; 2];
        s.read_exact(&mut len).unwrap();
        let mut b = vec![0; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut b).unwrap();
        Message::from_vec(&b).unwrap()
    });
    assert_eq!(big.await.unwrap().answers.len(), 1);

    // With the evaluators gone, a migrated name fails and nothing leaks.
    for i in 1..=4 {
        lab.stop(&format!("evaluator-{i}")).await;
    }
    assert_eq!(ask("other.empresa.example.", RecordType::A).await.response_code, ResponseCode::ServFail);
    let mut b = [0; 512];
    assert!(legacy.recv_from(&mut b).is_err(), "query for a migrated name reached legacy DNS");
    // Names outside the migrated scopes are forwarded.
    let q = query("legacy.test.", RecordType::A);
    UdpSocket::bind("127.0.0.1:0").unwrap().send_to(&q, listen).unwrap();
    legacy.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let len = tokio::task::block_in_place(|| legacy.recv_from(&mut b)).unwrap().0;
    assert_eq!(&b[..len], &q[..]);
}

/// A network founded the way independent operators would: nobody ever sees
/// another's secrets. Then everything that can rotate, rotates.
#[tokio::test(flavor = "multi_thread")]
async fn founding_and_rotating_an_independent_network() {
    use ordns_node::ceremony::{self, Seat};
    use ordns_node::setup::*;
    let tmp = tempfile::tempdir().unwrap();
    let base = PORT.fetch_add(80, Ordering::Relaxed);
    let port = std::cell::Cell::new(base);
    let addr = || -> SocketAddr {
        port.set(port.get() + 1);
        ([127, 0, 0, 1], port.get()).into()
    };
    let path = |f: &str| tmp.path().join(f);
    let dirfile = path("directory.json");
    let create = |role: &str, i: usize, gw: Option<Peer>| {
        let (a, file) = (addr(), path(&format!("{role}-{i}.json")));
        let n = create_node(role, &file, a, a, &dirfile, gw).unwrap();
        NodeConfig::update(&file, |c| {
            c.insecure_lab_proofs = true;
            if let Role::Evaluator { tokens_required, .. } = &mut c.role {
                *tokens_required = true;
            }
            Ok(true)
        })
        .unwrap();
        n
    };
    let mut nodes: Vec<PublicNode> = (0..4).map(|i| create("evaluator", i, None)).collect();
    nodes.extend((0..4).map(|i| create("validator", i, None)));
    nodes.push(create("replica", 0, None));
    let gateway = create("gateway", 0, None);
    nodes.push(create("relay", 0, Some(gateway.peer.clone())));
    nodes.push(gateway);

    // Key ceremony over the network.
    let seats: Vec<Seat> = (0..4).map(|_| Seat::generate(addr()).unwrap()).collect();
    let mut plan = ceremony::Plan {
        network_id: "indep".into(),
        generation: 1,
        sharing_epoch: 0,
        threshold: 3,
        participants: seats.iter().map(|s| s.participant(s.listen).unwrap()).collect(),
        base: None,
    };
    let run = |plan: ceremony::Plan, prev: Vec<Option<ordns_core::tvoprf::KeyShare>>| {
        let seats = seats.clone();
        async move {
            let runs = seats
                .iter()
                .zip(&prev)
                .map(|(s, p)| ceremony::run(&plan, s, p.as_ref(), Duration::from_secs(30)));
            futures_util::future::try_join_all(runs).await.unwrap()
        }
    };
    let out = run(plan.clone(), vec![None; 4]).await;
    out.iter()
        .enumerate()
        .for_each(|(i, o)| install_share(&path(&format!("evaluator-{i}.json")), o).unwrap());

    let gov: Vec<SigningKey> = (1..=3).map(|b| SigningKey::from_bytes(&[b; 32])).collect();
    let ar = SigningKey::from_bytes(&[9; 32]);
    let dir = found(Founding {
        network_id: "indep".into(),
        evaluators: out[0].set.clone(),
        nodes: nodes.clone(),
        issuers: vec![(ar.verifying_key().to_bytes(), n("example"))],
        governance_keys: gov.iter().map(|k| k.verifying_key().to_bytes()).collect(),
        governance_threshold: 2,
        migrated_scopes: vec![n("example")],
        tokens_required: true,
        lab_proofs: true,
        params: Params { checkpoint_interval: 1, ..Params::default() },
    })
    .unwrap();
    write_json(&dirfile, &dir, false).unwrap();
    let start = |f: String| {
        let p = path(&f);
        async move { devnet::start(&NodeConfig::load(&p).unwrap()).await.unwrap() }
    };
    let mut running = std::collections::HashMap::new();
    for f in [
        "evaluator-0",
        "evaluator-1",
        "evaluator-2",
        "evaluator-3",
        "validator-0",
        "validator-1",
        "validator-2",
        "validator-3",
        "replica-0",
        "gateway-0",
        "relay-0",
    ] {
        running.insert(f, start(format!("{f}.json")).await);
    }
    let client = |o: Options| {
        Client::new(dir.clone(), Options { insecure_lab_proofs: true, fresh: true, ..o }).unwrap()
    };
    let c = client(Options::default());
    let ready = || async { c.status().await.is_ok() };
    let wait = |what: &'static str| move |ok: bool| assert!(ok, "timed out: {what}");
    macro_rules! eventually {
        ($what:literal, $f:expr) => {{
            let mut ok = false;
            for _ in 0..150 {
                if $f.await {
                    ok = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            wait($what)(ok)
        }};
    }
    eventually!("first checkpoint", ready());

    // Publish through relay, batching gateway and blind tokens.
    let mut registrar =
        Registrar { network_id: "indep".into(), signing_key: hex::encode(ar.to_bytes()), issued: vec![] };
    let mut z = Zone::create(&path("z.json"), &n("empresa.example")).unwrap();
    z.install(registrar.issue(&z.request().unwrap(), 30 * DAY, 20).unwrap()).unwrap();
    let private =
        client(Options { oblivious: true, max_delay: Duration::from_millis(300), ..Options::default() });
    let name = n("empresa.example");
    z.publish(&private, &name, a(1), DAY).await.unwrap();
    found_a(&private, &name, 1).await;
    private.cover(true).await.unwrap();
    // Without a token the evaluators refuse.
    let mut tokenless = dir.clone();
    tokenless.token_keys.clear();
    let t = Client::new(tokenless, Options { insecure_lab_proofs: true, ..Options::default() }).unwrap();
    assert!(matches!(t.resolve(&name, RrType::A).await, Err(Error::Unavailable(_))));

    // Proactive resharing: same key, same index, old shares erased.
    let shares_of = |i: usize| {
        let c = NodeConfig::load(&path(&format!("evaluator-{i}.json"))).unwrap();
        let Role::Evaluator { shares, .. } = c.role else { unreachable!() };
        shares
    };
    (plan.sharing_epoch, plan.base) = (1, Some(hex::encode(out[0].set.to_cbor())));
    let prev = (0..4).map(|i| Some(shares_of(i)[0].share().unwrap())).collect();
    let fresh = run(plan, prev).await;
    fresh
        .iter()
        .enumerate()
        .for_each(|(i, o)| install_share(&path(&format!("evaluator-{i}.json")), o).unwrap());
    // Holding both, evaluators keep serving under the old configuration.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(shares_of(0).len(), 2);
    found_a(&client(Options::default()), &name, 1).await;

    let (_, m) = c.status().await.unwrap();
    let mut next = m.clone();
    (next.sequence, next.previous_manifest, next.evaluators) = (1, m.digest(), fresh[0].set.clone());
    assert!(describe(&m, &next).iter().any(|l| l.contains("evaluators")));
    // Two of three governance keys must agree.
    let mut p = Proposal::new(&next);
    p.sign(&m, &gov[2]).unwrap();
    assert!(c.govern(p.signed().unwrap()).await.is_err());
    p.sign(&m, &gov[0]).unwrap();
    assert!(p.sign(&m, &ar).is_err());
    c.govern(p.signed().unwrap()).await.unwrap();
    eventually!("old shares to be erased", async {
        (0..4).all(|i| shares_of(i).iter().all(|s| s.sharing_epoch == 1))
    });
    found_a(&client(Options::default()), &name, 1).await;

    // Hand validator 3's place to a newcomer that nobody's directory lists.
    let joiner = create("validator", 4, None);
    running.insert("validator-4", start("validator-4.json".into()).await);
    let node = running["validator-4"].node.clone().unwrap();
    eventually!("the newcomer to sync", async { node.state().height() > 1 });
    let known = running["replica-0"].node.clone().unwrap();
    eventually!("the newcomer to be discovered", async { known.peers().contains(&joiner.peer) });
    // Holding the node would keep its database open across the restart.
    drop(node);
    let (_, m) = c.status().await.unwrap();
    let mut next = m.clone();
    (next.sequence, next.previous_manifest) = (2, m.digest());
    next.validators[3] = hex32(joiner.key.as_ref().unwrap()).unwrap();
    // Operators first learn the new address.
    let mut newdir = dir.clone();
    newdir.validators[3] = joiner.peer.clone();
    write_json(&dirfile, &newdir, false).unwrap();
    let mut p = Proposal::new(&next);
    gov[..2].iter().for_each(|k| p.sign(&m, k).unwrap());
    c.govern(p.signed().unwrap()).await.unwrap();
    for (name, file) in [
        ("validator-0", "validator-0.json"),
        ("validator-1", "validator-1.json"),
        ("validator-2", "validator-2.json"),
        ("validator-4", "validator-4.json"),
    ] {
        running.remove(name).unwrap().stop().await;
        let mut r = None;
        for i in 0..50 {
            match devnet::start(&NodeConfig::load(&path(file)).unwrap()).await {
                Ok(x) => {
                    r = Some(x);
                    break;
                }
                Err(e) if i == 49 => panic!("restarting {name}: {e:#}"),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
        running.insert(name, r.expect("started"));
    }
    // The new committee decides without the old member and one more: its
    // quorum is 3 of 4, so the newcomer's vote is indispensable.
    running.remove("validator-3").unwrap().stop().await;
    running.remove("validator-0").unwrap().stop().await;
    let c = Client::new(newdir, Options { insecure_lab_proofs: true, fresh: true, ..Options::default() })
        .unwrap();
    eventually!("progress under the new committee", async {
        c.status().await.is_ok_and(|(cp, m)| m.sequence == 2 && cp.body.configuration_id == m.digest())
    });
    z.publish(&c, &name, a(2), DAY).await.unwrap();
    found_a(&c, &name, 2).await;
}

async fn found_a(c: &Client, name: &Name, last: u8) {
    assert_eq!(found(c.resolve(name, RrType::A).await.unwrap()), [RData::a([192, 0, 2, last])]);
}

#[tokio::test(flavor = "multi_thread")]
async fn encrypted_cache_and_warm_answers() {
    let mut lab = Lab::new().await;
    let mut z = lab.zone("empresa.example");
    let name = n("empresa.example");
    z.publish(&lab.client(), &name, a(1), DAY).await.unwrap();
    let cache = Cache { file: lab.path("c.cache"), key: lab.path("c.key") };
    let open = |fresh| {
        let opts = Options {
            insecure_lab_proofs: true,
            oblivious: true,
            fresh,
            cache: Some(cache.clone()),
            ..Options::default()
        };
        Client::new(lab.dir.clone(), opts).unwrap()
    };
    let c = open(false);
    found_a(&c, &name, 1).await;
    let raw = std::fs::read(&cache.file).unwrap();
    assert!(!raw.windows(7).any(|w| w == b"empresa"), "names must not appear in the clear");

    // Warm: no network at all, within the freshness window.
    let everyone: Vec<String> = lab.nodes.iter().map(|x| x.0.clone()).collect();
    let evaluators: Vec<_> = everyone.iter().filter(|x| x.starts_with("eval")).cloned().collect();
    let next = open(true);
    for e in &evaluators {
        lab.stop(e).await;
    }
    // A new process has the material on disk, so evaluators are not needed.
    found_a(&next, &name, 1).await;
    for e in everyone.iter().filter(|x| !x.starts_with("eval")) {
        lab.stop(e).await;
    }
    found_a(&c, &name, 1).await;
    // With the whole network down, giving up must not take forever.
    let t = std::time::Instant::now();
    assert!(next.resolve(&name, RrType::A).await.is_err());
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());

    // A damaged or foreign cache is discarded, not trusted.
    std::fs::write(&cache.file, b"garbage").unwrap();
    let opts = Options { insecure_lab_proofs: true, cache: Some(cache.clone()), ..Options::default() };
    assert!(Client::new(lab.dir.clone(), opts).is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn renewal_and_recovery_of_a_credential() {
    let lab = Lab::new().await;
    let c = lab.client();
    let (name, apex) = (n("api.empresa.example"), n("empresa.example"));
    let rec = RecoveryFile::generate(&apex);
    let mut z = Zone::create_recoverable(&lab.path("a.json"), &apex, Some(&rec)).unwrap();
    let mut r: Registrar = read_json(&lab.path("registrar.json")).unwrap();
    z.install(r.issue(&z.request().unwrap(), 30 * DAY, 2).unwrap()).unwrap();
    z.publish(&c, &name, a(1), DAY).await.unwrap();
    // Renewal overlaps the live grant but does not reset the day's budget.
    z.install(r.issue(&z.request().unwrap(), 60 * DAY, 2).unwrap()).unwrap();
    z.publish(&c, &name, a(2), DAY).await.unwrap();
    z.file.quota_next = 0;
    let e = z.publish(&c, &name, a(3), DAY).await.unwrap_err();
    assert_eq!(e.downcast::<Error>().unwrap(), Error::QuotaExhausted);

    // The zone file is stolen. A thief without the recovery key gets nowhere.
    let thief = Zone::create(&lab.path("t.json"), &apex).unwrap();
    assert!(r.issue(&thief.request().unwrap(), DAY, 1).is_err());
    assert!(r.verify_recovery(&RecoveryFile::generate(&apex).request(&thief).unwrap()).is_err());
    let mut new = Zone::create_recoverable(&lab.path("b.json"), &apex, Some(&rec)).unwrap();
    let req = rec.request(&new).unwrap();
    let old = r.verify_recovery(&req).unwrap();
    assert_eq!(old.len(), 2);
    let key = r.key().unwrap();
    for i in old {
        let (g, sig) = r.issued[i].file.parse().unwrap();
        c.revoke(&key, key.verifying_key().to_bytes(), &g, sig).await.unwrap();
        r.issued[i].revoked = true;
    }
    new.install(r.issue(&req, 30 * DAY, 10).unwrap()).unwrap();
    assert_eq!(c.resolve(&name, RrType::A).await.unwrap_err(), Error::Revoked);
    new.publish(&c, &name, a(4), DAY).await.unwrap();
    found_a(&c, &name, 4).await;
}

/// The bridge in front of existing resolvers: answers come from its own
/// replica and stay cached for as long as they are true, not longer.
#[tokio::test(flavor = "multi_thread")]
async fn bridge_caches_exactly_while_true() {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{DNSClass, RecordType};
    use ordns_node::bridge::Bridge;
    let mut lab = Lab::with(|p| p.params.freshness = 6).await;
    let (c, mut z) = (lab.client(), lab.zone_with_quota("empresa.example", 70));
    let host = |i: usize| n(&format!("h{i}.empresa.example"));

    // Many at once, but never more than the quota allows, nor a part of it.
    let too_many = (0..71).map(|i| (host(i), a(1))).collect();
    assert!(z.publish_many(&c, too_many, DAY, 8).await.unwrap_err().to_string().contains("quota"));
    let names: Vec<_> = (0..60).map(|i| (host(i), a(i as u8))).collect();
    assert_eq!(z.publish_many(&c, names, DAY, 8).await.unwrap().len(), 60);
    assert_eq!((z.inventory().unwrap().len(), z.file.quota_next), (60, 60));
    assert!(z.expiry(&host(3)) > 0);

    let opts = Options { insecure_lab_proofs: true, ..Options::default() };
    let bridge =
        Bridge::open(lab.dir.clone(), &lab.path("bridge.db"), opts, FrontOptions::default()).unwrap();
    let listen: SocketAddr = ([127, 0, 0, 1], PORT.fetch_add(40, Ordering::Relaxed)).into();
    let front = bridge.front.clone();
    let node = bridge.node.clone();
    let serving = tokio::spawn(async move { bridge.serve(listen).await });
    lab.eventually("replica", || async { node.fresh().is_ok_and(|s| s.records.len() == 60) }).await;

    let ask = |name: Name, class: DNSClass, t: RecordType| async move {
        let mut q = Query::query(hickory_proto::rr::Name::from_ascii(format!("{name}.")).unwrap(), t);
        q.set_query_class(class);
        let mut m = Message::new(7, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        m.add_query(q);
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&m.to_vec().unwrap(), listen).await.unwrap();
        let mut b = [0; 4096];
        let r = tokio::time::timeout(Duration::from_secs(20), s.recv(&mut b)).await.unwrap().unwrap();
        Message::from_vec(&b[..r]).unwrap()
    };
    let addr = |name: Name| async move {
        let r = ask(name, DNSClass::IN, RecordType::A).await;
        match r.response_code {
            ResponseCode::NoError => r.answers[0].data.to_string(),
            e => e.to_string(),
        }
    };
    // Names nobody asked before travel to the evaluators together; each must
    // still get its own answer.
    for round in 0..2 {
        let all = futures_util::future::join_all((0..80).map(|i| addr(host(i)))).await;
        for (i, got) in all.iter().enumerate() {
            let want = if i < 60 { format!("192.0.2.{i}") } else { ResponseCode::NXDomain.to_string() };
            assert_eq!(*got, want, "h{i} in round {round}");
        }
    }
    let stats = front.stats();
    assert!(stats.starts_with("hits=80 misses=80 failures=0"), "{stats}");
    let r = ask(host(70), DNSClass::IN, RecordType::A).await;
    assert_eq!(r.authorities.len(), 1, "no SOA, so nobody may cache the absence");
    let r = ask(n("scopes.ordns"), DNSClass::CH, RecordType::TXT).await;
    assert_eq!(r.answers[0].data.to_string(), "example.");

    // TTLs are 300 s, but what changed is forgotten at once.
    z.publish(&c, &host(1), a(201), DAY).await.unwrap();
    z.publish(&c, &host(2), vec![], DAY).await.unwrap();
    z.publish(&c, &host(70), a(202), DAY).await.unwrap();
    lab.eventually("update", || async { addr(host(1)).await == "192.0.2.201" }).await;
    lab.eventually("deletion", || async { addr(host(2)).await == ResponseCode::NXDomain.to_string() }).await;
    lab.eventually("creation", || async { addr(host(70)).await == "192.0.2.202" }).await;
    assert_eq!(addr(host(3)).await, "192.0.2.3");

    let mut r: Registrar = read_json(&lab.path("registrar.json")).unwrap();
    let ((g, sig), key) = (r.issued.remove(0).file.parse().unwrap(), r.key().unwrap());
    c.revoke(&key, key.verifying_key().to_bytes(), &g, sig).await.unwrap();
    let failure = ResponseCode::ServFail.to_string();
    lab.eventually("revocation", || async { addr(host(3)).await == failure }).await;

    // Cut off from the network, it stops answering, even from the cache.
    assert_eq!(addr(n("nada.example")).await, ResponseCode::NXDomain.to_string());
    for v in ["validator-0", "validator-1"] {
        lab.stop(v).await;
    }
    lab.eventually("staleness", || async { addr(n("nada.example")).await == failure }).await;
    serving.abort();
}
