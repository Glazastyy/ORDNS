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
use ordns_node::zone::*;
use std::net::{SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static PORT: AtomicU16 = AtomicU16::new(21_000);

struct Lab {
    tmp: tempfile::TempDir,
    nodes: Vec<(String, Option<Running>)>,
    dir: Directory,
}

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}
fn a(last: u8) -> Vec<RRset> {
    vec![RRset { rtype: RrType::A, ttl: 300, values: vec![RData::A([192, 0, 2, last])] }]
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
        let cfg: NodeConfig = read_json(&self.path(&format!("nodes/{name}.json"))).unwrap();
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
        Client::new(dir, Options { insecure_lab_proofs: true, ..opts }).unwrap()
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
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::A([192, 0, 2, 10])]);
    // Update: serial 2 on the same index.
    z.publish(&c, &api, a(11), 7 * DAY).await.unwrap();
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::A([192, 0, 2, 11])]);
    // NODATA and NXDOMAIN are different answers.
    assert!(matches!(c.resolve(&api, RrType::Mx).await.unwrap().answer, Answer::NoData { .. }));
    let absent = c.resolve(&n("nada.empresa.example"), RrType::A).await.unwrap();
    assert!(matches!(absent.answer, Answer::NxDomain { .. }));

    let cname = |t: &str| vec![RRset { rtype: RrType::Cname, ttl: 60, values: vec![RData::Cname(n(t))] }];
    z.publish(&c, &n("www.empresa.example"), cname("api.empresa.example"), DAY).await.unwrap();
    z.publish(&c, &n("l1.empresa.example"), cname("l2.empresa.example"), DAY).await.unwrap();
    z.publish(&c, &n("l2.empresa.example"), cname("l1.empresa.example"), DAY).await.unwrap();
    for (oblivious, private) in [(false, false), (true, false), (false, true), (true, true)] {
        let c = lab.client_with(lab.dir.clone(), Options { oblivious, private, ..Options::default() });
        let r = c.resolve(&n("www.empresa.example"), RrType::A).await;
        assert_eq!(
            found(r.unwrap_or_else(|e| panic!("{oblivious} {private}: {e}"))),
            [RData::A([192, 0, 2, 11])]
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
    assert_eq!(found(c.resolve(&api, RrType::A).await.unwrap()), [RData::A([192, 0, 2, 3])]);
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
    let put = |e: Envelope| {
        let net = &net;
        let v = lab.dir.validators[0].clone();
        async move { net.call(&v, &Request::Put { envelope: e }, Duration::from_secs(20)).await.unwrap_err() }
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
    let fresh = ordns_node::node::Node::open(&lab.path("fresh.db"), &lab.dir, None, true).unwrap();
    fresh.bootstrap(v).await.unwrap();
    let s = fresh.state();
    assert_eq!(s.records.len(), 3);
    // It then follows ordinary deltas, and survives a reopen.
    let reader = tokio::spawn(fresh.clone().sync_loop(vec![v.clone()]));
    lab.eventually("deltas", || async { fresh.state().height() > s.height() + 1 }).await;
    reader.abort();
    let _ = reader.await;
    let h = fresh.state().height();
    drop(fresh);
    let again = ordns_node::node::Node::open(&lab.path("fresh.db"), &lab.dir, None, true).unwrap();
    assert_eq!(again.state().height(), h);

    // Adulterated snapshots are refused.
    for mode in [Lie::DropObject, Lie::DropPartitionEntry, Lie::EditSpent] {
        let evil = Liar::spawn(v.clone(), mode).await;
        let victim =
            ordns_node::node::Node::open(&lab.path(&format!("{mode:?}.db")), &lab.dir, None, true).unwrap();
        assert!(victim.bootstrap(&evil).await.is_err(), "{mode:?}");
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
            (Lie::BadShare, Response::Evaluated { partial }) => {
                partial.element = curve_point();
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
    for i in 0..3 {
        dir.evaluators[i] = Liar::spawn(dir.evaluators[i].clone(), Lie::BadShare).await;
    }
    found(lab.client_with(dir.clone(), Options::default()).resolve(&name, RrType::A).await.unwrap());
    dir.evaluators[3] = Liar::spawn(dir.evaluators[3].clone(), Lie::BadShare).await;
    let r = lab.client_with(dir, Options::default()).resolve(&name, RrType::A).await;
    assert!(matches!(r, Err(Error::Unavailable(_))));

    // One corrupt PIR server spoils the read, detectably.
    let mut dir = lab.dir.clone();
    dir.replicas = vec![Liar::spawn(honest.clone(), Lie::PirGarbage).await, honest];
    dir.validators.clear();
    let c = lab.client_with(dir, Options { private: true, ..Options::default() });
    assert!(matches!(c.resolve(&name, RrType::A).await, Err(Error::InvalidProof(_))));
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
    assert_eq!(found(c.resolve(&name, RrType::A).await.unwrap()), [RData::A([192, 0, 2, 3])]);
    assert_eq!(found(c.resolve(&late, RrType::A).await.unwrap()), [RData::A([192, 0, 2, 2])]);
    // A newcomer follows the governance chain from genesis on its own.
    found(lab.client().resolve(&name, RrType::A).await.unwrap());
    let fresh = ordns_node::node::Node::open(&lab.path("g.db"), &lab.dir, None, true).unwrap();
    fresh.bootstrap(&lab.dir.validators[0]).await.unwrap();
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
        Arc::new(Fixed(Response::Root { checkpoint: twin, manifest })),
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
    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::RecordType;
    let mut lab = Lab::new().await;
    let mut z = lab.zone("empresa.example");
    let c = lab.client();
    z.publish(&c, &n("empresa.example"), a(5), DAY).await.unwrap();
    let txt = vec![RRset { rtype: RrType::Txt, ttl: 60, values: vec![RData::Txt(vec![b'x'; 2000])] }];
    z.publish(&c, &n("big.empresa.example"), txt, DAY).await.unwrap();

    // A legacy resolver that records whatever leaks to it.
    let legacy = UdpSocket::bind("127.0.0.1:0").unwrap();
    legacy.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
    let port = PORT.fetch_add(40, Ordering::Relaxed);
    let listen: SocketAddr = ([127, 0, 0, 1], port).into();
    let stub =
        Arc::new(ordns_node::stub::Stub { client: lab.client(), legacy: Some(legacy.local_addr().unwrap()) });
    assert!(stub.clone().serve(([0, 0, 0, 0], port).into()).await.is_err(), "must refuse non-loopback");
    tokio::spawn(stub.serve(listen));
    tokio::time::sleep(Duration::from_millis(300)).await;

    let query = |name: &str, t: RecordType| {
        let mut m = Message::new();
        m.set_id(77).add_query(Query::query(hickory_proto::rr::Name::from_ascii(name).unwrap(), t));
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
    assert_eq!((r.id(), r.response_code(), r.answers().len()), (77, ResponseCode::NoError, 1));
    assert_eq!(r.answers()[0].data().to_string(), "192.0.2.5");
    let r = ask("empresa.example.", RecordType::AAAA).await;
    assert_eq!((r.response_code(), r.answers().len()), (ResponseCode::NoError, 0));
    let r = ask("empresa.example.", RecordType::SRV).await;
    assert_eq!((r.response_code(), r.answers().len()), (ResponseCode::NoError, 0));
    assert_eq!(ask("no.empresa.example.", RecordType::A).await.response_code(), ResponseCode::NXDomain);

    // Too big for UDP: truncated there, complete over TCP.
    assert!(ask("big.empresa.example.", RecordType::TXT).await.truncated());
    let big = tokio::task::spawn_blocking(move || {
        use std::io::{Read, Write};
        let mut m = Message::new();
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
    assert_eq!(big.await.unwrap().answers().len(), 1);

    // With the evaluators gone, a migrated name fails and nothing leaks.
    for i in 1..=4 {
        lab.stop(&format!("evaluator-{i}")).await;
    }
    assert_eq!(ask("other.empresa.example.", RecordType::A).await.response_code(), ResponseCode::ServFail);
    let mut b = [0; 512];
    assert!(legacy.recv_from(&mut b).is_err(), "query for a migrated name reached legacy DNS");
    // Names outside the migrated scopes are forwarded.
    let q = query("legacy.test.", RecordType::A);
    UdpSocket::bind("127.0.0.1:0").unwrap().send_to(&q, listen).unwrap();
    legacy.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let len = tokio::task::block_in_place(|| legacy.recv_from(&mut b)).unwrap().0;
    assert_eq!(&b[..len], &q[..]);
}
