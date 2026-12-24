//! Replica and validator: local state, request handling, synchronization and
//! the consensus driver.

use crate::client::shuffled;
use crate::config::Directory;
use crate::consensus::{Action, App, Block, Core, Msg, Step, Wal};
use crate::msg::*;
use crate::net::{Caller, Peer, Service};
use crate::roles::{source, RateLimiter};
use crate::state::{restore, State, Verifier};
use crate::store::Store;
use anyhow::{bail, Context};
use ed25519_dalek::SigningKey;
use futures_util::stream::{StreamExt, TryStreamExt};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::Hash;
use ordns_core::log::Log;
use ordns_core::manifest::*;
use ordns_core::{Error, Result};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, Notify, Semaphore};
use tokio::task::block_in_place;
use tracing::{debug, info, warn};

/// Recent states kept in memory for snapshots, PIR and receipts.
const HISTORY: usize = 64;
const MEMPOOL_TXS: usize = 256;
const CALL: Duration = Duration::from_secs(10);
/// Nodes each height is pushed to.
const FANOUT: usize = 4;
const MAX_PEERS: usize = 256;
/// Larger deltas are announced without content.
const PUSH_LIMIT: usize = 1 << 20;
/// Replicas farther behind than this start from a snapshot instead.
const SNAPSHOT_GAP: u64 = 256;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs()
}

struct Inner {
    state: State,
    log: Log,
    manifests: Vec<SignedManifest>,
    history: VecDeque<State>,
    /// Recently committed transactions and their heights.
    committed: HashMap<Hash, u64>,
}

pub struct Node {
    store: Store,
    verifier: Verifier,
    inner: RwLock<Inner>,
    /// Serializes transitions; `inner` is locked only to swap results in.
    transition: Mutex<()>,
    mempool: Mutex<BTreeMap<u64, (Hash, Tx)>>,
    height: watch::Sender<u64>,
    /// Counts changes to anything answers rest on, see [`Node::pulse`].
    version: AtomicU64,
    fresh_until: AtomicU64,
    caller: Caller,
    /// Limits concurrent linear-cost requests (PIR and snapshots).
    heavy: Semaphore,
    table: Mutex<PeerTable>,
    /// Woken when a peer announces something we cannot apply directly.
    behind: Notify,
    announcements: RateLimiter,
    /// Peers being dialled back before admission to the table.
    introductions: Arc<Semaphore>,
    /// Databases derived from the state for private reads.
    private: Arc<crate::pir::Server>,
    pub validator: Option<Validator>,
}

/// Known nodes. Membership carries no trust, only a dialling target.
#[derive(Default)]
struct PeerTable {
    /// From the directory: never forgotten.
    seeds: Vec<Peer>,
    /// Learned from others, with consecutive failures.
    learned: HashMap<Peer, u32>,
    /// Sources that sent invalid data, and until when they are ignored.
    banned: HashMap<SocketAddr, Instant>,
}

impl PeerTable {
    fn all(&self) -> Vec<Peer> {
        self.seeds.iter().chain(self.learned.keys()).cloned().collect()
    }
    fn knows(&self, p: &Peer) -> bool {
        self.seeds.contains(p) || self.learned.contains_key(p)
    }
}

pub struct Validator {
    key: SigningKey,
    peers: Vec<Peer>,
    events: mpsc::Sender<Msg>,
    receiver: Mutex<Option<mpsc::Receiver<Msg>>>,
    /// Limits the backlog towards each (possibly dead) peer.
    outbox: Vec<Arc<Semaphore>>,
}

fn fresh_until(s: &State) -> u64 {
    if s.height() == 0 {
        0
    } else {
        s.tip.body.commit_time + s.manifest.params.freshness
    }
}

impl Node {
    pub fn open(
        db: &Path,
        dir: &Directory,
        key: Option<SigningKey>,
        insecure: bool,
        // Octets that homomorphic reads may use; zero turns them off.
        memory: usize,
    ) -> anyhow::Result<Arc<Self>> {
        let genesis = dir.genesis()?;
        let verifier = Verifier::new(insecure);
        let store = Store::open(db)?;
        let (state, log, manifests) = match store.load(&genesis.manifest)? {
            Some(x) => x,
            None => {
                let s = State::genesis(genesis.manifest.clone())?;
                let x = (s, Log::default(), vec![genesis]);
                store.install(&x.0, &x.1, &x.2)?;
                x
            }
        };
        verifier.supports(&state.manifest)?;
        let validator = key.map(|key| {
            let (events, rx) = mpsc::channel(1024);
            let peers = dir.validators.clone();
            let outbox = peers.iter().map(|_| Arc::new(Semaphore::new(8))).collect();
            Validator { key, peers, events, receiver: Mutex::new(Some(rx)), outbox }
        });
        Ok(Arc::new(Node {
            store,
            verifier,
            height: watch::channel(state.height()).0,
            version: AtomicU64::new(1),
            fresh_until: AtomicU64::new(fresh_until(&state)),
            inner: RwLock::new(Inner {
                history: VecDeque::from([state.clone()]),
                state,
                log,
                manifests,
                committed: HashMap::new(),
            }),
            transition: Mutex::new(()),
            mempool: Mutex::default(),
            caller: Caller::new()?,
            heavy: Semaphore::new(2),
            table: Mutex::default(),
            behind: Notify::new(),
            announcements: RateLimiter::new(10.0),
            introductions: Arc::new(Semaphore::new(4)),
            private: Arc::new(crate::pir::Server::new(memory)),
            validator,
        }))
    }

    pub fn state(&self) -> State {
        self.inner.read().unwrap().state.clone()
    }

    /// Cheap summary for caches: a number that changes whenever records,
    /// revocations or configuration do, and until when (in seconds) the
    /// state is recent enough to answer from.
    pub fn pulse(&self) -> (u64, u64) {
        (self.version.load(Ordering::Acquire), self.fresh_until.load(Ordering::Acquire))
    }

    /// Call after replacing the state `old`.
    fn beat(&self, old: &State, new: &State) {
        let key = |s: &State| (s.records.root(), s.revoked.root(), s.root_zone.root(), s.manifest.sequence);
        if key(old) != key(new) {
            self.version.fetch_add(1, Ordering::AcqRel);
        }
        self.fresh_until.store(fresh_until(new), Ordering::Release);
    }

    /// The current state, provided it is recent enough to answer from.
    pub fn fresh(&self) -> Result<State> {
        let s = self.state();
        if s.height() == 0 {
            return Err(Error::Unavailable("no finalized height yet".into()));
        }
        let age = now().saturating_sub(s.tip.body.commit_time);
        if age > s.manifest.params.freshness {
            return Err(Error::StaleCheckpoint(format!("the local replica is {age} s behind")));
        }
        Ok(s)
    }

    fn state_at(&self, height: u64) -> Result<State> {
        let i = self.inner.read().unwrap();
        let s = i.history.iter().find(|s| s.height() == height).cloned();
        s.ok_or(Error::StaleCheckpoint("height no longer held in memory".into()))
    }

    /// Verifies and applies one finalized height, then persists it.
    pub fn commit(&self, cp: &Checkpoint, delta: &Delta) -> Result<()> {
        let _guard = self.transition.lock().unwrap();
        let next = self.state().apply_finalized(cp, delta, &self.verifier)?;
        self.store.commit(&next, delta).map_err(|e| Error::Unavailable(format!("storage: {e:#}")))?;
        let mut i = self.inner.write().unwrap();
        i.log.append(next.tip.body.delta_hash);
        for tx in &delta.txs {
            i.committed.insert(tx.id(), delta.height);
            if let Tx::Governance(m) = tx {
                i.manifests.push(m.clone());
            }
        }
        i.committed.retain(|_, h| *h + HISTORY as u64 > cp.height());
        i.history.push_back(next.clone());
        if i.history.len() > HISTORY {
            i.history.pop_front();
        }
        let old = std::mem::replace(&mut i.state, next.clone());
        drop(i);
        self.beat(&old, &next);
        // Whatever the new state invalidated leaves the pool; submitters
        // waiting on it find out why by checking again.
        let t = now();
        self.mempool.lock().unwrap().retain(|_, (_, tx)| next.check_tx(tx, t, &self.verifier).is_ok());
        if !delta.txs.is_empty() {
            info!(height = cp.height(), txs = delta.txs.len(), objects = next.records.len(), "finalized");
        }
        self.height.send_replace(cp.height());
        if self.private.in_use() {
            // Only changed buckets are encoded again, but ahead of the reader.
            let (p, s) = (self.private.clone(), next);
            tokio::task::spawn_blocking(move || p.encoded(&s).map(|_| ()));
        }
        Ok(())
    }

    // ---- Requests -------------------------------------------------------

    pub(crate) fn read(&self, req: Request) -> Result<Response> {
        let s = self.state();
        Ok(match req {
            Request::Get { index, min_height } => {
                if s.height() < min_height {
                    return Err(Error::StaleCheckpoint(format!("replica is at height {}", s.height())));
                }
                Response::Object {
                    envelope: s.records.get(&index).map(|e| (**e).clone()),
                    path: s.records.prove(&index),
                    checkpoint: s.tip,
                }
            }
            Request::Root { network_id, height, since } => {
                if network_id != s.manifest.network_id {
                    return Err(Error::Malformed("wrong network".into()));
                }
                let checkpoint = match height {
                    None => s.tip,
                    Some(h) => self
                        .store
                        .checkpoint(h)
                        .map_err(|e| Error::Unavailable(e.to_string()))?
                        .ok_or(Error::Unavailable("height not held".into()))?,
                };
                let i = self.inner.read().unwrap();
                let id = checkpoint.body.configuration_id;
                let m = i.manifests.iter().rev().find(|m| m.manifest.digest() == id);
                let to = checkpoint.height();
                Response::Root {
                    extends: since.filter(|f| *f < to).and_then(|f| i.log.consistency(f, to).ok()),
                    manifest: m.ok_or(Error::Unavailable("manifest".into()))?.clone(),
                    checkpoint,
                }
            }
            Request::Manifests { from } => {
                let i = self.inner.read().unwrap();
                Response::Manifests {
                    chain: i.manifests.iter().skip(from.min(1 << 32) as usize).take(64).cloned().collect(),
                }
            }
            Request::Delta { from, to } => {
                let (mut deltas, mut size) = (vec![], 0);
                for h in from..=to.min(from.saturating_add(255)).min(s.height()) {
                    let get = || Ok::<_, anyhow::Error>((self.store.checkpoint(h)?, self.store.delta(h)?));
                    let (Some(c), Some(d)) = get().map_err(|e| Error::Unavailable(e.to_string()))? else {
                        break;
                    };
                    size += d.to_cbor().len();
                    if size > MAX_RESPONSE / 4 && !deltas.is_empty() {
                        break;
                    }
                    deltas.push((c, d));
                }
                Response::Deltas { deltas }
            }
            Request::RootZone {} => {
                let i = self.inner.read().unwrap();
                let at = i.manifests.iter().position(|m| m.manifest.digest() == s.tip.body.configuration_id);
                let at = at.ok_or(Error::Unavailable("manifest".into()))?;
                Response::RootZone {
                    entries: s.top_level(),
                    checkpoint: s.tip.clone(),
                    chain: i.manifests[1..at + 1].to_vec(),
                }
            }
            Request::Revocations {} => Response::Revocations {
                list: s.revoked.iter().map(|(k, _, t)| (*k, *t)).collect(),
                checkpoint: s.tip,
            },
            Request::LogConsistency { from, to } => {
                Response::LogConsistency { path: self.inner.read().unwrap().log.consistency(from, to)? }
            }
            _ => return Err(Error::Unavailable("not served by this role".into())),
        })
    }

    fn read_heavy(&self, req: Request) -> Result<Response> {
        Ok(match req {
            Request::SnapshotManifest {} => {
                let s = self.state();
                let log = self.inner.read().unwrap().log.digests()[..s.height() as usize].to_vec();
                let mut shards: Vec<Vec<_>> = vec![vec![]; 256];
                s.records.iter().for_each(|(k, _, e)| shards[k[0] as usize].push((**e).clone()));
                Response::SnapshotIndex {
                    index: SnapshotIndex {
                        partitions: shards.iter().map(partition_digest).collect(),
                        top_level: s.top_level(),
                        spent: s.spent.iter().map(|(k, _, v)| (*k, *v)).collect(),
                        revoked: s.revoked.iter().map(|(k, _, v)| (*k, *v)).collect(),
                        log,
                        anchors: s.anchors.values().cloned().collect(),
                        checkpoint: s.tip,
                    },
                }
            }
            Request::Snapshot { height, prefix } => {
                let p = u8::try_from(prefix).map_err(|_| Error::Malformed("prefix".into()))?;
                Response::Partition { objects: self.state_at(height)?.shard(p) }
            }
            Request::PirIndex { height } => {
                let s = self.state_at(height)?;
                let b = self.private.buckets(&s);
                Response::PirIndex { cut: b.cut.clone(), row: b.row as u64, checkpoint: s.tip }
            }
            Request::PirQuery { height, selection } => {
                let b = self.private.buckets(&self.state_at(height)?);
                Response::PirAnswer { xor: Bytes(crate::pir::answer(&b, &selection.0)?) }
            }
            Request::HePirQuery { height, key, queries } => {
                let db = self.private.encoded(&self.state_at(height)?)?;
                Response::HePirAnswer { columns: db.answer(&key, &queries)? }
            }
            _ => unreachable!("dispatched by handle"),
        })
    }

    fn enqueue(&self, tx: &Tx) -> Result<bool> {
        let id = tx.id();
        if self.inner.read().unwrap().committed.contains_key(&id) {
            return Ok(false);
        }
        self.state().check_tx(tx, now(), &self.verifier)?;
        let mut pool = self.mempool.lock().unwrap();
        if pool.values().any(|(i, _)| *i == id) {
            return Ok(false);
        }
        if pool.len() >= MEMPOOL_TXS {
            return Err(Error::Unavailable("transaction pool is full".into()));
        }
        let n = pool.last_key_value().map_or(0, |(k, _)| k + 1);
        pool.insert(n, (id, tx.clone()));
        Ok(true)
    }

    /// Admits a transaction, spreads it and waits for finality.
    async fn submit(self: &Arc<Self>, tx: Tx) -> Result<Response> {
        let Some(v) = &self.validator else {
            return Err(Error::Unavailable("submit to a validator".into()));
        };
        let mut height = self.height.subscribe();
        let id = tx.id();
        if block_in_place(|| self.enqueue(&tx))? {
            for i in 0..v.peers.len() {
                self.send(i, Request::Gossip { tx: tx.clone() });
            }
        }
        let wait = async {
            loop {
                let at = self.inner.read().unwrap().committed.get(&id).copied();
                if let Some(h) = at {
                    let s = self.state_at(h)?;
                    let path = match &tx {
                        Tx::Put { envelope: e, .. } => Some(s.records.prove(&e.index)),
                        Tx::Revoke { event, .. } => Some(s.revoked.prove(&event.revocation_id)),
                        Tx::Governance(_) | Tx::Root(_) => None,
                    };
                    return Ok(Response::Finalized { receipt: Receipt { checkpoint: s.tip, path } });
                }
                // Still admissible? Otherwise report what overtook it.
                block_in_place(|| self.enqueue(&tx))?;
                let _ = height.changed().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(60), wait).await.unwrap_or(Err(Error::Unavailable(
            "finality not reached yet; the submission may still commit".into(),
        )))
    }

    /// Fire-and-forget to validator `i` (never to self).
    fn send(self: &Arc<Self>, i: usize, req: Request) {
        let v = self.validator.as_ref().expect("validator");
        if self.state().manifest.validators.get(i) == Some(&v.key.verifying_key().to_bytes()) {
            return;
        }
        let Ok(permit) = v.outbox[i].clone().try_acquire_owned() else { return };
        let node = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer = &node.validator.as_ref().expect("validator").peers[i];
            if let Err(e) = node.caller.call(peer, &req, CALL).await {
                debug!(%e, "peer unreachable");
            }
        });
    }

    // ---- Synchronization ------------------------------------------------

    /// Every node this one knows, in random order.
    pub fn peers(&self) -> Vec<Peer> {
        shuffled(self.table.lock().unwrap().all())
    }

    fn outcome(&self, p: &Peer, ok: bool) {
        let mut t = self.table.lock().unwrap();
        if let Some(n) = t.learned.get_mut(p) {
            *n = if ok { 0 } else { *n + 1 };
            if *n > 5 {
                t.learned.remove(p);
            }
        }
    }

    /// Follows the chain, forever. Announcements bring news quickly; polling
    /// recovers whatever they missed.
    pub async fn sync_loop(self: Arc<Self>, seeds: Vec<Peer>) {
        self.table.lock().unwrap().seeds = seeds;
        loop {
            let before = self.state().height();
            for peer in self.peers().iter().take(3) {
                let r = self.sync_from(peer).await;
                self.outcome(peer, r.is_ok());
                match r {
                    Ok(()) => break,
                    Err(e) => debug!(peer = %peer.addr, "sync: {e:#}"),
                }
            }
            if self.state().height() > before + 1 {
                continue;
            }
            let pause = self.state().manifest.params.checkpoint_interval.min(4) * 250;
            let _ = tokio::time::timeout(Duration::from_millis(pause), self.behind.notified()).await;
        }
    }

    /// Spreads new heights and discovers peers, forever. `me` is how others
    /// can reach this node, if they can.
    pub async fn gossip_loop(self: Arc<Self>, me: Option<Peer>) {
        let mut height = self.height.subscribe();
        height.mark_unchanged();
        let mut discover = tokio::time::interval(Duration::from_secs(5));
        discover.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let slots = Arc::new(Semaphore::new(32));
        let not_me = |p: &Peer| me.as_ref().is_none_or(|m| m.cert_sha256 != p.cert_sha256);
        loop {
            tokio::select! {
                _ = height.changed() => {
                    height.borrow_and_update();
                    let tip = self.state().tip;
                    let delta = self.store.delta(tip.height()).ok().flatten();
                    let delta = delta.filter(|d| d.to_cbor().len() <= PUSH_LIMIT);
                    let req = Request::Announce { checkpoint: tip, delta };
                    for peer in self.peers().into_iter().filter(not_me).take(FANOUT) {
                        let Ok(permit) = slots.clone().try_acquire_owned() else { break };
                        let (node, req) = (self.clone(), req.clone());
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Err(e) = node.caller.call(&peer, &req, CALL).await {
                                debug!(peer = %peer.addr, "announce: {e}");
                            }
                        });
                    }
                }
                _ = discover.tick() => {
                    let Some(peer) = self.peers().into_iter().find(not_me) else { continue };
                    let req = Request::Peers { me: me.as_ref().map(PeerInfo::from) };
                    let r = self.caller.call(&peer, &req, Duration::from_secs(3)).await;
                    self.outcome(&peer, r.is_ok());
                    if let Ok(Response::Peers { peers }) = r {
                        for p in peers.iter().take(32).filter_map(PeerInfo::peer).filter(not_me) {
                            self.introduce(p);
                        }
                    }
                }
            }
        }
    }

    /// Admits a node to the table after reaching it at the claimed address,
    /// with the claimed certificate, on the same network.
    fn introduce(self: &Arc<Self>, p: Peer) {
        {
            let t = self.table.lock().unwrap();
            if t.knows(&p) || t.learned.len() >= MAX_PEERS {
                return;
            }
        }
        let Ok(permit) = self.introductions.clone().try_acquire_owned() else { return };
        let node = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let network_id = node.state().manifest.network_id.clone();
            let req = Request::Root { network_id, height: None, since: None };
            if node.caller.call(&p, &req, Duration::from_secs(3)).await.is_ok() {
                debug!(peer = %p.addr, "peer discovered");
                node.table.lock().unwrap().learned.insert(p, 0);
            }
        });
    }

    /// Admission control for pushed heights.
    fn announced(&self, from: SocketAddr, cp: Checkpoint, delta: Option<Delta>) -> Result<Response> {
        let from = source(from);
        if self.table.lock().unwrap().banned.get(&from).is_some_and(|t| *t > Instant::now()) {
            return Err(Error::Unavailable("ignored after sending invalid data".into()));
        }
        if !self.announcements.allow(from, 1.0) {
            return Err(Error::Unavailable("too many announcements".into()));
        }
        let height = self.state().height();
        if cp.height() <= height {
            return Ok(Response::Done {});
        }
        let (Some(d), true) = (delta, cp.height() == height + 1) else {
            // Unverified, so it only triggers a look around.
            self.behind.notify_one();
            return Ok(Response::Done {});
        };
        match self.commit(&cp, &d) {
            Err(e @ (Error::InvalidProof(_) | Error::Malformed(_))) if self.state().height() == height => {
                let mut t = self.table.lock().unwrap();
                t.banned.retain(|_, t| *t > Instant::now());
                t.banned.insert(from, Instant::now() + Duration::from_secs(60));
                Err(e)
            }
            _ => Ok(Response::Done {}),
        }
    }

    async fn sync_from(&self, peer: &Peer) -> anyhow::Result<()> {
        let s = self.state();
        let root = Request::Root { network_id: s.manifest.network_id.clone(), height: None, since: None };
        let Response::Root { checkpoint, .. } = self.caller.call(peer, &root, CALL).await? else {
            bail!("unexpected response");
        };
        if checkpoint.height() <= s.height() {
            return Ok(());
        }
        if checkpoint.height() - s.height() > SNAPSHOT_GAP && self.validator.is_none() {
            return self.bootstrap(&self.sources(peer)).await.context("snapshot");
        }
        let req = Request::Delta { from: s.height() + 1, to: checkpoint.height() };
        let Response::Deltas { deltas } = self.caller.call(peer, &req, Duration::from_secs(60)).await? else {
            bail!("unexpected response");
        };
        if deltas.is_empty() {
            return self.bootstrap(&self.sources(peer)).await.context("snapshot");
        }
        for (c, d) in &deltas {
            if c.height() > self.state().height() {
                match block_in_place(|| self.commit(c, d)) {
                    // Consensus may have committed the same height meanwhile.
                    Err(_) if c.height() <= self.state().height() => {}
                    r => r?,
                }
            }
        }
        Ok(())
    }

    /// `first`, then every other known peer.
    fn sources(&self, first: &Peer) -> Vec<Peer> {
        let rest = self.peers().into_iter().filter(|p| p != first);
        std::iter::once(first.clone()).chain(rest).collect()
    }

    /// Installs the newest snapshot that `peers` offer. Each is tried as the
    /// source of the index; partitions come from all of them in parallel.
    pub async fn bootstrap(&self, peers: &[Peer]) -> anyhow::Result<()> {
        let network_id = self.state().manifest.network_id.clone();
        let heights = peers.iter().take(16).map(|p| {
            let req = Request::Root { network_id: network_id.clone(), height: None, since: None };
            async move {
                match self.caller.call(p, &req, Duration::from_secs(3)).await {
                    Ok(Response::Root { checkpoint, .. }) => Some((checkpoint.height(), p)),
                    _ => None,
                }
            }
        });
        let mut candidates: Vec<_> =
            futures_util::future::join_all(heights).await.into_iter().flatten().collect();
        // Claims, not facts: a liar at the top merely costs one attempt.
        candidates.sort_by_key(|(h, _)| std::cmp::Reverse(*h));
        let mut last = anyhow::anyhow!("no peer offers a snapshot");
        for (_, p) in &candidates {
            match self.snapshot_from(p, peers).await {
                Ok(()) => return Ok(()),
                Err(e) => {
                    debug!(peer = %p.addr, "snapshot rejected: {e:#}");
                    last = e;
                }
            }
        }
        Err(last)
    }

    /// Verifies the governance chain, finality, every partition digest and
    /// every root before installing anything.
    async fn snapshot_from(&self, peer: &Peer, all: &[Peer]) -> anyhow::Result<()> {
        let long = Duration::from_secs(120);
        let mut chain = self.inner.read().unwrap().manifests.clone();
        loop {
            let req = Request::Manifests { from: chain.len() as u64 };
            let Response::Manifests { chain: more } = self.caller.call(peer, &req, CALL).await? else {
                bail!("unexpected response");
            };
            if more.is_empty() {
                break;
            }
            for m in more {
                m.verify_successor(&chain.last().expect("genesis").manifest)?;
                chain.push(m);
            }
        }
        let Response::SnapshotIndex { index } =
            self.caller.call(peer, &Request::SnapshotManifest {}, long).await?
        else {
            bail!("unexpected response");
        };
        let cp = index.checkpoint;
        let at = chain
            .iter()
            .position(|m| m.manifest.digest() == cp.body.configuration_id)
            .context("snapshot under an unknown configuration")?;
        cp.verify(&chain[at].manifest)?;
        let age = now().saturating_sub(cp.body.commit_time);
        if age > chain[at].manifest.params.freshness {
            bail!("snapshot checkpoint is {age} s old");
        }
        if index.partitions.len() != 256 {
            bail!("incomplete snapshot index");
        }
        let empty = partition_digest(&vec![]);
        let wanted: Vec<(usize, Hash)> =
            index.partitions.iter().copied().enumerate().filter(|(_, d)| *d != empty).collect();
        let height = cp.height();
        let parts: Vec<Vec<_>> = futures_util::stream::iter(wanted)
            .map(|(p, digest)| {
                let me = &self.caller;
                async move {
                    let req = Request::Snapshot { height, prefix: p as u64 };
                    // Spread the load; whoever fails is simply replaced. The
                    // index's source comes last, being sure to have it.
                    let start = p % all.len().max(1);
                    let order = all[start..].iter().chain(&all[..start]).filter(|x| *x != peer).take(3);
                    for source in order.chain([peer]) {
                        match me.call(source, &req, long).await {
                            Ok(Response::Partition { objects }) if partition_digest(&objects) == digest => {
                                return Ok(objects)
                            }
                            _ => debug!(peer = %source.addr, p, "partition missing or altered"),
                        }
                    }
                    Err(anyhow::anyhow!("nobody serves partition {p} with its digest"))
                }
            })
            .buffer_unordered(8)
            .try_collect()
            .await?;
        let objects: Vec<_> = parts.into_iter().flatten().collect();
        // Blocks after a governance change run under the new manifest. If the
        // snapshot was cut exactly at the change, the successor's issuer root
        // is adopted by the next delta, so re-executing from there is exact.
        let changed_here = chain.get(at + 1).is_some() && index.log.last() == Some(&cp.body.delta_hash) && {
            let req = Request::Delta { from: cp.height(), to: cp.height() };
            match self.caller.call(peer, &req, CALL).await? {
                Response::Deltas { deltas } => deltas.first().is_some_and(|(_, d)| {
                    d.digest() == cp.body.delta_hash && d.txs.iter().any(|t| matches!(t, Tx::Governance(_)))
                }),
                _ => false,
            }
        };
        chain.truncate(at + 1 + changed_here as usize);
        let manifest = chain.last().expect("non-empty").manifest.clone();
        self.verifier.supports(&manifest)?;
        let state = block_in_place(|| {
            restore(
                cp,
                manifest,
                &index.top_level,
                objects,
                index.spent,
                index.revoked,
                &index.log,
                index.anchors,
            )
        })?;
        let mut log = Log::default();
        index.log.iter().for_each(|d| log.append(*d));

        let _guard = self.transition.lock().unwrap();
        if state.height() <= self.state().height() {
            return Ok(());
        }
        self.store.install(&state, &log, &chain)?;
        let height = state.height();
        let (old, new) = (self.state(), state.clone());
        *self.inner.write().unwrap() = Inner {
            history: VecDeque::from([state.clone()]),
            state,
            log,
            manifests: chain,
            committed: HashMap::new(),
        };
        self.beat(&old, &new);
        self.height.send_replace(height);
        info!(height, "snapshot verified and installed");
        Ok(())
    }

    // ---- Consensus ------------------------------------------------------

    /// Participates in consensus, forever. `base` is the timeout unit.
    pub async fn consensus_loop(self: Arc<Self>, base: Duration) -> anyhow::Result<()> {
        let v = self.validator.as_ref().context("not a validator")?;
        let mut net = v.receiver.lock().unwrap().take().context("already running")?;
        let mut committed = self.height.subscribe();
        let (timer_tx, mut timer_rx) = mpsc::unbounded_channel::<(u64, Step, u64)>();
        let mut early: Vec<Msg> = vec![];
        loop {
            committed.borrow_and_update();
            let s = self.state();
            let height = s.height() + 1;
            let me = s.manifest.validators.iter().position(|k| *k == v.key.verifying_key().to_bytes());
            let Some(me) = me else {
                // Removed from (or not yet in) the committee: just follow.
                early.clear();
                let _ = committed.changed().await;
                continue;
            };
            let wal = self.store.get_meta("wal")?.map(|b| Wal::from_cbor(&b)).transpose()?;
            let mut core = Core::new(&s.manifest, height, me as u64, v.key.clone(), wal);
            let mut app = Execution { node: &self, state: &s };

            // Pace blocks to the configured interval.
            let due = (s.tip.body.commit_time + s.manifest.params.checkpoint_interval).saturating_sub(now());
            let due = tokio::time::Instant::now()
                + Duration::from_secs(due.min(s.manifest.params.checkpoint_interval));
            let mut started = false;
            let mut resend = tokio::time::interval(base);
            resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            while *committed.borrow() < height {
                let before = core.wal.clone();
                let actions = tokio::select! {
                    _ = tokio::time::sleep_until(due), if !started => {
                        started = true;
                        let mut a = block_in_place(|| core.start(&mut app));
                        for m in early.drain(..).filter(|m| m.height() == height) {
                            a.extend(block_in_place(|| core.on_message(&m, &mut app)));
                        }
                        a
                    }
                    Some(m) = net.recv() => {
                        if started && m.height() == height {
                            block_in_place(|| core.on_message(&m, &mut app))
                        } else {
                            if m.height() >= height && m.height() <= height + 1 && early.len() < 256 {
                                early.push(m);
                            }
                            vec![]
                        }
                    }
                    Some((h, step, round)) = timer_rx.recv() => {
                        if started && h == height {
                            block_in_place(|| core.on_timeout(step, round, &mut app))
                        } else {
                            vec![]
                        }
                    }
                    _ = resend.tick(), if started => {
                        for m in &core.wal.sent {
                            self.broadcast(m);
                        }
                        vec![]
                    }
                    _ = committed.changed() => vec![],
                };
                // Persist votes and locks before anyone can see them.
                if core.wal != before {
                    self.store.put_meta("wal", &core.wal.to_cbor())?;
                }
                for a in actions {
                    match a {
                        Action::Broadcast(m) => self.broadcast(&m),
                        Action::Timer { step, round } => {
                            let tx = timer_tx.clone();
                            let unit = if step == Step::Propose { 2 } else { 1 };
                            let wait = base * unit + base / 2 * round.min(60) as u32;
                            tokio::spawn(async move {
                                tokio::time::sleep(wait).await;
                                let _ = tx.send((height, step, round));
                            });
                        }
                        Action::Commit(b, quorum_certificate) => {
                            let cp = Checkpoint { body: b.body, quorum_certificate };
                            let delta = Delta { height, txs: b.txs };
                            match block_in_place(|| self.commit(&cp, &delta)) {
                                Err(e) if self.state().height() < height => {
                                    // Finalized but not applicable: continuing
                                    // could only make a divergence worse.
                                    bail!("cannot apply finalized height {height}: {e}");
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }

    fn broadcast(self: &Arc<Self>, m: &Msg) {
        for i in 0..self.validator.as_ref().expect("validator").peers.len() {
            self.send(i, Request::Consensus { message: m.clone() });
        }
    }
}

struct Execution<'a> {
    node: &'a Node,
    state: &'a State,
}

impl App for Execution<'_> {
    fn propose(&mut self) -> Block {
        let t = now().max(self.state.tip.body.commit_time + 1);
        let mut size = 0;
        let pool: Vec<Tx> = {
            let pool = self.node.mempool.lock().unwrap();
            let fits = |t: &&Tx| {
                size += crate::state::tx_size(t);
                size < MAX_REQUEST / 2
            };
            pool.values().map(|(_, t)| t).take_while(fits).cloned().collect()
        };
        let (s, delta) = self.state.build(pool, t, &self.node.verifier);
        Block { body: s.tip.body, txs: delta.txs }
    }

    fn validate(&mut self, b: &Block, fresh: bool) -> bool {
        let (t, now, drift) = (b.body.commit_time, now(), self.state.manifest.params.clock_drift);
        let slack = drift + self.state.manifest.params.checkpoint_interval;
        // A block pending since `s.tip` may have been proposed long ago only
        // if it is being re-proposed with a prevote quorum.
        if t > now + drift || (fresh && t + slack < now && t > self.state.tip.body.commit_time + 1) {
            warn!(t, now, "proposal timestamp out of tolerance");
            return false;
        }
        match self.state.execute(&b.txs, t, &self.node.verifier) {
            Ok(s) => s.tip.body == b.body,
            Err(e) => {
                warn!("invalid proposal: {e}");
                false
            }
        }
    }
}

/// QUIC service for replicas and validators.
pub struct NodeService(pub Arc<Node>);

#[async_trait::async_trait]
impl Service for NodeService {
    async fn handle(&self, from: SocketAddr, req: Request) -> Result<Response> {
        let n = &self.0;
        match req {
            Request::Put { envelope, proof } => n.submit(Tx::Put { envelope, proof }).await,
            Request::Revoke { event, proof } => n.submit(Tx::Revoke { event, proof }).await,
            Request::Governance { manifest } => n.submit(Tx::Governance(manifest)).await,
            Request::RootChange { change } => n.submit(Tx::Root(change)).await,
            Request::Gossip { tx } if n.validator.is_some() => {
                block_in_place(|| n.enqueue(&tx))?;
                Ok(Response::Done {})
            }
            Request::Announce { checkpoint, delta } => {
                block_in_place(|| n.announced(from, checkpoint, delta))
            }
            Request::Peers { me } => {
                if let Some(p) = me.as_ref().and_then(PeerInfo::peer) {
                    n.introduce(p);
                }
                Ok(Response::Peers { peers: n.peers().iter().take(32).map(PeerInfo::from).collect() })
            }
            // Senders are authenticated by the signatures inside.
            Request::Consensus { message } => match &n.validator {
                Some(v) => {
                    let sent = v.events.try_send(message);
                    sent.map(|_| Response::Done {}).map_err(|_| Error::Unavailable("overloaded".into()))
                }
                None => Err(Error::Unavailable("not a validator".into())),
            },
            r @ (Request::SnapshotManifest {}
            | Request::Snapshot { .. }
            | Request::PirIndex { .. }
            | Request::PirQuery { .. }
            | Request::HePirQuery { .. }) => {
                let _permit = n.heavy.acquire().await.expect("never closed");
                block_in_place(|| n.read_heavy(r))
            }
            r => block_in_place(|| n.read(r)),
        }
    }
}
