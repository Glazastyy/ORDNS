//! Replica and validator: local state, request handling, synchronization and
//! the consensus driver.

use crate::config::Directory;
use crate::consensus::{Action, App, Block, Core, Msg, Step, Wal};
use crate::msg::*;
use crate::net::{Caller, Peer, Service};
use crate::state::{restore, State, Verifier};
use crate::store::Store;
use anyhow::{bail, Context};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::Hash;
use ordns_core::log::Log;
use ordns_core::manifest::*;
use ordns_core::{Error, Result};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::block_in_place;
use tracing::{debug, info, warn};

/// Recent states kept in memory for snapshots, PIR and receipts.
const HISTORY: usize = 64;
const MEMPOOL_TXS: usize = 256;
const CALL: Duration = Duration::from_secs(10);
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
    caller: Caller,
    /// Limits concurrent linear-cost requests (PIR and snapshots).
    heavy: Semaphore,
    pub validator: Option<Validator>,
}

pub struct Validator {
    key: SigningKey,
    peers: Vec<Peer>,
    events: mpsc::Sender<Msg>,
    receiver: Mutex<Option<mpsc::Receiver<Msg>>>,
    /// Limits the backlog towards each (possibly dead) peer.
    outbox: Vec<Arc<Semaphore>>,
}

impl Node {
    pub fn open(
        db: &Path,
        dir: &Directory,
        key: Option<SigningKey>,
        insecure: bool,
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
            validator,
        }))
    }

    pub fn state(&self) -> State {
        self.inner.read().unwrap().state.clone()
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
        i.state = next.clone();
        drop(i);
        // Whatever the new state invalidated leaves the pool; submitters
        // waiting on it find out why by checking again.
        let t = now();
        self.mempool.lock().unwrap().retain(|_, (_, tx)| next.check_tx(tx, t, &self.verifier).is_ok());
        if !delta.txs.is_empty() {
            info!(height = cp.height(), txs = delta.txs.len(), objects = next.records.len(), "finalized");
        }
        self.height.send_replace(cp.height());
        Ok(())
    }

    // ---- Requests -------------------------------------------------------

    fn read(&self, req: Request) -> Result<Response> {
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
            Request::Root { network_id, height } => {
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
                Response::Root {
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
                Response::PirIndex {
                    entries: s.records.iter().map(|(k, d, _)| (*k, *d)).collect(),
                    row: crate::pir::row_size(s.records.iter().map(|(_, _, e)| &**e)) as u64,
                    checkpoint: s.tip,
                }
            }
            Request::PirQuery { height, selection } => {
                let s = self.state_at(height)?;
                let envs = || s.records.iter().map(|(_, _, e)| &**e);
                let row = crate::pir::row_size(envs());
                Response::PirAnswer {
                    xor: Bytes(crate::pir::answer(envs(), s.records.len(), row, &selection.0)?),
                }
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
                        Tx::Put(e) => Some(s.records.prove(&e.index)),
                        Tx::Revoke { event, .. } => Some(s.revoked.prove(&event.revocation_id)),
                        Tx::Governance(_) => None,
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

    /// Follows the chain by polling `peers`, forever. Peers are untrusted.
    pub async fn sync_loop(self: Arc<Self>, peers: Vec<Peer>) {
        if peers.is_empty() {
            return;
        }
        let mut turn = 0usize;
        loop {
            let peer = &peers[turn % peers.len()];
            turn += 1;
            let before = self.state().height();
            match self.sync_from(peer).await {
                // Keep going while catching up.
                Ok(()) if self.state().height() > before + 1 => continue,
                Ok(()) => {}
                Err(e) => debug!(peer = %peer.addr, "sync: {e:#}"),
            }
            let pause = self.state().manifest.params.checkpoint_interval.min(4) * 250;
            tokio::time::sleep(Duration::from_millis(pause)).await;
        }
    }

    async fn sync_from(&self, peer: &Peer) -> anyhow::Result<()> {
        let s = self.state();
        let root = Request::Root { network_id: s.manifest.network_id.clone(), height: None };
        let Response::Root { checkpoint, .. } = self.caller.call(peer, &root, CALL).await? else {
            bail!("unexpected response");
        };
        if checkpoint.height() <= s.height() {
            return Ok(());
        }
        if checkpoint.height() - s.height() > SNAPSHOT_GAP && self.validator.is_none() {
            return self.bootstrap(peer).await.context("snapshot");
        }
        let req = Request::Delta { from: s.height() + 1, to: checkpoint.height() };
        let Response::Deltas { deltas } = self.caller.call(peer, &req, Duration::from_secs(60)).await? else {
            bail!("unexpected response");
        };
        if deltas.is_empty() {
            return self.bootstrap(peer).await.context("snapshot");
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

    /// Installs a snapshot after verifying the governance chain, finality,
    /// every partition digest and every root.
    pub async fn bootstrap(&self, peer: &Peer) -> anyhow::Result<()> {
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
        let mut objects = vec![];
        for (p, digest) in index.partitions.iter().enumerate() {
            if *digest == partition_digest(&vec![]) {
                continue;
            }
            let req = Request::Snapshot { height: cp.height(), prefix: p as u64 };
            let Response::Partition { objects: part } = self.caller.call(peer, &req, long).await? else {
                bail!("unexpected response");
            };
            if partition_digest(&part) != *digest {
                bail!("partition {p} does not match its digest");
            }
            objects.extend(part);
        }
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
            restore(cp, manifest, objects, index.spent, index.revoked, &index.log, index.anchors)
        })?;
        let mut log = Log::default();
        index.log.iter().for_each(|d| log.append(*d));

        let _guard = self.transition.lock().unwrap();
        if state.height() <= self.state().height() {
            return Ok(());
        }
        self.store.install(&state, &log, &chain)?;
        let height = state.height();
        *self.inner.write().unwrap() = Inner {
            history: VecDeque::from([state.clone()]),
            state,
            log,
            manifests: chain,
            committed: HashMap::new(),
        };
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
    async fn handle(&self, _: SocketAddr, req: Request) -> Result<Response> {
        let n = &self.0;
        match req {
            Request::Put { envelope } => n.submit(Tx::Put(envelope)).await,
            Request::Revoke { event, proof } => n.submit(Tx::Revoke { event, proof }).await,
            Request::Governance { manifest } => n.submit(Tx::Governance(manifest)).await,
            Request::Gossip { tx } if n.validator.is_some() => {
                block_in_place(|| n.enqueue(&tx))?;
                Ok(Response::Done {})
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
            | Request::PirQuery { .. }) => {
                let _permit = n.heavy.acquire().await.expect("never closed");
                block_in_place(|| n.read_heavy(r))
            }
            r => block_in_place(|| n.read(r)),
        }
    }
}
