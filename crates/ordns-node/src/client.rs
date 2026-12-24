//! Verifying client: resolution (sections 9 and 13.2) and publication
//! (section 7.4). Every node it talks to is untrusted; any violated check
//! is an error, never an answer.

use crate::cache::Clock;
use crate::config::{hex32, write_file, Directory, GatewayInfo};
use crate::msg::*;
use crate::net::{Caller, Peer};
use crate::node::{now, Node};
use crate::pir::{HeQuery, Layout};
use crate::roles::call_oblivious;
use crate::tokens::{Pending, Token};
use futures_util::stream::{FuturesUnordered, StreamExt};
use ordns_core::batch::{BatchEval, Checked, MAX_BATCH};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::{sha256, Hash, ZERO};
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::record::open;
use ordns_core::relation::{Statement, Witness};
use ordns_core::smt::{value_digest, Smt, RECORDS, REVOKED};
use ordns_core::tvoprf::{Blinding, EvaluatorSet};
use ordns_core::types::*;
use ordns_core::{cbor_struct, Error, Result};
use ordns_zkp::ProofSystem;
use rand_core::{OsRng, RngCore};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tokio::task::JoinSet;
use tracing::{debug, warn};

const READ: Duration = Duration::from_secs(10);
/// How long to wait for a node before also asking another.
const HEDGE: Duration = Duration::from_millis(400);
const SUBMIT: Duration = Duration::from_secs(70);
/// Maximum number of aliases followed.
pub const MAX_CNAME: usize = 8;

/// What replicas learn from a read. In every mode they hold only ciphertext;
/// the question is whether they see *which* one is wanted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Privacy {
    /// The replica sees the opaque index. Cheapest.
    #[default]
    #[value(name = "off")]
    Direct,
    /// Two-server PIR: hidden unless both replicas collude.
    TwoServer,
    /// Homomorphic encryption: hidden from any replica, even a single one.
    #[value(name = "he")]
    Homomorphic,
}

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Hide the network address behind a relay and gateway.
    pub oblivious: bool,
    /// Hide from the replicas which object is read.
    pub privacy: Privacy,
    pub insecure_lab_proofs: bool,
    /// Where to persist the newest checkpoint seen, against rollback.
    pub state_file: Option<PathBuf>,
    /// Encrypted cache of index material and tokens.
    pub cache: Option<Cache>,
    /// Names whose index and key are remembered; zero means the default.
    pub names: usize,
    /// Leave resolution to the public resolvers of the directory, verifying
    /// what they prove, instead of asking the servers of each zone.
    pub via: bool,
    /// Always ask the network, even for answers verified moments ago.
    pub fresh: bool,
    /// Wait a random time up to this before submitting, so that the moment
    /// of publication tells less about who published.
    pub max_delay: Duration,
}

/// Location of the encrypted cache and of its key. Keep the key on another
/// device or volume to protect the cache of a machine that is lost.
#[derive(Clone, Debug)]
pub struct Cache {
    pub file: PathBuf,
    pub key: PathBuf,
}

cbor_struct! {
#[derive(Clone)]
pub struct CachedMaterial {
    pub generation: u64,
    pub name: Name,
    pub index: [u8; 32],
    pub read_key: [u8; 32],
}
}

cbor_struct! {
#[derive(Clone, Default)]
pub struct CacheContents {
    pub material: Vec<CachedMaterial>,
    /// Unspent tokens of each evaluator, in directory order.
    pub tokens: Vec<Vec<Token>>,
}
}

const CACHE_AAD: &[u8] = b"ORDNS/client-cache/v1";

impl Cache {
    pub(crate) fn key(&self) -> anyhow::Result<[u8; 32]> {
        if !self.key.exists() {
            write_file(&self.key, hex::encode(random32()).as_bytes(), true)?;
        }
        hex32(std::fs::read_to_string(&self.key)?.trim())
    }
    fn load(&self) -> anyhow::Result<CacheContents> {
        if !self.file.exists() {
            return Ok(CacheContents::default());
        }
        let plain = crate::secret::open(&self.key()?, CACHE_AAD, &std::fs::read(&self.file)?)?;
        Ok(CacheContents::from_cbor(&plain)?)
    }
    fn store(&self, c: &CacheContents) -> anyhow::Result<()> {
        let plain = zeroize::Zeroizing::new(c.to_cbor());
        write_file(&self.file, &crate::secret::seal(&self.key()?, CACHE_AAD, &plain), true)
    }
}

/// Authenticated outcome of a resolution. Everything else is an [`Error`].
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    Found {
        rrsets: Vec<(Name, RRset)>,
    },
    /// The name exists without records of the requested type. `aliases`
    /// holds any CNAMEs followed to reach it.
    NoData {
        aliases: Vec<(Name, RRset)>,
    },
    NxDomain {
        aliases: Vec<(Name, RRset)>,
    },
}

/// Whether a question about `rtype` goes on where this set points.
pub(crate) fn leads_on(s: &RRset, rtype: RrType) -> bool {
    s.rtype == RrType::CNAME || s.rtype == RrType::ALIAS && rtype.is_address()
}

/// What an ALIAS leads to becomes the name's own: whoever asks sees addresses
/// at that name, and nothing of the way to them. A way that has not come to
/// its end (`found` is false) leaves nothing. Says if there was an ALIAS.
pub(crate) fn flatten(steps: &mut Vec<(Name, RRset)>, rtype: RrType, found: bool) -> bool {
    let first = steps.iter().position(|(_, s)| s.rtype == RrType::ALIAS);
    let Some(i) = first.filter(|_| rtype.is_address()) else { return false };
    let mut rest = steps.split_off(i);
    let ttl = rest.iter().map(|(_, s)| s.ttl).min().unwrap_or(0);
    let last = rest.pop().filter(|_| found);
    if let Some((owner, (_, s))) = last.and_then(|l| Some((rest.into_iter().next()?.0, l))) {
        steps.push((owner, RRset { ttl, ..s }));
    }
    true
}

#[derive(Clone, Debug)]
pub struct Resolution {
    pub answer: Answer,
    /// The oldest checkpoint that any part of the answer was read at.
    pub checkpoint: CheckpointBody,
    pub basis: Basis,
    /// Where the last alias points, if that was not to be looked up here.
    pub onward: Option<Name>,
}

/// What an answer rests on: while all of it holds, so does the answer. This
/// lets whoever follows the state keep answers for as long as they are true,
/// and not one moment longer.
#[derive(Clone, Debug)]
pub struct Basis {
    /// Digest of the configuration.
    pub configuration: Hash,
    /// Objects read, with the digest found or `None` for a proven absence.
    pub objects: Vec<(Hash, Option<Hash>)>,
    /// Credentials that must not be revoked.
    pub credentials: Vec<Hash>,
    /// When something in it expires.
    pub until: u64,
}

impl Basis {
    pub(crate) fn merge(&mut self, o: Basis) {
        self.objects.extend(o.objects);
        self.credentials.extend(o.credentials);
        self.until = self.until.min(o.until);
    }
}

/// One verified name.
#[derive(Clone)]
struct Looked {
    record: Option<Record>,
    checkpoint: Arc<Checkpoint>,
    basis: Basis,
}

cbor_struct! {
/// Persisted trust state.
#[derive(Clone, Debug)]
pub struct Trust {
    pub chain: Vec<SignedManifest>,
    pub last: Option<Checkpoint>,
    /// Two finalized checkpoints for one height. Once set, nothing is
    /// resolved until an operator intervenes (section 8.3).
    pub equivocation: Option<(Checkpoint, Checkpoint)>,
}
}

/// Shared by concurrent operations, and locked only for moments in between
/// their network requests.
struct Session {
    trust: Trust,
    revoked: Smt<u64>,
    material: Clock<(u64, Name), Material>,
    tokens: Vec<Vec<Token>>,
    /// Records verified at a checkpoint that may still be fresh.
    answers: Clock<Name, Looked>,
    /// When the last successful round of asking for checkpoints began.
    refreshed: Option<Instant>,
    /// Readers that answered then.
    responsive: Vec<Peer>,
    /// Moving average for each evaluator, in seconds.
    latency: Vec<f64>,
    /// Whether the cache on disk is behind, and when it was last written.
    dirty: bool,
    saved: Option<Instant>,
}

/// A name waiting to be evaluated together with others.
struct Waiting {
    generation: u64,
    name: Name,
    tx: tokio::sync::oneshot::Sender<Result<Material>>,
}

/// Rounds of evaluations under way at once; names arriving beyond that wait,
/// and then go together.
const ROUNDS: usize = 8;

/// Runs work on `n` names off the asynchronous threads, if it is much.
async fn heavy<T: Send + 'static>(n: usize, f: impl FnOnce() -> T + Send + 'static) -> Result<T> {
    if n < 4 {
        return Ok(f());
    }
    tokio::task::spawn_blocking(f).await.map_err(|e| Error::Unavailable(format!("worker: {e}")))
}

/// Pause between writes of the cache file, whose cost grows with its size.
const SAVE: Duration = Duration::from_secs(10);
const NAMES: usize = 100_000;

pub struct Client {
    pub(crate) dir: Directory,
    pub(crate) network_id: String,
    pub(crate) opts: Options,
    pub(crate) route: Option<(Peer, GatewayInfo)>,
    session: Mutex<Session>,
    /// A replica in this process, read instead of asking others.
    pub(crate) local: Option<Arc<Node>>,
    /// Held while asking for checkpoints or tokens: those who
    /// come meanwhile share the outcome.
    refreshing: tokio::sync::Mutex<()>,
    queue: Mutex<VecDeque<Waiting>>,
    rounds: tokio::sync::Semaphore,
    issuing: tokio::sync::Mutex<()>,
    // Separate connections, so servers cannot link the stages by session.
    evaluation: Caller,
    reading: Caller,
    submission: Caller,
    issuance: Caller,
}

pub(crate) fn shuffled<T>(mut v: Vec<T>) -> Vec<T> {
    for i in (1..v.len()).rev() {
        v.swap(i, (OsRng.next_u64() % (i as u64 + 1)) as usize);
    }
    v
}

fn internal(e: anyhow::Error) -> Error {
    Error::Unavailable(format!("{e:#}"))
}

impl Client {
    pub fn new(dir: Directory, opts: Options) -> anyhow::Result<Self> {
        let genesis = dir.genesis()?;
        genesis.manifest.validate()?;
        let mut trust = Trust { chain: vec![genesis.clone()], last: None, equivocation: None };
        if let Some(b) = opts.state_file.as_ref().filter(|p| p.exists()).map(std::fs::read).transpose()? {
            let t = Trust::from_cbor(&b)?;
            anyhow::ensure!(
                t.chain.first() == Some(&genesis),
                "client state belongs to another network; delete it to start over"
            );
            trust = t;
        }
        let route = if opts.oblivious {
            let pick = |n: usize| (OsRng.next_u64() % n.max(1) as u64) as usize;
            let relay = dir.relays.get(pick(dir.relays.len())).cloned();
            let gateway = dir.gateways.get(pick(dir.gateways.len())).cloned();
            Some(
                relay
                    .zip(gateway)
                    .ok_or_else(|| anyhow::anyhow!("the directory lists no relay and gateway"))?,
            )
        } else {
            None
        };
        let cached = match &opts.cache {
            Some(c) => c.load().unwrap_or_else(|e| {
                // Only a cache: starting over is always safe.
                warn!("discarding the local cache: {e:#}");
                CacheContents::default()
            }),
            None => CacheContents::default(),
        };
        let names = if opts.names == 0 { NAMES } else { opts.names };
        let mut material = Clock::new(names);
        for m in &cached.material {
            let x = Material { index: m.index, read_key: m.read_key };
            material.insert((m.generation, m.name.clone()), x);
        }
        let mut tokens = cached.tokens;
        tokens.resize(dir.evaluators.len(), vec![]);
        let session = Session {
            trust,
            revoked: Smt::new(&REVOKED),
            material,
            tokens,
            answers: Clock::new(names.min(NAMES)),
            refreshed: None,
            responsive: vec![],
            latency: vec![0.0; dir.evaluators.len()],
            dirty: false,
            saved: None,
        };
        Ok(Client {
            network_id: genesis.manifest.network_id.clone(),
            dir,
            opts,
            route,
            session: Mutex::new(session),
            local: None,
            refreshing: Default::default(),
            queue: Default::default(),
            rounds: tokio::sync::Semaphore::new(ROUNDS),
            issuing: Default::default(),
            evaluation: Caller::new()?,
            reading: Caller::new()?,
            submission: Caller::new()?,
            issuance: Caller::new()?,
        })
    }

    /// Reads from `node`, a replica that this process runs: lookups then cost
    /// no request beyond the first evaluation of a name, and no other node
    /// learns what is read.
    pub fn with_replica(mut self, node: Arc<Node>) -> Self {
        self.local = Some(node);
        self
    }

    fn session(&self) -> MutexGuard<'_, Session> {
        self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) async fn call(
        &self,
        via: &Caller,
        peer: &Peer,
        req: Request,
        timeout: Duration,
    ) -> Result<Response> {
        let Some((relay, gateway)) = &self.route else {
            return via.call(peer, &req, timeout).await;
        };
        let target = self.dir.targets().iter().position(|p| p == peer);
        let target = target.ok_or(Error::Unavailable("peer not reachable through the gateway".into()))?;
        call_oblivious(via, relay, gateway, target as u64, req, timeout).await
    }

    // ---- Checkpoints ----------------------------------------------------

    fn persist(&self, t: &Trust) -> Result<()> {
        match &self.opts.state_file {
            Some(p) => write_file(p, &t.to_cbor(), true).map_err(internal),
            None => Ok(()),
        }
    }

    /// Verifies a checkpoint and adopts it if it is newer. `extends` may hold
    /// the consistency path from a height, if the peer already gave it.
    async fn accept(&self, cp: &Checkpoint, peer: &Peer, extends: Option<(u64, &[Hash])>) -> Result<()> {
        let id = cp.body.configuration_id;
        loop {
            let (seen, last, manifest, old) = {
                let s = self.session();
                let t = &s.trust;
                if let Some((a, _)) = &t.equivocation {
                    return Err(Error::Equivocation(a.height()));
                }
                let position = |id| t.chain.iter().position(|m| m.manifest.digest() == id);
                let at = position(id);
                let manifest = at.map(|i| (i, t.chain[i].manifest.clone()));
                let old = t.last.as_ref().and_then(|l| position(l.body.configuration_id));
                (t.chain.len(), t.last.clone(), manifest, old)
            };
            let Some((at, manifest)) = manifest else {
                let req = Request::Manifests { from: seen as u64 };
                let Response::Manifests { chain } = self.call(&self.reading, peer, req, READ).await? else {
                    return unexpected();
                };
                let mut s = self.session();
                if s.trust.chain.len() == seen {
                    if chain.is_empty() {
                        return Err(Error::InvalidProof("unknown configuration".into()));
                    }
                    for m in chain {
                        m.verify_successor(&s.trust.chain.last().expect("genesis").manifest)?;
                        s.trust.chain.push(m);
                    }
                }
                continue;
            };
            let newer = last.as_ref().is_none_or(|l| l.height() < cp.height());
            if last.as_ref() != Some(cp) {
                cp.verify(&manifest)?;
            }
            if cp.height() == 0 {
                return Err(Error::Unavailable("the network has not finalized any height yet".into()));
            }
            let (t, p) = (now(), &manifest.params);
            if cp.body.commit_time > t + p.clock_drift {
                return Err(Error::StaleCheckpoint(
                    "checkpoint from the future; check the local clock".into(),
                ));
            }
            // Compare against history before freshness: an old conflicting
            // checkpoint is still evidence of equivocation.
            if let Some(last) = &last {
                if cp.height() == last.height() && cp.body != last.body {
                    warn!(height = cp.height(), "EQUIVOCATION: two finalized checkpoints at one height");
                    let mut s = self.session();
                    s.trust.equivocation = Some((last.clone(), cp.clone()));
                    self.persist(&s.trust)?;
                    return Err(Error::Equivocation(cp.height()));
                }
                if cp.height() < last.height() {
                    return Err(Error::StaleCheckpoint("older than a checkpoint already seen".into()));
                }
                if newer && (old > Some(at) || cp.body.commit_time <= last.body.commit_time) {
                    return Err(Error::InvalidProof("checkpoint does not extend the known history".into()));
                }
            }
            if t.saturating_sub(cp.body.commit_time) > p.freshness {
                return Err(Error::StaleCheckpoint(format!(
                    "checkpoint is {} s old",
                    t - cp.body.commit_time
                )));
            }
            if !newer {
                return Ok(());
            }
            if let Some(last) = &last {
                // The delta log must be an extension of the one seen before.
                let (from, to) = (last.height(), cp.height());
                let path = match extends {
                    Some((f, path)) if f == from => path.to_vec(),
                    _ => {
                        let req = Request::LogConsistency { from, to };
                        match self.call(&self.reading, peer, req, READ).await? {
                            Response::LogConsistency { path } => path,
                            _ => return unexpected(),
                        }
                    }
                };
                ordns_core::log::verify_consistency(from, &last.body.log_root, to, &cp.body.log_root, &path)?;
            }
            let mut s = self.session();
            // Unless something else was adopted meanwhile; then compare with
            // that.
            if s.trust.last == last && s.trust.equivocation.is_none() {
                s.trust.last = Some(cp.clone());
                return self.persist(&s.trust);
            }
        }
    }

    /// Asks several independent readers and adopts the newest checkpoint.
    /// Those who ask while a round is already waiting to begin share it.
    pub(crate) async fn refresh(&self) -> Result<Checkpoint> {
        if let Some(node) = &self.local {
            return node.fresh().map(|s| s.tip);
        }
        let asked = Instant::now();
        let _turn = self.refreshing.lock().await;
        let since = {
            let s = self.session();
            if let (Some(t), Some(last)) = (s.refreshed, &s.trust.last) {
                if t >= asked {
                    return Ok(last.clone());
                }
            }
            s.trust.last.as_ref().map(Checkpoint::height)
        };
        let start = Instant::now();
        let mut found = vec![];
        let mut last_err = Error::Unavailable("no readers configured".into());
        // Three at first, and one more whenever progress stalls, so that dead
        // nodes cost a fraction of a second and not their whole timeout.
        let ask = |peer: Peer| async move {
            let req = Request::Root { network_id: self.network_id.clone(), height: None, since };
            (self.call(&self.reading, &peer, req, Duration::from_secs(3)).await, peer)
        };
        let mut waiting = shuffled(self.dir.readers()).into_iter();
        let mut asks: FuturesUnordered<_> = waiting.by_ref().take(3).map(ask).collect();
        while found.len() < 3 && !asks.is_empty() {
            let answer = tokio::time::timeout(HEDGE, asks.next()).await;
            match answer {
                Ok(Some((Ok(Response::Root { checkpoint, extends, .. }), peer))) => {
                    found.push((checkpoint, extends, peer));
                    continue;
                }
                Ok(Some((Err(e), _))) => last_err = e,
                // Two answers will do if a third is that slow.
                Err(_) if found.len() == 2 => break,
                _ => {}
            }
            asks.extend(waiting.next().map(ask));
        }
        drop(asks);
        self.session().responsive = found.iter().map(|(_, _, p)| p.clone()).collect();
        // With nobody answering, reads would only add up more timeouts.
        if found.is_empty() {
            return Err(last_err);
        }
        // Oldest first: each accepted one then has to extend the previous.
        found.sort_by_key(|(c, _, _)| c.height());
        for (c, path, peer) in &found {
            match self.accept(c, peer, since.zip(path.as_deref())).await {
                Err(e @ Error::Equivocation(_)) => return Err(e),
                Err(e) => last_err = e,
                Ok(()) => {}
            }
        }
        let mut s = self.session();
        // Good only if the newest one known is itself still fresh.
        let age = |c: &Checkpoint| now().saturating_sub(c.body.commit_time);
        let limit = Self::newest(&s).params.freshness;
        let fresh = s.trust.last.clone().filter(|c| age(c) <= limit);
        s.refreshed = fresh.is_some().then_some(start);
        fresh.ok_or(last_err)
    }

    fn newest(s: &Session) -> &Manifest {
        &s.trust.chain.last().expect("genesis").manifest
    }
    fn manifest(&self) -> Arc<Manifest> {
        match &self.local {
            Some(node) => node.state().manifest,
            None => Arc::new(Self::newest(&self.session()).clone()),
        }
    }

    pub fn freshness(&self) -> u64 {
        self.manifest().params.freshness
    }

    /// Current verified checkpoint and configuration.
    pub async fn status(&self) -> Result<(Checkpoint, Manifest)> {
        let cp = self.refresh().await?;
        Ok((cp, (*self.manifest()).clone()))
    }

    /// The configuration, confirmed within the freshness window.
    pub async fn configuration(&self) -> Result<Arc<Manifest>> {
        let confirmed = {
            let s = self.session();
            let limit = Self::newest(&s).params.freshness;
            s.trust.equivocation.is_none()
                && s.trust.last.as_ref().is_some_and(|c| now() <= c.body.commit_time + limit)
        };
        if self.local.is_some() || !confirmed {
            self.refresh().await?;
        }
        Ok(self.manifest())
    }

    // ---- tVOPRF ---------------------------------------------------------

    /// One token per evaluator, if this client should use them. They are
    /// fetched directly, in batches: the evaluators learn who was issued
    /// tokens but, thanks to blinding, not which evaluations they pay for.
    async fn take_tokens(&self, count: usize) -> Vec<Vec<Bytes>> {
        let n = self.dir.evaluators.len();
        let wanted = self.opts.oblivious || self.dir.tokens_required;
        if !wanted || self.dir.token_keys.len() != n {
            return vec![vec![]; n];
        }
        let epoch = now() / DAY;
        let _turn = self.issuing.lock().await;
        let short: Vec<usize> = {
            let mut s = self.session();
            s.tokens.iter_mut().for_each(|v| v.retain(|t| t.epoch == epoch));
            (0..n).filter(|i| s.tokens[*i].len() < count).collect()
        };
        let fetch = short.into_iter().map(|i| async move {
            let pending = Pending::new(&self.network_id, i as u64 + 1, epoch, count.max(32));
            let req = Request::Tokens { blinded: pending.blinded() };
            let key = hex32(&self.dir.token_keys[i]).map_err(internal)?;
            match self.issuance.call(&self.dir.evaluators[i], &req, READ).await? {
                Response::Tokens { evaluated } => Ok((i, pending.finish(key, &evaluated)?)),
                _ => unexpected(),
            }
        });
        let fetched = futures_util::future::join_all(fetch).await;
        let mut s = self.session();
        for r in fetched {
            match r {
                Ok((i, t)) => s.tokens[i].extend(t),
                Err(e) => debug!("no tokens: {e}"),
            }
        }
        s.dirty = true;
        let take = |v: &mut Vec<Token>| match v.len().checked_sub(count) {
            Some(at) => v.split_off(at).iter().map(|t| Bytes(t.to_cbor())).collect(),
            None => vec![],
        };
        s.tokens.iter_mut().map(take).collect()
    }

    /// Writes the cache if it changed, at most every [`SAVE`] unless `now`.
    fn save_cache(&self, at_once: bool) {
        let Some(c) = &self.opts.cache else { return };
        let contents = {
            let mut s = self.session();
            if !s.dirty || !at_once && s.saved.is_some_and(|t| t.elapsed() < SAVE) {
                return;
            }
            (s.dirty, s.saved) = (false, Some(Instant::now()));
            let material = s.material.iter().map(|((g, n), m)| CachedMaterial {
                generation: *g,
                name: n.clone(),
                index: m.index,
                read_key: m.read_key,
            });
            CacheContents { material: material.collect(), tokens: s.tokens.clone() }
        };
        if let Err(e) = c.store(&contents) {
            warn!("cannot write the local cache: {e:#}");
            self.session().dirty = true;
        }
    }

    /// Has the first `t` evaluators that answer correctly evaluate `points`.
    /// Invalid and missing answers are simply not counted.
    async fn ask_evaluators(
        &self,
        set: &EvaluatorSet,
        points: &[[u8; 32]],
    ) -> Result<Vec<(BatchEval, Checked)>> {
        let tokens = self.take_tokens(points.len()).await;
        let t = set.threshold as usize;
        // One name goes to everybody, for the fastest answers. A batch means
        // load: then ask no more than necessary, the quickest first.
        let mut order: Vec<usize> = shuffled((0..self.dir.evaluators.len()).collect());
        let at_once = if points.len() == 1 { order.len() } else { t };
        {
            let s = self.session();
            order.sort_by(|a, b| s.latency[*a].total_cmp(&s.latency[*b]));
        }
        let ask = |i: usize| {
            let req = Request::Eval {
                suite_id: SUITE_ID,
                generation: set.generation,
                points: points.to_vec(),
                tokens: tokens[i].clone(),
            };
            async move {
                let start = Instant::now();
                let r = self.call(&self.evaluation, &self.dir.evaluators[i], req, READ).await;
                let took = if r.is_ok() { start.elapsed().as_secs_f64() } else { READ.as_secs_f64() };
                {
                    let mut s = self.session();
                    s.latency[i] += (took - s.latency[i]) / 8.0;
                }
                match r? {
                    Response::Evaluated { batch } => {
                        let checked = ordns_core::batch::verify(set, points, &batch)?;
                        Ok((batch, checked))
                    }
                    _ => unexpected(),
                }
            }
        };
        let mut waiting = order.into_iter();
        let mut pending: FuturesUnordered<_> = waiting.by_ref().take(at_once).map(ask).collect();
        let mut parts: Vec<(BatchEval, Checked)> = vec![];
        while parts.len() < t && !pending.is_empty() {
            match tokio::time::timeout(HEDGE, pending.next()).await {
                Ok(Some(Ok(p))) if parts.iter().all(|q| q.0.evaluator != p.0.evaluator) => parts.push(p),
                Ok(Some(r)) => {
                    let why = r.err().map_or("duplicate evaluator index".into(), |e| e.to_string());
                    debug!("evaluation discarded: {why}");
                    pending.extend(waiting.next().map(ask));
                }
                Ok(None) => {}
                Err(_) => pending.extend(waiting.by_ref().map(ask)),
            }
        }
        if parts.len() < t {
            return Err(Error::Unavailable(format!(
                "only {} of the {t} required evaluators answered correctly",
                parts.len()
            )));
        }
        Ok(parts)
    }

    /// Evaluates one name on its own, keeping what a proof needs.
    async fn evaluate(&self, set: &EvaluatorSet, name: &Name) -> Result<Transcript> {
        let blinding = Blinding::new(prf_input(&self.network_id, set.generation, name));
        let parts = self.ask_evaluators(set, &[blinding.blinded]).await?;
        let partials = parts.into_iter().map(|(b, _)| b.single()).collect::<Result<_>>()?;
        Ok(Transcript { blinding, evaluators: set.clone(), partials })
    }

    async fn derive(&self, set: &EvaluatorSet, name: &Name) -> Result<Material> {
        let key = (set.generation, name.clone());
        if let Some(m) = self.session().material.get(&key) {
            return Ok(m.clone());
        }
        let m = if self.route.is_some() {
            // Whoever hides behind a relay does not want its names linked by
            // arriving together.
            self.evaluate(set, name).await?.material(&self.network_id)?
        } else {
            self.derive_together(set, name).await?
        };
        let mut s = self.session();
        s.material.insert(key, m.clone());
        s.dirty = true;
        Ok(m)
    }

    /// Lets names that arrive while others are being evaluated travel
    /// together. Under little load, each goes at once and alone.
    async fn derive_together(&self, set: &EvaluatorSet, name: &Name) -> Result<Material> {
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        self.queue.lock().unwrap().push_back(Waiting { generation: set.generation, name: name.clone(), tx });
        loop {
            let _round = tokio::select! {
                biased;
                r = &mut rx => return r.map_err(|_| Error::Unavailable("evaluation abandoned".into()))?,
                p = self.rounds.acquire() => p.expect("never closed"),
            };
            let batch: Vec<Waiting> = {
                let mut q = self.queue.lock().unwrap();
                let mut batch = vec![];
                // Someone may have asked under another configuration.
                while batch.len() < MAX_BATCH && q.front().is_some_and(|w| w.generation == set.generation) {
                    batch.extend(q.pop_front().filter(|w| !w.tx.is_closed()));
                }
                batch
            };
            if batch.is_empty() {
                // Ours is in another's hands, or behind another generation.
                if let Ok(r) = tokio::time::timeout(Duration::from_millis(20), &mut rx).await {
                    return r.map_err(|_| Error::Unavailable("evaluation abandoned".into()))?;
                }
                continue;
            }
            self.evaluate_round(set, batch).await;
        }
    }

    async fn evaluate_round(&self, set: &EvaluatorSet, batch: Vec<Waiting>) {
        let (network, generation) = (self.network_id.clone(), set.generation);
        let run = async {
            let input = |w: &Waiting| prf_input(&network, generation, &w.name);
            let inputs: Vec<_> = batch.iter().map(input).collect();
            let blinding =
                heavy(inputs.len(), move || inputs.into_iter().map(Blinding::new).collect::<Vec<_>>());
            let blinding = blinding.await?;
            let points: Vec<_> = blinding.iter().map(|b| b.blinded).collect();
            let parts: Vec<Checked> =
                self.ask_evaluators(set, &points).await?.into_iter().map(|p| p.1).collect();
            let set = set.clone();
            heavy(points.len(), move || {
                let out = ordns_core::batch::finish(&set, &blinding, &parts)?;
                Ok(out.iter().map(|y| derive_material(y, &network, generation)).collect::<Vec<_>>())
            })
            .await?
        };
        let r: Result<Vec<Material>> = run.await;
        for (i, w) in batch.into_iter().enumerate() {
            let _ = w.tx.send(r.as_ref().map(|m| m[i].clone()).map_err(Clone::clone));
        }
    }

    // ---- State reads ----------------------------------------------------

    /// Authenticated read: `None` is a proven absence at that checkpoint.
    async fn read(&self, index: &Hash) -> Result<(Option<Envelope>, Checkpoint)> {
        if let Some(node) = &self.local {
            let s = node.fresh()?;
            return Ok((s.records.get(index).map(|e| (**e).clone()), s.tip));
        }
        let mut last_err = Error::Unavailable("no readers configured".into());
        // Replicas trail the validators by up to a second; let them catch up.
        let start = Instant::now();
        let mut tried = vec![];
        for attempt in 0..6 {
            if attempt > 0 {
                if start.elapsed() > READ {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            // The lookup has usually just asked: once per lookup is enough.
            let recent = {
                let s = self.session();
                let recent = s.refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                s.trust.last.as_ref().filter(|_| attempt == 0 && recent).map(Checkpoint::height)
            };
            let min_height = match recent {
                Some(h) => h,
                None => self.refresh().await?.height(),
            };
            let mut readers = self.readers();
            if self.opts.privacy != Privacy::Direct {
                // Never falls back to a less private read. Replicas first:
                // validators need not offer homomorphic reads.
                let (a, b) = if self.opts.privacy == Privacy::TwoServer {
                    let [a, b, ..] = &readers[..] else {
                        return Err(Error::Unavailable("two-server reads need two replicas".into()));
                    };
                    (a, Some(b))
                } else {
                    // Never the same one twice while there are others.
                    readers.sort_by_key(|p| (tried.contains(p), !self.dir.replicas.contains(p)));
                    let a = readers.first().ok_or(last_err.clone())?;
                    tried.push(a.clone());
                    (a, None)
                };
                match self.read_private(min_height, a, b, index).await {
                    Err(e @ Error::Equivocation(_)) => return Err(e),
                    Err(e) => last_err = e,
                    ok => return ok,
                }
                continue;
            }
            for peer in &readers {
                match self.read_from(peer, index, min_height).await {
                    Err(e @ Error::Equivocation(_)) => return Err(e),
                    Err(e) => {
                        debug!(peer = %peer.addr, "read rejected: {e}");
                        last_err = e;
                    }
                    ok => return ok,
                }
            }
        }
        Err(last_err)
    }

    /// Those that answered lately first, then replicas before validators.
    fn readers(&self) -> Vec<Peer> {
        let mut v = shuffled(self.dir.replicas.clone());
        v.extend(shuffled(self.dir.validators.clone()));
        let s = self.session();
        v.sort_by_key(|p| !s.responsive.contains(p));
        v
    }

    async fn read_from(
        &self,
        peer: &Peer,
        index: &Hash,
        min_height: u64,
    ) -> Result<(Option<Envelope>, Checkpoint)> {
        let req = Request::Get { index: *index, min_height };
        let Response::Object { envelope, path, checkpoint } =
            self.call(&self.reading, peer, req, READ).await?
        else {
            return unexpected();
        };
        self.accept(&checkpoint, peer, None).await?;
        if envelope.as_ref().is_some_and(|e| e.index != *index) {
            return Err(Error::InvalidProof("replica returned another object".into()));
        }
        let digest = envelope.as_ref().map(Envelope::digest);
        path.verify(&RECORDS, &checkpoint.body.record_root, index, digest.as_ref())?;
        Ok((envelope, checkpoint))
    }

    /// Reads the bucket of `index` without telling the replicas which one it
    /// is. The layout is public and identical for everyone.
    async fn read_private(
        &self,
        height: u64,
        a: &Peer,
        b: Option<&Peer>,
        index: &Hash,
    ) -> Result<(Option<Envelope>, Checkpoint)> {
        let long = Duration::from_secs(60);
        let Response::PirIndex { cut, row, checkpoint } =
            self.call(&self.reading, a, Request::PirIndex { height }, long).await?
        else {
            return unexpected();
        };
        self.accept(&checkpoint, a, None).await?;
        let layout = Layout::verify(cut, row, &checkpoint.body.record_root)?;
        let (n, j) = (layout.buckets(), layout.bucket(index));
        let row = if let Some(b) = b {
            let (qa, qb) = crate::pir::query(n, j);
            let q = |peer: &Peer, sel: Vec<u8>| {
                let req = Request::PirQuery { height, selection: Bytes(sel) };
                let peer = peer.clone();
                async move { self.call(&self.reading, &peer, req, long).await }
            };
            let (ra, rb) = tokio::join!(q(a, qa), q(b, qb));
            let (Response::PirAnswer { xor: x }, Response::PirAnswer { xor: y }) = (ra?, rb?) else {
                return unexpected();
            };
            crate::pir::recover(x.0, &y.0, layout.row)?
        } else {
            let failed = |_| Error::Unavailable("encryption task failed".into());
            let q = tokio::task::spawn_blocking(move || HeQuery::new(n, j)).await.map_err(failed)??;
            let req = Request::HePirQuery { height, key: q.key.clone(), queries: q.queries.clone() };
            let Response::HePirAnswer { columns } = self.call(&self.reading, a, req, long).await? else {
                return unexpected();
            };
            q.recover(&columns, layout.row)?
        };
        Ok((layout.open(index, &row)?, checkpoint))
    }

    /// Brings the revocation list to at least the state of `cp`.
    async fn sync_revocations(&self, cp: &CheckpointBody) -> Result<()> {
        if let Some(node) = &self.local {
            self.session().revoked = node.state().revoked;
            return Ok(());
        }
        if self.session().revoked.root() == cp.revocation_root {
            return Ok(());
        }
        let mut last_err = Error::Unavailable("no readers configured".into());
        for peer in self.readers() {
            let r = async {
                let req = Request::Revocations {};
                let Response::Revocations { list, checkpoint } =
                    self.call(&self.reading, &peer, req, READ).await?
                else {
                    return unexpected();
                };
                self.accept(&checkpoint, &peer, None).await?;
                let mut m = Smt::new(&REVOKED);
                list.iter().for_each(|(k, t)| m.insert(*k, value_digest(t), *t));
                if m.root() != checkpoint.body.revocation_root || checkpoint.height() < cp.height {
                    return Err(Error::InvalidProof("revocation list".into()));
                }
                self.session().revoked = m;
                Ok(())
            };
            match r.await {
                Ok(()) => return Ok(()),
                Err(e @ Error::Equivocation(_)) => return Err(e),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    // ---- Resolution -----------------------------------------------------

    fn verify_authorization(&self, m: &Manifest, r: &Record, name: &Name, t: u64) -> Result<()> {
        let corrupt = |x: &str| Error::CorruptRecord(x.into());
        let g = &r.credential;
        if r.canonical_name != *name || !name.is_within(&g.zone_apex) {
            return Err(corrupt("name"));
        }
        let issuer = m.issuer(&g.issuer_id).ok_or(corrupt("issuer is not admitted"))?;
        if !g.zone_apex.is_within(&issuer.scope) {
            return Err(corrupt("issuer is not competent for the zone"));
        }
        g.verify(&r.network_id, &issuer.public_key, &r.grant_signature)
            .map_err(|e| corrupt(&e.to_string()))?;
        verify_sig(&g.zone_public_key, &r.signing_bytes(), &r.content_signature)
            .map_err(|_| corrupt("content signature"))?;
        if self.session().revoked.get(&g.revocation_id).is_some() {
            return Err(Error::Revoked);
        }
        if r.expires_at <= t {
            return Err(Error::Expired("record".into()));
        }
        if !g.valid_at(t) || !issuer.valid_at(t) {
            return Err(Error::Expired("credential".into()));
        }
        Ok(())
    }

    /// The verified record of one exact name, or `None` for NXDOMAIN.
    async fn lookup(&self, name: &Name) -> Result<Looked> {
        let known = {
            let s = self.session();
            if let Some((a, _)) = s.trust.equivocation.as_ref().filter(|_| self.local.is_none()) {
                return Err(Error::Equivocation(a.height()));
            }
            // With a replica at hand, reading again is as cheap and newer.
            let usable = !self.opts.fresh && self.local.is_none();
            s.answers.get(name).filter(|_| usable).cloned()
        };
        if let Some(l) = known {
            let m = self.manifest();
            if now().saturating_sub(l.checkpoint.body.commit_time) <= m.params.freshness {
                if let Some(r) = &l.record {
                    self.verify_authorization(&m, r, name, now())?;
                }
                return Ok(l);
            }
        }
        let found = self.lookup_network(name).await;
        if self.local.is_none() {
            self.save_cache(false);
        }
        let found = found?;
        if self.local.is_none() {
            self.session().answers.insert(name.clone(), found.clone());
        }
        Ok(found)
    }

    async fn lookup_network(&self, name: &Name) -> Result<Looked> {
        // The configuration rarely changes: evaluate under the known one
        // while asking for the newest checkpoint.
        let before = self.manifest();
        let (cp, early) = tokio::join!(self.refresh(), async {
            let m = self.derive(&before.evaluators, name).await?;
            // With the index already known, even the read need not wait.
            let direct = self.opts.privacy == Privacy::Direct && self.local.is_none();
            let peer = self.readers().into_iter().next().filter(|_| direct);
            let last = self.session().trust.last.as_ref().map(Checkpoint::height);
            let read = match (peer, last) {
                (Some(p), Some(h)) => self.read_from(&p, &m.index, h).await.ok(),
                _ => None,
            };
            Ok::<_, Error>((m, read))
        });
        let height = cp?.height();
        let m = self.manifest();
        let (current, read) = if m.evaluators == before.evaluators {
            early?
        } else {
            (self.derive(&m.evaluators, name).await?, None)
        };
        let read = match read.filter(|(_, c)| c.height() >= height) {
            Some(r) => r,
            None => self.read(&current.index).await?,
        };
        let mut basis =
            Basis { configuration: m.digest(), objects: vec![], credentials: vec![], until: u64::MAX };
        let mut found = |material: &Material, e: &Option<Envelope>| {
            basis.objects.push((material.index, e.as_ref().map(Envelope::digest)));
        };
        found(&current, &read.0);
        let (env, material, cp) = match (read, &m.previous_generation) {
            ((Some(e), cp), _) => (Some(e), current, cp),
            // Migration window: the new generation is authentically empty.
            ((None, _), Some(p)) if now() < p.readable_until => {
                let old = self.derive(&p.evaluators, name).await?;
                let (e, cp) = self.read(&old.index).await?;
                found(&old, &e);
                (e, old, cp)
            }
            ((None, cp), _) => (None, current, cp),
        };
        let checkpoint = Arc::new(cp);
        let Some(env) = env else { return Ok(Looked { record: None, checkpoint, basis }) };
        let r = open(&env, &material)?;
        self.sync_revocations(&checkpoint.body).await?;
        self.verify_authorization(&m, &r, name, now())?;
        basis.credentials.push(r.credential.revocation_id);
        basis.until = r.expires_at.min(r.credential.not_after);
        if let Some(i) = m.issuer(&r.credential.issuer_id) {
            basis.until = basis.until.min(i.not_after);
        }
        Ok(Looked { record: Some(r).filter(|r| !r.tombstone), checkpoint, basis })
    }

    pub async fn resolve(&self, name: &Name, rtype: RrType) -> Result<Resolution> {
        let mut r = self.follow(name, rtype, |_| true).await?;
        r.answer = match r.answer {
            Answer::Found { mut rrsets } => {
                flatten(&mut rrsets, rtype, true);
                Answer::Found { rrsets }
            }
            Answer::NoData { mut aliases } => {
                flatten(&mut aliases, rtype, false);
                Answer::NoData { aliases }
            }
            Answer::NxDomain { mut aliases } => match flatten(&mut aliases, rtype, false) {
                true => Answer::NoData { aliases },
                false => Answer::NxDomain { aliases },
            },
        };
        Ok(r)
    }

    /// Follows aliases for as long as they point to names `inside`, and
    /// returns every step.
    pub(crate) async fn follow(
        &self,
        name: &Name,
        rtype: RrType,
        inside: impl Fn(&Name) -> bool,
    ) -> Result<Resolution> {
        let (mut name, mut chain) = (name.clone(), Vec::<(Name, RRset)>::new());
        let mut sofar: Option<(Arc<Checkpoint>, Basis)> = None;
        loop {
            let l = self.lookup(&name).await?;
            let (cp, basis) = match sofar.take() {
                None => (l.checkpoint, l.basis),
                Some((cp, mut b)) => {
                    b.merge(l.basis);
                    (if cp.height() <= l.checkpoint.height() { cp } else { l.checkpoint }, b)
                }
            };
            let left = basis.until.saturating_sub(now());
            let done = |answer, onward| {
                Ok(Resolution { answer, checkpoint: cp.body.clone(), basis: basis.clone(), onward })
            };
            let Some(r) = l.record else {
                return done(Answer::NxDomain { aliases: chain }, None);
            };
            let clamp = |x: &RRset| RRset { ttl: x.ttl.min(left), ..x.clone() };
            if let Some(x) = r.rrsets.iter().find(|x| x.rtype == rtype) {
                chain.push((name, clamp(x)));
                return done(Answer::Found { rrsets: chain }, None);
            }
            let Some(x) = r.rrsets.iter().find(|x| leads_on(x, rtype)) else {
                return done(Answer::NoData { aliases: chain }, None);
            };
            let target = x.values[0].target().expect("validated record");
            chain.push((name, clamp(x)));
            if chain.iter().any(|(n, _)| *n == target) {
                return Err(Error::CorruptRecord("alias loop".into()));
            }
            if chain.len() > MAX_CNAME {
                return Err(Error::CorruptRecord("chain of aliases too long".into()));
            }
            if !inside(&target) {
                return done(Answer::NoData { aliases: chain }, Some(target));
            }
            name = target;
            sofar = Some((cp, basis));
        }
    }

    // ---- Publication ----------------------------------------------------

    fn proof_system(&self, m: &Manifest) -> Result<Arc<dyn ProofSystem>> {
        ordns_zkp::from_manifest(&m.proof_system, &m.circuit_id, self.opts.insecure_lab_proofs)
    }

    async fn prove(&self, m: &Manifest, u: Statement, w: Witness) -> Result<Bytes> {
        let ps = self.proof_system(m)?;
        let r = tokio::task::spawn_blocking(move || ps.prove(&u, &w)).await;
        r.map_err(|e| Error::Unavailable(format!("prover: {e}")))?.map(Bytes)
    }

    /// Submits to validators in turn until one returns a verified receipt.
    async fn submit(&self, req: Request) -> Result<(Receipt, Peer)> {
        let mut last_err = Error::Unavailable("no validators configured".into());
        // Whatever this changes, cached answers may predate it.
        self.session().answers.clear();
        if !self.opts.max_delay.is_zero() {
            let wait = self.opts.max_delay.mul_f64(OsRng.next_u32() as f64 / u32::MAX as f64);
            tokio::time::sleep(wait).await;
        }
        for peer in shuffled(self.dir.validators.clone()) {
            match self.call(&self.submission, &peer, req.clone(), SUBMIT).await {
                Ok(Response::Finalized { receipt }) => {
                    // Another reader may already have shown a newer height.
                    match self.accept(&receipt.checkpoint, &peer, None).await {
                        Ok(()) | Err(Error::StaleCheckpoint(_)) => {}
                        Err(e) => return Err(e),
                    }
                    let known =
                        |m: &&SignedManifest| m.manifest.digest() == receipt.checkpoint.body.configuration_id;
                    let m = self.session().trust.chain.iter().find(known).cloned();
                    let m = m.ok_or(Error::InvalidProof("receipt".into()))?;
                    receipt.checkpoint.verify(&m.manifest)?;
                    return Ok((receipt, peer));
                }
                Ok(_) => last_err = Error::Malformed("unexpected response".into()),
                // Only an unreachable validator justifies asking another.
                Err(e @ Error::Unavailable(_)) => last_err = e,
                Err(e) => return Err(e),
            }
        }
        Err(last_err)
    }

    /// Publishes `change` under `cred` and waits for finality. Regenerates
    /// everything if the network state moved on while proving.
    pub async fn publish(&self, cred: &ZoneCredential, change: impl Fn(u64) -> Change) -> Result<Receipt> {
        let mut result = Err(Error::Unavailable("not attempted".into()));
        for _ in 0..3 {
            result = self.try_publish(cred, change(now())).await;
            match &result {
                Err(e @ (Error::StaleCheckpoint(_) | Error::Conflict(_))) => {
                    debug!("retrying publication: {e}")
                }
                _ => break,
            }
        }
        self.save_cache(true);
        result
    }

    async fn try_publish(&self, cred: &ZoneCredential, change: Change) -> Result<Receipt> {
        self.refresh().await?;
        let m = self.manifest();
        let transcript = self.evaluate(&m.evaluators, &change.name).await?;
        let index = transcript.material(&self.network_id)?.index;
        let (current, cp) = self.read(&index).await?;
        self.sync_revocations(&cp.body).await?;
        let revoked = self.session().revoked.clone();
        if revoked.get(&cred.grant.revocation_id).is_some() {
            return Err(Error::Revoked);
        }
        if revoked.root() != cp.body.revocation_root {
            return Err(Error::StaleCheckpoint("revocations changed while reading".into()));
        }
        let position = Position {
            serial: current.as_ref().map_or(1, |e| e.serial + 1),
            previous_hash: current.as_ref().map_or(ZERO, Envelope::digest),
            anchor: cp.body,
            revocation_path: revoked.prove(&cred.grant.revocation_id),
        };
        let (mut env, u, w) = prepare_put(&m, cred, &transcript, &position, change)?;
        let proof = self.prove(&m, u, w).await?;
        env.proof_hash = sha256(&proof.0);
        let digest = env.digest();
        let (receipt, _) = self.submit(Request::Put { envelope: env, proof }).await?;
        let path = receipt.path.as_ref().ok_or(Error::InvalidProof("receipt without path".into()))?;
        path.verify(&RECORDS, &receipt.checkpoint.body.record_root, &index, Some(&digest))?;
        Ok(receipt)
    }

    /// Revokes a grant on behalf of the authority holding `key`.
    pub async fn revoke(
        &self,
        key: &ed25519_dalek::SigningKey,
        grant_issuer: [u8; 32],
        grant: &Grant,
        grant_signature: [u8; 64],
    ) -> Result<Receipt> {
        let cp = self.refresh().await?;
        let m = self.manifest();
        // The checkpoint's time is never ahead of the validators' clocks.
        let at = cp.body.commit_time;
        let (event, u, w) = prepare_revoke(&m, key, grant_issuer, grant, grant_signature, at)?;
        let proof = self.prove(&m, u, w).await?;
        let (receipt, _) = self.submit(Request::Revoke { event: event.clone(), proof }).await?;
        let path = receipt.path.as_ref().ok_or(Error::InvalidProof("receipt without path".into()))?;
        let root = &receipt.checkpoint.body.revocation_root;
        path.verify(&REVOKED, root, &event.revocation_id, Some(&value_digest(&at)))?;
        Ok(receipt)
    }

    /// Submits a signed configuration change.
    /// Submits a signed change to the root zone.
    pub async fn change_root(&self, change: ordns_core::hierarchy::SignedRootChange) -> Result<Receipt> {
        self.refresh().await?;
        Ok(self.submit(Request::RootChange { change }).await?.0)
    }

    pub async fn govern(&self, manifest: SignedManifest) -> Result<Receipt> {
        manifest.verify_successor(&self.manifest())?;
        Ok(self.submit(Request::Governance { manifest }).await?.0)
    }

    /// One round of cover traffic: an evaluation, a read and, if `submission`,
    /// a dummy publication, each shaped like a real one and equally useless
    /// to whoever watches. Meaningful only through a relay.
    pub async fn cover(&self, submission: bool) -> Result<()> {
        if self.route.is_none() {
            return Err(Error::Unavailable("cover traffic needs the oblivious route".into()));
        }
        self.refresh().await?;
        let m = self.manifest();
        let label = hex::encode(&random32()[..16]);
        // A random name: evaluators and replicas cannot tell it from others.
        let name = Name::parse(&format!("{label}.invalid"))?;
        let material = self.evaluate(&m.evaluators, &name).await?.material(&self.network_id)?;
        let _ = self.read(&material.index).await?;
        self.save_cache(false);
        if submission {
            let class = m.params.size_classes[0] as usize;
            let padding = Bytes(vec![0; class + 600 + self.proof_system(&m)?.typical_size()]);
            let target = shuffled(self.dir.validators.clone());
            let peer = target.first().ok_or(Error::Unavailable("no validators configured".into()))?;
            self.call(&self.submission, peer, Request::Cover { padding }, SUBMIT).await?;
        }
        Ok(())
    }

    /// Queries every known node for its height, for operators.
    pub async fn survey(self: &Arc<Self>) -> Vec<(Peer, Result<Checkpoint>)> {
        let mut set = JoinSet::new();
        for (i, p) in self.dir.validators.iter().chain(&self.dir.replicas).cloned().enumerate() {
            let c = self.clone();
            set.spawn(async move {
                let req = Request::Root { network_id: c.network_id.clone(), height: None, since: None };
                let r = match c.call(&c.reading, &p, req, Duration::from_secs(3)).await {
                    Ok(Response::Root { checkpoint, .. }) => Ok(checkpoint),
                    Ok(_) => unexpected(),
                    Err(e) => Err(e),
                };
                (i, p, r)
            });
        }
        let mut v = set.join_all().await;
        v.sort_by_key(|x| x.0);
        v.into_iter().map(|(_, p, r)| (p, r)).collect()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.save_cache(true);
    }
}
