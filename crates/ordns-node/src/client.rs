//! Verifying client: resolution (sections 9 and 13.2) and publication
//! (section 7.4). Every node it talks to is untrusted; any violated check
//! is an error, never an answer.

use crate::config::{hex32, write_file, Directory, GatewayInfo};
use crate::msg::*;
use crate::net::{Caller, Peer};
use crate::node::now;
use crate::pir::{HeQuery, Layout};
use crate::roles::call_oblivious;
use crate::tokens::{Pending, Token};
use futures_util::stream::{FuturesUnordered, StreamExt};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::{sha256, Hash, ZERO};
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::record::open;
use ordns_core::relation::{Statement, Witness};
use ordns_core::smt::{value_digest, Smt, RECORDS, REVOKED};
use ordns_core::tvoprf::{verify_partial, Blinding, EvaluatorSet, PartialEval};
use ordns_core::types::*;
use ordns_core::{cbor_struct, Error, Result};
use ordns_zkp::ProofSystem;
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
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
    fn key(&self) -> anyhow::Result<[u8; 32]> {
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

#[derive(Clone, Debug)]
pub struct Resolution {
    pub answer: Answer,
    pub checkpoint: CheckpointBody,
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

struct Session {
    trust: Trust,
    revoked: Smt<u64>,
    material: HashMap<(u64, Name), Material>,
    tokens: Vec<Vec<Token>>,
    /// Records verified at a checkpoint that may still be fresh.
    answers: HashMap<Name, (Option<Record>, Checkpoint)>,
    /// When several readers last confirmed the newest checkpoint.
    refreshed: Option<Instant>,
    /// Readers that answered then.
    responsive: Vec<Peer>,
    /// Whether the cache on disk is behind.
    dirty: bool,
}

pub struct Client {
    dir: Directory,
    network_id: String,
    opts: Options,
    route: Option<(Peer, GatewayInfo)>,
    session: Mutex<Session>,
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
        let mut material = HashMap::new();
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
            answers: HashMap::new(),
            refreshed: None,
            responsive: vec![],
            dirty: false,
        };
        Ok(Client {
            network_id: genesis.manifest.network_id.clone(),
            dir,
            opts,
            route,
            session: Mutex::new(session),
            evaluation: Caller::new()?,
            reading: Caller::new()?,
            submission: Caller::new()?,
            issuance: Caller::new()?,
        })
    }

    async fn call(&self, via: &Caller, peer: &Peer, req: Request, timeout: Duration) -> Result<Response> {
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

    /// Verifies a checkpoint and adopts it if it is newer.
    async fn accept(&self, s: &mut Session, cp: &Checkpoint, peer: &Peer) -> Result<()> {
        if let Some((a, _)) = &s.trust.equivocation {
            return Err(Error::Equivocation(a.height()));
        }
        let id = cp.body.configuration_id;
        let position = |t: &Trust| t.chain.iter().position(|m| m.manifest.digest() == id);
        if position(&s.trust).is_none() {
            let req = Request::Manifests { from: s.trust.chain.len() as u64 };
            let Response::Manifests { chain } = self.call(&self.reading, peer, req, READ).await? else {
                return unexpected();
            };
            for m in chain {
                m.verify_successor(&s.trust.chain.last().expect("genesis").manifest)?;
                s.trust.chain.push(m);
            }
        }
        let at = position(&s.trust).ok_or(Error::InvalidProof("unknown configuration".into()))?;
        let manifest = s.trust.chain[at].manifest.clone();
        cp.verify(&manifest)?;
        if cp.height() == 0 {
            return Err(Error::Unavailable("the network has not finalized any height yet".into()));
        }
        let (t, p) = (now(), &manifest.params);
        if cp.body.commit_time > t + p.clock_drift {
            return Err(Error::StaleCheckpoint("checkpoint from the future; check the local clock".into()));
        }
        // Compare against history before freshness: an old conflicting
        // checkpoint is still evidence of equivocation.
        if let Some(last) = s.trust.last.clone() {
            if cp.height() == last.height() && cp.body != last.body {
                warn!(height = cp.height(), "EQUIVOCATION: two finalized checkpoints at one height");
                s.trust.equivocation = Some((last, cp.clone()));
                self.persist(&s.trust)?;
                return Err(Error::Equivocation(cp.height()));
            }
            if cp.height() < last.height() {
                return Err(Error::StaleCheckpoint("older than a checkpoint already seen".into()));
            }
            if cp.height() > last.height() {
                let old_at =
                    s.trust.chain.iter().position(|m| m.manifest.digest() == last.body.configuration_id);
                if old_at > Some(at) || cp.body.commit_time <= last.body.commit_time {
                    return Err(Error::InvalidProof("checkpoint does not extend the known history".into()));
                }
            }
        }
        if t.saturating_sub(cp.body.commit_time) > p.freshness {
            return Err(Error::StaleCheckpoint(format!("checkpoint is {} s old", t - cp.body.commit_time)));
        }
        if let Some(last) = s.trust.last.clone().filter(|l| l.height() < cp.height()) {
            // The delta log must be an extension of the one seen before.
            let (from, to) = (last.height(), cp.height());
            let req = Request::LogConsistency { from, to };
            let Response::LogConsistency { path } = self.call(&self.reading, peer, req, READ).await? else {
                return unexpected();
            };
            ordns_core::log::verify_consistency(from, &last.body.log_root, to, &cp.body.log_root, &path)?;
        }
        if s.trust.last.as_ref().is_none_or(|l| l.height() < cp.height()) {
            s.trust.last = Some(cp.clone());
            self.persist(&s.trust)?;
        }
        Ok(())
    }

    /// Asks several independent readers and adopts the newest checkpoint.
    async fn refresh(&self, s: &mut Session) -> Result<Checkpoint> {
        let mut found = vec![];
        let mut last_err = Error::Unavailable("no readers configured".into());
        // Three at first, and one more whenever progress stalls, so that dead
        // nodes cost a fraction of a second and not their whole timeout.
        let ask = |peer: Peer| async move {
            let req = Request::Root { network_id: self.network_id.clone(), height: None };
            (self.call(&self.reading, &peer, req, Duration::from_secs(3)).await, peer)
        };
        let mut waiting = shuffled(self.dir.readers()).into_iter();
        let mut asks: FuturesUnordered<_> = waiting.by_ref().take(3).map(ask).collect();
        while found.len() < 3 && !asks.is_empty() {
            let answer = tokio::time::timeout(HEDGE, asks.next()).await;
            match answer {
                Ok(Some((Ok(Response::Root { checkpoint, .. }), peer))) => {
                    found.push((checkpoint, peer));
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
        s.responsive = found.iter().map(|(_, p)| p.clone()).collect();
        // With nobody answering, reads would only add up more timeouts.
        if found.is_empty() {
            return Err(last_err);
        }
        // Oldest first: each accepted one then has to extend the previous.
        found.sort_by_key(|(c, _)| c.height());
        for (c, peer) in &found {
            match self.accept(s, c, peer).await {
                Err(e @ Error::Equivocation(_)) => return Err(e),
                Err(e) => last_err = e,
                Ok(()) => {}
            }
        }
        // Good only if the newest one known is itself still fresh.
        let fresh = s
            .trust
            .last
            .clone()
            .filter(|c| now().saturating_sub(c.body.commit_time) <= Self::manifest(s).params.freshness);
        s.refreshed = fresh.is_some().then(Instant::now);
        fresh.ok_or(last_err)
    }

    fn manifest(s: &Session) -> &Manifest {
        &s.trust.chain.last().expect("genesis").manifest
    }

    /// Current verified checkpoint and configuration.
    pub async fn status(&self) -> Result<(Checkpoint, Manifest)> {
        let mut s = self.session.lock().await;
        let cp = self.refresh(&mut s).await?;
        let m = Self::manifest(&s).clone();
        Ok((cp, m))
    }

    // ---- tVOPRF ---------------------------------------------------------

    /// One token per evaluator, if this client should use them. They are
    /// fetched directly, in batches: the evaluators learn who was issued
    /// tokens but, thanks to blinding, not which evaluations they pay for.
    async fn take_tokens(&self, s: &mut Session) -> Vec<Option<Bytes>> {
        let n = self.dir.evaluators.len();
        let wanted = self.opts.oblivious || self.dir.tokens_required;
        if !wanted || self.dir.token_keys.len() != n {
            return vec![None; n];
        }
        let epoch = now() / DAY;
        s.tokens.iter_mut().for_each(|v| v.retain(|t| t.epoch == epoch));
        let empty: Vec<usize> = (0..n).filter(|i| s.tokens[*i].is_empty()).collect();
        let fetch = empty.into_iter().map(|i| async move {
            let pending = Pending::new(&self.network_id, i as u64 + 1, epoch, 32);
            let req = Request::Tokens { blinded: pending.blinded() };
            let key = hex32(&self.dir.token_keys[i]).map_err(internal)?;
            match self.issuance.call(&self.dir.evaluators[i], &req, READ).await? {
                Response::Tokens { evaluated } => Ok((i, pending.finish(key, &evaluated)?)),
                _ => unexpected(),
            }
        });
        for r in futures_util::future::join_all(fetch).await {
            match r {
                Ok((i, t)) => s.tokens[i] = t,
                Err(e) => debug!("no tokens: {e}"),
            }
        }
        s.dirty = true;
        s.tokens.iter_mut().map(|v| v.pop().map(|t| Bytes(t.to_cbor()))).collect()
    }

    fn save_cache(&self, s: &mut Session) {
        let Some(c) = self.opts.cache.as_ref().filter(|_| s.dirty) else { return };
        let material = s.material.iter().map(|((g, n), m)| CachedMaterial {
            generation: *g,
            name: n.clone(),
            index: m.index,
            read_key: m.read_key,
        });
        let contents = CacheContents { material: material.collect(), tokens: s.tokens.clone() };
        match c.store(&contents) {
            Ok(()) => s.dirty = false,
            Err(e) => warn!("cannot write the local cache: {e:#}"),
        }
    }

    /// Queries all evaluators in parallel and keeps the first `t` valid
    /// answers; invalid or missing ones are simply not counted.
    async fn evaluate(&self, s: &mut Session, set: &EvaluatorSet, name: &Name) -> Result<Transcript> {
        let tokens = self.take_tokens(s).await;
        let blinding = Blinding::new(prf_input(&self.network_id, set.generation, name));
        let mut pending: FuturesUnordered<_> = self
            .dir
            .evaluators
            .iter()
            .zip(tokens)
            .map(|(peer, token)| async {
                let req = Request::Eval {
                    suite_id: SUITE_ID,
                    generation: set.generation,
                    point: blinding.blinded,
                    token,
                };
                match self.call(&self.evaluation, peer, req, READ).await? {
                    Response::Evaluated { partial } => {
                        verify_partial(set, &blinding.blinded, &partial)?;
                        Ok(partial)
                    }
                    _ => unexpected(),
                }
            })
            .collect();
        let mut partials: Vec<PartialEval> = vec![];
        while (partials.len() as u64) < set.threshold {
            match pending.next().await {
                Some(Ok(p)) if partials.iter().all(|q| q.evaluator != p.evaluator) => partials.push(p),
                Some(Ok(_)) => debug!("duplicate evaluator index discarded"),
                Some(Err(e)) => debug!("partial evaluation discarded: {e}"),
                None => break,
            }
        }
        drop(pending);
        if (partials.len() as u64) < set.threshold {
            return Err(Error::Unavailable(format!(
                "only {} of the {} required evaluators answered correctly",
                partials.len(),
                set.threshold
            )));
        }
        Ok(Transcript { blinding, evaluators: set.clone(), partials })
    }

    async fn derive(&self, s: &mut Session, set: &EvaluatorSet, name: &Name) -> Result<Material> {
        let key = (set.generation, name.clone());
        if let Some(m) = s.material.get(&key) {
            return Ok(m.clone());
        }
        let m = self.evaluate(s, set, name).await?.material(&self.network_id)?;
        if s.material.len() >= 10_000 {
            s.material.clear();
        }
        s.material.insert(key, m.clone());
        s.dirty = true;
        Ok(m)
    }

    // ---- State reads ----------------------------------------------------

    /// Authenticated read: `None` is a proven absence at that checkpoint.
    async fn read(&self, s: &mut Session, index: &Hash) -> Result<(Option<Envelope>, Checkpoint)> {
        let mut last_err = Error::Unavailable("no readers configured".into());
        // Replicas trail the validators by up to a second; let them catch up.
        let start = Instant::now();
        let mut tried = 0;
        for attempt in 0..6 {
            if attempt > 0 {
                if start.elapsed() > READ {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
            // The lookup has usually just asked: once per lookup is enough.
            let recent = s.refreshed.is_some_and(|t| t.elapsed() < Duration::from_secs(2));
            let min_height = match &s.trust.last {
                Some(cp) if attempt == 0 && recent => cp.height(),
                _ => self.refresh(s).await?.height(),
            };
            let readers =
                shuffled(self.dir.replicas.clone()).into_iter().chain(shuffled(self.dir.validators.clone()));
            let mut readers: Vec<Peer> = readers.collect();
            readers.sort_by_key(|p| !s.responsive.contains(p));
            if self.opts.privacy != Privacy::Direct {
                // Never falls back to a less private read. Replicas first:
                // validators need not offer homomorphic reads.
                let (a, b) = if self.opts.privacy == Privacy::TwoServer {
                    let [a, b, ..] = &readers[..] else {
                        return Err(Error::Unavailable("two-server reads need two replicas".into()));
                    };
                    (a, Some(b))
                } else {
                    readers.sort_by_key(|p| !self.dir.replicas.contains(p));
                    let i = tried % readers.len().max(1);
                    (readers.get(i).ok_or(last_err.clone())?, None)
                };
                tried += 1;
                match self.read_private(s, a, b, index).await {
                    Err(e @ Error::Equivocation(_)) => return Err(e),
                    Err(e) => last_err = e,
                    ok => return ok,
                }
                continue;
            }
            for peer in &readers {
                match self.read_from(s, peer, index, min_height).await {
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

    async fn read_from(
        &self,
        s: &mut Session,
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
        self.accept(s, &checkpoint, peer).await?;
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
        s: &mut Session,
        a: &Peer,
        b: Option<&Peer>,
        index: &Hash,
    ) -> Result<(Option<Envelope>, Checkpoint)> {
        let height = s.trust.last.as_ref().expect("refreshed").height();
        let long = Duration::from_secs(60);
        let Response::PirIndex { cut, row, checkpoint } =
            self.call(&self.reading, a, Request::PirIndex { height }, long).await?
        else {
            return unexpected();
        };
        self.accept(s, &checkpoint, a).await?;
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
            q.recover(&columns, &layout)?
        };
        Ok((layout.open(index, &row)?, checkpoint))
    }

    /// Brings the revocation list to at least the state of `cp`.
    async fn sync_revocations(&self, s: &mut Session, cp: &CheckpointBody) -> Result<()> {
        if s.revoked.root() == cp.revocation_root {
            return Ok(());
        }
        let mut last_err = Error::Unavailable("no readers configured".into());
        for peer in shuffled(self.dir.readers()) {
            let r = async {
                let req = Request::Revocations {};
                let Response::Revocations { list, checkpoint } =
                    self.call(&self.reading, &peer, req, READ).await?
                else {
                    return unexpected();
                };
                self.accept(s, &checkpoint, &peer).await?;
                let mut m = Smt::new(&REVOKED);
                list.iter().for_each(|(k, t)| m.insert(*k, value_digest(t), *t));
                if m.root() != checkpoint.body.revocation_root || checkpoint.height() < cp.height {
                    return Err(Error::InvalidProof("revocation list".into()));
                }
                s.revoked = m;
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

    fn verify_authorization(s: &Session, r: &Record, name: &Name, t: u64) -> Result<()> {
        let corrupt = |x: &str| Error::CorruptRecord(x.into());
        let g = &r.credential;
        if r.canonical_name != *name || !name.is_within(&g.zone_apex) {
            return Err(corrupt("name"));
        }
        let issuer = Self::manifest(s).issuer(&g.issuer_id).ok_or(corrupt("issuer is not admitted"))?;
        if !g.zone_apex.is_within(&issuer.scope) {
            return Err(corrupt("issuer is not competent for the zone"));
        }
        g.verify(&r.network_id, &issuer.public_key, &r.grant_signature)
            .map_err(|e| corrupt(&e.to_string()))?;
        verify_sig(&g.zone_public_key, &r.signing_bytes(), &r.content_signature)
            .map_err(|_| corrupt("content signature"))?;
        if s.revoked.get(&g.revocation_id).is_some() {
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
    async fn lookup(&self, s: &mut Session, name: &Name) -> Result<(Option<Record>, Checkpoint)> {
        if let Some((a, _)) = &s.trust.equivocation {
            return Err(Error::Equivocation(a.height()));
        }
        let fresh = Self::manifest(s).params.freshness;
        if let Some((r, cp)) = s.answers.get(name).filter(|_| !self.opts.fresh) {
            if now().saturating_sub(cp.body.commit_time) <= fresh {
                if let Some(r) = r {
                    Self::verify_authorization(s, r, name, now())?;
                }
                return Ok((r.clone(), cp.clone()));
            }
        }
        let found = self.lookup_network(s, name).await;
        self.save_cache(s);
        let found = found?;
        if s.answers.len() >= 10_000 {
            s.answers.clear();
        }
        s.answers.insert(name.clone(), found.clone());
        Ok(found)
    }

    async fn lookup_network(&self, s: &mut Session, name: &Name) -> Result<(Option<Record>, Checkpoint)> {
        self.refresh(s).await?;
        let m = Self::manifest(s).clone();
        let current = self.derive(s, &m.evaluators, name).await?;
        let (env, cp) = self.read(s, &current.index).await?;
        let (env, material, cp) = match (env, &m.previous_generation) {
            (Some(e), _) => (e, current, cp),
            // Migration window: the new generation is authentically empty.
            (None, Some(p)) if now() < p.readable_until => {
                let old = self.derive(s, &p.evaluators, name).await?;
                match self.read(s, &old.index).await? {
                    (Some(e), cp) => (e, old, cp),
                    (None, cp) => return Ok((None, cp)),
                }
            }
            (None, _) => return Ok((None, cp)),
        };
        let r = open(&env, &material)?;
        self.sync_revocations(s, &cp.body).await?;
        Self::verify_authorization(s, &r, name, now())?;
        Ok((Some(r).filter(|r| !r.tombstone), cp))
    }

    pub async fn resolve(&self, name: &Name, rtype: RrType) -> Result<Resolution> {
        let mut s = self.session.lock().await;
        let (mut name, mut chain) = (name.clone(), Vec::<(Name, RRset)>::new());
        loop {
            let (record, cp) = self.lookup(&mut s, &name).await?;
            let checkpoint = cp.body;
            let Some(r) = record else {
                return Ok(Resolution { answer: Answer::NxDomain { aliases: chain }, checkpoint });
            };
            let t = now();
            let left = r.expires_at.min(r.credential.not_after).saturating_sub(t);
            let clamp = |x: &RRset| RRset { ttl: x.ttl.min(left), ..x.clone() };
            if let Some(x) = r.rrsets.iter().find(|x| x.rtype == rtype) {
                chain.push((name, clamp(x)));
                return Ok(Resolution { answer: Answer::Found { rrsets: chain }, checkpoint });
            }
            let Some(x) = r.rrsets.iter().find(|x| x.rtype == RrType::Cname) else {
                return Ok(Resolution { answer: Answer::NoData { aliases: chain }, checkpoint });
            };
            let RData::Cname(target) = x.values[0].clone() else { unreachable!("validated record") };
            chain.push((name, clamp(x)));
            if chain.iter().any(|(n, _)| *n == target) {
                return Err(Error::CorruptRecord("CNAME loop".into()));
            }
            if chain.len() > MAX_CNAME {
                return Err(Error::CorruptRecord("CNAME chain too long".into()));
            }
            name = target;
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
    async fn submit(&self, s: &mut Session, req: Request) -> Result<(Receipt, Peer)> {
        let mut last_err = Error::Unavailable("no validators configured".into());
        // Whatever this changes, cached answers may predate it.
        s.answers.clear();
        if !self.opts.max_delay.is_zero() {
            let wait = self.opts.max_delay.mul_f64(OsRng.next_u32() as f64 / u32::MAX as f64);
            tokio::time::sleep(wait).await;
        }
        for peer in shuffled(self.dir.validators.clone()) {
            match self.call(&self.submission, &peer, req.clone(), SUBMIT).await {
                Ok(Response::Finalized { receipt }) => {
                    // Another reader may already have shown a newer height.
                    match self.accept(s, &receipt.checkpoint, &peer).await {
                        Ok(()) | Err(Error::StaleCheckpoint(_)) => {}
                        Err(e) => return Err(e),
                    }
                    let known =
                        |m: &&SignedManifest| m.manifest.digest() == receipt.checkpoint.body.configuration_id;
                    let m = s.trust.chain.iter().find(known).ok_or(Error::InvalidProof("receipt".into()))?;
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
        let mut s = self.session.lock().await;
        let mut result = Err(Error::Unavailable("not attempted".into()));
        for _ in 0..3 {
            result = self.try_publish(&mut s, cred, change(now())).await;
            match &result {
                Err(e @ (Error::StaleCheckpoint(_) | Error::Conflict(_))) => {
                    debug!("retrying publication: {e}")
                }
                _ => return result,
            }
        }
        result
    }

    async fn try_publish(&self, s: &mut Session, cred: &ZoneCredential, change: Change) -> Result<Receipt> {
        self.refresh(s).await?;
        let m = Self::manifest(s).clone();
        let transcript = self.evaluate(s, &m.evaluators, &change.name).await?;
        let index = transcript.material(&self.network_id)?.index;
        let (current, cp) = self.read(s, &index).await?;
        self.sync_revocations(s, &cp.body).await?;
        if s.revoked.get(&cred.grant.revocation_id).is_some() {
            return Err(Error::Revoked);
        }
        if s.revoked.root() != cp.body.revocation_root {
            return Err(Error::StaleCheckpoint("revocations changed while reading".into()));
        }
        let position = Position {
            serial: current.as_ref().map_or(1, |e| e.serial + 1),
            previous_hash: current.as_ref().map_or(ZERO, Envelope::digest),
            anchor: cp.body,
            revocation_path: s.revoked.prove(&cred.grant.revocation_id),
        };
        let (mut env, u, w) = prepare_put(&m, cred, &transcript, &position, change)?;
        let proof = self.prove(&m, u, w).await?;
        env.proof_hash = sha256(&proof.0);
        let digest = env.digest();
        let (receipt, _) = self.submit(s, Request::Put { envelope: env, proof }).await?;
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
        let mut s = self.session.lock().await;
        let cp = self.refresh(&mut s).await?;
        let m = Self::manifest(&s).clone();
        // The checkpoint's time is never ahead of the validators' clocks.
        let at = cp.body.commit_time;
        let (event, u, w) = prepare_revoke(&m, key, grant_issuer, grant, grant_signature, at)?;
        let proof = self.prove(&m, u, w).await?;
        let (receipt, _) = self.submit(&mut s, Request::Revoke { event: event.clone(), proof }).await?;
        let path = receipt.path.as_ref().ok_or(Error::InvalidProof("receipt without path".into()))?;
        let root = &receipt.checkpoint.body.revocation_root;
        path.verify(&REVOKED, root, &event.revocation_id, Some(&value_digest(&at)))?;
        Ok(receipt)
    }

    /// Submits a signed configuration change.
    pub async fn govern(&self, manifest: SignedManifest) -> Result<Receipt> {
        let mut s = self.session.lock().await;
        manifest.verify_successor(Self::manifest(&s))?;
        Ok(self.submit(&mut s, Request::Governance { manifest }).await?.0)
    }

    /// One round of cover traffic: an evaluation, a read and, if `submission`,
    /// a dummy publication, each shaped like a real one and equally useless
    /// to whoever watches. Meaningful only through a relay.
    pub async fn cover(&self, submission: bool) -> Result<()> {
        if self.route.is_none() {
            return Err(Error::Unavailable("cover traffic needs the oblivious route".into()));
        }
        let mut s = self.session.lock().await;
        self.refresh(&mut s).await?;
        let m = Self::manifest(&s).clone();
        let label = hex::encode(&random32()[..16]);
        // A random name: evaluators and replicas cannot tell it from others.
        let name = Name::parse(&format!("{label}.invalid"))?;
        let material = self.evaluate(&mut s, &m.evaluators, &name).await?.material(&self.network_id)?;
        let _ = self.read(&mut s, &material.index).await?;
        self.save_cache(&mut s);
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
                let req = Request::Root { network_id: c.network_id.clone(), height: None };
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
