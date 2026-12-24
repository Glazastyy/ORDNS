//! Resolution through the hierarchy: the root zone names the servers and the
//! key of each top-level domain, that zone those of the domains in it, and so
//! on down. Nobody on the way is trusted: every object comes with its path to
//! a root signed by the key that the level above certified.
//!
//! What was once verified stays known. If the servers of the root or of a
//! top-level domain fall silent, the delegations they signed go on holding,
//! with the keys they named, until somebody shows a newer version.

use crate::cache::Clock;
use crate::client::{flatten, leads_on, shuffled, Answer, Basis, Client, Privacy, MAX_CNAME};
use crate::config::{hex32, write_file};
use crate::domain::{Commit, Domain};
use crate::msg::{Request, *};
use crate::net::{Caller, Peer};
use crate::node::now;
use crate::pir::{self, HeQuery};
use crate::zones::{ZoneServer, MAX_GET, MAX_NEWS};
use anyhow::Context;
use futures_util::stream::{FuturesUnordered, StreamExt};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::Hash;
use ordns_core::hierarchy::*;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::rdata::{RData, RrType};
use ordns_core::trie::{Path, Trie};
use ordns_core::tvoprf::{decode_scalar, encode_point, hash_to_group, Blinding};
use ordns_core::types::{Material, RRset};
use ordns_core::{cbor_struct, Error, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

const READ: Duration = Duration::from_secs(5);
/// How long to wait for news of what is known already.
const PATIENCE: Duration = Duration::from_millis(1200);
const LONG: Duration = Duration::from_secs(60);
/// How long to wait for a server before also asking another.
const HEDGE: Duration = Duration::from_millis(300);
/// The longest that anything but a delegation is used without looking again,
/// whatever its TTL: changes reach everybody within this time.
pub const RECHECK: u64 = 60;
/// The same for absences, and for zones kept in this process.
const NEGATIVE: u64 = 30;
const LOCAL: u64 = 2;
/// Pause before asking servers again that did not answer.
const RETRY: u64 = 15;
/// Pause between looks at the root zone.
const ROOT: u64 = 60;
/// Private reads of a zone up to this size fetch all of it.
const SMALL: u64 = 256;
/// Pause between questions to the servers of zones in use, whether there is
/// a new version; and how long a zone counts as in use.
const NEWS: Duration = Duration::from_secs(2);
const IN_USE: u64 = 120;
/// Zones looked after in this way. Others wait for the time in `RECHECK`.
const TRACKED: usize = 100_000;
/// Pause between looks whether there is something to write to disk.
const SAVE: Duration = Duration::from_millis(250);

/// The root zone at a finalized checkpoint.
pub struct Root {
    pub zone: RootZone,
    pub checkpoint: Checkpoint,
    chain: Vec<SignedManifest>,
    /// Namespaces outside the hierarchy.
    pub scopes: Vec<Name>,
    /// Those with a registration authority, migrated or not.
    issued: Vec<Name>,
}

impl Root {
    fn verify(genesis: &SignedManifest, r: Response) -> Result<Self> {
        let Response::RootZone { entries, checkpoint, chain } = r else { return unexpected() };
        let mut last = genesis;
        for m in &chain {
            m.verify_successor(&last.manifest)?;
            last = m;
        }
        let bad = |s: &str| Err(Error::InvalidProof(format!("root zone: {s}")));
        if checkpoint.height() == 0 {
            if checkpoint.body != genesis_checkpoint(&genesis.manifest).body {
                return bad("another genesis");
            }
        } else if checkpoint.body.configuration_id != last.manifest.digest() {
            return bad("unknown configuration");
        } else {
            checkpoint.verify(&last.manifest)?;
        }
        let mut zone = RootZone::default();
        root_apply(&mut zone, &entries)?;
        if zone.root() != checkpoint.body.root_zone {
            return bad("does not match the checkpoint");
        }
        let r = Root::new(zone, checkpoint, vec![], &last.manifest);
        Ok(Root { chain, ..r })
    }

    fn genesis(m: &SignedManifest) -> Result<Self> {
        let (zone, checkpoint) = (m.manifest.root_zone()?, genesis_checkpoint(&m.manifest));
        Ok(Root::new(zone, checkpoint, vec![], &m.manifest))
    }

    fn new(zone: RootZone, checkpoint: Checkpoint, chain: Vec<SignedManifest>, m: &Manifest) -> Self {
        let issued = m.issuers.iter().map(|i| i.scope.clone()).collect();
        Root { zone, checkpoint, chain, scopes: m.migrated_scopes.clone(), issued }
    }

    /// Whether to look for `name` outside the hierarchy when asked for it
    /// explicitly. That includes scopes still to be migrated, which can be
    /// tried out before anybody's resolver depends on them.
    pub fn opaque(&self, name: &Name) -> bool {
        let issued = || self.issued.iter().any(|s| name.is_within(s));
        self.flat(name).is_some() || self.find(name).is_none() && issued()
    }

    pub fn response(&self) -> Result<Response> {
        let one = |e: &(Name, Delegation)| TopLevel { name: e.0.clone(), delegation: Some(e.1.clone()) };
        Ok(Response::RootZone {
            entries: self.zone.iter().map(|(_, _, e)| one(e)).collect(),
            checkpoint: self.checkpoint.clone(),
            chain: self.chain.clone(),
        })
    }

    /// All namespaces that are not left to conventional DNS.
    pub fn names(&self) -> Vec<Name> {
        let top = self.zone.iter().map(|(_, _, e)| e.0.clone()).filter(|n| !self.scopes.contains(n));
        self.scopes.iter().cloned().chain(top).collect()
    }

    /// The scope outside the hierarchy that `name` is in.
    pub fn flat(&self, name: &Name) -> Option<&Name> {
        self.scopes.iter().find(|s| name.is_within(s))
    }

    /// The top-level domain that `name` is in, if this root has it.
    pub fn find(&self, name: &Name) -> Option<&(Name, Delegation)> {
        if self.flat(name).is_some() {
            return None;
        }
        let last = name.labels().last()?;
        let tld = Name::root().child(last).ok()?;
        self.zone.get(&root_key(&tld)).map(|e| &**e)
    }
    fn age(&self) -> (u64, u64) {
        (self.checkpoint.body.root_serial, self.checkpoint.height())
    }
}

/// The root zone last verified, and the search for a newer one.
struct Roots {
    client: Arc<Client>,
    genesis: SignedManifest,
    held: Mutex<HeldRoot>,
    refreshing: tokio::sync::Mutex<()>,
    reading: Caller,
}

#[derive(Default)]
struct HeldRoot {
    root: Option<Arc<Root>>,
    /// When it was last looked for, and whether that brought certainty.
    looked: u64,
    current: bool,
    /// Proof that the root is not to be trusted any more.
    broken: Option<Error>,
    dirty: bool,
}

impl Roots {
    fn held(&self) -> MutexGuard<'_, HeldRoot> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The root zone from a replica in this process, or the last one known.
    /// A newer one is looked for in the background. Only who knows none, or
    /// one long out of date, waits for it, and not for long.
    async fn get(self: &Arc<Self>, renew: bool) -> Result<Arc<Root>> {
        if let Some(node) = &self.client.local {
            let s = node.state();
            let known = self.held().root.clone();
            match known {
                Some(r) if r.checkpoint.body.root_zone == s.tip.body.root_zone => return Ok(r),
                _ if s.height() > 0 => {
                    let r = Arc::new(Root::verify(&self.genesis, node.read(Request::RootZone {})?)?);
                    let mut h = self.held();
                    (h.root, h.dirty) = (Some(r.clone()), true);
                    return Ok(r);
                }
                _ => {}
            }
        }
        let (known, old) = {
            let h = self.held();
            if let Some(e) = &h.broken {
                return Err(e.clone());
            }
            let pause = if !renew {
                ROOT
            } else if h.current {
                2
            } else {
                RETRY
            };
            match &h.root {
                Some(r) if now() < h.looked + pause => return Ok(r.clone()),
                r => (r.clone(), now() > h.looked + 3600),
            }
        };
        let me = self.clone();
        let search = tokio::spawn(async move { me.refresh().await });
        match known {
            Some(r) if !renew && !old => return Ok(r),
            Some(_) => {
                if tokio::time::timeout(PATIENCE, search).await.is_err() {
                    // It goes on, but nobody else waits for it.
                    let mut h = self.held();
                    (h.looked, h.current) = (now(), false);
                }
            }
            None => search.await.map_err(|e| Error::Unavailable(format!("root zone: {e}")))?,
        }
        let h = self.held();
        match &h.broken {
            Some(e) => Err(e.clone()),
            None => Ok(h.root.clone().expect("set by the first search")),
        }
    }

    async fn refresh(&self) {
        let start = now();
        let _turn = self.refreshing.lock().await;
        let known = {
            let h = self.held();
            if h.looked > start {
                // Somebody else just did.
                return;
            }
            h.root.clone()
        };
        // From anybody who has it: it is verified, and the newest counts.
        let peers = self.client.dir.readers().into_iter().chain(self.client.dir.resolvers.clone());
        let ask = |p: Peer| async move {
            let r = self.client.call(&self.reading, &p, Request::RootZone {}, READ).await;
            r.and_then(|r| Root::verify(&self.genesis, r))
        };
        let mut waiting = shuffled(peers.collect()).into_iter().take(16);
        // Who has none does not wait for the checkpoint to ask for it.
        let first = async {
            let mut asks: FuturesUnordered<_> =
                waiting.by_ref().take(if known.is_none() { 3 } else { 0 }).map(ask).collect();
            while let Some(r) = asks.next().await {
                match r {
                    Ok(r) => return Some(Arc::new(r)),
                    Err(e) => debug!("root zone: {e}"),
                }
            }
            None
        };
        let (current, first) = tokio::join!(self.client.refresh(), first);
        let current = match current {
            Ok(cp) => Some(cp),
            Err(e @ Error::Equivocation(_)) => {
                self.held().broken = Some(e);
                return;
            }
            Err(e) => {
                debug!("the root servers do not answer: {e}");
                None
            }
        };
        let is_current =
            |r: &Root| current.as_ref().is_some_and(|c| r.checkpoint.body.root_zone == c.body.root_zone);
        let mut best = known.or(first);
        if !best.as_ref().is_some_and(|r| is_current(r)) {
            let mut asks: FuturesUnordered<_> = waiting.map(ask).collect();
            while let Some(r) = asks.next().await {
                match r {
                    Ok(r) => {
                        let enough = is_current(&r);
                        if best.as_ref().is_none_or(|b| r.age() >= b.age()) {
                            best = Some(Arc::new(r));
                        }
                        if enough {
                            break;
                        }
                    }
                    Err(e) => debug!("root zone: {e}"),
                }
            }
        }
        let best = best.map(Ok).unwrap_or_else(|| {
            warn!("nobody has the root zone; using the one the network was founded with");
            Root::genesis(&self.genesis).map(Arc::new)
        });
        let mut h = self.held();
        (h.looked, h.dirty) = (now(), true);
        match best {
            Ok(r) => (h.current, h.root) = (is_current(&r), Some(r)),
            Err(e) => h.broken = Some(e),
        }
    }
}

/// What a zone holds at one index, verified.
#[derive(Clone)]
struct Piece {
    head: Arc<SignedHead>,
    object: Option<Arc<Object>>,
    /// Missing after private reads, which are verified in another way.
    path: Option<Path>,
    /// When a server last confirmed it.
    checked: u64,
    /// From a copy in this process.
    local: bool,
}

/// Where a walk gets what it reads. All of it is already verified against
/// the delegation given.
#[async_trait::async_trait]
trait Source: Send + Sync {
    async fn materials(&self, d: &Delegation, names: &[Name]) -> Result<Vec<Material>>;
    /// What is at `indexes`, which come as [`needed`] says. An error for
    /// one of them matters only if that one does.
    async fn pieces(&self, d: &Delegation, indexes: &[Hash]) -> Result<Vec<Result<Piece>>>;
    /// How long the piece may be used without looking again, and whether it
    /// is a delegation.
    fn note(&self, _tag: &Hash, _index: &Hash, _ttl: u64, _cut: bool) {}
    /// To learn when this version is no longer the last.
    fn seen(&self, _d: &Delegation, _h: &SignedHead) -> Option<Seen> {
        None
    }
}

/// Which of the indexes of a path matter, given what is known of them. They
/// come in pairs, from the top down: a name, then the wildcard beside it,
/// which counts only if the name does not exist. Nothing counts below a
/// delegation.
fn needed(known: &[Option<Piece>]) -> Vec<bool> {
    let mut out = vec![true; known.len()];
    for i in (0..known.len()).step_by(2) {
        let Some(o) = known[i].as_ref().and_then(|p| p.object.as_ref()) else { continue };
        if o.child.is_some() {
            out[i + 1..].fill(false);
            break;
        }
        out.iter_mut().skip(i + 1).take(1).for_each(|w| *w = false);
    }
    out
}

/// What a resolution found.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    /// Aliases followed and, if there are any, the records asked for.
    pub answer: Vec<(Name, RRset)>,
    pub found: bool,
    pub nxdomain: bool,
    /// The zone that says so, and its SOA if it has one.
    pub zone: Name0,
    pub soa: Option<RRset>,
    pub serial: u64,
    /// When to look again.
    pub until: u64,
    /// When the signatures behind it run out.
    pub deadline: u64,
    /// Where the hierarchy ends and conventional DNS goes on.
    pub legacy: Option<Name>,
    /// Some zone on the way has not been signed again in time, and is used
    /// for its delegation only.
    pub stale: bool,
    /// The versions of the zones that said so.
    pub seen: Vec<Seen>,
    /// The replicated state that said so, for names outside the hierarchy,
    /// and the scope they are in.
    pub basis: Option<(CheckpointBody, Basis)>,
    pub scope: Name0,
}
type Name0 = Option<Name>;

impl Outcome {
    /// Goes on with what the last alias led to.
    fn extend(&mut self, next: Outcome, rtype: RrType) {
        let aliased = rtype.is_address() && self.answer.iter().any(|(_, s)| s.rtype == RrType::ALIAS);
        // Where an ALIAS leads nowhere, its own zone says so.
        if next.found || !aliased {
            (self.zone, self.soa, self.serial) = (next.zone, next.soa, next.serial);
            (self.scope, self.nxdomain) = (next.scope, next.nxdomain);
        }
        self.found = next.found;
        self.legacy = next.legacy;
        self.answer.extend(next.answer);
        self.until = self.until.min(next.until);
        self.deadline = self.deadline.min(next.deadline);
        self.stale |= next.stale;
        self.seen.extend(next.seen);
        self.basis = match (self.basis.take(), next.basis) {
            (Some((c, mut b)), Some((d, o))) => {
                b.merge(o);
                Some((if c.height <= d.height { c } else { d }, b))
            }
            (a, b) => a.or(b),
        };
    }
}

enum Next {
    Done,
    Alias(Name),
}

struct Walk<'a> {
    src: &'a dyn Source,
    root: &'a Root,
    rtype: RrType,
    now: u64,
    out: Outcome,
    /// The zone of the first ALIAS, which answers if that leads nowhere.
    aliased: Option<(Delegation, Name)>,
}

/// A name of a zone, looked at only if it matters.
struct Found {
    name: Name,
    material: Material,
    piece: Result<Piece>,
}

impl Walk<'_> {
    async fn run(mut self, name: &Name) -> Result<Outcome> {
        let mut name = name.clone();
        let mut seen = vec![];
        for _ in 0..=MAX_CNAME {
            match self.follow(&name).await? {
                Next::Done => {
                    if let Some((d, apex)) = self.aliased.take().filter(|_| !self.out.found) {
                        self.out.nxdomain = false;
                        self.negative(&d, &apex).await?;
                    }
                    return Ok(self.out);
                }
                Next::Alias(to) => {
                    seen.push(std::mem::replace(&mut name, to));
                    if seen.contains(&name) {
                        return Err(Error::CorruptRecord("alias loop".into()));
                    }
                }
            }
        }
        Err(Error::CorruptRecord("chain of aliases too long".into()))
    }

    async fn look(&self, d: &Delegation, names: Vec<Name>) -> Result<Vec<Found>> {
        let materials = self.src.materials(d, &names).await?;
        let indexes: Vec<Hash> = materials.iter().map(|m| m.index).collect();
        let pieces = self.src.pieces(d, &indexes).await?;
        let all = names.into_iter().zip(materials).zip(pieces);
        Ok(all.map(|((name, material), piece)| Found { name, material, piece }).collect())
    }

    /// Opens an object, or notes its absence.
    fn open(&mut self, d: &Delegation, f: &Found) -> Result<Option<Content>> {
        let p = f.piece.as_ref().map_err(Clone::clone)?;
        let c = p.object.as_ref().map(|o| o.open(&d.zone_id, &f.material, &f.name)).transpose()?;
        let cut = c.as_ref().and_then(|c| c.delegation.as_ref());
        if p.head.expired(self.now) {
            // Only what it had delegated outlives its signature.
            if cut.is_none() {
                return Err(Error::Expired("the zone has not been signed again in time".into()));
            }
            self.out.stale = true;
        }
        let mut ttl = match (&c, cut) {
            (_, Some(d)) => d.ttl.clamp(5, 86_400),
            (Some(c), _) if !c.rrsets.is_empty() => {
                c.rrsets.iter().map(|s| s.ttl).min().unwrap_or(0).clamp(1, RECHECK)
            }
            _ => NEGATIVE,
        };
        if p.local {
            ttl = LOCAL;
        } else {
            self.src.note(&p.head.head.tag(), &f.material.index, ttl, cut.is_some());
        }
        self.out.until = self.out.until.min((p.checked + ttl).max(self.now + ttl.min(5)));
        if cut.is_none() {
            self.out.deadline = self.out.deadline.min(p.head.head.expires);
            self.out.serial = p.head.head.serial;
            if let Some(s) = self.src.seen(d, &p.head) {
                if !self.out.seen.iter().any(|x| Arc::ptr_eq(&x.zone, &s.zone)) {
                    self.out.seen.push(s);
                }
            }
        }
        Ok(c)
    }

    async fn follow(&mut self, name: &Name) -> Result<Next> {
        let Some((tld, d)) = self.root.find(name) else {
            self.out.legacy = Some(name.clone());
            return Ok(Next::Done);
        };
        let (mut apex, mut d) = (tld.clone(), d.clone());
        'zone: loop {
            let mut path: Vec<Name> = vec![];
            let mut n = Some(name.clone()).filter(|n| *n != apex);
            while let Some(x) = n {
                n = x.parent().filter(|p| *p != apex);
                path.push(x);
            }
            path.reverse();
            if path.is_empty() {
                let f = self.look(&d, vec![apex.clone()]).await?;
                let c = self.open(&d, &f[0])?;
                return self.finish(&d, &apex, name, c).await;
            }
            // Right below a top-level domain there is hardly anything but
            // delegations; further down, all levels are asked for at once.
            let mut width = if apex.labels().count() == 1 { 1 } else { 8 };
            let mut rest = &path[..];
            while !rest.is_empty() {
                let (now, later) = rest.split_at(width.min(rest.len()));
                (rest, width) = (later, 8);
                let mut names = vec![];
                for n in now {
                    names.push(n.clone());
                    let above = n.parent().expect("below the apex");
                    names.push(above.child(b"*").unwrap_or_else(|_| n.clone()));
                }
                let found = self.look(&d, names).await?;
                for f in found.chunks(2) {
                    let n = &f[0].name;
                    let Some(c) = self.open(&d, &f[0])? else {
                        // Nothing here means nothing below either.
                        return match self.open(&d, &f[1])? {
                            Some(c) => self.finish(&d, &apex, name, Some(c)).await,
                            None => {
                                self.out.nxdomain = true;
                                self.negative(&d, &apex).await
                            }
                        };
                    };
                    let here = n == name;
                    // The parent answers for DS, the child for the rest.
                    if !(here && self.rtype == RrType::DS) {
                        if let Some(child) = c.delegation {
                            (apex, d) = (n.clone(), child);
                            continue 'zone;
                        }
                        if c.set(RrType::NS).is_some() {
                            self.out.legacy = Some(name.clone());
                            return Ok(Next::Done);
                        }
                    }
                    if here {
                        return self.finish(&d, &apex, name, Some(c)).await;
                    }
                    if let Some(s) = c.set(RrType::DNAME) {
                        let to = name.rebase(n, &s.values[0].target().expect("DNAME"));
                        let to = to.or(Err(Error::CorruptRecord("DNAME makes the name too long".into())))?;
                        let alias =
                            RRset { rtype: RrType::CNAME, ttl: s.ttl, values: vec![RData::cname(&to)] };
                        self.out.answer.push((n.clone(), s.clone()));
                        self.out.answer.push((name.clone(), alias));
                        return Ok(Next::Alias(to));
                    }
                }
            }
            unreachable!("the last name of the path is the one asked for");
        }
    }

    /// The answer at a name that exists.
    async fn finish(&mut self, d: &Delegation, apex: &Name, name: &Name, c: Option<Content>) -> Result<Next> {
        let sets = c.map(|c| c.rrsets).unwrap_or_default();
        self.out.zone = Some(apex.clone());
        let any = self.rtype == RrType::ANY;
        let before = self.out.answer.len();
        for s in sets.iter().filter(|s| any || s.rtype == self.rtype) {
            self.out.answer.push((name.clone(), s.clone()));
        }
        if self.out.answer.len() > before {
            self.out.found = true;
            return Ok(Next::Done);
        }
        if let Some(s) = sets.iter().find(|s| leads_on(s, self.rtype)) {
            self.out.answer.push((name.clone(), s.clone()));
            if s.rtype == RrType::ALIAS && self.aliased.is_none() {
                self.aliased = Some((d.clone(), apex.clone()));
            }
            return Ok(Next::Alias(s.values[0].target().expect("alias")));
        }
        self.negative(d, apex).await
    }

    async fn negative(&mut self, d: &Delegation, apex: &Name) -> Result<Next> {
        self.out.zone = Some(apex.clone());
        let f = self.look(d, vec![apex.clone()]).await?;
        let c = self.open(d, &f[0])?;
        self.out.soa = c.and_then(|c| c.set(RrType::SOA).cloned());
        Ok(Next::Done)
    }
}

// ---- Evaluation of names --------------------------------------------------

/// Checks an evaluation of `names` under the key of the zone, whoever did it.
fn unblind(d: &Delegation, n: &Naming, names: &[Name], e: &Evaluation) -> Result<Vec<Material>> {
    if e.blinding.len() != names.len() || e.parts.len() as u64 != n.set.threshold {
        return Err(Error::InvalidProof("evaluation of other names".into()));
    }
    let blinding = names.iter().zip(&e.blinding).map(|(name, r)| {
        let (x, r) = (zone_input(&d.zone_id, n.set.generation, name), decode_scalar(r)?);
        let blinded = encode_point(&(hash_to_group(&x) * r));
        Ok(Blinding { x, r, blinded })
    });
    let blinding = blinding.collect::<Result<Vec<_>>>()?;
    let points: Vec<_> = blinding.iter().map(|b| b.blinded).collect();
    let parts = e.parts.iter().map(|p| ordns_core::batch::verify(&n.set, &points, p));
    let parts = parts.collect::<Result<Vec<_>>>()?;
    let ys = ordns_core::batch::finish(&n.set, &blinding, &parts)?;
    Ok(ys.iter().map(|y| zone_material(&d.zone_id, n.set.generation, y)).collect())
}

/// Goes through recorded evidence.
struct Replay {
    pieces: HashMap<(Hash, Hash), Piece>,
    evaluations: Mutex<Vec<(Hash, Evaluation)>>,
}

impl Replay {
    fn new(network_id: &str, e: Evidence, now: u64) -> Result<Self> {
        let mut heads = vec![];
        for h in e.heads {
            let tag = h.head.tag();
            h.verify(network_id, &tag, now)?;
            heads.push((tag, Arc::new(h)));
        }
        let mut pieces = HashMap::new();
        for x in e.exhibits {
            let head = usize::try_from(x.head).ok().and_then(|i| heads.get(i));
            let (tag, head) = head.ok_or(Error::Malformed("evidence".into()))?;
            check(head, &x.index, x.object.as_ref(), &x.path)?;
            let object = x.object.map(Arc::new);
            let p = Piece { head: head.clone(), object, path: Some(x.path), checked: now, local: false };
            pieces.insert((*tag, x.index), p);
        }
        Ok(Replay { pieces, evaluations: Mutex::new(e.evaluations) })
    }
}

fn check(head: &SignedHead, index: &Hash, object: Option<&Object>, path: &Path) -> Result<()> {
    if object.is_some_and(|o| o.index != *index) {
        return Err(Error::InvalidProof("another object than asked for".into()));
    }
    path.verify(&head.head.root, index, object.map(Object::digest).as_ref())
}

/// A server with another idea of who evaluates the names than its parent.
fn check_naming(d: &Delegation, h: &SignedHead) -> Result<()> {
    if h.head.naming != naming_id(d.set()) {
        return Err(Error::StaleCheckpoint("the zone has changed the evaluation of its names".into()));
    }
    Ok(())
}

#[async_trait::async_trait]
impl Source for Replay {
    async fn materials(&self, d: &Delegation, names: &[Name]) -> Result<Vec<Material>> {
        let Some(n) = &d.naming else {
            return Ok(names.iter().map(|n| open_material(&d.zone_id, n)).collect());
        };
        let next = {
            let mut all = self.evaluations.lock().unwrap();
            let i = all.iter().position(|(z, _)| *z == d.zone_id);
            i.map(|i| all.remove(i).1)
        };
        unblind(d, n, names, &next.ok_or(Error::InvalidProof("evidence lacks an evaluation".into()))?)
    }
    async fn pieces(&self, d: &Delegation, indexes: &[Hash]) -> Result<Vec<Result<Piece>>> {
        let tag = d.tag();
        let get = |i: &Hash| {
            let p = self.pieces.get(&(tag, *i)).cloned();
            let p = p.ok_or(Error::InvalidProof("evidence lacks an object".into()))?;
            check_naming(d, &p.head).map(|_| p)
        };
        Ok(indexes.iter().map(get).collect())
    }
}

// ---- The network ----------------------------------------------------------

struct Held {
    piece: Piece,
    until: u64,
}

cbor_struct! {
#[derive(Clone)]
pub struct KeptCut {
    pub tag: [u8; 32],
    pub head: SignedHead,
    pub object: Object,
    pub path: Option<Path>,
    pub checked: u64,
    pub until: u64,
}
}
cbor_struct! {
#[derive(Clone)]
pub struct KeptName {
    pub zone_id: [u8; 32],
    pub generation: u64,
    pub name: Name,
    pub index: [u8; 32],
    pub read_key: [u8; 32],
}
}
cbor_struct! {
/// What outlives the process, so that nothing depends on the servers above
/// a zone being there when it starts again.
#[derive(Clone, Default)]
pub struct Kept {
    pub root: Option<(Vec<TopLevel>, (Checkpoint, Vec<SignedManifest>))>,
    /// When the root zone was last confirmed or looked for.
    pub looked: u64,
    pub cuts: Vec<KeptCut>,
    pub names: Vec<KeptName>,
    pub serials: Vec<([u8; 32], u64)>,
}
}
const KEPT_AAD: &[u8] = b"ORDNS/resolver-memory/v1";

/// Evidence, how long to give it out, and what it rests on.
type Proof = (u64, Vec<Seen>, Arc<Evidence>);
type Copy = (u64, Arc<SignedHead>, Trie<Arc<Object>>);

/// A zone that somebody asks about.
#[derive(Default)]
pub struct Tracked {
    used: AtomicU64,
    /// The highest serial signed by its key that we have seen.
    newest: AtomicU64,
}

/// A version of a zone that something was read from.
#[derive(Clone)]
pub struct Seen {
    zone: Arc<Tracked>,
    serial: u64,
}

impl Seen {
    /// Whether no later version is known. Asking keeps the zone in use.
    pub fn current(&self, now: u64) -> bool {
        if self.zone.used.load(Relaxed) != now {
            self.zone.used.store(now, Relaxed);
        }
        self.zone.newest.load(Relaxed) <= self.serial
    }
}

impl std::fmt::Debug for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "version {}", self.serial)
    }
}

struct Memory {
    pieces: Clock<(Hash, Hash), Held>,
    /// Delegations, apart: other names never push them out.
    cuts: Clock<(Hash, Hash), Held>,
    names: Clock<(Hash, u64, Name), Material>,
    /// For evidence only, whole as they were made.
    evaluations: Clock<(Hash, u64, Vec<Name>), Arc<Evaluation>>,
    proofs: Clock<(Name, u16), Proof>,
    /// Zones in use, looked after by [`Resolver::watch`].
    tracked: HashMap<Hash, (Arc<Tracked>, Vec<Endpoint>)>,
    /// Highest serial seen of each zone and that version's signature.
    serials: Clock<Hash, (u64, [u8; 64])>,
    /// Zones without a server that answers, and when to ask again.
    down: HashMap<Hash, u64>,
    /// Servers that lately did not answer.
    slow: HashMap<Peer, Instant>,
    /// How long servers take to answer, averaged.
    speed: Clock<Peer, Duration>,
    /// Small zones fetched whole, for private reads.
    copies: Clock<Hash, Copy>,
    dirty: bool,
    /// Not to be written to disk again before then.
    save_after: Instant,
}

pub struct Resolver {
    pub client: Arc<Client>,
    /// Zones replicated in this process.
    /// Weak, because it holds this resolver.
    local: Weak<ZoneServer>,
    roots: Arc<Roots>,
    memory: Mutex<Memory>,
    /// Whether [`Resolver::watch`] takes care of what is to be saved.
    watched: AtomicBool,
    /// Whether private addresses are fine: in a network that uses them.
    lab: bool,
    // Apart, so that servers cannot link evaluations to reads.
    reading: Caller,
    evaluation: Caller,
}

fn private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            let shared = a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64;
            a.is_loopback()
                || a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || shared
                || a.is_multicast()
                || a.is_broadcast()
        }
        IpAddr::V6(a) => {
            let s = a.segments()[0];
            a.is_loopback()
                || a.is_unspecified()
                || a.is_multicast()
                || s & 0xfe00 == 0xfc00
                || s & 0xffc0 == 0xfe80
        }
    }
}

/// Whether to look at what is known already once more.
#[derive(Clone, Copy, PartialEq)]
enum Renew {
    /// When its time has come.
    Due,
    /// Unless that happened a moment ago.
    Soon,
    Always,
}

struct Live<'a> {
    r: &'a Resolver,
    renew: Renew,
    record: Option<Mutex<Evidence>>,
}

impl Resolver {
    pub fn new(client: Arc<Client>, local: Option<&Arc<ZoneServer>>) -> anyhow::Result<Self> {
        let genesis = client.dir.genesis()?;
        let names = if client.opts.names == 0 { 100_000 } else { client.opts.names };
        let mut memory = Memory {
            pieces: Clock::new(names),
            cuts: Clock::new(names),
            names: Clock::new(names),
            evaluations: Clock::new(10_000),
            proofs: Clock::new(10_000),
            tracked: HashMap::new(),
            serials: Clock::new(names),
            down: HashMap::new(),
            slow: HashMap::new(),
            speed: Clock::new(100_000),
            copies: Clock::new(256),
            dirty: false,
            save_after: Instant::now(),
        };
        let (mut root, mut looked) = (None, 0);
        match Self::load(&client) {
            Ok(k) => {
                for c in k.cuts {
                    let index = c.object.index;
                    let (head, object) = (Arc::new(c.head), Some(Arc::new(c.object)));
                    let piece = Piece { head, object, path: c.path, checked: c.checked, local: false };
                    memory.cuts.insert((c.tag, index), Held { piece, until: c.until });
                }
                for n in k.names {
                    let m = Material { index: n.index, read_key: n.read_key };
                    memory.names.insert((n.zone_id, n.generation, n.name), m);
                }
                k.serials.into_iter().for_each(|(t, s)| memory.serials.insert(t, (s, [0; 64])));
                if let Some((entries, (checkpoint, chain))) = k.root {
                    let r = Root::verify(&genesis, Response::RootZone { entries, checkpoint, chain });
                    root = r.ok().map(Arc::new);
                    looked = k.looked.min(now());
                }
            }
            Err(e) => warn!("starting without what was known before: {e:#}"),
        }
        let lab = client.dir.targets().iter().any(|p| private(p.addr.ip()));
        let held = Mutex::new(HeldRoot { root, looked, ..HeldRoot::default() });
        let (refreshing, reading) = (Default::default(), Caller::new()?);
        let roots = Roots { client: client.clone(), genesis, held, refreshing, reading };
        Ok(Resolver {
            roots: Arc::new(roots),
            client,
            local: local.map(Arc::downgrade).unwrap_or_default(),
            memory: Mutex::new(memory),
            watched: AtomicBool::new(false),
            lab,
            reading: Caller::new()?,
            evaluation: Caller::new()?,
        })
    }

    fn load(client: &Client) -> anyhow::Result<Kept> {
        let Some(c) = &client.opts.cache else { return Ok(Kept::default()) };
        let f = c.file.with_extension("zones");
        if !f.exists() {
            return Ok(Kept::default());
        }
        let plain = crate::secret::open(&c.key()?, KEPT_AAD, &std::fs::read(&f)?)?;
        Ok(Kept::from_cbor(&plain)?)
    }

    /// Writes what is to outlive the process.
    pub fn save(&self, at_once: bool) {
        let Some(c) = &self.client.opts.cache else { return };
        let start = Instant::now();
        let kept = {
            let mut m = self.memory();
            let (root, looked) = {
                let mut h = self.roots.held();
                m.dirty |= std::mem::take(&mut h.dirty);
                (h.root.clone(), h.looked)
            };
            if !m.dirty || !at_once && Instant::now() < m.save_after {
                return;
            }
            m.dirty = false;
            let cut = |((tag, _), h): (&(Hash, Hash), &Held)| {
                Some(KeptCut {
                    tag: *tag,
                    head: (*h.piece.head).clone(),
                    object: (**h.piece.object.as_ref()?).clone(),
                    path: h.piece.path.clone(),
                    checked: h.piece.checked,
                    until: h.until,
                })
            };
            let name = |((z, g, n), x): (&(Hash, u64, Name), &Material)| KeptName {
                zone_id: *z,
                generation: *g,
                name: n.clone(),
                index: x.index,
                read_key: x.read_key,
            };
            let root = root.and_then(|r| match r.response() {
                Ok(Response::RootZone { entries, checkpoint, chain }) => Some((entries, (checkpoint, chain))),
                _ => None,
            });
            Kept {
                root,
                looked,
                cuts: m.cuts.iter().filter_map(cut).collect(),
                names: m.names.iter().map(name).collect(),
                serials: m.serials.iter().map(|(t, s)| (*t, s.0)).collect(),
            }
        };
        let write = || {
            let plain = zeroize::Zeroizing::new(kept.to_cbor());
            let sealed = crate::secret::seal(&c.key()?, KEPT_AAD, &plain);
            write_file(&c.file.with_extension("zones"), &sealed, true)
        };
        if let Err(e) = write() {
            warn!("cannot store what is known of the zones: {e:#}");
        }
        // The larger it is, the less often: at most a twentieth of the time.
        self.memory().save_after = Instant::now() + start.elapsed() * 20;
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A server as a peer, unless its address leads into somebody's network.
    pub fn reachable(&self, e: &Endpoint) -> Option<Peer> {
        let addr: SocketAddr = e.addr.parse().ok()?;
        (self.lab || !private(addr.ip())).then(|| Peer { addr, cert_sha256: hex::encode(e.cert) })
    }

    /// The newest root zone that can be had; see [`Roots`].
    pub async fn root(&self, renew: bool) -> Result<Arc<Root>> {
        self.roots.get(renew).await
    }

    // ---- Resolution -----------------------------------------------------

    async fn walk(&self, live: &Live<'_>, name: &Name, rtype: RrType) -> Result<Outcome> {
        let root = self.root(live.renew != Renew::Due).await?;
        self.replay(live, &root, name, rtype).await
    }

    async fn replay(&self, src: &dyn Source, root: &Root, name: &Name, rtype: RrType) -> Result<Outcome> {
        let t = now();
        let out = Outcome { until: t + RECHECK, deadline: u64::MAX, ..Outcome::default() };
        Walk { src, root, rtype, now: t, out, aliased: None }.run(name).await
    }

    /// Follows aliases wherever they lead, in the hierarchy or outside it,
    /// up to where conventional DNS goes on. There, the last of the answer is
    /// the alias that led to it.
    pub async fn resolve(&self, name: &Name, rtype: RrType) -> Result<Outcome> {
        let root = self.root(false).await?;
        let mut out = match root.opaque(name) {
            true => self.outside(&root, name, rtype).await?,
            false => self.within(name, rtype).await?,
        };
        let mut seen = vec![name.clone()];
        while let Some(to) = out.legacy.clone() {
            let next = match (root.flat(&to), out.basis.is_some() && root.find(&to).is_some()) {
                _ if seen.last() == Some(&to) => break,
                (Some(_), _) => self.outside(&root, &to, rtype).await?,
                // The hierarchy itself has said that it goes no further.
                (None, true) if out.zone.is_none() => self.within(&to, rtype).await?,
                _ => break,
            };
            if seen.contains(&to) {
                return Err(Error::CorruptRecord("alias loop".into()));
            }
            if seen.len() > MAX_CNAME {
                return Err(Error::CorruptRecord("chain of aliases too long".into()));
            }
            seen.push(to);
            out.extend(next, rtype);
        }
        if out.legacy.is_none() {
            flatten(&mut out.answer, rtype, out.found);
        } else if let Some(i) = out.answer.iter().position(|(_, s)| s.rtype == RrType::ALIAS) {
            let ttl = out.answer[i..].iter().map(|(_, s)| s.ttl).min();
            out.answer.truncate(i + 1);
            out.answer[i].1.ttl = ttl.unwrap_or(0);
        }
        Ok(out)
    }

    /// Resolves outside the hierarchy, until an alias leaves that.
    async fn outside(&self, root: &Root, name: &Name, rtype: RrType) -> Result<Outcome> {
        let r = self.client.follow(name, rtype, |n| root.opaque(n)).await?;
        let (found, nx, answer) = match r.answer {
            Answer::Found { rrsets } => (true, false, rrsets),
            Answer::NoData { aliases } => (false, false, aliases),
            Answer::NxDomain { aliases } => (false, true, aliases),
        };
        let last = answer.last().and_then(|(_, s)| s.values[0].target()).unwrap_or_else(|| name.clone());
        let alias = answer.iter().find(|(_, s)| s.rtype == RrType::ALIAS && rtype.is_address());
        let scope = root.flat(alias.map_or(&last, |a| &a.0)).cloned();
        Ok(Outcome {
            found,
            // The scope itself exists, or nothing below it could.
            nxdomain: nx && alias.is_none() && scope.as_ref() != Some(&last),
            until: r.basis.until,
            deadline: r.basis.until,
            basis: Some((r.checkpoint, r.basis)),
            legacy: r.onward,
            scope,
            answer,
            ..Outcome::default()
        })
    }

    /// Resolves in the hierarchy, until an alias leaves that.
    async fn within(&self, name: &Name, rtype: RrType) -> Result<Outcome> {
        let c = &self.client;
        if c.opts.via || c.route.is_some() {
            return self.resolve_via(name, rtype).await;
        }
        let mut live =
            Live { r: self, renew: if c.opts.fresh { Renew::Soon } else { Renew::Due }, record: None };
        let mut r = self.walk(&live, name, rtype).await;
        if r.is_err() && live.renew == Renew::Due {
            // Perhaps a zone moved to other servers or to another key.
            live.renew = Renew::Soon;
            r = self.walk(&live, name, rtype).await;
        }
        if r.is_err() && !c.dir.resolvers.is_empty() && c.opts.privacy == Privacy::Direct {
            // Others may still have what its servers no longer give.
            if let Ok(o) = self.resolve_via(name, rtype).await {
                r = Ok(o);
            }
        }
        if !self.watched.load(Relaxed) {
            self.save(false);
        }
        r
    }

    /// Resolves and returns everything it took, for others to verify.
    pub async fn prove(&self, name: &Name, rtype: u64) -> Result<Evidence> {
        let rtype = match u16::try_from(rtype).map(RrType) {
            Ok(t) if t.is_data() || t == RrType::ANY => t,
            _ => return Err(Error::Malformed("record type".into())),
        };
        let key = (name.clone(), rtype.0);
        let t = now();
        let known = self.memory().proofs.get(&key).cloned();
        if let Some((.., e)) =
            known.filter(|(until, seen, _)| t < *until && seen.iter().all(|s| s.current(t)))
        {
            return Ok((*e).clone());
        }
        let empty = || Evidence { heads: vec![], exhibits: vec![], evaluations: vec![] };
        let mut live = Live { r: self, renew: Renew::Due, record: Some(Mutex::new(empty())) };
        let mut r = self.walk(&live, name, rtype).await;
        if r.is_err() {
            live = Live { r: self, renew: Renew::Soon, record: Some(Mutex::new(empty())) };
            r = self.walk(&live, name, rtype).await;
        }
        if !self.watched.load(Relaxed) {
            self.save(false);
        }
        let e = live.record.expect("recording").into_inner().unwrap();
        let r = r?;
        self.memory().proofs.insert(key, (r.until, r.seen, Arc::new(e.clone())));
        Ok(e)
    }

    /// Has a public resolver do the work, and goes through its evidence.
    async fn resolve_via(&self, name: &Name, rtype: RrType) -> Result<Outcome> {
        let mut last = Error::Unavailable("the directory lists no resolver".into());
        for renew in [false, true] {
            let root = self.root(renew).await?;
            if root.find(name).is_none() {
                return self
                    .replay(&Live { r: self, renew: Renew::Due, record: None }, &root, name, rtype)
                    .await;
            }
            for p in shuffled(self.client.dir.resolvers.clone()) {
                let r = async {
                    let req = Request::Resolve { name: name.clone(), rtype: rtype.0.into() };
                    let Response::Evidence { evidence } =
                        self.client.call(&self.reading, &p, req, LONG).await?
                    else {
                        return unexpected();
                    };
                    let src = Replay::new(&self.client.network_id, evidence, now())?;
                    for ((tag, _), piece) in &src.pieces {
                        self.newest(tag, &piece.head)?;
                    }
                    self.replay(&src, &root, name, rtype).await
                };
                match r.await {
                    Ok(o) => return Ok(o),
                    Err(e) => {
                        debug!(peer = %p.addr, "resolver: {e}");
                        last = e;
                    }
                }
            }
        }
        Err(last)
    }

    /// Follows delegations down to the zone `name` itself. The links prove
    /// them to others.
    pub async fn delegation(&self, name: &Name) -> Result<(Delegation, Vec<Link>)> {
        let absent = || Error::Unavailable(format!("{name} is not delegated"));
        let root = self.root(true).await?;
        let live = Live { r: self, renew: Renew::Always, record: None };
        let (mut apex, mut d) = root.find(name).cloned().ok_or_else(absent)?;
        let mut links = vec![];
        while apex != *name {
            let mut n = name.clone();
            let mut path = vec![];
            while n != apex {
                let p = n.parent().ok_or_else(absent)?;
                path.push(std::mem::replace(&mut n, p));
            }
            let mut found = None;
            for n in path.into_iter().rev() {
                let m = live.materials(&d, std::slice::from_ref(&n)).await?;
                let p = live.pieces(&d, &[m[0].index]).await?.remove(0)?;
                let o = p.object.clone().ok_or_else(absent)?;
                if let Some(child) = o.open(&d.zone_id, &m[0], &n)?.delegation {
                    let path = p.path.ok_or_else(absent)?;
                    links.push(Link { head: (*p.head).clone(), object: (*o).clone(), path });
                    found = Some((n, child));
                    break;
                }
            }
            (apex, d) = found.ok_or_else(absent)?;
        }
        Ok((d, links))
    }

    /// Accepts a signed version unless a later one of the zone was seen.
    fn newest(&self, tag: &Hash, h: &SignedHead) -> Result<()> {
        let mut m = self.memory();
        let seen = m.serials.get(tag).map_or(0, |s| s.0);
        if h.head.serial < seen {
            return Err(Error::StaleCheckpoint(format!("serial {}, but {seen} was seen", h.head.serial)));
        }
        if h.head.serial > seen {
            m.serials.insert(*tag, (h.head.serial, h.signature));
            m.dirty = true;
            if let Some((z, _)) = m.tracked.get(tag) {
                z.newest.fetch_max(h.head.serial, Relaxed);
            }
        }
        Ok(())
    }

    fn known(&self, tag: &Hash, h: &SignedHead) -> bool {
        self.memory().serials.get(tag).is_some_and(|s| *s == (h.head.serial, h.signature))
    }

    // ---- News -----------------------------------------------------------

    fn track(&self, d: &Delegation, serial: u64) -> Option<Seen> {
        // Asking about a zone would tell its servers what is hidden from them.
        if self.client.opts.privacy != Privacy::Direct || self.client.route.is_some() {
            return None;
        }
        let (mut m, tag) = (self.memory(), d.tag());
        let full = m.tracked.len() >= TRACKED;
        let zone = match m.tracked.get(&tag) {
            Some((z, _)) => z.clone(),
            None if full => return None,
            None => {
                let z = Arc::new(Tracked::default());
                m.tracked.insert(tag, (z.clone(), d.servers.clone()));
                z
            }
        };
        zone.used.store(now(), Relaxed);
        zone.newest.fetch_max(serial, Relaxed);
        Some(Seen { zone, serial })
    }

    /// Asks the servers of the zones in use for new versions, all zones of a
    /// server at once, for as long as the resolver exists. So a change is
    /// noticed within seconds, whatever the TTL.
    pub async fn watch(me: Weak<Self>) {
        // Once is enough, whoever else asks for it.
        if me.upgrade().is_none_or(|r| r.watched.swap(true, Relaxed)) {
            return;
        }
        loop {
            match me.upgrade() {
                Some(r) => r.look_for_news().await,
                None => return,
            }
            // Soon, or what was learned dies with the process.
            for _ in 0..NEWS.as_millis() / SAVE.as_millis() {
                tokio::time::sleep(SAVE).await;
                let Some(r) = me.upgrade() else { return };
                let _ = tokio::task::spawn_blocking(move || r.save(false)).await;
            }
        }
    }

    async fn look_for_news(&self) {
        let mut servers: HashMap<Peer, Vec<(Hash, u64)>> = HashMap::new();
        {
            let (mut m, t) = (self.memory(), now());
            m.tracked.retain(|_, (z, _)| t < z.used.load(Relaxed) + IN_USE);
            for (tag, (z, at)) in &m.tracked {
                // Another server each time: some may lag behind.
                let all = shuffled(at.iter().filter_map(|e| self.reachable(e)).collect());
                if let Some(p) = all.into_iter().find(|p| !m.slow.contains_key(p)) {
                    servers.entry(p).or_default().push((*tag, z.newest.load(Relaxed)));
                }
            }
        }
        let mut asks = vec![];
        for (p, zones) in servers {
            asks.extend(zones.chunks(MAX_NEWS).map(|c| self.news(p.clone(), c.to_vec())));
        }
        futures_util::stream::iter(asks).buffer_unordered(64).collect::<()>().await;
    }

    async fn news(&self, p: Peer, known: Vec<(Hash, u64)>) {
        let req = Request::ZoneNews { known: known.clone() };
        let Ok(Response::ZoneNews { changed }) = self.reading.call(&p, &req, READ).await else { return };
        let mut heads = vec![];
        for i in changed.into_iter().take(known.len()) {
            let zone = usize::try_from(i).ok().and_then(|i| known.get(i));
            heads.extend(zone.map(|(tag, _)| self.confirm(&p, *tag)));
        }
        futures_util::stream::iter(heads).buffer_unordered(32).collect::<()>().await;
    }

    /// Only a signature counts as news.
    async fn confirm(&self, p: &Peer, tag: Hash) {
        let req = Request::ZoneGet { tag, indexes: vec![] };
        if let Ok(Response::Zone { head, .. }) = self.reading.call(p, &req, READ).await {
            if head.verify(&self.client.network_id, &tag, now()).is_ok() {
                let _ = self.newest(&tag, &head);
            }
        }
    }

    // ---- Requests -------------------------------------------------------

    /// Asks servers in turn, or several at once if they are slow, until
    /// `check` is content. It says `Err(Expired)` for what would do if there
    /// is nothing better.
    async fn first<T: Send>(
        &self,
        via: &Caller,
        servers: &[Endpoint],
        req: Request,
        timeout: Duration,
        wanted: usize,
        mut check: impl FnMut(Response) -> Result<T>,
    ) -> Result<Vec<T>> {
        let mut order: Vec<Peer> = shuffled(servers.iter().filter_map(|e| self.reachable(e)).collect());
        // The fastest first. When it is not known which that is, and now and
        // then in case that has changed, two race.
        let mut race = rand::random::<u8>() < 5;
        {
            let mut m = self.memory();
            m.slow.retain(|_, t| t.elapsed() < Duration::from_secs(RETRY));
            order.sort_by_key(|p| (m.slow.contains_key(p), m.speed.get(p).copied().unwrap_or_default()));
            race |= order.first().is_some_and(|p| m.speed.get(p).is_none());
        }
        let mut last = Error::Unavailable("no server with a public address".into());
        let begun = Mutex::new(HashMap::new());
        let ask = |p: Peer| {
            begun.lock().unwrap().insert(p.clone(), Instant::now());
            let req = &req;
            async move { (via.call(&p, req, timeout).await, p) }
        };
        let mut waiting = order.into_iter();
        let mut asks: FuturesUnordered<_> =
            waiting.by_ref().take(wanted + usize::from(race)).map(ask).collect();
        let mut out = vec![];
        while !asks.is_empty() {
            match tokio::time::timeout(HEDGE, asks.next()).await {
                Ok(Some((r, p))) => {
                    let took = begun.lock().unwrap().remove(&p).map_or(READ, |t| t.elapsed());
                    if !matches!(r, Err(Error::Unavailable(_))) {
                        let mut m = self.memory();
                        let known = m.speed.get(&p).copied().unwrap_or(took);
                        m.speed.insert(p.clone(), (known * 3 + took) / 4);
                    }
                    match r.and_then(&mut check) {
                        Ok(x) => {
                            out.push(x);
                            if out.len() == wanted {
                                // The others are at least as slow as this.
                                let mut m = self.memory();
                                for (p, t) in begun.lock().unwrap().drain() {
                                    let t = t.elapsed().max(m.speed.get(&p).copied().unwrap_or_default());
                                    m.speed.insert(p, t);
                                }
                                return Ok(out);
                            }
                            continue;
                        }
                        Err(e) => {
                            debug!(peer = %p.addr, "{e}");
                            // Quick to answer, but not with what counts.
                            self.memory().slow.insert(p, Instant::now());
                            last = e;
                        }
                    }
                }
                Ok(None) => break,
                Err(_) => {}
            }
            asks.extend(waiting.next().map(ask));
        }
        Err(last)
    }

    fn check_head(&self, d: &Delegation, tag: &Hash, h: &SignedHead) -> Result<()> {
        if !self.known(tag, h) {
            h.verify(&self.client.network_id, tag, now())?;
        }
        check_naming(d, h)?;
        self.newest(tag, h)
    }

    async fn fetch(&self, d: &Delegation, indexes: &[Hash], limit: Duration) -> Result<Vec<Piece>> {
        let tag = d.tag();
        let mut fallback = None;
        let check = |r: Response| {
            let Response::Zone { head, found } = r else { return unexpected() };
            self.check_head(d, &tag, &head)?;
            if found.len() != indexes.len() {
                return Err(Error::Malformed("number of objects".into()));
            }
            let head = Arc::new(head);
            let mut pieces = vec![];
            for (i, (object, path)) in indexes.iter().zip(found) {
                check(&head, i, object.as_ref(), &path)?;
                let (object, path) = (object.map(Arc::new), Some(path));
                pieces.push(Piece { head: head.clone(), object, path, checked: now(), local: false });
            }
            if head.expired(now()) {
                fallback = Some(pieces);
                return Err(Error::Expired("version of the zone".into()));
            }
            Ok(pieces)
        };
        let req = Request::ZoneGet { tag, indexes: indexes.to_vec() };
        let ask = self.first(&self.reading, &d.servers, req, READ, 1, check);
        let r = tokio::time::timeout(limit, ask).await;
        let r = r.unwrap_or_else(|_| Err(Error::Unavailable("the servers of the zone do not answer".into())));
        match (r, fallback) {
            (Ok(mut v), _) => Ok(v.remove(0)),
            // Its holder is gone, but its servers are not.
            (Err(_), Some(p)) => Ok(p),
            (Err(e), None) => Err(e),
        }
    }

    /// Reads without telling the server which index: all of a small zone, or
    /// a private read of its bucket in a large one.
    async fn fetch_private(&self, d: &Delegation, indexes: &[Hash]) -> Result<Vec<Piece>> {
        let tag = d.tag();
        let piece = |head: &Arc<SignedHead>, object: Option<Object>| Piece {
            head: head.clone(),
            object: object.map(Arc::new),
            path: None,
            checked: now(),
            local: false,
        };
        let copy = self.memory().copies.get(&tag).filter(|(until, ..)| now() < *until).cloned();
        if let Some((_, head, t)) = copy {
            return Ok(indexes.iter().map(|i| piece(&head, t.get(i).map(|o| (**o).clone()))).collect());
        }
        let mut last = Error::Unavailable("no server with a public address".into());
        let servers = shuffled(d.servers.clone());
        for (i, e) in servers.iter().enumerate() {
            let r = async {
                let only = std::slice::from_ref(e);
                let layout = |r| {
                    let Response::ZonePirIndex { head, depth, row } = r else { return unexpected() };
                    self.check_head(d, &tag, &head)?;
                    Ok((head, pir::check_layout(depth, row)?))
                };
                let req = Request::ZonePirIndex { tag };
                let l = self.first(&self.reading, only, req, LONG, 1, layout).await?.remove(0);
                let (head, (depth, row)) = (Arc::new(l.0), l.1);
                if head.head.objects <= SMALL {
                    let req = Request::ZonePull { tag, since: None, after: None };
                    let whole = |r| match r {
                        Response::ZoneUpdate { update } if !update.more => Ok(update),
                        _ => unexpected(),
                    };
                    let u = self.first(&self.reading, only, req, LONG, 1, whole).await?.remove(0);
                    self.check_head(d, &tag, &u.head)?;
                    let leaves = u.objects.into_iter().map(|o| (o.index, o.digest(), Arc::new(o)));
                    let t = Trie::build(leaves.collect())?;
                    if t.root() != u.head.head.root {
                        return Err(Error::InvalidProof("the copy does not match the signed root".into()));
                    }
                    let head = Arc::new(u.head);
                    self.memory().copies.insert(tag, (now() + RECHECK, head.clone(), t.clone()));
                    return Ok(indexes
                        .iter()
                        .map(|i| piece(&head, t.get(i).map(|o| (**o).clone())))
                        .collect());
                }
                let (n, root) = (1usize << depth, head.head.root);
                let mut out = vec![];
                for index in indexes {
                    let j = u16::from_be_bytes([index[0], index[1]]) as usize >> (16 - depth);
                    let bucket = if self.client.opts.privacy == Privacy::TwoServer {
                        let other = servers.get((i + 1) % servers.len()).filter(|o| *o != e);
                        let other = other.ok_or(Error::Unavailable("the zone has one server only".into()))?;
                        let (a, b) = pir::query(n, j);
                        let ask = |e, sel| {
                            let req = Request::ZonePirQuery { tag, root, selection: Bytes(sel) };
                            let take = |r| match r {
                                Response::PirAnswer { xor } => Ok(xor.0),
                                _ => unexpected(),
                            };
                            self.first(&self.reading, std::slice::from_ref(e), req, LONG, 1, take)
                        };
                        let (x, y) = tokio::join!(ask(e, a), ask(other, b));
                        pir::recover(x?.remove(0), &y?[0], row)?
                    } else {
                        let failed = |_| Error::Unavailable("encryption task failed".into());
                        let q = tokio::task::spawn_blocking(move || HeQuery::new(n, j))
                            .await
                            .map_err(failed)??;
                        let (key, queries) = (q.key.clone(), q.queries.clone());
                        let req = Request::ZoneHePirQuery { tag, root, key, queries };
                        let take = |r| match r {
                            Response::HePirAnswer { columns } => Ok(columns),
                            _ => unexpected(),
                        };
                        let a = self.first(&self.reading, only, req, LONG, 1, take).await?;
                        q.recover(&a[0], row)?
                    };
                    out.push(piece(&head, pir::open_zone(&root, index, depth, &bucket)?));
                }
                Ok(out)
            };
            match r.await {
                Ok(p) => return Ok(p),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    async fn evaluate(
        &self,
        d: &Delegation,
        n: &Naming,
        names: &[Name],
    ) -> Result<(Evaluation, Vec<Material>)> {
        let blinding: Vec<Blinding> =
            names.iter().map(|x| Blinding::new(zone_input(&d.zone_id, n.set.generation, x))).collect();
        let points: Vec<_> = blinding.iter().map(|b| b.blinded).collect();
        let req =
            Request::ZoneEval { zone_id: d.zone_id, generation: n.set.generation, points: points.clone() };
        let mut seen = vec![];
        let check = |r: Response| {
            let Response::Evaluated { batch } = r else { return unexpected() };
            let c = ordns_core::batch::verify(&n.set, &points, &batch)?;
            if seen.contains(&batch.evaluator) {
                return Err(Error::InvalidProof("duplicate evaluator index".into()));
            }
            seen.push(batch.evaluator);
            Ok((batch, c))
        };
        let t = n.set.threshold as usize;
        let parts = self.first(&self.evaluation, &n.endpoints, req, READ, t, check).await?;
        let (parts, checked): (Vec<_>, Vec<_>) = parts.into_iter().unzip();
        let ys = ordns_core::batch::finish(&n.set, &blinding, &checked)?;
        let m = ys.iter().map(|y| zone_material(&d.zone_id, n.set.generation, y)).collect();
        Ok((Evaluation { blinding: blinding.iter().map(|b| b.r.to_bytes()).collect(), parts }, m))
    }

    // ---- Publication ----------------------------------------------------

    /// Hands the newest version of a zone to all its servers; `commit` is
    /// how it differs from the one before. Succeeds if one server took it.
    pub async fn publish(
        &self,
        z: &Domain,
        commit: Option<&Commit>,
    ) -> anyhow::Result<Vec<(Peer, Result<()>)>> {
        // Proof of the delegation, for servers that do not know the zone yet.
        let links = tokio::sync::OnceCell::new();
        let prove = || async {
            self.delegation(z.apex()).await.map(|x| x.1).unwrap_or_else(|e| {
                debug!("no proof of the delegation: {e}");
                vec![]
            })
        };
        let accepted = z.accepted()?;
        if !accepted {
            links.get_or_init(prove).await;
        }
        let attempt = |p: Peer, links: Vec<Link>| async move {
            let mut r = Ok(());
            // The old key first: it vouches for the new one.
            for h in z.heads().iter().rev() {
                let one = async {
                    if let Some(c) = commit.filter(|c| c.base.is_some()) {
                        match self.send_commit(&p, z, h, c, &links).await {
                            Err(Error::Conflict(_)) => {}
                            r => return r,
                        }
                    }
                    self.send_whole(&p, z, h, &links).await
                };
                r = one.await.and(r);
            }
            r
        };
        let send = |p: Peer| {
            let (links, attempt, prove) = (&links, &attempt, &prove);
            async move {
                let mut r = attempt(p.clone(), links.get().cloned().unwrap_or_default()).await;
                if accepted && matches!(r, Err(Error::InvalidProof(_))) {
                    // It has forgotten.
                    r = attempt(p.clone(), links.get_or_init(prove).await.clone()).await;
                }
                (p, r)
            }
        };
        let all = futures_util::future::join_all(z.file.servers.iter().cloned().map(send)).await;
        let failed: Vec<String> =
            all.iter().filter_map(|(p, r)| Some(format!("{}: {}", p.addr, r.as_ref().err()?))).collect();
        anyhow::ensure!(failed.len() < all.len(), "no server took the zone: {}", failed.join("; "));
        if failed.is_empty() {
            z.published()?;
        } else {
            warn!("the zone is published, but not on every server: {}", failed.join("; "));
        }
        // What was read before may be out of date now.
        let mut m = self.memory();
        m.pieces.clear();
        m.proofs.clear();
        Ok(all)
    }

    async fn send(&self, p: &Peer, update: ZoneUpdate) -> Result<()> {
        self.reading.call(p, &Request::ZonePush { update }, LONG).await.map(|_| ())
    }

    /// The newest version of a zone small enough for one message.
    pub fn update_of(z: &Domain) -> anyhow::Result<ZoneUpdate> {
        let mut u = Self::update(z, z.head().context("nothing signed yet")?, &[], None);
        (u.objects, u.more) = z.whole(None)?;
        anyhow::ensure!(!u.more, "too large");
        Ok(u)
    }

    /// A version of a zone still without its objects.
    pub fn update(z: &Domain, h: &SignedHead, links: &[Link], base: Option<Hash>) -> ZoneUpdate {
        let newest = z.head().is_some_and(|x| x == h);
        ZoneUpdate {
            head: h.clone(),
            links: links.to_vec(),
            base,
            objects: vec![],
            removed: vec![],
            endorsement: z.endorsement().filter(|_| newest),
            more: false,
        }
    }

    async fn send_commit(&self, p: &Peer, z: &Domain, h: &SignedHead, c: &Commit, l: &[Link]) -> Result<()> {
        let mut parts = vec![vec![]];
        let mut size = 0;
        for o in &c.objects {
            if size > crate::domain::PART {
                (size, _) = (0, parts.push(vec![]));
            }
            size += o.ciphertext.0.len() + 200;
            parts.last_mut().expect("one at least").push(o.clone());
        }
        let n = parts.len();
        for (i, objects) in parts.into_iter().enumerate() {
            let mut u = Self::update(z, h, if i == 0 { l } else { &[] }, c.base);
            (u.objects, u.more) = (objects, i + 1 < n);
            if !u.more {
                u.removed = c.removed.clone();
            }
            self.send(p, u).await?;
        }
        Ok(())
    }

    async fn send_whole(&self, p: &Peer, z: &Domain, h: &SignedHead, l: &[Link]) -> Result<()> {
        let mut after = None;
        loop {
            let broken = |e: anyhow::Error| Error::Unavailable(format!("{e:#}"));
            let (objects, more) = z.whole(after).map_err(broken)?;
            let mut u = Self::update(z, h, if after.is_none() { l } else { &[] }, None);
            after = objects.last().map(|o| o.index);
            (u.objects, u.more) = (objects, more);
            self.send(p, u).await?;
            if !more {
                return Ok(());
            }
        }
    }
}

impl Drop for Resolver {
    fn drop(&mut self) {
        self.save(true);
    }
}

#[async_trait::async_trait]
impl Source for Live<'_> {
    async fn materials(&self, d: &Delegation, names: &[Name]) -> Result<Vec<Material>> {
        let Some(n) = &d.naming else {
            return Ok(names.iter().map(|n| open_material(&d.zone_id, n)).collect());
        };
        let g = n.set.generation;
        if let Some(record) = &self.record {
            let key = (d.zone_id, g, names.to_vec());
            let known = self.r.memory().evaluations.get(&key).cloned();
            let e = match known {
                // Made under a sharing that is no longer the one in force?
                Some(e) if unblind(d, n, names, &e).is_ok() => e,
                _ => {
                    let e = Arc::new(self.r.evaluate(d, n, names).await?.0);
                    self.r.memory().evaluations.insert(key, e.clone());
                    e
                }
            };
            record.lock().unwrap().evaluations.push((d.zone_id, (*e).clone()));
            return unblind(d, n, names, &e);
        }
        let get = |m: &Memory| {
            let one = |x: &Name| m.names.get(&(d.zone_id, g, x.clone())).cloned();
            names.iter().map(one).collect::<Vec<_>>()
        };
        let known = get(&self.r.memory());
        let missing: Vec<Name> =
            names.iter().zip(&known).filter(|(_, k)| k.is_none()).map(|(n, _)| n.clone()).collect();
        let mut new = vec![];
        if !missing.is_empty() {
            new = self.r.evaluate(d, n, &missing).await?.1;
            let mut m = self.r.memory();
            for (n, x) in missing.into_iter().zip(&new) {
                m.names.insert((d.zone_id, g, n), x.clone());
            }
            m.dirty = true;
        }
        let mut new = new.into_iter();
        Ok(known.into_iter().map(|k| k.unwrap_or_else(|| new.next().expect("one for each"))).collect())
    }

    async fn pieces(&self, d: &Delegation, indexes: &[Hash]) -> Result<Vec<Result<Piece>>> {
        let mut failure = Error::Unavailable("not needed".into());
        let (r, tag, t) = (self.r, d.tag(), now());
        let mut out: Vec<Option<Piece>> = vec![None; indexes.len()];
        let copy = r.local.upgrade().and_then(|l| l.zone(&tag)).filter(|z| !z.head.expired(t));
        if let Some(z) = copy.filter(|z| check_naming(d, &z.head).is_ok()) {
            for (o, (object, path)) in out.iter_mut().zip(crate::zones::read(&z, indexes)) {
                let (object, path) = (object.map(Arc::new), Some(path));
                *o = Some(Piece { head: z.head.clone(), object, path, checked: t, local: true });
            }
        } else {
            let mut old: Vec<Option<Piece>> = vec![None; indexes.len()];
            let (silent, needed) = {
                let mut m = r.memory();
                for (i, index) in indexes.iter().enumerate() {
                    let key = (tag, *index);
                    let cut = m.cuts.get(&key);
                    let Some(h) = cut.or_else(|| m.pieces.get(&key)) else { continue };
                    if check_naming(d, &h.piece.head).is_err() {
                        continue;
                    }
                    let newest = m.tracked.get(&tag).map_or(0, |z| z.0.newest.load(Relaxed));
                    let changed = cut.is_none() && newest > h.piece.head.head.serial;
                    // One look per moment is enough even for the impatient.
                    let fresh = match self.renew {
                        Renew::Due => t < h.until,
                        Renew::Soon => t < h.until && t <= h.piece.checked + 1,
                        Renew::Always => false,
                    };
                    if fresh && !changed {
                        out[i] = Some(h.piece.clone());
                    } else if cut.is_some() || !h.piece.head.expired(t) {
                        old[i] = Some(h.piece.clone());
                    }
                }
                let silent = match m.down.get_mut(&tag) {
                    Some(until) if t < *until => true,
                    // One tries again; the others need not wait for it.
                    Some(until) => {
                        *until = t + RETRY;
                        false
                    }
                    None => false,
                };
                (silent, needed(&out))
            };
            let missing: Vec<usize> =
                (0..indexes.len()).filter(|i| out[*i].is_none() && needed[*i]).collect();
            // Whether what is known would do, and is a delegation.
            let merged: Vec<_> = out.iter().zip(&old).map(|(a, b)| a.clone().or(b.clone())).collect();
            let matter = self::needed(&merged);
            let covered = missing.iter().all(|i| old[*i].is_some() || !matter[*i]);
            let cut = |p: &Piece| p.object.as_ref().is_some_and(|o| o.child.is_some());
            let cuts = missing.iter().filter_map(|i| old[*i].as_ref()).all(cut);
            if !missing.is_empty() && silent && covered && self.renew != Renew::Always {
                missing.iter().for_each(|i| out[*i] = old[*i].take());
            } else if !missing.is_empty() {
                let wanted: Vec<Hash> = missing.iter().map(|i| indexes[*i]).collect();
                let got = match r.client.opts.privacy {
                    Privacy::Direct => r.fetch(d, &wanted, if covered { PATIENCE } else { READ * 2 }).await,
                    _ => r.fetch_private(d, &wanted).await,
                };
                match got {
                    Ok(pieces) => {
                        let mut m = r.memory();
                        m.down.remove(&tag);
                        for (i, p) in missing.into_iter().zip(pieces) {
                            let known = p.object.as_ref().is_some_and(|o| o.child.is_some());
                            let to = if known { &mut m.cuts } else { &mut m.pieces };
                            to.insert((tag, indexes[i]), Held { piece: p.clone(), until: t + 1 });
                            out[i] = Some(p);
                        }
                    }
                    Err(e) if covered => {
                        debug!("no news of {}: {e}", hex::encode(&tag[..4]));
                        let mut m = r.memory();
                        m.down.retain(|_, until| t < *until + RETRY);
                        m.down.insert(tag, now() + RETRY);
                        // What they signed before still holds. But first see
                        // whether the zone has other servers or another key.
                        failure = e.clone();
                        if !cuts && self.renew == Renew::Due {
                            return Err(e);
                        }
                        missing.iter().for_each(|i| out[*i] = old[*i].take());
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if let Some(record) = &self.record {
            let mut e = record.lock().unwrap();
            for (p, index) in out.iter().zip(indexes) {
                let Some(p) = p else { continue };
                let at = e.heads.iter().position(|h| h.signature == p.head.signature);
                let head = at.unwrap_or_else(|| {
                    e.heads.push((*p.head).clone());
                    e.heads.len() - 1
                }) as u64;
                let path = p.path.clone().ok_or(Error::Unavailable("read privately".into()))?;
                let object = p.object.as_ref().map(|o| (**o).clone());
                if !e.exhibits.iter().any(|x| x.index == *index) {
                    e.exhibits.push(Exhibit { head, index: *index, object, path });
                }
            }
        }
        Ok(out.into_iter().map(|p| p.ok_or_else(|| failure.clone())).collect())
    }

    fn seen(&self, d: &Delegation, h: &SignedHead) -> Option<Seen> {
        self.r.track(d, h.head.serial)
    }

    fn note(&self, tag: &Hash, index: &Hash, ttl: u64, cut: bool) {
        let (mut m, key) = (self.r.memory(), (*tag, *index));
        if !cut {
            // A delegation that is gone must not come back to life.
            if m.cuts.get(&key).is_some() {
                m.cuts.remove(&key);
                m.dirty = true;
            }
        }
        m.dirty |= cut;
        let to = if cut { &m.cuts } else { &m.pieces };
        if let Some(until) = to.get(&key).map(|h| h.piece.checked + ttl) {
            let to = if cut { &mut m.cuts } else { &mut m.pieces };
            if let Some(h) = to.get_mut(&key) {
                h.until = until;
            }
        }
    }
}

/// Fingerprint and address in the form that people exchange.
pub fn parse_peer(s: &str) -> anyhow::Result<Peer> {
    let (addr, cert) = s.split_once('#').context("expected `ADDRESS[:PORT]#CERTIFICATE_SHA256`")?;
    hex32(cert)?;
    Ok(Peer { addr: crate::ports::node(addr).map_err(anyhow::Error::msg)?, cert_sha256: cert.into() })
}

const _: () = assert!(MAX_GET >= 16);
