//! Server of zones that others own. It checks signatures and proofs, stores
//! and hands out; it holds no key that could change anything, and sees names
//! and records sealed.

use crate::config::ZonesRole;
use crate::msg::{Request, *};
use crate::net::{Caller, Peer, Service};
use crate::node::now;
use crate::pir::{self, Buckets};
use crate::resolver::Resolver;
use crate::roles::RateLimiter;
use anyhow::Context;
use ordns_core::batch::MAX_BATCH;
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::Hash;
use ordns_core::hierarchy::*;
use ordns_core::name::Name;
use ordns_core::trie::Trie;
use ordns_core::tvoprf::KeyShare;
use ordns_core::{Error, Result};
use redb::{Database, ReadableTable, TableDefinition};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tokio::task::block_in_place;
use tracing::{debug, info, warn};

/// Keys are the tag of the zone and the index of the object.
const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
/// Tag to signed head and links.
const ZONES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("zones");

/// Changes remembered to bring others up to date, in versions and in indices.
const VERSIONS: usize = 256;
const CHANGES: usize = 100_000;
/// Updates in several parts under way at once.
const STAGED: usize = 16;
pub const MAX_GET: usize = 64;
/// Zones in one question for news.
pub const MAX_NEWS: usize = 1000;
const CALL: Duration = Duration::from_secs(60);

/// One version of a zone. Cloning is cheap.
#[derive(Clone)]
pub struct Zone {
    pub head: Arc<SignedHead>,
    pub links: Arc<Vec<Link>>,
    /// The same zone under the key that this one replaces.
    before: Option<Hash>,
    pub objects: Trie<Arc<Object>>,
    size: u64,
    /// Root of each earlier version, and the indices that changed then.
    changes: Arc<VecDeque<(Hash, Vec<Hash>)>>,
}

struct Staged {
    update: ZoneUpdate,
    size: u64,
    touched: Instant,
}

pub struct ZoneServer {
    role: RwLock<ZonesRole>,
    /// Node file, looked at again when a zone is not admitted.
    file: Option<PathBuf>,
    db: Database,
    network_id: String,
    zones: RwLock<HashMap<Hash, Zone>>,
    /// Held while installing a version; `zones` only to swap it in.
    transition: Mutex<()>,
    staged: Mutex<HashMap<[u8; 64], Staged>>,
    shares: RwLock<HashMap<(Hash, u64), KeyShare>>,
    /// Tags of the zones followed by name.
    followed: Mutex<HashMap<Name, Hash>>,
    limiter: RateLimiter,
    caller: Caller,
    heavy: Semaphore,
    private: pir::Server,
    resolver: OnceLock<Arc<Resolver>>,
}

fn weight(o: &Object) -> u64 {
    o.ciphertext.0.len() as u64 + 200
}
fn storage(e: impl Into<anyhow::Error>) -> Error {
    Error::Unavailable(format!("storage: {:#}", e.into()))
}
fn row_key(tag: &Hash, index: &Hash) -> Vec<u8> {
    [&tag[..], index].concat()
}

impl ZoneServer {
    pub fn open(
        role: ZonesRole,
        file: Option<PathBuf>,
        network_id: String,
        memory: usize,
    ) -> anyhow::Result<Arc<Self>> {
        let db = Database::create(&role.db).with_context(|| format!("opening {}", role.db.display()))?;
        let t = db.begin_write()?;
        t.open_table(OBJECTS)?;
        t.open_table(ZONES)?;
        t.commit()?;
        let mut zones = HashMap::new();
        {
            let t = db.begin_read()?;
            let objects = t.open_table(OBJECTS)?;
            for e in t.open_table(ZONES)?.iter()? {
                let (tag, v) = e?;
                let tag: Hash = tag.value().try_into()?;
                let (head, (links, before)) =
                    <(SignedHead, (Vec<Link>, Option<Hash>))>::from_cbor(v.value())?;
                let (mut leaves, mut size) = (vec![], 0);
                for o in objects.range(&row_key(&tag, &[0; 32])[..]..=&row_key(&tag, &[255; 32])[..])? {
                    let o = Object::from_cbor(o?.1.value())?;
                    size += weight(&o);
                    leaves.push((o.index, o.digest(), Arc::new(o)));
                }
                let objects = Trie::build(leaves)?;
                if objects.root() != head.head.root {
                    warn!(zone = hex::encode(tag), "damaged copy ignored");
                    continue;
                }
                let (head, links) = (Arc::new(head), Arc::new(links));
                zones.insert(tag, Zone { head, links, before, objects, size, changes: Arc::default() });
            }
        }
        let s = ZoneServer {
            limiter: RateLimiter::new(role.rate_per_second.into()),
            shares: RwLock::new(Self::shares(&role)?),
            role: RwLock::new(role),
            file,
            db,
            network_id,
            zones: RwLock::new(zones),
            transition: Mutex::new(()),
            staged: Mutex::default(),
            followed: Mutex::default(),
            caller: Caller::new()?,
            heavy: Semaphore::new(2),
            private: pir::Server::new(memory),
            resolver: OnceLock::new(),
        };
        Ok(Arc::new(s))
    }

    /// Gives it the means to see the root zone, to look for zones to follow,
    /// and to resolve for others.
    pub fn attach(&self, r: Arc<Resolver>) {
        tokio::spawn(Resolver::watch(Arc::downgrade(&r)));
        let _ = self.resolver.set(r);
    }

    fn shares(role: &ZonesRole) -> anyhow::Result<HashMap<(Hash, u64), KeyShare>> {
        let one = |s: &crate::domain::ZoneShare| {
            Ok(((crate::config::hex32(&s.zone_id)?, s.share.generation), s.share.share()?))
        };
        // Of two sharings of a key, the later one counts.
        let mut all: Vec<_> = role.shares.iter().map(one).collect::<anyhow::Result<_>>()?;
        all.sort_by_key(|(_, s): &((Hash, u64), KeyShare)| s.sharing_epoch);
        Ok(all.into_iter().collect())
    }

    /// Reads the node file again, after an operator changed it.
    fn reload(&self) {
        let Some(f) = &self.file else { return };
        let load = || {
            let c = crate::config::NodeConfig::load(f)?;
            let crate::config::Role::Zones(r) = c.role else { anyhow::bail!("not a server of zones") };
            anyhow::Ok((Self::shares(&r)?, r))
        };
        match load() {
            Ok((shares, r)) => (*self.shares.write().unwrap(), *self.role.write().unwrap()) = (shares, r),
            Err(e) => warn!("cannot read {}: {e:#}", f.display()),
        }
    }

    pub fn zone(&self, tag: &Hash) -> Option<Zone> {
        self.zones.read().unwrap().get(tag).cloned()
    }
    fn held(&self, tag: &Hash) -> Result<Zone> {
        self.zone(tag).ok_or(Error::Unavailable("zone not served here".into()))
    }

    // ---- New versions ---------------------------------------------------

    /// Whether to accept this zone at all.
    async fn admit(&self, u: &ZoneUpdate) -> Result<()> {
        let tag = u.head.head.tag();
        if self.zone(&tag).is_some() {
            return Ok(());
        }
        if let Some((old, signature)) = &u.endorsement {
            let before = zone_tag(&u.head.head.zone_id, old);
            ordns_core::types::verify_sig(old, &crate::domain::endorsement_bytes(&tag), signature)?;
            if self.zone(&before).is_some() {
                return Ok(());
            }
        }
        let listed = || self.role.read().unwrap().admit.iter().any(|t| *t == hex::encode(tag));
        if !listed() {
            block_in_place(|| self.reload());
        }
        if self.zones.read().unwrap().len() >= self.role.read().unwrap().max_zones {
            return Err(Error::Unavailable("no room for more zones".into()));
        }
        if listed() {
            return Ok(());
        }
        if !self.role.read().unwrap().open {
            return Err(Error::Unavailable("this server does not take that zone".into()));
        }
        let r = self.resolver.get().ok_or(Error::Unavailable("not ready yet".into()))?;
        for attempt in 0..2 {
            let root = r.root(attempt > 0).await?;
            let top = |t: &Hash| root.zone.iter().any(|(_, _, e)| e.1.tag() == *t);
            match verify_chain(&self.network_id, top, &u.links, &tag, now()) {
                Ok(()) => return Ok(()),
                Err(e) if attempt > 0 => return Err(e),
                // Perhaps the root has just authorized it.
                Err(_) => tokio::time::sleep(Duration::from_secs(3)).await,
            }
        }
        unreachable!("returned within the loop")
    }

    async fn push(self: &Arc<Self>, u: ZoneUpdate) -> Result<Response> {
        let h = &u.head;
        h.verify(&self.network_id, &h.head.tag(), now())?;
        if h.expired(now()) {
            return Err(Error::Expired("version of the zone".into()));
        }
        // The delegation comes with the first part only.
        let known = self.staged.lock().unwrap().contains_key(&h.signature);
        if !known {
            self.admit(&u).await?;
        }
        let Some(u) = self.stage(u)? else { return Ok(Response::Done {}) };
        if block_in_place(|| self.install(&u))? {
            // Others learn at once instead of at their next look.
            let peers = self.role.read().unwrap().peers.clone();
            let u = Arc::new(u);
            for p in peers {
                let (me, u) = (self.clone(), u.clone());
                tokio::spawn(async move {
                    let r = if u.objects.iter().map(weight).sum::<u64>() < 16 << 20 {
                        let req = Request::ZonePush { update: (*u).clone() };
                        match me.caller.call(&p, &req, CALL).await {
                            // It missed something: once more, with everything.
                            Err(Error::Conflict(_)) => match me.changes(&u.head.head.tag(), None, None) {
                                Ok(update) if !update.more => {
                                    me.caller.call(&p, &Request::ZonePush { update }, CALL).await.map(|_| ())
                                }
                                _ => Err(Error::Conflict("left for the server to fetch".into())),
                            },
                            r => r.map(|_| ()),
                        }
                    } else {
                        Err(Error::Unavailable("left for the server to fetch".into()))
                    };
                    if let Err(e) = r {
                        debug!(peer = %p.addr, "not passed on: {e}");
                    }
                });
            }
        }
        Ok(Response::Done {})
    }

    /// Collects the parts of an update; returns it once complete.
    fn stage(&self, u: ZoneUpdate) -> Result<Option<ZoneUpdate>> {
        let mut all = self.staged.lock().unwrap();
        all.retain(|_, s| s.touched.elapsed() < Duration::from_secs(60));
        let (id, size) = (u.head.signature, u.objects.iter().map(weight).sum::<u64>());
        let more = u.more;
        if !more && !all.contains_key(&id) {
            return Ok(Some(u));
        }
        if !all.contains_key(&id) {
            if all.len() >= STAGED {
                return Err(Error::Unavailable("too many large updates at once".into()));
            }
            all.insert(id, Staged { update: u, size, touched: Instant::now() });
            return Ok(None);
        }
        let s = all.get_mut(&id).expect("present");
        s.size += size;
        s.touched = Instant::now();
        if s.size > self.role.read().unwrap().max_mib << 20 {
            all.remove(&id);
            return Err(Error::Unavailable("no room for that much".into()));
        }
        s.update.objects.extend(u.objects);
        s.update.removed.extend(u.removed);
        if more {
            return Ok(None);
        }
        Ok(all.remove(&id).map(|s| ZoneUpdate { more: false, ..s.update }))
    }

    /// Checks a complete update against its signed head, stores it and starts
    /// serving it. Returns whether it was news.
    pub fn install(&self, u: &ZoneUpdate) -> Result<bool> {
        let _turn = self.transition.lock().unwrap();
        let h = &u.head.head;
        let tag = h.tag();
        u.head.verify(&self.network_id, &tag, now())?;
        let old = self.zone(&tag);
        if let Some(o) = &old {
            let o = &o.head.head;
            if h.serial <= o.serial {
                return match h == o {
                    true => Ok(false),
                    false => Err(Error::Conflict(format!("current serial is {}", o.serial))),
                };
            }
        }
        let current = old.as_ref().map(|o| o.head.head.root);
        let (mut objects, mut size);
        let mut changes = VecDeque::new();
        if let Some(base) = u.base {
            let o = old.as_ref().filter(|_| current == Some(base));
            let o = o.ok_or(Error::Conflict("not the version that this changes".into()))?;
            (objects, size) = (o.objects.clone(), o.size);
            for k in &u.removed {
                size -= objects.get(k).map_or(0, |o| weight(o));
                objects.remove(k);
            }
            for o in &u.objects {
                size += weight(o);
                size -= objects.get(&o.index).map_or(0, |o| weight(o));
                objects.insert(o.index, o.digest(), Arc::new(o.clone()));
            }
            changes = (*o.changes).clone();
            let touched = u.objects.iter().map(|o| o.index).chain(u.removed.iter().copied()).collect();
            changes.push_back((base, touched));
            let count = |c: &VecDeque<(Hash, Vec<Hash>)>| c.iter().map(|(_, v)| v.len()).sum::<usize>();
            while changes.len() > VERSIONS || count(&changes) > CHANGES {
                changes.pop_front();
            }
        } else {
            size = u.objects.iter().map(weight).sum::<u64>();
            let leaf = |o: &Object| (o.index, o.digest(), Arc::new(o.clone()));
            objects = Trie::build(u.objects.iter().map(leaf).collect())?;
        }
        if objects.root() != h.root || objects.len() as u64 != h.objects {
            return Err(Error::InvalidProof("the content does not match the signed root".into()));
        }
        let total: u64 = self.zones.read().unwrap().values().map(|z| z.size).sum();
        if total + size > self.role.read().unwrap().max_mib << 20 {
            return Err(Error::Unavailable("no room for that much".into()));
        }
        let links = match (&old, u.links.is_empty()) {
            (Some(o), true) => o.links.clone(),
            _ => Arc::new(u.links.clone()),
        };
        // Endorsed by the old key: both are served, until the holder signs
        // with the new one alone.
        let before = match &u.endorsement {
            Some((key, signature)) => {
                ordns_core::types::verify_sig(key, &crate::domain::endorsement_bytes(&tag), signature)?;
                Some(zone_tag(&h.zone_id, key))
            }
            None => None,
        };
        self.store(&tag, u, &links, before).map_err(storage)?;
        let retired = old.as_ref().and_then(|o| o.before).filter(|_| before.is_none());
        let zone =
            Zone { head: Arc::new(u.head.clone()), links, before, objects, size, changes: Arc::new(changes) };
        info!(zone = hex::encode(&tag[..4]), serial = h.serial, objects = h.objects, "zone updated");
        self.zones.write().unwrap().insert(tag, zone);
        if let Some(t) = retired {
            self.remove(&t).map_err(storage)?;
        }
        Ok(true)
    }

    fn store(&self, tag: &Hash, u: &ZoneUpdate, links: &[Link], before: Option<Hash>) -> anyhow::Result<()> {
        let t = self.db.begin_write()?;
        {
            let mut o = t.open_table(OBJECTS)?;
            if u.base.is_none() {
                let (from, to) = (row_key(tag, &[0; 32]), row_key(tag, &[255; 32]));
                o.retain_in(&from[..]..=&to[..], |_, _| false)?;
            }
            for k in &u.removed {
                o.remove(&row_key(tag, k)[..])?;
            }
            for x in &u.objects {
                o.insert(&row_key(tag, &x.index)[..], &x.to_cbor()[..])?;
            }
            let v = (u.head.clone(), (links.to_vec(), before)).to_cbor();
            t.open_table(ZONES)?.insert(&tag[..], &v[..])?;
        }
        Ok(t.commit()?)
    }

    /// Stops serving a zone, for instance one under a superseded key.
    pub fn forget(&self, tag: &Hash) -> anyhow::Result<()> {
        let _turn = self.transition.lock().unwrap();
        self.remove(tag)
    }

    fn remove(&self, tag: &Hash) -> anyhow::Result<()> {
        let t = self.db.begin_write()?;
        t.open_table(ZONES)?.remove(&tag[..])?;
        let (from, to) = (row_key(tag, &[0; 32]), row_key(tag, &[255; 32]));
        t.open_table(OBJECTS)?.retain_in(&from[..]..=&to[..], |_, _| false)?;
        t.commit()?;
        self.zones.write().unwrap().remove(tag);
        Ok(())
    }

    // ---- Keeping up -----------------------------------------------------

    /// Brings the copy of `tag` up to date with `peer`.
    async fn pull(&self, tag: &Hash, peer: &Peer, links: Option<&[Link]>) -> Result<bool> {
        let have = self.zone(tag);
        let since = have.as_ref().map(|z| z.head.head.root);
        let ask = |since, after| {
            let req = Request::ZonePull { tag: *tag, since, after };
            async move {
                match self.caller.call(peer, &req, CALL).await? {
                    Response::ZoneUpdate { update } => Ok(update),
                    _ => unexpected(),
                }
            }
        };
        let mut u: ZoneUpdate = ask(since, None).await?;
        u.head.verify(&self.network_id, tag, now())?;
        if have.is_some_and(|z| z.head.head.serial >= u.head.head.serial) {
            return Ok(false);
        }
        let limit = self.role.read().unwrap().max_mib << 20;
        let mut size = 0;
        while u.more {
            let part = ask(None, u.objects.last().map(|o| o.index)).await?;
            if part.head != u.head || part.base.is_some() || part.objects.is_empty() {
                return Err(Error::Conflict("the zone changed meanwhile".into()));
            }
            size += part.objects.iter().map(weight).sum::<u64>();
            if size > limit {
                return Err(Error::Unavailable("no room for that much".into()));
            }
            u.objects.extend(part.objects);
            u.more = part.more;
        }
        if let Some(l) = links {
            u.links = l.to_vec();
        }
        block_in_place(|| self.install(&u))
    }

    /// Looks for news of every zone held or followed, once.
    pub async fn round(&self) {
        let (peers, follow) = {
            let r = self.role.read().unwrap();
            (r.peers.clone(), r.follow.clone())
        };
        for name in follow {
            let r = async {
                let resolver = self.resolver.get().context("not ready")?;
                let name = Name::parse(&name)?;
                let (d, links) = resolver.delegation(&name).await?;
                let tag = d.tag();
                let mut last = anyhow::anyhow!("no server");
                let servers: Vec<Peer> = d.servers.iter().filter_map(|e| resolver.reachable(e)).collect();
                for p in crate::client::shuffled(servers) {
                    match self.pull(&tag, &p, Some(&links)).await {
                        Ok(_) => {
                            // The same name under a delegation given up.
                            let old = self.followed.lock().unwrap().insert(name, tag);
                            return old.filter(|t| *t != tag).map_or(Ok(()), |t| self.forget(&t));
                        }
                        Err(e) => last = e.into(),
                    }
                }
                Err(last)
            };
            if let Err(e) = r.await {
                debug!("cannot follow {name}: {e:#}");
            }
        }
        let tags: Vec<Hash> = self.zones.read().unwrap().keys().copied().collect();
        for p in &peers {
            for t in &tags {
                match self.pull(t, p, None).await {
                    // Gone or not serving that zone.
                    Err(Error::Unavailable(e)) => debug!(peer = %p.addr, "{e}"),
                    Err(e) => debug!(peer = %p.addr, "rejected: {e}"),
                    Ok(_) => {}
                }
            }
        }
    }

    pub async fn run(self: Arc<Self>) {
        loop {
            self.round().await;
            let poll = self.role.read().unwrap().poll.max(1);
            tokio::time::sleep(Duration::from_secs(poll)).await;
        }
    }

    // ---- Requests -------------------------------------------------------

    fn changes(&self, tag: &Hash, since: Option<Hash>, after: Option<Hash>) -> Result<ZoneUpdate> {
        let z = self.held(tag)?;
        let mut u = ZoneUpdate {
            head: (*z.head).clone(),
            links: (*z.links).clone(),
            base: None,
            objects: vec![],
            removed: vec![],
            endorsement: None,
            more: false,
        };
        let known = since.and_then(|s| {
            let current = (s == z.head.head.root).then_some(z.changes.len());
            current.or_else(|| z.changes.iter().rposition(|(r, _)| *r == s))
        });
        if let Some(i) = known {
            u.base = since;
            let mut touched: Vec<Hash> = z.changes.range(i..).flat_map(|(_, v)| v).copied().collect();
            touched.sort_unstable();
            touched.dedup();
            for k in touched {
                match z.objects.get(&k) {
                    Some(o) => u.objects.push((**o).clone()),
                    None => u.removed.push(k),
                }
            }
            return Ok(u);
        }
        let mut size = 0;
        for (_, _, o) in z.objects.iter_after(after) {
            if size > crate::domain::PART as u64 {
                u.more = true;
                break;
            }
            size += weight(o);
            u.objects.push((**o).clone());
        }
        Ok(u)
    }

    fn at(&self, tag: &Hash, root: &Hash) -> Result<Zone> {
        let z = self.held(tag)?;
        match z.head.head.root == *root {
            true => Ok(z),
            false => Err(Error::StaleCheckpoint("the zone has changed".into())),
        }
    }

    fn private(&self, req: Request) -> Result<Response> {
        let rows = |z: &Zone| self.private.layout(z.objects.root(), || Buckets::of_zone(&z.objects));
        Ok(match req {
            Request::ZonePirIndex { tag } => {
                let z = self.held(&tag)?;
                let b = rows(&z);
                let (depth, row) = (b.depth() as u64, b.row as u64);
                Response::ZonePirIndex { head: (*z.head).clone(), depth, row }
            }
            Request::ZonePirQuery { tag, root, selection } => {
                let b = rows(&self.at(&tag, &root)?);
                Response::PirAnswer { xor: Bytes(pir::answer(&b, &selection.0)?) }
            }
            Request::ZoneHePirQuery { tag, root, key, queries } => {
                let z = self.at(&tag, &root)?;
                let db = self.private.encode(|| rows(&z))?;
                Response::HePirAnswer { columns: db.answer(&key, &queries)? }
            }
            _ => unreachable!("dispatched by handle"),
        })
    }
}

/// Objects of `z` at `indexes`, with their paths.
pub fn read(z: &Zone, indexes: &[Hash]) -> Vec<(Option<Object>, ordns_core::trie::Path)> {
    let one = |i: &Hash| (z.objects.get(i).map(|o| (**o).clone()), z.objects.prove(i));
    indexes.iter().map(one).collect()
}

/// Puts a first version into the database of a server that is not running.
pub fn preload(db: &Path, network_id: &str, u: &ZoneUpdate) -> anyhow::Result<()> {
    let role = ZonesRole { db: db.into(), ..ZonesRole::default() };
    Ok(ZoneServer::open(role, None, network_id.into(), 0)?.install(u).map(|_| ())?)
}

#[async_trait::async_trait]
impl Service for Arc<ZoneServer> {
    async fn handle(&self, from: SocketAddr, req: Request) -> Result<Response> {
        let budget = |cost: usize| match self.limiter.allow(from, cost as f64) {
            true => Ok(()),
            false => Err(Error::Unavailable("budget exceeded".into())),
        };
        let resolver = || self.resolver.get().ok_or(Error::Unavailable("not ready yet".into()));
        match req {
            Request::ZoneGet { tag, indexes } => {
                if indexes.len() > MAX_GET {
                    return Err(Error::Malformed("number of indices".into()));
                }
                let z = self.held(&tag)?;
                Ok(Response::Zone { found: read(&z, &indexes), head: (*z.head).clone() })
            }
            Request::ZoneNews { known } => {
                if known.len() > MAX_NEWS {
                    return Err(Error::Malformed("number of zones".into()));
                }
                let zones = self.zones.read().unwrap();
                let newer = |(tag, serial): &(Hash, u64)| {
                    zones.get(tag).is_some_and(|z| z.head.head.serial > *serial)
                };
                let all = known.iter().enumerate();
                Ok(Response::ZoneNews { changed: all.filter(|x| newer(x.1)).map(|x| x.0 as u64).collect() })
            }
            Request::ZoneEval { zone_id, generation, points } => {
                if points.is_empty() || points.len() > MAX_BATCH {
                    return Err(Error::Malformed("evaluation batch size".into()));
                }
                budget(points.len())?;
                let find = || {
                    let s = self.shares.read().unwrap();
                    let k = s.get(&(zone_id, generation))?;
                    Some(ordns_core::batch::evaluate(k, &points))
                };
                let batch = block_in_place(|| {
                    find().or_else(|| {
                        self.reload();
                        find()
                    })
                });
                Ok(Response::Evaluated {
                    batch: batch.ok_or(Error::Unavailable("names not evaluated here".into()))??,
                })
            }
            Request::ZonePull { tag, since, after } => {
                Ok(Response::ZoneUpdate { update: block_in_place(|| self.changes(&tag, since, after))? })
            }
            Request::ZonePush { update } => {
                budget(1)?;
                self.push(update).await
            }
            Request::RootZone {} => resolver()?.root(false).await?.response(),
            Request::Resolve { name, rtype } => {
                if !self.role.read().unwrap().resolve {
                    return Err(Error::Unavailable("this server resolves for nobody".into()));
                }
                budget(1)?;
                Ok(Response::Evidence { evidence: resolver()?.prove(&name, rtype).await? })
            }
            r @ (Request::ZonePirIndex { .. }
            | Request::ZonePirQuery { .. }
            | Request::ZoneHePirQuery { .. }) => {
                let _permit = self.heavy.acquire().await.expect("never closed");
                block_in_place(|| self.private(r))
            }
            _ => Err(Error::Unavailable("not served by this role".into())),
        }
    }
}
