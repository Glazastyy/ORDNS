//! A zone as its holder keeps it: keys, records, and the signed versions
//! that servers replicate. The holder of a top-level domain, of a domain and
//! of a subdomain all use this same thing.

use crate::config::{hex32, read_json, write_json, ShareFile};
use crate::net::Peer;
use crate::node::now;
use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::hash::Hash;
use ordns_core::hierarchy::*;
use ordns_core::name::Name;
use ordns_core::publish::random32;
use ordns_core::rdata::{Entry, RData, RrType};
use ordns_core::trie::Trie;
use ordns_core::tvoprf::{decode_scalar, random_scalar, EvaluatorSet, KeyShare};
use ordns_core::types::{validate_rrsets, Material, RRset, DAY};
use redb::{Database, ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Records by [`order`] of their name; names without any are not listed.
const NAMES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("names");
const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// Octets of objects sent in one message.
pub const PART: usize = 8 << 20;

#[derive(Clone, Serialize, Deserialize)]
pub struct NamingFile {
    pub generation: u64,
    pub secret: String,
    /// Hexadecimal CBOR of the public [`EvaluatorSet`].
    pub set: String,
    pub evaluators: Vec<Peer>,
}

/// The secrets of a zone. Its records are in a database beside this file.
#[derive(Clone, Serialize, Deserialize)]
pub struct DomainFile {
    pub network_id: String,
    pub apex: String,
    pub zone_id: String,
    /// The key in use, then one that the parent may still name.
    pub keys: Vec<String>,
    pub servers: Vec<Peer>,
    #[serde(default)]
    pub naming: Option<NamingFile>,
    /// How long resolvers rely on the delegation to this zone, in seconds.
    pub ttl: u64,
    /// How long a version counts without being renewed.
    pub validity: u64,
}

/// What the holder of a zone sends to the holder of its parent.
#[derive(Clone, Serialize, Deserialize)]
pub struct DelegationRequest {
    pub apex: String,
    /// Hexadecimal CBOR of the [`Delegation`].
    pub delegation: String,
    pub signature: String,
}

impl DelegationRequest {
    /// Checks that whoever asks holds the key.
    pub fn verify(&self) -> Result<(Name, Delegation)> {
        let signature = hex::decode(&self.signature)?.try_into().ok().context("signature length")?;
        let delegation = Delegation::from_cbor(&hex::decode(&self.delegation)?)?;
        let r = Request { apex: Name::parse(&self.apex)?, delegation, signature };
        r.verify().context("the request is not signed by the key it presents")?;
        Ok((r.apex, r.delegation))
    }
}

pub fn endpoint(p: &Peer) -> Result<Endpoint> {
    Ok(Endpoint { addr: p.addr.to_string(), cert: hex32(&p.cert_sha256)? })
}

/// A new version of a zone, relative to the one with the root `base`.
#[derive(Clone)]
pub struct Commit {
    /// One for each key.
    pub heads: Vec<SignedHead>,
    pub base: Option<Hash>,
    pub objects: Vec<Object>,
    pub removed: Vec<Hash>,
}

/// What an old key signs to vouch for its successor.
pub fn endorsement_bytes(new_tag: &Hash) -> Vec<u8> {
    ordns_core::labelled!("ORDNS/zone-key-change/v2", new_tag)
}

pub enum Edit {
    /// All records of the name; none deletes them.
    Records(Vec<RRset>),
    Delegation(Option<Delegation>),
}

pub struct Domain {
    pub path: PathBuf,
    pub file: DomainFile,
    apex: Name,
    zone_id: Hash,
    keys: Vec<SigningKey>,
    naming: Option<(NamingKey, Naming)>,
    db: Database,
    trie: Trie<()>,
    heads: Vec<SignedHead>,
}

/// Octets that sort a name right before everything below it.
fn order(n: &Name) -> Vec<u8> {
    let mut labels: Vec<&[u8]> = n.labels().collect();
    labels.reverse();
    let mut v = vec![];
    for l in labels {
        l.iter().for_each(|c| if *c == 0 { v.extend([0, 1]) } else { v.push(*c) });
        v.extend([0, 0]);
    }
    v
}

/// `f` over `v`, on all processors if it is long.
fn parallel<T: Sync, R: Send>(v: &[T], f: impl Fn(&T) -> Result<R> + Sync) -> Result<Vec<R>> {
    let n = std::thread::available_parallelism().map_or(1, |n| n.get());
    if v.len() < 64 || n == 1 {
        return v.iter().map(f).collect();
    }
    let f = &f;
    std::thread::scope(|s| {
        let parts = v.chunks(v.len().div_ceil(n));
        let running: Vec<_> =
            parts.map(|c| s.spawn(move || c.iter().map(f).collect::<Result<Vec<R>>>())).collect();
        let mut out = Vec::with_capacity(v.len());
        for r in running {
            out.extend(r.join().expect("no panics")?);
        }
        Ok(out)
    })
}

impl Domain {
    /// Creates the files of a new zone. With `hidden`, evaluators are needed
    /// to look names up, `hidden` of them at a time, and servers cannot test
    /// guesses; their shares are returned.
    pub fn create(
        path: &Path,
        network_id: &str,
        apex: &Name,
        servers: Vec<Peer>,
        hidden: Option<(u64, Vec<Peer>)>,
    ) -> Result<(Self, Vec<ShareFile>)> {
        ensure!(!path.exists(), "{} already exists", path.display());
        ensure!(!servers.is_empty(), "a zone needs servers");
        let (mut naming, mut shares) = (None, vec![]);
        if let Some((threshold, evaluators)) = hidden {
            let key = NamingKey { generation: 1, secret: random_scalar(&mut rand_core::OsRng) };
            let (set, s) = key.split(0, evaluators.len() as u64, threshold)?;
            shares = s.iter().map(ShareFile::new).collect();
            naming = Some(NamingFile {
                generation: 1,
                secret: hex::encode(key.secret.to_bytes()),
                set: hex::encode(set.to_cbor()),
                evaluators,
            });
        }
        let file = DomainFile {
            network_id: network_id.into(),
            apex: apex.to_string(),
            zone_id: hex::encode(random32()),
            keys: vec![hex::encode(random32())],
            servers,
            naming,
            ttl: 3600,
            validity: 14 * DAY,
        };
        write_json(path, &file, true)?;
        Ok((Self::load(path)?, shares))
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file: DomainFile = read_json(path)?;
        let naming = file.naming.as_ref().map(|f| {
            let secret = decode_scalar(&hex32(&f.secret)?)?;
            let set = EvaluatorSet::from_cbor(&hex::decode(&f.set)?)?;
            let endpoints = f.evaluators.iter().map(endpoint).collect::<Result<_>>()?;
            anyhow::Ok((NamingKey { generation: f.generation, secret }, Naming { set, endpoints }))
        });
        // Not what a server started beside it would use.
        let db = path.with_extension("records");
        let db = Database::create(&db).with_context(|| format!("opening {}", db.display()))?;
        let t = db.begin_write()?;
        t.open_table(NAMES)?;
        t.open_table(OBJECTS)?;
        t.open_table(META)?;
        t.commit()?;
        let t = db.begin_read()?;
        let mut leaves = vec![];
        for e in t.open_table(OBJECTS)?.iter()? {
            let o = Object::from_cbor(e?.1.value())?;
            leaves.push((o.index, o.digest(), ()));
        }
        let heads: Vec<SignedHead> = match t.open_table(META)?.get("heads")? {
            Some(h) => Vec::from_cbor(h.value())?,
            None => vec![],
        };
        let trie = Trie::build(leaves)?;
        ensure!(heads.iter().all(|h| h.head.root == trie.root()), "the database of the zone is damaged");
        Ok(Domain {
            path: path.into(),
            apex: Name::parse(&file.apex)?,
            zone_id: hex32(&file.zone_id)?,
            keys: file.keys.iter().map(|k| Ok(SigningKey::from_bytes(&hex32(k)?))).collect::<Result<_>>()?,
            naming: naming.transpose()?,
            file,
            db,
            trie,
            heads,
        })
    }

    pub fn save(&self) -> Result<()> {
        write_json(&self.path, &self.file, true)
    }
    pub fn apex(&self) -> &Name {
        &self.apex
    }
    /// The newest version, under the current key.
    pub fn head(&self) -> Option<&SignedHead> {
        self.heads.first()
    }
    /// Number of names, including those that exist for others below them.
    pub fn len(&self) -> usize {
        self.trie.len()
    }
    pub fn is_empty(&self) -> bool {
        self.trie.is_empty()
    }

    pub fn delegation(&self) -> Result<Delegation> {
        let d = Delegation {
            version: VERSION,
            zone_id: self.zone_id,
            key: self.keys[0].verifying_key().to_bytes(),
            servers: self.file.servers.iter().map(endpoint).collect::<Result<_>>()?,
            naming: self.naming.as_ref().map(|n| n.1.clone()),
            ttl: self.file.ttl,
        };
        d.validate()?;
        Ok(d)
    }

    pub fn request(&self) -> Result<DelegationRequest> {
        let r = Request::new(self.apex.clone(), self.delegation()?, &self.keys[0]);
        Ok(DelegationRequest {
            apex: r.apex.to_string(),
            delegation: hex::encode(r.delegation.to_cbor()),
            signature: hex::encode(r.signature),
        })
    }

    /// Starts using a new key. Versions are signed with both until
    /// [`Domain::retire`], as the parent and caches still name the old one.
    pub fn rotate(&mut self) -> Result<()> {
        ensure!(self.keys.len() == 1, "the previous change of key has not been concluded");
        self.file.keys.insert(0, hex::encode(random32()));
        self.save()?;
        self.keys.insert(0, SigningKey::from_bytes(&hex32(&self.file.keys[0])?));
        Ok(())
    }
    /// Lets servers take the zone under its new key before the parent names it.
    pub fn endorsement(&self) -> Option<(Hash, [u8; 64])> {
        let [new, old] = &self.keys[..] else { return None };
        let tag = zone_tag(&self.zone_id, &new.verifying_key().to_bytes());
        let s = ed25519_dalek::Signer::sign(old, &endorsement_bytes(&tag));
        Some((old.verifying_key().to_bytes(), s.to_bytes()))
    }
    pub fn retire(&mut self) -> Result<()> {
        ensure!(self.keys.len() > 1, "there is no old key");
        self.file.keys.truncate(1);
        self.keys.truncate(1);
        self.save()
    }

    fn material(&self, n: &Name) -> Material {
        match &self.naming {
            Some((k, _)) => k.material(&self.zone_id, n),
            None => open_material(&self.zone_id, n),
        }
    }

    /// Everything the zone says about one name.
    pub fn content(&self, n: &Name) -> Result<Option<Content>> {
        let t = self.db.begin_read()?.open_table(NAMES)?;
        Ok(t.get(&order(n)[..])?.map(|v| Content::from_cbor(v.value())).transpose()?)
    }

    /// Calls `f` with every name that has records or a delegation.
    pub fn each(&self, mut f: impl FnMut(Content) -> Result<()>) -> Result<()> {
        for e in self.db.begin_read()?.open_table(NAMES)?.iter()? {
            f(Content::from_cbor(e?.1.value())?)?;
        }
        Ok(())
    }

    /// Whether some name between the apex and `n` belongs to another zone.
    fn cut_above(
        &self,
        t: &impl ReadableTable<&'static [u8], &'static [u8]>,
        n: &Name,
    ) -> Result<Option<Name>> {
        let mut p = n.parent();
        while let Some(x) = p.filter(|x| x != &self.apex && x.is_within(&self.apex)) {
            if let Some(v) = t.get(&order(&x)[..])? {
                let c = Content::from_cbor(v.value())?;
                if c.delegation.is_some() || c.set(RrType::NS).is_some() {
                    return Ok(Some(x));
                }
            }
            p = x.parent();
        }
        Ok(None)
    }

    /// Applies `edits` and signs the outcome: a signature for the whole, and
    /// work only for the names that change.
    pub fn commit(&mut self, edits: Vec<(Name, Edit)>) -> Result<Commit> {
        let t = self.db.begin_write()?;
        let (commit, trie) = {
            let mut names = t.open_table(NAMES)?;
            let mut objects = t.open_table(OBJECTS)?;
            let mut changed = BTreeSet::new();
            let mut numbered = false;
            for (name, edit) in edits {
                ensure!(name.is_within(&self.apex), "{name} is not in {}", self.apex);
                let k = order(&name);
                let old = names.get(&k[..])?.map(|v| Content::from_cbor(v.value())).transpose()?;
                let mut c =
                    old.clone().unwrap_or(Content { name: name.clone(), rrsets: vec![], delegation: None });
                match edit {
                    Edit::Records(r) => c.rrsets = r,
                    Edit::Delegation(d) => {
                        ensure!(name != self.apex, "a zone cannot delegate its own apex");
                        c.delegation = d;
                    }
                }
                c.validate().with_context(|| name.to_string())?;
                let empty = c.rrsets.is_empty() && c.delegation.is_none();
                if old.as_ref() == Some(&c) || old.is_none() && empty {
                    continue;
                }
                let soa = |c: &Content| c.set(RrType::SOA).cloned();
                numbered |= name == self.apex && old.as_ref().and_then(soa) != soa(&c);
                if empty {
                    names.remove(&k[..])?;
                } else {
                    names.insert(&k[..], &c.to_cbor()[..])?;
                }
                changed.insert(name);
            }
            for n in &changed {
                if let Some(cut) = self.cut_above(&names, n)? {
                    if names.get(&order(n)[..])?.is_some() {
                        bail!("{n} belongs to the zone delegated at {cut}");
                    }
                }
            }
            // Secondaries and caches of old look at the serial of the SOA.
            let k = order(&self.apex);
            let apex = names.get(&k[..])?.map(|v| Content::from_cbor(v.value())).transpose()?;
            if let Some(mut c) = apex.filter(|_| !changed.is_empty() && !numbered) {
                if let Some(s) = c.rrsets.iter_mut().find(|s| s.rtype == RrType::SOA) {
                    let v = &mut s.values[0];
                    let serial = v.soa_numbers().expect("SOA").0.wrapping_add(1);
                    *v = v.clone().with_serial(serial);
                    names.insert(&k[..], &c.to_cbor()[..])?;
                    changed.insert(self.apex.clone());
                }
            }
            // A name exists if it has something or if something lies below.
            let mut touched: BTreeMap<Name, bool> = changed.iter().map(|n| (n.clone(), true)).collect();
            for n in &changed {
                let mut p = n.parent();
                while let Some(x) = p.filter(|x| x.is_within(&self.apex) && !touched.contains_key(x)) {
                    p = x.parent();
                    touched.insert(x, false);
                }
            }
            if self.trie.is_empty() {
                touched.entry(self.apex.clone()).or_insert(true);
            }
            let mut wanted = vec![];
            for (n, own) in touched {
                let k = order(&n);
                let c = names.get(&k[..])?.map(|v| Content::from_cbor(v.value())).transpose()?;
                let below = c.is_some() || n == self.apex || {
                    let next = names.range(&k[..]..)?.next().transpose()?;
                    next.is_some_and(|(x, _)| x.value().starts_with(&k))
                };
                let empty = Content { name: n.clone(), rrsets: vec![], delegation: None };
                wanted.push((n, own, below.then(|| c.unwrap_or(empty))));
            }
            let trie = &self.trie;
            let sealed = parallel(&wanted, |(n, own, c)| {
                let m = self.material(n);
                let known = trie.get(&m.index).is_some();
                let new = c.as_ref().filter(|_| *own || !known);
                let o = new.map(|c| Object::seal(&self.zone_id, &m, c)).transpose()?;
                Ok((m.index, known && c.is_none(), o.map(|o| (o.digest(), o))))
            })?;
            let mut trie = self.trie.clone();
            let mut commit = Commit {
                base: self.heads.first().map(|h| h.head.root),
                heads: vec![],
                objects: vec![],
                removed: vec![],
            };
            let bulk = trie.is_empty();
            let mut leaves = vec![];
            for (index, gone, new) in sealed {
                if gone {
                    trie.remove(&index);
                    objects.remove(&index[..])?;
                    commit.removed.push(index);
                }
                if let Some((digest, o)) = new {
                    if bulk {
                        leaves.push((index, digest, ()));
                    } else {
                        trie.insert(index, digest, ());
                    }
                    objects.insert(&index[..], &o.to_cbor()[..])?;
                    commit.objects.push(o);
                }
            }
            if bulk {
                trie = Trie::build(leaves)?;
            }
            // In the order in which servers expect parts.
            commit.objects.sort_unstable_by_key(|o| o.index);
            let issued = now();
            let head = Head {
                version: VERSION,
                network_id: self.file.network_id.clone(),
                zone_id: self.zone_id,
                key: [0; 32],
                serial: self.heads.first().map_or(1, |h| h.head.serial + 1),
                root: trie.root(),
                objects: trie.len() as u64,
                naming: naming_id(self.naming.as_ref().map(|n| &n.1.set)),
                issued,
                expires: issued + self.file.validity,
            };
            let sign = |k: &SigningKey| Head { key: k.verifying_key().to_bytes(), ..head.clone() }.sign(k);
            commit.heads = self.keys.iter().map(sign).collect();
            t.open_table(META)?.insert("heads", &commit.heads.to_cbor()[..])?;
            t.open_table(META)?.insert("pending", &[1][..])?;
            (commit, trie)
        };
        t.commit()?;
        (self.trie, self.heads) = (trie, commit.heads.clone());
        Ok(commit)
    }

    /// Makes the records be exactly those of `new`. Delegations stay where
    /// `new` still has the NS records of the child, or never had any.
    pub fn replacement(&self, new: BTreeMap<Name, Vec<RRset>>) -> Result<Vec<(Name, Edit)>> {
        let (mut edits, mut kept) = (vec![], BTreeSet::new());
        self.each(|c| {
            match new.get(&c.name) {
                Some(r) if *r == c.rrsets => {}
                Some(r) => edits.push((c.name.clone(), Edit::Records(r.clone()))),
                None => {
                    if c.delegation.is_some() && c.set(RrType::NS).is_some() {
                        edits.push((c.name.clone(), Edit::Delegation(None)));
                    }
                    if !c.rrsets.is_empty() {
                        edits.push((c.name.clone(), Edit::Records(vec![])));
                    }
                }
            }
            kept.insert(c.name);
            Ok(())
        })?;
        edits.extend(new.into_iter().filter(|(n, _)| !kept.contains(n)).map(|(n, r)| (n, Edit::Records(r))));
        Ok(edits)
    }

    /// The newest version in full, in parts of about [`PART`] octets.
    pub fn whole(&self, after: Option<Hash>) -> Result<(Vec<Object>, bool)> {
        use std::ops::Bound::*;
        let t = self.db.begin_read()?.open_table(OBJECTS)?;
        let from = after.unwrap_or_default();
        let start = if after.is_some() { Excluded(&from[..]) } else { Unbounded };
        let (mut out, mut size) = (vec![], 0);
        for e in t.range::<&[u8]>((start, Unbounded))? {
            let v = e?.1;
            if size > PART {
                return Ok((out, true));
            }
            size += v.value().len();
            out.push(Object::from_cbor(v.value())?);
        }
        Ok((out, false))
    }
    pub fn heads(&self) -> &[SignedHead] {
        &self.heads
    }

    /// Whether some server may not have the newest version.
    pub fn pending(&self) -> Result<bool> {
        Ok(self.db.begin_read()?.open_table(META)?.get("pending")?.is_some())
    }
    /// Whether all its servers have taken it once, under the current key.
    pub fn accepted(&self) -> Result<bool> {
        let known = self.db.begin_read()?.open_table(META)?;
        let known = known.get("accepted")?.map(|v| v.value().to_vec());
        Ok(known == Some(self.delegation()?.to_cbor()))
    }
    pub fn published(&self) -> Result<()> {
        let t = self.db.begin_write()?;
        t.open_table(META)?.remove("pending")?;
        t.open_table(META)?.insert("accepted", &self.delegation()?.to_cbor()[..])?;
        Ok(t.commit()?)
    }

    /// Shares for the evaluators, made anew from the same key.
    pub fn reshare(&mut self, threshold: u64, evaluators: Vec<Peer>) -> Result<Vec<ShareFile>> {
        let (key, old) = self.naming.as_mut().context("names of this zone are not hidden")?;
        let (set, shares): (_, Vec<KeyShare>) =
            key.split(old.set.sharing_epoch + 1, evaluators.len() as u64, threshold)?;
        let f = self.file.naming.as_mut().expect("as above");
        f.set = hex::encode(set.to_cbor());
        *old = Naming { set, endpoints: evaluators.iter().map(endpoint).collect::<Result<_>>()? };
        f.evaluators = evaluators;
        self.save()?;
        Ok(shares.iter().map(ShareFile::new).collect())
    }
}

/// A list of records as one of names.
#[derive(Debug, Default)]
pub struct Contents {
    pub serial: u32,
    pub names: BTreeMap<Name, Vec<RRset>>,
    /// What does not belong in this zone, for people to judge.
    pub skipped: BTreeSet<String>,
}

/// Groups the records of the zone `apex`, from a master file or a transfer.
pub fn contents(apex: &Name, records: Vec<Entry>) -> Contents {
    let mut out = Contents::default();
    let cuts: BTreeSet<Name> = records
        .iter()
        .filter(|r| r.data.rtype() == RrType::NS && r.name != *apex)
        .map(|r| r.name.clone())
        .collect();
    let above = |n: &Name| {
        let mut p = n.parent();
        while let Some(x) = p.filter(|x| x.is_within(apex)) {
            if cuts.contains(&x) {
                return true;
            }
            p = x.parent();
        }
        false
    };
    let mut sets: BTreeMap<Name, BTreeMap<RrType, RRset>> = BTreeMap::new();
    for r in records {
        let t = r.data.rtype();
        // All that a parent says about a child.
        let at_cut = [RrType::NS, RrType::DS].contains(&t);
        let why = if !r.name.is_within(apex) {
            Some("outside the zone")
        } else if above(&r.name) || !at_cut && cuts.contains(&r.name) {
            Some("belongs to the zone delegated there")
        } else {
            None
        };
        if let Some(why) = why {
            out.skipped.insert(format!("{} {t}: {why}", r.name));
            continue;
        }
        if let Some((serial, _)) = r.data.soa_numbers() {
            out.serial = serial;
        }
        let ttl = r.ttl.into();
        let set = sets.entry(r.name).or_default();
        let s = set.entry(t).or_insert(RRset { rtype: t, ttl, values: vec![] });
        s.ttl = s.ttl.min(ttl);
        s.values.push(r.data);
    }
    for (n, s) in sets {
        // Servers rotate records; the order means nothing.
        let ordered = |mut s: RRset| {
            s.values.sort();
            s.values.dedup();
            s
        };
        let s: Vec<_> = s.into_values().map(ordered).collect();
        match validate_rrsets(&s) {
            Ok(()) => drop(out.names.insert(n, s)),
            Err(e) => drop(out.skipped.insert(format!("{n}: {}", e.detail()))),
        }
    }
    out
}

/// SOA and NS records for a new zone.
pub fn initial(apex: &Name, ns: &[Name]) -> Result<Vec<RRset>> {
    let first = ns.first().cloned().unwrap_or(Name::parse("ordns.invalid")?);
    let mail = apex.child(b"hostmaster").unwrap_or_else(|_| apex.clone());
    let soa = RData::soa(&first, &mail, 1, [3600, 600, 1_209_600, 300]);
    let mut sets = vec![];
    if !ns.is_empty() {
        sets.push(RRset { rtype: RrType::NS, ttl: 3600, values: ns.iter().map(RData::ns).collect() });
    }
    sets.push(RRset { rtype: RrType::SOA, ttl: 3600, values: vec![soa] });
    Ok(sets)
}

/// Shares of zones that a server evaluates names for.
#[derive(Clone, Serialize, Deserialize)]
pub struct ZoneShare {
    pub zone_id: String,
    #[serde(flatten)]
    pub share: ShareFile,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordns_core::rdata::parse_zone;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn domain(hidden: bool) -> (tempfile::TempDir, Domain) {
        let tmp = tempfile::tempdir().unwrap();
        let p = Peer { addr: "127.0.0.1:1".parse().unwrap(), cert_sha256: "00".repeat(32) };
        let hidden = hidden.then(|| (2, vec![p.clone(); 3]));
        let (d, s) = Domain::create(&tmp.path().join("z.json"), "t", &n("a.net"), vec![p], hidden).unwrap();
        assert_eq!(s.len(), if d.naming.is_some() { 3 } else { 0 });
        (tmp, d)
    }
    fn load(d: &mut Domain, text: &str) -> Commit {
        let c = contents(d.apex(), parse_zone(&format!("$TTL 60\n{text}"), d.apex()).unwrap());
        assert!(c.skipped.is_empty(), "{:?}", c.skipped);
        let r = d.replacement(c.names).unwrap();
        d.commit(r).unwrap()
    }

    #[test]
    fn versions_follow_from_one_another() {
        for hidden in [false, true] {
            let (tmp, mut d) = domain(hidden);
            let c = load(&mut d, "@ SOA a b 5 1 1 1 1\nwww A 192.0.2.1\nx.y.z A 192.0.2.2\n");
            // Apex, www, x.y.z, and the empty y.z and z.
            assert_eq!((c.base, c.objects.len(), d.len()), (None, 5, 5));
            let find = |c: &Commit, d: &Domain, s: &str| {
                let m = d.material(&n(s));
                c.objects.iter().find(|o| o.index == m.index).map(|o| o.open(&d.zone_id, &m, &n(s)).unwrap())
            };
            assert!(find(&c, &d, "y.z.a.net").unwrap().rrsets.is_empty());

            // One name changes: that one and the serial of the SOA.
            let e = vec![RRset { rtype: RrType::A, ttl: 1, values: vec![RData::a([192, 0, 2, 9])] }];
            let two = d.commit(vec![(n("www.a.net"), Edit::Records(e))]).unwrap();
            assert_eq!((two.base, two.objects.len()), (Some(c.heads[0].head.root), 2));
            let soa = find(&two, &d, "a.net").unwrap().rrsets[0].values[0].soa_numbers().unwrap();
            assert_eq!(soa.0, 6);

            // The last name below takes the empty ones with it.
            let three = d.commit(vec![(n("x.y.z.a.net"), Edit::Records(vec![]))]).unwrap();
            assert_eq!((three.removed.len(), d.len()), (3, 2));
            assert_eq!(three.heads[0].head.serial, 3);

            // Reopening finds the same.
            let root = d.trie.root();
            drop(d);
            let d = Domain::load(&tmp.path().join("z.json")).unwrap();
            assert_eq!((d.trie.root(), d.whole(None).unwrap().0.len()), (root, 2));
        }
    }

    #[test]
    fn cuts_are_respected() {
        let (_tmp, mut d) = domain(false);
        load(&mut d, "@ SOA a b 5 1 1 1 1\nsub NS ns.sub\n");
        let e = || vec![RRset { rtype: RrType::A, ttl: 1, values: vec![RData::a([192, 0, 2, 9])] }];
        assert!(d.commit(vec![(n("www.sub.a.net"), Edit::Records(e()))]).is_err());
        assert!(d.commit(vec![(n("b.net"), Edit::Records(e()))]).is_err());
        assert_eq!(d.len(), 2, "what fails leaves nothing behind");
        let text = "$TTL 1\nsub NS ns.sub\nns.sub A 192.0.2.1\nb.org. A 192.0.2.1\nw A 192.0.2.1\nw CNAME x";
        let c = contents(d.apex(), parse_zone(text, d.apex()).unwrap());
        assert_eq!((c.names.len(), c.skipped.len()), (1, 3), "{:?}", c.skipped);
    }

    #[test]
    fn both_keys_sign_during_a_change() {
        let (_tmp, mut d) = domain(false);
        d.commit(vec![]).unwrap();
        let old = d.head().unwrap().head.key;
        d.rotate().unwrap();
        let c = d.commit(vec![]).unwrap();
        assert_eq!((c.heads.len(), c.heads[1].head.key), (2, old));
        assert_eq!(c.heads[0].head.key, d.delegation().unwrap().key);
        assert!(d.rotate().is_err());
        d.retire().unwrap();
        assert_eq!(d.commit(vec![]).unwrap().heads.len(), 1);
        let (name, dl) = d.request().unwrap().verify().unwrap();
        assert_eq!((name, dl), (n("a.net"), d.delegation().unwrap()));
    }
}
