//! The delegated namespace: root, top-level domains, domains, subdomains.
//!
//! Each zone is a map of its own, signed as a whole by its holder. A parent
//! authorizes a child by an object that names the child's key and servers;
//! the root's own map, of top-level domains only, is part of the state that
//! the root servers finalize. Whoever serves a zone needs no authority over it.
//!
//! The objects are sealed: a server without the zone's evaluation key sees
//! indices and ciphertexts, not names, types or values.

use crate::cbor::{Bytes, Cbor};
use crate::error::{malformed, Error, Result};
use crate::hash::Hash;
use crate::manifest::{count_signatures, Manifest};
use crate::name::Name;
use crate::trie::{Path, Trie};
use crate::tvoprf::{self, EvaluatorSet, KeyShare};
use crate::types::{expand_material, validate_rrsets, verify_sig, Material, RRset, RrType};
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha512};
use std::sync::Arc;
use zeroize::{Zeroize, Zeroizing};

pub const VERSION: u64 = 2;
/// Largest content of one name, before sealing.
pub const MAX_CONTENT: usize = 1 << 20;
const MAX_ENDPOINTS: usize = 32;

cbor_struct! {
/// Address of a server and the SHA-256 of its certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Endpoint { pub addr: String, pub cert: [u8; 32] }
}

cbor_struct! {
/// Who evaluates the names of a zone, in the order of their indices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Naming { pub set: EvaluatorSet, pub endpoints: Vec<Endpoint> }
}

cbor_struct! {
/// What a parent certifies about a child.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delegation {
    pub version: u64,
    /// Chosen by the holder at random; outlives changes of key.
    pub zone_id: [u8; 32],
    pub key: [u8; 32],
    pub servers: Vec<Endpoint>,
    /// `None`: indices are plain hashes of the names. Faster and without
    /// evaluators, but servers can then test guesses.
    pub naming: Option<Naming>,
    /// How long to rely on it before looking for a newer one, in seconds.
    pub ttl: u64,
}
}

/// Identifies a zone under one key; what servers file it under.
pub fn zone_tag(zone_id: &Hash, key: &Hash) -> Hash {
    hash_labelled!("ORDNS/zone-tag/v2", zone_id, key)
}

/// Digest of the rules that turn names into indices.
pub fn naming_id(set: Option<&EvaluatorSet>) -> Hash {
    hash_labelled!("ORDNS/naming/v2", &set.cloned())
}

impl Delegation {
    pub fn tag(&self) -> Hash {
        zone_tag(&self.zone_id, &self.key)
    }
    pub fn set(&self) -> Option<&EvaluatorSet> {
        self.naming.as_ref().map(|n| &n.set)
    }
    pub fn validate(&self) -> Result<()> {
        if self.version != VERSION {
            return Err(Error::UnsupportedSuite);
        }
        if self.servers.is_empty() || self.servers.len() > MAX_ENDPOINTS || self.ttl > 7 * 86_400 {
            return malformed("delegation: servers or ttl");
        }
        if let Some(n) = &self.naming {
            n.set.validate()?;
            if n.endpoints.len() != n.set.share_keys.len() || n.endpoints.len() > MAX_ENDPOINTS {
                return malformed("delegation: evaluators");
            }
        }
        Ok(())
    }
}

// ---- Names to indices -------------------------------------------------------

/// tVOPRF input of `name` in a zone.
pub fn zone_input(zone_id: &Hash, generation: u64, name: &Name) -> Vec<u8> {
    labelled!("ORDNS/zone-name/v2", zone_id, &generation, name)
}
pub fn zone_material(zone_id: &Hash, generation: u64, y: &[u8; 64]) -> Material {
    expand_material(&hash_labelled!("ORDNS/zone-salt/v2", zone_id, &generation), y)
}
/// Index and key of a name in a zone without evaluators.
pub fn open_material(zone_id: &Hash, name: &Name) -> Material {
    let y: [u8; 64] = Sha512::digest(labelled!("ORDNS/zone-open/v2", zone_id, name)).into();
    zone_material(zone_id, 0, &y)
}

/// The evaluation key of a zone, known to its holder.
#[derive(Clone)]
pub struct NamingKey {
    pub generation: u64,
    pub secret: Scalar,
}

impl Drop for NamingKey {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl NamingKey {
    pub fn material(&self, zone_id: &Hash, name: &Name) -> Material {
        let x = zone_input(zone_id, self.generation, name);
        let e = tvoprf::hash_to_group(&x) * self.secret;
        let y = Zeroizing::new(tvoprf::finalize_unblinded(&x, &tvoprf::encode_point(&e)));
        zone_material(zone_id, self.generation, &y)
    }

    /// Shares for `n` evaluators, any `t` of which can evaluate. The holder
    /// knows the names anyway, so there is nothing to hide from them.
    pub fn split(&self, sharing_epoch: u64, n: u64, t: u64) -> Result<(EvaluatorSet, Vec<KeyShare>)> {
        if t == 0 || t > n || n > MAX_ENDPOINTS as u64 {
            return malformed("evaluators: threshold");
        }
        let mut coeffs = vec![self.secret];
        coeffs.extend((1..t).map(|_| tvoprf::random_scalar(&mut rand_core::OsRng)));
        let at = |i: u64| coeffs.iter().rev().fold(Scalar::ZERO, |a, c| a * Scalar::from(i) + c);
        let share = |index| KeyShare { index, generation: self.generation, sharing_epoch, secret: at(index) };
        let shares: Vec<_> = (1..=n).map(share).collect();
        let whole = KeyShare { secret: self.secret, ..share(1) };
        let set = EvaluatorSet {
            generation: self.generation,
            sharing_epoch,
            threshold: t,
            public_key: whole.public(),
            share_keys: shares.iter().map(KeyShare::public).collect(),
        };
        coeffs.zeroize();
        set.validate()?;
        Ok((set, shares))
    }
}

// ---- Objects ----------------------------------------------------------------

cbor_struct! {
/// Everything a zone says about one name. Empty for a name that exists only
/// because others lie below it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Content {
    pub name: Name,
    pub rrsets: Vec<RRset>,
    pub delegation: Option<Delegation>,
}
}

impl Content {
    pub fn validate(&self) -> Result<()> {
        validate_rrsets(&self.rrsets)?;
        if let Some(d) = &self.delegation {
            d.validate()?;
            // What else there may be belongs to the child.
            let parental = |s: &RRset| matches!(s.rtype, RrType::NS | RrType::DS);
            if !self.rrsets.iter().all(parental) {
                return malformed("a delegated name has only NS and DS besides");
            }
        }
        Ok(())
    }
    pub fn set(&self, t: RrType) -> Option<&RRset> {
        self.rrsets.iter().find(|s| s.rtype == t)
    }
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORDNS/zone-content/v2", self)
    }
}

cbor_struct! {
/// The opaque form of a [`Content`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub index: [u8; 32],
    /// Tag of the delegated zone, so that servers can check a chain of
    /// delegations without knowing the names along it.
    pub child: Option<[u8; 32]>,
    pub nonce: [u8; 12],
    pub ciphertext: Bytes,
}
}

fn object_key(m: &Material) -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0; 32]);
    let hk = Hkdf::<Sha256>::from_prk(&m.read_key).expect("32-octet PRK");
    hk.expand(b"ORDNS/zone-object/v2", &mut *k).expect("valid length");
    k
}

impl Object {
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORDNS/zone-object/v2", self)
    }
    fn aad(&self, zone_id: &Hash) -> Vec<u8> {
        labelled!("ORDNS/zone-aad/v2", zone_id, &self.index, &self.child)
    }

    pub fn seal(zone_id: &Hash, m: &Material, c: &Content) -> Result<Self> {
        c.validate()?;
        let body = Zeroizing::new(c.to_cbor());
        if body.len() > MAX_CONTENT {
            return malformed(format!("{}: too much data for one name", c.name));
        }
        // Sizes tell no more than a power of two.
        let mut plain = Zeroizing::new((body.len() as u32).to_be_bytes().to_vec());
        plain.extend_from_slice(&body);
        let size = plain.len().next_power_of_two().max(256);
        plain.resize(size, 0);
        let nonce: [u8; 12] = crate::publish::random32()[..12].try_into().expect("12 octets");
        let child = c.delegation.as_ref().map(Delegation::tag);
        let mut o = Object { index: m.index, child, nonce, ciphertext: Bytes::default() };
        o.ciphertext.0 = Aes256GcmSiv::new((&*object_key(m)).into())
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &o.aad(zone_id) })
            .map_err(|_| Error::Malformed("encryption failed".into()))?;
        Ok(o)
    }

    /// Opens the object of `name`, whose place in the zone was verified.
    pub fn open(&self, zone_id: &Hash, m: &Material, name: &Name) -> Result<Content> {
        let corrupt = |s: &str| Error::CorruptRecord(s.into());
        let plain = Zeroizing::new(
            Aes256GcmSiv::new((&*object_key(m)).into())
                .decrypt(
                    Nonce::from_slice(&self.nonce),
                    Payload { msg: &self.ciphertext.0, aad: &self.aad(zone_id) },
                )
                .map_err(|_| corrupt("authentication tag"))?,
        );
        let n = plain.get(..4).ok_or(corrupt("length"))?;
        let n = u32::from_be_bytes(n.try_into().expect("four octets")) as usize;
        let c = Content::from_cbor(plain[4..].get(..n).ok_or(corrupt("length"))?)
            .and_then(|c| c.validate().map(|_| c))
            .map_err(|e| corrupt(&e.detail()))?;
        if c.name != *name || self.child != c.delegation.as_ref().map(Delegation::tag) {
            return Err(corrupt("the object belongs to another name or zone"));
        }
        Ok(c)
    }
}

// ---- Signed state of a zone -------------------------------------------------

cbor_struct! {
/// One version of a zone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub version: u64,
    pub network_id: String,
    pub zone_id: [u8; 32],
    pub key: [u8; 32],
    pub serial: u64,
    pub root: [u8; 32],
    pub objects: u64,
    /// See [`naming_id`]: tells readers with an old delegation that they
    /// would look in the wrong places.
    pub naming: [u8; 32],
    pub issued: u64,
    pub expires: u64,
}
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedHead { pub head: Head, pub signature: [u8; 64] }
}

/// Difference between clocks that readers put up with, in seconds.
pub const CLOCK_DRIFT: u64 = 300;

impl Head {
    fn signing_bytes(&self) -> Vec<u8> {
        labelled!("ORDNS/zone-head/v2", self)
    }
    pub fn sign(self, key: &SigningKey) -> SignedHead {
        let signature = key.sign(&self.signing_bytes()).to_bytes();
        SignedHead { head: self, signature }
    }
    pub fn tag(&self) -> Hash {
        zone_tag(&self.zone_id, &self.key)
    }
}

impl SignedHead {
    /// Checks everything but expiry, which is the reader's to judge.
    pub fn verify(&self, network_id: &str, tag: &Hash, now: u64) -> Result<()> {
        let h = &self.head;
        if h.version != VERSION {
            return Err(Error::UnsupportedSuite);
        }
        if h.network_id != network_id || h.tag() != *tag {
            return Err(Error::InvalidProof("signed state of another zone".into()));
        }
        if h.issued > now + CLOCK_DRIFT {
            return Err(Error::StaleCheckpoint("zone from the future; check the local clock".into()));
        }
        verify_sig(&h.key, &h.signing_bytes(), &self.signature)
    }
    pub fn expired(&self, now: u64) -> bool {
        self.head.expires <= now
    }
}

cbor_struct! {
/// Proof that one zone delegates to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link { pub head: SignedHead, pub object: Object, pub path: Path }
}

/// Follows `links` from a top-level domain down to the zone `tag`. Expired
/// parents still count: their silence does not undo what they signed.
pub fn verify_chain(
    network_id: &str,
    top_level: impl Fn(&Hash) -> bool,
    links: &[Link],
    tag: &Hash,
    now: u64,
) -> Result<()> {
    let bad = |s: &str| Err(Error::InvalidProof(s.into()));
    if links.len() > 32 {
        return malformed("chain too long");
    }
    let first = links.first().map_or(*tag, |l| l.head.head.tag());
    if !top_level(&first) {
        return bad("the root does not delegate to that top-level domain");
    }
    for (i, l) in links.iter().enumerate() {
        let next = links.get(i + 1).map_or(*tag, |l| l.head.head.tag());
        l.head.verify(network_id, &l.head.head.tag(), now)?;
        l.path.verify(&l.head.head.root, &l.object.index, Some(&l.object.digest()))?;
        if l.object.child != Some(next) {
            return bad("broken chain of delegations");
        }
    }
    Ok(())
}

// ---- The root ---------------------------------------------------------------

cbor_struct! {
/// A top-level domain, or its removal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TopLevel { pub name: Name, pub delegation: Option<Delegation> }
}

/// The root zone: names and delegations, in clear, as they are public.
pub type RootZone = Trie<Arc<(Name, Delegation)>>;

pub fn root_key(name: &Name) -> Hash {
    hash_labelled!("ORDNS/root-key/v2", name)
}

pub fn root_insert(z: &mut RootZone, name: &Name, d: &Delegation) {
    let e = (name.clone(), d.clone());
    z.insert(root_key(name), hash_labelled!("ORDNS/root-entry/v2", name, d), Arc::new(e));
}

/// Applies changes; the root delegates top-level domains and nothing else.
pub fn root_apply(z: &mut RootZone, changes: &[TopLevel]) -> Result<()> {
    for c in changes {
        if !c.name.is_host() || c.name.labels().count() != 1 {
            return malformed(format!("{}: the root holds top-level domains only", c.name));
        }
        match &c.delegation {
            Some(d) => {
                d.validate()?;
                root_insert(z, &c.name, d);
            }
            None if z.remove(&root_key(&c.name)) => {}
            None => return Err(Error::Conflict(format!("{} is not delegated", c.name))),
        }
    }
    Ok(())
}

cbor_struct! {
/// A change to the root zone. Serial numbers are consecutive, so that each
/// change applies once, to the state its signers saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootChange { pub network_id: String, pub serial: u64, pub changes: Vec<TopLevel> }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedRootChange {
    pub change: RootChange,
    /// `(index into the governance keys, signature)`.
    pub signatures: Vec<(u64, [u8; 64])>,
}
}

impl RootChange {
    fn signing_bytes(&self) -> Vec<u8> {
        labelled!("ORDNS/root-change/v2", self)
    }
    pub fn sign(&self, key: &SigningKey) -> [u8; 64] {
        key.sign(&self.signing_bytes()).to_bytes()
    }
}

impl SignedRootChange {
    pub fn verify(&self, m: &Manifest, current_serial: u64) -> Result<()> {
        let c = &self.change;
        if c.network_id != m.network_id || c.changes.is_empty() {
            return malformed("root change: network or content");
        }
        if c.serial != current_serial + 1 {
            return Err(Error::Conflict(format!("the root zone is at serial {current_serial}")));
        }
        let n = count_signatures(&m.governance_keys, &self.signatures, &c.signing_bytes())?;
        if (n as u64) < m.governance_threshold {
            return Err(Error::InvalidProof("not enough governance signatures".into()));
        }
        Ok(())
    }
}

/// What the holder of a zone hands to the parent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub apex: Name,
    pub delegation: Delegation,
    pub signature: [u8; 64],
}

impl Request {
    fn signing_bytes(apex: &Name, d: &Delegation) -> Vec<u8> {
        labelled!("ORDNS/delegation-request/v2", apex, d)
    }
    pub fn new(apex: Name, delegation: Delegation, key: &SigningKey) -> Self {
        let signature = key.sign(&Self::signing_bytes(&apex, &delegation)).to_bytes();
        Request { apex, delegation, signature }
    }
    /// Whoever asks must hold the key that is to be delegated to.
    pub fn verify(&self) -> Result<()> {
        self.delegation.validate()?;
        verify_sig(&self.delegation.key, &Self::signing_bytes(&self.apex, &self.delegation), &self.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdata::RData;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn delegation(key: &SigningKey, id: u8) -> Delegation {
        let servers = vec![Endpoint { addr: "192.0.2.1:7400".into(), cert: [1; 32] }];
        let key = key.verifying_key().to_bytes();
        Delegation { version: VERSION, zone_id: [id; 32], key, servers, naming: None, ttl: 60 }
    }

    #[test]
    fn evaluators_agree_with_the_holder() {
        let k = NamingKey { generation: 3, secret: tvoprf::random_scalar(&mut rand_core::OsRng) };
        let (set, shares) = k.split(1, 5, 3).unwrap();
        let x = zone_input(&[7; 32], 3, &n("www.a.example"));
        let b = tvoprf::Blinding::new(x.clone());
        let parts: Vec<_> = [4, 0, 2].iter().map(|i| shares[*i].evaluate(&b.blinded).unwrap()).collect();
        let y = tvoprf::finalize(&x, &b.r, &tvoprf::combine(&set, &b.blinded, &parts).unwrap());
        let (theirs, ours) = (zone_material(&[7; 32], 3, &y), k.material(&[7; 32], &n("www.a.example")));
        assert_eq!((theirs.index, theirs.read_key), (ours.index, ours.read_key));
        assert_ne!(ours.index, k.material(&[8; 32], &n("www.a.example")).index);
        assert!(k.split(1, 3, 4).is_err());
    }

    #[test]
    fn objects_open_only_where_they_belong() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let set = RRset { rtype: RrType::A, ttl: 60, values: vec![RData::a([192, 0, 2, 1])] };
        let c = Content { name: n("a.example"), rrsets: vec![set], delegation: None };
        let m = open_material(&[1; 32], &c.name);
        let o = Object::seal(&[1; 32], &m, &c).unwrap();
        assert_eq!(o.open(&[1; 32], &m, &c.name).unwrap(), c);
        assert_eq!(o.ciphertext.0.len(), 256 + 16);
        assert!(o.open(&[2; 32], &m, &c.name).is_err());
        assert!(o.open(&[1; 32], &open_material(&[1; 32], &n("b.example")), &c.name).is_err());
        assert!(o.open(&[1; 32], &m, &n("b.example")).is_err());
        let claimed = Object { child: Some([0; 32]), ..o };
        assert!(claimed.open(&[1; 32], &m, &c.name).is_err());
        // Only NS and DS may accompany a delegation.
        let c = Content { delegation: Some(delegation(&key, 1)), ..c };
        assert!(Object::seal(&[1; 32], &m, &c).is_err());
    }

    #[test]
    fn chains() {
        let (tld, zone) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
        let child = delegation(&zone, 2);
        let c = Content { name: n("a.example"), rrsets: vec![], delegation: Some(child.clone()) };
        let object = Object::seal(&[1; 32], &open_material(&[1; 32], &c.name), &c).unwrap();
        let mut t = Trie::default();
        t.insert(object.index, object.digest(), ());
        let head = Head {
            version: VERSION,
            network_id: "t".into(),
            zone_id: [1; 32],
            key: tld.verifying_key().to_bytes(),
            serial: 1,
            root: t.root(),
            objects: 1,
            naming: naming_id(None),
            issued: 1000,
            expires: 2000,
        };
        let tag = head.tag();
        let link = Link { path: t.prove(&object.index), object, head: head.clone().sign(&tld) };
        let top = |x: &Hash| *x == tag;
        let ok = |l: &[Link], tag: &Hash| verify_chain("t", top, l, tag, 5000).is_ok();
        assert!(ok(std::slice::from_ref(&link), &child.tag()), "expired parents still count");
        assert!(ok(&[], &tag));
        assert!(!ok(&[], &child.tag()));
        assert!(!ok(std::slice::from_ref(&link), &[9; 32]));
        assert!(!ok(&[link.clone(), link.clone()], &child.tag()));
        // Another holder's signature, another network, the future.
        let forged = Link { head: head.clone().sign(&zone), ..link.clone() };
        assert!(!ok(&[forged], &child.tag()));
        assert!(verify_chain("u", top, std::slice::from_ref(&link), &child.tag(), 5000).is_err());
        assert!(verify_chain("t", top, &[link], &child.tag(), 100).is_err());
    }

    #[test]
    fn requests_prove_possession() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let mut r = Request::new(n("a.example"), delegation(&key, 1), &key);
        r.verify().unwrap();
        r.apex = n("b.example");
        assert!(r.verify().is_err());
        let other = SigningKey::from_bytes(&[2; 32]);
        assert!(Request::new(n("a.example"), delegation(&key, 1), &other).verify().is_err());
    }
}
