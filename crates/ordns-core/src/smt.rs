//! 256-level sparse Merkle map (section 8.1).
//!
//! The tree is persistent: cloning is O(1) and updates share structure, so
//! consensus can execute proposals speculatively and replicas can keep several
//! recent heights. Subtrees holding a single key are stored collapsed.

use crate::cbor::{Bytes, Cbor};
use crate::error::{malformed, Error, Result};
use crate::hash::{sha256, Hash};

/// Label prefixes separating the protocol's maps from one another.
#[derive(Debug, PartialEq, Eq)]
pub struct Domain {
    pub empty: &'static str,
    pub leaf: &'static str,
    pub node: &'static str,
}

/// `M`: active objects.
pub static RECORDS: Domain = Domain { empty: "ORNS/empty/v1", leaf: "ORNS/leaf/v1", node: "ORNS/node/v1" };
/// `U`: spent quota markers.
pub static SPENT: Domain =
    Domain { empty: "ORNS/spent/empty/v1", leaf: "ORNS/spent/leaf/v1", node: "ORNS/spent/node/v1" };
/// `D`: revoked credentials.
pub static REVOKED: Domain =
    Domain { empty: "ORNS/revoked/empty/v1", leaf: "ORNS/revoked/leaf/v1", node: "ORNS/revoked/node/v1" };
/// `A`: admitted issuers.
pub static ISSUERS: Domain =
    Domain { empty: "ORNS/issuer/empty/v1", leaf: "ORNS/issuer/leaf/v1", node: "ORNS/issuer/node/v1" };

impl Domain {
    fn empty_leaf(&self) -> Hash {
        hash_labelled!(self.empty)
    }
    pub fn leaf_hash(&self, key: &Hash, value: &Hash) -> Hash {
        hash_labelled!(self.leaf, key, value)
    }
    /// `H(CBOR([node, left, right]))`, written into a stack buffer: this is
    /// the hottest function inside the zkVM.
    fn node_hash(&self, l: &Hash, r: &Hash) -> Hash {
        let mut b = [0u8; 100];
        let n = self.node.len();
        debug_assert!(n < 24);
        b[0] = 0x83;
        b[1] = 0x60 | n as u8;
        b[2..2 + n].copy_from_slice(self.node.as_bytes());
        let mut i = 2 + n;
        for h in [l, r] {
            b[i] = 0x58;
            b[i + 1] = 32;
            b[i + 2..i + 34].copy_from_slice(h);
            i += 34;
        }
        sha256(&b[..i])
    }
    /// Roots of empty subtrees, indexed by height (0 = leaf, 256 = root).
    pub fn empties(&self) -> Vec<Hash> {
        let mut v = Vec::with_capacity(257);
        v.push(self.empty_leaf());
        for i in 0..256 {
            v.push(self.node_hash(&v[i], &v[i]));
        }
        v
    }
}

fn bit(key: &Hash, depth: usize) -> bool {
    key[depth / 8] >> (7 - depth % 8) & 1 == 1
}

cbor_struct! {
/// Inclusion or exclusion path. `bitmap` marks, by depth from the root,
/// which siblings are non-empty and therefore present in `siblings`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof { pub bitmap: [u8; 32], pub siblings: Vec<[u8; 32]> }
}

impl Proof {
    /// Computes the root implied by `key` holding `value` (`None` = absent).
    pub fn root(&self, dom: &Domain, key: &Hash, value: Option<&Hash>) -> Result<Hash> {
        let mut sib = self.siblings.iter().rev();
        let mut empty = dom.empty_leaf();
        let mut h = value.map_or(empty, |v| dom.leaf_hash(key, v));
        for depth in (0..256).rev() {
            let s = if bit(&self.bitmap, depth) {
                match sib.next() {
                    // An explicit empty sibling would make proofs malleable.
                    Some(s) if *s != empty => *s,
                    _ => return malformed("merkle: bad sibling list"),
                }
            } else {
                empty
            };
            h = if bit(key, depth) { dom.node_hash(&s, &h) } else { dom.node_hash(&h, &s) };
            empty = dom.node_hash(&empty, &empty);
        }
        if sib.next().is_some() {
            return malformed("merkle: extra siblings");
        }
        Ok(h)
    }

    pub fn verify(&self, dom: &Domain, root: &Hash, key: &Hash, value: Option<&Hash>) -> Result<()> {
        if self.root(dom, key, value)? == *root {
            Ok(())
        } else {
            Err(Error::InvalidProof("merkle path does not match root".into()))
        }
    }
}

use std::sync::Arc;

#[derive(Clone)]
enum Node<V> {
    Empty,
    /// The only key of its subtree; `hash` is that subtree's root.
    Leaf {
        key: Hash,
        digest: Hash,
        value: V,
        hash: Hash,
    },
    Branch {
        l: Arc<Node<V>>,
        r: Arc<Node<V>>,
        hash: Hash,
    },
}

/// Persistent sparse Merkle map from 256-bit keys to values with a digest.
#[derive(Clone)]
pub struct Smt<V> {
    dom: &'static Domain,
    empties: Arc<Vec<Hash>>,
    root: Arc<Node<V>>,
    len: usize,
}

impl<V: Clone> Smt<V> {
    pub fn new(dom: &'static Domain) -> Self {
        Smt { dom, empties: Arc::new(dom.empties()), root: Arc::new(Node::Empty), len: 0 }
    }

    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn hash_at(&self, n: &Node<V>, depth: usize) -> Hash {
        match n {
            Node::Empty => self.empties[256 - depth],
            Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
        }
    }

    pub fn root(&self) -> Hash {
        self.hash_at(&self.root, 0)
    }

    pub fn get(&self, key: &Hash) -> Option<&V> {
        let (mut n, mut d) = (&self.root, 0);
        loop {
            match &**n {
                Node::Empty => return None,
                Node::Leaf { key: k, value, .. } => return (k == key).then_some(value),
                Node::Branch { l, r, .. } => {
                    n = if bit(key, d) { r } else { l };
                    d += 1;
                }
            }
        }
    }

    fn leaf(&self, key: Hash, digest: Hash, value: V, depth: usize) -> Arc<Node<V>> {
        let mut h = self.dom.leaf_hash(&key, &digest);
        for d in (depth..256).rev() {
            let e = &self.empties[255 - d];
            h = if bit(&key, d) { self.dom.node_hash(e, &h) } else { self.dom.node_hash(&h, e) };
        }
        Arc::new(Node::Leaf { key, digest, value, hash: h })
    }

    fn branch(&self, l: Arc<Node<V>>, r: Arc<Node<V>>, depth: usize) -> Arc<Node<V>> {
        let hash = self.dom.node_hash(&self.hash_at(&l, depth + 1), &self.hash_at(&r, depth + 1));
        Arc::new(Node::Branch { l, r, hash })
    }

    fn ins(&self, n: &Arc<Node<V>>, key: Hash, digest: Hash, value: V, depth: usize) -> (Arc<Node<V>>, bool) {
        match &**n {
            Node::Empty => (self.leaf(key, digest, value, depth), true),
            Node::Leaf { key: k, .. } if *k == key => (self.leaf(key, digest, value, depth), false),
            Node::Leaf { key: k, digest: dg, value: v, .. } => {
                // Push the resident leaf one level down and retry there.
                let old = self.leaf(*k, *dg, v.clone(), depth + 1);
                let e = Arc::new(Node::Empty);
                let (l, r) = if bit(k, depth) { (e, old) } else { (old, e) };
                self.ins_branch(&l, &r, key, digest, value, depth)
            }
            Node::Branch { l, r, .. } => self.ins_branch(l, r, key, digest, value, depth),
        }
    }

    fn ins_branch(
        &self,
        l: &Arc<Node<V>>,
        r: &Arc<Node<V>>,
        key: Hash,
        digest: Hash,
        value: V,
        depth: usize,
    ) -> (Arc<Node<V>>, bool) {
        if bit(&key, depth) {
            let (r, new) = self.ins(r, key, digest, value, depth + 1);
            (self.branch(l.clone(), r, depth), new)
        } else {
            let (l, new) = self.ins(l, key, digest, value, depth + 1);
            (self.branch(l, r.clone(), depth), new)
        }
    }

    pub fn insert(&mut self, key: Hash, digest: Hash, value: V) {
        let (root, new) = self.ins(&self.root, key, digest, value, 0);
        self.root = root;
        self.len += new as usize;
    }

    fn del(&self, n: &Arc<Node<V>>, key: &Hash, depth: usize) -> Option<Arc<Node<V>>> {
        match &**n {
            Node::Leaf { key: k, .. } if k == key => Some(Arc::new(Node::Empty)),
            Node::Branch { l, r, .. } => {
                let (l, r) = if bit(key, depth) {
                    (l.clone(), self.del(r, key, depth + 1)?)
                } else {
                    (self.del(l, key, depth + 1)?, r.clone())
                };
                // Restore the invariant that single-key subtrees are leaves.
                Some(match (&*l, &*r) {
                    (Node::Empty, Node::Empty) => Arc::new(Node::Empty),
                    (Node::Empty, Node::Leaf { key, digest, value, .. })
                    | (Node::Leaf { key, digest, value, .. }, Node::Empty) => {
                        self.leaf(*key, *digest, value.clone(), depth)
                    }
                    _ => self.branch(l, r, depth),
                })
            }
            _ => None,
        }
    }

    pub fn remove(&mut self, key: &Hash) -> bool {
        match self.del(&self.root, key, 0) {
            Some(r) => {
                self.root = r;
                self.len -= 1;
                true
            }
            None => false,
        }
    }

    /// Proof of inclusion if `key` is present, of exclusion otherwise.
    pub fn prove(&self, key: &Hash) -> Proof {
        let mut p = Proof { bitmap: [0; 32], siblings: vec![] };
        let mut push = |d: usize, h: Hash| {
            p.bitmap[d / 8] |= 0x80 >> (d % 8);
            p.siblings.push(h);
        };
        let (mut n, mut d) = (&self.root, 0);
        loop {
            match &**n {
                Node::Empty => break,
                Node::Leaf { key: k, digest, value, .. } => {
                    if k != key {
                        let split = (d..256).find(|&i| bit(k, i) != bit(key, i)).expect("keys differ");
                        let sib = self.leaf(*k, *digest, value.clone(), split + 1);
                        push(split, self.hash_at(&sib, split + 1));
                    }
                    break;
                }
                Node::Branch { l, r, .. } => {
                    let (next, sib) = if bit(key, d) { (r, l) } else { (l, r) };
                    if !matches!(**sib, Node::Empty) {
                        push(d, self.hash_at(sib, d + 1));
                    }
                    n = next;
                    d += 1;
                }
            }
        }
        p
    }

    /// Entries in key order: `(key, digest, value)`.
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Hash, &V)> {
        let mut stack = vec![&*self.root];
        core::iter::from_fn(move || loop {
            match stack.pop()? {
                Node::Empty => {}
                Node::Leaf { key, digest, value, .. } => return Some((key, digest, value)),
                Node::Branch { l, r, .. } => {
                    stack.push(r);
                    stack.push(l);
                }
            }
        })
    }
}

impl<V: Clone> Smt<V> {
    /// Digest stored under `key`.
    pub fn digest(&self, key: &Hash) -> Option<&Hash> {
        let (mut n, mut d) = (&self.root, 0);
        loop {
            match &**n {
                Node::Empty => return None,
                Node::Leaf { key: k, digest, .. } => return (k == key).then_some(digest),
                Node::Branch { l, r, .. } => {
                    n = if bit(key, d) { r } else { l };
                    d += 1;
                }
            }
        }
    }

    /// Roots of the `2^k` subtrees at depth `k`, from left to right.
    pub fn cut(&self, k: usize) -> Vec<Hash> {
        let mut out = vec![self.empties[256 - k]; 1 << k];
        let mut stack = vec![(&*self.root, 0, 0usize)];
        while let Some((n, d, at)) = stack.pop() {
            match n {
                Node::Empty => {}
                Node::Leaf { key, digest, value, .. } if d < k => {
                    let i = bucket(key, k);
                    out[i] = self.hash_at(&self.leaf(*key, *digest, value.clone(), k), k);
                }
                Node::Branch { l, r, .. } if d < k => {
                    stack.push((l, d + 1, at << 1));
                    stack.push((r, d + 1, at << 1 | 1));
                }
                n => out[at] = self.hash_at(n, d),
            }
        }
        out
    }
}

/// The subtree at depth `k` that `key` falls into.
pub fn bucket(key: &Hash, k: usize) -> usize {
    (0..k).fold(0, |a, d| a << 1 | bit(key, d) as usize)
}

/// The root of the map with this [`Smt::cut`], whose length is a power of two.
pub fn root_of_cut(dom: &Domain, cut: &[Hash]) -> Option<Hash> {
    let mut v = cut.to_vec();
    if !v.len().is_power_of_two() {
        return None;
    }
    while v.len() > 1 {
        v = v.chunks(2).map(|c| dom.node_hash(&c[0], &c[1])).collect();
    }
    v.pop()
}

/// Digest of an arbitrary byte value, for maps whose values are small.
pub fn value_digest(v: &impl Cbor) -> Hash {
    hash_labelled!("ORNS/value-digest/v1", &Bytes(v.to_cbor()))
}
