//! Compact Merkle map from 256-bit keys, one per zone.
//!
//! Unlike [`crate::smt`], whose shape the zero-knowledge program fixes, a
//! subtree with a single key *is* its leaf, wherever it hangs. Updates, proofs
//! and their verification then cost about log2(n) hashes instead of 256.
//! The structure is persistent: cloning is O(1), updates share the rest.

use crate::cbor::Bytes;
use crate::error::{malformed, Error, Result};
use crate::hash::{sha256, Hash};
use std::sync::{Arc, LazyLock};

static EMPTY: LazyLock<Hash> = LazyLock::new(|| hash_labelled!("ORDNS/trie/empty/v1"));

fn leaf_hash(key: &Hash, digest: &Hash) -> Hash {
    let mut b = [0u8; 65];
    b[1..33].copy_from_slice(key);
    b[33..].copy_from_slice(digest);
    sha256(&b)
}
fn node_hash(l: &Hash, r: &Hash) -> Hash {
    let mut b = [1u8; 65];
    b[1..33].copy_from_slice(l);
    b[33..].copy_from_slice(r);
    sha256(&b)
}
fn bit(key: &Hash, depth: usize) -> bool {
    key[depth / 8] >> (7 - depth % 8) & 1 == 1
}
/// Length of the common prefix, in bits.
fn common(a: &Hash, b: &Hash) -> usize {
    let i = a.iter().zip(b).position(|(x, y)| x != y);
    i.map_or(256, |i| i * 8 + (a[i] ^ b[i]).leading_zeros() as usize)
}

#[derive(Clone)]
enum Node<V> {
    Empty,
    Leaf { key: Hash, digest: Hash, value: V, hash: Hash },
    Branch { l: Arc<Node<V>>, r: Arc<Node<V>>, hash: Hash },
}

impl<V> Node<V> {
    fn hash(&self) -> Hash {
        match self {
            Node::Empty => *EMPTY,
            Node::Leaf { hash, .. } | Node::Branch { hash, .. } => *hash,
        }
    }
    fn leaf(key: Hash, digest: Hash, value: V) -> Arc<Self> {
        Arc::new(Node::Leaf { hash: leaf_hash(&key, &digest), key, digest, value })
    }
    fn branch(l: Arc<Self>, r: Arc<Self>) -> Arc<Self> {
        match (&*l, &*r) {
            (Node::Empty, Node::Empty | Node::Leaf { .. }) => r,
            (Node::Leaf { .. }, Node::Empty) => l,
            _ => Arc::new(Node::Branch { hash: node_hash(&l.hash(), &r.hash()), l, r }),
        }
    }
}

#[derive(Clone)]
pub struct Trie<V> {
    root: Arc<Node<V>>,
    len: usize,
}

impl<V> Default for Trie<V> {
    fn default() -> Self {
        Trie { root: Arc::new(Node::Empty), len: 0 }
    }
}

cbor_struct! {
/// Path of a key: siblings from the root down and, if the key is absent
/// because another one stands in its place, that one with its digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Path { pub siblings: Vec<[u8; 32]>, pub other: Option<([u8; 32], [u8; 32])> }
}

impl Path {
    fn climb(&self, key: &Hash, mut h: Hash) -> Hash {
        for (d, s) in self.siblings.iter().enumerate().rev() {
            h = if bit(key, d) { node_hash(s, &h) } else { node_hash(&h, s) };
        }
        h
    }

    /// Checks that `key` has this digest under `root`, or none.
    pub fn verify(&self, root: &Hash, key: &Hash, digest: Option<&Hash>) -> Result<()> {
        let depth = self.siblings.len();
        if depth > 256 {
            return malformed("path: too long");
        }
        let end = match (digest, &self.other) {
            (Some(d), None) => leaf_hash(key, d),
            (None, None) => *EMPTY,
            (None, Some((k, d))) if k != key && common(k, key) >= depth => leaf_hash(k, d),
            _ => return Err(Error::InvalidProof("path proves something else".into())),
        };
        if self.climb(key, end) != *root {
            return Err(Error::InvalidProof("path does not match the root".into()));
        }
        Ok(())
    }

    /// Checks that `content`, in key order, is everything under `root` whose
    /// key shares its first `depth` bits with `key`.
    pub fn verify_range(
        &self,
        root: &Hash,
        key: &Hash,
        depth: usize,
        content: &[(Hash, Hash)],
    ) -> Result<()> {
        let bad = || Err(Error::InvalidProof("range does not match the root".into()));
        let inside = |k: &Hash| common(k, key) >= depth;
        let ordered = content.windows(2).all(|w| w[0].0 < w[1].0);
        if self.siblings.len() > depth || !ordered || !content.iter().all(|(k, _)| inside(k)) {
            return bad();
        }
        // Ending higher up means a single leaf, or nothing, below there.
        let end = match (&self.other, content) {
            (Some((k, d)), []) if !inside(k) && common(k, key) >= self.siblings.len() => leaf_hash(k, d),
            (None, c) if self.siblings.len() == depth || c.len() < 2 => subtree(c, depth),
            _ => return bad(),
        };
        if self.climb(key, end) != *root {
            return bad();
        }
        Ok(())
    }
}

/// Hash of the subtree at `depth` holding exactly these ordered entries.
fn subtree(e: &[(Hash, Hash)], depth: usize) -> Hash {
    match e {
        [] => *EMPTY,
        [(k, d)] => leaf_hash(k, d),
        _ => {
            let (l, r) = e.split_at(e.partition_point(|(k, _)| !bit(k, depth)));
            node_hash(&subtree(l, depth + 1), &subtree(r, depth + 1))
        }
    }
}

impl<V: Clone> Trie<V> {
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub fn root(&self) -> Hash {
        self.root.hash()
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

    pub fn insert(&mut self, key: Hash, digest: Hash, value: V) {
        fn go<V: Clone>(n: &Arc<Node<V>>, new: Arc<Node<V>>, key: &Hash, d: usize) -> (Arc<Node<V>>, bool) {
            match &**n {
                Node::Empty => (new, true),
                Node::Leaf { key: k, .. } if k == key => (new, false),
                Node::Leaf { key: k, .. } => {
                    let split = common(k, key);
                    let (l, r) = if bit(key, split) { (n.clone(), new) } else { (new, n.clone()) };
                    let mut b = Node::branch(l, r);
                    for d in (d..split).rev() {
                        let e = Arc::new(Node::Empty);
                        b = if bit(key, d) { Node::branch(e, b) } else { Node::branch(b, e) };
                    }
                    (b, true)
                }
                Node::Branch { l, r, .. } if bit(key, d) => {
                    let (r, added) = go(r, new, key, d + 1);
                    (Node::branch(l.clone(), r), added)
                }
                Node::Branch { l, r, .. } => {
                    let (l, added) = go(l, new, key, d + 1);
                    (Node::branch(l, r.clone()), added)
                }
            }
        }
        let (root, added) = go(&self.root, Node::leaf(key, digest, value), &key, 0);
        (self.root, self.len) = (root, self.len + usize::from(added));
    }

    pub fn remove(&mut self, key: &Hash) -> bool {
        fn go<V: Clone>(n: &Arc<Node<V>>, key: &Hash, d: usize) -> Option<Arc<Node<V>>> {
            match &**n {
                Node::Leaf { key: k, .. } if k == key => Some(Arc::new(Node::Empty)),
                Node::Branch { l, r, .. } if bit(key, d) => Some(Node::branch(l.clone(), go(r, key, d + 1)?)),
                Node::Branch { l, r, .. } => Some(Node::branch(go(l, key, d + 1)?, r.clone())),
                _ => None,
            }
        }
        let Some(root) = go(&self.root, key, 0) else { return false };
        (self.root, self.len) = (root, self.len - 1);
        true
    }

    /// Proof of presence or absence of `key`.
    pub fn prove(&self, key: &Hash) -> Path {
        self.descend(key, 256).0
    }

    fn descend(&self, key: &Hash, depth: usize) -> (Path, &Arc<Node<V>>) {
        let mut p = Path { siblings: vec![], other: None };
        let mut n = &self.root;
        loop {
            match &**n {
                Node::Branch { l, r, .. } if p.siblings.len() < depth => {
                    let (next, s) = if bit(key, p.siblings.len()) { (r, l) } else { (l, r) };
                    p.siblings.push(s.hash());
                    n = next;
                }
                Node::Leaf { key: k, digest, .. } if common(k, key) < depth => {
                    p.other = Some((*k, *digest));
                    return (p, n);
                }
                _ => return (p, n),
            }
        }
    }

    /// Everything that shares its first `depth` bits with `key`, in order,
    /// with the proof that [`Path::verify_range`] checks.
    pub fn range(&self, key: &Hash, depth: usize) -> (Path, Vec<(Hash, V)>) {
        let (p, n) = self.descend(key, depth);
        let content =
            if p.other.is_some() { vec![] } else { walk(n).map(|(k, _, v)| (*k, v.clone())).collect() };
        (p, content)
    }

    /// Entries in key order: `(key, digest, value)`.
    pub fn iter(&self) -> impl Iterator<Item = (&Hash, &Hash, &V)> {
        walk(&self.root)
    }

    /// Entries from the first key above `after`, in order.
    pub fn iter_after(&self, after: Option<Hash>) -> impl Iterator<Item = (&Hash, &Hash, &V)> {
        let mut stack = vec![];
        let (mut n, mut d) = (&*self.root, 0);
        // Whatever hangs to the right of the way down to `after` follows it.
        if let Some(a) = &after {
            while let Node::Branch { l, r, .. } = n {
                if bit(a, d) {
                    n = r;
                } else {
                    stack.push(&**r);
                    n = l;
                }
                d += 1;
            }
        }
        stack.push(n);
        entries(stack).skip_while(move |(k, _, _)| after.is_some_and(|a| **k <= a))
    }
}

fn walk<V>(n: &Node<V>) -> impl Iterator<Item = (&Hash, &Hash, &V)> {
    entries(vec![n])
}
fn entries<V>(mut stack: Vec<&Node<V>>) -> impl Iterator<Item = (&Hash, &Hash, &V)> {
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

impl<V: Clone + Send + Sync> Trie<V> {
    /// Builds a map at once, on all processors. A repeated key is an error.
    pub fn build(mut e: Vec<(Hash, Hash, V)>) -> Result<Self> {
        e.sort_unstable_by_key(|x| x.0);
        if e.windows(2).any(|w| w[0].0 == w[1].0) {
            return malformed("repeated key");
        }
        fn go<V: Clone + Send + Sync>(e: &[(Hash, Hash, V)], d: usize) -> Arc<Node<V>> {
            match e {
                [] => Arc::new(Node::Empty),
                [(k, dg, v)] => Node::leaf(*k, *dg, v.clone()),
                _ => {
                    let (l, r) = e.split_at(e.partition_point(|x| !bit(&x.0, d)));
                    let (l, r) = if d < 4 && e.len() > 4096 {
                        std::thread::scope(|s| {
                            let l = s.spawn(|| go(l, d + 1));
                            let r = go(r, d + 1);
                            (l.join().expect("no panics"), r)
                        })
                    } else {
                        (go(l, d + 1), go(r, d + 1))
                    };
                    Node::branch(l, r)
                }
            }
        }
        Ok(Trie { len: e.len(), root: go(&e, 0) })
    }
}

/// Digest of a small value stored as it is.
pub fn value_digest(b: Vec<u8>) -> Hash {
    hash_labelled!("ORDNS/trie/value/v1", &Bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(i: u32) -> Hash {
        sha256(&i.to_be_bytes())
    }

    #[test]
    fn agrees_with_a_plain_map_and_has_one_shape() {
        let mut t = Trie::default();
        let mut m = std::collections::BTreeMap::new();
        let mut x = 7u32;
        for step in 0..4000 {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let (key, val) = (k(x >> 16 & 511), k(x));
            if x >> 30 == 0 {
                assert_eq!(t.remove(&key), m.remove(&key).is_some());
            } else {
                t.insert(key, val, x);
                m.insert(key, (val, x));
            }
            assert_eq!(t.len(), m.len());
            if step % 100 == 0 {
                let all: Vec<_> = m.iter().map(|(a, (b, c))| (*a, *b, *c)).collect();
                assert_eq!(t.root(), Trie::build(all.clone()).unwrap().root());
                assert_eq!(t.root(), subtree(&all.iter().map(|e| (e.0, e.1)).collect::<Vec<_>>(), 0));
                assert!(t.iter().map(|(a, b, c)| (*a, *b, *c)).eq(all));
                for i in 0..20 {
                    let after = k(i * 37);
                    assert!(t
                        .iter_after(Some(after))
                        .map(|e| e.0)
                        .eq(m.range(after..).map(|e| e.0).filter(|a| **a != after)));
                }
            }
        }
        m.keys().for_each(|a| assert!(t.remove(a)));
        assert_eq!(t.root(), *EMPTY);
    }

    #[test]
    fn proofs() {
        for n in [0, 1, 2, 3, 50, 700] {
            let t = Trie::build((0..n).map(|i| (k(i), k(i + 9999), i)).collect()).unwrap();
            for i in 0..n + 30 {
                let p = t.prove(&k(i));
                let d = (i < n).then(|| k(i + 9999));
                p.verify(&t.root(), &k(i), d.as_ref()).unwrap();
                let wrong = if d.is_some() { None } else { Some(k(1)) };
                assert!(p.verify(&t.root(), &k(i), wrong.as_ref()).is_err());
                assert!(p.verify(&t.root(), &k(i), Some(&k(0))).is_err());
                assert!(p.verify(&k(0), &k(i), d.as_ref()).is_err());
                // A path that denies one key denies no key that is present.
                if d.is_none() && n > 0 {
                    assert!((0..n).all(|j| p.verify(&t.root(), &k(j), None).is_err()));
                }
            }
            for depth in [0, 1, 4, 8, 12] {
                for i in 0..40 {
                    let (p, c) = t.range(&k(i), depth);
                    let mut c: Vec<_> = c.iter().map(|(a, i)| (*a, k(i + 9999))).collect();
                    assert_eq!(c.len(), (0..n).filter(|j| common(&k(*j), &k(i)) >= depth).count());
                    p.verify_range(&t.root(), &k(i), depth, &c).unwrap();
                    // Nothing can be left out.
                    if c.pop().is_some() {
                        assert!(p.verify_range(&t.root(), &k(i), depth, &c).is_err());
                    }
                }
            }
        }
    }
}
