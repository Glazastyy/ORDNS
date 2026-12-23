//! Append-only log of delta digests with RFC 9162-style consistency proofs.

use crate::error::{malformed, Error, Result};
use crate::hash::Hash;

fn leaf(d: &Hash) -> Hash {
    hash_labelled!("ORNS/log/leaf/v1", d)
}
fn node(l: &Hash, r: &Hash) -> Hash {
    hash_labelled!("ORNS/log/node/v1", l, r)
}
pub fn empty_root() -> Hash {
    hash_labelled!("ORNS/log/empty/v1")
}

/// Roots of the maximal perfect subtrees: enough to append and compute roots.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Frontier {
    size: u64,
    peaks: Vec<Hash>,
}

impl Frontier {
    pub fn append(&mut self, digest: &Hash) {
        let mut h = leaf(digest);
        let mut n = self.size;
        while n & 1 == 1 {
            h = node(&self.peaks.pop().expect("one peak per set bit"), &h);
            n >>= 1;
        }
        self.peaks.push(h);
        self.size += 1;
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn root(&self) -> Hash {
        self.peaks.iter().rev().copied().reduce(|acc, p| node(&p, &acc)).unwrap_or_else(empty_root)
    }
}

/// Full log, able to produce consistency proofs.
#[derive(Clone, Default)]
pub struct Log {
    digests: Vec<Hash>,
    /// `levels[k][i]` is the perfect subtree over leaves `[i << k, (i+1) << k)`.
    levels: Vec<Vec<Hash>>,
}

impl Log {
    pub fn append(&mut self, digest: Hash) {
        self.digests.push(digest);
        let mut h = leaf(&digest);
        for k in 0.. {
            if self.levels.len() == k {
                self.levels.push(vec![]);
            }
            self.levels[k].push(h);
            let n = self.levels[k].len();
            if n % 2 == 1 {
                break;
            }
            h = node(&self.levels[k][n - 2], &h);
        }
    }
    pub fn len(&self) -> u64 {
        self.digests.len() as u64
    }
    pub fn is_empty(&self) -> bool {
        self.digests.is_empty()
    }
    pub fn digests(&self) -> &[Hash] {
        &self.digests
    }
    fn mth(&self, start: u64, n: u64) -> Hash {
        if n.is_power_of_two() && start.is_multiple_of(n) {
            return self.levels[n.trailing_zeros() as usize][(start / n) as usize];
        }
        let k = split(n);
        node(&self.mth(start, k), &self.mth(start + k, n - k))
    }
    /// Proof that the first `m` entries are a prefix of the first `n`.
    pub fn consistency(&self, m: u64, n: u64) -> Result<Vec<Hash>> {
        if m == 0 || m > n || n > self.len() {
            return malformed("log: bad range");
        }
        let mut out = vec![];
        self.subproof(m, 0, n, true, &mut out);
        Ok(out)
    }
    fn subproof(&self, m: u64, start: u64, n: u64, whole: bool, out: &mut Vec<Hash>) {
        if m == n {
            if !whole {
                out.push(self.mth(start, n));
            }
            return;
        }
        let k = split(n);
        if m <= k {
            self.subproof(m, start, k, whole, out);
            out.push(self.mth(start + k, n - k));
        } else {
            self.subproof(m - k, start + k, n - k, false, out);
            out.push(self.mth(start, k));
        }
    }
}

/// Largest power of two strictly smaller than `n` (`n >= 2`).
fn split(n: u64) -> u64 {
    1 << (63 - (n - 1).leading_zeros())
}

/// RFC 9162, section 2.1.4.2.
pub fn verify_consistency(m: u64, old: &Hash, n: u64, new: &Hash, proof: &[Hash]) -> Result<()> {
    let bad = || Error::InvalidProof("log consistency".into());
    if m == 0 || m > n {
        return Err(bad());
    }
    if m == n {
        return if proof.is_empty() && old == new { Ok(()) } else { Err(bad()) };
    }
    let mut it = proof.iter();
    let seed = if m.is_power_of_two() { *old } else { *it.next().ok_or_else(bad)? };
    let (mut f, mut s) = (m - 1, n - 1);
    while f & 1 == 1 {
        f >>= 1;
        s >>= 1;
    }
    let (mut fr, mut sr) = (seed, seed);
    for c in it {
        if s == 0 {
            return Err(bad());
        }
        if f & 1 == 1 || f == s {
            fr = node(c, &fr);
            sr = node(c, &sr);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            sr = node(&sr, c);
        }
        f >>= 1;
        s >>= 1;
    }
    if s == 0 && fr == *old && sr == *new {
        Ok(())
    } else {
        Err(bad())
    }
}
