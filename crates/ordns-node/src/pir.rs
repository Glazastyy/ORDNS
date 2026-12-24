//! Private reads: the replica does not learn which object is read.
//!
//! The database is the state itself, cut into `2^k` buckets. A bucket is a
//! subtree of the authenticated map: whoever obtains it can check it, and the
//! absence of an index in it, against the finalized record root. An index
//! determines its bucket, so there is no directory to search.
//!
//! Two protocols fetch a bucket:
//!
//! * `ORNS-Private` (section 9.2): the two-server XOR scheme of Chor,
//!   Goldreich, Kushilevitz and Sudan. Unconditional, if both do not collude.
//! * Homomorphic encryption: one server evaluates the selection under the
//!   client's key, without learning the query, its result, or whether
//!   anything was found. No assumption on who runs the replicas; it rests on
//!   Ring-LWE. Expansion of the query follows SealPIR (eprint 2017/1142).

use crate::state::State;
use fhe::bfv::{self, BfvParameters, Encoding, Plaintext, SecretKey};
use fhe_traits::*;
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::{sha256, Hash};
use ordns_core::hierarchy::Object;
use ordns_core::smt::{bucket, root_of_cut, Smt, RECORDS};
use ordns_core::trie::{Path, Trie};
use ordns_core::types::Envelope;
use ordns_core::{Error, Result};
use rand_core::{OsRng, RngCore};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

const MIN_DEPTH: usize = 4;
const MAX_DEPTH: usize = 12;
/// Parameters of SealPIR: log2(q) = 109 for degree 4096 is the largest
/// modulus with 128-bit security in the Homomorphic Encryption Standard.
const DEGREE: usize = 4096;
const PLAIN_MODULUS: u64 = 2_056_193;
const MODULI: [usize; 3] = [36, 36, 37];
/// Whole bits that fit in a plaintext coefficient.
const COEFF_BITS: usize = 20;
/// Octets of a bucket held by each plaintext.
pub const COLUMN: usize = DEGREE * COEFF_BITS / 8;
/// Ciphertexts per query, expanded in parallel by the server. Each halves
/// the depth of the expansion, and with it the noise and the key.
const QUERIES: usize = 4;
/// Memory of one encoded plaintext: two moduli of 64-bit coefficients.
const ENCODED: usize = 2 * 8 * DEGREE;

static PARAMS: LazyLock<Arc<BfvParameters>> = LazyLock::new(|| {
    bfv::BfvParametersBuilder::new()
        .set_degree(DEGREE)
        .set_plaintext_modulus(PLAIN_MODULUS)
        .set_moduli_sizes(&MODULI)
        .build_arc()
        .expect("constant parameters")
});

fn corrupt() -> Error {
    Error::InvalidProof("private read: the bucket does not match the record root".into())
}
fn he(e: fhe::Error) -> Error {
    Error::Malformed(format!("homomorphic query: {e}"))
}

// ---- Layout ---------------------------------------------------------------

/// Depth of the cut for `n` objects. Fewer buckets mean longer answers, more
/// buckets mean more work expanding the query.
fn depth(n: usize) -> usize {
    ((4.0 * (n as f64).sqrt()) as usize).next_power_of_two().ilog2() as usize
}

/// The state, laid out as rows of equal length.
pub struct Buckets {
    root: Hash,
    pub cut: Vec<Hash>,
    pub row: usize,
    /// `length || CBOR([Envelope]) || zeros`, the zeros left implicit.
    rows: Vec<Vec<u8>>,
}

fn framed(b: Vec<u8>) -> Vec<u8> {
    [&(b.len() as u32).to_be_bytes()[..], &b].concat()
}

/// The octets that [`framed`] put into a row.
fn unframed(row: &[u8]) -> Result<&[u8]> {
    let n = row.get(..4).ok_or_else(corrupt)?;
    let n = u32::from_be_bytes(n.try_into().unwrap()) as usize;
    row[4..].get(..n).ok_or_else(corrupt)
}

/// Looks `index` up in its bucket of a zone, `depth` bits deep, which comes
/// with the proof of being complete.
pub fn open_zone(root: &Hash, index: &Hash, depth: usize, row: &[u8]) -> Result<Option<Object>> {
    let (path, content) = <(Path, Vec<Object>)>::from_cbor(unframed(row)?).map_err(|_| corrupt())?;
    let entries: Vec<_> = content.iter().map(|o| (o.index, o.digest())).collect();
    path.verify_range(root, index, depth, &entries)?;
    Ok(content.into_iter().find(|o| o.index == *index))
}

/// The layout of a zone, as claimed by a server; the content proves itself.
pub fn check_layout(depth: u64, row: u64) -> Result<(usize, usize)> {
    let fits = (MIN_DEPTH as u64..=MAX_DEPTH as u64).contains(&depth)
        && (4..=crate::msg::MAX_RESPONSE as u64 / 4).contains(&row);
    match fits {
        true => Ok((depth as usize, row as usize)),
        false => Err(Error::Malformed("private read: layout".into())),
    }
}

impl Buckets {
    pub fn of_zone(z: &Trie<Arc<Object>>) -> Self {
        let k = depth(z.len()).clamp(MIN_DEPTH, MAX_DEPTH);
        let row = |j: usize| {
            let mut key = [0; 32];
            key[..2].copy_from_slice(&((j << (16 - k)) as u16).to_be_bytes());
            let (path, content) = z.range(&key, k);
            let content: Vec<Object> = content.iter().map(|(_, o)| (**o).clone()).collect();
            framed((path, content).to_cbor())
        };
        let rows: Vec<Vec<u8>> = (0..1 << k).map(row).collect();
        let row = rows.iter().map(Vec::len).max().unwrap_or(0).next_multiple_of(1024);
        Buckets { root: z.root(), cut: vec![], row, rows }
    }
    pub fn depth(&self) -> usize {
        self.rows.len().ilog2() as usize
    }

    pub fn new(records: &Smt<Arc<Envelope>>) -> Self {
        let k = depth(records.len()).clamp(MIN_DEPTH, MAX_DEPTH);
        let mut content = vec![vec![]; 1 << k];
        records.iter().for_each(|(i, _, e)| content[bucket(i, k)].push((**e).clone()));
        let rows: Vec<Vec<u8>> = content.iter().map(|c: &Vec<Envelope>| framed(c.to_cbor())).collect();
        let row = rows.iter().map(Vec::len).max().unwrap_or(0).next_multiple_of(1024);
        Buckets { root: records.root(), cut: records.cut(k), row, rows }
    }
}

/// What a client knows before reading: authentic roots of all buckets.
pub struct Layout {
    cut: Vec<Hash>,
    pub row: usize,
}

impl Layout {
    pub fn verify(cut: Vec<Hash>, row: u64, record_root: &Hash) -> Result<Self> {
        let k = cut.len().checked_ilog2().unwrap_or(0) as usize;
        if !(MIN_DEPTH..=MAX_DEPTH).contains(&k) || root_of_cut(&RECORDS, &cut) != Some(*record_root) {
            return Err(Error::InvalidProof("private read: layout does not match the record root".into()));
        }
        match usize::try_from(row) {
            Ok(row) if (4..=crate::msg::MAX_RESPONSE / 4).contains(&row) => Ok(Layout { cut, row }),
            _ => Err(Error::Malformed("private read: row length".into())),
        }
    }

    pub fn buckets(&self) -> usize {
        self.cut.len()
    }
    fn depth(&self) -> usize {
        self.cut.len().ilog2() as usize
    }
    pub fn bucket(&self, index: &Hash) -> usize {
        bucket(index, self.depth())
    }

    /// Authenticates the bucket of `index` and looks it up: `None` is proven
    /// absence.
    pub fn open(&self, index: &Hash, row: &[u8]) -> Result<Option<Envelope>> {
        let content = Vec::<Envelope>::from_cbor(unframed(row)?).map_err(|_| corrupt())?;
        let j = self.bucket(index);
        let mut map = Smt::new(&RECORDS);
        for e in &content {
            if self.bucket(&e.index) != j {
                return Err(corrupt());
            }
            map.insert(e.index, e.digest(), ());
        }
        if map.cut(self.depth())[j] != self.cut[j] {
            return Err(corrupt());
        }
        Ok(content.into_iter().find(|e| e.index == *index))
    }
}

// ---- Two servers ----------------------------------------------------------

fn xor_into(acc: &mut [u8], b: &[u8]) {
    acc.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

/// Server: XOR of the rows selected by the bit vector.
pub fn answer(b: &Buckets, sel: &[u8]) -> Result<Vec<u8>> {
    if sel.len() != b.rows.len().div_ceil(8) {
        return Err(Error::Malformed("pir: selection length".into()));
    }
    let mut acc = vec![0u8; b.row];
    for (i, r) in b.rows.iter().enumerate() {
        // Do the same work for unselected rows: timing must not leak weight.
        let mask = 0u8.wrapping_sub(sel[i / 8] >> (i % 8) & 1);
        acc.iter_mut().zip(r).for_each(|(a, x)| *a ^= x & mask);
    }
    Ok(acc)
}

/// Client: selection vectors `a` and `a XOR e_j`.
pub fn query(n: usize, j: usize) -> (Vec<u8>, Vec<u8>) {
    let mut a = vec![0u8; n.div_ceil(8)];
    OsRng.fill_bytes(&mut a);
    let mut b = a.clone();
    b[j / 8] ^= 1 << (j % 8);
    (a, b)
}

/// Client: the selected row.
pub fn recover(mut x: Vec<u8>, y: &[u8], row: usize) -> Result<Vec<u8>> {
    if x.len() != row || y.len() != row {
        return Err(corrupt());
    }
    xor_into(&mut x, y);
    Ok(x)
}

// ---- One server, homomorphic encryption -----------------------------------

/// Buckets encoded as plaintext polynomials, by column.
pub struct Encoded {
    columns: Vec<Vec<Arc<Plaintext>>>,
    /// Digest of the octets behind each plaintext.
    known: HashMap<Hash, Arc<Plaintext>>,
}

impl Encoded {
    /// Reuses from `old` whatever did not change.
    pub fn new(b: &Buckets, old: Option<&Encoded>) -> Result<Self> {
        let mut known = HashMap::new();
        let mut encode = |data: &[u8]| -> Result<Arc<Plaintext>> {
            let id = sha256(data);
            if let Some(p) = known.get(&id).or_else(|| old?.known.get(&id)).cloned() {
                known.insert(id, Arc::clone(&p));
                return Ok(p);
            }
            let mut v = fhe_util::transcode_from_bytes(data, COEFF_BITS);
            v.resize(DEGREE, 0);
            let p = Plaintext::try_encode(&v, Encoding::poly_at_level(1), &PARAMS).map_err(he)?;
            Ok(known.entry(id).or_insert(Arc::new(p)).clone())
        };
        let columns = (0..b.row.div_ceil(COLUMN))
            .map(|c| {
                let part = |r: &Vec<u8>| {
                    let from = (c * COLUMN).min(r.len());
                    encode(&r[from..(from + COLUMN).min(r.len())])
                };
                b.rows.iter().map(part).collect()
            })
            .collect::<Result<_>>()?;
        Ok(Encoded { columns, known })
    }

    /// Octets of memory taken by the plaintexts.
    pub fn memory(&self) -> usize {
        self.columns.iter().map(Vec::len).sum::<usize>() * ENCODED
    }

    /// Homomorphic inner products of the encrypted selection with every
    /// column. The work done is the same for every query.
    pub fn answer(&self, key: &Bytes, queries: &[Bytes]) -> Result<Vec<Bytes>> {
        let n = self.columns.first().map_or(0, Vec::len);
        if queries.len() != QUERIES || n < QUERIES {
            return Err(Error::Malformed("homomorphic query: number of ciphertexts".into()));
        }
        // The library may panic on hostile encodings; that must only cost
        // the sender its answer.
        let run = || {
            let key = bfv::EvaluationKey::from_bytes(&key.0, &PARAMS).map_err(he)?;
            let part = n / QUERIES;
            let work = |q: usize| -> Result<Vec<bfv::Ciphertext>> {
                let query = bfv::Ciphertext::from_bytes(&queries[q].0, &PARAMS).map_err(he)?;
                let bits = key.expands(&query, part).map_err(he)?;
                let rows = q * part..(q + 1) * part;
                self.columns
                    .iter()
                    .map(|c| {
                        bfv::dot_product_scalar(bits.iter(), c[rows.clone()].iter().map(|p| &**p)).map_err(he)
                    })
                    .collect()
            };
            let parts: Vec<Vec<bfv::Ciphertext>> = std::thread::scope(|s| {
                let running: Vec<_> = (0..QUERIES).map(|q| s.spawn(move || work(q))).collect();
                let failed = |_| Err(Error::Malformed("homomorphic query".into()));
                running.into_iter().map(|t| t.join().unwrap_or_else(failed)).collect::<Result<_>>()
            })?;
            (0..self.columns.len())
                .map(|c| {
                    let mut sum = parts[0][c].clone();
                    parts[1..].iter().for_each(|p| sum += &p[c]);
                    sum.switch_to_level(sum.max_switchable_level()).map_err(he)?;
                    Ok(Bytes(sum.to_bytes()))
                })
                .collect()
        };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(run))
            .unwrap_or_else(|_| Err(Error::Malformed("homomorphic query".into())))
    }
}

/// A query in flight. The keys serve once: queries cannot be linked by them.
pub struct HeQuery {
    secret: SecretKey,
    pub key: Bytes,
    pub queries: Vec<Bytes>,
}

impl HeQuery {
    /// Encrypts the selection of bucket `j` out of `n`.
    pub fn new(n: usize, j: usize) -> Result<Self> {
        let (mut rng, part) = (rand::rng(), n / QUERIES);
        let level = part.ilog2() as usize;
        let secret = SecretKey::random(&PARAMS, &mut rng);
        let key = bfv::EvaluationKeyBuilder::new_leveled(&secret, 1, 0)
            .and_then(|mut b| b.enable_expansion(level)?.build(&mut rng))
            .map_err(he)?;
        // Expansion multiplies by 2^level.
        let one = fhe_util::inverse(1 << level, PLAIN_MODULUS).expect("odd modulus");
        let queries = (0..QUERIES)
            .map(|q| {
                let mut v = vec![0u64; part];
                if q == j / part {
                    v[j % part] = one;
                }
                let p = Plaintext::try_encode(&v, Encoding::poly_at_level(1), &PARAMS).map_err(he)?;
                let c: bfv::Ciphertext = secret.try_encrypt(&p, &mut rng).map_err(he)?;
                Ok(Bytes(c.to_bytes()))
            })
            .collect::<Result<_>>()?;
        Ok(HeQuery { secret, key: Bytes(key.to_bytes()), queries })
    }

    /// Decrypts the row.
    pub fn recover(&self, answer: &[Bytes], length: usize) -> Result<Vec<u8>> {
        if answer.len() != length.div_ceil(COLUMN) {
            return Err(corrupt());
        }
        let mut row = vec![];
        for a in answer {
            let c = bfv::Ciphertext::from_bytes(&a.0, &PARAMS).map_err(|_| corrupt())?;
            let p = self.secret.try_decrypt(&c).map_err(|_| corrupt())?;
            let v = Vec::<u64>::try_decode(&p, Encoding::poly_at_level(PARAMS.max_level()))
                .map_err(|_| corrupt())?;
            if v.len() != DEGREE || v.iter().any(|x| x >> COEFF_BITS != 0) {
                return Err(corrupt());
            }
            row.extend(fhe_util::transcode_to_bytes(&v, COEFF_BITS));
        }
        row.truncate(length);
        Ok(row)
    }
}

// ---- Server state ---------------------------------------------------------

/// Databases derived from recent states. States without changes in between
/// share a record root, and so everything here.
pub struct Server {
    memory: usize,
    used: AtomicBool,
    buckets: Mutex<VecDeque<Arc<Buckets>>>,
    encoded: Mutex<VecDeque<(Hash, Arc<Encoded>)>>,
}

/// Databases kept: readers trail the newest state by a moment, and a server
/// may have several zones.
const KEPT: usize = 16;

impl Server {
    pub fn new(memory: usize) -> Self {
        Server { memory, used: AtomicBool::new(false), buckets: Mutex::default(), encoded: Mutex::default() }
    }

    /// Whether there have been homomorphic reads to prepare for.
    pub fn in_use(&self) -> bool {
        self.used.load(Ordering::Relaxed)
    }

    pub fn buckets(&self, s: &State) -> Arc<Buckets> {
        self.layout(s.records.root(), || Buckets::new(&s.records))
    }

    /// The buckets of what has this root, which `make` lays out.
    pub fn layout(&self, root: Hash, make: impl FnOnce() -> Buckets) -> Arc<Buckets> {
        let mut kept = self.buckets.lock().unwrap();
        if let Some(b) = kept.iter().find(|b| b.root == root) {
            return b.clone();
        }
        let b = Arc::new(make());
        kept.push_back(b.clone());
        if kept.len() > KEPT {
            kept.pop_front();
        }
        b
    }

    pub fn encoded(&self, s: &State) -> Result<Arc<Encoded>> {
        self.encode(|| self.buckets(s))
    }

    pub fn encode(&self, b: impl FnOnce() -> Arc<Buckets>) -> Result<Arc<Encoded>> {
        if self.memory == 0 {
            return Err(Error::Unavailable("homomorphic reads are not offered here".into()));
        }
        let b = b();
        if b.rows.len() * b.row.div_ceil(COLUMN) * ENCODED > self.memory {
            return Err(Error::Unavailable("state too large for homomorphic reads here".into()));
        }
        self.used.store(true, Ordering::Relaxed);
        // Held while encoding: whoever comes meanwhile needs the same thing.
        let mut kept = self.encoded.lock().unwrap();
        if let Some((_, e)) = kept.iter().find(|(r, _)| *r == b.root) {
            return Ok(e.clone());
        }
        let e = Arc::new(Encoded::new(&b, kept.back().map(|(_, e)| &**e))?);
        kept.push_back((b.root, e.clone()));
        let size = |k: &VecDeque<(Hash, Arc<Encoded>)>| k.iter().map(|(_, e)| e.memory()).sum::<usize>();
        while kept.len() > KEPT || kept.len() > 1 && size(&kept) > self.memory {
            kept.pop_front();
        }
        Ok(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ordns_core::hash::ZERO;

    fn envelope(i: u64, size: usize) -> Arc<Envelope> {
        let mut ciphertext = vec![0; size];
        OsRng.fill_bytes(&mut ciphertext);
        Arc::new(Envelope {
            version: 1,
            suite_id: 1,
            network_id: "t".into(),
            generation: 1,
            index: sha256(&i.to_be_bytes()),
            serial: 1,
            previous_hash: ZERO,
            expires_bucket: 0,
            nonce: [0; 12],
            ciphertext: Bytes(ciphertext),
            quota_epoch: 0,
            nullifier: ZERO,
            anchor_height: 0,
            proof_hash: ZERO,
        })
    }
    fn map(n: u64, size: usize) -> Smt<Arc<Envelope>> {
        let mut m = Smt::new(&RECORDS);
        for i in 0..n {
            let e = envelope(i, size);
            m.insert(e.index, e.digest(), e);
        }
        m
    }
    fn layout(b: &Buckets) -> Layout {
        Layout::verify(b.cut.clone(), b.row as u64, &b.root).unwrap()
    }

    #[test]
    fn buckets_authenticate_presence_and_absence() {
        for n in [0, 1, 2, 60, 300] {
            let m = map(n, 40);
            let b = Buckets::new(&m);
            let l = layout(&b);
            for i in (0..n).step_by(7).chain(n..n + 20) {
                let k = sha256(&i.to_be_bytes());
                let j = l.bucket(&k);
                let got = l.open(&k, &b.rows[j]).unwrap();
                assert_eq!(got.as_ref(), m.get(&k).map(|e| &**e));
                // Another bucket is never taken for this one, unless both
                // are empty, hence identical.
                let other = (j + 1) % b.rows.len();
                assert!(l.open(&k, &b.rows[other]).is_err() || b.rows[j] == b.rows[other]);
            }
            let mut cut = b.cut.clone();
            cut[3][0] ^= 1;
            assert!(Layout::verify(cut, b.row as u64, &b.root).is_err());
            assert!(Layout::verify(b.cut[..15].to_vec(), b.row as u64, &b.root).is_err());
        }
    }

    #[test]
    fn two_servers() {
        let m = map(100, 1040);
        let b = Buckets::new(&m);
        let l = layout(&b);
        for i in [0, 50, 99, 100] {
            let k = sha256(&u64::to_be_bytes(i));
            let (x, y) = query(l.buckets(), l.bucket(&k));
            let row = recover(answer(&b, &x).unwrap(), &answer(&b, &y).unwrap(), l.row).unwrap();
            assert_eq!(l.open(&k, &row).unwrap().as_ref(), m.get(&k).map(|e| &**e));
        }
        assert!(answer(&b, &[0]).is_err());
    }

    #[test]
    fn homomorphic() {
        // Large enough for buckets of several columns.
        let mut m = map(300, 4112);
        let b = Buckets::new(&m);
        let l = layout(&b);
        let db = Encoded::new(&b, None).unwrap();
        assert!(l.row.div_ceil(COLUMN) > 1);
        let read = |db: &Encoded, l: &Layout, i: u64| {
            let k = sha256(&i.to_be_bytes());
            let q = HeQuery::new(l.buckets(), l.bucket(&k)).unwrap();
            let a = db.answer(&q.key, &q.queries).unwrap();
            (l.open(&k, &q.recover(&a, l.row).unwrap()).unwrap(), q, a)
        };
        let k = |i: u64| sha256(&i.to_be_bytes());
        for i in [0, 299, 300] {
            assert_eq!(read(&db, &l, i).0.as_ref(), m.get(&k(i)).map(|e| &**e));
        }
        // An update re-encodes only its own bucket.
        let e = envelope(5, 4112);
        m.insert(e.index, e.digest(), e.clone());
        let b2 = Buckets::new(&m);
        let l2 = layout(&b2);
        let db2 = Encoded::new(&b2, Some(&db)).unwrap();
        let new = db2.known.keys().filter(|k| !db.known.contains_key(*k)).count();
        assert!((1..=l2.row.div_ceil(COLUMN)).contains(&new), "{new}");
        let (got, q, a) = read(&db2, &l2, 5);
        assert_eq!(got.as_ref(), Some(&*e));

        // Sizes depend on the layout only, and keys are never reused.
        let (_, r, c) = read(&db2, &l2, 1000);
        let size = |v: &[Bytes]| v.iter().map(|b| b.0.len()).sum::<usize>();
        assert!(size(&q.queries).abs_diff(size(&r.queries)) < 64 && size(&a).abs_diff(size(&c)) < 64);
        assert_ne!(q.key, r.key);
        // Tampering, stale databases and hostile queries.
        assert!(l2.open(&k(5), &q.recover(&c, l2.row).unwrap_or_default()).is_err(), "answer to another key");
        let stale = db.answer(&q.key, &q.queries).unwrap();
        assert!(l2.open(&k(5), &q.recover(&stale, l2.row).unwrap()).is_err());
        assert!(q.recover(&a[1..], l2.row).is_err());
        assert!(db.answer(&q.key, &q.queries[1..]).is_err());
        assert!(db.answer(&q.queries[0], &q.queries).is_err());
        assert!(db.answer(&Bytes(vec![0xff; 5000]), &q.queries).is_err());
        let mut cut = q.queries.clone();
        cut[2].0.truncate(1000);
        assert!(db.answer(&q.key, &cut).is_err());
        let small = HeQuery::new(16, 3).unwrap();
        assert!(db.answer(&small.key, &small.queries).is_err(), "key too small to expand");
    }

    #[test]
    fn memory_is_bounded() {
        let mut s = crate::state::tests::empty();
        s.records = map(3, 40);
        assert!(matches!(Server::new(0).encoded(&s), Err(Error::Unavailable(_))));
        assert!(matches!(Server::new(15 * ENCODED).encoded(&s), Err(Error::Unavailable(_))));
        let server = Server::new(16 * ENCODED);
        assert!(!server.in_use());
        server.encoded(&s).unwrap();
        assert!(server.in_use());
    }
}
