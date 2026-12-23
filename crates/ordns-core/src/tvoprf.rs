//! Threshold VOPRF over ristretto255-SHA512 (section 5.2).
//!
//! Transcripts, domain separation and finalization are those of RFC 9497 in
//! VOPRF mode, so with one evaluator this *is* the RFC suite (checked against
//! its vectors). Thresholding is Shamir sharing of `k` plus Lagrange
//! interpolation of DLEQ-verified partial evaluations. The composition is
//! experimental: the paper gives no reduction for adaptive adversaries.

use crate::error::{malformed, Error, Result};
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{Identity, IsIdentity};
use sha2::{Digest, Sha512};

const CONTEXT: &[u8] = b"OPRFV1-\x01-ristretto255-SHA512";

pub(crate) fn dst(prefix: &[u8]) -> Vec<u8> {
    [prefix, CONTEXT].concat()
}

/// `expand_message_xmd` (RFC 9380, 5.3.1) with SHA-512 and 64-octet output,
/// for which exactly one output block is required.
fn expand_message(msg: &[&[u8]], dst: &[u8]) -> [u8; 64] {
    let dst_len = [dst.len() as u8];
    let mut h = Sha512::new();
    h.update([0u8; 128]);
    msg.iter().for_each(|m| h.update(m));
    h.update([0, 64, 0]);
    h.update(dst);
    h.update(dst_len);
    let b0 = h.finalize();
    let mut h = Sha512::new();
    h.update(b0);
    h.update([1]);
    h.update(dst);
    h.update(dst_len);
    h.finalize().into()
}

pub fn hash_to_group(x: &[u8]) -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&expand_message(&[x], &dst(b"HashToGroup-")))
}

pub(crate) fn hash_to_scalar(msg: &[&[u8]]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&expand_message(msg, &dst(b"HashToScalar-")))
}

/// Decodes a canonical, non-identity group element.
pub fn decode_point(b: &[u8; 32]) -> Result<RistrettoPoint> {
    match CompressedRistretto(*b).decompress() {
        Some(p) if !p.is_identity() => Ok(p),
        _ => malformed("invalid group element"),
    }
}

pub fn decode_scalar(b: &[u8; 32]) -> Result<Scalar> {
    Option::from(Scalar::from_canonical_bytes(*b)).ok_or(Error::Malformed("invalid scalar".into()))
}

pub fn encode_point(p: &RistrettoPoint) -> [u8; 32] {
    p.compress().to_bytes()
}

cbor_struct! {
/// DLEQ proof `(c, s)` attesting `log_G(K_i) = log_B(E_i)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dleq { pub c: [u8; 32], pub s: [u8; 32] }
}

cbor_struct! {
/// Output of the EVAL method.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialEval {
    pub evaluator: u64,
    pub generation: u64,
    pub sharing_epoch: u64,
    pub element: [u8; 32],
    pub proof: Dleq,
}
}

/// Weight of the (single-element) batch in RFC 9497 `ComputeComposites`.
fn composite_weight(pk: &[u8; 32], c: &[u8; 32], d: &[u8; 32]) -> Scalar {
    let seed_dst = dst(b"Seed-");
    let mut h = Sha512::new();
    h.update([0, 32]);
    h.update(pk);
    h.update((seed_dst.len() as u16).to_be_bytes());
    h.update(&seed_dst);
    let seed = h.finalize();
    hash_to_scalar(&[&[0, 64], &seed, &[0, 0], &[0, 32], c, &[0, 32], d, b"Composite"])
}

pub(crate) fn challenge(pk: &[u8; 32], pts: [&RistrettoPoint; 4]) -> Scalar {
    challenge_encoded(pk, pts.map(encode_point))
}

fn challenge_encoded(pk: &[u8; 32], p: [[u8; 32]; 4]) -> Scalar {
    let l: &[u8] = &[0, 32];
    hash_to_scalar(&[l, pk, l, &p[0], l, &p[1], l, &p[2], l, &p[3], b"Challenge"])
}

/// `GenerateProof` with explicit nonce `r`, which must be fresh and uniform.
pub fn dleq_prove(k: &Scalar, pk: &[u8; 32], b: &RistrettoPoint, e: &RistrettoPoint, r: &Scalar) -> Dleq {
    let d = composite_weight(pk, &encode_point(b), &encode_point(e));
    let (m, z) = (b * d, e * d);
    let c = challenge(pk, [&m, &z, &(G * r), &(m * r)]);
    Dleq { c: c.to_bytes(), s: (r - c * k).to_bytes() }
}

/// `VerifyProof`.
pub fn dleq_verify(pk: &[u8; 32], b: &[u8; 32], e: &[u8; 32], proof: &Dleq) -> Result<()> {
    let (c, s) = (decode_scalar(&proof.c)?, decode_scalar(&proof.s)?);
    let (k, bp, ep) = (decode_point(pk)?, decode_point(b)?, decode_point(e)?);
    let d = composite_weight(pk, b, e);
    let (m, z) = (bp * d, ep * d);
    let t2 = RistrettoPoint::vartime_double_scalar_mul_basepoint(&c, &k, &s);
    let t3 = m * s + z * c;
    if challenge(pk, [&m, &z, &t2, &t3]) == c {
        Ok(())
    } else {
        Err(Error::InvalidProof("DLEQ".into()))
    }
}

/// Lagrange coefficient at zero for `i` within the index set `set` (eq. 6).
pub fn lagrange(i: u64, set: &[u64]) -> Scalar {
    let (mut num, mut den) = (Scalar::ONE, Scalar::ONE);
    for &j in set.iter().filter(|j| **j != i) {
        num *= -Scalar::from(j);
        den *= Scalar::from(i) - Scalar::from(j);
    }
    num * den.invert()
}

cbor_struct! {
/// Public description of one key generation of the evaluator committee.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvaluatorSet {
    /// `g`: changes when the global key `k` changes.
    pub generation: u64,
    /// Changes when shares are refreshed while `k` is preserved.
    pub sharing_epoch: u64,
    pub threshold: u64,
    /// `K = kG`.
    pub public_key: [u8; 32],
    /// `K_i` for evaluator `i = position + 1`.
    pub share_keys: Vec<[u8; 32]>,
}
}

impl EvaluatorSet {
    pub fn digest(&self) -> crate::Hash {
        hash_labelled!("ORNS/evaluators/v1", self)
    }

    pub fn share_key(&self, i: u64) -> Result<&[u8; 32]> {
        i.checked_sub(1)
            .and_then(|p| self.share_keys.get(usize::try_from(p).ok()?))
            .ok_or(Error::Malformed("unknown evaluator index".into()))
    }

    /// Public consistency check between `K` and `{K_i}`: all share keys must
    /// lie on one polynomial of degree `t - 1` whose value at zero is `K`.
    pub fn validate(&self) -> Result<()> {
        let (n, t) = (self.share_keys.len(), self.threshold as usize);
        if t == 0 || t > n || n > 255 {
            return malformed("evaluator set: bad threshold");
        }
        let pts = self.share_keys.iter().map(decode_point).collect::<Result<Vec<_>>>()?;
        let k = decode_point(&self.public_key)?;
        // Any window of t shares interpolates to K iff the degree is < t.
        for w in 0..=n - t {
            let set: Vec<u64> = (w..w + t).map(|p| p as u64 + 1).collect();
            let sum = set
                .iter()
                .fold(RistrettoPoint::identity(), |a, &i| a + pts[i as usize - 1] * lagrange(i, &set));
            if sum != k {
                return malformed("evaluator set: share keys inconsistent with K");
            }
        }
        Ok(())
    }
}

/// Verifies `t` distinct partial evaluations and interpolates `E = kB`.
pub fn combine(set: &EvaluatorSet, blinded: &[u8; 32], parts: &[PartialEval]) -> Result<RistrettoPoint> {
    if parts.len() as u64 != set.threshold {
        return Err(Error::InvalidProof("wrong number of partial evaluations".into()));
    }
    let idx: Vec<u64> = parts.iter().map(|p| p.evaluator).collect();
    let mut e = RistrettoPoint::identity();
    for (n, p) in parts.iter().enumerate() {
        if idx[..n].contains(&p.evaluator) {
            return Err(Error::InvalidProof("duplicate evaluator".into()));
        }
        verify_partial(set, blinded, p)?;
        e += decode_point(&p.element)? * lagrange(p.evaluator, &idx);
    }
    Ok(e)
}

pub fn verify_partial(set: &EvaluatorSet, blinded: &[u8; 32], p: &PartialEval) -> Result<()> {
    if p.generation != set.generation || p.sharing_epoch != set.sharing_epoch {
        return Err(Error::InvalidProof("partial evaluation from another generation".into()));
    }
    dleq_verify(set.share_key(p.evaluator)?, blinded, &p.element, &p.proof)
}

cbor_struct! {
/// Intermediate points of one DLEQ verification: `M`, `Z`, `t2`, `t3` in the
/// notation of RFC 9497, section 2.2.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DleqTrace { pub m: [u8; 32], pub z: [u8; 32], pub t2: [u8; 32], pub t3: [u8; 32] }
}

cbor_struct! {
/// Claimed intermediate points of a whole evaluation. They let
/// [`verify_trace`] check every group equation in one multiscalar
/// multiplication, which is several times cheaper inside the zkVM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trace { pub dleq: Vec<DleqTrace>, pub unblinded: [u8; 32] }
}

/// Computes the trace of a transcript that [`combine`] accepts.
pub fn trace(set: &EvaluatorSet, r: &Scalar, blinded: &[u8; 32], parts: &[PartialEval]) -> Result<Trace> {
    let e = combine(set, blinded, parts)?;
    let b = decode_point(blinded)?;
    let mut dleq = vec![];
    for p in parts {
        let pk = set.share_key(p.evaluator)?;
        let (c, s) = (decode_scalar(&p.proof.c)?, decode_scalar(&p.proof.s)?);
        let d = composite_weight(pk, blinded, &p.element);
        let (m, z) = (b * d, decode_point(&p.element)? * d);
        let t2 = RistrettoPoint::vartime_double_scalar_mul_basepoint(&c, &decode_point(pk)?, &s);
        let t3 = m * s + z * c;
        dleq.push(DleqTrace {
            m: encode_point(&m),
            z: encode_point(&z),
            t2: encode_point(&t2),
            t3: encode_point(&t3),
        });
    }
    Ok(Trace { dleq, unblinded: encode_point(&(e * r.invert())) })
}

/// Establishes that `trace.unblinded` is `kH(x)`, i.e. all of:
/// `B = r H(x)`; `t` distinct, authenticated, valid DLEQ proofs over `B`; and
/// `r U = sum(lambda_i E_i)`.
///
/// Hash checks are done one by one. The linear equations are each scaled by
/// an independent 128-bit weight and summed; the weights are derived from a
/// digest of *every* value in the equations, so a false equation survives
/// with probability about 2^-128 per hash evaluation of the prover.
pub fn verify_trace(
    set: &EvaluatorSet,
    x: &[u8],
    r: &Scalar,
    blinded: &[u8; 32],
    parts: &[PartialEval],
    trace: &Trace,
) -> Result<()> {
    let bad = |s: &str| Err(Error::InvalidProof(s.into()));
    if *r == Scalar::ZERO {
        return bad("zero blind");
    }
    if parts.len() as u64 != set.threshold || trace.dleq.len() != parts.len() {
        return bad("wrong number of partial evaluations");
    }
    let idx: Vec<u64> = parts.iter().map(|p| p.evaluator).collect();
    let seed = hash_labelled!(
        "ORNS/trace-batch/v1",
        set,
        &crate::cbor::Bytes(x.to_vec()),
        &r.to_bytes(),
        blinded,
        &parts.to_vec(),
        trace,
    );
    let mut counter = 0u64;
    let mut weight = || {
        counter += 1;
        let h = hash_labelled!("ORNS/trace-weight/v1", &seed, &counter);
        Scalar::from(u128::from_le_bytes(h[..16].try_into().unwrap()))
    };
    let (mut scalars, mut points) = (vec![], vec![]);
    let mut term = |s: Scalar, p: RistrettoPoint| {
        scalars.push(s);
        points.push(p);
    };

    // B - r H(x) = 0
    let w = weight();
    let mut at_b = w;
    term(-(w * r), hash_to_group(x));
    // r U - sum(lambda_i E_i) = 0
    let we = weight();
    term(we * r, decode_point(&trace.unblinded)?);
    let mut at_g = Scalar::ZERO;
    for (n, (p, t)) in parts.iter().zip(&trace.dleq).enumerate() {
        if idx[..n].contains(&p.evaluator) {
            return bad("duplicate evaluator");
        }
        if p.generation != set.generation || p.sharing_epoch != set.sharing_epoch {
            return bad("partial evaluation from another generation");
        }
        let pk = set.share_key(p.evaluator)?;
        let (c, s) = (decode_scalar(&p.proof.c)?, decode_scalar(&p.proof.s)?);
        if challenge_encoded(pk, [t.m, t.z, t.t2, t.t3]) != c {
            return bad("DLEQ");
        }
        let d = composite_weight(pk, blinded, &p.element);
        let (w1, w2, w3, w4) = (weight(), weight(), weight(), weight());
        // M - d B = 0;  Z - d E_i = 0;  t2 - s G - c K_i = 0;  t3 - s M - c Z = 0
        at_b -= w1 * d;
        at_g -= w3 * s;
        term(w1 - w4 * s, decode_point(&t.m)?);
        term(w2 - w4 * c, decode_point(&t.z)?);
        term(-(w2 * d) - we * lagrange(p.evaluator, &idx), decode_point(&p.element)?);
        term(-(w3 * c), decode_point(pk)?);
        term(w3, decode_point(&t.t2)?);
        term(w4, decode_point(&t.t3)?);
    }
    term(at_b, decode_point(blinded)?);
    term(at_g, G);
    use curve25519_dalek::traits::VartimeMultiscalarMul;
    if RistrettoPoint::vartime_multiscalar_mul(scalars, points).is_identity() {
        Ok(())
    } else {
        bad("evaluation transcript")
    }
}

/// Unblinds `E` and applies the RFC 9497 `Finalize` hash.
pub fn finalize(x: &[u8], r: &Scalar, e: &RistrettoPoint) -> [u8; 64] {
    finalize_unblinded(x, &encode_point(&(e * r.invert())))
}

pub fn finalize_unblinded(x: &[u8], u: &[u8; 32]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update((x.len() as u16).to_be_bytes());
    h.update(x);
    h.update([0, 32]);
    h.update(u);
    h.update(b"Finalize");
    h.finalize().into()
}

/// A single evaluator's secret share.
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct KeyShare {
    #[zeroize(skip)]
    pub index: u64,
    #[zeroize(skip)]
    pub generation: u64,
    #[zeroize(skip)]
    pub sharing_epoch: u64,
    pub secret: Scalar,
}

#[cfg(feature = "host")]
mod host {
    use super::*;
    use rand_core::{CryptoRngCore, OsRng};

    pub fn random_scalar(rng: &mut impl CryptoRngCore) -> Scalar {
        loop {
            let s = Scalar::random(rng);
            if s != Scalar::ZERO {
                return s;
            }
        }
    }

    impl KeyShare {
        pub fn public(&self) -> [u8; 32] {
            encode_point(&(G * self.secret))
        }

        /// Evaluates a blinded point, rejecting invalid and identity elements.
        pub fn evaluate(&self, blinded: &[u8; 32]) -> Result<PartialEval> {
            let b = decode_point(blinded)?;
            let e = b * self.secret;
            let mut r = random_scalar(&mut OsRng);
            let proof = dleq_prove(&self.secret, &self.public(), &b, &e, &r);
            zeroize::Zeroize::zeroize(&mut r);
            Ok(PartialEval {
                evaluator: self.index,
                generation: self.generation,
                sharing_epoch: self.sharing_epoch,
                element: encode_point(&e),
                proof,
            })
        }
    }

    /// Client side of one evaluation: keeps the blinding factor private.
    pub struct Blinding {
        pub x: Vec<u8>,
        pub r: Scalar,
        pub blinded: [u8; 32],
    }

    impl Blinding {
        pub fn new(x: Vec<u8>) -> Self {
            let r = random_scalar(&mut OsRng);
            let blinded = encode_point(&(hash_to_group(&x) * r));
            Blinding { x, r, blinded }
        }
    }
    impl Drop for Blinding {
        fn drop(&mut self) {
            zeroize::Zeroize::zeroize(&mut self.r);
        }
    }
}
#[cfg(feature = "host")]
pub use host::*;
