//! Evaluation of many names at once, for busy resolvers.
//!
//! RFC 9497 already defines one DLEQ proof for a whole batch; the paper uses
//! batches of one, and the proofs of [`crate::relation`] still do. A batch of
//! one is bit for bit the same thing.

use crate::error::{malformed, Error, Result};
use crate::tvoprf::*;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{MultiscalarMul, VartimeMultiscalarMul};
use rand_core::OsRng;
use sha2::{Digest, Sha512};

/// Most names evaluated by one request.
pub const MAX_BATCH: usize = 64;

cbor_struct! {
/// Output of one evaluator for a batch: `elements[i] = k_i * blinded[i]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchEval {
    pub evaluator: u64,
    pub generation: u64,
    pub sharing_epoch: u64,
    pub elements: Vec<[u8; 32]>,
    pub proof: Dleq,
}
}

/// The weights of `ComputeComposites`.
fn weights(pk: &[u8; 32], c: &[[u8; 32]], d: &[[u8; 32]]) -> Vec<Scalar> {
    let seed_dst = dst(b"Seed-");
    let mut h = Sha512::new();
    h.update([0, 32]);
    h.update(pk);
    h.update((seed_dst.len() as u16).to_be_bytes());
    h.update(&seed_dst);
    let seed = h.finalize();
    let one = |(i, (c, d)): (usize, (&[u8; 32], &[u8; 32]))| {
        let i = (i as u16).to_be_bytes();
        hash_to_scalar(&[&[0, 64], &seed, &i, &[0, 32], c, &[0, 32], d, b"Composite"])
    };
    c.iter().zip(d).enumerate().map(one).collect()
}

fn decode_all(b: &[[u8; 32]]) -> Result<Vec<RistrettoPoint>> {
    b.iter().map(decode_point).collect()
}

pub fn evaluate(k: &KeyShare, blinded: &[[u8; 32]]) -> Result<BatchEval> {
    if blinded.is_empty() || blinded.len() > MAX_BATCH {
        return malformed("evaluation batch size");
    }
    let b = decode_all(blinded)?;
    let elements: Vec<_> = b.iter().map(|b| encode_point(&(b * k.secret))).collect();
    let pk = k.public();
    // The weights and points are public.
    let m = RistrettoPoint::vartime_multiscalar_mul(weights(&pk, blinded, &elements), &b);
    let z = m * k.secret;
    let mut r = random_scalar(&mut OsRng);
    let c = challenge(&pk, [&m, &z, &RistrettoPoint::mul_base(&r), &(m * r)]);
    let proof = Dleq { c: c.to_bytes(), s: (r - c * k.secret).to_bytes() };
    zeroize::Zeroize::zeroize(&mut r);
    let (generation, sharing_epoch) = (k.generation, k.sharing_epoch);
    Ok(BatchEval { evaluator: k.index, generation, sharing_epoch, elements, proof })
}

/// A batch whose proof was checked, with its elements decoded.
pub struct Checked {
    evaluator: u64,
    elements: Vec<RistrettoPoint>,
}

pub fn verify(set: &EvaluatorSet, blinded: &[[u8; 32]], e: &BatchEval) -> Result<Checked> {
    if (e.generation, e.sharing_epoch) != (set.generation, set.sharing_epoch) {
        return Err(Error::InvalidProof("evaluation from another generation".into()));
    }
    if blinded.is_empty() || e.elements.len() != blinded.len() {
        return malformed("evaluation batch size");
    }
    let pk = set.share_key(e.evaluator)?;
    let (c, s) = (decode_scalar(&e.proof.c)?, decode_scalar(&e.proof.s)?);
    let (b, elements) = (decode_all(blinded)?, decode_all(&e.elements)?);
    let w = weights(pk, blinded, &e.elements);
    let m = RistrettoPoint::vartime_multiscalar_mul(&w, &b);
    let z = RistrettoPoint::vartime_multiscalar_mul(&w, &elements);
    let t2 = RistrettoPoint::vartime_double_scalar_mul_basepoint(&c, &decode_point(pk)?, &s);
    let t3 = RistrettoPoint::vartime_multiscalar_mul([s, c], [m, z]);
    if challenge(pk, [&m, &z, &t2, &t3]) != c {
        return Err(Error::InvalidProof("DLEQ".into()));
    }
    Ok(Checked { evaluator: e.evaluator, elements })
}

/// Interpolates and unblinds the outputs of exactly `t` evaluators.
pub fn finish(set: &EvaluatorSet, blinding: &[Blinding], parts: &[Checked]) -> Result<Vec<[u8; 64]>> {
    let ids: Vec<u64> = parts.iter().map(|p| p.evaluator).collect();
    let distinct = ids.iter().enumerate().all(|(n, i)| !ids[..n].contains(i));
    if ids.len() as u64 != set.threshold || !distinct {
        return Err(Error::InvalidProof("wrong set of evaluators".into()));
    }
    if parts.iter().any(|p| p.elements.len() != blinding.len()) {
        return malformed("evaluation batch size");
    }
    let lambda: Vec<Scalar> = ids.iter().map(|i| lagrange(*i, &ids)).collect();
    let mut inverse: Vec<Scalar> = blinding.iter().map(|b| b.r).collect();
    Scalar::batch_invert(&mut inverse);
    let one = |(i, b): (usize, &Blinding)| {
        // Constant time: the blinding factor is secret.
        let scalars = lambda.iter().map(|l| l * inverse[i]);
        let n = RistrettoPoint::multiscalar_mul(scalars, parts.iter().map(|p| p.elements[i]));
        finalize_unblinded(&b.x, &encode_point(&n))
    };
    let out = blinding.iter().enumerate().map(one).collect();
    zeroize::Zeroize::zeroize(&mut inverse);
    Ok(out)
}

impl BatchEval {
    /// A batch of one, in the form that publication proofs use.
    pub fn single(self) -> Result<PartialEval> {
        let [element] = self.elements[..] else { return malformed("evaluation batch size") };
        let BatchEval { evaluator, generation, sharing_epoch, proof, .. } = self;
        Ok(PartialEval { evaluator, generation, sharing_epoch, element, proof })
    }
}
