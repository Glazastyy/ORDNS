//! Distributed key generation and proactive resharing for the evaluator
//! committee (sections 5.2 and 10.2).
//!
//! Generation is joint-Feldman with a Schnorr proof of possession of each
//! constant term (as in FROST), which prevents rogue-key contributions.
//! Nobody, at any time, holds `k`. Resharing adds verifiable polynomials with
//! a zero constant term, preserving `k` and `K`.
//!
//! This module is the ceremony's arithmetic. It assumes that dealings reach
//! every participant identically (broadcast) and that shares travel over
//! confidential authenticated channels.

use crate::error::{malformed, Error, Result};
use crate::tvoprf::*;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::OsRng;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

cbor_struct! {
/// The public part of one participant's contribution.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dealing {
    pub dealer: u64,
    /// Feldman commitments `a_0 G, ..., a_{t-1} G`.
    pub commitments: Vec<[u8; 32]>,
    /// Schnorr proof of knowledge of `a_0`; absent when resharing.
    pub possession: Option<Dleq>,
}
}

/// What the ceremony is for; bound into the proof of possession.
#[derive(Clone, Debug)]
pub struct Session {
    pub network_id: String,
    pub generation: u64,
    pub sharing_epoch: u64,
    pub n: u64,
    pub t: u64,
}

impl Session {
    fn challenge(&self, dealer: u64, a0: &[u8; 32], r: &RistrettoPoint) -> Scalar {
        let m = labelled!(
            "ORNS/dkg-possession/v1",
            &self.network_id,
            &self.generation,
            &self.sharing_epoch,
            &self.n,
            &self.t,
            &dealer,
            a0,
            &encode_point(r),
        );
        Scalar::from_bytes_mod_order_wide(&Sha512::digest(m).into())
    }

    /// Creates a dealing and the private share for each participant `1..=n`.
    pub fn deal(&self, dealer: u64, reshare: bool) -> (Dealing, Vec<Scalar>) {
        let mut coeffs: Vec<Scalar> = (0..self.t).map(|_| random_scalar(&mut OsRng)).collect();
        if reshare {
            coeffs[0] = Scalar::ZERO;
        }
        let commitments: Vec<_> = coeffs.iter().map(|a| encode_point(&(G * a))).collect();
        let possession = (!reshare).then(|| {
            let mut nonce = random_scalar(&mut OsRng);
            let c = self.challenge(dealer, &commitments[0], &(G * nonce));
            let s = nonce + c * coeffs[0];
            nonce.zeroize();
            Dleq { c: c.to_bytes(), s: s.to_bytes() }
        });
        let shares = (1..=self.n).map(|i| eval(&coeffs, i)).collect();
        coeffs.zeroize();
        (Dealing { dealer, commitments, possession }, shares)
    }

    /// Public validation of a dealing. A dealer failing it is excluded.
    pub fn verify_dealing(&self, d: &Dealing, reshare: bool) -> Result<()> {
        if d.dealer == 0 || d.dealer > self.n || d.commitments.len() as u64 != self.t {
            return malformed("dkg: dealing shape");
        }
        let c = points(d)?;
        match (&d.possession, reshare) {
            (None, true) if c[0] == RistrettoPoint::identity() => Ok(()),
            (Some(p), false) => {
                let (e, s) = (decode_scalar(&p.c)?, decode_scalar(&p.s)?);
                if c[0] != RistrettoPoint::identity()
                    && self.challenge(d.dealer, &d.commitments[0], &(G * s - c[0] * e)) == e
                {
                    Ok(())
                } else {
                    Err(Error::InvalidProof("dkg: proof of possession".into()))
                }
            }
            _ => Err(Error::InvalidProof("dkg: constant term".into())),
        }
    }

    /// Private check by participant `i` of the share it received from `d`.
    /// A failure is grounds for a public complaint against the dealer.
    pub fn verify_share(&self, d: &Dealing, i: u64, share: &Scalar) -> Result<()> {
        if G * share == eval_commitment(&points(d)?, i) {
            Ok(())
        } else {
            Err(Error::InvalidProof(format!("dkg: bad share from dealer {}", d.dealer)))
        }
    }

    /// Combines the qualified dealings into the public committee description.
    /// `base` is the current set when resharing.
    pub fn public_set(&self, dealings: &[Dealing], base: Option<&EvaluatorSet>) -> Result<EvaluatorSet> {
        if dealings.is_empty() || !dealings.windows(2).all(|w| w[0].dealer < w[1].dealer) {
            return malformed("dkg: dealings must be ordered by distinct dealer");
        }
        if base.is_none() && (dealings.len() as u64) < self.t {
            // With fewer than t dealers a sub-threshold coalition could be all of them.
            return malformed("dkg: too few qualified dealers");
        }
        let mut k = RistrettoPoint::identity();
        let mut shares = vec![RistrettoPoint::identity(); self.n as usize];
        if let Some(b) = base {
            if b.share_keys.len() as u64 != self.n || b.threshold != self.t {
                return malformed("dkg: resharing keeps committee size and threshold");
            }
            k = decode_point(&b.public_key)?;
            for (s, p) in shares.iter_mut().zip(&b.share_keys) {
                *s = decode_point(p)?;
            }
        }
        for d in dealings {
            self.verify_dealing(d, base.is_some())?;
            let c = points(d)?;
            k += c[0];
            for (i, s) in shares.iter_mut().enumerate() {
                *s += eval_commitment(&c, i as u64 + 1);
            }
        }
        let set = EvaluatorSet {
            generation: self.generation,
            sharing_epoch: self.sharing_epoch,
            threshold: self.t,
            public_key: encode_point(&k),
            share_keys: shares.iter().map(encode_point).collect(),
        };
        set.validate()?;
        Ok(set)
    }

    /// Participant `i`'s final share, given its verified shares from every
    /// qualified dealer and, when resharing, its previous share.
    pub fn finish(&self, i: u64, received: &[Scalar], previous: Option<&KeyShare>) -> KeyShare {
        KeyShare {
            index: i,
            generation: self.generation,
            sharing_epoch: self.sharing_epoch,
            secret: previous.map_or(Scalar::ZERO, |p| p.secret) + received.iter().sum::<Scalar>(),
        }
    }
}

fn eval(coeffs: &[Scalar], i: u64) -> Scalar {
    coeffs.iter().rev().fold(Scalar::ZERO, |a, c| a * Scalar::from(i) + c)
}
fn eval_commitment(c: &[RistrettoPoint], i: u64) -> RistrettoPoint {
    c.iter().rev().fold(RistrettoPoint::identity(), |a, p| a * Scalar::from(i) + p)
}
/// Commitments may legitimately be the identity (zero coefficients).
fn points(d: &Dealing) -> Result<Vec<RistrettoPoint>> {
    d.commitments
        .iter()
        .map(|b| {
            curve25519_dalek::ristretto::CompressedRistretto(*b)
                .decompress()
                .ok_or(Error::Malformed("dkg: commitment".into()))
        })
        .collect()
}

/// Runs the whole ceremony in one process, for laboratories and tests. All
/// verification steps of the distributed protocol are performed.
pub fn run_local(
    s: &Session,
    base: Option<(&EvaluatorSet, &[KeyShare])>,
) -> Result<(EvaluatorSet, Vec<KeyShare>)> {
    let (dealings, shares): (Vec<_>, Vec<_>) = (1..=s.n).map(|i| s.deal(i, base.is_some())).unzip();
    let set = s.public_set(&dealings, base.map(|b| b.0))?;
    let mut out = vec![];
    for i in 1..=s.n {
        let mine: Vec<Scalar> = shares.iter().map(|v| v[i as usize - 1]).collect();
        for (d, sh) in dealings.iter().zip(&mine) {
            s.verify_share(d, i, sh)?;
        }
        let k = s.finish(i, &mine, base.map(|b| &b.1[i as usize - 1]));
        if k.public() != *set.share_key(i)? {
            return Err(Error::InvalidProof("dkg: inconsistent result".into()));
        }
        out.push(k);
    }
    Ok((set, out))
}
