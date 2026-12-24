//! The authorization relation `R(u, w)` (section 7.2) and its revocation
//! counterpart (section 10.1).
//!
//! `u` is a [`Statement`], `w` a [`Witness`]. This module *is* the program the
//! zkVM proves, so an accepted proof means [`check`] returned `Ok` for some
//! witness the prover knew.

use crate::cbor::{Bytes, Cbor, Reader, Writer};
use crate::error::{malformed, Error, Result};
use crate::hash::Hash;
use crate::name::Name;
use crate::smt::{value_digest, Proof, ISSUERS, REVOKED};
use crate::tvoprf::{self, EvaluatorSet, PartialEval, Trace};
use crate::types::*;

/// Bumped whenever the meaning of the relation changes.
pub const CIRCUIT_VERSION: u64 = 2;

cbor_struct! {
/// Public instance of a publication proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishStatement {
    pub circuit_version: u64,
    pub header: Header,
    pub evaluators: [u8; 32],
    pub issuer_root: [u8; 32],
    pub revocation_root: [u8; 32],
    /// Commit time of the checkpoint at `header.anchor_height`.
    pub anchor_time: u64,
    pub max_lease: u64,
    pub max_grant_lifetime: u64,
}
}

cbor_struct! {
/// Public instance of a revocation proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeStatement {
    pub circuit_version: u64,
    pub event: RevokeEvent,
    pub issuer_root: [u8; 32],
}
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishWitness {
    pub name: Name,
    pub grant: Grant,
    pub grant_signature: [u8; 64],
    pub issuer: IssuerEntry,
    pub issuer_path: Proof,
    pub revocation_path: Proof,
    pub authorization: [u8; 64],
    pub quota_secret: [u8; 32],
    pub quota_index: u64,
    pub blind: [u8; 32],
    pub blinded: [u8; 32],
    pub evaluators: EvaluatorSet,
    pub partials: Vec<PartialEval>,
    /// Redundant points that make checking the transcript cheaper.
    pub trace: Trace,
}
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeWitness {
    pub grant: Grant,
    pub grant_signature: [u8; 64],
    /// Key that signed the grant; the authority itself or a predecessor.
    pub grant_issuer: [u8; 32],
    pub authority: IssuerEntry,
    pub authority_path: Proof,
    pub event_signature: [u8; 64],
}
}

macro_rules! tagged_enum {
    ($(#[$m:meta])* pub enum $n:ident { $($v:ident($t:ty) = $tag:literal),* $(,)? }) => {
        $(#[$m])* #[allow(clippy::large_enum_variant)] pub enum $n { $($v($t)),* }
        impl Cbor for $n {
            fn enc(&self, w: &mut Writer) {
                w.array(2);
                match self { $($n::$v(x) => { w.text($tag); x.enc(w) })* }
            }
            fn dec(r: &mut Reader) -> Result<Self> {
                r.array_of(2)?;
                let v = match r.text()? {
                    $($tag => $n::$v(Cbor::dec(r)?),)*
                    _ => return malformed(concat!("unknown ", stringify!($n), " tag")),
                };
                r.end();
                Ok(v)
            }
        }
    };
}

tagged_enum! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Statement {
    Publish(PublishStatement) = "ORNS/nizk/publish/v1",
    Revoke(RevokeStatement) = "ORNS/nizk/revoke/v1",
}
}

tagged_enum! {
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Witness {
    Publish(PublishWitness) = "publish",
    Revoke(RevokeWitness) = "revoke",
}
}

fn ensure(ok: bool, why: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidProof(why.into()))
    }
}

/// Evaluates `R(u, w)`.
pub fn check(u: &Statement, w: &Witness) -> Result<()> {
    match (u, w) {
        (Statement::Publish(u), Witness::Publish(w)) => check_publish(u, w),
        (Statement::Revoke(u), Witness::Revoke(w)) => check_revoke(u, w),
        _ => Err(Error::InvalidProof("statement and witness kinds differ".into())),
    }
}

fn check_issuer(e: &IssuerEntry, path: &Proof, root: &Hash) -> Result<()> {
    path.verify(&ISSUERS, root, &e.key(), Some(&value_digest(e)))
}

fn check_publish(u: &PublishStatement, w: &PublishWitness) -> Result<()> {
    let (h, g) = (&u.header, &w.grant);
    ensure(u.circuit_version == CIRCUIT_VERSION, "circuit version")?;
    ensure(h.version == VERSION && h.suite_id == SUITE_ID, "version or suite")?;

    // 1. Scope and administrative competence. `Name` values are canonical by
    //    construction: decoding the witness validated them.
    ensure(w.name.is_within(&g.zone_apex), "name outside the certified zone")?;
    // The committed guest accepts no others: fail before proving.
    ensure(w.name.is_host(), "the opaque namespace holds host names only")?;
    check_issuer(&w.issuer, &w.issuer_path, &u.issuer_root)?;
    ensure(w.issuer.valid_at(u.anchor_time), "issuer not valid at anchor")?;
    ensure(g.zone_apex.is_within(&w.issuer.scope), "issuer not competent for apex")?;
    g.verify(&h.network_id, &w.issuer.public_key, &w.grant_signature)?;

    // 2. Validity in time and non-revocation.
    ensure(g.valid_at(u.anchor_time), "grant not valid at anchor")?;
    // Together with the check in `check_revoke`, bounds how long a revocation
    // must be remembered without disclosing any grant's validity.
    ensure(g.not_after - g.not_before <= u.max_grant_lifetime, "grant lifetime exceeds the maximum")?;
    ensure(
        h.expires_bucket > u.anchor_time
            && h.expires_bucket <= g.not_after
            && h.expires_bucket - u.anchor_time <= u.max_lease,
        "expiry exceeds grant or lease",
    )?;
    w.revocation_path.verify(&REVOKED, &u.revocation_root, &g.revocation_id, None)?;

    // 3. The opaque index is the evaluation of this very name.
    ensure(w.evaluators.digest() == u.evaluators, "evaluator set")?;
    ensure(w.evaluators.generation == h.generation, "key generation")?;
    let x = prf_input(&h.network_id, h.generation, &w.name);
    let r = tvoprf::decode_scalar(&w.blind)?;
    tvoprf::verify_trace(&w.evaluators, &x, &r, &w.blinded, &w.partials, &w.trace)?;
    let y = tvoprf::finalize_unblinded(&x, &w.trace.unblinded);
    ensure(derive_material(&y, &h.network_id, h.generation).index == h.index, "index does not match name")?;

    // 4. The zone holder authorized this exact header. Together with the
    //    statement carrying the whole header, this also gives condition 6
    //    (a proof cannot be transplanted between envelopes).
    verify_sig(&g.zone_public_key, &h.authorization_bytes(), &w.authorization)?;

    // 5. Quota.
    ensure(quota_commitment(&w.quota_secret) == g.quota_commitment, "quota secret")?;
    ensure(w.quota_index < g.operation_quota, "quota index out of range")?;
    ensure(
        nullifier(&w.quota_secret, &h.network_id, h.quota_epoch, w.quota_index) == h.nullifier,
        "nullifier",
    )
}

fn check_revoke(u: &RevokeStatement, w: &RevokeWitness) -> Result<()> {
    let (e, a, g) = (&u.event, &w.authority, &w.grant);
    ensure(u.circuit_version == CIRCUIT_VERSION, "circuit version")?;
    check_issuer(a, &w.authority_path, &u.issuer_root)?;
    ensure(a.valid_at(e.effective_time), "authority not valid")?;
    ensure(
        w.grant_issuer == a.public_key || a.succeeds.contains(&w.grant_issuer),
        "authority neither issued the grant nor succeeds its issuer",
    )?;
    ensure(g.zone_apex.is_within(&a.scope), "authority not competent for apex")?;
    g.verify(&e.network_id, &w.grant_issuer, &w.grant_signature)?;
    ensure(g.revocation_id == e.revocation_id, "revocation id")?;
    // Hence `not_after <= effective_time + max_grant_lifetime`.
    ensure(g.not_before <= e.effective_time, "grant not in force yet")?;
    verify_sig(&a.public_key, &e.signing_bytes(), &w.event_signature)
}

/// Bytes handed to the guest: statement and witness as opaque CBOR.
pub fn encode_input(u: &Statement, w: &Witness) -> Vec<u8> {
    (Bytes(u.to_cbor()), Bytes(w.to_cbor())).to_cbor()
}

/// Guest entry point: returns the bytes to commit as the public output.
pub fn run(input: &[u8]) -> Result<Vec<u8>> {
    let (u, w) = <(Bytes, Bytes)>::from_cbor(input)?;
    check(&Statement::from_cbor(&u.0)?, &Witness::from_cbor(&w.0)?)?;
    Ok(u.0)
}
