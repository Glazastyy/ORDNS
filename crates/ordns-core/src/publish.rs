//! Issuing credentials and assembling publications (sections 4 and 7.4).
//!
//! Pure functions: networking and proof generation live elsewhere.

use crate::error::{malformed, Error, Result};
use crate::hash::Hash;
use crate::manifest::{CheckpointBody, Manifest};
use crate::name::Name;
use crate::record::seal;
use crate::relation::*;
use crate::smt::Proof;
use crate::tvoprf::{Blinding, EvaluatorSet, PartialEval};
use crate::types::*;
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};

pub fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b
}

/// What a zone holder sends to the registration authority. The quota secret
/// itself is never disclosed.
pub struct GrantRequest {
    pub zone_apex: Name,
    pub zone_public_key: [u8; 32],
    pub quota_commitment: Hash,
}

/// Issues a grant with a fresh revocation salt.
pub fn issue_grant(
    issuer: &SigningKey,
    network_id: &str,
    req: GrantRequest,
    not_before: u64,
    not_after: u64,
    operation_quota: u64,
) -> (Grant, [u8; 64]) {
    let pk = issuer.verifying_key().to_bytes();
    let revocation_salt = random32();
    let g = Grant {
        version: VERSION,
        network_id: network_id.to_owned(),
        issuer_id: issuer_id(&pk),
        zone_apex: req.zone_apex,
        zone_public_key: req.zone_public_key,
        quota_commitment: req.quota_commitment,
        revocation_salt,
        revocation_id: revocation_id(&pk, &revocation_salt),
        not_before,
        not_after,
        operation_quota,
        delegation_policy: 0,
    };
    let sig = issuer.sign(&g.signing_bytes()).to_bytes();
    (g, sig)
}

/// Everything the holder of one zone needs to publish.
pub struct ZoneCredential {
    pub zone_key: SigningKey,
    pub quota_secret: [u8; 32],
    pub grant: Grant,
    pub grant_signature: [u8; 64],
}

/// The completed tVOPRF evaluation of a name, kept as proof witness.
pub struct Transcript {
    pub blinding: Blinding,
    pub evaluators: EvaluatorSet,
    pub partials: Vec<PartialEval>,
}

impl Transcript {
    pub fn material(&self, network_id: &str) -> Result<Material> {
        let e = crate::tvoprf::combine(&self.evaluators, &self.blinding.blinded, &self.partials)?;
        let y = crate::tvoprf::finalize(&self.blinding.x, &self.blinding.r, &e);
        Ok(derive_material(&y, network_id, self.evaluators.generation))
    }
}

/// Current state the new version builds on, authenticated by the caller.
pub struct Position {
    pub serial: u64,
    pub previous_hash: Hash,
    pub anchor: CheckpointBody,
    pub revocation_path: Proof,
}

/// The mutation itself. An empty `rrsets` publishes a tombstone.
pub struct Change {
    pub name: Name,
    pub rrsets: Vec<RRset>,
    pub expires_at: u64,
    pub quota_epoch: u64,
    pub quota_index: u64,
    /// Pad at least to this class, to hide content length.
    pub min_class: u64,
}

/// The statement a validator expects for `header`.
pub fn publish_statement(m: &Manifest, anchor: &CheckpointBody, header: Header) -> Statement {
    Statement::Publish(PublishStatement {
        circuit_version: m.circuit_version,
        header,
        evaluators: m.evaluators.digest(),
        issuer_root: anchor.issuer_root,
        revocation_root: anchor.revocation_root,
        anchor_time: anchor.commit_time,
        max_lease: m.params.max_lease,
        max_grant_lifetime: m.params.max_grant_lifetime,
    })
}

/// Builds the envelope (whose proof hash is still to be filled in) and the proof's statement and witness.
pub fn prepare_put(
    m: &Manifest,
    cred: &ZoneCredential,
    transcript: &Transcript,
    pos: &Position,
    mut change: Change,
) -> Result<(Envelope, Statement, Witness)> {
    let material = transcript.material(&m.network_id)?;
    let bucket = m.params.expiry_bucket;
    let expires_bucket = change.expires_at / bucket * bucket;
    if expires_bucket <= pos.anchor.commit_time {
        return malformed("expiry is in the past");
    }
    if change.quota_index >= cred.grant.operation_quota {
        return Err(Error::QuotaExhausted);
    }
    change.rrsets.sort_by_key(|s| s.rtype);
    let lifetime = expires_bucket - pos.anchor.commit_time;
    for s in &mut change.rrsets {
        // A TTL never outlives the object (section 6.1).
        s.ttl = s.ttl.min(lifetime);
    }
    let mut record = Record {
        network_id: m.network_id.clone(),
        generation: m.evaluators.generation,
        canonical_name: change.name.clone(),
        serial: pos.serial,
        previous_hash: pos.previous_hash,
        expires_at: expires_bucket,
        tombstone: change.rrsets.is_empty(),
        rrsets: change.rrsets,
        credential: cred.grant.clone(),
        grant_signature: cred.grant_signature,
        delegation_chain: vec![],
        content_signature: [0; 64],
    };
    record.sign(&cred.zone_key);
    let null = nullifier(&cred.quota_secret, &m.network_id, change.quota_epoch, change.quota_index);
    let env = seal(
        &record,
        &material,
        expires_bucket,
        change.quota_epoch,
        null,
        pos.anchor.height,
        &m.params.size_classes,
        change.min_class,
    )?;
    let header = env.header();
    let issuer = m.issuer(&cred.grant.issuer_id).ok_or(Error::InvalidProof("issuer not admitted".into()))?;
    let witness = Witness::Publish(PublishWitness {
        name: change.name,
        grant: cred.grant.clone(),
        grant_signature: cred.grant_signature,
        issuer: issuer.clone(),
        issuer_path: m.issuer_map().prove(&issuer.key()),
        revocation_path: pos.revocation_path.clone(),
        authorization: cred.zone_key.sign(&header.authorization_bytes()).to_bytes(),
        quota_secret: cred.quota_secret,
        quota_index: change.quota_index,
        blind: transcript.blinding.r.to_bytes(),
        blinded: transcript.blinding.blinded,
        evaluators: transcript.evaluators.clone(),
        partials: transcript.partials.clone(),
        trace: crate::tvoprf::trace(
            &transcript.evaluators,
            &transcript.blinding.r,
            &transcript.blinding.blinded,
            &transcript.partials,
        )?,
    });
    let statement = publish_statement(m, &pos.anchor, header);
    // Fail here, natively and instantly, rather than after minutes of proving.
    check(&statement, &witness)?;
    Ok((env, statement, witness))
}

/// Builds the statement and witness revoking `grant`.
pub fn prepare_revoke(
    m: &Manifest,
    authority: &SigningKey,
    grant_issuer: [u8; 32],
    grant: &Grant,
    grant_signature: [u8; 64],
    effective_time: u64,
) -> Result<(RevokeEvent, Statement, Witness)> {
    let pk = authority.verifying_key().to_bytes();
    let entry = m.issuer(&issuer_id(&pk)).ok_or(Error::InvalidProof("authority not admitted".into()))?;
    let event =
        RevokeEvent { network_id: m.network_id.clone(), revocation_id: grant.revocation_id, effective_time };
    let map = m.issuer_map();
    let u = Statement::Revoke(RevokeStatement {
        circuit_version: m.circuit_version,
        event: event.clone(),
        issuer_root: map.root(),
    });
    let w = Witness::Revoke(RevokeWitness {
        grant: grant.clone(),
        grant_signature,
        grant_issuer,
        authority: entry.clone(),
        authority_path: map.prove(&entry.key()),
        event_signature: authority.sign(&event.signing_bytes()).to_bytes(),
    });
    check(&u, &w)?;
    Ok((event, u, w))
}
