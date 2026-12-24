//! Governance manifest and finality certificates (sections 4.1 and 8).

use crate::cbor::Bytes;
use crate::error::{malformed, Error, Result};
use crate::hash::{Hash, ZERO};
use crate::hierarchy::{root_apply, RootZone, SignedRootChange, TopLevel};
use crate::name::Name;
use crate::smt::{value_digest, Smt, ISSUERS};
use crate::tvoprf::EvaluatorSet;
use crate::types::*;
use ed25519_dalek::{Signer, SigningKey};

cbor_struct! {
/// Protocol parameters; durations in seconds (Table 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Params {
    pub max_lease: u64,
    /// Longest validity a usable grant may have. Revocations are forgotten
    /// once no grant they concern can still be valid, so it never increases.
    pub max_grant_lifetime: u64,
    pub expiry_bucket: u64,
    /// Expired objects are kept this long before their index is reusable.
    pub retention: u64,
    /// Maximum age of a checkpoint a client accepts.
    pub freshness: u64,
    /// Maximum age of the checkpoint a proof is anchored to. Must exceed the
    /// time needed to generate a proof.
    pub anchor_max_age: u64,
    pub checkpoint_interval: u64,
    pub clock_drift: u64,
    /// How long after midnight UTC the previous quota epoch stays spendable.
    pub epoch_grace: u64,
    pub size_classes: Vec<u64>,
    pub max_block_txs: u64,
    pub max_proof_size: u64,
}
}

impl Default for Params {
    fn default() -> Self {
        Params {
            max_lease: 7 * DAY,
            max_grant_lifetime: 400 * DAY,
            expiry_bucket: 3600,
            retention: 3600,
            freshness: 60,
            anchor_max_age: 6 * 3600,
            checkpoint_interval: 5,
            clock_drift: 10,
            epoch_grace: 6 * 3600,
            size_classes: vec![1024, 4096, 16384],
            max_block_txs: 16,
            max_proof_size: 1 << 20,
        }
    }
}

cbor_struct! {
/// A superseded key generation still readable during migration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreviousGeneration { pub evaluators: EvaluatorSet, pub readable_until: u64 }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: u64,
    pub network_id: String,
    pub sequence: u64,
    pub previous_manifest: [u8; 32],
    pub suite_id: u64,
    pub circuit_version: u64,
    pub proof_system: String,
    /// Verification key digest: for RISC Zero, the guest image ID.
    pub circuit_id: [u8; 32],
    pub evaluators: EvaluatorSet,
    pub previous_generation: Option<PreviousGeneration>,
    pub validators: Vec<[u8; 32]>,
    pub issuers: Vec<IssuerEntry>,
    pub governance_keys: Vec<[u8; 32]>,
    pub governance_threshold: u64,
    /// Namespaces resolved through ORDNS only; never downgraded to legacy DNS.
    pub migrated_scopes: Vec<Name>,
    pub params: Params,
    /// Top-level domains the network starts with. Only a genesis has them;
    /// later changes are transactions of their own.
    pub top_level: Vec<TopLevel>,
}
}

impl Manifest {
    /// The root zone at height zero.
    pub fn root_zone(&self) -> Result<RootZone> {
        let mut z = RootZone::default();
        root_apply(&mut z, &self.top_level)?;
        Ok(z)
    }

    /// `configuration_id`.
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORNS/manifest/v1", self)
    }

    pub fn issuer_map(&self) -> Smt<IssuerEntry> {
        let mut m = Smt::new(&ISSUERS);
        for e in &self.issuers {
            m.insert(e.key(), value_digest(e), e.clone());
        }
        m
    }

    /// `2f + 1` out of `n = 3f + 1` (rounded up for other sizes).
    pub fn quorum(&self) -> usize {
        self.validators.len() * 2 / 3 + 1
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != VERSION || self.suite_id != SUITE_ID {
            return Err(Error::UnsupportedSuite);
        }
        if self.circuit_version != crate::relation::CIRCUIT_VERSION {
            return malformed("manifest: unknown circuit version");
        }
        self.evaluators.validate()?;
        if let Some(p) = &self.previous_generation {
            p.evaluators.validate()?;
            if p.evaluators.generation >= self.evaluators.generation {
                return malformed("manifest: generations must increase");
            }
        }
        fn distinct(v: &[[u8; 32]]) -> bool {
            v.iter().enumerate().all(|(i, x)| !v[..i].contains(x))
        }
        if self.validators.is_empty() || !distinct(&self.validators) {
            return malformed("manifest: validators");
        }
        let t = self.governance_threshold;
        if t == 0 || t > self.governance_keys.len() as u64 || !distinct(&self.governance_keys) {
            return malformed("manifest: governance keys");
        }
        if !distinct(&self.issuers.iter().map(|i| i.public_key).collect::<Vec<_>>()) {
            return malformed("manifest: duplicate issuer");
        }
        // The opaque namespace is proved by a program that knows host names only,
        // and these also end up in the configuration of other servers.
        let host = |n: &Name| n.is_host() || n.is_root();
        if !self.issuers.iter().map(|i| &i.scope).chain(&self.migrated_scopes).all(host) {
            return malformed("manifest: scopes must be host names");
        }
        self.root_zone()?;
        let p = &self.params;
        if p.expiry_bucket == 0
            || !p.retention.is_multiple_of(p.expiry_bucket)
            || p.checkpoint_interval == 0
            || p.max_block_txs == 0
            || p.size_classes.is_empty()
            || p.size_classes.iter().any(|c| !(1024..=1 << 20).contains(c))
        {
            return malformed("manifest: parameters");
        }
        Ok(())
    }

    /// The evaluator set for reading objects of generation `g` at time `now`.
    pub fn readable_set(&self, g: u64, now: u64) -> Option<&EvaluatorSet> {
        if self.evaluators.generation == g {
            return Some(&self.evaluators);
        }
        self.previous_generation
            .as_ref()
            .filter(|p| p.evaluators.generation == g && now < p.readable_until)
            .map(|p| &p.evaluators)
    }

    pub fn issuer(&self, id: &Hash) -> Option<&IssuerEntry> {
        self.issuers.iter().find(|i| i.key() == *id)
    }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedManifest {
    pub manifest: Manifest,
    /// `(index into the predecessor's governance_keys, signature)`.
    pub signatures: Vec<(u64, [u8; 64])>,
}
}

fn manifest_signing_bytes(m: &Manifest) -> Vec<u8> {
    labelled!("ORNS/manifest-signature/v1", &m.digest())
}

/// Counts valid signatures over `msg` by distinct members of `keys`.
pub(crate) fn count_signatures(keys: &[[u8; 32]], sigs: &[(u64, [u8; 64])], msg: &[u8]) -> Result<usize> {
    // Strictly increasing indices make the encoding canonical and distinct.
    if !sigs.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err(Error::InvalidProof("signature list not strictly ordered".into()));
    }
    for (i, s) in sigs {
        let k = usize::try_from(*i).ok().and_then(|i| keys.get(i));
        verify_sig(k.ok_or(Error::InvalidProof("unknown signer".into()))?, msg, s)?;
    }
    Ok(sigs.len())
}

impl SignedManifest {
    pub fn sign(manifest: Manifest, keys: &[(u64, &SigningKey)]) -> Self {
        let msg = manifest_signing_bytes(&manifest);
        let mut signatures: Vec<_> = keys.iter().map(|(i, k)| (*i, k.sign(&msg).to_bytes())).collect();
        signatures.sort_by_key(|s| s.0);
        SignedManifest { manifest, signatures }
    }

    /// Checks that this manifest legitimately follows `prev`.
    pub fn verify_successor(&self, prev: &Manifest) -> Result<()> {
        let m = &self.manifest;
        m.validate()?;
        if m.network_id != prev.network_id
            || m.sequence != prev.sequence + 1
            || m.previous_manifest != prev.digest()
        {
            return Err(Error::Conflict("manifest does not follow the current one".into()));
        }
        if !m.top_level.is_empty() {
            return malformed("manifest: top-level domains belong in the genesis or the root zone");
        }
        if m.params.max_grant_lifetime > prev.params.max_grant_lifetime {
            return malformed("manifest: the maximum grant lifetime may not increase");
        }
        let (old, new) = (&prev.evaluators, &m.evaluators);
        let refreshed = new.generation == old.generation
            && new.public_key == old.public_key
            && (new.sharing_epoch > old.sharing_epoch || new == old);
        if !refreshed && new.generation <= old.generation {
            return malformed("manifest: evaluator key changed without a new generation");
        }
        let n = count_signatures(&prev.governance_keys, &self.signatures, &manifest_signing_bytes(m))?;
        if (n as u64) < prev.governance_threshold {
            return Err(Error::InvalidProof("not enough governance signatures".into()));
        }
        Ok(())
    }
}

cbor_struct! {
/// All checkpoint fields except the quorum certificate (eq. 20).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointBody {
    pub version: u64,
    pub network_id: String,
    pub height: u64,
    pub parent_checkpoint_hash: [u8; 32],
    pub commit_time: u64,
    /// The configuration in force *at* this height; its validators sign it.
    pub configuration_id: [u8; 32],
    pub generation: u64,
    pub record_root: [u8; 32],
    pub spent_root: [u8; 32],
    pub revocation_root: [u8; 32],
    pub issuer_root: [u8; 32],
    /// The root zone: every top-level domain, its key and servers.
    pub root_zone: [u8; 32],
    pub root_serial: u64,
    pub log_root: [u8; 32],
    pub delta_hash: [u8; 32],
}
}

impl CheckpointBody {
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORNS/checkpoint/v1", self)
    }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCertificate { pub round: u64, pub signatures: Vec<(u64, [u8; 64])> }
}

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint { pub body: CheckpointBody, pub quorum_certificate: QuorumCertificate }
}

/// Message signed in the prevote (`phase = 1`) and precommit (`phase = 2`)
/// steps. A quorum of precommits for a block is its finality certificate.
pub fn vote_bytes(network_id: &str, phase: u64, height: u64, round: u64, block: Option<&Hash>) -> Vec<u8> {
    labelled!("ORNS/vote/v1", &network_id.to_owned(), &phase, &height, &round, &block.copied())
}
pub const PREVOTE: u64 = 1;
pub const PRECOMMIT: u64 = 2;

impl Checkpoint {
    pub fn height(&self) -> u64 {
        self.body.height
    }

    /// Verifies finality under `manifest`. Height 0 is the genesis state: it
    /// carries no certificate and must equal the locally computed one.
    pub fn verify(&self, manifest: &Manifest) -> Result<()> {
        let b = &self.body;
        if b.version != VERSION || b.network_id != manifest.network_id {
            return Err(Error::InvalidProof("checkpoint: version or network".into()));
        }
        if b.configuration_id != manifest.digest() {
            return Err(Error::InvalidProof("checkpoint: configuration".into()));
        }
        if b.height == 0 {
            return if *b == genesis_checkpoint(manifest).body && self.quorum_certificate.signatures.is_empty()
            {
                Ok(())
            } else {
                Err(Error::InvalidProof("checkpoint: not the genesis state".into()))
            };
        }
        let qc = &self.quorum_certificate;
        let msg = vote_bytes(&b.network_id, PRECOMMIT, b.height, qc.round, Some(&b.digest()));
        if count_signatures(&manifest.validators, &qc.signatures, &msg)? < manifest.quorum() {
            return Err(Error::InvalidProof("checkpoint: no quorum".into()));
        }
        Ok(())
    }
}

/// The deterministic height-0 checkpoint of a network.
pub fn genesis_checkpoint(m: &Manifest) -> Checkpoint {
    use crate::smt::{RECORDS, REVOKED, SPENT};
    Checkpoint {
        body: CheckpointBody {
            version: VERSION,
            network_id: m.network_id.clone(),
            height: 0,
            parent_checkpoint_hash: ZERO,
            commit_time: 0,
            configuration_id: m.digest(),
            generation: m.evaluators.generation,
            record_root: Smt::<()>::new(&RECORDS).root(),
            spent_root: Smt::<()>::new(&SPENT).root(),
            revocation_root: Smt::<()>::new(&REVOKED).root(),
            issuer_root: m.issuer_map().root(),
            root_zone: m.root_zone().map(|z| z.root()).unwrap_or(ZERO),
            root_serial: 0,
            log_root: crate::log::empty_root(),
            delta_hash: ZERO,
        },
        quorum_certificate: QuorumCertificate { round: 0, signatures: vec![] },
    }
}

/// A state transition ordered by consensus.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Tx {
    Put { envelope: Envelope, proof: Bytes },
    Revoke { event: RevokeEvent, proof: Bytes },
    Governance(SignedManifest),
    Root(SignedRootChange),
}

impl crate::cbor::Cbor for Tx {
    fn enc(&self, w: &mut crate::cbor::Writer) {
        match self {
            Tx::Put { envelope, proof } => {
                w.array(3);
                w.uint(0);
                envelope.enc(w);
                proof.enc(w);
            }
            Tx::Revoke { event, proof } => {
                w.array(3);
                w.uint(1);
                event.enc(w);
                proof.enc(w);
            }
            Tx::Governance(m) => {
                w.array(2);
                w.uint(2);
                m.enc(w);
            }
            Tx::Root(c) => {
                w.array(2);
                w.uint(3);
                c.enc(w);
            }
        }
    }
    fn dec(r: &mut crate::cbor::Reader) -> Result<Self> {
        let n = r.array()?;
        let t = match (r.uint()?, n) {
            (0, 3) => Tx::Put { envelope: Envelope::dec(r)?, proof: Bytes::dec(r)? },
            (1, 3) => Tx::Revoke { event: RevokeEvent::dec(r)?, proof: Bytes::dec(r)? },
            (2, 2) => Tx::Governance(SignedManifest::dec(r)?),
            (3, 2) => Tx::Root(SignedRootChange::dec(r)?),
            _ => return malformed("unknown transaction"),
        };
        r.end();
        Ok(t)
    }
}

impl Tx {
    pub fn id(&self) -> Hash {
        hash_labelled!("ORNS/tx/v1", self)
    }
}

cbor_struct! {
/// The ordered transactions committed at one height.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Delta { pub height: u64, pub txs: Vec<Tx> }
}

impl Delta {
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORNS/delta/v1", self)
    }
}
