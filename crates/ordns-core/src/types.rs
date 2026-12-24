//! Protocol structures and key derivations.

use crate::cbor::Bytes;
use crate::error::{Error, Result};
use crate::hash::{hmac_sha256, sha256, Hash, ZERO};
use crate::name::Name;
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;

pub const VERSION: u64 = 1;
/// ristretto255-SHA512 / SHA-256 / HKDF-SHA256 / Ed25519 / AES-256-GCM-SIV.
pub const SUITE_ID: u64 = 1;
pub const DAY: u64 = 86_400;

/// Verifies an Ed25519 signature, rejecting malleable and small-order inputs.
pub fn verify_sig(pk: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<()> {
    VerifyingKey::from_bytes(pk)
        .and_then(|k| k.verify_strict(msg, &Signature::from_bytes(sig)))
        .map_err(|_| Error::InvalidProof("signature".into()))
}

cbor_struct! {
/// Zone credential issued by a registration authority (eq. 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub version: u64,
    pub network_id: String,
    pub issuer_id: [u8; 32],
    pub zone_apex: Name,
    pub zone_public_key: [u8; 32],
    pub quota_commitment: [u8; 32],
    pub revocation_salt: [u8; 32],
    pub revocation_id: [u8; 32],
    pub not_before: u64,
    pub not_after: u64,
    pub operation_quota: u64,
    /// Profile v0.1 admits only direct signatures by the holder: always 0.
    pub delegation_policy: u64,
}
}

impl Grant {
    pub fn signing_bytes(&self) -> Vec<u8> {
        labelled!("ORNS/grant/v1", self)
    }
    /// Internal consistency plus the issuer's signature.
    pub fn verify(&self, network_id: &str, issuer_pk: &[u8; 32], sig: &[u8; 64]) -> Result<()> {
        if self.version != VERSION || self.network_id != network_id || self.delegation_policy != 0 {
            return Err(Error::InvalidProof("grant: version, network or delegation policy".into()));
        }
        if self.zone_apex.is_root() {
            return Err(Error::InvalidProof("grant: root apex".into()));
        }
        if self.issuer_id != issuer_id(issuer_pk) {
            return Err(Error::InvalidProof("grant: issuer mismatch".into()));
        }
        if self.revocation_id != revocation_id(issuer_pk, &self.revocation_salt) {
            return Err(Error::InvalidProof("grant: revocation id not bound to issuer".into()));
        }
        verify_sig(issuer_pk, &self.signing_bytes(), sig)
    }
    pub fn valid_at(&self, t: u64) -> bool {
        self.not_before <= t && t < self.not_after
    }
}

pub fn quota_commitment(s: &[u8; 32]) -> Hash {
    hash_labelled!("ORNS/quota-secret", s)
}
pub fn revocation_id(issuer_pk: &[u8; 32], salt: &[u8; 32]) -> Hash {
    hash_labelled!("ORNS/revoke-id/v1", issuer_pk, salt)
}
pub fn issuer_id(issuer_pk: &[u8; 32]) -> Hash {
    hash_labelled!("ORNS/issuer-id/v1", issuer_pk)
}
/// One-time quota marker (eq. 16).
pub fn nullifier(s: &[u8; 32], network_id: &str, epoch: u64, j: u64) -> Hash {
    hmac_sha256(s, &labelled!("ORNS/nullifier/v1", &network_id.to_owned(), &epoch, &j))
}
/// tVOPRF input (eq. 1).
pub fn prf_input(network_id: &str, generation: u64, name: &Name) -> Vec<u8> {
    labelled!("ORNS/name/v1", &network_id.to_owned(), &generation, name)
}

/// Storage index and read key of one exact name (eqs. 10 and 11).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct Material {
    pub index: Hash,
    pub read_key: [u8; 32],
}

fn expand(hk: &Hkdf<Sha256>, info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    hk.expand(info, &mut out).expect("32 octets is a valid HKDF length");
    out
}

pub fn derive_material(y: &[u8; 64], network_id: &str, generation: u64) -> Material {
    let salt = hash_labelled!("ORNS/hkdf-salt/v1", &network_id.to_owned(), &generation, &SUITE_ID);
    expand_material(&salt, y)
}

pub(crate) fn expand_material(salt: &Hash, y: &[u8; 64]) -> Material {
    let hk = Hkdf::<Sha256>::new(Some(salt), y);
    Material { index: expand(&hk, b"ORNS/index/v1"), read_key: expand(&hk, b"ORNS/read/v1") }
}

/// Per-version AEAD key `k_v` (eq. 15).
pub fn version_key(m: &Material, serial: u64, previous_hash: &Hash) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(&m.read_key).expect("32-octet PRK");
    expand(&hk, &labelled!("ORNS/value/v1", &m.index, &serial, previous_hash))
}

cbor_struct! {
/// An admitted registration authority: a leaf of the issuer map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerEntry {
    pub public_key: [u8; 32],
    /// Names the authority may certify: this one and everything below it.
    pub scope: Name,
    pub policy_version: u64,
    pub not_before: u64,
    pub not_after: u64,
    /// Keys of removed authorities whose grants this one may revoke.
    pub succeeds: Vec<[u8; 32]>,
}
}

impl IssuerEntry {
    pub fn key(&self) -> Hash {
        issuer_id(&self.public_key)
    }
    pub fn valid_at(&self, t: u64) -> bool {
        self.not_before <= t && t < self.not_after
    }
}

cbor_struct! {
/// The envelope without `ciphertext` (replaced by its hash) and `proof`:
/// what the publisher signs and the NIZK binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub version: u64,
    pub suite_id: u64,
    pub network_id: String,
    pub generation: u64,
    pub index: [u8; 32],
    pub serial: u64,
    pub previous_hash: [u8; 32],
    pub expires_bucket: u64,
    pub nonce: [u8; 12],
    pub ciphertext_hash: [u8; 32],
    pub quota_epoch: u64,
    pub nullifier: [u8; 32],
    pub anchor_height: u64,
}
}

impl Header {
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORNS/envelope-header/v1", self)
    }
    /// Message signed by the zone key to authorize this exact mutation.
    pub fn authorization_bytes(&self) -> Vec<u8> {
        labelled!("ORNS/put-authorization/v1", &self.digest())
    }
}

cbor_struct! {
/// The public, opaque, replicated object (eq. 14). It commits to its proof
/// instead of carrying it: only validation needs the proof itself, which
/// travels in [`crate::manifest::Tx::Put`] and stays in the replicated log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub version: u64,
    pub suite_id: u64,
    pub network_id: String,
    pub generation: u64,
    pub index: [u8; 32],
    pub serial: u64,
    pub previous_hash: [u8; 32],
    pub expires_bucket: u64,
    pub nonce: [u8; 12],
    pub ciphertext: Bytes,
    pub quota_epoch: u64,
    pub nullifier: [u8; 32],
    pub anchor_height: u64,
    pub proof_hash: [u8; 32],
}
}

impl Envelope {
    pub fn digest(&self) -> Hash {
        hash_labelled!("ORDNS/envelope/v2", self)
    }
    pub fn header(&self) -> Header {
        Header {
            version: self.version,
            suite_id: self.suite_id,
            network_id: self.network_id.clone(),
            generation: self.generation,
            index: self.index,
            serial: self.serial,
            previous_hash: self.previous_hash,
            expires_bucket: self.expires_bucket,
            nonce: self.nonce,
            ciphertext_hash: sha256(&self.ciphertext.0),
            quota_epoch: self.quota_epoch,
            nullifier: self.nullifier,
            anchor_height: self.anchor_height,
        }
    }
    /// AEAD associated data. The anchor is excluded so that it can be
    /// refreshed without re-encrypting; the NIZK binds it instead.
    pub fn aad(&self) -> Vec<u8> {
        labelled!(
            "ORNS/aad/v1",
            &self.version,
            &self.suite_id,
            &self.network_id,
            &self.generation,
            &self.index,
            &self.serial,
            &self.previous_hash,
            &self.expires_bucket,
            &self.quota_epoch,
            &self.nullifier,
        )
    }
}

#[cfg(feature = "host")]
pub use crate::content::*;

cbor_struct! {
/// Opaque revocation of one credential (section 10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevokeEvent {
    pub network_id: String,
    pub revocation_id: [u8; 32],
    pub effective_time: u64,
}
}

impl RevokeEvent {
    pub fn signing_bytes(&self) -> Vec<u8> {
        labelled!("ORNS/revoke/v1", self)
    }
}

/// `serial = 1` and an all-zero `previous_hash` mark a creation.
pub fn is_creation(serial: u64, previous_hash: &Hash) -> bool {
    serial == 1 && *previous_hash == ZERO
}
