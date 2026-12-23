//! Sealing and opening of objects (section 6).

use crate::cbor::{Bytes, Cbor};
use crate::error::{malformed, Error, Result};
use crate::hash::Hash;
use crate::types::*;
use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use ed25519_dalek::{Signer, SigningKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

pub const TAG_LEN: usize = 16;

/// Length prefix plus zero padding up to the smallest fitting class.
fn pad(plain: &[u8], classes: &[u64], min_class: u64) -> Result<Zeroizing<Vec<u8>>> {
    let need = plain.len() as u64 + 4;
    let class = classes
        .iter()
        .copied()
        .filter(|c| *c >= need.max(min_class))
        .min()
        .ok_or(Error::Malformed("record exceeds the largest size class".into()))?;
    let mut v = Zeroizing::new(Vec::with_capacity(class as usize));
    v.extend_from_slice(&(plain.len() as u32).to_be_bytes());
    v.extend_from_slice(plain);
    v.resize(class as usize, 0);
    Ok(v)
}

fn unpad(b: &[u8]) -> Result<&[u8]> {
    let bad = || Error::CorruptRecord("padding".into());
    let n = u32::from_be_bytes(b.get(..4).ok_or_else(bad)?.try_into().unwrap()) as usize;
    let rest = &b[4..];
    if n > rest.len() || rest[n..].iter().any(|x| *x != 0) {
        return Err(bad());
    }
    Ok(&rest[..n])
}

impl Record {
    pub fn sign(&mut self, zone_key: &SigningKey) {
        self.content_signature = zone_key.sign(&self.signing_bytes()).to_bytes();
    }
}

/// Encrypts `record` into an envelope that still lacks its proof.
/// `quota_epoch`, `nullifier` and `anchor_height` are the publisher's choice.
#[allow(clippy::too_many_arguments)]
pub fn seal(
    record: &Record,
    material: &Material,
    expires_bucket: u64,
    quota_epoch: u64,
    nullifier: Hash,
    anchor_height: u64,
    classes: &[u64],
    min_class: u64,
) -> Result<Envelope> {
    record.validate()?;
    if record.expires_at > expires_bucket {
        return malformed("record outlives its envelope");
    }
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    let mut env = Envelope {
        version: VERSION,
        suite_id: SUITE_ID,
        network_id: record.network_id.clone(),
        generation: record.generation,
        index: material.index,
        serial: record.serial,
        previous_hash: record.previous_hash,
        expires_bucket,
        nonce,
        ciphertext: Bytes::default(),
        quota_epoch,
        nullifier,
        anchor_height,
        proof_hash: crate::hash::ZERO,
    };
    let plain = pad(&Zeroizing::new(record.to_cbor()), classes, min_class)?;
    let key = Zeroizing::new(version_key(material, record.serial, &record.previous_hash));
    env.ciphertext.0 = Aes256GcmSiv::new((&*key).into())
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: &plain, aad: &env.aad() })
        .map_err(|_| Error::Malformed("encryption failed".into()))?;
    Ok(env)
}

/// Decrypts an envelope and checks everything that can be checked without the
/// manifest: AEAD tag, padding, structure and agreement with public fields.
pub fn open(env: &Envelope, material: &Material) -> Result<Record> {
    let corrupt = |s: &str| Error::CorruptRecord(s.into());
    if env.index != material.index {
        return Err(corrupt("index mismatch"));
    }
    let key = Zeroizing::new(version_key(material, env.serial, &env.previous_hash));
    let plain = Zeroizing::new(
        Aes256GcmSiv::new((&*key).into())
            .decrypt(Nonce::from_slice(&env.nonce), Payload { msg: &env.ciphertext.0, aad: &env.aad() })
            .map_err(|_| corrupt("authentication tag"))?,
    );
    let r = Record::from_cbor(unpad(&plain)?).map_err(|e| corrupt(&e.to_string()))?;
    r.validate()?;
    if r.network_id != env.network_id
        || r.generation != env.generation
        || r.serial != env.serial
        || r.previous_hash != env.previous_hash
        || r.expires_at > env.expires_bucket
    {
        return Err(corrupt("record disagrees with its envelope"));
    }
    Ok(r)
}
