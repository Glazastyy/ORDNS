//! Encryption of secrets at rest: passphrase-sealed JSON files and the
//! client's local cache.

use aes_gcm_siv::aead::{Aead, KeyInit, Payload};
use aes_gcm_siv::{Aes256GcmSiv, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use argon2::Argon2;
use ordns_core::publish::random32;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Environment variable with the passphrase protecting secret files.
pub const PASSPHRASE: &str = "ORDNS_PASSPHRASE";

pub fn passphrase() -> Option<Zeroizing<String>> {
    std::env::var(PASSPHRASE).ok().filter(|p| !p.is_empty()).map(Zeroizing::new)
}

/// `nonce || ciphertext`, bound to `purpose`.
pub fn seal(key: &[u8; 32], purpose: &[u8], plain: &[u8]) -> Vec<u8> {
    let nonce: [u8; 12] = random32()[..12].try_into().expect("12 octets");
    let c = Aes256GcmSiv::new(key.into());
    let ct = c.encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: purpose });
    [&nonce[..], &ct.expect("far below the length limit")].concat()
}

pub fn open(key: &[u8; 32], purpose: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 12 {
        bail!("sealed data is truncated");
    }
    let (nonce, ct) = sealed.split_at(12);
    let c = Aes256GcmSiv::new(key.into());
    let p = c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad: purpose });
    p.map(Zeroizing::new).map_err(|_| anyhow!("wrong key or damaged data"))
}

/// A sealed JSON document.
#[derive(Serialize, Deserialize)]
struct Sealed {
    ordns_sealed: u32,
    /// Argon2id with the library's defaults (19 MiB, 2 passes).
    salt: String,
    data: String,
}

const AAD: &[u8] = b"ORDNS/sealed-file/v1";

fn derive(pass: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut k = Zeroizing::new([0u8; 32]);
    let r = Argon2::default().hash_password_into(pass.as_bytes(), salt, &mut *k);
    r.map_err(|e| anyhow!("key derivation: {e}"))?;
    Ok(k)
}

pub fn seal_json(pass: &str, json: &[u8]) -> Result<Vec<u8>> {
    let salt = random32();
    let data = hex::encode(seal(&*derive(pass, &salt)?, AAD, json));
    Ok(serde_json::to_vec_pretty(&Sealed { ordns_sealed: 1, salt: hex::encode(salt), data })?)
}

/// Decrypts a sealed document; passes any other through unchanged.
pub fn open_json(pass: Option<&str>, bytes: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
    let Ok(s) = serde_json::from_slice::<Sealed>(&bytes) else { return Ok(Zeroizing::new(bytes)) };
    if s.ordns_sealed != 1 {
        bail!("sealed with an unknown format version");
    }
    let pass = pass.with_context(|| format!("the file is encrypted; set {PASSPHRASE}"))?;
    open(&*derive(pass, &hex::decode(&s.salt)?)?, AAD, &hex::decode(&s.data)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_files() {
        let doc = br#"{"zone_key":"00ff"}"#;
        let s = seal_json("correct horse", doc).unwrap();
        assert!(!s.windows(8).any(|w| w == b"zone_key"));
        assert_eq!(&open_json(Some("correct horse"), s.clone()).unwrap()[..], doc);
        assert!(open_json(Some("wrong"), s.clone()).is_err());
        assert!(open_json(None, s.clone()).is_err());
        assert_eq!(&open_json(None, doc.to_vec()).unwrap()[..], doc);
        let mut x = seal(&[1; 32], b"a", b"plain");
        assert!(open(&[1; 32], b"b", &x).is_err());
        x[14] ^= 1;
        assert!(open(&[1; 32], b"a", &x).is_err());
    }
}
