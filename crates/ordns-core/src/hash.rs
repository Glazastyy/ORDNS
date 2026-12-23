use sha2::{Digest, Sha256};

pub type Hash = [u8; 32];
pub const ZERO: Hash = [0u8; 32];

pub fn sha256(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Hash {
    use hmac::Mac;
    let mut m = <hmac::Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key length");
    m.update(msg);
    m.finalize().into_bytes().into()
}

/// `H(CBOR([label, ...]))`.
#[macro_export]
macro_rules! hash_labelled {
    ($($t:tt)*) => { $crate::hash::sha256(&$crate::labelled!($($t)*)) };
}
