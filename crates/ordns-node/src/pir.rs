//! Two-server information-theoretic PIR, the `ORNS-Private` baseline
//! (section 9.2; Chor, Goldreich, Kushilevitz and Sudan).
//!
//! Each server sees a uniformly random selection vector, so neither learns
//! which row is read unless they collude. Cost is linear, by design.

use ordns_core::cbor::Cbor;
use ordns_core::hash::Hash;
use ordns_core::types::Envelope;
use ordns_core::{Error, Result};
use rand_core::{OsRng, RngCore};

/// Rows are `length || envelope || zeros`, all of the same size.
pub fn row_size<'a>(envs: impl Iterator<Item = &'a Envelope>) -> usize {
    (envs.map(|e| e.to_cbor().len()).max().unwrap_or(0) + 4).next_multiple_of(1024)
}

fn xor_into(acc: &mut [u8], b: &[u8]) {
    acc.iter_mut().zip(b).for_each(|(a, b)| *a ^= b);
}

/// Server: XOR of the rows selected by the bit vector.
pub fn answer<'a>(
    envs: impl Iterator<Item = &'a Envelope>,
    n: usize,
    row: usize,
    sel: &[u8],
) -> Result<Vec<u8>> {
    if sel.len() != n.div_ceil(8) {
        return Err(Error::Malformed("pir: selection length".into()));
    }
    let mut acc = vec![0u8; row];
    for (i, e) in envs.enumerate() {
        // Do the same work for unselected rows: timing must not leak weight.
        let mask = 0u8.wrapping_sub(sel[i / 8] >> (i % 8) & 1);
        let b = e.to_cbor();
        let masked: Vec<u8> = (b.len() as u32).to_be_bytes().iter().chain(&b).map(|x| x & mask).collect();
        xor_into(&mut acc, &masked);
    }
    Ok(acc)
}

/// Client: selection vectors `a` and `a XOR e_j`.
pub fn query(n: usize, j: usize) -> (Vec<u8>, Vec<u8>) {
    let mut a = vec![0u8; n.div_ceil(8)];
    OsRng.fill_bytes(&mut a);
    let mut b = a.clone();
    b[j / 8] ^= 1 << (j % 8);
    (a, b)
}

/// Client: recovers row `j` and authenticates it against its known digest.
pub fn recover(mut x: Vec<u8>, y: &[u8], row: usize, digest: &Hash) -> Result<Envelope> {
    let corrupt = || Error::InvalidProof("pir: servers returned an inconsistent row".into());
    if x.len() != row || y.len() != row || row < 4 {
        return Err(corrupt());
    }
    xor_into(&mut x, y);
    let n = u32::from_be_bytes(x[..4].try_into().unwrap()) as usize;
    let e = Envelope::from_cbor(x.get(4..4 + n).ok_or_else(corrupt)?).map_err(|_| corrupt())?;
    if e.digest() != *digest {
        return Err(corrupt());
    }
    Ok(e)
}
