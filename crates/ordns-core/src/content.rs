//! What publishers write under a name. It never leaves the ciphertext, so
//! nothing that is proved depends on it.

use crate::cbor::{Bytes, Cbor, Reader, Writer};
use crate::error::{malformed, Error, Result};
use crate::name::Name;
use crate::types::Grant;

pub use crate::rdata::{RData, RrType};

/// `RRset = type, ttl_seconds, values` (eq. 13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RRset {
    pub rtype: RrType,
    pub ttl: u64,
    pub values: Vec<RData>,
}
impl Cbor for RRset {
    fn enc(&self, w: &mut Writer) {
        w.array(3);
        self.rtype.enc(w);
        w.uint(self.ttl);
        w.array(self.values.len());
        self.values.iter().for_each(|v| w.bytes(v.wire()));
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.array_of(3)?;
        let (rtype, ttl) = (RrType::dec(r)?, r.uint()?);
        let values =
            Vec::<Bytes>::dec(r)?.into_iter().map(|b| RData::new(rtype, b.0)).collect::<Result<_>>()?;
        r.end();
        Ok(RRset { rtype, ttl, values })
    }
}

/// The sets of one name: ordered by type, without repetition, and with the
/// types that must stand alone standing alone.
pub fn validate_rrsets(sets: &[RRset]) -> Result<()> {
    if !sets.windows(2).all(|w| w[0].rtype < w[1].rtype) {
        return malformed("rrsets not strictly ordered by type");
    }
    for s in sets {
        if s.values.is_empty() || s.ttl > i32::MAX as u64 {
            return malformed("empty rrset or ttl out of range");
        }
        let mut sorted: Vec<&RData> = s.values.iter().collect();
        sorted.sort();
        if sorted.iter().any(|v| v.rtype() != s.rtype) || sorted.windows(2).any(|w| w[0] == w[1]) {
            return malformed("mistyped or duplicate value");
        }
        // DNSSEC data may accompany an alias (RFC 4034 and 4035).
        let single = matches!(s.rtype, RrType::CNAME | RrType::DNAME | RrType::SOA | RrType::ALIAS);
        if single && s.values.len() != 1 {
            return malformed(format!("only one {} per name", s.rtype));
        }
        let beside = |t: RrType| matches!(t, RrType::CNAME | RrType::RRSIG | RrType::NSEC | RrType::KEY);
        if s.rtype == RrType::CNAME && !sets.iter().all(|x| beside(x.rtype)) {
            return malformed("CNAME must stand alone");
        }
        // An ALIAS goes with anything but what it stands in for.
        if s.rtype == RrType::ALIAS && sets.iter().any(|x| x.rtype.is_address()) {
            return malformed("ALIAS takes the place of A and AAAA, and cannot accompany them");
        }
    }
    Ok(())
}

cbor_struct! {
/// The private object content (eq. 12). It never leaves the ciphertext.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub network_id: String,
    pub generation: u64,
    pub canonical_name: Name,
    pub serial: u64,
    pub previous_hash: [u8; 32],
    pub expires_at: u64,
    pub tombstone: bool,
    pub rrsets: Vec<RRset>,
    pub credential: Grant,
    pub grant_signature: [u8; 64],
    /// Always empty in v0.1.
    pub delegation_chain: Vec<Bytes>,
    pub content_signature: [u8; 64],
}
}

impl Record {
    pub fn signing_bytes(&self) -> Vec<u8> {
        labelled!(
            "ORNS/record/v1",
            &self.network_id,
            &self.generation,
            &self.canonical_name,
            &self.serial,
            &self.previous_hash,
            &self.expires_at,
            &self.tombstone,
            &self.rrsets,
            &self.credential,
            &self.grant_signature,
            &self.delegation_chain,
        )
    }

    /// Structural rules that hold regardless of keys and time.
    pub fn validate(&self) -> Result<()> {
        let bad = |s: &str| Err(Error::CorruptRecord(s.into()));
        if self.tombstone != self.rrsets.is_empty() {
            return bad("tombstones, and only tombstones, carry no rrsets");
        }
        if !self.delegation_chain.is_empty() {
            return bad("delegation is not part of the v0.1 profile");
        }
        validate_rrsets(&self.rrsets).or_else(|e| bad(&e.detail()))?;
        Ok(())
    }
}
