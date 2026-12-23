//! Canonical names in DNS wire format (section 3.2).

use crate::cbor::{Cbor, Reader, Writer};
use crate::error::{malformed, Result};

/// A canonical host name, held in uncompressed wire format:
/// length-prefixed lower-case LDH labels followed by a zero octet.
/// The only way to obtain one is through validation.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Vec<u8>);

impl Name {
    /// The root (empty) name. Valid only as an issuer scope.
    pub fn root() -> Self {
        Name(vec![0])
    }

    pub fn is_root(&self) -> bool {
        self.0.len() == 1
    }

    pub fn wire(&self) -> &[u8] {
        &self.0
    }

    pub fn from_wire(w: &[u8]) -> Result<Self> {
        if w.is_empty() || w.len() > 255 {
            return malformed("name: length");
        }
        let mut i = 0;
        loop {
            let n = w[i] as usize;
            i += 1;
            if n == 0 {
                break;
            }
            // `>=`: at least the terminating zero octet must follow the label.
            if n > 63 || i + n >= w.len() {
                return malformed("name: bad label length");
            }
            let l = &w[i..i + n];
            if l[0] == b'-' || l[n - 1] == b'-' {
                return malformed("name: label starts or ends with a hyphen");
            }
            if !l.iter().all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-')) {
                return malformed("name: only canonical host names are supported");
            }
            i += n;
        }
        if i != w.len() {
            return malformed("name: trailing octets");
        }
        Ok(Name(w.to_vec()))
    }

    /// `canon(n)`: IDNA2008-style mapping, lower-casing, trailing dot removal.
    #[cfg(feature = "host")]
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.strip_suffix('.').unwrap_or(s);
        if s.is_empty() {
            return malformed("name: empty");
        }
        // Non-transitional UTS #46 processing with STD3 rules; deviation
        // characters are preserved, as IDNA2008 requires.
        let ascii =
            idna::domain_to_ascii_strict(s).or_else(|_| malformed("name: not a valid IDNA2008 host name"))?;
        let mut w = Vec::with_capacity(ascii.len() + 2);
        for l in ascii.split('.') {
            if l.is_empty() || l.len() > 63 {
                return malformed("name: bad label length");
            }
            w.push(l.len() as u8);
            w.extend_from_slice(l.as_bytes());
        }
        w.push(0);
        Self::from_wire(&w)
    }

    /// True if `self` equals `apex` or is below it, comparing whole labels.
    pub fn is_within(&self, apex: &Name) -> bool {
        let mut i = 0;
        loop {
            if self.0.len() - i == apex.0.len() {
                return self.0[i..] == apex.0[..];
            }
            if self.0.len() - i < apex.0.len() || self.0[i] == 0 {
                return false;
            }
            i += 1 + self.0[i] as usize;
        }
    }
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        let mut i = 0;
        while self.0[i] != 0 {
            let n = self.0[i] as usize;
            if i > 0 {
                f.write_str(".")?;
            }
            f.write_str(core::str::from_utf8(&self.0[i + 1..i + 1 + n]).expect("ascii"))?;
            i += 1 + n;
        }
        Ok(())
    }
}
impl core::fmt::Debug for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self}")
    }
}
impl Cbor for Name {
    fn enc(&self, w: &mut Writer) {
        w.bytes(&self.0)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        Name::from_wire(r.bytes()?)
    }
}
