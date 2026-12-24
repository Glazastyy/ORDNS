//! Canonical names in DNS wire format (section 3.2).

use crate::cbor::{Cbor, Reader, Writer};
use crate::error::{malformed, Result};

/// A canonical domain name, held in uncompressed wire format: labels with
/// their length in front and ASCII letters in lower case, then a zero octet.
/// Labels may hold any octets, as in the DNS; [`Name::is_host`] tells names of
/// hosts apart. The only way to obtain one is through validation.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name(Vec<u8>);

impl Name {
    /// The root (empty) name.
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
            if w[i..i + n].iter().any(u8::is_ascii_uppercase) {
                return malformed("name: not in lower case");
            }
            i += n;
        }
        if i != w.len() {
            return malformed("name: trailing octets");
        }
        Ok(Name(w.to_vec()))
    }

    /// Whether all labels are made of letters, digits and inner hyphens.
    pub fn is_host(&self) -> bool {
        let ldh = |c: &u8| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'-');
        self.labels().all(|l| l.iter().all(ldh) && l[0] != b'-' && l[l.len() - 1] != b'-')
    }

    /// Labels from left to right, without the empty one of the root.
    pub fn labels(&self) -> impl Iterator<Item = &[u8]> {
        let mut i = 0;
        core::iter::from_fn(move || {
            let n = self.0[i] as usize;
            let l = &self.0[i + 1..i + 1 + n];
            i += n + 1;
            (n > 0).then_some(l)
        })
    }

    /// The name without its first label.
    pub fn parent(&self) -> Option<Name> {
        (!self.is_root()).then(|| Name(self.0[1 + self.0[0] as usize..].to_vec()))
    }

    /// The name one level below, with this first label.
    pub fn child(&self, label: &[u8]) -> Result<Name> {
        if label.is_empty() || label.len() > 63 {
            return malformed("name: bad label length");
        }
        let l = label.to_ascii_lowercase();
        Self::from_wire(&[&[l.len() as u8][..], &l, &self.0].concat())
    }

    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with(b"\x01*")
    }

    /// This name with its end `from` replaced by `to` (RFC 6672).
    pub fn rebase(&self, from: &Name, to: &Name) -> Result<Name> {
        if !self.is_within(from) {
            return malformed("name: not below the one to replace");
        }
        Self::from_wire(&[&self.0[..self.0.len() - from.0.len()], &to.0].concat())
    }

    /// `canon(n)`: escapes of master files (RFC 1035, 5.1), IDNA2008-style
    /// mapping of labels beyond ASCII, lower-casing, trailing dot removal.
    #[cfg(feature = "host")]
    pub fn parse(s: &str) -> Result<Self> {
        if s == "." {
            return Ok(Self::root());
        }
        if s.is_empty() {
            return malformed("name: empty");
        }
        let mapped;
        let mut s = s;
        if !s.is_ascii() {
            // Non-transitional UTS #46 processing with STD3 rules; deviation
            // characters are preserved, as IDNA2008 requires. Service labels
            // and wildcards are not subject to it.
            let map = |l: &str| match l.is_ascii() {
                true => Ok(l.to_owned()),
                false => idna::domain_to_ascii_strict(l),
            };
            let all: core::result::Result<Vec<_>, _> = s.split(['.', '\u{3002}']).map(map).collect();
            mapped = all.or_else(|_| malformed("name: not a valid IDNA2008 name"))?.join(".");
            s = &mapped;
        }
        let (mut w, mut l) = (vec![], vec![]);
        let mut rest = s.as_bytes();
        let mut ended = false;
        while let Some((c, r)) = rest.split_first() {
            rest = r;
            ended = *c == b'.';
            match c {
                b'.' => {
                    if l.is_empty() || l.len() > 63 {
                        return malformed("name: bad label length");
                    }
                    w.push(l.len() as u8);
                    w.append(&mut l);
                }
                b'\\' => l.push(unescape(&mut rest)?),
                b' ' | b'\t' => return malformed("name: unescaped space"),
                c => l.push(*c),
            }
        }
        if !ended {
            if l.is_empty() || l.len() > 63 {
                return malformed("name: bad label length");
            }
            w.push(l.len() as u8);
            w.append(&mut l);
        }
        w.push(0);
        w.make_ascii_lowercase();
        let n = Self::from_wire(&w)?;
        // A hyphen first or last is a mistake in every use there is, and so
        // is punycode that decodes to nothing.
        if n.labels().any(|l| l[0] == b'-' || l[l.len() - 1] == b'-') {
            return malformed("name: label starts or ends with a hyphen");
        }
        if n.is_host() && n.labels().any(|l| l.starts_with(b"xn--")) {
            idna::domain_to_ascii_strict(&n.to_string())
                .or_else(|_| malformed("name: not a valid IDNA2008 name"))?;
        }
        Ok(n)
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

/// The octet after a backslash: `\\DDD` or a literal character.
#[cfg(feature = "host")]
pub(crate) fn unescape(rest: &mut &[u8]) -> Result<u8> {
    let r = *rest;
    let digits = r.iter().take(3).take_while(|c| c.is_ascii_digit()).count();
    let (c, n) = match (digits, r.first()) {
        (3, _) => (r[..3].iter().fold(0u16, |a, d| a * 10 + u16::from(d - b'0')), 3),
        (0, Some(c)) => (u16::from(*c), 1),
        _ => return malformed("bad escape"),
    };
    *rest = &r[n..];
    u8::try_from(c).or_else(|_| malformed("bad escape"))
}

impl core::fmt::Display for Name {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.is_root() {
            return f.write_str(".");
        }
        for (i, l) in self.labels().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            for c in l {
                match c {
                    b'.' | b'\\' | b'"' | b';' | b'(' | b')' | b'@' | b'$' => write!(f, "\\{}", *c as char)?,
                    0x21..=0x7e => write!(f, "{}", *c as char)?,
                    c => write!(f, "\\{c:03}")?,
                }
            }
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
