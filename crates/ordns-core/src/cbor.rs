//! Strict deterministic CBOR (RFC 8949, section 4.2.1), restricted to the
//! subset the protocol uses: unsigned integers, byte strings, text strings,
//! booleans, null and fixed-arity arrays.
//!
//! There are no maps: every structure is an array with fixed order and arity,
//! so duplicate keys and unknown fields cannot be expressed. The decoder
//! rejects non-minimal lengths, indefinite lengths, tags, floats, trailing
//! data, excessive nesting, and lengths beyond the input.

use crate::error::{malformed, Result};

const MAX_DEPTH: usize = 12;

#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    fn head(&mut self, major: u8, n: u64) {
        let m = major << 5;
        if n < 24 {
            self.0.push(m | n as u8);
        } else if n <= 0xff {
            self.0.extend_from_slice(&[m | 24, n as u8]);
        } else if n <= 0xffff {
            self.0.push(m | 25);
            self.0.extend_from_slice(&(n as u16).to_be_bytes());
        } else if n <= 0xffff_ffff {
            self.0.push(m | 26);
            self.0.extend_from_slice(&(n as u32).to_be_bytes());
        } else {
            self.0.push(m | 27);
            self.0.extend_from_slice(&n.to_be_bytes());
        }
    }
    pub fn uint(&mut self, n: u64) {
        self.head(0, n)
    }
    pub fn bytes(&mut self, b: &[u8]) {
        self.head(2, b.len() as u64);
        self.0.extend_from_slice(b);
    }
    pub fn text(&mut self, s: &str) {
        self.head(3, s.len() as u64);
        self.0.extend_from_slice(s.as_bytes());
    }
    pub fn array(&mut self, n: usize) {
        self.head(4, n as u64)
    }
    pub fn bool(&mut self, b: bool) {
        self.0.push(if b { 0xf5 } else { 0xf4 })
    }
    pub fn null(&mut self) {
        self.0.push(0xf6)
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    depth: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, depth: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.buf.len() {
            return malformed("cbor: truncated");
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    fn head(&mut self, major: u8) -> Result<u64> {
        let b = self.take(1)?[0];
        if b >> 5 != major {
            return malformed("cbor: unexpected type");
        }
        let (n, min) = match b & 31 {
            n @ 0..=23 => return Ok(n as u64),
            24 => (self.take(1)?[0] as u64, 24),
            25 => (u16::from_be_bytes(self.take(2)?.try_into().unwrap()) as u64, 0x100),
            26 => (u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as u64, 0x1_0000),
            27 => (u64::from_be_bytes(self.take(8)?.try_into().unwrap()), 0x1_0000_0000),
            _ => return malformed("cbor: indefinite or reserved length"),
        };
        if n < min {
            return malformed("cbor: non-canonical length");
        }
        Ok(n)
    }
    pub fn uint(&mut self) -> Result<u64> {
        self.head(0)
    }
    pub fn bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.head(2)?;
        self.take(usize::try_from(n).unwrap_or(usize::MAX))
    }
    pub fn text(&mut self) -> Result<&'a str> {
        let n = self.head(3)?;
        let b = self.take(usize::try_from(n).unwrap_or(usize::MAX))?;
        core::str::from_utf8(b).or_else(|_| malformed("cbor: invalid utf-8"))
    }
    /// Enter an array of any length; must be paired with [`Reader::end`].
    pub fn array(&mut self) -> Result<usize> {
        let n = self.head(4)?;
        // Every element takes at least one byte, so this bounds allocation.
        if n > self.buf.len() as u64 {
            return malformed("cbor: array longer than input");
        }
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return malformed("cbor: nesting too deep");
        }
        Ok(n as usize)
    }
    pub fn end(&mut self) {
        self.depth -= 1;
    }
    pub fn array_of(&mut self, n: usize) -> Result<()> {
        if self.array()? != n {
            return malformed("cbor: wrong arity");
        }
        Ok(())
    }
    pub fn bool(&mut self) -> Result<bool> {
        match self.take(1)?[0] {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => malformed("cbor: expected bool"),
        }
    }
    pub fn try_null(&mut self) -> bool {
        if self.buf.first() == Some(&0xf6) {
            self.buf = &self.buf[1..];
            return true;
        }
        false
    }
    pub fn finish(self) -> Result<()> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            malformed("cbor: trailing bytes")
        }
    }
}

pub trait Cbor: Sized {
    fn enc(&self, w: &mut Writer);
    fn dec(r: &mut Reader) -> Result<Self>;

    fn to_cbor(&self) -> Vec<u8> {
        let mut w = Writer::default();
        self.enc(&mut w);
        w.0
    }
    fn from_cbor(b: &[u8]) -> Result<Self> {
        let mut r = Reader::new(b);
        let v = Self::dec(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

impl Cbor for u64 {
    fn enc(&self, w: &mut Writer) {
        w.uint(*self)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.uint()
    }
}
impl Cbor for bool {
    fn enc(&self, w: &mut Writer) {
        w.bool(*self)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.bool()
    }
}
impl Cbor for String {
    fn enc(&self, w: &mut Writer) {
        w.text(self)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        Ok(r.text()?.to_owned())
    }
}
impl<const N: usize> Cbor for [u8; N] {
    fn enc(&self, w: &mut Writer) {
        w.bytes(self)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.bytes()?.try_into().or_else(|_| malformed("cbor: wrong byte string length"))
    }
}

/// A variable-length byte string.
#[derive(Clone, PartialEq, Eq, Default, PartialOrd, Ord)]
pub struct Bytes(pub Vec<u8>);

impl core::fmt::Debug for Bytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bytes({} octets)", self.0.len())
    }
}
impl Cbor for Bytes {
    fn enc(&self, w: &mut Writer) {
        w.bytes(&self.0)
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        Ok(Bytes(r.bytes()?.to_vec()))
    }
}
impl<T: Cbor> Cbor for Vec<T> {
    fn enc(&self, w: &mut Writer) {
        w.array(self.len());
        self.iter().for_each(|x| x.enc(w));
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        let n = r.array()?;
        let v = (0..n).map(|_| T::dec(r)).collect::<Result<_>>()?;
        r.end();
        Ok(v)
    }
}
impl<T: Cbor> Cbor for Option<T> {
    fn enc(&self, w: &mut Writer) {
        match self {
            Some(x) => x.enc(w),
            None => w.null(),
        }
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        if r.try_null() {
            Ok(None)
        } else {
            T::dec(r).map(Some)
        }
    }
}
impl<A: Cbor, B: Cbor> Cbor for (A, B) {
    fn enc(&self, w: &mut Writer) {
        w.array(2);
        self.0.enc(w);
        self.1.enc(w);
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        r.array_of(2)?;
        let v = (A::dec(r)?, B::dec(r)?);
        r.end();
        Ok(v)
    }
}

/// Declares a struct encoded as a fixed-arity CBOR array in field order.
#[macro_export]
macro_rules! cbor_struct {
    ($(#[$m:meta])* pub struct $name:ident { $($(#[$fm:meta])* pub $f:ident : $t:ty),* $(,)? }) => {
        $(#[$m])* pub struct $name { $($(#[$fm])* pub $f: $t),* }
        impl $crate::cbor::Cbor for $name {
            fn enc(&self, w: &mut $crate::cbor::Writer) {
                w.array([$(stringify!($f)),*].len());
                $($crate::cbor::Cbor::enc(&self.$f, w);)*
            }
            fn dec(r: &mut $crate::cbor::Reader) -> $crate::error::Result<Self> {
                r.array_of([$(stringify!($f)),*].len())?;
                let v = $name { $($f: $crate::cbor::Cbor::dec(r)?),* };
                r.end();
                Ok(v)
            }
        }
    };
}

/// Encodes a labelled, heterogeneous array: `["label", a, b, ...]`.
#[macro_export]
macro_rules! labelled {
    ($label:expr $(, $x:expr)* $(,)?) => {{
        let mut w = $crate::cbor::Writer::default();
        w.array(1 $(+ { let _ = stringify!($x); 1 })*);
        w.text($label);
        $($crate::cbor::Cbor::enc($x, &mut w);)*
        w.0
    }};
}
