//! Every DNS record type: names, wire format and presentation format.
//!
//! One table describes each type as a sequence of fields. Validation,
//! printing, parsing and the expansion of compressed names all follow it, so
//! they cannot disagree. Types without an entry, and any type on request, use
//! the generic notation of RFC 3597.

use crate::cbor::{Cbor, Reader, Writer};
use crate::error::{malformed, Error, Result};
use crate::name::Name;
use core::fmt::Write as _;

/// A record type, by its DNS code.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RrType(pub u16);

#[derive(Clone, Copy, PartialEq)]
enum F {
    U8,
    U16,
    U32,
    U64,
    /// Seconds since 1970, shown as `YYYYMMDDHHMMSS`.
    Time,
    Ip4,
    Ip6,
    Name,
    /// One character string.
    Str,
    /// Character strings up to the end, at least one.
    Strs,
    /// The rest, as one quoted string.
    Text,
    Hex,
    Base64,
    /// Length octet and data: hexadecimal, `-` if empty.
    Salt,
    /// Length octet and data: base32hex.
    Next,
    Bitmap,
    Type,
    /// Fixed octets in hexadecimal: how many, per group, separator.
    Groups(u8, u8, char),
    Nsap,
    Loc,
    Apl,
    Svcb,
    /// Gateway type, algorithm and gateway of IPSECKEY.
    Ipsec,
    /// Discovery bit, relay type and relay of AMTRELAY.
    Amt,
    Hip,
}

macro_rules! types {
    ($($id:ident $code:literal $name:literal [$($f:expr),*])*) => {
        impl RrType { $(pub const $id: RrType = RrType($code);)* }
        const TABLE: &[(u16, &str, &[F])] = { use F::*; &[$(($code, $name, &[$($f),*])),*] };
    };
}

// The IANA registry of December 2026. An empty list means that only the
// generic notation applies.
types! {
    A 1 "A" [Ip4]
    NS 2 "NS" [Name]
    MD 3 "MD" [Name]
    MF 4 "MF" [Name]
    CNAME 5 "CNAME" [Name]
    SOA 6 "SOA" [Name, Name, U32, U32, U32, U32, U32]
    MB 7 "MB" [Name]
    MG 8 "MG" [Name]
    MR 9 "MR" [Name]
    NULL 10 "NULL" []
    WKS 11 "WKS" []
    PTR 12 "PTR" [Name]
    HINFO 13 "HINFO" [Str, Str]
    MINFO 14 "MINFO" [Name, Name]
    MX 15 "MX" [U16, Name]
    TXT 16 "TXT" [Strs]
    RP 17 "RP" [Name, Name]
    AFSDB 18 "AFSDB" [U16, Name]
    X25 19 "X25" [Str]
    ISDN 20 "ISDN" [Strs]
    RT 21 "RT" [U16, Name]
    NSAP 22 "NSAP" [Nsap]
    NSAP_PTR 23 "NSAP-PTR" [Name]
    SIG 24 "SIG" [Type, U8, U8, U32, Time, Time, U16, Name, Base64]
    KEY 25 "KEY" [U16, U8, U8, Base64]
    PX 26 "PX" [U16, Name, Name]
    GPOS 27 "GPOS" [Str, Str, Str]
    AAAA 28 "AAAA" [Ip6]
    LOC 29 "LOC" [Loc]
    NXT 30 "NXT" []
    EID 31 "EID" [Hex]
    NIMLOC 32 "NIMLOC" [Hex]
    SRV 33 "SRV" [U16, U16, U16, Name]
    ATMA 34 "ATMA" []
    NAPTR 35 "NAPTR" [U16, U16, Str, Str, Str, Name]
    KX 36 "KX" [U16, Name]
    CERT 37 "CERT" [U16, U16, U8, Base64]
    A6 38 "A6" []
    DNAME 39 "DNAME" [Name]
    SINK 40 "SINK" []
    APL 42 "APL" [Apl]
    DS 43 "DS" [U16, U8, U8, Hex]
    SSHFP 44 "SSHFP" [U8, U8, Hex]
    IPSECKEY 45 "IPSECKEY" [U8, Ipsec, Base64]
    RRSIG 46 "RRSIG" [Type, U8, U8, U32, Time, Time, U16, Name, Base64]
    NSEC 47 "NSEC" [Name, Bitmap]
    DNSKEY 48 "DNSKEY" [U16, U8, U8, Base64]
    DHCID 49 "DHCID" [Base64]
    NSEC3 50 "NSEC3" [U8, U8, U16, Salt, Next, Bitmap]
    NSEC3PARAM 51 "NSEC3PARAM" [U8, U8, U16, Salt]
    TLSA 52 "TLSA" [U8, U8, U8, Hex]
    SMIMEA 53 "SMIMEA" [U8, U8, U8, Hex]
    HIP 55 "HIP" [Hip]
    NINFO 56 "NINFO" [Strs]
    RKEY 57 "RKEY" [U16, U8, U8, Base64]
    TALINK 58 "TALINK" [Name, Name]
    CDS 59 "CDS" [U16, U8, U8, Hex]
    CDNSKEY 60 "CDNSKEY" [U16, U8, U8, Base64]
    OPENPGPKEY 61 "OPENPGPKEY" [Base64]
    CSYNC 62 "CSYNC" [U32, U16, Bitmap]
    ZONEMD 63 "ZONEMD" [U32, U8, U8, Hex]
    SVCB 64 "SVCB" [U16, Name, Svcb]
    HTTPS 65 "HTTPS" [U16, Name, Svcb]
    DSYNC 66 "DSYNC" [Type, U8, U16, Name]
    HHIT 67 "HHIT" [Base64]
    BRID 68 "BRID" [Base64]
    SPF 99 "SPF" [Strs]
    UINFO 100 "UINFO" []
    UID 101 "UID" []
    GID 102 "GID" []
    UNSPEC 103 "UNSPEC" []
    NID 104 "NID" [U16, Groups(8, 2, ':')]
    L32 105 "L32" [U16, Ip4]
    L64 106 "L64" [U16, Groups(8, 2, ':')]
    LP 107 "LP" [U16, Name]
    EUI48 108 "EUI48" [Groups(6, 1, '-')]
    EUI64 109 "EUI64" [Groups(8, 1, '-')]
    URI 256 "URI" [U16, U16, Text]
    CAA 257 "CAA" [U8, Str, Text]
    AVC 258 "AVC" [Strs]
    DOA 259 "DOA" [U32, U32, U8, Str, Base64]
    AMTRELAY 260 "AMTRELAY" [U8, Amt]
    RESINFO 261 "RESINFO" [Strs]
    WALLET 262 "WALLET" [Strs]
    CLA 263 "CLA" [Strs]
    IPN 264 "IPN" [U64]
    TA 32768 "TA" [U16, U8, U8, Hex]
    DLV 32769 "DLV" [U16, U8, U8, Hex]
    // Not in the registry: private use, with the number that PowerDNS gave it.
    ALIAS 65401 "ALIAS" [Name]
}

impl RrType {
    pub const OPT: RrType = RrType(41);
    pub const ANY: RrType = RrType(255);

    fn entry(self) -> Option<&'static (u16, &'static str, &'static [F])> {
        TABLE.binary_search_by_key(&self.0, |e| e.0).ok().map(|i| &TABLE[i])
    }
    fn fields(self) -> &'static [F] {
        self.entry().map_or(&[], |e| e.2)
    }
    /// Whether an ALIAS stands in for it.
    pub fn is_address(self) -> bool {
        matches!(self, Self::A | Self::AAAA)
    }
    /// Every type of the registry that a zone may hold, and ALIAS.
    pub fn all() -> impl Iterator<Item = RrType> {
        TABLE.iter().map(|e| RrType(e.0))
    }
    /// Whether a zone may hold it: not one of the types that exist only in
    /// queries and messages (RFC 6895, section 3.1).
    pub fn is_data(self) -> bool {
        !matches!(self.0, 0 | 41 | 128..=255 | 65535)
    }
}
impl core::str::FromStr for RrType {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let s = s.to_ascii_uppercase();
        if let Some(e) = TABLE.iter().find(|e| e.1 == s) {
            return Ok(RrType(e.0));
        }
        match s.strip_prefix("TYPE").map(str::parse) {
            Some(Ok(n)) => Ok(RrType(n)),
            _ if s == "ANY" => Ok(Self::ANY),
            _ => malformed(format!("unknown record type `{s}`")),
        }
    }
}
impl core::fmt::Display for RrType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.entry() {
            Some(e) => f.pad(e.1),
            None if *self == Self::ANY => f.pad("ANY"),
            None => write!(f, "TYPE{}", self.0),
        }
    }
}
impl core::fmt::Debug for RrType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{self}")
    }
}
impl Cbor for RrType {
    fn enc(&self, w: &mut Writer) {
        w.uint(self.0.into())
    }
    fn dec(r: &mut Reader) -> Result<Self> {
        match u16::try_from(r.uint()?).map(RrType) {
            Ok(t) if t.is_data() => Ok(t),
            _ => malformed("not a type of data"),
        }
    }
}

/// Longest RDATA there can be (RFC 1035, 3.2.1).
pub const MAX_RDATA: usize = 0xffff;

/// The data of one record: wire format, names uncompressed.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RData {
    rtype: RrType,
    wire: Vec<u8>,
}

impl core::fmt::Debug for RData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {self}", self.rtype)
    }
}

fn need<T>(x: Option<T>, what: &str) -> Result<T> {
    x.ok_or_else(|| Error::Malformed(what.into()))
}

/// Reads RDATA, from a message of its own or inside another.
struct Cur<'a> {
    msg: &'a [u8],
    at: usize,
    end: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.end - self.at {
            return malformed("rdata: truncated");
        }
        self.at += n;
        Ok(&self.msg[self.at - n..self.at])
    }
    fn uint(&mut self, n: usize) -> Result<u64> {
        Ok(self.take(n)?.iter().fold(0, |a, b| a << 8 | u64::from(*b)))
    }
    fn rest(&mut self) -> &'a [u8] {
        self.take(self.end - self.at).expect("what is left")
    }
    fn done(&self) -> bool {
        self.at == self.end
    }
    fn string(&mut self) -> Result<&'a [u8]> {
        let n = self.uint(1)? as usize;
        self.take(n)
    }
    /// Follows compression pointers, which only ever point backwards.
    fn name(&mut self) -> Result<Name> {
        let (name, end) = read_name(self.msg, self.at)?;
        if end > self.end {
            return malformed("rdata: truncated");
        }
        self.at = end;
        Ok(name)
    }
}

/// Reads a name, possibly compressed and in any case, at `at` in `msg`, and
/// tells where it ends.
pub fn read_name(msg: &[u8], at: usize) -> Result<(Name, usize)> {
    let (mut w, mut i, mut end) = (vec![], at, None);
    loop {
        let n = *need(msg.get(i), "name: truncated")? as usize;
        match n {
            0 => break,
            1..=63 => {
                w.extend_from_slice(need(msg.get(i..i + 1 + n), "name: truncated")?);
                i += 1 + n;
            }
            0xc0.. => {
                let to = (n & 63) << 8 | *need(msg.get(i + 1), "name: truncated")? as usize;
                end.get_or_insert(i + 2);
                if to >= i {
                    return malformed("name: bad compression");
                }
                i = to;
            }
            _ => return malformed("name: bad label type"),
        }
        if w.len() > 254 {
            return malformed("name: length");
        }
    }
    w.push(0);
    w.make_ascii_lowercase();
    Ok((Name::from_wire(&w)?, end.unwrap_or(i + 1)))
}

impl RData {
    /// Accepts canonical wire format only.
    pub fn new(rtype: RrType, wire: Vec<u8>) -> Result<Self> {
        if !rtype.is_data() || wire.len() > MAX_RDATA {
            return malformed("rdata: type or length");
        }
        let mut c = Cur { msg: &wire, at: 0, end: wire.len() };
        let canonical = rtype.fields().iter().try_for_each(|f| match f {
            F::Name => {
                let (from, n) = (c.at, c.name()?);
                if c.msg[from..c.at] == *n.wire() {
                    Ok(())
                } else {
                    malformed("rdata: name not canonical")
                }
            }
            f => read(*f, &mut c, &mut None),
        });
        canonical?;
        if !rtype.fields().is_empty() && !c.done() {
            return malformed("rdata: trailing octets");
        }
        Ok(RData { rtype, wire })
    }

    /// Takes the `len` octets at `at` out of the message `msg`, expanding
    /// names and lowering their case.
    pub fn from_message(rtype: RrType, msg: &[u8], at: usize, len: usize) -> Result<Self> {
        need(msg.get(at..at + len), "rdata: truncated")?;
        let (mut c, mut wire) = (Cur { msg, at, end: at + len }, vec![]);
        for f in rtype.fields() {
            if *f == F::Name {
                wire.extend_from_slice(c.name()?.wire());
            } else {
                let from = c.at;
                read(*f, &mut c, &mut None)?;
                wire.extend_from_slice(&msg[from..c.at]);
            }
        }
        if rtype.fields().is_empty() {
            wire.extend_from_slice(c.rest());
        }
        if !c.done() {
            return malformed("rdata: trailing octets");
        }
        Self::new(rtype, wire)
    }

    pub fn rtype(&self) -> RrType {
        self.rtype
    }
    pub fn wire(&self) -> &[u8] {
        &self.wire
    }

    pub fn a(a: [u8; 4]) -> Self {
        RData { rtype: RrType::A, wire: a.to_vec() }
    }
    pub fn aaaa(a: [u8; 16]) -> Self {
        RData { rtype: RrType::AAAA, wire: a.to_vec() }
    }
    pub fn ns(n: &Name) -> Self {
        RData { rtype: RrType::NS, wire: n.wire().to_vec() }
    }
    pub fn cname(n: &Name) -> Self {
        RData { rtype: RrType::CNAME, wire: n.wire().to_vec() }
    }
    pub fn mx(preference: u16, n: &Name) -> Self {
        RData { rtype: RrType::MX, wire: [&preference.to_be_bytes()[..], n.wire()].concat() }
    }
    /// Text of any length, cut into strings of at most 255 octets.
    pub fn txt(t: &[u8]) -> Self {
        let mut wire = vec![];
        let parts: Vec<&[u8]> = if t.is_empty() { vec![t] } else { t.chunks(255).collect() };
        for p in parts {
            wire.push(p.len() as u8);
            wire.extend_from_slice(p);
        }
        RData { rtype: RrType::TXT, wire }
    }
    /// Timers of `refresh`, `retry`, `expire` and `minimum`.
    pub fn soa(primary: &Name, mail: &Name, serial: u32, timers: [u32; 4]) -> Self {
        let mut wire = [primary.wire(), mail.wire(), &serial.to_be_bytes()].concat();
        timers.iter().for_each(|t| wire.extend(t.to_be_bytes()));
        RData { rtype: RrType::SOA, wire }
    }

    /// The name that NS, CNAME, DNAME, PTR and ALIAS point to.
    pub fn target(&self) -> Option<Name> {
        let single = self.rtype.fields() == [F::Name];
        single.then(|| Name::from_wire(&self.wire).expect("validated"))
    }
    /// Serial number and minimum of an SOA.
    pub fn soa_numbers(&self) -> Option<(u32, u32)> {
        let n = self.wire.len();
        let at = |i: usize| u32::from_be_bytes(self.wire[i..i + 4].try_into().expect("four octets"));
        (self.rtype == RrType::SOA).then(|| (at(n - 20), at(n - 4)))
    }
    /// The same SOA with another serial number.
    pub fn with_serial(mut self, serial: u32) -> Self {
        if self.rtype == RrType::SOA {
            let n = self.wire.len();
            self.wire[n - 20..n - 16].copy_from_slice(&serial.to_be_bytes());
        }
        self
    }
}

impl core::fmt::Display for RData {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut out = Some(String::new());
        if self.rtype.fields().is_empty() {
            let _ = write!(out.as_mut().unwrap(), " \\# {} {}", self.wire.len(), Hex(&self.wire));
        }
        let mut c = Cur { msg: &self.wire, at: 0, end: self.wire.len() };
        for field in self.rtype.fields() {
            read(*field, &mut c, &mut out).map_err(|_| core::fmt::Error)?;
        }
        f.write_str(out.unwrap_or_default().trim())
    }
}

struct Hex<'a>(&'a [u8]);
impl core::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// A quoted character string.
struct Quoted<'a>(&'a [u8]);
impl core::fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("\"")?;
        for c in self.0 {
            match c {
                b'"' | b'\\' => write!(f, "\\{}", *c as char)?,
                0x20..=0x7e => write!(f, "{}", *c as char)?,
                c => write!(f, "\\{c:03}")?,
            }
        }
        f.write_str("\"")
    }
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B32: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

/// Groups of `BITS` bits, as letters of `alphabet`.
fn encode<const BITS: usize>(alphabet: &[u8], b: &[u8]) -> String {
    let (mut acc, mut n, mut s) = (0u32, 0, String::new());
    for x in b {
        (acc, n) = (acc << 8 | u32::from(*x), n + 8);
        while n >= BITS {
            n -= BITS;
            s.push(alphabet[(acc >> n) as usize & (alphabet.len() - 1)] as char);
        }
    }
    if n > 0 {
        s.push(alphabet[(acc << (BITS - n)) as usize & (alphabet.len() - 1)] as char);
    }
    s
}
fn decode<const BITS: usize>(alphabet: &[u8], s: &str) -> Result<Vec<u8>> {
    let (mut acc, mut n, mut v) = (0u32, 0, vec![]);
    for c in s.trim_end_matches('=').bytes() {
        let i = alphabet.iter().position(|a| *a == c);
        (acc, n) = (acc << BITS | need(i, "bad base64 or base32")? as u32, n + BITS);
        if n >= 8 {
            n -= 8;
            v.push((acc >> n) as u8);
        }
    }
    if n >= BITS || acc & ((1 << n) - 1) != 0 {
        return malformed("bad base64 or base32");
    }
    Ok(v)
}
pub fn base64(b: &[u8]) -> String {
    let s = encode::<6>(B64, b);
    let pad = s.len().next_multiple_of(4) - s.len();
    s + &"=".repeat(pad)
}
pub fn from_base64(s: &str) -> Result<Vec<u8>> {
    decode::<6>(B64, s)
}
fn from_hex(s: &str) -> Result<Vec<u8>> {
    let digit = |c: u8| need((c as char).to_digit(16), "bad hexadecimal").map(|d| d as u8);
    if !s.len().is_multiple_of(2) {
        return malformed("bad hexadecimal");
    }
    s.as_bytes().chunks(2).map(|c| Ok(digit(c[0])? << 4 | digit(c[1])?)).collect()
}

/// Days since 1970 of a civil date, and back (Hinnant's algorithms).
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}
fn civil(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let (era, doe) = (z.div_euclid(146_097), z.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, doy - (153 * mp + 2) / 5 + 1)
}

const SVC_KEYS: [&str; 9] =
    ["mandatory", "alpn", "no-default-alpn", "port", "ipv4hint", "ech", "ipv6hint", "dohpath", "ohttp"];

fn svc_key(k: u16) -> String {
    SVC_KEYS.get(k as usize).map_or_else(|| format!("key{k}"), |s| s.to_string())
}
fn from_svc_key(s: &str) -> Result<u16> {
    if let Some(i) = SVC_KEYS.iter().position(|k| *k == s) {
        return Ok(i as u16);
    }
    need(s.strip_prefix("key").and_then(|n| n.parse().ok()), "unknown service parameter")
}

/// Reads one field, checking it, and appends its presentation to `out`.
fn read(f: F, c: &mut Cur, out: &mut Option<String>) -> Result<()> {
    macro_rules! put {
        ($($t:tt)*) => { if let Some(o) = out { let _ = write!(o, $($t)*); } };
    }
    let ip4 = |b: &[u8]| core::net::Ipv4Addr::from(<[u8; 4]>::try_from(b).expect("four octets"));
    let ip6 = |b: &[u8]| core::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).expect("sixteen octets"));
    match f {
        F::U8 => {
            let v = c.uint(1)?;
            put!(" {v}");
        }
        F::U16 => {
            let v = c.uint(2)?;
            put!(" {v}");
        }
        F::U32 => {
            let v = c.uint(4)?;
            put!(" {v}");
        }
        F::U64 => {
            let v = c.uint(8)?;
            put!(" {v}");
        }
        F::Time => {
            let t = c.uint(4)? as i64;
            let ((y, m, d), s) = (civil(t / 86_400), t % 86_400);
            put!(" {y:04}{m:02}{d:02}{:02}{:02}{:02}", s / 3600, s / 60 % 60, s % 60);
        }
        F::Ip4 => {
            let b = c.take(4)?;
            put!(" {}", ip4(b));
        }
        F::Ip6 => {
            let b = c.take(16)?;
            put!(" {}", ip6(b));
        }
        F::Name => {
            let n = c.name()?;
            put!(" {n}{}", if n.is_root() { "" } else { "." });
        }
        F::Str => {
            let s = c.string()?;
            put!(" {}", Quoted(s));
        }
        F::Strs => loop {
            let s = c.string()?;
            put!(" {}", Quoted(s));
            if c.done() {
                break;
            }
        },
        F::Text => {
            let s = c.rest();
            put!(" {}", Quoted(s));
        }
        F::Hex => {
            let b = c.rest();
            put!(" {}", Hex(b));
        }
        F::Base64 => {
            let b = c.rest();
            if out.is_some() {
                put!(" {}", base64(b));
            }
        }
        F::Salt => match c.string()? {
            [] => put!(" -"),
            s => put!(" {}", Hex(s)),
        },
        F::Next => {
            let s = c.string()?;
            if s.is_empty() {
                return malformed("rdata: empty hash");
            }
            put!(" {}", encode::<5>(B32, s));
        }
        F::Bitmap => {
            let mut last = -1;
            while !c.done() {
                let (window, n) = (c.uint(1)? as i32, c.uint(1)? as usize);
                let bits = c.take(n)?;
                if window <= last || !(1..=32).contains(&n) || bits[n - 1] == 0 {
                    return malformed("rdata: type bitmap");
                }
                last = window;
                for i in (0..n * 8).filter(|i| bits[i / 8] >> (7 - i % 8) & 1 == 1) {
                    put!(" {}", RrType((window as u16) << 8 | i as u16));
                }
            }
        }
        F::Type => {
            let t = RrType(c.uint(2)? as u16);
            put!(" {t}");
        }
        F::Groups(n, per, sep) => {
            put!(" ");
            for (i, g) in c.take(n as usize)?.chunks(per as usize).enumerate() {
                if i > 0 {
                    put!("{sep}");
                }
                put!("{}", Hex(g));
            }
        }
        F::Nsap => {
            let b = c.rest();
            put!(" 0x{}", Hex(b));
        }
        F::Loc => {
            let b = c.take(16)?;
            if b[0] != 0 || b[1..4].iter().any(|p| p >> 4 > 9 || p & 15 > 9) {
                return malformed("rdata: LOC");
            }
            let word = |i: usize| i64::from(u32::from_be_bytes(b[i..i + 4].try_into().unwrap()));
            for (i, names, limit) in [(4, ["N", "S"], 90), (8, ["E", "W"], 180)] {
                let v = word(i) - (1 << 31);
                let a = v.abs();
                if a > limit * 3_600_000 {
                    return malformed("rdata: LOC");
                }
                let (d, m, s) = (a / 3_600_000, a / 60_000 % 60, a % 60_000);
                put!(" {d} {m} {}.{:03} {}", s / 1000, s % 1000, names[usize::from(v < 0)]);
            }
            let alt = word(12) - 10_000_000;
            put!(" {}{}.{:02}m", if alt < 0 { "-" } else { "" }, alt.abs() / 100, alt.abs() % 100);
            for p in &b[1..4] {
                let v = u64::from(p >> 4) * 10u64.pow(u32::from(p & 15));
                put!(" {}.{:02}m", v / 100, v % 100);
            }
        }
        F::Apl => {
            while !c.done() {
                let (family, prefix, n) = (c.uint(2)?, c.uint(1)?, c.uint(1)?);
                let (not, len) = (if n & 128 != 0 { "!" } else { "" }, (n & 127) as usize);
                let mut b = [0; 16];
                let size = match family {
                    1 => 4,
                    2 => 16,
                    _ => return malformed("rdata: address family"),
                };
                let given = c.take(len)?;
                if len > size || prefix > size as u64 * 8 || given.last() == Some(&0) {
                    return malformed("rdata: address prefix");
                }
                b[..len].copy_from_slice(given);
                match family {
                    1 => put!(" {not}1:{}/{prefix}", ip4(&b[..4])),
                    _ => put!(" {not}2:{}/{prefix}", ip6(&b)),
                }
            }
        }
        F::Svcb => {
            let mut last = -1;
            while !c.done() {
                let (k, n) = (c.uint(2)?, c.uint(2)? as usize);
                if k as i32 <= last || k == 65535 {
                    return malformed("rdata: order of service parameters");
                }
                last = k as i32;
                let v = c.take(n)?;
                let key = svc_key(k as u16);
                let bad = || malformed(format!("rdata: service parameter {key}"));
                match k {
                    0 if n == 0 || n % 2 != 0 => return bad(),
                    0 => {
                        let list: Vec<_> =
                            v.chunks(2).map(|k| svc_key(u16::from_be_bytes([k[0], k[1]]))).collect();
                        put!(" {key}={}", list.join(","));
                    }
                    1 => {
                        let (mut inner, mut list) = (Cur { msg: v, at: 0, end: n }, vec![]);
                        while !inner.done() {
                            match inner.string()? {
                                [] => return bad(),
                                // Two levels of escapes: of the list, then
                                // of the string that holds it.
                                id => id.iter().for_each(|c| match c {
                                    b',' | b'\\' => list.extend([b'\\', *c]),
                                    c => list.push(*c),
                                }),
                            }
                            list.push(b',');
                        }
                        if list.pop().is_none() {
                            return bad();
                        }
                        put!(" {key}={}", Quoted(&list));
                    }
                    2 | 8 if n != 0 => return bad(),
                    2 | 8 => put!(" {key}"),
                    3 if n != 2 => return bad(),
                    3 => put!(" {key}={}", u16::from_be_bytes([v[0], v[1]])),
                    4 | 6 => {
                        let size = if k == 4 { 4 } else { 16 };
                        if n == 0 || n % size != 0 {
                            return bad();
                        }
                        let one = |a: &[u8]| if k == 4 { ip4(a).to_string() } else { ip6(a).to_string() };
                        put!(" {key}={}", v.chunks(size).map(one).collect::<Vec<_>>().join(","));
                    }
                    5 => put!(" {key}={}", base64(v)),
                    _ if n == 0 => put!(" {key}"),
                    _ => put!(" {key}={}", Quoted(v)),
                }
            }
        }
        F::Ipsec | F::Amt => {
            let kind = if f == F::Amt {
                let b = c.uint(1)?;
                put!(" {} {}", b >> 7, b & 127);
                b & 127
            } else {
                let (kind, algorithm) = (c.uint(1)?, c.uint(1)?);
                put!(" {kind} {algorithm}");
                kind
            };
            match kind {
                0 => put!(" ."),
                1 => read(F::Ip4, c, out)?,
                2 => read(F::Ip6, c, out)?,
                3 => read(F::Name, c, out)?,
                _ => return malformed("rdata: gateway type"),
            }
        }
        F::Hip => {
            let (hit, algorithm, key) = (c.uint(1)? as usize, c.uint(1)?, c.uint(2)? as usize);
            let (hit, key) = (c.take(hit)?, c.take(key)?);
            put!(" {algorithm} {} {}", Hex(hit), base64(key));
            while !c.done() {
                read(F::Name, c, out)?;
            }
        }
    }
    Ok(())
}

// ---- Presentation format ----------------------------------------------------

/// A token of a master file, with its escapes still in place.
#[derive(Clone, Debug)]
struct Token {
    text: String,
    quoted: bool,
}

fn unquote(t: &Token) -> Result<Vec<u8>> {
    let (mut rest, mut v) = (t.text.as_bytes(), vec![]);
    while let Some((c, r)) = rest.split_first() {
        rest = r;
        v.push(if *c == b'\\' { crate::name::unescape(&mut rest)? } else { *c });
    }
    Ok(v)
}

fn relative(s: &str, origin: Option<&Name>) -> Result<Name> {
    // An escaped dot at the end does not make a name absolute.
    let dots = s.strip_suffix('.').map(|r| r.bytes().rev().take_while(|c| *c == b'\\').count());
    match origin {
        Some(o) if s == "@" => Ok(o.clone()),
        Some(o) if dots.is_none_or(|n| n % 2 == 1) => {
            let n = Name::parse(s)?;
            Name::from_wire(&[&n.wire()[..n.wire().len() - 1], o.wire()].concat())
        }
        _ => Name::parse(s),
    }
}

fn number<T: core::str::FromStr>(s: &str) -> Result<T> {
    need(s.parse().ok().filter(|_| s.starts_with(|c: char| c.is_ascii_digit())), "bad number")
}

/// Seconds, possibly with the units of BIND: `1h30m`.
pub fn parse_ttl(s: &str) -> Result<u32> {
    let (mut total, mut n, mut digits) = (0u64, 0u64, false);
    for c in s.bytes() {
        let unit = match c.to_ascii_lowercase() {
            d @ b'0'..=b'9' => {
                (n, digits) = (need(n.checked_mul(10), "bad TTL")? + u64::from(d - b'0'), true);
                continue;
            }
            b's' => 1,
            b'm' => 60,
            b'h' => 3600,
            b'd' => 86_400,
            b'w' => 604_800,
            _ => return malformed("bad TTL"),
        };
        if !digits {
            return malformed("bad TTL");
        }
        total = need(n.checked_mul(unit).and_then(|x| x.checked_add(total)), "bad TTL")?;
        (n, digits) = (0, false);
    }
    let total = need(total.checked_add(n), "bad TTL")?;
    match u32::try_from(total) {
        Ok(t) if !s.is_empty() && t <= i32::MAX as u32 => Ok(t),
        _ => malformed("bad TTL"),
    }
}

/// Hundredths from a decimal number of metres.
fn metres(s: &str) -> Result<i64> {
    let s = s.strip_suffix('m').unwrap_or(s);
    let v: f64 = need(s.parse().ok().filter(|v: &f64| v.abs() < 1e8), "bad distance")?;
    Ok((v * 100.0).round() as i64)
}

fn write_field(f: F, t: &mut core::slice::Iter<Token>, origin: Option<&Name>, w: &mut Vec<u8>) -> Result<()> {
    fn next<'a>(t: &mut core::slice::Iter<'a, Token>) -> Result<&'a str> {
        need(t.next().map(|t| &t.text[..]), "a field is missing")
    }
    fn joined(t: &mut core::slice::Iter<Token>) -> String {
        t.by_ref().map(|t| &t.text[..]).collect()
    }
    fn string(w: &mut Vec<u8>, s: &[u8]) -> Result<()> {
        w.push(need(u8::try_from(s.len()).ok(), "string longer than 255 octets")?);
        w.extend_from_slice(s);
        Ok(())
    }
    let ip4 = |s: &str| need(s.parse::<core::net::Ipv4Addr>().ok(), "bad IPv4 address");
    let ip6 = |s: &str| need(s.parse::<core::net::Ipv6Addr>().ok(), "bad IPv6 address");
    match f {
        F::U8 => w.push(number(next(t)?)?),
        F::U16 => w.extend(number::<u16>(next(t)?)?.to_be_bytes()),
        // The timers of an SOA may have units.
        F::U32 => {
            let s = next(t)?;
            w.extend(number::<u32>(s).or_else(|_| parse_ttl(s))?.to_be_bytes());
        }
        F::U64 => w.extend(number::<u64>(next(t)?)?.to_be_bytes()),
        F::Time => {
            let s = next(t)?;
            let v = if s.len() == 14 && s.is_ascii() {
                let p = |a: usize, b: usize| number::<i64>(&s[a..b]);
                let (m, d) = (p(4, 6)?, p(6, 8)?);
                if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
                    return malformed("bad time");
                }
                days(p(0, 4)?, m, d) * 86_400 + p(8, 10)? * 3600 + p(10, 12)? * 60 + p(12, 14)?
            } else {
                number(s)?
            };
            w.extend((v as u32).to_be_bytes());
        }
        F::Ip4 => w.extend(ip4(next(t)?)?.octets()),
        F::Ip6 => w.extend(ip6(next(t)?)?.octets()),
        F::Name => w.extend_from_slice(relative(next(t)?, origin)?.wire()),
        F::Str => string(w, &unquote(need(t.next(), "a field is missing")?)?)?,
        F::Strs => {
            string(w, &unquote(need(t.next(), "a field is missing")?)?)?;
            for s in t {
                string(w, &unquote(s)?)?;
            }
        }
        F::Text => w.extend(unquote(need(t.next(), "a field is missing")?)?),
        F::Hex => w.extend(from_hex(&joined(t))?),
        F::Base64 => w.extend(from_base64(&joined(t))?),
        F::Salt => {
            let s = next(t)?;
            string(w, &from_hex(if s == "-" { "" } else { s })?)?;
        }
        F::Next => string(w, &decode::<5>(B32, &next(t)?.to_ascii_lowercase())?)?,
        F::Bitmap => {
            let mut v = t.map(|t| t.text.parse()).collect::<Result<Vec<RrType>>>()?;
            v.sort();
            for g in v.chunk_by(|a, b| a.0 >> 8 == b.0 >> 8) {
                let mut bits = vec![0u8; (g[g.len() - 1].0 as usize & 255) / 8 + 1];
                g.iter().for_each(|x| bits[(x.0 as usize & 255) / 8] |= 128 >> (x.0 % 8));
                w.push((g[0].0 >> 8) as u8);
                string(w, &bits)?;
            }
        }
        F::Type => w.extend(next(t)?.parse::<RrType>()?.0.to_be_bytes()),
        F::Groups(n, per, sep) => {
            let s = next(t)?;
            // Leading zeros of a group may be missing in NID and L64.
            let pad = |g: &str| format!("{g:0>width$}", width = per as usize * 2);
            let b = from_hex(&s.split(sep).map(pad).collect::<String>())?;
            if b.len() != n as usize || s.split(sep).count() != (n / per) as usize {
                return malformed("bad identifier");
            }
            w.extend(b);
        }
        F::Nsap => {
            let s = next(t)?;
            let s = s.strip_prefix("0x").or(s.strip_prefix("0X")).unwrap_or(s);
            w.extend(from_hex(&s.replace('.', ""))?);
        }
        F::Loc => {
            let mut angles = vec![];
            for (names, limit) in [(["N", "S"], 90), (["E", "W"], 180)] {
                let mut parts = vec![];
                let sign = loop {
                    let s = next(t)?;
                    match names.iter().position(|n| n.eq_ignore_ascii_case(s)) {
                        Some(i) => break 1 - 2 * i as i64,
                        None if parts.len() < 3 => {
                            parts.push(need(s.parse::<f64>().ok().filter(|v| *v >= 0.0), "bad angle")?)
                        }
                        None => return malformed("bad angle"),
                    }
                };
                let at = |i: usize| parts.get(i).copied().unwrap_or(0.0);
                let ms = ((at(0) * 3600.0 + at(1) * 60.0 + at(2)) * 1000.0).round() as i64;
                if parts.is_empty() || at(1) >= 60.0 || at(2) >= 60.0 || ms > limit * 3_600_000 {
                    return malformed("bad angle");
                }
                angles.push(((1i64 << 31) + sign * ms) as u32);
            }
            let altitude = need(u32::try_from(metres(next(t)?)? + 10_000_000).ok(), "bad altitude")?;
            let mut sizes = [0x12, 0x16, 0x13];
            for s in &mut sizes {
                let Some(x) = t.next() else { break };
                let (mut v, mut e) = (metres(&x.text)?, 0);
                while v > 9 {
                    (v, e) = (v / 10, e + 1);
                }
                *s = need(u8::try_from(v).ok().filter(|_| e < 10), "bad size")? << 4 | e;
            }
            w.push(0);
            w.extend(sizes);
            angles.iter().chain([&altitude]).for_each(|v| w.extend(v.to_be_bytes()));
        }
        F::Apl => {
            for x in t {
                let (not, s) = x.text.strip_prefix('!').map_or((0, &x.text[..]), |s| (128, s));
                let parts = s.split_once(':').and_then(|(f, r)| Some((f, r.split_once('/')?)));
                let (family, (address, prefix)) = need(parts, "bad address prefix")?;
                let mut b = match family {
                    "1" => ip4(address)?.octets().to_vec(),
                    "2" => ip6(address)?.octets().to_vec(),
                    _ => return malformed("bad address family"),
                };
                while b.last() == Some(&0) {
                    b.pop();
                }
                w.extend(number::<u16>(family)?.to_be_bytes());
                w.extend([number(prefix)?, not | b.len() as u8]);
                w.extend(b);
            }
        }
        F::Svcb => {
            let mut params = vec![];
            for x in t {
                let (k, v) = x.text.split_once('=').unwrap_or((&x.text, ""));
                let v = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v);
                let raw = unquote(&Token { text: v.into(), quoted: true })?;
                let key = from_svc_key(k)?;
                let list = || v.split(',');
                params.push((
                    key,
                    match key {
                        0 => {
                            let mut keys = list().map(from_svc_key).collect::<Result<Vec<_>>>()?;
                            keys.sort();
                            keys.iter().flat_map(|k| k.to_be_bytes()).collect()
                        }
                        1 => {
                            let (mut ids, mut rest) = (vec![vec![]], raw.iter());
                            while let Some(c) = rest.next() {
                                match c {
                                    b',' => ids.push(vec![]),
                                    b'\\' => ids.last_mut().unwrap().push(*need(rest.next(), "bad escape")?),
                                    c => ids.last_mut().unwrap().push(*c),
                                }
                            }
                            let mut b = vec![];
                            ids.iter().try_for_each(|i| string(&mut b, i))?;
                            b
                        }
                        3 => number::<u16>(v)?.to_be_bytes().to_vec(),
                        4 => list().map(|s| Ok(ip4(s)?.octets())).collect::<Result<Vec<_>>>()?.concat(),
                        5 => from_base64(v)?,
                        6 => list().map(|s| Ok(ip6(s)?.octets())).collect::<Result<Vec<_>>>()?.concat(),
                        _ => raw,
                    },
                ));
            }
            params.sort();
            for (k, v) in params {
                w.extend(k.to_be_bytes());
                w.extend(need(u16::try_from(v.len()).ok(), "parameter too long")?.to_be_bytes());
                w.extend(v);
            }
        }
        F::Ipsec | F::Amt => {
            let (a, b): (u8, u8) = (number(next(t)?)?, number(next(t)?)?);
            let kind = if f == F::Amt {
                if a > 1 || b > 127 {
                    return malformed("bad relay");
                }
                w.push(a << 7 | b);
                b
            } else {
                w.extend([a, b]);
                a
            };
            match kind {
                0 => need((next(t)? == ".").then_some(()), "bad gateway")?,
                1 => write_field(F::Ip4, t, origin, w)?,
                2 => write_field(F::Ip6, t, origin, w)?,
                3 => write_field(F::Name, t, origin, w)?,
                _ => return malformed("bad gateway type"),
            }
        }
        F::Hip => {
            let algorithm: u8 = number(next(t)?)?;
            let (hit, key) = (from_hex(next(t)?)?, from_base64(next(t)?)?);
            w.extend([need(u8::try_from(hit.len()).ok(), "tag too long")?, algorithm]);
            w.extend(need(u16::try_from(key.len()).ok(), "key too long")?.to_be_bytes());
            w.extend(hit.iter().chain(&key));
            for n in t {
                w.extend_from_slice(relative(&n.text, origin)?.wire());
            }
        }
    }
    Ok(())
}

fn parse_tokens(rtype: RrType, tokens: &[Token], origin: Option<&Name>) -> Result<RData> {
    let mut w = vec![];
    if tokens.first().is_some_and(|t| t.text == "\\#" && !t.quoted) {
        let n: usize = number(&need(tokens.get(1), "a field is missing")?.text)?;
        w = from_hex(&tokens[2..].iter().map(|t| &t.text[..]).collect::<String>())?;
        if w.len() != n {
            return malformed("the length does not match the data");
        }
        // Names inside may be in any case.
        return RData::from_message(rtype, &w, 0, n);
    }
    if rtype.fields().is_empty() {
        return malformed(format!("{rtype} is written in the notation of RFC 3597: \\# LENGTH HEX"));
    }
    let mut t = tokens.iter();
    for f in rtype.fields() {
        write_field(*f, &mut t, origin, &mut w)?;
    }
    if t.next().is_some() {
        return malformed("more fields than the type has");
    }
    RData::new(rtype, w)
}

/// One record of a master file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: Name,
    pub ttl: u32,
    pub data: RData,
}

/// Splits a master file into lines of tokens; parentheses join lines. The
/// flag tells whether the line began with a space.
fn tokenize(text: &str) -> Result<Vec<(usize, bool, Vec<Token>)>> {
    let mut out = vec![];
    let (mut line, mut depth) = (1, 0);
    let (mut start, mut blank, mut tokens): (usize, bool, Vec<Token>) = (1, false, vec![]);
    let mut it = text.chars().peekable();
    let mut fresh = true;
    while let Some(c) = it.next() {
        if fresh {
            (start, blank, fresh) = (line, c == ' ' || c == '\t', false);
        }
        match c {
            '\n' => {
                line += 1;
                if depth == 0 {
                    if !tokens.is_empty() {
                        out.push((start, blank, std::mem::take(&mut tokens)));
                    }
                    fresh = true;
                }
            }
            ' ' | '\t' | '\r' | '\u{feff}' => {}
            ';' => while it.next_if(|c| *c != '\n').is_some() {},
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            ')' => return malformed(format!("line {line}: unbalanced parenthesis")),
            c => {
                let mut quoted = c == '"';
                let mut text = String::new();
                if !quoted {
                    text.push(c);
                }
                let mut escaped = c == '\\';
                // `key="value"` is a single token.
                let mut inside = quoted;
                loop {
                    let Some(&c) = it.peek() else {
                        if inside {
                            return malformed(format!("line {line}: string without end"));
                        }
                        break;
                    };
                    let ends = matches!(c, ' ' | '\t' | '\r' | '\n' | ';' | '(' | ')');
                    if !escaped && !inside && ends {
                        break;
                    }
                    it.next();
                    if c == '\n' {
                        return malformed(format!("line {line}: string without end"));
                    }
                    if !escaped && c == '"' {
                        inside = !inside;
                        if quoted {
                            break;
                        }
                        text.push(c);
                        continue;
                    }
                    escaped = !escaped && c == '\\';
                    text.push(c);
                }
                if text.contains('"') {
                    quoted = false;
                }
                tokens.push(Token { text, quoted });
            }
        }
    }
    if depth > 0 {
        return malformed(format!("line {start}: parenthesis without end"));
    }
    if !tokens.is_empty() {
        out.push((start, blank, tokens));
    }
    Ok(out)
}

/// `TYPE TTL DATA` or `TTL TYPE DATA`, names absolute.
pub fn parse_record(s: &str) -> Result<(u32, RData)> {
    let lines = tokenize(s)?;
    let [(_, _, tokens)] = &lines[..] else { return malformed("expected one record") };
    let [a, b, data @ ..] = &tokens[..] else { return malformed("expected `TYPE TTL DATA`") };
    let (t, ttl) = if a.text.starts_with(|c: char| c.is_ascii_digit()) { (b, a) } else { (a, b) };
    Ok((parse_ttl(&ttl.text)?, parse_tokens(t.text.parse()?, data, None)?))
}

/// Parses a master file (RFC 1035, section 5; `$TTL` of RFC 2308).
pub fn parse_zone(text: &str, origin: &Name) -> Result<Vec<Entry>> {
    let (mut origin, mut default, mut owner) = (origin.clone(), None, None::<Name>);
    let mut last_ttl = None;
    let mut out = vec![];
    for (line, blank, tokens) in tokenize(text)? {
        let mut one = || -> Result<()> {
            let first = &tokens[0].text;
            if !blank && first.starts_with('$') {
                let arg = &need(tokens.get(1), "a directive needs its argument")?.text;
                match first.to_ascii_uppercase().as_str() {
                    "$ORIGIN" => origin = relative(arg, Some(&origin))?,
                    "$TTL" => default = Some(parse_ttl(arg)?),
                    d => return malformed(format!("directive {d} is not supported")),
                }
                return Ok(());
            }
            let mut i = 0;
            if !blank {
                owner = Some(relative(first, Some(&origin))?);
                i = 1;
            }
            let (mut ttl, mut class) = (None, false);
            let rtype = loop {
                let t = &need(tokens.get(i), "a record without type")?.text;
                i += 1;
                if !class && t.eq_ignore_ascii_case("IN") {
                    class = true;
                } else if let (None, Ok(x)) = (ttl, parse_ttl(t)) {
                    ttl = Some(x);
                } else {
                    break t.parse::<RrType>()?;
                }
            };
            let data = parse_tokens(rtype, &tokens[i..], Some(&origin))?;
            let minimum = data.soa_numbers().map(|n| n.1);
            let ttl = need(ttl.or(default).or(last_ttl).or(minimum), "no TTL, and no $TTL before")?;
            last_ttl = Some(ttl);
            let name = need(owner.clone(), "a record without owner")?;
            out.push(Entry { name, ttl, data });
            Ok(())
        };
        one().map_err(|e| Error::Malformed(format!("line {line}: {}", e.detail())))?;
    }
    Ok(out)
}
