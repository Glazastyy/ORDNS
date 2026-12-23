//! Transaction signatures (RFC 8945) for zone transfers.
//!
//! Servers may leave messages of a long transfer unsigned, as long as a later
//! signature covers them (section 5.3.1). The verifier of hickory wants every
//! message signed; this one follows the RFC.

use anyhow::{bail, ensure, Context, Result};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};

const TSIG: u16 = 250;
const ANY: u16 = 255;
const HEADER: usize = 12;
const FUDGE: u16 = 300;
/// Unsigned messages in a row that a receiver must tolerate.
const MAX_UNSIGNED: usize = 99;

/// Transfer key: `[algorithm:]name:base64`, as `dig -y` takes it.
#[derive(Clone)]
pub struct TransferKey {
    algorithm: Algorithm,
    /// Lower case, wire format.
    name: Vec<u8>,
    secret: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Algorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl Algorithm {
    fn name(self) -> Vec<u8> {
        wire(match self {
            Algorithm::Sha256 => "hmac-sha256",
            Algorithm::Sha384 => "hmac-sha384",
            Algorithm::Sha512 => "hmac-sha512",
        })
        .expect("constant")
    }
}

impl std::str::FromStr for TransferKey {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        let (algorithm, name, key) = match parts[..] {
            [n, k] => ("hmac-sha256", n, k),
            [a, n, k] => (a, n, k),
            _ => bail!("expected `[algorithm:]name:base64`"),
        };
        let algorithm = match algorithm {
            "hmac-sha256" => Algorithm::Sha256,
            "hmac-sha384" => Algorithm::Sha384,
            "hmac-sha512" => Algorithm::Sha512,
            other => bail!("unsupported TSIG algorithm {other}"),
        };
        Ok(TransferKey { algorithm, name: wire(name)?, secret: base64(key)? })
    }
}

fn wire(name: &str) -> Result<Vec<u8>> {
    let mut out = vec![];
    for l in name.trim_end_matches('.').split('.') {
        ensure!((1..64).contains(&l.len()), "invalid key name");
        out.push(l.len() as u8);
        out.extend(l.to_ascii_lowercase().bytes());
    }
    out.push(0);
    Ok(out)
}

fn base64(s: &str) -> Result<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("the key is not base64"),
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    ensure!(!out.is_empty(), "empty key");
    Ok(out)
}

impl TransferKey {
    fn mac(&self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as Mac>::new_from_slice(key).expect("any length");
            parts.iter().for_each(|p| m.update(p));
            m.finalize().into_bytes().to_vec()
        }
        match self.algorithm {
            Algorithm::Sha256 => run::<Hmac<Sha256>>(&self.secret, parts),
            Algorithm::Sha384 => run::<Hmac<Sha384>>(&self.secret, parts),
            Algorithm::Sha512 => run::<Hmac<Sha512>>(&self.secret, parts),
        }
    }

    /// The TSIG variables of section 4.3.3.
    fn variables(&self, timers: &[u8], error: u16, other: &[u8]) -> Vec<u8> {
        let mut v = self.name.clone();
        v.extend(ANY.to_be_bytes());
        v.extend([0; 4]);
        v.extend(self.algorithm.name());
        v.extend(timers);
        v.extend(error.to_be_bytes());
        v.extend((other.len() as u16).to_be_bytes());
        v.extend(other);
        v
    }

    /// Signs `query`, and returns what verifies the answers to it.
    pub fn sign(&self, query: &mut Vec<u8>, now: u64) -> Verifier {
        let timers = [&now.to_be_bytes()[2..], &FUDGE.to_be_bytes()].concat();
        let mac = self.mac(&[query, &self.variables(&timers, 0, &[])]);
        let id = [query[0], query[1]];
        let mut data = [self.algorithm.name(), timers].concat();
        data.extend((mac.len() as u16).to_be_bytes());
        data.extend(&mac);
        data.extend(id);
        data.extend([0; 4]);
        query.extend(&self.name);
        query.extend([TSIG, ANY].map(u16::to_be_bytes).concat());
        query.extend([0; 4]);
        query.extend((data.len() as u16).to_be_bytes());
        query.extend(data);
        let count = u16::from_be_bytes([query[10], query[11]]) + 1;
        query[10..12].copy_from_slice(&count.to_be_bytes());
        Verifier { key: self.clone(), previous: mac, pending: vec![], unsigned: 0, first: true, time: 0 }
    }
}

/// Follows a sequence of answers. Nothing in it is authentic before a message
/// for which [`Verifier::check`] returned `true`; then everything is.
pub struct Verifier {
    key: TransferKey,
    previous: Vec<u8>,
    /// Unsigned messages since the last signature.
    pending: Vec<u8>,
    unsigned: usize,
    first: bool,
    time: u64,
}

impl Verifier {
    pub fn check(&mut self, message: &[u8], now: u64) -> Result<bool> {
        let Some((at, t)) = Signature::find(message)? else {
            ensure!(!self.first, "the answer is not signed");
            self.unsigned += 1;
            ensure!(self.unsigned <= MAX_UNSIGNED, "too many unsigned messages");
            self.pending.extend(message);
            return Ok(false);
        };
        ensure!(
            t.owner == self.key.name && t.algorithm == self.key.algorithm.name(),
            "signed with another key"
        );
        ensure!(t.error == 0, "the server reports TSIG error {}", t.error);
        // As it was before signing.
        let mut plain = message[..at].to_vec();
        plain[..2].copy_from_slice(&t.id);
        let count = u16::from_be_bytes([plain[10], plain[11]]) - 1;
        plain[10..12].copy_from_slice(&count.to_be_bytes());
        let tail =
            if self.first { self.key.variables(&t.timers, t.error, &t.other) } else { t.timers.clone() };
        let length = (self.previous.len() as u16).to_be_bytes();
        let mac = self.key.mac(&[&length, &self.previous, &self.pending, &plain, &tail]);
        // No truncated codes.
        let equal: bool = subtle::ConstantTimeEq::ct_eq(&mac[..], &t.mac[..]).into();
        ensure!(equal, "invalid signature");
        let time = t.timers[..6].iter().fold(0, |a, b| a << 8 | u64::from(*b));
        let fudge = u64::from(u16::from_be_bytes([t.timers[6], t.timers[7]]));
        ensure!(time >= self.time && time.abs_diff(now) <= fudge, "signature from another time");
        self.previous = mac;
        self.pending.clear();
        (self.unsigned, self.first, self.time) = (0, false, time);
        Ok(true)
    }
}

struct Signature {
    owner: Vec<u8>,
    algorithm: Vec<u8>,
    /// Time signed and fudge.
    timers: Vec<u8>,
    mac: Vec<u8>,
    id: [u8; 2],
    error: u16,
    other: Vec<u8>,
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let r = self.b.get(self.at..self.at + n).context("truncated message")?;
        self.at += n;
        Ok(r)
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    /// A name in lower case, with compression undone.
    fn name(&mut self) -> Result<Vec<u8>> {
        let (mut out, mut at, mut end) = (vec![], self.at, None);
        loop {
            let n = *self.b.get(at).context("truncated name")? as usize;
            match n {
                0 => {
                    out.push(0);
                    self.at = end.unwrap_or(at + 1);
                    return Ok(out);
                }
                1..=63 => {
                    let l = self.b.get(at + 1..at + 1 + n).context("truncated name")?;
                    out.push(n as u8);
                    out.extend(l.to_ascii_lowercase());
                    at += 1 + n;
                }
                0xc0.. => {
                    let low = *self.b.get(at + 1).context("truncated name")? as usize;
                    end.get_or_insert(at + 2);
                    let to = (n & 0x3f) << 8 | low;
                    // Only backwards, hence never in circles.
                    ensure!(to < at, "invalid compression");
                    at = to;
                }
                _ => bail!("invalid label"),
            }
            ensure!(out.len() < 255, "name too long");
        }
    }
}

impl Signature {
    /// The TSIG record, which must be the last one, and where it begins.
    fn find(message: &[u8]) -> Result<Option<(usize, Signature)>> {
        ensure!(message.len() >= HEADER, "truncated message");
        let count = |i: usize| u16::from_be_bytes([message[i], message[i + 1]]) as usize;
        let mut r = Reader { b: message, at: HEADER };
        for _ in 0..count(4) {
            r.name()?;
            r.take(4)?;
        }
        let records = count(6) + count(8) + count(10);
        for i in 1..=records {
            let start = r.at;
            let owner = r.name()?;
            let (rtype, class) = (r.u16()?, r.u16()?);
            let ttl = r.take(4)?;
            let n = r.u16()? as usize;
            let end = r.at + n;
            if rtype != TSIG {
                r.take(n)?;
                continue;
            }
            ensure!(i == records && count(10) > 0 && class == ANY && ttl == [0; 4], "misplaced signature");
            let algorithm = r.name()?;
            let timers = r.take(8)?.to_vec();
            let n = r.u16()? as usize;
            let mac = r.take(n)?.to_vec();
            let id = r.take(2)?.try_into().unwrap();
            let error = r.u16()?;
            let n = r.u16()? as usize;
            let other = r.take(n)?.to_vec();
            ensure!(r.at == end && end == message.len(), "malformed signature");
            return Ok(Some((start, Signature { owner, algorithm, timers, mac, id, error, other })));
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn message(id: u16, n: u8) -> Vec<u8> {
        let mut m = id.to_be_bytes().to_vec();
        m.extend([0x84, 0, 0, 1, 0, 1, 0, 0, 0, 0]);
        m.extend(b"\x01e\x07example\x00\x00\xfc\x00\x01");
        // The owner is a pointer to the question.
        m.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, n]);
        m
    }

    /// Plays the server, signing the messages marked `true`.
    fn answers(key: &TransferKey, request_mac: &[u8], v: &[(u8, bool)], time: u64) -> Vec<Vec<u8>> {
        let (mut previous, mut pending, mut first) = (request_mac.to_vec(), vec![], true);
        let one = |(n, signed): &(u8, bool)| {
            let mut m = message(7, *n);
            if !*signed {
                pending.extend(&m);
                return m;
            }
            let timers = [&time.to_be_bytes()[2..], &FUDGE.to_be_bytes()].concat();
            let tail = if first { key.variables(&timers, 0, &[]) } else { timers.clone() };
            let length = (previous.len() as u16).to_be_bytes();
            let mac = key.mac(&[&length, &previous, &pending, &m, &tail]);
            let mut data = [key.algorithm.name(), timers].concat();
            data.extend((mac.len() as u16).to_be_bytes());
            data.extend(&mac);
            data.extend([0, 7, 0, 0, 0, 0]);
            m.extend(&key.name);
            m.extend([0, 250, 0, 255, 0, 0, 0, 0]);
            m.extend((data.len() as u16).to_be_bytes());
            m.extend(data);
            m[11] = 1;
            (previous, first) = (mac, false);
            pending.clear();
            m
        };
        v.iter().map(one).collect()
    }

    fn begin(key: &TransferKey) -> (Verifier, Vec<u8>) {
        let v = key.sign(&mut message(7, 0), NOW);
        let mac = v.previous.clone();
        (v, mac)
    }

    #[test]
    fn sequences_with_unsigned_messages() {
        for alg in ["", "hmac-sha384:", "hmac-sha512:"] {
            let key: TransferKey = format!("{alg}Transfer.Key:aGVsbG8=").parse().unwrap();
            let shape = [(1, true), (2, false), (3, false), (4, true), (5, true)];
            let (mut v, mac) = begin(&key);
            let good = answers(&key, &mac, &shape, NOW);
            let got: Vec<bool> = good.iter().map(|m| v.check(m, NOW).unwrap()).collect();
            assert_eq!(got, shape.map(|s| s.1));

            // Any changed octet, in any message, is noticed by the end.
            for i in 0..good.len() {
                for at in 0..good[i].len() {
                    let mut bad = good.clone();
                    bad[i][at] ^= 1;
                    let (mut v, _) = begin(&key);
                    v.previous = mac.clone();
                    // As the caller does: the last one must be signed.
                    let all = bad.iter().try_fold(false, |_, m| v.check(m, NOW));
                    // Except the ID of signed ones, which relays may change.
                    let harmless = shape[i].1 && at < 2;
                    assert!(!matches!(all, Ok(true)) || harmless, "message {i}, octet {at}");
                }
            }
            // Omitted or reordered messages, too.
            for order in [vec![0, 1, 3], vec![0, 2, 1, 3], vec![1, 0], vec![0, 4]] {
                let (mut v, _) = begin(&key);
                v.previous = mac.clone();
                assert!(order.iter().try_for_each(|i| v.check(&good[*i], NOW).map(drop)).is_err());
            }
        }
    }

    #[test]
    fn limits() {
        let key: TransferKey = "k:aGVsbG8=".parse().unwrap();
        let other: TransferKey = "k:aGVsbG9v".parse().unwrap();
        let (mut v, mac) = begin(&key);
        assert!(v.check(&message(7, 1), NOW).is_err(), "the first must be signed");
        assert!(v.check(&answers(&other, &mac, &[(1, true)], NOW)[0], NOW).is_err());
        assert!(v.check(&answers(&key, &mac, &[(1, true)], NOW - 301)[0], NOW).is_err());
        let shape: Vec<_> = std::iter::once((1, true)).chain((0..100).map(|i| (i, false))).collect();
        let m = answers(&key, &mac, &shape, NOW);
        assert!(m[..100].iter().all(|m| v.check(m, NOW).is_ok()));
        assert!(v.check(&m[100], NOW).is_err());
    }

    #[test]
    fn keys_as_other_tools_write_them() {
        assert_eq!(base64("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        for bad in ["k", "hmac-md5:k:aGVsbG8=", "k:!!", "k:", ":aGVsbG8="] {
            assert!(bad.parse::<TransferKey>().is_err(), "{bad}");
        }
    }
}
