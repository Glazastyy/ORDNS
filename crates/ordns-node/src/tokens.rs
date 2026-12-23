//! Blind single-use evaluation tokens (section 11.3), after the privately
//! verifiable tokens of Privacy Pass.
//!
//! Every evaluator issues and redeems its own tokens under its own key, and
//! its index is part of the token input, so a token can neither be spent at
//! two evaluators nor count against another one's budget. Issuance is blind:
//! the redeemed token cannot be linked to the address it was issued to.

use anyhow::Context;
use ordns_core::cbor::Cbor;
use ordns_core::publish::random32;
use ordns_core::tvoprf::*;
use ordns_core::types::DAY;
use ordns_core::{cbor_struct, Error, Result};
use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

/// Tokens issued per request at most.
pub use ordns_core::batch::MAX_BATCH;
/// Tokens of the previous day remain spendable this long after midnight UTC.
const GRACE: u64 = 3600;

cbor_struct! {
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token { pub epoch: u64, pub nonce: [u8; 32], pub output: [u8; 64] }
}

fn input(network_id: &str, evaluator: u64, epoch: u64, nonce: &[u8; 32]) -> Vec<u8> {
    // Hashing keeps this input disjoint from any name's PRF input.
    ordns_core::hash_labelled!("ORNS/token/v1", &network_id.to_owned(), &evaluator, &epoch, nonce).to_vec()
}

fn single(public_key: [u8; 32]) -> EvaluatorSet {
    EvaluatorSet { generation: 0, sharing_epoch: 0, threshold: 1, public_key, share_keys: vec![public_key] }
}

/// Evaluator side.
pub struct TokenIssuer {
    network_id: String,
    evaluator: u64,
    key: KeyShare,
    spent: Mutex<BTreeMap<u64, HashSet<[u8; 32]>>>,
    /// Append-only `epoch nonce` lines: a restart must not revive tokens.
    journal: Option<PathBuf>,
}

pub fn token_key(secret: &[u8; 32]) -> Result<KeyShare> {
    Ok(KeyShare { index: 1, generation: 0, sharing_epoch: 0, secret: decode_scalar(secret)? })
}

impl TokenIssuer {
    pub fn new(
        network_id: String,
        evaluator: u64,
        key: KeyShare,
        journal: Option<PathBuf>,
    ) -> anyhow::Result<Self> {
        let mut spent: BTreeMap<u64, HashSet<[u8; 32]>> = BTreeMap::new();
        if let Some(p) = journal.as_ref().filter(|p| p.exists()) {
            for l in std::fs::read_to_string(p)?.lines() {
                // A torn last line belongs to a token that was never honoured.
                let Some((e, n)) = l.split_once(' ') else { continue };
                if let (Ok(e), Ok(n)) = (e.parse(), crate::config::hex32(n)) {
                    spent.entry(e).or_default().insert(n);
                }
            }
        }
        Ok(TokenIssuer { network_id, evaluator, key, spent: Mutex::new(spent), journal })
    }

    pub fn issue(&self, blinded: &[[u8; 32]]) -> Result<Vec<PartialEval>> {
        if blinded.is_empty() || blinded.len() > MAX_BATCH {
            return Err(Error::Malformed("token batch size".into()));
        }
        blinded.iter().map(|b| self.key.evaluate(b)).collect()
    }

    pub fn redeem(&self, token: &[u8], now: u64) -> Result<()> {
        let t = Token::from_cbor(token)?;
        let today = now / DAY;
        let open = |e: u64| e == today || (e + 1 == today && now % DAY < GRACE);
        if !open(t.epoch) {
            return Err(Error::Expired("token".into()));
        }
        let x = input(&self.network_id, self.evaluator, t.epoch, &t.nonce);
        let u = hash_to_group(&x) * self.key.secret;
        let expected = finalize_unblinded(&x, &encode_point(&u));
        // Constant time: comparing hashes of the values leaks nothing useful.
        let h = |b: &[u8; 64]| ordns_core::hash::sha256(b);
        if h(&expected) != h(&t.output) {
            return Err(Error::InvalidProof("token".into()));
        }
        let mut spent = self.spent.lock().unwrap();
        if spent.keys().next().is_some_and(|e| !open(*e) && *e < today) {
            spent.retain(|e, _| open(*e));
            self.rewrite(&spent).map_err(storage)?;
        }
        if !spent.entry(t.epoch).or_default().insert(t.nonce) {
            return Err(Error::QuotaExhausted);
        }
        if let Some(p) = &self.journal {
            let line = format!("{} {}\n", t.epoch, hex::encode(t.nonce));
            let f = std::fs::OpenOptions::new().create(true).append(true).open(p);
            f.and_then(|mut f| f.write_all(line.as_bytes())).map_err(|e| storage(e.into()))?;
        }
        Ok(())
    }

    fn rewrite(&self, spent: &BTreeMap<u64, HashSet<[u8; 32]>>) -> anyhow::Result<()> {
        let Some(p) = &self.journal else { return Ok(()) };
        let lines: String = spent
            .iter()
            .flat_map(|(e, s)| s.iter().map(move |n| format!("{e} {}\n", hex::encode(n))))
            .collect();
        crate::config::write_file(p, lines.as_bytes(), true).context("token journal")
    }
}

fn storage(e: anyhow::Error) -> Error {
    Error::Unavailable(format!("storage: {e:#}"))
}

/// Client side of one issuance: blinded nonces awaiting evaluation.
pub struct Pending(Vec<(u64, [u8; 32], Blinding)>);

impl Pending {
    pub fn new(network_id: &str, evaluator: u64, epoch: u64, n: usize) -> Self {
        let one = |_| {
            let nonce = random32();
            (epoch, nonce, Blinding::new(input(network_id, evaluator, epoch, &nonce)))
        };
        Pending((0..n.min(MAX_BATCH)).map(one).collect())
    }
    pub fn blinded(&self) -> Vec<[u8; 32]> {
        self.0.iter().map(|p| p.2.blinded).collect()
    }
    /// Checks that every token was made with the published key: a distinct
    /// key per client would make tokens linkable.
    pub fn finish(self, public_key: [u8; 32], parts: &[PartialEval]) -> Result<Vec<Token>> {
        if parts.len() != self.0.len() {
            return Err(Error::Malformed("token batch size".into()));
        }
        let set = single(public_key);
        let one = |((epoch, nonce, b), p): ((u64, [u8; 32], Blinding), &PartialEval)| {
            let e = combine(&set, &b.blinded, std::slice::from_ref(p))?;
            Ok(Token { epoch, nonce, output: finalize(&b.x, &b.r, &e) })
        };
        self.0.into_iter().zip(parts).map(one).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_single_use_and_bound_to_their_evaluator() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Some(dir.path().join("spent"));
        let secret = || token_key(&[3; 32].map(|b: u8| b)).unwrap();
        let (now, day) = (20_000 * DAY + 5000, 20_000);
        let issuer = |i, j: &Option<PathBuf>| TokenIssuer::new("t".into(), i, secret(), j.clone()).unwrap();
        let one = issuer(1, &journal);
        let get = |epoch| {
            let p = Pending::new("t", 1, epoch, 3);
            let parts = one.issue(&p.blinded()).unwrap();
            p.finish(secret().public(), &parts).unwrap()
        };
        let t: Vec<_> = get(day).iter().map(Cbor::to_cbor).collect();
        one.redeem(&t[0], now).unwrap();
        assert_eq!(one.redeem(&t[0], now), Err(Error::QuotaExhausted));
        // Even after a restart, and never at another evaluator, even one
        // that happens to use the same key.
        assert_eq!(issuer(1, &journal).redeem(&t[0], now), Err(Error::QuotaExhausted));
        assert!(matches!(issuer(2, &None).redeem(&t[1], now), Err(Error::InvalidProof(_))));
        assert!(matches!(one.redeem(&t[1], now + DAY), Err(Error::Expired(_))));
        one.redeem(&t[1], now + DAY - 4000).unwrap();
        assert!(matches!(one.redeem(&get(day + 1)[0].to_cbor(), now), Err(Error::Expired(_))));
        // A key other than the published one is noticed.
        let p = Pending::new("t", 1, day, 1);
        let mut other = [0u8; 32];
        other[0] = 9;
        let parts = vec![token_key(&other).unwrap().evaluate(&p.blinded()[0]).unwrap()];
        assert!(p.finish(secret().public(), &parts).is_err());
    }
}
