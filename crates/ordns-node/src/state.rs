//! Deterministic execution of the global state (section 8).

use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::hash::{sha256, Hash, ZERO};
use ordns_core::hierarchy::{root_apply, RootZone, TopLevel};
use ordns_core::log::Frontier;
use ordns_core::manifest::*;
use ordns_core::publish::publish_statement;
use ordns_core::relation::{RevokeStatement, Statement};
use ordns_core::smt::{value_digest, Smt, RECORDS, REVOKED, SPENT};
use ordns_core::types::*;
use ordns_core::{Error, Result};
use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Mutex};

/// Verifies proofs under whatever backend the manifest in force demands, and
/// remembers what it has verified: the same transaction is checked on
/// submission, in the proposal and on commit.
pub struct Verifier {
    allow_insecure: bool,
    seen: Mutex<HashSet<Hash>>,
}

impl Verifier {
    pub fn new(allow_insecure: bool) -> Self {
        Verifier { allow_insecure, seen: Mutex::default() }
    }
    /// Can this build verify proofs for a network configured by `m`?
    pub fn supports(&self, m: &Manifest) -> Result<()> {
        ordns_zkp::from_manifest(&m.proof_system, &m.circuit_id, self.allow_insecure).map(|_| ())
    }
    fn verify(&self, m: &Manifest, s: &Statement, proof: &Bytes) -> Result<()> {
        let key = ordns_core::hash_labelled!("ORDNS/verified-cache", &m.circuit_id, s, proof);
        if self.seen.lock().unwrap().contains(&key) {
            return Ok(());
        }
        ordns_zkp::from_manifest(&m.proof_system, &m.circuit_id, self.allow_insecure)?.verify(s, &proof.0)?;
        let mut seen = self.seen.lock().unwrap();
        if seen.len() > 100_000 {
            seen.clear();
        }
        seen.insert(key);
        Ok(())
    }
}

#[derive(Default)]
pub struct Collected {
    pub objects: Vec<Hash>,
    pub nullifiers: Vec<Hash>,
    pub revocations: Vec<Hash>,
}

/// State after some finalized height. Cloning is cheap: maps are persistent.
#[derive(Clone)]
pub struct State {
    pub tip: Checkpoint,
    /// Configuration in force for the *next* height.
    pub manifest: Arc<Manifest>,
    /// Root of `manifest`'s issuer map, cached.
    issuer_root: Hash,
    /// Top-level domains, and the number of changes made to them.
    pub root_zone: RootZone,
    pub root_serial: u64,
    pub records: Smt<Arc<Envelope>>,
    /// Nullifier -> quota epoch.
    pub spent: Smt<u64>,
    /// Revocation id -> effective time.
    pub revoked: Smt<u64>,
    pub frontier: Frontier,
    /// Recent checkpoints a proof may be anchored to.
    pub anchors: Arc<BTreeMap<u64, CheckpointBody>>,
    /// What the last transition garbage-collected.
    pub collected: Arc<Collected>,
}

impl State {
    pub fn genesis(m: Manifest) -> Result<Self> {
        m.validate()?;
        let tip = genesis_checkpoint(&m);
        Ok(State {
            issuer_root: m.issuer_map().root(),
            root_zone: m.root_zone()?,
            root_serial: 0,
            manifest: Arc::new(m),
            records: Smt::new(&RECORDS),
            spent: Smt::new(&SPENT),
            revoked: Smt::new(&REVOKED),
            frontier: Frontier::default(),
            anchors: Arc::new(BTreeMap::new()),
            collected: Arc::default(),
            tip,
        })
    }

    pub fn height(&self) -> u64 {
        self.tip.height()
    }

    pub fn insert_record(&mut self, e: Envelope) {
        let d = e.digest();
        self.records.insert(e.index, d, Arc::new(e));
    }
    pub fn insert_spent(&mut self, nullifier: Hash, epoch: u64) {
        self.spent.insert(nullifier, value_digest(&epoch), epoch);
    }
    pub fn insert_revoked(&mut self, id: Hash, effective: u64) {
        self.revoked.insert(id, value_digest(&effective), effective);
    }

    /// Validates one transaction as if committed next at time `now`.
    pub fn check_tx(&self, tx: &Tx, now: u64, v: &Verifier) -> Result<()> {
        self.clone().apply(tx, now, v, &mut None)
    }

    fn check_put(&self, e: &Envelope, proof: &Bytes, now: u64, v: &Verifier) -> Result<()> {
        // Cheap checks first, so junk never reaches the proof verifier.
        let (m, p) = (&*self.manifest, &self.manifest.params);
        if e.version != VERSION || e.suite_id != SUITE_ID {
            return Err(Error::UnsupportedSuite);
        }
        if e.network_id != m.network_id {
            return Err(Error::Malformed("wrong network".into()));
        }
        if e.generation != m.evaluators.generation {
            return Err(Error::Conflict("not the current key generation".into()));
        }
        let class = (e.ciphertext.0.len() as u64).wrapping_sub(ordns_core::record::TAG_LEN as u64);
        if !p.size_classes.contains(&class) || proof.0.len() as u64 > p.max_proof_size {
            return Err(Error::Malformed("size outside the allowed classes".into()));
        }
        if sha256(&proof.0) != e.proof_hash {
            return Err(Error::Malformed("envelope commits to another proof".into()));
        }
        if !e.expires_bucket.is_multiple_of(p.expiry_bucket) {
            return Err(Error::Malformed("expiry not aligned to its bucket".into()));
        }
        if e.expires_bucket <= now {
            return Err(Error::Expired("envelope already expired".into()));
        }
        if e.expires_bucket - now > p.max_lease {
            return Err(Error::Malformed("lease too long".into()));
        }
        let today = now / DAY;
        let in_grace = e.quota_epoch.checked_add(1) == Some(today) && now % DAY < p.epoch_grace;
        if e.quota_epoch != today && !in_grace {
            return Err(Error::Expired("quota epoch not open".into()));
        }
        if self.spent.get(&e.nullifier).is_some() {
            return Err(Error::QuotaExhausted);
        }
        // Compare-and-swap. An expired object keeps its version until it is
        // garbage-collected, after which the index starts over.
        match self.records.get(&e.index) {
            None if is_creation(e.serial, &e.previous_hash) => {}
            None => return Err(Error::Conflict("no such object".into())),
            Some(cur) => {
                if cur.serial.checked_add(1) != Some(e.serial) || cur.digest() != e.previous_hash {
                    return Err(Error::Conflict(format!("current serial is {}", cur.serial)));
                }
            }
        }
        let stale = |s: &str| Err(Error::StaleCheckpoint(s.into()));
        let Some(anchor) = self.anchors.get(&e.anchor_height) else {
            return stale("unknown anchor height");
        };
        if now.saturating_sub(anchor.commit_time) > p.anchor_max_age {
            return stale("anchor too old");
        }
        if anchor.revocation_root != self.revoked.root() || anchor.issuer_root != self.issuer_root {
            return stale("governance or revocation state changed since the anchor");
        }
        v.verify(m, &publish_statement(m, anchor, e.header()), proof)
    }

    fn apply(&mut self, tx: &Tx, now: u64, v: &Verifier, next: &mut Option<Manifest>) -> Result<()> {
        match tx {
            Tx::Put { envelope: e, proof } => {
                self.check_put(e, proof, now, v)?;
                self.insert_spent(e.nullifier, e.quota_epoch);
                self.insert_record(e.clone());
            }
            Tx::Revoke { event, proof } => {
                let m = &*self.manifest;
                if event.network_id != m.network_id {
                    return Err(Error::Malformed("wrong network".into()));
                }
                // Presence in the map means "revoked", so an event may not
                // enter it before taking effect.
                if event.effective_time > now {
                    return Err(Error::Malformed("revocation not yet effective".into()));
                }
                if self.revoked.get(&event.revocation_id).is_some() {
                    return Err(Error::Conflict("already revoked".into()));
                }
                if proof.0.len() as u64 > m.params.max_proof_size {
                    return Err(Error::Malformed("proof too large".into()));
                }
                let s = Statement::Revoke(RevokeStatement {
                    circuit_version: m.circuit_version,
                    event: event.clone(),
                    issuer_root: self.issuer_root,
                });
                v.verify(m, &s, proof)?;
                self.insert_revoked(event.revocation_id, event.effective_time);
            }
            Tx::Governance(sm) => {
                if next.is_some() {
                    return Err(Error::Conflict("one configuration change per height".into()));
                }
                sm.verify_successor(&self.manifest)?;
                v.supports(&sm.manifest)?;
                *next = Some(sm.manifest.clone());
            }
            Tx::Root(c) => {
                c.verify(&self.manifest, self.root_serial)?;
                let mut z = self.root_zone.clone();
                root_apply(&mut z, &c.change.changes)?;
                (self.root_zone, self.root_serial) = (z, c.change.serial);
            }
        }
        Ok(())
    }

    /// Deterministic removal of long-expired objects, closed quota epochs and
    /// revocations of grants that can no longer be valid.
    /// Scanning is linear, so it runs only when time crosses an expiry bucket.
    fn collect(&mut self, now: u64) {
        self.collected = Arc::default();
        let p = &self.manifest.params;
        if now / p.expiry_bucket == self.tip.body.commit_time / p.expiry_bucket {
            return;
        }
        let dead: Vec<Hash> = self
            .records
            .iter()
            .filter(|(_, _, e)| e.expires_bucket.saturating_add(p.retention) <= now)
            .map(|(k, _, _)| *k)
            .collect();
        let closed: Vec<Hash> = self
            .spent
            .iter()
            .filter(|(_, _, e)| (**e + 1) * DAY + p.epoch_grace <= now)
            .map(|(k, _, _)| *k)
            .collect();
        let moot: Vec<Hash> = self
            .revoked
            .iter()
            .filter(|(_, _, t)| {
                t.saturating_add(p.max_grant_lifetime).saturating_add(p.retention + p.freshness) <= now
            })
            .map(|(k, _, _)| *k)
            .collect();
        moot.iter().for_each(|k| {
            self.revoked.remove(k);
        });
        dead.iter().for_each(|k| {
            self.records.remove(k);
        });
        closed.iter().for_each(|k| {
            self.spent.remove(k);
        });
        self.collected = Arc::new(Collected { objects: dead, nullifiers: closed, revocations: moot });
    }

    fn seal(mut self, txs: Vec<Tx>, next: Option<Manifest>, now: u64) -> (State, Delta) {
        let delta = Delta { height: self.height() + 1, txs };
        let delta_hash = delta.digest();
        self.frontier.append(&delta_hash);
        let body = CheckpointBody {
            version: VERSION,
            network_id: self.manifest.network_id.clone(),
            height: delta.height,
            parent_checkpoint_hash: self.tip.body.digest(),
            commit_time: now,
            configuration_id: self.manifest.digest(),
            generation: self.manifest.evaluators.generation,
            record_root: self.records.root(),
            spent_root: self.spent.root(),
            revocation_root: self.revoked.root(),
            issuer_root: self.issuer_root,
            root_zone: self.root_zone.root(),
            root_serial: self.root_serial,
            log_root: self.frontier.root(),
            delta_hash,
        };
        let mut anchors = (*self.anchors).clone();
        anchors.insert(body.height, body.clone());
        let oldest = now.saturating_sub(self.manifest.params.anchor_max_age);
        anchors.retain(|_, a| a.commit_time >= oldest);
        self.anchors = Arc::new(anchors);
        if let Some(m) = next {
            self.issuer_root = m.issuer_map().root();
            self.manifest = Arc::new(m);
        }
        self.tip =
            Checkpoint { body, quorum_certificate: QuorumCertificate { round: 0, signatures: vec![] } };
        (self, delta)
    }

    /// Executes a full delta; any invalid transaction invalidates it.
    pub fn execute(&self, txs: &[Tx], now: u64, v: &Verifier) -> Result<State> {
        if now <= self.tip.body.commit_time {
            return Err(Error::Malformed("commit time must increase".into()));
        }
        if txs.len() as u64 > self.manifest.params.max_block_txs {
            return Err(Error::Malformed("too many transactions".into()));
        }
        let (mut s, mut next) = (self.clone(), None);
        s.collect(now);
        for t in txs {
            s.apply(t, now, v, &mut next)?;
        }
        Ok(s.seal(txs.to_vec(), next, now).0)
    }

    /// Builds the next block from candidate transactions, skipping invalid
    /// ones (for instance the losers of a concurrent update).
    pub fn build(&self, candidates: impl IntoIterator<Item = Tx>, now: u64, v: &Verifier) -> (State, Delta) {
        let (mut s, mut next, mut txs) = (self.clone(), None, vec![]);
        s.collect(now);
        for t in candidates {
            if txs.len() as u64 >= self.manifest.params.max_block_txs {
                break;
            }
            // `apply` mutates only after every check has passed.
            if s.apply(&t, now, v, &mut next).is_ok() {
                txs.push(t);
            }
        }
        s.seal(txs, next, now)
    }

    /// Applies a finalized height received from anywhere, trusting nothing:
    /// certificate, parent link, every proof and every resulting root.
    pub fn apply_finalized(&self, cp: &Checkpoint, delta: &Delta, v: &Verifier) -> Result<State> {
        if cp.height() != self.height() + 1 || delta.height != cp.height() {
            return Err(Error::Conflict("not the next height".into()));
        }
        cp.verify(&self.manifest)?;
        let mut s = self.execute(&delta.txs, cp.body.commit_time, v)?;
        if s.tip.body != cp.body {
            return Err(Error::InvalidProof("roots diverge from the finalized checkpoint".into()));
        }
        s.tip = cp.clone();
        Ok(s)
    }

    /// The root zone as a list.
    pub fn top_level(&self) -> Vec<TopLevel> {
        let all = self.root_zone.iter();
        all.map(|(_, _, e)| TopLevel { name: e.0.clone(), delegation: Some(e.1.clone()) }).collect()
    }

    /// Entries of the snapshot partition with the given first octet.
    pub fn shard(&self, prefix: u8) -> Vec<Envelope> {
        self.records.iter().filter(|(k, _, _)| k[0] == prefix).map(|(_, _, e)| (**e).clone()).collect()
    }
}

/// Rebuilds a state from untrusted parts and accepts it only if every root
/// equals the finalized one (section 8.3, step 3).
#[allow(clippy::too_many_arguments)] // Each part of a state is one.
pub fn restore(
    tip: Checkpoint,
    manifest: Manifest,
    top_level: &[TopLevel],
    records: impl IntoIterator<Item = Envelope>,
    spent: impl IntoIterator<Item = (Hash, u64)>,
    revoked: impl IntoIterator<Item = (Hash, u64)>,
    log: &[Hash],
    anchors: Vec<CheckpointBody>,
) -> Result<State> {
    let mut s = State::genesis(manifest)?;
    s.root_zone = RootZone::default();
    root_apply(&mut s.root_zone, top_level)?;
    s.root_serial = tip.body.root_serial;
    records.into_iter().for_each(|e| s.insert_record(e));
    spent.into_iter().for_each(|(k, e)| s.insert_spent(k, e));
    revoked.into_iter().for_each(|(k, t)| s.insert_revoked(k, t));
    log.iter().for_each(|d| s.frontier.append(d));
    // Anchors are authenticated backwards through the parent hashes.
    let mut expect = tip.body.digest();
    for a in anchors.iter().rev() {
        if a.digest() != expect {
            return Err(Error::InvalidProof("snapshot: broken anchor chain".into()));
        }
        expect = a.parent_checkpoint_hash;
    }
    s.anchors = Arc::new(anchors.into_iter().map(|a| (a.height, a)).collect());
    let b = &tip.body;
    let expected_log = if b.height == 0 { ordns_core::log::empty_root() } else { s.frontier.root() };
    if s.records.root() != b.record_root
        || s.spent.root() != b.spent_root
        || s.revoked.root() != b.revocation_root
        || s.root_zone.root() != b.root_zone
        || s.frontier.size() != b.height
        || expected_log != b.log_root
        || (b.height > 0 && log.last() != Some(&b.delta_hash))
        || (b.height == 0 && b.delta_hash != ZERO)
    {
        return Err(Error::InvalidProof("snapshot: roots diverge from the checkpoint".into()));
    }
    s.tip = tip;
    Ok(s)
}

/// Encoded size, used to bound proposals.
pub fn tx_size(t: &Tx) -> usize {
    t.to_cbor().len()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn empty() -> State {
        let s =
            ordns_core::dkg::Session { network_id: "t".into(), generation: 1, sharing_epoch: 0, n: 1, t: 1 };
        let k = [1; 32];
        let m = Manifest {
            version: VERSION,
            network_id: "t".into(),
            sequence: 0,
            previous_manifest: ZERO,
            suite_id: SUITE_ID,
            circuit_version: ordns_core::relation::CIRCUIT_VERSION,
            proof_system: ordns_zkp::LabInsecure::NAME.into(),
            circuit_id: ordns_zkp::ProofSystem::circuit_id(&ordns_zkp::LabInsecure),
            evaluators: ordns_core::dkg::run_local(&s, None).unwrap().0,
            previous_generation: None,
            validators: vec![k],
            issuers: vec![],
            governance_keys: vec![k],
            governance_threshold: 1,
            migrated_scopes: vec![],
            params: Params::default(),
            top_level: vec![],
        };
        State::genesis(m).unwrap()
    }

    #[test]
    fn collection_keeps_what_still_matters() {
        let mut s = empty();
        let p = s.manifest.params.clone();
        let t0 = 20_000 * DAY;
        s.tip.body.commit_time = t0;
        s.insert_revoked([1; 32], t0);
        s.insert_revoked([2; 32], t0 + DAY);
        s.insert_spent([3; 32], t0 / DAY);
        s.insert_spent([4; 32], t0 / DAY + 1);
        let v = Verifier::new(true);
        // The epoch stays closed-but-remembered during its grace period.
        let a = s.execute(&[], t0 + DAY + p.epoch_grace - 1, &v).unwrap();
        assert_eq!(a.spent.len(), 2);
        let a = a.execute(&[], t0 + DAY + p.epoch_grace, &v).unwrap();
        assert_eq!((a.spent.len(), a.revoked.len()), (1, 2));
        let gone = t0 + p.max_grant_lifetime + p.retention + p.freshness;
        let a = a.execute(&[], gone - 1, &v).unwrap();
        assert_eq!(a.revoked.len(), 2);
        let a = a.execute(&[], gone + p.expiry_bucket, &v).unwrap();
        assert_eq!(a.revoked.len(), 1);
        assert!(a.revoked.get(&[2; 32]).is_some());
    }
}
