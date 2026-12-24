//! Persistent storage. Everything read back is checked against the last
//! finalized checkpoint before use, so a corrupted database is detected.

use crate::state::{restore, State};
use anyhow::{anyhow, bail, Context, Result};
use ordns_core::cbor::Cbor;
use ordns_core::hash::Hash;
use ordns_core::hierarchy::TopLevel;
use ordns_core::log::Log;
use ordns_core::manifest::*;
use ordns_core::types::Envelope;
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};
use std::path::Path;

const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
const SPENT: TableDefinition<&[u8], u64> = TableDefinition::new("spent");
const REVOKED: TableDefinition<&[u8], u64> = TableDefinition::new("revoked");
const LOG: TableDefinition<u64, &[u8]> = TableDefinition::new("log");
const CHECKPOINTS: TableDefinition<u64, &[u8]> = TableDefinition::new("checkpoints");
const DELTAS: TableDefinition<u64, &[u8]> = TableDefinition::new("deltas");
const MANIFESTS: TableDefinition<u64, &[u8]> = TableDefinition::new("manifests");
const TOP_LEVEL: TableDefinition<&[u8], &[u8]> = TableDefinition::new("top-level");
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

pub struct Store {
    db: Database,
}

fn key32(b: &[u8]) -> Result<Hash> {
    b.try_into().map_err(|_| anyhow!("corrupt key"))
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Database::create(path).with_context(|| format!("opening {}", path.display()))?;
        let t = db.begin_write()?;
        t.open_table(OBJECTS)?;
        t.open_table(SPENT)?;
        t.open_table(REVOKED)?;
        t.open_table(LOG)?;
        t.open_table(CHECKPOINTS)?;
        t.open_table(DELTAS)?;
        t.open_table(MANIFESTS)?;
        t.open_table(TOP_LEVEL)?;
        t.open_table(META)?;
        t.commit()?;
        Ok(Store { db })
    }

    /// Loads the state, or `None` for a fresh database. `genesis` is the
    /// configured root of trust and must match what is stored.
    pub fn load(&self, genesis: &Manifest) -> Result<Option<(State, Log, Vec<SignedManifest>)>> {
        let t = self.db.begin_read()?;
        let mut manifests = vec![];
        for e in t.open_table(MANIFESTS)?.iter()? {
            manifests.push(SignedManifest::from_cbor(e?.1.value())?);
        }
        let Some(first) = manifests.first() else { return Ok(None) };
        if first.manifest != *genesis {
            bail!("database belongs to a network with a different genesis");
        }
        for w in manifests.windows(2) {
            w[1].verify_successor(&w[0].manifest)?;
        }
        let checkpoints = t.open_table(CHECKPOINTS)?;
        let Some(last) = checkpoints.last()? else { return Ok(None) };
        let tip = Checkpoint::from_cbor(last.1.value())?;
        let mut anchors = vec![];
        for e in checkpoints.iter()?.rev() {
            let c = Checkpoint::from_cbor(e?.1.value())?.body;
            let max_age = manifests.last().unwrap().manifest.params.anchor_max_age;
            if c.commit_time + max_age < tip.body.commit_time {
                break;
            }
            anchors.insert(0, c);
        }
        let mut log = Log::default();
        for e in t.open_table(LOG)?.iter()? {
            log.append(key32(e?.1.value())?);
        }
        let mut records = vec![];
        for e in t.open_table(OBJECTS)?.iter()? {
            records.push(Envelope::from_cbor(e?.1.value())?);
        }
        let mut top = vec![];
        for e in t.open_table(TOP_LEVEL)?.iter()? {
            top.push(TopLevel::from_cbor(e?.1.value())?);
        }
        let map = |d| -> Result<Vec<(Hash, u64)>> {
            t.open_table(d)?
                .iter()?
                .map(|e: std::result::Result<_, redb::StorageError>| {
                    let (k, v): (redb::AccessGuard<&[u8]>, redb::AccessGuard<u64>) = e?;
                    Ok((key32(k.value())?, v.value()))
                })
                .collect()
        };
        let current = manifests.last().unwrap().manifest.clone();
        let s = restore(tip, current, &top, records, map(SPENT)?, map(REVOKED)?, log.digests(), anchors)
            .context("stored state does not match its checkpoint")?;
        Ok(Some((s, log, manifests)))
    }

    /// Atomically persists one transition.
    pub fn commit(&self, state: &State, delta: &Delta) -> Result<()> {
        let t = self.db.begin_write()?;
        {
            let (mut objects, mut spent) = (t.open_table(OBJECTS)?, t.open_table(SPENT)?);
            for k in &state.collected.objects {
                objects.remove(&k[..])?;
            }
            for k in &state.collected.nullifiers {
                spent.remove(&k[..])?;
            }
            let mut revoked = t.open_table(REVOKED)?;
            for k in &state.collected.revocations {
                revoked.remove(&k[..])?;
            }
            for tx in &delta.txs {
                match tx {
                    Tx::Put { envelope: e, .. } => {
                        objects.insert(&e.index[..], &e.to_cbor()[..])?;
                        spent.insert(&e.nullifier[..], e.quota_epoch)?;
                    }
                    Tx::Revoke { event, .. } => {
                        revoked.insert(&event.revocation_id[..], event.effective_time)?;
                    }
                    Tx::Root(c) => {
                        let mut top = t.open_table(TOP_LEVEL)?;
                        for c in &c.change.changes {
                            match c.delegation {
                                Some(_) => top.insert(c.name.wire(), &c.to_cbor()[..])?,
                                None => top.remove(c.name.wire())?,
                            };
                        }
                    }
                    Tx::Governance(m) => {
                        t.open_table(MANIFESTS)?.insert(m.manifest.sequence, &m.to_cbor()[..])?;
                    }
                }
            }
            let h = delta.height;
            t.open_table(LOG)?.insert(h, &state.tip.body.delta_hash[..])?;
            t.open_table(CHECKPOINTS)?.insert(h, &state.tip.to_cbor()[..])?;
            t.open_table(DELTAS)?.insert(h, &delta.to_cbor()[..])?;
        }
        t.commit()?;
        Ok(())
    }

    /// Replaces everything with a verified snapshot or the genesis state.
    pub fn install(&self, state: &State, log: &Log, manifests: &[SignedManifest]) -> Result<()> {
        let t = self.db.begin_write()?;
        {
            let mut objects = t.open_table(OBJECTS)?;
            objects.retain(|_, _| false)?;
            for (k, _, e) in state.records.iter() {
                objects.insert(&k[..], &e.to_cbor()[..])?;
            }
            for (def, map) in [(SPENT, &state.spent), (REVOKED, &state.revoked)] {
                let mut table = t.open_table(def)?;
                table.retain(|_, _| false)?;
                for (k, _, v) in map.iter() {
                    table.insert(&k[..], *v)?;
                }
            }
            let mut top = t.open_table(TOP_LEVEL)?;
            top.retain(|_, _| false)?;
            for c in state.top_level() {
                top.insert(c.name.wire(), &c.to_cbor()[..])?;
            }
            let mut l = t.open_table(LOG)?;
            l.retain(|_, _| false)?;
            for (i, d) in log.digests().iter().enumerate() {
                l.insert(i as u64 + 1, &d[..])?;
            }
            let mut m = t.open_table(MANIFESTS)?;
            for x in manifests {
                m.insert(x.manifest.sequence, &x.to_cbor()[..])?;
            }
            let mut c = t.open_table(CHECKPOINTS)?;
            // Bodies authenticated by hash chain; only the tip has a QC here.
            for a in state.anchors.values() {
                let quorum_certificate = QuorumCertificate { round: 0, signatures: vec![] };
                c.insert(a.height, &Checkpoint { body: a.clone(), quorum_certificate }.to_cbor()[..])?;
            }
            c.insert(state.height(), &state.tip.to_cbor()[..])?;
        }
        t.commit()?;
        Ok(())
    }

    pub fn checkpoint(&self, height: u64) -> Result<Option<Checkpoint>> {
        let t = self.db.begin_read()?.open_table(CHECKPOINTS)?;
        let v = t.get(height)?.map(|v| Checkpoint::from_cbor(v.value())).transpose()?;
        // Skip uncertified anchors inherited from a snapshot.
        Ok(v.filter(|c| height == 0 || !c.quorum_certificate.signatures.is_empty()))
    }

    pub fn delta(&self, height: u64) -> Result<Option<Delta>> {
        let t = self.db.begin_read()?.open_table(DELTAS)?;
        Ok(t.get(height)?.map(|v| Delta::from_cbor(v.value())).transpose()?)
    }

    pub fn put_meta(&self, key: &str, value: &[u8]) -> Result<()> {
        let t = self.db.begin_write()?;
        t.open_table(META)?.insert(key, value)?;
        t.commit()?;
        Ok(())
    }

    pub fn get_meta(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let t = self.db.begin_read()?.open_table(META)?;
        Ok(t.get(key)?.map(|v| v.value().to_vec()))
    }

    pub fn object_count(&self) -> Result<u64> {
        Ok(self.db.begin_read()?.open_table(OBJECTS)?.len()?)
    }
}
