//! Local files of zone holders and registration authorities.

use crate::client::Client;
use crate::config::{hex32, read_json, write_json};
use crate::msg::Receipt;
use crate::node::now;
use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use futures_util::StreamExt;
use ordns_core::cbor::Cbor;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::types::*;
use ordns_core::Error;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::warn;

/// Sent from the holder to the authority, over a protected channel.
#[derive(Serialize, Deserialize)]
pub struct RequestFile {
    pub apex: String,
    pub zone_public_key: String,
    pub quota_commitment: String,
    /// Offline key that can later move the zone to new keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_public_key: Option<String>,
    /// Present in a recovery request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_signature: Option<String>,
}

impl RequestFile {
    fn recovery_bytes(&self) -> Vec<u8> {
        let (a, z, q) = (&self.apex, &self.zone_public_key, &self.quota_commitment);
        ordns_core::labelled!("ORDNS/zone-recovery/v1", a, z, q)
    }
}

/// Kept offline by the holder, for the day the zone file is lost or stolen.
#[derive(Serialize, Deserialize)]
pub struct RecoveryFile {
    pub apex: String,
    pub recovery_key: String,
}

impl RecoveryFile {
    pub fn generate(apex: &Name) -> Self {
        RecoveryFile { apex: apex.to_string(), recovery_key: hex::encode(random32()) }
    }
    fn key(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&hex32(&self.recovery_key)?))
    }
    pub fn public(&self) -> Result<String> {
        Ok(hex::encode(self.key()?.verifying_key().to_bytes()))
    }
    /// Asks the authority to move the zone to the keys in `new`.
    pub fn request(&self, new: &Zone) -> Result<RequestFile> {
        let mut r = new.request()?;
        if r.apex != self.apex {
            bail!("the recovery key belongs to {}", self.apex);
        }
        let sig = ed25519_dalek::Signer::sign(&self.key()?, &r.recovery_bytes());
        r.recovery_signature = Some(hex::encode(sig.to_bytes()));
        Ok(r)
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GrantFile {
    /// Hexadecimal CBOR.
    pub grant: String,
    pub signature: String,
    /// For the reader's convenience only.
    pub apex: String,
    pub not_after: u64,
}

impl GrantFile {
    pub fn new(g: &Grant, sig: &[u8; 64]) -> Self {
        GrantFile {
            grant: hex::encode(g.to_cbor()),
            signature: hex::encode(sig),
            apex: g.zone_apex.to_string(),
            not_after: g.not_after,
        }
    }
    pub fn parse(&self) -> Result<(Grant, [u8; 64])> {
        let sig = hex::decode(&self.signature)?.try_into().ok().context("signature length")?;
        Ok((Grant::from_cbor(&hex::decode(&self.grant)?)?, sig))
    }
}

/// The holder's secrets and inventory. The inventory never leaves this file:
/// the network has no way to list a zone, not even for its owner.
#[derive(Serialize, Deserialize)]
pub struct ZoneFile {
    pub apex: String,
    pub zone_key: String,
    pub quota_secret: String,
    pub grant: Option<GrantFile>,
    #[serde(default)]
    pub recovery_public_key: Option<String>,
    /// Next unspent quota index of `quota_epoch`.
    pub quota_epoch: u64,
    pub quota_next: u64,
    /// Name to hexadecimal CBOR of its rrsets.
    pub inventory: BTreeMap<String, String>,
    /// When the published version of each name expires.
    #[serde(default)]
    pub expiry: BTreeMap<String, u64>,
}

pub struct Zone {
    pub path: PathBuf,
    pub file: ZoneFile,
}

impl Zone {
    pub fn create(path: &Path, apex: &Name) -> Result<Self> {
        Self::create_recoverable(path, apex, None)
    }

    pub fn create_recoverable(path: &Path, apex: &Name, recovery: Option<&RecoveryFile>) -> Result<Self> {
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        let file = ZoneFile {
            apex: apex.to_string(),
            zone_key: hex::encode(random32()),
            quota_secret: hex::encode(random32()),
            grant: None,
            recovery_public_key: recovery.map(RecoveryFile::public).transpose()?,
            quota_epoch: 0,
            quota_next: 0,
            inventory: BTreeMap::new(),
            expiry: BTreeMap::new(),
        };
        let z = Zone { path: path.into(), file };
        z.save()?;
        Ok(z)
    }
    pub fn load(path: &Path) -> Result<Self> {
        Ok(Zone { path: path.into(), file: read_json(path)? })
    }
    pub fn save(&self) -> Result<()> {
        write_json(&self.path, &self.file, true)
    }
    fn key(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&hex32(&self.file.zone_key)?))
    }
    pub fn request(&self) -> Result<RequestFile> {
        Ok(RequestFile {
            apex: self.file.apex.clone(),
            zone_public_key: hex::encode(self.key()?.verifying_key().to_bytes()),
            quota_commitment: hex::encode(quota_commitment(&hex32(&self.file.quota_secret)?)),
            recovery_public_key: self.file.recovery_public_key.clone(),
            recovery_signature: None,
        })
    }
    pub fn install(&mut self, g: GrantFile) -> Result<()> {
        let (grant, _) = g.parse()?;
        if grant.zone_public_key != self.key()?.verifying_key().to_bytes()
            || grant.quota_commitment != quota_commitment(&hex32(&self.file.quota_secret)?)
            || grant.zone_apex.to_string() != self.file.apex
        {
            bail!("the grant was not issued for this zone file");
        }
        self.file.grant = Some(g);
        self.save()
    }
    pub fn credential(&self) -> Result<ZoneCredential> {
        let g = self.file.grant.as_ref().context("no grant installed; ask the registration authority")?;
        let (grant, grant_signature) = g.parse()?;
        Ok(ZoneCredential {
            zone_key: self.key()?,
            quota_secret: hex32(&self.file.quota_secret)?,
            grant,
            grant_signature,
        })
    }

    /// Publishes `rrsets` at `name` (a tombstone if empty). `lease` is
    /// clamped to what the network and the grant allow.
    pub async fn publish(
        &mut self,
        c: &Client,
        name: &Name,
        rrsets: Vec<RRset>,
        lease: u64,
    ) -> Result<Receipt> {
        let mut r = self.publish_many(c, vec![(name.clone(), rrsets)], lease, 1).await?;
        Ok(r.pop().expect("one receipt"))
    }

    /// Publishes many names, `parallel` at a time. After a failure of
    /// the network the rest is not attempted; the inventory tells what was done.
    pub async fn publish_many(
        &mut self,
        c: &Client,
        changes: Vec<(Name, Vec<RRset>)>,
        lease: u64,
        parallel: usize,
    ) -> Result<Vec<Receipt>> {
        if changes.is_empty() {
            return Ok(vec![]);
        }
        let cred = self.credential()?;
        let (cp, m) = c.status().await?;
        let today = now() / DAY;
        if self.file.quota_epoch != today {
            (self.file.quota_epoch, self.file.quota_next) = (today, 0);
        }
        let first = self.file.quota_next;
        let (left, quota) = (cred.grant.operation_quota.saturating_sub(first), cred.grant.operation_quota);
        if left < changes.len() as u64 {
            if left == 0 {
                bail!("the daily quota of {quota} operations is spent");
            }
            bail!("{} operations needed, but only {left} of the daily quota of {quota} left", changes.len());
        }
        // Reserve the units first: after a crash they must not be reused.
        self.file.quota_next += changes.len() as u64;
        self.save()?;
        let expires_at = (cp.body.commit_time + lease.min(m.params.max_lease)).min(cred.grant.not_after);
        let cred = &cred;
        let work = changes.into_iter().zip(first..).map(|((name, rrsets), quota_index)| async move {
            let change = |_| Change {
                name: name.clone(),
                rrsets: rrsets.clone(),
                expires_at,
                quota_epoch: today,
                quota_index,
                min_class: 0,
            };
            let r = c.publish(cred, change).await.with_context(|| format!("publishing {name}"));
            (name.clone(), rrsets.clone(), r)
        });
        let mut work = futures_util::stream::iter(work).buffer_unordered(parallel.max(1));
        let (mut receipts, mut failure, mut saved) = (vec![], None, Instant::now());
        while let Some((name, rrsets, r)) = work.next().await {
            let name = name.to_string();
            match r {
                Ok(r) if rrsets.is_empty() => {
                    self.file.inventory.remove(&name);
                    self.file.expiry.remove(&name);
                    receipts.push(r);
                }
                Ok(r) => {
                    self.file.inventory.insert(name.clone(), hex::encode(rrsets.to_cbor()));
                    self.file.expiry.insert(name, expires_at);
                    receipts.push(r);
                }
                // What the profile cannot hold says nothing about the rest.
                Err(e) if matches!(e.downcast_ref(), Some(Error::Malformed(_))) => {
                    warn!("{e:#}");
                    failure.get_or_insert(e);
                }
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
            if saved.elapsed() > Duration::from_secs(1) {
                self.save()?;
                saved = Instant::now();
            }
        }
        self.save()?;
        match failure {
            Some(e) => Err(e),
            None => Ok(receipts),
        }
    }

    /// When the published version of `name` expires; zero if unknown.
    pub fn expiry(&self, name: &Name) -> u64 {
        self.file.expiry.get(&name.to_string()).copied().unwrap_or(0)
    }

    pub fn inventory(&self) -> Result<Vec<(Name, Vec<RRset>)>> {
        let parse = |(n, r): (&String, &String)| Ok((Name::parse(n)?, Vec::from_cbor(&hex::decode(r)?)?));
        self.file.inventory.iter().map(parse).collect()
    }
}

/// Parses `TYPE TTL VALUE`, e.g. `A 300 192.0.2.10` or `MX 300 10 mx.example`.
pub fn parse_rr(s: &str) -> Result<(u64, RData)> {
    let mut it = s.trim().splitn(3, char::is_whitespace);
    let (t, ttl, v) = (it.next(), it.next(), it.next());
    let (Some(t), Some(ttl), Some(v)) = (t, ttl, v.map(str::trim)) else {
        bail!("expected `TYPE TTL VALUE`, got `{s}`");
    };
    let data = match t.parse::<RrType>()? {
        RrType::A => RData::A(v.parse::<std::net::Ipv4Addr>()?.octets()),
        RrType::Aaaa => RData::Aaaa(v.parse::<std::net::Ipv6Addr>()?.octets()),
        RrType::Cname => RData::Cname(Name::parse(v)?),
        RrType::Mx => {
            let (p, n) = v.split_once(char::is_whitespace).context("MX needs `PREFERENCE HOST`")?;
            RData::Mx(p.parse::<u16>()?.into(), Name::parse(n.trim())?)
        }
        RrType::Txt => RData::Txt(v.as_bytes().to_vec()),
    };
    Ok((ttl.parse()?, data))
}

/// Groups records by type. Records of one set must agree on their TTL.
pub fn group(rrs: Vec<(u64, RData)>) -> Result<Vec<RRset>> {
    let mut m: BTreeMap<RrType, RRset> = BTreeMap::new();
    for (ttl, d) in rrs {
        let s = m.entry(d.rtype()).or_insert(RRset { rtype: d.rtype(), ttl, values: vec![] });
        if s.ttl != ttl {
            bail!("all {} records must have the same TTL", d.rtype());
        }
        s.values.push(d);
    }
    Ok(m.into_values().collect())
}

pub fn format_rdata(d: &RData) -> String {
    match d {
        RData::A(a) => std::net::Ipv4Addr::from(*a).to_string(),
        RData::Aaaa(a) => std::net::Ipv6Addr::from(*a).to_string(),
        RData::Cname(n) => n.to_string(),
        RData::Mx(p, n) => format!("{p} {n}"),
        RData::Txt(t) => format!("\"{}\"", t.escape_ascii()),
    }
}

/// A registration authority: its key and what it has issued.
#[derive(Serialize, Deserialize)]
pub struct Registrar {
    pub network_id: String,
    pub signing_key: String,
    pub issued: Vec<Issued>,
}

#[derive(Serialize, Deserialize)]
pub struct Issued {
    #[serde(flatten)]
    pub file: GrantFile,
    pub quota_commitment: String,
    #[serde(default)]
    pub recovery_public_key: Option<String>,
    pub revoked: bool,
}

impl Registrar {
    pub fn key(&self) -> Result<SigningKey> {
        Ok(SigningKey::from_bytes(&hex32(&self.signing_key)?))
    }

    /// Issues a grant, keeping zones exclusive: no live grant may cover the
    /// same apex, an ancestor or a descendant (section 4.1).
    pub fn issue(&mut self, r: &RequestFile, lifetime: u64, quota: u64) -> Result<GrantFile> {
        let (apex, t) = (Name::parse(&r.apex)?, now());
        for i in self.issued.iter().filter(|i| !i.revoked && i.file.not_after > t) {
            let other = Name::parse(&i.file.apex)?;
            // Renewal by the same holder. Keeping the quota commitment also
            // keeps the nullifiers, so the day's budget does not start over.
            if other == apex
                && i.quota_commitment == r.quota_commitment
                && hex::encode(i.file.parse()?.0.zone_public_key) == r.zone_public_key
            {
                continue;
            }
            if apex.is_within(&other) || other.is_within(&apex) {
                bail!("{apex} overlaps the live grant for {other}; revoke that one first");
            }
        }
        let req = GrantRequest {
            zone_apex: apex,
            zone_public_key: hex32(&r.zone_public_key)?,
            quota_commitment: hex32(&r.quota_commitment)?,
        };
        // Tolerate clocks slightly behind ours.
        let (g, sig) =
            issue_grant(&self.key()?, &self.network_id, req, t.saturating_sub(300), t + lifetime, quota);
        let file = GrantFile::new(&g, &sig);
        self.issued.push(Issued {
            file: file.clone(),
            quota_commitment: r.quota_commitment.clone(),
            recovery_public_key: r.recovery_public_key.clone(),
            revoked: false,
        });
        Ok(file)
    }

    /// Positions of the live grants of `apex`.
    pub fn live(&self, apex: &Name) -> Vec<usize> {
        let (apex, t) = (apex.to_string(), now());
        let live = |i: &Issued| i.file.apex == apex && !i.revoked && i.file.not_after > t;
        (0..self.issued.len()).filter(|i| live(&self.issued[*i])).collect()
    }

    /// Checks a recovery request against the key registered for the apex.
    /// The grants at the returned positions must be revoked before issuing.
    pub fn verify_recovery(&self, r: &RequestFile) -> Result<Vec<usize>> {
        let live = self.live(&Name::parse(&r.apex)?);
        let registered = live.iter().rev().find_map(|i| self.issued[*i].recovery_public_key.clone());
        let pk = hex32(&registered.context("no recovery key was registered for that apex")?)?;
        let sig = hex::decode(r.recovery_signature.as_ref().context("not a recovery request")?)?;
        let sig = sig.try_into().ok().context("signature length")?;
        verify_sig(&pk, &r.recovery_bytes(), &sig).context("the recovery signature is invalid")?;
        Ok(live)
    }
}
