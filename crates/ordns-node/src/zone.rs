//! Local files of zone holders and registration authorities.

use crate::client::Client;
use crate::config::{hex32, read_json, write_json};
use crate::msg::Receipt;
use crate::node::now;
use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::name::Name;
use ordns_core::publish::*;
use ordns_core::types::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Sent from the holder to the authority, over a protected channel.
#[derive(Serialize, Deserialize)]
pub struct RequestFile {
    pub apex: String,
    pub zone_public_key: String,
    pub quota_commitment: String,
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
    /// Next unspent quota index of `quota_epoch`.
    pub quota_epoch: u64,
    pub quota_next: u64,
    /// Name to hexadecimal CBOR of its rrsets.
    pub inventory: BTreeMap<String, String>,
}

pub struct Zone {
    pub path: PathBuf,
    pub file: ZoneFile,
}

impl Zone {
    pub fn create(path: &Path, apex: &Name) -> Result<Self> {
        if path.exists() {
            bail!("{} already exists", path.display());
        }
        let file = ZoneFile {
            apex: apex.to_string(),
            zone_key: hex::encode(random32()),
            quota_secret: hex::encode(random32()),
            grant: None,
            quota_epoch: 0,
            quota_next: 0,
            inventory: BTreeMap::new(),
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
        let cred = self.credential()?;
        let (cp, m) = c.status().await?;
        let today = now() / DAY;
        if self.file.quota_epoch != today {
            (self.file.quota_epoch, self.file.quota_next) = (today, 0);
        }
        let quota_index = self.file.quota_next;
        if quota_index >= cred.grant.operation_quota {
            bail!("the daily quota of {} operations is spent", cred.grant.operation_quota);
        }
        // Reserve the unit first: after a crash it must not be reused.
        self.file.quota_next += 1;
        self.save()?;
        let lease = lease.min(m.params.max_lease);
        let base = cp.body.commit_time;
        let receipt = c
            .publish(&cred, |_| Change {
                name: name.clone(),
                rrsets: rrsets.clone(),
                expires_at: (base + lease).min(cred.grant.not_after),
                quota_epoch: today,
                quota_index,
                min_class: 0,
            })
            .await?;
        if rrsets.is_empty() {
            self.file.inventory.remove(&name.to_string());
        } else {
            self.file.inventory.insert(name.to_string(), hex::encode(rrsets.to_cbor()));
        }
        self.save()?;
        Ok(receipt)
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
            revoked: false,
        });
        Ok(file)
    }
}
