//! On-disk configuration: the public directory and per-node files.

use crate::net::{Identity, Peer};
use anyhow::{Context, Result};
use ordns_core::cbor::Cbor;
use ordns_core::manifest::SignedManifest;
use ordns_core::tvoprf::KeyShare;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Where to find the network. Only `genesis` is a root of trust; addresses
/// merely locate nodes whose answers are verified.
#[derive(Clone, Serialize, Deserialize)]
pub struct Directory {
    /// Hexadecimal CBOR of the genesis `SignedManifest`.
    pub genesis: String,
    /// In evaluator index order.
    pub evaluators: Vec<Peer>,
    /// In manifest order.
    pub validators: Vec<Peer>,
    pub replicas: Vec<Peer>,
    #[serde(default)]
    pub relays: Vec<Peer>,
    #[serde(default)]
    pub gateways: Vec<GatewayInfo>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GatewayInfo {
    pub peer: Peer,
    /// Oblivious HTTP key configuration (RFC 9458, section 3), hexadecimal.
    pub key_config: String,
}

impl Directory {
    pub fn genesis(&self) -> Result<SignedManifest> {
        Ok(SignedManifest::from_cbor(&hex::decode(&self.genesis)?)?)
    }
    /// Read sources: replicas first, validators as a last resort.
    pub fn readers(&self) -> Vec<Peer> {
        self.replicas.iter().chain(&self.validators).cloned().collect()
    }
    /// Nodes a gateway may forward to, addressed by position.
    pub fn targets(&self) -> Vec<Peer> {
        self.evaluators.iter().chain(&self.validators).chain(&self.replicas).cloned().collect()
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum Role {
    Evaluator {
        /// One share per readable key generation.
        shares: Vec<ShareFile>,
        /// EVAL requests allowed per source address and second.
        rate_per_second: u32,
    },
    Validator {
        signing_key: String,
        db: PathBuf,
    },
    Replica {
        db: PathBuf,
    },
    Relay {
        gateway: Peer,
    },
    Gateway {
        /// Seed of the HPKE key pair.
        key_seed: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct ShareFile {
    pub index: u64,
    pub generation: u64,
    pub sharing_epoch: u64,
    pub secret: String,
}

impl ShareFile {
    pub fn new(k: &KeyShare) -> Self {
        ShareFile {
            index: k.index,
            generation: k.generation,
            sharing_epoch: k.sharing_epoch,
            secret: hex::encode(k.secret.to_bytes()),
        }
    }
    pub fn share(&self) -> Result<KeyShare> {
        Ok(KeyShare {
            index: self.index,
            generation: self.generation,
            sharing_epoch: self.sharing_epoch,
            secret: ordns_core::tvoprf::decode_scalar(&hex32(&self.secret)?)?,
        })
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    pub listen: SocketAddr,
    pub identity: Identity,
    pub directory: PathBuf,
    /// Accept forgeable laboratory proofs. Never set outside a lab.
    #[serde(default)]
    pub insecure_lab_proofs: bool,
    #[serde(flatten)]
    pub role: Role,
}

pub fn hex32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s)?.try_into().map_err(|_| anyhow::anyhow!("expected 32 octets"))
}

pub fn read_json<T: DeserializeOwned>(p: &Path) -> Result<T> {
    let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    serde_json::from_slice(&b).with_context(|| format!("parsing {}", p.display()))
}

/// Writes atomically; `secret` files are readable by the owner only.
pub fn write_json<T: Serialize>(p: &Path, v: &T, secret: bool) -> Result<()> {
    write_file(p, &serde_json::to_vec_pretty(v)?, secret)
}

pub fn write_file(p: &Path, bytes: &[u8], secret: bool) -> Result<()> {
    let tmp = p.with_extension("tmp");
    // A leftover file could have the wrong permissions.
    let _ = std::fs::remove_file(&tmp);
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = secret;
    let mut f = o.open(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)?;
    Ok(())
}
