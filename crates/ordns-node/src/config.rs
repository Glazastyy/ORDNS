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
    /// Servers that resolve for anyone and prove what they answer. They have
    /// no authority: what they serve is signed by its owners.
    #[serde(default)]
    pub resolvers: Vec<Peer>,
    #[serde(default)]
    pub gateways: Vec<GatewayInfo>,
    /// Public keys of the evaluators' blind tokens, in index order.
    #[serde(default)]
    pub token_keys: Vec<String>,
    /// Whether evaluators serve only requests carrying a token.
    #[serde(default)]
    pub tokens_required: bool,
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
        let v = self.evaluators.iter().chain(&self.validators).chain(&self.replicas);
        v.chain(&self.resolvers).cloned().collect()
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
        /// Secret key for issuing blind tokens.
        #[serde(default)]
        token_key: Option<String>,
        #[serde(default)]
        tokens_required: bool,
        /// Journal of spent tokens.
        #[serde(default)]
        spent: Option<PathBuf>,
    },
    Validator {
        signing_key: String,
        db: PathBuf,
    },
    Replica {
        db: PathBuf,
    },
    /// Server of zones: of a top-level domain, of domains, or of any zone
    /// that others own.
    Zones(ZonesRole),
    Relay {
        gateway: Peer,
    },
    Gateway {
        /// Seed of the HPKE key pair.
        key_seed: String,
        /// Submissions of all publishers arriving within this window leave
        /// together, in random order.
        #[serde(default)]
        batch_ms: u64,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ZonesRole {
    pub db: PathBuf,
    /// Tags of zones accepted as they come, hexadecimal: those whose holders
    /// arranged it with the operator.
    pub admit: Vec<String>,
    /// Accept any zone that proves its delegation from the root down.
    pub open: bool,
    /// Zones to look for and keep a copy of, by name.
    pub follow: Vec<String>,
    /// Other servers of the same zones: each gets what this one gets.
    pub peers: Vec<Peer>,
    /// Resolve any name for anyone.
    pub resolve: bool,
    pub shares: Vec<crate::domain::ZoneShare>,
    /// Evaluations and resolutions allowed per source address and second.
    pub rate_per_second: u32,
    pub max_zones: usize,
    /// Limit of all zones together.
    pub max_mib: u64,
    /// Seconds between looks for news that nobody announced.
    pub poll: u64,
    /// Conventional DNS in its several forms, from the same process.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<Box<DnsService>>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsService {
    #[serde(flatten)]
    pub doors: crate::doors::Doors,
    /// Resolver for names that are not in ORDNS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy: Option<SocketAddr>,
    /// Serve plain DNS beyond this host.
    pub public: bool,
}

impl Default for ZonesRole {
    fn default() -> Self {
        ZonesRole {
            db: "zones.db".into(),
            admit: vec![],
            open: false,
            follow: vec![],
            peers: vec![],
            resolve: false,
            shares: vec![],
            rate_per_second: 200,
            max_zones: 100_000,
            max_mib: 4096,
            poll: 30,
            dns: None,
        }
    }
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
    /// Address under which other nodes may discover this one.
    #[serde(default)]
    pub advertise: Option<SocketAddr>,
    /// Memory for homomorphic private reads, in MiB; zero refuses them. By
    /// default replicas offer them and validators, busy with consensus, do
    /// not.
    #[serde(default)]
    pub homomorphic_mib: Option<usize>,
    #[serde(flatten)]
    pub role: Role,
    /// Where this configuration was read from.
    #[serde(skip)]
    pub path: Option<PathBuf>,
}

impl NodeConfig {
    pub fn load(path: &Path) -> Result<Self> {
        Ok(NodeConfig { path: Some(path.into()), ..read_json(path)? })
    }

    /// Reads, modifies and writes a node file under a lock, so that the
    /// running evaluator and a key ceremony do not undo each other's changes.
    pub fn update(path: &Path, f: impl FnOnce(&mut Self) -> Result<bool>) -> Result<Self> {
        let lock = std::fs::File::create(path.with_extension("lock"))?;
        lock.lock().context("locking the node file")?;
        let mut c = Self::load(path)?;
        if f(&mut c)? {
            write_json(path, &c, true)?;
        }
        Ok(c)
    }
}

pub fn hex32(s: &str) -> Result<[u8; 32]> {
    hex::decode(s)?.try_into().map_err(|_| anyhow::anyhow!("expected 32 octets"))
}

pub fn read_json<T: DeserializeOwned>(p: &Path) -> Result<T> {
    let b = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
    let pass = crate::secret::passphrase();
    let b = crate::secret::open_json(pass.as_ref().map(|p| p.as_str()), b)
        .with_context(|| format!("opening {}", p.display()))?;
    serde_json::from_slice(&b).with_context(|| format!("parsing {}", p.display()))
}

/// Writes atomically; `secret` files are readable by the owner only, and
/// encrypted if the environment provides a passphrase.
pub fn write_json<T: Serialize>(p: &Path, v: &T, secret: bool) -> Result<()> {
    let json = zeroize::Zeroizing::new(serde_json::to_vec_pretty(v)?);
    match crate::secret::passphrase().filter(|_| secret) {
        Some(pass) => write_file(p, &crate::secret::seal_json(&pass, &json)?, true),
        None => write_file(p, &json, secret),
    }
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
