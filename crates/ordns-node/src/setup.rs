//! Building a network out of independently operated nodes. Each operator
//! creates its own secrets and shares only a [`PublicNode`]; nobody ever
//! holds the secrets of another.

use crate::ceremony::Outcome;
use crate::config::*;
use crate::devnet::new_token_key;
use crate::net::{Identity, Peer};
use anyhow::{bail, ensure, Context, Result};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::hash::ZERO;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::random32;
use ordns_core::tvoprf::EvaluatorSet;
use ordns_core::types::*;
use ordns_zkp::ProofSystem;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

/// What an operator publishes about a node.
#[derive(Clone, Serialize, Deserialize)]
pub struct PublicNode {
    pub role: String,
    pub peer: Peer,
    /// Consensus key (validators) or token key (evaluators).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// Oblivious HTTP key configuration (gateways).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_config: Option<String>,
}

/// Creates the configuration of one node, listening on `listen` and
/// reachable at `advertise`, at `file`. `gateway` is needed by relays only.
pub fn create_node(
    role: &str,
    file: &Path,
    listen: SocketAddr,
    advertise: SocketAddr,
    directory: &Path,
    gateway: Option<Peer>,
) -> Result<PublicNode> {
    ensure!(!file.exists(), "{} already exists", file.display());
    let identity = Identity::generate()?;
    let peer = Peer { addr: advertise, cert_sha256: identity.fingerprint()? };
    let mut public = PublicNode { role: role.into(), peer, key: None, key_config: None };
    let file = std::path::absolute(file)?;
    let role = match role {
        "evaluator" => {
            let (secret, key) = new_token_key();
            public.key = Some(key);
            Role::Evaluator {
                shares: vec![],
                rate_per_second: 50,
                token_key: Some(secret),
                tokens_required: false,
                spent: Some(file.with_extension("spent")),
            }
        }
        "validator" => {
            let k = SigningKey::from_bytes(&random32());
            public.key = Some(hex::encode(k.verifying_key().to_bytes()));
            Role::Validator { signing_key: hex::encode(k.to_bytes()), db: file.with_extension("db") }
        }
        "replica" => Role::Replica { db: file.with_extension("db") },
        // For the holders of zones, and for anyone who wants to resolve.
        "zones" => Role::Zones(ZonesRole { db: file.with_extension("db"), ..ZonesRole::default() }),
        "resolver" => {
            let db = file.with_extension("db");
            Role::Zones(ZonesRole { db, resolve: true, ..ZonesRole::default() })
        }
        "relay" => Role::Relay { gateway: gateway.context("a relay needs its gateway")? },
        "gateway" => {
            let seed = random32();
            public.key_config = Some(hex::encode(crate::roles::encoded_key_config(&seed)?));
            Role::Gateway { key_seed: hex::encode(seed), batch_ms: 2000 }
        }
        r => bail!("unknown role `{r}`"),
    };
    let cfg = NodeConfig {
        listen,
        identity,
        directory: std::path::absolute(directory)?,
        insecure_lab_proofs: false,
        homomorphic_mib: None,
        advertise: Some(advertise),
        role,
        path: None,
    };
    write_json(&file, &cfg, true)?;
    Ok(public)
}

/// Stores a ceremony's share in the evaluator's node file. The running
/// evaluator starts using it when the manifest does.
pub fn install_share(node: &Path, out: &Outcome) -> Result<()> {
    NodeConfig::update(node, |c| {
        let Role::Evaluator { shares, .. } = &mut c.role else { bail!("not an evaluator's node file") };
        let id = (out.share.generation, out.share.sharing_epoch);
        ensure!(shares.iter().all(|s| (s.generation, s.sharing_epoch) != id), "that share already exists");
        shares.push(ShareFile::new(&out.share));
        Ok(true)
    })?;
    Ok(())
}

pub struct Founding {
    pub network_id: String,
    pub evaluators: EvaluatorSet,
    /// Evaluators in ceremony order, validators in consensus order.
    pub nodes: Vec<PublicNode>,
    pub issuers: Vec<([u8; 32], Name)>,
    pub governance_keys: Vec<[u8; 32]>,
    pub governance_threshold: u64,
    pub migrated_scopes: Vec<Name>,
    pub tokens_required: bool,
    pub lab_proofs: bool,
    pub params: Params,
}

/// Assembles the genesis manifest and the public directory.
pub fn found(f: Founding) -> Result<Directory> {
    let of = |role: &'static str| f.nodes.iter().filter(move |n| n.role == role);
    let ps: Box<dyn ProofSystem> =
        if f.lab_proofs { Box::new(ordns_zkp::LabInsecure) } else { Box::new(ordns_zkp::Risc0) };
    ensure!(
        of("evaluator").count() == f.evaluators.share_keys.len(),
        "the ceremony had {} evaluators, {} were given",
        f.evaluators.share_keys.len(),
        of("evaluator").count()
    );
    let key = |n: &PublicNode| hex32(n.key.as_deref().context("node without its public key")?);
    let manifest = Manifest {
        version: VERSION,
        network_id: f.network_id,
        sequence: 0,
        previous_manifest: ZERO,
        suite_id: SUITE_ID,
        circuit_version: ordns_core::relation::CIRCUIT_VERSION,
        proof_system: ps.name().into(),
        circuit_id: ps.circuit_id(),
        evaluators: f.evaluators,
        previous_generation: None,
        validators: of("validator").map(key).collect::<Result<_>>()?,
        issuers: f
            .issuers
            .into_iter()
            .map(|(public_key, scope)| IssuerEntry {
                public_key,
                scope,
                policy_version: 1,
                not_before: 0,
                not_after: u32::MAX.into(),
                succeeds: vec![],
            })
            .collect(),
        governance_keys: f.governance_keys,
        governance_threshold: f.governance_threshold,
        migrated_scopes: f.migrated_scopes,
        params: f.params,
        top_level: vec![],
    };
    manifest.validate()?;
    let peers = |role| of(role).map(|n| n.peer.clone()).collect::<Vec<_>>();
    let gateway = |n: &PublicNode| {
        let key_config = n.key_config.clone().context("gateway without key configuration")?;
        Ok(GatewayInfo { peer: n.peer.clone(), key_config })
    };
    Ok(Directory {
        // Trust in the genesis comes from how it is distributed.
        genesis: hex::encode(SignedManifest { manifest, signatures: vec![] }.to_cbor()),
        evaluators: peers("evaluator"),
        validators: peers("validator"),
        replicas: peers("replica"),
        resolvers: peers("resolver"),
        relays: peers("relay"),
        gateways: of("gateway").map(gateway).collect::<Result<_>>()?,
        token_keys: of("evaluator").filter_map(|n| n.key.clone()).collect(),
        tokens_required: f.tokens_required,
    })
}

/// A configuration change collecting governance signatures.
#[derive(Clone, Serialize, Deserialize)]
pub struct Proposal {
    /// Hexadecimal CBOR of the proposed `Manifest`.
    pub manifest: String,
    /// `(index of the governance key, signature)`.
    pub signatures: Vec<(u64, String)>,
}

impl Proposal {
    pub fn new(m: &Manifest) -> Self {
        Proposal { manifest: hex::encode(m.to_cbor()), signatures: vec![] }
    }
    pub fn manifest(&self) -> Result<Manifest> {
        Ok(Manifest::from_cbor(&hex::decode(&self.manifest)?)?)
    }
    /// Adds the signature of `key`, which must be in force in `current`.
    pub fn sign(&mut self, current: &Manifest, key: &SigningKey) -> Result<()> {
        let pk = key.verifying_key().to_bytes();
        let i = current.governance_keys.iter().position(|k| *k == pk).context("not a governance key")? as u64;
        let s = SignedManifest::sign(self.manifest()?, &[(i, key)]);
        self.signatures.retain(|(j, _)| *j != i);
        self.signatures.push((i, hex::encode(s.signatures[0].1)));
        self.signatures.sort();
        Ok(())
    }
    pub fn signed(&self) -> Result<SignedManifest> {
        let sig =
            |(i, s): &(u64, String)| Ok((*i, hex::decode(s)?.try_into().ok().context("signature length")?));
        Ok(SignedManifest {
            manifest: self.manifest()?,
            signatures: self.signatures.iter().map(sig).collect::<Result<_>>()?,
        })
    }
}

/// The changes between two configurations, for whoever is asked to sign.
pub fn describe(old: &Manifest, new: &Manifest) -> Vec<String> {
    let mut v = vec![format!("configuration {} -> {}", old.sequence, new.sequence)];
    let short = |k: &[u8; 32]| hex::encode(&k[..8]);
    let mut keys = |what: &str, a: &[[u8; 32]], b: &[[u8; 32]]| {
        a.iter().filter(|k| !b.contains(k)).for_each(|k| v.push(format!("- {what} {}", short(k))));
        b.iter().filter(|k| !a.contains(k)).for_each(|k| v.push(format!("+ {what} {}", short(k))));
    };
    keys("validator", &old.validators, &new.validators);
    keys("governance key", &old.governance_keys, &new.governance_keys);
    for i in old.issuers.iter().filter(|i| !new.issuers.contains(i)) {
        v.push(format!("- issuer {} for {}", short(&i.public_key), i.scope));
    }
    for i in new.issuers.iter().filter(|i| !old.issuers.contains(i)) {
        v.push(format!("+ issuer {} for {}, succeeding {}", short(&i.public_key), i.scope, i.succeeds.len()));
    }
    for (a, b, sign) in
        [(&old.migrated_scopes, &new.migrated_scopes, '-'), (&new.migrated_scopes, &old.migrated_scopes, '+')]
    {
        a.iter().filter(|s| !b.contains(s)).for_each(|s| v.push(format!("{sign} migrated scope {s}")));
    }
    let e =
        |m: &Manifest| (m.evaluators.generation, m.evaluators.sharing_epoch, short(&m.evaluators.public_key));
    if e(old) != e(new) {
        v.push(format!("~ evaluators (generation, sharing, key) {:?} -> {:?}", e(old), e(new)));
    }
    if old.previous_generation != new.previous_generation {
        let until = new.previous_generation.as_ref().map(|p| (p.evaluators.generation, p.readable_until));
        v.push(format!("~ previous generation (number, readable until) {until:?}"));
    }
    if old.governance_threshold != new.governance_threshold {
        v.push(format!(
            "~ governance threshold {} -> {}",
            old.governance_threshold, new.governance_threshold
        ));
    }
    if old.params != new.params {
        v.push(format!("~ parameters {:?} -> {:?}", old.params, new.params));
    }
    if (&old.proof_system, old.circuit_id) != (&new.proof_system, new.circuit_id) {
        v.push(format!(
            "~ proof system {} -> {} {}",
            old.proof_system,
            new.proof_system,
            short(&new.circuit_id)
        ));
    }
    v
}
