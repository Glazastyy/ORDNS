//! Creation of a complete local network and launching of nodes.

use crate::client::{Cache, Client, Options};
use crate::config::*;
use crate::domain::{initial, Domain, Edit};
use crate::net::{serve, Caller, Identity, Peer};
use crate::node::{Node, NodeService};
use crate::resolver::Resolver;
use crate::roles::*;
use crate::stub::{Front, FrontOptions};
use crate::zone::Registrar;
use crate::zones::ZoneServer;
use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::dkg::{run_local, Session};
use ordns_core::hash::ZERO;
use ordns_core::hierarchy::TopLevel;
use ordns_core::manifest::*;
use ordns_core::name::Name;
use ordns_core::publish::random32;
use ordns_core::types::*;
use ordns_zkp::ProofSystem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub struct Plan {
    pub network_id: String,
    pub base_port: u16,
    pub evaluators: u64,
    pub threshold: u64,
    pub validators: usize,
    pub replicas: usize,
    /// Namespace without a hierarchy, where a proof accompanies each change.
    pub scope: Name,
    /// A top-level domain with two servers of its own, which also resolve.
    pub tld: Option<Name>,
    /// Use forgeable proofs instead of the zkVM.
    pub lab_proofs: bool,
    /// Evaluators serve only requests that carry a blind token.
    pub tokens_required: bool,
    pub batch_ms: u64,
    pub params: Params,
}

impl Default for Plan {
    /// Table 5.
    fn default() -> Self {
        Plan {
            network_id: "orns-lab".into(),
            base_port: crate::ports::NODE,
            evaluators: 7,
            threshold: 4,
            validators: 4,
            replicas: 2,
            scope: Name::parse("example").expect("valid"),
            tld: None,
            lab_proofs: false,
            tokens_required: false,
            batch_ms: 1000,
            params: Params::default(),
        }
    }
}

/// Generates keys, manifest, directory and node files under `dir`.
///
/// The evaluators' key is produced by the real DKG arithmetic, but in one
/// process: this host momentarily knows every share. Use only in a lab.
pub fn init(dir: &Path, plan: &Plan) -> Result<()> {
    if dir.join("directory.json").exists() {
        bail!("{} already holds a network", dir.display());
    }
    std::fs::create_dir_all(dir.join("nodes"))?;
    let dir = &dir.canonicalize()?;
    let session = Session {
        network_id: plan.network_id.clone(),
        generation: 1,
        sharing_epoch: 0,
        n: plan.evaluators,
        t: plan.threshold,
    };
    let (evaluators, shares) = run_local(&session, None)?;
    let new_key = || SigningKey::from_bytes(&random32());
    let validators: Vec<SigningKey> = (0..plan.validators).map(|_| new_key()).collect();
    let (governance, issuer) = (new_key(), new_key());
    let ps: Box<dyn ProofSystem> =
        if plan.lab_proofs { Box::new(ordns_zkp::LabInsecure) } else { Box::new(ordns_zkp::Risc0) };
    let mut port = plan.base_port;
    let mut place = || -> Result<(SocketAddr, Identity, Peer)> {
        let (addr, id) = (SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port), Identity::generate()?);
        port = port.checked_add(1).context("port range")?;
        let peer = Peer { addr, cert_sha256: id.fingerprint()? };
        Ok((addr, id, peer))
    };
    let mut nodes = vec![];
    let (mut top_level, mut resolvers) = (vec![], vec![]);
    if let Some(tld) = &plan.tld {
        let placed = (0..2).map(|_| place()).collect::<Result<Vec<_>>>()?;
        resolvers = placed.iter().map(|p| p.2.clone()).collect();
        let file = dir.join(format!("{tld}.json"));
        let mut zone = Domain::create(&file, &plan.network_id, tld, resolvers.clone(), None)?.0;
        let delegation = zone.delegation()?;
        zone.commit(vec![(tld.clone(), Edit::Records(initial(tld, &[])?))])?;
        let update = Resolver::update_of(&zone)?;
        for (i, (a, id, me)) in placed.into_iter().enumerate() {
            let db = dir.join(format!("nodes/tld-{i}.db"));
            crate::zones::preload(&db, &plan.network_id, &update)?;
            let role = ZonesRole {
                db,
                open: true,
                resolve: true,
                peers: resolvers.iter().filter(|p| **p != me).cloned().collect(),
                rate_per_second: 100_000,
                poll: 2,
                ..ZonesRole::default()
            };
            nodes.push((format!("tld-{i}"), a, id, Role::Zones(role)));
        }
        top_level.push(TopLevel { name: tld.clone(), delegation: Some(delegation) });
    }
    let manifest = Manifest {
        version: VERSION,
        network_id: plan.network_id.clone(),
        sequence: 0,
        previous_manifest: ZERO,
        suite_id: SUITE_ID,
        circuit_version: ordns_core::relation::CIRCUIT_VERSION,
        proof_system: ps.name().into(),
        circuit_id: ps.circuit_id(),
        evaluators,
        previous_generation: None,
        validators: validators.iter().map(|k| k.verifying_key().to_bytes()).collect(),
        issuers: vec![IssuerEntry {
            public_key: issuer.verifying_key().to_bytes(),
            scope: plan.scope.clone(),
            policy_version: 1,
            not_before: 0,
            not_after: u32::MAX.into(),
            succeeds: vec![],
        }],
        governance_keys: vec![governance.verifying_key().to_bytes()],
        governance_threshold: 1,
        migrated_scopes: vec![plan.scope.clone()],
        params: plan.params.clone(),
        top_level,
    };
    manifest.validate()?;
    let genesis = SignedManifest::sign(manifest, &[(0, &governance)]);
    let mut directory = Directory {
        genesis: hex::encode(genesis.to_cbor()),
        evaluators: vec![],
        validators: vec![],
        replicas: vec![],
        resolvers,
        relays: vec![],
        gateways: vec![],
        token_keys: vec![],
        tokens_required: plan.tokens_required,
    };
    for (i, s) in shares.iter().enumerate() {
        let (a, id, peer) = place()?;
        directory.evaluators.push(peer);
        // Everyone shares one address in a lab, hence the generous budget.
        let (token_key, public) = new_token_key();
        directory.token_keys.push(public);
        let role = Role::Evaluator {
            shares: vec![ShareFile::new(s)],
            rate_per_second: 1000,
            token_key: Some(token_key),
            tokens_required: plan.tokens_required,
            spent: Some(dir.join(format!("nodes/evaluator-{}.spent", i + 1))),
        };
        nodes.push((format!("evaluator-{}", i + 1), a, id, role));
    }
    for (i, k) in validators.iter().enumerate() {
        let (a, id, peer) = place()?;
        directory.validators.push(peer);
        let db = dir.join(format!("nodes/validator-{i}.db"));
        nodes.push((
            format!("validator-{i}"),
            a,
            id,
            Role::Validator { signing_key: hex::encode(k.to_bytes()), db },
        ));
    }
    for i in 0..plan.replicas {
        let (a, id, peer) = place()?;
        directory.replicas.push(peer);
        nodes.push((
            format!("replica-{i}"),
            a,
            id,
            Role::Replica { db: dir.join(format!("nodes/replica-{i}.db")) },
        ));
    }
    let seed = random32();
    let (a, id, gateway) = place()?;
    directory
        .gateways
        .push(GatewayInfo { peer: gateway.clone(), key_config: hex::encode(encoded_key_config(&seed)?) });
    nodes.push((
        "gateway-0".into(),
        a,
        id,
        Role::Gateway { key_seed: hex::encode(seed), batch_ms: plan.batch_ms },
    ));
    let (a, id, peer) = place()?;
    directory.relays.push(peer);
    nodes.push(("relay-0".into(), a, id, Role::Relay { gateway }));

    for (name, listen, identity, role) in nodes {
        let cfg = NodeConfig {
            listen,
            identity,
            directory: dir.join("directory.json"),
            insecure_lab_proofs: plan.lab_proofs,
            homomorphic_mib: None,
            advertise: Some(listen),
            role,
            path: None,
        };
        write_json(&dir.join(format!("nodes/{name}.json")), &cfg, true)?;
    }
    write_json(&dir.join("governance.json"), &hex::encode(governance.to_bytes()), true)?;
    let registrar = Registrar {
        network_id: plan.network_id.clone(),
        signing_key: hex::encode(issuer.to_bytes()),
        issued: vec![],
    };
    write_json(&dir.join("registrar.json"), &registrar, true)?;
    // Written last: its presence marks a complete network.
    write_json(&dir.join("directory.json"), &directory, false)
}

/// A fresh `(secret, public)` token key pair, hexadecimal.
pub fn new_token_key() -> (String, String) {
    let mut wide = [0u8; 32];
    wide[..31].copy_from_slice(&random32()[..31]);
    let k = crate::tokens::token_key(&wide).expect("below the group order");
    (hex::encode(wide), hex::encode(k.public()))
}

/// First of 1000 UDP ports that no other test process is using. They lie
/// below the ephemeral range, where any outgoing socket could take them.
#[doc(hidden)]
pub fn test_ports() -> u16 {
    static GUARD: std::sync::OnceLock<(u16, std::net::TcpListener)> = std::sync::OnceLock::new();
    let take = |k: u16| Some((k, std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], k))).ok()?));
    GUARD.get_or_init(|| (12..32).find_map(|k| take(k * 1000)).expect("a free block of ports")).0
}

/// A running node. Dropping it does not stop it; see [`Running::stop`].
pub struct Running {
    pub endpoint: quinn::Endpoint,
    pub node: Option<Arc<Node>>,
    pub zones: Option<Arc<ZoneServer>>,
    pub tasks: Vec<tokio::task::JoinHandle<Result<()>>>,
}

impl Running {
    pub async fn stop(self) {
        for t in self.tasks {
            t.abort();
            let _ = t.await;
        }
        crate::net::shutdown(self.endpoint).await;
    }
}

pub async fn start(cfg: &NodeConfig) -> Result<Running> {
    let dir: Directory = read_json(&cfg.directory)?;
    let network_id = dir.genesis()?.manifest.network_id;
    let mut evaluator = None;
    let mut tasks = vec![];
    let (mut kept, mut follow, mut zones) = (None, None, None);
    let mut front = None;
    let service: Arc<dyn crate::net::Service> = match &cfg.role {
        Role::Evaluator { .. } => {
            let e = Arc::new(Evaluator::open(cfg, &network_id)?);
            evaluator = Some(e.clone());
            e
        }
        Role::Zones(role) => {
            let memory = cfg.homomorphic_mib.unwrap_or(1024) << 20;
            let z = ZoneServer::open(role.clone(), cfg.path.clone(), network_id, memory)?;
            // Its memory of the levels above lasts as long as its zones.
            let beside = |e| role.db.with_extension(e);
            let opts = Options {
                insecure_lab_proofs: cfg.insecure_lab_proofs,
                state_file: Some(beside("state")),
                cache: Some(Cache { file: beside("cache"), key: beside("key") }),
                ..Options::default()
            };
            let client = Arc::new(Client::new(dir.clone(), opts)?);
            let resolver = Arc::new(Resolver::new(client, Some(&z))?);
            if let Some(d) = &role.dns {
                d.doors.check(d.public)?;
                let o = FrontOptions { legacy: d.legacy, public: d.public, ..FrontOptions::default() };
                front = Some((Arc::new(Front::new(resolver.clone(), o)), d.doors.clone()));
            }
            z.attach(resolver);
            zones = Some(z.clone());
            Arc::new(z)
        }
        Role::Relay { gateway } => Arc::new(Relay { gateway: gateway.clone(), caller: Caller::new()? }),
        Role::Gateway { key_seed, batch_ms } => {
            let window = Duration::from_millis(*batch_ms);
            Arc::new(Gateway::new(&hex32(key_seed)?, &dir, network_id, Caller::new()?, window)?)
        }
        Role::Validator { db, .. } | Role::Replica { db } => {
            let key = match &cfg.role {
                Role::Validator { signing_key, .. } => Some(SigningKey::from_bytes(&hex32(signing_key)?)),
                _ => None,
            };
            let is_validator = key.is_some();
            let memory = cfg.homomorphic_mib.unwrap_or(if is_validator { 0 } else { 1024 }) << 20;
            let node = Node::open(db, &dir, key, cfg.insecure_lab_proofs, memory)?;
            let own = cfg.identity.fingerprint()?;
            let peers: Vec<Peer> = dir.readers().into_iter().filter(|p| p.cert_sha256 != own).collect();
            follow = Some((peers, is_validator));
            kept = Some(node.clone());
            Arc::new(NodeService(node))
        }
    };
    // Only start background work once nothing can fail any more: a leaked task
    // would keep the database locked.
    let endpoint = serve(cfg.listen, &cfg.identity, service)?;
    if let (Some(node), Some((peers, is_validator))) = (&kept, follow) {
        let n: Arc<Node> = node.clone();
        tasks.push(tokio::spawn(async move {
            n.sync_loop(peers).await;
            Ok(())
        }));
        let n = node.clone();
        let me = match cfg.advertise {
            Some(addr) => Some(Peer { addr, cert_sha256: cfg.identity.fingerprint()? }),
            None => None,
        };
        tasks.push(tokio::spawn(async move {
            n.gossip_loop(me).await;
            Ok(())
        }));
        if is_validator {
            tasks.push(tokio::spawn(node.clone().consensus_loop(Duration::from_secs(1))));
        }
    }
    if let Some(z) = &zones {
        let z = z.clone();
        tasks.push(tokio::spawn(async move {
            z.run().await;
            Ok(())
        }));
    }
    if let Some((front, doors)) = front {
        tasks.push(tokio::spawn(async move { front.open(&doors).await }));
    }
    if let Some(e) = evaluator {
        let opts = Options { insecure_lab_proofs: cfg.insecure_lab_proofs, ..Options::default() };
        let client = Client::new(read_json(&cfg.directory)?, opts)?;
        tasks.push(tokio::spawn(async move {
            e.follow(client).await;
            Ok(())
        }));
    }
    Ok(Running { endpoint, node: kept, zones, tasks })
}

/// Node files of a network created by [`init`], in name order.
pub fn node_files(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir.join("nodes"))?
        .map(|e| Ok(e?.path()))
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    v.sort();
    Ok(v)
}
