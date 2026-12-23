use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::manifest::{Manifest, Params, PreviousGeneration};
use ordns_core::name::Name;
use ordns_core::tvoprf::EvaluatorSet;
use ordns_core::types::*;
use ordns_node::bridge;
use ordns_node::ceremony::{self, Participant, Seat};
use ordns_node::client::{Answer, Cache, Client, Options, Privacy};
use ordns_node::config::*;
use ordns_node::devnet::{self, Plan};
use ordns_node::import;
use ordns_node::msg::Receipt;
use ordns_node::node::now;
use ordns_node::setup::*;
use ordns_node::stub::{Front, FrontOptions};
use ordns_node::zone::*;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Oblivious Replicated Domain Name System (experimental profile v0.1).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Args, Clone)]
struct Net {
    /// Network directory file.
    #[arg(long, short, env = "ORDNS_DIRECTORY", default_value = "devnet/directory.json")]
    directory: PathBuf,
    /// Hide this host's address behind a relay and gateway (Oblivious HTTP).
    #[arg(long)]
    oblivious: bool,
    /// Hide from the replicas which object is read. Alone, this means `he`:
    /// homomorphic encryption, private even against a single replica.
    #[arg(long, value_enum, env = "ORDNS_PRIVATE", value_name = "MODE")]
    #[arg(num_args = 0..=1, require_equals = true, default_value = "off", default_missing_value = "he")]
    private: Privacy,
    /// Accept a network whose proofs are forgeable. Laboratory use only.
    #[arg(long, env = "ORDNS_INSECURE_LAB_PROOFS")]
    insecure_lab_proofs: bool,
    /// Rollback-protection state; defaults to a file beside the directory.
    #[arg(long)]
    state: Option<PathBuf>,
    /// Key of the encrypted local cache; best kept on another volume.
    #[arg(long)]
    cache_key: Option<PathBuf>,
    #[arg(long)]
    no_cache: bool,
    /// Ignore answers verified within the freshness window.
    #[arg(long)]
    fresh: bool,
    /// Delay submissions by a random number of seconds up to this.
    #[arg(long, default_value_t = 0)]
    max_delay: u64,
}

impl Net {
    fn client(&self) -> Result<Client> {
        Client::new(read_json(&self.directory)?, self.options())
    }
    fn options(&self) -> Options {
        let state = self.state.clone().unwrap_or_else(|| self.directory.with_file_name("client-state.cbor"));
        Options {
            oblivious: self.oblivious,
            privacy: self.private,
            insecure_lab_proofs: self.insecure_lab_proofs,
            cache: (!self.no_cache).then(|| Cache {
                file: state.with_extension("cache"),
                key: self.cache_key.clone().unwrap_or_else(|| state.with_extension("key")),
            }),
            state_file: Some(state),
            names: 0,
            fresh: self.fresh,
            max_delay: Duration::from_secs(self.max_delay),
        }
    }
}

#[derive(Args)]
struct Bridge {
    #[arg(long, default_value = "127.0.0.1:5300")]
    listen: SocketAddr,
    /// Database of the replica; built up from the network if missing.
    #[arg(long, default_value = "bridge.redb")]
    db: PathBuf,
    /// Serve on an address other hosts can reach. Between them and here,
    /// DNS is as unprotected as ever: keep it to a trusted network.
    #[arg(long)]
    public: bool,
    /// Answers kept ready to send.
    #[arg(long, default_value_t = 1_000_000)]
    answers: usize,
    /// Names whose evaluation is remembered, for good.
    #[arg(long, default_value_t = 1_000_000)]
    names: usize,
    /// Threads for UDP; zero means one per processor.
    #[arg(long, default_value_t = 0)]
    workers: usize,
    #[arg(long, default_value_t = 3600)]
    max_ttl: u32,
    /// Name servers to announce, if the parent zone delegates to bridges.
    #[arg(long, value_parser = |s: &str| Name::parse(s).map_err(|e| e.to_string()))]
    ns: Vec<Name>,
    /// Resolver for names outside the migrated scopes. Off by default.
    #[arg(long)]
    legacy: Option<SocketAddr>,
    #[command(flatten)]
    net: Net,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create or run a complete local network.
    #[command(subcommand)]
    Devnet(Devnet),
    /// Run one node from its configuration file.
    Node { config: PathBuf },
    /// Create a node of your own, to join or found a network.
    #[command(name = "node-init")]
    NodeInit {
        /// evaluator, validator, replica, relay or gateway.
        role: String,
        /// Secret node file; what others need goes to `<file>.public`.
        file: PathBuf,
        #[arg(long)]
        listen: SocketAddr,
        /// Address others can reach; defaults to `--listen`.
        #[arg(long)]
        advertise: Option<SocketAddr>,
        #[arg(long, default_value = "directory.json")]
        directory: PathBuf,
        /// Relays only: the gateway's `.public` file.
        #[arg(long)]
        gateway: Option<PathBuf>,
        /// Accept a network whose proofs anyone can forge.
        #[arg(long, env = "ORDNS_INSECURE_LAB_PROOFS")]
        insecure_lab_proofs: bool,
    },
    /// Generate an Ed25519 key file and print its public key.
    Keygen { file: PathBuf },
    /// Distributed key generation and resharing among evaluators.
    #[command(subcommand)]
    Ceremony(CeremonyCmd),
    /// Assemble the genesis and directory of a new network.
    Found(Found),
    /// Emit cover traffic through the relay until interrupted.
    Cover {
        /// Mean number of seconds between rounds.
        #[arg(long, default_value_t = 60)]
        interval: u64,
        /// Also emit dummy publications.
        #[arg(long)]
        submissions: bool,
        #[command(flatten)]
        net: Net,
    },
    /// Manage a zone as its holder.
    #[command(subcommand)]
    Zone(ZoneCmd),
    /// Act as a registration authority.
    #[command(subcommand)]
    Registrar(RegistrarCmd),
    /// Change the network configuration (governance keys required).
    #[command(subcommand)]
    Governance(GovernanceCmd),
    /// Resolve a name with full verification.
    Resolve {
        name: String,
        #[arg(default_value = "A")]
        rtype: RrType,
        #[command(flatten)]
        net: Net,
    },
    /// Serve conventional DNS on a loopback address.
    Stub {
        #[arg(long, default_value = "127.0.0.1:5353")]
        listen: SocketAddr,
        /// Resolver for names outside the migrated scopes. Off by default.
        #[arg(long)]
        legacy: Option<SocketAddr>,
        #[command(flatten)]
        net: Net,
    },
    /// Serve conventional DNS to existing resolvers, from a replica of the
    /// state kept in this process. See docs/adocao.md.
    Bridge(Bridge),
    /// Print the configuration that makes an existing DNS server hand the
    /// migrated scopes to a bridge.
    Connect {
        server: bridge::Server,
        /// Address of the bridge.
        #[arg(long, default_value = "127.0.0.1:5300")]
        bridge: SocketAddr,
        #[command(flatten)]
        net: Net,
    },
    /// Show the verified checkpoint and the height of every node.
    Status {
        #[command(flatten)]
        net: Net,
    },
}

#[derive(Subcommand)]
enum CeremonyCmd {
    /// Create this evaluator's seat; send `<seat>.public` to the others.
    Seat {
        seat: PathBuf,
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        advertise: Option<SocketAddr>,
    },
    /// Combine everyone's `.public` files, in evaluator order, into the plan
    /// that all participants must run identically.
    Plan {
        out: PathBuf,
        #[arg(required = true)]
        participants: Vec<PathBuf>,
        #[arg(long)]
        network_id: String,
        #[arg(long)]
        threshold: u64,
        #[arg(long, default_value_t = 1)]
        generation: u64,
        /// Refresh the shares of the current key instead of making a new one.
        #[arg(long)]
        reshare: Option<PathBuf>,
    },
    /// Take part; the share goes into the node file, the public set to `out`.
    Run {
        plan: PathBuf,
        seat: PathBuf,
        node: PathBuf,
        out: PathBuf,
        /// Seconds to wait for the others.
        #[arg(long, default_value_t = 600)]
        patience: u64,
    },
}

#[derive(Args)]
struct Found {
    out: PathBuf,
    #[arg(long)]
    network_id: String,
    /// Public set produced by the ceremony.
    #[arg(long)]
    evaluators: PathBuf,
    /// `.public` files of all nodes; evaluators in ceremony order.
    #[arg(long = "node", required = true)]
    nodes: Vec<PathBuf>,
    /// `PUBLIC_KEY:SCOPE`; repeatable.
    #[arg(long = "issuer")]
    issuers: Vec<String>,
    #[arg(long = "governance-key", required = true)]
    governance_keys: Vec<String>,
    #[arg(long, default_value_t = 1)]
    governance_threshold: u64,
    #[arg(long = "migrated-scope")]
    migrated_scopes: Vec<String>,
    /// Evaluators should be configured with `tokens_required` as well.
    #[arg(long)]
    tokens_required: bool,
    #[arg(long, env = "ORDNS_INSECURE_LAB_PROOFS")]
    insecure_lab_proofs: bool,
}

#[derive(Subcommand)]
enum Devnet {
    Init {
        #[arg(long, default_value = "devnet")]
        dir: PathBuf,
        #[arg(long, default_value_t = 7400)]
        base_port: u16,
        /// Namespace the bundled registration authority may certify.
        #[arg(long, default_value = "example")]
        scope: String,
        /// Forgeable instant proofs instead of real zero-knowledge ones.
        #[arg(long)]
        insecure_lab_proofs: bool,
        /// Evaluators demand blind tokens.
        #[arg(long)]
        tokens_required: bool,
    },
    Run {
        #[arg(long, default_value = "devnet")]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum ZoneCmd {
    /// Create keys and a certification request (`<file>.request`).
    Init {
        file: PathBuf,
        apex: String,
        /// Also create an offline recovery key here.
        #[arg(long)]
        recovery: Option<PathBuf>,
    },
    /// Replace lost or stolen zone keys: creates a new zone file and a
    /// recovery request for the authority.
    Recover { recovery: PathBuf, file: PathBuf },
    /// Install the grant returned by the authority.
    Install { file: PathBuf, grant: PathBuf },
    /// Publish the complete set of records of one name.
    Set {
        file: PathBuf,
        name: String,
        /// `TYPE TTL VALUE`, e.g. "A 300 192.0.2.10"; repeatable.
        #[arg(required = true)]
        records: Vec<String>,
        #[arg(long, default_value_t = 7)]
        lease_days: u64,
        #[command(flatten)]
        net: Net,
    },
    /// Publish an authenticated deletion.
    Delete {
        file: PathBuf,
        name: String,
        #[command(flatten)]
        net: Net,
    },
    /// Publish a zone from the server that is authoritative for it today, by
    /// zone transfer. Editing goes on there, as before.
    Sync(Sync),
    /// Republish the whole inventory: renews leases, and migrates it after a
    /// key generation change or a new grant.
    Renew {
        file: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// List the local inventory.
    List { file: PathBuf },
}

#[derive(Args)]
struct Sync {
    file: PathBuf,
    /// The authoritative server. It must allow transfers to this host.
    #[arg(long)]
    from: SocketAddr,
    /// File with the transfer key, `[algorithm:]name:base64`. Without one,
    /// whoever controls the path to the server controls the zone.
    #[arg(long)]
    tsig: Option<PathBuf>,
    /// Keep following the server, looking for changes every so many seconds.
    #[arg(long)]
    every: Option<u64>,
    /// Address to receive NOTIFY on, to follow changes at once.
    #[arg(long, requires = "every")]
    notify: Option<SocketAddr>,
    /// Publications under way at once. Each real proof takes minutes on all
    /// processors: leave it at one unless the proofs are laboratory ones.
    #[arg(long, default_value_t = 1)]
    parallel: usize,
    /// Publish even if some records have no equivalent here.
    #[arg(long)]
    partial: bool,
    /// Accept a transfer without most of the names published so far.
    #[arg(long)]
    allow_shrink: bool,
    /// Only say what would be done.
    #[arg(long)]
    dry_run: bool,
    #[arg(long, default_value_t = 7)]
    lease_days: u64,
    #[command(flatten)]
    net: Net,
}

#[derive(Subcommand)]
enum RegistrarCmd {
    Issue {
        request: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "devnet/registrar.json")]
        registrar: PathBuf,
        #[arg(long, default_value_t = 365)]
        days: u64,
        /// Write operations per UTC day.
        #[arg(long, default_value_t = 100)]
        quota: u64,
    },
    /// Create an authority's key; governance must then admit it.
    Init {
        registrar: PathBuf,
        #[arg(long)]
        network_id: String,
    },
    /// Honour a recovery request: revoke the old grants, issue a new one.
    Recover {
        request: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "devnet/registrar.json")]
        registrar: PathBuf,
        #[arg(long, default_value_t = 365)]
        days: u64,
        #[arg(long, default_value_t = 100)]
        quota: u64,
        #[command(flatten)]
        net: Net,
    },
    /// Revoke the live grants of an apex.
    Revoke {
        apex: String,
        #[arg(long, default_value = "devnet/registrar.json")]
        registrar: PathBuf,
        #[command(flatten)]
        net: Net,
    },
}

#[derive(Args)]
struct Gov {
    /// Governance keys at hand; repeatable.
    #[arg(long = "key", default_value = "devnet/governance.json")]
    keys: Vec<PathBuf>,
    /// Where to leave the proposal if more signatures are needed.
    #[arg(long, default_value = "proposal.json")]
    out: PathBuf,
    #[command(flatten)]
    net: Net,
}

#[derive(Subcommand)]
enum GovernanceCmd {
    /// Admit a registration authority for a scope.
    AdmitIssuer {
        public_key: String,
        scope: String,
        /// Removed authorities whose grants it may revoke.
        #[arg(long)]
        succeeds: Vec<String>,
        #[command(flatten)]
        gov: Gov,
    },
    RemoveIssuer {
        public_key: String,
        #[command(flatten)]
        gov: Gov,
    },
    /// Put a ceremony's result in force: a reshared or a new global key.
    SetEvaluators {
        set: PathBuf,
        /// Days during which the previous key generation stays readable. Zero
        /// cuts it off, for a compromised key.
        #[arg(long, default_value_t = 14)]
        transition_days: u64,
        #[command(flatten)]
        gov: Gov,
    },
    /// Replace the validator committee, in consensus order.
    SetValidators {
        #[arg(required = true)]
        public_keys: Vec<String>,
        #[command(flatten)]
        gov: Gov,
    },
    /// Replace the governance keys themselves.
    SetGovernance {
        #[arg(long)]
        threshold: u64,
        #[arg(required = true)]
        public_keys: Vec<String>,
        #[command(flatten)]
        gov: Gov,
    },
    /// Show what a proposal changes.
    Show {
        proposal: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// Add signatures to a proposal, submitting it once there are enough.
    Sign {
        proposal: PathBuf,
        #[command(flatten)]
        gov: Gov,
    },
    /// Declare a namespace as served by ORDNS only.
    MigrateScope {
        scope: String,
        #[command(flatten)]
        gov: Gov,
    },
}

fn finalized(what: &str, r: &Receipt, t: Instant) {
    let b = &r.checkpoint.body;
    let n = r.checkpoint.quorum_certificate.signatures.len();
    println!("{what}: final at height {} ({n} validator signatures, {:.1?})", b.height, t.elapsed());
}

async fn govern(g: Gov, edit: impl FnOnce(&mut Manifest) -> Result<()>) -> Result<()> {
    let client = g.net.client()?;
    let (_, current) = client.status().await?;
    let mut m = current.clone();
    m.sequence += 1;
    m.previous_manifest = current.digest();
    edit(&mut m)?;
    m.validate()?;
    collect(g, client, current, Proposal::new(&m)).await
}

/// Signs with the keys at hand; submits, or saves for the next signer.
async fn collect(g: Gov, client: Client, current: Manifest, mut p: Proposal) -> Result<()> {
    describe(&current, &p.manifest()?).iter().for_each(|l| println!("{l}"));
    for k in &g.keys {
        let key = SigningKey::from_bytes(&hex32(&read_json::<String>(k)?)?);
        p.sign(&current, &key).with_context(|| k.display().to_string())?;
    }
    let (have, need) = (p.signatures.len() as u64, current.governance_threshold);
    if have < need {
        write_json(&g.out, &p, false)?;
        println!("{have} of {need} signatures; pass {} on to the next signer", g.out.display());
        return Ok(());
    }
    let t = Instant::now();
    let r = client.govern(p.signed()?).await?;
    finalized("configuration", &r, t);
    Ok(())
}

async fn governance(c: GovernanceCmd) -> Result<()> {
    let keys = |v: &[String]| v.iter().map(|k| hex32(k)).collect::<Result<Vec<_>>>();
    match c {
        GovernanceCmd::AdmitIssuer { public_key, scope, succeeds, gov } => {
            let entry = IssuerEntry {
                public_key: hex32(&public_key)?,
                scope: Name::parse(&scope)?,
                policy_version: 1,
                not_before: now(),
                not_after: now() + 3650 * DAY,
                succeeds: keys(&succeeds)?,
            };
            let push = |m: &mut Manifest| {
                m.issuers.push(entry);
                Ok(())
            };
            govern(gov, push).await
        }
        GovernanceCmd::RemoveIssuer { public_key, gov } => {
            let k = hex32(&public_key)?;
            let remove = |m: &mut Manifest| {
                let n = m.issuers.len();
                m.issuers.retain(|i| i.public_key != k);
                ensure!(m.issuers.len() < n, "no such issuer");
                Ok(())
            };
            govern(gov, remove).await
        }
        GovernanceCmd::MigrateScope { scope, gov } => {
            let scope = Name::parse(&scope)?;
            let push = |m: &mut Manifest| {
                m.migrated_scopes.push(scope);
                Ok(())
            };
            govern(gov, push).await
        }
        GovernanceCmd::SetEvaluators { set, transition_days, gov } => {
            let set = EvaluatorSet::from_cbor(&hex::decode(read_json::<String>(&set)?)?)?;
            let replace = |m: &mut Manifest| {
                if set.generation > m.evaluators.generation {
                    m.previous_generation = (transition_days > 0).then(|| PreviousGeneration {
                        evaluators: m.evaluators.clone(),
                        readable_until: now() + transition_days * DAY,
                    });
                }
                m.evaluators = set;
                Ok(())
            };
            govern(gov, replace).await
        }
        GovernanceCmd::SetValidators { public_keys, gov } => {
            let v = keys(&public_keys)?;
            let replace = |m: &mut Manifest| {
                m.validators = v;
                Ok(())
            };
            govern(gov, replace).await
        }
        GovernanceCmd::SetGovernance { threshold, public_keys, gov } => {
            let v = keys(&public_keys)?;
            let replace = |m: &mut Manifest| {
                (m.governance_keys, m.governance_threshold) = (v, threshold);
                Ok(())
            };
            govern(gov, replace).await
        }
        GovernanceCmd::Show { proposal, net } => {
            let (_, current) = net.client()?.status().await?;
            let p: Proposal = read_json(&proposal)?;
            describe(&current, &p.manifest()?).iter().for_each(|l| println!("{l}"));
            println!("{} of {} signatures", p.signatures.len(), current.governance_threshold);
            Ok(())
        }
        GovernanceCmd::Sign { proposal, gov } => {
            let client = gov.net.client()?;
            let (_, current) = client.status().await?;
            collect(gov, client, current, read_json(&proposal)?).await
        }
    }
}

fn beside(file: &Path, suffix: &str) -> PathBuf {
    PathBuf::from(format!("{}.{suffix}", file.display()))
}

fn fresh_file(p: &Path) -> Result<()> {
    ensure!(!p.exists(), "{} already exists", p.display());
    Ok(())
}

fn new_key(file: &Path) -> Result<SigningKey> {
    fresh_file(file)?;
    let k = SigningKey::from_bytes(&ordns_core::publish::random32());
    write_json(file, &hex::encode(k.to_bytes()), true)?;
    Ok(k)
}

async fn ceremony_cmd(c: CeremonyCmd) -> Result<()> {
    match c {
        CeremonyCmd::Seat { seat, listen, advertise } => {
            fresh_file(&seat)?;
            let s = Seat::generate(listen)?;
            write_json(&seat, &s, true)?;
            let public = beside(&seat, "public");
            write_json(&public, &s.participant(advertise.unwrap_or(listen))?, false)?;
            println!("send {} to the other participants", public.display());
        }
        CeremonyCmd::Plan { out, participants, network_id, threshold, generation, reshare } => {
            let participants =
                participants.iter().map(|p| read_json::<Participant>(p)).collect::<Result<_>>()?;
            let base: Option<String> = reshare.map(|p| read_json(&p)).transpose()?;
            let mut plan =
                ceremony::Plan { network_id, generation, sharing_epoch: 0, threshold, participants, base };
            if let Some(b) = plan.base_set()? {
                (plan.generation, plan.sharing_epoch) = (b.generation, b.sharing_epoch + 1);
            }
            plan.validate()?;
            write_json(&out, &plan, false)?;
            println!("plan {}; every participant must see this same number", hex::encode(plan.id()?));
        }
        CeremonyCmd::Run { plan, seat, node, out, patience } => {
            let (plan, seat): (ceremony::Plan, Seat) = (read_json(&plan)?, read_json(&seat)?);
            println!("plan {}", hex::encode(plan.id()?));
            let cfg = NodeConfig::load(&node)?;
            let Role::Evaluator { shares, .. } = &cfg.role else { bail!("not an evaluator's node file") };
            let base = plan.base_set()?;
            let previous = base.as_ref().and_then(|b| {
                shares.iter().find(|s| (s.generation, s.sharing_epoch) == (b.generation, b.sharing_epoch))
            });
            let previous = previous.map(ShareFile::share).transpose()?;
            let done = ceremony::run(&plan, &seat, previous.as_ref(), Duration::from_secs(patience)).await?;
            install_share(&node, &done)?;
            write_json(&out, &hex::encode(done.set.to_cbor()), false)?;
            println!("evaluator {}: share stored, public set in {}", done.share.index, out.display());
        }
    }
    Ok(())
}

fn found_network(f: Found) -> Result<()> {
    fresh_file(&f.out)?;
    let issuer = |s: &String| {
        let (k, scope) = s.split_once(':').context("expected `PUBLIC_KEY:SCOPE`")?;
        Ok((hex32(k)?, Name::parse(scope)?))
    };
    let dir = found(Founding {
        network_id: f.network_id,
        evaluators: EvaluatorSet::from_cbor(&hex::decode(read_json::<String>(&f.evaluators)?)?)?,
        nodes: f.nodes.iter().map(|p| read_json(p)).collect::<Result<_>>()?,
        issuers: f.issuers.iter().map(issuer).collect::<Result<_>>()?,
        governance_keys: f.governance_keys.iter().map(|k| hex32(k)).collect::<Result<_>>()?,
        governance_threshold: f.governance_threshold,
        migrated_scopes: f.migrated_scopes.iter().map(|s| Ok(Name::parse(s)?)).collect::<Result<_>>()?,
        tokens_required: f.tokens_required,
        lab_proofs: f.insecure_lab_proofs,
        params: Params::default(),
    })?;
    write_json(&f.out, &dir, false)?;
    let id = hex::encode(dir.genesis()?.manifest.digest());
    println!("genesis {id}\ndistribute {} to every operator and client", f.out.display());
    Ok(())
}

async fn zone(cmd: ZoneCmd) -> Result<()> {
    match cmd {
        ZoneCmd::Init { file, apex, recovery } => {
            let apex = Name::parse(&apex)?;
            let rec = match &recovery {
                Some(p) => {
                    fresh_file(p)?;
                    let r = RecoveryFile::generate(&apex);
                    write_json(p, &r, true)?;
                    println!("recovery key in {}; move it offline", p.display());
                    Some(r)
                }
                None => None,
            };
            let z = Zone::create_recoverable(&file, &apex, rec.as_ref())?;
            let out = PathBuf::from(format!("{}.request", file.display()));
            write_json(&out, &z.request()?, false)?;
            println!(
                "keys in {} (keep it secret and backed up); request in {}",
                file.display(),
                out.display()
            );
        }
        ZoneCmd::Recover { recovery, file } => {
            let rec: RecoveryFile = read_json(&recovery)?;
            let z = Zone::create_recoverable(&file, &Name::parse(&rec.apex)?, Some(&rec))?;
            let out = beside(&file, "request");
            write_json(&out, &rec.request(&z)?, false)?;
            println!("new keys in {}; send {} to the authority", file.display(), out.display());
        }
        ZoneCmd::Install { file, grant } => {
            Zone::load(&file)?.install(read_json(&grant)?)?;
            println!("grant installed");
        }
        ZoneCmd::Set { file, name, records, lease_days, net } => {
            let sets = group(records.iter().map(|r| parse_rr(r)).collect::<Result<_>>()?)?;
            let (name, t) = (Name::parse(&name)?, Instant::now());
            let r = Zone::load(&file)?.publish(&net.client()?, &name, sets, lease_days * DAY).await?;
            finalized(&name.to_string(), &r, t);
        }
        ZoneCmd::Delete { file, name, net } => {
            let (name, t) = (Name::parse(&name)?, Instant::now());
            let r = Zone::load(&file)?.publish(&net.client()?, &name, vec![], 7 * DAY).await?;
            finalized(&format!("{name} deleted"), &r, t);
        }
        ZoneCmd::Sync(s) => {
            let key = s.tsig.map(|p| std::fs::read_to_string(&p).with_context(|| p.display().to_string()));
            let o = import::SyncOptions {
                server: s.from,
                key: key.transpose()?.map(|k| k.parse()).transpose()?,
                partial: s.partial,
                shrink: s.allow_shrink,
                dry_run: s.dry_run,
                parallel: s.parallel,
                lease: s.lease_days * DAY,
            };
            let (mut z, client) = (Zone::load(&s.file)?, s.net.client()?);
            match s.every.filter(|_| !s.dry_run) {
                Some(t) => {
                    let every = Duration::from_secs(t.max(1));
                    import::follow(&mut z, &client, &o, every, s.notify).await?;
                }
                None => {
                    let serial = import::sync(&mut z, &client, &o).await?;
                    println!("{}: {} names, serial {serial}", z.file.apex, z.file.inventory.len());
                }
            }
        }
        ZoneCmd::Renew { file, net } => {
            let (mut z, client) = (Zone::load(&file)?, net.client()?);
            // In random order: the sequence would otherwise link the objects
            // of successive renewals to each other.
            let mut all = z.inventory()?;
            all.sort_by_cached_key(|_| ordns_core::publish::random32());
            for (name, sets) in all {
                let t = Instant::now();
                let r = z.publish(&client, &name, sets, 7 * DAY).await?;
                finalized(&name.to_string(), &r, t);
            }
        }
        ZoneCmd::List { file } => {
            for (name, sets) in Zone::load(&file)?.inventory()? {
                print_sets(sets.iter().map(|s| (&name, s)));
            }
        }
    }
    Ok(())
}

fn print_sets<'a>(sets: impl IntoIterator<Item = (&'a Name, &'a RRset)>) {
    for (n, s) in sets {
        for v in &s.values {
            println!("{n}\t{}\t{}\t{}", s.ttl, s.rtype, format_rdata(v));
        }
    }
}

async fn registrar(cmd: RegistrarCmd) -> Result<()> {
    match cmd {
        RegistrarCmd::Issue { request, out, registrar, days, quota } => {
            let mut r: Registrar = read_json(&registrar)?;
            let g = r.issue(&read_json(&request)?, days * DAY, quota)?;
            // Record first: an unrecorded grant could never be revoked.
            write_json(&registrar, &r, true)?;
            write_json(&out, &g, true)?;
            println!("grant for {} in {}", g.apex, out.display());
        }
        RegistrarCmd::Init { registrar, network_id } => {
            fresh_file(&registrar)?;
            let k = SigningKey::from_bytes(&ordns_core::publish::random32());
            let r = Registrar { network_id, signing_key: hex::encode(k.to_bytes()), issued: vec![] };
            write_json(&registrar, &r, true)?;
            println!("{}", hex::encode(k.verifying_key().to_bytes()));
        }
        RegistrarCmd::Recover { request, out, registrar, days, quota, net } => {
            let (mut r, req): (Registrar, RequestFile) = (read_json(&registrar)?, read_json(&request)?);
            let old = r.verify_recovery(&req)?;
            revoke_grants(&mut r, &registrar, &old, &net).await?;
            let g = r.issue(&req, days * DAY, quota)?;
            write_json(&registrar, &r, true)?;
            write_json(&out, &g, true)?;
            println!("new grant for {} in {}", g.apex, out.display());
        }
        RegistrarCmd::Revoke { apex, registrar, net } => {
            let mut r: Registrar = read_json(&registrar)?;
            let live = r.live(&Name::parse(&apex)?);
            ensure!(!live.is_empty(), "no live grant for that apex");
            revoke_grants(&mut r, &registrar, &live, &net).await?;
        }
    }
    Ok(())
}

async fn revoke_grants(r: &mut Registrar, file: &Path, which: &[usize], net: &Net) -> Result<()> {
    let (key, client) = (r.key()?, net.client()?);
    let pk = key.verifying_key().to_bytes();
    for i in which {
        let ((grant, sig), t) = (r.issued[*i].file.parse()?, Instant::now());
        let receipt = client.revoke(&key, pk, &grant, sig).await?;
        r.issued[*i].revoked = true;
        write_json(file, r, true)?;
        finalized(&format!("{} revoked", grant.zone_apex), &receipt, t);
    }
    Ok(())
}

async fn wait_for(nodes: Vec<devnet::Running>) -> Result<()> {
    let mut tasks = tokio::task::JoinSet::new();
    let endpoints: Vec<_> = nodes.iter().map(|n| n.endpoint.clone()).collect();
    nodes.into_iter().flat_map(|n| n.tasks).for_each(|t| {
        tasks.spawn(t);
    });
    let result = tokio::select! {
        r = tokio::signal::ctrl_c() => r.map_err(Into::into),
        Some(r) = tasks.join_next(), if !tasks.is_empty() => {
            r??.context("node stopped")
        }
    };
    for e in endpoints {
        e.close(0u32.into(), b"shutdown");
        let _ = tokio::time::timeout(Duration::from_secs(1), e.wait_idle()).await;
    }
    result
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn,ordns_node=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    match Cli::parse().cmd {
        Cmd::Devnet(Devnet::Init { dir, base_port, scope, insecure_lab_proofs, tokens_required }) => {
            let scope = Name::parse(&scope)?;
            devnet::init(
                &dir,
                &Plan {
                    base_port,
                    scope,
                    lab_proofs: insecure_lab_proofs,
                    tokens_required,
                    ..Plan::default()
                },
            )?;
            println!("network created in {}; start it with `ordns devnet run`", dir.display());
        }
        Cmd::Devnet(Devnet::Run { dir }) => {
            let mut nodes = vec![];
            for f in devnet::node_files(&dir)? {
                nodes.push(
                    devnet::start(&NodeConfig::load(&f)?).await.with_context(|| f.display().to_string())?,
                );
            }
            println!("{} nodes running; Ctrl-C to stop", nodes.len());
            wait_for(nodes).await?;
        }
        Cmd::Node { config } => wait_for(vec![devnet::start(&NodeConfig::load(&config)?).await?]).await?,
        Cmd::Zone(c) => zone(c).await?,
        Cmd::Registrar(c) => registrar(c).await?,
        Cmd::Governance(c) => governance(c).await?,
        Cmd::Ceremony(c) => ceremony_cmd(c).await?,
        Cmd::Found(f) => found_network(f)?,
        Cmd::Keygen { file } => println!("{}", hex::encode(new_key(&file)?.verifying_key().to_bytes())),
        Cmd::NodeInit { role, file, listen, advertise, directory, gateway, insecure_lab_proofs } => {
            let gateway = gateway.map(|p| read_json::<PublicNode>(&p)).transpose()?.map(|g| g.peer);
            let n = create_node(&role, &file, listen, advertise.unwrap_or(listen), &directory, gateway)?;
            NodeConfig::update(&file, |c| {
                c.insecure_lab_proofs = insecure_lab_proofs;
                Ok(insecure_lab_proofs)
            })?;
            write_json(&beside(&file, "public"), &n, false)?;
            println!("{}", serde_json::to_string_pretty(&n)?);
        }
        Cmd::Cover { interval, submissions, mut net } => {
            net.oblivious = true;
            let client = net.client()?;
            loop {
                if let Err(e) = client.cover(submissions).await {
                    tracing::warn!("cover traffic: {e}");
                }
                // Exponential gaps: a Poisson process has no rhythm to learn.
                let u = (rand_core::RngCore::next_u32(&mut rand_core::OsRng) as f64 + 1.0) / 4294967297.0;
                tokio::time::sleep(Duration::from_secs_f64(-u.ln() * interval as f64)).await;
            }
        }
        Cmd::Resolve { name, rtype, net } => {
            let (client, t) = (net.client()?, Instant::now());
            let r = client.resolve(&Name::parse(&name)?, rtype).await?;
            let (status, sets) = match &r.answer {
                Answer::Found { rrsets } => ("NOERROR", rrsets),
                Answer::NoData { aliases } => ("NODATA", aliases),
                Answer::NxDomain { aliases } => ("NXDOMAIN", aliases),
            };
            print_sets(sets.iter().map(|(n, s)| (n, s)));
            println!(
                ";; {status}, verified at height {} ({} s old), {:.0?}",
                r.checkpoint.height,
                now().saturating_sub(r.checkpoint.commit_time),
                t.elapsed()
            );
        }
        Cmd::Stub { listen, legacy, net } => {
            Arc::new(Front::new(net.client()?, FrontOptions { legacy, ..FrontOptions::default() }))
                .serve(listen)
                .await?;
        }
        Cmd::Bridge(b) => {
            let front = FrontOptions {
                legacy: b.legacy,
                public: b.public,
                answers: b.answers,
                workers: b.workers,
                max_ttl: b.max_ttl,
                ns: b.ns,
            };
            let dir = read_json(&b.net.directory)?;
            let opts = Options { names: b.names, ..b.net.options() };
            bridge::Bridge::open(dir, &b.db, opts, front)?.serve(b.listen).await?;
        }
        Cmd::Connect { server, bridge, net } => {
            let (_, m) = net.client()?.status().await?;
            print!("{}", bridge::snippet(server, bridge, &m.migrated_scopes));
        }
        Cmd::Status { net } => {
            let client = Arc::new(net.client()?);
            let (cp, m) = client.status().await?;
            println!("network {}, configuration {}, proofs {}", m.network_id, m.sequence, m.proof_system);
            println!("verified height {}, {} s old", cp.height(), now().saturating_sub(cp.body.commit_time));
            for (p, r) in client.survey().await {
                match r {
                    Ok(c) => println!("  {}  height {}", p.addr, c.height()),
                    Err(e) => println!("  {}  {e}", p.addr),
                }
            }
        }
    }
    Ok(())
}
