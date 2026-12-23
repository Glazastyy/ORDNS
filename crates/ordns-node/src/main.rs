use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use ed25519_dalek::SigningKey;
use ordns_core::manifest::{Manifest, SignedManifest};
use ordns_core::name::Name;
use ordns_core::types::*;
use ordns_node::client::{Answer, Client, Options};
use ordns_node::config::*;
use ordns_node::devnet::{self, Plan};
use ordns_node::msg::Receipt;
use ordns_node::node::now;
use ordns_node::stub::Stub;
use ordns_node::zone::*;
use std::net::SocketAddr;
use std::path::PathBuf;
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
    /// Hide which object is read (two-server PIR; linear cost).
    #[arg(long)]
    private: bool,
    /// Accept a network whose proofs are forgeable. Laboratory use only.
    #[arg(long, env = "ORDNS_INSECURE_LAB_PROOFS")]
    insecure_lab_proofs: bool,
    /// Rollback-protection state; defaults to a file beside the directory.
    #[arg(long)]
    state: Option<PathBuf>,
}

impl Net {
    fn client(&self) -> Result<Client> {
        let state = self.state.clone().unwrap_or_else(|| self.directory.with_file_name("client-state.cbor"));
        Client::new(
            read_json(&self.directory)?,
            Options {
                oblivious: self.oblivious,
                private: self.private,
                insecure_lab_proofs: self.insecure_lab_proofs,
                state_file: Some(state),
            },
        )
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Create or run a complete local network.
    #[command(subcommand)]
    Devnet(Devnet),
    /// Run one node from its configuration file.
    Node { config: PathBuf },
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
    /// Show the verified checkpoint and the height of every node.
    Status {
        #[command(flatten)]
        net: Net,
    },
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
    },
    Run {
        #[arg(long, default_value = "devnet")]
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum ZoneCmd {
    /// Create keys and a certification request (`<file>.request`).
    Init { file: PathBuf, apex: String },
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
    /// Revoke the live grant of an apex.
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
    #[arg(long, default_value = "devnet/governance.json")]
    key: PathBuf,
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
    let key = SigningKey::from_bytes(&hex32(&read_json::<String>(&g.key)?)?);
    let (client, t) = (g.net.client()?, Instant::now());
    let (_, current) = client.status().await?;
    let mut m = current.clone();
    m.sequence += 1;
    m.previous_manifest = current.digest();
    edit(&mut m)?;
    let me = key.verifying_key().to_bytes();
    let i = current.governance_keys.iter().position(|k| *k == me).context("not a governance key")?;
    let r = client.govern(SignedManifest::sign(m, &[(i as u64, &key)])).await?;
    finalized("configuration", &r, t);
    Ok(())
}

async fn zone(cmd: ZoneCmd) -> Result<()> {
    match cmd {
        ZoneCmd::Init { file, apex } => {
            let z = Zone::create(&file, &Name::parse(&apex)?)?;
            let out = PathBuf::from(format!("{}.request", file.display()));
            write_json(&out, &z.request()?, false)?;
            println!(
                "keys in {} (keep it secret and backed up); request in {}",
                file.display(),
                out.display()
            );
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
        ZoneCmd::Renew { file, net } => {
            let (mut z, client) = (Zone::load(&file)?, net.client()?);
            for (name, sets) in z.inventory()? {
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
        RegistrarCmd::Revoke { apex, registrar, net } => {
            let (mut r, apex): (Registrar, _) = (read_json(&registrar)?, Name::parse(&apex)?.to_string());
            let key = r.key()?;
            let live = r.issued.iter_mut().find(|i| i.file.apex == apex && !i.revoked);
            let live = live.context("no live grant for that apex")?;
            let ((grant, sig), t) = (live.file.parse()?, Instant::now());
            let pk = key.verifying_key().to_bytes();
            let receipt = net.client()?.revoke(&key, pk, &grant, sig).await?;
            live.revoked = true;
            write_json(&registrar, &r, true)?;
            finalized(&format!("{apex} revoked"), &receipt, t);
        }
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
        Cmd::Devnet(Devnet::Init { dir, base_port, scope, insecure_lab_proofs }) => {
            let scope = Name::parse(&scope)?;
            devnet::init(
                &dir,
                &Plan { base_port, scope, lab_proofs: insecure_lab_proofs, ..Plan::default() },
            )?;
            println!("network created in {}; start it with `ordns devnet run`", dir.display());
        }
        Cmd::Devnet(Devnet::Run { dir }) => {
            let mut nodes = vec![];
            for f in devnet::node_files(&dir)? {
                nodes.push(devnet::start(&read_json(&f)?).await.with_context(|| f.display().to_string())?);
            }
            println!("{} nodes running; Ctrl-C to stop", nodes.len());
            wait_for(nodes).await?;
        }
        Cmd::Node { config } => wait_for(vec![devnet::start(&read_json(&config)?).await?]).await?,
        Cmd::Zone(c) => zone(c).await?,
        Cmd::Registrar(c) => registrar(c).await?,
        Cmd::Governance(GovernanceCmd::AdmitIssuer { public_key, scope, succeeds, gov }) => {
            let entry = IssuerEntry {
                public_key: hex32(&public_key)?,
                scope: Name::parse(&scope)?,
                policy_version: 1,
                not_before: now(),
                not_after: now() + 3650 * DAY,
                succeeds: succeeds.iter().map(|s| hex32(s)).collect::<Result<_>>()?,
            };
            govern(gov, |m| {
                m.issuers.push(entry);
                Ok(())
            })
            .await?
        }
        Cmd::Governance(GovernanceCmd::RemoveIssuer { public_key, gov }) => {
            let k = hex32(&public_key)?;
            govern(gov, |m| {
                let n = m.issuers.len();
                m.issuers.retain(|i| i.public_key != k);
                if m.issuers.len() == n {
                    bail!("no such issuer");
                }
                Ok(())
            })
            .await?
        }
        Cmd::Governance(GovernanceCmd::MigrateScope { scope, gov }) => {
            let scope = Name::parse(&scope)?;
            govern(gov, |m| {
                m.migrated_scopes.push(scope);
                Ok(())
            })
            .await?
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
            Arc::new(Stub { client: net.client()?, legacy }).serve(listen).await?;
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
