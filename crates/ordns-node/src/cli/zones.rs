//! Commands of the hierarchy: the root zone, zones, and their servers.

use crate::{beside, finalized, print_sets, Net};
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use ed25519_dalek::SigningKey;
use ordns_core::cbor::Cbor;
use ordns_core::hierarchy::*;
use ordns_core::name::Name;
use ordns_core::rdata::{parse_zone, RData};
use ordns_core::types::{RRset, RrType, DAY};
use ordns_node::config::*;
use ordns_node::domain::*;
use ordns_node::doors::Doors;
use ordns_node::import;
use ordns_node::net::Peer;
use ordns_node::node::now;
use ordns_node::ports;
use ordns_node::resolver::{parse_peer, Resolver};
use ordns_node::setup::PublicNode;
use ordns_node::zone::{group, parse_rr};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Subcommand)]
pub enum RootCmd {
    /// List the top-level domains and their servers.
    Show {
        #[command(flatten)]
        net: Net,
    },
    /// Authorize the servers and the key of a top-level domain, from the
    /// request of its holder (`ordns zone init` writes it).
    Delegate {
        request: PathBuf,
        #[command(flatten)]
        root: RootKeys,
    },
    /// Withdraw the authorization of a top-level domain.
    Remove {
        name: String,
        #[command(flatten)]
        root: RootKeys,
    },
    /// Add signatures to a change, submitting it once there are enough.
    Sign {
        change: PathBuf,
        #[command(flatten)]
        root: RootKeys,
    },
}

#[derive(Args)]
pub struct RootKeys {
    /// Governance keys at hand; repeatable.
    #[arg(long = "key", default_value = "devnet/governance.json")]
    keys: Vec<PathBuf>,
    /// Where to leave the change if more signatures are needed.
    #[arg(long, default_value = "root-change.json")]
    out: PathBuf,
    #[command(flatten)]
    net: Net,
}

/// A change to the root zone on its way from signer to signer.
#[derive(Serialize, Deserialize)]
struct ChangeFile {
    change: String,
    signatures: Vec<(u64, String)>,
}

fn describe(name: &Name, d: &Delegation) -> String {
    let servers: Vec<_> = d.servers.iter().map(|e| e.addr.as_str()).collect();
    let names = if d.naming.is_some() { ", names hidden" } else { "" };
    format!("{name}\tkey {}\tservers {}{names}", hex::encode(&d.key[..8]), servers.join(" "))
}

pub async fn root(c: RootCmd) -> Result<()> {
    match c {
        RootCmd::Show { net } => {
            let root = net.resolver()?.root(true).await?;
            let b = &root.checkpoint.body;
            println!(
                ";; serial {}, verified at height {}, {} s old",
                b.root_serial,
                b.height,
                now().saturating_sub(b.commit_time)
            );
            root.zone.iter().for_each(|(_, _, e)| println!("{}", describe(&e.0, &e.1)));
            Ok(())
        }
        RootCmd::Delegate { request, root } => {
            let (name, d) = read_json::<DelegationRequest>(&request)?.verify()?;
            change_root(root, vec![TopLevel { name, delegation: Some(d) }]).await
        }
        RootCmd::Remove { name, root } => {
            change_root(root, vec![TopLevel { name: Name::parse(&name)?, delegation: None }]).await
        }
        RootCmd::Sign { change, root } => {
            let f = read_json(&change)?;
            sign_root(root, f).await
        }
    }
}

async fn change_root(r: RootKeys, changes: Vec<TopLevel>) -> Result<()> {
    let (cp, m) = r.net.client()?.status().await?;
    let c = RootChange { network_id: m.network_id, serial: cp.body.root_serial + 1, changes };
    sign_root(r, ChangeFile { change: hex::encode(c.to_cbor()), signatures: vec![] }).await
}

async fn sign_root(r: RootKeys, mut f: ChangeFile) -> Result<()> {
    let client = r.net.client()?;
    let (_, m) = client.status().await?;
    let change = RootChange::from_cbor(&hex::decode(&f.change)?)?;
    for c in &change.changes {
        match &c.delegation {
            Some(d) => println!("+ {}", describe(&c.name, d)),
            None => println!("- {}", c.name),
        }
    }
    for k in &r.keys {
        let key = SigningKey::from_bytes(&hex32(&read_json::<String>(k)?)?);
        let public = key.verifying_key().to_bytes();
        let i = m.governance_keys.iter().position(|k| *k == public);
        let i = i.with_context(|| format!("{} is not a governance key", k.display()))? as u64;
        f.signatures.retain(|(j, _)| *j != i);
        f.signatures.push((i, hex::encode(change.sign(&key))));
        f.signatures.sort();
    }
    let (have, need) = (f.signatures.len() as u64, m.governance_threshold);
    if have < need {
        write_json(&r.out, &f, false)?;
        println!("{have} of {need} signatures; pass {} on to the next signer", r.out.display());
        return Ok(());
    }
    let signature =
        |(i, s): &(u64, String)| Ok((*i, hex::decode(s)?.try_into().ok().context("signature length")?));
    let signatures = f.signatures.iter().map(signature).collect::<Result<_>>()?;
    let t = Instant::now();
    let receipt = client.change_root(SignedRootChange { change, signatures }).await?;
    finalized("root zone", &receipt, t);
    Ok(())
}

#[derive(Subcommand)]
pub enum ZoneCmd {
    /// Create the keys of a zone and a request to the holder of its parent
    /// (`<file>.request`). For a top-level domain, that is the root.
    Init {
        file: PathBuf,
        apex: String,
        /// Server of the zone: a `.public` file or
        /// `ADDRESS:PORT#CERTIFICATE_SHA256`; repeatable.
        #[arg(long = "server", required = true)]
        servers: Vec<String>,
        /// Names to give in the NS records of the zone, for conventional DNS.
        #[arg(long)]
        ns: Vec<String>,
        /// Evaluator that hides the names of the zone from its servers;
        /// repeatable. Their shares go to `<file>.share-N`.
        #[arg(long = "evaluator")]
        evaluators: Vec<String>,
        /// Evaluators needed for a lookup; the default is most of them.
        #[arg(long, requires = "evaluators")]
        threshold: Option<u64>,
        #[command(flatten)]
        net: Net,
    },
    /// Write the request to the parent again, perhaps with other servers.
    Request {
        file: PathBuf,
        #[arg(long = "server")]
        servers: Vec<String>,
    },
    /// Authorize the servers and the key of a zone below this one, from the
    /// request of its holder.
    Delegate {
        file: PathBuf,
        request: PathBuf,
        /// Name servers of the child, for conventional DNS.
        #[arg(long)]
        ns: Vec<String>,
        #[command(flatten)]
        net: Net,
    },
    /// Withdraw such an authorization.
    Undelegate {
        file: PathBuf,
        name: String,
        #[command(flatten)]
        net: Net,
    },
    /// Publish the complete set of records of one name.
    Set {
        file: PathBuf,
        name: String,
        /// `TYPE TTL VALUE`, e.g. "A 300 192.0.2.10" or
        /// "MX 300 10 mail.exemplo.net", with names in full; repeatable.
        #[arg(required = true)]
        records: Vec<String>,
        #[command(flatten)]
        net: Net,
    },
    /// Remove all records of a name.
    Delete {
        file: PathBuf,
        name: String,
        #[command(flatten)]
        net: Net,
    },
    /// Replace the contents by those of a master file (RFC 1035).
    Load {
        file: PathBuf,
        master: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// Publish a zone from the server that is authoritative for it today, by
    /// zone transfer. Editing goes on there, as before.
    Sync(Sync),
    /// Send the newest version again to servers that lack it.
    Publish {
        file: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// Sign the zone again, before its signature expires.
    Renew {
        file: PathBuf,
        /// Go on doing so, every so many hours.
        #[arg(long)]
        every: Option<u64>,
        #[command(flatten)]
        net: Net,
    },
    /// Change the key: the new one enters service beside the old one. Give
    /// the request to the parent, then `retire` the old key.
    Rotate {
        file: PathBuf,
        #[command(flatten)]
        net: Net,
    },
    /// Stop using the old key.
    Retire { file: PathBuf },
    /// List the contents.
    List { file: PathBuf },
    /// Show who holds the authority over a zone, verified from the root down.
    Show {
        name: String,
        #[command(flatten)]
        net: Net,
    },
}

#[derive(Args)]
pub struct Sync {
    file: PathBuf,
    /// The authoritative server. It must allow transfers to this host.
    #[arg(long, value_parser = ports::conventional)]
    from: SocketAddr,
    /// File with the transfer key, `[algorithm:]name:base64`. Without one,
    /// whoever controls the path to the server controls the zone.
    #[arg(long)]
    tsig: Option<PathBuf>,
    /// Keep following the server, looking for changes every so many seconds.
    #[arg(long)]
    every: Option<u64>,
    /// Address to receive NOTIFY on, to follow changes at once.
    #[arg(long, requires = "every", value_parser = ports::notify)]
    notify: Option<SocketAddr>,
    /// Accept a transfer without most of the names published so far.
    #[arg(long)]
    allow_shrink: bool,
    /// Only say what would be done.
    #[arg(long)]
    dry_run: bool,
    #[command(flatten)]
    net: Net,
}

fn peer(s: &String) -> Result<Peer> {
    match Path::new(s).exists() {
        true => Ok(read_json::<PublicNode>(Path::new(s))?.peer),
        false => parse_peer(s),
    }
}
fn peers(v: &[String]) -> Result<Vec<Peer>> {
    v.iter().map(peer).collect()
}
fn names(v: &[String]) -> Result<Vec<Name>> {
    v.iter().map(|s| Ok(Name::parse(s)?)).collect()
}
fn write_request(file: &Path, d: &Domain) -> Result<()> {
    let out = beside(file, "request");
    write_json(&out, &d.request()?, false)?;
    let parent = d.apex().parent().filter(|p| p.labels().next().is_some());
    let parent = parent.map_or("the root".into(), |p| format!("`{p}`"));
    println!("give {} to the holder of {parent}", out.display());
    Ok(())
}

async fn publish(d: &Domain, net: &Net, c: Option<&Commit>, t: Instant) -> Result<()> {
    let r: Resolver = net.resolver()?;
    let all = r.publish(d, c).await?;
    let ok = all.iter().filter(|(_, r)| r.is_ok()).count();
    let serial = d.head().map_or(0, |h| h.head.serial);
    println!("{}: version {serial} on {ok} of {} servers, {:.1?}", d.apex(), all.len(), t.elapsed());
    for (p, r) in all {
        if let Err(e) = r {
            println!("  {}  {e}", p.addr);
        }
    }
    Ok(())
}

async fn change(
    file: &Path,
    net: &Net,
    edits: impl FnOnce(&Domain) -> Result<Vec<(Name, Edit)>>,
) -> Result<()> {
    let (mut d, t) = (Domain::load(file)?, Instant::now());
    // Whatever failed to reach the servers earlier goes with it.
    let behind = d.pending()?;
    let edits = edits(&d)?;
    let c = d.commit(edits)?;
    publish(&d, net, (!behind).then_some(&c), t).await
}

pub async fn zone(cmd: ZoneCmd) -> Result<()> {
    match cmd {
        ZoneCmd::Init { file, apex, servers, ns, evaluators, threshold, net } => {
            let (apex, ns) = (Name::parse(&apex)?, names(&ns)?);
            let evaluators = peers(&evaluators)?;
            let most = evaluators.len() as u64 / 2 + 1;
            let hidden = (!evaluators.is_empty()).then(|| (threshold.unwrap_or(most), evaluators));
            let network = read_json::<Directory>(&net.directory)?.genesis()?.manifest.network_id;
            let (mut d, shares) = Domain::create(&file, &network, &apex, peers(&servers)?, hidden)?;
            let edits = vec![(apex.clone(), Edit::Records(initial(&apex, &ns)?))];
            d.commit(edits)?;
            for (i, s) in shares.into_iter().enumerate() {
                let out = beside(&file, &format!("share-{}", i + 1));
                write_json(&out, &ZoneShare { zone_id: d.file.zone_id.clone(), share: s }, true)?;
                println!("give {} to evaluator {} only, over a private channel", out.display(), i + 1);
            }
            println!("keys in {} (keep it secret and backed up)", file.display());
            write_request(&file, &d)?;
        }
        ZoneCmd::Request { file, servers } => {
            let mut d = Domain::load(&file)?;
            if !servers.is_empty() {
                d.file.servers = peers(&servers)?;
                d.save()?;
            }
            write_request(&file, &d)?;
        }
        ZoneCmd::Delegate { file, request, ns, net } => {
            let (name, child) = read_json::<DelegationRequest>(&request)?.verify()?;
            let ns = names(&ns)?;
            let edits = |d: &Domain| {
                ensure!(name != *d.apex() && name.is_within(d.apex()), "{name} is not below {}", d.apex());
                let mut e = vec![(name.clone(), Edit::Delegation(Some(child)))];
                if !ns.is_empty() {
                    let values = ns.iter().map(RData::ns).collect();
                    let set = RRset { rtype: RrType::NS, ttl: 3600, values };
                    e.insert(0, (name, Edit::Records(vec![set])));
                }
                Ok(e)
            };
            change(&file, &net, edits).await?;
        }
        ZoneCmd::Undelegate { file, name, net } => {
            let name = Name::parse(&name)?;
            let edits = |d: &Domain| {
                let c = d.content(&name)?.filter(|c| c.delegation.is_some());
                ensure!(c.is_some(), "{name} is not delegated");
                Ok(vec![(name.clone(), Edit::Delegation(None)), (name, Edit::Records(vec![]))])
            };
            change(&file, &net, edits).await?;
        }
        ZoneCmd::Set { file, name, records, net } => {
            let sets = group(records.iter().map(|r| parse_rr(r)).collect::<Result<_>>()?)?;
            let name = Name::parse(&name)?;
            let edits = |d: &Domain| {
                let mut sets = sets;
                if name == *d.apex() && !sets.iter().any(|s| s.rtype == RrType::SOA) {
                    // The zone's own record stays unless it is replaced.
                    let soa = d.content(&name)?.and_then(|c| c.set(RrType::SOA).cloned());
                    sets.extend(soa);
                    sets.sort_by_key(|s| s.rtype);
                }
                Ok(vec![(name, Edit::Records(sets))])
            };
            change(&file, &net, edits).await?;
        }
        ZoneCmd::Delete { file, name, net } => {
            let name = Name::parse(&name)?;
            change(&file, &net, |_| Ok(vec![(name, Edit::Records(vec![]))])).await?;
        }
        ZoneCmd::Load { file, master, net } => {
            let text = std::fs::read_to_string(&master).with_context(|| master.display().to_string())?;
            let edits = |d: &Domain| {
                let c = contents(d.apex(), parse_zone(&text, d.apex())?);
                c.skipped.iter().for_each(|s| println!("skipped: {s}"));
                ensure!(!c.names.is_empty(), "{} has nothing of {}", master.display(), d.apex());
                d.replacement(c.names)
            };
            change(&file, &net, edits).await?;
        }
        ZoneCmd::Sync(s) => {
            let key = s.tsig.map(|p| std::fs::read_to_string(&p).with_context(|| p.display().to_string()));
            let o = import::SyncOptions {
                server: s.from,
                key: key.transpose()?.map(|k| k.parse()).transpose()?,
                shrink: s.allow_shrink,
                dry_run: s.dry_run,
            };
            let (mut d, r) = (Domain::load(&s.file)?, s.net.resolver()?);
            match s.every.filter(|_| !s.dry_run) {
                Some(t) => {
                    import::follow(&mut d, &r, &o, Duration::from_secs(t.max(1)), s.notify).await?;
                }
                None => {
                    let serial = import::sync(&mut d, &r, &o).await?;
                    println!("{}: {} names, serial {serial}", d.apex(), d.len());
                }
            }
        }
        ZoneCmd::Publish { file, net } => {
            publish(&Domain::load(&file)?, &net, None, Instant::now()).await?;
        }
        ZoneCmd::Renew { file, every, net } => loop {
            let r = change(&file, &net, |_| Ok(vec![])).await;
            let Some(hours) = every else { return r };
            let mut pause = Duration::from_secs(hours.clamp(1, 24 * 7) * 3600);
            if let Err(e) = r {
                tracing::warn!("not renewed, will retry: {e:#}");
                pause = pause.min(Duration::from_secs(300));
            }
            tokio::time::sleep(pause).await;
        },
        ZoneCmd::Rotate { file, net } => {
            let mut d = Domain::load(&file)?;
            d.rotate()?;
            write_request(&file, &d)?;
            drop(d);
            change(&file, &net, |_| Ok(vec![])).await?;
            println!("once the parent has the new key and its TTL has passed, `ordns zone retire`");
        }
        ZoneCmd::Retire { file } => Domain::load(&file)?.retire()?,
        ZoneCmd::List { file } => {
            let d = Domain::load(&file)?;
            if let Some(h) = d.head() {
                let days = h.head.expires.saturating_sub(now()) / DAY;
                println!(";; version {}, {} names, signed for {days} more days", h.head.serial, d.len());
            }
            d.each(|c| {
                print_sets(c.rrsets.iter().map(|s| (&c.name, s)));
                c.delegation.iter().for_each(|x| println!(";; delegated: {}", describe(&c.name, x)));
                Ok(())
            })?;
        }
        ZoneCmd::Show { name, net } => {
            let name = Name::parse(&name)?;
            let (d, links) = net.resolver()?.delegation(&name).await?;
            println!("{}", describe(&name, &d));
            println!(";; verified through {} levels, starting at the root", links.len() + 1);
        }
    }
    Ok(())
}

/// Settings of a server of zones, in its node file. A running one takes
/// them over when it first needs them.
#[derive(Subcommand)]
pub enum ServerCmd {
    /// Accept a zone, from the request of its holder.
    Admit { node: PathBuf, request: PathBuf },
    /// Evaluate the names of a zone with this share.
    Share { node: PathBuf, share: PathBuf },
    /// Keep copies of these zones, found through the root.
    Follow {
        node: PathBuf,
        #[arg(required = true)]
        names: Vec<String>,
    },
    /// Accept every zone that proves its delegation from the root down.
    Open { node: PathBuf },
    /// Exchange new versions directly with another server of the same zones.
    Peer { node: PathBuf, peer: String },
    /// Answer conventional DNS too, through the doors named here and no
    /// other: plain, over TLS, HTTPS or QUIC. Without any, stop doing so.
    Dns {
        node: PathBuf,
        #[command(flatten)]
        doors: Box<Doors>,
        /// Resolver for names that are not in ORDNS, and for what an ALIAS
        /// points to there. Without one, such names are refused.
        #[arg(long, value_parser = ports::conventional)]
        legacy: Option<SocketAddr>,
        /// Serve without encryption on addresses that other hosts can reach.
        #[arg(long)]
        public: bool,
    },
}

pub fn server(c: ServerCmd) -> Result<()> {
    let edit = |node: &Path, f: &mut dyn FnMut(&mut ZonesRole) -> Result<()>| {
        NodeConfig::update(node, |c| {
            let Role::Zones(r) = &mut c.role else { bail!("{} is not a server of zones", node.display()) };
            f(r).map(|_| true)
        })
    };
    match c {
        ServerCmd::Admit { node, request } => {
            let (name, d) = read_json::<DelegationRequest>(&request)?.verify()?;
            let tag = hex::encode(d.tag());
            edit(&node, &mut |r| {
                if !r.admit.contains(&tag) {
                    r.admit.push(tag.clone());
                }
                Ok(())
            })?;
            println!("{name} admitted");
        }
        ServerCmd::Dns { node, mut doors, legacy, public } => {
            if doors.any() {
                doors.check(public)?;
                for f in [&mut doors.cert, &mut doors.key].into_iter().flatten() {
                    ensure!(f.exists(), "{} does not exist", f.display());
                    *f = std::path::absolute(&*f)?;
                }
            }
            edit(&node, &mut |r| {
                r.dns = doors.any().then(|| Box::new(DnsService { doors: (*doors).clone(), legacy, public }));
                Ok(())
            })?;
            println!("restart the node for this to take effect");
        }
        ServerCmd::Share { node, share } => {
            let s: ZoneShare = read_json(&share)?;
            s.share.share()?;
            edit(&node, &mut |r| {
                r.shares.push(s.clone());
                Ok(())
            })?;
        }
        ServerCmd::Follow { node, names } => {
            for n in &names {
                Name::parse(n)?;
            }
            edit(&node, &mut |r| {
                r.follow.extend(names.iter().filter(|n| !r.follow.contains(n)).cloned().collect::<Vec<_>>());
                Ok(())
            })?;
        }
        ServerCmd::Open { node } => drop(edit(&node, &mut |r| {
            r.open = true;
            Ok(())
        })?),
        ServerCmd::Peer { node, peer: p } => {
            let p = peer(&p)?;
            edit(&node, &mut |r| {
                r.peers.push(p.clone());
                Ok(())
            })?;
        }
    }
    Ok(())
}
