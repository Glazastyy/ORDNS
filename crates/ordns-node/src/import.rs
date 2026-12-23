//! Publishing from an existing authoritative server, which stays the one
//! place where a zone is edited. To it, this is just another secondary: a
//! zone transfer (RFC 5936), authenticated by TSIG (RFC 8945), polled by
//! serial number and hastened by NOTIFY (RFC 1996).

use crate::client::Client;
use crate::node::now;
use crate::zone::Zone;
use anyhow::{bail, ensure, Context, Result};
use hickory_proto::dnssec::rdata::tsig::TsigAlgorithm;
use hickory_proto::dnssec::tsig::TSigner;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{self, RecordType};
use ordns_core::name::Name;
use ordns_core::types::{RData, RRset, DAY};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{info, warn};

/// Limits of a transfer, against a runaway server.
const MAX_RECORDS: usize = 2_000_000;
const TIMEOUT: Duration = Duration::from_secs(300);
/// First pause after a failure.
const RETRY: Duration = Duration::from_secs(5);

/// Transfer key: `[algorithm:]name:base64`, as `dig -y` takes it.
#[derive(Clone)]
pub struct TransferKey(TSigner);

impl std::str::FromStr for TransferKey {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        let (alg, name, key) = match parts[..] {
            [n, k] => ("hmac-sha256", n, k),
            [a, n, k] => (a, n, k),
            _ => bail!("expected `[algorithm:]name:base64`"),
        };
        let alg = match alg {
            "hmac-sha256" => TsigAlgorithm::HmacSha256,
            "hmac-sha384" => TsigAlgorithm::HmacSha384,
            "hmac-sha512" => TsigAlgorithm::HmacSha512,
            _ => bail!("unsupported TSIG algorithm {alg}"),
        };
        let name = rr::Name::from_ascii(name)?.to_lowercase();
        Ok(TransferKey(TSigner::new(base64(key)?, alg, name, 300)?))
    }
}

fn base64(s: &str) -> Result<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (vec![], 0u32, 0);
    for c in s.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => bail!("the key is not base64"),
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    ensure!(!out.is_empty(), "empty key");
    Ok(out)
}

/// What a zone transfer amounts to here.
#[derive(Debug, Default)]
pub struct Import {
    pub serial: u32,
    pub names: BTreeMap<Name, Vec<RRset>>,
    /// What this profile cannot represent, for people to judge.
    pub skipped: BTreeSet<String>,
}

fn convert(d: &rr::RData) -> Result<Option<RData>> {
    let name = |n: &rr::Name| Name::parse(&n.to_ascii());
    Ok(Some(match d {
        rr::RData::A(a) => RData::A(a.0.octets()),
        rr::RData::AAAA(a) => RData::Aaaa(a.0.octets()),
        rr::RData::CNAME(n) => RData::Cname(name(&n.0)?),
        rr::RData::MX(m) => RData::Mx(m.preference().into(), name(m.exchange())?),
        rr::RData::TXT(t) => RData::Txt(t.iter().flat_map(|s| s.iter().copied()).collect()),
        _ => return Ok(None),
    }))
}

/// Turns the records of the zone `apex` into objects.
pub fn import(apex: &Name, records: &[rr::Record]) -> Import {
    use RecordType::*;
    const ZONEMD: u16 = 63;
    let mut out = Import::default();
    let mut sets: BTreeMap<Name, BTreeMap<_, RRset>> = BTreeMap::new();
    let root = rr::Name::from_ascii(format!("{apex}.")).expect("canonical");
    // Whatever lies at or below a delegation is not this zone's to answer.
    let cuts: Vec<&rr::Name> =
        records.iter().filter(|r| r.record_type() == NS && *r.name() != root).map(|r| r.name()).collect();
    for r in records {
        let t = r.record_type();
        if let rr::RData::SOA(s) = r.data() {
            out.serial = s.serial();
            continue;
        }
        // Belongs to the server, not to the content; signatures would not
        // verify anything here.
        let served =
            matches!(t, RRSIG | NSEC | NSEC3 | NSEC3PARAM | DNSKEY | CDS | CDNSKEY | Unknown(ZONEMD));
        if served || t == NS && *r.name() == root {
            continue;
        }
        let mut skip = |why: &str| {
            out.skipped.insert(format!("{} {t}: {why}", r.name()));
        };
        if cuts.iter().any(|c| c.zone_of(r.name())) {
            skip("delegated");
            continue;
        }
        if r.name().is_wildcard() {
            skip("wildcards cannot be expressed: replicas do not see names");
            continue;
        }
        let name = match Name::parse(&r.name().to_ascii()) {
            Ok(n) if n.is_within(apex) => n,
            Ok(_) => {
                skip("outside the zone");
                continue;
            }
            Err(e) => {
                skip(&e.to_string());
                continue;
            }
        };
        match convert(r.data()) {
            Ok(Some(d)) => {
                let set = sets.entry(name).or_default();
                let ttl = r.ttl().into();
                let s = set.entry(d.rtype()).or_insert(RRset { rtype: d.rtype(), ttl, values: vec![] });
                s.ttl = s.ttl.min(ttl);
                if !s.values.contains(&d) {
                    s.values.push(d);
                }
            }
            Ok(None) => skip("type not in this profile"),
            Err(e) => skip(&e.to_string()),
        }
    }
    let ordered = |mut s: RRset| {
        // Servers rotate records; the order means nothing.
        s.values.sort_by_cached_key(crate::zone::format_rdata);
        s
    };
    out.names = sets.into_iter().map(|(n, s)| (n, s.into_values().map(ordered).collect())).collect();
    out
}

fn question(apex: &Name, t: RecordType) -> Result<Message> {
    let mut m = Message::new();
    m.set_id(rand::random()).set_message_type(MessageType::Query).set_op_code(OpCode::Query);
    m.add_query(Query::query(rr::Name::from_ascii(format!("{apex}."))?, t));
    Ok(m)
}

/// One query over TCP. Answers are read until `done` says so; with a key,
/// every one of them must be authentic.
async fn ask(
    server: SocketAddr,
    mut q: Message,
    key: Option<&TransferKey>,
    mut done: impl FnMut(&Message) -> Result<bool>,
) -> Result<()> {
    let id = q.id();
    let mut verify = match key {
        Some(k) => q.finalize(&k.0, now() as u32)?,
        None => None,
    };
    let run = async {
        let mut s = TcpStream::connect(server).await?;
        let b = q.to_vec()?;
        s.write_all(&[&(b.len() as u16).to_be_bytes()[..], &b].concat()).await?;
        loop {
            let mut b = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut b).await?;
            let m = Message::from_vec(&b)?;
            ensure!(m.id() == id, "answer to another query");
            ensure!(m.response_code() == ResponseCode::NoError, "the server says {}", m.response_code());
            if let Some(v) = &mut verify {
                v(&b).context("TSIG")?;
            }
            if done(&m)? {
                return anyhow::Ok(());
            }
        }
    };
    tokio::time::timeout(TIMEOUT, run).await.context("timeout")?.with_context(|| format!("asking {server}"))
}

pub async fn serial(server: SocketAddr, apex: &Name, key: Option<&TransferKey>) -> Result<u32> {
    let mut serial = None;
    ask(server, question(apex, RecordType::SOA)?, key, |m| {
        serial = m.answers().iter().find_map(|r| match r.data() {
            rr::RData::SOA(s) => Some(s.serial()),
            _ => None,
        });
        Ok(true)
    })
    .await?;
    serial.with_context(|| format!("{server} is not authoritative for {apex}"))
}

pub async fn transfer(server: SocketAddr, apex: &Name, key: Option<&TransferKey>) -> Result<Vec<rr::Record>> {
    let mut all: Vec<rr::Record> = vec![];
    ask(server, question(apex, RecordType::AXFR)?, key, |m| {
        ensure!(!m.answers().is_empty(), "empty transfer");
        let first = all.is_empty();
        all.extend(m.answers().iter().cloned());
        ensure!(!first || all[0].record_type() == RecordType::SOA, "transfer does not begin with SOA");
        ensure!(all.len() <= MAX_RECORDS, "transfer too large");
        // It ends with the SOA it began with.
        Ok(all.len() > 1 && all.last().unwrap().record_type() == RecordType::SOA)
    })
    .await?;
    all.pop();
    Ok(all)
}

#[derive(Clone)]
pub struct SyncOptions {
    pub server: SocketAddr,
    pub key: Option<TransferKey>,
    /// Accept that some records cannot be represented.
    pub partial: bool,
    /// Accept that most of the zone disappears.
    pub shrink: bool,
    pub dry_run: bool,
    /// Publications under way at once.
    pub parallel: usize,
    /// Duration of a lease; renewed when a third of it is left.
    pub lease: u64,
}

/// A name and what it is to have; nothing means deletion.
type Update = (Name, Vec<RRset>);

/// What to publish so that the network says what `new` says. Unchanged names
/// are published again when their lease runs out.
fn difference(z: &Zone, new: &Import, lease: u64) -> Result<(Vec<Update>, usize)> {
    let old: BTreeMap<Name, Vec<RRset>> = z.inventory()?.into_iter().collect();
    let expiring = |n: &Name| z.expiry(n) < now() + lease / 3;
    let mut changes: Vec<_> = new
        .names
        .iter()
        .filter(|(n, s)| old.get(n) != Some(s) || expiring(n))
        .map(|(n, s)| (n.clone(), s.clone()))
        .collect();
    let gone: Vec<_> = old.into_keys().filter(|n| !new.names.contains_key(n)).collect();
    let removed = gone.len();
    changes.extend(gone.into_iter().map(|n| (n, vec![])));
    // In random order, or the sequence would link the objects of one zone.
    changes.sort_by_cached_key(|_| ordns_core::publish::random32());
    Ok((changes, removed))
}

/// Brings the network up to date with the server, once.
pub async fn sync(z: &mut Zone, c: &Client, o: &SyncOptions) -> Result<u32> {
    let apex = Name::parse(&z.file.apex)?;
    let new = import(&apex, &transfer(o.server, &apex, o.key.as_ref()).await?);
    for s in &new.skipped {
        warn!("not published: {s}");
    }
    if !new.skipped.is_empty() && !o.partial {
        bail!(
            "{} records cannot be published, and resolvers would be told they do not exist; \
             accept that with --partial",
            new.skipped.len()
        );
    }
    let before = z.file.inventory.len();
    let (changes, removed) = difference(z, &new, o.lease)?;
    if removed > 10 && removed * 2 > before && !o.shrink {
        bail!("{removed} of {before} names would disappear; if that is intended, pass --allow-shrink");
    }
    if o.dry_run {
        for (n, s) in &changes {
            println!("{} {n}", if s.is_empty() { "delete" } else { "publish" });
        }
        return Ok(new.serial);
    }
    let (n, start) = (changes.len(), Instant::now());
    z.publish_many(c, changes, o.lease, o.parallel).await?;
    if n > 0 {
        let took = start.elapsed().as_secs_f64();
        info!(serial = new.serial, names = new.names.len(), changed = n, "synchronized in {took:.1} s");
    }
    Ok(new.serial)
}

/// Follows the server forever: every `every`, or when it sends a NOTIFY to
/// `notify`. Failures are retried; what was published stays.
pub async fn follow(
    z: &mut Zone,
    c: &Client,
    o: &SyncOptions,
    every: Duration,
    notify: Option<SocketAddr>,
) -> Result<()> {
    let apex = Name::parse(&z.file.apex)?;
    let socket = match notify {
        Some(a) => Some(UdpSocket::bind(a).await.with_context(|| format!("binding {a}"))?),
        None => None,
    };
    let (mut last, mut checked, mut retry) = (None, 0, Duration::ZERO);
    loop {
        // An unchanged zone still has leases to renew.
        let due = now() >= checked + (o.lease / 10).min(DAY / 4);
        let round = async {
            let s = serial(o.server, &apex, o.key.as_ref()).await?;
            if last != Some(s) || due {
                last = Some(sync(z, c, o).await?);
                checked = now();
            }
            anyhow::Ok(())
        };
        let failed = round.await.err();
        // After a failure, sooner than usual, but ever later.
        retry = if failed.is_some() { (retry * 2).clamp(RETRY, RETRY * 64) } else { Duration::ZERO };
        let pause = if let Some(e) = failed {
            warn!("synchronization failed, will retry: {e:#}");
            every.min(retry)
        } else {
            every
        };
        let wait = async {
            match &socket {
                Some(s) => notified(s, &apex).await,
                None => std::future::pending().await,
            }
        };
        let _ = tokio::time::timeout(pause, wait).await;
    }
}

/// Waits for a NOTIFY about `apex`. Who sends it hardly matters: it only
/// causes a look at the server's serial number.
async fn notified(s: &UdpSocket, apex: &Name) {
    let mut b = [0; 1500];
    loop {
        let Ok((n, from)) = s.recv_from(&mut b).await else { continue };
        let Ok(m) = Message::from_vec(&b[..n]) else { continue };
        let ours = |q: &Query| Name::parse(&q.name().to_ascii()).is_ok_and(|n| n == *apex);
        if m.op_code() != OpCode::Notify
            || m.message_type() != MessageType::Query
            || !m.queries().iter().any(ours)
        {
            continue;
        }
        let mut r = Message::new();
        r.set_id(m.id()).set_message_type(MessageType::Response).set_op_code(OpCode::Notify);
        r.set_authoritative(true).add_queries(m.queries().iter().cloned());
        if let Ok(r) = r.to_vec() {
            let _ = s.send_to(&r, from).await;
        }
        return;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::*;

    #[test]
    fn conversion_keeps_what_it_can_and_reports_the_rest() {
        let n = |s: &str| rr::Name::from_ascii(s).unwrap();
        let rec = |s: &str, ttl, d| rr::Record::from_rdata(n(s), ttl, d);
        let a = |i| rr::RData::A(A([192, 0, 2, i].into()));
        let ns = || rr::RData::NS(NS(n("ns.outro.example.")));
        let soa = SOA::new(n("ns."), n("a."), 7, 1, 1, 1, 1);
        let v = [
            rec("e.example.", 60, rr::RData::SOA(soa)),
            rec("e.example.", 60, ns()),
            rec("WWW.e.example.", 60, a(2)),
            rec("www.e.example.", 30, a(1)),
            rec("www.e.example.", 30, a(1)),
            rec("e.example.", 60, rr::RData::MX(MX::new(10, n("mail.e.example.")))),
            rec("t.e.example.", 60, rr::RData::TXT(TXT::new(vec!["ab".into(), "cd".into()]))),
            rec("_sip._tcp.e.example.", 60, rr::RData::SRV(SRV::new(1, 1, 1, n("x.example.")))),
            rec("*.e.example.", 60, a(3)),
            rec("sub.e.example.", 60, ns()),
            rec("ns.sub.e.example.", 60, a(4)),
            rec("alheio.example.", 60, a(5)),
        ];
        let apex = Name::parse("e.example").unwrap();
        let i = import(&apex, &v);
        assert_eq!((i.serial, i.names.len()), (7, 3));
        let www = &i.names[&Name::parse("www.e.example").unwrap()];
        assert_eq!(www[0].ttl, 30);
        assert_eq!(www[0].values, [RData::A([192, 0, 2, 1]), RData::A([192, 0, 2, 2])]);
        let t = &i.names[&Name::parse("t.e.example").unwrap()];
        assert_eq!(t[0].values, [RData::Txt(b"abcd".to_vec())]);
        assert_eq!(i.skipped.len(), 5, "{:?}", i.skipped);
    }

    #[test]
    fn keys_as_other_tools_write_them() {
        assert_eq!(base64("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert!("hmac-sha512:k.example:aGVsbG8=".parse::<TransferKey>().is_ok());
        assert!("k:aGVsbG8=".parse::<TransferKey>().is_ok());
        for bad in ["k", "hmac-md5:k:aGVsbG8=", "k:!!", "k:"] {
            assert!(bad.parse::<TransferKey>().is_err(), "{bad}");
        }
    }
}
