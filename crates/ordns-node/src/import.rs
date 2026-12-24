//! Publishing from an existing authoritative server, which stays the one
//! place where a zone is edited. To it, this is just another secondary: a
//! zone transfer (RFC 5936), authenticated by TSIG (RFC 8945), polled by
//! serial number and hastened by NOTIFY (RFC 1996).

use crate::domain::{contents, Domain};
use crate::node::now;
use crate::resolver::Resolver;
use crate::tsig::TransferKey;
use anyhow::{bail, ensure, Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{self, RecordType};
use ordns_core::name::Name;
use ordns_core::rdata::{read_name, Entry, RData, RrType};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{info, warn};

/// Limits of a transfer, against a runaway server.
const MAX_RECORDS: usize = 20_000_000;
const TIMEOUT: Duration = Duration::from_secs(600);
/// First pause after a failure.
const RETRY: Duration = Duration::from_secs(5);

/// The records of the answer section of a message.
fn answers(m: &[u8]) -> Result<Vec<Entry>> {
    let short = "truncated message";
    let u16_at = |i: usize| -> Result<usize> {
        let b = m.get(i..i + 2).context(short)?;
        Ok(u16::from_be_bytes([b[0], b[1]]) as usize)
    };
    let (questions, count, mut i) = (u16_at(4)?, u16_at(6)?, 12);
    for _ in 0..questions {
        i = read_name(m, i)?.1 + 4;
    }
    let mut out = vec![];
    for _ in 0..count {
        let (name, at) = read_name(m, i)?;
        let (t, class, len) = (RrType(u16_at(at)? as u16), u16_at(at + 2)?, u16_at(at + 8)?);
        let ttl = (u16_at(at + 4)? << 16 | u16_at(at + 6)?) as u32;
        i = at + 10 + len;
        ensure!(class == 1, "{name}: class {class}");
        let data = RData::from_message(t, m, at + 10, len).with_context(|| format!("{name} {t}"))?;
        // Values with the first bit set mean zero (RFC 2181, section 8).
        out.push(Entry { name, ttl: if ttl >> 31 == 1 { 0 } else { ttl }, data });
    }
    Ok(out)
}

fn question(apex: &Name, t: RecordType) -> Result<Message> {
    let mut m = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    m.add_query(Query::query(rr::Name::from_labels(apex.labels())?, t));
    Ok(m)
}

/// One query over TCP. Answers are read until `done` says so; with a key,
/// every one of them must be authentic.
async fn ask(
    server: SocketAddr,
    q: Message,
    key: Option<&TransferKey>,
    mut done: impl FnMut(Vec<Entry>) -> Result<bool>,
) -> Result<()> {
    let mut b = q.to_vec()?;
    let mut verify = key.map(|k| k.sign(&mut b, now()));
    let run = async {
        let mut s = TcpStream::connect(server).await?;
        s.write_all(&[&(b.len() as u16).to_be_bytes()[..], &b].concat()).await?;
        loop {
            let mut b = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut b).await?;
            ensure!(b.len() >= 12, "truncated message");
            ensure!(b[..2] == q.id.to_be_bytes(), "answer to another query");
            let code = ResponseCode::from(0, b[3] & 15);
            ensure!(code == ResponseCode::NoError, "the server says {code}");
            let authentic = match &mut verify {
                Some(v) => v.check(&b, now()).context("TSIG")?,
                None => true,
            };
            // What comes last must be signed, for the sake of what came before.
            if done(answers(&b)?)? {
                ensure!(authentic, "TSIG: the end of the answer is not signed");
                return anyhow::Ok(());
            }
        }
    };
    tokio::time::timeout(TIMEOUT, run).await.context("timeout")?.with_context(|| format!("asking {server}"))
}

pub async fn serial(server: SocketAddr, apex: &Name, key: Option<&TransferKey>) -> Result<u32> {
    let mut serial = None;
    ask(server, question(apex, RecordType::SOA)?, key, |m| {
        serial = m.iter().find_map(|r| r.data.soa_numbers()).map(|s| s.0);
        Ok(true)
    })
    .await?;
    serial.with_context(|| format!("{server} is not authoritative for {apex}"))
}

pub async fn transfer(server: SocketAddr, apex: &Name, key: Option<&TransferKey>) -> Result<Vec<Entry>> {
    let mut all: Vec<Entry> = vec![];
    ask(server, question(apex, RecordType::AXFR)?, key, |m| {
        ensure!(!m.is_empty(), "empty transfer");
        all.extend(m);
        let soa = |e: &Entry| e.data.rtype() == RrType::SOA;
        ensure!(soa(&all[0]), "transfer does not begin with SOA");
        ensure!(all.len() <= MAX_RECORDS, "transfer too large");
        // It ends with the SOA it began with.
        Ok(all.len() > 1 && all.last().is_some_and(soa))
    })
    .await?;
    all.pop();
    Ok(all)
}

#[derive(Clone)]
pub struct SyncOptions {
    pub server: SocketAddr,
    pub key: Option<TransferKey>,
    /// Accept that most of the zone disappears.
    pub shrink: bool,
    pub dry_run: bool,
}

/// Brings the network up to date with the server, once.
pub async fn sync(z: &mut Domain, r: &Resolver, o: &SyncOptions) -> Result<u32> {
    let apex = z.apex().clone();
    let new = contents(&apex, transfer(o.server, &apex, o.key.as_ref()).await?);
    for s in &new.skipped {
        info!("not published: {s}");
    }
    let before = z.len();
    let gone = |n: &Name| !new.names.contains_key(n);
    let mut removed = 0;
    z.each(|c| {
        removed += usize::from(gone(&c.name) && !c.rrsets.is_empty());
        Ok(())
    })?;
    if removed > 10 && removed * 2 > before && !o.shrink {
        bail!("{removed} of {before} names would disappear; if that is intended, pass --allow-shrink");
    }
    let (serial, names) = (new.serial, new.names.len());
    let edits = z.replacement(new.names)?;
    if o.dry_run {
        for (n, e) in &edits {
            let gone = matches!(e, crate::domain::Edit::Records(r) if r.is_empty());
            println!("{} {n}", if gone { "delete" } else { "publish" });
        }
        return Ok(serial);
    }
    let (n, start) = (edits.len(), Instant::now());
    // An unchanged version is signed again in time.
    let renew = z.head().is_none_or(|h| h.head.expires < now() + z.file.validity * 2 / 3);
    if n == 0 && !renew && z.pending()? {
        r.publish(z, None).await?;
    }
    if n > 0 || renew {
        let c = z.commit(edits)?;
        r.publish(z, Some(&c)).await?;
        info!(serial, names, changed = n, "synchronized in {:.0?}", start.elapsed());
    }
    Ok(serial)
}

/// Follows the server forever: every `every`, or when it sends a NOTIFY to
/// `notify`. Failures are retried; what was published stays.
pub async fn follow(
    z: &mut Domain,
    r: &Resolver,
    o: &SyncOptions,
    every: Duration,
    notify: Option<SocketAddr>,
) -> Result<()> {
    let apex = z.apex().clone();
    let socket = match notify {
        Some(a) => Some(UdpSocket::bind(a).await.with_context(|| format!("binding {a}"))?),
        None => None,
    };
    let (mut last, mut checked, mut retry) = (None, 0, Duration::ZERO);
    loop {
        // An unchanged zone still has to be signed again.
        let due = now() >= checked + z.file.validity / 10;
        let round = async {
            let s = serial(o.server, &apex, o.key.as_ref()).await?;
            if last != Some(s) || due {
                last = Some(sync(z, r, o).await?);
                checked = now();
            }
            anyhow::Ok(())
        };
        let failed = round.await.err();
        // After a failure, sooner than usual, but ever later.
        retry = if failed.is_some() { (retry * 2).clamp(RETRY, RETRY * 64) } else { Duration::ZERO };
        let pause = if let Some(e) = failed {
            warn!("synchronization failed, will retry: {e:#}");
            // Signed and stored, but perhaps nowhere else yet.
            last = None;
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
        let ours = n > 12 && read_name(&b[..n], 12).is_ok_and(|(x, _)| x == *apex);
        if m.op_code != OpCode::Notify || m.message_type != MessageType::Query || !ours {
            continue;
        }
        let mut r = Message::response(m.id, OpCode::Notify);
        r.metadata.authoritative = true;
        r.add_queries(m.queries.iter().cloned());
        if let Ok(r) = r.to_vec() {
            let _ = s.send_to(&r, from).await;
        }
        return;
    }
}
