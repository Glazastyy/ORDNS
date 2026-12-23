//! Conventional DNS interface for unmodified applications (section 9.3).
//! It binds to loopback only: beyond the local host, answers would travel
//! without any of the protocol's guarantees.

use crate::client::{Answer, Client};
use anyhow::{bail, Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, TXT};
use hickory_proto::rr::{self, DNSClass, RecordType};
use ordns_core::name::Name;
use ordns_core::types::{RData, RRset, RrType};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tracing::{info, warn};

pub struct Stub {
    pub client: Client,
    /// Legacy resolver for names *outside* the migrated scopes. Names inside
    /// them never reach it, whatever goes wrong.
    pub legacy: Option<SocketAddr>,
}

fn to_dns(name: &Name, set: &RRset) -> Result<Vec<rr::Record>> {
    let host = |n: &Name| rr::Name::from_ascii(format!("{n}."));
    let owner = host(name)?;
    set.values
        .iter()
        .map(|v| {
            let data = match v {
                RData::A(a) => rr::RData::A(A((*a).into())),
                RData::Aaaa(a) => rr::RData::AAAA(AAAA((*a).into())),
                RData::Cname(n) => rr::RData::CNAME(CNAME(host(n)?)),
                RData::Mx(p, n) => rr::RData::MX(MX::new(*p as u16, host(n)?)),
                RData::Txt(t) if t.is_empty() => rr::RData::TXT(TXT::from_bytes(vec![b""])),
                RData::Txt(t) => rr::RData::TXT(TXT::from_bytes(t.chunks(255).collect())),
            };
            Ok(rr::Record::from_rdata(owner.clone(), set.ttl as u32, data))
        })
        .collect()
}

impl Stub {
    /// Answers one raw query; `None` for packets not worth a reply.
    async fn answer(&self, packet: &[u8], limit: Option<usize>) -> Option<Vec<u8>> {
        let q = Message::from_vec(packet).ok()?;
        if q.message_type() != MessageType::Query {
            return None;
        }
        let mut r = Message::new();
        r.set_id(q.id()).set_message_type(MessageType::Response).set_op_code(q.op_code());
        r.set_recursion_desired(q.recursion_desired()).set_recursion_available(true);
        r.add_queries(q.queries().iter().cloned());
        let code = match q.queries() {
            _ if q.op_code() != OpCode::Query => ResponseCode::NotImp,
            [one] if one.query_class() == DNSClass::IN => {
                // A name we cannot canonicalize cannot exist here.
                let name = Name::parse(&one.name().to_ascii());
                let ours = |m: &[Name]| name.as_ref().is_ok_and(|n| m.iter().any(|s| n.is_within(s)));
                if let Some(up) = self.legacy {
                    match self.client.status().await {
                        Ok((_, m)) if !ours(&m.migrated_scopes) => return forward(up, packet).await,
                        Ok(_) => {}
                        // Without a verified scope list, forwarding could be
                        // a downgrade. Fail closed.
                        Err(e) => {
                            warn!("cannot verify migrated scopes: {e}");
                            r.set_response_code(ResponseCode::ServFail);
                            return r.to_vec().ok();
                        }
                    }
                }
                match name {
                    Err(_) => ResponseCode::Refused,
                    Ok(n) => self.resolve(&n, one.query_type(), &mut r).await,
                }
            }
            [_] => ResponseCode::Refused,
            _ => ResponseCode::FormErr,
        };
        r.set_response_code(code);
        let limit =
            limit.map(|l| q.extensions().as_ref().map_or(l, |e| (e.max_payload() as usize).clamp(l, 1232)));
        let bytes = r.to_vec().ok()?;
        if limit.is_some_and(|l| bytes.len() > l) {
            r.take_answers();
            r.set_truncated(true);
            return r.to_vec().ok();
        }
        Some(bytes)
    }

    async fn resolve(&self, name: &Name, t: RecordType, r: &mut Message) -> ResponseCode {
        // Unsupported types still need NXDOMAIN/NODATA; any known type that
        // the caller did not ask for answers that question.
        let (rtype, wanted) = match RrType::from_code(u16::from(t).into()) {
            Ok(t) => (t, true),
            Err(_) => (RrType::Txt, false),
        };
        let res = match self.client.resolve(name, rtype).await {
            Ok(x) => x,
            Err(e) => {
                warn!("resolution failed: {e}");
                return ResponseCode::ServFail;
            }
        };
        let (mut sets, code) = match res.answer {
            Answer::Found { rrsets } => (rrsets, ResponseCode::NoError),
            Answer::NoData { aliases } => (aliases, ResponseCode::NoError),
            Answer::NxDomain { aliases } => (aliases, ResponseCode::NXDomain),
        };
        if !wanted {
            sets.retain(|(_, s)| s.rtype == RrType::Cname);
        }
        for (n, s) in &sets {
            match to_dns(n, s) {
                Ok(v) => {
                    r.add_answers(v);
                }
                Err(_) => return ResponseCode::ServFail,
            }
        }
        code
    }

    pub async fn serve(self: Arc<Self>, listen: SocketAddr) -> Result<()> {
        if !listen.ip().is_loopback() {
            bail!("the stub resolver only binds to loopback addresses, not {listen}");
        }
        let udp = Arc::new(UdpSocket::bind(listen).await.with_context(|| format!("binding {listen}"))?);
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        info!(%listen, "stub resolver ready");
        let slots = Arc::new(Semaphore::new(256));
        let mut buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                r = udp.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let (stub, udp, packet) = (self.clone(), udp.clone(), buf[..n].to_vec());
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Some(a) = stub.answer(&packet, Some(512)).await {
                            let _ = udp.send_to(&a, from).await;
                        }
                    });
                }
                r = tcp.accept() => {
                    let Ok((mut s, _)) = r else { continue };
                    let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
                    let stub = self.clone();
                    tokio::spawn(tokio::time::timeout(Duration::from_secs(120), async move {
                        let _permit = permit;
                        while let Ok(n) = s.read_u16().await {
                            let mut p = vec![0u8; n as usize];
                            if s.read_exact(&mut p).await.is_err() {
                                return;
                            }
                            let Some(a) = stub.answer(&p, None).await else { return };
                            let Ok(len) = u16::try_from(a.len()) else { return };
                            if s.write_all(&[&len.to_be_bytes()[..], &a].concat()).await.is_err() {
                                return;
                            }
                        }
                    }));
                }
            }
        }
    }
}

async fn forward(up: SocketAddr, packet: &[u8]) -> Option<Vec<u8>> {
    let any: SocketAddr = if up.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let s = UdpSocket::bind(any).await.ok()?;
    s.connect(up).await.ok()?;
    s.send(packet).await.ok()?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(5), s.recv(&mut buf)).await.ok()?.ok()?;
    buf.truncate(n);
    Some(buf)
}
