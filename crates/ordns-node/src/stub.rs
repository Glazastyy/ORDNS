//! Conventional DNS interface (section 9.3), for unmodified applications on
//! this host or, with a replica in the same process, as a bridge that
//! existing resolvers forward to.
//!
//! Answers are kept ready to send. With a replica an entry is not subject to
//! a timer: it holds for as long as the replicated state says the same, and
//! falls with the first height that says otherwise.

use crate::cache::Clock;
use crate::client::{Answer, Basis, Client, Resolution};
use crate::node::{now, Node};
use crate::resolver::{Outcome, Resolver, Seen};
use crate::state::State;
use anyhow::{bail, Context, Result};
use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::{NS, SOA, TXT};
use hickory_proto::rr::{self, DNSClass, RecordType};
use ordns_core::hash::Hash;
use ordns_core::name::Name;
use ordns_core::types::{RData, RRset, RrType};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OnceCell, Semaphore};
use tracing::{info, warn};

const HEADER: usize = 12;
/// Largest UDP answer: fits everywhere without fragmentation.
const UDP_LIMIT: usize = 1232;
/// EDNS option record without options, announcing [`UDP_LIMIT`].
const OPT: [u8; 11] = [0, 0, 41, (UDP_LIMIT >> 8) as u8, UDP_LIMIT as u8, 0, 0, 0, 0, 0, 0];
/// How long others may remember that a name does not exist, or that we
/// failed, in seconds.
const NEGATIVE_TTL: u32 = 30;
const FAILURE_TTL: u64 = 1;
/// Lookups in progress before new ones are refused.
const PENDING: usize = 4096;
/// Longest use of what a legacy resolver said, in seconds.
const RECHECK_LEGACY: u64 = 60;
const SHARDS: usize = 64;

#[derive(Clone, Debug)]
pub struct FrontOptions {
    /// Legacy resolver for names *outside* the migrated scopes. Names inside
    /// them never reach it, whatever goes wrong.
    pub legacy: Option<SocketAddr>,
    /// Allow addresses other than loopback. Beyond the local host, answers
    /// travel without any of the protocol's guarantees.
    pub public: bool,
    /// Answers kept ready to send.
    pub answers: usize,
    /// Threads answering UDP; zero means one per processor.
    pub workers: usize,
    /// Upper bound of the TTLs handed out.
    pub max_ttl: u32,
    /// Name servers to announce for the migrated scopes, if parent zones
    /// delegate them here.
    pub ns: Vec<Name>,
}

impl Default for FrontOptions {
    fn default() -> Self {
        FrontOptions { legacy: None, public: false, answers: 100_000, workers: 0, max_ttl: 3600, ns: vec![] }
    }
}

/// Lower-case name in wire format, followed by the type.
type Key = Box<[u8]>;

/// An answer in wire format, without EDNS and with a zero ID.
struct Ready {
    wire: Vec<u8>,
    /// Octets of the question section.
    question: usize,
    /// Positions of the TTLs in `wire`.
    ttls: Vec<u16>,
    /// What it rests on, in a scope outside the hierarchy.
    basis: Option<Basis>,
    /// The versions of the zones that it rests on, in the hierarchy.
    seen: Vec<Seen>,
    failed: bool,
    /// Unusable from this moment on.
    until: u64,
    /// When what it rests on expires.
    deadline: u64,
    /// Worth renewing while in use.
    lasting: bool,
    /// Version of the state it was last found to agree with.
    version: AtomicU64,
    /// A renewal is under way.
    renewing: AtomicBool,
}

/// The replicated state and its version, for checking many answers.
struct View {
    version: u64,
    state: State,
    configuration: Hash,
}

struct Shard(RwLock<Clock<Key, Arc<Ready>>>);

#[derive(Default)]
struct Counters {
    hits: AtomicU64,
    misses: AtomicU64,
    failures: AtomicU64,
}

/// What will be sent, before encoding.
struct Produced {
    message: Message,
    until: u64,
    deadline: u64,
    basis: Option<Basis>,
    seen: Vec<Seen>,
}

pub struct Front {
    pub resolver: Arc<Resolver>,
    client: Arc<Client>,
    replica: Option<Arc<Node>>,
    opts: FrontOptions,
    hasher: ahash::RandomState,
    shards: Vec<Shard>,
    view: RwLock<Option<Arc<View>>>,
    /// Identical questions wait for one lookup.
    pending: Mutex<HashMap<Key, Arc<OnceCell<Arc<Ready>>>>>,
    slots: Arc<Semaphore>,
    counters: Counters,
}

/// The question of a packet that the fast path understands.
struct Question<'a> {
    /// As it was sent, to be echoed: name, type and class.
    raw: &'a [u8],
    /// Lower-case name and type.
    key: &'a [u8],
    edns: bool,
    limit: usize,
}

/// Parses an ordinary query. `None` leaves it to the complete parser.
fn parse<'a>(p: &'a [u8], buf: &'a mut [u8; 257]) -> Option<Question<'a>> {
    let h = p.get(..HEADER)?;
    // Standard query, one question and at most an EDNS record.
    if h[2] & 0xfa != 0 || h[4..10] != [0, 1, 0, 0, 0, 0] || h[10] != 0 || h[11] > 1 {
        return None;
    }
    let mut i = HEADER;
    loop {
        let n = *p.get(i)? as usize;
        if n > 63 || i + n >= HEADER + 255 {
            return None;
        }
        i += n + 1;
        if n == 0 {
            break;
        }
    }
    let name = i - HEADER;
    let raw = p.get(HEADER..i + 4)?;
    if raw[name + 2..] != [0, 1] {
        return None;
    }
    // Label lengths are below 64: not affected.
    buf[..name].copy_from_slice(&raw[..name]);
    buf[..name].make_ascii_lowercase();
    buf[name..name + 2].copy_from_slice(&raw[name..name + 2]);
    let rest = &p[i + 4..];
    let edns = h[11] == 1;
    let limit = if edns {
        // Root owner, type OPT, version 0.
        if rest.len() < 11 || rest[..3] != [0, 0, 41] || rest[6] != 0 {
            return None;
        }
        // Options are ignored, but the packet must end with them.
        if rest.len() != 11 + u16::from_be_bytes([rest[9], rest[10]]) as usize {
            return None;
        }
        (u16::from_be_bytes([rest[3], rest[4]]) as usize).clamp(512, UDP_LIMIT)
    } else {
        512
    };
    Some(Question { raw, key: &buf[..name + 2], edns, limit })
}

/// Positions of the TTL fields of a message we encoded ourselves.
fn ttl_positions(w: &[u8], question: usize) -> Option<Vec<u16>> {
    let (mut i, mut out) = (HEADER + question, vec![]);
    while i < w.len() {
        loop {
            match *w.get(i)? {
                0 => break i += 1,
                n if n >= 0xc0 => break i += 2,
                n => i += n as usize + 1,
            }
        }
        out.push(u16::try_from(i + 4).ok()?);
        i += 10 + u16::from_be_bytes([*w.get(i + 8)?, *w.get(i + 9)?]) as usize;
    }
    (i == w.len()).then_some(out)
}

impl Ready {
    /// Writes the answer to `q`, whose packet begins with `head`, into `out`.
    /// `limit` is `None` over TCP.
    fn write(&self, head: &[u8], q: &Question, limit: Option<usize>, now: u64, out: &mut Vec<u8>) {
        out.clear();
        let opt = if q.edns { OPT.len() } else { 0 };
        let whole = limit.is_none_or(|l| self.wire.len() + opt <= l);
        let end = if whole { self.wire.len() } else { HEADER + self.question };
        out.extend_from_slice(&self.wire[..end]);
        out[..2].copy_from_slice(&head[..2]);
        out[2] |= head[2] & 1;
        out[HEADER..HEADER + q.raw.len()].copy_from_slice(q.raw);
        if whole {
            // Records never outlive what they rest on.
            let left = self.deadline.saturating_sub(now);
            for &i in &self.ttls {
                let t: &mut [u8] = &mut out[i as usize..i as usize + 4];
                let ttl = u32::from_be_bytes((&*t).try_into().unwrap());
                if u64::from(ttl) > left {
                    t.copy_from_slice(&(left as u32).to_be_bytes());
                }
            }
        } else {
            out[2] |= 2;
            out[6..12].fill(0);
        }
        if q.edns {
            out[11] = 1;
            out.extend_from_slice(&OPT);
        }
    }
}

fn host(n: &Name) -> Result<rr::Name> {
    Ok(rr::Name::from_labels(n.labels())?)
}

fn to_dns(name: &Name, set: &RRset, max_ttl: u32) -> Result<Vec<rr::Record>> {
    let owner = host(name)?;
    let ttl = set.ttl.min(max_ttl.into()) as u32;
    // As opaque octets: right for every type, and nothing to convert.
    let data = |v: &RData| rr::RData::Unknown {
        code: RecordType::from(set.rtype.0),
        rdata: if v.wire().is_empty() {
            rr::rdata::NULL::new()
        } else {
            rr::rdata::NULL::with(v.wire().to_vec())
        },
    };
    Ok(set.values.iter().map(|v| rr::Record::from_rdata(owner.clone(), ttl, data(v))).collect())
}

impl Front {
    /// Verifies answers through the network, on behalf of this host, or
    /// takes them from the replica that the client has.
    pub fn new(resolver: Resolver, opts: FrontOptions) -> Self {
        let per_shard = opts.answers.div_ceil(SHARDS);
        let client = resolver.client.clone();
        Front {
            replica: client.local.clone(),
            client,
            resolver: Arc::new(resolver),
            opts,
            hasher: ahash::RandomState::new(),
            shards: (0..SHARDS).map(|_| Shard(RwLock::new(Clock::new(per_shard)))).collect(),
            view: RwLock::new(None),
            pending: Mutex::default(),
            slots: Arc::new(Semaphore::new(PENDING)),
            counters: Counters::default(),
        }
    }

    fn shard(&self, key: &[u8]) -> &RwLock<Clock<Key, Arc<Ready>>> {
        &self.shards[self.hasher.hash_one(key) as usize % SHARDS].0
    }

    // ---- Validity of cached answers -------------------------------------

    fn view(&self, node: &Node, version: u64) -> Option<Arc<View>> {
        if let Some(v) = self.view.read().unwrap().as_ref().filter(|v| v.version == version) {
            return Some(v.clone());
        }
        let state = node.fresh().ok()?;
        let configuration = state.manifest.digest();
        // The state may be newer than `version`, which only means that
        // answers are checked once more.
        let v = Arc::new(View { version, state, configuration });
        *self.view.write().unwrap() = Some(v.clone());
        Some(v)
    }

    fn usable(&self, r: &Ready, now: u64) -> bool {
        if now >= r.until || !r.seen.iter().all(|s| s.current(now)) {
            return false;
        }
        let (Some(node), Some(b)) = (&self.replica, &r.basis) else { return true };
        let (version, fresh_until) = node.pulse();
        if now > fresh_until {
            return false;
        }
        if r.version.load(Relaxed) == version {
            return true;
        }
        let Some(v) = self.view(node, version) else { return false };
        let s = &v.state;
        let holds = b.configuration == v.configuration
            && b.objects.iter().all(|(k, d)| s.records.digest(k) == d.as_ref())
            && b.credentials.iter().all(|c| s.revoked.get(c).is_none());
        if holds {
            r.version.store(version, Relaxed);
        }
        holds
    }

    fn cached(&self, key: &[u8], now: u64) -> Option<Arc<Ready>> {
        let r = self.shard(key).read().unwrap().get(key).cloned()?;
        self.usable(&r, now).then_some(r)
    }

    /// Answers from memory, or not at all.
    fn quick(self: &Arc<Self>, packet: &[u8], out: &mut Vec<u8>, udp: bool) -> bool {
        let mut buf = [0; 257];
        let Some(q) = parse(packet, &mut buf) else { return false };
        let t = now();
        let Some(r) = self.cached(q.key, t) else { return false };
        r.write(packet, &q, udp.then_some(q.limit), t, out);
        self.counters.hits.fetch_add(1, Relaxed);
        self.renew(&r, q.key, t);
        true
    }

    /// Answers in use are renewed shortly before they can no longer be
    /// vouched for, unless a replica says when they change.
    fn renew(self: &Arc<Self>, r: &Arc<Ready>, key: &[u8], now: u64) {
        if !r.lasting || r.until.saturating_sub(now) >= 10 || r.renewing.swap(true, Relaxed) {
            return;
        }
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let (front, key) = (self.clone(), Key::from(key));
        rt.spawn(async move {
            let Ok(_slot) = front.slots.clone().try_acquire_owned() else { return };
            let new = front.produce(&key).await;
            // A failure must not displace what is still true.
            if !new.failed {
                front.shard(&key).write().unwrap().insert(key, new);
            }
        });
    }

    // ---- Misses ---------------------------------------------------------

    /// Answers one raw query; `None` for packets not worth a reply.
    async fn answer(self: &Arc<Self>, packet: &[u8], udp: bool) -> Option<Vec<u8>> {
        let mut out = vec![];
        if self.quick(packet, &mut out, udp) {
            return Some(out);
        }
        let mut buf = [0; 257];
        let Some(q) = parse(packet, &mut buf) else { return self.unusual(packet).await };
        self.counters.misses.fetch_add(1, Relaxed);
        let name = wire_name(q.key);
        if let Some(up) = self.opts.legacy {
            match self.resolver.root(false).await {
                Ok(root) => {
                    let ours = |n: &Name| root.flat(n).is_some() || root.find(n).is_some();
                    if !name.as_ref().is_some_and(ours) {
                        return forward(up, packet, udp).await;
                    }
                }
                // Without a verified root zone, forwarding could be a
                // downgrade. Fail closed.
                Err(e) => {
                    warn!("cannot verify the root zone: {e}");
                    return Some(refuse(packet, &q, ResponseCode::ServFail));
                }
            }
        }
        if name.is_none() {
            return Some(refuse(packet, &q, ResponseCode::Refused));
        }
        let r = self.lookup(q.key).await?;
        r.write(packet, &q, udp.then_some(q.limit), now(), &mut out);
        Some(out)
    }

    /// Resolves once for everybody who asks the same.
    async fn lookup(self: &Arc<Self>, key: &[u8]) -> Option<Arc<Ready>> {
        let cell = {
            let mut p = self.pending.lock().unwrap();
            match p.get(key) {
                Some(c) => c.clone(),
                None if p.len() >= PENDING => return None,
                None => p.entry(key.into()).or_default().clone(),
            }
        };
        let r = cell
            .get_or_init(|| async {
                // Someone may have finished between our two looks.
                if let Some(r) = self.cached(key, now()) {
                    return r;
                }
                let r = self.produce(key).await;
                self.shard(key).write().unwrap().insert(key.into(), r.clone());
                r
            })
            .await
            .clone();
        self.pending.lock().unwrap().remove(key);
        Some(r)
    }

    async fn produce(&self, key: &[u8]) -> Arc<Ready> {
        // Taken before reading: a height finalized meanwhile then causes one
        // more check, never one less.
        let version = self.replica.as_ref().map_or(0, |n| n.pulse().0);
        let (raw, code) = key.split_at(key.len() - 2);
        let rtype = RecordType::from(u16::from_be_bytes([code[0], code[1]]));
        let name = wire_name(key).expect("checked by the caller");
        // Unsupported types still need NXDOMAIN/NODATA; any known type that
        // the caller did not ask for answers that question.
        let (known, wanted) = match RrType(rtype.into()) {
            t if t.is_data() || t == RrType::ANY => (t, true),
            _ => (RrType::TXT, false),
        };
        let r = async {
            let root = self.resolver.root(false).await?;
            match root.find(&name) {
                Some(_) => self.hierarchical(&name, rtype, known, wanted).await,
                None => self.flat(&name, rtype, known, wanted).await,
            }
        };
        let r = r.await;
        let failed = r.is_err();
        let p = r.unwrap_or_else(|e| {
            self.counters.failures.fetch_add(1, Relaxed);
            warn!("resolution failed: {e}");
            let mut message = Message::query();
            message.metadata.response_code = ResponseCode::ServFail;
            Produced {
                message,
                until: now() + FAILURE_TTL + 1,
                deadline: u64::MAX,
                basis: None,
                seen: vec![],
            }
        });
        let Produced { message: mut m, until, deadline, basis, seen } = p;
        let replicated = basis.is_some() && self.replica.is_some();
        let lasting = !failed && !replicated && until >= now() + 20 && deadline > until;
        m.metadata.message_type = MessageType::Response;
        m.metadata.recursion_available = true;
        m.metadata.authoritative = !failed;
        let mut wire = m.to_vec().unwrap_or_default();
        wire.resize(wire.len().max(HEADER), 0);
        // The question goes in as raw octets; compressed names point at it,
        // so it must also have been there while encoding.
        let question = raw.len() + 4;
        if m.queries.is_empty() {
            wire.splice(HEADER..HEADER, [key, &[0, 1]].concat());
            wire[5] = 1;
        }
        let ttls = ttl_positions(&wire, question).unwrap_or_default();
        Arc::new(Ready {
            wire,
            question,
            ttls,
            basis,
            seen,
            failed,
            until,
            deadline,
            lasting,
            version: AtomicU64::new(version),
            renewing: AtomicBool::new(false),
        })
    }

    async fn flat(&self, name: &Name, rtype: RecordType, known: RrType, wanted: bool) -> Result<Produced> {
        let res: Resolution = self.client.resolve(name, known).await?;
        let scope = self.scope(name).await;
        let message = self.message(name, rtype, wanted, &res.answer, scope.as_ref())?;
        let deadline = res.basis.until;
        let until = match self.replica {
            Some(_) => deadline,
            None => deadline.min(res.checkpoint.commit_time + self.client.freshness()),
        };
        Ok(Produced { message, until, deadline, basis: Some(res.basis), seen: vec![] })
    }

    async fn hierarchical(
        &self,
        name: &Name,
        rtype: RecordType,
        known: RrType,
        wanted: bool,
    ) -> Result<Produced> {
        let mut o: Outcome = self.resolver.resolve(name, known).await?;
        let mut m = Message::query();
        m.add_query(hickory_proto::op::Query::query(host(name)?, rtype));
        let mut code = if o.nxdomain { ResponseCode::NXDomain } else { ResponseCode::NoError };
        if let Some(to) = o.legacy.take() {
            // An alias to where the hierarchy does not reach. Without anybody
            // to ask, the alias is the answer, and who asked goes on.
            if let Some(up) = self.opts.legacy {
                let mut q = Message::new(rand::random(), MessageType::Query, OpCode::Query);
                q.metadata.recursion_desired = true;
                q.add_query(hickory_proto::op::Query::query(host(&to)?, rtype));
                let r = forward(up, &q.to_vec()?, false).await.context("the legacy resolver is silent")?;
                let r = Message::from_vec(&r)?;
                code = r.response_code;
                for (n, s) in &o.answer {
                    m.add_answers(to_dns(n, s, self.opts.max_ttl)?);
                }
                let mut ttl = RECHECK_LEGACY;
                for mut a in r.answers {
                    a.ttl = a.ttl.min(self.opts.max_ttl);
                    ttl = ttl.min(a.ttl.into());
                    m.add_answer(a);
                }
                m.metadata.response_code = code;
                let until = o.until.min(now() + ttl.max(1));
                return Ok(Produced { message: m, until, deadline: o.deadline, basis: None, seen: o.seen });
            }
            anyhow::ensure!(!o.answer.is_empty(), "{to} is still in conventional DNS");
        }
        // What we cannot name was not asked for, but aliases always were.
        let alias = |s: &RRset| s.rtype == RrType::CNAME || s.rtype == RrType::DNAME;
        for (n, s) in o.answer.iter().filter(|(_, s)| wanted || alias(s)) {
            m.add_answers(to_dns(n, s, self.opts.max_ttl)?);
        }
        if let Some(zone) = o.zone.as_ref().filter(|_| !(o.found && wanted)) {
            let (ttl, data) = match &o.soa {
                Some(s) => {
                    (s.ttl.min(s.values[0].soa_numbers().map_or(0, |n| n.1.into())), s.values[0].clone())
                }
                None => {
                    let primary = Name::parse("ordns.invalid")?;
                    let numbers = [3600, 600, 1_209_600, NEGATIVE_TTL];
                    (NEGATIVE_TTL.into(), RData::soa(&primary, &primary, o.serial as u32, numbers))
                }
            };
            let set = RRset { rtype: RrType::SOA, ttl, values: vec![data] };
            let soa = to_dns(zone, &set, self.opts.max_ttl)?;
            if rtype == RecordType::SOA && zone == name {
                m.add_answers(soa);
            } else {
                m.add_authorities(soa);
            }
        }
        m.metadata.response_code = code;
        Ok(Produced { message: m, until: o.until, deadline: o.deadline, basis: None, seen: o.seen })
    }

    async fn scope(&self, name: &Name) -> Option<Name> {
        self.resolver.root(false).await.ok()?.flat(name).cloned()
    }

    fn message(
        &self,
        name: &Name,
        rtype: RecordType,
        wanted: bool,
        answer: &Answer,
        scope: Option<&Name>,
    ) -> Result<Message> {
        let mut m = Message::query();
        m.add_query(hickory_proto::op::Query::query(host(name)?, rtype));
        // Lets caches in front of us remember negative answers (RFC 2308).
        let soa = |s: &Name| -> Result<rr::Record> {
            let primary =
                self.opts.ns.first().map_or_else(|| Ok(rr::Name::from_ascii("ordns.invalid.")?), host)?;
            let serial = self.replica.as_ref().map_or(1, |n| n.pulse().0 as u32);
            let mail = rr::Name::from_ascii("nobody.invalid.")?;
            let data = SOA::new(primary, mail, serial, 3600, 600, 86_400, NEGATIVE_TTL);
            Ok(rr::Record::from_rdata(host(s)?, NEGATIVE_TTL, rr::RData::SOA(data)))
        };
        let apex = scope == Some(name);
        if apex && rtype == RecordType::SOA {
            m.add_answer(soa(name)?);
            return Ok(m);
        }
        if apex && rtype == RecordType::NS && !self.opts.ns.is_empty() {
            for n in &self.opts.ns {
                let data = rr::RData::NS(NS(host(n)?));
                m.add_answer(rr::Record::from_rdata(host(name)?, self.opts.max_ttl, data));
            }
            return Ok(m);
        }
        let (sets, code, found) = match answer {
            Answer::Found { rrsets } => (rrsets, ResponseCode::NoError, true),
            Answer::NoData { aliases } => (aliases, ResponseCode::NoError, false),
            // The scope itself exists, or nothing below it could.
            Answer::NxDomain { aliases } if apex => (aliases, ResponseCode::NoError, false),
            Answer::NxDomain { aliases } => (aliases, ResponseCode::NXDomain, false),
        };
        for (n, s) in sets.iter().filter(|(_, s)| wanted || s.rtype == RrType::CNAME) {
            m.add_answers(to_dns(n, s, self.opts.max_ttl)?);
        }
        if !(found && wanted) {
            if let Some(s) = scope {
                m.add_authority(soa(s)?);
            }
        }
        m.metadata.response_code = code;
        Ok(m)
    }

    /// Everything but ordinary queries: errors, and questions about us.
    async fn unusual(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let q = Message::from_vec(packet).ok()?;
        if q.message_type != MessageType::Query {
            return None;
        }
        let mut r = Message::response(q.id, q.op_code);
        r.metadata.recursion_desired = q.recursion_desired;
        r.metadata.recursion_available = true;
        r.add_queries(q.queries.iter().cloned());
        let code = match &q.queries[..] {
            _ if q.op_code != OpCode::Query => ResponseCode::NotImp,
            [one] if one.query_class() == DNSClass::CH && one.query_type() == RecordType::TXT => {
                let text = match one.name().to_ascii().to_ascii_lowercase().as_str() {
                    // For plugins, to route by the governed list of scopes.
                    "scopes.ordns." => {
                        let all = self.resolver.root(false).await.ok().map(|r| r.names());
                        all.map(|v| v.iter().map(|s| format!("{s}.")).collect())
                    }
                    "stats.ordns." => Some(vec![self.stats()]),
                    _ => None,
                };
                match text {
                    Some(t) => {
                        for t in t {
                            let data = rr::RData::TXT(TXT::try_new([t.into_bytes()].into_iter()).ok()?);
                            let mut a = rr::Record::from_rdata(one.name().clone(), 0, data);
                            a.dns_class = DNSClass::CH;
                            r.add_answer(a);
                        }
                        ResponseCode::NoError
                    }
                    None => ResponseCode::Refused,
                }
            }
            [_] => ResponseCode::Refused,
            _ => ResponseCode::FormErr,
        };
        r.metadata.response_code = code;
        r.to_vec().ok()
    }

    pub fn stats(&self) -> String {
        let c = &self.counters;
        let cached: usize = self.shards.iter().map(|s| s.0.read().unwrap().len()).sum();
        format!(
            "hits={} misses={} failures={} cached={cached}",
            c.hits.load(Relaxed),
            c.misses.load(Relaxed),
            c.failures.load(Relaxed)
        )
    }

    // ---- Sockets --------------------------------------------------------

    pub async fn serve(self: Arc<Self>, listen: SocketAddr) -> Result<()> {
        if !listen.ip().is_loopback() && !self.opts.public {
            bail!("refusing to serve plain DNS beyond this host, on {listen}, unless told to");
        }
        let mut workers = self.opts.workers;
        if workers == 0 {
            workers = std::thread::available_parallelism().map_or(1, |n| n.get());
        }
        if !cfg!(target_os = "linux") {
            workers = 1;
        }
        let first = bind(listen, workers > 1).with_context(|| format!("binding {listen}"))?;
        let listen = first.local_addr()?;
        let mut sockets = vec![first];
        for _ in 1..workers {
            sockets.push(bind(listen, true)?);
        }
        let tcp = TcpListener::bind(listen).await.with_context(|| format!("binding {listen}, TCP"))?;
        tokio::spawn(Resolver::watch(Arc::downgrade(&self.resolver)));
        // Ends the threads when this future is dropped.
        let stop = Arc::new(AtomicBool::new(false));
        struct Stop(Arc<AtomicBool>);
        impl Drop for Stop {
            fn drop(&mut self) {
                self.0.store(true, Relaxed);
            }
        }
        let _stop = Stop(stop.clone());
        for s in sockets {
            let (front, stop, rt) = (self.clone(), stop.clone(), tokio::runtime::Handle::current());
            std::thread::Builder::new().name("dns".into()).spawn(move || front.udp(s, &rt, &stop))?;
        }
        info!(%listen, workers, replica = self.replica.is_some(), "DNS service ready");
        let slots = Arc::new(Semaphore::new(1024));
        loop {
            let Ok((s, _)) = tcp.accept().await else { continue };
            let Ok(permit) = slots.clone().try_acquire_owned() else { continue };
            let front = self.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(Duration::from_secs(120), front.tcp(s)).await;
            });
        }
    }

    /// One thread, one socket: hits never leave this loop.
    fn udp(self: Arc<Self>, s: std::net::UdpSocket, rt: &tokio::runtime::Handle, stop: &AtomicBool) {
        let _guard = rt.enter();
        let s = Arc::new(s);
        let (mut buf, mut out) = ([0u8; 4096], Vec::with_capacity(UDP_LIMIT));
        while !stop.load(Relaxed) {
            let Ok((n, from)) = s.recv_from(&mut buf) else { continue };
            if self.quick(&buf[..n], &mut out, true) {
                let _ = s.send_to(&out, from);
                continue;
            }
            let packet = buf[..n].to_vec();
            let Ok(slot) = self.slots.clone().try_acquire_owned() else { continue };
            let (front, s) = (self.clone(), s.clone());
            rt.spawn(async move {
                let _slot = slot;
                if let Some(a) = front.answer(&packet, true).await {
                    let _ = s.send_to(&a, from);
                }
            });
        }
    }

    async fn tcp(self: Arc<Self>, mut s: TcpStream) -> Result<()> {
        s.set_nodelay(true)?;
        while let Ok(n) = s.read_u16().await {
            let mut p = vec![0u8; n as usize];
            s.read_exact(&mut p).await?;
            let a = self.answer(&p, false).await.context("no answer")?;
            let len = u16::try_from(a.len())?;
            s.write_all(&[&len.to_be_bytes()[..], &a].concat()).await?;
        }
        Ok(())
    }
}

fn wire_name(key: &[u8]) -> Option<Name> {
    Name::from_wire(&key[..key.len() - 2]).ok()
}

/// An empty answer with this code.
fn refuse(packet: &[u8], q: &Question, code: ResponseCode) -> Vec<u8> {
    let mut out = packet[..2].to_vec();
    out.extend([0x80 | packet[2] & 1, 0x80 | code.low(), 0, 1, 0, 0, 0, 0, 0, q.edns as u8]);
    out.extend_from_slice(q.raw);
    if q.edns {
        out.extend_from_slice(&OPT);
    }
    out
}

fn bind(listen: SocketAddr, shared: bool) -> std::io::Result<std::net::UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(listen), Type::DGRAM, Some(Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    s.set_reuse_port(shared)?;
    #[cfg(not(target_os = "linux"))]
    let _ = shared;
    // Room for a burst of queries; the system may grant less.
    let _ = s.set_recv_buffer_size(4 << 20);
    s.set_read_timeout(Some(Duration::from_millis(250)))?;
    s.bind(&listen.into())?;
    Ok(s.into())
}

async fn forward(up: SocketAddr, packet: &[u8], udp: bool) -> Option<Vec<u8>> {
    let limit = Duration::from_secs(5);
    if !udp {
        let ask = async {
            let mut s = TcpStream::connect(up).await?;
            s.write_all(&[&(packet.len() as u16).to_be_bytes()[..], packet].concat()).await?;
            let mut b = vec![0; s.read_u16().await? as usize];
            s.read_exact(&mut b).await?;
            std::io::Result::Ok(b)
        };
        return tokio::time::timeout(limit, ask).await.ok()?.ok();
    }
    let any: SocketAddr = if up.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { ([0u16; 8], 0).into() };
    let s = UdpSocket::bind(any).await.ok()?;
    s.connect(up).await.ok()?;
    s.send(packet).await.ok()?;
    let ask = async {
        let mut buf = vec![0u8; 4096];
        loop {
            let n = s.recv(&mut buf).await.ok()?;
            // Anything else is a stray or a forgery.
            if n >= HEADER && buf[..2] == packet[..2] {
                buf.truncate(n);
                return Some(buf);
            }
        }
    };
    tokio::time::timeout(limit, ask).await.ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(name: &str, edns: Option<u16>) -> Vec<u8> {
        let mut m = Message::new(0x1234, MessageType::Query, OpCode::Query);
        m.metadata.recursion_desired = true;
        let q = hickory_proto::op::Query::query(rr::Name::from_ascii(name).unwrap(), RecordType::A);
        m.add_query(q);
        if let Some(n) = edns {
            let mut e = hickory_proto::op::Edns::new();
            e.set_max_payload(n);
            m.set_edns(e);
        }
        m.to_vec().unwrap()
    }

    #[test]
    fn fast_parser_agrees_with_the_complete_one() {
        let mut buf = [0; 257];
        let p = packet("Www.Exemplo.example.", Some(4096));
        let q = parse(&p, &mut buf).unwrap();
        assert_eq!(q.key, b"\x03www\x07exemplo\x07example\x00\x00\x01");
        assert_eq!(&q.raw[..4], b"\x03Www");
        assert_eq!((q.edns, q.limit), (true, UDP_LIMIT));
        assert_eq!(wire_name(q.key).unwrap().to_string(), "www.exemplo.example");
        let mut buf = [0; 257];
        assert_eq!(parse(&packet("a.example.", None), &mut buf).unwrap().limit, 512);
        // No prefix or corruption makes it panic or read out of bounds.
        for i in 0..p.len() {
            let _ = parse(&p[..i], &mut [0; 257]);
            for v in [0, 1, 63, 64, 0xc0, 0xff] {
                let mut p = p.clone();
                p[i] = v;
                if let Some(q) = parse(&p, &mut [0; 257]) {
                    assert!(Message::from_vec(&p).is_ok(), "accepted at {i}={v}");
                    let _ = wire_name(q.key);
                }
            }
        }
        // Longest name, and one more octet.
        let label = "a".repeat(63);
        let long = |last: usize| {
            let mut p = vec![0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
            for l in [&label[..], &label, &label, &label[..last]] {
                p.push(l.len() as u8);
                p.extend(l.as_bytes());
            }
            p.extend([0, 0, 1, 0, 1]);
            p
        };
        assert!(parse(&long(61), &mut [0; 257]).is_some());
        assert!(parse(&long(62), &mut [0; 257]).is_none());
        let dotted = wire_name(b"\x03a.b\x07example\x00\x00\x01").unwrap();
        assert_eq!(dotted.labels().count(), 2, "a dot inside a label separates nothing");
    }

    #[test]
    fn ready_answers_are_well_formed() {
        let name = Name::parse("www.exemplo.example").unwrap();
        let mut m = Message::query();
        m.add_query(hickory_proto::op::Query::query(host(&name).unwrap(), RecordType::A));
        let values = (0..40).map(|i| RData::a([192, 0, 2, i])).collect();
        m.add_answers(to_dns(&name, &RRset { rtype: RrType::A, ttl: 300, values }, 200).unwrap());
        m.metadata.message_type = MessageType::Response;
        let wire = m.to_vec().unwrap();
        let question = b"\x03www\x07exemplo\x07example\x00".len() + 4;
        let basis = Basis { configuration: [0; 32], objects: vec![], credentials: vec![], until: 1000 };
        let r = Ready {
            ttls: ttl_positions(&wire, question).unwrap(),
            wire,
            question,
            basis: Some(basis),
            seen: vec![],
            failed: false,
            until: 1000,
            deadline: 1000,
            lasting: false,
            version: AtomicU64::new(0),
            renewing: AtomicBool::new(false),
        };
        assert_eq!(r.ttls.len(), 40);
        let ask = |edns, limit: Option<usize>, now| {
            let p = packet("wWw.exemplo.EXAMPLE.", edns);
            let (mut buf, mut out) = ([0; 257], vec![]);
            let q = parse(&p, &mut buf).unwrap();
            r.write(&p, &q, limit.map(|_| q.limit), now, &mut out);
            assert!(limit.is_none() || out.len() <= q.limit);
            Message::from_vec(&out).unwrap()
        };
        let m = ask(Some(4096), Some(0), 0);
        assert_eq!((m.id, m.answers.len(), m.answers[0].ttl), (0x1234, 40, 200));
        assert!(m.recursion_desired && m.edns.is_some());
        assert_eq!(m.queries[0].name().to_string(), "wWw.exemplo.EXAMPLE.");
        assert_eq!(ask(Some(4096), Some(0), 950).answers[39].ttl, 50);
        let m = ask(None, Some(0), 0);
        assert!(m.truncation && m.answers.is_empty() && m.edns.is_none());
        assert_eq!(ask(None, None, 0).answers.len(), 40);
    }
}
