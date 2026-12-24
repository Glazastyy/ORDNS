//! Evaluator, relay and gateway services.

use crate::client::Client;
use crate::config::{Directory, GatewayInfo, NodeConfig, Role, ShareFile};
use crate::msg::*;
use crate::net::{Caller, Peer, Service};
use crate::tokens::{TokenIssuer, MAX_BATCH};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::manifest::Manifest;
use ordns_core::tvoprf::{EvaluatorSet, KeyShare};
use ordns_core::types::SUITE_ID;
use ordns_core::{Error, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

/// Token bucket per source address. It never looks at the blinded point:
/// the evaluator has no way to rate-limit, or censor, by name.
pub struct RateLimiter {
    per_second: f64,
    buckets: Mutex<HashMap<SocketAddr, (f64, Instant)>>,
}

/// The unit that budgets apply to: an address, or a process on this host.
pub fn source(from: SocketAddr) -> SocketAddr {
    match from.ip().to_canonical().is_loopback() {
        true => from,
        false => SocketAddr::new(from.ip().to_canonical(), 0),
    }
}

impl RateLimiter {
    pub fn new(per_second: f64) -> Self {
        RateLimiter { per_second, buckets: Mutex::default() }
    }
    pub fn allow(&self, from: SocketAddr, cost: f64) -> bool {
        // The burst must admit a full batch of tokens.
        let (now, burst) = (Instant::now(), (self.per_second * 2.0).max(MAX_BATCH as f64));
        let mut b = self.buckets.lock().unwrap();
        if b.len() > 100_000 {
            let refill = Duration::from_secs_f64(burst / self.per_second.max(0.01));
            b.retain(|_, (_, t)| now.duration_since(*t) < refill);
        }
        let (tokens, last) = b.entry(source(from)).or_insert((burst, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * self.per_second).min(burst);
        *last = now;
        let ok = *tokens >= cost;
        if ok {
            *tokens -= cost;
        }
        ok
    }
}

pub struct Evaluator {
    shares: RwLock<Vec<KeyShare>>,
    limiter: RateLimiter,
    tokens: Option<TokenIssuer>,
    tokens_required: bool,
    /// Node file, to pick up new shares and erase superseded ones.
    file: Option<PathBuf>,
}

/// Is `k` part of the committee `set`?
fn belongs(k: &KeyShare, set: &EvaluatorSet) -> bool {
    (k.generation, k.sharing_epoch) == (set.generation, set.sharing_epoch)
        && set.share_key(k.index).is_ok_and(|p| *p == k.public())
}

impl Evaluator {
    pub fn new(shares: Vec<KeyShare>, per_second: u32) -> Self {
        Evaluator {
            shares: RwLock::new(shares),
            limiter: RateLimiter::new(per_second.into()),
            tokens: None,
            tokens_required: false,
            file: None,
        }
    }

    pub fn open(cfg: &NodeConfig, network_id: &str) -> anyhow::Result<Self> {
        let Role::Evaluator { shares, rate_per_second, token_key, tokens_required, spent } = &cfg.role else {
            anyhow::bail!("not an evaluator");
        };
        let shares = shares.iter().map(ShareFile::share).collect::<anyhow::Result<Vec<_>>>()?;
        let index = shares.first().map(|s| s.index);
        let tokens = match (token_key, index) {
            (Some(k), Some(i)) => {
                let key = crate::tokens::token_key(&crate::config::hex32(k)?)?;
                Some(TokenIssuer::new(network_id.into(), i, key, spent.clone())?)
            }
            _ => None,
        };
        Ok(Evaluator {
            tokens,
            tokens_required: *tokens_required,
            file: cfg.path.clone(),
            ..Evaluator::new(shares, *rate_per_second)
        })
    }

    /// Aligns the shares with the manifest in force. Those of a later
    /// configuration are kept for when it takes effect; superseded ones are
    /// erased, which is what makes proactive resharing worthwhile.
    pub fn adopt(&self, m: &Manifest, now: u64) -> anyhow::Result<()> {
        let old = m.previous_generation.as_ref().filter(|p| now < p.readable_until).map(|p| &p.evaluators);
        let set = &m.evaluators;
        let keep = |k: &KeyShare| {
            belongs(k, set)
                || old.is_some_and(|o| belongs(k, o))
                || (k.generation, k.sharing_epoch) > (set.generation, set.sharing_epoch)
        };
        if let Some(file) = &self.file {
            let mut read = vec![];
            NodeConfig::update(file, |c| {
                let Role::Evaluator { shares, .. } = &mut c.role else { anyhow::bail!("not an evaluator") };
                let before = shares.len();
                read = shares.iter().map(ShareFile::share).collect::<anyhow::Result<_>>()?;
                // Never erase everything: that signals a mistake elsewhere.
                if read.iter().any(|k| belongs(k, set)) {
                    let kept: Vec<bool> = read.iter().map(keep).collect();
                    let mut it = kept.iter();
                    shares.retain(|_| *it.next().expect("same length"));
                }
                Ok(shares.len() != before)
            })?;
            *self.shares.write().unwrap() = read;
        }
        let mut s = self.shares.write().unwrap();
        if s.iter().any(|k| belongs(k, set)) {
            // `KeyShare` zeroizes on drop.
            s.retain(|k| keep(k));
        }
        // Requests name only the generation: the sharing in force goes first.
        s.sort_by_key(|k| !(belongs(k, set) || old.is_some_and(|o| belongs(k, o))));
        Ok(())
    }

    /// Follows the network's configuration, forever.
    pub async fn follow(self: Arc<Self>, client: Client) {
        loop {
            match client.status().await {
                Ok((_, m)) => {
                    if let Err(e) = tokio::task::block_in_place(|| self.adopt(&m, crate::node::now())) {
                        warn!("cannot update key shares: {e:#}");
                    }
                }
                Err(e) => debug!("evaluator cannot see the configuration: {e}"),
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    }
}

#[async_trait::async_trait]
impl Service for Evaluator {
    async fn handle(&self, from: SocketAddr, req: Request) -> Result<Response> {
        let budget = |cost: f64| match self.limiter.allow(from, cost) {
            true => Ok(()),
            false => Err(Error::Unavailable("evaluation budget exceeded".into())),
        };
        match req {
            Request::Eval { suite_id, generation, points, tokens } => {
                if suite_id != SUITE_ID {
                    return Err(Error::UnsupportedSuite);
                }
                if points.is_empty() || points.len() > MAX_BATCH {
                    return Err(Error::Malformed("evaluation batch size".into()));
                }
                match &self.tokens {
                    // Paid for at issuance.
                    Some(i) if tokens.len() == points.len() => tokio::task::block_in_place(|| {
                        tokens.iter().try_for_each(|t| i.redeem(&t.0, crate::node::now()))
                    })?,
                    _ if !tokens.is_empty() => {
                        return Err(Error::Malformed("unsupported or missing tokens".into()));
                    }
                    _ if self.tokens_required => {
                        return Err(Error::Unavailable("an evaluation token is required".into()))
                    }
                    _ => budget(points.len() as f64)?,
                }
                let shares = self.shares.read().unwrap();
                let share = shares.iter().find(|s| s.generation == generation);
                let share = share.ok_or(Error::Unavailable("unknown key generation".into()))?;
                let batch = tokio::task::block_in_place(|| ordns_core::batch::evaluate(share, &points))?;
                Ok(Response::Evaluated { batch })
            }
            Request::Tokens { blinded } => {
                budget(blinded.len() as f64)?;
                let i = self.tokens.as_ref().ok_or(Error::Unavailable("no token issuance".into()))?;
                Ok(Response::Tokens { evaluated: tokio::task::block_in_place(|| i.issue(&blinded))? })
            }
            _ => Err(Error::Unavailable("not served by this role".into())),
        }
    }
}

/// Sees client addresses, but only ciphertext.
pub struct Relay {
    pub gateway: Peer,
    pub caller: Caller,
}

#[async_trait::async_trait]
impl Service for Relay {
    async fn handle(&self, _: SocketAddr, req: Request) -> Result<Response> {
        let Request::Relay { encapsulated } = req else {
            return Err(Error::Unavailable("not served by this role".into()));
        };
        // Nothing about the client is passed on.
        self.caller.call(&self.gateway, &Request::Gateway { encapsulated }, Duration::from_secs(90)).await
    }
}

fn key_config(seed: &[u8; 32]) -> Result<KeyConfig> {
    let suites = vec![SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm)];
    KeyConfig::derive(1, Kem::X25519Sha256, suites, seed).map_err(hpke)
}

pub fn encoded_key_config(seed: &[u8; 32]) -> Result<Vec<u8>> {
    key_config(seed)?.encode().map_err(hpke)
}

fn hpke(e: ohttp::Error) -> Error {
    Error::Malformed(format!("oblivious encapsulation: {e}"))
}

ordns_core::cbor_struct! {
/// Plaintext of an encapsulated request.
#[derive(Clone, Debug)]
pub struct Inner {
    /// Position in `Directory::targets`.
    pub target: u64,
    pub request: Request,
    /// Zeros that hide the method and argument sizes from the relay.
    pub padding: Bytes,
}
}

ordns_core::cbor_struct! {
/// Plaintext of an encapsulated response.
#[derive(Clone, Debug)]
pub struct Reply { pub response: Bytes, pub padding: Bytes }
}

/// Zeros that round a message of `len` octets, which includes an empty
/// padding string, up to the next power of two. The relay learns only that.
fn padding(len: usize, floor: usize) -> Bytes {
    let mut target = len.next_power_of_two().max(floor).max(2048);
    loop {
        for header in [1usize, 2, 3, 5] {
            let Some(n) = target.checked_sub(len - 1 + header) else { continue };
            if header == [1, 2, 3, 5][(n > 23) as usize + (n > 0xff) as usize + (n > 0xffff) as usize] {
                return Bytes(vec![0; n]);
            }
        }
        // Lengths next to a header size boundary have no exact fit.
        target *= 2;
    }
}

/// Sees requests, but only the relay's address.
pub struct Gateway {
    server: Server,
    targets: Vec<Peer>,
    validators: Vec<Peer>,
    network_id: String,
    caller: Caller,
    window: Duration,
    /// Size of every answer to a read. A
    /// shorter "does not exist" would tell the relay the outcome.
    read_floor: usize,
    /// End of the batch being collected.
    batch: Mutex<Option<tokio::time::Instant>>,
}

impl Gateway {
    pub fn new(
        seed: &[u8; 32],
        dir: &Directory,
        network_id: String,
        caller: Caller,
        window: Duration,
    ) -> Result<Self> {
        let m = dir.genesis().map_err(|e| Error::Malformed(e.to_string()))?.manifest;
        let class = m.params.size_classes.iter().max().copied().unwrap_or_default() as usize;
        let read_floor = (class + 6144).next_power_of_two();
        Ok(Gateway {
            read_floor,
            server: Server::new(key_config(seed)?).map_err(hpke)?,
            targets: dir.targets(),
            validators: dir.validators.clone(),
            network_id,
            caller,
            window,
            batch: Mutex::default(),
        })
    }

    /// Holds a submission until its batch closes, then shuffles it among the
    /// others: neither order nor exact time of arrival survives.
    async fn mix(&self) {
        if self.window.is_zero() {
            return;
        }
        let end = {
            let (mut b, now) = (self.batch.lock().unwrap(), tokio::time::Instant::now());
            match *b {
                Some(t) if t > now => t,
                _ => *b.insert(now + self.window),
            }
        };
        let jitter = self
            .window
            .mul_f64(rand_core::RngCore::next_u32(&mut rand_core::OsRng) as f64 / u32::MAX as f64 / 4.0);
        tokio::time::sleep_until(end + jitter).await;
    }

    async fn height(&self) -> Option<u64> {
        let i = rand_core::RngCore::next_u32(&mut rand_core::OsRng) as usize % self.validators.len().max(1);
        let req = Request::Root { network_id: self.network_id.clone(), height: None, since: None };
        match self.caller.call(self.validators.get(i)?, &req, Duration::from_secs(3)).await {
            Ok(Response::Root { checkpoint, .. }) => Some(checkpoint.height()),
            _ => None,
        }
    }

    /// Dummy submissions take as long as real ones: until the next height.
    async fn cover(&self) -> Response {
        self.mix().await;
        let start = self.height().await;
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if self.height().await > start {
                break;
            }
        }
        Response::Done {}
    }

    async fn forward(&self, inner: &Inner) -> Result<Response> {
        let target = usize::try_from(inner.target).ok().and_then(|i| self.targets.get(i));
        let target = target.ok_or(Error::Malformed("unknown target".into()))?;
        match &inner.request {
            Request::Cover { .. } => Ok(self.cover().await),
            r @ (Request::Put { .. } | Request::Revoke { .. }) => {
                self.mix().await;
                self.caller.call(target, r, Duration::from_secs(75)).await
            }
            r @ (Request::Eval { .. }
            | Request::Get { .. }
            | Request::Root { .. }
            | Request::Delta { .. }
            | Request::Manifests { .. }
            | Request::Revocations { .. }
            | Request::LogConsistency { .. }
            | Request::PirIndex { .. }
            | Request::PirQuery { .. }
            | Request::HePirQuery { .. }
            | Request::Governance { .. }
            | Request::RootChange { .. }
            | Request::RootZone { .. }
            | Request::Resolve { .. }) => self.caller.call(target, r, Duration::from_secs(75)).await,
            _ => Err(Error::Malformed("request may not be relayed".into())),
        }
    }
}

#[async_trait::async_trait]
impl Service for Gateway {
    async fn handle(&self, _: SocketAddr, req: Request) -> Result<Response> {
        let Request::Gateway { encapsulated } = req else {
            return Err(Error::Unavailable("not served by this role".into()));
        };
        let (plain, seal) = self.server.decapsulate(&encapsulated.0).map_err(hpke)?;
        // Failures travel inside too, or the relay would learn outcomes.
        let (resp, floor) = match Inner::from_cbor(&plain) {
            Ok(i) => {
                let read = matches!(i.request, Request::Get { .. } | Request::Resolve { .. });
                (self.forward(&i).await, if read { self.read_floor } else { 0 })
            }
            Err(e) => (Err(e), 0),
        };
        let resp: Response = resp.into();
        let mut reply = Reply { response: Bytes(resp.to_cbor()), padding: Bytes::default() };
        reply.padding = padding(reply.to_cbor().len(), floor);
        Ok(Response::Encapsulated { encapsulated: Bytes(seal.encapsulate(&reply.to_cbor()).map_err(hpke)?) })
    }
}

/// Client side: one request through `relay` to `gateway` to a target.
pub async fn call_oblivious(
    caller: &Caller,
    relay: &Peer,
    gateway: &GatewayInfo,
    target: u64,
    request: Request,
    timeout: Duration,
) -> Result<Response> {
    let mut inner = Inner { target, request, padding: Bytes::default() };
    inner.padding = padding(inner.to_cbor().len(), 0);
    let config = hex::decode(&gateway.key_config).map_err(|_| Error::Malformed("gateway key".into()))?;
    let (enc, open) = ClientRequest::from_encoded_config(&config)
        .and_then(|c| c.encapsulate(&inner.to_cbor()))
        .map_err(hpke)?;
    match caller.call(relay, &Request::Relay { encapsulated: Bytes(enc) }, timeout).await? {
        Response::Encapsulated { encapsulated } => {
            let reply = Reply::from_cbor(&open.decapsulate(&encapsulated.0).map_err(hpke)?)?;
            Response::from_cbor(&reply.response.0)?.ok()
        }
        _ => unexpected(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_reaches_a_power_of_two() {
        for len in (1..70_000).step_by(7).chain(2020..2060).chain(4070..4110).chain(65_500..65_600) {
            let mut r = Reply { response: Bytes(vec![1; len]), padding: Bytes::default() };
            r.padding = padding(r.to_cbor().len(), 0);
            assert!(r.to_cbor().len().is_power_of_two() && r.to_cbor().len() >= 2048, "{len}");
        }
        // Whatever fits under the floor becomes indistinguishable by size.
        for len in [1, 700, 2040, 17_000, 230_000] {
            let mut r = Reply { response: Bytes(vec![1; len]), padding: Bytes::default() };
            r.padding = padding(r.to_cbor().len(), 1 << 18);
            assert_eq!(r.to_cbor().len(), 1 << 18, "{len}");
        }
    }

    #[test]
    fn budgets_are_per_source() {
        let l = RateLimiter::new(1.0);
        let (a, b): (SocketAddr, SocketAddr) =
            ("192.0.2.1:1".parse().unwrap(), "192.0.2.2:1".parse().unwrap());
        assert!(l.allow(a, 64.0));
        assert!(!l.allow("192.0.2.1:9".parse().unwrap(), 1.0), "changing ports does not help");
        assert!(l.allow(b, 1.0));
    }
}
