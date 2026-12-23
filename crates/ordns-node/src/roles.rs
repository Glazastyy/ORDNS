//! Evaluator, relay and gateway services.

use crate::config::GatewayInfo;
use crate::msg::*;
use crate::net::{Caller, Peer, Service};
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{ClientRequest, KeyConfig, Server, SymmetricSuite};
use ordns_core::cbor::{Bytes, Cbor};
use ordns_core::tvoprf::KeyShare;
use ordns_core::types::SUITE_ID;
use ordns_core::{Error, Result};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Token bucket per source address. It never looks at the blinded point:
/// the evaluator has no way to rate-limit, or censor, by name.
struct RateLimiter {
    per_second: f64,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl RateLimiter {
    fn allow(&self, ip: IpAddr) -> bool {
        let (now, burst) = (Instant::now(), self.per_second * 2.0);
        let mut b = self.buckets.lock().unwrap();
        if b.len() > 100_000 {
            b.retain(|_, (_, t)| now.duration_since(*t) < Duration::from_secs(2));
        }
        let (tokens, last) = b.entry(ip).or_insert((burst, now));
        *tokens = (*tokens + now.duration_since(*last).as_secs_f64() * self.per_second).min(burst);
        *last = now;
        let ok = *tokens >= 1.0;
        if ok {
            *tokens -= 1.0;
        }
        ok
    }
}

pub struct Evaluator {
    shares: Vec<KeyShare>,
    limiter: RateLimiter,
}

impl Evaluator {
    pub fn new(shares: Vec<KeyShare>, per_second: u32) -> Self {
        let limiter = RateLimiter { per_second: per_second.into(), buckets: Mutex::default() };
        Evaluator { shares, limiter }
    }
}

#[async_trait::async_trait]
impl Service for Evaluator {
    async fn handle(&self, from: SocketAddr, req: Request) -> Result<Response> {
        let Request::Eval { suite_id, generation, point, token } = req else {
            return Err(Error::Unavailable("not served by this role".into()));
        };
        if suite_id != SUITE_ID {
            return Err(Error::UnsupportedSuite);
        }
        if token.is_some() {
            // Refuse rather than silently ignore something of value.
            return Err(Error::Malformed("evaluation tokens are not supported".into()));
        }
        if !self.limiter.allow(from.ip()) {
            return Err(Error::Unavailable("evaluation budget exceeded".into()));
        }
        let share = self.shares.iter().find(|s| s.generation == generation);
        let share = share.ok_or(Error::Unavailable("unknown key generation".into()))?;
        Ok(Response::Evaluated { partial: share.evaluate(&point)? })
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

const PAD: usize = 2048;

/// Sees requests, but only the relay's address.
pub struct Gateway {
    server: Server,
    targets: Vec<Peer>,
    caller: Caller,
}

impl Gateway {
    pub fn new(seed: &[u8; 32], targets: Vec<Peer>, caller: Caller) -> Result<Self> {
        Ok(Gateway { server: Server::new(key_config(seed)?).map_err(hpke)?, targets, caller })
    }

    async fn forward(&self, plain: &[u8]) -> Result<Response> {
        let inner = Inner::from_cbor(plain)?;
        let target = usize::try_from(inner.target).ok().and_then(|i| self.targets.get(i));
        let target = target.ok_or(Error::Malformed("unknown target".into()))?;
        match &inner.request {
            Request::Relay { .. }
            | Request::Gateway { .. }
            | Request::Consensus { .. }
            | Request::Gossip { .. } => Err(Error::Malformed("request may not be relayed".into())),
            r => self.caller.call(target, r, Duration::from_secs(75)).await,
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
        let resp: Response = self.forward(&plain).await.into();
        Ok(Response::Encapsulated { encapsulated: Bytes(seal.encapsulate(&resp.to_cbor()).map_err(hpke)?) })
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
    let len = inner.to_cbor().len() + 8;
    inner.padding.0 = vec![0; len.next_multiple_of(PAD) - len];
    let config = hex::decode(&gateway.key_config).map_err(|_| Error::Malformed("gateway key".into()))?;
    let (enc, open) = ClientRequest::from_encoded_config(&config)
        .and_then(|c| c.encapsulate(&inner.to_cbor()))
        .map_err(hpke)?;
    match caller.call(relay, &Request::Relay { encapsulated: Bytes(enc) }, timeout).await? {
        Response::Encapsulated { encapsulated } => {
            Response::from_cbor(&open.decapsulate(&encapsulated.0).map_err(hpke)?)?.ok()
        }
        _ => unexpected(),
    }
}
