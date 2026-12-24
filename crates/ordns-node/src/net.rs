//! QUIC / TLS 1.3 transport with pinned self-signed certificates.
//!
//! Transport identities are unrelated to zone keys and carry no authority:
//! all authority comes from signatures and proofs inside the messages.

use crate::msg::*;
use anyhow::{anyhow, Context, Result};
use ordns_core::cbor::Cbor;
use ordns_core::hash::sha256;
use ordns_core::Error;
use quinn::{ClientConfig, Connection, Endpoint, ServerConfig, TransportConfig, VarInt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

const ALPN: &[u8] = b"orns/1";
/// Requests a connection may have in flight, and connections per endpoint.
const MAX_STREAMS: u32 = 64;
const MAX_CONNECTIONS: usize = 1024;

/// Address and certificate fingerprint of a node.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Peer {
    pub addr: SocketAddr,
    /// SHA-256 of the DER certificate, hexadecimal.
    pub cert_sha256: String,
}

/// A node's transport identity.
#[derive(Clone, Serialize, Deserialize)]
pub struct Identity {
    pub cert: String,
    pub key: String,
}

impl Identity {
    pub fn generate() -> Result<Self> {
        let c = rcgen::generate_simple_self_signed(vec!["orns".into()])?;
        Ok(Identity { cert: hex::encode(c.cert.der()), key: hex::encode(c.key_pair.serialize_der()) })
    }
    pub fn fingerprint(&self) -> Result<String> {
        Ok(hex::encode(sha256(&hex::decode(&self.cert)?)))
    }
}

/// The lab profile uses the suite of the paper, which has no post-quantum key
/// exchange; hence the deprecation notice in recent rustls versions.
#[allow(deprecated)]
pub(crate) fn provider() -> CryptoProvider {
    ring::default_provider()
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(MAX_STREAMS));
    t.max_concurrent_uni_streams(VarInt::from_u32(0));
    t.max_idle_timeout(Some(Duration::from_secs(20).try_into().expect("fits")));
    t.keep_alive_interval(Some(Duration::from_secs(5)));
    // Its probes would cost a short connection more than everything else.
    t.mtu_discovery_config(None);
    Arc::new(t)
}

#[async_trait::async_trait]
pub trait Service: Send + Sync + 'static {
    async fn handle(&self, from: SocketAddr, req: Request) -> ordns_core::Result<Response>;
}

/// Binds `listen` and serves until the returned endpoint is closed.
pub fn serve(listen: SocketAddr, id: &Identity, service: Arc<dyn Service>) -> Result<Endpoint> {
    let cert = CertificateDer::from(hex::decode(&id.cert)?);
    let key = PrivatePkcs8KeyDer::from(hex::decode(&id.key)?);
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg =
        ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport());
    let ep = Endpoint::server(cfg, listen).with_context(|| format!("binding {listen}"))?;
    let accept = ep.clone();
    tokio::spawn(async move {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        // Nothing is ever sent: dropping `_open`, once the endpoint closes,
        // is the signal.
        let (_open, closing) = tokio::sync::watch::channel(());
        while let Some(inc) = accept.accept().await {
            let Ok(permit) = slots.clone().try_acquire_owned() else {
                inc.refuse();
                continue;
            };
            let (service, closing) = (service.clone(), closing.clone());
            tokio::spawn(async move {
                let _permit = permit;
                let Ok(conn) = inc.await else { return };
                while let Ok((send, recv)) = conn.accept_bi().await {
                    let work = serve_stream(conn.remote_address(), send, recv, service.clone());
                    let mut closing = closing.clone();
                    tokio::spawn(async move {
                        // Only our own shutdown cancels work in progress. It
                        // must, as streams keep the socket open, even those
                        // whose client has long left.
                        tokio::select! { _ = work => {}, _ = closing.changed() => {} }
                    });
                }
            });
        }
    });
    Ok(ep)
}

/// Closes an endpoint and frees its address.
///
/// Quinn keeps the socket until the last connection is gone, and one kind
/// lingers: if the first packet that the server sees of a connection already
/// closes it (its client gave up while we were starting), quinn-proto 0.11
/// does not set the timer that ends it, and only the idle timeout does. So
/// after a moment for farewells, whatever is left moves to another socket.
pub async fn shutdown(ep: Endpoint) {
    ep.close(0u32.into(), b"shutdown");
    if tokio::time::timeout(Duration::from_secs(1), ep.wait_idle()).await.is_ok() {
        return;
    }
    // Twice, because the endpoint goes on listening to the previous socket.
    for _ in 0..2 {
        let r = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).and_then(|s| ep.rebind(s));
        if let Err(e) = r {
            tracing::debug!("address not released early: {e}");
        }
    }
}

async fn serve_stream(
    from: SocketAddr,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    service: Arc<dyn Service>,
) {
    let read = async {
        let malformed = |s: &str| Error::Malformed(s.into());
        // Enough to tell the kind of request. Some are no longer than two octets.
        let mut buf = vec![];
        while buf.len() < 3 {
            let mut b = [0; 3];
            match recv.read(&mut b[buf.len()..]).await {
                Ok(Some(n)) => buf.extend_from_slice(&b[buf.len()..buf.len() + n]),
                Ok(None) => return Request::from_cbor(&buf),
                Err(_) => return Err(malformed("truncated request")),
            }
        }
        let rest = recv.read_to_end(request_limit(&buf)).await.map_err(|_| malformed("request too large"))?;
        buf.extend(rest);
        Request::from_cbor(&buf)
    };
    // Slow senders must not hold a stream forever.
    let req = match tokio::time::timeout(Duration::from_secs(20), read).await {
        Ok(r) => r,
        Err(_) => return,
    };
    let resp: Response = match req {
        Ok(r) => service.handle(from, r).await,
        Err(e) => Err(e),
    }
    .into();
    if send.write_all(&resp.to_cbor()).await.is_ok() {
        let _ = send.finish();
        let _ = send.stopped().await;
    }
}

/// Accepts exactly one certificate, identified by its fingerprint.
#[derive(Debug)]
struct Pinned {
    fingerprint: Vec<u8>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer,
        _: &[CertificateDer],
        _: &ServerName,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if sha256(cert).as_slice() == self.fingerprint {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("certificate does not match the pinned fingerprint".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// Outgoing calls. Connections are reused within one `Caller` only, so
/// clients keep separate instances for activities that must not be linked.
pub struct Caller {
    endpoint: Endpoint,
    conns: Mutex<HashMap<Peer, Connection>>,
}

impl Caller {
    pub fn new() -> Result<Self> {
        let endpoint = Endpoint::client((std::net::Ipv6Addr::UNSPECIFIED, 0).into())
            .or_else(|_| Endpoint::client((std::net::Ipv4Addr::UNSPECIFIED, 0).into()))?;
        Ok(Caller { endpoint, conns: Mutex::default() })
    }

    async fn connect(&self, p: &Peer) -> Result<Connection> {
        if let Some(c) = self.conns.lock().unwrap().get(p) {
            if c.close_reason().is_none() {
                return Ok(c.clone());
            }
        }
        let provider = Arc::new(provider());
        let pinned = Pinned { fingerprint: hex::decode(&p.cert_sha256)?, provider: provider.clone() };
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pinned))
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        // Session tickets would let a server link separate connections.
        tls.resumption = rustls::client::Resumption::disabled();
        let mut cfg = ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
        cfg.transport_config(transport());
        // The socket may be dual-stack, which needs mapped IPv4 addresses.
        let addr = match (self.endpoint.local_addr()?, p.addr) {
            (SocketAddr::V6(_), SocketAddr::V4(a)) => (a.ip().to_ipv6_mapped(), a.port()).into(),
            (_, a) => a,
        };
        // Far below the request timeout: a dead node must not hold up a
        // client that has others to ask.
        let handshake = self.endpoint.connect_with(cfg, addr, "orns")?;
        let c = tokio::time::timeout(Duration::from_secs(2), handshake).await.context("no answer")??;
        self.conns.lock().unwrap().insert(p.clone(), c.clone());
        Ok(c)
    }

    pub async fn call(&self, p: &Peer, req: &Request, timeout: Duration) -> ordns_core::Result<Response> {
        let bytes = req.to_cbor();
        let io = async {
            let (mut send, mut recv) = self.connect(p).await?.open_bi().await?;
            send.write_all(&bytes).await?;
            send.finish()?;
            Ok::<_, anyhow::Error>(recv.read_to_end(MAX_RESPONSE).await?)
        };
        let out = tokio::time::timeout(timeout, io)
            .await
            .unwrap_or_else(|_| Err(anyhow!("timed out")))
            .map_err(|e| Error::Unavailable(format!("{}: {e:#}", p.addr)))?;
        Response::from_cbor(&out)?.ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Stuck;
    #[async_trait::async_trait]
    impl Service for Stuck {
        async fn handle(&self, _: SocketAddr, _: Request) -> ordns_core::Result<Response> {
            std::future::pending().await
        }
    }

    /// Stopping a node must free its address even if a request is pending.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_releases_the_port() {
        let id = Identity::generate().unwrap();
        let ep = serve(([127, 0, 0, 1], 0).into(), &id, Arc::new(Stuck)).unwrap();
        let addr = ep.local_addr().unwrap();
        let peer = Peer { addr, cert_sha256: id.fingerprint().unwrap() };
        let caller = Caller::new().unwrap();
        // One client leaves before we do, the other stays connected.
        let gone = Caller::new().unwrap();
        for c in [&gone, &caller] {
            let call = c.call(&peer, &Request::Revocations {}, Duration::from_millis(500));
            assert!(call.await.is_err());
        }
        gone.endpoint.close(0u32.into(), b"");
        gone.endpoint.wait_idle().await;
        shutdown(ep).await;
        released(addr).await;
    }

    async fn released(addr: SocketAddr) {
        for _ in 0..20 {
            if std::net::UdpSocket::bind(addr).is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("address still in use");
    }

    /// The same if all that a client ever said to us is that it gave up.
    #[tokio::test(flavor = "multi_thread")]
    async fn closing_releases_the_port_after_an_aborted_handshake() {
        let id = Identity::generate().unwrap();
        let ep = serve(([127, 0, 0, 1], 0).into(), &id, Arc::new(Stuck)).unwrap();
        let addr = ep.local_addr().unwrap();
        // Between the two, losing the first packets.
        let path = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = Peer { addr: path.local_addr().unwrap(), cert_sha256: id.fingerprint().unwrap() };
        let caller = Caller::new().unwrap();
        let mut b = [0; 2048];
        tokio::select! {
            _ = caller.connect(&peer) => panic!("nobody answered"),
            r = path.recv_from(&mut b) => r.unwrap(),
        };
        caller.endpoint.close(0u32.into(), b"");
        let (n, _) = path.recv_from(&mut b).await.unwrap();
        path.send_to(&b[..n], addr).await.unwrap();
        while ep.stats().accepted_handshakes == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        shutdown(ep).await;
        released(addr).await;
    }
}
