//! The ways in which existing software can ask: plain DNS and, encrypted,
//! DNS over TLS (RFC 7858), over HTTPS (RFC 8484) and over QUIC (RFC 9250).
//! They share one process, one memory and one cache; the operator opens those
//! that are wanted, each on the port that is wanted.

use crate::ports;
use crate::stub::Front;
use anyhow::{ensure, Context, Result};
use futures_util::future::BoxFuture;
use hickory_proto::op::{Message, ResponseCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{HeaderValue, ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock, Weak};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tracing::{info, warn};

/// Connections open at one door.
const CONNECTIONS: usize = 8192;
/// Questions in progress on one connection.
const PIPELINE: usize = 64;
const IDLE: Duration = Duration::from_secs(60);
const HANDSHAKE: Duration = Duration::from_secs(10);
/// How often to see if the certificate was renewed.
const RENEWAL: Duration = Duration::from_secs(60);
const PATH: &str = "/dns-query";
const MEDIA: &str = "application/dns-message";

/// Which doors are open, and where.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, clap::Args)]
#[serde(default)]
pub struct Doors {
    /// Plain DNS over UDP and TCP [port 5853]
    #[arg(long = "dns", visible_alias = "listen", value_name = "ADDRESS", value_parser = ports::dns)]
    #[arg(num_args = 0..=1, default_missing_value = "127.0.0.1")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plain: Option<SocketAddr>,
    /// DNS over TLS [port 853]
    #[arg(long, value_name = "ADDRESS", value_parser = ports::encrypted)]
    #[arg(num_args = 0..=1, default_missing_value = "0.0.0.0")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dot: Option<SocketAddr>,
    /// DNS over HTTPS, at `/dns-query` [port 443]
    #[arg(long, value_name = "ADDRESS", value_parser = ports::https)]
    #[arg(num_args = 0..=1, default_missing_value = "0.0.0.0")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh: Option<SocketAddr>,
    /// DNS over QUIC [port 853, UDP]
    #[arg(long, value_name = "ADDRESS", value_parser = ports::encrypted)]
    #[arg(num_args = 0..=1, default_missing_value = "0.0.0.0")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doq: Option<SocketAddr>,
    /// DNS over HTTP without TLS, for a proxy in front that adds it [port 7853]
    #[arg(long, value_name = "ADDRESS", value_parser = ports::proxied)]
    #[arg(num_args = 0..=1, default_missing_value = "127.0.0.1")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh_proxy: Option<SocketAddr>,
    /// Certificate chain for DoT, DoH and DoQ, in PEM; read again when it
    /// changes.
    #[arg(long, value_name = "FILE")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<PathBuf>,
    /// Its private key, in PEM.
    #[arg(long, value_name = "FILE")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<PathBuf>,
}

impl Doors {
    pub fn plain(listen: SocketAddr) -> Self {
        Doors { plain: Some(listen), ..Doors::default() }
    }
    /// Plain DNS for this host, unless something else was chosen.
    pub fn or_local(self) -> Self {
        match self.any() {
            true => self,
            false => Doors { plain: Some(([127, 0, 0, 1], ports::DNS).into()), ..self },
        }
    }
    pub fn any(&self) -> bool {
        [self.plain, self.dot, self.doh, self.doq, self.doh_proxy].iter().any(Option::is_some)
    }
    /// What can be known to be wrong before opening any.
    pub fn check(&self, public: bool) -> Result<()> {
        ensure!(self.any(), "nothing to serve: choose among --dns, --dot, --doh, --doq and --doh-proxy");
        // Between here and whoever asks, nothing protects these two.
        for a in [self.plain, self.doh_proxy].into_iter().flatten() {
            ensure!(
                public || a.ip().is_loopback(),
                "refusing to serve DNS without encryption beyond this host, on {a}, unless told to"
            );
        }
        if self.dot.or(self.doh).or(self.doq).is_some() {
            ensure!(self.cert.is_some() && self.key.is_some(), "DoT, DoH and DoQ need --cert and --key");
        }
        Ok(())
    }
}

// ---- Certificate ----------------------------------------------------------

#[derive(Debug)]
struct Certificate {
    files: [PathBuf; 2],
    current: RwLock<(Arc<CertifiedKey>, [Option<SystemTime>; 2])>,
}

impl Certificate {
    fn open(cert: PathBuf, key: PathBuf) -> Result<Arc<Self>> {
        let files = [cert, key];
        let current = RwLock::new((Self::read(&files)?, Self::age(&files)));
        Ok(Arc::new(Certificate { files, current }))
    }
    fn age(files: &[PathBuf; 2]) -> [Option<SystemTime>; 2] {
        files.each_ref().map(|f| std::fs::metadata(f).and_then(|m| m.modified()).ok())
    }
    fn read([cert, key]: &[PathBuf; 2]) -> Result<Arc<CertifiedKey>> {
        let chain = CertificateDer::pem_file_iter(cert).and_then(|i| i.collect::<Result<Vec<_>, _>>());
        let chain = chain.with_context(|| format!("reading {}", cert.display()))?;
        ensure!(!chain.is_empty(), "{} has no certificate", cert.display());
        let k = PrivateKeyDer::from_pem_file(key).with_context(|| format!("reading {}", key.display()))?;
        let pair = CertifiedKey::from_der(chain, k, &crate::net::provider());
        Ok(Arc::new(pair.context("the certificate and the key do not go together")?))
    }
    /// Reads the files again if they changed. Halfway through a renewal they
    /// may not match: then the old ones stay until the next look.
    fn refresh(&self) {
        let age = Self::age(&self.files);
        if self.current.read().unwrap().1 == age {
            return;
        }
        match Self::read(&self.files) {
            Ok(k) => {
                info!("certificate renewed");
                *self.current.write().unwrap() = (k, age);
            }
            Err(e) => warn!("keeping the previous certificate: {e:#}"),
        }
    }
    async fn watch(me: Weak<Self>) {
        loop {
            tokio::time::sleep(RENEWAL).await;
            let Some(c) = me.upgrade() else { return };
            let _ = tokio::task::spawn_blocking(move || c.refresh()).await;
        }
    }
    fn config(self: &Arc<Self>, alpn: &[&[u8]]) -> Result<rustls::ServerConfig> {
        let mut c = rustls::ServerConfig::builder_with_provider(Arc::new(crate::net::provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(self.clone());
        c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
        Ok(c)
    }
}

impl ResolvesServerCert for Certificate {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.current.read().unwrap().0.clone())
    }
}

// ---- Service --------------------------------------------------------------

impl Front {
    /// Serves at every open door, until one of them fails or this is dropped.
    /// All are bound before any question is answered.
    pub async fn open(self: Arc<Self>, doors: &Doors) -> Result<()> {
        doors.check(self.public())?;
        self.watch();
        let mut open: Vec<BoxFuture<'static, Result<()>>> = vec![];
        let mut watcher = None;
        if let (Some(c), Some(k)) = (&doors.cert, &doors.key) {
            let c = Certificate::open(c.clone(), k.clone())?;
            watcher = Some(c);
        }
        let tls = |alpn: &[&[u8]]| watcher.as_ref().context("no certificate")?.config(alpn);
        if let Some(a) = doors.dot {
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls(&[b"dot"])?));
            let front = self.clone();
            let each = move |s| {
                let (front, tls) = (front.clone(), tls.clone());
                async move {
                    if let Ok(Ok(s)) = tokio::time::timeout(HANDSHAKE, tls.accept(s)).await {
                        front.stream(s, true).await;
                    }
                }
            };
            open.push(Box::pin(listen("DNS over TLS", a, each).await?));
        }
        if let Some(a) = doors.doh {
            let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls(&[b"h2", b"http/1.1"])?));
            let front = self.clone();
            let each = move |s| {
                let (front, tls) = (front.clone(), tls.clone());
                async move {
                    if let Ok(Ok(s)) = tokio::time::timeout(HANDSHAKE, tls.accept(s)).await {
                        front.http(s).await;
                    }
                }
            };
            open.push(Box::pin(listen("DNS over HTTPS", a, each).await?));
        }
        if let Some(a) = doors.doh_proxy {
            let front = self.clone();
            let each = move |s| front.clone().http(s);
            open.push(Box::pin(listen("DNS over HTTP, for a proxy", a, each).await?));
        }
        if let Some(a) = doors.doq {
            open.push(Box::pin(self.clone().quic(a, tls(&[b"doq"])?)?));
        }
        if let Some(a) = doors.plain {
            open.push(Box::pin(self.clone().serve(a)));
        }
        if let Some(c) = &watcher {
            tokio::spawn(Certificate::watch(Arc::downgrade(c)));
        }
        futures_util::future::select_all(open).await.0
    }

    /// Questions and answers on one connection, each after its length (RFC
    /// 7766). Answers go out as they become ready.
    pub(crate) async fn stream<S>(self: Arc<Self>, s: S, private: bool)
    where
        S: AsyncRead + AsyncWrite + Send + 'static,
    {
        let (mut r, mut w) = tokio::io::split(s);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(PIPELINE);
        let write = async move {
            while let Some(a) = rx.recv().await {
                let Ok(len) = u16::try_from(a.len()) else { return };
                let all = [&len.to_be_bytes()[..], &a].concat();
                let send = async {
                    w.write_all(&all).await?;
                    w.flush().await
                };
                if !matches!(tokio::time::timeout(HANDSHAKE, send).await, Ok(Ok(()))) {
                    return;
                }
            }
            let _ = w.shutdown().await;
        };
        let slots = Arc::new(Semaphore::new(PIPELINE));
        let read = async move {
            loop {
                let one = async {
                    let mut p = vec![0u8; r.read_u16().await? as usize];
                    r.read_exact(&mut p).await?;
                    std::io::Result::Ok(p)
                };
                let Ok(Ok(p)) = tokio::time::timeout(IDLE, one).await else { return };
                let Ok(slot) = slots.clone().acquire_owned().await else { return };
                let (front, tx) = (self.clone(), tx.clone());
                tokio::spawn(async move {
                    let _slot = slot;
                    if let Some(a) = front.reply(&p, private).await {
                        let _ = tx.send(a).await;
                    }
                });
            }
        };
        // The writer ends after the last answer, or when nobody reads them.
        tokio::pin!(read, write);
        tokio::select! {
            _ = &mut read => {}
            _ = &mut write => return,
        }
        write.await;
    }

    async fn reply(self: &Arc<Self>, packet: &[u8], private: bool) -> Option<Vec<u8>> {
        let mut a = self.answer(packet, false).await?;
        if private {
            pad(&mut a);
        }
        Some(a)
    }

    // ---- HTTP -----------------------------------------------------------

    async fn http<S>(self: Arc<Self>, s: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let service = hyper::service::service_fn(move |q| {
            let front = self.clone();
            async move { Ok::<_, std::convert::Infallible>(front.request(q).await) }
        });
        let mut b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
        b.http1().timer(TokioTimer::new()).header_read_timeout(IDLE).max_buf_size(16 << 10);
        b.http2()
            .timer(TokioTimer::new())
            .max_concurrent_streams(PIPELINE as u32)
            .max_header_list_size(16 << 10)
            .keep_alive_interval(IDLE)
            .keep_alive_timeout(HANDSHAKE);
        let _ = b.serve_connection(TokioIo::new(s), service).await;
    }

    async fn request(self: Arc<Self>, q: Request<Incoming>) -> Response<Full<Bytes>> {
        let fail = |code: StatusCode| {
            let mut r = Response::new(Full::new(Bytes::from(format!("{code}\n"))));
            *r.status_mut() = code;
            r.headers_mut().insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            r
        };
        if q.uri().path() != PATH {
            return fail(StatusCode::NOT_FOUND);
        }
        let packet = match *q.method() {
            Method::GET => {
                let all = q.uri().query().unwrap_or_default().split('&');
                let dns = all.filter_map(|p| p.strip_prefix("dns=")).next();
                match dns.and_then(unbase64) {
                    Some(p) => p,
                    None => return fail(StatusCode::BAD_REQUEST),
                }
            }
            Method::POST => {
                if q.headers().get(CONTENT_TYPE).is_none_or(|t| t.as_bytes() != MEDIA.as_bytes()) {
                    return fail(StatusCode::UNSUPPORTED_MEDIA_TYPE);
                }
                let body = Limited::new(q.into_body(), u16::MAX.into()).collect();
                match tokio::time::timeout(HANDSHAKE, body).await {
                    Ok(Ok(b)) => b.to_bytes().to_vec(),
                    Ok(Err(_)) => return fail(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return fail(StatusCode::REQUEST_TIMEOUT),
                }
            }
            _ => {
                let mut r = fail(StatusCode::METHOD_NOT_ALLOWED);
                r.headers_mut().insert(ALLOW, HeaderValue::from_static("GET, POST"));
                return r;
            }
        };
        if packet.len() < 12 || packet[2] >> 7 == 1 {
            return fail(StatusCode::BAD_REQUEST);
        }
        let Some(a) = self.reply(&packet, true).await else {
            return fail(StatusCode::SERVICE_UNAVAILABLE);
        };
        let age = match lifetime(&a) {
            Some(t) => format!("max-age={t}"),
            None => "no-store".into(),
        };
        let mut r = Response::new(Full::new(Bytes::from(a)));
        let h = r.headers_mut();
        h.insert(CONTENT_TYPE, HeaderValue::from_static(MEDIA));
        h.insert(CACHE_CONTROL, HeaderValue::try_from(age).expect("ASCII"));
        r
    }

    // ---- QUIC -----------------------------------------------------------

    /// One stream per question.
    fn quic(
        self: Arc<Self>,
        addr: SocketAddr,
        tls: rustls::ServerConfig,
    ) -> Result<impl std::future::Future<Output = Result<()>> + Send + 'static> {
        let tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(tls));
        let mut t = quinn::TransportConfig::default();
        t.max_concurrent_bidi_streams((PIPELINE as u32).into());
        t.max_concurrent_uni_streams(0u32.into());
        t.max_idle_timeout(Some(IDLE.try_into()?));
        cfg.transport_config(Arc::new(t));
        let ep = quinn::Endpoint::server(cfg, addr).with_context(|| format!("binding {addr}, UDP"))?;
        info!(listen = %ep.local_addr()?, "DNS over QUIC");
        Ok(async move {
            let slots = Arc::new(Semaphore::new(CONNECTIONS));
            while let Some(inc) = ep.accept().await {
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    inc.refuse();
                    continue;
                };
                let front = self.clone();
                tokio::spawn(async move {
                    let _slot = slot;
                    let Ok(Ok(c)) = tokio::time::timeout(HANDSHAKE, async { inc.await }).await else {
                        return;
                    };
                    while let Ok((mut w, mut r)) = c.accept_bi().await {
                        let front = front.clone();
                        tokio::spawn(async move {
                            let q = tokio::time::timeout(HANDSHAKE, r.read_to_end(2 + 65535)).await;
                            let Ok(Ok(q)) = q else { return };
                            // Exactly one message, whose ID is zero.
                            let whole = |p: &[u8]| {
                                p.len() > 14
                                    && p[..2] == ((p.len() - 2) as u16).to_be_bytes()
                                    && p[2..4] == [0; 2]
                            };
                            if !whole(&q) {
                                let _ = w.reset(2u32.into());
                                return;
                            }
                            if let Some(a) = front.reply(&q[2..], true).await {
                                let _ = w.write_all(&(a.len() as u16).to_be_bytes()).await;
                                let _ = w.write_all(&a).await;
                                let _ = w.finish();
                            }
                        });
                    }
                });
            }
            anyhow::bail!("DNS over QUIC has ended")
        })
    }
}

/// Binds at once; what it returns accepts connections.
async fn listen<F, T>(
    what: &'static str,
    addr: SocketAddr,
    each: F,
) -> Result<impl std::future::Future<Output = Result<()>> + Send + 'static>
where
    F: Fn(TcpStream) -> T + Send + 'static,
    T: std::future::Future<Output = ()> + Send + 'static,
{
    let l = TcpListener::bind(addr).await.with_context(|| format!("binding {addr}, TCP"))?;
    info!(listen = %l.local_addr()?, "{what}");
    Ok(accept(l, CONNECTIONS, each))
}

pub(crate) async fn accept<F, T>(l: TcpListener, connections: usize, each: F) -> Result<()>
where
    F: Fn(TcpStream) -> T + Send + 'static,
    T: std::future::Future<Output = ()> + Send + 'static,
{
    let slots = Arc::new(Semaphore::new(connections));
    loop {
        let Ok((s, _)) = l.accept().await else {
            // Out of descriptors, most likely: let some connections end.
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
        let _ = s.set_nodelay(true);
        let work = each(s);
        tokio::spawn(async move {
            let _slot = slot;
            work.await;
        });
    }
}

/// Fills an answer with EDNS up to a multiple of 468 octets, so that its size
/// says little about it (RFC 7830 and 8467).
fn pad(a: &mut Vec<u8>) {
    const BLOCK: usize = 468;
    if !a.ends_with(&crate::stub::OPT) || a.len() + BLOCK > u16::MAX.into() {
        return;
    }
    let len = (BLOCK - (a.len() + 4) % BLOCK) % BLOCK;
    let options = a.len() - 2;
    a[options..].copy_from_slice(&(len as u16 + 4).to_be_bytes());
    a.extend([0, 12]);
    a.extend((len as u16).to_be_bytes());
    a.resize(a.len() + len, 0);
}

/// How long HTTP caches may keep an answer, in seconds.
fn lifetime(a: &[u8]) -> Option<u32> {
    let m = Message::from_vec(a).ok()?;
    if !matches!(m.response_code, ResponseCode::NoError | ResponseCode::NXDomain) {
        return None;
    }
    m.answers.iter().chain(&m.authorities).map(|r| r.ttl).min()
}

/// The alphabet of URLs, without padding.
fn unbase64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len() * 3 / 4), 0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 6 && acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_carry_queries() {
        // The example of RFC 8484, section 4.1.1.
        let q = unbase64("AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB").unwrap();
        assert_eq!(Message::from_vec(&q).unwrap().queries[0].name().to_string(), "www.example.com.");
        assert_eq!(unbase64("AA").unwrap(), [0]);
        for bad in ["A", "AB", "AA==", "+A", "A A"] {
            assert!(unbase64(bad).is_none(), "{bad}");
        }
    }
}
