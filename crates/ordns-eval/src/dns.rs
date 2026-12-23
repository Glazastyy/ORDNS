//! The baseline: a hierarchy of two signed zones (ECDSA P-256), served over
//! UDP and HTTPS, and validating hickory resolvers.

use anyhow::{Context, Result};
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use hickory_resolver::name_server::TokioConnectionProvider;
use hickory_resolver::proto::dnssec::crypto::EcdsaSigningKey;
use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, DNSKEY, DS};
use hickory_resolver::proto::dnssec::{
    Algorithm, DigestType, PublicKeyBuf, SigSigner, SigningKey, TrustAnchors, Verifier,
};
use hickory_resolver::proto::rr::rdata::{A, NS, SOA};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::proto::xfer::Protocol;
use hickory_resolver::TokioResolver;
use hickory_server::authority::{Catalog, ZoneType};
use hickory_server::dnssec::NxProofKind;
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use hickory_server::store::in_memory::InMemoryAuthority;
use hickory_server::ServerFuture;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

pub struct Baseline {
    pub udp: SocketAddr,
    pub https: SocketAddr,
    anchor: PublicKeyBuf,
    cert: rustls::pki_types::CertificateDer<'static>,
    _server: ServerFuture<Split>,
}

fn key() -> Result<Box<dyn SigningKey>> {
    let alg = Algorithm::ECDSAP256SHA256;
    Ok(Box::new(EcdsaSigningKey::from_pkcs8(&EcdsaSigningKey::generate_pkcs8(alg)?, alg)?))
}

/// Creates a zone with its apex records and signing key.
fn zone(origin: &Name, k: Box<dyn SigningKey>) -> Result<InMemoryAuthority> {
    let nsec3 = NxProofKind::Nsec3 {
        algorithm: Default::default(),
        salt: Arc::from([]),
        iterations: 0,
        opt_out: false,
    };
    let mut z = InMemoryAuthority::empty(origin.clone(), ZoneType::Primary, false, Some(nsec3));
    let ns = Name::from_ascii("ns")?.append_domain(origin)?;
    let soa = SOA::new(ns.clone(), ns.clone(), 1, 3600, 600, 86400, 300);
    z.upsert_mut(Record::from_rdata(origin.clone(), 3600, RData::SOA(soa)), 0);
    z.upsert_mut(Record::from_rdata(origin.clone(), 3600, RData::NS(NS(ns.clone()))), 0);
    z.upsert_mut(Record::from_rdata(ns, 3600, RData::A(A::new(127, 0, 0, 1))), 0);
    z.add_zone_signing_key_mut(SigSigner::dnssec(
        DNSKEY::from_key(&k.to_public_key()?),
        k,
        origin.clone(),
        Duration::from_secs(7 * 86400),
    ))?;
    Ok(z)
}

/// DS records live in the parent, which one catalog holding both zones would
/// not consult.
struct Split {
    parent: Catalog,
    children: Catalog,
}
#[async_trait::async_trait]
impl RequestHandler for Split {
    async fn handle_request<R: ResponseHandler>(&self, q: &Request, h: R) -> ResponseInfo {
        let info = q.request_info().map(|i| (i.query.query_type(), i.query.name().num_labels()));
        match info {
            Ok((RecordType::DS, _)) | Ok((_, 0..=1)) => self.parent.handle_request(q, h).await,
            _ => self.children.handle_request(q, h).await,
        }
    }
}

#[derive(Debug)]
struct Fixed(Arc<rustls::sign::CertifiedKey>);
impl rustls::server::ResolvesServerCert for Fixed {
    fn resolve(&self, _: rustls::server::ClientHello) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }
}

impl Baseline {
    pub async fn start(apexes: &[String], names: &[String]) -> Result<Self> {
        let tld = Name::from_ascii("example.")?;
        let tk = key()?;
        let anchor = tk.to_public_key()?;
        let mut parent = zone(&tld, tk)?;
        let mut children = Catalog::new();
        for apex in apexes {
            let origin = Name::from_ascii(format!("{apex}."))?;
            let k = key()?;
            let dnskey = DNSKEY::from_key(&k.to_public_key()?);
            let digest = dnskey.to_digest(&origin, DigestType::SHA256)?;
            let ds = DS::new(
                dnskey.calculate_key_tag()?,
                dnskey.algorithm(),
                DigestType::SHA256,
                digest.as_ref().into(),
            );
            let ns = Name::from_ascii("ns")?.append_domain(&origin)?;
            parent.upsert_mut(Record::from_rdata(origin.clone(), 3600, RData::NS(NS(ns.clone()))), 0);
            parent.upsert_mut(Record::from_rdata(ns, 3600, RData::A(A::new(127, 0, 0, 1))), 0);
            parent
                .upsert_mut(Record::from_rdata(origin.clone(), 3600, RData::DNSSEC(DNSSECRData::DS(ds))), 0);
            let mut z = zone(&origin, k)?;
            for n in names.iter().filter(|n| n.ends_with(&format!(".{apex}"))) {
                let r = Record::from_rdata(
                    Name::from_ascii(format!("{n}."))?,
                    3600,
                    RData::A(A::new(192, 0, 2, 1)),
                );
                z.upsert_mut(r, 0);
            }
            z.secure_zone_mut()?;
            children.upsert(origin.into(), vec![Arc::new(z)]);
        }
        parent.secure_zone_mut()?;
        let mut top = Catalog::new();
        top.upsert(tld.into(), vec![Arc::new(parent)]);

        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(["dns.test".to_string()])?;
        let cert = cert.der().clone();
        let signer = rustls::crypto::ring::sign::any_supported_type(
            &rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into()),
        )?;
        let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert.clone()], signer));
        let mut server = ServerFuture::new(Split { parent: top, children });
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let (udp_addr, https) = (udp.local_addr()?, tcp.local_addr()?);
        server.register_socket(udp);
        // Truncated answers are retried over TCP, at the same port.
        server.register_listener(tokio::net::TcpListener::bind(udp_addr).await?, Duration::from_secs(5));
        server.register_https_listener(
            tcp,
            Duration::from_secs(5),
            Arc::new(Fixed(certified)),
            None,
            "/dns-query".into(),
        )?;
        Ok(Baseline { udp: udp_addr, https, anchor, cert, _server: server })
    }

    /// A validating stub resolver with an empty cache.
    pub fn resolver(&self, at: SocketAddr, https: bool) -> Result<TokioResolver> {
        let mut config = ResolverConfig::new();
        let mut ns = NameServerConfig::new(at, if https { Protocol::Https } else { Protocol::Udp });
        if https {
            ns.tls_dns_name = Some("dns.test".into());
        }
        config.add_name_server(ns);
        let mut opts = ResolverOpts::default();
        (opts.validate, opts.ndots, opts.cache_size) = (true, 0, 4096);
        if https {
            let mut roots = rustls::RootCertStore::empty();
            roots.add(self.cert.clone())?;
            // Same primitives as ORDNS, for a like-for-like comparison.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            opts.tls_config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth();
        }
        let mut anchors = TrustAnchors::empty();
        anchors.insert(&self.anchor);
        let mut b = TokioResolver::builder_with_config(config, TokioConnectionProvider::default())
            .with_trust_anchor(Arc::new(anchors));
        *b.options_mut() = opts;
        Ok(b.build())
    }
}

/// Resolves `name`, insisting on a validated answer.
pub async fn lookup(r: &TokioResolver, name: &str) -> Result<()> {
    let l = r.lookup_ip(format!("{name}.")).await?;
    let secure = l.as_lookup().dnssec_record_iter().next().context("empty answer")?;
    anyhow::ensure!(secure.proof().is_secure(), "not validated: {:?}", secure.proof());
    Ok(())
}
