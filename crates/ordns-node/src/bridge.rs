//! Adoption by existing DNS infrastructure, without replacing any of it.
//!
//! A [`Bridge`] speaks conventional DNS on one side and keeps a verified
//! replica on the other. Existing resolvers forward the migrated scopes to
//! it, with configuration they already understand ([`snippet`]).

use crate::client::{Client, Options};
use crate::config::Directory;
use crate::node::Node;
use crate::stub::{Front, FrontOptions};
use anyhow::{Context, Result};
use ordns_core::name::Name;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tracing::info;

pub struct Bridge {
    pub node: Arc<Node>,
    pub front: Arc<Front>,
    sync: tokio::task::JoinHandle<()>,
}

impl Bridge {
    /// Opens the replica and keeps it up to date over outgoing connections
    /// only: it needs no address of its own in the network.
    pub fn open(dir: Directory, db: &Path, opts: Options, front: FrontOptions) -> Result<Self> {
        let node = Node::open(db, &dir, None, opts.insecure_lab_proofs, 0)?;
        let sync = tokio::spawn(node.clone().sync_loop(dir.readers()));
        let front = Arc::new(Front::with_replica(Client::new(dir, opts)?, node.clone(), front));
        Ok(Bridge { node, front, sync })
    }

    /// Resolves once the replica has caught up with the network.
    pub async fn ready(&self) -> Result<()> {
        let wait = async {
            while self.node.fresh().is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(600), wait).await.context("cannot reach the network")
    }

    /// Serves until dropped. Until the replica is fresh, and whenever it no
    /// longer is, the answer is SERVFAIL.
    pub async fn serve(&self, listen: SocketAddr) -> Result<()> {
        let wait = async {
            self.ready().await?;
            info!(height = self.node.state().height(), "replica is up to date");
            std::future::pending().await
        };
        tokio::select! {
            r = self.front.clone().serve(listen) => r,
            r = wait => r,
        }
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.sync.abort();
    }
}

/// Existing servers that can hand scopes over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Server {
    Unbound,
    Bind,
    Powerdns,
    Knot,
    Dnsmasq,
    Coredns,
    Resolved,
}

/// Configuration for `server` to ask `bridge` about `scopes`, and nobody
/// else. DNSSEC validation is lifted for those scopes only: their answers
/// were verified by the bridge, against the replicated state.
pub fn snippet(server: Server, bridge: SocketAddr, scopes: &[Name]) -> String {
    let (ip, port) = (bridge.ip(), bridge.port());
    let each = |f: &dyn Fn(&Name) -> String| scopes.iter().map(f).collect::<String>();
    let quoted = |sep: &str| scopes.iter().map(|s| format!("'{s}.'")).collect::<Vec<_>>().join(sep);
    match server {
        Server::Unbound => {
            // Unbound neither caches what is not worth it (the bridge is
            // faster than a second opinion) nor falls back to the root.
            let open =
                each(&|s| format!("    domain-insecure: \"{s}.\"\n    local-zone: \"{s}.\" nodefault\n"));
            let local = if bridge.ip().is_loopback() { "    do-not-query-localhost: no\n" } else { "" };
            let zones = each(&|s| {
                format!(
                    "forward-zone:\n    name: \"{s}.\"\n    forward-addr: {ip}@{port}\n    \
                     forward-first: no\n    forward-no-cache: yes\n"
                )
            });
            format!("server:\n{local}{open}{zones}")
        }
        Server::Bind => {
            let zones = each(&|s| {
                format!(
                    "zone \"{s}\" {{\n    type forward;\n    forward only;\n    \
                     forwarders {{ {ip} port {port}; }};\n}};\n"
                )
            });
            let list = each(&|s| format!(" \"{s}\";"));
            format!("// inside options {{ }}:\n//     validate-except {{{list} }};\n{zones}")
        }
        Server::Powerdns => {
            let to = addr(bridge, ':');
            let zones = each(&|s| format!("forward-zones+={s}={to}\n"));
            let nta = each(&|s| format!("# addNTA(\"{s}\", \"verified by ORDNS\")\n"));
            format!("{zones}# in the file named by lua-config-file, without the comment marks:\n{nta}")
        }
        Server::Knot => {
            let target = addr(bridge, '@');
            format!(
                "local ordns = policy.todnames({{{}}})\n\
                 policy.add(policy.suffix(policy.FLAGS({{'NO_CACHE', 'NO_EDNS'}}), ordns))\n\
                 policy.add(policy.suffix(policy.STUB('{target}'), ordns))\n",
                quoted(", ")
            )
        }
        Server::Dnsmasq => each(&|s| format!("server=/{s}/{ip}#{port}\n")),
        Server::Coredns => {
            let to = addr(bridge, ':');
            let zones = each(&|s| format!("{s}:53 {{\n    forward . {to}\n}}\n"));
            format!(
                "# With the plugin of plugins/coredns, `ordns {to}` in the block `.:53` is enough.\n{zones}"
            )
        }
        Server::Resolved => {
            let list = each(&|s| format!(" ~{s}"));
            format!("[Resolve]\nDNS={}\nDomains={}\n", addr(bridge, ':'), list.trim_start())
        }
    }
}

fn addr(a: SocketAddr, sep: char) -> String {
    match a {
        SocketAddr::V6(a) if sep == ':' => format!("[{}]:{}", a.ip(), a.port()),
        a => format!("{}{sep}{}", a.ip(), a.port()),
    }
}
