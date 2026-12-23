//! Wide-area conditions on one machine: every link is a proxy that delays,
//! drops (datagrams only) and counts what passes through it.

use std::collections::{hash_map::Entry, HashMap};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;
use tokio::time::Instant;

/// Conditions and counters shared by a group of links.
#[derive(Default)]
pub struct Path {
    /// Percentage applied to each link's delay: 0 while preparing, then 100.
    pub scale: AtomicU64,
    /// Datagrams lost in each direction, per million.
    pub loss: AtomicU32,
    /// Transport payload, both directions, without IP, UDP or TCP headers.
    pub bytes: AtomicU64,
}

impl Path {
    pub fn new(scale: u64) -> Arc<Self> {
        Arc::new(Path { scale: scale.into(), ..Path::default() })
    }
    fn due(&self, one_way: Duration) -> Instant {
        Instant::now() + one_way * self.scale.load(Relaxed) as u32 / 100
    }
    fn dropped(&self) -> bool {
        let p = self.loss.load(Relaxed);
        p > 0 && rand_core::RngCore::next_u32(&mut rand_core::OsRng) % 1_000_000 < p
    }
}

type Queue = mpsc::UnboundedSender<(Instant, Vec<u8>)>;

/// Sends what it is given to `to`, each item at its own time.
fn delayed(socket: Arc<UdpSocket>, to: SocketAddr) -> Queue {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some((at, b)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            let _ = socket.send_to(&b, to).await;
        }
    });
    tx
}

/// Datagram link to `target` with round-trip time `rtt`.
pub async fn udp(target: SocketAddr, rtt: Duration, path: Arc<Path>) -> std::io::Result<SocketAddr> {
    let front = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = front.local_addr()?;
    tokio::spawn(async move {
        let mut sessions: HashMap<SocketAddr, Queue> = HashMap::new();
        let mut buf = vec![0; 65536];
        loop {
            let Ok((n, from)) = front.recv_from(&mut buf).await else { continue };
            path.bytes.fetch_add(n as u64, Relaxed);
            if path.dropped() {
                continue;
            }
            if let Entry::Vacant(session) = sessions.entry(from) {
                let Ok(back) = UdpSocket::bind("127.0.0.1:0").await else { continue };
                let back = Arc::new(back);
                session.insert(delayed(back.clone(), target));
                let (reply, path) = (delayed(front.clone(), from), path.clone());
                tokio::spawn(async move {
                    let mut buf = vec![0; 65536];
                    while let Ok(Ok((n, _))) =
                        tokio::time::timeout(Duration::from_secs(60), back.recv_from(&mut buf)).await
                    {
                        path.bytes.fetch_add(n as u64, Relaxed);
                        if !path.dropped() {
                            let _ = reply.send((path.due(rtt / 2), buf[..n].to_vec()));
                        }
                    }
                });
            }
            let _ = sessions[&from].send((path.due(rtt / 2), buf[..n].to_vec()));
        }
    });
    Ok(addr)
}

/// Stream link. The connection itself costs one round trip, as TCP's would.
pub async fn tcp(target: SocketAddr, rtt: Duration, path: Arc<Path>) -> std::io::Result<SocketAddr> {
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let addr = front.local_addr()?;
    tokio::spawn(async move {
        while let Ok((client, _)) = front.accept().await {
            let path = path.clone();
            tokio::spawn(async move {
                tokio::time::sleep_until(path.due(rtt)).await;
                let Ok(server) = TcpStream::connect(target).await else { return };
                let _ = (client.set_nodelay(true), server.set_nodelay(true));
                let ((cr, cw), (sr, sw)) = (client.into_split(), server.into_split());
                tokio::join!(pump(cr, sw, rtt / 2, path.clone()), pump(sr, cw, rtt / 2, path));
            });
        }
    });
    Ok(addr)
}

async fn pump(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
    one_way: Duration,
    path: Arc<Path>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let read = async {
        let mut buf = vec![0; 65536];
        while let Ok(n @ 1..) = r.read(&mut buf).await {
            path.bytes.fetch_add(n as u64, Relaxed);
            let _ = tx.send((path.due(one_way), buf[..n].to_vec()));
        }
        drop(tx);
    };
    let write = async {
        while let Some((at, b)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            if w.write_all(&b).await.is_err() {
                return;
            }
        }
    };
    tokio::join!(read, write);
}
