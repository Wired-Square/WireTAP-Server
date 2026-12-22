//! The listening socket of a live bridge: it lets in only the networks
//! `[server] allowed_clients` names, and counts who is connected.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::AtomicUsize;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tracing::{info, warn};

use crate::cidr::Cidr;
use crate::status::Connected;

/// How long to wait after a failed `accept` before trying again, so a
/// process-wide file-descriptor exhaustion cannot become a spin.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Refused addresses remembered so each is logged once; a scan from more is
/// forgotten and logged again rather than held without bound.
const REFUSED_REMEMBERED: usize = 1024;

pub struct Listener {
    /// What the log calls a client.
    who: &'static str,
    socket: TcpListener,
    allowed: Vec<Cidr>,
    clients: Arc<AtomicUsize>,
    refused: HashSet<IpAddr>,
}

impl Listener {
    pub async fn bind(
        who: &'static str,
        host: &str,
        port: u16,
        allowed: Vec<Cidr>,
    ) -> io::Result<Self> {
        Ok(Self {
            who,
            socket: TcpListener::bind((host, port)).await?,
            allowed,
            clients: Arc::default(),
            refused: HashSet::new(),
        })
    }

    /// How many clients are connected, as it changes.
    pub fn clients(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.clients)
    }

    /// The address actually bound, which is how a test finds the port it was
    /// given after asking for 0.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The next allowed client, counted until its [`Connected`] is dropped.
    pub async fn accept(&mut self) -> (TcpStream, SocketAddr, Connected) {
        loop {
            let (stream, peer) = match self.socket.accept().await {
                Ok(accepted) => accepted,
                // A client that vanished between the SYN and the accept, or a
                // file-descriptor limit, must not take the capture down with
                // it — which is what the Python's unguarded accept did.
                Err(e) => {
                    warn!("accept failed: {e}");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    continue;
                }
            };
            if self.allowed.iter().any(|n| n.contains(peer.ip())) {
                info!("{} {peer} connected", self.who);
                return (stream, peer, Connected::new(&self.clients));
            }
            if self.refused.len() == REFUSED_REMEMBERED {
                self.refused.clear();
            }
            if self.refused.insert(peer.ip()) {
                warn!(
                    "{} {peer} refused: not in allowed_clients; \
                     further attempts from it are not logged",
                    self.who
                );
            }
        }
    }
}
