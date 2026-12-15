//! Per-node network resources.

use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    task::{Context, Poll},
};

use tokio::{io::ReadBuf, net::UdpSocket, sync::oneshot};
use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
pub use ts_http_util::dial::{Connection, Dialer, System};
use ts_transport::OverlayTransportId;

/// Local addresses assigned by control.
pub type Addresses = (Ipv4Addr, Ipv6Addr);

pub use ts_control::dns;

/// Changes relevant to an external IP stack. Transport reconnects do not revoke a lease.
pub trait Observer: Send + Sync {
    /// The node needs interactive authorization.
    fn login(&self, url: &str);
    /// Authorization failed or was revoked.
    fn unauthorized(&self);
    /// Registration succeeded, possibly before any IPs are assigned.
    fn authorized(&self);
    /// A change to this node's configuration. Absent fields are unchanged.
    fn configure(&self, addresses: Option<Addresses>, dns: Option<&dns::Config>);
}

/// Destination of the runtime's IP packets.
pub enum Netstack {
    /// Provide sockets through the built-in userspace stack.
    #[cfg(feature = "smoltcp")]
    Smoltcp,
    /// Hand off the IP transport and publish changes to the node's addresses.
    External {
        /// Receives the transport once the data plane starts.
        transport: oneshot::Sender<Overlay>,
        /// Receives assignments from the control stream.
        observer: Arc<dyn Observer>,
    },
}

/// A bidirectional IP interface. The runtime owns routing, filtering and encryption.
pub struct Overlay {
    id: OverlayTransportId,
    outbound: Tx<FromOverlay>,
    inbound: Rx<ToOverlay>,
}

impl From<(OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>)> for Overlay {
    fn from((id, outbound, inbound): (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>)) -> Self {
        Self {
            id,
            outbound,
            inbound,
        }
    }
}

impl Overlay {
    /// Enqueue an outbound IP packet. Returns an error when the data plane has stopped.
    pub fn send(&self, packet: bytes::Bytes) -> io::Result<()> {
        self.outbound
            .send((self.id, vec![bytes::BytesMut::from(packet).into()]))
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }

    /// Receive a batch of inbound packets until the data plane stops.
    pub async fn recv(&mut self) -> Option<ToOverlay> {
        self.inbound.recv().await
    }
}

/// An addressed UDP transport shared by direct traffic, discovery and STUN.
pub trait Datagram: Send + Sync {
    /// Address and port assigned at bind time.
    fn local_addr(&self) -> io::Result<SocketAddr>;
    /// Receive one datagram and its source.
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>>;
    /// Send one datagram.
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>>;
}

impl Datagram for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.local_addr()
    }
    fn poll_recv_from(
        &self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.poll_recv_from(cx, buf)
    }
    fn poll_send_to(
        &self,
        cx: &mut Context<'_>,
        buf: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        self.poll_send_to(cx, buf, peer)
    }
}

impl dyn Datagram {
    pub(crate) async fn send_to(&self, buf: &[u8], peer: SocketAddr) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_send_to(cx, buf, peer)).await
    }
}

/// Underlay resources for a single node.
#[derive(Clone)]
pub struct Network {
    /// TCP for registration, map updates and key retrieval.
    pub control: Arc<dyn Dialer>,
    /// TCP for relays and probes, DNS for family-specific relay addresses and STUN.
    pub relay: Arc<dyn Dialer>,
    /// Advertise local interface addresses for sockets on the host network.
    pub advertise_local: bool,
    /// Bound IPv4 socket.
    pub ipv4: Arc<dyn Datagram>,
    /// Bound IPv6 socket, if available.
    pub ipv6: Option<Arc<dyn Datagram>>,
}

impl Network {
    /// Use the host network for all traffic.
    pub async fn system() -> io::Result<Self> {
        Ok(Self {
            control: Arc::new(System),
            relay: Arc::new(System),
            advertise_local: true,
            ipv4: Arc::new(UdpSocket::bind("0.0.0.0:0").await?),
            ipv6: UdpSocket::bind("[::]:0")
                .await
                .ok()
                .map(|s| Arc::new(s) as Arc<dyn Datagram>),
        })
    }
}
