//! TCP and DNS for connections made on behalf of one node.

use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use futures::future::BoxFuture;
use tokio::io::{AsyncRead, AsyncWrite};

/// A connected byte stream, possibly carried over a proxy.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// An established connection, ready for TLS or HTTP.
pub type Connection = Box<dyn Stream>;

/// TCP transport for control or relay connections.
pub trait Dialer: Send + Sync {
    /// Dial an unrestricted hostname. A proxy may not disclose the selected IP.
    fn dial_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<(Connection, Option<SocketAddr>)>>;
    /// Resolve a hostname for STUN or an address-family-constrained relay.
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
    /// Establish a connection to one address.
    fn dial(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>>;
}

/// Use the operating system network.
pub struct System;

impl Dialer for System {
    fn dial_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<(Connection, Option<SocketAddr>)>> {
        Box::pin(async move {
            let stream = tokio::net::TcpStream::connect((host, port)).await?;
            let peer = stream.peer_addr()?;
            Ok((Box::new(stream) as Connection, Some(peer)))
        })
    }

    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, 0))
                .await?
                .map(|a| a.ip())
                .collect())
        })
    }

    fn dial(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(
            async move { Ok(Box::new(tokio::net::TcpStream::connect(addr).await?) as Connection) },
        )
    }
}

/// Delegate DNS to the transport unless a specific address family is required.
pub async fn connect(
    dialer: &dyn Dialer,
    host: &str,
    port: u16,
    ipv4: Option<bool>,
) -> io::Result<(Connection, Option<SocketAddr>)> {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let ips = match host.parse() {
        Ok(ip) => vec![ip],
        Err(_) if ipv4.is_none() => return dialer.dial_host(host, port).await,
        Err(_) => dialer.resolve(host).await?,
    };
    let mut last = io::ErrorKind::AddrNotAvailable.into();
    for ip in ips {
        if ipv4.is_none_or(|v4| ip.is_ipv4() == v4) {
            let addr = SocketAddr::new(ip, port);
            match dialer.dial(addr).await {
                Ok(stream) => return Ok((stream, Some(addr))),
                Err(err) => last = err,
            }
        }
    }
    Err(last)
}
