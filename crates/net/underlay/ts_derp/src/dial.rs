//! Logic for connecting to a derp server.

use core::net::{IpAddr, SocketAddr};
use std::io;

use futures::{StreamExt, stream::FuturesUnordered};
use tokio::io::{AsyncRead, AsyncWrite};
use ts_http_util::dial::{self, Connection, Dialer};
use ts_tls_util::ServerName;

use crate::{IpUsage, ServerConnInfo, TlsValidationConfig};

/// Error that may occur while dialing a derp server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// IO error occurred.
    #[error("io error occurred")]
    Io,

    /// Bad parameter.
    #[error("invalid parameter")]
    InvalidParam,
}

impl From<io::Error> for Error {
    fn from(_: io::Error) -> Self {
        Error::Io
    }
}

/// Dial a TLS connection to the first server that can successfully establish a TCP
/// connection (they are tried serially in the order presented).
///
/// A returned error is specifically an error constructing the TLS connection.
///
/// Returns `Ok(None)` iff no server could be reached, either due to connectivity errors or
/// because they were not configured to be reachable (see the note in [`dial_region_tcp`]).
/// Currently, self-signed server certs are unsupported, so servers with that configuration
/// are filtered out of the server set.
pub async fn dial_region_tls<'c>(
    network: &dyn Dialer,
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Result<
    Option<(
        impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        &'c ServerConnInfo,
        Option<SocketAddr>,
    )>,
    Error,
> {
    let Some((conn, server, remote_addr)) = dial_region_tcp(network, servers).await else {
        return Ok(None);
    };

    let tls_conn = match &server.tls_validation_config {
        TlsValidationConfig::CommonName { common_name } => {
            ts_tls_util::connect(
                ServerName::try_from(common_name.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp common name");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        #[cfg(feature = "insecure-for-tests")]
        TlsValidationConfig::InsecureForTests => {
            tracing::warn!(%server.hostname, "using insecure TLS for tests");

            ts_tls_util::connect_insecure(
                ServerName::try_from(server.hostname.clone()).map_err(|e| {
                    tracing::error!(error = %e, "derp hostname");
                    Error::InvalidParam
                })?,
                conn,
            )
            .await?
        }
        TlsValidationConfig::SelfSigned { .. } => {
            // These should be filtered out in `dial_region_tcp`, so we want this to panic.
            unimplemented!("self-signed derp server certs are currently unsupported");
        }
    };

    Ok(Some((tls_conn, server, remote_addr)))
}

/// Attempt to establish a TCP connection to one of the listed servers.
///
/// Try servers in order. The dialer chooses the address family for unrestricted
/// hostnames. Otherwise, race the enabled candidates for each server.
///
/// Returns `None` if no server could be dialed, whether due to encountered errors or
/// because they were not configured to be reachable (both ipv4/ipv6 disabled or stun_only).
/// As a temporary measure, a self-signed TLS certificate configuration also causes server
/// disablement, as this is unsupported.
pub async fn dial_region_tcp<'c>(
    network: &dyn Dialer,
    servers: impl IntoIterator<Item = &'c ServerConnInfo>,
) -> Option<(Connection, &'c ServerConnInfo, Option<SocketAddr>)> {
    for server in servers {
        if server.stun_only {
            tracing::trace!(%server.hostname, "server is stun only, skip");
            continue;
        }

        // TODO(npry): self-signed certs
        if matches!(
            server.tls_validation_config,
            TlsValidationConfig::SelfSigned { .. }
        ) {
            tracing::warn!(
                %server.hostname,
                "self-signed derp server certs are currently unsupported, skipping server",
            );
            continue;
        }

        // InsecureForTests is allowed through -- TLS verification is skipped in dial_region_tls.

        match dial_server(network, server).await {
            Ok(Some((conn, remote_addr))) => {
                tracing::trace!(
                    ?remote_addr,
                    %server.hostname,
                    "derp tcp dial ok",
                );
                return Some((conn, server, remote_addr));
            }
            Ok(None) => {
                continue;
            }
            Err(e) => {
                tracing::error!(error = %e, %server.hostname, "failed tcp dialing server");
                continue;
            }
        }
    }

    None
}

/// Attempt a TCP connection to a single server.
///
/// Unrestricted names go directly to the dialer. Otherwise, race the allowed
/// IPv4 and IPv6 candidates.
///
/// Returns `None` iff the server has both IPv4 and IPv6 configured as [`IpUsage::Disable`].
pub async fn dial_server(
    network: &dyn Dialer,
    server: &ServerConnInfo,
) -> Result<Option<(Connection, Option<SocketAddr>)>, Error> {
    fn usage(ip: IpUsage<impl Into<IpAddr>>) -> IpUsage<IpAddr> {
        match ip {
            IpUsage::FixedAddr(addr) => IpUsage::FixedAddr(addr.into()),
            IpUsage::UseDns => IpUsage::UseDns,
            IpUsage::Disable => IpUsage::Disable,
        }
    }

    if matches!(
        (server.ipv4, server.ipv6),
        (IpUsage::UseDns, IpUsage::UseDns)
    ) {
        return Ok(Some(
            dial::connect(network, &server.hostname, server.https_port, None).await?,
        ));
    }
    let mut attempts = FuturesUnordered::new();
    for (usage, ipv4) in [(usage(server.ipv4), true), (usage(server.ipv6), false)] {
        if matches!(usage, IpUsage::Disable) {
            continue;
        }
        attempts.push(async move {
            let port = server.https_port;
            if let IpUsage::FixedAddr(ip) = usage {
                let addr = SocketAddr::new(ip, port);
                return network.dial(addr).await.map(|io| (io, Some(addr)));
            }
            dial::connect(network, &server.hostname, port, Some(ipv4)).await
        });
    }
    let mut last_error = None;
    while let Some(result) = attempts.next().await {
        match result {
            Ok(conn) => return Ok(Some(conn)),
            Err(e) => {
                tracing::debug!(error = %e, %server.hostname, "skipping unavailable DERP candidate");
                last_error = Some(e);
            }
        }
    }
    match last_error {
        Some(e) => Err(e.into()),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::future::BoxFuture;

    use super::*;

    #[derive(Default)]
    struct Network(AtomicUsize);

    impl Dialer for Network {
        fn dial_host<'a>(
            &'a self,
            host: &'a str,
            port: u16,
        ) -> BoxFuture<'a, io::Result<(Connection, Option<SocketAddr>)>> {
            assert_eq!((host, port), ("relay.invalid", 8443));
            Box::pin(async { Ok((Box::new(tokio::io::duplex(64).0) as Connection, None)) })
        }
        fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
            assert_eq!(host, "relay.invalid");
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Ok(vec![
                    IpAddr::from([0u16; 8]),
                    [192, 0, 2, 1].into(),
                    [192, 0, 2, 2].into(),
                ])
            })
        }
        fn dial(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
            assert!(addr.is_ipv4());
            Box::pin(async move {
                if addr.ip() == IpAddr::from([192, 0, 2, 1]) {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Ok(Box::new(tokio::io::duplex(64).0) as Connection)
            })
        }
    }

    #[tokio::test]
    async fn relay_respects_disabled_family_and_fixed_address() {
        let network = Network::default();
        let mut server =
            ServerConnInfo::default_from_url(&"https://relay.invalid:8443".parse().unwrap())
                .unwrap();
        let (_, _, addr) = dial_region_tcp(&network, [&server]).await.unwrap();
        assert_eq!(addr, None);
        server.ipv6 = IpUsage::Disable;
        let (_, _, addr) = dial_region_tcp(&network, [&server]).await.unwrap();
        assert_eq!(addr, Some(([192, 0, 2, 2], 8443).into()));
        server.ipv4 = IpUsage::FixedAddr([192, 0, 2, 3].into());
        let (_, _, addr) = dial_region_tcp(&network, [&server]).await.unwrap();
        assert_eq!(addr, Some(([192, 0, 2, 3], 8443).into()));
        assert_eq!(network.0.load(Ordering::Relaxed), 1);
        let url = server.https_url("/derp").unwrap();
        let request = ts_http_util::make_upgrade_req(&url, "DERP", []).unwrap();
        assert_eq!(request.headers()["host"], "relay.invalid:8443");
        assert_eq!(request.uri().path(), "/derp");
        server.ipv4 = IpUsage::Disable;
        assert!(dial_region_tcp(&network, [&server]).await.is_none());
    }
}
