//! Owned DNS settings from the map stream.
use std::{collections::BTreeMap, net::IpAddr};

use ts_control_serde::{DnsConfig, DnsRecord, DnsResolver, DnsResolverAddr};

/// A resolver address, including any scheme and bootstrap information.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolver {
    /// IP endpoint or URL.
    pub addr: String,
    /// IPs to use before DNS is available.
    pub bootstrap: Vec<IpAddr>,
    /// Whether this resolver applies with an exit node.
    pub use_with_exit_node: bool,
}

/// DNS configuration. Empty route lists select the local resolver.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Config {
    /// Default resolvers.
    pub resolvers: Vec<Resolver>,
    /// Suffix-specific resolvers.
    pub routes: BTreeMap<String, Vec<Resolver>>,
    /// Fallback resolvers.
    pub fallback: Vec<Resolver>,
    /// Search suffixes.
    pub search_domains: Vec<String>,
    /// Resolve tailnet names locally.
    pub magic_dns: bool,
    /// Certificate domains.
    pub cert_domains: Vec<String>,
    /// Additional (name, type, value) records.
    pub records: Vec<(String, String, String)>,
    /// Names filtered on exit nodes.
    pub exit_node_filtered_set: Vec<String>,
}

fn resolvers(list: Vec<Option<DnsResolver>>) -> Vec<Resolver> {
    list.into_iter()
        .flatten()
        .map(|r| Resolver {
            addr: match r.addr {
                DnsResolverAddr::Plaintext(a) => a.to_string(),
                DnsResolverAddr::Https(s)
                | DnsResolverAddr::HttpWireguard(s)
                | DnsResolverAddr::Tls(s) => s,
            },
            bootstrap: r.bootstrap_resolution,
            use_with_exit_node: r.use_with_exit_node,
        })
        .collect()
}

impl From<DnsConfig<'_>> for Config {
    fn from(c: DnsConfig<'_>) -> Self {
        Self {
            resolvers: resolvers(c.resolvers),
            routes: c
                .routes
                .into_iter()
                .map(|(suffix, list)| (suffix.to_owned(), resolvers(list.unwrap_or_default())))
                .collect(),
            fallback: resolvers(c.fallback_resolvers),
            search_domains: c.search_domains.into_iter().map(str::to_owned).collect(),
            magic_dns: c.magic_dns,
            cert_domains: c.cert_domains.into_iter().map(str::to_owned).collect(),
            records: c
                .extra_records
                .into_iter()
                .map(|r| match r {
                    DnsRecord::A { name, value } => {
                        (name.to_owned(), "A".to_owned(), value.to_string())
                    }
                    DnsRecord::AAAA { name, value } => {
                        (name.to_owned(), "AAAA".to_owned(), value.to_string())
                    }
                    DnsRecord::Other { name, ty, value } => {
                        (name.to_owned(), ty.to_owned(), value.to_owned())
                    }
                })
                .collect(),
            exit_node_filtered_set: c
                .exit_node_filtered_set
                .into_iter()
                .map(str::to_owned)
                .collect(),
        }
    }
}
