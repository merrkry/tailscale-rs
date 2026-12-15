# Networking changes in this fork

This personal fork lets Plumbd embed a Tailscale node using its own IP stack
and network transports. The fork has no dependency on Plumbd. The standalone
Rust API still uses the host network and the built-in smoltcp stack.

## External IP stack

The `ts_runtime` crate makes smoltcp optional. With default features disabled,
an embedder can select `Netstack::External` and exchange IP packets through
`Overlay`. Tailscale still handles peer routes, packet filtering, WireGuard,
discovery and relaying. The embedder provides TCP and UDP sockets on top of
the overlay and chooses which traffic enters the interface.

The external stack starts independently of login. An observer receives login
requests, authorization changes, assigned addresses and DNS configuration.
A control reconnect can reuse the existing data plane. The embedder decides
when to update its own routes and how to combine tailnet DNS with other resolvers.

## Per-node transports

- The control dialer carries key retrieval, registration, login polling and
  map updates. Registration and map updates can share a connection.
- The relay dialer carries DERP and latency probes. Unrestricted hostname dials
  can use a proxy that resolves names remotely. Fixed addresses and disabled
  address families from the DERP map remain effective. STUN and family-specific
  DNS candidates use explicit lookups. HTTP requests retain the logical server
  name and port even if the transport does not report a peer address.
- WireGuard, discovery and STUN share the supplied UDP sockets. Embedders can
  disable host interface discovery when the sockets belong to another IP stack.

## Path recovery and shutdown

Direct paths expire when probes go unanswered, allowing DERP fallback and
later recovery. A node can probe known peer endpoints before it has any local
addresses to advertise. Linux interface discovery runs netlink dumps in sequence
on each socket. Node shutdown releases the transports even during control startup.

## Continuous integration

Pushes and pull requests to `plumbd` run the networking checks on a GitHub-hosted
Linux runner. The tests cover the built-in stack and the runtime with default
features disabled. They require no tailnet credentials. The upstream workflows
use organization-specific runners and are disabled in this fork.
