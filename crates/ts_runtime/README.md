# ts_runtime

The runtime manages control, peer discovery, routing, packet filtering and WireGuard
for one Tailscale node. Supply a `network::Network` with separate control and relay TCP dialers
and bound UDP sockets, or use `Network::system()` for host networking.

The default `smoltcp` feature provides the socket API used by `tailscale::Device`.
Embedders with their own IP stack can disable default features and select
`network::Netstack::External`. The runtime sends the IP transport once and
reports authorization, address and DNS changes to a `network::Observer`.
Unrestricted hostnames go to the dialer. Only STUN and family-specific relay
lookups need explicit resolution. Set `advertise_local` only for host sockets. The embedding stack
owns address configuration and routing on its side of the interface.
