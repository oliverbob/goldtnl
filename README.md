# goldtnl

Gold tunnel — like http (caddy) and tunnel (frp) in one.

Our own 2-in-1 tunnel implementation in Rust: a Rust server (`gntl-server`)
and a Rust client (`gntl-tunnel`) that replace the frp/frpc pair for the
ginto.ai tunnel stack, without touching the subdomain-builder infrastructure.

- `server/` — the tunnel server (listen, yamux, control channel, vhost routing)
- `client/` — the tunnel client (login, proxies, work connections, admin UI)

Wire-format reference: `server/PROTOCOL.md`.
