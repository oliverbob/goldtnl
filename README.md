# goldtnl

Gold tunnel — like http (caddy) and tunnel (frp) in one.

Our own 2-in-1 tunnel implementation in Rust: a Rust server (`gntl-server`)
and a Rust client (`gntl-tunnel`) that replace the frp/frpc pair for the
ginto.ai tunnel stack, without touching the subdomain-builder infrastructure.

- `server/` — the tunnel server (listen, yamux, control channel, vhost routing)
- `client/` — the tunnel client (login, proxies, work connections, admin UI)

Wire-format reference: `server/PROTOCOL.md`.

## One server, many ports

A single `gntl-server` process replaces a whole fleet of frps instances, and a
single tunnel session can carry any mix of:

- **HTTP vhosts** — `subdomain = "sophia"` routes by Host header (like caddy);
- **TCP ports** — `port = 7540` binds a dedicated server port and splices raw
  bytes to the client's `local` endpoint (like frp's remote_port). Use for
  ssh, databases, anything non-HTTP.

```toml
[[tunnels]]
subdomain = "sophia"          # https://sophia.<edge>/ -> local
local = "127.0.0.1:2020"

[[tunnels]]
port = 7540                   # server binds 7540 -> local, raw TCP
local = "127.0.0.1:22"
```

## Strong TLS

The server prints its certificate SHA-256 at startup. Put it in the client as
`tls.pin_sha256` and the handshake accepts *only* that exact certificate —
pinning beats CAs for a two-party system. TLS 1.2/1.3 only; control and work
payloads additionally encrypted with per-session IV'd AES-128-CFB (frp's
cipher shape) so the wire stays opaque even on a shared port.

## SSH?

Yes — as a TCP tunnel (`port =` a spare server port, `local =` the ssh
daemon's port). No special mode needed: ssh is just TCP. Keep sshd on the
box bound to loopback, reach it only through the tunnel, and prefer keys.

## Fast large pages

The vhost is a real reverse proxy, not a request-per-connection shim: HTTP
keep-alive connections are served on a single reused work stream (pooled),
responses are framed by Content-Length / chunked decoding, and large pages
stop paying a tunnel handshake per asset.

## License

Ginto Business License (GBL) v1.0 — see [LICENSE](LICENSE). Source-available;
free for non-qualifying entities (annual gross revenue ≤ $100,000.00 USD).
Qualifying companies require a commercial license from the Licensor.
