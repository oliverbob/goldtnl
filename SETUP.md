# goldtnl setup

Two binaries, one protocol. The **server** (`gntl-server`) terminates client
tunnels and serves public subdomains; the **client** (`gntl-tunnel`) runs next
to the services you want to expose and dials out to the server.

```
browser ──https──> Caddy ──named block──> gntl-server (vhost :7002)
                                          │  control :7001 (TLS+token)
                                          ▼
                                   gntl-tunnel (your machine) ──> local service
```

## 1. Build

```sh
git clone <this repo> && cd goldtnl
cargo build --release          # produces target/release/gntl-server and gntl-tunnel
```

## 2. Server (the box)

Config `/etc/gntl/frps.toml`:

```toml
bind_addr = "0.0.0.0"     # or 127.0.0.1 if Caddy is on the same host
bind_port = 7001          # control channel (TLS + token)
vhost_port = 7002         # plain HTTP vhost; put Caddy in front of it
token = "<long random>"   # clients must present it; rotate freely
```

Service (`deploy/gntl-server.service`):

```sh
install -m 755 target/release/gntl-server /opt/gntl-server
cp deploy/gntl-server.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now gntl-server
```

The server prints its TLS certificate fingerprint at startup
(`tls cert sha256 ...`); clients that verify certs pin this value.

## 3. Client (the machine with your services)

Config `~/.config/gntl-tunnel.toml`:

```toml
server = "your-box:7001"
token = "<same token>"

# optional dashboard security:
[security]
# totp_secret = "<base32>"      # 2FA code required at the dashboard
# username = "bob"              # enables password stage before TOTP
# password_sha256 = "<hex>"     # sha256 of the password

[admin]
enabled = true
listen = "127.0.0.1:4041"       # dashboard + web console (loopback only)

[[tunnels]]
subdomain = "sophia"            # served as https://sophia.<your-domain>
local = "127.0.0.1:2020"

[[tunnels]]
subdomain = "img"
local = "127.0.0.1:7860"
```

Service (`deploy/gntl-tunnel.service`, user unit):

```sh
systemctl --user daemon-reload
systemctl --user enable --now gntl-tunnel
loginctl enable-linger $USER    # run without an active login session
```

## 4. Public routing (Caddy)

One named block per subdomain, pointing at the server's vhost port. Named
blocks win over any wildcard, so existing frp tunnels keep working untouched:

```caddy
sophia.example.com {
    tls { on_demand }
    reverse_proxy 127.0.0.1:7002
}
```

`on_demand` issues certs through whatever your TLS ask-endpoint approves;
reuse your existing one (e.g. the ginto.ai tunnel verifier).

## 5. Verify

```sh
# on the box
ss -tln | grep -E '7001|7002'
# on the client machine
systemctl --user status gntl-tunnel
curl -s https://sophia.example.com/ | head -c 80
```

Dashboard: `http://127.0.0.1:4041` on the client machine (SSH-tunnel it for
remote access). It shows tunnels, request stats, events, a web console, and
Self-expose (power mode + 2FA required).

## Ops notes

- Logs: server `journalctl -u gntl-server`, client `journalctl --user -u gntl-tunnel`.
- Reconnects are automatic on both sides; no state is kept server-side except
  live registrations (a client restart re-registers everything).
- Tokens and TOTP secrets live only in the two config files above; keep them
  `600`.
## Local SQLite store

The client keeps a lightweight SQLite database at
`~/.local/share/gntl-tunnel/gntl.db` (override with `GNTL_DB`). It holds:

- `tunnels` — the tunnel list. First run migrates `[[tunnels]]` from the TOML
  config into the DB; after that the DB is the source of truth (Self-expose
  writes here too). Delete the DB file to fall back to TOML on next start.
- `credentials` — dashboard username / password hash / TOTP secret created by
  the first-run setup wizard.
- `requests`, `events` — request and event history exposed via
  `GET /api/history` (survives restarts).

Inspect with any sqlite3 client:

```sh
sqlite3 ~/.local/share/gntl-tunnel/gntl.db 'select subdomain, local from tunnels;'
```
