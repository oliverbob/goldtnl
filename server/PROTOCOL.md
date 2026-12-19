# gntl tunnel wire protocol (our frp replacement)

Reference for `gntl-server` (sophia-frps) and `gntl-tunnel` (sophia-tunnel).
We own both ends; this doc is the spec. Compatible with stock frpc/frps 0.67.0
on the plaintext/login level; the crypto below is what *our* pair agrees on.

## Layer stack (client → server)

```
TCP
 └─ TLS (self-signed server cert; clients skip verification, like frpc default)
     └─ yamux (fatedier/yamux fork semantics, 6 MiB stream window)
         └─ stream #1 = control channel
             ├─ plaintext frames: Login ('o') / LoginResp ('1')
             └─ then AES-128-CFB encrypted frames (IV prefix, see crypto)
         └─ stream #N = work connection (opened by client on ReqWorkConn)
```

## Frame format

`[1 byte type][8 bytes big-endian i64 length][JSON payload]`

| type | char | message            | direction |
|------|------|--------------------|-----------|
| `o`  | Login        | client → server (plaintext) |
| `1`  | LoginResp    | server → client (plaintext) |
| `p`  | NewProxy     | client → server (encrypted) |
| `2`  | NewProxyResp | server → client (encrypted) |
| `w`  | NewWorkConn  | client → server on a fresh work stream |
| `r`  | ReqWorkConn  | server → client on control |
| `s`  | StartWorkConn| server → client on work stream |
| `h`  | Ping         | both ways (encrypted) |
| `4`  | Pong         | both ways (encrypted) |

## Handshake

1. Client connects, TLS, opens yamux session, opens stream #1.
2. Client sends `Login{version, hostname, os, arch, privilege_key, timestamp,
   run_id?, pool_count}`. `privilege_key = hex(md5(token + timestamp))`.
3. Server checks timestamp skew ≤ 900s and privilege_key, answers
   `LoginResp{version, run_id, error}`.
4. Both sides switch stream #1 to the encrypted channel (below).
5. Client sends one `NewProxy{proxy_name, proxy_type:"http", subdomain,
   metas?}` per tunnel; server answers `NewProxyResp` and routes vhost
   requests for `<subdomain>.<host>` to that session.
6. Heartbeat: client sends `Ping` every interval; server answers `Pong`.
   Client aborts the session if no Pong within the timeout.

## Work connections

1. Vhost HTTP request arrives for a registered subdomain.
2. Server sends `ReqWorkConn{}` on the control channel.
3. Client opens a **fresh yamux stream**, sends `NewWorkConn{run_id}`.
4. Server answers `StartWorkConn{proxy_name, src_*, dst_*, error}`.
5. The stream is now a raw byte pipe: server writes the HTTP request,
   client dials the tunnel's local endpoint and splices the response back.
   One exchange per work stream; both sides close when done.

## Crypto (control + work payloads)

- Key: `PBKDF2-HMAC-SHA1(token, salt=b"crypto", iters=64, len=16)`.
- Cipher: AES-128-CFB128, full 128-bit feedback; per direction a random
  16-byte IV is written in the clear first, then ciphertext.
- CFB feedback register = last ciphertext block (encrypt) / last consumed
  ciphertext block (decrypt); state carries across partial reads/writes.
- Both `gntl-server` and `gntl-tunnel` use the same derivation
  (`crypto::derive_control_key`), so the pair is self-consistent by
  construction.

### Why not stock frp crypto

Stock frp 0.67.0 (fatedier/golib v0.5.1) uses the same shape, but live
captures of the released binaries behaved as if the PBKDF2 salt were
`"frp"` instead of the `"crypto"` in the published source — unexplained
and not worth chasing now that we own both ends. Do **not** point this
server at stock frpc expecting interop; it is a like-for-like replacement
for our own client.

## yamux notes

- fatedier/yamux fork: a WindowUpdate frame carries the window delta in
  the **length field** with an empty payload. Parsers that expect a 4-byte
  payload will misframe the session start.
- `MaxStreamWindowSize = 6 MiB` on both ends (matches frp).

## Security posture (parity with frps, plus)

- token auth on login; timestamp skew window 900s (frps has none — ours is
  stricter);
- TLS on the control port; self-signed cert like frps defaults;
- vhost routes only registered subdomains, 502 otherwise;
- frame length caps; per-session proxy registry cleaned on disconnect;
- no secrets logged (token/keys never printed);
- bind default 127.0.0.1; expose deliberately.

## Config

Server (`gntl-server --config frps.toml`):

```toml
bind_addr = "127.0.0.1"
bind_port = 7500
vhost_port = 7501
token = "..."
```

Client (`gntl-tunnel --config tunnel.toml`): see `tunnel.example.toml`.
## TCP mode (multi-port)

`NewProxy.port` (new field) selects TCP mode: the server binds that port on
`proxy_bind` and splices raw bytes to the client over a work connection,
exactly like the HTTP vhost path but without parsing. One session can register
any mix of HTTP subdomains and TCP ports.

## Cert pinning

The server prints `tls cert sha256` at startup. Clients may set
`tls.pin_sha256`; the handshake then accepts only that exact certificate DER
(strong two-party trust, no CA chain). Server requires TLS 1.2+ by default.

## Vhost performance

Work streams are pooled per browser connection: one vhost TCP connection may
carry many keep-alive requests over a single work stream (raw pipe), with
Content-Length/chunked-aware response framing. Large pages no longer pay a
work-connection handshake per asset.

## Auto-compression

Every HTTP service behind the tunnel is compressed at the vhost, negotiated
from the client's `Accept-Encoding`: brotli (`br`) preferred, then `gzip`,
then `deflate` (covers old iOS/macOS Safari). Bodies the upstream already
encoded (e.g. the harness's brotli) pass through untouched; images/fonts/
video/audio and already-compressed types are skipped; >16 MiB passes through
uncompressed. TCP-mode ports are raw byte pipes and are never compressed.
