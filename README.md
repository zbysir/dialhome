# dialhome

English · [简体中文](README.zh-CN.md)

**Reach your own computer from anywhere**: a cloud relay that only forwards ciphertext.

Your computer (running [herdr-web](https://github.com/zbysir/herdr-web) or gerdr) dials out to dialhome on a VPS.
When your phone opens `https://mac.example.com`, dialhome reads the host name from the TLS handshake (SNI) and hands
the whole connection to that computer **as is**.

- **The relay can't see your traffic.** TLS ends on your own computer, and your computer serves the pages. dialhome
  holds no certificate private keys and none of your login credentials. If someone takes over the whole VPS, the
  most they can do is cut your connection.
- **One command adds a computer.** Make an invite code in the admin page, then run `herdr-web relay join …` on that
  computer (in gerdr, enter it under Settings → Remote access, or run `gerdr remote join`).
- **Every computer has its own identity.** An Ed25519 key pair; the relay stores only the public key. No shared token.
- **Web admin page**: the admin signs in with a passkey, makes invite codes, sees who is online, removes hosts.

How it differs from frp / ngrok / Cloudflare Tunnel: by default the latter two decrypt TLS on their servers. frp's
https passthrough has the same shape as dialhome; what dialhome adds is a per-host identity, joining with one command,
and the admin page. Why it has to work this way: [docs/DESIGN.md](docs/DESIGN.md) §1 (in Chinese).

## Deploy (on the VPS)

```sh
docker run -d --name dialhome --restart unless-stopped \
  -p 443:443 -v dialhome-data:/data \
  -e DIALHOME_DOMAIN=relay.example.com \
  ghcr.io/zbysir/dialhome:latest
```

DNS: point A records at this VPS for `relay.example.com` (the admin page, and where hosts connect) and for every
host's name (`mac.example.com`, or one wildcard such as `*.h.example.com`). dialhome gets the certificate for its own
domain by itself, with TLS-ALPN-01.

Then register the admin passkey:

```sh
docker exec dialhome dialhome admin init
# Open the https://relay.example.com/#setup=… link it prints in a browser and confirm with Face ID / fingerprint
```

From then on, invite hosts in the admin page at `https://relay.example.com/`. The command line does the same:
`dialhome invite <host>` / `dialhome hosts` / `dialhome remove <host>`.

### Configuration (environment variables)

| Variable | Meaning |
|---|---|
| `DIALHOME_DOMAIN` | The relay's own domain (admin page + control plane). Required |
| `DIALHOME_LISTEN` | Listen address, default `:443` |
| `DIALHOME_DIR` | Data directory, default `~/.dialhome` (`/data` in the image) |
| `DIALHOME_TLS_CERT` / `DIALHOME_TLS_KEY` | Certificate for the control plane; without them dialhome gets its own |
| `DIALHOME_ACME_EMAIL` | Email used when dialhome gets its own certificate (optional) |
| `DIALHOME_CONTROL_LISTEN` | When Traefik / nginx already holds 443: the control plane listens on a separate plain-HTTP port, and the proxy in front ends TLS and forwards to it |
| `DIALHOME_PROXY_PROTOCOL` | `=1`: connections on the SNI port must carry a PROXY header (add it in the proxy in front when it passes TLS through); otherwise per-IP rate limits all land on the proxy |
| `DIALHOME_GOOGLE_CLIENT_ID` / `DIALHOME_GOOGLE_CLIENT_SECRET` | Turns on Gerdr Connect (Google sign-in, hole punching between one account's computers; [docs/CONNECT.md](docs/CONNECT.md)). Redirect URI: `https://<DIALHOME_DOMAIN>/connect/callback` |
| `DIALHOME_TURN_LISTEN` | Connect's STUN / TURN port (UDP + TCP), default `:3478` |
| `DIALHOME_TURN_PUBLIC_IP` | The VPS's public IP for TURN relaying; without it only STUN runs |
| `DIALHOME_TURN_PORTS` | UDP range for relaying, default `49152-65535` (open it in the firewall) |
| `DIALHOME_TURN_SECRET` | Key for TURN credentials; generated into `turn.secret` in the data directory when unset |
| `DIALHOME_ICE_URLS` | STUN / TURN URLs handed to devices (comma separated), default built from the domain and port above |
| `DIALHOME_CONNECT_DOMAIN` | The Connect name devices use (e.g. `connect.gerdr.dev`), default `DIALHOME_DOMAIN`; `DIALHOME_TURN_LISTEN=off` leaves TURN to a separate `dialhome turn` (host network, see docs/CONNECT.md §7) |
| `DIALHOME_PUSH_LISTEN`, `DIALHOME_APNS_*` | For `dialhome push`, a process of its own: the push relay behind the iPhone App's notifications, which needs the App's Apple push key (docs/CONNECT.md §8) |

The old `HERDR_RELAY_*` names from before the rename still work (the new one wins when both are set), and the old
`~/.herdr-relay` directory is still used when it exists and the new one doesn't.

## Hosts that need no domain (Gerdr controlling Gerdr)

The DNS record and the certificate a host's name normally needs are for browsers: a phone has to find the relay by
that name and trust the certificate the host presents for it. When the only client is another Gerdr (one computer
driving another's sessions), neither is needed. The relay routes by the name in the TLS handshake and never looks it
up, and the console connects to the relay's own address and pins the host's self-signed certificate. So such a host
can register **any name, with no DNS record and no certificate**:

1. Pick names under a domain of yours, e.g. `*.peer.example.com` (nothing to add in DNS; a domain of your own just
   keeps them from looking like someone else's). Invite each host as usual: `dialhome invite mac.peer.example.com`.
2. On that computer: Gerdr → Settings → Remote access → Other computers → "Let another computer control this one"
   → "join a relay" (relay address, the name, the invite code), or `gerdr host relay https://relay.example.com
   mac.peer.example.com <invite>`. Pairing codes made after that lead consoles through the relay.

What to watch:

- **dialhome on 443 itself**: nothing more to do, every registered name is routed.
- **Behind Traefik / nginx**: the proxy must pass these names through as TLS (TCP passthrough). One wildcard rule covers
  every future host, e.g. Traefik `` HostSNIRegexp(`^[a-z0-9-]+\.peer\.example\.com$`) `` with `tls.passthrough=true`.
  Names the relay doesn't know are still dropped by dialhome. An HTTP router on the same name wins over the TCP one,
  so don't have both. To give the host the real client address (per-IP rate limits), turn on the PROXY header on both
  sides (`DIALHOME_PROXY_PROTOCOL=1` and the proxy's `proxyProtocol`).
- **Relay not taking TLS on 443**: tell the host where it does (`gerdr host relay … --addr relay.example.com:8443`,
  or "Relay not taking TLS on port 443?" in the form).
- **Names**: a DNS-style name, not an IP, not the relay's own domain; the host must give exactly the name the invite was
  made for.
- **What the relay owner sees**: the name, both ends' addresses, when and how much. Not the traffic, and they can't step
  in between: the console accepts only the certificate it pinned when pairing.

## The host side (for other projects)

The host side is a Go package; herdr-web and gerdr both import it directly:

```go
import "github.com/zbysir/dialhome/relay"

relay.Join(ctx, relay.HostConfig{URL: "https://relay.example.com", Host: "mac.example.com", Dir: keyDir}, inviteCode)
tn, _ := relay.Start(relay.HostConfig{...}) // tn is a net.Listener; each Accept gives the TLS byte stream from a phone
```

Treat connections from the tunnel as coming from the **public internet** (the peer address is what the relay says it
is, so use it only for rate limiting), and end TLS yourself.

## Development

```sh
make build   # bundle the frontend + go build → ./dialhome
make test    # go vet + go test + frontend typecheck
make dev     # frontend hot reload (/api goes to 127.0.0.1:7900)
```

Release: `make release V=v0.1.0` pushes a tag; GitHub Actions builds the binaries and the `ghcr.io/zbysir/dialhome` image.

## License

MIT
