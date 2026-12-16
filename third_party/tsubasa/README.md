<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="tsubasa" height="130">
  </picture>
</p>

**English** | [日本語](README.ja.md)

# tsubasa

**A UDP tunnel for bad network paths.** tsubasa carries traffic between two
machines you run, across links that lose packets, reorder them, drop packets
of certain sizes, or block UDP altogether, and keeps it moving where an
ordinary tunnel stalls. It carries one application's UDP (a WireGuard peer, a
game, a QUIC service) or, as a VPN, all of a machine's IP traffic.

Looking for a VPN client for your computer rather than these building blocks?
**[yamabiko](https://github.com/AFK-in-RL/yamabiko)** is built on tsubasa and adds a network
adapter, split routing and a desktop panel.

## Why

On a long international path, losing 5 to 20 % of packets is common, and it
hurts more than the number suggests. TCP takes every loss as a sign of
congestion and slows down, so at a few percent loss a download crawls however
fast the line is. A UDP tunnel does not slow down, but what it loses stays
lost, and asking for it again costs a round trip that a call or a game does
not have.

tsubasa does not wait for retransmissions. It sends a little extra so that
the far end can rebuild what was lost, spreads a session over several routes
and keeps to those that lose least, and puts packets back in order before
handing them on. Measured on a real international path that was losing a
fifth of its packets:

| | without | with |
|---|---|---|
| packets lost, echo test at 200 packets a second | 21.3 % | 0.033 % |
| TCP download inside the tunnel | ≈ 11 Mbit/s | ≈ 105 Mbit/s |

The first row compares one route without error correction against eight
routes with it; the second compares the tunnel without and with error
correction. The single route in that test was a poor one, and routes change:
three quarters of an hour later, to the same server, one route lost 7.2 % and
four lost 3.4 %. How each number was measured is in
[How it works](docs/how-it-works.md).

## What it does

- **Rebuilds lost packets instead of waiting for them.** Packets go out in
  small groups followed by a few repair packets (forward error correction),
  more when the path loses more. What still cannot be rebuilt is asked for
  again and answered with fresh repairs. On a real international path at
  1000 packets a second, asking again took loss from 0.87 % to 0.001 %.
- **Uses several routes at once.** Routers send different ports down
  different links, and those links lose differently. With `-paths N` the
  client opens N sockets in one session; each end measures every route and
  sends on those that lose least.
- **Keeps packets out of a size range the path drops.** Some middleboxes
  silently drop UDP packets whose length falls in a fixed range and pass all
  other sizes. tsubasa finds that range by itself, to the byte, and pads or
  splits packets so none falls inside it. This is where the project started;
  [qbreak](https://github.com/AFK-in-RL/qbreak) measures such ranges.
- **Puts packets back in order**, so that TCP inside the tunnel does not take
  a reordering path for a lossy one.
- **Works where UDP does not.** On Linux it can send the same packets under
  TCP headers, and switch to that by itself when UDP stops getting through;
  the VPN server also accepts a TLS stream over TCP.
- **Is a full VPN.** `tsubasa-tun` carries all IP traffic on Linux, Windows
  and FreeBSD, can make the server an internet gateway, and serves up to 64
  clients, each with a password and addresses of its own.
- **Carries TCP as streams instead of packets** (`-streams` on the VPN
  server). TCP inside a tunnel puts one retransmitting layer on top of
  another. With streams, a connection ends at the client, crosses the tunnel
  as a reliable stream paced by the rate the path was measured to carry, and
  is opened again by the server. In a controlled test at 7.5 % loss each way,
  with error correction on in both cases, that took a download through
  yamabiko from about 10 to about 32 Mbit/s.
- **Relays through other hosts.** `tsubasa-middle` passes a session on to the
  next hop. Each hop repairs its own loss, and the client sees how every hop
  is doing.
- **Encrypts everything.** X25519 with the password mixed in through Argon2id,
  AES-256-GCM, and then ML-KEM-768, a key exchange designed to resist quantum
  computers. All of it from the Go standard library and golang.org/x/crypto.
- **Can leave no fixed bytes** in any packet (`-obfs`).
- **Can pace itself on delay** (`-cc`): experimental, and off by default.

## Quick start

Build with Go 1.27.3 or later:

```sh
go build ./cmd/...
```

**Carry one application's UDP.** On the far machine, in front of the service
(here a WireGuard server on port 51820):

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-server -listen :15300 -upstream 127.0.0.1:51820 -fec
```

On your machine:

```sh
TSUBASA_PASSWORD='a long random secret' \
  ./tsubasa-client -listen 127.0.0.1:15301 -server far.example.net:15300 -fec -paths 4
```

Then point the application at `127.0.0.1:15301`; for WireGuard, that is the
peer's `Endpoint`. The client finds the path's dropped sizes and its packet
size limit by itself; add `-v` to watch.

**Or carry everything, as a VPN.** The server becomes the internet gateway
(Linux, as root):

```sh
TSUBASA_PASSWORD='…' tsubasa-tun -mode server -tun-addr 10.9.0.1/24 -gateway -fec
TSUBASA_PASSWORD='…' tsubasa-tun -mode client -tun-addr 10.9.0.2/24 \
    -server server.example:15300 -routes 0.0.0.0/0 -fec
```

The routes, NAT and forwarding it sets up are removed when it exits. The
password is read from `TSUBASA_PASSWORD` so that it does not show in `ps`.

## The programs

| program | where it runs | what it does |
|---|---|---|
| `tsubasa-client` | your machine | takes an application's UDP and carries it to the server |
| `tsubasa-server` | the far machine | ends sessions and forwards their UDP to a service |
| `tsubasa-tun` | both ends | a VPN: carries all IP traffic through a TUN adapter |
| `tsubasa-middle` | hosts in between | relays a session on to the next hop |
| [`yamabiko`](https://github.com/AFK-in-RL/yamabiko) | your computer | the client most people run: VPN or SOCKS proxy, split routing, a panel |

`deploy/` holds systemd units, example configurations and the script that
builds release archives.

## Documentation

- **[How it works](docs/how-it-works.md)**: each mechanism, its options, and
  what it measured.
- **[PROTOCOL.md](PROTOCOL.md)**: the wire format, for anyone writing another
  implementation.
- **[THREAT-MODEL.md](THREAT-MODEL.md)**: what is defended against and what is
  not.
- **[CHANGELOG.md](CHANGELOG.md)**: what changed, and what 1.x promises to keep.

## Limits

- **The handshake is this project's own design.** It is built from standard
  primitives, but nobody outside the project has reviewed it. Treat it as
  protection for a private link.
- **Error correction costs bandwidth**: a few percent on a clean link, about a
  quarter more at 8 % loss.
- **A rebuilt packet arrives late**, up to a few hundred milliseconds after
  its neighbours. For real-time traffic, that can be as bad as lost.
- **Putting packets back in order costs time when packets are lost.** A
  packet behind a lost one waits up to 40 ms at each end, in case the lost one
  is only late. At 20 % loss without error correction, in a controlled test,
  that took the median round trip from 80 to 120 ms; with `-fec` it was 83 ms.
  For real-time UDP on one route without `-fec`, turn it off with
  `-reorder=false`.
- **Obfuscation removes fixed bytes; it does not imitate any protocol.**
- **`tsubasa-tun` routes IPv4 only**, on Linux, Windows and FreeBSD. Sending
  under TCP headers needs Linux and root. Pacing (`-cc`) is experimental.
- **Streams are used by yamabiko**, not by `tsubasa-tun` as a client, and
  carry TCP only: UDP stays in packets, where error correction protects it.

The full list is at the end of [How it works](docs/how-it-works.md#limitations).

## Scope

A transport for links **you control or are entitled to use** (your own VPS,
your transit service) that lose, reorder or drop legitimate UDP. It moves
traffic between two endpoints you operate; it does not spoof source addresses
or involve third parties. Don't point it across infrastructure you don't own
or have permission to use.

## License

The [PolyForm Noncommercial License 1.0.0](LICENSE)
(`PolyForm-Noncommercial-1.0.0`): a source-available licence, not an
open-source one. In short, and the licence text is what counts: anyone may
use, change and pass on tsubasa for a noncommercial purpose, such as
personal study, research and experiments, or a hobby project, and so may
charities, schools, public research organisations and government
institutions. Any commercial use, including use inside a company or a paid
service built on it, needs a separate licence from the author: ask through
this repository's issues. Copies passed on carry the licence and the
`Required Notice:` line in [NOTICE](NOTICE).

The libraries it is built from keep their own licences (BSD-style: the Go
standard library and golang.org/x); each release archive lists them, with
their texts, in `THIRD-PARTY-LICENSES.txt`.

If you send a change, you agree that the author may distribute it under these
terms and under any other terms, commercial licences included.
