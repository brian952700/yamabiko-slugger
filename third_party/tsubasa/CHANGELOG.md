# Changelog

Versions follow [semantic versioning](https://semver.org). What two ends of a
tunnel need in common is not the release number but the **wire protocol
version** they settle on in the handshake; `-version` on any command prints
both.

## 1.0.0-rc.2.1 — 2026-12-15

rc.2 with one fault of its streams mended, found by measuring it on a path at
its worst. Wire protocol 1; nothing changes between the ends.

### Fixed

- **Streams stood still on a path losing a fifth of its packets.** A download
  through `-streams` over a long path that lost 15 to 30 % of its packets
  stopped for seconds at a time, the sending end's processor fully busy and
  almost nothing sent: sizing the repairs for the end of a burst, and keeping
  count of the bytes to send again, each took time that grew with the loss.
  Both are done in a few microseconds now. Measured again on such a path,
  three downloads that had been 51, 29 and 1.2 Mbit/s were 54, 49 and
  58 Mbit/s.

## 1.0.0-rc.2 — 2026-12-14

The second release candidate. Wire protocol 1, as before: an rc.1 end and an
rc.2 end work together, and what is new is used only where both ends have it.

### New

- **Streams.** With `-streams` on a `tsubasa-tun` server, a client's TCP
  connections no longer travel as packets inside the tunnel: each ends at the
  client, crosses the tunnel as a reliable stream, and is opened again by the
  server, which also resolves the name. One layer does the retransmitting
  instead of two stacked ones. The stream layer paces by the path's measured
  rate, tells random loss from congestion, repairs the ends of bursts on
  arrival instead of a round trip later, and resumes a path it has used
  before at the rate it had, also for a client that comes back from another
  address of the same network. yamabiko uses streams where the server offers
  them; `streams.tcp = false` keeps TCP in packets. UDP stays in packets,
  where loss recovery protects it (`streams.udp = true` sends it as
  unprotected datagrams on the stream connection instead; in our
  measurements that lost more).
- **FreeBSD.** `tsubasa-tun` and `yamabiko` run on FreeBSD (tun(4), the
  routing socket, pf for `-gateway`, resolvconf), with an rc.d script.
  Tried in a FreeBSD 14.5 virtual machine; yamabiko's limits there are in
  its README.
- **An exit at an IPv6 address.** A client reaches its server over IPv6 and
  keeps that address off the tunnel.
- **`-reorder-hold`** on `tsubasa-tun` sets how long the receiver holds the
  packets behind a missing one (40 ms by default). The README now says what
  that hold costs when packets are lost, and when to turn it off.
- **Packages.** Manifests for winget, Chocolatey, FreeBSD ports, Nixpkgs and
  Termux are in `packaging/`, rendered from a release's archives; Windows
  archives are zip files.

### Fixed

- **Socket buffers on FreeBSD and macOS.** A wire socket asked for 8 MiB and
  these systems refuse a request over their limit outright, which left the
  42 KB default: bursts overflowed it. The request now steps down until it
  is taken.
- **Forward error correction** could build repair packets that were not
  independent of each other when a generation needed many, so that some
  losses it had paid to repair stayed lost.
- **Windows: routes made on an adapter that is not connected.** The gateway
  the split routes go by was chosen among the default routes by interface
  metrics that were read wrongly, and a disconnected adapter that still had
  a default route (Wi-Fi switched off) could win. The routes that keep
  servers and direct networks off the tunnel were then made on it and had no
  effect: that traffic went through the tunnel, and a session opened after
  the first (a reconnect, another path) ran inside the tunnel it belonged
  to. The metrics are read rightly, a connected adapter comes first, and a
  client's sockets are bound to the way out besides.
- **Two `-gateway` servers on one host** (Linux). Where NAT is set with nft,
  the second to start removed the first one's rule, and whichever stopped
  first took the other's with it; with nft or iptables, the first to stop
  turned IP forwarding off under the one still running. Each now has a
  table of its own, and forwarding stays on while another gateway is up.

### Coming from rc.1

Nothing to do. A server gains streams with `-streams`; without it everything
is carried as in rc.1.

## 1.0.0-rc.1 — 2026-12-12

The first release candidate. Until now tsubasa was developed without
releases; this is the point at which its wire protocol gets a number and a
promise.

It is released under the PolyForm Noncommercial License 1.0.0: free to use,
change and pass on for any noncommercial purpose; commercial use needs a
licence from the author (see the README).

### What 1.x promises

- **Wire protocol 1.** Any two 1.x builds work together. A later 1.x build may
  add optional parts; they are announced in the handshake as capabilities and
  used only when both ends have them, so a build without one loses nothing it
  had. A change an older build would misread takes a new protocol version,
  and when two ends share none, both logs say which versions the other speaks.
- **Flags and config keys** of `tsubasa-server`, `tsubasa-client`,
  `tsubasa-middle`, `tsubasa-tun` and `yamabiko` keep their names and meaning.
  New ones may be added.
- **Not covered:** anything marked experimental below, and the Go packages
  under `internal/`, which are not an API.

### What is in it

- **The tunnel.** UDP reshaped so that no datagram lands in a path's
  packet-length drop window, with the window and the path MTU found at run
  time; optional obfuscation of the wire; a fake-TCP wire (Linux) and a
  TCP/TLS stream fallback for paths that scrub UDP; chained relays.
- **Loss recovery without retransmitting the stream.** Forward error
  correction whose redundancy follows the measured loss, and repair requests
  for what it could not rebuild. Over a path losing one datagram in eight it
  delivered all but 0.05 %, for 1.47 bytes on the wire per application byte
  against a plain tunnel's 1.20.
- **A VPN and a client.** `tsubasa-tun` carries IP; `yamabiko` adds a split
  tunnel (domestic addresses direct, the rest through the tunnel), a local
  SOCKS/HTTP proxy
  mode that needs no administrator rights, per-application routing, a local
  control plane and a desktop GUI. On Windows and Linux.
- **Several paths under one session** (`-paths N`). A client opens N sockets
  to its server; routers send different source ports over different links,
  and those links lose differently. Each end measures every path from the
  other's reports and sends on the ones that lose least. Over a real
  international path a single flow lost 21 % of an echo test and eight paths
  1.6 %.
- **Keys.** A password becomes the key through Argon2id; each client of a
  server can have a password of its own, bound to the addresses it may use.
  A server answers nothing it cannot authenticate, and the time it will spend
  finding that out is bounded. After the handshake every session moves to keys
  that also rest on ML-KEM-768, so that a recorded session stays closed to
  someone who later breaks X25519 and learns the password.
- **A written protocol.** `PROTOCOL.md` specifies the wire: the handshake, the
  packet format, every frame, the exchange above.

### Experimental

- **`-cc`, congestion control.** Paces on the queueing delay towards the
  peer. In loopback tests it fills bottlenecks from 60 KB/s to 8 MB/s and
  keeps the delay near its minimum; it has not been measured under load on a
  real long path. Off by default.
- **`yamabiko`'s `direct` bucket in per-application routing.** The least
  proven path of the client; see yamabiko's limits.

### Known limitations

The *Limitations* section of `docs/how-it-works.md` is the full list. Two
that a first user meets:

- `yamabiko`'s tunnel carries IPv4. While it is up, IPv6 is refused so that
  applications fall back; on Windows a TCP connection learns of the refusal
  after about two seconds (the system's own retries), and a UDP application
  is not told at all and has to time out.
- The handshake's cryptography is built from standard primitives and is
  tested and specified, but has not been reviewed by anyone outside the
  project.
- A tunnel takes one round trip longer to open than the handshake alone would,
  for the exchange that follows it.

### Coming from a build before this one

Builds from before the handshake carried a version, and before passwords were
derived with Argon2id, do not connect to this one in either direction. Upgrade
both ends of a link together.

A `tsubasa-tun` server without `-multi` from an earlier build lost part of
the replies to a client that came back (restarted, or reconnected): the
session it left behind went on reading the shared TUN. This one has a
single reader that sends to the newest session. Servers with `-multi` were
not affected.
