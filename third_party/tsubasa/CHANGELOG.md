# Changelog

Versions follow [semantic versioning](https://semver.org). What two ends of a
tunnel need in common is not the release number but the **wire protocol
version** they settle on in the handshake; `-version` on any command prints
both.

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
  tunnel (China direct, the rest through the tunnel), a local SOCKS/HTTP proxy
  mode that needs no administrator rights, per-application routing, a local
  control plane and a desktop GUI. On Windows and Linux.
- **Several paths under one session** (`-paths N`). A client opens N sockets
  to its server; routers send different source ports over different links,
  and those links lose differently. Each end measures every path from the
  other's reports and sends on the ones that lose least. Over a real path to
  Japan a single flow lost 21 % of an echo test and eight paths 1.6 %, at half
  the delay.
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
