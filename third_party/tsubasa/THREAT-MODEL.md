# tsubasa — threat model

What tsubasa defends against, what it does *not*, and where the sharp edges are.
This is a working document; "✗ not defended" items are honest gaps, not denials
that they matter.

## Adversary

1. **An on-path network or middlebox:** sees every packet between client and
   server; can drop, delay, throttle (UDP above all), inject, and replay.
   Classifies traffic passively (by entropy, sizes, protocol fingerprints) and
   probes endpoints actively (connecting to a port and seeing what answers).
2. **Passive global observer:** records traffic for later correlation.
3. **NOT in scope:** an attacker who already has the PSK, the server operator
   themselves, or a compromised client/exit host. Endpoint security is assumed.
   One exception is defended: among several clients of one `tsubasa-tun`
   server, a client holding only *its own* key (`-peers`) cannot receive
   another client's traffic. Clients sharing one password still can — a packet
   sent from another's inner address takes over its replies.

## Assets

- **Confidentiality + integrity** of the user's tunnelled traffic.
- **Availability** — the tunnel keeps working on a path that classifies
  traffic, probes endpoints, or throttles or drops UDP.
- **Unfingerprintability** of the server — a prober cannot confirm "this is a
  tsubasa server" by poking the port.

## What is defended (and how)

| Threat | Mechanism | Status |
|---|---|---|
| Read/modify traffic | X25519 ephemeral DH → HKDF → AES-256-GCM AEAD per datagram | ✓ implemented |
| Offline password guessing from a recorded handshake | the key is Argon2id(password), 64 MiB and three passes a guess | ✓ + test (a weak password still falls, only slower) |
| A recorded session, read later by someone who can break X25519 | the session keys mix in the pre-shared key, so the password is needed as well; and every session then moves to keys that also need ML-KEM-768 broken, so that learning the password later (or sharing it) is not enough either | ✓ + test (authentication is still the password's: this is secrecy of what was recorded, not protection against an active attacker with a quantum computer and the password) |
| Replay (data) | per-session monotonic counter, replay window checked **after** AEAD verifies | ✓ + test |
| Replay/stale handshake | responder tracks seen ephemeral keys + a ±120 s timestamp window (`ErrReplay`/`ErrStale`) | ✓ + test |
| Active probing | server returns **zero bytes** to any garbage / bad-auth / replayed / stale packet (`relay_probe_test.go`) | ✓ + test |
| Passive classification (entropy, fixed bytes) | obfs layer: constant-overhead XOR keystream, so no two datagrams share fixed bytes; `ModePlain` is uniformly random, `ModeTLS` begins each datagram like a TLS application-data record (`\x17\x03\x03` + length) for paths that treat traffic without a recognisable header differently | ✓ implemented |
| Length/timing "drop window" | self-calibrated pad-up/split keeps wire datagrams out of a path's known drop range | ✓ implemented |
| Untrusted-input parsing | the de-obfs, handshake, frame, IP, NAT, stream-framing and subscription parsers are fuzzed (no panic/OOB) | ✓ `*_fuzz_test.go` |
| UDP blocked/throttled | TCP/TLS(:443) fallback to the same exit, plus optional fake-TCP header rewrite for UDP-scrubbing paths | TCP/TLS: implemented + live-tested; fake-TCP: implemented + live-tested on a real international path (see below) |

## What is NOT defended (gaps)

- **Traffic-analysis correlation** (packet timing/volume, flow start/stop). The
  AEAD hides content, not the shape. A global observer correlating client and
  exit flows is out of scope. No cover traffic / constant-rate padding.
- **The TLS fallback is plain TLS.** `ModeTLS` (UDP) only gives each datagram a
  record *header*; the TCP fallback does a real TLS handshake but with a
  self-signed/own cert by default — a prober that completes the TLS handshake
  sees a cert that isn't a real site. **Recommendation:** use a valid cert for a
  plausible domain before relying on the TCP path where TLS is inspected.
- **fake-TCP is a header-rewrite transport, not kernel TCP.** It is meant to get
  legitimate tsubasa datagrams through passive UDP scrubbing. It does not provide
  TCP reliability and does not borrow a real website handshake, so a middlebox
  doing stateful TCP analysis can still tell it apart. The raw wire itself is now
  live-validated on a real international path (both ends Linux/root, the client
  behind a cloud NAT): the fake handshake, BPF filter and scoped RST suppression
  all work, and `transport=auto` detected scrubbed UDP and converged onto
  fake-TCP in about 12 s with traffic fully restored. Still validate it on *your*
  path before depending on it — NAT and middlebox behaviour varies per carrier.
- **`transport=auto` only switches while the application keeps sending.** The
  scrubbing signature is "actively sending yet hearing nothing" (deliberately, so
  an idle path is never rotated). An application that stalls when the tunnel dies
  — TCP backing off, or DNS failing before anything is sent — can therefore keep
  the signature from ever firing, leaving the client on the dead UDP wire.
- **Custom handshake.** The X25519+HKDF+AEAD handshake is hand-rolled, not a
  reviewed construction (Noise). It has PFS (ephemeral keys) and the replay/
  timestamp defenses above, but **it has not had a cryptographic review** —
  recommended before trusting it widely. (`crypto`.)
- **DNS leaks (mode-dependent).** yamabiko's TUN mode hands the TUN adapter
  the resolvers given in `dns`, reached through the tunnel. That is not
  airtight: on Linux it needs systemd-resolved (otherwise the system's
  resolvers stay, and yamabiko logs it), and Windows may still ask another
  adapter's resolver when the tunnel's do not answer. A resolver the
  application picks itself (a LAN address, or one in the ranges
  `route.china-direct` keeps outside the tunnel) is reached directly. `tsubasa-tun` configures no DNS.
  The `smart` app bucket steers its apps' DNS to `apps.smart-dns` through the
  tunnel. The SOCKS originator resolves domains through the tunnel too, but
  via Go's resolver with a custom transport — verify it never falls back to
  the system resolver on your platform.
- **IPv6 is refused, not tunnelled.** The tunnel carries IPv4. yamabiko routes
  the host's global IPv6 into the TUN and refuses it there (TCP reset, ICMPv6
  unreachable),
  so it neither leaks nor works while the tunnel is up; `route.ipv6 = "direct"`
  lets it bypass the tunnel instead. On-link IPv6 is untouched. `tsubasa-tun`
  installs only the IPv4 routes it is given, so IPv6 bypasses it.
- **Probe resistance requires obfs ON.** The plaintext handshake init is a
  fixed 128-byte, 4-zero-prefixed datagram — fingerprintable on the wire if obfs
  is off. **Run a public server with obfs enabled.**
- **A session's start has a shape.** After the two handshake datagrams come
  the post-quantum exchange's: 28 from the client and 26 from the server, all
  of the handshake's size. Obfuscation hides what they are, not how many they
  are or how long. A session with several paths adds sockets from one client
  to one server port, which is also visible.
- **The handshake and the exchange after it have not been reviewed outside the
  project.** They are specified in `PROTOCOL.md` so that they can be.
- **Metadata at the exit.** The exit sees the real destinations (it's the NAT).
  Chained relays reduce this; a single exit does not.

## Operational guidance

- Public servers: enable obfs (`obfs.enabled = true`); prefer `ModeTLS` on
  paths that treat high-entropy traffic differently.
- TCP fallback on `:443`: front it with a valid certificate.
- fake-TCP requires Linux raw sockets and a temporary tagged iptables OUTPUT
  RST-drop rule; run it only where you control the host firewall.
- Treat subscription URLs as trusted input (they carry per-node credentials).
- Keep the PSK out of share-links you post publicly.

## Test coverage of the security-relevant code

- `crypto` — handshake replay/stale/auth rejection, `FuzzAccept`.
- `relay` — `TestServerSilentToProbes` (active-probe resistance).
- `internal/obfs`, `frame`, `approute`, `nat`, `streamconn`, `subscribe` — fuzz
  harnesses over the untrusted-input parsers.
