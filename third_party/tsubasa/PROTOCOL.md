# The tsubasa wire protocol, version 1

This describes what two ends of a tsubasa tunnel send each other: enough to
write another implementation, and enough to review the cryptography without
reading the Go. It describes the wire, not the program. How an end chooses a
datagram's size, how much error correction it adds, or which path it sends on
is its own business, and is described in `docs/how-it-works.md`; what is here
is what the other end must be able to read.

Where this document and the code disagree, that is a bug in one of them;
please report it.

All integers are big-endian unless a field says otherwise. `||` is
concatenation. "The password" is the secret the two ends are configured with.

## 1. Layers

From the outside in, a UDP datagram of a tunnel is:

```
[ obfuscation, optional (section 7) ]
  [ a handshake datagram (section 3)  or  a data packet (section 4) ]
      a data packet's sealed contents are one frame (section 5)
```

In the obfuscation's place a tunnel may wear the QUIC look (section 8): its
session then opens with a handshake in the form of a browser's, and its data
packets take the form of QUIC's.

Two other carriers exist for paths that do not pass UDP. They carry the same
handshake datagrams and data packets unchanged (section 9).

One end, the **initiator**, opens a session; the other, the **responder**,
answers. A client is an initiator and a server a responder; a relay in the
middle of a chain is a responder towards the client and an initiator onwards.

## 2. Keys from the password

```
psk = Argon2id(password, salt = "tsubasa-psk-v1" || 0x00 0x00,
               time = 3, memory = 64 MiB, parallelism = 4, length = 32)
```

These are the second recommended parameters of RFC 9106. The salt is fixed:
the two ends share a password and nothing else. A server may hold several
passwords, one per client; everything below is then per password, and a
handshake is accepted under whichever key authenticates it.

HKDF below is HKDF-SHA256 (RFC 5869), `Extract(salt, ikm)` and
`Expand(prk, info, 32)`. AEAD is AES-256-GCM with a 12-byte nonce and a
16-byte tag.

## 3. The handshake

Two datagrams, each from 128 to 280 bytes long, the length drawn afresh for
each. The range is deliberate: on the paths this protocol was written for,
datagrams of some lengths are dropped, and 280 bytes, with the 17 of the
obfuscation of section 7 added, is below the lengths observed to be. The
handshake must work before anything about the path is known. The length is
drawn so that sessions do not all open with two datagrams of one length.

### 3.1 Handshake-init (initiator to responder)

```
0x00 0x00 0x00 0x00 | ephC[32] | nonce[12] | sealed[80]
```

- The four zero bytes mark a handshake-init: a data packet starts with a
  session id, which is never zero.
- `ephC` is a fresh X25519 public key.
- `nonce` is random.
- `sealed = AEAD(key = Expand(psk, "tsubasa-handshake-v1|" || ephC), nonce,
  plaintext, associated data = ephC)`.
- The plaintext is at least 64 bytes: `timestamp u64 | fields | zero padding`.
  `timestamp` is Unix seconds. The responder refuses a timestamp more than
  120 seconds from its own clock, and refuses an `ephC` it has accepted in the
  last 240 seconds, so a recorded init cannot be replayed.

### 3.2 Handshake-response (responder to initiator)

```
ephS[32] | nonce[12] | sealed[84]
```

- `ephS` is the responder's fresh X25519 public key.
- `sealed = AEAD(key = Expand(psk, "tsubasa-handshake-v1|" || ephC || ephS),
  nonce, plaintext, associated data = ephS)`.
- The plaintext is at least 68 bytes: `timestamp u64 | session id u32 |
  fields | zero padding`. The session id is random and not zero, except in a
  refusal (3.4).

A responder answers only an init that authenticates. To anything else it
sends nothing, so that a prober learns nothing from it.

The sealed part runs to the datagram's end, so a receiver reads a handshake
datagram of any length from 128 bytes up. Earlier builds sent exactly 128; the
two kinds read each other's.

### 3.3 Fields

After the fixed part of each plaintext come fields, each
`type u8 | length u8 | value[length]`, ended by a type of zero, which is to
say by the padding. A field of a type an end does not know is skipped.

| type | name | value |
|---|---|---|
| 1 | versions | in an init: the lowest and the highest protocol version the initiator speaks, one byte each. In a response: the one version chosen. |
| 2 | capabilities | a bit set, byte k holding bits 8k to 8k+7 (so the first eight bytes are a little-endian u64). Bytes past the eighth are reserved. |

The responder chooses the highest version both speak. A capability is in use
on a session when both ends announced it.

Version 1 defines these capabilities:

| bit | name | meaning |
|---|---|---|
| 0 | post-quantum exchange | after the handshake the ends run the exchange of section 6 before anything else crosses |
| 1, 2 | given up | 1.0.0-rc.2 to rc.2.5 announced their streams, and the datagrams on them, with these. Their stream packets are not the ones read now: the bits are not announced any more, and no stream is opened with a peer that announces them and not bit 3 |
| 3 | streams | the session carries reliable streams, their packets in stripes. A server announces it only when set to take streams. (This document does not specify the stream layer yet.) |
| 4 | datagrams on streams | a stream may carry datagrams to a UDP address the server keeps a socket to. Only with bit 3 |
| 5 | carried sessions | the end carries sessions for others (a relay, the server at a chain's end, or the client a chain carries): a STREAM frame's payload is passed on bare, its token the channel, neither repaired nor put in order. Used only where both ends announce it |

### 3.4 No common version

If the init authenticates and the two ends share no version, the responder
answers with a response whose session id is zero, whose `ephS` is 32 random
bytes, and whose versions field holds two bytes: the lowest and highest it
speaks. No session comes of it; it exists so that the initiator's log can say
why.

### 3.5 Session keys

```
dh         = X25519(own ephemeral private key, peer's ephemeral public key)
prk        = Extract(salt = psk, ikm = dh)
transcript = ephC || ephS || version            (version is one byte)
key_c2s    = Expand(prk, "tsubasa key c2s v0|" || transcript)
key_s2c    = Expand(prk, "tsubasa key s2c v0|" || transcript)
```

The initiator seals with `key_c2s` and opens with `key_s2c`; the responder
the other way round.

On a session whose ends both announced the post-quantum exchange, both also
keep

```
chain = Expand(prk, "tsubasa chain v1|" || transcript || capabilities)
```

where `capabilities` is the eight-byte little-endian set in use on the
session.

### 3.6 Loss

A handshake datagram may be lost. An initiator that is not answered sends
another init; each must be a new handshake with a new `ephC`, because a
responder accepts one `ephC` once. An initiator may have several outstanding
and finish whichever is answered. The reference implementation sends the
second after 250 ms and doubles the wait each time, for five seconds.

## 4. Data packets

```
session id u32 | counter u64 | AEAD(key, nonce, frame, associated data = the first 12 bytes)
```

The nonce is four zero bytes followed by the counter. The overhead is 28
bytes.

The counter is three fields:

```
bit 63       key phase: 0 for the handshake's keys, 1 for the keys of section 6
bits 62-56   path: which of the session's paths the packet was sent on (4.1)
bits 55-0    number: counts the packets sent on that path under that phase, from 0
```

A session that uses one path and one set of keys therefore sends counters 0,
1, 2 and so on.

A receiver keeps, for each (phase, path), a window of the numbers it has
accepted, and accepts each number once. The window must be wide: real paths
reorder by hundreds of packets. The reference implementation's is 8128
numbers. A number older than the window is refused; the receiver must check
the AEAD before it touches the window.

### 4.1 Paths

A session may be carried over several paths at once: several address pairs
between the same two ends, typically one client with several sockets, to one
port of the server or to several of its ports (5.7). A path is a number from
0 to 15. Path 0 is the address pair the handshake was made on.

The initiator opens a path by sending a data packet with that path number
from a new address. The responder learns the path's address from the first
packet that authenticates on it, and may from then on send packets of that
path number to that address. Either end may send any frame on any path that
is open; the receiver treats all paths as one stream of frames, except for
the delivery reports of 5.4, which are per path. An address that changes on
a path (a client that roams, or that gives the path another socket: 5.7) is
learned the same way: from the next packet that authenticates and is the
newest to have arrived on the path, by its counter, so that a packet
overtaken on the way does not move the path back. What an end measured of
the path before belongs to the old address pair, and is dropped.

Nothing else announces a path, and none is closed: an end stops sending on a
path that stops delivering.

## 5. Frames

A frame is the plaintext of a data packet: one type byte, the fields of that
type, then padding of zero bytes to whatever length the sender wants the
packet to have. The padding is inside the encryption, so an observer sees
only the packet's length.

| type | name | fields after the type byte |
|---|---|---|
| 0x01 | DATA | `length u16 \| seq u32 \| data[length]` |
| 0x02 | FRAG | `message u16 \| seq u32 \| offset u16 \| total u16 \| length u16 \| data[length]` |
| 0x03 | KEEPALIVE | none, or `kind u8` and what the kind carries (5.6) |
| 0x04 | PROBEREQ | `round u32 \| n u8 \| n × (size u16 \| count u8)` |
| 0x05 | PROBE | `round u32 \| size u16` |
| 0x06 | SHAPECFG | `low u16 \| high u16 \| largest u16` |
| 0x07 | FECDATA | `generation u32 \| index u16 \| inner frame` |
| 0x08 | FECREPAIR | `generation u32 \| k u16 \| e u16 \| seed u32 \| coded[e]` |
| 0x09 | FECCFG | `repairs u16 \| loss u16 \| flags u8` |
| 0x0A | ACK | `path u8 \| counter u64 \| packets u64 \| bytes u64 \| received-at u64 \| held u32` |
| 0x0B | STATUS | `hop u8 \| round trip u16 \| loss u16 \| rate u32 \| low u16 \| high u16` |
| 0x0C | FECDATAR | `generation u32 \| index u16 \| inner length u16 \| inner frame \| repair generation u32 \| k u16 \| e u16 \| seed u32 \| coded[e]` |
| 0x0D | NACK | `n u8 \| n × (generation u32 \| have u16 \| try u8)` |
| 0x0E | KEM | `kind u8 \| n u8 \| index u8 \| seed u32 \| length u8 \| data[length]` |
| 0x0F | STREAM | `length u16 \| token u32 \| packet[length]`: one packet of the stream layer (bit 3), which acknowledges and repairs its own; `token` names the client's stream connection, which outlives any one session |
| 0x10 | PORTS | asked: `0 u8 \| carry u8`; answered: `n u8 \| n × port u16`, n from 1 to 64 (5.7) |

A receiver ignores a frame whose type it does not know.

### 5.1 Application data

One application datagram is carried as one DATA frame, or as several FRAG
frames when the sender wants smaller packets. `seq` numbers the application
datagrams of a session in the order they were sent, from 0, so that a
receiver may put them back in order; every fragment of one datagram carries
that datagram's `seq`. `message` tells the fragments of one datagram from
another's, `total` is the datagram's length and `offset` where this
fragment's data belongs in it.

The tunnel is a datagram service: it may lose, duplicate and reorder. It
never retransmits an application datagram as such.

### 5.2 Shaping the sizes

A path may drop datagrams whose length falls in some range. An end finds the
range on the way to it by asking for probes: PROBEREQ asks the peer to send
`count` PROBE frames padded so that the UDP payload is `size` bytes, for each
pair; `round` ties the probes to the request. The sizes that arrive are the
sizes that pass.

SHAPECFG then tells the peer what it found: do not send packets whose UDP
payload is from `low` to `high` bytes, and none above `largest`. Zeroes mean
no range. A sender keeps to the last SHAPECFG it received, by padding a
packet above the range or splitting its contents below it.

### 5.3 Error correction

Optional, and each direction is independent.

The sender groups application frames into **generations**. Each DATA or FRAG
frame of a generation is sent inside a FECDATA frame, with the generation's
number and the frame's index in it from 0. These are the generation's `k`
**sources**.

A **repair** is a combination of all `k` sources. Each source is first made
a symbol of `e` bytes: `length u16 || the source frame || zero bytes`, where
`e` is two more than the longest source of the generation. The repair's bytes
are

```
coded = c[0]·symbol[0] + c[1]·symbol[1] + ... + c[k-1]·symbol[k-1]
```

byte by byte in GF(256) with the polynomial x⁸+x⁴+x³+x²+1 (0x11D), and the
coefficients come from the repair's `seed`:

```
s = (seed << 1) | 1                      as a 64-bit integer
for i in 0 .. k-1:
    s ^= s << 13;  s ^= s >> 7;  s ^= s << 17        (64-bit, wrapping)
    c[i] = low byte of s, or 1 if that is 0
```

A receiver that holds any `k` of a generation's sources and repairs with
independent coefficients solves for the missing sources. FECREPAIR carries
one repair. FECDATAR carries a source and, in what would have been padding, a
repair of an earlier generation.

FECCFG is feedback: `repairs` is how many repairs per generation the sender
of the FECCFG asks its peer to add, `loss` the fraction of the peer's packets
it has seen lost, as a fraction of 65535. Flag bit 0 says that the sender of
the FECCFG answers NACKs. Bit 3 says that nothing of the peer's has been lost
for long: until a FECCFG without it, a peer that sends 16 packets and more in
the interval at which it closes generations may make them of up to 128
sources, with `repairs` each. Bit 1 says so too, of a path that has earned
more, and asks besides that a peer that sends fewer packets than that send
them as DATA, with no error correction. Bit 2 is on a FECCFG whose
sender has counted nothing of its peer's yet: the peer takes the other flags
and goes on adding the repairs it adds, or `repairs` if that is more. An end
that does not know bits 1 to 3 adds `repairs` to generations of its own size.

NACK asks for more: for each generation listed, the receiver holds `have`
symbols and cannot solve it yet. The peer answers with new repairs of that
generation, with seeds it has not used for it. `try` counts the receiver's
requests for that generation, so that a request duplicated on the path is
answered once.

### 5.4 Delivery reports

ACK reports what an end has received on one path:

- `counter`: the highest counter received on the path (the whole eight bytes
  as sent);
- `packets`, `bytes`: how many data packets it has received on the path in
  all, and their length in bytes (the packets of section 4, not counting the
  obfuscation of section 7);
- `received-at`: its clock when the packet with that counter arrived, in
  microseconds from a zero of its own choosing;
- `held`: microseconds between that arrival and the sending of this report.

A report is sent on the path it describes. Reports are optional on a session
with one path, and expected on a session with several: an end chooses the
paths it sends on by what the other reports of them. An end owes a report for
a path when a packet other than a report has arrived on it since its last
one; a report is counted in the totals but calls for no report itself, or two
idle ends would answer each other for ever. A KEEPALIVE does call for one,
which is how a path that carries nothing else is kept measured.

From a report a sender can take the round trip of the reported packet with
the receiver's delay removed, the delay on the way out alone (received-at
less its own sending time is that delay plus an unknown constant), the rate
at which the receiver is taking bytes, and the fraction of its packets that
arrive.

### 5.5 Status along a chain

STATUS carries one hop's measurements towards the client of a chain of
relays: `hop` counts the hops beyond the sender, `round trip` is in
milliseconds, `loss` a fraction of 65535, `rate` in kilobits per second, and
`low`/`high` the size range of 5.2 on that hop. A relay forwards a STATUS it
receives from further on with `hop` increased by one.

### 5.6 A session in place of another

A client that leaves a session for a new one with the same server, on a path
that still works (new source ports every so often; a local address that
changed), says so on the new session, so that the server does not have to
find out from what the client next happens to send. It sends a KEEPALIVE of
kind 2: `n u16 | packet[n]`, where `packet` is a packet of the old session,
sealed under the old session's keys as any of its packets is, whose one
frame is a KEEPALIVE of kind 1: `session u32`, the new session's ID.

A server that can open `packet` under the session it names, and finds the new
session's ID in it, and made both sessions under the same key, knows that one
client holds the keys of both. It gives the new session what was the
client's rather than the old session's: where it sends what is for the
client (the inner addresses of a client of a server of several; the upstream
socket of a relayed client, so that the service behind sees the same source
port), and how much error correction was asked for each way. A KEEPALIVE of
kind 1 means nothing outside one of kind 2. An end that does not know the
kinds reads either as a KEEPALIVE with no body, and the server learns of
the move as before.

### 5.7 The ports of a server, and a path's two ways

A server may listen on several UDP ports as one. Any of them takes a
handshake and the packets of any session; a packet is answered from the port
it came to. A client asks which they are with a PORTS frame whose first byte
is zero, and the server answers with a PORTS frame that lists them, the port
the session was made on among them. A server with one port lists that one. A
server that does not know the frame does not answer, and the client asks a
few times and no more.

A client told of several ports may open its further paths to any of them, and
may give a path another socket, to another port, while the session runs. The
routers between two hosts choose a flow's way by its two addresses and its
two ports, and choose again, elsewhere, for the way back: so a path's two
ways are measured apart, each by the end that sends on it (5.4: its loss as
the other end counts it, and its delay on the way out, not its round trip),
and each end sends its traffic on the paths that are best for its own
sending. The two ends need not use the same paths.

`carry` in the question is the most paths the client would have carry
traffic at once in each direction, 0 for no limit. A server that listed
several ports keeps to it in what it sends: with a limit, a path takes
another's place only when it is clearly better, and the client can tell the
paths that neither end uses, and give those other sockets.

## 6. The post-quantum exchange

On a session with the capability, immediately after the handshake:

1. The initiator makes an ML-KEM-768 key pair (FIPS 203) and sends the
   encapsulation key, 1184 bytes.
2. The responder encapsulates to it, obtaining a shared secret of 32 bytes
   and a ciphertext of 1088 bytes, and sends the ciphertext.
3. Each end computes

   ```
   prk2    = Extract(salt = chain, ikm = shared secret)
   h       = SHA-256(encapsulation key || ciphertext)
   key_c2s = Expand(prk2, "tsubasa key c2s pq v1|" || h)
   key_s2c = Expand(prk2, "tsubasa key s2c pq v1|" || h)
   ```

   and from then on seals with these keys, setting the key phase bit of
   section 4. Packet numbers start again from 0 under the new phase.

Until an end has the new keys it sends nothing but the exchange. On such a
session an end must refuse, in both directions and for the session's whole
life, any frame other than KEM under the handshake's keys, and any KEM frame
under the new keys.

Neither the key nor the ciphertext fits a datagram of the handshake's size,
and nothing is known about the path yet. So each is cut into pieces of 89
bytes, the last padded with zeroes — 14 for the key, 13 for the ciphertext —
and sent as KEM frames, each padded so that the packet is from 128 to 280
bytes, the length drawn for each frame as for a handshake datagram (3).
The pieces are the sources of one generation exactly as in 5.3 (so a repair's
symbol is 91 bytes) and travel with repairs, so that any 14, or 13, frames
that arrive rebuild the whole.

| kind | sent by | meaning |
|---|---|---|
| 1 | initiator | source `index` of `n` of the encapsulation key |
| 2 | initiator | a repair over its `n` sources, coefficients from `seed` |
| 3 | responder | source `index` of `n` of the ciphertext |
| 4 | responder | a repair over its `n` sources |
| 5 | initiator | the initiator holds `n` symbols of the ciphertext; `index` counts its requests |

The initiator drives the exchange. It sends the key's sources and as many
repairs, or up to four more, the number drawn. The responder, once it can
rebuild the key, sends the ciphertext's sources and as many repairs, or up to
four more. While the initiator has not the whole
ciphertext, it sends from time to time a kind 5 frame, and more symbols of
the key if it holds nothing of the ciphertext at all; the responder answers a
kind 5 frame it has not answered before (by `index`) with enough further
symbols of the ciphertext. When the initiator has the ciphertext it sends a
packet under the new keys at once; at the first such packet the responder may
forget the ciphertext.

Over a carrier that loses nothing (section 9), the repairs are omitted.

### What this exchange is for

The handshake's keys already mix in the pre-shared key, so a recorded session
cannot be read by breaking X25519 alone: the attacker also needs the
password. The exchange protects a recorded session against an attacker who
can break X25519 **and** later obtains the password, or held it all along
because several people share it. It does not authenticate anything by itself;
authentication remains the pre-shared key's.

## 7. Obfuscation

Optional, and both ends must be configured alike. Every UDP datagram of the
tunnel, handshake or data, is wrapped:

```
prefix[5] | nonce[12] | body
body = AES-256-CTR(key = SHA-256("tsubasa-obfs-v1" || 0x00 || psk),
                   counter block = nonce || 0x00000000) applied to the datagram
```

`nonce` is random for every datagram. The receiver discards the prefix
without looking at it; the sender fills it either with random bytes or with
what looks like the header of a TLS application-data record,
`0x17 0x03 0x03 | length u16`, where the length counts the nonce and body.
Which, the sender may change at any time.

This layer hides the session id and counter and gives every datagram a
uniform look. It is not what keeps the contents secret, and it does not
authenticate: the AEAD inside does both.

## 8. The QUIC look

Optional, in the obfuscation's place, over UDP, and both ends must be
configured alike. To someone watching the wire, a session opens as a
browser's QUIC handshake to a site the client names, and every packet after
is a QUIC short-header packet. To someone who sends the server something that
is not a handshake of this protocol, the server is that site (8.5).

This is a look and no more: nothing here is QUIC's key schedule, and the
security of a session is that of 8.1, which is this protocol's own.

### 8.1 The handshake in one round trip

A browser's first flight has room for an ML-KEM-768 encapsulation key, so the
handshake of section 3 and the exchange of section 6 are done at once. Four
values cross each way:

```
initiator -> responder   ephC[32], ek[1184], nonce[12], sealed
responder -> initiator   ephS[32], ct[1088], nonce[12], sealed
```

- `ephC`, `ephS` are fresh X25519 public keys; `ek` is a fresh ML-KEM-768
  encapsulation key and `ct` the ciphertext the responder encapsulates to it.
- The initiator's `sealed = AEAD(key = Expand(psk, "tsubasa-handshake-v1|" ||
  "tsubasa-hybrid-v1|init|" || ephC), nonce, plaintext, associated data =
  ephC || ek)`. Its plaintext is that of 3.1.
- The responder's `sealed = AEAD(key = Expand(psk, "tsubasa-handshake-v1|" ||
  "tsubasa-hybrid-v1|reply|" || ephC || ephS), nonce, plaintext, associated
  data = ephS || ct)`. Its plaintext is that of 3.2; a refusal is as in 3.4,
  with `ephS` and `ct` random.
- The timestamp and replay rules are those of 3.1, and an `ephC` is accepted
  once whichever handshake it came in.

Both sealed parts run to whatever length the carrier gives them, padded with
zeroes inside.

The session's keys are those the two-step way gives, by the same derivation:
the keys and `chain` of 3.5 with the post-quantum capability in the set
whatever was announced, then the step of section 6 with

```
h = SHA-256("tsubasa-hybrid-v1|" || ek || ct)
```

The session starts under the second keys, with the key phase bit set from its
first packet. Nothing is ever sent under the first keys, and an end must
refuse a packet under them. No KEM frame crosses.

### 8.2 How the handshake is carried

The initiator sends a TLS 1.3 ClientHello in QUIC version 1 Initial packets,
protected as RFC 9001 section 5 says, with keys from the destination
connection ID it drew. The reference implementation fills a ClientHello
captured from a browser, so that extensions, their order and their lengths
are the browser's, and sends it as the browser does: two datagrams of 1250
bytes, an 8-byte destination connection ID and no source connection ID.

- The key share for group `0x11ec` (X25519MLKEM768) is `ek || ephC`, and the
  key share for X25519 is `ephC` again.
- The `encrypted_client_hello` extension has its outer form: type 0, KDF 1,
  AEAD 1, a configuration id, an encapsulated key of 32 bytes and a payload.
  The payload is `nonce || sealed` and is 144, 176, 208 or 240 bytes long,
  the lengths a browser's placeholder for this extension takes.
- The server name is the site's.

The responder reassembles the ClientHello from the CRYPTO frames of the
Initial packets, in whatever order and however many times they arrive. If
the two key shares are there, the payload is of one of the four lengths and
the init authenticates, it answers with two datagrams:

1. An Initial packet, protected with the server's Initial keys for the same
   connection ID, that acknowledges the client's packets and carries a TLS
   1.3 ServerHello: the client's session id, the cipher suite chosen from the
   client's, and for group `0x11ec` the key share `ct || ephS`. Its source
   connection ID is 8 bytes the responder drew.
2. A Handshake packet (long header, type 2) that fills its datagram. Its
   payload is `nonce || sealed`. Its header is protected as QUIC protects
   one, the mask being AES-128 of a sample under

   ```
   Expand(psk, "tsubasa handshake hp|" || ephC || ephS)   (16 bytes)
   ```

   and its packet number is 0.

An initiator reads both in either order, checks the ServerHello as RFC 8446
sections 4.1.3 and 4.2 say a client must, and finishes as in 8.1. It ignores
a datagram that is not part of a genuine answer: on a path anyone can write
to, a forged ServerHello must not end a handshake that the genuine one,
arriving after, completes.

The header-protection key of the Handshake packet and the sealed reply both
need the password and nothing else that is secret: someone who holds the
password and watched the handshake can read the reply's fields (the session
id and the version). The session's keys they cannot derive: those need an
X25519 private key and the ML-KEM secret.

### 8.3 Loss

The flight is four datagrams where the handshake of section 3 is two, and all
four must arrive. An initiator that has no answer sends the same ClientHello
again in new Initial packets with the next packet numbers, as a QUIC client
does; the reference implementation waits 300 ms the first time and doubles
the wait, for five seconds. A responder that sees a flight it has answered
sends the same answer again, without accepting anything a second time. Either
end takes what one transmission lost from another. A responder sends an
address no more than three times the bytes that address has sent it.

### 8.4 Data packets

A data packet of section 4, `session id | counter | sealed`, goes on the wire
as

```
client to server:  first[1] | connection id[8] | masked[12] | sealed
server to client:  first[1] |                    masked[12] | sealed
```

- `first` has its top bit clear and the next set, as a QUIC short header has;
  its other six bits are random.
- `masked` is `session id || counter` XORed with the first twelve bytes of
  `AES-128(key = Expand(psk, "tsubasa quic data hp v1")[:16], block = the
  first sixteen bytes of sealed)`.
- `connection id` is the first eight bytes of `AES-128(key = Expand(psk,
  "tsubasa quic data cid v1")[:16], block = session id || path || eleven zero
  bytes)`, where `path` is the path field of the counter. It is the same for
  every packet of one path of a session and differs between paths. A server
  refuses a packet whose connection id is not the one its session id and path
  give.

A client's packets are 9 bytes longer than section 4's and a server's 1 byte
longer, where the obfuscation adds 17 to both. An end that shapes its
datagrams to exact lengths must count its own direction's.

Like the obfuscation, this hides the header from those without the password
and authenticates nothing; the AEAD inside does.

Handshake-inits of section 3 are not accepted on a wire with this look.

### 8.5 What is not a handshake of this protocol

A responder is configured with a real site that speaks HTTP/3. A flight it
does not answer (no hybrid key share, a payload of another length, an init
that does not authenticate, or anything else that begins as a QUIC connection
does) it carries to that site, datagram for datagram, from a socket of its
own per sender, and what the site answers it carries back. The sender
completes a handshake with the site and sees the site's certificate.

The responder keeps a QUIC server's limit towards such a sender (RFC 9000
section 8.1): until the sender's address is validated, it is sent no more
than three times the bytes it has sent. The responder holds none of the
site's keys, so it takes the address as validated when the sender sends a
packet to a connection ID of at least 8 bytes that the site chose, and that
the sender had not used before the site sent it. The site sent that ID to
the sender's address and nowhere else.

## 9. Other carriers

**A stream.** Over TCP, or TLS over TCP, each handshake datagram and each
data packet is sent as `length u16 | bytes`. Nothing else differs, except
that sizes need no shaping and the post-quantum exchange omits its repairs.

**TCP-shaped datagrams.** For paths that pass TCP and not UDP without
terminating it, each datagram travels as the payload of a segment that has a
TCP header: a three-way handshake first, then segments with advancing
sequence numbers. There is no retransmission and no flow control; it is the
UDP protocol under another header.

## 10. What version 1 does not promise

- Confidentiality of the fact that two hosts are talking, or of how much.
- That the handshake's construction has been reviewed by cryptographers
  outside the project. It has not. It is built only from the primitives named
  above, as implemented in the Go standard library and `golang.org/x/crypto`.
- Forward secrecy of the password itself: someone who records a handshake can
  test guesses of the password against it offline. Argon2id makes each guess
  cost 64 MiB and three passes; a long random password is still the defence.
