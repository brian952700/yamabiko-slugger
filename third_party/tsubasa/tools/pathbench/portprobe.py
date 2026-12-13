#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""portprobe: do flows that differ only in source port share their losses?

A network that balances load by flow sends two UDP flows between the same two
hosts over different links when their ports differ. This sends the same
numbered datagram from PORTS sockets at the same instants to an echo, and
reports per port how much came back and how fast, and for every pair of ports
how often both lost the same number -- against how often they would if their
losses had nothing to do with each other.

    server:  portprobe.py echo  PORT TOKEN LIFETIME_S
    client:  portprobe.py probe HOST PORT TOKEN PORTS RATE SECONDS [FIRST_SOURCE_PORT]

The echo answers only datagrams that start with TOKEN, and stops by itself.
RATE is datagrams a second on each port. With FIRST_SOURCE_PORT the sockets are
bound to that port and the ones after it, so that a later run probes the same
flows again. Prints one JSON object.
"""
import json
import select
import socket
import sys
import time

SIZE = 120


def echo(port, token, lifetime):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("0.0.0.0", port))
    s.settimeout(1.0)
    end = time.monotonic() + lifetime
    while time.monotonic() < end:
        try:
            data, peer = s.recvfrom(2048)
        except socket.timeout:
            continue
        if data.startswith(token):
            s.sendto(data, peer)


def probe(host, port, token, ports, rate, seconds, first=0):
    socks = []
    for k in range(ports):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        if first:
            s.bind(("0.0.0.0", first + k))
        s.connect((host, port))
        s.setblocking(False)
        socks.append(s)
    index = {s.fileno(): i for i, s in enumerate(socks)}
    by_fd = {s.fileno(): s for s in socks}
    count = int(rate * seconds)
    sent_at = [0.0] * count
    rtt = [[None] * count for _ in socks]  # ms, or None if it never came back
    pad = b"x" * (SIZE - len(token) - 12)

    def drain(until):
        while True:
            left = until - time.monotonic()
            ready, _, _ = select.select(socks, [], [], max(left, 0))
            if not ready:
                return
            now = time.monotonic()
            for s in ready:
                try:
                    data = s.recv(2048)
                except OSError:
                    continue
                try:
                    seq = int(data[len(token):len(token) + 12])
                except ValueError:
                    continue
                i = index[s.fileno()]
                if 0 <= seq < count and rtt[i][seq] is None:
                    rtt[i][seq] = (now - sent_at[seq]) * 1000

    start = time.monotonic()
    for seq in range(count):
        drain(start + seq / rate)
        sent_at[seq] = time.monotonic()
        msg = token + b"%012d" % seq + pad
        for s in socks:
            try:
                s.send(msg)
            except OSError:
                pass
    drain(time.monotonic() + 3.0)

    lost = [[r is None for r in row] for row in rtt]
    per_port = []
    for i, s in enumerate(socks):
        got = sorted(r for r in rtt[i] if r is not None)
        per_port.append({
            "source_port": s.getsockname()[1],
            "loss_pct": 100.0 * sum(lost[i]) / count,
            "rtt_min_ms": got[0] if got else None,
            "rtt_median_ms": got[len(got) // 2] if got else None,
            "rtt_p99_ms": got[len(got) * 99 // 100] if got else None,
        })
    pairs = []
    for i in range(ports):
        for j in range(i + 1, ports):
            both = sum(1 for a, b in zip(lost[i], lost[j]) if a and b)
            pi, pj = sum(lost[i]) / count, sum(lost[j]) / count
            pairs.append({"a": i, "b": j, "both_lost_pct": 100.0 * both / count, "if_unrelated_pct": 100.0 * pi * pj})
    n_lost = [sum(1 for i in range(ports) if lost[i][seq]) for seq in range(count)]
    hist = {str(k): n_lost.count(k) for k in range(ports + 1) if n_lost.count(k)}
    for s in by_fd.values():
        s.close()
    print(json.dumps({"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "ports": ports, "rate": rate, "seconds": seconds, "size": SIZE, "numbers_sent": count,
                      "per_port": per_port, "pairs": pairs, "numbers_by_ports_that_lost_them": hist}))


def main():
    a = sys.argv[1:]
    if len(a) == 4 and a[0] == "echo":
        echo(int(a[1]), a[2].encode(), float(a[3]))
    elif len(a) in (7, 8) and a[0] == "probe":
        probe(a[1], int(a[2]), a[3].encode(), int(a[4]), float(a[5]), float(a[6]), int(a[7]) if len(a) == 8 else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
