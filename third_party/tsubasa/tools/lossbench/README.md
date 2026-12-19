# lossbench

A lossy long path on one Linux machine, and the same transfers over it
through WireGuard and through tsubasa.

```sh
sudo tools/lossbench/lossbench.sh /path/to/tsubasa-tun [/path/to/yamabiko]
```

It makes three network namespaces: the two ends, and a router between them
whose interfaces delay, lose and limit what they send on (netem). Over that
path it runs, for each loss rate:

- a download cut off after a set time, its rate, and the bytes the sender put
  on the wire for each byte delivered;
- five 64 kB responses, and the median time of one;
- a UDP stream of 200 packets of 500 bytes a second, the share of it lost,
  and the bytes on the wire for each byte carried;

with no tunnel, through WireGuard (TCP with cubic, then with BBR), through
`tsubasa-tun` with error correction (the same two), and with TCP carried as
streams by yamabiko in proxy mode, when it is given.

It needs root, iproute2 with netem, WireGuard (the kernel's, and `wg`), curl
and python3. BBR is tried when the kernel has it (`modprobe tcp_bbr`, which
the script does and does not undo). The environment sets the rest: `LOSSES`
(percent each way; `"0 1 5 10 20"`), `DELAY` (ms each way; 60), `RATE`
(Mbit/s; 100), `SECS` (per download; 15), `WG` and `CURL` (the programs, where
they are not on `PATH`).

The loss is random and the same in both directions, which a real path's is
not; the two ends, the tunnels and netem share one machine's processors. It
says how the tunnels differ on such a path, not what a given path will do.
The README has a run of it.
