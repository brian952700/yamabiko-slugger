#!/usr/bin/env python3
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""pathbench: tsubasa over a real network path, arm against arm.

Builds the tree it is run from, puts tsubasa-server on one host and
tsubasa-client on another, and sends the same paced load through each arm in
turn (a tunnel configuration: plain, FEC, ...), round after round, so that
every arm sees the path at nearly the same time. A real path's loss changes
by the hour; only arms measured side by side can be compared, and a run is
compared with an earlier one by each arm's standing against the plain tunnel
of its own run, never by raw figures.

Two tunnels are two flows, and a path may treat flows differently by their
ports alone: on the path this was first run on, three identical plain tunnels
lost 14.8 %, 14.7 % and 9.0 %, round after round. Arms do not share a flow
yet, so read a difference between arms against the spread of one arm repeated
(-arms plain,plain#2,plain#3). portprobe.py measures that spread directly.

Everything remote runs as a transient systemd unit with a lifetime, on scratch
ports, in one scratch directory: a run that dies leaves nothing behind for
long, and touches nothing else on either host.

    python -u tools/pathbench/pathbench.py -config pathbench.json

The config (keep it out of the repository: it names your hosts) looks like
tools/pathbench/config.example.json. Results, and the binaries built for the
hosts, go under pathbench-results/ unless -results says elsewhere.
"""
import argparse
import datetime
import io
import json
import os
import secrets
import statistics
import subprocess
import sys
import tarfile
import time

BINARIES = ["tsubasa-server", "tsubasa-client", "lossprobe"]
COMMON = ["-obfs", "-obfs-prefix", "tls"]
# name -> flags given to both ends
ARMS = {
    "plain": [],
    "fec": ["-fec"],
    "fec-noharq": ["-fec", "-harq=false"],
}
UNIT = "tsu-pb"


def flags_of(arm):
    """An arm may be given more than once, as name#2, name#3: the same tunnel on
    another port, to see how much two identical tunnels differ on this path.
    name@N is the arm with N paths (the client's -paths N)."""
    return ARMS.get(arm.split("#")[0].split("@")[0])


def client_flags_of(arm):
    """What only the client is given: the number of paths."""
    name = arm.split("#")[0]
    return ["-paths", name.split("@")[1]] if "@" in name else []


def unit_of(arm):
    return arm.replace("#", "-").replace("@", "-p")
READY = "calibrated:"  # the client says so with -v, once its tunnel is up and the path probed


def log(msg):
    print(time.strftime("%H:%M:%S ") + msg, flush=True)


def run(argv, timeout, stdin=None, check=True):
    p = subprocess.run(argv, input=stdin, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("%s\n  exit %d: %s" % (" ".join(argv[:6]), p.returncode, p.stderr.decode("utf-8", "replace").strip()[-600:]))
    return p.stdout.decode("utf-8", "replace")


class Host:
    def __init__(self, cfg, ssh_options):
        self.argv = ["ssh", *ssh_options, *cfg["ssh"]]
        self.dir = cfg["dir"]

    def sh(self, script, timeout=60, stdin=None, check=True):
        return run([*self.argv, script], timeout, stdin, check)

    def upload(self, files):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for path in files:
                info = tar.gettarinfo(path, arcname=os.path.basename(path))
                info.mode = 0o755
                with open(path, "rb") as f:
                    tar.addfile(info, f)
        self.sh("mkdir -p %s && tar xzf - -C %s" % (self.dir, self.dir), timeout=300, stdin=buf.getvalue())

    def start(self, name, lifetime, argv, env=None):
        """Run argv from the scratch directory as a unit that stops by itself."""
        logf = "%s/%s.log" % (self.dir, name)
        setenv = "".join(" --setenv=%s=%s" % kv for kv in (env or {}).items())
        if argv[0].startswith("./"):  # systemd-run looks the executable up before it changes directory
            argv = [self.dir + argv[0][1:], *argv[1:]]
        self.sh("rm -f %s; systemd-run --quiet --collect --unit=%s -p RuntimeMaxSec=%d -p StandardOutput=file:%s "
                "-p StandardError=file:%s --working-directory=%s%s %s"
                % (logf, name, lifetime, logf, logf, self.dir, setenv, " ".join(argv)))

    def stop_all(self):
        # Only the units this tool starts: a wider pattern stops whatever else
        # on the host happens to share the prefix.
        self.sh("systemctl stop %s-echo '%s-srv-*' '%s-cli-*' 2>/dev/null; nft delete table inet tsu_pb 2>/dev/null; true" % (UNIT, UNIT, UNIT), check=False)


def build(outdir):
    os.makedirs(outdir, exist_ok=True)
    env = dict(os.environ, GOOS="linux", GOARCH="amd64", CGO_ENABLED="0")
    for name in BINARIES:
        p = subprocess.run(["go", "build", "-trimpath", "-o", os.path.join(outdir, name), "./cmd/" + name],
                           env=env, capture_output=True, timeout=600)
        if p.returncode != 0:
            raise RuntimeError("go build %s: %s" % (name, p.stderr.decode("utf-8", "replace")[-800:]))
    return [os.path.join(outdir, n) for n in BINARIES]


def git_state():
    commit = run(["git", "rev-parse", "--short", "HEAD"], 30).strip()
    dirty = bool(run(["git", "status", "--porcelain", "--untracked-files=no"], 30).strip())
    return commit, dirty


def counters(client, ports):
    """Wire packets and bytes per tunnel port, both ways, as the client host counts them."""
    out = client.sh("nft -j list table inet tsu_pb")
    got = {p: {"out_pkts": 0, "out_bytes": 0, "in_pkts": 0, "in_bytes": 0} for p in ports}
    for item in json.loads(out)["nftables"]:
        rule = item.get("rule")
        if not rule:
            continue
        port = way = ctr = None
        for e in rule["expr"]:
            if "match" in e and isinstance(e["match"]["left"], dict):
                field = e["match"]["left"].get("payload", {}).get("field")
                if field in ("dport", "sport"):
                    port, way = e["match"]["right"], ("out" if field == "dport" else "in")
            if "counter" in e:
                ctr = e["counter"]
        if port in got and ctr:
            got[port][way + "_pkts"], got[port][way + "_bytes"] = ctr["packets"], ctr["bytes"]
    return got


def summarise(rows, arms):
    """Per arm: pooled loss, medians of the rounds' latency percentiles, wire cost."""
    out = {}
    for arm in arms:
        rs = [r for r in rows if r["arm"] == arm]
        sent, lost = sum(r["probe"]["sent"] for r in rs), sum(r["probe"]["lost"] for r in rs)
        app = sum(r["probe"]["sent"] * r["probe"]["size"] for r in rs)
        wire = sum(r["wire"]["out_bytes"] for r in rs if r.get("wire"))
        out[arm] = {
            "rounds": len(rs), "sent": sent, "lost": lost,
            "loss_pct": 100.0 * lost / sent if sent else None,
            "lat_p50_ms": statistics.median(r["probe"]["lat_p50_ms"] for r in rs) if rs else None,
            "lat_p95_ms": statistics.median(r["probe"]["lat_p95_ms"] for r in rs) if rs else None,
            "lat_p99_ms": statistics.median(r["probe"]["lat_p99_ms"] for r in rs) if rs else None,
            "wire_per_app_byte": wire / app if app and wire else None,
        }
    base = out.get("plain", {}).get("loss_pct")
    for arm, s in out.items():
        s["loss_vs_plain"] = s["loss_pct"] / base if base and s["loss_pct"] is not None else None
    return out


def show(title, summary):
    print("\n%s" % title)
    print("  %-12s %7s %8s %9s %11s %8s %8s %8s %10s" % ("arm", "rounds", "sent", "lost", "loss", "p50 ms", "p95 ms", "p99 ms", "wire/app"))
    for arm, s in summary.items():
        f = lambda v, fmt: (fmt % v) if v is not None else "-"
        vs = "" if arm == "plain" or s["loss_vs_plain"] is None else "  (%.1f%% of plain's)" % (100 * s["loss_vs_plain"])
        print("  %-12s %7d %8d %9d %10s%% %8s %8s %8s %10s%s" % (
            arm, s["rounds"], s["sent"], s["lost"], f(s["loss_pct"], "%.3f"), f(s["lat_p50_ms"], "%.0f"),
            f(s["lat_p95_ms"], "%.0f"), f(s["lat_p99_ms"], "%.0f"), f(s["wire_per_app_byte"], "%.3f"), vs))


def previous(results_dir, profile, arms, this_file):
    """The most recent earlier run with the same load and arms."""
    best = None
    for name in sorted(os.listdir(results_dir)):
        path = os.path.join(results_dir, name)
        if not name.endswith(".jsonl") or os.path.abspath(path) == os.path.abspath(this_file):
            continue
        rows = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
        if rows and rows[0]["profile"] == profile and sorted({r["arm"] for r in rows}) == sorted(arms):
            best = (name, rows)
    return best


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-config", required=True)
    ap.add_argument("-arms", default="plain,fec,fec-noharq", help="comma-separated, from: " + ", ".join(ARMS) + "; name#2 repeats an arm")
    ap.add_argument("-rounds", type=int, required=True, help="times each arm is measured")
    ap.add_argument("-rate", type=float, required=True, help="datagrams per second")
    ap.add_argument("-size", type=int, required=True, help="datagram size, bytes")
    ap.add_argument("-duration", type=int, required=True, help="seconds of load per arm per round")
    ap.add_argument("-results", default="pathbench-results", help="directory for the result files (and the binaries built, in bin/)")
    args = ap.parse_args()

    arms = args.arms.split(",")
    for a in arms:
        if flags_of(a) is None:
            sys.exit("unknown arm %r" % a)
    cfg = json.load(open(args.config, encoding="utf-8"))
    client, server = Host(cfg["client"], cfg["ssh_options"]), Host(cfg["server"], cfg["ssh_options"])
    base, addr = cfg["base_port"], cfg["server"]["address"]
    echo_port = base + 99
    sport = {a: base + i for i, a in enumerate(arms)}
    lport = {a: base + 20 + i for i, a in enumerate(arms)}
    profile = {"rate": args.rate, "size": args.size, "duration_s": args.duration}
    commit, dirty = git_state()
    lifetime = 120 + args.rounds * len(arms) * (args.duration + 15)
    password = secrets.token_hex(16)

    log("building %s%s" % (commit, " (with uncommitted changes)" if dirty else ""))
    files = build(os.path.join(args.results, "bin"))
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    os.makedirs(args.results, exist_ok=True)
    out_path = os.path.join(args.results, "%s-%s%s.jsonl" % (stamp, commit, "-dirty" if dirty else ""))
    rows = []
    try:
        for h in (client, server):
            h.stop_all()
            h.upload(files)
        log("starting %d tunnels" % len(arms))
        server.start(UNIT + "-echo", lifetime, ["./lossprobe", "-mode", "echo", "-listen", "127.0.0.1:%d" % echo_port])
        env = {"TSUBASA_PASSWORD": password}
        for a in arms:
            server.start("%s-srv-%s" % (UNIT, unit_of(a)), lifetime, ["./tsubasa-server", "-listen", ":%d" % sport[a], "-upstream",
                                                               "127.0.0.1:%d" % echo_port, "-v", *COMMON, *flags_of(a)], env)
        nft = ["nft add table inet tsu_pb", "nft 'add chain inet tsu_pb out { type filter hook output priority 0; }'",
               "nft 'add chain inet tsu_pb in { type filter hook input priority 0; }'"]
        for a in arms:
            nft.append("nft add rule inet tsu_pb out ip daddr %s udp dport %d counter" % (addr, sport[a]))
            nft.append("nft add rule inet tsu_pb in ip saddr %s udp sport %d counter" % (addr, sport[a]))
        client.sh(" && ".join(nft))
        for a in arms:
            client.start("%s-cli-%s" % (UNIT, unit_of(a)), lifetime, ["./tsubasa-client", "-listen", "127.0.0.1:%d" % lport[a], "-server",
                                                               "%s:%d" % (addr, sport[a]), "-v", *COMMON, *flags_of(a), *client_flags_of(a)], env)
        deadline = time.time() + 60
        waiting = set(arms)
        while waiting and time.time() < deadline:
            time.sleep(3)
            for a in sorted(waiting):
                if READY in client.sh("cat %s/%s-cli-%s.log 2>/dev/null; true" % (client.dir, UNIT, unit_of(a))):
                    waiting.discard(a)
        if waiting:
            raise RuntimeError("no tunnel after 60 s for: %s (see %s-cli-*.log on the client host)" % (", ".join(sorted(waiting)), UNIT))

        with open(out_path, "w", encoding="utf-8") as out:
            for rnd in range(args.rounds):
                order = arms[rnd % len(arms):] + arms[:rnd % len(arms)]  # no arm always goes first
                for a in order:
                    before = counters(client, sport.values())[sport[a]]
                    raw = client.sh("cd %s && ./lossprobe -mode send -target 127.0.0.1:%d -rate %g -size %d -duration %ds -drain 3s -json"
                                    % (client.dir, lport[a], args.rate, args.size, args.duration), timeout=args.duration + 60)
                    probe = json.loads(raw.strip().splitlines()[-1])
                    after = counters(client, sport.values())[sport[a]]
                    row = {"time": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"), "commit": commit, "dirty": dirty,
                           "round": rnd + 1, "arm": a, "flags": COMMON + flags_of(a), "profile": profile, "probe": probe,
                           "wire": {k: after[k] - before[k] for k in after}}
                    rows.append(row)
                    out.write(json.dumps(row) + "\n")
                    out.flush()
                    log("round %d %-11s lost %5d/%d (%.2f%%)  p50 %.0f  p99 %.0f ms" % (
                        rnd + 1, a, probe["lost"], probe["sent"], probe["loss_pct"], probe["lat_p50_ms"], probe["lat_p99_ms"]))
    finally:
        for h in (client, server):
            try:
                h.stop_all()
            except Exception as e:  # report, and still stop the other host
                log("cleanup on %s failed: %s" % (h.argv[-1], e))

    show("this run: %s%s, %g datagrams/s of %d B, %d s x %d rounds" % (commit, " (dirty)" if dirty else "", args.rate, args.size, args.duration, args.rounds),
         summarise(rows, arms))
    prev = previous(args.results, profile, arms, out_path)
    if prev:
        show("previous run with this load and these arms: %s" % prev[0], summarise(prev[1], arms))
    print("\nresults: %s" % out_path)


if __name__ == "__main__":
    main()
