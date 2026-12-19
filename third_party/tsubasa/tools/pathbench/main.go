// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command pathbench: tsubasa over a real network path, arm against arm.
//
// Builds the tree it is run from, puts tsubasa-server on one host and
// tsubasa-client on another, and sends the same paced load through each arm
// in turn (a tunnel configuration: plain, FEC, ...), round after round, so
// that every arm sees the path at nearly the same time. A real path's loss
// changes by the hour; only arms measured side by side can be compared, and a
// run is compared with an earlier one by each arm's standing against the
// plain tunnel of its own run, never by raw figures.
//
// Two tunnels are two flows, and a path may treat flows differently by their
// ports alone: on the path this was first run on, three identical plain
// tunnels lost 14.8 %, 14.7 % and 9.0 %, round after round. Arms do not share
// a flow yet, so read a difference between arms against the spread of one arm
// repeated (-arms plain,plain#2,plain#3). portprobe, beside this, measures
// that spread directly.
//
// Everything remote runs as a transient systemd unit with a lifetime, on
// scratch ports, in one scratch directory: a run that dies leaves nothing
// behind for long, and touches nothing else on either host.
//
//	go run ./tools/pathbench -config pathbench.json -rounds 6 -rate 200 -size 400 -duration 30
//
// The config (keep it out of the repository: it names your hosts) looks like
// tools/pathbench/config.example.json. Results, and the binaries built for
// the hosts, go under pathbench-results/ unless -results says elsewhere.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	binaries = []string{"tsubasa-server", "tsubasa-client", "lossprobe"}
	obfs     = []string{"-obfs", "-obfs-prefix", "tls"}
	// name -> flags given to both ends
	armFlags = map[string][]string{
		"plain":      {},
		"fec":        {"-fec"},
		"fec-noharq": {"-fec", "-harq=false"},
		// the same tunnels under the QUIC look, in the obfuscation's place
		"quic":     {},
		"quic-fec": {"-fec"},
	}
)

const (
	unit  = "tsu-pb"
	ready = "calibrated:" // the client says so with -v, once its tunnel is up and the path probed
)

// An arm may be given more than once, as name#2, name#3: the same tunnel on
// another port, to see how much two identical tunnels differ on this path.
// name@N is the arm with N paths (the client's -paths N). name+N is the arm
// with its server on N ports, 2 to 8 (-listen :FIRST-LAST), whose client
// then looks for the flows that lose least each way: name@N+M#2 has all three.
func kind(arm string) string {
	arm, _, _ = strings.Cut(arm, "#")
	arm, _, _ = strings.Cut(arm, "+")
	arm, _, _ = strings.Cut(arm, "@")
	return arm
}

// clientFlagsOf is what only the client is given: the number of paths.
func clientFlagsOf(arm string) []string {
	arm, _, _ = strings.Cut(arm, "#")
	arm, _, _ = strings.Cut(arm, "+")
	if _, paths, ok := strings.Cut(arm, "@"); ok {
		return []string{"-paths", paths}
	}
	return nil
}

// portsOf is how many ports the arm's server listens on.
func portsOf(arm string) int {
	arm, _, _ = strings.Cut(arm, "#")
	if _, n, ok := strings.Cut(arm, "+"); ok {
		if v, err := strconv.Atoi(n); err == nil && v >= 2 && v <= 8 {
			return v
		}
	}
	return 1
}

type config struct {
	SSHOptions []string `json:"ssh_options"`
	Client     hostCfg  `json:"client"`
	Server     hostCfg  `json:"server"`
	BasePort   int      `json:"base_port"`
	Look       *struct {
		Name string `json:"name"`
		Site string `json:"site"`
	} `json:"look"`
}

type hostCfg struct {
	SSH     []string `json:"ssh"`
	Dir     string   `json:"dir"`
	Address string   `json:"address"`
}

// wireOf is how the arm's wire is shaped, as flags for one end: obfuscated,
// or for the quic arms the QUIC look, whose site and name come from the
// config's "look".
func wireOf(arm string, cfg *config, server bool) ([]string, error) {
	if !strings.HasPrefix(kind(arm), "quic") {
		return obfs, nil
	}
	if cfg.Look == nil {
		return nil, fmt.Errorf(`arm %q needs "look": {"name": ..., "site": "host:port"} in the config`, arm)
	}
	if server {
		return []string{"-look", "quic", "-look-site", cfg.Look.Site}, nil
	}
	return []string{"-look", "quic", "-look-name", cfg.Look.Name}, nil
}

func unitOf(arm string) string {
	return strings.NewReplacer("#", "-", "@", "-p", "+", "-n").Replace(arm)
}

func logf(format string, a ...any) {
	fmt.Printf(time.Now().Format("15:04:05 ")+format+"\n", a...)
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// run gives what argv wrote; with check, an exit other than 0 is an error.
func run(ctx context.Context, argv []string, timeout time.Duration, stdin []byte, check bool) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out, errOut bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(stdin), &out, &errOut
	if err := cmd.Run(); err != nil && check {
		return "", fmt.Errorf("%s\n  %v: %s", strings.Join(argv[:min(6, len(argv))], " "), err, tail(strings.TrimSpace(errOut.String()), 600))
	}
	return out.String(), nil
}

type host struct {
	argv []string
	dir  string
}

func (h *host) sh(ctx context.Context, script string, timeout time.Duration, stdin []byte, check bool) (string, error) {
	return run(ctx, append(append([]string{}, h.argv...), script), timeout, stdin, check)
}

func (h *host) upload(ctx context.Context, files []string) error {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, path := range files {
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := tw.WriteHeader(&tar.Header{Name: filepath.Base(path), Mode: 0o755, Size: int64(len(b)), ModTime: time.Now()}); err != nil {
			return err
		}
		tw.Write(b)
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		return err
	}
	_, err := h.sh(ctx, fmt.Sprintf("mkdir -p %s && tar xzf - -C %s", h.dir, h.dir), 5*time.Minute, buf.Bytes(), true)
	return err
}

// start runs argv from the scratch directory as a unit that stops by itself.
func (h *host) start(ctx context.Context, name string, lifetime int, argv []string, env map[string]string) error {
	log := h.dir + "/" + name + ".log"
	setenv := ""
	for k, v := range env {
		setenv += " --setenv=" + k + "=" + v
	}
	if strings.HasPrefix(argv[0], "./") { // systemd-run looks the executable up before it changes directory
		argv = append([]string{h.dir + argv[0][1:]}, argv[1:]...)
	}
	_, err := h.sh(ctx, fmt.Sprintf("rm -f %s; systemd-run --quiet --collect --unit=%s -p RuntimeMaxSec=%d -p StandardOutput=file:%s "+
		"-p StandardError=file:%s --working-directory=%s%s %s", log, name, lifetime, log, log, h.dir, setenv, strings.Join(argv, " ")), time.Minute, nil, true)
	return err
}

func (h *host) stopAll(ctx context.Context) error {
	// Only the units this tool starts: a wider pattern stops whatever else on
	// the host happens to share the prefix.
	_, err := h.sh(ctx, fmt.Sprintf("systemctl stop %s-echo '%s-srv-*' '%s-cli-*' 2>/dev/null; nft delete table inet tsu_pb 2>/dev/null; true", unit, unit, unit), time.Minute, nil, false)
	return err
}

func build(ctx context.Context, outdir string) ([]string, error) {
	if err := os.MkdirAll(outdir, 0o755); err != nil {
		return nil, err
	}
	var files []string
	for _, name := range binaries {
		ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-o", filepath.Join(outdir, name), "./cmd/"+name)
		cmd.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED=0")
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return nil, fmt.Errorf("go build %s: %v: %s", name, err, tail(string(out), 800))
		}
		files = append(files, filepath.Join(outdir, name))
	}
	return files, nil
}

func gitState(ctx context.Context) (commit string, dirty bool, err error) {
	commit, err = run(ctx, []string{"git", "rev-parse", "--short", "HEAD"}, 30*time.Second, nil, true)
	if err != nil {
		return "", false, err
	}
	changed, err := run(ctx, []string{"git", "status", "--porcelain", "--untracked-files=no"}, 30*time.Second, nil, true)
	return strings.TrimSpace(commit), strings.TrimSpace(changed) != "", err
}

type wire struct {
	OutPkts  int64 `json:"out_pkts"`
	OutBytes int64 `json:"out_bytes"`
	InPkts   int64 `json:"in_pkts"`
	InBytes  int64 `json:"in_bytes"`
}

// counters reads from nft's listing of the table, as JSON, the wire packets
// and bytes per tunnel port, both ways, as the client host counts them.
func counters(listing []byte) (map[int]wire, error) {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Expr []struct {
					Match *struct {
						Left  json.RawMessage `json:"left"`
						Right json.RawMessage `json:"right"`
					} `json:"match"`
					Counter *struct {
						Packets int64 `json:"packets"`
						Bytes   int64 `json:"bytes"`
					} `json:"counter"`
				} `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(listing, &doc); err != nil {
		return nil, fmt.Errorf("nft's listing: %v", err)
	}
	got := map[int]wire{}
	for _, item := range doc.Nftables {
		if item.Rule == nil {
			continue
		}
		port, field := 0, ""
		for _, e := range item.Rule.Expr {
			if e.Match != nil {
				var left struct {
					Payload struct {
						Field string `json:"field"`
					} `json:"payload"`
				}
				var right int
				if json.Unmarshal(e.Match.Left, &left) == nil && json.Unmarshal(e.Match.Right, &right) == nil &&
					(left.Payload.Field == "dport" || left.Payload.Field == "sport") {
					port, field = right, left.Payload.Field
				}
			}
			if e.Counter != nil && port != 0 {
				w := got[port]
				if field == "dport" {
					w.OutPkts, w.OutBytes = e.Counter.Packets, e.Counter.Bytes
				} else {
					w.InPkts, w.InBytes = e.Counter.Packets, e.Counter.Bytes
				}
				got[port] = w
			}
		}
	}
	return got, nil
}

type profile struct {
	Rate     float64 `json:"rate"`
	Size     int     `json:"size"`
	Duration int     `json:"duration_s"`
}

// What of lossprobe's report is read here; the whole of it is kept in the row.
type probe struct {
	Size   int     `json:"size"`
	Sent   int64   `json:"sent"`
	Lost   int64   `json:"lost"`
	Loss   float64 `json:"loss_pct"`
	LatP50 float64 `json:"lat_p50_ms"`
	LatP95 float64 `json:"lat_p95_ms"`
	LatP99 float64 `json:"lat_p99_ms"`
}

type row struct {
	Time    string          `json:"time"`
	Commit  string          `json:"commit"`
	Dirty   bool            `json:"dirty"`
	Round   int             `json:"round"`
	Arm     string          `json:"arm"`
	Flags   []string        `json:"flags"`
	Profile profile         `json:"profile"`
	Probe   json.RawMessage `json:"probe"`
	Wire    *wire           `json:"wire"`

	probe probe
}

type summary struct {
	rounds                 int
	sent, lost             int64
	loss, p50, p95, p99    *float64
	wirePerApp, lossVsBase *float64
}

func median(v []float64) *float64 {
	if len(v) == 0 {
		return nil
	}
	sort.Float64s(v)
	m := v[len(v)/2]
	if len(v)%2 == 0 {
		m = (v[len(v)/2-1] + m) / 2
	}
	return &m
}

// summarise gives per arm the pooled loss, the medians of the rounds'
// latency percentiles and the wire cost.
func summarise(rows []row, arms []string) map[string]*summary {
	out := map[string]*summary{}
	for _, arm := range arms {
		s := &summary{}
		var p50, p95, p99 []float64
		var app, wireBytes int64
		for _, r := range rows {
			if r.Arm != arm {
				continue
			}
			s.rounds++
			s.sent += r.probe.Sent
			s.lost += r.probe.Lost
			app += r.probe.Sent * int64(r.probe.Size)
			if r.Wire != nil {
				wireBytes += r.Wire.OutBytes
			}
			p50, p95, p99 = append(p50, r.probe.LatP50), append(p95, r.probe.LatP95), append(p99, r.probe.LatP99)
		}
		if s.sent > 0 {
			loss := 100 * float64(s.lost) / float64(s.sent)
			s.loss = &loss
		}
		s.p50, s.p95, s.p99 = median(p50), median(p95), median(p99)
		if app > 0 && wireBytes > 0 {
			w := float64(wireBytes) / float64(app)
			s.wirePerApp = &w
		}
		out[arm] = s
	}
	if base := out["plain"]; base != nil && base.loss != nil && *base.loss != 0 {
		for _, s := range out {
			if s.loss != nil {
				v := *s.loss / *base.loss
				s.lossVsBase = &v
			}
		}
	}
	return out
}

func show(title string, sum map[string]*summary, arms []string) {
	f := func(v *float64, format string) string {
		if v == nil {
			return "-"
		}
		return fmt.Sprintf(format, *v)
	}
	fmt.Printf("\n%s\n", title)
	fmt.Printf("  %-12s %7s %8s %9s %11s %8s %8s %8s %10s\n", "arm", "rounds", "sent", "lost", "loss", "p50 ms", "p95 ms", "p99 ms", "wire/app")
	for _, arm := range arms {
		s, vs := sum[arm], ""
		if arm != "plain" && s.lossVsBase != nil {
			vs = fmt.Sprintf("  (%.1f%% of plain's)", 100**s.lossVsBase)
		}
		fmt.Printf("  %-12s %7d %8d %9d %10s%% %8s %8s %8s %10s%s\n", arm, s.rounds, s.sent, s.lost, f(s.loss, "%.3f"),
			f(s.p50, "%.0f"), f(s.p95, "%.0f"), f(s.p99, "%.0f"), f(s.wirePerApp, "%.3f"), vs)
	}
}

func readRows(path string) []row {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var rows []row
	for _, line := range strings.Split(string(b), "\n") {
		var r row
		if strings.TrimSpace(line) == "" || json.Unmarshal([]byte(line), &r) != nil || json.Unmarshal(r.Probe, &r.probe) != nil {
			continue
		}
		rows = append(rows, r)
	}
	return rows
}

// previous is the most recent earlier run with the same load and arms.
func previous(dir string, p profile, arms []string, thisFile string) (string, []row) {
	want := append([]string{}, arms...)
	sort.Strings(want)
	entries, _ := os.ReadDir(dir) // sorted by name, which begins with the time
	var name string
	var best []row
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".jsonl") || e.Name() == filepath.Base(thisFile) {
			continue
		}
		rows := readRows(filepath.Join(dir, e.Name()))
		if len(rows) == 0 || rows[0].Profile != p {
			continue
		}
		seen := map[string]bool{}
		var have []string
		for _, r := range rows {
			if !seen[r.Arm] {
				seen[r.Arm] = true
				have = append(have, r.Arm)
			}
		}
		sort.Strings(have)
		if strings.Join(have, ",") == strings.Join(want, ",") {
			name, best = e.Name(), rows
		}
	}
	return name, best
}

func main() {
	configPath := flag.String("config", "", "the hosts and ports (see config.example.json)")
	armList := flag.String("arms", "plain,fec,fec-noharq", "comma-separated, from: plain, fec, fec-noharq, quic, quic-fec; name#2 repeats an arm, name@N gives it N paths, name+N puts its server on N ports (2 to 8)")
	rounds := flag.Int("rounds", 0, "times each arm is measured")
	rate := flag.Float64("rate", 0, "datagrams per second")
	size := flag.Int("size", 0, "datagram size, bytes")
	duration := flag.Int("duration", 0, "seconds of load per arm per round")
	results := flag.String("results", "pathbench-results", "directory for the result files (and the binaries built, in bin/)")
	flag.Parse()
	// What shapes the result has no default: a run says its load.
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for _, name := range []string{"config", "rounds", "rate", "size", "duration"} {
		if !given[name] {
			fmt.Fprintf(os.Stderr, "pathbench: -%s is required\n", name)
			flag.Usage()
			os.Exit(2)
		}
	}
	fail := func(err error) {
		if err != nil {
			fmt.Fprintln(os.Stderr, "pathbench:", err)
			os.Exit(1)
		}
	}

	arms := strings.Split(*armList, ",")
	for _, a := range arms {
		if _, ok := armFlags[kind(a)]; !ok {
			fail(fmt.Errorf("unknown arm %q", a))
		}
	}
	var cfg config
	b, err := os.ReadFile(*configPath)
	fail(err)
	fail(json.Unmarshal(b, &cfg))
	for _, a := range arms {
		_, err := wireOf(a, &cfg, false)
		fail(err)
	}
	ssh := func(h hostCfg) *host {
		return &host{argv: append(append([]string{"ssh"}, cfg.SSHOptions...), h.SSH...), dir: h.Dir}
	}
	client, server := ssh(cfg.Client), ssh(cfg.Server)
	addr, echoPort := cfg.Server.Address, cfg.BasePort+99
	sport, lport := map[string]int{}, map[string]int{}
	for i, a := range arms {
		sport[a], lport[a] = cfg.BasePort+i, cfg.BasePort+20+i
		if portsOf(a) > 1 { // a range of its own, eight wide, above the single ports
			sport[a] = cfg.BasePort + 40 + 8*i
		}
	}
	load := profile{Rate: *rate, Size: *size, Duration: *duration}
	lifetime := 120 + *rounds*len(arms)*(*duration+15)
	secret := make([]byte, 16)
	rand.Read(secret)
	env := map[string]string{"TSUBASA_PASSWORD": hex.EncodeToString(secret)}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	commit, dirty, err := gitState(ctx)
	fail(err)
	mark := ""
	if dirty {
		mark = " (with uncommitted changes)"
	}
	logf("building %s%s", commit, mark)
	files, err := build(ctx, filepath.Join(*results, "bin"))
	fail(err)
	suffix := ""
	if dirty {
		suffix = "-dirty"
	}
	outPath := filepath.Join(*results, fmt.Sprintf("%s-%s%s.jsonl", time.Now().UTC().Format("20060102T150405Z"), commit, suffix))

	var rows []row
	measure := func() error {
		for _, h := range []*host{client, server} {
			h.stopAll(ctx)
			if err := h.upload(ctx, files); err != nil {
				return err
			}
		}
		logf("starting %d tunnels", len(arms))
		if err := server.start(ctx, unit+"-echo", lifetime, []string{"./lossprobe", "-mode", "echo", "-listen", fmt.Sprintf("127.0.0.1:%d", echoPort)}, nil); err != nil {
			return err
		}
		ends := func(a string, isServer bool, head ...string) []string {
			w, _ := wireOf(a, &cfg, isServer)
			return append(append(append(head, "-v"), w...), armFlags[kind(a)]...)
		}
		for _, a := range arms {
			listen := fmt.Sprintf(":%d", sport[a])
			if n := portsOf(a); n > 1 {
				listen = fmt.Sprintf(":%d-%d", sport[a], sport[a]+n-1)
			}
			argv := ends(a, true, "./tsubasa-server", "-listen", listen, "-upstream", fmt.Sprintf("127.0.0.1:%d", echoPort))
			if err := server.start(ctx, unit+"-srv-"+unitOf(a), lifetime, argv, env); err != nil {
				return err
			}
		}
		nft := []string{"nft add table inet tsu_pb", "nft 'add chain inet tsu_pb out { type filter hook output priority 0; }'",
			"nft 'add chain inet tsu_pb in { type filter hook input priority 0; }'"}
		for _, a := range arms {
			for p := sport[a]; p < sport[a]+portsOf(a); p++ {
				nft = append(nft, fmt.Sprintf("nft add rule inet tsu_pb out ip daddr %s udp dport %d counter", addr, p),
					fmt.Sprintf("nft add rule inet tsu_pb in ip saddr %s udp sport %d counter", addr, p))
			}
		}
		if _, err := client.sh(ctx, strings.Join(nft, " && "), time.Minute, nil, true); err != nil {
			return err
		}
		for _, a := range arms {
			argv := append(ends(a, false, "./tsubasa-client", "-listen", fmt.Sprintf("127.0.0.1:%d", lport[a]), "-server", fmt.Sprintf("%s:%d", addr, sport[a])), clientFlagsOf(a)...)
			if err := client.start(ctx, unit+"-cli-"+unitOf(a), lifetime, argv, env); err != nil {
				return err
			}
		}
		waiting := map[string]bool{}
		for _, a := range arms {
			waiting[a] = true
		}
		for deadline := time.Now().Add(time.Minute); len(waiting) > 0 && time.Now().Before(deadline) && ctx.Err() == nil; {
			time.Sleep(3 * time.Second)
			for a := range waiting {
				said, err := client.sh(ctx, fmt.Sprintf("cat %s/%s-cli-%s.log 2>/dev/null; true", client.dir, unit, unitOf(a)), time.Minute, nil, true)
				if err != nil {
					return err
				}
				if strings.Contains(said, ready) {
					delete(waiting, a)
				}
			}
		}
		if len(waiting) > 0 {
			var names []string
			for a := range waiting {
				names = append(names, a)
			}
			sort.Strings(names)
			return fmt.Errorf("no tunnel after 60 s for: %s (see %s-cli-*.log on the client host)", strings.Join(names, ", "), unit)
		}

		out, err := os.Create(outPath)
		if err != nil {
			return err
		}
		defer out.Close()
		count := func(a string) (wire, error) {
			listing, err := client.sh(ctx, "nft -j list table inet tsu_pb", time.Minute, nil, true)
			if err != nil {
				return wire{}, err
			}
			got, err := counters([]byte(listing))
			var sum wire // over the arm's ports
			for p := sport[a]; p < sport[a]+portsOf(a); p++ {
				w := got[p]
				sum.OutPkts, sum.OutBytes, sum.InPkts, sum.InBytes = sum.OutPkts+w.OutPkts, sum.OutBytes+w.OutBytes, sum.InPkts+w.InPkts, sum.InBytes+w.InBytes
			}
			return sum, err
		}
		for rnd := 0; rnd < *rounds; rnd++ {
			first := rnd % len(arms) // no arm always goes first
			for _, a := range append(append([]string{}, arms[first:]...), arms[:first]...) {
				before, err := count(a)
				if err != nil {
					return err
				}
				raw, err := client.sh(ctx, fmt.Sprintf("cd %s && ./lossprobe -mode send -target 127.0.0.1:%d -rate %g -size %d -duration %ds -drain 3s -json",
					client.dir, lport[a], *rate, *size, *duration), time.Duration(*duration+60)*time.Second, nil, true)
				if err != nil {
					return err
				}
				lines := strings.Split(strings.TrimSpace(raw), "\n")
				r := row{Time: time.Now().UTC().Format("2006-01-02T15:04:05-07:00"), Commit: commit, Dirty: dirty, Round: rnd + 1, Arm: a,
					Profile: load, Probe: json.RawMessage(lines[len(lines)-1])}
				if err := json.Unmarshal(r.Probe, &r.probe); err != nil {
					return fmt.Errorf("lossprobe's report: %v: %s", err, tail(raw, 300))
				}
				after, err := count(a)
				if err != nil {
					return err
				}
				w, _ := wireOf(a, &cfg, false)
				r.Flags = append(append([]string{}, w...), armFlags[kind(a)]...)
				r.Wire = &wire{after.OutPkts - before.OutPkts, after.OutBytes - before.OutBytes, after.InPkts - before.InPkts, after.InBytes - before.InBytes}
				rows = append(rows, r)
				line, _ := json.Marshal(r)
				if _, err := out.Write(append(line, '\n')); err != nil {
					return err
				}
				logf("round %d %-11s lost %5d/%d (%.2f%%)  p50 %.0f  p99 %.0f ms", rnd+1, a, r.probe.Lost, r.probe.Sent, r.probe.Loss, r.probe.LatP50, r.probe.LatP99)
			}
		}
		return nil
	}
	err = measure()
	for _, h := range []*host{client, server} { // whatever happened, and though interrupted
		if e := h.stopAll(context.Background()); e != nil {
			logf("cleanup on %s failed: %v", h.argv[len(h.argv)-1], e)
		}
	}
	fail(err)

	mark = ""
	if dirty {
		mark = " (dirty)"
	}
	show(fmt.Sprintf("this run: %s%s, %g datagrams/s of %d B, %d s x %d rounds", commit, mark, *rate, *size, *duration, *rounds), summarise(rows, arms), arms)
	if name, prev := previous(*results, load, arms, outPath); prev != nil {
		show("previous run with this load and these arms: "+name, summarise(prev, arms), arms)
	}
	fmt.Printf("\nresults: %s\n", outPath)
}
