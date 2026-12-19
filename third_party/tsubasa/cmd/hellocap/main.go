// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// hellocap records what a browser sends first: it listens on a local UDP and
// TCP port, answers nothing, and writes down every UDP datagram and the opening
// bytes of every TCP connection. Pointed at it, a browser sends its QUIC
// Initial packets (which anyone can open: their keys come from the connection
// ID in the clear) or its TLS ClientHello. That is the reference internal/mimic
// is checked against, and how it is brought up to date when a browser changes
// what it sends.
//
// Record, with a Chrome started for the purpose in a throwaway profile:
//
//	hellocap -out chrome.jsonl -chrome "C:\...\chrome.exe" -profile DIR -quic -names a.example,www.example.org
//
// (-quic makes Chrome use QUIC to the port; without it, it connects by TCP.)
// Or record whatever arrives for a while:  hellocap -out cap.jsonl -for 30s
//
// Show what a recording holds:  hellocap -read chrome.jsonl
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// record is one line of a recording.
type record struct {
	MS    int64  `json:"ms"`    // milliseconds since the recording began
	Proto string `json:"proto"` // "udp" or "tcp"
	From  string `json:"from"`  // the sender's address
	Run   string `json:"run"`   // what was being recorded (the names asked for), if hellocap started the browser
	Hex   string `json:"hex"`   // the datagram, or the connection's opening bytes
}

func main() {
	listen := flag.String("listen", "127.0.0.1:39443", "address to record on, UDP and TCP")
	out := flag.String("out", "", "record to this file (JSON lines)")
	dur := flag.Duration("for", 0, "record for this long without starting a browser")
	chrome := flag.String("chrome", "", "path of a Chrome to start for each run")
	profile := flag.String("profile", "", "directory for the throwaway browser profiles (made, and removed afterwards)")
	names := flag.String("names", "a.example", "host names to ask the browser for, comma-separated; the browser is started once for each")
	runs := flag.Int("runs", 1, "how many times to go through the names")
	wait := flag.Duration("wait", 5*time.Second, "how long each browser run is left to send")
	quic := flag.Bool("quic", false, "make the browser use QUIC to the port (otherwise TCP)")
	read := flag.String("read", "", "print what this recording holds, and exit")
	verbose := flag.Bool("v", false, "with -read: print every extension's bytes")
	emit := flag.String("emit", "", "with -read: write each reassembled ClientHello to this directory as hello-N.bin")
	flag.Parse()

	if *read != "" {
		if err := analyse(*read, *verbose, *emit); err != nil {
			log.Fatalf("hellocap: %v", err)
		}
		return
	}
	if *out == "" {
		log.Fatal("hellocap: -out or -read is required")
	}
	rec, err := newRecorder(*listen, *out)
	if err != nil {
		log.Fatalf("hellocap: %v", err)
	}
	defer rec.close()
	_, port, _ := net.SplitHostPort(*listen)
	switch {
	case *chrome != "":
		if *profile == "" {
			log.Fatal("hellocap: -profile is required with -chrome")
		}
		hosts := strings.Split(*names, ",")
		base, err := filepath.Abs(filepath.FromSlash(*profile))
		if err != nil {
			log.Fatalf("hellocap: -profile: %v", err)
		}
		for run := 0; run < *runs; run++ {
			for _, host := range hosts {
				if host = strings.TrimSpace(host); host == "" {
					continue
				}
				// One browser for each name: a headless Chrome given several
				// addresses opens none of them.
				rec.setRun(fmt.Sprintf("%d:%s", run, host))
				// A directory no earlier run used: a browser that finds a profile
				// still held by one that is going away hands over to it and exits.
				dir := filepath.Join(base, fmt.Sprintf("p%d", time.Now().UnixNano()))
				if err := runChrome(*chrome, dir, []string{host}, port, *quic, *wait); err != nil {
					log.Printf("hellocap: run %d, %s: %v", run, host, err)
				}
				for try := 0; try < 10 && os.RemoveAll(dir) != nil; try++ {
					time.Sleep(300 * time.Millisecond) // its files are still being let go of
				}
			}
		}
	case *dur > 0:
		time.Sleep(*dur)
	default:
		log.Fatal("hellocap: -chrome or -for is required with -out")
	}
	log.Printf("hellocap: %d records in %s", rec.count(), *out)
}

// runChrome starts a headless Chrome with a fresh profile, every name resolved
// to this machine, asks it for https://NAME:port/ for each name, and stops it
// after wait. Only what was started here is stopped (startTree), whatever other
// browsers the machine is running.
func runChrome(path, profile string, hosts []string, port string, quic bool, wait time.Duration) error {
	if err := os.MkdirAll(profile, 0o700); err != nil {
		return err
	}
	args := []string{
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--disable-component-update", "--no-pings", "--disable-sync",
		"--user-data-dir=" + profile,
		// Every name to this machine: the names asked for reach the recorder, and
		// nothing this throwaway browser does in the background leaves the host.
		"--host-resolver-rules=MAP * 127.0.0.1",
	}
	var urls, origins []string
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		urls = append(urls, "https://"+h+":"+port+"/")
		origins = append(origins, h+":"+port)
	}
	if quic {
		args = append(args, "--enable-quic", "--origin-to-force-quic-on="+strings.Join(origins, ","))
	} else {
		args = append(args, "--disable-quic")
	}
	cmd := exec.Command(path, append(args, urls...)...)
	stop, err := startTree(cmd)
	if err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }() // the first process may hand over and exit; the tree is what counts
	time.Sleep(wait)
	stop()
	time.Sleep(time.Second) // the processes are gone; their files are let go of a moment later
	return nil
}

type recorder struct {
	mu    sync.Mutex
	w     *bufio.Writer
	f     *os.File
	start time.Time
	run   string
	n     int
	udp   *net.UDPConn
	tcp   net.Listener
}

func newRecorder(addr, path string) (*recorder, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	udp, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		udp.Close()
		return nil, err
	}
	f, err := os.Create(path)
	if err != nil {
		udp.Close()
		tcp.Close()
		return nil, err
	}
	r := &recorder{w: bufio.NewWriter(f), f: f, start: time.Now(), udp: udp, tcp: tcp}
	go r.readUDP()
	go r.acceptTCP()
	return r, nil
}

func (r *recorder) setRun(s string) { r.mu.Lock(); r.run = s; r.mu.Unlock() }
func (r *recorder) count() int      { r.mu.Lock(); defer r.mu.Unlock(); return r.n }

func (r *recorder) add(proto, from string, b []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line, _ := json.Marshal(record{MS: time.Since(r.start).Milliseconds(), Proto: proto, From: from, Run: r.run, Hex: hex.EncodeToString(b)})
	r.w.Write(line)
	r.w.WriteByte('\n')
	r.n++
}

func (r *recorder) readUDP() {
	buf := make([]byte, 65535)
	for {
		n, from, err := r.udp.ReadFromUDP(buf)
		if err != nil {
			return
		}
		r.add("udp", from.String(), buf[:n])
	}
}

// acceptTCP takes each connection's opening bytes: everything that arrives
// until the sender has been quiet for a moment, which for a client waiting on
// a ServerHello is its whole first flight. Nothing is sent back.
func (r *recorder) acceptTCP() {
	for {
		c, err := r.tcp.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			var got []byte
			buf := make([]byte, 16384)
			_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
			for len(got) < 1<<16 {
				n, err := c.Read(buf)
				got = append(got, buf[:n]...)
				if err != nil {
					break
				}
				_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
			}
			if len(got) > 0 {
				r.add("tcp", c.RemoteAddr().String(), got)
			}
		}(c)
	}
}

func (r *recorder) close() {
	r.udp.Close()
	r.tcp.Close()
	time.Sleep(600 * time.Millisecond) // connections still reading finish their record
	r.mu.Lock()
	r.w.Flush()
	r.f.Close()
	r.mu.Unlock()
}
