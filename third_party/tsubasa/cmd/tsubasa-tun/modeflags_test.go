// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"flag"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestWrongModeFlags(t *testing.T) {
	fs := flag.NewFlagSet("tsubasa-tun", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	for _, n := range append(append([]string{"mode", "reorder", "report", "fec"}, clientOnlyFlags...), serverOnlyFlags...) {
		fs.String(n, "", "")
	}
	if err := fs.Parse([]string{"-mode", "server", "-paths", "4", "-keepalive", "5s", "-listen", ":443", "-reorder", "false", "-report", "10s", "-fec", "true"}); err != nil {
		t.Fatal(err)
	}
	got := wrongModeFlags(fs, "server")
	if len(got) != 2 || !strings.Contains(got[0], "-keepalive") || !strings.Contains(got[1], "-paths") {
		t.Fatalf("server warned %q; want -keepalive and -paths only (both ends read -reorder and -report)", got)
	}
	if got := wrongModeFlags(fs, "client"); len(got) != 1 || !strings.Contains(got[0], "-listen") || !strings.Contains(got[0], "-mode server") {
		t.Fatalf("client warned %q; want -listen only", got)
	}
	// Every flag in the two lists is one main.go defines: a renamed flag must not
	// leave a name behind here that can never be set.
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	defined := map[string]bool{}
	for _, m := range regexp.MustCompile(`flag\.[A-Za-z0-9]+\("([a-z0-9-]+)"`).FindAllSubmatch(src, -1) {
		defined[string(m[1])] = true
	}
	for _, n := range append(append([]string(nil), clientOnlyFlags...), serverOnlyFlags...) {
		if !defined[n] {
			t.Errorf("-%s is listed as one mode's, but main.go defines no such flag", n)
		}
	}
}

// The help lists every flag once, under the mode that reads it, with the
// default it had before the command line was read.
func TestUsageListsFlagsByMode(t *testing.T) {
	fs := flag.NewFlagSet("tsubasa-tun", flag.ContinueOnError)
	var out strings.Builder
	fs.SetOutput(&out)
	fs.String("mode", "", "client | server")
	fs.Bool("fec", false, "forward error correction")
	fs.String("peers", "", "server: a file of clients")
	for _, n := range clientOnlyFlags {
		fs.String(n, "", "a client option")
	}
	for _, n := range serverOnlyFlags {
		fs.Int(n, 7, "a server option")
	}
	usage := usageByMode(fs)
	if err := fs.Parse([]string{"-mode", "client", "-" + serverOnlyFlags[0], "9"}); err != nil {
		t.Fatal(err)
	}
	usage()
	text := out.String()
	bothAt, clientAt, serverAt := strings.Index(text, "Read in both modes"), strings.Index(text, "Read with -mode client only"), strings.Index(text, "Read with -mode server only")
	if bothAt < 0 || clientAt < bothAt || serverAt < clientAt {
		t.Fatalf("the three lists are not there in order:\n%s", text)
	}
	under := func(name string) string {
		if strings.Count(text, "\n  -"+name+" ")+strings.Count(text, "\n  -"+name+"\n") != 1 {
			t.Fatalf("-%s is not listed exactly once:\n%s", name, text)
		}
		at := strings.Index(text, "\n  -"+name)
		switch {
		case at > serverAt:
			return "server"
		case at > clientAt:
			return "client"
		}
		return "both"
	}
	for _, n := range []string{"mode", "fec"} {
		if got := under(n); got != "both" {
			t.Errorf("-%s is listed under %s, want both", n, got)
		}
	}
	for _, n := range clientOnlyFlags {
		if got := under(n); got != "client" {
			t.Errorf("-%s is listed under %s, want client", n, got)
		}
	}
	for _, n := range append([]string{"peers"}, serverOnlyFlags...) {
		if got := under(n); got != "server" {
			t.Errorf("-%s is listed under %s, want server", n, got)
		}
	}
	// The default shown is the flag's, not what this command line set.
	if !strings.Contains(text, "(default 7)") || strings.Contains(text, "(default 9)") {
		t.Errorf("the defaults shown are not the flags' own:\n%s", text)
	}
}
