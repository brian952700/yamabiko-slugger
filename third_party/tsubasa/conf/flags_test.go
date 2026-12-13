// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"flag"
	"fmt"
	"strings"
	"testing"
)

func TestApplyToFlags(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	listen := fs.String("listen", ":15300", "")
	fec := fs.Bool("fec", false, "")
	fecMin := fs.Int("fec-min", 1, "")
	prefix := fs.String("obfs-prefix", "none", "")
	// Simulate a command line that explicitly sets -listen.
	if err := fs.Parse([]string{"-listen", ":9999"}); err != nil {
		t.Fatal(err)
	}
	d, err := Parse([]byte("listen = \":15300\"\nfec = true\nfec-min = 3\nobfs-prefix = \"tls\"\nbogus = 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	var warned []string
	if err := ApplyToFlags(fs, d, func(f string, a ...any) { warned = append(warned, fmt.Sprintf(f, a...)) }); err != nil {
		t.Fatal(err)
	}
	if *listen != ":9999" {
		t.Errorf("CLI flag must override config: listen=%q want :9999", *listen)
	}
	if !*fec {
		t.Error("fec should be true (from config)")
	}
	if *fecMin != 3 {
		t.Errorf("fec-min=%d want 3 (from config)", *fecMin)
	}
	if *prefix != "tls" {
		t.Errorf("obfs-prefix=%q want tls", *prefix)
	}
	if len(warned) != 1 || !strings.Contains(warned[0], "bogus") {
		t.Errorf("want one warning about 'bogus', got %v", warned)
	}
}

func TestApplyToFlagsBadValue(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	_ = fs.Int("workers", 1, "")
	_ = fs.Parse(nil)
	d, _ := Parse([]byte("workers = notanumber\n"))
	if err := ApplyToFlags(fs, d, nil); err == nil {
		t.Fatal("expected an error for a non-int workers value")
	}
}

func TestApplyToFlagsRejectsArrayForScalarFlag(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	_ = fs.String("listen", "", "")
	_ = fs.Parse(nil)
	d, err := Parse([]byte(`listen = [":1"]` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := ApplyToFlags(fs, d, nil); err == nil {
		t.Fatal("expected scalar/array type error")
	}
}
