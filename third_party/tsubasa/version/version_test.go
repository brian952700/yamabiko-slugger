// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package version

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The version is two numbers, or the generation alone in a build from the
// tree, and that generation is the one build numbers are being taken in. The
// line says which wire protocol the build speaks: that is what two ends share.
func TestVersionLine(t *testing.T) {
	m := regexp.MustCompile(`^([1-9]\d{2,})(\.\d{2,}|-dev)$`).FindStringSubmatch(Version)
	if m == nil {
		t.Fatalf("Version %q is neither a release's number, as 300.01, nor a tree's, as 300-dev", Version)
	}
	var last []byte
	for _, path := range []string{"../../tools/release/LAST", "../tools/release/LAST"} { // here, and as the package is published
		if b, err := os.ReadFile(path); err == nil {
			last = b
		}
	}
	if gen, _, _ := strings.Cut(strings.TrimSpace(string(last)), "."); gen != m[1] {
		t.Fatalf("Version %q is of generation %s, and tools/release/LAST (%q) of %q", Version, m[1], strings.TrimSpace(string(last)), gen)
	}
	got := String("tsubasa-server")
	for _, want := range []string{"tsubasa-server " + Version, "wire protocol 1", "go1."} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not contain %q", got, want)
		}
	}
}
