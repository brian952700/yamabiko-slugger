// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package version

import (
	"regexp"
	"strings"
	"testing"
)

// The version is a semantic version, and the line says which wire protocol the
// build speaks: that, not the release number, is what two ends must share.
func TestVersionLine(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$`).MatchString(Version) {
		t.Fatalf("Version %q is not a semantic version", Version)
	}
	got := String("tsubasa-server")
	for _, want := range []string{"tsubasa-server " + Version, "wire protocol 1", "go1."} {
		if !strings.Contains(got, want) {
			t.Errorf("%q does not contain %q", got, want)
		}
	}
}
