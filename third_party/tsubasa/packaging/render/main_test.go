// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPreReleaseLabelLosesItsDotsForChocolatey(t *testing.T) {
	for v, want := range map[string]string{
		"1.0.0":          "1.0.0",
		"1.0.0-rc.2":     "1.0.0-rc2",
		"1.0.0-rc.2.1":   "1.0.0-rc2-1",
		"1.0.0-beta":     "1.0.0-beta",
		"1.0.0-rc.x.3":   "1.0.0-rc-x-3",
		"1.0.0-rc.2.5.1": "1.0.0-rc2-5-1",
	} {
		if got := chocoVersion(v); got != want {
			t.Errorf("%s: got %s, want %s", v, got, want)
		}
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAReleaseFillsItsFilesAndWhatItCannotFillIsNamed(t *testing.T) {
	dir := t.TempDir()
	tmpl, dist, out := filepath.Join(dir, "packaging"), filepath.Join(dir, "dist"), filepath.Join(dir, "out")
	write(t, filepath.Join(dist, "SHA256SUMS-1.0.0-rc.3"),
		"aa11  tsubasa-1.0.0-rc.3-linux-amd64.tar.gz\n"+
			"bb22 *tsubasa-1.0.0-rc.3-windows-amd64.zip\n"+
			"cc33  tsubasa-1.0.0-rc.2-linux-amd64.tar.gz\n"+ // another version's: not this release
			"dd44  notes.txt\n")
	write(t, filepath.Join(tmpl, "tsubasa", "a", "pkg.txt"),
		"v={{VERSION}} c={{VERSION_CHOCO}} t={{VERSION_TERMUX}} d={{DATE}}\r\n"+
			"{{URL:tsubasa-windows-amd64}} {{SHA256:tsubasa-linux-amd64}} {{SRC_SHA256}} {{MAINTAINER}}\r\n")
	write(t, filepath.Join(tmpl, "yamabiko", "pkg.txt"), "{{VERSION}}") // no archive of it: not written

	var said strings.Builder
	if err := render(&said, tmpl, "1.0.0-rc.3", dist, out, "", "2026-12-17"); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(out, "tsubasa", "a", "pkg.txt"))
	if err != nil {
		t.Fatal(err)
	}
	want := "v=1.0.0-rc.3 c=1.0.0-rc3 t=1.0.0~rc.3 d=2026-12-17\n" +
		"https://github.com/AFK-in-RL/tsubasa/releases/download/v1.0.0-rc.3/tsubasa-1.0.0-rc.3-windows-amd64.zip aa11 {{SRC_SHA256}} {{MAINTAINER}}\n"
	if string(got) != want {
		t.Errorf("the file:\n%s\nwant:\n%s", got, want)
	}
	if _, err := os.Stat(filepath.Join(out, "yamabiko")); err == nil {
		t.Error("a program with no archive in the release had its files written")
	}
	if left := filepath.Join("tsubasa", "a", "pkg.txt") + ": MAINTAINER, SRC_SHA256"; !strings.Contains(said.String(), left) {
		t.Errorf("what is left to fill is not named: %q", said.String())
	}

	// A file that needs an archive the release has not is an error, and says which.
	write(t, filepath.Join(tmpl, "tsubasa", "b.txt"), "{{SHA256:tsubasa-freebsd-amd64}}")
	if err := render(&said, tmpl, "1.0.0-rc.3", dist, out, "", "2026-12-17"); err == nil || !strings.Contains(err.Error(), "SHA256:tsubasa-freebsd-amd64") {
		t.Errorf("an archive the release lacks: %v", err)
	}
	if err := render(&said, tmpl, "9.9.9", dist, out, "", "2026-12-17"); err == nil {
		t.Error("a version with no checksum file was rendered")
	}
}
