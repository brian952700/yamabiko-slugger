// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestWriteFileAtomicReplacesCompleteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "yamabiko.toml")
	if err := os.WriteFile(path, []byte("old = true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	want := []byte("password = \"secret\"\n")
	if err := WriteFileAtomic(path, want, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("content = %q, want %q", got, want)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if gotPerm := info.Mode().Perm(); gotPerm != 0o600 {
			t.Fatalf("permissions = %o, want 600", gotPerm)
		}
	}
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(path), ".yamabiko.toml.tmp-*"))
	if err != nil || len(matches) != 0 {
		t.Fatalf("temporary files left behind: %v (err=%v)", matches, err)
	}
}
