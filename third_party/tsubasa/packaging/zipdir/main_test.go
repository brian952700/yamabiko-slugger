// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTheArchiveDependsOnItsContentsAlone(t *testing.T) {
	make := func(order []string) []byte {
		root := t.TempDir()
		for _, name := range order { // written in this order, at this time
			path := filepath.Join(root, "pkg", filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(strings.Repeat(name, 200)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := zipDir(root, "pkg"); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(root, "pkg.zip"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	one := make([]string{"b.txt", "data/z.dll", "a.exe", "data/a.txt"})
	time.Sleep(10 * time.Millisecond)
	if two := make([]string{"data/a.txt", "a.exe", "data/z.dll", "b.txt"}); !bytes.Equal(one, two) {
		t.Error("the same files written in another order, later, gave another archive")
	}

	z, err := zip.NewReader(bytes.NewReader(one), int64(len(one)))
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		name string
		mode uint32
	}{{"pkg/", 0o40755}, {"pkg/a.exe", 0o100755}, {"pkg/b.txt", 0o100644}, {"pkg/data/", 0o40755}, {"pkg/data/a.txt", 0o100644}, {"pkg/data/z.dll", 0o100755}}
	if len(z.File) != len(want) {
		t.Fatalf("%d entries, want %d", len(z.File), len(want))
	}
	for i, f := range z.File {
		if f.Name != want[i].name || f.ExternalAttrs>>16 != want[i].mode || f.CreatorVersion>>8 != 3 {
			t.Errorf("entry %d is %s with mode %o made on system %d, want %s with %o on 3", i, f.Name, f.ExternalAttrs>>16, f.CreatorVersion>>8, want[i].name, want[i].mode)
		}
		if len(f.Extra) != 0 || f.Flags != 0 || !f.Modified.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Errorf("%s: extra %x, flags %#x, time %v", f.Name, f.Extra, f.Flags, f.Modified)
		}
		if strings.HasSuffix(f.Name, "/") {
			continue
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(r) // the reader checks the CRC at the end
		if name := strings.TrimPrefix(f.Name, "pkg/"); err != nil || string(got) != strings.Repeat(name, 200) {
			t.Errorf("%s does not read back as written: %v", f.Name, err)
		}
	}
}
