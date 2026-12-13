// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package tun

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wintun.dll is loaded from beside the executable and from nowhere else. A DLL
// of that name in the current directory -- here a copy of a harmless system one
// -- must not be picked up: this process runs elevated, and the current
// directory is whoever started it.
func TestWintunIsNotLoadedFromTheCurrentDirectory(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join(filepath.Dir(exe), "wintun.dll"); wintunPath != want {
		t.Fatalf("wintun.dll would be loaded from %q, want %q", wintunPath, want)
	}
	if _, err := os.Stat(wintunPath); err == nil {
		t.Skip("a wintun.dll sits beside the test binary")
	}

	dir := t.TempDir()
	src, err := os.Open(filepath.Join(os.Getenv("SystemRoot"), "System32", "version.dll"))
	if err != nil {
		t.Fatal(err)
	}
	dst, err := os.Create(filepath.Join(dir, "wintun.dll"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(dst, src)
	src.Close()
	dst.Close()
	if err != nil {
		t.Fatal(err)
	}
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)

	dev, err := Open("tsubasa-test0") // would panic on a missing procedure had the decoy been loaded
	if err == nil {
		dev.Close()
		t.Fatal("a TUN opened without wintun.dll beside the executable")
	}
	if !strings.Contains(err.Error(), wintunPath) {
		t.Fatalf("the error does not say where wintun.dll belongs: %v", err)
	}
}
