// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command zipdir writes ROOT/NAME.zip from the directory ROOT/NAME, as a zip
// that depends on its contents alone: names in order, one time, fixed modes,
// no extra fields. deploy/build-release.sh makes the Windows archives with
// it.
//
//	go run ./packaging/zipdir ROOT NAME
package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"fmt"
	"hash/crc32"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func zipDir(root, name string) error {
	var paths []string
	err := filepath.WalkDir(filepath.Join(root, name), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if d.IsDir() {
			rel += "/"
		}
		paths = append(paths, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		return err
	}
	sort.Strings(paths)

	var out bytes.Buffer
	z := zip.NewWriter(&out)
	for _, p := range paths {
		// Made on Unix, as far as a reader is told: the modes are Unix modes.
		//lint:ignore SA1019 the MS-DOS date is the one a zip holds with no extra field; Modified would add one
		h := &zip.FileHeader{Name: p, CreatorVersion: 3<<8 | 20, ReaderVersion: 20, ModifiedDate: (2026-1980)<<9 | 1<<5 | 1}
		var packed []byte
		if strings.HasSuffix(p, "/") {
			h.ExternalAttrs = 0o40755<<16 | 0x10
		} else {
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p)))
			if err != nil {
				return err
			}
			var buf bytes.Buffer
			w, _ := flate.NewWriter(&buf, flate.BestCompression)
			w.Write(b)
			w.Close()
			packed = buf.Bytes()
			h.Method, h.CRC32 = zip.Deflate, crc32.ChecksumIEEE(b)
			h.UncompressedSize64, h.CompressedSize64 = uint64(len(b)), uint64(len(packed))
			h.ExternalAttrs = 0o100644 << 16
			if strings.HasSuffix(p, ".exe") || strings.HasSuffix(p, ".dll") {
				h.ExternalAttrs = 0o100755 << 16
			}
		}
		// Raw, with the sizes known: no data descriptor behind the entry.
		w, err := z.CreateRaw(h)
		if err != nil {
			return err
		}
		if _, err := w.Write(packed); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, name+".zip"), out.Bytes(), 0o644)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go run ./packaging/zipdir ROOT NAME")
		os.Exit(2)
	}
	if err := zipDir(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintln(os.Stderr, "zipdir:", err)
		os.Exit(1)
	}
}
