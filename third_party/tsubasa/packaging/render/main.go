// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command render fills the package manager files under packaging/<program>/
// for one release.
//
//	go run ./packaging/render [-src-sha256 SHA] [-date YYYY-MM-DD] VERSION DIST OUT
//
// Run it from the repository's root. DIST is where deploy/build-release.sh
// left the archives and SHA256SUMS-VERSION; the files for each program with
// archives there are written under OUT, with the version, the release
// download URLs and their SHA-256 filled in. What only exists once the tag is
// public -- the source tarball's SHA-256 (-src-sha256), Nix's hashes, a
// maintainer address -- stays as a {{...}} placeholder, and every one left is
// listed, file by file, so that nothing half-filled is submitted unnoticed.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const repo = "https://github.com/AFK-in-RL/"

var (
	archive     = regexp.MustCompile(`^(tsubasa|yamabiko)-(.+)-([a-z0-9]+)-([a-z0-9]+)\.(tar\.gz|zip)$`)
	placeholder = regexp.MustCompile(`\{\{([A-Za-z0-9_:\-]+)\}\}`)
	// A version from 300.01 on: the generation and the build (version).
	numbered = regexp.MustCompile(`^([1-9][0-9]{2,})\.([0-9]{2,})$`)
)

// goVersion is the version as Go's modules have it, without the v: 300.01 is
// 1.300.1 there. A module's version is three numbers with no zero in front,
// and its first says which module it is, so the release has that tag too,
// beside v300.01, which Go takes for no version. An older version is its own.
func goVersion(v string) string {
	m := numbered.FindStringSubmatch(v)
	if m == nil {
		return v
	}
	build, _ := strconv.Atoi(m[2])
	return "1." + m[1] + "." + strconv.Itoa(build)
}

// chocoVersion is the version as Chocolatey's community repository takes it:
// a pre-release label there begins with a letter and has no dots (rc.2 ->
// rc2, rc.2.1 -> rc2-1), and such labels still sort in order.
func chocoVersion(v string) string {
	if m := numbered.FindStringSubmatch(v); m != nil {
		// NuGet reads 300.01 as 300.1 and names the package's file by that.
		build, _ := strconv.Atoi(m[2])
		return m[1] + "." + strconv.Itoa(build)
	}
	core, pre, _ := strings.Cut(v, "-")
	if pre == "" {
		return v
	}
	parts := strings.Split(pre, ".")
	if len(parts) > 1 && strings.Trim(parts[1], "0123456789") == "" && parts[1] != "" {
		parts = append([]string{parts[0] + parts[1]}, parts[2:]...)
	}
	return core + "-" + strings.Join(parts, "-")
}

// render writes under out the files of templates/<program> for each program
// with archives of this version in dist, and says on w what it did.
func render(w io.Writer, templates, version, dist, out, srcSHA, date string) error {
	sums := filepath.Join(dist, "SHA256SUMS-"+version)
	list, err := os.ReadFile(sums)
	if err != nil {
		return fmt.Errorf("no %s", sums)
	}
	fill := map[string]string{
		"VERSION":        version,
		"VERSION_CHOCO":  chocoVersion(version),
		"VERSION_GO":     goVersion(version),
		"VERSION_TERMUX": strings.Replace(version, "-", "~", 1),
		"DATE":           date,
	}
	if srcSHA != "" {
		fill["SRC_SHA256"] = srcSHA
	}
	has := map[string]bool{}
	for _, line := range strings.Split(string(list), "\n") {
		f := strings.Fields(line)
		if len(f) != 2 {
			continue
		}
		name := strings.TrimLeft(f[1], "*")
		m := archive.FindStringSubmatch(name)
		if m == nil || m[2] != version {
			continue
		}
		k := m[1] + "-" + m[3] + "-" + m[4]
		fill["SHA256:"+k] = f[0]
		fill["URL:"+k] = repo + m[1] + "/releases/download/v" + version + "/" + name
		has[m[1]] = true
	}
	var progs []string
	for p := range has {
		progs = append(progs, p)
	}
	sort.Strings(progs)
	if len(progs) == 0 {
		return fmt.Errorf("no release archives for %s in %s", version, sums)
	}

	left := map[string]map[string]bool{}
	var missing []string
	for _, prog := range progs {
		src := filepath.Join(templates, prog)
		if st, err := os.Stat(src); err != nil || !st.IsDir() {
			fmt.Fprintf(w, "render: no packaging/%s here, skipped\n", prog)
			continue
		}
		err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			rel, err := filepath.Rel(templates, path)
			if err != nil {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			// The files go out with Unix line ends whatever the checkout has.
			text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(b))
			text = placeholder.ReplaceAllStringFunc(text, func(s string) string {
				k := s[2 : len(s)-2]
				if v, ok := fill[k]; ok {
					return v
				}
				if strings.HasPrefix(k, "URL:") || strings.HasPrefix(k, "SHA256:") {
					missing = append(missing, fmt.Sprintf("%s: %s (no such archive in %s)", rel, k, sums))
				}
				if left[rel] == nil {
					left[rel] = map[string]bool{}
				}
				left[rel][k] = true
				return s
			})
			dst := filepath.Join(out, rel)
			if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
				return err
			}
			return os.WriteFile(dst, []byte(text), 0o644)
		})
		if err != nil {
			return err
		}
	}
	if len(missing) > 0 {
		return errors.New("archives the files need are not in this release:\n  " + strings.Join(missing, "\n  "))
	}
	fmt.Fprintf(w, "render: %s %s written under %s\n", strings.Join(progs, " and "), version, out)
	if len(left) > 0 {
		fmt.Fprintln(w, "still to fill before submitting:")
		var rels []string
		for rel := range left {
			rels = append(rels, rel)
		}
		sort.Strings(rels)
		for _, rel := range rels {
			var ks []string
			for k := range left[rel] {
				ks = append(ks, k)
			}
			sort.Strings(ks)
			fmt.Fprintf(w, "  %s: %s\n", rel, strings.Join(ks, ", "))
		}
	}
	return nil
}

func main() {
	srcSHA := flag.String("src-sha256", "", "the source tarball's SHA-256, once the tag is public")
	date := flag.String("date", time.Now().UTC().Format("2006-01-02"), "the release's date")
	templates := flag.String("packaging", "packaging", "where the files to fill are")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: go run ./packaging/render [-src-sha256 SHA] [-date YYYY-MM-DD] VERSION DIST OUT")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 3 {
		flag.Usage()
		os.Exit(2)
	}
	if err := render(os.Stdout, *templates, flag.Arg(0), flag.Arg(1), flag.Arg(2), *srcSHA, *date); err != nil {
		fmt.Fprintln(os.Stderr, "render:", err)
		os.Exit(1)
	}
}
