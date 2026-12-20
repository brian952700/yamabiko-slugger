// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Command bindcheck runs the tests under a Go toolchain whose net package
// binds no socket anywhere but the loopback, and names what tried to.
//
// A test that listens on another of the host's addresses, or on all of them,
// has the system's firewall ask the person at the screen whether to allow it
// (Windows, macOS), and ask again for every new test binary, which go test
// makes at a new path each time. Nothing in go test's output shows it.
//
//	go run ./tools/bindcheck [packages]     (./... when none are given)
//
// The toolchain is a copy of the one in use, kept in the user's cache
// directory, with net's sock_posix.go asking before each of its three binds.
// A bind it refuses fails as a bind does, so the check itself opens no socket
// a firewall would ask about. It ends with status 1 when a bind was refused
// or a package's tests failed.
package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const hook = `//go:build unix || windows

package net

import (
	"errors"
	"os"
	"runtime"
	"sync"
)

var bindcheckMu sync.Mutex

func bindcheck(laddr sockaddr, bind func() error) error {
	var ip IP
	switch a := laddr.(type) {
	case *TCPAddr:
		ip = a.IP
	case *UDPAddr:
		ip = a.IP
	case *IPAddr:
		ip = a.IP
	default:
		return bind()
	}
	if ip != nil && ip.IsLoopback() {
		return bind()
	}
	if path := os.Getenv("BINDCHECK_LOG"); path != "" {
		buf := make([]byte, 16<<10)
		buf = buf[:runtime.Stack(buf, false)]
		bindcheckMu.Lock()
		if f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
			f.WriteString("bind " + laddr.String() + "\n" + string(buf) + "\n")
			f.Close()
		}
		bindcheckMu.Unlock()
	}
	return errors.New("bindcheck: " + laddr.String() + " is not the loopback")
}
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "bindcheck:", err)
		os.Exit(1)
	}
}

func run(pkgs []string) error {
	if len(pkgs) == 0 {
		pkgs = []string{"./..."}
	}
	goroot, err := toolchain()
	if err != nil {
		return err
	}
	gobin := filepath.Join(goroot, "bin", "go")
	env := append(os.Environ(), "GOROOT="+goroot, "GOTOOLCHAIN=local")
	list := exec.Command(gobin, append([]string{"list", "-f", "{{if or .TestGoFiles .XTestGoFiles}}{{.ImportPath}}\t{{.Dir}}{{end}}"}, pkgs...)...)
	list.Env, list.Stderr = env, os.Stderr
	out, err := list.Output()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "bindcheck")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	bad := 0
	for _, line := range strings.Split(string(out), "\n") {
		pkg, dir, ok := strings.Cut(strings.TrimSpace(line), "\t")
		if !ok {
			continue
		}
		bin, log := filepath.Join(tmp, "t.test.exe"), filepath.Join(tmp, "binds")
		os.Remove(log)
		build := exec.Command(gobin, "test", "-c", "-o", bin, pkg)
		build.Env, build.Stderr = env, os.Stderr
		if err := build.Run(); err != nil {
			return fmt.Errorf("%s does not build: %v", pkg, err)
		}
		test := exec.Command(bin, "-test.timeout", "20m")
		test.Dir, test.Env = dir, append(env, "BINDCHECK_LOG="+log)
		res, err := test.CombinedOutput()
		binds, _ := os.ReadFile(log)
		switch found := refused(binds); {
		case len(found) > 0:
			bad++
			fmt.Printf("%s: binds outside the loopback\n  %s\n", pkg, strings.Join(found, "\n  "))
		case err != nil:
			bad++
			lines := strings.Split(strings.TrimRight(string(res), "\n"), "\n")
			fmt.Printf("%s: no bind was refused, but its tests fail\n  %s\n", pkg, strings.Join(lines[max(0, len(lines)-15):], "\n  "))
		default:
			fmt.Printf("%s: ok\n", pkg)
		}
	}
	if bad > 0 {
		return fmt.Errorf("%d package(s) to see to", bad)
	}
	return nil
}

// toolchain is the copy of the Go toolchain whose net binds the loopback
// alone, made the first time it is asked for.
func toolchain() (string, error) {
	env := func(name string) string {
		out, _ := exec.Command("go", "env", name).Output()
		return strings.TrimSpace(string(out))
	}
	from := env("GOROOT")
	cache, err := os.UserCacheDir()
	if from == "" || err != nil {
		return "", fmt.Errorf("no Go toolchain to copy, or no cache directory (%v)", err)
	}
	to := filepath.Join(cache, "tsubasa-bindcheck", env("GOVERSION")+"-"+env("GOOS")+"-"+env("GOARCH"))
	if _, err := os.Stat(filepath.Join(to, "ready")); err == nil {
		return to, nil
	}
	fmt.Fprintf(os.Stderr, "bindcheck: copying %s to %s, once\n", from, to)
	if err := os.RemoveAll(to); err != nil {
		return "", err
	}
	if err := os.CopyFS(to, os.DirFS(from)); err != nil {
		return "", err
	}
	src := filepath.Join(to, "src", "net", "sock_posix.go")
	text, err := os.ReadFile(src)
	if err != nil {
		return "", err
	}
	const bind = "syscall.Bind(fd.pfd.Sysfd, lsa)"
	if n := bytes.Count(text, []byte(bind)); n != 3 {
		return "", fmt.Errorf("%s binds in %d places, not the 3 this was written for", src, n)
	}
	text = bytes.ReplaceAll(text, []byte(bind), []byte("bindcheck(laddr, func() error { return "+bind+" })"))
	if err := os.WriteFile(src, text, 0o644); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(to, "src", "net", "zz_bindcheck.go"), []byte(hook), 0o644); err != nil {
		return "", err
	}
	return to, os.WriteFile(filepath.Join(to, "ready"), nil, 0o644)
}

// refused is each address a bind was refused for, once for each place it
// came from: the frames of its stack below net and above the test runner.
func refused(binds []byte) []string {
	var found []string
	seen := map[string]bool{}
	for _, block := range strings.Split(string(binds), "\n\n") {
		lines := strings.Split(block, "\n")
		if !strings.HasPrefix(lines[0], "bind ") {
			continue
		}
		at := lines[0]
		for i := 2; i+1 < len(lines); i += 2 {
			fn := lines[i]
			if strings.HasPrefix(fn, "net.") || strings.HasPrefix(fn, "net/") || strings.HasPrefix(fn, "testing.") || strings.HasPrefix(fn, "created by ") {
				continue
			}
			file, _, _ := strings.Cut(strings.TrimSpace(lines[i+1]), " +0x")
			at += "\n    " + file
		}
		if !seen[at] {
			seen[at] = true
			found = append(found, at)
		}
	}
	return found
}
