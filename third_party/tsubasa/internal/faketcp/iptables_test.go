// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestIptablesRSTArgsAreTaggedAndScoped(t *testing.T) {
	got := iptablesRSTArgs("-D", 4500)
	want := []string{
		"-w", "-D", "OUTPUT",
		"-p", "tcp",
		"--sport", "4500",
		"--tcp-flags", "RST", "RST",
		"-m", "comment", "--comment", rstDropComment,
		"-j", "DROP",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("iptablesRSTArgs mismatch\n got=%q\nwant=%q", got, want)
	}
}

func TestAddRSTDropOwnsOnlyInsertedRule(t *testing.T) {
	old := iptablesExec
	defer func() { iptablesExec = old }()

	var calls [][]string
	iptablesExec = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return nil, nil // -C found an existing tagged rule.
	}
	owned, err := addRSTDrop(4500)
	if err != nil {
		t.Fatal(err)
	}
	if owned {
		t.Fatal("pre-existing tagged rule must not be owned by this process")
	}
	if len(calls) != 1 || calls[0][1] != "-C" {
		t.Fatalf("calls = %v, want only -C", calls)
	}

	calls = nil
	iptablesExec = func(args ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), args...))
		if args[1] == "-C" {
			return nil, errors.New("absent")
		}
		return nil, nil // -I inserted our tagged rule.
	}
	owned, err = addRSTDrop(4501)
	if err != nil {
		t.Fatal(err)
	}
	if !owned {
		t.Fatal("newly inserted tagged rule should be owned by this process")
	}
	if len(calls) != 2 || calls[0][1] != "-C" || calls[1][1] != "-I" {
		t.Fatalf("calls = %v, want -C then -I", calls)
	}

	iptablesExec = func(args ...string) ([]byte, error) {
		if args[1] == "-C" {
			return nil, errors.New("absent")
		}
		return []byte("permission denied"), errors.New("insert failed")
	}
	owned, err = addRSTDrop(4502)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("insert failure err = %v, want iptables output", err)
	}
	if owned {
		t.Fatal("failed insert must not be owned")
	}
}

func TestDelRSTDropDeletesOnlyTheScopedTaggedRule(t *testing.T) {
	old := iptablesExec
	defer func() { iptablesExec = old }()
	var got []string
	iptablesExec = func(args ...string) ([]byte, error) {
		got = append([]string(nil), args...)
		return nil, nil
	}
	if err := delRSTDrop(4503); err != nil {
		t.Fatal(err)
	}
	want := iptablesRSTArgs("-D", 4503)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("delete args = %q, want %q", got, want)
	}
}
