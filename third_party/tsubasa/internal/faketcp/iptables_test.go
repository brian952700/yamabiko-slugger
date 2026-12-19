// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"errors"
	"os/exec"
	"reflect"
	"strings"
	"testing"
)

func TestIptablesRSTArgsAreTaggedAndScoped(t *testing.T) {
	got := iptablesRSTArgs("-D", onePort(4500))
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

// A range of ports is one rule, spelt as each tool spells a range.
func TestARangeOfPortsIsOneRule(t *testing.T) {
	r := portRange{4500, 4507}
	if got := iptablesRSTArgs("-I", r); got[6] != "4500:4507" {
		t.Fatalf("iptables is given %q for the range", got[6])
	}
	old := nftExec
	defer func() { nftExec = old }()
	var rule []string
	nftExec = func(args ...string) ([]byte, error) {
		if args[0] == "list" {
			return nil, errors.New("no such table")
		}
		if args[0] == "add" && args[1] == "rule" {
			rule = args
		}
		return nil, nil
	}
	if _, err := addRSTDropNft(r); err != nil {
		t.Fatal(err)
	}
	if strings.Join(rule, " ") != "add rule inet tsubasa_faketcp_4500_4507 out tcp sport 4500-4507 tcp flags & rst == rst drop" {
		t.Fatalf("nft is given %q", rule)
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
	owned, err := addRSTDrop(onePort(4500))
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
	owned, err = addRSTDrop(onePort(4501))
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
	owned, err = addRSTDrop(onePort(4502))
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
	if err := delRSTDrop(onePort(4503)); err != nil {
		t.Fatal(err)
	}
	want := iptablesRSTArgs("-D", onePort(4503))
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("delete args = %q, want %q", got, want)
	}
}

// A host with nft and no iptables command: the rule goes in a table of its
// own for the port, a table already there is left to the process that made
// it, and what was made is taken away whole.
func TestWithoutIptablesTheRuleIsAnNftTableOfItsOwn(t *testing.T) {
	oldIpt, oldNft := iptablesExec, nftExec
	defer func() { iptablesExec, nftExec = oldIpt, oldNft }()
	iptablesExec = func(...string) ([]byte, error) { return nil, &exec.Error{Name: "iptables", Err: exec.ErrNotFound} }
	tables := map[string]bool{}
	var rules []string
	nftExec = func(args ...string) ([]byte, error) {
		line := strings.Join(args, " ")
		switch {
		case args[0] == "list":
			if !tables[args[3]] {
				return []byte("Error: No such file or directory"), errors.New("exit status 1")
			}
		case args[0] == "add" && args[1] == "table":
			tables[args[3]] = true
		case args[0] == "add" && args[1] == "rule":
			rules = append(rules, line)
		case args[0] == "delete":
			if !tables[args[3]] {
				return nil, errors.New("exit status 1")
			}
			delete(tables, args[3])
		}
		return nil, nil
	}
	owned, err := addRSTDrop(onePort(4600))
	if err != nil || !owned || !tables["tsubasa_faketcp_4600"] {
		t.Fatalf("the first on the port: owned %v, err %v, tables %v", owned, err, tables)
	}
	if want := "add rule inet tsubasa_faketcp_4600 out tcp sport 4600 tcp flags & rst == rst drop"; len(rules) != 1 || rules[0] != want {
		t.Fatalf("the rule: %q, want %q", rules, want)
	}
	if owned, err := addRSTDrop(onePort(4600)); err != nil || owned {
		t.Fatalf("a second on the port: owned %v, err %v", owned, err)
	}
	if err := delRSTDrop(onePort(4600)); err != nil || len(tables) != 0 {
		t.Fatalf("taking it away: %v, tables left %v", err, tables)
	}
	nftExec = func(...string) ([]byte, error) { return nil, &exec.Error{Name: "nft", Err: exec.ErrNotFound} }
	if _, err := addRSTDrop(onePort(4601)); err == nil || !strings.Contains(err.Error(), "neither") {
		t.Fatalf("a host with neither: %v", err)
	}
}
