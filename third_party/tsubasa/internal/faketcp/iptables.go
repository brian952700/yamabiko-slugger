// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package faketcp

import (
	"fmt"
	"os/exec"
	"strconv"
)

const rstDropComment = "tsubasa-faketcp-rst-drop"

var iptablesExec = func(args ...string) ([]byte, error) {
	return exec.Command("iptables", args...).CombinedOutput()
}

func iptablesRSTArgs(op string, port uint16) []string {
	return []string{
		"-w", op, "OUTPUT",
		"-p", "tcp",
		"--sport", strconv.Itoa(int(port)),
		"--tcp-flags", "RST", "RST",
		"-m", "comment", "--comment", rstDropComment,
		"-j", "DROP",
	}
}

// addRSTDrop installs an iptables OUTPUT rule dropping the kernel's RSTs for our
// fake port, so the unsolicited-TCP RST does not tear the fake flow down. The rule
// is tagged with our comment and every -C/-D check includes that tag, so cleanup
// never removes an administrator's pre-existing untagged RST rule for the same
// port. Returns true only when this process inserted the tagged rule and should
// remove it on Close; a pre-existing tagged rule may belong to another live
// tsubasa process, so we leave it alone.
func addRSTDrop(port uint16) (bool, error) {
	if iptablesRST("-C", port) == nil {
		return false, nil
	}
	if err := iptablesRST("-I", port); err != nil {
		return false, err
	}
	return true, nil
}

func delRSTDrop(port uint16) error {
	return iptablesRST("-D", port)
}

func iptablesRST(op string, port uint16) error {
	// -w takes the xtables lock so we don't race other iptables users.
	out, err := iptablesExec(iptablesRSTArgs(op, port)...)
	if err != nil && op == "-I" {
		return fmt.Errorf("faketcp: iptables RST-drop (need CAP_NET_ADMIN/root): %v: %s", err, out)
	}
	return err // surface -C miss (rule absent) and -D failures to the caller
}
