// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// startTree starts cmd so that stop ends it and everything it started, and
// nothing else: the process leads a process group of its own, and stop signals
// the group.
func startTree(cmd *exec.Cmd) (stop func(), err error) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	pid := cmd.Process.Pid
	return func() { _ = syscall.Kill(-pid, syscall.SIGKILL) }, nil
}
