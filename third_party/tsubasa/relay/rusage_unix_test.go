// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build unix

package relay

import (
	"syscall"
	"time"
)

func getrusage(r *syscall.Rusage) error { return syscall.Getrusage(syscall.RUSAGE_SELF, r) }

func rusageCPU(r syscall.Rusage) time.Duration {
	return time.Duration(r.Utime.Nano() + r.Stime.Nano())
}
