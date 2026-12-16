// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !unix

package relay

import (
	"errors"
	"syscall"
	"time"
)

func getrusage(*syscall.Rusage) error { return errors.New("no rusage here") }

func rusageCPU(syscall.Rusage) time.Duration { return 0 }
