// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

// Package version is the release a binary was built as.
package version

import (
	"fmt"
	"os"
	"runtime"

	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/internal/fec"
)

// Version is the release, as a semantic version. A release build sets it:
//
//	go build -ldflags "-X github.com/AFK-in-RL/tsubasa/version.Version=1.0.0" ./cmd/...
//
// What two ends need in common is not this but the wire protocol version they
// settle on in the handshake (crypto.Version): releases that speak the same one
// work together whatever their own numbers.
var Version = "1.3.0-yamabiko"

// String is the line a command prints for -version. Its last item is what does
// the error correction's arithmetic on this processor (gfni512, gfni, avx2,
// neon-eor3, neon, or table when none of them is there).
func String(command string) string {
	return fmt.Sprintf("%s %s (wire protocol %d; %s %s/%s; fec %s)", command, Version, crypto.Version, runtime.Version(), runtime.GOOS, runtime.GOARCH, fec.Kernel())
}

// Print writes String(command) to standard output.
func Print(command string) { fmt.Fprintln(os.Stdout, String(command)) }
