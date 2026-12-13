// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !windows

package conf

import "os"

// syncDir makes the rename itself durable across a sudden power loss.
func syncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
