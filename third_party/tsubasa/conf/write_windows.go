// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package conf

// Windows does not expose portable directory fsync through os.File.Sync. The
// file itself is flushed before the atomic replacement, which is the strongest
// portable guarantee available here.
func syncDir(string) error { return nil }
