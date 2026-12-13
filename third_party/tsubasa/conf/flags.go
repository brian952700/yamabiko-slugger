// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package conf

import (
	"flag"
	"fmt"
)

// ApplyToFlags overlays a parsed config Doc onto a flag set: for each flag NOT
// explicitly given on the command line, if the Doc has a key equal to the flag's
// name, the flag is set from it (the flag's own parser validates the value, so a
// bool flag wants `true`, a duration wants `30m`, etc.). Command-line flags thus
// override the file, which overrides the built-in defaults.
//
// Config keys are flat and identical to flag names (e.g. `listen = ":15300"`,
// `fec = true`, `fec-min = 3`, `obfs-prefix = "tls"`) — a server config file is
// just "the flags, in a file". Keys matching no flag are reported via warnf (for
// typo detection); pass nil to skip. The "config" key is ignored.
func ApplyToFlags(fs *flag.FlagSet, d *Doc, warnf func(string, ...any)) error {
	explicit := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { explicit[f.Name] = true })

	known := map[string]bool{"config": true}
	var firstErr error
	fs.VisitAll(func(f *flag.Flag) {
		known[f.Name] = true
		if explicit[f.Name] || !d.Has(f.Name) {
			return
		}
		if d.IsArray(f.Name) {
			if firstErr == nil {
				firstErr = fmt.Errorf("config key %q must be a scalar", f.Name)
			}
			return
		}
		if err := fs.Set(f.Name, d.Str(f.Name, "")); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("config key %q: %w", f.Name, err)
		}
	})
	if warnf != nil {
		for _, k := range d.Keys() {
			if !known[k] {
				warnf("unknown config key %q (ignored)", k)
			}
		}
	}
	return firstErr
}
