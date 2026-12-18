// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"net"
	"net/netip"
	"strings"
)

// ObfsWarning is what an end should log at start when it runs the wire to or
// from addr without the outer obfuscation, or "" when there is nothing to say:
// the obfuscation is on, or addr is loopback (a test, or a carrier wrapped in
// something else on this host). Without it every handshake-init begins with four
// zero bytes and every data packet with its session id and an ascending
// counter, in the clear: a classifier needs one rule to recognise the tunnel.
func ObfsWarning(obfs bool, addr string) string {
	if obfs || isLoopbackAddr(addr) {
		return ""
	}
	return "warning: the wire to " + addr + " is not obfuscated: every handshake begins with four zero bytes and every packet with its session id and counter in the clear, which a classifier on the path recognises with one rule. Turn obfuscation on at both ends (-obfs, or obfs.enabled in yamabiko)."
}

// isLoopbackAddr reports whether addr (host:port, or a bare host) names only
// this machine. An empty or unspecified host listens on every interface, so it
// is not.
func isLoopbackAddr(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.IsLoopback()
}
