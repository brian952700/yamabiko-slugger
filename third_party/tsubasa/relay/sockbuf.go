// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

// minSocketBuffer is where growBuffer stops asking: below it the system's
// default is as good.
const minSocketBuffer = 64 << 10

// growBuffer asks for a socket buffer of udpSocketBuffer and, refused, for
// three quarters of that, and so on down, and returns the size it got (0 for
// none). Linux and Windows give what they can of any request, but the BSDs
// refuse outright a size over their limit (kern.ipc.maxsockbuf: 2 MiB on
// FreeBSD, 8 MiB on macOS) and leave the default in place -- 42 KB for a
// FreeBSD UDP socket, which the bursts of a fast path overflow. Stepping down
// ends within a quarter of whatever the limit is.
func growBuffer(set func(bytes int) error) int {
	for n := udpSocketBuffer; n >= minSocketBuffer; n = n / 4 * 3 {
		if set(n) == nil {
			return n
		}
	}
	return 0
}
