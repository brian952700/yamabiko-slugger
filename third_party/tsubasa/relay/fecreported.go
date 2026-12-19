// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import "github.com/AFK-in-RL/tsubasa/link"

// fecReported remembers, for the link an end reports on, how many of the
// peer's symbols had arrived when it last told the peer how much redundancy to
// send.
//
// The report is about what arrived: how much of it was lost, so how many
// repairs to ask for. With nothing arrived since the last one there is
// nothing to say that the last did not, and it used to be said anyway, every
// two seconds each way for as long as the session lived: on an idle session
// the only thing on the wire, a radio woken for it on a phone, and nothing a
// browser's connection does. A link's first report always goes, and the peer
// keeps what it was last asked for.
//
// Only the peer's symbols count, not its reports: an end that answered a
// report with a report would be answered in turn, for ever.
type fecReported struct {
	l       *link.Link
	symbols uint64
	sent    bool
}

// due says whether l has something to report now, and takes it as reported.
func (f *fecReported) due(l *link.Link) bool {
	n := l.SymbolsArrived()
	if f.l == l && f.sent && n == f.symbols {
		return false
	}
	f.l, f.symbols, f.sent = l, n, true
	return true
}
