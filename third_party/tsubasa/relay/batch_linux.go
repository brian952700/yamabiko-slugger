// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build linux

package relay

import (
	"encoding/binary"
	"errors"
	"net"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// batchWriter sends several datagrams in one system call (sendmmsg): the
// stream layer's turns produce runs of packets, and a system call per packet
// was most of what a stream cost the server. Runs of full-size datagrams of
// one size to one address go further, as one message the kernel cuts up (UDP
// generic segmentation offload, Linux 4.18): one trip down the stack for
// several instead of one each. Short datagrams go alone.
//
// A run is one packet to a queueing discipline, and netem, which stands for a bad
// path in tests, loses it whole. On a real path what is lost is lost behind the
// card, datagram by datagram, wherever a run begins or ends.
type batchWriter struct {
	v4    *ipv4.PacketConn
	v6    *ipv6.PacketConn
	msgs  []ipv4.Message
	oob   []byte // segment-size control messages, one per message that needs one
	noGSO bool   // the socket refused segmentation: plain messages from now on
	// refused is why, until the caller has logged it (takeRefusal).
	refused error

	// A server on several ports (PortSet): a writer for each socket, and a
	// datagram goes by the one its flow came to.
	set *PortSet
	per []*batchWriter

	fake *faketcpServerConn // a wire under TCP headers, which has a way of its own for runs
}

const (
	gsoMaxSegments = 64    // what every kernel takes (UDP_MAX_SEGMENTS)
	gsoMaxBytes    = 65000 // a message's payload, under the 64 kB a datagram may be
	gsoMinSize     = 1000  // smaller datagrams go alone
)

// newBatchWriter returns a writer for a UDP socket or a fake-TCP wire, or nil for
// any other, which then sends one datagram at a time.
func newBatchWriter(w packetWire) *batchWriter {
	switch w := w.(type) {
	case *PortSet:
		b := &batchWriter{set: w}
		for _, c := range w.socks {
			b.per = append(b.per, newBatchWriter(c))
		}
		for _, c := range w.fakes {
			b.per = append(b.per, newBatchWriter(c))
		}
		return b
	case *faketcpServerConn:
		return &batchWriter{fake: w}
	}
	c, ok := w.(*net.UDPConn)
	if !ok {
		return nil
	}
	la, _ := c.LocalAddr().(*net.UDPAddr)
	if la != nil && la.IP.To4() != nil {
		return &batchWriter{v4: ipv4.NewPacketConn(c)}
	}
	return &batchWriter{v6: ipv6.NewPacketConn(c)}
}

// write sends bufs[i] to addrs[i], all of them unless the socket fails; what is
// under TCP headers as a stack would if joined says that the peers read that
// (crypto.Cap312).
func (b *batchWriter) write(bufs [][]byte, addrs []*net.UDPAddr, joined bool) error {
	if b.set != nil && b.set.known.Load() == 0 {
		b = b.per[0] // every flow is answered from the first socket
	}
	if b.set != nil || b.fake != nil {
		for i := 0; i < len(bufs); {
			j := i + 1
			for j < len(bufs) && sameAddr(addrs[j], addrs[i]) {
				j++
			}
			if b.fake != nil {
				if err := b.fake.l.WriteRun(bufs[i:j], toAddrPort(addrs[i]), joined); err != nil {
					return err
				}
				i = j
				continue
			}
			w := b.per[b.set.sockFor(addrs[i])]
			if err := w.write(bufs[i:j], addrs[i:j], joined); err != nil {
				return err
			}
			if w.refused != nil {
				b.refused, w.refused = w.refused, nil
			}
			i = j
		}
		return nil
	}
	if b.noGSO {
		return b.send(bufs, addrs, false)
	}
	err := b.send(bufs, addrs, true)
	if err != nil && !b.noGSO && gsoRefused(err) {
		// Sent again whole: what went before the failure arrives twice,
		// which a receiver drops, once.
		err2 := b.send(bufs, addrs, false)
		if err2 == nil {
			b.noGSO, b.refused = true, err // the plain messages went: it was the segmentation
		}
		return err2
	}
	return err
}

// takeRefusal returns, once, why segmentation was given up.
func (b *batchWriter) takeRefusal() error {
	err := b.refused
	b.refused = nil
	return err
}

func (b *batchWriter) send(bufs [][]byte, addrs []*net.UDPAddr, gso bool) error {
	b.msgs = b.msgs[:0]
	b.oob = b.oob[:0]
	space := unix.CmsgSpace(2)
	for i := 0; i < len(bufs); {
		j := i + 1
		if gso && len(bufs[i]) >= gsoMinSize {
			// A run: one address, one size but for a shorter last.
			size, total := len(bufs[i]), len(bufs[i])
			for j < len(bufs) && j-i < gsoMaxSegments && sameAddr(addrs[j], addrs[i]) &&
				len(bufs[j]) <= size && len(bufs[j]) >= gsoMinSize && total+len(bufs[j]) <= gsoMaxBytes {
				total += len(bufs[j])
				j++
				if len(bufs[j-1]) < size {
					break // a shorter one ends a run
				}
			}
		}
		m := ipv4.Message{Buffers: bufs[i:j:j], Addr: addrs[i]}
		if j-i > 1 {
			start := len(b.oob)
			b.oob = append(b.oob, make([]byte, space)...)
			putSegmentSize(b.oob[start:], len(bufs[i]))
			m.OOB = b.oob[start : start+space : start+space]
		}
		b.msgs = append(b.msgs, m)
		i = j
	}
	ms := b.msgs
	for len(ms) > 0 {
		var n int
		var err error
		if b.v4 != nil {
			n, err = b.v4.WriteBatch(ms, 0)
		} else {
			n, err = b.v6.WriteBatch(ms, 0)
		}
		if err != nil {
			clear(b.msgs)
			return err
		}
		ms = ms[n:]
	}
	clear(b.msgs)
	return nil
}

// putSegmentSize writes a UDP_SEGMENT control message for segments of size
// bytes into c, which holds CmsgSpace(2).
func putSegmentSize(c []byte, size int) {
	h := (*unix.Cmsghdr)(unsafe.Pointer(&c[0]))
	h.Level = unix.SOL_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	binary.NativeEndian.PutUint16(c[unix.CmsgLen(0):], uint16(size))
}

func sameAddr(a, b *net.UDPAddr) bool {
	return a == b || (a.Port == b.Port && a.IP.Equal(b.IP) && a.Zone == b.Zone)
}

// gsoRefused says whether a send failed for want of segmentation: a kernel
// or device without it, or a route whose path MTU the segments exceed.
func gsoRefused(err error) bool {
	return errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EMSGSIZE)
}
