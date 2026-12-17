//go:build windows

package wintun

import (
	"encoding/binary"

	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

// The signed driver gives each Receive ring entry to Windows by reference, and
// the ring's space comes back strictly in order. Unless something in between
// copies the data (Microsoft Defender's network inspection does), Windows keeps
// a TCP packet in the ring until the app reads it, or for one to two seconds.
// One app that leaves a hundred bytes unread then holds up the space behind
// them, and on a fast line the ring fills and every connection stands still.
//
// Windows joins the fragments of a packet in memory of its own. So a split TCP
// packet goes into the ring as two fragments, normally with one to eight bytes
// in the second, and both entries come back at once. See README.md, "Unread
// data holds the ring".

const (
	splitIPv4 uint32 = 1 << iota
	splitIPv6
)

// SplitData chooses, from the next batch on, whether TCP data of each IP
// version goes to Windows as whole packets or in two fragments each. Not every
// PC lets fragments through: a caller first checks that they arrive.
func (s *Session) SplitData(ipv4, ipv6 bool) {
	var families uint32
	if ipv4 {
		families |= splitIPv4
	}
	if ipv6 {
		families |= splitIPv6
	}
	s.split.Store(families)
}

// piece is the packet of one ring entry: header, then body.
type piece struct{ header, body []byte }

func (p piece) size() int { return len(p.header) + len(p.body) }

// space is the most room the entry can take.
func (p piece) space() uint64 { return uint64(aligned(uint32(p.size())+4) + shiftBytes) }

const fragmentHeader = 8 // what a fragment adds to an IPv6 header

// pieces reports how p goes into the ring, and in how many entries. Headers it
// makes are valid until the next call.
func (r *rings) pieces(p []byte) ([2]piece, int) {
	whole := [2]piece{{body: p}}
	if r.split == 0 {
		return whole, 1
	}
	var ip, added int
	switch {
	case r.split&splitIPv4 != 0 && len(p) >= 40 && p[0] == 0x45 && p[9] == 6 && binary.BigEndian.Uint16(p[6:])&0x3fff == 0:
		ip = 20
	case r.split&splitIPv6 != 0 && len(p) >= 60 && p[0]>>4 == 6 && p[6] == 6:
		ip, added = 40, fragmentHeader
	default:
		return whole, 1
	}
	segment := p[ip:]
	tcp := int(segment[12]>>4) * 4
	if len(segment) <= tcp {
		return whole, 1 // no data, so nothing Windows would keep
	}
	// Every fragment but the last carries a multiple of eight bytes, and the
	// first must carry the whole TCP header.
	first, second := &r.splitHeaders[0], &r.splitHeaders[1]
	cut := min(len(segment)-1, MaxWritePacket-ip-added) &^ 7
	head, at := piece{first[:ip+added], segment[:cut]}, cut
	if cut < tcp {
		// One to four bytes of data behind a header that ends halfway through
		// eight bytes. Four no-operation options bring it to the boundary.
		if tcp == 60 {
			return whole, 1 // no room for options
		}
		cut, at = tcp, tcp+4
		head = piece{header: first[:ip+added+at]}
		padded := head.header[ip+added:]
		copy(padded, segment[:tcp])
		copy(padded[tcp:], []byte{1, 1, 1, 1})
		padded[12] += 1 << 4
		// The sum grows by one in the header length, by the options, and by
		// four in the pseudo header's segment length.
		sum := checksum.Combine(^binary.BigEndian.Uint16(padded[16:]), 1<<12+2*0x0101+4)
		binary.BigEndian.PutUint16(padded[16:], ^sum)
	}
	tail := piece{second[:ip+added], segment[cut:]}
	r.splitID++
	for i, fragment := range [2]piece{head, tail} {
		h, offset, more := fragment.header, uint16(0), uint16(1)
		if i == 1 {
			offset, more = uint16(at), 0
		}
		copy(h[:ip], p)
		if ip == 20 {
			binary.BigEndian.PutUint16(h[2:], uint16(fragment.size()))
			binary.BigEndian.PutUint16(h[4:], uint16(r.splitID))
			binary.BigEndian.PutUint16(h[6:], more<<13|offset/8)
			binary.BigEndian.PutUint16(h[10:], 0)
			binary.BigEndian.PutUint16(h[10:], ^checksum.Checksum(h[:ip], 0))
			continue
		}
		binary.BigEndian.PutUint16(h[4:], uint16(fragment.size()-ip))
		h[6] = 44
		h[40], h[41] = 6, 0
		binary.BigEndian.PutUint16(h[42:], offset|more)
		binary.BigEndian.PutUint32(h[44:], r.splitID)
	}
	return [2]piece{head, tail}, 2
}
