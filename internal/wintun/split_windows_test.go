//go:build windows

package wintun

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"math/rand"
	"net/netip"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/packet"
	"golang.org/x/sys/windows"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
)

var splitAddresses = map[bool][2]netip.Addr{
	false: {netip.MustParseAddr("203.0.113.7"), netip.MustParseAddr("198.18.0.1")},
	true:  {netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("fdfe:dcba:9876::1")},
}

// tcpPacket is a packet from the far side with a header of the given length.
func tcpPacket(v6 bool, header int, data []byte) []byte {
	segment := make([]byte, header+len(data))
	binary.BigEndian.PutUint16(segment, 443)
	binary.BigEndian.PutUint16(segment[2:], 50123)
	binary.BigEndian.PutUint32(segment[4:], 0x01020304)
	segment[12], segment[13] = byte(header/4)<<4, 0x18
	for i := 20; i < header; i++ {
		segment[i] = 1
	}
	copy(segment[header:], data)
	ends := splitAddresses[v6]
	binary.BigEndian.PutUint16(segment[16:], ^packet.Sum(segment, packet.Pseudo(ends[0], ends[1], 6, len(segment))))
	return packet.IP(ends[0], ends[1], 6, segment)
}

func splitRings(t *testing.T) *rings {
	t.Helper()
	event, err := windows.CreateEvent(nil, 0, 0, nil)
	must(t, err)
	t.Cleanup(func() { windows.CloseHandle(event) })
	return &rings{receive: ring{make([]byte, ringBytes(MinCapacity)), MinCapacity}, writeEvent: event, split: splitIPv4 | splitIPv6}
}

// drain takes every entry out of the ring, as Windows would see it: cut to the
// length the IP header states.
func (r *rings) drain(t *testing.T) (packets [][]byte) {
	t.Helper()
	for head := r.receive.load(0); ; {
		p, next, err := entry(r.receive.data(), r.receive.capacity, head, r.receive.load(4))
		if errors.Is(err, io.EOF) {
			return
		}
		must(t, err)
		total := int(binary.BigEndian.Uint16(p[2:]))
		if p[0]>>4 == 6 {
			total = 40 + int(binary.BigEndian.Uint16(p[4:]))
		}
		packets = append(packets, bytes.Clone(p[:total]))
		head = next
		r.receive.store(0, head)
	}
}

// join does what Windows does with the two fragments.
func join(t *testing.T, fragments [][]byte) []byte {
	t.Helper()
	a, b := fragments[0], fragments[1]
	if a[0]>>4 == 4 {
		flags, offset := binary.BigEndian.Uint16(a[6:]), binary.BigEndian.Uint16(b[6:])
		if flags != 0x2000 || int(offset)*8 != len(a)-20 || !bytes.Equal(a[4:6], b[4:6]) ||
			checksum.Checksum(a[:20], 0) != 0xffff || checksum.Checksum(b[:20], 0) != 0xffff {
			t.Fatalf("fragments do not belong together: %x %x", a[:20], b[:20])
		}
		return packet.IP(netip.AddrFrom4([4]byte(a[12:])), netip.AddrFrom4([4]byte(a[16:])), a[9], append(bytes.Clone(a[20:]), b[20:]...))
	}
	if a[6] != 44 || b[6] != 44 || binary.BigEndian.Uint16(a[42:]) != 1 || int(binary.BigEndian.Uint16(b[42:])) != len(a)-48 || !bytes.Equal(a[44:48], b[44:48]) {
		t.Fatalf("fragments do not belong together: %x %x", a[:48], b[:48])
	}
	return packet.IP(netip.AddrFrom16([16]byte(a[8:])), netip.AddrFrom16([16]byte(a[24:])), a[40], append(bytes.Clone(a[48:]), b[48:]...))
}

func TestSplitPacketsJoinToTheSameData(t *testing.T) {
	r, rng := splitRings(t), rand.New(rand.NewSource(1))
	for _, v6 := range []bool{false, true} {
		ip := map[bool]int{false: 20, true: 40}[v6]
		for header := 20; header <= 60; header += 4 {
			for _, size := range []int{1, 2, 3, 4, 5, 7, 8, 9, 100, 1460, 9000, 40000, MaxWritePacket - ip - header} {
				data := make([]byte, size)
				rng.Read(data)
				sent := tcpPacket(v6, header, data)
				if n, dropped, err := r.write([][]byte{sent}); n != 1 || dropped != 0 || err != nil {
					t.Fatalf("v6=%t header=%d data=%d: %d %d %v", v6, header, size, n, dropped, err)
				}
				got := r.drain(t)
				if header == 60 && size <= 4 { // no room for the options that would fill it up
					if len(got) != 1 || !bytes.Equal(got[0], sent) {
						t.Fatalf("v6=%t data=%d: the full header was not left alone", v6, size)
					}
					continue
				}
				if len(got) != 2 {
					t.Fatalf("v6=%t header=%d data=%d: %d entries", v6, header, size, len(got))
				}
				for _, fragment := range got {
					if len(fragment) > MaxWritePacket {
						t.Fatalf("v6=%t header=%d data=%d: a fragment of %d bytes", v6, header, size, len(fragment))
					}
				}
				joined := join(t, got)
				if !validIP(joined) {
					t.Fatalf("v6=%t header=%d data=%d: the joined packet's sum is wrong", v6, header, size)
				}
				length := int(joined[ip+12]>>4) * 4
				if !bytes.Equal(joined[ip+length:], data) || !bytes.Equal(joined[ip:ip+12], sent[ip:ip+12]) || joined[ip+13] != sent[ip+13] {
					t.Fatalf("v6=%t header=%d data=%d: the joined packet differs", v6, header, size)
				}
				if padded := header%8 != 0 && size <= 4; length != header && !padded || padded && length != header+4 {
					t.Fatalf("v6=%t header=%d data=%d: TCP header became %d", v6, header, size, length)
				}
			}
		}
	}
}

// Everything that is not TCP data, and every packet of an IP version that does
// not split, goes to Windows byte for byte as before.
func TestSplitLeavesOtherPacketsWhole(t *testing.T) {
	r := splitRings(t)
	ends := splitAddresses[false]
	options := tcpPacket(false, 20, make([]byte, 100))
	options[0] = 0x46
	piece := tcpPacket(false, 20, make([]byte, 100))
	piece[6] = 0x20
	for name, p := range map[string][]byte{
		"UDP":                    packet.IP(ends[0], ends[1], 17, make([]byte, 100)),
		"ACK without data":       tcpPacket(false, 32, nil),
		"IPv6 ACK without data":  tcpPacket(true, 20, nil),
		"IPv4 options":           options,
		"already a fragment":     piece,
		"IPv6 with other header": packet.IP(splitAddresses[true][0], splitAddresses[true][1], 44, make([]byte, 100)),
	} {
		if n, _, err := r.write([][]byte{p}); n != 1 || err != nil {
			t.Fatalf("%s: %d %v", name, n, err)
		}
		if got := r.drain(t); len(got) != 1 || !bytes.Equal(got[0], p) {
			t.Errorf("%s did not stay whole: %d entries", name, len(got))
		}
	}
	for _, v6 := range []bool{false, true} {
		for _, tc := range []struct {
			split   uint32
			entries int
		}{{0, 1}, {splitIPv4, map[bool]int{false: 2, true: 1}[v6]}, {splitIPv6, map[bool]int{false: 1, true: 2}[v6]}} {
			r.split = tc.split
			if _, _, err := r.write([][]byte{tcpPacket(v6, 20, make([]byte, 100))}); err != nil {
				t.Fatal(err)
			}
			if got := r.drain(t); len(got) != tc.entries {
				t.Errorf("v6=%t split=%d: %d entries, want %d", v6, tc.split, len(got), tc.entries)
			}
		}
	}
}

// A ring with room for one fragment gets neither, and over many laps every
// packet that was written comes out complete and in order.
func TestSplitWritesBothFragmentsOrNeither(t *testing.T) {
	r, rng := splitRings(t), rand.New(rand.NewSource(2))
	var expected [][]byte
	var full, written int
	for range 20000 {
		if rng.Intn(20) == 0 {
			got := r.drain(t)
			if len(got) != 2*len(expected) {
				t.Fatalf("%d entries for %d packets", len(got), len(expected))
			}
			for i, data := range expected {
				if joined := join(t, got[2*i:2*i+2]); !validIP(joined) || !bytes.HasSuffix(joined, data) {
					t.Fatalf("packet %d differs", i)
				}
			}
			expected = expected[:0]
		}
		data := make([]byte, 1+rng.Intn(9000))
		rng.Read(data)
		n, dropped, err := r.write([][]byte{tcpPacket(rng.Intn(2) == 0, 20, data)})
		if err != nil || n+dropped != 1 {
			t.Fatal(n, dropped, err)
		}
		if full += dropped; n == 1 {
			written++
			expected = append(expected, data)
		}
	}
	if counts := r.guard.counts; full == 0 || counts.splitPackets != uint64(written) || counts.ignoredHeads != 0 {
		t.Fatalf("full=%d written=%d %+v", full, written, counts)
	}
}
