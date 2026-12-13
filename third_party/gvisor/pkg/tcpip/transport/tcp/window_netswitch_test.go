// Net Switch addition, not upstream.
// Licensed under the MIT license; see the repository LICENSE.

package tcp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/waiter"
)

var (
	windowTestLocal = tcpip.AddrFrom4([4]byte{10, 0, 0, 1})
	windowTestPeer  = tcpip.AddrFrom4([4]byte{10, 0, 0, 2})
)

func windowTestSegment(seq, ack uint32, flags header.TCPFlags, window uint16, options []byte) []byte {
	tcpLen := header.TCPMinimumSize + len(options)
	raw := make([]byte, header.IPv4MinimumSize+tcpLen)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{TotalLength: uint16(len(raw)), TTL: 64, Protocol: uint8(header.TCPProtocolNumber), SrcAddr: windowTestPeer, DstAddr: windowTestLocal})
	ip.SetChecksum(^ip.CalculateChecksum())
	th := header.TCP(raw[header.IPv4MinimumSize:])
	th.Encode(&header.TCPFields{SrcPort: 50000, DstPort: 443, SeqNum: seq, AckNum: ack, DataOffset: uint8(tcpLen), Flags: flags, WindowSize: window})
	copy(th[header.TCPMinimumSize:], options)
	th.SetChecksum(^th.CalculateChecksum(header.PseudoHeaderChecksum(header.TCPProtocolNumber, windowTestPeer, windowTestLocal, uint16(tcpLen))))
	return raw
}

// sentBeforeAck accepts a connection from a peer that offers MSS 65491 (a
// 65531-byte MTU, the Windows TUN's) and window scale 8, then reports the
// payload sizes of the new data the endpoint sends for a large write before
// any data ACK when the handshake's ACK offers window<<8 bytes, and how far
// into the stream that data reaches.
func sentBeforeAck(t *testing.T, window uint16) (sizes []int, reach int) {
	t.Helper()
	const mtu = 65531
	link := channel.New(256, mtu, "")
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{NewProtocol},
	})
	defer s.Wait()
	defer s.Close()
	if err := s.CreateNIC(1, link); err != nil {
		t.Fatalf("CreateNIC: %s", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: windowTestLocal.WithPrefix()}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %s", err)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	var wq waiter.Queue
	listener, err := s.NewEndpoint(ProtocolNumber, ipv4.ProtocolNumber, &wq)
	if err != nil {
		t.Fatalf("NewEndpoint: %s", err)
	}
	defer listener.Close()
	if err := listener.Bind(tcpip.FullAddress{Port: 443}); err != nil {
		t.Fatalf("Bind: %s", err)
	}
	// A backlog of one makes the listener answer with a SYN cookie, which
	// drops window scaling.
	if err := listener.Listen(10); err != nil {
		t.Fatalf("Listen: %s", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	inject := func(raw []byte) {
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		link.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}
	read := func(ctx context.Context) header.TCP {
		pkt := link.ReadContext(ctx)
		if pkt == nil {
			return nil
		}
		defer pkt.DecRef()
		view := pkt.ToView()
		defer view.Release()
		raw := bytes.Clone(view.AsSlice())
		return header.TCP(raw[header.IPv4(raw).HeaderLength():])
	}

	mss := []byte{header.TCPOptionMSS, 4, byte((mtu - 40) >> 8), byte((mtu - 40) & 0xff), header.TCPOptionNOP, header.TCPOptionWS, 3, 8}
	inject(windowTestSegment(1000, 0, header.TCPFlagSyn, 65535, mss))
	synAck := read(ctx)
	if synAck == nil || synAck.Flags() != header.TCPFlagSyn|header.TCPFlagAck {
		t.Fatalf("no SYN-ACK: %v", synAck)
	}
	inject(windowTestSegment(1001, synAck.SequenceNumber()+1, header.TCPFlagAck, window, nil))

	var conn tcpip.Endpoint
	for conn == nil {
		if conn, _, err = listener.Accept(nil); err != nil {
			if _, ok := err.(*tcpip.ErrWouldBlock); !ok || ctx.Err() != nil {
				t.Fatalf("Accept: %s", err)
			}
			time.Sleep(time.Millisecond)
		}
	}
	defer conn.Close()
	if _, err := conn.Write(bytes.NewReader(make([]byte, 1<<20)), tcpip.WriteOptions{}); err != nil {
		t.Fatalf("Write: %s", err)
	}

	// Nothing ACKs the data, so the first segment is resent once the resend
	// timer fires (200 ms after it was sent where the handshake gives an RTT
	// sample, 1 s where it doesn't), which can fall inside the quiet wait.
	// Only new data counts: a segment that starts before reach is a resend.
	first := synAck.SequenceNumber() + 1
	for {
		quiet, stop := context.WithTimeout(ctx, 200*time.Millisecond)
		tcp := read(quiet)
		stop()
		if tcp == nil {
			return sizes, reach
		}
		n := len(tcp.Payload())
		start := int(tcp.SequenceNumber() - first)
		if n == 0 || start < reach {
			continue
		}
		if start != reach {
			t.Fatalf("data at stream offset %d, want %d", start, reach)
		}
		sizes = append(sizes, n)
		reach += n
	}
}

func TestSegmentsBoundedToSmallWindow(t *testing.T) {
	// A Windows receiver whose window stays at 64 KiB: one 64 KiB segment
	// would fill it and wait out the receiver's delayed-ACK timer.
	const window = 255 << 8
	sizes, reach := sentBeforeAck(t, window>>8)
	if len(sizes) < 2 {
		t.Fatalf("segments in flight = %v, want at least two in a %d-byte window", sizes, window)
	}
	for _, n := range sizes {
		if n > window/4 {
			t.Errorf("segment of %d bytes, want at most a quarter of the %d-byte window", n, window)
		}
	}
	if reach > window {
		t.Errorf("sent %d bytes into a %d-byte window", reach, window)
	}
}

func TestSegmentsFullSizeInLargeWindow(t *testing.T) {
	// 8191<<8 is about 2 MiB, the window healthy Windows downloads reach:
	// segments stay full size.
	sizes, _ := sentBeforeAck(t, 8191)
	if len(sizes) < 2 {
		t.Fatalf("segments = %v, want several", sizes)
	}
	if sizes[0] < 60000 {
		t.Errorf("first segment of %d bytes, want a full 64 KiB segment", sizes[0])
	}
}
