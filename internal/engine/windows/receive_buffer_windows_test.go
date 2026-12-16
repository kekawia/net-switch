//go:build windows

package winengine

import (
	"context"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A limited app's connection must hold back the far end from its first moment
// and open up again later. Windows announces about what the buffer holds.
func TestTCPReceiveBufferHoldsTheFarEndBack(t *testing.T) {
	hosted(t)
	pool, err := newReadiness()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := pool.close(); err != nil {
			t.Error(err)
		}
	})
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := pool.dial(ctx, loopbackLine(t), loopbackSource(false), unmapped(listener.Addr().(*net.TCPAddr).AddrPort()), 16<<10)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Watch(func() {}); err != nil {
		t.Fatal(err)
	}
	peer, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	go peer.Write(make([]byte, 8<<20)) // ends when the test closes it
	// held is what arrived and nobody read.
	held := func() uint32 {
		t.Helper()
		const FIONREAD = 0x4004667f
		var n, returned uint32
		if err := windows.WSAIoctl(c.handle.Handle("TCP bytes held"), FIONREAD, nil, 0, (*byte)(unsafe.Pointer(&n)), 4, &returned, nil, 0); err != nil {
			t.Fatal(err)
		}
		return n
	}
	fill := func(atLeast uint32) uint32 {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); held() < atLeast; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("it holds only %d bytes, want %d", held(), atLeast)
			}
		}
		time.Sleep(300 * time.Millisecond)
		return held()
	}
	// Windows' own size would hold 64 KB here.
	if got := fill(1); got > 32<<10 {
		t.Errorf("a connection dialed with 16 KB took in %d bytes nobody read", got)
	}
	if err := c.SetReceiveBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	// Windows tells the far end about the new room with the next read.
	if _, err := c.TryRead(make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
	fill(512 << 10)
	c.Close()
	if err := c.SetReceiveBuffer(1 << 20); err == nil {
		t.Error("a closed socket took a size")
	}
}

func TestUDPReceiveBufferReturnsToWindowsOwn(t *testing.T) {
	s, _ := nativeUDPPair(t, "udp4")
	size := func() int {
		t.Helper()
		n, err := windows.GetsockoptInt(s.handle.Handle("UDP receive buffer"), windows.SOL_SOCKET, windows.SO_RCVBUF)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	own := size()
	for _, want := range []int{2 << 20, 100 << 10, 0} {
		if err := s.SetReceiveBuffer(want); err != nil {
			t.Fatal(err)
		}
		if want == 0 {
			want = own
		}
		if got := size(); got != want {
			t.Fatalf("receive buffer %d, want %d", got, want)
		}
	}
	s.Close()
	if err := s.SetReceiveBuffer(0); err == nil {
		t.Error("a closed socket took a size")
	}
}
