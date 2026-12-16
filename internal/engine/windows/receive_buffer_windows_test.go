//go:build windows

package winengine

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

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
	// Without a send buffer, a write returns only what the reader took in.
	if err := peer.SetWriteBuffer(0); err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	go func() {
		for block := make([]byte, 4<<10); ; {
			n, err := peer.Write(block)
			accepted.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	settled := func() int64 {
		for {
			before := accepted.Load()
			time.Sleep(300 * time.Millisecond)
			if accepted.Load() == before {
				return before
			}
		}
	}
	if got := settled(); got == 0 || got > 64<<10 {
		t.Errorf("a connection dialed with 16 KB took in %d bytes nobody read", got)
	}
	if err := c.SetReceiveBuffer(1 << 20); err != nil {
		t.Fatal(err)
	}
	// Windows tells the far end about the new room with the next read.
	if _, err := c.TryRead(make([]byte, 16<<10)); err != nil {
		t.Fatal(err)
	}
	if got := settled(); got < 512<<10 {
		t.Errorf("after growing to 1 MB it holds only %d bytes", got)
	}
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
