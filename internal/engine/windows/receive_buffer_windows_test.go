//go:build windows

package winengine

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"golang.org/x/sys/windows"
)

// The receive buffer of a download under way must really shrink, or its sender
// goes on sending a burst of the old size, and really grow back, or it stays
// slow once the app's limit is gone. SO_RCVBUF succeeds without either on a
// socket that had a size before it connected.
func TestTCPReceiveBufferShrinksAndGrowsBack(t *testing.T) {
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
	// Loopback's own 64 KB packets don't fit the small sizes below.
	config := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) (err error) {
		const ipUserMTU = 76 // IP_USER_MTU
		return errors.Join(c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUserMTU, 1500)
		}), err)
	}}
	listener, err := config.Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	c, peer := dialNative(t, pool, listener.(*net.TCPListener))
	defer c.Close()
	defer peer.Close()
	if _, err := c.Watch(func() {}); err != nil {
		t.Fatal(err)
	}
	go func() { // ends when the test closes it
		for block := make([]byte, 1<<20); ; {
			if _, err := peer.Write(block); err != nil {
				return
			}
		}
	}()
	taken := uint64(0)
	for _, size := range []int{16 << 10, 1 << 20, 128 << 10, 2 << 20} {
		if err := c.SetReceiveBuffer(size); err != nil {
			t.Fatal(err)
		}
		if got, err := c.ReceiveBuffer(); err != nil || got != size {
			t.Errorf("the receive buffer is %d, %v, want %d", got, err, size)
		}
		// What the sender was promised before still arrives, so read that first.
		deadline := time.Now().Add(10 * time.Second)
		for end := taken + 8<<20; taken < end; {
			n, err := c.TryRead(make([]byte, 16<<10))
			if err != nil && !errors.Is(err, platform.ErrWouldBlock) {
				t.Fatal(err)
			}
			taken += uint64(n)
			if time.Now().After(deadline) {
				t.Fatalf("at %d bytes the download stopped %d bytes short", size, end-taken)
			}
		}
		// Wait for the sender to fill the resized buffer (a busy CI runner can
		// take over 300 ms to refill 2 MiB over loopback), then let it settle
		// briefly so an unshrunk buffer still trips the upper bound.
		var unread int
		fillDeadline := time.Now().Add(2 * time.Second)
		for {
			time.Sleep(50 * time.Millisecond)
			info, err := readTCPInfo(c.handle.Handle("TCP bytes arrived"))
			if err != nil {
				t.Fatal(err)
			}
			unread = int(info.BytesIn - taken)
			if unread >= size/2 || time.Now().After(fillDeadline) {
				break
			}
		}
		time.Sleep(150 * time.Millisecond)
		info, err := readTCPInfo(c.handle.Handle("TCP bytes arrived"))
		if err != nil {
			t.Fatal(err)
		}
		// Winsock and TCP each hold about the buffer's size: together up to 3
		// times it in 25 runs, and over 13 times where it didn't shrink.
		unread = int(info.BytesIn - taken)
		t.Logf("a %d byte buffer holds %d unread bytes", size, unread)
		if unread < size/2 || unread > 4*size {
			t.Errorf("a connection with a %d byte buffer took in %d bytes nobody read", size, unread)
		}
	}
	c.Close()
	if err := c.SetReceiveBuffer(1 << 20); err == nil {
		t.Error("a closed socket took a size")
	}
	if _, err := c.ReceiveBuffer(); err == nil {
		t.Error("a closed socket told a size")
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
