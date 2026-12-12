//go:build windows

package wintun

import (
	"bytes"
	"fmt"
	"io"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// smallWindowMinMBps is the lowest rate the small-window echo must reach.
const smallWindowMinMBps = 8

// TestWintunSmallReceiveWindow echoes 4 MiB through the adapter at the engine's
// packet size to a host socket whose receive buffer is pinned at 64 KiB, so
// Windows offers a window of about one full-size segment. Before the stack
// bounded its segments to a quarter of the window, each 64 KiB segment waited
// for Windows' delayed ACK and the echo crawled at about 1 MB/s: the ARM64
// installed comparison's downloads that missed their deadline (2026-12-12).
func TestWintunSmallReceiveWindow(t *testing.T) {
	requireRunner(t)
	f := fixtureOnAdapter(t, "ours", newAdapterMTU(t, 0, MaxWritePacket))
	f.stopEcho()
	f.linkMTU = MaxWritePacket
	f.stopEcho = tcpEcho(t, f)

	pinned := func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_RCVBUF, 64<<10)
		}); cerr != nil {
			return cerr
		}
		return err
	}
	c, err := dialHostTCP4Control(t, pinned)
	must(t, err)
	defer c.Close()
	c.SetDeadline(time.Now().Add(25 * time.Second))

	const size = 4 << 20
	content := make([]byte, size)
	for i := range content {
		content[i] = byte(i*13 + i/251)
	}
	start := ticks()
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(content)
		written <- err
	}()
	got := make([]byte, size)
	n, readErr := io.ReadFull(c, got)
	seconds := elapsed(start).Seconds()
	c.Close()
	writeErr := <-written
	rate := float64(n) / seconds / 1e6
	report(t, map[string]any{"test": "small_receive_window", "arch": runtime.GOARCH, "bytes": n, "seconds": seconds,
		"MBps": rate, "read_error": fmt.Sprint(readErr), "write_error": fmt.Sprint(writeErr), "fault": fmt.Sprint(f.fault())})
	if readErr != nil {
		t.Fatalf("echoed %d of %d bytes in %.1f s (%.2f MB/s): %v", n, size, seconds, rate, readErr)
	}
	if writeErr != nil {
		t.Fatalf("write: %v", writeErr)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("the echoed bytes differ from the sent bytes")
	}
	if rate < smallWindowMinMBps {
		t.Fatalf("echoed %d bytes at %.2f MB/s through a 64 KiB receive window, want at least %d MB/s", n, rate, smallWindowMinMBps)
	}
}
