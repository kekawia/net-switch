package winengine

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"
	"time"
	"unsafe"

	"github.com/kekawia/net-switch/internal/engine"
	"github.com/kekawia/net-switch/internal/winclock"
	"github.com/kekawia/net-switch/internal/wintun"
	"golang.org/x/sys/windows"
)

const (
	// An unread packet comes back within a few milliseconds where Microsoft
	// Defender inspects network data, and after one to two seconds where
	// nothing copies it.
	deliveryHeld    = 200 * time.Millisecond
	deliveryTimeout = time.Second
	fionread        = 0x4004667f
)

// CheckDelivery asks this Windows how it takes TCP data from the TUN. Where an
// app's unread data would keep the ring's space, and so hold up every other
// connection, the data goes over in two fragments from now on, for each IP
// version whose fragments arrive: with Windows' reassembly limit set to zero,
// or behind a firewall that blocks fragments, they do not. Everywhere else
// nothing changes. See internal/wintun/README.md, "Unread data holds the ring".
//
// It runs before capture, so no app's traffic is on the TUN yet. Where it gets
// no answer, something blocks the private address, and it isn't asked again.
func (r *Routes) CheckDelivery(ctx context.Context) {
	held, err := r.checkDelivery(ctx)
	r.deliveryOpen = err == nil && !held
}

// recheckDelivery asks again when the TUN has dropped packets since the last
// answer: what copied the data before, such as Defender's inspection, can be
// switched off while routing is on. While the ring is full the question gets
// lost too, so it is repeated at each tick until there is an answer.
func (r *Routes) recheckDelivery(ctx context.Context) {
	drops := r.TunStats().DroppedPackets
	if !r.deliveryOpen || drops == r.deliveryDrops {
		return
	}
	if held, err := r.checkDelivery(ctx); err == nil {
		r.deliveryOpen, r.deliveryDrops = !held, drops
	}
}

func (r *Routes) checkDelivery(ctx context.Context) (held bool, err error) {
	tun := r.statsTun.Load()
	if held, err = r.keepsUnread(ctx, tun); held {
		tun.SplitData(true, true)
		ipv4, ipv6 := r.deliveryArrives(ctx, false), r.deliveryArrives(ctx, true)
		tun.SplitData(ipv4, ipv6)
	}
	return held, err
}

// askDelivery has the engine's own stack send an answer over the TUN.
func (r *Routes) askDelivery(ctx context.Context, v6 bool) (*net.TCPConn, error) {
	index, network, address := r.healthIndex.Load(), "tcp4", engine.DeliveryCheckIPv4
	if v6 {
		network, address = "tcp6", engine.DeliveryCheckIPv6
	}
	dialer := net.Dialer{Timeout: deliveryTimeout, Control: func(_, _ string, c syscall.RawConn) (err error) {
		if controlErr := c.Control(func(fd uintptr) {
			err = setLineInterface(windows.Handle(fd), Adapter{Index4: index, Index6: index}, v6)
		}); controlErr != nil {
			return controlErr
		}
		return err
	}}
	conn, err := dialer.DialContext(ctx, network, address.String())
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Now().Add(deliveryTimeout)); err != nil {
		conn.Close()
		return nil, err
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn.(*net.TCPConn), nil
}

// keepsUnread leaves an answer unread and reports whether Windows still has not
// returned its ring entry after deliveryHeld.
func (r *Routes) keepsUnread(ctx context.Context, tun *wintun.Session) (bool, error) {
	conn, err := r.askDelivery(ctx, false)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if !within(ctx, deliveryTimeout, func() bool { return unreadBytes(conn) != 0 }) {
		return false, errors.New("no answer arrived")
	}
	before := tun.Stats().Rings
	if before == nil {
		return false, errors.New("the rings are closing or being replaced")
	}
	returned := within(ctx, deliveryHeld, func() bool {
		now := tun.Stats().Rings
		if now == nil {
			return true
		}
		mask := now.Capacity - 1
		return (now.ReceiveTail-now.ReceiveHead)&mask <= (now.ReceiveTail-before.ReceiveTail)&mask
	})
	return !returned && ctx.Err() == nil, ctx.Err()
}

func (r *Routes) deliveryArrives(ctx context.Context, v6 bool) bool {
	conn, err := r.askDelivery(ctx, v6)
	if err != nil {
		return false
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_, err = io.ReadFull(conn, make([]byte, engine.DeliveryAnswer))
	return err == nil
}

// unreadBytes asks without reading: even a pending read of zero bytes could
// make Windows move the data.
func unreadBytes(conn *net.TCPConn) (n uint32) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0
	}
	_ = raw.Control(func(fd uintptr) {
		if failed, _, _ := ioctlsocketProc.Call(fd, fionread, uintptr(unsafe.Pointer(&n))); failed != 0 {
			n = 0
		}
	})
	return n
}

// within reports whether done came true before the time ran out.
func within(ctx context.Context, limit time.Duration, done func() bool) bool {
	for start := winclock.Now(); !done(); {
		if winclock.Since(start) > limit || winclock.System.Wait(ctx, time.Millisecond) != nil {
			return false
		}
	}
	return true
}
