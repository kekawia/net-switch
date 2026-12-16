package udp

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/testfake"
)

func limited(down, up int64) *limit.App {
	a := &limit.App{}
	a.Way(false).Set(down)
	a.Way(true).Set(up)
	return a
}

// sized records the receive buffers a socket was told.
type sized struct {
	mu    sync.Mutex
	bytes []int
}

func (s *sized) SetReceiveBuffer(n int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bytes = append(s.bytes, n)
	return nil
}
func (s *sized) got() []int { s.mu.Lock(); defer s.mu.Unlock(); return slices.Clone(s.bytes) }

type sizedReady struct {
	*readyDatagram
	*sized
}
type sizedPlain struct {
	*socket
	*sized
}

// limitedNAT is one app's NAT on each kind of socket; from delivers a reply as
// the line would.
func limitedNAT(t *testing.T, kind string, app *limit.App) (n *NAT, c *testfake.Controller, s *socket, sizes *sized, from func([]byte)) {
	t.Helper()
	c = &testfake.Controller{Line: "A", AppLimit: app}
	s, sizes = newSocket(), &sized{}
	var conn platform.UDPConn = sizedPlain{s, sizes}
	from = func(b []byte) { s.in <- wire{b, dest} }
	if kind == "ready" {
		ready := &readyDatagram{socket: s}
		conn = sizedReady{ready, sizes}
		from = func(b []byte) {
			s.in <- wire{b, dest}
			ready.mu.Lock()
			wake := ready.wake
			ready.mu.Unlock()
			if wake != nil {
				wake()
			}
		}
	}
	out := make(chan []byte, 1<<16)
	n = New(context.Background(), nil, c, &testfake.Owners{Value: owner}, &identity{value: owner}, testfake.Dialer{UDPFunc: func(context.Context, string, bool) (platform.UDPConn, error) { return conn, nil }}, testfake.Output{Packets: out}, 1500)
	t.Cleanup(n.Close)
	return n, c, s, sizes, from
}

func TestRepliesAreHeldToTheAppsLimit(t *testing.T) {
	const rate, size = 500 << 10, 1000
	for _, kind := range []string{"ready", "blocking"} {
		t.Run(kind, func(t *testing.T) {
			app := limited(rate, 0)
			n, c, s, sizes, from := limitedNAT(t, kind, app)
			send(n, dest, []byte("hello"))
			await(t, s.out)
			start := time.Now()
			done := make(chan struct{})
			go func() {
				defer close(done)
				for range 1000 {
					from(make([]byte, size))
				}
			}()
			time.Sleep(time.Second)
			got, spent := c.Down.Load(), time.Since(start)
			most := uint64(float64(rate)*(spent.Seconds()+0.025)) + uint64(app.Way(false).Load()) + size
			if got > most || got < rate/2 {
				t.Errorf("received %d in %v, want at most %d and at least %d", got, spent, most, rate/2)
			}
			if want := []int{app.Way(false).Queue()}; !slices.Equal(sizes.got(), want) {
				t.Errorf("receive buffers %v, want %v", sizes.got(), want)
			}
			app.Way(false).Set(0)
			await(t, done)
			waitReplyState(t, func() bool { return c.Down.Load() == 1000*size })
			if got := sizes.got(); len(got) != 2 || got[1] != 0 {
				t.Errorf("receive buffers %v: the system's own size isn't back", got)
			}
		})
	}
}

// Datagrams go out at the limit. One that waited too long gives way to newer
// ones, so a call or a game never runs seconds behind.
func TestSendsAreHeldToTheAppsLimitAndStayFresh(t *testing.T) {
	const rate, size = 100 << 10, 1000
	for _, kind := range []string{"ready", "blocking"} {
		t.Run(kind, func(t *testing.T) {
			app := limited(0, rate)
			n, c, s, _, _ := limitedNAT(t, kind, app)
			type arrival struct {
				made time.Time
				late time.Duration
			}
			start := time.Now()
			stamp := func() []byte {
				b := make([]byte, size)
				d, _ := time.Now().MarshalBinary()
				b[0] = byte(copy(b[1:], d))
				return b
			}
			var worst time.Duration
			received := make(chan struct{})
			ctx, stop := context.WithCancel(t.Context())
			go func() {
				defer close(received)
				for {
					select {
					case w := <-s.out:
						var made time.Time
						if err := made.UnmarshalBinary(w.b[1 : 1+w.b[0]]); err != nil {
							t.Error(err)
							return
						}
						worst = max(worst, time.Since(made))
					case <-ctx.Done():
						return
					}
				}
			}()
			// Five times what the limit lets through.
			for time.Since(start) < time.Second {
				send(n, dest, stamp())
				time.Sleep(2 * time.Millisecond)
			}
			got, spent := c.Up.Load(), time.Since(start)
			stop()
			await(t, received)
			most := uint64(float64(rate)*(spent.Seconds()+0.025)) + uint64(app.Way(true).Load()) + size
			if got > most || got < rate/2 {
				t.Errorf("sent %d in %v, want at most %d and at least %d", got, spent, most, rate/2)
			}
			if n.Dropped.Load() == 0 {
				t.Error("nothing was dropped at five times the limit")
			}
			if worst > limit.MaxWait+250*time.Millisecond {
				t.Errorf("a datagram went out %v after the app sent it", worst)
			}
		})
	}
}

// A fast upload needs more than the usual queue to reach its limit, but one
// session never takes more than a small part of the engine's 32 MB.
func TestQueueGrowsWithTheUploadLimit(t *testing.T) {
	for _, tc := range []struct {
		app            *limit.App
		packets, bytes int
	}{
		{nil, PendingPackets, PendingBytes},
		{limited(10<<20, 0), PendingPackets, PendingBytes}, // downloads only
		{limited(0, 50<<10), PendingPackets, PendingBytes},
		{limited(0, 1310720), 128, 512 << 10},
		{limited(0, 10<<20), 256, limitedPending},
		{limited(0, 1<<30), 256, limitedPending},
	} {
		ticket, err := (&testfake.Controller{AppLimit: tc.app}).Begin("udp", platform.Tuple{})
		if err != nil {
			t.Fatal(err)
		}
		if packets, bytes := (&session{ticket: ticket}).room(); packets != tc.packets || bytes != tc.bytes {
			t.Errorf("%d packets and %d bytes, want %d and %d", packets, bytes, tc.packets, tc.bytes)
		}
	}
}

// Sessions that end while they wait for their turn give up their place, and
// nothing they held is left behind.
func TestClosingWaitingSessionsFreesTheLimit(t *testing.T) {
	for _, kind := range []string{"ready", "blocking"} {
		t.Run(kind, func(t *testing.T) {
			app := limited(10<<10, 10<<10)
			c := &testfake.Controller{Line: "A", AppLimit: app}
			n := New(context.Background(), nil, c, &testfake.Owners{Value: owner}, &identity{value: owner}, testfake.Dialer{UDPFunc: func(context.Context, string, bool) (platform.UDPConn, error) {
				s := newSocket()
				for range 20 {
					s.in <- wire{make([]byte, 1000), dest}
				}
				if kind == "ready" {
					return &readyDatagram{socket: s}, nil
				}
				return s, nil
			}}, testfake.Output{Packets: make(chan []byte, 1<<16)}, 1500)
			for i := range 8 {
				source := netip.AddrPortFrom(local.Addr(), uint16(41000+i))
				for range 20 {
					n.receive(source, dest, 2000, func() ([]byte, []byte, bool) { return make([]byte, 1000), make([]byte, 1000), false })
				}
			}
			waitReplyState(t, func() bool { return c.Up.Load() > 0 && c.Down.Load() > 0 })
			done := make(chan struct{})
			go func() { n.Close(); close(done) }()
			await(t, done)
			if c.Closed.Load() != 8 || c.Pending.Load() != 0 || c.Reply.Load() != 0 {
				t.Fatalf("%d closed, %d pending, %d reply", c.Closed.Load(), c.Pending.Load(), c.Reply.Load())
			}
			for _, up := range []bool{false, true} {
				var turn limit.Turn
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				if err := app.Way(up).Wait(ctx, &turn, 1); err != nil {
					t.Errorf("the next connection never gets its turn: %v", err)
				}
				cancel()
			}
		})
	}
}
