package tcp

import (
	"context"
	"io"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/limit"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/testfake"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// sizedPeer is a peer whose receive buffer can be set, as Windows' sockets.
type sizedPeer struct {
	*readyPeer
	size  int   // mu
	sizes []int // mu; as they were set
}

func (p *sizedPeer) SetReceiveBuffer(n int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.size, p.sizes = n, append(p.sizes, n)
	return nil
}

func (p *sizedPeer) ReceiveBuffer() (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.size, nil
}

func (p *readyPeer) fill(n int) {
	p.mu.Lock()
	p.download.Write(make([]byte, n))
	wake := p.wake
	p.mu.Unlock()
	if wake != nil {
		wake()
	}
}

func (p *readyPeer) left() int { p.mu.Lock(); defer p.mu.Unlock(); return p.download.Len() }

func limited(down, up int64) *limit.App {
	a := &limit.App{}
	a.Way(false).Set(down)
	a.Way(true).Set(up)
	return a
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
	}
}

// Both kinds of relay hold an app's connections together to its limit, in both
// directions, and let go at once when the limit is removed.
func TestRelaysHoldTheAppsLimit(t *testing.T) {
	const rate, connections, size = 2 << 20, 4, 2 << 20
	for _, kind := range []string{"ready", "spliced"} {
		for _, up := range []bool{false, true} {
			name := kind + " download"
			app := limited(rate, 0)
			if up {
				name, app = kind+" upload", limited(0, rate)
			}
			t.Run(name, func(t *testing.T) {
				control := &testfake.Controller{Line: "A", AppLimit: app}
				far := make(chan func(), connections)
				d := testfake.Dialer{TCPFunc: func(context.Context, string, netip.AddrPort) (platform.TCPConn, error) {
					if kind == "ready" {
						p := newReadyPeer()
						far <- func() { p.fill(size) }
						return p, nil
					}
					near, server := testfake.Pair()
					far <- func() { server.Write(make([]byte, size)) }
					go io.Copy(io.Discard, server)
					return near, nil
				}}
				_, dial := harness(t, control, d)
				var work sync.WaitGroup
				var conns []*gonet.TCPConn
				for range connections {
					c, err := dial()
					if err != nil {
						t.Fatal(err)
					}
					conns = append(conns, c)
					work.Go(func() { io.Copy(io.Discard, c) })
				}
				moved, unlimited := &control.Down, &control.Up
				if up {
					moved, unlimited = unlimited, moved
				}
				start := time.Now()
				for _, c := range conns {
					send := <-far
					work.Go(func() {
						if up {
							c.Write(make([]byte, size))
						} else {
							send()
						}
					})
				}
				time.Sleep(time.Second)
				got, spent := moved.Load(), time.Since(start)
				// What the time allows, what a quiet app may save up, and one
				// load for each connection.
				most := uint64(float64(rate)*(spent.Seconds()+0.025)) + connections*uint64(app.Way(up).Load())
				if got > most || got < rate/2 {
					t.Errorf("moved %d in %v, want at most %d and at least %d", got, spent, most, rate/2)
				}
				if unlimited.Load() != 0 {
					t.Errorf("the other way moved %d", unlimited.Load())
				}
				app.Way(up).Set(0)
				waitFor(t, "a removed limit still holds", func() bool { return moved.Load() == connections*size })
				for _, c := range conns {
					c.Close()
				}
				work.Wait()
			})
		}
	}
}

// What the receive buffer holds arrives in one burst at full speed. So under a
// limit a new connection starts with a small one, the buffer of a download
// under way shrinks, and both follow the limit from then on.
func TestReceiveBufferFollowsTheLimit(t *testing.T) {
	// open connects for an app with this limit, with a buffer of the system's
	// own size, and returns a check that a few more bytes get through and which
	// sizes the socket was told since.
	open := func(t *testing.T, app *limit.App, size int) (*sizedPeer, func(sizes ...int)) {
		t.Helper()
		peer := &sizedPeer{readyPeer: newReadyPeer(), size: size}
		_, dial := harness(t, &testfake.Controller{Line: "A", AppLimit: app}, testfake.Dialer{TCPFunc: func(context.Context, string, netip.AddrPort) (platform.TCPConn, error) {
			return peer, nil
		}})
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go io.Copy(io.Discard, c)
		return peer, func(sizes ...int) {
			t.Helper()
			peer.fill(4 << 10)
			// If the previous relay step was still inside its read loop when
			// fill ran, fill's wake schedules one follow-up step that runs fit.
			// Wait for both the bytes to drain and any expected resize to land.
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
				peer.mu.Lock()
				done := peer.download.Len() == 0 && len(peer.sizes) >= len(sizes)
				got := append([]int(nil), peer.sizes...)
				left := peer.download.Len()
				peer.mu.Unlock()
				if done {
					if !slices.Equal(got, sizes) {
						t.Fatalf("receive buffers %v, want %v", got, sizes)
					}
					return
				}
				if time.Now().After(deadline) {
					t.Fatalf("receive buffers %v, want %v (left %d)", got, sizes, left)
				}
			}
		}
	}
	t.Run("started under the limit", func(t *testing.T) {
		app := limited(100<<10, 0)
		_, expect := open(t, app, 64<<10)
		expect(16 << 10)
		app.Way(false).Set(300 << 10)
		expect(16<<10, 46080)
		app.Way(false).Set(250 << 10) // too little to bother
		expect(16<<10, 46080)
		app.Way(false).Set(100 << 10)
		expect(16<<10, 46080, 16<<10)
		app.Way(false).Set(0)
		expect(16<<10, 46080, 16<<10, 64<<10) // what it had
		app.Way(false).Set(100 << 10)
		expect(16<<10, 46080, 16<<10, 64<<10, 16<<10)
	})
	// The system won't grow it again, so it follows what the download moves,
	// and no further: all that is offered still arrives after the next limit.
	for name, high := range map[string]int64{"limit gone": 0, "limit raised": 1 << 30} {
		t.Run(name, func(t *testing.T) {
			app := limited(0, 0)
			peer, expect := open(t, app, 64<<10)
			peer.fill(8 << 20) // long ago, so it says nothing about the speed now
			expect()
			app.Way(false).Set(100 << 10)
			expect(16 << 10)
			app.Way(false).Set(high)
			expect(16<<10, 64<<10)
			peer.fill(600 << 10)
			waitFor(t, "data stuck", func() bool { return peer.left() == 0 })
			time.Sleep(time.Second)
			peer.fill(4 << 10)
			waitFor(t, "data stuck", func() bool { return peer.left() == 0 })
			size, _ := peer.ReceiveBuffer()
			if size < 100<<10 || size > 616<<10 {
				t.Fatalf("a download that moved 600 KB in a second has a receive buffer of %d KB", size>>10)
			}
			time.Sleep(time.Second)
			expect(16<<10, 64<<10, size) // slower now, and left alone
			app.Way(false).Set(100 << 10)
			expect(16<<10, 64<<10, size, 16<<10)
		})
	}
	t.Run("under way before the limit", func(t *testing.T) {
		app := limited(0, 0)
		_, expect := open(t, app, 4<<20)
		expect()
		app.Way(false).Set(1 << 20)
		expect(157286)
		app.Way(false).Set(0)
		expect(157286, 4<<20) // what it had
		expect(157286, 4<<20)
	})
	t.Run("outgrows the limit later", func(t *testing.T) {
		peer, expect := open(t, limited(2<<20, 0), 256<<10)
		expect()
		peer.mu.Lock()
		peer.size = 1 << 20
		peer.mu.Unlock()
		time.Sleep(time.Second)
		expect(314572)
	})
	t.Run("no limit", func(t *testing.T) {
		_, expect := open(t, nil, 4<<20)
		expect()
	})
}

// Cutting off or closing connections that wait for their turn closes them at
// once and leaves the app's others their full speed.
func TestClosingWaitingRelaysFreesTheLimit(t *testing.T) {
	for _, kind := range []string{"ready", "spliced"} {
		t.Run(kind, func(t *testing.T) {
			control := flows.New(flows.Defaults(), nil)
			cfg := policy.Config{Lines: []platform.Line{{ID: "A"}}, AppLimits: map[string]policy.AppLimit{"app": {Down: policy.MinAppLimit}}}
			if _, err := control.Apply(policy.Revision{N: 1, Hash: policy.Hash(cfg), Config: cfg}); err != nil {
				t.Fatal(err)
			}
			dial := harnessOwners(t, control, testfake.Dialer{TCPFunc: func(context.Context, string, netip.AddrPort) (platform.TCPConn, error) {
				if kind == "ready" {
					p := newReadyPeer()
					p.download.Write(make([]byte, 1<<20))
					return p, nil
				}
				near, server := testfake.Pair()
				go server.Write(make([]byte, 1<<20))
				return near, nil
			}}, &testfake.Owners{Value: platform.Owner{AppID: "app"}})
			for range 8 {
				c, err := dial()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				go io.Copy(io.Discard, c)
			}
			waitFor(t, "nothing arrived", func() bool { return control.Totals().Apps["app"].Down > 0 })
			if closed, err := control.CloseFlows(flows.Selector{App: "app"}, 0); err != nil || closed.Closed != 8 {
				t.Fatalf("closed %+v, %v", closed, err)
			}
			waitFor(t, "connections waiting for their turn stayed open", func() bool { return control.Stats().Flows == 0 })
		})
	}
}
