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
	sizes []int // mu
}

func (p *sizedPeer) SetReceiveBuffer(n int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sizes = append(p.sizes, n)
	return nil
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

// flowDialer also reports what it was told about the flow.
type flowDialer struct {
	testfake.Dialer
	flows chan platform.FlowIdentity
}

func (d flowDialer) DialFlowTCP(ctx context.Context, line string, to netip.AddrPort, flow platform.FlowIdentity) (platform.TCPConn, error) {
	d.flows <- flow
	return d.DialTCP(ctx, line, to)
}
func (d flowDialer) OpenFlowUDP(ctx context.Context, line string, v6 bool, _ platform.FlowIdentity) (platform.UDPConn, error) {
	return d.OpenUDP(ctx, line, v6)
}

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

// Under a limit a new connection starts with a small receive buffer, or it
// takes in a burst at full speed first. It grows when the limit rises.
func TestSmallReceiveBufferGrowsWithTheLimit(t *testing.T) {
	// open connects for an app with this limit and returns a check that a few
	// more bytes get through and which sizes the socket was told since.
	open := func(app *limit.App, dialed int) func(sizes ...int) {
		t.Helper()
		peer := &sizedPeer{readyPeer: newReadyPeer()}
		d := flowDialer{flows: make(chan platform.FlowIdentity, 1), Dialer: testfake.Dialer{TCPFunc: func(context.Context, string, netip.AddrPort) (platform.TCPConn, error) {
			return peer, nil
		}}}
		f, dial := harness(t, &testfake.Controller{Line: "A", AppLimit: app}, d.Dialer)
		f.dialer, f.flowDialer = d, d
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		go io.Copy(io.Discard, c)
		if flow := <-d.flows; flow.ReceiveBuffer != dialed {
			t.Fatalf("dialed with a receive buffer of %d, want %d", flow.ReceiveBuffer, dialed)
		}
		return func(sizes ...int) {
			t.Helper()
			peer.fill(4 << 10)
			waitFor(t, "data stuck", func() bool { return peer.left() == 0 })
			peer.mu.Lock()
			defer peer.mu.Unlock()
			if !slices.Equal(peer.sizes, sizes) {
				t.Fatalf("receive buffers %v, want %v", peer.sizes, sizes)
			}
		}
	}
	app := limited(100<<10, 0)
	expect := open(app, 16<<10)
	expect()
	app.Way(false).Set(1 << 20)
	expect(157286)
	app.Way(false).Set(200 << 10) // it can't shrink
	expect(157286)
	app.Way(false).Set(0)
	expect(157286, 1<<20)
	app.Way(false).Set(1 << 20)
	expect(157286, 1<<20)

	open(nil, 0)()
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
