package engine

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/flows"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
	"github.com/kekawia/net-switch/internal/engine/testfake"
)

type blockedFirewallRoutes struct {
	healthRoutes
	captured bool
	cleaned  bool
	allows   atomic.Bool // the kill switch lets our card's traffic through
	changed  atomic.Bool // what the platform says when asked for a change
	looks    atomic.Int64
}

func (r *blockedFirewallRoutes) Capture(context.Context) error {
	r.captured = true
	return nil
}

func (r *blockedFirewallRoutes) Cleanup(context.Context) error {
	r.cleaned = true
	return nil
}

func (r *blockedFirewallRoutes) CheckVPNFirewall(context.Context, int, uint16, []byte) (*platform.VPNFirewall, error) {
	if r.allows.Load() {
		return nil, nil
	}
	return &platform.VPNFirewall{
		Blocked:    true,
		SteppedOut: true,
		Blocker:    "WireGuard",
		Reason:     "WireGuard's kill switch blocks Net Switch. Routing is paused so your VPN keeps working.",
	}, nil
}

func (r *blockedFirewallRoutes) VPNFirewallChanged() bool {
	r.looks.Add(1)
	return r.changed.Load()
}

func newBlockedEngine(t *testing.T) (*Engine, *blockedFirewallRoutes, *atomic.Int64, policy.Revision) {
	t.Helper()
	look := vpnFirewallLook
	vpnFirewallLook = 5 * time.Millisecond
	t.Cleanup(func() { vpnFirewallLook = look })
	routes := &blockedFirewallRoutes{}
	var cards atomic.Int64
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := New(ctx, Dependencies{
		OpenTun: func(context.Context) (platform.TunDevice, error) {
			cards.Add(1)
			return testfake.NewTun(), nil
		},
		Routes:    routes,
		Dialer:    testfake.Dialer{},
		Owners:    &testfake.Owners{},
		HealthKey: make([]byte, 32),
	}, flows.Defaults(), nil)
	cfg := policy.Config{Lines: []platform.Line{{ID: "a", Interface: "eth0"}}}
	return e, routes, &cards, policy.Revision{N: 1, Hash: policy.Hash(cfg), Config: cfg}
}

func waitUntil(t *testing.T, what string, done func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out: " + what)
		}
	}
}

func TestEngineStartStepsAsideBeforeCaptureOnVPNFirewall(t *testing.T) {
	e, routes, _, rev := newBlockedEngine(t)
	if _, err := e.Start(context.Background(), rev); err == nil {
		t.Fatal("expected Start to return error when VPN firewall blocks TUN")
	}
	if routes.captured {
		t.Fatal("Capture must not run when CheckVPNFirewall detects a blocking VPN kill switch")
	}
	if !routes.cleaned {
		t.Fatal("expected Cleanup to run on step-aside")
	}
	state, _ := e.LiveState()
	if state != "error" {
		t.Fatalf("expected engine state 'error', got %q", state)
	}
	fw := e.VPNFirewall()
	if fw == nil || !fw.Blocked || !fw.SteppedOut || fw.Blocker != "WireGuard" {
		t.Fatalf("unexpected VPNFirewall status: %+v", fw)
	}
}

// A kill switch that changed turns the shown error into routing off, which
// Control starts again. Until then the engine only looks: every try would put
// the card up and take it down.
func TestSteppedAsideEngineReportsOffOnceTheKillSwitchChanged(t *testing.T) {
	for _, live := range []bool{false, true} {
		name := "a refused start"
		if live {
			name = "a kill switch switched on while routing"
		}
		t.Run(name, func(t *testing.T) {
			e, routes, cards, rev := newBlockedEngine(t)
			routes.allows.Store(live)
			if _, err := e.Start(context.Background(), rev); (err == nil) != live {
				t.Fatalf("start: %v", err)
			}
			if live {
				routes.allows.Store(false)
				fw, _ := routes.CheckVPNFirewall(context.Background(), 0, 0, nil)
				if err := e.StepAsideForVPNFirewall(context.Background(), *fw); err != nil {
					t.Fatal(err)
				}
			}
			waitUntil(t, "the engine looks at the kill switch", func() bool { return routes.looks.Load() > 2*vpnFirewallLooks })
			if state, _ := e.LiveState(); state != "error" || e.VPNFirewall() == nil {
				t.Fatalf("a kill switch that is still there was reported gone: state=%s firewall=%+v", state, e.VPNFirewall())
			}
			routes.changed.Store(true)
			waitUntil(t, "the engine reports routing off", func() bool {
				state, _ := e.LiveState()
				return state == "off"
			})
			if e.VPNFirewall() != nil || e.LastError() != "" {
				t.Fatalf("the kill switch is still shown: %+v %q", e.VPNFirewall(), e.LastError())
			}
			if cards.Load() != 1 {
				t.Fatalf("the card was created %d times while waiting", cards.Load())
			}
			looks := routes.looks.Load()
			routes.allows.Store(true)
			if _, err := e.Start(context.Background(), rev); err != nil {
				t.Fatal("routing doesn't start again:", err)
			}
			defer e.Stop(context.Background())
			if state, _ := e.LiveState(); state != "on" || routes.looks.Load() != looks {
				t.Fatalf("state=%s, looks after the kill switch was gone: %d", state, routes.looks.Load()-looks)
			}
		})
	}
}

// A start in between looks for itself. The old watch must not turn the state of
// that start off.
func TestANewStartEndsTheOldKillSwitchWatch(t *testing.T) {
	e, routes, _, rev := newBlockedEngine(t)
	if _, err := e.Start(context.Background(), rev); err == nil {
		t.Fatal("the kill switch didn't block the start")
	}
	routes.allows.Store(true)
	routes.changed.Store(true)
	if _, err := e.Start(context.Background(), rev); err != nil {
		t.Fatal(err)
	}
	defer e.Stop(context.Background())
	looks := routes.looks.Load()
	time.Sleep(10 * vpnFirewallLook)
	if state, _ := e.LiveState(); state != "on" || routes.looks.Load() > looks+1 {
		t.Fatalf("the old watch is still at work: state=%s looks=%d", state, routes.looks.Load()-looks)
	}
}
