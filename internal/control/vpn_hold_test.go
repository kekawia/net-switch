package control

import (
	"context"
	"errors"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/platform"
)

// heldCore is a service whose engine refuses every start because of a VPN's
// kill switch, with that VPN connected, and the count of starts so far.
func heldCore(t *testing.T) (*Core, *fakeEngine, *fakeClock, func() int, func(vpnStatus string)) {
	t.Helper()
	c, e, clock, _ := newServiceCoreForVPNProxy(t)
	e.refuse = errors.New("WireGuard's kill switch blocks Net Switch. Routing is paused so your VPN keeps working.")
	e.firewall = &platform.VPNFirewall{Blocked: true, SteppedOut: true, Blocker: "WireGuard", Reason: e.refuse.Error()}
	starts := func() int {
		n := 0
		for _, call := range e.calls {
			if call == "start" {
				n++
			}
		}
		return n
	}
	network := func(vpnStatus string) {
		t.Helper()
		ips := []any{}
		if vpnStatus == "Up" {
			ips = []any{"10.2.0.2"}
		}
		if err := c.ApplyNetwork(context.Background(), map[string]any{
			"readAt":        float64(c.now()),
			"adapters":      []any{map[string]any{"alias": "Ethernet", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.1"}}},
			"defaultRoutes": []any{map[string]any{"interfaceAddress": "192.0.2.1"}},
			"vpnAdapters":   []any{map[string]any{"alias": "wg", "status": vpnStatus, "ipv4s": ips, "hasDefaultRoute": vpnStatus == "Up"}},
		}, c.generation, c.networkIssued.Add(1)); err != nil {
			t.Fatal(err)
		}
	}
	network("Up")
	return c, e, clock, starts, network
}

func superviseFor(c *Core, clock *fakeClock, seconds int) {
	for range seconds {
		clock.advance(1000)
		_ = c.Supervise(context.Background())
	}
}

// A VPN's kill switch is no failure of ours: it doesn't use up the five tries,
// and nothing is tried while it stays, because every try creates the card. Once
// the engine reports that the firewall changed, routing comes back by itself.
func TestRoutingWaitsForAKillSwitchAndComesBack(t *testing.T) {
	c, e, clock, starts, _ := heldCore(t)
	_ = c.Routing(context.Background(), true)
	if starts() != 1 || len(c.failureTimes) != 0 {
		t.Fatalf("after the refused start: starts=%d failures=%v", starts(), c.failureTimes)
	}
	routing := c.State()["routing"].(map[string]any)
	if routing["vpnFirewall"] == nil || routing["retryAt"] != nil {
		t.Fatalf("the window must hear about the kill switch, and of no planned try: %+v", routing)
	}
	superviseFor(c, clock, 3600)
	if starts() != 1 || len(c.failureTimes) != 0 {
		t.Fatalf("an hour with the VPN on: starts=%d failures=%v", starts(), c.failureTimes)
	}
	// Turned off, nothing waits for the VPN any more, though its kill switch is
	// still there.
	c.wanted = false
	if got := c.State()["routing"].(map[string]any)["vpnFirewall"]; got != nil {
		t.Fatalf("turned off, the window still hears about the kill switch: %v", got)
	}
	c.wanted = true
	// The engine's own watch reports routing off.
	e.refuse, e.s.Status, e.s.Error, e.s.VPNFirewall = nil, "off", nil, nil
	superviseFor(c, clock, 1)
	if starts() != 2 || e.Snapshot().Status != "on" {
		t.Fatalf("routing didn't come back: starts=%d status=%s", starts(), e.Snapshot().Status)
	}
}

// A VPN can leave a filter behind that blocks nothing, so the engine sees no
// change. The VPN going away is worth one try, once its goodbye is over, and a
// try that is refused again waits for the next change.
func TestAChangedNetworkIsWorthOneTryPastAKillSwitch(t *testing.T) {
	c, e, clock, starts, network := heldCore(t)
	_ = c.Routing(context.Background(), true)
	superviseFor(c, clock, 60)
	network("Down")
	superviseFor(c, clock, networkSettleMS/1000-1)
	if starts() != 1 {
		t.Fatal("tried before the network was quiet")
	}
	superviseFor(c, clock, 600)
	if starts() != 2 || len(c.failureTimes) != 0 {
		t.Fatalf("after the VPN went away: starts=%d failures=%v", starts(), c.failureTimes)
	}
	// The same readings again are no change.
	network("Down")
	superviseFor(c, clock, 600)
	if starts() != 2 {
		t.Fatalf("a reading without a change led to a try: starts=%d", starts())
	}
	e.refuse = nil
	network("Up")
	superviseFor(c, clock, 60)
	if starts() != 3 || e.Snapshot().Status != "on" {
		t.Fatalf("starts=%d status=%s", starts(), e.Snapshot().Status)
	}
}

// The VPN goes away before the next try would be due. That still counts then.
func TestAVPNThatLeavesRightAfterARefusedStart(t *testing.T) {
	c, e, clock, starts, network := heldCore(t)
	_ = c.Routing(context.Background(), true)
	superviseFor(c, clock, 2)
	network("Down")
	e.refuse = nil
	superviseFor(c, clock, heldRetryMS/1000)
	if starts() != 2 || e.Snapshot().Status != "on" {
		t.Fatalf("starts=%d status=%s", starts(), e.Snapshot().Status)
	}
}

// A VPN is seen a moment before its kill switch. Its line could carry no app,
// and would block them all once the person turns the VPN off.
func TestAVPNWithAKillSwitchLeavesNoLineBehind(t *testing.T) {
	c, e, clock, _ := newServiceCoreForVPNProxy(t)
	if err := c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	cards := []reading{cable("192.0.2.1")}
	read(t, c, cards, vpnReading("Proton VPN", "10.2.0.2", true))
	if got := lineNames(c); len(got) != 3 {
		t.Fatalf("the VPN isn't a line while routing works: %v", got)
	}
	reason := "Proton VPN's kill switch blocks Net Switch. Routing is paused so your VPN keeps working."
	e.s.Status, e.s.Error = "error", &reason
	e.s.VPNFirewall = &platform.VPNFirewall{Blocked: true, SteppedOut: true, Blocker: "Proton VPN", Reason: reason}
	for range 3 {
		clock.advance(5000)
		read(t, c, cards, vpnReading("Proton VPN", "10.2.0.2", true))
		if got := lineNames(c); len(got) != 2 {
			t.Fatalf("lines while its kill switch holds us: %v", got)
		}
	}
	// The VPN goes off, and the engine says that its kill switch is gone.
	read(t, c, cards, vpnReading("Proton VPN", "", true))
	e.s.Status, e.s.Error, e.s.VPNFirewall = "off", nil, nil
	superviseFor(c, clock, 60)
	if s := e.Snapshot(); s.Status != "on" || len(s.Policy.Blocked) != 0 || s.Policy.Lines[0].VPN {
		t.Fatalf("status %s, lines %+v, blocked %v", s.Status, s.Policy.Lines, s.Policy.Blocked)
	}

	// The same VPN without its kill switch is a line, and stays one when a kill
	// switch comes on much later.
	read(t, c, cards, vpnReading("Proton VPN", "10.2.0.2", true))
	clock.advance(vpnTrialMS)
	e.s.VPNFirewall = &platform.VPNFirewall{Blocked: true, SteppedOut: true, Blocker: "Proton VPN", Reason: reason}
	read(t, c, cards, vpnReading("Proton VPN", "10.2.0.2", true))
	if got := lineNames(c); len(got) != 3 {
		t.Fatalf("a line that worked went away: %v", got)
	}
}

// Firewalls can change many times in a row, for example while a VPN looks for a
// server. Refused starts stay half a minute apart, but a person never waits.
func TestRefusedStartsStayApartButNotAPersonsOwn(t *testing.T) {
	c, e, clock, starts, _ := heldCore(t)
	_ = c.Routing(context.Background(), true)
	for range 5 * heldRetryMS / 1000 {
		e.s.Status, e.s.Error, e.s.VPNFirewall = "off", nil, nil // changed, and blocked again
		superviseFor(c, clock, 1)
	}
	if starts() != 1+5 || len(c.failureTimes) != 0 {
		t.Fatalf("a firewall that never stands still: starts=%d failures=%v", starts(), c.failureTimes)
	}
	e.refuse = nil
	if err := c.Routing(context.Background(), true); err != nil || e.Snapshot().Status != "on" {
		t.Fatalf("a person's own try waited: status=%s err=%v", e.Snapshot().Status, err)
	}
}
