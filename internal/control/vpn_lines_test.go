package control

import (
	"context"
	"slices"
	"testing"

	"github.com/kekawia/net-switch/internal/lines"
)

// Tailscale without an exit node, ZeroTier or a company's VPN carry no app to
// the internet. They are offered, not added, and the lines people have stay.
func TestOnlyAVPNThatTakesAllTrafficAddsItself(t *testing.T) {
	c, _, _, _ := newServiceCoreForVPNProxy(t)
	read(t, c, []reading{cable("192.0.2.1")}, vpnReading("Tailscale", "100.64.1.2", false), vpnReading("Mullvad", "10.64.0.2", true))
	if got := lineNames(c); !slices.Equal(got, []string{"Ethernet", "Wi-Fi", "Mullvad"}) {
		t.Fatalf("lines %v", got)
	}
	offered := slices.ContainsFunc(c.State()["candidates"].([]any), func(v any) bool {
		m := v.(map[string]any)
		return m["alias"] == "Tailscale" && m["vpn"] == true && m["hasDefaultRoute"] == false
	})
	if !offered {
		t.Fatalf("Tailscale isn't offered under Add a line: %v", c.State()["candidates"])
	}
	// Added from there, which sends its name only, it is a line for chosen apps.
	if _, err := c.Action(context.Background(), "POST", "/api/lines/add", map[string]any{"alias": "Tailscale"}); err != nil {
		t.Fatal(err)
	}
	read(t, c, []reading{cable("192.0.2.1")}, vpnReading("Mullvad", "10.64.0.2", true))
	if got := lineNames(c); !slices.Equal(got, []string{"Ethernet", "Wi-Fi", "Mullvad", "Tailscale"}) {
		t.Fatalf("a line of its owner's went away: %v", got)
	}
	if l := c.itemsLocked()[3]; !l.VPN || !l.IsOnlyChosen() {
		t.Fatalf("line %+v", l)
	}
}

// vpnCore has a cable that works, routing on, and one VPN line. vpn connects
// it with an address or, without one, turns it off. events runs a while and
// returns what the notifications said meanwhile.
func vpnCore(t *testing.T, name string, onlyChosen bool) (c *Core, e *fakeEngine, vpn func(ip string), events func() []string) {
	t.Helper()
	c, e, clock, _ := newServiceCoreForVPNProxy(t)
	cards := []reading{cable("192.0.2.1", reading{"ipv6": true}), {"alias": "Wi-Fi", "status": "Disconnected", "ipv4s": []any{}, "ipv6": true}}
	read(t, c, cards)
	if err := c.save(map[string]any{"lines": append(c.itemsLocked(), lines.Line{ID: "c3", Alias: name, Label: name, VPN: true, OnlyChosen: &onlyChosen, Fallback: ptr(false), Weight: 1})}); err != nil {
		t.Fatal(err)
	}
	c.syncLanesLocked()
	c.lanes["a1"].health.Up, c.lanes["a1"].health.HadAddress = ptr(true), ptr(true)
	seen := 0
	events = func() []string {
		t.Helper()
		for range 3 {
			clock.advance(5000)
			if err := c.Poll(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		out := []string{}
		for _, ev := range c.events[seen:] {
			out = append(out, ev["kind"].(string)+": "+ev["text"].(string))
		}
		seen = len(c.events)
		return out
	}
	vpn = func(ip string) {
		t.Helper()
		read(t, c, cards, vpnReading(name, ip, !onlyChosen))
	}
	vpn("10.64.0.2")
	if err := c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	events()
	return c, e, vpn, events
}

func wantEvents(t *testing.T, when string, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", when, got, want)
	}
}

// A VPN every app follows goes off: its apps get no internet, and nobody
// looks at Net Switch to learn why.
func TestBlockedAppsAreExplained(t *testing.T) {
	c, _, vpn, events := vpnCore(t, "Proton VPN", false)
	blocked := "blocked: Proton VPN is off. Net Switch is blocking your apps so nothing leaks. Open Net Switch to use Ethernet."
	vpn("")
	wantEvents(t, "the VPN goes off", events(), blocked)
	vpn("10.64.0.2")
	wantEvents(t, "it is back", events(), "up: Proton VPN is back.")

	if err := c.Routing(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	vpn("")
	wantEvents(t, "it goes off while routing is off", events())
	if err := c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, "routing comes on without it", events(), blocked)

	// Use Ethernet, which the window offers.
	if _, err := c.Action(context.Background(), "POST", "/api/lines/update", map[string]any{"id": "c3", "fallback": true}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, "the apps use the cable", events())
	vpn("10.64.0.2")
	wantEvents(t, "the VPN is back with its apps elsewhere", events(), "up: Proton VPN is back.")
	vpn("")
	wantEvents(t, "it goes off and nothing is blocked", events(), "down: Proton VPN is down: it isn’t connected.")
}

func TestBlockedAppsAreExplainedWithoutAnotherLine(t *testing.T) {
	c, _, _, events := vpnCore(t, "Proton VPN", false)
	c.lanes["a1"].health.Up = ptr(false)
	read(t, c, []reading{cable("", reading{"status": "Disconnected", "ipv4s": []any{}})}, vpnReading("Proton VPN", "", true))
	got := events()
	if want := "blocked: Proton VPN is off. Net Switch is blocking your apps so nothing leaks."; !slices.Contains(got, want) {
		t.Fatalf("got %q, want %q among them", got, want)
	}
}

func TestAVPNLineNoAppUsesStaysQuiet(t *testing.T) {
	c, e, vpn, events := vpnCore(t, "Tailscale", true)
	blocked := func() any {
		for _, l := range c.State()["lines"].([]any) {
			if l := l.(map[string]any); l["id"] == "c3" {
				return l["blocked"]
			}
		}
		t.Fatal("no Tailscale line")
		return nil
	}
	if !e.Snapshot().Policy.IPv6 {
		t.Fatal("a VPN line no app uses took IPv6 from the others")
	}
	vpn("")
	wantEvents(t, "it goes off", events())
	if blocked() != false {
		t.Fatal("the window says its apps are blocked")
	}
	vpn("100.64.1.2")
	wantEvents(t, "it is back", events())

	app := `C:\Apps\Chat.exe`
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": app, "line": "c3"}); err != nil {
		t.Fatal(err)
	}
	for range 3 { // IPv6 changes only after half a minute
		events()
	}
	if e.Snapshot().Policy.IPv6 {
		t.Fatal("IPv6 stays on although an app uses a VPN without it")
	}
	vpn("")
	wantEvents(t, "it goes off with an app on it", events(), "blocked: Tailscale is off. Net Switch is blocking the apps on it so nothing leaks. Open Net Switch to use Ethernet.")
	if blocked() != true {
		t.Fatal("the window doesn't say its app is blocked")
	}
	if _, err := c.Action(context.Background(), "POST", "/api/app-line", map[string]any{"path": app, "line": nil}); err != nil {
		t.Fatal(err)
	}
	wantEvents(t, "its last app went elsewhere", events())
	if blocked() != false {
		t.Fatal("still shown as blocking")
	}
}
