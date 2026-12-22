package policy

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/platform"
)

func threeLines() Config {
	return Config{Lines: []platform.Line{{ID: "A"}, {ID: "B"}, {ID: "C"}}, AppLines: map[string]string{"game": "A"}, Lanes: map[string]string{}}
}

func to(addr string, port uint16, name string) Destination {
	return Destination{AddrPort: netip.AddrPortFrom(netip.MustParseAddr(addr), port), Name: name}
}

func TestPlacesMostSpecificWins(t *testing.T) {
	c := threeLines()
	c.Places = map[string][]Place{"game": {
		{Name: "callofduty.com", Line: "B"},
		{Name: "dl.callofduty.com", Line: "C"},
		{Name: "callofduty.com", PortFrom: 443, PortTo: 443, Line: "C"},
		{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Line: "B"},
		{Prefix: netip.MustParsePrefix("203.0.113.0/26"), Line: "C"},
		{Prefix: netip.MustParsePrefix("203.0.113.7/32"), Line: "A"},
		{PortFrom: 27015, PortTo: 27030, Line: "C"},
		{PortFrom: 27020, PortTo: 27020, Line: "B"},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Line: "B"},
	}}
	c.IPv6 = true
	p := compile(t, c)
	for _, tc := range []struct {
		label string
		app   string
		to    Destination
		line  string
	}{
		{"site covers names under it", "game", to("198.51.100.1", 80, "cdn.callofduty.com"), "B"},
		{"site itself", "game", to("198.51.100.1", 80, "callofduty.com"), "B"},
		{"a port beats no port", "game", to("198.51.100.1", 443, "cdn.callofduty.com"), "C"},
		{"a longer name beats a shorter one", "game", to("198.51.100.1", 80, "dl.callofduty.com"), "C"},
		{"a longer name beats a port", "game", to("198.51.100.1", 443, "x.dl.callofduty.com"), "C"},
		{"only whole labels", "game", to("198.51.100.1", 80, "notcallofduty.com"), "A"},
		{"no name read", "game", to("198.51.100.1", 80, ""), "A"},
		{"wide range", "game", to("203.0.113.70", 80, ""), "B"},
		{"narrow range beats wide", "game", to("203.0.113.10", 80, ""), "C"},
		{"exact address beats ranges", "game", to("203.0.113.7", 80, ""), "A"},
		{"exact address beats a name", "game", to("203.0.113.7", 80, "callofduty.com"), "A"},
		{"a name beats a range", "game", to("203.0.113.10", 80, "callofduty.com"), "B"},
		{"narrower ports win", "game", to("198.51.100.1", 27020, ""), "B"},
		{"port range", "game", to("198.51.100.1", 27016, ""), "C"},
		{"outside every place", "game", to("198.51.100.1", 27031, ""), "A"},
		{"mapped IPv4 address", "game", to("::ffff:203.0.113.10", 80, ""), "C"},
		{"IPv6 range", "game", to("2001:db8::1", 80, ""), "B"},
		{"another app keeps its line", "chrome", to("203.0.113.10", 443, "dl.callofduty.com"), "A"},
	} {
		d, combined, err := p.DecideWith(platform.Owner{AppID: tc.app}, 50000, tc.to.AddrPort.Addr().Is6() && !tc.to.AddrPort.Addr().Is4In6(), tc.to, 1, nil)
		if err != nil || d.Line != tc.line || combined {
			t.Errorf("%s: %+v combined=%v %v", tc.label, d, combined, err)
		}
	}
	// An owner Windows cannot tie to one app gets no places, as with pins.
	if d, _, _ := p.DecideWith(platform.Owner{AppID: "game", Ambiguous: true}, 50000, false, to("203.0.113.10", 80, ""), 1, nil); d.Line != "A" {
		t.Errorf("ambiguous owner: %+v", d)
	}
}

func TestPlacesFollowLanesAndBlocks(t *testing.T) {
	c := threeLines()
	c.Places = map[string][]Place{"game": {{Name: "callofduty.com", Line: "B"}, {Name: "activision.com", Line: "C"}}}
	c.Lanes = map[string]string{"B": "A"} // B is down; its flows go to A
	c.Blocked = []string{"C"}             // C hit its data cap
	p := compile(t, c)
	d, _, err := p.DecideWith(platform.Owner{AppID: "game"}, 50000, false, to("198.51.100.1", 443, "dl.callofduty.com"), 1, nil)
	if err != nil || d.Lane != "B" || d.Line != "A" {
		t.Fatalf("down line: %+v %v", d, err)
	}
	if _, _, err := p.DecideWith(platform.Owner{AppID: "game"}, 50000, false, to("198.51.100.1", 443, "activision.com"), 1, nil); err != ErrBlocked {
		t.Fatalf("blocked line: %v", err)
	}
}

func TestWantsName(t *testing.T) {
	c := threeLines()
	c.Places = map[string][]Place{
		"game":    {{Name: "callofduty.com", Line: "B"}},
		"updater": {{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Line: "B"}, {PortFrom: 443, PortTo: 443, Line: "C"}},
	}
	p := compile(t, c)
	if !p.Named() || !p.WantsName(platform.Owner{AppID: "game"}) {
		t.Fatal("an app with a site place must have its first message read")
	}
	for _, o := range []platform.Owner{{AppID: "updater"}, {AppID: "chrome"}, {}, {AppID: "game", Ambiguous: true}} {
		if p.WantsName(o) {
			t.Fatalf("%+v: no site place, nothing to read", o)
		}
	}
	c.Places = map[string][]Place{"updater": c.Places["updater"]}
	if compile(t, c).Named() {
		t.Fatal("no site places, yet Named")
	}
}

func TestPlacesAreChecked(t *testing.T) {
	ok := Place{Name: "callofduty.com", Line: "B"}
	many := func(n int) []Place {
		out := make([]Place, n)
		for i := range out {
			out[i] = Place{PortFrom: uint16(i + 1), PortTo: uint16(i + 1), Line: "B"}
		}
		return out
	}
	for label, places := range map[string]map[string][]Place{
		"upper case name":      {"game": {{Name: "CallOfDuty.com", Line: "B"}}},
		"name with a dot end":  {"game": {{Name: "callofduty.com.", Line: "B"}}},
		"address as a name":    {"game": {{Name: "203.0.113.5", Line: "B"}}},
		"name and address":     {"game": {{Name: "a.example", Prefix: netip.MustParsePrefix("203.0.113.5/32"), Line: "B"}}},
		"unmasked range":       {"game": {{Prefix: netip.MustParsePrefix("203.0.113.5/24"), Line: "B"}}},
		"mapped address":       {"game": {{Prefix: netip.MustParsePrefix("::ffff:203.0.113.5/128"), Line: "B"}}},
		"ports backwards":      {"game": {{Name: "a.example", PortFrom: 20, PortTo: 10, Line: "B"}}},
		"port end alone":       {"game": {{Name: "a.example", PortTo: 10, Line: "B"}}},
		"nothing at all":       {"game": {{Line: "B"}}},
		"unknown line":         {"game": {{Name: "a.example", Line: "Z"}}},
		"same place twice":     {"game": {ok, {Name: "callofduty.com", Line: "C"}}},
		"empty app":            {"": {ok}},
		"no places":            {"game": {}},
		"too many for one app": {"game": many(MaxPlacesPerApp + 1)},
		"too many in all": {
			"a": many(MaxPlacesPerApp), "b": many(MaxPlacesPerApp), "c": many(MaxPlacesPerApp), "d": many(MaxPlacesPerApp), "e": many(1),
		},
	} {
		c := threeLines()
		c.Places = places
		if _, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c}); err == nil {
			t.Errorf("%s: accepted", label)
		}
	}
	c := threeLines()
	c.Places = map[string][]Place{"a": many(MaxPlacesPerApp), "b": many(MaxPlacesPerApp), "c": many(MaxPlacesPerApp), "d": many(MaxPlacesPerApp)}
	compile(t, c)
}

// A policy without places is the same bytes, and so the same hash, as before
// places existed; an engine from before them reads it unchanged.
func TestNoPlacesLeavesThePolicyAsItWas(t *testing.T) {
	b, err := json.Marshal(config())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "places") || strings.Contains(string(b), "prefix") {
		t.Fatalf("places leak into a policy without them: %s", b)
	}
	c := threeLines()
	c.Places = map[string][]Place{"game": {{Prefix: netip.MustParsePrefix("203.0.113.0/24"), PortFrom: 1, PortTo: 2, Line: "B"}, {Name: "a.example", Line: "C"}}}
	p := compile(t, c)
	if d, _ := p.Decide(platform.Owner{AppID: "game"}, 50000, false, 1); d.Line != "A" {
		t.Fatalf("Decide without a destination matched a place: %+v", d)
	}
}

// Any flow that fits none of its app's places gets the very decision it would
// get with no places at all: pins, the main line, Combine and its sequence,
// Auto balancing's picks, failover lanes and blocked lines.
func TestFlowsOutsidePlacesAreUnchanged(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	ids := []string{"A", "B", "C", "D"}
	apps := []string{"", "game", "chrome", "steam", "updater"}
	for round := range 400 {
		c := Config{Lanes: map[string]string{}, AppLines: map[string]string{}, Shares: map[string]uint64{}, IPv6: rng.IntN(2) == 0, Combine: rng.IntN(2) == 0}
		for _, id := range ids {
			c.Lines = append(c.Lines, platform.Line{ID: id})
		}
		for _, id := range ids[1:] {
			if rng.IntN(4) == 0 {
				c.Blocked = append(c.Blocked, id)
			}
		}
		blocked := map[string]bool{}
		for _, id := range c.Blocked {
			blocked[id] = true
		}
		for _, id := range ids {
			if rng.IntN(4) == 0 {
				c.Lanes[id] = ids[rng.IntN(len(ids))]
			}
			if !blocked[id] && rng.IntN(2) == 0 {
				c.Shares[id] = uint64(1 + rng.IntN(5))
			}
		}
		c.AutoBalance = c.Combine && rng.IntN(2) == 0
		for _, app := range apps[1:] {
			if rng.IntN(2) == 0 {
				c.AppLines[app] = ids[rng.IntN(len(ids))]
			}
		}
		plain, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c})
		if err != nil {
			t.Fatal(err)
		}
		// Places that the flows below never fit: other sites, a documentation
		// range, ports 1 to 9.
		c.Places = map[string][]Place{}
		for _, app := range apps[1:] {
			c.Places[app] = []Place{
				{Name: "elsewhere.invalid", Line: ids[rng.IntN(len(ids))]},
				{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Line: ids[rng.IntN(len(ids))]},
				{PortFrom: 1, PortTo: 9, Line: ids[rng.IntN(len(ids))]},
				{Name: "x.example", PortFrom: 1, PortTo: 9, Line: ids[rng.IntN(len(ids))]},
			}
		}
		placed, err := Compile(Revision{N: 2, Hash: Hash(c), Config: c})
		if err != nil {
			t.Fatal(err)
		}
		pick := func(k uint64) (string, bool) {
			targets := plain.ShareTargets()
			if len(targets) == 0 {
				return "", false
			}
			return targets[k%uint64(len(targets))].Lane, true
		}
		for k := uint64(1); k <= 30; k++ {
			owner := platform.Owner{AppID: apps[rng.IntN(len(apps))], Ambiguous: rng.IntN(8) == 0}
			port := uint16(rng.IntN(2) * 50000)
			dest := to(fmt.Sprintf("198.51.100.%d", rng.IntN(256)), uint16(10+rng.IntN(60000)), []string{"", "x.example.com", "example", "dl.callofduty.com"}[rng.IntN(4)])
			ipv6 := rng.IntN(4) == 0
			d1, c1, e1 := plain.DecideWith(owner, port, ipv6, dest, k, pick)
			d2, c2, e2 := placed.DecideWith(owner, port, ipv6, dest, k, pick)
			d2.Revision = d1.Revision
			if d1 != d2 || c1 != c2 || e1 != e2 {
				t.Fatalf("round %d k %d %+v to %+v: without places %+v %v %v, with %+v %v %v", round, k, owner, dest, d1, c1, e1, d2, c2, e2)
			}
		}
	}
}
