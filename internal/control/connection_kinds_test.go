package control

import (
	"context"
	"reflect"
	"slices"
	"testing"

	"github.com/kekawia/net-switch/internal/apps"
	"github.com/kekawia/net-switch/internal/lines"
)

// PPPoE, as Windows reports it: the cable to the modem has no internet of its
// own, and the connection dialled over it does.
func pppoe() []reading {
	return []reading{
		cable("", reading{"gateway": nil, "ipv4s": []any{}}),
		{"alias": "Broadband Connection", "guid": "{PPP}", "description": "Broadband Connection", "status": "Up", "gateway": "0.0.0.0", "ipv4s": []any{"100.70.1.2"}, "metric": float64(25), "routeMetric": float64(1), "virtual": false, "dialled": true},
	}
}

func TestADialledInternetConnectionIsAnOrdinaryLine(t *testing.T) {
	c, _, clock, _ := testCore(t, map[string]any{})
	read(t, c, pppoe())
	items := c.itemsLocked()
	if len(items) != 1 || items[0].Alias != "Broadband Connection" || items[0].Label != "Broadband Connection" || items[0].IsVirtual() || *items[0].Kind != "dialup" || items[0].Metered {
		t.Fatalf("lines %+v", items)
	}
	// Hung up for longer than a cable gets: it is not traded for one.
	for range 3 {
		read(t, c, []reading{cable("192.0.2.1", reading{"alias": "Ethernet 2", "guid": "{ETH2}"})})
		clock.advance(30000)
	}
	if got := c.itemsLocked()[0].Alias; got != "Broadband Connection" {
		t.Fatalf("a hung-up connection became %s", got)
	}
}

// Versions up to 1.2.4 took such a connection for a VPN. Its line keeps its
// name, its apps and its part, and can combine and fail over from now on.
func TestADialledLineTakenForAVPNBecomesOrdinary(t *testing.T) {
	for _, onlyChosen := range []bool{false, true} {
		c, e, _, _ := newServiceCoreForVPNProxy(t)
		pins := apps.Pins{{Path: `C:\Games\Game.exe`, LineID: "c3"}}
		if err := c.save(map[string]any{"appLines": pins, "lines": append(testLines(), lines.Line{ID: "c3", Alias: "Broadband Connection", Label: "My internet", VPN: true, OnlyChosen: &onlyChosen, Fallback: ptr(false), Weight: 1})}); err != nil {
			t.Fatal(err)
		}
		c.syncLanesLocked()
		if err := c.Routing(context.Background(), true); err != nil {
			t.Fatal(err)
		}
		read(t, c, pppoe())
		if err := c.Supervise(context.Background()); err != nil {
			t.Fatal(err)
		}
		items := c.itemsLocked()
		at := slices.IndexFunc(items, func(l lines.Line) bool { return l.ID == "c3" })
		l := items[at]
		if len(items) != 3 || l.VPN || l.OnlyChosen != nil || l.Fallback != nil || *l.Kind != "dialup" || l.Label != "My internet" || l.Strict != onlyChosen || (at == 0) == onlyChosen {
			t.Fatalf("only chosen %v: %+v", onlyChosen, items)
		}
		if got := c.pinsLocked(); !reflect.DeepEqual(got, pins) {
			t.Fatalf("its app went elsewhere: %+v", got)
		}
		if got := e.Snapshot().Policy; !onlyChosen && got.Lines[0].ID != "c3" || got.Lines[at].VPN {
			t.Fatalf("the engine still treats it as a VPN: %+v", got.Lines)
		}
	}
}

func TestASIMCardIsMobileNotWiFi(t *testing.T) {
	modem := reading{"alias": "Cellular", "guid": "{SIM}", "description": "Fibocom L860-GL WWAN Module", "mediaType": "Wireless WAN", "status": "Up", "gateway": "10.20.30.1", "ipv4s": []any{"10.20.30.2"}, "metric": float64(50), "routeMetric": float64(0)}
	c, _, _, _ := testCore(t, map[string]any{})
	read(t, c, []reading{modem})
	if l := c.itemsLocked()[0]; l.Label != "Mobile" || *l.Kind != "phone" || !l.Metered {
		t.Fatalf("line %+v", l)
	}
	// A line somebody already has keeps its name and its choices.
	c, _, _, _ = testCore(t, map[string]any{"lines": []lines.Line{{ID: "a1", Alias: "Cellular", GUID: ptr("{SIM}"), Label: "Wi-Fi", Kind: ptr("wifi"), Weight: 1}}})
	read(t, c, []reading{modem})
	if l := c.itemsLocked()[0]; l.Label != "Wi-Fi" || l.Metered {
		t.Fatalf("line %+v", l)
	}
}
