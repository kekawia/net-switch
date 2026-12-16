package engine

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/kekawia/net-switch/internal/apppath"
	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/engine/policy"
)

func TestNativePlacesKeyByPinIdentityAndDropWhatTheEngineWouldRefuse(t *testing.T) {
	p := legacyPolicy(3, false, false)
	p.Places = []AppPlaces{
		{Path: gamePin, Places: []policy.Place{{Name: "old.example", Line: "aa"}}},
		{Path: `C:\GAMES\Game.exe`, Places: []policy.Place{ // the same app: its later places win
			{Name: "callofduty.com", Line: "bb"},
			{Name: "callofduty.com", Line: "cc"},                                   // the same place again
			{Name: "Bad Name", Line: "bb"},                                         // not a site name
			{Prefix: netip.MustParsePrefix("203.0.113.0/24"), Line: "gone"},        // a removed line
			{Prefix: netip.MustParsePrefix("203.0.113.5/24"), Line: "bb"},          // not a range start
			{PortFrom: 443, PortTo: 443, Line: "cc"},                               // ports alone
			{Prefix: netip.MustParsePrefix("2001:db8::/32"), Line: "bb"},           // IPv6 range
			{Name: "steamcontent.com", PortFrom: 27015, PortTo: 27030, Line: "aa"}, // name and ports
		}},
		{Path: `C:\Tools\tool.exe`, Places: []policy.Place{{Name: "x.example", Line: "gone"}}},
	}
	r, err := NativeRevision(Revision{Number: 9, Policy: p}, apppath.Windows)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]policy.Place{gameID: {
		{Name: "callofduty.com", Line: "bb"},
		{PortFrom: 443, PortTo: 443, Line: "cc"},
		{Prefix: netip.MustParsePrefix("2001:db8::/32"), Line: "bb"},
		{Name: "steamcontent.com", PortFrom: 27015, PortTo: 27030, Line: "aa"},
	}}
	if !reflect.DeepEqual(r.Config.Places, want) {
		t.Fatalf("places\n got %+v\nwant %+v", r.Config.Places, want)
	}
	compiled, err := policy.Compile(r)
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := compiled.DecideWith(platform.Owner{AppID: gameID}, 50000, false, policy.Destination{AddrPort: netip.MustParseAddrPort("198.51.100.1:443"), Name: "dl.callofduty.com"}, 1, nil)
	if err != nil || d.Line != "bb" {
		t.Fatalf("pinned to bb, a site place on bb: %+v %v", d, err)
	}
}

func TestNativeLimitsDropWhatTheEngineWouldRefuse(t *testing.T) {
	p := legacyPolicy(2, false, false)
	p.Limits = []AppLimit{
		{Path: gamePin, Down: 1 << 20, Up: 5}, // the upload is too low
		{Path: `C:\Tools\tool.exe`, Down: -1},
		{Path: "", Down: 1 << 20},
		{Path: `C:\Tools\backup.exe`, Up: policy.MinAppLimit},
	}
	r, err := NativeRevision(Revision{Number: 5, Policy: p}, apppath.Windows)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]policy.AppLimit{gameID: {Down: 1 << 20}, `c:\tools\backup.exe`: {Up: policy.MinAppLimit}}
	if !reflect.DeepEqual(r.Config.AppLimits, want) {
		t.Fatalf("limits\n got %+v\nwant %+v", r.Config.AppLimits, want)
	}
	if _, err := policy.Compile(r); err != nil {
		t.Fatal(err)
	}
	p.Limits = nil
	if r, _ := NativeRevision(Revision{Number: 6, Policy: p}, apppath.Windows); r.Config.AppLimits != nil {
		t.Fatal("an empty list of limits reached the engine")
	}
}

func TestNativePlacesKeepTheEngineLimits(t *testing.T) {
	p := legacyPolicy(2, false, false)
	for app := range 5 {
		a := AppPlaces{Path: fmt.Sprintf(`C:\Games\game%d.exe`, app)}
		for i := range policy.MaxPlacesPerApp + 3 {
			a.Places = append(a.Places, policy.Place{PortFrom: uint16(i + 1), PortTo: uint16(i + 1), Line: "bb"})
		}
		p.Places = append(p.Places, a)
	}
	r, err := NativeRevision(Revision{Number: 3, Policy: p}, apppath.Windows)
	if err != nil {
		t.Fatal(err)
	}
	total := 0
	for id, list := range r.Config.Places {
		if len(list) != policy.MaxPlacesPerApp {
			t.Fatalf("%s: %d places", id, len(list))
		}
		total += len(list)
	}
	if total != policy.MaxPlaces || r.Config.Places[`c:\games\game4.exe`] != nil {
		t.Fatalf("%d places in all, the fifth app kept: %v", total, r.Config.Places[`c:\games\game4.exe`] != nil)
	}
	if _, err := policy.Compile(r); err != nil {
		t.Fatal(err)
	}
	// No places: the revision has none, so its bytes are as before places.
	p.Places = nil
	if r, _ := NativeRevision(Revision{Number: 4, Policy: p}, apppath.Windows); r.Config.Places != nil {
		t.Fatal("an empty list of places reached the engine")
	}
}
