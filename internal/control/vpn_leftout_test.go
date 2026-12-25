package control

import (
	"net/netip"
	"reflect"
	"testing"
)

// What a VPN's route list leaves out follows every reading: a VPN sets its
// routes one by one, and a range that is missing for a moment only must not
// stay open next to it.
func TestWhatAVPNLeavesOutFollowsEveryReading(t *testing.T) {
	c, e, _, events := vpnCore(t, "wg", false)
	for _, leftOut := range [][]string{{"203.0.114.7/32", "9.0.0.0/16"}, {"203.0.114.7/32"}, nil} {
		v := vpnReading("wg", "10.64.0.2", true)
		var want map[string][]netip.Prefix
		if leftOut != nil {
			list := []any{}
			want = map[string][]netip.Prefix{}
			for _, p := range leftOut {
				list = append(list, p)
				want["c3"] = append(want["c3"], netip.MustParsePrefix(p))
			}
			v["leftOut"] = list
		}
		read(t, c, []reading{cable("192.0.2.1")}, v)
		events()
		if got := e.Snapshot().Policy.LeftOut; !reflect.DeepEqual(got, want) {
			t.Fatalf("the engine leaves out %v, want %v", got, want)
		}
	}
}
