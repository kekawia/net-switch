//go:build windows

package winengine

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/kekawia/net-switch/internal/journal"
	"github.com/kekawia/net-switch/internal/prefixes"
	"github.com/kekawia/net-switch/internal/wintun"
	"golang.org/x/sys/windows"
)

// Windows follows the finest route, then the lowest metric. Ours has metric 0,
// so our card is ahead of a VPN when it has every route the VPN has inside what
// we capture, or a finer one.
func TestCaptureStaysAheadOfAVPNThatTakesEverythingWithAList(t *testing.T) {
	excluding := func(ranges ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, r := range ranges {
			out = append(out, netip.MustParsePrefix(r))
		}
		return prefixes.Without(prefixes.AllIPv4, out)
	}
	// What sets the list of WireGuard's own apps apart from ours: it leaves out
	// 0.0.0.0/8, so 1.1.1.1 is in a finer route than our 0.0.0.0/5.
	wireguardApps := excluding("0.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/3")
	for _, test := range []struct {
		name  string
		vpn   []netip.Prefix
		finer int
	}{
		{"one route", []netip.Prefix{prefixes.AllIPv4}, 0},
		{"everything but private addresses", excluding("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"), 0},
		{"the list of WireGuard's own apps", wireguardApps, 3},
		// One for each length from /6 to /31 around the server's address.
		{"everything but a home network and the server", excluding("192.168.1.0/24", "203.0.114.7/32"), 26},
		{"an office with public addresses", []netip.Prefix{netip.MustParsePrefix("52.95.110.0/24")}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := journal.Fingerprint{"guid": wintun.DefaultGUID, "luid": "7", "index": "9"}
			r := &Routes{}
			for _, p := range capturePrefixes {
				r.capture = append(r.capture, captureRoute(base, p))
			}
			before := len(r.capture)
			r.captureFiner(Adapter{routes: test.vpn})
			r.captureFiner(Adapter{routes: test.vpn}) // every second again
			if got := len(r.capture) - before; got != test.finer {
				t.Fatalf("%d finer routes, want %d: %v", got, test.finer, r.capture[before:])
			}
			var ours []netip.Prefix
			for _, fp := range r.capture {
				if err := (object{&objects{}, "route"}).Validate(fp); err != nil {
					t.Fatal(fp, err)
				}
				ours = append(ours, netip.MustParsePrefix(fp["prefix"]))
			}
			if _, all := prefixes.LeftOut(test.vpn, false); !all {
				return
			}
			finest := func(routes []netip.Prefix, addr netip.Addr) int {
				bits := -1
				for _, p := range routes {
					if p.Contains(addr) {
						bits = max(bits, p.Bits())
					}
				}
				return bits
			}
			for _, vpn := range test.vpn {
				if vpn.IsSingleIP() || !slices.ContainsFunc(capturePrefixes, func(c netip.Prefix) bool { return c.Overlaps(vpn) && c.Bits() < vpn.Bits() }) {
					continue
				}
				if addr := vpn.Addr().Next(); finest(ours, addr) < vpn.Bits() {
					t.Errorf("%s goes to the VPN past Net Switch", addr)
				}
			}
		})
	}
}

func TestRoutesByCardLeaveOutTheDefaultNetSwitchGivesAVPN(t *testing.T) {
	row := func(luid uint64, cidr string, metric uint32) windows.MibIpForwardRow2 {
		p := netip.MustParsePrefix(cidr)
		return windows.MibIpForwardRow2{InterfaceLuid: luid, Metric: metric, Protocol: 3,
			DestinationPrefix: windows.IpAddressPrefix{Prefix: sockaddr(p.Addr()), PrefixLength: uint8(p.Bits())}}
	}
	got := prefixes.ByInterface([]windows.MibIpForwardRow2{row(1, "0.0.0.0/0", 4096), row(1, "8.0.0.0/7", 0), row(2, "0.0.0.0/0", 25), row(1, "2000::/3", 0)})
	want := []netip.Prefix{netip.MustParsePrefix("8.0.0.0/7"), netip.MustParsePrefix("2000::/3")}
	if !slices.Equal(got[1], want) || !slices.Equal(got[2], []netip.Prefix{prefixes.AllIPv4}) {
		t.Fatalf("got %v", got)
	}
}
