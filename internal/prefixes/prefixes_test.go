package prefixes

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func list(s string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range strings.Fields(s) {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}

func TestWithoutLeavesTheRestInOrder(t *testing.T) {
	got := Without(AllIPv4, list("0.0.0.0/2 192.168.1.0/24 ::/0"))
	want := list(`64.0.0.0/2 128.0.0.0/2 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13 192.168.0.0/24
		192.168.2.0/23 192.168.4.0/22 192.168.8.0/21 192.168.16.0/20 192.168.32.0/19 192.168.64.0/18
		192.168.128.0/17 192.169.0.0/16 192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10
		193.0.0.0/8 194.0.0.0/7 196.0.0.0/6 200.0.0.0/5 208.0.0.0/4 224.0.0.0/3`)
	if !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
	if got := Without(netip.MustParsePrefix("10.1.0.0/16"), list("10.0.0.0/8")); got != nil {
		t.Fatalf("a range inside a taken one has nothing left, got %v", got)
	}
}

// excluding is what an AllowedIPs calculator answers for everything except these.
func excluding(s string) []netip.Prefix { return Without(AllIPv4, list(s)) }

func TestLeftOutJudgesRealAllowedIPsLists(t *testing.T) {
	// The list WireGuard's Mac and phone apps make for "Exclude private IPs":
	// TunnelViewModel.swift, ipv4DefaultRouteModRFC1918String.
	wireguardApps := list(`1.0.0.0/8 2.0.0.0/8 3.0.0.0/8 4.0.0.0/6 8.0.0.0/7 11.0.0.0/8 12.0.0.0/6 16.0.0.0/4
		32.0.0.0/3 64.0.0.0/2 128.0.0.0/3 160.0.0.0/5 168.0.0.0/6 172.0.0.0/12 172.32.0.0/11 172.64.0.0/10
		172.128.0.0/9 173.0.0.0/8 174.0.0.0/7 176.0.0.0/4 192.0.0.0/9 192.128.0.0/11 192.160.0.0/13
		192.169.0.0/16 192.170.0.0/15 192.172.0.0/14 192.176.0.0/12 192.192.0.0/10 193.0.0.0/8 194.0.0.0/7
		196.0.0.0/6 200.0.0.0/5 208.0.0.0/4`)
	private := "10.0.0.0/8 172.16.0.0/12 192.168.0.0/16"
	country := func(ranges int) string {
		var b strings.Builder
		for i := range ranges {
			b.WriteString(netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(20 + i/128), byte(i % 128 * 2), 0, 0}), 21).String() + " ")
		}
		return b.String()
	}
	for _, test := range []struct {
		name    string
		routes  []netip.Prefix
		leftOut string
		all     bool
	}{
		{"one route for everything", list("0.0.0.0/0"), "", true},
		{"two halves, WireGuard without its kill switch", list("0.0.0.0/1 128.0.0.0/1"), "", true},
		{"the list of WireGuard's own apps", wireguardApps, "", true},
		{"a calculator's list without private ranges", excluding(private), "", true},
		{"a calculator's list without one home network", excluding("192.168.1.0/24"), "", true},
		{"without a home network and the server", excluding("192.168.1.0/24 203.0.114.7/32"), "203.0.114.7/32", true},
		{"without private ranges, a bank and a game", excluding(private + " 91.198.174.0/24 162.249.72.0/21"), "91.198.174.0/24 162.249.72.0/21", true},
		{"without a small country", excluding(private + " " + country(107)), country(107), true},
		{"without a country of many ranges", excluding(country(1751)), "", false},
		{"without a country of many addresses", excluding("20.0.0.0/8 58.0.0.0/7 110.0.0.0/7"), "", false},
		{"half of the internet", list("0.0.0.0/1"), "", false},
		{"an office", list("10.0.0.0/8 198.51.100.0/24 52.95.110.0/24"), "", false},
		{"a private network such as Tailscale", list("100.64.0.0/10 100.100.100.100/32"), "", false},
		{"no routes", nil, "", false},
	} {
		leftOut, all := LeftOut(test.routes, false)
		if want := list(test.leftOut); all != test.all || !slices.Equal(leftOut, want) {
			t.Errorf("%s: all=%v left out %v, want %v %v", test.name, all, leftOut, test.all, want)
		}
	}
	for _, test := range []struct {
		routes string
		all    bool
	}{
		{"::/0", true},
		{"::/1 8000::/1", true},
		{"2000::/3", true},
		{"::/1 8000::/2 c000::/3 e000::/4 f000::/5 f800::/6 fe00::/9 fec0::/10 ff00::/8", true}, // without private and local ranges
		{"fd7a:115c:a1e0::/48", false},
		{"2a07:b944::/64", false},
		{"0.0.0.0/0", false},
	} {
		if leftOut, all := LeftOut(list(test.routes), true); all != test.all || len(leftOut) != 0 {
			t.Errorf("%s: all=%v left out %v, want %v", test.routes, all, leftOut, test.all)
		}
	}
}
