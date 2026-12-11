//go:build windows

package winengine

import (
	"net/netip"
	"testing"

	"github.com/kekawia/net-switch/internal/wintun"
)

// The TUN offers IPv6 only while another adapter can reach IPv6 on the
// internet. The owner's PC on 2026-12-11 had two DSL lines whose routers
// advertise ::/0 but hand out no IPv6 address: apps waited about 200 ms on
// every new connection while Net Switch offered IPv6 it could not carry.
func TestTunOffersIPv6OnlyWithPublicIPv6Elsewhere(t *testing.T) {
	addrs := func(s ...string) []netip.Addr {
		out := make([]netip.Addr, 0, len(s))
		for _, a := range s {
			out = append(out, netip.MustParseAddr(a))
		}
		return out
	}
	line := func(id string, up, default6 bool, a ...string) Adapter {
		return Adapter{ID: id, Up: up, Default6: default6, Addresses: addrs(a...)}
	}
	tun := line(wintun.DefaultGUID, true, true, "198.18.0.1", "fdfe:dcba:9876::1")
	for _, c := range []struct {
		name     string
		adapters []Adapter
		want     bool
	}{
		{"no adapters", nil, false},
		{"IPv4 lines whose routers advertise ::/0 (link-local is never listed)", []Adapter{
			line("{CABLE}", true, true, "192.168.1.11"), line("{STICK}", true, true, "192.168.2.11"), tun,
		}, false},
		{"unique-local IPv6 only", []Adapter{line("{LAN}", true, true, "192.168.1.11", "fd12:3456::11")}, false},
		{"Net Switch's own TUN", []Adapter{tun}, false},
		{"public IPv6 with a default route", []Adapter{line("{CABLE}", true, true, "192.168.1.11", "2a01:e0a::11"), tun}, true},
		{"TestISP's documentation prefix", []Adapter{line("{TESTISP}", true, true, "198.19.0.1", "2001:db8:19::1"), tun}, true},
		{"public IPv6 on an adapter that is down", []Adapter{line("{CABLE}", false, true, "2a01:e0a::11")}, false},
		{"public IPv6 without an IPv6 default route", []Adapter{line("{CABLE}", true, false, "2a01:e0a::11")}, false},
	} {
		if got := publicIPv6(c.adapters); got != c.want {
			t.Errorf("%s: publicIPv6 = %v, want %v", c.name, got, c.want)
		}
	}
}
