// Package prefixes does the set arithmetic on address ranges that routing
// needs: what is left of a range, and whether a VPN's routes take everything.
package prefixes

import "net/netip"

var (
	AllIPv4 = netip.MustParsePrefix("0.0.0.0/0")
	AllIPv6 = netip.MustParsePrefix("::/0")
)

// notInternet are the IPv4 ranges no host on the internet has an address in:
// private and local ones, documentation, benchmarks, multicast and reserved.
// https://www.iana.org/assignments/iana-ipv4-special-registry
var notInternet = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"),
}

// internetIPv6 is what has been given out for the internet so far.
var internetIPv6 = netip.MustParsePrefix("2000::/3")

// Without returns what is left of space outside every prefix in taken, in
// order and in as few prefixes as possible.
func Without(space netip.Prefix, taken []netip.Prefix) []netip.Prefix {
	var inside []netip.Prefix
	for _, t := range taken {
		if t.Addr().Is4() != space.Addr().Is4() {
			continue
		}
		if t.Bits() <= space.Bits() && t.Contains(space.Addr()) {
			return nil
		}
		if space.Contains(t.Addr()) {
			inside = append(inside, t)
		}
	}
	if len(inside) == 0 {
		return []netip.Prefix{space}
	}
	bits := space.Bits() + 1
	b := space.Addr().As16()
	index := space.Bits()
	if space.Addr().Is4() {
		index += 96
	}
	b[index/8] |= 1 << (7 - index%8)
	upper := netip.AddrFrom16(b)
	if space.Addr().Is4() {
		upper = upper.Unmap()
	}
	return append(Without(netip.PrefixFrom(space.Addr(), bits), inside), Without(netip.PrefixFrom(upper, bits), inside)...)
}

// OfVPN judges a VPN by all its routes. ipv6 says whether it has an IPv6
// address. Apps that follow a VPN which takes all IPv4 traffic may only use
// IPv6 over it if its routes take that too, which is what comes back.
func OfVPN(routes []netip.Prefix, ipv6 bool) (leftOut []netip.Prefix, all, usesIPv6 bool) {
	leftOut, all = LeftOut(routes, false)
	if !all || !ipv6 {
		return leftOut, all, ipv6
	}
	more, usesIPv6 := LeftOut(routes, true)
	return append(leftOut, more...), true, usesIPv6
}

// maxLeftOut is how many ranges a route list may leave out, and still count as
// everything if they hold at most one public address in a hundred. A person's
// own exceptions are a handful: a server, a bank, a game. Lists that split the
// internet by country leave out far more: Russia 8,711 ranges and 1.2% of the
// addresses, China 5,515 and 9.3%, Iran 1,751 and 0.3% (registry data of
// 2026-12-25, github.com/ipverse/rir-ip).
const maxLeftOut = 256

// LeftOut judges a VPN by its routes for one address family: whether they take
// all traffic, and which parts of the internet they leave out on purpose. A
// single route for everything leaves nothing out. WireGuard has no way to say
// "everything except", so such lists name all the rest: the one its phone and
// Mac apps make for "Exclude private IPs", or a calculator's for a home
// network and the server's own address.
func LeftOut(routes []netip.Prefix, ipv6 bool) (leftOut []netip.Prefix, all bool) {
	space, taken := AllIPv4, append(notInternet[:len(notInternet):len(notInternet)], routes...)
	size := uint64(1) << 32
	if ipv6 {
		space, taken = internetIPv6, routes
		size = 1 << 61 // in /64 networks
	} else {
		for _, p := range notInternet {
			size -= addresses(p)
		}
	}
	leftOut = Without(space, taken)
	missing := uint64(0)
	for _, p := range leftOut {
		missing += addresses(p)
	}
	if len(leftOut) > maxLeftOut || missing > size/100 {
		return nil, false
	}
	return leftOut, true
}

// addresses is the size of p, for IPv6 in /64 networks: a home has at least one.
func addresses(p netip.Prefix) uint64 {
	bits := 32
	if p.Addr().Is6() {
		bits = 64
	}
	if p.Bits() > bits {
		return 0
	}
	return 1 << (bits - p.Bits())
}
