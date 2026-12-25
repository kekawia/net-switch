package prefixes

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// reserveMetric is the metric of the default route Net Switch gives a VPN that
// has none. A default from there on takes no traffic while there is another.
const reserveMetric = 4096

// ByInterface lists where the routes of each network card lead, by its LUID,
// without defaults in reserve.
func ByInterface(rows []windows.MibIpForwardRow2) map[uint64][]netip.Prefix {
	out := map[uint64][]netip.Prefix{}
	for i := range rows {
		r := &rows[i]
		if r.DestinationPrefix.PrefixLength == 0 && r.Metric >= reserveMetric {
			continue
		}
		var addr netip.Addr
		switch to := &r.DestinationPrefix.Prefix; to.Family {
		case windows.AF_INET:
			addr = netip.AddrFrom4((*windows.RawSockaddrInet4)(unsafe.Pointer(to)).Addr)
		case windows.AF_INET6:
			addr = netip.AddrFrom16((*windows.RawSockaddrInet6)(unsafe.Pointer(to)).Addr)
		}
		out[r.InterfaceLuid] = append(out[r.InterfaceLuid], netip.PrefixFrom(addr, int(r.DestinationPrefix.PrefixLength)))
	}
	return out
}
