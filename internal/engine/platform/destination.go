package platform

import "net/netip"

// DestinationRule is an immutable address snapshot for one app.
type DestinationRule struct {
	App       string
	Line      string
	Addresses []netip.Addr
}
