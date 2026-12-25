//go:build windows

package winengine

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// tunnelPeer is a peer as WireGuard's driver writes it, with allowedIPs ranges.
func tunnelPeer(endpoint string, allowedIPs int) []byte {
	b := make([]byte, 136+24*allowedIPs)
	for i := 8; i < 72; i++ {
		b[i] = 0xff // its keys
	}
	binary.LittleEndian.PutUint32(b[128:], uint32(allowedIPs))
	if endpoint == "" {
		return b
	}
	to := netip.MustParseAddrPort(endpoint)
	binary.BigEndian.PutUint16(b[78:], to.Port())
	if to.Addr().Is4() {
		binary.LittleEndian.PutUint16(b[76:], windows.AF_INET)
		copy(b[80:], to.Addr().AsSlice())
	} else {
		binary.LittleEndian.PutUint16(b[76:], windows.AF_INET6)
		copy(b[84:], to.Addr().AsSlice())
	}
	return b
}

func TestWireGuardEndpoints(t *testing.T) {
	config := make([]byte, 80)
	for _, peer := range [][]byte{tunnelPeer("203.0.113.7:51820", 1751), tunnelPeer("", 1), tunnelPeer("[2001:db8::7]:443", 0)} {
		config = append(config, peer...)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("203.0.113.7:51820"), netip.MustParseAddrPort("[2001:db8::7]:443")}
	if got := wireGuardEndpoints(config); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	// A configuration that grew while it was read is cut off, never misread.
	if got := wireGuardEndpoints(config[:len(config)-1]); !slices.Equal(got, want[:1]) {
		t.Fatalf("cut off: got %v", got)
	}
	if got := wireGuardEndpoints(make([]byte, 80)); got != nil {
		t.Fatalf("no peers: got %v", got)
	}
}
