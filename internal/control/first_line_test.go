package control

import "testing"

// With a Hyper-V external switch the PC goes online through a virtual card.
func TestTheFirstLineCanBeAVirtualSwitch(t *testing.T) {
	external := reading{"alias": "vEthernet (External)", "description": "Hyper-V Virtual Ethernet Adapter", "status": "Up", "gateway": "192.0.2.254", "ipv4s": []any{"192.0.2.5"}, "metric": float64(25), "virtual": true}
	inside := reading{"alias": "vEthernet (Default Switch)", "description": "Hyper-V Virtual Ethernet Adapter", "status": "Up", "gateway": nil, "ipv4s": []any{"172.20.0.1"}, "metric": float64(5), "virtual": true}
	own := reading{"alias": "NetSwitch", "status": "Up", "gateway": "0.0.0.0", "ipv4s": []any{"198.18.0.1"}, "metric": float64(0), "virtual": true}
	idle := cable("", reading{"gateway": nil, "ipv4s": []any{}})
	office := vpnReading("Office", "10.9.0.2", false)
	for _, test := range []struct {
		name     string
		adapters []reading
		vpns     []reading
		want     string
	}{
		{"the only way out", []reading{idle, inside, external, own}, []reading{office}, "vEthernet (External)"},
		{"a real card goes first", []reading{external, cable("192.0.2.1", reading{"metric": float64(50)})}, nil, "Ethernet"},
		{"none without internet", []reading{idle, inside, own}, []reading{office}, ""},
	} {
		c, _, _, _ := testCore(t, map[string]any{})
		read(t, c, test.adapters, test.vpns...)
		got := ""
		for _, l := range c.itemsLocked() {
			got += l.Alias
		}
		if got != test.want {
			t.Errorf("%s: %q, want %q", test.name, got, test.want)
		}
	}
}
