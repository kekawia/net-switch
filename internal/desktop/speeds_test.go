package desktop

import "testing"

func TestSpeedsFromView(t *testing.T) {
	line := func(down, up float64) TrayView {
		return TrayView{Lines: []LineView{{Counted: true, Down: down, Up: up}}}
	}
	for _, c := range []struct {
		name     string
		view     TrayView
		up, down string
	}{
		{"nothing moves", line(0, 0), "0 KB/s", "0 KB/s"},
		{"KB/s", line(999*1024, 12*1024), "12 KB/s", "999 KB/s"},
		{"1024 KB/s is 1 MB/s", line(1024*1024, 1023*1024), "1.0 MB/s", "1.0 MB/s"},
	} {
		if up, down := SpeedsFromView(c.view); up != c.up || down != c.down {
			t.Errorf("%s: up %q, down %q, want %q and %q", c.name, up, down, c.up, c.down)
		}
	}
}

// Some downloads pass two adapters, a VPN's and the cable's for example.
// Counting both is what makes other speed meters show twice the speed beside
// Net Switch.
func TestSpeedsCountEveryDownloadOnce(t *testing.T) {
	speed := func(down, up float64) map[string]any { return map[string]any{"down": down * testKB, "up": up * testKB} }
	cable := testLine("c", "Cable", map[string]any{"rate": speed(3000, 40)})
	wifi := testLine("w", "Wi-Fi stick", map[string]any{"rate": speed(21, 11)})
	vpn := testLine("v", "Work VPN", map[string]any{"vpn": true, "rate": speed(2900, 30)})
	proxy := testLine("p", "Proxy", map[string]any{"proxy": map[string]any{"type": "socks5"}, "rate": speed(15, 5)})
	// The cable to a modem that the PC dials through has no address of its own.
	modem := testLine("m", "Cable", map[string]any{"connected": false, "problem": "no address", "rate": speed(5000, 60)})
	noRoute := testLine("n", "Cable", map[string]any{"connected": false, "problem": "no default route", "rate": speed(5000, 60)})
	dialled := testLine("d", "Fiber", map[string]any{"kind": "dialup", "rate": speed(4900, 50)})
	for _, tc := range []struct {
		name  string
		lines []map[string]any
		want  [2]string // up, down
	}{
		{"a VPN and a proxy over two lines", []map[string]any{cable, wifi, vpn, proxy}, [2]string{"51 KB/s", "3.0 MB/s"}},
		{"PPPoE over a cable without an address", []map[string]any{modem, dialled}, [2]string{"50 KB/s", "4.8 MB/s"}},
		{"PPPoE over a cable without a route", []map[string]any{noRoute, dialled}, [2]string{"50 KB/s", "4.8 MB/s"}},
		{"PPPoE beside another cable", []map[string]any{cable, dialled}, [2]string{"90 KB/s", "7.7 MB/s"}},
		{"PPPoE alone", []map[string]any{dialled}, [2]string{"50 KB/s", "4.8 MB/s"}},
	} {
		view := TrayFromState(testState("on", "", tc.lines, nil, nil))
		if up, down := SpeedsFromView(view); up != tc.want[0] || down != tc.want[1] {
			t.Errorf("%s: up %s, down %s, want %v", tc.name, up, down, tc.want)
		}
	}
}

func TestSpeedsAreDashesWithoutASpeed(t *testing.T) {
	silent := testLine("c", "Cable", map[string]any{"rate": nil})
	vpn := testLine("v", "Work VPN", map[string]any{"vpn": true, "rate": map[string]any{"down": 5000, "up": 5000}})
	for name, view := range map[string]TrayView{
		"starting":            WaitingTray(),
		"not responding":      UnreachableTray(true),
		"not running":         UnreachableTray(false),
		"quitting":            QuittingTray(),
		"no reading yet":      TrayFromState(testState("on", "", []map[string]any{silent}, nil, nil)),
		"only a VPN measured": TrayFromState(testState("on", "", []map[string]any{silent, vpn}, nil, nil)),
	} {
		if up, down := SpeedsFromView(view); up != "\u2013" || down != "\u2013" {
			t.Errorf("%s: up %s, down %s, want dashes", name, up, down)
		}
	}
	quiet := testLine("c", "Cable", map[string]any{"rate": map[string]any{"down": 0, "up": 0}})
	if up, down := SpeedsFromView(TrayFromState(testState("on", "", []map[string]any{quiet, silent}, nil, nil))); up != "0 KB/s" || down != "0 KB/s" {
		t.Errorf("nothing going on: up %s, down %s", up, down)
	}
}
