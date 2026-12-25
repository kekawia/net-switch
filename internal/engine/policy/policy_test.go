package policy

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/kekawia/net-switch/internal/engine/platform"
)

func config() Config {
	return Config{Lines: []platform.Line{{ID: "A"}, {ID: "B"}}, AppLines: map[string]string{"pinned": "B"}, Lanes: map[string]string{"A": "A", "B": "B"}, Shares: map[string]uint64{"A": 2, "B": 1}, Combine: true}
}
func compile(t *testing.T, c Config) *Policy {
	t.Helper()
	p, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c})
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestDecisionTable(t *testing.T) {
	for _, tc := range []struct {
		name, app, line         string
		port                    uint16
		v6, blocked, empty, off bool
		target                  string
		reject                  bool
	}{
		{name: "pin", app: "pinned", port: 5000, line: "B"},
		{name: "pin survives low port", app: "pinned", port: 80, line: "B"},
		{name: "unknown low port", port: 80, line: "A"},
		{name: "combining off", port: 5000, off: true, line: "A"},
		{name: "blocked pin", app: "pinned", port: 5000, blocked: true, reject: true},
		{name: "IPv6 reject", port: 5000, v6: true, reject: true},
		{name: "empty shares main exception", port: 5000, empty: true, target: "B", line: "B"},
		{name: "pin follows lane", app: "pinned", port: 5000, target: "A", line: "A"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config()
			if tc.blocked {
				c.Blocked = []string{"B"}
				delete(c.Shares, "B")
			}
			if tc.empty {
				c.Shares = nil
				c.Lanes["A"] = tc.target
			} else if tc.target != "" {
				c.Lanes["B"] = tc.target
			}
			if tc.off {
				c.Combine = false
			}
			p := compile(t, c)
			d, err := p.Decide(platform.Owner{AppID: tc.app}, tc.port, tc.v6, 1)
			if (err != nil) != tc.reject || (!tc.reject && d.Line != tc.line) {
				t.Fatalf("decision %+v, %v", d, err)
			}
		})
	}
}
func TestEvenness(t *testing.T) {
	p := compile(t, config())
	for _, n := range []int{10, 50, 300} {
		counts := map[string]int{}
		for k := 1; k <= n; k++ {
			d, err := p.Decide(platform.Owner{}, 5000, false, uint64(k))
			if err != nil {
				t.Fatal(err)
			}
			counts[d.Line]++
		}
		delta := float64(counts["A"]) - float64(n)*2/3
		if delta < -2 || delta > 2 {
			t.Fatalf("%d flows: %v", n, counts)
		}
	}
}
func TestImmutableAndPrediction(t *testing.T) {
	c := config()
	p := compile(t, c)
	c.Lanes["B"] = "A"
	if p.Predict("pinned").Line != "B" {
		t.Fatal("published config mutated")
	}
	d := p.Predict("unknown").Distribution
	if d["A"] != 2.0/3 || d["B"] != 1.0/3 {
		t.Fatal(d)
	}
}

func TestAppLimits(t *testing.T) {
	c := config()
	before := Hash(c)
	if b, _ := json.Marshal(c); strings.Contains(string(b), "appLimits") {
		t.Fatalf("empty app limits are written out: %s", b)
	}
	c.AppLimits = map[string]AppLimit{"steam": {Down: 1 << 20}, "backup": {Down: MinAppLimit, Up: 50 << 10}}
	if Hash(c) == before {
		t.Fatal("limiting apps left the hash unchanged")
	}
	if got := compile(t, c).AppLimits(); len(got) != 2 || got["steam"] != (AppLimit{Down: 1 << 20}) {
		t.Fatalf("limits %+v", got)
	}
	for name, bad := range map[string]map[string]AppLimit{
		"no app":       {"": {Down: 1 << 20}},
		"no numbers":   {"steam": {}},
		"negative":     {"steam": {Down: -1}},
		"too low":      {"steam": {Down: 1 << 20, Up: MinAppLimit - 1}},
		"too long app": {strings.Repeat("x", 513): {Down: 1 << 20}},
	} {
		c.AppLimits = bad
		if _, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// A cut-off app gets no connection on any line: not through its pin, not
// through a place, not through a combining share, not on a low port. Other
// apps are untouched, and an empty list leaves the policy's hash as it was.
func TestBlockedApps(t *testing.T) {
	c := config()
	before := Hash(c)
	if b, _ := json.Marshal(c); strings.Contains(string(b), "blockedApps") {
		t.Fatalf("empty blocked apps are written out: %s", b)
	}
	c.Places = map[string][]Place{"browser": {{Line: "B", Prefix: netip.MustParsePrefix("198.51.100.0/24")}}}
	c.BlockedApps = []string{"pinned", "browser", "shared"}
	if Hash(c) == before {
		t.Fatal("blocking apps left the hash unchanged")
	}
	p := compile(t, c)
	for _, tc := range []struct {
		app  string
		port uint16
		to   string
	}{
		{app: "pinned", port: 5000},
		{app: "pinned", port: 80},
		{app: "browser", port: 5000, to: "198.51.100.7:443"},
		{app: "shared", port: 5000},
	} {
		var dest Destination
		if tc.to != "" {
			dest.AddrPort = netip.MustParseAddrPort(tc.to)
		}
		if _, _, err := p.DecideWith(platform.Owner{AppID: tc.app}, tc.port, false, dest, 1, nil); !errors.Is(err, ErrAppBlocked) {
			t.Fatalf("%s port %d: got %v, want ErrAppBlocked", tc.app, tc.port, err)
		}
		if pred := p.Predict(tc.app); !pred.Blocked || pred.Line != "" || pred.Distribution != nil {
			t.Fatalf("Predict(%s) = %+v, want blocked", tc.app, pred)
		}
	}
	if d, err := p.Decide(platform.Owner{AppID: "other"}, 5000, false, 1); err != nil || d.Line == "" {
		t.Fatalf("an app that isn't cut off: (%+v, %v)", d, err)
	}
	// Connections nobody owns can't belong to a cut-off app.
	if _, err := p.Decide(platform.Owner{}, 5000, false, 1); err != nil {
		t.Fatalf("unowned flow: %v", err)
	}
	c.BlockedApps = []string{""}
	if _, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c}); err == nil {
		t.Fatal("an empty blocked app was accepted")
	}
}

func TestShareOverflow(t *testing.T) {
	c := config()
	c.Shares = map[string]uint64{"A": ^uint64(0), "B": 1}
	if _, err := Compile(Revision{N: 1, Hash: Hash(c), Config: c}); err == nil {
		t.Fatal("overflow accepted")
	}
}

func TestVPNAndProxyMainLineBlockWhenDown(t *testing.T) {
	// Physical Lines[0] cannot be blocked (safety guard against blackholing a physical-only policy).
	phys := Config{
		Lines:   []platform.Line{{ID: "cable"}, {ID: "wifi"}},
		Blocked: []string{"cable"},
	}
	if _, err := Compile(Revision{N: 1, Hash: Hash(phys), Config: phys}); err == nil {
		t.Fatal("expected physical main line in Blocked to be rejected")
	}

	// VPN exclude mode ("everything follows the VPN") with block-when-down:
	// Lines[0] is the VPN line and is in Blocked while down; unpinned apps are
	// blocked so nothing leaks, while apps explicitly pinned to Cable keep working.
	vpnExclude := Config{
		Lines: []platform.Line{
			{ID: "proton", Interface: "ProtonVPN", VPN: true},
			{ID: "cable", Interface: "Ethernet"},
		},
		AppLines: map[string]string{"game": "cable"},
		Blocked:  []string{"proton"},
	}
	p := compile(t, vpnExclude)

	if _, err := p.Decide(platform.Owner{AppID: "browser"}, 5000, false, 1); err != ErrBlocked {
		t.Fatalf("unpinned app while exclude-mode VPN is blocked: got %v, want ErrBlocked", err)
	}
	if _, err := p.Decide(platform.Owner{}, 80, false, 1); err != ErrBlocked {
		t.Fatalf("low-port unpinned flow while exclude-mode VPN is blocked: got %v, want ErrBlocked", err)
	}
	if pred := p.Predict("browser"); pred.Line != "proton" || !pred.Blocked {
		t.Fatalf("Predict(browser) = %+v, want {Line: proton, Blocked: true}", pred)
	}

	d, err := p.Decide(platform.Owner{AppID: "game"}, 5000, false, 1)
	if err != nil || d.Line != "cable" {
		t.Fatalf("Cable-pinned app while VPN is blocked: got (%+v, %v), want cable", d, err)
	}
	if pred := p.Predict("game"); pred.Line != "cable" || pred.Blocked {
		t.Fatalf("Predict(game) = %+v, want {Line: cable, Blocked: false}", pred)
	}

	// Proxy at Lines[0] also supports block-when-down.
	proxyMain := Config{
		Lines: []platform.Line{
			{ID: "px", Proxy: &platform.ProxyLine{Protocol: "socks5", Server: "127.0.0.1:1080", Carrier: "local"}},
			{ID: "cable", Interface: "Ethernet"},
		},
		AppLines: map[string]string{"updater": "cable"},
		Blocked:  []string{"px"},
	}
	pp := compile(t, proxyMain)
	if _, err := pp.Decide(platform.Owner{AppID: "browser"}, 5000, false, 1); err != ErrBlocked {
		t.Fatalf("unpinned app on blocked proxy main: got %v, want ErrBlocked", err)
	}
	if d, err := pp.Decide(platform.Owner{AppID: "updater"}, 5000, false, 1); err != nil || d.Line != "cable" {
		t.Fatalf("pinned app on cable with blocked proxy main: got (%+v, %v)", d, err)
	}
}

// The VPN every app follows carries neither its own packets to its server nor
// what its route list leaves out. Both go out next to it, as without Net
// Switch, also while it is down: it could never connect again otherwise.
func TestWhatAVPNCannotCarryGoesOutNextToIt(t *testing.T) {
	tunnel := platform.Owner{AppID: "wireguard", Tunnel: true}
	browser := platform.Owner{AppID: "browser"}
	server := Destination{AddrPort: netip.MustParseAddrPort("203.0.115.1:51820")}
	leftOut := Destination{AddrPort: netip.MustParseAddrPort("203.0.114.7:22")}
	elsewhere := Destination{AddrPort: netip.MustParseAddrPort("9.9.9.9:443")}
	base := Config{Lines: []platform.Line{
		{ID: "vpn", VPN: true, LeftOut: []netip.Prefix{netip.MustParsePrefix("203.0.114.7/32")}},
		{ID: "proxy", Proxy: &platform.ProxyLine{Protocol: "socks5", Server: "127.0.0.1:1080", Carrier: "local"}},
		{ID: "cable"}, {ID: "wifi"},
	}, AppLines: map[string]string{"pinned": "vpn", "game": "wifi"}}
	decide := func(c Config, owner platform.Owner, port uint16, to Destination) string {
		t.Helper()
		d, _, err := compile(t, c).DecideWith(owner, port, to.AddrPort.Addr().Is6(), to, 1, nil)
		if err != nil {
			return err.Error()
		}
		return d.Line
	}
	down := base
	down.Blocked = []string{"vpn"}
	moved := down
	moved.Lanes = map[string]string{"cable": "wifi"}
	only := base
	only.Lines = []platform.Line{{ID: "vpn", VPN: true}}
	chosen := base
	chosen.Lines = []platform.Line{{ID: "cable"}, {ID: "vpn", VPN: true, LeftOut: base.Lines[0].LeftOut}, {ID: "wifi"}}
	carried := base
	carried.AppLines = map[string]string{"wireguard": "wifi"}
	capped := base
	capped.Blocked, capped.AppLines = []string{"cable"}, map[string]string{"updater": "cable"}
	server6 := Destination{AddrPort: netip.MustParseAddrPort("[2001:db8::7]:51820")}
	for _, test := range []struct {
		name   string
		config Config
		owner  platform.Owner
		port   uint16
		to     Destination
		want   string
	}{
		{"apps follow the VPN", base, browser, 50000, elsewhere, "vpn"},
		{"the VPN's own packets don't", base, tunnel, 51820, server, "cable"},
		{"nor while the VPN is down", down, tunnel, 51820, server, "cable"},
		{"they take over with the main line", moved, tunnel, 51820, server, "wifi"},
		{"they stay on the line somebody put the VPN on", carried, tunnel, 51820, server, "wifi"},
		{"a used-up data cap doesn't cut the VPN off", capped, tunnel, 51820, server, "cable"},
		{"but it does the apps on that line", capped, platform.Owner{AppID: "updater"}, 50000, elsewhere, ErrBlocked.Error()},
		{"other apps get nowhere near its server", down, browser, 50000, server, ErrBlocked.Error()},
		{"an app reaches what the VPN leaves out", base, browser, 50000, leftOut, "cable"},
		{"also while the VPN is down", down, browser, 50000, leftOut, "cable"},
		{"the rest stays blocked then", down, browser, 50000, elsewhere, ErrBlocked.Error()},
		{"an app put on the VPN stays on it", base, platform.Owner{AppID: "pinned"}, 50000, leftOut, "vpn"},
		{"an app put on another line stays there", base, platform.Owner{AppID: "game"}, 50000, leftOut, "wifi"},
		{"no other line to go next to", only, tunnel, 51820, server, "vpn"},
		{"a VPN for chosen apps changes nothing", chosen, browser, 50000, leftOut, "cable"},
		{"the VPN's own packets use IPv6 without the apps", base, tunnel, 51820, server6, "cable"},
		{"also beside a VPN for chosen apps", chosen, tunnel, 51820, server6, "cable"},
		{"apps don't", base, browser, 50000, server6, ErrIPv6.Error()},
	} {
		c := test.config
		if len(c.Lines) == 1 {
			c.AppLines = nil
		}
		if got := decide(c, test.owner, test.port, test.to); got != test.want {
			t.Errorf("%s: %s, want %s", test.name, got, test.want)
		}
	}
}

func TestProxyDNSUsesNormalConnectionAndBlockedAppStaysBlocked(t *testing.T) {
	dnsDest := Destination{AddrPort: netip.MustParseAddrPort("1.1.1.1:53")}
	webDest := Destination{AddrPort: netip.MustParseAddrPort("1.1.1.1:443")}

	// Proxy at Lines[0] (onlyChosen=false), carrier=cable, plus a wifi fallback.
	cfg := Config{
		Lines: []platform.Line{
			{ID: "px", Proxy: &platform.ProxyLine{Protocol: "http", Server: "proxy.example.com:8080", Carrier: "cable"}},
			{ID: "cable", Interface: "Ethernet"},
			{ID: "wifi", Interface: "Wi-Fi"},
		},
		AppLines:    map[string]string{"curl": "px"},
		BlockedApps: []string{"cutoff"},
		Places: map[string][]Place{
			"cutoff": {{Name: "example.com", Line: "cable"}},
		},
	}
	p := compile(t, cfg)

	// Unpinned DNS (e.g. OS resolver or engine hostname resolution) routes over
	// the proxy's carrier instead of entering the HTTP proxy (which refuses UDP).
	if d, _, err := p.DecideWith(platform.Owner{AppID: "svchost"}, 51234, false, dnsDest, 1, nil); err != nil || d.Line != "cable" {
		t.Fatalf("unpinned DNS with proxy main = (%+v, %v), want cable", d, err)
	}
	// Normal non-DNS traffic still follows the proxy.
	if d, _, err := p.DecideWith(platform.Owner{AppID: "browser"}, 51234, false, webDest, 1, nil); err != nil || d.Line != "px" {
		t.Fatalf("unpinned web with proxy main = (%+v, %v), want px", d, err)
	}
	// A pinned app's direct UDP:53 lookup also uses the normal line.
	if d, _, err := p.DecideWith(platform.Owner{AppID: "curl"}, 51234, false, dnsDest, 1, nil); err != nil || d.Line != "cable" {
		t.Fatalf("pinned DNS on proxy = (%+v, %v), want cable", d, err)
	}
	// A cut-off app stays blocked even on port 53, and WantsName is false so it
	// is refused immediately instead of waiting up to 300 ms for a first message.
	if _, _, err := p.DecideWith(platform.Owner{AppID: "cutoff"}, 51234, false, dnsDest, 1, nil); !errors.Is(err, ErrAppBlocked) {
		t.Fatalf("cut-off app DNS = %v, want ErrAppBlocked", err)
	}
	if p.WantsName(platform.Owner{AppID: "cutoff"}) {
		t.Fatal("cut-off app with site place must not wait for first message")
	}

	// When the proxy is down and blocked (fallback=false), non-DNS traffic stays
	// blocked, while DNS still resolves via carrier so hostname probes recover.
	cfgBlocked := cfg
	cfgBlocked.Blocked = []string{"px"}
	pb := compile(t, cfgBlocked)
	if _, _, err := pb.DecideWith(platform.Owner{AppID: "browser"}, 51234, false, webDest, 1, nil); !errors.Is(err, ErrBlocked) {
		t.Fatalf("web on blocked proxy = %v, want ErrBlocked", err)
	}
	if d, _, err := pb.DecideWith(platform.Owner{AppID: "svchost"}, 51234, false, dnsDest, 1, nil); err != nil || d.Line != "cable" {
		t.Fatalf("DNS on blocked proxy = (%+v, %v), want cable", d, err)
	}

	// Local carrier proxy (127.0.0.1) uses the primary physical line for DNS.
	localCfg := Config{
		Lines: []platform.Line{
			{ID: "px", Proxy: &platform.ProxyLine{Protocol: "socks5", Server: "127.0.0.1:1080", Carrier: "local"}},
			{ID: "vpn", Interface: "ProtonVPN", VPN: true},
			{ID: "cable", Interface: "Ethernet"},
		},
	}
	pl := compile(t, localCfg)
	if d, _, err := pl.DecideWith(platform.Owner{AppID: "svchost"}, 51234, false, dnsDest, 1, nil); err != nil || d.Line != "cable" {
		t.Fatalf("DNS on local-carrier proxy = (%+v, %v), want cable", d, err)
	}
}
