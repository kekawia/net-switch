package desktop

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testKB = 1024
	testMB = 1024 * testKB
	testGB = 1024 * testMB
)

func testLine(id, label string, extra map[string]any) map[string]any {
	m := map[string]any{
		"id":          id,
		"alias":       "Ethernet",
		"label":       label,
		"kind":        "wired",
		"main":        false,
		"connected":   true,
		"problem":     nil,
		"ping":        18,
		"connections": 6,
		"carrying":    true,
		"target":      id,
		"rate":        map[string]any{"down": 38 * testKB, "up": 1234},
		"ssid":        nil,
		"metered":     false,
		"strict":      false,
		"cap":         nil,
		"usage":       map[string]any{"bytes": 0.4 * testGB, "periodStart": "2026-10-01T00:00:00.000Z"},
		"exhausted":   false,
		"weight":      1,
		"share":       nil,
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func cloneMap(src map[string]any) map[string]any {
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func downLine(base map[string]any, problem, target string) map[string]any {
	m := cloneMap(base)
	m["connected"] = false
	m["problem"] = problem
	m["ping"] = nil
	m["connections"] = 0
	m["carrying"] = false
	m["target"] = target
	m["rate"] = map[string]any{"down": 0, "up": 0}
	return m
}

func testApp(name string, score float64, down float64, extra map[string]any) map[string]any {
	m := map[string]any{
		"key":           strings.ToLower(name),
		"path":          `C:\Apps\` + name + `.exe`,
		"name":          name,
		"hasIcon":       false,
		"switchable":    true,
		"reconnectable": true,
		"line":          nil,
		"rate":          map[string]any{"down": down, "up": 0},
		"lineDown":      map[string]any{},
		"sortScore":     score,
		"connections":   map[string]any{},
		"outside":       nil,
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func testState(status, mode string, lines, apps []map[string]any, combine map[string]any) map[string]any {
	if status == "" {
		status = "on"
	}
	if mode == "" {
		mode = "tun"
	}
	c := map[string]any{"on": false, "active": false, "mode": "auto"}
	for k, v := range combine {
		c[k] = v
	}
	hasExplicitMain := false
	for _, l := range lines {
		if flagVal(l, "main") {
			hasExplicitMain = true
			break
		}
	}
	outLines := make([]map[string]any, len(lines))
	for i, l := range lines {
		cl := cloneMap(l)
		if !hasExplicitMain {
			cl["main"] = i == 0
		}
		outLines[i] = cl
	}
	var ipv6 any
	if status == "on" {
		ipv6 = false
	}
	return map[string]any{
		"mode":       mode,
		"elevated":   true,
		"version":    "0.3.0",
		"update":     nil,
		"features":   map[string]any{"reconnect": true, "combine": true, "lines": true},
		"combine":    c,
		"routing":    map[string]any{"status": status, "wanted": status == "on" || status == "starting", "error": nil, "measuring": status == "on", "proxyPort": nil, "retryAt": nil, "ipv6": ipv6},
		"lines":      outLines,
		"candidates": []any{},
		"apps":       apps,
		"events":     []any{},
		"settings":   map[string]any{"autostart": nil, "checkForUpdates": true, "probeTargets": []string{"1.1.1.1:443", "8.8.8.8:443"}},
	}
}

func fixtureLines() (cable, wifi, phone, wifi2, cableNow, wifiNow map[string]any) {
	cable = testLine("k3f9", "Cable", map[string]any{"alias": "Ethernet", "rate": map[string]any{"down": 38 * testKB, "up": 1234}})
	wifi = testLine("p2x1", "Wi-Fi stick", map[string]any{
		"alias": "Wi-Fi 2", "ssid": "Home", "kind": "wifi", "ping": 31, "rate": map[string]any{"down": 915 * testKB, "up": 50},
	})
	phone = testLine("ph01", "Phone", map[string]any{
		"alias": "Ethernet 3", "kind": "phone", "ping": 54, "metered": true,
		"cap":   map[string]any{"bytes": 10 * testGB, "period": "month"},
		"usage": map[string]any{"bytes": 6.2 * testGB, "periodStart": "2026-10-01T00:00:00.000Z"},
		"rate":  map[string]any{"down": 120 * testKB, "up": 8 * testKB},
	})
	wifi2 = testLine("w2x9", "Wi-Fi stick 2", map[string]any{
		"alias": "Wi-Fi 3", "ssid": "Upstairs", "kind": "wifi", "ping": 27, "rate": map[string]any{"down": 300 * testKB, "up": 20 * testKB},
	})
	cableNow = cloneMap(cable)
	cableNow["rate"] = map[string]any{"down": 6098, "up": 6916}
	wifiNow = cloneMap(wifi)
	wifiNow["rate"] = map[string]any{"down": 937439, "up": 0}
	return
}

func TestTrayTooltipsAndSignatures(t *testing.T) {
	cable, wifi, phone, wifi2, cableNow, wifiNow := fixtureLines()

	routingOn := TrayFromState(testState("on", "", []map[string]any{cableNow, wifiNow}, nil, nil))
	if got, want := Tooltip(routingOn), "Net Switch: routing is on\nCable: \u2193 6 KB/s  \u2191 7 KB/s\nWi-Fi stick: \u2193 915 KB/s  \u2191 0 KB/s"; got != want {
		t.Fatalf("routingOn tooltip=%q want %q", got, want)
	}
	oneLine := TrayFromState(testState("on", "", []map[string]any{cableNow}, nil, nil))
	if got, want := Tooltip(oneLine), "Net Switch: routing is on\nCable: \u2193 6 KB/s  \u2191 7 KB/s"; got != want {
		t.Fatalf("oneLine tooltip=%q want %q", got, want)
	}
	if got := Tooltip(TrayFromState(testState("off", "", []map[string]any{cableNow, wifiNow}, nil, nil))); !strings.HasPrefix(got, "Net Switch: routing is off\n") {
		t.Fatalf("routingOff tooltip=%q", got)
	}
	if got := Tooltip(TrayFromState(testState("error", "", []map[string]any{cableNow, wifiNow}, nil, nil))); !strings.HasPrefix(got, "Net Switch: routing stopped\n") {
		t.Fatalf("stopped tooltip=%q", got)
	}
	if got := Tooltip(TrayFromState(testState("on", "proxy", []map[string]any{cableNow, wifiNow}, nil, nil))); !strings.HasPrefix(got, "Net Switch: routing is on (test mode)\n") {
		t.Fatalf("testMode tooltip=%q", got)
	}

	secondDown := TrayFromState(testState("on", "", []map[string]any{cableNow, downLine(wifi, "no internet", "k3f9")}, nil, nil))
	if !strings.HasSuffix(Tooltip(secondDown), "\nWi-Fi stick: no internet") {
		t.Fatalf("secondDown=%q", Tooltip(secondDown))
	}
	checking := TrayFromState(testState("on", "", []map[string]any{cableNow, downLine(wifi, "checking", "k3f9")}, nil, nil))
	if !strings.HasSuffix(Tooltip(checking), "\nWi-Fi stick: checking\u2026") {
		t.Fatalf("checking=%q", Tooltip(checking))
	}
	exhaustedPhone := cloneMap(phone)
	exhaustedPhone["exhausted"] = true
	exhausted := TrayFromState(testState("on", "", []map[string]any{cableNow, wifiNow, exhaustedPhone}, nil, nil))
	if !strings.HasSuffix(Tooltip(exhausted), "\nPhone: cap reached") {
		t.Fatalf("exhausted=%q", Tooltip(exhausted))
	}
	noSpeedCable := cloneMap(cableNow)
	noSpeedCable["rate"] = nil
	noSpeed := TrayFromState(testState("on", "", []map[string]any{noSpeedCable, wifiNow}, nil, nil))
	if !strings.Contains(Tooltip(noSpeed), "\nCable: speed not available\n") {
		t.Fatalf("noSpeed=%q", Tooltip(noSpeed))
	}

	fourLines := TrayFromState(testState("on", "", []map[string]any{cable, wifi, phone, wifi2}, nil, nil))
	if got, want := Tooltip(fourLines), "Net Switch: routing is on\nCable: \u2193 38 KB/s\nWi-Fi stick: \u2193 915 KB/s\nPhone: \u2193 120 KB/s\nWi-Fi stick 2: \u2193 300 KB/s"; got != want {
		t.Fatalf("fourLinesTip=%q want %q", got, want)
	}

	var six []map[string]any
	for n := 1; n <= 6; n++ {
		six = append(six, testLine("c"+string(rune('0'+n)), "Connection "+string(rune('0'+n)), nil))
	}
	sixLines := TrayFromState(testState("on", "", six, nil, nil))
	if got, want := Tooltip(sixLines), "Net Switch: routing is on\nConnection 1: \u2193 38 KB/s\nConnection 2: \u2193 38 KB/s\nConnection 3: \u2193 38 KB/s\n+3 more lines"; got != want {
		t.Fatalf("sixLines=%q want %q", got, want)
	}

	if got, want := Tooltip(UnreachableTray(true)), "Net Switch isn\u2019t responding\nOpen it again from its shortcut."; got != want {
		t.Fatalf("stuck=%q want %q", got, want)
	}
	if got, want := Tooltip(UnreachableTray(false)), "Net Switch isn\u2019t running\nOpen it again from its shortcut."; got != want {
		t.Fatalf("gone=%q want %q", got, want)
	}
	if got, want := Tooltip(QuittingTray()), "Net Switch is quitting\u2026"; got != want {
		t.Fatalf("quitting=%q want %q", got, want)
	}

	longLine := testLine("rt", "Realtek USB GbE Family Controller #2", map[string]any{"rate": map[string]any{"down": 123456789, "up": 123456789}})
	longLabel := TrayFromState(testState("stopping", "", []map[string]any{cableNow, longLine}, nil, nil))
	longTip := Tooltip(longLabel)
	if utf16Len(longTip) > MaxTip {
		t.Fatalf("longLabel len=%d > %d", utf16Len(longTip), MaxTip)
	}
	if !strings.HasPrefix(longTip, "Net Switch: turning off routing\u2026\n") || !strings.HasSuffix(longTip, "\nRealtek USB GbE F\u2026: \u2193 118 MB/s  \u2191 118 MB/s") {
		t.Fatalf("longTip=%q", longTip)
	}

	uploadOnly := TrayFromState(testState("on", "", []map[string]any{cableNow, testLine("ph", "Phone", map[string]any{"rate": map[string]any{"down": 0, "up": 2000000}})}, nil, nil))
	threeLines := TrayFromState(testState("on", "", []map[string]any{cableNow, wifiNow, testLine("ph", "Phone", map[string]any{"rate": map[string]any{"down": 120 * testKB, "up": 8 * testKB}})}, nil, nil))

	if got := IconSignature(routingOn); got != "on|True1|True4" {
		t.Fatalf("routingOn sig=%q", got)
	}
	if got := IconSignature(uploadOnly); got != "on|True1|True4" {
		t.Fatalf("uploadOnly sig=%q", got)
	}
	if got := IconSignature(noSpeed); got != "on|True0|True4" {
		t.Fatalf("noSpeed sig=%q", got)
	}
	if got := IconSignature(oneLine); got != "on|True1|False0" {
		t.Fatalf("oneLine sig=%q", got)
	}
	if got := IconSignature(secondDown); got != "on|True1|False0" {
		t.Fatalf("secondDown sig=%q", got)
	}
	if got := IconSignature(threeLines); got != "on|True1|True4|True3" {
		t.Fatalf("threeLines sig=%q", got)
	}
	if got := len(strings.Split(IconSignature(sixLines), "|")); got != 4 {
		t.Fatalf("sixLines sig parts=%d", got)
	}
	if got := IconSignature(UnreachableTray(true)); got != "off|False0|False0" {
		t.Fatalf("stuck sig=%q", got)
	}
}

func TestRatesAndLitMeters(t *testing.T) {
	cases := []struct {
		v    float64
		text string
		lit  int
	}{
		{0, "0 KB/s", 0},
		{1000, "<1 KB/s", 1},
		{1024, "1 KB/s", 1},
		{999 * 1024, "999 KB/s", 4},
		{999.5 * 1024, "1.0 MB/s", 4},
		{1048576, "1.0 MB/s", 4},
		{10 * 1048576, "10.0 MB/s", 5},
		{99.9 * 1048576, "99.9 MB/s", 5},
		{99.96 * 1048576, "100 MB/s", 5},
		{120.4 * 1048576, "120 MB/s", 5},
	}
	for _, tc := range cases {
		if Rate(tc.v) != tc.text || Lit(tc.v) != tc.lit {
			t.Fatalf("rate(%v) = (%q, %d) want (%q, %d)", tc.v, Rate(tc.v), Lit(tc.v), tc.text, tc.lit)
		}
	}
}

func TestFlyoutSaysWhatAnAppIsLimitedTo(t *testing.T) {
	cable, _, _, _, _, _ := fixtureLines()
	for _, tc := range []struct {
		limit any
		text  string
	}{
		{nil, ""},
		{map[string]any{"on": false, "down": 1153434.0, "up": 0.0}, ""},
		{map[string]any{"on": true, "down": 1153434.0, "up": 0.0}, "Limited to 1.1 MB/s down"},
		{map[string]any{"on": true, "down": 0.0, "up": 204800.0}, "Limited to 200 KB/s up"},
		{map[string]any{"on": true, "down": 1153434.0, "up": 51200.0}, "Limited to 1.1 MB/s down · 50 KB/s up"},
		// What was typed comes back, not a reading of three digits.
		{map[string]any{"on": true, "down": 1500 * testKB, "up": 10.5 * testKB}, "Limited to 1500 KB/s down · 10.5 KB/s up"},
		{map[string]any{"on": true, "down": 1310720.0, "up": 125 * 1048576.0}, "Limited to 1.25 MB/s down · 125 MB/s up"},
	} {
		app := testApp("Steam", 100, 100*testKB, map[string]any{"limit": tc.limit})
		view := FlyoutFromState(testState("on", "", []map[string]any{cable}, []map[string]any{app}, nil))
		if view.Apps[0].Limit != tc.text {
			t.Errorf("%v: %q, want %q", tc.limit, view.Apps[0].Limit, tc.text)
		}
	}
}

func TestFlyoutLeavesHiddenAppsOutOfTheBusiestThree(t *testing.T) {
	cable, _, _, _, _, _ := fixtureLines()
	apps := []map[string]any{
		testApp("Steam", 50, 50*testKB, map[string]any{"hidden": true}),
		testApp("Discord", 10, 10*testKB, nil),
		testApp("Firefox", 30, 30*testKB, nil),
		testApp("Spotify", 20, 20*testKB, nil),
		testApp("Mail", 5, 5*testKB, nil),
	}
	view := FlyoutFromState(testState("on", "", []map[string]any{cable}, apps, nil))
	var names []string
	for _, app := range view.Apps {
		names = append(names, app.Name)
	}
	if !view.ShowApps || view.Body != "" || !reflect.DeepEqual(names, []string{"Firefox", "Spotify", "Discord"}) {
		t.Fatalf("busiest visible apps: %q shown=%t body=%q", names, view.ShowApps, view.Body)
	}

	// A hidden download must not crowd out the only visible app when it is idle.
	idle := testApp("Discord", 0, 0, nil)
	view = FlyoutFromState(testState("on", "", []map[string]any{cable}, []map[string]any{apps[0], idle}, nil))
	if !view.ShowApps || len(view.Apps) != 1 || view.Apps[0].Name != "Discord" {
		t.Fatalf("only visible app: %+v", view.Apps)
	}
}

func TestFlyoutAllAppsHidden(t *testing.T) {
	_, _, phone, _, _, _ := fixtureLines()
	hidden := testApp("Steam", 120, 120*testKB, map[string]any{"hidden": true, "line": "ph01", "rate": phone["rate"]})
	state := testState("on", "", []map[string]any{phone}, []map[string]any{hidden}, nil)
	view := FlyoutFromState(state)
	if len(view.Apps) != 0 || view.ShowApps || view.Body != "All apps in the list are hidden." {
		t.Fatalf("all hidden: apps=%+v shown=%t body=%q", view.Apps, view.ShowApps, view.Body)
	}
	if view.Lines[0].Speed != "120 KB/s" || view.Lines[0].Upload != "8 KB/s" {
		t.Fatalf("hidden app traffic missing from phone: %+v", view.Lines[0])
	}
}

func TestFlyoutStatesAndUsageError(t *testing.T) {
	cable, wifi, phone, wifi2, _, _ := fixtureLines()
	busy := []map[string]any{
		testApp("Steam", 2600*testKB, 2600*testKB, nil),
		testApp("Firefox", 640*testKB, 640*testKB, map[string]any{"line": "p2x1"}),
		testApp("Discord", 14*testKB, 14*testKB, nil),
		testApp("Spotify", 160*testKB, 160*testKB, map[string]any{"line": "ph01"}),
	}

	one := FlyoutFromState(testState("on", "", []map[string]any{cable}, busy[:3], nil))
	if len(one.Lines) != 1 || one.Lines[0].Main || one.Lines[0].Icon != "wired" || one.Lines[0].Health != "18 ms" || one.Lines[0].Speed != "38 KB/s" || one.Lines[0].Upload != "1 KB/s" || one.Lines[0].Usage != "" || one.Lines[0].Note != "" || one.Health != "Cable reaches the internet" {
		t.Fatalf("oneLine mismatch: %+v", one)
	}
	if len(one.Options) != 1 || one.CanCombine || one.CombineShown || !one.ShowApps || one.Body != "" || one.Notice != "" {
		t.Fatalf("oneLine combine mismatch: %+v", one)
	}

	two := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi}, busy[:3], nil))
	if !two.Lines[0].Main || two.Lines[1].Icon != "wifi" || two.Lines[1].Speed != "915 KB/s" || two.Lines[1].Tip != "Wi-Fi stick \u00b7 Wi-Fi 2 \u00b7 Home\n31 ms" || two.Health != "Both lines reach the internet" || two.HealthTone != "ok" {
		t.Fatalf("twoLines mismatch: %+v", two)
	}
	if !two.CombineShown || two.CombineOn || !two.CanCombine || two.CombineTip != "" || two.RoutingStatus != "on" || !two.RoutingWanted || two.Theme != "" {
		t.Fatalf("twoLines combine mismatch: %+v", two)
	}
	if !two.CompactChoice || len(two.Options) != 2 || two.Options[0].Send != nil || *two.Options[1].Send != "p2x1" {
		t.Fatalf("twoLines options mismatch: %+v", two.Options)
	}
	if len(two.Apps) != 3 || *two.Apps[0].Choice != "k3f9" || *two.Apps[1].Choice != "p2x1" || *two.Apps[2].Choice != "k3f9" || two.Apps[0].Key != "steam" || two.Apps[0].HasIcon || two.Apps[0].Initial != "S" || two.Apps[0].Speed != "2.5 MB/s" || two.Apps[0].Upload != "0 KB/s" {
		t.Fatalf("twoLines apps mismatch: %+v", two.Apps)
	}

	// Four lines fit the four choices of an app's track side by side.
	four := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi, phone, wifi2}, busy, nil))
	if len(four.Lines) != 3 || four.MoreLines != 1 || four.Lines[2].Icon != "phone" || four.Lines[2].Usage != "6.2 of 10 GB" || !strings.Contains(four.Lines[2].Tip, "6.2 GB of 10 GB this month") || four.Health != "All 4 lines reach the internet" || !four.CompactChoice || len(four.Options) != 4 {
		t.Fatalf("fourLines mismatch: %+v", four)
	}
	if len(four.Apps) != 3 || four.Apps[2].Name != "Spotify" || *four.Apps[2].Choice != "ph01" {
		t.Fatalf("fourLines apps mismatch: %+v", four.Apps)
	}

	lineDown := FlyoutFromState(testState("on", "", []map[string]any{cable, downLine(wifi, "no internet", "k3f9")}, busy[:3], nil))
	if lineDown.HealthTone != "warning" || lineDown.Health != "Wi-Fi stick: no internet \u00b7 its apps use the Cable" || lineDown.Lines[1].Note != "Its apps use the Cable" || lineDown.Lines[1].Speed != "\u2014" || lineDown.Lines[1].Upload != "" || !strings.HasSuffix(lineDown.Lines[1].Tip, "\nIts apps use the Cable until it\u2019s back") {
		t.Fatalf("lineDown mismatch: %+v", lineDown)
	}

	mainDown := FlyoutFromState(testState("on", "", []map[string]any{downLine(cable, "no address", "p2x1"), wifi}, busy[:3], nil))
	if mainDown.Lines[0].Health != "No address" || mainDown.Lines[0].Tone != "down" || mainDown.Lines[0].Note != "Its apps use the Wi-Fi stick" || mainDown.Health != "Cable: no address \u00b7 apps use the Wi-Fi stick" {
		t.Fatalf("mainDown mismatch: %+v", mainDown)
	}

	checking := FlyoutFromState(testState("on", "", []map[string]any{cable, downLine(wifi, "checking", "k3f9")}, busy[:3], nil))
	if checking.Lines[1].Health != "Checking\u2026" || checking.Health != "Wi-Fi stick: checking \u00b7 its apps use the Cable" {
		t.Fatalf("checking mismatch: %+v", checking)
	}

	cappedPhone := cloneMap(phone)
	cappedPhone["usage"] = map[string]any{"bytes": 10.3 * testGB, "periodStart": "2026-10-01T00:00:00.000Z"}
	cappedPhone["exhausted"] = true
	cappedPhone["carrying"] = false
	cappedPhone["target"] = "k3f9"
	cappedPhone["rate"] = map[string]any{"down": 0, "up": 0}
	capped := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi, cappedPhone}, busy[:3], nil))
	// Out of data with another line taking its apps: the cap under the name,
	// where they went in the row's tooltip.
	if capped.Lines[2].Health != "Cap reached" || capped.Lines[2].Tone != "down" || capped.Lines[2].Usage != "10.3 of 10 GB" || capped.Lines[2].Note != "" || !strings.HasSuffix(capped.Lines[2].Tip, "\nIts apps use the Cable until the cap resets") || !reflect.DeepEqual(capped.SharingColors, []int{0, 1}) || !capped.CanCombine {
		t.Fatalf("capped mismatch: %+v", capped)
	}

	// A metered line without a cap says what it used, unless a note takes its place.
	meteredWifi := cloneMap(wifi)
	meteredWifi["metered"] = true
	metered := FlyoutFromState(testState("on", "", []map[string]any{cable, meteredWifi}, nil, nil))
	if metered.Lines[1].Usage != "410 MB used" {
		t.Fatalf("metered usage = %q", metered.Lines[1].Usage)
	}

	combining := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi}, []map[string]any{
		testApp("Steam", 2600*testKB, 2600*testKB, nil),
		testApp("Firefox", 640*testKB, 640*testKB, map[string]any{"line": "p2x1"}),
		testApp("Discord", 14*testKB, 14*testKB, map[string]any{"line": "k3f9", "blocked": true}),
	}, map[string]any{"on": true, "active": true}))
	if !combining.CombineOn || len(combining.Options) != 3 || !combining.Options[0].Shared || combining.Apps[0].Choice != nil || *combining.Apps[1].Choice != "p2x1" {
		t.Fatalf("combining mismatch: %+v", combining)
	}
	// A cut-off app is on no line.
	if !combining.Apps[2].Blocked || combining.Apps[2].Choice != nil {
		t.Fatalf("blocked app mismatch: %+v", combining.Apps[2])
	}

	off := FlyoutFromState(testState("off", "", []map[string]any{cable, wifi}, busy[:3], nil))
	if off.RoutingWanted || off.ShowApps || off.Body != "Routing is off. Every app uses Windows\u2019 normal connection." || off.Health != "Routing is off \u00b7 apps use Windows' connection" || off.Lines[0].Health != "Online" || off.Lines[0].Speed != "\u2014" || off.Lines[0].Upload != "" || !off.CombineShown {
		t.Fatalf("routingOff mismatch: %+v", off)
	}
	// Linux says "your" where Windows is named.
	for _, status := range []string{"off", "error"} {
		linuxState := testState(status, "", []map[string]any{cable, wifi}, busy[:3], nil)
		linuxState["system"] = "linux"
		view := FlyoutFromState(linuxState)
		if view.Body != "Routing is off. Every app uses your normal connection." || !strings.HasSuffix(view.Health, " \u00b7 apps use your normal connection") {
			t.Fatalf("on Linux, routing %s reads %q and %q", status, view.Body, view.Health)
		}
	}
	starting := FlyoutFromState(testState("starting", "", []map[string]any{cable, wifi}, busy[:3], nil))
	stopping := FlyoutFromState(testState("stopping", "", []map[string]any{cable, wifi}, busy[:3], nil))
	empty := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi}, nil, nil))
	if starting.Body != "Starting routing\u2026" || !starting.ShowApps || stopping.Body != "Turning off routing\u2026" || !stopping.ShowApps || empty.Body != "No app is using the internet right now." || empty.ShowApps {
		t.Fatalf("routing body mismatch: starting=%q stopping=%q empty=%q", starting.Body, stopping.Body, empty.Body)
	}

	// Stopped while wanted on says so; stopped for good reads as off.
	stoppedState := testState("error", "", []map[string]any{cable, wifi}, busy[:3], nil)
	stoppedState["routing"].(map[string]any)["wanted"] = true
	stopped := FlyoutFromState(stoppedState)
	gaveUp := FlyoutFromState(testState("error", "", []map[string]any{cable, wifi}, busy[:3], nil))
	if stopped.Notice != "Routing stopped." || stopped.NoticeTone != "down" || !stopped.ShowApps || gaveUp.Notice != "" || gaveUp.ShowApps || gaveUp.Body != off.Body {
		t.Fatalf("stopped mismatch: stopped=%+v gaveUp=%+v", stopped, gaveUp)
	}

	themed := testState("on", "", []map[string]any{cable, wifi}, nil, nil)
	themed["settings"].(map[string]any)["theme"] = "light"
	if got := FlyoutFromState(themed).Theme; got != "light" {
		t.Fatalf("theme = %q", got)
	}

	unavail := FlyoutFromState(nil)
	if unavail.Available || unavail.Message != "Net Switch isn\u2019t responding." || !unavail.Alert || len(unavail.Apps) != 0 || len(unavail.Lines) != 0 {
		t.Fatalf("unavailable mismatch: %+v", unavail)
	}

	// The Linux menu's summary keeps a quiet note while routing is fine.
	resetState := testState("on", "", []map[string]any{cable, wifi}, busy[:3], nil)
	resetState["usageError"] = "Corrupt usage history preserved as usage.json.corrupt-123; accounting continues: bad json"
	resetView := FlyoutFromState(resetState)
	if resetView.HealthTone != "info" || resetView.Health != "Saved data use was reset" {
		t.Fatalf("usage reset view mismatch: healthTone=%q health=%q", resetView.HealthTone, resetView.Health)
	}

	writeFailState := testState("on", "", []map[string]any{cable, wifi}, busy[:3], nil)
	writeFailState["usageError"] = "Usage history unavailable; routing continues: access denied"
	writeFailView := FlyoutFromState(writeFailState)
	if writeFailView.HealthTone != "info" || writeFailView.Health != "Can\u2019t save data use right now" {
		t.Fatalf("usage write fail view mismatch: healthTone=%q health=%q", writeFailView.HealthTone, writeFailView.Health)
	}

	// Higher-severity line problem keeps warning tone and line message over usageError.
	bothState := testState("on", "", []map[string]any{cable, downLine(wifi, "no internet", "k3f9")}, busy[:3], nil)
	bothState["usageError"] = "Usage history unavailable; routing continues: disk full"
	bothView := FlyoutFromState(bothState)
	if bothView.HealthTone != "warning" || !strings.Contains(bothView.Health, "no internet") {
		t.Fatalf("line warning should outrank usageError: %+v", bothView)
	}
}

func TestFlyoutVPNAndProxyLinesAndFirewall(t *testing.T) {
	cable := map[string]any{
		"id": "k3f9", "alias": "Ethernet", "label": "Cable", "kind": "wired",
		"main": true, "connected": true, "problem": nil, "ping": float64(18),
		"connections": float64(24), "carrying": float64(24), "target": "k3f9",
		"rate": map[string]any{"down": float64(840 * 1024), "up": float64(30 * 1024)},
		"metered": false, "strict": false, "cap": nil,
		"usage": map[string]any{"bytes": float64(0)}, "exhausted": false, "blocked": false,
		"weight": float64(1), "share": float64(0.85),
	}
	wifi := map[string]any{
		"id": "p2x1", "alias": "Wi-Fi", "label": "Wi-Fi stick", "kind": "wifi",
		"main": false, "connected": true, "problem": nil, "ping": float64(24),
		"connections": float64(4), "carrying": float64(4), "target": "p2x1",
		"rate": map[string]any{"down": float64(120 * 1024), "up": float64(12 * 1024)},
		"metered": true, "strict": false, "cap": nil,
		"usage": map[string]any{"bytes": float64(0)}, "exhausted": false, "blocked": false,
		"weight": float64(1), "share": float64(0.15),
	}
	vpn := map[string]any{
		"id": "v1", "alias": "ProtonVPN", "label": "Proton VPN", "kind": nil,
		"vpn": true, "onlyChosen": true, "fallback": false,
		"main": false, "connected": true, "problem": nil, "ping": float64(31),
		"connections": float64(6), "carrying": float64(6), "target": "v1",
		"rate": map[string]any{"down": float64(410 * 1024), "up": float64(18 * 1024)},
		"metered": false, "strict": false, "cap": nil,
		"usage": map[string]any{"bytes": float64(0)}, "exhausted": false, "blocked": false,
		"weight": float64(1), "share": float64(0),
	}
	proxyLine := map[string]any{
		"id": "px1", "alias": "proxy:px1", "label": "NL proxy", "kind": nil,
		"onlyChosen": true, "fallback": false,
		"proxy": map[string]any{"protocol": "socks5", "server": "127.0.0.1:1080", "carrier": "local", "udp": true},
		"main": false, "connected": true, "problem": nil, "ping": float64(19),
		"connections": float64(3), "carrying": float64(3), "target": "px1",
		"rate": map[string]any{"down": float64(95 * 1024), "up": float64(8 * 1024)},
		"metered": false, "strict": false, "cap": nil,
		"usage": map[string]any{"bytes": float64(0)}, "exhausted": false, "blocked": false,
		"weight": float64(1), "share": float64(0),
	}

	// 1. 4 lines (2 physical + VPN + Proxy): shows all 4 lines, Both lines combining,
	// SharingColors only includes the 2 physical lines, and badges match.
	fourView := FlyoutFromState(testState("on", "", []map[string]any{cable, wifi, vpn, proxyLine}, nil, map[string]any{"on": true, "active": true}))
	if len(fourView.Lines) != 4 || fourView.MoreLines != 0 {
		t.Fatalf("expected 4 visible lines with 0 overflow, got len=%d more=%d", len(fourView.Lines), fourView.MoreLines)
	}
	if !fourView.CombineShown || !fourView.CombineOn || !reflect.DeepEqual(fourView.SharingColors, []int{0, 1}) {
		t.Fatalf("combine mismatch: shown=%v colors=%v", fourView.CombineShown, fourView.SharingColors)
	}
	if !fourView.Lines[2].VPN || fourView.Lines[2].Main || fourView.Lines[3].ProxyProtocol != "SOCKS5" || fourView.Lines[2].Icon != "vpn" || fourView.Lines[3].Icon != "proxy" {
		t.Fatalf("virtual badges mismatch: vpn=%+v proxy=%+v", fourView.Lines[2], fourView.Lines[3])
	}
	if fourView.Lines[2].Note != "Only apps you choose" || fourView.Lines[3].Note != "127.0.0.1:1080" {
		t.Fatalf("virtual notes mismatch: vpn=%q proxy=%q", fourView.Lines[2].Note, fourView.Lines[3].Note)
	}
	// Shared and four lines are more than an app's track holds.
	if len(fourView.Options) != 5 || fourView.CompactChoice {
		t.Fatalf("five choices should not fit the track: %+v", fourView.Options)
	}
	if fourView.Health != "4 lines healthy" || fourView.HealthTone != "ok" {
		t.Fatalf("unexpected health: %q (%s)", fourView.Health, fourView.HealthTone)
	}

	// 2. Exclude-mode VPN (main=true, onlyChosen=false): Proton VPN gets Main=true instead of Cable.
	cableSub := cloneMap(cable)
	cableSub["main"] = false
	vpnMain := cloneMap(vpn)
	vpnMain["main"] = true
	vpnMain["onlyChosen"] = false
	exclView := FlyoutFromState(testState("on", "", []map[string]any{cableSub, wifi, vpnMain}, nil, map[string]any{"on": false, "active": false}))
	if exclView.Lines[0].Main || !exclView.Lines[2].Main || !exclView.Lines[2].VPN || exclView.Lines[2].Note != "All apps unless put on a line" {
		t.Fatalf("exclude VPN main mismatch: lines=%+v", exclView.Lines)
	}

	// 3. Disconnected blocked VPN: its apps wait, the panel counts them, Linux summary="Proton VPN: disconnected · apps blocked".
	vpnDown := cloneMap(vpn)
	vpnDown["connected"] = false
	vpnDown["problem"] = "no address"
	vpnDown["blocked"] = true
	vpnDown["rate"] = map[string]any{"down": float64(0), "up": float64(0)}
	waiting := []map[string]any{testApp("qBittorrent", 10, 0, map[string]any{"line": "v1"})}
	downView := FlyoutFromState(testState("on", "", []map[string]any{cable, vpnDown}, waiting, nil))
	if got := FlyoutFromState(testState("on", "", []map[string]any{cable, vpnDown}, nil, nil)).Lines[1].Note; got != "Apps blocked" {
		t.Fatalf("no waiting apps note = %q", got)
	}
	// A VPN with no route counts as disconnected, as in the window.
	vpnNoRoute := cloneMap(vpn)
	vpnNoRoute["problem"] = "no route"
	if got := FlyoutFromState(testState("on", "", []map[string]any{cable, vpnNoRoute}, nil, nil)).Lines[1].Health; got != "Disconnected" {
		t.Fatalf("no-route VPN health = %q", got)
	}
	if downView.Lines[1].Health != "Disconnected" || downView.Lines[1].Tone != "down" || downView.Lines[1].Note != "1 app blocked" || downView.Lines[1].Speed != "—" || downView.Health != "Proton VPN: disconnected \u00b7 apps blocked" {
		t.Fatalf("disconnected blocked VPN mismatch: line=%+v health=%q", downView.Lines[1], downView.Health)
	}

	// 4. A VPN's kill switch holds routing: a warning, not a failure, and the
	// apps' place says what they use meanwhile.
	fwState := testState("error", "", []map[string]any{cable, vpn}, waiting, nil)
	held := fwState["routing"].(map[string]any)
	held["wanted"], held["error"] = true, "Proton VPN's kill switch blocks Net Switch. Routing is paused so your VPN keeps working."
	held["vpnFirewall"] = map[string]any{"steppedOut": true, "blocker": "Proton VPN"}
	fwView := FlyoutFromState(fwState)
	if fwView.Body != "Routing is paused. Every app uses your VPN." || fwView.ShowApps {
		t.Fatalf("the apps' place says %q, with apps=%t", fwView.Body, fwView.ShowApps)
	}
	if fwView.Notice != "Proton VPN’s kill switch blocks Net Switch, so your PC uses the VPN alone. Net Switch starts again by itself when the VPN is off." || fwView.NoticeTone != "warn" {
		t.Fatalf("vpnFirewall notice mismatch: %q (%s)", fwView.Notice, fwView.NoticeTone)
	}
	if fwView.HealthTone != "warning" || fwView.Health != "Proton VPN’s kill switch paused routing" {
		t.Fatalf("vpnFirewall flyout mismatch: healthTone=%q health=%q", fwView.HealthTone, fwView.Health)
	}
	held["vpnFirewall"] = map[string]any{"steppedOut": true, "blocker": "VPN firewall"}
	if got := FlyoutFromState(fwState).Notice; got != "Your VPN’s kill switch blocks Net Switch, so your PC uses the VPN alone. Net Switch starts again by itself when the VPN is off." {
		t.Fatalf("unnamed VPN notice = %q", got)
	}
	if got := TrayFromState(fwState).Status; got != "Net Switch: paused by your VPN" {
		t.Fatalf("the icon says %q", got)
	}
}

func TestUpdateOfferAndSettingsAndNotifier(t *testing.T) {
	offered := UpdateOffer(map[string]any{"update": map[string]any{
		"version":   "0.3.0",
		"installer": "https://github.com/kekawia/net-switch/releases/download/v0.3.0/NetSwitch-Setup-0.3.0-x64.exe",
	}})
	if offered == nil || offered[0] != "0.3.0" {
		t.Fatalf("offered=%v", offered)
	}
	if UpdateOffer(map[string]any{"update": map[string]any{"version": "0.3.0", "installer": "https://example.com/setup.exe"}}) != nil {
		t.Fatal("accepted non-release installer URL")
	}
	if UpdateOffer(map[string]any{"update": nil}) != nil {
		t.Fatal("accepted nil update")
	}
	for phase, running := range map[string]bool{"": false, "current": false, "available": false, "failed": false, "downloading": true, "applying": true, "rolling-back": true} {
		if got := UpdateRunning(map[string]any{"updateStatus": map[string]any{"phase": phase}}); got != running {
			t.Errorf("an update at %q runs: %v", phase, got)
		}
	}
	if UpdateRunning(map[string]any{}) {
		t.Error("an update runs without a status")
	}

	dir := t.TempDir()
	damaged := filepath.Join(dir, "damaged.json")
	if err := os.WriteFile(damaged, []byte("{ not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if !LoadTraySettings(filepath.Join(dir, "missing.json")).LineNotifications {
		t.Fatal("missing settings should default true")
	}
	if !LoadTraySettings(damaged).LineNotifications {
		t.Fatal("damaged settings should default true")
	}
	savedFile := filepath.Join(dir, "tray-settings.json")
	if err := (TraySettings{LineNotifications: false}).Save(savedFile); err != nil {
		t.Fatal(err)
	}
	if LoadTraySettings(savedFile).LineNotifications {
		t.Fatal("saved false did not reload as false")
	}
	// The speeds on the taskbar stay off until someone turns them on, also with
	// a file an older version saved, and turning them off again leaves that
	// file as it was.
	for _, file := range []string{filepath.Join(dir, "missing.json"), damaged, savedFile} {
		if LoadTraySettings(file).SpeedBar {
			t.Fatalf("%s turned the speeds on", filepath.Base(file))
		}
	}
	// Whoever had 1.5.0's numbers in the icon gets them, and can turn them off.
	numbers := filepath.Join(dir, "numbers.json")
	if err := os.WriteFile(numbers, []byte(`{"lineNotifications":false,"speedNumbers":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := LoadTraySettings(numbers); got != (TraySettings{SpeedBar: true}) {
		t.Fatalf("the numbers of 1.5.0 became %+v", got)
	}
	if err := (TraySettings{}).Save(numbers); err != nil {
		t.Fatal(err)
	}
	if got := LoadTraySettings(numbers); got != (TraySettings{}) {
		t.Fatalf("turned off, they reloaded as %+v", got)
	}
	before, err := os.ReadFile(savedFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := (TraySettings{SpeedBar: true}).Save(savedFile); err != nil {
		t.Fatal(err)
	}
	if got := LoadTraySettings(savedFile); got != (TraySettings{SpeedBar: true}) {
		t.Fatalf("saved speeds reloaded as %+v", got)
	}
	if err := (TraySettings{}).Save(savedFile); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(savedFile); err != nil || string(after) != string(before) {
		t.Fatalf("turned off again: %q, %v, want %q", after, err, before)
	}

	evt := func(id, kind, lineID, text string) LineEvent {
		return LineEvent{ID: id, Kind: kind, LineID: lineID, Text: text}
	}
	e1 := evt("e1", "down", "p2x1", "Wi-Fi stick is down: it doesn\u2019t reach the internet.")
	e2 := evt("e2", "up", "p2x1", "Wi-Fi stick is back.")
	e3 := evt("e3", "down", "ph01", "Phone is down: it isn\u2019t connected.")
	e4 := evt("e4", "down", "p2x1", "Wi-Fi stick is down: it doesn\u2019t reach the internet.")
	e5 := evt("e5", "up", "p2x1", "Wi-Fi stick is back.")
	e6 := evt("e6", "down", "p2x1", "Wi-Fi stick is down: it doesn\u2019t reach the internet.")
	e7 := evt("e7", "up", "p2x1", "Wi-Fi stick is back.")
	e8 := evt("e8", "down", "ph01", "Phone is down: it isn\u2019t connected.")
	e9 := evt("e9", "cap-reset", "ph01", "Phone can be used again: its data cap has reset.")
	e10 := evt("e10", "stopped", "", "Routing failed five times, so Net Switch is off.")

	steps := map[int]struct {
		enabled bool
		events  []LineEvent
	}{
		0:  {true, []LineEvent{e1, e2}},
		5:  {true, []LineEvent{e1, e2, e3}},
		6:  {true, []LineEvent{e1, e2, e3, e4}},
		12: {true, []LineEvent{e1, e2, e3, e4, e5}},
		14: {true, []LineEvent{e1, e2, e3, e4, e5, e6}},
		16: {true, []LineEvent{e1, e2, e3, e4, e5, e6, e7}},
		50: {false, []LineEvent{e1, e2, e3, e4, e5, e6, e7, e8}},
		60: {true, []LineEvent{e1, e2, e3, e4, e5, e6, e7, e8}},
		70: {true, []LineEvent{e1, e2, e3, e4, e5, e6, e7, e8, e9}},
		75: {true, []LineEvent{e1, e2, e3, e4, e5, e6, e7, e8, e9, e10}},
	}
	var notifier EventNotifier
	start := time.Date(2026, 10, 17, 0, 0, 0, 0, time.UTC)
	type gotNotice struct {
		At      int
		ID      string
		Title   string
		Warning bool
	}
	var shown []gotNotice
	var cur *struct {
		enabled bool
		events  []LineEvent
	}
	for sec := 0; sec <= 80; sec++ {
		if s, ok := steps[sec]; ok {
			copyStep := s
			cur = &copyStep
		}
		if cur != nil {
			notifier.Read(cur.events, true, cur.enabled)
		}
		if n := notifier.Next(start.Add(time.Duration(sec) * time.Second)); n != nil {
			shown = append(shown, gotNotice{At: sec, ID: n.EventID, Title: n.Title, Warning: n.Warning})
		}
	}
	want := []gotNotice{
		{5, "e3", "Line down", true},
		{9, "e4", "Line down", true},
		{39, "e7", "Line back", false},
		{70, "e9", "Data cap reset", false},
		{75, "e10", "Net Switch is off", true},
	}
	if !reflect.DeepEqual(shown, want) {
		t.Fatalf("notifier shown=%+v want %+v", shown, want)
	}
}

func TestNoticeThatALineBlocksItsApps(t *testing.T) {
	var notifier EventNotifier
	notifier.Read(nil, true, true)
	text := "Proton VPN is off. Net Switch is blocking your apps so nothing leaks. Open Net Switch to use Cable."
	notifier.Read([]LineEvent{{ID: "e1", Kind: "blocked", LineID: "v1", Text: text}}, true, true)
	n := notifier.Next(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC))
	if n == nil || n.Title != "Apps blocked" || n.Text != text || !n.Warning {
		t.Fatalf("notice %+v", n)
	}
}

func TestLinePicturesInThePanel(t *testing.T) {
	for kind, want := range map[string]string{"wired": "wired", "wifi": "wifi", "phone": "phone", "dialup": "wired", "": "other"} {
		if got := flyoutLineIcon(map[string]any{"kind": kind}); got != want {
			t.Errorf("%q shows %q, want %q", kind, got, want)
		}
	}
}

func TestClientRefreshesTokenOn401AndRejectsNonLoopback(t *testing.T) {
	if _, err := NewClient("http://example.com:47821", "tok"); err == nil {
		t.Fatal("accepted non-loopback control URL")
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		tok := r.Header.Get("X-Token")
		if n == 1 && tok == "stale" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if tok != "fresh" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"routing": map[string]any{"status": "on"}})
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "stale")
	if err != nil {
		t.Fatal(err)
	}
	c.SetUnauthorizedHook(func(context.Context) (string, bool) {
		return "fresh", true
	})
	st, err := c.FetchState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if textVal(childMap(st, "routing"), "status") != "on" {
		t.Fatalf("unexpected state: %+v", st)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 1 retry after 401 refresh, got %d calls", calls.Load())
	}
}

func TestClientFetchesAnAppsIcon(t *testing.T) {
	png := []byte("\x89PNG\r\n\x1a\nicon")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/icon" || r.Header.Get("X-Token") != "tok" || r.URL.Query().Get("key") != `c:\games\riot client.exe` {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "Not found"})
			return
		}
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(png)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := c.FetchIcon(context.Background(), `c:\games\riot client.exe`)
	if err != nil || !bytes.Equal(raw, png) {
		t.Fatalf("FetchIcon = (%q, %v)", raw, err)
	}
	_, err = c.FetchIcon(context.Background(), "missing")
	var refused *RequestError
	if !errors.As(err, &refused) || refused.Status != http.StatusNotFound || refused.Message != "Not found" {
		t.Fatalf("missing icon error = %v", err)
	}
}

func TestPaintIconNRGBAAndPNG(t *testing.T) {
	v := TrayFromState(testState("on", "tun", []map[string]any{
		testLine("a", "Fiber", map[string]any{"main": true, "rate": map[string]any{"down": 5 * testMB, "up": 0}}),
		testLine("b", "LTE", map[string]any{"rate": map[string]any{"down": 0, "up": 0}}),
	}, nil, nil))
	for _, size := range []int{16, 24, 32, 64} {
		img := PaintIconNRGBA(v, size)
		if img.Bounds().Dx() != size || img.Bounds().Dy() != size {
			t.Fatalf("unexpected icon size %v for %d", img.Bounds(), size)
		}
		if corner := img.NRGBAAt(0, 0); corner.A != 0 {
			t.Fatalf("expected transparent rounded corner at size %d, got %+v", size, corner)
		}
		center := img.NRGBAAt(size/2, size/2)
		if center != iconPanel {
			t.Fatalf("expected panel background at center (%d), got %+v", size, center)
		}
		data, err := PaintIconPNG(v, size)
		if err != nil || len(data) < 8 || string(data[:4]) != "\x89PNG" {
			t.Fatalf("invalid PNG at size %d: err=%v len=%d", size, err, len(data))
		}
	}
}

func TestDegradedLineShowsUploadSpeedWhenDownloadIsZero(t *testing.T) {
	cable := testLine("c1", "Cable", map[string]any{
		"main":      true,
		"connected": false,
		"problem":   "offline",
		"rate":      map[string]any{"down": float64(0), "up": 250 * testKB},
	})
	view := FlyoutFromState(testState("on", "tun", []map[string]any{cable}, nil, nil))
	if view.Lines[0].Speed != "0 KB/s" || view.Lines[0].Upload != "250 KB/s" {
		t.Fatalf("degraded upload-only line = (speed=%q upload=%q), want (0 KB/s, 250 KB/s)", view.Lines[0].Speed, view.Lines[0].Upload)
	}
}

func TestSetRoutingOutlastsPollRequestTimeout(t *testing.T) {
	if RoutingRequestTimeout < 30*time.Second || QuitRequestTimeout < 30*time.Second || ActionRequestTimeout <= RequestTimeout {
		t.Fatalf("unexpected desktop client timeouts: poll=%s action=%s routing=%s quit=%s", RequestTimeout, ActionRequestTimeout, RoutingRequestTimeout, QuitRequestTimeout)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/routing" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		time.Sleep(RequestTimeout + 200*time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "tok")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetRouting(context.Background(), true); err != nil {
		t.Fatalf("SetRouting timed out prematurely on slow start/stop: %v", err)
	}
}
