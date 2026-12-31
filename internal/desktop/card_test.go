package desktop

import (
	"reflect"
	"strings"
	"testing"
)

// The situations of the approved drawing, and a few more.
func TestCardFromView(t *testing.T) {
	speed := func(down, up float64) map[string]any { return map[string]any{"down": down, "up": up} }
	line := func(name, kind string, rate map[string]any, extra map[string]any) map[string]any {
		l := testLine(strings.ToLower(name), name, map[string]any{"kind": kind, "rate": rate})
		for k, v := range extra {
			l[k] = v
		}
		return l
	}
	cable := line("Cable", "wired", speed(60*testKB, 26*testKB), nil)
	wifi := line("Wi-Fi stick", "wifi", speed(8*testKB, 6*testKB), nil)
	vpn := line("Work VPN", "vpn", speed(2.9*testMB, 30*testKB), map[string]any{"vpn": true})
	proxy := line("NL proxy", "", speed(0, 0), map[string]any{"proxy": map[string]any{"protocol": "socks5"}})
	unread := func(l map[string]any) map[string]any {
		l = cloneMap(l)
		l["rate"] = nil
		return l
	}
	state := func(status string, lines ...map[string]any) TrayView {
		return TrayFromState(testState(status, "", lines, nil, nil))
	}

	all := func(down, up string, colors ...int) CardRow {
		return CardRow{Name: "All lines", Colors: colors, Down: down, Up: up}
	}
	cableRow := CardRow{Name: "Cable", Icon: "wired", Colors: []int{0}, Down: "60 KB/s", Up: "26 KB/s"}
	wifiRow := CardRow{Name: "Wi-Fi stick", Icon: "wifi", Colors: []int{1}, Down: "8 KB/s", Up: "6 KB/s"}
	home := []CardRow{all("68 KB/s", "32 KB/s", 0, 1), cableRow, wifiRow}
	dashes := func(row CardRow) CardRow {
		row.Down, row.Up = "", ""
		return row
	}
	noted := func(row CardRow, note, tone string) CardRow {
		row.Note, row.Tone = note, tone
		return row
	}

	held := testState("error", "", []map[string]any{cable, wifi}, nil, nil)
	held["routing"].(map[string]any)["vpnFirewall"] = map[string]any{"steppedOut": true, "blocker": "Proton VPN"}

	for _, tc := range []struct {
		name string
		view TrayView
		want Card
	}{
		{"two lines", state("on", cable, wifi),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "ok", Routing: true, Rows: home}},
		{"one line has no total", state("on", cable),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "ok", Routing: true, Rows: []CardRow{cableRow}}},
		{"a VPN and a proxy go over the lines above", state("on", cable, wifi, vpn, proxy),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "ok", Routing: true, Rows: append(append([]CardRow{}, home...),
				CardRow{Name: "Work VPN", Icon: "vpn", Colors: []int{2}, Down: "2.9 MB/s", Up: "30 KB/s", Note: "Included above"},
				CardRow{Name: "NL proxy", Icon: "proxy", Colors: []int{3}, Down: "0 KB/s", Up: "0 KB/s", Note: "Included above"})}},
		{"in trouble", state("on",
			line("Phone", "phone", speed(3.3*testMB, 124*testKB), map[string]any{"exhausted": true}),
			downLine(cable, "no address", "phone"),
			line("Wi-Fi stick", "wifi", speed(2*testKB, 1*testKB), map[string]any{"connected": false, "problem": "no internet"})),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "warn", Routing: true, Rows: []CardRow{
				all("3.3 MB/s", "125 KB/s", 0, 1, 2),
				{Name: "Phone", Icon: "phone", Colors: []int{0}, Down: "3.3 MB/s", Up: "124 KB/s", Note: "Cap reached", Tone: "down"},
				{Name: "Cable", Icon: "wired", Colors: []int{1}, Note: "No address", Tone: "down"},
				{Name: "Wi-Fi stick", Icon: "wifi", Colors: []int{2}, Down: "2 KB/s", Up: "1 KB/s", Note: "No internet", Tone: "warn"},
			}}},
		{"a VPN that is off", state("on", cable, downLine(vpn, "no address", "vpn")),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "warn", Routing: true, Rows: []CardRow{
				all("60 KB/s", "26 KB/s", 0), cableRow,
				{Name: "Work VPN", Icon: "vpn", Colors: []int{1}, Note: "Disconnected", Tone: "down"},
			}}},
		// What passes a cable that a modem is dialled through is the dialled
		// line's, and counts there.
		{"PPPoE over a cable", state("on",
			line("Cable", "wired", speed(5*testMB, 60*testKB), map[string]any{"connected": false, "problem": "no address"}),
			line("Fiber", "dialup", speed(4.9*testMB, 50*testKB), nil)),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "warn", Routing: true, Rows: []CardRow{
				all("4.9 MB/s", "50 KB/s", 0, 1),
				{Name: "Cable", Icon: "wired", Colors: []int{0}, Note: "No address", Tone: "down"},
				{Name: "Fiber", Icon: "wired", Colors: []int{1}, Down: "4.9 MB/s", Up: "50 KB/s"},
			}}},
		{"off, and the speeds still count", state("off", cable, wifi),
			Card{Title: "Net Switch", Status: "Routing is off", Rows: home}},
		{"a proxy, which has no speed while routing is off", state("off", cable, unread(proxy)),
			Card{Title: "Net Switch", Status: "Routing is off", Rows: []CardRow{
				all("60 KB/s", "26 KB/s", 0), cableRow, {Name: "NL proxy", Icon: "proxy", Colors: []int{1}},
			}}},
		{"updating", UpdatingTray(), Card{Title: "Net Switch is updating…"}},
		{"stopped", state("error", cable, wifi),
			Card{Title: "Net Switch", Status: "Routing stopped", Tone: "down", Rows: home}},
		{"paused by a VPN's kill switch", TrayFromState(held),
			Card{Title: "Net Switch", Status: "Paused by your VPN", Tone: "warn", Rows: home}},
		{"starting, without a speed yet", state("starting", unread(cable), unread(wifi)),
			Card{Title: "Net Switch", Status: "Starting routing…", Tone: "warn", Rows: []CardRow{all("", "", 0, 1), dashes(cableRow), dashes(wifiRow)}}},
		{"turning off", state("stopping", cable, wifi),
			Card{Title: "Net Switch", Status: "Turning off routing…", Tone: "warn", Rows: home}},
		{"nothing but the VPN measured, so it is in no total", state("on", unread(cable), vpn),
			Card{Title: "Net Switch", Status: "Routing is on", Tone: "ok", Routing: true, Rows: []CardRow{
				all("", "", 0), dashes(cableRow),
				noted(CardRow{Name: "Work VPN", Icon: "vpn", Colors: []int{1}, Down: "2.9 MB/s", Up: "30 KB/s"}, "", ""),
			}}},
		{"no line yet", state("off"), Card{Title: "Net Switch", Text: "No line is set up yet."}},
		{"not running", UnreachableTray(false), Card{Title: "Net Switch isn’t running", Text: "Open it again from its shortcut."}},
		{"quitting", QuittingTray(), Card{Title: "Net Switch is quitting…"}},
		{"just started", WaitingTray(), Card{Title: "Net Switch"}},
	} {
		if got := CardFromView(tc.view); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s:\n got %+v\nwant %+v", tc.name, got, tc.want)
		}
	}
}

// The card tells an answer of Net Switch from the lack of one by how the status
// begins.
func TestEveryStatusOfARunningNetSwitchBeginsAlike(t *testing.T) {
	for status, text := range trayStatuses {
		if !strings.HasPrefix(text, "Net Switch: ") {
			t.Errorf("%s: %q", status, text)
		}
	}
}
