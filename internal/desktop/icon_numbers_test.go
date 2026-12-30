package desktop

import (
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"slices"
	"strings"
	"testing"
)

func TestIconSpeedIsRateBesideAnArrow(t *testing.T) {
	for _, tc := range []struct {
		bytesPerSecond float64
		icon           string
		text           string
	}{
		{0, "0", "0 KB/s"},
		{1000, "0", "<1 KB/s"},
		{1024, "1", "1 KB/s"},
		{49 * testKB, "49", "49 KB/s"},
		{999.4 * testKB, "999", "999 KB/s"},
		{999.5 * testKB, "1.0", "1.0 MB/s"},
		{3.3 * testMB, "3.3", "3.3 MB/s"},
		{9.96 * testMB, "10.0", "10.0 MB/s"},
		{19.94 * testMB, "19.9", "19.9 MB/s"},
		{19.96 * testMB, "20.", "20.0 MB/s"},
		{52.9 * testMB, "52.", "52.9 MB/s"},
		{99.96 * testMB, "100.", "100 MB/s"},
		{118 * testMB, "118.", "118 MB/s"},
		{1200 * testMB, "999.", "1200 MB/s"},
	} {
		if got := iconSpeed(tc.bytesPerSecond); got != tc.icon || Rate(tc.bytesPerSecond) != tc.text {
			t.Errorf("%.0f bytes a second: icon %q beside %q, want %q beside %q",
				tc.bytesPerSecond, got, Rate(tc.bytesPerSecond), tc.icon, tc.text)
		}
	}
}

// Some downloads pass two adapters, a VPN's and the cable's for example.
// Counting both is what makes other speed meters show twice the speed beside
// Net Switch.
func TestNumbersCountEveryDownloadOnce(t *testing.T) {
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
		want  IconNumbers
	}{
		{"a VPN and a proxy over two lines", []map[string]any{cable, wifi, vpn, proxy}, IconNumbers{Up: "51", Down: "3.0"}},
		{"PPPoE over a cable without an address", []map[string]any{modem, dialled}, IconNumbers{Up: "50", Down: "4.8"}},
		{"PPPoE over a cable without a route", []map[string]any{noRoute, dialled}, IconNumbers{Up: "50", Down: "4.8"}},
		{"PPPoE beside another cable", []map[string]any{cable, dialled}, IconNumbers{Up: "90", Down: "7.7"}},
		{"PPPoE alone", []map[string]any{dialled}, IconNumbers{Up: "50", Down: "4.8"}},
	} {
		view := TrayFromState(testState("on", "", tc.lines, nil, nil))
		if got := NumbersFromView(view); got != tc.want {
			t.Errorf("%s: the icon says %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

func TestNumbersAreDashesWithoutASpeed(t *testing.T) {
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
		if got := NumbersFromView(view); got != (IconNumbers{Up: "-", Down: "-"}) {
			t.Errorf("%s: the icon says %+v, want dashes", name, got)
		}
		if got := NumbersTooltip(view); got != Tooltip(view) {
			t.Errorf("%s: hover text %q, want %q", name, got, Tooltip(view))
		}
	}
	quiet := testLine("c", "Cable", map[string]any{"rate": map[string]any{"down": 0, "up": 0}})
	if got := NumbersFromView(TrayFromState(testState("on", "", []map[string]any{quiet, silent}, nil, nil))); got != (IconNumbers{Up: "0", Down: "0"}) {
		t.Errorf("nothing going on: %+v", got)
	}
}

func TestNumbersTooltip(t *testing.T) {
	line := func(name string, down, up float64) LineView {
		return LineView{Label: name, Working: true, Measured: true, Counted: true, Down: down * testKB, Up: up * testKB}
	}
	troubled := func(l LineView, problem string) LineView {
		l.Problem = problem
		return l
	}
	two := []LineView{line("Cable", 28, 236), line("Wi-Fi stick", 21, 11)}
	three := append(two[:2:2], line("Phone", 120, 8))
	long := []LineView{line("Office fibre line A", 12698, 12698), line("Living room Wi-Fi B", 12698, 12698)}
	four := append(three[:3:3], line("Wi-Fi stick 2", 300, 20))
	fast := []LineView{line("Cable", 3380, 124), line("Wi-Fi stick", 12493, 900), line("Phone", 12493, 900)}
	five := append(fast[:3:3], line("Phone 2", 1024, 10), line("LTE", 1024, 10))
	gone := LineView{Label: "Wi-Fi stick", Problem: "Not connected"}
	for _, tc := range []struct {
		name string
		view TrayView
		want string
	}{
		{"two lines", TrayView{Status: trayStatuses["on"], Routing: true, Lines: two},
			"Net Switch: ↓ 49 KB/s  ↑ 247 KB/s\nCable: ↓ 28 KB/s  ↑ 236 KB/s\nWi-Fi stick: ↓ 21 KB/s  ↑ 11 KB/s"},
		{"three lines", TrayView{Status: trayStatuses["on"], Routing: true, Lines: three},
			"Net Switch: ↓ 169 KB/s  ↑ 255 KB/s\nCable: ↓ 28 KB/s  ↑ 236 KB/s\nWi-Fi stick: ↓ 21 KB/s  ↑ 11 KB/s\nPhone: ↓ 120 KB/s  ↑ 8 KB/s"},
		{"long names", TrayView{Status: trayStatuses["on"], Routing: true, Lines: long},
			"Net Switch: ↓ 24.8 MB/s  ↑ 24.8 MB/s\nOffice fibre line…: ↓ 12.4 MB/s  ↑ 12.4 MB/s\nLiving room Wi-Fi…: ↓ 12.4 MB/s  ↑ 12.4 MB/s"},
		{"four lines, without their uploads as before", TrayView{Status: trayStatuses["on"], Routing: true, Lines: four},
			"Net Switch: ↓ 469 KB/s  ↑ 275 KB/s\nCable: ↓ 28 KB/s\nWi-Fi stick: ↓ 21 KB/s\nPhone: ↓ 120 KB/s\nWi-Fi stick 2: ↓ 300 KB/s"},
		{"three fast lines", TrayView{Status: trayStatuses["on"], Routing: true, Lines: fast},
			"↓ 27.7 MB/s  ↑ 1.9 MB/s\nCable: ↓ 3.3 MB/s  ↑ 124 KB/s\nWi-Fi stick: ↓ 12.2 MB/s  ↑ 900 KB/s\nPhone: ↓ 12.2 MB/s  ↑ 900 KB/s"},
		{"five fast lines", TrayView{Status: trayStatuses["on"], Routing: true, Lines: five},
			"↓ 29.7 MB/s  ↑ 1.9 MB/s\nCable: ↓ 3.3 MB/s\nWi-Fi stick: ↓ 12.2 MB/s\nPhone: ↓ 12.2 MB/s\nPhone 2: ↓ 1.0 MB/s\nLTE: ↓ 1.0 MB/s"},
		{"one line", TrayView{Status: trayStatuses["on"], Routing: true, Lines: two[:1]},
			"Net Switch: routing is on\nCable: ↓ 28 KB/s  ↑ 236 KB/s"},
		{"one line past its cap", TrayView{Status: trayStatuses["on"], Routing: true, Lines: []LineView{troubled(fast[0], "Cap reached")}},
			"Net Switch: ↓ 3.3 MB/s  ↑ 124 KB/s\nCable: cap reached"},
		{"one line without internet, the other gone", TrayView{Status: trayStatuses["off"], Lines: []LineView{troubled(two[0], "No internet"), gone}},
			"Net Switch: routing is off\nTotal: ↓ 28 KB/s  ↑ 236 KB/s\nCable: no internet\nWi-Fi stick: not connected"},
		{"paused by a VPN", TrayView{Status: "Net Switch: paused by your VPN", Lines: fast[:2]},
			"Net Switch: paused by your VPN\n↓ 15.5 MB/s  ↑ 1.0 MB/s\nCable: ↓ 3.3 MB/s  ↑ 124 KB/s\nWi-Fi stick: ↓ 12.2 MB/s  ↑ 900 KB/s"},
		{"routing off", TrayView{Status: trayStatuses["off"], Lines: two},
			"Net Switch: routing is off\nTotal: ↓ 49 KB/s  ↑ 247 KB/s\nCable: ↓ 28 KB/s  ↑ 236 KB/s\nWi-Fi stick: ↓ 21 KB/s  ↑ 11 KB/s"},
		{"routing off, no room for the total", TrayView{Status: trayStatuses["off"], Lines: long},
			"Net Switch: routing is off\nOffice fibre line…: ↓ 12.4 MB/s  ↑ 12.4 MB/s\nLiving room Wi-Fi…: ↓ 12.4 MB/s  ↑ 12.4 MB/s"},
		{"test mode", TrayView{Status: trayStatuses["on"] + " (test mode)", Routing: true, Lines: two[:1:1]},
			"Net Switch: routing is on (test mode)\nCable: ↓ 28 KB/s  ↑ 236 KB/s"},
	} {
		got := NumbersTooltip(tc.view)
		if got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
		if n := utf16Len(got); n > MaxTip {
			t.Errorf("%s: %d characters, Windows shows %d", tc.name, n, MaxTip)
		}
	}
}

// Whatever the lines are called and however fast they are, turning the numbers
// on takes nothing out of the hover text but the words "routing is on", and
// while routing is on both numbers are always in it.
func TestNumbersTooltipOnlyAdds(t *testing.T) {
	speeds := []float64{0, 700, 28 * testKB, 853 * testKB, 1.2 * testMB, 52.4 * testMB, 118 * testMB}
	for name, status := range trayStatuses {
		for lines := 1; lines <= 6; lines++ {
			for length := 1; length <= 20; length++ {
				for shift := range speeds {
					view := TrayView{Status: status, Routing: name == "on"}
					for i := range lines {
						view.Lines = append(view.Lines, LineView{
							Label: fmt.Sprintf("%d%s", i, strings.Repeat("W", length-1)), Working: true, Measured: true, Counted: true,
							Down: speeds[(i+shift)%len(speeds)], Up: speeds[(i+2*shift)%len(speeds)],
						})
					}
					before, after := Tooltip(view), NumbersTooltip(view)
					if utf16Len(after) > MaxTip {
						t.Fatalf("%d characters: %q", utf16Len(after), after)
					}
					for row := range strings.SplitSeq(before, "\n") {
						// The bare total is shorter than "routing is on", so a
						// line can get its upload back, or a place of its own.
						moved := row == trayStatuses["on"] || strings.HasSuffix(row, "more lines") || strings.HasSuffix(row, "more line")
						if !moved && !strings.Contains("\n"+after, "\n"+row) {
							t.Fatalf("%q went out of\n%q\nwhich says\n%q", row, before, after)
						}
					}
					down, up, _ := totalSpeed(view)
					if name == "on" && !strings.Contains(after, "\u2193 "+Rate(down)+"  \u2191 "+Rate(up)) {
						t.Fatalf("no total in %q", after)
					}
				}
			}
		}
	}
}

// The drawing of 2026-12-30 at its real size, with every digit in it: # is the
// ink and + half of it, o is an arrow and - half of it.
func TestIconNumbersLookAsDrawn(t *testing.T) {
	for _, tc := range []struct {
		numbers IconNumbers
		want    string
	}{
		{IconNumbers{Up: "247", Down: "49"}, `
.....+#+.#.#.###
.--..#.#.#.#...#
.oo....#.#.#...#
-oo-..+#.###..+#
oooo.+#+...#..#+
.....#.....#..#.
.....###...#..#.
................
................
.........#.#.+#+
.........#.#.#.#
oooo.....#.#.#.#
-oo-.....###.+##
.oo........#...#
.--........#...#
...........#.+#+
`},
		{IconNumbers{Up: "853", Down: "10.6"}, `
.....+#+.###.+#+
.--..#.#.#...#.#
.oo..#.#.##+...#
-oo-.+#+...#..#+
oooo.#.#...#...#
.....#.#.#.#.#.#
.....+#+.+#+.+#+
................
................
....+#.+#+...+#+
....##.#.#...#..
oooo.#.#.#...#..
-oo-.#.#.#...##+
.oo..#.#.#...#.#
.--..#.#.#.#.#.#
.....#.+#+.#.+#+
`},
		// From 200 MB/s no number has an arrow, also not one that would fit
		// beside it because a 1 is narrow. Or it would come and go.
		{IconNumbers{Up: "210.", Down: "-"}, `
....+#+.+#.+#+..
....#.#.##.#.#..
......#..#.#.#..
.....+#..#.#.#..
....+#+..#.#.#..
....#....#.#.#.#
....###..#.+#+.#
................
................
................
................
oooo............
-oo-.........###
.oo.............
.--.............
................
`},
	} {
		blue := func(strength uint8) color.NRGBA { return color.NRGBA{R: 0x1a, G: 0x67, B: 0xc0, A: strength} }
		looks := map[color.NRGBA]byte{{}: '.', blue(0xff): '#', blue(0x80): '+', blue(0xbf): 'o', blue(0x60): '-'}
		img := PaintIconNumbers(tc.numbers, 16, blue(0xff), blue(0xbf))
		got := []byte{'\n'}
		for y := range 16 {
			for x := range 16 {
				look, known := looks[img.NRGBAAt(x, y)]
				if !known {
					t.Fatalf("%v: pixel %d,%d is %v", tc.numbers, x, y, img.NRGBAAt(x, y))
				}
				got = append(got, look)
			}
			got = append(got, '\n')
		}
		if string(got) != tc.want {
			t.Errorf("%v: got\n%s\nwant\n%s", tc.numbers, got, tc.want)
		}
	}
}

// Only an eye can tell whether a drawn digit reads well. All of these were
// looked at in the real size, on dark and on light.
func TestIconSignsAreTheOnesLookedAt(t *testing.T) {
	looked := map[int]uint32{16: 0x4f45ebb3, 20: 0x1d2a1bce, 24: 0xf22f7d66, 32: 0xe561ee3c}
	for _, set := range digitSets {
		if sum := crc32.ChecksumIEEE([]byte(strings.Join(set.art, "\n"))); sum != looked[set.size] {
			t.Errorf("the signs for %d pixels have changed: look at all of them in the real size, then write %#08x here", set.size, sum)
		}
	}
}

func TestEverySpeedFitsEveryIcon(t *testing.T) {
	for _, set := range digitSets {
		if 2*len(set.art) >= set.size {
			t.Errorf("%d pixels: no space between two rows of %d", set.size, len(set.art))
		}
		for _, row := range set.art {
			glyphs := strings.Fields(row)
			if len(glyphs) != len(digitGlyphs) {
				t.Fatalf("%d pixels: %d parts in %q", set.size, len(glyphs), row)
			}
			for i, pixels := range glyphs {
				if want := len(strings.Fields(set.art[0])[i]); len(pixels) != want {
					t.Errorf("%d pixels: %q is %d and %d wide", set.size, digitGlyphs[i], want, len(pixels))
				}
			}
		}
		up, down := set.glyph('^'), set.glyph('v')
		slices.Reverse(down)
		if !slices.Equal(up, down) {
			t.Errorf("%d pixels: one arrow isn't the other upside down", set.size)
		}
		for speed := 0.0; speed < 3000*testMB; speed = speed*1.004 + 300 {
			text := iconSpeed(speed)
			room := set.size
			if speed < 199*testMB {
				room -= set.width("^")
			}
			if width := set.width(text); width > room {
				t.Fatalf("%d pixels: %q is %d wide and has %d", set.size, text, width, room)
			}
		}
	}
}

func TestIconNumbersAtEverySize(t *testing.T) {
	for size, want := range map[int]string{
		16: "16x1", 20: "20x1", 24: "24x1", 28: "24x1", 32: "32x1", 36: "32x1", 40: "20x2", 48: "24x2", 56: "24x2", 64: "32x2",
	} {
		set, zoom := digitsFor(size)
		if got := fmt.Sprintf("%dx%d", set.size, zoom); got != want {
			t.Errorf("%d pixels: digits %s, want %s", size, got, want)
		}
	}
	for size := 16; size <= 64; size++ {
		img := PaintIconNumbers(IconNumbers{Up: "888", Down: "8.8"}, size, color.NRGBA{A: 0xff}, color.NRGBA{A: 0xff})
		if img.Bounds() != image.Rect(0, 0, size, size) {
			t.Fatalf("%d pixels: picture %v", size, img.Bounds())
		}
		set, zoom := digitsFor(size)
		margin := (size - set.size*zoom) / 2
		box := image.Rectangle{}
		for y := range size {
			for x := range size {
				if img.NRGBAAt(x, y).A != 0 {
					box = box.Union(image.Rect(x, y, x+1, y+1))
				}
			}
		}
		if want := image.Rect(margin, margin, margin+set.size*zoom, margin+set.size*zoom); box != want {
			t.Errorf("%d pixels: arrows and numbers take %v, want %v", size, box, want)
		}
	}
}
