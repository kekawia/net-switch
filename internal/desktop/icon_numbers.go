package desktop

import (
	"image"
	"image/color"
	"strings"
)

// IconNumbers is what the tray icon says when it shows speeds as numbers
// instead of cells: the upload over the download, all lines together. The two
// best-known speed meters put the upload on top too.
type IconNumbers struct {
	Up   string
	Down string
}

// NumbersFromView returns the icon's numbers, or false when no line has a
// speed to add up. The icon then keeps its cells: a 0 would say that nothing
// is using the internet.
func NumbersFromView(view TrayView) (IconNumbers, bool) {
	down, up, lines := totalSpeed(view)
	if lines == 0 {
		return IconNumbers{}, false
	}
	return IconNumbers{Up: iconSpeed(up), Down: iconSpeed(down)}, true
}

// countsInTotal reports whether a line has a speed that no other line counts
// as well. What a VPN or a proxy carries goes over one of the other lines. And
// what passes an adapter without an address or a route belongs to a connection
// on top of it, such as PPPoE over the cable, which can be a line itself. (With
// both the cable and PPPoE over it working, both count: Windows doesn't say
// which adapter a dialled connection uses.)
func countsInTotal(line map[string]any) bool {
	if childMap(line, "rate") == nil || isVirtualLine(line) {
		return false
	}
	switch textVal(line, "problem") {
	case "no address", "no default route":
		return false
	}
	return true
}

// totalSpeed adds up the speeds and says how many lines it added.
func totalSpeed(view TrayView) (down, up float64, lines int) {
	for _, line := range view.Lines {
		if line.Counted {
			down += line.Down
			up += line.Up
			lines++
		}
	}
	return down, up, lines
}

// iconSpeed is Rate in three digits, without room for its unit: a dot means
// MB/s ("3.3", "52.4", "118."), none means KB/s.
func iconSpeed(bytesPerSecond float64) string {
	number, unit, _ := strings.Cut(Rate(bytesPerSecond), " ")
	switch {
	case strings.HasPrefix(number, "<"):
		return "0"
	case unit == "KB/s" || strings.Contains(number, "."):
		return number
	case len(number) > 3:
		return "999."
	}
	return number + "."
}

// NumbersTooltip is Tooltip for an icon that shows numbers: it says them once
// more with their arrows and units. They take the place of "routing is on". The
// bare total is never longer than those words, so it always fits there. Any
// other status stays, and the total goes under it when that costs no line its
// upload.
func NumbersTooltip(view TrayView) string {
	down, up, lines := totalSpeed(view)
	if lines == 0 || lines == 1 && saysItsSpeed(view) {
		return Tooltip(view)
	}
	headed := func(status, hint string) TrayView {
		v := view
		v.Status, v.Hint = status, hint
		return v
	}
	total := "\u2193 " + Rate(down) + "  \u2191 " + Rate(up)
	heads := []TrayView{headed(view.Status, "Total: "+total), headed(view.Status, total), view}
	if view.Status == trayStatuses["on"] {
		heads = []TrayView{headed("Net Switch: "+total, ""), headed(total, "")}
	}
	for _, brief := range []bool{false, true} {
		for _, head := range heads {
			if tip, complete := formatTooltip(head, brief); complete {
				return tip
			}
		}
	}
	tip, _ := formatTooltip(heads[len(heads)-1], true)
	return clampUTF16(tip, MaxTip)
}

// saysItsSpeed reports whether the only counted line's own text already gives
// both numbers. A line with a problem says that instead of its speed.
func saysItsSpeed(view TrayView) bool {
	_, complete := formatTooltip(view, false)
	for _, line := range view.Lines {
		if line.Counted {
			return complete && line.Problem == ""
		}
	}
	return false
}

// digitSet is drawn by hand for one icon size. A font this small is a blur,
// and stretching one set to the next size gives strokes of uneven width.
type digitSet struct {
	size int      // the icon it was drawn for
	gap  int      // between two digits
	art  []string // 0 to 9 and the dot, side by side
}

var digitSets = []digitSet{
	{size: 16, gap: 1, art: []string{
		".##. ..#. .##. .##. #..# #### .##. #### .##. .##. .",
		"#..# .##. #..# #..# #..# #... #... ...# #..# #..# .",
		"#..# ..#. ...# ...# #..# ###. #... ...# #..# #..# .",
		"#..# ..#. ..#. .##. #### ...# ###. ..#. .##. .### .",
		"#..# ..#. .#.. ...# ...# ...# #..# ..#. #..# ...# .",
		"#..# ..#. #... #..# ...# #..# #..# .#.. #..# ...# .",
		".##. ..#. #### .##. ...# .##. .##. .#.. .##. .##. #",
	}},
	{size: 20, gap: 1, art: []string{
		".###. ..#.. .###. .###. #...# ##### .###. ##### .###. .###. .",
		"#...# .##.. #...# #...# #...# #.... #...# ....# #...# #...# .",
		"#...# ..#.. ....# ....# #...# #.... #.... ....# #...# #...# .",
		"#...# ..#.. ....# ....# #...# ####. #.... ...#. #...# #...# .",
		"#...# ..#.. ...#. ..##. ##### ....# ####. ...#. .###. .#### .",
		"#...# ..#.. ..#.. ....# ....# ....# #...# ..#.. #...# ....# .",
		"#...# ..#.. .#... ....# ....# ....# #...# ..#.. #...# ....# .",
		"#...# ..#.. #.... #...# ....# #...# #...# .#... #...# #...# .",
		".###. ..#.. ##### .###. ....# .###. .###. .#... .###. .###. #",
	}},
	{size: 24, gap: 1, art: []string{
		".####. ..##.. .####. .####. ##..## ###### .####. ###### .####. .####. ..",
		"##..## .###.. ##..## ##..## ##..## ##.... ##..## ....## ##..## ##..## ..",
		"##..## ####.. ....## ....## ##..## ##.... ##.... ....## ##..## ##..## ..",
		"##..## ..##.. ....## ....## ##..## ##.... ##.... ....## ##..## ##..## ..",
		"##..## ..##.. ...##. ....## ##..## #####. #####. ...##. ##..## ##..## ..",
		"##..## ..##.. ..##.. ..###. ###### ....## ##..## ...##. .####. ##..## ..",
		"##..## ..##.. .##... ....## ....## ....## ##..## ...##. ##..## .##### ..",
		"##..## ..##.. ##.... ....## ....## ....## ##..## ..##.. ##..## ....## ..",
		"##..## ..##.. ##.... ....## ....## ....## ##..## ..##.. ##..## ....## ..",
		"##..## ..##.. ##.... ##..## ....## ##..## ##..## ..##.. ##..## ##..## ##",
		".####. ..##.. ###### .####. ....## .####. .####. ..##.. .####. .####. ##",
	}},
	{size: 32, gap: 2, art: []string{
		"..####.. ...##... ..####.. ..####.. ##....## ######## ..####.. ######## ..####.. ..####.. ..",
		".######. ..###... .######. .######. ##....## ######## .######. ######## .######. .######. ..",
		"##....## .####... ##....## ##....## ##....## ##...... ##....## ......## ##....## ##....## ..",
		"##....## ...##... ......## ......## ##....## ##...... ##...... ......## ##....## ##....## ..",
		"##....## ...##... ......## ......## ##....## ######.. ##...... ......## ##....## ##....## ..",
		"##....## ...##... .....##. ......## ##....## #######. ######.. .....##. ##....## ##....## ..",
		"##....## ...##... ....##.. ...####. ######## ......## #######. .....##. .######. .####### ..",
		"##....## ...##... ...##... ...####. ######## ......## ##....## ....##.. .######. ..###### ..",
		"##....## ...##... ..##.... ......## ......## ......## ##....## ....##.. ##....## ......## ..",
		"##....## ...##... .##..... ......## ......## ......## ##....## ....##.. ##....## ......## ..",
		"##....## ...##... ##...... ......## ......## ......## ##....## ...##... ##....## ......## ..",
		"##....## ...##... ##...... ##....## ......## ##....## ##....## ...##... ##....## ##....## ..",
		".######. ...##... ######## .######. ......## .######. .######. ...##... .######. .######. ##",
		"..####.. ...##... ######## ..####.. ......## ..####.. ..####.. ...##... ..####.. ..####.. ##",
	}},
}

// PaintIconNumbers draws the numbers at size x size pixels in ink, on nothing:
// the taskbar shows through. The upload is on top, both end at the right edge.
func PaintIconNumbers(numbers IconNumbers, size int, ink color.NRGBA) *image.NRGBA {
	size = max(16, size)
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	set, zoom := digitsFor(size)
	margin := (size - set.size*zoom) / 2
	below := set.size - len(set.art)
	set.write(img, numbers.Up, 0, zoom, margin, ink)
	set.write(img, numbers.Down, below, zoom, margin, ink)
	return img
}

// digitsFor picks the digits that fill an icon best without stretching them: a
// size nobody drew takes smaller ones, whole times larger where that fits.
func digitsFor(size int) (digitSet, int) {
	best, zoom := digitSets[0], size/digitSets[0].size
	for _, set := range digitSets[1:] {
		if z := size / set.size; z > 0 && set.size*z >= best.size*zoom {
			best, zoom = set, z
		}
	}
	return best, zoom
}

func (s digitSet) write(img *image.NRGBA, text string, top, zoom, margin int, ink color.NRGBA) {
	right := s.size
	for i := len(text) - 1; i >= 0; i-- {
		glyph := strings.IndexByte("0123456789.", text[i])
		if glyph < 0 {
			continue
		}
		width := 0
		for y, row := range s.art {
			pixels := strings.Fields(row)[glyph]
			width = len(pixels)
			for x, on := range pixels {
				if on == '#' {
					fillRectNRGBA(img, margin+(right-width+x)*zoom, margin+(top+y)*zoom, zoom, zoom, ink)
				}
			}
		}
		right -= width + s.gap
	}
}
