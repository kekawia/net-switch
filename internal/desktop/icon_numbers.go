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

// NumbersFromView returns the icon's numbers: dashes when no line has a speed
// to add up, because a 0 would say that nothing is using the internet.
func NumbersFromView(view TrayView) IconNumbers {
	down, up, lines := totalSpeed(view)
	if lines == 0 {
		return IconNumbers{Up: "-", Down: "-"}
	}
	return IconNumbers{Up: iconSpeed(up), Down: iconSpeed(down)}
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

// iconSpeed is Rate in the room there is beside an arrow, without its unit: a
// dot means MB/s ("3.3", "52.", "118."), none means KB/s ("247"). From 20 MB/s
// there is no room for the decimal: it is cut, not rounded, so the icon says
// how the number in the hover text begins. A 1 is narrow, so "19.9" still fits.
func iconSpeed(bytesPerSecond float64) string {
	number, unit, _ := strings.Cut(Rate(bytesPerSecond), " ")
	whole, decimal, _ := strings.Cut(number, ".")
	switch {
	case strings.HasPrefix(number, "<"):
		return "0"
	case unit == "KB/s" || decimal != "" && (len(whole) == 1 || whole[0] == '1'):
		return number
	case len(whole) > 3:
		return "999."
	}
	return whole + "."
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
	size int // the icon it was drawn for
	gap  int // between two digits
	// The pixels of digitGlyphs, side by side: # is full, + half, which rounds
	// a corner or widens a stroke by half.
	art []string
}

// ^ and v are the arrows: solid ones, a quarter of the icon wide. In the
// smallest icon an arrow with a stem is a cross.
const digitGlyphs = "0123456789.-^v"

var digitSets = []digitSet{
	{size: 16, gap: 1, art: []string{
		"+#+ +# +#+ +#+ #.# ### +#+ ### +#+ +#+ . ... .... ....",
		"#.# ## #.# #.# #.# #.. #.. ..# #.# #.# . ... .++. ....",
		"#.# .# ..# ..# #.# ##+ #.. ..# #.# #.# . ... .##. ####",
		"#.# .# .+# .#+ ### ..# ##+ .+# +#+ +## . ### +##+ +##+",
		"#.# .# +#+ ..# ..# ..# #.# .#+ #.# ..# . ... #### .##.",
		"#.# .# #.. #.# ..# #.# #.# .#. #.# ..# # ... .... .++.",
		"+#+ .# ### +#+ ..# +#+ +#+ .#. +#+ +#+ # ... .... ....",
	}},
	{size: 20, gap: 1, art: []string{
		"+##+ +# +##+ +##+ #..# #### +##+ #### +##+ +##+ . .... ..... .....",
		"#..# ## #..# #..# #..# #... #..# ...# #..# #..# . .... ..... .....",
		"#..# .# ...# ...# #..# #... #... ...# #..# #..# . .... ..#.. #####",
		"#..# .# ...# ...# #..# ###+ #... ..+# #..# #..# . .... .+#+. +###+",
		"#..# .# ..+# .##+ #### ...# ###+ ..#+ +##+ +### . #### .###. .###.",
		"#..# .# .+#+ ...# ...# ...# #..# ..#. #..# ...# . .... +###+ .+#+.",
		"#..# .# +#+. ...# ...# ...# #..# .+#. #..# ...# . .... ##### ..#..",
		"#..# .# #+.. #..# ...# #..# #..# .#+. #..# #..# # .... ..... .....",
		"+##+ .# #### +##+ ...# +##+ +##+ .#.. +##+ +##+ # .... ..... .....",
	}},
	{size: 24, gap: 1, art: []string{
		"+###+ .+# +###+ +###+ #+.+# ##### +###+ ##### +###+ +###+ .. ..... ...... ......",
		"#+.+# +## #+.+# #+.+# #+.+# #+... #+.+# ...+# #+.+# #+.+# .. ..... ...... ......",
		"#+.+# ### ...+# ...+# #+.+# #+... #+... ...+# #+.+# #+.+# .. ..... ..++.. ......",
		"#+.+# .+# ...+# ...+# #+.+# #+... #+... ...## #+.+# #+.+# .. ..... ..##.. ######",
		"#+.+# .+# ..+#+ ...+# #+.+# ####+ ####+ ...#+ #+.+# #+.+# .. ..... .+##+. +####+",
		"#+.+# .+# ..#+. ..##+ ##### ...+# #+.+# ..+#. +###+ #+.+# .. ##### .####. .####.",
		"#+.+# .+# .+#.. ...+# ...+# ...+# #+.+# ..##. #+.+# +#### .. ..... +####+ .+##+.",
		"#+.+# .+# +#+.. ...+# ...+# ...+# #+.+# ..#+. #+.+# ...+# .. ..... ###### ..##..",
		"#+.+# .+# #+... ...+# ...+# ...+# #+.+# .+#.. #+.+# ...+# .. ..... ...... ..++..",
		"#+.+# .+# #+... #+.+# ...+# #+.+# #+.+# .##.. #+.+# #+.+# ## ..... ...... ......",
		"+###+ .+# ##### +###+ ...+# +###+ +###+ .#+.. +###+ +###+ ## ..... ...... ......",
	}},
	{size: 32, gap: 2, art: []string{
		".+##+. .+## .+##+. .+##+. ##..## ###### .+##+. ###### .+##+. .+##+. .. ...... ........ ........",
		"+####+ +### +####+ +####+ ##..## ###### +####+ ###### +####+ +####+ .. ...... ........ ........",
		"##++## #### ##++## ##++## ##..## ##.... ##++## ....## ##++## ##++## .. ...... ........ ........",
		"##..## ..## ....## ....## ##..## ##.... ##..## ....## ##..## ##..## .. ...... ...++... ########",
		"##..## ..## ....## ....## ##..## ##.... ##.... ...+## ##..## ##..## .. ...... ...##... +######+",
		"##..## ..## ....## ...+## ##..## #####+ ##.... ...##+ ##++## ##..## .. ...... ..+##+.. .######.",
		"##..## ..## ...+## ..###+ ###### ##++## #####+ ...##. +####+ ##++## .. ###### ..####.. .+####+.",
		"##..## ..## ..+##+ ..###+ ###### ....## ##++## ..+##. +####+ +##### .. ###### .+####+. ..####..",
		"##..## ..## .+##+. ...+## ....## ....## ##..## ..##+. ##++## .+#### .. ...... .######. ..+##+..",
		"##..## ..## +##+.. ....## ....## ....## ##..## ..##.. ##..## ....## .. ...... +######+ ...##...",
		"##..## ..## ##+... ....## ....## ....## ##..## ..##.. ##..## ....## .. ...... ######## ...++...",
		"##++## ..## ##.... ##++## ....## ##++## ##++## ..##.. ##++## ##++## .. ...... ........ ........",
		"+####+ ..## ###### +####+ ....## +####+ +####+ ..##.. +####+ +####+ ## ...... ........ ........",
		".+##+. ..## ###### .+##+. ....## .+##+. .+##+. ..##.. .+##+. .+##+. ## ...... ........ ........",
	}},
}

// PaintIconNumbers draws the numbers and their arrows at size x size pixels, on
// nothing: the taskbar shows through. The upload is on top. The arrows stand at
// the left edge, the numbers end at the right one.
func PaintIconNumbers(numbers IconNumbers, size int, ink, arrowInk color.NRGBA) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	set, zoom := digitsFor(size)
	margin := (size - set.size*zoom) / 2
	write := func(text string, left, top int, ink color.NRGBA) {
		half := ink
		half.A -= ink.A / 2
		inks := map[rune]color.NRGBA{'#': ink, '+': half}
		for i := range len(text) {
			rows := set.glyph(text[i])
			for y, row := range rows {
				for x, pixel := range row {
					if c, on := inks[pixel]; on {
						fillRectNRGBA(img, margin+(left+x)*zoom, margin+(top+y)*zoom, zoom, zoom, c)
					}
				}
			}
			left += len(rows[0]) + set.gap
		}
	}
	row := func(arrow, number string, top int) {
		// From 200 MB/s the number needs the arrow's place. Top and bottom
		// still say which is which.
		if len(number) < 4 || number[0] == '1' {
			write(arrow, 0, top, arrowInk)
		}
		write(number, set.size-set.width(number), top, ink)
	}
	row("^", numbers.Up, 0)
	row("v", numbers.Down, set.size-len(set.art))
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

// glyph returns a character's rows of pixels.
func (s digitSet) glyph(char byte) []string {
	at := strings.IndexByte(digitGlyphs, char)
	rows := make([]string, len(s.art))
	for y, row := range s.art {
		rows[y] = strings.Fields(row)[at]
	}
	return rows
}

func (s digitSet) width(text string) int {
	width := -s.gap
	for i := range len(text) {
		width += s.gap + len(s.glyph(text[i])[0])
	}
	return width
}
