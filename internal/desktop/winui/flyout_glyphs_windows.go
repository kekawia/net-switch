//go:build windows

package winui

import (
	"image/color"
	"math"
	"regexp"
	"strconv"
	"sync"
)

// The panel's icons, the same Lucide drawings as the window's (ui/styles.css),
// on a 24x24 grid with a stroke of 2.
var flyoutGlyphPaths = map[string]string{
	"app-window": "M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM14 4v4M18 4v4M2 8h20",
	"power":      "M12 2v10M18.4 6.6a9 9 0 1 1-12.77.04",
	"alert":      "M2 12a10 10 0 0 1 20 0a10 10 0 0 1-20 0M12 8v4M12 16h.01",
	"up":         "M5 12l7-7 7 7M12 19V5",
	"info":       "M2 12a10 10 0 0 1 20 0a10 10 0 0 1-20 0M12 16v-4M12 8h.01",
	"wired":      "M10 8v1m4-1v1m4-1v1m1 8a2 2 0 0 0-1.765 1.059l-.47.882A2 2 0 0 1 15 20H9a2 2 0 0 1-1.765-1.059l-.47-.882A2 2 0 0 0 5 17H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2zM6 8v1",
	"wifi":       "M12 20h.01M2 8.82a15 15 0 0 1 20 0M5 12.859a10 10 0 0 1 14 0M8.5 16.429a5 5 0 0 1 7 0",
	"phone":      "M7 2h10a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM12 18h.01",
	"other":      "M17 16h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1zM3 16h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1v-4a1 1 0 0 1 1-1zM10 2h4a1 1 0 0 1 1 1v4a1 1 0 0 1-1 1h-4a1 1 0 0 1-1-1V3a1 1 0 0 1 1-1zM5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8",
	"vpn":        "M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z",
	"proxy":      "M4 2h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2zM4 14h16a2 2 0 0 1 2 2v4a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-4a2 2 0 0 1 2-2zM6 6h.01M6 18h.01",
}

type pt2 struct{ x, y float64 }

var flyoutGlyphs = sync.OnceValue(func() map[string][][2]pt2 {
	glyphs := make(map[string][][2]pt2, len(flyoutGlyphPaths))
	for name, path := range flyoutGlyphPaths {
		glyphs[name] = pathStrokes(path)
	}
	return glyphs
})

var pathToken = regexp.MustCompile(`[A-Za-z]|-?\d*\.?\d+`)

// pathStrokes turns an SVG path of moves, lines, round arcs and cubic curves
// into short straight strokes.
func pathStrokes(path string) [][2]pt2 {
	tokens := pathToken.FindAllString(path, -1)
	var strokes [][2]pt2
	var at, start pt2
	line := func(to pt2) {
		strokes = append(strokes, [2]pt2{at, to})
		at = to
	}
	number := func() float64 {
		v, _ := strconv.ParseFloat(tokens[0], 64)
		tokens = tokens[1:]
		return v
	}
	command := byte('M')
	for len(tokens) > 0 {
		if c := tokens[0][0]; c >= 'A' {
			command = c
			tokens = tokens[1:]
		}
		// A small letter counts from the current point.
		var base pt2
		if command >= 'a' {
			base = at
		}
		point := func() pt2 {
			return pt2{base.x + number(), base.y + number()}
		}
		switch command {
		case 'M', 'm':
			at = point()
			start = at
		case 'L', 'l':
			line(point())
		case 'H', 'h':
			line(pt2{base.x + number(), at.y})
		case 'V', 'v':
			line(pt2{at.x, base.y + number()})
		case 'C', 'c':
			from, c1, c2, to := at, point(), point(), point()
			const steps = 12
			for i := 1; i <= steps; i++ {
				t := float64(i) / steps
				u := 1 - t
				line(pt2{
					x: u*u*u*from.x + 3*u*u*t*c1.x + 3*u*t*t*c2.x + t*t*t*to.x,
					y: u*u*u*from.y + 3*u*u*t*c1.y + 3*u*t*t*c2.y + t*t*t*to.y,
				})
			}
		case 'A', 'a':
			radius := number()
			number() // the second radius: every arc here is round
			number() // so its rotation doesn't matter either
			large, sweep := number() == 1, number() == 1
			for _, p := range arcPoints(at, point(), radius, large, sweep) {
				line(p)
			}
		case 'Z', 'z':
			line(start)
		}
	}
	return strokes
}

// arcPoints follows a round arc between two points, as SVG's path spec finds
// its centre (https://www.w3.org/TR/SVG2/implnote.html#ArcConversionEndpointToCenter).
func arcPoints(from, to pt2, radius float64, large, sweep bool) []pt2 {
	halfX, halfY := (from.x-to.x)/2, (from.y-to.y)/2
	half := math.Hypot(halfX, halfY)
	radius = math.Max(radius, half)
	offset := math.Sqrt(radius*radius-half*half) / half
	if large == sweep {
		offset = -offset
	}
	center := pt2{(from.x+to.x)/2 + offset*halfY, (from.y+to.y)/2 - offset*halfX}
	a0 := math.Atan2(from.y-center.y, from.x-center.x)
	turn := math.Atan2(to.y-center.y, to.x-center.x) - a0
	if sweep && turn < 0 {
		turn += 2 * math.Pi
	} else if !sweep && turn > 0 {
		turn -= 2 * math.Pi
	}
	steps := int(math.Ceil(math.Abs(turn) / (math.Pi / 12)))
	points := make([]pt2, 0, steps)
	for i := 1; i < steps; i++ {
		a := a0 + turn*float64(i)/float64(steps)
		points = append(points, pt2{center.x + radius*math.Cos(a), center.y + radius*math.Sin(a)})
	}
	return append(points, to)
}

// glyph draws one icon in a size x size box, stroked in c.
func (r *flyoutRenderer) glyph(name string, x, y, size float32, c color.NRGBA) {
	strokes := flyoutGlyphs()[name]
	if len(strokes) == 0 {
		return
	}
	unit := float64(size) * r.scale / 24
	x0, y0 := float64(x)*r.scale, float64(y)*r.scale
	side := float64(size) * r.scale
	minX, maxX := max(0, int(math.Floor(x0))-1), min(r.widthPx-1, int(math.Ceil(x0+side))+1)
	minY, maxY := max(0, int(math.Floor(y0))-1), min(r.heightPx-1, int(math.Ceil(y0+side))+1)
	for py := minY; py <= maxY; py++ {
		gy := (float64(py) + 0.5 - y0) / unit
		for px := minX; px <= maxX; px++ {
			gx := (float64(px) + 0.5 - x0) / unit
			nearest := math.MaxFloat64
			for _, s := range strokes {
				nearest = math.Min(nearest, squaredDistToSeg(gx, gy, s[0], s[1]))
			}
			// The stroke reaches 1 grid unit to each side of its path.
			r.blendPx(px, py, c, 0.5-(math.Sqrt(nearest)-1)*unit)
		}
	}
}

func squaredDistToSeg(x, y float64, a, b pt2) float64 {
	dx, dy := b.x-a.x, b.y-a.y
	t := 0.0
	if length := dx*dx + dy*dy; length > 0 {
		t = min(max(((x-a.x)*dx+(y-a.y)*dy)/length, 0), 1)
	}
	ex, ey := x-(a.x+t*dx), y-(a.y+t*dy)
	return ex*ex + ey*ey
}
