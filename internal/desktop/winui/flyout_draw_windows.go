//go:build windows

package winui

import (
	"fmt"
	"image/color"
	"strings"

	"github.com/kekawia/net-switch/internal/desktop"
)

// The tray panel's layout, in units of 1/96 inch.
const (
	flyoutWidthDip = 372
	flyoutPad      = 16
	flyoutGap      = 14
	flyoutRight    = flyoutWidthDip - flyoutPad
	flyoutInner    = flyoutRight - flyoutPad

	flyoutButtonH = 32
	flyoutLineH   = 34
	// A line whose data use stands under its name.
	flyoutUsageLineH = 42
	flyoutNameLeft   = flyoutPad + 26 + 10
	// The speeds' columns, which wider numbers stretch, and the gap between them.
	flyoutUpWidth   = 70
	flyoutDownWidth = 62
	flyoutColumnGap = 10
	flyoutArrow     = 13
	// Where a line's health ends while a dash stands in for its speeds.
	flyoutHealthEnd = flyoutRight - 74 - flyoutColumnGap
	// A sentence's line height, and how many lines an error may take.
	flyoutSentenceH  = 20
	flyoutMaxMessage = 4
)

// flyoutLineColors are one line's fill, its readable ink and its tint.
type flyoutLineColors struct {
	fill, ink, tint color.NRGBA
}

// flyoutTheme holds the panel's colors: the same tokens as ui/styles.css.
type flyoutTheme struct {
	surface, raised, track color.NRGBA
	border, frame          color.NRGBA
	ink, ink2, ink3        color.NRGBA
	// On a button or a switch filled with ink or green.
	onInk              color.NRGBA
	chosen             color.NRGBA
	chosenShadow       float64
	good, warn, bad    color.NRGBA
	badInk             color.NRGBA
	switchOff, knobOff color.NRGBA
	letter, onLetter   color.NRGBA
	lines              [desktop.PaletteSize]flyoutLineColors
}

var flyoutDark = flyoutTheme{
	surface: rgb(0x16181c), raised: rgb(0x1f2227), track: rgb(0x0c0d0f),
	border: rgb(0x25282e), frame: rgb(0x2c3036),
	ink: rgb(0xf3f5f7), ink2: rgb(0xa6aeb8), ink3: rgb(0x848c97),
	onInk:  rgb(0x0f1013),
	chosen: fade(rgb(0xffffff), 0.09), chosenShadow: 0.14,
	good: rgb(0x4fd08a), warn: rgb(0xf2b24d), bad: rgb(0xf26b6b), badInk: rgb(0xf59a9a),
	switchOff: rgb(0x3a3f47), knobOff: rgb(0xa6aeb8),
	letter: rgb(0x2b3a52), onLetter: rgb(0xa9c3ee),
	lines: [desktop.PaletteSize]flyoutLineColors{
		{rgb(0xf5b13d), rgb(0xf5b13d), fade(rgb(0xf5b13d), 0.14)},
		{rgb(0x3cc8ea), rgb(0x3cc8ea), fade(rgb(0x3cc8ea), 0.14)},
		{rgb(0xb394ff), rgb(0xb394ff), fade(rgb(0xb394ff), 0.14)},
		{rgb(0xf584c8), rgb(0xf584c8), fade(rgb(0xf584c8), 0.14)},
		{rgb(0xb9dc58), rgb(0xb9dc58), fade(rgb(0xb9dc58), 0.14)},
		{rgb(0x7f99ff), rgb(0x7f99ff), fade(rgb(0x7f99ff), 0.14)},
	},
}

var flyoutLight = flyoutTheme{
	surface: rgb(0xffffff), raised: rgb(0xf0f2f5), track: rgb(0xeceef2),
	border: rgb(0xe3e6eb), frame: rgb(0xd3d8df),
	ink: rgb(0x16181b), ink2: rgb(0x59616c), ink3: rgb(0x646c78),
	onInk:  rgb(0xffffff),
	chosen: rgb(0xffffff), chosenShadow: 0.12,
	good: rgb(0x1fa35a), warn: rgb(0xc27a12), bad: rgb(0xd93c3c), badInk: rgb(0xb8282b),
	switchOff: rgb(0xc2c8d0), knobOff: rgb(0xffffff),
	letter: rgb(0xdce6f7), onLetter: rgb(0x2d5ba8),
	lines: [desktop.PaletteSize]flyoutLineColors{
		{rgb(0xe39b1b), rgb(0x8a5000), fade(rgb(0xf5b13d), 0.18)},
		{rgb(0x1fb3d8), rgb(0x086579), fade(rgb(0x3cc8ea), 0.17)},
		{rgb(0x9670f5), rgb(0x6440d0), fade(rgb(0xb394ff), 0.2)},
		{rgb(0xd9468a), rgb(0xa2245f), fade(rgb(0xf584c8), 0.2)},
		{rgb(0x6e9e1f), rgb(0x46670e), fade(rgb(0xb9dc58), 0.26)},
		{rgb(0x4f6ef0), rgb(0x2f45b8), fade(rgb(0x7f99ff), 0.2)},
	},
}

func flyoutThemeFor(dark bool) *flyoutTheme {
	if dark {
		return &flyoutDark
	}
	return &flyoutLight
}

func (t *flyoutTheme) line(index int) flyoutLineColors {
	return t.lines[max(index, 0)%len(t.lines)]
}

func rgb(hex uint32) color.NRGBA {
	return color.NRGBA{R: uint8(hex >> 16), G: uint8(hex >> 8), B: uint8(hex), A: 255}
}

// fade makes a color see-through: 1 keeps it, 0 hides it.
func fade(c color.NRGBA, opacity float64) color.NRGBA {
	c.A = clampByte(float64(c.A) * opacity)
	return c
}

// mix goes from a (0) to b (1).
func mix(a, b color.NRGBA, part float64) color.NRGBA {
	between := func(from, to uint8) uint8 {
		return clampByte(float64(from) + (float64(to)-float64(from))*part)
	}
	return color.NRGBA{R: between(a.R, b.R), G: between(a.G, b.G), B: between(a.B, b.B), A: between(a.A, b.A)}
}

// panel draws the panel from the top down and returns its height. It runs
// twice: on a 1x1 bitmap to learn the height, then on one of that height.
func (r *flyoutRenderer) panel() float32 {
	r.hits, r.notes, r.ring = nil, nil, nil
	y := r.header(flyoutPad)
	switch {
	case r.look.quitting:
		y = r.sentence("Net Switch is quitting…", y+flyoutGap)
	case !r.view.Available:
		y = r.unavailable(y + flyoutPad)
	default:
		r.speedColumns()
		y = r.messages(y) + flyoutGap
		y = r.lines(y)
		if r.view.CombineShown {
			y = r.combine(r.divider(y))
		}
		y = r.apps(y)
		y = r.footer(r.divider(y))
	}
	if r.ring != nil {
		around := r.ring.bounds
		r.strokeRound(flyoutRectF{around.x - 4, around.y - 4, around.w + 8, around.h + 8}, r.ring.radius+4, 2, r.theme.ink)
	}
	return y + flyoutPad
}

// divider draws the line between two sections and returns where the next starts.
func (r *flyoutRenderer) divider(y float32) float32 {
	r.hLine(flyoutPad, flyoutRight, y+flyoutGap, r.theme.border)
	return y + flyoutGap + 1 + flyoutGap
}

// logoSize is the side of Net Switch's own mark in the panel and the card.
const logoSize = 28

// logo draws the mark, which keeps its colors in both themes.
func (r *painter) logo(x, y float32) {
	r.roundRect(flyoutRectF{x, y, logoSize, logoSize}, 7, r.theme.raised, r.theme.border)
	r.fillRoundRect(flyoutRectF{x + 6, y + 9, 16, 4}, 1, flyoutDark.lines[0].fill)
	r.fillRoundRect(flyoutRectF{x + 6, y + 15, 11, 4}, 1, flyoutDark.lines[1].fill)
}

func (r *flyoutRenderer) header(y float32) float32 {
	r.logo(flyoutPad, y+2)
	r.caption("Net Switch", r.fonts.title, r.theme.ink, flyoutPad+logoSize+10, y+16, 200, gpAlignNear)
	if !r.look.quitting {
		open := flyoutRectF{flyoutRight - flyoutButtonH, y, flyoutButtonH, flyoutButtonH}
		r.button(buttonRaised, open, FlyoutAction{Key: "open"}, "Open Net Switch")
		r.glyph("app-window", open.x+8, open.y+8, 16, r.theme.ink2)
	}
	return y + flyoutButtonH
}

// unavailable is the whole panel while Net Switch can't be reached.
func (r *flyoutRenderer) unavailable(y float32) float32 {
	if !r.view.Alert {
		return r.sentence(r.view.Message, y)
	}
	y = r.message("alert", r.theme.bad, r.view.Message, y) + flyoutPad
	r.textButton(buttonPrimary, flyoutPad, y, "", "Open Net Switch", FlyoutAction{Key: "open-window"})
	return y + flyoutButtonH
}

// messages shows what went wrong with the last click, then the window's notice.
func (r *flyoutRenderer) messages(y float32) float32 {
	if r.look.errMsg != "" {
		y = r.message("alert", r.theme.bad, r.look.errMsg, y+flyoutGap)
	}
	if r.view.Notice != "" {
		icon, tone := "alert", r.theme.warn
		switch r.view.NoticeTone {
		case "down":
			tone = r.theme.bad
		case "info":
			icon, tone = "info", r.theme.ink3
		}
		y = r.message(icon, tone, r.view.Notice, y+flyoutGap)
	}
	return y
}

// message is an icon with its text, which wraps and keeps its whole words in
// a tooltip when they don't fit.
func (r *flyoutRenderer) message(icon string, tone color.NRGBA, text string, y float32) float32 {
	const left = flyoutPad + 16 + 10
	const first = 19
	r.glyph(icon, flyoutPad, y+first/2.0-8, 16, tone)
	lines, whole := r.wrap(text, r.fonts.text, flyoutRight-left, flyoutMaxMessage)
	for i, line := range lines {
		r.caption(line, r.fonts.text, r.theme.ink, left, y+first/2.0+float32(i*flyoutSentenceH), flyoutRight-left, gpAlignNear)
	}
	bottom := y + first + float32((len(lines)-1)*flyoutSentenceH)
	if !whole {
		r.note(flyoutRectF{flyoutPad, y, flyoutInner, bottom - y}, text)
	}
	return bottom
}

func (r *flyoutRenderer) sentence(text string, y float32) float32 {
	lines, _ := r.wrap(text, r.fonts.text, flyoutInner, flyoutMaxMessage)
	for i, line := range lines {
		r.caption(line, r.fonts.text, r.theme.ink2, flyoutPad, y+float32(i*flyoutSentenceH)+flyoutSentenceH/2, flyoutInner, gpAlignNear)
	}
	return y + float32(len(lines)*flyoutSentenceH)
}

// wrap breaks text into lines that fit width. The last line it may use takes
// all the rest, and its end is cut with "…"; whole says whether all of it fits.
func (r *flyoutRenderer) wrap(text string, font flyoutFont, width float32, most int) (lines []string, whole bool) {
	line := ""
	words := strings.Fields(text)
	for i, word := range words {
		next := strings.TrimSpace(line + " " + word)
		if line == "" || r.measure(next, font) <= width {
			line = next
			continue
		}
		if len(lines) == most-1 {
			return append(lines, line+" "+strings.Join(words[i:], " ")), false
		}
		lines = append(lines, line)
		line = word
	}
	return append(lines, line), true
}

func (r *flyoutRenderer) lines(y float32) float32 {
	if len(r.view.Lines) == 0 {
		return r.sentence("No line is set up yet.", y)
	}
	const gap = 4
	for i, line := range r.view.Lines {
		if i > 0 {
			y += gap
		}
		y = r.lineRow(line, y)
	}
	if r.view.MoreLines > 0 {
		y = r.moreLines(y + gap)
	}
	return y
}

// speedColumns finds where the downloads and the pings end, so they line up
// over the lines and the apps: a number wider than its column pushes what is
// left of it further left, on every row.
func (r *flyoutRenderer) speedColumns() {
	up, down := float32(flyoutUpWidth), float32(flyoutDownWidth)
	for _, line := range r.view.Lines {
		if line.Upload != "" {
			up = max(up, flyoutArrow+3+r.measure(line.Upload, r.fonts.text))
			down = max(down, r.measure(line.Speed, r.fonts.name))
		}
	}
	for _, app := range r.view.Apps {
		if app.Upload != "" && !app.Blocked {
			up = max(up, flyoutArrow+3+r.measure(app.Upload, r.fonts.text))
			down = max(down, r.measure(app.Speed, r.fonts.text))
		}
	}
	r.downEnd = flyoutRight - up - flyoutColumnGap
	r.healthEnd = r.downEnd - down - flyoutColumnGap
}

// speedsEnd is where a row's download ends. What stands in for the speeds,
// such as "—", takes the right edge.
func (r *flyoutRenderer) speedsEnd(up string) float32 {
	if up == "" {
		return flyoutRight
	}
	return r.downEnd
}

// speeds draws a row's download and, after an arrow, its upload.
func (r *flyoutRenderer) speeds(down, up string, font flyoutFont, ink color.NRGBA, middle float32) {
	if up != "" {
		r.caption(up, r.fonts.text, r.theme.ink2, flyoutRight-100, middle, 100, gpAlignFar)
		arrow := flyoutRight - r.measure(up, r.fonts.text) - 3 - flyoutArrow
		r.glyph("up", arrow, middle-flyoutArrow/2.0, flyoutArrow, r.theme.ink3)
	}
	r.caption(down, font, ink, r.speedsEnd(up)-100, middle, 100, gpAlignFar)
}

func (r *flyoutRenderer) lineRow(line desktop.FlyoutLine, y float32) float32 {
	speed, healthEnd := r.theme.ink, r.healthEnd
	if line.Upload == "" {
		speed, healthEnd = r.theme.ink3, flyoutHealthEnd
	}
	healthLeft := healthEnd - r.measure(line.Health, r.fonts.small)
	dotLeft := healthLeft - 6 - 7
	room := dotLeft - 12 - flyoutNameLeft

	// The usage goes under the name, only when it fits whole; the tooltip
	// always has it.
	height, nameMiddle := float32(flyoutLineH), y+flyoutLineH/2
	if line.Usage != "" && r.measure(line.Usage, r.fonts.small) <= room {
		height, nameMiddle = flyoutUsageLineH, y+13
		r.caption(line.Usage, r.fonts.small, r.theme.ink3, flyoutNameLeft, nameMiddle+19, room, gpAlignNear)
	}
	r.caption(line.Name, r.fonts.name, r.theme.ink, flyoutNameLeft, nameMiddle, room, gpAlignNear)

	colors := r.theme.line(line.Color)
	middle := y + height/2
	r.fillRoundRect(flyoutRectF{flyoutPad, middle - 13, 26, 26}, 8, colors.tint)
	r.glyph(line.Icon, flyoutPad+6, middle-7, 14, colors.fill)
	r.speeds(line.Speed, line.Upload, r.fonts.name, speed, middle)

	health := r.theme.ink
	if line.Healthy {
		health = r.theme.ink3
	}
	r.caption(line.Health, r.fonts.small, health, healthLeft-20, middle, healthEnd-healthLeft+20, gpAlignFar)
	r.fillEllipse(dotLeft, middle-3.5, 7, r.toneColor(line.Tone))

	bottom := y + height
	if line.Note != "" {
		const height = 17
		r.caption(line.Note, r.fonts.small, r.theme.ink2, flyoutNameLeft, bottom+height/2.0, flyoutRight-flyoutNameLeft, gpAlignNear)
		bottom += height
	}
	r.note(flyoutRectF{flyoutPad, y, flyoutInner, bottom - y}, line.Tip)
	return bottom
}

func (r *painter) toneColor(tone string) color.NRGBA {
	switch tone {
	case "ok":
		return r.theme.good
	case "warn":
		return r.theme.warn
	case "down":
		return r.theme.bad
	}
	return r.theme.ink3
}

func (r *flyoutRenderer) moreLines(y float32) float32 {
	const height = 24
	text := "+1 more line"
	if r.view.MoreLines > 1 {
		text = fmt.Sprintf("+%d more lines", r.view.MoreLines)
	}
	width := r.measure(text, r.fonts.small)
	r.button(buttonQuiet, flyoutRectF{flyoutNameLeft - 8, y, width + 16, height}, FlyoutAction{Key: "more"}, "")
	r.caption(text, r.fonts.small, r.theme.ink2, flyoutNameLeft, y+height/2, width+8, gpAlignNear)
	return y + height
}

func (r *flyoutRenderer) combine(y float32) float32 {
	const height = 22
	const width = 40
	middle := y + height/2
	r.sharedMark(flyoutPad, middle, 14, r.view.SharingColors)
	r.caption("Combine lines", r.fonts.name, r.theme.ink, flyoutPad+14+10, middle, 200, gpAlignNear)

	on := r.view.CombineOn
	fill, knob, knobLeft := r.theme.switchOff, r.theme.knobOff, float32(3)
	if on {
		fill, knob, knobLeft = r.theme.good, r.theme.onInk, width-3-16
	}
	row := flyoutRectF{flyoutPad, y, flyoutInner, height}
	track := flyoutRectF{flyoutRight - width, y, width, height}
	action := FlyoutAction{Key: "combine", Endpoint: "/api/combine", Body: map[string]any{"on": !on}}
	if r.view.CanCombine {
		r.hit(row, action, "")
		r.focusRing(track, height/2, action.Key)
	} else {
		fill, knob = mix(r.theme.surface, fill, 0.55), mix(r.theme.surface, knob, 0.55)
		r.note(row, r.view.CombineTip)
	}
	r.fillRoundRect(track, height/2, fill)
	r.fillEllipse(track.x+knobLeft, y+3, 16, knob)
	return y + height
}

// sharedMark is the small pill in the colors of several lines: those that
// share, or all of them together.
func (r *painter) sharedMark(x, middle, width float32, lines []int) {
	colors := make([]color.NRGBA, 0, len(lines))
	for _, index := range lines {
		colors = append(colors, r.theme.line(index).fill)
	}
	if len(colors) == 0 {
		colors = append(colors, r.theme.ink3)
	}
	r.gradientPill(flyoutRectF{x, middle - 3, width, 6}, colors)
}

func (r *flyoutRenderer) apps(y float32) float32 {
	shown := r.view.Apps
	if !r.view.ShowApps {
		shown = nil
	}
	if r.view.Body == "" && len(shown) == 0 {
		return y
	}
	y = r.divider(y)
	if r.view.Body != "" {
		y = r.sentence(r.view.Body, y)
		if len(shown) == 0 {
			return y
		}
		y += flyoutGap
	}
	const head = 17
	r.caption("Busiest apps", r.fonts.strong, r.theme.ink2, flyoutPad, y+head/2.0, flyoutInner, gpAlignNear)
	y += head
	for _, app := range shown {
		y = r.appRow(app, y+flyoutGap)
	}
	return y
}

func (r *flyoutRenderer) appRow(app desktop.FlyoutApp, y float32) float32 {
	const side = 20
	const nameLeft = flyoutPad + side + 10
	speed, upload, limit, speedInk, opacity := app.Speed, app.Upload, app.Limit, r.theme.ink2, 1.0
	if app.Blocked {
		speed, upload, limit, speedInk, opacity = "Blocked", "", "", r.theme.badInk, 0.55
	}
	room := r.speedsEnd(upload) - r.measure(speed, r.fonts.text) - 12 - nameLeft
	// A limit stands under the name, with the icon and the speeds beside both.
	// One too long for that has its own line, right to the edge.
	height, nameMiddle := float32(side), y+side/2
	if limit != "" {
		height, nameMiddle = 36, y+9.5
	}
	middle := y + height/2
	speedsMiddle, limitRoom := middle, room
	if r.measure(limit, r.fonts.small) > room {
		speedsMiddle, limitRoom = nameMiddle, flyoutRight-nameLeft
	}
	icon := flyoutRectF{flyoutPad, middle - side/2, side, side}
	if app.Icon != nil {
		r.picture(app.Icon, icon, 6, opacity)
	} else {
		r.fillRoundRect(icon, 6, fade(r.theme.letter, opacity))
		r.caption(app.Initial, r.fonts.strong, fade(r.theme.onLetter, opacity), icon.x, middle, side, gpAlignCenter)
	}
	r.speeds(speed, upload, r.fonts.text, speedInk, speedsMiddle)
	r.caption(app.Name, r.fonts.name, r.theme.ink, nameLeft, nameMiddle, room, gpAlignNear)
	r.caption(limit, r.fonts.small, r.theme.ink3, nameLeft, nameMiddle+18, limitRoom, gpAlignNear)
	if r.measure(app.Name, r.fonts.name) > room {
		r.note(flyoutRectF{nameLeft, y, room, height}, app.Name)
	}
	y += height
	if len(r.view.Options) < 2 {
		return y
	}

	track := flyoutRectF{flyoutPad, y + 8, flyoutInner, 32}
	r.fillRoundRect(track, 9, r.theme.track)
	if r.view.CompactChoice {
		r.choices(app, track)
	} else {
		r.chosenLine(app, track)
	}
	if !app.CanMove {
		r.note(track, app.Name+" can’t be moved")
	}
	return track.y + track.h
}

// choices puts the app's choices side by side, the one it is on raised.
func (r *flyoutRenderer) choices(app desktop.FlyoutApp, track flyoutRectF) {
	const gap = 2
	count := float32(len(r.view.Options))
	width := (track.w - 6 - gap*(count-1)) / count
	for i, opt := range r.view.Options {
		segment := flyoutRectF{track.x + 3 + float32(i)*(width+gap), track.y + 3, width, track.h - 6}
		key := flyoutOptionKey(app, opt)
		chosen := onOption(app, opt)
		font, ink := r.fonts.small, r.theme.ink3
		if chosen {
			font = r.fonts.strong
			ink = r.chosenPill(opt, segment)
		} else if r.look.hover == key {
			ink = r.theme.ink2
		}
		cut := r.optionLabel(opt, segment, font, ink, chosen)
		if !app.CanMove {
			continue
		}
		// The chosen one stays a stop for Tab; picking it again does nothing.
		action := FlyoutAction{Key: key}
		if !chosen {
			action = flyoutOptionAction(app, opt)
		}
		tip := ""
		if cut {
			tip = opt.Name
		}
		r.hit(segment, action, tip)
		r.focusRing(segment, 7, key)
	}
}

// chosenLine stands in for the choices when there are too many to fit: the
// one the app is on, and a button to change it in the window.
func (r *flyoutRenderer) chosenLine(app desktop.FlyoutApp, track flyoutRectF) {
	height := track.h - 6
	room := track.w - 6
	if app.CanMove {
		width := r.measure("Change", r.fonts.small) + 24
		change := flyoutRectF{track.x + track.w - 3 - width, track.y + 3, width, height}
		r.button(buttonQuiet, change, FlyoutAction{Key: "change:" + flyoutAppTarget(app)}, "")
		r.caption("Change", r.fonts.small, r.theme.ink2, change.x, change.y+height/2, width, gpAlignCenter)
		room -= width + 8
	}
	for _, opt := range r.view.Options {
		if onOption(app, opt) {
			width := min(flyoutMarkWidth(opt)+r.measure(opt.Name, r.fonts.strong)+24, room)
			pill := flyoutRectF{track.x + 3, track.y + 3, width, height}
			if r.optionLabel(opt, pill, r.fonts.strong, r.chosenPill(opt, pill), true) {
				r.note(pill, opt.Name)
			}
			break
		}
	}
}

// chosenPill raises the chosen option and returns the ink of its label.
func (r *flyoutRenderer) chosenPill(opt desktop.FlyoutOption, bounds flyoutRectF) color.NRGBA {
	if opt.Shared {
		r.shadow(bounds, 7, r.theme.chosenShadow)
		r.fillRoundRect(bounds, 7, r.theme.chosen)
		return r.theme.ink
	}
	colors := r.theme.line(opt.Color)
	r.fillRoundRect(bounds, 7, colors.tint)
	return colors.ink
}

// optionLabel centers an option's name, after its mark when it is the chosen
// one, and says whether the name had to be cut.
func (r *flyoutRenderer) optionLabel(opt desktop.FlyoutOption, bounds flyoutRectF, font flyoutFont, ink color.NRGBA, marked bool) bool {
	mark := float32(0)
	if marked {
		mark = flyoutMarkWidth(opt)
	}
	width := r.measure(opt.Name, font)
	room := bounds.w - 4 - mark
	shown := min(width, room)
	x := bounds.x + (bounds.w-mark-shown)/2
	middle := bounds.y + bounds.h/2
	if marked && opt.Shared {
		r.sharedMark(x, middle, 12, r.view.SharingColors)
	} else if marked {
		r.fillEllipse(x, middle-3, 6, r.theme.line(opt.Color).fill)
	}
	if width <= room {
		shown += 8 // Windows measures a hair under what it needs to draw.
	}
	r.caption(opt.Name, font, ink, x+mark, middle, shown, gpAlignNear)
	return width > room
}

// flyoutMarkWidth is the room of a chosen option's mark and the gap after it.
func flyoutMarkWidth(opt desktop.FlyoutOption) float32 {
	if opt.Shared {
		return 12 + 6
	}
	return 6 + 6
}

func flyoutAppTarget(app desktop.FlyoutApp) string {
	if app.Identity != "" {
		return app.Identity
	}
	return app.Path
}

func flyoutOptionKey(app desktop.FlyoutApp, opt desktop.FlyoutOption) string {
	return "app:" + flyoutAppTarget(app) + ":" + opt.Value
}

func flyoutOptionAction(app desktop.FlyoutApp, opt desktop.FlyoutOption) FlyoutAction {
	var line any
	if opt.Send != nil {
		line = *opt.Send
	}
	return FlyoutAction{
		Key:      flyoutOptionKey(app, opt),
		Endpoint: "/api/app-line",
		Body:     map[string]any{"path": flyoutAppTarget(app), "line": line},
	}
}

// onOption says whether the app is on this line, or Shared. A cut-off app is
// on none.
func onOption(app desktop.FlyoutApp, opt desktop.FlyoutOption) bool {
	if app.Blocked {
		return false
	}
	if app.Choice == nil {
		return !opt.HasVal
	}
	return opt.HasVal && *app.Choice == opt.Value
}

func (r *flyoutRenderer) footer(y float32) float32 {
	kind, label := buttonPrimary, "Turn on"
	if r.view.RoutingWanted {
		kind, label = buttonRaised, "Turn off"
	}
	r.textButton(kind, flyoutPad, y, "power", label, FlyoutAction{
		Key:      "routing",
		Endpoint: "/api/routing",
		Body:     map[string]any{"on": !r.view.RoutingWanted},
	})
	r.textButton(buttonQuiet, flyoutRight-r.textButtonWidth("", "Quit"), y, "", "Quit", FlyoutAction{Key: "quit"})
	return y + flyoutButtonH
}

type flyoutButtonKind int

const (
	buttonRaised flyoutButtonKind = iota
	buttonQuiet
	buttonPrimary
)

func (r *flyoutRenderer) button(kind flyoutButtonKind, bounds flyoutRectF, action FlyoutAction, tip string) {
	const radius = 8
	fill, border := r.theme.raised, r.theme.border
	over, down := r.look.hover == action.Key, r.look.pressed == action.Key
	switch kind {
	case buttonRaised:
		if over || down {
			fill, border = mix(fill, r.theme.ink, 0.04), r.theme.frame
		}
	case buttonQuiet:
		border = color.NRGBA{}
		if !over && !down {
			fill = color.NRGBA{}
		}
	case buttonPrimary:
		fill, border = r.theme.ink, color.NRGBA{}
		if over || down {
			fill = mix(fill, r.theme.onInk, 0.12)
		}
	}
	if down {
		fill = mix(fill, r.theme.ink2, 0.12)
	}
	r.roundRect(bounds, radius, fill, border)
	r.hit(bounds, action, tip)
	r.focusRing(bounds, radius, action.Key)
}

func (r *flyoutRenderer) textButton(kind flyoutButtonKind, x, y float32, icon, label string, action FlyoutAction) {
	bounds := flyoutRectF{x, y, r.textButtonWidth(icon, label), flyoutButtonH}
	r.button(kind, bounds, action, "")
	ink := r.theme.ink
	if kind == buttonPrimary {
		ink = r.theme.onInk
	}
	middle := y + flyoutButtonH/2
	x += 12
	if icon != "" {
		r.glyph(icon, x, middle-7.5, 15, ink)
		x += 15 + 8
	}
	r.caption(label, r.fonts.strong, ink, x, middle, bounds.x+bounds.w-x, gpAlignNear)
}

func (r *flyoutRenderer) textButtonWidth(icon, label string) float32 {
	width := r.measure(label, r.fonts.strong) + 24
	if icon != "" {
		width += 15 + 8
	}
	return width
}

// hit makes a part of the panel clickable and a stop for Tab.
func (r *flyoutRenderer) hit(bounds flyoutRectF, action FlyoutAction, tip string) {
	r.hits = append(r.hits, flyoutHit{bounds: bounds, action: action, tip: tip})
}

// note gives a part of the panel that can't be clicked a tooltip.
func (r *flyoutRenderer) note(bounds flyoutRectF, tip string) {
	r.notes = append(r.notes, flyoutNote{bounds: bounds, tip: tip})
}

// focusRing marks what the keyboard is on. panel draws it last, over the rest.
func (r *flyoutRenderer) focusRing(bounds flyoutRectF, radius float32, key string) {
	if r.look.keyboard == key {
		r.ring = &flyoutRing{bounds, radius}
	}
}
