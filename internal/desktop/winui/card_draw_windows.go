//go:build windows

package winui

import (
	"image/color"
	"strings"

	"github.com/kekawia/net-switch/internal/desktop"
)

// The layout of the card over the tray icon, in units of 1/96 inch.
const (
	cardWidthDip = 340
	cardPad      = 14
	cardRight    = cardWidthDip - cardPad
	cardTile     = 28 // the side of a line's picture
	cardNameLeft = cardPad + cardTile + 10
	// Two columns of numbers, which end at cardDownEnd and at cardRight.
	cardColumn  = 76
	cardDownEnd = cardRight - cardColumn - 18
	cardRowGap  = 6
)

// cardRenderer draws the card over the tray icon once.
type cardRenderer struct {
	painter
	card desktop.Card
}

// draw draws the card from the top down and returns its height. Like the
// panel, it runs twice, first to learn the height.
func (r *cardRenderer) draw() float32 {
	if len(r.card.Rows) == 0 {
		return r.words()
	}
	r.logo(cardPad, cardPad)
	const middle = cardPad + logoSize/2
	r.caption(r.card.Title, r.fonts.title, r.theme.ink, cardNameLeft, middle+1, 100, gpAlignNear)
	// "Routing is on" is how it should be. Any other status stands out.
	ink := r.theme.ink
	if r.card.Routing {
		ink = r.theme.ink2
	}
	r.lit(r.card.Tone, r.card.Status, ink, cardRight-r.measure(r.card.Status, r.fonts.small)-litGap, middle, 200)

	const line = cardPad + logoSize + 12
	r.hLine(cardPad, cardRight, line, r.theme.border)
	const top, headingH = line + 1 + 12, 16
	r.heading(false, "Download", cardDownEnd, top+headingH/2)
	r.heading(true, "Upload", cardRight, top+headingH/2)
	y := float32(top + headingH)
	for _, row := range r.card.Rows {
		y = r.row(row, y+cardRowGap)
	}
	return y + cardPad
}

// words is the card without lines to show.
func (r *cardRenderer) words() float32 {
	const width = cardRight - cardNameLeft
	if r.card.Text == "" {
		r.logo(cardPad, cardPad)
		r.caption(r.card.Title, r.fonts.title, r.theme.ink, cardNameLeft, cardPad+logoSize/2+1, width, gpAlignNear)
		return cardPad + logoSize + cardPad
	}
	const height = 38
	r.logo(cardPad, cardPad+(height-logoSize)/2)
	r.caption(r.card.Title, r.fonts.title, r.theme.ink, cardNameLeft, cardPad+10, width, gpAlignNear)
	r.caption(r.card.Text, r.fonts.small, r.theme.ink2, cardNameLeft, cardPad+height-8, width, gpAlignNear)
	return cardPad + height + cardPad
}

// litGap is the room a light takes in front of its text.
const litGap = 7 + 6

// lit writes a text after a light in its tone.
func (r *cardRenderer) lit(tone, text string, ink color.NRGBA, x, middle, width float32) {
	r.fillEllipse(x, middle-3.5, 7, r.toneColor(tone))
	r.caption(text, r.fonts.small, ink, x+litGap, middle+1, width, gpAlignNear)
}

func (r *cardRenderer) heading(up bool, word string, end, middle float32) {
	const width, height = 8, 7
	r.caption(word, r.fonts.small, r.theme.ink2, end-cardColumn, middle+1, cardColumn, gpAlignFar)
	r.fillTriangle(flyoutRectF{end - r.measure(word, r.fonts.small) - 5 - width, middle - 4, width, height}, up, r.theme.ink)
}

// row draws one line, or all lines together, and returns where it ends.
func (r *cardRenderer) row(row desktop.CardRow, y float32) float32 {
	height := float32(cardTile)
	if row.Note != "" {
		height = 38
	}
	middle := y + height/2
	tile := flyoutRectF{cardPad, middle - cardTile/2, cardTile, cardTile}
	total := row.Icon == ""
	if total {
		r.fillRoundRect(tile, 8, r.theme.raised)
		r.sharedMark(tile.x+7, middle, 14, row.Colors)
	} else {
		colors := r.theme.line(row.Colors[0])
		r.fillRoundRect(tile, 8, colors.tint)
		r.glyph(row.Icon, tile.x+6.5, tile.y+6.5, 15, colors.fill)
	}
	const room = cardDownEnd - cardColumn - cardNameLeft
	name := middle + 1
	switch {
	case total:
		// A bit lower, to stand on one line with the large numbers beside it.
		name = middle + 2
	case row.Tone != "":
		name = y + 10
		r.lit(row.Tone, row.Note, r.theme.ink, cardNameLeft, y+height-9, room-litGap)
	case row.Note != "":
		name = y + 10
		r.caption(row.Note, r.fonts.small, r.theme.ink3, cardNameLeft, y+height-8, room, gpAlignNear)
	}
	r.caption(row.Name, r.fonts.name, r.theme.ink, cardNameLeft, name, room, gpAlignNear)
	r.speed(row.Down, total, cardDownEnd, middle)
	r.speed(row.Up, total, cardRight, middle)
	return y + height
}

// speed writes a speed that ends at end, larger for all lines together. A unit
// is as bright as its number: in gray, 120 KB/s looks like more than the
// 2.9 MB/s under it.
func (r *cardRenderer) speed(text string, total bool, end, middle float32) {
	switch {
	case text == "":
		r.caption("—", r.fonts.text, r.theme.ink3, end-cardColumn, middle+1, cardColumn, gpAlignFar)
	case !total:
		r.caption(text, r.fonts.text, r.theme.ink, end-cardColumn, middle+1, cardColumn, gpAlignFar)
	default:
		number, unit, _ := strings.Cut(text, " ")
		r.caption(unit, r.fonts.small, r.theme.ink, end-cardColumn, middle+2, cardColumn, gpAlignFar)
		end -= r.measure(unit, r.fonts.small) + 4
		r.caption(number, r.fonts.big, r.theme.ink, end-cardColumn, middle-0.5, cardColumn, gpAlignFar)
	}
}
