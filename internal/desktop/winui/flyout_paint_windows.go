//go:build windows

package winui

import (
	"fmt"
	"image"
	"image/color"
	"math"
	"runtime"
	"sort"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/kekawia/net-switch/internal/desktop"
)

const (
	gpPixelFormat32bppARGB = 0x0026200A
	gpTextRenderClearType  = 5
	gpAlignNear            = 0
	gpAlignCenter          = 1
	gpAlignFar             = 2
	gpTrimNone             = 0
	gpFormatFlagNoWrap     = 0x00001000
)

var (
	procGdipCreateBitmapFromScan0              = gdiplus.NewProc("GdipCreateBitmapFromScan0")
	procGdipDisposeImage                       = gdiplus.NewProc("GdipDisposeImage")
	procGdipGetImageGraphicsContext            = gdiplus.NewProc("GdipGetImageGraphicsContext")
	procGdipDeleteGraphics                     = gdiplus.NewProc("GdipDeleteGraphics")
	procGdipSetTextRenderingHint               = gdiplus.NewProc("GdipSetTextRenderingHint")
	procGdipCreateFontFromLogfontW             = gdiplus.NewProc("GdipCreateFontFromLogfontW")
	procGdipDeleteFont                         = gdiplus.NewProc("GdipDeleteFont")
	procGdipGetFamily                          = gdiplus.NewProc("GdipGetFamily")
	procGdipGetFamilyName                      = gdiplus.NewProc("GdipGetFamilyName")
	procGdipDeleteFontFamily                   = gdiplus.NewProc("GdipDeleteFontFamily")
	procGdipCreateSolidFill                    = gdiplus.NewProc("GdipCreateSolidFill")
	procGdipDeleteBrush                        = gdiplus.NewProc("GdipDeleteBrush")
	procGdipCreateStringFormat                 = gdiplus.NewProc("GdipCreateStringFormat")
	procGdipDeleteStringFormat                 = gdiplus.NewProc("GdipDeleteStringFormat")
	procGdipSetStringFormatAlign               = gdiplus.NewProc("GdipSetStringFormatAlign")
	procGdipSetStringFormatLineAlign           = gdiplus.NewProc("GdipSetStringFormatLineAlign")
	procGdipSetStringFormatTrimming            = gdiplus.NewProc("GdipSetStringFormatTrimming")
	procGdipSetStringFormatFlags               = gdiplus.NewProc("GdipSetStringFormatFlags")
	procGdipSetStringFormatMeasurableCharRange = gdiplus.NewProc("GdipSetStringFormatMeasurableCharacterRanges")
	procGdipCreateRegion                       = gdiplus.NewProc("GdipCreateRegion")
	procGdipDeleteRegion                       = gdiplus.NewProc("GdipDeleteRegion")
	procGdipMeasureCharacterRanges             = gdiplus.NewProc("GdipMeasureCharacterRanges")
	procGdipGetRegionBounds                    = gdiplus.NewProc("GdipGetRegionBounds")
	procGdipDrawString                         = gdiplus.NewProc("GdipDrawString")
)

type logfontW struct {
	lfHeight         int32
	lfWidth          int32
	lfEscapement     int32
	lfOrientation    int32
	lfWeight         int32
	lfItalic         byte
	lfUnderline      byte
	lfStrikeOut      byte
	lfCharSet        byte
	lfOutPrecision   byte
	lfClipPrecision  byte
	lfQuality        byte
	lfPitchAndFamily byte
	lfFaceName       [32]uint16
}

type rectF struct {
	X      float32
	Y      float32
	Width  float32
	Height float32
}

type characterRange struct {
	First  int32
	Length int32
}

// flyoutFont is a GDI+ font and its size before scaling.
type flyoutFont struct {
	handle uintptr
	px     float64
}

// flyoutFonts are the panel's five: its title, names and speeds, sentences,
// headings and button labels, and the small readings. The card's total is big.
type flyoutFonts struct {
	title, name, text, strong, small, big flyoutFont
}

func loadFlyoutFonts(hdc uintptr, scale float64) flyoutFonts {
	const (
		regular      = "Segoe UI Variable Text"
		semibold     = "Segoe UI Variable Text Semibold"
		titleFace    = "Segoe UI Variable Display Semib" // all that fits of "Semibold" in a font name
		plainRegular = "Segoe UI"
		plainBold    = "Segoe UI Semibold"
	)
	return flyoutFonts{
		title:  makeGdipFont(hdc, titleFace, plainBold, 14, 600, scale),
		name:   makeGdipFont(hdc, semibold, plainBold, 14, 600, scale),
		text:   makeGdipFont(hdc, regular, plainRegular, 14, 400, scale),
		strong: makeGdipFont(hdc, semibold, plainBold, 13, 600, scale),
		small:  makeGdipFont(hdc, regular, plainRegular, 13, 400, scale),
		big:    makeGdipFont(hdc, titleFace, plainBold, 20, 600, scale),
	}
}

// scaledFonts keeps the fonts of one window, made once per scale. Every show
// measured and then drew the panel with a fresh set of each.
type scaledFonts struct {
	fonts flyoutFonts
	scale float64
}

func (s *scaledFonts) at(scale float64) flyoutFonts {
	if s.fonts.title.handle == 0 || s.scale != scale {
		s.dispose()
		hdc, _, _ := procGetDC.Call(0)
		s.fonts, s.scale = loadFlyoutFonts(hdc, scale), scale
		_, _, _ = procReleaseDC.Call(0, hdc)
	}
	return s.fonts
}

func (s *scaledFonts) dispose() { s.fonts.dispose() }

func (f *flyoutFonts) dispose() {
	for _, font := range []flyoutFont{f.title, f.name, f.text, f.strong, f.small, f.big} {
		if font.handle != 0 {
			_, _, _ = procGdipDeleteFont.Call(font.handle)
		}
	}
	*f = flyoutFonts{}
}

func makeGdipFont(hdc uintptr, preferred, fallback string, px float64, weight int32, scale float64) flyoutFont {
	create := func(face string) uintptr {
		lf := logfontW{
			lfHeight:  -int32(math.Round(px * scale)),
			lfWeight:  weight,
			lfQuality: 5, // CLEARTYPE_QUALITY
		}
		copy(lf.lfFaceName[:len(lf.lfFaceName)-1], utf16.Encode([]rune(face)))
		var font uintptr
		status, _, _ := procGdipCreateFontFromLogfontW.Call(hdc, uintptr(unsafe.Pointer(&lf)), uintptr(unsafe.Pointer(&font)))
		if status != 0 {
			return 0
		}
		return font
	}
	font := create(preferred)
	if font != 0 && !fontMatchesFamily(font, preferred) {
		_, _, _ = procGdipDeleteFont.Call(font)
		font = 0
	}
	if font == 0 {
		font = create(fallback)
	}
	return flyoutFont{font, px}
}

func fontMatchesFamily(font uintptr, want string) bool {
	var fam uintptr
	if status, _, _ := procGdipGetFamily.Call(font, uintptr(unsafe.Pointer(&fam))); status != 0 || fam == 0 {
		return false
	}
	defer func() { _, _, _ = procGdipDeleteFontFamily.Call(fam) }()
	var buf [32]uint16
	if status, _, _ := procGdipGetFamilyName.Call(fam, uintptr(unsafe.Pointer(&buf[0])), 0); status != 0 {
		return false
	}
	got := windows.UTF16ToString(buf[:])
	// Windows reports "Segoe UI Variable Text" as the family name even for its
	// "Segoe UI Variable Text Semibold" substyle.
	return strings.EqualFold(got, want) || (strings.HasPrefix(strings.ToLower(want), strings.ToLower(got)) && len(got) >= 6)
}

// flyoutLook is what the pointer, the keyboard and the last click add to a view.
type flyoutLook struct {
	hover, keyboard, pressed string
	errMsg                   string
	quitting                 bool
}

type flyoutRing struct {
	bounds flyoutRectF
	radius float32
}

// painter draws on a bitmap: shapes in plain Go, text with GDI+. The panel and
// the card over the tray icon are drawn with it.
type painter struct {
	theme  *flyoutTheme
	scale  float64
	fonts  flyoutFonts
	gpG    uintptr
	strFmt map[int32]uintptr

	bgra     []byte
	widthPx  int
	heightPx int
}

func newPainter(dark bool, scale float64, fonts flyoutFonts) painter {
	return painter{theme: flyoutThemeFor(dark), scale: scale, fonts: fonts, strFmt: map[int32]uintptr{}}
}

// flyoutRenderer draws one view of the panel once.
type flyoutRenderer struct {
	painter
	view desktop.FlyoutView
	look flyoutLook
	// Where the downloads and, left of them, the pings end on every row.
	downEnd, healthEnd float32

	hits  []flyoutHit
	notes []flyoutNote
	ring  *flyoutRing
}

func (r *painter) close() {
	for _, h := range r.strFmt {
		_, _, _ = procGdipDeleteStringFormat.Call(h)
	}
}

// size measures in pixels what draw draws, from the height that it returns.
func (r *painter) size(width float64, draw func() float32) (w, h int, err error) {
	height := float32(0)
	probe, err := r.onBitmap(1, 1, func() { height = draw() })
	if err != nil {
		return 0, 0, err
	}
	_, _, _ = procDeleteObject.Call(probe)
	return int(math.Round(width * r.scale)), int(math.Round(float64(height) * r.scale)), nil
}

// render draws on a bitmap of the size it takes, which the caller deletes.
func (r *painter) render(width float64, draw func() float32, edge bool) (hBmp uintptr, w, h int, err error) {
	w, h, err = r.size(width, draw)
	if err != nil {
		return 0, 0, 0, err
	}
	hBmp, err = r.onBitmap(w, h, func() {
		r.fillPx(0, 0, w, h, r.theme.surface)
		draw()
		if edge {
			r.fillPx(0, 0, w, 1, r.theme.frame)
			r.fillPx(0, h-1, w, h, r.theme.frame)
			r.fillPx(0, 0, 1, h, r.theme.frame)
			r.fillPx(w-1, 0, w, h, r.theme.frame)
		}
	})
	return hBmp, w, h, err
}

// paintTo renders in answer to WM_PAINT.
func (r *painter) paintTo(hdc uintptr, width float64, draw func() float32, edge bool) error {
	hBmp, w, h, err := r.render(width, draw, edge)
	if err != nil {
		return err
	}
	defer func() { _, _, _ = procDeleteObject.Call(hBmp) }()
	memDC, _, callErr := procCreateCompatibleDC.Call(hdc)
	if memDC == 0 {
		return fmt.Errorf("CreateCompatibleDC: %w", callErr)
	}
	defer func() { _, _, _ = procDeleteDC.Call(memDC) }()
	oldBmp, _, _ := procSelectObject.Call(memDC, hBmp)
	_, _, _ = procBitBlt.Call(hdc, 0, 0, uintptr(w), uintptr(h), memDC, 0, 0, srccopy)
	_, _, _ = procSelectObject.Call(memDC, oldBmp)
	return nil
}

// onBitmap runs draw with a new bitmap as the painter's canvas.
func (r *painter) onBitmap(w, h int, draw func()) (uintptr, error) {
	bmi := bitmapInfoHeader{
		biSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		biWidth:    int32(w),
		biHeight:   -int32(h),
		biPlanes:   1,
		biBitCount: 32,
	}
	var bits unsafe.Pointer
	hBmp, _, callErr := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hBmp == 0 || bits == nil {
		return 0, fmt.Errorf("CreateDIBSection flyout(%dx%d): %w", w, h, callErr)
	}
	r.bgra, r.widthPx, r.heightPx = unsafe.Slice((*byte)(bits), w*h*4), w, h

	var img uintptr
	if st, _, _ := procGdipCreateBitmapFromScan0.Call(uintptr(w), uintptr(h), uintptr(w*4), gpPixelFormat32bppARGB, uintptr(bits), uintptr(unsafe.Pointer(&img))); st != 0 || img == 0 {
		_, _, _ = procDeleteObject.Call(hBmp)
		return 0, fmt.Errorf("GdipCreateBitmapFromScan0: %d", st)
	}
	defer func() { _, _, _ = procGdipDisposeImage.Call(img) }()
	if st, _, _ := procGdipGetImageGraphicsContext.Call(img, uintptr(unsafe.Pointer(&r.gpG))); st != 0 || r.gpG == 0 {
		_, _, _ = procDeleteObject.Call(hBmp)
		return 0, fmt.Errorf("GdipGetImageGraphicsContext: %d", st)
	}
	defer func() {
		_, _, _ = procGdipDeleteGraphics.Call(r.gpG)
		r.gpG = 0
	}()
	_, _, _ = procGdipSetTextRenderingHint.Call(r.gpG, gpTextRenderClearType)
	draw()
	return hBmp, nil
}

// ------------------------------------------------------------ text

func newStringFormat(align int32) uintptr {
	var format uintptr
	if st, _, _ := procGdipCreateStringFormat.Call(0, 0, uintptr(unsafe.Pointer(&format))); st != 0 {
		return 0
	}
	_, _, _ = procGdipSetStringFormatAlign.Call(format, uintptr(align))
	_, _, _ = procGdipSetStringFormatLineAlign.Call(format, gpAlignCenter)
	_, _, _ = procGdipSetStringFormatTrimming.Call(format, gpTrimNone)
	_, _, _ = procGdipSetStringFormatFlags.Call(format, gpFormatFlagNoWrap)
	return format
}

func (r *painter) stringFormat(align int32) uintptr {
	format, ok := r.strFmt[align]
	if !ok {
		format = newStringFormat(align)
		r.strFmt[align] = format
	}
	return format
}

// measure returns a text's width on one line.
func (r *painter) measure(text string, font flyoutFont) float32 {
	if text == "" || r.gpG == 0 || font.handle == 0 {
		return 0
	}
	u := utf16.Encode([]rune(text))
	format := newStringFormat(gpAlignNear)
	if format == 0 {
		return 0
	}
	defer func() { _, _, _ = procGdipDeleteStringFormat.Call(format) }()
	all := characterRange{First: 0, Length: int32(len(u))}
	_, _, _ = procGdipSetStringFormatMeasurableCharRange.Call(format, 1, uintptr(unsafe.Pointer(&all)))
	var region uintptr
	if st, _, _ := procGdipCreateRegion.Call(uintptr(unsafe.Pointer(&region))); st != 0 || region == 0 {
		return 0
	}
	defer func() { _, _, _ = procGdipDeleteRegion.Call(region) }()
	room := rectF{Width: float32(10000 * r.scale), Height: float32(1000 * r.scale)}
	_, _, _ = procGdipMeasureCharacterRanges.Call(
		r.gpG,
		uintptr(unsafe.Pointer(&u[0])),
		uintptr(len(u)),
		font.handle,
		uintptr(unsafe.Pointer(&room)),
		format,
		1,
		uintptr(unsafe.Pointer(&region)),
	)
	runtime.KeepAlive(u)
	var b rectF
	_, _, _ = procGdipGetRegionBounds.Call(region, r.gpG, uintptr(unsafe.Pointer(&b)))
	return float32(math.Ceil(float64(b.Width) / r.scale))
}

// fit cuts a text's end with "…" when it is wider than width. GDI+ can do it
// too, but then it widens the gaps between the words that are left.
func (r *painter) fit(text string, font flyoutFont, width float32) string {
	if r.measure(text, font) <= width {
		return text
	}
	letters := []rune(text)
	cut := func(n int) string { return strings.TrimRight(string(letters[:n]), " ") + "…" }
	tooWide := sort.Search(len(letters), func(n int) bool { return r.measure(cut(n), font) > width })
	return cut(max(0, tooWide-1))
}

// caption draws one line of text centered on y, its end cut with "…" when it
// is wider than width.
func (r *painter) caption(text string, font flyoutFont, c color.NRGBA, x, y, width float32, align int32) {
	if width <= 0 || r.gpG == 0 || font.handle == 0 || text == "" {
		return
	}
	text = r.fit(text, font, width)
	var brush uintptr
	argb := uint32(c.A)<<24 | uint32(c.R)<<16 | uint32(c.G)<<8 | uint32(c.B)
	if st, _, _ := procGdipCreateSolidFill.Call(uintptr(argb), uintptr(unsafe.Pointer(&brush))); st != 0 || brush == 0 {
		return
	}
	defer func() { _, _, _ = procGdipDeleteBrush.Call(brush) }()
	// GDI+ keeps a sixth of the font's size free on both sides of a text.
	pad := font.px / 6
	rect := rectF{
		X:      float32((float64(x) - pad) * r.scale),
		Y:      float32((float64(y) - font.px) * r.scale),
		Width:  float32((float64(width) + 2*pad) * r.scale),
		Height: float32(2 * font.px * r.scale),
	}
	u := utf16.Encode([]rune(text))
	_, _, _ = procGdipDrawString.Call(
		r.gpG,
		uintptr(unsafe.Pointer(&u[0])),
		uintptr(len(u)),
		font.handle,
		uintptr(unsafe.Pointer(&rect)),
		r.stringFormat(align),
		brush,
	)
	runtime.KeepAlive(u)
}

// ------------------------------------------------------------ shapes

func (r *painter) blendPx(x, y int, c color.NRGBA, cov float64) {
	if x < 0 || x >= r.widthPx || y < 0 || y >= r.heightPx || cov <= 0 || c.A == 0 {
		return
	}
	a := float64(c.A) / 255 * min(cov, 1)
	inv := 1 - a
	off := (y*r.widthPx + x) * 4
	r.bgra[off+0] = clampByte(float64(r.bgra[off+0])*inv + float64(c.B)*a)
	r.bgra[off+1] = clampByte(float64(r.bgra[off+1])*inv + float64(c.G)*a)
	r.bgra[off+2] = clampByte(float64(r.bgra[off+2])*inv + float64(c.R)*a)
	r.bgra[off+3] = 255
}

// fillPx fills whole pixels from one corner up to the other.
func (r *painter) fillPx(x0, y0, x1, y1 int, c color.NRGBA) {
	for y := y0; y < y1; y++ {
		for x := x0; x < x1; x++ {
			r.blendPx(x, y, c, 1)
		}
	}
}

// strokePx is a line's width in whole pixels, as a browser draws it.
func (r *painter) strokePx(width float32) int {
	return max(1, int(float64(width)*r.scale))
}

func (r *painter) hLine(x0, x1, y float32, c color.NRGBA) {
	top := int(math.Round(float64(y) * r.scale))
	r.fillPx(int(math.Round(float64(x0)*r.scale)), top, int(math.Round(float64(x1)*r.scale)), top+r.strokePx(1), c)
}

// paintRound goes over the pixels in and around a rounded rectangle, its
// edges on whole pixels. shade gets a pixel's distance from the edge, negative
// inside, and returns the color to blend there and how much of it.
func (r *painter) paintRound(bounds flyoutRectF, radius, grow float32, shade func(px, py int, d float64) (color.NRGBA, float64)) {
	edge := func(v float32) float64 { return math.Round(float64(v) * r.scale) }
	x0, y0 := edge(bounds.x), edge(bounds.y)
	x1, y1 := edge(bounds.x+bounds.w), edge(bounds.y+bounds.h)
	halfW, halfH := (x1-x0)/2, (y1-y0)/2
	corner := min(float64(radius)*r.scale, halfW, halfH)
	out := int(math.Ceil(float64(grow)*r.scale)) + 1
	for py := max(0, int(y0)-out); py < min(r.heightPx, int(y1)+out); py++ {
		for px := max(0, int(x0)-out); px < min(r.widthPx, int(x1)+out); px++ {
			d := sdRoundBox(float64(px)+0.5-x0-halfW, float64(py)+0.5-y0-halfH, halfW, halfH, corner)
			c, cover := shade(px, py, d)
			r.blendPx(px, py, c, cover)
		}
	}
}

func (r *painter) fillRoundRect(bounds flyoutRectF, radius float32, fill color.NRGBA) {
	r.paintRound(bounds, radius, 0, func(_, _ int, d float64) (color.NRGBA, float64) {
		return fill, 0.5 - d
	})
}

// strokeRound draws a line of the given width along the inside of the edge.
func (r *painter) strokeRound(bounds flyoutRectF, radius, width float32, c color.NRGBA) {
	half := float64(r.strokePx(width)) / 2
	r.paintRound(bounds, radius, 0, func(_, _ int, d float64) (color.NRGBA, float64) {
		return c, 0.5 - (math.Abs(d+half) - half)
	})
}

func (r *painter) roundRect(bounds flyoutRectF, radius float32, fill, border color.NRGBA) {
	if fill.A != 0 {
		r.fillRoundRect(bounds, radius, fill)
	}
	if border.A != 0 {
		r.strokeRound(bounds, radius, 1, border)
	}
}

func (r *painter) fillEllipse(x, y, size float32, c color.NRGBA) {
	r.fillRoundRect(flyoutRectF{x, y, size, size}, size/2, c)
}

// fillTriangle points up or down and fills its box, which starts and ends on
// whole pixels.
func (r *painter) fillTriangle(bounds flyoutRectF, up bool, c color.NRGBA) {
	edge := func(v float32) int { return int(math.Round(float64(v) * r.scale)) }
	x0, y0, x1, y1 := edge(bounds.x), edge(bounds.y), edge(bounds.x+bounds.w), edge(bounds.y+bounds.h)
	halfW, height := float64(x1-x0)/2, float64(y1-y0)
	slant := math.Hypot(halfW, height)
	for y := y0; y < y1; y++ {
		fromTip := float64(y-y0) + 0.5
		if !up {
			fromTip = height - fromTip
		}
		for x := x0; x < x1; x++ {
			fromMiddle := math.Abs(float64(x-x0) + 0.5 - halfW)
			// The distance to the slanted side, positive inside.
			r.blendPx(x, y, c, 0.5+(fromTip*halfW-fromMiddle*height)/slant)
		}
	}
}

// shadow is CSS's "0 1px 2px" box shadow: a blur that fades over a pixel or two.
func (r *painter) shadow(bounds flyoutRectF, radius float32, opacity float64) {
	black := color.NRGBA{A: 255}
	bounds.y++
	r.paintRound(bounds, radius, 3, func(_, _ int, d float64) (color.NRGBA, float64) {
		return black, opacity * math.Erfc(d/(r.scale*math.Sqrt2)) / 2
	})
}

// gradientPill runs through the colors from left to right.
func (r *painter) gradientPill(bounds flyoutRectF, colors []color.NRGBA) {
	left, width := float64(bounds.x)*r.scale, float64(bounds.w)*r.scale
	r.paintRound(bounds, bounds.h/2, 0, func(px, _ int, d float64) (color.NRGBA, float64) {
		if len(colors) == 1 {
			return colors[0], 0.5 - d
		}
		at := min(max((float64(px)+0.5-left)/width, 0), 1) * float64(len(colors)-1)
		from := min(int(at), len(colors)-2)
		return mix(colors[from], colors[from+1], at-float64(from)), 0.5 - d
	})
}

// picture draws an app's own icon scaled to the box and cut to its corners.
func (r *painter) picture(img image.Image, bounds flyoutRectF, radius float32, opacity float64) {
	left, top := math.Round(float64(bounds.x)*r.scale), math.Round(float64(bounds.y)*r.scale)
	stepX := float64(img.Bounds().Dx()) / (float64(bounds.w) * r.scale)
	stepY := float64(img.Bounds().Dy()) / (float64(bounds.h) * r.scale)
	r.paintRound(bounds, radius, 0, func(px, py int, d float64) (color.NRGBA, float64) {
		if d >= 0.5 {
			return color.NRGBA{}, 0
		}
		x, y := (float64(px)-left)*stepX, (float64(py)-top)*stepY
		return averageColor(img, x, y, x+stepX, y+stepY), (0.5 - d) * opacity
	})
}

// averageColor blends the part of a picture one pixel of the panel covers.
func averageColor(img image.Image, x0, y0, x1, y1 float64) color.NRGBA {
	b := img.Bounds()
	var red, green, blue, alpha, total float64
	for y := max(0, int(y0)); y < b.Dy() && float64(y) < y1; y++ {
		high := min(float64(y+1), y1) - max(float64(y), y0)
		for x := max(0, int(x0)); x < b.Dx() && float64(x) < x1; x++ {
			part := high * (min(float64(x+1), x1) - max(float64(x), x0))
			pr, pg, pb, pa := img.At(b.Min.X+x, b.Min.Y+y).RGBA()
			red += part * float64(pr)
			green += part * float64(pg)
			blue += part * float64(pb)
			alpha += part * float64(pa)
			total += part
		}
	}
	if alpha == 0 {
		return color.NRGBA{}
	}
	// RGBA's colors are already dimmed by their alpha.
	return color.NRGBA{
		R: clampByte(red / alpha * 255),
		G: clampByte(green / alpha * 255),
		B: clampByte(blue / alpha * 255),
		A: clampByte(alpha / total / 257),
	}
}

func sdRoundBox(px, py, bx, by, r float64) float64 {
	qx := math.Abs(px) - bx + r
	qy := math.Abs(py) - by + r
	return math.Hypot(math.Max(qx, 0), math.Max(qy, 0)) + math.Min(math.Max(qx, qy), 0) - r
}

func clampByte(v float64) uint8 {
	return uint8(math.Round(min(max(v, 0), 255)))
}
