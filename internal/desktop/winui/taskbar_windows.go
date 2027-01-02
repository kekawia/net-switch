//go:build windows

package winui

import (
	"image/color"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	spiGetHighContrast = 0x0042
	hcfHighContrastOn  = 0x00000001
	colorWindowText    = 8
	colorGrayText      = 17
)

var (
	procFindWindowW           = user32.NewProc("FindWindowW")
	procGetSysColor           = user32.NewProc("GetSysColor")
	procSystemParametersInfoW = user32.NewProc("SystemParametersInfoW")
)

type highContrastW struct {
	cbSize            uint32
	dwFlags           uint32
	lpszDefaultScheme *uint16
}

// taskbarLook is what Windows says about the taskbar's colors.
type taskbarLook struct {
	light    bool
	contrast bool        // a contrast theme is on, with its own two colors
	text     color.NRGBA // the contrast theme's text
	gray     color.NRGBA // and its text for things that are off
}

// readTaskbarLook asks Windows. Tests replace it.
var readTaskbarLook = func() taskbarLook {
	hc := highContrastW{cbSize: uint32(unsafe.Sizeof(highContrastW{}))}
	ok, _, _ := procSystemParametersInfoW.Call(spiGetHighContrast, uintptr(hc.cbSize), uintptr(unsafe.Pointer(&hc)), 0)
	if ok != 0 && hc.dwFlags&hcfHighContrastOn != 0 {
		return taskbarLook{contrast: true, text: sysColor(colorWindowText), gray: sysColor(colorGrayText)}
	}
	return taskbarLook{light: systemUsesLightTaskbar()}
}

func sysColor(index uintptr) color.NRGBA {
	c, _, _ := procGetSysColor.Call(index) // 0x00BBGGRR
	return color.NRGBA{R: uint8(c), G: uint8(c >> 8), B: uint8(c >> 16), A: 0xff}
}

// systemUsesLightTaskbar reads "Choose your default Windows mode". It is not
// the app mode of systemUsesDarkApps: people can have light apps with a dark
// taskbar. Before Windows had the choice every taskbar was dark.
func systemUsesLightTaskbar() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("SystemUsesLightTheme")
	return err == nil && v != 0
}

// speedInk is the colors of the speeds on the taskbar.
type speedInk struct {
	numbers, up, down color.NRGBA
}

// ink is the colors that can be read on this taskbar. The arrows have the blue
// and the amber of Net Switch's icon, darker on a light taskbar. All gray means
// routing is off, as it does for the icon's cells; the gray lets some of the
// taskbar through, so it also fits one that has an accent color. A contrast
// theme has only its own colors.
func (l taskbarLook) ink(routing bool) speedInk {
	plain := func(c color.NRGBA) speedInk { return speedInk{c, c, c} }
	switch {
	case l.contrast && routing:
		return plain(l.text)
	case l.contrast:
		return plain(l.gray)
	case l.light && !routing:
		return plain(color.NRGBA{A: 0x7a})
	case !routing:
		return plain(color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0x80})
	case l.light:
		return speedInk{rgb(0x1a1a1a), rgb(0x087f9f), rgb(0xa86400)}
	}
	return speedInk{rgb(0xffffff), rgb(0x3cc8ea), rgb(0xf5b13d)}
}

// taskbarDPI is the scaling of the screen the tray is on. GetSystemMetrics
// alone keeps the scaling from the last sign-in, and Windows would stretch the
// icon after a change.
func taskbarDPI() uintptr {
	bar := taskbarWindow()
	if bar == 0 || procGetDpiForWindow.Find() != nil {
		return 0
	}
	dpi, _, _ := procGetDpiForWindow.Call(bar)
	return dpi
}

func taskbarWindow() uintptr {
	class, err := windows.UTF16PtrFromString("Shell_TrayWnd")
	if err != nil {
		return 0
	}
	bar, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(class)), 0)
	runtime.KeepAlive(class)
	return bar
}
