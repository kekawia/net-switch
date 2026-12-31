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

// ink is the color of numbers on this taskbar, and of the arrows beside them.
// Gray means routing is off, as it does for the cells. It lets some of the
// taskbar through, so it also fits one that has an accent color. The arrows are
// fainter than the numbers, which are what people read, but not where that
// would hide them: in gray, or in a contrast theme.
func (l taskbarLook) ink(routing bool) (numbers, arrows color.NRGBA) {
	switch {
	case l.contrast && routing:
		numbers = l.text
	case l.contrast:
		numbers = l.gray
	case l.light && routing:
		numbers = color.NRGBA{R: 0x1a, G: 0x1a, B: 0x1a, A: 0xff}
	case l.light:
		numbers = color.NRGBA{A: 0x7a}
	case routing:
		numbers = color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0xff}
	default:
		numbers = color.NRGBA{R: 0xff, G: 0xff, B: 0xff, A: 0x80}
	}
	if l.contrast || !routing {
		return numbers, numbers
	}
	return numbers, fade(numbers, 0.75)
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
