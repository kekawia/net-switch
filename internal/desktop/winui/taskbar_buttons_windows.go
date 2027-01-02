//go:build windows

package winui

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows 11 draws the taskbar's buttons itself, without a window for each, so
// only UI Automation says where they are. Deskband11Lib and FluentFlyout find
// room on the taskbar the same way.

const (
	clsctxInproc           = 0x1
	uiaBoundingRectangle   = 30001
	uiaControlType         = 30003
	uiaButton              = 50000
	uiaDescendants         = 4
	uiaNoReference         = 0 // read only what was asked for, in one call
	variantInt32           = 3
	uiaTimeoutMilliseconds = 1000

	// Places in the interfaces' method tables, from UIAutomationClient.h.
	uiaElementFromHandle   = 6
	uiaCreateCacheRequest  = 20
	uiaPropertyCondition   = 23
	uiaPutConnectTimeout   = 61
	uiaPutTransactTimeout  = 63
	requestAddProperty     = 3
	requestPutElementMode  = 11
	elementFindAllCached   = 8
	elementCachedRectangle = 75
	arrayLength            = 3
	arrayElement           = 4
)

var (
	procCoCreateInstance = ole32.NewProc("CoCreateInstance")

	clsidUIAutomation8 = windows.GUID{Data1: 0xe22ad333, Data2: 0xb25f, Data3: 0x460c, Data4: [8]byte{0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9}}
	iidUIAutomation2   = windows.GUID{Data1: 0x34723aff, Data2: 0x0c9d, Data3: 0x49d0, Data4: [8]byte{0x98, 0x96, 0x7a, 0xb5, 0x2d, 0xf8, 0xcd, 0x8a}}
)

// watchTaskbarButtons answers every taskbar sent to ask with its buttons, until
// ask closes. Explorer can take its time to answer, or hang, and Windows ties
// the readout's thread to Explorer's, so the two would wait for each other:
// this has a thread of its own.
func watchTaskbarButtons(ask <-chan uintptr, answer func(buttons []winRect, err error)) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if hr, _, _ := procCoInitializeEx.Call(0, 0); int32(hr) >= 0 { // COINIT_MULTITHREADED
		defer procCoUninitialize.Call()
	}
	reader, err := newButtonReader()
	defer reader.close()
	for bar := range ask {
		if err != nil {
			answer(nil, err)
			continue
		}
		answer(reader.read(bar))
	}
}

// buttonReader holds what every question needs.
type buttonReader struct {
	automation, buttons, request uintptr
}

func newButtonReader() (buttonReader, error) {
	var r buttonReader
	hr, _, _ := procCoCreateInstance.Call(uintptr(unsafe.Pointer(&clsidUIAutomation8)), 0, clsctxInproc,
		uintptr(unsafe.Pointer(&iidUIAutomation2)), uintptr(unsafe.Pointer(&r.automation)))
	if int32(hr) < 0 || r.automation == 0 {
		return r, errors.New("UI Automation isn't available")
	}
	_ = comMethod(r.automation, uiaPutConnectTimeout, uiaTimeoutMilliseconds)
	_ = comMethod(r.automation, uiaPutTransactTimeout, uiaTimeoutMilliseconds)
	button := struct {
		kind  uint16
		_     [3]uint16
		value int64
		_     int64
	}{kind: variantInt32, value: uiaButton}
	if hr := comMethod(r.automation, uiaPropertyCondition, uiaControlType, uintptr(unsafe.Pointer(&button)), uintptr(unsafe.Pointer(&r.buttons))); int32(hr) < 0 {
		return r, errors.New("UI Automation takes no condition")
	}
	if hr := comMethod(r.automation, uiaCreateCacheRequest, uintptr(unsafe.Pointer(&r.request))); int32(hr) < 0 {
		return r, errors.New("UI Automation takes no cache request")
	}
	if hr := comMethod(r.request, requestAddProperty, uiaBoundingRectangle); int32(hr) < 0 {
		return r, errors.New("UI Automation gives no rectangles")
	}
	_ = comMethod(r.request, requestPutElementMode, uiaNoReference)
	return r, nil
}

func (r buttonReader) close() {
	comReleaseIfNonZero(r.request)
	comReleaseIfNonZero(r.buttons)
	comReleaseIfNonZero(r.automation)
}

// read returns where the buttons of bar are, those of the tray included.
func (r buttonReader) read(bar uintptr) ([]winRect, error) {
	root := bar
	// On Windows 11 all of them are in this child, which answers twice as fast.
	if class, err := windows.UTF16PtrFromString("Windows.UI.Composition.DesktopWindowContentBridge"); err == nil {
		if bridge, _, _ := procFindWindowExW.Call(bar, 0, uintptr(unsafe.Pointer(class)), 0); bridge != 0 {
			root = bridge
		}
		runtime.KeepAlive(class)
	}
	var taskbar, found uintptr
	if hr := comMethod(r.automation, uiaElementFromHandle, root, uintptr(unsafe.Pointer(&taskbar))); int32(hr) < 0 || taskbar == 0 {
		return nil, errors.New("the taskbar doesn't answer")
	}
	defer comReleaseIfNonZero(taskbar)
	if hr := comMethod(taskbar, elementFindAllCached, uiaDescendants, r.buttons, r.request, uintptr(unsafe.Pointer(&found))); int32(hr) < 0 || found == 0 {
		return nil, errors.New("the taskbar doesn't name its buttons")
	}
	defer comReleaseIfNonZero(found)
	var count int32
	_ = comMethod(found, arrayLength, uintptr(unsafe.Pointer(&count)))
	buttons := make([]winRect, 0, count)
	for i := range count {
		var button uintptr
		if hr := comMethod(found, arrayElement, uintptr(i), uintptr(unsafe.Pointer(&button))); int32(hr) < 0 || button == 0 {
			continue
		}
		var at winRect
		if hr := comMethod(button, elementCachedRectangle, uintptr(unsafe.Pointer(&at))); int32(hr) >= 0 {
			buttons = append(buttons, at)
		}
		comReleaseIfNonZero(button)
	}
	return buttons, nil
}

// comMethod calls the method at slot of a COM object.
//
//go:uintptrescapes
func comMethod(obj uintptr, slot int, args ...uintptr) uintptr {
	table := *(**[80]uintptr)(ptrFromAddr(obj))
	hr, _, _ := syscall.SyscallN(table[slot], append([]uintptr{obj}, args...)...)
	return hr
}
