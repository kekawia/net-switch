//go:build windows

package lifecycle

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetSystemTimes   = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStat = kernel32.NewProc("GlobalMemoryStatusEx")
)

type memoryStatusEx struct {
	length               uint32
	memoryLoad           uint32
	totalPhys            uint64
	availPhys            uint64
	totalPageFile        uint64
	availPageFile        uint64
	totalVirtual         uint64
	availVirtual         uint64
	availExtendedVirtual uint64
}

func filetime64(f windows.Filetime) uint64 {
	return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime)
}

func readProcessorTime() processorTime {
	var idle, kernel, user windows.Filetime
	if ok, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); ok == 0 {
		return processorTime{}
	}
	// Kernel time includes idle time.
	return processorTime{idle: filetime64(idle), total: filetime64(kernel) + filetime64(user)}
}

func memoryLoad() string {
	m := memoryStatusEx{length: uint32(unsafe.Sizeof(memoryStatusEx{}))}
	if r, _, _ := procGlobalMemoryStat.Call(uintptr(unsafe.Pointer(&m))); r == 0 {
		return "memory unknown"
	}
	return fmt.Sprintf("%.1f GB of %.1f GB memory free", float64(m.availPhys)/(1<<30), float64(m.totalPhys)/(1<<30))
}
