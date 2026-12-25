package winplatform

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// rasConnection is RASCONNW, which ras.h packs to 4 bytes.
type rasConnection struct {
	Size          uint32
	Handle        [2]uint32
	Entry         [257]uint16
	DeviceType    [17]uint16
	DeviceName    [129]uint16
	Phonebook     [260]uint16
	SubEntry      uint32
	EntryGUID     windows.GUID
	Flags         uint32
	LogonSession  [2]uint32
	CorrelationID windows.GUID
}

// dialupKinds asks Windows what kind of connection each open dial-up entry is:
// "PPPoE", or "VPN" for Windows' own. VPN programs with a driver for it call
// themselves something else: Fortinet's is an ISDN channel.
// https://learn.microsoft.com/previous-versions/windows/desktop/legacy/aa377274(v=vs.85)
// https://community.fortinet.com/fortigate-3/technical-note-98-ssl-vpn-on-windows-10-due-to-modem-removed-unavailable-device-94816
func dialupKinds() (map[string]string, error) {
	enumerate := windows.NewLazySystemDLL("rasapi32.dll").NewProc("RasEnumConnectionsW")
	if err := enumerate.Find(); err != nil {
		return nil, err
	}
	const size, bufferTooSmall = uint32(unsafe.Sizeof(rasConnection{})), 603
	connections := make([]rasConnection, 4)
	for range 3 {
		connections[0].Size = size
		bytes, count := size*uint32(len(connections)), uint32(0)
		code, _, _ := enumerate.Call(uintptr(unsafe.Pointer(&connections[0])), uintptr(unsafe.Pointer(&bytes)), uintptr(unsafe.Pointer(&count)))
		if code == bufferTooSmall {
			connections = make([]rasConnection, bytes/size+1)
			continue
		}
		if code != 0 {
			return nil, fmt.Errorf("list dial-up connections: error %d", code)
		}
		kinds := map[string]string{}
		for _, c := range connections[:count] {
			kinds[windows.UTF16ToString(c.Entry[:])] = windows.UTF16ToString(c.DeviceType[:])
		}
		return kinds, nil
	}
	return nil, errors.New("the list of dial-up connections kept growing")
}
