//go:build windows

package winengine

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"

	"golang.org/x/sys/windows"
)

// TunnelServer reports whether to is the server of a WireGuard tunnel on this
// PC. WireGuard's driver sends its encrypted packets over the finest route
// that isn't its own, which is ours while we route. Their socket belongs to
// the program that set the tunnel up, and only the driver knows them.
func (o *Owners) TunnelServer(to netip.AddrPort) bool {
	class, _ := windows.GUIDFromString("{4D36E972-E325-11CE-BFC1-08002BE10318}")
	set, err := windows.SetupDiGetClassDevsEx(&class, `SWD\WireGuard`, 0, windows.DIGCF_PRESENT, 0, "")
	if err != nil {
		return false // no WireGuard on this PC
	}
	defer set.Close()
	netDevice, _ := windows.GUIDFromString("{CAC88484-7515-4C03-82E6-71A87ABAC361}") // GUID_DEVINTERFACE_NET
	for i := 0; ; i++ {
		device, err := set.EnumDeviceInfo(i)
		if err != nil {
			return false
		}
		instance, err := set.DeviceInstanceID(device)
		if err != nil {
			continue
		}
		paths, err := windows.CM_Get_Device_Interface_List(instance, &netDevice, windows.CM_GET_DEVICE_INTERFACE_LIST_PRESENT)
		if err != nil {
			continue
		}
		for _, path := range paths {
			if slices.Contains(wireGuardServers(path), to) {
				return true
			}
		}
	}
}

// wireGuardServers asks the driver for one tunnel's configuration, as "wg
// show" does. It answers administrators and SYSTEM only: the keys are in it,
// so nothing of the answer but the addresses is kept.
func wireGuardServers(device string) []netip.AddrPort {
	path, err := windows.UTF16PtrFromString(device)
	if err != nil {
		return nil
	}
	handle, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(handle)
	const get = 45208<<16 | (windows.FILE_READ_DATA|windows.FILE_WRITE_DATA)<<14 | 321<<2 | 2 // WG_IOCTL_GET, METHOD_OUT_DIRECT
	config := make([]byte, 16<<10)
	for {
		var size uint32
		err := windows.DeviceIoControl(handle, get, nil, 0, &config[0], uint32(len(config)), &size, nil)
		var servers []netip.AddrPort
		if err == nil {
			servers = wireGuardEndpoints(config[:size])
		}
		clear(config)
		if !errors.Is(err, windows.ERROR_MORE_DATA) || int(size) <= len(config) {
			return servers
		}
		config = make([]byte, size)
	}
}

// wireGuardEndpoints reads the peers' endpoints out of a configuration laid
// out as in wireguard.h: the interface, then each peer and its allowed IPs.
// https://github.com/WireGuard/wireguard-nt/blob/master/api/wireguard.h
func wireGuardEndpoints(config []byte) []netip.AddrPort {
	const interfaceSize, peerSize, allowedIPSize = 80, 136, 24
	var servers []netip.AddrPort
	for at := interfaceSize; len(config) >= at+peerSize; {
		peer := config[at:]
		port := binary.BigEndian.Uint16(peer[78:])
		switch binary.LittleEndian.Uint16(peer[76:]) {
		case windows.AF_INET:
			servers = append(servers, netip.AddrPortFrom(netip.AddrFrom4([4]byte(peer[80:84])), port))
		case windows.AF_INET6:
			servers = append(servers, netip.AddrPortFrom(netip.AddrFrom16([16]byte(peer[84:100])), port))
		}
		at += peerSize + allowedIPSize*int(binary.LittleEndian.Uint32(peer[128:]))
	}
	return servers
}
