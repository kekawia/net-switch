//go:build windows

package winengine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"unsafe"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"golang.org/x/sys/windows"
)

// The keyed TCP owner read (spec 5.6, Windows). GetExtendedTcpTable copies
// every connection the OS holds for each SYN: about 0.25 ms with a hundred
// rows and over 1 ms with a few thousand. nsi.dll's NsiGetAllParameters reads
// the one connection whose 4-tuple the SYN carries, from the same table the
// OWNER_PID_CONNECTIONS class enumerates, in a few microseconds. It is the
// call iphlpapi itself is built on, but undocumented: the module id, table
// number and layouts below are Wine's (include/wine/nsi.h), whose tests
// compare them with GetExtendedTcpTable on Windows. Windows checks each
// buffer's size and refuses a wrong one, and the engine trusts the keyed read
// only after its first keyedProbation answers matched a table read
// (Owners.TCP), so a changed layout turns the keyed read off instead of
// misattributing a flow.
var nsiDLL = windows.NewLazySystemDLL("nsi.dll")
var nsiGetAllParameters = nsiDLL.NewProc("NsiGetAllParameters")

const (
	nsiActiveStore        = 1
	nsiTCPConnectionTable = 4 // the table TCP_TABLE_OWNER_PID_CONNECTIONS enumerates
	keyedProbation        = 16
)

// NPI_MODULEID: Length, Type (MIT_GUID), then the GUID.
type npiModuleID struct {
	length uint16
	_      uint16
	kind   uint32
	guid   windows.GUID
}

// NPI_MS_TCP_MODULEID.
var tcpModuleID = &npiModuleID{length: 24, kind: 1, guid: windows.GUID{Data1: 0xeb004a03, Data2: 0x9b1a, Data3: 0x11d4,
	Data4: [8]byte{0x91, 0x23, 0x00, 0x50, 0x04, 0x77, 0x59, 0xbc}}}

// The connection's read-only static part: the owner PID and its socket's
// creation time.
type nsiTCPStatic struct {
	_       [3]uint32
	pid     uint32
	created uint64
	module  uint64
}

// A SOCKADDR_INET (28 bytes): family, port in network order, address.
func putSockaddrInet(b []byte, address netip.AddrPort) {
	addr := address.Addr()
	binary.BigEndian.PutUint16(b[2:], address.Port())
	if addr.Is4() {
		binary.LittleEndian.PutUint16(b, windows.AF_INET)
		v4 := addr.As4()
		copy(b[4:8], v4[:])
		return
	}
	binary.LittleEndian.PutUint16(b, windows.AF_INET6)
	v6 := addr.As16()
	copy(b[8:24], v6[:])
}

// keyable: one family on both ends and no zone, which the key cannot carry.
// Anything else takes the table read.
func keyable(tuple platform.Tuple) bool {
	source, destination := tuple.Source.Addr(), tuple.Destination.Addr()
	return source.Is4() == destination.Is4() && source.Zone() == "" && destination.Zone() == ""
}

var errKeyedUnavailable = errors.New("keyed TCP owner read unavailable")

// nativeKeyedTCP returns the owner PID of the connection with this exact
// 4-tuple, or errOwnerMissing when the OS holds none.
func nativeKeyedTCP(tuple platform.Tuple) (uint32, error) {
	if err := nsiGetAllParameters.Find(); err != nil {
		return 0, fmt.Errorf("%w: %w", errKeyedUnavailable, err)
	}
	var key [7]uint64 // local then remote SOCKADDR_INET, 8-byte aligned
	b := unsafe.Slice((*byte)(unsafe.Pointer(&key[0])), 56)
	putSockaddrInet(b[:28], tuple.Source)
	putSockaddrInet(b[28:], tuple.Destination)
	var row nsiTCPStatic
	code, _, _ := nsiGetAllParameters.Call(nsiActiveStore, uintptr(unsafe.Pointer(tcpModuleID)), nsiTCPConnectionTable,
		uintptr(unsafe.Pointer(&key[0])), uintptr(len(b)), 0, 0, 0, 0, uintptr(unsafe.Pointer(&row)), unsafe.Sizeof(row))
	switch code {
	case 0:
		if row.pid == 0 {
			return 0, errOwnerMissing
		}
		return row.pid, nil
	case uintptr(windows.ERROR_NOT_FOUND):
		return 0, errOwnerMissing
	}
	return 0, fmt.Errorf("NsiGetAllParameters: %w", windows.Errno(code))
}

// keyedOwner reads the keyed owner, or returns 0 when the table read must
// answer: the keyed read is off, found nothing, or failed (which turns it
// off). Tests that replace the table read use the table only, unless they
// replace the keyed read too.
func (o *Owners) keyedOwner(tuple platform.Tuple) uint32 {
	if o.keyedOff.Load() || !keyable(tuple) {
		return 0
	}
	read := o.readKeyed
	if read == nil {
		if o.readTCP != nil {
			return 0
		}
		read = nativeKeyedTCP
	}
	pid, err := read(tuple)
	switch {
	case err == nil:
		return pid
	case errors.Is(err, errOwnerMissing):
		o.keyedMisses.Add(1)
	default:
		o.turnKeyedOff(tuple, err)
	}
	return 0
}

// checkKeyed compares a probation answer with the table read's row.
func (o *Owners) checkKeyed(tuple platform.Tuple, keyed, table uint32) {
	if keyed == table {
		o.keyedAgreed.Add(1)
		return
	}
	o.turnKeyedOff(tuple, fmt.Errorf("keyed read said PID %d, table read PID %d", keyed, table))
}

func (o *Owners) turnKeyedOff(tuple platform.Tuple, err error) {
	if o.keyedOff.CompareAndSwap(false, true) {
		o.noteFailure("tcp-keyed-off", "keyed owner read", tuple.Source, "", err)
	}
}

func (o *Owners) keyedTrusted() bool { return o.keyedAgreed.Load() >= keyedProbation }
