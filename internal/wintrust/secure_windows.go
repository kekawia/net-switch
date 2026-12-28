package wintrust

import (
	"encoding/binary"
	"runtime"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Secure corrects a folder that Path refuses with ancestor set: it belongs to
// owner again, and only administrators can still move, delete or take over the
// folder, or delete what others have in it. It returns the rights the folder
// had before.
//
// Only the folder itself changes. What is in it keeps its rights, and new files
// in it start with the same ones as before, so programs that work there go on
// working and a whole drive takes no longer than a folder.
//
// A program that has the folder open keeps the rights it opened it with, which
// is one more reason to check again at every start.
func Secure(dir, owner string) (was string, err error) {
	enableOwnershipPrivileges()
	h, sd, err := open(dir, windows.WRITE_DAC|windows.WRITE_OWNER)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	fixed, err := secured(dir, sd, roleAbove(h), owner)
	if err != nil {
		return "", err
	}
	// SetSecurityInfo would go through everything in the folder as well.
	return sd.String(), windows.SetKernelObjectSecurity(h, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION, fixed)
}

// CanSecure reports whether Secure would do. It changes nothing.
func CanSecure(dir, owner string) bool {
	h, sd, err := open(dir, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	_, err = secured(dir, sd, roleAbove(h), owner)
	return err == nil
}

// secured returns sd without what judge refuses in it. When that isn't enough,
// it returns what is still wrong.
func secured(name string, sd *windows.SECURITY_DESCRIPTOR, as role, owner string) (*windows.SECURITY_DESCRIPTOR, error) {
	old, _, err := sd.DACL()
	if err != nil || old == nil {
		return nil, judge(name, sd, as)
	}
	const (
		header   = 8 // of the list: its revision, size and number of entries
		passedOn = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	)
	list, count := make([]byte, header), uint16(0)
	add := func(ace *windows.ACCESS_ALLOWED_ACE, flags uint8, mask windows.ACCESS_MASK) {
		entry := slices.Clone(unsafe.Slice((*byte)(unsafe.Pointer(ace)), ace.Header.AceSize))
		entry[1] = flags
		binary.LittleEndian.PutUint32(entry[4:], uint32(mask))
		list = append(list, entry...)
		count++
	}
	for i := uint32(0); i < uint32(old.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(old, i, &ace); err != nil {
			return nil, err
		}
		// The list stands on its own from now on, as Windows makes these
		// folders. Otherwise the folder above could hand the rights down again.
		flags := ace.Header.AceFlags &^ windows.INHERITED_ACE
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !as.refuses(ace) {
			add(ace, flags, ace.Mask)
			continue
		}
		if flags&passedOn != 0 {
			add(ace, flags|windows.INHERIT_ONLY_ACE, ace.Mask)
		}
		add(ace, 0, ace.Mask&^as.dangerous())
	}
	list[0] = *(*byte)(unsafe.Pointer(old)) // the same revision
	binary.LittleEndian.PutUint16(list[2:], uint16(len(list)))
	binary.LittleEndian.PutUint16(list[4:], count)
	aligned := make([]uint64, len(list)/8+1)
	copy(unsafe.Slice((*byte)(unsafe.Pointer(&aligned[0])), len(list)), list)
	// Windows notes this address in fixed, where Go can't see it. Unpinned, a
	// short list may be on the stack, and Go moves that.
	var pin runtime.Pinner
	pin.Pin(&aligned[0])
	defer pin.Unpin()

	fixed, err := sd.ToAbsolute()
	if err != nil {
		return nil, err
	}
	sid, err := windows.StringToSid(owner)
	if err != nil {
		return nil, err
	}
	if now, _, err := sd.Owner(); err != nil || !trusted(now) {
		if err := fixed.SetOwner(sid, false); err != nil {
			return nil, err
		}
	}
	if err := fixed.SetDACL((*windows.ACL)(unsafe.Pointer(&aligned[0])), true, false); err != nil {
		return nil, err
	}
	const own = windows.SE_DACL_PROTECTED | windows.SE_DACL_AUTO_INHERITED | windows.SE_DACL_AUTO_INHERIT_REQ
	if err := fixed.SetControl(own, own); err != nil {
		return nil, err
	}
	whole, err := fixed.ToSelfRelative()
	runtime.KeepAlive(sid) // which fixed points to as well
	if err != nil {
		return nil, err
	}
	return whole, judge(name, whole, as)
}
