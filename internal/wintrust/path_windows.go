package wintrust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// A Fault is what makes a file or folder unfit to run the services from.
type Fault int

const (
	// Open means accounts without administrator rights can change it, or swap
	// what is in it.
	Open Fault = iota + 1
	// Link means a junction or symbolic link, which can be pointed elsewhere.
	Link
	// NoRights means the drive's format (exFAT, FAT32) can't limit who changes
	// its files.
	NoRights
)

// Refusal names a file or folder the services must not run from. Its text is
// for logs; lifecycle puts it in words for the person installing.
type Refusal struct {
	Path  string
	Fault Fault
	why   string
}

func (r *Refusal) Error() string { return r.why + ": " + r.Path }

func linkRefused(path string) error {
	return &Refusal{Path: path, Fault: Link, why: "installation links are refused"}
}

// role is what a file or folder is to the installation, which decides the
// rights that are dangerous on it.
type role int

const (
	ours      role = iota // our own file or folder: nobody else may change it
	above                 // a folder over ours: nobody else may move it or swap what is in it
	driveTop              // the drive itself, which can't be renamed or deleted
	newFolder             // a folder about to be made: only what it will inherit counts
)

// Path verifies ownership and replacement rights. Ancestors may permit users
// to create siblings, but may not let them replace an existing protected child.
func Path(path string, ancestor bool) error {
	if ancestor {
		return check(path, path, above)
	}
	return check(path, path, ours)
}

// Folder verifies a folder to install in, which may not exist yet: it isn't a
// link, and every folder above it is fit.
func Folder(dir string) error {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if attributes, err := windows.GetFileAttributes(p); err == nil && attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return linkRefused(dir)
	}
	return Above(dir)
}

// Above verifies every folder over dir. One that doesn't exist yet is judged by
// what it will inherit.
func Above(dir string) error {
	if !filepath.IsAbs(dir) {
		return fmt.Errorf("installation needs absolute paths")
	}
	missing := ""
	for parent := filepath.Dir(filepath.Clean(dir)); ; parent = filepath.Dir(parent) {
		top := filepath.Dir(parent) == parent
		err := Path(parent, true)
		if errors.Is(err, os.ErrNotExist) && !top {
			missing = parent
			continue
		}
		if err == nil && missing != "" {
			err = check(parent, missing, newFolder)
			missing = ""
		}
		if err != nil || top {
			return err
		}
	}
}

// check judges name by the rights on path. The two differ only for a folder
// that doesn't exist yet, which takes its rights from the one it is made in.
func check(path, name string, as role) error {
	h, sd, err := open(path, 0)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if as == above {
		as = roleAbove(h)
	}
	err = judge(name, sd, as)
	var refused *Refusal
	if errors.As(err, &refused) && !keepsRights(h) {
		refused.Fault = NoRights
	}
	return err
}

// open opens a file or folder itself, never what a link points to, and reads
// who owns it and who may do what with it.
func open(path string, access uint32) (windows.Handle, *windows.SECURITY_DESCRIPTOR, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, nil, err
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, nil, err
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	if err == nil && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		err = linkRefused(path)
	}
	var sd *windows.SECURITY_DESCRIPTOR
	if err == nil {
		sd, err = windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	}
	if err != nil {
		windows.CloseHandle(h)
		return 0, nil, err
	}
	return h, sd, nil
}

// judge reports whether anybody without administrator rights could change name,
// or put something else in its place.
func judge(name string, sd *windows.SECURITY_DESCRIPTOR, as role) error {
	// A new folder will belong to the administrator who installs.
	if as != newFolder {
		if owner, _, err := sd.Owner(); err != nil || !trusted(owner) {
			return &Refusal{Path: name, Fault: Open, why: "installation has an untrusted owner"}
		}
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return &Refusal{Path: name, Fault: Open, why: "installation has no trusted access list"}
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if as.refuses(ace) {
			return &Refusal{Path: name, Fault: Open, why: "installation is writable or replaceable by a non-administrator"}
		}
	}
	return nil
}

// dangerous are the rights with which somebody could change what has this role,
// or put something else in its place.
func (as role) dangerous() windows.ACCESS_MASK {
	const deleteChild = 0x40 // FILE_DELETE_CHILD
	rights := windows.ACCESS_MASK(windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE | deleteChild)
	switch as {
	case ours:
		rights |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	case driveTop:
		// Renaming or deleting a folder takes DELETE on it or FILE_DELETE_CHILD
		// on the one above, and a drive's top folder can be neither renamed nor
		// deleted. Windows gives everyone Modify, which includes DELETE, on a
		// second drive, and some Windows media do so on C:\ too.
		rights &^= windows.DELETE
	}
	return rights
}

// refuses reports whether an entry gives such rights to anybody who isn't an
// administrator, or is of a kind this can't read.
func (as role) refuses(ace *windows.ACCESS_ALLOWED_ACE) bool {
	applies := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0
	if as == newFolder {
		applies = ace.Header.AceFlags&windows.CONTAINER_INHERIT_ACE != 0
	}
	if !applies || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
		return false
	}
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return true
	}
	sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	switch {
	case ace.Mask&as.dangerous() == 0 || trusted(sid):
		return false
	case sid.IsWellKnown(windows.WinCreatorOwnerRightsSid):
		// Whoever owns it, which was judged before. The "Take Ownership" entry
		// many people add to Explorer's menu leaves this one behind.
		return false
	case as == newFolder && sid.IsWellKnown(windows.WinCreatorOwnerSid):
		return false
	case as == driveTop && appCapability(sid):
		return false
	}
	return true
}

// TrustedInstaller is the account Windows keeps its own files under. It owns
// C:\ and C:\Program Files on a PC as Windows made it.
const TrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func trusted(sid *windows.SID) bool {
	return sid != nil && (sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.String() == TrustedInstaller)
}

// appCapability recognises what a packaged app declares it needs. Windows lets
// such an app in only where its user has the right as well, so an entry for a
// capability gives nobody anything by itself. Windows 11 puts one of its own on
// C:\ (isolatedWin32-volumeRootMinimal), on some PCs with full control.
func appCapability(sid *windows.SID) bool {
	return strings.HasPrefix(sid.String(), "S-1-15-3-")
}

// roleAbove is the role of an opened folder over ours.
func roleAbove(h windows.Handle) role {
	if isDriveTop(h) {
		return driveTop
	}
	return above
}

// isDriveTop asks Windows for the final path, because a drive letter made with
// subst looks like a top folder and is really a folder somewhere else.
func isDriveTop(h windows.Handle) bool {
	var final [16]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &final[0], uint32(len(final)), 0)
	if err != nil || int(n) >= len(final) {
		return false
	}
	path := strings.TrimPrefix(windows.UTF16ToString(final[:n]), `\\?\`)
	return len(path) == len(`C:\`) && path[1:] == `:\`
}

func keepsRights(h windows.Handle) bool {
	var flags uint32
	err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0)
	return err != nil || flags&windows.FILE_PERSISTENT_ACLS != 0
}
