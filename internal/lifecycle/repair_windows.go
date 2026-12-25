package lifecycle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/kekawia/net-switch/internal/service"
	"golang.org/x/sys/windows"
)

// versionInUse reports whether Net Switch runs from versionDir, or may:
// {app}\current names it or can't be read, or Windows starts our services from
// it, which is all there is to go by when that file is gone.
func versionInUse(appDir, versionDir string) bool {
	marker, exists, err := readNoFollowMarker(filepath.Join(appDir, "current"))
	if err != nil {
		return true
	}
	if exists {
		sub, err := ParseCurrentMarker(marker)
		if err != nil || strings.EqualFold(filepath.Join(appDir, sub), versionDir) {
			return true
		}
	}
	return service.RunFrom(versionDir)
}

// matchTree makes dst hold exactly what src holds. A file that is right already
// is left alone, because Net Switch may be running it.
func matchTree(src, dst string) error {
	names, err := readDirNoFollow(src)
	if err != nil {
		return err
	}
	wanted := map[string]bool{}
	for _, name := range names {
		wanted[strings.ToLower(name)] = true
		from, to := filepath.Join(src, name), filepath.Join(dst, name)
		isDir, err := isNoFollowDir(from)
		if err != nil {
			return err
		}
		if there, err := isNoFollowDir(to); !errors.Is(err, os.ErrNotExist) && (err != nil || there != isDir) {
			if err := removeNoFollowTree(to); err != nil {
				return err
			}
		}
		if isDir {
			if err := os.MkdirAll(to, 0755); err != nil {
				return err
			}
			if err := matchTree(from, to); err != nil {
				return err
			}
			continue
		}
		if have, err := hashNoFollowRegularFile(to); err == nil {
			want, err := hashNoFollowRegularFile(from)
			if err != nil {
				return err
			}
			if have == want {
				continue
			}
		}
		if err := copyNoFollowFile(from, to); err != nil {
			return err
		}
	}
	// What an interrupted copy left, or somebody put there.
	existing, err := readDirNoFollow(dst)
	if err != nil {
		return err
	}
	for _, name := range existing {
		if !wanted[strings.ToLower(name)] {
			if err := removeNoFollowTree(filepath.Join(dst, name)); err != nil {
				return err
			}
		}
	}
	return nil
}

// replaceProgram puts src in the place of dst, also while dst runs, and while
// another program has it open for a moment, such as a virus scanner looking at
// it. Go's own tools wait up to two seconds for those as well (robustio).
func replaceProgram(src, dst string) error {
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		err := replaceProgramNow(src, dst)
		held := errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
		if !held || time.Now().After(deadline) {
			return err
		}
	}
}

// replaceProgramNow: Windows keeps a running program's file, but lets it be
// renamed.
func replaceProgramNow(src, dst string) error {
	err := copyNoFollowFile(src, dst)
	if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return err
	}
	aside := dst + "." + randomID()[:16] + ".old"
	if renameErr := durableRename(dst, aside); renameErr != nil {
		return fmt.Errorf("replace %s: %w; set it aside: %w", filepath.Base(dst), err, renameErr)
	}
	if err := copyNoFollowFile(src, dst); err != nil {
		return errors.Join(err, durableRename(aside, dst))
	}
	if removeNoFollowTree(aside) != nil {
		if name, err := windows.UTF16PtrFromString(aside); err == nil {
			_ = windows.MoveFileEx(name, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	}
	return nil
}

// closeFailedUpdate lets Control start again after an update that could neither
// finish nor go back, or whose record can't be read. Control refuses until the
// installation is repaired, and running an installer by hand repairs it. The
// caller holds the update lock.
func closeFailedUpdate(data string) error {
	j, err := readUpdateJournal(data)
	if errors.Is(err, os.ErrNotExist) || err == nil && (!j.Captured || j.Status.Phase != "failed") {
		return nil
	}
	// The older copy first: alone, it would bring back an earlier phase.
	path := filepath.Join(data, "update-journal.json")
	for _, name := range []string{path + ".bak", path} {
		if err := os.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}
