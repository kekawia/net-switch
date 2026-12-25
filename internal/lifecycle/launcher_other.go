//go:build !windows

package lifecycle

func MaybeDelegateVersionedDesktop([]string) (bool, int, error) {
	return false, 0, nil
}

func ShowCannotOpen([]string, error) {}

// sayCannotStart tells the person who opened Net Switch that its service
// doesn't start.
func sayCannotStart(error) {
	go func() {
		_ = ShowStatus("Net Switch can't open, because its background service doesn't start. To see why, run: systemctl status netswitch")
	}()
}
