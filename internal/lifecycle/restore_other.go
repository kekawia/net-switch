//go:build !windows

package lifecycle

import "errors"

func RestoreWindows(string) error {
	return errors.New("restore-windows is only supported on Windows")
}

func CheckFolder(string, string, string) error {
	return errors.New("check-folder is only supported on Windows")
}

func FixFolder(string, string) error {
	return errors.New("fix-folder is only supported on Windows")
}

func CleanupMachineDataCommand(string) error {
	return errors.New("cleanup-machine-data is only supported on Windows")
}

func WhoamiCommand(string, string) (Owner, error) {
	return Owner{}, errors.New("whoami is only supported on Windows")
}

func WriteInstallerError(string, error) {}

func stopOpeningAtSignIn(string, string) {}
