package lifecycle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kekawia/net-switch/internal/wintrust"
	"golang.org/x/sys/windows"
)

// folderHelp shows how to close a drive that was opened up.
const folderHelp = "https://github.com/kekawia/net-switch/blob/main/docs/user-guide.md#when-the-c-drive-was-opened-up"

// folderProblem is why Net Switch can't run safely from a folder, in words for
// the person installing.
type folderProblem struct {
	words   string
	instead string // the nearest folder that will do; none when the drive that holds the services' data was opened up
	inUse   bool   // a version of Net Switch is in the folder already
}

func (p *folderProblem) Error() string {
	switch {
	case p.instead == "":
		return p.words + " How to fix it: " + folderHelp
	case p.inUse:
		return p.words + " Uninstall the version that's there first, then install this one in " + p.instead + ". Your settings won't carry over."
	}
	return p.words + " Install it in " + p.instead + " instead."
}

// checkInstallFolder refuses a place the services can't run safely from, before
// anything is made there.
func checkInstallFolder(appDir, dataDir string) error {
	err := safeToRunFrom(appDir, dataDir)
	var refused *wintrust.Refusal
	if !errors.As(err, &refused) {
		return err
	}
	return &folderProblem{inWords(refused), safeFolder(appDir, dataDir), holdsNetSwitch(appDir)}
}

func holdsNetSwitch(dir string) bool {
	for _, name := range []string{"current", "server.mjs"} { // 1.0 and later, 0.3.x
		if _, err := os.Lstat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}

// CheckFolder answers setup's folder page while the person can still pick
// another folder.
func CheckFolder(appDir, dataDir, outPath string) error {
	err := checkInstallFolder(appDir, dataDir)
	var problem *folderProblem
	if !errors.As(err, &problem) {
		return err
	}
	answer := fmt.Sprintf("PROBLEM=%s\nINSTEAD=%s\nHELP=%s\n", problem.words, problem.instead, folderHelp)
	return errors.Join(err, writeNoFollowUserFile(outPath, []byte(answer)))
}

func safeToRunFrom(appDir, dataDir string) error {
	if err := wintrust.Above(dataDir); err != nil {
		return err
	}
	return wintrust.Folder(appDir)
}

// safeFolder is the nearest folder to the picked one that will do, if any.
func safeFolder(picked, dataDir string) string {
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return ""
	}
	usual := filepath.Join(programs, "Net Switch")
	onDrive := filepath.VolumeName(picked) + `\Net Switch`
	choices := []string{onDrive, usual}
	if strings.EqualFold(filepath.VolumeName(picked), filepath.VolumeName(programs)) {
		choices = []string{usual, onDrive}
	}
	for _, dir := range choices {
		if !strings.EqualFold(dir, picked) && safeToRunFrom(dir, dataDir) == nil {
			return dir
		}
	}
	return ""
}

// inWords says what a refusal means to the person at this PC.
func inWords(refused *wintrust.Refusal) string {
	switch refused.Fault {
	case wintrust.Link:
		return refused.Path + " is a link to another folder, and Net Switch needs a real one."
	case wintrust.NoRights:
		return "The " + filepath.VolumeName(refused.Path) + " drive can't protect files, because it's formatted as exFAT or FAT32, so a harmful program could replace Net Switch's files."
	}
	place := refused.Path
	if filepath.Dir(place) == place {
		place = "the " + filepath.VolumeName(place) + " drive itself"
	}
	words := "Any program on this PC can change " + place + ", so a harmful one could replace Net Switch's files."
	if strings.HasPrefix(strings.ToLower(DefaultData()), strings.ToLower(refused.Path)) {
		words += " Windows doesn't come that way, so a tool or a guide probably changed it."
	}
	return words
}

// ShowCannotOpen tells the person who opened Net Switch why no window appears.
// Nobody is looking when Windows starts it at sign-in or a command asks for an
// answer.
func ShowCannotOpen(args []string, err error) {
	if synchronousLauncherInvocation(args) || slices.Contains(args, "--background") {
		return
	}
	var refused *wintrust.Refusal
	if !errors.As(err, &refused) {
		showWarning("Net Switch can't open. Running the Net Switch installer again usually repairs it.\n\n"+err.Error(), windows.MB_OK)
		return
	}
	if ownFile(refused.Path) {
		showWarning("Net Switch can't open, because the permissions of its folder were changed. Run the Net Switch installer again to repair it.", windows.MB_OK)
		return
	}
	const yes = 6 // IDYES
	if showWarning("Net Switch can't open. "+inWords(refused)+"\n\nOpen the page that shows how to fix it?", windows.MB_YESNO) == yes {
		verb, _ := windows.UTF16PtrFromString("open")
		page, _ := windows.UTF16PtrFromString(folderHelp)
		_ = windows.ShellExecute(0, verb, page, nil, nil, windows.SW_SHOWNORMAL)
	}
}

func showWarning(text string, buttons uint32) int32 {
	message, err := windows.UTF16PtrFromString(text)
	if err != nil {
		return 0
	}
	title, _ := windows.UTF16PtrFromString("Net Switch")
	answer, _ := windows.MessageBox(0, message, title, buttons|windows.MB_ICONWARNING)
	return answer
}

// ownFile reports whether path is in the folder Net Switch is installed in,
// which the installer puts right by itself.
func ownFile(path string) bool {
	exe, err := os.Executable()
	if err != nil {
		return false
	}
	inside, err := filepath.Rel(filepath.Dir(exe), path)
	return err == nil && filepath.IsLocal(inside)
}
