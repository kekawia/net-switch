package lifecycle

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"

	win "github.com/kekawia/net-switch/internal/platform/windows"
	"github.com/kekawia/net-switch/internal/service"
	"github.com/kekawia/net-switch/internal/wintrust"
	"golang.org/x/sys/windows"
)

const (
	// folderHelp shows how to close a drive that was opened up.
	folderHelp   = "https://github.com/kekawia/net-switch/blob/main/docs/user-guide.md#when-the-c-drive-was-opened-up"
	downloadPage = "https://github.com/kekawia/net-switch/releases/latest"
)

// folderProblem is why Net Switch can't run safely from a folder, in words for
// the person installing.
type folderProblem struct {
	words   string
	instead string // the nearest folder that will do; none when the drive that holds the services' data was opened up
	inUse   bool   // a version of Net Switch is in the folder already
	canFix  bool   // one of Windows' own folders was changed, and setup can change it back
}

func (p *folderProblem) Error() string {
	switch {
	case p.canFix:
		return p.words + ` How to fix it: run the installer yourself and choose "Fix it for me", or see ` + folderHelp
	case p.instead == "":
		return p.words + " How to fix it: " + folderHelp
	case p.inUse:
		return p.words + " Uninstall the version that's there first, then install this one in " + p.instead + ". Settings from versions up to 1.2.4 won't carry over."
	}
	return p.words + " Install it in " + p.instead + " instead."
}

// checkInstallFolder refuses a place the services can't run safely from, and
// one with somebody's own files in it, before anything is made there.
func checkInstallFolder(appDir, dataDir string) error {
	err := safeToRunFrom(appDir, dataDir)
	var refused *wintrust.Refusal
	switch {
	case errors.As(err, &refused):
		return &folderProblem{inWords(refused), safeFolder(appDir, dataDir), holdsNetSwitch(appDir), canFix(refused)}
	case err == nil && wouldLockFiles(appDir):
		return &folderProblem{words: appDir + " has other files in it, and with Net Switch there only administrators could change them.", instead: safeFolder(appDir, dataDir)}
	}
	return err
}

// wouldLockFiles reports whether a folder has files in it that aren't Net
// Switch's and that everybody can change now. Installing locks the folder with
// everything in it, and uninstalling doesn't open it again.
func wouldLockFiles(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && !holdsNetSwitch(dir) && slices.ContainsFunc(entries, notNetSwitch) && wintrust.Path(dir, false) != nil
}

// notNetSwitch leaves out what an interrupted install or a repair may find.
func notNetSwitch(entry os.DirEntry) bool {
	name := strings.ToLower(entry.Name())
	return name != "assets" && name != "updates" &&
		!slices.ContainsFunc([]string{"app-", "netswitch-desktop.exe", "unins000."}, func(ours string) bool { return strings.HasPrefix(name, ours) })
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
	fix := ""
	switch {
	case problem.canFix && settingsOpened(dataDir):
		fix = "Setup can change that back for you. Your files and other programs stay exactly as they are, but you'll have to set up Net Switch again, because other programs could have changed its settings."
	case problem.canFix:
		fix = "Setup can change that back for you. Your files and programs stay exactly as they are."
	}
	answer := fmt.Sprintf("PROBLEM=%s\nFIX=%s\nINSTEAD=%s\nHELP=%s\n", problem.words, fix, problem.instead, folderHelp)
	return errors.Join(err, writeNoFollowUserFile(outPath, []byte(answer)))
}

// FixFolder changes back the folder of Windows' own that CheckFolder refused.
// Setup asks the person first, one folder at a time.
func FixFolder(appDir, dataDir string) error {
	if !Administrator() {
		return errors.New("fixing a folder requires an administrator")
	}
	var refused *wintrust.Refusal
	if err := safeToRunFrom(appDir, dataDir); !errors.As(err, &refused) || windowsOwner(refused.Path) == "" {
		return err
	}
	was, err := wintrust.Secure(refused.Path, windowsOwner(refused.Path))
	if err != nil {
		return fmt.Errorf("Windows didn't let Setup change %s: %w", refused.Path, err)
	}
	// Setup keeps no log unless it is told to, and this is Windows' own folder.
	service.ReportChange(service.Control, fmt.Sprintf("Setup took %s back from accounts without administrator rights, as the person installing asked. Its rights before: %s", refused.Path, was))
	return nil
}

// settingsOpened reports whether the settings of the version that is installed
// were opened up along with the folder over them. Installing never takes those
// over: it puts them aside and starts with new ones.
func settingsOpened(dataDir string) bool {
	defer uninstalling()() // leaves the folders above out of it
	resolved, err := ResolveStore(dataDir)
	if err == nil {
		err = CheckDirectory(resolved)
	}
	return errors.Is(err, win.ErrStoreOpened)
}

// canFix reports whether FixFolder can change a refused folder back.
func canFix(refused *wintrust.Refusal) bool {
	owner := windowsOwner(refused.Path)
	return owner != "" && refused.Fault == wintrust.Open && wintrust.CanSecure(refused.Path, owner)
}

// windowsOwner is the account that Windows gives one of its own folders to, for
// the ones that Net Switch's files and data are in. It is empty for all others.
func windowsOwner(dir string) string {
	data := filepath.Dir(DefaultData())
	if strings.EqualFold(dir, data) {
		return "S-1-5-18" // SYSTEM
	}
	programs, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if strings.EqualFold(dir, filepath.VolumeName(data)+`\`) || err == nil && strings.EqualFold(dir, programs) {
		return wintrust.TrustedInstaller
	}
	return ""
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
		if !strings.EqualFold(dir, picked) && safeToRunFrom(dir, dataDir) == nil && !wouldLockFiles(dir) {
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
	if windowsOwner(refused.Path) != "" {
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
	if canFix(refused) {
		offerPage("Net Switch can't open. "+inWords(refused)+"\n\nThe Net Switch installer can change that back for you. Open the download page?", downloadPage, 0)
		return
	}
	offerPage("Net Switch can't open. "+inWords(refused)+"\n\nOpen the page that shows how to fix it?", folderHelp, 0)
}

var cannotStartOnScreen atomic.Bool

// sayCannotStart tells the person who opened Net Switch that its service
// doesn't start. It returns at once, and shows one message at a time.
func sayCannotStart(failed error) {
	if !cannotStartOnScreen.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer cannotStartOnScreen.Store(false)
		// This long after the click, Windows would open the message behind
		// whatever the person is doing by now.
		const front = windows.MB_SETFOREGROUND | windows.MB_TOPMOST
		if errors.Is(failed, windows.ERROR_ACCESS_DENIED) {
			showWarning("Net Switch isn't running, and only the Windows account that set it up can start it.", windows.MB_OK|front)
			return
		}
		text := "Net Switch can't open, because its background service doesn't start. Until it does, your apps use Windows' normal connection.\n\n"
		if !service.StillStarting(failed) {
			text += "Details: " + failed.Error() + "\n\n"
		}
		offerPage(text+"Running the Net Switch installer again usually repairs it and keeps your lines and settings. Open the download page?", downloadPage, front)
	}()
}

// offerPage asks a question whose Yes opens a page in the browser.
func offerPage(question, address string, style uint32) {
	const yes = 6 // IDYES
	if showWarning(question, windows.MB_YESNO|style) != yes {
		return
	}
	verb, _ := windows.UTF16PtrFromString("open")
	page, _ := windows.UTF16PtrFromString(address)
	_ = windows.ShellExecute(0, verb, page, nil, nil, windows.SW_SHOWNORMAL)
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
