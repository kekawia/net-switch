package sharedfile

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A handle opened without delete sharing, as a scanner checking a new file
// may hold, refuses os.Remove; Remove waits for it to close.
func TestRemoveWaitsForAHandleWithoutDeleteSharing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fault-hit.json")
	if err := os.WriteFile(path, []byte(`{"point":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		windows.CloseHandle(handle)
		t.Fatal("os.Remove should be refused while the handle is open:", err)
	}
	time.AfterFunc(200*time.Millisecond, func() { windows.CloseHandle(handle) })
	if err := Remove(path); err != nil {
		t.Fatal("Remove did not wait for the handle to close:", err)
	}
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("file still there:", err)
	}
}

func TestRemoveKeepsNotExist(t *testing.T) {
	start := time.Now()
	if err := Remove(filepath.Join(t.TempDir(), "missing.json")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("missing file must stay a not-exist error:", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatal("a missing file was retried for", elapsed)
	}
}
