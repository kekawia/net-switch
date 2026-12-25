package winplatform

import (
	"encoding/json"
	"os"
	"testing"
	"unsafe"

	"github.com/kekawia/net-switch/internal/platform/worker"
)

// ras.h packs RASCONNW to 4 bytes: 1388 bytes on 64-bit Windows.
func TestRasConnectionLayout(t *testing.T) {
	var c rasConnection
	if got := unsafe.Sizeof(c); got != 1388 {
		t.Fatalf("RASCONNW is %d bytes, want 1388", got)
	}
	if a, b, g := unsafe.Offsetof(c.Entry), unsafe.Offsetof(c.DeviceType), unsafe.Offsetof(c.EntryGUID); a != 12 || b != 526 || g != 1344 {
		t.Fatalf("offsets: entry %d, device type %d, GUID %d", a, b, g)
	}
}

// The library behind the question doesn't load with a reader's few rights, so
// what counts is the answer of a real worker.
func TestAWorkerMayAskForDialupKinds(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Skip("requires disposable hosted Windows")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	got, err := worker.Supervisor{Executable: exe}.Once(t.Context(), "dialup-kinds", nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := dialupKinds()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if string(a) != string(b) {
		t.Fatalf("a worker is told %s, and an administrator %s", a, b)
	}
	t.Logf("open dial-up connections: %s", a)
}
