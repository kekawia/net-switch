package lifecycle_test

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/host"
	"github.com/kekawia/net-switch/internal/service"
)

// keepProcessorsBusy makes the PC read as full without holding anything up:
// one spinning program per processor, each with leftover time only.
func keepProcessorsBusy(t *testing.T) (stop func()) {
	t.Helper()
	exe := hostedTestExecutable()
	var stops []func()
	stop = sync.OnceFunc(func() {
		for _, end := range stops {
			end()
		}
	})
	t.Cleanup(stop)
	for range runtime.NumCPU() {
		cmd := leftoverTimeCommand(exe, "client", "spin")
		cmd.Env = append(os.Environ(), "GOMAXPROCS=1")
		if err := cmd.Start(); err != nil {
			t.Fatal("busy program", err)
		}
		stops = append(stops, func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	}
	return stop
}

// spin ends by itself, so a killed suite leaves no busy machine behind.
func spin() {
	for until := time.Now().Add(3 * time.Minute); time.Now().Before(until); {
	}
}

// 2026-11-23, 12-09 and 12-24: on a PC at 100% every answer came, only seconds
// late. The engine was ended for it, and all connections with it.
//
// Here every packet to the PC is five seconds late. While the processors are
// full, the engine and an open connection outlive the whole window. When they
// have time again, the same slowness is the engine's own and ends it.
func nativeLateAnswers(t *testing.T, ctx context.Context, fixture tunFixture, data string, c *nativeClient, held net.Conn) {
	t.Helper()
	gone, _, _ := pinNativeChild(t, c.pid)
	stopBusy := keepProcessorsBusy(t)
	time.Sleep(2 * time.Second) // the next tests start on a full PC
	nativeMust(t, c, "testFault", map[string]any{"fault": map[string]any{"kind": "late-answers", "milliseconds": 5000}}, nil)
	longest := time.Duration(0)
	for began := time.Now(); time.Since(began) < 30*time.Second; {
		asked := time.Now()
		nativeEchoDeadline(t, held, "seconds-late-on-a-full-PC", asked.Add(20*time.Second))
		longest = max(longest, time.Since(asked))
		if gone() {
			t.Fatal("an engine that answered every test, late, was ended while the PC was full")
		}
	}
	if longest < 5*time.Second {
		t.Fatal("the answers were not late", longest)
	}
	waitNativePriority(t, c.pid, true) // the PC holds it up, though it carries traffic
	stopBusy()
	recovery := newNativeRecoveryTimer()
	const bound = 28 * time.Second
	wait(t, "a slow engine is ended once the PC has time", bound, gone)
	wait(t, "supervisor finishes", bound, func() bool { s, err := service.Query(service.Engine); return err == nil && s.Stopped })
	waitNativeCleanup(t, fixture, data, c.instance)
	nativeFreshFlow(t, fixture, ctx, "late-answers", recovery, bound)
	out, err := host.ReadOutcome(data, c.instance)
	if err != nil || out.Child == nil || !out.Child.Forced || !strings.Contains(out.Child.Error, "no answer in time through the card") {
		t.Fatal("not ended by the self-test", out.Child, err)
	}
	said := ""
	b, err := os.ReadFile(filepath.Join(data, "NetSwitchEngine.log"))
	for _, line := range strings.Split(string(b), "\n") {
		if _, tests, ok := strings.Cut(line, "tests through the card: "); ok {
			said, _, _ = strings.Cut(tests, "; private questions")
		}
	}
	if err != nil || !strings.HasPrefix(said, "newest answered one sent") || strings.Contains(said, " 0 answered too late") {
		t.Fatal("the log does not say that the answers came late", said, err)
	}
	t.Logf("NATIVE_LATE_ANSWERS survived=30s longest_round_trip=%s ended_and_direct_after=%s log=%q", longest, recovery.elapsed(), said)
}

// waitNativePriority gives the host its next question to notice the change, and
// a machine that was too busy for the engine the ten seconds after that.
func waitNativePriority(t *testing.T, pid uint32, raised bool) {
	t.Helper()
	wait(t, "the forwarding child's priority", 25*time.Second, func() bool { return nativeRaised(t, pid) == raised })
}
