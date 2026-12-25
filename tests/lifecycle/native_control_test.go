package lifecycle_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/apppath"
	"github.com/kekawia/net-switch/internal/engine/host"
	"github.com/kekawia/net-switch/internal/lifecycle"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/service"
	"github.com/kekawia/net-switch/internal/sharedfile"
	"github.com/kekawia/net-switch/internal/usage"
)

// controlJournal is the part of Control's journal these proofs read.
type controlJournal struct {
	Wanted   bool    `json:"wanted"`
	Failures []int64 `json:"failures"`
	Losses   []int64 `json:"adapterLosses"`
	Instance string  `json:"engineInstanceId"`
}

func readControlJournal(t *testing.T, data string) controlJournal {
	t.Helper()
	var j controlJournal
	if err := lifecycle.Read(filepath.Join(data, "control-journal.json"), &j); err != nil {
		t.Fatal("control journal", err)
	}
	return j
}

// routedApps reads the per-app entries of Control's durable routed-usage
// record. The runner's own background traffic crosses the TUN too, so the
// exactness checks follow one identity: this test process, found by the first
// echo whose bytes appear exactly once.
func routedApps(t *testing.T, data string, deadline time.Time) map[string]usage.RoutedEntry {
	t.Helper()
	out, err := pollRoutedApps(deadline, 200*time.Millisecond, func() (map[string]usage.RoutedEntry, error) { return readRoutedApps(data) }, func(map[string]usage.RoutedEntry) bool { return true })
	if err != nil {
		t.Fatalf("routed usage read: %v; last good read=%+v", err, out)
	}
	return out
}

// All usage observations share the caller's existing deadline. Unreadable
// snapshots never satisfy an assertion and never replace the last good read.
func pollRoutedApps(deadline time.Time, interval time.Duration, read func() (map[string]usage.RoutedEntry, error), accept func(map[string]usage.RoutedEntry) bool) (map[string]usage.RoutedEntry, error) {
	var last map[string]usage.RoutedEntry
	var lastErr error
	for time.Now().Before(deadline) {
		value, err := read()
		lastErr = err
		if err == nil {
			last = value
			if accept(value) {
				return last, nil
			}
		} else if !usageSharingViolation(err) {
			return last, err
		}
		remaining := time.Until(deadline)
		if remaining > 0 {
			time.Sleep(min(interval, remaining))
		}
	}
	return last, fmt.Errorf("usage polling deadline reached; last read error=%v", lastErr)
}

func usageSharingViolation(err error) bool {
	return runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(32)) || errors.Is(err, syscall.Errno(33)))
}

// Keep the read error separate from an empty record: polling must never accept
// an unreadable snapshot as evidence of an exact zero-byte total.
func readRoutedApps(data string) (map[string]usage.RoutedEntry, error) {
	out := map[string]usage.RoutedEntry{}
	b, err := os.ReadFile(filepath.Join(data, "usage.json"))
	if err != nil {
		return out, err
	}
	routed := usage.LoadRouted(b)
	if routed == nil {
		return out, nil
	}
	for id, e := range routed.Apps {
		out[id] = *e
	}
	return out, nil
}

// quiesceRouted waits until the routed record has not changed for two
// accounting rounds, so earlier traffic (still being absorbed every five
// seconds) cannot land inside a later measurement's baseline.
// ownIdentity is the engine's identity for this process: the dialing process
// on Windows, and the namespace relay on Linux, which is this same executable.
// The runner's own apps (browsers, agents, Defender) share the TUN, so every
// exact check reads this entry alone.
func ownIdentity(t *testing.T) string {
	t.Helper()
	exe := hostedTestExecutable()
	if exe == "" {
		t.Fatal("test executable path unavailable")
	}
	if runtime.GOOS == "windows" {
		return apppath.Key(exe)
	}
	return apppath.Normalize(exe, apppath.Linux)
}

// quiesceRouted waits until this process's own entry has not changed for two
// accounting rounds, so earlier traffic (still being absorbed every five
// seconds) cannot land inside a later measurement's baseline.
func quiesceRouted(t *testing.T, data, key string) usage.RoutedEntry {
	t.Helper()
	deadline := time.Now().Add(60 * time.Second)
	var last usage.RoutedEntry
	var stableSince time.Time
	good, err := pollRoutedApps(deadline, time.Second, func() (map[string]usage.RoutedEntry, error) { return readRoutedApps(data) }, func(values map[string]usage.RoutedEntry) bool {
		now := values[key]
		if stableSince.IsZero() || now != last {
			last, stableSince = now, time.Now()
		}
		return time.Since(stableSince) >= 12*time.Second
	})
	if err != nil {
		t.Fatalf("routed usage for %q never settled: %v; last good read=%+v", key, err, good)
	}
	return last
}

// findOwnIdentity settles this process's entry, sends one exact exchange and
// requires that entry to grow by exactly the bytes sent and received.
func findOwnIdentity(t *testing.T, ctx context.Context, fixture tunFixture, data string, n int) (string, usage.RoutedEntry) {
	t.Helper()
	key := ownIdentity(t)
	before := quiesceRouted(t, data, key)
	up, down := echoExact(t, ctx, fixture, n)
	deadline := time.Now().Add(25 * time.Second)
	last, err := pollRoutedApps(deadline, 200*time.Millisecond, func() (map[string]usage.RoutedEntry, error) { return readRoutedApps(data) }, func(values map[string]usage.RoutedEntry) bool {
		e := values[key]
		return e.Up == before.Up+up && e.Down == before.Down+down
	})
	if err != nil {
		t.Fatalf("own entry %q did not grow by exactly up=%d down=%d: before=%+v last good=%+v: %v", key, up, down, before, last, err)
	}
	return key, last[key]
}

// echoExact sends one "ping <marker>" line of about n bytes through the TUN
// and reads the one reply line, returning the exact bytes sent and received.
// Both fixtures speak this line contract: the Windows target echoes the line
// back verbatim; the Linux target (tests/linux/inet, stream) answers
// "pong <marker> <address>". The engine's accounting for the flow is exactly
// those two byte counts.
func echoExact(t *testing.T, ctx context.Context, fixture tunFixture, n int) (up, down uint64) {
	t.Helper()
	conn, err := fixture.dial(ctx, "tcp4", fixture.target)
	if err != nil {
		t.Fatal("TUN dial", err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	raw := make([]byte, n/2)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	marker := hex.EncodeToString(raw)
	sent := "ping " + marker + "\n"
	done := make(chan error, 1)
	go func() { _, err := io.WriteString(conn, sent); done <- err }()
	reply, err := bufio.NewReaderSize(conn, 1<<16).ReadString('\n')
	if err != nil {
		t.Fatalf("echo read: %v (got %d bytes: %q)", err, len(reply), truncate(reply))
	}
	if err := <-done; err != nil {
		t.Fatal("echo write", err)
	}
	if !strings.Contains(reply, marker) {
		offset := 0
		for offset < len(sent) && offset < len(reply) && sent[offset] == reply[offset] {
			offset++
		}
		t.Fatalf("echo corrupted at offset %d: sent %q, got %q (reply %d bytes: %q)", offset, byteAt(sent, offset), byteAt(reply, offset), len(reply), truncate(reply))
	}
	return uint64(len(sent)), uint64(len(reply))
}

func truncate(s string) string {
	if len(s) > 96 {
		return s[:48] + "…" + s[len(s)-48:]
	}
	return s
}
func byteAt(s string, i int) string {
	if i >= len(s) {
		return "<end>"
	}
	return fmt.Sprintf("%#x", s[i])
}

func waitRouting(t *testing.T, c *client, label string, bound time.Duration, accept func(status) bool) status {
	t.Helper()
	var s status
	wait(t, label, bound, func() bool { s = getStatus(t, c); return accept(s) })
	return s
}

func nativeChildPID(t *testing.T, data, instance string) uint32 {
	t.Helper()
	out, err := host.ReadOutcome(data, instance)
	if err != nil || out.Child == nil || out.Child.PID == 0 {
		t.Fatal("instance has no verified child", out, err)
	}
	return out.Child.PID
}

// TestNativeControlCutover drives the installed native engine through the
// installed Control: sign-in, routing, exact accounting across Control crashes,
// restart budget, adapter-loss classification and the 70 s recovery bound. It
// needs the fault build: hosted actors have no desktop session, so their
// presence is injected, and the crash barriers only exist there.
func TestNativeControlCutover(t *testing.T) {
	if !hosted() || os.Getenv("NETSWITCH_NATIVE_CI") != "1" {
		t.Skip("native Control proof is hosted-only")
	}
	if os.Getenv("NETSWITCH_NATIVE_FAULTS") != "1" {
		t.Skip("native Control proof needs the fault build's barriers and session fixture")
	}
	if !lifecycle.Administrator() {
		t.Fatal("lifecycle harness must be elevated")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	dir := os.Getenv("NETSWITCH_LIFECYCLE_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("missing native installation directory")
	}
	data := testData() + "-control"
	if err := lifecycle.PrepareDirectory(data); err != nil {
		t.Fatal(err)
	}
	ctl := filepath.Join(dir, binary("netswitchctl"))
	owner := newActor(t, "NSNativeControlOwner")
	// Hosted actors have no desktop session on either OS; the fault build's
	// fixture injects their presence. IPC identity still uses real OS tokens.
	if err := lifecycle.Save(filepath.Join(data, "fault-owner-sessions.json"), map[string]bool{owner.id(): true}); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.CommandContext(ctx, ctl, "install", "--directory", dir, "--data", data, "--mode", "tun").CombinedOutput(); err != nil {
		t.Fatal("native install", err, string(b))
	}
	t.Cleanup(func() {
		stop, done := context.WithTimeout(context.Background(), 60*time.Second)
		defer done()
		if err := service.Uninstall(stop); err != nil {
			t.Error("native uninstall", err)
		}
		for _, name := range []string{"NetSwitch.log", "NetSwitchEngine.log", "control-journal.json", "usage.json"} {
			if b, err := os.ReadFile(filepath.Join(data, name)); err == nil {
				t.Logf("NATIVE_CONTROL_EVIDENCE %s: %s", name, b)
			}
		}
	})
	fixture := prepareTUN(t, dir, data)
	if err := lifecycle.Save(filepath.Join(data, "settings.json"), map[string]any{"lines": []lines.Line{{ID: "a1", Alias: fixture.line, Label: "Native line", Weight: 1}}, "ipv6": "off", "checkForUpdates": false}); err != nil {
		t.Fatal(err)
	}
	if _, err := lifecycle.Enroll(ctx, data, owner.id()); err != nil {
		t.Fatal(err)
	}
	if err := service.SetOwner(owner.id()); err != nil {
		t.Fatal(err)
	}
	if err := service.Start(ctx, service.Control); err != nil {
		t.Fatal(err)
	}
	c := openClient(t, owner, false)
	c.must(t, "signin", nil, nil)
	// Sign-in acknowledges intent, and the remote status becomes on before
	// Control's post-start ApplyPolicy records the new engine instance. Wait
	// for both witnesses within the same startup deadline before inspecting
	// that journal; observing live traffic alone does not join the writer.
	first := waitRouting(t, c, "native routing and its journal through the installed Control", 60*time.Second, func(s status) bool {
		return s.Routing == "on" && s.Instance != "" && readControlJournal(t, data).Instance == s.Instance
	})
	t.Logf("NATIVE_CONTROL routing=on instance=%s control_pid=%d", first.Instance, first.ControlPID)
	if runtime.GOOS == "linux" {
		time.Sleep(time.Second) // the namespace relay follows the TUN's route change
	}
	t.Run("routes-traffic-through-the-native-engine", func(t *testing.T) {
		echoExact(t, ctx, fixture, 4096)
		assertNativeCapture(t, first.Instance, fixture)
		j := readControlJournal(t, data)
		if !j.Wanted || j.Instance != first.Instance || len(j.Failures) != 0 {
			t.Fatalf("journal after sign-in: %+v", j)
		}
	})
	t.Run("engine-service-is-never-restarted-by-the-manager", func(t *testing.T) {
		assertEngineHasNoManagerRestart(t)
	})
	if !t.Run("live-network-update-preserves-held-traffic", func(t *testing.T) {
		nativeControlLiveUpdates(t, ctx, c, owner, fixture, data)
	}) {
		t.FailNow()
	}
	t.Run("exact-usage-survives-control-crashes-around-the-ack", func(t *testing.T) {
		// One line of about 16 KiB: inside the Linux target's 64 KiB line limit.
		const n = 16384
		key, start := findOwnIdentity(t, ctx, fixture, data, n)
		t.Logf("NATIVE_CONTROL_USAGE_IDENTITY app=%q up=%d down=%d", key, start.Up, start.Down)
		proofDeadline, _ := ctx.Deadline()
		own := func() usage.RoutedEntry { return routedApps(t, data, proofDeadline)[key] }
		settle := func(label string, wantUp, wantDown uint64) {
			deadline := time.Now().Add(25 * time.Second)
			last, err := pollRoutedApps(deadline, 200*time.Millisecond, func() (map[string]usage.RoutedEntry, error) { return readRoutedApps(data) }, func(values map[string]usage.RoutedEntry) bool {
				e := values[key]
				return e.Up == wantUp && e.Down == wantDown
			})
			if err != nil {
				t.Fatalf("%s: want up=%d down=%d, last good=%+v: %v", label, wantUp, wantDown, last, err)
			}
		}
		// want* are the exact bytes this process has sent and received so far;
		// every exchange adds what it actually put on the wire.
		wantUp, wantDown := start.Up, start.Down
		// Freeze the next read before it takes its snapshot. An already-running
		// read can otherwise consume the crash barrier with old/partial bytes
		// (or a real compaction-only commit), even after clean ticks are fixed.
		exchangeBeforeRead := func(point string) (uint64, uint64) {
			const before = "control-before-totals-read"
			armMode(t, data, before, "pause")
			barrier(t, data, before)
			release := filepath.Join(data, "fault-"+before+".consumed")
			defer os.Remove(release)
			up, down := echoExact(t, ctx, fixture, n)
			arm(t, data, point)
			if err := sharedfile.Remove(release); err != nil {
				t.Fatal(err)
			}
			return up, down
		}
		// Crash between the durable usage commit and the acknowledgement.
		up, down := exchangeBeforeRead("control-after-usage-commit")
		wantUp, wantDown = wantUp+up, wantDown+down
		pid := barrier(t, data, "control-after-usage-commit")
		if e := own(); e.Up != wantUp || e.Down != wantDown {
			t.Fatalf("usage not committed before the acknowledgement: %+v want up=%d down=%d", e, wantUp, wantDown)
		}
		kill(t, pid)
		wait(t, "Control restarts after the commit crash", 30*time.Second, func() bool { s, err := service.Query(service.Control); return err == nil && s.Running && s.PID != pid })
		c = openClient(t, owner, false)
		after := waitRouting(t, c, "reattach after the commit crash", 20*time.Second, func(s status) bool { return s.Routing == "on" })
		if after.Instance != first.Instance {
			t.Fatal("a Control crash replaced the engine instance", after.Instance, first.Instance)
		}
		// The re-read sees the same unretired counters: no double count.
		settle("totals unchanged after re-read", wantUp, wantDown)
		time.Sleep(12 * time.Second) // two accounting rounds without any traffic
		if e := own(); e.Up != wantUp || e.Down != wantDown {
			t.Fatalf("bytes double counted after the commit/ack crash: %+v want up=%d down=%d", e, wantUp, wantDown)
		}
		// Crash right after the acknowledgement, before the next read.
		up, down = exchangeBeforeRead("control-after-totals-ack")
		wantUp, wantDown = wantUp+up, wantDown+down
		pid = barrier(t, data, "control-after-totals-ack")
		kill(t, pid)
		wait(t, "Control restarts after the ack crash", 30*time.Second, func() bool { s, err := service.Query(service.Control); return err == nil && s.Running && s.PID != pid })
		c = openClient(t, owner, false)
		waitRouting(t, c, "reattach after the ack crash", 20*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance == first.Instance })
		up, down = echoExact(t, ctx, fixture, n)
		wantUp, wantDown = wantUp+up, wantDown+down
		settle("totals exact after the ack crash", wantUp, wantDown)
		e := own()
		t.Logf("NATIVE_CONTROL_USAGE app=%q base_up=%d base_down=%d up=%d down=%d apps=%d exact=true", key, start.Up, start.Down, e.Up, e.Down, len(routedApps(t, data, proofDeadline)))
	})
	// 2026-12-24, on a PC at 100%: Control gave up on a start after 25 s, four
	// before it was done, undid it and began again.
	t.Run("a-slow-start-is-not-given-up", func(t *testing.T) {
		interrupted := func() int {
			b, err := os.ReadFile(filepath.Join(data, "NetSwitch.log"))
			if err != nil {
				t.Fatal(err)
			}
			return strings.Count(string(b), "engine transport interrupted;")
		}
		c.must(t, "routing", map[string]any{"on": false}, nil)
		waitRouting(t, c, "routing off", 40*time.Second, func(s status) bool { return s.Routing == "off" })
		const slow = 26 * time.Second
		if err := lifecycle.Save(filepath.Join(data, "fault-native-start-delay"), slow.Milliseconds()); err != nil {
			t.Fatal(err)
		}
		before, pressed := interrupted(), time.Now()
		c.must(t, "routing", map[string]any{"on": true}, nil)
		if answered := time.Since(pressed); answered > 15*time.Second {
			t.Fatal("whoever turned routing on waited for the whole start", answered)
		}
		waitRouting(t, c, "the slow start turns routing on", 50*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance != "" })
		took := time.Since(pressed)
		if took < slow {
			t.Fatal("the start was not slow", took)
		}
		if after := interrupted(); after != before {
			t.Fatal("Control gave up on a start that was working")
		}
		if j := readControlJournal(t, data); len(j.Failures) != 0 {
			t.Fatalf("a slow start counted as a failure: %+v", j)
		}
		echoExact(t, ctx, fixture, 1024)
		t.Logf("NATIVE_CONTROL_SLOW_START delayed=%s on_after=%s", slow, took)
	})
	t.Run("child-crash-counts-one-failure-and-restarts", func(t *testing.T) {
		before := getStatus(t, c)
		child := nativeChildPID(t, data, before.Instance)
		gone, _, _ := pinNativeChild(t, child)
		recovery := newNativeRecoveryTimer()
		killUnreset(t, child)
		wait(t, "child death", 5*time.Second, gone)
		after := waitRouting(t, c, "Control restarts a crashed engine", 45*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance != "" && s.Instance != before.Instance })
		j := readControlJournal(t, data)
		if len(j.Failures) != 1 || len(j.Losses) != 0 {
			t.Fatalf("one crash must use exactly one failure: %+v", j)
		}
		t.Logf("NATIVE_CONTROL_CRASH old=%s new=%s restarted_after=%s failures=%d", before.Instance, after.Instance, recovery.elapsed(), len(j.Failures))
		echoExact(t, ctx, fixture, 1024)
	})
	t.Run("adapter-loss-restarts-free-then-counts", func(t *testing.T) {
		failuresBefore := len(readControlJournal(t, data).Failures)
		for loss := 1; loss <= 4; loss++ {
			before := getStatus(t, c)
			if err := os.WriteFile(filepath.Join(data, "fault-native-adapter-removed"), []byte("armed"), 0600); err != nil {
				t.Fatal(err)
			}
			// The fault fires on the next packet the read pump delivers.
			if conn, err := fixture.dial(ctx, "tcp4", fixture.target); err == nil {
				conn.Close()
			}
			wait(t, fmt.Sprintf("loss %d consumed", loss), 15*time.Second, func() bool {
				_, err := os.Stat(filepath.Join(data, "fault-native-adapter-removed.consumed"))
				return err == nil
			})
			_ = os.Remove(filepath.Join(data, "fault-native-adapter-removed.consumed"))
			recovery := newNativeRecoveryTimer()
			if runtime.GOOS != "windows" && loss == 4 {
				// Linux counts every read fault as an ordinary failure, so this
				// is the fifth in ten minutes with the child crash above: the
				// latch must hold (spec §2) until the owner turns routing on.
				latched := waitRouting(t, c, "five failures latch routing off", 45*time.Second, func(s status) bool {
					return s.Routing == "error" && s.Error != nil && strings.Contains(*s.Error, "failed five times")
				})
				time.Sleep(35 * time.Second) // past the 30 s backoff step a fifth failure would get
				if s := getStatus(t, c); s.Routing != "error" || s.Instance != latched.Instance {
					t.Fatalf("latched routing restarted on its own: %+v", s)
				}
				j := readControlJournal(t, data)
				if len(j.Failures) < 5 {
					t.Fatalf("latched with fewer than five journaled failures: %+v", j)
				}
				t.Logf("NATIVE_CONTROL_LATCH failures=%d losses=%d status=%+v", len(j.Failures), len(j.Losses), latched)
				c.must(t, "routing", map[string]any{"on": true}, nil) // the owner's explicit retry clears the budget
				recovery = newNativeRecoveryTimer()
			}
			after := waitRouting(t, c, fmt.Sprintf("restart after loss %d", loss), 60*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance != "" && s.Instance != before.Instance })
			j := readControlJournal(t, data)
			end, err := service.Query(service.Engine)
			t.Logf("NATIVE_CONTROL_LOSS n=%d old=%s new=%s restarted_after=%s failures=%d losses=%d query=%+v err=%v", loss, before.Instance, after.Instance, recovery.elapsed(), len(j.Failures), len(j.Losses), end, err)
			if runtime.GOOS != "windows" && loss == 4 {
				if len(j.Failures) != 0 || len(j.Losses) != 0 {
					t.Fatalf("the owner's retry did not reset the budget: %+v", j)
				}
			} else if runtime.GOOS == "windows" {
				// Windows: the genuine Wintun removal error exits 3 with cleanup
				// complete. Three are free; the fourth counts.
				wantFailures := failuresBefore
				if loss > 3 {
					wantFailures++
				}
				if len(j.Losses) != loss || len(j.Failures) != wantFailures {
					t.Fatalf("loss %d: failures=%d (want %d) losses=%d (want %d)", loss, len(j.Failures), wantFailures, len(j.Losses), loss)
				}
			} else if len(j.Failures) != failuresBefore+loss || len(j.Losses) != 0 {
				// Linux: a failed read pump is an ordinary failure (exit 1).
				t.Fatalf("loss %d: failures=%d (want %d) losses=%d", loss, len(j.Failures), failuresBefore+loss, len(j.Losses))
			}
		}
		echoExact(t, ctx, fixture, 1024)
	})
	t.Run("control-absent-past-the-lease-then-restored-within-70s", func(t *testing.T) {
		restore := disableRecovery(t)
		before := getStatus(t, c)
		control, err := service.Query(service.Control)
		if err != nil {
			t.Fatal(err)
		}
		killUnreset(t, control.PID)
		wait(t, "lease expiry stops the engine", 45*time.Second, func() bool { s, err := service.Query(service.Engine); return err == nil && s.Stopped })
		waitNativeCleanup(t, fixture, data, before.Instance)
		restore()
		recovery := newNativeRecoveryTimer()
		if err := service.Start(ctx, service.Control); err != nil {
			t.Fatal(err)
		}
		c = openClient(t, owner, false)
		after := waitRouting(t, c, "wanted routing restored", 70*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance != "" && s.Instance != before.Instance })
		elapsed := recovery.elapsed()
		if elapsed > 70*time.Second {
			t.Fatal("wanted routing took longer than the 70 s bound", elapsed)
		}
		j := readControlJournal(t, data)
		t.Logf("NATIVE_CONTROL_RESTORE old=%s new=%s restored_after=%s bound=70s failures=%d losses=%d", before.Instance, after.Instance, elapsed, len(j.Failures), len(j.Losses))
		echoExact(t, ctx, fixture, 1024)
	})
	stop, cancelStop := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancelStop()
	if err := service.Stop(stop, service.Control); err != nil {
		t.Fatal(err)
	}
	wait(t, "engine stopped with Control", 40*time.Second, func() bool { s, err := service.Query(service.Engine); return err == nil && s.Stopped })
	fixture.clean(t)
}
