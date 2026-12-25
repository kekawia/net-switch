package lifecycle_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/lifecycle"
	"github.com/kekawia/net-switch/internal/lines"
	"github.com/kekawia/net-switch/internal/service"
)

// The package smoke job installs a real package with the distribution's own
// tools, then starts this executable as root with the command that upgrades
// it. Only the installed services enter the DUT namespace.
func TestInstalledPackageUpgradeWithLiveRouting(t *testing.T) {
	if !hosted() || os.Getenv("NETSWITCH_PACKAGE_SMOKE") != "disposable" {
		t.Skip("requires the hosted package smoke runner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	data := lifecycle.DefaultData()
	upgrade := strings.Fields(os.Getenv("NETSWITCH_TEST_UPGRADE"))
	if len(upgrade) == 0 || os.Geteuid() != 0 {
		t.Fatal("missing hosted upgrade fixture")
	}
	owner := newActor(t, "NSNativeControlOwner")
	fixture := prepareTUN(t, "", data)
	if err := lifecycle.Save(filepath.Join(data, "settings.json"), map[string]any{
		"lines": []lines.Line{{ID: "a1", Alias: fixture.line, Label: "Package test line", Weight: 1}},
		"ipv6":  "off", "checkForUpdates": false,
	}); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.CommandContext(ctx, "/usr/bin/netswitchctl", "enroll", "--owner", owner.id()).CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	if err := service.Start(ctx, service.Control); err != nil {
		t.Fatal(err)
	}
	c := openClient(t, owner, false)
	var before status
	if os.Getenv("NETSWITCH_TEST_BLOCKED") == "1" {
		// SELinux kept 1.2.4 on Fedora from routing at all. Whoever turned
		// routing on there has five failures behind them, and the upgrade has
		// to end that without another click.
		if _, err := c.call(t, "routing", map[string]any{"on": true}); err == nil {
			t.Fatal("the package to replace can route here")
		} else {
			t.Log("PACKAGE_BLOCKED", err)
		}
		wait(t, "the blocked package gives up", time.Minute, func() bool { return len(readControlJournal(t, data).Failures) >= 5 })
		before = getStatus(t, c)
	} else {
		c.must(t, "routing", map[string]any{"on": true}, nil)
		before = waitRouting(t, c, "original package active", 30*time.Second, func(s status) bool { return s.Routing == "on" && s.Instance != "" })
		assertPackageRoutes(t, ctx, c, owner, fixture, data)
	}
	if b, err := exec.CommandContext(ctx, upgrade[0], upgrade[1:]...).CombinedOutput(); err != nil {
		t.Fatal(err, string(b))
	}
	after := openClient(t, owner, false)
	s := waitRouting(t, after, "replacement resumed routing", 30*time.Second, func(s status) bool {
		return s.Routing == "on" && s.Instance != "" && s.Instance != before.Instance && s.ControlPID != before.ControlPID
	})
	assertNativeCapture(t, s.Instance, fixture)
	assertPackageRoutes(t, ctx, after, owner, fixture, data)
	persisted, err := lifecycle.LoadOwner(data)
	if err != nil || persisted.User != owner.id() {
		t.Fatal("owner after upgrade", persisted, err)
	}
	t.Log("PACKAGE_TRAFFIC routed=true app_recognized=true distinct_engine=true distinct_control=true owner_retained=true")
}

// assertPackageRoutes sends one real request through the installed package,
// finds the program that sent it in the window's list, on its line, and checks
// that the engine's own connections are told apart by the place it runs from.
func assertPackageRoutes(t *testing.T, ctx context.Context, c *client, owner actor, fixture tunFixture, data string) {
	t.Helper()
	echoExact(t, ctx, fixture, 4096)
	conn, err := fixture.dial(ctx, "tcp4", fixture.target)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var session struct{ URL, Token string }
	c.must(t, "session", nil, &session)
	program := hostedTestExecutable()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(time.Second) {
		_, body := apiAs(t, owner, session.URL, session.Token, "GET", "/api/state", "")
		var state struct {
			Apps []struct {
				Path        string         `json:"path"`
				Connections map[string]int `json:"connections"`
			} `json:"apps"`
		}
		if err := json.Unmarshal(body, &state); err != nil {
			t.Fatal(err, string(body))
		}
		found := false
		for _, app := range state.Apps {
			found = found || app.Path == program && app.Connections["a1"] > 0
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s holds a routed connection but isn't in the list: %s", program, body)
		}
	}

	link, err := filepath.EvalSymlinks("/usr/bin/netswitchctl")
	if err != nil {
		t.Fatal(err)
	}
	dir, s := filepath.Dir(link), getStatus(t, c)
	exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", nativeChildPID(t, data, s.Instance)))
	if err != nil || exe != filepath.Join(dir, "netswitch-engine") {
		t.Fatalf("the engine runs from %q, the package is in %s: %v", exe, dir, err)
	}
	runningWorkers(t, s.ControlPID, dir) // One of them is told the engine's path.
	t.Logf("PACKAGE_ROUTES programs=%s", dir)
}
