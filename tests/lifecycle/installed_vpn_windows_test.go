package lifecycle_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kekawia/net-switch/internal/engine/platform"
	"github.com/kekawia/net-switch/internal/lifecycle"
	"github.com/kekawia/net-switch/internal/prefixes"
	"golang.org/x/sys/windows"
)

const wireGuardExe = `C:\Program Files\WireGuard\wireguard.exe`

// installedWireGuard is the real WireGuard for Windows, installed by the
// workflow, and a server for it on this machine. The server has a web page of
// its own and passes on what goes to Net Switch's test sites.
type installedWireGuard struct {
	root string
	peer struct {
		Port       int    `json:"listenPort"`
		PublicKey  string `json:"serverPublicKeyBase64"`
		PrivateKey string `json:"clientPrivateKeyBase64"`
		Page       string `json:"includeHTTP"`
	}
}

func startInstalledWireGuard(t *testing.T, directory, root string) *installedWireGuard {
	t.Helper()
	w := &installedWireGuard{root: root}
	state := filepath.Join(root, "wgpeer.json")
	cmd := exec.Command(filepath.Join(directory, "wgpeer.exe"), "--state", state, "--internet")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	wait(t, "WireGuard server", 20*time.Second, func() bool { return lifecycle.Read(state, &w.peer) == nil && w.peer.Port > 0 })
	return w
}

// connect turns a VPN on that takes the given ranges, and returns how to turn
// it off. A detached program turns it off in any case, because a VPN with its
// kill switch cuts the runner from GitHub.
func (w *installedWireGuard) connect(t *testing.T, name, address, allowed string) func() {
	t.Helper()
	file := filepath.Join(w.root, name+".conf")
	text := fmt.Sprintf("[Interface]\r\nPrivateKey = %s\r\nAddress = %s\r\n\r\n[Peer]\r\nPublicKey = %s\r\nEndpoint = 127.0.0.1:%d\r\nAllowedIPs = %s\r\n", w.peer.PrivateKey, address, w.peer.PublicKey, w.peer.Port, allowed)
	if err := os.WriteFile(file, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	failsafe := exec.Command("pwsh.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Sleep -Seconds 90; & '"+wireGuardExe+"' /uninstalltunnelservice "+name)
	failsafe.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP}
	if err := failsafe.Start(); err != nil {
		t.Fatal(err)
	}
	off := false
	disconnect := func() {
		t.Helper()
		if off {
			return
		}
		off = true
		if b, err := exec.Command(wireGuardExe, "/uninstalltunnelservice", name).CombinedOutput(); err != nil {
			t.Error("disconnect", name, err, string(b))
		}
		wait(t, name+" is gone", 20*time.Second, func() bool { _, err := net.InterfaceByName(name); return err != nil })
		_ = failsafe.Process.Kill()
		_ = failsafe.Wait()
	}
	t.Cleanup(disconnect)
	if b, err := exec.Command(wireGuardExe, "/installtunnelservice", file).CombinedOutput(); err != nil {
		t.Fatal("connect", name, err, string(b))
	}
	wait(t, name+" is connected", 30*time.Second, func() bool {
		nic, err := net.InterfaceByName(name)
		if err != nil {
			return false
		}
		addresses, err := nic.Addrs()
		return err == nil && slices.ContainsFunc(addresses, func(a net.Addr) bool { return strings.HasPrefix(a.String(), strings.Split(address, "/")[0]) })
	})
	return disconnect
}

// page is the address the server saw a request from: this program's, which
// has no line of its own.
func (w *installedWireGuard) page() (string, error) {
	client := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, Proxy: nil}}
	response, err := client.Get(w.peer.Page)
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	var seen struct {
		Source string `json:"source"`
	}
	b, err := io.ReadAll(response.Body)
	if err != nil {
		return "", err
	}
	return seen.Source, json.Unmarshal(b, &seen)
}

func internet() error {
	conn, err := net.DialTimeout("tcp4", "1.1.1.1:443", 5*time.Second)
	if err == nil {
		conn.Close()
	}
	return err
}

// shownState is the part of the window's state these cases look at.
type shownState struct {
	Routing struct {
		Status      string
		RetryAt     *int64
		VPNFirewall *platform.VPNFirewall
	}
	Lines, Candidates []shownLine
	Events            []struct{ Kind, Text string }
}

type shownLine struct {
	ID, Alias, Label         string
	VPN, OnlyChosen, Blocked bool
}

func (s shownState) line(alias string) *shownLine {
	for _, l := range s.Lines {
		if l.Alias == alias {
			return &l
		}
	}
	return nil
}

// told is what the notifications said since an earlier state.
func (s shownState) told(before shownState) []string {
	var out []string
	for _, e := range s.Events {
		if !slices.Contains(before.Events, e) {
			out = append(out, e.Kind+": "+e.Text)
		}
	}
	return out
}

// TestInstalledVPN turns real VPNs on and off while Net Switch is installed,
// and reads what its window and its notifications say.
func TestInstalledVPN(t *testing.T) {
	root := installedRoot(t)
	f := newInstalledFixture(t, filepath.Join(root, "vpn"))
	w := startInstalledWireGuard(t, f.directory, root)
	f.start(t, map[string]any{"checkForUpdates": false, "ipv6": "off"})
	post := func(t *testing.T, route string, body any) {
		t.Helper()
		if code, b := f.api(t, "POST", route, body); code != 200 {
			t.Fatal(route, code, string(b))
		}
	}
	shown := func(t *testing.T) shownState {
		t.Helper()
		code, b := f.api(t, "GET", "/api/state", nil)
		var s shownState
		if err := json.Unmarshal(b, &s); code != 200 || err != nil {
			t.Fatal("state", code, err, string(b))
		}
		return s
	}
	until := func(t *testing.T, what string, limit time.Duration, ok func(shownState) bool) shownState {
		t.Helper()
		var s shownState
		started := time.Now()
		for time.Since(started) < limit {
			if s = shown(t); ok(s) {
				t.Logf("INSTALLED_VPN %s after %s", what, time.Since(started).Round(100*time.Millisecond))
				return s
			}
			time.Sleep(500 * time.Millisecond)
		}
		b, _ := json.Marshal(s)
		t.Fatalf("timeout: %s; %s", what, b)
		return s
	}
	routing := func(s shownState) bool { return s.Routing.Status == "on" }
	post(t, "/api/routing", map[string]any{"on": true})
	first := until(t, "routing is on", time.Minute, routing)
	if len(first.Lines) != 1 || first.Lines[0].VPN {
		t.Fatalf("lines at first: %+v", first.Lines)
	}
	cable := first.Lines[0]
	// curl is the app with a line of its own. So is the VPN's server, or its
	// traffic would go round, and so are the runner's programs and the PC's name
	// lookups, which the server doesn't pass on.
	curl := filepath.Join(os.Getenv("SystemRoot"), "System32", "curl.exe")
	var agents []string
	if err := json.Unmarshal(installedPowerShell(t, "@(Get-Process -Name 'Runner.*' | ForEach-Object Path | Sort-Object -Unique) | ConvertTo-Json -Compress -AsArray"), &agents); err != nil {
		t.Fatal(err)
	}
	for _, app := range append(agents, curl, filepath.Join(f.directory, "wgpeer.exe"), filepath.Join(os.Getenv("SystemRoot"), "System32", "svchost.exe")) {
		post(t, "/api/app-line", map[string]any{"path": app, "line": cable.ID})
	}
	// 1.0.0.1 is not among the sites that the VPN's server passes on.
	onCable := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		b, err := exec.CommandContext(ctx, curl, "-s", "-S", "-m", "8", "-o", "NUL", "http://1.0.0.1/").CombinedOutput()
		if err != nil {
			return fmt.Errorf("%w: %s", err, b)
		}
		return nil
	}

	// Each case starts with the cable alone, whatever the one before it left.
	alone := func(t *testing.T) shownState {
		t.Helper()
		for _, l := range shown(t).Lines {
			if l.VPN {
				post(t, "/api/lines/remove", map[string]any{"id": l.ID})
			}
		}
		return shown(t)
	}

	t.Run("a-vpn-for-an-office-is-offered-only", func(t *testing.T) {
		before := alone(t)
		disconnect := w.connect(t, "Office", "10.88.0.2/24", "10.88.0.0/24, 198.51.100.0/24")
		until(t, "Office is offered under Add a line", 20*time.Second, func(s shownState) bool {
			return slices.ContainsFunc(s.Candidates, func(l shownLine) bool { return l.Alias == "Office" && l.VPN })
		})
		time.Sleep(6 * time.Second) // one more reading of the network
		disconnect()
		time.Sleep(6 * time.Second)
		if s := shown(t); len(s.Lines) != 1 || len(s.told(before)) != 0 {
			t.Fatalf("lines %+v, told %q", s.Lines, s.told(before))
		}
	})

	t.Run("a-list-for-everything-takes-every-app", func(t *testing.T) {
		alone(t)
		var ranges []string
		for _, p := range prefixes.Without(prefixes.AllIPv4, []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("203.0.113.9/32")}) {
			ranges = append(ranges, p.String())
		}
		list := strings.Join(ranges, ", ")
		disconnect := w.connect(t, "Everything", "10.88.0.2/24", list)
		vpn := until(t, "a line for the VPN", 20*time.Second, func(s shownState) bool { return s.line("Everything") != nil }).line("Everything")
		if !vpn.VPN || vpn.OnlyChosen {
			t.Fatalf("apps without a line don't follow it: %+v", vpn)
		}
		wait(t, "this program goes over the VPN", 15*time.Second, func() bool {
			source, err := w.page()
			return err == nil && strings.HasPrefix(source, "10.88.0.2:")
		})
		if err := onCable(); err != nil {
			t.Error("curl doesn't stay on the cable:", err)
		}

		before := shown(t)
		disconnect()
		blocked := "blocked: Everything is off. Net Switch is blocking your apps so nothing leaks. Open Net Switch to use " + cable.Label + "."
		s := until(t, "the notification that apps are blocked", 30*time.Second, func(s shownState) bool { return slices.Contains(s.told(before), blocked) })
		if !s.line("Everything").Blocked {
			t.Errorf("the window doesn't show the line as blocking: %+v", s.Lines)
		}
		if err := internet(); err == nil {
			t.Error("an app without a line got out next to the VPN")
		}
		if err := onCable(); err != nil {
			t.Error("curl lost the cable:", err)
		}
		time.Sleep(6 * time.Second)
		if s := shown(t); len(s.told(before)) != 1 {
			t.Errorf("told %q", s.told(before))
		}

		post(t, "/api/lines/update", map[string]any{"id": vpn.ID, "fallback": true})
		wait(t, "Use "+cable.Label+" gives the apps internet again", 15*time.Second, func() bool { return internet() == nil })
		post(t, "/api/lines/update", map[string]any{"id": vpn.ID, "fallback": false})
		wait(t, "blocked again", 15*time.Second, func() bool { return internet() != nil })
		before = shown(t)
		disconnect = w.connect(t, "Everything", "10.88.0.2/24", list)
		until(t, "the VPN is back", 30*time.Second, func(s shownState) bool { return slices.Contains(s.told(before), "up: Everything is back.") })
		if source, err := w.page(); err != nil || !strings.HasPrefix(source, "10.88.0.2:") {
			t.Error("this program doesn't go over the VPN again:", source, err)
		}
		disconnect()
	})

	// Every blind try creates the card, which programs see as a changed network.
	card := func() bool { _, err := net.InterfaceByName("NetSwitch"); return err == nil }
	if !card() {
		t.Error("no NetSwitch card while routing is on: the checks below would prove nothing")
	}
	quiet := func(t *testing.T, howLong time.Duration) {
		t.Helper()
		for end := time.Now().Add(howLong); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			if card() {
				t.Error("a blind try brought the card back")
				return
			}
		}
	}
	steppedAside := func(s shownState) bool {
		return s.Routing.VPNFirewall != nil && s.Routing.VPNFirewall.SteppedOut
	}
	comesBack := func(t *testing.T, disconnect func()) {
		t.Helper()
		if s := shown(t); !steppedAside(s) || s.Routing.RetryAt != nil {
			t.Errorf("while the kill switch is on: %+v", s.Routing)
		}
		disconnect()
		s := until(t, "routing is back by itself", 45*time.Second, routing)
		if slices.ContainsFunc(s.Lines, func(l shownLine) bool { return l.VPN }) {
			t.Errorf("a line for a VPN that can't work with Net Switch: %+v", s.Lines)
		}
		if err := internet(); err != nil {
			t.Error("no internet once the VPN is off:", err)
		}
		post(t, "/api/routing", map[string]any{"on": true}) // whatever happened, for the next case
		until(t, "routing is on", 30*time.Second, routing)
	}

	t.Run("a-kill-switch-comes-on", func(t *testing.T) {
		alone(t)
		disconnect := w.connect(t, "KillSwitchA", "10.88.0.2/24, fd00:88::2/64", "0.0.0.0/0, ::/0")
		until(t, "Net Switch steps aside", 20*time.Second, steppedAside)
		quiet(t, 15*time.Second)
		comesBack(t, disconnect)
	})

	t.Run("routing-is-turned-on-under-a-kill-switch", func(t *testing.T) {
		alone(t)
		post(t, "/api/routing", map[string]any{"on": false})
		disconnect := w.connect(t, "KillSwitchB", "10.88.0.2/24, fd00:88::2/64", "0.0.0.0/0, ::/0")
		_, _ = f.api(t, "POST", "/api/routing", map[string]any{"on": true})
		until(t, "Net Switch steps aside", 20*time.Second, steppedAside)
		quiet(t, 15*time.Second)
		comesBack(t, disconnect)
	})
	f.quit(t)
}
