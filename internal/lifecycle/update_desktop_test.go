package lifecycle

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/kekawia/net-switch/internal/desktop"
	"github.com/kekawia/net-switch/internal/localipc"
)

type updateDesktopUI struct {
	*fakeDesktopUI
	visible bool
}

func (u *updateDesktopUI) WindowVisible() bool { return u.visible }

func TestUpdateDesktopRestartReleasesLockWithoutQuitOrSignIn(t *testing.T) {
	for _, visible := range []bool{false, true} {
		t.Run(fmt.Sprint(visible), func(t *testing.T) {
			var quits, signins atomic.Int32
			var acknowledged, issued atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/quit" {
					quits.Add(1)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"routing": map[string]any{"status": "on", "wanted": true}})
			}))
			defer server.Close()
			oldDial, oldUI, oldScope, oldLaunch := dialIPC, startDesktopUI, desktopScope, launchReplacementDesktop
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			finished := make(chan struct{})
			var connectionsMu sync.Mutex
			var connections []io.Closer
			t.Cleanup(func() {
				cancel()
				connectionsMu.Lock()
				for _, c := range connections {
					c.Close()
				}
				connectionsMu.Unlock()
				select {
				case <-finished:
				case <-time.After(5 * time.Second):
					t.Error("desktop did not finish cleanup")
					return
				}
				dialIPC, startDesktopUI, desktopScope, launchReplacementDesktop = oldDial, oldUI, oldScope, oldLaunch
			})
			ui := &updateDesktopUI{fakeDesktopUI: newFakeDesktopUI(), visible: visible}
			startDesktopUI = func(desktop.UICallbacks) desktop.UI { return ui }
			scope := fmt.Sprintf("update-restart-%d", time.Now().UnixNano())
			desktopScope = func() string { return scope }
			launched := make(chan bool, 1)
			launchReplacementDesktop = func(show bool) error {
				if !acknowledged.Load() || !ui.closed.Load() {
					return fmt.Errorf("restart ran before acknowledgement or UI close")
				}
				lock, err := desktop.AcquireSingleInstance(ctx, scope, false, func() {})
				if err != nil {
					return err
				}
				defer lock.Close()
				if lock.AlreadyRunning {
					return fmt.Errorf("old desktop still owns its single-instance lock")
				}
				launched <- show
				return nil
			}
			dialIPC = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
				client, service := net.Pipe()
				connectionsMu.Lock()
				connections = append(connections, service)
				connectionsMu.Unlock()
				go func() {
					defer service.Close()
					scan := bufio.NewScanner(service)
					for scan.Scan() {
						var request map[string]any
						if json.Unmarshal(scan.Bytes(), &request) != nil {
							return
						}
						reply := map[string]any{"id": request["id"], "result": true}
						switch request["method"] {
						case "status":
							reply["result"] = map[string]any{"owner": Owner{User: CurrentUser(), Name: "Owner"}, "routing": "on"}
						case "session":
							reply["result"] = map[string]any{"token": "update-test", "url": server.URL, "ownerName": "Owner"}
						case "signin":
							signins.Add(1)
						case "desktop-poll":
							reply["result"] = []DesktopWork{}
							if issued.CompareAndSwap(false, true) {
								reply["result"] = []DesktopWork{{ID: "restart", Operation: "restart-self"}}
							}
						case "desktop-result":
							if request["key"] == "restart" && request["value"] == true {
								acknowledged.Store(true)
							}
						}
						if json.NewEncoder(service).Encode(reply) != nil {
							return
						}
					}
				}()
				return &localipc.Conn{ReadWriteCloser: client, Peer: localipc.Peer{User: CurrentUser()}}, nil
			}
			done := make(chan error, 1)
			go func() { defer close(finished); done <- ResumeDesktop(ctx, visible) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("desktop restart timed out")
			}
			select {
			case show := <-launched:
				if show != visible {
					t.Fatal("window visibility changed")
				}
			default:
				t.Fatal("replacement desktop was not launched")
			}
			if quits.Load() != 0 || signins.Load() != 0 {
				t.Fatal("restart changed routing through Quit or sign-in", quits.Load(), signins.Load())
			}
		})
	}
}

// A slow update keeps Control away long enough for the desktop to be in its
// longest pause when the updater wants to start it again.
func TestUpdateRestartWaitsOutTheDesktopsLongestPause(t *testing.T) {
	const oldPID, newPID = 7, 8
	for _, test := range []struct {
		name  string
		away  time.Duration
		comes bool
	}{
		{"connected", 0, true},
		{"longest pause", desktopRetryMax, true},
		{"never", time.Hour, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var mu sync.Mutex
				var restarted time.Time
				request := func(method any) (any, string) {
					mu.Lock()
					defer mu.Unlock()
					connected := time.Since(start) >= test.away
					switch {
					case method == "desktop-restart" && connected:
						restarted = time.Now()
						return map[string]any{"previousPID": oldPID}, ""
					case method == "desktop-restart":
						return nil, "owner desktop is not connected"
					case !restarted.IsZero() && time.Since(restarted) >= 2*time.Second:
						return map[string]any{"desktopPID": newPID}, ""
					case connected && restarted.IsZero():
						return map[string]any{"desktopPID": oldPID}, ""
					}
					return map[string]any{"desktopPID": 0}, ""
				}
				oldDial := dialIPC
				defer func() { dialIPC = oldDial }()
				dialIPC = func(context.Context, localipc.Endpoint) (*localipc.Conn, error) {
					client, service := net.Pipe()
					// Control closes a connection that isn't the owner's
					// after 10 quiet seconds.
					idle := time.AfterFunc(10*time.Second, func() { service.Close() })
					go func() {
						defer idle.Stop()
						defer service.Close()
						scan := bufio.NewScanner(service)
						for scan.Scan() {
							var call map[string]any
							if json.Unmarshal(scan.Bytes(), &call) != nil {
								return
							}
							result, message := request(call["method"])
							if json.NewEncoder(service).Encode(map[string]any{"id": call["id"], "result": result, "error": message}) != nil {
								return
							}
						}
					}()
					return &localipc.Conn{ReadWriteCloser: client}, nil
				}
				err := requestUpdateDesktopRestart(t.Context(), "operation")
				if (err == nil) != test.comes {
					t.Fatalf("restart after %v: %v", time.Since(start), err)
				}
				if restarted.IsZero() == test.comes {
					t.Fatal("the wrong desktop was asked to restart")
				}
				// An uninstall waits 45 s for the lock the updater holds.
				if waited := time.Since(start); waited >= 45*time.Second {
					t.Fatalf("the updater held its lock for %v", waited)
				}
			})
		})
	}
}

// Opening Net Switch while its service doesn't start did nothing at all until
// 1.2.4. A message that comes too early is as bad: Docker Desktop's appeared at
// sign-in while Windows was still starting its service (docker/for-win#13641).
func TestOpeningWhileTheServiceIsAway(t *testing.T) {
	broken := errors.New("NetSwitch stopped during startup (exit 1066)")
	for _, test := range []struct {
		name     string
		asked    bool // opened by a person, not by Windows at sign-in
		updating bool
		failed   error
		try      time.Duration
		from, to time.Duration // when the message comes, zero for never
	}{
		{"stops at every start", true, false, broken, 300 * time.Millisecond, brokenPatience, 20 * time.Second},
		{"still starting on a busy PC", true, false, context.DeadlineExceeded, 40 * time.Second, slowPatience, 3 * time.Minute},
		{"being updated", true, true, broken, 300 * time.Millisecond, slowPatience, 3 * time.Minute},
		{"nobody opened it", false, false, broken, 300 * time.Millisecond, 0, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var told []time.Time
				oldShow := showCannotStart
				defer func() { showCannotStart = oldShow }()
				showCannotStart = func(err error) {
					if err != test.failed {
						t.Errorf("told about %v", err)
					}
					told = append(told, time.Now())
				}
				start := time.Now()
				opened := make(chan struct{}, 1)
				wait := controlWait{since: start, pause: time.Second, asked: test.asked}
				try := func() {
					time.Sleep(test.try)
					if !wait.tryAgain(t.Context(), test.failed, test.updating, opened) {
						t.Fatal("stopped trying")
					}
				}
				for time.Since(start) < 10*time.Minute {
					try()
				}
				if test.to == 0 {
					if len(told) != 0 {
						t.Fatalf("told %v after sign-in", told[0].Sub(start))
					}
				} else if len(told) != 1 || told[0].Sub(start) < test.from || told[0].Sub(start) > test.to {
					t.Fatalf("told %d times, %v", len(told), told)
				}

				// Whoever opens it now ends the pause, and hears it after one try.
				told = nil
				clicked := time.Now()
				opened <- struct{}{}
				try()
				if waited := time.Since(clicked); waited != test.try {
					t.Fatalf("the click waited %v for the next try", waited)
				}
				try()
				if len(told) != 1 || told[0].Sub(clicked) != 2*test.try {
					t.Fatalf("told %d times after the click, %v", len(told), told)
				}
			})
		})
	}
}

func TestUpdateIPCCommandsNeverUseThePublicStatusPipe(t *testing.T) {
	access := &Access{Owner: Owner{User: "owner"}, Tokens: NewTokens()}
	for _, method := range []string{"desktop-restart", "update-snapshot"} {
		if _, err := access.request(context.Background(), localipc.Peer{User: "stranger"}, false, "session", controlRequest{Method: method}); err == nil {
			t.Fatal("stranger accepted", method)
		}
		if _, err := access.request(context.Background(), localipc.Peer{User: "owner"}, true, "session", controlRequest{Method: method}); err == nil {
			t.Fatal("public status pipe accepted mutation", method)
		}
	}
}
