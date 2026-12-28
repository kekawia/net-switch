package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	js "github.com/kekawia/net-switch/internal/jsvalue"
	"github.com/kekawia/net-switch/internal/updates"
)

type fakeUpdateBackend struct {
	status     *updates.Status
	starts     []string
	dismissals []string
	refuse     error
}

func (f *fakeUpdateBackend) Start(_ context.Context, version string) error {
	if f.refuse != nil {
		return f.refuse
	}
	f.starts = append(f.starts, version)
	f.status = &updates.Status{Operation: "operation", Phase: "downloading", Version: version}
	return nil
}
func (f *fakeUpdateBackend) Status() *updates.Status {
	if f.status == nil {
		return nil
	}
	copy := *f.status
	return &copy
}
func (f *fakeUpdateBackend) Dismiss(operation string) error {
	f.dismissals = append(f.dismissals, operation)
	f.status = nil
	return nil
}

func TestUpdateApplyHTTPAuthenticatesAndAcceptsOnlyTheOfferedVersion(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{})
	backend := &fakeUpdateBackend{}
	c.op.Updater = backend
	c.offer = &updates.Offer{Version: "1.1.0", Installer: updates.InstallerURL("1.1.0", "x64")}
	handler := &HTTP{Core: c, Port: 9527, Token: "test-token"}
	request := func(path, token, origin, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9527"+path, strings.NewReader(body))
		r.Header.Set("X-Token", token)
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request("/api/update/apply", "wrong", "", `{"version":"1.1.0"}`); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request("/api/update/apply", "test-token", "https://example.com", `{"version":"1.1.0"}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request("/api/update/apply", "test-token", "", `{"version":"0.9.0"}`); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if len(backend.starts) != 0 {
		t.Fatal("refused request started an update")
	}
	// Only a reason that is meant for the person reaches the window.
	for refuse, says := range map[error]string{
		errors.New(`journal C:\secret: access denied`):             "Couldn’t start the update. Try again.",
		&ClientError{Message: "Download the installer and run it."}: "Download the installer and run it.",
	} {
		backend.refuse = refuse
		if w := request("/api/update/apply", "test-token", "", `{"version":"1.1.0"}`); w.Code != 400 || !strings.Contains(w.Body.String(), says) || strings.Contains(w.Body.String(), "secret") {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	backend.refuse = nil
	w := request("/api/update/apply", "test-token", "", `{"version":"1.1.0","installer":"C:/untrusted.exe","url":"https://example.com/untrusted.exe"}`)
	if w.Code != 200 || len(backend.starts) != 1 || backend.starts[0] != "1.1.0" {
		t.Fatal(w.Code, w.Body.String(), backend.starts)
	}
	var response map[string]any
	if json.Unmarshal(w.Body.Bytes(), &response) != nil || js.Object(response["updateStatus"])["phase"] != "downloading" {
		t.Fatal(w.Body.String())
	}
	if w := request("/api/update/status-dismiss", "test-token", "", `{"operation":"operation"}`); w.Code != 400 {
		t.Fatal("busy update dismissed", w.Code)
	}
	backend.status.Phase = "rolled-back"
	c.offer = nil // a restarted Control has not checked GitHub yet
	if w := request("/api/update/apply", "test-token", "", `{"version":"1.1.0"}`); w.Code != 200 {
		t.Fatal("rollback retry required a stale in-memory offer", w.Body.String())
	}
	backend.status.Phase = "signature-error"
	if w := request("/api/update/status-dismiss", "test-token", "", `{"operation":"stale"}`); w.Code != 400 {
		t.Fatal("stale dismissal accepted")
	}
	if w := request("/api/update/status-dismiss", "test-token", "", `{"operation":"operation"}`); w.Code != 200 {
		t.Fatal(w.Body.String())
	}
	if _, exists := c.State()["updateStatus"]; exists {
		t.Fatal("absent update state changed the old state contract")
	}
}

func TestNativeUpdateRoutesKeepCompatibilityAndAuthorizationBoundaries(t *testing.T) {
	c, _, _, _ := testCore(t, map[string]any{})
	h := &HTTP{Core: c, Port: 9527, Token: "owner"}
	if _, exists := js.Object(c.State()["features"])["signedUpdates"]; exists {
		t.Fatal("compatibility state advertises an unavailable installer")
	}
	for _, path := range []string{"/api/update/apply", "/api/update/status-dismiss"} {
		if knownRoute("POST", path) {
			t.Fatal("native route entered the frozen compatibility table", path)
		}
		for _, test := range []struct {
			method, token, origin string
			backend               bool
			status                int
		}{
			{"POST", "owner", "", false, 404},
			{"POST", "wrong", "", true, 401},
			{"POST", "owner", "https://example.com", true, 403},
			{"GET", "owner", "", true, 404},
		} {
			c.op.Updater = nil
			if test.backend {
				c.op.Updater = &fakeUpdateBackend{}
			}
			if test.backend && js.Object(c.State()["features"])["signedUpdates"] != true {
				t.Fatal("native installer capability missing")
			}
			r := httptest.NewRequest(test.method, "http://127.0.0.1:9527"+path, strings.NewReader("{}"))
			r.Header.Set("X-Token", test.token)
			r.Header.Set("Origin", test.origin)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != test.status {
				t.Fatalf("%s %s: got %d, want %d", test.method, path, w.Code, test.status)
			}
		}
	}
}

func TestUpdateServiceStopPreservesLatestOwnerRoutingChoice(t *testing.T) {
	for _, test := range []struct {
		name         string
		explicitStop bool
		stop         func(*Core, context.Context) error
	}{
		{"still-on", false, (*Core).ShutdownForService},
		{"owner-stopped", true, (*Core).ShutdownForService},
		{"still-on-windows-shutdown", false, (*Core).ShutdownForSystem},
		{"owner-stopped-windows-shutdown", true, (*Core).ShutdownForSystem},
	} {
		explicitStop := test.explicitStop
		t.Run(test.name, func(t *testing.T) {
			c, _, clock, files := testCore(t, map[string]any{"lines": testLines()})
			c.op.ServiceMode = true
			backend := &fakeUpdateBackend{status: &updates.Status{Operation: "update-one", Phase: "downloading", Version: "1.1.0"}}
			c.op.Updater = backend
			if err := c.Routing(context.Background(), true); err != nil {
				t.Fatal(err)
			}
			backend.status.Phase = "preparing"
			if explicitStop {
				if _, err := c.Action(context.Background(), "POST", "/api/routing", map[string]any{"on": false}); err != nil {
					t.Fatal(err)
				}
			}
			if err := test.stop(c, context.Background()); err != nil {
				t.Fatal(err)
			}
			intent := js.Object(c.op.Journal.Values()["updateIntent"])
			if intent["operation"] != "update-one" || intent["wanted"] != !explicitStop || c.op.Journal.Values()["wanted"] != false {
				t.Fatal("service stop lost owner choice", intent)
			}
			restarted, engine, _, _ := testCoreWithFilesMode(t, files, clock, true)
			restarted.op.Updater = backend
			if err := restarted.RestoreUpdateIntent("update-one", true); err != nil {
				t.Fatal(err)
			}
			if restarted.WantsRouting() != !explicitStop {
				t.Fatal("restart reversed owner choice")
			}
			if err := restarted.ResumeRouting(context.Background()); err != nil {
				t.Fatal(err)
			}
			if explicitStop && engine.Snapshot().Status == "on" {
				t.Fatal("update turned routing on after an explicit stop")
			}
		})
	}
}

func TestUpdateIntentAndOwnerStopFailAtomically(t *testing.T) {
	c, _, _, files := testCore(t, map[string]any{"lines": testLines()})
	c.op.ServiceMode = true
	backend := &fakeUpdateBackend{status: &updates.Status{Operation: "update-one", Phase: "downloading", Version: "1.1.0"}}
	c.op.Updater = backend
	if err := c.Routing(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	backend.status.Phase = "applying"
	files.fail = true
	if err := c.Routing(context.Background(), false); err == nil {
		t.Fatal("failed stop commit was accepted")
	}
	if !c.WantsRouting() || js.Object(c.op.Journal.Values()["updateIntent"])["wanted"] != true {
		t.Fatal("refused stop changed either routing choice")
	}
	files.fail = false
	if err := c.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if js.Object(c.op.Journal.Values()["updateIntent"])["wanted"] != false {
		t.Fatal("Quit did not override the update's earlier choice")
	}
}
